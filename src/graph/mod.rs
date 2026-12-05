pub mod algorithms;
pub mod common;
pub mod explorer;
pub mod ownership;
pub mod queries;
#[cfg(test)]
pub mod test_fixtures;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{Context, Result};
use lbug::{Connection, Database, SystemConfig, Value};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use tokio::sync::broadcast;
use tracing::{debug, info, warn};
use uuid::Uuid;

use self::common::{
    AppFlowDdosFields, link_device_address, link_host_endpoint_to_interface, now_ns, read_str,
    read_ts_ns, resolve_peer_to_device, ts, upsert_app_flow_ext, upsert_device,
    upsert_device_address, upsert_host_endpoint,
};
use crate::config::{DdosConfig, TargetConfig};
use crate::correlation_buffer::{CorrelationBuffer, CorrelationKey, semantic_key_for_event};
use crate::interface_metrics::InterfaceMetricProcessor;
use crate::signal_filter::{SignalFilter, signal_type_for_path};
use crate::signals::snmp::SnmpFact;
use crate::signals::syslog::SyslogFact;
use crate::store::BonsaiStore;
use crate::streaming::bgp_ls::BgpLsEvent;
use crate::streaming::bmp::BmpEvent;
use crate::telemetry::{
    TelemetryEvent, TelemetryUpdate, extract_bracketed, json_f64, json_i64, json_str,
};

pub const REMEDIATION_TRUST_CUTOFF_ISO: &str = "2026-04-20T09:32:50+00:00";
pub const REMEDIATION_TRUST_CUTOFF_NS: i64 = 1_776_677_570_000_000_000;
const REMEDIATION_TRUST_REASON_PRE_CUTOFF: &str = "pre_t0_2_verify_cutoff";
const REMEDIATION_TRUST_REASON_POST_CUTOFF: &str = "post_t0_2_verify_cutoff";
const MAX_SITE_HIERARCHY_DEPTH: usize = 10;

/// A state-change event broadcast to all API streaming subscribers.
#[derive(Clone, Debug)]
pub struct BonsaiEvent {
    pub device_address: String,
    pub event_type: String,
    pub detail_json: String,
    pub occurred_at_ns: i64,
    /// UUID of the persisted StateChangeEvent node; empty for broadcast-only events
    /// that don't write a node (e.g. oper-status events which are broadcast-only).
    pub state_change_event_id: String,
    /// Signal origin: "gnmi" | "syslog" | "snmp" | "netflow" | "otlp" | "bmp" | "bgp_ls" | "detection" | "registry"
    pub source_type: String,
}

/// A detection + its linked remediation (if any). Used by the HTTP topology API.
#[derive(Debug, Clone, Serialize)]
pub struct DetectionRow {
    pub id: String,
    pub device_address: String,
    pub rule_id: String,
    pub severity: String,
    pub features_json: String,
    pub source_types: Vec<String>,
    pub latency_ns: i64,
    pub fired_at_ns: i64,
    pub remediation_id: String,
    pub remediation_action: String,
    pub remediation_status: String,
}

#[derive(Debug, Clone, Default)]
pub struct InterfaceAdjacencyLinkage {
    pub canonical_edge_count: u64,
    pub unqualified_edge_count: u64,
    pub conflicting_identity_present: bool,
    pub scan_truncated: bool,
}

impl InterfaceAdjacencyLinkage {
    pub fn qualification(&self) -> &'static str {
        if self.scan_truncated {
            "unavailable_bounded_topology_scan_incomplete"
        } else if self.canonical_edge_count > 0 {
            "canonical_device_and_operational_scope_match"
        } else if self.conflicting_identity_present {
            "unavailable_identity_conflict_not_authorized_context"
        } else if self.unqualified_edge_count > 0 {
            "unqualified_topology_identity_metadata"
        } else {
            "no_retained_qualified_adjacency"
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationProposalRow {
    pub id: String,
    pub detection_id: String,
    pub device_address: String,
    pub rule_id: String,
    pub severity: String,
    pub playbook_id: String,
    pub trust_key: String,
    pub status: String,
    pub operator_note: String,
    pub steps_json: String,
    pub rollback_steps_json: String,
    pub proposed_at_ns: i64,
    pub decided_at_ns: i64,
    /// Raw features JSON from the linked DetectionEvent (empty string when no match).
    pub features_json: String,
}

/// A persisted StateChangeEvent node returned by the history query.
#[derive(Debug, Clone, Serialize)]
pub struct StateChangeEventRow {
    pub id: String,
    pub device_address: String,
    pub event_type: String,
    pub source_type: String,
    pub detail_json: String,
    pub occurred_at_ns: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TraceStep {
    pub kind: String, // "trigger" | "detection" | "remediation"
    pub id: String,
    pub device_address: String,
    pub event_type: String,
    pub rule_id: String,
    pub severity: String,
    pub action: String,
    pub status: String,
    pub detail_json: String,
    pub occurred_at_ns: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SavedQueryRecord {
    pub id: String,
    pub name: String,
    pub description: String,
    pub cypher: String,
    pub created_at_ns: i64,
    pub last_run_at_ns: i64,
    pub last_result_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvestigationRecord {
    pub id: String,
    pub detection_id: String,
    pub device_address: String,
    pub trigger: String, // "auto" | "operator"
    pub status: String,  // "running" | "complete" | "failed"
    pub summary: String,
    pub proposal_json: String, // serialised RemediationProposal request, or ""
    pub tokens_used: i64,
    pub cost_usd: f64,
    pub started_at_ns: i64,
    pub completed_at_ns: i64, // 0 while running
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallRecord {
    pub id: String,
    pub investigation_id: String,
    pub tool_name: String,
    pub input_json: String,
    pub output_json: String,
    pub called_at_ns: i64,
}

/// D4-8 T2: Operator feedback on investigation quality.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackRecord {
    pub id: String,
    pub investigation_id: String,
    pub rating: String, // "positive" | "negative"
    pub comment: String,
    pub operator: String,
    pub created_at_ns: i64,
}

/// D4-8 T2: Aggregate accuracy stats for the investigations/accuracy endpoint.
#[derive(Debug, Clone, Serialize)]
pub struct InvestigationAccuracy {
    pub total_investigations: usize,
    pub total_feedback: usize,
    pub positive: usize,
    pub negative: usize,
    pub precision_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddingRecord {
    pub device_address: String,
    pub version: String,
    pub algorithm: String,
    pub dimension: i64,
    /// Dense embedding vector serialised as a JSON array.
    pub vector: Vec<f64>,
    pub computed_at_ns: i64,
}

#[derive(Debug, Clone)]
pub struct SubscriptionStatusWrite {
    pub device_address: String,
    pub path: String,
    pub origin: String,
    pub mode: String,
    pub sample_interval_ns: i64,
    pub status: String,
    pub first_observed_at_ns: i64,
    pub last_observed_at_ns: i64,
    pub updated_at_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SiteRecord {
    pub id: String,
    pub name: String,
    pub parent_id: String,
    pub kind: String,
    pub lat: f64,
    pub lon: f64,
    pub metadata_json: String,
    pub environment_id: String,
}

/// Archetype values for an Environment node.
pub const ARCHETYPE_DATA_CENTER: &str = "data_center";
pub const ARCHETYPE_CAMPUS_WIRED: &str = "campus_wired";
pub const ARCHETYPE_CAMPUS_WIRELESS: &str = "campus_wireless";
pub const ARCHETYPE_SERVICE_PROVIDER: &str = "service_provider";
pub const ARCHETYPE_HOME_LAB: &str = "home_lab";

pub const DEFAULT_ENVIRONMENT_ID: &str = "migrated-default";
pub const DEFAULT_ENVIRONMENT_NAME: &str = "Default (Migrated)";

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EnvironmentRecord {
    pub id: String,
    pub name: String,
    pub archetype: String,
    pub created_at_ns: i64,
    pub metadata_json: String,
}

/// Rejection from `upsert_config_item_authorized` — the request
/// boundary maps these to HTTP statuses; variants never carry
/// credential material.
#[derive(Debug)]
pub enum ConfigWriteRejection {
    /// The EFFECTIVE persisted identity (existing row's name/class on
    /// id match, else the incoming fields) is admin-only for this
    /// principal — sensitive config class or protected config name.
    Forbidden,
    /// Retired credential class or protected secret-bearing name —
    /// managed exclusively by the protected AuthStore endpoints.
    Gone(&'static str),
    /// Underlying storage or structural write-guard failure.
    Store(anyhow::Error),
}

impl std::fmt::Display for ConfigWriteRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Forbidden => write!(f, "config item is restricted to admin principals"),
            Self::Gone(msg) => write!(f, "{msg}"),
            Self::Store(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for ConfigWriteRejection {}

/// D4-7 T1: Config item stored in the graph DB (replaces on-disk YAML config files).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigItemRecord {
    pub id: String,
    pub config_class: String,
    pub vendor: String,
    pub name: String,
    pub version: String,
    pub content_json: String,
    pub enabled: bool,
    pub created_by: String,
}

/// Exact precondition contract for reclaiming an internal ConfigItem.
/// All fields are validated in the same serialized store transaction as the
/// deletion. `active_reference` names a durable index row plus a token that
/// must remain absent from that row before reclamation is permitted.
#[derive(Debug, Clone)]
pub struct ConfigItemDeleteContract {
    pub id: String,
    pub config_class: String,
    pub expected_version: String,
    pub expected_content_json: String,
    pub require_disabled: bool,
    pub active_reference: Option<(String, String, String)>,
}

/// BN-022: ConfigItem classes that store credential or auth-internal material.
/// These must never be exposed through lower-privilege read surfaces
/// (`/api/config-items`, ad-hoc graph queries) or written by non-admin
/// principals. Until the protected-storage migration lands, this list is
/// the containment boundary — keep it in sync with auth.rs, settings.rs and
/// remediation.rs writers.
pub const SENSITIVE_CONFIG_CLASSES: &[&str] = &[
    "user",
    "session",
    "api_key",
    "jwt_secret",
    "jwt_revoked",
    "cert_config",
];

/// True when a ConfigItem `config_class` carries credential/auth material.
pub fn is_sensitive_config_class(config_class: &str) -> bool {
    SENSITIVE_CONFIG_CLASSES.contains(&config_class)
}

/// Security-sensitive ConfigItem NAMES inside otherwise-allowed classes
/// (`app_config`, `runtime_config`, ...). These carry credentials,
/// tokens or authentication policy: writes are admin-only through the
/// generic config API and non-admin reads see `content_json` redacted.
/// The middleware never consults them for auth decisions (F1) — this
/// list is a containment boundary for the remaining consumers.
pub const PROTECTED_CONFIG_NAMES: &[&str] = &[
    "require_auth",
    "internal_service_token",
    "routing_service_token",
    "service_token",
    "jwt_secret",
    "admin_password",
    "bind_password",
    // SEC-20: the routing-service credential DESTINATION is security
    // authority — the proxy attaches protected service credentials to
    // requests sent to this URL, so only admin/deployment configuration
    // may establish or modify it.
    "routing_service_url",
];

/// ConfigItem classes retired by the BN-022 auth migration. Records in
/// these classes are credential material that now lives exclusively in
/// the protected `AuthStore`; the graph may only ever hold validated
/// migration tombstones for them. Enforced at the store write boundary
/// (`upsert_config_item`) so no generic writer — REST, MCP, internal —
/// can reintroduce credential-shaped records after migration.
pub const RETIRED_CREDENTIAL_CLASSES: &[&str] =
    &["user", "session", "api_key", "jwt_secret", "jwt_revoked"];

/// True when a ConfigItem (class + name) is protected from non-admin
/// writes and redacted on non-admin reads.
pub fn is_protected_config_item(config_class: &str, name: &str) -> bool {
    is_sensitive_config_class(config_class) || PROTECTED_CONFIG_NAMES.contains(&name)
}

#[derive(Debug, Clone, Serialize)]
pub struct EnvironmentWithCounts {
    pub id: String,
    pub name: String,
    pub archetype: String,
    pub created_at_ns: i64,
    pub metadata_json: String,
    pub site_count: i64,
    pub device_count: i64,
}

pub struct GraphStore {
    db: Arc<Database>,
    event_tx: broadcast::Sender<BonsaiEvent>,
    /// KuzuDB permits only one concurrent write transaction. All spawn_blocking
    /// write paths must hold this lock for the duration of their Connection.
    write_lock: Arc<Mutex<()>>,
    /// Configured LadybugDB buffer pool cap — exposed for memory health reporting.
    buffer_pool_bytes: u64,
    /// Late-arrival multi-source correlation buffer. State-change events from
    /// BMP, gNMI, syslog and SNMP that describe the same physical event are
    /// absorbed into a single slot and flushed as a fused detection after the
    /// window expires.
    pub correlation_buffer: Arc<CorrelationBuffer>,
    /// DDoS subsystem config — shared into spawn_blocking write tasks so
    /// emit_ddos_pps_spike_event can honour spike_deviation_threshold and
    /// the enabled gate without an extra DB round-trip per flow.
    pub ddos_config: Arc<DdosConfig>,
    /// DS-5: Per-device / per-site / per-role signal feature gates.
    /// Refreshed from the SignalPolicy table every 30 s inside write().
    pub signal_filter: SignalFilter,
    /// BN-022: Protected authentication storage (users, API keys, JWT
    /// signing keys, revocations). Lives in `bonsai_auth.db` beside the
    /// graph database — never inside the queryable graph.
    pub auth_store: crate::auth_store::AuthStore,
    /// F1: per-store auth enforcement override for isolated tests.
    /// 0 = deployment env policy, 1 = force required, 2 = force disabled.
    /// Never reachable through HTTP APIs — deployment policy comes from
    /// `crate::auth_store::auth_required_by_deployment()`.
    pub auth_enforcement_override: std::sync::atomic::AtomicU8,
    /// OI-3 bounded typed interface metric continuity/interval processor.
    /// Volatile by design: it is not the critical receipt journal or a
    /// historical metrics database. The graph-write lane serializes updates.
    pub interface_metric_processor: Arc<Mutex<InterfaceMetricProcessor>>,
}

impl GraphStore {
    /// F1: test-only hook — override deployment auth policy for THIS
    /// store instance. `Some(true)` forces auth on, `Some(false)` forces
    /// the insecure no-auth mode, `None` restores env resolution.
    /// Not reachable via any HTTP API.
    pub fn set_auth_enforcement_override(&self, v: Option<bool>) {
        self.auth_enforcement_override.store(
            match v {
                None => 0,
                Some(true) => 1,
                Some(false) => 2,
            },
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Whether HTTP auth is required for this store: explicit per-store
    /// override (tests) wins, otherwise deployment env policy — never
    /// graph ConfigItems.
    pub fn auth_required(&self) -> bool {
        match self
            .auth_enforcement_override
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            1 => true,
            2 => false,
            _ => crate::auth_store::auth_required_by_deployment(),
        }
    }
}

impl GraphStore {
    pub fn open_with_ddos(
        path: &str,
        buffer_pool_bytes: u64,
        ddos_config: DdosConfig,
    ) -> Result<Self> {
        let mut store = Self::open(path, buffer_pool_bytes)?;
        store.ddos_config = Arc::new(ddos_config);
        Ok(store)
    }

    pub fn open(path: &str, buffer_pool_bytes: u64) -> Result<Self> {
        let sysconfig = SystemConfig::default()
            .buffer_pool_size(buffer_pool_bytes)
            .max_num_threads(2)
            .checkpoint_threshold(2 * 1024 * 1024); // 2 MiB: checkpoint aggressively to free buffer pool pages
        let db = Database::new(path, sysconfig).context("failed to open LadybugDB")?;
        info!(
            path,
            buffer_pool_mib = buffer_pool_bytes / 1024 / 1024,
            "LadybugDB opened"
        );
        let (event_tx, _) = broadcast::channel(1024);
        // BN-022: open protected auth storage beside the graph database.
        // Failure to open it fails GraphStore::open — auth must never run
        // against missing protected storage.
        let auth_path = crate::auth_store::AuthStore::path_for_graph(path);
        let auth_store = crate::auth_store::AuthStore::open(&auth_path)
            .with_context(|| format!("failed to open auth store at '{}'", auth_path.display()))?;
        let store = GraphStore {
            db: Arc::new(db),
            event_tx,
            write_lock: Arc::new(Mutex::new(())),
            buffer_pool_bytes,
            correlation_buffer: Arc::new(CorrelationBuffer::new(45)),
            ddos_config: Arc::new(DdosConfig::default()),
            signal_filter: SignalFilter::new(),
            auth_store,
            auth_enforcement_override: std::sync::atomic::AtomicU8::new(0),
            interface_metric_processor: Arc::new(Mutex::new(InterfaceMetricProcessor::default())),
        };

        let t = Instant::now();
        store.init_schema()?;
        info!(
            phase = "schema_init",
            elapsed_ms = t.elapsed().as_millis() as u64,
            "startup"
        );

        let t = Instant::now();
        store.migrate_bgp_session_edges()?;
        info!(
            phase = "bgp_edge_migration",
            elapsed_ms = t.elapsed().as_millis() as u64,
            "startup"
        );

        let t = Instant::now();
        store.backfill_remediation_trust_marks()?;
        info!(
            phase = "backfill",
            elapsed_ms = t.elapsed().as_millis() as u64,
            "startup"
        );

        info!(path, "graph store opened");
        Ok(store)
    }

    /// Subscribe to state-change events broadcast by the graph writer.
    pub fn subscribe_events(&self) -> broadcast::Receiver<BonsaiEvent> {
        self.event_tx.subscribe()
    }

    /// Clone the event sender so other components can publish workspace events
    /// onto the same SSE channel (e.g. CollectorManager for status changes).
    pub fn event_sender(&self) -> broadcast::Sender<BonsaiEvent> {
        self.event_tx.clone()
    }

    /// Configured LadybugDB buffer pool cap in bytes (for memory health reporting).
    pub fn buffer_pool_bytes(&self) -> u64 {
        self.buffer_pool_bytes
    }

    /// Apply the centrally configured typed interface metric bounds at startup.
    /// This intentionally replaces the processor rather than merging live state:
    /// changing continuity/ordering bounds is restart-required configuration.
    pub fn configure_interface_metrics(&self, cfg: &crate::config::TypedInterfaceMetricsConfig) {
        let processor = InterfaceMetricProcessor::new(
            crate::interface_metrics::InterfaceMetricProcessorConfig {
                enabled: cfg.enabled,
                max_series: cfg.max_series,
                max_samples_per_series: cfg.max_samples_per_series,
                max_reorder_ns: cfg.max_reorder_ns,
                max_interval_ns: cfg.max_interval_ns,
                max_baseline_age_ns: cfg.max_baseline_age_ns,
                speed_max_age_ns: cfg.speed_max_age_ns,
                max_duplicate_ids_per_series: cfg.max_duplicate_ids_per_series,
                max_invalid_interval_ids_per_series: cfg.max_invalid_interval_ids_per_series,
                max_pending_eviction_notices: cfg.max_pending_eviction_notices,
                max_retained_bytes: cfg.max_retained_bytes,
            },
        );
        *self
            .interface_metric_processor
            .lock()
            .expect("interface metric processor poisoned") = processor;
    }
}

#[tonic::async_trait]
impl BonsaiStore for GraphStore {
    fn db(&self) -> Arc<Database> {
        Arc::clone(&self.db)
    }

    fn write_lock(&self) -> Arc<std::sync::Mutex<()>> {
        Arc::clone(&self.write_lock)
    }

    fn subscribe_events(&self) -> broadcast::Receiver<BonsaiEvent> {
        self.event_tx.subscribe()
    }

    async fn write(&self, update: TelemetryUpdate) -> Result<()> {
        self.write(update).await
    }

    async fn write_detection(
        &self,
        device_address: String,
        rule_id: String,
        severity: String,
        features_json: String,
        source_types_json: String,
        latency_ns: i64,
        fired_at_ns: i64,
        state_change_event_id: String,
        source_event_ids: Vec<String>,
    ) -> Result<String> {
        self.write_detection(
            device_address,
            rule_id,
            severity,
            features_json,
            source_types_json,
            latency_ns,
            fired_at_ns,
            state_change_event_id,
            source_event_ids,
        )
        .await
    }

    async fn write_remediation(
        &self,
        detection_id: String,
        action: String,
        status: String,
        detail_json: String,
        attempted_at_ns: i64,
        completed_at_ns: i64,
    ) -> Result<String> {
        self.write_remediation(
            detection_id,
            action,
            status,
            detail_json,
            attempted_at_ns,
            completed_at_ns,
        )
        .await
    }

    async fn sync_sites_from_targets(
        &self,
        targets: Vec<crate::config::TargetConfig>,
    ) -> Result<()> {
        self.sync_sites_from_targets(targets).await
    }

    async fn list_sites(&self) -> Result<Vec<SiteRecord>> {
        self.list_sites().await
    }

    async fn upsert_site(&self, site: SiteRecord) -> Result<SiteRecord> {
        self.upsert_site(site).await
    }

    async fn write_subscription_status(&self, status: SubscriptionStatusWrite) -> Result<()> {
        self.write_subscription_status(status).await
    }

    async fn supersede_subscription_statuses_outside_plan(
        &self,
        device_address: &str,
        keep: &std::collections::HashSet<(String, String, String, i64)>,
    ) -> Result<()> {
        self.supersede_subscription_statuses_outside_plan(device_address, keep)
            .await
            .map(|_| ())
    }

    async fn expire_subscription_statuses_on_boot(&self) -> Result<()> {
        self.expire_subscription_statuses_on_boot()
            .await
            .map(|_| ())
    }

    fn publish_event(&self, event: BonsaiEvent) {
        self.publish_event(event)
    }
}

impl GraphStore {
    /// Publish a best-effort event to HTTP/SSE subscribers.
    pub fn publish_event(&self, event: BonsaiEvent) {
        if self.event_tx.send(event).is_err() {
            metrics::counter!("bonsai_broadcast_drops_total").increment(1);
        }
    }

    fn init_schema(&self) -> Result<()> {
        let conn = Connection::new(&self.db).context("schema connection")?;
        ownership::init_schema(&conn)?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS Device(\
                address    STRING,\
                vendor     STRING,\
                hostname   STRING,\
                role       STRING,\
                site       STRING,\
                updated_at TIMESTAMP_NS,\
                PRIMARY KEY (address))",
        )
        .context("create Device table")?;

        // Migration: add role/site to Device table for DBs created before Sprint 2.
        // ALTER TABLE ADD is idempotent in lbug (ignored if column already exists).
        let _ = conn.query("ALTER TABLE Device ADD role STRING DEFAULT ''");
        let _ = conn.query("ALTER TABLE Device ADD site STRING DEFAULT ''");
        // D4-11 T4: BMP Initiation TLV identity columns
        let _ = conn.query("ALTER TABLE Device ADD bmp_sys_name STRING DEFAULT ''");
        let _ = conn.query("ALTER TABLE Device ADD bmp_sys_descr STRING DEFAULT ''");
        let _ = conn.query("ALTER TABLE Device ADD bmp_admin_string STRING DEFAULT ''");
        // Device identity refactor: address is now the bare IP (no port).
        // gnmi_endpoint stores the original host:port used for gNMI collection.
        let _ = conn.query("ALTER TABLE Device ADD gnmi_endpoint STRING DEFAULT ''");

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS Site(\
                id            STRING,\
                name          STRING,\
                parent_id     STRING,\
                kind          STRING,\
                lat           DOUBLE,\
                lon           DOUBLE,\
                metadata_json STRING,\
                updated_at    TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create Site table")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS Interface(\
                id                  STRING,\
                device_address      STRING,\
                name                STRING,\
                oper_status         STRING,\
                in_pkts             INT64,\
                out_pkts            INT64,\
                in_octets           INT64,\
                out_octets          INT64,\
                in_errors           INT64,\
                out_errors          INT64,\
                carrier_transitions INT64,\
                updated_at          TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create Interface table")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS BgpNeighbor(\
                id                      STRING,\
                device_address          STRING,\
                peer_address            STRING,\
                peer_as                 INT64,\
                session_state           STRING,\
                established_transitions INT64,\
                source                  STRING,\
                resolved_device         STRING,\
                resolution_status       STRING,\
                resolution_reason       STRING,\
                updated_at              TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create BgpNeighbor table")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS BfdSession(\
                id                  STRING,\
                device_address      STRING,\
                if_name             STRING,\
                local_discriminator STRING,\
                local_address       STRING,\
                remote_address      STRING,\
                session_state       STRING,\
                updated_at          TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create BfdSession table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_INTERFACE(FROM Device TO Interface)")
            .context("create HAS_INTERFACE rel")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS LOCATED_AT(FROM Device TO Site)")
            .context("create LOCATED_AT rel")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS PARENT_OF(FROM Site TO Site)")
            .context("create PARENT_OF rel")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS PEERS_WITH(FROM Device TO BgpNeighbor)")
            .context("create PEERS_WITH rel")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_BFD_SESSION(FROM Device TO BfdSession)")
            .context("create HAS_BFD_SESSION rel")?;

        // Device-to-Device topology relationships — resolved from protocol peer IPs via
        // the DeviceAddress / EntityIdentity lookup chain. These power the topology UI
        // L3/L2 layer views and path-finding across all routing/switching protocols.
        conn.query(
            "CREATE REL TABLE IF NOT EXISTS BGP_SESSION_WITH(\
                FROM Device TO Device, \
                session_state STRING, \
                peer_as INT64, \
                source STRING, \
                peer_address STRING)",
        )
        .context("create BGP_SESSION_WITH rel")?;

        // BN-016-U1: session-scoped BGP edge identity (peer_address keys
        // each session's edge) and per-session resolution evidence on
        // BgpNeighbor. ALTER TABLE ADD is idempotent in lbug (ignored if
        // the column already exists) — this upgrades pre-existing DBs.
        // A real migration failure must NOT be swallowed: an incomplete
        // schema upgrade would produce an apparently healthy runtime
        // missing the columns the writers rely on.
        alter_add_column(&conn, "BgpNeighbor", "source", "STRING DEFAULT ''")?;
        alter_add_column(&conn, "BgpNeighbor", "resolved_device", "STRING DEFAULT ''")?;
        alter_add_column(
            &conn,
            "BgpNeighbor",
            "resolution_status",
            "STRING DEFAULT ''",
        )?;
        alter_add_column(
            &conn,
            "BgpNeighbor",
            "resolution_reason",
            "STRING DEFAULT ''",
        )?;
        alter_add_column(
            &conn,
            "BgpNeighbor",
            "network_instance",
            "STRING DEFAULT ''",
        )?;
        alter_add_column(&conn, "BgpNeighbor", "peer_type", "INT64 DEFAULT -1")?;
        alter_add_column(
            &conn,
            "BgpNeighbor",
            "last_transition_at",
            "INT64 DEFAULT 0",
        )?;
        alter_add_column(
            &conn,
            "BgpNeighbor",
            "evidence_received_at",
            "INT64 DEFAULT 0",
        )?;
        alter_add_column(
            &conn,
            "BgpNeighbor",
            "route_distinguisher",
            "STRING DEFAULT ''",
        )?;
        alter_add_column(
            &conn,
            "BGP_SESSION_WITH",
            "peer_address",
            "STRING DEFAULT ''",
        )?;
        alter_add_column(&conn, "BGP_SESSION_WITH", "session_id", "STRING DEFAULT ''")?;
        alter_add_column(&conn, "BGP_SESSION_WITH", "peer_type", "INT64 DEFAULT -1")?;
        alter_add_column(
            &conn,
            "BGP_SESSION_WITH",
            "route_distinguisher",
            "STRING DEFAULT ''",
        )?;
        alter_add_column(
            &conn,
            "BGP_SESSION_WITH",
            "network_instance",
            "STRING DEFAULT ''",
        )?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS BFD_PEER_WITH(\
                FROM Device TO Device, \
                session_state STRING, \
                source STRING)",
        )
        .context("create BFD_PEER_WITH rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS LLDP_NEIGHBOR(\
                FROM Device TO Device, \
                local_if STRING, \
                remote_if STRING, \
                source STRING)",
        )
        .context("create LLDP_NEIGHBOR rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS ISIS_NEIGHBOR_WITH(\
                FROM Device TO Device, \
                adjacency_state STRING, \
                if_name STRING, \
                source STRING)",
        )
        .context("create ISIS_NEIGHBOR_WITH rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS MONITORS_BGP_ROUTER(\
                FROM Device TO Device, \
                source STRING)",
        )
        .context("create MONITORS_BGP_ROUTER rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS IsisAdjacency(\
                id               STRING,\
                device_address   STRING,\
                system_id        STRING,\
                if_name          STRING,\
                neighbor_id      STRING,\
                adjacency_state  STRING,\
                source_type      STRING,\
                updated_at       TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create IsisAdjacency table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HAS_ISIS_ADJACENCY(FROM Device TO IsisAdjacency)",
        )
        .context("create HAS_ISIS_ADJACENCY rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS LldpNeighbor(\
                id             STRING,\
                device_address STRING,\
                local_if       STRING,\
                neighbor_id    STRING,\
                neighbor_key   STRING,\
                lifecycle      STRING,\
                withdrawn_at   TIMESTAMP_NS,\
                chassis_id     STRING,\
                system_name    STRING,\
                port_id        STRING,\
                updated_at     TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create LldpNeighbor table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_LLDP_NEIGHBOR(FROM Device TO LldpNeighbor)")
            .context("create HAS_LLDP_NEIGHBOR rel")?;
        alter_add_column(&conn, "LldpNeighbor", "neighbor_key", "STRING DEFAULT ''")?;
        alter_add_column(
            &conn,
            "LldpNeighbor",
            "lifecycle",
            "STRING DEFAULT 'active'",
        )?;
        alter_add_column(&conn, "LldpNeighbor", "withdrawn_at", "TIMESTAMP_NS")?;
        for (column, definition) in [
            ("identity_scope", "STRING DEFAULT ''"),
            ("network_namespace", "STRING DEFAULT ''"),
            ("source_occurrence_id", "STRING DEFAULT ''"),
            ("acquisition_stream", "STRING DEFAULT ''"),
            ("chassis_id_subtype", "STRING DEFAULT 'unknown'"),
            ("port_id_subtype", "STRING DEFAULT 'unknown'"),
            ("protocol_identity", "STRING DEFAULT ''"),
            ("identity_uncertainty", "STRING DEFAULT ''"),
            ("source_session_id", "STRING DEFAULT ''"),
            ("source_plan_id", "STRING DEFAULT ''"),
            ("collector_id", "STRING DEFAULT ''"),
            (
                "ordering_contract",
                "STRING DEFAULT 'legacy_timestamp_only'",
            ),
            ("ordering_state", "STRING DEFAULT 'ordered'"),
            ("ordering_detail", "STRING DEFAULT ''"),
            ("population_entries_encountered", "INT64 DEFAULT -1"),
            ("population_entries_accepted", "INT64 DEFAULT -1"),
            ("population_exact_duplicates", "INT64 DEFAULT -1"),
            ("population_conflicting_entries", "INT64 DEFAULT -1"),
            ("population_malformed_entries", "INT64 DEFAULT -1"),
            ("population_entries_omitted", "INT64 DEFAULT -1"),
            ("observed_at", "TIMESTAMP_NS"),
            ("lifecycle_changed_at", "TIMESTAMP_NS"),
        ] {
            alter_add_column(&conn, "LldpNeighbor", column, definition)?;
        }
        alter_add_column(&conn, "LLDP_NEIGHBOR", "neighbor_id", "STRING DEFAULT ''")?;
        alter_add_column(&conn, "LLDP_NEIGHBOR", "neighbor_key", "STRING DEFAULT ''")?;
        alter_add_column(&conn, "LLDP_NEIGHBOR", "evidence_id", "STRING DEFAULT ''")?;
        alter_add_column(
            &conn,
            "LLDP_NEIGHBOR",
            "lifecycle",
            "STRING DEFAULT 'active'",
        )?;

        // EntityIdentity: canonical identity record linking a device's hostname,
        // chassis-id, and management IP. Prevents duplicate Device nodes when the
        // same physical device is seen via gNMI (by IP) and LLDP (by chassis-id).
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS EntityIdentity(\
                id         STRING,\
                hostname   STRING,\
                chassis_id STRING,\
                mgmt_ip    STRING,\
                source     STRING,\
                updated_at TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create EntityIdentity table")?;
        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_IDENTITY(FROM Device TO EntityIdentity)")
            .context("create HAS_IDENTITY rel")?;

        // DeviceAddress: one node per IP/hostname known for a physical device.
        // A device may have a loopback (used for gNMI), a management IP (syslog/SNMP
        // source), and secondary data-plane IPs. All resolve back to the same Device.
        // Source: "gnmi" (primary), "extra_ip" (from TargetConfig.extra_ips or CLI),
        //         "bmp_peer" (BMP TCP source IP), "lldp" (LLDP mgmt-addr TLV),
        //         "netflow" (exporter IP), "sflow", "snmp", "syslog_peer".
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS DeviceAddress(\
                ip         STRING,\
                source     STRING,\
                updated_at TIMESTAMP_NS,\
                PRIMARY KEY (ip))",
        )
        .context("create DeviceAddress table")?;
        conn.query("CREATE REL TABLE IF NOT EXISTS KNOWN_ADDRESS_OF(FROM DeviceAddress TO Device)")
            .context("create KNOWN_ADDRESS_OF rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS StateChangeEvent(\
                id             STRING,\
                device_address STRING,\
                event_type     STRING,\
                detail         STRING,\
                source_type    STRING,\
                occurred_at    TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create StateChangeEvent table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS REPORTED_BY(FROM Device TO StateChangeEvent)")
            .context("create REPORTED_BY rel")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS CONNECTED_TO(FROM Interface TO Interface)")
            .context("create CONNECTED_TO rel")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS MGMT_LINK(FROM Interface TO Interface)")
            .context("create MGMT_LINK rel")?;
        for table in ["CONNECTED_TO", "MGMT_LINK"] {
            alter_add_column(&conn, table, "projection_owner", "STRING DEFAULT ''")?;
            alter_add_column(&conn, table, "lldp_supporting_ids", "STRING DEFAULT ''")?;
        }

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS DetectionEvent(\
                id             STRING,\
                device_address STRING,\
                rule_id        STRING,\
                severity       STRING,\
                features_json  STRING,\
                source_types   STRING,\
                latency_ns     INT64,\
                fired_at       TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create DetectionEvent table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS TRIGGERED(FROM Device TO DetectionEvent)")
            .context("create TRIGGERED rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS Remediation(\
                id             STRING,\
                detection_id   STRING,\
                action         STRING,\
                status         STRING,\
                detail_json    STRING,\
                attempted_at   TIMESTAMP_NS,\
                completed_at   TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create Remediation table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS RESOLVES(FROM Remediation TO DetectionEvent)")
            .context("create RESOLVES rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS RemediationTrustMark(\
                remediation_id STRING,\
                trustworthy    INT64,\
                reason         STRING,\
                decided_at     TIMESTAMP_NS,\
                PRIMARY KEY (remediation_id))",
        )
        .context("create RemediationTrustMark table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS TRUST_MARKS(FROM RemediationTrustMark TO Remediation)",
        )
        .context("create TRUST_MARKS rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS TRIGGERED_BY(FROM DetectionEvent TO StateChangeEvent)",
        )
        .context("create TRIGGERED_BY rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS SubscriptionStatus(\
                id                 STRING,\
                device_address     STRING,\
                path               STRING,\
                origin             STRING,\
                mode               STRING,\
                sample_interval_ns INT64,\
                status             STRING,\
                first_observed_at  TIMESTAMP_NS,\
                last_observed_at   TIMESTAMP_NS,\
                updated_at         TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create SubscriptionStatus table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HAS_SUBSCRIPTION_STATUS(FROM Device TO SubscriptionStatus)",
        )
        .context("create HAS_SUBSCRIPTION_STATUS rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS Environment(\
                id            STRING,\
                name          STRING,\
                archetype     STRING,\
                created_at    TIMESTAMP_NS,\
                metadata_json STRING,\
                PRIMARY KEY (id))",
        )
        .context("create Environment table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS BELONGS_TO_ENVIRONMENT(FROM Site TO Environment)",
        )
        .context("create BELONGS_TO_ENVIRONMENT rel")?;

        // ── Enrichment schema ─────────────────────────────────────────────────

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS EnrichmentProperty(\
                id           STRING,\
                device_address STRING,\
                key          STRING,\
                value        STRING,\
                source_name  STRING,\
                updated_at   TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create EnrichmentProperty table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HAS_ENRICHMENT_PROPERTY(FROM Device TO EnrichmentProperty)",
        )
        .context("create HAS_ENRICHMENT_PROPERTY rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS VLAN(\
                id           STRING,\
                vid          INT64,\
                name         STRING,\
                source_name  STRING,\
                updated_at   TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create VLAN table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS ACCESS_VLAN(FROM Interface TO VLAN)")
            .context("create ACCESS_VLAN rel")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS TRUNK_VLAN(FROM Interface TO VLAN)")
            .context("create TRUNK_VLAN rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS Prefix(\
                id           STRING,\
                cidr         STRING,\
                prefix_role  STRING,\
                descr        STRING,\
                source_name  STRING,\
                updated_at   TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create Prefix table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_PREFIX(FROM Device TO Prefix)")
            .context("create HAS_PREFIX rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS ConfigSnapshot(\
                id                 STRING,\
                device_address     STRING,\
                source             STRING,\
                trigger            STRING,\
                reason             STRING,\
                requested_at       TIMESTAMP_NS,\
                snapshot_hash      STRING,\
                stored_path        STRING,\
                bytes_len          INT64,\
                captured_at        TIMESTAMP_NS,\
                summary            STRING,\
                changed            BOOL,\
                PRIMARY KEY (id))",
        )
        .context("create ConfigSnapshot table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HAS_CONFIG_SNAPSHOT(FROM Device TO ConfigSnapshot)",
        )
        .context("create HAS_CONFIG_SNAPSHOT rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS ConfigChange(\
                id                   STRING,\
                device_address       STRING,\
                source               STRING,\
                trigger              STRING,\
                previous_snapshot_id STRING,\
                current_snapshot_id  STRING,\
                previous_hash        STRING,\
                current_hash         STRING,\
                summary              STRING,\
                added_lines          INT64,\
                removed_lines        INT64,\
                changed_at           TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create ConfigChange table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_CONFIG_CHANGE(FROM Device TO ConfigChange)")
            .context("create HAS_CONFIG_CHANGE rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS PropertyProvenance(\
                id           STRING,\
                owner_kind   STRING,\
                owner_id     STRING,\
                source       STRING,\
                parser       STRING,\
                confidence   STRING,\
                captured_at  TIMESTAMP_NS,\
                details_json STRING,\
                PRIMARY KEY (id))",
        )
        .context("create PropertyProvenance table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS CONFIG_SNAPSHOT_PROVENANCE(FROM ConfigSnapshot TO PropertyProvenance)",
        )
        .context("create CONFIG_SNAPSHOT_PROVENANCE rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS CONFIG_CHANGE_PROVENANCE(FROM ConfigChange TO PropertyProvenance)",
        )
        .context("create CONFIG_CHANGE_PROVENANCE rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS ENRICHMENT_PROPERTY_PROVENANCE(FROM EnrichmentProperty TO PropertyProvenance)",
        )
        .context("create ENRICHMENT_PROPERTY_PROVENANCE rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS GnmiReadiness(\
                id                  STRING,\
                device_address      STRING,\
                service_status      STRING,\
                tls_status          STRING,\
                encoding_support    STRING,\
                models_advertised   STRING,\
                known_issues        STRING,\
                blockers            STRING,\
                recommended_actions STRING,\
                checked_at          TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create GnmiReadiness table")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS StreamingReadiness(\
                id                         STRING,\
                device_address             STRING,\
                vendor                     STRING,\
                role                       STRING,\
                protocols_json             STRING,\
                recommended_protocols_json STRING,\
                checked_at                 TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create StreamingReadiness table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HAS_STREAMING_READINESS(FROM Device TO StreamingReadiness)",
        )
        .context("create HAS_STREAMING_READINESS rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS BmpSession(\
                id                STRING,\
                device_address    STRING,\
                router_address    STRING,\
                peer_address      STRING,\
                peer_as           INT64,\
                peer_bgp_id       STRING,\
                session_state     STRING,\
                last_message_type STRING,\
                updated_at        TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create BmpSession table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_BMP_SESSION(FROM Device TO BmpSession)")
            .context("create HAS_BMP_SESSION rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS BgpRibEntry(\
                id               STRING,\
                device_address   STRING,\
                peer_address     STRING,\
                rib_type         STRING,\
                afi_safi         STRING,\
                prefix           STRING,\
                prefix_len       INT64,\
                action           STRING,\
                next_hop         STRING,\
                as_path_json     STRING,\
                communities_json STRING,\
                med              INT64,\
                local_pref       INT64,\
                updated_at       TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create BgpRibEntry table")?;

        // Migration: BMP route-monitoring writes now persist rib_type. Older DBs
        // need the column added in place so startup can continue using the same graph.
        let _ = conn.query("ALTER TABLE BgpRibEntry ADD rib_type STRING DEFAULT ''");

        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_RIB_ENTRY(FROM Device TO BgpRibEntry)")
            .context("create HAS_RIB_ENTRY rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS BgpLsNode(\
                id            STRING,\
                device_address STRING,\
                router_id     STRING,\
                protocol      STRING,\
                asn           INT64,\
                name          STRING,\
                sr_node_sid   INT64,\
                updated_at    TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create BgpLsNode table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_BGPLS_NODE(FROM Device TO BgpLsNode)")
            .context("create HAS_BGPLS_NODE rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS BgpLsLink(\
                id                         STRING,\
                device_address             STRING,\
                local_router_id            STRING,\
                remote_router_id           STRING,\
                protocol                   STRING,\
                local_interface            STRING,\
                remote_interface           STRING,\
                igp_metric                 INT64,\
                te_metric                  INT64,\
                unreserved_bandwidth_bps   INT64,\
                admin_groups_json          STRING,\
                srlgs_json                 STRING,\
                updated_at                 TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create BgpLsLink table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_BGPLS_LINK(FROM Device TO BgpLsLink)")
            .context("create HAS_BGPLS_LINK rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS SrPolicy(\
                id            STRING,\
                device_address STRING,\
                name          STRING,\
                endpoint      STRING,\
                color         INT64,\
                preference    INT64,\
                binding_sid   INT64,\
                status        STRING,\
                updated_at    TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create SrPolicy table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_SR_POLICY(FROM Device TO SrPolicy)")
            .context("create HAS_SR_POLICY rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HAS_GNMI_READINESS(FROM Device TO GnmiReadiness)",
        )
        .context("create HAS_GNMI_READINESS rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS Application(\
                id           STRING,\
                name         STRING,\
                criticality  STRING,\
                owner_group  STRING,\
                source_name  STRING,\
                updated_at   TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create Application table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS RUNS_SERVICE(FROM Device TO Application)")
            .context("create RUNS_SERVICE rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS CARRIES_APPLICATION(FROM Device TO Application)",
        )
        .context("create CARRIES_APPLICATION rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS Incident(\
                id               STRING,\
                snow_sys_id      STRING,\
                state            STRING,\
                assignment_group STRING,\
                opened_at_ns     INT64,\
                detection_id     STRING,\
                updated_at       TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create Incident table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_INCIDENT(FROM DetectionEvent TO Incident)")
            .context("create HAS_INCIDENT rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS RemediationProposal(\
                id                  STRING,\
                detection_id        STRING,\
                playbook_id         STRING,\
                trust_key           STRING,\
                status              STRING,\
                operator_note       STRING,\
                steps_json          STRING,\
                rollback_steps_json STRING,\
                proposed_at         TIMESTAMP_NS,\
                decided_at          TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create RemediationProposal table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HAS_PROPOSAL(FROM DetectionEvent TO RemediationProposal)",
        )
        .context("create HAS_PROPOSAL rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS MigrationMarker(\
                id         STRING,\
                applied_at TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create MigrationMarker table")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS SavedQuery(\
                id                STRING,\
                name              STRING,\
                description       STRING,\
                cypher            STRING,\
                created_at        TIMESTAMP_NS,\
                last_run_at       TIMESTAMP_NS,\
                last_result_count INT64,\
                PRIMARY KEY (id))",
        )
        .context("create SavedQuery table")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS Investigation(\
                id              STRING,\
                detection_id    STRING,\
                device_address  STRING,\
                trigger         STRING,\
                status          STRING,\
                summary         STRING,\
                proposal_json   STRING,\
                tokens_used     INT64,\
                cost_usd        DOUBLE,\
                started_at      TIMESTAMP_NS,\
                completed_at    TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create Investigation table")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS AgentToolCall(\
                id               STRING,\
                investigation_id STRING,\
                tool_name        STRING,\
                input_json       STRING,\
                output_json      STRING,\
                called_at        TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create AgentToolCall table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HAS_TOOL_CALL(\
                FROM Investigation TO AgentToolCall)",
        )
        .context("create HAS_TOOL_CALL rel table")?;

        // D4-8 T2: Operator feedback on investigation results (thumbs up/down + comment).
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS InvestigationFeedback(\
                id                STRING,\
                investigation_id  STRING,\
                rating            STRING,\
                comment           STRING,\
                operator          STRING,\
                created_at        TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create InvestigationFeedback table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HAS_FEEDBACK(\
                FROM Investigation TO InvestigationFeedback)",
        )
        .context("create HAS_FEEDBACK rel table")?;

        // id = "{device_address}:{version}" to allow one embedding per (device, schema version).
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS DeviceEmbedding(\
                id             STRING,\
                device_address STRING,\
                version        STRING,\
                algorithm      STRING,\
                dimension      INT64,\
                vector_json    STRING,\
                computed_at    TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create DeviceEmbedding table")?;

        // ── GnnScore (D3-9 T3/T4) ────────────────────────────────────────────
        // One row per device per inference run. In calibration mode scores are
        // stored here but do NOT produce DetectionEvents. In production mode,
        // scores above [gnn] threshold produce a DetectionEvent (rule_id=gnn_anomaly).
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS GnnScore(\
                id             STRING,\
                device_address STRING,\
                score          DOUBLE,\
                threshold      DOUBLE,\
                inference_mode STRING,\
                model_version  STRING,\
                fired_detection BOOLEAN,\
                scored_at      TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create GnnScore table")?;

        // ── Location hierarchy (D3-4 / graph-strategy) ───────────────────────
        // Rack already written by common::upsert_rack; create table here so the
        // schema is self-contained regardless of whether the enricher has run.
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS Rack(\
                id         STRING,\
                name       STRING,\
                site       STRING,\
                row_id     STRING,\
                metadata   STRING,\
                updated_at TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create Rack table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS RACK_MEMBER(FROM Device TO Rack)")
            .context("create RACK_MEMBER rel")?;
        conn.query("CREATE REL TABLE IF NOT EXISTS RACK_IN_SITE(FROM Rack TO Site)")
            .context("create RACK_IN_SITE rel")?;

        // Location is the sub-site layer: AZ, pod, building, floor, room.
        // kind carries the semantic ("az" | "pod" | "building" | "floor" | "room" | "other").
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS Location(\
                id         STRING,\
                name       STRING,\
                kind       STRING,\
                site_id    STRING,\
                source     STRING,\
                updated_at TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create Location table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS IN_LOCATION(FROM Device TO Location)")
            .context("create IN_LOCATION rel")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS IN_SITE(FROM Location TO Site)")
            .context("create IN_SITE rel")?;

        // CMDB parent/child hierarchy edges (ServiceNow CMDB integration)
        conn.query(
            "CREATE REL TABLE IF NOT EXISTS CMDB_PARENT_OF(\
                FROM Device TO Device, \
                rel_type    STRING, \
                source_name STRING, \
                updated_at  TIMESTAMP_NS)",
        )
        .context("create CMDB_PARENT_OF (Device→Device) rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS LOC_PARENT_OF(\
                FROM Location TO Location, \
                source_name STRING, \
                updated_at  TIMESTAMP_NS)",
        )
        .context("create LOC_PARENT_OF (Location→Location) rel")?;

        // Migration: add if_index + discards to Interface for sFlow counter writes.
        let _ = conn.query("ALTER TABLE Interface ADD if_index INT64 DEFAULT 0");
        let _ = conn.query("ALTER TABLE Interface ADD in_discards INT64 DEFAULT 0");
        let _ = conn.query("ALTER TABLE Interface ADD out_discards INT64 DEFAULT 0");
        // OI-1/OI-2: projection fencing position for durably received critical
        // interface observations. Empty/zero means projected by legacy telemetry
        // before source-position metadata existed.
        alter_add_column(&conn, "Interface", "observation_epoch", "STRING DEFAULT ''")?;
        alter_add_column(
            &conn,
            "Interface",
            "observation_sequence",
            "INT64 DEFAULT 0",
        )?;
        alter_add_column(&conn, "Interface", "observation_id", "STRING DEFAULT ''")?;
        alter_add_column(&conn, "Interface", "device_identity", "STRING DEFAULT ''")?;
        alter_add_column(&conn, "Interface", "observation_scope", "STRING DEFAULT ''")?;
        // Authority-qualified execution rank. These are schema columns (not
        // dynamic per-node optional properties) so a legacy graph is migrated
        // explicitly: all-zero values mean pre-authority/unpositioned evidence,
        // while partially populated non-zero metadata is invalid and fails closed.
        alter_add_column(&conn, "Interface", "authority_epoch", "INT64 DEFAULT 0")?;
        alter_add_column(&conn, "Interface", "authority_instance", "INT64 DEFAULT 0")?;
        alter_add_column(
            &conn,
            "Interface",
            "collector_session_generation",
            "INT64 DEFAULT 0",
        )?;
        alter_add_column(
            &conn,
            "Interface",
            "execution_generation",
            "INT64 DEFAULT 0",
        )?;
        // Distinguish a migrated pre-authority row from a row whose authority
        // fence was deliberately established. Zero may be a meaningful legacy
        // compatibility value in other parts of the assignment protocol, so
        // zero-valued ranks alone are not sufficient evidence of migration.
        alter_add_column(
            &conn,
            "Interface",
            "projection_authority_state",
            "STRING DEFAULT 'legacy'",
        )?;
        // OI-3: versioned typed metric evidence. Exact unsigned integers and
        // event-time/interval qualification live in this JSON document so a
        // legacy INT64 counter property can never fabricate an unrepresentable
        // u64 value. Individual metric timestamps inside the document are the
        // metric freshness authority; the legacy shared updated_at is not.
        alter_add_column(
            &conn,
            "Interface",
            "typed_interface_metrics_json",
            "STRING DEFAULT ''",
        )?;

        // Migration: add full_address to Location for ServiceNow enrichment.
        let _ = conn.query("ALTER TABLE Location ADD full_address STRING DEFAULT ''");
        let _ = conn.query("ALTER TABLE Location ADD source_name STRING DEFAULT ''");

        // Migration: add id column to Rack if created by an older upsert_rack that
        // used name as PK only. Silently ignored on fresh DBs.
        let _ = conn.query("ALTER TABLE Rack ADD id STRING DEFAULT ''");

        // ── AppFlow (D3-11 / streaming audit) ────────────────────────────────
        // Represents a network flow record exported by a network device.
        // exporter_address = the router/switch that sent the NetFlow/IPFIX packet.
        // src_address / dst_address = endpoints of the observed traffic.
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS AppFlow(\
                id                STRING,\
                exporter_address  STRING,\
                src_address       STRING,\
                dst_address       STRING,\
                dst_port          INT64,\
                src_port          INT64 DEFAULT 0,\
                protocol          STRING,\
                bytes_per_sec     DOUBLE,\
                packets_per_sec   DOUBLE,\
                updated_at        TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create AppFlow table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS CARRIES_FLOW(FROM Device TO AppFlow)")
            .context("create CARRIES_FLOW rel")?;

        // ── HostEndpoint (D3-11 / D14) ───────────────────────────────────────
        // Represents a non-network-device endpoint: server, AP client, phone,
        // CPE, IoT, printer. Always optional — absence is valid for SP deploys.
        // id = primary IP address of the endpoint.
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS HostEndpoint(\
                id         STRING,\
                ip         STRING,\
                kind       STRING,\
                hostname   STRING,\
                mac        STRING,\
                vendor     STRING,\
                rack_id    STRING,\
                site_id    STRING,\
                source     STRING,\
                updated_at TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create HostEndpoint table")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS CONNECTED_TO(FROM HostEndpoint TO Interface)")
            .context("create CONNECTED_TO rel")?;
        // CONNECTED_TO is normally created first as Interface→Interface. Kuzu
        // relationship tables require every node-table pair to be declared;
        // CREATE ... IF NOT EXISTS does not add this later pair to an existing
        // table. Add it explicitly so the HostEndpoint fallback does not fail
        // inside the transaction and roll back otherwise valid LLDP evidence.
        conn.query("ALTER TABLE CONNECTED_TO ADD IF NOT EXISTS FROM HostEndpoint TO Interface")
            .context("add HostEndpoint CONNECTED_TO node pair")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS SRC_HOST(FROM AppFlow TO HostEndpoint)")
            .context("create SRC_HOST rel")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS DST_HOST(FROM AppFlow TO HostEndpoint)")
            .context("create DST_HOST rel")?;

        // RUNS_SERVICE extended: HostEndpoint → Application (OTLP spans from servers).
        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HOST_RUNS_SERVICE(FROM HostEndpoint TO Application)",
        )
        .context("create HOST_RUNS_SERVICE rel")?;

        // Migration: add exporter_address to AppFlow if upgrading from a DB
        // created before D3-11. Silently ignored on fresh installs.
        let _ = conn.query("ALTER TABLE AppFlow ADD exporter_address STRING DEFAULT ''");

        // ── D4-11 T2: BmpSession stats columns ───────────────────────────────
        let _ = conn.query("ALTER TABLE BmpSession ADD adj_rib_in_routes INT64 DEFAULT 0");
        let _ = conn.query("ALTER TABLE BmpSession ADD loc_rib_routes INT64 DEFAULT 0");
        let _ = conn.query("ALTER TABLE BmpSession ADD prefixes_rejected INT64 DEFAULT 0");
        let _ = conn.query("ALTER TABLE BmpSession ADD updates_invalid INT64 DEFAULT 0");
        let _ = conn.query("ALTER TABLE BmpSession ADD stats_updated_at TIMESTAMP_NS DEFAULT timestamp_ns('1970-01-01')");

        // ── D4-10 T2: Application metric columns (OTLP /v1/metrics) ──────────
        // D4-10 T3: APP_IMPACTED_BY_NETWORK edge — OTLP + network event correlation
        conn.query("CREATE REL TABLE IF NOT EXISTS APP_IMPACTED_BY_NETWORK(FROM Application TO DetectionEvent)")
            .context("create APP_IMPACTED_BY_NETWORK rel")?;
        let _ = conn.query("ALTER TABLE Application ADD source STRING DEFAULT ''");
        let _ = conn.query("ALTER TABLE Application ADD cpu_pct DOUBLE DEFAULT 0.0");
        let _ = conn.query("ALTER TABLE Application ADD memory_mb DOUBLE DEFAULT 0.0");
        let _ = conn.query("ALTER TABLE Application ADD req_per_sec DOUBLE DEFAULT 0.0");
        let _ = conn.query("ALTER TABLE Application ADD error_rate DOUBLE DEFAULT 0.0");
        let _ = conn.query("ALTER TABLE Application ADD metric_json STRING DEFAULT ''");

        // ── OpticalChannel (D3-8 T5) ─────────────────────────────────────────
        // One row per DWDM/coherent optical channel on a transponder or router
        // line-card. Populated by gNMI (openconfig-terminal-device) or SNMP.
        // tx_power_dbm / rx_power_dbm in dBm; snr_db in dB; frequency_ghz in GHz.
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS OpticalChannel(\
                id              STRING,\
                device_address  STRING,\
                channel_name    STRING,\
                operational_mode STRING,\
                frequency_ghz   DOUBLE,\
                tx_power_dbm    DOUBLE,\
                rx_power_dbm    DOUBLE,\
                snr_db          DOUBLE,\
                ber             DOUBLE,\
                admin_state     STRING,\
                oper_state      STRING,\
                updated_at      TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create OpticalChannel table")?;
        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HAS_OPTICAL_CHANNEL(FROM Device TO OpticalChannel)",
        )
        .context("create HAS_OPTICAL_CHANNEL rel")?;

        // ── PowerUnit (D3-8 T6) ───────────────────────────────────────────────
        // PDU / UPS / PSU visible via SNMP. One row per physical power unit.
        // outlet_count: total outlets; outlet_active: outlets currently carrying load.
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS PowerUnit(\
                id             STRING,\
                device_address STRING,\
                name           STRING,\
                kind           STRING,\
                outlet_count   INT64,\
                outlet_active  INT64,\
                load_watts     DOUBLE,\
                input_voltage  DOUBLE,\
                status         STRING,\
                updated_at     TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create PowerUnit table")?;
        conn.query("CREATE REL TABLE IF NOT EXISTS POWERED_BY(FROM Device TO PowerUnit)")
            .context("create POWERED_BY rel")?;
        conn.query("CREATE REL TABLE IF NOT EXISTS RACK_POWERED_BY(FROM Rack TO PowerUnit)")
            .context("create RACK_POWERED_BY rel")?;

        // ── Environmental telemetry (D4-20 T1) ────────────────────────────────
        // SensorReading: temperature, voltage, power, current, fan speed from
        // gNMI platform/chassis paths or SNMP environmental MIBs.
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS SensorReading(\
                id                  STRING,\
                device_address      STRING,\
                component_name      STRING,\
                sensor_type         STRING,\
                value               DOUBLE,\
                unit                STRING,\
                threshold_warning   DOUBLE,\
                threshold_critical  DOUBLE,\
                updated_at          TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create SensorReading table")?;
        conn.query("CREATE REL TABLE IF NOT EXISTS REPORTED_BY(FROM SensorReading TO Device)")
            .context("create REPORTED_BY rel")?;

        // OpticsTelemetry: per-interface Rx/Tx power, temperature, bias for
        // pluggable transceivers (SFP/QSFP). Distinct from OpticalChannel which
        // models coherent DWDM channels on line-cards.
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS OpticsTelemetry(\
                id              STRING,\
                device_address  STRING,\
                interface_name  STRING,\
                rx_power_dbm    DOUBLE,\
                tx_power_dbm    DOUBLE,\
                wavelength_nm   DOUBLE,\
                temperature_c   DOUBLE,\
                bias_current_ma DOUBLE,\
                updated_at      TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create OpticsTelemetry table")?;
        conn.query("CREATE REL TABLE IF NOT EXISTS OPTICS_ON(FROM OpticsTelemetry TO Interface)")
            .context("create OPTICS_ON rel")?;

        // ── Change Management (ServiceNow CHG / AAP / manual) ────────────────
        // ChangeRequest represents a planned or in-progress change ticket.
        // source: "servicenow" | "aap" | "ansible_tower" | "manual" | "webhook"
        // state: "new" | "scheduled" | "implement" | "review" | "closed" | "cancelled"
        // change_type: "standard" | "normal" | "emergency"
        // risk: "high" | "moderate" | "low" | "none"
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS ChangeRequest(\
                id                  STRING,\
                number              STRING,\
                source              STRING,\
                snow_sys_id         STRING,\
                short_description   STRING,\
                state               STRING,\
                change_type         STRING,\
                risk                STRING,\
                assigned_to         STRING,\
                assignment_group    STRING,\
                affected_cis_json   STRING,\
                planned_start_ns    INT64,\
                planned_end_ns      INT64,\
                actual_start_ns     INT64,\
                actual_end_ns       INT64,\
                correlation_id      STRING,\
                external_ref        STRING,\
                updated_at          TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create ChangeRequest table")?;

        // Device affected by a planned change.
        conn.query(
            "CREATE REL TABLE IF NOT EXISTS AFFECTED_BY_CHANGE(\
                FROM Device TO ChangeRequest, \
                role STRING, \
                updated_at TIMESTAMP_NS)",
        )
        .context("create AFFECTED_BY_CHANGE rel")?;

        // ConfigChange or DetectionEvent that occurred during an active change window.
        conn.query(
            "CREATE REL TABLE IF NOT EXISTS CHANGE_CAUSED_CONFIG(\
                FROM ConfigChange TO ChangeRequest)",
        )
        .context("create CHANGE_CAUSED_CONFIG rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS CHANGE_CAUSED_DETECTION(\
                FROM DetectionEvent TO ChangeRequest)",
        )
        .context("create CHANGE_CAUSED_DETECTION rel")?;

        // Incident linked to the authorising change ticket.
        conn.query(
            "CREATE REL TABLE IF NOT EXISTS RELATED_TO_CHANGE(\
                FROM Incident TO ChangeRequest)",
        )
        .context("create RELATED_TO_CHANGE rel")?;

        // ── ShunRule (D4-2 T1) ───────────────────────────────────────────────
        // Syslog shunning rules stored in graph for persistence + auditability.
        // scope_type: "device" | "global"
        // match_type: "substring" | "regex" | "fact_type"
        // action: "drop" | "rate_limit"
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS ShunRule(\
                id                STRING,\
                scope_type        STRING,\
                scope_value       STRING,\
                match_type        STRING,\
                match_value       STRING,\
                action            STRING,\
                rate_limit_per_min INT64,\
                expires_at_ns     INT64,\
                created_by        STRING,\
                created_at_ns     INT64,\
                enabled           BOOLEAN,\
                PRIMARY KEY (id))",
        )
        .context("create ShunRule table")?;

        // ── ComputeNode (D4-5 T3) ────────────────────────────────────────────
        // Represents a server, VM, or container node discovered via sFlow
        // counter samples or explicit provisioning (IPAM/CMDB enrichment).
        // kind: "server" | "vm" | "container" | "bare_metal" | "unknown"
        // source: "sflow" | "netbox" | "manual"
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS ComputeNode(\
                id              STRING,\
                ip              STRING,\
                hostname        STRING,\
                kind            STRING,\
                os              STRING,\
                vcpus           INT64,\
                memory_mb       INT64,\
                source          STRING,\
                rack_id         STRING,\
                site_id         STRING,\
                updated_at      TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create ComputeNode table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS COMPUTE_CONNECTED_TO(\
                FROM ComputeNode TO Interface, \
                link_speed_mbps INT64, \
                updated_at TIMESTAMP_NS)",
        )
        .context("create COMPUTE_CONNECTED_TO rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS CARRIES_COMPUTE(\
                FROM Device TO ComputeNode, \
                source  STRING, \
                updated_at TIMESTAMP_NS)",
        )
        .context("create CARRIES_COMPUTE rel")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS FLOW_SRC_COMPUTE(FROM AppFlow TO ComputeNode)")
            .context("create FLOW_SRC_COMPUTE rel")?;

        conn.query("CREATE REL TABLE IF NOT EXISTS FLOW_DST_COMPUTE(FROM AppFlow TO ComputeNode)")
            .context("create FLOW_DST_COMPUTE rel")?;

        // ── D4-7 T1: ConfigItem table (all YAML config classes, DB-backed) ──────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS ConfigItem(\
                id             STRING,\
                config_class   STRING,\
                vendor         STRING,\
                name           STRING,\
                version        STRING,\
                content_json   STRING,\
                enabled        BOOLEAN,\
                created_at     TIMESTAMP_NS,\
                updated_at     TIMESTAMP_NS,\
                created_by     STRING,\
                PRIMARY KEY (id))",
        )
        .context("create ConfigItem table")?;

        // ── RedundancyGroup (D4-12 T1) ───────────────────────────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS RedundancyGroup(\
                id              STRING,\
                name            STRING,\
                kind            STRING,\
                protocol        STRING,\
                site_id         STRING,\
                status          STRING,\
                member_count    INT32,\
                active_count    INT32,\
                source          STRING,\
                discovered_at   TIMESTAMP_NS,\
                updated_at      TIMESTAMP_NS,\
                PRIMARY KEY (id))",
        )
        .context("create RedundancyGroup table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS MEMBER_OF(\
                FROM Device TO RedundancyGroup,\
                role        STRING,\
                priority    INT32,\
                state       STRING,\
                updated_at  TIMESTAMP_NS)",
        )
        .context("create MEMBER_OF rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS REDUNDANT_WITH(\
                FROM Device TO Device,\
                group_id    STRING,\
                protocol    STRING,\
                updated_at  TIMESTAMP_NS)",
        )
        .context("create REDUNDANT_WITH rel")?;

        // ── OspfNeighbor (batch23: expanded bootstrap parsing) ────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS OspfNeighbor(\
                id              STRING,\
                device_address  STRING,\
                neighbor_id     STRING,\
                interface       STRING,\
                state           STRING,\
                area            STRING,\
                dr              STRING,\
                bdr             STRING,\
                priority        INT64,\
                source          STRING,\
                updated_at_ns   INT64,\
                PRIMARY KEY (id))",
        )
        .context("create OspfNeighbor table")?;
        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_OSPF_NEIGHBOR(FROM Device TO OspfNeighbor)")
            .context("create HAS_OSPF_NEIGHBOR rel")?;

        // ── StpInstance (batch23) ────────────────────────────────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS StpInstance(\
                id                STRING,\
                device_address    STRING,\
                vlan_id           INT64,\
                instance          STRING,\
                root_bridge       STRING,\
                root_port         STRING,\
                bridge_priority   INT64,\
                is_root           BOOLEAN,\
                topology_changes  INT64,\
                protocol          STRING,\
                source            STRING,\
                updated_at_ns     INT64,\
                PRIMARY KEY (id))",
        )
        .context("create StpInstance table")?;
        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_STP_INSTANCE(FROM Device TO StpInstance)")
            .context("create HAS_STP_INSTANCE rel")?;

        // ── Vrf (batch23) ────────────────────────────────────────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS Vrf(\
                id                      STRING,\
                device_address          STRING,\
                name                    STRING,\
                rd                      STRING,\
                rt_import_json          STRING,\
                rt_export_json          STRING,\
                interfaces_json         STRING,\
                address_families_json   STRING,\
                source                  STRING,\
                updated_at_ns           INT64,\
                PRIMARY KEY (id))",
        )
        .context("create Vrf table")?;
        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_VRF(FROM Device TO Vrf)")
            .context("create HAS_VRF rel")?;

        // ── NtpPeer (batch23) ────────────────────────────────────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS NtpPeer(\
                id              STRING,\
                device_address  STRING,\
                peer_address    STRING,\
                stratum         INT64,\
                state           STRING,\
                offset_ms       DOUBLE,\
                reach           INT64,\
                ref_id          STRING,\
                is_synchronized BOOLEAN,\
                source          STRING,\
                updated_at_ns   INT64,\
                PRIMARY KEY (id))",
        )
        .context("create NtpPeer table")?;
        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_NTP_PEER(FROM Device TO NtpPeer)")
            .context("create HAS_NTP_PEER rel")?;

        // ── AclSummary (batch23) ─────────────────────────────────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS AclSummary(\
                id                      STRING,\
                device_address          STRING,\
                name                    STRING,\
                acl_type                STRING,\
                ace_count               INT64,\
                applied_interfaces_json STRING,\
                total_matches           INT64,\
                source                  STRING,\
                updated_at_ns           INT64,\
                PRIMARY KEY (id))",
        )
        .context("create AclSummary table")?;
        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_ACL(FROM Device TO AclSummary)")
            .context("create HAS_ACL rel")?;

        // ── MplsLsp (batch23) ────────────────────────────────────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS MplsLsp(\
                id              STRING,\
                device_address  STRING,\
                name            STRING,\
                destination     STRING,\
                state           STRING,\
                in_label        INT64,\
                out_label       INT64,\
                out_interface   STRING,\
                next_hop        STRING,\
                protocol        STRING,\
                source          STRING,\
                updated_at_ns   INT64,\
                PRIMARY KEY (id))",
        )
        .context("create MplsLsp table")?;
        conn.query("CREATE REL TABLE IF NOT EXISTS HAS_MPLS_LSP(FROM Device TO MplsLsp)")
            .context("create HAS_MPLS_LSP rel")?;

        // ─── Performance Baseline Schema (Immediate Win) ────────────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS PerformanceBaseline(\
                id                    STRING,\
                device_address        STRING,\
                metric_type           STRING,\
                metric_key            STRING,\
                baseline_mean         DOUBLE,\
                baseline_stddev       DOUBLE,\
                baseline_min          DOUBLE,\
                baseline_max          DOUBLE,\
                sample_count          INT64,\
                computed_at_ns        INT64,\
                lookback_hours        INT32,\
                confidence_level      DOUBLE,\
                PRIMARY KEY (id))",
        )
        .context("create PerformanceBaseline table")?;
        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HAS_BASELINE(\
                FROM Device TO PerformanceBaseline,\
                updated_at INT64)",
        )
        .context("create HAS_BASELINE rel")?;

        // ─── Service Endpoint Schema (Service Mesh Discovery) ─────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS ServiceEndpoint(\
                id                    STRING,\
                device_address        STRING,\
                interface_name        STRING,\
                service_type          STRING,\
                service_name          STRING,\
                endpoint_type         STRING,\
                connection_count      INT64,\
                avg_throughput_mbps   DOUBLE,\
                discovered_via        STRING,\
                confidence_score      DOUBLE,\
                updated_at_ns         INT64,\
                PRIMARY KEY (id))",
        )
        .context("create ServiceEndpoint table")?;
        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HOSTS_SERVICE(\
                FROM Device TO ServiceEndpoint,\
                role STRING,\
                updated_at INT64)",
        )
        .context("create HOSTS_SERVICE rel")?;
        conn.query(
            "CREATE REL TABLE IF NOT EXISTS COMMUNICATES_WITH(\
                FROM ServiceEndpoint TO ServiceEndpoint,\
                protocol STRING,\
                avg_flow_rate_mbps DOUBLE,\
                connection_count INT64,\
                updated_at INT64)",
        )
        .context("create COMMUNICATES_WITH rel")?;

        // ─── QoS Policy Schema ────────────────────────────────────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS QoSPolicy(\
                id                    STRING,\
                device_address        STRING,\
                policy_name           STRING,\
                traffic_class         STRING,\
                dscp_value            INT32,\
                queue_id              INT32,\
                min_bandwidth_mbps    DOUBLE,\
                max_bandwidth_mbps    DOUBLE,\
                priority_level        INT32,\
                policy_type           STRING,\
                updated_at_ns         INT64,\
                PRIMARY KEY (id))",
        )
        .context("create QoSPolicy table")?;
        conn.query(
            "CREATE REL TABLE IF NOT EXISTS APPLIES_QOS(\
                FROM Interface TO QoSPolicy,\
                direction STRING,\
                updated_at INT64)",
        )
        .context("create APPLIES_QOS rel")?;

        // ─── Security Posture Schema ───────────────────────────────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS SecurityPosture(\
                id                    STRING,\
                device_address        STRING,\
                aaa_failure_count     INT64,\
                config_change_count   INT64,\
                process_crash_count   INT64,\
                last_auth_failure_ns  INT64,\
                last_config_change_ns INT64,\
                risk_score            DOUBLE,\
                updated_at_ns         INT64,\
                PRIMARY KEY (id))",
        )
        .context("create SecurityPosture table")?;
        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HAS_POSTURE(\
                FROM Device TO SecurityPosture,\
                updated_at INT64)",
        )
        .context("create HAS_POSTURE rel")?;

        // ─── Security Incident Schema ────────────────────────────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS SecurityIncident(\
                id                    STRING,\
                incident_type         STRING,\
                severity              STRING,\
                title                 STRING,\
                description           STRING,\
                source_ip             STRING,\
                target_device         STRING,\
                mitre_technique       STRING,\
                status                STRING,\
                detected_at_ns        INT64,\
                resolved_at_ns        INT64,\
                assigned_to           STRING,\
                PRIMARY KEY (id))",
        )
        .context("create SecurityIncident table")?;
        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HAS_SECURITY_INCIDENT(\
                FROM Device TO SecurityIncident,\
                role STRING,\
                updated_at INT64)",
        )
        .context("create HAS_SECURITY_INCIDENT rel")?;

        // ─── Vulnerability Schema ─────────────────────────────────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS Vulnerability(\
                id                    STRING,\
                cve_id                STRING,\
                title                 STRING,\
                description           STRING,\
                severity              STRING,\
                cvss_score            DOUBLE,\
                affected_component    STRING,\
                discovered_at_ns      INT64,\
                patched_at_ns         INT64,\
                PRIMARY KEY (id))",
        )
        .context("create Vulnerability table")?;
        conn.query(
            "CREATE REL TABLE IF NOT EXISTS VULNERABLE_TO(\
                FROM Device TO Vulnerability,\
                affected_version STRING,\
                patch_available BOOL,\
                updated_at INT64)",
        )
        .context("create VULNERABLE_TO rel")?;

        // ─── Security Policy Schema ───────────────────────────────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS SecurityPolicy(\
                id                    STRING,\
                policy_name           STRING,\
                policy_type           STRING,\
                description           STRING,\
                compliance_framework  STRING,\
                enforcement_status    STRING,\
                created_at_ns         INT64,\
                updated_at_ns         INT64,\
                PRIMARY KEY (id))",
        )
        .context("create SecurityPolicy table")?;
        conn.query(
            "CREATE REL TABLE IF NOT EXISTS MITIGATED_BY(\
                FROM Vulnerability TO SecurityPolicy,\
                mitigation_type STRING,\
                effectiveness DOUBLE,\
                updated_at INT64)",
        )
        .context("create MITIGATED_BY rel")?;
        conn.query(
            "CREATE REL TABLE IF NOT EXISTS ENFORCES_POLICY(\
                FROM Device TO SecurityPolicy,\
                compliance_status STRING,\
                last_checked_ns INT64)",
        )
        .context("create ENFORCES_POLICY rel")?;

        // Migration: add columns used by expanded bootstrap to Device
        let _ = conn.query("ALTER TABLE Device ADD model STRING DEFAULT ''");
        let _ = conn.query("ALTER TABLE Device ADD serial_number STRING DEFAULT ''");
        let _ = conn.query("ALTER TABLE Device ADD cpu_util_pct DOUBLE DEFAULT 0.0");
        let _ = conn.query("ALTER TABLE Device ADD memory_used_mb DOUBLE DEFAULT 0.0");
        let _ = conn.query("ALTER TABLE Device ADD memory_total_mb DOUBLE DEFAULT 0.0");
        let _ = conn.query("ALTER TABLE Device ADD uptime_seconds INT64 DEFAULT 0");
        let _ = conn.query("ALTER TABLE Device ADD boot_image STRING DEFAULT ''");
        let _ = conn.query("ALTER TABLE Device ADD hardware_rev STRING DEFAULT ''");
        let _ = conn.query("ALTER TABLE Device ADD slot_inventory_json STRING DEFAULT ''");

        // Migration: add columns used by BFD bootstrap seeding
        let _ = conn.query("ALTER TABLE BfdSession ADD registered_protocols STRING DEFAULT ''");
        let _ = conn.query("ALTER TABLE BfdSession ADD local_diag STRING DEFAULT ''");
        let _ = conn.query("ALTER TABLE BfdSession ADD detect_multiplier INT64 DEFAULT 3");
        let _ = conn.query("ALTER TABLE BfdSession ADD interval_ms INT64 DEFAULT 0");
        let _ = conn.query("ALTER TABLE BfdSession ADD source STRING DEFAULT ''");
        let _ = conn.query("ALTER TABLE BfdSession ADD updated_at_ns INT64 DEFAULT 0");
        let _ = conn.query("ALTER TABLE BfdSession ADD peer_address STRING DEFAULT ''");

        // ── DS-2 T1-T2: DDoS awareness graph schema ──────────────────────────
        // All tables created here are dormant unless [ddos] enabled = true.
        // Schema is created unconditionally so migrations are idempotent on upgrade.
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS DdosEvent(\
                id                    STRING,\
                state                 STRING,\
                primary_vector        STRING,\
                confidence            DOUBLE,\
                max_observed_gbps     DOUBLE,\
                max_observed_pps      DOUBLE,\
                source_diversity      INT64,\
                corroboration_sources STRING,\
                ttd_ms                INT64,\
                ttc_ms                INT64,\
                ttm_ms                INT64,\
                ttv_ms                INT64,\
                injection_id          STRING,\
                operator_verdict      STRING,\
                started_at_ns         INT64,\
                confirmed_at_ns       INT64,\
                mitigated_at_ns       INT64,\
                restored_at_ns        INT64,\
                updated_at_ns         INT64,\
                PRIMARY KEY (id))",
        )
        .context("create DdosEvent table")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS AttackVector(\
                id                    STRING,\
                ddos_event_id         STRING,\
                vector_type           STRING,\
                protocol              STRING,\
                dst_port              INT64,\
                observed_pps          DOUBLE,\
                observed_gbps         DOUBLE,\
                tcp_flags_pattern     STRING,\
                amplification_vector  STRING,\
                top_src_asns_json     STRING,\
                source_diversity      INT64,\
                first_seen_ns         INT64,\
                updated_at_ns         INT64,\
                PRIMARY KEY (id))",
        )
        .context("create AttackVector table")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS AffectedPrefix(\
                id                    STRING,\
                ddos_event_id         STRING,\
                prefix                STRING,\
                origin_asn            INT64,\
                rtbh_applied          BOOLEAN,\
                flowspec_applied      BOOLEAN,\
                scrubbing_applied     BOOLEAN,\
                mitigation_at_ns      INT64,\
                restore_at_ns         INT64,\
                updated_at_ns         INT64,\
                PRIMARY KEY (id))",
        )
        .context("create AffectedPrefix table")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS DdosRouteEvent(\
                id                    STRING,\
                ddos_event_id         STRING,\
                prefix                STRING,\
                event_type            STRING,\
                bgp_community         STRING,\
                peer_address          STRING,\
                origin_asn            INT64,\
                expected_origin_asn   INT64,\
                bmp_session_id        STRING,\
                occurred_at_ns        INT64,\
                PRIMARY KEY (id))",
        )
        .context("create DdosRouteEvent table")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS TrafficBaseline(\
                id                    STRING,\
                device_address        STRING,\
                if_name               STRING,\
                protocol              STRING,\
                p50_pps               DOUBLE,\
                p95_pps               DOUBLE,\
                p99_pps               DOUBLE,\
                p95_bps               DOUBLE,\
                deviation_score       DOUBLE,\
                last_value_pps        DOUBLE,\
                sample_count          INT64,\
                window_minutes        INT64,\
                last_updated_ns       INT64,\
                PRIMARY KEY (id))",
        )
        .context("create TrafficBaseline table")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS MitigationAction(\
                id                    STRING,\
                ddos_event_id         STRING,\
                action_type           STRING,\
                provider              STRING,\
                target_prefix         STRING,\
                api_http_status       INT64,\
                api_response_json     STRING,\
                dry_run               BOOLEAN,\
                status                STRING,\
                confirmation_source   STRING,\
                requested_at_ns       INT64,\
                confirmed_at_ns       INT64,\
                revert_confirmed_at_ns INT64,\
                PRIMARY KEY (id))",
        )
        .context("create MitigationAction table")?;

        // DS-scope: per-device opt-in table — controls which devices feed the
        // DDoS detection pipeline.  Devices NOT in this table (or with enabled=false)
        // are fully excluded from PPS spike detection to avoid false positives.
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS DdosScope(\
                device_address  STRING,\
                enabled         BOOLEAN,\
                reason          STRING,\
                added_by        STRING,\
                added_at_ns     INT64,\
                updated_at_ns   INT64,\
                PRIMARY KEY (device_address))",
        )
        .context("create DdosScope table")?;

        // Signal-level feature gates per device / site / role (DS-5).
        // scope_type: "device" | "site" | "role"
        // scope_value: address | site-label | role-label
        // signal_type: "gnmi" | "syslog" | "snmp" | "bmp" | "netflow" | "sflow" | "bgp_ls" | "otlp"
        // enabled: false = suppress all telemetry of that signal type from matching scope
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS SignalPolicy(\
                id           STRING,\
                scope_type   STRING,\
                scope_value  STRING,\
                signal_type  STRING,\
                enabled      BOOLEAN,\
                reason       STRING,\
                updated_by   STRING,\
                updated_at_ns INT64,\
                PRIMARY KEY (id))",
        )
        .context("create SignalPolicy table")?;
        let _ = conn.query("ALTER TABLE SignalPolicy ADD reason STRING DEFAULT ''");
        let _ = conn.query("ALTER TABLE SignalPolicy ADD updated_by STRING DEFAULT 'api'");

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS DDOS_INVOLVES_DEVICE(\
                FROM DdosEvent TO Device,\
                role       STRING,\
                updated_at TIMESTAMP_NS)",
        )
        .context("create DDOS_INVOLVES_DEVICE rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS DDOS_HAS_VECTOR(\
                FROM DdosEvent TO AttackVector)",
        )
        .context("create DDOS_HAS_VECTOR rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS DDOS_TARGETS_PREFIX(\
                FROM DdosEvent TO AffectedPrefix)",
        )
        .context("create DDOS_TARGETS_PREFIX rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS DDOS_CORROBORATED_BY(\
                FROM DdosEvent TO DetectionEvent)",
        )
        .context("create DDOS_CORROBORATED_BY rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS DDOS_HAS_MITIGATION(\
                FROM DdosEvent TO MitigationAction)",
        )
        .context("create DDOS_HAS_MITIGATION rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HAS_DDOS_ROUTE_EVENT(\
                FROM DdosEvent TO DdosRouteEvent)",
        )
        .context("create HAS_DDOS_ROUTE_EVENT rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS BASELINE_FOR(\
                FROM TrafficBaseline TO Interface)",
        )
        .context("create BASELINE_FOR rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS MITIGATION_VERIFIED_BY(\
                FROM MitigationAction TO DdosRouteEvent)",
        )
        .context("create MITIGATION_VERIFIED_BY rel")?;

        // DS-1 T5: AppFlow migration — add DDoS-relevant flow fields
        let _ = conn.query("ALTER TABLE AppFlow ADD tcp_flags INT64 DEFAULT 0");
        let _ = conn.query("ALTER TABLE AppFlow ADD tcp_flags_pattern STRING DEFAULT ''");
        let _ = conn.query("ALTER TABLE AppFlow ADD src_as INT64 DEFAULT 0");
        let _ = conn.query("ALTER TABLE AppFlow ADD dst_as INT64 DEFAULT 0");
        let _ = conn.query("ALTER TABLE AppFlow ADD input_snmp INT64 DEFAULT 0");
        let _ = conn.query("ALTER TABLE AppFlow ADD flow_direction INT64 DEFAULT 0");
        let _ = conn.query("ALTER TABLE AppFlow ADD amplification_vector STRING DEFAULT ''");
        let _ = conn.query("ALTER TABLE AppFlow ADD icmp_type INT64 DEFAULT 0");
        let _ = conn.query("ALTER TABLE AppFlow ADD icmp_code INT64 DEFAULT 0");

        // BN-021d: per-source exporter attribution on AppFlow nodes.
        // exporter_id is the provisional flow source key
        // (flowsrc/collector/proto/ip:port/domain); identity_status is
        // "provisional" for plain UDP and "resolved" only via verified
        // ingress. Neither is a canonical device id.
        let _ = conn.query("ALTER TABLE AppFlow ADD exporter_id STRING DEFAULT ''");
        let _ = conn.query("ALTER TABLE AppFlow ADD identity_status STRING DEFAULT ''");
        // BN-021d review: AppFlow id now includes src_port (full 5-tuple);
        // store it as a queryable property as well.
        let _ = conn.query("ALTER TABLE AppFlow ADD src_port INT64 DEFAULT 0");

        // ── EV1-2: Parquet pipeline catalog ──────────────────────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS ParquetExport(\
                id                      STRING,\
                export_type             STRING,\
                output_path             STRING,\
                started_at_ns           INT64,\
                completed_at_ns         INT64,\
                row_count               INT64,\
                anomaly_rows            INT64,\
                normal_rows             INT64,\
                since_ns                INT64,\
                until_ns                INT64,\
                schema_hash             STRING,\
                status                  STRING,\
                error_message           STRING,\
                model_version_trigger   STRING,\
                quality_json            STRING,\
                PRIMARY KEY (id))",
        )
        .context("create ParquetExport table")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS MlJobRun(\
                id                  STRING,\
                job_type            STRING,\
                started_at_ns       INT64,\
                completed_at_ns     INT64,\
                status              STRING,\
                trigger             STRING,\
                input_parquet_id    STRING,\
                output_model_path   STRING,\
                val_auc             DOUBLE,\
                val_f1              DOUBLE,\
                error_message       STRING,\
                config_json         STRING,\
                cancel_requested    INT64,\
                PRIMARY KEY (id))",
        )
        .context("create MlJobRun table")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS ModelArtifact(\
                id                  STRING,\
                model_type          STRING,\
                version             STRING,\
                path                STRING,\
                feature_schema_hash STRING,\
                trained_at_ns       INT64,\
                val_auc             DOUBLE,\
                val_f1              DOUBLE,\
                val_precision       DOUBLE,\
                val_recall          DOUBLE,\
                threshold           DOUBLE,\
                is_active           INT64,\
                retired_at_ns       INT64,\
                model_card_path     STRING,\
                PRIMARY KEY (id))",
        )
        .context("create ModelArtifact table")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS MlJobSchedule(\
                id                  STRING,\
                job_id              STRING,\
                cron_expr           STRING,\
                enabled             INT64,\
                last_modified_by    STRING,\
                last_modified_at_ns INT64,\
                PRIMARY KEY (id))",
        )
        .context("create MlJobSchedule table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS TRAINED_ON(\
                FROM ModelArtifact TO ParquetExport,\
                created_at_ns INT64)",
        )
        .context("create TRAINED_ON rel")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS SUCCEEDED_BY(\
                FROM ModelArtifact TO ModelArtifact,\
                at_ns INT64)",
        )
        .context("create SUCCEEDED_BY rel")?;

        // ── EV1-4: GNN inference persistence ─────────────────────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS GnnInferenceResult(\
                id                          STRING,\
                snapshot_ns                 INT64,\
                model_id                    STRING,\
                device_address              STRING,\
                anomaly_score               DOUBLE,\
                uncertainty_margin          DOUBLE,\
                threshold                   DOUBLE,\
                is_anomalous                INT64,\
                top_contributing_device_1   STRING,\
                top_contributing_device_2   STRING,\
                attention_weight_1          DOUBLE,\
                attention_weight_2          DOUBLE,\
                inferred_at_ns              INT64,\
                PRIMARY KEY (id))",
        )
        .context("create GnnInferenceResult table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS GNN_SCORED(\
                FROM Device TO GnnInferenceResult,\
                inferred_at_ns INT64)",
        )
        .context("create GNN_SCORED rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS GnnAttentionSnapshot(\
                id                      STRING,\
                inference_result_id     STRING,\
                source_device_address   STRING,\
                neighbour_device_address STRING,\
                edge_type               STRING,\
                attention_weight        DOUBLE,\
                snapshot_ns             INT64,\
                PRIMARY KEY (id))",
        )
        .context("create GnnAttentionSnapshot table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HAS_ATTENTION(\
                FROM GnnInferenceResult TO GnnAttentionSnapshot)",
        )
        .context("create HAS_ATTENTION rel")?;

        // ── EV1-3: Text embedding schema ──────────────────────────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS EventEmbedding(\
                id              STRING,\
                event_id        STRING,\
                event_type      STRING,\
                model_name      STRING,\
                model_revision  STRING,\
                normalization_version STRING,\
                dim             INT64,\
                vector_json     STRING,\
                computed_at_ns  INT64,\
                schema_hash     STRING,\
                PRIMARY KEY (id))",
        )
        .context("create EventEmbedding table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS EMBEDDED_AS(\
                FROM StateChangeEvent TO EventEmbedding,\
                computed_at_ns INT64)",
        )
        .context("create EMBEDDED_AS rel")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS DeviceConfigEmbedding(\
                id              STRING,\
                device_address  STRING,\
                model_name      STRING,\
                dim             INT64,\
                vector_json     STRING,\
                computed_at_ns  INT64,\
                schema_hash     STRING,\
                PRIMARY KEY (id))",
        )
        .context("create DeviceConfigEmbedding table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS CONFIG_EMBEDDED_AS(\
                FROM Device TO DeviceConfigEmbedding,\
                computed_at_ns INT64)",
        )
        .context("create CONFIG_EMBEDDED_AS rel")?;

        // StateChangeEvent: needs_embedding flag for syslog embedding worker.
        // WP6.5A: the historical DEFAULT 1 marked EVERY event type pending;
        // clear the flag on non-syslog rows so pending statistics describe
        // actual eligible events (new writes set it explicitly).
        // WP65-23: checked, idempotent lifecycle migration — the
        // enrichment-lifecycle columns are validated against the live
        // schema (name AND declared type) and every ALTER is error-
        // checked. A failed migration aborts GraphStore::open, so a
        // readable database can never be classified enrichment-ready
        // while its lifecycle schema is incomplete.
        {
            let required: [(&str, &str, &str); 8] = [
                ("needs_embedding", "INT64", "1"),
                ("embedding_retry_after_ns", "INT64", "0"),
                ("embedding_attempts", "INT64", "0"),
                ("embedding_invalid", "INT64", "0"),
                ("embedding_invalid_reason", "STRING", "''"),
                ("embedding_claim_token", "STRING", "''"),
                // NULL default distinguishes NEVER-CLAIMED events
                // (expires IS NULL) from claimed-then-released ones
                // (expires = 0) — required for explicit legacy gating.
                ("embedding_claim_expires_ns", "INT64", ""),
                ("incident_cluster_id", "STRING", "''"),
            ];
            let mut cols = std::collections::HashMap::new();
            let info = conn.query("CALL table_info('StateChangeEvent') RETURN name, type")?;
            for row in info {
                let name = match &row[0] {
                    Value::String(s) => s.clone(),
                    _ => continue,
                };
                let ty = match row.get(1) {
                    Some(Value::String(s)) => s.clone(),
                    _ => String::new(),
                };
                cols.insert(name, ty);
            }
            for (col, ty, default) in required {
                match cols.get(col) {
                    Some(t) if t.eq_ignore_ascii_case(ty) => {}
                    Some(t) => {
                        return Err(anyhow::anyhow!(
                            "StateChangeEvent.{col} has incompatible type '{t}', expected '{ty}'"
                        ));
                    }
                    None => {
                        let ddl = if default.is_empty() {
                            format!("ALTER TABLE StateChangeEvent ADD {col} {ty}")
                        } else {
                            format!("ALTER TABLE StateChangeEvent ADD {col} {ty} DEFAULT {default}")
                        };
                        conn.query(&ddl).with_context(|| {
                            format!("StateChangeEvent {col} lifecycle migration")
                        })?;
                    }
                }
            }
            // Post-migration validation: every required column must now
            // be present with the expected declared type.
            let mut cols2 = std::collections::HashMap::new();
            let info2 = conn.query("CALL table_info('StateChangeEvent') RETURN name, type")?;
            for row in info2 {
                let name = match &row[0] {
                    Value::String(s) => s.clone(),
                    _ => continue,
                };
                let ty = match row.get(1) {
                    Some(Value::String(s)) => s.clone(),
                    _ => String::new(),
                };
                cols2.insert(name, ty);
            }
            for (col, ty, _default) in required {
                match cols2.get(col) {
                    Some(t) if t.eq_ignore_ascii_case(ty) => {}
                    other => {
                        return Err(anyhow::anyhow!(
                            "StateChangeEvent.{col} lifecycle migration did not produce \
                             expected type '{ty}' (found {other:?})"
                        ));
                    }
                }
            }
        }
        conn.query(
            "MATCH (e:StateChangeEvent) WHERE e.needs_embedding = 1 \
             AND (e.event_type IS NULL OR NOT e.event_type STARTS WITH 'syslog') \
             SET e.needs_embedding = 0",
        )
        .context("StateChangeEvent needs_embedding eligibility backfill")?;
        // WP65-01: EventEmbedding.model_revision — added after the table
        // shipped, so existing graphs need an explicit column migration.
        // Check the live schema first (a blind ALTER errors on databases
        // that already have the column); a failed migration is fatal —
        // embedding provenance must never be silently dropped.
        {
            let mut cols = std::collections::HashSet::new();
            let info = conn.query("CALL table_info('EventEmbedding') RETURN name")?;
            for row in info {
                if let Value::String(n) = &row[0] {
                    cols.insert(n.clone());
                }
            }
            if !cols.contains("model_revision") {
                conn.query("ALTER TABLE EventEmbedding ADD model_revision STRING")
                    .context("EventEmbedding model_revision migration")?;
            }
        }
        // WP65-12: normalization_version is part of the semantic embedding
        // identity — without a persisted column, embeddings produced under
        // different normalization contracts would be indistinguishable in
        // similarity search. Same table_info-checked migration pattern.
        {
            let mut cols = std::collections::HashSet::new();
            let info = conn.query("CALL table_info('EventEmbedding') RETURN name")?;
            for row in info {
                if let Value::String(n) = &row[0] {
                    cols.insert(n.clone());
                }
            }
            if !cols.contains("normalization_version") {
                conn.query("ALTER TABLE EventEmbedding ADD normalization_version STRING")
                    .context("EventEmbedding normalization_version migration")?;
            }
        }
        // WP65-12: historical rows may carry NULL/empty provenance. Normalize
        // missing model_revision / normalization_version / schema_hash to the
        // explicit "unknown" sentinel so similarity candidate matching
        // (equality on the full model-space tuple) treats unspecified
        // provenance consistently instead of silently splitting or merging
        // embedding spaces. New writes always persist an explicit value.
        conn.query(
            "MATCH (emb:EventEmbedding) WHERE emb.model_revision IS NULL \
             OR emb.model_revision = '' SET emb.model_revision = 'unknown'",
        )
        .context("EventEmbedding model_revision provenance normalization")?;
        conn.query(
            "MATCH (emb:EventEmbedding) WHERE emb.normalization_version IS NULL \
             OR emb.normalization_version = '' SET emb.normalization_version = 'unknown'",
        )
        .context("EventEmbedding normalization_version provenance normalization")?;
        conn.query(
            "MATCH (emb:EventEmbedding) WHERE emb.schema_hash IS NULL \
             OR emb.schema_hash = '' SET emb.schema_hash = 'unknown'",
        )
        .context("EventEmbedding schema_hash provenance normalization")?;
        // WP65-14: bounded enrichment lifecycle on StateChangeEvent.
        // needs_embedding=1 remains the pending flag; embedding_retry_after_ns
        // schedules the next eligible fetch (0/NULL = eligible now),
        // embedding_attempts bounds deferred retries, and
        // embedding_invalid(+reason) marks permanently ineligible events.
        // WP65-23: these columns are created/validated by the checked
        // idempotent migration above — no ALTER is issued here.
        // Device: needs_config_embedding flag
        let _ = conn.query("ALTER TABLE Device ADD needs_config_embedding INT64 DEFAULT 0");

        // ── EV1-7: Playbook DB schema ─────────────────────────────────────────
        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS Playbook(\
                id                  STRING,\
                name                STRING,\
                description         STRING,\
                rule_ids_json       STRING,\
                vendor              STRING,\
                steps_json          STRING,\
                verify_graph        STRING,\
                enabled             INT64,\
                version             INT64,\
                created_at_ns       INT64,\
                updated_at_ns       INT64,\
                updated_by          STRING,\
                execution_count     INT64,\
                success_count       INT64,\
                PRIMARY KEY (id))",
        )
        .context("create Playbook table")?;

        conn.query(
            "CREATE NODE TABLE IF NOT EXISTS PlaybookExecution(\
                id              STRING,\
                playbook_id     STRING,\
                detection_id    STRING,\
                device_address  STRING,\
                outcome         STRING,\
                started_at_ns   INT64,\
                completed_at_ns INT64,\
                operator_id     STRING,\
                failure_step    STRING,\
                failure_reason  STRING,\
                PRIMARY KEY (id))",
        )
        .context("create PlaybookExecution table")?;

        conn.query(
            "CREATE REL TABLE IF NOT EXISTS HAS_PLAYBOOK_EXECUTION(\
                FROM Playbook TO PlaybookExecution,\
                executed_at_ns INT64)",
        )
        .context("create HAS_PLAYBOOK_EXECUTION rel")?;

        info!("graph schema initialised");
        Ok(())
    }

    pub fn db(&self) -> Arc<Database> {
        Arc::clone(&self.db)
    }

    pub fn write_lock(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.write_lock)
    }

    pub async fn list_sites(&self) -> Result<Vec<SiteRecord>> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("list sites connection")?;
            let rows = conn
                .query(
                    "MATCH (s:Site) \
                     OPTIONAL MATCH (s)-[:BELONGS_TO_ENVIRONMENT]->(e:Environment) \
                     RETURN s.id, s.name, s.parent_id, s.kind, s.lat, s.lon, s.metadata_json, e.id \
                     ORDER BY s.name",
                )
                .context("list sites query")?;
            Ok::<_, anyhow::Error>(rows.map(site_from_row).collect())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn upsert_site(&self, site: SiteRecord) -> Result<SiteRecord> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("site write connection")?;
            let site = normalize_site(site)?;
            upsert_site_record(&conn, &site, ts(now_ns()))?;
            Ok::<_, anyhow::Error>(site)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn list_environments(&self) -> Result<Vec<EnvironmentWithCounts>> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("list environments connection")?;
            let env_rows = conn
                .query(
                    "MATCH (e:Environment) \
                     RETURN e.id, e.name, e.archetype, e.created_at, e.metadata_json \
                     ORDER BY e.name",
                )
                .context("list environments query")?
                .map(environment_from_row)
                .collect::<Vec<_>>();

            let mut out = Vec::with_capacity(env_rows.len());
            for env in env_rows {
                let mut site_stmt = conn
                    .prepare(
                        "MATCH (s:Site)-[:BELONGS_TO_ENVIRONMENT]->(e:Environment {id: $id}) \
                         RETURN count(s)",
                    )
                    .context("prepare site count")?;
                let site_count = conn
                    .execute(&mut site_stmt, vec![("id", Value::String(env.id.clone()))])
                    .context("execute site count")?
                    .next()
                    .map(|r| match &r[0] {
                        Value::Int64(n) => *n,
                        _ => 0,
                    })
                    .unwrap_or(0);

                let mut dev_stmt = conn
                    .prepare(
                        "MATCH (s:Site)-[:BELONGS_TO_ENVIRONMENT]->(e:Environment {id: $id}) \
                         MATCH (d:Device)-[:LOCATED_AT]->(s) \
                         RETURN count(d)",
                    )
                    .context("prepare device count")?;
                let device_count = conn
                    .execute(&mut dev_stmt, vec![("id", Value::String(env.id.clone()))])
                    .context("execute device count")?
                    .next()
                    .map(|r| match &r[0] {
                        Value::Int64(n) => *n,
                        _ => 0,
                    })
                    .unwrap_or(0);

                out.push(EnvironmentWithCounts {
                    id: env.id,
                    name: env.name,
                    archetype: env.archetype,
                    created_at_ns: env.created_at_ns,
                    metadata_json: env.metadata_json,
                    site_count,
                    device_count,
                });
            }
            Ok::<_, anyhow::Error>(out)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn create_environment(&self, env: EnvironmentRecord) -> Result<EnvironmentRecord> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("create environment connection")?;
            let env = normalize_environment(env)?;
            upsert_environment_record(&conn, &env)?;
            Ok::<_, anyhow::Error>(env)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn update_environment(&self, env: EnvironmentRecord) -> Result<EnvironmentRecord> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("update environment connection")?;
            let env = normalize_environment(env)?;
            upsert_environment_record(&conn, &env)?;
            Ok::<_, anyhow::Error>(env)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn delete_environment(&self, id: String) -> Result<Result<(), String>> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("delete environment connection")?;

            let mut count_stmt = conn
                .prepare(
                    "MATCH (s:Site)-[:BELONGS_TO_ENVIRONMENT]->(e:Environment {id: $id}) \
                     RETURN count(s)",
                )
                .context("prepare site count for delete")?;
            let site_count = conn
                .execute(&mut count_stmt, vec![("id", Value::String(id.clone()))])
                .context("execute site count for delete")?
                .next()
                .map(|r| match &r[0] { Value::Int64(n) => *n, _ => 0 })
                .unwrap_or(0);

            if site_count > 0 {
                return Ok(Err(format!(
                    "environment '{id}' has {site_count} site(s) assigned — reassign them before deleting"
                )));
            }

            let mut del_stmt = conn
                .prepare("MATCH (e:Environment {id: $id}) DELETE e")
                .context("prepare environment delete")?;
            conn.execute(&mut del_stmt, vec![("id", Value::String(id))])
                .context("execute environment delete")?;

            Ok(Ok(()))
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn assign_site_to_environment(&self, site_id: String, env_id: String) -> Result<()> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("assign site environment connection")?;
            link_site_to_environment(&conn, &site_id, &env_id)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Idempotent startup migration: sites without an environment binding get
    /// assigned to the default "migrated" home-lab environment. Returns count of
    /// sites migrated (0 on subsequent calls).
    pub fn migrate_sites_to_default_environment(&self) -> Result<usize> {
        let conn = Connection::new(&self.db).context("migrate environments connection")?;
        let _guard = self.write_lock.lock().expect("write lock poisoned");

        let default_env = EnvironmentRecord {
            id: DEFAULT_ENVIRONMENT_ID.to_string(),
            name: DEFAULT_ENVIRONMENT_NAME.to_string(),
            archetype: ARCHETYPE_HOME_LAB.to_string(),
            created_at_ns: now_ns(),
            metadata_json: "{}".to_string(),
        };
        upsert_environment_record(&conn, &default_env)?;

        let unbound_rows = conn
            .query(
                "MATCH (s:Site) \
                 WHERE NOT (s)-[:BELONGS_TO_ENVIRONMENT]->() \
                 RETURN s.id",
            )
            .context("query unbound sites")?
            .map(|r| read_str(&r[0]))
            .collect::<Vec<_>>();

        let count = unbound_rows.len();
        for site_id in unbound_rows {
            link_site_to_environment(&conn, &site_id, DEFAULT_ENVIRONMENT_ID)?;
        }

        if count > 0 {
            info!(count, "migrated sites to default environment");
        }
        Ok(count)
    }

    pub async fn sync_sites_from_targets(&self, targets: Vec<TargetConfig>) -> Result<()> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("site sync connection")?;
            let now = ts(now_ns());
            for target in targets {
                let primary = target.primary_ip().to_string();
                let role = target.role.as_deref().unwrap_or_default();
                let site_str = target.site.as_deref().unwrap_or_default();
                upsert_device(
                    &conn,
                    &target.address,
                    target.vendor.as_deref().unwrap_or_default(),
                    target.hostname.as_deref().unwrap_or_default(),
                    role,
                    site_str,
                    now.clone(),
                )?;
                // Register extra_ips from onboarding discovery as DeviceAddress nodes.
                for ip in &target.extra_ips {
                    let ip = ip.trim();
                    if !ip.is_empty() {
                        let _ = upsert_device_address(&conn, ip, "extra_ip", now.clone());
                        let _ = link_device_address(&conn, ip, &primary);
                    }
                }
                // BN-015-U2: a device's free-text `site` claim resolves
                // to a Site for LOCATED_AT linking only — it must NEVER
                // mutate an existing Site record. Site hierarchy,
                // kind, coordinates, metadata and parentage are owned
                // by the site admin API, not by device saves.
                //
                // Claim semantics:
                //   None       — partial update omitted the claim: the
                //                existing LOCATED_AT association (from any
                //                writer) is preserved untouched.
                //   Some("")   — explicit clear: drop LOCATED_AT and the
                //                mirrored d.site claim so no writer can
                //                resurrect the association.
                //   Some(name) — authoritative claim: resolved →
                //                transactional replace; ambiguous or
                //                slug-colliding → the stale edge is
                //                dropped rather than left presenting the
                //                previous site as current.
                match target.site.as_deref().map(str::trim) {
                    None => {}
                    Some("") => update_device_site(&conn, &primary, None, true)?,
                    Some(site_name) => match ensure_target_site(&conn, site_name, now.clone())? {
                        Some(site_id) => {
                            update_device_site(&conn, &primary, Some(&site_id), false)?
                        }
                        None => update_device_site(&conn, &primary, None, false)?,
                    },
                }
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// BN-016-U1/B4: one-shot reconciliation of `BGP_SESSION_WITH` edges
    /// written before edges carried a `session_id`.
    ///
    /// A legacy edge is re-keyed onto a session ONLY when exactly one
    /// `BgpNeighbor` session node can claim it (matched on source
    /// device + peer_address, or resolved_device when the edge predates
    /// peer_address). Zero or multiple candidates means the historical
    /// edge cannot be attributed to a session without guessing — it is
    /// deleted from authoritative traversal; the underlying session
    /// evidence in `BgpNeighbor` nodes is retained. Rekeyed edges whose
    /// stored destination contradicts the session's recorded resolution
    /// are deleted as stale rather than perpetuated.
    ///
    /// Idempotent: once every edge carries `session_id` the scan finds
    /// nothing.
    fn migrate_bgp_session_edges(&self) -> Result<()> {
        let _guard = self.write_lock.lock().expect("write lock poisoned");
        let conn = Connection::new(&self.db).context("bgp edge migration connection")?;
        conn.query("BEGIN TRANSACTION")
            .context("begin bgp edge migration")?;
        let outcome = (|| -> Result<()> {
            // Eagerly collect: lbug does not allow an open read cursor
            // and writes on the same connection simultaneously.
            let mut scan = conn
                .prepare(
                    "MATCH (a:Device)-[r:BGP_SESSION_WITH]->(b:Device) \
                     WHERE r.session_id IS NULL OR r.session_id = '' \
                     RETURN a.address, b.address, r.source, r.peer_address",
                )
                .context("prepare legacy BGP edge scan")?;
            let rows: Vec<Vec<Value>> = conn
                .execute(&mut scan, vec![])
                .context("execute legacy BGP edge scan")?
                .collect();

            let mut rekeyed = 0usize;
            let mut invalidated = 0usize;
            for row in rows {
                let src = read_str(&row[0]);
                let dst = read_str(&row[1]);
                let edge_source = read_str(&row[2]);
                let peer = read_str(&row[3]);

                let candidates = legacy_session_candidates(&conn, &src, &peer, &dst, &edge_source)?;

                let unique = if candidates.len() == 1 {
                    candidates.into_iter().next()
                } else {
                    None
                };

                match unique {
                    Some(c) => {
                        // If the session's recorded resolution names a
                        // different device than the edge's destination,
                        // the edge is stale — invalidate, don't rekey.
                        let resolved = read_str(&c[4]);
                        if !resolved.is_empty() && resolved != dst {
                            delete_legacy_bgp_edge(&conn, &src, &dst, &edge_source, &peer)?;
                            invalidated += 1;
                            continue;
                        }
                        let session_id = read_str(&c[0]);
                        let node_source = {
                            let s = read_str(&c[1]);
                            if s.is_empty() {
                                if session_id.starts_with("bmp:") {
                                    "bmp".to_string()
                                } else {
                                    "gnmi".to_string()
                                }
                            } else {
                                s
                            }
                        };
                        let mut upd = conn
                            .prepare(
                                "MATCH (a:Device {address: $src})-[r:BGP_SESSION_WITH]->(b:Device {address: $dst}) \
                                 WHERE (r.session_id IS NULL OR r.session_id = '') \
                                   AND (r.source = $esource OR ($esource = '' AND (r.source IS NULL OR r.source = ''))) \
                                   AND (r.peer_address = $epeer OR ($epeer = '' AND (r.peer_address IS NULL OR r.peer_address = ''))) \
                                 SET r.session_id = $sid, r.source = $csource, \
                                     r.session_state = $state, r.peer_as = $pas, \
                                     r.peer_type = $pt, r.route_distinguisher = $rd, \
                                     r.network_instance = $ni",
                            )
                            .context("prepare legacy BGP edge rekey")?;
                        conn.execute(
                            &mut upd,
                            vec![
                                ("src", Value::String(src.clone())),
                                ("dst", Value::String(dst.clone())),
                                ("esource", Value::String(edge_source.clone())),
                                ("epeer", Value::String(peer.clone())),
                                ("sid", Value::String(session_id)),
                                ("csource", Value::String(node_source)),
                                ("state", c[2].clone()),
                                ("pas", c[3].clone()),
                                ("pt", c[5].clone()),
                                ("rd", c[6].clone()),
                                ("ni", c[7].clone()),
                            ],
                        )
                        .context("execute legacy BGP edge rekey")?;
                        rekeyed += 1;
                    }
                    None => {
                        delete_legacy_bgp_edge(&conn, &src, &dst, &edge_source, &peer)?;
                        invalidated += 1;
                    }
                }
            }
            if rekeyed > 0 || invalidated > 0 {
                info!(
                    rekeyed,
                    invalidated, "migrated legacy BGP_SESSION_WITH edges"
                );
            }
            Ok(())
        })();
        match outcome {
            Ok(()) => conn
                .query("COMMIT")
                .context("commit bgp edge migration")
                .map(|_| ()),
            Err(error) => {
                let _ = conn.query("ROLLBACK");
                Err(error)
            }
        }
    }

    fn backfill_remediation_trust_marks(&self) -> Result<()> {
        const MARKER_ID: &str = "backfill_trust_v1";
        let conn = Connection::new(&self.db).context("trust-mark backfill connection")?;

        // Skip if this one-shot migration has already been applied.
        let mut check = conn
            .prepare("MATCH (m:MigrationMarker {id: $id}) RETURN m.id")
            .context("prepare migration marker check")?;
        let rows = conn
            .execute(
                &mut check,
                vec![("id", Value::String(MARKER_ID.to_string()))],
            )
            .context("execute migration marker check")?;
        if rows.into_iter().next().is_some() {
            debug!("backfill_trust_v1 already applied — skipping");
            return Ok(());
        }

        let mut stmt = conn
            .prepare(
                "MATCH (r:Remediation) \
                 OPTIONAL MATCH (m:RemediationTrustMark {remediation_id: r.id}) \
                 RETURN r.id, r.attempted_at, m.remediation_id",
            )
            .context("prepare trust-mark backfill query")?;
        // Eagerly collect all rows before the write loop: lbug does not support
        // an open read cursor and a write on the same connection simultaneously.
        let rows: Vec<_> = conn
            .execute(&mut stmt, Vec::new())
            .context("execute trust-mark backfill query")?
            .collect();

        let mut created = 0usize;
        for row in &rows {
            let remediation_id = read_str(&row[0]);
            if remediation_id.is_empty() || !read_str(&row[2]).is_empty() {
                continue;
            }
            write_remediation_trust_mark(&conn, &remediation_id, read_ts_ns(&row[1]))?;
            created += 1;
        }

        if created > 0 {
            info!(created, "backfilled remediation trust marks");
        }

        // Only record the migration marker when there were remediations to examine.
        // If the DB is empty at startup the marker is withheld so that the next
        // startup (when remediations may exist) gets a chance to backfill them.
        if !rows.is_empty() {
            let mut mark = conn
                .prepare(
                    "MERGE (m:MigrationMarker {id: $id}) \
                     ON CREATE SET m.applied_at = $ts",
                )
                .context("prepare migration marker insert")?;
            conn.execute(
                &mut mark,
                vec![
                    ("id", Value::String(MARKER_ID.to_string())),
                    ("ts", ts(now_ns())),
                ],
            )
            .context("execute migration marker insert")?;
            info!("migration marker backfill_trust_v1 recorded");
        }
        Ok(())
    }

    /// Write a DetectionEvent into the graph using generated UUID identity;
    /// returns the new node UUID. This preserves ordinary detection behavior.
    pub async fn write_detection(
        &self,
        device_address: String,
        rule_id: String,
        severity: String,
        features_json: String,
        source_types_json: String,
        latency_ns: i64,
        fired_at_ns: i64,
        state_change_event_id: String,
        source_event_ids: Vec<String>,
    ) -> Result<String> {
        self.write_detection_with_identity(
            device_address,
            rule_id,
            severity,
            features_json,
            source_types_json,
            latency_ns,
            fired_at_ns,
            state_change_event_id,
            source_event_ids,
            None,
        )
        .await
    }

    /// Write a DetectionEvent, optionally using a caller-supplied stable
    /// idempotent identity. Replaying the same semantic detection with the
    /// same identity is an idempotent no-op returning the existing id. A same-id
    /// contradictory write is rejected; MERGE must never silently overwrite
    /// finalized evidence. `fired_at` remains first-publication time and is not
    /// part of idempotence equality because a lost acknowledgement can be
    /// retried at a later wall-clock time.
    pub async fn write_detection_with_identity(
        &self,
        device_address: String,
        rule_id: String,
        severity: String,
        features_json: String,
        source_types_json: String,
        latency_ns: i64,
        fired_at_ns: i64,
        state_change_event_id: String,
        source_event_ids: Vec<String>,
        detection_id: Option<String>,
    ) -> Result<String> {
        self.write_detection_with_identity_inner(
            device_address,
            rule_id,
            severity,
            features_json,
            source_types_json,
            latency_ns,
            fired_at_ns,
            state_change_event_id,
            source_event_ids,
            detection_id,
            None,
        )
        .await
    }

    /// Write a stable-id detection while enforcing a per-canonical-device
    /// population ceiling inside the same serialized graph write transaction.
    /// Exact idempotent replay of the same identity is checked first and does
    /// not consume population. This is cancellation-safe at the persistence
    /// boundary because admission and insertion are performed by the single
    /// blocking write owner under the store write lock, not by an async mutex
    /// whose guard can be dropped when a request future is cancelled.
    #[allow(clippy::too_many_arguments)]
    pub async fn write_detection_with_identity_population_limit(
        &self,
        device_address: String,
        rule_id: String,
        severity: String,
        features_json: String,
        source_types_json: String,
        latency_ns: i64,
        fired_at_ns: i64,
        state_change_event_id: String,
        source_event_ids: Vec<String>,
        detection_id: Option<String>,
        population_device_identity: String,
        population_limit: u32,
    ) -> Result<String> {
        self.write_detection_with_identity_inner(
            device_address,
            rule_id,
            severity,
            features_json,
            source_types_json,
            latency_ns,
            fired_at_ns,
            state_change_event_id,
            source_event_ids,
            detection_id,
            Some((population_device_identity, population_limit)),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn write_detection_with_identity_inner(
        &self,
        device_address: String,
        rule_id: String,
        severity: String,
        features_json: String,
        source_types_json: String,
        latency_ns: i64,
        fired_at_ns: i64,
        state_change_event_id: String,
        source_event_ids: Vec<String>,
        detection_id: Option<String>,
        population_limit: Option<(String, u32)>,
    ) -> Result<String> {
        metrics::counter!("bonsai_graph_detection_write_total", "severity" => severity.clone())
            .increment(1);

        let event_addr = device_address.clone();
        let event_rule = rule_id.clone();
        let event_sev = severity.clone();
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        let (id, created) = tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("detection write connection")?;
            conn.query("BEGIN TRANSACTION")
                .context("detection begin transaction")?;
            let id = detection_id.unwrap_or_else(|| Uuid::new_v4().to_string());
            let now = ts(fired_at_ns);
            let metric_rule_id = rule_id.clone();
            let metric_severity = severity.clone();
            let mut trigger_event_ids = source_event_ids;
            if !state_change_event_id.is_empty() {
                trigger_event_ids.push(state_change_event_id);
            }
            trigger_event_ids.sort();
            trigger_event_ids.dedup();

            let mut existing_stmt = conn
                .prepare(
                    "MATCH (e:DetectionEvent {id: $id}) \
                     RETURN e.device_address, e.rule_id, e.severity, e.features_json, e.source_types",
                )
                .context("prepare DetectionEvent idempotence lookup")?;
            let existing_rows = conn
                .execute(
                    &mut existing_stmt,
                    vec![("id", Value::String(id.clone()))],
                )
                .context("execute DetectionEvent idempotence lookup")?
                .collect::<Vec<_>>();
            if let Some(row) = existing_rows.first() {
                let same_semantics = read_str(&row[0]) == device_address
                    && read_str(&row[1]) == rule_id
                    && read_str(&row[2]) == severity
                    && read_str(&row[3]) == features_json
                    && read_str(&row[4]) == source_types_json;
                if same_semantics {
                    conn.query("COMMIT")
                        .context("commit idempotent detection no-op")?;
                    return Ok::<(String, bool), anyhow::Error>((id, false));
                }
                let _ = conn.query("ROLLBACK");
                anyhow::bail!(
                    "contradictory detection content for stable identity {id}; refusing overwrite"
                );
            }

            if let Some((population_device_identity, population_limit)) =
                population_limit.as_ref()
            {
                let suffix = format!(
                    "{}{}",
                    crate::telemetry::CanonicalOperationalSubject::SEPARATOR,
                    population_device_identity
                );
                let mut count_stmt = conn
                    .prepare(
                        "MATCH (e:DetectionEvent)                          WHERE e.rule_id = $rule AND e.device_address ENDS WITH $device_suffix                          RETURN count(e)",
                    )
                    .context("prepare detection population count")?;
                let population = conn
                    .execute(
                        &mut count_stmt,
                        vec![
                            ("rule", Value::String(rule_id.clone())),
                            ("device_suffix", Value::String(suffix)),
                        ],
                    )
                    .context("execute detection population count")?
                    .next()
                    .map(|row| read_i64(&row[0]))
                    .unwrap_or(0);
                if population >= i64::from(*population_limit) {
                    let _ = conn.query("ROLLBACK");
                    anyhow::bail!(
                        "detection population bound exceeded for canonical device: {population}>={population_limit}"
                    );
                }
            }

            let mut stmt = conn
                .prepare(
                    "MERGE (e:DetectionEvent {id: $id}) \
                 ON CREATE SET \
                   e.device_address = $addr, e.rule_id = $rule, \
                   e.severity = $sev, e.features_json = $feats, \
                   e.source_types = $srctypes, e.latency_ns = $latency, \
                   e.fired_at = $ts",
                )
                .context("prepare DetectionEvent insert")?;
            conn.execute(
                &mut stmt,
                vec![
                    ("id", Value::String(id.clone())),
                    ("addr", Value::String(device_address.clone())),
                    ("rule", Value::String(rule_id)),
                    ("sev", Value::String(severity)),
                    ("feats", Value::String(features_json)),
                    ("srctypes", Value::String(source_types_json)),
                    ("latency", Value::Int64(latency_ns)),
                    ("ts", now),
                ],
            )
            .context("execute DetectionEvent insert")?;
            let mut edge = conn
                .prepare(
                    "MATCH (d:Device {address: $addr}), (e:DetectionEvent {id: $id})\
                 CREATE (d)-[:TRIGGERED]->(e)",
                )
                .context("prepare TRIGGERED edge")?;
            conn.execute(
                &mut edge,
                vec![
                    ("addr", Value::String(device_address)),
                    ("id", Value::String(id.clone())),
                ],
            )
            .context("execute TRIGGERED edge")?;
            if !trigger_event_ids.is_empty() {
                // Kuzu CREATE in a MATCH pattern can duplicate relationship rows
                // on retried partial writes. Idempotent replay normally returns
                // before this point because the node already exists; for first
                // creation there is no prior relationship in the same transaction.
                let mut tb = conn
                    .prepare(
                        "MATCH (e:DetectionEvent {id: $eid}), (s:StateChangeEvent {id: $sid})\
                     CREATE (e)-[:TRIGGERED_BY]->(s)",
                    )
                    .context("prepare TRIGGERED_BY edge")?;
                for source_event_id in trigger_event_ids {
                    conn.execute(
                        &mut tb,
                        vec![
                            ("eid", Value::String(id.clone())),
                            ("sid", Value::String(source_event_id)),
                        ],
                    )
                    .context("execute TRIGGERED_BY edge")?;
                }
            }
            conn.query("COMMIT")
                .context("detection commit transaction")?;
            metrics::counter!(
                "bonsai_rule_firings_total",
                "rule_id" => metric_rule_id,
                "severity" => metric_severity
            )
            .increment(1);
            Ok::<(String, bool), anyhow::Error>((id, true))
        })
        .await
        .context("spawn_blocking panicked")?
        .context("detection write")?;

        if created {
            self.publish_event(BonsaiEvent {
                device_address: event_addr,
                event_type: "detection_fired".to_string(),
                detail_json: format!(
                    r#"{{"id":"{}","rule_id":"{}","severity":"{}"}}"#,
                    id, event_rule, event_sev
                ),
                occurred_at_ns: fired_at_ns,
                state_change_event_id: String::new(),
                source_type: "detection".to_string(),
            });
        }

        Ok(id)
    }

    /// Write a Remediation node and link it to its DetectionEvent.
    pub async fn write_remediation(
        &self,
        detection_id: String,
        action: String,
        status: String,
        detail_json: String,
        attempted_at_ns: i64,
        completed_at_ns: i64,
    ) -> Result<String> {
        // G6: Emit metric for remediation write
        metrics::counter!("bonsai_graph_remediation_write_total", "status" => status.clone())
            .increment(1);

        let event_detection_id = detection_id.clone();
        let event_action = action.clone();
        let event_status = status.clone();
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        let id = tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("remediation write connection")?;
            conn.query("BEGIN TRANSACTION")
                .context("remediation begin transaction")?;
            let id = Uuid::new_v4().to_string();
            let att_ts = ts(attempted_at_ns);
            let comp_ts = ts(if completed_at_ns > 0 {
                completed_at_ns
            } else {
                attempted_at_ns
            });
            let mut stmt = conn
                .prepare(
                    "MERGE (r:Remediation {id: $id}) \
                 ON CREATE SET \
                   r.detection_id = $did, r.action = $action, \
                   r.status = $status, r.detail_json = $detail, \
                   r.attempted_at = $att, r.completed_at = $comp",
                )
                .context("prepare Remediation insert")?;
            conn.execute(
                &mut stmt,
                vec![
                    ("id", Value::String(id.clone())),
                    ("did", Value::String(detection_id.clone())),
                    ("action", Value::String(action)),
                    ("status", Value::String(status)),
                    ("detail", Value::String(detail_json)),
                    ("att", att_ts),
                    ("comp", comp_ts),
                ],
            )
            .context("execute Remediation insert")?;
            // RESOLVES edge Remediation → DetectionEvent
            let mut edge = conn
                .prepare(
                    "MATCH (r:Remediation {id: $id}), (e:DetectionEvent {id: $did})\
                 CREATE (r)-[:RESOLVES]->(e)",
                )
                .context("prepare RESOLVES edge")?;
            conn.execute(
                &mut edge,
                vec![
                    ("id", Value::String(id.clone())),
                    ("did", Value::String(detection_id)),
                ],
            )
            .context("execute RESOLVES edge")?;
            write_remediation_trust_mark(&conn, &id, attempted_at_ns)?;
            conn.query("COMMIT")
                .context("remediation commit transaction")?;
            Ok::<String, anyhow::Error>(id)
        })
        .await
        .context("spawn_blocking panicked")?
        .context("remediation write")?;

        self.publish_event(BonsaiEvent {
            device_address: String::new(),
            event_type: "remediation_outcome".to_string(),
            detail_json: format!(
                r#"{{"id":"{}","detection_id":"{}","action":"{}","status":"{}"}}"#,
                id, event_detection_id, event_action, event_status
            ),
            occurred_at_ns: attempted_at_ns,
            state_change_event_id: String::new(),
            source_type: "detection".to_string(),
        });

        Ok(id)
    }

    pub async fn write_remediation_proposal(
        &self,
        detection_id: String,
        playbook_id: String,
        trust_key: String,
        steps_json: String,
        rollback_steps_json: String,
        proposed_at_ns: i64,
    ) -> Result<String> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("proposal write connection")?;
            let id = Uuid::new_v4().to_string();
            let proposed_at = ts(proposed_at_ns);
            let mut stmt = conn
                .prepare(
                    "MERGE (p:RemediationProposal {id: $id}) \
                     ON CREATE SET \
                       p.detection_id = $did, p.playbook_id = $playbook, \
                       p.trust_key = $trust_key, p.status = 'pending', \
                       p.operator_note = '', p.steps_json = $steps, \
                       p.rollback_steps_json = $rollback_steps, \
                       p.proposed_at = $proposed_at, p.decided_at = $decided_at",
                )
                .context("prepare RemediationProposal insert")?;
            conn.execute(
                &mut stmt,
                vec![
                    ("id", Value::String(id.clone())),
                    ("did", Value::String(detection_id.clone())),
                    ("playbook", Value::String(playbook_id)),
                    ("trust_key", Value::String(trust_key)),
                    ("steps", Value::String(steps_json)),
                    ("rollback_steps", Value::String(rollback_steps_json)),
                    ("proposed_at", proposed_at),
                    ("decided_at", ts(0)),
                ],
            )
            .context("execute RemediationProposal insert")?;

            let mut edge = conn
                .prepare(
                    "MATCH (e:DetectionEvent {id: $did}), (p:RemediationProposal {id: $id}) \
                     CREATE (e)-[:HAS_PROPOSAL]->(p)",
                )
                .context("prepare HAS_PROPOSAL edge")?;
            conn.execute(
                &mut edge,
                vec![
                    ("did", Value::String(detection_id)),
                    ("id", Value::String(id.clone())),
                ],
            )
            .context("execute HAS_PROPOSAL edge")?;
            Ok::<String, anyhow::Error>(id)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn decide_remediation_proposal(
        &self,
        proposal_id: String,
        status: String,
        operator_note: String,
        decided_at_ns: i64,
    ) -> Result<()> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("proposal decision connection")?;
            let mut stmt = conn
                .prepare(
                    "MATCH (p:RemediationProposal {id: $id}) \
                     SET p.status = $status, p.operator_note = $note, p.decided_at = $decided_at",
                )
                .context("prepare RemediationProposal decision")?;
            conn.execute(
                &mut stmt,
                vec![
                    ("id", Value::String(proposal_id)),
                    ("status", Value::String(status)),
                    ("note", Value::String(operator_note)),
                    ("decided_at", ts(decided_at_ns)),
                ],
            )
            .context("execute RemediationProposal decision")?;
            Ok::<(), anyhow::Error>(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn read_remediation_proposals(
        &self,
        status_filter: Option<String>,
        limit: u32,
    ) -> Result<Vec<RemediationProposalRow>> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("proposal read connection")?;
            let where_clause = status_filter
                .as_ref()
                .filter(|s| !s.is_empty() && *s != "all")
                .map(|_| "WHERE p.status = $status ")
                .unwrap_or("");
            let cypher = format!(
                "MATCH (p:RemediationProposal) \
                 OPTIONAL MATCH (e:DetectionEvent {{id: p.detection_id}}) \
                 {where_clause}\
                 RETURN p.id, p.detection_id, e.device_address, e.rule_id, e.severity, \
                        p.playbook_id, p.trust_key, p.status, p.operator_note, \
                        p.steps_json, p.rollback_steps_json, p.proposed_at, p.decided_at, \
                        e.features_json \
                 ORDER BY p.proposed_at DESC LIMIT {limit}"
            );
            let mut stmt = conn.prepare(&cypher).context("prepare proposal read")?;
            let params = status_filter
                .filter(|s| !s.is_empty() && s != "all")
                .map(|status| vec![("status", Value::String(status))])
                .unwrap_or_default();
            let rows = conn
                .execute(&mut stmt, params)
                .context("execute proposal read")?;
            let mut out = Vec::new();
            for row in rows {
                out.push(RemediationProposalRow {
                    id: read_str(&row[0]),
                    detection_id: read_str(&row[1]),
                    device_address: read_str(&row[2]),
                    rule_id: read_str(&row[3]),
                    severity: read_str(&row[4]),
                    playbook_id: read_str(&row[5]),
                    trust_key: read_str(&row[6]),
                    status: read_str(&row[7]),
                    operator_note: read_str(&row[8]),
                    steps_json: read_str(&row[9]),
                    rollback_steps_json: read_str(&row[10]),
                    proposed_at_ns: read_ts_ns(&row[11]),
                    decided_at_ns: read_ts_ns(&row[12]),
                    features_json: read_str(&row[13]),
                });
            }
            Ok::<_, anyhow::Error>(out)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Return the most recent `limit` DetectionEvents joined with their Remediation.
    pub async fn read_detections(&self, limit: u32) -> Result<Vec<DetectionRow>> {
        self.read_detections_filtered(limit, None, None, None, None)
            .await
    }

    /// Apply identity and diagnostic filters before ORDER BY/LIMIT.
    pub async fn read_detections_filtered(
        &self,
        limit: u32,
        id: Option<String>,
        device: Option<String>,
        severity: Option<String>,
        rule: Option<String>,
    ) -> Result<Vec<DetectionRow>> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("read_detections connection")?;
            conn.set_query_timeout(5000);
            let cypher = format!(
                "MATCH (e:DetectionEvent) \
                 WHERE ($id = '' OR e.id = $id) AND ($device = '' OR e.device_address = $device) \
                 AND ($severity = '' OR e.severity = $severity) AND ($rule = '' OR e.rule_id = $rule) \
                 OPTIONAL MATCH (r:Remediation)-[:RESOLVES]->(e) \
                 RETURN e.id, e.device_address, e.rule_id, e.severity, \
                        e.features_json, e.source_types, e.latency_ns, e.fired_at, \
                        r.id, r.action, r.status \
                 ORDER BY e.fired_at DESC, e.id ASC LIMIT {limit}"
            );
            let mut stmt = conn.prepare(&cypher).context("read_detections prepare")?;
            let rows = conn.execute(&mut stmt, vec![
                ("id", Value::String(id.unwrap_or_default())),
                ("device", Value::String(device.unwrap_or_default())),
                ("severity", Value::String(severity.unwrap_or_default())),
                ("rule", Value::String(rule.unwrap_or_default())),
            ]).context("read_detections query")?;
            let mut out = Vec::new();
            let mut seen: HashSet<String> = HashSet::new();
            for row in rows {
                let id = read_str(&row[0]);
                // OPTIONAL MATCH can produce duplicate detection rows when multiple
                // remediations exist for one detection — keep only the first.
                if seen.insert(id.clone()) {
                    let src_json = read_str(&row[5]);
                    let source_types: Vec<String> =
                        serde_json::from_str(&src_json).unwrap_or_default();
                    out.push(DetectionRow {
                        id,
                        device_address: read_str(&row[1]),
                        rule_id: read_str(&row[2]),
                        severity: read_str(&row[3]),
                        features_json: read_str(&row[4]),
                        source_types,
                        latency_ns: read_i64(&row[6]),
                        fired_at_ns: read_ts_ns(&row[7]),
                        remediation_id: read_str(&row[8]),
                        remediation_action: read_str(&row[9]),
                        remediation_status: read_str(&row[10]),
                    });
                }
            }
            Ok::<_, anyhow::Error>(out)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Exact device-identity pre-filter for OI-5 analytical detections. OI-5
    /// rows key `device_address` by the encoded canonical operational subject
    /// (`scope\\u{0}device_identity`). Neither component may contain the NUL
    /// separator, so an `ENDS WITH` match on `\\u{0}<device_identity>` is an
    /// exact device-identity filter across all operational scopes. Per-scope
    /// authorization is still enforced by the caller after deserialization.
    pub async fn read_detection_rule_for_device_identity(
        &self,
        rule: String,
        device_identity: String,
        limit: u32,
    ) -> Result<Vec<DetectionRow>> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("read_detection_rule_for_device connection")?;
            conn.set_query_timeout(5000);
            let cypher = format!(
                "MATCH (e:DetectionEvent) \
                 WHERE e.rule_id = $rule AND e.device_address ENDS WITH $device_suffix \
                 RETURN e.id, e.device_address, e.rule_id, e.severity, \
                        e.features_json, e.source_types, e.latency_ns, e.fired_at \
                 ORDER BY e.fired_at DESC, e.id ASC LIMIT {limit}"
            );
            let mut stmt = conn
                .prepare(&cypher)
                .context("read_detection_rule_for_device prepare")?;
            let suffix = format!(
                "{}{}",
                crate::telemetry::CanonicalOperationalSubject::SEPARATOR,
                device_identity
            );
            let rows = conn
                .execute(
                    &mut stmt,
                    vec![
                        ("rule", Value::String(rule)),
                        ("device_suffix", Value::String(suffix)),
                    ],
                )
                .context("read_detection_rule_for_device query")?;
            let mut out = Vec::new();
            for row in rows {
                let src_json = read_str(&row[5]);
                let source_types: Vec<String> = serde_json::from_str(&src_json).unwrap_or_default();
                out.push(DetectionRow {
                    id: read_str(&row[0]),
                    device_address: read_str(&row[1]),
                    rule_id: read_str(&row[2]),
                    severity: read_str(&row[3]),
                    features_json: read_str(&row[4]),
                    source_types,
                    latency_ns: read_i64(&row[6]),
                    fired_at_ns: read_ts_ns(&row[7]),
                    remediation_id: String::new(),
                    remediation_action: String::new(),
                    remediation_status: String::new(),
                });
            }
            Ok::<_, anyhow::Error>(out)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Bounded exact-candidate scan for analytical detections keyed by
    /// canonical device identity. The additional content needle is applied in
    /// storage before ORDER BY/LIMIT so unrelated rows cannot consume the
    /// caller's completeness bound. Tie ordering is explicit at the storage
    /// boundary; callers still perform exact semantic validation after
    /// deserialization.
    pub async fn read_detection_rule_for_device_identity_containing(
        &self,
        rule: String,
        device_identity: String,
        content_needle: String,
        limit: u32,
    ) -> Result<Vec<DetectionRow>> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("read_detection_rule_exact_candidate connection")?;
            conn.set_query_timeout(5000);
            let cypher = format!(
                "MATCH (e:DetectionEvent)                  WHERE e.rule_id = $rule AND e.device_address ENDS WITH $device_suffix                  AND e.features_json CONTAINS $content_needle                  RETURN e.id, e.device_address, e.rule_id, e.severity,                         e.features_json, e.source_types, e.latency_ns, e.fired_at                  ORDER BY e.fired_at DESC, e.id ASC LIMIT {limit}"
            );
            let mut stmt = conn
                .prepare(&cypher)
                .context("read_detection_rule_exact_candidate prepare")?;
            let suffix = format!(
                "{}{}",
                crate::telemetry::CanonicalOperationalSubject::SEPARATOR,
                device_identity
            );
            let rows = conn
                .execute(
                    &mut stmt,
                    vec![
                        ("rule", Value::String(rule)),
                        ("device_suffix", Value::String(suffix)),
                        ("content_needle", Value::String(content_needle)),
                    ],
                )
                .context("read_detection_rule_exact_candidate query")?;
            let mut out = Vec::new();
            for row in rows {
                let src_json = read_str(&row[5]);
                let source_types: Vec<String> = serde_json::from_str(&src_json).unwrap_or_default();
                out.push(DetectionRow {
                    id: read_str(&row[0]),
                    device_address: read_str(&row[1]),
                    rule_id: read_str(&row[2]),
                    severity: read_str(&row[3]),
                    features_json: read_str(&row[4]),
                    source_types,
                    latency_ns: read_i64(&row[6]),
                    fired_at_ns: read_ts_ns(&row[7]),
                    remediation_id: String::new(),
                    remediation_action: String::new(),
                    remediation_status: String::new(),
                });
            }
            Ok::<_, anyhow::Error>(out)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Return bounded adjacency-linkage evidence for interfaces on one
    /// management device, grouped by interface name. Edges count as exact only
    /// when the retained interface projection positively carries the same
    /// canonical device identity and operational scope as the operational
    /// subject. Blank legacy metadata is explicitly unqualified; conflicting
    /// identity is never counted as usable context.
    pub async fn interface_adjacency_linkages_for_device(
        &self,
        device_address: String,
        canonical_device_identity: String,
    ) -> Result<(HashMap<(String, String), InterfaceAdjacencyLinkage>, bool)> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("interface adjacency linkage connection")?;
            conn.set_query_timeout(5000);
            let mut stmt = conn
                .prepare(
                    "MATCH (a:Interface)-[r:CONNECTED_TO]-(b:Interface) \
                     WHERE a.device_address = $device_address \
                     RETURN a.name, a.device_identity, a.observation_scope \
                     LIMIT 1025",
                )
                .context("interface adjacency linkage prepare")?;
            let rows = conn
                .execute(
                    &mut stmt,
                    vec![("device_address", Value::String(device_address))],
                )
                .context("interface adjacency linkage query")?;
            let mut out: HashMap<(String, String), InterfaceAdjacencyLinkage> = HashMap::new();
            let mut row_count = 0usize;
            for row in rows {
                row_count += 1;
                if row_count > 1024 {
                    break;
                }
                let name = read_str(&row[0]);
                let identity = read_str(&row[1]);
                let scope = read_str(&row[2]);
                let key = if identity.is_empty() || scope.is_empty() {
                    (name, String::new())
                } else {
                    (name, scope.clone())
                };
                let entry = out.entry(key).or_default();
                if identity == canonical_device_identity && !scope.is_empty() {
                    entry.canonical_edge_count += 1;
                } else if identity.is_empty() || scope.is_empty() {
                    entry.unqualified_edge_count += 1;
                } else {
                    entry.conflicting_identity_present = true;
                }
            }
            let scan_truncated = row_count > 1024;
            if scan_truncated {
                for entry in out.values_mut() {
                    entry.scan_truncated = true;
                }
            }
            Ok::<_, anyhow::Error>((out, scan_truncated))
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Deterministic ascending page of detections for one rule. The cursor is
    /// the last returned `(fired_at,id)` pair; callers persist it only after
    /// the page's durable work admission has succeeded. This is a recovery
    /// cursor, not a lossless guarantee for evidence already absent from the
    /// bounded detection retention surface.
    pub async fn read_detection_rule_page(
        &self,
        rule: String,
        limit: u32,
        cursor_fired_at_ns: i64,
        cursor_id: String,
    ) -> Result<Vec<DetectionRow>> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("read_detection_rule_page connection")?;
            conn.set_query_timeout(5000);
            let cypher = format!(
                "MATCH (e:DetectionEvent)                  WHERE e.rule_id = $rule AND (                   $cursor_ts = 0 OR e.fired_at > $cursor_ts_value OR                    (e.fired_at = $cursor_ts_value AND e.id > $cursor_id)                 )                  RETURN e.id, e.device_address, e.rule_id, e.severity,                         e.features_json, e.source_types, e.latency_ns, e.fired_at                  ORDER BY e.fired_at ASC, e.id ASC LIMIT {limit}"
            );
            let mut stmt = conn.prepare(&cypher).context("read_detection_rule_page prepare")?;
            let rows = conn.execute(&mut stmt, vec![
                ("rule", Value::String(rule)),
                ("cursor_ts", Value::Int64(cursor_fired_at_ns)),
                ("cursor_ts_value", ts(cursor_fired_at_ns)),
                ("cursor_id", Value::String(cursor_id)),
            ]).context("read_detection_rule_page query")?;
            let mut out = Vec::new();
            for row in rows {
                let src_json = read_str(&row[5]);
                out.push(DetectionRow {
                    id: read_str(&row[0]),
                    device_address: read_str(&row[1]),
                    rule_id: read_str(&row[2]),
                    severity: read_str(&row[3]),
                    features_json: read_str(&row[4]),
                    source_types: serde_json::from_str(&src_json).unwrap_or_default(),
                    latency_ns: read_i64(&row[6]),
                    fired_at_ns: read_ts_ns(&row[7]),
                    remediation_id: String::new(),
                    remediation_action: String::new(),
                    remediation_status: String::new(),
                });
            }
            Ok::<_, anyhow::Error>(out)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Compute and store performance baselines for all devices
    pub async fn compute_performance_baselines(
        &self,
        lookback_hours: i32,
    ) -> Result<Vec<crate::graph::algorithms::PerformanceBaselineRow>> {
        let db = Arc::clone(&self.db);
        let lookback = lookback_hours;

        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("baseline computation connection")?;

            // Get all devices with interface data
            let device_rows = conn
                .query(
                    "MATCH (d:Device)-[:HAS_INTERFACE]->(i:Interface) \
                     WHERE i.in_octets > 0 OR i.out_octets > 0 \
                     RETURN DISTINCT d.address",
                )
                .context("get devices for baseline computation")?;

            let mut all_baselines = Vec::new();

            for row in device_rows {
                let device_address = read_str(&row[0]);

                // Compute baselines for this device
                let baselines = crate::graph::algorithms::compute_interface_utilization_baseline(
                    &conn,
                    &device_address,
                    lookback,
                )?;

                // Store baselines in graph
                for baseline in &baselines {
                    crate::graph::algorithms::store_performance_baseline(&conn, baseline)?;
                }

                all_baselines.extend(baselines);
            }

            Ok::<_, anyhow::Error>(all_baselines)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Discover service endpoints from interface descriptions
    pub async fn discover_service_endpoints(
        &self,
    ) -> Result<Vec<crate::service_discovery::ServiceEndpoint>> {
        let db = Arc::clone(&self.db);

        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("service discovery connection")?;

            // Get all devices with interface descriptions
            let device_rows = conn
                .query(
                    "MATCH (d:Device)-[:HAS_INTERFACE]->(i:Interface) \
                     WHERE i.description IS NOT NULL AND i.description <> '' \
                     RETURN DISTINCT d.address",
                )
                .context("get devices for service discovery")?;

            let service_config = crate::service_discovery::ServiceDiscoveryConfig::default();
            let discovery = crate::service_discovery::ServiceDiscovery::new(service_config);
            let mut all_endpoints = Vec::new();

            for row in device_rows {
                let device_address = read_str(&row[0]);

                // Discover services from descriptions
                let endpoints = discovery.discover_from_descriptions(&conn, &device_address)?;

                // Store endpoints in graph
                for endpoint in &endpoints {
                    discovery.store_service_endpoint(&conn, endpoint)?;
                }

                all_endpoints.extend(endpoints);
            }

            Ok::<_, anyhow::Error>(all_endpoints)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Update security posture for devices based on recent events
    pub async fn update_security_posture(&self) -> Result<Vec<String>> {
        let db = Arc::clone(&self.db);

        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("security posture connection")?;

            // Get recent security-related events
            let cutoff_ns = crate::graph::common::now_ns() - (15 * 60 * 1_000_000_000); // 15 minutes

            let mut device_stmt = conn
                .prepare(
                    "MATCH (d:Device) \
                     OPTIONAL MATCH (d)-[:HAS_EVENT]->(e:StateChangeEvent) \
                     WHERE e.fired_at_ns > $cutoff_ns AND (e.source_type = 'syslog' OR e.source_type = 'snmp') \
                     RETURN DISTINCT d.address",
                )
                .context("prepare devices for security posture")?;
            let device_rows = conn
                .execute(&mut device_stmt, vec![("cutoff_ns", Value::Int64(cutoff_ns))])
                .context("get devices for security posture")?;

            let mut updated_devices = Vec::new();

            for row in device_rows {
                let device_address = read_str(&row[0]);

                // Count AAA failures
                let aaa_failures = {
                    let mut stmt = conn.prepare(
                        "MATCH (d:Device {address: $device_address})-[:HAS_EVENT]->(e:StateChangeEvent) \
                         WHERE e.fired_at_ns > $cutoff_ns AND e.source_type = 'syslog' \
                         AND e.event_type = 'aaa_failure' \
                         RETURN count(e)"
                    ).context("prepare count aaa failures")?;
                    conn.execute(
                        &mut stmt,
                        vec![
                            ("device_address", Value::String(device_address.clone())),
                            ("cutoff_ns", Value::Int64(cutoff_ns)),
                        ],
                    )
                    .context("count aaa failures")?
                    .next()
                    .map(|r| read_i64(&r[0]))
                    .unwrap_or(0)
                };

                // Count config changes
                let config_changes = {
                    let mut stmt = conn.prepare(
                        "MATCH (d:Device {address: $device_address})-[:HAS_EVENT]->(e:StateChangeEvent) \
                         WHERE e.fired_at_ns > $cutoff_ns AND e.source_type = 'syslog' \
                         AND e.event_type = 'config_change_detail' \
                         RETURN count(e)"
                    ).context("prepare count config changes")?;
                    conn.execute(
                        &mut stmt,
                        vec![
                            ("device_address", Value::String(device_address.clone())),
                            ("cutoff_ns", Value::Int64(cutoff_ns)),
                        ],
                    )
                    .context("count config changes")?
                    .next()
                    .map(|r| read_i64(&r[0]))
                    .unwrap_or(0)
                };

                // Count process crashes
                let process_crashes = {
                    let mut stmt = conn.prepare(
                        "MATCH (d:Device {address: $device_address})-[:HAS_EVENT]->(e:StateChangeEvent) \
                         WHERE e.fired_at_ns > $cutoff_ns AND e.source_type = 'syslog' \
                         AND e.event_type = 'process_restart' \
                         RETURN count(e)"
                    ).context("prepare count process crashes")?;
                    conn.execute(
                        &mut stmt,
                        vec![
                            ("device_address", Value::String(device_address.clone())),
                            ("cutoff_ns", Value::Int64(cutoff_ns)),
                        ],
                    )
                    .context("count process crashes")?
                    .next()
                    .map(|r| read_i64(&r[0]))
                    .unwrap_or(0)
                };

                // Calculate risk score
                let risk_score = (aaa_failures as f64 * 0.4)
                    + (config_changes as f64 * 0.3)
                    + (process_crashes as f64 * 0.3);

                // Update or create SecurityPosture node
                let posture_id = format!("posture-{}", device_address);
                let mut stmt = conn.prepare(
                    "MERGE (sp:SecurityPosture {id: $posture_id}) \
                     SET sp.device_address = $device_address, \
                         sp.aaa_failure_count = $aaa_failures, \
                         sp.config_change_count = $config_changes, \
                         sp.process_crash_count = $process_crashes, \
                         sp.risk_score = $risk_score, \
                         sp.updated_at_ns = $updated_at_ns"
                ).context("prepare update security posture")?;
                conn.execute(&mut stmt, vec![
                    ("posture_id", Value::String(posture_id.clone())),
                    ("device_address", Value::String(device_address.clone())),
                    ("aaa_failures", Value::Int64(aaa_failures)),
                    ("config_changes", Value::Int64(config_changes)),
                    ("process_crashes", Value::Int64(process_crashes)),
                    ("risk_score", Value::Double(risk_score)),
                    ("updated_at_ns", Value::Int64(crate::graph::common::now_ns())),
                ])
                .context("update security posture")?;

                // Create relationship to device
                let posture_key = posture_id.clone();
                let mut stmt = conn.prepare(
                    "MATCH (d:Device {address: $device_address}), (sp:SecurityPosture {id: $posture_id}) \
                     MERGE (d)-[:HAS_POSTURE {updated_at: $updated_at}]->(sp)"
                ).context("prepare security posture relationship")?;
                conn.execute(&mut stmt, vec![
                    ("device_address", Value::String(device_address.clone())),
                    ("posture_id", Value::String(posture_key)),
                    ("updated_at", Value::Int64(crate::graph::common::now_ns())),
                ])
                .context("create security posture relationship")?;

                updated_devices.push(device_address);
            }

            Ok::<_, anyhow::Error>(updated_devices)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Query persisted StateChangeEvent nodes with optional filters.
    pub async fn read_events_history(
        &self,
        source: Option<String>,
        device: Option<String>,
        site: Option<String>,
        limit: u32,
    ) -> Result<Vec<StateChangeEventRow>> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("read_events_history connection")?;

            // Build WHERE clauses dynamically (all parts collected before assembly).
            let mut where_parts: Vec<String> = Vec::new();
            if let Some(ref s) = source {
                if !s.is_empty() {
                    where_parts.push(format!("e.source_type = '{}'", s.replace('\'', "''")));
                }
            }
            if let Some(ref d) = device {
                if !d.is_empty() {
                    where_parts.push(format!("e.device_address STARTS WITH '{}'", d.replace('\'', "''")));
                }
            }

            // Site filter requires an OPTIONAL MATCH on Device; added last so it can
            // reference the optional `d` binding.
            let need_site = site.as_deref().is_some_and(|s| !s.is_empty());
            let match_clause = if need_site {
                "MATCH (e:StateChangeEvent) OPTIONAL MATCH (d:Device {address: e.device_address})"
                    .to_string()
            } else {
                "MATCH (e:StateChangeEvent)".to_string()
            };
            if need_site {
                let escaped = site.as_deref().unwrap_or("").replace('\'', "''");
                where_parts.push(format!(
                    "(d IS NULL OR d.site = '{escaped}' OR d.site STARTS WITH '{escaped}')"
                ));
            }

            let where_clause = if where_parts.is_empty() {
                String::new()
            } else {
                format!("WHERE {}", where_parts.join(" AND "))
            };

            let cypher = format!(
                "{match_clause} {where_clause} \
                 RETURN e.id, e.device_address, e.event_type, e.source_type, e.detail, e.occurred_at \
                 ORDER BY e.occurred_at DESC LIMIT {limit}"
            );

            let rows = conn.query(&cypher).context("read_events_history query")?;
            let mut out = Vec::new();
            for row in rows {
                out.push(StateChangeEventRow {
                    id: read_str(&row[0]),
                    device_address: read_str(&row[1]),
                    event_type: read_str(&row[2]),
                    source_type: read_str(&row[3]),
                    detail_json: read_str(&row[4]),
                    occurred_at_ns: read_ts_ns(&row[5]),
                });
            }
            Ok::<_, anyhow::Error>(out)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Return the TRIGGERED_BY StateChangeEvent chain for a DetectionEvent.
    /// Used to build the correlation_chain on IncidentJson.
    pub fn read_triggered_by_chain_sync(
        conn: &Connection<'_>,
        detection_id: &str,
    ) -> Result<Vec<(String, String, String, String, i64)>> {
        let mut stmt = conn
            .prepare(
                "MATCH (e:DetectionEvent {id: $id})-[:TRIGGERED_BY]->(s:StateChangeEvent) \
                 RETURN s.id, s.event_type, s.source_type, s.device_address, s.occurred_at \
                 ORDER BY s.occurred_at ASC",
            )
            .context("prepare triggered_by_chain")?;
        let rows = conn
            .execute(
                &mut stmt,
                vec![("id", Value::String(detection_id.to_string()))],
            )
            .context("execute triggered_by_chain")?;
        Ok(rows
            .map(|row| {
                (
                    read_str(&row[0]),
                    read_str(&row[1]),
                    read_str(&row[2]),
                    read_str(&row[3]),
                    read_ts_ns(&row[4]),
                )
            })
            .collect())
    }

    /// Return all steps in a closed-loop trace for a given DetectionEvent id.
    /// Steps are ordered: trigger → detection → remediation.
    pub async fn read_closed_loop_trace(&self, detection_id: String) -> Result<Vec<TraceStep>> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("read_trace connection")?;
            let mut stmt = conn
                .prepare(
                    "MATCH (e:DetectionEvent {id: $id}) \
                 OPTIONAL MATCH (e)-[:TRIGGERED_BY]->(s:StateChangeEvent) \
                 OPTIONAL MATCH (r:Remediation)-[:RESOLVES]->(e) \
                 RETURN e.id, e.device_address, e.rule_id, e.severity, e.fired_at, \
                        s.id, s.event_type, s.detail, s.occurred_at, s.device_address, \
                        r.id, r.action, r.status, r.detail_json, r.attempted_at",
                )
                .context("prepare trace query")?;
            let rows = conn
                .execute(&mut stmt, vec![("id", Value::String(detection_id))])
                .context("execute trace query")?;

            let mut steps: Vec<TraceStep> = Vec::new();
            let mut seen_det = false;
            let mut seen_trig: HashSet<String> = HashSet::new();
            let mut seen_rem: HashSet<String> = HashSet::new();

            for row in rows {
                if !seen_det {
                    seen_det = true;
                    steps.push(TraceStep {
                        kind: "detection".into(),
                        id: read_str(&row[0]),
                        device_address: read_str(&row[1]),
                        rule_id: read_str(&row[2]),
                        severity: read_str(&row[3]),
                        occurred_at_ns: read_ts_ns(&row[4]),
                        event_type: String::new(),
                        action: String::new(),
                        status: String::new(),
                        detail_json: String::new(),
                    });
                }
                let trig_id = read_str(&row[5]);
                if !trig_id.is_empty() && seen_trig.insert(trig_id.clone()) {
                    steps.push(TraceStep {
                        kind: "trigger".into(),
                        id: trig_id,
                        device_address: read_str(&row[9]),
                        event_type: read_str(&row[6]),
                        detail_json: read_str(&row[7]),
                        occurred_at_ns: read_ts_ns(&row[8]),
                        rule_id: String::new(),
                        severity: String::new(),
                        action: String::new(),
                        status: String::new(),
                    });
                }
                let rem_id = read_str(&row[10]);
                if !rem_id.is_empty() && seen_rem.insert(rem_id.clone()) {
                    steps.push(TraceStep {
                        kind: "remediation".into(),
                        id: rem_id,
                        action: read_str(&row[11]),
                        status: read_str(&row[12]),
                        detail_json: read_str(&row[13]),
                        occurred_at_ns: read_ts_ns(&row[14]),
                        device_address: String::new(),
                        event_type: String::new(),
                        rule_id: String::new(),
                        severity: String::new(),
                    });
                }
            }
            // Sort: trigger first, detection second, remediation last; within each kind by time.
            steps.sort_by_key(|s| {
                (
                    match s.kind.as_str() {
                        "trigger" => 0u8,
                        "detection" => 1,
                        _ => 2,
                    },
                    s.occurred_at_ns,
                )
            });
            Ok::<_, anyhow::Error>(steps)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Write a single telemetry update to the graph.
    /// Dispatches to a blocking thread so the caller's async task is not blocked.
    pub async fn write(&self, update: TelemetryUpdate) -> Result<()> {
        let db = Arc::clone(&self.db);
        let event_tx = self.event_tx.clone();
        let write_lock = Arc::clone(&self.write_lock);
        let corr_buf = Arc::clone(&self.correlation_buffer);
        let sig_filter = self.signal_filter.clone();
        let metric_processor = Arc::clone(&self.interface_metric_processor);
        let target = update.target.clone();
        tokio::task::spawn_blocking(move || {
            metrics::counter!("bonsai_telemetry_updates_total", "target" => target.clone())
                .increment(1);
            let t0 = Instant::now();
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("single write connection")?;
            if sig_filter.needs_refresh() {
                sig_filter.refresh(&conn);
            }
            // One transaction owner per write operation: the whole
            // write_blocking unit (node upserts, edge reconciles, event
            // rows) commits or rolls back atomically. lbug rejects
            // nested BEGIN TRANSACTION, so helpers must never open
            // their own.
            conn.query("BEGIN TRANSACTION")
                .context("begin single-write transaction")?;
            let mut metric_outbox = Vec::new();
            let result = write_blocking(
                &conn,
                &update,
                &event_tx,
                &corr_buf,
                &sig_filter,
                &metric_processor,
                &mut metric_outbox,
            );
            match result {
                Ok(()) => {
                    // lbug rolls the whole transaction back on ANY
                    // statement error — including sub-write failures that
                    // write_blocking deliberately tolerates. When that
                    // happens the remaining statements already
                    // auto-committed individually, so there is nothing
                    // left to commit; report success with a warning
                    // rather than a spurious write failure.
                    match conn
                        .query("COMMIT")
                        .context("commit single-write transaction")
                    {
                        Ok(_) => {
                            for event in metric_outbox {
                                if event_tx.send(event).is_err() {
                                    metrics::counter!("bonsai_broadcast_drops_total").increment(1);
                                }
                            }
                        }
                        Err(error) => {
                            if error.to_string().contains("No active transaction") {
                                warn!(%error, "write transaction already rolled back; typed metric evidence broadcast withheld as uncertain");
                            } else {
                                return Err(error);
                            }
                        }
                    }
                }
                Err(error) => {
                    let _ = conn.query("ROLLBACK");
                    return Err(error);
                }
            }
            metrics::histogram!("bonsai_graph_write_latency_seconds", "target" => target)
                .record(t0.elapsed().as_secs_f64());
            Ok(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Inspect the canonical interface's durable projection ownership after
    /// the critical graph write completes in the single write-coordinator
    /// lane. A stale/fenced write is a successful graph no-op, so the write
    /// result alone cannot distinguish application, historical suppression,
    /// or an unsupported same-address scoped-subject conflict.
    pub async fn critical_interface_projection_state(
        &self,
        target: &str,
        if_name: &str,
    ) -> Result<CriticalInterfaceProjectionState> {
        let db = Arc::clone(&self.db);
        let id = format!("{}:{}", crate::registry::strip_port(target), if_name);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("critical projection lookup connection")?;
            let mut stmt = conn
                .prepare(
                    "MATCH (i:Interface {id: $id})                      RETURN i.observation_id, i.device_identity, i.observation_scope",
                )
                .context("prepare critical projection ownership lookup")?;
            let rows = conn
                .execute(&mut stmt, vec![("id", Value::String(id))])
                .context("execute critical projection ownership lookup")?
                .collect::<Vec<_>>();
            Ok(rows.first().map_or_else(
                CriticalInterfaceProjectionState::default,
                |row| CriticalInterfaceProjectionState {
                    observation_id: read_str(&row[0]),
                    device_identity: read_str(&row[1]),
                    observation_scope: read_str(&row[2]),
                },
            ))
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Write a batch of telemetry updates to the graph using a single block.
    pub async fn write_batch(&self, updates: Vec<TelemetryUpdate>) -> Result<()> {
        let db = Arc::clone(&self.db);
        let event_tx = self.event_tx.clone();
        let write_lock = Arc::clone(&self.write_lock);
        let corr_buf = Arc::clone(&self.correlation_buffer);
        let sig_filter = self.signal_filter.clone();
        let metric_processor = Arc::clone(&self.interface_metric_processor);
        tokio::task::spawn_blocking(move || {
            let t0 = Instant::now();
            let _guard = write_lock.lock().expect("write lock poisoned");
            let batch_len = updates.len();
            let conn = Connection::new(&db).context("batch write connection")?;
            if sig_filter.needs_refresh() {
                sig_filter.refresh(&conn);
            }
            conn.query("BEGIN TRANSACTION").context("begin batch transaction")?;
            let mut errors = 0u32;
            // lbug rolls the entire transaction back on the first
            // statement-level error; a Rust-level failure inside
            // write_blocking (e.g. unparseable payload) leaves the
            // transaction alive. Only the COMMIT result tells us which
            // happened, so collect failures and decide after COMMIT.
            let mut failed_updates: Vec<TelemetryUpdate> = Vec::new();
            let mut committed_metric_events: Vec<BonsaiEvent> = Vec::new();
            for update in &updates {
                metrics::counter!("bonsai_telemetry_updates_total", "target" => update.target.clone())
                    .increment(1);
                let mut update_metric_outbox = Vec::new();
                if let Err(error) = write_blocking(
                    &conn,
                    update,
                    &event_tx,
                    &corr_buf,
                    &sig_filter,
                    &metric_processor,
                    &mut update_metric_outbox,
                ) {
                    // Log individual failures but keep processing — a single bad update
                    // from buggy device firmware must not poison the entire batch (C-1).
                    tracing::warn!(
                        target = %update.target,
                        path = %update.path,
                        %error,
                        "batched graph write failed (skipped)"
                    );
                    errors += 1;
                    failed_updates.push(update.clone());
                    metrics::counter!("bonsai_graph_write_errors_total", "target" => update.target.clone())
                        .increment(1);
                } else {
                    committed_metric_events.extend(update_metric_outbox);
                }
            }
            match conn.query("COMMIT") {
                Ok(_) => {
                    for event in committed_metric_events {
                        if event_tx.send(event).is_err() {
                            metrics::counter!("bonsai_broadcast_drops_total").increment(1);
                        }
                    }
                    // Batch committed; retry ONLY the failed updates,
                    // each in its own transaction.
                    for update in failed_updates {
                        retry_update_individually(
                            &db,
                            update,
                            &event_tx,
                            &corr_buf,
                            &sig_filter,
                            &metric_processor,
                        );
                    }
                    if errors > 0 {
                        tracing::debug!(errors, "batch committed with per-update retries");
                    }
                }
                Err(commit_error) => {
                    let txn_dead = commit_error
                        .to_string()
                        .contains("No active transaction");
                    drop(conn);
                    if txn_dead {
                        // The transaction died mid-batch (a tolerated
                        // sub-write error rolled it back); updates after
                        // that point already auto-committed per
                        // statement. Retry only the failed updates.
                        tracing::warn!(
                            %commit_error,
                            batch_len,
                            errors,
                            "batch transaction died mid-write; retrying failed updates individually"
                        );
                        for update in failed_updates {
                            retry_update_individually(
                                &db,
                                update,
                                &event_tx,
                                &corr_buf,
                                &sig_filter,
                                &metric_processor,
                            );
                        }
                    } else {
                        tracing::warn!(
                            %commit_error,
                            batch_len,
                            errors,
                            "batch transaction failed; retrying all updates individually"
                        );
                        for update in updates {
                            retry_update_individually(
                                &db,
                                update,
                                &event_tx,
                                &corr_buf,
                                &sig_filter,
                                &metric_processor,
                            );
                        }
                    }
                }
            }
            metrics::histogram!("bonsai_graph_batch_write_latency_seconds")
                .record(t0.elapsed().as_secs_f64());
            Ok::<(), anyhow::Error>(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn write_subscription_status(&self, status: SubscriptionStatusWrite) -> Result<()> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("subscription status write connection")?;
            write_subscription_status_blocking(&conn, status)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Supersede persisted SubscriptionStatus rows for `device_address`
    /// whose (path, origin, mode, interval) is not in `keep`. Used by the
    /// subscription verifier on plan registration so statuses persisted by
    /// an obsolete plan — including rows surviving a restart, where the
    /// verifier's in-memory `tracked` map is empty — are not left
    /// displayed as current.
    pub async fn supersede_subscription_statuses_outside_plan(
        &self,
        device_address: &str,
        keep: &std::collections::HashSet<(String, String, String, i64)>,
    ) -> Result<usize> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        let addr = device_address.to_string();
        let keep = keep.clone();
        let now = now_ns();
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("subscription status supersede connection")?;
            let rows = conn
                .query(&format!(
                    "MATCH (s:SubscriptionStatus {{device_address: '{}'}}) \
                     RETURN s.path, s.origin, s.mode, s.sample_interval_ns, s.status, \
                            s.first_observed_at, s.last_observed_at",
                    addr.replace('\'', "\\'")
                ))
                .context("query subscription statuses")?;
            let mut superseded = 0usize;
            for row in rows {
                let path = match &row[0] {
                    Value::String(s) => s.clone(),
                    _ => continue,
                };
                let origin = match &row[1] {
                    Value::String(s) => s.clone(),
                    _ => String::new(),
                };
                let mode = match &row[2] {
                    Value::String(s) => s.clone(),
                    _ => String::new(),
                };
                let interval = match &row[3] {
                    Value::Int64(n) => *n,
                    _ => 0,
                };
                if keep.contains(&(path.clone(), origin.clone(), mode.clone(), interval)) {
                    continue;
                }
                let first = {
                    let t = read_ts_ns(&row[5]);
                    if t > 0 { t } else { now }
                };
                let last = {
                    let t = read_ts_ns(&row[6]);
                    if t > 0 { t } else { now }
                };
                write_subscription_status_blocking(
                    &conn,
                    SubscriptionStatusWrite {
                        device_address: addr.clone(),
                        path,
                        origin,
                        mode,
                        sample_interval_ns: interval,
                        status: "superseded".to_string(),
                        first_observed_at_ns: first,
                        last_observed_at_ns: last,
                        updated_at_ns: now,
                    },
                )?;
                superseded += 1;
            }
            Ok(superseded)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Expire persisted subscription statuses that claimed current
    /// coverage under the previous boot's sessions (M5.2B review B5).
    /// Nothing is current until new verified evidence arrives, so
    /// `observed`/`deleted`/`pending`/`subscribed_but_silent` rows become
    /// `stale`; `superseded` rows are already non-current.
    pub async fn expire_subscription_statuses_on_boot(&self) -> Result<usize> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        let now = now_ns();
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("subscription status expire connection")?;
            let rows = conn
                .query(
                    "MATCH (s:SubscriptionStatus) \
                     WHERE s.status IN ['observed', 'deleted', 'pending', 'subscribed_but_silent'] \
                     RETURN s.id, s.device_address, s.path, s.origin, s.mode, \
                            s.sample_interval_ns, s.status, s.first_observed_at, s.last_observed_at",
                )
                .context("query subscription statuses for boot expiry")?;
            let mut expired = 0usize;
            for row in rows {
                let id = match &row[0] {
                    Value::String(s) => s.clone(),
                    _ => continue,
                };
                let addr = match &row[1] {
                    Value::String(s) => s.clone(),
                    _ => String::new(),
                };
                let path = match &row[2] {
                    Value::String(s) => s.clone(),
                    _ => String::new(),
                };
                let origin = match &row[3] {
                    Value::String(s) => s.clone(),
                    _ => String::new(),
                };
                let mode = match &row[4] {
                    Value::String(s) => s.clone(),
                    _ => String::new(),
                };
                let interval = match &row[5] {
                    Value::Int64(n) => *n,
                    _ => 0,
                };
                let first = {
                    let t = read_ts_ns(&row[7]);
                    if t > 0 { t } else { now }
                };
                let last = {
                    let t = read_ts_ns(&row[8]);
                    if t > 0 { t } else { now }
                };
                write_subscription_status_blocking(
                    &conn,
                    SubscriptionStatusWrite {
                        device_address: addr,
                        path,
                        origin,
                        mode,
                        sample_interval_ns: interval,
                        status: "stale".to_string(),
                        first_observed_at_ns: first,
                        last_observed_at_ns: last,
                        updated_at_ns: now,
                    },
                )?;
                expired += 1;
                let _ = id;
            }
            Ok(expired)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    // ── saved queries ─────────────────────────────────────────────────────────

    pub async fn list_saved_queries(&self) -> Result<Vec<SavedQueryRecord>> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("list_saved_queries connection")?;
            let rows = conn
                .query(
                    "MATCH (q:SavedQuery) \
                     RETURN q.id, q.name, q.description, q.cypher, \
                            q.created_at, q.last_run_at, q.last_result_count \
                     ORDER BY q.name",
                )
                .context("list_saved_queries query")?;
            Ok::<_, anyhow::Error>(
                rows.map(|r| SavedQueryRecord {
                    id: read_str(&r[0]),
                    name: read_str(&r[1]),
                    description: read_str(&r[2]),
                    cypher: read_str(&r[3]),
                    created_at_ns: read_ts_ns(&r[4]),
                    last_run_at_ns: read_ts_ns(&r[5]),
                    last_result_count: match &r[6] {
                        Value::Int64(n) => *n,
                        Value::Int32(n) => *n as i64,
                        _ => 0,
                    },
                })
                .collect(),
            )
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn create_saved_query(
        &self,
        name: String,
        description: String,
        cypher: String,
    ) -> Result<SavedQueryRecord> {
        // Validate before hitting the DB
        crate::graph::explorer::validate_query(&cypher).map_err(|e| anyhow::anyhow!("{}", e))?;

        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("create_saved_query connection")?;
            let id = Uuid::new_v4().to_string();
            let now = ts(now_ns());
            let mut stmt = conn
                .prepare(
                    "CREATE (q:SavedQuery {id: $id, name: $name, description: $description, \
                     cypher: $cypher, created_at: $ts, last_run_at: $ts, \
                     last_result_count: 0})",
                )
                .context("create_saved_query prepare")?;
            conn.execute(
                &mut stmt,
                vec![
                    ("id", Value::String(id.clone())),
                    ("name", Value::String(name.clone())),
                    ("description", Value::String(description.clone())),
                    ("cypher", Value::String(cypher.clone())),
                    ("ts", now),
                ],
            )
            .context("create_saved_query execute")?;
            Ok::<_, anyhow::Error>(SavedQueryRecord {
                id,
                name,
                description,
                cypher,
                created_at_ns: now_ns(),
                last_run_at_ns: 0,
                last_result_count: 0,
            })
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn delete_saved_query(&self, id: String) -> Result<()> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("delete_saved_query connection")?;
            let mut stmt = conn
                .prepare("MATCH (q:SavedQuery {id: $id}) DELETE q")
                .context("delete_saved_query prepare")?;
            conn.execute(&mut stmt, vec![("id", Value::String(id))])
                .context("delete_saved_query execute")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn mark_saved_query_run(&self, id: String, result_count: i64) -> Result<()> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("mark_saved_query_run connection")?;
            let now = ts(now_ns());
            let mut stmt = conn
                .prepare(
                    "MATCH (q:SavedQuery {id: $id}) \
                     SET q.last_run_at = $ts, q.last_result_count = $count",
                )
                .context("mark_saved_query_run prepare")?;
            conn.execute(
                &mut stmt,
                vec![
                    ("id", Value::String(id)),
                    ("ts", now),
                    ("count", Value::Int64(result_count)),
                ],
            )
            .context("mark_saved_query_run execute")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Upsert a batch of device embedding vectors. Each record is keyed by
    /// (device_address, version); re-inserting the same key overwrites the prior vector.
    pub async fn write_device_embeddings(&self, records: Vec<EmbeddingRecord>) -> Result<()> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("write_device_embeddings connection")?;
            let mut stmt = conn
                .prepare(
                    "MERGE (e:DeviceEmbedding {id: $id}) \
                     ON CREATE SET \
                       e.device_address = $addr, e.version = $ver, e.algorithm = $algo, \
                       e.dimension = $dim, e.vector_json = $vec, e.computed_at = $ts \
                     ON MATCH SET \
                       e.algorithm = $algo, e.dimension = $dim, \
                       e.vector_json = $vec, e.computed_at = $ts",
                )
                .context("write_device_embeddings prepare")?;
            for rec in &records {
                let vec_json =
                    serde_json::to_string(&rec.vector).context("serialise embedding vector")?;
                let id = format!("{}:{}", rec.device_address, rec.version);
                conn.execute(
                    &mut stmt,
                    vec![
                        ("id", Value::String(id)),
                        ("addr", Value::String(rec.device_address.clone())),
                        ("ver", Value::String(rec.version.clone())),
                        ("algo", Value::String(rec.algorithm.clone())),
                        ("dim", Value::Int64(rec.dimension)),
                        ("vec", Value::String(vec_json)),
                        ("ts", ts(rec.computed_at_ns)),
                    ],
                )
                .context("write_device_embeddings execute")?;
            }
            info!(count = records.len(), "device embeddings upserted");
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Return all stored embeddings for a device, newest first.
    pub async fn list_device_embeddings(
        &self,
        device_address: String,
    ) -> Result<Vec<EmbeddingRecord>> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("list_device_embeddings connection")?;
            let mut stmt = conn
                .prepare(
                    "MATCH (e:DeviceEmbedding {device_address: $addr}) \
                     RETURN e.device_address, e.version, e.algorithm, \
                            e.dimension, e.vector_json, e.computed_at \
                     ORDER BY e.computed_at DESC",
                )
                .context("list_device_embeddings prepare")?;
            let rows: Vec<_> = conn
                .execute(&mut stmt, vec![("addr", Value::String(device_address))])
                .context("list_device_embeddings execute")?
                .collect();
            rows.iter()
                .map(|r| {
                    let vec: Vec<f64> = serde_json::from_str(&read_str(&r[4])).unwrap_or_default();
                    Ok(EmbeddingRecord {
                        device_address: read_str(&r[0]),
                        version: read_str(&r[1]),
                        algorithm: read_str(&r[2]),
                        dimension: match &r[3] {
                            Value::Int64(n) => *n,
                            Value::Int32(n) => *n as i64,
                            _ => 0,
                        },
                        vector: vec,
                        computed_at_ns: read_ts_ns(&r[5]),
                    })
                })
                .collect::<Result<Vec<_>>>()
        })
        .await
        .context("spawn_blocking panicked")?
    }

    // ── ShunRule CRUD (D4-2 T1) ───────────────────────────────────────────────

    /// Return all ShunRule nodes ordered by created_at descending.
    /// D4-7 T1: List all ConfigItems optionally filtered by config_class.
    pub async fn list_config_items(
        &self,
        config_class: Option<String>,
    ) -> Result<Vec<ConfigItemRecord>> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("config items connection")?;
            let rows = match &config_class {
                Some(cls) => {
                    let mut stmt = conn.prepare(
                        "MATCH (c:ConfigItem) WHERE c.config_class = $cls \
                         RETURN c.id, c.config_class, c.vendor, c.name, c.version, \
                                c.content_json, c.enabled, c.created_by",
                    )?;
                    conn.execute(&mut stmt, vec![("cls", Value::String(cls.clone()))])?
                }
                None => conn.query(
                    "MATCH (c:ConfigItem) \
                     RETURN c.id, c.config_class, c.vendor, c.name, c.version, \
                            c.content_json, c.enabled, c.created_by",
                )?,
            };
            let mut out = Vec::new();
            for row in rows {
                out.push(ConfigItemRecord {
                    id: read_str(&row[0]),
                    config_class: read_str(&row[1]),
                    vendor: read_str(&row[2]),
                    name: read_str(&row[3]),
                    version: read_str(&row[4]),
                    content_json: read_str(&row[5]),
                    enabled: match &row[6] {
                        lbug::Value::Bool(b) => *b,
                        _ => true,
                    },
                    created_by: read_str(&row[7]),
                });
            }
            Ok(out)
        })
        .await
        .context("list_config_items task")?
    }

    /// Bounded scan of enabled items in one class. This is intended for
    /// work-queue-like state where terminal rows are disabled; it is not a
    /// general replacement for exact `get_config_item` lookups.
    pub async fn list_enabled_config_items_bounded(
        &self,
        config_class: &str,
        limit: u32,
    ) -> Result<Vec<ConfigItemRecord>> {
        let db = Arc::clone(&self.db);
        let config_class = config_class.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("enabled config items connection")?;
            let cypher = format!(
                "MATCH (c:ConfigItem)                  WHERE c.config_class = $cls AND c.enabled = true                  RETURN c.id, c.config_class, c.vendor, c.name, c.version,                         c.content_json, c.enabled, c.created_by                  ORDER BY c.name LIMIT {limit}"
            );
            let mut stmt = conn.prepare(&cypher)?;
            let rows = conn.execute(&mut stmt, vec![("cls", Value::String(config_class))])?;
            let mut out = Vec::new();
            for row in rows {
                out.push(ConfigItemRecord {
                    id: read_str(&row[0]),
                    config_class: read_str(&row[1]),
                    vendor: read_str(&row[2]),
                    name: read_str(&row[3]),
                    version: read_str(&row[4]),
                    content_json: read_str(&row[5]),
                    enabled: match &row[6] {
                        lbug::Value::Bool(b) => *b,
                        _ => true,
                    },
                    created_by: read_str(&row[7]),
                });
            }
            Ok(out)
        })
        .await
        .context("list_enabled_config_items_bounded task")?
    }

    /// Bounded scan of disabled items in one internal class. Reclamation users
    /// must still validate the exact class/id before deletion.
    pub async fn list_disabled_config_items_bounded(
        &self,
        config_class: &str,
        limit: u32,
    ) -> Result<Vec<ConfigItemRecord>> {
        let db = Arc::clone(&self.db);
        let config_class = config_class.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("disabled config items connection")?;
            let cypher = format!(
                "MATCH (c:ConfigItem) WHERE c.config_class = $cls AND c.enabled = false                  RETURN c.id, c.config_class, c.vendor, c.name, c.version,                         c.content_json, c.enabled, c.created_by                  ORDER BY c.name LIMIT {limit}"
            );
            let mut stmt = conn.prepare(&cypher)?;
            let rows = conn.execute(&mut stmt, vec![("cls", Value::String(config_class))])?;
            let mut out = Vec::new();
            for row in rows {
                out.push(ConfigItemRecord {
                    id: read_str(&row[0]),
                    config_class: read_str(&row[1]),
                    vendor: read_str(&row[2]),
                    name: read_str(&row[3]),
                    version: read_str(&row[4]),
                    content_json: read_str(&row[5]),
                    enabled: false,
                    created_by: read_str(&row[7]),
                });
            }
            Ok(out)
        })
        .await
        .context("list_disabled_config_items_bounded task")?
    }

    /// Delete one internal ConfigItem only when every caller-supplied
    /// precondition still holds inside the same serialized transaction as the
    /// delete. This narrow primitive exists for bounded reclaimers; it is not
    /// a general configuration deletion API. A mismatch is a negative result,
    /// not an error, because reclamation races are expected ownership events.
    pub async fn delete_config_item_if_contract(
        &self,
        contract: ConfigItemDeleteContract,
    ) -> Result<bool> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("config conditional delete connection")?;
            conn.query("BEGIN TRANSACTION")
                .context("begin config conditional delete transaction")?;
            let outcome = (|| -> Result<bool> {
                let mut lookup = conn.prepare(
                    "MATCH (c:ConfigItem {id: $id})                      RETURN c.config_class, c.version, c.content_json, c.enabled",
                )?;
                let row = conn
                    .execute(
                        &mut lookup,
                        vec![("id", Value::String(contract.id.clone()))],
                    )?
                    .next();
                let Some(row) = row else {
                    conn.query("ROLLBACK")?;
                    return Ok(false);
                };
                let enabled = match &row[3] {
                    lbug::Value::Bool(value) => *value,
                    _ => true,
                };
                let exact = read_str(&row[0]) == contract.config_class
                    && read_str(&row[1]) == contract.expected_version
                    && read_str(&row[2]) == contract.expected_content_json
                    && (!contract.require_disabled || !enabled);
                if !exact {
                    conn.query("ROLLBACK")?;
                    return Ok(false);
                }
                if let Some((index_id, index_class, forbidden_token)) =
                    contract.active_reference.as_ref()
                {
                    let mut index_lookup = conn.prepare(
                        "MATCH (c:ConfigItem {id: $id})                          RETURN c.config_class, c.content_json, c.enabled",
                    )?;
                    let index_row = conn
                        .execute(&mut index_lookup, vec![("id", Value::String(index_id.clone()))])?
                        .next();
                    let Some(index_row) = index_row else {
                        // A missing index cannot prove that the payload is unreferenced.
                        conn.query("ROLLBACK")?;
                        return Ok(false);
                    };
                    let index_enabled = match &index_row[2] {
                        lbug::Value::Bool(value) => *value,
                        _ => true,
                    };
                    let index_content = read_str(&index_row[1]);
                    let unreferenced = read_str(&index_row[0]) == *index_class
                        && index_enabled
                        && !index_content.contains(forbidden_token);
                    if !unreferenced {
                        conn.query("ROLLBACK")?;
                        return Ok(false);
                    }
                }
                let mut delete = conn.prepare(
                    "MATCH (c:ConfigItem {id: $id}) WHERE c.config_class = $cls DETACH DELETE c",
                )?;
                conn.execute(
                    &mut delete,
                    vec![
                        ("id", Value::String(contract.id.clone())),
                        ("cls", Value::String(contract.config_class.clone())),
                    ],
                )?;
                conn.query("COMMIT")?;
                Ok(true)
            })();
            match outcome {
                Ok(value) => Ok(value),
                Err(error) => {
                    let _ = conn.query("ROLLBACK");
                    Err(error)
                }
            }
        })
        .await
        .context("delete_config_item_if_contract task")?
    }

    /// Bounded scan of enabled items in one class with a exact substring
    /// prefilter applied before ordering/limit. This is intended for canonical
    /// identity tokens inside small internal JSON state records; it is not a
    /// general JSON query language.
    pub async fn list_enabled_config_items_containing_bounded(
        &self,
        config_class: &str,
        required_substring: &str,
        limit: u32,
    ) -> Result<Vec<ConfigItemRecord>> {
        let db = Arc::clone(&self.db);
        let config_class = config_class.to_string();
        let required_substring = required_substring.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("enabled filtered config items connection")?;
            let cypher = format!(
                "MATCH (c:ConfigItem) WHERE c.config_class = $cls AND c.enabled = true                    AND c.content_json CONTAINS $needle                  RETURN c.id, c.config_class, c.vendor, c.name, c.version,                         c.content_json, c.enabled, c.created_by                  ORDER BY c.name LIMIT {limit}"
            );
            let mut stmt = conn.prepare(&cypher)?;
            let rows = conn.execute(
                &mut stmt,
                vec![
                    ("cls", Value::String(config_class)),
                    ("needle", Value::String(required_substring)),
                ],
            )?;
            let mut out = Vec::new();
            for row in rows {
                out.push(ConfigItemRecord {
                    id: read_str(&row[0]),
                    config_class: read_str(&row[1]),
                    vendor: read_str(&row[2]),
                    name: read_str(&row[3]),
                    version: read_str(&row[4]),
                    content_json: read_str(&row[5]),
                    enabled: true,
                    created_by: read_str(&row[7]),
                });
            }
            Ok(out)
        })
        .await
        .context("list_enabled_config_items_containing_bounded task")?
    }

    /// Delete one detection only when its stable identity, rule and exact
    /// serialized features still match inside the store write transaction.
    /// This narrow primitive supports lifecycle reclamation of immutable
    /// analytical results without risking deletion of a rewritten/updated row.
    pub async fn delete_detection_if_exact_content(
        &self,
        detection_id: &str,
        rule_id: &str,
        expected_features_json: &str,
    ) -> Result<bool> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        let detection_id = detection_id.to_string();
        let rule_id = rule_id.to_string();
        let expected_features_json = expected_features_json.to_string();
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("detection conditional delete connection")?;
            conn.query("BEGIN TRANSACTION")
                .context("begin detection conditional delete transaction")?;
            let outcome = (|| -> Result<bool> {
                let mut lookup = conn.prepare(
                    "MATCH (e:DetectionEvent {id: $id}) RETURN e.rule_id, e.features_json",
                )?;
                let row = conn
                    .execute(
                        &mut lookup,
                        vec![("id", Value::String(detection_id.clone()))],
                    )?
                    .next();
                let Some(row) = row else {
                    conn.query("ROLLBACK")?;
                    return Ok(false);
                };
                if read_str(&row[0]) != rule_id || read_str(&row[1]) != expected_features_json {
                    conn.query("ROLLBACK")?;
                    return Ok(false);
                }
                let mut delete = conn.prepare(
                    "MATCH (e:DetectionEvent {id: $id}) WHERE e.rule_id = $rule DETACH DELETE e",
                )?;
                conn.execute(
                    &mut delete,
                    vec![
                        ("id", Value::String(detection_id)),
                        ("rule", Value::String(rule_id)),
                    ],
                )?;
                conn.query("COMMIT")?;
                Ok(true)
            })();
            match outcome {
                Ok(value) => Ok(value),
                Err(error) => {
                    let _ = conn.query("ROLLBACK");
                    Err(error)
                }
            }
        })
        .await
        .context("delete_detection_if_exact_content task")?
    }

    /// Bounded deterministic page of enabled ConfigItems in one class ordered
    /// by `name`. Passing the last returned name as `after_name` rotates the
    /// scan without repeatedly rereading the lexicographically first window.
    pub async fn list_enabled_config_items_after_name_bounded(
        &self,
        config_class: &str,
        after_name: &str,
        limit: u32,
    ) -> Result<Vec<ConfigItemRecord>> {
        let db = Arc::clone(&self.db);
        let config_class = config_class.to_string();
        let after_name = after_name.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("paged enabled config items connection")?;
            let cypher = if after_name.is_empty() {
                format!(
                    "MATCH (c:ConfigItem) WHERE c.config_class = $cls AND c.enabled = true                      RETURN c.id, c.config_class, c.vendor, c.name, c.version, c.content_json, c.enabled, c.created_by                      ORDER BY c.name LIMIT {limit}"
                )
            } else {
                format!(
                    "MATCH (c:ConfigItem) WHERE c.config_class = $cls AND c.enabled = true AND c.name > $after                      RETURN c.id, c.config_class, c.vendor, c.name, c.version, c.content_json, c.enabled, c.created_by                      ORDER BY c.name LIMIT {limit}"
                )
            };
            let mut stmt = conn.prepare(&cypher)?;
            let mut params = vec![("cls", Value::String(config_class))];
            if !after_name.is_empty() {
                params.push(("after", Value::String(after_name)));
            }
            let rows = conn.execute(&mut stmt, params)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(ConfigItemRecord {
                    id: read_str(&row[0]),
                    config_class: read_str(&row[1]),
                    vendor: read_str(&row[2]),
                    name: read_str(&row[3]),
                    version: read_str(&row[4]),
                    content_json: read_str(&row[5]),
                    enabled: true,
                    created_by: read_str(&row[7]),
                });
            }
            Ok(out)
        })
        .await
        .context("list_enabled_config_items_after_name_bounded task")?
    }

    /// Exact count of all rows in a small internal ConfigItem class. This is
    /// used only for admission ceilings on bounded control-plane state.
    pub async fn count_config_items(&self, config_class: &str) -> Result<u64> {
        let db = Arc::clone(&self.db);
        let config_class = config_class.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("config item count connection")?;
            let mut stmt =
                conn.prepare("MATCH (c:ConfigItem) WHERE c.config_class = $cls RETURN count(c)")?;
            let row = conn
                .execute(&mut stmt, vec![("cls", Value::String(config_class))])?
                .next()
                .context("config item count returned no row")?;
            let count = match &row[0] {
                lbug::Value::Int64(v) => *v as u64,
                lbug::Value::UInt64(v) => *v,
                other => anyhow::bail!("unexpected config item count type: {other:?}"),
            };
            Ok(count)
        })
        .await
        .context("count_config_items task")?
    }

    /// Point lookup for one ConfigItem by primary id. Use this instead of
    /// class-wide scans when the caller already knows the exact record key.
    pub async fn get_config_item(&self, id: &str) -> Result<Option<ConfigItemRecord>> {
        let db = Arc::clone(&self.db);
        let id = id.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("config item lookup connection")?;
            let mut stmt = conn.prepare(
                "MATCH (c:ConfigItem {id: $id}) \
                 RETURN c.id, c.config_class, c.vendor, c.name, c.version, \
                        c.content_json, c.enabled, c.created_by",
            )?;
            Ok(conn
                .execute(&mut stmt, vec![("id", Value::String(id))])?
                .next()
                .map(|row| ConfigItemRecord {
                    id: read_str(&row[0]),
                    config_class: read_str(&row[1]),
                    vendor: read_str(&row[2]),
                    name: read_str(&row[3]),
                    version: read_str(&row[4]),
                    content_json: read_str(&row[5]),
                    enabled: match &row[6] {
                        lbug::Value::Bool(b) => *b,
                        _ => true,
                    },
                    created_by: read_str(&row[7]),
                }))
        })
        .await
        .context("get_config_item task")?
    }

    /// Coherent point lookup for a small explicit set of ConfigItem ids.
    /// The reads occur inside one blocking store operation while holding the
    /// store write lock, so a concurrent compare/write publication cannot be
    /// observed as a mismatched pair. This is intentionally narrow: it is not
    /// a class scan or a general snapshot API.
    pub async fn get_config_items_coherent(
        &self,
        ids: &[String],
    ) -> Result<BTreeMap<String, Option<ConfigItemRecord>>> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        let ids = ids.to_vec();
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("coherent config lookup connection")?;
            let mut out = BTreeMap::new();
            for id in ids {
                let mut stmt = conn.prepare(
                    "MATCH (c:ConfigItem {id: $id}) \
                     RETURN c.id, c.config_class, c.vendor, c.name, c.version, \
                            c.content_json, c.enabled, c.created_by",
                )?;
                let row = conn
                    .execute(&mut stmt, vec![("id", Value::String(id.clone()))])?
                    .next()
                    .map(|row| ConfigItemRecord {
                        id: read_str(&row[0]),
                        config_class: read_str(&row[1]),
                        vendor: read_str(&row[2]),
                        name: read_str(&row[3]),
                        version: read_str(&row[4]),
                        content_json: read_str(&row[5]),
                        enabled: match &row[6] {
                            lbug::Value::Bool(b) => *b,
                            _ => true,
                        },
                        created_by: read_str(&row[7]),
                    });
                out.insert(id, row);
            }
            Ok(out)
        })
        .await
        .context("get_config_items_coherent task")?
    }

    /// Serialized compare-and-write transaction over a small explicit set of
    /// ConfigItem ids. The ids are point-read inside the store write lock and
    /// transaction; the caller inspects them and returns the replacement rows
    /// plus its result. This is the smallest reusable primitive for features
    /// that must reject stale/replayed state at the persistence boundary
    /// rather than after a separate read.
    ///
    /// The closure is synchronous because it executes inside the blocking
    /// store transaction. It must remain small and must not perform I/O.
    /// Replacement ids outside the declared id set are rejected. Protected
    /// ConfigItem structural rules are still enforced for every row.
    pub async fn compare_write_config_items<F, R>(&self, ids: Vec<String>, f: F) -> Result<R>
    where
        F: FnOnce(BTreeMap<String, Option<ConfigItemRecord>>) -> Result<(Vec<ConfigItemRecord>, R)>
            + Send
            + 'static,
        R: Send + 'static,
    {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("config compare-write connection")?;
            conn.query("BEGIN TRANSACTION")
                .context("begin config compare-write transaction")?;
            let result = (|| {
                let mut existing = BTreeMap::new();
                for id in &ids {
                    let mut stmt = conn.prepare(
                        "MATCH (c:ConfigItem {id: $id}) \
                         RETURN c.id, c.config_class, c.vendor, c.name, c.version, \
                                c.content_json, c.enabled, c.created_by",
                    )?;
                    let row = conn
                        .execute(&mut stmt, vec![("id", Value::String(id.clone()))])?
                        .next()
                        .map(|row| ConfigItemRecord {
                            id: read_str(&row[0]),
                            config_class: read_str(&row[1]),
                            vendor: read_str(&row[2]),
                            name: read_str(&row[3]),
                            version: read_str(&row[4]),
                            content_json: read_str(&row[5]),
                            enabled: match &row[6] {
                                lbug::Value::Bool(b) => *b,
                                _ => true,
                            },
                            created_by: read_str(&row[7]),
                        });
                    existing.insert(id.clone(), row);
                }
                let (writes, output) = f(existing)?;
                for item in &writes {
                    if !ids.iter().any(|id| id == &item.id) {
                        anyhow::bail!(
                            "config compare-write attempted to write undeclared id '{}'",
                            item.id
                        );
                    }
                    upsert_config_item_guarded(&conn, item, false, None)
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                }
                Ok::<_, anyhow::Error>(output)
            })();
            match result {
                Ok(output) => {
                    conn.query("COMMIT")
                        .context("commit config compare-write transaction")?;
                    Ok(output)
                }
                Err(error) => {
                    let _ = conn.query("ROLLBACK");
                    Err(error)
                }
            }
        })
        .await
        .context("compare_write_config_items task")?
    }

    /// Targeted `(name, config_class)` lookup for a single ConfigItem id.
    /// Used by the request boundary to select the correct rejection
    /// status for credential classes before the allowlist check; the
    /// authoritative authorization decision still happens inside
    /// `upsert_config_item_authorized` under the write lock.
    pub async fn config_item_identity(&self, id: &str) -> Result<Option<(String, String)>> {
        let db = Arc::clone(&self.db);
        let id = id.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("config item identity connection")?;
            let mut stmt =
                conn.prepare("MATCH (c:ConfigItem {id: $id}) RETURN c.name, c.config_class")?;
            Ok(conn
                .execute(&mut stmt, vec![("id", Value::String(id))])?
                .next()
                .map(|row| (read_str(&row[0]), read_str(&row[1]))))
        })
        .await
        .context("config_item_identity task")?
    }

    /// D4-7 T4: Load raw YAML content strings for a config_class.
    /// Returns `Vec<(name, yaml_content)>` for enabled items only.
    /// The content_json field is a JSON-escaped YAML string; this unwraps it.
    pub async fn load_config_yaml_by_class(
        &self,
        config_class: &str,
    ) -> Result<Vec<(String, String)>> {
        let items = self
            .list_config_items(Some(config_class.to_string()))
            .await?;
        let mut out = Vec::new();
        for item in items {
            if !item.enabled {
                continue;
            }
            // content_json is a JSON string wrapping YAML text (via serde_json::to_string)
            let yaml: String =
                serde_json::from_str(&item.content_json).unwrap_or(item.content_json.clone());
            out.push((item.name, yaml));
        }
        Ok(out)
    }

    /// D4-7 T1: Upsert a single ConfigItem (insert or update by id).
    ///
    /// F7/F8 + SEC-03 structural isolation: the MERGE matches on `id`
    /// and ON MATCH retains the stored `name`/`config_class` — so the
    /// guard must validate the EFFECTIVE PERSISTED identity (existing
    /// row's name when the id already exists, incoming name only on
    /// create), looked up inside the same write boundary as the
    /// mutation. A caller-supplied harmless name can therefore never
    /// select an existing protected record by id and rewrite its
    /// content.
    ///
    /// A protected effective identity may only be written by a strictly
    /// validated migration tombstone bound to that exact persisted
    /// record (schema + identity + verified AuthStore counterpart —
    /// SEC-04). Protected names can never be CREATED through this path.
    pub async fn upsert_config_item(&self, item: ConfigItemRecord) -> Result<()> {
        // Counterpart evidence is verified before the write boundary:
        // the AuthStore is reachable through &self only here, and
        // counterpart rows are never deleted so the check cannot go
        // stale before the guarded write commits.
        let tombstone_counterpart_ok = crate::auth_store::is_migration_tombstone(&item)
            && self.auth_store.verify_tombstone_counterpart(&item).is_ok();
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("upsert config item connection")?;
            upsert_config_item_guarded(&conn, &item, tombstone_counterpart_ok, None)
                .map_err(|e| anyhow::anyhow!("{e}"))
        })
        .await
        .context("upsert_config_item task")?
    }

    /// SEC-20/WP1.3: authorized configuration mutation boundary for the
    /// generic config API. The effective persisted identity is resolved
    /// by a TARGETED id lookup and every authorization decision —
    /// admin-only sensitive classes/protected names, retired credential
    /// classes, protected secret names — is enforced INSIDE the same
    /// write lock that performs the MERGE, so no check/write race can
    /// smuggle a protected write (e.g. an Operator reusing the id of
    /// `routing_service_url` with innocuous incoming fields, or a
    /// concurrent mutation between authorization and write).
    ///
    /// `admin` is the caller's already-authenticated authority level;
    /// `false` restricts writes whose effective identity is sensitive
    /// or protected. Structural protections (retired classes, protected
    /// secret names, verified-tombstone binding) apply to every caller.
    pub async fn upsert_config_item_authorized(
        &self,
        item: ConfigItemRecord,
        admin: bool,
    ) -> Result<(), ConfigWriteRejection> {
        let tombstone_counterpart_ok = crate::auth_store::is_migration_tombstone(&item)
            && self.auth_store.verify_tombstone_counterpart(&item).is_ok();
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db)
                .context("upsert config item connection")
                .map_err(ConfigWriteRejection::Store)?;
            upsert_config_item_guarded(&conn, &item, tombstone_counterpart_ok, Some(admin))
        })
        .await
        .map_err(|e| ConfigWriteRejection::Store(anyhow::anyhow!("upsert task join: {e}")))?
    }

    /// Write a ConfigItem bypassing the protected-name guard.
    ///
    /// Intended ONLY for AuthStore migration fixtures/tests and audited
    /// legacy-import tooling that must reproduce pre-migration graph
    /// state. Never call from request-serving paths — the guarded
    /// `upsert_config_item` is the only supported write entry point.
    pub async fn upsert_config_item_unchecked(&self, item: ConfigItemRecord) -> Result<()> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock poisoned");
            let conn = Connection::new(&db).context("upsert config item connection")?;
            merge_config_item(&conn, &item)
        })
        .await
        .context("upsert_config_item task")?
    }

    /// D4-7 T2: Boot-time YAML migration.
    /// Scans YAML config directories and upserts each file as a ConfigItem.
    /// Idempotent: re-running does not duplicate entries (MERGE by id).
    /// Called once at startup before serving requests.
    pub async fn migrate_yaml_config(&self, config_base: &str) -> Result<usize> {
        use std::fs;
        use std::path::Path;

        let dirs: &[(&str, &str)] = &[
            ("syslog_pattern", "syslog_patterns"),
            ("snmp_oid_pattern", "snmp_oid_patterns"),
            ("gnmi_path_profile", "path_profiles"),
            ("synthesizer_rule", "synthesizer_rules"),
            ("vendor_state_mapping", "vendor_state_mapping"),
            ("gnmi_known_issues", "gnmi_known_issues"),
        ];

        let mut count = 0usize;
        for (config_class, subdir) in dirs {
            let dir_path = Path::new(config_base).join(subdir);
            let Ok(entries) = fs::read_dir(&dir_path) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
                    continue;
                }
                let Ok(raw) = fs::read_to_string(&path) else {
                    continue;
                };
                let stem = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("unknown")
                    .to_string();
                let id = format!("{config_class}:{stem}");
                // Wrap raw YAML as JSON string for storage
                let content_json = serde_json::to_string(&raw).unwrap_or_default();
                let item = ConfigItemRecord {
                    id,
                    config_class: config_class.to_string(),
                    vendor: String::new(),
                    name: stem,
                    version: "1".to_string(),
                    content_json,
                    enabled: true,
                    created_by: "boot_migration".to_string(),
                };
                self.upsert_config_item(item).await?;
                count += 1;
            }
        }

        // Also migrate playbooks
        let playbook_dir = Path::new("playbooks").join("library");
        if let Ok(entries) = fs::read_dir(&playbook_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
                    continue;
                }
                let Ok(raw) = fs::read_to_string(&path) else {
                    continue;
                };
                let stem = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("unknown")
                    .to_string();
                let id = format!("playbook:{stem}");
                let content_json = serde_json::to_string(&raw).unwrap_or_default();
                let item = ConfigItemRecord {
                    id,
                    config_class: "playbook".to_string(),
                    vendor: String::new(),
                    name: stem,
                    version: "1".to_string(),
                    content_json,
                    enabled: true,
                    created_by: "boot_migration".to_string(),
                };
                self.upsert_config_item(item).await?;
                count += 1;
            }
        }
        Ok(count)
    }

    pub async fn list_shun_rules(&self) -> Result<Vec<crate::shun::ShunRule>> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("shun rules connection")?;
            let rows = conn
                .query(
                    "MATCH (r:ShunRule) \
                     RETURN r.id, r.scope_type, r.scope_value, r.match_type, r.match_value, \
                            r.action, r.rate_limit_per_min, r.expires_at_ns, r.created_by, \
                            r.created_at_ns, r.enabled \
                     ORDER BY r.created_at_ns DESC",
                )
                .context("list shun rules query")?;
            rows.map(|r| {
                Ok::<_, anyhow::Error>(crate::shun::ShunRule {
                    id: read_str(&r[0]),
                    scope_type: read_str(&r[1]),
                    scope_value: read_str(&r[2]),
                    match_type: read_str(&r[3]),
                    match_value: read_str(&r[4]),
                    action: read_str(&r[5]),
                    rate_limit_per_min: match &r[6] {
                        Value::Int64(n) => *n,
                        Value::Int32(n) => *n as i64,
                        _ => 0,
                    },
                    expires_at_ns: match &r[7] {
                        Value::Int64(n) => *n,
                        Value::Int32(n) => *n as i64,
                        _ => 0,
                    },
                    created_by: read_str(&r[8]),
                    created_at_ns: match &r[9] {
                        Value::Int64(n) => *n,
                        Value::Int32(n) => *n as i64,
                        _ => 0,
                    },
                    enabled: match &r[10] {
                        Value::Bool(b) => *b,
                        _ => true,
                    },
                })
            })
            .collect::<Result<Vec<_>>>()
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Upsert (create or replace) a ShunRule node.
    pub async fn upsert_shun_rule(&self, rule: crate::shun::ShunRule) -> Result<()> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock");
            let conn = Connection::new(&db).context("shun rule write connection")?;
            let mut stmt = conn
                .prepare(
                    "MERGE (r:ShunRule {id: $id}) \
                     SET r.scope_type        = $scope_type, \
                         r.scope_value       = $scope_value, \
                         r.match_type        = $match_type, \
                         r.match_value       = $match_value, \
                         r.action            = $action, \
                         r.rate_limit_per_min = $rate_limit_per_min, \
                         r.expires_at_ns     = $expires_at_ns, \
                         r.created_by        = $created_by, \
                         r.created_at_ns     = $created_at_ns, \
                         r.enabled           = $enabled",
                )
                .context("prepare shun rule upsert")?;
            conn.execute(
                &mut stmt,
                vec![
                    ("id", Value::String(rule.id)),
                    ("scope_type", Value::String(rule.scope_type)),
                    ("scope_value", Value::String(rule.scope_value)),
                    ("match_type", Value::String(rule.match_type)),
                    ("match_value", Value::String(rule.match_value)),
                    ("action", Value::String(rule.action)),
                    ("rate_limit_per_min", Value::Int64(rule.rate_limit_per_min)),
                    ("expires_at_ns", Value::Int64(rule.expires_at_ns)),
                    ("created_by", Value::String(rule.created_by)),
                    ("created_at_ns", Value::Int64(rule.created_at_ns)),
                    ("enabled", Value::Bool(rule.enabled)),
                ],
            )
            .context("execute shun rule upsert")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Delete a ShunRule node by id. Returns true if a row was deleted.
    pub async fn delete_shun_rule(&self, id: String) -> Result<bool> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock");
            let conn = Connection::new(&db).context("shun rule delete connection")?;
            let mut check = conn
                .prepare("MATCH (r:ShunRule {id: $id}) RETURN r.id")
                .context("prepare shun rule check")?;
            let found = conn
                .execute(&mut check, vec![("id", Value::String(id.clone()))])
                .context("execute shun rule check")?
                .next()
                .is_some();
            if found {
                let mut del = conn
                    .prepare("MATCH (r:ShunRule {id: $id}) DELETE r")
                    .context("prepare shun rule delete")?;
                conn.execute(&mut del, vec![("id", Value::String(id))])
                    .context("execute shun rule delete")?;
            }
            Ok::<_, anyhow::Error>(found)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    // ── D4-12 T1: RedundancyGroup helpers ────────────────────────────────────

    pub async fn upsert_redundancy_group(
        &self,
        id: String,
        name: String,
        kind: String,
        protocol: String,
        site_id: String,
        status: String,
        member_count: i32,
        active_count: i32,
        source: String,
    ) -> Result<()> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock");
            let conn = Connection::new(&db).context("upsert_redundancy_group conn")?;
            let now = now_ns();
            let mut stmt = conn
                .prepare(
                    "MERGE (r:RedundancyGroup {id: $id}) \
                 SET r.name=$name, r.kind=$kind, r.protocol=$protocol, \
                     r.site_id=$site, r.status=$status, \
                     r.member_count=$mc, r.active_count=$ac, \
                     r.source=$src, r.discovered_at=coalesce(r.discovered_at,$ts), \
                     r.updated_at=$ts",
                )
                .context("prepare upsert_redundancy_group")?;
            conn.execute(
                &mut stmt,
                vec![
                    ("id", Value::String(id)),
                    ("name", Value::String(name)),
                    ("kind", Value::String(kind)),
                    ("protocol", Value::String(protocol)),
                    ("site", Value::String(site_id)),
                    ("status", Value::String(status)),
                    ("mc", Value::Int32(member_count)),
                    ("ac", Value::Int32(active_count)),
                    ("src", Value::String(source)),
                    ("ts", Value::Int64(now as i64)),
                ],
            )
            .context("execute upsert_redundancy_group")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn write_redundancy_member(
        &self,
        device_address: String,
        group_id: String,
        role: String,
        priority: i32,
        state: String,
    ) -> Result<()> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock");
            let conn = Connection::new(&db).context("write_redundancy_member conn")?;
            let now = now_ns();
            let mut stmt = conn
                .prepare(
                    "MATCH (d:Device {address: $addr}), (g:RedundancyGroup {id: $gid}) \
                 MERGE (d)-[m:MEMBER_OF]->(g) \
                 SET m.role=$role, m.priority=$pri, m.state=$state, m.updated_at=$ts",
                )
                .context("prepare write_redundancy_member")?;
            conn.execute(
                &mut stmt,
                vec![
                    ("addr", Value::String(device_address)),
                    ("gid", Value::String(group_id)),
                    ("role", Value::String(role)),
                    ("pri", Value::Int32(priority)),
                    ("state", Value::String(state)),
                    ("ts", Value::Int64(now as i64)),
                ],
            )
            .context("execute write_redundancy_member")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn list_redundancy_groups(&self) -> Result<Vec<serde_json::Value>> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("list_redundancy_groups conn")?;
            let rows = conn
                .query(
                    "MATCH (g:RedundancyGroup) \
                 RETURN g.id, g.name, g.kind, g.protocol, g.site_id, \
                        g.status, g.member_count, g.active_count, g.source, g.updated_at \
                 ORDER BY g.name",
                )
                .context("list_redundancy_groups query")?;
            let mut out = Vec::new();
            for row in rows {
                out.push(serde_json::json!({
                    "id":           read_str(&row[0]),
                    "name":         read_str(&row[1]),
                    "kind":         read_str(&row[2]),
                    "protocol":     read_str(&row[3]),
                    "site_id":      read_str(&row[4]),
                    "status":       read_str(&row[5]),
                    "member_count": read_i64(&row[6]),
                    "active_count": read_i64(&row[7]),
                    "source":       read_str(&row[8]),
                }));
            }
            Ok::<_, anyhow::Error>(out)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Record a GNN inference score. In production mode with score >= threshold,
    /// also writes a DetectionEvent (rule_id="gnn_anomaly") via the write coordinator.
    /// Returns (score_id, fired_detection).
    pub async fn write_gnn_score(
        &self,
        device_address: String,
        score: f64,
        threshold: f64,
        inference_mode: String,
        model_version: String,
        fired_detection: bool,
    ) -> Result<String> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock");
            let conn = Connection::new(&db).context("write_gnn_score conn")?;
            let now = now_ns();
            let id = format!("gnn:{}:{}", device_address, now);
            let mut stmt = conn
                .prepare(
                    "CREATE (g:GnnScore {id: $id, device_address: $addr, score: $score, \
                     threshold: $thr, inference_mode: $mode, model_version: $ver, \
                     fired_detection: $fired, scored_at: $ts})",
                )
                .context("write_gnn_score prepare")?;
            conn.execute(
                &mut stmt,
                vec![
                    ("id", Value::String(id.clone())),
                    ("addr", Value::String(device_address)),
                    ("score", Value::Double(score)),
                    ("thr", Value::Double(threshold)),
                    ("mode", Value::String(inference_mode)),
                    ("ver", Value::String(model_version)),
                    ("fired", Value::Bool(fired_detection)),
                    ("ts", ts(now)),
                ],
            )
            .context("write_gnn_score execute")?;
            Ok::<_, anyhow::Error>(id)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Return calibration stats for the last 24h: count, min, max, p50, p95 anomaly scores.
    pub async fn read_gnn_calibration_stats(&self) -> Result<serde_json::Value> {
        let day_ns: i64 = 86_400_000_000_000;
        let since_ns = (now_ns() / day_ns) * day_ns; // start of today UTC
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("read_gnn_calibration_stats conn")?;
            let cypher = format!(
                "MATCH (g:GnnScore) WHERE g.scored_at >= {since_ns} RETURN g.score, g.device_address, g.inference_mode, g.fired_detection, g.scored_at"
            );
            let rows = conn.query(&cypher).context("read_gnn_calibration_stats query")?;
            let mut scores: Vec<f64> = Vec::new();
            let mut fired_count: u64 = 0;
            let mut sample_rows: Vec<serde_json::Value> = Vec::new();
            for r in rows {
                let s = match &r[0] { Value::Float(f) => *f as f64, Value::Double(f) => *f, _ => 0.0 };
                let fired = matches!(&r[3], Value::Bool(true));
                scores.push(s);
                if fired { fired_count += 1; }
                if sample_rows.len() < 20 {
                    sample_rows.push(serde_json::json!({
                        "device_address": read_str(&r[1]),
                        "score": s,
                        "inference_mode": read_str(&r[2]),
                        "fired_detection": fired,
                        "scored_at_ns": read_ts_ns(&r[4]),
                    }));
                }
            }
            if scores.is_empty() {
                return Ok::<_, anyhow::Error>(serde_json::json!({
                    "count": 0, "min": null, "max": null,
                    "p50": null, "p95": null, "fired_count": 0, "samples": []
                }));
            }
            scores.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let n = scores.len();
            let p50 = scores[n / 2];
            let p95 = scores[(n as f64 * 0.95) as usize].min(scores[n - 1]);
            Ok::<_, anyhow::Error>(serde_json::json!({
                "count": n,
                "min": scores[0],
                "max": scores[n - 1],
                "p50": p50,
                "p95": p95,
                "fired_count": fired_count,
                "samples": sample_rows,
            }))
        })
        .await
        .context("spawn_blocking panicked")?
    }
}

// ── investigation methods (T3-1) ─────────────────────────────────────────────

impl GraphStore {
    pub async fn create_investigation(
        &self,
        detection_id: String,
        device_address: String,
        trigger: String,
    ) -> Result<InvestigationRecord> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock");
            let conn = Connection::new(&db).context("create_investigation conn")?;
            let id = Uuid::new_v4().to_string();
            let now = now_ns();
            let mut stmt = conn
                .prepare(
                    "CREATE (i:Investigation {id: $id, detection_id: $did, \
                     device_address: $addr, trigger: $trigger, status: 'running', \
                     summary: '', proposal_json: '', tokens_used: 0, cost_usd: 0.0, \
                     started_at: $ts, completed_at: $ts})",
                )
                .context("create_investigation prepare")?;
            conn.execute(
                &mut stmt,
                vec![
                    ("id", Value::String(id.clone())),
                    ("did", Value::String(detection_id.clone())),
                    ("addr", Value::String(device_address.clone())),
                    ("trigger", Value::String(trigger.clone())),
                    ("ts", ts(now)),
                ],
            )
            .context("create_investigation execute")?;
            Ok::<_, anyhow::Error>(InvestigationRecord {
                id,
                detection_id,
                device_address,
                trigger,
                status: "running".into(),
                summary: String::new(),
                proposal_json: String::new(),
                tokens_used: 0,
                cost_usd: 0.0,
                started_at_ns: now,
                completed_at_ns: 0,
            })
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn complete_investigation(
        &self,
        id: String,
        status: String,
        summary: String,
        proposal_json: String,
        tokens_used: i64,
        cost_usd: f64,
    ) -> Result<()> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock");
            let conn = Connection::new(&db).context("complete_investigation conn")?;
            let mut stmt = conn
                .prepare(
                    "MATCH (i:Investigation {id: $id}) \
                     SET i.status = $status, i.summary = $summary, \
                         i.proposal_json = $prop, i.tokens_used = $tok, \
                         i.cost_usd = $cost, i.completed_at = $ts",
                )
                .context("complete_investigation prepare")?;
            conn.execute(
                &mut stmt,
                vec![
                    ("id", Value::String(id)),
                    ("status", Value::String(status)),
                    ("summary", Value::String(summary)),
                    ("prop", Value::String(proposal_json)),
                    ("tok", Value::Int64(tokens_used)),
                    ("cost", Value::Float(cost_usd as f32)),
                    ("ts", ts(now_ns())),
                ],
            )
            .context("complete_investigation execute")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Sum cost_usd for all investigations started since UTC midnight today.
    pub async fn query_daily_investigation_cost(&self) -> Result<f64> {
        let day_ns: i64 = 86_400_000_000_000;
        let today_start_ns = (now_ns() / day_ns) * day_ns;
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("query_daily_cost conn")?;
            let rows = conn
                .query("MATCH (i:Investigation) RETURN i.cost_usd, i.started_at")
                .context("query_daily_cost query")?;
            let total: f64 = rows
                .filter(|r| read_ts_ns(&r[1]) >= today_start_ns)
                .map(|r| match &r[0] {
                    Value::Float(f) => *f as f64,
                    Value::Double(f) => *f,
                    _ => 0.0,
                })
                .sum();
            Ok::<_, anyhow::Error>(total)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn list_investigations(&self) -> Result<Vec<InvestigationRecord>> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("list_investigations conn")?;
            let rows = conn
                .query(
                    "MATCH (i:Investigation) \
                     RETURN i.id, i.detection_id, i.device_address, i.trigger, i.status, \
                            i.summary, i.proposal_json, i.tokens_used, i.cost_usd, \
                            i.started_at, i.completed_at \
                     ORDER BY i.started_at DESC",
                )
                .context("list_investigations query")?;
            Ok::<_, anyhow::Error>(
                rows.map(|r| InvestigationRecord {
                    id: read_str(&r[0]),
                    detection_id: read_str(&r[1]),
                    device_address: read_str(&r[2]),
                    trigger: read_str(&r[3]),
                    status: read_str(&r[4]),
                    summary: read_str(&r[5]),
                    proposal_json: read_str(&r[6]),
                    tokens_used: match &r[7] {
                        Value::Int64(n) => *n,
                        Value::Int32(n) => *n as i64,
                        _ => 0,
                    },
                    cost_usd: match &r[8] {
                        Value::Float(f) => *f as f64,
                        _ => 0.0,
                    },
                    started_at_ns: read_ts_ns(&r[9]),
                    completed_at_ns: read_ts_ns(&r[10]),
                })
                .collect(),
            )
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn get_investigation(&self, id: String) -> Result<Option<InvestigationRecord>> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("get_investigation conn")?;
            let mut stmt = conn
                .prepare(
                    "MATCH (i:Investigation {id: $id}) \
                     RETURN i.id, i.detection_id, i.device_address, i.trigger, i.status, \
                            i.summary, i.proposal_json, i.tokens_used, i.cost_usd, \
                            i.started_at, i.completed_at",
                )
                .context("get_investigation prepare")?;
            let rows: Vec<_> = conn
                .execute(&mut stmt, vec![("id", Value::String(id))])
                .context("get_investigation execute")?
                .collect();
            Ok::<_, anyhow::Error>(rows.into_iter().next().map(|r| InvestigationRecord {
                id: read_str(&r[0]),
                detection_id: read_str(&r[1]),
                device_address: read_str(&r[2]),
                trigger: read_str(&r[3]),
                status: read_str(&r[4]),
                summary: read_str(&r[5]),
                proposal_json: read_str(&r[6]),
                tokens_used: match &r[7] {
                    Value::Int64(n) => *n,
                    Value::Int32(n) => *n as i64,
                    _ => 0,
                },
                cost_usd: match &r[8] {
                    Value::Float(f) => *f as f64,
                    _ => 0.0,
                },
                started_at_ns: read_ts_ns(&r[9]),
                completed_at_ns: read_ts_ns(&r[10]),
            }))
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn add_tool_call(
        &self,
        investigation_id: String,
        tool_name: String,
        input_json: String,
        output_json: String,
    ) -> Result<ToolCallRecord> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock");
            let conn = Connection::new(&db).context("add_tool_call conn")?;
            let id = Uuid::new_v4().to_string();
            let now = now_ns();
            let mut stmt = conn
                .prepare(
                    "CREATE (t:AgentToolCall {id: $id, investigation_id: $iid, \
                     tool_name: $name, input_json: $inp, output_json: $out, called_at: $ts})",
                )
                .context("add_tool_call prepare")?;
            conn.execute(
                &mut stmt,
                vec![
                    ("id", Value::String(id.clone())),
                    ("iid", Value::String(investigation_id.clone())),
                    ("name", Value::String(tool_name.clone())),
                    ("inp", Value::String(input_json.clone())),
                    ("out", Value::String(output_json.clone())),
                    ("ts", ts(now)),
                ],
            )
            .context("add_tool_call execute")?;
            // Edge: Investigation -[:HAS_TOOL_CALL]-> AgentToolCall
            let mut edge_stmt = conn
                .prepare(
                    "MATCH (i:Investigation {id: $iid}), (t:AgentToolCall {id: $tid}) \
                     CREATE (i)-[:HAS_TOOL_CALL]->(t)",
                )
                .context("add_tool_call edge prepare")?;
            conn.execute(
                &mut edge_stmt,
                vec![
                    ("iid", Value::String(investigation_id.clone())),
                    ("tid", Value::String(id.clone())),
                ],
            )
            .context("add_tool_call edge execute")?;
            Ok::<_, anyhow::Error>(ToolCallRecord {
                id,
                investigation_id,
                tool_name,
                input_json,
                output_json,
                called_at_ns: now,
            })
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn list_tool_calls(&self, investigation_id: String) -> Result<Vec<ToolCallRecord>> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("list_tool_calls conn")?;
            let mut stmt = conn
                .prepare(
                    "MATCH (t:AgentToolCall {investigation_id: $iid}) \
                     RETURN t.id, t.investigation_id, t.tool_name, \
                            t.input_json, t.output_json, t.called_at \
                     ORDER BY t.called_at",
                )
                .context("list_tool_calls prepare")?;
            let rows: Vec<_> = conn
                .execute(&mut stmt, vec![("iid", Value::String(investigation_id))])
                .context("list_tool_calls execute")?
                .collect();
            Ok::<_, anyhow::Error>(
                rows.iter()
                    .map(|r| ToolCallRecord {
                        id: read_str(&r[0]),
                        investigation_id: read_str(&r[1]),
                        tool_name: read_str(&r[2]),
                        input_json: read_str(&r[3]),
                        output_json: read_str(&r[4]),
                        called_at_ns: read_ts_ns(&r[5]),
                    })
                    .collect(),
            )
        })
        .await
        .context("spawn_blocking panicked")?
    }

    // ── D4-8 T2: Feedback methods ────────────────────────────────────────────

    pub async fn add_investigation_feedback(
        &self,
        investigation_id: String,
        rating: String,
        comment: String,
        operator: String,
    ) -> Result<FeedbackRecord> {
        let db = Arc::clone(&self.db);
        let write_lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().expect("write lock");
            let conn = Connection::new(&db).context("add_feedback conn")?;
            let id = Uuid::new_v4().to_string();
            let now = now_ns();
            let mut stmt = conn
                .prepare(
                    "CREATE (f:InvestigationFeedback {id: $id, investigation_id: $iid, \
                     rating: $rating, comment: $comment, operator: $op, created_at: $ts})",
                )
                .context("add_feedback prepare")?;
            conn.execute(
                &mut stmt,
                vec![
                    ("id", Value::String(id.clone())),
                    ("iid", Value::String(investigation_id.clone())),
                    ("rating", Value::String(rating.clone())),
                    ("comment", Value::String(comment.clone())),
                    ("op", Value::String(operator.clone())),
                    ("ts", ts(now)),
                ],
            )
            .context("add_feedback execute")?;
            // Edge: Investigation -[:HAS_FEEDBACK]-> InvestigationFeedback
            let mut edge_stmt = conn
                .prepare(
                    "MATCH (i:Investigation {id: $iid}), (f:InvestigationFeedback {id: $fid}) \
                     CREATE (i)-[:HAS_FEEDBACK]->(f)",
                )
                .context("add_feedback edge prepare")?;
            conn.execute(
                &mut edge_stmt,
                vec![
                    ("iid", Value::String(investigation_id.clone())),
                    ("fid", Value::String(id.clone())),
                ],
            )
            .context("add_feedback edge execute")?;
            Ok::<_, anyhow::Error>(FeedbackRecord {
                id,
                investigation_id,
                rating,
                comment,
                operator,
                created_at_ns: now,
            })
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn investigation_accuracy(&self) -> Result<InvestigationAccuracy> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("investigation_accuracy conn")?;
            let total_investigations: usize = conn
                .query("MATCH (i:Investigation) WHERE i.status = 'completed' RETURN count(i)")
                .context("accuracy: total_inv")?
                .next()
                .map(|r| match &r[0] {
                    Value::Int64(n) => *n as usize,
                    _ => 0,
                })
                .unwrap_or(0);
            let feedback_rows: Vec<String> = conn
                .query("MATCH (f:InvestigationFeedback) RETURN f.rating")
                .context("accuracy: feedback")?
                .map(|r| read_str(&r[0]))
                .collect();
            let total_feedback = feedback_rows.len();
            let positive = feedback_rows.iter().filter(|r| r == &"positive").count();
            let negative = feedback_rows.iter().filter(|r| r == &"negative").count();
            let precision_pct = if total_feedback == 0 {
                0.0
            } else {
                (positive as f64 / total_feedback as f64 * 100.0 * 10.0).round() / 10.0
            };
            Ok::<_, anyhow::Error>(InvestigationAccuracy {
                total_investigations,
                total_feedback,
                positive,
                negative,
                precision_pct,
            })
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Read operational LLDP neighbor evidence for one device. Withdrawn and
    /// superseded rows are returned explicitly so operators and tests can
    /// distinguish current evidence from retained history.
    pub async fn lldp_neighbors_for_device(
        &self,
        device_address: &str,
    ) -> Result<Vec<crate::lldp_operational::OperationalLldpNeighbor>> {
        let db = Arc::clone(&self.db);
        let device_address = device_address.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("lldp_neighbors_for_device conn")?;
            let mut stmt = conn
                .prepare(
                    "MATCH (n:LldpNeighbor)                      WHERE n.device_address = $device                        AND NOT (n.lifecycle = 'withdrawn' AND n.chassis_id = '' AND n.system_name = '' AND n.port_id = '')                      RETURN n.id, n.local_if, n.neighbor_id, n.neighbor_key,                             n.chassis_id, n.system_name, n.port_id, n.lifecycle, n.updated_at,                             n.observed_at, n.lifecycle_changed_at, n.ordering_state, n.ordering_detail                      ORDER BY n.local_if, n.neighbor_key, n.id                      LIMIT 500",
                )
                .context("prepare lldp_neighbors_for_device")?;
            let rows = conn
                .execute(
                    &mut stmt,
                    vec![("device", Value::String(device_address))],
                )
                .context("execute lldp_neighbors_for_device")?
                .map(|row| {
                    let lifecycle = read_str(&row[7]);
                    crate::lldp_operational::OperationalLldpNeighbor {
                        id: read_str(&row[0]),
                        local_if: read_str(&row[1]),
                        neighbor_id: read_str(&row[2]),
                        neighbor_key: read_str(&row[3]),
                        chassis_id: read_str(&row[4]),
                        system_name: read_str(&row[5]),
                        port_id: read_str(&row[6]),
                        lifecycle: if lifecycle.is_empty() {
                            "active".into()
                        } else {
                            lifecycle
                        },
                        updated_at_ns: read_ts_ns(&row[8]),
                        observed_at_ns: read_ts_ns(&row[9]),
                        lifecycle_changed_at_ns: read_ts_ns(&row[10]),
                        ordering_state: {
                            let state = read_str(&row[11]);
                            if state.is_empty() { "ordered".into() } else { state }
                        },
                        ordering_detail: read_str(&row[12]),
                    }
                })
                .collect();
            Ok::<_, anyhow::Error>(rows)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Read BMP-originated BGP peer-session evidence for one exporter. The
    /// rows are evidence only; reconciliation callers decide freshness, VRF
    /// compatibility and whether absence is missing visibility rather than a
    /// down session.

    /// Peer-scoped BMP evidence retrieval used by native/BMP reconciliation.
    /// Unlike the device-wide diagnostic page, completeness is meaningful for
    /// the exact peer population: omitted rows are known to be relevant rather
    /// than arbitrary unrelated device rows.
    pub async fn bmp_bgp_sessions_for_peers(
        &self,
        device_address: &str,
        peer_addresses: Vec<String>,
    ) -> Result<crate::bgp_reconciliation::BmpPeerEvidencePage> {
        let db = Arc::clone(&self.db);
        let device_address = device_address.to_string();
        let peer_addresses: Vec<String> = peer_addresses
            .into_iter()
            .take(500)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        tokio::task::spawn_blocking(move || {
            if peer_addresses.is_empty() {
                return Ok(crate::bgp_reconciliation::BmpPeerEvidencePage {
                    rows: Vec::new(),
                    total_matching_rows: 0,
                    returned_rows: 0,
                    retrieval_omitted_rows: 0,
                });
            }
            let conn = Connection::new(&db).context("bmp_bgp_sessions_for_peers conn")?;
            let names: Vec<String> = (0..peer_addresses.len()).map(|i| format!("p{i}")).collect();
            let peer_filter = names
                .iter()
                .map(|name| format!("n.peer_address = ${name}"))
                .collect::<Vec<_>>()
                .join(" OR ");
            let mut params: Vec<(&str, Value)> = vec![("device", Value::String(device_address))];
            for (name, peer) in names.iter().zip(peer_addresses.iter()) {
                params.push((name.as_str(), Value::String(peer.clone())));
            }
            let where_clause =
                format!("n.device_address = $device AND n.source = 'bmp' AND ({peer_filter})");
            let count_cypher =
                format!("MATCH (n:BgpNeighbor) WHERE {where_clause} RETURN count(n)");
            let mut count_stmt = conn
                .prepare(&count_cypher)
                .context("prepare bmp_bgp_sessions_for_peers count")?;
            let total_matching_rows = conn
                .execute(&mut count_stmt, params.clone())
                .context("execute bmp_bgp_sessions_for_peers count")?
                .next()
                .and_then(|row| match row.get(0) {
                    Some(Value::Int64(value)) if *value >= 0 => Some(*value as usize),
                    _ => None,
                })
                .unwrap_or(0);
            let rows_cypher = format!(
                "MATCH (n:BgpNeighbor) WHERE {where_clause} \
                 RETURN n.id, n.device_address, n.peer_address, n.peer_as, \
                        n.session_state, n.network_instance, n.route_distinguisher, \
                        n.peer_type, n.updated_at, n.evidence_received_at \
                 ORDER BY n.id LIMIT 1000"
            );
            let mut stmt = conn
                .prepare(&rows_cypher)
                .context("prepare bmp_bgp_sessions_for_peers")?;
            let rows: Vec<_> = conn
                .execute(&mut stmt, params)
                .context("execute bmp_bgp_sessions_for_peers")?
                .map(|row| {
                    let peer_as = match row.get(3) {
                        Some(Value::Int64(value)) if *value >= 0 && *value <= u32::MAX as i64 => {
                            Some(*value as u32)
                        }
                        _ => None,
                    };
                    crate::bgp_reconciliation::BmpPeerEvidence {
                        session_id: read_str(&row[0]),
                        device_address: read_str(&row[1]),
                        peer_address: read_str(&row[2]),
                        peer_as,
                        session_state: read_str(&row[4]),
                        network_instance: read_str(&row[5]),
                        route_distinguisher: read_str(&row[6]),
                        peer_type: match row.get(7) {
                            Some(Value::Int64(value))
                                if *value >= 0 && *value <= u8::MAX as i64 =>
                            {
                                Some(*value as u8)
                            }
                            _ => None,
                        },
                        updated_at_ns: read_ts_ns(&row[8]),
                        evidence_received_at_ns: match row.get(9) {
                            Some(Value::Int64(value)) => *value,
                            _ => 0,
                        },
                    }
                })
                .collect();
            let returned_rows = rows.len();
            Ok::<_, anyhow::Error>(crate::bgp_reconciliation::BmpPeerEvidencePage {
                rows,
                total_matching_rows,
                returned_rows,
                retrieval_omitted_rows: total_matching_rows.saturating_sub(returned_rows),
            })
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn bmp_bgp_sessions_for_device(
        &self,
        device_address: &str,
    ) -> Result<crate::bgp_reconciliation::BmpPeerEvidencePage> {
        let db = Arc::clone(&self.db);
        let device_address = device_address.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).context("bmp_bgp_sessions_for_device conn")?;
            let mut count_stmt = conn
                .prepare(
                    "MATCH (n:BgpNeighbor) WHERE n.device_address = $device AND n.source = 'bmp' RETURN count(n)",
                )
                .context("prepare bmp_bgp_sessions_for_device count")?;
            let total_matching_rows = conn
                .execute(
                    &mut count_stmt,
                    vec![("device", Value::String(device_address.clone()))],
                )
                .context("execute bmp_bgp_sessions_for_device count")?
                .next()
                .and_then(|row| match row.get(0) {
                    Some(Value::Int64(value)) if *value >= 0 => Some(*value as usize),
                    _ => None,
                })
                .unwrap_or(0);
            let mut stmt = conn
                .prepare(
                    "MATCH (n:BgpNeighbor)                      WHERE n.device_address = $device AND n.source = 'bmp'                      RETURN n.id, n.device_address, n.peer_address, n.peer_as,                             n.session_state, n.network_instance,                             n.route_distinguisher, n.peer_type, n.updated_at,                             n.evidence_received_at                      ORDER BY n.id                      LIMIT 1000",
                )
                .context("prepare bmp_bgp_sessions_for_device")?;
            let rows: Vec<_> = conn
                .execute(
                    &mut stmt,
                    vec![("device", Value::String(device_address))],
                )
                .context("execute bmp_bgp_sessions_for_device")?
                .map(|row| {
                    let peer_as = match row.get(3) {
                        Some(Value::Int64(value)) if *value >= 0 && *value <= u32::MAX as i64 => {
                            Some(*value as u32)
                        }
                        _ => None,
                    };
                    crate::bgp_reconciliation::BmpPeerEvidence {
                        session_id: read_str(&row[0]),
                        device_address: read_str(&row[1]),
                        peer_address: read_str(&row[2]),
                        peer_as,
                        session_state: read_str(&row[4]),
                        network_instance: read_str(&row[5]),
                        route_distinguisher: read_str(&row[6]),
                        peer_type: match row.get(7) {
                            Some(Value::Int64(value)) if *value >= 0 && *value <= u8::MAX as i64 => Some(*value as u8),
                            _ => None,
                        },
                        updated_at_ns: read_ts_ns(&row[8]),
                        evidence_received_at_ns: match row.get(9) {
                            Some(Value::Int64(value)) => *value,
                            _ => 0,
                        },
                    }
                })
                .collect();
            let returned_rows = rows.len();
            Ok::<_, anyhow::Error>(crate::bgp_reconciliation::BmpPeerEvidencePage {
                rows,
                total_matching_rows,
                returned_rows,
                retrieval_omitted_rows: total_matching_rows.saturating_sub(returned_rows),
            })
        })
        .await
        .context("spawn_blocking panicked")?
    }
}

/// Candidate `BgpNeighbor` session nodes that could own a legacy
/// (session-id-less) `BGP_SESSION_WITH` edge. Returns rows of
/// (id, source, session_state, peer_as, resolved_device, peer_type,
/// route_distinguisher, network_instance), filtered to provenance
/// compatible with the edge's `source` (an empty edge source accepts
/// any single consistent provenance — multiple still means ambiguous).
fn legacy_session_candidates(
    conn: &Connection<'_>,
    src_device: &str,
    peer_address: &str,
    dst_device: &str,
    edge_source: &str,
) -> Result<Vec<Vec<Value>>> {
    let cypher = if !peer_address.is_empty() {
        "MATCH (n:BgpNeighbor) \
         WHERE n.device_address = $src AND n.peer_address = $peer \
         RETURN n.id, n.source, n.session_state, n.peer_as, n.resolved_device, \
                n.peer_type, n.route_distinguisher, n.network_instance"
    } else {
        // Edge predates peer_address: the only trustworthy session
        // evidence is the recorded resolution matching the edge dst.
        "MATCH (n:BgpNeighbor) \
         WHERE n.device_address = $src AND n.resolved_device = $dst \
         RETURN n.id, n.source, n.session_state, n.peer_as, n.resolved_device, \
                n.peer_type, n.route_distinguisher, n.network_instance"
    };
    let mut stmt = conn
        .prepare(cypher)
        .context("prepare legacy session candidates")?;
    let rows: Vec<Vec<Value>> = conn
        .execute(
            &mut stmt,
            vec![
                ("src", Value::String(src_device.to_string())),
                ("peer", Value::String(peer_address.to_string())),
                ("dst", Value::String(dst_device.to_string())),
            ],
        )
        .context("execute legacy session candidates")?
        .collect();

    let mut out: Vec<Vec<Value>> = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();
    for row in rows {
        let id = read_str(&row[0]);
        if id.is_empty() || !seen_ids.insert(id.clone()) {
            continue;
        }
        let node_source = {
            let s = read_str(&row[1]);
            if s.is_empty() {
                if id.starts_with("bmp:") {
                    "bmp".to_string()
                } else {
                    "gnmi".to_string()
                }
            } else {
                s
            }
        };
        // Provenance must be compatible: an edge that records a source
        // only matches sessions of that provenance; an unsourced edge
        // accepts any, but multiple candidates still fail the
        // uniqueness check above.
        if !edge_source.is_empty() && node_source != edge_source {
            continue;
        }
        out.push(row);
    }
    Ok(out)
}

/// Delete legacy `BGP_SESSION_WITH` edges matching the exact stored
/// (src, dst, source, peer_address) identity — used by the one-shot
/// migration for edges that cannot be uniquely attributed to a session.
fn delete_legacy_bgp_edge(
    conn: &Connection<'_>,
    src: &str,
    dst: &str,
    edge_source: &str,
    peer: &str,
) -> Result<()> {
    let mut del = conn
        .prepare(
            "MATCH (a:Device {address: $src})-[r:BGP_SESSION_WITH]->(b:Device {address: $dst}) \
             WHERE (r.session_id IS NULL OR r.session_id = '') \
               AND (r.source = $esource OR ($esource = '' AND (r.source IS NULL OR r.source = ''))) \
               AND (r.peer_address = $epeer OR ($epeer = '' AND (r.peer_address IS NULL OR r.peer_address = ''))) \
             DELETE r",
        )
        .context("prepare legacy BGP edge delete")?;
    conn.execute(
        &mut del,
        vec![
            ("src", Value::String(src.to_string())),
            ("dst", Value::String(dst.to_string())),
            ("esource", Value::String(edge_source.to_string())),
            ("epeer", Value::String(peer.to_string())),
        ],
    )
    .context("execute legacy BGP edge delete")?;
    Ok(())
}

/// Retry one telemetry update on a fresh connection inside its own
/// transaction — the per-update fallback used when a batch transaction
/// cannot carry it. Failures are counted and logged, never swallowed.
fn retry_update_individually(
    db: &Arc<Database>,
    update: TelemetryUpdate,
    event_tx: &broadcast::Sender<BonsaiEvent>,
    corr_buf: &CorrelationBuffer,
    sig_filter: &SignalFilter,
    metric_processor: &Arc<Mutex<InterfaceMetricProcessor>>,
) {
    let target = update.target.clone();
    let path = update.path.clone();
    let result = (|| -> Result<()> {
        let single_conn = Connection::new(db).context("single-write fallback connection")?;
        single_conn
            .query("BEGIN TRANSACTION")
            .context("begin fallback write transaction")?;
        let mut metric_outbox = Vec::new();
        let write_result = write_blocking(
            &single_conn,
            &update,
            event_tx,
            corr_buf,
            sig_filter,
            metric_processor,
            &mut metric_outbox,
        );
        match write_result {
            Ok(()) => single_conn
                .query("COMMIT")
                .context("commit fallback write transaction")
                .map(|_| {
                    for event in metric_outbox {
                        if event_tx.send(event).is_err() {
                            metrics::counter!("bonsai_broadcast_drops_total").increment(1);
                        }
                    }
                }),
            Err(error) => {
                let _ = single_conn.query("ROLLBACK");
                Err(error)
            }
        }
    })();
    if let Err(single_error) = result {
        tracing::warn!(
            target = %target,
            path = %path,
            error = %single_error,
            "individual graph write failed after batch fallback"
        );
        metrics::counter!("bonsai_graph_write_errors_total", "target" => target).increment(1);
    }
}

// ── blocking write helpers ────────────────────────────────────────────────────

/// `ALTER TABLE <table> ADD <column> <definition>` that tolerates ONLY the
/// already-exists case. Any other failure is a real migration error and is
/// propagated so an incomplete schema upgrade cannot masquerade as healthy.
fn alter_add_column(
    conn: &Connection<'_>,
    table: &str,
    column: &str,
    definition: &str,
) -> Result<()> {
    let sql = format!("ALTER TABLE {table} ADD {column} {definition}");
    match conn.query(&sql) {
        Ok(_) => Ok(()),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("already has property")
                || msg.contains("already exists")
                || msg.contains("duplicate column")
            {
                debug!(table, column, "schema column already present");
                Ok(())
            } else {
                Err(e).with_context(|| format!("schema migration failed: {sql}"))
            }
        }
    }
}

fn write_blocking(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    event_tx: &broadcast::Sender<BonsaiEvent>,
    corr_buf: &CorrelationBuffer,
    sig_filter: &SignalFilter,
    metric_processor: &Arc<Mutex<InterfaceMetricProcessor>>,
    metric_outbox: &mut Vec<BonsaiEvent>,
) -> Result<()> {
    let critical_interface = update
        .critical_observation
        .as_ref()
        .is_some_and(|m| m.observation_class == crate::observation::CLASS_INTERFACE_OPER_STATE);
    let signal_type = signal_type_for_path(&update.path);
    // Durable critical evidence must not become a silent successful no-op
    // through the best-effort signal policy surface. Authorization has already
    // been enforced at authenticated ingest; bypassing the filter here keeps
    // the synchronous projection acknowledgement truthful for this narrow
    // family. Ordinary telemetry retains the pre-existing policy behavior.
    if !critical_interface
        && !sig_filter.is_allowed(&update.target, &update.site, &update.role, signal_type)
    {
        return Ok(());
    }
    if update.is_delete
        && critical_interface
        && let Some(if_name) = crate::observation::interface_name(update)
    {
        return emit_oper_status_withdrawal(
            conn,
            update,
            &if_name,
            event_tx,
            corr_buf,
            metric_outbox,
        );
    }

    // gNMI counter withdrawals classify as Ignored in the legacy value-shaped
    // classifier because they intentionally carry no counter object. Positive
    // structured metric evidence still has exact lifecycle semantics; route it
    // through the typed processor before legacy event dispatch rather than
    // silently retaining the last current value.
    if update.is_delete
        && update.path.contains("interfaces/interface[name=")
        && update.path.contains("/state/counters")
        && !update.path.contains("/subinterface")
    {
        let extraction = crate::interface_metrics::extract_interface_metrics(update);
        if let Some(if_name) = extraction.interface_name {
            return write_interface(conn, update, &if_name, metric_processor, metric_outbox);
        }
    }

    // OpenConfig Ethernet operational speed is gauge evidence for the same
    // canonical Interface entity. It is not an InterfaceStats classifier event,
    // so handle it before the legacy event dispatch without creating a second
    // interface authority.
    if update.path.contains("interfaces/interface[name=")
        && update.path.contains("/ethernet/state")
        && !update.path.contains("/subinterface")
    {
        return write_interface_metric_evidence_only(conn, update, metric_processor, metric_outbox);
    }

    // Structured scalar counter leaves are positively supported by the typed
    // extractor even though they are not object-shaped legacy InterfaceStats.
    // Route them through the same production writer instead of dropping them
    // in the legacy empty/non-object guard below.
    if (update.path.contains("interfaces/interface[name=")
        || update.path.contains("interface[name="))
        && (update.path.contains("/state/counters") || update.path.contains("/statistics"))
        && !update.path.contains("/subinterface")
    {
        let extraction = crate::interface_metrics::extract_interface_metrics(update);
        if let Some(if_name) = extraction.interface_name
            && (!extraction.samples.is_empty() || !extraction.invalidations.is_empty())
        {
            return write_interface(conn, update, &if_name, metric_processor, metric_outbox);
        }
    }

    match update.classify() {
        TelemetryEvent::InterfaceStats { if_name } => {
            // Skip interfaces with no data (SR Linux sends empty {} for unconfigured ports)
            if update
                .value
                .as_object()
                .map(|o| o.is_empty())
                .unwrap_or(true)
            {
                return Ok(());
            }
            write_interface(conn, update, &if_name, metric_processor, metric_outbox)
        }
        TelemetryEvent::InterfaceSummary { if_name } => {
            write_interface_summary(conn, update, &if_name)
        }
        TelemetryEvent::BgpNeighborState {
            peer_address,
            state_value,
        } => write_bgp_neighbor(
            conn,
            update,
            &peer_address,
            state_value.as_ref().unwrap_or(&update.value),
            event_tx,
            corr_buf,
        ),
        TelemetryEvent::BfdSessionState {
            if_name,
            local_discriminator,
            state_value,
        } => write_bfd_session(
            conn,
            update,
            &if_name,
            &local_discriminator,
            state_value.as_ref().unwrap_or(&update.value),
            event_tx,
            corr_buf,
        ),
        TelemetryEvent::IsisAdjacencyState { system_id, if_name } => write_isis_adjacency(
            conn,
            update,
            &system_id,
            &if_name,
            &update.value,
            "gnmi",
            event_tx,
            corr_buf,
        ),
        TelemetryEvent::LldpNeighbor {
            local_if,
            neighbor_id,
            state_value,
        } => write_lldp_neighbor(
            conn,
            update,
            &local_if,
            &neighbor_id,
            state_value.as_ref().unwrap_or(&update.value),
            true,
        ),
        TelemetryEvent::InterfaceOperStatus {
            if_name,
            oper_status,
        } => emit_oper_status_event(
            conn,
            update,
            &if_name,
            &oper_status,
            event_tx,
            corr_buf,
            metric_outbox,
        ),
        TelemetryEvent::SyslogEvent { category } => {
            write_syslog_state_change_event(conn, update, &category, event_tx, corr_buf)
        }
        TelemetryEvent::SyslogFact { fact_type } => {
            write_syslog_fact_event(conn, update, &fact_type, event_tx, corr_buf)
        }
        TelemetryEvent::SnmpTrap { event_type } => {
            write_snmp_state_change_event(conn, update, &event_type, event_tx)
        }
        TelemetryEvent::SnmpFact { fact_type } => {
            write_snmp_fact_event(conn, update, &fact_type, event_tx)
        }
        TelemetryEvent::ConfigChange {
            yang_path,
            new_value,
        } => write_config_change_event(conn, update, &yang_path, &new_value, event_tx),
        TelemetryEvent::BmpPeerState => write_bmp_peer_state(conn, update, event_tx, corr_buf),
        TelemetryEvent::BmpRouteMonitoring => {
            write_bmp_route_monitoring(conn, update, event_tx, corr_buf)
        }
        TelemetryEvent::BmpInitiation => write_bmp_initiation(conn, update),
        TelemetryEvent::BmpStatisticsReport => {
            write_bmp_statistics_report(conn, update, event_tx, corr_buf)
        }
        TelemetryEvent::BgpLsState => write_bgp_ls_state(conn, update, event_tx, corr_buf),
        TelemetryEvent::EnvSensor {
            component_name,
            sensor_type,
        } => write_env_sensor(
            conn,
            update,
            &component_name,
            &sensor_type,
            event_tx,
            corr_buf,
        ),
        TelemetryEvent::OpticsDiagnostics { if_name } => {
            write_optics_diagnostics(conn, update, &if_name)
        }
        TelemetryEvent::InterfaceDescription {
            if_name,
            description,
        } => write_interface_description(conn, update, &if_name, &description),
        TelemetryEvent::ServiceEndpoint {
            if_name,
            service_type,
            service_name,
            confidence,
        } => write_service_endpoint(
            conn,
            update,
            &if_name,
            &service_type,
            &service_name,
            confidence,
        ),
        TelemetryEvent::QoSPolicyChange {
            policy_name,
            action,
            interface_name,
        } => write_qos_policy_change(
            conn,
            update,
            &policy_name,
            &action,
            interface_name.as_deref(),
        ),
        TelemetryEvent::OtlpSpan {
            service_name,
            peer_address,
        } => write_otlp_span(conn, update, &service_name, &peer_address, event_tx),
        TelemetryEvent::OtlpMetrics {
            service_name,
            metric_name,
            value,
            peer_address,
        } => write_otlp_metrics(
            conn,
            update,
            &service_name,
            &metric_name,
            value,
            &peer_address,
            event_tx,
        ),
        TelemetryEvent::NetflowRecord {
            exporter_address,
            exporter_id,
            src_address,
            src_port,
            dst_address,
            dst_port,
            protocol,
            bytes_per_sec,
            packets_per_sec,
        } => write_netflow_record(
            conn,
            update,
            &exporter_address,
            &exporter_id,
            &src_address,
            src_port,
            &dst_address,
            dst_port,
            &protocol,
            bytes_per_sec,
            packets_per_sec,
            event_tx,
        ),
        TelemetryEvent::SflowRecord {
            exporter_address,
            exporter_id,
            src_address,
            src_port,
            dst_address,
            dst_port,
            protocol,
            bytes_per_sec,
            packets_per_sec,
            sampling_rate,
        } => write_sflow_record(
            conn,
            update,
            &exporter_address,
            &exporter_id,
            &src_address,
            src_port,
            &dst_address,
            dst_port,
            &protocol,
            bytes_per_sec,
            packets_per_sec,
            sampling_rate,
            event_tx,
        ),
        TelemetryEvent::SflowCounters {
            exporter_address,
            exporter_id,
            if_index,
            if_speed,
            in_octets,
            out_octets,
            in_errors,
            out_errors,
            in_discards,
            out_discards,
        } => write_sflow_counters(
            conn,
            update,
            &exporter_address,
            &exporter_id,
            if_index,
            if_speed,
            in_octets,
            out_octets,
            in_errors,
            out_errors,
            in_discards,
            out_discards,
            event_tx,
        ),
        TelemetryEvent::OpticalChannel { channel_name } => {
            write_optical_channel(conn, update, &channel_name)
        }
        TelemetryEvent::PowerUnit { unit_name, kind } => {
            write_power_unit(conn, update, &unit_name, &kind)
        }
        TelemetryEvent::Ignored => Ok(()),
    }
}

fn write_optical_channel(
    conn: &Connection<'_>,
    u: &TelemetryUpdate,
    channel_name: &str,
) -> Result<()> {
    let bare = crate::registry::strip_port(&u.target);
    let id = format!("{}:{}", bare, channel_name);
    let now = ts(u.timestamp_ns);
    upsert_device(conn, &u.target, &u.vendor, &u.hostname, "", "", now.clone())?;

    let v = &u.value;
    let freq = json_f64(v, "frequency") as f64
        / 1_000_000.0  // Hz → GHz
        + json_f64(v, "frequency-ghz") as f64;
    let tx = json_f64(v, "output-power") + json_f64(v, "tx-power-dbm");
    let rx = json_f64(v, "input-power") + json_f64(v, "rx-power-dbm");
    let snr = json_f64(v, "snr") + json_f64(v, "snr-db");
    let ber = json_f64(v, "post-fec-ber") + json_f64(v, "ber");
    let admin = json_str(v, "admin-state").to_string();
    let oper = json_str(v, "oper-state").to_string();
    let op_mode = json_str(v, "operational-mode").to_string();

    let mut stmt = conn
        .prepare(
            "MERGE (c:OpticalChannel {id: $id}) \
             ON CREATE SET c.device_address = $addr, c.channel_name = $name, \
               c.operational_mode = $mode, c.frequency_ghz = $freq, \
               c.tx_power_dbm = $tx, c.rx_power_dbm = $rx, c.snr_db = $snr, \
               c.ber = $ber, c.admin_state = $admin, c.oper_state = $oper, \
               c.updated_at = $ts \
             ON MATCH SET c.frequency_ghz = $freq, c.tx_power_dbm = $tx, \
               c.rx_power_dbm = $rx, c.snr_db = $snr, c.ber = $ber, \
               c.oper_state = CASE WHEN $oper <> '' THEN $oper ELSE c.oper_state END, \
               c.updated_at = $ts",
        )
        .context("prepare OpticalChannel upsert")?;
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(id.clone())),
            ("addr", Value::String(bare.to_string())),
            ("name", Value::String(channel_name.to_string())),
            ("mode", Value::String(op_mode)),
            ("freq", Value::Double(freq)),
            ("tx", Value::Double(tx)),
            ("rx", Value::Double(rx)),
            ("snr", Value::Double(snr)),
            ("ber", Value::Double(ber)),
            ("admin", Value::String(admin)),
            ("oper", Value::String(oper)),
            ("ts", now),
        ],
    )
    .context("execute OpticalChannel upsert")?;

    let mut edge = conn
        .prepare(
            "MATCH (d:Device {address: $addr}), (c:OpticalChannel {id: $id}) \
             MERGE (d)-[:HAS_OPTICAL_CHANNEL]->(c)",
        )
        .context("prepare HAS_OPTICAL_CHANNEL merge")?;
    conn.execute(
        &mut edge,
        vec![
            ("addr", Value::String(bare.to_string())),
            ("id", Value::String(id)),
        ],
    )
    .context("execute HAS_OPTICAL_CHANNEL merge")?;
    Ok(())
}

fn write_power_unit(
    conn: &Connection<'_>,
    u: &TelemetryUpdate,
    unit_name: &str,
    kind: &str,
) -> Result<()> {
    let bare = crate::registry::strip_port(&u.target);
    let id = format!("pdu:{}:{}", bare, unit_name);
    let now = ts(u.timestamp_ns);
    upsert_device(conn, &u.target, &u.vendor, &u.hostname, "", "", now.clone())?;

    let v = &u.value;
    let outlet_count = json_i64(v, "outlet-count") + json_i64(v, "outlets-total");
    let outlet_active = json_i64(v, "outlets-active") + json_i64(v, "active-outlets");
    let load = json_f64(v, "load-watts") + json_f64(v, "active-power");
    let voltage = json_f64(v, "input-voltage") + json_f64(v, "voltage");
    let status = json_str(v, "status").to_string();

    let mut stmt = conn
        .prepare(
            "MERGE (p:PowerUnit {id: $id}) \
             ON CREATE SET p.device_address = $addr, p.name = $name, p.kind = $kind, \
               p.outlet_count = $oc, p.outlet_active = $oa, \
               p.load_watts = $load, p.input_voltage = $volt, \
               p.status = $status, p.updated_at = $ts \
             ON MATCH SET p.outlet_active = $oa, p.load_watts = $load, \
               p.input_voltage = $volt, p.status = $status, p.updated_at = $ts",
        )
        .context("prepare PowerUnit upsert")?;
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(id.clone())),
            ("addr", Value::String(bare.to_string())),
            ("name", Value::String(unit_name.to_string())),
            ("kind", Value::String(kind.to_string())),
            ("oc", Value::Int64(outlet_count)),
            ("oa", Value::Int64(outlet_active)),
            ("load", Value::Double(load)),
            ("volt", Value::Double(voltage)),
            ("status", Value::String(status)),
            ("ts", now),
        ],
    )
    .context("execute PowerUnit upsert")?;

    let mut edge = conn
        .prepare(
            "MATCH (d:Device {address: $addr}), (p:PowerUnit {id: $id}) \
             MERGE (d)-[:POWERED_BY]->(p)",
        )
        .context("prepare POWERED_BY merge")?;
    conn.execute(
        &mut edge,
        vec![
            ("addr", Value::String(bare.to_string())),
            ("id", Value::String(id)),
        ],
    )
    .context("execute POWERED_BY merge")?;
    Ok(())
}

fn write_config_change_event(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    yang_path: &str,
    new_value: &serde_json::Value,
    event_tx: &broadcast::Sender<BonsaiEvent>,
) -> Result<()> {
    let bare = crate::registry::strip_port(&update.target);
    let now = ts(update.timestamp_ns);
    upsert_device(
        conn,
        &update.target,
        &update.vendor,
        &update.hostname,
        "",
        "",
        now.clone(),
    )?;

    let id = format!("{}::{}::{}", bare, yang_path, update.timestamp_ns);
    let new_val_str = new_value.to_string();
    let mut stmt = conn
        .prepare(
            "MERGE (c:ConfigChange {id: $id}) \
             ON CREATE SET c.device_address = $addr, c.source = 'gnmi_realtime', \
               c.trigger = $yang_path, c.summary = $new_val, \
               c.previous_snapshot_id = '', c.current_snapshot_id = '', \
               c.previous_hash = '', c.current_hash = '', \
               c.added_lines = 0, c.removed_lines = 0, c.changed_at = $ts \
             ON MATCH SET c.summary = $new_val, c.changed_at = $ts",
        )
        .context("prepare ConfigChange upsert")?;
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(id.clone())),
            ("addr", Value::String(bare.to_string())),
            ("yang_path", Value::String(yang_path.to_string())),
            ("new_val", Value::String(new_val_str.clone())),
            ("ts", now),
        ],
    )
    .context("execute ConfigChange upsert")?;

    let mut edge = conn
        .prepare(
            "MATCH (d:Device {address: $addr}), (c:ConfigChange {id: $id}) \
             MERGE (d)-[:HAS_CONFIG_CHANGE]->(c)",
        )
        .context("prepare HAS_CONFIG_CHANGE merge")?;
    conn.execute(
        &mut edge,
        vec![
            ("addr", Value::String(bare.to_string())),
            ("id", Value::String(id)),
        ],
    )
    .context("execute HAS_CONFIG_CHANGE merge")?;

    let evt = BonsaiEvent {
        device_address: bare.to_string(),
        event_type: "config_change_event".to_string(),
        detail_json: serde_json::json!({
            "yang_path": yang_path,
            "new_value": new_value,
            "previous_value": null,
        })
        .to_string(),
        occurred_at_ns: update.timestamp_ns,
        state_change_event_id: String::new(),
        source_type: "gnmi".to_string(),
    };
    let _ = event_tx.send(evt);
    Ok(())
}

/// BN-021e: OTLP observations fail closed.
///
/// OTLP arrives over unauthenticated HTTP/JSON: `service.name`,
/// `host.name`, `peer.address` and every metric value are self-reported
/// producer claims. This projection therefore:
/// - never upserts `Application` nodes from claimed service names;
/// - never writes `RUNS_SERVICE`/`HOST_RUNS_SERVICE`/`CARRIES_APPLICATION`
///   edges or `APP_IMPACTED_BY_NETWORK` correlations from claimed
///   addresses (the previous `address STARTS WITH $pfx` join could match
///   unrelated devices on a shared prefix);
/// - never overwrites canonical Application health columns
///   (cpu_pct/memory_mb/req_per_sec/error_rate/metric_json);
/// - performs only READ-ONLY exact-match probes against Device /
///   HostEndpoint inventory, reported as candidate evidence.
///
/// The observation is preserved as a provisional `StateChangeEvent`
/// scoped to the `otlpsrc/...` source key plus a source-scoped
/// `BonsaiEvent`. Canonical OTLP attribution awaits BN-021g.
fn write_otlp_span(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    _service_name: &str,
    _peer_address: &str,
    event_tx: &broadcast::Sender<BonsaiEvent>,
) -> Result<()> {
    let probe = probe_otlp_candidate(conn, update)?;
    let mut detail = update.value.clone();
    if let JsonValue::Object(map) = &mut detail {
        map.insert("candidate_probe".to_string(), probe);
    }
    let detail_json = serde_json::to_string(&detail).context("serialize otlp span detail")?;
    write_provisional_state_change_event(
        conn,
        &update.target,
        "otlp_span_event",
        &detail_json,
        "otlp",
        ts(update.timestamp_ns),
        update.timestamp_ns,
        event_tx,
    )?;
    Ok(())
}

/// Read-only candidate probe for a provisional OTLP observation.
///
/// The claims (`peer.address`, `host.name`, `service.name`) may only
/// produce exact-match read-only lookups — an exact match is still not
/// proof of ownership, so results are reported as `candidate` evidence
/// with `authority: "unverified"`. No node or edge is ever written.
///
/// B3 (PR #11 review): `LIMIT 1` arbitrary first-match selection is
/// replaced by bounded multi-match collection. When more than one
/// entity matches a single probe kind the result is explicitly
/// `ambiguous` — operators and AI investigations must not be misled by
/// an arbitrary pick. The observation carries no independently
/// established tenant/network scope at this layer, so the probe is
/// explicitly `"scope": "unscoped"`: it reports inventory hints only,
/// never authorization, and match metadata stays clearly unverified.
const OTLP_CANDIDATE_PROBE_LIMIT: usize = 8;

fn probe_otlp_candidate(conn: &Connection<'_>, update: &TelemetryUpdate) -> Result<JsonValue> {
    let peer_address = update
        .value
        .get("peer_address")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let host_name = update
        .value
        .get("host_name")
        .and_then(JsonValue::as_str)
        .unwrap_or("");

    // Fetch one extra row beyond the report cap so truncation is
    // detectable without a second count query.
    let fetch = (OTLP_CANDIDATE_PROBE_LIMIT + 1) as i64;
    let mut matches: Vec<JsonValue> = Vec::new();
    let mut ambiguous_kinds: Vec<&'static str> = Vec::new();
    let mut truncated = false;

    // Returns (rows_kept, was_ambiguous_or_truncated).
    fn collect_rows(
        rows: lbug::QueryResult<'_>,
        kind: &'static str,
        matches: &mut Vec<JsonValue>,
        ambiguous_kinds: &mut Vec<&'static str>,
        truncated: &mut bool,
        make: impl Fn(&[lbug::Value]) -> JsonValue,
    ) {
        let mut collected: Vec<Vec<lbug::Value>> = Vec::new();
        for row in rows {
            collected.push(row);
            if collected.len() > OTLP_CANDIDATE_PROBE_LIMIT {
                *truncated = true;
                break;
            }
        }
        if collected.len() > 1 {
            ambiguous_kinds.push(kind);
        }
        for row in collected.into_iter().take(OTLP_CANDIDATE_PROBE_LIMIT) {
            matches.push(make(&row));
        }
    }

    if !peer_address.is_empty() {
        // Exact Device.address match only — never prefix matching.
        let mut stmt = conn
            .prepare("MATCH (d:Device {address: $addr}) RETURN d.hostname, d.site LIMIT $lim")
            .context("prepare otlp device candidate probe")?;
        let rows = conn
            .execute(
                &mut stmt,
                vec![
                    ("addr", Value::String(peer_address.to_string())),
                    ("lim", Value::Int64(fetch)),
                ],
            )
            .context("execute otlp device candidate probe")?;
        collect_rows(
            rows,
            "device_address",
            &mut matches,
            &mut ambiguous_kinds,
            &mut truncated,
            |row| {
                json!({
                    "kind": "device_address",
                    "matched": true,
                    "address": peer_address,
                    "hostname": read_str(&row[0]),
                    "site": read_str(&row[1]),
                })
            },
        );

        // Exact HostEndpoint.ip match (table may not exist yet).
        match conn.prepare("MATCH (h:HostEndpoint {ip: $ip}) RETURN h.kind, h.site_id LIMIT $lim") {
            Ok(mut stmt) => {
                let rows = conn
                    .execute(
                        &mut stmt,
                        vec![
                            ("ip", Value::String(peer_address.to_string())),
                            ("lim", Value::Int64(fetch)),
                        ],
                    )
                    .context("execute otlp hostendpoint candidate probe")?;
                collect_rows(
                    rows,
                    "host_endpoint",
                    &mut matches,
                    &mut ambiguous_kinds,
                    &mut truncated,
                    |row| {
                        json!({
                            "kind": "host_endpoint",
                            "matched": true,
                            "ip": peer_address,
                            "endpoint_kind": read_str(&row[0]),
                            "site_id": read_str(&row[1]),
                        })
                    },
                );
            }
            Err(e) if e.to_string().contains("does not exist") => {}
            Err(e) => return Err(e).context("prepare otlp hostendpoint candidate probe"),
        }
    }

    if !host_name.is_empty() {
        // Exact Device.hostname match — hostname claims are weaker
        // evidence than addresses but still worth a read-only probe.
        let mut stmt = conn
            .prepare("MATCH (d:Device {hostname: $hn}) RETURN d.address, d.site LIMIT $lim")
            .context("prepare otlp hostname candidate probe")?;
        let rows = conn
            .execute(
                &mut stmt,
                vec![
                    ("hn", Value::String(host_name.to_string())),
                    ("lim", Value::Int64(fetch)),
                ],
            )
            .context("execute otlp hostname candidate probe")?;
        collect_rows(
            rows,
            "device_hostname",
            &mut matches,
            &mut ambiguous_kinds,
            &mut truncated,
            |row| {
                json!({
                    "kind": "device_hostname",
                    "matched": true,
                    "hostname": host_name,
                    "address": read_str(&row[0]),
                    "site": read_str(&row[1]),
                })
            },
        );
    }

    // Ambiguity is explicit: more than one matched entity — whether
    // within a single probe kind or across kinds (e.g. peer.address
    // matching a Device while host.name matches a different Device) —
    // must never collapse to an arbitrary "candidate".
    let status = if matches.is_empty() {
        "unresolved"
    } else if !ambiguous_kinds.is_empty() || matches.len() > 1 {
        "ambiguous"
    } else {
        "candidate"
    };
    Ok(json!({
        "status": status,
        "authority": "unverified",
        "scope": "unscoped",
        "match_count": matches.len(),
        "ambiguous": !ambiguous_kinds.is_empty(),
        "ambiguous_kinds": ambiguous_kinds,
        "truncated": truncated,
        "matches": matches,
    }))
}

/// BN-021e: OTLP metric data points fail closed.
///
/// Metric name/value pairs are self-reported producer claims delivered
/// over unauthenticated HTTP. Canonical Application health columns
/// (cpu_pct, memory_mb, req_per_sec, error_rate, metric_json) are
/// NEVER written from OTLP evidence — an arbitrary producer must not
/// overwrite application health. Instead each data point is preserved
/// as a provisional `StateChangeEvent` scoped to the `otlpsrc/...`
/// source key with a read-only candidate probe. Coverage stays
/// explicit: these events carry `identity_status: "provisional"`, so
/// dashboards can distinguish observed-but-unverified from
/// authenticated-and-resolved (BN-021g).
fn write_otlp_metrics(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    service_name: &str,
    metric_name: &str,
    _value: Option<f64>,
    _peer_address: &str,
    event_tx: &broadcast::Sender<BonsaiEvent>,
) -> Result<()> {
    let _ = (service_name, metric_name);
    let probe = probe_otlp_candidate(conn, update)?;
    let mut detail = update.value.clone();
    if let JsonValue::Object(map) = &mut detail {
        map.insert("candidate_probe".to_string(), probe);
    }
    let detail_json = serde_json::to_string(&detail).context("serialize otlp metric detail")?;
    write_provisional_state_change_event(
        conn,
        &update.target,
        "otlp_metric_event",
        &detail_json,
        "otlp",
        ts(update.timestamp_ns),
        update.timestamp_ns,
        event_tx,
    )?;
    Ok(())
}

fn write_netflow_record(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    exporter_address: &str,
    exporter_id: &str,
    src_address: &str,
    src_port: i64,
    dst_address: &str,
    dst_port: i64,
    protocol: &str,
    bytes_per_sec: f64,
    packets_per_sec: f64,
    event_tx: &broadcast::Sender<BonsaiEvent>,
) -> Result<()> {
    // BN-021d: the AppFlow id includes the provisional exporter source
    // key AND the full 5-tuple (source port included) so NAT-shared
    // exporters reporting identical tuples — and distinct flows from
    // one exporter differing only in source port — remain distinct,
    // independently queryable flow records instead of collapsing.
    let id = format!("{exporter_id}:{src_address}:{src_port}:{dst_address}:{dst_port}:{protocol}");
    let v = &update.value;
    let ddos = AppFlowDdosFields {
        tcp_flags: json_f64(v, "tcp_flags") as u8,
        tcp_flags_pattern: v
            .get("tcp_flags_pattern")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        src_as: json_f64(v, "src_as") as u32,
        dst_as: json_f64(v, "dst_as") as u32,
        input_snmp: json_f64(v, "input_snmp") as u32,
        flow_direction: json_f64(v, "flow_direction") as u8,
        amplification_vector: v
            .get("amplification_vector")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        icmp_type: 0,
        icmp_code: 0,
    };
    upsert_app_flow_ext(
        conn,
        &id,
        exporter_address,
        src_address,
        dst_address,
        dst_port,
        protocol,
        bytes_per_sec,
        packets_per_sec,
        update.timestamp_ns,
        &ddos,
    )?;

    // BN-021d: record the provisional exporter source key and identity
    // status on the AppFlow node so per-source attribution survives
    // queries. `exporter_address` remains the observed transport IP.
    {
        let identity_status = v
            .get("identity_status")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let mut stmt = conn.prepare(
            "MATCH (f:AppFlow {id: $fid}) \
             SET f.exporter_id = $eid, f.identity_status = $istatus, f.src_port = $sport",
        )?;
        conn.execute(
            &mut stmt,
            vec![
                ("fid", Value::String(id.clone())),
                ("eid", Value::String(exporter_id.to_string())),
                ("istatus", Value::String(identity_status)),
                ("sport", Value::Int64(src_port)),
            ],
        )?;
    }

    // BN-021d review (finding F): NetFlow/IPFIX has no authenticated
    // ingress yet, so this projection boundary must fail closed for ALL
    // flow updates. `identity_status`, `device_id`, `device_address`,
    // and even a serialized `identity_resolution` are self-asserted
    // telemetry-payload fields — collector ingest carries msgpack values
    // that a compromised or buggy producer can forge. Canonical
    // attribution therefore requires a future typed, transport-attested
    // verification path checked here, not JSON evidence.
    //
    // Until that path exists:
    // - no DeviceAddress alias is created/refreshed from flow evidence;
    // - no CARRIES_FLOW edge is projected;
    // - no SRC_HOST/DST_HOST edge enters HostEndpoint inventory.
    // The AppFlow node and operational events above remain the
    // source-scoped visibility surface (`exporter_id`/`exporter_address`).
    let identity_status_str = v
        .get("identity_status")
        .and_then(|x| x.as_str())
        .unwrap_or("");

    // Flow-derived device alerts are disabled for the same reason: the
    // utilization/DDoS emitters key off the observed exporter address and
    // would attach StateChangeEvents to a colliding canonical Device.
    // They remain wired for sFlow only until BN-021e applies the same
    // identity boundary there.

    let evt = BonsaiEvent {
        device_address: exporter_id.to_string(),
        event_type: "app_flow_event".to_string(),
        detail_json: serde_json::json!({
            "flow_id": id,
            "exporter_address": exporter_address,
            "exporter_id": exporter_id,
            "identity_status": identity_status_str,
            "src_address": src_address,
            "dst_address": dst_address,
            "dst_port": dst_port,
            "protocol": protocol,
            "bytes_per_sec": bytes_per_sec,
            "packets_per_sec": packets_per_sec,
            "tcp_flags_pattern": &ddos.tcp_flags_pattern,
            "amplification_vector": &ddos.amplification_vector,
        })
        .to_string(),
        occurred_at_ns: update.timestamp_ns,
        state_change_event_id: String::new(),
        source_type: "netflow".to_string(),
    };
    let _ = event_tx.send(evt);
    Ok(())
}

/// D4-5 T1 / BN-021e: sFlow sampled flow record.
///
/// sFlow has no authenticated ingress yet, so — exactly like NetFlow —
/// this projection boundary fails closed for EVERY flow update: the AppFlow
/// node and a source-scoped `app_flow_event` are the only outputs. No
/// `DeviceAddress` refresh, no `CARRIES_FLOW`, no `SRC_HOST`/`DST_HOST`
/// edges, and no flow-derived device alerts. `exporter_id` is the
/// provisional `sflowsrc/...` key; `agent_address` inside the payload is
/// a self-reported claim and `exporter_address` is observed transport
/// evidence — neither is canonical device identity. Sampling rate is
/// recorded in the event detail for downstream rate scaling.
#[allow(clippy::too_many_arguments)]
fn write_sflow_record(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    exporter_address: &str,
    exporter_id: &str,
    src_address: &str,
    src_port: i64,
    dst_address: &str,
    dst_port: i64,
    protocol: &str,
    bytes_per_sec: f64,
    packets_per_sec: f64,
    sampling_rate: u32,
    event_tx: &broadcast::Sender<BonsaiEvent>,
) -> Result<()> {
    // BN-021e: the AppFlow id includes the provisional exporter source
    // key AND the full 5-tuple so NAT-shared agents and distinct flows
    // differing only in source port never merge.
    let id = format!("{exporter_id}:{src_address}:{src_port}:{dst_address}:{dst_port}:{protocol}");
    let v = &update.value;
    let ddos = AppFlowDdosFields {
        tcp_flags: json_f64(v, "tcp_flags") as u8,
        tcp_flags_pattern: v
            .get("tcp_flags_pattern")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        src_as: 0,
        dst_as: 0,
        input_snmp: 0,
        flow_direction: 0,
        amplification_vector: v
            .get("amplification_vector")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        icmp_type: json_f64(v, "icmp_type") as u8,
        icmp_code: json_f64(v, "icmp_code") as u8,
    };
    upsert_app_flow_ext(
        conn,
        &id,
        exporter_address,
        src_address,
        dst_address,
        dst_port,
        protocol,
        bytes_per_sec,
        packets_per_sec,
        update.timestamp_ns,
        &ddos,
    )?;

    // Record the provisional source key, identity status and source port
    // on the AppFlow node — source-scoped evidence only.
    {
        let identity_status = v
            .get("identity_status")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let mut stmt = conn.prepare(
            "MATCH (f:AppFlow {id: $fid}) \
             SET f.exporter_id = $eid, f.identity_status = $istatus, f.src_port = $sport",
        )?;
        conn.execute(
            &mut stmt,
            vec![
                ("fid", Value::String(id.clone())),
                ("eid", Value::String(exporter_id.to_string())),
                ("istatus", Value::String(identity_status)),
                ("sport", Value::Int64(src_port)),
            ],
        )?;
    }

    // Fail closed: no authoritative projections until a typed,
    // transport-attested sFlow ingress path exists (BN-021e/g).
    let identity_status_str = v
        .get("identity_status")
        .and_then(|x| x.as_str())
        .unwrap_or("");

    let evt = BonsaiEvent {
        device_address: exporter_id.to_string(),
        event_type: "app_flow_event".to_string(),
        detail_json: serde_json::json!({
            "flow_id": id,
            "exporter_address": exporter_address,
            "exporter_id": exporter_id,
            "agent_address": v.get("agent_address").cloned().unwrap_or(serde_json::Value::Null),
            "agent_sub_id": v.get("agent_sub_id").cloned().unwrap_or(serde_json::Value::Null),
            "identity_status": identity_status_str,
            "src_address": src_address,
            "src_port": src_port,
            "dst_address": dst_address,
            "dst_port": dst_port,
            "protocol": protocol,
            "bytes_per_sec": bytes_per_sec,
            "packets_per_sec": packets_per_sec,
            "sampling_rate": sampling_rate,
            "tcp_flags_pattern": &ddos.tcp_flags_pattern,
            "amplification_vector": &ddos.amplification_vector,
        })
        .to_string(),
        occurred_at_ns: update.timestamp_ns,
        state_change_event_id: String::new(),
        source_type: "sflow".to_string(),
    };
    let _ = event_tx.send(evt);
    Ok(())
}

/// D4-5 T1 / BN-021e: sFlow counter sample.
///
/// Counter evidence is source-scoped like flow evidence: without a
/// transport-attested ingress path there is no way to know which canonical
/// Device/Interface an `if_index` belongs to, so this projection fails
/// closed — no `Interface` counter state is mutated. The sample remains
/// visible as a `sflow_counters_event` keyed by the provisional
/// `sflowsrc/...` source id until BN-021e/g defines verified sFlow ingress.
#[allow(clippy::too_many_arguments)]
fn write_sflow_counters(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    exporter_address: &str,
    exporter_id: &str,
    if_index: u32,
    if_speed: u64,
    in_octets: u64,
    out_octets: u64,
    in_errors: u32,
    out_errors: u32,
    in_discards: u32,
    out_discards: u32,
    event_tx: &broadcast::Sender<BonsaiEvent>,
) -> Result<()> {
    let _ = conn;
    let evt = BonsaiEvent {
        device_address: exporter_id.to_string(),
        event_type: "sflow_counters_event".to_string(),
        detail_json: serde_json::json!({
            "exporter_address": exporter_address,
            "exporter_id": exporter_id,
            "agent_address": update.value.get("agent_address").cloned().unwrap_or(serde_json::Value::Null),
            "agent_sub_id": update.value.get("agent_sub_id").cloned().unwrap_or(serde_json::Value::Null),
            "identity_status": update.value.get("identity_status").cloned().unwrap_or(serde_json::Value::Null),
            "if_index": if_index,
            "if_speed": if_speed,
            "in_octets": in_octets,
            "out_octets": out_octets,
            "in_errors": in_errors,
            "out_errors": out_errors,
            "in_discards": in_discards,
            "out_discards": out_discards,
        })
        .to_string(),
        occurred_at_ns: update.timestamp_ns,
        state_change_event_id: String::new(),
        source_type: "sflow".to_string(),
    };
    let _ = event_tx.send(evt);
    Ok(())
}

fn summary_counter_max(counters: &JsonValue, aliases: &[&str]) -> LegacyCounterValue {
    let mut values = Vec::new();
    let mut invalid = false;
    for alias in aliases {
        if let Some(counter) = crate::telemetry::json_find(counters, alias)
            && let Some(max) = counter.get("max")
        {
            let parsed = match max {
                JsonValue::Number(n) => n.as_u64(),
                JsonValue::String(s) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.starts_with('+') {
                        None
                    } else {
                        trimmed.parse::<u64>().ok()
                    }
                }
                _ => None,
            };
            if let Some(value) = parsed {
                values.push(value);
            } else {
                invalid = true;
            }
        }
    }
    if values.is_empty() {
        if invalid {
            LegacyCounterValue::Invalid
        } else {
            LegacyCounterValue::Missing
        }
    } else if invalid || values.iter().any(|value| *value != values[0]) {
        LegacyCounterValue::Invalid
    } else {
        LegacyCounterValue::Value(values[0])
    }
}

fn write_interface_summary(
    conn: &Connection<'_>,
    u: &TelemetryUpdate,
    if_name: &str,
) -> Result<()> {
    let id = upsert_interface_shell(conn, u, if_name)?;

    let summary = u
        .value
        .get("interface_summary")
        .context("missing interface_summary")?;
    let counters = summary
        .get("counters")
        .context("missing counters in summary")?;
    let typed_existing = read_interface_metrics_state(conn, &id)?;
    let event_time_u64 = u64::try_from(u.timestamp_ns).unwrap_or(0);

    // Legacy wall-clock counter summaries are compatibility evidence only.
    // They are not typed OI-3 rates and never overwrite newer typed metric
    // evidence. Missing aggregate fields remain absent rather than zero.
    let specs: Vec<(&str, &[&str], Option<&str>)> = vec![
        (
            "in_pkts",
            &["in-packets", "input-packets", "in-pkts"],
            Some(crate::interface_metrics::InterfaceMetric::ReceivePackets.id()),
        ),
        (
            "out_pkts",
            &["out-packets", "packets-sent", "output-packets", "out-pkts"],
            Some(crate::interface_metrics::InterfaceMetric::TransmitPackets.id()),
        ),
        (
            "in_octets",
            &["in-octets", "bytes-received", "input-bytes"],
            Some(crate::interface_metrics::InterfaceMetric::ReceiveOctets.id()),
        ),
        (
            "out_octets",
            &["out-octets", "bytes-sent", "output-bytes"],
            Some(crate::interface_metrics::InterfaceMetric::TransmitOctets.id()),
        ),
        (
            "in_errors",
            &[
                "in-error-packets",
                "input-total-errors",
                "input-errors",
                "in-errors",
            ],
            Some(crate::interface_metrics::InterfaceMetric::ReceiveErrors.id()),
        ),
        (
            "out_errors",
            &[
                "out-error-packets",
                "output-total-errors",
                "output-errors",
                "out-errors",
            ],
            Some(crate::interface_metrics::InterfaceMetric::TransmitErrors.id()),
        ),
        (
            "in_discards",
            &["in-discarded-packets", "in-discards"],
            Some(crate::interface_metrics::InterfaceMetric::ReceiveDiscards.id()),
        ),
        (
            "out_discards",
            &["out-discarded-packets", "out-discards"],
            Some(crate::interface_metrics::InterfaceMetric::TransmitDiscards.id()),
        ),
        ("carrier_transitions", &["carrier-transitions"], None),
    ];
    let mut observed: Vec<(&str, i64)> = Vec::new();
    for (column, aliases, metric_id) in specs {
        if let LegacyCounterValue::Value(value) = summary_counter_max(counters, aliases) {
            let Ok(value_i64) = i64::try_from(value) else {
                continue;
            };
            if let Some(metric_id) = metric_id
                && (crate::interface_metrics::typed_metric_has_qualified_authority(
                    typed_existing.as_ref(),
                    metric_id,
                ) || typed_metric_event_time_ns(typed_existing.as_ref(), metric_id)
                    .is_some_and(|existing_ns| event_time_u64 < existing_ns))
            {
                continue;
            }
            observed.push((column, value_i64));
        }
    }
    if !observed.is_empty() {
        let assignments = observed
            .iter()
            .map(|(column, _)| format!("i.{column} = ${column}"))
            .collect::<Vec<_>>()
            .join(", ");
        let query =
            format!("MATCH (i:Interface {{id: $id}}) SET {assignments}, i.updated_at = $ts");
        let mut stmt = conn
            .prepare(&query)
            .context("prepare interface summary compatibility write")?;
        let mut params = vec![
            ("id", Value::String(id.clone())),
            ("ts", ts(u.timestamp_ns)),
        ];
        for (column, value) in &observed {
            params.push((*column, Value::Int64(*value)));
        }
        conn.execute(&mut stmt, params)
            .context("execute interface summary compatibility write")?;
    }

    // Distributed collectors forward counter summaries instead of every raw
    // counter update. Those summaries still create Interface nodes, so they
    // must trigger the same LLDP backfill as the raw interface writer.
    let _ = backfill_connected_to(conn, crate::registry::strip_port(&u.target), if_name);

    Ok(())
}

fn write_subscription_status_blocking(
    conn: &Connection<'_>,
    status: SubscriptionStatusWrite,
) -> Result<()> {
    let id = subscription_status_id(
        &status.device_address,
        &status.path,
        &status.origin,
        &status.mode,
        status.sample_interval_ns,
    );
    let updated_at = ts(status.updated_at_ns);
    let first_observed_at = ts(status.first_observed_at_ns);
    let last_observed_at = ts(status.last_observed_at_ns);

    upsert_device(
        conn,
        &status.device_address,
        "",
        "",
        "",
        "",
        updated_at.clone(),
    )?;

    let mut stmt = conn
        .prepare(
            "MERGE (s:SubscriptionStatus {id: $id}) \
             ON CREATE SET \
               s.device_address = $addr, s.path = $path, s.origin = $origin, \
               s.mode = $mode, s.sample_interval_ns = $interval, s.status = $status, \
               s.first_observed_at = $first, s.last_observed_at = $last, s.updated_at = $updated \
             ON MATCH SET \
               s.device_address = $addr, s.path = $path, s.origin = $origin, \
               s.mode = $mode, s.sample_interval_ns = $interval, s.status = $status, \
               s.first_observed_at = $first, s.last_observed_at = $last, s.updated_at = $updated",
        )
        .context("prepare SubscriptionStatus upsert")?;

    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(id.clone())),
            ("addr", Value::String(status.device_address.clone())),
            ("path", Value::String(status.path)),
            ("origin", Value::String(status.origin)),
            ("mode", Value::String(status.mode)),
            ("interval", Value::Int64(status.sample_interval_ns)),
            ("status", Value::String(status.status)),
            ("first", first_observed_at),
            ("last", last_observed_at),
            ("updated", updated_at),
        ],
    )
    .context("execute SubscriptionStatus upsert")?;

    // Device nodes are keyed by the canonical port-stripped address
    // (see upsert_device), so the edge MATCH must use the same key —
    // a raw "host:port" device_address would silently match nothing.
    // `s.device_address` keeps the reported address verbatim so
    // read_subscription_statuses lookups by registry address still work.
    let device_key = crate::registry::strip_port(&status.device_address).to_string();
    let mut edge_stmt = conn
        .prepare(
            "MATCH (d:Device {address: $addr}), (s:SubscriptionStatus {id: $id}) \
             MERGE (d)-[:HAS_SUBSCRIPTION_STATUS]->(s)",
        )
        .context("prepare HAS_SUBSCRIPTION_STATUS merge")?;
    conn.execute(
        &mut edge_stmt,
        vec![
            ("addr", Value::String(device_key)),
            ("id", Value::String(id)),
        ],
    )
    .context("execute HAS_SUBSCRIPTION_STATUS merge")?;

    Ok(())
}

fn subscription_status_id(
    device_address: &str,
    path: &str,
    origin: &str,
    mode: &str,
    sample_interval_ns: i64,
) -> String {
    format!("{device_address}|{origin}|{mode}|{sample_interval_ns}|{path}")
}

/// Read helpers for query result rows — used by the read_* methods above.
fn read_f64(v: &Value) -> f64 {
    match v {
        Value::Double(n) => *n,
        Value::Float(n) => (*n).into(),
        _ => 0.0,
    }
}

fn read_i64(v: &Value) -> i64 {
    match v {
        Value::Int64(n) => *n,
        _ => 0,
    }
}

fn write_remediation_trust_mark(
    conn: &Connection<'_>,
    remediation_id: &str,
    attempted_at_ns: i64,
) -> Result<()> {
    let trustworthy = if attempted_at_ns > REMEDIATION_TRUST_CUTOFF_NS {
        1
    } else {
        0
    };
    let reason = if trustworthy == 1 {
        REMEDIATION_TRUST_REASON_POST_CUTOFF
    } else {
        REMEDIATION_TRUST_REASON_PRE_CUTOFF
    };

    let mut stmt = conn
        .prepare(
            "MERGE (m:RemediationTrustMark {remediation_id: $rid}) \
             ON CREATE SET \
               m.trustworthy = $trustworthy, m.reason = $reason, m.decided_at = $decided_at \
             ON MATCH SET \
               m.trustworthy = $trustworthy, m.reason = $reason, m.decided_at = $decided_at",
        )
        .context("prepare RemediationTrustMark upsert")?;
    conn.execute(
        &mut stmt,
        vec![
            ("rid", Value::String(remediation_id.to_string())),
            ("trustworthy", Value::Int64(trustworthy)),
            ("reason", Value::String(reason.to_string())),
            (
                "decided_at",
                ts(attempted_at_ns.max(REMEDIATION_TRUST_CUTOFF_NS)),
            ),
        ],
    )
    .context("execute RemediationTrustMark upsert")?;

    let mut edge_stmt = conn
        .prepare(
            "MATCH (m:RemediationTrustMark {remediation_id: $rid}), (r:Remediation {id: $rid}) \
             MERGE (m)-[:TRUST_MARKS]->(r)",
        )
        .context("prepare TRUST_MARKS edge")?;
    conn.execute(
        &mut edge_stmt,
        vec![("rid", Value::String(remediation_id.to_string()))],
    )
    .context("execute TRUST_MARKS edge")?;

    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LegacyCounterValue {
    Missing,
    Invalid,
    Value(u64),
}

pub(crate) fn legacy_counter_value(obj: &JsonValue, aliases: &[&str]) -> LegacyCounterValue {
    let mut values = Vec::new();
    let mut invalid = false;
    for alias in aliases {
        if let Some(raw) = crate::telemetry::json_find(obj, alias) {
            let parsed = match raw {
                JsonValue::Number(n) => n.as_u64(),
                JsonValue::String(s) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.starts_with('+') {
                        None
                    } else {
                        trimmed.parse::<u64>().ok()
                    }
                }
                _ => None,
            };
            if let Some(value) = parsed {
                values.push(value);
            } else {
                invalid = true;
            }
        }
    }
    if values.is_empty() {
        if invalid {
            LegacyCounterValue::Invalid
        } else {
            LegacyCounterValue::Missing
        }
    } else if invalid || values.iter().any(|value| *value != values[0]) {
        // Contradictory aliases are evidence of an ambiguous observation;
        // field order must never pick a winner silently.
        LegacyCounterValue::Invalid
    } else {
        LegacyCounterValue::Value(values[0])
    }
}

fn legacy_column_for_typed_metric_id(metric_id: &str) -> Option<&'static str> {
    match metric_id {
        "interface.receive_packets.v1" => Some("in_pkts"),
        "interface.transmit_packets.v1" => Some("out_pkts"),
        "interface.receive_octets.v1" => Some("in_octets"),
        "interface.transmit_octets.v1" => Some("out_octets"),
        "interface.receive_errors.v1" => Some("in_errors"),
        "interface.transmit_errors.v1" => Some("out_errors"),
        "interface.receive_discards.v1" => Some("in_discards"),
        "interface.transmit_discards.v1" => Some("out_discards"),
        _ => None,
    }
}

fn clear_legacy_counter_column(conn: &Connection<'_>, id: &str, metric_id: &str) -> Result<()> {
    let Some(column) = legacy_column_for_typed_metric_id(metric_id) else {
        return Ok(());
    };
    let query = format!("MATCH (i:Interface {{id: $id}}) SET i.{column} = $value");
    let mut stmt = conn
        .prepare(&query)
        .context("prepare legacy metric invalidation write")?;
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(id.to_string())),
            ("value", Value::Null(lbug::LogicalType::Int64)),
        ],
    )
    .context("execute legacy metric invalidation write")?;
    Ok(())
}

fn typed_metric_event_time_ns(state_json: Option<&JsonValue>, metric_id: &str) -> Option<u64> {
    state_json?
        .get("metrics")?
        .get(metric_id)?
        .get("event_time_ns")?
        .as_str()?
        .parse::<u64>()
        .ok()
}

fn read_interface_metrics_state(conn: &Connection<'_>, id: &str) -> Result<Option<JsonValue>> {
    let mut stmt = conn
        .prepare("MATCH (i:Interface {id: $id}) RETURN i.typed_interface_metrics_json")
        .context("prepare typed interface metric state read")?;
    let mut rows = conn
        .execute(&mut stmt, vec![("id", Value::String(id.to_string()))])
        .context("execute typed interface metric state read")?;
    let Some(row) = rows.next() else {
        return Ok(None);
    };
    let raw = read_str(&row[0]);
    if raw.is_empty() {
        return Ok(None);
    }
    Ok(serde_json::from_str(&raw).ok())
}

fn upsert_interface_shell(
    conn: &Connection<'_>,
    u: &TelemetryUpdate,
    if_name: &str,
) -> Result<String> {
    let bare = crate::registry::strip_port(&u.target);
    let id = format!("{}:{}", bare, if_name);
    let now = ts(u.timestamp_ns);
    upsert_device(conn, &u.target, &u.vendor, &u.hostname, "", "", now)?;
    let mut stmt = conn
        .prepare(
            "MERGE (i:Interface {id: $id}) \
             ON CREATE SET i.device_address = $addr, i.name = $name \
             ON MATCH SET i.name = $name",
        )
        .context("prepare interface shell upsert")?;
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(id.clone())),
            ("addr", Value::String(bare.to_string())),
            ("name", Value::String(if_name.to_string())),
        ],
    )
    .context("execute interface shell upsert")?;

    let mut edge_stmt = conn
        .prepare(
            "MATCH (d:Device {address: $addr}), (i:Interface {id: $id}) \
             MERGE (d)-[:HAS_INTERFACE]->(i)",
        )
        .context("prepare HAS_INTERFACE merge")?;
    conn.execute(
        &mut edge_stmt,
        vec![
            ("addr", Value::String(bare.to_string())),
            ("id", Value::String(id.clone())),
        ],
    )
    .context("execute HAS_INTERFACE merge")?;
    Ok(id)
}

fn interface_exists(conn: &Connection<'_>, id: &str) -> Result<bool> {
    let mut stmt = conn
        .prepare("MATCH (i:Interface {id: $id}) RETURN i.id")
        .context("prepare interface existence lookup")?;
    let mut rows = conn
        .execute(&mut stmt, vec![("id", Value::String(id.to_string()))])
        .context("execute interface existence lookup")?;
    Ok(rows.next().is_some())
}

fn owner_interface_id(target: &str, interface_name: &str) -> String {
    format!("{}:{}", crate::registry::strip_port(target), interface_name)
}

/// Persist eviction tombstones against the interface/device identity that
/// owns the evicted series. The triggering telemetry update is deliberately
/// not used for foreign owners: identical interface names on different devices
/// (or different interfaces on one device) must not route a tombstone through
/// the triggering device's shell. Missing owner shells are not created merely
/// to write a tombstone; absent persisted evidence has no current measurement
/// that needs invalidating.
fn persist_foreign_metric_eviction_notices(
    conn: &Connection<'_>,
    triggering_update: &TelemetryUpdate,
    current_interface: Option<&str>,
    output: &mut crate::interface_metrics::MetricProcessOutput,
) -> Result<()> {
    if output.eviction_notices.is_empty() {
        return Ok(());
    }
    let triggering_owner = crate::registry::strip_port(&triggering_update.target);
    let mut foreign: BTreeMap<(String, String), Vec<_>> = BTreeMap::new();
    let mut own = Vec::new();
    for notice in output.eviction_notices.drain(..) {
        let is_own = current_interface.is_some_and(|if_name| {
            notice.interface_name == if_name
                && crate::registry::strip_port(&notice.target) == triggering_owner
        });
        if is_own {
            own.push(notice);
        } else {
            foreign
                .entry((notice.target.clone(), notice.interface_name.clone()))
                .or_default()
                .push(notice);
        }
    }
    output.eviction_notices = own;

    for ((target, interface_name), notices) in foreign {
        let owner_id = owner_interface_id(&target, &interface_name);
        if !interface_exists(conn, &owner_id)? {
            continue;
        }
        let existing = read_interface_metrics_state(conn, &owner_id)?;
        let notice_output = crate::interface_metrics::MetricProcessOutput {
            interface_name: Some(interface_name),
            projections: BTreeMap::new(),
            issues: Vec::new(),
            unsupported_subject: false,
            compatibility_only: false,
            eviction_notices: notices,
        };
        // Foreign eviction persistence is not interval evidence publication;
        // accepted interval events, if any, are emitted only by the owning update.
        let _ = persist_typed_metric_output(
            conn,
            &owner_id,
            triggering_update,
            existing.as_ref(),
            &notice_output,
        )?;
        for notice in &notice_output.eviction_notices {
            if crate::interface_metrics::typed_eviction_effect_wins(
                existing.as_ref(),
                notice.metric_id.as_str(),
                notice,
            ) {
                clear_legacy_counter_column(conn, &owner_id, notice.metric_id.as_str())?;
            }
        }
    }
    Ok(())
}

fn acknowledge_metric_eviction_notices(
    metric_processor: &Arc<Mutex<InterfaceMetricProcessor>>,
    notices: &[crate::interface_metrics::SeriesEvictionNotice],
) {
    if notices.is_empty() {
        return;
    }
    metric_processor
        .lock()
        .expect("interface metric processor poisoned")
        .acknowledge_eviction_notices(notices);
}

fn json_u64_text(value: Option<&JsonValue>) -> Option<u64> {
    value.and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|text| text.parse::<u64>().ok()))
    })
}

/// Build broadcast events from the typed metric state actually accepted by the
/// graph merge. Processor intent alone is not publishable evidence: scoped
/// collisions, obsolete authority and merge suppression must not produce
/// successful correlation evidence. The caller publishes these events only
/// after the surrounding graph transaction commits.
fn accepted_metric_events_from_merge(
    u: &TelemetryUpdate,
    existing: Option<&JsonValue>,
    merged_json: &str,
) -> Vec<BonsaiEvent> {
    let Ok(merged) = serde_json::from_str::<JsonValue>(merged_json) else {
        return Vec::new();
    };
    let bare = crate::registry::strip_port(&u.target);
    let mut events = Vec::new();
    for section in ["intervals", "provisional_intervals"] {
        let Some(after_obj) = merged.get(section).and_then(JsonValue::as_object) else {
            continue;
        };
        let before_obj = existing
            .and_then(|value| value.get(section))
            .and_then(JsonValue::as_object);
        for (metric_id, after) in after_obj {
            if after.is_null() || before_obj.and_then(|before| before.get(metric_id)) == Some(after)
            {
                continue;
            }
            let Some(obj) = after.as_object() else {
                continue;
            };
            let mut detail = JsonValue::Object(obj.clone());
            if let Some(map) = detail.as_object_mut() {
                if !map.contains_key("interface") {
                    let nested_interface = map
                        .get("subject")
                        .and_then(|subject| subject.get("interface"))
                        .and_then(JsonValue::as_str)
                        .unwrap_or("");
                    map.insert("interface".to_string(), serde_json::json!(nested_interface));
                }
                if !map.contains_key("canonical_subject") {
                    let nested_subject = map
                        .get("subject")
                        .and_then(|subject| subject.get("canonical_subject"))
                        .and_then(JsonValue::as_str)
                        .unwrap_or("");
                    map.insert(
                        "canonical_subject".to_string(),
                        serde_json::json!(nested_subject),
                    );
                }
                map.insert("device_address".to_string(), serde_json::json!(bare));
                map.insert("persisted_effect".to_string(), serde_json::json!(section));
            }
            let occurred = json_u64_text(detail.get("end_event_time_ns"))
                .or_else(|| json_u64_text(detail.get("event_time_ns")))
                .and_then(|v| i64::try_from(v).ok())
                .unwrap_or(u.timestamp_ns);
            events.push(BonsaiEvent {
                device_address: bare.to_string(),
                event_type: "typed_interface_metric_interval".to_string(),
                detail_json: detail.to_string(),
                occurred_at_ns: occurred,
                state_change_event_id: String::new(),
                source_type: "gnmi_metrics".to_string(),
            });
        }
    }
    events
}

fn persist_typed_metric_output(
    conn: &Connection<'_>,
    id: &str,
    u: &TelemetryUpdate,
    existing: Option<&JsonValue>,
    output: &crate::interface_metrics::MetricProcessOutput,
) -> Result<Vec<BonsaiEvent>> {
    if output.projections.is_empty()
        && output.issues.is_empty()
        && output.eviction_notices.is_empty()
        && !output.unsupported_subject
    {
        return Ok(Vec::new());
    }
    let existing_raw = existing.map(|v| v.to_string());
    let merged =
        crate::interface_metrics::merge_metric_output_json(existing_raw.as_deref(), output);
    let mut stmt = conn
        .prepare("MATCH (i:Interface {id: $id}) SET i.typed_interface_metrics_json = $metrics_json")
        .context("prepare typed interface metric evidence write")?;
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(id.to_string())),
            ("metrics_json", Value::String(merged.clone())),
        ],
    )
    .context("execute typed interface metric evidence write")?;
    Ok(accepted_metric_events_from_merge(u, existing, &merged))
}

/// Speed/gauge-only evidence writer. Counter updates use write_interface so
/// legacy compatibility projection and typed evidence share one read-merge-write
/// boundary and cannot overwrite newer typed evidence with a late legacy value.
fn write_interface_metric_evidence_only(
    conn: &Connection<'_>,
    u: &TelemetryUpdate,
    metric_processor: &Arc<Mutex<InterfaceMetricProcessor>>,
    metric_outbox: &mut Vec<BonsaiEvent>,
) -> Result<()> {
    let mut output = {
        metric_processor
            .lock()
            .expect("interface metric processor poisoned")
            .process_update(u)
    };
    let eviction_notices_to_ack = output.eviction_notices.clone();
    let output_interface_name = output.interface_name.clone();
    persist_foreign_metric_eviction_notices(
        conn,
        u,
        output_interface_name.as_deref(),
        &mut output,
    )?;
    let Some(if_name) = output.interface_name.clone() else {
        acknowledge_metric_eviction_notices(metric_processor, &eviction_notices_to_ack);
        return Ok(());
    };
    let id = upsert_interface_shell(conn, u, &if_name)?;
    let existing = read_interface_metrics_state(conn, &id)?;
    for notice in &output.eviction_notices {
        if crate::interface_metrics::typed_eviction_effect_wins(
            existing.as_ref(),
            notice.metric_id.as_str(),
            notice,
        ) {
            clear_legacy_counter_column(conn, &id, notice.metric_id.as_str())?;
        }
    }
    metric_outbox.extend(persist_typed_metric_output(
        conn,
        &id,
        u,
        existing.as_ref(),
        &output,
    )?);
    acknowledge_metric_eviction_notices(metric_processor, &eviction_notices_to_ack);
    let _ = backfill_connected_to(conn, crate::registry::strip_port(&u.target), &if_name);
    Ok(())
}

#[cfg(test)]
static METRIC_WRITE_FAULTS: std::sync::Mutex<Vec<(String, String, u64)>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
static CRITICAL_WRITE_FAULTS: std::sync::Mutex<Vec<(String, String, u64)>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
fn inject_critical_write_fault_for_test(target: &str, path: &str, count: u64) {
    CRITICAL_WRITE_FAULTS
        .lock()
        .expect("critical fault injector poisoned")
        .push((target.to_string(), path.to_string(), count));
}

#[cfg(test)]
fn consume_critical_write_fault_for_test(update: &TelemetryUpdate) -> Result<()> {
    let mut faults = CRITICAL_WRITE_FAULTS
        .lock()
        .expect("critical fault injector poisoned");
    if let Some(position) = faults.iter().position(|(target, path, remaining)| {
        *remaining > 0 && target == &update.target && path == &update.path
    }) {
        faults[position].2 -= 1;
        if faults[position].2 == 0 {
            faults.remove(position);
        }
        return Err(anyhow::anyhow!(
            "deterministic critical graph transaction fault after projection write, before commit"
        ));
    }
    Ok(())
}

#[cfg(not(test))]
fn consume_critical_write_fault_for_test(_update: &TelemetryUpdate) -> Result<()> {
    Ok(())
}

#[cfg(test)]
fn inject_metric_write_fault_for_test(target: &str, path: &str, count: u64) {
    METRIC_WRITE_FAULTS
        .lock()
        .expect("metric fault injector poisoned")
        .push((target.to_string(), path.to_string(), count));
}

#[cfg(test)]
fn consume_metric_write_fault_for_test(update: &TelemetryUpdate) -> Result<()> {
    let mut faults = METRIC_WRITE_FAULTS
        .lock()
        .expect("metric fault injector poisoned");
    if let Some(position) = faults.iter().position(|(target, path, remaining)| {
        *remaining > 0 && target == &update.target && path == &update.path
    }) {
        faults[position].2 -= 1;
        if faults[position].2 == 0 {
            faults.remove(position);
        }
        return Err(anyhow::anyhow!(
            "deterministic test fault after typed metric processing, before graph persistence"
        ));
    }
    Ok(())
}

#[cfg(not(test))]
fn consume_metric_write_fault_for_test(_update: &TelemetryUpdate) -> Result<()> {
    Ok(())
}

fn write_interface(
    conn: &Connection<'_>,
    u: &TelemetryUpdate,
    if_name: &str,
    metric_processor: &Arc<Mutex<InterfaceMetricProcessor>>,
    metric_outbox: &mut Vec<BonsaiEvent>,
) -> Result<()> {
    // Subinterface counters are structured evidence for a different subject;
    // never collapse them into the physical parent interface.
    if u.path.contains("/subinterface") {
        return Ok(());
    }

    let mut output = {
        metric_processor
            .lock()
            .expect("interface metric processor poisoned")
            .process_update(u)
    };

    consume_metric_write_fault_for_test(u)?;
    let eviction_notices_to_ack = output.eviction_notices.clone();
    persist_foreign_metric_eviction_notices(conn, u, Some(if_name), &mut output)?;

    let id = upsert_interface_shell(conn, u, if_name)?;
    let typed_existing = read_interface_metrics_state(conn, &id)?;
    for notice in &output.eviction_notices {
        if crate::interface_metrics::typed_eviction_effect_wins(
            typed_existing.as_ref(),
            notice.metric_id.as_str(),
            notice,
        ) {
            clear_legacy_counter_column(conn, &id, notice.metric_id.as_str())?;
        }
    }
    let event_time_u64 = u64::try_from(u.timestamp_ns).unwrap_or(0);

    // Legacy compatibility projection. This loop intentionally preserves the
    // pre-existing aliases for old consumers, but missing/invalid/unrepresentable
    // values are now absent rather than zero. The typed OI-3 evidence document
    // remains the semantic authority for positively supported OC/SRL paths.
    let specs: Vec<(&str, &[&str], Option<&str>)> = vec![
        (
            "in_pkts",
            &["in-packets", "packets-received", "input-packets", "in-pkts"],
            Some(crate::interface_metrics::InterfaceMetric::ReceivePackets.id()),
        ),
        (
            "out_pkts",
            &["out-packets", "packets-sent", "output-packets", "out-pkts"],
            Some(crate::interface_metrics::InterfaceMetric::TransmitPackets.id()),
        ),
        (
            "in_octets",
            &["in-octets", "bytes-received", "input-bytes"],
            Some(crate::interface_metrics::InterfaceMetric::ReceiveOctets.id()),
        ),
        (
            "out_octets",
            &["out-octets", "bytes-sent", "output-bytes"],
            Some(crate::interface_metrics::InterfaceMetric::TransmitOctets.id()),
        ),
        (
            "in_errors",
            &[
                "in-error-packets",
                "input-total-errors",
                "input-errors",
                "in-errors",
            ],
            Some(crate::interface_metrics::InterfaceMetric::ReceiveErrors.id()),
        ),
        (
            "out_errors",
            &[
                "out-error-packets",
                "output-total-errors",
                "output-errors",
                "out-errors",
            ],
            Some(crate::interface_metrics::InterfaceMetric::TransmitErrors.id()),
        ),
        (
            "in_discards",
            &["in-discarded-packets", "in-discards"],
            Some(crate::interface_metrics::InterfaceMetric::ReceiveDiscards.id()),
        ),
        (
            "out_discards",
            &["out-discarded-packets", "out-discards"],
            Some(crate::interface_metrics::InterfaceMetric::TransmitDiscards.id()),
        ),
        ("carrier_transitions", &["carrier-transitions"], None),
    ];

    let mut observed: Vec<(&str, i64)> = Vec::new();
    let mut cleared: Vec<&str> = Vec::new();
    for (column, aliases, metric_id) in specs {
        let typed_projection = metric_id.and_then(|metric_id| {
            output
                .projections
                .iter()
                .find(|(metric, _)| metric.id() == metric_id)
                .map(|(_, projection)| projection)
        });
        let persisted_typed_authority = metric_id.is_some_and(|metric_id| {
            crate::interface_metrics::typed_metric_has_qualified_authority(
                typed_existing.as_ref(),
                metric_id,
            )
        });
        let typed_effect_wins = metric_id.is_some_and(|metric_id| {
            typed_projection.is_some_and(|projection| {
                crate::interface_metrics::typed_sample_effect_wins(
                    typed_existing.as_ref(),
                    metric_id,
                    projection,
                )
            })
        });

        if let Some(projection) = typed_projection {
            match projection.sample_disposition {
                crate::interface_metrics::ProjectionDisposition::InvalidateCurrent => {
                    // Only an invalidation that survives the same authority
                    // fence used for typed persistence may clear compatibility
                    // state. Rejected/obsolete invalidations mutate nothing.
                    if typed_effect_wins {
                        cleared.push(column);
                    }
                    continue;
                }
                crate::interface_metrics::ProjectionDisposition::ReplaceCurrent => {
                    if !projection.source_accepted || !typed_effect_wins {
                        continue;
                    }
                    let Some(sample) = projection.sample.as_ref() else {
                        continue;
                    };
                    let accepted_value = if u.value.is_object() {
                        match legacy_counter_value(&u.value, aliases) {
                            LegacyCounterValue::Value(value) if value == sample.value => {
                                Some(value)
                            }
                            _ => None,
                        }
                    } else {
                        // A scalar structured leaf is the exact observation the
                        // extractor qualified; there is no object alias to parse.
                        Some(sample.value)
                    };
                    if let Some(value) = accepted_value {
                        let Ok(value_i64) = i64::try_from(value) else {
                            cleared.push(column);
                            continue;
                        };
                        observed.push((column, value_i64));
                    }
                    continue;
                }
                crate::interface_metrics::ProjectionDisposition::NoChange => continue,
            }
        }

        // Once qualified typed authority exists for a metric, unverified,
        // obsolete, scoped-colliding, summary or otherwise unprojected legacy
        // evidence cannot mutate that metric's compatibility representation.
        if persisted_typed_authority {
            continue;
        }

        match legacy_counter_value(&u.value, aliases) {
            LegacyCounterValue::Value(value) => {
                // INT64 legacy compatibility cannot represent the full u64
                // range. A valid exact value that cannot be represented must
                // clear the compatibility property rather than leaving an older
                // representable value looking current.
                let Ok(value_i64) = i64::try_from(value) else {
                    cleared.push(column);
                    continue;
                };
                if let Some(metric_id) = metric_id
                    && typed_metric_event_time_ns(typed_existing.as_ref(), metric_id)
                        .is_some_and(|existing_ns| event_time_u64 < existing_ns)
                {
                    continue;
                }
                observed.push((column, value_i64));
            }
            LegacyCounterValue::Invalid => {
                cleared.push(column);
            }
            LegacyCounterValue::Missing => {}
        }
    }

    if !observed.is_empty() || !cleared.is_empty() {
        let mut assignments = observed
            .iter()
            .map(|(column, _)| format!("i.{column} = ${column}"))
            .collect::<Vec<_>>();
        assignments.extend(
            cleared
                .iter()
                .map(|column| format!("i.{column} = $clear_{column}")),
        );
        let query = format!(
            "MATCH (i:Interface {{id: $id}}) SET {}, i.updated_at = $ts",
            assignments.join(", ")
        );
        let mut stmt = conn
            .prepare(&query)
            .context("prepare partial interface counter compatibility write")?;
        let mut params = vec![
            ("id", Value::String(id.clone())),
            ("ts", ts(u.timestamp_ns)),
        ];
        for (column, value) in &observed {
            params.push((*column, Value::Int64(*value)));
        }
        let clear_names = cleared
            .iter()
            .map(|column| format!("clear_{column}"))
            .collect::<Vec<_>>();
        for name in &clear_names {
            params.push((name.as_str(), Value::Null(lbug::LogicalType::Int64)));
        }
        conn.execute(&mut stmt, params)
            .context("execute partial interface counter compatibility write")?;
    }

    metric_outbox.extend(persist_typed_metric_output(
        conn,
        &id,
        u,
        typed_existing.as_ref(),
        &output,
    )?);
    acknowledge_metric_eviction_notices(metric_processor, &eviction_notices_to_ack);

    // Retroactively build CONNECTED_TO for any LldpNeighbor rows that arrived
    // before this Interface node was written (LLDP typically precedes stats).
    let _ = backfill_connected_to(conn, crate::registry::strip_port(&u.target), if_name);

    debug!(target = %u.target, interface = %if_name, "interface written");
    Ok(())
}

fn write_bgp_neighbor(
    conn: &Connection<'_>,
    u: &TelemetryUpdate,
    peer_addr: &str,
    val: &serde_json::Value,
    event_tx: &broadcast::Sender<BonsaiEvent>,
    corr_buf: &CorrelationBuffer,
) -> Result<()> {
    let bare = crate::registry::strip_port(&u.target);
    // BN-016-U1/B2: the gNMI network-instance is real session context the
    // source provides — preserve it in the session identity instead of
    // collapsing VRFs that share a peer address. The conventional
    // "default"/absent instance keeps the legacy `{device}:{peer}` id so
    // existing consumers and stored nodes remain compatible; named
    // instances extend the id.
    let network_instance = bgp_network_instance(u);
    let ni_key = if network_instance.is_empty() || network_instance == "default" {
        String::new()
    } else {
        format!("{}:", network_instance)
    };
    let id = format!("{}:{}{}", bare, ni_key, peer_addr);
    let now = ts(u.timestamp_ns);
    let new_state = json_str(val, "session-state").to_lowercase();

    upsert_device(conn, &u.target, &u.vendor, &u.hostname, "", "", now.clone())?;

    // Read current state AND peer-as before upserting so we can detect
    // transitions and preserve the stored peer-as when an ON_CHANGE
    // notification omits it.
    let (old_state, old_peer_as) = get_bgp_session_props(conn, &id)?;

    let peer_as = json_i64(val, "peer-as");
    // Effective persisted peer-as: a zero/missing value in this
    // notification must not clobber the stored one, and the projected
    // relationship must carry the effective value, not the raw parse.
    let effective_peer_as = if peer_as != 0 { peer_as } else { old_peer_as };

    // BN-016-U1: deterministic peer→device resolution for THIS session
    // observation. The result is evidence on the session node; only a
    // unique Resolved outcome may produce a BGP_SESSION_WITH edge.
    let resolution = crate::graph::common::resolve_peer_typed(conn, peer_addr);

    // ON MATCH: only overwrite peer_as when the notification actually carries it
    // (non-zero). ON_CHANGE updates for session-state transitions omit peer-as,
    // which would clobber the stored value with 0.
    let on_match_peer_as = if peer_as != 0 {
        "n.peer_as = $peer_as, "
    } else {
        ""
    };
    let cypher = format!(
        "MERGE (n:BgpNeighbor {{id: $id}}) \
         ON CREATE SET \
           n.device_address = $addr, n.peer_address = $peer, \
           n.peer_as = $peer_as, n.session_state = $state, \
           n.established_transitions = $estab, n.updated_at = $ts, \
           n.network_instance = $ni, n.peer_type = $pt, \
           n.route_distinguisher = $rd \
         ON MATCH SET \
           {on_match_peer_as}n.session_state = $state, \
           n.established_transitions = $estab, n.updated_at = $ts, \
           n.network_instance = CASE WHEN $ni <> '' THEN $ni ELSE n.network_instance END, \
           n.peer_type = $pt, n.route_distinguisher = $rd"
    );
    let mut stmt = conn
        .prepare(&cypher)
        .context("prepare BgpNeighbor upsert")?;

    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(id.clone())),
            ("addr", Value::String(bare.to_string())),
            ("peer", Value::String(peer_addr.to_string())),
            ("peer_as", Value::Int64(peer_as)),
            ("state", Value::String(new_state.clone())),
            (
                "estab",
                Value::Int64(json_i64(val, "established-transitions")),
            ),
            ("ts", now.clone()),
            ("ni", Value::String(network_instance.clone())),
            ("pt", Value::Int64(-1)),
            ("rd", Value::String(String::new())),
        ],
    )
    .context("execute BgpNeighbor upsert")?;

    // Emit a StateChangeEvent when session state transitions (or on first observation).
    if old_state.as_deref() != Some(new_state.as_str()) {
        let detail = format!(
            r#"{{"peer":"{}","old_state":"{}","new_state":"{}"}}"#,
            peer_addr,
            old_state.as_deref().unwrap_or("none"),
            new_state
        );
        write_state_change_event(
            conn,
            &u.target,
            "bgp_session_change",
            &detail,
            "gnmi",
            now.clone(),
            u.timestamp_ns,
            event_tx,
            corr_buf,
        )?;
    }

    // Ensure the Device→BgpNeighbor edge exists
    let mut edge_stmt = conn
        .prepare(
            "MATCH (d:Device {address: $addr}), (n:BgpNeighbor {id: $id}) \
         MERGE (d)-[:PEERS_WITH]->(n)",
        )
        .context("prepare PEERS_WITH merge")?;

    conn.execute(
        &mut edge_stmt,
        vec![
            ("addr", Value::String(bare.to_string())),
            ("id", Value::String(id.clone())),
        ],
    )
    .context("execute PEERS_WITH merge")?;

    // Register peer_address as a DeviceAddress candidate. When the peer device is onboarded
    // (or its loopback is added via extra_ips), KNOWN_ADDRESS_OF will link it back to a Device.
    // This lets resolve_peer_to_device() succeed on a subsequent write even if the peer
    // was not yet known at the time of this write.
    let _ = crate::graph::common::upsert_device_address(conn, peer_addr, "bgp_peer", now.clone());

    // Session-level resolution evidence on the BgpNeighbor node: source
    // protocol, resolved remote device (empty when unresolved) and an
    // explicit status/reason. Missing context stays unknown — the gNMI
    // path carries no VRF/session discriminator today.
    let resolution_reason = resolution.reason();
    let mut res_stmt = conn
        .prepare(
            "MATCH (n:BgpNeighbor {id: $id}) \
             SET n.source = $source, n.resolved_device = $rd, \
                 n.resolution_status = $rs, n.resolution_reason = $rr",
        )
        .context("prepare BgpNeighbor resolution SET")?;
    conn.execute(
        &mut res_stmt,
        vec![
            ("id", Value::String(id.clone())),
            ("source", Value::String("gnmi".to_string())),
            (
                "rd",
                Value::String(resolution.device().unwrap_or_default().to_string()),
            ),
            ("rs", Value::String(resolution.status().to_string())),
            ("rr", Value::String(resolution_reason)),
        ],
    )
    .context("execute BgpNeighbor resolution SET")?;

    // Reconcile the session-scoped Device→Device edge for THIS session
    // (src, source, peer_address, session_id): create only on unique
    // resolution, drop the stale edge on
    // unresolved/ambiguous/conflict/unavailable so an old relationship
    // is never left presenting itself as current. The projected
    // peer-as is the effective persisted value, not the raw parse.
    crate::graph::common::reconcile_bgp_session_edge(
        conn,
        &crate::graph::common::BgpSessionEdgeKey {
            src_device: &bare,
            source: "gnmi",
            peer_address: peer_addr,
            session_id: &id,
            peer_type: -1,
            route_distinguisher: String::new(),
            network_instance: network_instance.clone(),
        },
        resolution.device(),
        &new_state,
        effective_peer_as,
    )?;

    info!(
        target = %u.target,
        peer = %peer_addr,
        state = %new_state,
        "BGP neighbor written"
    );
    Ok(())
}

/// BN-016-U1: `BGP_SESSION_WITH` reconciliation lives in
/// `crate::graph::common::reconcile_bgp_session_edge` — it participates
/// in the caller's transaction (lbug rejects nested BEGIN TRANSACTION,
/// so it must never open its own).

fn write_bfd_session(
    conn: &Connection<'_>,
    u: &TelemetryUpdate,
    if_name: &str,
    local_discriminator: &str,
    val: &serde_json::Value,
    event_tx: &broadcast::Sender<BonsaiEvent>,
    corr_buf: &CorrelationBuffer,
) -> Result<()> {
    let bare = crate::registry::strip_port(&u.target);
    let id = format!("{}:{}:{}", bare, if_name, local_discriminator);
    let now = ts(u.timestamp_ns);
    let new_state = json_str(val, "session-state").to_lowercase();
    let remote_address = json_str(val, "remote-address").to_string();
    let local_address = json_str(val, "local-address").to_string();

    if new_state.is_empty() {
        return Ok(());
    }

    upsert_device(conn, &u.target, &u.vendor, &u.hostname, "", "", now.clone())?;

    let old_state = get_bfd_state(conn, &id)?;

    let mut stmt = conn
        .prepare(
            "MERGE (b:BfdSession {id: $id}) \
         ON CREATE SET \
           b.device_address = $addr, b.if_name = $if_name, \
           b.local_discriminator = $disc, b.local_address = $local_addr, \
           b.remote_address = $remote_addr, b.session_state = $state, \
           b.updated_at = $ts \
         ON MATCH SET \
           b.if_name = $if_name, b.local_address = $local_addr, \
           b.remote_address = $remote_addr, b.session_state = $state, \
           b.updated_at = $ts",
        )
        .context("prepare BfdSession upsert")?;

    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(id.clone())),
            ("addr", Value::String(bare.to_string())),
            ("if_name", Value::String(if_name.to_string())),
            ("disc", Value::String(local_discriminator.to_string())),
            ("local_addr", Value::String(local_address.clone())),
            ("remote_addr", Value::String(remote_address.clone())),
            ("state", Value::String(new_state.clone())),
            ("ts", now.clone()),
        ],
    )
    .context("execute BfdSession upsert")?;

    if old_state.as_deref() != Some(new_state.as_str()) {
        let detail = format!(
            r#"{{"if_name":"{}","peer":"{}","local_address":"{}","local_discriminator":"{}","old_state":"{}","new_state":"{}"}}"#,
            if_name,
            remote_address,
            local_address,
            local_discriminator,
            old_state.as_deref().unwrap_or("none"),
            new_state
        );
        write_state_change_event(
            conn,
            &u.target,
            "bfd_session_change",
            &detail,
            "gnmi",
            now.clone(),
            u.timestamp_ns,
            event_tx,
            corr_buf,
        )?;
    }

    let mut edge_stmt = conn
        .prepare(
            "MATCH (d:Device {address: $addr}), (b:BfdSession {id: $id}) \
         MERGE (d)-[:HAS_BFD_SESSION]->(b)",
        )
        .context("prepare HAS_BFD_SESSION merge")?;

    conn.execute(
        &mut edge_stmt,
        vec![
            ("addr", Value::String(bare.to_string())),
            ("id", Value::String(id)),
        ],
    )
    .context("execute HAS_BFD_SESSION merge")?;

    // Register remote_address as a DeviceAddress candidate so it can be resolved later.
    if !remote_address.is_empty() {
        let _ = crate::graph::common::upsert_device_address(
            conn,
            &remote_address,
            "bfd_peer",
            now.clone(),
        );
    }

    // Attempt to resolve remote_address → Device and create BFD_PEER_WITH(Device→Device).
    // BFD transport IPs are often loopbacks or interface addresses different from the mgmt IP.
    if !remote_address.is_empty() {
        if let Some(peer_device) = resolve_peer_to_device(conn, &remote_address) {
            let mut bfd_d2d = conn
                .prepare(
                    "MATCH (a:Device {address: $src}), (b:Device {address: $dst}) \
                     MERGE (a)-[r:BFD_PEER_WITH {source: 'gnmi'}]->(b) \
                     SET r.session_state = $state",
                )
                .context("prepare BFD_PEER_WITH merge")?;
            let _ = conn.execute(
                &mut bfd_d2d,
                vec![
                    ("src", Value::String(bare.to_string())),
                    ("dst", Value::String(peer_device.clone())),
                    ("state", Value::String(new_state.clone())),
                ],
            );
            debug!(src = %bare, dst = %peer_device, state = %new_state, "BFD_PEER_WITH resolved");
        }
    }

    info!(
        target = %u.target,
        if_name = %if_name,
        local_discriminator = %local_discriminator,
        remote_address = %remote_address,
        state = %new_state,
        "BFD session written"
    );
    Ok(())
}

fn write_isis_adjacency(
    conn: &Connection<'_>,
    u: &TelemetryUpdate,
    system_id: &str,
    if_name: &str,
    val: &serde_json::Value,
    source_type: &str,
    event_tx: &broadcast::Sender<BonsaiEvent>,
    corr_buf: &CorrelationBuffer,
) -> Result<()> {
    let bare = crate::registry::strip_port(&u.target);
    let id = format!("{}:{}:{}", bare, system_id, if_name);
    let now = ts(u.timestamp_ns);
    // SRL's ON_CHANGE sync sends adjacency list entries WITHOUT adjacency-state in the
    // initial response — the entry's existence implies the adjacency is established (up).
    // adjacency-state is only streamed on subsequent change events.
    let new_state = {
        let s = json_str(val, "adjacency-state").to_lowercase();
        if s.is_empty() { "up".to_string() } else { s }
    };

    upsert_device(conn, &u.target, &u.vendor, &u.hostname, "", "", now.clone())?;

    let old_state = get_isis_adjacency_state(conn, &id)?;

    let mut stmt = conn
        .prepare(
            "MERGE (a:IsisAdjacency {id: $id}) \
         ON CREATE SET \
           a.device_address = $addr, a.system_id = $sid, a.if_name = $if_name, \
           a.neighbor_id = $sid, a.adjacency_state = $state, \
           a.source_type = $src, a.updated_at = $ts \
         ON MATCH SET \
           a.adjacency_state = $state, a.source_type = $src, a.updated_at = $ts",
        )
        .context("prepare IsisAdjacency upsert")?;

    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(id.clone())),
            ("addr", Value::String(bare.to_string())),
            ("sid", Value::String(system_id.to_string())),
            ("if_name", Value::String(if_name.to_string())),
            ("state", Value::String(new_state.clone())),
            ("src", Value::String(source_type.to_string())),
            ("ts", now.clone()),
        ],
    )
    .context("execute IsisAdjacency upsert")?;

    if old_state.as_deref() != Some(new_state.as_str()) {
        let detail = format!(
            r#"{{"system_id":"{}","if_name":"{}","old_state":"{}","new_state":"{}","source_type":"{}"}}"#,
            system_id,
            if_name,
            old_state.as_deref().unwrap_or("none"),
            new_state,
            source_type,
        );
        write_state_change_event(
            conn,
            &u.target,
            "isis_adjacency_change",
            &detail,
            source_type,
            now.clone(),
            u.timestamp_ns,
            event_tx,
            corr_buf,
        )?;
    }

    let mut edge_stmt = conn
        .prepare(
            "MATCH (d:Device {address: $addr}), (a:IsisAdjacency {id: $id}) \
         MERGE (d)-[:HAS_ISIS_ADJACENCY]->(a)",
        )
        .context("prepare HAS_ISIS_ADJACENCY merge")?;

    conn.execute(
        &mut edge_stmt,
        vec![
            ("addr", Value::String(bare.to_string())),
            ("id", Value::String(id)),
        ],
    )
    .context("execute HAS_ISIS_ADJACENCY merge")?;

    // ISIS system_id is a dotted NET (e.g. "0100.0000.0002.00"). Vendors ALSO advertise
    // the same system ID via LLDP chassis-id TLV, which lands in EntityIdentity.chassis_id.
    // We try that path first, then fall back to resolving via DeviceAddress (rare, but
    // some implementations use a loopback IP derived from the system ID).
    let isis_peer_device: Option<String> = {
        let mut found = None;
        // Path 1: EntityIdentity.chassis_id (Cisco/Juniper/Nokia/Arista via LLDP)
        if let Ok(mut stmt) = conn.prepare(
            "MATCH (e:EntityIdentity {chassis_id: $cid})<-[:HAS_IDENTITY]-(d:Device) \
             RETURN d.address LIMIT 1",
        ) {
            if let Ok(mut rows) = conn.execute(
                &mut stmt,
                vec![("cid", Value::String(system_id.to_string()))],
            ) {
                if let Some(row) = rows.next() {
                    if let Value::String(addr) = &row[0] {
                        if !addr.is_empty() {
                            found = Some(addr.clone());
                        }
                    }
                }
            }
        }
        // Path 2: resolve_peer_to_device (loopback IP derived from system-id, if registered)
        if found.is_none() {
            found = resolve_peer_to_device(conn, system_id);
        }
        found
    };

    if let Some(peer_device) = isis_peer_device {
        let mut isis_d2d = conn
            .prepare(
                "MATCH (a:Device {address: $src}), (b:Device {address: $dst}) \
                 MERGE (a)-[r:ISIS_NEIGHBOR_WITH {source: $src_type, if_name: $ifn}]->(b) \
                 SET r.adjacency_state = $state",
            )
            .context("prepare ISIS_NEIGHBOR_WITH merge")?;
        let _ = conn.execute(
            &mut isis_d2d,
            vec![
                ("src", Value::String(bare.to_string())),
                ("dst", Value::String(peer_device.clone())),
                ("state", Value::String(new_state.clone())),
                ("ifn", Value::String(if_name.to_string())),
                ("src_type", Value::String(source_type.to_string())),
            ],
        );
        debug!(src = %bare, dst = %peer_device, state = %new_state, "ISIS_NEIGHBOR_WITH resolved");
    }

    info!(
        target = %u.target,
        system_id = %system_id,
        if_name = %if_name,
        state = %new_state,
        source = %source_type,
        "IS-IS adjacency written"
    );
    Ok(())
}

fn get_isis_adjacency_state(conn: &Connection<'_>, id: &str) -> Result<Option<String>> {
    let mut stmt = match conn.prepare("MATCH (a:IsisAdjacency {id: $id}) RETURN a.adjacency_state")
    {
        Ok(s) => s,
        Err(e) if e.to_string().contains("does not exist") => return Ok(None),
        Err(e) => return Err(e).context("prepare IsisAdjacency state lookup"),
    };
    let mut result = conn
        .execute(&mut stmt, vec![("id", Value::String(id.to_string()))])
        .context("execute IsisAdjacency state lookup")?;
    Ok(result.next().and_then(|row| {
        if let Value::String(s) = &row[0] {
            Some(s.clone())
        } else {
            None
        }
    }))
}

/// Extract the gNMI network-instance context for a BGP neighbor
/// observation. SRL/OC paths carry `network-instance[name=X]`; XRd
/// ON_CHANGE blobs (`path == "network-instances"`) may carry a `name`
/// attribute on the network-instance object. Returns "" when the source
/// provides no context — recorded as unknown, never guessed.
fn bgp_network_instance(u: &TelemetryUpdate) -> String {
    if let Some(ni) = extract_bracketed(&u.path, "network-instance[name=") {
        return ni;
    }
    if u.path == "network-instances"
        && let Some(name) = u
            .value
            .get("network-instance")
            .and_then(|ni| ni.get("name"))
            .and_then(|n| n.as_str())
    {
        return name.to_string();
    }
    String::new()
}

fn get_bgp_session_props(conn: &Connection<'_>, id: &str) -> Result<(Option<String>, i64)> {
    let mut stmt = conn
        .prepare("MATCH (n:BgpNeighbor {id: $id}) RETURN n.session_state, n.peer_as")
        .context("prepare BGP session props lookup")?;
    let mut result = conn
        .execute(&mut stmt, vec![("id", Value::String(id.to_string()))])
        .context("execute BGP session props lookup")?;
    Ok(result
        .next()
        .map(|row| {
            let state = match &row[0] {
                Value::String(s) => Some(s.clone()),
                _ => None,
            };
            let peer_as = match &row[1] {
                Value::Int64(n) => *n,
                Value::Int32(n) => *n as i64,
                _ => 0,
            };
            (state, peer_as)
        })
        .unwrap_or((None, 0)))
}

fn get_bfd_state(conn: &Connection<'_>, id: &str) -> Result<Option<String>> {
    let mut stmt = conn
        .prepare("MATCH (b:BfdSession {id: $id}) RETURN b.session_state")
        .context("prepare BFD state lookup")?;
    let mut result = conn
        .execute(&mut stmt, vec![("id", Value::String(id.to_string()))])
        .context("execute BFD state lookup")?;
    Ok(result.next().and_then(|row| {
        if let Value::String(s) = &row[0] {
            Some(s.clone())
        } else {
            None
        }
    }))
}

/// BN-021e: persist a source-scoped `StateChangeEvent` for unauthenticated
/// telemetry (syslog today). The `device_address` field carries the
/// provisional `syslogsrc/...` source key verbatim — it is NOT stripped
/// (the key legitimately contains `ip:port` and `/connN` segments) and it
/// is never matched against `Device` nodes, so no `REPORTED_BY` edge or
/// canonical join can form. The event remains durable investigation
/// evidence queryable by `source_type`.
#[allow(clippy::too_many_arguments)]
fn write_provisional_state_change_event(
    conn: &Connection<'_>,
    source_key: &str,
    event_type: &str,
    detail: &str,
    source_type: &str,
    now: Value,
    timestamp_ns: i64,
    event_tx: &broadcast::Sender<BonsaiEvent>,
) -> Result<String> {
    metrics::counter!("bonsai_graph_state_change_write_total", "event_type" => event_type.to_string(), "source" => source_type.to_string()).increment(1);

    let id = Uuid::new_v4().to_string();
    // WP6.5A: explicit enrichment eligibility — only syslog events are
    // pending for the text-embedding worker; every other event type is
    // born with needs_embedding = 0 so pending statistics describe
    // actual eligible events.
    let needs_embedding = i64::from(event_type.starts_with("syslog"));
    let mut stmt = conn
        .prepare(
            "CREATE (e:StateChangeEvent {\
                id: $id, device_address: $addr, event_type: $etype, \
                detail: $detail, source_type: $src, occurred_at: $ts, \
                needs_embedding: $ne})",
        )
        .context("prepare provisional StateChangeEvent insert")?;
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(id.clone())),
            ("addr", Value::String(source_key.to_string())),
            ("etype", Value::String(event_type.to_string())),
            ("detail", Value::String(detail.to_string())),
            ("src", Value::String(source_type.to_string())),
            ("ts", now),
            ("ne", Value::Int64(needs_embedding)),
        ],
    )
    .context("execute provisional StateChangeEvent insert")?;

    if event_tx
        .send(BonsaiEvent {
            device_address: source_key.to_string(),
            event_type: event_type.to_string(),
            detail_json: detail.to_string(),
            occurred_at_ns: timestamp_ns,
            state_change_event_id: id.clone(),
            source_type: source_type.to_string(),
        })
        .is_err()
    {
        metrics::counter!("bonsai_broadcast_drops_total").increment(1);
    }
    Ok(id)
}

fn write_state_change_event(
    conn: &Connection<'_>,
    device_address: &str,
    event_type: &str,
    detail: &str,
    source_type: &str,
    now: Value,
    timestamp_ns: i64,
    event_tx: &broadcast::Sender<BonsaiEvent>,
    corr_buf: &CorrelationBuffer,
) -> Result<String> {
    write_state_change_event_inner(
        conn,
        device_address,
        event_type,
        detail,
        source_type,
        now,
        timestamp_ns,
        event_tx,
        corr_buf,
        None,
    )
}

/// Critical operational evidence is a projection-qualified fact only after
/// the surrounding graph transaction commits. Stage its compatibility
/// broadcast in the caller's post-commit outbox rather than publishing from
/// inside the transaction.
fn write_state_change_event_post_commit(
    conn: &Connection<'_>,
    device_address: &str,
    event_type: &str,
    detail: &str,
    source_type: &str,
    now: Value,
    timestamp_ns: i64,
    event_tx: &broadcast::Sender<BonsaiEvent>,
    corr_buf: &CorrelationBuffer,
    post_commit_outbox: &mut Vec<BonsaiEvent>,
) -> Result<String> {
    write_state_change_event_inner(
        conn,
        device_address,
        event_type,
        detail,
        source_type,
        now,
        timestamp_ns,
        event_tx,
        corr_buf,
        Some(post_commit_outbox),
    )
}

#[allow(clippy::too_many_arguments)]
fn write_state_change_event_inner(
    conn: &Connection<'_>,
    device_address: &str,
    event_type: &str,
    detail: &str,
    source_type: &str,
    now: Value,
    timestamp_ns: i64,
    event_tx: &broadcast::Sender<BonsaiEvent>,
    corr_buf: &CorrelationBuffer,
    post_commit_outbox: Option<&mut Vec<BonsaiEvent>>,
) -> Result<String> {
    // Normalise to bare IP at entry — callers may pass ip:port (gNMI target).
    // This ensures StateChangeEvent.device_address matches Device.address (bare IP PK).
    let device_address = crate::registry::strip_port(device_address);

    // G6: Emit metric for state change event write
    metrics::counter!("bonsai_graph_state_change_write_total", "event_type" => event_type.to_string(), "source" => source_type.to_string()).increment(1);

    let id = Uuid::new_v4().to_string();
    // WP6.5A: explicit enrichment eligibility — only syslog events are
    // pending for the text-embedding worker.
    let needs_embedding = i64::from(event_type.starts_with("syslog"));

    let mut stmt = conn
        .prepare(
            "CREATE (e:StateChangeEvent {\
                id: $id, device_address: $addr, event_type: $etype, \
                detail: $detail, source_type: $src, occurred_at: $ts, \
                needs_embedding: $ne})",
        )
        .context("prepare StateChangeEvent insert")?;

    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(id.clone())),
            ("addr", Value::String(device_address.to_string())),
            ("etype", Value::String(event_type.to_string())),
            ("detail", Value::String(detail.to_string())),
            ("src", Value::String(source_type.to_string())),
            ("ts", now.clone()),
            ("ne", Value::Int64(needs_embedding)),
        ],
    )
    .context("execute StateChangeEvent insert")?;

    let mut edge_stmt = conn
        .prepare(
            "MATCH (d:Device {address: $addr}), (e:StateChangeEvent {id: $id}) \
             CREATE (d)-[:REPORTED_BY]->(e)",
        )
        .context("prepare REPORTED_BY edge")?;

    conn.execute(
        &mut edge_stmt,
        vec![
            ("addr", Value::String(device_address.to_string())),
            ("id", Value::String(id.clone())),
        ],
    )
    .context("execute REPORTED_BY edge")?;

    let event = BonsaiEvent {
        device_address: device_address.to_string(),
        event_type: event_type.to_string(),
        detail_json: detail.to_string(),
        occurred_at_ns: timestamp_ns,
        state_change_event_id: id.clone(),
        source_type: source_type.to_string(),
    };
    if let Some(outbox) = post_commit_outbox {
        outbox.push(event);
    } else if event_tx.send(event).is_err() {
        metrics::counter!("bonsai_broadcast_drops_total").increment(1);
    }

    if let Some((semantic_type, sub_key)) = semantic_key_for_event(event_type, detail) {
        // Always use bare IP as the correlation key so events from gNMI (ip:port),
        // syslog, SNMP, BMP, and NetFlow all land in the same slot for the same device.
        let bare_addr = crate::registry::strip_port(device_address);
        let key = CorrelationKey::new(bare_addr, semantic_type, sub_key);
        corr_buf.record(
            key,
            id.clone(),
            source_type.to_string(),
            timestamp_ns,
            detail.to_string(),
        );
    }

    debug!(device = %device_address, event_type = %event_type, "state change event recorded");
    Ok(id)
}

/// BN-021e: syslog category events fail closed.
///
/// Syslog has no authenticated ingress — the transport endpoint, the
/// claimed hostname, and every serialized field in `update.value` are
/// self-asserted evidence. This projection therefore never calls
/// `upsert_device`, never writes a `REPORTED_BY` edge, and never lets a
/// message mutate canonical device state. The observation is preserved
/// as a `StateChangeEvent` scoped to the provisional `syslogsrc/...`
/// source key plus a source-scoped `BonsaiEvent`, so investigation
/// evidence survives without impersonating a device.
fn write_syslog_state_change_event(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    category: &str,
    event_tx: &broadcast::Sender<BonsaiEvent>,
    _corr_buf: &CorrelationBuffer,
) -> Result<()> {
    let detail = serde_json::to_string(&update.value).context("serialize syslog event detail")?;
    write_provisional_state_change_event(
        conn,
        &update.target,
        &format!("syslog_{category}"),
        &detail,
        "syslog",
        ts(update.timestamp_ns),
        update.timestamp_ns,
        event_tx,
    )?;
    Ok(())
}

#[derive(Serialize)]
struct SyslogFactEventDetail {
    fact_type: String,
    category: String,
    hostname: String,
    message: String,
    raw: String,
    transport: String,
    peer_addr: String,
    field_schema: std::collections::BTreeMap<String, String>,
    fields: std::collections::BTreeMap<String, String>,
    device_context: JsonValue,
    join: JsonValue,
}

/// BN-021e: syslog facts fail closed.
///
/// A syslog fact is self-reported message content delivered over an
/// unauthenticated transport. This projection therefore:
/// - never calls `upsert_device` (no Device node is created or refreshed);
/// - never runs the mutating joiners (`join_bfd_fact`, `join_ospf_fact`,
///   `join_isis_fact` — which writes `IsisAdjacency` — `join_service_process_fact`,
///   `join_qos_policy_fact`, `join_connection_anomaly_fact`);
/// - only performs READ-ONLY probes against a *candidate* device address
///   carried as an explicit hypothesis in the payload, so deterministic
///   correlation stays visible without becoming authoritative.
///
/// The fact is persisted as a `StateChangeEvent` scoped to the
/// provisional `syslogsrc/...` source key with event types
/// `syslog_fact_candidate` / `syslog_fact_unresolved` — `joined` semantics
/// return only when a transport-attested ingress path exists (BN-021g).
fn write_syslog_fact_event(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    fact_type: &str,
    event_tx: &broadcast::Sender<BonsaiEvent>,
    _corr_buf: &CorrelationBuffer,
) -> Result<()> {
    let fact: SyslogFact =
        serde_json::from_value(update.value.clone()).context("parse syslog fact event")?;
    let join = probe_syslog_fact(conn, update, &fact)?;
    let join_status = join
        .get("status")
        .and_then(JsonValue::as_str)
        .unwrap_or("unresolved");
    let event_type = if join_status == "candidate" {
        "syslog_fact_candidate"
    } else {
        "syslog_fact_unresolved"
    };
    metrics::counter!(
        "bonsai_syslog_fact_join_total",
        "fact_type" => fact_type.to_string(),
        "status" => join_status.to_string(),
    )
    .increment(1);
    let detail = SyslogFactEventDetail {
        fact_type: fact_type.to_string(),
        category: fact.category,
        hostname: fact.hostname,
        message: fact.message,
        raw: fact.raw,
        transport: fact.transport,
        peer_addr: fact.peer_addr,
        field_schema: fact.field_schema,
        fields: fact.fields,
        device_context: json!({
            "device_address": update.target,
            "vendor": update.vendor,
            "hostname": update.hostname,
            "role": update.role,
            "site": update.site,
            "identity_status": "provisional",
        }),
        join,
    };
    let detail_json = serde_json::to_string(&detail).context("serialize syslog fact detail")?;
    write_provisional_state_change_event(
        conn,
        &update.target,
        event_type,
        &detail_json,
        "syslog",
        ts(update.timestamp_ns),
        update.timestamp_ns,
        event_tx,
    )?;
    Ok(())
}

/// Read-only candidate probe for a provisional syslog fact.
///
/// The candidate device address comes from the payload's `candidate`
/// hypothesis (unique hostname match only). Even a forged candidate can
/// only cause read-only graph lookups — no node or edge is ever written
/// from syslog evidence. Returns explicit `ambiguous`/`unresolved`
/// statuses rather than guessing.
fn probe_syslog_fact(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    fact: &SyslogFact,
) -> Result<JsonValue> {
    let candidate = update
        .value
        .get("candidate")
        .cloned()
        .unwrap_or(JsonValue::Null);
    let candidate_status = candidate
        .get("status")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let candidate_addr = candidate
        .get("device_address")
        .and_then(JsonValue::as_str)
        .unwrap_or("");

    if candidate_status == "ambiguous_hostname_match" {
        return Ok(json!({
            "status": "ambiguous",
            "authority": "unverified",
            "candidate": candidate,
            "reason": "duplicate_hostname_across_targets",
        }));
    }
    if candidate_status != "unique_hostname_match" || candidate_addr.is_empty() {
        return Ok(json!({
            "status": "unresolved",
            "authority": "unverified",
            "candidate": candidate,
            "reason": "no_unique_hostname_candidate",
        }));
    }

    // Unique candidate: run read-only probes only. Fact types whose
    // legacy joiners WRITe graph nodes (isis_adjacency, service_process,
    // qos_policy_change, connection_anomaly) get existence probes at most.
    let probe = match fact.fact_type.as_str() {
        "bfd_session" => probe_bfd_fact(conn, candidate_addr, fact)?,
        "ospf_neighbor" => probe_ospf_fact(conn, candidate_addr, fact)?,
        "isis_adjacency" => probe_isis_fact(conn, candidate_addr, fact)?,
        "service_process" | "qos_policy_change" | "connection_anomaly" => json!({
            "kind": fact.fact_type,
            "graph_probe": "write_projection_disabled",
        }),
        _ => probe_generic_fact(conn, candidate_addr, fact)?,
    };

    Ok(json!({
        "status": "candidate",
        "authority": "unverified",
        "candidate_device_address": candidate_addr,
        "graph_probe": probe,
    }))
}

fn probe_bfd_fact(
    conn: &Connection<'_>,
    device_address: &str,
    fact: &SyslogFact,
) -> Result<JsonValue> {
    let if_name = fact.fields.get("if_name");
    let remote_address = fact.fields.get("remote_address");
    if let Some(if_name) = if_name
        && let Some(graph_state) = lookup_bfd_session_by_interface(conn, device_address, if_name)?
    {
        return Ok(json!({
            "kind": "bfd_session",
            "matched": true,
            "key": if_name,
            "graph_state": graph_state,
        }));
    }
    if let Some(remote_addr) = remote_address
        && let Some(graph_state) = lookup_bfd_session_by_remote(conn, device_address, remote_addr)?
    {
        return Ok(json!({
            "kind": "bfd_session",
            "matched": true,
            "key": remote_addr,
            "graph_state": graph_state,
        }));
    }
    Ok(json!({
        "kind": "bfd_session",
        "matched": false,
        "reason": "no_bfd_session_match",
    }))
}

fn probe_ospf_fact(
    conn: &Connection<'_>,
    device_address: &str,
    fact: &SyslogFact,
) -> Result<JsonValue> {
    let neighbor_address = fact
        .fields
        .get("neighbor_address")
        .or_else(|| fact.fields.get("neighbor"));
    if let Some(addr) = neighbor_address
        && let Some(graph_state) = lookup_ospf_neighbor_state(conn, device_address, addr)?
    {
        return Ok(json!({
            "kind": "ospf_neighbor",
            "matched": true,
            "key": addr,
            "graph_state": graph_state,
        }));
    }
    Ok(json!({
        "kind": "ospf_neighbor",
        "matched": false,
        "reason": "no_ospf_neighbor_match",
    }))
}

fn probe_isis_fact(
    conn: &Connection<'_>,
    device_address: &str,
    fact: &SyslogFact,
) -> Result<JsonValue> {
    let neighbor_id = fact
        .fields
        .get("neighbor_id")
        .or_else(|| fact.fields.get("system_id"));
    if let Some(nid) = neighbor_id
        && let Some(graph_state) = lookup_isis_adjacency_state(conn, device_address, nid)?
    {
        return Ok(json!({
            "kind": "isis_adjacency",
            "matched": true,
            "key": nid,
            "graph_state": graph_state,
        }));
    }
    Ok(json!({
        "kind": "isis_adjacency",
        "matched": false,
        "reason": "no_isis_adjacency_match",
    }))
}

fn probe_generic_fact(
    conn: &Connection<'_>,
    device_address: &str,
    fact: &SyslogFact,
) -> Result<JsonValue> {
    if let Some(peer_address) = fact
        .fields
        .get("peer_address")
        .or_else(|| fact.fields.get("peer"))
        && let Some(graph_state) = lookup_bgp_neighbor_state(conn, device_address, peer_address)?
    {
        return Ok(json!({
            "kind": "bgp_neighbor",
            "matched": true,
            "key": peer_address,
            "graph_state": graph_state,
        }));
    }
    if let Some(if_name) = fact
        .fields
        .get("if_name")
        .or_else(|| fact.fields.get("interface"))
        .or_else(|| fact.fields.get("interface_name"))
    {
        if let Some(graph_state) = lookup_interface_state(conn, device_address, if_name)? {
            return Ok(json!({
                "kind": "interface",
                "matched": true,
                "key": if_name,
                "graph_state": graph_state,
            }));
        }
        return Ok(json!({
            "kind": "interface",
            "matched": false,
            "key": if_name,
            "reason": "no_interface_match",
        }));
    }
    Ok(json!({
        "kind": "unknown",
        "matched": false,
        "reason": "no_cross_source_match_key",
    }))
}

// ── SNMP OID Fact pipeline ────────────────────────────────────────────────────

/// BN-021e: SNMP trap events fail closed.
///
/// SNMP traps arrive over unauthenticated UDP: the transport endpoint,
/// community string, v1 agent-addr, v3 engine IDs and USM security name
/// are all self-reported claims. This projection therefore never calls
/// `upsert_device`, never writes a `REPORTED_BY` edge, and never lets a
/// trap mutate canonical device state. The observation is preserved as
/// a `StateChangeEvent` scoped to the provisional `snmpsrc/...` source
/// key plus a source-scoped `BonsaiEvent`.
fn write_snmp_state_change_event(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    event_type: &str,
    event_tx: &broadcast::Sender<BonsaiEvent>,
) -> Result<()> {
    let detail = serde_json::to_string(&update.value).context("serialize snmp event detail")?;
    write_provisional_state_change_event(
        conn,
        &update.target,
        event_type,
        &detail,
        "snmp",
        ts(update.timestamp_ns),
        update.timestamp_ns,
        event_tx,
    )?;
    Ok(())
}

#[derive(Serialize)]
struct SnmpFactEventDetail {
    fact_type: String,
    trap_oid: String,
    peer_addr: String,
    enterprise_oid: String,
    field_schema: std::collections::BTreeMap<String, String>,
    fields: std::collections::BTreeMap<String, String>,
    device_context: JsonValue,
    join: JsonValue,
}

/// BN-021e: SNMP facts fail closed.
///
/// An SNMP fact is self-reported trap content delivered over an
/// unauthenticated transport. This projection therefore:
/// - never calls `upsert_device` (no Device node is created or refreshed);
/// - never runs mutating joins against canonical Interface/BgpNeighbor/
///   OspfNeighbor/IsisAdjacency state;
/// - only performs READ-ONLY probes against a *candidate* device address
///   carried as an explicit hypothesis in the payload.
///
/// The fact is persisted as a `StateChangeEvent` scoped to the
/// provisional `snmpsrc/...` source key with event types
/// `snmp_fact_candidate` / `snmp_fact_unresolved` — `joined` semantics
/// return only when a transport-attested ingress path exists (BN-021g).
fn write_snmp_fact_event(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    fact_type: &str,
    event_tx: &broadcast::Sender<BonsaiEvent>,
) -> Result<()> {
    let fact: SnmpFact = serde_json::from_value(update.value.clone()).context("parse snmp fact")?;
    let join = probe_snmp_fact(conn, update, &fact)?;
    let join_status = join
        .get("status")
        .and_then(JsonValue::as_str)
        .unwrap_or("unresolved");
    let event_type = if join_status == "candidate" {
        "snmp_fact_candidate"
    } else {
        "snmp_fact_unresolved"
    };
    metrics::counter!(
        "bonsai_snmp_fact_join_total",
        "fact_type" => fact_type.to_string(),
        "status" => join_status.to_string(),
    )
    .increment(1);
    let detail = SnmpFactEventDetail {
        fact_type: fact_type.to_string(),
        trap_oid: fact.trap_oid,
        peer_addr: fact.peer_addr,
        enterprise_oid: fact.enterprise_oid,
        field_schema: fact.field_schema,
        fields: fact.fields,
        device_context: json!({
            "device_address": update.target,
            "vendor": update.vendor,
            "hostname": update.hostname,
            "role": update.role,
            "site": update.site,
            "identity_status": "provisional",
        }),
        join,
    };
    let detail_json = serde_json::to_string(&detail).context("serialize snmp fact detail")?;
    write_provisional_state_change_event(
        conn,
        &update.target,
        event_type,
        &detail_json,
        "snmp",
        ts(update.timestamp_ns),
        update.timestamp_ns,
        event_tx,
    )?;
    Ok(())
}

/// Read-only candidate probe for a provisional SNMP fact.
///
/// The candidate device address comes from the payload's `candidate`
/// hypothesis (unique source-IP→target match only). Even a forged
/// candidate can only cause read-only graph lookups — no node or edge is
/// ever written from SNMP evidence. Returns explicit
/// `ambiguous`/`unresolved` statuses rather than guessing.
fn probe_snmp_fact(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    fact: &SnmpFact,
) -> Result<JsonValue> {
    let candidate = update
        .value
        .get("candidate")
        .cloned()
        .unwrap_or(JsonValue::Null);
    let candidate_status = candidate
        .get("status")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let candidate_addr = candidate
        .get("device_address")
        .and_then(JsonValue::as_str)
        .unwrap_or("");

    if candidate_status == "ambiguous_target_match" {
        return Ok(json!({
            "status": "ambiguous",
            "authority": "unverified",
            "candidate": candidate,
            "reason": "duplicate_target_ip",
        }));
    }
    if candidate_status != "unique_target_match" || candidate_addr.is_empty() {
        return Ok(json!({
            "status": "unresolved",
            "authority": "unverified",
            "candidate": candidate,
            "reason": "no_unique_target_candidate",
        }));
    }

    let probe = match fact.fact_type.as_str() {
        "link_down" | "link_up" => match fact.fields.get("interface_name") {
            Some(if_name) => match lookup_interface_state(conn, candidate_addr, if_name)? {
                Some(graph_state) => json!({
                    "kind": "interface",
                    "matched": true,
                    "key": if_name,
                    "graph_state": graph_state,
                }),
                None => json!({
                    "kind": "interface",
                    "matched": false,
                    "key": if_name,
                    "reason": "no_interface_match",
                }),
            },
            None => json!({
                "kind": "interface",
                "matched": false,
                "reason": "no_interface_name_field",
            }),
        },
        "bgp_peer_state" | "bgp_peer_backward_transition" => {
            match fact.fields.get("peer_address") {
                Some(peer_addr) => {
                    match lookup_bgp_neighbor_state(conn, candidate_addr, peer_addr)? {
                        Some(graph_state) => json!({
                            "kind": "bgp_neighbor",
                            "matched": true,
                            "key": peer_addr,
                            "graph_state": graph_state,
                        }),
                        None => json!({
                            "kind": "bgp_neighbor",
                            "matched": false,
                            "key": peer_addr,
                            "reason": "no_bgp_neighbor_match",
                        }),
                    }
                }
                None => json!({
                    "kind": "bgp_neighbor",
                    "matched": false,
                    "reason": "no_peer_address_field",
                }),
            }
        }
        "ospf_nbr_state_change" => match fact.fields.get("neighbor_address") {
            Some(addr) => match lookup_ospf_neighbor_state(conn, candidate_addr, addr)? {
                Some(graph_state) => json!({
                    "kind": "ospf_neighbor",
                    "matched": true,
                    "key": addr,
                    "graph_state": graph_state,
                }),
                None => json!({
                    "kind": "ospf_neighbor",
                    "matched": false,
                    "key": addr,
                    "reason": "no_ospf_neighbor_match",
                }),
            },
            None => json!({
                "kind": "ospf_neighbor",
                "matched": false,
                "reason": "no_neighbor_address_field",
            }),
        },
        "isis_adj_state_change" => match fact.fields.get("system_id") {
            Some(nid) => match lookup_isis_adjacency_state(conn, candidate_addr, nid)? {
                Some(graph_state) => json!({
                    "kind": "isis_adjacency",
                    "matched": true,
                    "key": nid,
                    "graph_state": graph_state,
                }),
                None => json!({
                    "kind": "isis_adjacency",
                    "matched": false,
                    "key": nid,
                    "reason": "no_isis_adjacency_match",
                }),
            },
            None => json!({
                "kind": "isis_adjacency",
                "matched": false,
                "reason": "no_system_id_field",
            }),
        },
        _ => json!({
            "kind": fact.fact_type,
            "matched": false,
            "reason": "no_probe_for_fact_type",
        }),
    };

    Ok(json!({
        "status": "candidate",
        "authority": "unverified",
        "candidate_device_address": candidate_addr,
        "graph_probe": probe,
    }))
}

fn lookup_bgp_neighbor_state(
    conn: &Connection<'_>,
    device_address: &str,
    peer_address: &str,
) -> Result<Option<JsonValue>> {
    let id = format!("{device_address}:{peer_address}");
    let mut stmt = conn
        .prepare(
            "MATCH (n:BgpNeighbor {id: $id}) \
             RETURN n.peer_address, n.peer_as, n.session_state, n.established_transitions",
        )
        .context("prepare BGP neighbor fact join lookup")?;
    let mut rows = conn
        .execute(&mut stmt, vec![("id", Value::String(id))])
        .context("execute BGP neighbor fact join lookup")?;
    let Some(row) = rows.next() else {
        return Ok(None);
    };
    Ok(Some(json!({
        "peer_address": read_str(&row[0]),
        "peer_as": value_i64(&row[1]),
        "session_state": read_str(&row[2]),
        "established_transitions": value_i64(&row[3]),
    })))
}

fn lookup_interface_state(
    conn: &Connection<'_>,
    device_address: &str,
    if_name: &str,
) -> Result<Option<JsonValue>> {
    let id = format!("{device_address}:{if_name}");
    let mut stmt = conn
        .prepare(
            "MATCH (i:Interface {id: $id}) \
             RETURN i.name, i.in_errors, i.out_errors, i.in_octets, i.out_octets, i.in_pkts, i.out_pkts",
        )
        .context("prepare interface fact join lookup")?;
    let mut rows = conn
        .execute(&mut stmt, vec![("id", Value::String(id))])
        .context("execute interface fact join lookup")?;
    let Some(row) = rows.next() else {
        return Ok(None);
    };
    Ok(Some(json!({
        "if_name": read_str(&row[0]),
        "in_errors": value_i64(&row[1]),
        "out_errors": value_i64(&row[2]),
        "in_octets": value_i64(&row[3]),
        "out_octets": value_i64(&row[4]),
        "in_pkts": value_i64(&row[5]),
        "out_pkts": value_i64(&row[6]),
    })))
}

fn lookup_bfd_session_by_interface(
    conn: &Connection<'_>,
    device_address: &str,
    if_name: &str,
) -> Result<Option<JsonValue>> {
    let mut stmt = conn
        .prepare(
            "MATCH (b:BfdSession) \
             WHERE b.device_address = $addr AND b.if_name = $if_name \
             RETURN b.session_state, b.remote_address, b.local_discriminator \
             LIMIT 1",
        )
        .context("prepare BFD session by interface join lookup")?;
    let mut rows = conn
        .execute(
            &mut stmt,
            vec![
                ("addr", Value::String(device_address.to_string())),
                ("if_name", Value::String(if_name.to_string())),
            ],
        )
        .context("execute BFD session by interface join lookup")?;
    let Some(row) = rows.next() else {
        return Ok(None);
    };
    Ok(Some(json!({
        "session_state": read_str(&row[0]),
        "remote_address": read_str(&row[1]),
        "local_discriminator": read_str(&row[2]),
    })))
}

fn lookup_bfd_session_by_remote(
    conn: &Connection<'_>,
    device_address: &str,
    remote_address: &str,
) -> Result<Option<JsonValue>> {
    let mut stmt = conn
        .prepare(
            "MATCH (b:BfdSession) \
             WHERE b.device_address = $addr AND b.remote_address = $remote_addr \
             RETURN b.session_state, b.if_name, b.local_discriminator \
             LIMIT 1",
        )
        .context("prepare BFD session by remote address join lookup")?;
    let mut rows = conn
        .execute(
            &mut stmt,
            vec![
                ("addr", Value::String(device_address.to_string())),
                ("remote_addr", Value::String(remote_address.to_string())),
            ],
        )
        .context("execute BFD session by remote address join lookup")?;
    let Some(row) = rows.next() else {
        return Ok(None);
    };
    Ok(Some(json!({
        "session_state": read_str(&row[0]),
        "if_name": read_str(&row[1]),
        "local_discriminator": read_str(&row[2]),
    })))
}

fn lookup_ospf_neighbor_state(
    conn: &Connection<'_>,
    device_address: &str,
    neighbor_address: &str,
) -> Result<Option<JsonValue>> {
    let id = format!("{device_address}:{neighbor_address}");
    let mut stmt = match conn.prepare(
        "MATCH (n:OspfNeighbor {id: $id}) \
         RETURN n.neighbor_address, n.adjacency_state, n.if_name",
    ) {
        Ok(s) => s,
        // Node label doesn't exist yet — no OSPF telemetry has been written.
        Err(e) if e.to_string().contains("does not exist") => return Ok(None),
        Err(e) => return Err(e).context("prepare OSPF neighbor fact join lookup"),
    };
    let mut rows = conn
        .execute(&mut stmt, vec![("id", Value::String(id))])
        .context("execute OSPF neighbor fact join lookup")?;
    let Some(row) = rows.next() else {
        return Ok(None);
    };
    Ok(Some(json!({
        "neighbor_address": read_str(&row[0]),
        "adjacency_state": read_str(&row[1]),
        "if_name": read_str(&row[2]),
    })))
}

fn lookup_isis_adjacency_state(
    conn: &Connection<'_>,
    device_address: &str,
    neighbor_id: &str,
) -> Result<Option<JsonValue>> {
    let mut stmt = match conn.prepare(
        "MATCH (a:IsisAdjacency) \
         WHERE a.device_address = $addr AND a.neighbor_id = $nid \
         RETURN a.neighbor_id, a.adjacency_state, a.if_name \
         LIMIT 1",
    ) {
        Ok(s) => s,
        // Node label doesn't exist yet — no IS-IS telemetry has been written.
        Err(e) if e.to_string().contains("does not exist") => return Ok(None),
        Err(e) => return Err(e).context("prepare IS-IS adjacency fact join lookup"),
    };
    let mut rows = conn
        .execute(
            &mut stmt,
            vec![
                ("addr", Value::String(device_address.to_string())),
                ("nid", Value::String(neighbor_id.to_string())),
            ],
        )
        .context("execute IS-IS adjacency fact join lookup")?;
    let Some(row) = rows.next() else {
        return Ok(None);
    };
    Ok(Some(json!({
        "neighbor_id": read_str(&row[0]),
        "adjacency_state": read_str(&row[1]),
        "if_name": read_str(&row[2]),
    })))
}

fn value_i64(value: &Value) -> i64 {
    match value {
        Value::Int64(number) => *number,
        _ => 0,
    }
}

fn bmp_session_id(bare_target: &str, event: &BmpEvent) -> String {
    if event.peer_type == 0 && event.router_distinguisher == 0 {
        format!("{}:{}", bare_target, event.peer_address)
    } else {
        format!(
            "{}:pt{}:rd{}:{}",
            bare_target, event.peer_type, event.router_distinguisher, event.peer_address
        )
    }
}

fn write_bmp_peer_state(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    event_tx: &broadcast::Sender<BonsaiEvent>,
    corr_buf: &CorrelationBuffer,
) -> Result<()> {
    let event: BmpEvent =
        serde_json::from_value(update.value.clone()).context("parse BMP peer-state event")?;
    let bare = crate::registry::strip_port(&update.target);
    let id = bmp_session_id(bare, &event);
    // Read previous session state BEFORE upsert_bmp_session overwrites it.
    let old_state = get_bmp_session_state(conn, &id)?;

    upsert_device(
        conn,
        &update.target,
        &update.vendor,
        &update.hostname,
        &update.role,
        &update.site,
        ts(update.timestamp_ns),
    )?;
    upsert_bmp_session(conn, update, &event)?;

    // Mirror peer state into BgpNeighbor so the topology API shows BMP-only
    // devices (e.g. frr-rr which has no gNMI) alongside gNMI-sourced peers.
    //
    // BN-016-U1: the BMP observation gets its OWN session node —
    // `bmp:{bmp_session_id}` — so a BMP report can never silently
    // overwrite a gNMI session node when the global BMP session id
    // collides with the gNMI `{device}:{peer}` id. peer_type and
    // router_distinguisher preserve the BMP session context the source
    // actually provides.
    if !event.peer_address.is_empty() {
        let bmp_bare = bare;
        let bgp_id = format!("bmp:{}", id);
        // BN-016-U1: deterministic peer→device resolution for THIS BMP
        // session observation — the same contract as the gNMI path.
        let resolution = crate::graph::common::resolve_peer_typed(conn, &event.peer_address);
        let resolution_reason = resolution.reason();
        // Preserve the BMP session context the source actually provides
        // on the session node so edge re-resolution can rebuild the
        // relationship without re-parsing telemetry.
        let mut stmt = conn
            .prepare(
                "MERGE (n:BgpNeighbor {id: $id}) \
                 ON CREATE SET \
                   n.device_address = $addr, n.peer_address = $peer, \
                   n.peer_as = $peer_as, n.session_state = $state, \
                   n.established_transitions = 0, n.updated_at = $ts, \
                   n.peer_type = $pt, n.route_distinguisher = $rd, \
                   n.network_instance = '', n.last_transition_at = $transition_ts, \
                   n.evidence_received_at = $received \
                 ON MATCH SET \
                   n.session_state = $state, n.updated_at = $ts, \
                   n.peer_type = $pt, n.route_distinguisher = $rd, \
                   n.last_transition_at = $transition_ts, n.evidence_received_at = $received",
            )
            .context("prepare BgpNeighbor upsert (bmp)")?;
        conn.execute(
            &mut stmt,
            vec![
                ("id", Value::String(bgp_id.clone())),
                ("addr", Value::String(bmp_bare.to_string())),
                ("peer", Value::String(event.peer_address.clone())),
                ("peer_as", Value::Int64(event.peer_as as i64)),
                ("state", Value::String(event.session_state.clone())),
                ("ts", ts(update.timestamp_ns)),
                ("transition_ts", Value::Int64(update.timestamp_ns)),
                ("received", Value::Int64(crate::graph::common::now_ns())),
                ("pt", Value::Int64(event.peer_type as i64)),
                ("rd", Value::String(event.router_distinguisher.to_string())),
            ],
        )
        .context("execute BgpNeighbor upsert (bmp)")?;

        let mut edge = conn
            .prepare(
                "MATCH (d:Device {address: $addr}), (n:BgpNeighbor {id: $id}) \
                 MERGE (d)-[:PEERS_WITH]->(n)",
            )
            .context("prepare PEERS_WITH merge (bmp)")?;
        conn.execute(
            &mut edge,
            vec![
                ("addr", Value::String(bmp_bare.to_string())),
                ("id", Value::String(bgp_id.clone())),
            ],
        )
        .context("execute PEERS_WITH merge (bmp)")?;

        let mut res_stmt = conn
            .prepare(
                "MATCH (n:BgpNeighbor {id: $id}) \
                 SET n.source = 'bmp', \
                     n.resolved_device = $resolved, n.resolution_status = $rs, \
                     n.resolution_reason = $rr",
            )
            .context("prepare BgpNeighbor resolution SET (bmp)")?;
        conn.execute(
            &mut res_stmt,
            vec![
                ("id", Value::String(bgp_id)),
                (
                    "resolved",
                    Value::String(resolution.device().unwrap_or_default().to_string()),
                ),
                ("rs", Value::String(resolution.status().to_string())),
                ("rr", Value::String(resolution_reason)),
            ],
        )
        .context("execute BgpNeighbor resolution SET (bmp)")?;

        // The BGP_SESSION_WITH edge for this BMP session was already
        // reconciled inside upsert_bmp_session (same session id, same
        // resolution inputs) — reconciling again here would be a
        // redundant duplicate of that work.
    }

    if old_state.as_deref() != Some(event.session_state.as_str()) {
        let detail = serde_json::to_string(&event).context("serialize BMP peer-state detail")?;
        let _ = write_state_change_event(
            conn,
            &update.target,
            "bmp_session_change",
            &detail,
            "bmp",
            ts(update.timestamp_ns),
            update.timestamp_ns,
            event_tx,
            corr_buf,
        )?;
    }
    Ok(())
}

fn write_bmp_route_monitoring(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    event_tx: &broadcast::Sender<BonsaiEvent>,
    corr_buf: &CorrelationBuffer,
) -> Result<()> {
    let event: BmpEvent =
        serde_json::from_value(update.value.clone()).context("parse BMP route-monitoring event")?;
    upsert_device(
        conn,
        &update.target,
        &update.vendor,
        &update.hostname,
        &update.role,
        &update.site,
        ts(update.timestamp_ns),
    )?;
    upsert_bmp_session(conn, update, &event)?;
    let now = ts(update.timestamp_ns);
    let rib_type = event.rib_type.as_deref().unwrap_or("adj-rib-in-pre-policy");
    let rib_bare = crate::registry::strip_port(&update.target);
    let peer_scope = bmp_session_id(rib_bare, &event);
    for route in &event.route_entries {
        let id = format!(
            "{}:{}:{}:{}/{}",
            peer_scope, rib_type, route.afi_safi, route.prefix, route.prefix_len
        );
        let mut stmt = conn.prepare(
            "MERGE (r:BgpRibEntry {id: $id}) \
             ON CREATE SET \
               r.device_address = $addr, r.peer_address = $peer, r.afi_safi = $afi_safi, \
               r.prefix = $prefix, r.prefix_len = $prefix_len, r.action = $action, \
               r.next_hop = $next_hop, r.as_path_json = $as_path_json, \
               r.communities_json = $communities_json, r.med = $med, r.local_pref = $local_pref, \
               r.rib_type = $rib_type, r.updated_at = $ts \
             ON MATCH SET \
               r.action = $action, r.next_hop = $next_hop, r.as_path_json = $as_path_json, \
               r.communities_json = $communities_json, r.med = $med, r.local_pref = $local_pref, \
               r.rib_type = $rib_type, r.updated_at = $ts",
        )?;
        conn.execute(
            &mut stmt,
            vec![
                ("id", Value::String(id.clone())),
                ("addr", Value::String(rib_bare.to_string())),
                ("peer", Value::String(event.peer_address.clone())),
                ("afi_safi", Value::String(route.afi_safi.clone())),
                ("prefix", Value::String(route.prefix.clone())),
                ("prefix_len", Value::Int64(route.prefix_len as i64)),
                ("action", Value::String(route.action.clone())),
                ("next_hop", Value::String(route.next_hop.clone())),
                (
                    "as_path_json",
                    Value::String(serde_json::to_string(&route.as_path)?),
                ),
                (
                    "communities_json",
                    Value::String(serde_json::to_string(&route.communities)?),
                ),
                ("med", Value::Int64(route.med.unwrap_or_default() as i64)),
                (
                    "local_pref",
                    Value::Int64(route.local_pref.unwrap_or_default() as i64),
                ),
                ("rib_type", Value::String(rib_type.to_string())),
                ("ts", now.clone()),
            ],
        )?;
        let mut edge_stmt = conn.prepare(
            "MATCH (d:Device {address: $addr}), (r:BgpRibEntry {id: $id}) \
             MERGE (d)-[:HAS_RIB_ENTRY]->(r)",
        )?;
        conn.execute(
            &mut edge_stmt,
            vec![
                ("addr", Value::String(rib_bare.to_string())),
                ("id", Value::String(id)),
            ],
        )?;
    }
    let detail = serde_json::json!({
        "peer_address": event.peer_address,
        "router_address": event.router_address,
        "route_count": event.route_entries.len(),
        "route_entries": event.route_entries,
    });
    let _ = write_state_change_event(
        conn,
        &update.target,
        "bmp_route_change",
        &serde_json::to_string(&detail)?,
        "bmp",
        now,
        update.timestamp_ns,
        event_tx,
        corr_buf,
    )?;
    Ok(())
}

/// D4-11 T4: Write BMP Initiation TLVs (sysDescr, sysName) to Device node.
/// Critical for FRR nodes which have BMP only and no gNMI — this is their
/// only source of system identity.
fn write_bmp_initiation(conn: &Connection<'_>, update: &TelemetryUpdate) -> Result<()> {
    let event: BmpEvent =
        serde_json::from_value(update.value.clone()).context("parse BMP initiation event")?;
    upsert_device(
        conn,
        &update.target,
        &update.vendor,
        &update.hostname,
        &update.role,
        &update.site,
        ts(update.timestamp_ns),
    )?;
    // Write BMP identity properties onto Device node
    let sys_name = event.sys_name.unwrap_or_default();
    let sys_descr = event.sys_descr.unwrap_or_default();
    let admin_string = event.init_admin_string.unwrap_or_default();
    if !sys_name.is_empty() || !sys_descr.is_empty() {
        let init_bare = crate::registry::strip_port(&update.target);
        let mut stmt = conn
            .prepare(
                "MATCH (d:Device {address: $addr}) \
             SET d.bmp_sys_name = $sys_name, \
                 d.bmp_sys_descr = $sys_descr, \
                 d.bmp_admin_string = $admin, \
                 d.updated_at = $ts",
            )
            .context("prepare BMP initiation Device update")?;
        conn.execute(
            &mut stmt,
            vec![
                ("addr", Value::String(init_bare.to_string())),
                ("sys_name", Value::String(sys_name)),
                ("sys_descr", Value::String(sys_descr)),
                ("admin", Value::String(admin_string)),
                ("ts", ts(update.timestamp_ns)),
            ],
        )
        .context("execute BMP initiation Device update")?;
    }
    Ok(())
}

/// D4-11 T2: Write BMP STATISTICS_REPORT counters to BmpSession node.
/// Updates adj_rib_in_routes, loc_rib_routes, prefixes_rejected, updates_invalid.
/// Fires a `bgp_rib_prefix_spike` StateChangeEvent when adj_rib_in_routes > 100 000,
/// which enters the CorrelationBuffer and may produce a detection.
fn write_bmp_statistics_report(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    event_tx: &broadcast::Sender<BonsaiEvent>,
    corr_buf: &CorrelationBuffer,
) -> Result<()> {
    use crate::streaming::bmp::BmpEvent;
    let event: BmpEvent =
        serde_json::from_value(update.value.clone()).context("parse BMP statistics event")?;
    upsert_device(
        conn,
        &update.target,
        &update.vendor,
        &update.hostname,
        &update.role,
        &update.site,
        ts(update.timestamp_ns),
    )?;
    upsert_bmp_session(conn, update, &event)?;

    // Aggregate the stats entries into named counters
    let mut adj_rib_in: i64 = 0;
    let mut loc_rib: i64 = 0;
    let mut prefixes_rejected: i64 = 0;
    let mut updates_invalid: i64 = 0;
    for s in &event.stats {
        match s.stat_type {
            0 => prefixes_rejected += s.value as i64,
            3 | 4 | 5 | 6 => updates_invalid += s.value as i64,
            7 => adj_rib_in = s.value.min(i64::MAX as u64) as i64,
            8 => loc_rib = s.value.min(i64::MAX as u64) as i64,
            _ => {}
        }
    }

    let session_id = bmp_session_id(crate::registry::strip_port(&update.target), &event);
    // D4-16 T3: Read previous adj_rib_in BEFORE we overwrite it (for policy filter spike detection).
    let prev_adj: i64 = if adj_rib_in > 0 {
        let mut q = conn
            .prepare("MATCH (s:BmpSession {id: $id}) RETURN s.adj_rib_in_routes")
            .unwrap_or_else(|_| conn.prepare("RETURN 0").unwrap());
        conn.execute(&mut q, vec![("id", Value::String(session_id.clone()))])
            .and_then(|mut qr| Ok(qr.next().map(|row| read_i64(&row[0])).unwrap_or(0)))
            .unwrap_or(0)
    } else {
        0
    };

    let stats_query = "MATCH (s:BmpSession {id: $id}) \
         SET s.adj_rib_in_routes = $adj, s.loc_rib_routes = $loc, \
             s.prefixes_rejected = $rej, s.updates_invalid = $inv";
    let mut stmt = match conn.prepare(stats_query) {
        Ok(stmt) => stmt,
        Err(initial_error) => {
            // Older runtime DBs may be missing the D4-11 BMP stats columns.
            // Attempt the additive migration inline and retry once so one BMP
            // report cannot poison unrelated telemetry batch commits.
            let _ = conn.query("ALTER TABLE BmpSession ADD adj_rib_in_routes INT64 DEFAULT 0");
            let _ = conn.query("ALTER TABLE BmpSession ADD loc_rib_routes INT64 DEFAULT 0");
            let _ = conn.query("ALTER TABLE BmpSession ADD prefixes_rejected INT64 DEFAULT 0");
            let _ = conn.query("ALTER TABLE BmpSession ADD updates_invalid INT64 DEFAULT 0");
            let _ = conn.query(
                "ALTER TABLE BmpSession ADD stats_updated_at TIMESTAMP_NS DEFAULT timestamp_ns('1970-01-01')",
            );
            conn.prepare(stats_query).with_context(|| {
                format!("prepare BmpSession stats update after migration retry: {initial_error}")
            })?
        }
    };
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(session_id.clone())),
            ("adj", Value::Int64(adj_rib_in)),
            ("loc", Value::Int64(loc_rib)),
            ("rej", Value::Int64(prefixes_rejected)),
            ("inv", Value::Int64(updates_invalid)),
        ],
    )
    .context("execute BmpSession stats update")?;

    // D4-16 T3: bgp_policy_filter_spike — Adj-RIB-In drops >20% without session going down
    if adj_rib_in > 0 {
        // Fire if previous was meaningful and current dropped >20%
        if prev_adj > 10 && adj_rib_in < (prev_adj * 80 / 100) {
            let drop_pct = ((prev_adj - adj_rib_in) as f64 / prev_adj as f64 * 100.0) as i64;
            // Check if there's a recent ConfigChange within ±60s
            let config_change_corr: String = {
                let window_ns = 60_000_000_000_i64;
                let ts_val = update.timestamp_ns;
                let mut cq = conn
                    .prepare(
                        "MATCH (c:ConfigChange)-[:CHANGED_ON]->(d:Device {address: $addr}) \
                         WHERE c.timestamp > $lo AND c.timestamp < $hi \
                         RETURN c.change_description LIMIT 1",
                    )
                    .unwrap_or_else(|_| conn.prepare("RETURN ''").unwrap());
                conn.execute(
                    &mut cq,
                    vec![
                        (
                            "addr",
                            Value::String(crate::registry::strip_port(&update.target).to_string()),
                        ),
                        ("lo", Value::Int64(ts_val - window_ns)),
                        ("hi", Value::Int64(ts_val + window_ns)),
                    ],
                )
                .ok()
                .and_then(|mut qr| qr.next().map(|row| read_str(&row[0])))
                .unwrap_or_default()
            };
            let detail = serde_json::json!({
                "peer_address": event.peer_address,
                "session_id": session_id,
                "previous_adj_rib_in": prev_adj,
                "current_adj_rib_in": adj_rib_in,
                "drop_percent": drop_pct,
                "config_change_correlated": !config_change_corr.is_empty(),
                "config_change_description": config_change_corr,
            })
            .to_string();
            let _ = write_state_change_event(
                conn,
                &update.target,
                "bgp_policy_filter_spike",
                &detail,
                "bmp",
                ts(update.timestamp_ns),
                update.timestamp_ns,
                event_tx,
                corr_buf,
            );
        }
    }

    // bgp_rib_prefix_spike: fire when adj_rib_in > 100 000 prefixes
    const PREFIX_SPIKE_THRESHOLD: i64 = 100_000;
    if adj_rib_in > PREFIX_SPIKE_THRESHOLD {
        let detail = serde_json::json!({
            "peer_address": event.peer_address,
            "session_id": session_id,
            "adj_rib_in_routes": adj_rib_in,
            "loc_rib_routes": loc_rib,
            "threshold": PREFIX_SPIKE_THRESHOLD,
        })
        .to_string();
        let _ = write_state_change_event(
            conn,
            &update.target,
            "bgp_rib_prefix_spike",
            &detail,
            "bmp",
            ts(update.timestamp_ns),
            update.timestamp_ns,
            event_tx,
            corr_buf,
        );
    }
    Ok(())
}

/// D4-20 T3: Write environmental sensor reading to SensorReading node + REPORTED_BY(→Device).
/// D4-20 T4: Fire thermal_sensor_critical or thermal_sensor_warning state change event
///           when temperature exceeds 85°C (critical) or 75°C (warning) thresholds.
fn write_env_sensor(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    component_name: &str,
    sensor_type: &str,
    event_tx: &broadcast::Sender<BonsaiEvent>,
    corr_buf: &CorrelationBuffer,
) -> Result<()> {
    use crate::telemetry::json_f64;
    upsert_device(
        conn,
        &update.target,
        &update.vendor,
        &update.hostname,
        &update.role,
        &update.site,
        ts(update.timestamp_ns),
    )?;

    let value_raw = &update.value;

    let reading_value = if sensor_type == "fan" {
        json_f64(value_raw, "fan-speed")
    } else if sensor_type == "voltage" {
        json_f64(value_raw, "voltage")
    } else {
        // temperature: pick best non-zero across multiple key names
        let t1 = json_f64(value_raw, "temperature");
        let t2 = json_f64(value_raw, "current-temperature");
        let t3 = json_f64(value_raw, "temperature-input");
        [t1, t2, t3].into_iter().find(|&v| v > 0.0).unwrap_or(0.0)
    };

    let unit = match sensor_type {
        "temperature" => "celsius",
        "voltage" => "volt",
        "fan" => "rpm",
        _ => "",
    };

    let sensor_id = format!("{}:{}:{}", update.target, component_name, sensor_type);
    let now = ts(update.timestamp_ns);

    let mut stmt = conn
        .prepare(
            "MERGE (s:SensorReading {id: $id}) \
         ON CREATE SET s.device_address = $dev, s.component_name = $comp, \
           s.sensor_type = $stype, s.unit = $unit, \
           s.threshold_warning = 75.0, s.threshold_critical = 85.0, \
           s.value = $val, s.updated_at = $ts \
         ON MATCH SET s.value = $val, s.updated_at = $ts",
        )
        .context("prepare SensorReading upsert")?;
    let sensor_bare = crate::registry::strip_port(&update.target);
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(sensor_id.clone())),
            ("dev", Value::String(sensor_bare.to_string())),
            ("comp", Value::String(component_name.to_string())),
            ("stype", Value::String(sensor_type.to_string())),
            ("unit", Value::String(unit.to_string())),
            ("val", Value::Double(reading_value)),
            ("ts", now.clone()),
        ],
    )
    .context("execute SensorReading upsert")?;

    // REPORTED_BY edge: SensorReading → Device
    let mut edge_stmt = conn
        .prepare(
            "MATCH (s:SensorReading {id: $id}), (d:Device {address: $dev}) \
         MERGE (s)-[:REPORTED_BY]->(d)",
        )
        .context("prepare REPORTED_BY edge")?;
    conn.execute(
        &mut edge_stmt,
        vec![
            ("id", Value::String(sensor_id.clone())),
            ("dev", Value::String(sensor_bare.to_string())),
        ],
    )
    .context("execute REPORTED_BY edge")?;

    // D4-20 T4: Thermal detection rules
    if sensor_type == "temperature" && reading_value > 0.0 {
        const WARN_THRESHOLD: f64 = 75.0;
        const CRIT_THRESHOLD: f64 = 85.0;
        let (event_type, severity_label) = if reading_value >= CRIT_THRESHOLD {
            ("thermal_sensor_critical", "critical")
        } else if reading_value >= WARN_THRESHOLD {
            ("thermal_sensor_warning", "warning")
        } else {
            return Ok(());
        };
        let detail = serde_json::json!({
            "component_name": component_name,
            "sensor_id": sensor_id,
            "temperature_c": reading_value,
            "threshold": if reading_value >= CRIT_THRESHOLD { CRIT_THRESHOLD } else { WARN_THRESHOLD },
            "severity": severity_label,
        })
        .to_string();
        let _ = write_state_change_event(
            conn,
            &update.target,
            event_type,
            &detail,
            "gnmi",
            ts(update.timestamp_ns),
            update.timestamp_ns,
            event_tx,
            corr_buf,
        );
    }
    Ok(())
}

/// D4-20 T3: Write optical transceiver diagnostics to OpticsTelemetry node + OPTICS_ON(→Interface).
fn write_optics_diagnostics(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    if_name: &str,
) -> Result<()> {
    use crate::telemetry::json_f64;
    upsert_device(
        conn,
        &update.target,
        &update.vendor,
        &update.hostname,
        &update.role,
        &update.site,
        ts(update.timestamp_ns),
    )?;

    let v = &update.value;
    let rx_power = json_f64(v, "rx-power")
        .max(json_f64(v, "rx-optical-power"))
        .max(json_f64(v, "receive-power"));
    let tx_power = json_f64(v, "tx-power")
        .max(json_f64(v, "transmit-power"))
        .max(json_f64(v, "output-power"));
    let temperature = json_f64(v, "temperature").max(json_f64(v, "laser-temp"));
    let bias_current = json_f64(v, "bias-current").max(json_f64(v, "laser-bias-current"));
    let wavelength = json_f64(v, "wavelength");

    let optics_id = format!("{}:{}", update.target, if_name);
    let now = ts(update.timestamp_ns);

    let mut stmt = conn
        .prepare(
            "MERGE (o:OpticsTelemetry {id: $id}) \
         ON CREATE SET o.device_address = $dev, o.interface_name = $iface, \
           o.rx_power_dbm = $rx, o.tx_power_dbm = $tx, o.temperature_c = $temp, \
           o.bias_current_ma = $bias, o.wavelength_nm = $wave, o.updated_at = $ts \
         ON MATCH SET o.rx_power_dbm = $rx, o.tx_power_dbm = $tx, o.temperature_c = $temp, \
           o.bias_current_ma = $bias, o.wavelength_nm = $wave, o.updated_at = $ts",
        )
        .context("prepare OpticsTelemetry upsert")?;
    let optics_bare = crate::registry::strip_port(&update.target);
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(optics_id.clone())),
            ("dev", Value::String(optics_bare.to_string())),
            ("iface", Value::String(if_name.to_string())),
            ("rx", Value::Double(rx_power)),
            ("tx", Value::Double(tx_power)),
            ("temp", Value::Double(temperature)),
            ("bias", Value::Double(bias_current)),
            ("wave", Value::Double(wavelength)),
            ("ts", now),
        ],
    )
    .context("execute OpticsTelemetry upsert")?;

    // OPTICS_ON edge: OpticsTelemetry → Interface
    let iface_id = format!("{}:{}", optics_bare, if_name);
    let mut edge_stmt = conn
        .prepare(
            "MATCH (o:OpticsTelemetry {id: $oid}), (i:Interface {id: $iid}) \
         MERGE (o)-[:OPTICS_ON]->(i)",
        )
        .context("prepare OPTICS_ON edge")?;
    conn.execute(
        &mut edge_stmt,
        vec![
            ("oid", Value::String(optics_id)),
            ("iid", Value::String(iface_id)),
        ],
    )
    .context("execute OPTICS_ON edge")?;

    Ok(())
}

fn write_bgp_ls_state(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    event_tx: &broadcast::Sender<BonsaiEvent>,
    corr_buf: &CorrelationBuffer,
) -> Result<()> {
    let event: BgpLsEvent =
        serde_json::from_value(update.value.clone()).context("parse BGP-LS event")?;
    upsert_device(
        conn,
        &update.target,
        &update.vendor,
        &update.hostname,
        &update.role,
        &update.site,
        ts(update.timestamp_ns),
    )?;
    match &event {
        BgpLsEvent::Node {
            router_id,
            protocol,
            asn,
            name,
            sr_node_sid,
            ..
        } => {
            let bare = crate::registry::strip_port(&update.target);
            let id = format!("{}:{router_id}", bare);
            let mut stmt = conn.prepare(
                "MERGE (n:BgpLsNode {id: $id}) \
                 ON CREATE SET \
                   n.device_address = $addr, n.router_id = $router_id, n.protocol = $protocol, \
                   n.asn = $asn, n.name = $name, n.sr_node_sid = $sr_node_sid, n.updated_at = $ts \
                 ON MATCH SET \
                   n.protocol = $protocol, n.asn = $asn, n.name = $name, \
                   n.sr_node_sid = $sr_node_sid, n.updated_at = $ts",
            )?;
            conn.execute(
                &mut stmt,
                vec![
                    ("id", Value::String(id.clone())),
                    ("addr", Value::String(bare.to_string())),
                    ("router_id", Value::String(router_id.clone())),
                    ("protocol", Value::String(protocol.clone())),
                    ("asn", Value::Int64(asn.unwrap_or_default() as i64)),
                    ("name", Value::String(name.clone().unwrap_or_default())),
                    (
                        "sr_node_sid",
                        Value::Int64(sr_node_sid.unwrap_or_default() as i64),
                    ),
                    ("ts", ts(update.timestamp_ns)),
                ],
            )?;
            let mut edge_stmt = conn.prepare(
                "MATCH (d:Device {address: $addr}), (n:BgpLsNode {id: $id}) \
                 MERGE (d)-[:HAS_BGPLS_NODE]->(n)",
            )?;
            conn.execute(
                &mut edge_stmt,
                vec![
                    ("addr", Value::String(bare.to_string())),
                    ("id", Value::String(id)),
                ],
            )?;
        }
        BgpLsEvent::Link {
            local_router_id,
            remote_router_id,
            protocol,
            local_interface,
            remote_interface,
            igp_metric,
            te_metric,
            unreserved_bandwidth_bps,
            admin_groups,
            srlgs,
            ..
        } => {
            let bare = crate::registry::strip_port(&update.target);
            let id = format!("{}:{local_router_id}->{remote_router_id}", bare);
            let mut stmt = conn.prepare(
                "MERGE (l:BgpLsLink {id: $id}) \
                 ON CREATE SET \
                   l.device_address = $addr, l.local_router_id = $local_router_id, \
                   l.remote_router_id = $remote_router_id, l.protocol = $protocol, \
                   l.local_interface = $local_interface, l.remote_interface = $remote_interface, \
                   l.igp_metric = $igp_metric, l.te_metric = $te_metric, \
                   l.unreserved_bandwidth_bps = $unreserved_bandwidth_bps, \
                   l.admin_groups_json = $admin_groups_json, l.srlgs_json = $srlgs_json, \
                   l.updated_at = $ts \
                 ON MATCH SET \
                   l.protocol = $protocol, l.local_interface = $local_interface, \
                   l.remote_interface = $remote_interface, l.igp_metric = $igp_metric, \
                   l.te_metric = $te_metric, l.unreserved_bandwidth_bps = $unreserved_bandwidth_bps, \
                   l.admin_groups_json = $admin_groups_json, l.srlgs_json = $srlgs_json, \
                   l.updated_at = $ts",
            )?;
            conn.execute(
                &mut stmt,
                vec![
                    ("id", Value::String(id.clone())),
                    ("addr", Value::String(bare.to_string())),
                    ("local_router_id", Value::String(local_router_id.clone())),
                    ("remote_router_id", Value::String(remote_router_id.clone())),
                    ("protocol", Value::String(protocol.clone())),
                    (
                        "local_interface",
                        Value::String(local_interface.clone().unwrap_or_default()),
                    ),
                    (
                        "remote_interface",
                        Value::String(remote_interface.clone().unwrap_or_default()),
                    ),
                    (
                        "igp_metric",
                        Value::Int64(igp_metric.unwrap_or_default() as i64),
                    ),
                    (
                        "te_metric",
                        Value::Int64(te_metric.unwrap_or_default() as i64),
                    ),
                    (
                        "unreserved_bandwidth_bps",
                        Value::Int64(unreserved_bandwidth_bps.unwrap_or_default() as i64),
                    ),
                    (
                        "admin_groups_json",
                        Value::String(serde_json::to_string(
                            &admin_groups.clone().unwrap_or_default(),
                        )?),
                    ),
                    (
                        "srlgs_json",
                        Value::String(serde_json::to_string(&srlgs.clone().unwrap_or_default())?),
                    ),
                    ("ts", ts(update.timestamp_ns)),
                ],
            )?;
            let mut edge_stmt = conn.prepare(
                "MATCH (d:Device {address: $addr}), (l:BgpLsLink {id: $id}) \
                 MERGE (d)-[:HAS_BGPLS_LINK]->(l)",
            )?;
            conn.execute(
                &mut edge_stmt,
                vec![
                    ("addr", Value::String(bare.to_string())),
                    ("id", Value::String(id)),
                ],
            )?;
        }
        BgpLsEvent::SrPolicy {
            name,
            endpoint,
            color,
            preference,
            binding_sid,
            status,
            ..
        } => {
            let bare = crate::registry::strip_port(&update.target);
            let id = format!("{}:{}:{}", bare, color, endpoint);
            let old_status = get_sr_policy_status(conn, &id)?;
            let new_status = status.clone().unwrap_or_else(|| "unknown".to_string());
            let mut stmt = conn.prepare(
                "MERGE (p:SrPolicy {id: $id}) \
                 ON CREATE SET \
                   p.device_address = $addr, p.name = $name, p.endpoint = $endpoint, \
                   p.color = $color, p.preference = $preference, p.binding_sid = $binding_sid, \
                   p.status = $status, p.updated_at = $ts \
                 ON MATCH SET \
                   p.name = $name, p.preference = $preference, p.binding_sid = $binding_sid, \
                   p.status = $status, p.updated_at = $ts",
            )?;
            conn.execute(
                &mut stmt,
                vec![
                    ("id", Value::String(id.clone())),
                    ("addr", Value::String(bare.to_string())),
                    ("name", Value::String(name.clone())),
                    ("endpoint", Value::String(endpoint.clone())),
                    ("color", Value::Int64(*color as i64)),
                    (
                        "preference",
                        Value::Int64(preference.unwrap_or_default() as i64),
                    ),
                    (
                        "binding_sid",
                        Value::Int64(binding_sid.unwrap_or_default() as i64),
                    ),
                    ("status", Value::String(new_status.clone())),
                    ("ts", ts(update.timestamp_ns)),
                ],
            )?;
            let mut edge_stmt = conn.prepare(
                "MATCH (d:Device {address: $addr}), (p:SrPolicy {id: $id}) \
                 MERGE (d)-[:HAS_SR_POLICY]->(p)",
            )?;
            conn.execute(
                &mut edge_stmt,
                vec![
                    ("addr", Value::String(bare.to_string())),
                    ("id", Value::String(id.clone())),
                ],
            )?;
            if old_status.as_deref() != Some(new_status.as_str()) {
                let detail = serde_json::to_string(&event)?;
                let _ = write_state_change_event(
                    conn,
                    &update.target,
                    "sr_policy_change",
                    &detail,
                    "bgp_ls",
                    ts(update.timestamp_ns),
                    update.timestamp_ns,
                    event_tx,
                    corr_buf,
                )?;
            }
        }
    }
    Ok(())
}

fn upsert_bmp_session(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    event: &BmpEvent,
) -> Result<()> {
    let bare = crate::registry::strip_port(&update.target);
    let id = bmp_session_id(bare, event);
    let mut stmt = conn.prepare(
        "MERGE (s:BmpSession {id: $id}) \
         ON CREATE SET \
           s.device_address = $addr, s.router_address = $router_address, \
           s.peer_address = $peer_address, s.peer_as = $peer_as, s.peer_bgp_id = $peer_bgp_id, \
           s.session_state = $session_state, s.last_message_type = $last_message_type, s.updated_at = $ts \
         ON MATCH SET \
           s.router_address = $router_address, s.peer_as = $peer_as, s.peer_bgp_id = $peer_bgp_id, \
           s.session_state = $session_state, s.last_message_type = $last_message_type, s.updated_at = $ts",
    )?;
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(id.clone())),
            ("addr", Value::String(bare.to_string())),
            (
                "router_address",
                Value::String(event.router_address.clone()),
            ),
            ("peer_address", Value::String(event.peer_address.clone())),
            ("peer_as", Value::Int64(event.peer_as as i64)),
            ("peer_bgp_id", Value::String(event.peer_bgp_id.clone())),
            ("session_state", Value::String(event.session_state.clone())),
            (
                "last_message_type",
                Value::String(event.message_type.clone()),
            ),
            ("ts", ts(update.timestamp_ns)),
        ],
    )?;
    let mut edge_stmt = conn.prepare(
        "MATCH (d:Device {address: $addr}), (s:BmpSession {id: $id}) \
         MERGE (d)-[:HAS_BMP_SESSION]->(s)",
    )?;
    conn.execute(
        &mut edge_stmt,
        vec![
            ("addr", Value::String(bare.to_string())),
            ("id", Value::String(id.clone())),
        ],
    )?;

    // Register both addresses as DeviceAddress candidates so resolve_peer_to_device()
    // can find them even if the remote device is only known via BMP (no gNMI).
    if !event.peer_address.is_empty() {
        let _ = crate::graph::common::upsert_device_address(
            conn,
            &event.peer_address,
            "bmp_peer",
            ts(update.timestamp_ns),
        );
    }
    if !event.router_address.is_empty() {
        let _ = crate::graph::common::upsert_device_address(
            conn,
            &event.router_address,
            "bmp_router",
            ts(update.timestamp_ns),
        );
    }

    // MONITORS_BGP_ROUTER: collector Device → monitored router Device (via router_address).
    // router_address is the BGP router-id of the monitored device, which typically equals
    // its loopback0 IP. Resolves when the router is also a gNMI-onboarded device or its
    // loopback is registered via extra_ips.
    if !event.router_address.is_empty() {
        if let Some(router_device) = resolve_peer_to_device(conn, &event.router_address) {
            let mut mon = conn.prepare(
                "MATCH (a:Device {address: $src}), (b:Device {address: $dst}) \
                 MERGE (a)-[r:MONITORS_BGP_ROUTER {source: 'bmp'}]->(b)",
            )?;
            let _ = conn.execute(
                &mut mon,
                vec![
                    ("src", Value::String(bare.to_string())),
                    ("dst", Value::String(router_device.clone())),
                ],
            );
            debug!(collector = %bare, router = %router_device, "MONITORS_BGP_ROUTER resolved");
        }
    }

    // BGP_SESSION_WITH from BMP perspective: the BMP-reported device (update.target) has
    // a BGP session with the peer (event.peer_address). Both may be known devices.
    // BN-016-U1: same deterministic resolution + session-keyed reconcile as the
    // gNMI path — an unresolvable peer never leaves a stale edge behind, and
    // distinct BMP sessions (peer-type / route-distinguisher) never share an edge.
    if !event.peer_address.is_empty() {
        let resolution = crate::graph::common::resolve_peer_typed(conn, &event.peer_address);
        let session_node_id = format!("bmp:{}", id);
        crate::graph::common::reconcile_bgp_session_edge(
            conn,
            &crate::graph::common::BgpSessionEdgeKey {
                src_device: &bare,
                source: "bmp",
                peer_address: &event.peer_address,
                session_id: &session_node_id,
                peer_type: event.peer_type as i64,
                route_distinguisher: event.router_distinguisher.to_string(),
                network_instance: String::new(),
            },
            resolution.device(),
            &event.session_state,
            event.peer_as as i64,
        )?;
        if let Some(peer_device) = resolution.device() {
            debug!(src = %bare, dst = %peer_device, "BGP_SESSION_WITH (bmp) resolved");
        }
    }

    Ok(())
}

fn get_bmp_session_state(conn: &Connection<'_>, id: &str) -> Result<Option<String>> {
    let mut stmt = conn
        .prepare("MATCH (s:BmpSession {id: $id}) RETURN s.session_state")
        .context("prepare BMP session state lookup")?;
    let mut result = conn
        .execute(&mut stmt, vec![("id", Value::String(id.to_string()))])
        .context("execute BMP session state lookup")?;
    Ok(result.next().and_then(|row| {
        if let Value::String(s) = &row[0] {
            Some(s.clone())
        } else {
            None
        }
    }))
}

fn get_sr_policy_status(conn: &Connection<'_>, id: &str) -> Result<Option<String>> {
    let mut stmt = conn
        .prepare("MATCH (p:SrPolicy {id: $id}) RETURN p.status")
        .context("prepare SR policy status lookup")?;
    let mut result = conn
        .execute(&mut stmt, vec![("id", Value::String(id.to_string()))])
        .context("execute SR policy status lookup")?;
    Ok(result.next().and_then(|row| {
        if let Value::String(s) = &row[0] {
            Some(s.clone())
        } else {
            None
        }
    }))
}

#[derive(Clone, Debug)]
struct ExistingLldpLifecycleRow {
    lifecycle: String,
    updated_at_ns: i64,
    lifecycle_changed_at_ns: i64,
    chassis_id: String,
    system_name: String,
    port_id: String,
    acquisition_stream: String,
    source_session_id: String,
    collector_id: String,
}

impl ExistingLldpLifecycleRow {
    fn order(&self) -> crate::lldp_operational::ExistingLifecycleOrder {
        crate::lldp_operational::ExistingLifecycleOrder {
            lifecycle_active: self.lifecycle == "active",
            lifecycle_withdrawn: self.lifecycle == "withdrawn",
            lifecycle_superseded: self.lifecycle == "superseded",
            latest_observation_ns: self.updated_at_ns,
            lifecycle_changed_at_ns: self.lifecycle_changed_at_ns,
        }
    }

    fn reference_ns(&self) -> i64 {
        self.updated_at_ns.max(self.lifecycle_changed_at_ns)
    }

    fn as_partial_json(&self) -> JsonValue {
        let mut out = serde_json::Map::new();
        if !self.chassis_id.is_empty() {
            out.insert("chassis-id".into(), self.chassis_id.clone().into());
        }
        if !self.system_name.is_empty() {
            out.insert("system-name".into(), self.system_name.clone().into());
        }
        if !self.port_id.is_empty() {
            out.insert("port-id".into(), self.port_id.clone().into());
        }
        JsonValue::Object(out)
    }
}

fn query_lldp_lifecycle_row(
    conn: &Connection<'_>,
    id: &str,
) -> Result<Option<ExistingLldpLifecycleRow>> {
    let mut stmt = conn
        .prepare(
            "MATCH (n:LldpNeighbor {id: $id}) RETURN n.lifecycle, n.updated_at, \
             n.lifecycle_changed_at, n.chassis_id, n.system_name, n.port_id, \
             n.acquisition_stream, n.source_session_id, n.collector_id",
        )
        .context("prepare LLDP lifecycle lookup")?;
    let mut rows = conn
        .execute(&mut stmt, vec![("id", Value::String(id.to_string()))])
        .context("execute LLDP lifecycle lookup")?;
    Ok(rows.next().map(|row| {
        let lifecycle = read_str(&row[0]);
        ExistingLldpLifecycleRow {
            lifecycle: if lifecycle.is_empty() {
                "active".into()
            } else {
                lifecycle
            },
            updated_at_ns: read_ts_ns(&row[1]),
            lifecycle_changed_at_ns: read_ts_ns(&row[2]),
            chassis_id: read_str(&row[3]),
            system_name: read_str(&row[4]),
            port_id: read_str(&row[5]),
            acquisition_stream: read_str(&row[6]),
            source_session_id: read_str(&row[7]),
            collector_id: read_str(&row[8]),
        }
    }))
}

fn lldp_ordering_domain_compatible(row: &ExistingLldpLifecycleRow, u: &TelemetryUpdate) -> bool {
    if row.acquisition_stream.is_empty()
        || row.source_session_id.is_empty()
        || u.source_protocol.is_empty()
        || u.session_id.is_empty()
    {
        return true;
    }
    row.acquisition_stream == u.source_protocol
        && row.source_session_id == u.session_id
        && (row.collector_id.is_empty()
            || u.collector_id.is_empty()
            || row.collector_id == u.collector_id)
}

fn ordering_decision_for_rows(
    rows: &[ExistingLldpLifecycleRow],
    incoming_ns: i64,
    kind: crate::lldp_operational::LifecycleEventKind,
    incoming_value: Option<&JsonValue>,
) -> crate::lldp_operational::LifecycleOrderDecision {
    use crate::lldp_operational::{LifecycleOrderDecision as Decision, decide_lifecycle_order};
    if rows.is_empty() {
        return Decision::Apply;
    }
    let mut saw_apply = false;
    let mut saw_compatible = false;
    let mut saw_exact = false;
    let mut saw_conflict = false;
    for row in rows {
        let compatible = incoming_value.is_none_or(|incoming| {
            crate::lldp_operational::compatible_partial_observation(
                incoming,
                &row.as_partial_json(),
            )
        });
        match decide_lifecycle_order(row.order(), incoming_ns, kind, compatible) {
            Decision::RejectStale => return Decision::RejectStale,
            Decision::EqualTimeConflict => saw_conflict = true,
            Decision::Apply => saw_apply = true,
            Decision::CompatibleReplay => saw_compatible = true,
            Decision::ExactReplay => saw_exact = true,
        }
    }
    if saw_conflict {
        Decision::EqualTimeConflict
    } else if saw_apply {
        Decision::Apply
    } else if saw_compatible {
        Decision::CompatibleReplay
    } else if saw_exact {
        Decision::ExactReplay
    } else {
        Decision::RejectStale
    }
}

fn mark_lldp_ordering_conflict(
    conn: &Connection<'_>,
    id: &str,
    incoming_ns: i64,
    kind: crate::lldp_operational::LifecycleEventKind,
) -> Result<()> {
    let detail = format!(
        "equal-time or unauthenticated ordering conflict for {:?} at {}ns; no newer source generation/sequence evidence is available",
        kind, incoming_ns
    );
    let mut stmt = conn
        .prepare(
            "MATCH (n:LldpNeighbor {id: $id}) \
             SET n.ordering_state = 'conflicting', n.ordering_detail = $detail",
        )
        .context("prepare LLDP ordering conflict marker")?;
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(id.to_string())),
            ("detail", Value::String(detail)),
        ],
    )
    .context("execute LLDP ordering conflict marker")?;
    remove_lldp_projection_for_evidence(conn, id)?;
    Ok(())
}

fn lldp_scope_from_path(path: &str) -> (Option<String>, Option<String>) {
    // XR node-name is an acquisition/source occurrence scope. It is not
    // treated as positive network-namespace evidence because the flattened
    // source contract does not establish that equivalence.
    let node = extract_bracketed(path, "node[node-name=");
    (node, None)
}

fn legacy_lldp_row_id(bare: &str, local_if: &str, record_key: &str) -> String {
    format!("{bare}:{local_if}:{record_key}")
}

fn operational_lldp_id(bare: &str, path: &str, local_if: &str, record_key: &str) -> String {
    let (scope, namespace) = lldp_scope_from_path(path);
    crate::lldp_operational::operational_lldp_node_id(
        bare,
        scope.as_deref(),
        namespace.as_deref(),
        local_if,
        record_key,
    )
}

fn remove_lldp_d2d_projection(
    conn: &Connection<'_>,
    device_address: &str,
    evidence_id: &str,
) -> Result<()> {
    let mut stmt = conn
        .prepare(
            "MATCH (a:Device {address: $addr})-[r:LLDP_NEIGHBOR]->(:Device) \
             WHERE r.evidence_id = $eid DELETE r",
        )
        .context("prepare source-owned LLDP_NEIGHBOR withdrawal")?;
    conn.execute(
        &mut stmt,
        vec![
            ("addr", Value::String(device_address.to_string())),
            ("eid", Value::String(evidence_id.to_string())),
        ],
    )
    .context("execute source-owned LLDP_NEIGHBOR withdrawal")?;
    Ok(())
}

fn decode_support_ids(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}

fn encode_support_ids(ids: &[String]) -> String {
    serde_json::to_string(ids).unwrap_or_else(|_| "[]".to_string())
}

fn remove_interface_projection_support_for_evidence(
    conn: &Connection<'_>,
    local_if_id: &str,
    evidence_id: &str,
) -> Result<()> {
    for rel in ["CONNECTED_TO", "MGMT_LINK"] {
        let query = format!(
            "MATCH (li:Interface {{id: $lid}})-[r:{rel}]->(ri:Interface) \
             RETURN ri.id, r.projection_owner, r.lldp_supporting_ids"
        );
        let mut stmt = conn
            .prepare(&query)
            .context("prepare LLDP interface support lookup")?;
        let rows: Vec<(String, String, String)> = conn
            .execute(
                &mut stmt,
                vec![("lid", Value::String(local_if_id.to_string()))],
            )
            .context("execute LLDP interface support lookup")?
            .map(|row| (read_str(&row[0]), read_str(&row[1]), read_str(&row[2])))
            .collect();
        for (remote_id, owner, support_raw) in rows {
            if owner != "lldp_operational" {
                continue;
            }
            let mut support = decode_support_ids(&support_raw);
            if !support.iter().any(|id| id == evidence_id) {
                continue;
            }
            support.retain(|id| id != evidence_id);
            if support.is_empty() {
                let delete = format!(
                    "MATCH (li:Interface {{id: $lid}})-[r:{rel}]->(ri:Interface {{id: $rid}}) DELETE r"
                );
                let mut delete_stmt = conn
                    .prepare(&delete)
                    .context("prepare final LLDP interface support withdrawal")?;
                conn.execute(
                    &mut delete_stmt,
                    vec![
                        ("lid", Value::String(local_if_id.to_string())),
                        ("rid", Value::String(remote_id)),
                    ],
                )
                .context("execute final LLDP interface support withdrawal")?;
            } else {
                let update = format!(
                    "MATCH (li:Interface {{id: $lid}})-[r:{rel}]->(ri:Interface {{id: $rid}}) \
                     SET r.lldp_supporting_ids = $support"
                );
                let mut update_stmt = conn
                    .prepare(&update)
                    .context("prepare LLDP interface support removal")?;
                conn.execute(
                    &mut update_stmt,
                    vec![
                        ("lid", Value::String(local_if_id.to_string())),
                        ("rid", Value::String(remote_id)),
                        ("support", Value::String(encode_support_ids(&support))),
                    ],
                )
                .context("execute LLDP interface support removal")?;
            }
        }
    }
    Ok(())
}

fn remove_lldp_projection_for_evidence(conn: &Connection<'_>, evidence_id: &str) -> Result<()> {
    let mut find = conn
        .prepare("MATCH (n:LldpNeighbor {id: $id}) RETURN n.device_address, n.local_if")
        .context("prepare LLDP evidence projection lookup")?;
    let mut rows = conn
        .execute(
            &mut find,
            vec![("id", Value::String(evidence_id.to_string()))],
        )
        .context("execute LLDP evidence projection lookup")?;
    let Some(row) = rows.next() else {
        return Ok(());
    };
    let device = read_str(&row[0]);
    let local_if = read_str(&row[1]);
    remove_lldp_d2d_projection(conn, &device, evidence_id)?;
    if !device.is_empty() && !local_if.is_empty() {
        remove_interface_projection_support_for_evidence(
            conn,
            &format!("{device}:{local_if}"),
            evidence_id,
        )?;
    }
    Ok(())
}

fn mark_lldp_withdrawn(
    conn: &Connection<'_>,
    u: &TelemetryUpdate,
    local_if: &str,
    neighbor_id: &str,
    record_key: &str,
    evidence_id: &str,
) -> Result<()> {
    let bare = crate::registry::strip_port(&u.target);
    let now = ts(u.timestamp_ns);
    let (scope, namespace) = lldp_scope_from_path(&u.path);
    let mut stmt = conn
        .prepare(
            "MERGE (n:LldpNeighbor {id: $id}) \
             ON CREATE SET \
               n.device_address = $addr, n.local_if = $local_if, n.neighbor_id = $nid, \
               n.neighbor_key = $record_key, n.lifecycle = 'withdrawn', \
               n.chassis_id = '', n.system_name = '', n.port_id = '', \
               n.updated_at = $zero, n.observed_at = $zero, \
               n.withdrawn_at = $ts, n.lifecycle_changed_at = $ts, \
               n.identity_scope = $scope, n.network_namespace = $namespace, \
               n.source_occurrence_id = $nid, n.acquisition_stream = $stream, \
               n.source_session_id = $session, n.source_plan_id = $plan, n.collector_id = $collector, \
               n.ordering_contract = $contract, n.ordering_state = 'ordered', n.ordering_detail = '' \
             ON MATCH SET \
               n.lifecycle = 'withdrawn', n.withdrawn_at = $ts, n.lifecycle_changed_at = $ts, \
               n.source_session_id = $session, n.source_plan_id = $plan, n.collector_id = $collector, \
               n.ordering_contract = $contract, n.ordering_state = 'ordered', n.ordering_detail = ''",
        )
        .context("prepare LLDP evidence withdrawal")?;
    let contract = if u.session_id.is_empty() {
        "legacy_timestamp_only"
    } else {
        "session_plus_gnmi_timestamp_no_sequence"
    };
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(evidence_id.to_string())),
            ("addr", Value::String(bare.to_string())),
            ("local_if", Value::String(local_if.to_string())),
            ("nid", Value::String(neighbor_id.to_string())),
            ("record_key", Value::String(record_key.to_string())),
            ("zero", ts(0)),
            ("ts", now),
            ("scope", Value::String(scope.unwrap_or_default())),
            ("namespace", Value::String(namespace.unwrap_or_default())),
            ("stream", Value::String(u.source_protocol.clone())),
            ("session", Value::String(u.session_id.clone())),
            ("plan", Value::String(u.plan_id.clone())),
            ("collector", Value::String(u.collector_id.clone())),
            ("contract", Value::String(contract.to_string())),
        ],
    )
    .context("execute LLDP evidence withdrawal")?;
    remove_lldp_projection_for_evidence(conn, evidence_id)?;
    Ok(())
}

/// Withdraw evidence belonging to one exact keyed neighbor occurrence.
/// Optional leaf deletes, partial notifications and unknown-scope deletes do
/// not reach this function; they are explicitly not population withdrawal.
fn withdraw_lldp_neighbors(
    conn: &Connection<'_>,
    u: &TelemetryUpdate,
    local_if: &str,
    neighbor_id: &str,
) -> Result<()> {
    let bare = crate::registry::strip_port(&u.target);
    let (scope, namespace) = lldp_scope_from_path(&u.path);
    let mut rows_stmt = conn
        .prepare(
            "MATCH (n:LldpNeighbor) WHERE n.device_address = $addr AND n.local_if = $lif AND n.neighbor_id = $nid AND n.identity_scope = $scope AND n.network_namespace = $namespace RETURN n.id",
        )
        .context("prepare LLDP withdrawal rows")?;
    let ids: Vec<String> = conn
        .execute(
            &mut rows_stmt,
            vec![
                ("addr", Value::String(bare.to_string())),
                ("lif", Value::String(local_if.to_string())),
                ("nid", Value::String(neighbor_id.to_string())),
                ("scope", Value::String(scope.unwrap_or_default())),
                ("namespace", Value::String(namespace.unwrap_or_default())),
            ],
        )
        .context("execute LLDP withdrawal rows")?
        .map(|row| read_str(&row[0]))
        .filter(|id| !id.is_empty())
        .collect();

    let parent_id = operational_lldp_id(bare, &u.path, local_if, neighbor_id);
    let mut saw_newer_reference = false;
    for id in &ids {
        let Some(row) = query_lldp_lifecycle_row(conn, id)? else {
            continue;
        };
        if row.reference_ns() > u.timestamp_ns {
            saw_newer_reference = true;
        }
        if !lldp_ordering_domain_compatible(&row, u) {
            debug!(
                id,
                "LLDP withdrawal left unchanged: source session or collector ordering domain is not positively compatible"
            );
            continue;
        }
        match ordering_decision_for_rows(
            &[row],
            u.timestamp_ns,
            crate::lldp_operational::LifecycleEventKind::Withdrawal,
            None,
        ) {
            crate::lldp_operational::LifecycleOrderDecision::Apply => {
                let mut key_stmt = conn
                    .prepare("MATCH (n:LldpNeighbor {id: $id}) RETURN n.neighbor_key")
                    .context("prepare LLDP withdrawal key lookup")?;
                let mut key_rows = conn
                    .execute(&mut key_stmt, vec![("id", Value::String(id.clone()))])
                    .context("execute LLDP withdrawal key lookup")?;
                let record_key = key_rows
                    .next()
                    .map(|row| read_str(&row[0]))
                    .unwrap_or_else(|| neighbor_id.to_string());
                mark_lldp_withdrawn(conn, u, local_if, neighbor_id, &record_key, id)?;
            }
            crate::lldp_operational::LifecycleOrderDecision::EqualTimeConflict => {
                mark_lldp_ordering_conflict(
                    conn,
                    id,
                    u.timestamp_ns,
                    crate::lldp_operational::LifecycleEventKind::Withdrawal,
                )?;
            }
            crate::lldp_operational::LifecycleOrderDecision::ExactReplay
            | crate::lldp_operational::LifecycleOrderDecision::CompatibleReplay
            | crate::lldp_operational::LifecycleOrderDecision::RejectStale => {}
        }
    }

    // Multi-entry occurrences have one identity-keyed row per neighbor plus a
    // path-level tombstone. The tombstone is what fences a delayed older
    // multi-entry replay even when that exact protocol identity was not yet
    // present in durable storage. Do not create it when visible evidence
    // establishes that the deletion itself is stale.
    if !ids.iter().any(|id| id == &parent_id) && !saw_newer_reference {
        let parent_row = query_lldp_lifecycle_row(conn, &parent_id)?;
        let rows = parent_row.into_iter().collect::<Vec<_>>();
        match ordering_decision_for_rows(
            &rows,
            u.timestamp_ns,
            crate::lldp_operational::LifecycleEventKind::Withdrawal,
            None,
        ) {
            crate::lldp_operational::LifecycleOrderDecision::Apply => {
                mark_lldp_withdrawn(conn, u, local_if, neighbor_id, neighbor_id, &parent_id)?;
            }
            crate::lldp_operational::LifecycleOrderDecision::EqualTimeConflict => {
                mark_lldp_ordering_conflict(
                    conn,
                    &parent_id,
                    u.timestamp_ns,
                    crate::lldp_operational::LifecycleEventKind::Withdrawal,
                )?;
            }
            crate::lldp_operational::LifecycleOrderDecision::ExactReplay
            | crate::lldp_operational::LifecycleOrderDecision::CompatibleReplay
            | crate::lldp_operational::LifecycleOrderDecision::RejectStale => {}
        }
    }
    Ok(())
}

fn supersede_legacy_collapsed_lldp_record(
    conn: &Connection<'_>,
    legacy_id: &str,
    now: Value,
) -> Result<()> {
    let mut stmt = conn
        .prepare(
            "MATCH (n:LldpNeighbor {id: $id}) \
             SET n.lifecycle = 'superseded', n.lifecycle_changed_at = $ts, \
                 n.ordering_state = 'ordered', n.ordering_detail = 'superseded by structured operational identity'",
        )
        .context("prepare legacy collapsed LLDP supersession")?;
    conn.execute(
        &mut stmt,
        vec![("id", Value::String(legacy_id.to_string())), ("ts", now)],
    )
    .context("execute legacy collapsed LLDP supersession")?;
    remove_lldp_projection_for_evidence(conn, legacy_id)?;
    Ok(())
}

pub(crate) fn write_lldp_neighbor(
    conn: &Connection<'_>,
    u: &TelemetryUpdate,
    local_if: &str,
    neighbor_id: &str,
    val: &serde_json::Value,
    project_topology: bool,
) -> Result<()> {
    upsert_device(
        conn,
        &u.target,
        &u.vendor,
        &u.hostname,
        "",
        "",
        ts(u.timestamp_ns),
    )?;
    if u.is_delete {
        match crate::lldp_operational::deletion_scope(&u.path, true) {
            crate::lldp_operational::LldpDeletionScope::NeighborOccurrence => {
                return withdraw_lldp_neighbors(conn, u, local_if, neighbor_id);
            }
            scope => {
                debug!(
                    target = %u.target,
                    path = %u.path,
                    ?scope,
                    "LLDP delete is not exact neighbor-occurrence withdrawal; evidence left unchanged"
                );
                return Ok(());
            }
        }
    }
    let population = crate::lldp_operational::decompose_projection_entries(neighbor_id, val);
    if population.entries.is_empty() {
        debug!(
            target = %u.target,
            local_if,
            neighbor_id,
            accounting = ?population.accounting,
            "LLDP event had no persistable protocol identity"
        );
        return Ok(());
    }
    if population.accounting.conflicting_entries > 0
        || population.accounting.malformed_entries > 0
        || population.accounting.entries_omitted > 0
    {
        debug!(
            target = %u.target,
            local_if,
            neighbor_id,
            accounting = ?population.accounting,
            "LLDP neighbor population was partial or conflicting"
        );
    }
    let multi_entry_envelope = population
        .entries
        .iter()
        .any(|entry| entry.multi_entry_envelope);
    let collapsed_legacy_id = multi_entry_envelope.then(|| {
        legacy_lldp_row_id(
            crate::registry::strip_port(&u.target),
            local_if,
            neighbor_id,
        )
    });
    let collapsed_legacy_replacement_eligible = if let Some(legacy_id) = &collapsed_legacy_id {
        match query_lldp_lifecycle_row(conn, legacy_id)? {
            Some(row) if row.lifecycle != "superseded" => matches!(
                ordering_decision_for_rows(
                    &[row],
                    u.timestamp_ns,
                    crate::lldp_operational::LifecycleEventKind::Observation,
                    population.entries.first().map(|entry| entry.value),
                ),
                crate::lldp_operational::LifecycleOrderDecision::Apply
                    | crate::lldp_operational::LifecycleOrderDecision::CompatibleReplay
            ),
            _ => false,
        }
    } else {
        false
    };
    for entry in population.entries {
        write_one_lldp_neighbor(
            conn,
            u,
            local_if,
            neighbor_id,
            &entry,
            &population.accounting,
            project_topology,
        )?;
    }
    if collapsed_legacy_replacement_eligible && let Some(legacy_id) = collapsed_legacy_id {
        supersede_legacy_collapsed_lldp_record(conn, &legacy_id, ts(u.timestamp_ns))?;
    }
    Ok(())
}

fn upsert_accepted_lldp_evidence(
    conn: &Connection<'_>,
    u: &TelemetryUpdate,
    local_if: &str,
    neighbor_id: &str,
    entry: &crate::lldp_operational::OperationalLldpEntry<'_>,
    accounting: &crate::lldp_operational::OperationalLldpPopulationAccounting,
    id: &str,
    fallback: Option<&ExistingLldpLifecycleRow>,
    uncertain_ordering: bool,
) -> Result<()> {
    let bare = crate::registry::strip_port(&u.target);
    let now = ts(u.timestamp_ns);
    let (scope, namespace) = lldp_scope_from_path(&u.path);
    let incoming_chassis = json_str(entry.value, "chassis-id").to_string();
    let incoming_system = json_str(entry.value, "system-name").to_string();
    let incoming_port = json_str(entry.value, "port-id").to_string();
    let chassis = if incoming_chassis.is_empty() {
        fallback
            .map(|row| row.chassis_id.clone())
            .unwrap_or_default()
    } else {
        incoming_chassis
    };
    let system = if incoming_system.is_empty() {
        fallback
            .map(|row| row.system_name.clone())
            .unwrap_or_default()
    } else {
        incoming_system
    };
    let port = if incoming_port.is_empty() {
        fallback.map(|row| row.port_id.clone()).unwrap_or_default()
    } else {
        incoming_port
    };
    let identity_uncertainty = if entry.chassis_id_subtype == "unknown"
        || entry.port_id_subtype == "unknown"
    {
        entry.identity_uncertainty.clone().unwrap_or_else(|| {
            "model-driven extraction does not positively establish LLDP identity subtypes".into()
        })
    } else {
        String::new()
    };
    let contract = if u.session_id.is_empty() {
        "legacy_timestamp_only"
    } else {
        "session_plus_gnmi_timestamp_no_sequence"
    };
    let mut stmt = conn
        .prepare(
            "MERGE (n:LldpNeighbor {id: $id}) \
             ON CREATE SET \
               n.device_address = $addr, n.local_if = $local_if, n.neighbor_id = $nid, \
               n.neighbor_key = $record_key, n.lifecycle = 'active', \
               n.chassis_id = $chassis, n.system_name = $sysname, n.port_id = $port, \
               n.updated_at = $ts, n.observed_at = $ts, n.lifecycle_changed_at = $ts, \
               n.identity_scope = $scope, n.network_namespace = $namespace, \
               n.source_occurrence_id = $nid, n.acquisition_stream = $stream, \
               n.chassis_id_subtype = $chassis_subtype, n.port_id_subtype = $port_subtype, \
               n.protocol_identity = $protocol_identity, n.identity_uncertainty = $identity_uncertainty, \
               n.source_session_id = $session, n.source_plan_id = $plan, n.collector_id = $collector, \
               n.population_entries_encountered = $pop_encountered, \
               n.population_entries_accepted = $pop_accepted, \
               n.population_exact_duplicates = $pop_exact, \
               n.population_conflicting_entries = $pop_conflicting, \
               n.population_malformed_entries = $pop_malformed, \
               n.population_entries_omitted = $pop_omitted, \
               n.ordering_contract = $contract, n.ordering_state = $ordering_state, n.ordering_detail = $ordering_detail \
             ON MATCH SET \
               n.neighbor_key = $record_key, n.lifecycle = 'active', \
               n.chassis_id  = CASE WHEN $chassis  <> '' THEN $chassis  ELSE n.chassis_id  END, \
               n.system_name = CASE WHEN $sysname  <> '' THEN $sysname  ELSE n.system_name END, \
               n.port_id     = CASE WHEN $port     <> '' THEN $port     ELSE n.port_id     END, \
               n.chassis_id_subtype = CASE WHEN $chassis_subtype <> 'unknown' THEN $chassis_subtype ELSE n.chassis_id_subtype END, \
               n.port_id_subtype = CASE WHEN $port_subtype <> 'unknown' THEN $port_subtype ELSE n.port_id_subtype END, \
               n.protocol_identity = CASE WHEN $protocol_identity <> '' THEN $protocol_identity ELSE n.protocol_identity END, \
               n.identity_uncertainty = $identity_uncertainty, \
               n.updated_at = $ts, n.observed_at = $ts, \
               n.lifecycle_changed_at = CASE WHEN n.lifecycle = 'active' THEN n.lifecycle_changed_at ELSE $ts END, \
               n.source_session_id = $session, n.source_plan_id = $plan, n.collector_id = $collector, \
               n.population_entries_encountered = $pop_encountered, \
               n.population_entries_accepted = $pop_accepted, \
               n.population_exact_duplicates = $pop_exact, \
               n.population_conflicting_entries = $pop_conflicting, \
               n.population_malformed_entries = $pop_malformed, \
               n.population_entries_omitted = $pop_omitted, \
               n.ordering_contract = $contract, n.ordering_state = $ordering_state, n.ordering_detail = $ordering_detail",
        )
        .context("prepare LldpNeighbor fenced upsert")?;

    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(id.to_string())),
            ("addr", Value::String(bare.to_string())),
            ("local_if", Value::String(local_if.to_string())),
            ("nid", Value::String(neighbor_id.to_string())),
            ("record_key", Value::String(entry.record_key.clone())),
            ("chassis", Value::String(chassis)),
            ("sysname", Value::String(system)),
            ("port", Value::String(port)),
            ("ts", now),
            ("scope", Value::String(scope.unwrap_or_default())),
            ("namespace", Value::String(namespace.unwrap_or_default())),
            ("stream", Value::String(u.source_protocol.clone())),
            (
                "chassis_subtype",
                Value::String(entry.chassis_id_subtype.clone()),
            ),
            ("port_subtype", Value::String(entry.port_id_subtype.clone())),
            (
                "protocol_identity",
                Value::String(entry.protocol_identity.clone()),
            ),
            ("identity_uncertainty", Value::String(identity_uncertainty)),
            ("session", Value::String(u.session_id.clone())),
            ("plan", Value::String(u.plan_id.clone())),
            ("collector", Value::String(u.collector_id.clone())),
            (
                "pop_encountered",
                Value::Int64(accounting.entries_encountered as i64),
            ),
            (
                "pop_accepted",
                Value::Int64(accounting.entries_accepted as i64),
            ),
            (
                "pop_exact",
                Value::Int64(accounting.exact_duplicates as i64),
            ),
            (
                "pop_conflicting",
                Value::Int64(accounting.conflicting_entries as i64),
            ),
            (
                "pop_malformed",
                Value::Int64(accounting.malformed_entries as i64),
            ),
            (
                "pop_omitted",
                Value::Int64(accounting.entries_omitted as i64),
            ),
            ("contract", Value::String(contract.to_string())),
            (
                "ordering_state",
                Value::String(
                    if uncertain_ordering {
                        "uncertain_cross_stream"
                    } else {
                        "ordered"
                    }
                    .to_string(),
                ),
            ),
            (
                "ordering_detail",
                Value::String(if uncertain_ordering {
                    "source session or collector ordering domain changed; retained as evidence without definitive topology projection".to_string()
                } else {
                    String::new()
                }),
            ),
        ],
    )
    .context("execute LldpNeighbor fenced upsert")?;

    let mut edge_stmt = conn
        .prepare(
            "MATCH (d:Device {address: $addr}), (n:LldpNeighbor {id: $id}) \
             MERGE (d)-[:HAS_LLDP_NEIGHBOR]->(n)",
        )
        .context("prepare HAS_LLDP_NEIGHBOR merge")?;

    conn.execute(
        &mut edge_stmt,
        vec![
            ("addr", Value::String(bare.to_string())),
            ("id", Value::String(id.to_string())),
        ],
    )
    .context("execute HAS_LLDP_NEIGHBOR merge")?;
    Ok(())
}

fn merge_compatible_lldp_replay(
    conn: &Connection<'_>,
    id: &str,
    entry: &crate::lldp_operational::OperationalLldpEntry<'_>,
) -> Result<()> {
    let mut stmt = conn
        .prepare(
            "MATCH (n:LldpNeighbor {id: $id}) \
             SET n.chassis_id = CASE WHEN n.chassis_id = '' THEN $chassis ELSE n.chassis_id END, \
                 n.system_name = CASE WHEN n.system_name = '' THEN $sysname ELSE n.system_name END, \
                 n.port_id = CASE WHEN n.port_id = '' THEN $port ELSE n.port_id END, \
                 n.chassis_id_subtype = CASE WHEN n.chassis_id_subtype IN ['', 'unknown'] THEN $chassis_subtype ELSE n.chassis_id_subtype END, \
                 n.port_id_subtype = CASE WHEN n.port_id_subtype IN ['', 'unknown'] THEN $port_subtype ELSE n.port_id_subtype END",
        )
        .context("prepare compatible LLDP replay merge")?;
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(id.to_string())),
            (
                "chassis",
                Value::String(json_str(entry.value, "chassis-id").to_string()),
            ),
            (
                "sysname",
                Value::String(json_str(entry.value, "system-name").to_string()),
            ),
            (
                "port",
                Value::String(json_str(entry.value, "port-id").to_string()),
            ),
            (
                "chassis_subtype",
                Value::String(entry.chassis_id_subtype.clone()),
            ),
            ("port_subtype", Value::String(entry.port_id_subtype.clone())),
        ],
    )
    .context("execute compatible LLDP replay merge")?;
    Ok(())
}

fn write_one_lldp_neighbor(
    conn: &Connection<'_>,
    u: &TelemetryUpdate,
    local_if: &str,
    neighbor_id: &str,
    entry: &crate::lldp_operational::OperationalLldpEntry<'_>,
    accounting: &crate::lldp_operational::OperationalLldpPopulationAccounting,
    project_topology: bool,
) -> Result<()> {
    let bare = crate::registry::strip_port(&u.target);
    let id = operational_lldp_id(bare, &u.path, local_if, &entry.record_key);
    let parent_id = operational_lldp_id(bare, &u.path, local_if, neighbor_id);
    let legacy_id = legacy_lldp_row_id(bare, local_if, &entry.record_key);

    let mut rows = Vec::new();
    let existing = query_lldp_lifecycle_row(conn, &id)?;
    if let Some(row) = &existing {
        rows.push(row.clone());
    }
    let legacy = if legacy_id != id {
        query_lldp_lifecycle_row(conn, &legacy_id)?
    } else {
        None
    };
    if let Some(row) = &legacy
        && row.lifecycle != "superseded"
    {
        rows.push(row.clone());
    }
    if parent_id != id
        && let Some(row) = query_lldp_lifecycle_row(conn, &parent_id)?
    {
        rows.push(row);
    }

    let incompatible_ordering_rows = rows
        .iter()
        .filter(|row| row.lifecycle == "active" && !lldp_ordering_domain_compatible(row, u))
        .count();
    let ordering_rows = rows
        .iter()
        .filter(|row| row.lifecycle != "active" || lldp_ordering_domain_compatible(row, u))
        .cloned()
        .collect::<Vec<_>>();
    let uncertain_ordering = incompatible_ordering_rows > 0;
    let decision = ordering_decision_for_rows(
        &ordering_rows,
        u.timestamp_ns,
        crate::lldp_operational::LifecycleEventKind::Observation,
        Some(entry.value),
    );
    match decision {
        crate::lldp_operational::LifecycleOrderDecision::RejectStale
        | crate::lldp_operational::LifecycleOrderDecision::ExactReplay => return Ok(()),
        crate::lldp_operational::LifecycleOrderDecision::EqualTimeConflict => {
            let conflict_id = if existing.is_some() {
                &id
            } else if legacy.is_some() {
                &legacy_id
            } else {
                &parent_id
            };
            mark_lldp_ordering_conflict(
                conn,
                conflict_id,
                u.timestamp_ns,
                crate::lldp_operational::LifecycleEventKind::Observation,
            )?;
            return Ok(());
        }
        crate::lldp_operational::LifecycleOrderDecision::CompatibleReplay => {
            if existing.is_some() {
                merge_compatible_lldp_replay(conn, &id, entry)?;
            } else {
                upsert_accepted_lldp_evidence(
                    conn,
                    u,
                    local_if,
                    neighbor_id,
                    entry,
                    accounting,
                    &id,
                    legacy.as_ref(),
                    uncertain_ordering,
                )?;
            }
        }
        crate::lldp_operational::LifecycleOrderDecision::Apply => {
            upsert_accepted_lldp_evidence(
                conn,
                u,
                local_if,
                neighbor_id,
                entry,
                accounting,
                &id,
                legacy.as_ref().or(existing.as_ref()),
                uncertain_ordering,
            )?;
        }
    }

    if let Some(row) = &legacy
        && row.lifecycle != "superseded"
    {
        supersede_legacy_collapsed_lldp_record(conn, &legacy_id, ts(u.timestamp_ns))?;
    }

    // Best-effort projection. Interface projection is attempted only when the
    // port-ID subtype positively establishes interface-name semantics; the
    // supporting evidence id is recorded on newly owned relationships so a
    // withdrawal can revoke exactly that support and no more.
    let system_name = json_str(entry.value, "system-name").to_string();
    let port_id = json_str(entry.value, "port-id").to_string();
    let chassis_id = json_str(entry.value, "chassis-id").to_string();
    if project_topology
        && !uncertain_ordering
        && !system_name.is_empty()
        && !port_id.is_empty()
        && let Err(e) = try_connect_interfaces(
            conn,
            bare,
            local_if,
            &system_name,
            &port_id,
            is_mgmt_interface(local_if),
            &id,
            &entry.port_id_subtype,
        )
    {
        debug!(error = %e, local_if, system_name, port_id, "interface link skipped");
    }

    if project_topology && !uncertain_ordering && !chassis_id.is_empty() {
        if let Err(error) = crate::graph::common::upsert_device_address(
            conn,
            &chassis_id,
            "lldp",
            ts(u.timestamp_ns),
        ) {
            debug!(%error, chassis_id, "LLDP DeviceAddress upsert skipped");
        }

        let peer_device_addr: Option<String> = resolve_peer_to_device(conn, &chassis_id)
            .or_else(|| unique_device_address_for_hostname(conn, &system_name).unwrap_or(None));

        if let Some(ref peer_addr) = peer_device_addr {
            let mut lldp_d2d = conn
                .prepare(
                    "MATCH (a:Device {address: $src}), (b:Device {address: $dst}) \
                     MERGE (a)-[r:LLDP_NEIGHBOR {local_if: $lif, source: 'lldp', neighbor_key: $nkey}]->(b) \
                     SET r.remote_if = $rif, r.neighbor_id = $nid, r.evidence_id = $eid, r.lifecycle = 'active'",
                )
                .context("prepare LLDP_NEIGHBOR merge")?;
            let _ = conn.execute(
                &mut lldp_d2d,
                vec![
                    ("src", Value::String(bare.to_string())),
                    ("dst", Value::String(peer_addr.clone())),
                    ("lif", Value::String(local_if.to_string())),
                    ("rif", Value::String(port_id.clone())),
                    ("nid", Value::String(neighbor_id.to_string())),
                    ("nkey", Value::String(entry.record_key.clone())),
                    ("eid", Value::String(id.clone())),
                ],
            );
            debug!(src = %bare, dst = %peer_addr, local_if, "LLDP_NEIGHBOR D2D resolved");
        } else {
            let now_ns = u.timestamp_ns;
            if let Err(e) = upsert_host_endpoint(
                conn,
                &chassis_id,
                "unknown",
                &system_name,
                &chassis_id,
                "",
                "",
                "",
                "lldp",
                now_ns,
            ) {
                debug!(error = %e, chassis_id, "HostEndpoint upsert from LLDP skipped");
            } else {
                let local_iface_id = format!("{}:{local_if}", bare);
                if let Err(error) =
                    link_host_endpoint_to_interface(conn, &chassis_id, &local_iface_id)
                {
                    debug!(%error, chassis_id, local_iface_id, "LLDP HostEndpoint interface link skipped");
                }
                debug!(chassis_id, system_name, "HostEndpoint created from LLDP");
            }
        }
    }

    if project_topology && (!chassis_id.is_empty() || !system_name.is_empty()) {
        let peer_addr = if !chassis_id.is_empty() {
            &chassis_id
        } else {
            ""
        };
        if let Err(e) = crate::graph::common::upsert_entity_identity(
            conn,
            peer_addr,
            &system_name,
            &chassis_id,
            "",
            "lldp",
            u.timestamp_ns,
        ) {
            debug!(error = %e, chassis_id, "EntityIdentity update from LLDP skipped");
        }
    }

    info!(
        target = %u.target,
        local_if = %local_if,
        chassis_id = %chassis_id,
        system_name = %system_name,
        "LLDP neighbor written"
    );
    Ok(())
}

fn unique_device_address_for_hostname(
    conn: &Connection<'_>,
    hostname: &str,
) -> Result<Option<String>> {
    if hostname.is_empty() {
        return Ok(None);
    }
    let mut chk = conn
        .prepare("MATCH (d:Device {hostname: $hn}) RETURN d.address LIMIT 2")
        .context("prepare unique hostname lookup")?;
    let rows: Vec<String> = conn
        .execute(&mut chk, vec![("hn", Value::String(hostname.to_string()))])
        .context("execute unique hostname lookup")?
        .map(|row| read_str(&row[0]))
        .filter(|addr| !addr.is_empty())
        .collect();
    if rows.len() == 1 {
        Ok(rows.into_iter().next())
    } else {
        Ok(None)
    }
}

/// After writing an Interface node, check if any LldpNeighbor rows already exist
/// that reference this device+port from another node, and wire up CONNECTED_TO edges.
/// Called from write_interface so edges get built even when LLDP arrived first.
fn backfill_connected_to(conn: &Connection<'_>, local_addr: &str, local_if: &str) -> Result<()> {
    let mut find = conn
        .prepare(
            "MATCH (n:LldpNeighbor) \
         WHERE n.device_address = $addr AND n.local_if = $lif \
           AND coalesce(n.lifecycle, 'active') = 'active' \
           AND coalesce(n.ordering_state, 'ordered') <> 'conflicting' \
         RETURN n.system_name, n.port_id, n.id, n.port_id_subtype",
        )
        .context("prepare lldp lookup for backfill")?;
    let rows = conn
        .execute(
            &mut find,
            vec![
                ("addr", Value::String(local_addr.to_string())),
                ("lif", Value::String(local_if.to_string())),
            ],
        )
        .context("execute lldp lookup for backfill")?;

    for row in rows {
        let system_name = read_str(&row[0]);
        let port_id = read_str(&row[1]);
        let evidence_id = read_str(&row[2]);
        let subtype = read_str(&row[3]);
        if !system_name.is_empty() && !port_id.is_empty() && !evidence_id.is_empty() {
            let _ = try_connect_interfaces(
                conn,
                local_addr,
                local_if,
                &system_name,
                &port_id,
                is_mgmt_interface(local_if),
                &evidence_id,
                &subtype,
            );
        }
    }

    let mut find2 = conn
        .prepare(
            "MATCH (n:LldpNeighbor) \
         WHERE n.port_id = $lif \
           AND coalesce(n.lifecycle, 'active') = 'active' \
           AND coalesce(n.ordering_state, 'ordered') <> 'conflicting' \
         RETURN n.device_address, n.local_if, n.system_name, n.id, n.port_id_subtype",
        )
        .context("prepare reverse lldp lookup")?;
    let rows2 = conn
        .execute(
            &mut find2,
            vec![("lif", Value::String(local_if.to_string()))],
        )
        .context("execute reverse lldp lookup")?;

    for row in rows2 {
        let remote_addr = read_str(&row[0]);
        let remote_if = read_str(&row[1]);
        let system_name = read_str(&row[2]);
        let evidence_id = read_str(&row[3]);
        let subtype = read_str(&row[4]);
        if system_name.is_empty() || evidence_id.is_empty() {
            continue;
        }
        let _ = try_connect_interfaces(
            conn,
            &remote_addr,
            &remote_if,
            &system_name,
            local_if,
            is_mgmt_interface(&remote_if),
            &evidence_id,
            &subtype,
        );
    }

    Ok(())
}

/// Returns true when `if_name` is a management-plane interface that should produce
/// MGMT_LINK edges instead of fabric CONNECTED_TO edges.
fn is_mgmt_interface(if_name: &str) -> bool {
    let lo = if_name.to_lowercase();
    lo.starts_with("mgmt")
        || lo.starts_with("management")
        || lo == "eth0"
        || lo.starts_with("fxp0")
        || lo.starts_with("me0")
        || lo.starts_with("em0")
}

fn add_interface_projection_support(
    conn: &Connection<'_>,
    rel: &str,
    local_if_id: &str,
    remote_if_id: &str,
    evidence_id: &str,
) -> Result<()> {
    let lookup = format!(
        "MATCH (li:Interface {{id: $lid}})-[r:{rel}]->(ri:Interface {{id: $rid}}) \
         RETURN r.projection_owner, r.lldp_supporting_ids"
    );
    let mut stmt = conn
        .prepare(&lookup)
        .context("prepare interface projection lookup")?;
    let rows: Vec<(String, String)> = conn
        .execute(
            &mut stmt,
            vec![
                ("lid", Value::String(local_if_id.to_string())),
                ("rid", Value::String(remote_if_id.to_string())),
            ],
        )
        .context("execute interface projection lookup")?
        .map(|row| (read_str(&row[0]), read_str(&row[1])))
        .collect();
    if rows.len() > 1 {
        return Ok(());
    }
    if rows.is_empty() {
        let create = format!(
            "MATCH (li:Interface {{id: $lid}}), (ri:Interface {{id: $rid}}) \
             CREATE (li)-[:{rel} {{projection_owner: 'lldp_operational', lldp_supporting_ids: $support}}]->(ri)"
        );
        let mut create_stmt = conn
            .prepare(&create)
            .context("prepare LLDP-owned interface projection create")?;
        conn.execute(
            &mut create_stmt,
            vec![
                ("lid", Value::String(local_if_id.to_string())),
                ("rid", Value::String(remote_if_id.to_string())),
                (
                    "support",
                    Value::String(encode_support_ids(&[evidence_id.to_string()])),
                ),
            ],
        )
        .context("execute LLDP-owned interface projection create")?;
        return Ok(());
    }

    let (owner, support_raw) = &rows[0];
    if owner != "lldp_operational" {
        return Ok(());
    }
    let mut support = decode_support_ids(support_raw);
    if !support.iter().any(|id| id == evidence_id) {
        support.push(evidence_id.to_string());
        support.sort();
        support.dedup();
        let update = format!(
            "MATCH (li:Interface {{id: $lid}})-[r:{rel}]->(ri:Interface {{id: $rid}}) \
             SET r.lldp_supporting_ids = $support"
        );
        let mut update_stmt = conn
            .prepare(&update)
            .context("prepare LLDP interface support add")?;
        conn.execute(
            &mut update_stmt,
            vec![
                ("lid", Value::String(local_if_id.to_string())),
                ("rid", Value::String(remote_if_id.to_string())),
                ("support", Value::String(encode_support_ids(&support))),
            ],
        )
        .context("execute LLDP interface support add")?;
    }
    Ok(())
}

/// Resolve the remote Interface by a unique hostname+port_id and add exactly
/// this evidence id as support for a new LLDP-owned projection. Existing
/// relationships with unknown or non-LLDP ownership are never adopted or
/// deleted by LLDP lifecycle processing.
fn try_connect_interfaces(
    conn: &Connection<'_>,
    local_addr: &str,
    local_if: &str,
    remote_hostname: &str,
    remote_port_id: &str,
    is_mgmt: bool,
    evidence_id: &str,
    port_id_subtype: &str,
) -> Result<()> {
    if !crate::lldp_operational::port_subtype_is_interface_name(port_id_subtype) {
        return Ok(());
    }
    let Some(remote_addr) = unique_device_address_for_hostname(conn, remote_hostname)? else {
        return Ok(());
    };
    let local_if_id = format!("{}:{}", local_addr, local_if);
    let remote_if_id = format!("{}:{}", remote_addr, remote_port_id);
    add_interface_projection_support(
        conn,
        if is_mgmt { "MGMT_LINK" } else { "CONNECTED_TO" },
        &local_if_id,
        &remote_if_id,
        evidence_id,
    )
}

const VALID_ARCHETYPES: &[&str] = &[
    ARCHETYPE_DATA_CENTER,
    ARCHETYPE_CAMPUS_WIRED,
    ARCHETYPE_CAMPUS_WIRELESS,
    ARCHETYPE_SERVICE_PROVIDER,
    ARCHETYPE_HOME_LAB,
];

fn normalize_environment(mut env: EnvironmentRecord) -> Result<EnvironmentRecord> {
    env.name = env.name.trim().to_string();
    if env.name.is_empty() {
        anyhow::bail!("environment name is required");
    }
    env.id = env.id.trim().to_string();
    if env.id.is_empty() {
        env.id = site_id_from_name(&env.name);
    }
    env.archetype = env.archetype.trim().to_ascii_lowercase();
    if !VALID_ARCHETYPES.contains(&env.archetype.as_str()) {
        anyhow::bail!(
            "invalid archetype '{}'; valid values: {}",
            env.archetype,
            VALID_ARCHETYPES.join(", ")
        );
    }
    if env.metadata_json.trim().is_empty() {
        env.metadata_json = "{}".to_string();
    }
    if env.created_at_ns == 0 {
        env.created_at_ns = now_ns();
    }
    Ok(env)
}

fn upsert_environment_record(conn: &Connection<'_>, env: &EnvironmentRecord) -> Result<()> {
    let mut stmt = conn
        .prepare(
            "MERGE (e:Environment {id: $id}) \
             ON CREATE SET \
               e.name = $name, e.archetype = $archetype, \
               e.created_at = $ts, e.metadata_json = $metadata_json \
             ON MATCH SET \
               e.name = $name, e.archetype = $archetype, \
               e.metadata_json = $metadata_json",
        )
        .context("prepare Environment upsert")?;
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(env.id.clone())),
            ("name", Value::String(env.name.clone())),
            ("archetype", Value::String(env.archetype.clone())),
            ("ts", ts(env.created_at_ns)),
            ("metadata_json", Value::String(env.metadata_json.clone())),
        ],
    )
    .context("execute Environment upsert")?;
    Ok(())
}

fn link_site_to_environment(conn: &Connection<'_>, site_id: &str, env_id: &str) -> Result<()> {
    let mut clear = conn
        .prepare("MATCH (s:Site {id: $sid})-[r:BELONGS_TO_ENVIRONMENT]->(:Environment) DELETE r")
        .context("prepare BELONGS_TO_ENVIRONMENT clear")?;
    conn.execute(
        &mut clear,
        vec![("sid", Value::String(site_id.to_string()))],
    )
    .context("execute BELONGS_TO_ENVIRONMENT clear")?;

    let mut link = conn
        .prepare(
            "MATCH (s:Site {id: $sid}), (e:Environment {id: $eid}) \
             MERGE (s)-[:BELONGS_TO_ENVIRONMENT]->(e)",
        )
        .context("prepare BELONGS_TO_ENVIRONMENT edge")?;
    conn.execute(
        &mut link,
        vec![
            ("sid", Value::String(site_id.to_string())),
            ("eid", Value::String(env_id.to_string())),
        ],
    )
    .context("execute BELONGS_TO_ENVIRONMENT edge")?;
    Ok(())
}

fn normalize_site(mut site: SiteRecord) -> Result<SiteRecord> {
    site.name = site.name.trim().to_string();
    if site.name.is_empty() {
        anyhow::bail!("site name is required");
    }
    site.id = site.id.trim().to_string();
    if site.id.is_empty() {
        site.id = site_id_from_name(&site.name);
    }
    site.parent_id = site.parent_id.trim().to_string();
    site.kind = site.kind.trim().to_ascii_lowercase();
    if site.kind.is_empty() {
        site.kind = "unknown".to_string();
    }
    if site.metadata_json.trim().is_empty() {
        site.metadata_json = "{}".to_string();
    }
    site.environment_id = site.environment_id.trim().to_string();
    Ok(site)
}

pub fn site_id_from_name(name: &str) -> String {
    let mut slug = String::new();
    let mut last_was_dash = false;
    for ch in name.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
            last_was_dash = false;
        } else if !last_was_dash {
            slug.push('-');
            last_was_dash = true;
        }
    }
    let slug = slug.trim_matches('-');
    if slug.is_empty() {
        "site".to_string()
    } else {
        slug.to_string()
    }
}

/// Deterministic outcome of resolving a device's free-text `site` claim
/// against existing Site records. A free-text claim is NEVER treated as
/// an explicit stable site id — only display-name evidence and the
/// name-derived slug convention are consulted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SiteClaimResolution {
    /// Exactly one existing Site carries this display name — safe to
    /// link (covers slug-id sites, explicit-id imports and admin-created
    /// sites uniformly).
    Existing(String),
    /// No existing Site matches and the name-derived id is unclaimed —
    /// the caller may create the minimal name-derived record.
    NewSite { id: String },
    /// Ambiguous display name (multiple Sites share it) or a slug
    /// collision (the name-derived id belongs to an unrelated Site) —
    /// the claim must not be linked and no duplicate may be created.
    Unresolved,
}

/// Resolve a free-text site claim WITHOUT mutating the graph. Rules:
///
/// 1. UNIQUE exact display-name match → `Existing`. An ambiguous
///    display name is `Unresolved` even when one candidate happens to
///    own the name-derived id — a free-text claim cannot pick a branch.
/// 2. No name match → inspect the name-derived id (`site_id_from_name`):
///    if a Site already owns that id under a DIFFERENT display name the
///    claim is a slug collision → `Unresolved` (never link the unrelated
///    site, never create a duplicate under a taken id).
/// 3. Otherwise → `NewSite` with the name-derived id.
///
/// Explicit stable site ids remain the domain of the site admin API
/// (`upsert_site`); this resolver intentionally has no id-lookup tier.
pub(crate) fn resolve_site_claim(
    conn: &Connection<'_>,
    site_name: &str,
) -> Result<SiteClaimResolution> {
    let name_matches = site_ids_named(conn, site_name)?;
    match name_matches.as_slice() {
        [id] => return Ok(SiteClaimResolution::Existing(id.clone())),
        [] => {}
        _ => {
            tracing::warn!(
                site = %site_name,
                matches = name_matches.len(),
                "device site claim is ambiguous; no Site created and no LOCATED_AT written"
            );
            return Ok(SiteClaimResolution::Unresolved);
        }
    }

    let slug = site_id_from_name(site_name);
    if site_id_exists(conn, &slug)? {
        tracing::warn!(
            site = %site_name,
            slug = %slug,
            "device site claim collides with an unrelated Site id; no Site created and no LOCATED_AT written"
        );
        return Ok(SiteClaimResolution::Unresolved);
    }
    Ok(SiteClaimResolution::NewSite { id: slug })
}

/// BN-015-U2: resolve a device's free-text `site` claim to a Site id
/// for `LOCATED_AT` linking WITHOUT ever mutating an existing Site
/// record. See `resolve_site_claim` for the deterministic rules; this
/// wrapper additionally creates the minimal name-derived Site record
/// for the `NewSite` outcome (same shape the sync has always produced
/// for genuinely new sites). Existing Sites are never overwritten:
/// hierarchy, parent, kind, coordinates, environment and metadata are
/// preserved byte-for-byte.
fn ensure_target_site(
    conn: &Connection<'_>,
    site_name: &str,
    now: Value,
) -> Result<Option<String>> {
    let site_id = match resolve_site_claim(conn, site_name)? {
        SiteClaimResolution::Existing(id) => return Ok(Some(id)),
        SiteClaimResolution::Unresolved => return Ok(None),
        SiteClaimResolution::NewSite { id } => id,
    };

    let site = SiteRecord {
        id: site_id.clone(),
        name: site_name.to_string(),
        parent_id: String::new(),
        kind: "unknown".to_string(),
        lat: 0.0,
        lon: 0.0,
        metadata_json: "{}".to_string(),
        environment_id: String::new(),
    };
    // Create-only upsert: identical to the NetBox backfill
    // pattern — ON CREATE sets the defaults, ON MATCH touches
    // nothing but updated_at so an existing record's fields
    // and PARENT_OF edges are never rewritten.
    let mut stmt = conn
        .prepare(
            "MERGE (s:Site {id: $id}) \
             ON CREATE SET s.name = $name, s.parent_id = '', s.kind = 'unknown', \
                           s.lat = 0.0, s.lon = 0.0, s.metadata_json = '{}', \
                           s.updated_at = $ts \
             ON MATCH SET s.updated_at = $ts",
        )
        .context("prepare target Site ensure")?;
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(site.id.clone())),
            ("name", Value::String(site.name.clone())),
            ("ts", now),
        ],
    )
    .context("execute target Site ensure")?;
    Ok(Some(site.id))
}

fn site_id_exists(conn: &Connection<'_>, site_id: &str) -> Result<bool> {
    let mut stmt = conn
        .prepare("MATCH (s:Site {id: $id}) RETURN s.id LIMIT 1")
        .context("prepare Site id lookup")?;
    Ok(conn
        .execute(&mut stmt, vec![("id", Value::String(site_id.to_string()))])
        .context("execute Site id lookup")?
        .next()
        .is_some())
}

fn site_ids_named(conn: &Connection<'_>, name: &str) -> Result<Vec<String>> {
    let mut stmt = conn
        .prepare("MATCH (s:Site {name: $name}) RETURN s.id")
        .context("prepare Site name lookup")?;
    Ok(conn
        .execute(&mut stmt, vec![("name", Value::String(name.to_string()))])
        .context("execute Site name lookup")?
        .into_iter()
        .map(|row| read_str(&row[0]))
        .collect())
}

fn upsert_site_record(conn: &Connection<'_>, site: &SiteRecord, now: Value) -> Result<()> {
    validate_site_hierarchy(conn, site)?;

    let mut stmt = conn
        .prepare(
            "MERGE (s:Site {id: $id}) \
         ON CREATE SET \
           s.name = $name, s.parent_id = $parent_id, s.kind = $kind, \
           s.lat = $lat, s.lon = $lon, s.metadata_json = $metadata_json, s.updated_at = $ts \
         ON MATCH SET \
           s.name = $name, s.parent_id = $parent_id, s.kind = $kind, \
           s.lat = $lat, s.lon = $lon, s.metadata_json = $metadata_json, s.updated_at = $ts",
        )
        .context("prepare Site upsert")?;
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(site.id.clone())),
            ("name", Value::String(site.name.clone())),
            ("parent_id", Value::String(site.parent_id.clone())),
            ("kind", Value::String(site.kind.clone())),
            ("lat", Value::Double(site.lat)),
            ("lon", Value::Double(site.lon)),
            ("metadata_json", Value::String(site.metadata_json.clone())),
            ("ts", now),
        ],
    )
    .context("execute Site upsert")?;

    let mut clear_parent = conn
        .prepare("MATCH (:Site)-[r:PARENT_OF]->(s:Site {id: $id}) DELETE r")
        .context("prepare PARENT_OF clear")?;
    conn.execute(
        &mut clear_parent,
        vec![("id", Value::String(site.id.clone()))],
    )
    .context("execute PARENT_OF clear")?;

    if !site.parent_id.is_empty() && site.parent_id != site.id {
        let mut parent_edge = conn
            .prepare(
                "MATCH (p:Site {id: $parent_id}), (s:Site {id: $id}) \
             MERGE (p)-[:PARENT_OF]->(s)",
            )
            .context("prepare PARENT_OF edge")?;
        conn.execute(
            &mut parent_edge,
            vec![
                ("parent_id", Value::String(site.parent_id.clone())),
                ("id", Value::String(site.id.clone())),
            ],
        )
        .context("execute PARENT_OF edge")?;
    }

    if !site.environment_id.is_empty() {
        link_site_to_environment(conn, &site.id, &site.environment_id)?;
    }

    Ok(())
}

fn validate_site_hierarchy(conn: &Connection<'_>, site: &SiteRecord) -> Result<()> {
    if site.parent_id.is_empty() {
        return Ok(());
    }
    if site.parent_id == site.id {
        anyhow::bail!("site parent_id cannot reference itself");
    }

    let mut seen = HashSet::from([site.id.clone()]);
    let mut current = site.parent_id.clone();
    let mut depth = 0usize;

    while !current.is_empty() {
        if !seen.insert(current.clone()) {
            anyhow::bail!("site hierarchy contains a cycle at '{current}'");
        }
        depth += 1;
        if depth > MAX_SITE_HIERARCHY_DEPTH {
            anyhow::bail!("site hierarchy depth exceeds {MAX_SITE_HIERARCHY_DEPTH}");
        }

        let Some(parent_id) = read_site_parent_id(conn, &current)? else {
            break;
        };
        current = parent_id;
    }

    Ok(())
}

fn read_site_parent_id(conn: &Connection<'_>, site_id: &str) -> Result<Option<String>> {
    let mut stmt = conn
        .prepare("MATCH (s:Site {id: $id}) RETURN s.parent_id")
        .context("prepare Site parent lookup")?;
    let rows = conn
        .execute(&mut stmt, vec![("id", Value::String(site_id.to_string()))])
        .context("execute Site parent lookup")?
        .collect::<Vec<_>>();
    Ok(rows.first().map(|row| read_str(&row[0])))
}

/// Transactionally reconcile a device's `LOCATED_AT` association.
///
/// * `resolved_site_id = Some(id)` — replace any existing edge with a
///   single edge to that Site (the Site must already exist).
/// * `resolved_site_id = None, clear_site_claim = false` — remove all
///   `LOCATED_AT` edges but keep the mirrored `d.site` claim string
///   (present-but-unresolvable claim: explicit unknown, not stale).
/// * `resolved_site_id = None, clear_site_claim = true` — explicit
///   clear: also blank `d.site` so claim-driven backfills cannot
///   resurrect the association.
///
/// The delete + optional re-link (+ optional claim clear) run inside a
/// single write transaction so a failure cannot leave a half-applied
/// association.
fn update_device_site(
    conn: &Connection<'_>,
    device_address: &str,
    resolved_site_id: Option<&str>,
    clear_site_claim: bool,
) -> Result<()> {
    conn.query("BEGIN TRANSACTION")
        .context("begin device site update")?;
    let outcome = (|| -> Result<()> {
        let mut clear = conn
            .prepare("MATCH (d:Device {address: $addr})-[r:LOCATED_AT]->(:Site) DELETE r")
            .context("prepare LOCATED_AT clear")?;
        conn.execute(
            &mut clear,
            vec![("addr", Value::String(device_address.to_string()))],
        )
        .context("execute LOCATED_AT clear")?;

        if clear_site_claim {
            let mut clear_claim = conn
                .prepare("MATCH (d:Device {address: $addr}) SET d.site = ''")
                .context("prepare device site claim clear")?;
            conn.execute(
                &mut clear_claim,
                vec![("addr", Value::String(device_address.to_string()))],
            )
            .context("execute device site claim clear")?;
        }

        if let Some(site_id) = resolved_site_id {
            let mut link = conn
                .prepare(
                    "MATCH (d:Device {address: $addr}), (s:Site {id: $site_id}) \
                     MERGE (d)-[:LOCATED_AT]->(s)",
                )
                .context("prepare LOCATED_AT edge")?;
            conn.execute(
                &mut link,
                vec![
                    ("addr", Value::String(device_address.to_string())),
                    ("site_id", Value::String(site_id.to_string())),
                ],
            )
            .context("execute LOCATED_AT edge")?;
        }
        Ok(())
    })();
    match outcome {
        Ok(()) => conn
            .query("COMMIT")
            .context("commit device site update")
            .map(|_| ()),
        Err(error) => {
            let _ = conn.query("ROLLBACK");
            Err(error)
        }
    }
}

fn site_from_row(row: Vec<Value>) -> SiteRecord {
    SiteRecord {
        id: read_str(&row[0]),
        name: read_str(&row[1]),
        parent_id: read_str(&row[2]),
        kind: read_str(&row[3]),
        lat: read_f64(&row[4]),
        lon: read_f64(&row[5]),
        metadata_json: read_str(&row[6]),
        environment_id: if row.len() > 7 {
            read_str(&row[7])
        } else {
            String::new()
        },
    }
}

fn environment_from_row(row: Vec<Value>) -> EnvironmentRecord {
    EnvironmentRecord {
        id: read_str(&row[0]),
        name: read_str(&row[1]),
        archetype: read_str(&row[2]),
        created_at_ns: read_ts_ns(&row[3]),
        metadata_json: read_str(&row[4]),
    }
}

/// Current ownership markers on the canonical interface projection.
/// Empty fields mean no authority-qualified projection exists.
#[derive(Debug, Clone, Default)]
pub struct CriticalInterfaceProjectionState {
    pub observation_id: String,
    pub device_identity: String,
    pub observation_scope: String,
}

struct InterfaceOperProjection {
    oper_status: Option<String>,
    observation_epoch: String,
    observation_sequence: i64,
    observation_id: String,
    authority_epoch: i64,
    authority_instance: i64,
    collector_session_generation: i64,
    execution_generation: i64,
    device_identity: String,
    observation_scope: String,
    projection_authority_state: String,
}

impl Default for InterfaceOperProjection {
    fn default() -> Self {
        Self {
            oper_status: None,
            observation_epoch: String::new(),
            observation_sequence: 0,
            observation_id: String::new(),
            authority_epoch: 0,
            authority_instance: 0,
            collector_session_generation: 0,
            execution_generation: 0,
            device_identity: String::new(),
            observation_scope: String::new(),
            projection_authority_state: "legacy".to_string(),
        }
    }
}

fn critical_projection_is_stale(
    projection: &InterfaceOperProjection,
    metadata: &crate::telemetry::CriticalObservationMetadata,
) -> bool {
    // Durable evidence classified stale at admission is historical regardless
    // of whether any positioned graph fence exists. Absence of a fence must
    // never promote it into authoritative current state.
    if metadata.lifecycle == crate::observation::ObservationLifecycle::StaleEvidence.as_str() {
        return true;
    }
    if projection.observation_epoch.is_empty() {
        return false;
    }
    // A different canonical device may share a legacy management-address key
    // only when the graph schema cannot represent both scoped subjects. Never
    // let that unsupported second subject overwrite the existing authoritative
    // entity; suppress it explicitly instead of creating a parallel identity.
    if !projection.device_identity.is_empty()
        && !metadata.device_identity.is_empty()
        && (projection.device_identity != metadata.device_identity
            || projection.observation_scope != metadata.scope)
    {
        return true;
    }
    let incoming: crate::observation::AuthorityPosition = (
        metadata.authority_epoch,
        metadata.authority_instance,
        metadata.collector_session_generation,
        metadata.execution_generation,
        metadata.collector_epoch.clone(),
        metadata.collector_sequence,
    );
    let current: crate::observation::AuthorityPosition = (
        projection.authority_epoch.max(0) as u64,
        projection.authority_instance.max(0) as u64,
        projection.collector_session_generation.max(0) as u64,
        projection.execution_generation.max(0) as u64,
        projection.observation_epoch.clone(),
        projection.observation_sequence.max(0) as u64,
    );
    crate::observation::authority_position_cmp(&incoming, &current) != std::cmp::Ordering::Greater
}

fn observation_write_params(
    metadata: Option<&crate::telemetry::CriticalObservationMetadata>,
) -> Vec<(&'static str, Value)> {
    if let Some(m) = metadata {
        vec![
            ("obs_epoch", Value::String(m.collector_epoch.clone())),
            ("obs_seq", Value::Int64(m.collector_sequence as i64)),
            ("obs_id", Value::String(m.observation_id.clone())),
            ("obs_device", Value::String(m.device_identity.clone())),
            ("obs_scope", Value::String(m.scope.clone())),
            ("auth_epoch", Value::Int64(m.authority_epoch as i64)),
            ("auth_instance", Value::Int64(m.authority_instance as i64)),
            (
                "session_gen",
                Value::Int64(m.collector_session_generation as i64),
            ),
            ("exec_gen", Value::Int64(m.execution_generation as i64)),
            ("auth_state", Value::String("positioned".to_string())),
        ]
    } else {
        vec![
            ("obs_epoch", Value::String(String::new())),
            ("obs_seq", Value::Int64(0)),
            ("obs_id", Value::String(String::new())),
            ("obs_device", Value::String(String::new())),
            ("obs_scope", Value::String(String::new())),
            ("auth_epoch", Value::Int64(0)),
            ("auth_instance", Value::Int64(0)),
            ("session_gen", Value::Int64(0)),
            ("exec_gen", Value::Int64(0)),
        ]
    }
}

fn critical_observation_positioned(
    conn: &Connection<'_>,
    id: &str,
    u: &TelemetryUpdate,
) -> Result<(InterfaceOperProjection, bool)> {
    let projection = read_interface_oper_projection(conn, id)?;
    let stale = if u.critical_observation.is_none() {
        // Once a subject carries positioned critical evidence, an unpositioned
        // legacy/best-effort update must not silently overwrite it and leave
        // the newer critical fence in place. Such an update is lower-authority
        // evidence, not a same-domain replay.
        !projection.observation_epoch.is_empty()
    } else {
        u.critical_observation
            .as_ref()
            .is_some_and(|m| critical_projection_is_stale(&projection, m))
    };
    Ok((projection, stale))
}

fn interface_projection_id(_u: &TelemetryUpdate, bare: &str, if_name: &str) -> String {
    // One canonical interface entity is shared by ordinary, native and
    // critical evidence. Critical observations augment that entity and use
    // authority/source-position fencing for freshness; they never create a
    // parallel `crit-if` graph identity. The existing graph schema has no
    // namespace dimension beyond the registry's canonical-address uniqueness;
    // unsupported cross-scope subject conflicts are suppressed by the fence
    // rather than silently represented as duplicate competing nodes.
    format!("{}:{}", bare, if_name)
}

fn critical_observation_json(u: &TelemetryUpdate) -> JsonValue {
    u.critical_observation
        .as_ref()
        .map_or(JsonValue::Null, |m| {
            serde_json::json!({
                "observation_id": m.observation_id,
                "observation_class": m.observation_class,
                "collector_id": m.collector_id,
                "collector_epoch": m.collector_epoch,
                "collector_sequence": m.collector_sequence,
                "collector_received_at_ns": m.collector_received_at_ns,
                "core_received_at_ns": m.core_received_at_ns,
                "durable_accepted_at_ns": m.durable_accepted_at_ns,
                "event_time_quality": m.event_time_quality,
                "device_identity": m.device_identity,
                "scope": m.scope,
                "authority_epoch": m.authority_epoch,
                "authority_instance": m.authority_instance,
                "collector_session_generation": m.collector_session_generation,
                "execution_generation": m.execution_generation,
                "lifecycle": m.lifecycle,
            })
        })
}

fn emit_oper_status_event(
    conn: &Connection<'_>,
    u: &TelemetryUpdate,
    if_name: &str,
    oper_status: &str,
    event_tx: &broadcast::Sender<BonsaiEvent>,
    corr_buf: &CorrelationBuffer,
    post_commit_outbox: &mut Vec<BonsaiEvent>,
) -> Result<()> {
    let bare = crate::registry::strip_port(&u.target);
    let id = interface_projection_id(u, bare, if_name);
    let normalized_oper_status = oper_status.to_ascii_lowercase();
    let (projection, stale) = critical_observation_positioned(conn, &id, u)?;
    if stale {
        metrics::counter!("bonsai_critical_projection_stale_suppressed_total", "kind" => "interface_oper_state").increment(1);
        debug!(target=%u.target, if_name, "stale critical interface projection suppressed");
        return Ok(());
    }
    let previous_oper_status = projection.oper_status;

    upsert_device(
        conn,
        &u.target,
        &u.vendor,
        &u.hostname,
        "",
        "",
        ts(u.timestamp_ns),
    )?;

    let has_observation_position = u.critical_observation.is_some();
    let query = if has_observation_position {
        "MERGE (i:Interface {id: $id}) \
         ON CREATE SET \
           i.device_address = $addr, i.name = $name, \
           i.oper_status = $oper_status, i.updated_at = $ts, \
           i.observation_epoch = $obs_epoch, i.observation_sequence = $obs_seq, \
           i.observation_id = $obs_id, i.device_identity = $obs_device, \
           i.observation_scope = $obs_scope, \
           i.authority_epoch = $auth_epoch, i.authority_instance = $auth_instance, \
           i.collector_session_generation = $session_gen, \
           i.execution_generation = $exec_gen, \
           i.projection_authority_state = $auth_state \
         ON MATCH SET \
           i.oper_status = $oper_status, i.updated_at = $ts, \
           i.observation_epoch = $obs_epoch, i.observation_sequence = $obs_seq, \
           i.observation_id = $obs_id, i.device_identity = $obs_device, \
           i.observation_scope = $obs_scope, \
           i.authority_epoch = $auth_epoch, i.authority_instance = $auth_instance, \
           i.collector_session_generation = $session_gen, \
           i.execution_generation = $exec_gen, \
           i.projection_authority_state = $auth_state"
    } else {
        "MERGE (i:Interface {id: $id}) \
         ON CREATE SET \
           i.device_address = $addr, i.name = $name, \
           i.oper_status = $oper_status, i.updated_at = $ts \
         ON MATCH SET \
           i.oper_status = $oper_status, i.updated_at = $ts"
    };
    let mut stmt = conn
        .prepare(query)
        .context("prepare interface oper-status upsert")?;
    let mut params = vec![
        ("id", Value::String(id.clone())),
        ("addr", Value::String(bare.to_string())),
        ("name", Value::String(if_name.to_string())),
        ("oper_status", Value::String(normalized_oper_status.clone())),
        ("ts", ts(u.timestamp_ns)),
    ];
    if has_observation_position {
        params.extend(observation_write_params(u.critical_observation.as_ref()));
    }
    conn.execute(&mut stmt, params)
        .context("execute interface oper-status upsert")?;

    let mut edge_stmt = conn
        .prepare(
            "MATCH (d:Device {address: $addr}), (i:Interface {id: $id}) \
             MERGE (d)-[:HAS_INTERFACE]->(i)",
        )
        .context("prepare device-interface edge")?;
    conn.execute(
        &mut edge_stmt,
        vec![
            ("addr", Value::String(bare.to_string())),
            ("id", Value::String(id)),
        ],
    )
    .context("execute device-interface edge")?;

    let lifecycle = u
        .critical_observation
        .as_ref()
        .map(|m| m.lifecycle.as_str())
        .unwrap_or_default();
    let transition_witnessed = u
        .critical_observation
        .as_ref()
        .is_none_or(|m| m.lifecycle.is_empty() || m.lifecycle == "observed_transition");
    if previous_oper_status.as_deref() == Some(normalized_oper_status.as_str())
        || !transition_witnessed
    {
        if !transition_witnessed && !lifecycle.is_empty() {
            let mut detail = serde_json::json!({
                "if_name": if_name,
                "interface_name": if_name,
                "old_state": previous_oper_status.clone().unwrap_or_default(),
                "new_state": normalized_oper_status.clone(),
                "oper_status": normalized_oper_status.clone(),
                "baseline": true,
            });
            detail["critical_observation"] = critical_observation_json(u);
            let event_type = match lifecycle {
                "reconnect_baseline" => "interface_oper_status_baseline",
                "baseline_observation" | "initial_baseline" => "interface_oper_status_baseline",
                _ => "interface_oper_status_lifecycle",
            };
            let event = BonsaiEvent {
                device_address: bare.to_string(),
                event_type: event_type.to_string(),
                detail_json: detail.to_string(),
                occurred_at_ns: u.timestamp_ns,
                state_change_event_id: String::new(),
                source_type: "gnmi".to_string(),
            };
            if u.critical_observation.is_some() {
                post_commit_outbox.push(event);
            } else if event_tx.send(event).is_err() {
                metrics::counter!("bonsai_broadcast_drops_total").increment(1);
            }
        }
        debug!(
            target = %u.target,
            if_name,
            oper_status = %normalized_oper_status,
            lifecycle,
            "interface oper-status transition event suppressed"
        );
        return Ok(());
    }

    let event_type = match normalized_oper_status.as_str() {
        "down" => "interface_down",
        "up" => "interface_up",
        _ => "interface_oper_status_change",
    };
    let mut detail_value = serde_json::json!({
        "if_name": if_name,
        "interface_name": if_name,
        "old_state": previous_oper_status.clone().unwrap_or_default(),
        "new_state": normalized_oper_status,
        "oper_status": normalized_oper_status,
    });
    detail_value["critical_observation"] = critical_observation_json(u);
    let detail = detail_value.to_string();
    debug!(target = %u.target, if_name, oper_status, "interface oper-status event emitted");
    if u.critical_observation.is_some() {
        write_state_change_event_post_commit(
            conn,
            &u.target,
            event_type,
            &detail,
            "gnmi",
            ts(u.timestamp_ns),
            u.timestamp_ns,
            event_tx,
            corr_buf,
            post_commit_outbox,
        )?;
    } else {
        write_state_change_event(
            conn,
            &u.target,
            event_type,
            &detail,
            "gnmi",
            ts(u.timestamp_ns),
            u.timestamp_ns,
            event_tx,
            corr_buf,
        )?;
    }
    consume_critical_write_fault_for_test(u)?;
    Ok(())
}

/// Project an explicit gNMI delete for the critical interface oper-state
/// family. The interface is not erased: its current oper evidence becomes the
/// explicit unknown/withdrawn state and the durable receipt journal retains
/// the original tombstone. Source-position fencing makes replay idempotent.
fn emit_oper_status_withdrawal(
    conn: &Connection<'_>,
    u: &TelemetryUpdate,
    if_name: &str,
    event_tx: &broadcast::Sender<BonsaiEvent>,
    corr_buf: &CorrelationBuffer,
    post_commit_outbox: &mut Vec<BonsaiEvent>,
) -> Result<()> {
    let bare = crate::registry::strip_port(&u.target);
    let id = interface_projection_id(u, bare, if_name);
    let (projection, stale) = critical_observation_positioned(conn, &id, u)?;
    if stale {
        metrics::counter!("bonsai_critical_projection_stale_suppressed_total", "kind" => "interface_oper_state_delete").increment(1);
        return Ok(());
    }
    let previous_oper_status = projection.oper_status;

    upsert_device(
        conn,
        &u.target,
        &u.vendor,
        &u.hostname,
        "",
        "",
        ts(u.timestamp_ns),
    )?;
    let mut stmt = conn
        .prepare(
            "MERGE (i:Interface {id: $id}) \
             ON CREATE SET \
               i.device_address = $addr, i.name = $name, \
               i.oper_status = 'unknown', i.updated_at = $ts, \
               i.observation_epoch = $obs_epoch, i.observation_sequence = $obs_seq, \
               i.observation_id = $obs_id, i.device_identity = $obs_device, \
               i.observation_scope = $obs_scope, \
               i.authority_epoch = $auth_epoch, i.authority_instance = $auth_instance, \
               i.collector_session_generation = $session_gen, \
               i.execution_generation = $exec_gen, \
               i.projection_authority_state = $auth_state \
             ON MATCH SET \
               i.oper_status = 'unknown', i.updated_at = $ts, \
               i.observation_epoch = $obs_epoch, i.observation_sequence = $obs_seq, \
               i.observation_id = $obs_id, i.device_identity = $obs_device, \
               i.observation_scope = $obs_scope, \
               i.authority_epoch = $auth_epoch, i.authority_instance = $auth_instance, \
               i.collector_session_generation = $session_gen, \
               i.execution_generation = $exec_gen, \
               i.projection_authority_state = $auth_state",
        )
        .context("prepare interface withdrawal upsert")?;
    let mut params = vec![
        ("id", Value::String(id.clone())),
        ("addr", Value::String(bare.to_string())),
        ("name", Value::String(if_name.to_string())),
        ("ts", ts(u.timestamp_ns)),
    ];
    params.extend(observation_write_params(u.critical_observation.as_ref()));
    conn.execute(&mut stmt, params)
        .context("execute interface withdrawal upsert")?;

    let mut edge_stmt = conn
        .prepare(
            "MATCH (d:Device {address: $addr}), (i:Interface {id: $id}) \
             MERGE (d)-[:HAS_INTERFACE]->(i)",
        )
        .context("prepare device-interface withdrawal edge")?;
    conn.execute(
        &mut edge_stmt,
        vec![
            ("addr", Value::String(bare.to_string())),
            ("id", Value::String(id)),
        ],
    )
    .context("execute device-interface withdrawal edge")?;

    if previous_oper_status.as_deref() == Some("unknown") {
        return Ok(());
    }
    let mut detail_value = serde_json::json!({
        "if_name": if_name,
        "interface_name": if_name,
        "old_state": previous_oper_status.unwrap_or_default(),
        "new_state": "unknown",
        "withdrawal": true,
    });
    detail_value["critical_observation"] = critical_observation_json(u);
    let detail = detail_value.to_string();
    if u.critical_observation.is_some() {
        write_state_change_event_post_commit(
            conn,
            &u.target,
            "interface_oper_status_withdrawn",
            &detail,
            "gnmi",
            ts(u.timestamp_ns),
            u.timestamp_ns,
            event_tx,
            corr_buf,
            post_commit_outbox,
        )?;
    } else {
        write_state_change_event(
            conn,
            &u.target,
            "interface_oper_status_withdrawn",
            &detail,
            "gnmi",
            ts(u.timestamp_ns),
            u.timestamp_ns,
            event_tx,
            corr_buf,
        )?;
    }
    Ok(())
}

fn read_projection_i64(value: &Value, field: &str, id: &str) -> Result<i64> {
    match value {
        Value::Int64(n) => Ok(*n),
        Value::Null(_) => Ok(0),
        other => anyhow::bail!(
            "interface projection '{id}' has unexpected type for required authority field {field}: {other:?}"
        ),
    }
}

fn read_projection_string(value: &Value, field: &str, id: &str) -> Result<String> {
    match value {
        Value::String(s) => Ok(s.clone()),
        Value::Null(_) => Ok(String::new()),
        other => anyhow::bail!(
            "interface projection '{id}' has unexpected type for required projection field {field}: {other:?}"
        ),
    }
}

/// Validate the authority shape read from the canonical interface. The four
/// zero values produced by the schema migration are the explicit legacy
/// pre-authority shape and are interpreted as an unpositioned projection.
/// A mixture of populated and absent rank fields — or position markers without
/// their required counterparts — is contradictory metadata and must fail
/// closed rather than letting older evidence overwrite current state.
fn validate_interface_oper_projection(
    id: &str,
    projection: &mut InterfaceOperProjection,
) -> Result<()> {
    let ranks = [
        projection.authority_epoch,
        projection.authority_instance,
        projection.collector_session_generation,
        projection.execution_generation,
    ];
    if ranks.iter().any(|rank| *rank < 0) || projection.observation_sequence < 0 {
        anyhow::bail!("interface projection '{id}' has negative authority/source metadata");
    }
    let any_rank = ranks.iter().any(|rank| *rank != 0);
    let all_ranks = ranks.iter().all(|rank| *rank != 0);
    let has_position_marker = !projection.observation_epoch.is_empty()
        || projection.observation_sequence != 0
        || !projection.observation_id.is_empty();

    match projection.projection_authority_state.as_str() {
        // Rows present before authority-qualified projection existed are the
        // only legacy no-fence shape. Their partial source/order markers are
        // evidence metadata, not authority over a verified replacement.
        "legacy" => {
            if any_rank {
                anyhow::bail!(
                    "interface projection '{id}' has legacy state with populated authority metadata"
                );
            }
            if has_position_marker {
                projection.observation_epoch.clear();
                projection.observation_sequence = 0;
                projection.observation_id.clear();
                projection.device_identity.clear();
                projection.observation_scope.clear();
            }
        }
        // Once the fence is established, all authority rank fields and the
        // complete source position are required. Zeroed or partially populated
        // metadata is corruption/incomplete migration state and fails closed.
        "positioned" => {
            if !all_ranks {
                anyhow::bail!("interface projection '{id}' has incomplete authority metadata");
            }
            if projection.observation_epoch.is_empty()
                || projection.observation_sequence <= 0
                || projection.observation_id.is_empty()
            {
                anyhow::bail!(
                    "interface projection '{id}' has authority metadata without complete source position"
                );
            }
        }
        other => anyhow::bail!(
            "interface projection '{id}' has unknown projection authority state '{other}'"
        ),
    }
    Ok(())
}

fn read_interface_oper_projection(
    conn: &Connection<'_>,
    id: &str,
) -> Result<InterfaceOperProjection> {
    let mut stmt = conn
        .prepare(
            "MATCH (i:Interface {id: $id}) \
             RETURN i.oper_status, i.observation_epoch, i.observation_sequence,
                    i.observation_id, i.authority_epoch, i.authority_instance,
                    i.collector_session_generation, i.execution_generation,
                    i.device_identity, i.observation_scope, i.projection_authority_state",
        )
        .context("prepare interface oper-status lookup")?;
    let rows = conn
        .execute(&mut stmt, vec![("id", Value::String(id.to_string()))])
        .context("execute interface oper-status lookup")?
        .collect::<Vec<_>>();
    let mut projection = if let Some(row) = rows.first() {
        InterfaceOperProjection {
            oper_status: Some(read_str(&row[0])).filter(|v| !v.is_empty()),
            observation_epoch: read_projection_string(&row[1], "observation_epoch", id)?,
            observation_sequence: read_projection_i64(&row[2], "observation_sequence", id)?,
            observation_id: read_projection_string(&row[3], "observation_id", id)?,
            authority_epoch: read_projection_i64(&row[4], "authority_epoch", id)?,
            authority_instance: read_projection_i64(&row[5], "authority_instance", id)?,
            collector_session_generation: read_projection_i64(
                &row[6],
                "collector_session_generation",
                id,
            )?,
            execution_generation: read_projection_i64(&row[7], "execution_generation", id)?,
            device_identity: read_projection_string(&row[8], "device_identity", id)?,
            observation_scope: read_projection_string(&row[9], "observation_scope", id)?,
            projection_authority_state: read_projection_string(
                &row[10],
                "projection_authority_state",
                id,
            )?,
        }
    } else {
        InterfaceOperProjection::default()
    };
    validate_interface_oper_projection(id, &mut projection)?;
    Ok(projection)
}

// ── diagnostic query (callable from main after startup) ──────────────────────

pub fn log_graph_summary(db: &Database) {
    let Ok(conn) = Connection::new(db) else {
        return;
    };
    for (label, q) in [
        ("devices", "MATCH (n:Device) RETURN count(n)"),
        ("interfaces", "MATCH (n:Interface) RETURN count(n)"),
        ("bgp-neighbors", "MATCH (n:BgpNeighbor) RETURN count(n)"),
        ("bfd-sessions", "MATCH (n:BfdSession) RETURN count(n)"),
        ("lldp-neighbors", "MATCH (n:LldpNeighbor) RETURN count(n)"),
        (
            "connected-to",
            "MATCH ()-[r:CONNECTED_TO]->() RETURN count(r)",
        ),
        (
            "state-change-events",
            "MATCH (n:StateChangeEvent) RETURN count(n)",
        ),
        (
            "detection-events",
            "MATCH (n:DetectionEvent) RETURN count(n)",
        ),
        ("remediations", "MATCH (n:Remediation) RETURN count(n)"),
        (
            "remediation-trust-marks",
            "MATCH (n:RemediationTrustMark) RETURN count(n)",
        ),
        (
            "subscription-status",
            "MATCH (n:SubscriptionStatus) RETURN count(n)",
        ),
    ] {
        match conn.query(q) {
            Ok(mut r) => {
                if let Some(row) = r.next() {
                    info!(label, count = ?row[0], "graph summary");
                }
            }
            Err(e) => warn!(label, error = %e, "summary query failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::TelemetryUpdate;
    use tokio::time::{Duration, timeout};

    fn temp_graph_path(label: &str) -> String {
        std::env::temp_dir()
            .join(format!("bonsai-{}-{}", label, Uuid::new_v4()))
            .to_string_lossy()
            .into_owned()
    }

    fn metric_test_elem(name: &str, key: Option<(&str, &str)>) -> crate::proto::gnmi::PathElem {
        let mut keys = std::collections::HashMap::new();
        if let Some((k, v)) = key {
            keys.insert(k.to_string(), v.to_string());
        }
        crate::proto::gnmi::PathElem {
            name: name.to_string(),
            key: keys,
        }
    }

    fn metric_test_path(interface: &str, speed: bool, leaf: &str) -> crate::proto::gnmi::Path {
        let mut elem = vec![
            metric_test_elem("openconfig-interfaces:interfaces", None),
            metric_test_elem("openconfig-interfaces:interface", Some(("name", interface))),
        ];
        if speed {
            elem.push(metric_test_elem("openconfig-if-ethernet:ethernet", None));
            elem.push(metric_test_elem("openconfig-if-ethernet:state", None));
            elem.push(metric_test_elem(
                &format!("openconfig-if-ethernet:{leaf}"),
                None,
            ));
        } else {
            elem.push(metric_test_elem("openconfig-interfaces:state", None));
            elem.push(metric_test_elem("openconfig-interfaces:counters", None));
            elem.push(metric_test_elem(
                &format!("openconfig-interfaces:{leaf}"),
                None,
            ));
        }
        crate::proto::gnmi::Path {
            origin: "openconfig".to_string(),
            elem,
            ..Default::default()
        }
    }

    fn interface_metric_update(
        path: &str,
        value: serde_json::Value,
        timestamp_ns: i64,
    ) -> TelemetryUpdate {
        let interface = crate::telemetry::extract_bracketed(path, "interface[name=")
            .expect("metric test interface identity");
        let speed = path.contains("/ethernet/state");
        let mut leaves: Vec<String> = value
            .as_object()
            .map(|obj| obj.keys().cloned().collect())
            .unwrap_or_default();
        if speed && leaves.is_empty() {
            leaves.push("negotiated-port-speed".to_string());
        }
        let gnmi_path = leaves
            .iter()
            .map(|leaf| metric_test_path(&interface, speed, leaf))
            .collect();
        TelemetryUpdate {
            plan_id: "plan-metrics".to_string(),
            session_id: "session-metrics".to_string(),
            source_protocol: "gnmi".to_string(),
            gnmi_path,
            is_delete: false,
            collector_id: "collector-metrics".to_string(),
            target: "192.0.2.30:57400".to_string(),
            vendor: "arista_eos".to_string(),
            hostname: "leaf-metrics".to_string(),
            role: "leaf".to_string(),
            site: "dc-a".to_string(),
            timestamp_ns,
            path: path.to_string(),
            value,
            metric_authority: Some(crate::telemetry::MetricAuthorityMetadata {
                device_identity: "test:device:leaf-metrics".to_string(),
                scope: "dc-a".to_string(),
                collector_id: "collector-metrics".to_string(),
                authority_epoch: 1,
                authority_instance: 1,
                collector_session_generation: 1,
                execution_generation: 1,
                authority_suppressed: false,
            }),
            critical_observation: None,
        }
    }

    fn retarget_metric_update(
        mut update: TelemetryUpdate,
        target: &str,
        device_identity: &str,
    ) -> TelemetryUpdate {
        update.target = target.to_string();
        if let Some(authority) = update.metric_authority.as_mut() {
            authority.device_identity = device_identity.to_string();
        }
        update
    }

    fn interface_metric_state(store: &GraphStore, id: &str) -> serde_json::Value {
        let db = store.db();
        let conn = Connection::new(&db).expect("connection");
        let rows = conn
            .query(&format!(
                "MATCH (i:Interface {{id: '{id}'}}) RETURN i.typed_interface_metrics_json"
            ))
            .expect("typed metric query")
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 1);
        serde_json::from_str(&read_str(&rows[0][0])).expect("typed metric evidence json")
    }

    #[tokio::test]
    async fn stable_detection_identity_replay_is_idempotent_and_conflict_is_rejected() {
        let path = temp_graph_path("stable-detection-idempotence");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let features = serde_json::json!({
            "episode_id": "episode-stable",
            "causal_conclusion": "unresolved_no_root_cause_claimed"
        })
        .to_string();
        async fn write_once(
            store: &GraphStore,
            features: String,
            fired_at: i64,
        ) -> anyhow::Result<String> {
            store
                .write_detection_with_identity(
                    "192.0.2.30".to_string(),
                    "interface_operational_episode".to_string(),
                    "critical".to_string(),
                    features,
                    "[\"gnmi\"]".to_string(),
                    0,
                    fired_at,
                    String::new(),
                    Vec::new(),
                    Some("episode-stable".to_string()),
                )
                .await
        }
        let first = write_once(&store, features.clone(), 1_000)
            .await
            .expect("first detection write");
        let replay = write_once(&store, features.clone(), 2_000)
            .await
            .expect("exact replay");
        assert_eq!(first, replay);
        assert_eq!(store.read_detections(10).await.expect("read").len(), 1);
        drop(store);

        // Replaying after reopening the graph is the same idempotent publication.
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("reopen graph store");
        let restarted = write_once(&store, features.clone(), 3_000)
            .await
            .expect("post-restart exact replay");
        assert_eq!(first, restarted);
        assert_eq!(store.read_detections(10).await.expect("read").len(), 1);

        let conflict = store
            .write_detection_with_identity(
                "192.0.2.30".to_string(),
                "interface_operational_episode".to_string(),
                "critical".to_string(),
                "{\"different\":true}".to_string(),
                "[\"gnmi\"]".to_string(),
                0,
                4_000,
                String::new(),
                Vec::new(),
                Some("episode-stable".to_string()),
            )
            .await;
        assert!(
            conflict.is_err(),
            "contradictory stable identity must fail closed"
        );
        assert_eq!(store.read_detections(10).await.expect("read").len(), 1);
    }

    #[tokio::test]
    async fn typed_metric_interval_broadcast_reflects_committed_accepted_effects() {
        let path = temp_graph_path("typed-metric-committed-broadcast");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let mut rx = store.subscribe_events();
        let counter_path = "/interfaces/interface[name=Ethernet1]/state/counters";
        let update = |value: u64, ts: i64| {
            interface_metric_update(counter_path, serde_json::json!({"in-octets": value}), ts)
        };
        fn typed_events(
            rx: &mut tokio::sync::broadcast::Receiver<BonsaiEvent>,
        ) -> Vec<BonsaiEvent> {
            let mut out = Vec::new();
            while let Ok(event) = rx.try_recv() {
                if event.event_type == "typed_interface_metric_interval" {
                    out.push(event);
                }
            }
            out
        }

        let mut all_events = Vec::new();
        store
            .write(update(100, 1_000_000_000))
            .await
            .expect("first sample");
        all_events.extend(typed_events(&mut rx));
        // Exact retransmission is deliberately re-projected so a retry can
        // repair a previously lost graph projection. It must never fabricate a
        // new interval identity or an effect absent from accepted persisted
        // state; exact content replay is deduplicated downstream.
        store
            .write(update(100, 1_000_000_000))
            .await
            .expect("exact first retransmission");
        all_events.extend(typed_events(&mut rx));

        store
            .write(update(200, 2_000_000_000))
            .await
            .expect("second sample");
        all_events.extend(typed_events(&mut rx));
        store
            .write(update(200, 2_000_000_000))
            .await
            .expect("exact second retransmission");
        all_events.extend(typed_events(&mut rx));

        store
            .write(update(300, 11_000_000_000))
            .await
            .expect("finalizing sample");
        all_events.extend(typed_events(&mut rx));

        // Every emitted interval event must correspond to the accepted persisted
        // typed state: broadcast evidence is the committed merge effect, never an
        // attempted or rolled-back processor projection. Retransmission must not
        // multiply distinct persisted effects.
        let persisted = interface_metric_state(&store, "192.0.2.30:Ethernet1");
        let mut persisted_ids = std::collections::HashSet::new();
        for section in ["intervals", "provisional_intervals"] {
            if let Some(obj) = persisted[section].as_object() {
                for interval in obj.values() {
                    if let Some(id) = interval["interval_id"].as_str() {
                        persisted_ids.insert(id.to_string());
                    }
                }
            }
        }
        assert!(
            !persisted_ids.is_empty(),
            "typed samples must produce persisted interval evidence"
        );
        let mut emitted_ids = std::collections::HashSet::new();
        for event in &all_events {
            let detail: serde_json::Value =
                serde_json::from_str(&event.detail_json).expect("emitted detail json");
            // Explicit discontinuity/invalidation documents are legitimate
            // accepted effects (OI-3 explicit-absence semantics) and carry no
            // interval identity; interval documents must match persisted state.
            let Some(id) = detail["interval_id"].as_str().map(str::to_string) else {
                continue;
            };
            assert!(
                persisted_ids.contains(&id),
                "emitted interval {id} must exist in accepted persisted state"
            );
            emitted_ids.insert(id);
        }
        assert!(
            emitted_ids.len() <= persisted_ids.len(),
            "retransmission must not multiply distinct interval effects"
        );
        assert!(
            !all_events.is_empty(),
            "committed typed effects must be emitted at least once"
        );
    }

    #[tokio::test]
    async fn typed_interface_metrics_are_lossless_and_legacy_unrepresentable_values_stay_absent() {
        let path = temp_graph_path("typed-interface-lossless");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let counter_path = "/interfaces/interface[name=Ethernet1]/state/counters";
        store
            .write(interface_metric_update(
                counter_path,
                serde_json::json!({"in-octets": (u64::MAX - 100).to_string()}),
                1_000_000_000,
            ))
            .await
            .expect("first exact counter");
        store
            .write(interface_metric_update(
                counter_path,
                serde_json::json!({"in-octets": (u64::MAX - 50).to_string()}),
                2_000_000_000,
            ))
            .await
            .expect("second exact counter");

        let state = interface_metric_state(&store, "192.0.2.30:Ethernet1");
        let metric = &state["metrics"]["interface.receive_octets.v1"];
        assert_eq!(metric["value"], (u64::MAX - 50).to_string());
        assert_eq!(metric["width"], 64);
        let interval = &state["provisional_intervals"]["interface.receive_octets.v1"];
        assert_eq!(interval["delta"], "50");
        assert_eq!(interval["rate"], 400.0);

        let db = store.db();
        let conn = Connection::new(&db).expect("connection");
        let rows = conn
            .query("MATCH (i:Interface {id: '192.0.2.30:Ethernet1'}) RETURN i.in_octets")
            .expect("legacy counter query")
            .collect::<Vec<_>>();
        assert!(
            matches!(&rows[0][0], Value::Null(_)),
            "u64 values outside INT64 must not wrap into the legacy compatibility column"
        );
    }

    fn legacy_interface_counter(store: &GraphStore, id: &str, column: &str) -> Value {
        let db = store.db();
        let conn = Connection::new(&db).expect("connection");
        let rows = conn
            .query(&format!(
                "MATCH (i:Interface {{id: '{id}'}}) RETURN i.{column}"
            ))
            .expect("legacy counter query")
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 1);
        rows[0][0].clone()
    }

    #[tokio::test]
    async fn typed_interface_legacy_compatibility_preserves_omission_and_clears_unknown_values() {
        let path = temp_graph_path("typed-interface-legacy-clearing");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let counter_path = "/interfaces/interface[name=Ethernet1]/state/counters";
        let id = "192.0.2.30:Ethernet1";

        store
            .write(interface_metric_update(
                counter_path,
                serde_json::json!({"in-octets": 100_u64}),
                1_000_000_000,
            ))
            .await
            .expect("valid representable counter");
        assert_eq!(
            legacy_interface_counter(&store, id, "in_octets"),
            Value::Int64(100)
        );

        // Partial omission is not withdrawal: independent metric state and the
        // compatibility value remain unchanged.
        store
            .write(interface_metric_update(
                counter_path,
                serde_json::json!({}),
                2_000_000_000,
            ))
            .await
            .expect("partial omitted counter");
        assert_eq!(
            legacy_interface_counter(&store, id, "in_octets"),
            Value::Int64(100)
        );

        // Invalid evidence makes the current value unknown. It must clear the
        // compatibility property rather than leaving the old 100 exposed.
        store
            .write(interface_metric_update(
                counter_path,
                serde_json::json!({"in-octets": "junk"}),
                3_000_000_000,
            ))
            .await
            .expect("invalid counter");
        assert!(matches!(
            legacy_interface_counter(&store, id, "in_octets"),
            Value::Null(_)
        ));

        // A valid but unrepresentable u64 also clears stale INT64 compatibility
        // state while preserving the exact typed value.
        store
            .write(interface_metric_update(
                counter_path,
                serde_json::json!({"in-octets": (u64::MAX - 7).to_string()}),
                4_000_000_000,
            ))
            .await
            .expect("unrepresentable exact counter");
        assert!(matches!(
            legacy_interface_counter(&store, id, "in_octets"),
            Value::Null(_)
        ));
        let state = interface_metric_state(&store, id);
        assert_eq!(
            state["metrics"]["interface.receive_octets.v1"]["value"],
            (u64::MAX - 7).to_string()
        );
    }

    #[tokio::test]
    async fn typed_interface_structured_scalar_counter_leaf_uses_production_metric_path() {
        let path = temp_graph_path("typed-interface-scalar-leaf");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let mut update = interface_metric_update(
            "/interfaces/interface[name=Ethernet1]/state/counters/in-octets",
            serde_json::json!(100_u64),
            1_000_000_000,
        );
        update.gnmi_path = vec![metric_test_path("Ethernet1", false, "in-octets")];
        store
            .write(update)
            .await
            .expect("scalar counter leaf write");
        let id = "192.0.2.30:Ethernet1";
        let state = interface_metric_state(&store, id);
        assert_eq!(
            state["metrics"]["interface.receive_octets.v1"]["value"],
            "100"
        );
        assert_eq!(
            legacy_interface_counter(&store, id, "in_octets"),
            Value::Int64(100)
        );
    }

    #[tokio::test]
    async fn typed_interface_persisted_authority_fence_survives_processor_restart() {
        let path = temp_graph_path("typed-interface-restart-authority-fence");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let counter_path = "/interfaces/interface[name=Ethernet1]/state/counters";
        let id = "192.0.2.30:Ethernet1";
        let mut authoritative = interface_metric_update(
            counter_path,
            serde_json::json!({"in-octets": 200_u64}),
            10_000_000_000,
        );
        authoritative
            .metric_authority
            .as_mut()
            .expect("authority")
            .execution_generation = 2;
        store
            .write(authoritative)
            .await
            .expect("authoritative typed sample");

        // Replacing the processor is the test-local representation of the
        // volatile-processor restart boundary: the persisted document alone must
        // still fence an obsolete invalidation, even when that invalidation has
        // a newer device event timestamp.
        store.configure_interface_metrics(&crate::config::TypedInterfaceMetricsConfig::default());
        let delete_path = "/interfaces/interface[name=Ethernet1]/state/counters/in-octets";
        let mut obsolete =
            interface_metric_update(delete_path, serde_json::Value::Null, 20_000_000_000);
        obsolete.is_delete = true;
        obsolete.gnmi_path = vec![metric_test_path("Ethernet1", false, "in-octets")];
        store
            .write(obsolete)
            .await
            .expect("obsolete post-restart invalidation write");
        let state = interface_metric_state(&store, id);
        let metric = &state["metrics"]["interface.receive_octets.v1"];
        assert_eq!(metric["value"], "200");
        assert_eq!(metric["lifecycle"], "current");
        assert_eq!(metric["authority"]["execution_generation"], "2");

        // A different scoped external subject is never ordered against this
        // interface merely by authority rank or device timestamp. Its
        // invalidation is suppressed as a scoped-subject collision.
        let mut scoped =
            interface_metric_update(delete_path, serde_json::Value::Null, 30_000_000_000);
        scoped.is_delete = true;
        scoped.gnmi_path = vec![metric_test_path("Ethernet1", false, "in-octets")];
        {
            let authority = scoped.metric_authority.as_mut().expect("authority");
            authority.scope = "dc-b".to_string();
            authority.execution_generation = 3;
        }
        store
            .write(scoped)
            .await
            .expect("scoped invalidation write");
        let state = interface_metric_state(&store, id);
        let metric = &state["metrics"]["interface.receive_octets.v1"];
        assert_eq!(metric["value"], "200");
        assert_eq!(metric["lifecycle"], "current");
        assert_eq!(metric["authority"]["execution_generation"], "2");
    }

    #[tokio::test]
    async fn typed_interface_legacy_compatibility_follows_accepted_typed_authority() {
        let path = temp_graph_path("typed-interface-legacy-authority");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let counter_path = "/interfaces/interface[name=Ethernet1]/state/counters";
        let id = "192.0.2.30:Ethernet1";
        store
            .write(interface_metric_update(
                counter_path,
                serde_json::json!({"in-octets": 100_u64}),
                1_000_000_000,
            ))
            .await
            .expect("authoritative typed baseline");
        assert_eq!(
            legacy_interface_counter(&store, id, "in_octets"),
            Value::Int64(100)
        );

        // Unverified compatibility evidence with a newer device timestamp is
        // not permitted to overwrite or clear authoritative typed evidence.
        let mut unverified = interface_metric_update(
            counter_path,
            serde_json::json!({"in-octets": 200_u64}),
            2_000_000_000,
        );
        unverified.metric_authority = None;
        store
            .write(unverified)
            .await
            .expect("unverified newer evidence");
        assert_eq!(
            legacy_interface_counter(&store, id, "in_octets"),
            Value::Int64(100)
        );
        let mut invalid_unverified = interface_metric_update(
            counter_path,
            serde_json::json!({"in-octets": "junk"}),
            3_000_000_000,
        );
        invalid_unverified.metric_authority = None;
        store
            .write(invalid_unverified)
            .await
            .expect("invalid unverified evidence");
        assert_eq!(
            legacy_interface_counter(&store, id, "in_octets"),
            Value::Int64(100)
        );

        // Scoped-subject collision also cannot mutate compatibility state for
        // the persisted scoped authority.
        let mut collision = interface_metric_update(
            counter_path,
            serde_json::json!({"in-octets": 300_u64}),
            4_000_000_000,
        );
        collision
            .metric_authority
            .as_mut()
            .expect("authority")
            .scope = "dc-b".to_string();
        store.write(collision).await.expect("scoped collision");
        assert_eq!(
            legacy_interface_counter(&store, id, "in_octets"),
            Value::Int64(100)
        );

        // Collector summary compatibility evidence is likewise subordinate to
        // qualified typed authority.
        let summary = interface_metric_update(
            &format!("{counter_path}/summary"),
            serde_json::json!({"interface_summary": {"window_secs": 60, "counters": {"in-octets": {"max": 999}}}}),
            5_000_000_000,
        );
        store
            .write(summary)
            .await
            .expect("summary compatibility evidence");
        assert_eq!(
            legacy_interface_counter(&store, id, "in_octets"),
            Value::Int64(100)
        );

        // A higher-ranking authoritative session wins even when the device
        // clock rolls backwards; the compatibility field follows that accepted
        // typed effect rather than raw event-time order.
        let mut replacement = interface_metric_update(
            counter_path,
            serde_json::json!({"in-octets": 50_u64}),
            500_000_000,
        );
        replacement
            .metric_authority
            .as_mut()
            .expect("authority")
            .execution_generation = 2;
        store
            .write(replacement)
            .await
            .expect("authority replacement");
        assert_eq!(
            legacy_interface_counter(&store, id, "in_octets"),
            Value::Int64(50)
        );
        let state = interface_metric_state(&store, id);
        assert_eq!(
            state["metrics"]["interface.receive_octets.v1"]["authority"]["execution_generation"],
            "2"
        );
    }

    #[tokio::test]
    async fn typed_interface_processor_eviction_invalidates_persisted_owner_series() {
        let path = temp_graph_path("typed-interface-eviction-persistence");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        {
            let mut processor = store
                .interface_metric_processor
                .lock()
                .expect("metric processor lock");
            let mut config = crate::interface_metrics::InterfaceMetricProcessorConfig::default();
            config.max_series = 1; // one active series; the next interface evicts it
            processor.set_config_for_test(config);
        }

        let first_path = "/interfaces/interface[name=Ethernet1]/state/counters";
        store
            .write(interface_metric_update(
                first_path,
                serde_json::json!({"in-octets": 100_u64}),
                1_000_000_000,
            ))
            .await
            .expect("first baseline");
        store
            .write(interface_metric_update(
                first_path,
                serde_json::json!({"in-octets": 200_u64}),
                2_000_000_000,
            ))
            .await
            .expect("first successor");
        let before = interface_metric_state(&store, "192.0.2.30:Ethernet1");
        assert_eq!(
            before["provisional_intervals"]["interface.receive_octets.v1"]["rate"],
            800.0
        );
        assert_eq!(
            legacy_interface_counter(&store, "192.0.2.30:Ethernet1", "in_octets"),
            Value::Int64(200)
        );

        // A different interface causes the bounded processor to evict the first
        // series. The tombstone must be persisted on Ethernet1 (the owner), not
        // merely attached to the Ethernet2 update that triggered eviction.
        store
            .write(interface_metric_update(
                "/interfaces/interface[name=Ethernet2]/state/counters",
                serde_json::json!({"in-octets": 10_u64}),
                3_000_000_000,
            ))
            .await
            .expect("evicting interface sample");

        let evicted = interface_metric_state(&store, "192.0.2.30:Ethernet1");
        assert_eq!(
            evicted["metrics"]["interface.receive_octets.v1"]["invalidation_kind"],
            "processor_series_evicted"
        );
        assert_eq!(
            evicted["intervals"]["interface.receive_octets.v1"]["invalidation_kind"],
            "processor_series_evicted"
        );
        assert!(matches!(
            legacy_interface_counter(&store, "192.0.2.30:Ethernet1", "in_octets"),
            Value::Null(_)
        ));
        let triggered = interface_metric_state(&store, "192.0.2.30:Ethernet2");
        assert_eq!(
            triggered["metrics"]["interface.receive_octets.v1"]["value"],
            "10"
        );
    }

    #[tokio::test]
    async fn typed_interface_utilization_uses_bn025_speed_semantics() {
        let path = temp_graph_path("typed-interface-utilization");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        store
            .write(interface_metric_update(
                "/interfaces/interface[name=Ethernet1]/ethernet/state",
                serde_json::json!({"negotiated-port-speed": "SPEED_1GB"}),
                500_000_000,
            ))
            .await
            .expect("speed evidence");
        let counter_path = "/interfaces/interface[name=Ethernet1]/state/counters";
        store
            .write(interface_metric_update(
                counter_path,
                serde_json::json!({"in-octets": 0, "out-octets": 0}),
                1_000_000_000,
            ))
            .await
            .expect("counter baseline");
        store
            .write(interface_metric_update(
                counter_path,
                serde_json::json!({"in-octets": 1_250_000_000_u64, "out-octets": 625_000_000_u64}),
                11_000_000_000,
            ))
            .await
            .expect("counter successor");
        store
            .write(interface_metric_update(
                counter_path,
                serde_json::json!({"in-octets": 1_250_000_000_u64, "out-octets": 625_000_000_u64}),
                21_000_000_000,
            ))
            .await
            .expect("finalizing counter successor");

        let state = interface_metric_state(&store, "192.0.2.30:Ethernet1");
        let speed = &state["metrics"]["interface.operational_speed.v1"];
        assert_eq!(speed["value"], "1000000000");
        let rx = &state["intervals"]["interface.receive_octets.v1"];
        assert_eq!(rx["speed_bps"], "1000000000");
        assert_eq!(rx["utilization_ratio"], 1.0);
        let tx = &state["intervals"]["interface.transmit_octets.v1"];
        assert_eq!(tx["utilization_ratio"], 0.5);
    }

    #[tokio::test]
    async fn typed_interface_cross_device_eviction_uses_evicted_owner_identity() {
        let path = temp_graph_path("typed-interface-cross-device-eviction");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        {
            let mut processor = store
                .interface_metric_processor
                .lock()
                .expect("metric processor lock");
            let mut config = crate::interface_metrics::InterfaceMetricProcessorConfig::default();
            config.max_series = 1;
            processor.set_config_for_test(config);
        }
        let counter_path = "/interfaces/interface[name=Ethernet1]/state/counters";
        let device_a_update = interface_metric_update(
            counter_path,
            serde_json::json!({"in-octets": 100_u64}),
            1_000_000_000,
        );
        store
            .write(device_a_update)
            .await
            .expect("device A baseline");

        // Device B has the identical external interface name. Its observation
        // evicts Device A's series and must tombstone 192.0.2.30:Ethernet1,
        // never treat the notice as belonging to 192.0.2.31 merely because the
        // interface names collide.
        let device_b_update = retarget_metric_update(
            interface_metric_update(
                counter_path,
                serde_json::json!({"in-octets": 10_u64}),
                2_000_000_000,
            ),
            "192.0.2.31:57400",
            "test:device:leaf-metrics-b",
        );
        store
            .write(device_b_update)
            .await
            .expect("device B evicting sample");

        let evicted = interface_metric_state(&store, "192.0.2.30:Ethernet1");
        assert_eq!(
            evicted["metrics"]["interface.receive_octets.v1"]["invalidation_kind"],
            "processor_series_evicted"
        );
        assert_eq!(
            evicted["metrics"]["interface.receive_octets.v1"]["authority"]["device_identity"],
            "test:device:leaf-metrics"
        );
        let owner = interface_metric_state(&store, "192.0.2.31:Ethernet1");
        assert_eq!(
            owner["metrics"]["interface.receive_octets.v1"]["lifecycle"],
            "current"
        );
        assert_eq!(
            owner["metrics"]["interface.receive_octets.v1"]["authority"]["device_identity"],
            "test:device:leaf-metrics-b"
        );
    }

    #[tokio::test]
    async fn typed_interface_multi_device_eviction_scope_collision_and_rebaseline() {
        let path = temp_graph_path("typed-interface-multi-device-eviction");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        {
            let mut processor = store
                .interface_metric_processor
                .lock()
                .expect("metric processor lock");
            let mut config = crate::interface_metrics::InterfaceMetricProcessorConfig::default();
            config.max_series = 1;
            processor.set_config_for_test(config);
        }
        let update_for =
            |target: &str, device_identity: &str, interface: &str, value: u64, ts: i64| {
                retarget_metric_update(
                    interface_metric_update(
                        &format!("/interfaces/interface[name={interface}]/state/counters"),
                        serde_json::json!({"in-octets": value}),
                        ts,
                    ),
                    target,
                    device_identity,
                )
            };

        // Device A Ethernet1 is evicted by Device B Ethernet2: neither the
        // target nor the external interface name matches the triggering update.
        let device_a = "192.0.2.240:57400";
        let device_b = "192.0.2.241:57400";
        let device_c = "192.0.2.242:57400";
        store
            .write(update_for(
                device_a,
                "test:device:metrics-a",
                "Ethernet1",
                100,
                1_000_000_000,
            ))
            .await
            .expect("device A baseline");
        store
            .write(update_for(
                device_b,
                "test:device:metrics-b",
                "Ethernet2",
                10,
                2_000_000_000,
            ))
            .await
            .expect("device B Ethernet2 evicts A Ethernet1");
        let evicted_a = interface_metric_state(&store, "192.0.2.240:Ethernet1");
        assert_eq!(
            evicted_a["metrics"]["interface.receive_octets.v1"]["invalidation_kind"],
            "processor_series_evicted"
        );
        let owner_b = interface_metric_state(&store, "192.0.2.241:Ethernet2");
        assert_eq!(
            owner_b["metrics"]["interface.receive_octets.v1"]["value"],
            "10"
        );

        // A third device evicts the second series, exercising eviction routing
        // across several device owners rather than a single foreign-device case.
        store
            .write(update_for(
                device_c,
                "test:device:metrics-c",
                "Ethernet1",
                20,
                3_000_000_000,
            ))
            .await
            .expect("device C evicts device B");
        let evicted_b = interface_metric_state(&store, "192.0.2.241:Ethernet2");
        assert_eq!(
            evicted_b["metrics"]["interface.receive_octets.v1"]["invalidation_kind"],
            "processor_series_evicted"
        );
        assert_eq!(
            interface_metric_state(&store, "192.0.2.242:Ethernet1")["metrics"]["interface.receive_octets.v1"]
                ["value"],
            "20"
        );

        // A new authoritative baseline after eviction replaces the tombstone in
        // its exact continuity rather than leaving the owner permanently stale.
        store
            .write(update_for(
                device_a,
                "test:device:metrics-a",
                "Ethernet1",
                400,
                4_000_000_000,
            ))
            .await
            .expect("device A post-eviction baseline");
        let rebaselined_a = interface_metric_state(&store, "192.0.2.240:Ethernet1");
        assert_eq!(
            rebaselined_a["metrics"]["interface.receive_octets.v1"]["lifecycle"],
            "current"
        );
        assert_eq!(
            rebaselined_a["metrics"]["interface.receive_octets.v1"]["value"],
            "400"
        );
        let evicted_c = interface_metric_state(&store, "192.0.2.242:Ethernet1");
        assert_eq!(
            evicted_c["metrics"]["interface.receive_octets.v1"]["invalidation_kind"],
            "processor_series_evicted"
        );

        // Scope collision during eviction: the scoped foreign sample may evict
        // processor memory, but it cannot use the shared graph interface shell
        // to replace or reinterpret the persisted scoped subject.
        let mut collision = update_for(
            device_a,
            "test:device:metrics-a",
            "Ethernet1",
            500,
            5_000_000_000,
        );
        collision
            .metric_authority
            .as_mut()
            .expect("authority")
            .scope = "dc-b".to_string();
        store
            .write(collision)
            .await
            .expect("scope-colliding eviction/sample");
        let scoped = interface_metric_state(&store, "192.0.2.240:Ethernet1");
        let metric = &scoped["metrics"]["interface.receive_octets.v1"];
        assert_eq!(metric["invalidation_kind"], "processor_series_evicted");
        assert_eq!(metric["authority"]["scope"], "dc-a");
        assert_ne!(metric["value"], "500");
    }

    #[tokio::test]
    async fn typed_interface_ownership_fence_prevents_cross_metric_scoped_subject_sharing() {
        let path = temp_graph_path("typed-interface-cross-metric-owner-fence");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let counter_path = "/interfaces/interface[name=Ethernet1]/state/counters";
        store
            .write(interface_metric_update(
                counter_path,
                serde_json::json!({"in-octets": 100_u64}),
                1_000_000_000,
            ))
            .await
            .expect("scope A receive-octets baseline");

        // The legacy Interface shell is shared, but a different canonical scoped
        // subject must not silently own a different metric inside the same typed
        // document merely because the metric ID does not collide.
        let mut collision = interface_metric_update(
            counter_path,
            serde_json::json!({"out-octets": 200_u64}),
            2_000_000_000,
        );
        collision
            .metric_authority
            .as_mut()
            .expect("authority")
            .scope = "dc-b".to_string();
        store
            .write(collision)
            .await
            .expect("scope B transmit-octets evidence");

        let state = interface_metric_state(&store, "192.0.2.30:Ethernet1");
        assert_eq!(state["interface_ownership"]["state"], "established");
        assert_eq!(
            state["interface_ownership"]["canonical_subject"],
            format!("dc-a\0test:device:leaf-metrics")
        );
        let rx = &state["metrics"]["interface.receive_octets.v1"];
        assert_eq!(rx["value"], "100");
        assert_eq!(rx["authority"]["scope"], "dc-a");
        assert!(
            state["metrics"]["interface.transmit_octets.v1"].is_null(),
            "foreign-scope transmit evidence must not share the owned interface document"
        );
        assert!(
            state["issues"]
                .as_array()
                .expect("issues array")
                .iter()
                .any(|issue| issue["reason"]
                    .as_str()
                    .is_some_and(|reason| reason.contains("interface ownership fence"))),
            "ownership suppression must be explicit"
        );
    }

    #[tokio::test]
    async fn typed_interface_counter_and_speed_evictions_use_owner_identity_in_both_directions() {
        let path = temp_graph_path("typed-interface-mixed-series-eviction");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        {
            let mut processor = store
                .interface_metric_processor
                .lock()
                .expect("metric processor lock");
            let mut config = crate::interface_metrics::InterfaceMetricProcessorConfig::default();
            config.max_series = 1;
            processor.set_config_for_test(config);
        }

        // Speed evidence evicts the older counter series. The speed-only writer
        // uses the same owner-aware eviction persistence path as counter writes.
        store
            .write(interface_metric_update(
                "/interfaces/interface[name=Ethernet1]/state/counters",
                serde_json::json!({"in-octets": 100_u64}),
                1_000_000_000,
            ))
            .await
            .expect("counter before speed eviction");
        store
            .write(interface_metric_update(
                "/interfaces/interface[name=Ethernet1]/ethernet/state",
                serde_json::json!({"negotiated-port-speed": "SPEED_1GB"}),
                2_000_000_000,
            ))
            .await
            .expect("speed evicts counter");
        let counter_evicted = interface_metric_state(&store, "192.0.2.30:Ethernet1");
        assert_eq!(
            counter_evicted["metrics"]["interface.receive_octets.v1"]["invalidation_kind"],
            "processor_series_evicted"
        );
        assert_eq!(
            counter_evicted["metrics"]["interface.operational_speed.v1"]["lifecycle"],
            "current"
        );

        // A counter observation on another interface then evicts the speed
        // series. The tombstone belongs to Ethernet1 even though Ethernet2
        // triggered the resource decision.
        store
            .write(interface_metric_update(
                "/interfaces/interface[name=Ethernet2]/state/counters",
                serde_json::json!({"in-octets": 10_u64}),
                3_000_000_000,
            ))
            .await
            .expect("counter evicts speed");
        let speed_owner = interface_metric_state(&store, "192.0.2.30:Ethernet1");
        assert_eq!(
            speed_owner["metrics"]["interface.operational_speed.v1"]["invalidation_kind"],
            "processor_series_evicted"
        );
        let triggering = interface_metric_state(&store, "192.0.2.30:Ethernet2");
        assert_eq!(
            triggering["metrics"]["interface.receive_octets.v1"]["lifecycle"],
            "current"
        );
    }

    #[tokio::test]
    async fn typed_interface_speed_changes_reach_graph_without_waiting_for_counter() {
        let path = temp_graph_path("typed-interface-speed-immediate-graph");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let counter_path = "/interfaces/interface[name=Ethernet1]/state/counters";
        store
            .write(interface_metric_update(
                counter_path,
                serde_json::json!({"in-octets": 100_u64}),
                1_000_000_000,
            ))
            .await
            .expect("counter baseline");
        store
            .write(interface_metric_update(
                counter_path,
                serde_json::json!({"in-octets": 200_u64}),
                2_000_000_000,
            ))
            .await
            .expect("counter successor");
        let before = interface_metric_state(&store, "192.0.2.30:Ethernet1");
        assert!(
            before["provisional_intervals"]["interface.receive_octets.v1"]["utilization_ratio"]
                .is_null()
        );

        // Late-but-valid speed evidence inside the correction horizon must
        // immediately requalify the already-persisted provisional interval.
        store
            .write(interface_metric_update(
                "/interfaces/interface[name=Ethernet1]/ethernet/state",
                serde_json::json!({"negotiated-port-speed": "SPEED_1GB"}),
                500_000_000,
            ))
            .await
            .expect("late speed evidence");
        let qualified = interface_metric_state(&store, "192.0.2.30:Ethernet1");
        let rx = &qualified["provisional_intervals"]["interface.receive_octets.v1"];
        assert_eq!(rx["speed_bps"], "1000000000");
        assert_eq!(rx["utilization_ratio"], 0.0000008);

        // SPEED_UNKNOWN is explicit evidence and must immediately remove the
        // positive current qualification without waiting for another counter.
        store
            .write(interface_metric_update(
                "/interfaces/interface[name=Ethernet1]/ethernet/state",
                serde_json::json!({"negotiated-port-speed": "SPEED_UNKNOWN"}),
                2_500_000_000,
            ))
            .await
            .expect("speed unknown evidence");
        let unknown = interface_metric_state(&store, "192.0.2.30:Ethernet1");
        let rx = &unknown["provisional_intervals"]["interface.receive_octets.v1"];
        assert!(rx["speed_bps"].is_null());
        assert!(rx["utilization_ratio"].is_null());
        assert_ne!(rx["utilization_qualification"], "qualified");
    }

    #[tokio::test]
    async fn typed_interface_metric_write_failure_retry_repairs_projection_and_eviction_notice() {
        let path = temp_graph_path("typed-interface-metric-write-retry");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let mut rx = store.subscribe_events();
        {
            let mut processor = store
                .interface_metric_processor
                .lock()
                .expect("metric processor lock");
            let mut config = crate::interface_metrics::InterfaceMetricProcessorConfig::default();
            config.max_series = 1;
            processor.set_config_for_test(config);
        }
        let counter_path = "/interfaces/interface[name=Ethernet1]/state/counters";
        // Use retry-test-specific device targets. Other graph tests intentionally
        // run in parallel with the same canonical test target/path; fault injection
        // must be deterministic for this test rather than consumed by a neighbor test.
        let first = retarget_metric_update(
            interface_metric_update(
                counter_path,
                serde_json::json!({"in-octets": 100_u64}),
                1_000_000_000,
            ),
            "192.0.2.230:57400",
            "test:device:leaf-metrics-retry-a",
        );
        inject_metric_write_fault_for_test(&first.target, &first.path, 1);
        store
            .write_batch(vec![first.clone()])
            .await
            .expect("batch fallback returns after retry");
        let repaired = interface_metric_state(&store, "192.0.2.230:Ethernet1");
        assert_eq!(
            repaired["metrics"]["interface.receive_octets.v1"]["value"],
            "100"
        );
        let mut initial_events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            if event.event_type == "typed_interface_metric_interval" {
                initial_events.push(event);
            }
        }
        assert_eq!(
            initial_events.len(),
            1,
            "failed graph write must not emit; successful retry emits exactly one accepted effect"
        );

        // The eviction-triggering update itself fails after the processor has
        // consumed state. Retry must still deliver both the replacement sample
        // and the pending owner-aware eviction tombstone.
        let evicting = retarget_metric_update(
            interface_metric_update(
                counter_path,
                serde_json::json!({"in-octets": 10_u64}),
                2_000_000_000,
            ),
            "192.0.2.231:57400",
            "test:device:leaf-metrics-retry-b",
        );
        inject_metric_write_fault_for_test(&evicting.target, &evicting.path, 1);
        store
            .write_batch(vec![evicting])
            .await
            .expect("evicting batch fallback returns after retry");
        let evicted = interface_metric_state(&store, "192.0.2.230:Ethernet1");
        assert_eq!(
            evicted["metrics"]["interface.receive_octets.v1"]["invalidation_kind"],
            "processor_series_evicted"
        );
        let replacement = interface_metric_state(&store, "192.0.2.231:Ethernet1");
        assert_eq!(
            replacement["metrics"]["interface.receive_octets.v1"]["value"],
            "10"
        );
    }

    #[tokio::test]
    async fn invalid_interface_counter_is_explicit_and_never_projects_zero() {
        let path = temp_graph_path("typed-interface-invalid");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        store
            .write(interface_metric_update(
                "/interfaces/interface[name=Ethernet1]/state/counters",
                serde_json::json!({"in-octets": "junk"}),
                1_000_000_000,
            ))
            .await
            .expect("invalid evidence write");
        let state = interface_metric_state(&store, "192.0.2.30:Ethernet1");
        assert_eq!(
            state["metrics"]["interface.receive_octets.v1"]["value_state"],
            "invalid_representation"
        );
        assert_eq!(
            state["metrics"]["interface.receive_octets.v1"]["lifecycle"],
            "invalidated_not_current"
        );
        assert!(
            state["issues"]
                .as_array()
                .expect("issues array")
                .iter()
                .any(|issue| issue["state"] == "invalid_representation")
        );
        let db = store.db();
        let conn = Connection::new(&db).expect("connection");
        let rows = conn
            .query("MATCH (i:Interface {id: '192.0.2.30:Ethernet1'}) RETURN i.in_octets")
            .expect("legacy counter query")
            .collect::<Vec<_>>();
        assert!(matches!(&rows[0][0], Value::Null(_)));
    }

    /// BN-021e helper: serialize a SyslogFact and attach the provisional
    /// identity/candidate envelope exactly as the receiver publishes it.
    fn provisional_fact_value(fact: SyslogFact, candidate: serde_json::Value) -> serde_json::Value {
        let mut value = serde_json::to_value(&fact).expect("serialize syslog fact");
        if let serde_json::Value::Object(map) = &mut value {
            map.insert(
                "source_key".to_string(),
                serde_json::json!("syslogsrc/default/udp/127.0.0.1:5514"),
            );
            map.insert(
                "identity_status".to_string(),
                serde_json::json!("provisional"),
            );
            map.insert("device_id".to_string(), serde_json::Value::Null);
            map.insert("candidate".to_string(), candidate);
        }
        value
    }

    fn unique_candidate(device_address: &str) -> serde_json::Value {
        serde_json::json!({
            "status": "unique_hostname_match",
            "device_address": device_address,
            "hostname": "claimed-host",
        })
    }

    fn critical_oper_update(state: &str, sequence: u64, timestamp_ns: i64) -> TelemetryUpdate {
        TelemetryUpdate {
            plan_id: "plan-a".to_string(),
            session_id: "session-a".to_string(),
            source_protocol: "gnmi".to_string(),
            gnmi_path: Vec::new(),
            is_delete: false,
            collector_id: "collector-a".to_string(),
            target: "192.0.2.20:57400".to_string(),
            vendor: "nokia_srl".to_string(),
            hostname: "leaf-a".to_string(),
            role: "leaf".to_string(),
            site: "dc-a".to_string(),
            timestamp_ns,
            path: "srl_nokia-interfaces:interface[name=ethernet-1/1]".to_string(),
            value: serde_json::json!({"oper-state": state}),
            metric_authority: None,
            critical_observation: Some(crate::telemetry::CriticalObservationMetadata {
                observation_id: format!("obs-{sequence}"),
                observation_class: crate::observation::CLASS_INTERFACE_OPER_STATE.to_string(),
                collector_epoch: "00000000000000000001".to_string(),
                collector_sequence: sequence,
                collector_received_at_ns: timestamp_ns + 1,
                core_received_at_ns: 0,
                durable_accepted_at_ns: 0,
                event_time_quality: "source_reported_unverified".to_string(),
                device_identity: String::new(),
                scope: String::new(),
                collector_id: "collector-a".to_string(),
                authority_epoch: 1,
                authority_instance: 1,
                collector_session_generation: 1,
                execution_generation: 1,
                lifecycle: String::new(),
                recovery_replay: false,
            }),
        }
    }

    fn unpositioned_oper_update(state: &str, timestamp_ns: i64) -> TelemetryUpdate {
        let mut update = critical_oper_update(state, 99, timestamp_ns);
        update.critical_observation = None;
        update
    }

    fn interface_oper_row(db: &Database, id: &str) -> (String, String, i64) {
        let conn = Connection::new(db).expect("connection");
        let rows = conn
            .query(&format!(
                "MATCH (i:Interface {{id: '{id}'}}) RETURN i.oper_status, i.observation_epoch, i.observation_sequence"
            ))
            .expect("interface query")
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 1);
        (
            read_str(&rows[0][0]),
            read_str(&rows[0][1]),
            read_i64(&rows[0][2]),
        )
    }

    #[tokio::test]
    async fn critical_oper_status_publication_waits_for_successful_graph_commit() {
        let path = temp_graph_path("critical-oper-status-post-commit-publication");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let mut rx = store.subscribe_events();
        let mut update = critical_oper_update("down", 1, 101);
        update.target = "192.0.2.244:57400".to_string();
        let metadata = update
            .critical_observation
            .as_mut()
            .expect("critical metadata");
        metadata.device_identity = "inventory:dc-a:device:rtr-commit".to_string();
        metadata.scope = "scope-commit".to_string();
        metadata.lifecycle = "observed_transition".to_string();

        inject_critical_write_fault_for_test(&update.target, &update.path, 1);
        let error = store
            .write(update.clone())
            .await
            .expect_err("injected transaction failure must reach the write caller");
        assert!(
            error
                .to_string()
                .contains("deterministic critical graph transaction fault")
        );
        assert!(
            rx.try_recv().is_err(),
            "a rolled-back graph transaction must not publish projection-qualified evidence"
        );
        assert!(
            store
                .read_events_history(
                    Some("gnmi".to_string()),
                    Some("192.0.2.244".to_string()),
                    None,
                    10
                )
                .await
                .expect("history after rollback")
                .is_empty(),
            "rolled-back StateChangeEvent rows must not persist"
        );

        // Durable receipt replay is at-least-once: the same immutable critical
        // observation is retried after the failed projection attempt.
        store.write(update).await.expect("successful replay commit");
        let event = loop {
            match rx.try_recv() {
                Ok(event) if event.event_type == "interface_down" => break event,
                Ok(_) => continue,
                Err(tokio::sync::broadcast::error::TryRecvError::Empty) => {
                    panic!("successful commit did not publish exactly one interface transition")
                }
                Err(e) => panic!("broadcast receive failed: {e}"),
            }
        };
        assert!(
            matches!(
                rx.try_recv(),
                Err(tokio::sync::broadcast::error::TryRecvError::Empty)
            ),
            "the failed attempt plus replay must not duplicate the committed publication"
        );
        let evidence = crate::event_time_correlation::evidence_from_graph_event(&event)
            .expect("committed critical broadcast converts to qualified correlation evidence");
        assert_eq!(
            evidence.canonical_subject,
            "scope-commit\u{0}inventory:dc-a:device:rtr-commit"
        );
        assert_eq!(
            evidence.authority_class,
            "verified_core_acquisition_execution"
        );
        assert_eq!(evidence.semantic_type, "interface_down");
        let mut correlator = crate::event_time_correlation::EventTimeCorrelator::default();
        assert_eq!(
            correlator.record(evidence),
            crate::event_time_correlation::RecordOutcome::Accepted
        );
    }

    #[tokio::test]
    async fn critical_interface_replay_is_idempotent_by_source_position() {
        let path = temp_graph_path("critical-interface-replay");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let seq1 = critical_oper_update("up", 1, 101);
        let seq2 = critical_oper_update("down", 2, 102);
        let seq3 = critical_oper_update("up", 3, 103);

        for update in [seq1.clone(), seq2.clone(), seq3.clone()] {
            store.write(update).await.expect("initial projection");
        }
        let initial = store
            .read_events_history(
                Some("gnmi".to_string()),
                Some("192.0.2.20".to_string()),
                None,
                20,
            )
            .await
            .expect("initial events");
        assert_eq!(initial.len(), 3);

        // Startup replay uses the same immutable source positions. Even though
        // the persisted graph already contains the final state, replaying the
        // historical up→down→up series must not emit a second semantic series.
        for update in [seq1, seq2, seq3] {
            store.write(update).await.expect("replay projection");
        }
        let replayed = store
            .read_events_history(
                Some("gnmi".to_string()),
                Some("192.0.2.20".to_string()),
                None,
                20,
            )
            .await
            .expect("replayed events");
        assert_eq!(replayed.len(), 3);
        assert_eq!(
            interface_oper_row(&store.db(), "192.0.2.20:ethernet-1/1"),
            ("up".to_string(), "00000000000000000001".to_string(), 3)
        );
    }

    #[tokio::test]
    async fn stale_critical_interface_observation_cannot_overwrite_newer_projection() {
        let path = temp_graph_path("critical-interface-stale");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        store
            .write(critical_oper_update("up", 3, 103))
            .await
            .expect("newest projection");
        store
            .write(critical_oper_update("down", 2, 102))
            .await
            .expect("stale replay accepted as no-op");
        let events = store
            .read_events_history(
                Some("gnmi".to_string()),
                Some("192.0.2.20".to_string()),
                None,
                20,
            )
            .await
            .expect("events");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "interface_up");
        assert_eq!(
            interface_oper_row(&store.db(), "192.0.2.20:ethernet-1/1").0,
            "up"
        );
    }

    #[tokio::test]
    async fn critical_interface_delete_projects_explicit_withdrawal() {
        let path = temp_graph_path("critical-interface-withdrawal");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        store
            .write(critical_oper_update("up", 1, 101))
            .await
            .expect("initial projection");
        let mut delete = critical_oper_update("down", 2, 102);
        delete.is_delete = true;
        delete.value = serde_json::Value::Null;
        store.write(delete).await.expect("withdrawal projection");

        let events = store
            .read_events_history(
                Some("gnmi".to_string()),
                Some("192.0.2.20".to_string()),
                None,
                20,
            )
            .await
            .expect("events");
        assert_eq!(events.len(), 2);
        assert!(
            events
                .iter()
                .any(|event| event.event_type == "interface_oper_status_withdrawn")
        );
        assert_eq!(
            interface_oper_row(&store.db(), "192.0.2.20:ethernet-1/1"),
            ("unknown".to_string(), "00000000000000000001".to_string(), 2)
        );
    }

    #[tokio::test]
    async fn unpositioned_legacy_update_cannot_overwrite_positioned_critical_projection() {
        let path = temp_graph_path("critical-interface-lower-authority");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        store
            .write(critical_oper_update("up", 3, 103))
            .await
            .expect("critical projection");
        store
            .write(unpositioned_oper_update("down", 104))
            .await
            .expect("lower-authority update accepted as no-op");
        assert_eq!(
            interface_oper_row(&store.db(), "192.0.2.20:ethernet-1/1"),
            ("up".to_string(), "00000000000000000001".to_string(), 3)
        );
    }

    #[tokio::test]
    async fn unsupported_cross_scope_critical_identity_cannot_capture_shared_management_interface()
    {
        let path = temp_graph_path("critical-interface-scope-isolation");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");

        let mut first = critical_oper_update("up", 1, 101);
        let first_meta = first.critical_observation.as_mut().unwrap();
        first_meta.device_identity = "inventory:dc-a:device:rtr-a".to_string();
        first_meta.scope = "scope-a".to_string();

        let mut second = critical_oper_update("down", 1, 101);
        let second_meta = second.critical_observation.as_mut().unwrap();
        second_meta.observation_id = "obs-other-device".to_string();
        second_meta.device_identity = "inventory:dc-b:device:rtr-b".to_string();
        second_meta.scope = "scope-b".to_string();

        store.write(first).await.expect("first scoped projection");
        store.write(second).await.expect("second scoped projection");

        let db = store.db();
        let conn = Connection::new(&db).expect("connection");
        let rows = conn
            .query(
                "MATCH (i:Interface) WHERE i.device_identity <> '' \
                 RETURN i.device_identity, i.observation_scope, i.oper_status",
            )
            .expect("scoped interface query")
            .collect::<Vec<_>>();
        assert_eq!(
            rows.len(),
            1,
            "the unified canonical graph must not create a parallel scoped interface node"
        );
        let mut states: Vec<_> = rows
            .iter()
            .map(|row| {
                format!(
                    "{}|{}|{}",
                    read_str(&row[0]),
                    read_str(&row[1]),
                    read_str(&row[2])
                )
            })
            .collect();
        states.sort();
        assert_eq!(
            states,
            vec!["inventory:dc-a:device:rtr-a|scope-a|up".to_string()],
            "a different canonical device sharing the legacy management address is suppressed rather than capturing the interface"
        );
    }

    #[tokio::test]
    async fn stale_receipt_lifecycle_cannot_establish_current_state_on_empty_graph() {
        let path = temp_graph_path("critical-interface-stale-empty-graph");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let mut stale = critical_oper_update("down", 1, 101);
        stale.critical_observation.as_mut().unwrap().lifecycle =
            crate::observation::ObservationLifecycle::StaleEvidence
                .as_str()
                .to_string();
        store
            .write(stale)
            .await
            .expect("historical evidence is a successful graph no-op");
        let db = store.db();
        let conn = Connection::new(&db).expect("connection");
        let rows = conn
            .query("MATCH (i:Interface {id: '192.0.2.20:ethernet-1/1'}) RETURN count(i)")
            .expect("interface count")
            .collect::<Vec<_>>();
        assert_eq!(
            read_i64(&rows[0][0]),
            0,
            "historical-only receipt evidence must not mutate current state merely because no graph fence exists"
        );
    }

    #[tokio::test]
    async fn same_device_identity_in_different_scope_is_suppressed_as_scoped_collision() {
        let path = temp_graph_path("critical-interface-same-device-scope-collision");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let identity = "inventory:shared:device:rtr-a";
        let mut first = critical_oper_update("up", 1, 101);
        first.critical_observation.as_mut().unwrap().device_identity = identity.to_string();
        first.critical_observation.as_mut().unwrap().scope = "scope-a".to_string();
        let mut second = critical_oper_update("down", 2, 102);
        second.critical_observation.as_mut().unwrap().observation_id =
            "obs-scope-migration-collision".to_string();
        second
            .critical_observation
            .as_mut()
            .unwrap()
            .device_identity = identity.to_string();
        second.critical_observation.as_mut().unwrap().scope = "scope-b".to_string();
        store.write(first).await.expect("first scope projection");
        store
            .write(second)
            .await
            .expect("conflicting scope suppressed");
        let projection = store
            .critical_interface_projection_state("192.0.2.20:57400", "ethernet-1/1")
            .await
            .expect("projection ownership");
        assert_eq!(projection.device_identity, identity);
        assert_eq!(projection.observation_scope, "scope-a");
        assert_eq!(
            interface_oper_row(&store.db(), "192.0.2.20:ethernet-1/1").0,
            "up",
            "scoped canonical-subject collisions must not silently merge or migrate current state"
        );
    }

    #[tokio::test]
    async fn legacy_zero_authority_is_unpositioned_but_incomplete_metadata_fails_closed() {
        let path = temp_graph_path("critical-interface-authority-shape");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        store
            .write(critical_oper_update("up", 1, 101))
            .await
            .expect("initial critical projection");

        // A pre-authority row migrated into the new schema has all rank
        // columns zero. That exact legacy shape is explicitly unpositioned,
        // so the first verified authority-qualified observation may establish
        // the fence instead of being rejected by unusable legacy metadata.
        {
            let db = store.db();
            let conn = Connection::new(&db).expect("connection");
            conn.query(
                "MATCH (i:Interface {id: '192.0.2.20:ethernet-1/1'}) \
                 SET i.authority_epoch = 0, i.authority_instance = 0, \
                     i.collector_session_generation = 0, i.execution_generation = 0, \
                     i.projection_authority_state = 'legacy'",
            )
            .expect("simulate migrated pre-authority row");
        }
        store
            .write(critical_oper_update("down", 2, 102))
            .await
            .expect("legacy zero-authority row must not block first authoritative projection");
        assert_eq!(
            interface_oper_row(&store.db(), "192.0.2.20:ethernet-1/1"),
            ("down".to_string(), "00000000000000000001".to_string(), 2)
        );

        // Partially initialized authority metadata is not the legacy shape.
        // The projection must fail closed rather than allowing older/current
        // evidence to overwrite a subject whose fence cannot be read.
        {
            let db = store.db();
            let conn = Connection::new(&db).expect("connection");
            conn.query(
                "MATCH (i:Interface {id: '192.0.2.20:ethernet-1/1'}) \
                 SET i.execution_generation = 0",
            )
            .expect("simulate incomplete authority metadata");
        }
        let error = store
            .write(critical_oper_update("up", 3, 103))
            .await
            .expect_err("incomplete authority metadata must fail closed");
        assert!(
            format!("{error:#}").contains("incomplete authority metadata"),
            "{error:#}"
        );
        assert_eq!(
            interface_oper_row(&store.db(), "192.0.2.20:ethernet-1/1"),
            ("down".to_string(), "00000000000000000001".to_string(), 2)
        );
    }

    #[tokio::test]
    async fn preexisting_unpositioned_interface_evidence_shares_entity_and_accepts_first_critical_fence()
     {
        let path = temp_graph_path("critical-interface-preexisting-ordinary");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        store
            .write(unpositioned_oper_update("up", 100))
            .await
            .expect("ordinary oper projection");
        let mut critical = critical_oper_update("down", 4, 104);
        critical
            .critical_observation
            .as_mut()
            .unwrap()
            .device_identity = "inventory:dc-a:device:rtr-a".to_string();
        critical.critical_observation.as_mut().unwrap().scope = "scope-a".to_string();
        store.write(critical).await.expect("critical projection");
        let db = store.db();
        let conn = Connection::new(&db).expect("connection");
        let rows = conn
            .query("MATCH (i:Interface) WHERE i.id = '192.0.2.20:ethernet-1/1' RETURN count(i)")
            .expect("interface count query")
            .collect::<Vec<_>>();
        assert_eq!(read_i64(&rows[0][0]), 1);
        assert_eq!(
            interface_oper_row(&store.db(), "192.0.2.20:ethernet-1/1"),
            ("down".to_string(), "00000000000000000001".to_string(), 4)
        );
    }

    #[tokio::test]
    async fn durable_baseline_and_reconnect_states_do_not_emit_false_transitions() {
        let path = temp_graph_path("critical-interface-lifecycle-events");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let mut baseline = critical_oper_update("down", 1, 101);
        baseline.critical_observation.as_mut().unwrap().lifecycle =
            "baseline_observation".to_string();
        store.write(baseline).await.expect("baseline projection");
        let events = store
            .read_events_history(
                Some("gnmi".to_string()),
                Some("192.0.2.20".to_string()),
                None,
                20,
            )
            .await
            .expect("events");
        assert!(
            events.is_empty(),
            "baseline current-DOWN evidence must not claim a witnessed failure transition"
        );

        let mut transition = critical_oper_update("up", 2, 102);
        transition.critical_observation.as_mut().unwrap().lifecycle =
            "observed_transition".to_string();
        store
            .write(transition)
            .await
            .expect("transition projection");
        let events = store
            .read_events_history(
                Some("gnmi".to_string()),
                Some("192.0.2.20".to_string()),
                None,
                20,
            )
            .await
            .expect("events after transition");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "interface_up");
    }

    #[tokio::test]
    async fn ordinary_and_critical_interface_evidence_share_one_graph_entity() {
        let path = temp_graph_path("critical-interface-shared-identity");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let mut ordinary = unpositioned_oper_update("up", 100);
        ordinary.path = "srl_nokia-interfaces:interface[name=ethernet-1/1]/statistics".to_string();
        ordinary.value = serde_json::json!({"in-octets": 10});
        store
            .write(ordinary)
            .await
            .expect("ordinary statistics projection");
        let mut critical = critical_oper_update("down", 4, 104);
        critical
            .critical_observation
            .as_mut()
            .unwrap()
            .device_identity = "inventory:dc-a:device:rtr-a".to_string();
        critical.critical_observation.as_mut().unwrap().scope = "scope-a".to_string();
        store.write(critical).await.expect("critical projection");
        let db = store.db();
        let conn = Connection::new(&db).expect("connection");
        let rows = conn
            .query("MATCH (i:Interface) WHERE i.id = '192.0.2.20:ethernet-1/1' RETURN count(i)")
            .expect("interface count query")
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 1);
        assert_eq!(read_i64(&rows[0][0]), 1);
        assert_eq!(
            interface_oper_row(&store.db(), "192.0.2.20:ethernet-1/1").0,
            "down"
        );
    }

    #[tokio::test]
    async fn physical_and_subinterface_names_remain_distinct_critical_subjects() {
        let path = temp_graph_path("critical-interface-subinterface");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let mut physical = critical_oper_update("up", 1, 101);
        physical
            .critical_observation
            .as_mut()
            .unwrap()
            .device_identity = "inventory:dc-a:device:rtr-a".to_string();
        physical.critical_observation.as_mut().unwrap().scope = "scope-a".to_string();
        let mut subinterface = critical_oper_update("down", 2, 102);
        subinterface.path = "srl_nokia-interfaces:interface[name=ethernet-1/1.100]".to_string();
        subinterface.value = serde_json::json!({"oper-state": "down"});
        subinterface
            .critical_observation
            .as_mut()
            .unwrap()
            .device_identity = "inventory:dc-a:device:rtr-a".to_string();
        subinterface.critical_observation.as_mut().unwrap().scope = "scope-a".to_string();
        store.write(physical).await.expect("physical projection");
        store
            .write(subinterface)
            .await
            .expect("subinterface projection");
        let db = store.db();
        let conn = Connection::new(&db).expect("connection");
        let rows = conn
            .query(
                "MATCH (i:Interface) WHERE i.device_identity = 'inventory:dc-a:device:rtr-a' \
                 RETURN i.name, i.oper_status",
            )
            .expect("interface query")
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 2);
        let mut states: Vec<_> = rows
            .iter()
            .map(|row| format!("{}|{}", read_str(&row[0]), read_str(&row[1])))
            .collect();
        states.sort();
        assert_eq!(
            states,
            vec![
                "ethernet-1/1.100|down".to_string(),
                "ethernet-1/1|up".to_string()
            ]
        );
    }

    const SYSLOG_SRC_KEY: &str = "syslogsrc/default/udp/127.0.0.1:5514";

    #[tokio::test]
    async fn syslog_fact_candidate_probe_finds_known_bgp_neighbor_without_joining() {
        let path = temp_graph_path("syslog-fact-bgp");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        store
            .write(TelemetryUpdate {
                plan_id: String::new(),
                session_id: String::new(),
                source_protocol: String::new(),
                gnmi_path: Vec::new(),
                is_delete: false,
                collector_id: String::new(),
                target: "leaf1".to_string(),
                vendor: "nokia_srl".to_string(),
                hostname: "leaf1".to_string(),
                role: "leaf".to_string(),
                site: "dc-a".to_string(),
                timestamp_ns: 10,
                path:
                    "network-instance[name=default]/protocols/bgp/neighbor[peer-address=10.1.0.1]"
                        .to_string(),
                value: serde_json::json!({
                    "session-state": "established",
                    "peer-as": 65101,
                    "established-transitions": 4,
                }),

                metric_authority: None,
                critical_observation: None,
            })
            .await
            .expect("seed BGP neighbor");

        let mut rx = store.subscribe_events();
        store
            .write(TelemetryUpdate {
                plan_id: String::new(),
                session_id: String::new(),
                source_protocol: String::new(),
                gnmi_path: Vec::new(),
                is_delete: false,
                collector_id: String::new(),
                target: SYSLOG_SRC_KEY.to_string(),
                vendor: "nokia_srl".to_string(),
                hostname: "leaf1".to_string(),
                role: "leaf".to_string(),
                site: "dc-a".to_string(),
                timestamp_ns: 11,
                path: "signals/syslog_fact/bgp_neighbor".to_string(),
                value: provisional_fact_value(
                    SyslogFact {
                        timestamp_ns: 11,
                        fact_type: "bgp_neighbor".to_string(),
                        category: "protocol".to_string(),
                        hostname: "leaf1".to_string(),
                        source_vendor: "nokia_srl".to_string(),
                        message: "BGP neighbor 10.1.0.1 down".to_string(),
                        raw: "raw".to_string(),
                        transport: "udp".to_string(),
                        peer_addr: "127.0.0.1:5514".to_string(),
                        field_schema: std::collections::BTreeMap::from([
                            ("peer_address".to_string(), "string".to_string()),
                            ("new_state".to_string(), "string".to_string()),
                        ]),
                        fields: std::collections::BTreeMap::from([
                            ("peer_address".to_string(), "10.1.0.1".to_string()),
                            ("new_state".to_string(), "down".to_string()),
                        ]),
                    },
                    unique_candidate("leaf1"),
                ),

                metric_authority: None,
                critical_observation: None,
            })
            .await
            .expect("write syslog fact");

        let event = timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("timed out waiting for candidate syslog fact")
            .expect("receive candidate syslog fact event");
        assert_eq!(event.event_type, "syslog_fact_candidate");
        assert_eq!(event.device_address, SYSLOG_SRC_KEY);
        let detail: serde_json::Value =
            serde_json::from_str(&event.detail_json).expect("detail json");
        assert_eq!(detail["fact_type"], "bgp_neighbor");
        assert_eq!(detail["join"]["status"], "candidate");
        assert_eq!(detail["join"]["authority"], "unverified");
        assert_eq!(detail["join"]["candidate_device_address"], "leaf1");
        assert_eq!(detail["join"]["graph_probe"]["kind"], "bgp_neighbor");
        assert_eq!(detail["join"]["graph_probe"]["matched"], true);
        assert_eq!(
            detail["join"]["graph_probe"]["graph_state"]["session_state"],
            "established"
        );

        // No canonical mutation: the provisional source key must not have
        // created a Device node.
        let conn = Connection::new(&store.db).expect("verify connection");
        let mut stmt = conn
            .prepare("MATCH (d:Device {address: $k}) RETURN count(d)")
            .expect("prepare device count");
        let mut res = conn
            .execute(
                &mut stmt,
                vec![("k", Value::String(SYSLOG_SRC_KEY.to_string()))],
            )
            .expect("count devices for source key");
        let row = res.next().expect("count row");
        assert_eq!(row[0].to_string(), "0");
    }

    #[tokio::test]
    async fn syslog_fact_unresolved_event_is_emitted_without_candidate() {
        let path = temp_graph_path("syslog-fact-orphan");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let mut rx = store.subscribe_events();
        store
            .write(TelemetryUpdate {
                plan_id: String::new(),
                session_id: String::new(),
                source_protocol: String::new(),
                gnmi_path: Vec::new(),
                is_delete: false,
                collector_id: String::new(),
                target: SYSLOG_SRC_KEY.to_string(),
                vendor: "nokia_srl".to_string(),
                hostname: "leaf2".to_string(),
                role: "leaf".to_string(),
                site: "dc-a".to_string(),
                timestamp_ns: 12,
                path: "signals/syslog_fact/interface_state".to_string(),
                value: provisional_fact_value(
                    SyslogFact {
                        timestamp_ns: 12,
                        fact_type: "interface_state".to_string(),
                        category: "protocol".to_string(),
                        hostname: "leaf2".to_string(),
                        source_vendor: "nokia_srl".to_string(),
                        message: "Interface ethernet-1/99 changed state to down".to_string(),
                        raw: "raw".to_string(),
                        transport: "udp".to_string(),
                        peer_addr: "127.0.0.1:5514".to_string(),
                        field_schema: std::collections::BTreeMap::from([
                            ("if_name".to_string(), "string".to_string()),
                            ("new_state".to_string(), "string".to_string()),
                        ]),
                        fields: std::collections::BTreeMap::from([
                            ("if_name".to_string(), "ethernet-1/99".to_string()),
                            ("new_state".to_string(), "down".to_string()),
                        ]),
                    },
                    serde_json::json!({"status": "unresolved", "hostname": "leaf2"}),
                ),

                metric_authority: None,
                critical_observation: None,
            })
            .await
            .expect("write syslog fact");

        let event = timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("timed out waiting for unresolved syslog fact")
            .expect("receive unresolved syslog fact event");
        assert_eq!(event.event_type, "syslog_fact_unresolved");
        let detail: serde_json::Value =
            serde_json::from_str(&event.detail_json).expect("detail json");
        assert_eq!(detail["fact_type"], "interface_state");
        assert_eq!(detail["join"]["status"], "unresolved");
        assert_eq!(detail["join"]["authority"], "unverified");
        assert_eq!(detail["join"]["reason"], "no_unique_hostname_candidate");
    }

    #[tokio::test]
    async fn syslog_bfd_fact_candidate_probe_matches_session_without_mutation() {
        let path = temp_graph_path("syslog-fact-bfd-join");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");

        // Seed a BFD session via OpenConfig path: interface id = "ethernet-1/1"
        store
            .write(TelemetryUpdate {
    plan_id: String::new(),
    session_id: String::new(),
    source_protocol: String::new(),
            gnmi_path: Vec::new(),
            is_delete: false,
            collector_id: String::new(),
                target: "leaf3".to_string(),
                vendor: "nokia_srl".to_string(),
                hostname: "leaf3".to_string(),
                role: "leaf".to_string(),
                site: "dc-a".to_string(),
                timestamp_ns: 20,
                path: "bfd/interfaces/interface[id=ethernet-1/1]/peers/peer[local-discriminator=5001]/state".to_string(),
                value: serde_json::json!({
                    "session-state": "up",
                    "remote-address": "10.2.0.1",
                    "local-address": "10.2.0.2",
                }),

    metric_authority: None,
    critical_observation: None,
})
            .await
            .expect("seed BFD session");

        let mut rx = store.subscribe_events();
        store
            .write(TelemetryUpdate {
                plan_id: String::new(),
                session_id: String::new(),
                source_protocol: String::new(),
                gnmi_path: Vec::new(),
                is_delete: false,
                collector_id: String::new(),
                target: SYSLOG_SRC_KEY.to_string(),
                vendor: "nokia_srl".to_string(),
                hostname: "leaf3".to_string(),
                role: "leaf".to_string(),
                site: "dc-a".to_string(),
                timestamp_ns: 21,
                path: "signals/syslog_fact/bfd_session".to_string(),
                value: provisional_fact_value(
                    SyslogFact {
                        timestamp_ns: 21,
                        fact_type: "bfd_session".to_string(),
                        category: "protocol".to_string(),
                        hostname: "leaf3".to_string(),
                        source_vendor: "nokia_srl".to_string(),
                        message: "BFD session on interface ethernet-1/1 went to down".to_string(),
                        raw: "raw".to_string(),
                        transport: "udp".to_string(),
                        peer_addr: "127.0.0.1:5514".to_string(),
                        field_schema: std::collections::BTreeMap::from([
                            ("if_name".to_string(), "string".to_string()),
                            ("new_state".to_string(), "string".to_string()),
                        ]),
                        fields: std::collections::BTreeMap::from([
                            ("if_name".to_string(), "ethernet-1/1".to_string()),
                            ("new_state".to_string(), "down".to_string()),
                        ]),
                    },
                    unique_candidate("leaf3"),
                ),

                metric_authority: None,
                critical_observation: None,
            })
            .await
            .expect("write bfd syslog fact");

        let event = timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("timed out waiting for BFD syslog fact event")
            .expect("receive BFD syslog fact event");
        assert_eq!(event.event_type, "syslog_fact_candidate");
        let detail: serde_json::Value =
            serde_json::from_str(&event.detail_json).expect("detail json");
        assert_eq!(detail["fact_type"], "bfd_session");
        assert_eq!(detail["join"]["status"], "candidate");
        assert_eq!(detail["join"]["graph_probe"]["kind"], "bfd_session");
        assert_eq!(detail["join"]["graph_probe"]["matched"], true);
        assert_eq!(
            detail["join"]["graph_probe"]["graph_state"]["session_state"],
            "up"
        );

        // The claimed "down" must NOT have mutated the canonical BFD state.
        let conn = Connection::new(&store.db).expect("verify connection");
        let mut stmt = conn
            .prepare("MATCH (b:BfdSession) RETURN b.session_state")
            .expect("prepare bfd state query");
        let mut res = conn.execute(&mut stmt, vec![]).expect("query bfd state");
        let row = res.next().expect("bfd row");
        assert_eq!(read_str(&row[0]), "up");
    }

    #[tokio::test]
    async fn syslog_bfd_fact_candidate_without_graph_match_stays_candidate() {
        let path = temp_graph_path("syslog-fact-bfd-orphan");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let mut rx = store.subscribe_events();
        store
            .write(TelemetryUpdate {
                plan_id: String::new(),
                session_id: String::new(),
                source_protocol: String::new(),
                gnmi_path: Vec::new(),
                is_delete: false,
                collector_id: String::new(),
                target: SYSLOG_SRC_KEY.to_string(),
                vendor: "nokia_srl".to_string(),
                hostname: "leaf4".to_string(),
                role: "leaf".to_string(),
                site: "dc-a".to_string(),
                timestamp_ns: 30,
                path: "signals/syslog_fact/bfd_session".to_string(),
                value: provisional_fact_value(
                    SyslogFact {
                        timestamp_ns: 30,
                        fact_type: "bfd_session".to_string(),
                        category: "protocol".to_string(),
                        hostname: "leaf4".to_string(),
                        source_vendor: "arista".to_string(),
                        message: "BFD peer 10.99.0.1 changed state to down".to_string(),
                        raw: "raw".to_string(),
                        transport: "udp".to_string(),
                        peer_addr: "127.0.0.1:5514".to_string(),
                        field_schema: std::collections::BTreeMap::from([
                            ("remote_address".to_string(), "string".to_string()),
                            ("new_state".to_string(), "string".to_string()),
                        ]),
                        fields: std::collections::BTreeMap::from([
                            ("remote_address".to_string(), "10.99.0.1".to_string()),
                            ("new_state".to_string(), "down".to_string()),
                        ]),
                    },
                    unique_candidate("leaf4"),
                ),

                metric_authority: None,
                critical_observation: None,
            })
            .await
            .expect("write bfd orphan syslog fact");

        let event = timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("timed out waiting for BFD candidate event")
            .expect("receive BFD candidate event");
        assert_eq!(event.event_type, "syslog_fact_candidate");
        let detail: serde_json::Value =
            serde_json::from_str(&event.detail_json).expect("detail json");
        assert_eq!(detail["fact_type"], "bfd_session");
        assert_eq!(detail["join"]["status"], "candidate");
        assert_eq!(detail["join"]["graph_probe"]["matched"], false);
        assert_eq!(
            detail["join"]["graph_probe"]["reason"],
            "no_bfd_session_match"
        );
    }

    #[tokio::test]
    async fn syslog_ospf_fact_is_unresolved_without_candidate() {
        let path = temp_graph_path("syslog-fact-ospf-orphan");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let mut rx = store.subscribe_events();
        store
            .write(TelemetryUpdate {
    plan_id: String::new(),
    session_id: String::new(),
    source_protocol: String::new(),
            gnmi_path: Vec::new(),
            is_delete: false,
            collector_id: String::new(),
                target: SYSLOG_SRC_KEY.to_string(),
                vendor: "cisco_iosxr".to_string(),
                hostname: "spine1".to_string(),
                role: "spine".to_string(),
                site: "dc-a".to_string(),
                timestamp_ns: 40,
                path: "signals/syslog_fact/ospf_neighbor".to_string(),
                value: provisional_fact_value(
                    SyslogFact {
                        timestamp_ns: 40,
                        fact_type: "ospf_neighbor".to_string(),
                        category: "protocol".to_string(),
                        hostname: "spine1".to_string(),
                        source_vendor: "cisco_iosxr".to_string(),
                        message:
                            "OSPF neighbor 10.0.0.2 on interface GigabitEthernet0/0/0 changed to down"
                                .to_string(),
                        raw: "raw".to_string(),
                        transport: "udp".to_string(),
                        peer_addr: "127.0.0.1:5514".to_string(),
                        field_schema: std::collections::BTreeMap::from([
                            ("neighbor_address".to_string(), "string".to_string()),
                            ("if_name".to_string(), "string".to_string()),
                            ("new_state".to_string(), "string".to_string()),
                        ]),
                        fields: std::collections::BTreeMap::from([
                            ("neighbor_address".to_string(), "10.0.0.2".to_string()),
                            ("if_name".to_string(), "GigabitEthernet0/0/0".to_string()),
                            ("new_state".to_string(), "down".to_string()),
                        ]),
                    },
                    serde_json::json!({"status": "unresolved", "hostname": "spine1"}),
                ),

    metric_authority: None,
    critical_observation: None,
})
            .await
            .expect("write ospf syslog fact");

        let event = timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("timed out waiting for OSPF unresolved event")
            .expect("receive OSPF unresolved event");
        assert_eq!(event.event_type, "syslog_fact_unresolved");
        let detail: serde_json::Value =
            serde_json::from_str(&event.detail_json).expect("detail json");
        assert_eq!(detail["fact_type"], "ospf_neighbor");
        assert_eq!(detail["join"]["status"], "unresolved");
    }

    #[tokio::test]
    async fn syslog_isis_fact_never_writes_adjacency() {
        let path = temp_graph_path("syslog-fact-isis-orphan");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let mut rx = store.subscribe_events();
        store
            .write(TelemetryUpdate {
                plan_id: String::new(),
                session_id: String::new(),
                source_protocol: String::new(),
                gnmi_path: Vec::new(),
                is_delete: false,
                collector_id: String::new(),
                target: SYSLOG_SRC_KEY.to_string(),
                vendor: "juniper".to_string(),
                hostname: "spine2".to_string(),
                role: "spine".to_string(),
                site: "dc-a".to_string(),
                timestamp_ns: 50,
                path: "signals/syslog_fact/isis_adjacency".to_string(),
                value: provisional_fact_value(
                    SyslogFact {
                        timestamp_ns: 50,
                        fact_type: "isis_adjacency".to_string(),
                        category: "protocol".to_string(),
                        hostname: "spine2".to_string(),
                        source_vendor: "juniper".to_string(),
                        message: "IS-IS adjacency with 0000.0000.0001 on ge-0/0/0 went down"
                            .to_string(),
                        raw: "raw".to_string(),
                        transport: "udp".to_string(),
                        peer_addr: "127.0.0.1:5514".to_string(),
                        field_schema: std::collections::BTreeMap::from([
                            ("neighbor_id".to_string(), "string".to_string()),
                            ("if_name".to_string(), "string".to_string()),
                            ("new_state".to_string(), "string".to_string()),
                        ]),
                        fields: std::collections::BTreeMap::from([
                            ("neighbor_id".to_string(), "0000.0000.0001".to_string()),
                            ("if_name".to_string(), "ge-0/0/0".to_string()),
                            ("new_state".to_string(), "down".to_string()),
                        ]),
                    },
                    unique_candidate("spine2"),
                ),

                metric_authority: None,
                critical_observation: None,
            })
            .await
            .expect("write isis syslog fact");

        let event = timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("timed out waiting for IS-IS event")
            .expect("receive IS-IS event");
        assert_eq!(event.event_type, "syslog_fact_candidate");
        let detail: serde_json::Value =
            serde_json::from_str(&event.detail_json).expect("detail json");
        assert_eq!(detail["fact_type"], "isis_adjacency");
        assert_eq!(detail["join"]["status"], "candidate");
        assert_eq!(detail["join"]["graph_probe"]["matched"], false);

        // The legacy joiner used to WRITE an IsisAdjacency node from this
        // fact; the provisional path must never do that.
        let conn = Connection::new(&store.db).expect("verify connection");
        let mut stmt = conn
            .prepare("MATCH (a:IsisAdjacency) RETURN count(a)")
            .expect("prepare isis count");
        let mut res = conn
            .execute(&mut stmt, vec![])
            .expect("count isis adjacencies");
        let row = res.next().expect("isis count row");
        assert_eq!(row[0].to_string(), "0");
    }

    #[test]
    fn backfill_remediation_trust_marks_marks_legacy_rows() {
        let path = temp_graph_path("trust-backfill");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");

        // Insert test data in a scoped block so the connection is dropped (and its
        // writes fully committed to lbug) before backfill opens its own connection.
        // lbug 0.15.x does not expose auto-committed writes to a second concurrent
        // connection until the first connection is closed.
        {
            let conn = Connection::new(&store.db).expect("graph connection");

            let mut old_stmt = conn
                .prepare(
                    "CREATE (r:Remediation {\
                        id: $id, detection_id: $did, action: $action, status: $status, \
                        detail_json: $detail, attempted_at: $att, completed_at: $comp})",
                )
                .expect("prepare old remediation");
            conn.execute(
                &mut old_stmt,
                vec![
                    ("id", Value::String("legacy-old".to_string())),
                    ("did", Value::String("det-1".to_string())),
                    ("action", Value::String("log_only".to_string())),
                    ("status", Value::String("success".to_string())),
                    ("detail", Value::String("{}".to_string())),
                    ("att", ts(REMEDIATION_TRUST_CUTOFF_NS - 1)),
                    ("comp", ts(REMEDIATION_TRUST_CUTOFF_NS - 1)),
                ],
            )
            .expect("insert old remediation");

            let mut new_stmt = conn
                .prepare(
                    "CREATE (r:Remediation {\
                        id: $id, detection_id: $did, action: $action, status: $status, \
                        detail_json: $detail, attempted_at: $att, completed_at: $comp})",
                )
                .expect("prepare new remediation");
            conn.execute(
                &mut new_stmt,
                vec![
                    ("id", Value::String("legacy-new".to_string())),
                    ("did", Value::String("det-2".to_string())),
                    ("action", Value::String("log_only".to_string())),
                    ("status", Value::String("success".to_string())),
                    ("detail", Value::String("{}".to_string())),
                    ("att", ts(REMEDIATION_TRUST_CUTOFF_NS + 1)),
                    ("comp", ts(REMEDIATION_TRUST_CUTOFF_NS + 1)),
                ],
            )
            .expect("insert new remediation");
        } // conn dropped — writes now visible to a new connection

        store
            .backfill_remediation_trust_marks()
            .expect("backfill trust marks");

        // Re-open connection for verification queries.
        let conn = Connection::new(&store.db).expect("verify connection");
        let mut query = conn
            .prepare(
                "MATCH (m:RemediationTrustMark) \
                 RETURN m.remediation_id, m.trustworthy, m.reason \
                 ORDER BY m.remediation_id",
            )
            .expect("prepare trust-mark query");
        let rows = conn
            .execute(&mut query, Vec::new())
            .expect("query trust marks")
            .collect::<Vec<_>>();

        assert_eq!(rows.len(), 2);
        assert_eq!(read_str(&rows[0][0]), "legacy-new");
        assert_eq!(read_i64(&rows[0][1]), 1);
        assert_eq!(read_str(&rows[0][2]), REMEDIATION_TRUST_REASON_POST_CUTOFF);
        assert_eq!(read_str(&rows[1][0]), "legacy-old");
        assert_eq!(read_i64(&rows[1][1]), 0);
        assert_eq!(read_str(&rows[1][2]), REMEDIATION_TRUST_REASON_PRE_CUTOFF);
    }

    #[tokio::test]
    async fn subscription_status_write_preserves_device_metadata() {
        let path = temp_graph_path("subscription-status");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");
        let conn = Connection::new(&store.db).expect("graph connection");

        upsert_device(
            &conn,
            "dut:57400",
            "nokia_srl",
            "dut1",
            "",
            "",
            ts(1_000_000_000),
        )
        .expect("seed device");

        store
            .write_subscription_status(SubscriptionStatusWrite {
                device_address: "dut:57400".to_string(),
                path: "interface[name=*]/statistics".to_string(),
                origin: String::new(),
                mode: "SAMPLE".to_string(),
                sample_interval_ns: 10_000_000_000,
                status: "subscribed_but_silent".to_string(),
                first_observed_at_ns: 0,
                last_observed_at_ns: 0,
                updated_at_ns: 2_000_000_000,
            })
            .await
            .expect("write subscription status");

        // Device nodes are keyed by the canonical port-stripped address
        // ("dut"), while SubscriptionStatus.device_address keeps the
        // reported "dut:57400" verbatim for registry lookups.
        let mut status_query = conn
            .prepare(
                "MATCH (d:Device {address: $addr})-[:HAS_SUBSCRIPTION_STATUS]->(s:SubscriptionStatus) \
                 RETURN d.vendor, d.hostname, s.device_address, s.path, s.status",
            )
            .expect("prepare status query");
        let rows = conn
            .execute(
                &mut status_query,
                vec![("addr", Value::String("dut".to_string()))],
            )
            .expect("query status")
            .collect::<Vec<_>>();

        assert_eq!(rows.len(), 1);
        assert_eq!(read_str(&rows[0][0]), "nokia_srl");
        assert_eq!(read_str(&rows[0][1]), "dut1");
        assert_eq!(read_str(&rows[0][2]), "dut:57400");
        assert_eq!(read_str(&rows[0][3]), "interface[name=*]/statistics");
        assert_eq!(read_str(&rows[0][4]), "subscribed_but_silent");
    }

    #[tokio::test]
    async fn site_sync_creates_site_and_located_at_edge() {
        let path = temp_graph_path("site-sync");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");

        store
            .sync_sites_from_targets(vec![TargetConfig {
                acquisition: Default::default(),
                extra_ips: Vec::new(),
                optional: false,
                paths: Vec::new(),
                address: "dut:57400".to_string(),
                enabled: true,
                tls_domain: None,
                ca_cert: None,
                vendor: Some("nokia_srl".to_string()),
                credential_alias: None,
                username_env: None,
                password_env: None,
                username: None,
                password: None,
                hostname: Some("dut1".to_string()),
                role: Some("leaf".to_string()),
                site: Some("lab-london".to_string()),
                selected_paths: Vec::new(),
                collector_id: None,
                created_at_ns: 0,
                updated_at_ns: 0,
                created_by: String::new(),
                updated_by: String::new(),
                last_operator_action: String::new(),
                external_id: None,
                inventory_only: false,
                inventory_platform: None,
                inventory_status: None,
                inventory_tenant: None,
                software_build: None,
                security: None,
                client_cert: None,
                client_key: None,
                schema_binding: None,
            }])
            .await
            .expect("sync sites");

        let conn = Connection::new(&store.db).expect("graph connection");
        let mut site_query = conn
            .prepare(
                "MATCH (d:Device {address: $addr})-[:LOCATED_AT]->(s:Site) \
                 RETURN d.hostname, s.id, s.name, s.kind",
            )
            .expect("prepare site query");
        // Device.address is the canonical port-stripped key —
        // "dut:57400" upserts as "dut" (endpoint kept separately).
        let rows = conn
            .execute(
                &mut site_query,
                vec![("addr", Value::String("dut".to_string()))],
            )
            .expect("query site edge")
            .collect::<Vec<_>>();

        assert_eq!(rows.len(), 1);
        assert_eq!(read_str(&rows[0][0]), "dut1");
        assert_eq!(read_str(&rows[0][1]), "lab-london");
        assert_eq!(read_str(&rows[0][2]), "lab-london");
        assert_eq!(read_str(&rows[0][3]), "unknown");
    }

    #[tokio::test]
    async fn site_upsert_rejects_self_parent_and_cycles() {
        let path = temp_graph_path("site-cycle");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");

        let self_parent = store.upsert_site(test_site("lab", "lab")).await;
        assert!(
            self_parent
                .expect_err("self parent should fail")
                .to_string()
                .contains("parent_id cannot reference itself")
        );

        store
            .upsert_site(test_site("region", ""))
            .await
            .expect("insert region");
        store
            .upsert_site(test_site("dc", "region"))
            .await
            .expect("insert dc");
        let cycle = store.upsert_site(test_site("region", "dc")).await;
        assert!(
            cycle
                .expect_err("cycle should fail")
                .to_string()
                .contains("site hierarchy contains a cycle")
        );
    }

    #[tokio::test]
    async fn site_upsert_rejects_parent_chain_deeper_than_ten() {
        let path = temp_graph_path("site-depth");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open graph store");

        store
            .upsert_site(test_site("site-0", ""))
            .await
            .expect("insert root");
        for index in 1..=10 {
            store
                .upsert_site(test_site(
                    &format!("site-{index}"),
                    &format!("site-{}", index - 1),
                ))
                .await
                .expect("insert allowed depth");
        }

        let too_deep = store.upsert_site(test_site("site-11", "site-10")).await;
        assert!(
            too_deep
                .expect_err("deep chain should fail")
                .to_string()
                .contains("site hierarchy depth exceeds 10")
        );
    }

    fn test_site(id: &str, parent_id: &str) -> SiteRecord {
        SiteRecord {
            id: id.to_string(),
            name: id.to_string(),
            parent_id: parent_id.to_string(),
            kind: "dc".to_string(),
            lat: 0.0,
            lon: 0.0,
            metadata_json: "{}".to_string(),
            environment_id: String::new(),
        }
    }

    // ── BN-015-U2: device saves must never mutate Site records ─────────────

    fn sync_target(address: &str, site: Option<&str>) -> TargetConfig {
        TargetConfig {
            acquisition: Default::default(),
            extra_ips: Vec::new(),
            optional: false,
            paths: Vec::new(),
            address: address.to_string(),
            enabled: true,
            tls_domain: None,
            ca_cert: None,
            vendor: Some("nokia_srl".to_string()),
            credential_alias: None,
            username_env: None,
            password_env: None,
            username: None,
            password: None,
            hostname: Some(format!("host-{address}")),
            role: Some("leaf".to_string()),
            site: site.map(str::to_string),
            selected_paths: Vec::new(),
            collector_id: None,
            created_at_ns: 0,
            updated_at_ns: 0,
            created_by: String::new(),
            updated_by: String::new(),
            last_operator_action: String::new(),
            external_id: None,
            inventory_only: false,
            inventory_platform: None,
            inventory_status: None,
            inventory_tenant: None,
            software_build: None,
            security: None,
            client_cert: None,
            client_key: None,
            schema_binding: None,
        }
    }

    /// (id, name, parent_id, kind, lat, lon, metadata_json) for every Site.
    fn site_rows(store: &GraphStore) -> Vec<Vec<String>> {
        let conn = Connection::new(&store.db).expect("graph connection");
        conn.query(
            "MATCH (s:Site) \
             RETURN s.id, s.name, s.parent_id, s.kind, \
                    s.lat, s.lon, s.metadata_json \
             ORDER BY s.id",
        )
        .expect("site query")
        .into_iter()
        .map(|row| {
            row.iter()
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    Value::Double(d) => d.to_string(),
                    Value::Int64(n) => n.to_string(),
                    other => format!("{other:?}"),
                })
                .collect()
        })
        .collect()
    }

    fn parent_edges(store: &GraphStore) -> Vec<(String, String)> {
        let conn = Connection::new(&store.db).expect("graph connection");
        conn.query("MATCH (p:Site)-[:PARENT_OF]->(s:Site) RETURN p.id, s.id")
            .expect("parent edge query")
            .into_iter()
            .map(|row| (read_str(&row[0]), read_str(&row[1])))
            .collect()
    }

    fn located_at(store: &GraphStore, device_address: &str) -> Vec<String> {
        let conn = Connection::new(&store.db).expect("graph connection");
        let mut stmt = conn
            .prepare("MATCH (d:Device {address: $addr})-[:LOCATED_AT]->(s:Site) RETURN s.id")
            .expect("prepare LOCATED_AT query");
        conn.execute(
            &mut stmt,
            vec![("addr", Value::String(device_address.to_string()))],
        )
        .expect("LOCATED_AT query")
        .into_iter()
        .map(|row| read_str(&row[0]))
        .collect()
    }

    /// Build Region → Datacenter → Building → Rack with distinct kinds,
    /// coordinates and metadata on every level.
    async fn seed_hierarchy(store: &GraphStore) {
        let mut region = test_site("region-emea", "");
        region.name = "EMEA".to_string();
        region.kind = "region".to_string();
        region.lat = 48.1;
        region.lon = 11.5;
        region.metadata_json = r#"{"owner":"infra"}"#.to_string();
        store.upsert_site(region).await.expect("region");

        let mut dc = test_site("dc-fra", "region-emea");
        dc.name = "Frankfurt DC".to_string();
        dc.kind = "datacenter".to_string();
        dc.lat = 50.1;
        dc.lon = 8.6;
        dc.metadata_json = r#"{"power":"dual"}"#.to_string();
        store.upsert_site(dc).await.expect("dc");

        // Building carries a display name that does NOT slug to its id —
        // device site claims resolve it by unique name match.
        let mut bldg = test_site("bldg-tower-a", "dc-fra");
        bldg.name = "Tower A".to_string();
        bldg.kind = "building".to_string();
        bldg.metadata_json = r#"{"floor_count":12}"#.to_string();
        store.upsert_site(bldg).await.expect("building");

        let mut rack = test_site("rack-a01", "bldg-tower-a");
        rack.name = "Rack A01".to_string();
        rack.kind = "rack".to_string();
        rack.metadata_json = r#"{"u_height":42}"#.to_string();
        store.upsert_site(rack).await.expect("rack");
    }

    #[tokio::test]
    async fn site_sync_preserves_existing_hierarchy() {
        let path = temp_graph_path("site-sync-preserve");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open");
        seed_hierarchy(&store).await;
        let before_sites = site_rows(&store);
        let before_parents = parent_edges(&store);

        // Save a device whose free-text site claim resolves (by unique
        // name) to the Building — the whole Region→DC→Building→Rack
        // chain must survive untouched.
        store
            .sync_sites_from_targets(vec![sync_target("10.9.9.1", Some("Tower A"))])
            .await
            .expect("sync sites");

        assert_eq!(
            site_rows(&store),
            before_sites,
            "device save must not modify any Site record"
        );
        assert_eq!(
            parent_edges(&store),
            before_parents,
            "device save must not modify PARENT_OF edges"
        );
        assert_eq!(located_at(&store, "10.9.9.1"), vec!["bldg-tower-a"]);

        // Updating unrelated device properties (second save, new
        // hostname/role via a fresh target) still preserves the site.
        let mut t2 = sync_target("10.9.9.1", Some("Tower A"));
        t2.hostname = Some("renamed".to_string());
        t2.role = Some("spine".to_string());
        store
            .sync_sites_from_targets(vec![t2])
            .await
            .expect("resync sites");
        assert_eq!(site_rows(&store), before_sites);
        assert_eq!(parent_edges(&store), before_parents);
        assert_eq!(located_at(&store, "10.9.9.1"), vec!["bldg-tower-a"]);

        // The site admin API retains full authority: an explicit
        // upsert still updates the record (admin path unchanged).
        let mut edited = test_site("bldg-tower-a", "dc-fra");
        edited.name = "Tower A".to_string();
        edited.kind = "building".to_string();
        edited.metadata_json = r#"{"floor_count":18}"#.to_string();
        store.upsert_site(edited).await.expect("admin site edit");
        let after_admin = site_rows(&store);
        assert!(
            after_admin
                .iter()
                .any(|r| r[0] == "bldg-tower-a" && r[6].contains("18")),
            "admin upsert must still update site metadata: {after_admin:?}"
        );
    }

    #[tokio::test]
    async fn site_sync_move_changes_only_device_association() {
        let path = temp_graph_path("site-sync-move");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open");
        seed_hierarchy(&store).await;
        let mut other = test_site("dc-lon", "region-emea");
        other.name = "London DC".to_string();
        other.kind = "datacenter".to_string();
        store.upsert_site(other).await.expect("second dc");

        store
            .sync_sites_from_targets(vec![
                sync_target("10.9.9.1", Some("Tower A")),
                sync_target("10.9.9.2", Some("London DC")),
            ])
            .await
            .expect("initial sync");
        assert_eq!(located_at(&store, "10.9.9.1"), vec!["bldg-tower-a"]);
        assert_eq!(located_at(&store, "10.9.9.2"), vec!["dc-lon"]);
        let sites_before = site_rows(&store);
        let parents_before = parent_edges(&store);

        // Move device 1 to the other site: only ITS association changes.
        store
            .sync_sites_from_targets(vec![sync_target("10.9.9.1", Some("London DC"))])
            .await
            .expect("move sync");
        assert_eq!(located_at(&store, "10.9.9.1"), vec!["dc-lon"]);
        assert_eq!(
            located_at(&store, "10.9.9.2"),
            vec!["dc-lon"],
            "unrelated device association must be untouched"
        );
        assert_eq!(site_rows(&store), sites_before);
        assert_eq!(parent_edges(&store), parents_before);
    }

    #[tokio::test]
    async fn site_sync_ambiguous_display_name_creates_no_duplicate() {
        let path = temp_graph_path("site-sync-ambiguous");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open");

        // Two branches each contain a site displayed as "DC-1" under
        // explicit distinct ids — the name alone cannot identify one.
        store
            .upsert_site(test_site("region-emea", ""))
            .await
            .expect("region emea");
        store
            .upsert_site(test_site("region-apac", ""))
            .await
            .expect("region apac");
        let mut a = test_site("emea-dc-1", "region-emea");
        a.name = "DC-1".to_string();
        store.upsert_site(a).await.expect("emea dc");
        let mut b = test_site("apac-dc-1", "region-apac");
        b.name = "DC-1".to_string();
        store.upsert_site(b).await.expect("apac dc");

        let site_count_before = site_rows(&store).len();
        store
            .sync_sites_from_targets(vec![sync_target("10.9.9.1", Some("DC-1"))])
            .await
            .expect("sync sites");

        assert_eq!(
            site_rows(&store).len(),
            site_count_before,
            "ambiguous site name must not create a name-derived duplicate"
        );
        assert!(
            located_at(&store, "10.9.9.1").is_empty(),
            "ambiguous site name must not guess an association"
        );
    }

    #[tokio::test]
    async fn site_sync_preserves_slug_id_site_record() {
        let path = temp_graph_path("site-sync-slug-id");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open");
        seed_hierarchy(&store).await;

        // The literal reported defect: an existing Site whose id IS
        // the name-derived slug, carrying real hierarchy/metadata.
        // Pre-fix, the sync's blank record MERGEd onto this id and
        // ON MATCH overwrote parent/kind/coords/metadata and deleted
        // PARENT_OF edges.
        let mut slug_site = test_site("tower-a", "dc-fra");
        slug_site.name = "Tower A".to_string();
        slug_site.kind = "building".to_string();
        slug_site.metadata_json = r#"{"floor_count":12}"#.to_string();
        store.upsert_site(slug_site).await.expect("slug site");
        let before = site_rows(&store);
        let parents_before = parent_edges(&store);

        store
            .sync_sites_from_targets(vec![sync_target("10.9.9.1", Some("Tower A"))])
            .await
            .expect("sync sites");

        assert_eq!(
            site_rows(&store),
            before,
            "slug-id site record must not be overwritten by device save"
        );
        assert_eq!(parent_edges(&store), parents_before);
        // The claim "Tower A" is now genuinely ambiguous: seed_hierarchy's
        // bldg-tower-a AND this slug-id tower-a both carry that display
        // name. A free-text claim must not arbitrarily pick the slug
        // owner — no LOCATED_AT edge is written (explicit unknown).
        assert!(
            located_at(&store, "10.9.9.1").is_empty(),
            "ambiguous display name must not resolve to the slug-id site"
        );
    }

    #[tokio::test]
    async fn site_sync_idempotent_and_survives_restart() {
        let path = temp_graph_path("site-sync-restart");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open");
        seed_hierarchy(&store).await;

        for _ in 0..2 {
            store
                .sync_sites_from_targets(vec![sync_target("10.9.9.1", Some("Tower A"))])
                .await
                .expect("sync sites");
        }
        let sites_before = site_rows(&store);
        let parents_before = parent_edges(&store);
        drop(store);

        // Restart: hierarchy, metadata and the device association all
        // persist; another save still changes nothing.
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("reopen");
        assert_eq!(site_rows(&store), sites_before);
        assert_eq!(parent_edges(&store), parents_before);
        assert_eq!(located_at(&store, "10.9.9.1"), vec!["bldg-tower-a"]);
        store
            .sync_sites_from_targets(vec![sync_target("10.9.9.1", Some("Tower A"))])
            .await
            .expect("post-restart sync");
        assert_eq!(site_rows(&store), sites_before);
        assert_eq!(parent_edges(&store), parents_before);
    }

    #[tokio::test]
    async fn site_sync_preserves_imported_site_record() {
        let path = temp_graph_path("site-sync-imported");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open");

        // Simulate an imported site record (NetBox backfill / site API
        // shape): name-derived id carrying importer metadata.
        let mut imported = test_site("dc-imported", "");
        imported.name = "Imported DC".to_string();
        imported.kind = "datacenter".to_string();
        imported.metadata_json =
            r#"{"source":"netbox","netbox_id":42,"custom_fields":{"env":"prod"}}"#.to_string();
        store.upsert_site(imported).await.expect("imported site");
        let before = site_rows(&store);

        store
            .sync_sites_from_targets(vec![sync_target("10.9.9.1", Some("Imported DC"))])
            .await
            .expect("sync sites");

        assert_eq!(
            site_rows(&store),
            before,
            "imported site metadata must not be overwritten by device save"
        );
        // The claim resolves by unique name to the imported record's
        // explicit id — no slug duplicate is created.
        assert_eq!(located_at(&store, "10.9.9.1"), vec!["dc-imported"]);
        assert_eq!(site_rows(&store).len(), 1);
    }

    #[tokio::test]
    async fn site_sync_slug_collision_with_unrelated_site() {
        let path = temp_graph_path("site-sync-slug-collision");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open");

        // Two DIFFERENT display names that slug to the same id:
        // "Foo-Bar" and "Foo Bar" both derive "foo-bar".
        let mut existing = test_site("foo-bar", "");
        existing.name = "Foo-Bar".to_string();
        existing.kind = "datacenter".to_string();
        store.upsert_site(existing).await.expect("existing site");
        let before = site_rows(&store);

        // The claim "Foo Bar" has no display-name match, and its derived
        // slug "foo-bar" is already owned by the unrelated "Foo-Bar"
        // site. Resolution must fail closed: no edge to the unrelated
        // site and no duplicate Site under a taken id.
        store
            .sync_sites_from_targets(vec![sync_target("10.9.9.1", Some("Foo Bar"))])
            .await
            .expect("sync sites");

        assert_eq!(
            site_rows(&store),
            before,
            "slug collision must not create a Site"
        );
        assert!(
            located_at(&store, "10.9.9.1").is_empty(),
            "slug collision must not link the unrelated slug owner"
        );
    }

    #[tokio::test]
    async fn site_sync_ambiguous_name_with_slug_owner_stays_unresolved() {
        let path = temp_graph_path("site-sync-ambig-slug");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open");

        // Two Sites share the display name "DC-1"; one owns the derived
        // slug id. The free-text claim cannot pick a branch.
        let mut slug_owner = test_site("dc-1", "");
        slug_owner.name = "DC-1".to_string();
        store.upsert_site(slug_owner).await.expect("slug owner");
        let mut other = test_site("emea-dc-1", "");
        other.name = "DC-1".to_string();
        store.upsert_site(other).await.expect("other dc");
        let before = site_rows(&store);

        store
            .sync_sites_from_targets(vec![sync_target("10.9.9.1", Some("DC-1"))])
            .await
            .expect("sync sites");

        assert_eq!(site_rows(&store), before);
        assert!(
            located_at(&store, "10.9.9.1").is_empty(),
            "ambiguous display name must not resolve to the slug owner"
        );
    }

    /// Raw `d.site` claim property for a Device (the mirrored claim,
    /// distinct from the resolved LOCATED_AT edge).
    fn device_site_prop(store: &GraphStore, device_address: &str) -> String {
        let conn = Connection::new(&store.db).expect("graph connection");
        let mut stmt = conn
            .prepare("MATCH (d:Device {address: $addr}) RETURN d.site")
            .expect("prepare d.site query");
        conn.execute(
            &mut stmt,
            vec![("addr", Value::String(device_address.to_string()))],
        )
        .expect("d.site query")
        .into_iter()
        .next()
        .map(|row| read_str(&row[0]))
        .unwrap_or_default()
    }

    #[tokio::test]
    async fn site_sync_stale_edge_lifecycle() {
        let path = temp_graph_path("site-sync-stale-edge");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open");

        let mut site_a = test_site("site-a", "");
        site_a.name = "Site A".to_string();
        store.upsert_site(site_a).await.expect("site a");
        for id in ["shared-1", "shared-2"] {
            let mut s = test_site(id, "");
            s.name = "Shared".to_string();
            store.upsert_site(s).await.expect("shared site");
        }
        let sites_before = site_rows(&store);
        let parents_before = parent_edges(&store);

        // 1. Valid claim resolves.
        store
            .sync_sites_from_targets(vec![sync_target("10.9.9.1", Some("Site A"))])
            .await
            .expect("initial sync");
        assert_eq!(located_at(&store, "10.9.9.1"), vec!["site-a"]);

        // 2. Move to an ambiguous site: the stale Site-A edge must not
        //    remain presenting the old association as current. The raw
        //    claim string stays mirrored on the device.
        store
            .sync_sites_from_targets(vec![sync_target("10.9.9.1", Some("Shared"))])
            .await
            .expect("ambiguous move");
        assert!(
            located_at(&store, "10.9.9.1").is_empty(),
            "ambiguous move must drop the stale LOCATED_AT edge"
        );
        assert_eq!(device_site_prop(&store, "10.9.9.1"), "Shared");

        // 3. Omitted site field (partial update): existing association
        //    state is preserved — here, still no edge.
        store
            .sync_sites_from_targets(vec![sync_target("10.9.9.1", None)])
            .await
            .expect("omitted sync");
        assert!(located_at(&store, "10.9.9.1").is_empty());
        assert_eq!(device_site_prop(&store, "10.9.9.1"), "Shared");

        // 4. Corrected assignment resolves again.
        store
            .sync_sites_from_targets(vec![sync_target("10.9.9.1", Some("Site A"))])
            .await
            .expect("corrected sync");
        assert_eq!(located_at(&store, "10.9.9.1"), vec!["site-a"]);

        // 5. Explicit clear: edge AND mirrored claim are removed.
        store
            .sync_sites_from_targets(vec![sync_target("10.9.9.1", Some(""))])
            .await
            .expect("clear sync");
        assert!(located_at(&store, "10.9.9.1").is_empty());
        assert_eq!(device_site_prop(&store, "10.9.9.1"), "");

        // 6. Idempotent: repeating the clear changes nothing.
        store
            .sync_sites_from_targets(vec![sync_target("10.9.9.1", Some(""))])
            .await
            .expect("repeat clear");
        assert!(located_at(&store, "10.9.9.1").is_empty());
        assert_eq!(device_site_prop(&store, "10.9.9.1"), "");

        // Site records and hierarchy untouched throughout.
        assert_eq!(site_rows(&store), sites_before);
        assert_eq!(parent_edges(&store), parents_before);

        // 7. Restart preserves the cleared state.
        drop(store);
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("reopen");
        assert!(located_at(&store, "10.9.9.1").is_empty());
        assert_eq!(device_site_prop(&store, "10.9.9.1"), "");
        assert_eq!(site_rows(&store), sites_before);
        assert_eq!(parent_edges(&store), parents_before);
    }

    #[tokio::test]
    async fn site_sync_omitted_site_preserves_existing_association() {
        let path = temp_graph_path("site-sync-omit-preserve");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open");

        let mut site_a = test_site("site-a", "");
        site_a.name = "Site A".to_string();
        store.upsert_site(site_a).await.expect("site a");

        store
            .sync_sites_from_targets(vec![sync_target("10.9.9.1", Some("Site A"))])
            .await
            .expect("initial sync");
        assert_eq!(located_at(&store, "10.9.9.1"), vec!["site-a"]);

        // Partial update with NO site field: hostname change only. The
        // LOCATED_AT edge — regardless of which writer established it —
        // must survive.
        let mut partial = sync_target("10.9.9.1", None);
        partial.hostname = Some("renamed".to_string());
        store
            .sync_sites_from_targets(vec![partial])
            .await
            .expect("partial sync");
        assert_eq!(
            located_at(&store, "10.9.9.1"),
            vec!["site-a"],
            "omitted site claim must preserve the existing association"
        );
        assert_eq!(device_site_prop(&store, "10.9.9.1"), "Site A");
    }

    // ── Investigation tests (T3-1) ────────────────────────────────────────────

    #[tokio::test]
    async fn create_and_get_investigation() {
        let path = temp_graph_path("investigation-create");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open");
        let inv = store
            .create_investigation("det-1".into(), "10.0.0.1:57400".into(), "operator".into())
            .await
            .expect("create");
        assert!(!inv.id.is_empty());
        assert_eq!(inv.status, "running");

        let got = store
            .get_investigation(inv.id.clone())
            .await
            .expect("get")
            .expect("should exist");
        assert_eq!(got.detection_id, "det-1");
        assert_eq!(got.trigger, "operator");
    }

    #[tokio::test]
    async fn complete_investigation_updates_status() {
        let path = temp_graph_path("investigation-complete");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open");
        let inv = store
            .create_investigation("det-2".into(), "10.0.0.2:57400".into(), "auto".into())
            .await
            .expect("create");

        store
            .complete_investigation(
                inv.id.clone(),
                "complete".into(),
                "BGP session restored after interface reset.".into(),
                "".into(),
                1234,
                0.001,
            )
            .await
            .expect("complete");

        let got = store
            .get_investigation(inv.id)
            .await
            .expect("get")
            .expect("exists");
        assert_eq!(got.status, "complete");
        assert_eq!(got.tokens_used, 1234);
        assert!(got.summary.contains("BGP"));
    }

    #[tokio::test]
    async fn list_investigations_returns_newest_first() {
        let path = temp_graph_path("investigation-list");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open");
        let _ = store
            .create_investigation("d1".into(), "10.0.0.1".into(), "auto".into())
            .await
            .expect("c1");
        let _ = store
            .create_investigation("d2".into(), "10.0.0.2".into(), "auto".into())
            .await
            .expect("c2");
        let list = store.list_investigations().await.expect("list");
        assert_eq!(list.len(), 2);
    }

    #[tokio::test]
    async fn add_and_list_tool_calls() {
        let path = temp_graph_path("tool-calls");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open");
        let inv = store
            .create_investigation("det-3".into(), "10.0.0.3:57400".into(), "operator".into())
            .await
            .expect("create");

        store
            .add_tool_call(
                inv.id.clone(),
                "get_blast_radius".into(),
                r#"{"device_address":"10.0.0.3:57400"}"#.into(),
                r#"{"devices":["10.0.0.4"]}"#.into(),
            )
            .await
            .expect("add tool call 1");

        store
            .add_tool_call(
                inv.id.clone(),
                "summarise".into(),
                r#"{"text":"BGP session down."}"#.into(),
                r#"{"summary":"BGP session down."}"#.into(),
            )
            .await
            .expect("add tool call 2");

        let calls = store.list_tool_calls(inv.id.clone()).await.expect("list");
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].tool_name, "get_blast_radius");
        assert_eq!(calls[1].tool_name, "summarise");
    }

    #[tokio::test]
    async fn get_investigation_returns_none_for_unknown() {
        let path = temp_graph_path("investigation-missing");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open");
        let result = store
            .get_investigation("nonexistent-id".into())
            .await
            .expect("no error");
        assert!(result.is_none());
    }

    // ── DeviceEmbedding tests (T2-1 / T5-3) ──────────────────────────────────

    #[tokio::test]
    async fn write_and_read_device_embedding_roundtrip() {
        let path = temp_graph_path("embedding-roundtrip");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        let conn = Connection::new(&store.db).expect("conn");
        upsert_device(
            &conn,
            "10.0.0.1:57400",
            "nokia_srl",
            "spine1",
            "",
            "",
            ts(1_000_000_000),
        )
        .expect("seed device");
        drop(conn);

        let rec = EmbeddingRecord {
            device_address: "10.0.0.1:57400".to_string(),
            version: "spectral_v1".to_string(),
            algorithm: "spectral".to_string(),
            dimension: 4,
            vector: vec![0.1, 0.2, 0.3, 0.4],
            computed_at_ns: 1_000_000_000,
        };
        store
            .write_device_embeddings(vec![rec.clone()])
            .await
            .expect("write embedding");

        let results = store
            .list_device_embeddings("10.0.0.1:57400".to_string())
            .await
            .expect("list embeddings");

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].version, "spectral_v1");
        assert_eq!(results[0].algorithm, "spectral");
        assert_eq!(results[0].dimension, 4);
        let diff: f64 = results[0]
            .vector
            .iter()
            .zip(&rec.vector)
            .map(|(a, b)| (a - b).abs())
            .sum();
        assert!(
            diff < 1e-9,
            "vector roundtrip should be lossless; diff={}",
            diff
        );
    }

    #[tokio::test]
    async fn write_device_embedding_multiple_versions() {
        let path = temp_graph_path("embedding-versions");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        let conn = Connection::new(&store.db).expect("conn");
        upsert_device(
            &conn,
            "10.0.0.2:57400",
            "nokia_srl",
            "leaf1",
            "",
            "",
            ts(1_000_000_000),
        )
        .expect("seed device");
        drop(conn);

        let v1 = EmbeddingRecord {
            device_address: "10.0.0.2:57400".to_string(),
            version: "spectral_v1".to_string(),
            algorithm: "spectral".to_string(),
            dimension: 4,
            vector: vec![0.1, 0.2, 0.3, 0.4],
            computed_at_ns: 1_000_000_000,
        };
        let v2 = EmbeddingRecord {
            device_address: "10.0.0.2:57400".to_string(),
            version: "spectral_v2".to_string(),
            algorithm: "spectral".to_string(),
            dimension: 8,
            vector: vec![0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8],
            computed_at_ns: 2_000_000_000,
        };
        store
            .write_device_embeddings(vec![v1, v2])
            .await
            .expect("write embeddings");

        let results = store
            .list_device_embeddings("10.0.0.2:57400".to_string())
            .await
            .expect("list embeddings");

        assert_eq!(results.len(), 2, "both versions should be stored");
        // newest first (computed_at DESC)
        assert_eq!(results[0].version, "spectral_v2");
        assert_eq!(results[0].dimension, 8);
        assert_eq!(results[1].version, "spectral_v1");
        assert_eq!(results[1].dimension, 4);
    }

    #[tokio::test]
    async fn write_device_embedding_upsert_overwrites_same_version() {
        let path = temp_graph_path("embedding-upsert");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        let conn = Connection::new(&store.db).expect("conn");
        upsert_device(
            &conn,
            "10.0.0.3:57400",
            "nokia_srl",
            "leaf2",
            "",
            "",
            ts(1_000_000_000),
        )
        .expect("seed device");
        drop(conn);

        let original = EmbeddingRecord {
            device_address: "10.0.0.3:57400".to_string(),
            version: "spectral_v1".to_string(),
            algorithm: "spectral".to_string(),
            dimension: 4,
            vector: vec![0.1, 0.2, 0.3, 0.4],
            computed_at_ns: 1_000_000_000,
        };
        store
            .write_device_embeddings(vec![original])
            .await
            .expect("first write");

        let updated = EmbeddingRecord {
            device_address: "10.0.0.3:57400".to_string(),
            version: "spectral_v1".to_string(),
            algorithm: "spectral_updated".to_string(),
            dimension: 4,
            vector: vec![0.9, 0.8, 0.7, 0.6],
            computed_at_ns: 2_000_000_000,
        };
        store
            .write_device_embeddings(vec![updated])
            .await
            .expect("upsert write");

        let results = store
            .list_device_embeddings("10.0.0.3:57400".to_string())
            .await
            .expect("list embeddings");

        assert_eq!(results.len(), 1, "upsert should not duplicate");
        assert_eq!(results[0].algorithm, "spectral_updated");
        assert!((results[0].vector[0] - 0.9).abs() < 1e-9);
    }

    #[tokio::test]
    async fn list_device_embeddings_returns_empty_for_unknown_device() {
        let path = temp_graph_path("embedding-empty");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        let results = store
            .list_device_embeddings("does.not.exist:57400".to_string())
            .await
            .expect("list should not error");
        assert!(results.is_empty());
    }

    // ─── BN-016-U1: deterministic BGP peer resolution ─────────────────────

    fn bgp_neighbor_update(
        target: &str,
        peer: &str,
        state: &str,
        peer_as: i64,
        ts_ns: i64,
    ) -> TelemetryUpdate {
        TelemetryUpdate {
            plan_id: String::new(),
            session_id: String::new(),
            source_protocol: String::new(),
            gnmi_path: Vec::new(),
            is_delete: false,
            collector_id: String::new(),
            target: target.to_string(),
            vendor: "nokia_srl".to_string(),
            hostname: target.to_string(),
            role: "leaf".to_string(),
            site: "dc-a".to_string(),
            timestamp_ns: ts_ns,
            path: format!(
                "network-instance[name=default]/protocols/bgp/neighbor[peer-address={peer}]"
            ),
            value: serde_json::json!({
                "session-state": state,
                "peer-as": peer_as,
            }),

            metric_authority: None,
            critical_observation: None,
        }
    }

    fn bmp_peer_state_update(
        target: &str,
        peer: &str,
        state: &str,
        peer_as: u32,
        ts_ns: i64,
    ) -> TelemetryUpdate {
        TelemetryUpdate {
            plan_id: String::new(),
            session_id: String::new(),
            source_protocol: String::new(),
            gnmi_path: Vec::new(),
            is_delete: false,
            collector_id: String::new(),
            target: target.to_string(),
            vendor: "nokia_srl".to_string(),
            hostname: target.to_string(),
            role: "leaf".to_string(),
            site: "dc-a".to_string(),
            timestamp_ns: ts_ns,
            path: "streaming/bmp/peer-state".to_string(),
            value: serde_json::json!({
                "timestamp_ns": ts_ns,
                "collector_peer": "10.255.0.1:179",
                "message_type": "peer-state",
                "peer_type": 0,
                "peer_flags": 0,
                "router_distinguisher": 0,
                "router_address": target,
                "peer_address": peer,
                "peer_as": peer_as,
                "peer_bgp_id": "192.0.2.1",
                "session_state": state,
                "route_entries": [],
                "raw_len": 64,
            }),

            metric_authority: None,
            critical_observation: None,
        }
    }

    fn seed_device(conn: &Connection<'_>, address: &str) {
        upsert_device(conn, address, "vendor", address, "", "", ts(1)).expect("seed device");
    }

    fn claim_alias(conn: &Connection<'_>, ip: &str, device: &str) {
        upsert_device_address(conn, ip, "test_alias", ts(1)).expect("upsert alias");
        link_device_address(conn, ip, device).expect("link alias");
    }

    /// (src, dst, source, peer_address, session_state) sorted for stable asserts.
    fn bgp_edges(conn: &Connection<'_>) -> Vec<(String, String, String, String, String)> {
        let mut stmt = conn
            .prepare(
                "MATCH (a:Device)-[r:BGP_SESSION_WITH]->(b:Device) \
                 RETURN a.address, b.address, r.source, r.peer_address, r.session_state",
            )
            .expect("prepare bgp edges");
        let mut rows = conn.execute(&mut stmt, vec![]).expect("query bgp edges");
        let mut out = Vec::new();
        while let Some(row) = rows.next() {
            out.push((
                read_str(&row[0]),
                read_str(&row[1]),
                read_str(&row[2]),
                read_str(&row[3]),
                read_str(&row[4]),
            ));
        }
        out.sort();
        out
    }

    /// (id, device_address, peer_address, session_state, resolution_status, resolved_device)
    fn bgp_neighbors(
        conn: &Connection<'_>,
    ) -> Vec<(String, String, String, String, String, String)> {
        let mut stmt = conn
            .prepare(
                "MATCH (n:BgpNeighbor) \
                 RETURN n.id, n.device_address, n.peer_address, n.session_state, \
                        n.resolution_status, n.resolved_device",
            )
            .expect("prepare bgp neighbors");
        let mut rows = conn
            .execute(&mut stmt, vec![])
            .expect("query bgp neighbors");
        let mut out = Vec::new();
        while let Some(row) = rows.next() {
            out.push((
                read_str(&row[0]),
                read_str(&row[1]),
                read_str(&row[2]),
                read_str(&row[3]),
                read_str(&row[4]),
                read_str(&row[5]),
            ));
        }
        out.sort();
        out
    }

    #[tokio::test]
    async fn bgp_session_resolves_unique_alias_and_isolates_neighbors() {
        // H1+H2+H3: router R peers A (loopback alias) and B (loopback alias)
        // plus one unknown peer. Each resolves independently of write order.
        let path = temp_graph_path("bgp-resolve-multi");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        {
            let conn = Connection::new(&store.db).expect("conn");
            seed_device(&conn, "10.0.0.1"); // R
            seed_device(&conn, "10.0.0.2"); // A
            seed_device(&conn, "10.0.0.3"); // B
            claim_alias(&conn, "10.9.9.9", "10.0.0.2");
            claim_alias(&conn, "10.9.9.10", "10.0.0.3");
        }
        // Write in an order that must not matter: unknown first.
        store
            .write(bgp_neighbor_update(
                "10.0.0.1",
                "10.9.9.99",
                "idle",
                65000,
                10,
            ))
            .await
            .expect("write unknown peer");
        store
            .write(bgp_neighbor_update(
                "10.0.0.1",
                "10.9.9.9",
                "established",
                65001,
                11,
            ))
            .await
            .expect("write peer A");
        store
            .write(bgp_neighbor_update(
                "10.0.0.1",
                "10.9.9.10",
                "established",
                65002,
                12,
            ))
            .await
            .expect("write peer B");

        let conn = Connection::new(&store.db).expect("conn");
        let edges = bgp_edges(&conn);
        assert_eq!(
            edges,
            vec![
                (
                    "10.0.0.1".to_string(),
                    "10.0.0.2".to_string(),
                    "gnmi".to_string(),
                    "10.9.9.9".to_string(),
                    "established".to_string()
                ),
                (
                    "10.0.0.1".to_string(),
                    "10.0.0.3".to_string(),
                    "gnmi".to_string(),
                    "10.9.9.10".to_string(),
                    "established".to_string()
                ),
            ],
            "only the two uniquely resolved sessions may produce edges"
        );

        let neighbors = bgp_neighbors(&conn);
        assert_eq!(neighbors.len(), 3, "three session observations retained");
        let unknown = neighbors
            .iter()
            .find(|n| n.2 == "10.9.9.99")
            .expect("unknown peer session node");
        assert_eq!(unknown.4, "unresolved");
        assert_eq!(unknown.5, "");
        let resolved_a = neighbors
            .iter()
            .find(|n| n.2 == "10.9.9.9")
            .expect("peer A session node");
        assert_eq!(resolved_a.4, "resolved");
        assert_eq!(resolved_a.5, "10.0.0.2");
        assert_eq!(resolved_a.0, "10.0.0.1:10.9.9.9");
    }

    #[tokio::test]
    async fn bgp_session_ambiguous_alias_produces_no_edge() {
        // H4: two devices claim the same peer address — explicit ambiguity,
        // never an arbitrary first match.
        let path = temp_graph_path("bgp-ambiguous");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        {
            let conn = Connection::new(&store.db).expect("conn");
            seed_device(&conn, "10.0.0.1");
            seed_device(&conn, "10.0.0.2");
            seed_device(&conn, "10.0.0.3");
            claim_alias(&conn, "10.9.9.9", "10.0.0.2");
            claim_alias(&conn, "10.9.9.9", "10.0.0.3");
        }
        store
            .write(bgp_neighbor_update(
                "10.0.0.1",
                "10.9.9.9",
                "established",
                65001,
                10,
            ))
            .await
            .expect("write bgp neighbor");

        let conn = Connection::new(&store.db).expect("conn");
        assert!(
            bgp_edges(&conn).is_empty(),
            "ambiguous alias must not fabricate an edge"
        );
        let neighbors = bgp_neighbors(&conn);
        assert_eq!(neighbors.len(), 1);
        assert_eq!(neighbors[0].4, "ambiguous");
        assert_eq!(neighbors[0].5, "");
    }

    #[tokio::test]
    async fn bgp_session_conflicting_tiers_produces_no_edge() {
        // H5: device D owns the peer IP as its primary address while
        // device E claims it as an alias — deterministic conflict.
        let path = temp_graph_path("bgp-conflict");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        {
            let conn = Connection::new(&store.db).expect("conn");
            seed_device(&conn, "10.0.0.1");
            seed_device(&conn, "10.9.9.9"); // primary owner
            seed_device(&conn, "10.0.0.4"); // alias claimant
            claim_alias(&conn, "10.9.9.9", "10.0.0.4");
        }
        store
            .write(bgp_neighbor_update(
                "10.0.0.1",
                "10.9.9.9",
                "established",
                65001,
                10,
            ))
            .await
            .expect("write bgp neighbor");

        let conn = Connection::new(&store.db).expect("conn");
        assert!(
            bgp_edges(&conn).is_empty(),
            "conflicting evidence must not fabricate an edge"
        );
        let neighbors = bgp_neighbors(&conn);
        assert_eq!(neighbors[0].4, "conflict");
        assert!(neighbors[0].5.is_empty());
    }

    #[tokio::test]
    async fn bgp_session_multiple_peers_to_same_device_keep_state() {
        // H6: two distinct sessions R→A via different peer addresses —
        // independent session state on separate keyed edges.
        let path = temp_graph_path("bgp-multi-session");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        {
            let conn = Connection::new(&store.db).expect("conn");
            seed_device(&conn, "10.0.0.1");
            seed_device(&conn, "10.0.0.2");
            claim_alias(&conn, "10.9.9.9", "10.0.0.2");
            claim_alias(&conn, "10.9.9.10", "10.0.0.2");
        }
        store
            .write(bgp_neighbor_update(
                "10.0.0.1",
                "10.9.9.9",
                "established",
                65001,
                10,
            ))
            .await
            .expect("write session 1");
        store
            .write(bgp_neighbor_update(
                "10.0.0.1",
                "10.9.9.10",
                "idle",
                65001,
                11,
            ))
            .await
            .expect("write session 2");

        let conn = Connection::new(&store.db).expect("conn");
        let edges = bgp_edges(&conn);
        assert_eq!(edges.len(), 2, "two keyed session edges");
        assert!(
            edges
                .iter()
                .any(|e| e.3 == "10.9.9.9" && e.4 == "established")
        );
        assert!(edges.iter().any(|e| e.3 == "10.9.9.10" && e.4 == "idle"));
    }

    #[tokio::test]
    async fn bgp_session_gnmi_and_bmp_keep_separate_provenance() {
        // H8: gNMI and BMP report the same session — distinct session
        // nodes and distinct edges; states do not collapse.
        let path = temp_graph_path("bgp-bmp-gnmi");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        {
            let conn = Connection::new(&store.db).expect("conn");
            seed_device(&conn, "10.0.0.1");
            seed_device(&conn, "10.0.0.2");
            claim_alias(&conn, "10.9.9.9", "10.0.0.2");
        }
        store
            .write(bgp_neighbor_update(
                "10.0.0.1",
                "10.9.9.9",
                "established",
                65001,
                10,
            ))
            .await
            .expect("write gnmi neighbor");
        store
            .write(bmp_peer_state_update(
                "10.0.0.1",
                "10.9.9.9",
                "established",
                65001,
                11,
            ))
            .await
            .expect("write bmp peer state");

        let conn = Connection::new(&store.db).expect("conn");
        let neighbors = bgp_neighbors(&conn);
        assert_eq!(
            neighbors.len(),
            2,
            "gnmi and bmp session nodes are distinct"
        );
        assert!(neighbors.iter().any(|n| n.0 == "10.0.0.1:10.9.9.9"));
        assert!(neighbors.iter().any(|n| n.0 == "bmp:10.0.0.1:10.9.9.9"));

        let edges = bgp_edges(&conn);
        assert_eq!(edges.len(), 2, "one edge per provenance");
        assert!(edges.iter().any(|e| e.2 == "gnmi" && e.1 == "10.0.0.2"));
        assert!(edges.iter().any(|e| e.2 == "bmp" && e.1 == "10.0.0.2"));
    }

    #[tokio::test]
    async fn bgp_session_stale_edge_reconciled_on_ownership_loss() {
        // H9: peer resolves → edge exists; alias ownership removed → the
        // next observation must delete the stale edge.
        let path = temp_graph_path("bgp-stale");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        {
            let conn = Connection::new(&store.db).expect("conn");
            seed_device(&conn, "10.0.0.1");
            seed_device(&conn, "10.0.0.2");
            claim_alias(&conn, "10.9.9.9", "10.0.0.2");
        }
        store
            .write(bgp_neighbor_update(
                "10.0.0.1",
                "10.9.9.9",
                "established",
                65001,
                10,
            ))
            .await
            .expect("write resolved neighbor");
        {
            let conn = Connection::new(&store.db).expect("conn");
            assert_eq!(bgp_edges(&conn).len(), 1);
            conn.query("MATCH ()-[r:KNOWN_ADDRESS_OF]->() DELETE r")
                .expect("remove alias ownership");
        }
        store
            .write(bgp_neighbor_update(
                "10.0.0.1",
                "10.9.9.9",
                "established",
                65001,
                11,
            ))
            .await
            .expect("re-write after ownership loss");

        let conn = Connection::new(&store.db).expect("conn");
        assert!(
            bgp_edges(&conn).is_empty(),
            "stale edge must be reconciled away"
        );
        let neighbors = bgp_neighbors(&conn);
        assert_eq!(neighbors[0].4, "unresolved");
    }

    #[tokio::test]
    async fn bgp_session_replay_is_idempotent_across_restart() {
        // H10: replaying the same observation creates no duplicates and
        // survives a store reopen.
        let path = temp_graph_path("bgp-replay");
        {
            let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
            {
                let conn = Connection::new(&store.db).expect("conn");
                seed_device(&conn, "10.0.0.1");
                seed_device(&conn, "10.0.0.2");
                claim_alias(&conn, "10.9.9.9", "10.0.0.2");
            }
            for ts_ns in [10, 11, 12] {
                store
                    .write(bgp_neighbor_update(
                        "10.0.0.1",
                        "10.9.9.9",
                        "established",
                        65001,
                        ts_ns,
                    ))
                    .await
                    .expect("write bgp neighbor");
            }
            let conn = Connection::new(&store.db).expect("conn");
            assert_eq!(bgp_edges(&conn).len(), 1, "replay must not duplicate edges");
        }
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("reopen store");
        store
            .write(bgp_neighbor_update(
                "10.0.0.1",
                "10.9.9.9",
                "established",
                65001,
                13,
            ))
            .await
            .expect("post-restart write");
        let conn = Connection::new(&store.db).expect("conn");
        assert_eq!(bgp_edges(&conn).len(), 1, "restart replay stays idempotent");
    }

    // ─── BN-016-U1 closeout: batch writes, session identity, fail-closed ──

    fn iface_stats_update(target: &str, if_name: &str, ts_ns: i64) -> TelemetryUpdate {
        TelemetryUpdate {
            plan_id: String::new(),
            session_id: String::new(),
            source_protocol: String::new(),
            gnmi_path: Vec::new(),
            is_delete: false,
            collector_id: String::new(),
            target: target.to_string(),
            vendor: "nokia_srl".to_string(),
            hostname: target.to_string(),
            role: "leaf".to_string(),
            site: "dc-a".to_string(),
            timestamp_ns: ts_ns,
            path: format!("interface[name={if_name}]/statistics"),
            value: serde_json::json!({"in-octets": 1000, "out-octets": 2000}),

            metric_authority: None,
            critical_observation: None,
        }
    }

    fn bmp_peer_state_full(
        target: &str,
        peer: &str,
        state: &str,
        peer_as: u32,
        peer_type: u8,
        rd: u64,
        ts_ns: i64,
    ) -> TelemetryUpdate {
        TelemetryUpdate {
            plan_id: String::new(),
            session_id: String::new(),
            source_protocol: String::new(),
            gnmi_path: Vec::new(),
            is_delete: false,
            collector_id: String::new(),
            target: target.to_string(),
            vendor: "nokia_srl".to_string(),
            hostname: target.to_string(),
            role: "leaf".to_string(),
            site: "dc-a".to_string(),
            timestamp_ns: ts_ns,
            path: "streaming/bmp/peer-state".to_string(),
            value: serde_json::json!({
                "timestamp_ns": ts_ns,
                "collector_peer": "10.255.0.1:179",
                "message_type": "peer-state",
                "peer_type": peer_type,
                "peer_flags": 0,
                "router_distinguisher": rd,
                "router_address": target,
                "peer_address": peer,
                "peer_as": peer_as,
                "peer_bgp_id": "192.0.2.1",
                "session_state": state,
                "route_entries": [],
                "raw_len": 64,
            }),

            metric_authority: None,
            critical_observation: None,
        }
    }

    /// (src, dst, source, peer_address, session_state, session_id) sorted.
    fn bgp_session_edges(
        conn: &Connection<'_>,
    ) -> Vec<(String, String, String, String, String, String)> {
        let mut stmt = conn
            .prepare(
                "MATCH (a:Device)-[r:BGP_SESSION_WITH]->(b:Device) \
                 RETURN a.address, b.address, r.source, r.peer_address, r.session_state, r.session_id",
            )
            .expect("prepare bgp session edges");
        let mut rows = conn
            .execute(&mut stmt, vec![])
            .expect("query bgp session edges");
        let mut out = Vec::new();
        while let Some(row) = rows.next() {
            out.push((
                read_str(&row[0]),
                read_str(&row[1]),
                read_str(&row[2]),
                read_str(&row[3]),
                read_str(&row[4]),
                read_str(&row[5]),
            ));
        }
        out.sort();
        out
    }

    #[tokio::test]
    async fn bgp_batch_write_produces_session_edges_and_state() {
        // B1: the production path is write_batch (WriteCoordinator). A
        // batch containing BGP neighbors, a BMP report and an interface
        // update must commit real graph state — previously the nested
        // BEGIN TRANSACTION in the reconcile helper failed every
        // BGP/BMP update inside the batch transaction.
        let path = temp_graph_path("bgp-batch");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        {
            let conn = Connection::new(&store.db).expect("conn");
            seed_device(&conn, "10.0.0.1");
            seed_device(&conn, "10.0.0.2");
            seed_device(&conn, "10.0.0.3");
            claim_alias(&conn, "10.9.9.9", "10.0.0.2");
            claim_alias(&conn, "10.9.9.10", "10.0.0.3");
        }
        store
            .write_batch(vec![
                bgp_neighbor_update("10.0.0.1", "10.9.9.9", "established", 65001, 10),
                bgp_neighbor_update("10.0.0.1", "10.9.9.10", "idle", 65002, 11),
                bmp_peer_state_update("10.0.0.2", "10.9.9.9", "established", 65001, 12),
                iface_stats_update("10.0.0.1", "ethernet-1/1", 13),
            ])
            .await
            .expect("batch write");

        let conn = Connection::new(&store.db).expect("conn");
        let edges = bgp_edges(&conn);
        assert_eq!(edges.len(), 3, "gnmi x2 + bmp x1 session edges: {edges:?}");
        assert!(edges.iter().any(|e| e.1 == "10.0.0.2" && e.2 == "gnmi"));
        assert!(
            edges
                .iter()
                .any(|e| e.1 == "10.0.0.3" && e.2 == "gnmi" && e.4 == "idle")
        );
        assert!(edges.iter().any(|e| e.2 == "bmp"));
        // Interface write in the same batch committed too.
        let mut stmt = conn
            .prepare("MATCH (i:Interface {id: '10.0.0.1:ethernet-1/1'}) RETURN i.in_octets")
            .expect("prepare iface check");
        let mut rows = conn.execute(&mut stmt, vec![]).expect("iface check");
        let row = rows.next().expect("interface row");
        assert_eq!(row[0].to_string(), "1000");
    }

    #[tokio::test]
    async fn bgp_batch_ambiguous_peer_produces_no_edge() {
        let path = temp_graph_path("bgp-batch-ambig");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        {
            let conn = Connection::new(&store.db).expect("conn");
            seed_device(&conn, "10.0.0.1");
            seed_device(&conn, "10.0.0.2");
            seed_device(&conn, "10.0.0.3");
            claim_alias(&conn, "10.9.9.9", "10.0.0.2");
            claim_alias(&conn, "10.9.9.9", "10.0.0.3");
        }
        store
            .write_batch(vec![
                bgp_neighbor_update("10.0.0.1", "10.9.9.9", "established", 65001, 10),
                iface_stats_update("10.0.0.1", "ethernet-1/1", 11),
            ])
            .await
            .expect("batch write");
        let conn = Connection::new(&store.db).expect("conn");
        assert!(bgp_edges(&conn).is_empty(), "ambiguous peer: no edge");
        let neighbors = bgp_neighbors(&conn);
        assert_eq!(neighbors[0].4, "ambiguous");
    }

    #[tokio::test]
    async fn bgp_batch_failure_does_not_poison_other_updates() {
        // A malformed BMP event inside a batch is counted and skipped;
        // the remaining updates still commit and later writes succeed.
        let path = temp_graph_path("bgp-batch-partial");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        {
            let conn = Connection::new(&store.db).expect("conn");
            seed_device(&conn, "10.0.0.1");
            seed_device(&conn, "10.0.0.2");
            claim_alias(&conn, "10.9.9.9", "10.0.0.2");
        }
        let mut bad = bmp_peer_state_update("10.0.0.1", "10.9.9.9", "established", 65001, 10);
        bad.value = serde_json::json!({"not": "a bmp event"});
        store
            .write_batch(vec![
                bad,
                bgp_neighbor_update("10.0.0.1", "10.9.9.9", "established", 65001, 11),
            ])
            .await
            .expect("batch write returns ok with per-update errors");
        let conn = Connection::new(&store.db).expect("conn");
        assert_eq!(bgp_edges(&conn).len(), 1, "good update still committed");
        store
            .write(bgp_neighbor_update(
                "10.0.0.1", "10.9.9.9", "idle", 65001, 12,
            ))
            .await
            .expect("subsequent single write");
        let conn = Connection::new(&store.db).expect("conn");
        assert_eq!(bgp_edges(&conn)[0].4, "idle");
    }

    #[tokio::test]
    async fn bgp_same_peer_distinct_route_distinguishers_keep_separate_edges() {
        // B2: two BMP sessions to the same peer address under different
        // RDs are distinct sessions — they must not collapse.
        let path = temp_graph_path("bgp-rd-split");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        {
            let conn = Connection::new(&store.db).expect("conn");
            seed_device(&conn, "10.0.0.1");
            seed_device(&conn, "10.0.0.2");
            claim_alias(&conn, "10.9.9.9", "10.0.0.2");
        }
        store
            .write(bmp_peer_state_full(
                "10.0.0.1",
                "10.9.9.9",
                "established",
                65001,
                1,
                100,
                10,
            ))
            .await
            .expect("bmp rd=100");
        store
            .write(bmp_peer_state_full(
                "10.0.0.1", "10.9.9.9", "idle", 65001, 1, 200, 11,
            ))
            .await
            .expect("bmp rd=200");

        let conn = Connection::new(&store.db).expect("conn");
        let edges = bgp_session_edges(&conn);
        let bmp_edges: Vec<_> = edges.iter().filter(|e| e.2 == "bmp").collect();
        assert_eq!(
            bmp_edges.len(),
            2,
            "distinct RDs -> distinct edges: {edges:?}"
        );
        assert_ne!(bmp_edges[0].5, bmp_edges[1].5, "session ids differ");
        assert!(bmp_edges.iter().any(|e| e.4 == "established"));
        assert!(bmp_edges.iter().any(|e| e.4 == "idle"));
        // Reconciling one session (rd=100 goes unresolved via re-write is
        // not possible — peer still resolves); instead verify that a
        // THIRD session write does not disturb the other two.
        store
            .write(bmp_peer_state_full(
                "10.0.0.1", "10.9.9.9", "active", 65001, 1, 300, 12,
            ))
            .await
            .expect("bmp rd=300");
        let conn = Connection::new(&store.db).expect("conn");
        let edges = bgp_session_edges(&conn);
        assert_eq!(
            edges.iter().filter(|e| e.2 == "bmp").count(),
            3,
            "new session added without disturbing existing: {edges:?}"
        );
    }

    #[tokio::test]
    async fn bgp_same_peer_distinct_peer_types_keep_separate_edges() {
        let path = temp_graph_path("bgp-ptype-split");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        {
            let conn = Connection::new(&store.db).expect("conn");
            seed_device(&conn, "10.0.0.1");
            seed_device(&conn, "10.0.0.2");
            claim_alias(&conn, "10.9.9.9", "10.0.0.2");
        }
        store
            .write(bmp_peer_state_full(
                "10.0.0.1",
                "10.9.9.9",
                "established",
                65001,
                0,
                0,
                10,
            ))
            .await
            .expect("global peer");
        store
            .write(bmp_peer_state_full(
                "10.0.0.1",
                "10.9.9.9",
                "established",
                65001,
                2,
                0,
                11,
            ))
            .await
            .expect("local peer");
        let conn = Connection::new(&store.db).expect("conn");
        let edges = bgp_session_edges(&conn);
        assert_eq!(
            edges.len(),
            2,
            "peer-type distinguishes sessions: {edges:?}"
        );
    }

    #[tokio::test]
    async fn bgp_gnmi_same_peer_two_network_instances_keep_separate_sessions() {
        // B2: the SR Linux classifier path carries network-instance —
        // two VRFs with the same peer address are distinct sessions.
        let path = temp_graph_path("bgp-ni-split");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        {
            let conn = Connection::new(&store.db).expect("conn");
            seed_device(&conn, "10.0.0.1");
            seed_device(&conn, "10.0.0.2");
            claim_alias(&conn, "10.9.9.9", "10.0.0.2");
        }
        for (ni, state, ts_ns) in [("vrf-a", "established", 10), ("vrf-b", "idle", 11)] {
            store
                .write(TelemetryUpdate {
                    plan_id: String::new(),
                    session_id: String::new(),
                    source_protocol: String::new(),
                    gnmi_path: Vec::new(),
                    is_delete: false,
                    collector_id: String::new(),
                    target: "10.0.0.1".to_string(),
                    vendor: "nokia_srl".to_string(),
                    hostname: "10.0.0.1".to_string(),
                    role: "leaf".to_string(),
                    site: "dc-a".to_string(),
                    timestamp_ns: ts_ns,
                    path: format!(
                        "network-instance[name={ni}]/protocols/bgp/neighbor[peer-address=10.9.9.9]"
                    ),
                    value: serde_json::json!({"session-state": state, "peer-as": 65001}),

                    metric_authority: None,
                    critical_observation: None,
                })
                .await
                .expect("write ni session");
        }
        let conn = Connection::new(&store.db).expect("conn");
        let neighbors = bgp_neighbors(&conn);
        assert_eq!(neighbors.len(), 2, "two NI sessions: {neighbors:?}");
        assert!(neighbors.iter().any(|n| n.0 == "10.0.0.1:vrf-a:10.9.9.9"));
        assert!(neighbors.iter().any(|n| n.0 == "10.0.0.1:vrf-b:10.9.9.9"));
        let edges = bgp_session_edges(&conn);
        assert_eq!(edges.len(), 2, "independent edges per NI: {edges:?}");
        assert!(edges.iter().any(|e| e.4 == "established"));
        assert!(edges.iter().any(|e| e.4 == "idle"));
    }

    #[tokio::test]
    async fn bgp_peer_as_preserved_when_update_omits_it() {
        // B5: an ON_CHANGE down notification without peer-as must not
        // project peer_as=0 onto the relationship.
        let path = temp_graph_path("bgp-peer-as");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        {
            let conn = Connection::new(&store.db).expect("conn");
            seed_device(&conn, "10.0.0.1");
            seed_device(&conn, "10.0.0.2");
            claim_alias(&conn, "10.9.9.9", "10.0.0.2");
        }
        store
            .write(bgp_neighbor_update(
                "10.0.0.1",
                "10.9.9.9",
                "established",
                65001,
                10,
            ))
            .await
            .expect("established with peer-as");
        // Down update omitting peer-as entirely.
        store
            .write(TelemetryUpdate {
                plan_id: String::new(),
                session_id: String::new(),
                source_protocol: String::new(),
                gnmi_path: Vec::new(),
                is_delete: false,
                collector_id: String::new(),
                target: "10.0.0.1".to_string(),
                vendor: "nokia_srl".to_string(),
                hostname: "10.0.0.1".to_string(),
                role: "leaf".to_string(),
                site: "dc-a".to_string(),
                timestamp_ns: 11,
                path:
                    "network-instance[name=default]/protocols/bgp/neighbor[peer-address=10.9.9.9]"
                        .to_string(),
                value: serde_json::json!({"session-state": "down"}),

                metric_authority: None,
                critical_observation: None,
            })
            .await
            .expect("down without peer-as");
        let conn = Connection::new(&store.db).expect("conn");
        let mut stmt = conn
            .prepare(
                "MATCH (a:Device)-[r:BGP_SESSION_WITH]->(b:Device) \
                 RETURN r.peer_as, r.session_state",
            )
            .expect("prepare edge props");
        let mut rows = conn.execute(&mut stmt, vec![]).expect("edge props");
        let row = rows.next().expect("edge row");
        assert_eq!(row[0].to_string(), "65001", "effective peer-as preserved");
        assert_eq!(read_str(&row[1]), "down");
    }

    #[tokio::test]
    async fn bgp_edge_invalidated_when_ownership_becomes_ambiguous() {
        // B4: ownership evidence changes WITHOUT a new BGP observation —
        // the stored relationship must be invalidated immediately.
        let path = temp_graph_path("bgp-invalidate");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        {
            let conn = Connection::new(&store.db).expect("conn");
            seed_device(&conn, "10.0.0.1");
            seed_device(&conn, "10.0.0.2");
            claim_alias(&conn, "10.9.9.9", "10.0.0.2");
        }
        store
            .write(bgp_neighbor_update(
                "10.0.0.1",
                "10.9.9.9",
                "established",
                65001,
                10,
            ))
            .await
            .expect("resolved write");
        {
            let conn = Connection::new(&store.db).expect("conn");
            assert_eq!(bgp_edges(&conn).len(), 1, "edge exists after resolve");
            // A second device now claims the same peer address — no new
            // BGP telemetry is sent.
            seed_device(&conn, "10.0.0.3");
            claim_alias(&conn, "10.9.9.9", "10.0.0.3");
        }
        {
            let conn = Connection::new(&store.db).expect("conn");
            assert!(
                bgp_edges(&conn).is_empty(),
                "ambiguous ownership must invalidate the stored edge"
            );
            // Removing the conflict restores a unique resolution — the
            // edge is rebuilt from the still-current session evidence.
            conn.query("MATCH (a:DeviceAddress {ip: '10.9.9.9'})-[r:KNOWN_ADDRESS_OF]->(d:Device {address: '10.0.0.3'}) DELETE r")
                .expect("remove conflicting claim");
            // KNOWN_ADDRESS_OF deletion is not hooked; simulate the
            // operator re-asserting the surviving claim.
            link_device_address(&conn, "10.9.9.9", "10.0.0.2").expect("relink");
        }
        {
            let conn = Connection::new(&store.db).expect("conn");
            let edges = bgp_edges(&conn);
            assert_eq!(edges.len(), 1, "unique resolution restored: {edges:?}");
            assert_eq!(edges[0].1, "10.0.0.2");
        }
    }

    #[tokio::test]
    async fn bgp_edge_invalidated_on_identity_claim_change() {
        // B4: EntityIdentity mgmt_ip is ownership evidence too — a new
        // claim on the peer address invalidates without BGP telemetry.
        let path = temp_graph_path("bgp-identity-invalidate");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        {
            let conn = Connection::new(&store.db).expect("conn");
            seed_device(&conn, "10.0.0.1");
            seed_device(&conn, "10.0.0.2");
            claim_alias(&conn, "10.9.9.9", "10.0.0.2");
        }
        store
            .write(bgp_neighbor_update(
                "10.0.0.1",
                "10.9.9.9",
                "established",
                65001,
                10,
            ))
            .await
            .expect("resolved write");
        {
            let conn = Connection::new(&store.db).expect("conn");
            assert_eq!(bgp_edges(&conn).len(), 1);
            seed_device(&conn, "10.0.0.4");
            // Device 10.0.0.4's identity claims the peer address as its
            // mgmt_ip — conflicting with the alias owner.
            crate::graph::common::upsert_entity_identity(
                &conn, "10.0.0.4", "host-d", "", "10.9.9.9", "test", 20,
            )
            .expect("identity claim");
        }
        {
            let conn = Connection::new(&store.db).expect("conn");
            assert!(
                bgp_edges(&conn).is_empty(),
                "conflicting identity claim must invalidate the edge"
            );
        }
    }

    #[tokio::test]
    async fn bgp_resolution_unavailable_fails_closed() {
        // B3: when a required evidence tier cannot be examined the
        // resolution is Unavailable — never Resolved on partial
        // evidence, and no authoritative edge is created.
        let path = temp_graph_path("bgp-unavailable");
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
        {
            let conn = Connection::new(&store.db).expect("conn");
            seed_device(&conn, "10.0.0.1");
            seed_device(&conn, "10.0.0.2");
            claim_alias(&conn, "10.9.9.9", "10.0.0.2");
            // Simulate an unreadable evidence tier.
            conn.query("DROP TABLE HAS_IDENTITY").expect("drop rel");
            conn.query("DROP TABLE EntityIdentity").expect("drop table");
        }
        // The write itself may report a commit error (lbug rolls the
        // transaction back when the dropped table breaks a tolerated
        // sub-write) — what matters is the recorded resolution is
        // fail-closed: no authoritative edge is created.
        let _ = store
            .write(bgp_neighbor_update(
                "10.0.0.1",
                "10.9.9.9",
                "established",
                65001,
                10,
            ))
            .await;
        let conn = Connection::new(&store.db).expect("conn");
        assert!(
            bgp_edges(&conn).is_empty(),
            "unavailable resolution must not create an edge"
        );
        let neighbors = bgp_neighbors(&conn);
        assert_eq!(neighbors.len(), 1, "session observation retained");
        assert_eq!(neighbors[0].4, "unavailable", "status: {neighbors:?}");
        assert!(neighbors[0].5.is_empty());
    }

    #[tokio::test]
    async fn bgp_legacy_unkeyed_edges_migrated_on_open() {
        // B4 migration: edges without session_id are re-keyed when
        // exactly one session node can claim them, invalidated when
        // ambiguous.
        let path = temp_graph_path("bgp-legacy-migrate");
        {
            let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("open store");
            {
                let conn = Connection::new(&store.db).expect("conn");
                seed_device(&conn, "10.0.0.1");
                seed_device(&conn, "10.0.0.2");
                seed_device(&conn, "10.0.0.3");
                claim_alias(&conn, "10.9.9.9", "10.0.0.2");
                claim_alias(&conn, "10.9.9.10", "10.0.0.3");
            }
            store
                .write(bgp_neighbor_update(
                    "10.0.0.1",
                    "10.9.9.9",
                    "established",
                    65001,
                    10,
                ))
                .await
                .expect("write session A");
            store
                .write(bgp_neighbor_update(
                    "10.0.0.1",
                    "10.9.9.10",
                    "idle",
                    65002,
                    11,
                ))
                .await
                .expect("write session B");
            // Simulate pre-session_id edges: strip the key.
            let conn = Connection::new(&store.db).expect("conn");
            conn.query(
                "MATCH ()-[r:BGP_SESSION_WITH]->() SET r.session_id = '', r.peer_type = -1, r.route_distinguisher = '', r.network_instance = ''",
            )
            .expect("strip session ids");
        }
        // Reopen: migration runs.
        let store = GraphStore::open(&path, 256 * 1024 * 1024).expect("reopen store");
        let conn = Connection::new(&store.db).expect("conn");
        let edges = bgp_session_edges(&conn);
        assert_eq!(edges.len(), 2, "both sessions re-keyed: {edges:?}");
        assert!(
            edges.iter().all(|e| !e.5.is_empty()),
            "every edge carries a session id"
        );
        assert!(edges.iter().any(|e| e.4 == "established"));
        assert!(edges.iter().any(|e| e.4 == "idle"));

        // Ambiguous legacy edges: two BMP sessions share the peer
        // address, so unkeyed edges cannot be attributed to a session
        // without guessing — they must be invalidated, not arbitrarily
        // assigned. Session evidence remains in the BgpNeighbor nodes.
        let path2 = temp_graph_path("bgp-legacy-ambig");
        {
            let store = GraphStore::open(&path2, 256 * 1024 * 1024).expect("open store");
            {
                let conn = Connection::new(&store.db).expect("conn");
                seed_device(&conn, "10.0.0.1");
                seed_device(&conn, "10.0.0.2");
                claim_alias(&conn, "10.9.9.9", "10.0.0.2");
            }
            store
                .write(bmp_peer_state_full(
                    "10.0.0.1",
                    "10.9.9.9",
                    "established",
                    65001,
                    1,
                    100,
                    10,
                ))
                .await
                .expect("bmp rd100");
            store
                .write(bmp_peer_state_full(
                    "10.0.0.1", "10.9.9.9", "idle", 65001, 1, 200, 11,
                ))
                .await
                .expect("bmp rd200");
            let conn = Connection::new(&store.db).expect("conn");
            conn.query("MATCH ()-[r:BGP_SESSION_WITH]->() SET r.session_id = ''")
                .expect("strip session ids");
        }
        let store = GraphStore::open(&path2, 256 * 1024 * 1024).expect("reopen store2");
        {
            let conn = Connection::new(&store.db).expect("conn");
            assert!(
                bgp_session_edges(&conn).is_empty(),
                "ambiguous legacy edges must be invalidated, not guessed"
            );
            // Session evidence is retained; re-observation rebuilds only
            // the observed session's edge.
            let neighbors = bgp_neighbors(&conn);
            assert_eq!(neighbors.len(), 2, "session nodes retained");
        }
        store
            .write(bmp_peer_state_full(
                "10.0.0.1",
                "10.9.9.9",
                "established",
                65001,
                1,
                100,
                12,
            ))
            .await
            .expect("re-observe rd100");
        {
            let conn = Connection::new(&store.db).expect("conn");
            let edges = bgp_session_edges(&conn);
            assert_eq!(edges.len(), 1, "only re-observed session edged: {edges:?}");
            assert!(edges[0].5.contains("rd100"));
        }
    }
}

// ─── New Telemetry Event Handlers for Immediate Wins ────────────────────────

/// Write interface description for service discovery
fn write_interface_description(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    if_name: &str,
    description: &str,
) -> Result<()> {
    let bare = crate::registry::strip_port(&update.target);
    let now = ts(update.timestamp_ns);

    // Update Interface node with description
    let mut stmt = conn.prepare(
        "MATCH (d:Device {address: $device_address})-[:HAS_INTERFACE]->(i:Interface {name: $if_name}) \
         SET i.description = $description, i.updated_at_ns = $timestamp_ns"
    ).context("prepare update interface description")?;
    conn.execute(
        &mut stmt,
        vec![
            ("device_address", Value::String(bare.to_string())),
            ("if_name", Value::String(if_name.to_string())),
            ("description", Value::String(description.to_string())),
            ("timestamp_ns", Value::Int64(update.timestamp_ns)),
        ],
    )
    .context("update interface description")?;

    // Trigger service discovery if description contains service indicators
    if description.to_lowercase().contains("api")
        || description.to_lowercase().contains("database")
        || description.to_lowercase().contains("cache")
        || description.to_lowercase().contains("gateway")
        || description.to_lowercase().contains("load")
        || description.to_lowercase().contains("service")
    {
        // Create a state change event for service discovery
        let _ = write_state_change_event(
            conn,
            &update.target,
            "service_discovery_candidate",
            &serde_json::json!({
                "interface": if_name,
                "description": description,
                "discovery_method": "interface_description"
            })
            .to_string(),
            "gNMI",
            now,
            update.timestamp_ns,
            &broadcast::Sender::new(1),
            &crate::correlation_buffer::CorrelationBuffer::new(45),
        );
    }

    Ok(())
}

/// Write service endpoint from telemetry
fn write_service_endpoint(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    if_name: &str,
    service_type: &str,
    service_name: &str,
    confidence: f64,
) -> Result<()> {
    let bare = crate::registry::strip_port(&update.target);
    let endpoint_id = format!("service-{}-{}-{}", bare, if_name, service_type);

    // Create or update ServiceEndpoint node
    let mut stmt = conn
        .prepare(
            "MERGE (se:ServiceEndpoint {id: $endpoint_id}) \
         SET se.device_address = $device_address, \
             se.interface_name = $interface_name, \
             se.service_type = $service_type, \
             se.service_name = $service_name, \
             se.endpoint_type = $endpoint_type, \
             se.discovered_via = $discovered_via, \
             se.confidence_score = $confidence_score, \
             se.updated_at_ns = $updated_at_ns",
        )
        .context("prepare create service endpoint")?;
    conn.execute(
        &mut stmt,
        vec![
            ("endpoint_id", Value::String(endpoint_id.clone())),
            ("device_address", Value::String(bare.to_string())),
            ("interface_name", Value::String(if_name.to_string())),
            ("service_type", Value::String(service_type.to_string())),
            ("service_name", Value::String(service_name.to_string())),
            ("endpoint_type", Value::String("internal".to_string())),
            ("discovered_via", Value::String("telemetry".to_string())),
            ("confidence_score", Value::Double(confidence)),
            ("updated_at_ns", Value::Int64(update.timestamp_ns)),
        ],
    )
    .context("create service endpoint")?;

    // Create relationship to device
    let mut stmt = conn
        .prepare(
            "MATCH (d:Device {address: $device_address}), (se:ServiceEndpoint {id: $endpoint_id}) \
         MERGE (d)-[:HOSTS_SERVICE {role: $endpoint_type, updated_at: $updated_at}]->(se)",
        )
        .context("prepare service endpoint relationship")?;
    conn.execute(
        &mut stmt,
        vec![
            ("device_address", Value::String(bare.to_string())),
            ("endpoint_id", Value::String(endpoint_id)),
            ("endpoint_type", Value::String("internal".to_string())),
            ("updated_at", Value::Int64(update.timestamp_ns)),
        ],
    )
    .context("create service endpoint relationship")?;

    Ok(())
}

/// Write QoS policy change
fn write_qos_policy_change(
    conn: &Connection<'_>,
    update: &TelemetryUpdate,
    policy_name: &str,
    _action: &str,
    interface_name: Option<&str>,
) -> Result<()> {
    let bare = crate::registry::strip_port(&update.target);
    let policy_id = format!("qos-{}-{}", bare, policy_name);

    // Create or update QoSPolicy node
    let mut stmt = conn
        .prepare(
            "MERGE (qp:QoSPolicy {id: $policy_id}) \
         SET qp.device_address = $device_address, \
             qp.policy_name = $policy_name, \
             qp.policy_type = $policy_type, \
             qp.updated_at_ns = $updated_at_ns",
        )
        .context("prepare create qos policy")?;
    conn.execute(
        &mut stmt,
        vec![
            ("policy_id", Value::String(policy_id.clone())),
            ("device_address", Value::String(bare.to_string())),
            ("policy_name", Value::String(policy_name.to_string())),
            ("policy_type", Value::String("dynamic".to_string())),
            ("updated_at_ns", Value::Int64(update.timestamp_ns)),
        ],
    )
    .context("create qos policy")?;

    // If interface is specified, create relationship
    if let Some(if_name) = interface_name {
        let mut stmt = conn
            .prepare(
                "MATCH (i:Interface {name: $if_name}), (qp:QoSPolicy {id: $policy_id}) \
             WHERE i.device_address = $device_address \
             MERGE (i)-[:APPLIES_QOS {direction: $direction, updated_at: $updated_at}]->(qp)",
            )
            .context("prepare qos interface relationship")?;
        conn.execute(
            &mut stmt,
            vec![
                ("if_name", Value::String(if_name.to_string())),
                ("policy_id", Value::String(policy_id)),
                ("device_address", Value::String(bare.to_string())),
                ("direction", Value::String("ingress".to_string())),
                ("updated_at", Value::Int64(update.timestamp_ns)),
            ],
        )
        .context("create qos interface relationship")?;
    }

    Ok(())
}

/// Guarded ConfigItem write shared by `upsert_config_item` (internal
/// callers) and `upsert_config_item_authorized` (request boundary).
/// MUST be called with `write_lock` held and a live `Connection`.
///
/// Resolves the EFFECTIVE persisted identity via a targeted id lookup,
/// applies the caller's authorization policy (`admin_gate`), then the
/// structural SEC-19 boundary (retired classes / protected secret names
/// require a verified migration tombstone bound to that exact record),
/// and only then merges — all inside the same write boundary.
fn upsert_config_item_guarded(
    conn: &Connection,
    item: &ConfigItemRecord,
    tombstone_counterpart_ok: bool,
    admin_gate: Option<bool>,
) -> std::result::Result<(), ConfigWriteRejection> {
    let store_err = |e: anyhow::Error| ConfigWriteRejection::Store(e);
    let mut lookup = conn
        .prepare(
            "MATCH (c:ConfigItem {id: $id}) \
             RETURN c.name, c.config_class",
        )
        .map_err(|e| store_err(anyhow::anyhow!("config item lookup prepare: {e}")))?;
    let existing: Option<(String, String)> = conn
        .execute(&mut lookup, vec![("id", Value::String(item.id.clone()))])
        .map_err(|e| store_err(anyhow::anyhow!("config item lookup: {e}")))?
        .next()
        .map(|row| (read_str(&row[0]), read_str(&row[1])));
    // Effective persisted identity after this write: the MERGE retains
    // the stored name/class on id match.
    let (eff_name, eff_class) = existing
        .clone()
        .unwrap_or_else(|| (item.name.clone(), item.config_class.clone()));

    if let Some(admin) = admin_gate {
        // SEC-20: sensitive classes and protected names (including the
        // routing-service credential DESTINATION) are admin-only.
        if !admin
            && (is_sensitive_config_class(&eff_class)
                || PROTECTED_CONFIG_NAMES.contains(&eff_name.as_str()))
        {
            return Err(ConfigWriteRejection::Forbidden);
        }
        // BN-022: retired credential classes and secret-bearing names
        // are managed exclusively by the protected AuthStore — the
        // generic config API must never (re)create them.
        if RETIRED_CREDENTIAL_CLASSES.contains(&eff_class.as_str()) {
            return Err(ConfigWriteRejection::Gone(
                "credential classes are managed by the protected auth store; \
                 use /api/auth/* endpoints",
            ));
        }
        if crate::auth_store::PROTECTED_SECRET_CONFIG_NAMES.contains(&item.name.as_str()) {
            return Err(ConfigWriteRejection::Gone(
                "secret-bearing config names are managed by the protected auth \
                 store; use `bonsai auth set-service-token` or the documented \
                 environment override",
            ));
        }
    }

    // SEC-19: retired credential classes are a structural storage
    // boundary, not just a REST-layer restriction. A generic graph
    // write must never (re)create or mutate records in the retired
    // classes — the only legitimate writer is a strictly verified
    // migration tombstone bound to that exact persisted record.
    let retired_class = RETIRED_CREDENTIAL_CLASSES.contains(&eff_class.as_str());
    if retired_class || crate::auth_store::protected_config_disposition(&eff_name).is_some() {
        let strict_schema = crate::auth_store::validate_migration_tombstone_schema(item).is_ok();
        let identity_match = existing
            .as_ref()
            .is_some_and(|(n, c)| *n == item.name && *c == item.config_class);
        if !(strict_schema && identity_match && tombstone_counterpart_ok) {
            return Err(ConfigWriteRejection::Store(anyhow::anyhow!(
                "config item id '{}' resolves to protected secret name \
                 '{}'; only a verified migration tombstone bound to \
                 that record may write it",
                item.id,
                eff_name
            )));
        }
    }
    merge_config_item(conn, item).map_err(ConfigWriteRejection::Store)
}

/// Raw ConfigItem MERGE shared by the guarded `upsert_config_item` and
/// the fixture-only `upsert_config_item_unchecked`. Callers must have
/// already enforced the protected-identity policy — this performs no
/// authorization checks of its own.
fn merge_config_item(conn: &Connection, item: &ConfigItemRecord) -> Result<()> {
    let now = ts(now_ns());
    let mut stmt = conn.prepare(
        "MERGE (c:ConfigItem {id: $id}) \
         ON CREATE SET c.config_class = $cls, c.vendor = $vendor, c.name = $name, \
           c.version = $ver, c.content_json = $content, c.enabled = $enabled, \
           c.created_by = $created_by, c.created_at = $ts, c.updated_at = $ts \
         ON MATCH SET c.content_json = $content, c.enabled = $enabled, \
           c.version = $ver, c.updated_at = $ts",
    )?;
    conn.execute(
        &mut stmt,
        vec![
            ("id", Value::String(item.id.clone())),
            ("cls", Value::String(item.config_class.clone())),
            ("vendor", Value::String(item.vendor.clone())),
            ("name", Value::String(item.name.clone())),
            ("ver", Value::String(item.version.clone())),
            ("content", Value::String(item.content_json.clone())),
            ("enabled", Value::Bool(item.enabled)),
            ("created_by", Value::String(item.created_by.clone())),
            ("ts", now),
        ],
    )?;
    Ok(())
}
