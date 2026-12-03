use anyhow::Context;
use std::pin::Pin;
use std::sync::Arc;

use futures::{Stream, StreamExt};
use lbug::{Connection, Value};
use prost::Message as _;
use sha2::{Digest, Sha256};
use tokio_stream::wrappers::BroadcastStream;
use tonic::{Code, Request, Response, Status, Streaming};

use crate::collector_auth::{
    AuthPolicy, CORE_ADMIN_PROTOCOL, CollectorAuthz, CollectorGrant, DETECTION_INGEST_PROTOCOL,
    OPERATOR_READ_PROTOCOL, ReadScope, SIDECAR_PROTOCOL, STREAM_REVALIDATE_INTERVAL,
};
use crate::config::{SelectedSubscriptionPath, TargetConfig};
use crate::credentials::{CredentialSummary, CredentialVault, ResolvePurpose, ResolvedCredential};
use crate::discovery;
use crate::event_bus::InProcessBus;
use crate::gnmi_set::gnmi_set;
use crate::graph::{GraphStore, SiteRecord};
use crate::ingest;
use crate::registry::{ApiRegistry, DeviceRegistry};
use crate::sidecar_registry::SidecarRegistry;
use crate::store::BonsaiStore;
use crate::telemetry_identity::VerifiedIngressPrincipal;
use crate::write_coordinator::{PriorityWriteRequest, WriteCoordinator};

/// M6E bumped the wire contract for authenticated remote-collector YANG
/// discovery (PollYangDiscoveryJobs / SubmitYangDiscoveryResult). v5
/// collectors remain MinorSkew-compatible for all pre-existing RPCs but
/// are never dispatched executable discovery jobs. OI-1/OI-2 v7 adds
/// critical-observation receipt metadata and explicit per-record durable
/// outcomes; additive legacy traffic remains minor-skew compatible.
pub const PROTOCOL_VERSION_CURRENT: u32 = 7;
pub const PROTOCOL_VERSION: u32 = PROTOCOL_VERSION_CURRENT;

/// Minimum collector protocol version that understands the acquisition
/// contract (`ManagedDevice.acquisition`, path provenance and explicit
/// empty/disabled semantics). Collectors below this version interpret an
/// empty `selected_paths` list as "derive from capabilities", so explicit
/// or disabled plans must never be delivered to them.
pub const ACQUISITION_CONTRACT_VERSION: u32 = 2;

/// Minimum collector protocol version that understands the transport
/// security contract (`ManagedDevice.security`, `client_cert`,
/// `client_key`). Collectors below this version ignore those fields and
/// would silently downgrade `security="mtls"` to plain TLS verify —
/// mTLS assignments must never be delivered to them.
pub const SECURITY_CONTRACT_VERSION: u32 = 3;

/// Minimum collector protocol version that understands the assignment
/// lifecycle contract (`DeviceAssignment.rejected`/`reject_reason`,
/// `AssignmentUpdate.generation`, heartbeat
/// `applied_assignment_generation`). Older collectors cannot express an
/// explicit rejected/unavailable outcome — a rejected assignment must
/// never be delivered to them (it would be misread as usable).
pub const ASSIGNMENT_LIFECYCLE_CONTRACT_VERSION: u32 = 4;

/// Minimum collector protocol version that understands the schema-bound
/// acquisition contract (`ManagedDevice.schema_binding_*`, lifecycle
/// binding echo). A collector below this version would ignore the
/// approval binding and could execute an unapproved manifest, so
/// schema-bound assignments must never be delivered to it.
pub const SCHEMA_BOUND_CONTRACT_VERSION: u32 = 5;

/// Version compatibility result. Major skew (>= 10 apart) is a hard error;
/// any other mismatch is a warning; matching versions are compatible.
#[derive(Debug, PartialEq, Eq)]
pub enum VersionCompat {
    Compatible,
    MinorSkew { client: u32, server: u32 },
    MajorSkew { client: u32, server: u32 },
}

pub fn check_protocol_compat(client_version: u32, server_version: u32) -> VersionCompat {
    if client_version == server_version {
        VersionCompat::Compatible
    } else if client_version.abs_diff(server_version) >= 10 || client_version == 0 {
        VersionCompat::MajorSkew {
            client: client_version,
            server: server_version,
        }
    } else {
        VersionCompat::MinorSkew {
            client: client_version,
            server: server_version,
        }
    }
}

pub mod pb {
    #![allow(clippy::all)]
    tonic::include_proto!("bonsai.v1");
}

pub use pb::bonsai_graph_server::{BonsaiGraph, BonsaiGraphServer};
use pb::*;

/// Connection info for a managed target. Credentials stay inside the Rust process.
#[derive(Clone)]
pub struct TargetConnInfo {
    pub address: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub conn_security: crate::gnmi_security::ConnSecurity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CriticalAdmissionDecision {
    NotCritical,
    NewlyDurable,
    Duplicate { republish: bool },
    TerminalReject(String),
}

fn duplicate_republish_needed(projection_state: &str) -> bool {
    matches!(
        projection_state,
        "untracked" | "projection_failed" | "authority_suppressed"
    )
}

fn apply_stored_critical_metadata(
    telemetry: &mut crate::telemetry::TelemetryUpdate,
    stored: &crate::sqlite_store::StoredObservationReceipt,
) {
    if let Some(metadata) = telemetry.critical_observation.as_mut() {
        metadata.collector_id = stored.collector_id.clone();
        metadata.device_identity = stored.device_identity.clone();
        metadata.scope = stored.scope.clone();
        metadata.authority_epoch = stored.authority_epoch;
        metadata.authority_instance = stored.authority_instance;
        metadata.collector_session_generation = stored.collector_session_generation;
        metadata.execution_generation = stored.execution_generation;
        metadata.collector_received_at_ns = stored.collector_received_at_ns;
        metadata.core_received_at_ns = stored.core_received_at_ns;
        metadata.durable_accepted_at_ns = stored.durable_accepted_at_ns;
        metadata.lifecycle = stored.lifecycle.clone();
    }
}

#[allow(clippy::too_many_arguments)]
fn stored_receipt_matches_wire(
    stored: &crate::sqlite_store::StoredObservationReceipt,
    wire: &pb::TelemetryIngestUpdate,
    target_address: &str,
    authenticated_collector_id: &str,
    payload_sha256: &str,
    evidence_sha256: &str,
) -> bool {
    stored.observation_id == wire.observation_id
        && stored.observation_class == wire.observation_class
        && stored.collector_id == authenticated_collector_id
        && stored.collector_epoch == wire.collector_epoch
        && stored.collector_sequence == wire.collector_sequence
        && stored.target_address == target_address
        && stored.plan_id == wire.plan_id
        && stored.session_id == wire.session_id
        && stored.is_delete == wire.is_delete
        && stored.payload_sha256 == payload_sha256
        && stored.evidence_sha256 == evidence_sha256
}

pub struct BonsaiService<S: BonsaiStore> {
    store: Arc<S>,
    registry: Arc<ApiRegistry>,
    credentials: Arc<CredentialVault>,
    bus: Arc<InProcessBus>,
    debouncer: Option<Arc<ingest::TelemetryDebouncer>>,
    collector_manager: Option<Arc<crate::assignment::CollectorManager>>,
    sidecar_registry: Arc<SidecarRegistry>,
    sqlite_store: Option<Arc<crate::sqlite_store::SqliteStore>>,
    collector_authz: CollectorAuthz,
    auth_policy: AuthPolicy,
    /// Explicit isolated-lab opt-in (runtime.dev_open_credential_assignments):
    /// allows credential-bearing assignments to unauthenticated
    /// development-compat collector sessions. Ignored under
    /// AuthPolicy::Required — mTLS/token is always required there.
    dev_open_credential_assignments: bool,
    ha_coordinator: Option<Arc<crate::ha_coordinator::HACoordinator>>,
    detection_coordinator: Option<Arc<WriteCoordinator>>,
    /// Authoritative subscription-session registry (M5.2B). Remote
    /// collectors feed it through the authenticated
    /// `SubscriptionLifecycle` RPC; local acquisition feeds it
    /// in-process; the subscription verifier reads current sessions
    /// from it.
    session_registry: Arc<crate::subscription_sessions::SubscriptionSessionRegistry>,
    /// Channel into the subscription verifier's plan stream (M5.2B
    /// review B3): authenticated submitted manifests from remote
    /// collectors are forwarded here so coverage expectations bind to
    /// the actual Subscribe path set. `None` when no verifier runs.
    subscription_plan_tx:
        Option<tokio::sync::mpsc::Sender<crate::subscription_status::SubscriptionPlan>>,
    /// Clock for schema-binding evidence-expiry authorization checks at
    /// the lifecycle boundary (M6C-2). Production uses the system clock;
    /// tests inject a controllable source.
    schema_binding_clock: crate::schema_binding::SchemaBindingClock,
    /// (library_root, cache_root, bundle_key_env) for Core-side YANG
    /// Library resolution of collector-submitted discovery evidence
    /// (M6E). `None` disables remote admission — jobs finish failed.
    yang_roots: Option<(String, String, String)>,
}

impl<S: BonsaiStore> BonsaiService<S> {
    pub fn new(
        store: Arc<S>,
        registry: Arc<ApiRegistry>,
        credentials: Arc<CredentialVault>,
        bus: Arc<InProcessBus>,
        debouncer: Option<Arc<ingest::TelemetryDebouncer>>,
        collector_manager: Option<Arc<crate::assignment::CollectorManager>>,
        sidecar_registry: Arc<SidecarRegistry>,
        sqlite_store: Option<Arc<crate::sqlite_store::SqliteStore>>,
        ha_coordinator: Option<Arc<crate::ha_coordinator::HACoordinator>>,
        detection_coordinator: Option<Arc<WriteCoordinator>>,
    ) -> Self {
        let collector_authz = CollectorAuthz::new(sqlite_store.clone());
        Self {
            store,
            registry,
            credentials,
            bus,
            debouncer,
            collector_manager,
            sidecar_registry,
            sqlite_store,
            collector_authz,
            // Fail closed by default: deployments must opt in to
            // development-compat explicitly via runtime.auth_mode.
            auth_policy: AuthPolicy::Required,
            dev_open_credential_assignments: false,
            ha_coordinator,
            detection_coordinator,
            session_registry: Arc::new(
                crate::subscription_sessions::SubscriptionSessionRegistry::new(),
            ),
            subscription_plan_tx: None,
            schema_binding_clock: crate::schema_binding::SchemaBindingClock::system(),
            yang_roots: None,
        }
    }

    /// Wire the YANG library roots used to resolve collector-submitted
    /// discovery evidence into applicability snapshots (M6E). Only the
    /// Core service needs this; the collector never resolves schemas.
    pub fn with_yang_library_roots(
        mut self,
        library_root: String,
        cache_root: String,
        bundle_key_env: String,
    ) -> Self {
        self.yang_roots = Some((library_root, cache_root, bundle_key_env));
        self
    }

    /// Wire the subscription verifier's plan channel so authenticated
    /// submitted manifests reach the coverage verifier (M5.2B B3).
    pub fn with_subscription_plan_tx(
        mut self,
        tx: Option<tokio::sync::mpsc::Sender<crate::subscription_status::SubscriptionPlan>>,
    ) -> Self {
        self.subscription_plan_tx = tx;
        self
    }

    /// Share the authoritative session registry with the subscription
    /// verifier and local acquisition path (M5.2B).
    pub fn with_session_registry(
        mut self,
        registry: Arc<crate::subscription_sessions::SubscriptionSessionRegistry>,
    ) -> Self {
        self.session_registry = registry;
        self
    }

    /// Set the runtime authentication policy (G5). `server_startup`
    /// derives this from `runtime.auth_mode`; tests may select either.
    pub fn with_auth_policy(mut self, policy: AuthPolicy) -> Self {
        self.auth_policy = policy;
        self
    }

    /// Explicit isolated-lab opt-in for credential-bearing assignments to
    /// unauthenticated development-compat collector sessions (M5.2A).
    /// Only meaningful together with `AuthPolicy::DevelopmentCompat`.
    pub fn with_dev_open_credential_assignments(mut self, open: bool) -> Self {
        self.dev_open_credential_assignments = open;
        self
    }

    pub fn with_sqlite_store(mut self, store: Arc<crate::sqlite_store::SqliteStore>) -> Self {
        self.collector_authz = CollectorAuthz::new(Some(Arc::clone(&store)));
        self.sqlite_store = Some(store);
        self
    }

    /// Inject the clock used for schema-binding evidence-expiry
    /// authorization checks (tests only; production keeps the system
    /// clock).
    pub fn with_schema_binding_clock(
        mut self,
        clock: crate::schema_binding::SchemaBindingClock,
    ) -> Self {
        self.schema_binding_clock = clock;
        self
    }

    pub fn with_ha_coordinator(
        mut self,
        ha_coordinator: Arc<crate::ha_coordinator::HACoordinator>,
    ) -> Self {
        self.ha_coordinator = Some(ha_coordinator);
        self
    }

    async fn write_detection_for_ingest(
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
    ) -> Result<String, anyhow::Error> {
        if let Some(coordinator) = &self.detection_coordinator {
            let (reply_to, reply_rx) = tokio::sync::oneshot::channel();
            coordinator
                .submit_priority(PriorityWriteRequest::Detection {
                    device_address,
                    rule_id,
                    severity,
                    features_json,
                    source_types_json,
                    latency_ns,
                    fired_at_ns,
                    state_change_event_id,
                    source_event_ids,
                    detection_id: None,
                    reply_to,
                })
                .await?;
            reply_rx.await.context("write coordinator reply dropped")?
        } else {
            self.store
                .write_detection(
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
    }

    fn peer_principal<T>(req: &Request<T>) -> Option<VerifiedIngressPrincipal> {
        CollectorAuthz::principal(req)
    }

    /// Resolve the transport principal under the runtime auth policy.
    /// `Required` fails closed on missing/unattested principals;
    /// `DevelopmentCompat` returns `None` for plaintext (legacy).
    fn require_principal<T>(
        &self,
        req: &Request<T>,
    ) -> Result<Option<VerifiedIngressPrincipal>, Status> {
        match Self::peer_principal(req) {
            Some(p) => {
                if !p.is_transport_attested() {
                    return Err(Status::unauthenticated(
                        "peer principal is not transport-attested",
                    ));
                }
                Ok(Some(p))
            }
            None => match self.auth_policy {
                AuthPolicy::Required => Err(Status::unauthenticated(
                    "authenticated transport required (runtime.auth_mode)",
                )),
                AuthPolicy::DevelopmentCompat => Ok(None),
            },
        }
    }

    /// Capability gate for non-ingest RPCs. mTLS peers need an active
    /// credential-pinned binding for `protocol`; dev-compat plaintext
    /// passes; required-mode missing principals already failed.
    fn require_capability<T>(&self, req: &Request<T>, protocol: &str) -> Result<(), Status> {
        if let Some(p) = self.require_principal(req)? {
            self.collector_authz.authorize_capability(&p, protocol)
        } else {
            Ok(())
        }
    }

    /// Any-binding gate for collector core-discovery (`get_leader`).
    /// Deliberately narrow: reveals leadership metadata only.
    fn require_any_binding<T>(&self, req: &Request<T>) -> Result<(), Status> {
        if let Some(p) = self.require_principal(req)? {
            self.collector_authz.authorize_any_binding(&p)
        } else {
            Ok(())
        }
    }

    /// Global operational read gate (`operator-read` capability).
    fn require_global_read<T>(&self, req: &Request<T>) -> Result<(), Status> {
        self.require_capability(req, OPERATOR_READ_PROTOCOL)
    }

    /// Read scope for device-scoped read RPCs (G3). `Global` =
    /// operator-read; `CollectorScoped(ids)` = collector bindings only;
    /// dev-compat plaintext = Global (legacy).
    fn read_scope<T>(&self, req: &Request<T>) -> Result<ReadScope, Status> {
        match self.require_principal(req)? {
            Some(p) => self.collector_authz.read_scope(&p),
            None => Ok(ReadScope::Global),
        }
    }

    /// Whether `address` is readable under `scope`: Global reads
    /// everything; collector-scoped reads only devices assigned to the
    /// credential's collectors.
    fn scope_permits_device(&self, scope: &ReadScope, address: &str) -> bool {
        match scope {
            ReadScope::Global => true,
            ReadScope::CollectorScoped(collector_ids) => collector_ids.iter().any(|cid| {
                self.registry
                    .find_by_canonical_address(address)
                    .ok()
                    .flatten()
                    .is_some_and(|t| t.enabled && t.collector_id.as_deref() == Some(cid.as_str()))
            }),
        }
    }

    /// Ingest-plane gate evaluated per claimed `collector_id`. Returns
    /// the grant for provenance/audit; dev-compat plaintext yields
    /// `None`.
    fn authorize_ingest(
        &self,
        principal: Option<&VerifiedIngressPrincipal>,
        collector_id: &str,
    ) -> Result<Option<CollectorGrant>, Status> {
        match principal {
            Some(p) => Ok(Some(
                self.collector_authz.authorize_collector(p, collector_id)?,
            )),
            None => Ok(None),
        }
    }

    /// Persist a terminal critical disposition before reporting it to the
    /// collector. If even this small negative ledger cannot be written, the
    /// stream fails retryably rather than converting the record into a silent
    /// checkpoint gap.
    /// Minimal decoded-shape context for a critical record whose payload or
    /// structured evidence cannot be decoded. Positive admission never uses
    /// this fallback; it exists only so the terminal negative disposition can
    /// be attributed and bounded without trusting unauthenticated payload
    /// identity fields.
    fn undecodable_critical_telemetry(
        wire: &pb::TelemetryIngestUpdate,
        authenticated_collector_id: &str,
    ) -> crate::telemetry::TelemetryUpdate {
        crate::telemetry::TelemetryUpdate {
            plan_id: wire.plan_id.clone(),
            session_id: wire.session_id.clone(),
            source_protocol: wire.source_protocol.clone(),
            gnmi_path: Vec::new(),
            is_delete: wire.is_delete,
            collector_id: authenticated_collector_id.to_string(),
            target: wire.target.clone(),
            vendor: wire.vendor.clone(),
            hostname: wire.hostname.clone(),
            role: wire.role.clone(),
            site: wire.site.clone(),
            timestamp_ns: wire.timestamp_ns,
            path: wire.path.clone(),
            value: serde_json::Value::Null,
            metric_authority: None,
            critical_observation: Some(crate::telemetry::CriticalObservationMetadata {
                observation_id: wire.observation_id.clone(),
                observation_class: wire.observation_class.clone(),
                collector_id: authenticated_collector_id.to_string(),
                collector_epoch: wire.collector_epoch.clone(),
                collector_sequence: wire.collector_sequence,
                collector_received_at_ns: wire.collector_received_at_ns,
                core_received_at_ns: 0,
                durable_accepted_at_ns: 0,
                event_time_quality: wire.event_time_quality.clone(),
                device_identity: String::new(),
                scope: String::new(),
                authority_epoch: 0,
                authority_instance: 0,
                collector_session_generation: 0,
                execution_generation: 0,
                lifecycle: String::new(),
                recovery_replay: false,
            }),
        }
    }

    fn record_terminal_observation_rejection(
        &self,
        wire: &pb::TelemetryIngestUpdate,
        telemetry: &crate::telemetry::TelemetryUpdate,
        detail: &str,
    ) -> std::result::Result<(), Status> {
        let store = self.registry.sqlite_store().ok_or_else(|| {
            Status::unavailable("critical observation rejection ledger unavailable")
        })?;
        let mut encoded = wire.encode_to_vec();
        // Negative dispositions are accounting/evidence-gap records, not a
        // replay spool. The idempotency fingerprint covers the COMPLETE wire
        // record before the retained copy is capped; otherwise two malformed
        // payloads differing only after the truncation point could alias.
        let mut full_hash = Sha256::new();
        full_hash.update(&encoded);
        let full_digest = format!("{:x}", full_hash.finalize());
        const MAX_REJECTION_COPY_BYTES: usize = 64 * 1024;
        if encoded.len() > MAX_REJECTION_COPY_BYTES {
            encoded.truncate(MAX_REJECTION_COPY_BYTES);
        }
        let key = if wire.observation_id.is_empty() {
            format!("reject:{full_digest}")
        } else {
            wire.observation_id.clone()
        };
        let recorded = store
            .admit_observation_rejection(
                &key,
                (!wire.observation_id.is_empty()).then_some(wire.observation_id.as_str()),
                &wire.observation_class,
                // Attribute the negative disposition to the authenticated
                // transport identity stamped at the trust boundary. The wire
                // collector_id is unauthenticated input and may itself be the
                // reason for rejection.
                &telemetry.collector_id,
                (!wire.collector_epoch.is_empty()).then_some(wire.collector_epoch.as_str()),
                (wire.collector_sequence != 0).then_some(wire.collector_sequence),
                Some(&wire.target),
                crate::observation::interface_name(telemetry).as_deref(),
                detail,
                &encoded,
                crate::observation::MAX_CRITICAL_RECEIPT_ROWS,
                crate::observation::MAX_CRITICAL_REJECTION_BYTES,
            )
            .map_err(|e| {
                tracing::error!(%e, "critical rejection ledger write failed");
                Status::unavailable("critical observation rejection ledger write failed")
            })?;
        if !recorded {
            return Err(Status::unavailable(
                "critical observation rejection ledger is at its configured bound; batch retained",
            ));
        }
        Ok(())
    }

    /// Durable admission of the selected critical interface observation
    /// family. The store insert happens before any volatile core bus
    /// publication. Ok(NewlyDurable) means the caller must still publish;
    /// Duplicate may be republished for projection recovery; TerminalReject is protocol-visible and
    /// must not overwrite existing durable evidence.
    async fn admit_critical_observation(
        &self,
        grant: Option<&CollectorGrant>,
        wire: &pb::TelemetryIngestUpdate,
        telemetry: &mut crate::telemetry::TelemetryUpdate,
    ) -> std::result::Result<CriticalAdmissionDecision, Status> {
        if wire.observation_class.is_empty() {
            return Ok(CriticalAdmissionDecision::NotCritical);
        }
        if wire.observation_class != crate::observation::CLASS_INTERFACE_OPER_STATE {
            return Ok(CriticalAdmissionDecision::TerminalReject(format!(
                "unsupported critical observation class '{}'",
                wire.observation_class
            )));
        }
        if wire.encoded_len() > crate::observation::MAX_OBSERVATION_RECORD_BYTES {
            return Ok(CriticalAdmissionDecision::TerminalReject(format!(
                "critical observation exceeds {} byte bounded receipt limit",
                crate::observation::MAX_OBSERVATION_RECORD_BYTES
            )));
        }
        let Some(grant) = grant else {
            return Ok(CriticalAdmissionDecision::TerminalReject(
                "critical observation requires authenticated collector identity".to_string(),
            ));
        };
        if wire.collector_id != grant.collector_id() {
            return Ok(CriticalAdmissionDecision::TerminalReject(
                "observation collector_id does not match authenticated collector".to_string(),
            ));
        }
        if let Err(detail) = crate::observation::validate_transport_identity(
            &wire.observation_id,
            &wire.collector_epoch,
            wire.collector_sequence,
        ) {
            return Ok(CriticalAdmissionDecision::TerminalReject(detail));
        }
        if wire.source_protocol != "gnmi" || wire.plan_id.is_empty() || wire.session_id.is_empty() {
            return Ok(CriticalAdmissionDecision::TerminalReject(
                "critical interface observation lacks gnmi session provenance".to_string(),
            ));
        }
        let expected_time_quality = crate::observation::event_time_quality(wire.timestamp_ns);
        if wire.event_time_quality != expected_time_quality {
            return Ok(CriticalAdmissionDecision::TerminalReject(format!(
                "event time quality '{}' does not match source timestamp evidence '{}'",
                wire.event_time_quality, expected_time_quality
            )));
        }
        if telemetry.gnmi_path.is_empty() {
            return Ok(CriticalAdmissionDecision::TerminalReject(
                "critical interface observation lacks structured gnmi path evidence".to_string(),
            ));
        }
        let Some(interface_name) = crate::observation::interface_name(telemetry) else {
            return Ok(CriticalAdmissionDecision::TerminalReject(
                "critical observation does not carry supported structured interface identity"
                    .to_string(),
            ));
        };

        let store = self
            .registry
            .sqlite_store()
            .ok_or_else(|| Status::unavailable("critical observation receipt store unavailable"))?;
        // Replayed durable identity wins classification before source-position
        // fencing and before new-row resource accounting: an exact retry does
        // not consume additional positive receipt storage and must remain a
        // cheap duplicate even when the positive journal is otherwise full.
        let payload_sha256 =
            crate::observation::payload_digest(&telemetry.path, &telemetry.value, wire.is_delete);
        let evidence_sha256 = crate::observation::immutable_evidence_digest(
            &wire.observation_id,
            &wire.observation_class,
            grant.collector_id(),
            &wire.collector_epoch,
            wire.collector_sequence,
            &telemetry.target,
            &wire.plan_id,
            &wire.session_id,
            &wire.source_protocol,
            wire.timestamp_ns,
            &wire.event_time_quality,
            wire.collector_received_at_ns,
            &telemetry.gnmi_path,
            &payload_sha256,
        );

        // Duplicate establishment is immutable-evidence-first. A retry after a
        // lost acknowledgement may arrive after the original session completed
        // or after assignment authority moved elsewhere. It must be answered
        // from the originally admitted durable identity rather than rejected
        // merely because that evidence no longer has current projection
        // authority. Conversely, any changed immutable evidence under the same
        // observation id is a contradiction even when current session lookup
        // would fail for unrelated ordering reasons.
        if let Some(stored) = store
            .observation_receipt_durable_identity(&wire.observation_id)
            .map_err(|e| {
                tracing::error!(%e, observation_id = %wire.observation_id, "critical duplicate lookup failed");
                Status::unavailable("critical observation durable receipt lookup failed")
            })?
        {
            if stored_receipt_matches_wire(
                &stored,
                wire,
                &telemetry.target,
                grant.collector_id(),
                &payload_sha256,
                &evidence_sha256,
            ) {
                apply_stored_critical_metadata(telemetry, &stored);
                // Inventory decoration is best-effort for duplicate recovery:
                // the immutable receipt identity is already established, while
                // current assignment may legitimately have been withdrawn.
                if let Ok(Some(target)) = self.registry.find_by_canonical_address(&telemetry.target)
                {
                    telemetry.vendor = target.vendor.clone().unwrap_or_default();
                    telemetry.hostname = target.hostname.clone().unwrap_or_default();
                    telemetry.role = target.role.clone().unwrap_or_default();
                    telemetry.site = target.site.clone().unwrap_or_default();
                }
                let republish = duplicate_republish_needed(&stored.projection_state);
                if republish && let Some(metadata) = telemetry.critical_observation.as_mut() {
                    // This volatile copy is projection recovery of an already
                    // durable receipt, not live authority for the original
                    // execution. It must requalify against current assignment
                    // and binding authority at graph execution time.
                    metadata.recovery_replay = true;
                }
                return Ok(CriticalAdmissionDecision::Duplicate { republish });
            }
            return Ok(CriticalAdmissionDecision::TerminalReject(
                "observation identity or source position conflicts with different durable content"
                    .to_string(),
            ));
        }

        // Deletes classify as Ignored by the legacy telemetry classifier, so
        // critical admission performs canonical target authorization for the
        // whole critical family rather than relying on classifier routing.
        let target = self
            .registry
            .find_by_canonical_address(&telemetry.target)
            .map_err(|e| {
                tracing::error!(%e, "critical observation registry lookup failed");
                Status::internal("device registry error")
            })?;
        let Some(target) = target else {
            return Ok(CriticalAdmissionDecision::TerminalReject(
                "critical observation target is not registered".to_string(),
            ));
        };
        if !target.enabled || target.collector_id.as_deref() != Some(grant.collector_id()) {
            return Ok(CriticalAdmissionDecision::TerminalReject(
                "critical observation target is not assigned to this collector".to_string(),
            ));
        }
        let Some(device_identity) = target.external_id.as_deref().filter(|id| !id.is_empty())
        else {
            return Ok(CriticalAdmissionDecision::TerminalReject(
                "critical observation target lacks canonical external device identity".to_string(),
            ));
        };

        // Lifecycle and telemetry travel on independent streams. A short,
        // bounded qualification window absorbs normal ordering inversion
        // (initial telemetry arriving just before the collector's submitted
        // lifecycle event) without letting an unknown session claim acquire
        // authority. After the bound the claim is terminally rejected: this is
        // a narrow transport-ordering allowance, not unverified authority.
        let mut verified_execution = self.session_registry.verified_session_execution(
            &telemetry.target,
            &wire.plan_id,
            &wire.session_id,
            grant.collector_id(),
        );
        if verified_execution.is_none() {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
            while verified_execution.is_none() && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                verified_execution = self.session_registry.verified_session_execution(
                    &telemetry.target,
                    &wire.plan_id,
                    &wire.session_id,
                    grant.collector_id(),
                );
            }
        }
        let Some((exec_rank, is_open_head_execution)) = verified_execution else {
            return Ok(CriticalAdmissionDecision::TerminalReject(
                "critical observation session provenance is not verified acquisition evidence"
                    .to_string(),
            ));
        };
        telemetry.vendor = target.vendor.clone().unwrap_or_default();
        telemetry.hostname = target.hostname.clone().unwrap_or_default();
        telemetry.role = target.role.clone().unwrap_or_default();
        telemetry.site = target.site.clone().unwrap_or_default();
        if let Some(metadata) = telemetry.critical_observation.as_mut() {
            metadata.device_identity = device_identity.to_string();
            metadata.scope = grant.scope().to_string();
            metadata.collector_id = grant.collector_id().to_string();
            metadata.authority_epoch = exec_rank.epoch;
            metadata.authority_instance = exec_rank.instance;
            metadata.collector_session_generation = exec_rank.session_gen;
            metadata.execution_generation = exec_rank.exec_gen;
        }

        let oper_state = if wire.is_delete {
            None
        } else {
            match telemetry.classify() {
                crate::telemetry::TelemetryEvent::InterfaceOperStatus {
                    oper_status,
                    if_name,
                } if if_name == interface_name => Some(oper_status),
                _ => {
                    return Ok(CriticalAdmissionDecision::TerminalReject(
                        "critical observation payload is not an interface oper-state".to_string(),
                    ));
                }
            }
        };

        let now = crate::sqlite_store::now_ns_public();
        let record = crate::sqlite_store::NewObservationReceipt {
            observation_id: wire.observation_id.clone(),
            observation_class: wire.observation_class.clone(),
            collector_id: grant.collector_id().to_string(),
            collector_epoch: wire.collector_epoch.clone(),
            collector_sequence: wire.collector_sequence,
            target_address: telemetry.target.clone(),
            device_identity: device_identity.to_string(),
            scope: grant.scope().to_string(),
            interface_name: interface_name.clone(),
            plan_id: wire.plan_id.clone(),
            session_id: wire.session_id.clone(),
            oper_state: oper_state.clone(),
            is_delete: wire.is_delete,
            lifecycle: String::new(),
            event_time_ns: wire.timestamp_ns,
            event_time_quality: wire.event_time_quality.clone(),
            collector_received_at_ns: wire.collector_received_at_ns,
            core_received_at_ns: now,
            payload_sha256,
            evidence_sha256,
            authority_epoch: exec_rank.epoch,
            authority_instance: exec_rank.instance,
            collector_session_generation: exec_rank.session_gen,
            execution_generation: exec_rank.exec_gen,
            historical_only: !is_open_head_execution,
            value_json: telemetry.value.to_string(),
            record_proto: wire.encode_to_vec(),
        };
        match store
            .admit_observation_receipt(
                &record,
                crate::observation::MAX_CRITICAL_RECEIPT_ROWS,
                crate::observation::MAX_CRITICAL_RECEIPT_BYTES,
            )
            .map_err(|e| {
                tracing::error!(%e, observation_id = %wire.observation_id, "critical receipt atomic admission failed");
                Status::unavailable("critical observation durable receipt failed")
            })? {
            crate::sqlite_store::ObservationReceiptAdmission::DurablyAccepted {
                lifecycle,
                stale_for_current_projection,
                core_received_at_ns,
                durable_accepted_at_ns,
            } => {
                if let Some(metadata) = telemetry.critical_observation.as_mut() {
                    // Consume the atomic admission boundary explicitly. The
                    // admission transaction computes the same lifecycle, but
                    // this guard makes the invariant non-skippable at the API
                    // boundary: stale-for-current evidence is always carried
                    // forward as historical lifecycle evidence, regardless of
                    // whether any graph authority fence exists yet.
                    metadata.core_received_at_ns = core_received_at_ns;
                    metadata.durable_accepted_at_ns = durable_accepted_at_ns;
                    metadata.lifecycle = if stale_for_current_projection {
                        crate::observation::ObservationLifecycle::StaleEvidence
                            .as_str()
                            .to_string()
                    } else {
                        lifecycle
                    };
                }
                Ok(CriticalAdmissionDecision::NewlyDurable)
            }
            crate::sqlite_store::ObservationReceiptAdmission::DuplicateAlreadyDurable => {
                // A concurrent ingest worker may have inserted the row after
                // our pre-check. Preserve the same original-authority replay
                // contract in that race instead of exposing the authority rank
                // computed for this redundant attempt.
                if let Ok(Some(stored)) =
                    store.observation_receipt_durable_identity(&wire.observation_id)
                {
                    apply_stored_critical_metadata(telemetry, &stored);
                    let republish = duplicate_republish_needed(&stored.projection_state);
                    if republish && let Some(metadata) = telemetry.critical_observation.as_mut() {
                        metadata.recovery_replay = true;
                    }
                    return Ok(CriticalAdmissionDecision::Duplicate { republish });
                }
                Ok(CriticalAdmissionDecision::Duplicate { republish: true })
            }
            crate::sqlite_store::ObservationReceiptAdmission::Conflict => Ok(
                CriticalAdmissionDecision::TerminalReject(
                    "observation identity or source position conflicts with different durable content".to_string(),
                ),
            ),
            crate::sqlite_store::ObservationReceiptAdmission::QuotaExhausted => {
                Err(Status::unavailable(
                    "critical observation receipt store is at its configured bound for new receipts; batch retained",
                ))
            }
        }
    }

    /// G1+H1 observation-authorization boundary. For an authenticated
    /// collector the DECODED observation is classified with the same
    /// `TelemetryUpdate::classify` the graph writer uses, and the
    /// resulting authority class decides the projection: canonical
    /// classes require an assigned-device target with inventory-rewritten
    /// metadata; provisional classes require a `*src/` source key
    /// namespaced to the authenticated collector. Path prefixes never
    /// establish authority. Dev-compat plaintext keeps legacy behavior.
    /// Attach lightweight typed-metric authority after the authenticated
    /// ingest boundary. This reuses the same registry assignment, canonical
    /// external identity, collector binding scope and subscription-session
    /// execution rank as critical operational evidence, but intentionally does
    /// not create a durable metric receipt or route numeric telemetry through
    /// the critical journal. Evidence that cannot be qualified remains
    /// compatibility/provisional input rather than authoritative typed state.
    async fn qualify_metric_authority(
        &self,
        grant: Option<&CollectorGrant>,
        telemetry: &mut crate::telemetry::TelemetryUpdate,
    ) -> Result<(), Status> {
        let Some(grant) = grant else {
            return Ok(());
        };
        if telemetry.source_protocol != "gnmi"
            || telemetry.plan_id.is_empty()
            || telemetry.session_id.is_empty()
            || telemetry.metric_authority.is_some()
        {
            return Ok(());
        }
        let extraction = crate::interface_metrics::extract_interface_metrics(telemetry);
        if extraction.compatibility_only
            || extraction.unsupported_subject
            || extraction.interface_name.is_none()
            || (extraction.samples.is_empty()
                && extraction.invalidations.is_empty()
                && extraction.issues.is_empty())
        {
            return Ok(());
        }
        let target = self
            .registry
            .find_by_canonical_address(&telemetry.target)
            .map_err(|e| {
                tracing::error!(%e, "metric authority registry lookup failed");
                Status::internal("device registry error")
            })?;
        let Some(target) = target else {
            return Ok(());
        };
        if !target.enabled || target.collector_id.as_deref() != Some(grant.collector_id()) {
            return Ok(());
        }
        let Some(device_identity) = target.external_id.as_deref().filter(|id| !id.is_empty())
        else {
            return Ok(());
        };

        let mut verified_execution = self.session_registry.verified_session_execution(
            &telemetry.target,
            &telemetry.plan_id,
            &telemetry.session_id,
            grant.collector_id(),
        );
        if verified_execution.is_none() {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
            while verified_execution.is_none() && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                verified_execution = self.session_registry.verified_session_execution(
                    &telemetry.target,
                    &telemetry.plan_id,
                    &telemetry.session_id,
                    grant.collector_id(),
                );
            }
        }
        let Some((rank, open_head_execution)) = verified_execution else {
            return Ok(());
        };
        if !open_head_execution {
            return Ok(());
        }
        telemetry.metric_authority = Some(crate::telemetry::MetricAuthorityMetadata {
            device_identity: device_identity.to_string(),
            scope: grant.scope().to_string(),
            collector_id: grant.collector_id().to_string(),
            authority_epoch: rank.epoch,
            authority_instance: rank.instance,
            collector_session_generation: rank.session_gen,
            execution_generation: rank.exec_gen,
            authority_suppressed: false,
        });
        Ok(())
    }

    fn authorize_observation(
        &self,
        grant: Option<&CollectorGrant>,
        telemetry: &mut crate::telemetry::TelemetryUpdate,
    ) -> Result<(), Status> {
        use crate::telemetry::ObservationAuthority;
        let Some(grant) = grant else {
            return Ok(());
        };
        let event = telemetry.classify();
        match event.authority() {
            ObservationAuthority::Ignored => Ok(()),
            ObservationAuthority::CanonicalDevice => {
                let target = self
                    .registry
                    .find_by_canonical_address(&telemetry.target)
                    .map_err(|e| {
                        tracing::error!(%e, "observation authorization registry lookup failed");
                        Status::internal("device registry error")
                    })?;
                let authorized = target.as_ref().is_some_and(|t| {
                    t.enabled && t.collector_id.as_deref() == Some(grant.collector_id())
                });
                if !authorized {
                    metrics::counter!(
                        "bonsai_telemetry_observation_denied_total",
                        "reason" => "unauthorized_target"
                    )
                    .increment(1);
                    tracing::warn!(
                        collector_id = %grant.collector_id(),
                        target = %telemetry.target,
                        path = %telemetry.path,
                        "canonical telemetry denied: target not assigned to collector"
                    );
                    return Err(Status::permission_denied(
                        "observation target is not assigned to this collector",
                    ));
                }
                let t = target.expect("checked above");
                // Untrusted metadata never overrides canonical inventory.
                telemetry.vendor = t.vendor.clone().unwrap_or_default();
                telemetry.hostname = t.hostname.clone().unwrap_or_default();
                telemetry.role = t.role.clone().unwrap_or_default();
                telemetry.site = t.site.clone().unwrap_or_default();
                Ok(())
            }
            ObservationAuthority::Provisional => {
                self.authorize_provisional_source(grant, telemetry, &event)
            }
        }
    }

    /// H1 provisional-source boundary. A provisional observation's
    /// `target` IS its graph identity (`StateChangeEvent.device_address`,
    /// AppFlow `exporter_id`), so it must be a recognized `*src/...`
    /// source key — never a canonical device address. The collector
    /// namespace segment is rewritten to the authenticated collector
    /// id AND the protocol prefix is pinned to the classified protocol:
    /// a collector cannot file evidence under another collector's
    /// namespace or under a different protocol's source family. The
    /// original producer claims are preserved under `claimed_*` keys;
    /// the effective identity fields are server-pinned so a missing,
    /// null, numeric or malformed producer claim can never trigger an
    /// unscoped fallback inside `classify()`.
    fn authorize_provisional_source(
        &self,
        grant: &CollectorGrant,
        telemetry: &mut crate::telemetry::TelemetryUpdate,
        event: &crate::telemetry::TelemetryEvent,
    ) -> Result<(), Status> {
        // Fail closed: a provisional authority class without a known
        // protocol prefix is a server-side mapping gap — deny rather
        // than guess a namespace.
        let required_prefix = provisional_prefix_for_event(event).ok_or_else(|| {
            metrics::counter!(
                "bonsai_telemetry_observation_denied_total",
                "reason" => "invalid_provisional_source"
            )
            .increment(1);
            tracing::warn!(
                collector_id = %grant.collector_id(),
                target = %telemetry.target,
                path = %telemetry.path,
                "provisional observation denied: no protocol source prefix"
            );
            Status::permission_denied("provisional observation has no protocol source prefix")
        })?;
        let claimed_target = telemetry.target.clone();
        let normalized = namespace_provisional_source_key(
            &claimed_target,
            grant.collector_id(),
            required_prefix,
        )
        .ok_or_else(|| {
            metrics::counter!(
                "bonsai_telemetry_observation_denied_total",
                "reason" => "invalid_provisional_source"
            )
            .increment(1);
            tracing::warn!(
                collector_id = %grant.collector_id(),
                target = %claimed_target,
                path = %telemetry.path,
                "provisional observation denied: target is not a *src/ source key"
            );
            Status::permission_denied("provisional observation target must be a *src/ source key")
        })?;
        telemetry.target = normalized.clone();
        let Some(map) = telemetry.value.as_object_mut() else {
            // Every provisional protocol carries an object payload.
            // Anything else is malformed — and without an object there
            // is no way to pin the effective identity fields, so a
            // non-object payload must never reach `classify()`'s
            // unscoped fallbacks.
            metrics::counter!(
                "bonsai_telemetry_observation_denied_total",
                "reason" => "invalid_provisional_source"
            )
            .increment(1);
            return Err(Status::invalid_argument(
                "provisional observation payload must be a JSON object",
            ));
        };
        // Preserve the producer's original claim as evidence; the
        // forwarding collector's identity is recorded separately —
        // neither upgrades the observation's authority.
        map.insert(
            "claimed_source_key".to_string(),
            serde_json::Value::String(claimed_target),
        );
        map.insert(
            "forwarding_collector_id".to_string(),
            serde_json::Value::String(grant.collector_id().to_string()),
        );
        // Producer-supplied identity-authority claims are moved into
        // `claimed_*` evidence slots, then the EFFECTIVE fields are
        // pinned server-side. A collector-forwarded observation can
        // never be "resolved" by payload assertion: forwarding
        // collector authentication is not original-source
        // authentication (BN-021g-2 owns verified original-source
        // projection).
        for key in [
            "identity_status",
            "authority",
            "canonical_exporter_id",
            "identity_resolution",
            "device_id",
            "collector_id",
        ] {
            if let Some(original) = map.remove(key) {
                map.insert(format!("claimed_{key}"), original);
            }
        }
        map.insert(
            "identity_status".to_string(),
            serde_json::Value::String("provisional".to_string()),
        );
        map.insert(
            "authority".to_string(),
            serde_json::Value::String("unverified".to_string()),
        );
        for key in ["canonical_exporter_id", "identity_resolution", "device_id"] {
            map.insert(key.to_string(), serde_json::Value::Null);
        }
        // Effective source key for the payload. Every provisional
        // producer sets `source_key`/`exporter_id` to its `*src/` key
        // (syslog/snmp/otlp/sflow producers all emit both fields), and
        // for flow records `exporter_id` is additionally the AppFlow
        // identity — so BOTH fields are pinned unconditionally: a
        // missing, null, numeric or malformed producer claim can never
        // make `classify()` fall back to the untrusted
        // `exporter_address`. A payload source claim that parses as a
        // `*src/` key of the SAME protocol family keeps its own
        // remainder under the authenticated namespace (distinct claimed
        // sources stay distinct); anything else collapses to the
        // normalized target key. Originals are preserved under
        // `claimed_payload_*` evidence keys.
        for key in ["source_key", "exporter_id"] {
            let effective = match map.get(key) {
                Some(serde_json::Value::String(s)) => {
                    namespace_provisional_source_key(s, grant.collector_id(), required_prefix)
                        .unwrap_or_else(|| normalized.clone())
                }
                _ => normalized.clone(),
            };
            if let Some(original) = map.remove(key) {
                map.insert(format!("claimed_payload_{key}"), original);
            }
            map.insert(key.to_string(), serde_json::Value::String(effective));
        }
        // OTLP provisional application ids embed the source key
        // (`otlpapp/{source_key}/{service}`): re-derive them from the
        // normalized key so a forged app id cannot carry a foreign
        // collector namespace. The service-name claim is preserved.
        if let Some(serde_json::Value::String(app_id)) = map.get("provisional_app_id").cloned() {
            let rewritten = app_id
                .strip_prefix("otlpapp/")
                .and_then(|rest| {
                    rest.rfind('/')
                        .map(|i| format!("otlpapp/{normalized}/{}", &rest[i + 1..]))
                })
                .unwrap_or_else(|| format!("otlpapp/{normalized}"));
            if let Some(original) = map.remove("provisional_app_id") {
                map.insert("claimed_provisional_app_id".to_string(), original);
            }
            map.insert(
                "provisional_app_id".to_string(),
                serde_json::Value::String(rewritten),
            );
        }
        Ok(())
    }

    /// Verify remote-detection provenance (G2). The detection target
    /// must be a registry device assigned to the authorized collector,
    /// and every referenced StateChangeEvent must exist, belong to that
    /// same canonical device, and not be provisional-source evidence.
    /// Dev-compat plaintext keeps legacy behavior (returns Ok).
    async fn verify_detection_scope(
        &self,
        grant: Option<&CollectorGrant>,
        device_address: &str,
        event_ids: &[String],
    ) -> Result<(), Status> {
        let Some(grant) = grant else {
            return Ok(());
        };
        if event_ids.len() > crate::collector_auth::MAX_DETECTION_EVENT_REFS {
            return Err(Status::invalid_argument("too many source event references"));
        }
        let target = self
            .registry
            .find_by_canonical_address(device_address)
            .map_err(|e| {
                tracing::error!(%e, "detection authorization registry lookup failed");
                Status::internal("device registry error")
            })?;
        let authorized = target
            .as_ref()
            .is_some_and(|t| t.enabled && t.collector_id.as_deref() == Some(grant.collector_id()));
        if !authorized {
            metrics::counter!(
                "bonsai_detection_ingest_denied_total",
                "reason" => "unauthorized_target"
            )
            .increment(1);
            return Err(Status::permission_denied(
                "detection target is not assigned to this collector",
            ));
        }
        if event_ids.is_empty() {
            // H4: remote DetectionIngest requires positive source-event
            // provenance — an evidence-free remote detection is denied.
            // Evidence-free authoring remains available to core-admin
            // principals via CreateDetection.
            metrics::counter!(
                "bonsai_detection_ingest_denied_total",
                "reason" => "missing_source_events"
            )
            .increment(1);
            return Err(Status::permission_denied(
                "remote detection requires at least one source-event reference",
            ));
        }
        let ids = event_ids.to_vec();
        let want = crate::registry::strip_port(device_address).to_string();
        let db = self.store.db();
        let verified = tokio::task::spawn_blocking(move || {
            let conn = lbug::Connection::new(&db)
                .map_err(|e| ScopeCheckError::retry(format!("{e}")))?;
            for id in &ids {
                let mut stmt = conn
                    .prepare(
                        "MATCH (e:StateChangeEvent {id: $id}) RETURN e.device_address, e.detail, e.source_type",
                    )
                    .map_err(|e| ScopeCheckError::retry(e.to_string()))?;
                let rows = conn
                    .execute(
                        &mut stmt,
                        vec![("id", lbug::Value::String(id.clone()))],
                    )
                    .map_err(|e| ScopeCheckError::retry(e.to_string()))?;
                let row = rows.into_iter().next().ok_or_else(|| {
                    ScopeCheckError::deny(format!(
                        "state change event '{id}' does not exist"
                    ))
                })?;
                let ev_addr = match &row[0] {
                    lbug::Value::String(s) => crate::registry::strip_port(s).to_string(),
                    _ => String::new(),
                };
                if ev_addr != want {
                    return Err(ScopeCheckError::deny(format!(
                        "state change event '{id}' belongs to '{ev_addr}', not '{want}'"
                    )));
                }
                // R2 positive provenance: the event's server-owned
                // `source_type` must be an explicit allowlist of
                // canonical writer types. Missing, null, empty,
                // unknown AND provisional source types all fail
                // closed — a non-empty string is never treated as
                // proof of canonical identity, and `device_address`
                // alone is never treated as proof either (provisional
                // events are keyed by `*src/...` keys that cannot equal
                // a canonical address anyway — this is defense in
                // depth for historical rows).
                let source_type = match &row[2] {
                    lbug::Value::String(s) => s.as_str(),
                    _ => "",
                };
                if !DETECTION_ELIGIBLE_SOURCE_TYPES
                    .iter()
                    .any(|t| source_type.eq_ignore_ascii_case(t))
                {
                    return Err(ScopeCheckError::deny(format!(
                        "state change event '{id}' has no eligible canonical provenance \
                         (source_type '{}')",
                        if source_type.is_empty() { "<missing>" } else { source_type }
                    )));
                }
                // Structured detail check (replaces the serialized-JSON
                // substring match): an event whose detail asserts
                // provisional/unverified identity — at top level or
                // inside `device_context` — is provisional evidence,
                // never detection authority. Unparseable or non-object
                // detail cannot prove non-provisional status and fails
                // closed.
                let detail = match &row[1] {
                    lbug::Value::String(s) => s.as_str(),
                    _ => "",
                };
                let detail_json: serde_json::Value = serde_json::from_str(detail)
                    .map_err(|_| {
                        ScopeCheckError::deny(format!(
                            "state change event '{id}' has malformed event detail"
                        ))
                    })?;
                let detail_obj = detail_json.as_object().ok_or_else(|| {
                    ScopeCheckError::deny(format!(
                        "state change event '{id}' has malformed event detail"
                    ))
                })?;
                let provisional_marker = |v: &serde_json::Value| {
                    v.get("identity_status")
                        .and_then(|s| s.as_str())
                        == Some("provisional")
                        || v.get("authority").and_then(|s| s.as_str()) == Some("unverified")
                };
                let detail_provisional = provisional_marker(&detail_json)
                    || detail_obj
                        .get("device_context")
                        .is_some_and(provisional_marker);
                if detail_provisional {
                    return Err(ScopeCheckError::deny(format!(
                        "state change event '{id}' is provisional/unverified evidence"
                    )));
                }
            }
            Ok::<(), ScopeCheckError>(())
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))?;
        verified.map_err(|err| match err {
            ScopeCheckError::Deny(reason) => {
                metrics::counter!(
                    "bonsai_detection_ingest_denied_total",
                    "reason" => "bad_event_reference"
                )
                .increment(1);
                tracing::warn!(
                    collector_id = %grant.collector_id(),
                    device = %device_address,
                    %reason,
                    "remote detection denied: invalid source-event reference"
                );
                Status::permission_denied(format!("detection rejected: {reason}"))
            }
            ScopeCheckError::Retry(reason) => {
                metrics::counter!(
                    "bonsai_detection_ingest_denied_total",
                    "reason" => "event_lookup_failed"
                )
                .increment(1);
                tracing::error!(
                    collector_id = %grant.collector_id(),
                    device = %device_address,
                    %reason,
                    "remote detection deferred: source-event lookup failed"
                );
                Status::internal(format!("detection source-event lookup failed: {reason}"))
            }
        })
    }

    /// Addresses a collector-scoped read may see; `None` = global.
    fn scoped_addresses(&self, scope: &ReadScope) -> Option<std::collections::HashSet<String>> {
        match scope {
            ReadScope::Global => None,
            ReadScope::CollectorScoped(collector_ids) => {
                let mut addrs = std::collections::HashSet::new();
                for cid in collector_ids {
                    if let Ok(targets) = self.registry.list_assigned_to(cid) {
                        for t in targets {
                            if t.enabled {
                                addrs.insert(crate::registry::strip_port(&t.address).to_string());
                            }
                        }
                    }
                }
                Some(addrs)
            }
        }
    }

    /// Durable provenance record for an authorized ingest stream —
    /// written once per (credential, collector_id) per stream. This is
    /// the durable record distinguishing the authenticated forwarding
    /// collector; per-observation source claims remain provisional
    /// evidence and are never upgraded by this record.
    fn audit_ingest_grant(
        &self,
        principal: &VerifiedIngressPrincipal,
        grant: &CollectorGrant,
        audited: &mut std::collections::HashSet<(String, String)>,
    ) {
        let key = (
            principal.credential_fingerprint().to_string(),
            grant.collector_id().to_string(),
        );
        if !audited.insert(key) {
            return;
        }
        if let Some(store) = &self.sqlite_store {
            let detail = serde_json::json!({
                "binding_id": grant.binding_id(),
                "binding_revision": grant.binding_revision(),
                "scope": grant.scope(),
                "device_id": grant.device_id(),
                "collector_id": grant.collector_id(),
            });
            // G7: audit failure is observable, never silently claimed.
            // The record proves stream-level collector authorization
            // for this (credential, collector, binding revision) — it
            // does NOT authenticate any individual observation's
            // original source. Ingest availability is preserved; the
            // failure is counted and logged for operators.
            if let Err(e) = store.audit(
                "collector_ingest",
                "AUTHZ",
                grant.collector_id(),
                principal.credential_fingerprint(),
                "ingest_authorized",
                None,
                Some(&detail.to_string()),
            ) {
                metrics::counter!("bonsai_audit_write_failure_total", "action" => "collector_ingest")
                    .increment(1);
                tracing::error!(
                    %e,
                    collector_id = %grant.collector_id(),
                    "collector ingest provenance audit write failed"
                );
            }
        }
        metrics::counter!(
            "bonsai_collector_ingest_authorized_total",
            "collector_id" => grant.collector_id().to_string()
        )
        .increment(1);
    }
}

/// Server-established `StateChangeEvent.source_type` values eligible as
/// remote-detection provenance (BN-021g H4/R2). These are exactly the
/// source types the canonical graph writers assign (`gnmi`, `bmp`,
/// `bgp_ls` — matched case-insensitively to cover the historical
/// `gNMI` spelling). Provisional ingestion classes (`syslog`, `snmp`,
/// `netflow`, `sflow`, `otlp`), unknown, empty and missing values are
/// NEVER eligible: provenance is a positive allowlist, not a
/// provisional-denylist.
const DETECTION_ELIGIBLE_SOURCE_TYPES: [&str; 3] = ["gnmi", "bmp", "bgp_ls"];

/// Outcome of the per-event provenance lookup inside
/// [`BonsaiService::verify_detection_scope`]. `Deny` is a permanent
/// provenance rejection (the record can never succeed — it is counted
/// `rejected` and retired); `Retry` is a store/lookup failure (the
/// stream must abort so the batch is replayed, never silently dropped).
enum ScopeCheckError {
    Deny(String),
    Retry(String),
}

impl ScopeCheckError {
    fn deny(reason: impl Into<String>) -> Self {
        Self::Deny(reason.into())
    }
    fn retry(reason: impl Into<String>) -> Self {
        Self::Retry(reason.into())
    }
}

/// H6: RAII guard owning assignment-stream session cleanup. Dropping
/// the guard (normal stream end, client disconnect, or cancellation —
/// including a stream dropped before its first poll) unregisters the
/// collector session under generation fencing. The unregister work is
/// dispatched to the blocking pool so `Drop` never performs blocking
/// I/O on an async worker.
struct AssignmentSessionGuard {
    manager: Arc<crate::assignment::CollectorManager>,
    collector_id: String,
    generation: u64,
}

impl Drop for AssignmentSessionGuard {
    fn drop(&mut self) {
        let manager = Arc::clone(&self.manager);
        let collector_id = self.collector_id.clone();
        let generation = self.generation;
        let unregister = move || {
            manager.unregister_collector(&collector_id, generation);
        };
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn_blocking(unregister);
            }
            Err(_) => unregister(),
        }
    }
}

/// Stream-side revalidation for the assignment channel (G4): the
/// claimed collector id must still be pinned to the connection's
/// credential. Plaintext dev-compat always passes.
fn stream_collector_authorized(
    principal: &Option<VerifiedIngressPrincipal>,
    authz: &CollectorAuthz,
    collector_id: &str,
) -> bool {
    match principal {
        Some(p) => authz.authorize_collector(p, collector_id).is_ok(),
        None => true,
    }
}

/// Provisional protocol evidence source-key prefixes (BN-021d/e/f).
/// Observations keyed by these `*src/...` keys remain provisional
/// downstream — they can never gain canonical device authority through
/// the collector channel.
const PROVISIONAL_SOURCE_PREFIXES: [&str; 5] = [
    "flowsrc/",
    "sflowsrc/",
    "syslogsrc/",
    "snmpsrc/",
    "otlpsrc/",
];

/// Recognized provisional `*src/...` source-key prefix, if any.
fn provisional_source_prefix(key: &str) -> Option<&'static str> {
    PROVISIONAL_SOURCE_PREFIXES
        .iter()
        .copied()
        .find(|p| key.starts_with(p))
}

/// Ingest-stream error classification (H2). Permanent rejections are
/// deterministic client/data faults — replaying the record can never
/// succeed, so it is counted `rejected` and retired with the batch.
/// Everything else (store unavailable, internal errors, timeouts) is
/// retryable: the stream fails and the whole batch is replayed
/// (at-least-once delivery).
fn is_permanent_ingest_rejection(status: &Status) -> bool {
    matches!(
        status.code(),
        Code::InvalidArgument
            | Code::PermissionDenied
            | Code::Unauthenticated
            | Code::FailedPrecondition
            | Code::Unimplemented
            | Code::OutOfRange
    )
}

/// Protocol-correct provisional `*src/` prefix for a classified
/// observation. Every `ObservationAuthority::Provisional` event maps to
/// exactly one prefix; `None` for any other class — callers must fail
/// closed rather than guess a namespace.
fn provisional_prefix_for_event(event: &crate::telemetry::TelemetryEvent) -> Option<&'static str> {
    use crate::telemetry::TelemetryEvent;
    Some(match event {
        TelemetryEvent::NetflowRecord { .. } => "flowsrc/",
        TelemetryEvent::SflowRecord { .. } | TelemetryEvent::SflowCounters { .. } => "sflowsrc/",
        TelemetryEvent::SyslogEvent { .. } | TelemetryEvent::SyslogFact { .. } => "syslogsrc/",
        TelemetryEvent::SnmpTrap { .. } | TelemetryEvent::SnmpFact { .. } => "snmpsrc/",
        TelemetryEvent::OtlpSpan { .. } | TelemetryEvent::OtlpMetrics { .. } => "otlpsrc/",
        _ => return None,
    })
}

/// Rewrite the collector-namespace segment (the path segment directly
/// after the `*src/` prefix) of a provisional source key to the
/// authenticated collector id, preserving the remainder verbatim. The
/// key's protocol prefix MUST equal `required_prefix` — the classified
/// protocol's own `*src/` family — so a producer can never file
/// evidence under a different protocol's source family. The collector
/// id is percent-encoded with the same `encode_key_component` the
/// signal producers use, so ids containing `/`, `%`, whitespace or
/// other delimiters can never produce an ambiguous composite key.
/// Returns `None` when `key` is not a provisional source key of the
/// required protocol family or lacks a collector segment — callers
/// must fail closed.
fn namespace_provisional_source_key(
    key: &str,
    collector_id: &str,
    required_prefix: &str,
) -> Option<String> {
    if provisional_source_prefix(key)? != required_prefix {
        return None;
    }
    let rest = &key[required_prefix.len()..];
    let slash = rest.find('/')?;
    let collector = crate::streaming::netflow::encode_key_component(collector_id);
    Some(format!(
        "{required_prefix}{collector}/{}",
        &rest[slash + 1..]
    ))
}

pub type CollectorService = BonsaiService<crate::collector::graph::CollectorGraphStore>;
pub type CoreService = BonsaiService<GraphStore>;

type EventStream = Pin<Box<dyn Stream<Item = Result<pb::StateEvent, Status>> + Send>>;
type RegisterCollectorStream =
    Pin<Box<dyn Stream<Item = Result<pb::AssignmentUpdate, Status>> + Send>>;

#[tonic::async_trait]
impl<S: BonsaiStore + 'static> BonsaiGraph for BonsaiService<S> {
    type StreamEventsStream = EventStream;
    type RegisterCollectorStream = RegisterCollectorStream;

    // G3 Session 7: GetLeader RPC for collector re-homing
    async fn get_leader(
        &self,
        req: Request<pb::GetLeaderRequest>,
    ) -> Result<Response<pb::GetLeaderResponse>, Status> {
        self.require_any_binding(&req)?;
        let response = if let Some(ref ha_coordinator) = self.ha_coordinator {
            let state = ha_coordinator.state().await;
            let is_leader = matches!(state, crate::ha_coordinator::LeaderState::Leader);
            let leader_id = match state {
                crate::ha_coordinator::LeaderState::Leader => {
                    if let crate::ha_coordinator::HAMode::Cluster { ref node_id } =
                        ha_coordinator.mode
                    {
                        node_id.clone()
                    } else {
                        "standalone".to_string()
                    }
                }
                crate::ha_coordinator::LeaderState::Follower { ref leader_id } => leader_id.clone(),
                crate::ha_coordinator::LeaderState::Electing => "electing".to_string(),
            };

            pb::GetLeaderResponse {
                leader_id,
                leader_addr: std::env::var("BONSAI_GRPC_BIND")
                    .unwrap_or_else(|_| "0.0.0.0:50051".to_string()),
                is_leader,
                error: String::new(),
            }
        } else {
            pb::GetLeaderResponse {
                leader_id: "unknown".to_string(),
                leader_addr: String::new(),
                is_leader: false,
                error: "HA coordinator not configured".to_string(),
            }
        };

        Ok(Response::new(response))
    }

    async fn register_collector(
        &self,
        req: Request<CollectorIdentity>,
    ) -> Result<Response<Self::RegisterCollectorStream>, Status> {
        // G5: peer info; the certificate fingerprint now comes from the
        // same transport-attested principal used for authorization —
        // there is exactly one TLS-identity extraction path (G7).
        let peer_addr = req.remote_addr().map(|addr| addr.to_string());
        // BN-021g: transport-attested principal from the TLS layer.
        // `require_principal` enforces the runtime auth policy (G5).
        let principal = self.require_principal(&req)?;
        let cert_fingerprint = principal
            .as_ref()
            .map(|p| p.credential_fingerprint().to_string());

        let identity = req.into_inner();
        let collector_id = identity.collector_id.clone();
        // BN-021g: when the connection is mTLS-authenticated, the claimed
        // collector_id must be pinned to this exact credential by an
        // active binding — a valid certificate cannot claim another id.
        if let Some(p) = &principal {
            self.collector_authz.authorize_collector(p, &collector_id)?;
        }
        let collector_version = identity.protocol_version;
        let hostname = identity.hostname.clone();
        let auth_token = identity.auth_token;

        // G5: Token validation for collector registration
        let expected_token = std::env::var("BONSAI_COLLECTOR_TOKEN")
            .ok()
            .filter(|t| !t.trim().is_empty());
        if let Some(expected) = expected_token {
            if auth_token != expected {
                tracing::error!(
                    %collector_id,
                    peer_ip = peer_addr.as_deref(),
                    "collector registration rejected: invalid auth token"
                );
                metrics::counter!("bonsai_collector_registration_rejected_total", "reason" => "invalid_token").increment(1);
                if let Some(ref store) = self.sqlite_store {
                    let _ = store.log_collector_registration(
                        &collector_id,
                        &hostname,
                        collector_version,
                        peer_addr.as_deref(),
                        cert_fingerprint.as_deref(),
                        false,
                        Some("invalid_token"),
                    );
                }
                return Err(Status::unauthenticated("invalid collector auth token"));
            }
        }

        // G3 Session 8: Leadership check - only leader should accept collector registrations
        if let Some(ref ha_coordinator) = self.ha_coordinator {
            let is_leader = ha_coordinator.is_leader().await;
            if !is_leader {
                tracing::warn!(
                    %collector_id,
                    peer_ip = peer_addr.as_deref(),
                    "collector registration rejected: this node is not the leader"
                );
                metrics::counter!("bonsai_collector_registration_rejected_total", "reason" => "not_leader").increment(1);
                if let Some(ref store) = self.sqlite_store {
                    let _ = store.log_collector_registration(
                        &collector_id,
                        &hostname,
                        collector_version,
                        peer_addr.as_deref(),
                        cert_fingerprint.as_deref(),
                        false,
                        Some("not_leader"),
                    );
                }
                return Err(Status::unavailable(
                    "this node is not the leader, collectors should connect to the leader",
                ));
            }
        }

        match check_protocol_compat(collector_version, PROTOCOL_VERSION) {
            VersionCompat::Compatible => {
                tracing::info!(
                    %collector_id,
                    collector_version,
                    server_version = PROTOCOL_VERSION,
                    "collector registered"
                );
            }
            VersionCompat::MinorSkew { client, server } => {
                tracing::warn!(
                    %collector_id,
                    collector_version = client,
                    server_version = server,
                    "collector protocol version mismatch — minor skew, continuing"
                );
            }
            VersionCompat::MajorSkew { client, server } => {
                tracing::error!(
                    %collector_id,
                    peer_ip = peer_addr.as_deref(),
                    collector_version = client,
                    server_version = server,
                    "collector protocol version major skew — rejecting registration"
                );
                metrics::counter!("bonsai_collector_registration_rejected_total", "reason" => "protocol_skew").increment(1);
                if let Some(ref store) = self.sqlite_store {
                    let _ = store.log_collector_registration(
                        &collector_id,
                        &hostname,
                        collector_version,
                        peer_addr.as_deref(),
                        cert_fingerprint.as_deref(),
                        false,
                        Some(&format!(
                            "protocol_skew: collector={client} server={server}"
                        )),
                    );
                }
                return Err(Status::failed_precondition(format!(
                    "protocol version major skew: collector={client} server={server}; upgrade required"
                )));
            }
        }

        // Log successful registration
        if let Some(ref store) = self.sqlite_store {
            let _ = store.log_collector_registration(
                &collector_id,
                &hostname,
                collector_version,
                peer_addr.as_deref(),
                cert_fingerprint.as_deref(),
                true,
                None,
            );
        }

        let manager = self
            .collector_manager
            .as_ref()
            .ok_or_else(|| Status::unimplemented("collector manager not enabled on this node"))?;

        // M5.2A credential confidentiality: production credential-bearing
        // assignments require a certificate-bound collector principal
        // (transport-attested mTLS identity over verified encrypted
        // transport). A shared PSK is authentication evidence only — it
        // is NOT encryption and NOT collector-specific authorization, so
        // it cannot unlock device credentials by itself. PSK/plaintext
        // delivery survives only as an explicit isolated-lab exception:
        // development-compat auth mode AND the deliberate
        // dev_open_credential_assignments opt-in.
        let credential_delivery = principal.is_some()
            || (self.auth_policy == AuthPolicy::DevelopmentCompat
                && self.dev_open_credential_assignments);

        let (mut rx, generation) = manager
            .register_collector_with_features(
                collector_id.clone(),
                collector_version,
                credential_delivery,
                &identity.features,
            )
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        let collector_id_for_stream = collector_id.clone();
        let principal_for_stream = principal.clone();
        let authz_for_stream = self.collector_authz.clone();
        // H6: session cleanup is owned by a drop guard captured by the
        // stream — a client disconnect or cancellation drops the
        // generator (polled or not) and the guard still unregisters the
        // session under generation fencing.
        let session_guard = AssignmentSessionGuard {
            manager: Arc::clone(manager),
            collector_id: collector_id.clone(),
            generation,
        };

        let stream = async_stream::stream! {
            let _session_guard = session_guard;
            // G4: bounded revalidation of this credential-bearing stream.
            // Authorization is re-checked before the initial assignment
            // delivery, before every subsequent delivery, and
            // periodically while idle — a revoked principal loses future
            // stream access within ~AUTHZ_CACHE_TTL. Session generation
            // fencing ensures a stale close cannot unregister a newer
            // session for the same collector id.
            let mut revalidate = tokio::time::interval(STREAM_REVALIDATE_INTERVAL);
            revalidate.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    msg = rx.recv() => match msg {
                        Some(update) => {
                            if !stream_collector_authorized(
                                &principal_for_stream,
                                &authz_for_stream,
                                &collector_id_for_stream,
                            ) {
                                break;
                            }
                            yield Ok(update);
                        }
                        None => break,
                    },
                    _ = revalidate.tick() => {
                        if !stream_collector_authorized(
                            &principal_for_stream,
                            &authz_for_stream,
                            &collector_id_for_stream,
                        ) {
                            break;
                        }
                    }
                }
            }
            // `_session_guard` drops here (and on cancellation),
            // unregistering the session under generation fencing.
        };

        Ok(Response::new(Box::pin(stream)))
    }

    async fn heartbeat(
        &self,
        req: Request<pb::CollectorStats>,
    ) -> Result<Response<pb::HeartbeatAck>, Status> {
        let principal = self.require_principal(&req)?;
        let stats = req.into_inner();
        if let Some(p) = &principal {
            self.collector_authz
                .authorize_collector(p, &stats.collector_id)?;
        }
        if let Some(manager) = &self.collector_manager {
            let receiver_records: Vec<crate::assignment::ReceiverStatusRecord> = stats
                .receiver_statuses
                .iter()
                .map(|r| crate::assignment::ReceiverStatusRecord {
                    name: r.name.clone(),
                    state: r.state.clone(),
                    addr: r.addr.clone(),
                    packet_count: r.packet_count,
                    error_count: r.error_count,
                    last_error: if r.last_error.is_empty() {
                        None
                    } else {
                        Some(r.last_error.clone())
                    },
                })
                .collect();
            manager.record_heartbeat(
                &stats.collector_id,
                stats.queue_depth_updates,
                stats.subscription_count,
                stats.uptime_secs,
                stats.queue_bytes,
                stats.queue_utilization_pct,
                stats.active_subscribers,
                stats.failed_subscribers,
                stats.memory_used_bytes,
                stats.recent_warn_count,
                stats.recent_error_count,
                receiver_records,
                stats.applied_assignment_generation,
                stats.authority_epoch,
            );
        }
        tracing::debug!(
            collector_id = %stats.collector_id,
            queue_depth = stats.queue_depth_updates,
            subs = stats.subscription_count,
            uptime = stats.uptime_secs,
            "collector heartbeat received"
        );
        Ok(Response::new(pb::HeartbeatAck {
            error: String::new(),
        }))
    }

    /// M6E: bounded collector-initiated poll for remote YANG discovery
    /// jobs. Requires a transport-attested, credential-bound collector
    /// principal — a shared PSK or payload claim never authorizes
    /// credential-bearing remote discovery. Sessions that predate the
    /// discovery contract get `discovery_supported=false` and no work.
    async fn poll_yang_discovery_jobs(
        &self,
        req: Request<pb::PollYangDiscoveryJobsRequest>,
    ) -> Result<Response<pb::PollYangDiscoveryJobsResponse>, Status> {
        let principal = self.require_principal(&req)?.ok_or_else(|| {
            Status::permission_denied(
                "remote yang discovery requires an authenticated collector principal",
            )
        })?;
        let req_inner = req.into_inner();
        let grant = self
            .collector_authz
            .authorize_collector(&principal, &req_inner.collector_id)?;
        let manager = self
            .collector_manager
            .as_ref()
            .ok_or_else(|| Status::unimplemented("collector manager not enabled"))?;
        let store = self
            .sqlite_store
            .as_ref()
            .ok_or_else(|| Status::unimplemented("durable store not enabled"))?;
        let outcome = tokio::task::spawn_blocking({
            let manager = Arc::clone(manager);
            let store = Arc::clone(store);
            let registry = Arc::clone(&self.registry);
            let collector_id = grant.collector_id().to_string();
            move || {
                crate::yang_discovery::poll_discovery_jobs(
                    store.as_ref(),
                    registry.as_ref(),
                    manager.as_ref(),
                    &collector_id,
                    crate::graph::common::now_ns(),
                )
            }
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))?
        .map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(pb::PollYangDiscoveryJobsResponse {
            jobs: outcome.jobs,
            cancelled_job_ids: outcome.cancelled_job_ids,
            discovery_supported: outcome.discovery_supported,
        }))
    }

    /// M6E: authenticated submission of bounded discovery evidence. Core
    /// independently validates the collector principal, job identity,
    /// session/authority/assignment fencing, device binding, payload
    /// bounds and observation times before resolving applicability —
    /// the collector never approves plans or declares paths authoritative.
    async fn submit_yang_discovery_result(
        &self,
        req: Request<pb::YangDiscoveryResult>,
    ) -> Result<Response<pb::YangDiscoveryResultAck>, Status> {
        let principal = self.require_principal(&req)?.ok_or_else(|| {
            Status::permission_denied(
                "remote yang discovery requires an authenticated collector principal",
            )
        })?;
        let result = req.into_inner();
        // Authorize against the CLAIMED collector id first — the grant
        // then pins the authenticated identity used for every binding
        // check below. A valid certificate for collector A cannot submit
        // for collector B.
        let grant = self
            .collector_authz
            .authorize_collector(&principal, &result.collector_id)?;
        let manager = self
            .collector_manager
            .as_ref()
            .ok_or_else(|| Status::unimplemented("collector manager not enabled"))?;
        let store = self
            .sqlite_store
            .as_ref()
            .ok_or_else(|| Status::unimplemented("durable store not enabled"))?;
        let registry = Arc::clone(&self.registry);
        let manager = Arc::clone(manager);
        let store = Arc::clone(store);
        let yang_roots = self.yang_roots.clone();
        let collector_id = grant.collector_id().to_string();
        let admitted = crate::yang_discovery::admit_discovery_result(
            store.as_ref(),
            registry.as_ref(),
            manager.as_ref(),
            yang_roots.as_ref(),
            &collector_id,
            &result,
            crate::graph::common::now_ns(),
        )
        .await
        .map_err(|e| Status::internal(format!("{e:#}")))?;
        let ack = match admitted {
            crate::yang_discovery::AdmitResult::Accepted {
                snapshot_id,
                duplicate,
            } => pb::YangDiscoveryResultAck {
                accepted: true,
                reason: String::new(),
                snapshot_id,
                duplicate,
            },
            crate::yang_discovery::AdmitResult::Finished {
                state: _,
                classification,
            } => pb::YangDiscoveryResultAck {
                accepted: true,
                reason: classification,
                snapshot_id: 0,
                duplicate: false,
            },
            crate::yang_discovery::AdmitResult::Rejected { reason, .. } => {
                pb::YangDiscoveryResultAck {
                    accepted: false,
                    reason,
                    snapshot_id: 0,
                    duplicate: false,
                }
            }
        };
        Ok(Response::new(ack))
    }

    async fn query(&self, req: Request<QueryRequest>) -> Result<Response<QueryResponse>, Status> {
        self.require_capability(&req, CORE_ADMIN_PROTOCOL)?;
        let cypher = req.into_inner().cypher;
        let db = self.store.db();

        let result = tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).map_err(|e| e.to_string())?;
            let rows = conn.query(&cypher).map_err(|e| e.to_string())?;
            let mut out: Vec<Vec<serde_json::Value>> = Vec::new();
            for row in rows {
                out.push(row.iter().map(value_to_json).collect());
            }
            serde_json::to_string(&out).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))?;

        match result {
            Ok(json_rows) => Ok(Response::new(QueryResponse {
                json_rows,
                error: String::new(),
            })),
            Err(e) => Ok(Response::new(QueryResponse {
                json_rows: String::new(),
                error: e,
            })),
        }
    }

    async fn get_devices(
        &self,
        req: Request<GetDevicesRequest>,
    ) -> Result<Response<GetDevicesResponse>, Status> {
        // G3: global inventory requires operator-read; collector
        // credentials get only their assigned devices.
        let scope = self.read_scope(&req)?;
        let allowed = self.scoped_addresses(&scope);
        let db = self.store.db();
        let devices = tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).map_err(|e| e.to_string())?;
            let rows = conn
                .query("MATCH (d:Device) RETURN d.address, d.vendor, d.hostname, d.updated_at")
                .map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for row in rows {
                let address = str_val(&row[0]);
                if let Some(ref allowed) = allowed
                    && !allowed.contains(crate::registry::strip_port(&address))
                {
                    continue;
                }
                out.push(Device {
                    address,
                    vendor: str_val(&row[1]),
                    hostname: str_val(&row[2]),
                    updated_at_ns: ts_val(&row[3]),
                });
            }
            Ok::<_, String>(out)
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))?
        .map_err(Status::internal)?;

        Ok(Response::new(GetDevicesResponse { devices }))
    }

    async fn list_managed_devices(
        &self,
        req: Request<pb::ListManagedDevicesRequest>,
    ) -> Result<Response<pb::ListManagedDevicesResponse>, Status> {
        // G3: collector credentials see only devices assigned to their
        // collectors; global listing requires operator-read.
        let scope = self.read_scope(&req)?;
        let devices = match &scope {
            ReadScope::Global => self
                .registry
                .list_active()
                .map_err(|e| Status::internal(e.to_string()))?,
            ReadScope::CollectorScoped(collector_ids) => {
                let mut out = Vec::new();
                for cid in collector_ids {
                    if let Ok(targets) = self.registry.list_assigned_to(cid) {
                        out.extend(targets);
                    }
                }
                out
            }
        }
        .into_iter()
        .filter(|t| t.enabled)
        .map(|t| managed_device_from_target(&t))
        .collect();

        Ok(Response::new(pb::ListManagedDevicesResponse { devices }))
    }

    async fn add_device(
        &self,
        req: Request<pb::AddDeviceRequest>,
    ) -> Result<Response<pb::DeviceMutationResponse>, Status> {
        self.require_capability(&req, CORE_ADMIN_PROTOCOL)?;
        let target = target_from_managed_device(req.into_inner().device)
            .map_err(Status::invalid_argument)?;
        match self
            .registry
            .add_device_with_audit(target, "grpc", "grpc_add_device")
        {
            Ok(target) => {
                if let Err(error) = self
                    .store
                    .sync_sites_from_targets(vec![target.clone()])
                    .await
                {
                    return Ok(Response::new(pb::DeviceMutationResponse {
                        success: false,
                        error: format!("device saved but site graph sync failed: {error:#}"),
                        device: Some(managed_device_from_target(&target)),
                    }));
                }
                Ok(Response::new(pb::DeviceMutationResponse {
                    success: true,
                    error: String::new(),
                    device: Some(managed_device_from_target(&target)),
                }))
            }
            Err(e) => Ok(Response::new(pb::DeviceMutationResponse {
                success: false,
                error: e.to_string(),
                device: None,
            })),
        }
    }

    async fn update_device(
        &self,
        req: Request<pb::UpdateDeviceRequest>,
    ) -> Result<Response<pb::DeviceMutationResponse>, Status> {
        self.require_capability(&req, CORE_ADMIN_PROTOCOL)?;
        let target = target_from_managed_device(req.into_inner().device)
            .map_err(Status::invalid_argument)?;
        match self
            .registry
            .update_device_with_audit(target, "grpc", "grpc_update_device")
        {
            Ok(target) => {
                if let Err(error) = self
                    .store
                    .sync_sites_from_targets(vec![target.clone()])
                    .await
                {
                    return Ok(Response::new(pb::DeviceMutationResponse {
                        success: false,
                        error: format!("device saved but site graph sync failed: {error:#}"),
                        device: Some(managed_device_from_target(&target)),
                    }));
                }
                Ok(Response::new(pb::DeviceMutationResponse {
                    success: true,
                    error: String::new(),
                    device: Some(managed_device_from_target(&target)),
                }))
            }
            Err(e) => Ok(Response::new(pb::DeviceMutationResponse {
                success: false,
                error: e.to_string(),
                device: None,
            })),
        }
    }

    async fn remove_device(
        &self,
        req: Request<RemoveDeviceRequest>,
    ) -> Result<Response<DeviceMutationResponse>, Status> {
        self.require_capability(&req, CORE_ADMIN_PROTOCOL)?;
        let address = req.into_inner().address;
        match self.registry.remove_device(&address) {
            Ok(Some(target)) => {
                // If the device was assigned to a collector, we should ideally notify it.
                // For now, we rely on full sync or future explicit 'Remove' command.
                Ok(Response::new(DeviceMutationResponse {
                    success: true,
                    error: String::new(),
                    device: Some(managed_device_from_target(&target)),
                }))
            }
            Ok(None) => Ok(Response::new(DeviceMutationResponse {
                success: false,
                error: format!("device '{address}' not found"),
                device: None,
            })),
            Err(e) => Ok(Response::new(DeviceMutationResponse {
                success: false,
                error: e.to_string(),
                device: None,
            })),
        }
    }

    async fn discover_device(
        &self,
        req: Request<pb::DiscoverRequest>,
    ) -> Result<Response<pb::DiscoveryReport>, Status> {
        self.require_capability(&req, CORE_ADMIN_PROTOCOL)?;
        let request = req.into_inner();
        let credentials = resolve_request_credentials(
            &self.credentials,
            option_string(request.credential_alias),
            option_string(request.username_env),
            option_string(request.password_env),
        )
        .map_err(|e| Status::failed_precondition(format!("{e:#}")))?;
        let (username, password) = match credentials {
            Some(credentials) => {
                let password = credentials.password_string();
                (Some(credentials.username), Some(password))
            }
            None => (None, None),
        };
        // Fail closed on unrecognised transport-security intent — never
        // probe as a weaker mode than the operator asked for.
        let security = if request.security.trim().is_empty() {
            None
        } else {
            Some(
                crate::config::GnmiSecurityMode::parse(&request.security).ok_or_else(|| {
                    Status::invalid_argument(format!(
                        "unsupported security mode '{}'",
                        request.security
                    ))
                })?,
            )
        };
        let input = discovery::DiscoveryInput {
            address: request.address,
            username,
            password,
            username_env: None,
            password_env: None,
            ca_cert_path: option_string(request.ca_cert_path),
            tls_domain: option_string(request.tls_domain),
            security,
            client_cert_path: option_string(request.client_cert_path),
            client_key_path: option_string(request.client_key_path),
            role_hint: option_string(request.role_hint),
            environment_archetype: None,
            vault: None,
        };

        let report = discovery::discover_device(input)
            .await
            .map_err(|e| Status::failed_precondition(format!("{e:#}")))?;

        Ok(Response::new(discovery_report_to_proto(report)))
    }

    async fn list_sites(
        &self,
        req: Request<pb::ListSitesRequest>,
    ) -> Result<Response<pb::ListSitesResponse>, Status> {
        // G3: site hierarchy is global topology — operator-read only.
        self.require_global_read(&req)?;
        let sites = self
            .store
            .list_sites()
            .await
            .map_err(|e| Status::internal(format!("{e:#}")))?
            .into_iter()
            .map(site_to_proto)
            .collect();
        Ok(Response::new(pb::ListSitesResponse { sites }))
    }

    async fn add_site(
        &self,
        req: Request<pb::AddSiteRequest>,
    ) -> Result<Response<pb::SiteMutationResponse>, Status> {
        self.require_capability(&req, CORE_ADMIN_PROTOCOL)?;
        let site = site_from_proto(req.into_inner().site)
            .map_err(|e| Status::invalid_argument(format!("{e:#}")))?;
        match self.store.upsert_site(site).await {
            Ok(site) => Ok(Response::new(pb::SiteMutationResponse {
                success: true,
                error: String::new(),
                site: Some(site_to_proto(site)),
            })),
            Err(error) => Ok(Response::new(pb::SiteMutationResponse {
                success: false,
                error: format!("{error:#}"),
                site: None,
            })),
        }
    }

    async fn update_site(
        &self,
        req: Request<pb::UpdateSiteRequest>,
    ) -> Result<Response<pb::SiteMutationResponse>, Status> {
        self.require_capability(&req, CORE_ADMIN_PROTOCOL)?;
        let site = site_from_proto(req.into_inner().site)
            .map_err(|e| Status::invalid_argument(format!("{e:#}")))?;
        match self.store.upsert_site(site).await {
            Ok(site) => Ok(Response::new(pb::SiteMutationResponse {
                success: true,
                error: String::new(),
                site: Some(site_to_proto(site)),
            })),
            Err(error) => Ok(Response::new(pb::SiteMutationResponse {
                success: false,
                error: format!("{error:#}"),
                site: None,
            })),
        }
    }

    async fn list_credentials(
        &self,
        req: Request<pb::ListCredentialsRequest>,
    ) -> Result<Response<pb::ListCredentialsResponse>, Status> {
        self.require_capability(&req, CORE_ADMIN_PROTOCOL)?;
        let credentials = self
            .credentials
            .list()
            .map_err(|e| Status::failed_precondition(format!("{e:#}")))?
            .into_iter()
            .map(credential_to_proto)
            .collect();
        Ok(Response::new(pb::ListCredentialsResponse { credentials }))
    }

    async fn add_credential(
        &self,
        req: Request<pb::AddCredentialRequest>,
    ) -> Result<Response<pb::CredentialMutationResponse>, Status> {
        self.require_capability(&req, CORE_ADMIN_PROTOCOL)?;
        let req = req.into_inner();
        match self
            .credentials
            .add(&req.alias, &req.username, &req.password)
        {
            Ok(credential) => Ok(Response::new(pb::CredentialMutationResponse {
                success: true,
                error: String::new(),
                credential: Some(credential_to_proto(credential)),
            })),
            Err(error) => Ok(Response::new(pb::CredentialMutationResponse {
                success: false,
                error: format!("{error:#}"),
                credential: None,
            })),
        }
    }

    async fn remove_credential(
        &self,
        req: Request<pb::RemoveCredentialRequest>,
    ) -> Result<Response<pb::CredentialMutationResponse>, Status> {
        self.require_capability(&req, CORE_ADMIN_PROTOCOL)?;
        let alias = req.into_inner().alias;
        match self.credentials.remove(&alias) {
            Ok(Some(credential)) => Ok(Response::new(pb::CredentialMutationResponse {
                success: true,
                error: String::new(),
                credential: Some(credential_to_proto(credential)),
            })),
            Ok(None) => Ok(Response::new(pb::CredentialMutationResponse {
                success: false,
                error: format!("credential alias '{alias}' not found"),
                credential: None,
            })),
            Err(error) => Ok(Response::new(pb::CredentialMutationResponse {
                success: false,
                error: format!("{error:#}"),
                credential: None,
            })),
        }
    }

    async fn get_interfaces(
        &self,
        req: Request<GetInterfacesRequest>,
    ) -> Result<Response<GetInterfacesResponse>, Status> {
        // G3: empty device_address = global read (operator-read);
        // a specific device is allowed under collector scope when the
        // device is assigned to the credential's collector.
        let scope = self.read_scope(&req)?;
        let device_address = req.into_inner().device_address;
        if device_address.is_empty() {
            if !matches!(scope, ReadScope::Global) {
                return Err(Status::permission_denied(
                    "global interface read requires operator-read capability",
                ));
            }
        } else if !self.scope_permits_device(&scope, &device_address) {
            return Err(Status::permission_denied(
                "device is outside this credential's read scope",
            ));
        }
        let db = self.store.db();

        let interfaces = tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).map_err(|e| e.to_string())?;
            let mut out = Vec::new();

            if device_address.is_empty() {
                let rows = conn
                    .query(
                        "MATCH (i:Interface) RETURN i.device_address, i.name, \
                     i.in_pkts, i.out_pkts, i.in_octets, i.out_octets, \
                     i.in_errors, i.out_errors, i.updated_at, i.typed_interface_metrics_json",
                    )
                    .map_err(|e| e.to_string())?;
                for row in rows {
                    out.push(interface_from_row(&row));
                }
            } else {
                let mut stmt = conn.prepare(
                    "MATCH (i:Interface {device_address: $addr}) RETURN i.device_address, i.name, \
                     i.in_pkts, i.out_pkts, i.in_octets, i.out_octets, \
                     i.in_errors, i.out_errors, i.updated_at, i.typed_interface_metrics_json",
                ).map_err(|e| e.to_string())?;
                let rows = conn
                    .execute(&mut stmt, vec![("addr", Value::String(device_address))])
                    .map_err(|e| e.to_string())?;
                for row in rows {
                    out.push(interface_from_row(&row));
                }
            }
            Ok::<_, String>(out)
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))?
        .map_err(Status::internal)?;

        Ok(Response::new(GetInterfacesResponse { interfaces }))
    }

    async fn get_bgp_neighbors(
        &self,
        req: Request<GetBgpNeighborsRequest>,
    ) -> Result<Response<GetBgpNeighborsResponse>, Status> {
        // G3: same scoping rule as get_interfaces.
        let scope = self.read_scope(&req)?;
        let device_address = req.into_inner().device_address;
        if device_address.is_empty() {
            if !matches!(scope, ReadScope::Global) {
                return Err(Status::permission_denied(
                    "global BGP neighbor read requires operator-read capability",
                ));
            }
        } else if !self.scope_permits_device(&scope, &device_address) {
            return Err(Status::permission_denied(
                "device is outside this credential's read scope",
            ));
        }
        let db = self.store.db();

        let neighbors = tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).map_err(|e| e.to_string())?;
            let mut out = Vec::new();

            if device_address.is_empty() {
                let rows = conn.query(
                    "MATCH (n:BgpNeighbor) RETURN n.device_address, n.peer_address, \
                     n.peer_as, n.session_state, n.updated_at",
                ).map_err(|e| e.to_string())?;
                for row in rows {
                    out.push(bgp_neighbor_from_row(&row));
                }
            } else {
                let mut stmt = conn.prepare(
                    "MATCH (n:BgpNeighbor {device_address: $addr}) RETURN n.device_address, n.peer_address, \
                     n.peer_as, n.session_state, n.updated_at",
                ).map_err(|e| e.to_string())?;
                let rows = conn.execute(&mut stmt, vec![("addr", Value::String(device_address))])
                    .map_err(|e| e.to_string())?;
                for row in rows {
                    out.push(bgp_neighbor_from_row(&row));
                }
            }
            Ok::<_, String>(out)
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))?
        .map_err(Status::internal)?;

        Ok(Response::new(GetBgpNeighborsResponse { neighbors }))
    }

    async fn get_topology(
        &self,
        req: Request<GetTopologyRequest>,
    ) -> Result<Response<GetTopologyResponse>, Status> {
        // G3: topology is global — operator-read only. Collector
        // credentials are denied rather than given a pretend filter.
        self.require_global_read(&req)?;
        let db = self.store.db();
        let edges = tokio::task::spawn_blocking(move || {
            let conn = Connection::new(&db).map_err(|e| e.to_string())?;
            let rows = conn
                .query(
                    "MATCH (li:Interface)-[:CONNECTED_TO]->(ri:Interface) \
                 RETURN li.device_address, li.name, ri.device_address, ri.name",
                )
                .map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for row in rows {
                out.push(TopologyEdge {
                    src_device: str_val(&row[0]),
                    src_interface: str_val(&row[1]),
                    dst_device: str_val(&row[2]),
                    dst_interface: str_val(&row[3]),
                });
            }
            Ok::<_, String>(out)
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))?
        .map_err(Status::internal)?;

        Ok(Response::new(GetTopologyResponse { edges }))
    }

    async fn stream_events(
        &self,
        req: Request<StreamEventsRequest>,
    ) -> Result<Response<EventStream>, Status> {
        // G3+G4: the event stream exposes global state — requires the
        // operator-read capability, and the authorization is
        // revalidated periodically for the life of the stream so a
        // revoked principal loses access within ~AUTHZ_CACHE_TTL even
        // when the stream is idle.
        let principal = self.require_principal(&req)?;
        if let Some(p) = &principal {
            self.collector_authz
                .authorize_capability(p, OPERATOR_READ_PROTOCOL)?;
        }
        let inner = req.into_inner();
        let filter_types = inner.event_types;
        let filter_device = inner.device_address;
        let rx = self.store.subscribe_events();
        let authz_for_stream = self.collector_authz.clone();

        let stream = async_stream::stream! {
            let events = BroadcastStream::new(rx).filter_map({
                let filter_types = filter_types.clone();
                let filter_device = filter_device.clone();
                move |item| {
                    let filter_types = filter_types.clone();
                    let filter_device = filter_device.clone();
                    async move {
                        match item {
                            Ok(ev) => {
                                if !filter_device.is_empty() && ev.device_address != filter_device {
                                    return None;
                                }
                                if !filter_types.is_empty() && !filter_types.contains(&ev.event_type) {
                                    return None;
                                }
                                Some(Ok(pb::StateEvent {
                                    device_address: ev.device_address,
                                    event_type: ev.event_type,
                                    detail_json: ev.detail_json,
                                    occurred_at_ns: ev.occurred_at_ns,
                                    state_change_event_id: ev.state_change_event_id,
                                }))
                            }
                            Err(_) => Some(Err(Status::internal("broadcast stream error"))),
                        }
                    }
                }
            });
            futures::pin_mut!(events);
            let mut revalidate = tokio::time::interval(STREAM_REVALIDATE_INTERVAL);
            revalidate.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    item = events.next() => match item {
                        Some(ev) => {
                            let still_ok = match &principal {
                                Some(p) => authz_for_stream
                                    .authorize_capability(p, OPERATOR_READ_PROTOCOL)
                                    .is_ok(),
                                None => true,
                            };
                            if !still_ok {
                                break;
                            }
                            yield ev;
                        }
                        None => break,
                    },
                    _ = revalidate.tick() => {
                        let still_ok = match &principal {
                            Some(p) => authz_for_stream
                                .authorize_capability(p, OPERATOR_READ_PROTOCOL)
                                .is_ok(),
                            None => true,
                        };
                        if !still_ok {
                            break;
                        }
                    }
                }
            }
        };

        Ok(Response::new(Box::pin(stream)))
    }

    async fn telemetry_ingest(
        &self,
        req: Request<Streaming<pb::TelemetryIngestUpdate>>,
    ) -> Result<Response<pb::TelemetryIngestResponse>, Status> {
        // BN-021g: the peer principal is per-CONNECTION (TLS layer);
        // each message's claimed collector_id is authorized separately
        // against credential-pinned bindings. Cached decisions bound the
        // revocation window to AUTHZ_CACHE_TTL (5s).
        let principal = self.require_principal(&req)?;
        let mut audited = std::collections::HashSet::new();
        let mut stream = req.into_inner();
        let mut accepted = 0_u64;
        let mut rejected = 0_u64;
        let mut duplicate_already_durable = 0_u64;
        let mut durably_accepted = 0_u64;
        let mut outcomes = Vec::new();

        while let Some(update) = stream
            .message()
            .await
            .map_err(|e| Status::unavailable(e.to_string()))?
        {
            let collector_id = update.collector_id.clone();
            // R3: protocol version is verified on EVERY record, not
            // just the first — a major-skew record arriving mid-stream
            // must never bypass verification. Major skew is a
            // permanent per-record rejection; minor skew is logged.
            match check_protocol_compat(update.protocol_version, PROTOCOL_VERSION_CURRENT) {
                VersionCompat::Compatible => {}
                VersionCompat::MinorSkew { client, server } => {
                    metrics::counter!(
                        "bonsai_telemetry_ingest_version_skew_total",
                        "skew" => "minor"
                    )
                    .increment(1);
                    tracing::debug!(
                        collector_id = %update.collector_id,
                        collector_version = client,
                        server_version = server,
                        "telemetry record protocol version minor skew"
                    );
                }
                VersionCompat::MajorSkew { client, server } => {
                    // Permanent per-record rejection: a skewed
                    // collector's records are retired with the batch
                    // rather than replayed forever.
                    tracing::warn!(
                        collector_id = %update.collector_id,
                        collector_version = client,
                        server_version = server,
                        "telemetry record rejected: protocol version major skew"
                    );
                    metrics::counter!(
                        "bonsai_telemetry_ingest_rejected_total",
                        "reason" => "protocol_skew"
                    )
                    .increment(1);
                    rejected += 1;
                    continue;
                }
            }

            // Per-record collector authorization. Permanent denials
            // (unbound/ambiguous/revoked credential bindings) retire the
            // record; retryable store failures abort the stream so the
            // batch is replayed (at-least-once).
            let mut grant = None;
            if let Some(p) = &principal {
                match self.authorize_ingest(Some(p), &collector_id) {
                    Ok(Some(g)) => {
                        self.audit_ingest_grant(p, &g, &mut audited);
                        grant = Some(g);
                    }
                    Ok(None) => {}
                    Err(status) if is_permanent_ingest_rejection(&status) => {
                        rejected += 1;
                        continue;
                    }
                    Err(status) => return Err(status),
                }
            }

            let critical_class_present = !update.observation_class.is_empty();
            if critical_class_present && grant.is_none() {
                // Critical evidence requires an authenticated source boundary.
                // Do not write negative-ledger rows for unauthenticated input:
                // otherwise plaintext/dev-compat callers could manufacture
                // bounded-ledger exhaustion and deny terminal dispositions to
                // legitimate collectors. The stream fails before mutation and
                // the collector retains the batch as retryable/non-admitted.
                return Err(Status::permission_denied(
                    "critical observations require authenticated collector identity",
                ));
            }

            // Decode the bounded observation BEFORE authorization so the
            // authority class decided here is the same one the graph
            // writer will project. Malformed payloads are permanent
            // rejections — a poison record must not retry forever. Critical
            // malformed records additionally need their explicit per-record
            // terminal outcome; otherwise the v7 collector correctly retains
            // the batch forever awaiting a disposition.
            let wire_update = update.clone();
            let mut telemetry = match ingest::ingest_update_to_telemetry(update) {
                Ok(t) => t,
                Err(e) => {
                    rejected += 1;
                    metrics::counter!(
                        "bonsai_telemetry_ingest_rejected_total",
                        "reason" => "undecodable"
                    )
                    .increment(1);
                    tracing::warn!(%collector_id, %e, "telemetry record rejected: undecodable payload");
                    if critical_class_present {
                        let authenticated = grant
                            .as_ref()
                            .expect("critical presence checked above")
                            .collector_id()
                            .to_string();
                        let fallback =
                            Self::undecodable_critical_telemetry(&wire_update, &authenticated);
                        let detail = format!("critical observation undecodable: {e}");
                        self.record_terminal_observation_rejection(
                            &wire_update,
                            &fallback,
                            &detail,
                        )?;
                        outcomes.push(pb::TelemetryIngestRecordOutcome {
                            observation_id: wire_update.observation_id.clone(),
                            disposition: "terminal_rejection".to_string(),
                            detail,
                        });
                    }
                    continue;
                }
            };

            // G1+H1: observation authorization — an authenticated
            // collector may only project canonical telemetry for
            // devices assigned to it (metadata rewritten from
            // inventory), and provisional evidence only under its own
            // `*src/` namespace. Denied observations are dropped,
            // never published.
            // Critical-class records are authorized inside the critical
            // admission boundary below. The generic classifier cannot
            // authorize explicit deletes (they classify as Ignored), and a
            // legacy per-record drop here would bypass the durable terminal
            // outcome contract that the collector needs before checkpointing.
            if !critical_class_present
                && let Err(status) = self.authorize_observation(grant.as_ref(), &mut telemetry)
            {
                if is_permanent_ingest_rejection(&status) {
                    rejected += 1;
                    continue;
                }
                return Err(status);
            }

            // M5.2B review B1: stamp the AUTHENTICATED collector identity
            // onto the observation. Coverage provenance is derived here,
            // at the trust boundary — never decoded from the telemetry
            // payload — so a collector can never satisfy another
            // collector's session by replaying its identifiers. Dev-compat
            // plaintext keeps an empty stamp and can never match a
            // verified (non-empty collector) session.
            telemetry.collector_id = grant
                .as_ref()
                .map(|g| g.collector_id().to_string())
                .unwrap_or_default();
            self.qualify_metric_authority(grant.as_ref(), &mut telemetry)
                .await?;

            let mut duplicate_critical_republish = false;
            let mut skip_completed_duplicate_publication = false;
            match self
                .admit_critical_observation(grant.as_ref(), &wire_update, &mut telemetry)
                .await?
            {
                CriticalAdmissionDecision::NotCritical => {}
                CriticalAdmissionDecision::NewlyDurable => {
                    durably_accepted += 1;
                    outcomes.push(pb::TelemetryIngestRecordOutcome {
                        observation_id: wire_update.observation_id.clone(),
                        disposition: "durably_accepted".to_string(),
                        detail: String::new(),
                    });
                }
                CriticalAdmissionDecision::Duplicate { republish } => {
                    duplicate_critical_republish = republish;
                    skip_completed_duplicate_publication = !republish;
                    duplicate_already_durable += 1;
                    outcomes.push(pb::TelemetryIngestRecordOutcome {
                        observation_id: wire_update.observation_id.clone(),
                        disposition: "duplicate_already_durable".to_string(),
                        detail: String::new(),
                    });
                    // A duplicate may be evidence whose first durable insert
                    // crashed before volatile publication. Republishing is
                    // required for receipt→projection recovery; the interface
                    // state projection suppresses equivalent repeated state,
                    // so this does not create a second semantic transition.
                }
                CriticalAdmissionDecision::TerminalReject(detail) => {
                    self.record_terminal_observation_rejection(&wire_update, &telemetry, &detail)?;
                    rejected += 1;
                    outcomes.push(pb::TelemetryIngestRecordOutcome {
                        observation_id: wire_update.observation_id.clone(),
                        disposition: "terminal_rejection".to_string(),
                        detail: detail.clone(),
                    });
                    metrics::counter!(
                        "bonsai_telemetry_ingest_rejected_total",
                        "reason" => "critical_terminal"
                    )
                    .increment(1);
                    tracing::warn!(%collector_id, %detail, "critical telemetry observation rejected");
                    continue;
                }
            }

            if skip_completed_duplicate_publication {
                continue;
            }
            if let Some(ref d) = self.debouncer
                && d.should_drop(&telemetry)
            {
                accepted += 1;
                continue;
            }

            // R3 bus-delivery semantics: `accepted` means the
            // observation was ENQUEUED to the event bus router —
            // delivered to subscribers is a separate, explicitly
            // configured matter (subscriber overflow policies and the
            // broadcast tap are documented lossy surfaces). A router
            // overload is a TRANSIENT failure, not a permanent
            // rejection: abort the stream without a response so the
            // collector retains and replays the whole batch
            // (at-least-once) instead of acknowledging a silent drop.
            match self.bus.publish(telemetry) {
                crate::event_bus::PublishOutcome::Enqueued => {
                    if !duplicate_critical_republish {
                        accepted += 1;
                    }
                }
                crate::event_bus::PublishOutcome::Overloaded => {
                    metrics::counter!(
                        "bonsai_telemetry_ingest_rejected_total",
                        "reason" => "bus_overload"
                    )
                    .increment(1);
                    tracing::warn!(
                        %collector_id,
                        accepted,
                        "telemetry ingest aborted: event bus router queue full"
                    );
                    return Err(Status::unavailable(
                        "event bus router queue full; batch retained for replay",
                    ));
                }
                crate::event_bus::PublishOutcome::AdmissionFailed => {
                    return Err(Status::unavailable(
                        "critical observation admission failed; batch retained for replay",
                    ));
                }
            }

            if accepted == 1 || accepted.is_multiple_of(1_000) {
                tracing::debug!(%collector_id, accepted, "accepted telemetry ingest updates");
            }
        }

        if rejected > 0 {
            tracing::warn!(
                accepted,
                rejected,
                "telemetry ingest rejected unauthorized/invalid records"
            );
        }
        Ok(Response::new(pb::TelemetryIngestResponse {
            accepted,
            error: String::new(),
            protocol_version: PROTOCOL_VERSION_CURRENT,
            rejected,
            duplicate_already_durable,
            durably_accepted,
            outcomes,
        }))
    }

    /// M5.2B authoritative subscription-lifecycle ingress. Every record
    /// is validated against: the transport-attested collector identity
    /// (per-message `authorize_collector`), the device→collector
    /// assignment binding, the current assignment authority epoch, the
    /// applicable assignment revision window, and the lifecycle
    /// transition state machine. Unauthenticated development-compat
    /// sessions are permanently rejected per-record — they may keep
    /// acquiring telemetry but can never establish verified coverage.
    async fn subscription_lifecycle(
        &self,
        req: Request<Streaming<pb::SubscriptionLifecycleEvent>>,
    ) -> Result<Response<pb::SubscriptionLifecycleResponse>, Status> {
        let principal = self.require_principal(&req)?;
        let mut audited = std::collections::HashSet::new();
        let mut stream = req.into_inner();
        let mut accepted = 0_u64;
        let mut rejected = 0_u64;
        // M6-CR-05: the YANG library for effective-schema authority is
        // opened lazily on the first schema-bound event — one handle
        // per stream, never per event. `Some(None)` records a failed
        // open so every subsequent bound event fails closed without
        // retrying IO.
        let mut lifecycle_yang_library: Option<Option<crate::yang::YangLibrary>> = None;

        while let Some(event) = stream
            .message()
            .await
            .map_err(|e| Status::unavailable(e.to_string()))?
        {
            let collector_id = event.collector_id.clone();

            // Unauthenticated (development-compat) sessions cannot
            // establish verified subscription evidence.
            let grant = match &principal {
                Some(p) => match self.authorize_ingest(Some(p), &collector_id) {
                    Ok(Some(g)) => {
                        self.audit_ingest_grant(p, &g, &mut audited);
                        Some(g)
                    }
                    Ok(None) => None,
                    Err(status) if is_permanent_ingest_rejection(&status) => {
                        rejected += 1;
                        continue;
                    }
                    Err(status) => return Err(status),
                },
                None => {
                    rejected += 1;
                    metrics::counter!(
                        "bonsai_subscription_lifecycle_rejected_total",
                        "reason" => "unauthenticated"
                    )
                    .increment(1);
                    continue;
                }
            };
            let Some(grant) = grant else {
                rejected += 1;
                continue;
            };

            match check_protocol_compat(event.protocol_version, PROTOCOL_VERSION_CURRENT) {
                VersionCompat::Compatible | VersionCompat::MinorSkew { .. } => {}
                VersionCompat::MajorSkew { .. } => {
                    rejected += 1;
                    metrics::counter!(
                        "bonsai_subscription_lifecycle_rejected_total",
                        "reason" => "protocol_skew"
                    )
                    .increment(1);
                    continue;
                }
            }

            // Device must be currently assigned to THIS collector —
            // lifecycle evidence can never establish authority for an
            // unrelated device.
            let assigned_target = self
                .registry
                .find_by_canonical_address(&event.device_address)
                .map_err(|e| {
                    tracing::error!(%e, "lifecycle authorization registry lookup failed");
                    Status::internal("device registry error")
                })?;
            let device_assigned = assigned_target.as_ref().is_some_and(|t| {
                t.enabled && t.collector_id.as_deref() == Some(grant.collector_id())
            });
            if !device_assigned {
                rejected += 1;
                metrics::counter!(
                    "bonsai_subscription_lifecycle_rejected_total",
                    "reason" => "unauthorized_device"
                )
                .increment(1);
                tracing::warn!(
                    collector_id = %grant.collector_id(),
                    device = %event.device_address,
                    "lifecycle event denied: device not assigned to collector"
                );
                continue;
            }

            // Applicable assignment authority: current epoch and a
            // generation inside this device's assigned-authority window.
            // Marks are keyed by the assigned device address verbatim —
            // the same string the collector stamps on lifecycle events.
            // The session gate is held across validation AND registry
            // mutation so an assignment withdrawal cannot interleave
            // between the two (M5.2B review B2).
            let _authority_gate = self.collector_manager.as_ref().map(|m| m.session_gate());
            // The authority-instance ordinal is core-issued and injected
            // here — never trusted from the wire. It orders executions
            // across collectors/reassignments inside one epoch.
            let authority_instance = self.collector_manager.as_ref().and_then(|m| {
                m.session_authority_instance(
                    grant.collector_id(),
                    &event.device_address,
                    event.authority_epoch,
                    event.assignment_generation,
                )
            });
            // The collector session generation is collector-echoed but
            // must equal the registration core actually issued: a
            // larger value is forged, and an OLDER value belongs to a
            // superseded registration whose in-flight events must not
            // establish authority before the new registration's first
            // execution arrives (M5.2B review B3).
            let session_gen_stale = self.collector_manager.as_ref().is_some_and(|m| {
                event.collector_session_generation
                    != m.latest_session_generation(grant.collector_id())
            });
            // The collector registration must still be ACTIVE and be the
            // registration the event claims: `latest_session_generation`
            // is the issued high-water mark and stays recorded after
            // unregister, so it cannot fence the deactivation-to-cleanup
            // gap. The session gate held across this check serializes it
            // against register/unregister (M5.2B review B3 residual).
            let registration_inactive = self.collector_manager.as_ref().is_some_and(|m| {
                m.active_session_generation(grant.collector_id())
                    != Some(event.collector_session_generation)
            });
            if authority_instance.is_none() || session_gen_stale || registration_inactive {
                rejected += 1;
                metrics::counter!(
                    "bonsai_subscription_lifecycle_rejected_total",
                    "reason" => "stale_authority"
                )
                .increment(1);
                tracing::warn!(
                    collector_id = %grant.collector_id(),
                    device = %event.device_address,
                    epoch = event.authority_epoch,
                    generation = event.assignment_generation,
                    "lifecycle event denied: assignment authority not current"
                );
                continue;
            }

            // M6C-2 schema-bound authority: the durable approval on the
            // assigned target is the only binding Core trusts. A bound
            // device must echo the exact current approval on every
            // lifecycle event; an unbound device must not carry binding
            // claims at all. Revoked/stale/forged/partial echoes fail
            // closed before any manifest or session state is applied.
            let schema_binding = schema_binding_from_lifecycle_event(&event);
            let bound_binding = assigned_target
                .as_ref()
                .and_then(|t| t.schema_binding.as_ref());
            let binding_ok = match (bound_binding, schema_binding.as_ref()) {
                (Some(binding), Some(echo)) => {
                    schema_binding_echo_matches(binding, echo, grant.collector_id())
                }
                (None, None) => true,
                _ => false,
            };
            if !binding_ok {
                rejected += 1;
                metrics::counter!(
                    "bonsai_subscription_lifecycle_rejected_total",
                    "reason" => "schema_binding_mismatch"
                )
                .increment(1);
                tracing::warn!(
                    collector_id = %grant.collector_id(),
                    device = %event.device_address,
                    bound = bound_binding.is_some(),
                    echoed = schema_binding.is_some(),
                    "lifecycle event denied: schema binding does not match durable approval"
                );
                continue;
            }

            // M6C-2 expiry authorization layer: a schema-bound approval
            // whose approved device evidence has aged past its validity
            // window — or can no longer be verified — is not authority.
            // Lifecycle evidence relying on it is rejected here even
            // before the expiry reconciler withdraws the assignment;
            // this check never trusts the wire-claimed binding alone.
            if let Some(binding) = bound_binding
                && binding.mode == "schema_bound"
            {
                let evidence = self.sqlite_store.as_ref().map(|store| {
                    crate::schema_binding::binding_evidence_state(
                        store.as_ref(),
                        binding,
                        self.schema_binding_clock.now(),
                    )
                });
                let reason = match evidence {
                    Some(crate::schema_binding::BindingEvidenceState::Current) => None,
                    Some(crate::schema_binding::BindingEvidenceState::Expired) => {
                        Some("schema_binding_expired")
                    }
                    _ => Some("schema_binding_unverifiable"),
                };
                if let Some(reason) = reason {
                    rejected += 1;
                    metrics::counter!(
                        "bonsai_subscription_lifecycle_rejected_total",
                        "reason" => reason
                    )
                    .increment(1);
                    tracing::warn!(
                        collector_id = %grant.collector_id(),
                        device = %event.device_address,
                        reason,
                        "lifecycle event denied: schema-bound approval evidence expired"
                    );
                    continue;
                }
            }

            // M6-CR-05 effective-schema authority: fresh evidence is not
            // a schema revocation guarantee. A schema-bound approval is
            // authority only while its schema remains the device's
            // verified EFFECTIVE schema — explicit durable selection or
            // the globally active catalogue. An interrupted global
            // activation or selection transition, a missing/corrupt/
            // partial/compiler-incompatible effective bundle, or an
            // unavailable authority source all fail closed here, before
            // any manifest or session state is applied — identical
            // semantics to the assignment-build boundary.
            if let Some(binding) = bound_binding
                && binding.mode == "schema_bound"
                && let Some(target) = assigned_target.as_ref()
            {
                if lifecycle_yang_library.is_none() {
                    lifecycle_yang_library = Some(
                        match (self.sqlite_store.as_ref(), self.yang_roots.as_ref()) {
                            (Some(_), Some((lib, cache, key))) => crate::yang::YangLibrary::open(
                                std::path::Path::new(lib),
                                std::path::Path::new(cache),
                                key.as_str(),
                            )
                            .ok(),
                            _ => None,
                        },
                    );
                }
                let authority = match (
                    self.sqlite_store.as_ref(),
                    lifecycle_yang_library
                        .as_ref()
                        .and_then(|slot| slot.as_ref()),
                ) {
                    (Some(store), Some(library)) => {
                        crate::schema_binding::binding_schema_authority(
                            library,
                            store.as_ref(),
                            &crate::registry::device_identity_key(target),
                            binding,
                        )
                    }
                    _ => crate::schema_binding::BindingSchemaAuthority::Unverifiable,
                };
                let reason = match authority {
                    crate::schema_binding::BindingSchemaAuthority::Current => None,
                    crate::schema_binding::BindingSchemaAuthority::Superseded => {
                        Some("schema_binding_schema_mismatch")
                    }
                    crate::schema_binding::BindingSchemaAuthority::Unverifiable => {
                        Some("schema_binding_schema_unverifiable")
                    }
                };
                if let Some(reason) = reason {
                    rejected += 1;
                    metrics::counter!(
                        "bonsai_subscription_lifecycle_rejected_total",
                        "reason" => reason
                    )
                    .increment(1);
                    tracing::warn!(
                        collector_id = %grant.collector_id(),
                        device = %event.device_address,
                        reason,
                        "lifecycle event denied: schema-bound approval schema is not the effective authority"
                    );
                    continue;
                }
            }

            // B3: a manifest-carrying event must prove its plan_id is
            // the deterministic identity of the normalized submitted
            // manifest under the declared acquisition intent. A mismatch
            // means the claimed plan does not describe what was actually
            // submitted — reject fail-closed rather than register
            // coverage expectations against a false identity.
            let submitted_paths: Vec<crate::subscription_sessions::LifecyclePathEntry> = event
                .submitted_paths
                .iter()
                .map(|p| crate::subscription_sessions::LifecyclePathEntry {
                    path: p.path.clone(),
                    origin: p.origin.clone(),
                    mode: p.mode.clone(),
                    sample_interval_ns: p.sample_interval_ns,
                })
                .collect();
            // Live execution states (submitted/synchronizing/synchronized)
            // must carry the actual submitted manifest: a missing or
            // malformed manifest can never establish an authoritative
            // submitted execution (M5.2B review D). Plan-level and
            // terminal outcomes legitimately carry no manifest.
            let live_manifest_state = matches!(
                event.state.as_str(),
                "submitted" | "synchronizing" | "synchronized"
            );
            let mut manifest_acquisition: Option<crate::config::AcquisitionMode> = None;
            if live_manifest_state {
                let Some(acquisition) = crate::config::AcquisitionMode::parse(&event.acquisition)
                else {
                    rejected += 1;
                    metrics::counter!(
                        "bonsai_subscription_lifecycle_rejected_total",
                        "reason" => "bad_manifest"
                    )
                    .increment(1);
                    continue;
                };
                // Acquisition intent must agree with the authoritative
                // assignment, and a disabled assignment can never carry
                // a live execution manifest.
                let assigned_acquisition = assigned_target
                    .as_ref()
                    .map(|t| t.acquisition)
                    .unwrap_or(crate::config::AcquisitionMode::Disabled);
                if acquisition != assigned_acquisition
                    || acquisition == crate::config::AcquisitionMode::Disabled
                {
                    rejected += 1;
                    metrics::counter!(
                        "bonsai_subscription_lifecycle_rejected_total",
                        "reason" => "acquisition_mismatch"
                    )
                    .increment(1);
                    tracing::warn!(
                        collector_id = %grant.collector_id(),
                        device = %event.device_address,
                        declared = %event.acquisition,
                        assigned = %assigned_acquisition.as_str(),
                        "lifecycle event denied: acquisition intent disagrees with assignment"
                    );
                    continue;
                }
                if submitted_paths.is_empty() {
                    rejected += 1;
                    metrics::counter!(
                        "bonsai_subscription_lifecycle_rejected_total",
                        "reason" => "missing_manifest"
                    )
                    .increment(1);
                    continue;
                }
                manifest_acquisition = Some(acquisition);
            }
            if !submitted_paths.is_empty() {
                // Recompute plan_id over the normalized manifest under
                // the declared acquisition intent: manifest integrity —
                // the claimed plan_id must be the deterministic identity
                // of exactly what was submitted.
                let acquisition = manifest_acquisition
                    .or_else(|| crate::config::AcquisitionMode::parse(&event.acquisition));
                let Some(acquisition) = acquisition else {
                    rejected += 1;
                    metrics::counter!(
                        "bonsai_subscription_lifecycle_rejected_total",
                        "reason" => "bad_manifest"
                    )
                    .increment(1);
                    continue;
                };
                let entries: Vec<(String, String, String, u64)> = submitted_paths
                    .iter()
                    .map(|e| {
                        (
                            e.origin.clone(),
                            e.path.clone(),
                            e.mode.clone(),
                            e.sample_interval_ns,
                        )
                    })
                    .collect();
                let expected_plan = crate::subscriber::acquisition_plan_id(acquisition, &entries);
                if expected_plan != event.plan_id {
                    rejected += 1;
                    metrics::counter!(
                        "bonsai_subscription_lifecycle_rejected_total",
                        "reason" => "plan_manifest_mismatch"
                    )
                    .increment(1);
                    tracing::warn!(
                        collector_id = %grant.collector_id(),
                        device = %event.device_address,
                        plan_id = %event.plan_id,
                        expected_plan_id = %expected_plan,
                        "lifecycle event denied: plan_id does not match submitted manifest"
                    );
                    continue;
                }
                // Explicit acquisition must not broaden the authorized
                // selection: every submitted (origin, path, mode,
                // interval) must come from the assignment's resolved
                // explicit set. Automatic keeps its documented
                // capability-derived contract — the manifest itself is
                // the effective plan.
                if acquisition == crate::config::AcquisitionMode::Explicit
                    && let Some(target) = assigned_target.as_ref()
                {
                    let exact_schema_bound = target
                        .schema_binding
                        .as_ref()
                        .is_some_and(|b| b.mode == "schema_bound");
                    match crate::subscriber::authorized_explicit_entries(target) {
                        Ok(authorized) => {
                            // Schema-bound execution must submit the exact
                            // approved manifest — no broadening AND no
                            // narrowing/omission. Legacy explicit plans keep
                            // the documented authorized-subset contract.
                            let invalid = if exact_schema_bound {
                                let submitted: std::collections::HashSet<_> =
                                    entries.iter().cloned().collect();
                                submitted != authorized || entries.len() != authorized.len()
                            } else {
                                entries.iter().any(|e| !authorized.contains(e))
                            };
                            if invalid {
                                rejected += 1;
                                metrics::counter!(
                                    "bonsai_subscription_lifecycle_rejected_total",
                                    "reason" => if exact_schema_bound {
                                        "manifest_not_approved"
                                    } else {
                                        "manifest_broadens_assignment"
                                    }
                                )
                                .increment(1);
                                tracing::warn!(
                                    collector_id = %grant.collector_id(),
                                    device = %event.device_address,
                                    exact_schema_bound,
                                    "lifecycle event denied: manifest does not equal the authorized selection"
                                );
                                continue;
                            }
                        }
                        Err(error) => {
                            rejected += 1;
                            metrics::counter!(
                                "bonsai_subscription_lifecycle_rejected_total",
                                "reason" => "manifest_broadens_assignment"
                            )
                            .increment(1);
                            tracing::warn!(
                                collector_id = %grant.collector_id(),
                                device = %event.device_address,
                                %error,
                                "lifecycle event denied: authorized explicit selection is invalid"
                            );
                            continue;
                        }
                    }
                }
            }

            let internal = crate::subscription_sessions::SessionLifecycleEvent {
                collector_id: grant.collector_id().to_string(),
                // Session identity keys on the same target string the
                // subscriber stamps on telemetry (the assigned device
                // address verbatim), not the port-stripped registry key.
                target: event.device_address.clone(),
                plan_id: event.plan_id,
                session_id: event.session_id,
                state: event.state,
                transition_seq: event.transition_seq,
                authority_epoch: event.authority_epoch,
                assignment_generation: event.assignment_generation,
                authority_instance: authority_instance.unwrap_or(0),
                collector_session_generation: event.collector_session_generation,
                execution_generation: event.execution_generation,
                occurred_at_ns: event.occurred_at_ns,
                detail: event.detail,
                submitted_paths,
                acquisition: event.acquisition,
                schema_binding,
            };
            let outcome = self.session_registry.apply(&internal, true);
            match &outcome {
                crate::subscription_sessions::ApplyOutcome::Applied
                | crate::subscription_sessions::ApplyOutcome::Duplicate => {
                    accepted += 1;
                }
                crate::subscription_sessions::ApplyOutcome::Stale => {
                    // Idempotent-ish: older revision already superseded —
                    // not an error, but not newly accepted either.
                    accepted += 1;
                }
                crate::subscription_sessions::ApplyOutcome::InvalidTransition
                | crate::subscription_sessions::ApplyOutcome::Rejected(_) => {
                    rejected += 1;
                    metrics::counter!(
                        "bonsai_subscription_lifecycle_rejected_total",
                        "reason" => "invalid_transition"
                    )
                    .increment(1);
                }
            }

            // B3: the authenticated submitted manifest IS the effective
            // plan — forward it to the coverage verifier so expectations
            // bind to what was actually submitted (capability-derived
            // for automatic plans), never a core-side fallback
            // prediction. Re-sent on `synchronized` so a healed resend
            // carrying only the latest state still registers the
            // manifest before coverage can be authorized. The session
            // gate is released first: registry mutation (validate +
            // apply) is complete, and an unbounded await must never
            // hold the authority mutex (M5.2B review D).
            drop(_authority_gate);
            if matches!(outcome, crate::subscription_sessions::ApplyOutcome::Applied)
                && let Some(plan) =
                    crate::subscription_status::SubscriptionPlan::from_applied_lifecycle(&internal)
                && let Some(tx) = &self.subscription_plan_tx
            {
                // Reliable delivery: a full channel must never
                // permanently lose the effective plan while the session
                // becomes current — await capacity instead of dropping.
                if tx.send(plan).await.is_err() {
                    metrics::counter!("bonsai_subscription_plan_forward_dropped_total")
                        .increment(1);
                    tracing::warn!(
                        device = %internal.target,
                        "submitted plan manifest dropped: verifier channel closed"
                    );
                }
            }
        }

        Ok(Response::new(pb::SubscriptionLifecycleResponse {
            accepted,
            rejected,
            error: String::new(),
        }))
    }

    async fn detection_ingest(
        &self,
        req: Request<Streaming<pb::DetectionEventIngest>>,
    ) -> Result<Response<pb::DetectionIngestResponse>, Status> {
        // G5+G2: transport policy first, then the SEPARATE detection
        // capability — ordinary collector ingest authority never implies
        // detection-authoring authority.
        let principal = self.require_principal(&req)?;
        if let Some(p) = &principal {
            self.collector_authz
                .authorize_capability(p, DETECTION_INGEST_PROTOCOL)?;
        }
        let mut audited = std::collections::HashSet::new();
        let mut stream = req.into_inner();
        let mut accepted = 0_u64;
        let mut rejected = 0_u64;

        while let Some(d) = stream
            .message()
            .await
            .map_err(|e| Status::unavailable(e.to_string()))?
        {
            let collector_id = d.collector_id.clone();

            // H3: revalidate the SEPARATE detection-ingest capability for
            // EVERY message, not just at stream start. A capability
            // revoked mid-stream takes effect on the next message
            // (bounded by the authz decision cache/epoch), and ordinary
            // collector ingest authority never substitutes for it.
            // Capability loss ends the stream — every subsequent message
            // would fail identically.
            if let Some(p) = &principal
                && let Err(status) = self
                    .collector_authz
                    .authorize_capability(p, DETECTION_INGEST_PROTOCOL)
            {
                return Err(status);
            }

            // Per-record collector authorization — same permanent vs
            // retryable split as telemetry ingest.
            let mut grant = None;
            if let Some(p) = &principal {
                match self.authorize_ingest(Some(p), &collector_id) {
                    Ok(Some(g)) => {
                        self.audit_ingest_grant(p, &g, &mut audited);
                        grant = Some(g);
                    }
                    Ok(None) => {}
                    Err(status) if is_permanent_ingest_rejection(&status) => {
                        rejected += 1;
                        continue;
                    }
                    Err(status) => return Err(status),
                }
            }

            // H4: authenticated remote detections must carry parseable
            // payloads and positive source-event provenance. Malformed
            // JSON is a permanent rejection.
            if grant.is_some() {
                if serde_json::from_str::<serde_json::Value>(&d.features_json).is_err()
                    || serde_json::from_str::<Vec<String>>(&d.source_types_json).is_err()
                {
                    rejected += 1;
                    metrics::counter!(
                        "bonsai_detection_ingest_denied_total",
                        "reason" => "malformed_payload"
                    )
                    .increment(1);
                    continue;
                }
            }

            // G2+H4: verify target scope and source-event provenance
            // before any authoritative DetectionEvent write. Failures
            // drop the detection — they never reach the graph.
            let mut event_ids = d.source_event_ids.clone();
            if !d.state_change_event_id.is_empty() {
                event_ids.push(d.state_change_event_id.clone());
            }
            if let Err(status) = self
                .verify_detection_scope(grant.as_ref(), &d.device_address, &event_ids)
                .await
            {
                if is_permanent_ingest_rejection(&status) {
                    rejected += 1;
                    tracing::warn!(
                        %collector_id,
                        device = %d.device_address,
                        code = ?status.code(),
                        "remote detection dropped by authorization boundary"
                    );
                    continue;
                }
                // Retryable store/lookup failure: abort the stream so
                // the whole batch is replayed rather than silently
                // dropping a detection that may be valid.
                return Err(status);
            }

            // H4 provenance: mark detections submitted through the remote
            // ingest channel so stored `source_types` distinguishes them
            // from locally-authored (core-admin) detections.
            let source_types_json = if grant.is_some() {
                let mut types: Vec<String> =
                    serde_json::from_str(&d.source_types_json).unwrap_or_default();
                types.insert(0, "remote_detection_ingest".to_string());
                serde_json::to_string(&types).unwrap_or_else(|_| d.source_types_json.clone())
            } else {
                d.source_types_json.clone()
            };

            match self
                .write_detection_for_ingest(
                    d.device_address,
                    d.rule_id,
                    d.severity,
                    d.features_json,
                    source_types_json,
                    d.latency_ns,
                    d.fired_at_ns,
                    d.state_change_event_id,
                    d.source_event_ids,
                )
                .await
            {
                Ok(_) => {
                    accepted += 1;
                }
                Err(error) => {
                    // Storage failure is retryable, not a permanent
                    // rejection — abort the stream so the caller knows
                    // this detection was not durably written.
                    return Err(Status::unavailable(format!(
                        "detection write failed: {error}"
                    )));
                }
            }
        }

        if rejected > 0 {
            tracing::warn!(
                accepted,
                rejected,
                "detection ingest rejected unauthorized/invalid detections"
            );
        }
        Ok(Response::new(pb::DetectionIngestResponse {
            accepted,
            error: String::new(),
            rejected,
        }))
    }

    async fn create_detection(
        &self,
        req: Request<CreateDetectionRequest>,
    ) -> Result<Response<CreateDetectionResponse>, Status> {
        self.require_capability(&req, CORE_ADMIN_PROTOCOL)?;
        let r = req.into_inner();
        match self
            .write_detection_for_ingest(
                r.device_address,
                r.rule_id,
                r.severity,
                r.features_json,
                r.source_types_json,
                r.latency_ns,
                r.fired_at_ns,
                r.state_change_event_id,
                r.source_event_ids,
            )
            .await
        {
            Ok(id) => Ok(Response::new(CreateDetectionResponse {
                id,
                error: String::new(),
            })),
            Err(e) => Ok(Response::new(CreateDetectionResponse {
                id: String::new(),
                error: format!("{:#}", e),
            })),
        }
    }

    async fn create_remediation(
        &self,
        req: Request<CreateRemediationRequest>,
    ) -> Result<Response<CreateRemediationResponse>, Status> {
        self.require_capability(&req, CORE_ADMIN_PROTOCOL)?;
        let r = req.into_inner();
        match self
            .store
            .write_remediation(
                r.detection_id,
                r.action,
                r.status,
                r.detail_json,
                r.attempted_at_ns,
                r.completed_at_ns,
            )
            .await
        {
            Ok(id) => Ok(Response::new(CreateRemediationResponse {
                id,
                error: String::new(),
            })),
            Err(e) => Ok(Response::new(CreateRemediationResponse {
                id: String::new(),
                error: format!("{:#}", e),
            })),
        }
    }

    async fn push_remediation(
        &self,
        req: Request<PushRemediationRequest>,
    ) -> Result<Response<PushRemediationResponse>, Status> {
        self.require_capability(&req, CORE_ADMIN_PROTOCOL)?;
        let r = req.into_inner();
        let target = self
            .registry
            .get_device(&r.target_address)
            .map_err(|e| Status::internal(e.to_string()))?;
        let Some(target) = target else {
            return Ok(Response::new(PushRemediationResponse {
                success: false,
                error: format!("unknown target '{}'", r.target_address),
            }));
        };

        let conn_info = target_conn_info_from_config(&target, &self.credentials).await?;
        let result = gnmi_set(
            &conn_info.address,
            conn_info.username.as_deref(),
            conn_info.password.as_deref(),
            &conn_info.conn_security,
            &r.yang_path,
            &r.json_value,
        )
        .await;
        match result {
            Ok(()) => Ok(Response::new(PushRemediationResponse {
                success: true,
                error: String::new(),
            })),
            Err(e) => Ok(Response::new(PushRemediationResponse {
                success: false,
                error: e.to_string(),
            })),
        }
    }

    // ── CV7 T4-2: Sidecar registry ────────────────────────────────────────────
    // RegisterSidecar / SidecarHeartbeat. See src/sidecar_registry.rs and
    // docs/architecture/sidecars.md.

    async fn register_sidecar(
        &self,
        req: Request<RegisterSidecarRequest>,
    ) -> Result<Response<RegisterSidecarResponse>, Status> {
        self.require_capability(&req, SIDECAR_PROTOCOL)?;
        let r = req.into_inner();
        if r.name.trim().is_empty() {
            return Ok(Response::new(RegisterSidecarResponse {
                sidecar_id: String::new(),
                error: "name is required".into(),
            }));
        }
        if r.kind.trim().is_empty() {
            return Ok(Response::new(RegisterSidecarResponse {
                sidecar_id: String::new(),
                error: "kind is required".into(),
            }));
        }
        let sidecar_id = self
            .sidecar_registry
            .register(
                r.name.clone(),
                r.kind.clone(),
                r.version,
                r.capabilities,
                r.address,
            )
            .await;
        tracing::info!(
            sidecar_id = %sidecar_id,
            name = %r.name,
            kind = %r.kind,
            "sidecar registered"
        );
        Ok(Response::new(RegisterSidecarResponse {
            sidecar_id,
            error: String::new(),
        }))
    }

    async fn sidecar_heartbeat(
        &self,
        req: Request<SidecarHeartbeatRequest>,
    ) -> Result<Response<SidecarHeartbeatResponse>, Status> {
        self.require_capability(&req, SIDECAR_PROTOCOL)?;
        let r = req.into_inner();
        match self
            .sidecar_registry
            .heartbeat(
                &r.sidecar_id,
                r.events_in_total,
                r.detections_out_total,
                r.status_json,
            )
            .await
        {
            Ok(()) => Ok(Response::new(SidecarHeartbeatResponse {
                error: String::new(),
                reregister_required: false,
            })),
            // Unknown sidecar_id — bonsai was likely restarted. Ask the
            // sidecar to re-register rather than treating this as fatal.
            Err(()) => Ok(Response::new(SidecarHeartbeatResponse {
                error: String::new(),
                reregister_required: true,
            })),
        }
    }
}

pub fn managed_device_from_target(target: &TargetConfig) -> ManagedDevice {
    ManagedDevice {
        address: target.address.clone(),
        enabled: Some(target.enabled),
        tls_domain: target.tls_domain.clone().unwrap_or_default(),
        ca_cert: target.ca_cert.clone().unwrap_or_default(),
        vendor: target.vendor.clone().unwrap_or_default(),
        credential_alias: target.credential_alias.clone().unwrap_or_default(),
        username_env: target.username_env.clone().unwrap_or_default(),
        password_env: target.password_env.clone().unwrap_or_default(),
        hostname: target.hostname.clone().unwrap_or_default(),
        role: target.role.clone().unwrap_or_default(),
        site: target.site.clone().unwrap_or_default(),
        collector_id: target.collector_id.clone().unwrap_or_default(),
        selected_paths: target
            .selected_paths
            .iter()
            .cloned()
            .map(selected_path_to_proto)
            .collect(),
        acquisition: target.acquisition.as_str().to_string(),
        security: target
            .security
            .map(|m| m.as_str().to_string())
            .unwrap_or_default(),
        client_cert: target.client_cert.clone().unwrap_or_default(),
        client_key: target.client_key.clone().unwrap_or_default(),
        schema_binding_mode: target
            .schema_binding
            .as_ref()
            .map(|b| b.mode.clone())
            .unwrap_or_default(),
        schema_id: target
            .schema_binding
            .as_ref()
            .map(|b| b.schema_id.clone())
            .unwrap_or_default(),
        snapshot_id: target
            .schema_binding
            .as_ref()
            .map(|b| b.snapshot_id)
            .unwrap_or_default(),
        content_id: target
            .schema_binding
            .as_ref()
            .and_then(|b| b.content_id.clone())
            .unwrap_or_default(),
        datastore: target
            .schema_binding
            .as_ref()
            .and_then(|b| b.datastore.clone())
            .unwrap_or_default(),
        evidence_fingerprint: target
            .schema_binding
            .as_ref()
            .map(|b| b.evidence_fingerprint.clone())
            .unwrap_or_default(),
        plan_id: target
            .schema_binding
            .as_ref()
            .map(|b| b.plan_id.clone())
            .unwrap_or_default(),
        binding_fingerprint: target
            .schema_binding
            .as_ref()
            .map(|b| b.binding_fingerprint.clone())
            .unwrap_or_default(),
        approval_revision: target
            .schema_binding
            .as_ref()
            .map(|b| b.approval_revision)
            .unwrap_or_default(),
        approved_by: target
            .schema_binding
            .as_ref()
            .map(|b| b.approved_by.clone())
            .unwrap_or_default(),
        approved_at_ns: target
            .schema_binding
            .as_ref()
            .map(|b| b.approved_at_ns)
            .unwrap_or_default(),
    }
}

pub fn target_from_managed_device(
    device: Option<ManagedDevice>,
) -> Result<TargetConfig, &'static str> {
    let device = device.ok_or("device is required")?;
    if device.address.trim().is_empty() {
        return Err("device.address is required");
    }

    let schema_binding = schema_binding_from_proto(&device);
    Ok(TargetConfig {
        address: device.address,
        enabled: device.enabled.unwrap_or(true),
        tls_domain: option_string(device.tls_domain),
        ca_cert: option_string(device.ca_cert),
        vendor: option_string(device.vendor),
        credential_alias: option_string(device.credential_alias),
        username_env: option_string(device.username_env),
        password_env: option_string(device.password_env),
        username: None,
        password: None,
        hostname: option_string(device.hostname),
        role: option_string(device.role),
        site: option_string(device.site),
        collector_id: option_string(device.collector_id),
        selected_paths: device
            .selected_paths
            .into_iter()
            .map(selected_path_from_proto)
            .collect(),
        acquisition: match crate::config::AcquisitionMode::parse(&device.acquisition) {
            Some(mode) => mode,
            // Fail closed: an unrecognised intent must not degrade to
            // automatic collection on the collector.
            None if device.acquisition.trim().is_empty() => {
                crate::config::AcquisitionMode::Automatic
            }
            None => return Err("unsupported acquisition mode"),
        },
        security: match crate::config::GnmiSecurityMode::parse(&device.security) {
            Some(mode) => Some(mode),
            // Fail closed: an unrecognised security intent must not
            // degrade to legacy inference on the collector.
            None if device.security.trim().is_empty() => None,
            None => return Err("unsupported security mode"),
        },
        client_cert: option_string(device.client_cert),
        client_key: option_string(device.client_key),
        extra_ips: Vec::new(),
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
        paths: vec![],
        optional: false,
        schema_binding,
    })
}

fn schema_binding_from_lifecycle_event(
    event: &SubscriptionLifecycleEvent,
) -> Option<crate::config::SchemaBindingConfig> {
    let mode = event.schema_binding_mode.trim();
    if mode.is_empty() {
        return None;
    }
    if mode != "schema_bound" {
        return Some(crate::config::SchemaBindingConfig {
            mode: mode.to_string(),
            ..Default::default()
        });
    }
    let valid = !event.schema_id.trim().is_empty()
        && !event.evidence_fingerprint.trim().is_empty()
        && !event.binding_fingerprint.trim().is_empty()
        && !event.schema_binding_plan_id.trim().is_empty()
        && event.approval_revision > 0
        && !event.approved_by.trim().is_empty()
        && event.snapshot_id > 0;
    Some(crate::config::SchemaBindingConfig {
        mode: if valid {
            "schema_bound".to_string()
        } else {
            "schema_bound_invalid".to_string()
        },
        schema_id: event.schema_id.clone(),
        snapshot_id: event.snapshot_id,
        content_id: None,
        datastore: option_string(event.datastore.clone()),
        evidence_fingerprint: event.evidence_fingerprint.clone(),
        plan_id: event.schema_binding_plan_id.clone(),
        binding_fingerprint: event.binding_fingerprint.clone(),
        approval_revision: event.approval_revision,
        collector_id: option_string(event.collector_id.clone()),
        approved_by: event.approved_by.clone(),
        approved_at_ns: 0,
    })
}

/// Exact authority-field comparison between the durable approved binding
/// on the assigned target and the collector's lifecycle echo. Fields that
/// are not part of the wire echo (content_id, approved_at_ns) are not
/// compared; every echoed authority field must match the CURRENT durable
/// approval, and both sides must name the authenticated collector.
fn schema_binding_echo_matches(
    binding: &crate::config::SchemaBindingConfig,
    echo: &crate::config::SchemaBindingConfig,
    collector_id: &str,
) -> bool {
    binding.mode == "schema_bound"
        && echo.mode == "schema_bound"
        && binding.schema_id == echo.schema_id
        && binding.snapshot_id == echo.snapshot_id
        && binding.datastore == echo.datastore
        && binding.evidence_fingerprint == echo.evidence_fingerprint
        && binding.plan_id == echo.plan_id
        && binding.binding_fingerprint == echo.binding_fingerprint
        && binding.approval_revision == echo.approval_revision
        && binding.approved_by == echo.approved_by
        && binding.collector_id.as_deref() == Some(collector_id)
        && echo.collector_id.as_deref() == Some(collector_id)
}

fn schema_binding_from_proto(device: &ManagedDevice) -> Option<crate::config::SchemaBindingConfig> {
    let mode = device.schema_binding_mode.trim();
    if mode.is_empty() {
        return None;
    }
    if mode != "schema_bound" {
        // Any non-empty binding claim that is not the exact approved mode
        // is an invalid binding — never silently treated as unbound.
        return Some(crate::config::SchemaBindingConfig {
            mode: mode.to_string(),
            ..Default::default()
        });
    }
    // Fail closed on a partial binding: every authority field must be
    // present or the collector must not execute the assignment.
    if device.schema_id.trim().is_empty()
        || device.evidence_fingerprint.trim().is_empty()
        || device.plan_id.trim().is_empty()
        || device.binding_fingerprint.trim().is_empty()
        || device.approval_revision == 0
        || device.snapshot_id <= 0
        || device.approved_by.trim().is_empty()
        || device.approved_at_ns <= 0
    {
        return Some(crate::config::SchemaBindingConfig {
            mode: "schema_bound_invalid".to_string(),
            schema_id: device.schema_id.clone(),
            snapshot_id: device.snapshot_id,
            content_id: option_string(device.content_id.clone()),
            datastore: option_string(device.datastore.clone()),
            evidence_fingerprint: device.evidence_fingerprint.clone(),
            plan_id: device.plan_id.clone(),
            binding_fingerprint: device.binding_fingerprint.clone(),
            approval_revision: device.approval_revision,
            collector_id: option_string(device.collector_id.clone()),
            approved_by: device.approved_by.clone(),
            approved_at_ns: device.approved_at_ns,
        });
    }
    Some(crate::config::SchemaBindingConfig {
        mode: "schema_bound".to_string(),
        schema_id: device.schema_id.clone(),
        snapshot_id: device.snapshot_id,
        content_id: option_string(device.content_id.clone()),
        datastore: option_string(device.datastore.clone()),
        evidence_fingerprint: device.evidence_fingerprint.clone(),
        plan_id: device.plan_id.clone(),
        binding_fingerprint: device.binding_fingerprint.clone(),
        approval_revision: device.approval_revision,
        collector_id: option_string(device.collector_id.clone()),
        approved_by: device.approved_by.clone(),
        approved_at_ns: device.approved_at_ns,
    })
}

fn selected_path_to_proto(path: SelectedSubscriptionPath) -> SubscriptionPath {
    SubscriptionPath {
        path: path.path,
        origin: path.origin,
        mode: path.mode,
        sample_interval_ns: path.sample_interval_ns,
        rationale: path.rationale,
        optional: path.optional,
        provenance: path.provenance,
    }
}

fn selected_path_from_proto(path: SubscriptionPath) -> SelectedSubscriptionPath {
    SelectedSubscriptionPath {
        path: path.path,
        origin: path.origin,
        provenance: path.provenance,
        mode: path.mode,
        sample_interval_ns: path.sample_interval_ns,
        rationale: path.rationale,
        optional: path.optional,
    }
}

fn site_to_proto(site: SiteRecord) -> Site {
    Site {
        id: site.id,
        name: site.name,
        parent_id: site.parent_id,
        kind: site.kind,
        lat: site.lat,
        lon: site.lon,
        metadata_json: site.metadata_json,
    }
}

fn site_from_proto(site: Option<Site>) -> anyhow::Result<SiteRecord> {
    let site = site.ok_or_else(|| anyhow::anyhow!("site is required"))?;
    Ok(SiteRecord {
        id: site.id,
        name: site.name,
        parent_id: site.parent_id,
        kind: site.kind,
        lat: site.lat,
        lon: site.lon,
        metadata_json: site.metadata_json,
        environment_id: String::new(),
    })
}

fn capability_evidence_to_proto(
    evidence: crate::yang_schema::applicability::CapabilityEvidence,
) -> pb::CapabilityEvidence {
    pb::CapabilityEvidence {
        observed_at_ns: evidence.observed_at_ns,
        gnmi_version: evidence.gnmi_version,
        supported_encodings: evidence.encodings,
        security_mode: evidence.security_mode,
        models: evidence
            .models
            .into_iter()
            .map(|m| pb::AdvertisedModelData {
                name: m.name,
                organization: m.organization,
                version: m.version,
            })
            .collect(),
        collector_id: evidence.collector_id.unwrap_or_default(),
    }
}

fn discovery_report_to_proto(report: discovery::DiscoveryReport) -> DiscoveryReport {
    DiscoveryReport {
        vendor_detected: report.vendor_detected,
        models_advertised: report.models_advertised,
        gnmi_encoding: report.gnmi_encoding,
        recommended_profiles: report
            .recommended_profiles
            .into_iter()
            .map(|profile| PathProfileMatch {
                profile_name: profile.profile_name,
                paths: profile
                    .paths
                    .into_iter()
                    .map(|path| SubscriptionPath {
                        path: path.path,
                        origin: path.origin,
                        mode: path.mode,
                        sample_interval_ns: path.sample_interval_ns,
                        rationale: path.rationale,
                        optional: path.optional,
                        provenance: String::new(),
                    })
                    .collect(),
                rationale: profile.rationale,
                confidence: profile.confidence,
            })
            .collect(),
        warnings: report.warnings,
        capability_evidence: Some(capability_evidence_to_proto(report.capability_evidence)),
    }
}

async fn target_conn_info_from_config(
    target: &TargetConfig,
    credentials: &CredentialVault,
) -> Result<TargetConnInfo, Status> {
    // Remediation is operational device I/O: legacy-inferred plaintext is
    // readable configuration but not authorized transport (M5.2A).
    let conn_security =
        crate::gnmi_security::resolve_conn_security_for_acquisition(target, Some(credentials))
            .await
            .map_err(|e| Status::failed_precondition(format!("{e:#}")))?;

    let resolved_credentials = resolve_target_credentials(target, credentials)
        .map_err(|e| Status::failed_precondition(format!("{e:#}")))?;
    let (username, password) = match resolved_credentials {
        Some(credentials) => {
            let password = credentials.password_string();
            (Some(credentials.username), Some(password))
        }
        None => (None, None),
    };

    Ok(TargetConnInfo {
        address: target.address.clone(),
        username,
        password,
        conn_security,
    })
}

fn credential_to_proto(credential: CredentialSummary) -> Credential {
    Credential {
        alias: credential.alias,
        created_at_ns: credential.created_at_ns,
        updated_at_ns: credential.updated_at_ns,
        last_used_at_ns: credential.last_used_at_ns,
    }
}

fn resolve_target_credentials(
    target: &TargetConfig,
    credentials: &CredentialVault,
) -> anyhow::Result<Option<ResolvedCredential>> {
    if let Some(alias) = target.credential_alias.as_deref() {
        return credentials
            .resolve(alias, ResolvePurpose::Remediate)
            .map(Some);
    }

    Ok(
        match (target.resolved_username(), target.resolved_password()) {
            (Some(username), Some(password)) => Some(ResolvedCredential {
                username,
                password: zeroize::Zeroizing::new(password),
            }),
            _ => None,
        },
    )
}

fn resolve_request_credentials(
    credentials: &CredentialVault,
    credential_alias: Option<String>,
    username_env: Option<String>,
    password_env: Option<String>,
) -> anyhow::Result<Option<ResolvedCredential>> {
    if let Some(alias) = credential_alias {
        return credentials
            .resolve(&alias, ResolvePurpose::Discover)
            .map(Some);
    }

    let username = username_env
        .as_deref()
        .and_then(|key| std::env::var(key).ok());
    let password = password_env
        .as_deref()
        .and_then(|key| std::env::var(key).ok());
    Ok(match (username, password) {
        (Some(username), Some(password)) => Some(ResolvedCredential {
            username,
            password: zeroize::Zeroizing::new(password),
        }),
        _ => None,
    })
}

fn option_string(value: String) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

// row-to-proto helpers

fn opt_i64_val(v: &Value) -> Option<i64> {
    match v {
        Value::Null(_) => None,
        Value::Int64(n) => Some(*n),
        Value::Int32(n) => Some(i64::from(*n)),
        Value::Int16(n) => Some(i64::from(*n)),
        Value::Int8(n) => Some(i64::from(*n)),
        _ => None,
    }
}

fn interface_from_row(row: &[Value]) -> Interface {
    Interface {
        device_address: str_val(&row[0]),
        name: str_val(&row[1]),
        in_pkts: opt_i64_val(&row[2]),
        out_pkts: opt_i64_val(&row[3]),
        in_octets: opt_i64_val(&row[4]),
        out_octets: opt_i64_val(&row[5]),
        in_errors: opt_i64_val(&row[6]),
        out_errors: opt_i64_val(&row[7]),
        updated_at_ns: ts_val(&row[8]),
        typed_interface_metrics_json: str_val(&row[9]),
    }
}

fn bgp_neighbor_from_row(row: &[Value]) -> BgpNeighbor {
    BgpNeighbor {
        device_address: str_val(&row[0]),
        peer_address: str_val(&row[1]),
        peer_as: i64_val(&row[2]),
        session_state: str_val(&row[3]),
        updated_at_ns: ts_val(&row[4]),
    }
}

fn value_to_json(v: &Value) -> serde_json::Value {
    match v {
        Value::String(s) => serde_json::Value::String(s.clone()),
        Value::Int64(n) => serde_json::json!(*n),
        Value::TimestampNs(dt) => serde_json::json!(dt.unix_timestamp_nanos() as i64),
        _ => serde_json::Value::Null,
    }
}

fn str_val(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        _ => String::new(),
    }
}

fn i64_val(v: &Value) -> i64 {
    match v {
        Value::Int64(n) => *n,
        _ => 0,
    }
}

fn ts_val(v: &Value) -> i64 {
    match v {
        Value::TimestampNs(dt) => dt.unix_timestamp_nanos() as i64,
        _ => 0,
    }
}

#[cfg(test)]
mod schema_binding_tests {
    use super::{pb, schema_binding_echo_matches, schema_binding_from_lifecycle_event};
    use crate::config::SchemaBindingConfig;

    fn binding() -> SchemaBindingConfig {
        SchemaBindingConfig {
            mode: "schema_bound".to_string(),
            schema_id: "a".repeat(64),
            snapshot_id: 7,
            content_id: Some("content-1".to_string()),
            datastore: Some("ietf-datastores:operational".to_string()),
            evidence_fingerprint: "ev-fp".to_string(),
            plan_id: "approved-plan".to_string(),
            binding_fingerprint: "bind-fp".to_string(),
            approval_revision: 2,
            collector_id: Some("c1".to_string()),
            approved_by: "admin".to_string(),
            approved_at_ns: 123,
        }
    }

    fn lifecycle_event() -> pb::SubscriptionLifecycleEvent {
        pb::SubscriptionLifecycleEvent {
            collector_id: "c1".to_string(),
            device_address: "10.0.0.9:57400".to_string(),
            plan_id: "submitted-manifest-plan".to_string(),
            session_id: "sess-1".to_string(),
            state: "submitted".to_string(),
            schema_binding_mode: "schema_bound".to_string(),
            schema_id: "a".repeat(64),
            snapshot_id: 7,
            datastore: "ietf-datastores:operational".to_string(),
            evidence_fingerprint: "ev-fp".to_string(),
            binding_fingerprint: "bind-fp".to_string(),
            approval_revision: 2,
            approved_by: "admin".to_string(),
            schema_binding_plan_id: "approved-plan".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn lifecycle_echo_uses_dedicated_binding_plan_id() {
        let event = lifecycle_event();
        let echo = schema_binding_from_lifecycle_event(&event).expect("echo");
        assert_eq!(echo.mode, "schema_bound");
        assert_eq!(echo.plan_id, "approved-plan");
        assert_ne!(echo.plan_id, event.plan_id);
        assert!(schema_binding_echo_matches(&binding(), &echo, "c1"));
    }

    #[test]
    fn forged_or_partial_echo_fails_closed() {
        let event = lifecycle_event();
        let echo = schema_binding_from_lifecycle_event(&event).expect("echo");
        assert!(!schema_binding_echo_matches(&binding(), &echo, "c2"));

        let mut stale = event.clone();
        stale.approval_revision = 1;
        let echo = schema_binding_from_lifecycle_event(&stale).expect("echo");
        assert!(!schema_binding_echo_matches(&binding(), &echo, "c1"));

        let mut partial = event;
        partial.schema_binding_plan_id.clear();
        let echo = schema_binding_from_lifecycle_event(&partial).expect("echo");
        assert_eq!(echo.mode, "schema_bound_invalid");
        assert!(!schema_binding_echo_matches(&binding(), &echo, "c1"));
    }
}
