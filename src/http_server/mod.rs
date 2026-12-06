/// Phase 6 HTTP API + SSE server (Axum).
///
/// Runs on port 3000 alongside the Tonic gRPC server (port 50051).
/// Shares the same Arc<GraphStore> — handlers call GraphStore read methods
/// directly, with zero extra serialization vs the gRPC path.
///
/// Endpoints:
///   GET /api/topology          — devices, LLDP links, BGP sessions, health
///   GET /api/detections        — recent DetectionEvents + Remediations
///   GET /api/trace/:id         — closed-loop trace for one DetectionEvent
///   GET /api/events            — SSE stream of live BonsaiEvents
///   GET / (and assets/*)       — Svelte SPA static files from ui/dist/
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

use axum::{
    Router,
    body::Body,
    http::{Response, StatusCode},
    routing::{any, delete, get, patch, post},
};

use lbug::{Connection, Value};
use serde::{Deserialize, Serialize};
use tower_http::{cors::CorsLayer, services::ServeDir};

use crate::assignment::CollectorManager;
use crate::catalogue::CatalogueState;
use crate::enrichment::SharedEnricherRegistry;
use crate::graph::{DetectionRow, GraphStore, SiteRecord, TraceStep};
use crate::output::traits::SharedAdapterRegistry;
use crate::resource_governor::GovernorHandle;
use crate::{
    change_detection::ChangeDetectionRuntime,
    config::{
        LayeredIngestionConfig, RemediationConfig, SelectedSubscriptionPath, ServiceNowConfig,
        StorageConfig, StreamingConfig,
    },
    credentials::CredentialVault,
    memory_profile,
    registry::ApiRegistry,
    remediation::{SharedRollbackRegistry, SharedTrustStore},
};

pub mod auth;
mod change_capture;
mod ddos;
mod device;
mod eos_interfaces;
mod failure_investigation;
mod frr_interfaces;
mod governance;
mod ha;
mod identity;
mod igp;
mod managed_devices;
mod mcp_routes;
pub mod ml_jobs;
mod native_assessment;
mod native_bgp;
pub(crate) mod nl_query;
mod observability;
mod operational_episodes;
mod outputs;
mod ownership;
pub mod playbooks;
mod remediation;
mod schema;
mod schema_components;
pub mod settings;
mod shun;
mod signal_policy;
mod srlinux_interfaces;
mod temporal_reconciliation;
mod test_endpoints;
mod xrd_interfaces;

use auth::{
    create_api_key_handler, create_user_handler, delete_api_key_handler, delete_user_handler,
    ldap_config_handler, ldap_test_handler, list_api_keys_handler, list_users_handler,
    login_handler, logout_handler, me_handler, rotate_api_key_handler,
};
use ddos::{
    ddos_baselines_handler, ddos_config_handler, ddos_events_handler, ddos_scope_add_handler,
    ddos_scope_list_handler, ddos_scope_patch_handler, ddos_scope_remove_handler,
};
use device::InterfaceDetailJson;
use device::{
    apply_device_selected_paths_handler, device_cmdb_handler, device_config_history_handler,
    device_detail_handler, device_enrichment_conflicts_handler, device_enrichment_handler,
    device_gnmi_readiness_handler, device_optics_handler, device_recommendations_handler,
    device_reparse_handler, device_schema_selection_delete_handler,
    device_schema_selection_get_handler, device_schema_selection_put_handler,
    device_sensors_handler, device_streaming_readiness_handler, device_yang_applicability_handler,
    device_yang_applicability_refresh_handler, device_yang_discovery_jobs_handler,
    enrichment_audit_handler, enrichment_list_handler, enrichment_remove_handler,
    enrichment_run_handler, enrichment_test_handler, enrichment_upsert_handler,
    netbox_import_handler, profiles_handler, save_custom_profile_handler,
    schema_binding_activate_handler, schema_binding_preview_handler, schema_binding_revoke_handler,
    yang_activate_handler, yang_compile_handler, yang_compiled_handler, yang_modules_handler,
    yang_paths_handler, yang_search_handler, yang_sources_handler,
};
use governance::{
    assign_site_environment_handler, assignment_override_handler, assignment_rules_handler,
    assignment_status_handler, collectors_handler, create_environment_handler,
    create_syslog_rule_handler, environments_handler, governance_history_handler,
    governance_pressure_handler, governance_profile_handler, governance_state_handler,
    health_handler, healthz_handler, list_syslog_rules_handler,
    patch_sidecar_rule_parameters_handler, readyz_handler, remove_environment_handler,
    set_assignment_rules_handler, setup_status_handler, sidecar_process_status_handler,
    sidecar_restart_handler, sidecar_rule_analytics_handler, sidecar_rule_parameters_handler,
    sidecar_rule_shadow_firings_handler, sidecar_rule_shadow_mode_handler,
    sidecar_rule_toggle_handler, sidecar_rules_handler, sidecar_start_handler,
    sidecar_status_handler, sidecar_stop_handler, sidecars_handler, update_environment_handler,
};
use ha::{ha_patch_settings_handler, ha_settings_handler, ha_status_handler, restart_handler};
use managed_devices::{
    add_credential_handler, add_managed_device_handler, add_managed_device_with_paths_handler,
    bootstrap_device_handler, bulk_bootstrap_handler, bulk_import_handler,
    bulk_managed_device_action_handler, credentials_handler, device_seed_handler, discover_handler,
    inventory_import_handler, managed_devices_handler, remove_credential_handler,
    remove_impact_handler, remove_managed_device_handler, remove_site_handler,
    resolve_credential_handler, site_summary_handler, sites_handler, test_credential_handler,
    update_credential_handler, upsert_site_handler,
};
use mcp_routes::{openapi_json_handler, resolve_handler, schema_handler, swagger_ui_handler};
use ml_jobs::{
    activate_ml_model_handler, active_ml_model_handler, cancel_ml_job_handler,
    create_ml_export_handler, create_ml_job_handler, create_ml_model_handler,
    delete_ml_schedule_handler, device_config_embedding_handler, devices_unembedded_config_handler,
    events_embeddings_handler, events_unembedded_handler, gnn_attention_handler,
    gnn_inference_results_handler, gnn_results_query_handler, list_dead_letter_handler,
    list_ml_exports_handler, list_ml_jobs_handler, list_ml_models_handler,
    list_ml_schedules_handler, ml_embedding_stats_handler, ml_events_publish_handler,
    ml_events_stream_handler, ml_export_quality_handler, ml_lineage_handler,
    ml_similar_events_handler, ml_syslog_clusters_handler, patch_ml_export_handler,
    patch_ml_job_handler, retry_ml_job_handler, upsert_ml_schedule_handler,
};
use nl_query::{explorer_ask_handler, nl_budget_handler};
use observability::graph_snapshot_handler;
use observability::{
    blast_radius_handler, create_saved_query_handler, daily_check_handler, db_backup_handler,
    db_checkpoint_handler, db_config_stats_handler, db_export_handler, db_list_backups_handler,
    db_purge_handler, db_schema_handler, db_stats_handler, delete_saved_query_handler,
    detections_handler, device_flows_handler, endpoints_handler, events_handler,
    events_history_handler, events_inject_handler, explorer_query_handler, flows_live_handler,
    gnn_calibration_handler, gnn_score_handler, graph_insights_handler, graph_quality_handler,
    incidents_handler, list_embeddings_handler, list_redundancy_groups_handler,
    list_saved_queries_handler, operations_handler, path_handler, readiness_handler,
    test_status_handler, topology_handler, trace_handler, upsert_embeddings_handler,
    weekly_trend_handler,
};
use outputs::{
    adapter_audit_handler, adapter_list_handler, adapter_remove_handler, adapter_test_handler,
    adapter_upsert_handler,
};
use playbooks::{
    create_playbook_handler, delete_playbook_handler, get_playbook_handler,
    list_executions_handler, list_playbooks_handler, playbook_stats_handler,
    record_execution_handler, test_playbook_handler, update_playbook_handler,
};
use remediation::{
    add_override, approvals_approve_handler, approvals_create_handler, approvals_list_handler,
    approvals_reject_handler, approvals_rollback_handler, audit_log_handler,
    change_context_handler, complete_investigation_handler, create_investigation_handler,
    get_investigation_handler, grounded_incident_handler, investigation_accuracy_handler,
    investigation_feedback_handler, list_changes_handler, list_config_items_handler,
    list_investigations_handler, list_overrides, list_tool_calls_handler,
    playbooks_catalog_handler, remediation_verify_handler, remove_override,
    servicenow_aiops_sync_handler, servicenow_change_sync_handler, snow_integration_test_handler,
    trust_graduate_handler, trust_list_handler, upsert_config_item_handler, vault_rekey_handler,
    webhook_change_event_handler,
};
use settings::{
    activate_ai_provider_handler, apply_cert_handler, delete_cert_handler, export_settings_handler,
    get_active_ai_provider_handler, get_ai_config_handler, get_cert_pem_handler,
    get_receiver_status_handler, get_settings_section_handler, get_streaming_settings_handler,
    list_ai_providers_handler, list_applied_certs_handler, list_certs_handler,
    list_settings_handler, mib_upload_handler, patch_settings_section_handler,
    patch_streaming_settings_handler, post_ai_test_handler, reload_patterns_handler,
    remove_ai_provider_handler, test_ai_provider_handler, tsdb_config_handler, tsdb_query_handler,
    upsert_ai_provider_handler, upsert_cert_handler, verify_cert_path_handler,
};
use shun::{
    create_shun_rule_handler, delete_shun_rule_handler, disable_shun_rule_handler,
    list_shun_rules_handler, shun_stats_handler,
};
use signal_policy::{
    delete_signal_policy_handler, list_signal_policies_handler, signal_policy_summary_handler,
    signal_types_handler, upsert_signal_policy_handler,
};
use test_endpoints::{inject_detection_handler, parse_syslog_fixture_handler};

// ── JSON response types ───────────────────────────────────────────────────────

#[derive(Serialize)]
pub(super) struct TopologyResponse {
    #[serde(rename = "_schema_version")]
    schema_version: String,
    devices: Vec<DeviceJson>,
    /// BFD peer-to-peer links (resolved Device→Device). Used by L3 layer view.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    bfd_links: Vec<LinkJson>,
    /// ISIS neighbor-to-neighbor links (resolved Device→Device). Used by L3 layer view.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    isis_links: Vec<LinkJson>,
    links: Vec<LinkJson>,
    host_endpoints: Vec<HostEndpointJson>,
}

/// A HostEndpoint node (server, VM, container endpoint learned via NetBox, LLDP, or NetFlow).
#[derive(Serialize)]
pub(super) struct HostEndpointJson {
    pub id: String,
    pub ip: String,
    pub mac: String,
    pub hostname: String,
    pub kind: String,
    /// Device address of the switch interface this host is connected to (via CONNECTED_TO).
    pub connected_to_device: String,
    pub connected_to_iface: String,
}

#[derive(Serialize)]
pub(super) struct DeviceJson {
    address: String,
    hostname: String,
    vendor: String,
    role: String,
    site: String,
    site_id: String,
    site_path: String,
    health: String, // "healthy" | "warn" | "critical"
    interfaces: Vec<InterfaceDetailJson>,
    bgp: Vec<BgpJson>,
    isis_adjacencies: Vec<IsisAdjJson>,
}

#[derive(Serialize)]
pub(super) struct IsisAdjJson {
    pub system_id: String,
    pub if_name: String,
    pub adjacency_state: String,
    pub source_type: String,
}

#[derive(Serialize)]
pub(super) struct BgpJson {
    peer: String,
    state: String,
    peer_as: i64,
    /// Resolved Device.address of the BGP peer — populated ONLY when the
    /// peer address deterministically resolves to exactly one device.
    /// Empty string when unresolved, ambiguous or conflicting.
    #[serde(skip_serializing_if = "String::is_empty")]
    peer_device: String,
    /// Observation provenance: "gnmi" or "bmp". Empty for legacy rows.
    #[serde(skip_serializing_if = "String::is_empty")]
    source: String,
    /// BN-016-U1 resolution status: resolved | unresolved | ambiguous |
    /// conflict | unavailable (evidence lookup failed — fail closed).
    #[serde(skip_serializing_if = "String::is_empty")]
    resolution: String,
    /// Machine-readable explanation for non-resolved outcomes.
    #[serde(skip_serializing_if = "String::is_empty")]
    reason: String,
}

#[derive(Serialize)]
pub(super) struct LinkJson {
    src_device: String,
    src_iface: String,
    dst_device: String,
    dst_iface: String,
    /// Combined bytes on this link (sum of both interface in_octets + out_octets) — used for
    /// link utilisation heatmap. Null when any contributing counter is unavailable;
    /// unavailable evidence is never exported as zero.
    bytes_total: Option<i64>,
    /// True for MGMT_LINK edges (out-of-band management plane). Hidden by default in the UI.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    is_mgmt: bool,
}

#[derive(Serialize)]
pub(super) struct PathResponse {
    #[serde(rename = "_schema_version")]
    schema_version: String,
    /// Device addresses in hop order, source first.
    hops: Vec<String>,
    /// (src_device, src_iface, dst_device, dst_iface) for each hop's link.
    links: Vec<(String, String, String, String)>,
}

#[derive(Serialize)]
pub(super) struct DetectionsResponse {
    #[serde(rename = "_schema_version")]
    schema_version: String,
    detections: Vec<DetectionRow>,
}

#[derive(Serialize)]
pub(super) struct TraceResponse {
    #[serde(rename = "_schema_version")]
    schema_version: String,
    steps: Vec<TraceStep>,
}

/// One signal in the correlation chain: a StateChangeEvent that triggered the root detection.
#[derive(Serialize, Clone)]
pub(super) struct CorrelationStep {
    pub state_change_event_id: String,
    pub event_type: String,
    pub source_type: String,
    pub device_address: String,
    pub occurred_at_ns: i64,
}

/// Lightweight blast-radius summary attached to each incident.
#[derive(Serialize, Clone)]
pub(super) struct BlastRadiusSummary {
    pub device_count: usize,
    pub app_count: usize,
}

/// Per-device detail for multi-device incidents (D4-4 T6).
#[derive(Serialize, Clone)]
pub(super) struct AffectedDeviceDetail {
    pub address: String,
    pub rules: Vec<String>,
    pub is_root: bool,
    pub detected_at_ns: i64,
}

#[derive(Serialize)]
pub(super) struct IncidentJson {
    id: String,
    root: DetectionRow,
    cascading: Vec<DetectionRow>,
    affected_devices: Vec<String>,
    /// Per-device breakdown for multi-device incidents (D4-4 T6).
    affected_device_details: Vec<AffectedDeviceDetail>,
    severity: String,
    started_at_ns: i64,
    ended_at_ns: i64,
    remediation_status: String,
    /// Deduplicated sorted list of rule_ids that fired in this incident.
    rule_ids: Vec<String>,
    /// Human-readable clubbing rationale: "2 rule types, 3 devices, 5s window".
    co_fire_signature: String,
    /// Number of distinct devices involved.
    device_count: usize,
    /// Total detection event count (root + cascading).
    event_count: usize,
    /// Ordered chain of StateChangeEvents that triggered the root detection.
    correlation_chain: Vec<CorrelationStep>,
    /// Lightweight blast-radius for the root device (reachable devices + apps).
    blast_radius_summary: Option<BlastRadiusSummary>,
    /// D4-4 T2: incident type taxonomy.
    /// Temporal grouping classification; explicitly not a causal diagnosis.
    incident_type: String,
    /// D4-4 T3: human-readable explanation of why events were grouped.
    grouping_rationale: String,
}

#[derive(Serialize)]
pub(super) struct IncidentsResponse {
    #[serde(rename = "_schema_version")]
    schema_version: String,
    incidents: Vec<IncidentJson>,
}

#[derive(Deserialize, Default)]
pub(super) struct IncidentsParams {
    #[serde(default = "default_incident_window")]
    window_secs: u64,
    #[serde(default = "default_incident_limit")]
    limit: u32,
}

pub(super) fn default_incident_window() -> u64 {
    30
}
pub(super) fn default_incident_limit() -> u32 {
    200
}

#[derive(Serialize)]
pub(super) struct ReadinessResponse {
    #[serde(rename = "_schema_version")]
    schema_version: String,
    detection_events: usize,
    state_change_events: usize,
    rule_distribution: HashMap<String, usize>,
    cutoff_iso: String,
    remediation_rows_post_cutoff: usize,
    action_distribution_post_cutoff: HashMap<String, usize>,
    status_distribution_post_cutoff: HashMap<String, usize>,
}

#[derive(Serialize)]
pub(super) struct OperationsResponse {
    #[serde(rename = "_schema_version")]
    schema_version: String,
    detection_events: usize,
    state_change_events: usize,
    remediation_rows_post_cutoff: usize,
    rule_distribution: HashMap<String, usize>,
    action_distribution_post_cutoff: HashMap<String, usize>,
    status_distribution_post_cutoff: HashMap<String, usize>,
    device_count: usize,
    enabled_device_count: usize,
    observed_subscriptions: usize,
    pending_subscriptions: usize,
    silent_subscriptions: usize,
    collectors_connected: usize,
    collectors_total: usize,
    unassigned_devices: usize,
    event_bus_depth: u64,
    event_bus_receivers: u64,
    archive_lag_millis: i64,
    archive_buffer_rows: u64,
    archive_last_flush_millis: u64,
    archive_last_compression_ppm: u64,
    cutoff_iso: String,
    // Memory + disk (T4-6)
    rss_bytes: u64,
    archive_disk_bytes: u64,
    archive_disk_pct: u8,
    graph_disk_bytes: u64,
    graph_disk_pct: u8,
    // Memory health (T1-4)
    memory_budget_bytes: u64,
    memory_rss_pct_of_budget: f64,
    // Counter mode (T1-8 / C-9) — operational visibility of ingest mode
    counter_mode: String,
    counter_window_secs: u64,
    counter_debounce_secs: u64,
}

pub(super) const RSS_BUDGET_BYTES: u64 = 1_610_612_736; // 1.5 GiB
pub(super) const COORDINATOR_QUEUE_BUDGET_PCT: u64 = 75;
pub(super) const API_SCHEMA_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Serialize)]
pub(super) struct BudgetBreach {
    name: &'static str,
    current: f64,
    budget: f64,
    unit: &'static str,
}

#[derive(Serialize)]
pub(super) struct TestStatusResponse {
    ts_unix: u64,
    memory: memory_profile::MemorySnapshot,
    disk: DiskStatusJson,
    budget_breaches: Vec<BudgetBreach>,
    external: serde_json::Value,
    driver_results: serde_json::Value,
}

#[derive(Serialize)]
pub(super) struct DiskStatusJson {
    archive_bytes: u64,
    archive_max_bytes: u64,
    archive_pct: u8,
    graph_bytes: u64,
    graph_max_bytes: u64,
    graph_pct: u8,
}

/// Outbound SSE payload — mirrors BonsaiEvent but serialised as JSON.
#[derive(Serialize)]
pub(super) struct ManagedDevicesResponse {
    devices: Vec<ManagedDeviceJson>,
}

#[derive(Serialize)]
pub(super) struct ManagedDeviceJson {
    address: String,
    enabled: bool,
    collector_id: String,
    tls_domain: String,
    ca_cert: String,
    vendor: String,
    credential_alias: String,
    username_env: String,
    password_env: String,
    hostname: String,
    role: String,
    site: String,
    selected_paths: Vec<SelectedSubscriptionPath>,
    /// The override-resolved effective selection actually assigned to the
    /// collector — distinct from the raw desired `selected_paths`.
    resolved_selected_paths: Vec<SelectedSubscriptionPath>,
    /// Acquisition intent: "automatic" | "explicit" | "disabled".
    acquisition: String,
    /// Explicit transport security intent: "tls_verify" | "mtls" |
    /// "plaintext"; "legacy" when inferred from ca_cert presence.
    security: String,
    /// mTLS client certificate/key references (paths or vault: aliases);
    /// empty unless security="mtls".
    client_cert: String,
    client_key: String,
    /// Validated effective plan state for this device:
    /// "submitted" | "disabled" | "rejected" (with detail), plus the
    /// deterministic plan identity. A saved configuration is NOT evidence
    /// the device accepted the plan — see subscription_statuses.
    acquisition_plan_state: String,
    acquisition_plan_id: String,
    acquisition_plan_detail: String,
    subscription_statuses: Vec<SubscriptionStatusJson>,
    resolution_audit: Vec<String>,
    /// Stable external identity (e.g. "netbox:device:123") for imported
    /// inventory assets; empty for locally registered devices.
    #[serde(skip_serializing_if = "String::is_empty")]
    external_id: String,
    /// True when this is a declared inventory asset whose telemetry
    /// collection has not been configured — NOT an observed device.
    inventory_only: bool,
    /// Inventory-declared metadata (platform / lifecycle status / tenant).
    /// Declared source data only — never Bonsai-observed health.
    #[serde(skip_serializing_if = "String::is_empty")]
    inventory_platform: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    inventory_status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    inventory_tenant: String,
    /// Immutable software artifact/build identity declared by inventory or
    /// the operator; empty when unknown. This is declared qualification
    /// metadata, never device-attested release evidence.
    #[serde(skip_serializing_if = "String::is_empty")]
    software_build: String,
    /// Durable schema-bound approval summary (M6C-2/M6D). Present only
    /// while an approved schema-bound acquisition authority exists on
    /// the device — lets the inventory list distinguish approval-managed
    /// devices from legacy acquisition without a second authority.
    #[serde(skip_serializing_if = "Option::is_none")]
    schema_binding: Option<crate::config::SchemaBindingConfig>,
    /// Device configuration revision (`updated_at_ns`) — the optimistic
    /// concurrency token previews must echo back on activation.
    updated_at_ns: i64,
}

#[derive(Serialize, Clone)]
pub(super) struct SubscriptionStatusJson {
    path: String,
    origin: String,
    mode: String,
    sample_interval_ns: i64,
    status: String,
    first_observed_at_ns: i64,
    last_observed_at_ns: i64,
    updated_at_ns: i64,
}

#[derive(Deserialize)]
pub(super) struct OnboardingDiscoveryRequest {
    address: String,
    #[serde(default)]
    username_env: String,
    #[serde(default)]
    password_env: String,
    #[serde(default)]
    credential_alias: String,
    #[serde(default)]
    ca_cert_path: String,
    #[serde(default)]
    tls_domain: String,
    #[serde(default)]
    role_hint: String,
    #[serde(default)]
    environment_archetype: String,
    /// Transport security for the probe: "tls_verify" | "mtls" |
    /// "plaintext"; absent = legacy inference.
    #[serde(default)]
    security: String,
    #[serde(default)]
    client_cert_path: String,
    #[serde(default)]
    client_key_path: String,
}

#[derive(Deserialize)]
pub(super) struct ManagedDeviceRequest {
    address: String,
    #[serde(default = "default_enabled")]
    enabled: bool,
    #[serde(default)]
    tls_domain: String,
    #[serde(default)]
    ca_cert: String,
    #[serde(default)]
    vendor: String,
    #[serde(default)]
    credential_alias: String,
    #[serde(default)]
    username_env: String,
    #[serde(default)]
    password_env: String,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    role: String,
    /// Optional site claim. Absent/`null` = field omitted (inherit the
    /// stored claim on update); `""` = explicit clear; any other value
    /// is a free-text site name resolved by the graph site sync.
    #[serde(default)]
    site: Option<String>,
    #[serde(default)]
    selected_paths: Vec<SelectedSubscriptionPath>,
    /// Acquisition intent: "automatic" | "explicit" | "disabled".
    /// `None` (absent) = legacy behaviour — preserve the stored intent and
    /// inherit selected_paths when the request omits them. An explicit
    /// value is authoritative: `explicit` + empty selected_paths means
    /// acquisition disabled, never automatic fallback.
    #[serde(default)]
    acquisition: Option<String>,
    /// Transport security intent: "tls_verify" | "mtls" | "plaintext".
    /// `None` (absent) = legacy inference AND inherit the stored intent on
    /// update — an explicit value is authoritative and validated
    /// atomically with the rest of the security fields.
    #[serde(default)]
    security: Option<String>,
    /// mTLS client certificate/key references (path or `vault:` alias).
    /// Only valid with security="mtls"; empty inherits on update.
    #[serde(default)]
    client_cert: String,
    #[serde(default)]
    client_key: String,
    /// Immutable software artifact/build identity used only for exact
    /// artifact-qualified native interpretation. Absent inherits on update;
    /// explicit empty clears; otherwise it is declared metadata, not a
    /// device-attested fact.
    #[serde(default)]
    software_build: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct RemoveManagedDeviceRequest {
    address: String,
}

#[derive(Deserialize)]
pub(super) struct BulkManagedDeviceActionRequest {
    addresses: Vec<String>,
    action: String,
}

#[derive(Serialize)]
pub(super) struct BulkManagedDeviceActionResponse {
    success: bool,
    error: String,
    devices: Vec<ManagedDeviceJson>,
}

#[derive(Serialize)]
pub(super) struct BulkImportResult {
    address: String,
    success: bool,
    error: String,
}

#[derive(Serialize)]
pub(super) struct BulkImportResponse {
    imported: usize,
    failed: usize,
    results: Vec<BulkImportResult>,
}

#[derive(Serialize)]
pub(super) struct RemoveImpactResponse {
    address: String,
    subscription_total: usize,
    subscription_observed: usize,
    subscription_pending: usize,
    trust_marks_total: usize,
    trust_marks_active: usize,
}

#[derive(Serialize)]
pub(super) struct SitesResponse {
    sites: Vec<SiteJson>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct SiteJson {
    #[serde(default)]
    id: String,
    name: String,
    #[serde(default)]
    parent_id: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    lat: f64,
    #[serde(default)]
    lon: f64,
    #[serde(default)]
    metadata_json: String,
    #[serde(default)]
    environment_id: String,
}

#[derive(Serialize)]
pub(super) struct SiteMutationResponse {
    success: bool,
    error: String,
    site: Option<SiteJson>,
}

#[derive(Deserialize)]
pub(super) struct RemoveSiteRequest {
    id: String,
}

#[derive(Serialize)]
pub(super) struct SiteSummaryResponse {
    site: SiteJson,
    child_site_count: usize,
    device_count: usize,
    health: SiteHealthJson,
    subscription_summary: SiteSubscriptionSummaryJson,
    devices: Vec<SiteDeviceJson>,
    recent_detections: Vec<DetectionRow>,
}

#[derive(Serialize, Default)]
pub(super) struct SiteHealthJson {
    healthy: usize,
    warn: usize,
    critical: usize,
}

#[derive(Serialize, Default)]
pub(super) struct SiteSubscriptionSummaryJson {
    observed: usize,
    pending: usize,
    silent: usize,
}

#[derive(Serialize)]
pub(super) struct SiteDeviceJson {
    address: String,
    hostname: String,
    vendor: String,
    role: String,
    collector_id: String,
    health: String,
}

#[derive(Serialize)]
pub(super) struct CredentialsResponse {
    credentials: Vec<CredentialJson>,
    unlocked: bool,
}

#[derive(Serialize)]
pub(super) struct CredentialJson {
    alias: String,
    created_at_ns: i64,
    updated_at_ns: i64,
    last_used_at_ns: i64,
    device_count: usize,
}

#[derive(Deserialize)]
pub(super) struct AddCredentialRequest {
    alias: String,
    username: String,
    password: String,
}

#[derive(Deserialize)]
pub(super) struct RemoveCredentialRequest {
    alias: String,
}

#[derive(Deserialize)]
pub(super) struct TestCredentialRequest {
    alias: String,
    address: String,
    #[serde(default)]
    tls_domain: String,
    #[serde(default)]
    ca_cert_path: String,
    #[serde(default)]
    role_hint: String,
    #[serde(default)]
    security: String,
    #[serde(default)]
    client_cert_path: String,
    #[serde(default)]
    client_key_path: String,
}

#[derive(Serialize)]
pub(super) struct CredentialMutationResponse {
    success: bool,
    error: String,
    credential: Option<CredentialJson>,
}

#[derive(Serialize)]
pub(super) struct MutationResponse {
    success: bool,
    error: String,
    device: Option<ManagedDeviceJson>,
}

#[derive(Serialize)]
pub(super) struct SsePayload {
    device_address: String,
    event_type: String,
    detail_json: String,
    occurred_at_ns: i64,
    state_change_event_id: String,
    source_type: String,
}

// ── Query params ──────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub(super) struct DetectionsParams {
    #[serde(default = "default_limit")]
    limit: u32,
}

#[derive(Deserialize)]
pub(super) struct EventsHistoryParams {
    pub source: Option<String>,
    pub device: Option<String>,
    pub site: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: u32,
}

#[derive(Serialize)]
pub(super) struct EventsHistoryResponse {
    pub events: Vec<EventHistoryItem>,
}

#[derive(Serialize)]
pub(super) struct EventHistoryItem {
    pub id: String,
    pub device_address: String,
    pub event_type: String,
    pub source_type: String,
    pub detail_json: String,
    pub occurred_at_ns: i64,
}

pub(super) fn default_limit() -> u32 {
    50
}

pub(super) fn default_enabled() -> bool {
    true
}

// ── App state ─────────────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<GraphStore>,
    pub registry: Arc<ApiRegistry>,
    pub credentials: Arc<CredentialVault>,
    pub change_detection: Arc<ChangeDetectionRuntime>,
    pub collector_manager: Option<Arc<CollectorManager>>,
    pub catalogue: Arc<RwLock<CatalogueState>>,
    pub catalogue_dir: String,
    pub enricher_registry: SharedEnricherRegistry,
    pub adapter_registry: SharedAdapterRegistry,
    pub trust_store: SharedTrustStore,
    pub rollback_registry: SharedRollbackRegistry,
    pub remediation_config: RemediationConfig,
    pub servicenow_config: ServiceNowConfig,
    pub runtime_dir: String,
    pub archive_path: String,
    pub graph_path: String,
    pub storage_config: StorageConfig,
    pub layered_ingestion: LayeredIngestionConfig,
    pub streaming: StreamingConfig,
    pub signals: crate::config::SignalsConfig,
    pub yang_library_root: String,
    pub yang_cache_root: String,
    pub yang_bundle_key_env: String,
    /// Counter ingest mode for operations visibility (C-9 / T1-8).
    pub counter_mode: String,
    pub counter_window_secs: u64,
    pub counter_debounce_secs: u64,
    /// T4-5: Resource governance handle — None until governor is started (non-core modes).
    pub governor: Option<GovernorHandle>,
    /// CV7 T4-2/T4-4: Sidecar registry. Shared with the gRPC service so both
    /// surfaces see the same data. See `src/sidecar_registry.rs`.
    pub sidecar_registry: Arc<crate::sidecar_registry::SidecarRegistry>,
    pub receiver_supervisor: crate::receiver_supervisor::SharedReceiverSupervisor,
    /// G3: HA coordinator for leader election and config replication
    pub ha_coordinator: Option<Arc<crate::ha_coordinator::HACoordinator>>,
    pub event_bus: std::sync::Arc<crate::event_bus::InProcessBus>,
    /// K3: Static target list for hot-restarting syslog/snmp receivers.
    pub targets: Vec<crate::config::TargetConfig>,
    /// D3-6: AI config for investigation runtime.
    pub ai_config: crate::config::AiConfig,
    /// D3-9: GNN inference config for score thresholding and anomaly detection.
    pub gnn_config: crate::config::GnnConfig,
    /// D4-2: Syslog shunning engine. None if not enabled.
    pub shun_engine: Option<Arc<crate::shun::ShunEngine>>,
    /// D4-7 T3: Hot-reload senders for syslog and SNMP pattern extractors.
    pub syslog_pattern_tx:
        Option<Arc<tokio::sync::watch::Sender<Arc<crate::signals::syslog::SyslogFactExtractor>>>>,
    pub snmp_pattern_tx:
        Option<Arc<tokio::sync::watch::Sender<Arc<crate::signals::snmp::SnmpFactExtractor>>>>,
    /// D4-7 T3: Pattern directories for reload.
    pub syslog_pattern_dir: String,
    pub snmp_oid_pattern_dir: String,
    /// D4-3 T3: LDAP/AD authentication config.
    pub ldap_config: crate::config::LdapConfig,
    /// D4-5 T4: TSDB integration config.
    pub tsdb_config: crate::config::TsdbConfig,
    /// EV1-4 T1: ML event bus for SSE streaming to Python sidecar and BonPy UI.
    pub ml_event_bus: std::sync::Arc<crate::ml_event_bus::MlEventBus>,
    /// Managed sidecar process manager — None when sidecar management is disabled.
    pub sidecar_manager: Option<crate::sidecar_manager::SharedSidecarManager>,
}

impl AppState {
    pub fn new_minimal(store: Arc<GraphStore>) -> Self {
        Self::new_minimal_with_runtime_dir(store, "/tmp")
    }

    /// Isolate registry and vault state when embedding a minimal server.
    pub fn new_minimal_with_runtime_dir(store: Arc<GraphStore>, runtime_dir: &str) -> Self {
        let path = std::path::Path::new(runtime_dir);
        let seed_targets = vec![crate::config::TargetConfig {
            address: "172.100.207.11".to_string(),
            enabled: true,
            hostname: Some("frr1".to_string()),
            vendor: Some("FRRouting".to_string()),
            site: Some("lab".to_string()),
            ..Default::default()
        }];
        let registry = Arc::new(
            ApiRegistry::open(path.join("bonsai_minimal_registry.json"), seed_targets)
                .unwrap_or_else(|_| panic!("failed to open minimal api registry")),
        );
        let credentials = Arc::new(
            CredentialVault::open(path.join("vault"), "BONSAI_VAULT_PASSPHRASE")
                .unwrap_or_else(|_| panic!("failed to open minimal credential vault")),
        );
        let change_detection = Arc::new(ChangeDetectionRuntime::dummy());
        let catalogue = Arc::new(RwLock::new(CatalogueState::default()));
        let enricher_registry = Arc::new(tokio::sync::RwLock::new(
            crate::enrichment::EnricherRegistry::load(path),
        ));
        let adapter_registry = Arc::new(tokio::sync::RwLock::new(
            crate::output::traits::OutputAdapterRegistry::load(path),
        ));
        let trust_store =
            crate::remediation::trust::new_trust_store(path, RemediationConfig::default());
        let rollback_registry = crate::remediation::rollback::new_rollback_registry();
        let receiver_supervisor = crate::receiver_supervisor::new_shared();
        let event_bus = crate::event_bus::InProcessBus::new(1024);
        let ml_event_bus = Arc::new(crate::ml_event_bus::MlEventBus::new());
        let sidecar_registry = Arc::new(crate::sidecar_registry::SidecarRegistry::default());

        Self {
            store,
            registry,
            credentials,
            change_detection,
            collector_manager: None,
            catalogue,
            catalogue_dir: String::new(),
            enricher_registry,
            adapter_registry,
            trust_store,
            rollback_registry,
            remediation_config: RemediationConfig::default(),
            servicenow_config: ServiceNowConfig::default(),
            runtime_dir: runtime_dir.to_string(),
            archive_path: String::new(),
            graph_path: String::new(),
            storage_config: StorageConfig::default(),
            layered_ingestion: LayeredIngestionConfig::default(),
            streaming: StreamingConfig::default(),
            signals: crate::config::SignalsConfig::default(),
            yang_library_root: String::new(),
            yang_cache_root: String::new(),
            yang_bundle_key_env: String::new(),
            counter_mode: String::new(),
            counter_window_secs: 0,
            counter_debounce_secs: 0,
            governor: None,
            sidecar_registry,
            receiver_supervisor,
            ha_coordinator: None,
            event_bus,
            targets: Vec::new(),
            ai_config: crate::config::AiConfig::default(),
            gnn_config: crate::config::GnnConfig::default(),
            shun_engine: None,
            syslog_pattern_tx: None,
            snmp_pattern_tx: None,
            syslog_pattern_dir: String::new(),
            snmp_oid_pattern_dir: String::new(),
            ldap_config: crate::config::LdapConfig::default(),
            tsdb_config: crate::config::TsdbConfig::default(),
            ml_event_bus,
            sidecar_manager: None,
        }
    }
}

impl axum::extract::FromRef<AppState> for Option<Arc<crate::ha_coordinator::HACoordinator>> {
    fn from_ref(state: &AppState) -> Self {
        state.ha_coordinator.clone()
    }
}

// ── Router ────────────────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
pub fn router(
    store: Arc<GraphStore>,
    registry: Arc<ApiRegistry>,
    credentials: Arc<CredentialVault>,
    change_detection: Arc<ChangeDetectionRuntime>,
    collector_manager: Option<Arc<CollectorManager>>,
    catalogue: Arc<RwLock<CatalogueState>>,
    catalogue_dir: String,
    enricher_registry: SharedEnricherRegistry,
    adapter_registry: SharedAdapterRegistry,
    trust_store: SharedTrustStore,
    rollback_registry: SharedRollbackRegistry,
    remediation_config: RemediationConfig,
    servicenow_config: ServiceNowConfig,
    runtime_dir: String,
    archive_path: String,
    graph_path: String,
    storage_config: StorageConfig,
    layered_ingestion: LayeredIngestionConfig,
    streaming: StreamingConfig,
    signals: crate::config::SignalsConfig,
    yang_library_root: String,
    yang_cache_root: String,
    yang_bundle_key_env: String,
    counter_mode: String,
    counter_window_secs: u64,
    counter_debounce_secs: u64,
    governor: Option<GovernorHandle>,
    sidecar_registry: Arc<crate::sidecar_registry::SidecarRegistry>,
    receiver_supervisor: crate::receiver_supervisor::SharedReceiverSupervisor,
    event_bus: std::sync::Arc<crate::event_bus::InProcessBus>,
    ha_coordinator: Option<Arc<crate::ha_coordinator::HACoordinator>>,
    targets: Vec<crate::config::TargetConfig>,
    ai_config: crate::config::AiConfig,
    gnn_config: crate::config::GnnConfig,
    investigation_rx: Option<
        tokio::sync::mpsc::Receiver<crate::write_coordinator::AutoInvestigateRequest>,
    >,
    shun_engine: Option<Arc<crate::shun::ShunEngine>>,
    syslog_pattern_tx: Option<
        Arc<tokio::sync::watch::Sender<Arc<crate::signals::syslog::SyslogFactExtractor>>>,
    >,
    snmp_pattern_tx: Option<
        Arc<tokio::sync::watch::Sender<Arc<crate::signals::snmp::SnmpFactExtractor>>>,
    >,
    syslog_pattern_dir: String,
    snmp_oid_pattern_dir: String,
    ldap_config: crate::config::LdapConfig,
    tsdb_config: crate::config::TsdbConfig,
    ml_event_bus: std::sync::Arc<crate::ml_event_bus::MlEventBus>,
    sidecar_manager: Option<crate::sidecar_manager::SharedSidecarManager>,
) -> Router {
    let state = AppState {
        store,
        registry,
        credentials,
        change_detection,
        collector_manager,
        catalogue,
        catalogue_dir,
        enricher_registry,
        adapter_registry,
        trust_store,
        rollback_registry,
        remediation_config,
        servicenow_config,
        runtime_dir,
        archive_path,
        graph_path,
        storage_config,
        layered_ingestion,
        streaming,
        signals,
        yang_library_root,
        yang_cache_root,
        yang_bundle_key_env,
        counter_mode,
        counter_window_secs,
        counter_debounce_secs,
        governor,
        sidecar_registry,
        receiver_supervisor,
        ha_coordinator,
        event_bus,
        targets,
        ai_config,
        gnn_config,
        shun_engine,
        syslog_pattern_tx,
        snmp_pattern_tx,
        syslog_pattern_dir,
        snmp_oid_pattern_dir,
        ldap_config,
        tsdb_config,
        ml_event_bus,
        sidecar_manager,
    };

    // D3-6 T6: consume auto-investigate requests from the write coordinator.
    // Runs only when auto_investigate_unmatched is enabled and the channel was wired.
    if let Some(mut rx) = investigation_rx {
        let inv_state = state.clone();
        tokio::spawn(async move {
            while let Some(req) = rx.recv().await {
                let store = Arc::clone(&inv_state.store);
                match store
                    .create_investigation(
                        req.detection_id.clone(),
                        req.device_address.clone(),
                        "auto".to_string(),
                    )
                    .await
                {
                    Ok(inv) => {
                        if let Some((ai_cfg, api_key)) =
                            crate::http_server::settings::resolve_active_ai_provider(&inv_state)
                                .await
                        {
                            crate::investigation_runtime::spawn_investigation(
                                inv.id,
                                req.device_address.clone(),
                                Some(req.detection_id),
                                store,
                                inv_state.clone(),
                                ai_cfg,
                                api_key,
                                crate::mcp_server::ToolExecutionContext::for_device(
                                    &req.device_address,
                                ),
                            );
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            rule_id = %req.rule_id,
                            "auto-investigate: create_investigation failed"
                        );
                    }
                }
            }
        });
    }

    router_from_state(state)
}

pub fn router_from_state(state: AppState) -> Router {
    // Serve the Svelte SPA from ui/dist/. Fall back to index.html so
    // client-side routing works (the SPA handles /events and /trace/:id paths).
    let spa = ServeDir::new("ui/dist")
        .not_found_service(tower_http::services::ServeFile::new("ui/dist/index.html"));

    // CV7 T4-5: Bonpy — a separate Svelte SPA for Python/ML/AIOps surfaces,
    // mounted at /bonpy/ on the same Axum process.
    let bonpy_app_assets = ServeDir::new("ui-bonpy/dist-bonpy/_app");

    let auth_store = Arc::clone(&state.store);

    Router::new()
        .merge(observability_routes())
        .merge(device_routes())
        .merge(managed_device_routes())
        .merge(governance_routes())
        .merge(remediation_routes())
        .merge(adapter_and_schema_routes())
        .merge(settings_routes())
        .merge(shun_routes())
        .merge(ddos_routes())
        .merge(signal_policy_routes())
        .merge(ml_routes())
        .merge(ev1_playbook_routes())
        .merge(routing_v1_routes())
        .merge(ownership::routes())
        .merge(identity::routes())
        .route("/api/routing/v1/native-bgp", post(native_bgp::collect))
        .route("/mcp", post(crate::mcp_server::mcp_handler))
        // Static JS/CSS assets for BonPy (SvelteKit puts them under /_app/)
        .nest_service("/bonpy/_app", bonpy_app_assets)
        // SPA shell: all /bonpy page routes return 200 + index.html
        .route("/bonpy", any(bonpy_shell_handler))
        .route("/bonpy/", any(bonpy_shell_handler))
        .route("/bonpy/{*path}", any(bonpy_shell_handler))
        .fallback_service(spa)
        .layer(axum::middleware::from_fn_with_state(
            auth_store,
            auth::auth_middleware,
        ))
        .with_state(state)
        .layer(CorsLayer::permissive())
}

impl axum::extract::FromRef<AppState> for Arc<GraphStore> {
    fn from_ref(state: &AppState) -> Self {
        Arc::clone(&state.store)
    }
}

pub use auth::{
    TlsConnection, hash_password, mint_jwt, mint_jwt_for_source, redact_secrets_in_json,
    verify_jwt, verify_password,
};

/// Build a standalone Bonsai public router mounting `/health` and `/api/routing/v1/*`
/// with full Bonsai JWT/API-key RBAC middleware (`auth::auth_middleware`) backed by `GraphStore`.
pub fn build_public_routing_router(store: Arc<GraphStore>) -> Router {
    let auth_store = Arc::clone(&store);
    Router::new()
        .route(
            "/health",
            get(|| async { axum::Json(serde_json::json!({"status": "ok", "service": "bonsai"})) }),
        )
        .merge(routing_v1_routes())
        .layer(axum::middleware::from_fn_with_state(
            auth_store,
            auth::auth_middleware,
        ))
        .with_state(store)
}

/// Build a Bonsai public web router backed by `AppState::new_minimal(store)`
/// mounting the canonical production router path with `auth::login_handler`,
/// `auth::logout_handler`, `/api/setup/status`, and `/api/routing/v1/*` proxy routes.
pub fn build_public_routing_web_router(store: Arc<GraphStore>) -> Router {
    let state = AppState::new_minimal(store);
    router_from_state(state)
}

fn routing_v1_routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    Arc<GraphStore>: axum::extract::FromRef<S>,
{
    Router::new()
        .route("/api/routing/v1/health", get(routing_v1_proxy_get_handler))
        .route(
            "/api/routing/v1/speakers",
            get(routing_v1_proxy_get_handler),
        )
        .route("/api/routing/v1/peers", get(routing_v1_proxy_get_handler))
        .route("/api/routing/v1/routes", get(routing_v1_proxy_get_handler))
        .route(
            "/api/routing/v1/prefix-history",
            get(routing_v1_proxy_get_handler),
        )
        .route(
            "/api/routing/v1/coverage",
            get(routing_v1_proxy_get_handler),
        )
        .route(
            "/api/routing/v1/evidence-coverage",
            get(routing_v1_proxy_get_handler),
        )
        .route(
            "/api/routing/v1/prefix-journey",
            get(routing_v1_proxy_get_handler),
        )
        .route(
            "/api/routing/v1/peer-timeline",
            get(routing_v1_proxy_get_handler),
        )
        .route(
            "/api/routing/v1/compare-snapshots",
            get(routing_v1_proxy_get_handler),
        )
        .route(
            "/api/routing/v1/explain-prefix",
            get(routing_v1_proxy_get_handler),
        )
        .route(
            "/api/routing/v1/adjudicate-prefix",
            post(routing_v1_proxy_post_handler),
        )
        .route(
            "/api/routing/v1/adjudications",
            get(routing_v1_proxy_get_handler),
        )
        .route("/api/routing/v1/events", get(routing_v1_proxy_get_handler))
        .route(
            "/api/routing/v1/ingest-bmp",
            post(routing_v1_proxy_post_handler),
        )
}

async fn resolve_routing_service_endpoint(
    store: &GraphStore,
) -> Result<(String, Option<String>), String> {
    let (url, token, _) = crate::routing_service::resolve_routing_service_endpoint_config(store)
        .await
        .map_err(|e| format!("routing credential resolution failed: {e:#}"))?;
    Ok((url, token))
}

fn apply_routing_access_scope_to_query(
    raw_query: Option<&str>,
    scope: Option<&auth::RoutingAccessScope>,
) -> Result<Option<String>, String> {
    let Some(scope) = scope else {
        return Ok(raw_query.filter(|q| !q.is_empty()).map(String::from));
    };
    let mut parsed = reqwest::Url::parse("http://scope.invalid/").expect("static URL");
    parsed.set_query(raw_query);
    let mut pairs: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();

    for (key, scoped_val) in [
        ("speaker", scope.speaker.as_deref()),
        ("vrf_rd", scope.vrf_rd.as_deref()),
        ("tenant_id", scope.tenant_id.as_deref()),
    ] {
        if let Some(enforced) = scoped_val {
            for (k, v) in &pairs {
                if k == key && !v.is_empty() && v != enforced {
                    return Err(format!(
                        "Requested {key} '{v}' violates token scope '{enforced}'"
                    ));
                }
            }
            pairs.retain(|(k, _)| k != key);
            pairs.push((key.to_string(), enforced.to_string()));
        }
    }

    if pairs.is_empty() {
        Ok(None)
    } else {
        parsed.set_query(None);
        parsed.query_pairs_mut().extend_pairs(pairs);
        let joined = parsed.query().unwrap_or("").to_string();
        Ok(Some(joined))
    }
}

async fn routing_v1_proxy_get_handler(
    axum::extract::State(store): axum::extract::State<Arc<GraphStore>>,
    extensions: axum::http::Extensions,
    uri: axum::http::Uri,
) -> Response<Body> {
    let ext_scope = extensions.get::<auth::RoutingAccessScope>();
    let effective_query = match apply_routing_access_scope_to_query(uri.query(), ext_scope) {
        Ok(q) => q,
        Err(msg) => {
            return axum::response::IntoResponse::into_response((
                StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({
                    "api_version": crate::routing_service::ROUTING_API_VERSION,
                    "error": "routing_scope_violation",
                    "message": msg,
                })),
            ));
        }
    };

    if let Some(scope) = ext_scope {
        let relaxed = extensions.get::<crate::graph::ownership::OwnershipAccessMode>()
            == Some(&crate::graph::ownership::OwnershipAccessMode::AuditOnly);
        let endpoint = uri.path().rsplit('/').next().unwrap_or("");
        if scope.tenant_id.is_some()
            || (!relaxed
                && scope.speaker.is_none()
                && matches!(
                    endpoint,
                    "evidence-coverage" | "prefix-journey" | "peer-timeline" | "explain-prefix"
                ))
            || ((!relaxed || scope.speaker.is_some())
                && !matches!(
                    endpoint,
                    "peers"
                        | "routes"
                        | "prefix-history"
                        | "events"
                        | "evidence-coverage"
                        | "prefix-journey"
                        | "peer-timeline"
                        | "compare-snapshots"
                        | "explain-prefix"
                ))
        {
            return axum::response::IntoResponse::into_response((
                StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({"error":"routing_scope_violation",
                    "message":"Endpoint cannot establish ownership for this scope"})),
            ));
        }
    }
    let (base_url, token) = match resolve_routing_service_endpoint(&store).await {
        Ok(v) => v,
        Err(e) => return routing_unavailable_response(&e),
    };
    let internal_path = uri
        .path()
        .replacen("/api/routing/v1/", "/internal/routing/v1/", 1);
    let target_url = match effective_query.as_deref() {
        Some(q) if !q.is_empty() => format!("{base_url}{internal_path}?{q}"),
        _ => format!("{base_url}{internal_path}"),
    };

    // SEC-20: never follow redirects on credential-bearing requests — a
    // redirect could carry `x-bonsai-routing-token` to an unauthorized
    // destination. The routing service contract does not use redirects;
    // fail closed instead. All routing-service clients are built through
    // the shared helper so the policy cannot be forgotten.
    let client = match crate::routing_service::routing_service_http_client(
        std::time::Duration::from_secs(3),
    ) {
        Ok(c) => c,
        Err(e) => return routing_unavailable_response(&e.to_string()),
    };

    let mut req = client.get(&target_url);
    if let Some(t) = token {
        req = req.header("x-bonsai-routing-token", t);
    }

    match req.send().await {
        Ok(resp) => {
            let status =
                StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            match resp.json::<serde_json::Value>().await {
                Ok(mut json_val) => {
                    auth::redact_secrets_in_json(&mut json_val);
                    if ext_scope.is_some() {
                        if let Some(obj) = json_val.as_object_mut() {
                            obj.remove("global_completeness_state");
                            if matches!(
                                uri.path().rsplit('/').next(),
                                Some("routes" | "peers" | "prefix-history" | "events")
                            ) {
                                obj.insert(
                                    "completeness_state".into(),
                                    serde_json::json!("unknown"),
                                );
                                obj.insert("completeness_note".into(), serde_json::json!("No aggregate completeness is computed for this scope; consult individual observations."));
                            }
                        }
                    }
                    if uri.path().ends_with("/health") {
                        if let Err(e) =
                            crate::routing_service::project_remote_routing_events_to_graph(
                                &store, 250,
                            )
                            .await
                        {
                            eprintln!("project_remote_routing_events_to_graph ERROR: {e:?}");
                        }
                        let cp = crate::routing_service::load_projection_checkpoint(&store).await;
                        let latest_seq = json_val
                            .get("durable_sequence")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        if let Some(obj) = json_val.as_object_mut() {
                            obj.insert(
                                "graph_checkpoint_sequence".to_string(),
                                serde_json::json!(cp.last_applied_sequence),
                            );
                            obj.insert(
                                "graph_projection_lag".to_string(),
                                serde_json::json!(
                                    latest_seq.saturating_sub(cp.last_applied_sequence)
                                ),
                            );
                        }
                    }
                    axum::response::IntoResponse::into_response((status, axum::Json(json_val)))
                }
                Err(e) => {
                    routing_unavailable_response(&format!("Invalid JSON from routing service: {e}"))
                }
            }
        }
        Err(e) => routing_unavailable_response(&e.to_string()),
    }
}

async fn routing_v1_proxy_post_handler(
    axum::extract::State(store): axum::extract::State<Arc<GraphStore>>,
    extensions: axum::http::Extensions,
    uri: axum::http::Uri,
    axum::Json(mut payload): axum::Json<serde_json::Value>,
) -> Response<Body> {
    let spk_opt = payload.get("speaker").and_then(|v| v.as_str());
    let spk_addr_opt = payload.get("speaker_addr").and_then(|v| v.as_str());
    if let (Some(s1), Some(s2)) = (spk_opt, spk_addr_opt) {
        if s1 != s2 {
            return axum::response::IntoResponse::into_response((
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({
                    "api_version": crate::routing_service::ROUTING_API_VERSION,
                    "error": "conflicting_speaker_aliases",
                    "message": format!("Conflicting speaker aliases: 'speaker' ('{s1}') != 'speaker_addr' ('{s2}')"),
                })),
            ));
        }
    }

    let mut decoded_frame_rd: Option<String> = None;
    if let Some(frame_hex) = payload.get("frame_hex").and_then(|v| v.as_str()) {
        if let Ok(bytes) = hex::decode(frame_hex.trim()) {
            decoded_frame_rd = rbmp_core::bmp::parser::extract_frame_rd(&bytes);
        }
    }

    if let Some(ref frame_rd) = decoded_frame_rd {
        if let Some(declared_vrf) = payload.get("vrf_rd").and_then(|v| v.as_str()) {
            if declared_vrf != frame_rd {
                return axum::response::IntoResponse::into_response((
                    StatusCode::BAD_REQUEST,
                    axum::Json(serde_json::json!({
                        "api_version": crate::routing_service::ROUTING_API_VERSION,
                        "error": "vrf_rd_mismatch",
                        "message": format!("Payload declared vrf_rd '{declared_vrf}' contradicts BMP wire frame RD '{frame_rd}'"),
                    })),
                ));
            }
        }
    }

    if let Some(scope) = extensions.get::<auth::RoutingAccessScope>() {
        if let Some(ref enforced_spk) = scope.speaker {
            if let Some(s) = spk_opt {
                if s != enforced_spk {
                    return axum::response::IntoResponse::into_response((
                        StatusCode::FORBIDDEN,
                        axum::Json(serde_json::json!({
                            "api_version": crate::routing_service::ROUTING_API_VERSION,
                            "error": "routing_scope_violation",
                            "message": format!("Requested speaker '{s}' violates token scope '{enforced_spk}'"),
                        })),
                    ));
                }
            }
            if let Some(s) = spk_addr_opt {
                if s != enforced_spk {
                    return axum::response::IntoResponse::into_response((
                        StatusCode::FORBIDDEN,
                        axum::Json(serde_json::json!({
                            "api_version": crate::routing_service::ROUTING_API_VERSION,
                            "error": "routing_scope_violation",
                            "message": format!("Requested speaker_addr '{s}' violates token scope '{enforced_spk}'"),
                        })),
                    ));
                }
            }
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("speaker".to_string(), serde_json::json!(enforced_spk));
                obj.insert("speaker_addr".to_string(), serde_json::json!(enforced_spk));
            }
        }
        if let Some(ref enforced_vrf) = scope.vrf_rd {
            if let Some(ref frame_rd) = decoded_frame_rd {
                if frame_rd != enforced_vrf {
                    return axum::response::IntoResponse::into_response((
                        StatusCode::FORBIDDEN,
                        axum::Json(serde_json::json!({
                            "api_version": crate::routing_service::ROUTING_API_VERSION,
                            "error": "routing_scope_violation",
                            "message": format!("BMP frame payload RD '{frame_rd}' violates token scope '{enforced_vrf}'"),
                        })),
                    ));
                }
            }
            if let Some(v) = payload.get("vrf_rd").and_then(|val| val.as_str()) {
                if v != enforced_vrf {
                    return axum::response::IntoResponse::into_response((
                        StatusCode::FORBIDDEN,
                        axum::Json(serde_json::json!({
                            "api_version": crate::routing_service::ROUTING_API_VERSION,
                            "error": "routing_scope_violation",
                            "message": format!("Requested vrf_rd '{v}' violates token scope '{enforced_vrf}'"),
                        })),
                    ));
                }
            } else if let Some(obj) = payload.as_object_mut() {
                obj.insert("vrf_rd".to_string(), serde_json::json!(enforced_vrf));
            }
        }
        if let Some(ref enforced_tenant) = scope.tenant_id {
            if let Some(t) = payload.get("tenant_id").and_then(|val| val.as_str()) {
                if t != enforced_tenant {
                    return axum::response::IntoResponse::into_response((
                        StatusCode::FORBIDDEN,
                        axum::Json(serde_json::json!({
                            "api_version": crate::routing_service::ROUTING_API_VERSION,
                            "error": "routing_scope_violation",
                            "message": format!("Requested tenant_id '{t}' violates token scope '{enforced_tenant}'"),
                        })),
                    ));
                }
            } else if let Some(obj) = payload.as_object_mut() {
                obj.insert("tenant_id".to_string(), serde_json::json!(enforced_tenant));
            }
        }
    }

    if let Some(ref frame_rd) = decoded_frame_rd {
        if let Some(obj) = payload.as_object_mut() {
            if !obj.contains_key("vrf_rd") {
                obj.insert("vrf_rd".to_string(), serde_json::json!(frame_rd));
            }
        }
    }

    if let Some(scope) = extensions.get::<auth::RoutingAccessScope>() {
        if scope.tenant_id.is_some() || uri.path().ends_with("/ingest-bmp") {
            return axum::response::IntoResponse::into_response((
                StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({"error":"routing_scope_violation",
                    "message":"Unsupported tenant ownership or exporter-wide ingestion authority"})),
            ));
        }
    }
    let (base_url, token) = match resolve_routing_service_endpoint(&store).await {
        Ok(v) => v,
        Err(e) => return routing_unavailable_response(&e),
    };
    let internal_path = uri
        .path()
        .replacen("/api/routing/v1/", "/internal/routing/v1/", 1);
    let target_url = format!("{base_url}{internal_path}");

    // SEC-20: same no-redirect credential policy as the GET proxy —
    // POST bodies and the routing token must never be replayed to a
    // redirect target.
    let client = match crate::routing_service::routing_service_http_client(
        std::time::Duration::from_secs(3),
    ) {
        Ok(c) => c,
        Err(e) => return routing_unavailable_response(&e.to_string()),
    };

    let mut req = client.post(&target_url).json(&payload);
    if let Some(t) = token {
        req = req.header("x-bonsai-routing-token", t);
    }

    match req.send().await {
        Ok(resp) => {
            let status =
                StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            match resp.json::<serde_json::Value>().await {
                Ok(mut json_val) => {
                    auth::redact_secrets_in_json(&mut json_val);
                    axum::response::IntoResponse::into_response((status, axum::Json(json_val)))
                }
                Err(e) => {
                    routing_unavailable_response(&format!("Invalid JSON from routing service: {e}"))
                }
            }
        }
        Err(e) => routing_unavailable_response(&e.to_string()),
    }
}

fn routing_unavailable_response(reason: &str) -> Response<Body> {
    axum::response::IntoResponse::into_response((
        StatusCode::SERVICE_UNAVAILABLE,
        axum::Json(serde_json::json!({
            "api_version": crate::routing_service::ROUTING_API_VERSION,
            "error": "routing_service_unavailable",
            "completeness_state": "unavailable",
            "message": format!("Private routing service is currently unavailable: {reason}"),
        })),
    ))
}

/// Serve the BonPy SPA shell for any /bonpy/* route that is not a static asset.
/// Returns index.html with HTTP 200 so the SvelteKit client-side router can hydrate.
/// If the build output is missing, returns a plain 503 to avoid silent failures.
async fn bonpy_shell_handler() -> Response<Body> {
    match tokio::fs::read("ui-bonpy/dist-bonpy/index.html").await {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "text/html; charset=utf-8")
            .body(Body::from(bytes))
            .unwrap(),
        Err(_) => Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header("Content-Type", "text/plain")
            .body(Body::from(
                "BonPy UI not built. Run: cd ui-bonpy && npm ci && npm run build",
            ))
            .unwrap(),
    }
}

fn observability_routes() -> Router<AppState> {
    Router::new()
        .route("/api/topology", get(topology_handler))
        .route("/api/path", get(path_handler))
        .route("/api/blast-radius/{address}", get(blast_radius_handler))
        .route("/api/incidents/grouped", get(incidents_handler))
        .route("/api/incidents", get(incidents_handler))
        .route(
            "/api/incidents/{id}/grounded",
            get(grounded_incident_handler),
        )
        .route("/api/detections", get(detections_handler))
        .route("/api/readiness", get(readiness_handler))
        .route("/api/operations", get(operations_handler))
        .route("/api/operations/daily-check", get(daily_check_handler))
        .route("/api/operations/weekly-trend", get(weekly_trend_handler))
        .route(
            "/api/operations/gnn-calibration",
            get(gnn_calibration_handler),
        )
        .route("/api/gnn/score", post(gnn_score_handler))
        .route("/api/trace/{id}", get(trace_handler))
        .route("/api/events", get(events_handler))
        .route("/api/events/history", get(events_history_handler))
        .route("/api/events/inject", post(events_inject_handler))
        .route("/api/graph/insights", get(graph_insights_handler))
        .route("/api/graph/quality", get(graph_quality_handler))
        .route("/api/graph/snapshot", get(graph_snapshot_handler))
        .route("/api/flows/live", get(flows_live_handler))
        .route("/api/devices/{address}/flows", get(device_flows_handler))
        .route("/api/endpoints", get(endpoints_handler))
        .route(
            "/api/redundancy/groups",
            get(list_redundancy_groups_handler),
        )
        .route("/api/explorer/query", post(explorer_query_handler))
        .route(
            "/api/explorer/saved-queries",
            get(list_saved_queries_handler).post(create_saved_query_handler),
        )
        .route(
            "/api/explorer/saved-queries/{id}/delete",
            post(delete_saved_query_handler),
        )
        .route(
            "/api/graph/embeddings/upsert",
            post(upsert_embeddings_handler),
        )
        .route(
            "/api/graph/embeddings/{address}",
            get(list_embeddings_handler),
        )
        .route("/api/db/stats", get(db_stats_handler))
        .route("/api/db/schema", get(db_schema_handler))
        .route("/api/db/purge", delete(db_purge_handler))
        .route("/api/db/checkpoint", post(db_checkpoint_handler))
        .route("/api/db/export", get(db_export_handler))
        .route("/api/db/backup", post(db_backup_handler))
        .route("/api/db/backups", get(db_list_backups_handler))
        .route("/api/db/config-stats", get(db_config_stats_handler))
}

fn ml_routes() -> Router<AppState> {
    Router::new()
        .route("/api/ml/events/stream", get(ml_events_stream_handler))
        .route("/api/ml/events/publish", post(ml_events_publish_handler))
        .route(
            "/api/ml/exports",
            get(list_ml_exports_handler).post(create_ml_export_handler),
        )
        .route("/api/ml/exports/quality", get(ml_export_quality_handler))
        .route("/api/ml/exports/{id}", patch(patch_ml_export_handler))
        .route(
            "/api/ml/models",
            get(list_ml_models_handler).post(create_ml_model_handler),
        )
        .route("/api/ml/models/active", get(active_ml_model_handler))
        .route(
            "/api/ml/models/{id}/activate",
            post(activate_ml_model_handler),
        )
        .route("/api/ml/lineage/{model_id}", get(ml_lineage_handler))
        .route(
            "/api/ml/jobs",
            get(list_ml_jobs_handler).post(create_ml_job_handler),
        )
        .route("/api/ml/jobs/{id}", patch(patch_ml_job_handler))
        .route("/api/ml/jobs/{id}/cancel", post(cancel_ml_job_handler))
        .route("/api/ml/jobs/{id}/retry", post(retry_ml_job_handler))
        .route("/api/ml/jobs/dead-letter", get(list_dead_letter_handler))
        .route(
            "/api/ml/schedules",
            get(list_ml_schedules_handler).post(upsert_ml_schedule_handler),
        )
        .route(
            "/api/ml/schedules/{id}",
            axum::routing::delete(delete_ml_schedule_handler),
        )
        .route("/api/ml/embeddings/stats", get(ml_embedding_stats_handler))
        .route("/api/ml/syslog-clusters", get(ml_syslog_clusters_handler))
        .route(
            "/api/gnn/inference-results",
            post(gnn_inference_results_handler),
        )
        .route("/api/gnn/attention", post(gnn_attention_handler))
        .route("/api/gnn/results", get(gnn_results_query_handler))
        .route("/api/events/unembedded", get(events_unembedded_handler))
        .route("/api/events/embeddings", post(events_embeddings_handler))
        .route(
            "/api/devices/unembedded-config",
            get(devices_unembedded_config_handler),
        )
        .route(
            "/api/devices/{address}/config-embedding",
            post(device_config_embedding_handler),
        )
        .route("/api/ml/similar-events", get(ml_similar_events_handler))
}

fn ev1_playbook_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/playbooks-v2",
            get(list_playbooks_handler).post(create_playbook_handler),
        )
        .route("/api/playbooks-v2/stats", get(playbook_stats_handler))
        .route(
            "/api/playbooks-v2/{id}",
            get(get_playbook_handler)
                .put(update_playbook_handler)
                .delete(delete_playbook_handler),
        )
        .route("/api/playbooks-v2/{id}/test", post(test_playbook_handler))
        .route(
            "/api/playbooks-v2/{id}/executions",
            get(list_executions_handler).post(record_execution_handler),
        )
}

fn device_routes() -> Router<AppState> {
    Router::new()
        .route("/api/yang/modules", get(yang_modules_handler))
        .route("/api/yang/search", get(yang_search_handler))
        .route("/api/yang/sources", get(yang_sources_handler))
        .route("/api/yang/compiled", get(yang_compiled_handler))
        .route("/api/yang/compile", post(yang_compile_handler))
        .route("/api/yang/activate", post(yang_activate_handler))
        .route("/api/yang/paths", get(yang_paths_handler))
        .route("/api/overrides", get(list_overrides).post(add_override))
        .route("/api/overrides/remove", post(remove_override))
        .route("/api/devices/{address}", get(device_detail_handler))
        .route(
            "/api/devices/{address}/enrichment",
            get(device_enrichment_handler),
        )
        .route(
            "/api/devices/{address}/enrichment/conflicts",
            get(device_enrichment_conflicts_handler),
        )
        .route("/api/devices/{address}/cmdb", get(device_cmdb_handler))
        .route(
            "/api/devices/{address}/sensors",
            get(device_sensors_handler),
        )
        .route("/api/devices/{address}/optics", get(device_optics_handler))
        .route(
            "/api/devices/{address}/gnmi-readiness",
            get(device_gnmi_readiness_handler),
        )
        .route(
            "/api/devices/{address}/streaming-readiness",
            get(device_streaming_readiness_handler),
        )
        .route(
            "/api/devices/{address}/recommendations",
            get(device_recommendations_handler),
        )
        .route(
            "/api/devices/{address}/native-interfaces/frr",
            get(frr_interfaces::latest),
        )
        .route(
            "/api/devices/{address}/native-interfaces/frr/collect",
            post(frr_interfaces::collect),
        )
        .route(
            "/api/devices/{address}/native-interfaces/eos-l2",
            get(eos_interfaces::latest),
        )
        .route(
            "/api/devices/{address}/native-interfaces/eos-l2/collect",
            post(eos_interfaces::collect),
        )
        .route(
            "/api/devices/{address}/native-interfaces/xrd-openconfig",
            get(xrd_interfaces::latest),
        )
        .route(
            "/api/devices/{address}/native-interfaces/xrd-openconfig/collect",
            post(xrd_interfaces::collect),
        )
        .route(
            "/api/devices/{address}/native-interfaces/srlinux-native",
            get(srlinux_interfaces::latest),
        )
        .route(
            "/api/devices/{address}/native-interfaces/srlinux-native/collect",
            post(srlinux_interfaces::collect),
        )
        .route(
            "/api/devices/{address}/native-interfaces/assessment",
            get(native_assessment::assessment),
        )
        .route("/api/devices/{address}/igp-evidence/frr", get(igp::query))
        .route(
            "/api/devices/{address}/oi5-reconciliation",
            get(temporal_reconciliation::query),
        )
        .route(
            "/api/devices/{address}/failure-investigations",
            get(failure_investigation::query).post(failure_investigation::create),
        )
        .route(
            "/api/devices/{address}/operational-episodes",
            get(operational_episodes::query),
        )
        .route(
            "/api/devices/{address}/igp-evidence/frr/collect",
            post(igp::collect),
        )
        .route(
            "/api/devices/{address}/selected-paths",
            post(apply_device_selected_paths_handler),
        )
        .route(
            "/api/devices/{address}/profile",
            patch(apply_device_selected_paths_handler),
        )
        .route(
            "/api/devices/{address}/config-history",
            get(device_config_history_handler),
        )
        .route(
            "/api/devices/{address}/yang-applicability",
            get(device_yang_applicability_handler),
        )
        .route(
            "/api/devices/{address}/yang-applicability/refresh",
            post(device_yang_applicability_refresh_handler),
        )
        .route(
            "/api/devices/{address}/yang-discovery/jobs",
            get(device_yang_discovery_jobs_handler),
        )
        .route(
            "/api/devices/{address}/schema-binding/preview",
            post(schema_binding_preview_handler),
        )
        .route(
            "/api/devices/{address}/schema-binding/activate",
            post(schema_binding_activate_handler),
        )
        .route(
            "/api/devices/{address}/schema-binding/revoke",
            post(schema_binding_revoke_handler),
        )
        .route(
            "/api/devices/{address}/schema-selection",
            get(device_schema_selection_get_handler)
                .put(device_schema_selection_put_handler)
                .delete(device_schema_selection_delete_handler),
        )
        .route(
            "/api/devices/{address}/reparse",
            post(device_reparse_handler),
        )
        .route("/api/profiles", get(profiles_handler))
        .route(
            "/api/profiles/save-custom",
            post(save_custom_profile_handler),
        )
        .route(
            "/api/enrichment",
            get(enrichment_list_handler).post(enrichment_upsert_handler),
        )
        .route("/api/enrichment/remove", post(enrichment_remove_handler))
        .route("/api/enrichment/test", post(enrichment_test_handler))
        .route("/api/enrichment/run", post(enrichment_run_handler))
        .route("/api/enrichment/audit", get(enrichment_audit_handler))
        .route("/api/enrichment/netbox/import", post(netbox_import_handler))
        .route("/api/explorer/ask", post(explorer_ask_handler))
        .route("/api/explorer/nl-budget", get(nl_budget_handler))
}

fn managed_device_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/onboarding/devices",
            get(managed_devices_handler).post(add_managed_device_handler),
        )
        .route(
            "/api/onboarding/devices/with_paths",
            post(add_managed_device_with_paths_handler),
        )
        .route(
            "/api/onboarding/devices/remove",
            post(remove_managed_device_handler),
        )
        .route(
            "/api/onboarding/devices/remove-impact",
            post(remove_impact_handler),
        )
        .route(
            "/api/onboarding/devices/bulk",
            post(bulk_managed_device_action_handler),
        )
        .route("/api/onboarding/import", post(bulk_import_handler))
        .route(
            "/api/onboarding/inventory/import",
            post(inventory_import_handler),
        )
        .route("/api/onboarding/discover", post(discover_handler))
        .route("/api/devices/bootstrap", post(bootstrap_device_handler))
        .route("/api/devices/bootstrap/bulk", post(bulk_bootstrap_handler))
        .route("/api/devices/seed", post(device_seed_handler))
        .route("/api/sites", get(sites_handler).post(upsert_site_handler))
        .route("/api/sites/{id}", get(site_summary_handler))
        .route("/api/sites/remove", post(remove_site_handler))
        .route(
            "/api/credentials",
            get(credentials_handler).post(add_credential_handler),
        )
        .route("/api/credentials/update", post(update_credential_handler))
        .route("/api/credentials/remove", post(remove_credential_handler))
        .route("/api/credentials/test", post(test_credential_handler))
        .route(
            "/api/credentials/{alias}/resolve",
            get(resolve_credential_handler),
        )
        .route("/api/vault/rekey", post(vault_rekey_handler))
}

fn governance_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/environments",
            get(environments_handler).post(create_environment_handler),
        )
        .route("/api/environments/update", post(update_environment_handler))
        .route("/api/environments/remove", post(remove_environment_handler))
        .route(
            "/api/environments/assign-site",
            post(assign_site_environment_handler),
        )
        .route("/api/setup/status", get(setup_status_handler))
        .route("/api/collectors", get(collectors_handler))
        .route(
            "/api/assignment/rules",
            get(assignment_rules_handler).post(set_assignment_rules_handler),
        )
        .route("/api/assignment/status", get(assignment_status_handler))
        .route(
            "/api/assignment/override",
            post(assignment_override_handler),
        )
        .route("/api/governance/state", get(governance_state_handler))
        .route("/api/governance/history", get(governance_history_handler))
        .route("/api/governance/profile", post(governance_profile_handler))
        .route("/api/governance/pressure", get(governance_pressure_handler))
}

fn remediation_routes() -> Router<AppState> {
    Router::new()
        .route("/api/playbooks", get(playbooks_catalog_handler))
        .route("/api/audit", get(audit_log_handler))
        .route(
            "/api/approvals",
            get(approvals_list_handler).post(approvals_create_handler),
        )
        .route(
            "/api/approvals/{id}/approve",
            post(approvals_approve_handler),
        )
        .route("/api/approvals/{id}/reject", post(approvals_reject_handler))
        .route(
            "/api/approvals/{id}/rollback",
            post(approvals_rollback_handler),
        )
        .route("/api/trust", get(trust_list_handler))
        .route("/api/trust/graduate", post(trust_graduate_handler))
        .route(
            "/api/integrations/servicenow/test",
            post(snow_integration_test_handler),
        )
        .route(
            "/api/integrations/servicenow/aiops/sync",
            post(servicenow_aiops_sync_handler),
        )
        .route(
            "/api/investigations",
            get(list_investigations_handler).post(create_investigation_handler),
        )
        .route("/api/investigations/{id}", get(get_investigation_handler))
        .route(
            "/api/investigations/{id}/tool-calls",
            get(list_tool_calls_handler),
        )
        .route(
            "/api/investigations/{id}/complete",
            post(complete_investigation_handler),
        )
        .route(
            "/api/investigations/{id}/feedback",
            post(investigation_feedback_handler),
        )
        .route(
            "/api/investigations/accuracy",
            get(investigation_accuracy_handler),
        )
        .route(
            "/api/webhooks/change-event",
            post(webhook_change_event_handler),
        )
        .route("/api/changes", get(list_changes_handler))
        .route(
            "/api/changes/{id}/capture",
            post(change_capture::capture_change_snapshot_handler),
        )
        .route(
            "/api/changes/{id}/snapshots",
            get(change_capture::list_change_snapshots_handler),
        )
        .route(
            "/api/changes/{id}/verify-invariants",
            post(change_capture::verify_change_invariants_handler),
        )
        .route(
            "/api/changes/{id}/invariants",
            get(change_capture::list_change_invariants_handler),
        )
        .route(
            "/api/changes/context/{device_address}",
            get(change_context_handler),
        )
        .route(
            "/api/integrations/servicenow/changes/sync",
            post(servicenow_change_sync_handler),
        )
        // D4-15 T3: Remediation outcome verification
        .route(
            "/api/remediations/{id}/verify",
            post(remediation_verify_handler),
        )
        // D4-7 T1: Config item CRUD
        .route(
            "/api/config-items",
            get(list_config_items_handler).post(upsert_config_item_handler),
        )
}

fn adapter_and_schema_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/adapters",
            get(adapter_list_handler).post(adapter_upsert_handler),
        )
        .route("/api/adapters/remove", post(adapter_remove_handler))
        .route("/api/adapters/test", post(adapter_test_handler))
        .route("/api/adapters/audit", get(adapter_audit_handler))
        .route("/api/schema", get(schema_handler))
        .route("/api/resolve", get(resolve_handler))
        .route("/api/docs", get(swagger_ui_handler))
        .route("/api/openapi.json", get(openapi_json_handler))
        .route("/api/sidecars", get(sidecars_handler))
        .route("/api/sidecar/status", get(sidecar_status_handler))
        .route(
            "/api/sidecar/process-status",
            get(sidecar_process_status_handler),
        )
        .route("/api/sidecar/start", post(sidecar_start_handler))
        .route("/api/sidecar/stop", post(sidecar_stop_handler))
        .route("/api/sidecar/restart", post(sidecar_restart_handler))
        // D4-9 T4: Sidecar rules visibility
        .route("/api/sidecar/rules", get(sidecar_rules_handler))
        .route(
            "/api/sidecar/rules/analytics",
            get(sidecar_rule_analytics_handler),
        )
        .route(
            "/api/sidecar/rules/{rule_id}/toggle",
            post(sidecar_rule_toggle_handler),
        )
        // EV1-7 T2/T3/T6/T7: rule parameters, shadow mode, shadow firings, syslog rules
        .route(
            "/api/sidecar/rules/{rule_id}/parameters",
            get(sidecar_rule_parameters_handler).patch(patch_sidecar_rule_parameters_handler),
        )
        .route(
            "/api/sidecar/rules/{rule_id}/shadow-mode",
            post(sidecar_rule_shadow_mode_handler),
        )
        .route(
            "/api/sidecar/rules/{rule_id}/shadow-firings",
            get(sidecar_rule_shadow_firings_handler),
        )
        .route(
            "/api/syslog-rules",
            get(list_syslog_rules_handler).post(create_syslog_rule_handler),
        )
        // D4-3 T6: Scoped API keys
        .route(
            "/api/auth/apikeys",
            get(list_api_keys_handler).post(create_api_key_handler),
        )
        .route("/api/auth/apikeys/{id}", delete(delete_api_key_handler))
        .route(
            "/api/auth/apikeys/{id}/rotate",
            post(rotate_api_key_handler),
        )
        // D4-3 T2: RBAC — login/logout, user management
        .route("/api/auth/login", post(login_handler))
        .route("/api/auth/logout", post(logout_handler))
        .route("/api/auth/me", get(me_handler))
        .route(
            "/api/auth/users",
            get(list_users_handler).post(create_user_handler),
        )
        .route("/api/auth/users/{id}", delete(delete_user_handler))
        // D4-3 T3: LDAP/AD integration
        .route("/api/auth/ldap/config", get(ldap_config_handler))
        .route("/api/auth/ldap/test", post(ldap_test_handler))
        .route("/health", get(health_handler))
        .route("/healthz", get(healthz_handler))
        .route("/readyz", get(readyz_handler))
        .route("/api/_test/status", get(test_status_handler))
        .route(
            "/api/_test/inject_detection",
            post(inject_detection_handler),
        )
        .route(
            "/api/_test/syslog/parse",
            post(parse_syslog_fixture_handler),
        )
}

fn settings_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/settings/streaming",
            get(get_streaming_settings_handler).patch(patch_streaming_settings_handler),
        )
        .route("/api/receivers/status", get(get_receiver_status_handler))
        .route(
            "/api/settings/receiver-status",
            get(get_receiver_status_handler),
        )
        .route("/api/ai/config", get(get_ai_config_handler))
        .route("/api/ai/test", post(post_ai_test_handler))
        .route(
            "/api/ai/providers",
            get(list_ai_providers_handler).post(upsert_ai_provider_handler),
        )
        .route("/api/ai/providers/remove", post(remove_ai_provider_handler))
        .route("/api/ai/providers/test", post(test_ai_provider_handler))
        .route(
            "/api/ai/providers/activate",
            post(activate_ai_provider_handler),
        )
        .route(
            "/api/ai/providers/active",
            get(get_active_ai_provider_handler),
        )
        .route("/api/ha/status", get(ha_status_handler))
        .route(
            "/api/ha/settings",
            get(ha_settings_handler).patch(ha_patch_settings_handler),
        )
        .route("/api/restart", post(restart_handler))
        .route("/api/config/reload-patterns", post(reload_patterns_handler))
        // D4-1 T4: MIB upload + compile pipeline
        .route("/api/snmp/mibs", post(mib_upload_handler))
        // D4-5 T4: Bidirectional TSDB integration
        .route("/api/tsdb/config", get(tsdb_config_handler))
        .route("/api/tsdb/query", get(tsdb_query_handler))
        // D4-7 T5: Unified config settings API
        .route("/api/settings", get(list_settings_handler))
        .route("/api/settings/export", post(export_settings_handler))
        .route(
            "/api/settings/{section}",
            get(get_settings_section_handler).patch(patch_settings_section_handler),
        )
        // TLS Certificate management
        .route(
            "/api/certs",
            get(list_certs_handler).post(upsert_cert_handler),
        )
        .route("/api/certs/applied", get(list_applied_certs_handler))
        .route("/api/certs/apply", post(apply_cert_handler))
        .route("/api/certs/verify", post(verify_cert_path_handler))
        .route(
            "/api/certs/{name}",
            get(get_cert_pem_handler).delete(delete_cert_handler),
        )
}

fn shun_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/shun/rules",
            get(list_shun_rules_handler).post(create_shun_rule_handler),
        )
        .route(
            "/api/shun/rules/{id}/disable",
            post(disable_shun_rule_handler),
        )
        .route(
            "/api/shun/rules/{id}/delete",
            post(delete_shun_rule_handler),
        )
        .route("/api/shun/stats", get(shun_stats_handler))
}

fn ddos_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/ddos/scope",
            get(ddos_scope_list_handler).post(ddos_scope_add_handler),
        )
        .route(
            "/api/ddos/scope/{address}",
            delete(ddos_scope_remove_handler).patch(ddos_scope_patch_handler),
        )
        .route("/api/ddos/config", get(ddos_config_handler))
        .route("/api/ddos/events", get(ddos_events_handler))
        .route("/api/ddos/baselines", get(ddos_baselines_handler))
}

fn signal_policy_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/signal-policy",
            get(list_signal_policies_handler).post(upsert_signal_policy_handler),
        )
        .route("/api/signal-policy/signals", get(signal_types_handler))
        .route(
            "/api/signal-policy/summary",
            get(signal_policy_summary_handler),
        )
        .route(
            "/api/signal-policy/{id}",
            delete(delete_signal_policy_handler),
        )
}

// ── Handlers ──────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub(super) struct PathParams {
    src: String,
    dst: String,
}

// ─── blast radius ─────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub(super) struct BlastRadiusParams {
    #[serde(default = "default_max_hops")]
    max_hops: usize,
}

pub(super) fn default_max_hops() -> usize {
    2
}

#[derive(Serialize)]
pub(super) struct DailyCheckResponse {
    ts_unix: u64,
    status: String,
    counts: DailyCheckCounts,
    checks: Vec<DailyCheckItem>,
}

#[derive(Serialize)]
pub(super) struct DailyCheckCounts {
    pass: usize,
    fail: usize,
    skip: usize,
    prereq_missing: usize,
}

#[derive(Serialize)]
pub(super) struct DailyCheckItem {
    name: String,
    status: String,
    summary: String,
}

// ── /api/_test/inject_detection ───────────────────────────────────────────────

pub(super) fn default_inject_severity() -> String {
    "info".to_string()
}

pub(super) fn default_syslog_transport() -> String {
    "udp".to_string()
}

pub(super) fn default_syslog_peer_addr() -> String {
    "127.0.0.1:5514".to_string()
}

// ── /api/operations/weekly-trend ─────────────────────────────────────────────

#[derive(Serialize)]
pub(super) struct WeeklyTrendDay {
    date: String,
    status: String,
    pass: u32,
    fail: u32,
    skip: u32,
    prereq_missing: u32,
}

#[derive(Serialize)]
pub(super) struct WeeklyTrendResponse {
    days: Vec<WeeklyTrendDay>,
}

pub(super) fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or_default()
}

pub(crate) fn make_json_timestamps_lossless(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                let exact_identity_key = key.ends_with("_ns")
                    || key == "session_epoch"
                    || key == "source_generation"
                    || key == "execution_generation"
                    || key == "inventory_revision_ns";
                if exact_identity_key {
                    match child {
                        serde_json::Value::Number(number) => {
                            let unsafe_integer = number
                                .as_u64()
                                .is_some_and(|value| value > 9_007_199_254_740_991)
                                || number.as_i64().is_some_and(|value| {
                                    value.unsigned_abs() > 9_007_199_254_740_991
                                });
                            if key.ends_with("_ns") || unsafe_integer {
                                *child = serde_json::Value::String(number.to_string());
                            }
                        }
                        serde_json::Value::Array(items) => {
                            for item in items.iter_mut() {
                                if let serde_json::Value::Number(number) = item {
                                    let unsafe_integer = number
                                        .as_u64()
                                        .is_some_and(|value| value > 9_007_199_254_740_991)
                                        || number.as_i64().is_some_and(|value| {
                                            value.unsigned_abs() > 9_007_199_254_740_991
                                        });
                                    if key.ends_with("_ns") || unsafe_integer {
                                        *item = serde_json::Value::String(number.to_string());
                                    }
                                }
                            }
                        }
                        _ => make_json_timestamps_lossless(child),
                    }
                } else {
                    make_json_timestamps_lossless(child);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                make_json_timestamps_lossless(item);
            }
        }
        _ => {}
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

pub(super) fn compute_health(bgp: &[BgpJson]) -> String {
    if bgp.is_empty() {
        return "healthy".into();
    }
    let established = bgp.iter().filter(|n| n.state == "established").count();
    if established == bgp.len() {
        "healthy".into()
    } else if established > 0 {
        "warn".into()
    } else {
        "critical".into()
    }
}

pub(super) async fn read_subscription_statuses(
    db: Arc<lbug::Database>,
) -> Result<HashMap<String, Vec<SubscriptionStatusJson>>, (StatusCode, String)> {
    tokio::task::spawn_blocking(move || {
        let conn = Connection::new(&db).map_err(|e| e.to_string())?;
        let rows = conn
            .query(
                "MATCH (s:SubscriptionStatus) \
                 RETURN s.device_address, s.path, s.origin, s.mode, s.sample_interval_ns, \
                        s.status, s.first_observed_at, s.last_observed_at, s.updated_at \
                 ORDER BY s.device_address, s.path",
            )
            .map_err(|e| e.to_string())?;

        let mut by_device: HashMap<String, Vec<SubscriptionStatusJson>> = HashMap::new();
        for row in rows {
            by_device
                .entry(read_str(&row[0]))
                .or_default()
                .push(SubscriptionStatusJson {
                    path: read_str(&row[1]),
                    origin: read_str(&row[2]),
                    mode: read_str(&row[3]),
                    sample_interval_ns: read_i64(&row[4]),
                    status: read_str(&row[5]),
                    first_observed_at_ns: read_ts_ns(&row[6]),
                    last_observed_at_ns: read_ts_ns(&row[7]),
                    updated_at_ns: read_ts_ns(&row[8]),
                });
        }

        Ok::<_, String>(by_device)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))
}

pub(super) async fn read_device_vendors(
    db: Arc<lbug::Database>,
) -> Result<HashMap<String, String>, (StatusCode, String)> {
    tokio::task::spawn_blocking(move || {
        let conn = Connection::new(&db).map_err(|e| e.to_string())?;
        let rows = conn
            .query("MATCH (d:Device) WHERE d.vendor <> '' RETURN d.address, d.vendor")
            .map_err(|e| e.to_string())?;
        let mut map: HashMap<String, String> = HashMap::new();
        for row in rows {
            let addr = read_str(&row[0]);
            let vendor = read_str(&row[1]);
            if !addr.is_empty() && !vendor.is_empty() {
                map.insert(addr, vendor);
            }
        }
        Ok::<_, String>(map)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))
}

pub(super) async fn read_trust_mark_impact(
    db: Arc<lbug::Database>,
    address: String,
) -> Result<(usize, usize), (StatusCode, String)> {
    tokio::task::spawn_blocking(move || {
        let conn = Connection::new(&db).map_err(|e| e.to_string())?;
        let mut stmt = conn
            .prepare(
                "MATCH (m:RemediationTrustMark)-[:TRUST_MARKS]->(r:Remediation)-[:RESOLVES]->(e:DetectionEvent) \
                 WHERE e.device_address = $addr \
                 RETURN m.trustworthy",
            )
            .map_err(|e| e.to_string())?;
        let rows = conn
            .execute(&mut stmt, vec![("addr", Value::String(address))])
            .map_err(|e| e.to_string())?;

        let mut total = 0usize;
        let mut active = 0usize;
        for row in rows {
            total += 1;
            if read_i64(&row[0]) == 1 {
                active += 1;
            }
        }
        Ok::<_, String>((total, active))
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))
}

pub(super) fn option_string(value: String) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub(super) fn build_site_path_by_id(sites: &[SiteRecord]) -> HashMap<String, String> {
    let by_id: HashMap<&str, &SiteRecord> =
        sites.iter().map(|site| (site.id.as_str(), site)).collect();
    let mut path_by_id = HashMap::new();

    for site in sites {
        let mut names = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut current_id = site.id.as_str();
        let mut depth = 0;

        while depth < 16 && seen.insert(current_id.to_string()) {
            let Some(current) = by_id.get(current_id) else {
                break;
            };
            names.push(current.name.clone());
            if current.parent_id.is_empty() {
                break;
            }
            current_id = current.parent_id.as_str();
            depth += 1;
        }

        names.reverse();
        path_by_id.insert(site.id.clone(), names.join(" / "));
    }

    path_by_id
}

pub(super) fn resolve_site_metadata(
    site: &str,
    site_id_by_name: &HashMap<String, String>,
    site_path_by_id: &HashMap<String, String>,
) -> (String, String) {
    let site = site.trim();
    if site.is_empty() {
        return (String::new(), String::new());
    }

    let site_id = if site_path_by_id.contains_key(site) {
        site.to_string()
    } else {
        site_id_by_name.get(site).cloned().unwrap_or_default()
    };
    if site_id.is_empty() {
        return (String::new(), String::new());
    }

    let site_path = site_path_by_id.get(&site_id).cloned().unwrap_or_default();
    (site_id, site_path)
}

pub(super) fn read_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        _ => String::new(),
    }
}

pub(super) fn read_i64(v: &Value) -> i64 {
    match v {
        Value::Int64(n) => *n,
        _ => 0,
    }
}

pub(super) fn read_opt_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Null(_) => None,
        Value::Int64(n) => Some(*n),
        Value::Int32(n) => Some(i64::from(*n)),
        Value::Int16(n) => Some(i64::from(*n)),
        Value::Int8(n) => Some(i64::from(*n)),
        _ => None,
    }
}

pub(super) fn read_ts_ns(v: &Value) -> i64 {
    match v {
        Value::TimestampNs(dt) => dt.unix_timestamp_nanos() as i64,
        _ => 0,
    }
}

// ── Device detail endpoint ────────────────────────────────────────────────────

// ── Device enrichment endpoint ────────────────────────────────────────────────

// ── Incidents endpoint ────────────────────────────────────────────────────────

// ── Assignment rule endpoints ─────────────────────────────────────────────────

// ── Device detail types ───────────────────────────────────────────────────────

// ── Assignment types ──────────────────────────────────────────────────────────

// ── Environment handlers ──────────────────────────────────────────────────────

// ── Profiles ──────────────────────────────────────────────────────────────────

// ── Enrichment handlers ───────────────────────────────────────────────────────

// ── Human-in-the-loop remediation approvals (Sprint 4) ───────────────────────

pub(super) fn default_proposal_status() -> String {
    "pending".to_string()
}

pub(super) fn default_verify_wait_secs() -> u64 {
    30
}

// ── ServiceNow integration test endpoint (T2-1) ───────────────────────────────

// ── Output adapter management API (T6-6) ─────────────────────────────────────

// ─── graph insights (T1-4) ───────────────────────────────────────────────────

// ─── explorer (T1-5) ─────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub(super) struct ExplorerQueryBody {
    cypher: String,
    /// If set, record last_run_at and row count on this saved-query id.
    saved_query_id: Option<String>,
}

// ─── saved queries CRUD (T1-6) ───────────────────────────────────────────────

#[derive(Deserialize)]
pub(super) struct CreateSavedQueryBody {
    name: String,
    #[serde(default)]
    description: String,
    cypher: String,
}

// ── embedding handlers (T2-1) ─────────────────────────────────────────────────

#[derive(Deserialize)]
pub(super) struct UpsertEmbeddingsBody {
    records: Vec<crate::graph::EmbeddingRecord>,
}

#[derive(Serialize)]
pub(super) struct EmbeddingsResponse {
    embeddings: Vec<crate::graph::EmbeddingRecord>,
}

// ── investigation handlers (T3-1 / T3-2) ─────────────────────────────────────

pub(super) fn default_trigger() -> String {
    "operator".into()
}

// ── T4-5 — Governance state endpoint ─────────────────────────────────────────

// ── T5-2 — Grounded incident response ────────────────────────────────────────

// ── T5-3 — Self-describing OpenAPI schema endpoint ───────────────────────────

// ── CV7 T4-4: GET /api/sidecars ───────────────────────────────────────────────
// Surfaces the in-memory sidecar registry as JSON. Consumed by the bonpy UI
// and ops scripts. See `src/sidecar_registry.rs` and `docs/architecture/sidecars.md`.

// ── CV7 T4-6: GET /health ─────────────────────────────────────────────────────
// Returns 200 + JSON `{ "status": "ok" }` by default. When a required sidecar
// is missing past the startup grace window, returns 503 + `{ "status":
// "degraded", "missing_required_sidecars": [...] }`. This is the operational
// "loud" surface that prevents the CV6-era "Detections: 0" silent gap.

#[cfg(test)]
mod tests {
    use super::schema::openapi_schema;

    #[test]
    fn openapi_schema_uses_envelope_shapes_for_primary_responses() {
        let spec = openapi_schema();
        let detections_ref = &spec["paths"]["/api/detections"]["get"]["responses"]["200"]["content"]
            ["application/json"]["schema"]["$ref"];
        assert_eq!(
            detections_ref.as_str(),
            Some("#/components/schemas/DetectionsResponse")
        );

        let topology_ref = &spec["paths"]["/api/topology"]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["$ref"];
        assert_eq!(
            topology_ref.as_str(),
            Some("#/components/schemas/TopologyResponse")
        );
    }

    #[test]
    fn openapi_schema_includes_examples_and_schema_version_fields() {
        let spec = openapi_schema();
        assert!(
            spec["paths"]["/api/operations"]["get"]["responses"]["200"]["content"]
                ["application/json"]["example"]
                .is_object()
        );
        assert!(
            spec["components"]["schemas"]["OperationsResponse"]["properties"]["_schema_version"]
                .is_object()
        );
        assert!(
            spec["components"]["schemas"]["DetectionsResponse"]["properties"]["_schema_version"]
                .is_object()
        );
        assert_eq!(
            spec["paths"]["/api/profiles"]["get"]["responses"]["200"]["content"]
                ["application/json"]["schema"]["$ref"]
                .as_str(),
            Some("#/components/schemas/ProfilesResponse")
        );
        assert_eq!(
            spec["paths"]["/api/setup/status"]["get"]["responses"]["200"]["content"]
                ["application/json"]["schema"]["$ref"]
                .as_str(),
            Some("#/components/schemas/SetupStatusResponse")
        );
    }
}
