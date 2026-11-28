//! Authenticated, inventory-bound IGP shadow evidence collection and query.
//! Device operations are fixed read-only commands over verified SSH. Returned
//! evidence is retained normalized protocol state; it is never raw command
//! output, physical topology or forwarding-plane proof.
use super::{
    AppState,
    auth::{Role, RoutingAccessScope},
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{Extensions, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};

fn operator_allowed(extensions: &Extensions) -> bool {
    extensions
        .get::<Role>()
        .is_some_and(|r| *r >= Role::Operator)
}

fn scope_allows(extensions: &Extensions, target: &crate::config::TargetConfig) -> bool {
    let canonical = crate::enrichment::native_routing::canonical_device_id(target);
    extensions
        .get::<RoutingAccessScope>()
        .and_then(|s| s.speaker.as_ref())
        .is_none_or(|speaker| speaker == &canonical)
}

fn native_cli_scope_allows(extensions: &Extensions, target: &crate::config::TargetConfig) -> bool {
    if !scope_allows(extensions, target) {
        return false;
    }
    let scope = extensions.get::<RoutingAccessScope>();
    let mode = extensions.get::<crate::graph::ownership::OwnershipAccessMode>();
    mode == Some(&crate::graph::ownership::OwnershipAccessMode::AuditOnly)
        || scope.is_none_or(|s| s.tenant_id.is_none() && s.vrf_rd.is_none())
}

type ApiError = (StatusCode, Json<Value>);
type ApiResult = Result<Json<Value>, ApiError>;

fn api_error(status: StatusCode, reason_code: &str, description: &str) -> ApiError {
    (
        status,
        Json(json!({
            "error": reason_code,
            "reason_code": reason_code,
            "description": description,
        })),
    )
}

async fn known_hosts_path(state: &AppState) -> Option<std::path::PathBuf> {
    let configs = state
        .store
        .list_config_items(Some("app_config".into()))
        .await
        .ok()?;
    configs
        .iter()
        .find(|i| i.enabled && i.name == "native_cli_known_hosts")
        .or_else(|| {
            configs
                .iter()
                .find(|i| i.enabled && i.name == "native_bgp_known_hosts")
        })
        .map(|i| std::path::PathBuf::from(i.content_json.trim().trim_matches('"')))
}

fn lookup_target(state: &AppState, address: &str) -> Result<crate::config::TargetConfig, ApiError> {
    let targets = state.registry.list_all_targets().map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "inventory_unavailable",
            "inventory unavailable",
        )
    })?;
    let mut matching = targets
        .into_iter()
        .filter(|t| t.enabled && t.primary_ip() == address);
    let target = matching.next().ok_or_else(|| {
        api_error(
            StatusCode::NOT_FOUND,
            "native_device_not_found",
            "registered native device not found",
        )
    })?;
    if matching.next().is_some() {
        return Err(api_error(
            StatusCode::CONFLICT,
            "ambiguous_inventory_identity",
            "ambiguous inventory exporter identity",
        ));
    }
    Ok(target)
}

const MAX_RETURNED_ADJACENCIES: usize = 2048;
const MAX_RETURNED_LSDB_ENTRIES: usize = 4096;

#[derive(Debug, Default, Deserialize)]
pub struct IgpQueryParams {
    pub protocol: Option<String>,
    pub network_instance: Option<String>,
    pub protocol_instance: Option<String>,
    pub area: Option<String>,
    pub level: Option<u8>,
    pub topology_id: Option<String>,
    #[serde(default)]
    pub include_topology: bool,
}

fn protocol_matches(filter: &Option<String>, protocol: crate::igp::IgpProtocol) -> bool {
    match filter.as_deref() {
        None => true,
        Some("ospf") | Some("ospfv2") => protocol == crate::igp::IgpProtocol::Ospfv2,
        Some("isis") | Some("is-is") => protocol == crate::igp::IgpProtocol::Isis,
        _ => false,
    }
}

fn family_summary_json(summary: &crate::igp::IgpFamilyNormalizationSummary) -> Value {
    serde_json::to_value(summary).unwrap_or_else(|_| json!({"outcome": "encoding_failed"}))
}

/// Authorized read-only IGP evidence query. Selection is device plus optional
/// VRF/network-instance, protocol, protocol-instance and OSPF-area/IS-IS-level.
/// Populations are bounded; truncation is explicit.
pub(super) async fn query(
    State(state): State<AppState>,
    extensions: Extensions,
    Path(address): Path<String>,
    Query(params): Query<IgpQueryParams>,
) -> ApiResult {
    let target = lookup_target(&state, &address)?;
    if !native_cli_scope_allows(&extensions, &target) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "routing_scope_violation",
            "routing scope does not authorize IGP evidence for this canonical device",
        ));
    }
    let identity = crate::enrichment::igp::IgpEvidenceIdentity::query(
        &target,
        crate::enrichment::igp::IGP_FRR_ACQUISITION_PROFILE,
    );
    let observation = crate::enrichment::igp::read_observation(&state.store, &identity)
        .await
        .map_err(|_| {
            api_error(
                StatusCode::NOT_FOUND,
                "igp_evidence_unavailable",
                "no retained IGP evidence for this device; collect registered device state first",
            )
        })?;

    let mut adjacencies: Vec<&crate::igp::IgpAdjacencyEvidence> = Vec::new();
    let mut lsdb_entries: Vec<&crate::igp::LinkStateEvidence> = Vec::new();
    let mut adjacency_truncated = false;
    let mut lsdb_truncated = false;
    for family in observation.families.values() {
        for entry in &family.adjacencies {
            if !protocol_matches(&params.protocol, entry.protocol) {
                continue;
            }
            if params.network_instance.is_some()
                && entry.network_instance != params.network_instance
            {
                continue;
            }
            if params.protocol_instance.is_some()
                && entry.protocol_instance != params.protocol_instance
            {
                continue;
            }
            let adjacency_area = entry
                .ospf
                .as_ref()
                .and_then(|details| details.area_id.clone());
            let adjacency_level = entry.isis.as_ref().and_then(|details| details.level);
            if params.area.is_some() && adjacency_area != params.area {
                continue;
            }
            if params.level.is_some() && adjacency_level != params.level {
                continue;
            }
            if adjacencies.len() >= MAX_RETURNED_ADJACENCIES {
                adjacency_truncated = true;
                continue;
            }
            adjacencies.push(entry);
        }
        for entry in &family.link_state_entries {
            if !protocol_matches(&params.protocol, entry.protocol) {
                continue;
            }
            if params.network_instance.is_some()
                && entry.network_instance != params.network_instance
            {
                continue;
            }
            if params.protocol_instance.is_some()
                && entry.protocol_instance != params.protocol_instance
            {
                continue;
            }
            if params.area.is_some() && entry.area != params.area {
                continue;
            }
            if params.level.is_some() && entry.level != params.level {
                continue;
            }
            if lsdb_entries.len() >= MAX_RETURNED_LSDB_ENTRIES {
                lsdb_truncated = true;
                continue;
            }
            lsdb_entries.push(entry);
        }
    }

    let mut topology_json = Value::Null;
    if params.include_topology {
        if let Some(protocol_filter) = params.protocol.as_deref() {
            let protocol = match protocol_filter {
                "ospf" | "ospfv2" => crate::igp::IgpProtocol::Ospfv2,
                _ => crate::igp::IgpProtocol::Isis,
            };
            if params.area.is_none() && params.level.is_none() {
                return Err(api_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "incomplete_topology_scope",
                    "logical topology derivation requires an explicit OSPF area or IS-IS level selection",
                ));
            }
            // Scope axes not explicitly selected are derived only when every
            // compatible retained advertisement agrees on one value. Divergent
            // scopes are never merged into one logical topology.
            let mut network_instance = params.network_instance.clone();
            let mut protocol_instance = params.protocol_instance.clone();
            for (axis, value) in [
                ("network_instance", &mut network_instance),
                ("protocol_instance", &mut protocol_instance),
            ] {
                if value.is_none() {
                    let mut distinct = lsdb_entries
                        .iter()
                        .map(|entry| {
                            if axis == "network_instance" {
                                entry.network_instance.clone()
                            } else {
                                entry.protocol_instance.clone()
                            }
                        })
                        .collect::<std::collections::BTreeSet<_>>();
                    if distinct.len() == 1 {
                        *value = distinct.pop_first().flatten();
                    } else if distinct.len() > 1 {
                        return Err(api_error(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "ambiguous_topology_scope",
                            "retained advertisements span multiple scopes; select network instance and protocol instance explicitly",
                        ));
                    }
                }
            }
            let scope = crate::igp_topology::LogicalTopologyScope {
                protocol,
                network_namespace: observation.identity.network_namespace.clone(),
                network_instance,
                protocol_instance,
                area: params.area.clone(),
                level: params.level,
                topology_id: params.topology_id.clone(),
            };
            let owned: Vec<crate::igp::LinkStateEvidence> =
                lsdb_entries.iter().map(|e| (*e).clone()).collect();
            let topology = crate::igp_topology::derive_logical_topology(&owned, scope);
            topology_json = serde_json::to_value(&topology)
                .unwrap_or_else(|_| json!({"error": "topology_encoding_failed"}));
        } else {
            return Err(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "incomplete_topology_scope",
                "logical topology derivation requires an explicit protocol selection",
            ));
        }
    }

    let unresolved_adjacency_identities = adjacencies
        .iter()
        .filter(|entry| {
            entry.identity_completeness != crate::igp::IgpIdentityCompleteness::TopologyEligible
        })
        .count();
    let unresolved_lsdb_identities = lsdb_entries
        .iter()
        .filter(|entry| {
            entry.identity_completeness != crate::igp::IgpIdentityCompleteness::TopologyEligible
        })
        .count();

    Ok(Json(json!({
        "device_id": observation.identity.canonical_device_id,
        "network_namespace": observation.identity.network_namespace,
        "acquisition_profile": observation.identity.acquisition_profile,
        "batch_identity": observation.batch_identity,
        "acquisition_started_at_ns": observation.acquisition_started_at_ns,
        "acquisition_completed_at_ns": observation.acquisition_completed_at_ns,
        "software_release": observation.software_release,
        "envelope_sha256": observation.envelope_sha256,
        "families": observation.families.values()
            .map(|family| json!({
                "family": family.family,
                "command": family.command,
                "summary": family_summary_json(&family.summary),
                "retained_adjacencies": family.adjacencies.len(),
                "retained_link_state_entries": family.link_state_entries.len(),
            }))
            .collect::<Vec<_>>(),
        "adjacencies": adjacencies,
        "adjacency_count": adjacencies.len(),
        "adjacency_truncated": adjacency_truncated,
        "link_state_entries": lsdb_entries,
        "link_state_entry_count": lsdb_entries.len(),
        "link_state_entries_truncated": lsdb_truncated,
        "unresolved_adjacency_identities": unresolved_adjacency_identities,
        "unresolved_link_state_identities": unresolved_lsdb_identities,
        "logical_topology": topology_json,
        "diagnostics": observation.diagnostics,
        "missing_analytical_prerequisites": missing_prerequisites(&observation),
        "evidence_boundary": "retained_protocol_evidence_not_physical_topology_not_forwarding_state",
        "authoritative_projection": "none",
    })))
}

fn missing_prerequisites(
    observation: &crate::enrichment::igp::StoredIgpObservation,
) -> Vec<String> {
    let mut missing = Vec::new();
    for (family, snapshot) in &observation.families {
        if snapshot.summary.outcome != "complete" {
            missing.push(format!(
                "{family}:latest outcome {}",
                snapshot.summary.outcome
            ));
        }
        if snapshot.summary.population_coverage
            != crate::semantic_evidence::ScopedPopulationCoverage::Complete
            && !snapshot.summary.scope_absent_or_inactive
        {
            missing.push(format!(
                "{family}:coverage {:?}",
                snapshot.summary.population_coverage
            ));
        }
    }
    if observation.families.is_empty() {
        missing.push("no IGP family evidence retained".into());
    }
    missing
}

pub(super) async fn collect(
    State(state): State<AppState>,
    extensions: Extensions,
    Path(address): Path<String>,
) -> ApiResult {
    if !operator_allowed(&extensions) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "operator_role_required",
            "IGP collection requires an authenticated operator",
        ));
    }
    let target = lookup_target(&state, &address)?;
    if !native_cli_scope_allows(&extensions, &target) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "routing_scope_violation",
            "routing scope does not authorize IGP collection for this canonical device",
        ));
    }
    if target.software_build.as_deref() != Some(crate::nos_features::FRR_1061_STRUCTURED_ARTIFACT) {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_or_unqualified_release",
            "IGP release/build evidence does not satisfy the qualified FRR operational profile",
        ));
    }
    let credentials =
        super::device::resolve_target_credentials_for_discovery(&target, &state.credentials)
            .map_err(|_| {
                api_error(
                    StatusCode::FAILED_DEPENDENCY,
                    "credential_resolution_failed",
                    "native credential resolution failed",
                )
            })?
            .ok_or_else(|| {
                api_error(
                    StatusCode::FAILED_DEPENDENCY,
                    "credentials_unavailable",
                    "native device credentials are unavailable",
                )
            })?;
    let Some(known_hosts) = known_hosts_path(&state).await else {
        return Err(api_error(
            StatusCode::FAILED_DEPENDENCY,
            "host_key_trust_unavailable",
            "pinned SSH host-key configuration is required",
        ));
    };
    let canonical = crate::enrichment::native_routing::canonical_device_id(&target);
    let admission = crate::enrichment::frr_interfaces::try_acquire_capture_admission(&canonical)
        .map_err(|_| {
            api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "native_capture_admission_overloaded",
                "native capture admission limit reached; retry later",
            )
        })?;
    let operation_state = state.clone();
    let operation = tokio::spawn(async move {
        let attempt_started_at_ns = crate::graph::common::now_ns();
        let result = crate::enrichment::igp::collect_normalize_frr_igp(
            &target,
            &credentials,
            Some(known_hosts.as_path()),
            "bonsai-local",
            &admission,
        )
        .await;
        match result {
            Ok(observation) => {
                let id = crate::enrichment::igp::persist_observation(
                    &operation_state.store,
                    &observation,
                )
                .await
                .map_err(|error| {
                    api_error(
                        StatusCode::CONFLICT,
                        "igp_persistence_rejected",
                        &format!("IGP persistence boundary rejected the observation: {error}"),
                    )
                })?;
                Ok(Json(json!({
                    "observation_id": id,
                    "outcome": "success",
                    "device_id": observation.identity.canonical_device_id,
                    "batch_identity": observation.batch_identity,
                    "acquisition_started_at_ns": observation.acquisition_started_at_ns,
                    "acquisition_completed_at_ns": observation.acquisition_completed_at_ns,
                    "families": observation.families.values()
                        .map(|family| json!({
                            "family": family.family,
                            "outcome": family.summary.outcome,
                            "population_coverage": format!("{:?}", family.summary.population_coverage),
                            "retained_adjacencies": family.adjacencies.len(),
                            "retained_link_state_entries": family.link_state_entries.len(),
                        }))
                        .collect::<Vec<_>>(),
                    "authoritative_projection": "none",
                    "evidence_boundary": "retained_protocol_evidence_not_physical_topology_not_forwarding_state",
                })))
            }
            Err(error) => {
                let text = error.to_string();
                let class = if text.contains("shadow dispatch refused") {
                    "unsupported_or_unqualified_release"
                } else if text.contains("deadline") {
                    "capture_deadline"
                } else {
                    "capture_transport_or_interpretation_failed"
                };
                crate::enrichment::igp::record_acquisition_failure(
                    &operation_state.store,
                    &target,
                    attempt_started_at_ns,
                    class,
                    &text,
                )
                .await
                .ok();
                Err(api_error(
                    StatusCode::FAILED_DEPENDENCY,
                    class,
                    "fixed read-only IGP capture or bounded interpretation failed",
                ))
            }
        }
    });
    operation.await.map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "igp_collection_task_failed",
            "IGP collection task failed",
        )
    })?
}
