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
    http::{Extensions, StatusCode, header},
    response::Response,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;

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

pub(crate) fn native_cli_scope_allows(
    extensions: &Extensions,
    target: &crate::config::TargetConfig,
) -> bool {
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

pub(crate) fn api_error(status: StatusCode, reason_code: &str, description: &str) -> ApiError {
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

pub(crate) fn lookup_target(
    state: &AppState,
    address: &str,
) -> Result<crate::config::TargetConfig, ApiError> {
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
const MAX_IGP_RESPONSE_BYTES: usize = 12 * 1024 * 1024;
/// CSPF and SR resolution are CPU-bound analytical work inside `spawn_blocking`.
/// Bound concurrent admissions independently of client connection lifetime;
/// blocking tasks are not cancellable once spawned.
const MAX_IGP_ANALYSIS_INFLIGHT: usize = 2;

lazy_static::lazy_static! {
    static ref IGP_ANALYSIS_PERMITS: std::sync::Arc<tokio::sync::Semaphore> =
        std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_IGP_ANALYSIS_INFLIGHT));
}

fn try_acquire_analysis_permit() -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
    match IGP_ANALYSIS_PERMITS.clone().try_acquire_owned() {
        Ok(permit) => Ok(permit),
        Err(tokio::sync::TryAcquireError::NoPermits) => Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "igp_analysis_capacity_exhausted",
            "bounded IGP CSPF/SR analysis capacity is exhausted; the request is rejected rather than queued without bound",
        )),
        Err(tokio::sync::TryAcquireError::Closed) => Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "igp_analysis_admission_unavailable",
            "bounded IGP analysis admission control is unavailable",
        )),
    }
}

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
    pub analysis_mode: Option<String>,
    pub as_of_ns: Option<i64>,
    pub spf_source_vertex_id: Option<String>,
    pub spf_destination_vertex_id: Option<String>,
    #[serde(default)]
    pub include_sr_label_resolution: bool,
    pub cspf_source_vertex_id: Option<String>,
    pub cspf_destination_vertex_id: Option<String>,
    pub cspf_metric_selection: Option<String>,
    pub cspf_minimum_unreserved_bandwidth_bytes_per_second: Option<f64>,
    pub cspf_bandwidth_priority: Option<u8>,
    pub cspf_per_link_maximum_advertised_average_delay_microseconds: Option<u64>,
    /// Rejected legacy draft selector retained only so it cannot be silently
    /// ignored or misread as an end-to-end delay budget.
    pub cspf_maximum_average_delay_microseconds: Option<u64>,
    pub cspf_require_all_affinity_bits: Option<String>,
    pub cspf_require_any_affinity_bits: Option<String>,
    pub cspf_exclude_any_affinity_bits: Option<String>,
    pub cspf_unknown_evidence_policy: Option<String>,
}

fn protocol_matches(filter: &Option<String>, protocol: crate::igp::IgpProtocol) -> bool {
    match filter.as_deref() {
        None => true,
        Some("ospf") | Some("ospfv2") => protocol == crate::igp::IgpProtocol::Ospfv2,
        Some("ospfv3") | Some("ospf6") => protocol == crate::igp::IgpProtocol::Ospfv3,
        Some("isis") | Some("is-is") => protocol == crate::igp::IgpProtocol::Isis,
        _ => false,
    }
}

fn parse_cspf_affinity_bits(name: &str, value: Option<&str>) -> Result<BTreeSet<u32>, ApiError> {
    let mut bits = BTreeSet::new();
    let Some(value) = value else {
        return Ok(bits);
    };
    if value.len() > 1024 || value.chars().any(|c| c.is_control()) {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_cspf_constraint_selection",
            &format!("{name} is control-bearing or excessively long"),
        ));
    }
    for item in value.split(',') {
        if item.is_empty() || item.len() > 10 || !item.chars().all(|c| c.is_ascii_digit()) {
            return Err(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_cspf_constraint_selection",
                &format!("{name} must be a comma-separated list of decimal affinity bit positions"),
            ));
        }
        let bit = item.parse::<u32>().map_err(|_| {
            api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_cspf_constraint_selection",
                &format!("{name} contains an invalid affinity bit position"),
            )
        })?;
        if bit > crate::igp_cspf::MAX_CSPF_AFFINITY_BIT_POSITION {
            return Err(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_cspf_constraint_selection",
                &format!(
                    "{name} bit positions must be in the retained evidence range 0..={}",
                    crate::igp_cspf::MAX_CSPF_AFFINITY_BIT_POSITION
                ),
            ));
        }
        bits.insert(bit);
    }
    if bits.len() > crate::igp_cspf::MAX_CSPF_AFFINITY_BITS_PER_CONSTRAINT {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_cspf_constraint_selection",
            &format!("{name} exceeds the bounded affinity constraint population"),
        ));
    }
    Ok(bits)
}

fn cspf_requested(params: &IgpQueryParams) -> bool {
    params.cspf_source_vertex_id.is_some()
        || params.cspf_destination_vertex_id.is_some()
        || params.cspf_metric_selection.is_some()
        || params
            .cspf_minimum_unreserved_bandwidth_bytes_per_second
            .is_some()
        || params.cspf_bandwidth_priority.is_some()
        || params
            .cspf_per_link_maximum_advertised_average_delay_microseconds
            .is_some()
        || params.cspf_require_all_affinity_bits.is_some()
        || params.cspf_require_any_affinity_bits.is_some()
        || params.cspf_exclude_any_affinity_bits.is_some()
        || params.cspf_unknown_evidence_policy.is_some()
}

fn build_cspf_selection(
    params: &IgpQueryParams,
) -> Result<Option<(String, String, crate::igp_cspf::LogicalCspfConstraints)>, ApiError> {
    if !cspf_requested(params) {
        return Ok(None);
    }
    let (Some(source), Some(destination)) = (
        params.cspf_source_vertex_id.clone(),
        params.cspf_destination_vertex_id.clone(),
    ) else {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "incomplete_cspf_selection",
            "CSPF calculation requires both source and destination scoped logical vertex identifiers",
        ));
    };
    if !params.include_topology {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "incomplete_cspf_selection",
            "CSPF calculation requires include_topology=true so the scoped logical topology contract is explicit",
        ));
    }
    for (name, value) in [
        ("cspf_source_vertex_id", Some(source.as_str())),
        ("cspf_destination_vertex_id", Some(destination.as_str())),
    ] {
        if value.is_some_and(|value| {
            value.trim().is_empty() || value.len() > 256 || value.chars().any(|c| c.is_control())
        }) {
            return Err(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_cspf_vertex_selector",
                &format!("{name} is missing, control-bearing or excessively long"),
            ));
        }
    }
    let metric_selection = match params.cspf_metric_selection.as_deref() {
        Some("igp_metric") => crate::igp_cspf::CspfMetricSelection::IgpMetric,
        Some("te_metric") => crate::igp_cspf::CspfMetricSelection::TeMetric,
        Some("average_delay_microseconds") => {
            crate::igp_cspf::CspfMetricSelection::AverageDelayMicroseconds
        }
        _ => {
            return Err(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_cspf_metric_selection",
                "CSPF requires explicit cspf_metric_selection=igp_metric, te_metric or average_delay_microseconds",
            ));
        }
    };
    let unknown_evidence_policy = match params.cspf_unknown_evidence_policy.as_deref() {
        Some("exclude_edge") => crate::igp_cspf::CspfUnknownEvidencePolicy::ExcludeEdge,
        Some("abstain_computation") => {
            crate::igp_cspf::CspfUnknownEvidencePolicy::AbstainComputation
        }
        _ => {
            return Err(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_cspf_unknown_evidence_policy",
                "CSPF requires explicit cspf_unknown_evidence_policy=exclude_edge or abstain_computation",
            ));
        }
    };
    if params
        .cspf_minimum_unreserved_bandwidth_bytes_per_second
        .is_some_and(|value| !value.is_finite() || value < 0.0)
    {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_cspf_constraint_selection",
            "minimum unreserved bandwidth must be finite and non-negative",
        ));
    }
    let constraints = crate::igp_cspf::LogicalCspfConstraints {
        metric_selection,
        minimum_unreserved_bandwidth_bytes_per_second: params
            .cspf_minimum_unreserved_bandwidth_bytes_per_second,
        bandwidth_priority: params.cspf_bandwidth_priority,
        per_link_maximum_advertised_average_delay_microseconds: params
            .cspf_per_link_maximum_advertised_average_delay_microseconds,
        require_all_affinity_bits: parse_cspf_affinity_bits(
            "cspf_require_all_affinity_bits",
            params.cspf_require_all_affinity_bits.as_deref(),
        )?,
        require_any_affinity_bits: parse_cspf_affinity_bits(
            "cspf_require_any_affinity_bits",
            params.cspf_require_any_affinity_bits.as_deref(),
        )?,
        exclude_any_affinity_bits: parse_cspf_affinity_bits(
            "cspf_exclude_any_affinity_bits",
            params.cspf_exclude_any_affinity_bits.as_deref(),
        )?,
        unknown_evidence_policy,
    };
    constraints.validate().map_err(|error| {
        api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_cspf_constraint_selection",
            &error,
        )
    })?;
    Ok(Some((source, destination, constraints)))
}

fn validate_selectors(params: &IgpQueryParams) -> Result<(), ApiError> {
    if let Some(protocol) = params.protocol.as_deref()
        && !matches!(
            protocol,
            "ospf" | "ospfv2" | "ospfv3" | "ospf6" | "isis" | "is-is"
        )
    {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_igp_protocol_selector",
            "protocol must be ospf/ospfv2, ospfv3/ospf6 or isis/is-is",
        ));
    }
    for (name, value) in [
        ("network_instance", params.network_instance.as_deref()),
        ("protocol_instance", params.protocol_instance.as_deref()),
        ("area", params.area.as_deref()),
        ("topology_id", params.topology_id.as_deref()),
    ] {
        if value.is_some_and(|value| {
            value.trim().is_empty() || value.len() > 128 || value.chars().any(|c| c.is_control())
        }) {
            return Err(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_igp_selector",
                &format!("{name} selector is missing, control-bearing or excessively long"),
            ));
        }
    }
    let protocol_is_ospf = matches!(
        params.protocol.as_deref(),
        Some("ospf" | "ospfv2" | "ospfv3" | "ospf6")
    );
    let protocol_is_isis = matches!(params.protocol.as_deref(), Some("isis" | "is-is"));
    if (protocol_is_ospf && (params.level.is_some() || params.topology_id.is_some()))
        || (protocol_is_isis && params.area.is_some())
    {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_protocol_scope_combination",
            "OSPFv2/OSPFv3 use area scope; IS-IS uses level and numeric multi-topology scope; do not mix them",
        ));
    }
    if let Some(level) = params.level
        && !matches!(level, 1 | 2)
    {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_igp_level_selector",
            "IS-IS level must be 1 or 2",
        ));
    }
    if let Some(topology_id) = params.topology_id.as_deref() {
        let valid_numeric_topology = topology_id
            .parse::<u64>()
            .ok()
            .is_some_and(|value| value <= 4095);
        if !valid_numeric_topology {
            return Err(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_topology_selector",
                "topology_id must be a standardized numeric topology identifier in the range 0..=4095; vendor display labels are not authoritative selectors",
            ));
        }
    }
    if params.as_of_ns.is_some_and(|value| value <= 0) {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_analysis_time",
            "as_of_ns must be a positive nanosecond timestamp",
        ));
    }
    if let Some(mode) = params.analysis_mode.as_deref()
        && !matches!(
            mode,
            "current_operational" | "historical_retained" | "synthetic_control"
        )
    {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_analysis_mode",
            "analysis_mode must be current_operational, historical_retained or synthetic_control",
        ));
    }
    let mode = params
        .analysis_mode
        .as_deref()
        .unwrap_or("current_operational");
    match mode {
        "current_operational" => {
            if params.as_of_ns.is_some() {
                return Err(api_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "contradictory_analysis_time_mode",
                    "current operational analysis uses trusted current time and does not accept as_of_ns",
                ));
            }
        }
        "historical_retained" => {
            let Some(as_of_ns) = params.as_of_ns else {
                return Err(api_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "contradictory_analysis_time_mode",
                    "historical retained analysis requires an explicit as_of_ns timestamp",
                ));
            };
            if as_of_ns > crate::graph::common::now_ns() {
                return Err(api_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_analysis_time",
                    "historical analysis time cannot be in the future",
                ));
            }
        }
        _ => {}
    }
    for (name, value) in [
        (
            "spf_source_vertex_id",
            params.spf_source_vertex_id.as_deref(),
        ),
        (
            "spf_destination_vertex_id",
            params.spf_destination_vertex_id.as_deref(),
        ),
    ] {
        if value.is_some_and(|value| {
            value.trim().is_empty() || value.len() > 256 || value.chars().any(|c| c.is_control())
        }) {
            return Err(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_spf_vertex_selector",
                &format!("{name} is missing, control-bearing or excessively long"),
            ));
        }
    }
    if params.spf_source_vertex_id.is_some() != params.spf_destination_vertex_id.is_some() {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "incomplete_spf_selection",
            "SPF calculation requires both source and destination scoped logical vertex identifiers",
        ));
    }
    if params.spf_source_vertex_id.is_some() && !params.include_topology {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "incomplete_spf_selection",
            "SPF calculation requires include_topology=true so the scoped logical topology contract is explicit",
        ));
    }
    if params.include_sr_label_resolution && !params.include_topology {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "incomplete_sr_label_resolution_selection",
            "SR label resolution requires include_topology=true so the scoped logical topology contract is explicit",
        ));
    }
    if params.cspf_maximum_average_delay_microseconds.is_some() {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_cspf_constraint_selection",
            "cspf_maximum_average_delay_microseconds is not accepted because it is ambiguous; use cspf_per_link_maximum_advertised_average_delay_microseconds for the strictly per-link advertised-delay threshold",
        ));
    }
    build_cspf_selection(params)?;
    Ok(())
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
) -> Result<Response, ApiError> {
    let target = lookup_target(&state, &address)?;
    validate_selectors(&params)?;
    if !native_cli_scope_allows(&extensions, &target) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "routing_scope_violation",
            "routing scope does not authorize IGP evidence for this canonical device",
        ));
    }
    // Admit CPU-bound CSPF/SR analytical requests before loading and preparing
    // potentially large retained evidence. Authentication, authorization and
    // inexpensive selector validation have completed at this point.
    let analysis_permit = if params.include_topology
        && (params.include_sr_label_resolution || cspf_requested(&params))
    {
        Some(try_acquire_analysis_permit()?)
    } else {
        None
    };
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

    let analysis_mode = params
        .analysis_mode
        .clone()
        .unwrap_or_else(|| "current_operational".into());
    let trusted_now_ns = crate::graph::common::now_ns();
    let analysis_time_ns = match analysis_mode.as_str() {
        "current_operational" => trusted_now_ns,
        "historical_retained" | "synthetic_control" => params.as_of_ns.unwrap_or(trusted_now_ns),
        _ => trusted_now_ns,
    };
    let observation_freshness = match observation.acquisition_completed_at_ns {
        Some(completed) if analysis_time_ns >= completed => {
            if analysis_time_ns - completed <= 300 * 1_000_000_000 {
                "current"
            } else {
                "stale"
            }
        }
        Some(_) => "future_dated_observation",
        None => "no_retained_observation_time",
    };

    let mut adjacencies: Vec<&crate::igp::IgpAdjacencyEvidence> = Vec::new();
    let mut lsdb_entries: Vec<&crate::igp::LinkStateEvidence> = Vec::new();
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
            lsdb_entries.push(entry);
        }
    }

    let adjacency_truncated = adjacencies.len() > MAX_RETURNED_ADJACENCIES;
    let lsdb_truncated = lsdb_entries.len() > MAX_RETURNED_LSDB_ENTRIES;
    let returned_adjacencies = &adjacencies[..adjacencies.len().min(MAX_RETURNED_ADJACENCIES)];
    let returned_lsdb_entries = &lsdb_entries[..lsdb_entries.len().min(MAX_RETURNED_LSDB_ENTRIES)];

    let mut topology_json = Value::Null;
    let mut spf_json = Value::Null;
    let mut cspf_json = Value::Null;
    let mut sr_label_resolution_json = Value::Null;
    let cspf_selection = build_cspf_selection(&params)?;
    let include_sr_label_resolution = params.include_sr_label_resolution;
    if params.include_topology {
        if let Some(protocol_filter) = params.protocol.as_deref() {
            let protocol = match protocol_filter {
                "ospf" | "ospfv2" => crate::igp::IgpProtocol::Ospfv2,
                "ospfv3" | "ospf6" => crate::igp::IgpProtocol::Ospfv3,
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
            let family_name = match protocol {
                crate::igp::IgpProtocol::Ospfv2 => "ospf_lsdb",
                crate::igp::IgpProtocol::Ospfv3 => "ospfv3_lsdb",
                crate::igp::IgpProtocol::Isis => "isis_lsdb",
            };
            let selected_family = observation.families.get(family_name);
            // Latest-attempt summaries can describe a newer partial/failed
            // acquisition. Topology and SPF eligibility may use only the
            // retained last-good family summary and its own evidence lifecycle.
            let retained_summary =
                selected_family.and_then(|family| family.retained_summary.as_ref());
            let accounting = retained_summary.map(|summary| &summary.accounting);
            let normalization_omissions = accounting
                .map(|a| {
                    a.records_omitted
                        + a.relationships_omitted
                        + a.prefixes_omitted
                        + a.extension_fields_omitted
                        + usize::from(a.extension_bytes_omitted > 0)
                        + a.typed_extension_items_omitted
                        + usize::from(a.typed_extension_bytes_omitted > 0)
                        + a.diagnostics_omitted
                })
                .unwrap_or(0);
            let input_conflicts = accounting.map(|a| a.conflicting_identities).unwrap_or(0);
            let retention_omissions = observation
                .families
                .get(family_name)
                .and_then(|family| family.retained.as_ref())
                .map(|retained| retained.facts_omitted_by_retention)
                .unwrap_or(0);
            let owned: Vec<crate::igp::LinkStateEvidence> =
                lsdb_entries.iter().map(|e| (*e).clone()).collect();
            let legacy_parser_revision_entries = owned
                .iter()
                .filter(|entry| entry.provenance.parser_revision != crate::igp::IGP_PARSER_REVISION)
                .count();
            // Topology/SPF eligibility belongs to the selected retained LSDB
            // family capture, never to a newer outer acquisition attempt or an
            // unrelated adjacency family. Nested evidence provenance is the
            // authority; mixed provenance remains explicitly provisional.
            let mut retained_provenances = owned
                .iter()
                .map(|entry| entry.provenance.source_provenance.clone())
                .collect::<std::collections::BTreeSet<_>>();
            let selected_source_qualification = if retained_provenances.len() == 1 {
                retained_provenances
                    .pop_first()
                    .unwrap_or_else(|| "unknown_retained_family_provenance".into())
            } else if retained_provenances.is_empty() {
                "no_selected_retained_lsdb_evidence".into()
            } else {
                "mixed_retained_family_provenance".into()
            };
            let selected_started_at_ns = retained_summary
                .and_then(|summary| summary.command_started_at_ns)
                .or_else(|| {
                    owned
                        .iter()
                        .filter_map(|entry| entry.provenance.command_started_at_ns)
                        .min()
                });
            let selected_completed_at_ns = retained_summary
                .and_then(|summary| summary.command_completed_at_ns)
                .or_else(|| {
                    owned
                        .iter()
                        .filter_map(|entry| entry.provenance.command_completed_at_ns)
                        .max()
                });
            let selected_observation_freshness = if analysis_mode == "synthetic_control" {
                "synthetic_control"
            } else {
                match selected_completed_at_ns {
                    Some(completed) if analysis_time_ns >= completed => {
                        if analysis_time_ns - completed <= 300 * 1_000_000_000 {
                            "current"
                        } else {
                            "stale"
                        }
                    }
                    Some(_) => "future_dated_observation",
                    None => "no_retained_observation_time",
                }
            };
            let population_coverage = retained_summary
                .map(|summary| summary.population_coverage)
                .unwrap_or(crate::semantic_evidence::ScopedPopulationCoverage::Unknown);
            let declared_scope = retained_summary
                .map(|summary| summary.declared_scope)
                .unwrap_or(crate::semantic_evidence::AcquisitionScopeContract::Unknown);
            let capture_identity = selected_family
                .and_then(|family| family.retained.as_ref())
                .map(|retained| retained.capture_id.clone());
            let spf_source = params.spf_source_vertex_id.clone();
            let spf_destination = params.spf_destination_vertex_id.clone();
            let analysis_mode_for_topology = analysis_mode.clone();
            let (derived_topology_json, derived_spf_json, derived_cspf_json, derived_sr_json) =
                tokio::task::spawn_blocking(move || {
                    // Keep the owned permit inside the blocking task. A dropped
                    // HTTP request cannot release admission capacity while
                    // uncancellable CPU work is still running.
                    let _analysis_permit = analysis_permit;
                    let topology = crate::igp_topology::derive_logical_topology(
                        crate::igp_topology::LogicalTopologyInput {
                            entries: &owned,
                            scope,
                            analysis_time_ns,
                            analysis_mode: analysis_mode_for_topology,
                            source_qualification: selected_source_qualification,
                            observation_freshness: selected_observation_freshness.into(),
                            population_coverage,
                            declared_scope,
                            capture_identity,
                            observation_started_at_ns: selected_started_at_ns,
                            observation_completed_at_ns: selected_completed_at_ns,
                            normalization_omissions,
                            retention_omissions,
                            input_conflicts,
                            legacy_parser_revision_entries,
                            resource_limits: Default::default(),
                        },
                    );
                    let mut spf_json = Value::Null;
                    if let (Some(source), Some(destination)) =
                        (spf_source.as_deref(), spf_destination.as_deref())
                    {
                        let spf = crate::igp_spf::calculate_logical_spf(
                            crate::igp_spf::LogicalSpfInput {
                                topology: &topology,
                                source_vertex_id: source,
                                destination_vertex_id: destination,
                                resource_limits: Default::default(),
                            },
                        );
                        spf_json = serde_json::to_value(&spf)
                            .unwrap_or_else(|_| json!({"error": "spf_encoding_failed"}));
                    }
                    if let Some((source, destination, constraints)) = cspf_selection {
                        let cspf = crate::igp_cspf::calculate_logical_cspf(
                            crate::igp_cspf::LogicalCspfInput {
                                topology: &topology,
                                source_vertex_id: &source,
                                destination_vertex_id: &destination,
                                constraints,
                                resource_limits: Default::default(),
                            },
                        );
                        cspf_json = serde_json::to_value(&cspf)
                            .unwrap_or_else(|_| json!({"error": "cspf_encoding_failed"}));
                    }
                    if include_sr_label_resolution {
                        let resolution = crate::igp_sr_resolution::resolve_expected_sr_labels(
                            crate::igp_sr_resolution::SrLabelResolutionInput {
                                topology: &topology,
                                resource_limits: Default::default(),
                            },
                        );
                        sr_label_resolution_json = serde_json::to_value(&resolution)
                            .unwrap_or_else(
                                |_| json!({"error": "sr_label_resolution_encoding_failed"}),
                            );
                    }
                    let topology_json = serde_json::to_value(&topology)
                        .unwrap_or_else(|_| json!({"error": "topology_encoding_failed"}));
                    (topology_json, spf_json, cspf_json, sr_label_resolution_json)
                })
                .await
                .map_err(|_| {
                    api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "igp_topology_execution_failed",
                        "bounded logical topology execution failed",
                    )
                })?;
            topology_json = derived_topology_json;
            spf_json = derived_spf_json;
            cspf_json = derived_cspf_json;
            sr_label_resolution_json = derived_sr_json;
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

    let returned_adjacencies_owned = returned_adjacencies
        .iter()
        .map(|entry| (**entry).clone())
        .collect::<Vec<_>>();
    let returned_lsdb_entries_owned = returned_lsdb_entries
        .iter()
        .map(|entry| (**entry).clone())
        .collect::<Vec<_>>();
    let adjacency_count = returned_adjacencies_owned.len();
    let adjacency_total_matching = adjacencies.len();
    let link_state_entry_count = returned_lsdb_entries_owned.len();
    let link_state_entries_total_matching = lsdb_entries.len();
    let serialized = tokio::task::spawn_blocking(move || {
        let payload = json!({
            "device_id": &observation.identity.canonical_device_id,
            "network_namespace": &observation.identity.network_namespace,
            "acquisition_profile": &observation.identity.acquisition_profile,
            "batch_identity": &observation.batch_identity,
            "acquisition_started_at_ns": observation.acquisition_started_at_ns,
            "acquisition_completed_at_ns": observation.acquisition_completed_at_ns,
            "software_release": &observation.software_release,
            "envelope_sha256": &observation.envelope_sha256,
            "latest_attempt": &observation.latest_attempt,
            "analysis_time": {
                "mode": analysis_mode,
                "as_of_ns": analysis_time_ns,
                "current_operational_max_observation_age_seconds": 300,
                "latest_acquisition_freshness": observation_freshness,
            },
            "families": observation.families.values()
                .map(|family| json!({
                    "family": family.family,
                    "command": family.command,
                    "latest_attempt": &family.latest_attempt,
                    "latest_summary": family_summary_json(&family.summary),
                    "retained": &family.retained,
                    "retained_summary": family.retained_summary.as_ref().map(family_summary_json),
                    "retained_adjacencies": family.adjacencies.len(),
                    "retained_link_state_entries": family.link_state_entries.len(),
                    "latest_partial_adjacencies": family.latest_partial_adjacencies.len(),
                    "latest_partial_link_state_entries": family.latest_partial_link_state_entries.len(),
                }))
                .collect::<Vec<_>>(),
            "adjacencies": returned_adjacencies_owned,
            "adjacency_count": adjacency_count,
            "adjacency_total_matching": adjacency_total_matching,
            "adjacency_truncated": adjacency_truncated,
            "link_state_entries": returned_lsdb_entries_owned,
            "link_state_entry_count": link_state_entry_count,
            "link_state_entries_total_matching": link_state_entries_total_matching,
            "link_state_entries_analyzed": link_state_entries_total_matching,
            "link_state_entries_truncated": lsdb_truncated,
            "unresolved_adjacency_identities": unresolved_adjacency_identities,
            "unresolved_link_state_identities": unresolved_lsdb_identities,
            "logical_topology": topology_json,
            "logical_spf": spf_json,
            "logical_cspf": cspf_json,
            "sr_label_resolution": sr_label_resolution_json,
            "diagnostics": &observation.diagnostics,
            "missing_analytical_prerequisites": missing_prerequisites(&observation),
            "evidence_boundary": "retained_protocol_evidence_not_physical_topology_not_forwarding_state",
            "authoritative_projection": "none",
        });
        serde_json::to_vec(&payload)
    })
    .await
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "igp_response_encoding_failed",
                "bounded IGP evidence response serialization failed",
            )
        })?
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "igp_response_encoding_failed",
                "IGP evidence response could not be encoded",
            )
        })?;
    if serialized.len() > MAX_IGP_RESPONSE_BYTES {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "igp_response_too_large",
            "IGP evidence response exceeded the bounded serialized response size; narrow the selector",
        ));
    }
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(serialized))
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "igp_response_encoding_failed",
                "IGP evidence response could not be constructed",
            )
        })
}

fn missing_prerequisites(
    observation: &crate::enrichment::igp::StoredIgpObservation,
) -> Vec<String> {
    let mut missing = Vec::new();
    for (family, snapshot) in &observation.families {
        let Some(retained_summary) = snapshot.retained_summary.as_ref() else {
            missing.push(format!("{family}:no retained evidence"));
            continue;
        };
        if retained_summary.population_coverage
            != crate::semantic_evidence::ScopedPopulationCoverage::Complete
            && !retained_summary.scope_absent_or_inactive
        {
            missing.push(format!(
                "{family}:retained coverage {:?}",
                retained_summary.population_coverage
            ));
        }
        if snapshot
            .retained
            .as_ref()
            .is_none_or(|retained| retained.evidence_state == "stale_last_usable")
        {
            missing.push(format!("{family}:retained evidence is stale last usable"));
        }
    }
    if observation.families.is_empty() {
        missing.push("no IGP family evidence retained".into());
    }
    if observation
        .latest_attempt
        .as_ref()
        .is_some_and(|attempt| attempt.outcome == "failed")
    {
        missing.push("latest acquisition attempt failed; response is retained evidence".into());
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
            "IGP release/build evidence does not satisfy the experimental shadow FRR feature profile",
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
                let current_target = lookup_target(&operation_state, &target.primary_ip())?;
                let original_canonical =
                    crate::enrichment::native_routing::canonical_device_id(&target);
                let current_canonical =
                    crate::enrichment::native_routing::canonical_device_id(&current_target);
                if current_canonical != original_canonical
                    || current_target.software_build != target.software_build
                    || !current_target.enabled
                {
                    return Err(api_error(
                        StatusCode::CONFLICT,
                        "inventory_identity_changed_during_acquisition",
                        "inventory identity or release changed during acquisition; stale acquisition authority was not persisted",
                    ));
                }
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
                    "outcome": observation.latest_attempt.as_ref().map(|a| a.outcome.as_str()).unwrap_or("unknown"),
                    "device_id": observation.identity.canonical_device_id,
                    "batch_identity": observation.batch_identity,
                    "acquisition_started_at_ns": observation.acquisition_started_at_ns,
                    "acquisition_completed_at_ns": observation.acquisition_completed_at_ns,
                    "families": observation.families.values()
                        .map(|family| json!({
                            "family": family.family,
                            "command_outcome": family.summary.outcome,
                            "normalization_outcome": family.latest_attempt.normalization_outcome.as_deref(),
                            "population_coverage": format!("{:?}", family.summary.population_coverage),
                            "retained_evidence_state": family.retained.as_ref().map(|r| r.evidence_state.as_str()),
                            "retained_adjacencies": family.adjacencies.len(),
                            "retained_link_state_entries": family.link_state_entries.len(),
                            "latest_partial_adjacencies": family.latest_partial_adjacencies.len(),
                            "latest_partial_link_state_entries": family.latest_partial_link_state_entries.len(),
                        }))
                        .collect::<Vec<_>>(),
                    "authoritative_projection": "none",
                    "evidence_boundary": "retained_protocol_evidence_not_physical_topology_not_forwarding_state",
                })))
            }
            Err(error) => {
                let current_target = lookup_target(&operation_state, &target.primary_ip())?;
                let original_canonical =
                    crate::enrichment::native_routing::canonical_device_id(&target);
                let current_canonical =
                    crate::enrichment::native_routing::canonical_device_id(&current_target);
                if current_canonical != original_canonical
                    || current_target.software_build != target.software_build
                    || !current_target.enabled
                {
                    return Err(api_error(
                        StatusCode::CONFLICT,
                        "inventory_identity_changed_during_acquisition",
                        "inventory identity or release changed during acquisition; stale acquisition authority was not persisted",
                    ));
                }
                let text = error.to_string();
                let class = if text.contains("shadow dispatch refused") {
                    "unsupported_or_unqualified_release"
                } else if text.contains("deadline") {
                    "capture_deadline"
                } else {
                    "capture_transport_or_interpretation_failed"
                };
                if let Err(persist_error) = crate::enrichment::igp::record_acquisition_failure(
                    &operation_state.store,
                    &target,
                    attempt_started_at_ns,
                    class,
                    &text,
                )
                .await
                {
                    return Err(api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "igp_failure_persistence_failed",
                        &format!(
                            "IGP acquisition failed and the failure attempt could not be persisted: {persist_error}"
                        ),
                    ));
                }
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

#[cfg(test)]
mod igp_analysis_admission_tests {
    use super::*;

    fn scoped_target() -> crate::config::TargetConfig {
        crate::config::TargetConfig {
            address: "192.0.2.11".into(),
            external_id: Some("inventory:lab:device:frr1".into()),
            ..Default::default()
        }
    }

    #[test]
    fn scoped_native_cli_access_requires_exact_canonical_device_and_ownership_compatibility() {
        let target = scoped_target();
        let canonical = crate::enrichment::native_routing::canonical_device_id(&target);
        let mut extensions = Extensions::new();
        extensions.insert(RoutingAccessScope {
            speaker: Some(canonical),
            vrf_rd: None,
            tenant_id: None,
        });
        extensions.insert(crate::graph::ownership::OwnershipAccessMode::Strict);
        assert!(native_cli_scope_allows(&extensions, &target));

        let mut foreign = Extensions::new();
        foreign.insert(RoutingAccessScope {
            speaker: Some("inventory:lab:device:frr2".into()),
            vrf_rd: None,
            tenant_id: None,
        });
        foreign.insert(crate::graph::ownership::OwnershipAccessMode::Strict);
        assert!(!native_cli_scope_allows(&foreign, &target));

        let mut tenant_scoped = Extensions::new();
        tenant_scoped.insert(RoutingAccessScope {
            speaker: Some(crate::enrichment::native_routing::canonical_device_id(
                &target,
            )),
            vrf_rd: None,
            tenant_id: Some("tenant-a".into()),
        });
        tenant_scoped.insert(crate::graph::ownership::OwnershipAccessMode::Strict);
        assert!(!native_cli_scope_allows(&tenant_scoped, &target));
    }

    #[test]
    fn regression_igp_analysis_admission_rejects_after_bounded_slots_are_held() {
        let mut held = Vec::new();
        for _ in 0..MAX_IGP_ANALYSIS_INFLIGHT {
            held.push(try_acquire_analysis_permit().unwrap_or_else(|error| {
                panic!("initial bounded permit acquisition failed: {error:?}")
            }));
        }
        let error = match try_acquire_analysis_permit() {
            Ok(_permit) => panic!("admission accepted more than the bounded in-flight population"),
            Err(error) => error,
        };
        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            error.1.0["reason_code"],
            serde_json::json!("igp_analysis_capacity_exhausted")
        );
        drop(held);
        assert!(try_acquire_analysis_permit().is_ok());
    }
}
