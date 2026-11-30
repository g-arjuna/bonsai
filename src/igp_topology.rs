//! Bounded logical topology derivation from normalized LSDB advertisements.
//!
//! The output is advertised logical topology evidence only. It is neither
//! physical connectivity nor forwarding-plane proof, and incomplete input
//! coverage is never treated as proof of absence.

use crate::igp::{
    IgpIdentityCompleteness, IgpProtocol, IgpSegmentRoutingEvidence, IgpTrafficEngineeringEvidence,
    LinkStateEvidence, LinkStatePrefix, TopologyMembershipState,
};
use crate::semantic_evidence::{AcquisitionScopeContract, ScopedPopulationCoverage};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_LOGICAL_TOPOLOGY_VERTICES: usize = 100_000;
pub const MAX_LOGICAL_TOPOLOGY_EDGES: usize = 200_000;
pub const MAX_LOGICAL_TOPOLOGY_PREFIXES: usize = 200_000;
const MAX_VERTEX_EVIDENCE_REFS: usize = 256;

/// Caller-selected computation bounds. Production API callers use the defaults;
/// focused tests can select small bounds without constructing unbounded input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogicalTopologyResourceLimits {
    pub max_vertices: usize,
    pub max_edges: usize,
    pub max_prefixes: usize,
}

impl Default for LogicalTopologyResourceLimits {
    fn default() -> Self {
        Self {
            max_vertices: MAX_LOGICAL_TOPOLOGY_VERTICES,
            max_edges: MAX_LOGICAL_TOPOLOGY_EDGES,
            max_prefixes: MAX_LOGICAL_TOPOLOGY_PREFIXES,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LogicalTopologyScope {
    pub protocol: IgpProtocol,
    pub network_namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub area: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct LogicalTopologyInput<'a> {
    pub entries: &'a [LinkStateEvidence],
    pub scope: LogicalTopologyScope,
    pub analysis_time_ns: i64,
    pub analysis_mode: String,
    pub source_qualification: String,
    pub observation_freshness: String,
    pub population_coverage: ScopedPopulationCoverage,
    pub declared_scope: AcquisitionScopeContract,
    pub capture_identity: Option<String>,
    pub observation_started_at_ns: Option<i64>,
    pub observation_completed_at_ns: Option<i64>,
    pub normalization_omissions: usize,
    pub retention_omissions: usize,
    pub input_conflicts: usize,
    /// Selected advertisements retained from an older compatible parser
    /// revision. They remain readable historical evidence but restrict current
    /// topology semantics because they were not produced by this normalizer.
    pub legacy_parser_revision_entries: usize,
    pub resource_limits: LogicalTopologyResourceLimits,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogicalVertexKind {
    OspfRouter,
    OspfTransitNetwork,
    IsisSystem,
    IsisPseudonode,
    Unresolved,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LogicalTopologyVertex {
    pub id: String,
    pub kind: LogicalVertexKind,
    pub identity: String,
    pub identity_kind: String,
    #[serde(default)]
    pub unresolved: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fragment_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
    #[serde(default)]
    pub evidence_refs_omitted: usize,
    /// Compatible composed node segment-routing advertisement evidence. Attributes
    /// affected by contradictory source observations are omitted here and named in
    /// `segment_routing_conflicting_attributes` instead of being overwritten by
    /// whichever fragment happened to be processed last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment_routing: Option<IgpSegmentRoutingEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub segment_routing_observations: Vec<LogicalNodeSegmentRoutingObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub segment_routing_conflicting_attributes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment_routing_resolution_eligibility: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LogicalNodeSegmentRoutingObservation {
    pub evidence_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fragment_id: Option<String>,
    /// Only the current parser revision can authorize the additive positive
    /// population-coverage semantics. Compatible historical evidence remains
    /// usable as direct fragment evidence, but its coverage metadata is treated
    /// as unknown rather than silently promoted into current semantics.
    #[serde(default)]
    pub population_coverage_semantics_current: bool,
    pub segment_routing: IgpSegmentRoutingEvidence,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LogicalTopologyEdge {
    pub id: String,
    pub source_vertex_id: String,
    pub target_vertex_id: String,
    pub relationship_type: String,
    pub directed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<u64>,
    pub metric_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_interface_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_interface_address: Option<String>,
    /// OSPFv3 protocol Interface IDs are distinct from interface names and IP
    /// addresses. They are first-class edge identity because OSPFv3 uses them
    /// for transit-network and parallel-link semantics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_interface_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_interface_id: Option<String>,
    pub resolution_status: String,
    /// Directed TE advertisement evidence inherited from the supporting
    /// relationship. It is constraint input evidence only; no CSPF or measured
    /// utilization claim is implied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_engineering: Option<IgpTrafficEngineeringEvidence>,
    /// Adjacency segment-routing advertisement evidence attached to this
    /// directed logical relationship.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment_routing: Option<IgpSegmentRoutingEvidence>,
    pub evidence_refs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LogicalTopologyPrefix {
    pub prefix: String,
    pub advertiser_vertex_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology_id: Option<String>,
    /// Prefix segment-routing advertisement evidence attached to this
    /// reachability evidence. No label resolution or installation is implied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment_routing: Option<IgpSegmentRoutingEvidence>,
    /// How the prefix attachment vertex was selected. Referenced OSPFv3
    /// attachments are never silently reinterpreted as direct advertiser attachments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referenced_lsa_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referenced_link_state_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referenced_advertising_router: Option<String>,
    pub evidence_refs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LogicalTopology {
    pub scope: LogicalTopologyScope,
    pub vertices: Vec<LogicalTopologyVertex>,
    pub edges: Vec<LogicalTopologyEdge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefixes: Vec<LogicalTopologyPrefix>,
    pub construction_eligibility: String,
    pub evidence_boundary: String,
    pub analysis_time_ns: i64,
    pub analysis_mode: String,
    pub source_qualification: String,
    pub observation_freshness: String,
    pub population_coverage: ScopedPopulationCoverage,
    pub declared_scope: AcquisitionScopeContract,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_identity: Option<String>,
    pub input_advertisements: usize,
    pub compatible_advertisements: usize,
    pub incompatible_advertisements: usize,
    pub excluded_advertisements: usize,
    pub unknown_lifetime_advertisements: usize,
    pub omitted_vertices: usize,
    pub omitted_edges: usize,
    pub omitted_prefixes: usize,
    pub unknown_topology_memberships: usize,
    pub conflicting_topology_memberships: usize,
    pub legacy_parser_revision_entries: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

fn stable_hash<T: Serialize>(value: &T) -> String {
    hex::encode(Sha256::digest(
        serde_json::to_vec(value).expect("topology identity serializes"),
    ))
}

fn vertex_id(scope: &LogicalTopologyScope, kind: &LogicalVertexKind, identity: &str) -> String {
    let prefix = match kind {
        LogicalVertexKind::OspfRouter => "ospf-router",
        LogicalVertexKind::OspfTransitNetwork => "ospf-transit-network",
        LogicalVertexKind::IsisSystem => "isis-system",
        LogicalVertexKind::IsisPseudonode => "isis-pseudonode",
        LogicalVertexKind::Unresolved => "unresolved",
    };
    format!(
        "{prefix}-{}",
        stable_hash(&(
            prefix,
            scope.protocol,
            &scope.network_namespace,
            &scope.network_instance,
            &scope.protocol_instance,
            &scope.area,
            scope.level,
            &scope.topology_id,
            identity
        ))
    )
}

fn evidence_ref(entry: &LinkStateEvidence) -> String {
    format!(
        "lsdb-advertisement-{}",
        stable_hash(&(
            entry.protocol,
            &entry.network_namespace,
            &entry.network_instance,
            &entry.protocol_instance,
            &entry.area,
            entry.level,
            &entry.lsa_type,
            &entry.lsa_lsp_identity,
            &entry.advertising_router_or_system,
            &entry.sequence,
            &entry.checksum,
            &entry.provenance.batch_identity,
        ))
    )
}

fn topology_value(entry_topology: Option<&String>, numeric: Option<u64>) -> Option<String> {
    numeric
        .map(|value| value.to_string())
        .or_else(|| entry_topology.cloned())
}

macro_rules! vertex_or_continue {
    ($expression:expr) => {
        match $expression {
            Some(vertex) => vertex,
            None => continue,
        }
    };
}

/// Central bounded vertex admission. Every logical vertex creation path returns
/// `None` once the caller-selected ceiling is reached; callers must not emit an
/// edge or prefix attachment that references a vertex which was not admitted.
#[allow(clippy::too_many_arguments)]
fn add_vertex(
    scope: &LogicalTopologyScope,
    vertices: &mut BTreeMap<String, LogicalTopologyVertex>,
    kind: LogicalVertexKind,
    identity: &str,
    identity_kind: &str,
    unresolved: bool,
    fragment: Option<&str>,
    evidence_ref: &str,
    max_vertices: usize,
    omitted_vertices: &mut usize,
) -> Option<String> {
    let id = vertex_id(scope, &kind, identity);
    if !vertices.contains_key(&id) && vertices.len() >= max_vertices {
        *omitted_vertices += 1;
        return None;
    }
    let vertex = vertices
        .entry(id.clone())
        .or_insert_with(|| LogicalTopologyVertex {
            id: id.clone(),
            kind,
            identity: identity.to_string(),
            identity_kind: identity_kind.to_string(),
            unresolved,
            fragment_ids: Vec::new(),
            evidence_refs: Vec::new(),
            evidence_refs_omitted: 0,
            segment_routing: None,
            segment_routing_observations: Vec::new(),
            segment_routing_conflicting_attributes: Vec::new(),
            segment_routing_resolution_eligibility: None,
        });
    vertex.unresolved |= unresolved;
    if let Some(fragment) = fragment
        && !vertex.fragment_ids.iter().any(|item| item == fragment)
    {
        vertex.fragment_ids.push(fragment.to_string());
        vertex.fragment_ids.sort();
    }
    if !vertex.evidence_refs.iter().any(|item| item == evidence_ref) {
        if vertex.evidence_refs.len() >= MAX_VERTEX_EVIDENCE_REFS {
            vertex.evidence_refs_omitted += 1;
        } else {
            vertex.evidence_refs.push(evidence_ref.to_string());
            vertex.evidence_refs.sort();
        }
    }
    Some(id)
}

fn extension_string(
    extensions: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<String> {
    extensions.get(key).and_then(|value| {
        value
            .as_str()
            .map(str::to_owned)
            .or_else(|| value.as_u64().map(|number| number.to_string()))
    })
}

fn ospfv3_transit_network_identity(advertising_router: &str, interface_id: &str) -> String {
    let canonical = crate::igp::canonical_ospfv3_interface_id(interface_id)
        .unwrap_or_else(|| format!("invalid-interface-id:{interface_id}"));
    format!("{advertising_router}/{canonical}")
}

fn merge_optional_sr_block(
    attribute: &str,
    current: &mut Option<crate::igp::SrBlockEvidence>,
    incoming: &Option<crate::igp::SrBlockEvidence>,
    conflicts: &mut BTreeSet<String>,
) {
    let Some(incoming) = incoming else {
        return;
    };
    if conflicts.contains(attribute) {
        return;
    }
    match current {
        None => *current = Some(incoming.clone()),
        Some(existing) if existing == incoming => {}
        Some(_) => {
            *current = None;
            conflicts.insert(attribute.to_string());
        }
    }
}

fn merge_optional_sr_value<T: Clone + PartialEq>(
    attribute: &str,
    current: &mut Option<T>,
    incoming: &Option<T>,
    conflicts: &mut BTreeSet<String>,
) {
    let Some(incoming) = incoming else {
        return;
    };
    if conflicts.contains(attribute) {
        return;
    }
    match current {
        None => *current = Some(incoming.clone()),
        Some(existing) if existing == incoming => {}
        Some(_) => {
            *current = None;
            conflicts.insert(attribute.to_string());
        }
    }
}

fn compose_node_segment_routing(
    observations: &[LogicalNodeSegmentRoutingObservation],
) -> (
    Option<IgpSegmentRoutingEvidence>,
    Vec<String>,
    Option<String>,
) {
    if observations.is_empty() {
        return (None, Vec::new(), None);
    }
    let mut ordered: Vec<&LogicalNodeSegmentRoutingObservation> = observations.iter().collect();
    ordered.sort_by(|left, right| {
        (&left.evidence_ref, &left.fragment_id).cmp(&(&right.evidence_ref, &right.fragment_id))
    });
    let mut composed = IgpSegmentRoutingEvidence {
        evidence_boundary:
            "igp_advertised_sr_capability_composed_from_compatible_lsp_fragments_not_configured_accepted_resolved_label_lfib_or_forwarding"
                .into(),
        ..Default::default()
    };
    let mut conflicts: BTreeSet<String> = BTreeSet::new();
    let mut algorithms: BTreeMap<u8, crate::igp::SrAlgorithmEvidence> = BTreeMap::new();
    let mut algorithm_conflict = false;
    let mut complete_algorithm_populations: Vec<BTreeSet<u8>> = Vec::new();
    let mut positive_algorithm_absence = false;
    let mut unknown_algorithm_coverage = false;
    let mut partial_algorithm_coverage: Option<String> = None;
    for observation in ordered {
        let incoming = &observation.segment_routing;
        merge_optional_sr_value(
            "capability_advertised",
            &mut composed.capability_advertised,
            &incoming.capability_advertised,
            &mut conflicts,
        );
        merge_optional_sr_block("srgb", &mut composed.srgb, &incoming.srgb, &mut conflicts);
        merge_optional_sr_block("srlb", &mut composed.srlb, &incoming.srlb, &mut conflicts);
        merge_optional_sr_value(
            "node_msd",
            &mut composed.node_msd,
            &incoming.node_msd,
            &mut conflicts,
        );
        merge_optional_sr_value(
            "node_msd_type",
            &mut composed.node_msd_type,
            &incoming.node_msd_type,
            &mut conflicts,
        );
        let no_srgb_coverage: Option<String> = None;
        let no_srlb_coverage: Option<String> = None;
        let incoming_srgb_coverage = if observation.population_coverage_semantics_current {
            &incoming.srgb_population_coverage
        } else {
            &no_srgb_coverage
        };
        let incoming_srlb_coverage = if observation.population_coverage_semantics_current {
            &incoming.srlb_population_coverage
        } else {
            &no_srlb_coverage
        };
        merge_optional_sr_value(
            "srgb_population_coverage",
            &mut composed.srgb_population_coverage,
            incoming_srgb_coverage,
            &mut conflicts,
        );
        merge_optional_sr_value(
            "srlb_population_coverage",
            &mut composed.srlb_population_coverage,
            incoming_srlb_coverage,
            &mut conflicts,
        );
        for algorithm in &incoming.algorithms {
            match algorithms.get(&algorithm.algorithm) {
                None => {
                    algorithms.insert(algorithm.algorithm, algorithm.clone());
                }
                Some(existing) if existing == algorithm => {}
                Some(_) => algorithm_conflict = true,
            }
        }
        let incoming_algorithm_coverage = if observation.population_coverage_semantics_current {
            incoming.algorithm_population_coverage.as_deref()
        } else {
            None
        };
        match incoming_algorithm_coverage {
            Some(crate::igp::SR_ALGORITHM_POPULATION_POSITIVE_COMPLETE) => {
                complete_algorithm_populations.push(
                    incoming
                        .algorithms
                        .iter()
                        .map(|algorithm| algorithm.algorithm)
                        .collect(),
                );
            }
            Some(crate::igp::SR_ALGORITHM_POPULATION_POSITIVELY_ABSENT) => {
                positive_algorithm_absence = true;
            }
            Some(crate::igp::SR_ALGORITHM_POPULATION_RENDERER_OMITTED_UNKNOWN) | None => {
                unknown_algorithm_coverage = true;
            }
            Some(coverage) => {
                partial_algorithm_coverage = Some(coverage.to_owned());
            }
        }
    }
    if positive_algorithm_absence
        && (!algorithms.is_empty() || !complete_algorithm_populations.is_empty())
    {
        algorithm_conflict = true;
    }
    if let Some(first_complete) = complete_algorithm_populations.first() {
        let union_keys: BTreeSet<u8> = algorithms.keys().copied().collect();
        if complete_algorithm_populations
            .iter()
            .any(|population| population != first_complete)
            || union_keys != *first_complete
        {
            algorithm_conflict = true;
        }
    }
    if algorithm_conflict {
        conflicts.insert("algorithms".into());
    } else {
        composed.algorithm_population_coverage = if partial_algorithm_coverage.is_some() {
            partial_algorithm_coverage
        } else if unknown_algorithm_coverage {
            // A complete object in one fragment is complete only for that
            // object. A renderer-omitted object in another fragment may hide a
            // nonzero-only population, so unobserved nonzero algorithms cannot
            // be positively excluded from the composed node population.
            Some(crate::igp::SR_ALGORITHM_POPULATION_RENDERER_OMITTED_UNKNOWN.into())
        } else if !complete_algorithm_populations.is_empty() {
            Some(crate::igp::SR_ALGORITHM_POPULATION_POSITIVE_COMPLETE.into())
        } else if positive_algorithm_absence {
            Some(crate::igp::SR_ALGORITHM_POPULATION_POSITIVELY_ABSENT.into())
        } else {
            None
        };
        composed.algorithms = algorithms.into_values().collect();
    }
    let conflicting_attributes: Vec<String> = conflicts.into_iter().collect();
    let eligibility = if conflicting_attributes.is_empty() {
        Some("compatible_advertisement_composition_resolution_not_performed".into())
    } else {
        Some("not_resolution_eligible_conflicting_node_sr_evidence".into())
    };
    (Some(composed), conflicting_attributes, eligibility)
}

fn attach_node_segment_routing(
    vertices: &mut BTreeMap<String, LogicalTopologyVertex>,
    vertex_id: &str,
    segment_routing: &Option<IgpSegmentRoutingEvidence>,
    evidence_ref: &str,
    fragment_id: Option<&str>,
    population_coverage_semantics_current: bool,
) {
    let Some(segment_routing) = segment_routing else {
        return;
    };
    let Some(vertex) = vertices.get_mut(vertex_id) else {
        return;
    };
    if !vertex
        .segment_routing_observations
        .iter()
        .any(|observation| observation.evidence_ref == evidence_ref)
        && vertex.segment_routing_observations.len() < 64
    {
        vertex
            .segment_routing_observations
            .push(LogicalNodeSegmentRoutingObservation {
                evidence_ref: evidence_ref.to_string(),
                fragment_id: fragment_id.map(str::to_owned),
                population_coverage_semantics_current,
                segment_routing: segment_routing.clone(),
            });
    }
    let (composed, conflicts, eligibility) =
        compose_node_segment_routing(&vertex.segment_routing_observations);
    vertex.segment_routing = composed;
    vertex.segment_routing_conflicting_attributes = conflicts;
    vertex.segment_routing_resolution_eligibility = eligibility;
}

fn isis_vertex(identity: &str) -> (LogicalVertexKind, String, bool) {
    let parts: Vec<&str> = identity.split('.').collect();
    let hex =
        |part: &str, len: usize| part.len() == len && part.chars().all(|c| c.is_ascii_hexdigit());
    if parts.len() == 3 && parts.iter().all(|part| hex(part, 4)) {
        return (LogicalVertexKind::IsisSystem, parts.join("."), false);
    }
    if parts.len() == 4 && parts[..3].iter().all(|part| hex(part, 4)) && hex(parts[3], 2) {
        if parts[3] == "00" {
            (LogicalVertexKind::IsisSystem, parts[..3].join("."), false)
        } else {
            (LogicalVertexKind::IsisPseudonode, parts.join("."), false)
        }
    } else {
        (LogicalVertexKind::Unresolved, identity.to_string(), true)
    }
}

fn compatible(entry: &LinkStateEvidence, scope: &LogicalTopologyScope) -> bool {
    entry.protocol == scope.protocol
        && entry.network_namespace == scope.network_namespace
        && entry.network_instance == scope.network_instance
        && entry.protocol_instance == scope.protocol_instance
        && entry.area == scope.area
        && entry.level == scope.level
}

fn advertisement_temporal_state(
    entry: &LinkStateEvidence,
    analysis_time_ns: i64,
    fallback_observation_time_ns: Option<i64>,
) -> &'static str {
    if entry.identity_conflict {
        return "conflicting";
    }
    if matches!(
        entry.lifecycle_state.as_deref(),
        Some("expired")
            | Some("purged")
            | Some("max_age")
            | Some("withdrawn")
            | Some("ospf_maxage_stale")
            | Some("isis_purged_or_expired")
    ) {
        return "expired_at_capture";
    }
    if entry.lifecycle_state.as_deref() != Some("current_advertisement") {
        return "unknown_capture_lifecycle";
    }
    let Some(observed_at_ns) = entry
        .provenance
        .acquired_at_ns
        .or(entry.provenance.command_completed_at_ns)
        .or(entry.provenance.command_started_at_ns)
        .or(fallback_observation_time_ns)
    else {
        return "missing_observation_time";
    };
    if analysis_time_ns < observed_at_ns {
        return "not_yet_valid_at_analysis_time";
    }
    let elapsed_seconds = (analysis_time_ns - observed_at_ns) / 1_000_000_000;
    match entry.protocol {
        IgpProtocol::Ospfv2 | IgpProtocol::Ospfv3 => {
            let Some(age) = entry.age_seconds else {
                return "missing_lifetime_evidence";
            };
            let age_at_analysis = age.saturating_add(elapsed_seconds.max(0) as u64);
            if age_at_analysis >= 3600 {
                "expired_at_analysis_time"
            } else {
                "current_at_analysis_time"
            }
        }
        IgpProtocol::Isis => {
            let Some(remaining) = entry.remaining_lifetime_seconds else {
                return "missing_lifetime_evidence";
            };
            if remaining <= elapsed_seconds.max(0) as u64 {
                "expired_at_analysis_time"
            } else {
                "current_at_analysis_time"
            }
        }
    }
}

fn active_at(
    entry: &LinkStateEvidence,
    analysis_time_ns: i64,
    fallback_observation_time_ns: Option<i64>,
) -> bool {
    advertisement_temporal_state(entry, analysis_time_ns, fallback_observation_time_ns)
        == "current_at_analysis_time"
}

#[allow(clippy::too_many_arguments)]
fn push_edge(
    edges: &mut Vec<LogicalTopologyEdge>,
    omitted_edges: &mut usize,
    max_edges: usize,
    source: String,
    target: String,
    relationship_type: &str,
    metric: Option<u64>,
    metric_source: &str,
    topology_id: Option<String>,
    local_interface_address: Option<String>,
    remote_interface_address: Option<String>,
    local_interface_id: Option<String>,
    remote_interface_id: Option<String>,
    resolution_status: &str,
    evidence_ref: String,
    traffic_engineering: Option<IgpTrafficEngineeringEvidence>,
    segment_routing: Option<IgpSegmentRoutingEvidence>,
) {
    if edges.len() >= max_edges {
        *omitted_edges += 1;
        return;
    }
    let identity_evidence_ref =
        if local_interface_address.is_none() || remote_interface_address.is_none() {
            Some(&evidence_ref)
        } else {
            None
        };
    let id = format!(
        "logical-edge-{}",
        stable_hash(&(
            &source,
            &target,
            relationship_type,
            &topology_id,
            &local_interface_address,
            &remote_interface_address,
            &local_interface_id,
            &remote_interface_id,
            identity_evidence_ref,
        ))
    );
    edges.push(LogicalTopologyEdge {
        id,
        source_vertex_id: source,
        target_vertex_id: target,
        relationship_type: relationship_type.to_string(),
        directed: true,
        metric,
        metric_source: metric_source.to_string(),
        topology_id,
        local_interface_address,
        remote_interface_address,
        local_interface_id,
        remote_interface_id,
        resolution_status: resolution_status.to_string(),
        traffic_engineering,
        segment_routing,
        evidence_refs: vec![evidence_ref],
    });
}

fn isis_topology_selection(
    membership: Option<&TopologyMembershipState>,
    topology: &Option<String>,
    scope_topology: &Option<String>,
) -> &'static str {
    match membership.unwrap_or(&TopologyMembershipState::Unknown) {
        TopologyMembershipState::Confirmed if topology == scope_topology => "selected",
        TopologyMembershipState::Confirmed => "confirmed_different_topology",
        TopologyMembershipState::Conflicting => "conflicting",
        TopologyMembershipState::Unknown => "unknown",
    }
}

#[allow(clippy::too_many_arguments)]
fn ospfv3_prefix_attachment_vertex(
    scope: &LogicalTopologyScope,
    vertices: &mut BTreeMap<String, LogicalTopologyVertex>,
    limits: LogicalTopologyResourceLimits,
    omitted_vertices: &mut usize,
    evidence_ref: &str,
    prefix: &LinkStatePrefix,
    advertiser_vertex_id: &str,
    router_references: &BTreeMap<(String, String), Vec<(&'static str, bool)>>,
    network_references: &BTreeMap<(String, String), Vec<(&'static str, bool)>>,
    intra_area_prefix_lsa: bool,
) -> Option<(String, &'static str)> {
    if !intra_area_prefix_lsa {
        return Some((
            advertiser_vertex_id.to_string(),
            "direct_advertising_lsa_prefix_attachment",
        ));
    }
    let reference_type = prefix.referenced_lsa_type.as_deref();
    let reference_adv = prefix.referenced_advertising_router.as_deref();
    let reference_id = prefix.referenced_link_state_id.as_deref();
    let unresolved_identity = format!(
        "ospfv3-prefix-reference/{}/{}/{}",
        reference_type.unwrap_or("missing-type"),
        reference_adv.unwrap_or("missing-advertiser"),
        reference_id.unwrap_or("missing-link-state-id")
    );
    let mut unresolved = |state: &'static str| {
        add_vertex(
            scope,
            vertices,
            LogicalVertexKind::Unresolved,
            &unresolved_identity,
            "ospfv3_missing_conflicting_expired_or_uninterpretable_lsa_reference",
            true,
            None,
            evidence_ref,
            limits.max_vertices,
            omitted_vertices,
        )
        .map(|vertex| (vertex, state))
    };
    match (reference_type, reference_adv, reference_id) {
        (Some(reference_type), Some(reference_adv), Some(reference_id))
            if reference_type.to_ascii_lowercase().contains("network") =>
        {
            let key = (reference_adv.to_string(), reference_id.to_string());
            match network_references.get(&key) {
                Some(states)
                    if states
                        .iter()
                        .any(|(state, _)| *state == "current_at_analysis_time")
                        && states.iter().all(|(state, identity_conflict)| {
                            *state == "current_at_analysis_time" && !identity_conflict
                        }) =>
                {
                    let identity = ospfv3_transit_network_identity(reference_adv, reference_id);
                    add_vertex(
                        scope,
                        vertices,
                        LogicalVertexKind::OspfTransitNetwork,
                        &identity,
                        "ospfv3_dr_router_id_and_interface_id",
                        false,
                        None,
                        evidence_ref,
                        limits.max_vertices,
                        omitted_vertices,
                    )
                    .map(|vertex| (vertex, "resolved_referenced_network_lsa_attachment"))
                }
                Some(_) => unresolved("referenced_network_lsa_conflicting_or_expired"),
                None => unresolved("referenced_network_lsa_missing"),
            }
        }
        (Some(reference_type), Some(reference_adv), Some(reference_id))
            if reference_type.to_ascii_lowercase().contains("router") =>
        {
            let key = (reference_adv.to_string(), reference_id.to_string());
            match router_references.get(&key) {
                Some(states)
                    if states
                        .iter()
                        .any(|(state, _)| *state == "current_at_analysis_time")
                        && states.iter().all(|(state, identity_conflict)| {
                            *state == "current_at_analysis_time" && !identity_conflict
                        }) =>
                {
                    add_vertex(
                        scope,
                        vertices,
                        LogicalVertexKind::OspfRouter,
                        reference_adv,
                        "ospfv3_router_id",
                        false,
                        None,
                        evidence_ref,
                        limits.max_vertices,
                        omitted_vertices,
                    )
                    .map(|vertex| (vertex, "resolved_referenced_router_lsa_attachment"))
                }
                Some(_) => unresolved("referenced_router_lsa_conflicting_or_expired"),
                None => unresolved("referenced_router_lsa_missing"),
            }
        }
        (Some(_), Some(_), _) => unresolved("referenced_lsa_type_uninterpretable"),
        _ => unresolved("referenced_lsa_identity_incomplete"),
    }
}

/// Derive one bounded logical topology from advertisements already selected
/// for one compatible scope. Incompatible, expired, purged or conflicting
/// advertisements are counted and excluded rather than silently reinterpreted.
pub fn derive_logical_topology(input: LogicalTopologyInput<'_>) -> LogicalTopology {
    let entries = input.entries;
    let mut scope = input.scope;
    if scope.protocol == IgpProtocol::Isis && scope.topology_id.is_none() {
        scope.topology_id = Some("0".into());
    }
    let mut vertices = BTreeMap::new();
    let mut edges = Vec::new();
    let mut prefixes = Vec::new();
    let mut warnings = Vec::new();
    let mut compatible_count = 0usize;
    let mut excluded = 0usize;
    let mut incompatible = 0usize;
    let mut unknown_lifetime = 0usize;
    let mut omitted_vertices = 0usize;
    let mut omitted_edges = 0usize;
    let mut omitted_prefixes = 0usize;
    let mut unknown_topology_memberships = 0usize;
    let mut conflicting_topology_memberships = 0usize;
    let limits = input.resource_limits;
    let mut unresolved_identity = false;
    let provenance_restricted = matches!(
        input.source_qualification.as_str(),
        "mixed_retained_family_provenance"
            | "no_selected_retained_lsdb_evidence"
            | "unknown_retained_family_provenance"
    );

    let mut ospfv3_router_references: BTreeMap<(String, String), Vec<(&'static str, bool)>> =
        BTreeMap::new();
    let mut ospfv3_network_references: BTreeMap<(String, String), Vec<(&'static str, bool)>> =
        BTreeMap::new();
    if scope.protocol == IgpProtocol::Ospfv3 {
        let fallback_observation_time_ns = input
            .observation_completed_at_ns
            .or(input.observation_started_at_ns);
        for candidate in entries {
            if !compatible(candidate, &scope) {
                continue;
            }
            let temporal = advertisement_temporal_state(
                candidate,
                input.analysis_time_ns,
                fallback_observation_time_ns,
            );
            match candidate.lsa_type.as_deref() {
                Some("router") | Some("network") => {
                    let canonical_link_state_id =
                        crate::igp::canonical_ospfv3_interface_id(&candidate.lsa_lsp_identity)
                            .unwrap_or_else(|| candidate.lsa_lsp_identity.clone());
                    let key = (
                        candidate.advertising_router_or_system.clone(),
                        canonical_link_state_id,
                    );
                    if candidate.lsa_type.as_deref() == Some("router") {
                        ospfv3_router_references
                            .entry(key)
                            .or_default()
                            .push((temporal, candidate.identity_conflict));
                    } else {
                        ospfv3_network_references
                            .entry(key)
                            .or_default()
                            .push((temporal, candidate.identity_conflict));
                    }
                }
                _ => {}
            }
        }
    }

    let mut ordered: Vec<&LinkStateEvidence> = entries.iter().collect();
    ordered.sort_by_key(|entry| evidence_ref(entry));
    for entry in ordered {
        if !compatible(entry, &scope) {
            incompatible += 1;
            continue;
        }
        compatible_count += 1;
        let fallback_observation_time_ns = input
            .observation_completed_at_ns
            .or(input.observation_started_at_ns);
        let temporal_state = advertisement_temporal_state(
            entry,
            input.analysis_time_ns,
            fallback_observation_time_ns,
        );
        if !active_at(entry, input.analysis_time_ns, fallback_observation_time_ns) {
            if matches!(
                temporal_state,
                "missing_lifetime_evidence"
                    | "missing_observation_time"
                    | "unknown_capture_lifecycle"
            ) {
                unknown_lifetime += 1;
            }
            excluded += 1;
            continue;
        }
        if entry.identity_completeness != IgpIdentityCompleteness::TopologyEligible {
            unresolved_identity = true;
        }
        // The pinned FRR OSPFv3 operational commands do not expose the OSPFv3
        // protocol Instance ID. Absence is not instance zero; consequently a
        // complete graph or definitive cross-instance shortest path cannot be
        // claimed even when every decoded record is otherwise topology-eligible.
        if entry.protocol == IgpProtocol::Ospfv3 && entry.ospfv3_instance_id.is_none() {
            unresolved_identity = true;
        }
        let reference = evidence_ref(entry);
        match entry.protocol {
            IgpProtocol::Ospfv2 => {
                let advertiser_kind = LogicalVertexKind::OspfRouter;
                let advertiser_key = vertex_id(
                    &scope,
                    &advertiser_kind,
                    &entry.advertising_router_or_system,
                );
                if vertices.len() >= limits.max_vertices && !vertices.contains_key(&advertiser_key)
                {
                    omitted_vertices += 1;
                    continue;
                }
                let advertiser_id = vertex_or_continue!(add_vertex(
                    &scope,
                    &mut vertices,
                    advertiser_kind,
                    &entry.advertising_router_or_system,
                    "ospf_router_id",
                    entry.advertising_identity_kind.as_deref() != Some("ospf_router_id"),
                    None,
                    &reference,
                    limits.max_vertices,
                    &mut omitted_vertices,
                ));
                attach_node_segment_routing(
                    &mut vertices,
                    &advertiser_id,
                    &entry.segment_routing,
                    &reference,
                    None,
                    entry.provenance.parser_revision == crate::igp::IGP_PARSER_REVISION,
                );
                let source_id = if entry.lsa_type.as_deref() == Some("network") {
                    let network_key = vertex_id(
                        &scope,
                        &LogicalVertexKind::OspfTransitNetwork,
                        &entry.lsa_lsp_identity,
                    );
                    if vertices.len() >= limits.max_vertices && !vertices.contains_key(&network_key)
                    {
                        omitted_vertices += 1;
                        continue;
                    }
                    vertex_or_continue!(add_vertex(
                        &scope,
                        &mut vertices,
                        LogicalVertexKind::OspfTransitNetwork,
                        &entry.lsa_lsp_identity,
                        "ospf_designated_router_interface_address",
                        false,
                        None,
                        &reference,
                        limits.max_vertices,
                        &mut omitted_vertices,
                    ))
                } else {
                    advertiser_id.clone()
                };
                for relationship in &entry.advertised_relationships {
                    if relationship.relationship_type == "stub_network" {
                        continue;
                    }
                    let relationship_topology = topology_value(
                        relationship.topology_id.as_ref(),
                        relationship.topology_id_numeric,
                    );
                    if relationship_topology != scope.topology_id {
                        continue;
                    }
                    let (target_kind, target_identity, target_unresolved) =
                        match relationship.relationship_type.as_str() {
                            "point_to_point" | "virtual_link" => (
                                LogicalVertexKind::OspfRouter,
                                relationship.remote_identity.as_str(),
                                relationship.identity_kind != "ospf_router_id",
                            ),
                            "transit_network" => (
                                LogicalVertexKind::OspfTransitNetwork,
                                relationship.remote_identity.as_str(),
                                relationship.identity_kind
                                    != "ospf_designated_router_interface_address",
                            ),
                            "attachedRouter" | "attached_router" => (
                                LogicalVertexKind::OspfRouter,
                                relationship.remote_identity.as_str(),
                                relationship.identity_kind != "ospf_router_id",
                            ),
                            _ => (
                                LogicalVertexKind::Unresolved,
                                relationship.remote_identity.as_str(),
                                true,
                            ),
                        };
                    if vertices.len() >= limits.max_vertices
                        && !vertices.contains_key(&vertex_id(&scope, &target_kind, target_identity))
                    {
                        omitted_vertices += 1;
                        continue;
                    }
                    let target = vertex_or_continue!(add_vertex(
                        &scope,
                        &mut vertices,
                        target_kind,
                        target_identity,
                        &relationship.identity_kind,
                        target_unresolved,
                        None,
                        &reference,
                        limits.max_vertices,
                        &mut omitted_vertices,
                    ));
                    let metric_source = if entry.lsa_type.as_deref() == Some("network") {
                        "ospf_network_lsa_zero_cost_attachment"
                    } else {
                        "advertised_metric"
                    };
                    let metric = if entry.lsa_type.as_deref() == Some("network") {
                        Some(relationship.metric.unwrap_or(0))
                    } else {
                        relationship.metric
                    };
                    let status = if target_unresolved {
                        unresolved_identity = true;
                        "unresolved_advertiser_or_target_identity"
                    } else {
                        "advertised_logical_relationship"
                    };
                    push_edge(
                        &mut edges,
                        &mut omitted_edges,
                        limits.max_edges,
                        source_id.clone(),
                        target,
                        &relationship.relationship_type,
                        metric,
                        metric_source,
                        relationship_topology,
                        relationship.local_interface_address.clone(),
                        relationship.remote_interface_address.clone(),
                        None,
                        None,
                        status,
                        reference.clone(),
                        relationship.traffic_engineering.clone(),
                        relationship.segment_routing.clone(),
                    );
                }
                for prefix in &entry.reachability_prefixes {
                    let prefix_topology =
                        topology_value(prefix.topology_id.as_ref(), prefix.topology_id_numeric);
                    if prefix_topology != scope.topology_id {
                        continue;
                    }
                    if prefixes.len() >= limits.max_prefixes {
                        omitted_prefixes += 1;
                        continue;
                    }
                    prefixes.push(LogicalTopologyPrefix {
                        prefix: prefix.prefix.clone(),
                        advertiser_vertex_id: advertiser_id.clone(),
                        metric: prefix.metric,
                        external: prefix.external,
                        address_family: prefix.address_family.clone(),
                        topology_id: prefix_topology,
                        segment_routing: prefix.segment_routing.clone(),
                        attachment_state: Some("direct_advertising_lsa_prefix_attachment".into()),
                        referenced_lsa_type: prefix.referenced_lsa_type.clone(),
                        referenced_link_state_id: prefix.referenced_link_state_id.clone(),
                        referenced_advertising_router: prefix.referenced_advertising_router.clone(),
                        evidence_refs: vec![reference.clone()],
                    });
                }
            }
            IgpProtocol::Ospfv3 => {
                let advertiser_kind = LogicalVertexKind::OspfRouter;
                let advertiser_key = vertex_id(
                    &scope,
                    &advertiser_kind,
                    &entry.advertising_router_or_system,
                );
                if vertices.len() >= limits.max_vertices && !vertices.contains_key(&advertiser_key)
                {
                    omitted_vertices += 1;
                    continue;
                }
                let advertiser_id = vertex_or_continue!(add_vertex(
                    &scope,
                    &mut vertices,
                    advertiser_kind,
                    &entry.advertising_router_or_system,
                    "ospfv3_router_id",
                    entry.advertising_identity_kind.as_deref() != Some("ospf_router_id"),
                    None,
                    &reference,
                    limits.max_vertices,
                    &mut omitted_vertices,
                ));
                attach_node_segment_routing(
                    &mut vertices,
                    &advertiser_id,
                    &entry.segment_routing,
                    &reference,
                    None,
                    entry.provenance.parser_revision == crate::igp::IGP_PARSER_REVISION,
                );
                let network_identity = if entry.lsa_type.as_deref() == Some("network") {
                    Some(ospfv3_transit_network_identity(
                        &entry.advertising_router_or_system,
                        &entry.lsa_lsp_identity,
                    ))
                } else {
                    None
                };
                let source_id = if let Some(network_identity) = network_identity.as_deref() {
                    let network_key = vertex_id(
                        &scope,
                        &LogicalVertexKind::OspfTransitNetwork,
                        network_identity,
                    );
                    if vertices.len() >= limits.max_vertices && !vertices.contains_key(&network_key)
                    {
                        omitted_vertices += 1;
                        continue;
                    }
                    vertex_or_continue!(add_vertex(
                        &scope,
                        &mut vertices,
                        LogicalVertexKind::OspfTransitNetwork,
                        network_identity,
                        "ospfv3_dr_router_id_and_interface_id",
                        false,
                        None,
                        &reference,
                        limits.max_vertices,
                        &mut omitted_vertices,
                    ))
                } else {
                    advertiser_id.clone()
                };
                for relationship in &entry.advertised_relationships {
                    if matches!(
                        relationship.relationship_type.as_str(),
                        "stub_network" | "inter_area_router_reachability"
                    ) {
                        continue;
                    }
                    let (target_kind, target_identity, target_unresolved) =
                        match relationship.relationship_type.as_str() {
                            "point_to_point" | "virtual_link" | "attached_router" => (
                                LogicalVertexKind::OspfRouter,
                                relationship.remote_identity.as_str(),
                                relationship.identity_kind != "ospfv3_router_id",
                            ),
                            "transit_network" => (
                                LogicalVertexKind::OspfTransitNetwork,
                                relationship.remote_identity.as_str(),
                                relationship.identity_kind
                                    != "ospfv3_transit_network_router_and_interface_id",
                            ),
                            _ => (
                                LogicalVertexKind::Unresolved,
                                relationship.remote_identity.as_str(),
                                true,
                            ),
                        };
                    if vertices.len() >= limits.max_vertices
                        && !vertices.contains_key(&vertex_id(&scope, &target_kind, target_identity))
                    {
                        omitted_vertices += 1;
                        continue;
                    }
                    let target = vertex_or_continue!(add_vertex(
                        &scope,
                        &mut vertices,
                        target_kind,
                        target_identity,
                        &relationship.identity_kind,
                        target_unresolved,
                        None,
                        &reference,
                        limits.max_vertices,
                        &mut omitted_vertices,
                    ));
                    let metric = if entry.lsa_type.as_deref() == Some("network") {
                        Some(relationship.metric.unwrap_or(0))
                    } else {
                        relationship.metric
                    };
                    let metric_source = if entry.lsa_type.as_deref() == Some("network") {
                        "ospfv3_network_lsa_zero_cost_attachment"
                    } else {
                        "advertised_metric"
                    };
                    let status = if target_unresolved {
                        unresolved_identity = true;
                        "unresolved_advertiser_or_target_identity"
                    } else {
                        "advertised_logical_relationship"
                    };
                    push_edge(
                        &mut edges,
                        &mut omitted_edges,
                        limits.max_edges,
                        source_id.clone(),
                        target,
                        &relationship.relationship_type,
                        metric,
                        metric_source,
                        None,
                        relationship.local_interface_address.clone(),
                        relationship.remote_interface_address.clone(),
                        extension_string(&relationship.extensions, "localInterfaceId"),
                        extension_string(&relationship.extensions, "neighborInterfaceId"),
                        status,
                        reference.clone(),
                        relationship.traffic_engineering.clone(),
                        relationship.segment_routing.clone(),
                    );
                }
                for prefix in &entry.reachability_prefixes {
                    if prefixes.len() >= limits.max_prefixes {
                        omitted_prefixes += 1;
                        continue;
                    }
                    let Some((prefix_vertex, attachment_state)) = ospfv3_prefix_attachment_vertex(
                        &scope,
                        &mut vertices,
                        limits,
                        &mut omitted_vertices,
                        &reference,
                        prefix,
                        &advertiser_id,
                        &ospfv3_router_references,
                        &ospfv3_network_references,
                        entry.lsa_type.as_deref() == Some("intra_area_prefix"),
                    ) else {
                        omitted_prefixes += 1;
                        continue;
                    };
                    if attachment_state != "resolved_referenced_network_lsa_attachment"
                        && attachment_state != "resolved_referenced_router_lsa_attachment"
                        && entry.lsa_type.as_deref() == Some("intra_area_prefix")
                    {
                        unresolved_identity = true;
                    }
                    prefixes.push(LogicalTopologyPrefix {
                        prefix: prefix.prefix.clone(),
                        advertiser_vertex_id: prefix_vertex,
                        metric: prefix.metric,
                        external: prefix.external,
                        address_family: prefix.address_family.clone(),
                        topology_id: None,
                        segment_routing: prefix.segment_routing.clone(),
                        attachment_state: Some(attachment_state.into()),
                        referenced_lsa_type: prefix.referenced_lsa_type.clone(),
                        referenced_link_state_id: prefix.referenced_link_state_id.clone(),
                        referenced_advertising_router: prefix.referenced_advertising_router.clone(),
                        evidence_refs: vec![reference.clone()],
                    });
                }
            }
            IgpProtocol::Isis => {
                let pseudonode = entry.pseudonode_id.as_deref().unwrap_or("00");
                let source_identity = if pseudonode != "00" {
                    format!("{}.{}", entry.advertising_router_or_system, pseudonode)
                } else {
                    entry.advertising_router_or_system.clone()
                };
                let (source_kind, canonical_source, source_unresolved) =
                    isis_vertex(&source_identity);
                if vertices.len() >= limits.max_vertices
                    && !vertices.contains_key(&vertex_id(&scope, &source_kind, &canonical_source))
                {
                    omitted_vertices += 1;
                    continue;
                }
                let source_id = vertex_or_continue!(add_vertex(
                    &scope,
                    &mut vertices,
                    source_kind,
                    &canonical_source,
                    entry
                        .advertising_identity_kind
                        .as_deref()
                        .unwrap_or("unresolved_isis_identity"),
                    source_unresolved
                        || entry.advertising_identity_kind.as_deref() != Some("isis_system_id"),
                    entry.fragment_id.as_deref(),
                    &reference,
                    limits.max_vertices,
                    &mut omitted_vertices,
                ));
                attach_node_segment_routing(
                    &mut vertices,
                    &source_id,
                    &entry.segment_routing,
                    &reference,
                    entry.fragment_id.as_deref(),
                    entry.provenance.parser_revision == crate::igp::IGP_PARSER_REVISION,
                );
                for relationship in &entry.advertised_relationships {
                    let relationship_topology = topology_value(
                        relationship.topology_id.as_ref(),
                        relationship.topology_id_numeric,
                    );
                    match isis_topology_selection(
                        relationship.topology_membership.as_ref(),
                        &relationship_topology,
                        &scope.topology_id,
                    ) {
                        "selected" => {}
                        "confirmed_different_topology" => continue,
                        "conflicting" => {
                            conflicting_topology_memberships += 1;
                            continue;
                        }
                        _ => {
                            unknown_topology_memberships += 1;
                            continue;
                        }
                    }
                    let (target_kind, target_identity, target_unresolved) =
                        isis_vertex(&relationship.remote_identity);
                    if vertices.len() >= limits.max_vertices
                        && !vertices.contains_key(&vertex_id(
                            &scope,
                            &target_kind,
                            &target_identity,
                        ))
                    {
                        omitted_vertices += 1;
                        continue;
                    }
                    let target = vertex_or_continue!(add_vertex(
                        &scope,
                        &mut vertices,
                        target_kind,
                        &target_identity,
                        &relationship.identity_kind,
                        target_unresolved,
                        None,
                        &reference,
                        limits.max_vertices,
                        &mut omitted_vertices,
                    ));
                    let status = if source_unresolved || target_unresolved {
                        unresolved_identity = true;
                        "unresolved_advertiser_or_target_identity"
                    } else {
                        "advertised_logical_relationship"
                    };
                    push_edge(
                        &mut edges,
                        &mut omitted_edges,
                        limits.max_edges,
                        source_id.clone(),
                        target,
                        &relationship.relationship_type,
                        relationship.metric,
                        "advertised_metric",
                        relationship_topology,
                        relationship.local_interface_address.clone(),
                        relationship.remote_interface_address.clone(),
                        None,
                        None,
                        status,
                        reference.clone(),
                        relationship.traffic_engineering.clone(),
                        relationship.segment_routing.clone(),
                    );
                }
                for prefix in &entry.reachability_prefixes {
                    let prefix_topology =
                        topology_value(prefix.topology_id.as_ref(), prefix.topology_id_numeric);
                    match isis_topology_selection(
                        prefix.topology_membership.as_ref(),
                        &prefix_topology,
                        &scope.topology_id,
                    ) {
                        "selected" => {}
                        "confirmed_different_topology" => continue,
                        "conflicting" => {
                            conflicting_topology_memberships += 1;
                            continue;
                        }
                        _ => {
                            unknown_topology_memberships += 1;
                            continue;
                        }
                    }
                    if prefixes.len() >= limits.max_prefixes {
                        omitted_prefixes += 1;
                        continue;
                    }
                    prefixes.push(LogicalTopologyPrefix {
                        prefix: prefix.prefix.clone(),
                        advertiser_vertex_id: source_id.clone(),
                        metric: prefix.metric,
                        external: prefix.external,
                        address_family: prefix.address_family.clone(),
                        topology_id: prefix_topology,
                        segment_routing: prefix.segment_routing.clone(),
                        attachment_state: Some("direct_advertising_lsa_prefix_attachment".into()),
                        referenced_lsa_type: prefix.referenced_lsa_type.clone(),
                        referenced_link_state_id: prefix.referenced_link_state_id.clone(),
                        referenced_advertising_router: prefix.referenced_advertising_router.clone(),
                        evidence_refs: vec![reference.clone()],
                    });
                }
            }
        }
    }

    edges.sort_by(|left, right| left.id.cmp(&right.id));
    prefixes.sort_by(|left, right| {
        (&left.prefix, &left.advertiser_vertex_id, left.metric).cmp(&(
            &right.prefix,
            &right.advertiser_vertex_id,
            right.metric,
        ))
    });
    if compatible_count == 0 {
        warnings.push("no compatible advertisements were available for the selected scope".into());
    }
    if excluded > 0 {
        warnings.push(
            "expired, purged, MaxAge or conflicting advertisements were excluded from current logical topology"
                .into(),
        );
    }
    if unresolved_identity {
        warnings.push(
            "one or more advertisements have unresolved scoped identity; topology is provisional"
                .into(),
        );
    }
    if scope.protocol == IgpProtocol::Ospfv3
        && entries.iter().any(|entry| {
            entry.protocol == IgpProtocol::Ospfv3 && entry.ospfv3_instance_id.is_none()
        })
    {
        warnings.push(
            "OSPFv3 Instance ID is unavailable in the pinned acquisition source; results are exploratory within the default-VRF IPv6 acquisition contract only"
                .into(),
        );
    }
    if unknown_topology_memberships > 0 || conflicting_topology_memberships > 0 {
        warnings.push(
            "unknown or conflicting IS-IS topology membership restricts analytical completeness"
                .into(),
        );
    }
    if input.legacy_parser_revision_entries > 0 {
        warnings.push(
            "selected evidence includes a legacy compatible parser revision; current-normalizer topology semantics are restricted"
                .into(),
        );
    }
    if provenance_restricted {
        warnings.push(
            "selected retained family provenance is absent or mixed; topology qualification is provisional"
                .into(),
        );
    }
    if omitted_vertices > 0 || omitted_edges > 0 || omitted_prefixes > 0 {
        warnings.push("logical topology output reached a resource bound".into());
    }
    let vertex_evidence_omitted = vertices
        .values()
        .map(|vertex| vertex.evidence_refs_omitted)
        .sum::<usize>();
    let input_limited = input.population_coverage != ScopedPopulationCoverage::Complete
        || input.declared_scope != AcquisitionScopeContract::CompleteScopedTable
        || input.normalization_omissions > 0
        || input.retention_omissions > 0
        || input.input_conflicts > 0
        || provenance_restricted
        || unknown_topology_memberships > 0
        || conflicting_topology_memberships > 0
        || input.legacy_parser_revision_entries > 0
        || vertex_evidence_omitted > 0;
    let experimental_current = input.analysis_mode == "current_operational"
        && input.source_qualification != "feature_qualified_operational_acquisition";
    let eligibility = if compatible_count == 0 {
        "unresolved_no_compatible_evidence"
    } else if unresolved_identity
        || omitted_edges > 0
        || omitted_vertices > 0
        || omitted_prefixes > 0
        || excluded == compatible_count
        || input_limited
    {
        "provisional_incomplete_or_unresolved_identity"
    } else if input.analysis_mode == "current_operational"
        && input.observation_freshness != "current"
    {
        "provisional_current_operational_evidence_stale_or_unknown"
    } else if experimental_current {
        "provisional_current_operational_source_not_live_qualified"
    } else {
        "logical_topology_derived_from_compatible_lsdb_evidence"
    };
    LogicalTopology {
        scope,
        vertices: vertices.into_values().collect(),
        edges,
        prefixes,
        construction_eligibility: eligibility.into(),
        evidence_boundary:
            "advertised_logical_topology_not_physical_connectivity_not_forwarding_state".into(),
        analysis_time_ns: input.analysis_time_ns,
        analysis_mode: input.analysis_mode,
        source_qualification: input.source_qualification,
        observation_freshness: input.observation_freshness.clone(),
        population_coverage: input.population_coverage,
        declared_scope: input.declared_scope,
        capture_identity: input.capture_identity,
        input_advertisements: entries.len(),
        compatible_advertisements: compatible_count,
        incompatible_advertisements: incompatible,
        excluded_advertisements: excluded,
        unknown_lifetime_advertisements: unknown_lifetime,
        omitted_vertices,
        omitted_edges,
        omitted_prefixes,
        unknown_topology_memberships,
        conflicting_topology_memberships,
        legacy_parser_revision_entries: input.legacy_parser_revision_entries,
        warnings,
    }
}

/// Return the deterministic protocol scope represented by one LSDB entry.
/// Callers can use this as a query filter when no narrower scope was supplied.
pub fn scope_for_entry(entry: &LinkStateEvidence) -> LogicalTopologyScope {
    LogicalTopologyScope {
        protocol: entry.protocol,
        network_namespace: entry.network_namespace.clone(),
        network_instance: entry.network_instance.clone(),
        protocol_instance: entry.protocol_instance.clone(),
        area: entry.area.clone(),
        level: entry.level,
        topology_id: topology_value(entry.topology_id.as_ref(), entry.topology_id_numeric),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn topology_input<'a>(
        entries: &'a [LinkStateEvidence],
        scope: LogicalTopologyScope,
    ) -> LogicalTopologyInput<'a> {
        LogicalTopologyInput {
            entries,
            scope,
            analysis_time_ns: 1_000_000_000,
            analysis_mode: "synthetic_control".into(),
            source_qualification: "synthetic_control".into(),
            observation_freshness: "synthetic_control".into(),
            population_coverage: ScopedPopulationCoverage::Complete,
            declared_scope: AcquisitionScopeContract::CompleteScopedTable,
            capture_identity: None,
            observation_started_at_ns: Some(1_000_000_000),
            observation_completed_at_ns: Some(1_000_000_000),
            normalization_omissions: 0,
            retention_omissions: 0,
            input_conflicts: 0,
            legacy_parser_revision_entries: 0,
            resource_limits: LogicalTopologyResourceLimits::default(),
        }
    }
    use crate::igp::{
        IgpCaptureContext, parse_frr_isis_lsdb, parse_frr_ospf_lsdb, parse_frr_ospfv3_lsdb,
    };

    fn context(command: &str) -> IgpCaptureContext {
        let mut context = IgpCaptureContext::new(command, "synthetic_integration_control");
        context.canonical_device = Some("fixture-device".into());
        context.protocol_instance = Some("0".into());
        context
    }

    #[test]
    fn ospf_transit_network_is_a_vertex_not_pairwise_physical_links() {
        let input = serde_json::json!({
            "default": {
                "vrfName": "default",
                "routerLinkStates": {"areas": {"0.0.0.0": [
                    {
                        "lsaAge": 1,
                        "linkStateId": "192.0.2.1",
                        "advertisingRouter": "192.0.2.1",
                        "lsaSeqNumber": "80000001",
                        "checksum": "aaaa",
                        "routerLinks": {
                            "link0": {
                                "linkType": "another Router (point-to-point)",
                                "neighborRouterId": "192.0.2.2",
                                "routerInterfaceAddress": "10.0.0.1",
                                "tos0Metric": 10
                            },
                            "link1": {
                                "linkType": "Transit Network",
                                "designatedRouterAddress": "10.0.0.2",
                                "routerInterfaceAddress": "10.0.0.1",
                                "tos0Metric": 5
                            }
                        }
                    }
                ]}},
                "networkLinkStates": {"areas": {"0.0.0.0": [
                    {
                        "lsaAge": 1,
                        "linkStateId": "10.0.0.2",
                        "advertisingRouter": "192.0.2.2",
                        "lsaSeqNumber": "80000001",
                        "checksum": "bbbb",
                        "attchedRouters": {
                            "192.0.2.1": {"attachedRouterId": "192.0.2.1"},
                            "192.0.2.2": {"attachedRouterId": "192.0.2.2"}
                        }
                    }
                ]}}
            }
        })
        .to_string();
        let parsed =
            parse_frr_ospf_lsdb(&context(crate::igp::FRR_OSPF_LSDB_COMMAND), &input).unwrap();
        let scope = LogicalTopologyScope {
            protocol: IgpProtocol::Ospfv2,
            network_namespace: "default".into(),
            network_instance: Some("default".into()),
            protocol_instance: Some("0".into()),
            area: Some("0.0.0.0".into()),
            level: None,
            topology_id: None,
        };
        let topology = derive_logical_topology(topology_input(&parsed.entries, scope));
        assert_eq!(
            topology
                .vertices
                .iter()
                .filter(|vertex| vertex.kind == LogicalVertexKind::OspfTransitNetwork)
                .count(),
            1
        );
        assert!(
            topology
                .edges
                .iter()
                .any(|edge| edge.relationship_type == "transit_network")
        );
        assert_eq!(
            topology
                .edges
                .iter()
                .filter(|edge| edge.relationship_type == "attachedRouter")
                .count(),
            2
        );
        assert!(
            !topology
                .edges
                .iter()
                .any(|edge| edge.relationship_type == "physical_link")
        );
    }

    #[test]
    fn isis_pseudonodes_levels_fragments_and_expired_lsp_are_distinct() {
        let input = serde_json::json!({
            "areas": [
                {
                    "area": {"name": "core"},
                    "levels": [
                        {
                            "id": 2,
                            "lsps": [
                                {
                                    "lsp": {"id": "0000.0000.0001.00-00"},
                                    "seqNumber": "0x00000001",
                                    "chksum": "0xaaaa",
                                    "holdtime": 1000,
                                    "extReach": [
                                        {"id": "0000.0000.0002.01", "metric": 10}
                                    ]
                                },
                                {
                                    "lsp": {"id": "0000.0000.0002.01-00"},
                                    "seqNumber": "0x00000001",
                                    "chksum": "0xbbbb",
                                    "holdtime": 1000,
                                    "extReach": [
                                        {"id": "0000.0000.0001.00", "metric": 20}
                                    ]
                                },
                                {
                                    "lsp": {"id": "0000.0000.0003.00-00"},
                                    "seqNumber": "0x00000001",
                                    "chksum": "0xcccc",
                                    "holdtime": "(0)",
                                    "extReach": [
                                        {"id": "0000.0000.0001.00", "metric": 30}
                                    ]
                                }
                            ]
                        }
                    ]
                }
            ]
        })
        .to_string();
        // IS-IS instance identity comes from the area tag; a contextual
        // protocol instance must not contradict it.
        let mut isis_context = IgpCaptureContext::new(
            crate::igp::FRR_ISIS_LSDB_COMMAND,
            "synthetic_integration_control",
        );
        isis_context.canonical_device = Some("fixture-device".into());
        let parsed = parse_frr_isis_lsdb(&isis_context, &input).unwrap();
        let scope = LogicalTopologyScope {
            protocol: IgpProtocol::Isis,
            network_namespace: "default".into(),
            network_instance: None,
            protocol_instance: Some("core".into()),
            area: None,
            level: Some(2),
            topology_id: None,
        };
        let topology = derive_logical_topology(topology_input(&parsed.entries, scope));
        assert!(
            topology
                .vertices
                .iter()
                .any(|vertex| vertex.kind == LogicalVertexKind::IsisPseudonode),
            "vertices: {:?}",
            topology
                .vertices
                .iter()
                .map(|v| (&v.kind, &v.identity))
                .collect::<Vec<_>>()
        );
        assert_eq!(topology.excluded_advertisements, 1);
        assert_eq!(topology.unknown_lifetime_advertisements, 0);
        assert!(!topology.edges.iter().any(|edge| edge.metric == Some(30)));
        assert!(
            topology
                .vertices
                .iter()
                .any(|vertex| !vertex.fragment_ids.is_empty())
        );
    }

    #[test]
    fn ospfv3_transit_topology_preserves_interface_ids_and_parallel_links() {
        let input = serde_json::json!({
            "areaScopedLinkStateDb": [{
                "areaId": "0.0.0.0",
                "lsa": [
                    {
                        "age": 1,
                        "type": "Router",
                        "linkStateId": "1",
                        "advertisingRouter": "192.0.2.1",
                        "lsSequenceNumber": 1,
                        "checksum": 1,
                        "length": 80,
                        "lsaDescription": [
                            {"type":"Point-To-Point","metric":10,"interfaceId":5,"neighborInterfaceId":6,"neighborRouterId":"192.0.2.2"},
                            {"type":"Point-To-Point","metric":11,"interfaceId":9,"neighborInterfaceId":10,"neighborRouterId":"192.0.2.2"},
                            {"type":"Transit-Network","metric":5,"interfaceId":7,"neighborInterfaceId":8,"neighborRouterId":"192.0.2.2"}
                        ]
                    },
                    {
                        "age": 1,
                        "type": "Network",
                        "linkStateId": "8",
                        "advertisingRouter": "192.0.2.2",
                        "lsSequenceNumber": 1,
                        "checksum": 2,
                        "length": 60,
                        "attachedRouter": ["192.0.2.1", "192.0.2.2"]
                    }
                ]
            }],
            "interfaceScopedLinkStateDb": [],
            "asScopedLinkStateDb": []
        })
        .to_string();
        let parsed =
            parse_frr_ospfv3_lsdb(&context(crate::igp::FRR_OSPFV3_LSDB_COMMAND), &input).unwrap();
        let scope = LogicalTopologyScope {
            protocol: IgpProtocol::Ospfv3,
            network_namespace: "default".into(),
            network_instance: Some("default".into()),
            protocol_instance: Some("0".into()),
            area: Some("0.0.0.0".into()),
            level: None,
            topology_id: None,
        };
        let topology = derive_logical_topology(topology_input(&parsed.entries, scope));
        let transit_vertices: Vec<_> = topology
            .vertices
            .iter()
            .filter(|vertex| vertex.kind == LogicalVertexKind::OspfTransitNetwork)
            .collect();
        assert_eq!(transit_vertices.len(), 1);
        assert_eq!(transit_vertices[0].identity, "192.0.2.2/8");
        let point_to_point: Vec<_> = topology
            .edges
            .iter()
            .filter(|edge| edge.relationship_type == "point_to_point")
            .collect();
        assert_eq!(point_to_point.len(), 2);
        assert_ne!(point_to_point[0].id, point_to_point[1].id);
        assert!(
            point_to_point
                .iter()
                .any(|edge| edge.local_interface_id.as_deref() == Some("5")
                    && edge.remote_interface_id.as_deref() == Some("6"))
        );
        assert!(
            point_to_point
                .iter()
                .any(|edge| edge.local_interface_id.as_deref() == Some("9")
                    && edge.remote_interface_id.as_deref() == Some("10"))
        );
        let transit = topology
            .edges
            .iter()
            .find(|edge| edge.relationship_type == "transit_network")
            .expect("transit attachment");
        assert_eq!(transit.local_interface_id.as_deref(), Some("7"));
        assert_eq!(transit.remote_interface_id.as_deref(), Some("8"));
        assert_eq!(
            topology
                .edges
                .iter()
                .filter(|edge| edge.relationship_type == "attached_router")
                .count(),
            2
        );
        assert_eq!(
            topology.construction_eligibility, "provisional_incomplete_or_unresolved_identity",
            "the fixed FRR OSPFv3 output does not expose instance ID, so derivation must remain provisional"
        );
        assert!(
            !topology
                .warnings
                .iter()
                .any(|warning| warning.contains("not yet implemented"))
        );
    }

    fn ospfv3_scope() -> LogicalTopologyScope {
        LogicalTopologyScope {
            protocol: IgpProtocol::Ospfv3,
            network_namespace: "default".into(),
            network_instance: Some("default".into()),
            protocol_instance: Some("0".into()),
            area: Some("0.0.0.0".into()),
            level: None,
            topology_id: None,
        }
    }

    #[test]
    fn ospfv3_intra_prefix_references_resolve_without_fabricating_attachment() {
        let input = serde_json::json!({
            "areaScopedLinkStateDb": [{
                "areaId": "0.0.0.0",
                "lsa": [
                    {"age":1,"type":"Router","linkStateId":"0.0.0.1","advertisingRouter":"192.0.2.1","lsSequenceNumber":1,"checksum":1,"length":60,"lsaDescription":[]},
                    {"age":1,"type":"Network","linkStateId":"0.0.0.8","advertisingRouter":"192.0.2.2","lsSequenceNumber":1,"checksum":2,"length":60,"attachedRouter":["192.0.2.1","192.0.2.2"]},
                    {"age":1,"type":"Intra-Prefix","linkStateId":"0.0.0.3","advertisingRouter":"192.0.2.1","lsSequenceNumber":1,"checksum":3,"length":72,"reference":"Network","referenceId":"8","referenceAdv":"192.0.2.2","prefix":[{"prefix":"2001:db8:8::/64","metric":10}]},
                    {"age":1,"type":"Intra-Prefix","linkStateId":"0.0.0.4","advertisingRouter":"192.0.2.1","lsSequenceNumber":1,"checksum":4,"length":72,"reference":"Router","referenceId":"0.0.0.1","referenceAdv":"192.0.2.1","prefix":[{"prefix":"2001:db8:1::/64","metric":10}]},
                    {"age":1,"type":"Intra-Prefix","linkStateId":"0.0.0.5","advertisingRouter":"192.0.2.1","lsSequenceNumber":1,"checksum":5,"length":72,"reference":"Network","referenceId":"9","referenceAdv":"192.0.2.2","prefix":[{"prefix":"2001:db8:9::/64","metric":10}]}
                ]
            }],
            "interfaceScopedLinkStateDb": [],
            "asScopedLinkStateDb": []
        })
        .to_string();
        let parsed =
            parse_frr_ospfv3_lsdb(&context(crate::igp::FRR_OSPFV3_LSDB_COMMAND), &input).unwrap();
        let topology = derive_logical_topology(topology_input(&parsed.entries, ospfv3_scope()));
        let network_vertex = topology
            .vertices
            .iter()
            .find(|vertex| vertex.kind == LogicalVertexKind::OspfTransitNetwork)
            .expect("referenced Network-LSA vertex");
        assert_eq!(network_vertex.identity, "192.0.2.2/8");
        let network_prefix = topology
            .prefixes
            .iter()
            .find(|prefix| prefix.prefix == "2001:db8:8::/64")
            .expect("network-referenced prefix");
        assert_eq!(network_prefix.advertiser_vertex_id, network_vertex.id);
        assert_eq!(
            network_prefix.attachment_state.as_deref(),
            Some("resolved_referenced_network_lsa_attachment")
        );
        let router_vertex = topology
            .vertices
            .iter()
            .find(|vertex| {
                vertex.kind == LogicalVertexKind::OspfRouter && vertex.identity == "192.0.2.1"
            })
            .expect("referenced Router-LSA vertex");
        let router_prefix = topology
            .prefixes
            .iter()
            .find(|prefix| prefix.prefix == "2001:db8:1::/64")
            .expect("router-referenced prefix");
        assert_eq!(router_prefix.advertiser_vertex_id, router_vertex.id);
        assert_eq!(
            router_prefix.attachment_state.as_deref(),
            Some("resolved_referenced_router_lsa_attachment")
        );
        let missing_prefix = topology
            .prefixes
            .iter()
            .find(|prefix| prefix.prefix == "2001:db8:9::/64")
            .expect("unresolved referenced prefix evidence");
        assert_eq!(
            missing_prefix.attachment_state.as_deref(),
            Some("referenced_network_lsa_missing")
        );
        assert_ne!(missing_prefix.advertiser_vertex_id, router_vertex.id);
        let unresolved_vertex = topology
            .vertices
            .iter()
            .find(|vertex| vertex.id == missing_prefix.advertiser_vertex_id)
            .expect("explicit unresolved reference vertex");
        assert!(unresolved_vertex.unresolved);
        assert_eq!(unresolved_vertex.kind, LogicalVertexKind::Unresolved);
    }

    #[test]
    fn ospfv3_unresolved_prefix_reference_cannot_bypass_vertex_bound() {
        let input = serde_json::json!({
            "areaScopedLinkStateDb": [{
                "areaId": "0.0.0.0",
                "lsa": [
                    {"age":1,"type":"Intra-Prefix","linkStateId":"0.0.0.5","advertisingRouter":"192.0.2.1","lsSequenceNumber":1,"checksum":5,"length":72,"reference":"Network","referenceId":"9","referenceAdv":"192.0.2.2","prefix":[{"prefix":"2001:db8:9::/64","metric":10}]}
                ]
            }],
            "interfaceScopedLinkStateDb": [],
            "asScopedLinkStateDb": []
        })
        .to_string();
        let parsed =
            parse_frr_ospfv3_lsdb(&context(crate::igp::FRR_OSPFV3_LSDB_COMMAND), &input).unwrap();
        let mut input = topology_input(&parsed.entries, ospfv3_scope());
        input.resource_limits.max_vertices = 1;
        let topology = derive_logical_topology(input);
        assert!(topology.vertices.len() <= 1);
        assert!(topology.prefixes.is_empty());
        assert_eq!(topology.omitted_prefixes, 1);
        assert!(topology.omitted_vertices > 0);
    }

    #[test]
    fn isis_node_sr_fragments_compose_only_compatible_evidence() {
        let derive = |first_base: u64, second_base: u64| {
            let input = serde_json::json!({
                "areas": [{
                    "area": {"name":"core"},
                    "levels": [{
                        "id": 2,
                        "lsps": [
                            {"lsp":{"id":"0000.0000.0002.00-00"},"seqNumber":"0x1","chksum":"0xaaaa","holdtime":1000,"segmentRoutingGb":{"ipv4":true,"globalBlockBase":first_base,"globalBlockRange":900},"segmentRoutingAlgorithm":{"0":"SPF"}},
                            {"lsp":{"id":"0000.0000.0002.00-01"},"seqNumber":"0x1","chksum":"0xbbbb","holdtime":1000,"segmentRoutingGb":{"ipv4":true,"globalBlockBase":second_base,"globalBlockRange":900},"segmentRoutingAlgorithm":{"0":"SPF"}}
                        ]
                    }]
                }]
            })
            .to_string();
            let mut isis_context = IgpCaptureContext::new(
                crate::igp::FRR_ISIS_LSDB_COMMAND,
                "synthetic_integration_control",
            );
            isis_context.canonical_device = Some("fixture-device".into());
            let parsed = parse_frr_isis_lsdb(&isis_context, &input).unwrap();
            let scope = LogicalTopologyScope {
                protocol: IgpProtocol::Isis,
                network_namespace: "default".into(),
                network_instance: None,
                protocol_instance: Some("core".into()),
                area: None,
                level: Some(2),
                topology_id: None,
            };
            derive_logical_topology(topology_input(&parsed.entries, scope))
        };

        let compatible = derive(100, 100);
        let vertex = compatible
            .vertices
            .iter()
            .find(|vertex| {
                vertex.kind == LogicalVertexKind::IsisSystem && vertex.identity == "0000.0000.0002"
            })
            .expect("IS-IS system vertex");
        assert_eq!(vertex.segment_routing_observations.len(), 2);
        assert!(vertex.segment_routing_conflicting_attributes.is_empty());
        assert_eq!(
            vertex
                .segment_routing
                .as_ref()
                .and_then(|sr| sr.srgb.as_ref())
                .map(|block| (block.base, block.range)),
            Some((100, 900))
        );

        let conflicting = derive(100, 200);
        let vertex = conflicting
            .vertices
            .iter()
            .find(|vertex| {
                vertex.kind == LogicalVertexKind::IsisSystem && vertex.identity == "0000.0000.0002"
            })
            .expect("IS-IS system vertex");
        assert_eq!(vertex.segment_routing_observations.len(), 2);
        assert!(
            vertex
                .segment_routing_conflicting_attributes
                .iter()
                .any(|attribute| attribute == "srgb")
        );
        assert!(
            vertex
                .segment_routing
                .as_ref()
                .is_none_or(|sr| sr.srgb.is_none()),
            "contradictory SRGB fragments must not be last-writer-wins"
        );
        assert_eq!(
            vertex.segment_routing_resolution_eligibility.as_deref(),
            Some("not_resolution_eligible_conflicting_node_sr_evidence")
        );
    }

    #[test]
    fn regression_node_sr_algorithm_fragments_distinguish_unknown_partial_and_conflicting_populations()
     {
        let derive = |second_algorithm: serde_json::Value| {
            let mut second = serde_json::json!({"lsp":{"id":"0000.0000.0002.00-01"},"seqNumber":"0x1","chksum":"0xbbbb","holdtime":1000,"segmentRoutingGb":{"ipv4":true,"globalBlockBase":16000,"globalBlockRange":1000}});
            if !second_algorithm.is_null() {
                second
                    .as_object_mut()
                    .unwrap()
                    .insert("segmentRoutingAlgorithm".into(), second_algorithm);
            }
            let input = serde_json::json!({
                "areas": [{
                    "area": {"name":"core"},
                    "levels": [{
                        "id": 2,
                        "lsps": [
                            {"lsp":{"id":"0000.0000.0002.00-00"},"seqNumber":"0x1","chksum":"0xaaaa","holdtime":1000,"segmentRoutingGb":{"ipv4":true,"globalBlockBase":16000,"globalBlockRange":1000},"segmentRoutingAlgorithm":{"0":"SPF"}},
                            second
                        ]
                    }]
                }]
            })
            .to_string();
            let mut isis_context = IgpCaptureContext::new(
                crate::igp::FRR_ISIS_LSDB_COMMAND,
                "synthetic_integration_control",
            );
            isis_context.canonical_device = Some("fixture-device".into());
            let parsed = parse_frr_isis_lsdb(&isis_context, &input).unwrap();
            let scope = LogicalTopologyScope {
                protocol: IgpProtocol::Isis,
                network_namespace: "default".into(),
                network_instance: None,
                protocol_instance: Some("core".into()),
                area: None,
                level: Some(2),
                topology_id: None,
            };
            derive_logical_topology(topology_input(&parsed.entries, scope))
        };
        let vertex: for<'a> fn(&'a LogicalTopology) -> &'a LogicalTopologyVertex = |topology| {
            topology
                .vertices
                .iter()
                .find(|vertex| {
                    vertex.kind == LogicalVertexKind::IsisSystem
                        && vertex.identity == "0000.0000.0002"
                })
                .expect("IS-IS system vertex")
        };

        // Renderer omission in one fragment is not a negative contradiction to
        // the complete population in another, but it also prevents positive
        // exclusion of unobserved nonzero algorithms from the composed node.
        let compatible = derive(serde_json::Value::Null);
        let compatible_vertex = vertex(&compatible);
        assert!(
            compatible_vertex
                .segment_routing_conflicting_attributes
                .is_empty()
        );
        let compatible_sr = compatible_vertex.segment_routing.as_ref().unwrap();
        assert_eq!(compatible_sr.algorithms.len(), 1);
        assert_eq!(
            compatible_sr.algorithm_population_coverage.as_deref(),
            Some(crate::igp::SR_ALGORITHM_POPULATION_RENDERER_OMITTED_UNKNOWN)
        );

        // Two positively complete but different populations cannot be unioned
        // into a larger population: each claims completeness for the same node.
        let conflicting = derive(serde_json::json!({"0":"SPF","128":"Flex-Algo-128"}));
        let conflicting_vertex = vertex(&conflicting);
        assert!(
            conflicting_vertex
                .segment_routing_conflicting_attributes
                .iter()
                .any(|attribute| attribute == "algorithms")
        );
        assert!(
            conflicting_vertex
                .segment_routing
                .as_ref()
                .is_none_or(|sr| sr.algorithms.is_empty())
        );
        assert_eq!(
            conflicting_vertex
                .segment_routing_resolution_eligibility
                .as_deref(),
            Some("not_resolution_eligible_conflicting_node_sr_evidence")
        );

        // Malformed/partially retained population evidence remains partial even
        // when another observation is complete; absent nonzero algorithms are
        // unknown rather than positively excluded under that partial coverage.
        let partial = derive(serde_json::json!({"0":"SPF","300":"unknown-algorithm"}));
        let partial_vertex = vertex(&partial);
        assert!(
            partial_vertex
                .segment_routing_conflicting_attributes
                .is_empty()
        );
        assert_eq!(
            partial_vertex
                .segment_routing
                .as_ref()
                .and_then(|sr| sr.algorithm_population_coverage.as_deref()),
            Some(crate::igp::SR_ALGORITHM_POPULATION_POSITIVE_PARTIAL)
        );
    }

    #[test]
    fn regression_legacy_parser_revision_sr_coverage_is_not_promoted_to_current_semantics() {
        let input = serde_json::json!({
            "areas": [{
                "area": {"name":"core"},
                "levels": [{
                    "id": 2,
                    "lsps": [{
                        "lsp":{"id":"0000.0000.0002.00-00"},
                        "seqNumber":"0x1",
                        "chksum":"0xaaaa",
                        "holdtime":1000,
                        "segmentRoutingGb":{"ipv4":true,"globalBlockBase":16000,"globalBlockRange":1000},
                        "segmentRoutingAlgorithm":{"0":"SPF"}
                    }]
                }]
            }]
        })
        .to_string();
        let mut isis_context = crate::igp::IgpCaptureContext::new(
            crate::igp::FRR_ISIS_LSDB_COMMAND,
            "synthetic_integration_control",
        );
        isis_context.canonical_device = Some("fixture-device".into());
        let mut parsed = parse_frr_isis_lsdb(&isis_context, &input).unwrap();
        std::sync::Arc::make_mut(&mut parsed.entries[0].provenance).parser_revision =
            "2026-11-29.operational-ospfv3-te-sr-v6".into();
        let scope = LogicalTopologyScope {
            protocol: IgpProtocol::Isis,
            network_namespace: "default".into(),
            network_instance: None,
            protocol_instance: Some("core".into()),
            area: None,
            level: Some(2),
            topology_id: None,
        };
        let mut input = topology_input(&parsed.entries, scope);
        input.legacy_parser_revision_entries = 1;
        let topology = derive_logical_topology(input);
        let vertex = topology
            .vertices
            .iter()
            .find(|vertex| {
                vertex.kind == LogicalVertexKind::IsisSystem && vertex.identity == "0000.0000.0002"
            })
            .expect("IS-IS system vertex");
        let observation = vertex
            .segment_routing_observations
            .first()
            .expect("legacy SR observation");
        assert!(!observation.population_coverage_semantics_current);
        assert_eq!(
            observation
                .segment_routing
                .algorithm_population_coverage
                .as_deref(),
            Some(crate::igp::SR_ALGORITHM_POPULATION_POSITIVE_COMPLETE),
            "the original historical fragment evidence remains visible"
        );
        let composed = vertex.segment_routing.as_ref().expect("composed node SR");
        assert_eq!(composed.algorithms.len(), 1);
        assert_ne!(
            composed.algorithm_population_coverage.as_deref(),
            Some(crate::igp::SR_ALGORITHM_POPULATION_POSITIVE_COMPLETE),
            "legacy v6 coverage must not become current positive-completeness authority"
        );
        assert_eq!(
            composed.srgb_population_coverage, None,
            "legacy range ordering remains unknown rather than current positive ordering evidence"
        );
        assert_eq!(topology.legacy_parser_revision_entries, 1);
    }

    fn simple_ospf_entries() -> Vec<LinkStateEvidence> {
        let input = serde_json::json!({
            "default": {
                "vrfName": "default",
                "routerLinkStates": {"areas": {"0.0.0.0": [
                    {
                        "lsaAge": 1,
                        "linkStateId": "192.0.2.1",
                        "advertisingRouter": "192.0.2.1",
                        "lsaSeqNumber": "80000001",
                        "checksum": "aaaa",
                        "routerLinks": {
                            "link0": {
                                "linkType": "another Router (point-to-point)",
                                "neighborRouterId": "192.0.2.2",
                                "routerInterfaceAddress": "10.0.0.1",
                                "tos0Metric": 10
                            }
                        }
                    }
                ]}}
            }
        })
        .to_string();
        parse_frr_ospf_lsdb(&context(crate::igp::FRR_OSPF_LSDB_COMMAND), &input)
            .unwrap()
            .entries
    }

    fn ospf_scope() -> LogicalTopologyScope {
        LogicalTopologyScope {
            protocol: IgpProtocol::Ospfv2,
            network_namespace: "default".into(),
            network_instance: Some("default".into()),
            protocol_instance: Some("0".into()),
            area: Some("0.0.0.0".into()),
            level: None,
            topology_id: None,
        }
    }

    #[test]
    fn advertisement_lifetime_is_evaluated_at_analysis_time() {
        let entries = simple_ospf_entries();
        let mut input = topology_input(&entries, ospf_scope());
        let valid = derive_logical_topology(topology_input(&entries, ospf_scope()));
        assert!(!valid.edges.is_empty());
        input.analysis_time_ns = 1_000_000_000 + 3_600_000_000_000;
        let expired = derive_logical_topology(input);
        assert!(expired.edges.is_empty());
        assert_eq!(
            expired.excluded_advertisements,
            expired.compatible_advertisements
        );
        assert_eq!(
            expired.construction_eligibility,
            "provisional_incomplete_or_unresolved_identity"
        );

        let mut future = topology_input(&entries, ospf_scope());
        future.analysis_time_ns = 999_999_999;
        let future_topology = derive_logical_topology(future);
        assert!(future_topology.edges.is_empty());

        let mut missing_lifetime = entries.clone();
        missing_lifetime[0].age_seconds = None;
        let unknown = derive_logical_topology(topology_input(&missing_lifetime, ospf_scope()));
        assert!(unknown.edges.is_empty());
        assert_eq!(unknown.unknown_lifetime_advertisements, 1);
    }

    #[test]
    fn scoped_vertex_identity_differs_across_independent_scopes() {
        let entries = simple_ospf_entries();
        let first = derive_logical_topology(topology_input(&entries, ospf_scope()));
        let mut second_scope = ospf_scope();
        second_scope.network_instance = Some("other-vrf".into());
        let second = derive_logical_topology(topology_input(&entries, second_scope));
        assert!(first.edges.is_empty() || second.edges.is_empty());
        let first_id = vertex_id(&ospf_scope(), &LogicalVertexKind::OspfRouter, "192.0.2.1");
        let second_id = vertex_id(
            &LogicalTopologyScope {
                network_instance: Some("other-vrf".into()),
                ..ospf_scope()
            },
            &LogicalVertexKind::OspfRouter,
            "192.0.2.1",
        );
        assert_ne!(first_id, second_id);
    }

    #[test]
    fn partial_input_contract_prevents_definitive_complete_topology() {
        let entries = simple_ospf_entries();
        let mut input = topology_input(&entries, ospf_scope());
        input.population_coverage = ScopedPopulationCoverage::Partial;
        let topology = derive_logical_topology(input);
        assert!(!topology.edges.is_empty());
        assert_eq!(
            topology.construction_eligibility,
            "provisional_incomplete_or_unresolved_identity"
        );
    }

    #[test]
    fn logical_edge_identity_is_stable_across_metric_change_but_unresolved_parallel_evidence_is_not_collapsed()
     {
        let entries = simple_ospf_entries();
        let first = derive_logical_topology(topology_input(&entries, ospf_scope()));
        let mut changed = entries.clone();
        changed[0].advertised_relationships[0].metric = Some(99);
        let second = derive_logical_topology(topology_input(&changed, ospf_scope()));
        assert_eq!(first.edges.len(), 1);
        assert_eq!(second.edges.len(), 1);
        assert_eq!(
            first.edges[0].id, second.edges[0].id,
            "a metric observation change must not manufacture a different logical relationship identity"
        );

        let mut incomplete_a = entries.clone();
        incomplete_a[0].advertised_relationships[0].local_interface_address = None;
        incomplete_a[0].advertised_relationships[0].remote_interface_address = None;
        let mut incomplete_b = incomplete_a.clone();
        incomplete_b[0].sequence = Some("80000002".into());
        let a = derive_logical_topology(topology_input(&incomplete_a, ospf_scope()));
        let b = derive_logical_topology(topology_input(&incomplete_b, ospf_scope()));
        assert_ne!(
            a.edges[0].id, b.edges[0].id,
            "parallel/unresolved advertisements without interface identity must not silently collapse"
        );
    }

    #[test]
    fn unknown_isis_topology_membership_restricts_spf_analytical_completeness() {
        let input = serde_json::json!({
            "areas": [{
                "area": {"name": "core"},
                "levels": [{
                    "id": 2,
                    "lsps": [{
                        "lsp": {"id": "0000.0000.0002.00-00"},
                        "seqNumber": "0x00000001",
                        "chksum": "0xaaaa",
                        "holdtime": 1000,
                        "mt": [{"mtid": 2, "mtDescription": "ipv6-unicast"}],
                        "extReach": [
                            {"mtId": "MT", "mtName": "missing-mapping", "id": "0000.0000.0001.00", "metric": 1},
                            {"mtId": "MT", "mtName": "ipv6-unicast", "id": "0000.0000.0001.00", "metric": 10},
                            {"mtId": "Extended", "id": "0000.0000.0001.00", "metric": 10}
                        ]
                    }]
                }]
            }]
        })
        .to_string();
        let mut isis_context = IgpCaptureContext::new(
            crate::igp::FRR_ISIS_LSDB_COMMAND,
            "synthetic_integration_control",
        );
        isis_context.canonical_device = Some("fixture-device".into());
        let parsed = parse_frr_isis_lsdb(&isis_context, &input).unwrap();
        assert_eq!(
            parsed.entries[0].advertised_relationships[0].topology_membership,
            Some(crate::igp::TopologyMembershipState::Unknown)
        );
        let scope = LogicalTopologyScope {
            protocol: IgpProtocol::Isis,
            network_namespace: "default".into(),
            network_instance: None,
            protocol_instance: Some("core".into()),
            area: None,
            level: Some(2),
            topology_id: Some("2".into()),
        };
        let topology = derive_logical_topology(topology_input(&parsed.entries, scope));
        assert_eq!(topology.unknown_topology_memberships, 1);
        assert_eq!(topology.edges.len(), 1);
        assert_eq!(topology.edges[0].metric, Some(10));
        assert_eq!(
            topology.construction_eligibility,
            "provisional_incomplete_or_unresolved_identity"
        );
        let spf = crate::igp_spf::calculate_logical_spf(crate::igp_spf::LogicalSpfInput {
            topology: &topology,
            source_vertex_id: &topology.edges[0].source_vertex_id,
            destination_vertex_id: &topology.edges[0].target_vertex_id,
            resource_limits: Default::default(),
        });
        assert_eq!(spf.paths[0].cost, 10);
        assert_eq!(spf.distance_status, "provisional");
        assert_eq!(
            spf.calculation_status,
            "provisional_equal_cost_logical_paths_enumeration_partial_or_topology_incomplete"
        );

        let implicit_base_scope = LogicalTopologyScope {
            protocol: IgpProtocol::Isis,
            network_namespace: "default".into(),
            network_instance: None,
            protocol_instance: Some("core".into()),
            area: None,
            level: Some(2),
            topology_id: None,
        };
        let implicit_base =
            derive_logical_topology(topology_input(&parsed.entries, implicit_base_scope));
        assert_eq!(implicit_base.scope.topology_id.as_deref(), Some("0"));
        assert_eq!(implicit_base.unknown_topology_memberships, 1);
        assert_eq!(implicit_base.edges.len(), 1);
        assert_eq!(implicit_base.edges[0].metric, Some(10));
        let implicit_spf = crate::igp_spf::calculate_logical_spf(crate::igp_spf::LogicalSpfInput {
            topology: &implicit_base,
            source_vertex_id: &implicit_base.edges[0].source_vertex_id,
            destination_vertex_id: &implicit_base.edges[0].target_vertex_id,
            resource_limits: Default::default(),
        });
        assert_eq!(implicit_spf.paths[0].cost, 10);
        assert_eq!(implicit_spf.distance_status, "provisional");
        assert_eq!(
            implicit_spf.calculation_status,
            "provisional_equal_cost_logical_paths_enumeration_partial_or_topology_incomplete"
        );
    }

    #[test]
    fn legacy_compatible_parser_revision_restricts_current_topology_completeness() {
        let entries = simple_ospf_entries();
        let mut input = topology_input(&entries, ospf_scope());
        input.legacy_parser_revision_entries = 1;
        let topology = derive_logical_topology(input);
        assert_eq!(topology.legacy_parser_revision_entries, 1);
        assert_eq!(
            topology.construction_eligibility,
            "provisional_incomplete_or_unresolved_identity"
        );
        assert!(
            topology
                .warnings
                .iter()
                .any(|warning| warning.contains("legacy compatible parser revision"))
        );
    }

    #[test]
    fn logical_topology_large_input_terminates_at_explicit_resource_bounds() {
        let base = simple_ospf_entries();
        let mut entries = Vec::new();
        for index in 0..10_000usize {
            let mut entry = base[0].clone();
            entry.lsa_lsp_identity = format!("192.0.{}.{}", index / 250 + 1, index % 250 + 1);
            entry.advertising_router_or_system = entry.lsa_lsp_identity.clone();
            entry.sequence = Some(format!("8{index:07x}"));
            entries.push(entry);
        }
        let started = std::time::Instant::now();
        let mut input = topology_input(&entries, ospf_scope());
        input.resource_limits = LogicalTopologyResourceLimits {
            max_vertices: 64,
            max_edges: 128,
            max_prefixes: 128,
        };
        let topology = derive_logical_topology(input);
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
        assert_eq!(topology.input_advertisements, 10_000);
        assert!(topology.vertices.len() <= MAX_LOGICAL_TOPOLOGY_VERTICES);
        assert!(topology.edges.len() <= MAX_LOGICAL_TOPOLOGY_EDGES);
        assert!(topology.omitted_vertices > 0 || topology.omitted_edges > 0);
        assert_eq!(
            topology.construction_eligibility,
            "provisional_incomplete_or_unresolved_identity"
        );
    }

    #[test]
    fn vertex_edge_prefix_and_evidence_reference_bounds_are_explicit() {
        let base = simple_ospf_entries();
        let mut entries = Vec::new();
        for index in 0..32usize {
            let mut entry = base[0].clone();
            entry.lsa_lsp_identity = format!("192.0.{}.{}", index / 250 + 1, index % 250 + 1);
            entry.advertising_router_or_system = entry.lsa_lsp_identity.clone();
            entry.sequence = Some(format!("8{index:07x}"));
            entries.push(entry);
        }

        let mut vertex_input = topology_input(&entries, ospf_scope());
        vertex_input.resource_limits.max_vertices = 4;
        let vertex_limited = derive_logical_topology(vertex_input);
        assert!(vertex_limited.vertices.len() <= 4);
        assert!(vertex_limited.omitted_vertices > 0);
        assert_eq!(
            vertex_limited.construction_eligibility,
            "provisional_incomplete_or_unresolved_identity"
        );

        let mut edge_input = topology_input(&entries, ospf_scope());
        edge_input.resource_limits.max_edges = 3;
        let edge_limited = derive_logical_topology(edge_input);
        assert!(edge_limited.edges.len() <= 3);
        assert!(edge_limited.omitted_edges > 0);
        assert_eq!(
            edge_limited.construction_eligibility,
            "provisional_incomplete_or_unresolved_identity"
        );

        let mut prefix_entry = base[0].clone();
        prefix_entry.reachability_prefixes = (0..4)
            .map(|index| crate::igp::LinkStatePrefix {
                prefix: format!("198.51.100.{index}/32"),
                metric: Some(10),
                topology_id: None,
                topology_id_numeric: None,
                topology_membership: None,
                conflicting_topology_ids: Vec::new(),
                reachability_kind: None,
                referenced_lsa_type: None,
                referenced_link_state_id: None,
                referenced_advertising_router: None,
                prefix_options: None,
                external_metric_type: None,
                forwarding_address: None,
                route_tag: None,
                flooding_scope: None,
                traffic_engineering: None,
                segment_routing: None,
                external: Some(false),
                address_family: Some("ipv4-unicast".into()),
                extensions: Default::default(),
            })
            .collect();
        let prefix_entries = vec![prefix_entry];
        let mut prefix_input = topology_input(&prefix_entries, ospf_scope());
        prefix_input.resource_limits.max_prefixes = 2;
        let prefix_limited = derive_logical_topology(prefix_input);
        assert_eq!(prefix_limited.prefixes.len(), 2);
        assert_eq!(prefix_limited.omitted_prefixes, 2);
        assert_eq!(
            prefix_limited.construction_eligibility,
            "provisional_incomplete_or_unresolved_identity"
        );

        let mut repeated = Vec::new();
        for index in 0..300usize {
            let mut entry = base[0].clone();
            entry.lsa_lsp_identity = format!("192.0.2.{}", index % 250 + 1);
            entry.sequence = Some(format!("9{index:07x}"));
            repeated.push(entry);
        }
        let evidence_limited = derive_logical_topology(topology_input(&repeated, ospf_scope()));
        assert!(
            evidence_limited
                .vertices
                .iter()
                .any(|vertex| vertex.evidence_refs_omitted > 0),
            "supporting evidence-reference bound must be explicit"
        );
        assert_eq!(
            evidence_limited.construction_eligibility,
            "provisional_incomplete_or_unresolved_identity"
        );
    }

    #[test]
    fn all_conflicting_advertisements_cannot_establish_current_topology() {
        let mut entries = simple_ospf_entries();
        for entry in &mut entries {
            entry.identity_conflict = true;
        }
        let topology = derive_logical_topology(topology_input(&entries, ospf_scope()));
        assert!(topology.edges.is_empty());
        assert_eq!(topology.excluded_advertisements, entries.len());
        assert_eq!(
            topology.construction_eligibility,
            "provisional_incomplete_or_unresolved_identity"
        );
    }

    #[test]
    #[ignore = "measurement-only topology scaling evidence; run explicitly"]
    fn logical_topology_scaling_measurements() {
        let base = simple_ospf_entries();
        for records in [100usize, 1_000, 10_000] {
            let mut entries = Vec::new();
            for index in 0..records {
                let mut entry = base[0].clone();
                entry.lsa_lsp_identity = format!("192.0.{}.{}", index / 250 + 1, index % 250 + 1);
                entry.advertising_router_or_system = entry.lsa_lsp_identity.clone();
                entry.sequence = Some(format!("8{index:07x}"));
                entries.push(entry);
            }
            let started = std::time::Instant::now();
            let topology = derive_logical_topology(topology_input(&entries, ospf_scope()));
            eprintln!(
                "igp-topology-scaling records={records} vertices={} edges={} prefixes={} elapsed_ms={}",
                topology.vertices.len(),
                topology.edges.len(),
                topology.prefixes.len(),
                started.elapsed().as_millis()
            );
        }
    }
}
