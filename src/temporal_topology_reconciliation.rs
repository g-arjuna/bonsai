//! OI-5 temporal topology/protocol evidence reconciliation.
//!
//! This module connects an OI-4 operational episode to positively mapped IGP
//! adjacency evidence, advertised before/after topology and the existing
//! bounded logical SPF implementation. Every edge remains independently
//! qualified. The result is never root-cause, installed-routing, forwarding or
//! service-impact proof.

use crate::event_time_correlation::OperationalEpisode;
use crate::igp::{IgpAdjacencyEvidence, IgpIdentityCompleteness, IgpProtocol, LinkStateEvidence};
use crate::igp_spf::{LogicalSpfInput, SpfResourceLimits, calculate_logical_spf};
use crate::igp_topology::{
    LogicalTopology, LogicalTopologyInput, LogicalTopologyResourceLimits, LogicalTopologyScope,
    derive_logical_topology,
};
use crate::semantic_evidence::{AcquisitionScopeContract, ScopedPopulationCoverage};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const TEMPORAL_RECONCILIATION_EVIDENCE_BOUNDARY: &str =
    "temporally_compatible_operational_igp_advertised_topology_logical_path_evidence";
pub const LOGICAL_PATH_SEMANTIC_BOUNDARY: &str =
    "logical_path_consequence_not_installed_routing_not_forwarding_not_service_impact";
pub const MAX_DEPENDENCY_CANDIDATES: usize = 32;
pub const MAX_TOPOLOGY_DIFFERENCE_ITEMS: usize = 512;
pub const MAX_CHAIN_EDGES: usize = 16;

fn stable_hash<T: Serialize>(value: &T) -> String {
    hex::encode(Sha256::digest(
        serde_json::to_vec(value).expect("reconciliation identity serializes"),
    ))
}

fn topology_content_identity(topology: &LogicalTopology) -> String {
    #[derive(Serialize)]
    struct EdgeIdentity<'a> {
        id: &'a str,
        metric: Option<u64>,
        resolution_status: &'a str,
    }
    let edges: Vec<_> = topology
        .edges
        .iter()
        .map(|edge| EdgeIdentity {
            id: &edge.id,
            metric: edge.metric,
            resolution_status: &edge.resolution_status,
        })
        .collect();
    format!(
        "logical-topology-content-{}",
        stable_hash(&(
            topology.vertices.iter().map(|v| &v.id).collect::<Vec<_>>(),
            edges,
            topology
                .prefixes
                .iter()
                .map(|p| (&p.prefix, &p.advertiser_vertex_id))
                .collect::<Vec<_>>(),
        ))
    )
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct IgpTemporalPopulation {
    pub capture_id: String,
    pub acquisition_started_at_ns: i64,
    pub acquisition_completed_at_ns: i64,
    pub adjacency_coverage: ScopedPopulationCoverage,
    pub lsdb_coverage: ScopedPopulationCoverage,
    pub declared_scope: AcquisitionScopeContract,
    pub adjacencies: Vec<IgpAdjacencyEvidence>,
    pub link_state_entries: Vec<LinkStateEvidence>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BmpControlEvidence {
    /// No BMP population was available for assessment. This is unknown
    /// visibility, not positive stability and not failure.
    CoverageUnavailable,
    /// A positively mapped session remained established under complete enough
    /// BMP visibility for the control interval. This is independent evidence;
    /// it is never attached to the interface episode merely by time proximity.
    PositivelyStable,
    /// BMP evidence exists but cannot establish either stability or failure.
    AmbiguousOrIncomplete,
}

#[derive(Clone, Debug)]
pub struct TemporalReconciliationInput<'a> {
    pub episode: &'a OperationalEpisode,
    pub before: &'a IgpTemporalPopulation,
    pub after: &'a IgpTemporalPopulation,
    pub scope: LogicalTopologyScope,
    pub spf_source_vertex_id: &'a str,
    pub spf_destination_vertex_id: &'a str,
    pub bmp_control: BmpControlEvidence,
    pub topology_limits: LogicalTopologyResourceLimits,
    pub spf_limits: SpfResourceLimits,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DependencyEvidence {
    pub qualification: String,
    pub interface_name: String,
    pub canonical_device: String,
    pub local_protocol_identity: Option<String>,
    pub remote_protocol_identity: Option<String>,
    pub remote_identity_kind: Option<String>,
    pub routing_context: Option<String>,
    pub protocol_domain: Option<String>,
    pub link_direction: String,
    pub mapping_evidence_refs: Vec<String>,
    pub validity_interval_ns: Option<(i64, i64)>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TopologyComparison {
    pub qualification: String,
    pub before_topology_identity: Option<String>,
    pub after_topology_identity: Option<String>,
    pub before_capture_id: String,
    pub after_capture_id: String,
    pub before_observation_completed_at_ns: i64,
    pub after_observation_completed_at_ns: i64,
    pub edges_only_before: Vec<String>,
    pub edges_only_after: Vec<String>,
    pub metric_changes: Vec<(String, Option<u64>, Option<u64>)>,
    pub omitted_difference_items: usize,
    pub coverage_limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct LogicalPathComparison {
    pub qualification: String,
    pub before_calculation_status: String,
    pub after_calculation_status: String,
    pub before_distance_status: String,
    pub after_distance_status: String,
    pub before_costs: Vec<u64>,
    pub after_costs: Vec<u64>,
    pub before_paths: Vec<Vec<String>>,
    pub after_paths: Vec<Vec<String>>,
    pub evidence_boundary: String,
    pub calculation_references: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct EvidenceChainEdge {
    pub relationship_type: String,
    pub qualification: String,
    pub supporting_evidence_refs: Vec<String>,
    pub validity_or_observation_interval_ns: Option<(i64, i64)>,
    pub missing_prerequisites: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TemporalReconciliationResult {
    pub reconciliation_id: String,
    pub episode_id: String,
    pub canonical_subject: String,
    pub interface_name: String,
    pub protocol_scope: LogicalTopologyScope,
    pub temporal_relationship: String,
    pub time_qualification: String,
    pub dependency: DependencyEvidence,
    pub adjacency_transition_qualification: String,
    pub topology_comparison: TopologyComparison,
    pub logical_path_comparison: LogicalPathComparison,
    pub bmp_control_qualification: String,
    pub evidence_chain: Vec<EvidenceChainEdge>,
    pub missing_prerequisites: Vec<String>,
    pub coverage_limitations: Vec<String>,
    pub contradictory_evidence: Vec<String>,
    pub causal_qualification: String,
    pub evidence_boundary: String,
}

fn adjacency_key(adjacency: &IgpAdjacencyEvidence) -> (String, String, String, String, String) {
    (
        adjacency.protocol.as_str().into(),
        adjacency.network_instance.clone().unwrap_or_default(),
        adjacency.protocol_instance.clone().unwrap_or_default(),
        adjacency.local_interface_name.clone().unwrap_or_default(),
        adjacency.remote_adjacency_identity.clone(),
    )
}

fn scope_matches(adjacency: &IgpAdjacencyEvidence, scope: &LogicalTopologyScope) -> bool {
    adjacency.protocol == scope.protocol
        && adjacency.network_namespace == scope.network_namespace
        && adjacency.network_instance == scope.network_instance
        && adjacency.protocol_instance == scope.protocol_instance
        && match scope.protocol {
            IgpProtocol::Ospfv2 | IgpProtocol::Ospfv3 => {
                adjacency
                    .ospf
                    .as_ref()
                    .and_then(|ospf| ospf.area_id.as_deref())
                    == scope.area.as_deref()
            }
            IgpProtocol::Isis => adjacency.isis.as_ref().and_then(|isis| isis.level) == scope.level,
        }
}

fn topology_input<'a>(
    population: &'a IgpTemporalPopulation,
    scope: LogicalTopologyScope,
    limits: LogicalTopologyResourceLimits,
) -> LogicalTopologyInput<'a> {
    LogicalTopologyInput {
        entries: &population.link_state_entries,
        scope,
        analysis_time_ns: population.acquisition_completed_at_ns,
        analysis_mode: "historical_retained".into(),
        source_qualification: "retained_protocol_evidence".into(),
        observation_freshness: "historical".into(),
        population_coverage: population.lsdb_coverage,
        declared_scope: population.declared_scope,
        capture_identity: Some(population.capture_id.clone()),
        observation_started_at_ns: Some(population.acquisition_started_at_ns),
        observation_completed_at_ns: Some(population.acquisition_completed_at_ns),
        normalization_omissions: 0,
        retention_omissions: 0,
        input_conflicts: 0,
        legacy_parser_revision_entries: 0,
        resource_limits: limits,
    }
}

fn limited_strings(values: BTreeSet<String>) -> (Vec<String>, usize) {
    let omitted = values.len().saturating_sub(MAX_TOPOLOGY_DIFFERENCE_ITEMS);
    (
        values
            .into_iter()
            .take(MAX_TOPOLOGY_DIFFERENCE_ITEMS)
            .collect(),
        omitted,
    )
}

pub fn reconcile_temporal_topology(
    input: TemporalReconciliationInput<'_>,
) -> TemporalReconciliationResult {
    let episode = input.episode;
    let device = episode
        .canonical_subject
        .split('|')
        .nth(1)
        .unwrap_or_default()
        .to_string();
    let temporal_relationship = if input.before.acquisition_completed_at_ns
        <= episode.opening_event_time_ns as i64
        && input.after.acquisition_started_at_ns >= episode.association_end_event_time_ns as i64
    {
        "temporally_compatible_shared_or_aligned_time_domain_unproven"
    } else {
        "ordering_uncertain_or_outside_selected_capture_interval"
    };

    let before_candidates: Vec<_> = input
        .before
        .adjacencies
        .iter()
        .filter(|a| {
            a.canonical_device.as_deref() == Some(device.as_str())
                && a.local_interface_name.as_deref() == Some(episode.interface_name.as_str())
                && scope_matches(a, &input.scope)
                && !a.identity_conflict
                && matches!(
                    a.identity_completeness,
                    IgpIdentityCompleteness::CompleteScopedSemanticIdentity
                        | IgpIdentityCompleteness::TopologyEligible
                )
        })
        .take(MAX_DEPENDENCY_CANDIDATES + 1)
        .collect();
    let mut unique_keys = BTreeSet::new();
    for adjacency in &before_candidates {
        unique_keys.insert(adjacency_key(adjacency));
    }
    let (dependency_qualification, selected_before) = if before_candidates.is_empty() {
        ("dependency_not_observed", None)
    } else if unique_keys.len() == 1 {
        (
            "dependency_positively_established",
            before_candidates.first().copied(),
        )
    } else {
        ("dependency_ambiguous", None)
    };

    let mut dependency = DependencyEvidence {
        qualification: dependency_qualification.into(),
        interface_name: episode.interface_name.clone(),
        canonical_device: device.clone(),
        local_protocol_identity: None,
        remote_protocol_identity: None,
        remote_identity_kind: None,
        routing_context: input.scope.network_instance.clone(),
        protocol_domain: input
            .scope
            .area
            .clone()
            .or_else(|| input.scope.level.map(|level| level.to_string())),
        link_direction: "local_interface_to_remote_adjacency_only".into(),
        mapping_evidence_refs: Vec::new(),
        validity_interval_ns: Some((
            input.before.acquisition_started_at_ns,
            input.before.acquisition_completed_at_ns,
        )),
    };
    let mut adjacency_transition =
        "dependency_unresolved_no_adjacency_transition_conclusion".to_string();
    let mut adjacency_refs = Vec::new();
    if let Some(before_adjacency) = selected_before {
        dependency.remote_protocol_identity =
            Some(before_adjacency.remote_adjacency_identity.clone());
        dependency.remote_identity_kind = Some(before_adjacency.remote_identity_kind.clone());
        dependency.local_protocol_identity = before_adjacency
            .ospf
            .as_ref()
            .and_then(|ospf| ospf.router_id.clone())
            .or_else(|| before_adjacency.canonical_device.clone());
        let key = adjacency_key(before_adjacency);
        let after_adjacency = input
            .after
            .adjacencies
            .iter()
            .find(|after| adjacency_key(after) == key && scope_matches(after, &input.scope));
        dependency.mapping_evidence_refs.push(format!(
            "igp-adjacency-{}",
            stable_hash(&(
                &key,
                before_adjacency.canonical_device.clone(),
                before_adjacency.state.clone(),
                before_adjacency.convergence_state.clone()
            ))
        ));
        adjacency_refs = dependency.mapping_evidence_refs.clone();
        adjacency_transition = match after_adjacency {
            Some(after)
                if after.state != before_adjacency.state
                    || after.convergence_state != before_adjacency.convergence_state =>
            {
                "adjacency_state_transition_observed".into()
            }
            Some(_) => "adjacency_state_unchanged_in_selected_captures".into(),
            None if input.after.adjacency_coverage == ScopedPopulationCoverage::Complete => {
                "adjacency_absent_in_complete_after_capture_not_positive_withdrawal".into()
            }
            None => "adjacency_after_state_unknown_incomplete_coverage".into(),
        };
    }

    let before_topology = derive_logical_topology(topology_input(
        input.before,
        input.scope.clone(),
        input.topology_limits,
    ));
    let after_topology = derive_logical_topology(topology_input(
        input.after,
        input.scope.clone(),
        input.topology_limits,
    ));
    let before_topology_identity = topology_content_identity(&before_topology);
    let after_topology_identity = topology_content_identity(&after_topology);
    let before_edges: BTreeMap<_, _> = before_topology
        .edges
        .iter()
        .map(|edge| (edge.id.clone(), edge))
        .collect();
    let after_edges: BTreeMap<_, _> = after_topology
        .edges
        .iter()
        .map(|edge| (edge.id.clone(), edge))
        .collect();
    let (edges_only_before, omitted_before) = limited_strings(
        before_edges
            .keys()
            .filter(|id| !after_edges.contains_key(*id))
            .cloned()
            .collect(),
    );
    let (edges_only_after, omitted_after) = limited_strings(
        after_edges
            .keys()
            .filter(|id| !before_edges.contains_key(*id))
            .cloned()
            .collect(),
    );
    let mut metric_changes = Vec::new();
    for (id, before_edge) in &before_edges {
        if let Some(after_edge) = after_edges.get(id)
            && before_edge.metric != after_edge.metric
        {
            if metric_changes.len() < MAX_TOPOLOGY_DIFFERENCE_ITEMS {
                metric_changes.push((id.clone(), before_edge.metric, after_edge.metric));
            }
        }
    }
    let metric_change_count = before_edges
        .iter()
        .filter(|(id, before)| {
            after_edges
                .get(*id)
                .is_some_and(|after| after.metric != before.metric)
        })
        .count();
    let omitted_metric = metric_change_count.saturating_sub(metric_changes.len());
    let mut coverage_limitations = Vec::new();
    if input.before.lsdb_coverage != ScopedPopulationCoverage::Complete
        || input.after.lsdb_coverage != ScopedPopulationCoverage::Complete
    {
        coverage_limitations
            .push("partial_or_unknown_lsdb_coverage_omission_is_not_withdrawal".into());
    }
    if before_topology.construction_eligibility
        != "logical_topology_derived_from_compatible_lsdb_evidence"
        || after_topology.construction_eligibility
            != "logical_topology_derived_from_compatible_lsdb_evidence"
    {
        coverage_limitations.push("topology_construction_not_definitive".into());
    }
    let topology_qualification = if !coverage_limitations.is_empty() {
        "advertised_topology_comparison_coverage_limited"
    } else if before_topology_identity == after_topology_identity {
        "advertised_topology_unchanged_in_selected_complete_captures"
    } else {
        "advertised_topology_difference_observed"
    };
    let topology_comparison = TopologyComparison {
        qualification: topology_qualification.into(),
        before_topology_identity: Some(before_topology_identity),
        after_topology_identity: Some(after_topology_identity),
        before_capture_id: input.before.capture_id.clone(),
        after_capture_id: input.after.capture_id.clone(),
        before_observation_completed_at_ns: input.before.acquisition_completed_at_ns,
        after_observation_completed_at_ns: input.after.acquisition_completed_at_ns,
        edges_only_before,
        edges_only_after,
        metric_changes,
        omitted_difference_items: omitted_before + omitted_after + omitted_metric,
        coverage_limitations: coverage_limitations.clone(),
    };

    let before_spf = calculate_logical_spf(LogicalSpfInput {
        topology: &before_topology,
        source_vertex_id: input.spf_source_vertex_id,
        destination_vertex_id: input.spf_destination_vertex_id,
        resource_limits: input.spf_limits,
    });
    let after_spf = calculate_logical_spf(LogicalSpfInput {
        topology: &after_topology,
        source_vertex_id: input.spf_source_vertex_id,
        destination_vertex_id: input.spf_destination_vertex_id,
        resource_limits: input.spf_limits,
    });
    let path_edges = |result: &crate::igp_spf::LogicalSpfResult| {
        result
            .paths
            .iter()
            .map(|path| path.edges.iter().map(|edge| edge.clone()).collect())
            .collect::<Vec<Vec<String>>>()
    };
    let before_paths = path_edges(&before_spf);
    let after_paths = path_edges(&after_spf);
    let before_costs = before_spf
        .paths
        .iter()
        .map(|path| path.cost)
        .collect::<Vec<_>>();
    let after_costs = after_spf
        .paths
        .iter()
        .map(|path| path.cost)
        .collect::<Vec<_>>();
    let unavailable = before_spf.resource_bound_exhausted
        || after_spf.resource_bound_exhausted
        || before_spf.calculation_status.contains("unknown")
        || after_spf.calculation_status.contains("unknown");
    let path_qualification = if unavailable || !coverage_limitations.is_empty() {
        "logical_path_comparison_suppressed_or_provisional"
    } else if !before_spf.calculation_status.starts_with("equal_cost")
        || !after_spf.calculation_status.starts_with("equal_cost")
    {
        "logical_path_comparison_unavailable"
    } else if before_paths != after_paths {
        "logical_path_changed"
    } else if before_costs != after_costs {
        "logical_cost_changed"
    } else {
        "logical_path_unchanged"
    };
    let logical_path_comparison = LogicalPathComparison {
        qualification: path_qualification.into(),
        before_calculation_status: before_spf.calculation_status.clone(),
        after_calculation_status: after_spf.calculation_status.clone(),
        before_distance_status: before_spf.distance_status.clone(),
        after_distance_status: after_spf.distance_status.clone(),
        before_costs,
        after_costs,
        before_paths,
        after_paths,
        evidence_boundary: LOGICAL_PATH_SEMANTIC_BOUNDARY.into(),
        calculation_references: vec![
            format!("spf-before-{}", stable_hash(&before_spf.calculation_status)),
            format!("spf-after-{}", stable_hash(&after_spf.calculation_status)),
        ],
    };

    let bmp_control_qualification = match input.bmp_control {
        BmpControlEvidence::CoverageUnavailable => {
            "bmp_coverage_unavailable_bgp_state_unknown_not_assumed_stable_or_failed"
        }
        BmpControlEvidence::PositivelyStable => {
            "positively_mapped_bgp_session_remained_established_under_qualified_coverage"
        }
        BmpControlEvidence::AmbiguousOrIncomplete => {
            "bmp_evidence_ambiguous_or_incomplete_bgp_state_unknown"
        }
    }
    .to_string();

    let mut missing = Vec::new();
    if dependency_qualification != "dependency_positively_established" {
        missing.push("exact_interface_to_adjacency_dependency".into());
    }
    if topology_comparison.qualification == "advertised_topology_comparison_coverage_limited" {
        missing.push("complete_comparable_before_after_lsdb_coverage".into());
    }
    if logical_path_comparison.qualification != "logical_path_changed"
        && logical_path_comparison.qualification != "logical_cost_changed"
        && logical_path_comparison.qualification != "logical_path_unchanged"
    {
        missing.push("comparable_complete_logical_spf_result".into());
    }
    let mut chain = vec![
        EvidenceChainEdge {
            relationship_type: "operational_episode_to_exact_interface".into(),
            qualification: "positively_scoped_interface_subject".into(),
            supporting_evidence_refs: episode
                .opening_evidence
                .iter()
                .map(|item| item.evidence_ref.clone())
                .take(4)
                .collect(),
            validity_or_observation_interval_ns: Some((
                episode.observation_time_range_ns.0 as i64,
                episode.observation_time_range_ns.1 as i64,
            )),
            missing_prerequisites: Vec::new(),
        },
        EvidenceChainEdge {
            relationship_type: "interface_to_igp_adjacency_dependency".into(),
            qualification: dependency.qualification.clone(),
            supporting_evidence_refs: adjacency_refs.clone(),
            validity_or_observation_interval_ns: dependency.validity_interval_ns,
            missing_prerequisites: if dependency.qualification
                == "dependency_positively_established"
            {
                Vec::new()
            } else {
                vec!["exact_temporally_valid_dependency_mapping".into()]
            },
        },
        EvidenceChainEdge {
            relationship_type: "dependency_to_igp_adjacency_transition".into(),
            qualification: adjacency_transition.clone(),
            supporting_evidence_refs: adjacency_refs,
            validity_or_observation_interval_ns: Some((
                input.before.acquisition_completed_at_ns,
                input.after.acquisition_completed_at_ns,
            )),
            missing_prerequisites: if dependency.qualification
                == "dependency_positively_established"
            {
                Vec::new()
            } else {
                vec!["exact_temporally_valid_dependency_mapping".into()]
            },
        },
        EvidenceChainEdge {
            relationship_type: "igp_transition_to_advertised_topology_change".into(),
            qualification: topology_comparison.qualification.clone(),
            supporting_evidence_refs: vec![
                input.before.capture_id.clone(),
                input.after.capture_id.clone(),
            ],
            validity_or_observation_interval_ns: Some((
                input.before.acquisition_completed_at_ns,
                input.after.acquisition_completed_at_ns,
            )),
            missing_prerequisites: coverage_limitations.clone(),
        },
        EvidenceChainEdge {
            relationship_type: "advertised_topology_to_logical_path_consequence".into(),
            qualification: logical_path_comparison.qualification.clone(),
            supporting_evidence_refs: logical_path_comparison.calculation_references.clone(),
            validity_or_observation_interval_ns: Some((
                input.before.acquisition_completed_at_ns,
                input.after.acquisition_completed_at_ns,
            )),
            missing_prerequisites: if logical_path_comparison.qualification.contains("suppressed")
                || logical_path_comparison
                    .qualification
                    .contains("unavailable")
            {
                vec!["complete_comparable_logical_spf_context".into()]
            } else {
                Vec::new()
            },
        },
    ];
    chain.truncate(MAX_CHAIN_EDGES);

    let reconciliation_id = format!(
        "oi5-reconciliation-{}",
        stable_hash(&(
            &episode.episode_id,
            &input.scope,
            &input.before.capture_id,
            &input.after.capture_id,
            input.spf_source_vertex_id,
            input.spf_destination_vertex_id
        ))
    );
    TemporalReconciliationResult {
        reconciliation_id,
        episode_id: episode.episode_id.clone(),
        canonical_subject: episode.canonical_subject.clone(),
        interface_name: episode.interface_name.clone(),
        protocol_scope: input.scope,
        temporal_relationship: temporal_relationship.into(),
        time_qualification:
            "interface_event_time_and_cli_capture_time_are_not_assumed_synchronized".into(),
        dependency,
        adjacency_transition_qualification: adjacency_transition,
        topology_comparison,
        logical_path_comparison,
        bmp_control_qualification,
        evidence_chain: chain,
        missing_prerequisites: missing,
        coverage_limitations,
        contradictory_evidence: episode
            .contradictory_evidence
            .iter()
            .map(|item| item.evidence_ref.clone())
            .take(8)
            .collect(),
        causal_qualification: "temporally_compatible_dependency_evidence_not_root_cause".into(),
        evidence_boundary: TEMPORAL_RECONCILIATION_EVIDENCE_BOUNDARY.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_time_correlation::{EpisodeEvidenceRef, EvidenceKind, EvidenceLifecycle};
    use crate::igp::{
        FRR_OSPF_LSDB_COMMAND, FRR_OSPF_NEIGHBOR_COMMAND, IgpCaptureContext, parse_frr_ospf_lsdb,
        parse_frr_ospf_neighbors,
    };
    use crate::igp_topology::derive_logical_topology;

    const DEVICE: &str = "containerlab:clab-bonsai-bn027-frr1";

    fn context(command: &str) -> IgpCaptureContext {
        let mut context = IgpCaptureContext::new(command, "synthetic_integration_control");
        context.canonical_device = Some(DEVICE.into());
        context.protocol_instance = Some("0".into());
        context.batch_identity = Some("test-batch".into());
        context
    }

    fn neighbor_input() -> String {
        serde_json::json!({
            "default": {"vrfName":"default","neighbors":{"192.0.2.2":[{
                "ifaceAddress":"10.0.0.1","areaId":"0.0.0.0","ifaceName":"eth1",
                "nbrState":"Full/-","converged":"Full","role":"DR","nbrPriority":1,
                "upTimeInMsec":63000,"cost":10,"networkType":"broadcast"
            }]}}
        })
        .to_string()
    }

    fn empty_neighbor_input() -> String {
        serde_json::json!({"default":{"vrfName":"default","neighbors":{}}}).to_string()
    }

    fn lsdb_input(metric: u64) -> String {
        serde_json::json!({
            "default": {"vrfName":"default","routerLinkStates":{"areas":{"0.0.0.0":[
                {"lsId":"192.0.2.1","advertisedRouter":"192.0.2.1","lsaAge":10,
                 "sequenceNumber":"80000001","checksum":"aaaa","routerLinks":{"a":[{
                    "linkType":"Point-to-Point","neighborRouterId":"192.0.2.2",
                    "routerInterfaceAddress":"10.0.0.1","tos0Metric":metric
                 }]}}
            ]}}}
        })
        .to_string()
    }

    fn scope() -> LogicalTopologyScope {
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

    fn population(
        capture_id: &str,
        start: i64,
        end: i64,
        neighbors: &str,
        metric: u64,
    ) -> IgpTemporalPopulation {
        let adj = parse_frr_ospf_neighbors(&context(FRR_OSPF_NEIGHBOR_COMMAND), neighbors).unwrap();
        let lsdb =
            parse_frr_ospf_lsdb(&context(FRR_OSPF_LSDB_COMMAND), &lsdb_input(metric)).unwrap();
        IgpTemporalPopulation {
            capture_id: capture_id.into(),
            acquisition_started_at_ns: start,
            acquisition_completed_at_ns: end,
            adjacency_coverage: adj.population_coverage,
            lsdb_coverage: lsdb.population_coverage,
            declared_scope: lsdb.declared_scope,
            adjacencies: adj.entries,
            link_state_entries: lsdb.entries,
        }
    }

    fn episode(interface: &str) -> OperationalEpisode {
        OperationalEpisode {
            episode_id: format!("episode-{interface}"),
            canonical_subject: format!("physical_interface|{DEVICE}"),
            device_address: "192.0.2.11".into(),
            interface_name: interface.into(),
            opening_evidence_id: "critical-1".into(),
            opening_event_time_ns: 2_000_000,
            closing_event_time_ns: None,
            association_end_event_time_ns: 2_100_000,
            event_time_progress_ns: 2_100_000,
            observation_time_range_ns: (2_000_000, 2_100_000),
            receipt_time_range_ns: (2_000_100, 2_100_100),
            time_quality: "source_reported_event_time".into(),
            qualification: "qualified".into(),
            finalization: "event_time_progress".into(),
            coverage: "complete".into(),
            coverage_reasons: Vec::new(),
            causal_conclusion: "association_only_not_causal".into(),
            opening_evidence: vec![EpisodeEvidenceRef {
                evidence_id: "critical-1".into(),
                evidence_ref: "critical-evidence-ref-1".into(),
                kind: EvidenceKind::InterfaceTransition,
                semantic_type: "interface_oper_state".into(),
                source_type: "gnmi".into(),
                authority_class: "verified".into(),
                event_time_ns: 2_000_000,
                lifecycle: EvidenceLifecycle::ObservedTransition,
                relationship: "opening".into(),
            }],
            supporting_evidence: Vec::new(),
            contradictory_evidence: Vec::new(),
            unresolved_evidence_count: 0,
            coverage_lost_evidence_count: 0,
        }
    }

    fn endpoint_ids(population: &IgpTemporalPopulation) -> (String, String) {
        let topology = derive_logical_topology(LogicalTopologyInput {
            entries: &population.link_state_entries,
            scope: scope(),
            analysis_time_ns: population.acquisition_completed_at_ns,
            analysis_mode: "historical_retained".into(),
            source_qualification: "retained_protocol_evidence".into(),
            observation_freshness: "historical".into(),
            population_coverage: population.lsdb_coverage,
            declared_scope: population.declared_scope,
            capture_identity: Some(population.capture_id.clone()),
            observation_started_at_ns: Some(population.acquisition_started_at_ns),
            observation_completed_at_ns: Some(population.acquisition_completed_at_ns),
            normalization_omissions: 0,
            retention_omissions: 0,
            input_conflicts: 0,
            legacy_parser_revision_entries: 0,
            resource_limits: Default::default(),
        });
        let source = topology
            .vertices
            .iter()
            .find(|v| v.identity == "192.0.2.1")
            .unwrap()
            .id
            .clone();
        let destination = topology
            .vertices
            .iter()
            .find(|v| v.identity == "192.0.2.2")
            .unwrap()
            .id
            .clone();
        (source, destination)
    }

    fn reconcile<'a>(
        episode: &'a OperationalEpisode,
        before: &'a IgpTemporalPopulation,
        after: &'a IgpTemporalPopulation,
        source: &'a str,
        destination: &'a str,
    ) -> TemporalReconciliationResult {
        reconcile_temporal_topology(TemporalReconciliationInput {
            episode,
            before,
            after,
            scope: scope(),
            spf_source_vertex_id: source,
            spf_destination_vertex_id: destination,
            bmp_control: BmpControlEvidence::CoverageUnavailable,
            topology_limits: Default::default(),
            spf_limits: Default::default(),
        })
    }

    #[test]
    fn exact_mapping_adjacency_loss_topology_metric_change_and_logical_cost_change() {
        let before = population("before", 1_000_000, 1_900_000, &neighbor_input(), 10);
        let after = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 20);
        let episode = episode("eth1");
        let (source, destination) = endpoint_ids(&before);
        let result = reconcile(&episode, &before, &after, &source, &destination);
        assert_eq!(
            result.dependency.qualification,
            "dependency_positively_established"
        );
        assert_eq!(
            result.adjacency_transition_qualification,
            "adjacency_absent_in_complete_after_capture_not_positive_withdrawal"
        );
        assert_eq!(
            result.topology_comparison.qualification,
            "advertised_topology_difference_observed"
        );
        assert_eq!(result.topology_comparison.metric_changes.len(), 1);
        assert_eq!(
            result.logical_path_comparison.qualification,
            "logical_cost_changed"
        );
        assert_eq!(result.logical_path_comparison.before_costs, vec![10]);
        assert_eq!(result.logical_path_comparison.after_costs, vec![20]);
        assert_eq!(
            result.bmp_control_qualification,
            "bmp_coverage_unavailable_bgp_state_unknown_not_assumed_stable_or_failed"
        );
        assert!(result.evidence_chain.len() >= 5);
    }

    #[test]
    fn missing_exact_interface_dependency_suppresses_complete_chain() {
        let before = population("before", 1_000_000, 1_900_000, &neighbor_input(), 10);
        let after = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 20);
        let episode = episode("eth9");
        let (source, destination) = endpoint_ids(&before);
        let result = reconcile(&episode, &before, &after, &source, &destination);
        assert_eq!(result.dependency.qualification, "dependency_not_observed");
        assert!(
            result
                .missing_prerequisites
                .contains(&"exact_interface_to_adjacency_dependency".into())
        );
        assert_eq!(
            result.evidence_chain[1].qualification,
            "dependency_not_observed"
        );
    }

    #[test]
    fn partial_lsdb_coverage_does_not_fabricate_withdrawal_or_definitive_path_change() {
        let before = population("before", 1_000_000, 1_900_000, &neighbor_input(), 10);
        let mut after = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 20);
        after.lsdb_coverage = ScopedPopulationCoverage::Partial;
        let episode = episode("eth1");
        let (source, destination) = endpoint_ids(&before);
        let result = reconcile(&episode, &before, &after, &source, &destination);
        assert_eq!(
            result.topology_comparison.qualification,
            "advertised_topology_comparison_coverage_limited"
        );
        assert!(
            result
                .coverage_limitations
                .iter()
                .any(|item| item.contains("omission_is_not_withdrawal"))
        );
        assert_eq!(
            result.logical_path_comparison.qualification,
            "logical_path_comparison_suppressed_or_provisional"
        );
    }

    #[test]
    fn replay_identity_is_deterministic_and_scope_mismatch_leaves_dependency_unobserved() {
        let before = population("before", 1_000_000, 1_900_000, &neighbor_input(), 10);
        let after = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 20);
        let episode = episode("eth1");
        let (source, destination) = endpoint_ids(&before);
        let first = reconcile(&episode, &before, &after, &source, &destination);
        let second = reconcile(&episode, &before, &after, &source, &destination);
        assert_eq!(first.reconciliation_id, second.reconciliation_id);
        let mut wrong_scope_input = TemporalReconciliationInput {
            episode: &episode,
            before: &before,
            after: &after,
            scope: scope(),
            spf_source_vertex_id: &source,
            spf_destination_vertex_id: &destination,
            bmp_control: BmpControlEvidence::CoverageUnavailable,
            topology_limits: Default::default(),
            spf_limits: Default::default(),
        };
        wrong_scope_input.scope.area = Some("0.0.0.1".into());
        let wrong = reconcile_temporal_topology(wrong_scope_input);
        assert_eq!(wrong.dependency.qualification, "dependency_not_observed");
    }
}
