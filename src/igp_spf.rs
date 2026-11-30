//! Bounded shortest-path analysis over advertised logical IGP topology.
//!
//! The result is evidence-backed logical path analysis only. It is not verified
//! packet forwarding, installed routing, LFIB programming or physical topology.
//! Missing metrics, incomplete topology input and resource truncation remain
//! explicit and never become zero cost or proof of unreachability.

use crate::igp_topology::LogicalTopology;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_SPF_RELAXATIONS: usize = 500_000;
pub const MAX_SPF_PREDECESSORS_PER_VERTEX: usize = 64;
pub const MAX_SPF_EQUAL_COST_PATHS: usize = 64;
pub const MAX_SPF_PATH_VERTICES: usize = 128;
pub const MAX_SPF_PATH_EVIDENCE_REFS: usize = 256;
pub const MAX_SPF_ENUMERATION_WORK: usize = 200_000;

/// Caller-selected computation bounds. Values above the production ceilings are
/// clamped; in particular the path-vertex ceiling also bounds iterative DFS
/// depth. Focused tests can use smaller values to exercise deterministic
/// truncation without large allocations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpfResourceLimits {
    pub max_relaxations: usize,
    pub max_predecessors_per_vertex: usize,
    pub max_equal_cost_paths: usize,
    pub max_path_vertices: usize,
    pub max_path_evidence_refs: usize,
    /// Global bound covering predecessor traversal attempts, branch expansions
    /// and evidence-reference processing during equal-cost enumeration.
    pub max_enumeration_work: usize,
}

impl Default for SpfResourceLimits {
    fn default() -> Self {
        Self {
            max_relaxations: MAX_SPF_RELAXATIONS,
            max_predecessors_per_vertex: MAX_SPF_PREDECESSORS_PER_VERTEX,
            max_equal_cost_paths: MAX_SPF_EQUAL_COST_PATHS,
            max_path_vertices: MAX_SPF_PATH_VERTICES,
            max_path_evidence_refs: MAX_SPF_PATH_EVIDENCE_REFS,
            max_enumeration_work: MAX_SPF_ENUMERATION_WORK,
        }
    }
}

impl SpfResourceLimits {
    fn clamped(self) -> Self {
        Self {
            max_relaxations: self.max_relaxations.min(MAX_SPF_RELAXATIONS),
            max_predecessors_per_vertex: self
                .max_predecessors_per_vertex
                .min(MAX_SPF_PREDECESSORS_PER_VERTEX),
            max_equal_cost_paths: self.max_equal_cost_paths.min(MAX_SPF_EQUAL_COST_PATHS),
            max_path_vertices: self.max_path_vertices.min(MAX_SPF_PATH_VERTICES),
            max_path_evidence_refs: self.max_path_evidence_refs.min(MAX_SPF_PATH_EVIDENCE_REFS),
            max_enumeration_work: self.max_enumeration_work.min(MAX_SPF_ENUMERATION_WORK),
        }
    }
}

#[derive(Clone, Debug)]
pub struct LogicalSpfInput<'a> {
    pub topology: &'a LogicalTopology,
    pub source_vertex_id: &'a str,
    pub destination_vertex_id: &'a str,
    pub resource_limits: SpfResourceLimits,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LogicalSpfPath {
    pub cost: u64,
    pub vertices: Vec<String>,
    pub edges: Vec<String>,
    pub evidence_refs: Vec<String>,
    pub evidence_refs_omitted: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LogicalSpfResult {
    pub source_vertex_id: String,
    pub destination_vertex_id: String,
    pub calculation_status: String,
    /// Exact equal-cost alternative count when enumeration is complete over the
    /// eligible retained predecessor graph. `null` means unknown or partial.
    pub equal_cost_path_count: Option<usize>,
    /// Number of path objects returned in this response.
    pub returned_path_count: usize,
    /// Complete paths discovered but omitted because the returned-path ceiling
    /// was reached. This is a lower bound when enumeration itself is partial.
    pub omitted_equal_cost_alternatives: usize,
    pub additional_equal_cost_alternatives_unknown: bool,
    pub distance_status: String,
    pub path_enumeration_status: String,
    pub enumeration_work: usize,
    pub enumeration_work_limit_exhausted: bool,
    pub evidence_refs_truncated: bool,
    pub paths: Vec<LogicalSpfPath>,
    pub topology_construction_eligibility: String,
    pub topology_analysis_mode: String,
    pub topology_analysis_time_ns: i64,
    pub relaxations: usize,
    pub resource_bound_exhausted: bool,
    pub missing_metric_edges_excluded: usize,
    pub overflow_edges_excluded: usize,
    pub unresolved_or_ineligible_edges_excluded: usize,
    pub malformed_edges_excluded: usize,
    pub predecessors_truncated: usize,
    pub path_enumeration_truncated: bool,
    pub path_length_bound_exhausted: bool,
    pub zero_cost_cycle_edges_avoided: usize,
    pub evidence_boundary: String,
    pub warnings: Vec<String>,
}

type PredecessorMap = BTreeMap<String, Vec<(String, String)>>;

struct EnumerationOutcome {
    paths: Vec<LogicalSpfPath>,
    omitted_equal_cost_alternatives: usize,
    additional_unknown: bool,
    truncated: bool,
    path_length_bound_exhausted: bool,
    work: usize,
    work_limit_exhausted: bool,
    evidence_refs_truncated: bool,
    zero_cost_cycle_edges_avoided: usize,
}

struct EnumerationFrame {
    vertex: String,
    predecessors: Vec<(String, String)>,
    next_predecessor: usize,
}

fn result_path(
    cost: u64,
    vertices_reverse: &[String],
    edges_reverse: &[String],
    edge_evidence: &BTreeMap<String, Vec<String>>,
    limits: SpfResourceLimits,
    work: &mut usize,
    work_limit_exhausted: &mut bool,
    evidence_refs_truncated: &mut bool,
) -> LogicalSpfPath {
    let mut vertices = vertices_reverse.to_vec();
    let mut edges = edges_reverse.to_vec();
    vertices.reverse();
    edges.reverse();
    let mut evidence_refs = BTreeSet::new();
    let mut omitted_refs = BTreeSet::new();
    'evidence: for edge_id in &edges {
        if let Some(refs) = edge_evidence.get(edge_id) {
            for reference in refs {
                if *work >= limits.max_enumeration_work {
                    *work_limit_exhausted = true;
                    break 'evidence;
                }
                *work += 1;
                if evidence_refs.contains(reference) || omitted_refs.contains(reference) {
                    continue;
                }
                if evidence_refs.len() >= limits.max_path_evidence_refs {
                    omitted_refs.insert(reference.clone());
                } else {
                    evidence_refs.insert(reference.clone());
                }
            }
        }
    }
    if !omitted_refs.is_empty() {
        *evidence_refs_truncated = true;
    }
    LogicalSpfPath {
        cost,
        vertices,
        edges,
        evidence_refs: evidence_refs.into_iter().collect(),
        evidence_refs_omitted: omitted_refs.len(),
    }
}

/// Iteratively enumerate simple source-reaching paths in the equal-cost
/// predecessor graph. Every predecessor inspection, branch expansion and
/// evidence-reference operation consumes the same global work budget. Returned
/// paths are capped independently: enumeration continues after the return cap
/// so an exact-limit population is not incorrectly reported as truncated.
fn enumerate_equal_cost_paths(
    destination: &str,
    source: &str,
    predecessors: &PredecessorMap,
    edge_evidence: &BTreeMap<String, Vec<String>>,
    limits: SpfResourceLimits,
    cost: u64,
) -> EnumerationOutcome {
    let mut outcome = EnumerationOutcome {
        paths: Vec::new(),
        omitted_equal_cost_alternatives: 0,
        additional_unknown: false,
        truncated: false,
        path_length_bound_exhausted: false,
        work: 0,
        work_limit_exhausted: false,
        evidence_refs_truncated: false,
        zero_cost_cycle_edges_avoided: 0,
    };
    let mut vertices_reverse = vec![destination.to_string()];
    let mut edges_reverse = Vec::<String>::new();
    let mut stack = vec![EnumerationFrame {
        vertex: destination.to_string(),
        predecessors: predecessors.get(destination).cloned().unwrap_or_default(),
        next_predecessor: 0,
    }];

    while let Some(frame_index) = stack.len().checked_sub(1) {
        if outcome.work >= limits.max_enumeration_work {
            outcome.work_limit_exhausted = true;
            outcome.truncated = true;
            outcome.additional_unknown = true;
            break;
        }
        if stack[frame_index].vertex == source {
            let path = result_path(
                cost,
                &vertices_reverse,
                &edges_reverse,
                edge_evidence,
                limits,
                &mut outcome.work,
                &mut outcome.work_limit_exhausted,
                &mut outcome.evidence_refs_truncated,
            );
            if outcome.paths.len() >= limits.max_equal_cost_paths {
                outcome.omitted_equal_cost_alternatives += 1;
            } else {
                outcome.paths.push(path);
            }
            stack.pop();
            vertices_reverse.pop();
            edges_reverse.pop();
            if outcome.work_limit_exhausted {
                outcome.truncated = true;
                outcome.additional_unknown = true;
                break;
            }
            continue;
        }

        let mut expanded = false;
        loop {
            if outcome.work >= limits.max_enumeration_work {
                outcome.work_limit_exhausted = true;
                outcome.truncated = true;
                outcome.additional_unknown = true;
                break;
            }
            let Some((pred_vertex, edge_id)) = stack[frame_index]
                .predecessors
                .get(stack[frame_index].next_predecessor)
                .cloned()
            else {
                break;
            };
            stack[frame_index].next_predecessor += 1;
            outcome.work += 1; // predecessor traversal attempt
            if vertices_reverse.iter().any(|item| item == &pred_vertex) {
                outcome.zero_cost_cycle_edges_avoided += 1;
                continue;
            }
            if vertices_reverse.len() >= limits.max_path_vertices {
                outcome.path_length_bound_exhausted = true;
                outcome.truncated = true;
                outcome.additional_unknown = true;
                continue;
            }
            outcome.work += 1; // branch expansion
            vertices_reverse.push(pred_vertex.clone());
            edges_reverse.push(edge_id);
            stack.push(EnumerationFrame {
                predecessors: predecessors.get(&pred_vertex).cloned().unwrap_or_default(),
                vertex: pred_vertex,
                next_predecessor: 0,
            });
            expanded = true;
            break;
        }
        if outcome.work_limit_exhausted {
            break;
        }
        if !expanded {
            stack.pop();
            vertices_reverse.pop();
            edges_reverse.pop();
        }
    }

    outcome
}

fn empty_result(
    input: &LogicalSpfInput<'_>,
    calculation_status: &str,
    distance_status: &str,
    path_enumeration_status: &str,
    warnings: Vec<String>,
) -> LogicalSpfResult {
    LogicalSpfResult {
        source_vertex_id: input.source_vertex_id.into(),
        destination_vertex_id: input.destination_vertex_id.into(),
        calculation_status: calculation_status.into(),
        equal_cost_path_count: None,
        returned_path_count: 0,
        omitted_equal_cost_alternatives: 0,
        additional_equal_cost_alternatives_unknown: false,
        distance_status: distance_status.into(),
        path_enumeration_status: path_enumeration_status.into(),
        enumeration_work: 0,
        enumeration_work_limit_exhausted: false,
        evidence_refs_truncated: false,
        paths: Vec::new(),
        topology_construction_eligibility: input.topology.construction_eligibility.clone(),
        topology_analysis_mode: input.topology.analysis_mode.clone(),
        topology_analysis_time_ns: input.topology.analysis_time_ns,
        relaxations: 0,
        resource_bound_exhausted: false,
        missing_metric_edges_excluded: 0,
        overflow_edges_excluded: 0,
        unresolved_or_ineligible_edges_excluded: 0,
        malformed_edges_excluded: 0,
        predecessors_truncated: 0,
        path_enumeration_truncated: false,
        path_length_bound_exhausted: false,
        zero_cost_cycle_edges_avoided: 0,
        evidence_boundary:
            "logical_spf_from_advertised_topology_not_installed_routing_not_forwarding".into(),
        warnings,
    }
}

pub(crate) fn eligible_relationship_type(relationship_type: &str) -> bool {
    matches!(
        relationship_type,
        "point_to_point"
            | "virtual_link"
            | "transit_network"
            | "attachedRouter"
            | "attached_router"
            | "extended_is_reachability"
            | "old_style_is_reachability"
    )
}

/// Calculate bounded equal-cost logical paths using directed advertised metrics.
/// Edges with unknown metric are excluded and counted; they are never treated as
/// zero cost. Accumulated-cost overflow is excluded and counted. Enumeration is
/// iterative, deterministic, simple-path bounded and globally work-bounded, so
/// zero-cost cycles and dense unsuccessful branches cannot recurse or expand
/// without limit.
pub fn calculate_logical_spf(input: LogicalSpfInput<'_>) -> LogicalSpfResult {
    let topology = input.topology;
    let limits = input.resource_limits.clamped();
    let mut warnings = Vec::new();
    let mut vertex_ids = BTreeSet::new();
    let mut duplicate_vertex_ids = BTreeSet::new();
    for vertex in &topology.vertices {
        if !vertex_ids.insert(vertex.id.as_str()) {
            duplicate_vertex_ids.insert(vertex.id.as_str());
        }
    }
    let mut edge_ids = BTreeSet::new();
    let mut duplicate_edge_ids = BTreeSet::new();
    for edge in &topology.edges {
        if !edge_ids.insert(edge.id.as_str()) {
            duplicate_edge_ids.insert(edge.id.as_str());
        }
    }
    if !duplicate_vertex_ids.is_empty() || !duplicate_edge_ids.is_empty() {
        return empty_result(
            &input,
            "malformed_logical_topology_input_rejected",
            "not_established",
            "not_applicable",
            vec![format!(
                "malformed logical topology input: duplicate vertex ids {:?}, duplicate edge ids {:?}",
                duplicate_vertex_ids, duplicate_edge_ids
            )],
        );
    }
    let topology_definitive = topology.construction_eligibility
        == "logical_topology_derived_from_compatible_lsdb_evidence";
    if !vertex_ids.contains(input.source_vertex_id)
        || !vertex_ids.contains(input.destination_vertex_id)
    {
        return empty_result(
            &input,
            "source_or_destination_unresolved_in_scoped_logical_topology",
            "not_established",
            "not_applicable",
            vec![
                "selected source or destination identity is unresolved in this topology scope"
                    .into(),
            ],
        );
    }

    let vertex_unresolved: BTreeMap<&str, bool> = topology
        .vertices
        .iter()
        .map(|vertex| (vertex.id.as_str(), vertex.unresolved))
        .collect();
    let mut adjacency: BTreeMap<&str, Vec<&crate::igp_topology::LogicalTopologyEdge>> =
        BTreeMap::new();
    let mut edge_evidence: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unresolved_or_ineligible_edges_excluded = 0usize;
    let mut malformed_edges_excluded = 0usize;
    for edge in &topology.edges {
        let endpoints_exist = vertex_ids.contains(edge.source_vertex_id.as_str())
            && vertex_ids.contains(edge.target_vertex_id.as_str());
        let endpoints_unresolved = vertex_unresolved
            .get(edge.source_vertex_id.as_str())
            .copied()
            .unwrap_or(true)
            || vertex_unresolved
                .get(edge.target_vertex_id.as_str())
                .copied()
                .unwrap_or(true);
        let topology_compatible = edge.topology_id == topology.scope.topology_id;
        let eligible = endpoints_exist
            && !endpoints_unresolved
            && edge.resolution_status == "advertised_logical_relationship"
            && eligible_relationship_type(&edge.relationship_type)
            && topology_compatible;
        if !endpoints_exist {
            malformed_edges_excluded += 1;
            continue;
        }
        if !eligible {
            unresolved_or_ineligible_edges_excluded += 1;
            continue;
        }
        adjacency
            .entry(edge.source_vertex_id.as_str())
            .or_default()
            .push(edge);
        edge_evidence.insert(edge.id.clone(), edge.evidence_refs.clone());
    }
    for edges in adjacency.values_mut() {
        edges.sort_by(|left, right| left.id.cmp(&right.id));
    }
    if malformed_edges_excluded > 0 {
        warnings.push(
            "edges referencing missing endpoint vertices were excluded as malformed topology input"
                .into(),
        );
    }
    if unresolved_or_ineligible_edges_excluded > 0 {
        warnings.push(
            "unresolved, topology-incompatible or computation-ineligible relationships were excluded from definitive SPF adjacency"
                .into(),
        );
    }

    let mut distances: BTreeMap<String, u64> = BTreeMap::new();
    let mut predecessors: PredecessorMap = BTreeMap::new();
    let mut queue: BTreeSet<(u64, String)> = BTreeSet::new();
    let mut relaxations = 0usize;
    let mut resource_bound_exhausted = false;
    let mut missing_metric_edges_excluded = 0usize;
    let mut overflow_edges_excluded = 0usize;
    let mut predecessors_truncated = 0usize;
    distances.insert(input.source_vertex_id.into(), 0);
    queue.insert((0, input.source_vertex_id.into()));

    'outer: while let Some((cost, vertex)) = queue.pop_first() {
        if distances.get(&vertex).is_some_and(|best| *best != cost) {
            continue;
        }
        if let Some(destination_cost) = distances.get(input.destination_vertex_id)
            && cost > *destination_cost
        {
            break;
        }
        let Some(edges) = adjacency.get(vertex.as_str()) else {
            continue;
        };
        for edge in edges {
            relaxations += 1;
            if relaxations > limits.max_relaxations {
                resource_bound_exhausted = true;
                warnings.push(
                    "SPF relaxation resource bound exhausted; distance result is provisional"
                        .into(),
                );
                break 'outer;
            }
            let Some(metric) = edge.metric else {
                missing_metric_edges_excluded += 1;
                continue;
            };
            let Some(next_cost) = cost.checked_add(metric) else {
                overflow_edges_excluded += 1;
                continue;
            };
            let target = edge.target_vertex_id.clone();
            let replace = distances.get(&target).is_none_or(|best| next_cost < *best);
            if replace {
                distances.insert(target.clone(), next_cost);
                predecessors.insert(target.clone(), vec![(vertex.clone(), edge.id.clone())]);
                queue.insert((next_cost, target));
            } else if distances.get(&target) == Some(&next_cost) {
                let pred = (vertex.clone(), edge.id.clone());
                let entry = predecessors.entry(target).or_default();
                if !entry.contains(&pred) {
                    if entry.len() >= limits.max_predecessors_per_vertex {
                        predecessors_truncated += 1;
                    } else {
                        entry.push(pred);
                        entry.sort();
                    }
                }
            }
        }
    }

    if input.source_vertex_id == input.destination_vertex_id {
        distances.insert(input.source_vertex_id.into(), 0);
    }
    let mut paths = Vec::new();
    let mut enumeration = EnumerationOutcome {
        paths: Vec::new(),
        omitted_equal_cost_alternatives: 0,
        additional_unknown: false,
        truncated: false,
        path_length_bound_exhausted: false,
        work: 0,
        work_limit_exhausted: false,
        evidence_refs_truncated: false,
        zero_cost_cycle_edges_avoided: 0,
    };
    if let Some(cost) = distances.get(input.destination_vertex_id).copied() {
        if input.source_vertex_id == input.destination_vertex_id {
            paths.push(LogicalSpfPath {
                cost: 0,
                vertices: vec![input.source_vertex_id.into()],
                edges: Vec::new(),
                evidence_refs: Vec::new(),
                evidence_refs_omitted: 0,
            });
        } else {
            for preds in predecessors.values_mut() {
                preds.sort();
            }
            enumeration = enumerate_equal_cost_paths(
                input.destination_vertex_id,
                input.source_vertex_id,
                &predecessors,
                &edge_evidence,
                limits,
                cost,
            );
            paths = enumeration.paths.clone();
        }
    }

    if missing_metric_edges_excluded > 0 {
        warnings.push(
            "edges with unknown advertised metric were excluded rather than assigned zero cost"
                .into(),
        );
    }
    if overflow_edges_excluded > 0 {
        warnings.push("edges whose accumulated cost overflowed were excluded".into());
    }
    if predecessors_truncated > 0 || enumeration.truncated {
        warnings.push("equal-cost predecessor or path enumeration reached a resource bound".into());
    }
    if enumeration.evidence_refs_truncated {
        warnings.push(
            "one or more path evidence-reference sets were truncated; path topology remains usable but evidence presentation is partial"
                .into(),
        );
    }
    if !topology_definitive {
        warnings.push(format!(
            "topology construction eligibility is {}; SPF result is provisional",
            topology.construction_eligibility
        ));
    }

    let input_incomplete = !topology_definitive
        || missing_metric_edges_excluded > 0
        || overflow_edges_excluded > 0
        || unresolved_or_ineligible_edges_excluded > 0
        || malformed_edges_excluded > 0;
    let distance_established =
        distances.contains_key(input.destination_vertex_id) && !resource_bound_exhausted;
    let distance_status = if !distances.contains_key(input.destination_vertex_id) {
        "not_established"
    } else if distance_established && !input_incomplete {
        "established"
    } else {
        "provisional"
    };
    let predecessor_limited = predecessors_truncated > 0 || resource_bound_exhausted;
    let enumeration_complete = distances.contains_key(input.destination_vertex_id)
        && !resource_bound_exhausted
        && !predecessor_limited
        && !enumeration.truncated
        && !enumeration.work_limit_exhausted;
    let path_enumeration_status = if !distances.contains_key(input.destination_vertex_id) {
        "no_path"
    } else if input.source_vertex_id == input.destination_vertex_id || enumeration_complete {
        "complete"
    } else {
        "partial"
    };
    let additional_unknown = predecessor_limited || enumeration.additional_unknown;
    let equal_cost_path_count = if path_enumeration_status == "complete" && !additional_unknown {
        Some(paths.len() + enumeration.omitted_equal_cost_alternatives)
    } else {
        None
    };

    let calculation_status = if resource_bound_exhausted {
        "spf_resource_bound_exhausted_provisional_distance"
    } else if paths.is_empty() {
        if topology_definitive
            && !input_incomplete
            && predecessors_truncated == 0
            && !enumeration.truncated
        {
            "destination_unreachable_in_complete_eligible_logical_topology"
        } else {
            "destination_unknown_because_topology_or_enumeration_incomplete"
        }
    } else if path_enumeration_status == "complete" && topology_definitive && !input_incomplete {
        "equal_cost_logical_paths_derived_enumeration_complete"
    } else {
        "provisional_equal_cost_logical_paths_enumeration_partial_or_topology_incomplete"
    };

    LogicalSpfResult {
        source_vertex_id: input.source_vertex_id.into(),
        destination_vertex_id: input.destination_vertex_id.into(),
        calculation_status: calculation_status.into(),
        equal_cost_path_count,
        returned_path_count: paths.len(),
        omitted_equal_cost_alternatives: enumeration.omitted_equal_cost_alternatives,
        additional_equal_cost_alternatives_unknown: additional_unknown,
        distance_status: distance_status.into(),
        path_enumeration_status: path_enumeration_status.into(),
        enumeration_work: enumeration.work,
        enumeration_work_limit_exhausted: enumeration.work_limit_exhausted,
        evidence_refs_truncated: enumeration.evidence_refs_truncated,
        paths,
        topology_construction_eligibility: topology.construction_eligibility.clone(),
        topology_analysis_mode: topology.analysis_mode.clone(),
        topology_analysis_time_ns: topology.analysis_time_ns,
        relaxations,
        resource_bound_exhausted,
        missing_metric_edges_excluded,
        overflow_edges_excluded,
        unresolved_or_ineligible_edges_excluded,
        malformed_edges_excluded,
        predecessors_truncated,
        path_enumeration_truncated: enumeration.truncated,
        path_length_bound_exhausted: enumeration.path_length_bound_exhausted,
        zero_cost_cycle_edges_avoided: enumeration.zero_cost_cycle_edges_avoided,
        evidence_boundary:
            "logical_spf_from_advertised_topology_not_installed_routing_not_forwarding".into(),
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::igp::IgpProtocol;
    use crate::igp_topology::{
        LogicalTopologyEdge, LogicalTopologyScope, LogicalTopologyVertex, LogicalVertexKind,
    };
    use crate::semantic_evidence::{AcquisitionScopeContract, ScopedPopulationCoverage};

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

    fn edge(id: &str, source: &str, target: &str, metric: Option<u64>) -> LogicalTopologyEdge {
        LogicalTopologyEdge {
            id: id.into(),
            source_vertex_id: source.into(),
            target_vertex_id: target.into(),
            relationship_type: "point_to_point".into(),
            directed: true,
            metric,
            metric_source: if metric.is_some() {
                "advertised_metric"
            } else {
                "unknown"
            }
            .into(),
            topology_id: None,
            local_interface_address: None,
            remote_interface_address: None,
            local_interface_id: None,
            remote_interface_id: None,
            resolution_status: "advertised_logical_relationship".into(),
            traffic_engineering: None,
            segment_routing: None,
            evidence_refs: vec![format!("evidence-{id}")],
        }
    }

    fn topology(
        edges: Vec<LogicalTopologyEdge>,
        construction_eligibility: &str,
    ) -> LogicalTopology {
        let mut ids = BTreeSet::new();
        for edge in &edges {
            ids.insert(edge.source_vertex_id.clone());
            ids.insert(edge.target_vertex_id.clone());
        }
        let vertices = ids
            .into_iter()
            .map(|id| LogicalTopologyVertex {
                identity: id.clone(),
                id,
                kind: LogicalVertexKind::OspfRouter,
                identity_kind: "ospf_router_id".into(),
                unresolved: false,
                fragment_ids: Vec::new(),
                evidence_refs: Vec::new(),
                evidence_refs_omitted: 0,
                segment_routing: None,
                segment_routing_observations: Vec::new(),
                segment_routing_conflicting_attributes: Vec::new(),
                segment_routing_resolution_eligibility: None,
            })
            .collect();
        LogicalTopology {
            scope: scope(),
            vertices,
            edges,
            prefixes: Vec::new(),
            construction_eligibility: construction_eligibility.into(),
            evidence_boundary: "test".into(),
            analysis_time_ns: 1_000,
            analysis_mode: "synthetic_control".into(),
            source_qualification: "synthetic_control".into(),
            observation_freshness: "synthetic_control".into(),
            population_coverage: ScopedPopulationCoverage::Complete,
            declared_scope: AcquisitionScopeContract::CompleteScopedTable,
            capture_identity: None,
            input_advertisements: 0,
            compatible_advertisements: 0,
            incompatible_advertisements: 0,
            excluded_advertisements: 0,
            unknown_lifetime_advertisements: 0,
            omitted_vertices: 0,
            omitted_edges: 0,
            omitted_prefixes: 0,
            unknown_topology_memberships: 0,
            conflicting_topology_memberships: 0,
            legacy_parser_revision_entries: 0,
            warnings: Vec::new(),
        }
    }

    fn spf<'a>(
        topology: &'a LogicalTopology,
        source: &'a str,
        destination: &'a str,
    ) -> LogicalSpfResult {
        calculate_logical_spf(LogicalSpfInput {
            topology,
            source_vertex_id: source,
            destination_vertex_id: destination,
            resource_limits: Default::default(),
        })
    }

    #[test]
    fn diamond_topology_preserves_both_equal_cost_alternatives() {
        let topology = topology(
            vec![
                edge("a-b", "a", "b", Some(10)),
                edge("b-d", "b", "d", Some(10)),
                edge("a-c", "a", "c", Some(10)),
                edge("c-d", "c", "d", Some(10)),
                edge("a-d-expensive", "a", "d", Some(30)),
            ],
            "logical_topology_derived_from_compatible_lsdb_evidence",
        );
        let result = spf(&topology, "a", "d");
        assert_eq!(
            result.calculation_status,
            "equal_cost_logical_paths_derived_enumeration_complete"
        );
        assert_eq!(result.equal_cost_path_count, Some(2));
        assert!(result.paths.iter().all(|path| path.cost == 20));
        let edge_sets: BTreeSet<Vec<String>> =
            result.paths.iter().map(|path| path.edges.clone()).collect();
        assert_eq!(
            edge_sets,
            BTreeSet::from([
                vec!["a-b".to_string(), "b-d".to_string()],
                vec!["a-c".to_string(), "c-d".to_string()],
            ])
        );
        assert!(
            result
                .paths
                .iter()
                .all(|path| !path.evidence_refs.is_empty())
        );
        assert_eq!(
            result,
            spf(&topology, "a", "d"),
            "SPF ordering must be deterministic"
        );
    }

    #[test]
    fn parallel_links_remain_distinct_equal_cost_alternatives() {
        let topology = topology(
            vec![
                edge("parallel-1", "a", "b", Some(5)),
                edge("parallel-2", "a", "b", Some(5)),
            ],
            "logical_topology_derived_from_compatible_lsdb_evidence",
        );
        let result = spf(&topology, "a", "b");
        assert_eq!(result.equal_cost_path_count, Some(2));
        let edge_ids: BTreeSet<String> = result
            .paths
            .iter()
            .map(|path| path.edges[0].clone())
            .collect();
        assert_eq!(
            edge_ids,
            BTreeSet::from(["parallel-1".into(), "parallel-2".into()])
        );
    }

    #[test]
    fn missing_metric_is_not_substituted_and_does_not_prove_unreachability() {
        let topology = topology(
            vec![edge("unknown-metric", "a", "b", None)],
            "logical_topology_derived_from_compatible_lsdb_evidence",
        );
        let result = spf(&topology, "a", "b");
        assert_eq!(result.missing_metric_edges_excluded, 1);
        assert_eq!(
            result.calculation_status,
            "destination_unknown_because_topology_or_enumeration_incomplete"
        );
        assert!(result.paths.is_empty());
    }

    #[test]
    fn incomplete_topology_cannot_establish_definitive_absence() {
        let topology = topology(
            vec![edge("a-b", "a", "b", Some(1))],
            "provisional_incomplete_or_unresolved_identity",
        );
        let result = spf(&topology, "a", "b");
        assert_eq!(
            result.calculation_status,
            "provisional_equal_cost_logical_paths_enumeration_partial_or_topology_incomplete"
        );
        let absent = spf(&topology, "b", "a");
        assert_eq!(
            absent.calculation_status,
            "destination_unknown_because_topology_or_enumeration_incomplete"
        );
    }

    #[test]
    fn accumulated_cost_overflow_is_explicitly_excluded() {
        let topology = topology(
            vec![
                edge("a-b-max", "a", "b", Some(u64::MAX)),
                edge("b-d-overflow", "b", "d", Some(1)),
            ],
            "logical_topology_derived_from_compatible_lsdb_evidence",
        );
        let result = spf(&topology, "a", "d");
        assert_eq!(result.overflow_edges_excluded, 1);
        assert!(result.paths.is_empty());
    }

    #[test]
    fn zero_cost_cycles_terminate_without_revisiting_vertices() {
        let topology = topology(
            vec![
                edge("a-b-zero", "a", "b", Some(0)),
                edge("b-c-zero", "b", "c", Some(0)),
                edge("c-b-zero", "c", "b", Some(0)),
                edge("c-d", "c", "d", Some(5)),
            ],
            "logical_topology_derived_from_compatible_lsdb_evidence",
        );
        let result = spf(&topology, "a", "d");
        assert_eq!(result.equal_cost_path_count, Some(1));
        assert_eq!(result.paths[0].cost, 5);
        assert_eq!(result.paths[0].vertices, vec!["a", "b", "c", "d"]);
    }

    #[test]
    fn path_enumeration_bound_is_explicit_and_deterministic() {
        let topology = topology(
            vec![
                edge("a-b", "a", "b", Some(1)),
                edge("b-d", "b", "d", Some(1)),
                edge("a-c", "a", "c", Some(1)),
                edge("c-d", "c", "d", Some(1)),
            ],
            "logical_topology_derived_from_compatible_lsdb_evidence",
        );
        let mut limits = SpfResourceLimits::default();
        limits.max_equal_cost_paths = 1;
        let result = calculate_logical_spf(LogicalSpfInput {
            topology: &topology,
            source_vertex_id: "a",
            destination_vertex_id: "d",
            resource_limits: limits,
        });
        assert_eq!(result.returned_path_count, 1);
        assert_eq!(result.equal_cost_path_count, Some(2));
        assert_eq!(result.omitted_equal_cost_alternatives, 1);
        assert!(!result.path_enumeration_truncated);
        assert_eq!(result.path_enumeration_status, "complete");
        assert_eq!(
            result.calculation_status,
            "equal_cost_logical_paths_derived_enumeration_complete"
        );
    }

    #[test]
    fn spf_representative_chain_workloads_are_bounded_and_deterministic() {
        for size in [100usize, 1_000, 10_000] {
            let edges: Vec<_> = (0..size - 1)
                .map(|index| {
                    edge(
                        &format!("e{index}"),
                        &format!("v{index}"),
                        &format!("v{}", index + 1),
                        Some(1),
                    )
                })
                .collect();
            let topology = topology(
                edges,
                "logical_topology_derived_from_compatible_lsdb_evidence",
            );
            let mut limits = SpfResourceLimits::default();
            if size < 10_000 {
                limits.max_path_vertices = size + 1;
            }
            let started = std::time::Instant::now();
            let result = calculate_logical_spf(LogicalSpfInput {
                topology: &topology,
                source_vertex_id: "v0",
                destination_vertex_id: &format!("v{}", size - 1),
                resource_limits: limits,
            });
            eprintln!(
                "spf-chain-size={size} elapsed_ms={} relaxations={}",
                started.elapsed().as_millis(),
                result.relaxations
            );
            assert_eq!(result.relaxations, size - 1);
            assert!(!result.resource_bound_exhausted);
            if size <= MAX_SPF_PATH_VERTICES {
                assert_eq!(result.equal_cost_path_count, Some(1));
                assert_eq!(result.paths[0].cost, size as u64 - 1);
                assert_eq!(result.paths[0].vertices.len(), size);
            } else {
                assert_eq!(result.distance_status, "established");
                assert!(result.path_enumeration_truncated);
                assert!(result.path_length_bound_exhausted);
                assert!(
                    result.paths.is_empty(),
                    "a path beyond the explicit vertex-output bound must not be truncated silently"
                );
            }
        }
    }

    #[test]
    fn unresolved_source_or_destination_is_preserved() {
        let topology = topology(
            vec![edge("a-b", "a", "b", Some(1))],
            "logical_topology_derived_from_compatible_lsdb_evidence",
        );
        let result = spf(&topology, "a", "missing");
        assert_eq!(
            result.calculation_status,
            "source_or_destination_unresolved_in_scoped_logical_topology"
        );
        assert_eq!(result.destination_vertex_id, "missing");
    }
    #[test]
    fn exact_return_limit_is_not_confused_with_population_truncation() {
        let topology = topology(
            vec![edge("only", "a", "b", Some(1))],
            "logical_topology_derived_from_compatible_lsdb_evidence",
        );
        let mut limits = SpfResourceLimits::default();
        limits.max_equal_cost_paths = 1;
        let result = calculate_logical_spf(LogicalSpfInput {
            topology: &topology,
            source_vertex_id: "a",
            destination_vertex_id: "b",
            resource_limits: limits,
        });
        assert_eq!(result.returned_path_count, 1);
        assert_eq!(result.equal_cost_path_count, Some(1));
        assert_eq!(result.omitted_equal_cost_alternatives, 0);
        assert_eq!(result.path_enumeration_status, "complete");
        assert!(!result.path_enumeration_truncated);
    }

    #[test]
    fn relaxation_bound_makes_discovered_distance_and_ecmp_population_provisional() {
        let topology = topology(
            vec![
                edge("0-a-d-expensive", "a", "d", Some(10)),
                edge("1-a-b", "a", "b", Some(1)),
                edge("2-b-d", "b", "d", Some(1)),
            ],
            "logical_topology_derived_from_compatible_lsdb_evidence",
        );
        let mut limits = SpfResourceLimits::default();
        limits.max_relaxations = 1;
        let result = calculate_logical_spf(LogicalSpfInput {
            topology: &topology,
            source_vertex_id: "a",
            destination_vertex_id: "d",
            resource_limits: limits,
        });
        assert!(result.resource_bound_exhausted);
        assert_eq!(result.distance_status, "provisional");
        assert_eq!(result.paths.len(), 1);
        assert_eq!(result.paths[0].cost, 10);
        assert_eq!(result.path_enumeration_status, "partial");
        assert_eq!(result.equal_cost_path_count, None);
        assert!(result.additional_equal_cost_alternatives_unknown);
        assert_eq!(
            result.calculation_status,
            "spf_resource_bound_exhausted_provisional_distance"
        );
    }

    #[test]
    fn dense_unsuccessful_branches_consume_global_enumeration_work() {
        let mut edges = vec![edge("a-d", "a", "d", Some(100))];
        for index in 0..10 {
            edges.push(edge(
                &format!("a-x{index}"),
                "a",
                &format!("x{index}"),
                Some(1),
            ));
            edges.push(edge(
                &format!("x{index}-d"),
                &format!("x{index}"),
                "d",
                Some(99),
            ));
            // These expensive successor branches have the same distance to d
            // but never reach back to the source.
            for branch in 0..10 {
                edges.push(edge(
                    &format!("x{index}-y{index}-{branch}"),
                    &format!("x{index}"),
                    &format!("y{index}-{branch}"),
                    Some(0),
                ));
                edges.push(edge(
                    &format!("y{index}-{branch}-d"),
                    &format!("y{index}-{branch}"),
                    "d",
                    Some(99),
                ));
            }
        }
        let topology = topology(
            edges,
            "logical_topology_derived_from_compatible_lsdb_evidence",
        );
        let mut limits = SpfResourceLimits::default();
        limits.max_equal_cost_paths = 1;
        limits.max_enumeration_work = 32;
        let result = calculate_logical_spf(LogicalSpfInput {
            topology: &topology,
            source_vertex_id: "a",
            destination_vertex_id: "d",
            resource_limits: limits,
        });
        assert_eq!(result.distance_status, "established");
        assert!(result.enumeration_work <= 32);
        assert!(result.enumeration_work_limit_exhausted || result.path_enumeration_truncated);
        assert_eq!(result.path_enumeration_status, "partial");
        assert_eq!(result.equal_cost_path_count, None);
    }

    #[test]
    fn unresolved_or_missing_endpoint_edges_do_not_participate_in_definitive_spf() {
        let mut unresolved = edge("a-u", "a", "u", Some(1));
        unresolved.resolution_status = "unresolved_advertiser_or_target_identity".into();
        let missing_endpoint = edge("missing-d", "missing", "d", Some(1));
        let mut topology = topology(
            vec![
                unresolved,
                missing_endpoint,
                edge("a-d-expensive", "a", "d", Some(10)),
            ],
            "logical_topology_derived_from_compatible_lsdb_evidence",
        );
        topology.vertices.retain(|vertex| vertex.id != "missing");
        let result = spf(&topology, "a", "d");
        assert_eq!(result.unresolved_or_ineligible_edges_excluded, 1);
        assert_eq!(result.malformed_edges_excluded, 1);
        assert_eq!(result.paths[0].cost, 10);
        assert_eq!(
            result.calculation_status,
            "provisional_equal_cost_logical_paths_enumeration_partial_or_topology_incomplete"
        );
    }

    #[test]
    fn duplicate_vertex_or_edge_identity_is_rejected_as_malformed_input() {
        let mut topology = topology(
            vec![edge("duplicate", "a", "b", Some(1))],
            "logical_topology_derived_from_compatible_lsdb_evidence",
        );
        topology.edges.push(edge("duplicate", "a", "b", Some(1)));
        let result = spf(&topology, "a", "b");
        assert_eq!(
            result.calculation_status,
            "malformed_logical_topology_input_rejected"
        );
        assert!(result.paths.is_empty());
    }

    #[test]
    fn repeated_evidence_references_are_not_counted_as_repeat_omissions() {
        let mut shared = edge("a-b", "a", "b", Some(1));
        shared.evidence_refs = vec!["ev1".into(), "ev2".into(), "ev1".into(), "ev2".into()];
        let topology = topology(
            vec![shared],
            "logical_topology_derived_from_compatible_lsdb_evidence",
        );
        let mut limits = SpfResourceLimits::default();
        limits.max_path_evidence_refs = 1;
        let result = calculate_logical_spf(LogicalSpfInput {
            topology: &topology,
            source_vertex_id: "a",
            destination_vertex_id: "b",
            resource_limits: limits,
        });
        assert_eq!(result.paths.len(), 1);
        assert_eq!(result.paths[0].evidence_refs.len(), 1);
        assert_eq!(result.paths[0].evidence_refs_omitted, 1);
        assert!(result.evidence_refs_truncated);
        assert_eq!(result.path_enumeration_status, "complete");
    }
}
