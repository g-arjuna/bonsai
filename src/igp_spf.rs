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

/// Caller-selected computation bounds. Production use should retain the
/// defaults; focused tests can use smaller values to exercise deterministic
/// truncation without large allocations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpfResourceLimits {
    pub max_relaxations: usize,
    pub max_predecessors_per_vertex: usize,
    pub max_equal_cost_paths: usize,
    pub max_path_vertices: usize,
    pub max_path_evidence_refs: usize,
}

impl Default for SpfResourceLimits {
    fn default() -> Self {
        Self {
            max_relaxations: MAX_SPF_RELAXATIONS,
            max_predecessors_per_vertex: MAX_SPF_PREDECESSORS_PER_VERTEX,
            max_equal_cost_paths: MAX_SPF_EQUAL_COST_PATHS,
            max_path_vertices: MAX_SPF_PATH_VERTICES,
            max_path_evidence_refs: MAX_SPF_PATH_EVIDENCE_REFS,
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
    pub equal_cost_path_count: usize,
    pub paths: Vec<LogicalSpfPath>,
    pub topology_construction_eligibility: String,
    pub topology_analysis_mode: String,
    pub topology_analysis_time_ns: i64,
    pub relaxations: usize,
    pub resource_bound_exhausted: bool,
    pub missing_metric_edges_excluded: usize,
    pub overflow_edges_excluded: usize,
    pub predecessors_truncated: usize,
    pub path_enumeration_truncated: bool,
    pub zero_cost_cycle_edges_avoided: usize,
    pub evidence_boundary: String,
    pub warnings: Vec<String>,
}

type PredecessorMap = BTreeMap<String, Vec<(String, String)>>;

#[allow(clippy::too_many_arguments)]
fn backtrack_equal_cost_paths(
    vertex: &str,
    source: &str,
    predecessors: &PredecessorMap,
    edge_evidence: &BTreeMap<String, Vec<String>>,
    limits: SpfResourceLimits,
    cost: u64,
    vertices_reverse: &mut Vec<String>,
    edges_reverse: &mut Vec<String>,
    paths: &mut Vec<LogicalSpfPath>,
    path_enumeration_truncated: &mut bool,
    zero_cost_cycle_edges_avoided: &mut usize,
) {
    if paths.len() >= limits.max_equal_cost_paths {
        *path_enumeration_truncated = true;
        return;
    }
    if vertex == source {
        let mut vertices = vertices_reverse.clone();
        let mut edges = edges_reverse.clone();
        vertices.reverse();
        edges.reverse();
        let mut evidence_refs = BTreeSet::new();
        let mut evidence_refs_omitted = 0usize;
        for edge_id in &edges {
            if let Some(refs) = edge_evidence.get(edge_id) {
                for reference in refs {
                    if evidence_refs.len() >= limits.max_path_evidence_refs {
                        evidence_refs_omitted += 1;
                    } else {
                        evidence_refs.insert(reference.clone());
                    }
                }
            }
        }
        paths.push(LogicalSpfPath {
            cost,
            vertices,
            edges,
            evidence_refs: evidence_refs.into_iter().collect(),
            evidence_refs_omitted,
        });
        return;
    }
    if vertices_reverse.len() >= limits.max_path_vertices {
        *path_enumeration_truncated = true;
        return;
    }
    let Some(preds) = predecessors.get(vertex) else {
        return;
    };
    for (pred_vertex, edge_id) in preds {
        if vertices_reverse.iter().any(|item| item == pred_vertex) {
            *zero_cost_cycle_edges_avoided += 1;
            continue;
        }
        vertices_reverse.push(pred_vertex.clone());
        edges_reverse.push(edge_id.clone());
        backtrack_equal_cost_paths(
            pred_vertex,
            source,
            predecessors,
            edge_evidence,
            limits,
            cost,
            vertices_reverse,
            edges_reverse,
            paths,
            path_enumeration_truncated,
            zero_cost_cycle_edges_avoided,
        );
        edges_reverse.pop();
        vertices_reverse.pop();
        if paths.len() >= limits.max_equal_cost_paths {
            *path_enumeration_truncated = true;
            return;
        }
    }
}

/// Calculate bounded equal-cost logical paths using directed advertised metrics.
/// Edges with unknown metric are excluded and counted; they are never treated as
/// zero cost. Accumulated-cost overflow is excluded and counted. Enumeration is
/// deterministic and simple-path bounded, so zero-cost cycles cannot recurse
/// indefinitely.
pub fn calculate_logical_spf(input: LogicalSpfInput<'_>) -> LogicalSpfResult {
    let topology = input.topology;
    let limits = input.resource_limits;
    let vertex_ids: BTreeSet<&str> = topology
        .vertices
        .iter()
        .map(|vertex| vertex.id.as_str())
        .collect();
    let mut warnings = Vec::new();
    let topology_definitive = topology.construction_eligibility
        == "logical_topology_derived_from_compatible_lsdb_evidence";
    if !vertex_ids.contains(input.source_vertex_id)
        || !vertex_ids.contains(input.destination_vertex_id)
    {
        return LogicalSpfResult {
            source_vertex_id: input.source_vertex_id.into(),
            destination_vertex_id: input.destination_vertex_id.into(),
            calculation_status: "source_or_destination_unresolved_in_scoped_logical_topology"
                .into(),
            equal_cost_path_count: 0,
            paths: Vec::new(),
            topology_construction_eligibility: topology.construction_eligibility.clone(),
            topology_analysis_mode: topology.analysis_mode.clone(),
            topology_analysis_time_ns: topology.analysis_time_ns,
            relaxations: 0,
            resource_bound_exhausted: false,
            missing_metric_edges_excluded: 0,
            overflow_edges_excluded: 0,
            predecessors_truncated: 0,
            path_enumeration_truncated: false,
            zero_cost_cycle_edges_avoided: 0,
            evidence_boundary:
                "logical_spf_from_advertised_topology_not_installed_routing_not_forwarding".into(),
            warnings: vec![
                "selected source or destination identity is unresolved in this topology scope"
                    .into(),
            ],
        };
    }

    let mut adjacency: BTreeMap<&str, Vec<&crate::igp_topology::LogicalTopologyEdge>> =
        BTreeMap::new();
    let mut edge_evidence: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for edge in &topology.edges {
        adjacency
            .entry(edge.source_vertex_id.as_str())
            .or_default()
            .push(edge);
        edge_evidence.insert(edge.id.clone(), edge.evidence_refs.clone());
    }
    for edges in adjacency.values_mut() {
        edges.sort_by(|left, right| left.id.cmp(&right.id));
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
                warnings.push("SPF relaxation resource bound exhausted; result is partial".into());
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
    let mut path_enumeration_truncated = false;
    let mut zero_cost_cycle_edges_avoided = 0usize;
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
            let mut vertices_reverse = vec![input.destination_vertex_id.to_string()];
            let mut edges_reverse = Vec::new();
            backtrack_equal_cost_paths(
                input.destination_vertex_id,
                input.source_vertex_id,
                &predecessors,
                &edge_evidence,
                limits,
                cost,
                &mut vertices_reverse,
                &mut edges_reverse,
                &mut paths,
                &mut path_enumeration_truncated,
                &mut zero_cost_cycle_edges_avoided,
            );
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
    if predecessors_truncated > 0 || path_enumeration_truncated {
        warnings.push("equal-cost predecessor or path enumeration reached a resource bound".into());
    }
    if !topology_definitive {
        warnings.push(format!(
            "topology construction eligibility is {}; SPF result is provisional",
            topology.construction_eligibility
        ));
    }

    let calculation_status = if resource_bound_exhausted {
        "spf_resource_bound_exhausted_partial_result"
    } else if paths.is_empty() {
        if topology_definitive
            && missing_metric_edges_excluded == 0
            && overflow_edges_excluded == 0
            && predecessors_truncated == 0
            && !path_enumeration_truncated
        {
            "destination_unreachable_in_complete_scoped_logical_topology"
        } else {
            "destination_unknown_or_unreachable_in_incomplete_logical_evidence"
        }
    } else if topology_definitive
        && missing_metric_edges_excluded == 0
        && overflow_edges_excluded == 0
        && predecessors_truncated == 0
        && !path_enumeration_truncated
    {
        "equal_cost_logical_paths_derived"
    } else {
        "provisional_equal_cost_logical_paths"
    };

    LogicalSpfResult {
        source_vertex_id: input.source_vertex_id.into(),
        destination_vertex_id: input.destination_vertex_id.into(),
        calculation_status: calculation_status.into(),
        equal_cost_path_count: paths.len(),
        paths,
        topology_construction_eligibility: topology.construction_eligibility.clone(),
        topology_analysis_mode: topology.analysis_mode.clone(),
        topology_analysis_time_ns: topology.analysis_time_ns,
        relaxations,
        resource_bound_exhausted,
        missing_metric_edges_excluded,
        overflow_edges_excluded,
        predecessors_truncated,
        path_enumeration_truncated,
        zero_cost_cycle_edges_avoided,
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
            resolution_status: "advertised_logical_relationship".into(),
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
            "equal_cost_logical_paths_derived"
        );
        assert_eq!(result.equal_cost_path_count, 2);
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
        assert_eq!(result.equal_cost_path_count, 2);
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
            "destination_unknown_or_unreachable_in_incomplete_logical_evidence"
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
            "provisional_equal_cost_logical_paths"
        );
        let absent = spf(&topology, "b", "a");
        assert_eq!(
            absent.calculation_status,
            "destination_unknown_or_unreachable_in_incomplete_logical_evidence"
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
        assert_eq!(result.equal_cost_path_count, 1);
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
        assert_eq!(result.equal_cost_path_count, 1);
        assert!(result.path_enumeration_truncated);
        assert_eq!(
            result.calculation_status,
            "provisional_equal_cost_logical_paths"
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
            if size < 10_000 {
                assert_eq!(result.equal_cost_path_count, 1);
                assert_eq!(result.paths[0].cost, size as u64 - 1);
                assert_eq!(result.paths[0].vertices.len(), size);
            } else {
                assert!(result.path_enumeration_truncated);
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
}
