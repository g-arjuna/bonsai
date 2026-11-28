//! Bounded logical topology derivation from normalized LSDB advertisements.
//!
//! The output is advertised logical topology evidence only. It is neither
//! physical connectivity nor forwarding-plane proof, and incomplete input
//! coverage is never treated as proof of absence.

use crate::igp::{IgpIdentityCompleteness, IgpProtocol, LinkStateEvidence};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const MAX_LOGICAL_TOPOLOGY_VERTICES: usize = 100_000;
pub const MAX_LOGICAL_TOPOLOGY_EDGES: usize = 200_000;
pub const MAX_LOGICAL_TOPOLOGY_PREFIXES: usize = 200_000;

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
    pub resolution_status: String,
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
    pub input_advertisements: usize,
    pub compatible_advertisements: usize,
    pub excluded_advertisements: usize,
    pub omitted_vertices: usize,
    pub omitted_edges: usize,
    pub omitted_prefixes: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

fn stable_hash<T: Serialize>(value: &T) -> String {
    hex::encode(Sha256::digest(
        serde_json::to_vec(value).expect("topology identity serializes"),
    ))
}

fn vertex_id(kind: &LogicalVertexKind, identity: &str) -> String {
    let prefix = match kind {
        LogicalVertexKind::OspfRouter => "ospf-router",
        LogicalVertexKind::OspfTransitNetwork => "ospf-transit-network",
        LogicalVertexKind::IsisSystem => "isis-system",
        LogicalVertexKind::IsisPseudonode => "isis-pseudonode",
        LogicalVertexKind::Unresolved => "unresolved",
    };
    format!("{prefix}-{}", stable_hash(&(prefix, identity)))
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
    entry_topology
        .cloned()
        .or_else(|| numeric.map(|value| value.to_string()))
}

fn add_vertex(
    vertices: &mut BTreeMap<String, LogicalTopologyVertex>,
    kind: LogicalVertexKind,
    identity: &str,
    identity_kind: &str,
    unresolved: bool,
    fragment: Option<&str>,
    evidence_ref: &str,
) -> String {
    let id = vertex_id(&kind, identity);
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
        });
    vertex.unresolved |= unresolved;
    if let Some(fragment) = fragment
        && !vertex.fragment_ids.iter().any(|item| item == fragment)
    {
        vertex.fragment_ids.push(fragment.to_string());
        vertex.fragment_ids.sort();
    }
    if !vertex.evidence_refs.iter().any(|item| item == evidence_ref) {
        vertex.evidence_refs.push(evidence_ref.to_string());
        vertex.evidence_refs.sort();
    }
    id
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

fn active(entry: &LinkStateEvidence) -> bool {
    entry.lifecycle_state.as_deref() == Some("current_advertisement") && !entry.identity_conflict
}

#[allow(clippy::too_many_arguments)]
fn push_edge(
    edges: &mut Vec<LogicalTopologyEdge>,
    omitted_edges: &mut usize,
    source: String,
    target: String,
    relationship_type: &str,
    metric: Option<u64>,
    metric_source: &str,
    topology_id: Option<String>,
    local_interface_address: Option<String>,
    remote_interface_address: Option<String>,
    resolution_status: &str,
    evidence_ref: String,
) {
    if edges.len() >= MAX_LOGICAL_TOPOLOGY_EDGES {
        *omitted_edges += 1;
        return;
    }
    let id = format!(
        "logical-edge-{}",
        stable_hash(&(
            &source,
            &target,
            relationship_type,
            metric,
            &topology_id,
            &local_interface_address,
            &remote_interface_address,
            &evidence_ref,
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
        resolution_status: resolution_status.to_string(),
        evidence_refs: vec![evidence_ref],
    });
}

/// Derive one bounded logical topology from advertisements already selected
/// for one compatible scope. Incompatible, expired, purged or conflicting
/// advertisements are counted and excluded rather than silently reinterpreted.
pub fn derive_logical_topology(
    entries: &[LinkStateEvidence],
    scope: LogicalTopologyScope,
) -> LogicalTopology {
    let mut vertices = BTreeMap::new();
    let mut edges = Vec::new();
    let mut prefixes = Vec::new();
    let mut warnings = Vec::new();
    let mut compatible_count = 0usize;
    let mut excluded = 0usize;
    let mut omitted_vertices = 0usize;
    let mut omitted_edges = 0usize;
    let mut omitted_prefixes = 0usize;
    let mut unresolved_identity = false;

    let mut ordered: Vec<&LinkStateEvidence> = entries.iter().collect();
    ordered.sort_by_key(|entry| evidence_ref(entry));
    for entry in ordered {
        if !compatible(entry, &scope) {
            continue;
        }
        compatible_count += 1;
        if !active(entry) {
            excluded += 1;
            continue;
        }
        if entry.identity_completeness != IgpIdentityCompleteness::TopologyEligible {
            unresolved_identity = true;
        }
        let reference = evidence_ref(entry);
        match entry.protocol {
            IgpProtocol::Ospfv2 => {
                let advertiser_kind = LogicalVertexKind::OspfRouter;
                let advertiser_id = add_vertex(
                    &mut vertices,
                    advertiser_kind,
                    &entry.advertising_router_or_system,
                    "ospf_router_id",
                    entry.advertising_identity_kind.as_deref() != Some("ospf_router_id"),
                    None,
                    &reference,
                );
                let source_id = if entry.lsa_type.as_deref() == Some("network") {
                    add_vertex(
                        &mut vertices,
                        LogicalVertexKind::OspfTransitNetwork,
                        &entry.lsa_lsp_identity,
                        "ospf_designated_router_interface_address",
                        false,
                        None,
                        &reference,
                    )
                } else {
                    advertiser_id.clone()
                };
                for relationship in &entry.advertised_relationships {
                    if relationship.relationship_type == "stub_network" {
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
                    if vertices.len() >= MAX_LOGICAL_TOPOLOGY_VERTICES
                        && !vertices.contains_key(&vertex_id(&target_kind, target_identity))
                    {
                        omitted_vertices += 1;
                        continue;
                    }
                    let target = add_vertex(
                        &mut vertices,
                        target_kind,
                        target_identity,
                        &relationship.identity_kind,
                        target_unresolved,
                        None,
                        &reference,
                    );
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
                        source_id.clone(),
                        target,
                        &relationship.relationship_type,
                        metric,
                        metric_source,
                        topology_value(
                            relationship.topology_id.as_ref(),
                            relationship.topology_id_numeric,
                        ),
                        relationship.local_interface_address.clone(),
                        relationship.remote_interface_address.clone(),
                        status,
                        reference.clone(),
                    );
                }
                for prefix in &entry.reachability_prefixes {
                    if prefixes.len() >= MAX_LOGICAL_TOPOLOGY_PREFIXES {
                        omitted_prefixes += 1;
                        continue;
                    }
                    prefixes.push(LogicalTopologyPrefix {
                        prefix: prefix.prefix.clone(),
                        advertiser_vertex_id: advertiser_id.clone(),
                        metric: prefix.metric,
                        external: prefix.external,
                        address_family: prefix.address_family.clone(),
                        topology_id: topology_value(
                            prefix.topology_id.as_ref(),
                            prefix.topology_id_numeric,
                        ),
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
                if vertices.len() >= MAX_LOGICAL_TOPOLOGY_VERTICES
                    && !vertices.contains_key(&vertex_id(&source_kind, &canonical_source))
                {
                    omitted_vertices += 1;
                    continue;
                }
                let source_id = add_vertex(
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
                );
                for relationship in &entry.advertised_relationships {
                    let relationship_topology = topology_value(
                        relationship.topology_id.as_ref(),
                        relationship.topology_id_numeric,
                    );
                    if relationship_topology != scope.topology_id {
                        continue;
                    }
                    let (target_kind, target_identity, target_unresolved) =
                        isis_vertex(&relationship.remote_identity);
                    if vertices.len() >= MAX_LOGICAL_TOPOLOGY_VERTICES
                        && !vertices.contains_key(&vertex_id(&target_kind, &target_identity))
                    {
                        omitted_vertices += 1;
                        continue;
                    }
                    let target = add_vertex(
                        &mut vertices,
                        target_kind,
                        &target_identity,
                        &relationship.identity_kind,
                        target_unresolved,
                        None,
                        &reference,
                    );
                    let status = if source_unresolved || target_unresolved {
                        unresolved_identity = true;
                        "unresolved_advertiser_or_target_identity"
                    } else {
                        "advertised_logical_relationship"
                    };
                    push_edge(
                        &mut edges,
                        &mut omitted_edges,
                        source_id.clone(),
                        target,
                        &relationship.relationship_type,
                        relationship.metric,
                        "advertised_metric",
                        relationship_topology,
                        relationship.local_interface_address.clone(),
                        relationship.remote_interface_address.clone(),
                        status,
                        reference.clone(),
                    );
                }
                for prefix in &entry.reachability_prefixes {
                    let prefix_topology =
                        topology_value(prefix.topology_id.as_ref(), prefix.topology_id_numeric);
                    if prefix_topology != scope.topology_id {
                        continue;
                    }
                    if prefixes.len() >= MAX_LOGICAL_TOPOLOGY_PREFIXES {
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
    if omitted_vertices > 0 || omitted_edges > 0 || omitted_prefixes > 0 {
        warnings.push("logical topology output reached a resource bound".into());
    }
    let eligibility = if compatible_count == 0 {
        "unresolved_no_compatible_evidence"
    } else if unresolved_identity || omitted_edges > 0 || omitted_vertices > 0 {
        "provisional_incomplete_or_unresolved_identity"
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
        input_advertisements: entries.len(),
        compatible_advertisements: compatible_count,
        excluded_advertisements: excluded,
        omitted_vertices,
        omitted_edges,
        omitted_prefixes,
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
    use crate::igp::{IgpCaptureContext, parse_frr_isis_lsdb, parse_frr_ospf_lsdb};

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
        let topology = derive_logical_topology(&parsed.entries, scope);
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
        let topology = derive_logical_topology(&parsed.entries, scope);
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
        assert!(!topology.edges.iter().any(|edge| edge.metric == Some(30)));
        assert!(
            topology
                .vertices
                .iter()
                .any(|vertex| !vertex.fragment_ids.is_empty())
        );
    }
}
