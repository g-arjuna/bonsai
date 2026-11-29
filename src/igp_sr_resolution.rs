//! Bounded expected SR-MPLS label resolution over advertised logical topology.
//!
//! This derives expectations only from IGP-advertised Prefix-SID index and SRGB
//! evidence. It is not configured/accepted label state, LFIB normalization or
//! forwarding-plane proof.

use crate::igp::MAX_MPLS_LABEL;
use crate::igp_topology::{LogicalTopology, LogicalTopologyPrefix, LogicalTopologyVertex};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

type PrefixSidConflictKey = (String, Option<String>, Option<String>, Option<u8>);

fn prefix_sid_conflict_key(
    prefix: &LogicalTopologyPrefix,
    sid: &crate::igp::SrPrefixSidEvidence,
) -> PrefixSidConflictKey {
    (
        prefix.prefix.clone(),
        prefix.address_family.clone(),
        prefix.topology_id.clone(),
        sid.algorithm,
    )
}

pub const MAX_SR_LABEL_RESOLUTION_EVALUATIONS: usize = 20_000;
pub const MAX_SR_LABEL_RESOLUTION_RESULTS: usize = 4096;
pub const MAX_SR_LABEL_RESOLUTION_EVIDENCE_REFS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SrLabelResolutionResourceLimits {
    pub max_evaluations: usize,
    pub max_results: usize,
    pub max_evidence_refs: usize,
}

impl Default for SrLabelResolutionResourceLimits {
    fn default() -> Self {
        Self {
            max_evaluations: MAX_SR_LABEL_RESOLUTION_EVALUATIONS,
            max_results: MAX_SR_LABEL_RESOLUTION_RESULTS,
            max_evidence_refs: MAX_SR_LABEL_RESOLUTION_EVIDENCE_REFS,
        }
    }
}

impl SrLabelResolutionResourceLimits {
    fn clamped(self) -> Self {
        Self {
            max_evaluations: self
                .max_evaluations
                .min(MAX_SR_LABEL_RESOLUTION_EVALUATIONS),
            max_results: self.max_results.min(MAX_SR_LABEL_RESOLUTION_RESULTS),
            max_evidence_refs: self
                .max_evidence_refs
                .min(MAX_SR_LABEL_RESOLUTION_EVIDENCE_REFS),
        }
    }
}

#[derive(Clone, Debug)]
pub struct SrLabelResolutionInput<'a> {
    pub topology: &'a LogicalTopology,
    pub resource_limits: SrLabelResolutionResourceLimits,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExpectedSrLabelResolution {
    pub prefix: String,
    pub advertiser_vertex_id: String,
    pub sid: u64,
    pub sid_semantics: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<u8>,
    pub resolution_status: String,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_label: Option<u64>,
    /// Scope of the expected label. Index resolution derives the MPLS label the
    /// advertising node would expect for its own Prefix-SID; it is not the label
    /// an arbitrary upstream node is known to impose.
    pub expected_label_scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srgb_base: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srgb_end_inclusive: Option<u64>,
    pub evidence_refs: Vec<String>,
    pub evidence_refs_omitted: usize,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SrLabelResolutionResult {
    pub calculation_status: String,
    pub topology_construction_eligibility: String,
    pub topology_omitted_prefixes: usize,
    pub prefixes_in_topology: usize,
    pub prefix_sid_advertisements: usize,
    pub prefix_sids_evaluated: usize,
    pub prefix_sids_omitted_by_evaluation_bound: usize,
    pub explicit_advertised_labels: usize,
    pub expected_index_labels_resolved: usize,
    pub conflicting_prefix_sid_values: usize,
    pub unresolved: usize,
    pub not_resolution_eligible: usize,
    pub results_returned: usize,
    pub results_omitted: usize,
    pub evaluation_bound_exhausted: bool,
    pub resolutions: Vec<ExpectedSrLabelResolution>,
    pub evidence_boundary: String,
    pub warnings: Vec<String>,
}

fn bounded_evidence_refs(
    prefix: &LogicalTopologyPrefix,
    vertex: Option<&LogicalTopologyVertex>,
    limit: usize,
) -> (Vec<String>, usize) {
    let mut refs = BTreeSet::new();
    let mut omitted = 0usize;
    for reference in prefix.evidence_refs.iter().chain(
        vertex
            .map(|vertex| vertex.evidence_refs.iter())
            .into_iter()
            .flatten(),
    ) {
        if refs.len() >= limit {
            omitted += 1;
        } else {
            refs.insert(reference.clone());
        }
    }
    (refs.into_iter().collect(), omitted)
}

fn base_resolution(
    prefix: &LogicalTopologyPrefix,
    sid: &crate::igp::SrPrefixSidEvidence,
    vertex: Option<&LogicalTopologyVertex>,
    evidence_limit: usize,
) -> ExpectedSrLabelResolution {
    let (evidence_refs, evidence_refs_omitted) =
        bounded_evidence_refs(prefix, vertex, evidence_limit);
    ExpectedSrLabelResolution {
        prefix: prefix.prefix.clone(),
        advertiser_vertex_id: prefix.advertiser_vertex_id.clone(),
        sid: sid.value,
        sid_semantics: sid.sid_semantics.clone(),
        algorithm: sid.algorithm,
        resolution_status: "unevaluated".into(),
        reason_code: "unevaluated".into(),
        expected_label: None,
        expected_label_scope: "none".into(),
        srgb_base: None,
        srgb_end_inclusive: None,
        evidence_refs,
        evidence_refs_omitted,
        detail: String::new(),
    }
}

fn resolve_prefix_sid(
    prefix: &LogicalTopologyPrefix,
    sid: &crate::igp::SrPrefixSidEvidence,
    vertices: &BTreeMap<&str, &LogicalTopologyVertex>,
    conflicted_keys: &BTreeSet<PrefixSidConflictKey>,
    evidence_limit: usize,
) -> ExpectedSrLabelResolution {
    let vertex = vertices.get(prefix.advertiser_vertex_id.as_str()).copied();
    let mut result = base_resolution(prefix, sid, vertex, evidence_limit);
    if sid.resolution_eligibility != "eligible_for_later_resolution_advertisement_only" {
        result.resolution_status = "not_resolution_eligible".into();
        result.reason_code = "sid_resolution_eligibility_negative".into();
        result.detail = format!(
            "Prefix-SID resolution eligibility is {}",
            sid.resolution_eligibility
        );
        return result;
    }
    if sid.sid_semantics == "mpls_label" {
        result.resolution_status = "explicit_advertised_mpls_label".into();
        result.reason_code = "label_explicitly_advertised".into();
        result.expected_label = Some(sid.value);
        result.expected_label_scope =
            "explicit_advertisement_representation_not_forwarding_state".into();
        result.detail =
            "the advertisement explicitly carries an MPLS label representation; no SRGB index arithmetic was needed"
                .into();
        return result;
    }
    if sid.sid_semantics != "index_resolution_scope_unestablished" {
        result.resolution_status = "not_resolution_eligible".into();
        result.reason_code = "sid_representation_not_resolution_eligible".into();
        result.detail = format!(
            "Prefix-SID representation {} is not a consistent index form",
            sid.sid_semantics
        );
        return result;
    }
    if conflicted_keys.contains(&prefix_sid_conflict_key(prefix, sid)) {
        result.resolution_status = "unresolved".into();
        result.reason_code = "prefix_sid_value_conflict".into();
        result.detail =
            "distinct Prefix-SID index values are advertised for the same prefix, topology and algorithm; anycast consistency cannot be established"
                .into();
        return result;
    }
    let Some(vertex) = vertex else {
        result.resolution_status = "unresolved".into();
        result.reason_code = "advertiser_vertex_missing".into();
        result.detail =
            "prefix attachment vertex is absent from the scoped logical topology".into();
        return result;
    };
    if vertex.unresolved {
        result.resolution_status = "unresolved".into();
        result.reason_code = "advertiser_vertex_unresolved".into();
        result.detail = "prefix attachment vertex identity is unresolved".into();
        return result;
    }
    if !vertex.segment_routing_conflicting_attributes.is_empty()
        || vertex.segment_routing_resolution_eligibility.as_deref()
            == Some("not_resolution_eligible_conflicting_node_sr_evidence")
    {
        result.resolution_status = "unresolved".into();
        result.reason_code = "conflicting_node_sr_evidence".into();
        result.detail = format!(
            "node SR attributes conflict: {}",
            vertex.segment_routing_conflicting_attributes.join(",")
        );
        return result;
    }
    let Some(node_sr) = vertex.segment_routing.as_ref() else {
        result.resolution_status = "unresolved".into();
        result.reason_code = "node_sr_evidence_missing".into();
        result.detail = "the advertiser vertex has no composed node SR evidence".into();
        return result;
    };
    let Some(srgb) = node_sr.srgb.as_ref() else {
        result.resolution_status = "unresolved".into();
        result.reason_code = "srgb_missing".into();
        result.detail = "the advertiser vertex has no composed SRGB evidence".into();
        return result;
    };
    let Some(algorithm) = sid.algorithm else {
        result.resolution_status = "unresolved".into();
        result.reason_code = "prefix_sid_algorithm_missing".into();
        result.detail = "the Prefix-SID has no valid typed algorithm".into();
        return result;
    };
    // RFC 8667 permits algorithm 0 as the default SPF algorithm without an
    // explicit SR-Algorithm advertisement. Nonzero algorithms must be
    // positively advertised by the same node; otherwise the Prefix-SID is ignored.
    if algorithm != 0
        && !node_sr
            .algorithms
            .iter()
            .any(|candidate| candidate.algorithm == algorithm)
    {
        result.resolution_status = "unresolved".into();
        result.reason_code = "algorithm_not_advertised_by_node".into();
        result.detail = format!(
            "the advertiser does not have compatible composed evidence for nonzero algorithm {algorithm}"
        );
        return result;
    }
    let Some(end_inclusive) = srgb.end_inclusive else {
        result.resolution_status = "unresolved".into();
        result.reason_code = "srgb_end_missing".into();
        result.srgb_base = Some(srgb.base);
        result.detail = "the composed SRGB end boundary is unavailable".into();
        return result;
    };
    result.srgb_base = Some(srgb.base);
    result.srgb_end_inclusive = Some(end_inclusive);
    let Some(expected) = srgb.base.checked_add(sid.value) else {
        result.resolution_status = "unresolved".into();
        result.reason_code = "srgb_index_arithmetic_overflow".into();
        result.detail = "SRGB base plus Prefix-SID index overflowed u64".into();
        return result;
    };
    if expected > end_inclusive || expected > MAX_MPLS_LABEL {
        result.resolution_status = "unresolved".into();
        result.reason_code = "srgb_index_outside_advertised_range".into();
        result.detail = format!(
            "index {} arithmetic produces {expected}, outside the advertised SRGB end {end_inclusive} or MPLS label space",
            sid.value
        );
        return result;
    }
    result.expected_label = Some(expected);
    result.expected_label_scope =
        "advertiser_incoming_label_expectation_not_forwarding_state".into();
    result.resolution_status = "expected_label_resolved_from_advertised_srgb".into();
    result.reason_code = "srgb_base_plus_index".into();
    result.detail = match node_sr.srgb_population_coverage.as_deref() {
        Some(coverage) => format!(
            "expected label derived as advertised SRGB base plus index; SRGB population coverage is {coverage}"
        ),
        None => "expected label derived as advertised SRGB base plus index".into(),
    };
    result
}

/// Resolve expected labels for consistently represented Prefix-SID indices.
/// Explicit MPLS-label representations are reported separately and are not
/// treated as index resolutions. Unresolved evidence never produces a guess.
pub fn resolve_expected_sr_labels(input: SrLabelResolutionInput<'_>) -> SrLabelResolutionResult {
    let limits = input.resource_limits.clamped();
    let topology = input.topology;
    let total_candidates: usize = topology
        .prefixes
        .iter()
        .map(|prefix| {
            prefix
                .segment_routing
                .as_ref()
                .map(|sr| sr.prefix_sids.len())
                .unwrap_or(0)
        })
        .sum();
    let mut unique_vertex_ids = BTreeSet::new();
    let mut duplicate_vertex_ids = BTreeSet::new();
    for vertex in &topology.vertices {
        if !unique_vertex_ids.insert(vertex.id.as_str()) {
            duplicate_vertex_ids.insert(vertex.id.as_str());
        }
    }
    if !duplicate_vertex_ids.is_empty() {
        return SrLabelResolutionResult {
            calculation_status: "malformed_logical_topology_input_rejected".into(),
            topology_construction_eligibility: topology.construction_eligibility.clone(),
            topology_omitted_prefixes: topology.omitted_prefixes,
            prefixes_in_topology: topology.prefixes.len(),
            prefix_sid_advertisements: total_candidates,
            prefix_sids_evaluated: 0,
            prefix_sids_omitted_by_evaluation_bound: 0,
            explicit_advertised_labels: 0,
            expected_index_labels_resolved: 0,
            conflicting_prefix_sid_values: 0,
            unresolved: 0,
            not_resolution_eligible: 0,
            results_returned: 0,
            results_omitted: 0,
            evaluation_bound_exhausted: false,
            resolutions: Vec::new(),
            evidence_boundary:
                "expected_sr_labels_from_igp_advertised_sid_and_srgb_evidence_not_configured_accepted_lfib_or_forwarding"
                    .into(),
            warnings: vec![format!(
                "duplicate logical vertex identities {:?} make SR resolution input malformed",
                duplicate_vertex_ids
            )],
        };
    }
    let vertices: BTreeMap<&str, &LogicalTopologyVertex> = topology
        .vertices
        .iter()
        .map(|vertex| (vertex.id.as_str(), vertex))
        .collect();
    let mut values_by_key: BTreeMap<PrefixSidConflictKey, BTreeSet<u64>> = BTreeMap::new();
    for prefix in &topology.prefixes {
        let Some(segment_routing) = prefix.segment_routing.as_ref() else {
            continue;
        };
        for sid in &segment_routing.prefix_sids {
            if sid.sid_semantics == "index_resolution_scope_unestablished"
                && sid.flags.local != Some(true)
            {
                values_by_key
                    .entry(prefix_sid_conflict_key(prefix, sid))
                    .or_default()
                    .insert(sid.value);
            }
        }
    }
    let conflicted_keys: BTreeSet<PrefixSidConflictKey> = values_by_key
        .into_iter()
        .filter_map(|(key, values)| (values.len() > 1).then_some(key))
        .collect();
    let mut ordered: Vec<(&LogicalTopologyPrefix, &crate::igp::SrPrefixSidEvidence)> = topology
        .prefixes
        .iter()
        .filter_map(|prefix| {
            prefix.segment_routing.as_ref().map(|segment_routing| {
                segment_routing
                    .prefix_sids
                    .iter()
                    .map(move |sid| (prefix, sid))
            })
        })
        .flatten()
        .collect();
    ordered.sort_by(|(left_prefix, left_sid), (right_prefix, right_sid)| {
        left_prefix
            .prefix
            .cmp(&right_prefix.prefix)
            .then_with(|| {
                left_prefix
                    .advertiser_vertex_id
                    .cmp(&right_prefix.advertiser_vertex_id)
            })
            .then_with(|| left_prefix.address_family.cmp(&right_prefix.address_family))
            .then_with(|| left_prefix.topology_id.cmp(&right_prefix.topology_id))
            .then_with(|| left_prefix.evidence_refs.cmp(&right_prefix.evidence_refs))
            .then_with(|| left_sid.value.cmp(&right_sid.value))
            .then_with(|| left_sid.sid_semantics.cmp(&right_sid.sid_semantics))
            .then_with(|| left_sid.algorithm.cmp(&right_sid.algorithm))
    });

    let mut resolutions = Vec::new();
    let mut evaluated = 0usize;
    let mut explicit = 0usize;
    let mut resolved = 0usize;
    let mut conflicting_values = 0usize;
    let mut unresolved = 0usize;
    let mut not_eligible = 0usize;
    let mut results_omitted = 0usize;
    for (prefix, sid) in ordered {
        if evaluated >= limits.max_evaluations {
            break;
        }
        evaluated += 1;
        let resolution = resolve_prefix_sid(
            prefix,
            sid,
            &vertices,
            &conflicted_keys,
            limits.max_evidence_refs,
        );
        match resolution.resolution_status.as_str() {
            "explicit_advertised_mpls_label" => explicit += 1,
            "expected_label_resolved_from_advertised_srgb" => resolved += 1,
            "not_resolution_eligible" => not_eligible += 1,
            _ => {
                unresolved += 1;
                if resolution.reason_code == "prefix_sid_value_conflict" {
                    conflicting_values += 1;
                }
            }
        }
        if resolutions.len() >= limits.max_results {
            results_omitted += 1;
        } else {
            resolutions.push(resolution);
        }
    }
    let omitted_by_bound = total_candidates.saturating_sub(evaluated);
    let evaluation_bound_exhausted = omitted_by_bound > 0;
    let mut warnings = Vec::new();
    if evaluation_bound_exhausted {
        warnings.push(
            "SR label-resolution evaluation bound exhausted; unexamined Prefix-SIDs remain unknown"
                .into(),
        );
    }
    if results_omitted > 0 {
        warnings.push(
            "SR label-resolution result population reached the response bound; counters remain exact"
                .into(),
        );
    }
    if unresolved > 0 || not_eligible > 0 {
        warnings.push(
            "one or more Prefix-SIDs remain unresolved or ineligible; no label was guessed".into(),
        );
    }
    let topology_input_partial = topology.omitted_prefixes > 0
        || topology.construction_eligibility
            != "logical_topology_derived_from_compatible_lsdb_evidence";
    if topology_input_partial {
        warnings.push(
            "logical topology input is partial or not definitive; resolution completeness is limited to retained eligible prefixes"
                .into(),
        );
    }
    let calculation_status = if evaluation_bound_exhausted || results_omitted > 0 {
        "sr_label_resolution_partial_resource_bound"
    } else if topology_input_partial {
        "sr_label_resolution_partial_input_topology"
    } else if unresolved > 0 {
        "sr_label_resolution_complete_with_unresolved_evidence"
    } else {
        "sr_label_resolution_evaluation_complete"
    };
    SrLabelResolutionResult {
        calculation_status: calculation_status.into(),
        topology_construction_eligibility: topology.construction_eligibility.clone(),
        topology_omitted_prefixes: topology.omitted_prefixes,
        prefixes_in_topology: topology.prefixes.len(),
        prefix_sid_advertisements: total_candidates,
        prefix_sids_evaluated: evaluated,
        prefix_sids_omitted_by_evaluation_bound: omitted_by_bound,
        explicit_advertised_labels: explicit,
        expected_index_labels_resolved: resolved,
        conflicting_prefix_sid_values: conflicting_values,
        unresolved,
        not_resolution_eligible: not_eligible,
        results_returned: resolutions.len(),
        results_omitted,
        evaluation_bound_exhausted,
        resolutions,
        evidence_boundary:
            "expected_sr_labels_from_igp_advertised_sid_and_srgb_evidence_not_configured_accepted_lfib_or_forwarding"
                .into(),
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::igp::{
        IgpSegmentRoutingEvidence, SrAlgorithmEvidence, SrBlockEvidence, SrPrefixSidEvidence,
        SrSidFlags,
    };
    use crate::igp_topology::{LogicalTopologyScope, LogicalVertexKind};
    use crate::semantic_evidence::{AcquisitionScopeContract, ScopedPopulationCoverage};

    fn make_vertex(
        id: &str,
        segment_routing: Option<IgpSegmentRoutingEvidence>,
    ) -> LogicalTopologyVertex {
        LogicalTopologyVertex {
            id: id.into(),
            kind: LogicalVertexKind::IsisSystem,
            identity: id.into(),
            identity_kind: "isis_system_id".into(),
            unresolved: false,
            fragment_ids: Vec::new(),
            evidence_refs: vec![format!("vertex-{id}")],
            evidence_refs_omitted: 0,
            segment_routing,
            segment_routing_observations: Vec::new(),
            segment_routing_conflicting_attributes: Vec::new(),
            segment_routing_resolution_eligibility: Some(
                "compatible_advertisement_composition_resolution_not_performed".into(),
            ),
        }
    }

    fn node_sr() -> IgpSegmentRoutingEvidence {
        IgpSegmentRoutingEvidence {
            evidence_boundary: "test".into(),
            capability_advertised: Some(true),
            srgb: Some(SrBlockEvidence {
                base: 16_000,
                range: 1_000,
                end_inclusive: Some(16_999),
                ipv4_capable: Some(true),
                ipv6_capable: Some(false),
            }),
            srgb_population_coverage: Some(
                "single_rendered_range_additional_ranges_unknown".into(),
            ),
            algorithms: vec![SrAlgorithmEvidence {
                algorithm: 0,
                source_label: "SPF".into(),
            }],
            ..Default::default()
        }
    }

    fn prefix_sid(value: u64, semantics: &str) -> SrPrefixSidEvidence {
        SrPrefixSidEvidence {
            value,
            sid_semantics: semantics.into(),
            algorithm: Some(0),
            algorithm_raw: None,
            conflicting_alternate_value: None,
            representation_flag_consistency: "representation_consistent_with_flags".into(),
            resolution_eligibility: "eligible_for_later_resolution_advertisement_only".into(),
            flags: SrSidFlags {
                value: Some(false),
                local: Some(false),
                ..Default::default()
            },
            advertisement_scope: "igp_advertisement".into(),
            topology_id: None,
        }
    }

    fn prefix(sid: SrPrefixSidEvidence) -> LogicalTopologyPrefix {
        LogicalTopologyPrefix {
            prefix: "192.0.2.2/32".into(),
            advertiser_vertex_id: "node".into(),
            metric: Some(10),
            external: None,
            address_family: Some("ipv4".into()),
            topology_id: None,
            segment_routing: Some(IgpSegmentRoutingEvidence {
                evidence_boundary: "test".into(),
                prefix_sids: vec![sid],
                ..Default::default()
            }),
            attachment_state: Some("advertiser_attach".into()),
            referenced_lsa_type: None,
            referenced_link_state_id: None,
            referenced_advertising_router: None,
            evidence_refs: vec!["prefix-evidence".into()],
        }
    }

    fn make_topology(
        vertex: LogicalTopologyVertex,
        prefixes: Vec<LogicalTopologyPrefix>,
    ) -> LogicalTopology {
        LogicalTopology {
            scope: LogicalTopologyScope {
                protocol: crate::igp::IgpProtocol::Isis,
                network_namespace: "default".into(),
                network_instance: Some("default".into()),
                protocol_instance: Some("core".into()),
                area: None,
                level: Some(2),
                topology_id: None,
            },
            vertices: vec![vertex],
            edges: Vec::new(),
            prefixes,
            construction_eligibility: "logical_topology_derived_from_compatible_lsdb_evidence"
                .into(),
            evidence_boundary: "test".into(),
            analysis_time_ns: 1,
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

    fn resolve(topology: &LogicalTopology) -> SrLabelResolutionResult {
        resolve_expected_sr_labels(SrLabelResolutionInput {
            topology,
            resource_limits: Default::default(),
        })
    }

    #[test]
    fn consistent_prefix_sid_index_resolves_as_advertiser_srgb_base_plus_index() {
        let topology = make_topology(
            make_vertex("node", Some(node_sr())),
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        let result = resolve(&topology);
        assert_eq!(result.expected_index_labels_resolved, 1);
        assert_eq!(result.unresolved, 0);
        let resolution = &result.resolutions[0];
        assert_eq!(resolution.expected_label, Some(16_002));
        assert_eq!(
            resolution.expected_label_scope,
            "advertiser_incoming_label_expectation_not_forwarding_state"
        );
        assert_eq!(resolution.srgb_base, Some(16_000));
        assert_eq!(resolution.srgb_end_inclusive, Some(16_999));
        assert!(
            resolution
                .evidence_refs
                .iter()
                .any(|reference| reference == "prefix-evidence")
        );
        assert!(
            resolution
                .evidence_refs
                .iter()
                .any(|reference| reference == "vertex-node")
        );
    }

    #[test]
    fn explicit_labels_are_reported_without_srgb_index_arithmetic() {
        let mut sid = prefix_sid(24_002, "mpls_label");
        sid.flags.value = Some(true);
        sid.flags.local = Some(true);
        let topology = make_topology(make_vertex("node", None), vec![prefix(sid)]);
        let result = resolve(&topology);
        assert_eq!(result.explicit_advertised_labels, 1);
        assert_eq!(result.expected_index_labels_resolved, 0);
        assert_eq!(result.resolutions[0].expected_label, Some(24_002));
        assert_eq!(
            result.resolutions[0].expected_label_scope,
            "explicit_advertisement_representation_not_forwarding_state"
        );
    }

    #[test]
    fn conflicting_or_missing_node_sr_evidence_never_produces_a_guess() {
        let mut conflicted = make_vertex("node", Some(node_sr()));
        conflicted.segment_routing_conflicting_attributes = vec!["srgb".into()];
        conflicted.segment_routing_resolution_eligibility =
            Some("not_resolution_eligible_conflicting_node_sr_evidence".into());
        let topology = make_topology(
            conflicted,
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        let result = resolve(&topology);
        assert_eq!(result.unresolved, 1);
        assert_eq!(result.resolutions[0].expected_label, None);
        assert_eq!(
            result.resolutions[0].reason_code,
            "conflicting_node_sr_evidence"
        );

        let topology = make_topology(
            make_vertex("node", None),
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        let result = resolve(&topology);
        assert_eq!(
            result.resolutions[0].reason_code,
            "node_sr_evidence_missing"
        );
    }

    #[test]
    fn algorithm_and_range_are_enforced_conservatively() {
        let mut sr = node_sr();
        sr.algorithms.clear();
        let topology = make_topology(
            make_vertex("node", Some(sr.clone())),
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        let result = resolve(&topology);
        assert_eq!(
            result.resolutions[0].expected_label,
            Some(16_002),
            "algorithm 0 is the default and does not require explicit SR-Algorithm evidence"
        );

        let mut nonzero = prefix_sid(2, "index_resolution_scope_unestablished");
        nonzero.algorithm = Some(128);
        let topology = make_topology(make_vertex("node", Some(sr)), vec![prefix(nonzero)]);
        let result = resolve(&topology);
        assert_eq!(
            result.resolutions[0].reason_code,
            "algorithm_not_advertised_by_node"
        );

        let topology = make_topology(
            make_vertex("node", Some(node_sr())),
            vec![prefix(prefix_sid(
                1_000,
                "index_resolution_scope_unestablished",
            ))],
        );
        let result = resolve(&topology);
        assert_eq!(
            result.resolutions[0].reason_code,
            "srgb_index_outside_advertised_range"
        );
        assert_eq!(result.resolutions[0].expected_label, None);
    }

    #[test]
    fn distinct_index_values_for_one_prefix_are_conflicting_but_consistent_anycast_is_not() {
        let mut first = prefix(prefix_sid(2, "index_resolution_scope_unestablished"));
        first.advertiser_vertex_id = "node-a".into();
        first.evidence_refs = vec!["prefix-a".into()];
        let mut second = prefix(prefix_sid(3, "index_resolution_scope_unestablished"));
        second.advertiser_vertex_id = "node-b".into();
        second.evidence_refs = vec!["prefix-b".into()];
        let mut topology =
            make_topology(make_vertex("node-a", Some(node_sr())), vec![first, second]);
        topology
            .vertices
            .push(make_vertex("node-b", Some(node_sr())));
        let result = resolve(&topology);
        assert_eq!(result.conflicting_prefix_sid_values, 2);
        assert_eq!(result.expected_index_labels_resolved, 0);
        assert!(
            result
                .resolutions
                .iter()
                .all(|resolution| resolution.reason_code == "prefix_sid_value_conflict")
        );

        let mut first = prefix(prefix_sid(2, "index_resolution_scope_unestablished"));
        first.advertiser_vertex_id = "node-a".into();
        let mut second = prefix(prefix_sid(2, "index_resolution_scope_unestablished"));
        second.advertiser_vertex_id = "node-b".into();
        let mut topology =
            make_topology(make_vertex("node-a", Some(node_sr())), vec![first, second]);
        topology
            .vertices
            .push(make_vertex("node-b", Some(node_sr())));
        let result = resolve(&topology);
        assert_eq!(result.conflicting_prefix_sid_values, 0);
        assert_eq!(
            result.expected_index_labels_resolved, 2,
            "the same global index at multiple advertisers is consistent anycast evidence"
        );
    }

    #[test]
    fn duplicate_vertices_and_partial_topology_input_are_fail_closed_or_explicit() {
        let vertex = make_vertex("node", Some(node_sr()));
        let mut topology = make_topology(
            vertex.clone(),
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        topology.vertices.push(vertex);
        let result = resolve(&topology);
        assert_eq!(
            result.calculation_status,
            "malformed_logical_topology_input_rejected"
        );
        assert_eq!(result.prefix_sid_advertisements, 1);
        assert_eq!(result.prefix_sids_evaluated, 0);

        let mut topology = make_topology(
            make_vertex("node", Some(node_sr())),
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        topology.omitted_prefixes = 1;
        let result = resolve(&topology);
        assert_eq!(
            result.calculation_status,
            "sr_label_resolution_partial_input_topology"
        );
        assert_eq!(result.topology_omitted_prefixes, 1);
    }

    #[test]
    fn negative_resolution_eligibility_and_bounds_are_explicit() {
        let mut sid = prefix_sid(2, "index_resolution_scope_unestablished");
        sid.resolution_eligibility = "not_resolution_eligible_legacy_parser_revision".into();
        let mut legacy = prefix(sid);
        legacy
            .segment_routing
            .as_mut()
            .unwrap()
            .prefix_sids
            .push(prefix_sid(3, "index_resolution_scope_unestablished"));
        let topology = make_topology(make_vertex("node", Some(node_sr())), vec![legacy]);
        let result = resolve_expected_sr_labels(SrLabelResolutionInput {
            topology: &topology,
            resource_limits: SrLabelResolutionResourceLimits {
                max_evaluations: 1,
                max_results: 1,
                ..Default::default()
            },
        });
        assert_eq!(result.prefix_sid_advertisements, 2);
        assert_eq!(result.prefix_sids_evaluated, 1);
        assert_eq!(result.prefix_sids_omitted_by_evaluation_bound, 1);
        assert_eq!(result.not_resolution_eligible, 1);
        assert_eq!(result.results_returned, 1);
        assert_eq!(
            result.calculation_status,
            "sr_label_resolution_partial_resource_bound"
        );
    }
}
