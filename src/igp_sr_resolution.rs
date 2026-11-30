//! Bounded expected SR-MPLS label resolution over advertised logical topology.
//!
//! This derives expectations only from IGP-advertised Prefix-SID index and SRGB
//! evidence. It is not configured/accepted label state, LFIB normalization or
//! forwarding-plane proof.

use crate::igp::{
    MAX_MPLS_LABEL, MIN_UNRESERVED_MPLS_LABEL, interpret_sr_algorithm_population_coverage,
    interpret_sr_block_population_coverage,
};
use crate::igp_topology::{LogicalTopology, LogicalTopologyPrefix, LogicalTopologyVertex};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

type PrefixSidConflictKey = (String, Option<String>, Option<String>, Option<u8>);

fn normalized_prefix_address_family(address_family: Option<&str>) -> Option<&str> {
    match address_family {
        Some("ipv4" | "ipv4-unicast") => Some("ipv4"),
        Some("ipv6" | "ipv6-unicast") => Some("ipv6"),
        _ => None,
    }
}

fn prefix_sid_conflict_key(
    prefix: &LogicalTopologyPrefix,
    sid: &crate::igp::SrPrefixSidEvidence,
) -> PrefixSidConflictKey {
    (
        prefix.prefix.clone(),
        normalized_prefix_address_family(prefix.address_family.as_deref())
            .or(prefix.address_family.as_deref())
            .map(str::to_owned),
        prefix.topology_id.clone(),
        sid.algorithm,
    )
}

pub const MAX_SR_LABEL_RESOLUTION_EVALUATIONS: usize = 20_000;
pub const MAX_SR_LABEL_RESOLUTION_PREPROCESSING_CANDIDATES: usize = 100_000;
pub const MAX_SR_LABEL_RESOLUTION_RESULTS: usize = 4096;
pub const MAX_SR_LABEL_RESOLUTION_EVIDENCE_REFS: usize = 64;
pub const MAX_SR_CONFLICT_VALUES: usize = 8;
pub const MAX_SR_CONFLICT_ADVERTISERS: usize = 8;
pub const MAX_SR_CONFLICT_EVIDENCE_REFS: usize = 16;

#[derive(Clone, Debug, Default)]
struct PrefixSidConflictObservations<'a> {
    // Unique source populations collected while scanning the bounded candidate
    // input. The preprocessing contract bounds the candidate population, and
    // these sets contain references/copies of identities already present in that
    // input rather than an unbounded second copy of the topology. Final output
    // populations are canonical prefixes of these sorted sets, independent of
    // input ordering.
    values: BTreeSet<u64>,
    advertisers: BTreeSet<&'a str>,
    evidence_refs: BTreeSet<&'a str>,
    observations: usize,
    insufficient_resolution_evidence_observations: usize,
    values_omitted: usize,
    advertisers_omitted: usize,
    evidence_refs_omitted: usize,
}

fn finalize_canonical_bounded_population<T: Ord + Clone>(
    population: &mut BTreeSet<T>,
    limit: usize,
) -> usize {
    let unique = population.len();
    let retained = population.iter().take(limit).cloned().collect();
    *population = retained;
    unique.saturating_sub(population.len())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SrLabelResolutionResourceLimits {
    /// Maximum candidate population admitted to deterministic sorting and
    /// conflict-index preprocessing. If the input exceeds this bound no
    /// candidate is resolved: unexamined advertisements could contain
    /// contradictory evidence, so partial conflict detection must not be
    /// treated as conflict-free.
    pub max_preprocessing_candidates: usize,
    pub max_evaluations: usize,
    pub max_results: usize,
    pub max_evidence_refs: usize,
}

impl Default for SrLabelResolutionResourceLimits {
    fn default() -> Self {
        Self {
            max_preprocessing_candidates: MAX_SR_LABEL_RESOLUTION_PREPROCESSING_CANDIDATES,
            max_evaluations: MAX_SR_LABEL_RESOLUTION_EVALUATIONS,
            max_results: MAX_SR_LABEL_RESOLUTION_RESULTS,
            max_evidence_refs: MAX_SR_LABEL_RESOLUTION_EVIDENCE_REFS,
        }
    }
}

impl SrLabelResolutionResourceLimits {
    fn clamped(self) -> Self {
        Self {
            max_preprocessing_candidates: self
                .max_preprocessing_candidates
                .min(MAX_SR_LABEL_RESOLUTION_PREPROCESSING_CANDIDATES),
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicting_values: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicting_advertiser_vertex_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflict_evidence_refs: Vec<String>,
    pub conflict_observations: usize,
    pub conflict_insufficient_resolution_evidence_observations: usize,
    /// Exact unique detail identities omitted from the bounded returned value,
    /// advertiser and evidence-reference populations. Identities already
    /// counted in one detail dimension are not deduplicated across dimensions.
    pub conflict_detail_omissions: usize,
    /// True means only that conflict comparison completed over the retained,
    /// admitted candidate population in this topology input. It is not proof
    /// that no omitted or external topology contains another competing
    /// advertisement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_determination_complete: Option<bool>,
    pub resolution_status: String,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_label: Option<u64>,
    /// Conditional arithmetic retained when the positive applicability or
    /// ordering proof required for `expected_label` is unavailable. This value
    /// must not be consumed as an expected label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conditional_expected_label: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conditional_expected_label_scope: Option<String>,
    /// Scope of the expected label. Index resolution derives the MPLS label the
    /// advertising node would expect for its own Prefix-SID; it is not the label
    /// an arbitrary upstream node is known to impose.
    pub expected_label_scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srgb_base: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srgb_end_inclusive: Option<u64>,
    pub evidence_refs: Vec<String>,
    /// Unique references omitted by this resolution output's own bound.
    pub evidence_refs_omitted: usize,
    /// Omissions already recorded when the attachment vertex was composed.
    /// These are exact upstream omission events, but cannot be combined with
    /// resolution-level omissions as exact unique-reference totals when the
    /// omitted identities are unavailable.
    pub upstream_evidence_refs_omitted: usize,
    pub evidence_reference_completeness: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SrLabelResolutionResult {
    pub calculation_status: String,
    pub topology_construction_eligibility: String,
    pub topology_omitted_prefixes: usize,
    pub prefixes_in_topology: usize,
    /// Exact candidate count when `prefix_sid_advertisements_count_complete` is
    /// true; otherwise a lower bound establishing that the preprocessing bound
    /// was exceeded.
    pub prefix_sid_advertisements: usize,
    pub prefix_sid_advertisements_count_complete: bool,
    pub prefix_sids_evaluated: usize,
    /// Lower bound when preprocessing was abandoned before the complete input
    /// population could be counted.
    pub prefix_sids_omitted_by_preprocessing_bound: usize,
    pub preprocessing_bound_exhausted: bool,
    pub prefix_sids_omitted_by_evaluation_bound: usize,
    pub explicit_advertised_labels: usize,
    pub expected_index_labels_resolved: usize,
    /// Conditional arithmetic results retained with explicit qualification;
    /// these are not positive expected-label resolutions.
    pub conditional_expected_labels: usize,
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
    let mut unique_refs = BTreeSet::new();
    for reference in prefix.evidence_refs.iter().chain(
        vertex
            .map(|vertex| vertex.evidence_refs.iter())
            .into_iter()
            .flatten(),
    ) {
        unique_refs.insert(reference.as_str());
    }
    let omitted = unique_refs
        .len()
        .saturating_sub(limit.min(unique_refs.len()));
    (
        unique_refs
            .into_iter()
            .take(limit)
            .map(str::to_owned)
            .collect(),
        omitted,
    )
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
        address_family: prefix.address_family.clone(),
        topology_id: prefix.topology_id.clone(),
        conflicting_values: Vec::new(),
        conflicting_advertiser_vertex_ids: Vec::new(),
        conflict_evidence_refs: Vec::new(),
        conflict_observations: 0,
        conflict_insufficient_resolution_evidence_observations: 0,
        conflict_detail_omissions: 0,
        conflict_determination_complete: None,
        resolution_status: "unevaluated".into(),
        reason_code: "unevaluated".into(),
        expected_label: None,
        conditional_expected_label: None,
        conditional_expected_label_scope: None,
        expected_label_scope: "none".into(),
        srgb_base: None,
        srgb_end_inclusive: None,
        evidence_refs,
        evidence_refs_omitted,
        upstream_evidence_refs_omitted: vertex
            .map(|vertex| vertex.evidence_refs_omitted)
            .unwrap_or(0),
        evidence_reference_completeness: if vertex
            .map(|vertex| vertex.evidence_refs_omitted)
            .unwrap_or(0)
            > 0
        {
            "limited_upstream_omitted_reference_identities_unavailable".into()
        } else {
            "exact_unique_retained_and_resolution_omission_counts".into()
        },
        detail: String::new(),
    }
}

fn resolve_prefix_sid(
    prefix: &LogicalTopologyPrefix,
    sid: &crate::igp::SrPrefixSidEvidence,
    vertices: &BTreeMap<&str, &LogicalTopologyVertex>,
    conflicted_keys: &BTreeMap<PrefixSidConflictKey, PrefixSidConflictObservations<'_>>,
    evidence_limit: usize,
    conflict_population_complete: bool,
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
    if sid.representation_flag_consistency != "representation_consistent_with_flags" {
        result.resolution_status = "not_resolution_eligible".into();
        result.reason_code = "sid_representation_flags_inconsistent".into();
        result.detail = format!(
            "Prefix-SID representation/flag evidence is {}",
            sid.representation_flag_consistency
        );
        return result;
    }
    if sid.sid_semantics == "mpls_label" {
        if sid.value > MAX_MPLS_LABEL {
            result.resolution_status = "unresolved".into();
            result.reason_code = "explicit_label_outside_mpls_label_space".into();
            result.detail = format!(
                "explicit advertised label {} exceeds the MPLS label-space maximum {}",
                sid.value, MAX_MPLS_LABEL
            );
            return result;
        }
        result.resolution_status = "explicit_advertised_mpls_label".into();
        result.reason_code = "label_explicitly_advertised".into();
        result.expected_label = Some(sid.value);
        result.expected_label_scope =
            "explicit_advertisement_representation_not_forwarding_state".into();
        result.detail =
            "the advertisement explicitly carries an MPLS label representation; no SRGB index arithmetic, node algorithm applicability or forwarding applicability was evaluated"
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
    if let Some(conflict) = conflicted_keys.get(&prefix_sid_conflict_key(prefix, sid)) {
        result.conflicting_values = conflict.values.iter().copied().collect();
        result.conflicting_advertiser_vertex_ids = conflict
            .advertisers
            .iter()
            .map(|advertiser| (*advertiser).to_owned())
            .collect();
        result.conflict_evidence_refs = conflict
            .evidence_refs
            .iter()
            .map(|reference| (*reference).to_owned())
            .collect();
        result.conflict_observations = conflict.observations;
        result.conflict_insufficient_resolution_evidence_observations =
            conflict.insufficient_resolution_evidence_observations;
        result.conflict_detail_omissions = conflict
            .values_omitted
            .saturating_add(conflict.advertisers_omitted)
            .saturating_add(conflict.evidence_refs_omitted);
        result.conflict_determination_complete = Some(conflict_population_complete);
        result.resolution_status = "unresolved".into();
        if conflict.values.len() > 1 {
            result.reason_code = "prefix_sid_value_conflict".into();
            result.detail =
                "distinct resolution-eligible Prefix-SID index values are advertised for the same prefix, topology and algorithm; anycast consistency cannot be established"
                    .into();
        } else {
            result.reason_code = "prefix_sid_conflict_evidence_insufficient".into();
            result.detail =
                "competing Prefix-SID evidence exists but is malformed, legacy, contradictory or otherwise ineligible; it is neither positive conflict evidence nor safely discardable consistency evidence"
                    .into();
        }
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
    // RFC 8667 algorithm 0 defaulting applies only when absence of the
    // SR-Algorithm advertisement is positively established. In pinned
    // FRR 10.6.1 the JSON renderer emits `segmentRoutingAlgorithm` only when
    // algorithm slot zero is set; therefore an omitted object can mean either
    // protocol absence or a nonzero-only population hidden by the renderer.
    // Missing legacy coverage metadata is likewise unknown, never positive
    // absence.
    let algorithm_positively_observed = node_sr
        .algorithms
        .iter()
        .any(|candidate| candidate.algorithm == algorithm);
    let coverage = node_sr.algorithm_population_coverage.as_deref();
    let coverage_interpretation = interpret_sr_algorithm_population_coverage(coverage);
    let population_nonempty = !node_sr.algorithms.is_empty();
    if (coverage_interpretation.requires_empty_population() && population_nonempty)
        || (coverage_interpretation.requires_nonempty_population() && !population_nonempty)
    {
        result.resolution_status = "unresolved".into();
        result.reason_code = "algorithm_population_coverage_contradictory".into();
        result.detail = format!(
            "algorithm population coverage {} contradicts the retained algorithm population; applicability is unproven",
            coverage.unwrap_or("unavailable")
        );
        return result;
    }
    let positive_absence = coverage_interpretation.positive_absence();
    let complete_positive_population =
        coverage_interpretation.positive_complete() && population_nonempty;
    let algorithm_supported = algorithm_positively_observed || (algorithm == 0 && positive_absence);
    if !algorithm_supported {
        result.resolution_status = "unresolved".into();
        if positive_absence || complete_positive_population {
            result.reason_code = "algorithm_not_advertised_by_node".into();
            result.detail = if algorithm == 0 {
                "the advertiser has a positively established SR-Algorithm population or absence state that does not support default algorithm 0".into()
            } else {
                format!(
                    "the advertiser has a positively established SR-Algorithm population that does not include nonzero algorithm {algorithm}"
                )
            };
        } else {
            result.reason_code = "algorithm_applicability_unproven".into();
            result.detail = match coverage {
                Some(coverage) => format!(
                    "algorithm {algorithm} is not positively observed and algorithm population coverage is {coverage}; algorithm applicability is unproven"
                ),
                None => format!(
                    "algorithm {algorithm} is not positively observed and legacy evidence carries no algorithm population coverage; algorithm applicability is unproven"
                ),
            };
        }
        return result;
    }
    let expected_end_inclusive = srgb
        .base
        .checked_add(srgb.range)
        .and_then(|end_exclusive| end_exclusive.checked_sub(1));
    if srgb.range == 0 || expected_end_inclusive != srgb.end_inclusive {
        result.resolution_status = "unresolved".into();
        result.reason_code = "srgb_range_malformed_or_inconsistent".into();
        result.srgb_base = Some(srgb.base);
        result.srgb_end_inclusive = srgb.end_inclusive;
        result.detail = format!(
            "composed SRGB base {}, range {} and inclusive end {:?} are zero-length, overflowing or inconsistent",
            srgb.base, srgb.range, srgb.end_inclusive
        );
        return result;
    }
    if srgb.base < MIN_UNRESERVED_MPLS_LABEL {
        result.resolution_status = "unresolved".into();
        result.reason_code = "srgb_base_reserved_label_allocation".into();
        result.srgb_base = Some(srgb.base);
        result.srgb_end_inclusive = srgb.end_inclusive;
        result.detail = format!(
            "composed SRGB base {} is inside the reserved MPLS label allocation space; label-field encodability is not allocation validity",
            srgb.base
        );
        return result;
    }
    if expected_end_inclusive.is_some_and(|end| end > MAX_MPLS_LABEL) {
        result.resolution_status = "unresolved".into();
        result.reason_code = "srgb_range_outside_mpls_label_space".into();
        result.srgb_base = Some(srgb.base);
        result.srgb_end_inclusive = srgb.end_inclusive;
        result.detail =
            "composed SRGB inclusive end exceeds the MPLS label-field encoding space".into();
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
    let normalized_family = normalized_prefix_address_family(prefix.address_family.as_deref());
    let family_capability = match normalized_family {
        Some("ipv4") => srgb.ipv4_capable,
        Some("ipv6") => srgb.ipv6_capable,
        _ => None,
    };
    match (normalized_family, family_capability) {
        (Some("ipv4" | "ipv6"), Some(true)) => {}
        (Some(family), Some(false)) => {
            result.resolution_status = "unresolved".into();
            result.reason_code = "srgb_address_family_positively_incompatible".into();
            result.detail = format!(
                "the composed SRGB is positively not advertised as capable for address family {family}"
            );
            return result;
        }
        _ => {
            result.resolution_status = "unresolved".into();
            result.reason_code = "srgb_address_family_capability_unknown".into();
            result.detail =
                "SRGB address-family applicability is absent, unknown or outside the supported typed scope"
                    .into();
            return result;
        }
    }
    let Some(expected) = srgb.base.checked_add(sid.value) else {
        result.resolution_status = "unresolved".into();
        result.reason_code = "srgb_index_arithmetic_overflow".into();
        result.detail = "SRGB base plus Prefix-SID index overflowed u64".into();
        return result;
    };
    if expected > MAX_MPLS_LABEL {
        result.resolution_status = "unresolved".into();
        result.reason_code = "srgb_index_arithmetic_outside_mpls_label_space".into();
        result.detail = format!(
            "index {} arithmetic produces {expected}, outside the MPLS label space",
            sid.value
        );
        return result;
    }
    if expected > end_inclusive {
        let coverage = node_sr.srgb_population_coverage.as_deref();
        let coverage_interpretation = interpret_sr_block_population_coverage(coverage);
        let additional_ranges_unknown = coverage_interpretation.additional_ranges_unknown();
        result.resolution_status = "unresolved".into();
        result.reason_code = if additional_ranges_unknown {
            "srgb_index_outside_retained_range_additional_ranges_unknown"
        } else {
            "srgb_index_outside_advertised_range"
        }
        .into();
        result.detail = if additional_ranges_unknown {
            let coverage_detail = match coverage {
                Some(crate::igp::SR_BLOCK_POPULATION_FIRST_ADVERTISED_POSITIVE) => {
                    "positive first-range ordering does not prove that the retained range is the complete advertised SRGB population"
                }
                Some(crate::igp::SR_BLOCK_POPULATION_SINGLE_RETAINED_ORDERING_UNKNOWN) => {
                    "prior malformed or additional unrendered ranges may exist"
                }
                Some(_) => "the retained SRGB range-population coverage state is unrecognized",
                None => "legacy evidence carries no SRGB range-population coverage",
            };
            format!(
                "index {} arithmetic produces {expected}, outside the retained SRGB end {end_inclusive}; {coverage_detail}, so this is unresolved rather than definitive global out-of-range evidence",
                sid.value
            )
        } else {
            format!(
                "index {} arithmetic produces {expected}, outside the advertised SRGB end {end_inclusive}",
                sid.value
            )
        };
        return result;
    }
    let first_range_positively_established =
        interpret_sr_block_population_coverage(node_sr.srgb_population_coverage.as_deref())
            .first_advertised_range_positively_established();
    if !first_range_positively_established {
        result.conditional_expected_label = Some(expected);
        result.conditional_expected_label_scope =
            Some("conditional_arithmetic_only_range_ordering_unproven_not_forwarding_state".into());
        result.resolution_status = "conditional_expected_label_from_retained_srgb".into();
        result.reason_code = "srgb_range_ordering_unproven".into();
        result.detail = match node_sr.srgb_population_coverage.as_deref() {
            Some(coverage) => format!(
                "base-plus-index arithmetic within the retained SRGB yields {expected}, but coverage is {coverage}; prior malformed or unsupported ranges may have been hidden by the pinned renderer, so this is not a positive expected-label resolution"
            ),
            None => format!(
                "base-plus-index arithmetic within the retained SRGB yields {expected}, but legacy evidence carries no range-ordering coverage; this is not a positive expected-label resolution"
            ),
        };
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
    let mut total_candidates = 0usize;
    let mut candidate_count_complete = true;
    'candidate_count: for prefix in &topology.prefixes {
        let Some(segment_routing) = prefix.segment_routing.as_ref() else {
            continue;
        };
        for _sid in &segment_routing.prefix_sids {
            total_candidates += 1;
            if total_candidates > limits.max_preprocessing_candidates {
                candidate_count_complete = false;
                break 'candidate_count;
            }
        }
    }
    if !candidate_count_complete {
        return SrLabelResolutionResult {
            calculation_status: "sr_label_resolution_preprocessing_resource_bound_exhausted".into(),
            topology_construction_eligibility: topology.construction_eligibility.clone(),
            topology_omitted_prefixes: topology.omitted_prefixes,
            prefixes_in_topology: topology.prefixes.len(),
            prefix_sid_advertisements: total_candidates,
            prefix_sid_advertisements_count_complete: false,
            prefix_sids_evaluated: 0,
            prefix_sids_omitted_by_preprocessing_bound: total_candidates,
            preprocessing_bound_exhausted: true,
            prefix_sids_omitted_by_evaluation_bound: 0,
            explicit_advertised_labels: 0,
            expected_index_labels_resolved: 0,
            conditional_expected_labels: 0,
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
                "candidate count lower bound {total_candidates} exceeds preprocessing bound {}; no partial conflict-free resolution is claimed",
                limits.max_preprocessing_candidates
            )],
        };
    }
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
            prefix_sid_advertisements_count_complete: true,
            prefix_sids_evaluated: 0,
            prefix_sids_omitted_by_preprocessing_bound: 0,
            preprocessing_bound_exhausted: false,
            prefix_sids_omitted_by_evaluation_bound: 0,
            explicit_advertised_labels: 0,
            expected_index_labels_resolved: 0,
            conditional_expected_labels: 0,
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
    let mut observations_by_key: BTreeMap<PrefixSidConflictKey, PrefixSidConflictObservations<'_>> =
        BTreeMap::new();
    for prefix in &topology.prefixes {
        let Some(segment_routing) = prefix.segment_routing.as_ref() else {
            continue;
        };
        for sid in &segment_routing.prefix_sids {
            if sid.sid_semantics == "index_resolution_scope_unestablished"
                && sid.flags.local != Some(true)
            {
                let observations = observations_by_key
                    .entry(prefix_sid_conflict_key(prefix, sid))
                    .or_default();
                observations.observations += 1;
                let positive_resolution_evidence = sid.resolution_eligibility
                    == "eligible_for_later_resolution_advertisement_only"
                    && sid.representation_flag_consistency
                        == "representation_consistent_with_flags";
                if positive_resolution_evidence {
                    observations.values.insert(sid.value);
                } else {
                    observations.insufficient_resolution_evidence_observations += 1;
                }
                observations
                    .advertisers
                    .insert(prefix.advertiser_vertex_id.as_str());
                for reference in &prefix.evidence_refs {
                    observations.evidence_refs.insert(reference.as_str());
                }
            }
        }
    }
    for observations in observations_by_key.values_mut() {
        observations.values_omitted =
            finalize_canonical_bounded_population(&mut observations.values, MAX_SR_CONFLICT_VALUES);
        observations.advertisers_omitted = finalize_canonical_bounded_population(
            &mut observations.advertisers,
            MAX_SR_CONFLICT_ADVERTISERS,
        );
        observations.evidence_refs_omitted = finalize_canonical_bounded_population(
            &mut observations.evidence_refs,
            MAX_SR_CONFLICT_EVIDENCE_REFS,
        );
    }
    let conflicted_keys: BTreeMap<PrefixSidConflictKey, PrefixSidConflictObservations<'_>> =
        observations_by_key
            .into_iter()
            .filter(|(_key, observations)| {
                observations.values.len() > 1
                    || observations.insufficient_resolution_evidence_observations > 0
            })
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
            .then_with(|| {
                left_sid
                    .resolution_eligibility
                    .cmp(&right_sid.resolution_eligibility)
            })
            .then_with(|| {
                left_sid
                    .representation_flag_consistency
                    .cmp(&right_sid.representation_flag_consistency)
            })
    });

    let topology_input_partial = topology.omitted_prefixes > 0
        || topology.construction_eligibility
            != "logical_topology_derived_from_compatible_lsdb_evidence";
    let conflict_population_complete = !topology_input_partial;
    let mut resolutions = Vec::new();
    let mut evaluated = 0usize;
    let mut explicit = 0usize;
    let mut resolved = 0usize;
    let mut conditional = 0usize;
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
            conflict_population_complete,
        );
        match resolution.resolution_status.as_str() {
            "explicit_advertised_mpls_label" => explicit += 1,
            "expected_label_resolved_from_advertised_srgb" => resolved += 1,
            "conditional_expected_label_from_retained_srgb" => conditional += 1,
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
    if conditional > 0 {
        warnings.push(
            "one or more conditional arithmetic results are retained with explicit ordering qualification; they are not positive expected-label resolutions".into(),
        );
    }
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
    } else if not_eligible > 0 {
        "sr_label_resolution_complete_with_ineligible_evidence"
    } else if conditional > 0 {
        "sr_label_resolution_complete_with_conditional_evidence"
    } else if total_candidates == 0 {
        "sr_label_resolution_no_prefix_sid_observations"
    } else {
        "sr_label_resolution_evaluation_complete"
    };
    SrLabelResolutionResult {
        calculation_status: calculation_status.into(),
        topology_construction_eligibility: topology.construction_eligibility.clone(),
        topology_omitted_prefixes: topology.omitted_prefixes,
        prefixes_in_topology: topology.prefixes.len(),
        prefix_sid_advertisements: total_candidates,
        prefix_sid_advertisements_count_complete: true,
        prefix_sids_evaluated: evaluated,
        prefix_sids_omitted_by_preprocessing_bound: 0,
        preprocessing_bound_exhausted: false,
        prefix_sids_omitted_by_evaluation_bound: omitted_by_bound,
        explicit_advertised_labels: explicit,
        expected_index_labels_resolved: resolved,
        conditional_expected_labels: conditional,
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
        IgpSegmentRoutingEvidence, SR_ALGORITHM_POPULATION_MALFORMED,
        SR_ALGORITHM_POPULATION_POSITIVE_COMPLETE, SR_ALGORITHM_POPULATION_POSITIVELY_ABSENT,
        SR_ALGORITHM_POPULATION_RENDERER_OMITTED_UNKNOWN,
        SR_BLOCK_POPULATION_FIRST_ADVERTISED_POSITIVE,
        SR_BLOCK_POPULATION_SINGLE_RETAINED_ORDERING_UNKNOWN, SrAlgorithmEvidence, SrBlockEvidence,
        SrPrefixSidEvidence, SrSidFlags,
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
                SR_BLOCK_POPULATION_SINGLE_RETAINED_ORDERING_UNKNOWN.into(),
            ),
            algorithms: vec![SrAlgorithmEvidence {
                algorithm: 0,
                source_label: "SPF".into(),
            }],
            algorithm_population_coverage: Some(SR_ALGORITHM_POPULATION_POSITIVE_COMPLETE.into()),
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
        assert_eq!(result.expected_index_labels_resolved, 0);
        assert_eq!(result.conditional_expected_labels, 1);
        assert_eq!(result.unresolved, 0);
        let resolution = &result.resolutions[0];
        assert_eq!(resolution.expected_label, None);
        assert_eq!(resolution.conditional_expected_label, Some(16_002));
        assert_eq!(
            resolution.conditional_expected_label_scope.as_deref(),
            Some("conditional_arithmetic_only_range_ordering_unproven_not_forwarding_state")
        );
        assert_eq!(resolution.reason_code, "srgb_range_ordering_unproven");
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
    fn regression_positively_established_first_srgb_range_supports_definitive_index_resolution() {
        let mut sr = node_sr();
        sr.srgb_population_coverage = Some(SR_BLOCK_POPULATION_FIRST_ADVERTISED_POSITIVE.into());
        let topology = make_topology(
            make_vertex("node", Some(sr)),
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        let result = resolve(&topology);
        assert_eq!(result.expected_index_labels_resolved, 1);
        assert_eq!(result.conditional_expected_labels, 0);
        assert_eq!(result.resolutions[0].expected_label, Some(16_002));
        assert_eq!(result.resolutions[0].reason_code, "srgb_base_plus_index");
    }

    #[test]
    fn regression_algorithm_zero_requires_positive_observation_or_positive_advertisement_absence() {
        // Positively observed algorithm zero remains valid even when legacy
        // evidence has no population-coverage metadata.
        let mut legacy = node_sr();
        legacy.algorithm_population_coverage = None;
        let topology = make_topology(
            make_vertex("node", Some(legacy)),
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        let result = resolve(&topology);
        assert_eq!(result.conditional_expected_labels, 1);
        assert_eq!(result.unresolved, 0);

        // Positively established absence of the protocol advertisement is the
        // only empty-population state that activates the RFC 8667 algorithm-zero default.
        let mut absent = node_sr();
        absent.algorithms.clear();
        absent.algorithm_population_coverage =
            Some(SR_ALGORITHM_POPULATION_POSITIVELY_ABSENT.into());
        let topology = make_topology(
            make_vertex("node", Some(absent)),
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        let result = resolve(&topology);
        assert_eq!(result.conditional_expected_labels, 1);
        assert_eq!(result.unresolved, 0);

        // The pinned renderer may omit the object either because the protocol
        // advertisement is absent or because a nonzero-only population is hidden
        // behind the algorithm-slot-zero rendering gate. This is unproven, not defaultable.
        let mut omitted = node_sr();
        omitted.algorithms.clear();
        omitted.algorithm_population_coverage =
            Some(SR_ALGORITHM_POPULATION_RENDERER_OMITTED_UNKNOWN.into());
        let topology = make_topology(
            make_vertex("node", Some(omitted)),
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        let result = resolve(&topology);
        assert_eq!(result.unresolved, 1);
        assert_eq!(
            result.resolutions[0].reason_code,
            "algorithm_applicability_unproven"
        );
        assert_eq!(result.resolutions[0].conditional_expected_label, None);

        // A malformed or partially retained object that normalizes to an empty
        // vector is likewise not positive advertisement absence.
        let mut malformed = node_sr();
        malformed.algorithms.clear();
        malformed.algorithm_population_coverage = Some(SR_ALGORITHM_POPULATION_MALFORMED.into());
        let topology = make_topology(
            make_vertex("node", Some(malformed)),
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        let result = resolve(&topology);
        assert_eq!(result.unresolved, 1);
        assert_eq!(
            result.resolutions[0].reason_code,
            "algorithm_applicability_unproven"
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
        sr.algorithm_population_coverage = None;
        let topology = make_topology(
            make_vertex("node", Some(sr.clone())),
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        let result = resolve(&topology);
        assert_eq!(
            result.resolutions[0].reason_code, "algorithm_applicability_unproven",
            "an empty normalized vector without positive absence/coverage evidence is not proof that the protocol SR-Algorithm advertisement was absent"
        );
        assert_eq!(result.resolutions[0].expected_label, None);
        assert_eq!(result.resolutions[0].conditional_expected_label, None);

        let mut nonzero = prefix_sid(2, "index_resolution_scope_unestablished");
        nonzero.algorithm = Some(128);
        let topology = make_topology(make_vertex("node", Some(sr)), vec![prefix(nonzero)]);
        let result = resolve(&topology);
        assert_eq!(
            result.resolutions[0].reason_code, "algorithm_applicability_unproven",
            "legacy/unknown coverage for an empty population cannot positively exclude a nonzero algorithm"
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
            "srgb_index_outside_retained_range_additional_ranges_unknown"
        );
        assert_eq!(result.resolutions[0].expected_label, None);
    }

    #[test]
    fn regression_contradictory_algorithm_coverage_never_grants_positive_applicability() {
        let mut sr = node_sr();
        sr.algorithm_population_coverage = Some(SR_ALGORITHM_POPULATION_POSITIVELY_ABSENT.into());
        let topology = make_topology(
            make_vertex("node", Some(sr)),
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        let result = resolve(&topology);
        assert_eq!(result.unresolved, 1);
        assert_eq!(
            result.resolutions[0].reason_code,
            "algorithm_population_coverage_contradictory"
        );
        assert_eq!(result.resolutions[0].expected_label, None);
        assert_eq!(result.resolutions[0].conditional_expected_label, None);
    }

    #[test]
    fn regression_unknown_or_positive_first_range_coverage_does_not_prove_complete_range_population()
     {
        for coverage in [
            None,
            Some("unrecognized_future_or_legacy_coverage".into()),
            Some(SR_BLOCK_POPULATION_FIRST_ADVERTISED_POSITIVE.into()),
        ] {
            let mut sr = node_sr();
            sr.srgb_population_coverage = coverage;
            let topology = make_topology(
                make_vertex("node", Some(sr)),
                vec![prefix(prefix_sid(
                    1_000,
                    "index_resolution_scope_unestablished",
                ))],
            );
            let result = resolve(&topology);
            assert_eq!(
                result.resolutions[0].reason_code,
                "srgb_index_outside_retained_range_additional_ranges_unknown",
                "coverage must not establish complete SRGB population: {:?}",
                result.resolutions[0]
            );
            assert_eq!(result.resolutions[0].expected_label, None);
        }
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
        assert_eq!(result.conflicting_prefix_sid_values, 0);
        assert_eq!(
            result.conditional_expected_labels, 2,
            "the same global index at multiple advertisers is consistent anycast evidence; retained-range arithmetic remains conditional under pinned renderer coverage"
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

    #[test]
    fn regression_duplicate_evidence_reference_at_bound_is_not_an_omission() {
        let mut shared = prefix(prefix_sid(2, "index_resolution_scope_unestablished"));
        shared.evidence_refs = vec!["shared-lsp".into()];
        let mut vertex = make_vertex("node", Some(node_sr()));
        vertex.evidence_refs = vec!["shared-lsp".into()];
        let topology = make_topology(vertex, vec![shared]);
        let result = resolve_expected_sr_labels(SrLabelResolutionInput {
            topology: &topology,
            resource_limits: SrLabelResolutionResourceLimits {
                max_evidence_refs: 1,
                ..Default::default()
            },
        });
        assert_eq!(
            result.resolutions[0].evidence_refs,
            vec!["shared-lsp".to_string()]
        );
        assert_eq!(
            result.resolutions[0].evidence_refs_omitted, 0,
            "a duplicate reference already retained in the bounded set is deduplicated, not omitted"
        );
    }

    #[test]
    fn regression_ineligible_evidence_is_distinct_from_all_evidence_resolved() {
        let mut sid = prefix_sid(2, "index_resolution_scope_unestablished");
        sid.resolution_eligibility = "not_resolution_eligible_legacy_parser_revision".into();
        let topology = make_topology(make_vertex("node", Some(node_sr())), vec![prefix(sid)]);
        let result = resolve(&topology);
        assert_eq!(result.not_resolution_eligible, 1);
        assert_eq!(
            result.calculation_status, "sr_label_resolution_complete_with_ineligible_evidence",
            "successful iteration over a wholly ineligible population is not successful resolution of that evidence"
        );
    }

    #[test]
    fn regression_positive_algorithm_population_omitting_zero_does_not_default_to_zero() {
        let mut sr = node_sr();
        sr.algorithms = vec![SrAlgorithmEvidence {
            algorithm: 128,
            source_label: "Flex-Algo-128".into(),
        }];
        sr.algorithm_population_coverage = Some(SR_ALGORITHM_POPULATION_POSITIVE_COMPLETE.into());
        let topology = make_topology(
            make_vertex("node", Some(sr)),
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        let result = resolve(&topology);
        assert_eq!(result.unresolved, 1);
        assert_eq!(
            result.resolutions[0].reason_code,
            "algorithm_not_advertised_by_node"
        );
        assert_eq!(result.resolutions[0].expected_label, None);
    }

    #[test]
    fn regression_srgb_address_family_applicability_is_explicit() {
        let mut sr = node_sr();
        sr.srgb.as_mut().unwrap().ipv4_capable = Some(false);
        let topology = make_topology(
            make_vertex("node", Some(sr)),
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        let result = resolve(&topology);
        assert_eq!(
            result.resolutions[0].reason_code,
            "srgb_address_family_positively_incompatible"
        );

        let mut sr = node_sr();
        sr.srgb.as_mut().unwrap().ipv4_capable = None;
        let topology = make_topology(
            make_vertex("node", Some(sr)),
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        let result = resolve(&topology);
        assert_eq!(
            result.resolutions[0].reason_code,
            "srgb_address_family_capability_unknown"
        );

        let mut positive_ordering_sr = node_sr();
        positive_ordering_sr.srgb_population_coverage =
            Some(SR_BLOCK_POPULATION_FIRST_ADVERTISED_POSITIVE.into());
        let mut unicast = make_topology(
            make_vertex("node", Some(positive_ordering_sr)),
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        unicast.prefixes[0].address_family = Some("ipv4-unicast".into());
        let result = resolve(&unicast);
        assert_eq!(result.expected_index_labels_resolved, 1);
        assert_eq!(result.resolutions[0].expected_label, Some(16002));

        let mut shorthand = prefix(prefix_sid(2, "index_resolution_scope_unestablished"));
        shorthand.evidence_refs = vec!["shorthand-family".into()];
        let mut canonical = prefix(prefix_sid(3, "index_resolution_scope_unestablished"));
        canonical.address_family = Some("ipv4-unicast".into());
        canonical.evidence_refs = vec!["canonical-family".into()];
        let topology = make_topology(
            make_vertex("node", Some(node_sr())),
            vec![shorthand, canonical],
        );
        let result = resolve(&topology);
        assert_eq!(result.conflicting_prefix_sid_values, 2);
        assert_eq!(result.resolutions.len(), 2);
        assert!(
            result
                .resolutions
                .iter()
                .all(|resolution| resolution.reason_code == "prefix_sid_value_conflict")
        );
    }

    #[test]
    fn regression_preprocessing_candidate_bound_prevents_partial_conflict_free_resolution() {
        let mut multi = prefix(prefix_sid(2, "index_resolution_scope_unestablished"));
        multi.segment_routing.as_mut().unwrap().prefix_sids.extend([
            prefix_sid(3, "index_resolution_scope_unestablished"),
            prefix_sid(4, "index_resolution_scope_unestablished"),
        ]);
        let topology = make_topology(make_vertex("node", Some(node_sr())), vec![multi]);
        let result = resolve_expected_sr_labels(SrLabelResolutionInput {
            topology: &topology,
            resource_limits: SrLabelResolutionResourceLimits {
                max_preprocessing_candidates: 2,
                ..Default::default()
            },
        });
        assert_eq!(
            result.calculation_status,
            "sr_label_resolution_preprocessing_resource_bound_exhausted"
        );
        assert!(!result.prefix_sid_advertisements_count_complete);
        assert_eq!(result.prefix_sid_advertisements, 3);
        assert_eq!(result.prefix_sids_evaluated, 0);
        assert!(result.preprocessing_bound_exhausted);
        assert!(result.resolutions.is_empty());
    }

    #[test]
    fn regression_upstream_vertex_evidence_omissions_are_not_claimed_as_exact_unique_totals() {
        let mut vertex = make_vertex("node", Some(node_sr()));
        vertex.evidence_refs_omitted = 2;
        let topology = make_topology(
            vertex,
            vec![prefix(prefix_sid(
                2,
                "index_resolution_scope_unestablished",
            ))],
        );
        let result = resolve(&topology);
        assert_eq!(result.resolutions[0].upstream_evidence_refs_omitted, 2);
        assert_eq!(
            result.resolutions[0].evidence_reference_completeness,
            "limited_upstream_omitted_reference_identities_unavailable"
        );
    }

    #[test]
    fn regression_invalid_explicit_label_and_inconsistent_representation_fail_closed() {
        let mut invalid = prefix_sid(MAX_MPLS_LABEL + 1, "mpls_label");
        invalid.flags.value = Some(true);
        invalid.flags.local = Some(true);
        let topology = make_topology(make_vertex("node", None), vec![prefix(invalid)]);
        let result = resolve(&topology);
        assert_eq!(
            result.resolutions[0].reason_code,
            "explicit_label_outside_mpls_label_space"
        );
        assert_eq!(result.resolutions[0].expected_label, None);

        let mut inconsistent = prefix_sid(24_002, "mpls_label");
        inconsistent.representation_flag_consistency = "representation_conflicts_with_flags".into();
        let topology = make_topology(make_vertex("node", None), vec![prefix(inconsistent)]);
        let result = resolve(&topology);
        assert_eq!(
            result.resolutions[0].reason_code,
            "sid_representation_flags_inconsistent"
        );
        assert_eq!(result.resolutions[0].expected_label, None);
    }

    #[test]
    fn regression_conflict_provenance_identifies_competing_bounded_evidence() {
        let mut first = prefix(prefix_sid(2, "index_resolution_scope_unestablished"));
        first.advertiser_vertex_id = "node-a".into();
        first.evidence_refs = vec!["conflict-a".into()];
        let mut second = prefix(prefix_sid(3, "index_resolution_scope_unestablished"));
        second.advertiser_vertex_id = "node-b".into();
        second.evidence_refs = vec!["conflict-b".into()];
        let mut topology =
            make_topology(make_vertex("node-a", Some(node_sr())), vec![first, second]);
        topology
            .vertices
            .push(make_vertex("node-b", Some(node_sr())));
        let result = resolve(&topology);
        assert_eq!(result.conflicting_prefix_sid_values, 2);
        for resolution in &result.resolutions {
            assert_eq!(resolution.reason_code, "prefix_sid_value_conflict");
            assert_eq!(resolution.conflicting_values, vec![2, 3]);
            assert_eq!(
                resolution.conflicting_advertiser_vertex_ids,
                vec!["node-a".to_string(), "node-b".to_string()]
            );
            assert_eq!(
                resolution.conflict_evidence_refs,
                vec!["conflict-a".to_string(), "conflict-b".to_string()]
            );
            assert_eq!(resolution.conflict_observations, 2);
            assert_eq!(resolution.conflict_determination_complete, Some(true));
        }
    }

    #[test]
    fn regression_resolution_record_preserves_typed_scope_identity() {
        let mut scoped = prefix(prefix_sid(2, "index_resolution_scope_unestablished"));
        scoped.address_family = Some("ipv4".into());
        scoped.topology_id = Some("2".into());
        let topology = make_topology(make_vertex("node", Some(node_sr())), vec![scoped]);
        let result = resolve(&topology);
        assert_eq!(
            result.resolutions[0].address_family.as_deref(),
            Some("ipv4")
        );
        assert_eq!(result.resolutions[0].topology_id.as_deref(), Some("2"));
    }

    #[test]
    fn regression_ineligible_competing_sid_evidence_is_insufficient_not_positive_conflict_or_noise_free()
     {
        let mut legacy = prefix_sid(3, "index_resolution_scope_unestablished");
        legacy.resolution_eligibility = "not_resolution_eligible_legacy_parser_revision".into();
        let mut multi = prefix(prefix_sid(2, "index_resolution_scope_unestablished"));
        multi
            .segment_routing
            .as_mut()
            .unwrap()
            .prefix_sids
            .push(legacy);
        let topology = make_topology(make_vertex("node", Some(node_sr())), vec![multi]);
        let result = resolve(&topology);
        let eligible_resolution = result
            .resolutions
            .iter()
            .find(|resolution| resolution.sid == 2)
            .expect("eligible index resolution record");
        assert_eq!(
            eligible_resolution.reason_code,
            "prefix_sid_conflict_evidence_insufficient"
        );
        assert_eq!(eligible_resolution.conflicting_values, vec![2]);
        assert_eq!(
            eligible_resolution.conflict_insufficient_resolution_evidence_observations,
            1
        );
        assert_eq!(eligible_resolution.expected_label, None);
        assert_eq!(
            result.conflicting_prefix_sid_values, 0,
            "legacy/ineligible evidence is not positive proof of conflicting values"
        );
    }

    #[test]
    fn regression_srgb_range_identity_and_label_allocation_are_validated_independently() {
        let cases: Vec<(SrBlockEvidence, &str)> = vec![
            (
                SrBlockEvidence {
                    base: 16_000,
                    range: 0,
                    end_inclusive: None,
                    ipv4_capable: Some(true),
                    ipv6_capable: Some(false),
                },
                "srgb_range_malformed_or_inconsistent",
            ),
            (
                SrBlockEvidence {
                    base: 16_000,
                    range: 1_000,
                    end_inclusive: Some(16_998),
                    ipv4_capable: Some(true),
                    ipv6_capable: Some(false),
                },
                "srgb_range_malformed_or_inconsistent",
            ),
            (
                SrBlockEvidence {
                    base: 15,
                    range: 10,
                    end_inclusive: Some(24),
                    ipv4_capable: Some(true),
                    ipv6_capable: Some(false),
                },
                "srgb_base_reserved_label_allocation",
            ),
            (
                SrBlockEvidence {
                    base: MAX_MPLS_LABEL - 10,
                    range: 20,
                    end_inclusive: Some(MAX_MPLS_LABEL + 9),
                    ipv4_capable: Some(true),
                    ipv6_capable: Some(false),
                },
                "srgb_range_outside_mpls_label_space",
            ),
        ];
        for (block, expected_reason) in cases {
            let mut sr = node_sr();
            sr.srgb = Some(block);
            let topology = make_topology(
                make_vertex("node", Some(sr)),
                vec![prefix(prefix_sid(
                    2,
                    "index_resolution_scope_unestablished",
                ))],
            );
            let result = resolve(&topology);
            assert_eq!(result.resolutions[0].reason_code, expected_reason);
            assert_eq!(result.resolutions[0].expected_label, None);
            assert_eq!(result.resolutions[0].conditional_expected_label, None);
        }
    }

    #[test]
    fn regression_resolution_evidence_omissions_are_exact_unique_and_order_independent() {
        let build = |references: &[&str], limit: usize| {
            let mut item = prefix(prefix_sid(2, "index_resolution_scope_unestablished"));
            item.evidence_refs = references
                .iter()
                .map(|reference| reference.to_string())
                .collect();
            let mut vertex = make_vertex("node", Some(node_sr()));
            vertex.evidence_refs.clear();
            let topology = make_topology(vertex, vec![item]);
            resolve_expected_sr_labels(SrLabelResolutionInput {
                topology: &topology,
                resource_limits: SrLabelResolutionResourceLimits {
                    max_evidence_refs: limit,
                    ..Default::default()
                },
            })
        };
        for references in [
            vec!["ref-b", "ref-a", "ref-b"],
            vec!["ref-a", "ref-b", "ref-b"],
        ] {
            let result = build(&references, 1);
            assert_eq!(
                result.resolutions[0].evidence_refs,
                vec!["ref-a".to_string()]
            );
            assert_eq!(
                result.resolutions[0].evidence_refs_omitted, 1,
                "duplicate references never inflate the exact unique omission count"
            );
        }
        let zero = build(&["ref-b", "ref-a", "ref-b"], 0);
        assert!(zero.resolutions[0].evidence_refs.is_empty());
        assert_eq!(zero.resolutions[0].evidence_refs_omitted, 2);
    }

    #[test]
    fn regression_conflict_detail_omissions_are_exact_unique_and_canonical_under_permutation() {
        let build = |reverse: bool| {
            let mut prefixes = Vec::new();
            for index in 0..17u64 {
                let repetitions = if index == 16 { 3 } else { 1 };
                for _ in 0..repetitions {
                    let mut item = prefix(prefix_sid(
                        index + 2,
                        "index_resolution_scope_unestablished",
                    ));
                    item.advertiser_vertex_id = format!("node-{index:02}");
                    item.evidence_refs = vec![format!("conflict-ref-{index:02}")];
                    prefixes.push(item);
                }
            }
            if reverse {
                prefixes.reverse();
            }
            let topology = make_topology(make_vertex("node-00", Some(node_sr())), prefixes);
            resolve(&topology)
        };
        let forward = build(false);
        let reversed = build(true);
        assert_eq!(forward.conflicting_prefix_sid_values, 19);
        assert_eq!(reversed.conflicting_prefix_sid_values, 19);
        let first = &forward.resolutions[0];
        let reversed_first = &reversed.resolutions[0];
        assert_eq!(first.conflicting_values.len(), MAX_SR_CONFLICT_VALUES);
        assert_eq!(first.conflicting_values, reversed_first.conflicting_values);
        assert_eq!(
            first.conflicting_advertiser_vertex_ids,
            reversed_first.conflicting_advertiser_vertex_ids
        );
        assert_eq!(
            first.conflict_evidence_refs,
            reversed_first.conflict_evidence_refs
        );
        assert_eq!(first.conflict_detail_omissions, 19);
        assert_eq!(
            first.conflict_detail_omissions, reversed_first.conflict_detail_omissions,
            "canonical bounded detail populations and exact unique omission counts are input-order independent"
        );
    }

    #[test]
    fn regression_identical_candidate_sort_keys_remain_order_independent_across_eligibility_evidence()
     {
        let build = |reverse: bool| {
            let eligible = prefix(prefix_sid(2, "index_resolution_scope_unestablished"));
            let mut legacy = prefix(prefix_sid(2, "index_resolution_scope_unestablished"));
            legacy.segment_routing.as_mut().unwrap().prefix_sids[0].resolution_eligibility =
                "not_resolution_eligible_legacy_parser_revision".into();
            let prefixes = if reverse {
                vec![legacy, eligible]
            } else {
                vec![eligible, legacy]
            };
            resolve(&make_topology(
                make_vertex("node", Some(node_sr())),
                prefixes,
            ))
        };
        let forward = build(false);
        let reversed = build(true);
        let statuses: Vec<(&str, &str)> = forward
            .resolutions
            .iter()
            .map(|resolution| {
                (
                    resolution.resolution_status.as_str(),
                    resolution.reason_code.as_str(),
                )
            })
            .collect();
        let reversed_statuses: Vec<(&str, &str)> = reversed
            .resolutions
            .iter()
            .map(|resolution| {
                (
                    resolution.resolution_status.as_str(),
                    resolution.reason_code.as_str(),
                )
            })
            .collect();
        assert_eq!(statuses, reversed_statuses);
        assert_eq!(statuses.len(), 2);
        assert!(statuses.iter().any(|status| status.0 == "unresolved"));
        assert!(
            statuses
                .iter()
                .any(|status| status.0 == "not_resolution_eligible")
        );
    }

    #[test]
    fn regression_conflict_completeness_is_limited_by_partial_topology_input() {
        let mut first = prefix(prefix_sid(2, "index_resolution_scope_unestablished"));
        first.advertiser_vertex_id = "node-a".into();
        let mut second = prefix(prefix_sid(3, "index_resolution_scope_unestablished"));
        second.advertiser_vertex_id = "node-b".into();
        let mut topology =
            make_topology(make_vertex("node-a", Some(node_sr())), vec![first, second]);
        topology
            .vertices
            .push(make_vertex("node-b", Some(node_sr())));
        topology.omitted_prefixes = 1;
        let result = resolve(&topology);
        assert_eq!(
            result.resolutions[0].conflict_determination_complete,
            Some(false),
            "an omitted/provisional topology cannot prove absence of additional competing advertisements"
        );
    }

    #[test]
    #[ignore = "resource measurement; run explicitly in the trusted build lane"]
    fn measurement_sr_resolution_normal_and_adversarial_scaling() {
        for population in [100usize, 1_000, 10_000] {
            let vertex = make_vertex("node", Some(node_sr()));
            let mut prefixes = Vec::with_capacity(population);
            for index in 0..population {
                let mut item = prefix(prefix_sid(
                    (index % 500) as u64,
                    "index_resolution_scope_unestablished",
                ));
                item.prefix = format!("198.51.{}.{}/32", (index / 256) % 256, index % 256);
                item.evidence_refs = vec![format!("normal-prefix-{index}")];
                prefixes.push(item);
            }
            let topology = make_topology(vertex, prefixes);
            let started = std::time::Instant::now();
            let result = resolve(&topology);
            println!(
                "sr_normal_candidates={population} elapsed_ms={} status={} resolved={} evaluated={}",
                started.elapsed().as_millis(),
                result.calculation_status,
                result.expected_index_labels_resolved,
                result.prefix_sids_evaluated
            );
            assert_eq!(result.prefix_sids_evaluated, population);
        }

        for population in [1_000usize, 10_000] {
            let first_vertex = make_vertex("node-00000", Some(node_sr()));
            let mut topology = make_topology(first_vertex, Vec::new());
            let mut prefixes = Vec::with_capacity(population);
            for index in 0..population {
                let vertex_id = format!("node-{index:05}");
                if index > 0 {
                    topology
                        .vertices
                        .push(make_vertex(&vertex_id, Some(node_sr())));
                }
                let mut item = prefix(prefix_sid(
                    if index % 2 == 0 { 2 } else { 3 },
                    "index_resolution_scope_unestablished",
                ));
                item.advertiser_vertex_id = vertex_id;
                item.evidence_refs = vec![format!("adversarial-prefix-{index}")];
                prefixes.push(item);
            }
            topology.prefixes = prefixes;
            let started = std::time::Instant::now();
            let result = resolve(&topology);
            println!(
                "sr_adversarial_same_key_candidates={population} elapsed_ms={} status={} conflicts={} results_returned={} results_omitted={}",
                started.elapsed().as_millis(),
                result.calculation_status,
                result.conflicting_prefix_sid_values,
                result.results_returned,
                result.results_omitted
            );
            assert_eq!(result.prefix_sids_evaluated, population);
            assert_eq!(result.conflicting_prefix_sid_values, population);
        }
    }
}
