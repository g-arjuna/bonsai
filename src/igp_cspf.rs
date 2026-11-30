//! Bounded constraint-aware logical path computation over advertised IGP topology.
//!
//! CSPF here is evidence-backed logical path analysis using advertised TE
//! constraint evidence. It is not verified packet forwarding, installed routing,
//! LFIB programming, physical topology or bandwidth reservation state.

use crate::igp::IgpTrafficEngineeringEvidence;
use crate::igp_spf::{LogicalSpfInput, LogicalSpfResult, SpfResourceLimits};
use crate::igp_topology::{
    LogicalTopology, LogicalTopologyEdge, MAX_LOGICAL_TOPOLOGY_EDGES, MAX_LOGICAL_TOPOLOGY_VERTICES,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_CSPF_EDGE_EXPLANATIONS: usize = 256;
pub const MAX_CSPF_REASONS_PER_EDGE: usize = 32;
pub const MAX_CSPF_EXPLANATION_EVIDENCE_REFS: usize = 32;
pub const MAX_CSPF_AFFINITY_BIT_POSITION: u32 = 2047;
pub const MAX_CSPF_AFFINITY_BITS_PER_CONSTRAINT: usize = 128;
pub const MAX_CSPF_EDGE_EVALUATIONS: usize = MAX_LOGICAL_TOPOLOGY_EDGES;

/// Resource bounds for the CSPF-specific preprocessing phase. The nested SPF
/// bounds are intentionally separate: constraint evaluation and analytical
/// materialization happen before SPF and therefore need their own explicit
/// accounting. Values above production ceilings are clamped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CspfResourceLimits {
    /// Maximum edge population whose references may be ordered for deterministic
    /// preprocessing. This bounds the sort/auxiliary input population itself.
    pub max_preprocessing_edge_population: usize,
    /// Maximum number of edges whose topology eligibility and TE constraints are
    /// evaluated. Unevaluated edges are counted explicitly and never claimed as
    /// eligible, ineligible or definitively absent.
    pub max_edge_evaluations: usize,
    pub spf: SpfResourceLimits,
}

impl Default for CspfResourceLimits {
    fn default() -> Self {
        Self {
            max_preprocessing_edge_population: MAX_CSPF_EDGE_EVALUATIONS,
            max_edge_evaluations: MAX_CSPF_EDGE_EVALUATIONS,
            spf: SpfResourceLimits::default(),
        }
    }
}

impl CspfResourceLimits {
    fn clamped(self) -> Self {
        Self {
            max_preprocessing_edge_population: self
                .max_preprocessing_edge_population
                .min(MAX_CSPF_EDGE_EVALUATIONS),
            max_edge_evaluations: self.max_edge_evaluations.min(MAX_CSPF_EDGE_EVALUATIONS),
            spf: self.spf,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CspfMetricSelection {
    IgpMetric,
    TeMetric,
    AverageDelayMicroseconds,
}

impl CspfMetricSelection {
    fn as_str(self) -> &'static str {
        match self {
            Self::IgpMetric => "igp_metric",
            Self::TeMetric => "te_metric",
            Self::AverageDelayMicroseconds => "average_delay_microseconds",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CspfUnknownEvidencePolicy {
    ExcludeEdge,
    AbstainComputation,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LogicalCspfConstraints {
    pub metric_selection: CspfMetricSelection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_unreserved_bandwidth_bytes_per_second: Option<f64>,
    /// Exact exact unreserved-bandwidth priority consulted for the bandwidth
    /// constraint. Priorities are never summed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_priority: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Per-link threshold applied independently to each advertised non-anomalous
    /// average-delay observation. This is not an end-to-end accumulated path
    /// delay budget or latency guarantee.
    pub per_link_maximum_advertised_average_delay_microseconds: Option<u64>,
    /// RFC 7308 semantic affinity bit positions. Bits 0..31 may be established
    /// by the base administrative group or the overlapping first extended word;
    /// extended word N covers bits N*32..N*32+31.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub require_all_affinity_bits: BTreeSet<u32>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub require_any_affinity_bits: BTreeSet<u32>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub exclude_any_affinity_bits: BTreeSet<u32>,
    pub unknown_evidence_policy: CspfUnknownEvidencePolicy,
}

impl LogicalCspfConstraints {
    pub fn validate(&self) -> Result<(), String> {
        if self.minimum_unreserved_bandwidth_bytes_per_second.is_some()
            != self.bandwidth_priority.is_some()
        {
            return Err(
                "bandwidth constraint requires both minimum_unreserved_bandwidth_bytes_per_second and bandwidth_priority"
                    .into(),
            );
        }
        if let Some(priority) = self.bandwidth_priority
            && priority > 7
        {
            return Err("bandwidth_priority must be in the range 0..=7".into());
        }
        if let Some(minimum) = self.minimum_unreserved_bandwidth_bytes_per_second
            && (!minimum.is_finite() || minimum < 0.0)
        {
            return Err(
                "minimum_unreserved_bandwidth_bytes_per_second must be finite and non-negative"
                    .into(),
            );
        }
        for (name, bits) in [
            ("require_all_affinity_bits", &self.require_all_affinity_bits),
            ("require_any_affinity_bits", &self.require_any_affinity_bits),
            ("exclude_any_affinity_bits", &self.exclude_any_affinity_bits),
        ] {
            if bits.len() > MAX_CSPF_AFFINITY_BITS_PER_CONSTRAINT {
                return Err(format!(
                    "{name} exceeds the bounded constraint population of {MAX_CSPF_AFFINITY_BITS_PER_CONSTRAINT} bits"
                ));
            }
            if let Some(bit) = bits.iter().next_back()
                && *bit > MAX_CSPF_AFFINITY_BIT_POSITION
            {
                return Err(format!(
                    "{name} bit positions must be in the retained evidence range 0..={MAX_CSPF_AFFINITY_BIT_POSITION}"
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct LogicalCspfInput<'a> {
    pub topology: &'a LogicalTopology,
    pub source_vertex_id: &'a str,
    pub destination_vertex_id: &'a str,
    pub constraints: LogicalCspfConstraints,
    pub resource_limits: CspfResourceLimits,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CspfConstraintReason {
    pub reason_code: String,
    pub constraint: String,
    pub evidence_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_value: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CspfEdgeExplanation {
    pub edge_id: String,
    pub source_vertex_id: String,
    pub target_vertex_id: String,
    pub outcome: String,
    pub reasons: Vec<CspfConstraintReason>,
    pub evidence_refs: Vec<String>,
    pub evidence_refs_omitted: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LogicalCspfResult {
    pub source_vertex_id: String,
    pub destination_vertex_id: String,
    pub calculation_status: String,
    /// Machine-readable outcome of the outer CSPF computation itself. This is
    /// intentionally separate from constraint-evidence completeness and nested
    /// SPF path optimality/reachability.
    pub computation_outcome: String,
    /// Qualification of the topology/endpoint input before constraint
    /// evaluation. Partial LSDB provenance remains represented by the nested
    /// topology fields rather than being hidden by this local structural check.
    pub input_qualification: String,
    pub constraints: LogicalCspfConstraints,
    pub edges_in_topology: usize,
    pub edges_constraint_evaluated: usize,
    pub edges_not_evaluated_resource_bound: usize,
    pub preprocessing_resource_bound_exhausted: bool,
    pub edges_constraint_eligible: usize,
    pub edges_constraint_ineligible: usize,
    pub edges_unknown_evidence: usize,
    pub edges_topology_ineligible: usize,
    /// Completeness of constraint evidence evaluation. This is distinct from
    /// path reachability: excluded unknown evidence means any derived path is
    /// provisional because an unevaluated-as-positive edge might have satisfied
    /// the constraints or produced a lower-cost path.
    pub constraint_evidence_completeness: String,
    /// Optimality/enumeration qualification of any returned path independently
    /// of whether the computation itself completed. No path is a stronger or
    /// weaker reachability claim; consult nested SPF status for that outcome.
    pub path_optimality: String,
    pub edge_explanations_returned: usize,
    pub edge_explanations_omitted: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edge_explanations: Vec<CspfEdgeExplanation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_spf: Option<LogicalSpfResult>,
    pub evidence_boundary: String,
    pub warnings: Vec<String>,
}

fn reason(
    reasons: &mut Vec<CspfConstraintReason>,
    reason_code: &str,
    constraint: &str,
    evidence_state: &str,
    observed_value: Option<String>,
    required_value: Option<String>,
    detail: String,
) {
    if reasons.len() < MAX_CSPF_REASONS_PER_EDGE {
        reasons.push(CspfConstraintReason {
            reason_code: reason_code.into(),
            constraint: constraint.into(),
            evidence_state: evidence_state.into(),
            observed_value,
            required_value,
            detail,
        });
    }
}

fn parse_u32_encoded_text(text: &str) -> Option<u32> {
    if text.is_empty() || text.trim() != text {
        return None;
    }
    if let Some(hex_digits) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        if hex_digits.is_empty() || !hex_digits.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        return u32::from_str_radix(hex_digits, 16).ok();
    }
    if !text.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    text.parse::<u32>().ok()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AffinityBitEvidence {
    Set,
    Clear,
    Missing(&'static str),
    Unknown(&'static str),
}

fn word_bit(word: u32, bit: u32) -> bool {
    word & (1u32 << bit) != 0
}

fn base_affinity_bit_evidence(
    te: Option<&IgpTrafficEngineeringEvidence>,
    bit: u32,
) -> AffinityBitEvidence {
    let Some(te) = te else {
        return AffinityBitEvidence::Missing("traffic_engineering_evidence_missing");
    };
    if matches!(
        te.administrative_group_alias_state.as_deref(),
        Some("malformed" | "contradictory")
    ) {
        return AffinityBitEvidence::Unknown("base_administrative_group_alias_evidence_unusable");
    }
    let Some(group) = te.administrative_group.as_deref() else {
        return AffinityBitEvidence::Missing("base_administrative_group_missing");
    };
    let Some(value) = parse_u32_encoded_text(group) else {
        return AffinityBitEvidence::Unknown("base_administrative_group_malformed");
    };
    if word_bit(value, bit) {
        AffinityBitEvidence::Set
    } else {
        AffinityBitEvidence::Clear
    }
}

fn malformed_extended_word_index(entry: &str) -> Option<u32> {
    let key = entry.split('=').next()?.trim();
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    key.parse::<u32>().ok()
}

fn extended_affinity_bit_evidence(
    te: Option<&IgpTrafficEngineeringEvidence>,
    bit: u32,
) -> AffinityBitEvidence {
    let Some(te) = te else {
        return AffinityBitEvidence::Missing("traffic_engineering_evidence_missing");
    };
    // RFC 7308 numbering: the first EAG word is bits 0..31 and overlaps the
    // legacy AG; word 1 starts at bit 32. Retained word indices therefore map
    // directly as bit / 32 and must not be compacted or offset.
    let word_index = bit / 32;
    let bit_in_word = bit % 32;
    if te
        .extended_administrative_group_conflicts
        .iter()
        .any(|conflict| conflict.word_index == word_index)
    {
        return AffinityBitEvidence::Unknown("extended_administrative_group_word_conflict");
    }
    let matching_words: Vec<&crate::igp::ExtendedAdministrativeGroupWordEvidence> = te
        .extended_administrative_group_words
        .iter()
        .filter(|word| word.word_index == word_index)
        .collect();
    if matching_words.len() > 1 {
        return AffinityBitEvidence::Unknown("extended_administrative_group_duplicate_word_index");
    }
    let malformed_at_position = te
        .extended_administrative_group_malformed
        .iter()
        .any(|entry| malformed_extended_word_index(entry) == Some(word_index));
    if malformed_at_position {
        return AffinityBitEvidence::Unknown("extended_administrative_group_word_malformed");
    }
    if bit >= 32
        && te
            .extended_administrative_group_malformed
            .iter()
            .any(|entry| malformed_extended_word_index(entry).is_none())
    {
        // An unparsable malformed word position cannot be causally assigned to
        // one index. It is therefore unknown evidence for every extended-bit
        // query, but it does not invalidate unrelated TE fields.
        return AffinityBitEvidence::Unknown(
            "extended_administrative_group_malformed_unknown_position",
        );
    }
    let Some(word) = matching_words.first() else {
        return AffinityBitEvidence::Missing("extended_administrative_group_word_missing");
    };
    if word_bit(word.value, bit_in_word) {
        AffinityBitEvidence::Set
    } else {
        AffinityBitEvidence::Clear
    }
}

fn affinity_bit_evidence(
    te: Option<&IgpTrafficEngineeringEvidence>,
    bit: u32,
) -> AffinityBitEvidence {
    if bit >= 32 {
        return match extended_affinity_bit_evidence(te, bit) {
            AffinityBitEvidence::Missing(state) => AffinityBitEvidence::Unknown(state),
            state => state,
        };
    }
    let base = base_affinity_bit_evidence(te, bit);
    let extended = extended_affinity_bit_evidence(te, bit);
    match (base, extended) {
        (AffinityBitEvidence::Unknown(state), _) | (_, AffinityBitEvidence::Unknown(state)) => {
            AffinityBitEvidence::Unknown(state)
        }
        (AffinityBitEvidence::Missing(_), AffinityBitEvidence::Missing(state)) => {
            AffinityBitEvidence::Unknown(state)
        }
        (AffinityBitEvidence::Missing(_), extended) => extended,
        (base, AffinityBitEvidence::Missing(_)) => base,
        (base, extended) if base == extended => base,
        _ => AffinityBitEvidence::Unknown("base_and_extended_affinity_bit_conflict"),
    }
}

fn bit_list<'a>(bits: impl IntoIterator<Item = &'a u32>) -> String {
    bits.into_iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn evaluate_affinity_constraint(
    te: Option<&IgpTrafficEngineeringEvidence>,
    constraint: &str,
    bits: &BTreeSet<u32>,
    reasons: &mut Vec<CspfConstraintReason>,
    unknown: &mut bool,
    ineligible: &mut bool,
) {
    if bits.is_empty() {
        return;
    }
    let states: BTreeMap<u32, AffinityBitEvidence> = bits
        .iter()
        .map(|bit| (*bit, affinity_bit_evidence(te, *bit)))
        .collect();
    let set_bits: Vec<u32> = states
        .iter()
        .filter_map(|(bit, state)| (*state == AffinityBitEvidence::Set).then_some(*bit))
        .collect();
    let clear_bits: Vec<u32> = states
        .iter()
        .filter_map(|(bit, state)| (*state == AffinityBitEvidence::Clear).then_some(*bit))
        .collect();
    let unknown_bits: Vec<u32> = states
        .iter()
        .filter_map(|(bit, state)| matches!(state, AffinityBitEvidence::Unknown(_)).then_some(*bit))
        .collect();
    let unknown_states: BTreeSet<&'static str> = states
        .values()
        .filter_map(|state| match state {
            AffinityBitEvidence::Unknown(state) => Some(*state),
            _ => None,
        })
        .collect();
    let required = bit_list(bits);
    match constraint {
        "require_all_affinity" => {
            if !clear_bits.is_empty() {
                *ineligible = true;
                reason(
                    reasons,
                    "affinity_require_all_not_satisfied",
                    constraint,
                    "not_satisfied",
                    Some(format!("clear_bits={}", bit_list(&clear_bits))),
                    Some(required),
                    "one or more required affinity bits are positively clear".into(),
                );
            } else if !unknown_bits.is_empty() {
                *unknown = true;
                reason(
                    reasons,
                    "affinity_require_all_evidence_unknown",
                    constraint,
                    unknown_states.iter().next().copied().unwrap_or("missing"),
                    Some(format!("unknown_bits={}", bit_list(&unknown_bits))),
                    Some(required),
                    "required affinity evidence is missing or conflicting".into(),
                );
            }
        }
        "require_any_affinity" => {
            if set_bits.is_empty() {
                if !unknown_bits.is_empty() {
                    *unknown = true;
                    reason(
                        reasons,
                        "affinity_require_any_evidence_unknown",
                        constraint,
                        unknown_states.iter().next().copied().unwrap_or("missing"),
                        Some(format!("unknown_bits={}", bit_list(&unknown_bits))),
                        Some(required),
                        "no required-any affinity bit is positively set and evidence for at least one candidate bit is unknown".into(),
                    );
                } else {
                    *ineligible = true;
                    reason(
                        reasons,
                        "affinity_require_any_not_satisfied",
                        constraint,
                        "not_satisfied",
                        Some(format!("clear_bits={}", bit_list(&clear_bits))),
                        Some(required),
                        "all require-any affinity bits are positively clear".into(),
                    );
                }
            }
        }
        "exclude_any_affinity" => {
            if !set_bits.is_empty() {
                *ineligible = true;
                reason(
                    reasons,
                    "affinity_excluded_bit_set",
                    constraint,
                    "not_satisfied",
                    Some(format!("set_bits={}", bit_list(&set_bits))),
                    Some(required),
                    "one or more excluded affinity bits are positively set".into(),
                );
            } else if !unknown_bits.is_empty() {
                *unknown = true;
                reason(
                    reasons,
                    "affinity_exclude_any_evidence_unknown",
                    constraint,
                    unknown_states.iter().next().copied().unwrap_or("missing"),
                    Some(format!("unknown_bits={}", bit_list(&unknown_bits))),
                    Some(required),
                    "excluded affinity evidence is missing or conflicting, so exclusion cannot be established".into(),
                );
            }
        }
        _ => {}
    }
}

struct EdgeEvaluation {
    outcome: &'static str,
    selected_metric: Option<u64>,
    reasons: Vec<CspfConstraintReason>,
}

fn evaluate_edge_constraints(
    edge: &LogicalTopologyEdge,
    constraints: &LogicalCspfConstraints,
) -> EdgeEvaluation {
    let mut reasons = Vec::new();
    let mut unknown = false;
    let mut ineligible = false;
    let te = edge.traffic_engineering.as_ref();
    let mut selected_metric_state = "missing";
    let selected_metric = match constraints.metric_selection {
        CspfMetricSelection::IgpMetric => edge.metric,
        CspfMetricSelection::TeMetric => te.and_then(|te| te.metric),
        CspfMetricSelection::AverageDelayMicroseconds => {
            match te.and_then(|te| te.average_delay_microseconds) {
                Some(value) => match te.and_then(|te| te.average_delay_anomalous) {
                    Some(false) => Some(value),
                    Some(true) => {
                        selected_metric_state = "anomalous";
                        None
                    }
                    None => {
                        selected_metric_state = "anomaly_state_unknown";
                        None
                    }
                },
                None => None,
            }
        }
    };
    if selected_metric.is_none() {
        unknown = true;
        reason(
            &mut reasons,
            "selected_metric_unavailable",
            "metric_selection",
            selected_metric_state,
            None,
            Some(constraints.metric_selection.as_str().into()),
            format!(
                "selected {} metric evidence is unavailable or not known to be non-anomalous; zero cost is never inferred",
                constraints.metric_selection.as_str()
            ),
        );
    }

    if let (Some(minimum), Some(priority)) = (
        constraints.minimum_unreserved_bandwidth_bytes_per_second,
        constraints.bandwidth_priority,
    ) {
        if let Some(te) = te {
            if te
                .conflicting_unreserved_bandwidth_priorities
                .iter()
                .any(|conflict| conflict.priority == priority)
            {
                unknown = true;
                reason(
                    &mut reasons,
                    "bandwidth_priority_evidence_conflict",
                    "unreserved_bandwidth",
                    "conflicting",
                    Some(format!("priority={priority}")),
                    Some(format!("minimum={minimum}")),
                    "duplicate or malformed observations conflict for the exact selected priority"
                        .into(),
                );
            } else {
                let matching: Vec<f64> = te
                    .unreserved_bandwidth_bytes_per_second_by_priority
                    .iter()
                    .filter_map(|(candidate, observed)| {
                        (*candidate == priority).then_some(*observed)
                    })
                    .collect();
                if matching.len() > 1 {
                    unknown = true;
                    reason(
                        &mut reasons,
                        "bandwidth_priority_duplicate_observations",
                        "unreserved_bandwidth",
                        "conflicting",
                        Some(format!(
                            "priority={priority},observations={}",
                            matching.len()
                        )),
                        Some(format!("minimum={minimum}")),
                        "duplicate typed observations exist for the exact selected priority; no observation is preferred".into(),
                    );
                } else if let Some(observed) = matching.first() {
                    if !observed.is_finite() || *observed < 0.0 {
                        unknown = true;
                        reason(
                            &mut reasons,
                            "bandwidth_evidence_malformed",
                            "unreserved_bandwidth",
                            "malformed",
                            Some(observed.to_string()),
                            Some(format!("priority={priority},minimum={minimum}")),
                            "exact-priority unreserved bandwidth is non-finite or negative".into(),
                        );
                    } else if *observed < minimum {
                        ineligible = true;
                        reason(
                            &mut reasons,
                            "bandwidth_below_minimum",
                            "unreserved_bandwidth",
                            "not_satisfied",
                            Some(observed.to_string()),
                            Some(format!("priority={priority},minimum={minimum}")),
                            "exact-priority advertised unreserved bandwidth is below the required minimum".into(),
                        );
                    }
                } else {
                    unknown = true;
                    reason(
                        &mut reasons,
                        "bandwidth_priority_evidence_missing",
                        "unreserved_bandwidth",
                        "missing",
                        Some(format!("priority={priority}")),
                        Some(format!("minimum={minimum}")),
                        "no valid observation exists for the exact selected priority; priorities are not summed or defaulted".into(),
                    );
                }
            }
        } else {
            unknown = true;
            reason(
                &mut reasons,
                "bandwidth_evidence_missing",
                "unreserved_bandwidth",
                "missing",
                None,
                Some(format!("priority={priority},minimum={minimum}")),
                "traffic-engineering evidence is absent, so exact-priority unreserved bandwidth is unknown".into(),
            );
        }
    }

    evaluate_affinity_constraint(
        te,
        "require_all_affinity",
        &constraints.require_all_affinity_bits,
        &mut reasons,
        &mut unknown,
        &mut ineligible,
    );
    evaluate_affinity_constraint(
        te,
        "require_any_affinity",
        &constraints.require_any_affinity_bits,
        &mut reasons,
        &mut unknown,
        &mut ineligible,
    );
    evaluate_affinity_constraint(
        te,
        "exclude_any_affinity",
        &constraints.exclude_any_affinity_bits,
        &mut reasons,
        &mut unknown,
        &mut ineligible,
    );

    if let Some(maximum_delay) = constraints.per_link_maximum_advertised_average_delay_microseconds
    {
        match (
            te.and_then(|te| te.average_delay_microseconds),
            te.and_then(|te| te.average_delay_anomalous),
        ) {
            (Some(observed), Some(false)) if observed > maximum_delay => {
                ineligible = true;
                reason(
                    &mut reasons,
                    "average_delay_above_maximum",
                    "per_link_maximum_advertised_average_delay",
                    "not_satisfied",
                    Some(observed.to_string()),
                    Some(maximum_delay.to_string()),
                    "advertised non-anomalous average delay exceeds the configured maximum".into(),
                );
            }
            (Some(_), Some(false)) => {}
            (Some(observed), anomaly_state) => {
                unknown = true;
                reason(
                    &mut reasons,
                    "average_delay_anomaly_state_not_usable",
                    "per_link_maximum_advertised_average_delay",
                    match anomaly_state {
                        Some(true) => "anomalous",
                        _ => "anomaly_state_unknown",
                    },
                    Some(observed.to_string()),
                    Some(maximum_delay.to_string()),
                    "average-delay evidence is anomalous or its anomaly state is unknown, so it cannot satisfy the per-link advertised-delay threshold".into(),
                );
            }
            (None, _) => {
                unknown = true;
                reason(
                    &mut reasons,
                    "average_delay_evidence_missing",
                    "per_link_maximum_advertised_average_delay",
                    "missing",
                    None,
                    Some(maximum_delay.to_string()),
                    "average-delay evidence is unavailable; absence is not zero delay".into(),
                );
            }
        }
    }

    finish_edge_evaluation(unknown, ineligible, selected_metric, reasons)
}

fn finish_edge_evaluation(
    unknown: bool,
    ineligible: bool,
    selected_metric: Option<u64>,
    reasons: Vec<CspfConstraintReason>,
) -> EdgeEvaluation {
    EdgeEvaluation {
        outcome: if ineligible {
            "constraint_ineligible"
        } else if unknown {
            "unknown_evidence"
        } else {
            "eligible"
        },
        selected_metric,
        reasons,
    }
}

fn empty_result_classification(calculation_status: &str) -> (&'static str, &'static str) {
    match calculation_status {
        "invalid_cspf_constraints_rejected" => ("rejected", "invalid_constraints"),
        "source_or_destination_unresolved_in_scoped_logical_topology" => {
            ("rejected", "endpoint_unresolved_in_scope")
        }
        "malformed_logical_topology_input_rejected" => ("rejected", "malformed_logical_topology"),
        "cspf_preprocessing_resource_bound_exhausted" => {
            ("partial_resource_bound", "bounded_valid_topology_input")
        }
        "cspf_abstained_missing_constraint_evidence" => {
            ("abstained_unknown_evidence", "bounded_valid_topology_input")
        }
        _ => ("not_evaluated", "unknown"),
    }
}

fn empty_cspf_result(
    input: &LogicalCspfInput<'_>,
    calculation_status: &str,
    warnings: Vec<String>,
) -> LogicalCspfResult {
    let (computation_outcome, input_qualification) =
        empty_result_classification(calculation_status);
    LogicalCspfResult {
        source_vertex_id: input.source_vertex_id.into(),
        destination_vertex_id: input.destination_vertex_id.into(),
        calculation_status: calculation_status.into(),
        computation_outcome: computation_outcome.into(),
        input_qualification: input_qualification.into(),
        constraints: input.constraints.clone(),
        edges_in_topology: input.topology.edges.len(),
        edges_constraint_evaluated: 0,
        edges_not_evaluated_resource_bound: 0,
        preprocessing_resource_bound_exhausted: false,
        edges_constraint_eligible: 0,
        edges_constraint_ineligible: 0,
        edges_unknown_evidence: 0,
        edges_topology_ineligible: 0,
        constraint_evidence_completeness: "not_evaluated".into(),
        path_optimality: "not_evaluated".into(),
        edge_explanations_returned: 0,
        edge_explanations_omitted: 0,
        edge_explanations: Vec::new(),
        logical_spf: None,
        evidence_boundary:
            "logical_cspf_from_advertised_topology_and_te_evidence_not_installed_routing_not_forwarding"
                .into(),
        warnings,
    }
}

fn explanation(
    edge: &LogicalTopologyEdge,
    outcome: &str,
    reasons: Vec<CspfConstraintReason>,
) -> CspfEdgeExplanation {
    let evidence_refs: Vec<String> = edge
        .evidence_refs
        .iter()
        .take(MAX_CSPF_EXPLANATION_EVIDENCE_REFS)
        .cloned()
        .collect();
    CspfEdgeExplanation {
        edge_id: edge.id.clone(),
        source_vertex_id: edge.source_vertex_id.clone(),
        target_vertex_id: edge.target_vertex_id.clone(),
        outcome: outcome.into(),
        reasons,
        evidence_refs_omitted: edge.evidence_refs.len().saturating_sub(evidence_refs.len()),
        evidence_refs,
    }
}

/// Calculate bounded constraint-aware logical paths. Missing or conflicting
/// metric/TE evidence never becomes zero cost, infinite bandwidth, clear affinity
/// or zero delay. Exact-priority bandwidth is consulted without summing priority
/// classes. Sparse extended affinity word indices retain their bit positions.
///
/// The average-delay constraint is strictly per-link. It is not cumulative
/// source-to-destination delay admission control; end-to-end constrained delay
/// optimization is explicitly deferred because it is a distinct bounded
/// constrained-path problem rather than a Dijkstra relabelling detail.
pub fn calculate_logical_cspf(input: LogicalCspfInput<'_>) -> LogicalCspfResult {
    if let Err(error) = input.constraints.validate() {
        return empty_cspf_result(&input, "invalid_cspf_constraints_rejected", vec![error]);
    }
    let topology = input.topology;
    let limits = input.resource_limits.clamped();
    if topology.vertices.len() > MAX_LOGICAL_TOPOLOGY_VERTICES
        || topology.edges.len() > MAX_LOGICAL_TOPOLOGY_EDGES
    {
        return empty_cspf_result(
            &input,
            "malformed_logical_topology_input_rejected",
            vec![format!(
                "logical topology exceeds the bounded input contract: {} vertices (ceiling {}), {} edges (ceiling {})",
                topology.vertices.len(),
                MAX_LOGICAL_TOPOLOGY_VERTICES,
                topology.edges.len(),
                MAX_LOGICAL_TOPOLOGY_EDGES
            )],
        );
    }

    // Endpoint identity is request input, not constraint evidence. Validate it
    // before sorting or evaluating the edge population so an invalid request
    // cannot be hidden behind an unknown-evidence abstention or cause needless
    // analytical work.
    let mut vertex_ids = BTreeSet::new();
    let mut duplicate_vertex_ids = BTreeSet::new();
    let mut vertex_unresolved = BTreeMap::new();
    for vertex in &topology.vertices {
        if !vertex_ids.insert(vertex.id.as_str()) {
            duplicate_vertex_ids.insert(vertex.id.as_str());
        }
        vertex_unresolved.insert(vertex.id.as_str(), vertex.unresolved);
    }
    if !duplicate_vertex_ids.is_empty() {
        return empty_cspf_result(
            &input,
            "malformed_logical_topology_input_rejected",
            vec![format!(
                "malformed logical topology input: duplicate vertex ids {duplicate_vertex_ids:?}"
            )],
        );
    }
    let endpoint_unresolved = [&input.source_vertex_id, &input.destination_vertex_id]
        .into_iter()
        .any(|endpoint| {
            !vertex_ids.contains(*endpoint)
                || vertex_unresolved.get(*endpoint).copied().unwrap_or(true)
        });
    if endpoint_unresolved {
        return empty_cspf_result(
            &input,
            "source_or_destination_unresolved_in_scoped_logical_topology",
            vec![
                "selected source or destination identity is absent or unresolved in this topology scope"
                    .into(),
            ],
        );
    }

    let mut edge_ids = BTreeSet::new();
    let mut duplicate_edge_ids = BTreeSet::new();
    for edge in &topology.edges {
        if !edge_ids.insert(edge.id.as_str()) {
            duplicate_edge_ids.insert(edge.id.as_str());
        }
    }
    if !duplicate_edge_ids.is_empty() {
        return empty_cspf_result(
            &input,
            "malformed_logical_topology_input_rejected",
            vec![format!(
                "malformed logical topology input: duplicate edge ids {duplicate_edge_ids:?}"
            )],
        );
    }

    let preprocessing_result = |edges_not_evaluated: usize,
                                evaluated: usize,
                                explanations: Vec<CspfEdgeExplanation>,
                                explanations_omitted: usize,
                                eligible_count: usize,
                                ineligible_count: usize,
                                unknown_count: usize,
                                topology_ineligible_count: usize,
                                mut warnings: Vec<String>| {
        warnings.push(
            "CSPF preprocessing/evaluation resource bound exhausted; unexamined edges remain unknown and no reachability or optimality claim is made"
                .into(),
        );
        let mut result = empty_cspf_result(
            &input,
            "cspf_preprocessing_resource_bound_exhausted",
            warnings,
        );
        result.edges_constraint_evaluated = evaluated;
        result.edges_not_evaluated_resource_bound = edges_not_evaluated;
        result.preprocessing_resource_bound_exhausted = true;
        result.edges_constraint_eligible = eligible_count;
        result.edges_constraint_ineligible = ineligible_count;
        result.edges_unknown_evidence = unknown_count;
        result.edges_topology_ineligible = topology_ineligible_count;
        result.constraint_evidence_completeness = "incomplete_preprocessing_resource_bound".into();
        result.edge_explanations_returned = explanations.len();
        result.edge_explanations_omitted = explanations_omitted;
        result.edge_explanations = explanations;
        result
    };

    if topology.edges.len() > limits.max_preprocessing_edge_population {
        return preprocessing_result(
            topology.edges.len(),
            0,
            Vec::new(),
            0,
            0,
            0,
            0,
            0,
            Vec::new(),
        );
    }

    let mut ordered_edges: Vec<&LogicalTopologyEdge> = topology.edges.iter().collect();
    ordered_edges.sort_by(|left, right| left.id.cmp(&right.id));

    let mut eligible_metrics: BTreeMap<String, u64> = BTreeMap::new();
    let mut edge_outcomes: BTreeMap<String, &'static str> = BTreeMap::new();
    let mut explanations = Vec::new();
    let mut explanations_omitted = 0usize;
    let mut evaluated_count = 0usize;
    let mut not_evaluated_count = 0usize;
    let mut eligible_count = 0usize;
    let mut ineligible_count = 0usize;
    let mut unknown_count = 0usize;
    let mut topology_ineligible_count = 0usize;

    for edge in ordered_edges {
        if evaluated_count >= limits.max_edge_evaluations {
            not_evaluated_count += 1;
            let mut reasons = Vec::new();
            reason(
                &mut reasons,
                "edge_not_evaluated_resource_bound",
                "resource_bound",
                "not_evaluated",
                None,
                Some(format!(
                    "max_edge_evaluations={}",
                    limits.max_edge_evaluations
                )),
                "constraint evidence for this edge was not evaluated because the preprocessing bound was exhausted".into(),
            );
            if explanations.len() < MAX_CSPF_EDGE_EXPLANATIONS {
                explanations.push(explanation(edge, "not_evaluated_resource_bound", reasons));
            } else {
                explanations_omitted += 1;
            }
            continue;
        }
        evaluated_count += 1;
        let mut topology_reasons = Vec::new();
        if !vertex_ids.contains(edge.source_vertex_id.as_str())
            || !vertex_ids.contains(edge.target_vertex_id.as_str())
        {
            reason(
                &mut topology_reasons,
                "edge_endpoint_vertex_missing",
                "topology_eligibility",
                "malformed",
                None,
                None,
                "edge references a vertex absent from the scoped logical topology".into(),
            );
        }
        if vertex_unresolved
            .get(edge.source_vertex_id.as_str())
            .copied()
            .unwrap_or(true)
            || vertex_unresolved
                .get(edge.target_vertex_id.as_str())
                .copied()
                .unwrap_or(true)
        {
            reason(
                &mut topology_reasons,
                "edge_endpoint_vertex_unresolved",
                "topology_eligibility",
                "unknown",
                None,
                None,
                "edge endpoint identity is unresolved in the scoped logical topology".into(),
            );
        }
        if edge.resolution_status != "advertised_logical_relationship" {
            reason(
                &mut topology_reasons,
                "relationship_resolution_ineligible",
                "topology_eligibility",
                "unknown",
                Some(edge.resolution_status.clone()),
                Some("advertised_logical_relationship".into()),
                "relationship resolution state does not qualify for computation".into(),
            );
        }
        if !crate::igp_spf::eligible_relationship_type(&edge.relationship_type) {
            reason(
                &mut topology_reasons,
                "relationship_type_not_computation_eligible",
                "topology_eligibility",
                "not_applicable",
                Some(edge.relationship_type.clone()),
                None,
                "relationship type is not eligible for logical path computation".into(),
            );
        }
        if edge.topology_id != topology.scope.topology_id {
            reason(
                &mut topology_reasons,
                "relationship_topology_scope_mismatch",
                "topology_eligibility",
                "not_applicable",
                edge.topology_id.clone(),
                topology.scope.topology_id.clone(),
                "relationship belongs to a different logical topology scope".into(),
            );
        }

        let (outcome, selected_metric, mut reasons) = if topology_reasons.is_empty() {
            let evaluation = evaluate_edge_constraints(edge, &input.constraints);
            (
                evaluation.outcome,
                evaluation.selected_metric,
                evaluation.reasons,
            )
        } else {
            ("topology_ineligible", None, topology_reasons)
        };

        edge_outcomes.insert(edge.id.clone(), outcome);
        match outcome {
            "eligible" => {
                eligible_count += 1;
                if let Some(metric) = selected_metric {
                    eligible_metrics.insert(edge.id.clone(), metric);
                }
            }
            "unknown_evidence" => unknown_count += 1,
            "topology_ineligible" => topology_ineligible_count += 1,
            _ => ineligible_count += 1,
        }
        if outcome != "eligible" {
            if explanations.len() < MAX_CSPF_EDGE_EXPLANATIONS {
                explanations.push(explanation(edge, outcome, std::mem::take(&mut reasons)));
            } else {
                explanations_omitted += 1;
            }
        }
    }

    let mut warnings = Vec::new();
    if unknown_count > 0 {
        warnings.push(
            "missing or conflicting metric/TE evidence made one or more edges unknown; no zero/default constraint success was inferred"
                .into(),
        );
    }
    if explanations_omitted > 0 {
        warnings.push(
            "edge exclusion explanations reached the bounded response population; counters remain exact"
                .into(),
        );
    }

    if not_evaluated_count > 0 {
        return preprocessing_result(
            not_evaluated_count,
            evaluated_count,
            explanations,
            explanations_omitted,
            eligible_count,
            ineligible_count,
            unknown_count,
            topology_ineligible_count,
            warnings,
        );
    }

    if unknown_count > 0
        && input.constraints.unknown_evidence_policy
            == CspfUnknownEvidencePolicy::AbstainComputation
    {
        let mut result = empty_cspf_result(
            &input,
            "cspf_abstained_missing_constraint_evidence",
            warnings,
        );
        result.edges_constraint_evaluated = evaluated_count;
        result.edges_constraint_eligible = eligible_count;
        result.edges_constraint_ineligible = ineligible_count;
        result.edges_unknown_evidence = unknown_count;
        result.edges_topology_ineligible = topology_ineligible_count;
        result.constraint_evidence_completeness = "incomplete_abstained_unknown_evidence".into();
        result.edge_explanations_returned = explanations.len();
        result.edge_explanations_omitted = explanations_omitted;
        result.edge_explanations = explanations;
        return result;
    }

    // Materialize only the analytical view consumed by the shared SPF engine.
    // Prefixes, node SR composition/evidence and TE/Adj-SID payloads are not
    // copied: SPF requires vertex identity, relationship identity/eligibility,
    // selected metric and path evidence references. Evidence in the source
    // topology remains immutable.
    let analytical_vertices = topology
        .vertices
        .iter()
        .map(|vertex| crate::igp_topology::LogicalTopologyVertex {
            id: vertex.id.clone(),
            kind: vertex.kind.clone(),
            identity: vertex.identity.clone(),
            identity_kind: vertex.identity_kind.clone(),
            unresolved: vertex.unresolved,
            fragment_ids: Vec::new(),
            evidence_refs: Vec::new(),
            evidence_refs_omitted: 0,
            segment_routing: None,
            segment_routing_observations: Vec::new(),
            segment_routing_conflicting_attributes: Vec::new(),
            segment_routing_resolution_eligibility: None,
        })
        .collect();
    let analytical_edges = topology
        .edges
        .iter()
        .filter_map(|edge| {
            let outcome = edge_outcomes.get(&edge.id).copied()?;
            if outcome == "constraint_ineligible" {
                return None;
            }
            let eligible_metric = eligible_metrics.get(&edge.id).copied();
            Some(LogicalTopologyEdge {
                id: edge.id.clone(),
                source_vertex_id: edge.source_vertex_id.clone(),
                target_vertex_id: edge.target_vertex_id.clone(),
                relationship_type: edge.relationship_type.clone(),
                directed: edge.directed,
                metric: eligible_metric,
                metric_source: if eligible_metric.is_some() {
                    format!(
                        "cspf_selected_{}",
                        input.constraints.metric_selection.as_str()
                    )
                } else {
                    "cspf_metric_unavailable".into()
                },
                topology_id: edge.topology_id.clone(),
                local_interface_address: None,
                remote_interface_address: None,
                local_interface_id: None,
                remote_interface_id: None,
                resolution_status: if outcome == "eligible" {
                    edge.resolution_status.clone()
                } else {
                    "cspf_constraint_or_evidence_ineligible".into()
                },
                traffic_engineering: None,
                segment_routing: None,
                evidence_refs: edge.evidence_refs.clone(),
            })
        })
        .collect();
    let constrained_topology = LogicalTopology {
        scope: topology.scope.clone(),
        vertices: analytical_vertices,
        edges: analytical_edges,
        prefixes: Vec::new(),
        construction_eligibility: topology.construction_eligibility.clone(),
        evidence_boundary: topology.evidence_boundary.clone(),
        analysis_time_ns: topology.analysis_time_ns,
        analysis_mode: topology.analysis_mode.clone(),
        source_qualification: topology.source_qualification.clone(),
        observation_freshness: topology.observation_freshness.clone(),
        population_coverage: topology.population_coverage,
        declared_scope: topology.declared_scope,
        capture_identity: topology.capture_identity.clone(),
        input_advertisements: topology.input_advertisements,
        compatible_advertisements: topology.compatible_advertisements,
        incompatible_advertisements: topology.incompatible_advertisements,
        excluded_advertisements: topology.excluded_advertisements,
        unknown_lifetime_advertisements: topology.unknown_lifetime_advertisements,
        omitted_vertices: topology.omitted_vertices,
        omitted_edges: topology.omitted_edges,
        omitted_prefixes: topology.omitted_prefixes,
        unknown_topology_memberships: topology.unknown_topology_memberships,
        conflicting_topology_memberships: topology.conflicting_topology_memberships,
        legacy_parser_revision_entries: topology.legacy_parser_revision_entries,
        warnings: topology.warnings.clone(),
    };
    let spf = crate::igp_spf::calculate_logical_spf(LogicalSpfInput {
        topology: &constrained_topology,
        source_vertex_id: input.source_vertex_id,
        destination_vertex_id: input.destination_vertex_id,
        resource_limits: limits.spf,
    });
    let constraint_evidence_completeness = if unknown_count > 0 {
        "provisional_unknown_evidence_excluded"
    } else {
        "complete_for_positively_evaluated_topology_edges"
    };
    let nested_successful_path_status = matches!(
        spf.calculation_status.as_str(),
        "equal_cost_logical_paths_derived_enumeration_complete"
            | "provisional_equal_cost_logical_paths_enumeration_partial_or_topology_incomplete"
    );
    if unknown_count > 0 {
        warnings.push(
            "unknown-evidence exclusion makes path existence and optimality provisional even when the transformed logical SPF completes"
                .into(),
        );
    }
    let calculation_status = if unknown_count > 0 && nested_successful_path_status {
        // Unknown constraint evidence may hide a lower-cost or additional path,
        // so even an internally complete SPF over the transformed view is only
        // provisional. Terminal nested failures/resource states retain their
        // more specific status instead of being obscured by this qualifier.
        "cspf_logical_paths_provisional_unknown_evidence_excluded".into()
    } else {
        spf.calculation_status.clone()
    };
    let path_optimality = if spf.paths.is_empty() {
        "no_returned_path_optimality_not_applicable"
    } else if spf.resource_bound_exhausted {
        "resource_exhausted_computation_optimality_unproven"
    } else if spf.path_enumeration_status != "complete" {
        "partial_path_enumeration_optimality_unproven"
    } else if unknown_count > 0 {
        // The returned path can be optimal for the positively evaluated constrained
        // subgraph, but an excluded unknown-evidence edge might have been eligible
        // and lower cost. Do not promote nested enumeration completeness over the
        // transformed view into definitive advertised-topology optimality.
        "provisional_optimal_within_evaluated_constrained_subgraph_unknown_constraint_evidence_excluded"
    } else if spf.calculation_status == "equal_cost_logical_paths_derived_enumeration_complete"
        && spf.distance_status == "established"
    {
        "definitively_optimal_within_complete_eligible_advertised_topology"
    } else if spf.distance_status == "provisional"
        || spf.calculation_status
            == "provisional_equal_cost_logical_paths_enumeration_partial_or_topology_incomplete"
    {
        "provisional_optimal_within_evaluated_constrained_subgraph_input_topology_incomplete"
    } else {
        "provisional_optimality_nested_spf_qualification_incomplete"
    };
    LogicalCspfResult {
        source_vertex_id: input.source_vertex_id.into(),
        destination_vertex_id: input.destination_vertex_id.into(),
        calculation_status,
        computation_outcome: if spf.resource_bound_exhausted {
            "partial_nested_spf_resource_bound".into()
        } else {
            "completed".into()
        },
        input_qualification: "bounded_valid_topology_and_endpoint_input".into(),
        constraints: input.constraints.clone(),
        edges_in_topology: topology.edges.len(),
        edges_constraint_evaluated: evaluated_count,
        edges_not_evaluated_resource_bound: 0,
        preprocessing_resource_bound_exhausted: false,
        edges_constraint_eligible: eligible_count,
        edges_constraint_ineligible: ineligible_count,
        edges_unknown_evidence: unknown_count,
        edges_topology_ineligible: topology_ineligible_count,
        constraint_evidence_completeness: constraint_evidence_completeness.into(),
        path_optimality: path_optimality.into(),
        edge_explanations_returned: explanations.len(),
        edge_explanations_omitted: explanations_omitted,
        edge_explanations: explanations,
        logical_spf: Some(spf),
        evidence_boundary:
            "logical_cspf_from_advertised_topology_and_te_evidence_not_installed_routing_not_forwarding"
                .into(),
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::igp::{
        ExtendedAdministrativeGroupConflictEvidence, ExtendedAdministrativeGroupWordEvidence,
        IgpTrafficEngineeringEvidence, UnreservedBandwidthPriorityConflictEvidence,
    };
    use crate::igp_topology::{LogicalTopologyScope, LogicalTopologyVertex, LogicalVertexKind};
    use crate::semantic_evidence::{AcquisitionScopeContract, ScopedPopulationCoverage};

    fn scope() -> LogicalTopologyScope {
        LogicalTopologyScope {
            protocol: crate::igp::IgpProtocol::Isis,
            network_namespace: "default".into(),
            network_instance: Some("default".into()),
            protocol_instance: Some("core".into()),
            area: None,
            level: Some(2),
            topology_id: None,
        }
    }

    fn te() -> IgpTrafficEngineeringEvidence {
        IgpTrafficEngineeringEvidence {
            directionality: "advertised_directed".into(),
            unreserved_bandwidth_bytes_per_second_by_priority: vec![(0, 100.0), (1, 1_000.0)],
            ..Default::default()
        }
    }

    fn edge(
        id: &str,
        source: &str,
        target: &str,
        metric: u64,
        traffic_engineering: Option<IgpTrafficEngineeringEvidence>,
    ) -> LogicalTopologyEdge {
        LogicalTopologyEdge {
            id: id.into(),
            source_vertex_id: source.into(),
            target_vertex_id: target.into(),
            relationship_type: "extended_is_reachability".into(),
            directed: true,
            metric: Some(metric),
            metric_source: "advertised_metric".into(),
            topology_id: None,
            local_interface_address: None,
            remote_interface_address: None,
            local_interface_id: None,
            remote_interface_id: None,
            resolution_status: "advertised_logical_relationship".into(),
            traffic_engineering,
            segment_routing: None,
            evidence_refs: vec![format!("evidence-{id}")],
        }
    }

    fn make_topology(edges: Vec<LogicalTopologyEdge>) -> LogicalTopology {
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
                kind: LogicalVertexKind::IsisSystem,
                identity_kind: "isis_system_id".into(),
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
            construction_eligibility: "logical_topology_derived_from_compatible_lsdb_evidence"
                .into(),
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

    fn make_constraints(metric_selection: CspfMetricSelection) -> LogicalCspfConstraints {
        LogicalCspfConstraints {
            metric_selection,
            minimum_unreserved_bandwidth_bytes_per_second: None,
            bandwidth_priority: None,
            per_link_maximum_advertised_average_delay_microseconds: None,
            require_all_affinity_bits: BTreeSet::new(),
            require_any_affinity_bits: BTreeSet::new(),
            exclude_any_affinity_bits: BTreeSet::new(),
            unknown_evidence_policy: CspfUnknownEvidencePolicy::ExcludeEdge,
        }
    }

    fn cspf<'a>(
        topology: &'a LogicalTopology,
        constraints: LogicalCspfConstraints,
    ) -> LogicalCspfResult {
        calculate_logical_cspf(LogicalCspfInput {
            topology,
            source_vertex_id: "a",
            destination_vertex_id: "d",
            constraints,
            resource_limits: Default::default(),
        })
    }

    fn divergent_topology() -> LogicalTopology {
        let mut high_te = te();
        high_te.metric = Some(5);
        let mut expensive_te = te();
        expensive_te.metric = Some(50);
        make_topology(vec![
            edge("a-b", "a", "b", 10, Some(high_te.clone())),
            edge("b-d", "b", "d", 10, Some(high_te)),
            edge("a-c", "a", "c", 5, Some(expensive_te)),
            edge(
                "c-d",
                "c",
                "d",
                5,
                Some({
                    let mut te = te();
                    te.metric = Some(5);
                    te
                }),
            ),
        ])
    }

    #[test]
    fn explicit_te_metric_selection_changes_the_logical_path() {
        let topology = divergent_topology();
        let igp_result = cspf(&topology, make_constraints(CspfMetricSelection::IgpMetric));
        let igp_path = &igp_result.logical_spf.as_ref().unwrap().paths[0];
        assert_eq!(igp_path.edges, vec!["a-c".to_string(), "c-d".to_string()]);
        assert_eq!(igp_path.cost, 10);

        let te_result = cspf(&topology, make_constraints(CspfMetricSelection::TeMetric));
        let te_path = &te_result.logical_spf.as_ref().unwrap().paths[0];
        assert_eq!(te_path.edges, vec!["a-b".to_string(), "b-d".to_string()]);
        assert_eq!(te_path.cost, 10);
        assert_eq!(te_result.edges_constraint_eligible, 4);
        assert!(te_result.edge_explanations.is_empty());
    }

    #[test]
    fn bandwidth_uses_the_exact_priority_without_summation_and_explains_exclusion() {
        let topology = divergent_topology();
        let mut constraints = make_constraints(CspfMetricSelection::IgpMetric);
        constraints.minimum_unreserved_bandwidth_bytes_per_second = Some(500.0);
        constraints.bandwidth_priority = Some(0);
        let result = cspf(&topology, constraints);
        assert_eq!(result.edges_constraint_ineligible, 4);
        assert!(result.edge_explanations.iter().all(|explanation| {
            explanation
                .reasons
                .iter()
                .any(|reason| reason.reason_code == "bandwidth_below_minimum")
        }));
        assert!(
            result.logical_spf.as_ref().unwrap().paths.is_empty(),
            "priority 1 bandwidth must never be summed into priority 0"
        );

        let mut constraints = make_constraints(CspfMetricSelection::IgpMetric);
        constraints.minimum_unreserved_bandwidth_bytes_per_second = Some(50.0);
        constraints.bandwidth_priority = Some(0);
        let result = cspf(&topology, constraints);
        assert_eq!(result.edges_constraint_ineligible, 0);
        assert_eq!(
            result.logical_spf.as_ref().unwrap().paths[0].edges,
            vec!["a-c".to_string(), "c-d".to_string()]
        );
    }

    #[test]
    fn missing_or_conflicting_bandwidth_evidence_excludes_or_abstains() {
        let mut topology = divergent_topology();
        topology.edges[2]
            .traffic_engineering
            .as_mut()
            .unwrap()
            .conflicting_unreserved_bandwidth_priorities =
            vec![UnreservedBandwidthPriorityConflictEvidence {
                priority: 0,
                observations: Vec::new(),
            }];
        let mut constraints = make_constraints(CspfMetricSelection::IgpMetric);
        constraints.minimum_unreserved_bandwidth_bytes_per_second = Some(50.0);
        constraints.bandwidth_priority = Some(0);

        let excluded = cspf(&topology, constraints.clone());
        assert_eq!(excluded.edges_unknown_evidence, 1);
        let explanation = &excluded.edge_explanations[0];
        assert_eq!(explanation.edge_id, "a-c");
        assert_eq!(
            explanation.reasons[0].reason_code,
            "bandwidth_priority_evidence_conflict"
        );
        assert_eq!(explanation.evidence_refs, vec!["evidence-a-c".to_string()]);
        assert_eq!(
            excluded.logical_spf.as_ref().unwrap().distance_status,
            "provisional",
            "unknown evidence excluded under the exclude policy must not become a complete answer"
        );
        assert_eq!(
            excluded.calculation_status,
            "cspf_logical_paths_provisional_unknown_evidence_excluded"
        );
        assert_eq!(
            excluded.constraint_evidence_completeness,
            "provisional_unknown_evidence_excluded"
        );

        constraints.unknown_evidence_policy = CspfUnknownEvidencePolicy::AbstainComputation;
        let abstained = cspf(&topology, constraints);
        assert_eq!(
            abstained.calculation_status,
            "cspf_abstained_missing_constraint_evidence"
        );
        assert!(abstained.logical_spf.is_none());
    }

    #[test]
    fn regression_cspf_path_optimality_uses_nested_spf_input_qualification() {
        // A genuinely complete eligible constrained topology is the only case
        // that can carry definitive advertised-topology optimality.
        let complete_topology = make_topology(vec![edge("a-d", "a", "d", 1, Some(te()))]);
        let complete = cspf(
            &complete_topology,
            make_constraints(CspfMetricSelection::IgpMetric),
        );
        assert_eq!(
            complete.logical_spf.as_ref().unwrap().calculation_status,
            "equal_cost_logical_paths_derived_enumeration_complete"
        );
        assert_eq!(
            complete.path_optimality,
            "definitively_optimal_within_complete_eligible_advertised_topology"
        );

        // Complete enumeration over a provisional topology is still only a
        // provisional optimum: enumeration completeness is not input completeness.
        let mut provisional_topology = make_topology(vec![edge("a-d", "a", "d", 1, Some(te()))]);
        provisional_topology.construction_eligibility =
            "logical_topology_partial_input_or_incompatible_evidence".into();
        let provisional = cspf(
            &provisional_topology,
            make_constraints(CspfMetricSelection::IgpMetric),
        );
        assert_eq!(
            provisional
                .logical_spf
                .as_ref()
                .unwrap()
                .path_enumeration_status,
            "complete"
        );
        assert_eq!(
            provisional.logical_spf.as_ref().unwrap().distance_status,
            "provisional"
        );
        assert_eq!(
            provisional.path_optimality,
            "provisional_optimal_within_evaluated_constrained_subgraph_input_topology_incomplete"
        );

        // An unresolved competing relationship is excluded from computation but
        // remains input qualification evidence; it must not be hidden by a
        // complete enumeration over the remaining subgraph.
        let mut unresolved_edge = edge("lower-cost-unresolved", "a", "d", 1, Some(te()));
        unresolved_edge.resolution_status = "unresolved_relationship_identity".into();
        let topology = make_topology(vec![
            unresolved_edge,
            edge("valid-higher-cost", "a", "d", 10, Some(te())),
        ]);
        let unresolved = cspf(&topology, make_constraints(CspfMetricSelection::IgpMetric));
        assert_eq!(unresolved.edges_topology_ineligible, 1);
        assert_eq!(
            unresolved
                .logical_spf
                .as_ref()
                .unwrap()
                .path_enumeration_status,
            "complete"
        );
        assert_eq!(
            unresolved.path_optimality,
            "provisional_optimal_within_evaluated_constrained_subgraph_input_topology_incomplete"
        );

        // An omitted potentially lower-cost alternative with unknown constraint
        // evidence has a distinct qualification even when the transformed SPF is complete.
        let mut unknown_te = IgpTrafficEngineeringEvidence {
            directionality: "advertised_directed".into(),
            ..Default::default()
        };
        unknown_te.metric = None;
        let mut good_te = te();
        good_te.metric = Some(10);
        let topology = make_topology(vec![
            edge("possibly-lower-unknown", "a", "d", 1, Some(unknown_te)),
            edge("valid-higher-cost", "a", "d", 10, Some(good_te)),
        ]);
        let unknown = cspf(&topology, make_constraints(CspfMetricSelection::TeMetric));
        assert_eq!(unknown.edges_unknown_evidence, 1);
        assert_eq!(
            unknown
                .logical_spf
                .as_ref()
                .unwrap()
                .path_enumeration_status,
            "complete"
        );
        assert_eq!(
            unknown.path_optimality,
            "provisional_optimal_within_evaluated_constrained_subgraph_unknown_constraint_evidence_excluded"
        );
    }

    #[test]
    fn regression_cspf_path_optimality_preserves_partial_and_resource_exhausted_spf_states() {
        let mut eligible_te = te();
        eligible_te.metric = Some(1);
        let topology = make_topology(vec![
            edge("parallel-1", "a", "d", 1, Some(eligible_te.clone())),
            edge("parallel-2", "a", "d", 1, Some(eligible_te)),
        ]);
        let result = calculate_logical_cspf(LogicalCspfInput {
            topology: &topology,
            source_vertex_id: "a",
            destination_vertex_id: "d",
            constraints: make_constraints(CspfMetricSelection::TeMetric),
            resource_limits: CspfResourceLimits {
                spf: crate::igp_spf::SpfResourceLimits {
                    max_relaxations: 1,
                    ..Default::default()
                },
                ..Default::default()
            },
        });
        assert!(
            result
                .logical_spf
                .as_ref()
                .unwrap()
                .resource_bound_exhausted
        );
        assert_eq!(
            result.path_optimality,
            "resource_exhausted_computation_optimality_unproven"
        );
    }

    #[test]
    fn sparse_extended_affinity_word_indices_are_interpreted_at_their_original_positions() {
        let mut topology = divergent_topology();
        for edge in &mut topology.edges {
            let te = edge.traffic_engineering.as_mut().unwrap();
            if edge.id == "a-b" || edge.id == "b-d" {
                te.extended_administrative_group_words =
                    vec![ExtendedAdministrativeGroupWordEvidence {
                        word_index: 2,
                        value: 1,
                        source_representation: Some("0x1".into()),
                    }];
            } else {
                te.extended_administrative_group_words =
                    vec![ExtendedAdministrativeGroupWordEvidence {
                        word_index: 2,
                        value: 0,
                        source_representation: Some("0x0".into()),
                    }];
            }
        }
        let mut constraints = make_constraints(CspfMetricSelection::IgpMetric);
        constraints.require_all_affinity_bits.insert(64); // extended word 2, bit 0
        let result = cspf(&topology, constraints);
        assert_eq!(result.edges_constraint_ineligible, 2);
        assert_eq!(
            result.logical_spf.as_ref().unwrap().paths[0].edges,
            vec!["a-b".to_string(), "b-d".to_string()]
        );
    }

    #[test]
    fn first_extended_affinity_word_overlaps_base_bits_and_conflicts_are_unknown() {
        let mut base_te = te();
        base_te.administrative_group = Some("0x1".into());
        base_te.extended_administrative_group_words =
            vec![ExtendedAdministrativeGroupWordEvidence {
                word_index: 0,
                value: 1,
                source_representation: Some("0x1".into()),
            }];
        let topology = make_topology(vec![edge("a-d", "a", "d", 1, Some(base_te.clone()))]);
        let mut constraints = make_constraints(CspfMetricSelection::IgpMetric);
        constraints.require_all_affinity_bits.insert(0);
        let consistent = cspf(&topology, constraints.clone());
        assert_eq!(consistent.edges_constraint_eligible, 1);
        assert_eq!(
            consistent.logical_spf.as_ref().unwrap().paths[0].cost,
            1,
            "RFC 7308 word 0 bit 0 overlaps base administrative-group bit 0"
        );

        base_te.extended_administrative_group_words[0].value = 0;
        let topology = make_topology(vec![edge("a-d", "a", "d", 1, Some(base_te))]);
        let conflicted = cspf(&topology, constraints);
        assert_eq!(conflicted.edges_unknown_evidence, 1);
        assert!(
            conflicted
                .edge_explanations
                .iter()
                .any(|explanation| explanation.reasons.iter().any(
                    |reason| reason.evidence_state == "base_and_extended_affinity_bit_conflict"
                )),
            "contradictory overlapping AG/EAG evidence must not be resolved silently: {conflicted:?}"
        );
    }

    #[test]
    fn conflicting_affinity_evidence_is_unknown_not_positive_clearance() {
        let mut topology = divergent_topology();
        for edge in &mut topology.edges {
            edge.traffic_engineering
                .as_mut()
                .unwrap()
                .extended_administrative_group_words =
                vec![ExtendedAdministrativeGroupWordEvidence {
                    word_index: 1,
                    value: 0,
                    source_representation: Some("0x0".into()),
                }];
        }
        topology.edges[2]
            .traffic_engineering
            .as_mut()
            .unwrap()
            .extended_administrative_group_conflicts =
            vec![ExtendedAdministrativeGroupConflictEvidence {
                word_index: 1,
                observations: Vec::new(),
            }];
        let mut constraints = make_constraints(CspfMetricSelection::IgpMetric);
        constraints.exclude_any_affinity_bits.insert(32); // extended word 1, bit 0
        let result = cspf(&topology, constraints);
        assert_eq!(result.edges_unknown_evidence, 1);
        assert!(result.edge_explanations.iter().any(|explanation| {
            explanation
                .reasons
                .iter()
                .any(|reason| reason.reason_code == "affinity_exclude_any_evidence_unknown")
        }));
    }

    #[test]
    fn malformed_base_affinity_aliases_and_unknown_delay_anomaly_are_not_success() {
        let mut aliased = te();
        aliased.administrative_group_alias_state = Some("contradictory".into());
        let topology = make_topology(vec![edge("a-d", "a", "d", 1, Some(aliased))]);
        let mut constraints = make_constraints(CspfMetricSelection::IgpMetric);
        constraints.exclude_any_affinity_bits.insert(0);
        let result = cspf(&topology, constraints);
        assert_eq!(result.edges_unknown_evidence, 1);
        assert!(result.edge_explanations.iter().any(|explanation| {
            explanation.reasons.iter().any(|reason| {
                reason.evidence_state == "base_administrative_group_alias_evidence_unusable"
            })
        }));

        let mut delayed = te();
        delayed.average_delay_microseconds = Some(1);
        delayed.average_delay_anomalous = None;
        let topology = make_topology(vec![edge("a-d", "a", "d", 1, Some(delayed))]);
        let mut constraints = make_constraints(CspfMetricSelection::IgpMetric);
        constraints.per_link_maximum_advertised_average_delay_microseconds = Some(10);
        let result = cspf(&topology, constraints);
        assert_eq!(result.edges_unknown_evidence, 1);
        assert!(result.edge_explanations.iter().any(|explanation| {
            explanation
                .reasons
                .iter()
                .any(|reason| reason.reason_code == "average_delay_anomaly_state_not_usable")
        }));
    }

    #[test]
    fn average_delay_is_a_metric_and_a_bounded_constraint() {
        let mut topology = divergent_topology();
        for edge in &mut topology.edges {
            let te = edge.traffic_engineering.as_mut().unwrap();
            te.average_delay_microseconds = Some(if edge.id == "a-b" || edge.id == "b-d" {
                7
            } else {
                20
            });
            te.average_delay_anomalous = Some(false);
        }
        let metric = cspf(
            &topology,
            make_constraints(CspfMetricSelection::AverageDelayMicroseconds),
        );
        assert_eq!(
            metric.logical_spf.as_ref().unwrap().paths[0].edges,
            vec!["a-b".to_string(), "b-d".to_string()]
        );
        assert_eq!(metric.logical_spf.as_ref().unwrap().paths[0].cost, 14);

        let mut constraints = make_constraints(CspfMetricSelection::IgpMetric);
        constraints.per_link_maximum_advertised_average_delay_microseconds = Some(10);
        let constrained = cspf(&topology, constraints);
        assert_eq!(constrained.edges_constraint_ineligible, 2);
        assert!(constrained.edge_explanations.iter().any(|explanation| {
            explanation
                .reasons
                .iter()
                .any(|reason| reason.reason_code == "average_delay_above_maximum")
        }));
    }

    #[test]
    fn missing_selected_metric_is_unknown_and_never_zero_cost() {
        let mut topology = divergent_topology();
        topology.edges[2]
            .traffic_engineering
            .as_mut()
            .unwrap()
            .metric = None;
        let result = cspf(&topology, make_constraints(CspfMetricSelection::TeMetric));
        assert_eq!(result.edges_unknown_evidence, 1);
        assert!(result.edge_explanations.iter().any(|explanation| {
            explanation
                .reasons
                .iter()
                .any(|reason| reason.reason_code == "selected_metric_unavailable")
        }));
    }

    #[test]
    fn explanations_are_bounded_exactly() {
        let edges = (0..300)
            .map(|index| {
                edge(
                    &format!("unknown-{index}"),
                    "a",
                    "d",
                    1,
                    Some(IgpTrafficEngineeringEvidence {
                        directionality: "advertised_directed".into(),
                        ..Default::default()
                    }),
                )
            })
            .collect();
        let topology = make_topology(edges);
        let mut constraints = make_constraints(CspfMetricSelection::TeMetric);
        constraints.unknown_evidence_policy = CspfUnknownEvidencePolicy::ExcludeEdge;
        let result = calculate_logical_cspf(LogicalCspfInput {
            topology: &topology,
            source_vertex_id: "a",
            destination_vertex_id: "d",
            constraints,
            resource_limits: CspfResourceLimits {
                spf: crate::igp_spf::SpfResourceLimits {
                    max_relaxations: 1,
                    ..Default::default()
                },
                ..Default::default()
            },
        });
        assert_eq!(result.edges_unknown_evidence, 300);
        assert_eq!(
            result.edge_explanations_returned,
            MAX_CSPF_EDGE_EXPLANATIONS
        );
        assert_eq!(
            result.edge_explanations_omitted,
            300 - MAX_CSPF_EDGE_EXPLANATIONS
        );
        assert!(result.logical_spf.is_some());
    }

    #[test]
    fn spf_resource_limits_are_reused_by_constrained_computation() {
        let topology = make_topology(vec![
            edge(
                "eligible-1",
                "a",
                "d",
                1,
                Some({
                    let mut te = te();
                    te.metric = Some(1);
                    te
                }),
            ),
            edge(
                "eligible-2",
                "a",
                "d",
                1,
                Some({
                    let mut te = te();
                    te.metric = Some(1);
                    te
                }),
            ),
        ]);
        let result = calculate_logical_cspf(LogicalCspfInput {
            topology: &topology,
            source_vertex_id: "a",
            destination_vertex_id: "d",
            constraints: make_constraints(CspfMetricSelection::TeMetric),
            resource_limits: CspfResourceLimits {
                spf: crate::igp_spf::SpfResourceLimits {
                    max_relaxations: 1,
                    ..Default::default()
                },
                ..Default::default()
            },
        });
        assert!(
            result
                .logical_spf
                .as_ref()
                .is_some_and(|spf| spf.resource_bound_exhausted),
            "the nested bounded SPF must observe the caller-selected relaxation limit"
        );
    }

    #[test]
    fn invalid_constraints_are_rejected_without_computation() {
        let topology = divergent_topology();
        let mut constraints = make_constraints(CspfMetricSelection::IgpMetric);
        constraints.bandwidth_priority = Some(8);
        constraints.minimum_unreserved_bandwidth_bytes_per_second = Some(1.0);
        let result = cspf(&topology, constraints);
        assert_eq!(
            result.calculation_status,
            "invalid_cspf_constraints_rejected"
        );
        assert!(result.logical_spf.is_none());
    }

    #[test]
    fn regression_invalid_endpoint_precedes_unknown_evidence_abstention() {
        let topology = make_topology(vec![edge(
            "a-d",
            "a",
            "d",
            1,
            Some(IgpTrafficEngineeringEvidence {
                directionality: "advertised_directed".into(),
                ..Default::default()
            }),
        )]);
        let mut constraints = make_constraints(CspfMetricSelection::TeMetric);
        constraints.unknown_evidence_policy = CspfUnknownEvidencePolicy::AbstainComputation;
        let result = calculate_logical_cspf(LogicalCspfInput {
            topology: &topology,
            source_vertex_id: "missing",
            destination_vertex_id: "d",
            constraints,
            resource_limits: Default::default(),
        });
        assert_eq!(
            result.calculation_status,
            "source_or_destination_unresolved_in_scoped_logical_topology",
            "an invalid endpoint is a request/input failure and must not be hidden behind constraint-evidence abstention"
        );
    }

    #[test]
    fn regression_per_link_delay_threshold_is_not_cumulative_path_budget() {
        let mut first_te = te();
        first_te.average_delay_microseconds = Some(40);
        first_te.average_delay_anomalous = Some(false);
        let mut second_te = first_te.clone();
        second_te.average_delay_microseconds = Some(40);
        let topology = make_topology(vec![
            edge("a-b", "a", "b", 1, Some(first_te)),
            edge("b-d", "b", "d", 1, Some(second_te)),
        ]);
        let mut constraints = make_constraints(CspfMetricSelection::IgpMetric);
        constraints.per_link_maximum_advertised_average_delay_microseconds = Some(50);
        let result = cspf(&topology, constraints.clone());
        assert_eq!(result.edges_constraint_eligible, 2);
        assert_eq!(
            result.logical_spf.as_ref().unwrap().paths[0].edges,
            vec!["a-b".to_string(), "b-d".to_string()],
            "each advertised per-link delay is 40 <= 50 even though accumulated path delay is 80; the selector is not an end-to-end budget"
        );

        constraints.per_link_maximum_advertised_average_delay_microseconds = Some(30);
        let rejected = cspf(&topology, constraints);
        assert_eq!(rejected.edges_constraint_ineligible, 2);
        assert!(rejected.logical_spf.as_ref().unwrap().paths.is_empty());
    }

    #[test]
    fn regression_unknown_evidence_does_not_obscure_unreachable_destination_status() {
        let topology = make_topology(vec![edge(
            "a-b-unknown-te",
            "a",
            "b",
            1,
            Some(IgpTrafficEngineeringEvidence {
                directionality: "advertised_directed".into(),
                ..Default::default()
            }),
        )]);
        // Add an isolated destination vertex so endpoint input is valid but no
        // path can be established after the unknown edge is excluded.
        let mut topology = topology;
        let mut isolated = topology.vertices[0].clone();
        isolated.id = "d".into();
        isolated.identity = "d".into();
        topology.vertices.push(isolated);
        let result = calculate_logical_cspf(LogicalCspfInput {
            topology: &topology,
            source_vertex_id: "a",
            destination_vertex_id: "d",
            constraints: make_constraints(CspfMetricSelection::TeMetric),
            resource_limits: Default::default(),
        });
        assert_eq!(result.edges_unknown_evidence, 1);
        assert_eq!(
            result.calculation_status,
            "destination_unknown_because_topology_or_enumeration_incomplete"
        );
        assert_ne!(
            result.calculation_status, "cspf_logical_paths_provisional_unknown_evidence_excluded",
            "unknown-evidence qualification must not hide the nested reachability outcome"
        );
        assert_eq!(
            result.path_optimality,
            "no_returned_path_optimality_not_applicable"
        );
    }

    #[test]
    fn regression_unknown_evidence_does_not_obscure_nested_spf_resource_exhaustion() {
        let mut eligible_te = te();
        eligible_te.metric = Some(1);
        let topology = make_topology(vec![
            edge("parallel-1", "a", "d", 1, Some(eligible_te.clone())),
            edge("parallel-2", "a", "d", 1, Some(eligible_te)),
            edge(
                "unknown-te",
                "a",
                "d",
                1,
                Some(IgpTrafficEngineeringEvidence {
                    directionality: "advertised_directed".into(),
                    ..Default::default()
                }),
            ),
        ]);
        let result = calculate_logical_cspf(LogicalCspfInput {
            topology: &topology,
            source_vertex_id: "a",
            destination_vertex_id: "d",
            constraints: make_constraints(CspfMetricSelection::TeMetric),
            resource_limits: CspfResourceLimits {
                spf: crate::igp_spf::SpfResourceLimits {
                    max_relaxations: 1,
                    ..Default::default()
                },
                ..Default::default()
            },
        });
        assert_eq!(result.edges_unknown_evidence, 1);
        assert_eq!(
            result.calculation_status,
            "spf_resource_bound_exhausted_provisional_distance"
        );
        assert_eq!(
            result.computation_outcome,
            "partial_nested_spf_resource_bound"
        );
    }

    #[test]
    fn regression_cspf_preprocessing_bounds_are_explicit_before_spf() {
        let mut eligible_te = te();
        eligible_te.metric = Some(1);
        let topology = make_topology(vec![
            edge("edge-1", "a", "d", 1, Some(eligible_te.clone())),
            edge("edge-2", "a", "d", 1, Some(eligible_te)),
        ]);
        let result = calculate_logical_cspf(LogicalCspfInput {
            topology: &topology,
            source_vertex_id: "a",
            destination_vertex_id: "d",
            constraints: make_constraints(CspfMetricSelection::TeMetric),
            resource_limits: CspfResourceLimits {
                max_edge_evaluations: 1,
                ..Default::default()
            },
        });
        assert_eq!(
            result.calculation_status,
            "cspf_preprocessing_resource_bound_exhausted"
        );
        assert_eq!(result.edges_constraint_evaluated, 1);
        assert_eq!(result.edges_not_evaluated_resource_bound, 1);
        assert!(result.preprocessing_resource_bound_exhausted);
        assert!(result.logical_spf.is_none());
        assert_eq!(result.computation_outcome, "partial_resource_bound");

        let population_result = calculate_logical_cspf(LogicalCspfInput {
            topology: &topology,
            source_vertex_id: "a",
            destination_vertex_id: "d",
            constraints: make_constraints(CspfMetricSelection::TeMetric),
            resource_limits: CspfResourceLimits {
                max_preprocessing_edge_population: 1,
                ..Default::default()
            },
        });
        assert_eq!(population_result.edges_constraint_evaluated, 0);
        assert_eq!(population_result.edges_not_evaluated_resource_bound, 2);
        assert!(population_result.logical_spf.is_none());
    }

    #[test]
    fn regression_negative_duplicate_zero_and_exact_priority_bandwidth_are_distinct() {
        let constraints_for = |minimum| {
            let mut constraints = make_constraints(CspfMetricSelection::IgpMetric);
            constraints.minimum_unreserved_bandwidth_bytes_per_second = Some(minimum);
            constraints.bandwidth_priority = Some(0);
            constraints
        };

        let mut negative_te = te();
        negative_te.unreserved_bandwidth_bytes_per_second_by_priority = vec![(0, -1.0)];
        let topology = make_topology(vec![edge("negative", "a", "d", 1, Some(negative_te))]);
        let negative = cspf(&topology, constraints_for(0.0));
        assert_eq!(negative.edges_unknown_evidence, 1);
        assert_eq!(
            negative.edge_explanations[0].reasons[0].reason_code,
            "bandwidth_evidence_malformed"
        );

        let mut duplicate_te = te();
        duplicate_te.unreserved_bandwidth_bytes_per_second_by_priority =
            vec![(0, 100.0), (0, 100.0)];
        let topology = make_topology(vec![edge("duplicate", "a", "d", 1, Some(duplicate_te))]);
        let duplicate = cspf(&topology, constraints_for(0.0));
        assert_eq!(duplicate.edges_unknown_evidence, 1);
        assert_eq!(
            duplicate.edge_explanations[0].reasons[0].reason_code,
            "bandwidth_priority_duplicate_observations"
        );

        let mut zero_te = te();
        zero_te.unreserved_bandwidth_bytes_per_second_by_priority = vec![(0, 0.0)];
        let topology = make_topology(vec![edge("zero", "a", "d", 1, Some(zero_te))]);
        let zero = cspf(&topology, constraints_for(0.0));
        assert_eq!(
            zero.edges_constraint_eligible, 1,
            "exact zero satisfies a zero minimum"
        );
        let insufficient = cspf(&topology, constraints_for(0.1));
        assert_eq!(insufficient.edges_constraint_ineligible, 1);

        let mut exact_te = te();
        exact_te.unreserved_bandwidth_bytes_per_second_by_priority = vec![(0, 10.0), (7, 0.0)];
        let topology = make_topology(vec![edge("exact", "a", "d", 1, Some(exact_te))]);
        let exact = cspf(&topology, constraints_for(10.0));
        assert_eq!(
            exact.edges_constraint_eligible, 1,
            "exact equality is sufficient"
        );
    }

    #[test]
    fn regression_valid_extended_affinity_alias_cannot_hide_malformed_or_duplicate_word_evidence() {
        let mut malformed_te = te();
        malformed_te.extended_administrative_group_words =
            vec![ExtendedAdministrativeGroupWordEvidence {
                word_index: 1,
                value: 1,
                source_representation: Some("0x1".into()),
            }];
        malformed_te.extended_administrative_group_malformed = vec!["1=not-a-number".into()];
        let topology = make_topology(vec![edge("malformed", "a", "d", 1, Some(malformed_te))]);
        let mut constraints = make_constraints(CspfMetricSelection::IgpMetric);
        constraints.require_all_affinity_bits.insert(32);
        let malformed = cspf(&topology, constraints.clone());
        assert_eq!(malformed.edges_unknown_evidence, 1);
        assert!(malformed.edge_explanations[0].reasons.iter().any(|reason| {
            reason.evidence_state == "extended_administrative_group_word_malformed"
        }));

        let mut duplicate_te = te();
        duplicate_te.extended_administrative_group_words = vec![
            ExtendedAdministrativeGroupWordEvidence {
                word_index: 1,
                value: 1,
                source_representation: Some("0x1".into()),
            },
            ExtendedAdministrativeGroupWordEvidence {
                word_index: 1,
                value: 1,
                source_representation: Some("0x1".into()),
            },
        ];
        let topology = make_topology(vec![edge("duplicate", "a", "d", 1, Some(duplicate_te))]);
        let duplicate = cspf(&topology, constraints);
        assert_eq!(duplicate.edges_unknown_evidence, 1);
        assert!(duplicate.edge_explanations[0].reasons.iter().any(|reason| {
            reason.evidence_state == "extended_administrative_group_duplicate_word_index"
        }));
    }

    #[test]
    fn regression_input_permutation_is_deterministic() {
        let topology = divergent_topology();
        let mut reversed = topology.clone();
        reversed.edges.reverse();
        reversed.vertices.reverse();
        let constraints = make_constraints(CspfMetricSelection::TeMetric);
        assert_eq!(
            cspf(&topology, constraints.clone()),
            cspf(&reversed, constraints),
            "CSPF ordering, counters, explanations and paths must not depend on input population order"
        );
    }

    fn dense_measurement_topology(edge_count: usize) -> LogicalTopology {
        let mut vertex_count = 2usize;
        while vertex_count * (vertex_count - 1) < edge_count {
            vertex_count += 1;
        }
        let mut edges = Vec::with_capacity(edge_count);
        'outer: for source in 0..vertex_count {
            for target in 0..vertex_count {
                if source == target {
                    continue;
                }
                let ordinal = edges.len() as u64;
                let metric = 1 + ((ordinal * 17 + source as u64 * 31 + target as u64) % 509);
                let mut edge_te = te();
                edge_te.metric = Some(metric);
                edges.push(edge(
                    &format!("dense-{ordinal:06}"),
                    &format!("v{source:04}"),
                    &format!("v{target:04}"),
                    metric,
                    Some(edge_te),
                ));
                if edges.len() == edge_count {
                    break 'outer;
                }
            }
        }
        make_topology(edges)
    }

    #[test]
    #[ignore = "resource measurement; run explicitly in the trusted build lane"]
    fn measurement_cspf_dense_scaling_and_exhausted_preprocessing() {
        for edge_count in [100usize, 1_000, 10_000, 50_000] {
            let topology = dense_measurement_topology(edge_count);
            let started = std::time::Instant::now();
            let result = calculate_logical_cspf(LogicalCspfInput {
                topology: &topology,
                source_vertex_id: "v0000",
                destination_vertex_id: "v0001",
                constraints: make_constraints(CspfMetricSelection::TeMetric),
                resource_limits: Default::default(),
            });
            println!(
                "cspf_dense_edges={edge_count} vertices={} elapsed_ms={} status={} evaluated={} nested_relaxations={}",
                topology.vertices.len(),
                started.elapsed().as_millis(),
                result.calculation_status,
                result.edges_constraint_evaluated,
                result
                    .logical_spf
                    .as_ref()
                    .map(|spf| spf.relaxations)
                    .unwrap_or(0)
            );
            assert_eq!(result.edges_constraint_evaluated, edge_count);
            assert!(!result.preprocessing_resource_bound_exhausted);
        }

        let topology = dense_measurement_topology(10_000);
        let started = std::time::Instant::now();
        let exhausted = calculate_logical_cspf(LogicalCspfInput {
            topology: &topology,
            source_vertex_id: "v0000",
            destination_vertex_id: "v0001",
            constraints: make_constraints(CspfMetricSelection::TeMetric),
            resource_limits: CspfResourceLimits {
                max_edge_evaluations: 1_000,
                ..Default::default()
            },
        });
        println!(
            "cspf_dense_edges=10000 exhausted_elapsed_ms={} status={} evaluated={} not_evaluated={}",
            started.elapsed().as_millis(),
            exhausted.calculation_status,
            exhausted.edges_constraint_evaluated,
            exhausted.edges_not_evaluated_resource_bound
        );
        assert_eq!(exhausted.edges_constraint_evaluated, 1_000);
        assert_eq!(exhausted.edges_not_evaluated_resource_bound, 9_000);
    }
}
