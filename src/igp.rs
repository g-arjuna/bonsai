//! Bounded normalization of directly acquired FRR OSPF and IS-IS operational
//! evidence.
//!
//! This module is an evidence boundary, not a topology or forwarding oracle.
//! Neighbor output is directly observed adjacency evidence. LSDB output is
//! advertised link-state evidence. Neither is physical connectivity evidence,
//! derived logical topology, or forwarding state. In particular, an IS-IS
//! `adj` value can be a dynamic hostname rather than a system identifier and
//! must not be silently canonicalized.

use crate::acquisition_envelope::{
    RawAcquisitionBatchEnvelope, RawCommandCaptureEnvelope, validate_command_capture,
    validate_host_key_evidence, validate_timing_pair,
};
use crate::semantic_evidence::{AcquisitionScopeContract, ScopedPopulationCoverage};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

pub const IGP_PARSER_ID: &str = "frr_igp_operational_normalizer";
pub const IGP_PARSER_REVISION: &str = "2026-11-30.operational-ospfv3-te-sr-v7";
/// Retained evidence written by the immediately preceding semantic revision
/// remains readable as historical evidence. It is not reinterpreted as though
/// it had been produced by the current normalizer; topology derivation treats
/// it as a legacy/qualification restriction.
pub const IGP_PARSER_COMPATIBLE_REVISIONS: &[&str] = &[
    IGP_PARSER_REVISION,
    "2026-11-29.operational-ospfv3-te-sr-v6",
    "2026-11-29.operational-ospfv3-te-sr-v5",
    "2026-11-29.operational-ospfv3-v4",
    "2026-11-29.review-corrected-v3",
    "2026-11-28.review-corrected-v2",
];
pub const MAX_IGP_INPUT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_IGP_ENVELOPE_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_IGP_AGGREGATE_OUTPUT_BYTES: usize = 32 * 1024 * 1024;
const IGP_CLOCK_SKEW_TOLERANCE_NS: i64 = 2_000_000_000;
pub const MAX_JSON_DEPTH: usize = 64;
pub const MAX_IGP_ADJACENCIES: usize = 10_000;
pub const MAX_IGP_LSDB_ENTRIES: usize = 100_000;
pub const MAX_IGP_RELATIONSHIPS: usize = 200_000;
pub const MAX_IGP_PREFIXES: usize = 200_000;
pub const MAX_IGP_DIAGNOSTICS: usize = 256;
pub const MAX_EXTENSION_FIELDS_PER_RECORD: usize = 128;
pub const MAX_EXTENSION_BYTES_PER_RECORD: usize = 64 * 1024;
pub const MAX_CAPTURE_EXTENSION_BYTES: usize = 1024 * 1024;
pub const MAX_TYPED_ADJACENCY_SIDS_PER_RELATIONSHIP: usize = 128;
pub const MAX_TYPED_PREFIX_SIDS_PER_PREFIX: usize = 64;
pub const MAX_TYPED_SR_ALGORITHMS_PER_NODE: usize = 64;
pub const MAX_CAPTURE_TYPED_ADJACENCY_SIDS: usize = 20_000;
pub const MAX_CAPTURE_TYPED_PREFIX_SIDS: usize = 50_000;
pub const MAX_CAPTURE_TYPED_SR_ALGORITHMS: usize = 10_000;
pub const MAX_CAPTURE_TE_PRIORITY_VALUES: usize = 100_000;
pub const MAX_CAPTURE_TYPED_EXTENSION_BYTES: usize = 1024 * 1024;
pub const MAX_TYPED_EVIDENCE_STRING_BYTES: usize = 256;
pub const MAX_TYPED_EVIDENCE_ITEMS_PER_FIELD: usize = 32;
pub const MAX_EXTENDED_ADMINISTRATIVE_GROUP_WORDS: usize = 64;
pub const MAX_MPLS_LABEL: u64 = 1_048_575;
/// MPLS labels 0..=15 are reserved. They can be represented in the 20-bit
/// label field but are not valid dynamic SRGB/SRLB allocation bases.
pub const MIN_UNRESERVED_MPLS_LABEL: u64 = 16;
pub const SR_ALGORITHM_POPULATION_POSITIVE_COMPLETE: &str =
    "positive_population_completely_retained";
pub const SR_ALGORITHM_POPULATION_POSITIVE_PARTIAL: &str = "positive_population_partially_retained";
pub const SR_ALGORITHM_POPULATION_NO_VALID_ENTRIES: &str =
    "rendered_population_no_valid_entries_retained";
pub const SR_ALGORITHM_POPULATION_EMPTY_RENDERED: &str =
    "rendered_empty_population_advertisement_absence_unproven";
pub const SR_ALGORITHM_POPULATION_MALFORMED: &str = "rendered_population_malformed";
pub const SR_ALGORITHM_POPULATION_RENDERER_OMITTED_UNKNOWN: &str =
    "renderer_omitted_population_availability_unknown";
pub const SR_ALGORITHM_POPULATION_POSITIVELY_ABSENT: &str = "advertisement_positively_absent";
pub const SR_BLOCK_POPULATION_FIRST_ADVERTISED_POSITIVE: &str =
    "first_advertised_range_positively_established";
pub const SR_BLOCK_POPULATION_SINGLE_RETAINED_ORDERING_UNKNOWN: &str =
    "first_valid_range_retained_prior_malformed_or_additional_ranges_unknown";

/// Exact interpretation of the additive string-valued SR algorithm coverage
/// metadata. Unknown, missing, malformed and unrecognized states deliberately
/// share no positive semantic authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SrAlgorithmPopulationCoverageInterpretation {
    PositiveComplete,
    PositivePartial,
    NoValidEntriesRetained,
    EmptyRenderedAbsenceUnproven,
    Malformed,
    RendererOmittedUnknown,
    PositivelyAbsent,
    UnknownOrUnrecognized,
}

impl SrAlgorithmPopulationCoverageInterpretation {
    pub fn recognized(self) -> bool {
        self != Self::UnknownOrUnrecognized
    }

    pub fn positive_absence(self) -> bool {
        self == Self::PositivelyAbsent
    }

    pub fn positive_complete(self) -> bool {
        self == Self::PositiveComplete
    }

    /// Whether this recognized state is consistent only with an empty retained
    /// algorithm vector. Positive absence is included here; it is a positive
    /// statement about the protocol advertisement, not about hidden renderer
    /// output.
    pub fn requires_empty_population(self) -> bool {
        matches!(
            self,
            Self::NoValidEntriesRetained
                | Self::EmptyRenderedAbsenceUnproven
                | Self::Malformed
                | Self::RendererOmittedUnknown
                | Self::PositivelyAbsent
        )
    }

    /// Whether this recognized state requires at least one valid retained
    /// algorithm. Completeness over an empty vector is contradictory rather
    /// than evidence of algorithm-zero defaulting.
    pub fn requires_nonempty_population(self) -> bool {
        matches!(self, Self::PositiveComplete | Self::PositivePartial)
    }
}

pub fn interpret_sr_algorithm_population_coverage(
    coverage: Option<&str>,
) -> SrAlgorithmPopulationCoverageInterpretation {
    match coverage {
        Some(SR_ALGORITHM_POPULATION_POSITIVE_COMPLETE) => {
            SrAlgorithmPopulationCoverageInterpretation::PositiveComplete
        }
        Some(SR_ALGORITHM_POPULATION_POSITIVE_PARTIAL) => {
            SrAlgorithmPopulationCoverageInterpretation::PositivePartial
        }
        Some(SR_ALGORITHM_POPULATION_NO_VALID_ENTRIES) => {
            SrAlgorithmPopulationCoverageInterpretation::NoValidEntriesRetained
        }
        Some(SR_ALGORITHM_POPULATION_EMPTY_RENDERED) => {
            SrAlgorithmPopulationCoverageInterpretation::EmptyRenderedAbsenceUnproven
        }
        Some(SR_ALGORITHM_POPULATION_MALFORMED) => {
            SrAlgorithmPopulationCoverageInterpretation::Malformed
        }
        Some(SR_ALGORITHM_POPULATION_RENDERER_OMITTED_UNKNOWN) => {
            SrAlgorithmPopulationCoverageInterpretation::RendererOmittedUnknown
        }
        Some(SR_ALGORITHM_POPULATION_POSITIVELY_ABSENT) => {
            SrAlgorithmPopulationCoverageInterpretation::PositivelyAbsent
        }
        Some(_) | None => SrAlgorithmPopulationCoverageInterpretation::UnknownOrUnrecognized,
    }
}

/// Exact interpretation of retained SRGB/SRLB range-population coverage. The
/// current pinned FRR source can positively establish first-range ordering in
/// controlled evidence, but it does not establish that the retained range is
/// the complete advertised range population.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SrBlockPopulationCoverageInterpretation {
    FirstAdvertisedRangePositiveOrderingOnly,
    SingleRetainedOrderingUnknown,
    UnknownOrUnrecognized,
}

impl SrBlockPopulationCoverageInterpretation {
    pub fn recognized(self) -> bool {
        self != Self::UnknownOrUnrecognized
    }

    pub fn first_advertised_range_positively_established(self) -> bool {
        self == Self::FirstAdvertisedRangePositiveOrderingOnly
    }

    /// No currently admitted source contract positively establishes complete
    /// SRGB/SRLB range population coverage. First-range ordering is ordering
    /// evidence only; it is not proof that no additional ranges exist.
    pub fn population_completeness_positively_established(self) -> bool {
        false
    }

    pub fn additional_ranges_unknown(self) -> bool {
        !self.population_completeness_positively_established()
    }
}

pub fn interpret_sr_block_population_coverage(
    coverage: Option<&str>,
) -> SrBlockPopulationCoverageInterpretation {
    match coverage {
        Some(SR_BLOCK_POPULATION_FIRST_ADVERTISED_POSITIVE) => {
            SrBlockPopulationCoverageInterpretation::FirstAdvertisedRangePositiveOrderingOnly
        }
        Some(SR_BLOCK_POPULATION_SINGLE_RETAINED_ORDERING_UNKNOWN) => {
            SrBlockPopulationCoverageInterpretation::SingleRetainedOrderingUnknown
        }
        Some(_) | None => SrBlockPopulationCoverageInterpretation::UnknownOrUnrecognized,
    }
}
pub const MAX_VRF_CONTEXTS: usize = 256;
pub const MAX_AREA_CONTEXTS: usize = 512;
pub const IGP_EVIDENCE_BOUNDARY: &str =
    "not_physical_topology_not_derived_logical_topology_not_forwarding_state";

pub const FRR_OSPF_NEIGHBOR_COMMAND: &str = "vtysh -c 'show ip ospf vrf all neighbor detail json'";
pub const FRR_OSPF_LSDB_COMMAND: &str = "vtysh -c 'show ip ospf vrf all database detail json'";
pub const FRR_ISIS_NEIGHBOR_COMMAND: &str = "vtysh -c 'show isis vrf all neighbor detail json'";
pub const FRR_ISIS_LSDB_COMMAND: &str = "vtysh -c 'show isis vrf all database detail json'";
/// Fixed default-VRF OSPFv3 LSDB command. The upstream FRR all-VRF rendering
/// does not preserve one unambiguous JSON document boundary per instance, so
/// this parser is scoped only to the positively selected default instance.
pub const FRR_OSPFV3_LSDB_COMMAND: &str = "vtysh -c 'show ipv6 ospf6 database detail json'";
pub const FRR_OSPFV3_NEIGHBOR_COMMAND: &str = "vtysh -c 'show ipv6 ospf6 neighbor detail json'";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IgpProtocol {
    Ospfv2,
    Ospfv3,
    Isis,
}

impl IgpProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ospfv2 => "ospfv2",
            Self::Ospfv3 => "ospfv3",
            Self::Isis => "isis",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IgpEvidenceClass {
    DirectlyObservedAdjacency,
    AdvertisedLinkStateRelationship,
}

/// How much scoped semantic identity is positively established for a decoded
/// record. Topology eligibility is stricter than presence of a nonempty remote
/// label: dynamic hostnames and unresolved scopes remain explicit.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IgpIdentityCompleteness {
    #[default]
    RecordDecoded,
    ProtocolIdentityPartiallyEstablished,
    CompleteScopedSemanticIdentity,
    TopologyEligible,
}

/// Topological membership evidence attached to one advertised relationship or
/// prefix. `Unknown` and `Conflicting` are explicit evidence states; neither is
/// silently promoted to default-topology membership.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologyMembershipState {
    Confirmed,
    Unknown,
    Conflicting,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IgpSourceProvenance {
    pub source_provenance: String,
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_release: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acquired_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_started_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_completed_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingested_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_identity: Option<String>,
    pub raw_sha256: String,
    pub parser_id: String,
    pub parser_revision: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IgpCaptureContext {
    pub canonical_device: Option<String>,
    pub identity_scope: String,
    pub network_namespace: String,
    pub network_instance: Option<String>,
    pub protocol_instance: Option<String>,
    pub source_provenance: String,
    pub command: String,
    pub software_release: Option<String>,
    pub artifact_identity: Option<String>,
    pub acquired_at_ns: Option<i64>,
    pub command_started_at_ns: Option<i64>,
    pub command_completed_at_ns: Option<i64>,
    pub ingested_at_ns: Option<i64>,
    pub batch_identity: Option<String>,
}

impl IgpCaptureContext {
    pub fn new(command: impl Into<String>, source_provenance: impl Into<String>) -> Self {
        Self {
            canonical_device: None,
            identity_scope: "inventory".into(),
            network_namespace: "default".into(),
            network_instance: None,
            protocol_instance: None,
            source_provenance: source_provenance.into(),
            command: command.into(),
            software_release: None,
            artifact_identity: None,
            acquired_at_ns: None,
            command_started_at_ns: None,
            command_completed_at_ns: None,
            ingested_at_ns: None,
            batch_identity: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IgpAdjacencyEvidence {
    pub protocol: IgpProtocol,
    pub evidence_class: IgpEvidenceClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_device: Option<String>,
    pub identity_scope: String,
    pub network_namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_interface_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_interface_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_interface_address: Option<String>,
    /// Identity exactly as reported by the source for the adjacency. The kind
    /// is explicit because FRR can render IS-IS neighbors by dynamic hostname.
    pub remote_adjacency_identity: String,
    pub remote_identity_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub convergence_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at_ns: Option<i64>,
    pub lifecycle: String,
    pub acquisition_coverage: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_or_invalid_fields: Vec<String>,
    #[serde(default)]
    pub identity_complete: bool,
    #[serde(default)]
    pub identity_completeness: IgpIdentityCompleteness,
    #[serde(default)]
    pub identity_conflict: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospf: Option<OspfAdjacencyDetails>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isis: Option<IsisAdjacencyDetails>,
    pub provenance: Arc<IgpSourceProvenance>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OspfAdjacencyDetails {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighbor_router_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello_timer_source_msec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dead_timer_source_msec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dead_timer_remaining_msec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_hello_interval_msec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_dead_interval_msec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_msec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_change_counter: Option<u64>,
    /// Source-reported local interface index. This is preserved as interface
    /// evidence only; it is not assumed to be the OSPFv3 protocol Interface ID
    /// unless the source contract establishes that equivalence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_index: Option<u64>,
    /// Source-reported neighbor interface index, distinct from the neighbor
    /// router identity and from any local interface name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighbor_interface_index: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IsisAdjacencyDetails {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isis_area_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighbor_system_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circuit_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circuit_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_holdtime_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_holdtime_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_or_last_change: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub topologies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocols: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snpa: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AliasedValueObservation {
    pub source_key: String,
    pub raw_representation: String,
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parsed_numeric_value: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExtendedAdministrativeGroupWordEvidence {
    /// Zero-based index of the independent 32-bit extended affinity word.
    /// Indices are semantic bit positions and must never be compacted away.
    pub word_index: u32,
    pub value: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_representation: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExtendedAdministrativeGroupConflictEvidence {
    pub word_index: u32,
    pub observations: Vec<AliasedValueObservation>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UnreservedBandwidthPriorityConflictEvidence {
    pub priority: u8,
    pub observations: Vec<AliasedValueObservation>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IgpTrafficEngineeringEvidence {
    /// TE attributes describe the advertised direction of the link only. They
    /// are not measured utilization, application latency or forwarding state.
    pub directionality: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub administrative_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub administrative_group_alias_state: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub administrative_group_alias_observations: Vec<AliasedValueObservation>,
    /// Indexed independent 32-bit affinity words. Sparse source positions are
    /// retained as sparse positions; this vector is not a compacted bitmask.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extended_administrative_group_words: Vec<ExtendedAdministrativeGroupWordEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extended_administrative_group_missing_indices: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extended_administrative_group_conflicts: Vec<ExtendedAdministrativeGroupConflictEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extended_administrative_group_malformed: Vec<String>,
    /// The pinned FRR object does not expose an authoritative population
    /// extent. This remains absent unless a future source positively provides it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extended_administrative_group_source_extent: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extended_administrative_group_coverage: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_risk_link_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_bandwidth_bytes_per_second: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_bandwidth_alias_state: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub maximum_bandwidth_alias_observations: Vec<AliasedValueObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_reservable_bandwidth_bytes_per_second: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_reservable_bandwidth_alias_state: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub maximum_reservable_bandwidth_alias_observations: Vec<AliasedValueObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreserved_bandwidth_bytes_per_second_by_priority: Vec<(u8, f64)>,
    /// False means the source did not expose a complete valid priority 0..=7
    /// population. Absence of bandwidth must never be read as zero bandwidth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreserved_bandwidth_priority_population_complete: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invalid_unreserved_bandwidth_priorities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicting_unreserved_bandwidth_priorities:
        Vec<UnreservedBandwidthPriorityConflictEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub average_delay_microseconds: Option<u64>,
    /// Tri-state anomaly evidence: absent means unknown/unavailable. An
    /// unrecognized source state must never be encoded as false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub average_delay_anomalous: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_delay_microseconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_delay_microseconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_variation_microseconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_packet_loss_percentage: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_packet_loss_anomalous: Option<bool>,
    /// Bounded key=value evidence for malformed, contradictory or unknown typed
    /// TE input that cannot honestly occupy a validated typed field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invalid_or_unknown_fields: Vec<String>,
}

impl IgpTrafficEngineeringEvidence {
    fn is_empty(&self) -> bool {
        self.metric.is_none()
            && self.administrative_group.is_none()
            && self.extended_administrative_group_words.is_empty()
            && self.shared_risk_link_groups.is_empty()
            && self.maximum_bandwidth_bytes_per_second.is_none()
            && self.maximum_reservable_bandwidth_bytes_per_second.is_none()
            && self
                .unreserved_bandwidth_bytes_per_second_by_priority
                .is_empty()
            && self.invalid_unreserved_bandwidth_priorities.is_empty()
            && self
                .unreserved_bandwidth_priority_population_complete
                .is_none()
            && self.average_delay_microseconds.is_none()
            && self.minimum_delay_microseconds.is_none()
            && self.maximum_delay_microseconds.is_none()
            && self.delay_variation_microseconds.is_none()
            && self.link_packet_loss_percentage.is_none()
            && self.administrative_group_alias_state.is_none()
            && self
                .extended_administrative_group_missing_indices
                .is_empty()
            && self.extended_administrative_group_conflicts.is_empty()
            && self.extended_administrative_group_malformed.is_empty()
            && self.maximum_bandwidth_alias_state.is_none()
            && self.maximum_reservable_bandwidth_alias_state.is_none()
            && self.conflicting_unreserved_bandwidth_priorities.is_empty()
            && self.invalid_or_unknown_fields.is_empty()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SrSidFlags {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_family_ipv6: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readvertised: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_php: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_null: Option<bool>,
    /// Unknown flag keys/values remain visible instead of being silently
    /// dropped while interpreting the known bits.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_flags: Vec<String>,
    /// Known flag keys with non-boolean or otherwise uninterpretable values.
    /// These make representation/flag reconciliation unknown rather than absent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub malformed_known_flags: Vec<String>,
}

fn default_legacy_representation_flag_consistency() -> String {
    "legacy_revision_not_reconciled".into()
}

fn default_legacy_resolution_eligibility() -> String {
    "not_resolution_eligible_legacy_parser_revision".into()
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SrAdjacencySidEvidence {
    pub sid: u64,
    /// `mpls_label` means the source advertised a value/label.
    /// `index_resolution_scope_unestablished` means it advertised an index;
    /// no Prefix-SID/SRGB scope or resolution mechanism is implied for an
    /// Adj-SID merely because its V flag is clear.
    pub sid_semantics: String,
    /// Machine-readable reconciliation of the observed value/index form with
    /// the applicable V/L flag evidence. Resolution is a separate later step.
    /// Legacy revisions predate this derived field and deserialize conservatively.
    #[serde(default = "default_legacy_representation_flag_consistency")]
    pub representation_flag_consistency: String,
    #[serde(default = "default_legacy_resolution_eligibility")]
    pub resolution_eligibility: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighbor_system_id: Option<String>,
    pub flags: SrSidFlags,
    pub advertisement_scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SrPrefixSidEvidence {
    pub value: u64,
    pub sid_semantics: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<u8>,
    /// Numeric algorithm evidence that did not fit the typed u8 representation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm_raw: Option<u64>,
    /// Preserved second value when one advertisement contradictorily carries
    /// both label and index forms. Never silently choose between them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflicting_alternate_value: Option<u64>,
    #[serde(default = "default_legacy_representation_flag_consistency")]
    pub representation_flag_consistency: String,
    #[serde(default = "default_legacy_resolution_eligibility")]
    pub resolution_eligibility: String,
    pub flags: SrSidFlags,
    pub advertisement_scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SrBlockEvidence {
    pub base: u64,
    pub range: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_inclusive: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4_capable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_capable: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SrAlgorithmEvidence {
    pub algorithm: u8,
    pub source_label: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IgpSegmentRoutingEvidence {
    /// Advertisement intelligence only. No configured/accepted/resolved-label,
    /// LFIB-installation or forwarding identity is implied.
    pub evidence_boundary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_advertised: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srgb: Option<SrBlockEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srlb: Option<SrBlockEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub algorithms: Vec<SrAlgorithmEvidence>,
    /// Coverage of the protocol algorithm advertisement population. Missing
    /// legacy metadata is unknown; it is never interpreted as positive absence
    /// of the SR-Algorithm advertisement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm_population_coverage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_msd: Option<u64>,
    /// The pinned FRR rendering exposes one node MSD value but does not type it
    /// as a particular MSD category; keep that limitation explicit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_msd_type: Option<String>,
    /// The pinned FRR rendering exposes a singular block object. This is one
    /// observed range, never proof that no additional advertised ranges exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srgb_population_coverage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srlb_population_coverage: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adjacency_sids: Vec<SrAdjacencySidEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lan_adjacency_sids: Vec<SrAdjacencySidEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefix_sids: Vec<SrPrefixSidEvidence>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinkStateRelationship {
    pub remote_identity: String,
    pub identity_kind: String,
    pub relationship_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_interface_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_interface_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology_id_numeric: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology_membership: Option<TopologyMembershipState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicting_topology_ids: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_engineering: Option<IgpTrafficEngineeringEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment_routing: Option<IgpSegmentRoutingEvidence>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub extensions: Map<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinkStatePrefix {
    pub prefix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology_id_numeric: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology_membership: Option<TopologyMembershipState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicting_topology_ids: Vec<u64>,
    #[serde(default)]
    pub external: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_family: Option<String>,
    /// Semantic reachability class (for example intra-area, inter-area,
    /// external or NSSA). This is not a logical adjacency type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachability_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referenced_lsa_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referenced_link_state_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referenced_advertising_router: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_options: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_metric_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarding_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flooding_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_engineering: Option<IgpTrafficEngineeringEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment_routing: Option<IgpSegmentRoutingEvidence>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub extensions: Map<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinkStateEvidence {
    pub protocol: IgpProtocol,
    pub evidence_class: IgpEvidenceClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_device: Option<String>,
    pub identity_scope: String,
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
    pub isis_area_tag: Option<String>,
    pub advertising_router_or_system: String,
    pub lsa_lsp_identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_lifetime_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_lifetime_raw: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lsa_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertised_relationships: Vec<LinkStateRelationship>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reachability_prefixes: Vec<LinkStatePrefix>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment_routing: Option<IgpSegmentRoutingEvidence>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub extensions: Map<String, Value>,
    pub evidence_boundary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_or_invalid_fields: Vec<String>,
    #[serde(default)]
    pub identity_complete: bool,
    #[serde(default)]
    pub identity_completeness: IgpIdentityCompleteness,
    #[serde(default)]
    pub identity_conflict: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertising_identity_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flooding_scope: Option<String>,
    /// OSPFv3 protocol Instance ID when positively exposed by the source. The
    /// fixed FRR neighbor/LSDB commands used here do not expose it; absence is
    /// explicit and never means instance zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospfv3_instance_id: Option<String>,
    /// Address-family identity applicable to the advertisement evidence. For
    /// OSPFv3 this is IPv6 unicast even though individual Link-LSA prefix
    /// attachments are not independent reachability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_family: Option<String>,
    /// Local interface identity for local-link-scoped advertisements. This is
    /// first-class advertisement identity, not merely extension metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_scoped_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pseudonode_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fragment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology_id_numeric: Option<u64>,
    pub provenance: Arc<IgpSourceProvenance>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IgpResourceAccounting {
    pub contexts_encountered: usize,
    pub contexts_accepted: usize,
    pub contexts_omitted: usize,
    pub records_encountered: usize,
    pub records_decoded: usize,
    pub records_rejected: usize,
    pub exact_duplicates: usize,
    pub conflicting_identities: usize,
    pub records_retained: usize,
    pub records_omitted: usize,
    pub relationships_retained: usize,
    pub relationships_omitted: usize,
    pub prefixes_retained: usize,
    pub prefixes_omitted: usize,
    pub extension_fields_retained: usize,
    pub extension_fields_omitted: usize,
    pub extension_bytes_retained: usize,
    pub extension_bytes_omitted: usize,
    #[serde(default)]
    pub typed_extension_items_retained: usize,
    #[serde(default)]
    pub typed_extension_items_omitted: usize,
    #[serde(default)]
    pub typed_extension_bytes_retained: usize,
    #[serde(default)]
    pub typed_extension_bytes_omitted: usize,
    pub diagnostics_omitted: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IgpNormalization<T> {
    pub entries: Vec<T>,
    pub diagnostics: Vec<String>,
    pub input_bytes: usize,
    pub input_sha256: String,
    pub input_record_limit_reached: bool,
    pub accounting: IgpResourceAccounting,
    pub population_coverage: ScopedPopulationCoverage,
    pub declared_scope: AcquisitionScopeContract,
    /// A complete acquisition of an active protocol scope that genuinely
    /// contains zero records. This is never inferred from `{}` when the
    /// protocol instance itself is absent or inactive.
    pub positive_empty_population: bool,
    /// The command completed but the source reported no active/configured
    /// protocol scope to assess (for example OSPF not running or no IS-IS areas).
    pub scope_absent_or_inactive: bool,
}

impl<T> IgpNormalization<T> {
    fn new(input: &str) -> Self {
        Self {
            entries: Vec::new(),
            diagnostics: Vec::new(),
            input_bytes: input.len(),
            input_sha256: sha256_hex(input.as_bytes()),
            input_record_limit_reached: false,
            accounting: IgpResourceAccounting::default(),
            population_coverage: ScopedPopulationCoverage::Unknown,
            declared_scope: AcquisitionScopeContract::Unknown,
            positive_empty_population: false,
            scope_absent_or_inactive: false,
        }
    }

    fn finalize_population_accounting(&mut self, invalid_population_evidence: bool) {
        self.accounting.records_retained = self.entries.len();
        self.accounting.records_decoded = self
            .entries
            .len()
            .saturating_add(self.accounting.exact_duplicates);
        if self.accounting.records_encountered == 0 {
            self.accounting.records_encountered = self
                .entries
                .len()
                .saturating_add(self.accounting.records_rejected)
                .saturating_add(self.accounting.exact_duplicates);
        }
        if self
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic == "diagnostic_limit_reached")
            && self.accounting.diagnostics_omitted == 0
        {
            // The diagnostic vector is bounded before this final accounting
            // point. Preserve a non-zero lower bound rather than allowing the
            // omission to disappear from coverage/accounting.
            self.accounting.diagnostics_omitted = 1;
        }
        let incomplete = invalid_population_evidence
            || !self.diagnostics.is_empty()
            || self.input_record_limit_reached
            || self.accounting.records_rejected > 0
            || self.accounting.records_omitted > 0
            || self.accounting.contexts_omitted > 0
            || self.accounting.conflicting_identities > 0
            || self.accounting.relationships_omitted > 0
            || self.accounting.prefixes_omitted > 0
            || self.accounting.extension_fields_omitted > 0
            || self.accounting.extension_bytes_omitted > 0
            || self.accounting.typed_extension_items_omitted > 0
            || self.accounting.typed_extension_bytes_omitted > 0
            || self.accounting.diagnostics_omitted > 0;
        // Centralize the positive-empty decision at the coverage boundary.
        // Zero retained records is positive evidence only when traversal of the
        // declared scope is complete and no rejection, conflict or omission
        // leaves the denominator uncertain.
        self.positive_empty_population = self.positive_empty_population
            && self.entries.is_empty()
            && !invalid_population_evidence
            && !incomplete
            && !self.scope_absent_or_inactive;
        self.population_coverage = if self.scope_absent_or_inactive {
            ScopedPopulationCoverage::Unknown
        } else if incomplete && self.entries.is_empty() {
            ScopedPopulationCoverage::Unknown
        } else if incomplete {
            ScopedPopulationCoverage::Partial
        } else {
            ScopedPopulationCoverage::Complete
        };
        // Declared scope is the acquisition contract (these fixed commands are
        // whole-table commands), not a claim about decode completeness. Actual
        // population completeness is carried only by population_coverage.
        self.declared_scope = if self.scope_absent_or_inactive {
            AcquisitionScopeContract::Unknown
        } else {
            AcquisitionScopeContract::CompleteScopedTable
        };
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IgpFamilyNormalizationSummary {
    pub family: String,
    pub command: String,
    pub outcome: String,
    #[serde(default)]
    pub entries: usize,
    #[serde(default)]
    pub positive_empty_population: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_started_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_completed_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_sha256: Option<String>,
    #[serde(default)]
    pub scope_absent_or_inactive: bool,
    #[serde(default)]
    pub population_coverage: ScopedPopulationCoverage,
    #[serde(default)]
    pub declared_scope: AcquisitionScopeContract,
    #[serde(default)]
    pub accounting: IgpResourceAccounting,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IgpCaptureNormalization {
    pub adjacencies: Vec<IgpAdjacencyEvidence>,
    pub link_state_entries: Vec<LinkStateEvidence>,
    pub families: Vec<IgpFamilyNormalizationSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn provenance(context: &IgpCaptureContext, raw_sha256: &str) -> IgpSourceProvenance {
    IgpSourceProvenance {
        source_provenance: context.source_provenance.clone(),
        command: context.command.clone(),
        software_release: context.software_release.clone(),
        artifact_identity: context.artifact_identity.clone(),
        acquired_at_ns: context.acquired_at_ns,
        command_started_at_ns: context.command_started_at_ns,
        command_completed_at_ns: context.command_completed_at_ns,
        ingested_at_ns: context.ingested_at_ns,
        batch_identity: context.batch_identity.clone(),
        raw_sha256: raw_sha256.to_owned(),
        parser_id: IGP_PARSER_ID.into(),
        parser_revision: IGP_PARSER_REVISION.into(),
    }
}

fn base_adjacency(
    protocol: IgpProtocol,
    context: &IgpCaptureContext,
    shared_provenance: &Arc<IgpSourceProvenance>,
    remote_identity: String,
    remote_identity_kind: &'static str,
) -> IgpAdjacencyEvidence {
    IgpAdjacencyEvidence {
        protocol,
        evidence_class: IgpEvidenceClass::DirectlyObservedAdjacency,
        canonical_device: context.canonical_device.clone(),
        identity_scope: context.identity_scope.clone(),
        network_namespace: context.network_namespace.clone(),
        network_instance: context.network_instance.clone(),
        protocol_instance: context.protocol_instance.clone(),
        local_interface_name: None,
        local_interface_address: None,
        remote_interface_address: None,
        remote_adjacency_identity: remote_identity,
        remote_identity_kind: remote_identity_kind.into(),
        state: None,
        convergence_state: None,
        observed_at_ns: context.acquired_at_ns,
        lifecycle: "directly_observed".into(),
        acquisition_coverage: "single_fixed_command_bounded".into(),
        missing_or_invalid_fields: Vec::new(),
        identity_complete: false,
        identity_completeness: IgpIdentityCompleteness::RecordDecoded,
        identity_conflict: false,
        ospf: None,
        isis: None,
        provenance: Arc::clone(shared_provenance),
    }
}

fn base_lsdb(
    protocol: IgpProtocol,
    context: &IgpCaptureContext,
    shared_provenance: &Arc<IgpSourceProvenance>,
    advertising: String,
    identity: String,
) -> LinkStateEvidence {
    LinkStateEvidence {
        protocol,
        evidence_class: IgpEvidenceClass::AdvertisedLinkStateRelationship,
        canonical_device: context.canonical_device.clone(),
        identity_scope: context.identity_scope.clone(),
        network_namespace: context.network_namespace.clone(),
        network_instance: context.network_instance.clone(),
        protocol_instance: context.protocol_instance.clone(),
        area: None,
        level: None,
        isis_area_tag: None,
        advertising_router_or_system: advertising,
        lsa_lsp_identity: identity,
        sequence: None,
        age_seconds: None,
        remaining_lifetime_seconds: None,
        remaining_lifetime_raw: None,
        lsa_type: None,
        advertised_relationships: Vec::new(),
        reachability_prefixes: Vec::new(),
        topology_id: None,
        segment_routing: None,
        extensions: Map::new(),
        evidence_boundary: IGP_EVIDENCE_BOUNDARY.into(),
        missing_or_invalid_fields: Vec::new(),
        identity_complete: false,
        identity_completeness: IgpIdentityCompleteness::RecordDecoded,
        identity_conflict: false,
        checksum: None,
        sequence_number: None,
        advertising_identity_kind: None,
        flooding_scope: None,
        ospfv3_instance_id: None,
        address_family: None,
        link_scoped_interface: None,
        pseudonode_id: None,
        fragment_id: None,
        lifecycle_state: None,
        topology_id_numeric: None,
        provenance: Arc::clone(shared_provenance),
    }
}

fn obj<'a>(value: &'a Value, key: &str) -> Option<&'a Map<String, Value>> {
    value.get(key).and_then(Value::as_object)
}

fn arr<'a>(value: &'a Value, key: &str) -> Option<&'a Vec<Value>> {
    value.get(key).and_then(Value::as_array)
}

fn s(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn u64_field(value: &Value, key: &str) -> Option<u64> {
    value.get(key).and_then(|v| match v {
        Value::Number(n) => n.as_u64(),
        Value::String(text) => text.parse::<u64>().ok(),
        _ => None,
    })
}

fn bounded_typed_text(text: &str) -> String {
    if text.len() <= MAX_TYPED_EVIDENCE_STRING_BYTES {
        return text.to_owned();
    }
    let mut bounded: String = text
        .chars()
        .take(MAX_TYPED_EVIDENCE_STRING_BYTES.saturating_sub(32))
        .collect();
    bounded.push_str("…[truncated]");
    bounded
}

fn bounded_value_representation(value: &Value) -> String {
    bounded_typed_text(&value.to_string())
}

fn push_bounded_typed_string(values: &mut Vec<String>, value: String) {
    if values.len() < MAX_TYPED_EVIDENCE_ITEMS_PER_FIELD {
        values.push(bounded_typed_text(&value));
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

fn parse_u32_word_value(value: &Value) -> Option<u32> {
    match value {
        Value::Number(number) => number.as_u64().and_then(|value| u32::try_from(value).ok()),
        Value::String(text) => parse_u32_encoded_text(text),
        _ => None,
    }
}

fn aliased_observation(key: &str, value: &Value, valid: bool) -> AliasedValueObservation {
    AliasedValueObservation {
        source_key: key.to_owned(),
        raw_representation: bounded_value_representation(value),
        valid,
        parsed_numeric_value: finite_nonnegative_f64(value),
    }
}

fn finite_nonnegative_f64(value: &Value) -> Option<f64> {
    let parsed = match value {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text.parse::<f64>().ok(),
        _ => None,
    }?;
    (parsed.is_finite() && parsed >= 0.0).then_some(parsed)
}

fn aliased_finite_nonnegative_f64(
    item: &Value,
    keys: &[&str],
    diagnostics: &mut Vec<String>,
    label: &str,
) -> (Option<f64>, Option<String>, Vec<AliasedValueObservation>) {
    let mut observations = Vec::new();
    for key in keys {
        if let Some(value) = item.get(*key) {
            let parsed = finite_nonnegative_f64(value);
            observations.push(aliased_observation(key, value, parsed.is_some()));
        }
    }
    if observations.is_empty() {
        return (None, None, observations);
    }
    let valid: Vec<f64> = observations
        .iter()
        .filter_map(|observation| {
            observation
                .valid
                .then(|| observation.parsed_numeric_value)
                .flatten()
        })
        .collect();
    let malformed = observations.iter().any(|observation| !observation.valid);
    let distinct_valid = valid
        .iter()
        .copied()
        .try_fold(Vec::<f64>::new(), |mut values, value| {
            if values.iter().any(|existing| *existing == value) {
                Some(values)
            } else if values.len() < 2 {
                values.push(value);
                Some(values)
            } else {
                None
            }
        })
        .unwrap_or_else(|| vec![f64::NAN, f64::NAN]);
    let (value, state) = if valid.len() > 1 && distinct_valid.len() > 1 {
        (None, "contradictory")
    } else if malformed {
        (None, "malformed")
    } else if valid.len() > 1 {
        (
            valid.first().copied(),
            "equivalent_duplicate_representation",
        )
    } else if valid.len() == 1 {
        (valid.first().copied(), "valid_unique")
    } else {
        (None, "malformed")
    };
    if state == "malformed" {
        push_diag(
            diagnostics,
            format!("isis TE {label} is negative, non-finite or malformed"),
        );
    } else if state == "contradictory" {
        push_diag(
            diagnostics,
            format!("isis TE {label} aliases carry contradictory valid values"),
        );
    }
    (value, Some(state.into()), observations)
}

fn aliased_u32_string(
    item: &Value,
    keys: &[&str],
    diagnostics: &mut Vec<String>,
    label: &str,
) -> (Option<String>, Option<String>, Vec<AliasedValueObservation>) {
    let mut observations = Vec::new();
    let mut valid = Vec::<(u32, String)>::new();
    for key in keys {
        if let Some(value) = item.get(*key) {
            let parsed = parse_u32_word_value(value);
            if let Some(parsed) = parsed {
                let rendered = match value {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                valid.push((parsed, bounded_typed_text(&rendered)));
            }
            observations.push(aliased_observation(key, value, parsed.is_some()));
        }
    }
    if observations.is_empty() {
        return (None, None, observations);
    }
    let malformed = observations.iter().any(|observation| !observation.valid);
    let distinct: BTreeSet<u32> = valid.iter().map(|(value, _)| *value).collect();
    let (value, state) = if distinct.len() > 1 {
        (None, "contradictory")
    } else if malformed {
        (None, "malformed")
    } else if valid.len() > 1 {
        (
            valid.first().map(|(_, rendered)| rendered.clone()),
            "equivalent_duplicate_representation",
        )
    } else if valid.len() == 1 {
        (
            valid.first().map(|(_, rendered)| rendered.clone()),
            "valid_unique",
        )
    } else {
        (None, "malformed")
    };
    if state == "malformed" {
        push_diag(
            diagnostics,
            format!("isis TE {label} is malformed or outside the 32-bit affinity word encoding"),
        );
    } else if state == "contradictory" {
        push_diag(
            diagnostics,
            format!("isis TE {label} aliases carry contradictory valid values"),
        );
    }
    (value, Some(state.into()), observations)
}

#[derive(Default)]
struct ExtendedAdministrativeGroupParse {
    words: Vec<ExtendedAdministrativeGroupWordEvidence>,
    missing_indices: Vec<u32>,
    conflicts: Vec<ExtendedAdministrativeGroupConflictEvidence>,
    malformed: Vec<String>,
    coverage: Option<String>,
}

fn parse_extended_administrative_groups(
    value: Option<&Map<String, Value>>,
) -> ExtendedAdministrativeGroupParse {
    let mut out = ExtendedAdministrativeGroupParse::default();
    let Some(object) = value else {
        return out;
    };
    let mut by_index: BTreeMap<u32, Vec<AliasedValueObservation>> = BTreeMap::new();
    let mut rendered_by_index: BTreeMap<u32, Vec<(u32, String)>> = BTreeMap::new();
    for (key, value) in object {
        let index = if key.chars().all(|c| c.is_ascii_digit()) {
            key.parse::<u32>().ok()
        } else {
            None
        };
        let parsed = parse_u32_word_value(value);
        match (index, parsed) {
            (Some(index), Some(word)) => {
                let mut observation = aliased_observation(key, value, true);
                observation.parsed_numeric_value = Some(f64::from(word));
                by_index.entry(index).or_default().push(observation);
                rendered_by_index
                    .entry(index)
                    .or_default()
                    .push((word, bounded_value_representation(value)));
            }
            (Some(index), None) => {
                by_index
                    .entry(index)
                    .or_default()
                    .push(aliased_observation(key, value, false));
                push_bounded_typed_string(
                    &mut out.malformed,
                    format!(
                        "{key}={} invalid_32_bit_word",
                        bounded_value_representation(value)
                    ),
                );
            }
            _ => push_bounded_typed_string(
                &mut out.malformed,
                format!(
                    "{key}={} invalid_word_index",
                    bounded_value_representation(value)
                ),
            ),
        }
    }
    if by_index.len() > MAX_EXTENDED_ADMINISTRATIVE_GROUP_WORDS {
        push_bounded_typed_string(
            &mut out.malformed,
            "extended_administrative_group_population_exceeds_retention_bound".into(),
        );
    }
    for (index, observations) in by_index
        .iter()
        .take(MAX_EXTENDED_ADMINISTRATIVE_GROUP_WORDS)
    {
        let valid_values: BTreeSet<u32> = rendered_by_index
            .get(index)
            .map(|values| values.iter().map(|(value, _)| *value).collect())
            .unwrap_or_default();
        let has_malformed = observations.iter().any(|observation| !observation.valid);
        if valid_values.len() > 1 || (valid_values.len() == 1 && has_malformed) {
            out.conflicts
                .push(ExtendedAdministrativeGroupConflictEvidence {
                    word_index: *index,
                    observations: observations
                        .iter()
                        .take(MAX_TYPED_EVIDENCE_ITEMS_PER_FIELD)
                        .cloned()
                        .collect(),
                });
        } else if valid_values.len() == 1 {
            let (value, raw) = rendered_by_index
                .get(index)
                .and_then(|values| values.first())
                .expect("valid value exists")
                .clone();
            out.words.push(ExtendedAdministrativeGroupWordEvidence {
                word_index: *index,
                value,
                source_representation: Some(raw),
            });
        } else {
            out.conflicts
                .push(ExtendedAdministrativeGroupConflictEvidence {
                    word_index: *index,
                    observations: observations
                        .iter()
                        .take(MAX_TYPED_EVIDENCE_ITEMS_PER_FIELD)
                        .cloned()
                        .collect(),
                });
        }
    }
    if let Some(max_index) = by_index.keys().next_back().copied() {
        let scan_end = max_index.min(4095);
        for index in 0..=scan_end {
            if !by_index.contains_key(&index)
                && out.missing_indices.len() < MAX_EXTENDED_ADMINISTRATIVE_GROUP_WORDS
            {
                out.missing_indices.push(index);
            }
        }
    }
    out.coverage = Some(
        if !out.conflicts.is_empty() || !out.malformed.is_empty() {
            "conflicting_or_malformed_indexed_population"
        } else if !out.missing_indices.is_empty() {
            "sparse_indexed_population_source_extent_unavailable"
        } else {
            "contiguous_indexed_population_source_extent_unavailable"
        }
        .into(),
    );
    out
}

fn bounded_u64_field(
    item: &Value,
    key: &str,
    maximum: u64,
    diagnostics: &mut Vec<String>,
    label: &str,
) -> Option<u64> {
    let Some(_) = item.get(key) else {
        return None;
    };
    let Some(value) = u64_field(item, key) else {
        push_diag(
            diagnostics,
            format!("isis TE {label} is negative or malformed"),
        );
        return None;
    };
    if value > maximum {
        push_diag(
            diagnostics,
            format!("isis TE {label} exceeds the source/protocol numeric bound"),
        );
        return None;
    }
    Some(value)
}

fn bounded_delay_microseconds(
    value: &Value,
    label: &str,
    diagnostics: &mut Vec<String>,
    invalid_fields: &mut Vec<String>,
) -> Option<u64> {
    let parsed = match value {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text.parse::<u64>().ok(),
        _ => None,
    };
    match parsed {
        Some(microseconds) if microseconds <= 0x00ff_ffff => Some(microseconds),
        _ => {
            push_bounded_typed_string(
                invalid_fields,
                format!(
                    "{label}={} invalid_24_bit_delay_microseconds",
                    bounded_value_representation(value)
                ),
            );
            push_diag(
                diagnostics,
                format!("isis TE {label} is malformed or exceeds the 24-bit delay encoding"),
            );
            None
        }
    }
}

fn anomaly_state(
    object: &Map<String, Value>,
    key: &str,
    label: &str,
    diagnostics: &mut Vec<String>,
    invalid_fields: &mut Vec<String>,
) -> Option<bool> {
    let value = object.get(key)?;
    match value.as_str() {
        Some("Normal") => Some(false),
        Some("Anomalous") => Some(true),
        _ => {
            push_bounded_typed_string(
                invalid_fields,
                format!(
                    "{label}.{key}={} unknown_anomaly_state",
                    bounded_value_representation(value)
                ),
            );
            push_diag(
                diagnostics,
                format!("isis TE {label} anomaly state is unknown or malformed"),
            );
            None
        }
    }
}

fn parse_isis_traffic_engineering(
    item: &Value,
    diagnostics: &mut Vec<String>,
) -> Option<IgpTrafficEngineeringEvidence> {
    let mut te = IgpTrafficEngineeringEvidence {
        directionality: "advertised_link_direction".into(),
        ..Default::default()
    };
    // The pinned FRR TE implementation emits the TE metric sub-TLV as a
    // 24-bit value. Do not substitute it for the ordinary IGP metric and do
    // not accept an out-of-range rendering as a valid TE cost.
    te.metric = bounded_u64_field(item, "teMetric", 0x00ff_ffff, diagnostics, "metric");
    (
        te.administrative_group,
        te.administrative_group_alias_state,
        te.administrative_group_alias_observations,
    ) = aliased_u32_string(
        item,
        &["admGroup", "adminGroup"],
        diagnostics,
        "administrative group",
    );
    let groups = parse_extended_administrative_groups(obj(item, "extendedAdminGroup"));
    te.extended_administrative_group_words = groups.words;
    te.extended_administrative_group_missing_indices = groups.missing_indices;
    te.extended_administrative_group_conflicts = groups.conflicts;
    te.extended_administrative_group_malformed = groups.malformed;
    te.extended_administrative_group_coverage = groups.coverage;
    (
        te.maximum_bandwidth_bytes_per_second,
        te.maximum_bandwidth_alias_state,
        te.maximum_bandwidth_alias_observations,
    ) = aliased_finite_nonnegative_f64(
        item,
        &["maxBandwithBytesSec", "maxBandwidthBytesSec"],
        diagnostics,
        "maximum bandwidth",
    );
    (
        te.maximum_reservable_bandwidth_bytes_per_second,
        te.maximum_reservable_bandwidth_alias_state,
        te.maximum_reservable_bandwidth_alias_observations,
    ) = aliased_finite_nonnegative_f64(
        item,
        &["maxResBandwithBytesSec", "maxResBandwidthBytesSec"],
        diagnostics,
        "maximum reservable bandwidth",
    );
    for state in [
        te.administrative_group_alias_state.as_deref(),
        te.maximum_bandwidth_alias_state.as_deref(),
        te.maximum_reservable_bandwidth_alias_state.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if matches!(state, "malformed" | "contradictory") {
            push_bounded_typed_string(
                &mut te.invalid_or_unknown_fields,
                format!("aliased_numeric_or_group_state={state}"),
            );
        }
    }
    if let Some(unreserved) =
        obj(item, "unrsvBandwithBytesSec").or_else(|| obj(item, "unrsvBandwidthBytesSec"))
    {
        let mut by_priority: BTreeMap<u8, Vec<AliasedValueObservation>> = BTreeMap::new();
        let mut invalid = Vec::new();
        for (priority_key, value) in unreserved {
            let valid_priority = if priority_key.chars().all(|c| c.is_ascii_digit()) {
                priority_key
                    .parse::<u8>()
                    .ok()
                    .filter(|priority| *priority <= 7)
            } else {
                None
            };
            let parsed = finite_nonnegative_f64(value);
            match (valid_priority, parsed) {
                (Some(priority), Some(_)) => {
                    by_priority
                        .entry(priority)
                        .or_default()
                        .push(aliased_observation(priority_key, value, true));
                }
                (Some(priority), None) => {
                    by_priority
                        .entry(priority)
                        .or_default()
                        .push(aliased_observation(priority_key, value, false));
                    invalid.push(priority_key.clone());
                }
                _ => invalid.push(priority_key.clone()),
            }
        }
        let mut values: Vec<(u8, f64)> = Vec::new();
        let mut conflicts = Vec::new();
        let mut contradictory = false;
        for (priority, observations) in by_priority {
            let valid_values: Vec<f64> = observations
                .iter()
                .filter_map(|observation| {
                    observation
                        .valid
                        .then(|| observation.parsed_numeric_value)
                        .flatten()
                })
                .collect();
            let distinct: BTreeSet<u64> =
                valid_values.iter().map(|value| value.to_bits()).collect();
            let malformed = observations.iter().any(|observation| !observation.valid);
            if distinct.len() == 1 && !malformed {
                values.push((priority, valid_values[0]));
            } else {
                contradictory = true;
                conflicts.push(UnreservedBandwidthPriorityConflictEvidence {
                    priority,
                    observations: observations
                        .into_iter()
                        .take(MAX_TYPED_EVIDENCE_ITEMS_PER_FIELD)
                        .collect(),
                });
            }
        }
        te.unreserved_bandwidth_bytes_per_second_by_priority = values;
        te.unreserved_bandwidth_priority_population_complete = Some(
            invalid.is_empty()
                && conflicts.is_empty()
                && te.unreserved_bandwidth_bytes_per_second_by_priority.len() == 8,
        );
        te.invalid_unreserved_bandwidth_priorities = invalid;
        te.conflicting_unreserved_bandwidth_priorities = conflicts;
        if contradictory {
            push_bounded_typed_string(
                &mut te.invalid_or_unknown_fields,
                "unreserved_bandwidth_priorities=contradictory_duplicate_numeric_keys".into(),
            );
        }
        if te.unreserved_bandwidth_priority_population_complete == Some(false) {
            push_diag(
                diagnostics,
                "isis TE unreserved bandwidth priority population is incomplete or invalid",
            );
        }
    }
    if let Some(avg_object) = obj(item, "avgDelay") {
        if let Some(value) = avg_object.get("microSec") {
            te.average_delay_microseconds = bounded_delay_microseconds(
                value,
                "avgDelay.microSec",
                diagnostics,
                &mut te.invalid_or_unknown_fields,
            );
        }
        te.average_delay_anomalous = anomaly_state(
            avg_object,
            "delay",
            "avgDelay",
            diagnostics,
            &mut te.invalid_or_unknown_fields,
        );
    }
    if let Some(minmax_value) = obj(item, "maxMinDelay").and_then(|value| value.get("microSec")) {
        let parsed = minmax_value.as_str().and_then(|minmax| {
            let parts: Vec<&str> = minmax.split('/').map(str::trim).collect();
            if parts.len() == 2 {
                Some((parts[0], parts[1]))
            } else {
                None
            }
        });
        if let Some((minimum, maximum)) = parsed {
            let minimum = minimum.parse::<u64>().ok();
            let maximum = maximum.parse::<u64>().ok();
            match (minimum, maximum) {
                (Some(minimum), Some(maximum))
                    if minimum <= 0x00ff_ffff && maximum <= 0x00ff_ffff && minimum <= maximum =>
                {
                    te.minimum_delay_microseconds = Some(minimum);
                    te.maximum_delay_microseconds = Some(maximum);
                }
                _ => {
                    push_bounded_typed_string(
                        &mut te.invalid_or_unknown_fields,
                        format!(
                            "maxMinDelay.microSec={} invalid_or_inconsistent_24_bit_delay_range",
                            bounded_value_representation(minmax_value)
                        ),
                    );
                    push_diag(
                        diagnostics,
                        "isis TE minimum/maximum delay is malformed, out of range or inconsistent",
                    );
                }
            }
        } else {
            push_bounded_typed_string(
                &mut te.invalid_or_unknown_fields,
                format!(
                    "maxMinDelay.microSec={} malformed_minimum_maximum_encoding",
                    bounded_value_representation(minmax_value)
                ),
            );
            push_diag(diagnostics, "isis TE minimum/maximum delay is malformed");
        }
    }
    te.delay_variation_microseconds = bounded_u64_field(
        item,
        "delayVariationMicroSec",
        0x00ff_ffff,
        diagnostics,
        "delay variation",
    );
    if let Some(loss) = obj(item, "linkPacketLoss") {
        if let Some(value) = loss.get("percentage") {
            match finite_nonnegative_f64(value) {
                Some(percentage) if percentage <= 100.0 => {
                    te.link_packet_loss_percentage = Some(percentage);
                }
                _ => {
                    push_bounded_typed_string(
                        &mut te.invalid_or_unknown_fields,
                        format!(
                            "linkPacketLoss.percentage={} invalid_percentage",
                            bounded_value_representation(value)
                        ),
                    );
                    push_diag(
                        diagnostics,
                        "isis TE packet loss percentage is negative, non-finite, malformed or above 100%",
                    );
                }
            }
        }
        te.link_packet_loss_anomalous = anomaly_state(
            loss,
            "loss",
            "linkPacketLoss",
            diagnostics,
            &mut te.invalid_or_unknown_fields,
        );
    }
    (!te.is_empty()).then_some(te)
}

fn unknown_flag_strings<'a, I>(keys: I) -> Vec<String>
where
    I: IntoIterator<Item = (&'a String, &'a Value)>,
{
    keys.into_iter()
        .take(MAX_TYPED_EVIDENCE_ITEMS_PER_FIELD)
        .map(|(key, value)| {
            bounded_typed_text(&format!("{key}={}", bounded_value_representation(value)))
        })
        .collect()
}

fn known_bool_flag(item: &Value, key: &str, malformed: &mut Vec<String>) -> Option<bool> {
    match item.get(key) {
        None => None,
        Some(Value::Bool(value)) => Some(*value),
        Some(value) => {
            push_bounded_typed_string(
                malformed,
                format!(
                    "{key}={} expected_boolean",
                    bounded_value_representation(value)
                ),
            );
            None
        }
    }
}

fn sid_flags_adjacency(item: &Value) -> SrSidFlags {
    const KNOWN: &[&str] = &["flagF", "flagB", "flagV", "flagL", "flagS", "flagP"];
    let unknown_flags = item
        .as_object()
        .map(|object| {
            unknown_flag_strings(
                object
                    .iter()
                    .filter(|(key, _)| key.starts_with("flag") && !KNOWN.contains(&key.as_str())),
            )
        })
        .unwrap_or_default();
    let mut malformed_known_flags = Vec::new();
    let flags = SrSidFlags {
        address_family_ipv6: known_bool_flag(item, "flagF", &mut malformed_known_flags),
        backup: known_bool_flag(item, "flagB", &mut malformed_known_flags),
        value: known_bool_flag(item, "flagV", &mut malformed_known_flags),
        local: known_bool_flag(item, "flagL", &mut malformed_known_flags),
        set: known_bool_flag(item, "flagS", &mut malformed_known_flags),
        persistent: known_bool_flag(item, "flagP", &mut malformed_known_flags),
        unknown_flags,
        malformed_known_flags,
        ..Default::default()
    };
    flags
}

fn sid_flags_prefix(flags: Option<&Map<String, Value>>) -> SrSidFlags {
    const KNOWN: &[&str] = &[
        "readvertised",
        "node",
        "noPHP",
        "explicitNull",
        "value",
        "local",
    ];
    let unknown_flags = flags
        .map(|flags| {
            unknown_flag_strings(
                flags
                    .iter()
                    .filter(|(key, _)| !KNOWN.contains(&key.as_str())),
            )
        })
        .unwrap_or_default();
    let mut malformed_known_flags = Vec::new();
    let mut boolean = |key: &str| {
        flags.and_then(|flags| match flags.get(key) {
            None => None,
            Some(Value::Bool(value)) => Some(*value),
            Some(value) => {
                push_bounded_typed_string(
                    &mut malformed_known_flags,
                    format!(
                        "{key}={} expected_boolean",
                        bounded_value_representation(value)
                    ),
                );
                None
            }
        })
    };
    SrSidFlags {
        readvertised: boolean("readvertised"),
        node: boolean("node"),
        no_php: boolean("noPHP"),
        explicit_null: boolean("explicitNull"),
        value: boolean("value"),
        local: boolean("local"),
        unknown_flags,
        malformed_known_flags,
        ..Default::default()
    }
}

fn valid_sid_value(value: u64, semantics: &str) -> bool {
    match semantics {
        "mpls_label" => value <= MAX_MPLS_LABEL,
        // The index is not itself an installed label and is not pre-scoped to
        // the Prefix-SID SRGB mechanism. Bound only the source numeric
        // representation; label-block applicability is a separate resolution problem.
        "index_resolution_scope_unestablished" => value <= 0xffff_ffff,
        _ => true,
    }
}

/// RFC 8667 Section 2.1.1.1 permits only V/L=0/0 (four-octet index) and
/// V/L=1/1 (three-octet local label). The other combinations are invalid.
/// Keep invalid advertisements as evidence but never make them resolution-eligible.
fn reconcile_vl_flags(flags: &SrSidFlags) -> (&'static str, &'static str) {
    if !flags.malformed_known_flags.is_empty() {
        return (
            "flags_uninterpretable",
            "not_resolution_eligible_malformed_known_flags",
        );
    }
    if !flags.unknown_flags.is_empty() {
        return (
            "flags_partially_unknown",
            "not_resolution_eligible_unknown_flags",
        );
    }
    match (flags.value, flags.local) {
        (Some(false), Some(false)) => (
            "consistent_index_form",
            "eligible_for_later_resolution_advertisement_only",
        ),
        (Some(true), Some(true)) => (
            "consistent_local_label_form",
            "eligible_for_later_resolution_advertisement_only",
        ),
        (Some(_), Some(_)) => (
            "protocol_invalid_v_l_combination",
            "not_resolution_eligible_protocol_invalid_flags",
        ),
        _ => (
            "flags_unavailable_or_incomplete",
            "not_resolution_eligible_flags_unavailable_or_incomplete",
        ),
    }
}

fn reconcile_prefix_representation(
    representation: &str,
    flags: &SrSidFlags,
    algorithm: Option<u8>,
    algorithm_raw: Option<u64>,
) -> (&'static str, &'static str) {
    let (_, flag_eligibility) = reconcile_vl_flags(flags);
    if representation == "contradictory_label_and_index" {
        return (
            "contradictory_label_and_index_representation",
            "not_resolution_eligible_contradictory_representation",
        );
    }
    if algorithm.is_none() || algorithm_raw.is_some() {
        return (
            "algorithm_unavailable_or_invalid",
            "not_resolution_eligible_algorithm_unavailable_or_invalid",
        );
    }
    if flag_eligibility != "eligible_for_later_resolution_advertisement_only" {
        return (
            match reconcile_vl_flags(flags).0 {
                "flags_uninterpretable" => "flags_uninterpretable",
                "flags_partially_unknown" => "flags_partially_unknown",
                "protocol_invalid_v_l_combination" => "protocol_invalid_v_l_combination",
                _ => "flags_unavailable_or_incomplete",
            },
            flag_eligibility,
        );
    }
    let representation_matches = match (representation, flags.value, flags.local) {
        ("mpls_label", Some(true), Some(true)) => true,
        ("index_resolution_scope_unestablished", Some(false), Some(false)) => true,
        _ => false,
    };
    if representation_matches {
        (
            "representation_consistent_with_flags",
            "eligible_for_later_resolution_advertisement_only",
        )
    } else {
        (
            "representation_contradicts_flags",
            "not_resolution_eligible_representation_flag_contradiction",
        )
    }
}

fn parse_adjacency_sids(
    item: &Value,
    key: &str,
    topology_id: Option<String>,
    omissions: &mut usize,
    diagnostics: &mut Vec<String>,
) -> Vec<SrAdjacencySidEvidence> {
    let Some(items) = arr(item, key) else {
        if item.get(key).is_some() {
            *omissions = omissions.saturating_add(1);
            push_diag(diagnostics, format!("isis {key} population is malformed"));
        }
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut omitted_for_bound = 0usize;
    for sid in items {
        if out.len() >= MAX_TYPED_ADJACENCY_SIDS_PER_RELATIONSHIP {
            omitted_for_bound += 1;
            continue;
        }
        let Some(value) = u64_field(sid, "sid") else {
            *omissions = omissions.saturating_add(1);
            push_diag(
                diagnostics,
                format!("isis {key} entry lacks a valid sid value"),
            );
            continue;
        };
        let flags = sid_flags_adjacency(sid);
        let semantics = match flags.value {
            Some(true) => "mpls_label",
            Some(false) => "index_resolution_scope_unestablished",
            None => "unknown_flag_dependent",
        };
        let (representation_flag_consistency, resolution_eligibility) = reconcile_vl_flags(&flags);
        if !valid_sid_value(value, semantics) {
            *omissions = omissions.saturating_add(1);
            push_diag(
                diagnostics,
                format!("isis {key} sid value exceeds the applicable numeric bound"),
            );
            continue;
        }
        out.push(SrAdjacencySidEvidence {
            sid: value,
            sid_semantics: semantics.into(),
            representation_flag_consistency: representation_flag_consistency.into(),
            resolution_eligibility: resolution_eligibility.into(),
            weight: u64_field(sid, "weight"),
            neighbor_system_id: s(sid, "neighborID").or_else(|| s(sid, "neighborId")),
            flags,
            advertisement_scope: "igp_advertisement".into(),
            topology_id: topology_id.clone(),
        });
    }
    if omitted_for_bound > 0 {
        *omissions = omissions.saturating_add(omitted_for_bound);
        push_diag(
            diagnostics,
            format!("isis {key} population exceeded the per-relationship retention bound"),
        );
    }
    out
}

fn parse_link_segment_routing(
    item: &Value,
    topology_id: Option<String>,
    omissions: &mut usize,
    diagnostics: &mut Vec<String>,
) -> Option<IgpSegmentRoutingEvidence> {
    let adjacency_sids =
        parse_adjacency_sids(item, "adjSid", topology_id.clone(), omissions, diagnostics);
    let lan_adjacency_sids =
        parse_adjacency_sids(item, "lanAdjSid", topology_id, omissions, diagnostics);
    if adjacency_sids.is_empty() && lan_adjacency_sids.is_empty() {
        return None;
    }
    Some(IgpSegmentRoutingEvidence {
        evidence_boundary:
            "igp_advertised_sid_only_not_configured_accepted_resolved_label_lfib_or_forwarding"
                .into(),
        adjacency_sids,
        lan_adjacency_sids,
        ..Default::default()
    })
}

fn parse_prefix_segment_routing(
    item: &Value,
    topology_id: Option<String>,
    omissions: &mut usize,
    diagnostics: &mut Vec<String>,
) -> Option<IgpSegmentRoutingEvidence> {
    let Some(items) = obj(item, "subtlvs")
        .and_then(|subtlvs| subtlvs.get("sr"))
        .and_then(Value::as_array)
    else {
        return None;
    };
    let mut prefix_sids = Vec::new();
    let mut omitted_for_bound = 0usize;
    for sid in items {
        if prefix_sids.len() >= MAX_TYPED_PREFIX_SIDS_PER_PREFIX {
            omitted_for_bound += 1;
            continue;
        }
        let label = u64_field(sid, "label");
        let index = u64_field(sid, "index");
        let (value, semantics, conflicting_alternate_value) = match (label, index) {
            (Some(label), None) => (label, "mpls_label", None),
            (None, Some(index)) => (index, "index_resolution_scope_unestablished", None),
            (Some(label), Some(index)) => {
                push_diag(
                    diagnostics,
                    "isis Prefix-SID carries contradictory label and index forms",
                );
                (label, "contradictory_label_and_index", Some(index))
            }
            (None, None) => {
                *omissions = omissions.saturating_add(1);
                push_diag(
                    diagnostics,
                    "isis Prefix-SID lacks both label and index value",
                );
                continue;
            }
        };
        if !valid_sid_value(value, semantics) {
            *omissions = omissions.saturating_add(1);
            push_diag(
                diagnostics,
                "isis Prefix-SID value exceeds the applicable numeric bound",
            );
            continue;
        }
        let algorithm_raw = u64_field(sid, "alg");
        let algorithm = algorithm_raw.and_then(|value| u8::try_from(value).ok());
        let invalid_algorithm_raw = algorithm_raw.filter(|value| u8::try_from(*value).is_err());
        let flags = sid_flags_prefix(obj(sid, "flags"));
        let (representation_flag_consistency, resolution_eligibility) =
            reconcile_prefix_representation(semantics, &flags, algorithm, invalid_algorithm_raw);
        prefix_sids.push(SrPrefixSidEvidence {
            value,
            sid_semantics: semantics.into(),
            algorithm,
            algorithm_raw: invalid_algorithm_raw,
            conflicting_alternate_value,
            representation_flag_consistency: representation_flag_consistency.into(),
            resolution_eligibility: resolution_eligibility.into(),
            flags,
            advertisement_scope: "igp_advertisement".into(),
            topology_id: topology_id.clone(),
        });
    }
    if omitted_for_bound > 0 {
        *omissions = omissions.saturating_add(omitted_for_bound);
        push_diag(
            diagnostics,
            "isis Prefix-SID population exceeded the per-prefix retention bound",
        );
    }
    if prefix_sids.is_empty() {
        return None;
    }
    Some(IgpSegmentRoutingEvidence {
        evidence_boundary:
            "igp_advertised_sid_only_not_configured_accepted_resolved_label_lfib_or_forwarding"
                .into(),
        prefix_sids,
        ..Default::default()
    })
}

fn parse_sr_block(
    record: &Value,
    key: &str,
    diagnostics: &mut Vec<String>,
) -> Option<SrBlockEvidence> {
    let block_value = record.get(key)?;
    let Some(block) = block_value.as_object() else {
        push_diag(diagnostics, format!("isis {key} range is malformed"));
        return None;
    };
    let base = block.get("globalBlockBase").and_then(Value::as_u64);
    let range = block.get("globalBlockRange").and_then(Value::as_u64);
    let (Some(base), Some(range)) = (base, range) else {
        push_diag(diagnostics, format!("isis {key} range is malformed"));
        return None;
    };
    let end_inclusive = base
        .checked_add(range)
        .and_then(|end_exclusive| end_exclusive.checked_sub(1));
    if range == 0 || end_inclusive.is_none() {
        push_diag(
            diagnostics,
            format!("isis {key} range is zero-length or overflows"),
        );
        return None;
    }
    if end_inclusive.is_some_and(|end| end > MAX_MPLS_LABEL) {
        push_diag(
            diagnostics,
            format!("isis {key} range overflows or exceeds the MPLS label space"),
        );
        return None;
    }
    if base < MIN_UNRESERVED_MPLS_LABEL {
        push_diag(
            diagnostics,
            format!("isis {key} base uses a reserved MPLS label allocation"),
        );
        return None;
    }
    Some(SrBlockEvidence {
        base,
        range,
        end_inclusive,
        ipv4_capable: block.get("ipv4").and_then(Value::as_bool),
        ipv6_capable: block.get("ipv6").and_then(Value::as_bool),
    })
}

fn parse_node_segment_routing(
    record: &Value,
    omissions: &mut usize,
    diagnostics: &mut Vec<String>,
) -> Option<IgpSegmentRoutingEvidence> {
    let srgb = parse_sr_block(record, "segmentRoutingGb", diagnostics);
    let mut srlb = parse_sr_block(record, "segmentRoutingLb", diagnostics);
    if let Some(block) = srlb.as_mut() {
        // FRR reuses the generic block rendering for the local block. The
        // address-family capability bits are not implied for SRLB semantics.
        block.ipv4_capable = None;
        block.ipv6_capable = None;
    }
    let (algorithms, algorithm_population_coverage) = match record.get("segmentRoutingAlgorithm") {
        None => (
            Vec::new(),
            Some(SR_ALGORITHM_POPULATION_RENDERER_OMITTED_UNKNOWN.into()),
        ),
        Some(Value::Object(rendered_algorithms)) => {
            let mut omitted = 0usize;
            let mut malformed = 0usize;
            let mut values: Vec<SrAlgorithmEvidence> = Vec::new();
            for (algorithm, label) in rendered_algorithms {
                if values.len() >= MAX_TYPED_SR_ALGORITHMS_PER_NODE {
                    omitted += 1;
                    continue;
                }
                let parsed_algorithm = algorithm.parse::<u8>().ok();
                match (parsed_algorithm, label.as_str()) {
                    (Some(algorithm), Some(label)) => values.push(SrAlgorithmEvidence {
                        algorithm,
                        source_label: label.to_owned(),
                    }),
                    _ => {
                        malformed += 1;
                    }
                }
            }
            if omitted > 0 || malformed > 0 {
                *omissions = omissions.saturating_add(omitted + malformed);
                push_diag(
                    diagnostics,
                    "isis SR algorithm population was malformed or exceeded the per-node retention bound",
                );
            }
            values.sort_by_key(|algorithm| algorithm.algorithm);
            values.dedup_by_key(|algorithm| algorithm.algorithm);
            let coverage = if values.is_empty() {
                if rendered_algorithms.is_empty() {
                    SR_ALGORITHM_POPULATION_EMPTY_RENDERED
                } else {
                    SR_ALGORITHM_POPULATION_NO_VALID_ENTRIES
                }
            } else if omitted > 0 || malformed > 0 || values.len() != rendered_algorithms.len() {
                SR_ALGORITHM_POPULATION_POSITIVE_PARTIAL
            } else {
                SR_ALGORITHM_POPULATION_POSITIVE_COMPLETE
            };
            (values, Some(coverage.into()))
        }
        Some(_) => {
            *omissions = omissions.saturating_add(1);
            push_diag(
                diagnostics,
                "isis SR algorithm population is not a JSON object",
            );
            (Vec::new(), Some(SR_ALGORITHM_POPULATION_MALFORMED.into()))
        }
    };
    let node_msd = u64_field(record, "msd");
    let algorithm_object_present = record.get("segmentRoutingAlgorithm").is_some();
    if srgb.is_none()
        && srlb.is_none()
        && algorithms.is_empty()
        && node_msd.is_none()
        && !algorithm_object_present
    {
        return None;
    }
    Some(IgpSegmentRoutingEvidence {
        evidence_boundary:
            "igp_advertised_sr_capability_only_not_configured_accepted_resolved_label_lfib_or_forwarding"
                .into(),
        capability_advertised: Some(true),
        srgb_population_coverage: srgb
            .as_ref()
            .map(|_| SR_BLOCK_POPULATION_SINGLE_RETAINED_ORDERING_UNKNOWN.into()),
        srlb_population_coverage: srlb
            .as_ref()
            .map(|_| SR_BLOCK_POPULATION_SINGLE_RETAINED_ORDERING_UNKNOWN.into()),
        srgb,
        srlb,
        algorithms,
        algorithm_population_coverage,
        node_msd,
        node_msd_type: node_msd.map(|_| "source_untyped_maximum_sid_depth".into()),
        ..Default::default()
    })
}

fn push_diag(out: &mut Vec<String>, diagnostic: impl Into<String>) {
    if out.len() < MAX_IGP_DIAGNOSTICS {
        out.push(diagnostic.into());
    } else if out.len() == MAX_IGP_DIAGNOSTICS {
        out.push("diagnostic_limit_reached".into());
    }
}

fn json_depth_exceeds(input: &str, max_depth: usize) -> Result<bool> {
    let mut depth = 0usize;
    let mut deepest = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for byte in input.as_bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match *byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                deepest = deepest.max(depth);
                if deepest > max_depth {
                    return Ok(true);
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(false)
}

fn valid_canonical_prefix(prefix: &str) -> bool {
    prefix
        .parse::<ipnet::IpNet>()
        .is_ok_and(|network| network.addr() == network.network())
}

fn valid_canonical_prefix_for_family(prefix: &str, address_family: &str) -> bool {
    match (prefix.parse::<ipnet::IpNet>(), address_family) {
        (Ok(ipnet::IpNet::V4(network)), "ipv4-unicast") => network.addr() == network.network(),
        (Ok(ipnet::IpNet::V6(network)), "ipv6-unicast") => network.addr() == network.network(),
        _ => false,
    }
}

fn split_ipv6_zone(address: &str) -> (&str, Option<&str>) {
    match address.split_once('%') {
        Some((address, zone)) if !zone.is_empty() => (address, Some(zone)),
        _ => (address, None),
    }
}

fn valid_ipv6_link_local(address: &str) -> bool {
    let (address, zone) = split_ipv6_zone(address);
    if address.split_once('%').is_some() && zone.is_none() {
        return false;
    }
    let Ok(parsed) = address.parse::<Ipv6Addr>() else {
        return false;
    };
    let link_local = parsed.segments()[0] & 0xffc0 == 0xfe80;
    // A zone is valid source evidence when present. When absent, the interface
    // name/index evidence is retained separately by the typed adjacency record.
    link_local
        && zone.is_none_or(|zone| {
            zone.len() <= 128 && !zone.chars().any(|c| c.is_control() || c == '%')
        })
}

fn ipv6_link_local_identity_overlap(local: &str, remote: &str) -> bool {
    let (local_address, local_zone) = split_ipv6_zone(local);
    let (remote_address, remote_zone) = split_ipv6_zone(remote);
    local_address == remote_address
        && match (local_zone, remote_zone) {
            (Some(local), Some(remote)) => local == remote,
            // If either side omits its zone, sameness cannot be ruled out; retain
            // the adjacency as unresolved rather than positive evidence.
            _ => true,
        }
}

fn numberish(value: &Value, key: &str) -> Option<u64> {
    match value.get(key)? {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text
            .strip_prefix("0x")
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            .or_else(|| text.parse::<u64>().ok()),
        _ => None,
    }
}

fn ospf_sequence_number(value: &Value, key: &str) -> Option<u64> {
    match value.get(key)? {
        Value::Number(number) => number.as_u64(),
        // FRR renders OSPF sequence numbers as hexadecimal strings without a
        // 0x prefix (`snprintf(..., "%x", ...)` in ospfd/ospf_vty.c). Decimal
        // fallback would misinterpret the pinned source representation.
        Value::String(text) => u64::from_str_radix(text.trim_start_matches("0x"), 16).ok(),
        _ => None,
    }
}

fn valid_dotted_quads(value: &str) -> bool {
    value.parse::<Ipv4Addr>().is_ok()
}

fn string_or_number_field(value: &Value, key: &str) -> Option<String> {
    match value.get(key)? {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Number(number) => number.as_u64().map(|value| value.to_string()),
        _ => None,
    }
}

/// Canonical 32-bit OSPFv3 Interface ID. FRR may render the same numeric ID
/// either as a JSON number/decimal string or as a dotted 32-bit representation;
/// topology identity uses the decimal canonical form while the raw rendering is
/// retained separately as source evidence.
pub(crate) fn canonical_ospfv3_interface_id(value: &str) -> Option<String> {
    if value.chars().all(|c| c.is_ascii_digit()) {
        return value.parse::<u32>().ok().map(|value| value.to_string());
    }
    value
        .parse::<Ipv4Addr>()
        .ok()
        .map(|address| u32::from(address).to_string())
}

fn canonical_ospfv3_interface_field(value: &Value, key: &str) -> Option<(String, String)> {
    let raw = string_or_number_field(value, key)?;
    canonical_ospfv3_interface_id(&raw).map(|canonical| (raw, canonical))
}

fn reconcile_protocol_instance(
    context: &IgpCaptureContext,
    source: Option<String>,
    unresolved: &mut bool,
) -> Option<String> {
    match (context.protocol_instance.clone(), source) {
        (Some(contextual), Some(observed)) if contextual != observed => {
            *unresolved = true;
            None
        }
        (Some(contextual), _) => Some(contextual),
        (None, observed) => observed,
    }
}

fn parse_isis_lsp_identity(
    identity: &str,
) -> (Option<String>, Option<String>, Option<String>, bool) {
    let Some((before_fragment, fragment)) = identity.split_once('-') else {
        return (None, None, None, false);
    };
    let components: Vec<&str> = before_fragment.split('.').collect();
    if components.len() == 4
        && components[..3]
            .iter()
            .all(|part| part.len() == 4 && part.chars().all(|c| c.is_ascii_hexdigit()))
        && components[3].len() == 2
        && components[3].chars().all(|c| c.is_ascii_hexdigit())
        && fragment.len() == 2
        && fragment.chars().all(|c| c.is_ascii_hexdigit())
    {
        (
            Some(components[..3].join(".")),
            Some(components[3].to_owned()),
            Some(fragment.to_owned()),
            true,
        )
    } else {
        (None, None, None, false)
    }
}

fn structured_identity_key<T: Serialize>(identity: &T) -> String {
    // The LLDP/native-normalizer convention is a serialized structured array:
    // JSON quoting and nulls keep opaque delimiters and absent values distinct.
    serde_json::to_string(identity).expect("structured IGP identity serializes")
}

fn adjacency_identity_key(entry: &IgpAdjacencyEvidence) -> String {
    structured_identity_key(&(
        &entry.canonical_device,
        &entry.identity_scope,
        &entry.network_namespace,
        &entry.network_instance,
        &entry.protocol_instance,
        entry.protocol,
        entry
            .ospf
            .as_ref()
            .and_then(|details| details.area_id.as_deref()),
        entry.isis.as_ref().and_then(|details| details.level),
        entry
            .isis
            .as_ref()
            .and_then(|details| details.isis_area_tag.as_deref()),
        &entry.local_interface_name,
        entry
            .isis
            .as_ref()
            .and_then(|details| details.circuit_identity.as_deref()),
        &entry.remote_adjacency_identity,
        &entry.remote_identity_kind,
        &entry.provenance.command,
    ))
}

fn lsdb_identity_key(entry: &LinkStateEvidence) -> String {
    structured_identity_key(&(
        (
            &entry.canonical_device,
            &entry.identity_scope,
            &entry.network_namespace,
            &entry.network_instance,
            &entry.protocol_instance,
            entry.protocol,
            &entry.isis_area_tag,
            &entry.area,
            entry.level,
        ),
        (
            &entry.flooding_scope,
            &entry.ospfv3_instance_id,
            &entry.address_family,
            &entry.link_scoped_interface,
            &entry.lsa_type,
            &entry.lsa_lsp_identity,
            &entry.advertising_router_or_system,
            &entry.advertising_identity_kind,
        ),
        (
            &entry.topology_id,
            &entry.topology_id_numeric,
            &entry.provenance.command,
        ),
    ))
}

fn adjacency_has_explicitly_unresolved_identity(entry: &IgpAdjacencyEvidence) -> bool {
    entry.identity_conflict
        || entry.missing_or_invalid_fields.iter().any(|field| {
            field.contains("contradictory")
                || field.starts_with("invalid_")
                || field == "ospfv3_interface_identity_contradictory"
        })
}

fn adjacency_identity_completeness(entry: &IgpAdjacencyEvidence) -> IgpIdentityCompleteness {
    if adjacency_has_explicitly_unresolved_identity(entry) {
        return IgpIdentityCompleteness::RecordDecoded;
    }
    let remote_missing =
        entry.remote_adjacency_identity.is_empty() || entry.remote_adjacency_identity == "noNbrId";
    if remote_missing || entry.local_interface_name.is_none() {
        return IgpIdentityCompleteness::RecordDecoded;
    }
    let protocol_scope_missing = match entry.protocol {
        IgpProtocol::Ospfv2 | IgpProtocol::Ospfv3 => entry
            .ospf
            .as_ref()
            .and_then(|details| details.area_id.as_deref())
            .is_none(),
        IgpProtocol::Isis => entry
            .isis
            .as_ref()
            .and_then(|details| details.level)
            .is_none(),
    };
    if entry.canonical_device.is_none()
        || entry.network_instance.is_none()
        || entry.protocol_instance.is_none()
        || protocol_scope_missing
    {
        return IgpIdentityCompleteness::ProtocolIdentityPartiallyEstablished;
    }
    let remote_is_topology_identity = match entry.protocol {
        IgpProtocol::Ospfv2 | IgpProtocol::Ospfv3 => {
            entry.remote_identity_kind == "ospf_neighbor_router_id"
                && valid_dotted_quads(&entry.remote_adjacency_identity)
        }
        IgpProtocol::Isis => entry
            .isis
            .as_ref()
            .and_then(|details| details.neighbor_system_id.as_deref())
            .is_some(),
    };
    if remote_is_topology_identity {
        IgpIdentityCompleteness::TopologyEligible
    } else {
        IgpIdentityCompleteness::CompleteScopedSemanticIdentity
    }
}

fn lsdb_identity_completeness(entry: &LinkStateEvidence) -> IgpIdentityCompleteness {
    if entry.lsa_lsp_identity.is_empty() || entry.advertising_router_or_system.is_empty() {
        return IgpIdentityCompleteness::RecordDecoded;
    }
    let flooding_scope_missing = match entry.protocol {
        IgpProtocol::Ospfv2 | IgpProtocol::Ospfv3 => {
            entry.area.is_none() && entry.flooding_scope.as_deref() != Some("autonomous_system")
        }
        IgpProtocol::Isis => entry.level.is_none(),
    };
    if entry.canonical_device.is_none()
        || entry.network_instance.is_none()
        || entry.protocol_instance.is_none()
        || flooding_scope_missing
    {
        return IgpIdentityCompleteness::ProtocolIdentityPartiallyEstablished;
    }
    let advertiser_is_topology_identity = match entry.protocol {
        IgpProtocol::Ospfv2 | IgpProtocol::Ospfv3 => {
            entry.advertising_identity_kind.as_deref() == Some("ospf_router_id")
        }
        IgpProtocol::Isis => entry.advertising_identity_kind.as_deref() == Some("isis_system_id"),
    };
    if advertiser_is_topology_identity {
        IgpIdentityCompleteness::TopologyEligible
    } else {
        IgpIdentityCompleteness::CompleteScopedSemanticIdentity
    }
}

fn canonical_semantic_fingerprint<T: Serialize>(entry: &T) -> String {
    let mut value = serde_json::to_value(entry).expect("IGP evidence serializes");
    if let Some(object) = value.as_object_mut() {
        // Ingestion/provenance metadata is shared acquisition context, not the
        // semantic content of a duplicate protocol observation. Derived identity
        // flags likewise cannot participate in the equality input they report.
        object.remove("provenance");
        object.remove("identity_complete");
        object.remove("identity_completeness");
        object.remove("identity_conflict");
    }
    serde_json::to_string(&value).expect("canonical IGP fingerprint serializes")
}

fn dedup_group<T>(
    group: Vec<(String, T)>,
    entries: &mut Vec<T>,
    exact: &mut usize,
    conflicting: &mut usize,
) where
    T: HasIdentityConflict,
{
    let mut distinct: Vec<(String, T)> = Vec::new();
    for (fingerprint, entry) in group {
        if distinct.iter().any(|(seen, _)| *seen == fingerprint) {
            *exact += 1;
        } else {
            distinct.push((fingerprint, entry));
        }
    }
    distinct.sort_by(|(left, _), (right, _)| left.cmp(right));
    let has_conflict = distinct.len() > 1;
    if has_conflict {
        *conflicting += 1;
    }
    for (_, mut entry) in distinct {
        if has_conflict {
            entry.set_identity_conflict();
        }
        entries.push(entry);
    }
}

trait HasIdentityConflict {
    fn set_identity_conflict(&mut self);
}

impl HasIdentityConflict for IgpAdjacencyEvidence {
    fn set_identity_conflict(&mut self) {
        self.identity_conflict = true;
    }
}

impl HasIdentityConflict for LinkStateEvidence {
    fn set_identity_conflict(&mut self) {
        self.identity_conflict = true;
    }
}

/// Deterministically order records, omit exact duplicate observations and keep
/// contradictory same-identity observations explicit. Arrival order is never
/// used as protocol identity or as a winner-selection rule.
fn dedup_adjacencies(entries: &mut Vec<IgpAdjacencyEvidence>) -> (usize, usize) {
    let mut groups: BTreeMap<String, Vec<(String, IgpAdjacencyEvidence)>> = BTreeMap::new();
    for mut entry in std::mem::take(entries) {
        entry.identity_completeness = adjacency_identity_completeness(&entry);
        entry.identity_complete = matches!(
            entry.identity_completeness,
            IgpIdentityCompleteness::CompleteScopedSemanticIdentity
                | IgpIdentityCompleteness::TopologyEligible
        );
        let fingerprint = canonical_semantic_fingerprint(&entry);
        groups
            .entry(adjacency_identity_key(&entry))
            .or_default()
            .push((fingerprint, entry));
    }
    let mut exact = 0;
    let mut conflicting = 0;
    let mut retained = Vec::new();
    for (_, group) in groups {
        dedup_group(group, &mut retained, &mut exact, &mut conflicting);
    }
    *entries = retained;
    (exact, conflicting)
}

fn enforce_extension_map_budget(
    original: Map<String, Value>,
    output: &mut Map<String, Value>,
    record_fields: &mut usize,
    record_bytes: &mut usize,
    capture_extension_bytes: &mut usize,
    accounting: &mut IgpResourceAccounting,
) {
    for (key, value) in original {
        let bytes = key.len().saturating_add(value.to_string().len());
        let retain = *record_fields < MAX_EXTENSION_FIELDS_PER_RECORD
            && record_bytes.saturating_add(bytes) <= MAX_EXTENSION_BYTES_PER_RECORD
            && capture_extension_bytes.saturating_add(bytes) <= MAX_CAPTURE_EXTENSION_BYTES;
        if retain {
            *record_fields += 1;
            *record_bytes = record_bytes.saturating_add(bytes);
            *capture_extension_bytes = capture_extension_bytes.saturating_add(bytes);
            output.insert(key, value);
        } else {
            accounting.extension_fields_omitted += 1;
            accounting.extension_bytes_omitted += bytes;
        }
    }
}

fn serialized_typed_len<T: serde::Serialize>(value: &T) -> usize {
    serde_json::to_string(value).map_or(0, |text| text.len())
}

fn truncate_typed_vec<T: serde::Serialize>(
    values: &mut Vec<T>,
    remaining_items: &mut usize,
    remaining_bytes: &mut usize,
    accounting: &mut IgpResourceAccounting,
) {
    let len = values.len();
    if len > *remaining_items {
        for value in &values[*remaining_items..] {
            accounting.typed_extension_bytes_omitted = accounting
                .typed_extension_bytes_omitted
                .saturating_add(serialized_typed_len(value));
        }
        let omitted = len - *remaining_items;
        values.truncate(*remaining_items);
        accounting.typed_extension_items_omitted += omitted;
    }
    let mut retained_len = 0usize;
    let mut retained_bytes = 0usize;
    for value in values.iter() {
        let bytes = serialized_typed_len(value);
        if retained_bytes.saturating_add(bytes) > *remaining_bytes {
            break;
        }
        retained_bytes = retained_bytes.saturating_add(bytes);
        retained_len += 1;
    }
    if retained_len < values.len() {
        for value in &values[retained_len..] {
            accounting.typed_extension_bytes_omitted = accounting
                .typed_extension_bytes_omitted
                .saturating_add(serialized_typed_len(value));
        }
        accounting.typed_extension_items_omitted += values.len() - retained_len;
        values.truncate(retained_len);
    }
    let retained = values.len();
    *remaining_items = (*remaining_items).saturating_sub(retained);
    *remaining_bytes = (*remaining_bytes).saturating_sub(retained_bytes);
    accounting.typed_extension_items_retained += retained;
    accounting.typed_extension_bytes_retained = accounting
        .typed_extension_bytes_retained
        .saturating_add(retained_bytes);
}

fn truncate_typed_vec_to_byte_budget<T: serde::Serialize>(
    values: &mut Vec<T>,
    remaining_bytes: &mut usize,
    accounting: &mut IgpResourceAccounting,
) {
    let mut item_allowance = usize::MAX;
    truncate_typed_vec(values, &mut item_allowance, remaining_bytes, accounting);
}

fn enforce_capture_content_budgets(
    entries: &mut [LinkStateEvidence],
    accounting: &mut IgpResourceAccounting,
) {
    let mut relationships_remaining = MAX_IGP_RELATIONSHIPS;
    let mut prefixes_remaining = MAX_IGP_PREFIXES;
    let mut capture_extension_bytes = 0usize;
    let mut adjacency_sids_remaining = MAX_CAPTURE_TYPED_ADJACENCY_SIDS;
    let mut prefix_sids_remaining = MAX_CAPTURE_TYPED_PREFIX_SIDS;
    let mut sr_algorithms_remaining = MAX_CAPTURE_TYPED_SR_ALGORITHMS;
    let mut te_priority_values_remaining = MAX_CAPTURE_TE_PRIORITY_VALUES;
    let mut typed_extension_bytes_remaining = MAX_CAPTURE_TYPED_EXTENSION_BYTES;
    for entry in entries {
        let rel_len = entry.advertised_relationships.len();
        if rel_len > relationships_remaining {
            accounting.relationships_omitted += rel_len - relationships_remaining;
            entry
                .advertised_relationships
                .truncate(relationships_remaining);
        }
        relationships_remaining =
            relationships_remaining.saturating_sub(entry.advertised_relationships.len());
        accounting.relationships_retained += entry.advertised_relationships.len();

        let prefix_len = entry.reachability_prefixes.len();
        if prefix_len > prefixes_remaining {
            accounting.prefixes_omitted += prefix_len - prefixes_remaining;
            entry.reachability_prefixes.truncate(prefixes_remaining);
        }
        prefixes_remaining = prefixes_remaining.saturating_sub(entry.reachability_prefixes.len());
        accounting.prefixes_retained += entry.reachability_prefixes.len();

        if let Some(segment_routing) = entry.segment_routing.as_mut() {
            truncate_typed_vec(
                &mut segment_routing.algorithms,
                &mut sr_algorithms_remaining,
                &mut typed_extension_bytes_remaining,
                accounting,
            );
        }

        // Nested relationship/prefix extensions share the same per-record and
        // capture-wide budget as top-level opaque evidence. Maps are serialized
        // in canonical key order, so truncation does not depend on input order.
        let mut record_bytes = 0usize;
        let mut record_fields = 0usize;
        let original = std::mem::take(&mut entry.extensions);
        enforce_extension_map_budget(
            original,
            &mut entry.extensions,
            &mut record_fields,
            &mut record_bytes,
            &mut capture_extension_bytes,
            accounting,
        );
        for relationship in &mut entry.advertised_relationships {
            if let Some(traffic_engineering) = relationship.traffic_engineering.as_mut() {
                truncate_typed_vec(
                    &mut traffic_engineering.unreserved_bandwidth_bytes_per_second_by_priority,
                    &mut te_priority_values_remaining,
                    &mut typed_extension_bytes_remaining,
                    accounting,
                );
                truncate_typed_vec_to_byte_budget(
                    &mut traffic_engineering.maximum_bandwidth_alias_observations,
                    &mut typed_extension_bytes_remaining,
                    accounting,
                );
                truncate_typed_vec_to_byte_budget(
                    &mut traffic_engineering.maximum_reservable_bandwidth_alias_observations,
                    &mut typed_extension_bytes_remaining,
                    accounting,
                );
                truncate_typed_vec_to_byte_budget(
                    &mut traffic_engineering.administrative_group_alias_observations,
                    &mut typed_extension_bytes_remaining,
                    accounting,
                );
                truncate_typed_vec_to_byte_budget(
                    &mut traffic_engineering.extended_administrative_group_words,
                    &mut typed_extension_bytes_remaining,
                    accounting,
                );
                truncate_typed_vec_to_byte_budget(
                    &mut traffic_engineering.extended_administrative_group_missing_indices,
                    &mut typed_extension_bytes_remaining,
                    accounting,
                );
                truncate_typed_vec_to_byte_budget(
                    &mut traffic_engineering.extended_administrative_group_conflicts,
                    &mut typed_extension_bytes_remaining,
                    accounting,
                );
                truncate_typed_vec_to_byte_budget(
                    &mut traffic_engineering.extended_administrative_group_malformed,
                    &mut typed_extension_bytes_remaining,
                    accounting,
                );
                truncate_typed_vec_to_byte_budget(
                    &mut traffic_engineering.invalid_unreserved_bandwidth_priorities,
                    &mut typed_extension_bytes_remaining,
                    accounting,
                );
                truncate_typed_vec_to_byte_budget(
                    &mut traffic_engineering.conflicting_unreserved_bandwidth_priorities,
                    &mut typed_extension_bytes_remaining,
                    accounting,
                );
                truncate_typed_vec_to_byte_budget(
                    &mut traffic_engineering.invalid_or_unknown_fields,
                    &mut typed_extension_bytes_remaining,
                    accounting,
                );
                if traffic_engineering
                    .unreserved_bandwidth_priority_population_complete
                    .is_some()
                    && traffic_engineering
                        .unreserved_bandwidth_bytes_per_second_by_priority
                        .len()
                        < 8
                {
                    traffic_engineering.unreserved_bandwidth_priority_population_complete =
                        Some(false);
                }
            }
            if let Some(segment_routing) = relationship.segment_routing.as_mut() {
                truncate_typed_vec(
                    &mut segment_routing.adjacency_sids,
                    &mut adjacency_sids_remaining,
                    &mut typed_extension_bytes_remaining,
                    accounting,
                );
                truncate_typed_vec(
                    &mut segment_routing.lan_adjacency_sids,
                    &mut adjacency_sids_remaining,
                    &mut typed_extension_bytes_remaining,
                    accounting,
                );
            }
            let original = std::mem::take(&mut relationship.extensions);
            enforce_extension_map_budget(
                original,
                &mut relationship.extensions,
                &mut record_fields,
                &mut record_bytes,
                &mut capture_extension_bytes,
                accounting,
            );
        }
        for prefix in &mut entry.reachability_prefixes {
            if let Some(segment_routing) = prefix.segment_routing.as_mut() {
                truncate_typed_vec(
                    &mut segment_routing.prefix_sids,
                    &mut prefix_sids_remaining,
                    &mut typed_extension_bytes_remaining,
                    accounting,
                );
            }
            let original = std::mem::take(&mut prefix.extensions);
            enforce_extension_map_budget(
                original,
                &mut prefix.extensions,
                &mut record_fields,
                &mut record_bytes,
                &mut capture_extension_bytes,
                accounting,
            );
        }
        accounting.extension_fields_retained += record_fields;
        accounting.extension_bytes_retained += record_bytes;
    }
}

fn dedup_lsdb(entries: &mut Vec<LinkStateEvidence>) -> (usize, usize) {
    let mut groups: BTreeMap<String, Vec<(String, LinkStateEvidence)>> = BTreeMap::new();
    for mut entry in std::mem::take(entries) {
        entry.advertised_relationships.sort_by(|left, right| {
            (
                &left.remote_identity,
                &left.relationship_type,
                left.metric,
                &left.local_interface_address,
                &left.remote_interface_address,
                &left.topology_id,
            )
                .cmp(&(
                    &right.remote_identity,
                    &right.relationship_type,
                    right.metric,
                    &right.local_interface_address,
                    &right.remote_interface_address,
                    &right.topology_id,
                ))
        });
        entry.reachability_prefixes.sort_by(|left, right| {
            (&left.prefix, left.metric, &left.topology_id).cmp(&(
                &right.prefix,
                right.metric,
                &right.topology_id,
            ))
        });
        entry.identity_completeness = lsdb_identity_completeness(&entry);
        entry.identity_complete = matches!(
            entry.identity_completeness,
            IgpIdentityCompleteness::CompleteScopedSemanticIdentity
                | IgpIdentityCompleteness::TopologyEligible
        );
        let fingerprint = canonical_semantic_fingerprint(&entry);
        groups
            .entry(lsdb_identity_key(&entry))
            .or_default()
            .push((fingerprint, entry));
    }
    let mut exact = 0;
    let mut conflicting = 0;
    let mut retained = Vec::new();
    for (_, group) in groups {
        dedup_group(group, &mut retained, &mut exact, &mut conflicting);
    }
    *entries = retained;
    (exact, conflicting)
}

fn parse_bounded_json_with_limit(input: &str, max_bytes: usize, label: &str) -> Result<Value> {
    if input.len() > max_bytes {
        bail!("{label} exceeds {max_bytes} byte bound");
    }
    if json_depth_exceeds(input, MAX_JSON_DEPTH)? {
        bail!("{label} exceeds JSON nesting depth bound");
    }
    crate::xrd_openconfig_interfaces::reject_duplicate_json_keys(input.as_bytes())
        .map_err(|error| anyhow::anyhow!("{label} contains duplicate JSON object keys: {error}"))?;
    serde_json::from_str(input).with_context(|| format!("{label} is not valid JSON"))
}

fn parse_bounded_json(input: &str) -> Result<Value> {
    parse_bounded_json_with_limit(input, MAX_IGP_INPUT_BYTES, "igp input")
}

fn vrf_root_objects<'a>(root: &'a Value, key: &str) -> Vec<(String, &'a Value)> {
    if root.get(key).is_some() {
        return vec![(
            s(root, "vrfName").unwrap_or_else(|| "__unresolved".into()),
            root,
        )];
    }
    let object = match root.as_object() {
        Some(object) => object,
        None => return Vec::new(),
    };
    object
        .iter()
        .filter_map(|(name, value)| {
            if value.get(key).is_some() {
                let embedded = s(value, "vrfName");
                let vrf = match embedded {
                    Some(embedded) if embedded != *name => "__unresolved".into(),
                    Some(embedded) => embedded,
                    None => name.clone(),
                };
                Some((vrf, value))
            } else {
                None
            }
        })
        .collect()
}

fn ospf_lsdb_vrf_roots<'a>(root: &'a Value) -> Vec<(String, &'a Value)> {
    const LSA_KEYS: [&str; 7] = [
        "routerLinkStates",
        "networkLinkStates",
        "summaryLinkStates",
        "asbrSummaryLinkStates",
        "nssaExternalLinkStates",
        "asExternalLinkStates",
        "areas",
    ];
    let has_lsa_or_identity = |value: &Value| {
        value.get("routerId").is_some()
            || value.get("vrfName").is_some()
            || LSA_KEYS.iter().any(|key| value.get(key).is_some())
    };
    if has_lsa_or_identity(root) {
        return vec![(
            s(root, "vrfName").unwrap_or_else(|| "__unresolved".into()),
            root,
        )];
    }
    let object = match root.as_object() {
        Some(object) => object,
        None => return Vec::new(),
    };
    object
        .iter()
        .filter_map(|(name, value)| {
            if value.is_object() && has_lsa_or_identity(value) {
                let embedded = s(value, "vrfName");
                let vrf = match embedded {
                    Some(embedded) if embedded != *name => "__unresolved".into(),
                    Some(embedded) => embedded,
                    None => name.clone(),
                };
                Some((vrf, value))
            } else {
                None
            }
        })
        .collect()
}

fn missing(entry: &mut IgpAdjacencyEvidence, field: &str) {
    if entry.missing_or_invalid_fields.len() < 32 {
        entry.missing_or_invalid_fields.push(field.into());
    }
}

pub fn parse_frr_ospf_neighbors(
    context: &IgpCaptureContext,
    input: &str,
) -> Result<IgpNormalization<IgpAdjacencyEvidence>> {
    let root = parse_bounded_json(input)?;
    let mut out = IgpNormalization::new(input);
    let raw_sha256 = out.input_sha256.clone();
    let shared_provenance = Arc::new(provenance(context, &raw_sha256));
    let roots = vrf_root_objects(&root, "neighbors");
    out.accounting.contexts_encountered += roots.len();
    out.accounting.contexts_accepted += roots.len().min(MAX_VRF_CONTEXTS);
    out.accounting.contexts_omitted += roots.len().saturating_sub(MAX_VRF_CONTEXTS);
    let roots = roots.into_iter().take(MAX_VRF_CONTEXTS).collect::<Vec<_>>();
    if roots.is_empty() {
        out.scope_absent_or_inactive = true;
        push_diag(
            &mut out.diagnostics,
            "ospf instance absent or not running in neighbor output",
        );
        return Ok(out);
    }
    let mut invalid_population_evidence = false;
    for (vrf, vrf_root) in roots {
        if vrf == "__unresolved" {
            invalid_population_evidence = true;
            push_diag(
                &mut out.diagnostics,
                "ospf neighbor VRF identity is absent or contradictory; retaining unresolved scope",
            );
        }
        let Some(neighbors) = obj(vrf_root, "neighbors") else {
            invalid_population_evidence = true;
            push_diag(
                &mut out.diagnostics,
                "ospf neighbor population container is missing or malformed",
            );
            continue;
        };
        for (router_id, neighbor_list) in neighbors.iter() {
            let Some(records) = neighbor_list.as_array() else {
                invalid_population_evidence = true;
                push_diag(
                    &mut out.diagnostics,
                    format!("ospf neighbor list for {router_id} is not an array"),
                );
                continue;
            };
            for record in records.iter() {
                out.accounting.records_encountered += 1;
                if !record.is_object() {
                    out.accounting.records_rejected += 1;
                    invalid_population_evidence = true;
                    push_diag(
                        &mut out.diagnostics,
                        format!("ospf neighbor record for {router_id} is not an object"),
                    );
                    continue;
                }
                if out.entries.len() >= MAX_IGP_ADJACENCIES {
                    out.input_record_limit_reached = true;
                    out.accounting.records_omitted =
                        out.accounting.records_omitted.saturating_add(1);
                    push_diag(&mut out.diagnostics, "ospf_adjacency_limit_reached");
                    continue;
                }
                if router_id != "noNbrId" && !valid_dotted_quads(router_id) {
                    out.accounting.records_rejected += 1;
                    invalid_population_evidence = true;
                    push_diag(
                        &mut out.diagnostics,
                        format!("ospf neighbor source key {router_id} is not a valid router ID"),
                    );
                    continue;
                }
                let (remote_identity, identity_kind, neighbor_router_id) = if router_id == "noNbrId"
                {
                    (
                        router_id.clone(),
                        "ospf_neighbor_source_key_without_router_id",
                        None,
                    )
                } else {
                    (
                        router_id.clone(),
                        "ospf_neighbor_router_id",
                        Some(router_id.clone()),
                    )
                };
                let neighbor_router_id_missing = neighbor_router_id.is_none();
                let mut entry = base_adjacency(
                    IgpProtocol::Ospfv2,
                    context,
                    &shared_provenance,
                    remote_identity,
                    identity_kind,
                );
                entry.network_instance = (vrf != "__unresolved").then(|| vrf.clone());
                let mut contradictory_protocol_instance = false;
                entry.protocol_instance = reconcile_protocol_instance(
                    context,
                    string_or_number_field(vrf_root, "ospfInstance"),
                    &mut contradictory_protocol_instance,
                );
                if contradictory_protocol_instance {
                    invalid_population_evidence = true;
                    push_diag(
                        &mut out.diagnostics,
                        "ospf neighbor protocol-instance identity is contradictory",
                    );
                }
                entry.remote_interface_address = s(record, "ifaceAddress");
                entry.local_interface_address = s(record, "localIfaceAddress");
                entry.local_interface_name = s(record, "ifaceName");
                entry.state = s(record, "nbrState");
                entry.convergence_state = s(record, "converged");
                let details = OspfAdjacencyDetails {
                    router_id: s(record, "routerId"),
                    neighbor_router_id,
                    area_id: s(record, "areaId").or_else(|| s(record, "area")),
                    network_type: s(record, "networkType"),
                    role: s(record, "role"),
                    priority: u64_field(record, "nbrPriority"),
                    cost: u64_field(record, "cost").or_else(|| u64_field(record, "linkCost")),
                    hello_timer_source_msec: u64_field(record, "helloTimerMsecs")
                        .or_else(|| u64_field(record, "helloTimerMsec")),
                    dead_timer_source_msec: u64_field(record, "deadTimeMsecs")
                        .or_else(|| u64_field(record, "deadTimerMsecs")),
                    dead_timer_remaining_msec: u64_field(record, "routerDeadIntervalTimerDueMsec"),
                    configured_hello_interval_msec: u64_field(record, "helloIntervalMsec")
                        .or_else(|| u64_field(record, "helloInterval")),
                    configured_dead_interval_msec: u64_field(record, "deadIntervalMsec")
                        .or_else(|| u64_field(record, "deadInterval")),
                    uptime_msec: u64_field(record, "upTimeInMsec")
                        .or_else(|| u64_field(record, "upTimeInMsecs")),
                    state_change_counter: u64_field(record, "stateChangeCounter"),
                    interface_index: None,
                    neighbor_interface_index: None,
                };
                if entry.local_interface_name.is_none() {
                    missing(&mut entry, "ifaceName");
                }
                if entry.state.is_none() {
                    missing(&mut entry, "nbrState");
                }
                if neighbor_router_id_missing {
                    missing(&mut entry, "neighborRouterId");
                }
                entry.ospf = Some(details);
                out.entries.push(entry);
            }
        }
    }
    let (exact_duplicates, conflicting_identities) = dedup_adjacencies(&mut out.entries);
    out.accounting.exact_duplicates = exact_duplicates;
    out.accounting.conflicting_identities = conflicting_identities;
    out.positive_empty_population = out.entries.is_empty() && !invalid_population_evidence;
    out.finalize_population_accounting(invalid_population_evidence);
    Ok(out)
}

/// Normalize fixed default-VRF FRR OSPFv3 detailed neighbor output.
///
/// The upstream detail JSON keys each neighbor object as
/// `<router-id>%<interface>`. The interface-qualified key is source evidence,
/// but the remote protocol vertex identity is only the router-id portion.
pub fn parse_frr_ospfv3_neighbors(
    context: &IgpCaptureContext,
    input: &str,
) -> Result<IgpNormalization<IgpAdjacencyEvidence>> {
    let root = parse_bounded_json(input)?;
    let mut out = IgpNormalization::new(input);
    let raw_sha256 = out.input_sha256.clone();
    let shared_provenance = Arc::new(provenance(context, &raw_sha256));
    let Some(neighbors) = root.as_object() else {
        push_diag(
            &mut out.diagnostics,
            "ospfv3 neighbor output is not an object",
        );
        return Ok(out);
    };
    out.accounting.contexts_encountered = 1;
    out.accounting.contexts_accepted = 1;
    let mut invalid_population_evidence = false;
    if neighbors.is_empty() {
        // The fixed command's empty object proves only that no neighbor records
        // were rendered. It does not prove that an applicable OSPFv3 instance is
        // configured, active and completely observed.
        push_diag(
            &mut out.diagnostics,
            "ospfv3 empty neighbor output does not establish active protocol scope applicability",
        );
    }
    for (source_key, record) in neighbors {
        out.accounting.records_encountered += 1;
        if out.entries.len() >= MAX_IGP_ADJACENCIES {
            out.input_record_limit_reached = true;
            out.accounting.records_omitted = out.accounting.records_omitted.saturating_add(1);
            push_diag(&mut out.diagnostics, "ospfv3_adjacency_limit_reached");
            continue;
        }
        if !record.is_object() {
            out.accounting.records_rejected += 1;
            invalid_population_evidence = true;
            push_diag(
                &mut out.diagnostics,
                format!("ospfv3 neighbor record for {source_key} is not an object"),
            );
            continue;
        }
        let Some((router_id, key_interface)) = source_key.split_once('%') else {
            out.accounting.records_rejected += 1;
            invalid_population_evidence = true;
            push_diag(
                &mut out.diagnostics,
                format!("ospfv3 neighbor source key {source_key} is not router-id%interface"),
            );
            continue;
        };
        if !valid_dotted_quads(router_id) || key_interface.is_empty() {
            out.accounting.records_rejected += 1;
            invalid_population_evidence = true;
            push_diag(
                &mut out.diagnostics,
                format!(
                    "ospfv3 neighbor source key {source_key} has invalid router or interface identity"
                ),
            );
            continue;
        }
        let mut entry = base_adjacency(
            IgpProtocol::Ospfv3,
            context,
            &shared_provenance,
            router_id.to_owned(),
            "ospf_neighbor_router_id",
        );
        if context
            .network_instance
            .as_deref()
            .is_some_and(|network_instance| network_instance != "default")
        {
            entry.network_instance = None;
            invalid_population_evidence = true;
            push_diag(
                &mut out.diagnostics,
                "ospfv3 default-instance neighbor output contradicts the caller network-instance context",
            );
        } else {
            entry.network_instance = Some("default".into());
        }
        entry.local_interface_name = s(record, "interface");
        if entry.local_interface_name.as_deref() != Some(key_interface) {
            invalid_population_evidence = true;
            missing(&mut entry, "ospfv3_interface_identity_contradictory");
            push_diag(
                &mut out.diagnostics,
                format!("ospfv3 neighbor {source_key} interface identity is contradictory"),
            );
        }
        entry.local_interface_address = s(record, "localLinkLocalAddress");
        entry.remote_interface_address = s(record, "linkLocalAddress");
        if let Some(address) = entry.local_interface_address.as_deref()
            && !valid_ipv6_link_local(address)
        {
            missing(&mut entry, "invalid_local_link_local_address");
            invalid_population_evidence = true;
            push_diag(
                &mut out.diagnostics,
                format!("ospfv3 neighbor {source_key} local address is not IPv6 link-local"),
            );
        }
        if let Some(address) = entry.remote_interface_address.as_deref()
            && !valid_ipv6_link_local(address)
        {
            missing(&mut entry, "invalid_remote_link_local_address");
            invalid_population_evidence = true;
            push_diag(
                &mut out.diagnostics,
                format!("ospfv3 neighbor {source_key} remote address is not IPv6 link-local"),
            );
        }
        if let Some(local) = entry.local_interface_address.as_deref()
            && let Some(zone) = split_ipv6_zone(local).1
            && zone != key_interface
        {
            missing(&mut entry, "ospfv3_link_local_zone_contradicts_interface");
            invalid_population_evidence = true;
            push_diag(
                &mut out.diagnostics,
                format!(
                    "ospfv3 neighbor {source_key} link-local zone contradicts interface identity"
                ),
            );
        }
        if let (Some(local), Some(remote)) = (
            entry.local_interface_address.as_deref(),
            entry.remote_interface_address.as_deref(),
        ) && ipv6_link_local_identity_overlap(local, remote)
        {
            missing(&mut entry, "ospfv3_link_local_identity_overlap");
            invalid_population_evidence = true;
            push_diag(
                &mut out.diagnostics,
                format!(
                    "ospfv3 neighbor {source_key} local and remote link-local identities overlap"
                ),
            );
        }
        entry.state = s(record, "neighborState");
        entry.convergence_state = entry.state.clone();
        if entry.local_interface_name.is_none() {
            missing(&mut entry, "interface");
        }
        if entry.remote_interface_address.is_none() {
            missing(&mut entry, "linkLocalAddress");
        }
        if entry.state.is_none() {
            missing(&mut entry, "neighborState");
        }
        entry
            .missing_or_invalid_fields
            .push("ospfv3_instance_id_not_exposed_by_source".into());
        entry.ospf = Some(OspfAdjacencyDetails {
            router_id: None,
            neighbor_router_id: Some(router_id.to_owned()),
            area_id: s(record, "area"),
            network_type: None,
            role: None,
            priority: u64_field(record, "priority"),
            cost: None,
            hello_timer_source_msec: None,
            dead_timer_source_msec: None,
            dead_timer_remaining_msec: None,
            configured_hello_interval_msec: None,
            configured_dead_interval_msec: None,
            uptime_msec: None,
            state_change_counter: u64_field(record, "stateChangeCounter"),
            interface_index: u64_field(record, "interfaceIndex"),
            neighbor_interface_index: u64_field(record, "neighborInterfaceIndex"),
        });
        out.entries.push(entry);
    }
    let (exact_duplicates, conflicting_identities) = dedup_adjacencies(&mut out.entries);
    out.accounting.exact_duplicates = exact_duplicates;
    out.accounting.conflicting_identities = conflicting_identities;
    // The fixed OSPFv3 neighbor command can establish that zero neighbor
    // records were rendered, but not that an applicable OSPFv3 instance is
    // configured, active and completely observed. Keep empty-population
    // applicability unknown rather than positive-empty coverage.
    out.positive_empty_population = false;
    out.finalize_population_accounting(invalid_population_evidence || neighbors.is_empty());
    Ok(out)
}

fn parse_isis_holdtime(record: &Value) -> Option<u64> {
    if let Some(value) = u64_field(record, "holdtime") {
        return Some(value);
    }
    let expires = s(record, "expires-in")?;
    // FRR renders HH:MM:SS in the detail path. Keep the exact string separately
    // and expose seconds only when the shape is unambiguous.
    let mut parts = expires.split(':');
    let hours = parts.next()?.parse::<u64>().ok()?;
    let minutes = parts.next()?.parse::<u64>().ok()?;
    let seconds = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() || minutes > 59 || seconds > 59 {
        return None;
    }
    Some(
        hours
            .saturating_mul(3600)
            .saturating_add(minutes * 60)
            .saturating_add(seconds),
    )
}

pub fn parse_frr_isis_neighbors(
    context: &IgpCaptureContext,
    input: &str,
) -> Result<IgpNormalization<IgpAdjacencyEvidence>> {
    let root = parse_bounded_json(input)?;
    let mut out = IgpNormalization::new(input);
    let raw_sha256 = out.input_sha256.clone();
    let shared_provenance = Arc::new(provenance(context, &raw_sha256));
    let Some(areas) = arr(&root, "areas") else {
        push_diag(
            &mut out.diagnostics,
            "isis neighbor output has no areas array",
        );
        return Ok(out);
    };
    if areas.is_empty() {
        out.scope_absent_or_inactive = true;
        push_diag(
            &mut out.diagnostics,
            "isis has no configured areas in neighbor output",
        );
        return Ok(out);
    }
    let mut invalid_population_evidence = false;
    out.accounting.contexts_encountered += areas.len();
    out.accounting.contexts_accepted += areas.len().min(MAX_VRF_CONTEXTS);
    out.accounting.contexts_omitted += areas.len().saturating_sub(MAX_VRF_CONTEXTS);
    for area in areas.iter().take(MAX_VRF_CONTEXTS) {
        if !area.is_object() {
            invalid_population_evidence = true;
            push_diag(&mut out.diagnostics, "isis area entry is not an object");
            continue;
        }
        let area_name = obj(area, "area")
            .and_then(|a| s(&Value::Object(a.clone()), "name"))
            .or_else(|| s(area, "area"));
        let Some(circuits) = arr(area, "circuits") else {
            invalid_population_evidence = true;
            push_diag(
                &mut out.diagnostics,
                "isis area circuit population is missing or malformed",
            );
            continue;
        };
        for circuit in circuits {
            out.accounting.records_encountered += 1;
            if out.entries.len() >= MAX_IGP_ADJACENCIES {
                out.input_record_limit_reached = true;
                out.accounting.records_omitted = out.accounting.records_omitted.saturating_add(1);
                push_diag(&mut out.diagnostics, "isis_adjacency_limit_reached");
                continue;
            }
            let detail_interface = obj(circuit, "interface");
            let interface_name = detail_interface
                .and_then(|iface| iface.get("name").and_then(Value::as_str))
                .map(str::to_owned)
                .or_else(|| s(circuit, "interface"));
            if !circuit.is_object() {
                out.accounting.records_rejected += 1;
                invalid_population_evidence = true;
                push_diag(&mut out.diagnostics, "isis circuit entry is not an object");
                continue;
            }
            let adjacency_identity = match s(circuit, "adj") {
                Some(identity) if !identity.is_empty() => identity,
                _ => {
                    out.accounting.records_rejected += 1;
                    invalid_population_evidence = true;
                    push_diag(&mut out.diagnostics, "isis adjacency missing adj identity");
                    continue;
                }
            };
            let mut entry = base_adjacency(
                IgpProtocol::Isis,
                context,
                &shared_provenance,
                adjacency_identity,
                "frr_isis_adjacency_label_hostname_or_system_id",
            );
            // The FRR IS-IS area tag is instance-local identity, not VRF identity.
            // Keep it separate from the network-instance axis while preserving
            // it as protocol-instance evidence when the caller did not already
            // establish a narrower instance identity.
            let mut contradictory_protocol_instance = false;
            entry.protocol_instance = reconcile_protocol_instance(
                context,
                area_name.clone().filter(|name| name != "null"),
                &mut contradictory_protocol_instance,
            );
            if contradictory_protocol_instance {
                invalid_population_evidence = true;
                push_diag(
                    &mut out.diagnostics,
                    "isis neighbor protocol-instance identity is contradictory",
                );
            }
            entry.local_interface_name = interface_name;
            let state_value = detail_interface
                .and_then(|iface| iface.get("state").and_then(Value::as_str))
                .map(str::to_owned)
                .or_else(|| s(circuit, "state"));
            entry.state = state_value;
            let level = detail_interface
                .and_then(|iface| iface.get("level").and_then(Value::as_u64))
                .or_else(|| u64_field(circuit, "level"))
                .and_then(|level| u8::try_from(level).ok());
            let mut topologies = Vec::new();
            if let Some(topos) = detail_interface
                .and_then(|iface| iface.get("topologies"))
                .and_then(Value::as_object)
            {
                for value in topos.values().take(64) {
                    if let Some(topology) = value.as_str() {
                        topologies.push(topology.to_owned());
                    }
                }
            }
            let mut protocols = Vec::new();
            if let Some(speaks) = detail_interface
                .and_then(|iface| iface.get("speaks"))
                .and_then(Value::as_str)
            {
                protocols = speaks
                    .split(',')
                    .map(|p| p.trim().to_owned())
                    .filter(|p| !p.is_empty())
                    .collect();
            }
            entry.isis = Some(IsisAdjacencyDetails {
                isis_area_tag: area_name.clone(),
                neighbor_system_id: None,
                circuit_identity: detail_interface
                    .and_then(|iface| iface.get("lan-id").and_then(Value::as_str))
                    .map(str::to_owned),
                level,
                circuit_type: detail_interface
                    .and_then(|iface| iface.get("circuit-type").and_then(Value::as_str))
                    .map(str::to_owned),
                metric: u64_field(circuit, "metric"),
                remaining_holdtime_seconds: detail_interface
                    .and_then(|iface| {
                        iface
                            .get("expires-in")
                            .map(|_| Value::Object(iface.clone()))
                    })
                    .and_then(|iface| parse_isis_holdtime(&iface))
                    .or_else(|| parse_isis_holdtime(circuit)),
                configured_holdtime_seconds: None,
                uptime_or_last_change: detail_interface
                    .and_then(|iface| iface.get("last-ago").and_then(Value::as_str))
                    .map(str::to_owned),
                topologies,
                protocols,
                snpa: detail_interface
                    .and_then(|iface| iface.get("snpa").and_then(Value::as_str))
                    .map(str::to_owned)
                    .or_else(|| s(circuit, "snpa")),
            });
            if entry.local_interface_name.is_none() {
                missing(&mut entry, "interface");
            }
            if entry.state.is_none() {
                missing(&mut entry, "state");
            }
            out.entries.push(entry);
        }
    }
    let (exact_duplicates, conflicting_identities) = dedup_adjacencies(&mut out.entries);
    out.accounting.exact_duplicates = exact_duplicates;
    out.accounting.conflicting_identities = conflicting_identities;
    out.positive_empty_population = out.entries.is_empty() && !invalid_population_evidence;
    out.finalize_population_accounting(invalid_population_evidence);
    Ok(out)
}

fn copy_extension_fields(source: &Map<String, Value>, consumed: &[&str]) -> Map<String, Value> {
    source
        .iter()
        .filter(|(key, _)| !consumed.contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

fn contiguous_ipv4_mask_len(mask: &str) -> Option<u64> {
    let bits = u32::from(mask.parse::<Ipv4Addr>().ok()?);
    let len = bits.count_ones();
    let expected = if len == 0 {
        0
    } else {
        u32::MAX.checked_shl(32 - len).unwrap_or(0)
    };
    (bits == expected).then_some(len as u64)
}

fn ipv4_prefix_from_network_mask(network: &str, mask: &str) -> Option<String> {
    contiguous_ipv4_mask_len(mask).map(|len| format!("{network}/{len}"))
}

fn parse_ospf_network_prefix(link_state_id: &str, record: &Value) -> Option<String> {
    if let Some(prefix) = s(record, "prefix")
        .or_else(|| s(record, "summaryAddress"))
        .or_else(|| s(record, "route"))
    {
        return Some(prefix);
    }
    let mask = u64_field(record, "networkMask").or_else(|| {
        s(record, "networkMask").and_then(|dotted| contiguous_ipv4_mask_len(&dotted))
    })?;
    if mask > 32 {
        return None;
    }
    let address = u32::from(link_state_id.parse::<Ipv4Addr>().ok()?);
    let network = if mask == 0 {
        0
    } else {
        address & u32::MAX.checked_shl(32 - mask as u32).unwrap_or(0)
    };
    Some(format!("{}/{}", Ipv4Addr::from(network), mask))
}

fn ospf_link_semantics(item: &Value) -> (String, Option<String>, Option<String>, Option<u64>) {
    let raw_type = s(item, "linkType").unwrap_or_else(|| "unknown".into());
    let lower = raw_type.to_ascii_lowercase();
    let canonical = if lower.contains("point-to-point") || raw_type == "pointToPoint" {
        "point_to_point"
    } else if lower.contains("virtual") || raw_type == "virtualLink" {
        "virtual_link"
    } else if lower.contains("transit") || raw_type == "transitNetwork" {
        "transit_network"
    } else if lower.contains("stub") || raw_type == "stubNetwork" {
        "stub_network"
    } else {
        "unknown"
    };
    let link_id = match canonical {
        "point_to_point" | "virtual_link" => s(item, "neighborRouterId")
            .or_else(|| s(item, "linkId"))
            .or_else(|| s(item, "linkID")),
        "transit_network" => s(item, "designatedRouterAddress")
            .or_else(|| s(item, "linkId"))
            .or_else(|| s(item, "linkID")),
        "stub_network" => s(item, "networkAddress")
            .or_else(|| s(item, "linkId"))
            .or_else(|| s(item, "linkID")),
        _ => s(item, "linkId").or_else(|| s(item, "linkID")),
    };
    let link_data = match canonical {
        "stub_network" => s(item, "networkMask").or_else(|| s(item, "linkData")),
        "point_to_point" | "virtual_link" | "transit_network" => {
            s(item, "routerInterfaceAddress").or_else(|| s(item, "linkData"))
        }
        _ => s(item, "linkData"),
    };
    let metric = u64_field(item, "tos0Metric")
        .or_else(|| u64_field(item, "metric"))
        .or_else(|| u64_field(item, "linkMetric"));
    (canonical.into(), link_id, link_data, metric)
}

fn parse_one_ospf_router_link(
    item: &Value,
    out: &mut Vec<LinkStateRelationship>,
    prefixes: &mut Vec<LinkStatePrefix>,
    diagnostics: &mut Vec<String>,
) {
    let (link_type, link_id, link_data, metric) = ospf_link_semantics(item);
    let Some(remote) = link_id.clone() else {
        push_diag(diagnostics, "ospf router link lacks typed link identity");
        return;
    };
    let identity_kind = match link_type.as_str() {
        "point_to_point" | "virtual_link" => "ospf_router_id",
        "transit_network" => "ospf_designated_router_interface_address",
        "stub_network" => "ospf_network_address",
        _ => "ospf_link_identifier_uninterpreted",
    };
    if link_type == "stub_network" {
        if let (Some(network), Some(mask)) = (link_id.as_deref(), link_data.as_deref()) {
            if let Some(prefix) = ipv4_prefix_from_network_mask(network, mask) {
                prefixes.push(LinkStatePrefix {
                    prefix,
                    metric,
                    topology_id: None,
                    topology_id_numeric: None,
                    topology_membership: None,
                    conflicting_topology_ids: Vec::new(),
                    traffic_engineering: None,
                    segment_routing: None,
                    reachability_kind: None,
                    referenced_lsa_type: None,
                    referenced_link_state_id: None,
                    referenced_advertising_router: None,
                    prefix_options: None,
                    external_metric_type: None,
                    forwarding_address: None,
                    route_tag: None,
                    flooding_scope: None,
                    external: Some(false),
                    address_family: Some("ipv4-unicast".into()),
                    extensions: Map::new(),
                });
            } else {
                push_diag(
                    diagnostics,
                    "ospf stub network has non-contiguous or invalid IPv4 mask",
                );
            }
        }
    }
    let mut extensions = item
        .as_object()
        .map(|object| {
            copy_extension_fields(
                object,
                &[
                    "linkType",
                    "linkId",
                    "linkID",
                    "linkData",
                    "neighborRouterId",
                    "designatedRouterAddress",
                    "networkAddress",
                    "networkMask",
                    "routerInterfaceAddress",
                    "metric",
                    "linkMetric",
                    "tos0Metric",
                ],
            )
        })
        .unwrap_or_default();
    if let Some(raw_type) = s(item, "linkType") {
        extensions.insert("rawLinkType".into(), Value::String(raw_type));
    }
    out.push(LinkStateRelationship {
        remote_identity: remote,
        identity_kind: identity_kind.into(),
        relationship_type: link_type.clone(),
        metric,
        local_interface_address: if matches!(
            link_type.as_str(),
            "point_to_point" | "transit_network" | "virtual_link"
        ) {
            link_data
        } else {
            None
        },
        remote_interface_address: if identity_kind == "ospf_designated_router_interface_address" {
            link_id
        } else {
            None
        },
        topology_id: None,
        topology_id_numeric: None,
        topology_membership: None,
        conflicting_topology_ids: Vec::new(),
        traffic_engineering: None,
        segment_routing: None,
        extensions,
    });
}

fn parse_ospf_relationships(
    record: &Value,
    out: &mut Vec<LinkStateRelationship>,
    prefixes: &mut Vec<LinkStatePrefix>,
    diagnostics: &mut Vec<String>,
) {
    let Some(links) = obj(record, "routerLinks") else {
        return;
    };
    for (_link_key, value) in links.iter() {
        if let Some(items) = value.as_array() {
            for item in items {
                parse_one_ospf_router_link(item, out, prefixes, diagnostics);
            }
        } else if value.is_object() {
            parse_one_ospf_router_link(value, out, prefixes, diagnostics);
        } else {
            push_diag(
                diagnostics,
                "ospf routerLinks member is not an object or array",
            );
        }
    }
}

fn parse_ospf_lsa(
    context: &IgpCaptureContext,
    shared_provenance: &Arc<IgpSourceProvenance>,
    network_instance: &str,
    source_protocol_instance: Option<String>,
    area: Option<String>,
    lsa_type: &str,
    record: &Value,
    diagnostics: &mut Vec<String>,
) -> Option<LinkStateEvidence> {
    let identity = s(record, "linkStateId")
        .or_else(|| s(record, "linkStateID"))
        .or_else(|| s(record, "lsId"));
    let advertising = s(record, "advertisingRouter").or_else(|| s(record, "advertisedRouter"));
    let (identity, advertising) = match (identity, advertising) {
        (Some(identity), Some(advertising)) => (identity, advertising),
        _ => {
            push_diag(
                diagnostics,
                format!("ospf {lsa_type} LSA lacks linkStateId or advertisingRouter"),
            );
            return None;
        }
    };
    let mut entry = base_lsdb(
        IgpProtocol::Ospfv2,
        context,
        shared_provenance,
        advertising,
        identity.clone(),
    );
    entry.network_instance = (network_instance != "__unresolved").then(|| network_instance.into());
    let mut contradictory_protocol_instance = false;
    entry.protocol_instance = reconcile_protocol_instance(
        context,
        source_protocol_instance,
        &mut contradictory_protocol_instance,
    );
    if contradictory_protocol_instance {
        push_diag(
            diagnostics,
            "ospf LSDB protocol-instance identity is contradictory",
        );
    }
    entry.area = area;
    entry.lsa_type = Some(lsa_type.into());
    entry.age_seconds = u64_field(record, "lsaAge");
    entry.sequence = s(record, "lsaSeqNumber")
        .or_else(|| s(record, "sequenceNumber"))
        .or_else(|| u64_field(record, "lsaSeqNumber").map(|v| v.to_string()))
        .or_else(|| u64_field(record, "sequenceNumber").map(|v| v.to_string()));
    entry.sequence_number = ospf_sequence_number(record, "lsaSeqNumber")
        .or_else(|| ospf_sequence_number(record, "sequenceNumber"));
    entry.checksum = s(record, "checksum").or_else(|| s(record, "lsaChecksum"));
    entry.advertising_identity_kind = Some(
        if valid_dotted_quads(&entry.advertising_router_or_system) {
            "ospf_router_id"
        } else {
            "unvalidated_ospf_advertising_router"
        }
        .into(),
    );
    entry.flooding_scope = Some(
        if lsa_type.contains("as_external") || lsa_type == "opaque_as_external" {
            "autonomous_system"
        } else if lsa_type == "opaque_link_local" {
            "local_link"
        } else {
            "area"
        }
        .into(),
    );
    entry.lifecycle_state = Some(
        if entry.age_seconds.is_some_and(|age| age >= 3600) {
            "ospf_maxage_stale"
        } else {
            "current_advertisement"
        }
        .into(),
    );
    parse_ospf_relationships(
        record,
        &mut entry.advertised_relationships,
        &mut entry.reachability_prefixes,
        diagnostics,
    );

    if lsa_type == "network" {
        let attached = obj(record, "attchedRouters").or_else(|| obj(record, "attachedRouters"));
        if let Some(attached) = attached {
            for router in attached.values() {
                if let Some(remote) = s(router, "attachedRouterId") {
                    entry.advertised_relationships.push(LinkStateRelationship {
                        remote_identity: remote,
                        identity_kind: "ospf_router_id".into(),
                        relationship_type: "attachedRouter".into(),
                        metric: None,
                        local_interface_address: None,
                        remote_interface_address: None,
                        topology_id: None,
                        topology_id_numeric: None,
                        topology_membership: None,
                        conflicting_topology_ids: Vec::new(),
                        traffic_engineering: None,
                        segment_routing: None,
                        extensions: Map::new(),
                    });
                }
            }
        }
    }

    if let Some(prefix) = parse_ospf_network_prefix(&identity, record) {
        if valid_canonical_prefix(&prefix) {
            entry.reachability_prefixes.push(LinkStatePrefix {
                prefix,
                metric: u64_field(record, "metric")
                    .or_else(|| u64_field(record, "lsaMetric"))
                    .or_else(|| u64_field(record, "tos0Metric")),
                topology_id: None,
                topology_id_numeric: None,
                topology_membership: None,
                conflicting_topology_ids: Vec::new(),
                traffic_engineering: None,
                segment_routing: None,
                reachability_kind: None,
                referenced_lsa_type: None,
                referenced_link_state_id: None,
                referenced_advertising_router: None,
                prefix_options: None,
                external_metric_type: None,
                forwarding_address: None,
                route_tag: None,
                flooding_scope: None,
                external: Some(lsa_type.contains("external")),
                address_family: Some("ipv4-unicast".into()),
                extensions: Map::new(),
            });
        } else {
            push_diag(
                diagnostics,
                format!("ospf reachability prefix {prefix} is invalid or noncanonical"),
            );
        }
    }
    let consumed = [
        "linkStateId",
        "linkStateID",
        "lsId",
        "advertisingRouter",
        "advertisedRouter",
        "lsaAge",
        "lsaSeqNumber",
        "sequenceNumber",
        "routerLinks",
        "attchedRouters",
        "attachedRouters",
        "prefix",
        "summaryAddress",
        "route",
        "networkMask",
        "metric",
        "lsaMetric",
    ];
    let object = record.as_object()?;
    entry.extensions = copy_extension_fields(object, &consumed);
    Some(entry)
}

pub fn parse_frr_ospf_lsdb(
    context: &IgpCaptureContext,
    input: &str,
) -> Result<IgpNormalization<LinkStateEvidence>> {
    let root = parse_bounded_json(input)?;
    let mut out = IgpNormalization::new(input);
    let raw_sha256 = out.input_sha256.clone();
    let shared_provenance = Arc::new(provenance(context, &raw_sha256));
    let lsa_groups = [
        ("routerLinkStates", "router"),
        ("networkLinkStates", "network"),
        ("summaryLinkStates", "summary_network"),
        ("asbrSummaryLinkStates", "summary_asbr"),
        ("nssaExternalLinkStates", "nssa_external"),
        ("asExternalLinkStates", "as_external"),
        ("groupMembershipLsa", "group_membership"),
        ("type8Lsa", "type8"),
        ("linkLocalOpaqueLsa", "opaque_link_local"),
        ("areaLocalOpaqueLsa", "opaque_area_local"),
        ("asExternalOpaqueLsa", "opaque_as_external"),
    ];
    let roots = ospf_lsdb_vrf_roots(&root);
    out.accounting.contexts_encountered += roots.len();
    out.accounting.contexts_accepted += roots.len().min(MAX_VRF_CONTEXTS);
    out.accounting.contexts_omitted += roots.len().saturating_sub(MAX_VRF_CONTEXTS);
    let roots = roots.into_iter().take(MAX_VRF_CONTEXTS).collect::<Vec<_>>();
    if roots.is_empty() {
        out.scope_absent_or_inactive = true;
        push_diag(
            &mut out.diagnostics,
            "ospf instance absent or not running in database output",
        );
        return Ok(out);
    }
    let mut lsdb_records_observed = false;
    let mut invalid_population_evidence = false;
    for (vrf, vrf_root) in roots {
        if vrf == "__unresolved" {
            invalid_population_evidence = true;
            push_diag(
                &mut out.diagnostics,
                "ospf LSDB VRF identity is absent or contradictory; retaining unresolved scope",
            );
        }
        // Summary output nests LSA-type arrays under areas; detail output nests
        // per-area arrays below each LSA-type object. Support both genuine FRR
        // shapes rather than prescribing one rendering.
        if let Some(summary_areas) = vrf_root.get("areas").and_then(Value::as_object) {
            out.accounting.contexts_encountered += summary_areas.len();
            out.accounting.contexts_accepted += summary_areas.len().min(MAX_AREA_CONTEXTS);
            out.accounting.contexts_omitted +=
                summary_areas.len().saturating_sub(MAX_AREA_CONTEXTS);
            for (area, area_root) in summary_areas.iter().take(MAX_AREA_CONTEXTS) {
                let Some(area_root) = area_root.as_object() else {
                    invalid_population_evidence = true;
                    push_diag(
                        &mut out.diagnostics,
                        format!("ospf summary area {area} is not an object"),
                    );
                    continue;
                };
                for (group_key, lsa_type) in lsa_groups {
                    let Some(records) = area_root.get(group_key).and_then(Value::as_array) else {
                        if area_root.contains_key(group_key) {
                            invalid_population_evidence = true;
                            push_diag(
                                &mut out.diagnostics,
                                format!("ospf summary {group_key} area {area} is not an array"),
                            );
                        }
                        continue;
                    };
                    for record in records {
                        lsdb_records_observed = true;
                        out.accounting.records_encountered += 1;
                        if out.entries.len() >= MAX_IGP_LSDB_ENTRIES {
                            out.input_record_limit_reached = true;
                            out.accounting.records_omitted =
                                out.accounting.records_omitted.saturating_add(1);
                            push_diag(&mut out.diagnostics, "ospf_lsdb_entry_limit_reached");
                            continue;
                        }
                        if let Some(entry) = parse_ospf_lsa(
                            context,
                            &shared_provenance,
                            &vrf,
                            string_or_number_field(vrf_root, "ospfInstance"),
                            Some(area.clone()),
                            lsa_type,
                            record,
                            &mut out.diagnostics,
                        ) {
                            out.entries.push(entry);
                        } else {
                            out.accounting.records_rejected += 1;
                        }
                    }
                }
            }
        }
        for (group_key, lsa_type) in lsa_groups {
            let Some(group) = vrf_root.get(group_key) else {
                continue;
            };
            if let Some(areas) = group.get("areas").and_then(Value::as_object) {
                out.accounting.contexts_encountered += areas.len();
                out.accounting.contexts_accepted += areas.len().min(MAX_AREA_CONTEXTS);
                out.accounting.contexts_omitted += areas.len().saturating_sub(MAX_AREA_CONTEXTS);
                for (area, records) in areas.iter().take(MAX_AREA_CONTEXTS) {
                    let Some(records) = records.as_array() else {
                        invalid_population_evidence = true;
                        push_diag(
                            &mut out.diagnostics,
                            format!("ospf {group_key} area {area} is not an array"),
                        );
                        continue;
                    };
                    for record in records {
                        lsdb_records_observed = true;
                        out.accounting.records_encountered += 1;
                        if out.entries.len() >= MAX_IGP_LSDB_ENTRIES {
                            out.input_record_limit_reached = true;
                            out.accounting.records_omitted =
                                out.accounting.records_omitted.saturating_add(1);
                            push_diag(&mut out.diagnostics, "ospf_lsdb_entry_limit_reached");
                            continue;
                        }
                        if let Some(entry) = parse_ospf_lsa(
                            context,
                            &shared_provenance,
                            &vrf,
                            string_or_number_field(vrf_root, "ospfInstance"),
                            Some(area.clone()),
                            lsa_type,
                            record,
                            &mut out.diagnostics,
                        ) {
                            out.entries.push(entry);
                        } else {
                            out.accounting.records_rejected += 1;
                        }
                    }
                }
            } else if let Some(records) = group.as_array() {
                for record in records {
                    lsdb_records_observed = true;
                    out.accounting.records_encountered += 1;
                    if out.entries.len() >= MAX_IGP_LSDB_ENTRIES {
                        out.input_record_limit_reached = true;
                        out.accounting.records_omitted =
                            out.accounting.records_omitted.saturating_add(1);
                        push_diag(&mut out.diagnostics, "ospf_lsdb_entry_limit_reached");
                        continue;
                    }
                    if let Some(entry) = parse_ospf_lsa(
                        context,
                        &shared_provenance,
                        &vrf,
                        string_or_number_field(vrf_root, "ospfInstance"),
                        None,
                        lsa_type,
                        record,
                        &mut out.diagnostics,
                    ) {
                        out.entries.push(entry);
                    } else {
                        out.accounting.records_rejected += 1;
                    }
                }
            } else {
                invalid_population_evidence = true;
                push_diag(
                    &mut out.diagnostics,
                    format!("ospf {group_key} population is malformed"),
                );
            }
        }
    }
    let (exact_duplicates, conflicting_identities) = dedup_lsdb(&mut out.entries);
    out.accounting.exact_duplicates = exact_duplicates;
    out.accounting.conflicting_identities = conflicting_identities;
    enforce_capture_content_budgets(&mut out.entries, &mut out.accounting);
    out.positive_empty_population =
        out.entries.is_empty() && !lsdb_records_observed && !invalid_population_evidence;
    out.finalize_population_accounting(invalid_population_evidence);
    Ok(out)
}

fn valid_canonical_ipv6_prefix(prefix: &str) -> bool {
    matches!(
        prefix.parse::<ipnet::IpNet>(),
        Ok(ipnet::IpNet::V6(network)) if network.addr() == network.network()
    )
}

fn ospfv3_lsa_type(raw: &str) -> String {
    match raw {
        "Router" => "router".into(),
        "Network" => "network".into(),
        "Inter-Prefix" => "inter_area_prefix".into(),
        "Inter-Router" => "inter_area_router".into(),
        "AS-External" => "as_external".into(),
        "Type-7" => "nssa_external".into(),
        "Link" => "link".into(),
        "Intra-Prefix" => "intra_area_prefix".into(),
        other => other.to_ascii_lowercase().replace('-', "_"),
    }
}

fn parse_ospfv3_reachability_prefix(
    item: &Value,
    external: bool,
    reachability_kind: &str,
    flooding_scope: &str,
    diagnostics: &mut Vec<String>,
) -> Option<LinkStatePrefix> {
    let prefix = s(item, "prefix")?;
    if !valid_canonical_ipv6_prefix(&prefix) {
        push_diag(
            diagnostics,
            format!("ospfv3 reachability prefix {prefix} is invalid or noncanonical"),
        );
        return None;
    }
    let object = item.as_object();
    let extensions = object
        .map(|object| {
            copy_extension_fields(
                object,
                &[
                    "prefix",
                    "metric",
                    "prefixOption",
                    "prefixOptions",
                    "metricType",
                    "externalMetricType",
                    "forwardingAddress",
                    "forwardingAddressPresent",
                    "tag",
                    "routeTag",
                    "tagPresent",
                ],
            )
        })
        .unwrap_or_default();
    let forwarding_address_present = item
        .get("forwardingAddressPresent")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| item.get("forwardingAddress").is_some());
    let tag_present = item
        .get("tagPresent")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| item.get("tag").is_some() || item.get("routeTag").is_some());
    Some(LinkStatePrefix {
        prefix,
        metric: u64_field(item, "metric"),
        topology_id: None,
        topology_id_numeric: None,
        topology_membership: None,
        conflicting_topology_ids: Vec::new(),
        traffic_engineering: None,
        segment_routing: None,
        external: Some(external),
        address_family: Some("ipv6-unicast".into()),
        reachability_kind: Some(reachability_kind.into()),
        referenced_lsa_type: None,
        referenced_link_state_id: None,
        referenced_advertising_router: None,
        prefix_options: s(item, "prefixOption").or_else(|| s(item, "prefixOptions")),
        external_metric_type: s(item, "metricType").or_else(|| s(item, "externalMetricType")),
        forwarding_address: forwarding_address_present
            .then(|| s(item, "forwardingAddress"))
            .flatten(),
        route_tag: if tag_present {
            s(item, "routeTag")
                .or_else(|| s(item, "tag"))
                .or_else(|| u64_field(item, "tag").map(|tag| tag.to_string()))
        } else {
            None
        },
        flooding_scope: Some(flooding_scope.into()),
        extensions,
    })
}

fn parse_ospfv3_lsa(
    context: &IgpCaptureContext,
    shared_provenance: &Arc<IgpSourceProvenance>,
    area: Option<String>,
    flooding_scope: &'static str,
    link_scoped_interface: Option<String>,
    record: &Value,
    diagnostics: &mut Vec<String>,
) -> Option<LinkStateEvidence> {
    if !record.is_object() {
        push_diag(diagnostics, "ospfv3 LSA record is not an object");
        return None;
    }
    let identity = s(record, "linkStateId");
    let advertising = s(record, "advertisingRouter");
    let raw_type = s(record, "type");
    let (identity, advertising, raw_type) = match (identity, advertising, raw_type) {
        (Some(identity), Some(advertising), Some(raw_type)) => (identity, advertising, raw_type),
        _ => {
            push_diag(
                diagnostics,
                "ospfv3 LSA lacks type, linkStateId or advertisingRouter",
            );
            return None;
        }
    };
    let lsa_type = ospfv3_lsa_type(&raw_type);
    let mut entry = base_lsdb(
        IgpProtocol::Ospfv3,
        context,
        shared_provenance,
        advertising,
        identity,
    );
    if context
        .network_instance
        .as_deref()
        .is_some_and(|network_instance| network_instance != "default")
    {
        entry.network_instance = None;
        push_diag(
            diagnostics,
            "ospfv3 default-instance command output contradicts the caller network-instance context",
        );
    } else {
        // OSPF6_FIND_VRF_ARGS in the pinned FRR command implementation selects
        // VRF_DEFAULT_NAME when the fixed command omits an explicit VRF.
        entry.network_instance = Some("default".into());
    }
    entry.area = area;
    entry.lsa_type = Some(lsa_type.clone());
    entry.age_seconds = u64_field(record, "age");
    entry.sequence = u64_field(record, "lsSequenceNumber").map(|value| value.to_string());
    entry.sequence_number = u64_field(record, "lsSequenceNumber");
    entry.checksum = u64_field(record, "checksum").map(|value| value.to_string());
    entry.advertising_identity_kind = Some(
        if valid_dotted_quads(&entry.advertising_router_or_system) {
            "ospf_router_id"
        } else {
            "unvalidated_ospf_advertising_router"
        }
        .into(),
    );
    entry.flooding_scope = Some(flooding_scope.into());
    entry.address_family = Some("ipv6-unicast".into());
    entry.link_scoped_interface = link_scoped_interface.clone();
    entry.lifecycle_state = Some(
        if entry.age_seconds.is_some_and(|age| age >= 3600) {
            "ospf_maxage_stale"
        } else {
            "current_advertisement"
        }
        .into(),
    );
    entry
        .missing_or_invalid_fields
        .push("ospfv3_instance_id_not_exposed_by_source".into());
    if lsa_type == "network" && canonical_ospfv3_interface_id(&entry.lsa_lsp_identity).is_none() {
        push_diag(
            diagnostics,
            "ospfv3 Network-LSA linkStateId is not a valid 32-bit Interface ID",
        );
        return None;
    }

    match lsa_type.as_str() {
        "router" => {
            if let Some(descriptions) = arr(record, "lsaDescription") {
                for item in descriptions {
                    let Some(raw_link_type) = s(item, "type") else {
                        push_diag(diagnostics, "ospfv3 router link lacks type");
                        continue;
                    };
                    let neighbor_router = s(item, "neighborRouterId");
                    let local_interface = canonical_ospfv3_interface_field(item, "interfaceId");
                    let neighbor_interface =
                        canonical_ospfv3_interface_field(item, "neighborInterfaceId");
                    for (key, canonical) in [
                        ("interfaceId", local_interface.as_ref()),
                        ("neighborInterfaceId", neighbor_interface.as_ref()),
                    ] {
                        if item.get(key).is_some() && canonical.is_none() {
                            push_diag(
                                diagnostics,
                                format!("ospfv3 {key} is not a valid 32-bit Interface ID"),
                            );
                            continue;
                        }
                    }
                    if item.get("interfaceId").is_some() && local_interface.is_none()
                        || item.get("neighborInterfaceId").is_some() && neighbor_interface.is_none()
                    {
                        continue;
                    }
                    if matches!(
                        raw_link_type.as_str(),
                        "Point-To-Point" | "Virtual-Link" | "Transit-Network"
                    ) && neighbor_router
                        .as_deref()
                        .is_some_and(|router| !valid_dotted_quads(router))
                    {
                        push_diag(
                            diagnostics,
                            "ospfv3 neighborRouterId is not a valid dotted router ID",
                        );
                        continue;
                    }
                    let neighbor_interface_id = neighbor_interface
                        .as_ref()
                        .map(|(_, canonical)| canonical.clone());
                    let (relationship_type, remote, identity_kind) = match raw_link_type.as_str() {
                        "Point-To-Point" => (
                            "point_to_point",
                            neighbor_router.clone(),
                            "ospfv3_router_id",
                        ),
                        "Virtual-Link" => {
                            ("virtual_link", neighbor_router.clone(), "ospfv3_router_id")
                        }
                        "Transit-Network" => (
                            "transit_network",
                            match (neighbor_router.clone(), neighbor_interface_id.clone()) {
                                (Some(router), Some(interface)) => {
                                    Some(format!("{router}/{interface}"))
                                }
                                _ => None,
                            },
                            "ospfv3_transit_network_router_and_interface_id",
                        ),
                        "Stub-Network" => (
                            "stub_network",
                            neighbor_router.clone(),
                            "ospfv3_stub_link_identity_uninterpreted",
                        ),
                        _ => (
                            "unknown_router_link_type",
                            neighbor_router.clone(),
                            "unresolved_ospfv3_router_link_identity",
                        ),
                    };
                    let Some(remote) = remote else {
                        push_diag(
                            diagnostics,
                            format!(
                                "ospfv3 {raw_link_type} link lacks neighbor router/interface identity"
                            ),
                        );
                        continue;
                    };
                    let mut extensions = item
                        .as_object()
                        .map(|object| {
                            copy_extension_fields(
                                object,
                                &[
                                    "type",
                                    "metric",
                                    "interfaceId",
                                    "neighborInterfaceId",
                                    "neighborRouterId",
                                ],
                            )
                        })
                        .unwrap_or_default();
                    extensions.insert("rawType".into(), Value::String(raw_link_type.clone()));
                    if let Some((raw, canonical)) = local_interface {
                        extensions.insert("rawLocalInterfaceId".into(), Value::String(raw));
                        extensions.insert("localInterfaceId".into(), Value::String(canonical));
                    }
                    if let Some((raw, canonical)) = neighbor_interface {
                        extensions.insert("rawNeighborInterfaceId".into(), Value::String(raw));
                        extensions.insert("neighborInterfaceId".into(), Value::String(canonical));
                    }
                    entry.advertised_relationships.push(LinkStateRelationship {
                        remote_identity: remote,
                        identity_kind: identity_kind.into(),
                        relationship_type: relationship_type.into(),
                        metric: u64_field(item, "metric"),
                        local_interface_address: None,
                        remote_interface_address: None,
                        topology_id: None,
                        topology_id_numeric: None,
                        topology_membership: None,
                        conflicting_topology_ids: Vec::new(),
                        traffic_engineering: None,
                        segment_routing: None,
                        extensions,
                    });
                }
            }
        }
        "network" => {
            if let Some(attached) = arr(record, "attachedRouter") {
                for router in attached {
                    let Some(remote) = router.as_str() else {
                        push_diag(diagnostics, "ospfv3 attachedRouter member is not a string");
                        continue;
                    };
                    if !valid_dotted_quads(remote) {
                        push_diag(
                            diagnostics,
                            "ospfv3 attachedRouter member is not a valid dotted router ID",
                        );
                        continue;
                    }
                    entry.advertised_relationships.push(LinkStateRelationship {
                        remote_identity: remote.to_owned(),
                        identity_kind: "ospfv3_router_id".into(),
                        relationship_type: "attached_router".into(),
                        metric: Some(0),
                        local_interface_address: None,
                        remote_interface_address: None,
                        topology_id: None,
                        topology_id_numeric: None,
                        topology_membership: None,
                        conflicting_topology_ids: Vec::new(),
                        traffic_engineering: None,
                        segment_routing: None,
                        extensions: Map::new(),
                    });
                }
            }
        }
        "intra_area_prefix" => {
            if let Some(prefixes) = arr(record, "prefix") {
                for item in prefixes {
                    if let Some(mut prefix) = parse_ospfv3_reachability_prefix(
                        item,
                        false,
                        "intra_area",
                        flooding_scope,
                        diagnostics,
                    ) {
                        // Intra-Area-Prefix-LSAs refer to a Router-LSA or
                        // Network-LSA. Preserve that reference instead of
                        // treating the advertising router as the direct owner of
                        // every prefix by construction.
                        prefix.referenced_lsa_type = string_or_number_field(record, "reference")
                            .or_else(|| s(record, "referencedLsaType"));
                        let raw_reference_id = string_or_number_field(record, "referenceId")
                            .or_else(|| s(record, "referencedLinkStateId"));
                        prefix.referenced_link_state_id = raw_reference_id
                            .as_deref()
                            .and_then(canonical_ospfv3_interface_id);
                        if raw_reference_id.is_some() && prefix.referenced_link_state_id.is_none() {
                            if let Some(raw) = raw_reference_id.clone() {
                                prefix.extensions.insert(
                                    "invalidReferencedLinkStateId".into(),
                                    Value::String(bounded_typed_text(&raw)),
                                );
                            }
                            push_diag(
                                diagnostics,
                                "ospfv3 Intra-Area-Prefix reference has an invalid 32-bit Link State ID",
                            );
                        }
                        let raw_reference_adv = s(record, "referenceAdv")
                            .or_else(|| s(record, "referencedAdvertisingRouter"));
                        if raw_reference_adv
                            .as_deref()
                            .is_some_and(|router| !valid_dotted_quads(router))
                        {
                            if let Some(raw) = raw_reference_adv.clone() {
                                prefix.extensions.insert(
                                    "invalidReferencedAdvertisingRouter".into(),
                                    Value::String(bounded_typed_text(&raw)),
                                );
                            }
                            push_diag(
                                diagnostics,
                                "ospfv3 Intra-Area-Prefix reference has an invalid advertising router ID",
                            );
                            prefix.referenced_advertising_router = None;
                        } else {
                            prefix.referenced_advertising_router = raw_reference_adv;
                        }
                        entry.reachability_prefixes.push(prefix);
                    }
                }
            }
        }
        "inter_area_prefix" | "as_external" | "nssa_external" => {
            let kind = match lsa_type.as_str() {
                "inter_area_prefix" => "inter_area",
                "nssa_external" => "nssa_external",
                _ => "external",
            };
            if let Some(prefix) = parse_ospfv3_reachability_prefix(
                record,
                lsa_type != "inter_area_prefix",
                kind,
                flooding_scope,
                diagnostics,
            ) {
                entry.reachability_prefixes.push(prefix);
            }
        }
        "inter_area_router" => {
            if let Some(remote) = s(record, "destinationRouterId") {
                entry.advertised_relationships.push(LinkStateRelationship {
                    remote_identity: remote,
                    identity_kind: "ospfv3_router_id".into(),
                    relationship_type: "inter_area_router_reachability".into(),
                    metric: u64_field(record, "metric"),
                    local_interface_address: None,
                    remote_interface_address: None,
                    topology_id: None,
                    topology_id_numeric: None,
                    topology_membership: None,
                    conflicting_topology_ids: Vec::new(),
                    traffic_engineering: None,
                    segment_routing: None,
                    extensions: Map::new(),
                });
            } else {
                push_diag(
                    diagnostics,
                    "ospfv3 inter-area-router LSA lacks destinationRouterId",
                );
            }
        }
        "link" => {
            // Link-LSA prefixes are link-scoped interface/prefix evidence, not
            // independently computed IPv6 reachability. Preserve them as raw
            // structured extension evidence rather than conflating them with
            // Intra-Area-Prefix-LSA reachability.
            if let Some(prefixes) = record.get("prefix") {
                entry
                    .extensions
                    .insert("linkScopedPrefixEvidence".into(), prefixes.clone());
            }
        }
        _ => {
            entry
                .missing_or_invalid_fields
                .push("uninterpreted_ospfv3_lsa_type".into());
        }
    }

    let consumed = [
        "age",
        "type",
        "linkStateId",
        "advertisingRouter",
        "lsSequenceNumber",
        "checksum",
        "length",
        "lsaDescription",
        "attachedRouter",
        "prefix",
        "metric",
        "destinationRouterId",
    ];
    let object = record.as_object()?;
    let unconsumed = copy_extension_fields(object, &consumed);
    for (key, value) in unconsumed {
        entry.extensions.entry(key).or_insert(value);
    }
    entry
        .extensions
        .insert("frrLsaType".into(), Value::String(raw_type));
    if let Some(interface) = link_scoped_interface {
        entry
            .extensions
            .insert("linkScopedInterface".into(), Value::String(interface));
    }
    Some(entry)
}

/// Normalize the fixed default-VRF FRR OSPFv3 detailed LSDB shape.
///
/// This is an initial normalization increment only. It preserves OSPFv3
/// flooding scopes, interface-ID-bearing router links, link-local scoped LSAs
/// and IPv6 reachability separation, but it is not wired into live acquisition
/// and does not yet claim cross-area or transit-network topology derivation.
pub fn parse_frr_ospfv3_lsdb(
    context: &IgpCaptureContext,
    input: &str,
) -> Result<IgpNormalization<LinkStateEvidence>> {
    let root = parse_bounded_json(input)?;
    let mut out = IgpNormalization::new(input);
    let raw_sha256 = out.input_sha256.clone();
    let shared_provenance = Arc::new(provenance(context, &raw_sha256));
    let sections = [
        ("areaScopedLinkStateDb", "area"),
        ("interfaceScopedLinkStateDb", "local_link"),
        ("asScopedLinkStateDb", "autonomous_system"),
    ];
    let mut records_observed = false;
    let mut invalid_population_evidence = false;
    let mut any_scope_context = false;
    for (section, flooding_scope) in sections {
        let Some(scope_contexts) = arr(&root, section) else {
            invalid_population_evidence = true;
            push_diag(
                &mut out.diagnostics,
                format!("ospfv3 database output lacks {section} array"),
            );
            continue;
        };
        if !scope_contexts.is_empty() {
            any_scope_context = true;
        }
        out.accounting.contexts_encountered += scope_contexts.len();
        out.accounting.contexts_accepted += scope_contexts.len().min(MAX_AREA_CONTEXTS);
        out.accounting.contexts_omitted += scope_contexts.len().saturating_sub(MAX_AREA_CONTEXTS);
        for scope_context in scope_contexts.iter().take(MAX_AREA_CONTEXTS) {
            if !scope_context.is_object() {
                invalid_population_evidence = true;
                push_diag(
                    &mut out.diagnostics,
                    format!("ospfv3 {section} scope entry is not an object"),
                );
                continue;
            }
            let area = s(scope_context, "areaId");
            let interface = s(scope_context, "interface");
            let Some(records) = arr(scope_context, "lsa") else {
                invalid_population_evidence = true;
                push_diag(
                    &mut out.diagnostics,
                    format!("ospfv3 {section} scope lacks lsa array"),
                );
                continue;
            };
            for record in records {
                records_observed = true;
                out.accounting.records_encountered += 1;
                if out.entries.len() >= MAX_IGP_LSDB_ENTRIES {
                    out.input_record_limit_reached = true;
                    out.accounting.records_omitted =
                        out.accounting.records_omitted.saturating_add(1);
                    push_diag(&mut out.diagnostics, "ospfv3_lsdb_entry_limit_reached");
                    continue;
                }
                if let Some(entry) = parse_ospfv3_lsa(
                    context,
                    &shared_provenance,
                    area.clone(),
                    flooding_scope,
                    interface.clone(),
                    record,
                    &mut out.diagnostics,
                ) {
                    out.entries.push(entry);
                } else {
                    out.accounting.records_rejected += 1;
                }
            }
        }
    }
    if !any_scope_context && !records_observed {
        out.scope_absent_or_inactive = true;
        push_diag(
            &mut out.diagnostics,
            "ospfv3 has no area, interface or AS-scoped database context",
        );
    }
    let (exact_duplicates, conflicting_identities) = dedup_lsdb(&mut out.entries);
    out.accounting.exact_duplicates = exact_duplicates;
    out.accounting.conflicting_identities = conflicting_identities;
    enforce_capture_content_budgets(&mut out.entries, &mut out.accounting);
    out.positive_empty_population =
        out.entries.is_empty() && !records_observed && !invalid_population_evidence;
    out.finalize_population_accounting(invalid_population_evidence);
    Ok(out)
}

fn value_map(value: &Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

fn remove_typed_isis_relationship_extension_keys(extensions: &mut Map<String, Value>) {
    for key in [
        "teMetric",
        "admGroup",
        "adminGroup",
        "extendedAdminGroup",
        "maxBandwithBytesSec",
        "maxBandwidthBytesSec",
        "maxResBandwithBytesSec",
        "maxResBandwidthBytesSec",
        "unrsvBandwithBytesSec",
        "unrsvBandwidthBytesSec",
        "avgDelay",
        "maxMinDelay",
        "delayVariationMicroSec",
        "linkPacketLoss",
        "adjSid",
        "lanAdjSid",
    ] {
        extensions.remove(key);
    }
}

fn remove_typed_isis_prefix_extension_keys(extensions: &mut Map<String, Value>) {
    if let Some(subtlvs) = extensions.get_mut("subtlvs").and_then(Value::as_object_mut) {
        subtlvs.remove("sr");
        if subtlvs.is_empty() {
            extensions.remove("subtlvs");
        }
    }
}

fn parse_isis_lsp(
    context: &IgpCaptureContext,
    shared_provenance: &Arc<IgpSourceProvenance>,
    area_name: Option<String>,
    level: Option<u8>,
    record: &Value,
    diagnostics: &mut Vec<String>,
    accounting: &mut IgpResourceAccounting,
) -> Option<LinkStateEvidence> {
    let lsp_object = obj(record, "lsp")?;
    let identity = lsp_object.get("id").and_then(Value::as_str)?.to_owned();
    // Do not infer a system identifier from a dynamic hostname. When the
    // rendered LSP identity has the canonical hex system-id shape, preserve
    // its first three system-id components; otherwise retain the complete
    // rendered LSP identity as the advertisement identity.
    let advertising = {
        let before_fragment = identity.split('-').next().unwrap_or(identity.as_str());
        let components: Vec<&str> = before_fragment.split('.').collect();
        if components.len() == 4
            && components[..3]
                .iter()
                .all(|part| part.len() == 4 && part.chars().all(|c| c.is_ascii_hexdigit()))
            && components[3].len() == 2
            && components[3].chars().all(|c| c.is_ascii_hexdigit())
        {
            components[..3].join(".")
        } else {
            identity.clone()
        }
    };
    let mut entry = base_lsdb(
        IgpProtocol::Isis,
        context,
        shared_provenance,
        advertising,
        identity,
    );
    let source_protocol_instance = area_name.clone().filter(|name| name != "null");
    entry.isis_area_tag = area_name;
    let mut contradictory_protocol_instance = false;
    entry.protocol_instance = reconcile_protocol_instance(
        context,
        source_protocol_instance,
        &mut contradictory_protocol_instance,
    );
    if contradictory_protocol_instance {
        push_diag(
            diagnostics,
            "isis LSDB protocol-instance identity is contradictory",
        );
    }
    entry.level = level;
    entry.sequence = s(record, "seqNumber")
        .or_else(|| u64_field(record, "seqNumber").map(|v| format!("0x{v:08x}")));
    entry.remaining_lifetime_seconds = u64_field(record, "holdtime");
    entry.remaining_lifetime_raw = record.get("holdtime").map(|value| match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    });
    let isis_purged_or_expired = entry.remaining_lifetime_seconds == Some(0)
        || entry
            .remaining_lifetime_raw
            .as_deref()
            .is_some_and(|raw| raw.starts_with('('));
    entry.sequence_number = numberish(record, "seqNumber");
    entry.checksum = s(record, "chksum").or_else(|| s(record, "checksum"));
    entry.topology_id_numeric =
        u64_field(record, "mtId").or_else(|| u64_field(record, "topologyId"));
    let (system_id, pseudonode, fragment, canonical_lsp_identity) =
        parse_isis_lsp_identity(&entry.lsa_lsp_identity);
    if canonical_lsp_identity {
        entry.advertising_router_or_system = system_id
            .clone()
            .unwrap_or_else(|| entry.advertising_router_or_system.clone());
        entry.advertising_identity_kind = Some("isis_system_id".into());
    } else {
        entry.advertising_identity_kind = Some("rendered_lsp_identifier_unverified".into());
    }
    entry.pseudonode_id = pseudonode;
    entry.fragment_id = fragment;
    entry.lifecycle_state = Some(
        if isis_purged_or_expired {
            "isis_purged_or_expired"
        } else {
            "current_advertisement"
        }
        .into(),
    );
    entry.flooding_scope = entry.level.map(|level| format!("isis_level_{level}"));
    entry.segment_routing = parse_node_segment_routing(
        record,
        &mut accounting.extension_fields_omitted,
        diagnostics,
    );

    // FRR does not render the numeric topology identifier inside individual
    // reachability items. `mtId` is a display token ("Extended", "MT", "" or
    // "mt"), while the authoritative numeric identifiers are carried in the
    // LSP-level MT Router Info array. Correlate only within the same LSP and
    // retain unknown membership as unknown rather than treating a vendor label
    // as proof of default or named topology membership.
    #[derive(Clone)]
    enum TopologyNameMapping {
        Unique(u64),
        Ambiguous(Vec<u64>),
    }
    struct TopologyDimensions {
        topology_id: Option<String>,
        topology_id_numeric: Option<u64>,
        membership: TopologyMembershipState,
        conflicting_ids: Vec<u64>,
        raw_token: Option<String>,
        display_label: Option<String>,
        invalid_numeric: Option<u64>,
    }

    // Exact duplicate name mappings are harmless. Contradictory mappings remain
    // explicitly ambiguous instead of allowing a later display string to overwrite
    // an earlier numeric topology identifier.
    let mut topology_id_by_name: BTreeMap<String, TopologyNameMapping> = BTreeMap::new();
    if let Some(mt_entries) = arr(record, "mt") {
        for mt_entry in mt_entries {
            let Some(mtid) = u64_field(mt_entry, "mtid") else {
                continue;
            };
            if mtid > 4095 {
                push_diag(
                    diagnostics,
                    format!(
                        "isis LSP-level topology id {mtid} exceeds the 0..=4095 protocol bound"
                    ),
                );
                continue;
            }
            if let Some(name) =
                s(mt_entry, "mtDescription").or_else(|| s(mt_entry, "mt-description"))
            {
                match topology_id_by_name.get_mut(&name) {
                    None => {
                        topology_id_by_name.insert(name, TopologyNameMapping::Unique(mtid));
                    }
                    Some(TopologyNameMapping::Unique(existing)) if *existing == mtid => {}
                    Some(mapping) => {
                        let mut ids = match mapping {
                            TopologyNameMapping::Unique(existing) => vec![*existing],
                            TopologyNameMapping::Ambiguous(ids) => ids.clone(),
                        };
                        if !ids.contains(&mtid) {
                            ids.push(mtid);
                            ids.sort_unstable();
                        }
                        *mapping = TopologyNameMapping::Ambiguous(ids);
                        push_diag(
                            diagnostics,
                            "isis LSP-level topology name has contradictory numeric mappings",
                        );
                    }
                }
            }
        }
    }
    let topology_dimensions = |item: &Value| {
        let raw_token = s(item, "mtId");
        let display_label = s(item, "mtName").or_else(|| s(item, "mt-name"));
        let mut invalid_numeric = None;
        let direct_numeric = u64_field(item, "mtId")
            .map(|numeric| {
                if numeric > 4095 {
                    invalid_numeric = Some(numeric);
                    None
                } else {
                    Some(numeric)
                }
            })
            .flatten();
        let (numeric, membership, conflicting_ids) = if let Some(numeric) = direct_numeric {
            (
                Some(numeric),
                TopologyMembershipState::Confirmed,
                Vec::new(),
            )
        } else {
            match raw_token.as_deref() {
                // This exact display-token contract is pinned to the inspected
                // FRR implementation, not generalized to other NOSes.
                Some("Extended") | Some("") => {
                    (Some(0), TopologyMembershipState::Confirmed, Vec::new())
                }
                _ => {
                    let mapping = display_label
                        .as_ref()
                        .and_then(|name| topology_id_by_name.get(name));
                    match mapping {
                        Some(TopologyNameMapping::Unique(numeric)) => (
                            Some(*numeric),
                            TopologyMembershipState::Confirmed,
                            Vec::new(),
                        ),
                        Some(TopologyNameMapping::Ambiguous(ids)) => {
                            (None, TopologyMembershipState::Conflicting, ids.clone())
                        }
                        None => (None, TopologyMembershipState::Unknown, Vec::new()),
                    }
                }
            }
        };
        TopologyDimensions {
            topology_id: numeric.map(|value| value.to_string()),
            topology_id_numeric: numeric,
            membership,
            conflicting_ids,
            raw_token,
            display_label,
            invalid_numeric,
        }
    };

    let mut add_relationship = |item: &Value,
                                relationship_type: &str,
                                identity_key: &str,
                                metric_key: &str| {
        let Some(remote) = s(item, identity_key) else {
            push_diag(
                diagnostics,
                format!("isis {relationship_type} lacks remote identity"),
            );
            return;
        };
        let mut extensions = value_map(item);
        extensions.remove(identity_key);
        extensions.remove(metric_key);
        extensions.remove("mtId");
        remove_typed_isis_relationship_extension_keys(&mut extensions);
        let dimensions = topology_dimensions(item);
        if let Some(raw) = dimensions.raw_token {
            extensions.insert("rawMtId".into(), Value::String(raw));
        }
        if let Some(label) = dimensions.display_label {
            extensions.insert("topologyDisplay".into(), Value::String(label));
        }
        if let Some(invalid) = dimensions.invalid_numeric {
            extensions.insert("invalidNumericTopologyId".into(), Value::from(invalid));
            push_diag(
                diagnostics,
                format!(
                    "isis relationship topology id {invalid} exceeds the 0..=4095 protocol bound"
                ),
            );
        }
        if dimensions.membership == TopologyMembershipState::Conflicting {
            push_diag(
                diagnostics,
                "isis relationship topology membership is contradictory",
            );
        }
        let topology_id = dimensions.topology_id.clone();
        let traffic_engineering = parse_isis_traffic_engineering(item, diagnostics);
        let segment_routing = parse_link_segment_routing(
            item,
            topology_id,
            &mut accounting.extension_fields_omitted,
            diagnostics,
        );
        entry.advertised_relationships.push(LinkStateRelationship {
            remote_identity: remote,
            identity_kind: "isis_pseudonode_or_system_identifier".into(),
            relationship_type: relationship_type.into(),
            metric: u64_field(item, metric_key),
            local_interface_address: s(item, "localIfaceIp").or_else(|| s(item, "localIfaceIpv6")),
            remote_interface_address: s(item, "remoteIfaceIp")
                .or_else(|| s(item, "remoteIfaceIpv6")),
            topology_id: dimensions.topology_id,
            topology_id_numeric: dimensions.topology_id_numeric,
            topology_membership: Some(dimensions.membership),
            conflicting_topology_ids: dimensions.conflicting_ids,
            traffic_engineering,
            segment_routing,
            extensions,
        });
    };
    for item in arr(record, "extReach").into_iter().flatten() {
        add_relationship(item, "extended_is_reachability", "id", "metric");
    }
    for item in arr(record, "oldReachStyle").into_iter().flatten() {
        add_relationship(item, "old_style_is_reachability", "isReach", "metric");
    }
    let mut add_prefix = |item: &Value, prefix_key: &str, metric_key: &str, family: &str| {
        let Some(prefix) = s(item, prefix_key) else {
            push_diag(diagnostics, "isis reachability item lacks prefix");
            return;
        };
        let mut extensions = value_map(item);
        extensions.remove(prefix_key);
        extensions.remove(metric_key);
        extensions.remove("mtId");
        remove_typed_isis_prefix_extension_keys(&mut extensions);
        if valid_canonical_prefix_for_family(&prefix, family) {
            let dimensions = topology_dimensions(item);
            if let Some(raw) = dimensions.raw_token {
                extensions.insert("rawMtId".into(), Value::String(raw));
            }
            if let Some(label) = dimensions.display_label {
                extensions.insert("topologyDisplay".into(), Value::String(label));
            }
            if let Some(invalid) = dimensions.invalid_numeric {
                extensions.insert("invalidNumericTopologyId".into(), Value::from(invalid));
                push_diag(
                    diagnostics,
                    format!(
                        "isis prefix topology id {invalid} exceeds the 0..=4095 protocol bound"
                    ),
                );
            }
            if dimensions.membership == TopologyMembershipState::Conflicting {
                push_diag(
                    diagnostics,
                    "isis prefix topology membership is contradictory",
                );
            }
            let topology_id = dimensions.topology_id.clone();
            let segment_routing = parse_prefix_segment_routing(
                item,
                topology_id,
                &mut accounting.extension_fields_omitted,
                diagnostics,
            );
            entry.reachability_prefixes.push(LinkStatePrefix {
                prefix,
                metric: u64_field(item, metric_key),
                topology_id: dimensions.topology_id,
                topology_id_numeric: dimensions.topology_id_numeric,
                topology_membership: Some(dimensions.membership),
                conflicting_topology_ids: dimensions.conflicting_ids,
                traffic_engineering: None,
                segment_routing,
                reachability_kind: Some("isis_reachability".into()),
                referenced_lsa_type: None,
                referenced_link_state_id: None,
                referenced_advertising_router: None,
                prefix_options: None,
                external_metric_type: None,
                forwarding_address: None,
                route_tag: None,
                flooding_scope: entry.flooding_scope.clone(),
                external: item.get("external").and_then(Value::as_bool),
                address_family: Some(family.into()),
                extensions,
            });
        } else {
            push_diag(
                diagnostics,
                format!(
                    "isis reachability prefix {prefix} is invalid, noncanonical or outside declared family {family}"
                ),
            );
        }
    };
    for item in arr(record, "extIpReach").into_iter().flatten() {
        add_prefix(item, "ipReach", "ipReachMetric", "ipv4-unicast");
    }
    for item in arr(record, "ipv6Reach").into_iter().flatten() {
        add_prefix(item, "prefix", "metric", "ipv6-unicast");
    }
    for item in arr(record, "oldIpReachStyle").into_iter().flatten() {
        add_prefix(item, "prefix", "metric", "ipv4-unicast");
    }

    if entry.advertised_relationships.is_empty() && entry.reachability_prefixes.is_empty() {
        entry
            .missing_or_invalid_fields
            .push("no_decoded_adjacency_or_prefix_tlvs".into());
    }
    let consumed = [
        "lsp",
        "pduLen",
        "seqNumber",
        "chksum",
        "holdtime",
        "attPOl",
        "extReach",
        "oldReachStyle",
        "extIpReach",
        "ipv6Reach",
        "oldIpReachStyle",
        "segmentRoutingGb",
        "segmentRoutingLb",
        "segmentRoutingAlgorithm",
        "msd",
    ];
    entry.extensions = copy_extension_fields(record.as_object()?, &consumed);
    if let Some(te_router_id) = s(record, "teRouterId") {
        entry
            .extensions
            .insert("teRouterId".into(), Value::String(te_router_id));
    }
    Some(entry)
}

pub fn parse_frr_isis_lsdb(
    context: &IgpCaptureContext,
    input: &str,
) -> Result<IgpNormalization<LinkStateEvidence>> {
    let root = parse_bounded_json(input)?;
    let mut out = IgpNormalization::new(input);
    let raw_sha256 = out.input_sha256.clone();
    let shared_provenance = Arc::new(provenance(context, &raw_sha256));
    let Some(areas) = arr(&root, "areas") else {
        push_diag(
            &mut out.diagnostics,
            "isis database output has no areas array",
        );
        return Ok(out);
    };
    if areas.is_empty() {
        out.scope_absent_or_inactive = true;
        push_diag(
            &mut out.diagnostics,
            "isis has no configured areas in database output",
        );
        return Ok(out);
    }
    let mut lsp_records_observed = false;
    let mut invalid_population_evidence = false;
    out.accounting.contexts_encountered += areas.len();
    out.accounting.contexts_accepted += areas.len().min(MAX_VRF_CONTEXTS);
    out.accounting.contexts_omitted += areas.len().saturating_sub(MAX_VRF_CONTEXTS);
    for area in areas.iter().take(MAX_VRF_CONTEXTS) {
        if !area.is_object() {
            invalid_population_evidence = true;
            push_diag(
                &mut out.diagnostics,
                "isis database area entry is not an object",
            );
            continue;
        }
        let area_name = obj(area, "area")
            .and_then(|a| a.get("name").and_then(Value::as_str))
            .map(str::to_owned)
            .or_else(|| s(area, "area"));
        let Some(levels) = arr(area, "levels") else {
            invalid_population_evidence = true;
            push_diag(
                &mut out.diagnostics,
                "isis database level population is missing or malformed",
            );
            continue;
        };
        for level_object in levels {
            if !level_object.is_object() {
                invalid_population_evidence = true;
                push_diag(
                    &mut out.diagnostics,
                    "isis database level entry is not an object",
                );
                continue;
            }
            let level = u64_field(level_object, "id").and_then(|v| u8::try_from(v).ok());
            let Some(lsps) = arr(level_object, "lsps") else {
                invalid_population_evidence = true;
                push_diag(
                    &mut out.diagnostics,
                    "isis database LSP population is missing or malformed",
                );
                continue;
            };
            for record in lsps {
                lsp_records_observed = true;
                out.accounting.records_encountered += 1;
                if out.entries.len() >= MAX_IGP_LSDB_ENTRIES {
                    out.input_record_limit_reached = true;
                    out.accounting.records_omitted =
                        out.accounting.records_omitted.saturating_add(1);
                    push_diag(&mut out.diagnostics, "isis_lsdb_entry_limit_reached");
                    continue;
                }
                match parse_isis_lsp(
                    context,
                    &shared_provenance,
                    area_name.clone(),
                    level,
                    record,
                    &mut out.diagnostics,
                    &mut out.accounting,
                ) {
                    Some(entry) => out.entries.push(entry),
                    None => {
                        out.accounting.records_rejected += 1;
                        invalid_population_evidence = true;
                        push_diag(&mut out.diagnostics, "isis LSP lacks lsp.id identity");
                    }
                }
            }
        }
    }
    let (exact_duplicates, conflicting_identities) = dedup_lsdb(&mut out.entries);
    out.accounting.exact_duplicates = exact_duplicates;
    out.accounting.conflicting_identities = conflicting_identities;
    enforce_capture_content_budgets(&mut out.entries, &mut out.accounting);
    out.positive_empty_population =
        out.entries.is_empty() && !lsp_records_observed && !invalid_population_evidence;
    out.finalize_population_accounting(invalid_population_evidence);
    Ok(out)
}

/// Original four-family acquisition contract. Retained v1 evidence remains
/// readable under exactly that command plan; absent OSPFv3 families mean only
/// that the older contract did not collect them.
pub const FRR_IGP_CAPTURE_CONTRACT_V1: &str = "frr_verified_ssh_igp_snapshot_v1";
/// Current six-family acquisition contract adding independent OSPFv3 neighbor
/// and LSDB command slots.
pub const FRR_IGP_CAPTURE_CONTRACT_V2: &str = "frr_verified_ssh_igp_snapshot_v2";
pub const FRR_IGP_CAPTURE_CONTRACT: &str = FRR_IGP_CAPTURE_CONTRACT_V2;
const IGP_ENVELOPE_MAX_COMMAND_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const IGP_FAMILY_ORDER_V1: [(&str, &str); 4] = [
    ("ospf_neighbors", FRR_OSPF_NEIGHBOR_COMMAND),
    ("ospf_lsdb", FRR_OSPF_LSDB_COMMAND),
    ("isis_neighbors", FRR_ISIS_NEIGHBOR_COMMAND),
    ("isis_lsdb", FRR_ISIS_LSDB_COMMAND),
];
pub(crate) const IGP_FAMILY_ORDER: [(&str, &str); 6] = [
    ("ospf_neighbors", FRR_OSPF_NEIGHBOR_COMMAND),
    ("ospf_lsdb", FRR_OSPF_LSDB_COMMAND),
    ("ospfv3_neighbors", FRR_OSPFV3_NEIGHBOR_COMMAND),
    ("ospfv3_lsdb", FRR_OSPFV3_LSDB_COMMAND),
    ("isis_neighbors", FRR_ISIS_NEIGHBOR_COMMAND),
    ("isis_lsdb", FRR_ISIS_LSDB_COMMAND),
];

fn igp_family_order_for_contract(
    contract: &str,
) -> Result<&'static [(&'static str, &'static str)]> {
    match contract {
        FRR_IGP_CAPTURE_CONTRACT_V1 => Ok(&IGP_FAMILY_ORDER_V1),
        FRR_IGP_CAPTURE_CONTRACT_V2 => Ok(&IGP_FAMILY_ORDER),
        _ => bail!("igp envelope acquisition contract mismatch"),
    }
}
const IGP_VERSION_COMMAND_KEY: &str = "version";
const IGP_VERSION_COMMAND: &str = "vtysh -c 'show version json'";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IgpCaptureAdmissionMode {
    /// A newly acquired envelope admitted against explicit host/port identity.
    LiveAcquisition,
    /// A genuine historical envelope replayed with its original timing intact.
    QualifiedHistoricalReplay,
    /// Parser/control data. It is structurally checked, but is not live evidence.
    SyntheticControl,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IgpCaptureAdmission {
    pub mode: IgpCaptureAdmissionMode,
    pub expected_host: String,
    pub expected_port: u16,
    /// Trusted family plan established by the Rust dispatch boundary. The
    /// helper-reported plan is validated against this value and can never widen it.
    pub approved_families: BTreeSet<String>,
    /// Exact pinned host-key trust evidence expected for production admission.
    pub expected_host_key: Option<crate::acquisition_envelope::VerifiedHostKey>,
    /// Independent digest pinning a genuine historical artifact. Replay mode is
    /// not qualified merely because a caller selected the replay enum.
    pub expected_envelope_sha256: Option<String>,
}

impl IgpCaptureAdmission {
    pub fn live(expected_host: impl Into<String>, expected_port: u16) -> Self {
        Self {
            mode: IgpCaptureAdmissionMode::LiveAcquisition,
            expected_host: expected_host.into(),
            expected_port,
            approved_families: IGP_FAMILY_ORDER
                .iter()
                .map(|(family, _)| (*family).to_string())
                .collect(),
            expected_host_key: None,
            expected_envelope_sha256: None,
        }
    }
    pub fn historical_replay(
        expected_host: impl Into<String>,
        expected_port: u16,
        expected_envelope_sha256: impl Into<String>,
    ) -> Self {
        Self {
            mode: IgpCaptureAdmissionMode::QualifiedHistoricalReplay,
            expected_host: expected_host.into(),
            expected_port,
            approved_families: IGP_FAMILY_ORDER
                .iter()
                .map(|(family, _)| (*family).to_string())
                .collect(),
            expected_host_key: None,
            expected_envelope_sha256: Some(expected_envelope_sha256.into()),
        }
    }
    pub fn synthetic_control() -> Self {
        Self {
            mode: IgpCaptureAdmissionMode::SyntheticControl,
            expected_host: String::new(),
            expected_port: 0,
            approved_families: BTreeSet::new(),
            expected_host_key: None,
            expected_envelope_sha256: None,
        }
    }
    pub fn with_approved_families<I, S>(mut self, families: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.approved_families = families.into_iter().map(Into::into).collect();
        self
    }
    pub fn with_expected_host_key(
        mut self,
        host_key: crate::acquisition_envelope::VerifiedHostKey,
    ) -> Self {
        self.expected_host_key = Some(host_key);
        self
    }
    fn requires_live_identity(&self) -> bool {
        self.mode != IgpCaptureAdmissionMode::SyntheticControl
    }
}

fn parse_command_envelopes(
    envelope: &Value,
) -> Result<std::collections::BTreeMap<String, RawCommandCaptureEnvelope>> {
    let commands = obj(envelope, "commands")
        .ok_or_else(|| anyhow::anyhow!("igp envelope lacks commands object"))?;
    let mut parsed = std::collections::BTreeMap::new();
    for (key, value) in commands {
        let command: RawCommandCaptureEnvelope = serde_json::from_value(value.clone())
            .with_context(|| format!("igp envelope command {key} is malformed"))?;
        if command.command_key != *key {
            bail!("igp envelope command slot/key mismatch for {key}");
        }
        parsed.insert(key.clone(), command);
    }
    Ok(parsed)
}

fn validate_igp_envelope(
    envelope: &Value,
    commands: &std::collections::BTreeMap<String, RawCommandCaptureEnvelope>,
    admission: &IgpCaptureAdmission,
) -> Result<(RawAcquisitionBatchEnvelope, String)> {
    let strict = admission.requires_live_identity();
    let batch_value = envelope
        .get("acquisition_batch")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("igp envelope lacks acquisition batch evidence"))?;
    let batch: RawAcquisitionBatchEnvelope = serde_json::from_value(batch_value)
        .context("igp acquisition batch evidence is malformed")?;
    let contract = envelope
        .get("acquisition_contract")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("igp envelope lacks acquisition contract identity"))?;
    let family_order = igp_family_order_for_contract(contract)?;
    if admission.mode == IgpCaptureAdmissionMode::LiveAcquisition
        && contract != FRR_IGP_CAPTURE_CONTRACT_V2
    {
        bail!("live IGP acquisition requires the current six-family capture contract");
    }
    let (batch_started, batch_completed) = validate_timing_pair(
        "igp acquisition batch",
        Some(batch.started_at.as_str()),
        Some(batch.completed_at.as_str()),
        Some(batch.started_at_ns),
        Some(batch.completed_at_ns),
    )?;
    if batch.atomic_snapshot {
        bail!("igp envelope cannot claim an atomic multi-command snapshot");
    }
    if strict && (batch.deadline_seconds != 40 || batch.command_deadline_seconds != Some(15)) {
        bail!("igp envelope acquisition deadlines do not match the approved helper contract");
    }
    let now_ns = crate::graph::common::now_ns();
    if batch_started > now_ns.saturating_add(IGP_CLOCK_SKEW_TOLERANCE_NS)
        || batch_completed > now_ns.saturating_add(IGP_CLOCK_SKEW_TOLERANCE_NS)
    {
        bail!("igp envelope contains contradictory future-dated acquisition evidence");
    }
    if strict {
        if envelope.get("host").and_then(Value::as_str) != Some(admission.expected_host.as_str()) {
            bail!("igp envelope host does not match the admitted acquisition target");
        }
        if envelope.get("port").and_then(Value::as_u64) != Some(u64::from(admission.expected_port))
        {
            bail!("igp envelope port does not match the admitted acquisition target");
        }
        if envelope.get("transport").and_then(Value::as_str) != Some("verified_ssh_read_only_cli") {
            bail!("igp envelope transport does not match the approved verified-SSH contract");
        }
        let host_key = envelope
            .get("host_key")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("igp envelope lacks host-key evidence"))?;
        let host_key: crate::acquisition_envelope::VerifiedHostKey =
            serde_json::from_value(host_key)
                .context("igp envelope host-key evidence is malformed")?;
        validate_host_key_evidence(&host_key, "igp")?;
        if let Some(expected) = &admission.expected_host_key
            && expected != &host_key
        {
            bail!("igp envelope host key does not match the pinned trust evidence");
        }
    }
    let expected_keys: std::collections::BTreeSet<&str> = std::iter::once(IGP_VERSION_COMMAND_KEY)
        .chain(family_order.iter().map(|(family, _)| *family))
        .collect();
    let actual_keys: std::collections::BTreeSet<&str> =
        commands.keys().map(String::as_str).collect();
    if strict && actual_keys != expected_keys {
        bail!("igp envelope command slots do not exactly match the approved fixed plan");
    }
    for key in actual_keys {
        if !expected_keys.contains(key) {
            bail!("igp envelope contains unapproved command slot {key}");
        }
    }
    if strict {
        let reported_approved: BTreeSet<&str> =
            batch.approved_families.iter().map(String::as_str).collect();
        let trusted_approved: BTreeSet<&str> = admission
            .approved_families
            .iter()
            .map(String::as_str)
            .collect();
        let supported: BTreeSet<&str> = family_order.iter().map(|(family, _)| *family).collect();
        let universally_supported: BTreeSet<&str> =
            IGP_FAMILY_ORDER.iter().map(|(family, _)| *family).collect();
        if !trusted_approved.is_subset(&universally_supported) {
            bail!("trusted IGP acquisition plan contains an unsupported family");
        }
        // A v1 artifact was captured before OSPFv3 slots existed. The current
        // default trusted plan may name the full modern family set, but only
        // the intersection with the artifact's versioned contract can apply to
        // that historical evidence. This is contract filtering, not silent
        // reinterpretation of missing OSPFv3 families as collected or failed.
        let contract_approved: BTreeSet<&str> =
            trusted_approved.intersection(&supported).copied().collect();
        if reported_approved != contract_approved {
            bail!("igp envelope approved-family plan does not match trusted acquisition admission");
        }
        for family in supported {
            let outcome = commands
                .get(family)
                .map(|c| c.outcome.as_str())
                .unwrap_or("missing");
            if !contract_approved.contains(family) && outcome != "not_attempted" {
                bail!("igp envelope executed family {family} outside the trusted acquisition plan");
            }
        }
    }
    let aggregate_output_bytes = commands.values().try_fold(0usize, |total, command| {
        total
            .checked_add(command.output.as_ref().map_or(0, String::len))
            .ok_or_else(|| anyhow::anyhow!("igp aggregate output byte accounting overflowed"))
    })?;
    if aggregate_output_bytes > MAX_IGP_AGGREGATE_OUTPUT_BYTES {
        bail!("igp envelope aggregate decoded output exceeds the bounded acquisition budget");
    }
    let mut previous_completed: Option<(&str, i64)> = None;
    for key in std::iter::once(IGP_VERSION_COMMAND_KEY)
        .chain(family_order.iter().map(|(family, _)| *family))
    {
        let Some(command) = commands.get(key) else {
            continue;
        };
        let started = command
            .started_at_ns
            .ok_or_else(|| anyhow::anyhow!("igp command {key} lacks start timing"))?;
        let completed = command
            .completed_at_ns
            .ok_or_else(|| anyhow::anyhow!("igp command {key} lacks completion timing"))?;
        if let Some((previous_key, previous_completed_at)) = previous_completed
            && started < previous_completed_at
        {
            bail!(
                "igp command {key} overlaps earlier command {previous_key}; fixed acquisition must be sequential"
            );
        }
        previous_completed = Some((key, completed));
    }
    for (key, command) in commands {
        let expected = if key == IGP_VERSION_COMMAND_KEY {
            IGP_VERSION_COMMAND
        } else {
            family_order
                .iter()
                .find(|(family, _)| family == key)
                .map(|(_, command)| *command)
                .ok_or_else(|| {
                    anyhow::anyhow!("igp envelope contains unapproved command slot {key}")
                })?
        };
        validate_command_capture(
            commands,
            key,
            expected,
            "igp",
            IGP_ENVELOPE_MAX_COMMAND_BYTES,
        )?;
        let started = command
            .started_at_ns
            .ok_or_else(|| anyhow::anyhow!("igp command {key} lacks start timing"))?;
        let completed = command
            .completed_at_ns
            .ok_or_else(|| anyhow::anyhow!("igp command {key} lacks completion timing"))?;
        if started < batch_started || completed > batch_completed {
            bail!("igp command {key} timing falls outside the acquisition batch interval");
        }
    }
    if strict {
        let version = commands.get(IGP_VERSION_COMMAND_KEY).ok_or_else(|| {
            anyhow::anyhow!("igp envelope lacks mandatory version command evidence")
        })?;
        if version.outcome != "complete" || version.output.as_deref().is_none_or(str::is_empty) {
            bail!("igp live admission lacks mandatory successful version identity evidence");
        }
        let version_json: Value =
            serde_json::from_str(version.output.as_deref().unwrap_or_default())
                .context("igp version identity output is not valid JSON")?;
        let version_release = version_json.get("version").and_then(Value::as_str);
        if version_release.is_none_or(str::is_empty)
            || envelope.get("release_raw").and_then(Value::as_str) != version_release
        {
            bail!("igp envelope contains contradictory or missing release identity evidence");
        }
    }
    let host = envelope
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or("synthetic-control");
    let batch_identity = format!("{host}:{}:{}", batch.started_at_ns, batch.completed_at_ns);
    Ok((batch, batch_identity))
}

fn empty_family_summary(
    family: &str,
    command: &str,
    outcome: &str,
    diagnostic: Option<String>,
) -> IgpFamilyNormalizationSummary {
    IgpFamilyNormalizationSummary {
        family: family.into(),
        command: command.into(),
        outcome: outcome.into(),
        entries: 0,
        positive_empty_population: false,
        command_started_at_ns: None,
        command_completed_at_ns: None,
        output_bytes: None,
        output_sha256: None,
        scope_absent_or_inactive: false,
        population_coverage: ScopedPopulationCoverage::Unknown,
        declared_scope: AcquisitionScopeContract::Unknown,
        accounting: IgpResourceAccounting::default(),
        diagnostics: diagnostic.into_iter().collect(),
    }
}

enum ParsedIgpFamily {
    Adjacency(IgpNormalization<IgpAdjacencyEvidence>),
    LinkState(IgpNormalization<LinkStateEvidence>),
}

/// Normalize the versioned fixed-command `frr_igp_capture.py` envelope under an
/// explicit admission mode. Synthetic controls receive structural validation
/// only; live/replay evidence must satisfy the fixed source, command, host-key,
/// digest, timing and release-identity contract.
pub fn parse_frr_igp_capture_envelope_admitted(
    base_context: &IgpCaptureContext,
    input: &str,
    admission: &IgpCaptureAdmission,
) -> Result<IgpCaptureNormalization> {
    let envelope_sha256 = sha256_hex(input.as_bytes());
    let envelope = parse_bounded_json_with_limit(input, MAX_IGP_ENVELOPE_BYTES, "igp envelope")?;
    if admission.mode == IgpCaptureAdmissionMode::QualifiedHistoricalReplay
        && admission.expected_envelope_sha256.as_deref() != Some(envelope_sha256.as_str())
    {
        bail!("historical IGP replay artifact does not match independently pinned provenance");
    }
    let commands = parse_command_envelopes(&envelope)?;
    let (batch, batch_identity) = validate_igp_envelope(&envelope, &commands, admission)?;
    let software_release = s(&envelope, "release_raw").or(base_context.software_release.clone());
    let mut normalization = IgpCaptureNormalization {
        adjacencies: Vec::new(),
        link_state_entries: Vec::new(),
        families: Vec::new(),
        diagnostics: Vec::new(),
    };
    let contract = envelope
        .get("acquisition_contract")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("igp envelope lacks acquisition contract identity"))?;
    let family_order = igp_family_order_for_contract(contract)?;
    for (family, command) in family_order.iter().copied() {
        let metadata = commands
            .get(family)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("missing command slot"))?;
        let outcome = metadata.outcome.clone();
        let mut summary = empty_family_summary(family, command, &outcome, None);
        summary.command_started_at_ns = metadata.started_at_ns;
        summary.command_completed_at_ns = metadata.completed_at_ns;
        summary.output_bytes = metadata.output_bytes;
        summary.output_sha256 = metadata.output_sha256.clone();
        if outcome != "complete" {
            normalization.families.push(summary);
            continue;
        }
        let output = metadata.output.clone().unwrap_or_default();
        let mut context = base_context.clone();
        // Evidence-class provenance is an output of the explicit admission
        // boundary, never a caller-supplied label. In particular, synthetic
        // parser input cannot represent itself as verified live acquisition.
        context.source_provenance = match admission.mode {
            IgpCaptureAdmissionMode::LiveAcquisition => "admitted_live_acquisition_envelope".into(),
            IgpCaptureAdmissionMode::QualifiedHistoricalReplay => {
                "qualified_historical_replay".into()
            }
            IgpCaptureAdmissionMode::SyntheticControl => "synthetic_integration_control".into(),
        };
        context.command = command.into();
        context.software_release = software_release.clone();
        context.acquired_at_ns = metadata.completed_at_ns.or(base_context.acquired_at_ns);
        context.command_started_at_ns = metadata.started_at_ns;
        context.command_completed_at_ns = metadata.completed_at_ns;
        context.ingested_at_ns = base_context.ingested_at_ns;
        context.batch_identity = Some(batch_identity.clone());
        if context.artifact_identity.is_none() {
            context.artifact_identity = Some(format!("frr-igp-envelope-sha256:{envelope_sha256}"));
        }
        let result = match family {
            "ospf_neighbors" => {
                parse_frr_ospf_neighbors(&context, &output).map(ParsedIgpFamily::Adjacency)
            }
            "ospf_lsdb" => parse_frr_ospf_lsdb(&context, &output).map(ParsedIgpFamily::LinkState),
            "ospfv3_neighbors" => {
                parse_frr_ospfv3_neighbors(&context, &output).map(ParsedIgpFamily::Adjacency)
            }
            "ospfv3_lsdb" => {
                parse_frr_ospfv3_lsdb(&context, &output).map(ParsedIgpFamily::LinkState)
            }
            "isis_neighbors" => {
                parse_frr_isis_neighbors(&context, &output).map(ParsedIgpFamily::Adjacency)
            }
            "isis_lsdb" => parse_frr_isis_lsdb(&context, &output).map(ParsedIgpFamily::LinkState),
            _ => unreachable!("fixed IGP family set"),
        };
        match result {
            Ok(parsed) => match parsed {
                ParsedIgpFamily::Adjacency(parsed) => {
                    summary.entries = parsed.entries.len();
                    summary.positive_empty_population = parsed.positive_empty_population;
                    summary.scope_absent_or_inactive = parsed.scope_absent_or_inactive;
                    summary.population_coverage = parsed.population_coverage;
                    summary.declared_scope = parsed.declared_scope;
                    summary.accounting = parsed.accounting;
                    summary.diagnostics = parsed.diagnostics;
                    normalization.adjacencies.extend(parsed.entries);
                }
                ParsedIgpFamily::LinkState(parsed) => {
                    summary.entries = parsed.entries.len();
                    summary.positive_empty_population = parsed.positive_empty_population;
                    summary.scope_absent_or_inactive = parsed.scope_absent_or_inactive;
                    summary.population_coverage = parsed.population_coverage;
                    summary.declared_scope = parsed.declared_scope;
                    summary.accounting = parsed.accounting;
                    summary.diagnostics = parsed.diagnostics;
                    normalization.link_state_entries.extend(parsed.entries);
                }
            },
            Err(error) => {
                summary.outcome = "evidence_invalid".into();
                summary.diagnostics = vec![error.to_string()];
                push_diag(
                    &mut normalization.diagnostics,
                    format!("{family} normalization failed: {error}"),
                );
            }
        }
        normalization.families.push(summary);
    }
    let _ = batch;
    Ok(normalization)
}

/// Compatibility entry point for parser/control input. Callers requiring live
/// or historical evidence must use `parse_frr_igp_capture_envelope_admitted`.
pub fn parse_frr_igp_capture_envelope(
    base_context: &IgpCaptureContext,
    input: &str,
) -> Result<IgpCaptureNormalization> {
    parse_frr_igp_capture_envelope_admitted(
        base_context,
        input,
        &IgpCaptureAdmission::synthetic_control(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn context(command: &str) -> IgpCaptureContext {
        let mut context = IgpCaptureContext::new(command, "synthetic_integration_control");
        context.canonical_device = Some("fixture-device".into());
        context.artifact_identity = Some("synthetic-fixture-v1".into());
        context.acquired_at_ns = Some(1_700_000_000_000_000_000);
        context
    }

    fn isis_lsdb_with_node_sr_fields(fields: serde_json::Map<String, Value>) -> String {
        let mut record = serde_json::json!({
            "lsp": {"id":"0000.0000.0002.00-00"},
            "seqNumber":"0x1",
            "chksum":"0xaaaa",
            "holdtime":1000,
            "extIpReach":[{
                "mtId":"Extended",
                "ipReach":"192.0.2.2/32",
                "ipReachMetric":10,
                "subtlvs":{"sr":[{"index":2,"alg":0,"flags":{"node":true,"value":false,"local":false}}]}
            }]
        });
        let object = record.as_object_mut().expect("record object");
        for (key, value) in fields {
            object.insert(key, value);
        }
        serde_json::json!({
            "areas": [{
                "area": {"name":"core"},
                "levels": [{"id": 2, "lsps": [record]}]
            }]
        })
        .to_string()
    }

    #[test]
    fn regression_isis_sr_algorithm_renderer_omission_and_malformed_population_are_not_positive_absence()
     {
        let mut fields = serde_json::Map::new();
        fields.insert(
            "segmentRoutingGb".into(),
            serde_json::json!({"ipv4":true,"globalBlockBase":16000,"globalBlockRange":1000}),
        );
        let input = isis_lsdb_with_node_sr_fields(fields);
        let parsed = parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), &input).unwrap();
        assert_eq!(
            parsed.entries[0].provenance.parser_revision, IGP_PARSER_REVISION,
            "newly normalized evidence carries the current parser revision"
        );
        let sr = parsed.entries[0]
            .segment_routing
            .as_ref()
            .expect("SRGB evidence");
        assert!(sr.algorithms.is_empty());
        assert_eq!(
            sr.algorithm_population_coverage.as_deref(),
            Some(SR_ALGORITHM_POPULATION_RENDERER_OMITTED_UNKNOWN),
            "pinned FRR omits the object when algorithm slot zero is unset; omission is not proof of protocol advertisement absence"
        );

        let mut fields = serde_json::Map::new();
        fields.insert(
            "segmentRoutingAlgorithm".into(),
            serde_json::json!("malformed"),
        );
        let input = isis_lsdb_with_node_sr_fields(fields);
        let parsed = parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), &input).unwrap();
        let sr = parsed.entries[0]
            .segment_routing
            .as_ref()
            .expect("malformed rendered algorithm evidence remains explicit");
        assert!(sr.algorithms.is_empty());
        assert_eq!(
            sr.algorithm_population_coverage.as_deref(),
            Some(SR_ALGORITHM_POPULATION_MALFORMED)
        );

        let mut fields = serde_json::Map::new();
        fields.insert(
            "segmentRoutingAlgorithm".into(),
            serde_json::json!({"0":"SPF","300":"unknown-algorithm"}),
        );
        let input = isis_lsdb_with_node_sr_fields(fields);
        let parsed = parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), &input).unwrap();
        let sr = parsed.entries[0]
            .segment_routing
            .as_ref()
            .expect("partially retained algorithm evidence");
        assert_eq!(sr.algorithms.len(), 1);
        assert_eq!(sr.algorithms[0].algorithm, 0);
        assert_eq!(
            sr.algorithm_population_coverage.as_deref(),
            Some(SR_ALGORITHM_POPULATION_POSITIVE_PARTIAL)
        );
    }

    #[test]
    fn regression_isis_sr_block_allocation_validity_is_distinct_from_label_field_encoding() {
        for (base, range, expected_diagnostic) in [
            (0u64, 10u64, "reserved MPLS label allocation"),
            (15, 10, "reserved MPLS label allocation"),
            (16_000, 0, "zero-length or overflows"),
        ] {
            let mut fields = serde_json::Map::new();
            fields.insert(
                "segmentRoutingGb".into(),
                serde_json::json!({"ipv4":true,"globalBlockBase":base,"globalBlockRange":range}),
            );
            fields.insert(
                "segmentRoutingAlgorithm".into(),
                serde_json::json!({"0":"SPF"}),
            );
            let input = isis_lsdb_with_node_sr_fields(fields);
            let parsed = parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), &input).unwrap();
            let sr = parsed.entries[0]
                .segment_routing
                .as_ref()
                .expect("algorithm evidence remains even when SRGB is invalid");
            assert!(sr.srgb.is_none());
            assert!(
                parsed
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.contains(expected_diagnostic)),
                "expected diagnostic {expected_diagnostic:?} in {:?}",
                parsed.diagnostics
            );
        }
    }

    #[test]
    fn ospf_neighbors_preserve_two_way_and_full_states() {
        let input = r#"{"default":{"vrfName":"default","neighbors":{"192.0.2.2":[{"ifaceAddress":"10.0.0.1","ifaceName":"eth1","nbrState":"Full/-","converged":"Full","role":"DR","nbrPriority":1,"deadTimeMsecs":40000,"upTimeInMsec":1000}],"192.0.2.3":[{"ifaceAddress":"10.0.0.2","ifaceName":"eth1","nbrState":"2-Way/-","converged":"2-Way","role":"DROther","nbrPriority":1}]}}}"#;
        let parsed = parse_frr_ospf_neighbors(&context(FRR_OSPF_NEIGHBOR_COMMAND), input).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].state.as_deref(), Some("Full/-"));
        assert_eq!(parsed.entries[1].state.as_deref(), Some("2-Way/-"));
        assert_eq!(
            parsed.entries[1].ospf.as_ref().unwrap().role.as_deref(),
            Some("DROther")
        );
        assert_eq!(
            parsed.entries[0].evidence_class,
            IgpEvidenceClass::DirectlyObservedAdjacency
        );
    }

    #[test]
    fn isis_neighbor_identity_is_not_reclassified_as_system_id() {
        let input = r#"{"areas":[{"area":{"name":"core"},"circuits":[{"adj":"leaf-1","interface":{"name":"eth1","state":"Up","circuit-type":"level-2-only","snpa":"2020.2020.2020.03","topologies":{"topo-0":"ipv4-unicast"},"speaks":"IPv4"},"level":2,"expires-in":"00:00:09"}]}]}"#;
        let parsed = parse_frr_isis_neighbors(&context(FRR_ISIS_NEIGHBOR_COMMAND), input).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        let entry = &parsed.entries[0];
        assert_eq!(entry.remote_adjacency_identity, "leaf-1");
        assert_eq!(
            entry.remote_identity_kind,
            "frr_isis_adjacency_label_hostname_or_system_id"
        );
        assert_eq!(entry.isis.as_ref().unwrap().neighbor_system_id, None);
        assert_eq!(entry.isis.as_ref().unwrap().level, Some(2));
        assert_eq!(
            entry.isis.as_ref().unwrap().remaining_holdtime_seconds,
            Some(9)
        );
    }

    #[test]
    fn malformed_and_deep_json_are_rejected_without_panic() {
        assert!(parse_frr_ospf_neighbors(&context(FRR_OSPF_NEIGHBOR_COMMAND), "{").is_err());
        let deep = "[".repeat(MAX_JSON_DEPTH + 2) + &"]".repeat(MAX_JSON_DEPTH + 2);
        assert!(parse_frr_ospf_neighbors(&context(FRR_OSPF_NEIGHBOR_COMMAND), &deep).is_err());
    }

    #[test]
    fn ospf_lsdb_preserves_advertised_links_and_boundary() {
        let input = r#"{"default":{"vrfName":"default","routerLinkStates":{"areas":{"0.0.0.0":[{"lsaAge":42,"lsaType":"router","linkStateId":"192.0.2.1","advertisingRouter":"192.0.2.1","lsaSeqNumber":"0x80000001","routerLinks":{"link0":[{"linkType":"pointToPoint","linkId":"192.0.2.2","linkData":"10.0.0.1","metric":10}]}}]}}}}"#;
        let parsed = parse_frr_ospf_lsdb(&context(FRR_OSPF_LSDB_COMMAND), input).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        let entry = &parsed.entries[0];
        assert_eq!(entry.evidence_boundary, IGP_EVIDENCE_BOUNDARY);
        assert_eq!(entry.area.as_deref(), Some("0.0.0.0"));
        assert_eq!(entry.age_seconds, Some(42));
        assert_eq!(entry.advertised_relationships.len(), 1);
        assert_eq!(entry.advertised_relationships[0].metric, Some(10));
        assert_eq!(
            entry.advertised_relationships[0].relationship_type,
            "point_to_point"
        );
    }

    #[test]
    fn isis_lsdb_preserves_level_sequence_metric_prefix_and_extensions() {
        let input = r#"{"areas":[{"area":{"name":"core"},"levels":[{"id":2,"lsps":[{"lsp":{"id":"0000.0000.0002.00-00","ownLSP":true},"pduLen":120,"seqNumber":"0x00000004","chksum":"0xaaaa","holdtime":1100,"attPOl":"0/0/0","segmentRoutingGb":{"ipv4":true,"ipv6":true,"globalBlockBase":100,"globalBlockRange":900},"segmentRoutingLb":{"globalBlockBase":900,"globalBlockRange":100},"segmentRoutingAlgorithm":{"0":"SPF","1":"Strict SPF"},"msd":12,"extReach":[{"mtId":"Extended","id":"0000.0000.0001.00","metric":10,"teMetric":20,"admGroup":"0x4","maxBandwithBytesSec":"125000000","maxResBandwithBytesSec":"100000000","unrsvBandwithBytesSec":{"0":"100000000","1":"90000000"},"avgDelay":{"delay":"Normal","microSec":25},"maxMinDelay":{"delay":"Normal","microSec":"20 / 40"},"delayVariationMicroSec":7,"linkPacketLoss":{"loss":"Normal","percentage":"0.001"},"adjSid":[{"sid":24001,"weight":0,"flagF":false,"flagB":false,"flagV":true,"flagL":true,"flagS":false,"flagP":false}]}],"extIpReach":[{"mtId":"Extended","ipReach":"192.0.2.2/32","ipReachMetric":10,"subtlvs":{"sr":[{"index":2,"alg":0,"flags":{"node":true,"noPHP":false,"explicitNull":false,"value":false,"local":false,"readvertised":false}}]}}]}]}]}]}"#;
        let parsed = parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), input).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        let entry = &parsed.entries[0];
        assert_eq!(entry.level, Some(2));
        assert_eq!(entry.sequence.as_deref(), Some("0x00000004"));
        assert_eq!(entry.remaining_lifetime_seconds, Some(1100));
        assert_eq!(entry.advertised_relationships[0].metric, Some(10));
        assert!(
            !entry.advertised_relationships[0]
                .extensions
                .contains_key("adjSid"),
            "typed Adj-SID evidence must not be duplicated as raw extension JSON"
        );
        assert_eq!(entry.reachability_prefixes[0].prefix, "192.0.2.2/32");
        assert_eq!(entry.reachability_prefixes[0].external, None);
        assert_eq!(entry.sequence_number, Some(4));
        assert_eq!(entry.checksum.as_deref(), Some("0xaaaa"));
        assert_eq!(entry.pseudonode_id.as_deref(), Some("00"));
        assert_eq!(entry.fragment_id.as_deref(), Some("00"));
        assert!(
            !entry.reachability_prefixes[0]
                .extensions
                .contains_key("subtlvs"),
            "typed Prefix-SID evidence must not be duplicated inside raw subtlvs"
        );
        let node_sr = entry.segment_routing.as_ref().expect("node SR capability");
        assert_eq!(
            node_sr.srgb.as_ref().map(|block| (block.base, block.range)),
            Some((100, 900))
        );
        assert_eq!(
            node_sr.srlb.as_ref().map(|block| (block.base, block.range)),
            Some((900, 100))
        );
        assert_eq!(node_sr.node_msd, Some(12));
        assert_eq!(node_sr.algorithms.len(), 2);
        let relationship = &entry.advertised_relationships[0];
        let te = relationship
            .traffic_engineering
            .as_ref()
            .expect("typed TE evidence");
        assert_eq!(te.metric, Some(20));
        assert_eq!(te.administrative_group.as_deref(), Some("0x4"));
        assert_eq!(te.maximum_bandwidth_bytes_per_second, Some(125000000.0));
        assert_eq!(
            te.unreserved_bandwidth_bytes_per_second_by_priority,
            vec![(0, 100000000.0), (1, 90000000.0)]
        );
        assert_eq!(
            te.unreserved_bandwidth_priority_population_complete,
            Some(false),
            "two observed priorities are evidence, not a complete eight-priority population"
        );
        assert_eq!(te.average_delay_microseconds, Some(25));
        assert_eq!(te.minimum_delay_microseconds, Some(20));
        assert_eq!(te.maximum_delay_microseconds, Some(40));
        assert_eq!(te.delay_variation_microseconds, Some(7));
        assert_eq!(te.link_packet_loss_percentage, Some(0.001));
        let link_sr = relationship
            .segment_routing
            .as_ref()
            .expect("typed adjacency SID");
        assert_eq!(link_sr.adjacency_sids.len(), 1);
        assert_eq!(link_sr.adjacency_sids[0].sid, 24001);
        assert_eq!(link_sr.adjacency_sids[0].sid_semantics, "mpls_label");
        let prefix_sr = entry.reachability_prefixes[0]
            .segment_routing
            .as_ref()
            .expect("typed prefix SID");
        assert_eq!(prefix_sr.prefix_sids.len(), 1);
        assert_eq!(prefix_sr.prefix_sids[0].value, 2);
        assert_eq!(
            prefix_sr.prefix_sids[0].sid_semantics,
            "index_resolution_scope_unestablished"
        );
        assert_eq!(prefix_sr.prefix_sids[0].algorithm, Some(0));
    }

    #[test]
    fn isis_typed_te_and_sr_invalid_semantics_are_explicit_and_bounded() {
        let input = serde_json::json!({
            "areas": [{
                "area": {"name":"core"},
                "levels": [{
                    "id": 2,
                    "lsps": [{
                        "lsp": {"id":"0000.0000.0002.00-00"},
                        "seqNumber":"0x1",
                        "chksum":"0xaaaa",
                        "holdtime":1000,
                        "segmentRoutingGb":{"ipv4":true,"globalBlockBase":1000000,"globalBlockRange":100000},
                        "segmentRoutingAlgorithm":{"0":"SPF","300":"unknown-algorithm"},
                        "msd":8,
                        "extReach":[{
                            "mtId":"Extended",
                            "id":"0000.0000.0001.00",
                            "metric":10,
                            "teMetric":16777216,
                            "maxBandwithBytesSec":"-1",
                            "unrsvBandwithBytesSec":{"0":"100000000","7":"90000000","8":"-1"},
                            "linkPacketLoss":{"loss":"Normal","percentage":"101"},
                            "adjSid":[{"sid":24001,"weight":0,"flagF":false,"flagB":false,"flagL":false,"flagS":false,"flagP":false,"flagX":true}]
                        }],
                        "extIpReach":[{
                            "mtId":"Extended",
                            "ipReach":"192.0.2.2/32",
                            "ipReachMetric":10,
                            "subtlvs":{"sr":[{"label":24010,"index":10,"alg":300,"flags":{"node":true,"unknownPrefixFlag":true}}]}
                        }]
                    }]
                }]
            }]
        })
        .to_string();
        let parsed = parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), &input).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        let entry = &parsed.entries[0];
        let node_sr = entry.segment_routing.as_ref().expect("node MSD evidence");
        assert!(
            node_sr.srgb.is_none(),
            "overflowing SRGB must not be validated"
        );
        assert_eq!(
            node_sr.node_msd_type.as_deref(),
            Some("source_untyped_maximum_sid_depth")
        );
        let relationship = &entry.advertised_relationships[0];
        let te = relationship
            .traffic_engineering
            .as_ref()
            .expect("typed TE evidence");
        assert_eq!(te.metric, None);
        assert_eq!(te.maximum_bandwidth_bytes_per_second, None);
        assert_eq!(te.link_packet_loss_percentage, None);
        assert_eq!(
            te.unreserved_bandwidth_priority_population_complete,
            Some(false)
        );
        assert_eq!(te.invalid_unreserved_bandwidth_priorities, vec!["8"]);
        assert_eq!(
            te.unreserved_bandwidth_bytes_per_second_by_priority.len(),
            2
        );
        let adj = &relationship
            .segment_routing
            .as_ref()
            .expect("adjacency SID")
            .adjacency_sids[0];
        assert_eq!(adj.sid_semantics, "unknown_flag_dependent");
        assert!(
            adj.flags
                .unknown_flags
                .iter()
                .any(|flag| flag.starts_with("flagX="))
        );
        assert!(!relationship.extensions.contains_key("adjSid"));
        let prefix_sid = &entry.reachability_prefixes[0]
            .segment_routing
            .as_ref()
            .expect("prefix SID")
            .prefix_sids[0];
        assert_eq!(prefix_sid.sid_semantics, "contradictory_label_and_index");
        assert_eq!(prefix_sid.value, 24010);
        assert_eq!(prefix_sid.conflicting_alternate_value, Some(10));
        assert_eq!(prefix_sid.algorithm, None);
        assert_eq!(prefix_sid.algorithm_raw, Some(300));
        assert!(
            prefix_sid
                .flags
                .unknown_flags
                .iter()
                .any(|flag| flag.starts_with("unknownPrefixFlag="))
        );
        assert!(
            !entry.reachability_prefixes[0]
                .extensions
                .contains_key("subtlvs")
        );
        for expected in [
            "exceeds the source/protocol numeric bound",
            "negative, non-finite or malformed",
            "priority population is incomplete or invalid",
            "overflows or exceeds the MPLS label space",
            "contradictory label and index",
        ] {
            assert!(
                parsed
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.contains(expected)),
                "missing diagnostic {expected}: {:?}",
                parsed.diagnostics
            );
        }
    }

    #[test]
    fn isis_te_alias_index_duplicate_and_anomaly_evidence_is_explicit() {
        let input = serde_json::json!({
            "areas": [{
                "area": {"name":"core"},
                "levels": [{
                    "id": 2,
                    "lsps": [{
                        "lsp": {"id":"0000.0000.0002.00-00"},
                        "seqNumber":"0x1",
                        "chksum":"0xaaaa",
                        "holdtime":1000,
                        "extReach":[{
                            "id":"0000.0000.0001.00",
                            "metric":10,
                            "admGroup":"0x1",
                            "adminGroup":"0x2",
                            "extendedAdminGroup":{"0":"0x1","2":"0x4","02":"0x8","bad":"0x1"},
                            "maxBandwithBytesSec":"100",
                            "maxBandwidthBytesSec":100.0,
                            "maxResBandwithBytesSec":"10",
                            "maxResBandwidthBytesSec":"20",
                            "unrsvBandwithBytesSec":{"0":"100","00":100,"1":"10","01":"20","2":"30"},
                            "avgDelay":{"delay":"Unrecognized","microSec":25},
                            "adjSid":[
                                {"sid":10,"flagV":false,"flagL":false},
                                {"sid":11,"flagV":true,"flagL":false},
                                {"sid":12,"flagV":"yes","flagL":false}
                            ]
                        },{
                            "id":"0000.0000.0003.00",
                            "metric":10,
                            "admGroup":"0x1",
                            "adminGroup":"malformed",
                            "maxBandwithBytesSec":"100",
                            "maxBandwidthBytesSec":"malformed"
                        }]
                    }]
                }]
            }]
        })
        .to_string();
        let parsed = parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), &input).unwrap();
        let te = parsed.entries[0].advertised_relationships[0]
            .traffic_engineering
            .as_ref()
            .expect("typed TE evidence");
        assert_eq!(te.administrative_group, None);
        assert_eq!(
            te.administrative_group_alias_state.as_deref(),
            Some("contradictory")
        );
        assert_eq!(te.administrative_group_alias_observations.len(), 2);
        assert_eq!(te.maximum_bandwidth_bytes_per_second, Some(100.0));
        assert_eq!(
            te.maximum_bandwidth_alias_state.as_deref(),
            Some("equivalent_duplicate_representation")
        );
        assert_eq!(te.maximum_reservable_bandwidth_bytes_per_second, None);
        assert_eq!(
            te.maximum_reservable_bandwidth_alias_state.as_deref(),
            Some("contradictory")
        );
        assert_eq!(te.extended_administrative_group_words.len(), 1);
        assert_eq!(te.extended_administrative_group_words[0].word_index, 0);
        assert_eq!(te.extended_administrative_group_words[0].value, 1);
        assert!(
            te.extended_administrative_group_missing_indices
                .contains(&1),
            "sparse word indices must not be compacted: {:?}",
            te.extended_administrative_group_missing_indices
        );
        assert_eq!(te.extended_administrative_group_conflicts.len(), 1);
        assert_eq!(te.extended_administrative_group_conflicts[0].word_index, 2);
        assert!(
            te.extended_administrative_group_malformed
                .iter()
                .any(|item| item.starts_with("bad="))
        );
        assert_eq!(
            te.unreserved_bandwidth_bytes_per_second_by_priority,
            vec![(0, 100.0), (2, 30.0)]
        );
        assert_eq!(te.conflicting_unreserved_bandwidth_priorities.len(), 1);
        assert_eq!(
            te.conflicting_unreserved_bandwidth_priorities[0].priority,
            1
        );
        assert_eq!(
            te.unreserved_bandwidth_priority_population_complete,
            Some(false)
        );
        assert_eq!(te.average_delay_microseconds, Some(25));
        assert_eq!(
            te.average_delay_anomalous, None,
            "unrecognized anomaly state is unknown evidence, never false"
        );
        assert!(
            te.invalid_or_unknown_fields
                .iter()
                .any(|field| field.contains("unknown_anomaly_state"))
        );

        let mixed_alias_te = parsed.entries[0].advertised_relationships[1]
            .traffic_engineering
            .as_ref()
            .expect("mixed malformed/valid alias evidence");
        assert_eq!(mixed_alias_te.administrative_group, None);
        assert_eq!(
            mixed_alias_te.administrative_group_alias_state.as_deref(),
            Some("malformed"),
            "a malformed alias must not be hidden by a valid alias"
        );
        assert_eq!(mixed_alias_te.maximum_bandwidth_bytes_per_second, None);
        assert_eq!(
            mixed_alias_te.maximum_bandwidth_alias_state.as_deref(),
            Some("malformed")
        );

        let sids = &parsed.entries[0].advertised_relationships[0]
            .segment_routing
            .as_ref()
            .expect("typed adjacency SID evidence")
            .adjacency_sids;
        assert_eq!(sids.len(), 3);
        assert_eq!(
            sids[0].sid_semantics,
            "index_resolution_scope_unestablished"
        );
        assert_eq!(
            sids[0].representation_flag_consistency,
            "consistent_index_form"
        );
        assert_eq!(
            sids[1].representation_flag_consistency,
            "protocol_invalid_v_l_combination"
        );
        assert_eq!(
            sids[1].resolution_eligibility,
            "not_resolution_eligible_protocol_invalid_flags"
        );
        assert_eq!(
            sids[2].representation_flag_consistency,
            "flags_uninterpretable"
        );
        assert!(
            sids[2]
                .flags
                .malformed_known_flags
                .iter()
                .any(|flag| flag.starts_with("flagV="))
        );
    }

    #[test]
    fn typed_extension_omissions_invalidate_complete_population_accounting() {
        let mut normalization = IgpNormalization::<LinkStateEvidence>::new("{}");
        normalization.positive_empty_population = true;
        normalization.accounting.typed_extension_items_omitted = 1;
        normalization.accounting.typed_extension_bytes_omitted = 8;
        normalization.finalize_population_accounting(false);
        assert_eq!(
            normalization.population_coverage,
            ScopedPopulationCoverage::Unknown,
            "typed evidence omission with no retained denominator cannot be complete or positive-empty"
        );
        assert!(!normalization.positive_empty_population);
    }

    #[test]
    fn ospfv3_network_lsa_rejects_invalid_interface_id_identity() {
        let input = r#"{"areaScopedLinkStateDb":[{"areaId":"0.0.0.0","lsa":[{"age":1,"type":"Network","linkStateId":"not-an-interface-id","advertisingRouter":"192.0.2.2","lsSequenceNumber":1,"checksum":2,"length":60,"attachedRouter":["192.0.2.1"]}]}],"interfaceScopedLinkStateDb":[],"asScopedLinkStateDb":[]}"#;
        let parsed = parse_frr_ospfv3_lsdb(&context(FRR_OSPFV3_LSDB_COMMAND), input).unwrap();
        assert!(parsed.entries.is_empty());
        assert!(
            parsed
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.contains("Network-LSA linkStateId"))
        );
        assert_ne!(
            parsed.population_coverage,
            ScopedPopulationCoverage::Complete
        );
    }

    #[test]
    fn ospfv3_neighbors_preserve_link_local_identity_without_inventing_instance_id() {
        let input = r#"{"192.0.2.2%eth1":{"area":"0.0.0.0","interface":"eth1","interfaceIndex":5,"neighborInterfaceIndex":6,"localLinkLocalAddress":"fe80::1","linkLocalAddress":"fe80::2","neighborState":"Full","neighborStateDuration":"00:01:00","neighborDRouter":"192.0.2.2","neighborBdRouter":"192.0.2.1","dbDescStatus":"Slave","dbDescSeqNumber":1234}}"#;
        let parsed =
            parse_frr_ospfv3_neighbors(&context(FRR_OSPFV3_NEIGHBOR_COMMAND), input).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        let entry = &parsed.entries[0];
        assert_eq!(entry.protocol, IgpProtocol::Ospfv3);
        assert_eq!(entry.network_instance.as_deref(), Some("default"));
        assert_eq!(entry.remote_adjacency_identity, "192.0.2.2");
        assert_eq!(entry.remote_identity_kind, "ospf_neighbor_router_id");
        assert_eq!(entry.local_interface_name.as_deref(), Some("eth1"));
        assert_eq!(entry.local_interface_address.as_deref(), Some("fe80::1"));
        assert_eq!(entry.remote_interface_address.as_deref(), Some("fe80::2"));
        assert_eq!(entry.state.as_deref(), Some("Full"));
        assert_eq!(
            entry.ospf.as_ref().unwrap().area_id.as_deref(),
            Some("0.0.0.0")
        );
        assert!(
            entry
                .missing_or_invalid_fields
                .iter()
                .any(|field| field == "ospfv3_instance_id_not_exposed_by_source")
        );
        assert_eq!(
            entry.identity_completeness,
            IgpIdentityCompleteness::ProtocolIdentityPartiallyEstablished
        );

        let empty =
            parse_frr_ospfv3_neighbors(&context(FRR_OSPFV3_NEIGHBOR_COMMAND), "{}").unwrap();
        assert!(!empty.positive_empty_population);
        assert_eq!(empty.population_coverage, ScopedPopulationCoverage::Unknown);
        assert!(
            empty
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.contains("does not establish active protocol scope"))
        );
    }

    #[test]
    fn ospfv3_neighbor_rejects_malformed_non_link_local_and_overlapping_addresses() {
        for (local, remote, expected) in [
            (
                "not-an-address",
                "fe80::2",
                "invalid_local_link_local_address",
            ),
            ("2001:db8::1", "fe80::2", "invalid_local_link_local_address"),
            ("fe80::1", "192.0.2.2", "invalid_remote_link_local_address"),
            ("fe80::1", "fe80::1", "ospfv3_link_local_identity_overlap"),
            (
                "fe80::1%eth2",
                "fe80::2",
                "ospfv3_link_local_zone_contradicts_interface",
            ),
            (
                "fe80::1%eth1",
                "fe80::1%eth1",
                "ospfv3_link_local_identity_overlap",
            ),
        ] {
            let input = format!(
                r#"{{"192.0.2.2%eth1":{{"area":"0.0.0.0","interface":"eth1","interfaceIndex":5,"neighborInterfaceIndex":6,"localLinkLocalAddress":"{local}","linkLocalAddress":"{remote}","neighborState":"Full"}}}}"#
            );
            let parsed =
                parse_frr_ospfv3_neighbors(&context(FRR_OSPFV3_NEIGHBOR_COMMAND), &input).unwrap();
            assert!(
                parsed.entries[0]
                    .missing_or_invalid_fields
                    .iter()
                    .any(|field| field == expected),
                "expected {expected} in {:?}",
                parsed.entries[0].missing_or_invalid_fields
            );
        }
    }

    #[test]
    fn ospfv3_link_lsas_on_distinct_interfaces_have_distinct_lsdb_identities() {
        let input = r#"{"areaScopedLinkStateDb":[],"interfaceScopedLinkStateDb":[
          {"areaId":"0.0.0.0","interface":"eth1","lsa":[{"age":1,"type":"Link","linkStateId":"0.0.0.3","advertisingRouter":"192.0.2.1","lsSequenceNumber":1,"checksum":1,"length":64,"linkLocalAddress":"fe80::1","prefix":[]}]},
          {"areaId":"0.0.0.0","interface":"eth2","lsa":[{"age":1,"type":"Link","linkStateId":"0.0.0.3","advertisingRouter":"192.0.2.1","lsSequenceNumber":1,"checksum":1,"length":64,"linkLocalAddress":"fe80::2","prefix":[]}]}
        ],"asScopedLinkStateDb":[]}"#;
        let parsed = parse_frr_ospfv3_lsdb(&context(FRR_OSPFV3_LSDB_COMMAND), input).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_ne!(
            lsdb_identity_key(&parsed.entries[0]),
            lsdb_identity_key(&parsed.entries[1]),
            "local-link flooding scope interface identity must participate in LSDB identity"
        );
        assert_eq!(parsed.accounting.conflicting_identities, 0);
    }

    #[test]
    fn ospfv3_neighbor_interface_key_contradiction_is_not_positive_evidence() {
        let input = r#"{"192.0.2.2%eth1":{"area":"0.0.0.0","interface":"eth2","localLinkLocalAddress":"fe80::1","linkLocalAddress":"fe80::2","neighborState":"Full"}}"#;
        let parsed =
            parse_frr_ospfv3_neighbors(&context(FRR_OSPFV3_NEIGHBOR_COMMAND), input).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        assert!(
            parsed
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.contains("interface identity is contradictory"))
        );
        assert_eq!(
            parsed.population_coverage,
            ScopedPopulationCoverage::Partial
        );
    }

    #[test]
    fn ospfv3_lsdb_preserves_ipv6_scopes_interface_ids_and_reachability_separation() {
        let input = r#"{
          "areaScopedLinkStateDb":[{"areaId":"0.0.0.0","lsa":[
            {"age":10,"type":"Router","linkStateId":"0.0.0.1","advertisingRouter":"192.0.2.1","lsSequenceNumber":2147483649,"checksum":123,"length":88,"duration":"00:00:10","bits":"--","options":"V6|E|R","lsaDescription":[
              {"type":"Point-To-Point","metric":10,"interfaceId":"0.0.0.5","neighborInterfaceId":"0.0.0.6","neighborRouterId":"192.0.2.2"},
              {"type":"Transit-Network","metric":20,"interfaceId":"0.0.0.7","neighborInterfaceId":"0.0.0.8","neighborRouterId":"192.0.2.3"}
            ]},
            {"age":11,"type":"Intra-Prefix","linkStateId":"0.0.0.2","advertisingRouter":"192.0.2.1","lsSequenceNumber":2147483650,"checksum":124,"length":72,"duration":"00:00:11","numberOfPrefix":1,"reference":"Router","referenceId":"0.0.0.1","referenceAdv":"192.0.2.1","prefix":[{"prefixOption":"-","prefix":"2001:db8::/32","metric":10}]}
          ]}],
          "interfaceScopedLinkStateDb":[{"areaId":"0.0.0.0","interface":"eth1","lsa":[
            {"age":12,"type":"Link","linkStateId":"0.0.0.3","advertisingRouter":"192.0.2.1","lsSequenceNumber":2147483651,"checksum":125,"length":76,"duration":"00:00:12","priority":1,"options":"V6|E|R","linkLocalAddress":"fe80::1","numberOfPrefix":1,"prefix":[{"prefixOption":"-","prefix":"2001:db8:1::/64"}]}
          ]}],
          "asScopedLinkStateDb":[{"lsa":[
            {"age":13,"type":"AS-External","linkStateId":"0.0.0.4","advertisingRouter":"192.0.2.1","lsSequenceNumber":2147483652,"checksum":126,"length":64,"duration":"00:00:13","bits":"E--","metric":20,"prefixOptions":"-","referenceLsType":0,"prefix":"2001:db8:100::/48","forwardingAddressPresent":false,"tagPresent":false}
          ]}]
        }"#;
        let parsed = parse_frr_ospfv3_lsdb(&context(FRR_OSPFV3_LSDB_COMMAND), input).unwrap();
        assert_eq!(parsed.entries.len(), 4);
        assert!(
            parsed
                .entries
                .iter()
                .all(|entry| entry.protocol == IgpProtocol::Ospfv3)
        );
        assert!(
            parsed
                .entries
                .iter()
                .all(|entry| entry.network_instance.as_deref() == Some("default"))
        );
        let router = parsed
            .entries
            .iter()
            .find(|entry| entry.lsa_type.as_deref() == Some("router"))
            .unwrap();
        assert_eq!(router.flooding_scope.as_deref(), Some("area"));
        assert_eq!(router.sequence_number, Some(2147483649));
        assert_eq!(router.advertised_relationships.len(), 2);
        assert_eq!(
            router.advertised_relationships[0].remote_identity,
            "192.0.2.2"
        );
        assert_eq!(router.advertised_relationships[0].metric, Some(10));
        assert_eq!(
            router.advertised_relationships[0]
                .extensions
                .get("localInterfaceId")
                .and_then(Value::as_str),
            Some("5")
        );
        assert_eq!(
            router.advertised_relationships[1].remote_identity,
            "192.0.2.3/8"
        );
        assert!(
            router
                .missing_or_invalid_fields
                .iter()
                .any(|field| field == "ospfv3_instance_id_not_exposed_by_source")
        );

        let intra = parsed
            .entries
            .iter()
            .find(|entry| entry.lsa_type.as_deref() == Some("intra_area_prefix"))
            .unwrap();
        assert_eq!(intra.reachability_prefixes.len(), 1);
        assert_eq!(intra.reachability_prefixes[0].prefix, "2001:db8::/32");
        assert_eq!(
            intra.reachability_prefixes[0].address_family.as_deref(),
            Some("ipv6-unicast")
        );
        assert_eq!(intra.reachability_prefixes[0].external, Some(false));

        let link = parsed
            .entries
            .iter()
            .find(|entry| entry.lsa_type.as_deref() == Some("link"))
            .unwrap();
        assert_eq!(link.flooding_scope.as_deref(), Some("local_link"));
        assert!(link.reachability_prefixes.is_empty());
        assert!(link.extensions.contains_key("linkScopedPrefixEvidence"));
        assert_eq!(
            link.extensions
                .get("linkLocalAddress")
                .and_then(Value::as_str),
            Some("fe80::1")
        );
        assert_eq!(
            link.extensions
                .get("linkScopedInterface")
                .and_then(Value::as_str),
            Some("eth1")
        );

        let external = parsed
            .entries
            .iter()
            .find(|entry| entry.lsa_type.as_deref() == Some("as_external"))
            .unwrap();
        assert_eq!(
            external.flooding_scope.as_deref(),
            Some("autonomous_system")
        );
        assert_eq!(external.area, None);
        assert_eq!(
            external.reachability_prefixes[0].prefix,
            "2001:db8:100::/48"
        );
        assert_eq!(external.reachability_prefixes[0].external, Some(true));
        assert_eq!(
            external
                .extensions
                .get("frrLsaType")
                .and_then(Value::as_str),
            Some("AS-External")
        );
    }

    #[test]
    fn ospfv3_lsdb_rejects_noncanonical_ipv6_reachability_without_positive_empty() {
        let input = r#"{"areaScopedLinkStateDb":[{"areaId":"0.0.0.0","lsa":[{"age":1,"type":"Intra-Prefix","linkStateId":"0.0.0.1","advertisingRouter":"192.0.2.1","lsSequenceNumber":1,"checksum":1,"length":1,"prefix":[{"prefix":"2001:db8::1/32","metric":10}]}]}],"interfaceScopedLinkStateDb":[],"asScopedLinkStateDb":[]}"#;
        let parsed = parse_frr_ospfv3_lsdb(&context(FRR_OSPFV3_LSDB_COMMAND), input).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        assert!(parsed.entries[0].reachability_prefixes.is_empty());
        assert!(
            parsed
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.contains("invalid or noncanonical"))
        );
        assert!(!parsed.positive_empty_population);
        assert_eq!(
            parsed.population_coverage,
            ScopedPopulationCoverage::Partial
        );
    }

    fn command_json(
        key: &str,
        command: &str,
        outcome: &str,
        output: Option<&str>,
        started_ns: i64,
        completed_ns: i64,
    ) -> Value {
        let started = chrono::DateTime::from_timestamp_nanos(started_ns).to_rfc3339();
        let completed = chrono::DateTime::from_timestamp_nanos(completed_ns).to_rfc3339();
        let mut value = serde_json::json!({
            "command_key": key,
            "command": command,
            "outcome": outcome,
            "started_at": started,
            "completed_at": completed,
            "started_at_ns": started_ns,
            "completed_at_ns": completed_ns,
        });
        if let Some(output) = output {
            value["output"] = Value::String(output.into());
            value["output_bytes"] = Value::from(output.len());
            value["output_sha256"] = Value::String(sha256_hex(output.as_bytes()));
        }
        value
    }

    fn synthetic_envelope(commands: Vec<(String, Value)>) -> String {
        let mut commands = commands.into_iter().collect::<Map<String, Value>>();
        for (key, command, started, completed) in [
            ("ospfv3_neighbors", FRR_OSPFV3_NEIGHBOR_COMMAND, 501, 601),
            ("ospfv3_lsdb", FRR_OSPFV3_LSDB_COMMAND, 601, 701),
        ] {
            commands
                .entry(key.to_string())
                .or_insert_with(|| command_json(key, command, "failed", None, started, completed));
        }
        serde_json::json!({
            "host":"fixture-device",
            "port":22,
            "transport":"verified_ssh_read_only_cli",
            "host_key":{"algorithm":"ssh-ed25519","sha256":"SHA256:fixture"},
            "acquisition_contract":FRR_IGP_CAPTURE_CONTRACT,
            "acquisition_batch":{
                "started_at":chrono::DateTime::from_timestamp_nanos(100).to_rfc3339(),
                "started_at_ns":100,
                "completed_at":chrono::DateTime::from_timestamp_nanos(1000).to_rfc3339(),
                "completed_at_ns":1000,
                "deadline_seconds":40,
                "command_deadline_seconds":15,
                "atomic_snapshot":false,
                "approved_families":["ospf_neighbors","ospf_lsdb","ospfv3_neighbors","ospfv3_lsdb","isis_neighbors","isis_lsdb"]
            },
            "commands":commands,
            "release_raw":"FRRouting 10.1"
        })
        .to_string()
    }

    #[test]
    fn capture_envelope_preserves_command_times_and_rejects_digest_mismatch() {
        let empty = r#"{"default":{"neighbors":{}}}"#;
        let envelope = synthetic_envelope(vec![
            (
                "ospf_neighbors".into(),
                command_json(
                    "ospf_neighbors",
                    FRR_OSPF_NEIGHBOR_COMMAND,
                    "complete",
                    Some(empty),
                    101,
                    201,
                ),
            ),
            (
                "ospf_lsdb".into(),
                command_json(
                    "ospf_lsdb",
                    FRR_OSPF_LSDB_COMMAND,
                    "unsupported",
                    None,
                    201,
                    301,
                ),
            ),
            (
                "isis_neighbors".into(),
                command_json(
                    "isis_neighbors",
                    FRR_ISIS_NEIGHBOR_COMMAND,
                    "complete",
                    Some(r#"{"areas":[{"area":"core","circuits":[]}]}"#),
                    701,
                    801,
                ),
            ),
            (
                "isis_lsdb".into(),
                command_json(
                    "isis_lsdb",
                    FRR_ISIS_LSDB_COMMAND,
                    "not_attempted",
                    None,
                    801,
                    801,
                ),
            ),
        ]);
        let parsed = parse_frr_igp_capture_envelope(&context("envelope"), &envelope).unwrap();
        assert!(parsed.families[0].positive_empty_population);
        assert_eq!(parsed.families[1].outcome, "unsupported");
        assert_eq!(parsed.families[0].command_started_at_ns, Some(101));
        assert_eq!(parsed.families[0].command_completed_at_ns, Some(201));
        assert_eq!(parsed.adjacencies.len(), 0);
        assert_eq!(
            parsed.families[0].population_coverage,
            ScopedPopulationCoverage::Complete
        );
        assert_eq!(
            parsed.families[0].declared_scope,
            AcquisitionScopeContract::CompleteScopedTable
        );

        let mut bad = command_json(
            "ospf_neighbors",
            FRR_OSPF_NEIGHBOR_COMMAND,
            "complete",
            Some(empty),
            101,
            201,
        );
        bad["output_sha256"] = Value::String("bad".into());
        let bad_envelope = synthetic_envelope(vec![("ospf_neighbors".into(), bad)]);
        assert!(parse_frr_igp_capture_envelope(&context("envelope"), &bad_envelope).is_err());
    }

    #[test]
    fn legacy_four_family_envelope_remains_readable_under_v1_contract() {
        let version_output = r#"{"version":"FRRouting 10.1","hostName":"fixture-device"}"#;
        let empty = r#"{"default":{"neighbors":{}}}"#;
        let commands = vec![
            (
                "version".into(),
                command_json(
                    "version",
                    IGP_VERSION_COMMAND,
                    "complete",
                    Some(version_output),
                    100,
                    110,
                ),
            ),
            (
                "ospf_neighbors".into(),
                command_json(
                    "ospf_neighbors",
                    FRR_OSPF_NEIGHBOR_COMMAND,
                    "complete",
                    Some(empty),
                    110,
                    201,
                ),
            ),
            (
                "ospf_lsdb".into(),
                command_json(
                    "ospf_lsdb",
                    FRR_OSPF_LSDB_COMMAND,
                    "unsupported",
                    None,
                    201,
                    301,
                ),
            ),
            (
                "isis_neighbors".into(),
                command_json(
                    "isis_neighbors",
                    FRR_ISIS_NEIGHBOR_COMMAND,
                    "failed",
                    None,
                    301,
                    401,
                ),
            ),
            (
                "isis_lsdb".into(),
                command_json(
                    "isis_lsdb",
                    FRR_ISIS_LSDB_COMMAND,
                    "not_attempted",
                    None,
                    401,
                    401,
                ),
            ),
        ];
        let mut envelope: Value = serde_json::from_str(&synthetic_envelope(commands)).unwrap();
        envelope["acquisition_contract"] = Value::String(FRR_IGP_CAPTURE_CONTRACT_V1.into());
        envelope["acquisition_batch"]["approved_families"] =
            serde_json::json!(["ospf_neighbors", "ospf_lsdb", "isis_neighbors", "isis_lsdb"]);
        let commands = envelope["commands"].as_object_mut().unwrap();
        commands.remove("ospfv3_neighbors");
        commands.remove("ospfv3_lsdb");
        let text = envelope.to_string();
        let digest = sha256_hex(text.as_bytes());
        let parsed = parse_frr_igp_capture_envelope_admitted(
            &context("envelope"),
            &text,
            &IgpCaptureAdmission::historical_replay("fixture-device", 22, digest),
        )
        .unwrap();
        assert_eq!(parsed.families.len(), 4);
        assert!(
            parsed
                .families
                .iter()
                .all(|family| !family.family.starts_with("ospfv3_")),
            "missing v1 OSPFv3 families must remain uncollected, not failed or empty"
        );

        envelope["acquisition_contract"] = Value::String(FRR_IGP_CAPTURE_CONTRACT_V2.into());
        assert!(
            parse_frr_igp_capture_envelope_admitted(
                &context("envelope"),
                &envelope.to_string(),
                &IgpCaptureAdmission::historical_replay(
                    "fixture-device",
                    22,
                    sha256_hex(envelope.to_string().as_bytes()),
                ),
            )
            .is_err(),
            "a four-family artifact must not be silently reinterpreted as the six-family contract"
        );
    }

    #[test]
    fn admitted_envelope_normalizes_fixed_ospfv3_families() {
        let version_output = r#"{"version":"FRRouting 10.1","hostName":"fixture-device"}"#;
        let empty = r#"{"default":{"neighbors":{}}}"#;
        let ospfv3_neighbor = r#"{"192.0.2.2%eth1":{"area":"0.0.0.0","interface":"eth1","interfaceIndex":5,"neighborInterfaceIndex":6,"localLinkLocalAddress":"fe80::1","linkLocalAddress":"fe80::2","neighborState":"Full"}}"#;
        let ospfv3_lsdb = r#"{"areaScopedLinkStateDb":[{"areaId":"0.0.0.0","lsa":[{"age":1,"type":"Router","linkStateId":"1","advertisingRouter":"192.0.2.1","lsSequenceNumber":1,"checksum":1,"length":80,"lsaDescription":[{"type":"Point-To-Point","metric":10,"interfaceId":5,"neighborInterfaceId":6,"neighborRouterId":"192.0.2.2"}]}]}],"interfaceScopedLinkStateDb":[],"asScopedLinkStateDb":[]}"#;
        let commands = vec![
            (
                "version".into(),
                command_json(
                    "version",
                    IGP_VERSION_COMMAND,
                    "complete",
                    Some(version_output),
                    100,
                    110,
                ),
            ),
            (
                "ospf_neighbors".into(),
                command_json(
                    "ospf_neighbors",
                    FRR_OSPF_NEIGHBOR_COMMAND,
                    "complete",
                    Some(empty),
                    110,
                    201,
                ),
            ),
            (
                "ospf_lsdb".into(),
                command_json("ospf_lsdb", FRR_OSPF_LSDB_COMMAND, "failed", None, 201, 301),
            ),
            (
                "ospfv3_neighbors".into(),
                command_json(
                    "ospfv3_neighbors",
                    FRR_OSPFV3_NEIGHBOR_COMMAND,
                    "complete",
                    Some(ospfv3_neighbor),
                    301,
                    401,
                ),
            ),
            (
                "ospfv3_lsdb".into(),
                command_json(
                    "ospfv3_lsdb",
                    FRR_OSPFV3_LSDB_COMMAND,
                    "complete",
                    Some(ospfv3_lsdb),
                    401,
                    501,
                ),
            ),
            (
                "isis_neighbors".into(),
                command_json(
                    "isis_neighbors",
                    FRR_ISIS_NEIGHBOR_COMMAND,
                    "failed",
                    None,
                    501,
                    601,
                ),
            ),
            (
                "isis_lsdb".into(),
                command_json("isis_lsdb", FRR_ISIS_LSDB_COMMAND, "failed", None, 601, 701),
            ),
        ];
        let envelope = synthetic_envelope(commands);
        let parsed = parse_frr_igp_capture_envelope_admitted(
            &context("envelope"),
            &envelope,
            &IgpCaptureAdmission::live("fixture-device", 22),
        )
        .unwrap();
        assert_eq!(parsed.families.len(), 6);
        assert!(
            parsed
                .adjacencies
                .iter()
                .any(|entry| entry.protocol == IgpProtocol::Ospfv3)
        );
        assert!(
            parsed
                .link_state_entries
                .iter()
                .any(|entry| entry.protocol == IgpProtocol::Ospfv3)
        );
        assert!(
            parsed
                .families
                .iter()
                .any(|family| family.family == "ospfv3_neighbors" && family.entries == 1)
        );
        assert!(
            parsed
                .families
                .iter()
                .any(|family| family.family == "ospfv3_lsdb" && family.entries == 1)
        );
    }

    #[test]
    fn live_envelope_admission_requires_source_command_and_version_identity() {
        let version_output = r#"{"version":"FRRouting 10.1","hostName":"fixture-device"}"#;
        let empty = r#"{"default":{"neighbors":{}}}"#;
        let commands = vec![
            (
                "version".into(),
                command_json(
                    "version",
                    IGP_VERSION_COMMAND,
                    "complete",
                    Some(version_output),
                    100,
                    110,
                ),
            ),
            (
                "ospf_neighbors".into(),
                command_json(
                    "ospf_neighbors",
                    FRR_OSPF_NEIGHBOR_COMMAND,
                    "complete",
                    Some(empty),
                    110,
                    201,
                ),
            ),
            (
                "ospf_lsdb".into(),
                command_json("ospf_lsdb", FRR_OSPF_LSDB_COMMAND, "failed", None, 201, 301),
            ),
            (
                "isis_neighbors".into(),
                command_json(
                    "isis_neighbors",
                    FRR_ISIS_NEIGHBOR_COMMAND,
                    "failed",
                    None,
                    701,
                    801,
                ),
            ),
            (
                "isis_lsdb".into(),
                command_json("isis_lsdb", FRR_ISIS_LSDB_COMMAND, "failed", None, 801, 901),
            ),
        ];
        let envelope = synthetic_envelope(commands);
        assert!(
            parse_frr_igp_capture_envelope_admitted(
                &context("envelope"),
                &envelope,
                &IgpCaptureAdmission::live("fixture-device", 22)
            )
            .is_ok()
        );
        assert!(
            parse_frr_igp_capture_envelope_admitted(
                &context("envelope"),
                &envelope,
                &IgpCaptureAdmission::live("wrong-host", 22)
            )
            .is_err()
        );
        let mut wrong_command: Value = serde_json::from_str(&envelope).unwrap();
        wrong_command["commands"]["ospf_neighbors"]["command"] =
            Value::String("vtysh -c 'show ip ospf neighbor json'".into());
        assert!(
            parse_frr_igp_capture_envelope_admitted(
                &context("envelope"),
                &wrong_command.to_string(),
                &IgpCaptureAdmission::live("fixture-device", 22)
            )
            .is_err()
        );
        let mut contradictory: Value = serde_json::from_str(&envelope).unwrap();
        contradictory["release_raw"] = Value::String("FRRouting 9.0".into());
        assert!(
            parse_frr_igp_capture_envelope_admitted(
                &context("envelope"),
                &contradictory.to_string(),
                &IgpCaptureAdmission::live("fixture-device", 22)
            )
            .is_err()
        );

        let mut missing_digest: Value = serde_json::from_str(&envelope).unwrap();
        missing_digest["commands"]["ospf_neighbors"]
            .as_object_mut()
            .unwrap()
            .remove("output_sha256");
        assert!(
            parse_frr_igp_capture_envelope_admitted(
                &context("envelope"),
                &missing_digest.to_string(),
                &IgpCaptureAdmission::live("fixture-device", 22)
            )
            .is_err()
        );

        let mut wrong_byte_count: Value = serde_json::from_str(&envelope).unwrap();
        wrong_byte_count["commands"]["ospf_neighbors"]["output_bytes"] =
            Value::from(empty.len() + 1);
        assert!(
            parse_frr_igp_capture_envelope_admitted(
                &context("envelope"),
                &wrong_byte_count.to_string(),
                &IgpCaptureAdmission::live("fixture-device", 22)
            )
            .is_err()
        );

        let mut unapproved_family: Value = serde_json::from_str(&envelope).unwrap();
        unapproved_family["commands"]["bgp"] = command_json(
            "bgp",
            "vtysh -c 'show bgp summary json'",
            "complete",
            Some("{}"),
            501,
            601,
        );
        assert!(
            parse_frr_igp_capture_envelope_admitted(
                &context("envelope"),
                &unapproved_family.to_string(),
                &IgpCaptureAdmission::live("fixture-device", 22)
            )
            .is_err()
        );

        let mut outside_approved_plan: Value = serde_json::from_str(&envelope).unwrap();
        outside_approved_plan["acquisition_batch"]["approved_families"] =
            serde_json::json!(["ospf_lsdb", "isis_neighbors", "isis_lsdb"]);
        assert!(
            parse_frr_igp_capture_envelope_admitted(
                &context("envelope"),
                &outside_approved_plan.to_string(),
                &IgpCaptureAdmission::live("fixture-device", 22)
            )
            .is_err()
        );
    }

    #[test]
    fn isis_multi_topology_name_conflicts_and_numeric_bounds_remain_unresolved() {
        let input = r#"{"areas":[{"area":{"name":"core"},"levels":[{"id":2,"lsps":[{"lsp":{"id":"0000.0000.0002.00-00"},"seqNumber":"0x1","chksum":"0xaaaa","holdtime":1000,"mt":[
          {"mtid":2,"mtDescription":"ipv6-unicast"},
          {"mtid":3,"mtDescription":"ipv6-unicast"},
          {"mtid":3,"mtDescription":"ipv6-unicast"},
          {"mtid":4096,"mtDescription":"out-of-range"}
        ],"extReach":[{"mtId":"MT","mtName":"ipv6-unicast","id":"0000.0000.0001.00","metric":10}]}]}]}]}"#;
        let parsed = parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), input).unwrap();
        let relationship = &parsed.entries[0].advertised_relationships[0];
        assert_eq!(relationship.topology_id_numeric, None);
        assert_eq!(
            relationship.topology_membership,
            Some(TopologyMembershipState::Conflicting)
        );
        assert_eq!(relationship.conflicting_topology_ids, vec![2, 3]);
        assert!(
            parsed
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.contains("contradictory numeric mappings"))
        );
        assert!(
            parsed
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.contains("exceeds the 0..=4095 protocol bound"))
        );

        let exact_duplicate = input.replace(
            r#"{"mtid":3,"mtDescription":"ipv6-unicast"},
          {"mtid":3,"mtDescription":"ipv6-unicast"}"#,
            r#"{"mtid":2,"mtDescription":"ipv6-unicast"}"#,
        );
        let parsed =
            parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), &exact_duplicate).unwrap();
        let relationship = &parsed.entries[0].advertised_relationships[0];
        assert_eq!(relationship.topology_id_numeric, Some(2));
        assert_eq!(
            relationship.topology_membership,
            Some(TopologyMembershipState::Confirmed)
        );
    }

    #[test]
    fn isis_prefix_validation_enforces_declared_address_family_and_canonical_form() {
        let input = r#"{"areas":[{"area":{"name":"core"},"levels":[{"id":2,"lsps":[{"lsp":{"id":"0000.0000.0002.00-00"},"seqNumber":"0x1","chksum":"0xaaaa","holdtime":1000,"extIpReach":[
          {"mtId":"Extended","ipReach":"2001:db8::/32","ipReachMetric":10},
          {"mtId":"Extended","ipReach":"192.0.2.1/24","ipReachMetric":10},
          {"mtId":"Extended","ipReach":"192.0.2.0/33","ipReachMetric":10}
        ],"ipv6Reach":[
          {"mtId":"mt","mtName":"ipv6-unicast","prefix":"192.0.2.0/24","metric":10},
          {"mtId":"mt","mtName":"ipv6-unicast","prefix":"2001:db8::1/32","metric":10},
          {"mtId":"mt","mtName":"ipv6-unicast","prefix":"2001:db8::/129","metric":10},
          {"mtId":"mt","mtName":"ipv6-unicast","prefix":"2001:db8::/32","metric":10}
        ],"mt":[{"mtid":2,"mtDescription":"ipv6-unicast"}]}]}]}]}"#;
        let parsed = parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), input).unwrap();
        let prefixes = &parsed.entries[0].reachability_prefixes;
        assert_eq!(prefixes.len(), 1);
        assert_eq!(prefixes[0].prefix, "2001:db8::/32");
        assert_eq!(prefixes[0].address_family.as_deref(), Some("ipv6-unicast"));
        let rejections = parsed
            .diagnostics
            .iter()
            .filter(|diagnostic| {
                diagnostic.contains("outside declared family")
                    || diagnostic.contains("noncanonical")
            })
            .count();
        assert!(rejections >= 5, "diagnostics: {:?}", parsed.diagnostics);
    }

    #[test]
    fn malformed_populations_are_not_positive_empty() {
        let malformed_ospf = r#"{"default":{"vrfName":"default","neighbors":null}}"#;
        let parsed =
            parse_frr_ospf_neighbors(&context(FRR_OSPF_NEIGHBOR_COMMAND), malformed_ospf).unwrap();
        assert!(parsed.entries.is_empty());
        assert!(!parsed.positive_empty_population);
        assert_eq!(
            parsed.population_coverage,
            ScopedPopulationCoverage::Unknown
        );

        let malformed_isis = r#"{"areas":[{"area":"core","circuits":null}]}"#;
        let parsed =
            parse_frr_isis_neighbors(&context(FRR_ISIS_NEIGHBOR_COMMAND), malformed_isis).unwrap();
        assert!(parsed.entries.is_empty());
        assert!(!parsed.positive_empty_population);

        let malformed_isis_db = r#"{"areas":[{"area":{"name":"core"},"levels":null}]}"#;
        let parsed =
            parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), malformed_isis_db).unwrap();
        assert!(parsed.entries.is_empty());
        assert!(!parsed.positive_empty_population);

        let malformed_record =
            r#"{"default":{"vrfName":"default","neighbors":{"192.0.2.2":[null]}}}"#;
        let parsed =
            parse_frr_ospf_neighbors(&context(FRR_OSPF_NEIGHBOR_COMMAND), malformed_record)
                .unwrap();
        assert!(parsed.entries.is_empty());
        assert!(!parsed.positive_empty_population);
        assert_eq!(parsed.accounting.records_rejected, 1);

        let missing_isis_identity = r#"{"areas":[{"area":"core","circuits":[{"interface":{"name":"eth1","state":"Up"}}]}]}"#;
        let parsed =
            parse_frr_isis_neighbors(&context(FRR_ISIS_NEIGHBOR_COMMAND), missing_isis_identity)
                .unwrap();
        assert!(parsed.entries.is_empty());
        assert!(!parsed.positive_empty_population);
        assert_eq!(parsed.accounting.records_rejected, 1);

        let malformed_lsps = r#"{"areas":[{"area":"core","levels":[{"id":2,"lsps":null}]}]}"#;
        let parsed = parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), malformed_lsps).unwrap();
        assert!(parsed.entries.is_empty());
        assert!(!parsed.positive_empty_population);

        let malformed_ospf_area_container =
            r#"{"default":{"vrfName":"default","routerLinkStates":{"areas":{"0.0.0.0":null}}}}"#;
        let parsed = parse_frr_ospf_lsdb(
            &context(FRR_OSPF_LSDB_COMMAND),
            malformed_ospf_area_container,
        )
        .unwrap();
        assert!(parsed.entries.is_empty());
        assert!(!parsed.positive_empty_population);

        let invalid_router_id = r#"{"default":{"vrfName":"default","neighbors":{"not-a-router-id":[{"ifaceName":"eth1","nbrState":"Full/-"}]}}}"#;
        let parsed =
            parse_frr_ospf_neighbors(&context(FRR_OSPF_NEIGHBOR_COMMAND), invalid_router_id)
                .unwrap();
        assert!(parsed.entries.is_empty());
        assert!(!parsed.positive_empty_population);
        assert_eq!(parsed.accounting.records_rejected, 1);
    }

    #[test]
    fn synthetic_fixture_files_parse_with_explicit_control_provenance() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/igp");
        let ospf_neighbors =
            std::fs::read_to_string(root.join("frr_ospf_neighbors.synthetic.json")).unwrap();
        let isis_neighbors =
            std::fs::read_to_string(root.join("frr_isis_neighbors.synthetic.json")).unwrap();
        let ospf_lsdb = std::fs::read_to_string(root.join("frr_ospf_lsdb.synthetic.json")).unwrap();
        let isis_lsdb = std::fs::read_to_string(root.join("frr_isis_lsdb.synthetic.json")).unwrap();

        let ospf_adj =
            parse_frr_ospf_neighbors(&context(FRR_OSPF_NEIGHBOR_COMMAND), &ospf_neighbors).unwrap();
        let isis_adj =
            parse_frr_isis_neighbors(&context(FRR_ISIS_NEIGHBOR_COMMAND), &isis_neighbors).unwrap();
        let ospf_db = parse_frr_ospf_lsdb(&context(FRR_OSPF_LSDB_COMMAND), &ospf_lsdb).unwrap();
        let isis_db = parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), &isis_lsdb).unwrap();

        assert_eq!(ospf_adj.entries.len(), 2);
        assert_eq!(isis_adj.entries.len(), 1);
        assert_eq!(ospf_db.entries.len(), 3);
        assert_eq!(isis_db.entries.len(), 1);
        assert!(
            ospf_adj
                .entries
                .iter()
                .all(|entry| entry.provenance.source_provenance == "synthetic_integration_control")
        );
        assert!(
            ospf_db
                .entries
                .iter()
                .all(|entry| entry.evidence_boundary == IGP_EVIDENCE_BOUNDARY)
        );
        assert_eq!(
            isis_db.entries[0]
                .extensions
                .get("teRouterId")
                .and_then(Value::as_str),
            Some("192.0.2.2")
        );
    }

    #[test]
    fn frr_source_shape_control_preserves_typed_links_and_canonical_prefixes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/igp");
        let input = std::fs::read_to_string(root.join("frr_ospf_lsdb.synthetic.json")).unwrap();
        let parsed = parse_frr_ospf_lsdb(&context(FRR_OSPF_LSDB_COMMAND), &input).unwrap();
        let router = parsed
            .entries
            .iter()
            .find(|entry| entry.lsa_type.as_deref() == Some("router"))
            .unwrap();
        let point_to_point = router
            .advertised_relationships
            .iter()
            .find(|relationship| relationship.relationship_type == "point_to_point")
            .unwrap();
        assert_eq!(point_to_point.remote_identity, "192.0.2.2");
        assert_eq!(
            point_to_point.local_interface_address.as_deref(),
            Some("10.0.0.1")
        );
        assert!(
            router
                .reachability_prefixes
                .iter()
                .any(|prefix| prefix.prefix == "10.0.0.0/30")
        );
        let network = parsed
            .entries
            .iter()
            .find(|entry| entry.lsa_type.as_deref() == Some("network"))
            .unwrap();
        assert_eq!(network.reachability_prefixes[0].prefix, "10.0.0.0/30");
        assert!(
            network
                .advertised_relationships
                .iter()
                .any(|relationship| relationship.remote_identity == "192.0.2.1")
        );
    }

    #[test]
    fn genuine_frr_summary_shape_preserves_hex_sequence_and_route_prefix() {
        let input = r#"{"default":{"vrfName":"default","areas":{"0.0.0.0":{"routerLinkStates":[{"lsId":"192.0.2.1","advertisedRouter":"192.0.2.1","lsaAge":42,"sequenceNumber":"80000001","checksum":"abcd","numOfRouterLinks":2}],"routerLinkStatesCount":1}},"asExternalLinkStates":[{"lsId":"203.0.113.0","advertisedRouter":"192.0.2.1","lsaAge":50,"sequenceNumber":"80000002","checksum":"1234","metricType":"E2","route":"203.0.113.0/24","tag":0}],"asExternalLinkStatesCount":1}}"#;
        let parsed = parse_frr_ospf_lsdb(&context(FRR_OSPF_LSDB_COMMAND), input).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        let router = parsed
            .entries
            .iter()
            .find(|entry| entry.lsa_type.as_deref() == Some("router"))
            .unwrap();
        assert_eq!(router.area.as_deref(), Some("0.0.0.0"));
        assert_eq!(router.sequence.as_deref(), Some("80000001"));
        assert_eq!(router.sequence_number, Some(0x8000_0001));
        assert_eq!(router.checksum.as_deref(), Some("abcd"));
        let external = parsed
            .entries
            .iter()
            .find(|entry| entry.lsa_type.as_deref() == Some("as_external"))
            .unwrap();
        assert_eq!(external.sequence_number, Some(0x8000_0002));
        assert_eq!(external.reachability_prefixes[0].prefix, "203.0.113.0/24");
        assert_eq!(external.reachability_prefixes[0].external, Some(true));
        assert_eq!(
            external.flooding_scope.as_deref(),
            Some("autonomous_system")
        );
    }

    #[test]
    fn invalid_lsa_records_are_not_positive_empty_population() {
        let input = r#"{"default":{"vrfName":"default","routerLinkStates":{"areas":{"0.0.0.0":[{"lsaAge":1}]}}}}"#;
        let parsed = parse_frr_ospf_lsdb(&context(FRR_OSPF_LSDB_COMMAND), input).unwrap();
        assert!(parsed.entries.is_empty());
        assert!(!parsed.positive_empty_population);
        assert!(
            parsed
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.contains("linkStateId"))
        );
    }

    #[test]
    fn empty_shapes_distinguish_positive_empty_from_inactive_protocol_scope() {
        let ospf_empty = r#"{"default":{"vrfName":"default","neighbors":{}}}"#;
        let isis_inactive = r#"{"areas":[]}"#;
        let ospf =
            parse_frr_ospf_neighbors(&context(FRR_OSPF_NEIGHBOR_COMMAND), ospf_empty).unwrap();
        assert!(ospf.entries.is_empty());
        assert!(ospf.positive_empty_population);
        assert!(!ospf.scope_absent_or_inactive);

        let isis =
            parse_frr_isis_neighbors(&context(FRR_ISIS_NEIGHBOR_COMMAND), isis_inactive).unwrap();
        assert!(isis.entries.is_empty());
        assert!(!isis.positive_empty_population);
        assert!(isis.scope_absent_or_inactive);

        let ospf_db_empty = r#"{"default":{"vrfName":"default","routerId":"192.0.2.1"}}"#;
        let lsdb = parse_frr_ospf_lsdb(&context(FRR_OSPF_LSDB_COMMAND), ospf_db_empty).unwrap();
        assert!(lsdb.entries.is_empty());
        assert!(lsdb.positive_empty_population);
        assert!(!lsdb.scope_absent_or_inactive);
    }

    #[test]
    fn vrf_and_isis_instance_identity_remain_distinct() {
        let record = r#"{"lsaAge":42,"linkStateId":"192.0.2.1","advertisingRouter":"192.0.2.1","lsaSeqNumber":"80000001"}"#;
        let input = format!(
            r#"{{"vrfA":{{"routerLinkStates":{{"areas":{{"0.0.0.0":[{record}]}}}}}},"vrfB":{{"routerLinkStates":{{"areas":{{"0.0.0.0":[{record}]}}}}}}}}"#
        );
        let parsed = parse_frr_ospf_lsdb(&context(FRR_OSPF_LSDB_COMMAND), &input).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.accounting.conflicting_identities, 0);
        assert!(
            parsed
                .entries
                .iter()
                .any(|entry| entry.network_instance.as_deref() == Some("vrfA"))
        );
        assert!(
            parsed
                .entries
                .iter()
                .any(|entry| entry.network_instance.as_deref() == Some("vrfB"))
        );

        let lsp = r#"{"lsp":{"id":"0000.0000.0002.00-00"},"seqNumber":"0x1","chksum":"0xaaaa","holdtime":100}"#;
        let isis = format!(
            r#"{{"areas":[{{"area":"core","levels":[{{"id":2,"lsps":[{lsp}]}}]}},{{"area":"edge","levels":[{{"id":2,"lsps":[{lsp}]}}]}}]}}"#
        );
        let parsed = parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), &isis).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.accounting.conflicting_identities, 0);
        assert!(
            parsed
                .entries
                .iter()
                .any(|entry| entry.isis_area_tag.as_deref() == Some("core"))
        );
        assert!(
            parsed
                .entries
                .iter()
                .any(|entry| entry.isis_area_tag.as_deref() == Some("edge"))
        );
    }

    #[test]
    fn exact_duplicate_and_conflicting_advertisements_are_explicit() {
        let base = r#"{"lsaAge":42,"linkStateId":"192.0.2.1","advertisingRouter":"192.0.2.1","lsaSeqNumber":"80000001"}"#;
        let duplicate = format!(
            r#"{{"default":{{"vrfName":"default","routerLinkStates":{{"areas":{{"0.0.0.0":[{base},{base}]}}}}}}}}"#
        );
        let parsed = parse_frr_ospf_lsdb(&context(FRR_OSPF_LSDB_COMMAND), &duplicate).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.accounting.exact_duplicates, 1);
        assert_eq!(parsed.accounting.conflicting_identities, 0);

        let conflicting_record = r#"{"lsaAge":42,"linkStateId":"192.0.2.1","advertisingRouter":"192.0.2.1","lsaSeqNumber":"80000002"}"#;
        let conflict = format!(
            r#"{{"default":{{"vrfName":"default","routerLinkStates":{{"areas":{{"0.0.0.0":[{base},{conflicting_record}]}}}}}}}}"#
        );
        let parsed = parse_frr_ospf_lsdb(&context(FRR_OSPF_LSDB_COMMAND), &conflict).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.accounting.conflicting_identities, 1);
        assert!(parsed.entries.iter().all(|entry| entry.identity_conflict));
    }

    #[test]
    fn timers_prefixes_and_advertisement_lifecycle_keep_narrow_semantics() {
        let neighbor = r#"{"default":{"vrfName":"default","neighbors":{"192.0.2.2":[{"ifaceAddress":"10.0.0.1","localIfaceAddress":"10.0.0.2","ifaceName":"eth1","nbrState":"Full/-","routerDeadIntervalTimerDueMsec":39000}]}}}"#;
        let parsed =
            parse_frr_ospf_neighbors(&context(FRR_OSPF_NEIGHBOR_COMMAND), neighbor).unwrap();
        let details = parsed.entries[0].ospf.as_ref().unwrap();
        assert_eq!(details.dead_timer_remaining_msec, Some(39_000));
        assert_eq!(details.configured_dead_interval_msec, None);

        let isis = r#"{"areas":[{"area":"core","levels":[{"id":2,"lsps":[{"lsp":{"id":"0000.0000.0002.00-00"},"seqNumber":"0x1","chksum":"0xaaaa","holdtime":"(37)","extIpReach":[{"ipReach":"192.0.2.1/24","ipReachMetric":10}]}]}]}]}"#;
        let parsed = parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), isis).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        let entry = &parsed.entries[0];
        assert_eq!(
            entry.lifecycle_state.as_deref(),
            Some("isis_purged_or_expired")
        );
        assert_eq!(entry.remaining_lifetime_raw.as_deref(), Some("(37)"));
        assert_eq!(entry.checksum.as_deref(), Some("0xaaaa"));
        assert_eq!(entry.sequence_number, Some(1));
        assert!(entry.reachability_prefixes.is_empty());
        assert!(parsed.diagnostics.iter().any(|diagnostic| {
            diagnostic.contains("invalid, noncanonical or outside declared family")
        }));

        let maxage = r#"{"default":{"vrfName":"default","routerLinkStates":{"areas":{"0.0.0.0":[{"lsaAge":3600,"linkStateId":"192.0.2.1","advertisingRouter":"192.0.2.1","lsaSeqNumber":"80000001"}]}}}}"#;
        let parsed = parse_frr_ospf_lsdb(&context(FRR_OSPF_LSDB_COMMAND), maxage).unwrap();
        assert_eq!(
            parsed.entries[0].lifecycle_state.as_deref(),
            Some("ospf_maxage_stale")
        );
    }

    #[test]
    fn extension_budget_omissions_propagate_to_coverage() {
        let mut record = serde_json::json!({
            "lsaAge": 42,
            "linkStateId": "192.0.2.1",
            "advertisingRouter": "192.0.2.1",
            "lsaSeqNumber": "80000001"
        });
        for index in 0..(MAX_EXTENSION_FIELDS_PER_RECORD + 2) {
            record
                .as_object_mut()
                .unwrap()
                .insert(format!("uninterpretedField{index}"), Value::from(index));
        }
        let input = serde_json::json!({
            "default": {
                "vrfName": "default",
                "routerLinkStates": {"areas": {"0.0.0.0": [record]}}
            }
        })
        .to_string();
        let parsed = parse_frr_ospf_lsdb(&context(FRR_OSPF_LSDB_COMMAND), &input).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        assert!(parsed.accounting.extension_fields_omitted >= 2);
        assert!(parsed.accounting.extension_bytes_omitted > 0);
        assert_eq!(
            parsed.population_coverage,
            ScopedPopulationCoverage::Partial
        );
        assert_eq!(
            parsed.declared_scope,
            AcquisitionScopeContract::CompleteScopedTable
        );
    }

    #[test]
    fn duplicate_json_keys_are_rejected_before_normalization() {
        let input = r#"{"default":{"vrfName":"default","vrfName":"default","neighbors":{}}}"#;
        assert!(parse_frr_ospf_neighbors(&context(FRR_OSPF_NEIGHBOR_COMMAND), input).is_err());
    }

    fn ospf_neighbor_population(records: usize) -> String {
        let mut neighbors = String::new();
        for index in 0..records {
            if index > 0 {
                neighbors.push(',');
            }
            let router_id = format!(
                "192.{}.{}.{}",
                (index / 65536) + 1,
                (index / 256) % 256,
                index % 256
            );
            neighbors.push_str(&format!(
                r#""{router_id}":[{{"ifaceAddress":"10.0.0.1","localIfaceAddress":"10.0.0.2","ifaceName":"eth1","nbrState":"Full/-","converged":"Full","role":"DR","nbrPriority":1,"routerDeadIntervalTimerDueMsec":39000,"stateChangeCounter":1}}]"#
            ));
        }
        format!(r#"{{"default":{{"vrfName":"default","neighbors":{{{neighbors}}}}}}}"#)
    }

    #[test]
    #[ignore = "measurement-only regression; run explicitly for performance evidence"]
    fn normalization_scaling_measurements() {
        for records in [100usize, 1_000, 10_000] {
            let input = ospf_neighbor_population(records);
            let started = std::time::Instant::now();
            let parsed =
                parse_frr_ospf_neighbors(&context(FRR_OSPF_NEIGHBOR_COMMAND), &input).unwrap();
            let elapsed = started.elapsed();
            let retained_bytes = serde_json::to_vec(&parsed.entries)
                .map(|bytes| bytes.len())
                .unwrap_or_default();
            eprintln!(
                "igp-normalization-scaling records={records} input_bytes={} retained={} retained_bytes={retained_bytes} elapsed_ms={}",
                input.len(),
                parsed.entries.len(),
                elapsed.as_millis()
            );
        }
        // Maximum practical input under the fixed byte limit. The parser record
        // cap is still enforced; this measures the bounded large-input path.
        let mut records = 10_000;
        while records < 90_000
            && ospf_neighbor_population(records + 10_000).len() <= MAX_IGP_INPUT_BYTES - 16 * 1024
        {
            records += 10_000;
        }
        let input = ospf_neighbor_population(records);
        let started = std::time::Instant::now();
        let parsed = parse_frr_ospf_neighbors(&context(FRR_OSPF_NEIGHBOR_COMMAND), &input).unwrap();
        eprintln!(
            "igp-normalization-scaling records=max practical input_bytes={} retained={} elapsed_ms={}",
            input.len(),
            parsed.entries.len(),
            started.elapsed().as_millis()
        );
    }
}
