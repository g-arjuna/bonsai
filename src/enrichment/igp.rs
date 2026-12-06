//! Inventory-bound persistence for normalized IGP shadow evidence.
//!
//! One ConfigItem stores one acquisition batch per canonical device/profile.
//! Family lifecycle remains independent inside that batch: a failed or malformed
//! family updates only its latest-attempt evidence and never erases unrelated
//! last-good retained evidence. This is retained shadow evidence, not an
//! authoritative routing database or forwarding projection.

use crate::{
    enrichment::frr_interfaces::{FamilyAcquisitionAttemptState, FamilyRetainedEvidenceState},
    enrichment::native_routing::{
        AcquisitionOrderDecision, NATIVE_ROUTING_DEFAULT_NAMESPACE, NATIVE_ROUTING_IDENTITY_SCOPE,
        acquisition_order_decision, canonical_device_id, validate_acquisition_interval,
    },
    graph::{ConfigItemRecord, GraphStore},
    igp::{
        IgpAdjacencyEvidence, IgpCaptureNormalization, IgpFamilyNormalizationSummary,
        LinkStateEvidence,
    },
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const IGP_FRR_ACQUISITION_PROFILE: &str = "frr.fixed-readonly-igp-operational-v1";
pub const IGP_OBSERVATION_CONFIG_CLASS: &str = "igp_observation";
pub const MAX_STORED_IGP_OBSERVATION_BYTES: usize = 24 * 1024 * 1024;
pub const MAX_STORED_IGP_FAMILY_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IgpEvidenceIdentity {
    pub canonical_device_id: String,
    pub identity_scope: String,
    pub network_namespace: String,
    pub acquisition_profile: String,
    pub source_provenance: String,
    pub capture_id: String,
}

impl IgpEvidenceIdentity {
    pub fn new(
        target: &crate::config::TargetConfig,
        acquisition_profile: &str,
        source_provenance: &str,
        capture_started_at_ns: i64,
        acquisition_address: &str,
    ) -> Self {
        let canonical_device_id = canonical_device_id(target);
        let capture_material = format!(
            "bonsai.igp.capture.v1\0{canonical_device_id}\0{acquisition_profile}\0{capture_started_at_ns}\0{acquisition_address}"
        );
        Self {
            canonical_device_id,
            identity_scope: NATIVE_ROUTING_IDENTITY_SCOPE.into(),
            network_namespace: NATIVE_ROUTING_DEFAULT_NAMESPACE.into(),
            acquisition_profile: acquisition_profile.into(),
            source_provenance: source_provenance.into(),
            capture_id: format!(
                "igp-capture-{}",
                hex::encode(Sha256::digest(capture_material.as_bytes()))
            ),
        }
    }

    pub fn query(target: &crate::config::TargetConfig, acquisition_profile: &str) -> Self {
        Self {
            canonical_device_id: canonical_device_id(target),
            identity_scope: NATIVE_ROUTING_IDENTITY_SCOPE.into(),
            network_namespace: NATIVE_ROUTING_DEFAULT_NAMESPACE.into(),
            acquisition_profile: acquisition_profile.into(),
            source_provenance: "current-query-scope".into(),
            capture_id: "current-query-scope".into(),
        }
    }
}

fn valid_component(value: &str, max: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= max
        && !value.chars().any(|c| c.is_control() || c == '\0')
}

pub fn validate_identity(identity: &IgpEvidenceIdentity) -> Result<()> {
    if identity.identity_scope != NATIVE_ROUTING_IDENTITY_SCOPE {
        bail!("IGP identity scope is not the approved inventory scope")
    }
    if identity.network_namespace != NATIVE_ROUTING_DEFAULT_NAMESPACE {
        bail!("unsupported IGP network namespace")
    }
    if identity.acquisition_profile != IGP_FRR_ACQUISITION_PROFILE {
        bail!("IGP acquisition profile is not approved")
    }
    if !valid_component(&identity.canonical_device_id, 512)
        || !valid_component(&identity.capture_id, 160)
        || !valid_component(&identity.source_provenance, 128)
    {
        bail!("IGP canonical/capture/provenance identity is malformed")
    }
    if !matches!(
        identity.source_provenance.as_str(),
        "current-query-scope"
            | "synthetic_integration_control"
            | "experimental_shadow_acquisition"
            | "feature_qualified_operational_acquisition"
            | "acquisition-attempt-failure"
            | "admitted_live_acquisition_envelope"
            | "qualified_historical_replay"
    ) {
        bail!("IGP source provenance is not an admitted acquisition source")
    }
    Ok(())
}

pub fn observation_identity_key(identity: &IgpEvidenceIdentity) -> String {
    let material = format!(
        "bonsai.igp.observation.v1\0{}\0{}\0{}\0{}",
        identity.canonical_device_id,
        identity.identity_scope,
        identity.network_namespace,
        identity.acquisition_profile
    );
    format!(
        "igp-observation-{}",
        hex::encode(Sha256::digest(material.as_bytes()))
    )
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IgpBatchAcquisitionAttempt {
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingested_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_sha256: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredIgpFamilySnapshot {
    pub family: String,
    pub command: String,
    /// Latest acquisition-attempt interpretation only. Retained evidence keeps
    /// its own capture, timing, coverage and summary below.
    #[serde(default)]
    pub summary: IgpFamilyNormalizationSummary,
    #[serde(default)]
    pub latest_attempt: FamilyAcquisitionAttemptState,
    #[serde(default)]
    pub retained: Option<FamilyRetainedEvidenceState>,
    #[serde(default)]
    pub retained_summary: Option<IgpFamilyNormalizationSummary>,
    /// Retained analytical population. These records belong to
    /// `retained_summary`/`retained`, not necessarily to the latest attempt.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adjacencies: Vec<IgpAdjacencyEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub link_state_entries: Vec<LinkStateEvidence>,
    /// Latest partial observation preserved without replacing complete
    /// last-good evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub latest_partial_adjacencies: Vec<IgpAdjacencyEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub latest_partial_link_state_entries: Vec<LinkStateEvidence>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredIgpObservation {
    pub identity: IgpEvidenceIdentity,
    pub batch_identity: String,
    /// Source acquisition interval for the retained evidence batch. `None`
    /// means no usable retained evidence batch exists (for example after a
    /// first transport failure); failed attempts never rewrite these fields.
    #[serde(default)]
    pub acquisition_started_at_ns: Option<i64>,
    #[serde(default)]
    pub acquisition_completed_at_ns: Option<i64>,
    /// Ingestion is local processing metadata, never source observation time.
    pub ingested_at_ns: i64,
    /// Explicit clock-domain provenance for acquisition timestamps. Empty in
    /// older durable records means unknown; it is never inferred later.
    #[serde(default)]
    pub acquisition_clock_domain: String,
    /// Explicit clock-domain provenance for ingestion timestamps.
    #[serde(default)]
    pub ingestion_clock_domain: String,
    pub software_release: Option<String>,
    pub envelope_sha256: String,
    /// Digest of the semantic normalized content, excluding ingestion-time
    /// metadata. Batch identity and envelope digest alone are not replay proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalization_sha256: Option<String>,
    #[serde(default)]
    pub latest_attempt: Option<IgpBatchAcquisitionAttempt>,
    #[serde(default)]
    pub families: std::collections::BTreeMap<String, StoredIgpFamilySnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

fn remove_ingestion_metadata(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            map.remove("ingested_at_ns");
            for child in map.values_mut() {
                remove_ingestion_metadata(child);
            }
        }
        serde_json::Value::Array(items) => {
            for child in items {
                remove_ingestion_metadata(child);
            }
        }
        _ => {}
    }
}

fn semantic_json(observation: &StoredIgpObservation) -> serde_json::Value {
    let mut value = serde_json::to_value(observation).expect("serialize IGP observation");
    remove_ingestion_metadata(&mut value);
    value
}

fn normalization_semantic_json(normalization: &IgpCaptureNormalization) -> serde_json::Value {
    let mut value = serde_json::to_value(normalization).expect("serialize IGP normalization");
    remove_ingestion_metadata(&mut value);
    value
}

fn normalization_digest(normalization: &IgpCaptureNormalization) -> String {
    hex::encode(Sha256::digest(
        serde_json::to_vec(&normalization_semantic_json(normalization))
            .expect("encode IGP normalization semantic digest"),
    ))
}

fn valid_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

fn fixed_family_command(family: &str) -> Option<&'static str> {
    match family {
        "ospf_neighbors" => Some(FRR_OSPF_NEIGHBOR_COMMAND),
        "ospf_lsdb" => Some(FRR_OSPF_LSDB_COMMAND),
        "ospfv3_neighbors" => Some(FRR_OSPFV3_NEIGHBOR_COMMAND),
        "ospfv3_lsdb" => Some(FRR_OSPFV3_LSDB_COMMAND),
        "isis_neighbors" => Some(FRR_ISIS_NEIGHBOR_COMMAND),
        "isis_lsdb" => Some(FRR_ISIS_LSDB_COMMAND),
        _ => None,
    }
}

fn family_protocol(family: &str) -> Option<crate::igp::IgpProtocol> {
    match family {
        "ospf_neighbors" | "ospf_lsdb" => Some(crate::igp::IgpProtocol::Ospfv2),
        "ospfv3_neighbors" | "ospfv3_lsdb" => Some(crate::igp::IgpProtocol::Ospfv3),
        "isis_neighbors" | "isis_lsdb" => Some(crate::igp::IgpProtocol::Isis),
        _ => None,
    }
}

fn rfc3339_from_ns(ns: i64) -> String {
    chrono::DateTime::from_timestamp_nanos(ns).to_rfc3339()
}

fn family_normalization_outcome(summary: &IgpFamilyNormalizationSummary) -> String {
    if summary.outcome != "complete" {
        return summary.outcome.clone();
    }
    if summary.scope_absent_or_inactive {
        "scope_absent_or_inactive".into()
    } else if summary.positive_empty_population
        && summary.population_coverage
            == crate::semantic_evidence::ScopedPopulationCoverage::Complete
        && summary.declared_scope
            == crate::semantic_evidence::AcquisitionScopeContract::CompleteScopedTable
    {
        "complete_empty".into()
    } else if summary.population_coverage
        == crate::semantic_evidence::ScopedPopulationCoverage::Complete
        && summary.declared_scope
            == crate::semantic_evidence::AcquisitionScopeContract::CompleteScopedTable
    {
        "complete".into()
    } else if summary.entries > 0 {
        "partial".into()
    } else {
        "unknown_or_unproven_empty".into()
    }
}

fn outcome_establishes_current_retained(outcome: &str) -> bool {
    matches!(
        outcome,
        "complete" | "complete_empty" | "scope_absent_or_inactive"
    )
}

fn outcome_is_partial(outcome: &str) -> bool {
    outcome == "partial" || outcome == "partial_incomplete_scope"
}

fn family_attempt_state(
    summary: &IgpFamilyNormalizationSummary,
    capture_id: &str,
) -> FamilyAcquisitionAttemptState {
    FamilyAcquisitionAttemptState {
        outcome: summary.outcome.clone(),
        normalization_outcome: Some(family_normalization_outcome(summary)),
        command: Some(summary.command.clone()),
        started_at: summary.command_started_at_ns.map(rfc3339_from_ns),
        completed_at: summary.command_completed_at_ns.map(rfc3339_from_ns),
        started_at_ns: summary.command_started_at_ns,
        completed_at_ns: summary.command_completed_at_ns,
        output_bytes: summary.output_bytes,
        output_sha256: summary.output_sha256.clone(),
        capture_id: Some(capture_id.to_string()),
        session_epoch: summary
            .command_started_at_ns
            .and_then(|ns| u64::try_from(ns).ok()),
        sequence: Some(1),
        detail: if summary.diagnostics.is_empty() {
            None
        } else {
            Some(summary.diagnostics.join("; "))
        },
        facts_emitted: summary.accounting.records_encountered.max(summary.entries),
        facts_validated: summary.accounting.records_decoded.max(summary.entries),
        report: Some(serde_json::json!({
            "population_coverage": summary.population_coverage,
            "declared_scope": summary.declared_scope,
            "positive_empty_population": summary.positive_empty_population,
            "scope_absent_or_inactive": summary.scope_absent_or_inactive,
        })),
    }
}

fn retained_state(
    evidence_state: &str,
    capture_id: &str,
    batch_started_at_ns: i64,
    batch_completed_at_ns: i64,
    summary: &IgpFamilyNormalizationSummary,
    facts_retained: usize,
) -> FamilyRetainedEvidenceState {
    FamilyRetainedEvidenceState {
        evidence_state: evidence_state.into(),
        capture_id: capture_id.into(),
        session_epoch: u64::try_from(batch_started_at_ns).unwrap_or(0),
        sequence: 1,
        observed_at: rfc3339_from_ns(batch_completed_at_ns),
        batch_capture_id: Some(capture_id.into()),
        acquisition_started_at_ns: Some(batch_started_at_ns),
        acquisition_completed_at_ns: Some(batch_completed_at_ns),
        collector_id: None,
        normalizer_id: None,
        normalizer_revision: None,
        mapping_revision: None,
        output_bytes: summary.output_bytes,
        output_sha256: summary.output_sha256.clone(),
        raw_output_retained: false,
        raw_output_omitted_reason: Some(
            "structured CLI output is evidence-addressed by digest; raw command output is not exposed by this retention contract".into(),
        ),
        facts_emitted: summary.accounting.records_encountered.max(summary.entries),
        facts_validated: summary.accounting.records_decoded.max(summary.entries),
        facts_retained,
        facts_omitted_by_retention: summary.entries.saturating_sub(facts_retained),
        retention_truncated: facts_retained < summary.entries,
        positive_empty_population: summary.positive_empty_population,
        coverage: Some(serde_json::json!({
            "population_coverage": summary.population_coverage,
            "declared_scope": summary.declared_scope,
            "scope_absent_or_inactive": summary.scope_absent_or_inactive,
            "accounting": summary.accounting,
        })),
        report: if summary.diagnostics.is_empty() {
            None
        } else {
            Some(serde_json::json!({"diagnostics": summary.diagnostics}))
        },
    }
}

fn family_population_count(snapshot: &StoredIgpFamilySnapshot) -> usize {
    snapshot.adjacencies.len() + snapshot.link_state_entries.len()
}

fn family_partial_population_count(snapshot: &StoredIgpFamilySnapshot) -> usize {
    snapshot.latest_partial_adjacencies.len() + snapshot.latest_partial_link_state_entries.len()
}

fn promote_latest_partial(
    snapshot: &mut StoredIgpFamilySnapshot,
    batch_started_at_ns: i64,
    batch_completed_at_ns: i64,
) {
    if snapshot.retained.is_some() || family_partial_population_count(snapshot) == 0 {
        return;
    }
    snapshot.adjacencies = snapshot.latest_partial_adjacencies.clone();
    snapshot.link_state_entries = snapshot.latest_partial_link_state_entries.clone();
    let count = family_population_count(snapshot);
    snapshot.retained_summary = Some(snapshot.summary.clone());
    snapshot.retained = Some(retained_state(
        "partial_current",
        snapshot
            .latest_attempt
            .capture_id
            .as_deref()
            .unwrap_or("unknown-capture"),
        batch_started_at_ns,
        batch_completed_at_ns,
        &snapshot.summary,
        count,
    ));
}

fn copy_prior_retained(prior: &StoredIgpFamilySnapshot, merged: &mut StoredIgpFamilySnapshot) {
    merged.retained = prior.retained.clone();
    merged.retained_summary = prior.retained_summary.clone();
    merged.adjacencies = prior.adjacencies.clone();
    merged.link_state_entries = prior.link_state_entries.clone();
}

fn refresh_retained_lifecycle(snapshot: &mut StoredIgpFamilySnapshot) {
    let normalization_outcome = family_normalization_outcome(&snapshot.summary);
    let Some(retained) = snapshot.retained.as_mut() else {
        return;
    };
    let same_capture =
        snapshot.latest_attempt.capture_id.as_deref() == Some(retained.capture_id.as_str());
    retained.evidence_state =
        if same_capture && outcome_establishes_current_retained(&normalization_outcome) {
            "current".into()
        } else if same_capture && outcome_is_partial(&normalization_outcome) {
            "partial_current".into()
        } else {
            "stale_last_usable".into()
        };
}

fn validate_sr_block(block: &crate::igp::SrBlockEvidence, parser_revision: &str) -> Result<()> {
    let end = block
        .base
        .checked_add(block.range)
        .and_then(|end_exclusive| end_exclusive.checked_sub(1));
    if block.range == 0 || end != block.end_inclusive {
        bail!("IGP SR block range/end identity is malformed or inconsistent")
    }
    if end.is_none_or(|end| end > crate::igp::MAX_MPLS_LABEL) {
        bail!("IGP SR block range exceeds the MPLS label-field encoding space")
    }
    // Reserved-allocation rejection was introduced by the current semantic
    // revision. A structurally consistent historical block remains readable as
    // legacy evidence; topology derivation marks the revision legacy and SR
    // resolution independently refuses reserved allocation bases.
    if parser_revision == crate::igp::IGP_PARSER_REVISION
        && block.base < crate::igp::MIN_UNRESERVED_MPLS_LABEL
    {
        bail!("IGP SR block base uses a reserved MPLS label allocation")
    }
    Ok(())
}

fn validate_sr_population_coverage_consistency(
    segment_routing: &crate::igp::IgpSegmentRoutingEvidence,
    parser_revision: &str,
) -> Result<()> {
    let current_revision = parser_revision == crate::igp::IGP_PARSER_REVISION;
    let algorithm_coverage = crate::igp::interpret_sr_algorithm_population_coverage(
        segment_routing.algorithm_population_coverage.as_deref(),
    );
    if segment_routing.algorithm_population_coverage.is_some()
        && !algorithm_coverage.recognized()
        && current_revision
    {
        bail!("current IGP SR algorithm population coverage state is unsupported")
    }
    if (algorithm_coverage.requires_empty_population() && !segment_routing.algorithms.is_empty())
        || (algorithm_coverage.requires_nonempty_population()
            && segment_routing.algorithms.is_empty())
    {
        bail!("IGP SR algorithm population coverage contradicts the retained algorithm population")
    }
    let mut algorithms = std::collections::BTreeSet::new();
    for algorithm in &segment_routing.algorithms {
        if !algorithms.insert(algorithm.algorithm) {
            bail!("IGP SR algorithm population contains duplicate algorithm identities")
        }
    }
    for (coverage, block, block_name) in [
        (
            &segment_routing.srgb_population_coverage,
            &segment_routing.srgb,
            "SRGB",
        ),
        (
            &segment_routing.srlb_population_coverage,
            &segment_routing.srlb,
            "SRLB",
        ),
    ] {
        let Some(coverage) = coverage else {
            continue;
        };
        let interpretation = crate::igp::interpret_sr_block_population_coverage(Some(coverage));
        if !interpretation.recognized() && current_revision {
            bail!("current IGP {block_name} population coverage state is unsupported")
        }
        if interpretation.recognized() && block.is_none() {
            bail!("IGP {block_name} population coverage exists without a retained block")
        }
    }
    Ok(())
}

fn validate_sid_flags(flags: &crate::igp::SrSidFlags) -> Result<()> {
    if flags.unknown_flags.len() > 32
        || flags.malformed_known_flags.len() > 32
        || flags
            .unknown_flags
            .iter()
            .chain(flags.malformed_known_flags.iter())
            .any(|flag| flag.len() > 256 || flag.chars().any(|c| c.is_control()))
    {
        bail!("IGP SR unknown/malformed flag evidence exceeds bounded retention")
    }
    Ok(())
}

fn validate_segment_routing(
    segment_routing: &crate::igp::IgpSegmentRoutingEvidence,
    parser_revision: &str,
) -> Result<()> {
    let legacy_unscoped_index_revision = matches!(
        parser_revision,
        "2026-11-29.operational-ospfv3-te-sr-v5" | "2026-11-29.operational-ospfv3-v4"
    );
    if let Some(block) = &segment_routing.srgb {
        validate_sr_block(block, parser_revision)?;
    }
    if let Some(block) = &segment_routing.srlb {
        validate_sr_block(block, parser_revision)?;
    }
    validate_sr_population_coverage_consistency(segment_routing, parser_revision)?;
    if segment_routing.algorithms.len() > crate::igp::MAX_TYPED_SR_ALGORITHMS_PER_NODE {
        bail!("IGP SR algorithm population exceeds typed retention boundary")
    }
    for coverage in [
        &segment_routing.algorithm_population_coverage,
        &segment_routing.srgb_population_coverage,
        &segment_routing.srlb_population_coverage,
    ]
    .into_iter()
    .flatten()
    {
        if coverage.len() > 256 || coverage.chars().any(|c| c.is_control()) {
            bail!("IGP SR population coverage metadata is malformed")
        }
    }
    for algorithm in &segment_routing.algorithms {
        if algorithm.source_label.len() > 128
            || algorithm.source_label.chars().any(|c| c.is_control())
        {
            bail!("IGP SR algorithm source label is malformed")
        }
    }
    if segment_routing.adjacency_sids.len() > crate::igp::MAX_TYPED_ADJACENCY_SIDS_PER_RELATIONSHIP
        || segment_routing.lan_adjacency_sids.len()
            > crate::igp::MAX_TYPED_ADJACENCY_SIDS_PER_RELATIONSHIP
    {
        bail!("IGP Adj-SID population exceeds typed retention boundary")
    }
    for sid in segment_routing
        .adjacency_sids
        .iter()
        .chain(segment_routing.lan_adjacency_sids.iter())
    {
        let legacy_unscoped_index =
            legacy_unscoped_index_revision && sid.sid_semantics == "srgb_index";
        if !(matches!(
            sid.sid_semantics.as_str(),
            "mpls_label" | "index_resolution_scope_unestablished" | "unknown_flag_dependent"
        ) || legacy_unscoped_index)
            || (sid.sid_semantics == "mpls_label" && sid.sid > crate::igp::MAX_MPLS_LABEL)
            || ((sid.sid_semantics == "index_resolution_scope_unestablished"
                || legacy_unscoped_index)
                && sid.sid > 0xffff_ffff)
        {
            bail!("IGP Adj-SID value or label/index semantics are invalid")
        }
        if legacy_unscoped_index
            && sid.resolution_eligibility == "eligible_for_later_resolution_advertisement_only"
        {
            bail!("legacy unscoped Adj-SID index evidence cannot be resolution-eligible")
        }
        if !matches!(
            sid.representation_flag_consistency.as_str(),
            "consistent_index_form"
                | "consistent_local_label_form"
                | "legacy_revision_not_reconciled"
                | "protocol_invalid_v_l_combination"
                | "flags_unavailable_or_incomplete"
                | "flags_partially_unknown"
                | "flags_uninterpretable"
        ) {
            bail!("IGP Adj-SID representation/flag consistency state is invalid")
        }
        if sid.representation_flag_consistency == "legacy_revision_not_reconciled"
            && !legacy_unscoped_index_revision
        {
            bail!("current IGP Adj-SID evidence lacks required representation reconciliation")
        }
        if sid.resolution_eligibility == "eligible_for_later_resolution_advertisement_only"
            && (!matches!(
                sid.representation_flag_consistency.as_str(),
                "consistent_index_form" | "consistent_local_label_form"
            ) || !sid.flags.unknown_flags.is_empty()
                || !sid.flags.malformed_known_flags.is_empty())
        {
            bail!("IGP Adj-SID resolution eligibility contradicts representation or flag evidence")
        }
        if (sid.representation_flag_consistency == "consistent_index_form"
            && (sid.sid_semantics != "index_resolution_scope_unestablished"
                || sid.flags.value != Some(false)
                || sid.flags.local != Some(false)))
            || (sid.representation_flag_consistency == "consistent_local_label_form"
                && (sid.sid_semantics != "mpls_label"
                    || sid.flags.value != Some(true)
                    || sid.flags.local != Some(true)))
        {
            bail!("IGP Adj-SID representation consistency contradicts value or flag semantics")
        }
        validate_sid_flags(&sid.flags)?;
    }
    if segment_routing.prefix_sids.len() > crate::igp::MAX_TYPED_PREFIX_SIDS_PER_PREFIX {
        bail!("IGP Prefix-SID population exceeds typed retention boundary")
    }
    for sid in &segment_routing.prefix_sids {
        let legacy_unscoped_index =
            legacy_unscoped_index_revision && sid.sid_semantics == "srgb_index";
        if !(matches!(
            sid.sid_semantics.as_str(),
            "mpls_label" | "index_resolution_scope_unestablished" | "contradictory_label_and_index"
        ) || legacy_unscoped_index)
            || (sid.sid_semantics == "mpls_label" && sid.value > crate::igp::MAX_MPLS_LABEL)
            || ((sid.sid_semantics == "index_resolution_scope_unestablished"
                || legacy_unscoped_index)
                && sid.value > 0xffff_ffff)
        {
            bail!("IGP Prefix-SID value or label/index semantics are invalid")
        }
        if legacy_unscoped_index
            && sid.resolution_eligibility == "eligible_for_later_resolution_advertisement_only"
        {
            bail!("legacy unscoped Prefix-SID index evidence cannot be resolution-eligible")
        }
        if !matches!(
            sid.representation_flag_consistency.as_str(),
            "representation_consistent_with_flags"
                | "representation_contradicts_flags"
                | "contradictory_label_and_index_representation"
                | "legacy_revision_not_reconciled"
                | "algorithm_unavailable_or_invalid"
                | "protocol_invalid_v_l_combination"
                | "flags_unavailable_or_incomplete"
                | "flags_partially_unknown"
                | "flags_uninterpretable"
        ) {
            bail!("IGP Prefix-SID representation/flag consistency state is invalid")
        }
        if sid.representation_flag_consistency == "legacy_revision_not_reconciled"
            && !legacy_unscoped_index_revision
        {
            bail!("current IGP Prefix-SID evidence lacks required representation reconciliation")
        }
        if sid.resolution_eligibility == "eligible_for_later_resolution_advertisement_only"
            && (sid.representation_flag_consistency != "representation_consistent_with_flags"
                || sid.algorithm.is_none()
                || sid.algorithm_raw.is_some()
                || !sid.flags.unknown_flags.is_empty()
                || !sid.flags.malformed_known_flags.is_empty())
        {
            bail!(
                "IGP Prefix-SID resolution eligibility contradicts representation, algorithm or flags"
            )
        }
        if sid.representation_flag_consistency == "representation_consistent_with_flags"
            && !matches!(
                (sid.sid_semantics.as_str(), sid.flags.value, sid.flags.local,),
                ("mpls_label", Some(true), Some(true))
                    | (
                        "index_resolution_scope_unestablished",
                        Some(false),
                        Some(false)
                    )
            )
        {
            bail!("IGP Prefix-SID representation consistency contradicts value or flag semantics")
        }
        validate_sid_flags(&sid.flags)?;
    }
    Ok(())
}

fn validate_traffic_engineering(te: &crate::igp::IgpTrafficEngineeringEvidence) -> Result<()> {
    let finite_nonnegative =
        |value: Option<f64>| value.is_none_or(|value| value.is_finite() && value >= 0.0);
    if te.metric.is_some_and(|metric| metric > 0x00ff_ffff)
        || !finite_nonnegative(te.maximum_bandwidth_bytes_per_second)
        || !finite_nonnegative(te.maximum_reservable_bandwidth_bytes_per_second)
        || te
            .link_packet_loss_percentage
            .is_some_and(|loss| !loss.is_finite() || !(0.0..=100.0).contains(&loss))
    {
        bail!("IGP TE metric, bandwidth or loss evidence is outside validated numeric semantics")
    }
    match (
        te.administrative_group.as_ref(),
        te.administrative_group_alias_state.as_deref(),
    ) {
        (Some(_), Some("valid_unique" | "equivalent_duplicate_representation")) => {}
        (None, None) => {}
        (None, Some("malformed" | "contradictory")) => {}
        _ => bail!("IGP TE administrative-group value contradicts its qualification state"),
    }
    for observations in [
        &te.administrative_group_alias_observations,
        &te.maximum_bandwidth_alias_observations,
        &te.maximum_reservable_bandwidth_alias_observations,
    ] {
        if observations.len() > crate::igp::MAX_TYPED_EVIDENCE_ITEMS_PER_FIELD
            || observations.iter().any(|observation| {
                observation.source_key.len() > crate::igp::MAX_TYPED_EVIDENCE_STRING_BYTES
                    || observation.raw_representation.len()
                        > crate::igp::MAX_TYPED_EVIDENCE_STRING_BYTES
            })
        {
            bail!("IGP TE aliased observation evidence exceeds bounded retention")
        }
    }
    for (value, state) in [
        (
            te.maximum_bandwidth_bytes_per_second,
            te.maximum_bandwidth_alias_state.as_deref(),
        ),
        (
            te.maximum_reservable_bandwidth_bytes_per_second,
            te.maximum_reservable_bandwidth_alias_state.as_deref(),
        ),
    ] {
        match (value, state) {
            (Some(_), Some("valid_unique" | "equivalent_duplicate_representation")) => {}
            (None, None) => {}
            (None, Some("malformed" | "contradictory")) => {}
            _ => bail!("IGP TE aliased bandwidth value contradicts its qualification state"),
        }
    }
    if te.unreserved_bandwidth_bytes_per_second_by_priority.len() > 8 {
        bail!("IGP TE unreserved bandwidth exceeds the eight-priority protocol population")
    }
    let mut priorities = std::collections::BTreeSet::new();
    for (priority, bandwidth) in &te.unreserved_bandwidth_bytes_per_second_by_priority {
        if *priority > 7
            || !bandwidth.is_finite()
            || *bandwidth < 0.0
            || !priorities.insert(*priority)
        {
            bail!("IGP TE unreserved bandwidth priority/value evidence is invalid")
        }
    }
    if te.unreserved_bandwidth_priority_population_complete == Some(true)
        && (priorities.len() != 8
            || !te.invalid_unreserved_bandwidth_priorities.is_empty()
            || !te.conflicting_unreserved_bandwidth_priorities.is_empty())
    {
        bail!("IGP TE priority completeness contradicts retained priority evidence")
    }
    if te.extended_administrative_group_words.len()
        > crate::igp::MAX_EXTENDED_ADMINISTRATIVE_GROUP_WORDS
        || te.extended_administrative_group_missing_indices.len()
            > crate::igp::MAX_EXTENDED_ADMINISTRATIVE_GROUP_WORDS
        || te.extended_administrative_group_conflicts.len()
            > crate::igp::MAX_EXTENDED_ADMINISTRATIVE_GROUP_WORDS
        || te.extended_administrative_group_malformed.len()
            > crate::igp::MAX_TYPED_EVIDENCE_ITEMS_PER_FIELD
        || te.shared_risk_link_groups.len() > 64
    {
        bail!("IGP TE affinity/SRLG population exceeds typed retention boundary")
    }
    let mut affinity_indices = std::collections::BTreeSet::new();
    for word in &te.extended_administrative_group_words {
        if !affinity_indices.insert(word.word_index)
            || te
                .extended_administrative_group_missing_indices
                .contains(&word.word_index)
        {
            bail!("IGP TE extended affinity word indices are contradictory")
        }
        if word
            .source_representation
            .as_deref()
            .is_some_and(|raw| raw.len() > crate::igp::MAX_TYPED_EVIDENCE_STRING_BYTES)
        {
            bail!("IGP TE extended affinity source representation exceeds bounded retention")
        }
    }
    for delay in [
        te.average_delay_microseconds,
        te.minimum_delay_microseconds,
        te.maximum_delay_microseconds,
        te.delay_variation_microseconds,
    ]
    .into_iter()
    .flatten()
    {
        if delay > 0x00ff_ffff {
            bail!("IGP TE delay evidence exceeds the 24-bit protocol encoding")
        }
    }
    if let (Some(minimum), Some(maximum)) =
        (te.minimum_delay_microseconds, te.maximum_delay_microseconds)
        && minimum > maximum
    {
        bail!("IGP TE minimum/maximum delay evidence is internally inconsistent")
    }
    if te.invalid_or_unknown_fields.len() > crate::igp::MAX_TYPED_EVIDENCE_ITEMS_PER_FIELD
        || te
            .invalid_or_unknown_fields
            .iter()
            .any(|field| field.len() > crate::igp::MAX_TYPED_EVIDENCE_STRING_BYTES)
    {
        bail!("IGP TE invalid/unknown field evidence exceeds bounded retention")
    }
    Ok(())
}

fn validate_family_entries(
    observation: &StoredIgpObservation,
    family: &str,
    adjacencies: &[IgpAdjacencyEvidence],
    link_state_entries: &[LinkStateEvidence],
) -> Result<()> {
    let expected_protocol = family_protocol(family).context("unknown IGP family")?;
    for entry in adjacencies {
        if entry.protocol != expected_protocol {
            bail!("IGP adjacency protocol does not match retained family")
        }
        if entry.canonical_device.as_deref()
            != Some(observation.identity.canonical_device_id.as_str())
        {
            bail!("IGP adjacency canonical device identity mismatch")
        }
        if entry.identity_scope != observation.identity.identity_scope
            || entry.network_namespace != observation.identity.network_namespace
        {
            bail!("IGP adjacency scope identity mismatch")
        }
        validate_nested_provenance(observation, family, &entry.provenance, entry.observed_at_ns)?;
    }
    for entry in link_state_entries {
        if entry.protocol != expected_protocol {
            bail!("IGP LSDB protocol does not match retained family")
        }
        if entry.canonical_device.as_deref()
            != Some(observation.identity.canonical_device_id.as_str())
        {
            bail!("IGP LSDB canonical device identity mismatch")
        }
        if entry.identity_scope != observation.identity.identity_scope
            || entry.network_namespace != observation.identity.network_namespace
        {
            bail!("IGP LSDB scope identity mismatch")
        }
        if let Some(segment_routing) = &entry.segment_routing {
            validate_segment_routing(segment_routing, &entry.provenance.parser_revision)?;
        }
        for relationship in &entry.advertised_relationships {
            if let Some(te) = &relationship.traffic_engineering {
                validate_traffic_engineering(te)?;
            }
            if let Some(segment_routing) = &relationship.segment_routing {
                validate_segment_routing(segment_routing, &entry.provenance.parser_revision)?;
            }
        }
        for prefix in &entry.reachability_prefixes {
            if let Some(segment_routing) = &prefix.segment_routing {
                validate_segment_routing(segment_routing, &entry.provenance.parser_revision)?;
            }
        }
        validate_nested_provenance(observation, family, &entry.provenance, None)?;
    }
    Ok(())
}

fn validate_nested_provenance(
    observation: &StoredIgpObservation,
    family: &str,
    provenance: &crate::igp::IgpSourceProvenance,
    observed_at_ns: Option<i64>,
) -> Result<()> {
    let expected_command = fixed_family_command(family).context("unknown IGP family")?;
    if provenance.command != expected_command {
        bail!("IGP nested evidence command does not match retained family")
    }
    if !matches!(
        provenance.source_provenance.as_str(),
        "admitted_live_acquisition_envelope"
            | "experimental_shadow_acquisition"
            | "feature_qualified_operational_acquisition"
            | "qualified_historical_replay"
            | "synthetic_integration_control"
    ) {
        bail!("IGP nested evidence source provenance is not an admitted acquisition class")
    }
    if provenance.parser_id != crate::igp::IGP_PARSER_ID
        || !crate::igp::IGP_PARSER_COMPATIBLE_REVISIONS
            .contains(&provenance.parser_revision.as_str())
    {
        bail!("IGP nested evidence parser identity or revision is unsupported")
    }
    if let (Some(nested), Some(outer)) = (
        provenance.software_release.as_deref(),
        observation.software_release.as_deref(),
    ) && nested != outer
    {
        bail!("IGP nested evidence software release contradicts the retained observation")
    }
    if !valid_hex_64(&provenance.raw_sha256) {
        bail!("IGP nested evidence raw digest is malformed")
    }
    let Some(batch) = provenance.batch_identity.as_deref() else {
        bail!("IGP nested evidence lacks capture batch provenance")
    };
    if !valid_component(batch, 512) {
        bail!("IGP nested evidence batch provenance is malformed")
    }
    // Retained families may legitimately predate the outer observation's latest
    // batch after a partial or failed newer acquisition. Validate evidence-local
    // timing consistency here; family summary/capture lifecycle is validated by
    // the retained-state accounting boundary rather than falsely requiring all
    // retained evidence to belong to the newest outer batch.
    if let (Some(started), Some(completed)) = (
        provenance.command_started_at_ns,
        provenance.command_completed_at_ns,
    ) {
        if completed < started {
            bail!("IGP nested command completion precedes command start")
        }
        if let Some(acquired) = provenance.acquired_at_ns.or(observed_at_ns)
            && (acquired < started || acquired > completed)
        {
            bail!("IGP nested evidence capture time contradicts its command interval")
        }
    }
    let _ = observation;
    Ok(())
}

fn validate_latest_attempt(attempt: &IgpBatchAcquisitionAttempt) -> Result<()> {
    if !matches!(
        attempt.outcome.as_str(),
        "complete" | "partial" | "no_eligible_evidence" | "failed" | "unsupported"
    ) {
        bail!("IGP batch latest-attempt outcome is unsupported")
    }
    match (attempt.started_at_ns, attempt.completed_at_ns) {
        (Some(start), Some(end)) if start > 0 && end >= start => {}
        (Some(_), None) if attempt.outcome == "failed" => {}
        (None, None) if attempt.outcome == "unsupported" => {}
        _ => bail!("IGP batch latest-attempt timing is contradictory"),
    }
    if let Some(digest) = &attempt.envelope_sha256
        && !valid_hex_64(digest)
    {
        bail!("IGP batch latest-attempt envelope digest is malformed")
    }
    Ok(())
}

pub(crate) fn validate_stored_observation(observation: &StoredIgpObservation) -> Result<()> {
    validate_identity(&observation.identity)?;
    if !valid_component(&observation.batch_identity, 512)
        || !valid_hex_64(&observation.envelope_sha256)
    {
        bail!("IGP batch or envelope identity is malformed")
    }
    if let Some(digest) = &observation.normalization_sha256
        && !valid_hex_64(digest)
    {
        bail!("IGP semantic normalization digest is malformed")
    }
    if let Some(attempt) = &observation.latest_attempt {
        validate_latest_attempt(attempt)?;
    }
    let has_retained_evidence = observation
        .families
        .values()
        .any(|family| family.retained.is_some());
    match (
        observation.acquisition_started_at_ns,
        observation.acquisition_completed_at_ns,
    ) {
        (Some(start), Some(end)) => {
            validate_acquisition_interval(
                "IGP evidence",
                start,
                None,
                end,
                Some(observation.ingested_at_ns),
            )?;
        }
        (None, None) if !has_retained_evidence => {}
        _ => bail!("IGP retained evidence acquisition interval is absent or contradictory"),
    }
    if observation.families.len() > crate::igp::IGP_FAMILY_ORDER.len() {
        bail!("IGP observation exceeds fixed family boundary")
    }
    for (family, snapshot) in &observation.families {
        let expected_command = fixed_family_command(family).context("unknown IGP family")?;
        if family != &snapshot.family
            || snapshot.command != expected_command
            || snapshot.summary.family != *family
            || snapshot.summary.command != expected_command
            || snapshot.latest_attempt.command.as_deref() != Some(expected_command)
        {
            bail!("IGP family storage identity mismatch")
        }
        if snapshot.adjacencies.len() > MAX_STORED_IGP_FAMILY_ENTRIES
            || snapshot.link_state_entries.len() > MAX_STORED_IGP_FAMILY_ENTRIES
            || snapshot.latest_partial_adjacencies.len() > MAX_STORED_IGP_FAMILY_ENTRIES
            || snapshot.latest_partial_link_state_entries.len() > MAX_STORED_IGP_FAMILY_ENTRIES
        {
            bail!("IGP retained family population exceeds bounded admission envelope")
        }
        if !snapshot.adjacencies.is_empty() && !snapshot.link_state_entries.is_empty() {
            bail!("IGP family cannot mix adjacency and LSDB entries")
        }
        if !snapshot.latest_partial_adjacencies.is_empty()
            && !snapshot.latest_partial_link_state_entries.is_empty()
        {
            bail!("IGP family cannot mix latest partial adjacency and LSDB entries")
        }
        validate_family_entries(
            observation,
            family,
            &snapshot.adjacencies,
            &snapshot.link_state_entries,
        )?;
        validate_family_entries(
            observation,
            family,
            &snapshot.latest_partial_adjacencies,
            &snapshot.latest_partial_link_state_entries,
        )?;
        let retained_count = family_population_count(snapshot);
        if snapshot.summary.positive_empty_population && snapshot.summary.entries != 0 {
            bail!("IGP latest positive-empty summary contradicts its entries count")
        }
        if let Some(retained_summary) = &snapshot.retained_summary {
            if retained_summary.family != *family || retained_summary.command != expected_command {
                bail!("IGP retained family summary identity mismatch")
            }
            if retained_summary.positive_empty_population && retained_count != 0 {
                bail!("IGP positive-empty retained summary contradicts retained population")
            }
            if retained_summary.scope_absent_or_inactive && retained_count != 0 {
                bail!("IGP inactive-scope retained summary contradicts retained population")
            }
        }
        match (&snapshot.retained, &snapshot.retained_summary) {
            (Some(retained), Some(retained_summary)) => {
                if !matches!(
                    retained.evidence_state.as_str(),
                    "current" | "partial_current" | "stale_last_usable"
                ) {
                    bail!("IGP retained lifecycle state is unsupported")
                }
                if !valid_component(&retained.capture_id, 160)
                    || crate::semantic_evidence::parse_time(&retained.observed_at).is_none()
                {
                    bail!("IGP retained capture identity or observation time is malformed")
                }
                if retained.facts_retained != retained_count
                    || retained.facts_retained > retained.facts_validated
                    || retained.facts_validated
                        > retained
                            .facts_emitted
                            .max(retained_summary.accounting.records_encountered)
                {
                    bail!("IGP retained population accounting is inconsistent")
                }
                if retained.output_sha256 != retained_summary.output_sha256
                    || retained.output_bytes != retained_summary.output_bytes
                {
                    bail!("IGP retained output identity does not match retained summary")
                }
                if retained.positive_empty_population != retained_summary.positive_empty_population
                {
                    bail!("IGP retained positive-empty state is inconsistent")
                }
                if retained.evidence_state == "current"
                    && snapshot.latest_attempt.capture_id.as_deref()
                        != Some(retained.capture_id.as_str())
                {
                    bail!(
                        "IGP current retained evidence is not bound to the latest successful capture"
                    )
                }
            }
            (None, None) => {
                if retained_count != 0 {
                    bail!("IGP retained population exists without retained lifecycle metadata")
                }
            }
            _ => bail!("IGP retained lifecycle metadata is incomplete"),
        }
    }
    if serde_json::to_vec(observation)?.len() > MAX_STORED_IGP_OBSERVATION_BYTES {
        bail!("IGP retained observation exceeds bounded storage envelope")
    }
    Ok(())
}

fn merge_family(
    family: &str,
    prior: Option<&StoredIgpFamilySnapshot>,
    candidate: Option<&StoredIgpFamilySnapshot>,
    batch_started_at_ns: i64,
    batch_completed_at_ns: i64,
) -> Option<StoredIgpFamilySnapshot> {
    match (prior, candidate) {
        (None, None) => None,
        (Some(prior), None) => Some(prior.clone()),
        (None, Some(candidate)) => {
            let mut merged = candidate.clone();
            let normalization_outcome = family_normalization_outcome(&merged.summary);
            if outcome_is_partial(&normalization_outcome) {
                promote_latest_partial(&mut merged, batch_started_at_ns, batch_completed_at_ns);
            }
            refresh_retained_lifecycle(&mut merged);
            let _ = family;
            Some(merged)
        }
        (Some(prior), Some(candidate)) => {
            let mut merged = candidate.clone();
            let normalization_outcome = family_normalization_outcome(&merged.summary);
            if outcome_establishes_current_retained(&normalization_outcome) {
                // A complete newer population (including a valid empty or an
                // explicitly inactive scope) replaces older evidence wholesale.
            } else if outcome_is_partial(&normalization_outcome) {
                if prior.retained.is_some() {
                    copy_prior_retained(prior, &mut merged);
                } else {
                    promote_latest_partial(&mut merged, batch_started_at_ns, batch_completed_at_ns);
                }
            } else {
                copy_prior_retained(prior, &mut merged);
            }
            refresh_retained_lifecycle(&mut merged);
            let _ = family;
            Some(merged)
        }
    }
}

fn merge_observations(
    prior: &StoredIgpObservation,
    candidate: &StoredIgpObservation,
) -> StoredIgpObservation {
    let mut merged = candidate.clone();
    let batch_started = candidate.acquisition_started_at_ns.unwrap_or_default();
    let batch_completed = candidate.acquisition_completed_at_ns.unwrap_or_default();
    for (family, _) in crate::igp::IGP_FAMILY_ORDER {
        let value = merge_family(
            family,
            prior.families.get(family),
            candidate.families.get(family),
            batch_started,
            batch_completed,
        );
        if let Some(value) = value {
            merged.families.insert(family.into(), value);
        }
    }
    merged
}

/// Build the production-shaped stored observation from one admitted normalized
/// capture. This function is shared by live collection, qualified replay and
/// integration controls so persistence semantics cannot diverge.
pub fn observation_from_normalization(
    identity: IgpEvidenceIdentity,
    batch_identity: String,
    acquisition_started_at_ns: i64,
    acquisition_completed_at_ns: i64,
    ingested_at_ns: i64,
    software_release: Option<String>,
    envelope_sha256: String,
    normalization: &IgpCaptureNormalization,
) -> Result<StoredIgpObservation> {
    let production_core_clock = matches!(
        identity.source_provenance.as_str(),
        "experimental_shadow_acquisition"
            | "feature_qualified_operational_acquisition"
            | "admitted_live_acquisition_envelope"
            | "qualified_historical_replay"
    );
    let mut families = std::collections::BTreeMap::new();
    for summary in &normalization.families {
        let mut snapshot = StoredIgpFamilySnapshot {
            family: summary.family.clone(),
            command: summary.command.clone(),
            summary: summary.clone(),
            latest_attempt: family_attempt_state(summary, &identity.capture_id),
            retained: None,
            retained_summary: None,
            adjacencies: Vec::new(),
            link_state_entries: Vec::new(),
            latest_partial_adjacencies: Vec::new(),
            latest_partial_link_state_entries: Vec::new(),
        };
        let normalization_outcome = family_normalization_outcome(summary);
        match summary.family.as_str() {
            "ospf_neighbors" | "ospfv3_neighbors" | "isis_neighbors" => {
                let population: Vec<_> = normalization
                    .adjacencies
                    .iter()
                    .filter(|entry| entry.provenance.command == summary.command)
                    .cloned()
                    .collect();
                if outcome_establishes_current_retained(&normalization_outcome) {
                    snapshot.retained = Some(retained_state(
                        "current",
                        &identity.capture_id,
                        acquisition_started_at_ns,
                        acquisition_completed_at_ns,
                        summary,
                        population.len(),
                    ));
                    snapshot.retained_summary = Some(summary.clone());
                    snapshot.adjacencies = population;
                } else if outcome_is_partial(&normalization_outcome) {
                    snapshot.latest_partial_adjacencies = population.clone();
                    snapshot.retained = Some(retained_state(
                        "partial_current",
                        &identity.capture_id,
                        acquisition_started_at_ns,
                        acquisition_completed_at_ns,
                        summary,
                        population.len(),
                    ));
                    snapshot.retained_summary = Some(summary.clone());
                    snapshot.adjacencies = population;
                }
            }
            "ospf_lsdb" | "ospfv3_lsdb" | "isis_lsdb" => {
                let population: Vec<_> = normalization
                    .link_state_entries
                    .iter()
                    .filter(|entry| entry.provenance.command == summary.command)
                    .cloned()
                    .collect();
                if outcome_establishes_current_retained(&normalization_outcome) {
                    snapshot.retained = Some(retained_state(
                        "current",
                        &identity.capture_id,
                        acquisition_started_at_ns,
                        acquisition_completed_at_ns,
                        summary,
                        population.len(),
                    ));
                    snapshot.retained_summary = Some(summary.clone());
                    snapshot.link_state_entries = population;
                } else if outcome_is_partial(&normalization_outcome) {
                    snapshot.latest_partial_link_state_entries = population.clone();
                    snapshot.retained = Some(retained_state(
                        "partial_current",
                        &identity.capture_id,
                        acquisition_started_at_ns,
                        acquisition_completed_at_ns,
                        summary,
                        population.len(),
                    ));
                    snapshot.retained_summary = Some(summary.clone());
                    snapshot.link_state_entries = population;
                }
            }
            _ => bail!("unapproved IGP family in normalization result"),
        }
        refresh_retained_lifecycle(&mut snapshot);
        families.insert(summary.family.clone(), snapshot);
    }
    let normalization_sha256 = normalization_digest(normalization);
    let family_states: Vec<String> = families
        .values()
        .map(|family| family_normalization_outcome(&family.summary))
        .collect();
    let usable = family_states
        .iter()
        .filter(|outcome| {
            outcome_establishes_current_retained(outcome) || outcome_is_partial(outcome)
        })
        .count();
    let current = family_states
        .iter()
        .filter(|outcome| outcome_establishes_current_retained(outcome))
        .count();
    let batch_outcome = if usable == 0 {
        if family_states.iter().all(|outcome| outcome == "unsupported") {
            "unsupported"
        } else {
            "no_eligible_evidence"
        }
    } else if current == family_states.len() {
        "complete"
    } else {
        "partial"
    };
    let observation = StoredIgpObservation {
        identity,
        batch_identity: batch_identity.clone(),
        acquisition_started_at_ns: Some(acquisition_started_at_ns),
        acquisition_completed_at_ns: Some(acquisition_completed_at_ns),
        ingested_at_ns,
        acquisition_clock_domain: if production_core_clock {
            "core_host_realtime_clock".into()
        } else {
            "unknown_clock_domain".into()
        },
        ingestion_clock_domain: if production_core_clock {
            "core_host_realtime_clock".into()
        } else {
            "unknown_clock_domain".into()
        },
        software_release,
        envelope_sha256: envelope_sha256.clone(),
        normalization_sha256: Some(normalization_sha256),
        latest_attempt: Some(IgpBatchAcquisitionAttempt {
            outcome: batch_outcome.into(),
            started_at_ns: Some(acquisition_started_at_ns),
            completed_at_ns: Some(acquisition_completed_at_ns),
            ingested_at_ns: Some(ingested_at_ns),
            failure_class: None,
            failure_detail: None,
            batch_identity: Some(batch_identity),
            envelope_sha256: Some(envelope_sha256),
        }),
        families,
        diagnostics: normalization.diagnostics.clone(),
    };
    validate_stored_observation(&observation)?;
    Ok(observation)
}

pub async fn persist_observation(
    store: &GraphStore,
    observation: &StoredIgpObservation,
) -> Result<String> {
    validate_stored_observation(observation)?;
    let id = observation_identity_key(&observation.identity);
    let write_id = id.clone();
    let candidate = observation.clone();
    let candidate_semantic = semantic_json(&candidate);
    let candidate_started = candidate.acquisition_started_at_ns;
    let name = candidate.identity.canonical_device_id.clone();
    store
        .compare_write_config_items(vec![id.clone()], move |existing| {
            let final_observation = if let Some(Some(prior)) = existing.get(&write_id) {
                if prior.config_class != IGP_OBSERVATION_CONFIG_CLASS {
                    bail!("IGP persistence storage-class collision")
                }
                let prior_observation: StoredIgpObservation =
                    serde_json::from_str(&prior.content_json)
                        .context("invalid prior IGP observation")?;
                validate_stored_observation(&prior_observation)?;
                if prior_observation.batch_identity == candidate.batch_identity
                    && prior_observation.envelope_sha256 == candidate.envelope_sha256
                    && prior_observation.acquisition_started_at_ns == candidate_started
                {
                    // Batch identity and envelope digest are necessary but not
                    // sufficient replay proof: compare the validated semantic
                    // normalization fingerprint and immutable release identity.
                    if prior_observation.software_release == candidate.software_release
                        && prior_observation.normalization_sha256.is_some()
                        && prior_observation.normalization_sha256 == candidate.normalization_sha256
                    {
                        return Ok((Vec::new(), ()));
                    }
                    bail!("equal-position conflicting IGP observation rejected")
                }
                let decision = match (
                    prior_observation.acquisition_started_at_ns,
                    candidate_started,
                ) {
                    (Some(prior_started), Some(candidate_started)) => acquisition_order_decision(
                        Some((prior_started, &semantic_json(&prior_observation))),
                        candidate_started,
                        &candidate_semantic,
                    ),
                    (None, Some(_)) => AcquisitionOrderDecision::AcceptNewer,
                    (Some(_), None) => AcquisitionOrderDecision::RejectOlder,
                    (None, None) => AcquisitionOrderDecision::EqualPositionConflict,
                };
                match decision {
                    AcquisitionOrderDecision::RejectOlder => {
                        bail!("older-start IGP acquisition cannot overwrite newer evidence")
                    }
                    AcquisitionOrderDecision::EqualPositionConflict => {
                        bail!("equal-position conflicting IGP observation rejected")
                    }
                    AcquisitionOrderDecision::ExactReplay => return Ok((Vec::new(), ())),
                    AcquisitionOrderDecision::AcceptNewer => {
                        merge_observations(&prior_observation, &candidate)
                    }
                }
            } else {
                candidate.clone()
            };
            validate_stored_observation(&final_observation)?;
            let final_json = serde_json::to_string(&final_observation)?;
            Ok((
                vec![ConfigItemRecord {
                    id: write_id.clone(),
                    config_class: IGP_OBSERVATION_CONFIG_CLASS.into(),
                    vendor: "frr".into(),
                    name,
                    version: "1".into(),
                    content_json: final_json,
                    enabled: true,
                    created_by: "igp-collector".into(),
                }],
                (),
            ))
        })
        .await?;
    // Temporal OI-5 history is additional immutable retention. Failure is
    // logged as a coverage limitation rather than weakening the already
    // successful current-state write; reconciliation selection will fail
    // closed when the required historical revision is absent.
    if let Err(error) = crate::temporal_igp_retention::retain_temporal_observation(
        store,
        observation,
        crate::temporal_igp_retention::TemporalIgpRetentionConfig::effective(),
    )
    .await
    {
        metrics::counter!("bonsai_igp_temporal_retention_write_errors_total").increment(1);
        tracing::warn!(%error, capture_id = %observation.identity.capture_id, "temporal IGP evidence retention failed");
        let started = observation
            .acquisition_started_at_ns
            .unwrap_or(observation.ingested_at_ns);
        if let Err(gap_error) =
            crate::temporal_igp_retention::record_temporal_acquisition_gap_for_scope(
                store,
                &observation.identity.canonical_device_id,
                &observation.identity.acquisition_profile,
                started,
                "temporal_retention_write_failure",
                &format!(
                    "capture {} retention failed: {error}",
                    observation.identity.capture_id
                ),
            )
            .await
        {
            metrics::counter!("bonsai_igp_temporal_coverage_loss_accounting_errors_total")
                .increment(1);
            tracing::warn!(%gap_error, "temporal retention failure could not be accounted as coverage loss");
        }
    }
    Ok(id)
}

pub async fn read_observation(
    store: &GraphStore,
    identity: &IgpEvidenceIdentity,
) -> Result<StoredIgpObservation> {
    validate_identity(identity)?;
    let id = observation_identity_key(identity);
    let item = store
        .get_config_item(&id)
        .await?
        .filter(|item| item.enabled)
        .context("igp_evidence_unavailable: collect registered device state first")?;
    if item.config_class != IGP_OBSERVATION_CONFIG_CLASS {
        bail!("IGP storage-class mismatch")
    }
    let observation: StoredIgpObservation = serde_json::from_str(&item.content_json)?;
    validate_stored_observation(&observation)?;
    if observation.identity.canonical_device_id != identity.canonical_device_id
        || observation.identity.network_namespace != identity.network_namespace
        || observation.identity.acquisition_profile != identity.acquisition_profile
    {
        bail!("IGP observation canonical identity mismatch")
    }
    Ok(observation)
}

use crate::credentials::ResolvedCredential;
use crate::enrichment::frr_interfaces::{NativeCaptureAdmission, run_capture_helper_bounded};
use crate::igp::{
    FRR_ISIS_LSDB_COMMAND, FRR_ISIS_NEIGHBOR_COMMAND, FRR_OSPF_LSDB_COMMAND,
    FRR_OSPF_NEIGHBOR_COMMAND, FRR_OSPFV3_LSDB_COMMAND, FRR_OSPFV3_NEIGHBOR_COMMAND,
    IgpCaptureAdmission, IgpCaptureContext, parse_frr_igp_capture_envelope_admitted,
};
use std::path::Path;

const CAPTURE_DEADLINE_SECS: u64 = 45;
const HELPER_BATCH_DEADLINE_SECS: u64 = 40;

/// Validate that the IGP features themselves are admitted by the NOS feature
/// authority for the exact inventory release. Artifact qualification for the
/// unrelated interface feature is never treated as IGP qualification. Current
/// IGP support is intentionally experimental shadow evidence unless the
/// registry positively establishes operational support.
fn validate_igp_feature_admission(target: &crate::config::TargetConfig) -> Result<&'static str> {
    let artifact = target
        .software_build
        .as_deref()
        .context("IGP admission requires exact inventory release/build evidence")?;
    if artifact != crate::nos_features::FRR_1061_STRUCTURED_ARTIFACT {
        bail!("inventory release/build is not the exact approved FRR IGP feature artifact")
    }
    let release = crate::nos_features::SoftwareRelease {
        raw: "10.6.1_git".into(),
        train: None,
        build: Some(artifact.to_string()),
        components: std::collections::BTreeMap::new(),
    };
    let receipt = crate::nos_features::builtin_registry().select_receipt(
        &crate::nos_features::ProfileQuery {
            platform: "frr".into(),
            version: release.raw.clone(),
            release: Some(release),
            hardware: Some(crate::nos_features::HardwareScope {
                namespace: Some("default".into()),
                ..Default::default()
            }),
        },
    );
    let crate::nos_features::Selection::Selected(profile) = receipt.selection() else {
        bail!("no selected NOS feature profile admits IGP acquisition for this inventory release")
    };
    if receipt.canonical_platform() != "frr" {
        bail!("IGP feature selection receipt is bound to a different canonical platform")
    }
    let mut qualification = "feature_qualified_operational_acquisition";
    for (feature, required_contracts) in [
        (
            "ospf.frr_json",
            [
                "frr_verified_ssh_igp_snapshot_v2",
                "frr_vtysh_show_ip_ospf_vrf_all_neighbor_detail_json",
                "frr_vtysh_show_ip_ospf_vrf_all_database_detail_json",
            ],
        ),
        (
            "ospfv3.frr_json",
            [
                "frr_verified_ssh_igp_snapshot_v2",
                "frr_vtysh_show_ipv6_ospf6_neighbor_detail_json",
                "frr_vtysh_show_ipv6_ospf6_database_detail_json",
            ],
        ),
        (
            "isis.frr_json",
            [
                "frr_verified_ssh_igp_snapshot_v2",
                "frr_vtysh_show_isis_vrf_all_neighbor_detail_json",
                "frr_vtysh_show_isis_vrf_all_database_detail_json",
            ],
        ),
    ] {
        let flag = profile
            .features
            .get(feature)
            .with_context(|| format!("feature {feature} is absent from the selected profile"))?;
        if !flag.enabled || flag.promotion != crate::nos_features::PromotionState::Shadow {
            bail!("feature {feature} is not enabled in the approved shadow promotion state")
        }
        let normalizer = flag
            .normalizer
            .as_ref()
            .with_context(|| format!("feature {feature} has no normalizer binding"))?;
        if normalizer.id != "frr_igp_operational_normalizer"
            || normalizer.revision != crate::igp::IGP_PARSER_REVISION
        {
            bail!("feature {feature} parser revision is not the registered implementation")
        }
        for required in required_contracts {
            let contract_ok = flag.acquisition.iter().any(|contract| {
                contract.kind == crate::nos_features::AcquisitionKind::CliObservation
                    && contract.contracts.iter().any(|item| item == required)
            });
            if !contract_ok {
                bail!("feature {feature} does not declare acquisition contract {required}")
            }
        }
        if flag.support != crate::nos_features::SupportState::Supported {
            qualification = "experimental_shadow_acquisition";
        }
    }
    Ok(qualification)
}

pub fn approved_igp_families() -> std::collections::BTreeSet<String> {
    crate::igp::IGP_FAMILY_ORDER
        .iter()
        .map(|(family, _)| (*family).to_string())
        .collect()
}

/// Production-shaped live acquisition: verified-SSH fixed read-only capture,
/// trusted admission validation, shared normalization, then a stored
/// observation ready for the transactional persistence boundary. The helper
/// connection itself is the host-key trust enforcement point (paramiko
/// RejectPolicy against the explicitly pinned known-hosts database); the
/// envelope-reported fingerprint is corroborating evidence validated for
/// structure and endpoint consistency by the admission boundary.
pub async fn collect_normalize_frr_igp(
    target: &crate::config::TargetConfig,
    credentials: &ResolvedCredential,
    known_hosts: Option<&Path>,
    collector_id: &str,
    admission: &NativeCaptureAdmission,
) -> Result<StoredIgpObservation> {
    if crate::platform_registry::resolve_target_platform(target).platform_id != "frr" {
        bail!("frr IGP collector requires a standalone-frr inventory target")
    }
    let address = target.primary_ip();
    address
        .parse::<std::net::IpAddr>()
        .context("frr IGP collection requires an inventory IP address")?;
    let known_hosts = known_hosts
        .context("pinned SSH host-key configuration is required for native IGP collection")?;
    let feature_qualification = validate_igp_feature_admission(target).map_err(|error| {
        anyhow::anyhow!("frr IGP shadow dispatch refused by feature admission authority: {error}")
    })?;
    if feature_qualification != "experimental_shadow_acquisition"
        && feature_qualification != "feature_qualified_operational_acquisition"
    {
        bail!("frr IGP shadow dispatch refused: unknown feature qualification state")
    }
    let _ = collector_id;
    let device_id = canonical_device_id(target);
    if admission.device_key() != device_id {
        bail!("native IGP acquisition admission identity mismatch")
    }
    let families = approved_igp_families();
    let _started = crate::graph::common::now_ns();
    let python = std::env::var_os("BONSAI_PYTHON_BIN")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            let local = std::path::PathBuf::from(".venv/bin/python3");
            if local.exists() {
                local
            } else {
                std::path::PathBuf::from("python3")
            }
        });
    let mut cmd = tokio::process::Command::new(python);
    cmd.kill_on_drop(true)
        .arg("scripts/frr_igp_capture.py")
        .arg("--host")
        .arg(address)
        .arg("--username")
        .arg(&credentials.username)
        .arg("--families")
        .arg(families.iter().cloned().collect::<Vec<_>>().join(","))
        .env("BONSAI_CAPTURE_PASSWORD", credentials.password.as_str())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    cmd.arg("--known-hosts").arg(known_hosts);
    let output = run_capture_helper_bounded(
        &mut cmd,
        std::time::Duration::from_secs(CAPTURE_DEADLINE_SECS),
    )
    .await?;
    if !output.status.success() {
        bail!(
            "frr IGP capture failed (helper stderr {} bytes); verify credentials and pinned SSH host keys",
            output.stderr_bytes
        )
    }
    if output.stdout_bytes == 0 {
        bail!("frr IGP capture helper produced no envelope")
    }
    let envelope_sha256 = hex::encode(Sha256::digest(&output.stdout));
    let envelope_text =
        String::from_utf8(output.stdout).context("frr IGP capture envelope is not valid UTF-8")?;
    let envelope_json: serde_json::Value =
        serde_json::from_str(&envelope_text).context("invalid frr IGP capture envelope")?;
    let batch = envelope_json
        .get("acquisition_batch")
        .cloned()
        .context("frr IGP capture envelope is missing acquisition batch metadata")?;
    let batch_started_ns = batch
        .get("started_at_ns")
        .and_then(serde_json::Value::as_i64)
        .context("IGP envelope is missing batch start time")?;
    let batch_completed_ns = batch
        .get("completed_at_ns")
        .and_then(serde_json::Value::as_i64)
        .context("IGP envelope is missing batch completion time")?;
    if batch
        .get("deadline_seconds")
        .and_then(serde_json::Value::as_u64)
        != Some(HELPER_BATCH_DEADLINE_SECS)
    {
        bail!("IGP helper batch deadline does not match the approved acquisition deadline")
    }
    let release_raw = envelope_json
        .get("release_raw")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    if release_raw.as_deref() != Some("10.6.1_git") {
        bail!("actual returned FRR release does not match the selected IGP feature profile")
    }
    let envelope_host = envelope_json
        .get("host")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let trust = IgpCaptureAdmission::live(address.to_string(), 22).with_approved_families(families);
    let ingested = crate::graph::common::now_ns();
    let mut base_context = IgpCaptureContext::new("igp-batch", feature_qualification);
    base_context.canonical_device = Some(device_id.clone());
    base_context.software_release = release_raw.clone();
    base_context.acquired_at_ns = Some(batch_completed_ns);
    base_context.ingested_at_ns = Some(ingested);
    let normalization =
        parse_frr_igp_capture_envelope_admitted(&base_context, &envelope_text, &trust)?;
    let identity = IgpEvidenceIdentity::new(
        target,
        IGP_FRR_ACQUISITION_PROFILE,
        feature_qualification,
        batch_started_ns,
        &address.to_string(),
    );
    let batch_identity = format!(
        "igp-batch-{}",
        hex::encode(Sha256::digest(
            format!(
                "{device_id}\0{batch_started_ns}\0{}\0{envelope_sha256}",
                envelope_host
            )
            .as_bytes()
        ))
    );
    observation_from_normalization(
        identity,
        batch_identity,
        batch_started_ns,
        batch_completed_ns,
        ingested,
        release_raw,
        envelope_sha256,
        &normalization,
    )
}

/// Record a failed acquisition attempt transactionally without touching
/// retained family evidence or the retained evidence acquisition interval.
pub async fn record_acquisition_failure(
    store: &GraphStore,
    target: &crate::config::TargetConfig,
    attempt_started_at_ns: i64,
    failure_class: &str,
    detail: &str,
) -> Result<()> {
    if attempt_started_at_ns <= 0
        || !valid_component(failure_class, 96)
        || failure_class.chars().any(char::is_whitespace)
    {
        bail!("IGP acquisition failure metadata is malformed")
    }
    let detail: String = detail
        .chars()
        .filter(|c| !c.is_control() && *c != '\0')
        .take(200)
        .collect();
    let query_identity = IgpEvidenceIdentity::query(target, IGP_FRR_ACQUISITION_PROFILE);
    let id = observation_identity_key(&query_identity);
    let write_id = id.clone();
    let target_for_write = target.clone();
    let target_for_gap = target.clone();
    let failure_class = failure_class.to_string();
    let failure_class_for_gap = failure_class.clone();
    let detail_for_gap = detail.clone();
    store
        .compare_write_config_items(vec![id.clone()], move |existing| {
            let now = crate::graph::common::now_ns();
            let failure_batch = format!(
                "igp-failed-attempt-{}",
                hex::encode(Sha256::digest(
                    format!(
                        "{}\0{attempt_started_at_ns}\0{failure_class}\0{detail}",
                        canonical_device_id(&target_for_write)
                    )
                    .as_bytes(),
                ))
            );
            let attempt = IgpBatchAcquisitionAttempt {
                outcome: "failed".into(),
                started_at_ns: Some(attempt_started_at_ns),
                completed_at_ns: None,
                ingested_at_ns: Some(now),
                failure_class: Some(failure_class.clone()),
                failure_detail: Some(detail.clone()),
                batch_identity: Some(failure_batch.clone()),
                envelope_sha256: None,
            };
            let mut observation = if let Some(Some(prior)) = existing.get(&write_id) {
                if prior.config_class != IGP_OBSERVATION_CONFIG_CLASS {
                    bail!("IGP persistence storage-class collision")
                }
                let observation: StoredIgpObservation = serde_json::from_str(&prior.content_json)
                    .context("invalid prior IGP observation")?;
                validate_stored_observation(&observation)?;
                observation
            } else {
                let failure_digest = hex::encode(Sha256::digest(failure_batch.as_bytes()));
                StoredIgpObservation {
                    identity: IgpEvidenceIdentity::new(
                        &target_for_write,
                        IGP_FRR_ACQUISITION_PROFILE,
                        "acquisition-attempt-failure",
                        attempt_started_at_ns,
                        &target_for_write.primary_ip(),
                    ),
                    batch_identity: failure_batch.clone(),
                    acquisition_started_at_ns: None,
                    acquisition_completed_at_ns: None,
                    ingested_at_ns: now,
                    acquisition_clock_domain: "unknown_clock_domain".into(),
                    ingestion_clock_domain: "core_host_realtime_clock".into(),
                    software_release: None,
                    envelope_sha256: failure_digest,
                    normalization_sha256: None,
                    latest_attempt: None,
                    families: std::collections::BTreeMap::new(),
                    diagnostics: Vec::new(),
                }
            };
            if let Some(prior_attempt) = &observation.latest_attempt
                && let Some(prior_started) = prior_attempt.started_at_ns
            {
                if attempt_started_at_ns < prior_started {
                    bail!("older IGP acquisition failure cannot overwrite newer attempt evidence")
                }
                if attempt_started_at_ns == prior_started {
                    let identical_failure = prior_attempt.outcome == "failed"
                        && prior_attempt.failure_class.as_deref() == Some(failure_class.as_str())
                        && prior_attempt.failure_detail.as_deref() == Some(detail.as_str());
                    if identical_failure {
                        return Ok((Vec::new(), ()));
                    }
                    bail!("equal-position conflicting IGP acquisition attempt rejected")
                }
            }
            observation.latest_attempt = Some(attempt);
            observation.ingested_at_ns = now;
            observation
                .diagnostics
                .push(format!("acquisition_failure:{failure_class}:{detail}"));
            while observation.diagnostics.len() > 16 {
                observation.diagnostics.remove(0);
            }
            validate_stored_observation(&observation)?;
            let final_json = serde_json::to_string(&observation)?;
            Ok((
                vec![ConfigItemRecord {
                    id: write_id.clone(),
                    config_class: IGP_OBSERVATION_CONFIG_CLASS.into(),
                    vendor: "frr".into(),
                    name: canonical_device_id(&target_for_write),
                    version: "1".into(),
                    content_json: final_json,
                    enabled: true,
                    created_by: "igp-collector".into(),
                }],
                (),
            ))
        })
        .await?;
    if let Err(error) = crate::temporal_igp_retention::record_temporal_acquisition_gap(
        store,
        &target_for_gap,
        IGP_FRR_ACQUISITION_PROFILE,
        attempt_started_at_ns,
        &failure_class_for_gap,
        &detail_for_gap,
    )
    .await
    {
        metrics::counter!("bonsai_igp_temporal_gap_write_errors_total").increment(1);
        tracing::warn!(%error, "temporal IGP acquisition-gap retention failed");
    }
    Ok(())
}

pub const FIXED_COMMANDS: [&str; 6] = [
    FRR_OSPF_NEIGHBOR_COMMAND,
    FRR_OSPF_LSDB_COMMAND,
    FRR_OSPFV3_NEIGHBOR_COMMAND,
    FRR_OSPFV3_LSDB_COMMAND,
    FRR_ISIS_NEIGHBOR_COMMAND,
    FRR_ISIS_LSDB_COMMAND,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn igp_feature_admission_is_not_inherited_from_interface_artifact_alone() {
        let mut target = crate::config::TargetConfig {
            address: "192.0.2.11".into(),
            enabled: true,
            vendor: Some("frr".into()),
            software_build: Some(crate::nos_features::FRR_1061_STRUCTURED_ARTIFACT.into()),
            ..Default::default()
        };
        assert_eq!(
            validate_igp_feature_admission(&target).unwrap(),
            "experimental_shadow_acquisition"
        );
        target.software_build = Some("example.test/frr@sha256:unqualified".into());
        assert!(validate_igp_feature_admission(&target).is_err());
        target.software_build = None;
        assert!(validate_igp_feature_admission(&target).is_err());
    }

    #[test]
    fn legacy_unscoped_sr_index_evidence_is_conservatively_readable() {
        let adjacency: crate::igp::SrAdjacencySidEvidence =
            serde_json::from_value(serde_json::json!({
                "sid": 10,
                "sid_semantics": "srgb_index",
                "flags": {},
                "advertisement_scope": "igp_advertisement"
            }))
            .expect("legacy Adj-SID shape deserializes");
        assert_eq!(
            adjacency.representation_flag_consistency,
            "legacy_revision_not_reconciled"
        );
        assert_eq!(
            adjacency.resolution_eligibility,
            "not_resolution_eligible_legacy_parser_revision"
        );
        let prefix: crate::igp::SrPrefixSidEvidence = serde_json::from_value(serde_json::json!({
            "value": 10,
            "sid_semantics": "srgb_index",
            "flags": {},
            "advertisement_scope": "igp_advertisement"
        }))
        .expect("legacy Prefix-SID shape deserializes");
        let mut segment_routing = crate::igp::IgpSegmentRoutingEvidence {
            evidence_boundary: "legacy_test".into(),
            adjacency_sids: vec![adjacency],
            prefix_sids: vec![prefix],
            ..Default::default()
        };
        assert!(
            validate_segment_routing(&segment_routing, "2026-11-29.operational-ospfv3-te-sr-v5")
                .is_ok(),
            "the preceding semantic revision remains readable only as legacy evidence"
        );
        assert!(
            validate_segment_routing(&segment_routing, crate::igp::IGP_PARSER_REVISION).is_err(),
            "current-revision evidence must not use the corrected legacy srgb_index classification"
        );
        segment_routing.adjacency_sids[0].resolution_eligibility =
            "eligible_for_later_resolution_advertisement_only".into();
        assert!(
            validate_segment_routing(&segment_routing, "2026-11-29.operational-ospfv3-te-sr-v5")
                .is_err(),
            "legacy unscoped index evidence cannot become resolution-eligible"
        );
    }

    #[test]
    fn sr_population_coverage_consistency_is_fail_closed_without_positive_legacy_promotion() {
        let algorithm = crate::igp::SrAlgorithmEvidence {
            algorithm: 0,
            source_label: "SPF".into(),
        };
        let mut segment_routing = crate::igp::IgpSegmentRoutingEvidence {
            evidence_boundary: "test".into(),
            algorithms: vec![algorithm],
            algorithm_population_coverage: Some(
                crate::igp::SR_ALGORITHM_POPULATION_POSITIVE_COMPLETE.into(),
            ),
            ..Default::default()
        };
        assert!(
            validate_segment_routing(&segment_routing, crate::igp::IGP_PARSER_REVISION).is_ok(),
            "consistent current positive-complete coverage remains valid"
        );

        segment_routing.algorithm_population_coverage =
            Some(crate::igp::SR_ALGORITHM_POPULATION_POSITIVELY_ABSENT.into());
        for revision in [
            crate::igp::IGP_PARSER_REVISION,
            "2026-11-29.operational-ospfv3-te-sr-v6",
        ] {
            assert!(
                validate_segment_routing(&segment_routing, revision).is_err(),
                "positive absence cannot coexist with populated algorithms at {revision}"
            );
        }

        segment_routing.algorithms.clear();
        segment_routing.algorithm_population_coverage =
            Some(crate::igp::SR_ALGORITHM_POPULATION_POSITIVE_COMPLETE.into());
        assert!(
            validate_segment_routing(&segment_routing, crate::igp::IGP_PARSER_REVISION).is_err(),
            "positive completeness requires a nonempty valid retained population"
        );

        segment_routing.algorithm_population_coverage =
            Some("unrecognized_future_or_legacy_coverage".into());
        assert!(
            validate_segment_routing(&segment_routing, crate::igp::IGP_PARSER_REVISION).is_err(),
            "current-revision evidence cannot carry unsupported coverage authority"
        );
        assert!(
            validate_segment_routing(&segment_routing, "2026-11-29.operational-ospfv3-te-sr-v6")
                .is_ok(),
            "unrecognized legacy metadata remains readable but has no positive authority"
        );
    }

    #[test]
    fn historical_v6_reserved_srgb_block_is_readable_but_current_revision_rejects_it() {
        let reserved_block = crate::igp::SrBlockEvidence {
            base: 8,
            range: 8,
            end_inclusive: Some(15),
            ipv4_capable: Some(true),
            ipv6_capable: Some(false),
        };
        let segment_routing = crate::igp::IgpSegmentRoutingEvidence {
            evidence_boundary: "test".into(),
            srgb: Some(reserved_block),
            srgb_population_coverage: Some(
                crate::igp::SR_BLOCK_POPULATION_SINGLE_RETAINED_ORDERING_UNKNOWN.into(),
            ),
            ..Default::default()
        };
        assert!(
            validate_segment_routing(&segment_routing, "2026-11-29.operational-ospfv3-te-sr-v6")
                .is_ok(),
            "structurally consistent v6 evidence remains readable as legacy evidence"
        );
        assert!(
            validate_segment_routing(&segment_routing, crate::igp::IGP_PARSER_REVISION).is_err(),
            "new current-revision normalization must reject reserved allocation bases"
        );
    }
}
