//! Shared validated read-view contract for retained native evidence.
//!
//! This module deliberately does not define another persistence store and does
//! not copy vendor fact populations. Producers retain their existing narrow
//! storage representations; this envelope is derived only after those stores'
//! owning validators have accepted the evidence. It gives API/assessment
//! consumers one bounded way to compare provenance, lifecycle, temporal
//! qualification and usability without erasing NOS-specific restrictions.

use serde::{Deserialize, Serialize};

pub const NATIVE_EVIDENCE_ENVELOPE_SCHEMA: &str = "bonsai-native-evidence-envelope-v1";

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClockAlignment {
    /// The source event clock and the collector/acquisition clock have no
    /// established offset. Ordering claims across those domains are invalid.
    UnknownOffset,
    /// The capture had no source-event population, so there is no source clock
    /// interval to align. Positive-empty is a population claim, not time sync.
    NoSourceEvents,
    /// The producer only has local acquisition/receipt time. This is not a
    /// device clock measurement and must not be represented as one.
    LocalAcquisitionOnly,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceClockQualification {
    pub source_time_domain: String,
    pub local_time_domain: String,
    pub alignment: ClockAlignment,
    /// Machine-readable ordering permission. The first slice only permits
    /// ordering inside one domain; cross-source/local ordering is prohibited
    /// whenever alignment is unknown.
    pub ordering_scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Default for EvidenceClockQualification {
    fn default() -> Self {
        Self::unknown_device_offset()
    }
}

impl EvidenceClockQualification {
    pub fn unknown_device_offset() -> Self {
        Self {
            source_time_domain: "device_notification_clock".into(),
            local_time_domain: "collector_acquisition_clock".into(),
            alignment: ClockAlignment::UnknownOffset,
            ordering_scope: "same_domain_only_cross_domain_prohibited".into(),
            detail: Some(
                "device source event time is not known to be aligned with local receipt/acquisition time"
                    .into(),
            ),
        }
    }

    pub fn no_source_events() -> Self {
        Self {
            source_time_domain: "device_notification_clock".into(),
            local_time_domain: "collector_acquisition_clock".into(),
            alignment: ClockAlignment::NoSourceEvents,
            ordering_scope: "local_acquisition_only_no_source_event_interval".into(),
            detail: Some("complete scoped population had no source-timestamped events".into()),
        }
    }

    pub fn local_acquisition_only() -> Self {
        Self {
            source_time_domain: "no_independent_source_event_clock".into(),
            local_time_domain: "collector_acquisition_clock".into(),
            alignment: ClockAlignment::LocalAcquisitionOnly,
            ordering_scope: "local_acquisition_only_cross_domain_not_applicable".into(),
            detail: Some(
                "source observations are timestamped by the local acquisition boundary; no independent device clock is claimed"
                    .into(),
            ),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.source_time_domain.trim().is_empty()
            || self.local_time_domain.trim().is_empty()
            || self.ordering_scope.trim().is_empty()
        {
            return Err("evidence clock qualification is incomplete".into());
        }
        match self.alignment {
            ClockAlignment::UnknownOffset
                if self.ordering_scope != "same_domain_only_cross_domain_prohibited" =>
            {
                Err("unknown clock alignment permits cross-domain ordering".into())
            }
            ClockAlignment::NoSourceEvents
                if self.ordering_scope != "local_acquisition_only_no_source_event_interval" =>
            {
                Err("no-source-event clock qualification contradicts ordering scope".into())
            }
            ClockAlignment::LocalAcquisitionOnly
                if self.ordering_scope != "local_acquisition_only_cross_domain_not_applicable" =>
            {
                Err("local-only clock qualification contradicts ordering scope".into())
            }
            _ => Ok(()),
        }
    }
}

/// Validated metadata view over one independently retained evidence family.
/// Nanosecond fields remain numeric in Rust/storage; HTTP boundaries use the
/// existing lossless `*_ns` decimal-string transformation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RetainedEvidenceEnvelope {
    pub schema: String,
    pub canonical_device: String,
    pub network_namespace: String,
    pub vendor: String,
    pub feature_profile: String,
    pub evidence_family: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fact_kind: Option<String>,
    pub originating_capture_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_capture_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collector_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory_revision_ns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_event_min_ns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_event_max_ns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_acquisition_started_ns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_acquisition_completed_ns: Option<u64>,
    pub clock_qualification: EvidenceClockQualification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalizer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalizer_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping_revision: Option<String>,
    pub population_completeness: String,
    pub field_coverage: String,
    pub latest_attempt_outcome: String,
    pub latest_usable_evidence: String,
    pub usable: bool,
    pub qualification_disposition: String,
    pub shadow_only: bool,
    pub capture_digest: String,
    pub typed_fact_count: usize,
    pub retention_disposition: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_limitations: Vec<String>,
    /// Explicit producer-history limitations. Missing optional provenance is
    /// unknown evidence, not a value copied forward from a newer batch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance_limitations: Vec<String>,
}

pub fn validate_retained_evidence_envelope(
    envelope: &RetainedEvidenceEnvelope,
) -> Result<(), String> {
    if envelope.schema != NATIVE_EVIDENCE_ENVELOPE_SCHEMA
        || envelope.canonical_device.trim().is_empty()
        || envelope.network_namespace.trim().is_empty()
        || envelope.vendor.trim().is_empty()
        || envelope.feature_profile.trim().is_empty()
        || envelope.evidence_family.trim().is_empty()
        || envelope.originating_capture_id.trim().is_empty()
        || envelope.population_completeness.trim().is_empty()
        || envelope.field_coverage.trim().is_empty()
        || envelope.latest_attempt_outcome.trim().is_empty()
        || envelope.latest_usable_evidence.trim().is_empty()
        || envelope.qualification_disposition.trim().is_empty()
        || envelope.retention_disposition.trim().is_empty()
        || envelope.capture_digest.len() != 64
        || !envelope
            .capture_digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err("native evidence envelope identity/provenance is incomplete".into());
    }
    if envelope.collector_id.as_deref().is_some_and(str::is_empty) {
        return Err("native evidence collector identity is malformed".into());
    }
    if !matches!(
        envelope.population_completeness.as_str(),
        "complete_scoped_population"
            | "positive_empty_population"
            | "partially_usable_population"
            | "malformed_population"
            | "resource_truncated_population"
            | "unsupported_population"
            | "unavailable_population"
            | "unknown_population"
    ) {
        return Err("native evidence population completeness is not categorical".into());
    }
    if let (Some(min), Some(max)) = (envelope.source_event_min_ns, envelope.source_event_max_ns)
        && min > max
    {
        return Err("native evidence source event interval is contradictory".into());
    }
    if envelope.source_event_min_ns.is_some() != envelope.source_event_max_ns.is_some() {
        return Err("native evidence source event interval is half-populated".into());
    }
    if let (Some(started), Some(completed)) = (
        envelope.local_acquisition_started_ns,
        envelope.local_acquisition_completed_ns,
    ) && (started == 0 || completed < started)
    {
        return Err("native evidence local acquisition interval is contradictory".into());
    }
    envelope.clock_qualification.validate()?;
    match envelope.clock_qualification.alignment {
        ClockAlignment::UnknownOffset if envelope.source_event_min_ns.is_none() => {
            return Err("source-event clock qualification lacks a source event interval".into());
        }
        ClockAlignment::NoSourceEvents | ClockAlignment::LocalAcquisitionOnly
            if envelope.source_event_min_ns.is_some() =>
        {
            return Err("clock qualification contradicts source event interval presence".into());
        }
        _ => {}
    }
    // Producers use different vocabularies for the outcome of the evidence
    // generation represented by this envelope, and a merged observation may
    // legitimately retain a prior usable family after a newer unrelated family
    // failed. The common invariant is therefore explicit usability labeling:
    // a read view may not simultaneously call evidence usable and not usable.
    // NOS-owned admission validators remain responsible for stricter batch
    // outcome relationships (for example the SR Linux non-admissible batch
    // rule); this envelope does not weaken them.
    if envelope.usable && envelope.latest_usable_evidence.starts_with("not_usable") {
        return Err("native evidence usability labels are contradictory".into());
    }
    if !envelope.usable && envelope.latest_usable_evidence.starts_with("usable") {
        return Err("native evidence usability labels are contradictory".into());
    }
    if !envelope.shadow_only {
        return Err("native evidence envelope falsely claims authoritative qualification".into());
    }
    Ok(())
}

/// Parse the typed-fact RFC-3339 source observation times into a same-source
/// interval. This is only valid for producers whose `observed_at` contract is
/// the source notification/event clock; local CLI capture-time producers must
/// not use it to fabricate a device clock domain.
pub fn source_interval_from_facts(
    facts: &[crate::typed_facts::TypedFact],
) -> Result<(Option<u64>, Option<u64>), String> {
    let mut min = None::<u64>;
    let mut max = None::<u64>;
    for fact in facts {
        let dt = chrono::DateTime::parse_from_rfc3339(&fact.observed_at)
            .map_err(|_| "typed fact source observation time is malformed".to_string())?;
        let secs = u64::try_from(dt.timestamp())
            .map_err(|_| "typed fact source observation time is before the epoch".to_string())?;
        let ns = secs.saturating_mul(1_000_000_000) + u64::from(dt.timestamp_subsec_nanos());
        min = Some(min.map_or(ns, |v: u64| v.min(ns)));
        max = Some(max.map_or(ns, |v: u64| v.max(ns)));
    }
    Ok((min, max))
}

fn decode_typed_facts(
    values: &[serde_json::Value],
) -> Result<Vec<crate::typed_facts::TypedFact>, String> {
    values
        .iter()
        .map(|value| {
            serde_json::from_value(value.clone())
                .map_err(|_| "retained typed fact is undecodable".to_string())
        })
        .collect()
}

fn completeness_value(
    family: &crate::srlinux_interface_acquisition::SrlinuxFamilyCapture,
    key: &str,
) -> String {
    family
        .completeness
        .get(key)
        .cloned()
        .unwrap_or_else(|| "unknown".into())
}

fn srlinux_shared_population(
    family: &crate::srlinux_interface_acquisition::SrlinuxFamilyCapture,
) -> String {
    let population = completeness_value(family, "population_completeness");
    let normalization = completeness_value(family, "normalization_outcome");
    match population.as_str() {
        "positive_empty" => "positive_empty_population".into(),
        "complete_within_scope" => "complete_scoped_population".into(),
        "partial_capture" if normalization == "resource_exhausted" => {
            "resource_truncated_population".into()
        }
        "partial_capture" | "partial" => "partially_usable_population".into(),
        "unavailable" if normalization == "invalid_input" || normalization == "failed_closed" => {
            "malformed_population".into()
        }
        "unavailable" => "unavailable_population".into(),
        _ => "unknown_population".into(),
    }
}

fn xrd_shared_population(capture: &crate::xrd_interface_acquisition::XrdCaptureResult) -> String {
    match capture.completeness.population_completeness.as_str() {
        "positively_empty" | "positive_empty" => "positive_empty_population".into(),
        "complete" => "complete_scoped_population".into(),
        "partial" => "partially_usable_population".into(),
        "truncated" => "resource_truncated_population".into(),
        "no_usable_records" if capture.completeness.normalization_outcome == "malformed_input" => {
            "malformed_population".into()
        }
        "no_usable_records" => "unavailable_population".into(),
        _ => "unknown_population".into(),
    }
}

fn eos_shared_population(family: &crate::enrichment::eos_l2::EosFamilyResult) -> String {
    if family.positive_empty_population {
        return "positive_empty_population".into();
    }
    if family.facts_omitted_by_retention > 0 {
        return "resource_truncated_population".into();
    }
    match family.normalization_outcome.as_str() {
        "complete_usable" => "complete_scoped_population".into(),
        "partial_usable" => "partially_usable_population".into(),
        "invalid_input" => "malformed_population".into(),
        "unsupported_release_or_format" => "unsupported_population".into(),
        "capture_failed" | "capture_unavailable" | "capture_timed_out" | "no_usable_records" => {
            "unavailable_population".into()
        }
        _ => "unknown_population".into(),
    }
}

fn frr_shared_population(
    retained: &crate::enrichment::frr_interfaces::FamilyRetainedEvidenceState,
) -> String {
    if retained.positive_empty_population {
        return "positive_empty_population".into();
    }
    if retained.retention_truncated {
        return "resource_truncated_population".into();
    }
    match retained.evidence_state.as_str() {
        "current" => "complete_scoped_population".into(),
        "partial_current" => "partially_usable_population".into(),
        // Staleness is freshness/lifecycle, not population absence. Without a
        // retained normalization-outcome field the exact original completeness
        // is unknown; do not erase usable historical evidence as unavailable.
        "stale_last_usable" => "unknown_population".into(),
        _ => "unknown_population".into(),
    }
}

fn missing_provenance(limitations: &mut Vec<String>, field: &str, missing: bool) {
    if missing {
        limitations.push(format!(
            "{field}_not_retained_historical_provenance_unknown"
        ));
    }
}

/// Validated read envelope for one independently retained SR Linux family.
pub fn envelope_from_srlinux_family(
    family: &crate::srlinux_interface_acquisition::SrlinuxFamilyCapture,
) -> Result<RetainedEvidenceEnvelope, String> {
    let fact_kind = match family.family.as_str() {
        "interfaces" => Some(crate::interface_facts::FACT_KIND_INTERFACE_STATE.to_string()),
        "network-instances" => Some("network_instance.*".to_string()),
        _ => None,
    };
    let envelope = RetainedEvidenceEnvelope {
        schema: NATIVE_EVIDENCE_ENVELOPE_SCHEMA.into(),
        canonical_device: family.device_id.clone(),
        network_namespace: family.network_namespace.clone(),
        vendor: "nokia.srlinux".into(),
        feature_profile: family.profile.clone(),
        evidence_family: family.family.clone(),
        fact_kind,
        originating_capture_id: family.capture_id.clone(),
        batch_capture_id: Some(family.batch_capture_id.clone()),
        collector_id: Some(family.collector_id.clone()),
        inventory_revision_ns: Some(family.inventory_revision_ns),
        execution_generation: family.execution_generation,
        source_event_min_ns: family.source_event_min_ns,
        source_event_max_ns: family.source_event_max_ns,
        local_acquisition_started_ns: Some(family.started_at_ns),
        local_acquisition_completed_ns: Some(family.completed_at_ns),
        clock_qualification: family.clock_qualification.clone(),
        normalizer_id: family.normalizer_id.clone(),
        normalizer_revision: family.normalizer_revision.clone(),
        mapping_revision: family.mapping_revision.clone(),
        population_completeness: srlinux_shared_population(family),
        field_coverage: if family.completeness.contains_key("field_coverage") {
            completeness_value(family, "field_coverage")
        } else {
            "unknown".into()
        },
        latest_attempt_outcome: family.outcome.clone(),
        latest_usable_evidence: completeness_value(family, "latest_usable_evidence"),
        usable: family.usable,
        qualification_disposition: family.qualification_disposition.clone(),
        shadow_only: true,
        capture_digest: family.capture_sha256.clone(),
        typed_fact_count: family.typed_facts.len(),
        retention_disposition: "digest_and_validated_typed_evidence_no_durable_raw_capture".into(),
        resource_limitations: vec![
            "bounded_response_update_byte_and_typed_fact_retention".into(),
            "independent_family_retention_not_atomic_snapshot".into(),
        ],
        provenance_limitations: vec![],
    };
    validate_retained_evidence_envelope(&envelope)?;
    Ok(envelope)
}

/// Validated read envelope for the single-family XRd OpenConfig capture.
pub fn envelope_from_xrd_capture(
    capture: &crate::xrd_interface_acquisition::XrdCaptureResult,
    network_namespace: &str,
) -> Result<RetainedEvidenceEnvelope, String> {
    let facts = decode_typed_facts(&capture.typed_facts)?;
    // XRd entity facts use the source gNMI notification timestamp range.
    // Normalizer status facts are local acquisition/normalization metadata,
    // not device source events, so they must not fabricate or widen the
    // source-event interval. Positive-empty captures therefore remain
    // no-source-events rather than accidentally acquiring a local timestamp.
    let source_facts: Vec<_> = facts
        .iter()
        .filter(|fact| fact.subject.entity.is_some() && fact.payload.fields.is_some())
        .cloned()
        .collect();
    let (source_min, source_max) = source_interval_from_facts(&source_facts)?;
    let clock = if source_min.is_some() {
        EvidenceClockQualification::unknown_device_offset()
    } else if capture.completeness.population_completeness == "positive_empty"
        || capture.completeness.population_completeness == "positively_empty"
    {
        EvidenceClockQualification::no_source_events()
    } else {
        EvidenceClockQualification::local_acquisition_only()
    };
    let envelope = RetainedEvidenceEnvelope {
        schema: NATIVE_EVIDENCE_ENVELOPE_SCHEMA.into(),
        canonical_device: capture.device_id.clone(),
        network_namespace: network_namespace.into(),
        vendor: "cisco.xrd".into(),
        feature_profile: capture.profile.clone(),
        evidence_family: "interfaces".into(),
        fact_kind: Some(crate::interface_facts::FACT_KIND_INTERFACE_STATE.into()),
        originating_capture_id: capture.capture_id.clone(),
        batch_capture_id: None,
        collector_id: Some(capture.collector_id.clone()),
        inventory_revision_ns: (capture.inventory_revision_ns != 0)
            .then_some(capture.inventory_revision_ns),
        execution_generation: capture.execution_generation,
        source_event_min_ns: source_min,
        source_event_max_ns: source_max,
        local_acquisition_started_ns: Some(capture.started_at_ns),
        local_acquisition_completed_ns: Some(capture.completed_at_ns),
        clock_qualification: clock,
        normalizer_id: capture
            .normalization
            .as_ref()
            .and_then(|n| n.normalizer_id.clone()),
        normalizer_revision: capture
            .normalization
            .as_ref()
            .and_then(|n| n.parser_revision.clone()),
        mapping_revision: capture
            .normalization
            .as_ref()
            .and_then(|n| n.mapping_revision.clone()),
        population_completeness: xrd_shared_population(capture),
        field_coverage: if capture.completeness.field_coverage.trim().is_empty() {
            "unknown".into()
        } else {
            capture.completeness.field_coverage.clone()
        },
        latest_attempt_outcome: capture.outcome.clone(),
        latest_usable_evidence: capture.completeness.latest_usable_evidence.clone(),
        usable: capture
            .completeness
            .latest_usable_evidence
            .starts_with("usable"),
        qualification_disposition: capture.qualification_disposition.clone(),
        shadow_only: capture.shadow_only,
        capture_digest: capture.capture_sha256.clone(),
        typed_fact_count: capture.typed_facts.len(),
        retention_disposition: "digest_and_validated_typed_evidence_no_durable_raw_capture".into(),
        resource_limitations: vec![
            "single_family_once_capture".into(),
            "bounded_response_update_and_fact_retention".into(),
        ],
        provenance_limitations: vec![],
    };
    validate_retained_evidence_envelope(&envelope)?;
    Ok(envelope)
}

/// Validated read envelope for one independently retained EOS L2 family.
/// EOS CLI observations have local acquisition time only; no independent device
/// clock alignment is fabricated.
pub fn envelope_from_eos_family(
    observation: &crate::enrichment::eos_l2::EosL2Observation,
    family: &crate::enrichment::eos_l2::EosFamilyResult,
) -> Result<RetainedEvidenceEnvelope, String> {
    let usable = matches!(
        family.normalization_outcome.as_str(),
        "complete_usable" | "partial_usable" | "genuine_complete_empty"
    );
    let digest = family
        .output_sha256
        .clone()
        .ok_or_else(|| "EOS retained family lacks output digest".to_string())?;
    let envelope = RetainedEvidenceEnvelope {
        schema: NATIVE_EVIDENCE_ENVELOPE_SCHEMA.into(),
        canonical_device: observation.device_id.clone(),
        network_namespace: observation.network_namespace.clone(),
        vendor: "arista.eos".into(),
        feature_profile: observation.profile.clone(),
        evidence_family: family.feature.clone(),
        fact_kind: Some(family.fact_kind.clone()),
        originating_capture_id: family.capture_id.clone(),
        batch_capture_id: family
            .batch_capture_id
            .clone()
            .or_else(|| Some(family.capture_id.clone())),
        collector_id: family.collector_id.clone(),
        inventory_revision_ns: family.inventory_revision_ns,
        execution_generation: family.execution_generation,
        source_event_min_ns: None,
        source_event_max_ns: None,
        local_acquisition_started_ns: family.acquisition_started_at_ns,
        local_acquisition_completed_ns: Some(family.observed_at_ns),
        clock_qualification: EvidenceClockQualification::local_acquisition_only(),
        normalizer_id: family.normalizer_id.clone(),
        normalizer_revision: family.normalizer_revision.clone(),
        mapping_revision: family.mapping_revision.clone(),
        population_completeness: eos_shared_population(family),
        field_coverage: family
            .report
            .get("field_coverage")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown")
            .into(),
        latest_attempt_outcome: family.acquisition_outcome.clone(),
        latest_usable_evidence: family.retention_basis.clone(),
        usable,
        qualification_disposition: observation.qualification.clone(),
        shadow_only: observation.shadow_only,
        capture_digest: digest,
        typed_fact_count: family.facts_retained,
        retention_disposition: if family.raw_output.is_some() {
            "bounded_raw_output_and_validated_typed_evidence".into()
        } else {
            "digest_and_validated_typed_evidence_raw_omitted_or_unavailable".into()
        },
        resource_limitations: vec![
            "fixed_cli_family".into(),
            "bounded_output_and_fact_retention".into(),
            "sequential_non_atomic_family_batch".into(),
        ],
        provenance_limitations: {
            let mut limitations = Vec::new();
            missing_provenance(
                &mut limitations,
                "collector_id",
                family.collector_id.is_none(),
            );
            missing_provenance(
                &mut limitations,
                "inventory_revision_ns",
                family.inventory_revision_ns.is_none(),
            );
            missing_provenance(
                &mut limitations,
                "acquisition_started_at_ns",
                family.acquisition_started_at_ns.is_none(),
            );
            missing_provenance(
                &mut limitations,
                "normalizer_revision",
                family.normalizer_revision.is_none(),
            );
            limitations
        },
    };
    validate_retained_evidence_envelope(&envelope)?;
    Ok(envelope)
}

/// Validated read envelope for one independently retained FRR feature family.
pub fn envelope_from_frr_family(
    observation: &crate::enrichment::frr_interfaces::StoredFrrInterfaceShadowObservation,
    family: &crate::enrichment::frr_interfaces::StoredFeatureFamilyState,
) -> Result<RetainedEvidenceEnvelope, String> {
    let retained = family
        .retained
        .as_ref()
        .ok_or_else(|| "FRR family lacks retained evidence".to_string())?;
    let digest = retained
        .output_sha256
        .clone()
        .ok_or_else(|| "FRR retained family lacks output digest".to_string())?;
    let usable = matches!(
        retained.evidence_state.as_str(),
        "current" | "partial_current" | "stale_last_usable"
    );
    let envelope = RetainedEvidenceEnvelope {
        schema: NATIVE_EVIDENCE_ENVELOPE_SCHEMA.into(),
        canonical_device: observation.device_id.clone(),
        network_namespace: observation.network_namespace.clone(),
        vendor: "frr".into(),
        feature_profile: observation.profile_id.clone(),
        evidence_family: family.feature.clone(),
        fact_kind: Some(family.fact_kind.clone()),
        originating_capture_id: retained.capture_id.clone(),
        batch_capture_id: retained
            .batch_capture_id
            .clone()
            .or_else(|| Some(retained.capture_id.clone())),
        collector_id: retained.collector_id.clone(),
        inventory_revision_ns: None,
        execution_generation: None,
        source_event_min_ns: None,
        source_event_max_ns: None,
        local_acquisition_started_ns: retained
            .acquisition_started_at_ns
            .and_then(|value| u64::try_from(value).ok()),
        local_acquisition_completed_ns: retained
            .acquisition_completed_at_ns
            .and_then(|value| u64::try_from(value).ok())
            .or_else(|| {
                chrono::DateTime::parse_from_rfc3339(&retained.observed_at)
                    .ok()
                    .and_then(|dt| {
                        u64::try_from(dt.timestamp()).ok().map(|secs| {
                            secs.saturating_mul(1_000_000_000)
                                + u64::from(dt.timestamp_subsec_nanos())
                        })
                    })
            }),
        clock_qualification: EvidenceClockQualification::local_acquisition_only(),
        normalizer_id: retained.normalizer_id.clone(),
        normalizer_revision: retained.normalizer_revision.clone(),
        mapping_revision: retained.mapping_revision.clone(),
        population_completeness: frr_shared_population(retained),
        field_coverage: retained
            .report
            .as_ref()
            .and_then(|report| report.get("field_coverage"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown")
            .into(),
        latest_attempt_outcome: family.latest_attempt.outcome.clone(),
        latest_usable_evidence: retained.evidence_state.clone(),
        usable,
        qualification_disposition: observation.qualification.clone(),
        shadow_only: observation.shadow_only,
        capture_digest: digest,
        typed_fact_count: retained.facts_retained,
        retention_disposition: if retained.raw_output_retained {
            "bounded_raw_output_and_validated_typed_evidence".into()
        } else {
            "digest_and_validated_typed_evidence_raw_omitted_or_unavailable".into()
        },
        resource_limitations: vec![
            "bounded_output_and_fact_retention".into(),
            "sequential_non_atomic_family_batch".into(),
        ],
        provenance_limitations: {
            let mut limitations = Vec::new();
            missing_provenance(
                &mut limitations,
                "collector_id",
                retained.collector_id.is_none(),
            );
            missing_provenance(
                &mut limitations,
                "acquisition_started_at_ns",
                retained.acquisition_started_at_ns.is_none(),
            );
            missing_provenance(
                &mut limitations,
                "normalizer_revision",
                retained.normalizer_revision.is_none(),
            );
            limitations.push("inventory_revision_and_execution_generation_not_part_of_frr_ssh_retention_contract".into());
            limitations
        },
    };
    validate_retained_evidence_envelope(&envelope)?;
    Ok(envelope)
}
