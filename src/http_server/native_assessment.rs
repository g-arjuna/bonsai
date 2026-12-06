//! Authenticated read-only cross-NOS native interface/adjacency assessment.
//! The handler reads only through the owning validated retained-evidence
//! paths, derives a bounded on-demand assessment, and performs no acquisition
//! or graph mutation.

use super::{
    AppState,
    auth::{OriginalRoutingAccessScope, Role, RoutingAccessScope},
};
use axum::{
    Json,
    extract::{Path, State},
    http::{Extensions, StatusCode},
};
use serde_json::{Value, json};

use crate::lldp_facts::PopulationCoverage;
use crate::lldp_relationships::{CaptureCoverageEvidence, DeviceIdentityEvidence};
use crate::native_evidence::RetainedEvidenceEnvelope;
use crate::typed_facts::TypedFact;

const MAX_API_RESPONSE_BYTES: usize = 6 * 1024 * 1024;
const MAX_ASSESSMENT_INPUT_FACTS: usize = 2_048;
const MAX_INVENTORY_IDENTITY_CANDIDATES: usize = 128;
const MAX_CONCURRENT_ASSESSMENTS: usize = 4;
const ASSESSMENT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

type ApiError = (StatusCode, Json<Value>);
type ApiResult = Result<Json<Value>, ApiError>;

fn api_error(status: StatusCode, reason_code: &str, description: &str) -> ApiError {
    (
        status,
        Json(json!({
            "error": reason_code,
            "reason_code": reason_code,
            "description": description,
        })),
    )
}

fn bounded_json(mut body: Value) -> ApiResult {
    crate::http_server::make_json_timestamps_lossless(&mut body);
    if body.to_string().len() > MAX_API_RESPONSE_BYTES {
        return Err(api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "response_size_ceiling_exceeded",
            "native assessment exceeds the bounded API response size; narrow retained input rather than streaming unbounded output",
        ));
    }
    Ok(Json(body))
}

fn canonical_device_id(target: &crate::config::TargetConfig) -> String {
    crate::registry::device_identity_key(target)
}

fn scope_allows(extensions: &Extensions, target: &crate::config::TargetConfig) -> bool {
    let canonical = canonical_device_id(target);
    extensions
        .get::<RoutingAccessScope>()
        .and_then(|s| s.speaker.as_ref())
        .is_none_or(|speaker| speaker == &canonical)
}

fn native_scope_allows(extensions: &Extensions, target: &crate::config::TargetConfig) -> bool {
    if !scope_allows(extensions, target) {
        return false;
    }
    // This cross-NOS management-plane assessment has no tenant/RD ownership
    // axis. Constrained original or effective grants fail closed rather than
    // widening into unrestricted device evidence or candidate inventory data.
    let original_restricted = extensions
        .get::<OriginalRoutingAccessScope>()
        .map(|original| &original.0);
    let effective = extensions.get::<RoutingAccessScope>();
    for scope in [original_restricted, effective].into_iter().flatten() {
        if scope.tenant_id.is_some() || scope.vrf_rd.is_some() {
            return false;
        }
    }
    true
}

fn lookup_target(state: &AppState, address: &str) -> Result<crate::config::TargetConfig, ApiError> {
    let targets = state.registry.list_all_targets().map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "inventory_unavailable",
            "inventory unavailable",
        )
    })?;
    let mut matching = targets.into_iter().filter(|t| {
        t.enabled && !t.inventory_only && (t.address == address || t.primary_ip() == address)
    });
    let target = matching.next().ok_or_else(|| {
        api_error(
            StatusCode::NOT_FOUND,
            "native_device_not_found",
            "registered native device not found",
        )
    })?;
    if matching.next().is_some() {
        return Err(api_error(
            StatusCode::CONFLICT,
            "ambiguous_inventory_identity",
            "ambiguous inventory exporter identity",
        ));
    }
    Ok(target)
}

fn decode_validated_facts(
    values: &[Value],
    remaining_budget: usize,
) -> Result<(Vec<TypedFact>, usize), ApiError> {
    // The API ceiling is a total cross-family input budget, not an independent
    // allowance multiplied by the number of vendor evidence families. Family
    // order is fixed by the extraction paths below, making the bounded scan
    // deterministic and explicit.
    let admitted = values.len().min(remaining_budget);
    let omitted = values.len().saturating_sub(admitted);
    let facts = values
        .iter()
        .take(admitted)
        .map(|value| {
            let fact: TypedFact = serde_json::from_value(value.clone()).map_err(|_| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "stored_native_evidence_invalid",
                    "retained typed native evidence is undecodable",
                )
            })?;
            fact.validate().map_err(|_| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "stored_native_evidence_invalid",
                    "retained typed native evidence failed canonical validation",
                )
            })?;
            Ok(fact)
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok((facts, omitted))
}

#[derive(Default)]
struct EvidenceExtraction {
    source_nos: String,
    network_namespace: String,
    evidence_available: bool,
    interface_facts: Vec<TypedFact>,
    network_instance_facts: Vec<TypedFact>,
    lldp_facts: Vec<TypedFact>,
    envelopes: Vec<RetainedEvidenceEnvelope>,
    coverage: Vec<CaptureCoverageEvidence>,
    feature_states: Value,
    retrieval_notes: Vec<String>,
    input_facts_omitted: usize,
    remaining_input_budget: usize,
}

fn vendor_kind(target: &crate::config::TargetConfig) -> &'static str {
    let text = format!(
        "{} {} {}",
        target.vendor.as_deref().unwrap_or_default(),
        target.inventory_platform.as_deref().unwrap_or_default(),
        target.software_build.as_deref().unwrap_or_default()
    )
    .to_ascii_lowercase();
    if text.contains("srlinux") || text.contains("nokia_srlinux") {
        "srlinux"
    } else if text.contains("xrd") {
        "xrd"
    } else if text.contains("eos") || text.contains("arista") || text.contains("ceos") {
        "eos"
    } else if text.contains("frr") {
        "frr"
    } else {
        "unknown"
    }
}

fn evidence_availability(present: bool, usable: bool) -> &'static str {
    if !present {
        "not_acquired"
    } else if usable {
        "available"
    } else {
        "unusable_or_failed_latest_evidence"
    }
}

fn feature_states(interface: &str, network_instance: &str, lldp: &str, extra: Value) -> Value {
    json!({
        "interface_state": interface,
        "network_instance_attachment": network_instance,
        "lldp_adjacency": lldp,
        "vendor_specific_l2": extra,
    })
}

fn map_lldp_capture_outcome(outcome: &str) -> crate::lldp_facts::LldpCaptureOutcome {
    match outcome {
        "complete" | "completed_within_scope" | "success" => {
            crate::lldp_facts::LldpCaptureOutcome::Complete
        }
        "partial" => crate::lldp_facts::LldpCaptureOutcome::Partial,
        "timed_out" => crate::lldp_facts::LldpCaptureOutcome::TimedOut,
        "truncated" => crate::lldp_facts::LldpCaptureOutcome::Truncated,
        "unsupported" => crate::lldp_facts::LldpCaptureOutcome::Unsupported,
        "failed" | "transport_failed" => crate::lldp_facts::LldpCaptureOutcome::Failed,
        _ => crate::lldp_facts::LldpCaptureOutcome::Unknown,
    }
}

fn eos_lldp_coverage(
    observation: &crate::enrichment::eos_l2::EosL2Observation,
    family: &crate::enrichment::eos_l2::EosFamilyResult,
) -> CaptureCoverageEvidence {
    let covered = family
        .coverage
        .as_ref()
        .and_then(|v| v.get("covered_interfaces"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    CaptureCoverageEvidence {
        device_id: observation.device_id.clone(),
        scope: None,
        network_namespace: Some(observation.network_namespace.clone()),
        collector_id: Some(observation.collector_id.clone()),
        source_kind: Some("gnmi_eos_cli".into()),
        capture_outcome: map_lldp_capture_outcome(&family.acquisition_outcome),
        population_coverage: if matches!(
            family.normalization_outcome.as_str(),
            "complete_usable" | "genuine_complete_empty"
        ) && family.facts_omitted_by_retention == 0
        {
            PopulationCoverage::Complete
        } else {
            PopulationCoverage::Partial
        },
        capture_id: Some(family.capture_id.clone()),
        source_generation: Some(observation.inventory_revision_ns),
        acquisition_scope: Some("eos_fixed_cli_lldp_neighbors_detail".into()),
        observation_time: Some(family.observed_at.clone()),
        valid_until: None,
        covered_interfaces: covered,
        evidence_refs: vec![],
    }
}

fn validate_extracted_fact_scope(
    extraction: &EvidenceExtraction,
    canonical_device: &str,
) -> Result<(), ApiError> {
    let capture_ids: std::collections::BTreeSet<&str> = extraction
        .envelopes
        .iter()
        .map(|envelope| envelope.originating_capture_id.as_str())
        .collect();
    for fact in extraction
        .interface_facts
        .iter()
        .chain(extraction.network_instance_facts.iter())
        .chain(extraction.lldp_facts.iter())
    {
        if fact.subject.device_id != canonical_device
            || fact.subject.network_namespace.as_deref()
                != Some(extraction.network_namespace.as_str())
            || !capture_ids.contains(fact.source.capture_id.as_str())
        {
            return Err(api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "stored_native_evidence_invalid",
                "retained typed native evidence is foreign to the validated device, namespace or capture envelope",
            ));
        }
    }
    Ok(())
}

async fn extract_validated_evidence(
    state: &AppState,
    target: &crate::config::TargetConfig,
) -> Result<EvidenceExtraction, ApiError> {
    let kind = vendor_kind(target);
    let mut out = EvidenceExtraction {
        source_nos: kind.into(),
        network_namespace: "default".into(),
        remaining_input_budget: MAX_ASSESSMENT_INPUT_FACTS,
        ..EvidenceExtraction::default()
    };
    let integrity_error = || {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "stored_native_evidence_invalid",
            "retained native evidence failed validation or shared envelope derivation",
        )
    };
    match kind {
        "srlinux" => {
            let (observation, _attempt) =
                super::srlinux_interfaces::load_evidence(state, target).await?;
            let interface_family = observation
                .as_ref()
                .and_then(|o| o.interface_family.as_ref());
            let network_instance_family = observation
                .as_ref()
                .and_then(|o| o.network_instance_family.as_ref());
            out.feature_states = feature_states(
                evidence_availability(
                    interface_family.is_some(),
                    interface_family.is_some_and(|family| family.usable),
                ),
                evidence_availability(
                    network_instance_family.is_some(),
                    network_instance_family.is_some_and(|family| family.usable),
                ),
                "unsupported_no_native_lldp_population",
                json!("unsupported"),
            );
            if let Some(observation) = observation {
                out.evidence_available = true;
                out.network_namespace = observation.network_namespace.clone();
                let mut values = Vec::new();
                if let Some(family) = observation.interface_family.as_ref() {
                    out.envelopes.push(
                        crate::native_evidence::envelope_from_srlinux_family(family)
                            .map_err(|_| integrity_error())?,
                    );
                    values.extend(family.typed_facts.clone());
                }
                let mut ni_values = Vec::new();
                if let Some(family) = observation.network_instance_family.as_ref() {
                    out.envelopes.push(
                        crate::native_evidence::envelope_from_srlinux_family(family)
                            .map_err(|_| integrity_error())?,
                    );
                    ni_values.extend(family.typed_facts.clone());
                }
                let (facts, omitted) = decode_validated_facts(&values, out.remaining_input_budget)?;
                out.input_facts_omitted += omitted;
                out.remaining_input_budget = out.remaining_input_budget.saturating_sub(facts.len());
                out.interface_facts.extend(
                    facts.into_iter().filter(|f| {
                        f.fact_kind == crate::interface_facts::FACT_KIND_INTERFACE_STATE
                    }),
                );
                let (ni_facts, omitted) =
                    decode_validated_facts(&ni_values, out.remaining_input_budget)?;
                out.input_facts_omitted += omitted;
                out.remaining_input_budget =
                    out.remaining_input_budget.saturating_sub(ni_facts.len());
                out.network_instance_facts.extend(
                    ni_facts
                        .into_iter()
                        .filter(|f| f.fact_kind.starts_with("network_instance.")),
                );
            }
        }
        "xrd" => {
            let (observation, _attempt) =
                super::xrd_interfaces::load_evidence(state, target).await?;
            out.feature_states = feature_states(
                evidence_availability(
                    observation.is_some(),
                    observation.as_ref().is_some_and(|o| {
                        o.latest_capture
                            .completeness
                            .latest_usable_evidence
                            .starts_with("usable")
                    }),
                ),
                "unsupported_no_network_instance_population",
                "unsupported_no_native_lldp_population",
                json!("unsupported"),
            );
            if let Some(observation) = observation {
                out.evidence_available = true;
                out.network_namespace = observation.network_namespace.clone();
                out.envelopes.push(
                    crate::native_evidence::envelope_from_xrd_capture(
                        &observation.latest_capture,
                        &observation.network_namespace,
                    )
                    .map_err(|_| integrity_error())?,
                );
                let (facts, omitted) = decode_validated_facts(
                    &observation.latest_capture.typed_facts,
                    out.remaining_input_budget,
                )?;
                out.input_facts_omitted += omitted;
                out.remaining_input_budget = out.remaining_input_budget.saturating_sub(facts.len());
                out.interface_facts = facts
                    .into_iter()
                    .filter(|f| f.fact_kind == crate::interface_facts::FACT_KIND_INTERFACE_STATE)
                    .collect();
            }
        }
        "eos" => {
            let observation =
                match crate::enrichment::eos_l2::latest_observation(&state.store, target).await {
                    Ok(observation) => Some(observation),
                    Err(error) if error.to_string().contains("shadow evidence unavailable") => None,
                    Err(_) => return Err(integrity_error()),
                };
            let lldp_family = observation.as_ref().and_then(|o| {
                o.families
                    .iter()
                    .find(|f| f.fact_kind == crate::lldp_facts::FACT_KIND_LLDP_NEIGHBOR)
            });
            out.feature_states = feature_states(
                "unsupported_no_base_interface_population",
                "unsupported_no_network_instance_population",
                evidence_availability(
                    lldp_family.is_some(),
                    lldp_family.is_some_and(|family| {
                        matches!(
                            family.normalization_outcome.as_str(),
                            "complete_usable" | "partial_usable" | "genuine_complete_empty"
                        )
                    }),
                ),
                json!({
                    "arpnd_neighbor": if observation.as_ref().is_some_and(|o| o.families.iter().any(|f| f.fact_kind == crate::neighbor_facts::FACT_KIND_ARPND_NEIGHBOR)) { "available" } else { "not_acquired" },
                    "mac_forwarding": if observation.as_ref().is_some_and(|o| o.families.iter().any(|f| f.fact_kind == crate::neighbor_facts::FACT_KIND_MAC_FORWARDING)) { "available" } else { "not_acquired" },
                    "vlan_bridge_domain": if observation.as_ref().is_some_and(|o| o.families.iter().any(|f| f.fact_kind == crate::vlan_facts::FACT_KIND_VLAN_BRIDGE_DOMAIN)) { "available" } else { "not_acquired" }
                }),
            );
            if let Some(observation) = observation {
                out.evidence_available = true;
                out.network_namespace = observation.network_namespace.clone();
                for family in &observation.families {
                    if let Ok(envelope) =
                        crate::native_evidence::envelope_from_eos_family(&observation, family)
                    {
                        out.envelopes.push(envelope);
                    } else {
                        return Err(integrity_error());
                    }
                    if family.fact_kind == crate::lldp_facts::FACT_KIND_LLDP_NEIGHBOR {
                        out.coverage.push(eos_lldp_coverage(&observation, family));
                    }
                }
                let (facts, omitted) =
                    decode_validated_facts(&observation.facts, out.remaining_input_budget)?;
                out.input_facts_omitted += omitted;
                out.remaining_input_budget = out.remaining_input_budget.saturating_sub(facts.len());
                out.lldp_facts.extend(
                    facts
                        .into_iter()
                        .filter(|f| f.fact_kind == crate::lldp_facts::FACT_KIND_LLDP_NEIGHBOR),
                );
            }
        }
        "frr" => {
            let observation =
                match crate::enrichment::frr_interfaces::latest_observation(&state.store, target)
                    .await
                {
                    Ok(observation) => Some(observation),
                    Err(error) if error.to_string().contains("shadow evidence unavailable") => None,
                    Err(_) => return Err(integrity_error()),
                };
            let frr_interface_family = observation.as_ref().and_then(|o| {
                o.family_states
                    .iter()
                    .find(|f| f.fact_kind == crate::interface_facts::FACT_KIND_INTERFACE_STATE)
            });
            out.feature_states = feature_states(
                evidence_availability(
                    frr_interface_family
                        .and_then(|f| f.retained.as_ref())
                        .is_some(),
                    frr_interface_family
                        .and_then(|f| f.retained.as_ref())
                        .is_some_and(|retained| {
                            matches!(
                                retained.evidence_state.as_str(),
                                "current" | "partial_current"
                            )
                        }),
                ),
                "unsupported_no_structured_network_instance_population",
                "unsupported_no_typed_retained_lldp_population",
                json!({"arpnd_mac_vlan":"available_when_retained"}),
            );
            if let Some(observation) = observation {
                out.evidence_available = true;
                out.network_namespace = observation.network_namespace.clone();
                for family in &observation.family_states {
                    if family.retained.is_some() {
                        out.envelopes.push(
                            crate::native_evidence::envelope_from_frr_family(&observation, family)
                                .map_err(|_| integrity_error())?,
                        );
                    }
                }
                let (facts, omitted) =
                    decode_validated_facts(&observation.facts, out.remaining_input_budget)?;
                out.input_facts_omitted += omitted;
                out.remaining_input_budget = out.remaining_input_budget.saturating_sub(facts.len());
                out.interface_facts.extend(
                    facts.into_iter().filter(|f| {
                        f.fact_kind == crate::interface_facts::FACT_KIND_INTERFACE_STATE
                    }),
                );
            }
        }
        _ => {
            out.feature_states = feature_states(
                "unsupported",
                "unsupported",
                "unsupported",
                json!("unsupported"),
            );
            out.retrieval_notes
                .push("device inventory does not match a supported native evidence profile".into());
        }
    }
    validate_extracted_fact_scope(&out, &canonical_device_id(target))?;
    Ok(out)
}

fn inventory_identity_evidence(
    state: &AppState,
    extensions: &Extensions,
) -> Result<(Vec<DeviceIdentityEvidence>, bool), ApiError> {
    let targets = state.registry.list_all_targets().map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "inventory_unavailable",
            "inventory unavailable",
        )
    })?;
    let eligible: Vec<_> = targets
        .into_iter()
        .filter(|target| target.enabled && !target.inventory_only)
        .collect();
    let truncated = eligible.len() > MAX_INVENTORY_IDENTITY_CANDIDATES;
    let mut identities = Vec::new();
    for target in eligible.into_iter().take(MAX_INVENTORY_IDENTITY_CANDIDATES) {
        // Restricted speakers may only use candidate metadata for the exact
        // canonical device they are authorized to inspect. Unauthorized
        // inventory is never used as hidden enrichment.
        if !scope_allows(extensions, &target) {
            continue;
        }
        let mut management_addresses = vec![target.primary_ip().to_string()];
        management_addresses.extend(target.extra_ips.iter().cloned());
        management_addresses.sort();
        management_addresses.dedup();
        identities.push(DeviceIdentityEvidence {
            device_id: canonical_device_id(&target),
            scope: None,
            network_namespace: Some("default".into()),
            chassis_ids: vec![],
            typed_chassis_ids: vec![],
            hostnames: target.hostname.clone().into_iter().collect(),
            management_addresses,
            evidence_refs: vec![],
        });
    }
    Ok((identities, truncated))
}

fn assessment_capacity() -> Result<tokio::sync::SemaphorePermit<'static>, ApiError> {
    static PERMITS: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    PERMITS
        .get_or_init(|| tokio::sync::Semaphore::new(MAX_CONCURRENT_ASSESSMENTS))
        .try_acquire()
        .map_err(|_| {
            api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "assessment_capacity_unavailable",
                "bounded concurrent native assessment capacity unavailable",
            )
        })
}

pub(super) async fn assessment(
    State(state): State<AppState>,
    extensions: Extensions,
    Path(address): Path<String>,
) -> ApiResult {
    if extensions.get::<Role>().is_none() {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
            "authentication required",
        ));
    }
    let target = lookup_target(&state, &address)?;
    if !native_scope_allows(&extensions, &target) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "routing_scope_violation",
            "routing scope does not authorize native assessment evidence for this canonical device",
        ));
    }
    let _permit = assessment_capacity()?;
    let assessed = tokio::time::timeout(ASSESSMENT_DEADLINE, async {
        let extraction = extract_validated_evidence(&state, &target).await?;
        let (identities, inventory_candidates_truncated) =
            inventory_identity_evidence(&state, &extensions)?;
        let as_of = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        tokio::task::spawn_blocking(move || {
            let analysis = crate::native_assessment::analyze_native_interface_adjacency(
                &extraction.interface_facts,
                &extraction.network_instance_facts,
                &extraction.lldp_facts,
                &identities,
                &extraction.coverage,
                &as_of,
            );
            (extraction, analysis, inventory_candidates_truncated)
        })
        .await
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "native_assessment_worker_failed",
                "bounded native assessment worker failed",
            )
        })
    })
    .await
    .map_err(|_| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "assessment_deadline_exceeded",
            "bounded native assessment execution deadline was exceeded; result is unknown rather than implicitly empty",
        )
    })??;
    let (extraction, analysis, inventory_candidates_truncated) = assessed;
    let mut analysis_value = serde_json::to_value(&analysis).map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "native_assessment_encoding_failed",
            "native assessment could not be encoded",
        )
    })?;
    let mut output_truncated =
        analysis.truncated || extraction.input_facts_omitted > 0 || inventory_candidates_truncated;
    if inventory_candidates_truncated
        && let Some(limitations) = analysis_value
            .get_mut("limitations")
            .and_then(Value::as_array_mut)
    {
        limitations.push(json!(format!(
            "authorized inventory identity candidates exceeded the bounded ceiling of {MAX_INVENTORY_IDENTITY_CANDIDATES}; remote resolution is an incomplete bounded scan"
        )));
    }
    if extraction.input_facts_omitted > 0 {
        analysis_value["assessment_disposition"] = json!("incomplete_bounded_scan");
        analysis_value["truncated"] = json!(true);
        if let Some(limitations) = analysis_value
            .get_mut("limitations")
            .and_then(Value::as_array_mut)
        {
            limitations.push(json!(format!(
                "bounded API input omitted {} retained facts; absence and relationship completeness are explicitly not established",
                extraction.input_facts_omitted
            )));
        }
    }
    if analysis_value.to_string().len() > MAX_API_RESPONSE_BYTES / 2 {
        if let Some(rows) = analysis_value
            .get_mut("interfaces")
            .and_then(Value::as_array_mut)
        {
            rows.truncate(512);
        }
        if let Some(rows) = analysis_value
            .get_mut("network_instance_attachments")
            .and_then(Value::as_array_mut)
        {
            rows.truncate(256);
        }
        if let Some(assessments) = analysis_value
            .pointer_mut("/lldp_adjacency/assessments")
            .and_then(Value::as_array_mut)
        {
            assessments.truncate(256);
        }
        output_truncated = true;
    }
    let state_label = if extraction.source_nos == "unknown" {
        "unsupported_feature"
    } else if !extraction.evidence_available {
        "evidence_unavailable"
    } else if output_truncated {
        "incomplete_bounded_scan"
    } else {
        "complete_scoped_assessment"
    };
    let canonical = canonical_device_id(&target);
    let restricted_key = extensions.get::<RoutingAccessScope>().is_some_and(|scope| {
        scope.speaker.is_some() || scope.tenant_id.is_some() || scope.vrf_rd.is_some()
    });
    let profile = extraction
        .envelopes
        .first()
        .map(|envelope| envelope.feature_profile.clone())
        .unwrap_or_else(|| "no_retained_native_profile".into());
    let vendor_label = match extraction.source_nos.as_str() {
        "srlinux" => "nokia.srlinux",
        "xrd" => "cisco.xrd",
        "eos" => "arista.eos",
        "frr" => "frr",
        _ => "unknown",
    };
    bounded_json(json!({
        "schema": "bonsai-native-interface-assessment-v1",
        "state": state_label,
        "canonical_device": canonical.clone(),
        "device_address": target.primary_ip(),
        "vendor": vendor_label,
        "profile": profile,
        "namespace": extraction.network_namespace,
        "evidence_available": extraction.evidence_available,
        "authorization_scope": {
            "restricted_key": restricted_key,
            "candidate_inventory_enrichment_scope": if restricted_key { "exact_authorized_device_only" } else { "authorized_inventory" }
        },
        "feature_states": extraction.feature_states,
        "envelopes": extraction.envelopes,
        "assessment": analysis_value,
        "output_truncated": output_truncated,
        "remote_identity_contract": "subtype_preserving_source_fields_authorized_inventory_corroboration_only_no_hidden_unauthorized_enrichment",
        "resource_bounds": {
            "max_input_facts": MAX_ASSESSMENT_INPUT_FACTS,
            "max_inventory_identity_candidates": MAX_INVENTORY_IDENTITY_CANDIDATES,
            "inventory_identity_candidates_truncated": inventory_candidates_truncated,
            "max_response_bytes": MAX_API_RESPONSE_BYTES,
            "input_facts_omitted": extraction.input_facts_omitted,
            "max_concurrent_requests": MAX_CONCURRENT_ASSESSMENTS,
            "deadline_seconds": ASSESSMENT_DEADLINE.as_secs(),
            "acquisition_triggered": false,
            "graph_mutation": false
        },
        "retrieval_notes": extraction.retrieval_notes,
        "authoritative_projection": "none",
        "promotion": "shadow_only"
    }))
}
