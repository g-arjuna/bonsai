//! Authenticated read-only cross-NOS native interface/adjacency assessment.
//! The handler reads only through the owning validated retained-evidence
//! paths, derives a bounded on-demand assessment, and performs no acquisition
//! or graph mutation.

use super::{
    AppState,
    auth::{AuthenticatedCredential, OriginalRoutingAccessScope, Role, RoutingAccessScope},
};
use axum::{
    Json,
    extract::{Path, State},
    http::{Extensions, StatusCode},
};
use serde_json::{Value, json};

use crate::lldp_facts::PopulationCoverage;
use crate::lldp_relationships::{CaptureCoverageEvidence, DeviceIdentityEvidence};
use crate::native_assessment::{AssessmentFamilyInputCoverage, AssessmentInputCoverage};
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

fn credential_invalid() -> ApiError {
    api_error(
        StatusCode::UNAUTHORIZED,
        "credential_no_longer_valid",
        "authenticated credential is revoked, disabled, expired or no longer present; assessment result is not returned under stale authority",
    )
}

fn revalidate_authenticated_credential(
    state: &AppState,
    extensions: &Extensions,
) -> Result<(), ApiError> {
    let credential = extensions
        .get::<AuthenticatedCredential>()
        .ok_or_else(credential_invalid)?;
    match credential {
        AuthenticatedCredential::Jwt {
            subject,
            jti,
            source,
        } => {
            let revoked = state.store.auth_store.is_jwt_revoked(jti).map_err(|_| {
                api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authentication_state_unavailable",
                    "credential revocation state unavailable; denying assessment response",
                )
            })?;
            if revoked {
                return Err(credential_invalid());
            }
            match source.as_deref().unwrap_or("local") {
                "env" => Ok(()),
                "local" | "ldap" => match state.store.auth_store.get_user(subject) {
                    Ok(Some(user)) if user.enabled => Ok(()),
                    Ok(None) if source.as_deref() == Some("ldap") => Ok(()),
                    Ok(_) => Err(credential_invalid()),
                    Err(_) => Err(api_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "authentication_state_unavailable",
                        "account state unavailable; denying assessment response",
                    )),
                },
                _ => Err(credential_invalid()),
            }
        }
        AuthenticatedCredential::ApiKey { id } => {
            let keys = state.store.auth_store.list_api_keys().map_err(|_| {
                api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authentication_state_unavailable",
                    "API-key state unavailable; denying assessment response",
                )
            })?;
            let now_ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos() as i64)
                .unwrap_or(i64::MAX);
            match keys.iter().find(|key| &key.id == id) {
                Some(key)
                    if key.enabled && (key.expires_at_ns == 0 || key.expires_at_ns >= now_ns) =>
                {
                    Ok(())
                }
                _ => Err(credential_invalid()),
            }
        }
    }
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

fn decode_validated_facts_for_kinds(
    values: &[Value],
    budget: usize,
    accepted_kinds: &[&str],
) -> Result<(Vec<TypedFact>, AssessmentFamilyInputCoverage), ApiError> {
    // Decode and validate the bounded vendor-retained population once, then
    // deterministically admit only facts relevant to the requested analytical
    // family. Unrelated fixed-family facts do not consume the assessment
    // budget; omitted relevant facts remain explicit. Validation is not
    // selective: malformed retained typed evidence anywhere in the family
    // still fails closed instead of being hidden by analytical filtering.
    let mut relevant = Vec::new();
    for value in values {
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
        if accepted_kinds.iter().any(|kind| fact.fact_kind == *kind) {
            relevant.push(fact);
        }
    }
    relevant.sort_by(|a, b| {
        (
            &a.fact_kind,
            &a.subject.entity,
            a.source.sequence,
            &a.source.capture_id,
            &a.fact_id,
        )
            .cmp(&(
                &b.fact_kind,
                &b.subject.entity,
                b.source.sequence,
                &b.source.capture_id,
                &b.fact_id,
            ))
    });
    let stored_relevant_facts = relevant.len();
    let admitted = stored_relevant_facts.min(budget);
    let omitted_relevant_facts = stored_relevant_facts.saturating_sub(admitted);
    relevant.truncate(admitted);
    Ok((
        relevant,
        AssessmentFamilyInputCoverage {
            budget,
            admitted_facts: admitted,
            omitted_relevant_facts,
            stored_relevant_facts,
            kinds: accepted_kinds
                .iter()
                .map(|kind| (*kind).to_string())
                .collect(),
        },
    ))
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
    input_coverage: AssessmentInputCoverage,
    acquisition_lifecycle: Value,
}

fn admit_relevant_family(
    out: &mut EvidenceExtraction,
    family: &str,
    values: &[Value],
    budget: usize,
    kinds: &[&str],
) -> Result<Vec<TypedFact>, ApiError> {
    let (facts, coverage) = decode_validated_facts_for_kinds(values, budget, kinds)?;
    out.input_facts_omitted += coverage.omitted_relevant_facts;
    out.input_coverage.omitted_relevant_facts += coverage.omitted_relevant_facts;
    out.input_coverage.admitted_facts += facts.len();
    match family {
        "interface" => out.input_coverage.interface = coverage,
        "network_instance" => out.input_coverage.network_instance = coverage,
        "lldp" => out.input_coverage.lldp = coverage,
        _ => {}
    }
    Ok(facts)
}

fn lifecycle_json(
    latest_attempt: Option<Value>,
    acquisition: Option<Value>,
    usable: bool,
) -> Value {
    let attempt_outcome = latest_attempt
        .as_ref()
        .and_then(|value| {
            value.get("outcome").or_else(|| {
                value
                    .get("capture")
                    .and_then(|capture| capture.get("outcome"))
            })
        })
        .cloned()
        .unwrap_or(Value::Null);
    let never_acquired = latest_attempt.is_none() && acquisition.is_none();
    json!({
        "latest_attempt": latest_attempt.unwrap_or(Value::Null),
        "acquisition_state": acquisition.unwrap_or(Value::Null),
        "latest_attempt_outcome": attempt_outcome,
        "latest_usable_evidence_available": usable,
        "attempt_and_retained_evidence_identity": "independent",
        "never_acquired": never_acquired
    })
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
        collector_id: family.collector_id.clone(),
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
        source_generation: family.inventory_revision_ns,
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
        input_coverage: AssessmentInputCoverage {
            total_fact_budget: MAX_ASSESSMENT_INPUT_FACTS,
            inventory_identity_scan_complete: true,
            ..AssessmentInputCoverage::default()
        },
        acquisition_lifecycle: json!({"state":"not_acquired"}),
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
            let (observation, attempt) =
                super::srlinux_interfaces::load_evidence(state, target).await?;
            let interface_family = observation
                .as_ref()
                .and_then(|o| o.interface_family.as_ref());
            let network_instance_family = observation
                .as_ref()
                .and_then(|o| o.network_instance_family.as_ref());
            let usable = interface_family.is_some_and(|family| family.usable)
                || network_instance_family.is_some_and(|family| family.usable);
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
            out.acquisition_lifecycle = lifecycle_json(
                attempt
                    .as_ref()
                    .and_then(|attempt| serde_json::to_value(attempt).ok()),
                None,
                usable,
            );
            if let Some(observation) = observation {
                out.evidence_available = usable;
                out.network_namespace = observation.network_namespace.clone();
                if let Some(family) = observation.interface_family.as_ref() {
                    if family.usable {
                        out.envelopes.push(
                            crate::native_evidence::envelope_from_srlinux_family(family)
                                .map_err(|_| integrity_error())?,
                        );
                        out.interface_facts = admit_relevant_family(
                            &mut out,
                            "interface",
                            &family.typed_facts,
                            MAX_ASSESSMENT_INPUT_FACTS / 2,
                            &[crate::interface_facts::FACT_KIND_INTERFACE_STATE],
                        )?;
                    } else {
                        out.retrieval_notes.push(
                            "SR Linux interface family is lifecycle/attempt evidence only and is not admitted as usable analytical input".into(),
                        );
                    }
                }
                if let Some(family) = observation.network_instance_family.as_ref() {
                    if family.usable {
                        out.envelopes.push(
                            crate::native_evidence::envelope_from_srlinux_family(family)
                                .map_err(|_| integrity_error())?,
                        );
                        out.network_instance_facts = admit_relevant_family(
                            &mut out,
                            "network_instance",
                            &family.typed_facts,
                            MAX_ASSESSMENT_INPUT_FACTS / 2,
                            &[
                                crate::network_instance_facts::FACT_KIND_NETWORK_INSTANCE_STATE,
                                crate::network_instance_facts::FACT_KIND_NETWORK_INSTANCE_ATTACHMENT,
                            ],
                        )?;
                    } else {
                        out.retrieval_notes.push(
                            "SR Linux network-instance family is lifecycle/attempt evidence only and is not admitted as usable analytical input".into(),
                        );
                    }
                }
            }
        }
        "xrd" => {
            let (observation, attempt) =
                super::xrd_interfaces::load_evidence(state, target).await?;
            let usable = observation.as_ref().is_some_and(|o| {
                o.latest_capture
                    .completeness
                    .latest_usable_evidence
                    .starts_with("usable")
            });
            out.feature_states = feature_states(
                evidence_availability(observation.is_some(), usable),
                "unsupported_no_network_instance_population",
                "unsupported_no_native_lldp_population",
                json!("unsupported"),
            );
            out.acquisition_lifecycle = lifecycle_json(
                attempt
                    .as_ref()
                    .and_then(|attempt| serde_json::to_value(attempt).ok()),
                None,
                usable,
            );
            if let Some(observation) = observation {
                out.evidence_available = usable;
                out.network_namespace = observation.network_namespace.clone();
                if usable {
                    out.envelopes.push(
                        crate::native_evidence::envelope_from_xrd_capture(
                            &observation.latest_capture,
                            &observation.network_namespace,
                        )
                        .map_err(|_| integrity_error())?,
                    );
                    out.interface_facts = admit_relevant_family(
                        &mut out,
                        "interface",
                        &observation.latest_capture.typed_facts,
                        MAX_ASSESSMENT_INPUT_FACTS,
                        &[crate::interface_facts::FACT_KIND_INTERFACE_STATE],
                    )?;
                } else {
                    out.retrieval_notes.push(
                        "XRd latest capture is lifecycle/attempt evidence only and is not admitted as usable analytical input".into(),
                    );
                }
            }
        }
        "eos" => {
            let bundle =
                match crate::enrichment::eos_l2::latest_retained_bundle(&state.store, target).await
                {
                    Ok(bundle) => bundle,
                    Err(error) if error.to_string().contains("shadow evidence unavailable") => {
                        crate::enrichment::eos_l2::EosL2RetainedBundle {
                            acquisition: None,
                            latest_attempt: None,
                            observation: None,
                        }
                    }
                    Err(_) => return Err(integrity_error()),
                };
            let observation = bundle.observation;
            let status_families: &[_] = if let Some(observation) = observation.as_ref() {
                &observation.families
            } else if let Some(attempt) = bundle.latest_attempt.as_ref() {
                &attempt.families
            } else {
                &[]
            };
            let family_status = |kind: &str| {
                let family = status_families
                    .iter()
                    .find(|family| family.fact_kind == kind);
                evidence_availability(
                    family.is_some(),
                    family.is_some_and(|family| {
                        family.output_sha256.is_some()
                            && matches!(
                                family.normalization_outcome.as_str(),
                                "complete_usable" | "partial_usable" | "genuine_complete_empty"
                            )
                    }),
                )
            };
            out.feature_states = feature_states(
                "unsupported_no_base_interface_population",
                "unsupported_no_network_instance_population",
                family_status(crate::lldp_facts::FACT_KIND_LLDP_NEIGHBOR),
                json!({
                    "arpnd_neighbor": family_status(crate::neighbor_facts::FACT_KIND_ARPND_NEIGHBOR),
                    "mac_forwarding": family_status(crate::neighbor_facts::FACT_KIND_MAC_FORWARDING),
                    "vlan_bridge_domain": family_status(crate::vlan_facts::FACT_KIND_VLAN_BRIDGE_DOMAIN)
                }),
            );
            let family_summaries: Vec<Value> = status_families
                .iter()
                .map(|family| {
                    json!({
                        "feature": family.feature,
                        "fact_kind": family.fact_kind,
                        "support_state": family.support_state,
                        "acquisition_outcome": family.acquisition_outcome,
                        "normalization_outcome": family.normalization_outcome,
                        "capture_id": family.capture_id,
                        "batch_capture_id": family.batch_capture_id,
                        "collector_id": family.collector_id,
                        "inventory_revision_ns": family.inventory_revision_ns,
                        "execution_generation": family.execution_generation,
                        "acquisition_started_at_ns": family.acquisition_started_at_ns,
                        "observed_at_ns": family.observed_at_ns,
                        "positive_empty_population": family.positive_empty_population,
                        "facts_retained": family.facts_retained,
                        "facts_omitted_by_retention": family.facts_omitted_by_retention,
                        "capture_digest_present": family.output_sha256.is_some(),
                        "lifecycle": if family.output_sha256.is_some() { "retained_evidence" } else { "attempt_without_retained_output" }
                    })
                })
                .collect();
            out.acquisition_lifecycle = lifecycle_json(
                bundle
                    .latest_attempt
                    .as_ref()
                    .and_then(|attempt| serde_json::to_value(attempt).ok()),
                bundle
                    .acquisition
                    .as_ref()
                    .and_then(|acquisition| serde_json::to_value(acquisition).ok()),
                observation.as_ref().is_some_and(|observation| {
                    observation.families.iter().any(|family| {
                        family.output_sha256.is_some()
                            && matches!(
                                family.normalization_outcome.as_str(),
                                "complete_usable" | "partial_usable" | "genuine_complete_empty"
                            )
                    })
                }),
            );
            out.acquisition_lifecycle["family_lifecycle"] = json!(family_summaries);
            if bundle.latest_attempt.is_none() && observation.is_none() {
                out.acquisition_lifecycle["never_acquired"] = json!(true);
            }
            if let Some(observation) = observation {
                let mut any_usable = false;
                out.network_namespace = observation.network_namespace.clone();
                for family in &observation.families {
                    let family_usable = matches!(
                        family.normalization_outcome.as_str(),
                        "complete_usable" | "partial_usable" | "genuine_complete_empty"
                    );
                    if family.output_sha256.is_some() {
                        out.envelopes.push(
                            crate::native_evidence::envelope_from_eos_family(&observation, family)
                                .map_err(|_| integrity_error())?,
                        );
                        any_usable |= family_usable;
                    } else {
                        out.retrieval_notes.push(format!(
                            "{} family latest/retained attempt has no captured output digest and is represented as lifecycle evidence only",
                            family.fact_kind
                        ));
                    }
                    if family.fact_kind == crate::lldp_facts::FACT_KIND_LLDP_NEIGHBOR {
                        out.coverage.push(eos_lldp_coverage(&observation, family));
                    }
                }
                out.evidence_available = any_usable;
                if let Some(_family) = observation
                    .families
                    .iter()
                    .find(|family| family.fact_kind == crate::lldp_facts::FACT_KIND_LLDP_NEIGHBOR)
                {
                    out.lldp_facts = admit_relevant_family(
                        &mut out,
                        "lldp",
                        &observation.facts,
                        MAX_ASSESSMENT_INPUT_FACTS,
                        &[crate::lldp_facts::FACT_KIND_LLDP_NEIGHBOR],
                    )?;
                }
            }
        }
        "frr" => {
            let bundle =
                crate::enrichment::frr_interfaces::latest_retained_bundle(&state.store, target)
                    .await
                    .map_err(|_| integrity_error())?;
            let observation = bundle.observation;
            let status_families: &[_] = if let Some(observation) = observation.as_ref() {
                &observation.family_states
            } else if let Some(attempt) = bundle.latest_attempt.as_ref() {
                &attempt.family_states
            } else {
                &[]
            };
            let interface_family = status_families
                .iter()
                .find(|f| f.fact_kind == crate::interface_facts::FACT_KIND_INTERFACE_STATE);
            let interface_retained = observation.as_ref().and_then(|o| {
                o.family_states
                    .iter()
                    .find(|f| f.fact_kind == crate::interface_facts::FACT_KIND_INTERFACE_STATE)
                    .and_then(|f| f.retained.as_ref())
            });
            let usable = interface_retained.is_some_and(|retained| {
                matches!(
                    retained.evidence_state.as_str(),
                    "current" | "partial_current" | "stale_last_usable"
                )
            });
            let retained_family_availability = |fact_kind: &str| {
                let family_present = status_families
                    .iter()
                    .any(|family| family.fact_kind == fact_kind);
                let family_usable = observation.as_ref().is_some_and(|observation| {
                    observation
                        .family_states
                        .iter()
                        .find(|family| family.fact_kind == fact_kind)
                        .and_then(|family| family.retained.as_ref())
                        .is_some_and(|retained| {
                            matches!(
                                retained.evidence_state.as_str(),
                                "current" | "partial_current" | "stale_last_usable"
                            )
                        })
                });
                evidence_availability(family_present, family_usable)
            };
            out.feature_states = feature_states(
                evidence_availability(
                    interface_family.is_some() || bundle.latest_attempt.is_some(),
                    usable,
                ),
                "unsupported_no_structured_network_instance_population",
                "unsupported_no_typed_retained_lldp_population",
                json!({
                    "arpnd_neighbor": retained_family_availability(crate::neighbor_facts::FACT_KIND_ARPND_NEIGHBOR),
                    "mac_forwarding": retained_family_availability(crate::neighbor_facts::FACT_KIND_MAC_FORWARDING),
                    "vlan_bridge_domain": retained_family_availability(crate::vlan_facts::FACT_KIND_VLAN_BRIDGE_DOMAIN)
                }),
            );
            out.acquisition_lifecycle = lifecycle_json(
                bundle
                    .latest_attempt
                    .as_ref()
                    .and_then(|attempt| serde_json::to_value(attempt).ok()),
                bundle
                    .acquisition
                    .as_ref()
                    .and_then(|acquisition| serde_json::to_value(acquisition).ok()),
                observation.as_ref().is_some_and(|observation| {
                    observation.family_states.iter().any(|family| {
                        family.retained.as_ref().is_some_and(|retained| {
                            matches!(
                                retained.evidence_state.as_str(),
                                "current" | "partial_current" | "stale_last_usable"
                            )
                        })
                    })
                }),
            );
            out.acquisition_lifecycle["family_lifecycle"] = json!(status_families
                .iter()
                .map(|family| {
                    json!({
                        "feature": family.feature,
                        "fact_kind": family.fact_kind,
                        "support_state": family.support_state,
                        "latest_attempt": family.latest_attempt,
                        "retained": family.retained,
                        "lifecycle": if family.retained.is_some() { "retained_evidence" } else { "attempt_without_retained_evidence" }
                    })
                })
                .collect::<Vec<_>>());
            if bundle.latest_attempt.is_none() && observation.is_none() {
                out.acquisition_lifecycle["never_acquired"] = json!(true);
            }
            if let Some(observation) = observation {
                out.evidence_available = usable;
                out.network_namespace = observation.network_namespace.clone();
                for family in &observation.family_states {
                    if family.retained.is_some() {
                        out.envelopes.push(
                            crate::native_evidence::envelope_from_frr_family(&observation, family)
                                .map_err(|_| integrity_error())?,
                        );
                    }
                }
                out.interface_facts = admit_relevant_family(
                    &mut out,
                    "interface",
                    &observation.facts,
                    MAX_ASSESSMENT_INPUT_FACTS,
                    &[crate::interface_facts::FACT_KIND_INTERFACE_STATE],
                )?;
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

fn inventory_identity_for_target(target: &crate::config::TargetConfig) -> DeviceIdentityEvidence {
    let mut management_addresses = vec![target.primary_ip().to_string()];
    management_addresses.extend(target.extra_ips.iter().cloned());
    management_addresses.sort();
    management_addresses.dedup();
    DeviceIdentityEvidence {
        device_id: canonical_device_id(target),
        scope: None,
        network_namespace: Some("default".into()),
        chassis_ids: vec![],
        typed_chassis_ids: vec![],
        hostnames: target.hostname.clone().into_iter().collect(),
        management_addresses,
        evidence_refs: vec![],
    }
}

fn inventory_identity_evidence(
    state: &AppState,
    extensions: &Extensions,
    assessment_target: &crate::config::TargetConfig,
) -> Result<(Vec<DeviceIdentityEvidence>, usize), ApiError> {
    let assessment_canonical = canonical_device_id(assessment_target);
    if extensions
        .get::<RoutingAccessScope>()
        .and_then(|scope| scope.speaker.as_ref())
        .is_some_and(|speaker| speaker == &assessment_canonical)
    {
        // An exact-speaker grant cannot use any other inventory row as remote
        // corroboration. Use the already resolved authorized target instead of
        // scanning the hidden global inventory population.
        return Ok((vec![inventory_identity_for_target(assessment_target)], 0));
    }
    let targets = state.registry.list_all_targets().map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "inventory_unavailable",
            "inventory unavailable",
        )
    })?;
    let mut eligible: Vec<_> = targets
        .into_iter()
        .filter(|target| target.enabled && !target.inventory_only)
        // Authorization is part of the candidate population before admission
        // and truncation. Hidden inventory never consumes the restricted
        // request's bounded scan and its size is not exposed in diagnostics.
        .filter(|target| scope_allows(extensions, target))
        .collect();
    // Candidate admission must not depend on mutable inventory storage order.
    // Canonical identity is the primary deterministic axis; address/host
    // metadata only breaks a duplicate-identity tie without merging identity.
    eligible.sort_by(|left, right| {
        (
            canonical_device_id(left),
            left.address.clone(),
            left.hostname.clone().unwrap_or_default(),
        )
            .cmp(&(
                canonical_device_id(right),
                right.address.clone(),
                right.hostname.clone().unwrap_or_default(),
            ))
    });
    let omitted = eligible
        .len()
        .saturating_sub(MAX_INVENTORY_IDENTITY_CANDIDATES);
    let identities = eligible
        .into_iter()
        .take(MAX_INVENTORY_IDENTITY_CANDIDATES)
        .map(|target| inventory_identity_for_target(&target))
        .collect();
    Ok((identities, omitted))
}

struct AssessmentAdmission {
    _permit: tokio::sync::OwnedSemaphorePermit,
}

fn assessment_capacity() -> Result<std::sync::Arc<AssessmentAdmission>, ApiError> {
    static PERMITS: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    PERMITS
        .get_or_init(|| {
            std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_ASSESSMENTS))
        })
        .clone()
        .try_acquire_owned()
        .map(|permit| std::sync::Arc::new(AssessmentAdmission { _permit: permit }))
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
    let admission = assessment_capacity()?;
    let worker_target = target.clone();
    let worker_state = state.clone();
    let worker_extensions = extensions.clone();
    let worker = tokio::spawn(async move {
        // The owned permit moves into the independently spawned worker. A
        // cancelled or timed-out HTTP future therefore cannot release capacity
        // while extraction or deterministic analysis remains active. Capacity
        // is acquired before spawn, so there is no unbounded queue of workers
        // waiting for admission.
        let admission = admission;
        let mut extraction = extract_validated_evidence(&worker_state, &worker_target).await?;
        let (identities, inventory_candidates_omitted) =
            inventory_identity_evidence(&worker_state, &worker_extensions, &worker_target)?;
        extraction
            .input_coverage
            .inventory_identity_candidates_admitted = identities.len();
        extraction
            .input_coverage
            .inventory_identity_candidates_omitted = inventory_candidates_omitted;
        extraction.input_coverage.inventory_identity_scan_complete =
            inventory_candidates_omitted == 0;
        let input_coverage = extraction.input_coverage.clone();
        let as_of = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        let extraction_metadata = (
            extraction.source_nos.clone(),
            extraction.network_namespace.clone(),
            extraction.evidence_available,
            extraction.envelopes.clone(),
            extraction.feature_states.clone(),
            extraction.retrieval_notes.clone(),
            extraction.input_facts_omitted,
            extraction.input_coverage.clone(),
            extraction.acquisition_lifecycle.clone(),
        );
        let blocking_admission = admission.clone();
        let analysis = tokio::task::spawn_blocking(move || {
            // The blocking population owns an independent strong reference to
            // the admission object. If cancellation drops this async worker
            // while the blocking join handle is detached, capacity remains
            // accounted until deterministic analysis actually terminates.
            let _admission = blocking_admission;
            crate::native_assessment::analyze_native_interface_adjacency_with_coverage(
                &extraction.interface_facts,
                &extraction.network_instance_facts,
                &extraction.lldp_facts,
                &identities,
                &extraction.coverage,
                &as_of,
                &input_coverage,
            )
        })
        .await
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "native_assessment_worker_failed",
                "bounded native assessment worker failed",
            )
        })?;
        Ok::<_, ApiError>((extraction_metadata, analysis, inventory_candidates_omitted))
    });
    let assessed = match tokio::time::timeout(ASSESSMENT_DEADLINE, worker).await {
        Err(_) => {
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "assessment_deadline_exceeded",
                "bounded native assessment execution deadline was exceeded; result is unknown rather than implicitly empty",
            ));
        }
        Ok(Err(_)) => {
            return Err(api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "native_assessment_worker_failed",
                "bounded native assessment worker failed",
            ));
        }
        Ok(Ok(result)) => result?,
    };
    let (
        (
            source_nos,
            network_namespace,
            evidence_available,
            envelopes,
            feature_states,
            retrieval_notes,
            input_facts_omitted,
            input_coverage,
            acquisition_lifecycle,
        ),
        analysis,
        inventory_candidates_omitted,
    ) = assessed;
    // Final authority fence: inventory identity, enablement, address binding
    // and effective speaker scope are revalidated after asynchronous work. A
    // stale successful assessment is never returned under a mutated or revoked
    // request-subject identity.
    let current_target = lookup_target(&state, &address)?;
    if canonical_device_id(&current_target) != canonical_device_id(&target) {
        return Err(api_error(
            StatusCode::CONFLICT,
            "inventory_identity_changed",
            "canonical inventory identity changed while the assessment was executing; result is unknown",
        ));
    }
    revalidate_authenticated_credential(&state, &extensions)?;
    let mut current_extensions = extensions.clone();
    if let Some(original) = extensions.get::<OriginalRoutingAccessScope>() {
        let ownership_mode = state.store.ownership_access_mode().await;
        current_extensions.insert(original.0.for_ownership_mode(ownership_mode, false));
    }
    if !native_scope_allows(&current_extensions, &current_target) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "routing_scope_violation",
            "routing scope no longer authorizes native assessment evidence for this canonical device",
        ));
    }
    let mut analysis_value = serde_json::to_value(&analysis).map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "native_assessment_encoding_failed",
            "native assessment could not be encoded",
        )
    })?;
    let mut output_truncated =
        analysis.truncated || input_facts_omitted > 0 || inventory_candidates_omitted > 0;
    if inventory_candidates_omitted > 0
        && let Some(limitations) = analysis_value
            .get_mut("limitations")
            .and_then(Value::as_array_mut)
    {
        limitations.push(json!(format!(
            "authorized inventory identity candidates exceeded the bounded ceiling of {MAX_INVENTORY_IDENTITY_CANDIDATES}; remote resolution is an incomplete bounded scan"
        )));
    }
    if input_facts_omitted > 0 {
        analysis_value["assessment_disposition"] = json!("incomplete_bounded_scan");
        analysis_value["truncated"] = json!(true);
        if let Some(limitations) = analysis_value
            .get_mut("limitations")
            .and_then(Value::as_array_mut)
        {
            limitations.push(json!(format!(
                "bounded API input omitted {} retained facts; absence and relationship completeness are explicitly not established",
                input_facts_omitted
            )));
        }
    }
    let mut output_omissions = json!({
        "interfaces": 0,
        "network_instance_attachments": 0,
        "lldp_assessments": 0
    });
    if analysis_value.to_string().len() > MAX_API_RESPONSE_BYTES / 2 {
        if let Some(rows) = analysis_value
            .get_mut("interfaces")
            .and_then(Value::as_array_mut)
        {
            let original = rows.len();
            rows.truncate(512);
            output_omissions["interfaces"] = json!(original - rows.len());
        }
        if let Some(rows) = analysis_value
            .get_mut("network_instance_attachments")
            .and_then(Value::as_array_mut)
        {
            let original = rows.len();
            rows.truncate(256);
            output_omissions["network_instance_attachments"] = json!(original - rows.len());
        }
        if let Some(assessments) = analysis_value
            .pointer_mut("/lldp_adjacency/assessments")
            .and_then(Value::as_array_mut)
        {
            let original = assessments.len();
            assessments.truncate(256);
            output_omissions["lldp_assessments"] = json!(original - assessments.len());
        }
        output_truncated = true;
        if let Some(limitations) = analysis_value
            .get_mut("limitations")
            .and_then(Value::as_array_mut)
        {
            limitations.push(json!(
                "bounded response output omitted analytical rows; row counts are explicit and output is not a complete relationship population"
            ));
        }
    }
    if output_truncated {
        analysis_value["assessment_disposition"] = json!("incomplete_bounded_scan");
        analysis_value["truncated"] = json!(true);
    }
    let state_label = if source_nos == "unknown" {
        "unsupported_feature"
    } else if !evidence_available {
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
    let profile = envelopes
        .first()
        .map(|envelope| envelope.feature_profile.clone())
        .unwrap_or_else(|| "no_retained_native_profile".into());
    let vendor_label = match source_nos.as_str() {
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
        "namespace": network_namespace,
        "evidence_available": evidence_available,
        "authorization_scope": {
            "restricted_key": restricted_key,
            "candidate_inventory_enrichment_scope": if restricted_key { "exact_authorized_device_only" } else { "authorized_inventory" }
        },
        "feature_states": feature_states,
        "envelopes": envelopes,
        "assessment": analysis_value,
        "acquisition_lifecycle": acquisition_lifecycle,
        "output_truncated": output_truncated,
        "output_omissions": output_omissions,
        "lldp_production_qualification": {
            "production_evidence_model": "one_sided_retained_local_lldp_facts_with_authorized_inventory_corroboration",
            "exact_remote_chassis_resolution": "unavailable_without_independently_validated_typed_chassis_identity_evidence",
            "exact_remote_interface_resolution": "unavailable_without_authorized_remote_interface_facts",
            "reciprocal_adjacency": "unavailable_not_negatively_established_without_authorized_remote_lldp_facts",
            "authoritative_topology": false
        },
        "remote_identity_contract": "subtype_preserving_source_fields_authorized_inventory_corroboration_only_no_hidden_unauthorized_enrichment",
        "resource_bounds": {
            "max_input_facts": MAX_ASSESSMENT_INPUT_FACTS,
            "max_inventory_candidates": MAX_INVENTORY_IDENTITY_CANDIDATES,
            "max_inventory_identity_candidates": MAX_INVENTORY_IDENTITY_CANDIDATES,
            "max_inventory_remote_identity_candidates": crate::native_assessment::MAX_IDENTITY_CANDIDATES,
            "inventory_identity_candidates_admitted": input_coverage.inventory_identity_candidates_admitted,
            "inventory_identity_candidates_truncated": inventory_candidates_omitted > 0,
            "inventory_identity_candidates_omitted": inventory_candidates_omitted,
            "max_response_bytes": MAX_API_RESPONSE_BYTES,
            "max_output_bytes": MAX_API_RESPONSE_BYTES,
            "input_facts_admitted": input_coverage.admitted_facts,
            "input_facts_omitted": input_facts_omitted,
            "input_coverage": input_coverage,
            "max_concurrent_requests": MAX_CONCURRENT_ASSESSMENTS,
            "max_concurrent_assessments": MAX_CONCURRENT_ASSESSMENTS,
            "deadline_seconds": ASSESSMENT_DEADLINE.as_secs(),
            "assessment_deadline_seconds": ASSESSMENT_DEADLINE.as_secs(),
            "acquisition_triggered": false,
            "graph_mutation": false
        },
        "retrieval_notes": retrieval_notes,
        "authoritative_projection": "none",
        "promotion": "shadow_only"
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn final_authority_revalidation_rejects_stale_credential_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        let graph_path = dir.path().join("graph").to_string_lossy().into_owned();
        let store = std::sync::Arc::new(
            crate::graph::GraphStore::open(&graph_path, 256 * 1024 * 1024).expect("open graph"),
        );
        let user = crate::auth_store::AuthUser {
            username: "assessment-revalidation-viewer".into(),
            password_hash: "test-verifier".into(),
            role: "viewer".into(),
            enabled: true,
            last_login_ns: 0,
            created_at_ns: 0,
            updated_at_ns: 0,
        };
        store.auth_store.upsert_user(&user).expect("upsert user");
        let state = AppState::new_minimal_with_runtime_dir(
            std::sync::Arc::clone(&store),
            dir.path().to_str().expect("utf8 tempdir"),
        );
        let mut extensions = Extensions::new();
        extensions.insert(AuthenticatedCredential::Jwt {
            subject: user.username.clone(),
            jti: "assessment-test-jti".into(),
            source: Some("local".into()),
        });
        assert!(
            revalidate_authenticated_credential(&state, &extensions).is_ok(),
            "enabled local user with unrevoked JWT identity remains valid"
        );

        let mut disabled = user.clone();
        disabled.enabled = false;
        store
            .auth_store
            .upsert_user(&disabled)
            .expect("disable user");
        let err = revalidate_authenticated_credential(&state, &extensions)
            .expect_err("disabled local account must invalidate the final response fence");
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
        store.auth_store.upsert_user(&user).expect("reenable user");

        let expiry = crate::graph::common::now_ns() + 60_000_000_000;
        store
            .auth_store
            .revoke_jwt("assessment-test-jti", expiry)
            .expect("revoke jwt");
        let err = revalidate_authenticated_credential(&state, &extensions)
            .expect_err("revoked JWT must invalidate the final response fence");
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);

        let (key_id, _raw) = store
            .auth_store
            .create_api_key("assessment-revalidation-key", "viewer", 0)
            .expect("create api key");
        let mut key_extensions = Extensions::new();
        key_extensions.insert(AuthenticatedCredential::ApiKey { id: key_id.clone() });
        assert!(
            revalidate_authenticated_credential(&state, &key_extensions).is_ok(),
            "enabled API key identity remains valid"
        );
        assert!(
            store
                .auth_store
                .disable_api_key(&key_id)
                .expect("disable key"),
            "test key must exist"
        );
        let err = revalidate_authenticated_credential(&state, &key_extensions)
            .expect_err("disabled API key must invalidate the final response fence");
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn assessment_permit_is_owned_by_detached_worker_until_actual_completion() {
        let mut held = Vec::new();
        for _ in 0..(MAX_CONCURRENT_ASSESSMENTS - 1) {
            held.push(assessment_capacity().expect("pre-worker assessment capacity"));
        }
        let worker_admission = assessment_capacity().expect("final worker admission permit");
        assert!(
            assessment_capacity().is_err(),
            "fifth assessment must be rejected while all workers are active"
        );
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (complete_tx, complete_rx) = std::sync::mpsc::channel::<()>();
        let worker = tokio::spawn(async move {
            let admission = worker_admission;
            let blocking_admission = admission.clone();
            let blocking = tokio::task::spawn_blocking(move || {
                let _admission = blocking_admission;
                let _ = started_tx.send(());
                let _ = complete_rx.recv();
            });
            let _ = blocking.await;
        });
        tokio::task::spawn_blocking(move || {
            started_rx.recv_timeout(std::time::Duration::from_secs(2))
        })
        .await
        .expect("blocking worker start probe")
        .expect("blocking assessment worker started");
        drop(worker); // detaches the async worker while blocking analysis remains active
        assert!(
            assessment_capacity().is_err(),
            "dropping/timing out the HTTP join handle must not release blocking-worker capacity"
        );
        let _ = complete_tx.send(());
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if let Ok(permit) = assessment_capacity() {
                    drop(permit);
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("blocking worker completion releases admission capacity");
        drop(held);
    }
}
