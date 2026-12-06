//! Authenticated EOS/cEOS fixed CLI-origin gNMI L2 shadow acquisition.
//!
//! This surface is deliberately narrow. It exposes only the fixed five-command
//! read-only contract implemented by `enrichment::eos_l2`; it is not a generic
//! EOS command executor and never promotes shadow evidence to authoritative
//! topology, reachability or forwarding state.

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

use crate::enrichment::eos_l2 as eos;

const MAX_API_RESPONSE_BYTES: usize = 6 * 1024 * 1024;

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

fn bounded_json(body: Value) -> ApiResult {
    let mut body = body;
    // EOS `_ns` timestamps are exact epoch-nanosecond evidence identity.
    // They are serialized as decimal strings because JavaScript numbers cannot
    // represent the full u64 nanosecond range without silent rounding.
    crate::http_server::make_json_timestamps_lossless(&mut body);
    if body.to_string().len() > MAX_API_RESPONSE_BYTES {
        return Err(api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "response_size_ceiling_exceeded",
            "EOS L2 evidence exceeds the bounded API response size",
        ));
    }
    Ok(Json(body))
}

fn operator_allowed(extensions: &Extensions) -> bool {
    extensions
        .get::<Role>()
        .is_some_and(|r| *r >= Role::Operator)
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
    // EOS native management-plane evidence has no tenant/RD ownership axis.
    // A tenant/VRF-constrained grant in either the original or effective scope
    // must not widen into unrestricted device acquisition.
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

fn collector_id() -> String {
    std::env::var("BONSAI_COLLECTOR_ID").unwrap_or_else(|_| "bonsai-local".into())
}

fn lookup_target(state: &AppState, address: &str) -> Result<crate::config::TargetConfig, ApiError> {
    let targets = state.registry.list_all_targets().map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "inventory_unavailable",
            "inventory unavailable",
        )
    })?;
    let mut matching = targets.into_iter().filter(|target| {
        target.enabled
            && !target.inventory_only
            && (target.address == address || target.primary_ip() == address)
    });
    let target = matching.next().ok_or_else(|| {
        api_error(
            StatusCode::NOT_FOUND,
            "native_device_not_found",
            "registered EOS/cEOS device not found",
        )
    })?;
    if matching.next().is_some() {
        return Err(api_error(
            StatusCode::CONFLICT,
            "ambiguous_inventory_identity",
            "ambiguous inventory device identity",
        ));
    }
    Ok(target)
}

fn eos_platform(target: &crate::config::TargetConfig) -> bool {
    crate::platform_registry::resolve_target_platform(target).platform_id == "arista.eos"
}

fn remote_assignment(target: &crate::config::TargetConfig, local_collector: &str) -> bool {
    target
        .collector_id
        .as_deref()
        .filter(|assigned| !assigned.trim().is_empty())
        .is_some_and(|assigned| assigned != local_collector)
}

fn acquisition_mode_enabled(target: &crate::config::TargetConfig) -> bool {
    !matches!(target.acquisition, crate::config::AcquisitionMode::Disabled)
}

fn support_json(target: &crate::config::TargetConfig) -> Value {
    json!({
        "profile": eos::EOS_L2_PROFILE,
        "acquisition_contract": eos::EOS_L2_ACQUISITION_CONTRACT,
        "transport": "gnmi_get_origin_cli",
        "fixed_read_only_commands": [
            eos::EOS_VERSION_COMMAND,
            eos::EOS_LLDP_COMMAND,
            eos::EOS_ARPND_COMMAND,
            eos::EOS_MAC_COMMAND,
            eos::EOS_VLAN_COMMAND,
        ],
        "inventory_platform": crate::platform_registry::resolve_target_platform(target).platform_id,
        "platform_supported": eos_platform(target),
        "release_identity": "device-reported show version output is required before feature normalization",
        "release_qualification": "experimental fixture-backed structured-format shadow support; not exact physical EOS platform qualification",
        "live_vendor_qualification": "not_established",
        "authoritative_projection": "none",
        "shadow_only": true,
        "atomic_snapshot": false,
        "forwarding_or_reachability_claim": "none"
    })
}

fn explicit_batch_authorized(
    target: &crate::config::TargetConfig,
    effective_selected_paths: Option<&[crate::config::SelectedSubscriptionPath]>,
) -> Result<(), String> {
    eos::fixed_manual_cli_batch_authorization(target, effective_selected_paths)
}

fn current_eligibility_json_with_paths(
    target: &crate::config::TargetConfig,
    local_collector: &str,
    effective_selected_paths: Option<&[crate::config::SelectedSubscriptionPath]>,
) -> Value {
    let remote = remote_assignment(target, local_collector);
    let explicit_authorization = if target.acquisition == crate::config::AcquisitionMode::Explicit {
        Some(explicit_batch_authorized(target, effective_selected_paths))
    } else {
        None
    };
    let (state_name, reason) = if !eos_platform(target) {
        (
            "unsupported_platform",
            "inventory does not canonically identify this target as Arista EOS/cEOS",
        )
    } else if remote {
        (
            "unsupported_remote_collector",
            "device is assigned to a remote collector; no silent local fallback is authorized",
        )
    } else if target.acquisition == crate::config::AcquisitionMode::Disabled {
        (
            "disabled_acquisition",
            "inventory acquisition authority is disabled",
        )
    } else if let Some(Err(_)) = explicit_authorization.as_ref() {
        (
            "explicit_acquisition_not_authorized",
            "explicit effective inventory authority does not exactly authorize the fixed five-command EOS L2 batch",
        )
    } else {
        (
            "eligible",
            if target.acquisition == crate::config::AcquisitionMode::Automatic {
                "automatic-mode local manual acquisition is bounded by the immutable fixture-only EOS L2 feature authority"
            } else {
                "explicit effective inventory authority exactly authorizes the fixed five-command EOS L2 batch"
            },
        )
    };
    json!({
        "state": state_name,
        "reason": reason,
        "platform_supported": eos_platform(target),
        "acquisition_mode": target.acquisition.as_str(),
        "remote_collector_capture": if remote { "unsupported_fail_closed" } else { "not_remote_assigned" },
        "inventory_revision_ns": target.updated_at_ns,
        "execution_generation": Value::Null,
        "authority_note": "automatic mode uses the documented local fixture-only feature authority; explicit mode requires exact effective cli witnesses for all five fixed commands. Disabled denies network access; remote assignment fails closed. Inventory revision and collector execution generation remain distinct.",
        "explicit_batch_witness_count": (target.acquisition == crate::config::AcquisitionMode::Explicit)
            .then(|| effective_selected_paths
                .and_then(|paths| eos::fixed_cli_batch_authorization_witnesses(paths).ok())
                .map(|witnesses| witnesses.len()))
            .flatten(),
        "required_explicit_batch_witness_count": if target.acquisition == crate::config::AcquisitionMode::Explicit { 5 } else { 0 },
        "explicit_authorization_detail": explicit_authorization.as_ref().and_then(|result| result.as_ref().err().cloned())
    })
}

fn current_eligibility_json(target: &crate::config::TargetConfig, local_collector: &str) -> Value {
    // Direct/unit callers have no override authority. Production handlers use
    // `current_eligibility_json_for_state`, which resolves the effective plan
    // fail-closed instead of treating an override retrieval failure as empty.
    current_eligibility_json_with_paths(target, local_collector, None)
}

fn resolve_effective_selected_paths(
    state: &AppState,
    target: &crate::config::TargetConfig,
) -> Result<Vec<crate::config::SelectedSubscriptionPath>, String> {
    let overrides = state.registry.list_overrides().map_err(|error| {
        format!("acquisition override authority is unavailable or malformed: {error:#}")
    })?;
    Ok(crate::discovery::resolve_subscription_paths(target, &overrides).0)
}

fn acquisition_authority_unavailable_error() -> ApiError {
    api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "acquisition_authority_unavailable",
        "effective acquisition override authority is unavailable; acquisition fails closed",
    )
}

fn current_eligibility_json_for_state(
    state: &AppState,
    target: &crate::config::TargetConfig,
    local_collector: &str,
) -> Value {
    if target.acquisition == crate::config::AcquisitionMode::Explicit {
        match resolve_effective_selected_paths(state, target) {
            Ok(paths) => current_eligibility_json_with_paths(target, local_collector, Some(&paths)),
            Err(error) => json!({
                "state": "acquisition_authority_unavailable",
                "reason": error,
                "platform_supported": eos_platform(target),
                "acquisition_mode": target.acquisition.as_str(),
                "remote_collector_capture": if remote_assignment(target, local_collector) { "unsupported_fail_closed" } else { "not_remote_assigned" },
                "inventory_revision_ns": target.updated_at_ns,
                "execution_generation": Value::Null,
                "required_explicit_batch_witness_count": 5
            }),
        }
    } else {
        current_eligibility_json_with_paths(target, local_collector, None)
    }
}

fn resolve_credentials(
    target: &crate::config::TargetConfig,
    vault: &crate::credentials::CredentialVault,
) -> Result<(Option<String>, Option<String>), ApiError> {
    if let Some(alias) = target.credential_alias.as_deref() {
        let credential = vault
            .resolve(alias, crate::credentials::ResolvePurpose::Subscribe)
            .map_err(|_| {
                api_error(
                    StatusCode::FORBIDDEN,
                    "credential_resolution_denied",
                    "credential resolution denied or unavailable",
                )
            })?;
        let password = credential.password_string();
        return Ok((Some(credential.username), Some(password)));
    }
    Ok((target.resolved_username(), target.resolved_password()))
}

#[derive(Clone)]
struct AcquisitionAuthority {
    target: crate::config::TargetConfig,
    target_encoding: Vec<u8>,
    canonical_device_id: String,
    credentials: (Option<String>, Option<String>),
    effective_selected_paths: Option<Vec<crate::config::SelectedSubscriptionPath>>,
    fixed_path_witnesses: Vec<String>,
}

impl AcquisitionAuthority {
    fn admission(
        target: crate::config::TargetConfig,
        credentials: (Option<String>, Option<String>),
        effective_selected_paths: Option<Vec<crate::config::SelectedSubscriptionPath>>,
    ) -> Result<Self, ApiError> {
        let target_encoding = serde_json::to_vec(&target).map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "authority_encoding_failed",
                "EOS acquisition authority could not be encoded",
            )
        })?;
        let canonical_device_id = canonical_device_id(&target);
        let authorization =
            eos::fixed_manual_cli_batch_authorization(&target, effective_selected_paths.as_deref())
                .map_err(|detail| {
                    api_error(
                        StatusCode::FORBIDDEN,
                        "fixed_batch_acquisition_not_authorized",
                        &detail,
                    )
                })?;
        let fixed_path_witnesses = if target.acquisition == crate::config::AcquisitionMode::Explicit
        {
            let paths = effective_selected_paths.as_deref().ok_or_else(|| {
                api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "acquisition_authority_unavailable",
                    "explicit EOS acquisition requires the resolved effective selected-path authority",
                )
            })?;
            eos::fixed_cli_batch_authorization_witnesses(paths).map_err(|detail| {
                api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "acquisition_authority_unavailable",
                    &detail,
                )
            })?
        } else {
            Vec::new()
        };
        let _ = authorization;
        Ok(Self {
            target,
            target_encoding,
            canonical_device_id,
            credentials,
            effective_selected_paths,
            fixed_path_witnesses,
        })
    }

    /// Narrow publication-time fence. A mutable inventory/credential/security
    /// authority change invalidates newly acquired content. This is not a
    /// distributed transaction across inventory and graph storage; that limit
    /// remains explicit in the operator contract.
    fn validate_current(&self, state: &AppState) -> Result<(), ApiError> {
        let current = lookup_target(state, &self.target.primary_ip()).map_err(|_| {
            api_error(
                StatusCode::CONFLICT,
                "acquisition_authority_changed",
                "EOS acquisition inventory authority changed during collection",
            )
        })?;
        let current_encoding = serde_json::to_vec(&current).unwrap_or_default();
        if !current.enabled
            || canonical_device_id(&current) != self.canonical_device_id
            || current_encoding != self.target_encoding
        {
            return Err(api_error(
                StatusCode::CONFLICT,
                "acquisition_authority_changed",
                "EOS acquisition inventory authority changed during collection; result not admitted",
            ));
        }
        let current_credentials = resolve_credentials(&current, state.credentials.as_ref())?;
        if current_credentials != self.credentials {
            return Err(api_error(
                StatusCode::CONFLICT,
                "acquisition_authority_changed",
                "EOS credential authority changed during collection; result not admitted",
            ));
        }
        if current.acquisition == crate::config::AcquisitionMode::Explicit {
            let post_paths = resolve_effective_selected_paths(&state, &current).map_err(|_| {
                api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "acquisition_authority_unavailable",
                    "effective acquisition override authority became unavailable during collection; result not admitted",
                )
            })?;
            eos::fixed_manual_cli_batch_authorization(&current, Some(&post_paths)).map_err(
                |detail| {
                    api_error(
                        StatusCode::CONFLICT,
                        "acquisition_authority_changed",
                        &format!(
                            "explicit EOS acquisition authority invalid at publication: {detail}"
                        ),
                    )
                },
            )?;
            let witnesses =
                eos::fixed_cli_batch_authorization_witnesses(&post_paths).map_err(|detail| {
                    api_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "acquisition_authority_unavailable",
                        &detail,
                    )
                })?;
            if witnesses != self.fixed_path_witnesses {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "acquisition_authority_changed",
                    "effective explicit EOS acquisition authority changed during collection; result not admitted",
                ));
            }
        }
        Ok(())
    }
}

fn classify_collection_error(text: &str) -> (StatusCode, &'static str, &'static str) {
    if text.contains("cancelled") {
        (
            StatusCode::CONFLICT,
            "acquisition_cancelled",
            "EOS acquisition was cancelled before durable publication; acquired bytes were not admitted",
        )
    } else if text.contains("device identity/version evidence") {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_or_unqualified_release",
            "EOS version evidence did not satisfy the fixed structured acquisition contract",
        )
    } else if text.contains("deadline") || text.contains("timed out") {
        (
            StatusCode::FAILED_DEPENDENCY,
            "capture_deadline_or_timeout",
            "fixed EOS read-only capture exceeded its bounded deadline or timed out",
        )
    } else if text.contains("bounded capture size") {
        (
            StatusCode::FAILED_DEPENDENCY,
            "capture_output_bound_exceeded",
            "fixed EOS capture exceeded its bounded output retention limit",
        )
    } else {
        (
            StatusCode::FAILED_DEPENDENCY,
            "capture_transport_or_interpretation_failed",
            "fixed EOS read-only capture or bounded interpretation failed",
        )
    }
}

struct CaptureCancellationGuard(Option<tokio::sync::watch::Sender<bool>>);

impl CaptureCancellationGuard {
    fn new() -> (Self, tokio::sync::watch::Receiver<bool>) {
        let (tx, rx) = tokio::sync::watch::channel(false);
        (Self(Some(tx)), rx)
    }
}

impl Drop for CaptureCancellationGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(true);
        }
    }
}

fn ns_value(value: u64) -> Value {
    Value::from(value.to_string())
}

fn opt_ns_value(value: Option<u64>) -> Value {
    value
        .map(|value| Value::from(value.to_string()))
        .unwrap_or(Value::Null)
}

fn family_public(family: &eos::EosFamilyResult) -> Value {
    let mut value = serde_json::to_value(family).unwrap_or_else(|_| json!({}));
    if let Some(object) = value.as_object_mut() {
        object.remove("raw_output");
        if family.observed_at_ns != 0 {
            let now = crate::graph::common::now_ns().max(0) as u64;
            let age_seconds = now.saturating_sub(family.observed_at_ns) / 1_000_000_000;
            object.insert("age_seconds".into(), Value::from(age_seconds));
            object.insert(
                "freshness".into(),
                Value::from(if age_seconds > 3600 { "stale" } else { "fresh" }),
            );
        }
    }
    value
}

fn attempt_public(attempt: &eos::EosL2AcquisitionAttempt) -> Value {
    json!({
        "attempt_id": attempt.attempt_id,
        "device_id": attempt.device_id,
        "device_address": attempt.device_address,
        "network_namespace": attempt.network_namespace,
        "started_at_ns": ns_value(attempt.started_at_ns),
        "finished_at_ns": ns_value(attempt.finished_at_ns),
        "outcome": attempt.outcome,
        "failure_class": attempt.failure_class,
        "failure_detail": attempt.failure_detail,
        "interpretation_outcome": attempt.interpretation_outcome,
        "capture_id": attempt.capture_id,
        "observation_id": attempt.observation_id,
        "inventory_revision_ns": ns_value(attempt.inventory_revision_ns),
        "execution_generation": attempt.execution_generation,
        "facts_emitted": attempt.facts_emitted,
        "facts_retained": attempt.facts_retained,
        "families": attempt.families.iter().map(family_public).collect::<Vec<_>>(),
    })
}

fn acquisition_public(state: &eos::EosL2AcquisitionState) -> Value {
    json!({
        "device_id": state.device_id,
        "device_address": state.device_address,
        "network_namespace": state.network_namespace,
        "updated_at_ns": ns_value(state.updated_at_ns),
        "last_attempt_started_at_ns": ns_value(state.last_attempt_started_at_ns),
        "last_attempt_finished_at_ns": ns_value(state.last_attempt_finished_at_ns),
        "last_attempt_outcome": state.last_attempt_outcome,
        "last_failure_class": state.last_failure_class,
        "last_failure_detail": state.last_failure_detail,
        "consecutive_failures": state.consecutive_failures,
        "last_successful_observation_id": state.last_successful_observation_id,
        "last_successful_capture_started_at_ns": opt_ns_value(state.last_successful_capture_started_at_ns),
        "last_interpretation_outcome": state.last_interpretation_outcome,
        "families": state.families.iter().map(family_public).collect::<Vec<_>>(),
    })
}

fn observation_public(observation: &eos::EosL2Observation) -> Value {
    json!({
        "device_id": observation.device_id,
        "device_address": observation.device_address,
        "collector_id": observation.collector_id,
        "profile": observation.profile,
        "acquisition_contract": observation.acquisition_contract,
        "transport": observation.transport,
        "platform": observation.platform,
        "release_raw": observation.release_raw,
        "network_namespace": observation.network_namespace,
        "capture_id": observation.capture_id,
        "started_at": observation.started_at,
        "started_at_ns": ns_value(observation.started_at_ns),
        "completed_at": observation.completed_at,
        "completed_at_ns": ns_value(observation.completed_at_ns),
        "atomic_snapshot": observation.atomic_snapshot,
        "inventory_revision_ns": ns_value(observation.inventory_revision_ns),
        "execution_generation": observation.execution_generation,
        "shadow_only": observation.shadow_only,
        "qualification": observation.qualification,
        "commands": observation.commands.iter().map(|command| json!({
            "command_key": command.command_key,
            "command": command.command,
            "gnmi_path": command.gnmi_path,
            "outcome": command.outcome,
            "failure_detail": command.failure_detail,
            "started_at": command.started_at,
            "completed_at": command.completed_at,
            "started_at_ns": ns_value(command.started_at_ns),
            "completed_at_ns": ns_value(command.completed_at_ns),
            "output_bytes": command.output_bytes,
            "output_sha256": command.output_sha256,
            "raw_output_retained": command.output.is_some(),
            "output_digest_semantics": command.output_digest_semantics,
            "wire_output_bytes": command.wire_output_bytes,
            "wire_output_sha256": command.wire_output_sha256,
        })).collect::<Vec<_>>(),
        "families": observation.families.iter().map(family_public).collect::<Vec<_>>(),
        "facts": observation.facts,
        "facts_emitted": observation.facts_emitted,
        "facts_retained": observation.facts_retained,
        "fact_retention_truncated": observation.fact_retention_truncated,
        "interpretation_outcome": observation.interpretation_outcome,
        "normalization_report": observation.normalization_report,
    })
}

async fn execute_owned_capture(
    state: AppState,
    _address: String,
    authority: AcquisitionAuthority,
    conn_security: crate::gnmi_security::ConnSecurity,
    local_collector: String,
    cancellation: tokio::sync::watch::Receiver<bool>,
    admission: crate::enrichment::frr_interfaces::NativeCaptureAdmission,
) -> Result<(eos::EosL2Observation, String), ApiError> {
    let _admission = admission;
    let attempt_started_at_ns = crate::graph::common::now_ns().max(0) as u64;
    let post_capture_cancellation = cancellation.clone();
    let result = eos::collect_normalize_eos_l2(&eos::EosL2CaptureRequest {
        target: authority.target.clone(),
        username: authority.credentials.0.clone(),
        password: authority.credentials.1.clone(),
        conn_security,
        cancellation: Some(cancellation),
        effective_selected_paths: authority.effective_selected_paths.clone(),
        collector_id: local_collector,
        inventory_revision_ns: authority.target.updated_at_ns.max(0) as u64,
        execution_generation: None,
    })
    .await;

    if *post_capture_cancellation.borrow() {
        let _ = eos::record_acquisition_failure(
            &state.store,
            &authority.target,
            attempt_started_at_ns,
            "acquisition_cancelled",
            "EOS acquisition was cancelled before durable publication; acquired bytes were not admitted",
        )
        .await;
        return Err(api_error(
            StatusCode::CONFLICT,
            "acquisition_cancelled",
            "EOS acquisition was cancelled before durable publication",
        ));
    }

    // Publication-time authority fence. Errors before observation construction
    // still produce durable latest-attempt state after this fence is evaluated.
    if let Err(error) = authority.validate_current(&state) {
        let failure_class = error
            .1
            .0
            .get("reason_code")
            .and_then(Value::as_str)
            .unwrap_or("acquisition_authority_changed");
        let _ = eos::record_acquisition_failure(
            &state.store,
            &authority.target,
            attempt_started_at_ns,
            failure_class,
            "EOS acquisition authority changed before durable publication; acquired bytes were not admitted",
        )
        .await;
        return Err(error);
    }
    let observation = match result {
        Ok(observation) => observation,
        Err(error) => {
            let text = error.to_string();
            let (status, class, detail) = classify_collection_error(&text);
            eos::record_acquisition_failure(
                &state.store,
                &authority.target,
                attempt_started_at_ns,
                class,
                detail,
            )
            .await
            .map_err(|_| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "acquisition_state_persistence_failed",
                    "EOS acquisition state persistence failed",
                )
            })?;
            return Err(api_error(status, class, detail));
        }
    };

    if matches!(
        observation.interpretation_outcome.as_str(),
        "complete_usable" | "partial_usable" | "genuine_complete_empty"
    ) {
        let observation_id = eos::persist_observation(&state.store, &observation)
            .await
            .map_err(|error| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "observation_persistence_failed",
                    &format!("durable EOS shadow persistence failed: {error:#}"),
                )
            })?;
        Ok((observation, observation_id))
    } else {
        let detail = "EOS capture completed but did not yield usable typed evidence";
        eos::persist_degraded_observation(
            &state.store,
            &observation,
            &observation.interpretation_outcome,
            detail,
        )
        .await
        .map_err(|error| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "degraded_evidence_persistence_failed",
                &format!("degraded EOS evidence persistence failed: {error:#}"),
            )
        })?;
        Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            match observation.interpretation_outcome.as_str() {
                "no_usable_records" => "no_usable_records",
                "invalid_input" => "invalid_input",
                "output_budget_exhausted" => "output_budget_exhausted",
                _ => "native_interpretation_degraded",
            },
            detail,
        ))
    }
}

pub(super) async fn collect(
    State(state): State<AppState>,
    extensions: Extensions,
    Path(address): Path<String>,
) -> ApiResult {
    if !operator_allowed(&extensions) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "operator_required",
            "operator role required for read-only EOS acquisition",
        ));
    }
    let target = lookup_target(&state, &address)?;
    if !native_scope_allows(&extensions, &target) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "routing_scope_violation",
            "routing scope does not authorize EOS acquisition for this canonical device",
        ));
    }
    if !eos_platform(&target) {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_platform",
            "inventory does not canonically identify this target as Arista EOS/cEOS",
        ));
    }
    let local_collector = collector_id();
    if remote_assignment(&target, &local_collector) {
        return Err(api_error(
            StatusCode::CONFLICT,
            "remote_collector_capture_unsupported",
            "device is assigned to a remote collector; no silent local fallback is authorized",
        ));
    }
    if !acquisition_mode_enabled(&target) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "acquisition_disabled",
            "inventory acquisition authority is disabled",
        ));
    }
    let effective_selected_paths = if target.acquisition == crate::config::AcquisitionMode::Explicit
    {
        match resolve_effective_selected_paths(&state, &target) {
            Ok(paths) => Some(paths),
            Err(_) => return Err(acquisition_authority_unavailable_error()),
        }
    } else {
        None
    };
    let conn_security = crate::gnmi_security::resolve_conn_security_for_acquisition(
        &target,
        Some(state.credentials.as_ref()),
    )
    .await
    .map_err(|error| {
        api_error(
            StatusCode::CONFLICT,
            "transport_security_not_authorized",
            &format!("{error:#}"),
        )
    })?;
    let credentials = resolve_credentials(&target, state.credentials.as_ref())?;
    let authority =
        AcquisitionAuthority::admission(target.clone(), credentials, effective_selected_paths)?;
    let admission = crate::enrichment::frr_interfaces::try_acquire_capture_admission(
        &authority.canonical_device_id,
    )
    .map_err(|error| {
        api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "capture_admission_rejected",
            &format!("bounded EOS acquisition capacity unavailable: {error:#}"),
        )
    })?;
    let (cancellation_guard, cancellation) = CaptureCancellationGuard::new();
    let worker = tokio::spawn(execute_owned_capture(
        state.clone(),
        address,
        authority,
        conn_security,
        local_collector,
        cancellation,
        admission,
    ));
    let cancellation_guard = cancellation_guard;
    let outcome = match worker.await {
        Ok(result) => result,
        Err(_) => {
            return Err(api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "capture_worker_failed",
                "owned EOS acquisition worker terminated unexpectedly",
            ));
        }
    };
    drop(cancellation_guard);
    let (observation, observation_id) = outcome?;
    let body = json!({
        "state": "completed",
        "outcome": if observation.interpretation_outcome == "partial_usable" { "partial_success" } else { "success" },
        "observation_id": observation_id,
        "interpretation_outcome": observation.interpretation_outcome,
        "capture_id": observation.capture_id,
        "device_id": observation.device_id,
        "release_raw": observation.release_raw,
        "facts_emitted": observation.facts_emitted,
        "facts_retained": observation.facts_retained,
        "families": observation.families.iter().map(family_public).collect::<Vec<_>>(),
        "support": support_json(&target),
        "current_eligibility": current_eligibility_json_for_state(&state, &target, &collector_id()),
        "promotion": "shadow_only",
        "authoritative_projection": "none",
    });
    bounded_json(body)
}

pub(super) async fn latest(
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
            "routing scope does not authorize EOS evidence for this canonical device",
        ));
    }
    let bundle = eos::latest_retained_bundle(&state.store, &target)
        .await
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "retained_lifecycle_evidence_invalid",
                "retained EOS lifecycle evidence is invalid, incoherent or belongs to another identity",
            )
        })?;
    let acquisition = bundle.acquisition;
    let latest_attempt = bundle.latest_attempt;
    let observation = bundle.observation;
    let support = support_json(&target);
    let eligibility = current_eligibility_json_for_state(&state, &target, &collector_id());
    let Some(observation) = observation else {
        return bounded_json(json!({
            "state": if latest_attempt.is_some() { "no_usable_retained_evidence" } else { "evidence_unavailable" },
            "support": support,
            "current_eligibility": eligibility,
            "evidence": null,
            "acquisition": acquisition.as_ref().map(acquisition_public),
            "latest_attempt": latest_attempt.as_ref().map(attempt_public),
            "promotion": "shadow_only",
            "authoritative_projection": "none",
        }));
    };
    let now = crate::graph::common::now_ns().max(0) as u64;
    let oldest_family_observed_at_ns = observation
        .families
        .iter()
        .map(|family| family.observed_at_ns)
        .filter(|timestamp| *timestamp != 0)
        .min()
        .unwrap_or(observation.completed_at_ns);
    let newest_family_observed_at_ns = observation
        .families
        .iter()
        .map(|family| family.observed_at_ns)
        .max()
        .unwrap_or(observation.completed_at_ns);
    let age_seconds = now.saturating_sub(oldest_family_observed_at_ns) / 1_000_000_000;
    let mut family_capture_ids = observation
        .families
        .iter()
        .map(|family| family.capture_id.as_str())
        .collect::<Vec<_>>();
    family_capture_ids.sort_unstable();
    family_capture_ids.dedup();
    let mixed_family_capture_generations = family_capture_ids.len() > 1;
    bounded_json(json!({
        "state": "available",
        "freshness": if age_seconds > 3600 { "stale" } else { "fresh" },
        "age_seconds": age_seconds,
        "stale_after_seconds": 3600,
        "retained_evidence": {
            "oldest_family_observed_at_ns": ns_value(oldest_family_observed_at_ns),
            "newest_family_observed_at_ns": ns_value(newest_family_observed_at_ns),
            "mixed_family_capture_generations": mixed_family_capture_generations,
            "note": "independent family retention may combine capture generations; freshness is bounded by the oldest retained family, not merely the latest batch completion"
        },
        "support": support,
        "current_eligibility": eligibility,
        "evidence": observation_public(&observation),
        "acquisition": acquisition.as_ref().map(acquisition_public),
        "latest_attempt": latest_attempt.as_ref().map(attempt_public),
        "promotion": "shadow_only",
        "authoritative_projection": "none",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> crate::config::TargetConfig {
        crate::config::TargetConfig {
            address: "192.0.2.41:6030".into(),
            enabled: true,
            vendor: Some("arista.eos".into()),
            hostname: Some("ceos1".into()),
            external_id: Some("netbox:device:41".into()),
            updated_at_ns: 42,
            ..Default::default()
        }
    }

    #[test]
    fn eos_scope_identity_is_canonical_inventory_identity() {
        let target = target();
        assert_eq!(canonical_device_id(&target), "netbox:device:41");
    }

    #[test]
    fn remote_assignment_fails_closed() {
        let mut target = target();
        target.collector_id = Some("remote-a".into());
        assert!(remote_assignment(&target, "bonsai-local"));
        let eligibility = current_eligibility_json(&target, "bonsai-local");
        assert_eq!(eligibility["state"], "unsupported_remote_collector");
    }

    #[test]
    fn disabled_acquisition_is_not_eligible() {
        let mut target = target();
        target.acquisition = crate::config::AcquisitionMode::Disabled;
        let eligibility = current_eligibility_json(&target, "bonsai-local");
        assert_eq!(eligibility["state"], "disabled_acquisition");
    }

    #[test]
    fn authority_snapshot_detects_inventory_mutation() {
        let target = target();
        let authority =
            AcquisitionAuthority::admission(target.clone(), (None, None), None).expect("authority");
        let mut changed = target;
        changed.updated_at_ns = 43;
        assert_ne!(
            serde_json::to_vec(&changed).expect("encode"),
            authority.target_encoding
        );
    }
}
