//! Authenticated XRd OpenConfig interface shadow acquisition and retrieval.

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

use crate::xrd_interface_acquisition::{
    self as xrd, StoredXrdInterfaceAttempt, StoredXrdInterfaceObservation, XrdCaptureRequest,
};

const MAX_API_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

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
    if body.to_string().len() > MAX_API_RESPONSE_BYTES {
        return Err(api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "response_size_ceiling_exceeded",
            "XRd interface evidence exceeds the bounded API response size; retained evidence must be narrowed rather than streamed unbounded",
        ));
    }
    Ok(Json(body))
}

fn operator_allowed(extensions: &Extensions) -> bool {
    extensions
        .get::<Role>()
        .is_some_and(|r| *r >= Role::Operator)
}

fn scope_allows(extensions: &Extensions, target: &crate::config::TargetConfig) -> bool {
    let canonical = xrd::canonical_device_id(target);
    extensions
        .get::<RoutingAccessScope>()
        .and_then(|s| s.speaker.as_ref())
        .is_none_or(|speaker| speaker == &canonical)
}

fn native_scope_allows(extensions: &Extensions, target: &crate::config::TargetConfig) -> bool {
    if !scope_allows(extensions, target) {
        return false;
    }
    // XRd native-interface acquisition has no tenant or route-distinguisher
    // ownership dimension. Audit-only compatibility deliberately strips
    // unsupported tenant axes from the EFFECTIVE scope, but that stripping is
    // compatibility metadata — it must not widen the original grant into
    // unrestricted native device access. Follow the established OI-6 fail-
    // closed pattern: any tenant/VRF constraint in either the original or
    // effective restricted grant denies this narrow native interface surface.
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

fn authority_changed(
    admitted_target: &crate::config::TargetConfig,
    post_target: &crate::config::TargetConfig,
    capture_device_id: &str,
    credentials_changed: bool,
) -> bool {
    post_target.updated_at_ns != admitted_target.updated_at_ns
        || xrd::canonical_device_id(post_target) != capture_device_id
        || post_target.collector_id != admitted_target.collector_id
        || credentials_changed
}

/// Narrow effective authority snapshot for this fixed feature. The complete
/// override population is intentionally not authoritative: unrelated plan
/// entries do not invalidate a capture, while the exact structured witness
/// covering the fixed feature path, acquisition mode and schema-binding
/// identity do. Registry overrides have no independent revision/generation in
/// the existing contract, so the post-acquisition fence recomputes this
/// snapshot from the current authority surface rather than inventing a second
/// authority database.
#[derive(Clone, Debug, PartialEq, Eq)]
struct EffectiveAcquisitionAuthoritySnapshot {
    acquisition: crate::config::AcquisitionMode,
    schema_binding: Option<crate::config::SchemaBindingConfig>,
    fixed_path_witnesses: Vec<String>,
    witness_resolution_error: bool,
}

fn effective_acquisition_authority_snapshot(
    target: &crate::config::TargetConfig,
    effective_selected_paths: &[crate::config::SelectedSubscriptionPath],
) -> EffectiveAcquisitionAuthoritySnapshot {
    let (fixed_path_witnesses, witness_resolution_error) =
        if target.acquisition == crate::config::AcquisitionMode::Explicit {
            match xrd::fixed_path_authorization_witnesses(effective_selected_paths) {
                Ok(witnesses) => (witnesses, false),
                Err(_) => (Vec::new(), true),
            }
        } else {
            (Vec::new(), false)
        };
    EffectiveAcquisitionAuthoritySnapshot {
        acquisition: target.acquisition,
        schema_binding: target.schema_binding.clone(),
        fixed_path_witnesses,
        witness_resolution_error,
    }
}

fn resolve_effective_selected_paths_from_result(
    target: &crate::config::TargetConfig,
    overrides_result: Result<Vec<crate::registry::PathOverride>, String>,
) -> Result<Vec<crate::config::SelectedSubscriptionPath>, String> {
    let overrides = overrides_result.map_err(|detail| {
        format!("acquisition override authority is unavailable or malformed: {detail}")
    })?;
    Ok(crate::discovery::resolve_subscription_paths(target, &overrides).0)
}

fn resolve_effective_selected_paths(
    state: &AppState,
    target: &crate::config::TargetConfig,
) -> Result<Vec<crate::config::SelectedSubscriptionPath>, String> {
    resolve_effective_selected_paths_from_result(
        target,
        state
            .registry
            .list_overrides()
            .map_err(|e| format!("{e:#}")),
    )
}

fn acquisition_authority_unavailable_error() -> ApiError {
    api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "acquisition_authority_unavailable",
        "effective acquisition override authority is unavailable; acquisition fails closed",
    )
}

fn revalidate_effective_acquisition_authority(
    state: &AppState,
    post_target: &crate::config::TargetConfig,
    admitted: &EffectiveAcquisitionAuthoritySnapshot,
) -> Result<(), String> {
    let post_paths = resolve_effective_selected_paths(state, post_target)?;
    let post_snapshot = effective_acquisition_authority_snapshot(post_target, &post_paths);
    if post_snapshot != *admitted {
        return Err(
            "effective acquisition authority changed during acquisition; result not admitted as current evidence"
                .into(),
        );
    }
    xrd::fixed_manual_snapshot_authorization(post_target, Some(post_paths.as_slice()))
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

fn evidence_integrity_error() -> ApiError {
    // Deliberately generic: diagnostics must not disclose foreign device,
    // namespace or capture identity embedded in a malformed retained record.
    api_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "stored_xrd_evidence_invalid",
        "retained XRd interface evidence failed integrity validation",
    )
}

fn validate_item_envelope(
    item: &crate::graph::ConfigItemRecord,
    expected_id: &str,
    expected_class: &str,
    expected_device: &str,
) -> Result<bool, ApiError> {
    if !item.enabled {
        return Ok(false);
    }
    if item.id != expected_id
        || item.config_class != expected_class
        || item.vendor != "xrd"
        || item.name != expected_device
        || item.version != "1"
        || item.created_by != "xrd-openconfig-interface-acquisition"
    {
        return Err(evidence_integrity_error());
    }
    Ok(true)
}

fn validate_capture_contract(
    capture: &xrd::XrdCaptureResult,
    expected_device: &str,
    observation_record: bool,
) -> Result<(), ApiError> {
    const KNOWN_OUTCOMES: &[&str] = &[
        "admission_rejected",
        "unsupported_profile",
        "missing_schema_prerequisites",
        "authorization_denied",
        "connecting",
        "acquiring",
        "initial_sync_received",
        "completed_within_scope",
        "partial",
        "truncated",
        "malformed",
        "timed_out",
        "cancelled",
        "transport_failed",
        "persistence_failed",
    ];
    let outcome = capture.outcome.as_str();
    let valid_identity = capture.device_id == expected_device
        && !capture.capture_id.trim().is_empty()
        && !capture.collector_id.trim().is_empty()
        && capture.profile == xrd::XRD_INTERFACE_PROFILE
        && capture.acquisition_contract
            == crate::xrd_openconfig_interfaces::XRD_OC_ACQUISITION_CONTRACT
        && capture.subscription_path == xrd::XRD_SUBSCRIPTION_PATH
        && capture.shadow_only
        && KNOWN_OUTCOMES.contains(&outcome)
        && capture
            .failure_detail
            .as_deref()
            .is_none_or(|detail| detail.chars().count() <= 512)
        && capture.completed_at_ns >= capture.started_at_ns
        && capture.started_at_ns > 0;
    if !valid_identity {
        return Err(evidence_integrity_error());
    }

    // Artifact qualification is outcome-sensitive. Legitimate attempts can
    // fail before artifact admission (disabled authority, explicit-plan
    // denial, missing/contradictory inventory artifact) and therefore carry
    // `exact_artifact=false`. Once the outcome or retained transport evidence
    // shows that acquisition crossed artifact admission, the exact-artifact
    // marker remains mandatory integrity evidence.
    let post_artifact_outcome = matches!(
        outcome,
        "missing_schema_prerequisites"
            | "connecting"
            | "acquiring"
            | "initial_sync_received"
            | "completed_within_scope"
            | "partial"
            | "truncated"
            | "malformed"
            | "timed_out"
            | "cancelled"
            | "transport_failed"
            | "persistence_failed"
    );
    let crossed_transport_boundary = capture.connected_at.is_some()
        || capture.sync_at.is_some()
        || capture.transport_completed_at_ns.is_some()
        || capture.response_count > 0
        || capture.update_count > 0;
    if (post_artifact_outcome || crossed_transport_boundary) && !capture.exact_artifact {
        return Err(evidence_integrity_error());
    }

    if outcome == "completed_within_scope" {
        // A successful capture — whether read from latest-attempt or from the
        // latest-usable observation — must carry the complete successful
        // artifact, synchronization, normalization, identity and shadow
        // qualification chain. Failed attempts are not required to fabricate
        // this evidence, but success can never be read without it.
        let normalization_valid = capture.normalization.as_ref().is_some_and(|n| {
            n.normalizer_id
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty())
                && n.parser_revision
                    .as_deref()
                    .is_some_and(|v| !v.trim().is_empty())
                && n.dispatch_profile_id
                    .as_deref()
                    .is_some_and(|v| !v.trim().is_empty())
                && n.dispatch_profile_fingerprint
                    .as_deref()
                    .is_some_and(|v| !v.trim().is_empty())
        });
        let completeness = &capture.completeness;
        let population_valid = matches!(
            completeness.population_completeness.as_str(),
            "complete" | "positively_empty"
        );
        let successful_integrity = capture.exact_artifact
            && capture.qualification_disposition == "experimental_exact_inventory_artifact_shadow"
            && capture.capture_sha256.len() == 64
            && capture
                .capture_sha256
                .chars()
                .all(|ch| ch.is_ascii_hexdigit())
            && capture.sync_at.is_some()
            && capture.transport_completed_at_ns.is_some()
            && normalization_valid
            && completeness.transport_completion == "complete"
            && completeness.scoped_synchronization == "established"
            && completeness.normalization_outcome == "complete"
            && population_valid
            && completeness.field_coverage == "complete"
            && completeness.latest_usable_evidence == "usable_within_shadow_scope";
        if !successful_integrity {
            return Err(evidence_integrity_error());
        }
    }
    if observation_record && outcome != "completed_within_scope" {
        // A failed/truncated attempt may be retained in the attempt record,
        // but never represented as usable observation evidence.
        return Err(evidence_integrity_error());
    }
    Ok(())
}

fn validate_observation_record(
    observation: &StoredXrdInterfaceObservation,
    expected_id: &str,
    expected_device: &str,
    expected_namespace: &str,
) -> Result<(), ApiError> {
    if observation.observation_id != expected_id
        || observation.device_id != expected_device
        || observation.network_namespace != expected_namespace
        || observation.updated_at_ns != observation.latest_capture.completed_at_ns
    {
        return Err(evidence_integrity_error());
    }
    validate_capture_contract(&observation.latest_capture, expected_device, true)
}

fn validate_attempt_record(
    attempt: &StoredXrdInterfaceAttempt,
    expected_id: &str,
    expected_device: &str,
    expected_namespace: &str,
) -> Result<(), ApiError> {
    if attempt.attempt_id != expected_id
        || attempt.device_id != expected_device
        || attempt.network_namespace != expected_namespace
        || attempt.updated_at_ns != attempt.capture.completed_at_ns
    {
        return Err(evidence_integrity_error());
    }
    validate_capture_contract(&attempt.capture, expected_device, false)
}

fn decode_item<T: serde::de::DeserializeOwned>(
    item: Option<crate::graph::ConfigItemRecord>,
    expected_id: &str,
    expected_class: &str,
    expected_device: &str,
) -> Result<Option<T>, ApiError> {
    let Some(item) = item else {
        return Ok(None);
    };
    if !validate_item_envelope(&item, expected_id, expected_class, expected_device)? {
        return Ok(None);
    }
    serde_json::from_str(&item.content_json)
        .map(Some)
        .map_err(|_| evidence_integrity_error())
}

pub(super) async fn load_evidence(
    state: &AppState,
    target: &crate::config::TargetConfig,
) -> Result<
    (
        Option<StoredXrdInterfaceObservation>,
        Option<StoredXrdInterfaceAttempt>,
    ),
    ApiError,
> {
    let device_id = xrd::canonical_device_id(target);
    let namespace = "default";
    let observation_id = xrd::observation_id(&device_id, namespace);
    let attempt_id = xrd::latest_attempt_id(&device_id, namespace);
    let mut items = state
        .store
        .get_config_items_coherent(&[observation_id.clone(), attempt_id.clone()])
        .await
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "evidence_store_unavailable",
                "evidence store unavailable",
            )
        })?;
    let observation_item = items.remove(&observation_id).flatten();
    let attempt_item = items.remove(&attempt_id).flatten();
    let observation: Option<StoredXrdInterfaceObservation> = decode_item(
        observation_item,
        &observation_id,
        xrd::XRD_CAPTURE_OBSERVATION_CLASS,
        &device_id,
    )?;
    let attempt: Option<StoredXrdInterfaceAttempt> = decode_item(
        attempt_item,
        &attempt_id,
        xrd::XRD_CAPTURE_ATTEMPT_CLASS,
        &device_id,
    )?;
    if let Some(observation) = observation.as_ref() {
        validate_observation_record(observation, &observation_id, &device_id, namespace)?;
    }
    if let Some(attempt) = attempt.as_ref() {
        validate_attempt_record(attempt, &attempt_id, &device_id, namespace)?;
    }
    // A coherent pair must not claim that the same capture simultaneously has
    // contradictory content in its two mutable latest-state records.
    if let (Some(observation), Some(attempt)) = (observation.as_ref(), attempt.as_ref())
        && observation.latest_capture.capture_id == attempt.capture.capture_id
        && serde_json::to_value(&observation.latest_capture).ok()
            != serde_json::to_value(&attempt.capture).ok()
    {
        return Err(evidence_integrity_error());
    }
    Ok((observation, attempt))
}

fn support_json(target: &crate::config::TargetConfig) -> Value {
    json!({
        "profile": xrd::XRD_INTERFACE_PROFILE,
        "subscription_path": xrd::XRD_SUBSCRIPTION_PATH,
        "exact_artifact_required": xrd::XRD_EXACT_ARTIFACT,
        "inventory_software_build": target.software_build,
        "exact_inventory_artifact": target.software_build.as_deref() == Some(xrd::XRD_EXACT_ARTIFACT),
        "capability_prerequisites": {
            "encoding": "JSON_IETF",
            "models": {
                "openconfig-interfaces": "3.0.0",
                "openconfig-if-ip": "3.5.0",
                "openconfig-if-ethernet": "2.12.1",
                "cisco-xr-openconfig-interfaces-deviations": "2024-02-21"
            }
        },
        "remote_collector_capture": "unsupported_fail_closed",
        "qualification": "inventory artifact plus device-advertised capability prerequisites; advertisement is not independent effective-YANG conformance authority",
        "shadow_only": true,
        "authoritative_projection": "none"
    })
}

fn current_eligibility_json_from_overrides(
    target: &crate::config::TargetConfig,
    local_collector: &str,
    overrides_result: Result<Vec<crate::registry::PathOverride>, String>,
) -> Value {
    let effective_selected_paths = match resolve_effective_selected_paths_from_result(
        target,
        overrides_result,
    ) {
        Ok(paths) => paths,
        Err(_) => {
            return json!({
                "state": "authority_unavailable",
                "reason": "effective acquisition override authority is unavailable or malformed; current eligibility cannot be established",
                "exact_artifact_supported": target.software_build.as_deref() == Some(xrd::XRD_EXACT_ARTIFACT),
                "remote_collector_capture": "unknown_while_authority_unavailable",
                "acquisition_mode": target.acquisition.as_str(),
                "inventory_revision_ns": target.updated_at_ns,
                "execution_generation": Value::Null,
                "authority_note": "authority resolution failure is explicit and is never treated as an empty override population"
            });
        }
    };
    let plan_result =
        xrd::fixed_manual_snapshot_authorization(target, Some(effective_selected_paths.as_slice()));
    let artifact_supported = target.software_build.as_deref() == Some(xrd::XRD_EXACT_ARTIFACT);
    let remote_assignment = target
        .collector_id
        .as_deref()
        .filter(|v| !v.trim().is_empty())
        .is_some_and(|assigned| assigned != local_collector);
    let (state_name, reason) = if remote_assignment {
        (
            "unsupported_remote_collector",
            "device is assigned to a remote collector; local manual snapshot is not authorized as a fallback",
        )
    } else if !artifact_supported {
        (
            "unsupported_exact_artifact",
            "inventory does not carry the exact qualified experimental XRd artifact",
        )
    } else if let Err(error) = plan_result {
        if error.contains("disabled") {
            ("disabled_acquisition", "inventory acquisition is disabled")
        } else if error.contains("explicit acquisition plan") {
            (
                "explicit_path_not_authorized",
                "the effective explicit acquisition plan excludes the fixed feature path",
            )
        } else if error.contains("schema-bound") {
            (
                "schema_approval_unavailable",
                "the applicable schema-bound acquisition approval is missing, revoked or malformed",
            )
        } else {
            (
                "not_eligible",
                "fixed manual snapshot authority is not established",
            )
        }
    } else {
        (
            "eligible",
            "manual shadow snapshot authority is currently established",
        )
    };
    json!({
        "state": state_name,
        "reason": reason,
        "exact_artifact_supported": artifact_supported,
        "remote_collector_capture": if remote_assignment { "unsupported_fail_closed" } else { "not_remote_assigned" },
        "acquisition_mode": target.acquisition.as_str(),
        "inventory_revision_ns": target.updated_at_ns,
        "execution_generation": Value::Null,
        "authority_note": "current eligibility is distinct from retained historical shadow evidence and time-based freshness; no collector execution generation is claimed for the local manual snapshot"
    })
}

fn current_eligibility_json(
    state: &AppState,
    target: &crate::config::TargetConfig,
    local_collector: &str,
) -> Value {
    current_eligibility_json_from_overrides(
        target,
        local_collector,
        state
            .registry
            .list_overrides()
            .map_err(|e| format!("{e:#}")),
    )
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
            "routing scope does not authorize native interface evidence for this canonical device",
        ));
    }
    let (observation, attempt) = load_evidence(&state, &target).await?;
    if observation.is_none() && attempt.is_none() {
        return bounded_json(json!({
            "state": "evidence_unavailable",
            "support": support_json(&target),
            "current_eligibility": current_eligibility_json(&state, &target, &collector_id()),
            "evidence": null,
            "latest_attempt": null,
            "promotion": "shadow_only",
            "authoritative_projection": "none"
        }));
    }
    let Some(observation) = observation else {
        return bounded_json(json!({
            "state": "no_usable_retained_evidence",
            "support": support_json(&target),
            "current_eligibility": current_eligibility_json(&state, &target, &collector_id()),
            "evidence": null,
            "latest_attempt": attempt,
            "promotion": "shadow_only",
            "authoritative_projection": "none"
        }));
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let completed = observation.latest_capture.completed_at_ns;
    let age_seconds = now.saturating_sub(completed) / 1_000_000_000;
    let envelope = crate::native_evidence::envelope_from_xrd_capture(
        &observation.latest_capture,
        &observation.network_namespace,
    )
    .map_err(|_| evidence_integrity_error())?;
    bounded_json(json!({
        "state": "available",
        "support": support_json(&target),
        "current_eligibility": current_eligibility_json(&state, &target, &collector_id()),
        "freshness": if age_seconds > 3600 { "stale" } else { "fresh" },
        "age_seconds": age_seconds,
        "stale_after_seconds": 3600,
        "evidence": observation,
        "evidence_envelopes": [envelope],
        "latest_attempt": attempt,
        "promotion": "shadow_only",
        "authoritative_projection": "none"
    }))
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
            // Dropping the HTTP future must stop the transport side of the
            // owned worker promptly. If the worker has already crossed into
            // the durable compare/write publication boundary, that write is
            // a dispatched durable operation and is allowed to finish while
            // still owning admission — it is never silently cancelled halfway.
            let _ = tx.send(true);
        }
    }
}

type OwnedCaptureResult =
    Result<(xrd::XrdCaptureResult, xrd::XrdEvidenceWriteDisposition), ApiError>;

/// Owned acquisition+persistence worker. The admission permit is moved into
/// this task, not merely held by the HTTP handler future. Therefore dropping
/// the HTTP request cannot release per-device/global capacity while blocking
/// persistence is still in flight. Cancellation is a transport boundary
/// signal; once durable compare/write publication has been dispatched, the
/// write completes under the same admission ownership rather than becoming an
/// unaccounted detached blocking operation.
async fn execute_owned_xrd_capture(
    state: AppState,
    address: String,
    target: crate::config::TargetConfig,
    username: Option<String>,
    password: Option<String>,
    conn_security: crate::gnmi_security::ConnSecurity,
    local_collector: String,
    capture_id: String,
    authority_revision: i64,
    effective_selected_paths: Vec<crate::config::SelectedSubscriptionPath>,
    authority_snapshot: EffectiveAcquisitionAuthoritySnapshot,
    cancellation: tokio::sync::watch::Receiver<bool>,
    admission: crate::enrichment::frr_interfaces::NativeCaptureAdmission,
) -> OwnedCaptureResult {
    let _admission = admission;
    let credential_snapshot = (username.clone(), password.clone());
    let capture = xrd::acquire_once(XrdCaptureRequest {
        target: target.clone(),
        username,
        password,
        conn_security,
        cancellation: Some(cancellation),
        collector_id: local_collector,
        capture_id,
        inventory_revision_ns: authority_revision.max(0) as u64,
        // This is the trusted local manual snapshot path, not a collector
        // execution. Do not masquerade the inventory revision as collector
        // execution-generation authority.
        execution_generation: None,
        effective_selected_paths: Some(effective_selected_paths),
    })
    .await;

    // Authority fence: a mutable inventory target changed during acquisition
    // cannot be admitted as current evidence.
    let post_target = lookup_target(&state, &address)?;
    let credentials_changed = match resolve_credentials(&post_target, state.credentials.as_ref()) {
        Ok(current) => current != credential_snapshot,
        Err(_) => true,
    };
    let stale_authority = authority_changed(
        &target,
        &post_target,
        &capture.device_id,
        credentials_changed,
    );
    let effective_authority_error = if stale_authority {
        None
    } else {
        revalidate_effective_acquisition_authority(&state, &post_target, &authority_snapshot).err()
    };
    let mut capture = capture;
    if stale_authority || effective_authority_error.is_some() {
        capture.outcome = xrd::XrdCaptureOutcome::AuthorizationDenied.as_str().into();
        capture.failure_detail = Some(if stale_authority {
            "inventory or collector authority changed during acquisition; result not admitted as current evidence"
                .into()
        } else {
            format!(
                "effective acquisition authority invalid at publication: {}",
                effective_authority_error.expect("checked")
            )
        });
        // Stale-authority transport content is not usable evidence. Retain only
        // the bounded security-relevant attempt disposition, not the normalized
        // device population acquired under invalidated authority.
        capture.typed_facts.clear();
        capture.normalization = None;
        capture.completeness.normalization_outcome = "authority_invalidated".into();
        capture.completeness.population_completeness = "unknown".into();
        capture.completeness.field_coverage = "unknown".into();
        capture.completeness.latest_usable_evidence = "not_usable".into();
    }

    let disposition = xrd::persist_capture_evidence(&state.store, &capture)
        .await
        .map_err(|e| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "persistence_failed",
                &format!("durable XRd shadow persistence failed: {e:#}"),
            )
        })?;
    Ok((capture, disposition))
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
            "operator role required for read-only native acquisition",
        ));
    }
    let target = lookup_target(&state, &address)?;
    if !native_scope_allows(&extensions, &target) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "routing_scope_violation",
            "routing scope does not authorize acquisition for this canonical device",
        ));
    }
    let local_collector = collector_id();
    if let Some(assigned) = target
        .collector_id
        .as_deref()
        .filter(|v| !v.trim().is_empty())
    {
        if assigned != local_collector {
            return Err(api_error(
                StatusCode::CONFLICT,
                "remote_collector_capture_unsupported",
                "device is assigned to a remote collector; XRd interface snapshot capture is not implemented for remote collectors and no local fallback is authorized",
            ));
        }
    }
    let admission = crate::enrichment::frr_interfaces::try_acquire_capture_admission(
        &xrd::canonical_device_id(&target),
    )
    .map_err(|e| {
        api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "capture_admission_rejected",
            &format!("bounded native acquisition capacity unavailable: {e:#}"),
        )
    })?;
    let authority_revision = target.updated_at_ns;
    let conn_security = crate::gnmi_security::resolve_conn_security_for_acquisition(
        &target,
        Some(state.credentials.as_ref()),
    )
    .await
    .map_err(|e| {
        api_error(
            StatusCode::CONFLICT,
            "transport_security_not_authorized",
            &format!("{e:#}"),
        )
    })?;
    let (username, password) = resolve_credentials(&target, state.credentials.as_ref())?;
    let capture_id = format!("xrd-ifcap-{}-{}", authority_revision, uuid::Uuid::new_v4());
    let effective_selected_paths = match resolve_effective_selected_paths(&state, &target) {
        Ok(paths) => paths,
        Err(_) => return Err(acquisition_authority_unavailable_error()),
    };
    let authority_snapshot =
        effective_acquisition_authority_snapshot(&target, &effective_selected_paths);
    let (cancellation_guard, cancellation) = CaptureCancellationGuard::new();
    let worker = tokio::spawn(execute_owned_xrd_capture(
        state.clone(),
        address.clone(),
        target.clone(),
        username,
        password,
        conn_security,
        local_collector,
        capture_id,
        authority_revision,
        effective_selected_paths,
        authority_snapshot,
        cancellation,
        admission,
    ));
    // Keep the guard live across the JoinHandle await. If this HTTP future is
    // dropped, the guard signals transport cancellation; the owned worker
    // remains admission-accounted through any already-dispatched durable write.
    let cancellation_guard = cancellation_guard;
    let (capture, persistence_disposition) = match worker.await {
        Ok(result) => result?,
        Err(_) => {
            return Err(api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "capture_worker_failed",
                "owned XRd acquisition worker terminated unexpectedly",
            ));
        }
    };
    drop(cancellation_guard);

    let body = json!({
        "state": if capture.outcome == "completed_within_scope" { "completed_within_scope" } else { "capture_not_completed" },
        "capture": capture,
        "persistence_disposition": format!("{:?}", persistence_disposition),
        "support": support_json(&target),
        "current_eligibility": current_eligibility_json(&state, &target, &collector_id()),
        "promotion": "shadow_only",
        "authoritative_projection": "none"
    });
    if body.pointer("/capture/outcome").and_then(Value::as_str) == Some("completed_within_scope") {
        bounded_json(body)
    } else {
        if body.to_string().len() > MAX_API_RESPONSE_BYTES {
            return Err(api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "response_size_ceiling_exceeded",
                "XRd interface acquisition response exceeds the bounded API response size",
            ));
        }
        Err((StatusCode::CONFLICT, Json(body)))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        authority_changed, current_eligibility_json_from_overrides,
        effective_acquisition_authority_snapshot, resolve_effective_selected_paths_from_result,
    };

    fn target() -> crate::config::TargetConfig {
        crate::config::TargetConfig {
            address: "198.51.100.30:57400".into(),
            enabled: true,
            vendor: Some("xrd".into()),
            hostname: Some("xrd1".into()),
            external_id: Some("netbox:device:xrd1".into()),
            updated_at_ns: 10,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn dropped_request_future_does_not_release_owned_capture_admission() {
        // This is the ownership primitive used by `collect`: admission is moved
        // into the independently spawned worker and the HTTP task merely awaits
        // its JoinHandle. Aborting that awaiting task must not release capacity
        // while the worker's durable boundary is still in flight. Completion is
        // controlled by oneshot channels, not timing-sensitive sleeps.
        let device = "bn024-owned-admission-device";
        let admission = crate::enrichment::frr_interfaces::try_acquire_capture_admission(device)
            .expect("initial admission");
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let worker = tokio::spawn(async move {
            let _admission = admission;
            let _ = started_tx.send(());
            let _ = release_rx.await;
            let _ = done_tx.send(());
        });
        let request_awaiter = tokio::spawn(async move {
            let _ = worker.await;
        });
        started_rx.await.expect("worker started");
        request_awaiter.abort();
        assert!(
            crate::enrichment::frr_interfaces::try_acquire_capture_admission(device).is_err(),
            "dropping the awaiting HTTP future must not bypass the per-device bound"
        );
        let _ = release_tx.send(());
        done_rx.await.expect("worker completion");
        crate::enrichment::frr_interfaces::try_acquire_capture_admission(device)
            .expect("admission available only after actual owned work completes");
    }

    fn selected(path: &str, origin: &str) -> crate::config::SelectedSubscriptionPath {
        crate::config::SelectedSubscriptionPath {
            path: path.into(),
            origin: origin.into(),
            provenance: "unit".into(),
            mode: "on_change".into(),
            sample_interval_ns: 0,
            rationale: "unit".into(),
            optional: false,
        }
    }

    #[test]
    fn override_authority_unavailable_is_explicit_in_eligibility_and_resolution() {
        let mut admitted = target();
        admitted.acquisition = crate::config::AcquisitionMode::Explicit;
        admitted.selected_paths = vec![selected(
            "/interfaces/interface[name=*]",
            "openconfig-interfaces",
        )];
        let eligibility = current_eligibility_json_from_overrides(
            &admitted,
            "bonsai-local",
            Err("registry lock poisoned".into()),
        );
        assert_eq!(eligibility["state"], "authority_unavailable");
        assert_ne!(eligibility["state"], "eligible");
        assert!(
            resolve_effective_selected_paths_from_result(
                &admitted,
                Err("registry lock poisoned".into())
            )
            .is_err(),
            "failed override retrieval must never become an empty authority population"
        );
    }

    #[test]
    fn fixed_path_witness_fingerprint_ignores_unrelated_override_churn() {
        let mut admitted = target();
        admitted.acquisition = crate::config::AcquisitionMode::Explicit;
        let fixed = selected("/interfaces/interface[name=*]", "openconfig-interfaces");
        let before = effective_acquisition_authority_snapshot(&admitted, &[fixed.clone()]);
        let unrelated = selected("/system", "openconfig-system");
        let after_unrelated =
            effective_acquisition_authority_snapshot(&admitted, &[fixed.clone(), unrelated]);
        assert_eq!(before, after_unrelated);
        let after_removed = effective_acquisition_authority_snapshot(&admitted, &[]);
        assert_ne!(before, after_removed);
    }

    #[test]
    fn collector_reassignment_invalidates_post_acquisition_authority() {
        let admitted = target();
        let mut post = admitted.clone();
        post.collector_id = Some("remote-collector-a".into());
        assert!(authority_changed(
            &admitted,
            &post,
            "netbox:device:xrd1",
            false
        ));
    }

    #[test]
    fn unchanged_inventory_authority_is_not_stale() {
        let admitted = target();
        assert!(!authority_changed(
            &admitted,
            &admitted.clone(),
            "netbox:device:xrd1",
            false
        ));
    }

    #[test]
    fn inventory_revision_and_credential_change_invalidate_authority() {
        let admitted = target();
        let mut revised = admitted.clone();
        revised.updated_at_ns = 11;
        assert!(authority_changed(
            &admitted,
            &revised,
            "netbox:device:xrd1",
            false
        ));
        assert!(authority_changed(
            &admitted,
            &admitted.clone(),
            "netbox:device:xrd1",
            true
        ));
    }
}
