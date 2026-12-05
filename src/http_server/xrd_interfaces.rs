//! Authenticated XRd OpenConfig interface shadow acquisition and retrieval.

use super::{
    AppState,
    auth::{Role, RoutingAccessScope},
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
    let scope = extensions.get::<RoutingAccessScope>();
    let mode = extensions.get::<crate::graph::ownership::OwnershipAccessMode>();
    mode == Some(&crate::graph::ownership::OwnershipAccessMode::AuditOnly)
        || scope.is_none_or(|s| s.tenant_id.is_none() && s.vrf_rd.is_none())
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
    let mut matching = targets
        .into_iter()
        .filter(|t| t.enabled && !t.inventory_only && t.primary_ip() == address);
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

fn decode_item<T: serde::de::DeserializeOwned>(
    item: Option<crate::graph::ConfigItemRecord>,
    expected_class: &str,
) -> Result<Option<T>, ApiError> {
    let Some(item) = item else {
        return Ok(None);
    };
    if !item.enabled || item.config_class != expected_class {
        return Ok(None);
    }
    serde_json::from_str(&item.content_json)
        .map(Some)
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "stored_xrd_evidence_invalid",
                "retained XRd interface evidence is undecodable",
            )
        })
}

async fn load_evidence(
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
    let observation_item = state
        .store
        .get_config_item(&xrd::observation_id(&device_id, namespace))
        .await
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "evidence_store_unavailable",
                "evidence store unavailable",
            )
        })?;
    let attempt_item = state
        .store
        .get_config_item(&xrd::latest_attempt_id(&device_id, namespace))
        .await
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "evidence_store_unavailable",
                "evidence store unavailable",
            )
        })?;
    let observation = decode_item(observation_item, xrd::XRD_CAPTURE_OBSERVATION_CLASS)?;
    let attempt = decode_item(attempt_item, xrd::XRD_CAPTURE_ATTEMPT_CLASS)?;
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
        "qualification": "inventory artifact plus live device-advertised exact model revisions; no manual version-string trust",
        "shadow_only": true,
        "authoritative_projection": "none"
    })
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
        return Ok(Json(json!({
            "state": "evidence_unavailable",
            "support": support_json(&target),
            "evidence": null,
            "latest_attempt": null,
            "promotion": "shadow_only",
            "authoritative_projection": "none"
        })));
    }
    let Some(observation) = observation else {
        return Ok(Json(json!({
            "state": "no_usable_retained_evidence",
            "support": support_json(&target),
            "evidence": null,
            "latest_attempt": attempt,
            "promotion": "shadow_only",
            "authoritative_projection": "none"
        })));
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let completed = observation.latest_capture.completed_at_ns;
    let age_seconds = now.saturating_sub(completed) / 1_000_000_000;
    Ok(Json(json!({
        "state": "available",
        "support": support_json(&target),
        "freshness": if age_seconds > 3600 { "stale" } else { "fresh" },
        "age_seconds": age_seconds,
        "stale_after_seconds": 3600,
        "evidence": observation,
        "latest_attempt": attempt,
        "promotion": "shadow_only",
        "authoritative_projection": "none"
    })))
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
    let capture = xrd::acquire_once(XrdCaptureRequest {
        target: target.clone(),
        username,
        password,
        conn_security,
        collector_id: local_collector,
        capture_id: capture_id.clone(),
        execution_generation: authority_revision.max(0) as u64,
    })
    .await;

    // Authority fence: a mutable inventory target changed during acquisition
    // cannot be admitted as current evidence.
    let post_target = lookup_target(&state, &address)?;
    let stale_authority = post_target.updated_at_ns != authority_revision
        || xrd::canonical_device_id(&post_target) != capture.device_id
        || post_target.collector_id != target.collector_id;
    let mut capture = capture;
    if stale_authority {
        capture.outcome = "authorization_denied".into();
        capture.failure_detail = Some(
            "inventory or collector authority changed during acquisition; result not admitted as current evidence"
                .into(),
        );
    }

    let device_id = capture.device_id.clone();
    let namespace = "default".to_string();
    let updated_at_ns = capture.completed_at_ns;
    let attempt = StoredXrdInterfaceAttempt {
        attempt_id: xrd::latest_attempt_id(&device_id, &namespace),
        device_id: device_id.clone(),
        network_namespace: namespace.clone(),
        updated_at_ns,
        capture: capture.clone(),
    };
    let observation = StoredXrdInterfaceObservation {
        observation_id: xrd::observation_id(&device_id, &namespace),
        device_id: device_id.clone(),
        network_namespace: namespace.clone(),
        updated_at_ns,
        latest_capture: capture.clone(),
    };
    let attempt_record = xrd::attempt_item(&attempt).map_err(|e| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "persistence_failed",
            &format!("attempt serialization failed: {e:#}"),
        )
    })?;
    let usable = capture.outcome == "completed_within_scope" || capture.outcome == "partial";
    let mut records = vec![attempt_record];
    if usable {
        records.push(xrd::observation_item(&observation).map_err(|e| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "persistence_failed",
                &format!("observation serialization failed: {e:#}"),
            )
        })?);
    }
    let ids = records.iter().map(|r| r.id.clone()).collect::<Vec<_>>();
    state
        .store
        .compare_write_config_items(ids, move |existing| {
            for record in &records {
                if let Some(Some(old)) = existing.get(&record.id)
                    && old.config_class != record.config_class
                {
                    anyhow::bail!("stored XRd evidence class conflict")
                }
            }
            Ok((records.clone(), ()))
        })
        .await
        .map_err(|e| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "persistence_failed",
                &format!("durable XRd shadow persistence failed: {e:#}"),
            )
        })?;

    let status = if capture.outcome == "completed_within_scope" {
        StatusCode::OK
    } else {
        StatusCode::CONFLICT
    };
    Err((
        status,
        Json(json!({
            "state": if capture.outcome == "completed_within_scope" { "completed_within_scope" } else { "capture_not_completed" },
            "capture": capture,
            "support": support_json(&target),
            "promotion": "shadow_only",
            "authoritative_projection": "none"
        })),
    ))
}
