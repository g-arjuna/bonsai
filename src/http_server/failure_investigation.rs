//! Authenticated OI-6 deterministic failure investigation API.

use super::{
    AppState,
    auth::Role,
    igp::{api_error, lookup_target, native_cli_scope_allows},
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{Extensions, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};

type ApiError = (StatusCode, Json<Value>);
const MAX_OI6_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_OI6_ANALYSIS_INFLIGHT: usize = 2;
const OI6_ANALYSIS_DEADLINE: std::time::Duration = std::time::Duration::from_secs(8);

lazy_static::lazy_static! {
    static ref OI6_ANALYSIS_PERMITS: std::sync::Arc<tokio::sync::Semaphore> =
        std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_OI6_ANALYSIS_INFLIGHT));
}

fn try_acquire_permit() -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
    match OI6_ANALYSIS_PERMITS.clone().try_acquire_owned() {
        Ok(permit) => Ok(permit),
        Err(tokio::sync::TryAcquireError::NoPermits) => Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "oi6_analysis_capacity_exhausted",
            "bounded deterministic investigation capacity is exhausted; the request is rejected rather than queued without bound",
        )),
        Err(tokio::sync::TryAcquireError::Closed) => Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "oi6_analysis_admission_unavailable",
            "deterministic investigation admission control is unavailable",
        )),
    }
}

fn operator_allowed(extensions: &Extensions) -> bool {
    extensions
        .get::<Role>()
        .is_some_and(|role| *role >= Role::Operator)
}

#[derive(Debug, Deserialize)]
pub struct InvestigationQueryParams {
    pub investigation_id: Option<String>,
    pub episode_id: Option<String>,
    pub limit: Option<u32>,
}

async fn authorize_episode_subject(
    state: &AppState,
    target: &crate::config::TargetConfig,
    episode_id: &str,
) -> Result<crate::telemetry::CanonicalOperationalSubject, ApiError> {
    let rows = state
        .store
        .read_detections_filtered(
            4,
            Some(episode_id.to_string()),
            None,
            None,
            Some("interface_operational_episode".into()),
        )
        .await
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "oi4_episode_query_failed",
                "failed to query exact OI-4 episode",
            )
        })?;
    let row = rows
        .iter()
        .find(|row| row.id == episode_id)
        .ok_or_else(|| {
            api_error(
                StatusCode::NOT_FOUND,
                "oi4_episode_unavailable",
                "exact OI-4 operational episode is unavailable",
            )
        })?;
    let episode: crate::event_time_correlation::OperationalEpisode =
        serde_json::from_str(&row.features_json).map_err(|_| {
            api_error(
                StatusCode::CONFLICT,
                "oi4_episode_malformed",
                "persisted OI-4 episode is malformed; investigation fails closed",
            )
        })?;
    let subject = crate::telemetry::CanonicalOperationalSubject::parse(&episode.canonical_subject)
        .map_err(|_| {
            api_error(
                StatusCode::CONFLICT,
                "oi4_episode_subject_malformed",
                "persisted OI-4 canonical subject is malformed; investigation fails closed",
            )
        })?;
    let canonical = crate::enrichment::native_routing::canonical_device_id(target);
    if subject.device_identity != canonical {
        return Err(api_error(
            StatusCode::NOT_FOUND,
            "oi4_episode_unavailable_for_device",
            "exact OI-4 episode does not belong to this canonical device",
        ));
    }
    if !super::temporal_reconciliation::operational_scope_currently_authorized(
        state, target, &subject,
    )
    .await?
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "operational_scope_not_authorized",
            "current operational authority does not authorize this episode scope",
        ));
    }
    Ok(subject)
}

pub async fn create(
    State(state): State<AppState>,
    extensions: Extensions,
    Path(address): Path<String>,
    Json(request): Json<crate::deterministic_failure_investigation::FailureInvestigationRequest>,
) -> Result<Json<Value>, ApiError> {
    if !operator_allowed(&extensions) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "operator_role_required",
            "deterministic failure investigation creation requires operator authorization",
        ));
    }
    let target = lookup_target(&state, &address)?;
    if !native_cli_scope_allows(&extensions, &target) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "routing_scope_violation",
            "routing scope does not authorize deterministic failure investigation for this canonical device",
        ));
    }
    crate::deterministic_failure_investigation::validate_request(&request).map_err(|err| {
        api_error(
            StatusCode::BAD_REQUEST,
            "invalid_investigation_request",
            &format!("{err:#}"),
        )
    })?;
    let permit = try_acquire_permit()?;
    authorize_episode_subject(&state, &target, &request.episode_id).await?;
    let sqlite = state.registry.sqlite_store();
    let analysis = crate::deterministic_failure_investigation::build_and_persist_investigation(
        &state.store,
        sqlite.as_deref(),
        &target,
        &request,
    );
    let result = match tokio::time::timeout(OI6_ANALYSIS_DEADLINE, analysis).await {
        Ok(Ok(result)) => result,
        Ok(Err(err)) => {
            let text = format!("{err:#}");
            let (status, code) = if text.contains("oi4_episode_unavailable")
                || text.contains("different_canonical_device")
                || text.contains("management_address_mismatch")
            {
                (StatusCode::NOT_FOUND, "oi4_episode_unavailable_for_device")
            } else if text.contains("malformed") || text.contains("identity_mismatch") {
                (StatusCode::CONFLICT, "oi6_input_evidence_malformed")
            } else {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "oi6_investigation_failed",
                )
            };
            return Err(api_error(status, code, &text));
        }
        Err(_) => {
            return Err(api_error(
                StatusCode::GATEWAY_TIMEOUT,
                "oi6_analysis_deadline_exceeded",
                "deterministic investigation exceeded its bounded analysis deadline; retry is safe because stable publication is idempotent",
            ));
        }
    };
    drop(permit);
    Ok(Json(json!({
        "schema_version": crate::deterministic_failure_investigation::OI6_INVESTIGATION_SCHEMA,
        "persisted": true,
        "persistence_rule_id": crate::deterministic_failure_investigation::OI6_INVESTIGATION_RULE_ID,
        "investigation": result,
    })))
}

pub async fn query(
    State(state): State<AppState>,
    extensions: Extensions,
    Path(address): Path<String>,
    Query(params): Query<InvestigationQueryParams>,
) -> Result<Json<Value>, ApiError> {
    let target = lookup_target(&state, &address)?;
    if !native_cli_scope_allows(&extensions, &target) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "routing_scope_violation",
            "routing scope does not authorize deterministic failure investigation evidence for this canonical device",
        ));
    }
    let canonical = crate::enrichment::native_routing::canonical_device_id(&target);
    let limit = params.limit.unwrap_or(20).clamp(1, 100);
    let rows = if params.investigation_id.is_some() {
        state
            .store
            .read_detections_filtered(
                limit.saturating_mul(4).min(400),
                params.investigation_id.clone(),
                None,
                None,
                Some(crate::deterministic_failure_investigation::OI6_INVESTIGATION_RULE_ID.into()),
            )
            .await
    } else {
        state
            .store
            .read_detection_rule_for_device_identity(
                crate::deterministic_failure_investigation::OI6_INVESTIGATION_RULE_ID.into(),
                canonical.clone(),
                limit.saturating_mul(4).min(400),
            )
            .await
    }
    .map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "oi6_investigation_query_failed",
            "failed to query persisted deterministic investigation evidence",
        )
    })?;
    let mut results = Vec::new();
    let mut response_bytes = 256usize;
    let mut response_truncated = false;
    for row in rows {
        let Ok(result) = serde_json::from_str::<Value>(&row.features_json) else {
            continue;
        };
        if result.get("device_identity").and_then(|v| v.as_str()) != Some(canonical.as_str()) {
            continue;
        }
        if params
            .episode_id
            .as_deref()
            .is_some_and(|id| Some(id) != result.get("episode_id").and_then(|v| v.as_str()))
        {
            continue;
        }
        let Some(subject_text) = result.get("canonical_subject").and_then(|v| v.as_str()) else {
            continue;
        };
        let Ok(subject) = crate::telemetry::CanonicalOperationalSubject::parse(subject_text) else {
            continue;
        };
        if !super::temporal_reconciliation::operational_scope_currently_authorized(
            &state, &target, &subject,
        )
        .await?
        {
            continue;
        }
        let value = json!({
            "investigation": result,
            "detection_id": row.id,
            "published_at_ns": row.fired_at_ns.to_string(),
        });
        let bytes = serde_json::to_vec(&value)
            .map(|v| v.len())
            .unwrap_or(MAX_OI6_RESPONSE_BYTES);
        if response_bytes.saturating_add(bytes) > MAX_OI6_RESPONSE_BYTES {
            response_truncated = true;
            break;
        }
        response_bytes = response_bytes.saturating_add(bytes);
        results.push(value);
        if results.len() >= limit as usize {
            break;
        }
    }
    Ok(Json(json!({
        "device": canonical,
        "schema_version": crate::deterministic_failure_investigation::OI6_INVESTIGATION_SCHEMA,
        "evidence_boundary": crate::deterministic_failure_investigation::OI6_EVIDENCE_BOUNDARY,
        "results": results,
        "response_truncated": response_truncated,
        "response_byte_ceiling": MAX_OI6_RESPONSE_BYTES
    })))
}
