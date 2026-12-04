//! Authenticated OI-6 deterministic failure investigation API.

use super::{
    AppState,
    auth::{OriginalRoutingAccessScope, Role, RoutingAccessScope},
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

/// OI-6 has an explicit network-instance (`vrf` name) input. API-key
/// `vrf_rd` ownership is a route-distinguisher constraint and tenant ownership
/// is audit-only compatibility metadata; neither is safely relatable to that
/// network-instance name. Restricted keys therefore fail closed unless they
/// are speaker-only. The original grant is inspected as well as the effective
/// grant because audit-only mode deliberately strips unsupported tenant/VRF
/// axes rather than making them authoritative.
pub(crate) fn oi6_routing_scope_allows(
    extensions: &Extensions,
    target: &crate::config::TargetConfig,
) -> bool {
    if !native_cli_scope_allows(extensions, target) {
        return false;
    }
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
) -> Result<
    (
        crate::telemetry::CanonicalOperationalSubject,
        crate::deterministic_failure_investigation::AuthorizedEpisodeBinding,
    ),
    ApiError,
> {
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
    let binding = crate::deterministic_failure_investigation::AuthorizedEpisodeBinding::new(
        episode_id,
        &episode.canonical_subject,
        &row.features_json,
    );
    Ok((subject, binding))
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
    if !oi6_routing_scope_allows(&extensions, &target) {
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
    // The owned permit moves into the worker. If the API deadline expires,
    // the detached worker remains counted until completion; timeout therefore
    // cannot become an unbounded detached-work generator.
    let permit = try_acquire_permit()?;
    let work_state = state.clone();
    let work_target = target.clone();
    let work_address = address.clone();
    let work_request = request.clone();
    let worker = tokio::spawn(async move {
        let _permit = permit;
        let (subject, binding) =
            authorize_episode_subject(&work_state, &work_target, &work_request.episode_id).await?;
        let sqlite = work_state.registry.sqlite_store();
        let result = crate::deterministic_failure_investigation::build_and_persist_investigation(
            &work_state.store,
            sqlite.as_deref(),
            &work_target,
            &work_request,
            &binding,
        )
        .await
        .map_err(|err| {
            let text = format!("{err:#}");
            let (status, code) = if text.contains("oi4_episode_unavailable")
                || text.contains("different_canonical_device")
                || text.contains("management_address_mismatch")
            {
                (StatusCode::NOT_FOUND, "oi4_episode_unavailable_for_device")
            } else if text.contains("authorized_episode")
                || text.contains("malformed")
                || text.contains("identity_mismatch")
            {
                (StatusCode::CONFLICT, "oi6_input_evidence_malformed")
            } else if text.contains("population bound exceeded")
                || text.contains("population_bound_exceeded")
            {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "oi6_investigation_population_bound_exceeded",
                )
            } else {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "oi6_investigation_failed",
                )
            };
            api_error(status, code, &text)
        })?;
        // Creation authority is a point-in-time transport authorization, not
        // proof of historical acquisition authority. Revalidate it before
        // disclosing the newly built evidence so revocation/reassignment during
        // analysis cannot be exposed in this creation response.
        let current_target = lookup_target(&work_state, &work_address)?;
        if crate::enrichment::native_routing::canonical_device_id(&current_target)
            != crate::enrichment::native_routing::canonical_device_id(&work_target)
        {
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "operational_scope_not_authorized",
                "inventory target identity changed during analysis; investigation evidence is withheld from this response",
            ));
        }
        if !super::temporal_reconciliation::operational_scope_currently_authorized(
            &work_state,
            &current_target,
            &subject,
        )
        .await?
        {
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "operational_scope_not_authorized",
                "operational authority changed during analysis; investigation evidence is withheld from this response",
            ));
        }
        Ok::<_, ApiError>(result)
    });
    let result = match tokio::time::timeout(OI6_ANALYSIS_DEADLINE, worker).await {
        Ok(Ok(Ok(result))) => result,
        Ok(Ok(Err(err))) => return Err(err),
        Ok(Err(_)) => {
            return Err(api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "oi6_analysis_worker_failed",
                "deterministic investigation worker terminated unexpectedly",
            ));
        }
        Err(_) => {
            return Err(api_error(
                StatusCode::GATEWAY_TIMEOUT,
                "oi6_analysis_deadline_exceeded",
                "deterministic investigation exceeded its bounded analysis deadline; in-flight work remains admission-counted and retry is safe because stable publication is idempotent",
            ));
        }
    };
    let investigation_id = result
        .get("investigation_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let mut body = json!({
        "schema_version": crate::deterministic_failure_investigation::OI6_INVESTIGATION_SCHEMA,
        "persisted": true,
        "persistence_rule_id": crate::deterministic_failure_investigation::OI6_INVESTIGATION_RULE_ID,
        "response_truncated": false,
        "response_byte_ceiling": MAX_OI6_RESPONSE_BYTES,
        "investigation": result,
    });
    if serde_json::to_vec(&body)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX)
        > MAX_OI6_RESPONSE_BYTES
    {
        body = json!({
            "schema_version": crate::deterministic_failure_investigation::OI6_INVESTIGATION_SCHEMA,
            "persisted": true,
            "persistence_rule_id": crate::deterministic_failure_investigation::OI6_INVESTIGATION_RULE_ID,
            "response_truncated": true,
            "response_truncation": "investigation_document_omitted_to_enforce_complete_serialized_response_byte_ceiling",
            "response_byte_ceiling": MAX_OI6_RESPONSE_BYTES,
            "investigation_id": investigation_id,
        });
    }
    Ok(Json(body))
}

pub async fn query(
    State(state): State<AppState>,
    extensions: Extensions,
    Path(address): Path<String>,
    Query(params): Query<InvestigationQueryParams>,
) -> Result<Json<Value>, ApiError> {
    let target = lookup_target(&state, &address)?;
    if !oi6_routing_scope_allows(&extensions, &target) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "routing_scope_violation",
            "routing scope does not authorize deterministic failure investigation evidence for this canonical device",
        ));
    }
    let canonical = crate::enrichment::native_routing::canonical_device_id(&target);
    let limit = params.limit.unwrap_or(20).clamp(1, 100);
    let exact_identity_query = params.investigation_id.is_some();
    // Exact ids are storage-prefiltered. Device scans use the persistence
    // population ceiling plus one as a completeness probe; when that probe is
    // hit, an empty answer is explicitly scan-incomplete rather than proof of
    // absence. Newer rows therefore cannot crowd out a requested episode inside
    // the supported population bound.
    let scan_limit =
        crate::deterministic_failure_investigation::MAX_PERSISTED_INVESTIGATIONS_PER_DEVICE + 1;
    let mut rows = if exact_identity_query {
        state
            .store
            .read_detections_filtered(
                4,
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
                scan_limit,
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
    let scan_exhausted = !exact_identity_query && rows.len() >= scan_limit as usize;
    if scan_exhausted {
        rows.truncate(scan_limit as usize - 1);
    }
    let mut results = Vec::new();
    let response_truncated = false;
    for row in rows {
        let Some((mut result, subject)) =
            crate::deterministic_failure_investigation::decode_investigation_row_for_device(
                &row.features_json,
                &canonical,
                params.episode_id.as_deref(),
                &row.id,
                params.investigation_id.as_deref(),
            )
        else {
            continue;
        };
        if !super::temporal_reconciliation::operational_scope_currently_authorized(
            &state, &target, &subject,
        )
        .await?
        {
            continue;
        }
        super::make_json_timestamps_lossless(&mut result);
        results.push(json!({
            "investigation": result,
            "detection_id": row.id,
            "published_at_ns": row.fired_at_ns.to_string(),
        }));
        if results.len() >= limit as usize {
            break;
        }
    }
    let scan_complete = !scan_exhausted;
    let mut body = json!({
        "device": canonical,
        "schema_version": crate::deterministic_failure_investigation::OI6_INVESTIGATION_SCHEMA,
        "evidence_boundary": crate::deterministic_failure_investigation::OI6_EVIDENCE_BOUNDARY,
        "results": results,
        "response_truncated": response_truncated,
        "response_byte_ceiling": MAX_OI6_RESPONSE_BYTES,
        "scan_complete": scan_complete,
        "scan_incomplete": !scan_complete,
        "scan_limit": crate::deterministic_failure_investigation::MAX_PERSISTED_INVESTIGATIONS_PER_DEVICE,
        "exact_identity_lookup": exact_identity_query,
        "empty_result_semantics": if scan_complete {
            "no_retained_investigation_exactly_matching_authorized_filters"
        } else {
            "bounded_scan_incomplete_empty_response_does_not_establish_absence"
        }
    });
    while serde_json::to_vec(&body)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX)
        > MAX_OI6_RESPONSE_BYTES
    {
        let Some(items) = body
            .get_mut("results")
            .and_then(serde_json::Value::as_array_mut)
        else {
            break;
        };
        if items.pop().is_none() {
            break;
        }
        body["response_truncated"] = json!(true);
    }
    Ok(Json(body))
}
