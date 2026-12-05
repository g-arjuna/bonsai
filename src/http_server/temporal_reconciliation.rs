//! Minimal authenticated OI-5 reconciliation query surface.

use super::{
    AppState,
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
const MAX_OI5_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_OI5_ROWS_SCANNED: u32 = 256;

#[derive(Debug, Deserialize)]
pub struct ReconciliationQueryParams {
    pub episode_id: Option<String>,
    pub reconciliation_id: Option<String>,
    pub limit: Option<u32>,
}

pub(crate) async fn operational_scope_currently_authorized(
    state: &AppState,
    target: &crate::config::TargetConfig,
    subject: &crate::telemetry::CanonicalOperationalSubject,
) -> Result<bool, ApiError> {
    let canonical = crate::enrichment::native_routing::canonical_device_id(target);
    if subject.device_identity != canonical {
        return Ok(false);
    }
    let Some(store) = state.registry.sqlite_store() else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authority_store_unavailable",
            "current authority bindings are unavailable; OI-5 evidence is fail-closed",
        ));
    };
    let bindings = store
        .list_exporter_bindings(
            Some(&subject.scope),
            Some(crate::collector_auth::COLLECTOR_PROTOCOL),
            false,
        )
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "authority_binding_query_failed",
                "current authority binding lookup failed",
            )
        })?;
    Ok(bindings.iter().any(|binding| {
        binding.device_id == canonical
            && target
                .collector_id
                .as_deref()
                .is_some_and(|collector| collector == binding.exporter_id)
    }))
}

pub async fn query(
    State(state): State<AppState>,
    extensions: Extensions,
    Path(address): Path<String>,
    Query(params): Query<ReconciliationQueryParams>,
) -> Result<Json<Value>, ApiError> {
    let target = lookup_target(&state, &address)?;
    if !native_cli_scope_allows(&extensions, &target) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "routing_scope_violation",
            "routing scope does not authorize OI-5 reconciliation evidence for this canonical device",
        ));
    }
    let canonical = crate::enrichment::native_routing::canonical_device_id(&target);
    let limit = params.limit.unwrap_or(20).clamp(1, 100);
    // Pre-filter in storage wherever possible: an exact reconciliation id is
    // an identity lookup, otherwise the exact canonical device identity is
    // applied before ORDER BY/LIMIT so foreign devices cannot crowd out an
    // authorized device's evidence. OI-5 rows are keyed by encoded canonical
    // subject, never by the management address path parameter.
    let scan_limit = MAX_OI5_ROWS_SCANNED + 1;
    let mut rows = if params.reconciliation_id.is_some() {
        state
            .store
            .read_detections_filtered(
                4,
                params.reconciliation_id.clone(),
                None,
                None,
                Some(crate::temporal_reconciliation_service::OI5_RECONCILIATION_RULE_ID.into()),
            )
            .await
    } else if let Some(episode_id) = params.episode_id.as_deref() {
        let episode_needle = format!(
            "\"episode_id\":{}",
            serde_json::to_string(episode_id).map_err(|_| {
                api_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_reconciliation_query",
                    "episode identity cannot be encoded as a JSON string",
                )
            })?
        );
        state
            .store
            .read_detection_rule_for_device_identity_containing(
                crate::temporal_reconciliation_service::OI5_RECONCILIATION_RULE_ID.into(),
                canonical.clone(),
                episode_needle,
                scan_limit,
            )
            .await
    } else {
        state
            .store
            .read_detection_rule_for_device_identity(
                crate::temporal_reconciliation_service::OI5_RECONCILIATION_RULE_ID.into(),
                canonical.clone(),
                scan_limit,
            )
            .await
    }
    .map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "reconciliation_query_failed",
            "failed to query persisted reconciliation evidence",
        )
    })?;
    let scan_exhausted =
        params.reconciliation_id.is_none() && rows.len() > MAX_OI5_ROWS_SCANNED as usize;
    if scan_exhausted {
        rows.truncate(MAX_OI5_ROWS_SCANNED as usize);
    }
    let scan_complete = params.reconciliation_id.is_some() || !scan_exhausted;
    let mut results = Vec::new();
    let mut response_bytes = 256usize;
    let mut response_truncated = false;
    let mut result_limit_reached = false;
    for row in rows {
        let Ok(result) = serde_json::from_str::<
            crate::temporal_topology_reconciliation::TemporalReconciliationResult,
        >(&row.features_json) else {
            continue;
        };
        if result.dependency.canonical_device != canonical
            || row.id != result.reconciliation_id
            || params
                .reconciliation_id
                .as_deref()
                .is_some_and(|id| id != result.reconciliation_id)
        {
            continue;
        }
        let Ok(result_subject) =
            crate::telemetry::CanonicalOperationalSubject::parse(&result.canonical_subject)
        else {
            continue;
        };
        if !operational_scope_currently_authorized(&state, &target, &result_subject).await? {
            continue;
        }
        if params
            .episode_id
            .as_deref()
            .is_some_and(|id| id != result.episode_id)
        {
            continue;
        }
        let state_row = crate::temporal_reconciliation_service::read_reconciliation_state(
            &state.store,
            &result.episode_id,
        )
        .await
        .ok()
        .flatten();
        if results.len() >= limit as usize {
            result_limit_reached = true;
            continue;
        }
        let result_status = state_row
            .as_ref()
            .map(|s| {
                if s.reconciliation_id.as_deref() == Some(result.reconciliation_id.as_str()) {
                    s.status.as_str()
                } else {
                    "historical_revision_not_latest_episode_state"
                }
            })
            .unwrap_or("persisted_result_state_unavailable");
        let mut value = json!({
            "detection_id": row.id,
            "published_at_ns": row.fired_at_ns.to_string(),
            "reconciliation_id": result.reconciliation_id,
            "episode_evidence_revision": result.episode_evidence_revision,
            "reconciliation_subject_id": result.reconciliation_subject_id,
            "episode_id": result.episode_id,
            "canonical_subject": result.canonical_subject,
            "interface_name": result.interface_name,
            "status": result_status,
            "causal_qualification": result.causal_qualification,
            "evidence_boundary": result.evidence_boundary,
            "temporal_relationship": result.temporal_relationship,
            "time_qualification": result.time_qualification,
            "dependency": result.dependency,
            "adjacency_transition_qualification": result.adjacency_transition_qualification,
            "topology_dependency_mapping": result.topology_dependency_mapping,
            "topology_comparison": result.topology_comparison,
            "logical_path_comparison": result.logical_path_comparison,
            "bmp_control_qualification": result.bmp_control_qualification,
            "evidence_chain": result.evidence_chain,
            "missing_prerequisites": result.missing_prerequisites,
            "coverage_limitations": result.coverage_limitations,
            "contradictory_evidence": result.contradictory_evidence,
        });
        super::make_json_timestamps_lossless(&mut value);
        let value_bytes = serde_json::to_vec(&value)
            .map(|v| v.len())
            .unwrap_or(MAX_OI5_RESPONSE_BYTES);
        if response_bytes.saturating_add(value_bytes) > MAX_OI5_RESPONSE_BYTES {
            response_truncated = true;
            break;
        }
        response_bytes = response_bytes.saturating_add(value_bytes);
        results.push(value);
        if results.len() >= limit as usize {
            break;
        }
    }
    // Include pending episodes that do not yet have a result so operators can
    // distinguish awaiting-after-capture/missing-history from absence of work.
    let mut pending = Vec::new();
    let mut pending_scan_bounded = false;
    if params.reconciliation_id.is_none() {
        let pending_items = if let Some(episode_id) = params.episode_id.as_deref() {
            state
                .store
                .get_config_item(
                    &crate::temporal_reconciliation_service::reconciliation_state_id(episode_id),
                )
                .await
                .map_err(|_| {
                    api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "pending_state_query_failed",
                        "failed to query exact pending reconciliation state",
                    )
                })?
                .into_iter()
                .filter(|item| item.enabled)
                .collect::<Vec<_>>()
        } else {
            state
                .store
                .list_enabled_config_items_containing_bounded(
                    crate::temporal_reconciliation_service::OI5_PENDING_CONFIG_CLASS,
                    &canonical,
                    512,
                )
                .await
                .map_err(|_| {
                    api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "pending_state_query_failed",
                        "failed to query pending reconciliation state",
                    )
                })?
        };
        pending_scan_bounded = pending_items.len() >= 512;
        for item in pending_items {
            let Ok(state_row) = serde_json::from_str::<
                crate::temporal_reconciliation_service::Oi5ReconciliationState,
            >(&item.content_json) else {
                continue;
            };
            if params
                .episode_id
                .as_deref()
                .is_some_and(|id| id != state_row.episode_id)
            {
                continue;
            }
            let Ok(subject) =
                crate::telemetry::CanonicalOperationalSubject::parse(&state_row.canonical_subject)
            else {
                continue;
            };
            if subject.device_identity != canonical
                || !operational_scope_currently_authorized(&state, &target, &subject).await?
            {
                continue;
            }
            let mut value = json!({
                "episode_id": state_row.episode_id,
                "status": state_row.status,
                "deadline_at_ns": state_row.deadline_at_ns,
                "before_snapshot_id": state_row.before_snapshot_id,
                "after_snapshot_id": state_row.after_snapshot_id,
                "missing_prerequisites": state_row.missing_prerequisites,
                "last_error": state_row.last_error,
            });
            super::make_json_timestamps_lossless(&mut value);
            let value_bytes = serde_json::to_vec(&value)
                .map(|v| v.len())
                .unwrap_or(MAX_OI5_RESPONSE_BYTES);
            if response_bytes.saturating_add(value_bytes) > MAX_OI5_RESPONSE_BYTES {
                response_truncated = true;
                break;
            }
            response_bytes = response_bytes.saturating_add(value_bytes);
            pending.push(value);
            if pending.len() >= limit as usize {
                break;
            }
        }
    }
    Ok(Json(json!({
        "device": canonical,
        "evidence_boundary": crate::temporal_topology_reconciliation::TEMPORAL_RECONCILIATION_EVIDENCE_BOUNDARY,
        "revision_semantics": "finalized_snapshot_pair_results_immutable_pending_prerequisite_retries_bounded_terminal_evidence_revision_not_automatic",
        "results": results,
        "pending": pending,
        "scan_complete": scan_complete,
        "scan_limit": MAX_OI5_ROWS_SCANNED,
        "scan_incomplete": !scan_complete,
        "result_limit": limit,
        "result_limit_reached": result_limit_reached,
        "response_truncated": response_truncated,
        "response_byte_ceiling": MAX_OI5_RESPONSE_BYTES,
        "pending_scan_bounded": pending_scan_bounded,
        "empty_result_semantics": if scan_complete {
            "no_finalized_retained_reconciliation_exactly_matching_authorized_filters"
        } else {
            "bounded_scan_incomplete_empty_response_does_not_establish_absence"
        },
        "bounded_query_limitation": if pending_scan_bounded {
            "pending-state scan reached its storage bound before every authorized-scope filter could be applied; this is not proof of a complete empty population"
        } else {
            ""
        },
    })))
}
