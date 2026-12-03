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

#[derive(Debug, Deserialize)]
pub struct ReconciliationQueryParams {
    pub episode_id: Option<String>,
    pub reconciliation_id: Option<String>,
    pub limit: Option<u32>,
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
    let rows = state
        .store
        .read_detections_filtered(
            limit.saturating_mul(4).min(400),
            params.reconciliation_id.clone(),
            None,
            None,
            Some(crate::temporal_reconciliation_service::OI5_RECONCILIATION_RULE_ID.into()),
        )
        .await
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "reconciliation_query_failed",
                "failed to query persisted reconciliation evidence",
            )
        })?;
    let mut results = Vec::new();
    let mut response_bytes = 256usize;
    let mut response_truncated = false;
    for row in rows {
        let Ok(result) = serde_json::from_str::<
            crate::temporal_topology_reconciliation::TemporalReconciliationResult,
        >(&row.features_json) else {
            continue;
        };
        if result.dependency.canonical_device != canonical {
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
        let value = json!({
            "reconciliation_id": result.reconciliation_id,
            "reconciliation_subject_id": result.reconciliation_subject_id,
            "episode_id": result.episode_id,
            "canonical_subject": result.canonical_subject,
            "interface_name": result.interface_name,
            "status": state_row.as_ref().map(|s| s.status.as_str()).unwrap_or("persisted_result_state_unavailable"),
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
    if params.reconciliation_id.is_none() {
        let pending_items = state
            .store
            .list_enabled_config_items_bounded(
                crate::temporal_reconciliation_service::OI5_PENDING_CONFIG_CLASS,
                limit.saturating_mul(2).min(200),
            )
            .await
            .unwrap_or_default();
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
            if subject.device_identity != canonical {
                continue;
            }
            pending.push(json!({
                "episode_id": state_row.episode_id,
                "status": state_row.status,
                "deadline_at_ns": state_row.deadline_at_ns,
                "before_snapshot_id": state_row.before_snapshot_id,
                "after_snapshot_id": state_row.after_snapshot_id,
                "missing_prerequisites": state_row.missing_prerequisites,
                "last_error": state_row.last_error,
            }));
            if pending.len() >= limit as usize {
                break;
            }
        }
    }
    Ok(Json(json!({
        "device": canonical,
        "evidence_boundary": crate::temporal_topology_reconciliation::TEMPORAL_RECONCILIATION_EVIDENCE_BOUNDARY,
        "results": results,
        "pending": pending,
        "response_truncated": response_truncated,
        "response_byte_ceiling": MAX_OI5_RESPONSE_BYTES,
    })))
}
