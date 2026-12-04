//! Authenticated operational interface episode query surface for the operator
//! investigation workbench. This is a typed presentation of retained OI-4
//! evidence; it does not create a competing correlation authority.

use super::{
    AppState,
    failure_investigation::oi6_routing_scope_allows,
    igp::{api_error, lookup_target},
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{Extensions, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};

type ApiError = (StatusCode, Json<Value>);
const MAX_EPISODE_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_EPISODE_ROWS_SCANNED: u32 = 256;

#[derive(Debug, Deserialize)]
pub struct EpisodeQueryParams {
    pub episode_id: Option<String>,
    pub interface_name: Option<String>,
    pub limit: Option<u32>,
}

fn episode_id_needle(episode_id: &str) -> Result<String, ApiError> {
    let encoded = serde_json::to_string(episode_id).map_err(|_| {
        api_error(
            StatusCode::BAD_REQUEST,
            "invalid_episode_query",
            "episode identity cannot be encoded as a JSON string",
        )
    })?;
    Ok(format!("\"episode_id\":{encoded}"))
}

/// List retained operational episodes for one canonical device. Rows are
/// pre-filtered in storage by canonical device identity and, for exact lookup,
/// the serialized episode key. Every candidate is then decoded, exact-match
/// validated and reauthorized against current operational authority before it
/// is disclosed. Malformed or foreign rows remain fail-closed and are counted
/// only as sanitized exclusions.
pub async fn query(
    State(state): State<AppState>,
    extensions: Extensions,
    Path(address): Path<String>,
    Query(params): Query<EpisodeQueryParams>,
) -> Result<Json<Value>, ApiError> {
    let target = lookup_target(&state, &address)?;
    if !oi6_routing_scope_allows(&extensions, &target) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "routing_scope_violation",
            "routing scope does not authorize operational episode evidence for this canonical device",
        ));
    }
    let canonical = crate::enrichment::native_routing::canonical_device_id(&target);
    let limit = params.limit.unwrap_or(50).clamp(1, 100);
    let exact_identity_query = params.episode_id.is_some();
    let scan_limit = if exact_identity_query {
        4
    } else {
        MAX_EPISODE_ROWS_SCANNED + 1
    };
    let mut rows = if let Some(episode_id) = params.episode_id.as_deref() {
        state
            .store
            .read_detection_rule_for_device_identity_containing(
                "interface_operational_episode".into(),
                canonical.clone(),
                episode_id_needle(episode_id)?,
                scan_limit,
            )
            .await
    } else {
        state
            .store
            .read_detection_rule_for_device_identity(
                "interface_operational_episode".into(),
                canonical.clone(),
                scan_limit,
            )
            .await
    }
    .map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "operational_episode_query_failed",
            "failed to query retained operational episode evidence",
        )
    })?;
    let scan_exhausted = !exact_identity_query && rows.len() > MAX_EPISODE_ROWS_SCANNED as usize;
    if scan_exhausted {
        rows.truncate(MAX_EPISODE_ROWS_SCANNED as usize);
    }

    let mut episodes = Vec::new();
    let mut malformed_rows_excluded = 0usize;
    let mut unauthorized_or_foreign_rows_excluded = 0usize;
    let mut response_bytes = 256usize;
    let mut response_truncated = scan_exhausted;
    for row in rows {
        let Ok(episode) = serde_json::from_str::<crate::event_time_correlation::OperationalEpisode>(
            &row.features_json,
        ) else {
            malformed_rows_excluded += 1;
            continue;
        };
        let Ok(subject) =
            crate::telemetry::CanonicalOperationalSubject::parse(&episode.canonical_subject)
        else {
            malformed_rows_excluded += 1;
            continue;
        };
        if subject.device_identity != canonical
            || episode.device_address != crate::registry::strip_port(target.primary_ip())
        {
            unauthorized_or_foreign_rows_excluded += 1;
            continue;
        }
        if params
            .episode_id
            .as_deref()
            .is_some_and(|id| id != episode.episode_id)
            || params
                .interface_name
                .as_deref()
                .is_some_and(|name| name != episode.interface_name)
        {
            continue;
        }
        if !super::temporal_reconciliation::operational_scope_currently_authorized(
            &state, &target, &subject,
        )
        .await?
        {
            unauthorized_or_foreign_rows_excluded += 1;
            continue;
        }
        let revision = crate::temporal_topology_reconciliation::episode_evidence_revision(&episode);
        let mut value = serde_json::to_value(&episode).map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "operational_episode_encode_failed",
                "failed to encode retained operational episode evidence",
            )
        })?;
        match revision {
            Ok(revision) => {
                value["episode_evidence_revision"] = json!(revision);
                value["episode_evidence_revision_status"] = json!("current_contract_computable");
            }
            Err(err) => {
                value["episode_evidence_revision"] = Value::Null;
                value["episode_evidence_revision_status"] = json!(err.reason_code);
            }
        }
        let exact_edge_count = state
            .store
            .exact_interface_adjacency_edge_count(
                episode.device_address.clone(),
                episode.interface_name.clone(),
            )
            .await
            .map_err(|_| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "topology_exact_edge_query_failed",
                    "failed to evaluate exact retained topology linkage for the episode interface",
                )
            })?;
        value["exact_topology_link_available"] = json!(exact_edge_count > 0);
        value["exact_topology_edge_count"] = json!(exact_edge_count);
        value["topology_evidence_boundary"] = json!(
            "exact device/interface adjacency presence in retained topology only; no forwarding path, installed forwarding or reachability is inferred"
        );
        value["retained_detection_id"] = json!(row.id);
        value["retained_at_ns"] = json!(row.fired_at_ns.to_string());
        let value_bytes = serde_json::to_vec(&value)
            .map(|bytes| bytes.len())
            .unwrap_or(MAX_EPISODE_RESPONSE_BYTES);
        if response_bytes.saturating_add(value_bytes) > MAX_EPISODE_RESPONSE_BYTES {
            response_truncated = true;
            break;
        }
        response_bytes = response_bytes.saturating_add(value_bytes);
        episodes.push(value);
        if episodes.len() >= limit as usize {
            break;
        }
    }

    let scan_complete = !scan_exhausted;
    Ok(Json(json!({
        "device": canonical,
        "schema_version": "operational-interface-episodes-v1",
        "evidence_boundary": "retained operational episode evidence is temporal operational evidence, not causal root cause, installed forwarding or measured reachability proof",
        "episodes": episodes,
        "scan_complete": scan_complete,
        "scan_limit": MAX_EPISODE_ROWS_SCANNED,
        "response_truncated": response_truncated,
        "response_byte_ceiling": MAX_EPISODE_RESPONSE_BYTES,
        "malformed_rows_excluded": malformed_rows_excluded,
        "unauthorized_or_foreign_rows_excluded": unauthorized_or_foreign_rows_excluded,
        "empty_result_semantics": if scan_complete {
            "no_retained_episode_exactly_matching_authorized_filters"
        } else {
            "bounded_scan_incomplete_empty_response_does_not_establish_absence"
        }
    })))
}
