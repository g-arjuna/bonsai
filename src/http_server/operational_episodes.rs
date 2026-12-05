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

/// List retained operational episodes for one canonical device. Rows are
/// pre-filtered in storage by canonical device identity. Exact episode ids are
/// stable DetectionEvent identities and use exact identity lookup rather than
/// serialized-content matching. Every candidate is decoded, exact-match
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
    let management_address = crate::registry::strip_port(target.primary_ip()).to_string();
    let limit = params.limit.unwrap_or(50).clamp(1, 100);
    let exact_identity_query = params.episode_id.is_some();
    let scan_limit = MAX_EPISODE_ROWS_SCANNED + 1;
    let mut rows = if let Some(episode_id) = params.episode_id.as_deref() {
        state
            .store
            .read_detections_filtered(
                4,
                Some(episode_id.to_string()),
                None,
                None,
                Some("interface_operational_episode".into()),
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

    let (topology_linkages, topology_scan_truncated) = state
        .store
        .interface_adjacency_linkages_for_device(management_address.clone(), canonical.clone())
        .await
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "topology_exact_edge_query_failed",
                "failed to evaluate retained topology linkage for episode interfaces",
            )
        })?;

    let mut episodes = Vec::new();
    let mut malformed_rows_excluded = 0usize;
    let mut unauthorized_or_foreign_rows_excluded = 0usize;
    let mut result_limit_reached = false;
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
        if row.id != episode.episode_id
            || subject.device_identity != canonical
            || episode.device_address != management_address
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
        if episodes.len() >= limit as usize {
            result_limit_reached = true;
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
        super::make_json_timestamps_lossless(&mut value);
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
        let linkage = topology_linkages
            .get(&(episode.interface_name.clone(), subject.scope.clone()))
            .or_else(|| topology_linkages.get(&(episode.interface_name.clone(), String::new())))
            .cloned()
            .unwrap_or_else(|| crate::graph::InterfaceAdjacencyLinkage {
                scan_truncated: topology_scan_truncated,
                ..Default::default()
            });
        let exact_qualified = linkage.canonical_edge_count > 0 && !linkage.scan_truncated;
        value["exact_topology_link_available"] = json!(exact_qualified);
        value["exact_topology_edge_count"] = json!(if exact_qualified {
            linkage.canonical_edge_count
        } else {
            0
        });
        value["topology_linkage_qualification"] = json!(linkage.qualification());
        value["topology_evidence_boundary"] = json!(
            "qualified exact device/interface adjacency presence in retained topology only; no forwarding path, installed forwarding or reachability is inferred"
        );
        value["retained_detection_id"] = json!(row.id);
        value["retained_at_ns"] = json!(row.fired_at_ns.to_string());
        episodes.push(value);
    }

    let scan_complete = exact_identity_query || !scan_exhausted;
    let mut body = json!({
        "device": canonical,
        "schema_version": "operational-interface-episodes-v1",
        "evidence_boundary": "retained operational episode evidence is temporal operational evidence, not causal root cause, installed forwarding or measured reachability proof",
        "episodes": episodes,
        "scan_complete": scan_complete,
        "scan_limit": MAX_EPISODE_ROWS_SCANNED,
        "exact_identity_lookup": exact_identity_query,
        "result_limit": limit,
        "result_limit_reached": result_limit_reached,
        "response_truncated": false,
        "response_byte_ceiling": MAX_EPISODE_RESPONSE_BYTES,
        "topology_scan_truncated": topology_scan_truncated,
        "malformed_rows_excluded": malformed_rows_excluded,
        "unauthorized_or_foreign_rows_excluded": unauthorized_or_foreign_rows_excluded,
        "empty_result_semantics": if scan_complete {
            "no_retained_episode_exactly_matching_authorized_filters"
        } else {
            "bounded_scan_incomplete_empty_response_does_not_establish_absence"
        }
    });
    while serde_json::to_vec(&body)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX)
        > MAX_EPISODE_RESPONSE_BYTES
    {
        let Some(items) = body
            .get_mut("episodes")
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
