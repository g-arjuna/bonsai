//! BN-013 OI-5 residual closure: authenticated HTTP integration tests for the
//! temporal topology reconciliation query surface.
//!
//! All data is synthetic; no live devices, no credential material.

use bonsai::config::TargetConfig;
use bonsai::graph::GraphStore;
use bonsai::sqlite_store::SqliteStore;
use bonsai::telemetry::CanonicalOperationalSubject;
use bonsai::telemetry_identity::{
    BindingProvenance, BindingStatus, CanonicalDevice, TrustedBinding,
};
use std::sync::Arc;

const DEVICE_IDENTITY: &str = "inventory:lab:device:frr1";
const FOREIGN_IDENTITY: &str = "inventory:lab:device:frr9";
const SCOPE: &str = "lab";

fn test_target() -> TargetConfig {
    TargetConfig {
        address: "192.0.2.11".into(),
        enabled: true,
        vendor: Some("frr".into()),
        hostname: Some("frr1".into()),
        external_id: Some(DEVICE_IDENTITY.into()),
        collector_id: Some("collector-a".into()),
        ..Default::default()
    }
}

fn foreign_target() -> TargetConfig {
    TargetConfig {
        address: "192.0.2.19".into(),
        enabled: true,
        vendor: Some("frr".into()),
        hostname: Some("frr9".into()),
        external_id: Some(FOREIGN_IDENTITY.into()),
        collector_id: Some("collector-z".into()),
        ..Default::default()
    }
}

async fn http_harness() -> (
    tempfile::TempDir,
    Arc<GraphStore>,
    Arc<bonsai::registry::ApiRegistry>,
    axum::Router,
) {
    let dir = tempfile::tempdir().unwrap();
    let graph_path = dir.path().join("graph.lbug");
    let store = Arc::new(
        GraphStore::open(graph_path.to_str().unwrap(), 256 * 1024 * 1024)
            .expect("open graph store"),
    );
    store
        .auth_store
        .upsert_user(&bonsai::auth_store::AuthUser {
            username: "oi5-operator".into(),
            password_hash: "test-verifier".into(),
            role: "operator".into(),
            enabled: true,
            last_login_ns: 0,
            created_at_ns: 0,
            updated_at_ns: 0,
        })
        .unwrap();
    let state = bonsai::http_server::AppState::new_minimal_with_runtime_dir(
        Arc::clone(&store),
        dir.path().to_str().unwrap(),
    );
    let registry = Arc::clone(&state.registry);
    registry
        .add_device_with_audit(test_target(), "oi5-test", "test_add")
        .expect("register authorized target");
    registry
        .add_device_with_audit(foreign_target(), "oi5-test", "test_add")
        .expect("register foreign target");
    let router = bonsai::http_server::router_from_state(state);
    (dir, store, registry, router)
}

/// Establish the positive operational-scope -> inventory ownership mapping:
/// an active collector binding for the canonical inventory identity in the
/// episode's operational scope, matching the target's collector identity.
fn authorize_scope(sqlite: &SqliteStore, scope: &str, collector: &str, device: &str) -> String {
    sqlite
        .upsert_canonical_device(
            &CanonicalDevice {
                device_id: device.into(),
                address: "192.0.2.11".into(),
                site: Some("lab".into()),
                hostname: Some("frr1".into()),
                created_at_ns: 0,
                updated_at_ns: 0,
                created_by: String::new(),
                updated_by: String::new(),
            },
            "oi5-test",
        )
        .expect("upsert canonical device");
    let binding_id = SqliteStore::new_binding_id();
    sqlite
        .upsert_exporter_binding(
            &TrustedBinding {
                binding_id: binding_id.clone(),
                scope: scope.into(),
                protocol: "collector".into(),
                exporter_id: collector.into(),
                device_id: device.into(),
                match_transport: None,
                match_reported_identity: None,
                match_exporter_claim: None,
                match_observation_domain: None,
                match_ingress_credential: None,
                provenance: BindingProvenance::OperatorProvisioned,
                status: BindingStatus::Active,
                created_at_ns: 0,
                updated_at_ns: 0,
                created_by: String::new(),
                updated_by: String::new(),
            },
            "oi5-test",
        )
        .expect("upsert exporter binding");
    binding_id
}

fn result_json(subject: &str, device: &str, episode: &str, reconciliation: &str) -> String {
    serde_json::json!({
        "schema_version": "oi5-test-fixture",
        "reconciliation_subject_id": format!("subj-{reconciliation}"),
        "reconciliation_id": reconciliation,
        "episode_id": episode,
        "episode_evidence_revision": "rev-1",
        "canonical_subject": subject,
        "device_address": "192.0.2.11",
        "interface_name": "eth1",
        "protocol_scope": {
            "protocol": "ospfv2",
            "network_namespace": "default"
        },
        "temporal_relationship": "ordering_uncertain_clock_domains_not_aligned",
        "time_qualification": "synthetic fixture",
        "dependency": {
            "qualification": "dependency_not_observed",
            "interface_name": "eth1",
            "operational_scope": SCOPE,
            "canonical_device": device,
            "igp_identity_scope": "inventory",
            "network_namespace": "default",
            "local_protocol_identity": null,
            "remote_protocol_identity": null,
            "local_interface_address": null,
            "remote_interface_address": null,
            "remote_identity_kind": null,
            "routing_context": null,
            "protocol_domain": null,
            "link_direction": "unknown",
            "candidate_count": 0,
            "candidate_limit_exceeded": false,
            "conflicting_duplicate_count": 0,
            "mapping_evidence_refs": [],
            "validity_interval_ns": null
        },
        "adjacency_transition_qualification": "dependency_unresolved_no_adjacency_transition_conclusion",
        "topology_dependency_mapping": {
            "qualification": "unresolved",
            "before_edge_id": null,
            "after_edge_id": null,
            "mapping_kind": "none",
            "local_router_identity": null,
            "remote_router_identity": null,
            "local_interface_address": null,
            "remote_interface_address": null,
            "unresolved_reason": null,
            "before_edge_evidence_refs": [],
            "after_edge_evidence_refs": []
        },
        "topology_comparison": {
            "qualification": "not_computed",
            "comparison_semantics": "none",
            "before_topology_content_identity": null,
            "after_topology_content_identity": null,
            "before_topology_evidence_identity": null,
            "after_topology_evidence_identity": null,
            "before_capture_id": "cap-b",
            "after_capture_id": "cap-a",
            "before_observation_completed_at_ns": 0,
            "after_observation_completed_at_ns": 0,
            "edges_only_before": [],
            "edges_only_after": [],
            "metric_changes": [],
            "ambiguous_parallel_edge_keys": [],
            "prefixes_only_before": [],
            "prefixes_only_after": [],
            "prefix_attribute_changes": [],
            "omitted_difference_items": 0,
            "output_byte_limit_reached": false,
            "coverage_limitations": []
        },
        "logical_path_comparison": {
            "qualification": "not_computed",
            "before_calculation_status": "not_requested",
            "after_calculation_status": "not_requested",
            "before_distance_status": "unknown",
            "after_distance_status": "unknown",
            "before_path_enumeration_status": "not_requested",
            "after_path_enumeration_status": "not_requested",
            "before_equal_cost_path_count": null,
            "after_equal_cost_path_count": null,
            "reachability_change": "unknown",
            "shortest_cost_change": "unknown",
            "equal_cost_path_set_change": "unknown",
            "before_costs": [],
            "after_costs": [],
            "before_paths": [],
            "after_paths": [],
            "mapped_edge_in_before_path": false,
            "mapped_edge_in_after_path": false,
            "resource_or_truncation_limitations": [],
            "evidence_boundary": "logical_only",
            "calculation_references": []
        },
        "bmp_control_qualification": "no_control_evidence",
        "evidence_chain": [],
        "missing_prerequisites": [],
        "coverage_limitations": [],
        "contradictory_evidence": [],
        "causal_qualification": "no_temporal_causal_qualification_prerequisites_incomplete",
        "evidence_boundary": "test_fixture",
        "resource_limitations": []
    })
    .to_string()
}

async fn write_result_detection(
    store: &GraphStore,
    scope: &str,
    device: &str,
    episode: &str,
    reconciliation: &str,
    fired_at: i64,
) {
    let subject = CanonicalOperationalSubject::new(scope, device)
        .unwrap()
        .encode();
    let features = result_json(&subject, device, episode, reconciliation);
    serde_json::from_str::<bonsai::temporal_topology_reconciliation::TemporalReconciliationResult>(
        &features,
    )
    .expect("fixture result JSON must deserialize");
    store
        .write_detection_with_identity(
            subject.clone(),
            bonsai::temporal_reconciliation_service::OI5_RECONCILIATION_RULE_ID.into(),
            "info".into(),
            features,
            "[\"gnmi\"]".into(),
            0,
            fired_at,
            String::new(),
            Vec::new(),
            Some(reconciliation.into()),
        )
        .await
        .expect("write OI-5 detection");
}

async fn get_json(router: &axum::Router, token: &str, uri: &str) -> (u16, serde_json::Value) {
    let request = axum::http::Request::builder()
        .method("GET")
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let response = tower::ServiceExt::oneshot(router.clone(), request)
        .await
        .unwrap();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::json!({"raw": "unparsed"}));
    (status, body)
}

#[tokio::test(flavor = "multi_thread")]
async fn authorized_device_discovers_completed_result_and_pending_state() {
    let (_dir, store, registry, router) = http_harness().await;
    let sqlite = registry.sqlite_store().expect("sqlite store");
    authorize_scope(&sqlite, SCOPE, "collector-a", DEVICE_IDENTITY);

    write_result_detection(&store, SCOPE, DEVICE_IDENTITY, "ep-1", "recon-1", 1000).await;
    let state = bonsai::temporal_reconciliation_service::Oi5ReconciliationState {
        schema_version: "oi5-pending-reconciliation-v1".into(),
        state_id: bonsai::temporal_reconciliation_service::reconciliation_state_id("ep-pending"),
        episode_id: "ep-pending".into(),
        episode_evidence_key: "key".into(),
        canonical_subject: CanonicalOperationalSubject::new(SCOPE, DEVICE_IDENTITY)
            .unwrap()
            .encode(),
        interface_name: "eth1".into(),
        status: "awaiting_after_capture".into(),
        created_at_ns: 1,
        updated_at_ns: 1,
        deadline_at_ns: 999999,
        before_snapshot_id: None,
        after_snapshot_id: None,
        reconciliation_id: None,
        missing_prerequisites: vec!["after_capture".into()],
        last_error: None,
        retry_count: 0,
        next_retry_at_ns: 0,
    };
    bonsai::temporal_reconciliation_service::write_reconciliation_state(&store, &state)
        .await
        .expect("write pending state");

    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();
    let (status, body) = get_json(
        &router,
        &token,
        "/api/devices/192.0.2.11/oi5-reconciliation",
    )
    .await;
    assert_eq!(status, 200, "body: {body}");
    let results = body["results"].as_array().expect("results array");
    assert_eq!(
        results.len(),
        1,
        "authorized result must be discoverable: {body}"
    );
    assert_eq!(results[0]["reconciliation_id"], "recon-1");
    let pending = body["pending"].as_array().expect("pending array");
    assert!(
        pending.iter().any(|p| p["episode_id"] == "ep-pending"),
        "pending state must be visible: {body}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn foreign_device_crowding_cannot_hide_authorized_device_evidence() {
    let (_dir, store, registry, router) = http_harness().await;
    let sqlite = registry.sqlite_store().expect("sqlite store");
    authorize_scope(&sqlite, SCOPE, "collector-a", DEVICE_IDENTITY);

    // Foreign detections dominate the global recent population beyond the
    // scan ceiling; exact device-identity pre-filtering must still surface
    // the authorized device's single result.
    for i in 0..120i64 {
        write_result_detection(
            &store,
            SCOPE,
            FOREIGN_IDENTITY,
            &format!("foreign-ep-{i}"),
            &format!("foreign-recon-{i}"),
            2000 + i,
        )
        .await;
    }
    write_result_detection(
        &store,
        SCOPE,
        DEVICE_IDENTITY,
        "ep-auth",
        "recon-auth",
        1000,
    )
    .await;

    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();
    let (status, body) = get_json(
        &router,
        &token,
        "/api/devices/192.0.2.11/oi5-reconciliation",
    )
    .await;
    assert_eq!(status, 200, "body: {body}");
    let results = body["results"].as_array().expect("results array");
    assert_eq!(
        results.len(),
        1,
        "foreign crowding must not hide authorized evidence: {body}"
    );
    assert_eq!(results[0]["reconciliation_id"], "recon-auth");

    // The foreign device's own query must not expose the authorized device's evidence.
    let (fstatus, fbody) = get_json(
        &router,
        &token,
        "/api/devices/192.0.2.19/oi5-reconciliation",
    )
    .await;
    assert_eq!(fstatus, 200, "body: {fbody}");
    let fresults = fbody["results"].as_array().expect("foreign results array");
    assert!(
        !fresults
            .iter()
            .any(|r| r["reconciliation_id"] == "recon-auth"),
        "foreign device query must not expose authorized device evidence: {fbody}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn unregistered_device_and_missing_authority_fail_closed() {
    let (_dir, store, _registry, router) = http_harness().await;
    write_result_detection(
        &store,
        SCOPE,
        DEVICE_IDENTITY,
        "ep-1",
        "recon-unauthorized",
        1000,
    )
    .await;
    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();

    // No collector binding exists: ownership cannot be resolved positively,
    // so the persisted result must not be presented as authorized evidence.
    let (status, body) = get_json(
        &router,
        &token,
        "/api/devices/192.0.2.11/oi5-reconciliation",
    )
    .await;
    assert_eq!(status, 200, "body: {body}");
    let results = body["results"].as_array().expect("results array");
    assert!(
        results.is_empty(),
        "unbound operational scope must fail closed: {body}"
    );

    // Unregistered device address is not found at all.
    let (status, _body) = get_json(
        &router,
        &token,
        "/api/devices/192.0.2.200/oi5-reconciliation",
    )
    .await;
    assert_eq!(status, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn restricted_speaker_tenant_and_vrf_keys_are_scope_enforced() {
    let (_dir, store, registry, router) = http_harness().await;
    let sqlite = registry.sqlite_store().expect("sqlite store");
    authorize_scope(&sqlite, SCOPE, "collector-a", DEVICE_IDENTITY);
    write_result_detection(
        &store,
        SCOPE,
        DEVICE_IDENTITY,
        "ep-scoped",
        "recon-scoped",
        1000,
    )
    .await;

    let (_, wrong_speaker_key) = store
        .auth_store
        .create_api_key(
            "oi5-wrong-speaker",
            "routing:read:speaker=inventory:lab:device:other",
            0,
        )
        .unwrap();
    let (status, _body) = get_json(
        &router,
        &wrong_speaker_key,
        "/api/devices/192.0.2.11/oi5-reconciliation",
    )
    .await;
    assert_eq!(status, 403, "wrong speaker scope must fail closed");

    let (_, speaker_key) = store
        .auth_store
        .create_api_key(
            "oi5-speaker",
            &format!("routing:read:speaker={DEVICE_IDENTITY}"),
            0,
        )
        .unwrap();
    let (status, body) = get_json(
        &router,
        &speaker_key,
        "/api/devices/192.0.2.11/oi5-reconciliation",
    )
    .await;
    assert_eq!(
        status, 200,
        "correct canonical speaker must be accepted: {body}"
    );
    assert_eq!(body["results"].as_array().unwrap().len(), 1);

    // Tenant/VRF ownership is audit-only in the established BN-005 control
    // plane. These keys must not become implicit unrestricted operational
    // authority: combine them with the canonical speaker constraint and verify
    // the response/header contract rather than treating them as global keys.
    for (alias, suffix) in [
        ("oi5-tenant", "tenant_id=acme"),
        ("oi5-vrf", "vrf_rd=65000:100"),
    ] {
        let (_, key) = store
            .auth_store
            .create_api_key(
                alias,
                &format!("routing:read:speaker={DEVICE_IDENTITY},{suffix}"),
                0,
            )
            .unwrap();
        let request = axum::http::Request::builder()
            .method("GET")
            .uri("/api/devices/192.0.2.11/oi5-reconciliation")
            .header("authorization", format!("Bearer {key}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(router.clone(), request)
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200, "{alias}");
        assert_eq!(
            response.headers().get("x-bonsai-ownership-mode").unwrap(),
            "audit-only",
            "{alias} must retain explicit audit-only ownership semantics"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn revoked_binding_and_conflicting_operational_scope_do_not_authorize_evidence() {
    let (_dir, store, registry, router) = http_harness().await;
    let sqlite = registry.sqlite_store().expect("sqlite store");
    let binding_id = authorize_scope(&sqlite, SCOPE, "collector-a", DEVICE_IDENTITY);
    write_result_detection(
        &store,
        SCOPE,
        DEVICE_IDENTITY,
        "ep-revoked",
        "recon-revoked",
        1000,
    )
    .await;
    write_result_detection(
        &store,
        "other-scope",
        DEVICE_IDENTITY,
        "ep-other",
        "recon-other",
        1001,
    )
    .await;

    // A binding for the same canonical device in another operational scope but
    // a different collector does not authorize this target's collector or leak
    // the foreign-scope episode into this device-scoped result set.
    authorize_scope(&sqlite, "other-scope", "collector-b", DEVICE_IDENTITY);
    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();
    let (status, body) = get_json(
        &router,
        &token,
        "/api/devices/192.0.2.11/oi5-reconciliation",
    )
    .await;
    assert_eq!(status, 200, "body: {body}");
    let ids: Vec<_> = body["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["reconciliation_id"].as_str().unwrap().to_string())
        .collect();
    assert!(ids.contains(&"recon-revoked".to_string()));
    assert!(
        !ids.contains(&"recon-other".to_string()),
        "conflicting operational scope must not be incorrectly qualified: {ids:?}"
    );

    sqlite
        .revoke_exporter_binding(&binding_id, "oi5-test")
        .expect("revoke binding");
    let (status, body) = get_json(
        &router,
        &token,
        "/api/devices/192.0.2.11/oi5-reconciliation",
    )
    .await;
    assert_eq!(status, 200, "body: {body}");
    assert!(
        body["results"].as_array().unwrap().is_empty(),
        "revoked binding must immediately remove query-time authorization: {body}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn exact_episode_query_prefilters_before_limit_and_preserves_scan_semantics() {
    let (_dir, store, registry, router) = http_harness().await;
    let sqlite = registry.sqlite_store().expect("sqlite store");
    authorize_scope(&sqlite, SCOPE, "collector-a", DEVICE_IDENTITY);

    write_result_detection(
        &store,
        SCOPE,
        DEVICE_IDENTITY,
        "ep-old-exact",
        "recon-old-exact",
        1000,
    )
    .await;
    for i in 0..8i64 {
        write_result_detection(
            &store,
            SCOPE,
            DEVICE_IDENTITY,
            &format!("ep-newer-unrelated-{i}"),
            &format!("recon-newer-unrelated-{i}"),
            2000 + i,
        )
        .await;
    }

    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();
    let (status, body) = get_json(
        &router,
        &token,
        "/api/devices/192.0.2.11/oi5-reconciliation?episode_id=ep-old-exact&limit=1",
    )
    .await;
    assert_eq!(status, 200, "body: {body}");
    let results = body["results"].as_array().expect("results array");
    assert_eq!(
        results.len(),
        1,
        "unrelated newer rows must not crowd out exact episode evidence: {body}"
    );
    assert_eq!(results[0]["episode_id"], "ep-old-exact");
    assert_eq!(results[0]["reconciliation_id"], "recon-old-exact");
    assert_eq!(results[0]["detection_id"], "recon-old-exact");
    assert_eq!(body["scan_complete"], true);
    assert!(body["scan_incomplete"] == false);

    let (status, absent) = get_json(
        &router,
        &token,
        "/api/devices/192.0.2.11/oi5-reconciliation?episode_id=ep-not-retained&limit=1",
    )
    .await;
    assert_eq!(status, 200, "absent: {absent}");
    assert!(absent["results"].as_array().unwrap().is_empty());
    assert_eq!(absent["scan_complete"], true);
    assert_eq!(
        absent["empty_result_semantics"],
        "no_finalized_retained_reconciliation_exactly_matching_authorized_filters"
    );
}
