#![recursion_limit = "256"]

//! BN-013 OI-6 deterministic failure investigation integration tests.
//!
//! All data is synthetic; no live devices, no credential material.

use bonsai::config::TargetConfig;
use bonsai::event_time_correlation::{
    EpisodeEvidenceRef, EvidenceKind, EvidenceLifecycle, OperationalEpisode,
};
use bonsai::graph::GraphStore;
use bonsai::sqlite_store::{NewObservationReceipt, SqliteStore};
use bonsai::telemetry::CanonicalOperationalSubject;
use bonsai::telemetry_identity::{
    BindingProvenance, BindingStatus, CanonicalDevice, TrustedBinding,
};
use prost::Message as _;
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
    for (username, role) in [("oi5-operator", "operator"), ("oi6-viewer", "viewer")] {
        store
            .auth_store
            .upsert_user(&bonsai::auth_store::AuthUser {
                username: username.into(),
                password_hash: "test-verifier".into(),
                role: role.into(),
                enabled: true,
                last_login_ns: 0,
                created_at_ns: 0,
                updated_at_ns: 0,
            })
            .unwrap();
    }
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

fn result_json(
    subject: &str,
    device: &str,
    episode: &str,
    reconciliation: &str,
    episode_revision: &str,
) -> String {
    serde_json::json!({
        "schema_version": bonsai::temporal_topology_reconciliation::TEMPORAL_RECONCILIATION_SCHEMA_VERSION,
        "reconciliation_subject_id": format!("subj-{reconciliation}"),
        "reconciliation_id": reconciliation,
        "episode_id": episode,
        "episode_evidence_revision": episode_revision,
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
    episode_revision: &str,
    fired_at: i64,
) {
    let subject = CanonicalOperationalSubject::new(scope, device)
        .unwrap()
        .encode();
    let features = result_json(&subject, device, episode, reconciliation, episode_revision);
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
    let body = serde_json::from_slice(&bytes).unwrap_or_else(
        |_| serde_json::json!({"raw": "unparsed", "body": String::from_utf8_lossy(&bytes)}),
    );
    (status, body)
}

#[allow(deprecated)]
fn structured_oper_state_path_for(interface_name: &str) -> bonsai::proto::gnmi::Path {
    let mut interface_key = std::collections::HashMap::new();
    interface_key.insert("name".to_string(), interface_name.to_string());
    bonsai::proto::gnmi::Path {
        origin: "openconfig".into(),
        target: String::new(),
        element: Vec::new(),
        elem: vec![
            bonsai::proto::gnmi::PathElem {
                name: "interfaces".into(),
                key: Default::default(),
            },
            bonsai::proto::gnmi::PathElem {
                name: "interface".into(),
                key: interface_key,
            },
            bonsai::proto::gnmi::PathElem {
                name: "state".into(),
                key: Default::default(),
            },
            bonsai::proto::gnmi::PathElem {
                name: "oper-status".into(),
                key: Default::default(),
            },
        ],
    }
}

fn receipt(
    observation_id: &str,
    sequence: u64,
    state: &str,
    event_time_ns: i64,
) -> NewObservationReceipt {
    receipt_for(
        observation_id,
        sequence,
        state,
        event_time_ns,
        "eth1",
        false,
        bonsai::observation::CLASS_INTERFACE_OPER_STATE,
    )
}

fn receipt_for(
    observation_id: &str,
    sequence: u64,
    state: &str,
    event_time_ns: i64,
    interface_name: &str,
    is_delete: bool,
    observation_class: &str,
) -> NewObservationReceipt {
    let update = bonsai::telemetry::TelemetryUpdate {
        target: "192.0.2.11".into(),
        vendor: "frr".into(),
        hostname: "frr1".into(),
        role: String::new(),
        site: "lab".into(),
        timestamp_ns: event_time_ns,
        path: format!("/interfaces/interface[name={interface_name}]/state/oper-status"),
        value: serde_json::json!({"oper-state": state}),
        plan_id: "plan".into(),
        session_id: "session".into(),
        source_protocol: "gnmi".into(),
        gnmi_path: vec![structured_oper_state_path_for(interface_name)],
        is_delete,
        collector_id: "collector-a".into(),
        critical_observation: Some(bonsai::telemetry::CriticalObservationMetadata {
            observation_id: observation_id.into(),
            observation_class: observation_class.into(),
            collector_id: "collector-a".into(),
            collector_epoch: "epoch-a".into(),
            collector_sequence: sequence,
            collector_received_at_ns: event_time_ns + 1,
            core_received_at_ns: 0,
            durable_accepted_at_ns: 0,
            event_time_quality: "source_reported_unverified".into(),
            device_identity: DEVICE_IDENTITY.into(),
            scope: SCOPE.into(),
            authority_epoch: 1,
            authority_instance: 1,
            collector_session_generation: 1,
            execution_generation: 1,
            lifecycle: String::new(),
            recovery_replay: false,
        }),
        metric_authority: None,
    };
    let wire = bonsai::ingest::telemetry_to_ingest_update("collector-a", &update)
        .expect("encode synthetic critical observation through production wire conversion");
    let telemetry = bonsai::ingest::ingest_update_to_telemetry(wire.clone())
        .expect("decode synthetic critical observation through production wire conversion");
    let payload_sha256 =
        bonsai::observation::payload_digest(&telemetry.path, &telemetry.value, wire.is_delete);
    let evidence_sha256 = bonsai::observation::immutable_evidence_digest(
        &wire.observation_id,
        &wire.observation_class,
        &wire.collector_id,
        &wire.collector_epoch,
        wire.collector_sequence,
        &telemetry.target,
        &wire.plan_id,
        &wire.session_id,
        &wire.source_protocol,
        wire.timestamp_ns,
        &wire.event_time_quality,
        wire.collector_received_at_ns,
        &telemetry.gnmi_path,
        &payload_sha256,
    );
    NewObservationReceipt {
        observation_id: observation_id.into(),
        observation_class: observation_class.into(),
        collector_id: "collector-a".into(),
        collector_epoch: "epoch-a".into(),
        collector_sequence: sequence,
        target_address: "192.0.2.11".into(),
        device_identity: DEVICE_IDENTITY.into(),
        scope: SCOPE.into(),
        interface_name: interface_name.into(),
        plan_id: "plan".into(),
        session_id: "session".into(),
        oper_state: (!is_delete).then(|| state.into()),
        is_delete,
        lifecycle: if state == "down" {
            "observed_transition"
        } else {
            "initial_baseline"
        }
        .into(),
        event_time_ns,
        event_time_quality: "source_reported_unverified".into(),
        collector_received_at_ns: event_time_ns + 1,
        core_received_at_ns: event_time_ns + 2,
        payload_sha256,
        evidence_sha256,
        authority_epoch: 1,
        authority_instance: 1,
        collector_session_generation: 1,
        execution_generation: 1,
        historical_only: false,
        value_json: telemetry.value.to_string(),
        record_proto: wire.encode_to_vec(),
    }
}

fn seed_receipts(sqlite: &SqliteStore) -> (String, String) {
    let baseline = "co:00000000000000000000000000000001:0000000000000001";
    let down = "co:00000000000000000000000000000002:0000000000000002";
    for record in [
        receipt(baseline, 1, "up", 90),
        receipt(down, 2, "down", 100),
    ] {
        sqlite
            .admit_observation_receipt(&record, 100, 1_000_000)
            .expect("admit synthetic receipt");
    }
    (baseline.into(), down.into())
}

/// Recompute the exact revision contract used when OI-4 converts production
/// typed metric interval evidence into correlation evidence.
fn typed_metric_revision_fixture() -> String {
    // Independently calculated SHA-256 over the exact production revision
    // parts for this fixture: typed-interval-revision, finalized,
    // valid_monotonic_delta, empty utilization qualification, null rate,
    // JSON string delta "3", null utilization ratio, start 90 and end 100,
    // each NUL-separated. Hardcoding catches accidental contract drift.
    "84183ba3bb30f71c8e0e363e7b6737f27fa0306712ae2ed29df38baa564790e1".into()
}

fn typed_metrics_json(metric_interval: &str) -> String {
    let subject = CanonicalOperationalSubject::new(SCOPE, DEVICE_IDENTITY)
        .unwrap()
        .encode();
    serde_json::json!({
        "schema_version": 2,
        "evidence_semantics": {
            "persistence_semantics": "last_known_not_presently_authoritative",
            "consumer_requirement": "test explicit evidence boundary"
        },
        "canonical_subject": subject.clone(),
        "device_identity": DEVICE_IDENTITY,
        "interface": "eth1",
        "samples": {},
        "intervals": {
            "interface.receive_errors.v1": {
                "interval_id": metric_interval,
                "metric_id": "interface.receive_errors.v1",
                "interface": "eth1",
                "canonical_subject": subject.clone(),
                "device_address": "192.0.2.11",
                "continuity_domain": "collector-a/epoch-a/session/session/plan/plan",
                "session_id": "session",
                "start_event_time_ns": "90",
                "end_event_time_ns": "100",
                "elapsed_ns": "10",
                "start_value": "10",
                "end_value": "13",
                "delta": "3",
                "rate": null,
                "rate_unit": "errors/second",
                "qualification": "valid_monotonic_delta",
                "status": "finalized",
                "reason": "synthetic finalized monotonic counter interval",
                "consumer_eligibility": "finalized_historical_interval",
                "present_authority": "not_proven_by_persistence",
                "utilization_ratio": null,
                "utilization_qualification": null,
                "authority": {
                    "class": "verified_core_acquisition_execution",
                    "authority_suppressed": false,
                    "device_identity": DEVICE_IDENTITY,
                    "scope": SCOPE,
                    "collector_id": "collector-a",
                    "authority_epoch": "1",
                    "authority_instance": "1",
                    "collector_session_generation": "1",
                    "execution_generation": "1",
                    "canonical_subject": subject
                }
            }
        },
        "provisional_intervals": {},
        "histories": {}
    })
    .to_string()
}

async fn seed_interface_projection_record(
    store: &GraphStore,
    device_identity: &str,
    scope: &str,
    oper_status: &str,
    observation_id: &str,
    typed_metrics_json: &str,
) {
    let db = store.db();
    let typed_metrics_json = typed_metrics_json.to_string();
    let device_identity = device_identity.to_string();
    let scope = scope.to_string();
    let oper_status = oper_status.to_string();
    let observation_id = observation_id.to_string();
    tokio::task::spawn_blocking(move || {
        let conn = lbug::Connection::new(&db).unwrap();
        let mut stmt = conn.prepare(
            "CREATE (i:Interface {id: $id, device_address: $address, name: $name, device_identity: $device_identity, observation_scope: $scope, oper_status: $oper_status, observation_id: $observation_id, typed_interface_metrics_json: $typed, authority_epoch: 1, authority_instance: 1, collector_session_generation: 1, execution_generation: 1})"
        ).unwrap();
        conn.execute(
            &mut stmt,
            vec![
                ("id", lbug::Value::String("192.0.2.11:eth1".into())),
                ("address", lbug::Value::String("192.0.2.11".into())),
                ("name", lbug::Value::String("eth1".into())),
                ("device_identity", lbug::Value::String(device_identity)),
                ("scope", lbug::Value::String(scope)),
                ("oper_status", lbug::Value::String(oper_status)),
                ("observation_id", lbug::Value::String(observation_id)),
                ("typed", lbug::Value::String(typed_metrics_json)),
            ],
        ).unwrap();
    }).await.unwrap();
}

async fn seed_interface_projection(store: &GraphStore, typed_metrics_json: &str) {
    seed_interface_projection_record(
        store,
        DEVICE_IDENTITY,
        SCOPE,
        "down",
        "co:00000000000000000000000000000002:0000000000000002",
        typed_metrics_json,
    )
    .await;
}

fn episode(episode_id: &str, opening_id: &str, metric_interval: &str) -> OperationalEpisode {
    let subject = CanonicalOperationalSubject::new(SCOPE, DEVICE_IDENTITY)
        .unwrap()
        .encode();
    let reference = |evidence_id: &str,
                     kind: EvidenceKind,
                     relationship: &str,
                     lifecycle: EvidenceLifecycle,
                     event_time: u64| {
        let metric = kind == EvidenceKind::MetricInterval;
        EpisodeEvidenceRef {
            evidence_id: evidence_id.into(),
            evidence_ref: evidence_id.into(),
            evidence_revision: if metric {
                typed_metric_revision_fixture()
            } else {
                String::new()
            },
            kind,
            semantic_type: if metric {
                "metric_interval:interface.receive_errors.v1".into()
            } else {
                "interface_down".into()
            },
            source_type: if metric {
                "gnmi_metrics".into()
            } else {
                "synthetic_fixture".into()
            },
            authority_class: "verified_core_acquisition_execution".into(),
            collector_epoch: if metric {
                String::new()
            } else {
                "epoch-a".into()
            },
            collector_sequence: if metric { 0 } else { event_time - 98 },
            authority_epoch: 1,
            authority_instance: 1,
            collector_session_generation: 1,
            execution_generation: 1,
            event_time_ns: event_time,
            lifecycle,
            relationship: relationship.into(),
        }
    };
    OperationalEpisode {
        episode_id: episode_id.into(),
        canonical_subject: subject,
        device_address: "192.0.2.11".into(),
        interface_name: "eth1".into(),
        opening_evidence_id: opening_id.into(),
        opening_event_time_ns: 100,
        closing_event_time_ns: Some(140),
        association_end_event_time_ns: 140,
        event_time_progress_ns: 145,
        observation_time_range_ns: (90, 140),
        receipt_time_range_ns: (101, 142),
        core_received_time_range_ns: (102, 143),
        durable_admission_time_range_ns: (103, 144),
        time_quality: "synthetic_control_shared_logical_clock".into(),
        qualification: "complete_episode_exact_opening_and_closing_transitions".into(),
        finalization: "closed".into(),
        coverage: "complete".into(),
        coverage_reasons: Vec::new(),
        causal_conclusion: "temporal_correlation_not_causal_attribution".into(),
        opening_evidence: vec![reference(
            opening_id,
            EvidenceKind::InterfaceTransition,
            "opening_witnessed_transition",
            EvidenceLifecycle::ObservedTransition,
            100,
        )],
        supporting_evidence: vec![reference(
            metric_interval,
            EvidenceKind::MetricInterval,
            "supporting",
            EvidenceLifecycle::Measurement,
            100,
        )],
        contradictory_evidence: Vec::new(),
        unresolved_evidence_count: 0,
        coverage_lost_evidence_count: 0,
    }
}

async fn write_episode_detection(store: &GraphStore, episode: &OperationalEpisode) {
    let features = serde_json::to_string(episode).unwrap();
    serde_json::from_str::<OperationalEpisode>(&features).unwrap();
    store
        .write_detection_with_identity(
            episode.canonical_subject.clone(),
            "interface_operational_episode".into(),
            "warning".into(),
            features,
            "[\"gnmi\"]".into(),
            0,
            145,
            String::new(),
            Vec::new(),
            Some(episode.episode_id.clone()),
        )
        .await
        .expect("write episode");
}

fn native_observation() -> bonsai::enrichment::native_routes::StoredNativeRouteObservation {
    use bonsai::native_routes::{NativeRouteEntry, NativeRouteNextHop};
    let target = test_target();
    let nh = |interface: &str| NativeRouteNextHop {
        address: None,
        address_scope_id: None,
        interface_name: Some(interface.into()),
        interface_index: None,
        active: Some(true),
        fib: Some(true),
        directly_connected: Some(true),
        weight: Some(1),
        unreachable: Some(false),
        reject: Some(false),
        admin_prohibited: Some(false),
        blackhole: Some(false),
        missing_or_invalid_fields: Vec::new(),
    };
    let route = NativeRouteEntry {
        vrf_name: "default".into(),
        afi_safi: "ipv4-unicast".into(),
        destination_prefix: "10.0.0.0/24".into(),
        protocol: Some("connected".into()),
        distance: Some(0),
        metric: Some(0),
        selected: Some(true),
        destination_selected: Some(true),
        installed: Some(true),
        table: Some(254),
        uptime: None,
        next_hops: vec![nh("eth1")],
        missing_or_invalid_fields: Vec::new(),
        unparsed_fields: Vec::new(),
    };
    bonsai::enrichment::native_routes::StoredNativeRouteObservation {
        captured_at_ns: 110,
        capture_started_at_ns: 110,
        transport: "synthetic_fixture_replay".into(),
        raw_routes: "{}".into(),
        capture: bonsai::native_routes::NativeRouteCapture {
            exporter_address: "192.0.2.11".into(),
            parser_id: "frr-native-ip-route".into(),
            parser_version: "0.1.0".into(),
            raw_sample_sha256: "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
                .into(),
            routes: vec![route],
            missing_or_invalid_fields: Vec::new(),
            unparsed_fields: Vec::new(),
        },
        afi_safi: "ipv4-unicast".into(),
        inventory_identity: Some(DEVICE_IDENTITY.into()),
        acquisition_profile: Some("frr.fixed-readonly-native-routes-v1".into()),
        routing_identity: Some(
            bonsai::enrichment::native_routing::NativeRoutingIdentity::new(
                &target,
                "ipv4-unicast",
                "frr.fixed-readonly-native-routes-v1",
                bonsai::enrichment::native_routing::PROVENANCE_SYNTHETIC_CONTROL,
                110,
                "192.0.2.11",
            ),
        ),
        source_observed_at_ns: None,
        ingested_at_ns: Some(111),
        source_ordering_token: None,
    }
}

async fn post_json(
    router: &axum::Router,
    token: &str,
    uri: &str,
    body: serde_json::Value,
) -> (u16, serde_json::Value) {
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let response = tower::ServiceExt::oneshot(router.clone(), request)
        .await
        .unwrap();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or_else(
        |_| serde_json::json!({"raw": "unparsed", "body": String::from_utf8_lossy(&bytes)}),
    );
    (status, body)
}

async fn seed_complete_evidence(
    store: &GraphStore,
    registry: &bonsai::registry::ApiRegistry,
    episode_id: &str,
) -> String {
    let sqlite = registry.sqlite_store().expect("sqlite store");
    let binding_id = authorize_scope(&sqlite, SCOPE, "collector-a", DEVICE_IDENTITY);
    let (_, down) = seed_receipts(&sqlite);
    let metric_interval = "typed-interval-eth1-1";
    seed_interface_projection(store, &typed_metrics_json(metric_interval)).await;
    let ep = episode(episode_id, &down, metric_interval);
    write_episode_detection(store, &ep).await;
    let episode_revision = bonsai::temporal_topology_reconciliation::episode_evidence_revision(&ep)
        .expect("compute exact fixture episode revision");
    write_result_detection(
        store,
        SCOPE,
        DEVICE_IDENTITY,
        episode_id,
        "recon-oi6-positive",
        &episode_revision,
        150,
    )
    .await;
    bonsai::enrichment::native_routes::persist_observation(store, &native_observation())
        .await
        .unwrap();
    binding_id
}

static OI6_TEST_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn serialize_oi6_test() -> tokio::sync::MutexGuard<'static, ()> {
    // The production admission semaphore is intentionally process-global.
    // Serializing these integration tests preserves that production behavior
    // while preventing independent test cases from consuming each other's
    // bounded capacity. This is test scheduling only; every assertion remains
    // unchanged.
    OI6_TEST_SERIAL.lock().await
}

#[tokio::test]
async fn deterministic_investigation_joins_all_evidence_is_persistent_idempotent_and_explicitly_bounded()
 {
    let _oi6_serial = serialize_oi6_test().await;
    let (_dir, store, _registry, router) = http_harness().await;
    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();
    let episode_id = "episode-oi6-positive";
    let binding_id = seed_complete_evidence(&store, &_registry, episode_id).await;
    let body =
        serde_json::json!({"episode_id": episode_id, "destination": "10.0.0.9", "vrf": "default"});
    let uri = "/api/devices/192.0.2.11/failure-investigations";
    let (status, response) = post_json(&router, &token, uri, body.clone()).await;
    assert_eq!(status, 200, "response={response}");
    assert_eq!(response["persisted"], true);
    let inv = &response["investigation"];
    assert_eq!(inv["outcome"], "completed_bounded_temporal_evidence_chain");
    assert_eq!(
        inv["evidence_boundary"],
        bonsai::deterministic_failure_investigation::OI6_EVIDENCE_BOUNDARY
    );
    assert_eq!(
        inv["causal_qualification"],
        "deterministic_temporal_evidence_chain_only_no_root_cause_claimed"
    );
    assert_eq!(
        inv["failure_witness_qualification"],
        "interface_down_transition_witnessed_by_exact_durable_receipt"
    );
    assert_eq!(
        inv["interface_observations"]["durable_opening_receipt_validated"],
        true
    );
    assert_eq!(
        inv["typed_metric_evidence"]["exactly_linked_retained_interval_count"],
        1
    );
    assert_eq!(inv["temporal_topology_reconciliation"]["present"], true);
    assert_eq!(inv["native_route_shadow_evidence"]["available"], true);
    assert_eq!(
        inv["native_route_shadow_evidence"]["canonical_identity_validated"],
        true
    );
    assert_eq!(
        inv["native_route_shadow_evidence"]["failed_interface_in_terminal_interfaces"],
        true
    );
    assert_eq!(
        inv["native_route_shadow_evidence"]["forwarding_verification"],
        "not_established_by_native_route_shadow_evidence"
    );
    assert_eq!(
        inv["logical_path_boundary"],
        "oi5 logical SPF/path consequences are calculated advertised-topology consequences only, not installed forwarding or measured reachability"
    );
    assert!(inv["explicit_uncertainty"]["passive_or_control_plane_evidence_is_not_packet_forwarding_proof"].as_bool().unwrap());

    let (episodes_status, episodes) = get_json(
        &router,
        &token,
        "/api/devices/192.0.2.11/operational-episodes?limit=10",
    )
    .await;
    assert_eq!(episodes_status, 200, "episodes={episodes}");
    let episode_rows = episodes["episodes"].as_array().unwrap();
    assert_eq!(episode_rows.len(), 1, "episodes={episodes}");
    assert_eq!(episode_rows[0]["episode_id"], episode_id);
    assert_eq!(episode_rows[0]["interface_name"], "eth1");
    assert_eq!(
        episode_rows[0]["episode_evidence_revision_status"],
        "current_contract_computable"
    );
    assert_eq!(episodes["scan_complete"], true);
    let (exact_episode_status, exact_episode) = get_json(
        &router,
        &token,
        &format!("/api/devices/192.0.2.11/operational-episodes?episode_id={episode_id}&limit=1"),
    )
    .await;
    assert_eq!(exact_episode_status, 200, "exact_episode={exact_episode}");
    assert_eq!(exact_episode["episodes"].as_array().unwrap().len(), 1);

    let (repeat_status, repeat) = post_json(&router, &token, uri, body).await;
    assert_eq!(repeat_status, 200, "repeat={repeat}");
    assert_eq!(
        repeat["investigation"]["investigation_id"],
        inv["investigation_id"]
    );

    let (get_status, list) = get_json(&router, &token, uri).await;
    assert_eq!(get_status, 200, "list={list}");
    let results = list["results"].as_array().unwrap();
    assert_eq!(
        results.len(),
        1,
        "same deterministic input must not duplicate results: {list}"
    );
    assert_eq!(
        results[0]["investigation"]["investigation_id"],
        inv["investigation_id"]
    );

    let mcp = bonsai::mcp_server::call_tool_with_store_and_routing(
        &store,
        None,
        "query_failure_investigations",
        &serde_json::json!({"episode_id": episode_id, "limit": 10}),
        &bonsai::mcp_server::ToolExecutionContext {
            role: bonsai::http_server::auth::Role::ApiReadonly,
            scope: Some(bonsai::http_server::auth::RoutingAccessScope {
                speaker: Some("192.0.2.11".into()),
                ..Default::default()
            }),
            inventory_registry: Some(_registry.clone()),
        },
    )
    .await
    .expect("authorized MCP investigation query");
    assert_eq!(mcp["results"].as_array().unwrap().len(), 1);
    assert_eq!(
        mcp["results"][0]["investigation"]["investigation_id"],
        inv["investigation_id"]
    );
    assert_eq!(
        mcp["evidence_boundary"],
        bonsai::deterministic_failure_investigation::OI6_EVIDENCE_BOUNDARY
    );

    let foreign_uri = "/api/devices/192.0.2.19/failure-investigations";
    let (status, foreign_post) = post_json(
        &router,
        &token,
        foreign_uri,
        serde_json::json!({"episode_id": episode_id, "destination": "10.0.0.9", "vrf": "default"}),
    )
    .await;
    assert_eq!(
        status, 404,
        "an exact episode must not be claimable through a foreign canonical device: {foreign_post}"
    );
    assert_eq!(foreign_post["error"], "oi4_episode_unavailable_for_device");
    let (status, foreign_get) = get_json(&router, &token, foreign_uri).await;
    assert_eq!(status, 200, "foreign_get={foreign_get}");
    assert!(
        foreign_get["results"].as_array().unwrap().is_empty(),
        "cross-device investigation rows must not be retrievable: {foreign_get}"
    );

    let wrong_scope = bonsai::mcp_server::call_tool_with_store_and_routing(
        &store,
        None,
        "query_failure_investigations",
        &serde_json::json!({"device_address": "192.0.2.11", "episode_id": episode_id}),
        &bonsai::mcp_server::ToolExecutionContext {
            role: bonsai::http_server::auth::Role::ApiReadonly,
            scope: Some(bonsai::http_server::auth::RoutingAccessScope {
                speaker: Some("192.0.2.19".into()),
                ..Default::default()
            }),
            inventory_registry: Some(_registry.clone()),
        },
    )
    .await;
    assert!(
        wrong_scope
            .as_ref()
            .expect_err("restricted foreign speaker must not broaden MCP evidence scope")
            .contains("routing_scope_violation"),
        "wrong_scope={wrong_scope:?}"
    );

    let (status, incidents) = get_json(&router, &token, "/api/incidents?limit=100").await;
    assert_eq!(status, 200, "incidents={incidents}");
    assert!(
        incidents["incidents"].as_array().unwrap().is_empty(),
        "association-only OI-4/OI-5/OI-6 rows must not enter legacy incident grouping: {incidents}"
    );

    _registry
        .sqlite_store()
        .unwrap()
        .revoke_exporter_binding(&binding_id, "oi6-test")
        .expect("revoke operational binding");
    let (status, revoked_list) = get_json(&router, &token, uri).await;
    assert_eq!(status, 200);
    assert!(
        revoked_list["results"].as_array().unwrap().is_empty(),
        "revoked operational authority must hide persisted investigations: {revoked_list}"
    );
    let (status, denied) = post_json(
        &router,
        &token,
        uri,
        serde_json::json!({"episode_id": episode_id, "destination": "10.0.0.9", "vrf": "default"}),
    )
    .await;
    assert_eq!(status, 403, "denied={denied}");
    assert_eq!(denied["error"], "operational_scope_not_authorized");
}

#[tokio::test]
async fn incomplete_evidence_persists_completed_incomplete_result_without_fabricating_reachability()
{
    let _oi6_serial = serialize_oi6_test().await;
    let (_dir, store, _registry, router) = http_harness().await;
    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();
    let sqlite = _registry.sqlite_store().expect("sqlite store");
    authorize_scope(&sqlite, SCOPE, "collector-a", DEVICE_IDENTITY);
    let (_, down) = seed_receipts(&sqlite);
    let ep = episode("episode-oi6-incomplete", &down, "typed-interval-missing");
    write_episode_detection(&store, &ep).await;
    let body = serde_json::json!({"episode_id": "episode-oi6-incomplete", "destination": "10.0.0.9", "vrf": "default"});
    let uri = "/api/devices/192.0.2.11/failure-investigations";
    let (status, response) = post_json(&router, &token, uri, body).await;
    assert_eq!(status, 200, "response={response}");
    let inv = &response["investigation"];
    assert_eq!(inv["outcome"], "completed_incomplete_evidence_chain");
    assert_eq!(inv["temporal_topology_reconciliation"]["present"], false);
    assert_eq!(inv["native_route_shadow_evidence"]["available"], false);
    assert!(
        inv["explicit_uncertainty"]["missing_prerequisites"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "oi5_temporal_reconciliation_result_unavailable_or_not_exactly_validated_for_episode")
    );
    assert!(
        inv["explicit_uncertainty"]["missing_prerequisites"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "native_route_shadow_evidence_unavailable")
    );
    assert!(
        inv["explicit_uncertainty"]["missing_prerequisites"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "native_route_shadow_evidence_unavailable")
    );
    assert!(
        inv["explicit_uncertainty"]["absence_of_evidence_is_not_evidence_of_absence"]
            .as_bool()
            .unwrap()
    );
}

#[tokio::test]
async fn unregistered_foreign_episode_and_malformed_destination_fail_closed() {
    let _oi6_serial = serialize_oi6_test().await;
    let (_dir, store, _registry, router) = http_harness().await;
    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();
    let valid = serde_json::json!({"episode_id": "episode-missing", "destination": "10.0.0.9", "vrf": "default"});
    let (status, body) = post_json(
        &router,
        &token,
        "/api/devices/198.51.100.77/failure-investigations",
        valid.clone(),
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(body["error"], "native_device_not_found");
    let (status, body) = post_json(
        &router,
        &token,
        "/api/devices/192.0.2.11/failure-investigations",
        valid,
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(body["error"], "oi4_episode_unavailable");
    let malformed = serde_json::json!({"episode_id": "episode-missing", "destination": "not-an-ip", "vrf": "default"});
    let (status, body) = post_json(
        &router,
        &token,
        "/api/devices/192.0.2.11/failure-investigations",
        malformed,
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "invalid_investigation_request");
}

#[tokio::test]
async fn concurrent_creation_is_idempotent_operator_only_and_restart_retrieval_preserves_identity()
{
    let _oi6_serial = serialize_oi6_test().await;
    let (dir, store, registry, router) = http_harness().await;
    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();
    let episode_id = "episode-oi6-concurrent";
    seed_complete_evidence(&store, &registry, episode_id).await;
    let body =
        serde_json::json!({"episode_id": episode_id, "destination": "10.0.0.9", "vrf": "default"});
    let uri = "/api/devices/192.0.2.11/failure-investigations";

    let viewer = bonsai::http_server::mint_jwt("oi6-viewer", "viewer", &store)
        .await
        .unwrap();
    let (status, denied) = post_json(&router, &viewer, uri, body.clone()).await;
    assert_eq!(status, 403, "viewer creation must fail closed: {denied}");

    let mut tasks = Vec::new();
    for _ in 0..2 {
        let task_router = router.clone();
        let task_token = token.clone();
        let task_body = body.clone();
        tasks.push(tokio::spawn(async move {
            post_json(&task_router, &task_token, uri, task_body).await
        }));
    }
    let mut investigation_id = String::new();
    for task in tasks {
        let (status, response) = task.await.expect("concurrent request task");
        assert_eq!(status, 200, "concurrent response={response}");
        let id = response["investigation"]["investigation_id"]
            .as_str()
            .expect("investigation id")
            .to_string();
        if investigation_id.is_empty() {
            investigation_id = id;
        } else {
            assert_eq!(investigation_id, id, "concurrent identity divergence");
        }
    }
    let rows = store
        .read_detection_rule_for_device_identity(
            bonsai::deterministic_failure_investigation::OI6_INVESTIGATION_RULE_ID.into(),
            DEVICE_IDENTITY.into(),
            16,
        )
        .await
        .expect("read OI-6 rows after concurrent creation");
    assert_eq!(
        rows.iter().filter(|row| row.id == investigation_id).count(),
        1,
        "concurrent requests must persist one authoritative row"
    );

    // Reopen the durable graph and registry through the same runtime directory,
    // then use the production read path rather than relying on in-memory state.
    let graph_path = dir.path().join("graph.lbug");
    let graph_path = graph_path.to_str().unwrap().to_string();
    drop(router);
    drop(registry);
    drop(store);
    let reopened_store =
        Arc::new(GraphStore::open(&graph_path, 256 * 1024 * 1024).expect("reopen durable graph"));
    let restarted_state = bonsai::http_server::AppState::new_minimal_with_runtime_dir(
        Arc::clone(&reopened_store),
        dir.path().to_str().unwrap(),
    );
    let restarted_router = bonsai::http_server::router_from_state(restarted_state);
    let restarted_token =
        bonsai::http_server::mint_jwt("oi5-operator", "operator", &reopened_store)
            .await
            .unwrap();
    let (status, list) = get_json(&restarted_router, &restarted_token, uri).await;
    assert_eq!(status, 200, "restart list={list}");
    let results = list["results"].as_array().unwrap();
    assert_eq!(
        results.len(),
        1,
        "restart retrieval must not duplicate: {list}"
    );
    assert_eq!(
        results[0]["investigation"]["investigation_id"],
        investigation_id
    );
}

#[tokio::test]
async fn revised_or_mismatched_typed_metric_evidence_cannot_positively_qualify_investigation() {
    let _oi6_serial = serialize_oi6_test().await;
    let (_dir, store, registry, router) = http_harness().await;
    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();
    let sqlite = registry.sqlite_store().expect("sqlite store");
    authorize_scope(&sqlite, SCOPE, "collector-a", DEVICE_IDENTITY);
    let (_, down) = seed_receipts(&sqlite);
    let metric_interval = "typed-interval-revision-mismatch";
    seed_interface_projection(&store, &typed_metrics_json(metric_interval)).await;
    let mut ep = episode("episode-oi6-metric-mismatch", &down, metric_interval);
    ep.supporting_evidence[0].evidence_revision = "deliberately-wrong-revision".into();
    write_episode_detection(&store, &ep).await;
    let episode_revision = bonsai::temporal_topology_reconciliation::episode_evidence_revision(&ep)
        .expect("compute exact fixture episode revision");
    write_result_detection(
        &store,
        SCOPE,
        DEVICE_IDENTITY,
        &ep.episode_id,
        "recon-oi6-metric-mismatch",
        &episode_revision,
        150,
    )
    .await;
    bonsai::enrichment::native_routes::persist_observation(&store, &native_observation())
        .await
        .unwrap();

    let body = serde_json::json!({"episode_id": ep.episode_id, "destination": "10.0.0.9", "vrf": "default"});
    let (status, response) = post_json(
        &router,
        &token,
        "/api/devices/192.0.2.11/failure-investigations",
        body,
    )
    .await;
    assert_eq!(status, 200, "response={response}");
    let inv = &response["investigation"];
    assert_eq!(
        inv["typed_metric_evidence"]["exactly_linked_retained_interval_count"],
        0
    );
    assert!(
        inv["counterevidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| {
                item["class"] == "typed_metric_interval_identity_mismatch"
                    && item["validation_failure"]
                        .as_str()
                        .unwrap_or_default()
                        .contains("revision")
            }),
        "revision mismatch must be explicit counterevidence: {inv}"
    );
}

#[tokio::test]
async fn semantically_inappropriate_opening_receipts_fail_despite_correct_digests() {
    let _oi6_serial = serialize_oi6_test().await;
    for case in [
        "interface_up",
        "unrelated_interface",
        "delete",
        "wrong_class",
        "ineligible_lifecycle",
        "wrong_relationship",
    ] {
        let (_dir, store, registry, router) = http_harness().await;
        let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
            .await
            .unwrap();
        let sqlite = registry.sqlite_store().expect("sqlite store");
        authorize_scope(&sqlite, SCOPE, "collector-a", DEVICE_IDENTITY);
        let opening = "co:00000000000000000000000000000002:0000000000000002".to_string();
        match case {
            "interface_up" => {
                for record in [
                    receipt(
                        "co:00000000000000000000000000000001:0000000000000001",
                        1,
                        "down",
                        90,
                    ),
                    receipt(&opening, 2, "up", 100),
                ] {
                    sqlite
                        .admit_observation_receipt(&record, 100, 1_000_000)
                        .unwrap();
                }
            }
            "unrelated_interface" => {
                for record in [
                    receipt_for(
                        "co:00000000000000000000000000000001:0000000000000001",
                        1,
                        "up",
                        90,
                        "eth9",
                        false,
                        bonsai::observation::CLASS_INTERFACE_OPER_STATE,
                    ),
                    receipt_for(
                        &opening,
                        2,
                        "down",
                        100,
                        "eth9",
                        false,
                        bonsai::observation::CLASS_INTERFACE_OPER_STATE,
                    ),
                ] {
                    sqlite
                        .admit_observation_receipt(&record, 100, 1_000_000)
                        .unwrap();
                }
            }
            "delete" => {
                for record in [
                    receipt(
                        "co:00000000000000000000000000000001:0000000000000001",
                        1,
                        "up",
                        90,
                    ),
                    receipt_for(
                        &opening,
                        2,
                        "down",
                        100,
                        "eth1",
                        true,
                        bonsai::observation::CLASS_INTERFACE_OPER_STATE,
                    ),
                ] {
                    sqlite
                        .admit_observation_receipt(&record, 100, 1_000_000)
                        .unwrap();
                }
            }
            "wrong_class" => {
                for record in [
                    receipt_for(
                        "co:00000000000000000000000000000001:0000000000000001",
                        1,
                        "up",
                        90,
                        "eth1",
                        false,
                        "interface.unrelated_statistics",
                    ),
                    receipt_for(
                        &opening,
                        2,
                        "down",
                        100,
                        "eth1",
                        false,
                        "interface.unrelated_statistics",
                    ),
                ] {
                    sqlite
                        .admit_observation_receipt(&record, 100, 1_000_000)
                        .unwrap();
                }
            }
            "ineligible_lifecycle" => {
                sqlite
                    .admit_observation_receipt(&receipt(&opening, 2, "down", 100), 100, 1_000_000)
                    .unwrap();
            }
            "wrong_relationship" => {
                seed_receipts(&sqlite);
            }
            _ => unreachable!(),
        }
        let episode_id = format!("episode-semantic-negative-{case}");
        let mut ep = episode(&episode_id, &opening, "typed-interval-missing");
        if case == "wrong_relationship" {
            ep.opening_evidence[0].relationship = "supporting_but_not_opening".into();
        }
        write_episode_detection(&store, &ep).await;
        let (status, response) = post_json(
            &router,
            &token,
            "/api/devices/192.0.2.11/failure-investigations",
            serde_json::json!({"episode_id": episode_id, "destination": "10.0.0.9", "vrf": "default"}),
        )
        .await;
        assert_eq!(status, 200, "{case}: {response}");
        let inv = &response["investigation"];
        assert_eq!(
            inv["outcome"], "completed_incomplete_evidence_chain",
            "{case}"
        );
        assert_eq!(
            inv["interface_observations"]["durable_opening_receipt_validated"], false,
            "{case}"
        );
        assert_ne!(
            inv["failure_witness_qualification"],
            "interface_down_transition_witnessed_by_exact_durable_receipt",
            "{case}"
        );
        if case == "ineligible_lifecycle" {
            assert_eq!(
                inv["failure_witness_qualification"],
                "interface_down_state_observed_without_witnessed_up_to_down_transition"
            );
        }
        let expected = match case {
            "interface_up" => "opening_operational_state_is_not_down",
            "unrelated_interface" => "canonical_identity_mismatch",
            "delete" => "opening_observation_is_delete",
            "wrong_class" => "inappropriate_observation_class",
            "ineligible_lifecycle" => "opening_lifecycle_is_not_witnessed_transition",
            "wrong_relationship" => "wrong_opening_evidence_relationship",
            _ => unreachable!(),
        };
        assert!(
            inv["counterevidence"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| { item["validation_failure"].as_str() == Some(expected) }),
            "{case}: expected {expected}, counterevidence={}",
            inv["counterevidence"]
        );
    }
}

#[tokio::test]
async fn foreign_conflicting_projection_is_sanitized_in_persisted_http_and_mcp_results() {
    let _oi6_serial = serialize_oi6_test().await;
    let (_dir, store, registry, router) = http_harness().await;
    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();
    let sqlite = registry.sqlite_store().expect("sqlite store");
    authorize_scope(&sqlite, SCOPE, "collector-a", DEVICE_IDENTITY);
    let (_, down) = seed_receipts(&sqlite);
    let metric_interval = "typed-interval-foreign-projection";
    seed_interface_projection_record(
        &store,
        FOREIGN_IDENTITY,
        "foreign-scope",
        "foreign-oper-value",
        "foreign-observation-id",
        &typed_metrics_json(metric_interval),
    )
    .await;
    let episode_id = "episode-foreign-projection";
    let ep = episode(episode_id, &down, metric_interval);
    write_episode_detection(&store, &ep).await;
    let revision =
        bonsai::temporal_topology_reconciliation::episode_evidence_revision(&ep).unwrap();
    write_result_detection(
        &store,
        SCOPE,
        DEVICE_IDENTITY,
        episode_id,
        "recon-foreign-projection",
        &revision,
        150,
    )
    .await;
    bonsai::enrichment::native_routes::persist_observation(&store, &native_observation())
        .await
        .unwrap();
    let uri = "/api/devices/192.0.2.11/failure-investigations";
    let (status, response) = post_json(
        &router,
        &token,
        uri,
        serde_json::json!({"episode_id": episode_id, "destination": "10.0.0.9", "vrf": "default"}),
    )
    .await;
    assert_eq!(status, 200, "response={response}");
    let inv = &response["investigation"];
    assert_eq!(inv["outcome"], "completed_incomplete_evidence_chain");
    assert_eq!(
        inv["interface_observations"]["projection"]["canonical_identity_exact"],
        false
    );
    assert_eq!(
        inv["typed_metric_evidence"]["exactly_linked_retained_interval_count"],
        0
    );
    for forbidden in [
        FOREIGN_IDENTITY,
        "foreign-scope",
        "foreign-oper-value",
        "foreign-observation-id",
    ] {
        assert!(
            !response.to_string().contains(forbidden),
            "creation response leaks {forbidden}: {response}"
        );
    }
    let (status, list) = get_json(&router, &token, uri).await;
    assert_eq!(status, 200);
    for forbidden in [
        FOREIGN_IDENTITY,
        "foreign-scope",
        "foreign-oper-value",
        "foreign-observation-id",
    ] {
        assert!(
            !list.to_string().contains(forbidden),
            "HTTP retrieval leaks {forbidden}"
        );
    }
    let mcp = bonsai::mcp_server::call_tool_with_store_and_routing(
        &store,
        None,
        "query_failure_investigations",
        &serde_json::json!({"device_address": "192.0.2.11", "episode_id": episode_id}),
        &bonsai::mcp_server::ToolExecutionContext {
            role: bonsai::http_server::auth::Role::ApiReadonly,
            scope: Some(bonsai::http_server::auth::RoutingAccessScope {
                speaker: Some("192.0.2.11".into()),
                ..Default::default()
            }),
            inventory_registry: Some(registry.clone()),
        },
    )
    .await
    .expect("authorized MCP query");
    assert_eq!(mcp["results"].as_array().unwrap().len(), 1);
    for forbidden in [
        FOREIGN_IDENTITY,
        "foreign-scope",
        "foreign-oper-value",
        "foreign-observation-id",
    ] {
        assert!(
            !mcp.to_string().contains(forbidden),
            "MCP retrieval leaks {forbidden}"
        );
    }
}

async fn seed_native_negative_scenario(
    store: &GraphStore,
    registry: &bonsai::registry::ApiRegistry,
    episode_id: &str,
    episode_time_quality: &str,
    capture_started_at_ns: i64,
    capture_completed_at_ns: i64,
    malformed_population: bool,
    unresolved_recursive: bool,
) {
    let sqlite = registry.sqlite_store().expect("sqlite store");
    authorize_scope(&sqlite, SCOPE, "collector-a", DEVICE_IDENTITY);
    let (_, down) = seed_receipts(&sqlite);
    let metric_interval = "typed-interval-native-negative";
    seed_interface_projection(store, &typed_metrics_json(metric_interval)).await;
    let mut ep = episode(episode_id, &down, metric_interval);
    ep.time_quality = episode_time_quality.into();
    write_episode_detection(store, &ep).await;
    let revision =
        bonsai::temporal_topology_reconciliation::episode_evidence_revision(&ep).unwrap();
    write_result_detection(
        store,
        SCOPE,
        DEVICE_IDENTITY,
        episode_id,
        &format!("recon-{episode_id}"),
        &revision,
        150,
    )
    .await;
    let mut native = native_observation();
    native.capture_started_at_ns = capture_started_at_ns;
    native.captured_at_ns = capture_completed_at_ns;
    if malformed_population {
        native.capture.routes[0]
            .missing_or_invalid_fields
            .push("routes/10.0.0.0/24/nexthops/0/flags".into());
    }
    if unresolved_recursive {
        native.capture.routes[0].next_hops[0].address = Some("10.0.1.1".into());
        native.capture.routes[0].next_hops[0].interface_name = None;
        native.capture.routes[0].next_hops[0].directly_connected = Some(false);
    }
    bonsai::enrichment::native_routes::persist_observation(store, &native)
        .await
        .unwrap();
}

#[tokio::test]
async fn native_shadow_temporal_population_and_recursive_negative_controls_remain_explicit() {
    let _oi6_serial = serialize_oi6_test().await;
    for (case, time_quality, start, end, malformed, recursive) in [
        (
            "incompatible_clock",
            "mixed_source_and_receive_time",
            110,
            110,
            false,
            false,
        ),
        (
            "stale_capture",
            "synthetic_control_shared_logical_clock",
            80,
            90,
            false,
            false,
        ),
        (
            "boundary_straddle",
            "synthetic_control_shared_logical_clock",
            99,
            101,
            false,
            false,
        ),
        (
            "incomplete_population",
            "synthetic_control_shared_logical_clock",
            110,
            110,
            true,
            false,
        ),
        (
            "unresolved_recursive",
            "synthetic_control_shared_logical_clock",
            110,
            110,
            false,
            true,
        ),
    ] {
        let (_dir, store, registry, router) = http_harness().await;
        let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
            .await
            .unwrap();
        let episode_id = format!("episode-native-{case}");
        seed_native_negative_scenario(
            &store,
            &registry,
            &episode_id,
            time_quality,
            start,
            end,
            malformed,
            recursive,
        )
        .await;
        let (status, response) = post_json(
            &router,
            &token,
            "/api/devices/192.0.2.11/failure-investigations",
            serde_json::json!({"episode_id": episode_id, "destination": "10.0.0.9", "vrf": "default"}),
        )
        .await;
        assert_eq!(status, 200, "{case}: {response}");
        let native = &response["investigation"]["native_route_shadow_evidence"];
        assert_eq!(native["canonical_identity_validated"], true, "{case}");
        match case {
            "incompatible_clock" => assert_eq!(
                native["capture_time_qualification"],
                "unproven_capture_local_acquisition_clock_and_episode_source_event_clock_not_aligned"
            ),
            "stale_capture" => assert_eq!(
                native["capture_time_qualification"],
                "before_episode_opening_in_shared_synthetic_time_model_not_failure_time_evidence"
            ),
            "boundary_straddle" => assert_eq!(
                native["capture_time_qualification"],
                "temporally_unqualified_capture_straddles_uncertain_transition_boundary"
            ),
            "incomplete_population" => assert_eq!(
                response["investigation"]["evidence_class_outcomes"]["native_route_shadow_capture"],
                "malformed"
            ),
            "unresolved_recursive" => assert_ne!(
                native["resolution"]["resolution_state"]
                    .as_str()
                    .unwrap_or("missing"),
                "resolved"
            ),
            _ => unreachable!(),
        }
        assert_eq!(native["installed_forwarding_established"], false, "{case}");
        assert_eq!(native["measured_reachability_established"], false, "{case}");
    }
}

#[tokio::test]
async fn legacy_episode_reference_schema_is_incomplete_not_reinterpreted_or_rewritten() {
    let _oi6_serial = serialize_oi6_test().await;
    let (_dir, store, registry, router) = http_harness().await;
    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();
    let sqlite = registry.sqlite_store().expect("sqlite store");
    authorize_scope(&sqlite, SCOPE, "collector-a", DEVICE_IDENTITY);
    let (_, down) = seed_receipts(&sqlite);
    let episode_id = "episode-legacy-reference-schema";
    let mut ep = episode(episode_id, &down, "typed-interval-legacy");
    for evidence in ep
        .opening_evidence
        .iter_mut()
        .chain(ep.supporting_evidence.iter_mut())
    {
        evidence.collector_epoch.clear();
        evidence.collector_sequence = 0;
        evidence.authority_epoch = 0;
        evidence.authority_instance = 0;
        evidence.collector_session_generation = 0;
        evidence.execution_generation = 0;
        evidence.evidence_revision.clear();
    }
    let original_episode_json = serde_json::to_string(&ep).unwrap();
    write_episode_detection(&store, &ep).await;
    write_result_detection(
        &store,
        SCOPE,
        DEVICE_IDENTITY,
        episode_id,
        "recon-legacy-reference-schema",
        "legacy-pre-hardening-revision",
        150,
    )
    .await;
    assert!(
        bonsai::temporal_topology_reconciliation::episode_evidence_revision(&ep)
            .expect_err("legacy reference schema must fail closed")
            .reason_code
            == "oi4_episode_reference_schema_incomplete"
    );
    let (status, response) = post_json(
        &router,
        &token,
        "/api/devices/192.0.2.11/failure-investigations",
        serde_json::json!({"episode_id": episode_id, "destination": "10.0.0.9", "vrf": "default"}),
    )
    .await;
    assert_eq!(status, 200, "response={response}");
    let inv = &response["investigation"];
    assert_eq!(inv["outcome"], "completed_incomplete_evidence_chain");
    assert_eq!(
        inv["evidence_class_outcomes"]["oi5_temporal_reconciliation"],
        "unavailable_historical_qualification_incomplete"
    );
    assert!(
        inv["explicit_uncertainty"]["missing_prerequisites"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v
                == "oi4_episode_references_are_legacy_or_incomplete_for_current_revision_contract")
    );
    let rows = store
        .read_detections_filtered(
            4,
            Some(episode_id.into()),
            None,
            None,
            Some("interface_operational_episode".into()),
        )
        .await
        .unwrap();
    assert_eq!(
        rows[0].features_json, original_episode_json,
        "immutable legacy episode must not be rewritten"
    );
    let (status, list) = get_json(
        &router,
        &token,
        "/api/devices/192.0.2.11/failure-investigations?episode_id=episode-legacy-reference-schema",
    )
    .await;
    assert_eq!(status, 200, "list={list}");
    assert_eq!(list["results"].as_array().unwrap().len(), 1);
    assert_eq!(list["scan_complete"], true);
}

#[tokio::test]
async fn restricted_key_matrix_fail_closed_for_unrelatable_tenant_and_vrf_scopes() {
    let _oi6_serial = serialize_oi6_test().await;
    let (_dir, store, registry, router) = http_harness().await;
    let episode_id = "episode-oi6-restricted-matrix";
    let binding_id = seed_complete_evidence(&store, &registry, episode_id).await;
    let uri = "/api/devices/192.0.2.11/failure-investigations";
    let episodes_uri = "/api/devices/192.0.2.11/operational-episodes?limit=10";
    let body =
        serde_json::json!({"episode_id": episode_id, "destination": "10.0.0.9", "vrf": "default"});

    let mut write_keys = std::collections::HashMap::new();
    let mut read_keys = std::collections::HashMap::new();
    for (case, suffix) in [
        ("speaker_only", format!("speaker={DEVICE_IDENTITY}")),
        ("tenant_only", "tenant_id=acme".to_string()),
        ("vrf_only", "vrf_rd=65000:100".to_string()),
        (
            "speaker_tenant",
            format!("speaker={DEVICE_IDENTITY},tenant_id=acme"),
        ),
        (
            "speaker_vrf",
            format!("speaker={DEVICE_IDENTITY},vrf_rd=65000:100"),
        ),
        ("foreign_speaker", format!("speaker={FOREIGN_IDENTITY}")),
    ] {
        let (_, write_key) = store
            .auth_store
            .create_api_key(
                &format!("oi6-write-{case}"),
                &format!("routing:write:{suffix}"),
                0,
            )
            .unwrap();
        let (_, read_key) = store
            .auth_store
            .create_api_key(
                &format!("oi6-read-{case}"),
                &format!("routing:read:{suffix}"),
                0,
            )
            .unwrap();
        write_keys.insert(case, write_key);
        read_keys.insert(case, read_key);
    }

    for (case, expected_post, expected_get) in [
        ("speaker_only", 200, 200),
        ("tenant_only", 403, 403),
        ("vrf_only", 403, 403),
        ("speaker_tenant", 403, 403),
        ("speaker_vrf", 403, 403),
        ("foreign_speaker", 403, 403),
    ] {
        let (status, response) = post_json(&router, &write_keys[case], uri, body.clone()).await;
        assert_eq!(status, expected_post, "POST {case}: {response}");
        let (status, response) = get_json(&router, &read_keys[case], uri).await;
        assert_eq!(
            status, expected_get,
            "GET investigations {case}: {response}"
        );
        let (status, response) = get_json(&router, &read_keys[case], episodes_uri).await;
        assert_eq!(
            status, expected_get,
            "GET operational episodes {case}: {response}"
        );
        if status == 200 {
            assert_eq!(response["episodes"].as_array().unwrap().len(), 1);
            assert_eq!(response["episodes"][0]["episode_id"], episode_id);
        }
    }

    // Viewer sessions have read-only API authority, but not investigation-creation authority.
    store
        .auth_store
        .upsert_user(&bonsai::auth_store::AuthUser {
            username: "oi6-restricted-viewer".into(),
            password_hash: "test-verifier".into(),
            role: "viewer".into(),
            enabled: true,
            last_login_ns: 0,
            created_at_ns: 0,
            updated_at_ns: 0,
        })
        .expect("seed restricted-matrix viewer");
    let viewer = bonsai::http_server::mint_jwt("oi6-restricted-viewer", "viewer", &store)
        .await
        .unwrap();
    let (status, response) = get_json(&router, &viewer, episodes_uri).await;
    assert_eq!(status, 200, "viewer episodes read: {response}");
    assert_eq!(response["episodes"].as_array().unwrap().len(), 1);
    let (status, denied) = post_json(&router, &viewer, uri, body.clone()).await;
    assert_eq!(status, 403, "viewer create must remain denied: {denied}");

    // A row stored under the correct canonical device key but carrying a
    // conflicting canonical subject in its immutable payload is malformed and
    // excluded rather than reinterpreted as authorized evidence.
    let correct_subject =
        bonsai::telemetry::CanonicalOperationalSubject::new(SCOPE, DEVICE_IDENTITY)
            .unwrap()
            .encode();
    let conflicting_subject =
        bonsai::telemetry::CanonicalOperationalSubject::new(SCOPE, FOREIGN_IDENTITY)
            .unwrap()
            .encode();
    let mut conflicting_episode = episode(
        "episode-conflicting-canonical-subject",
        "conflicting-opening-evidence",
        "typed-interval-conflicting",
    );
    conflicting_episode.canonical_subject = conflicting_subject;
    let conflicting_features = serde_json::to_string(&conflicting_episode).unwrap();
    store
        .write_detection_with_identity(
            correct_subject,
            "interface_operational_episode".into(),
            "info".into(),
            conflicting_features,
            "[]".into(),
            0,
            100,
            String::new(),
            Vec::new(),
            Some("episode-conflicting-canonical-subject".into()),
        )
        .await
        .expect("write conflicting-subject fixture");
    let (status, exact_conflicting) = get_json(
        &router,
        &viewer,
        "/api/devices/192.0.2.11/operational-episodes?episode_id=episode-conflicting-canonical-subject&limit=1",
    )
    .await;
    assert_eq!(status, 200, "conflicting={exact_conflicting}");
    assert!(
        exact_conflicting["episodes"].as_array().unwrap().is_empty(),
        "conflicting canonical subject must fail closed: {exact_conflicting}"
    );
    assert!(
        exact_conflicting["unauthorized_or_foreign_rows_excluded"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    // A scoped speaker key must not become broad device authority: the same
    // correct-speaker key is denied at the foreign device endpoint.
    let (status, response) = post_json(
        &router,
        &write_keys["speaker_only"],
        "/api/devices/192.0.2.19/failure-investigations",
        body.clone(),
    )
    .await;
    assert_eq!(
        status, 403,
        "foreign device POST with scoped key: {response}"
    );

    for (case, scope, expect_success) in [
        (
            "speaker_only",
            bonsai::http_server::auth::RoutingAccessScope {
                speaker: Some("192.0.2.11".into()),
                ..Default::default()
            },
            true,
        ),
        (
            "tenant_only",
            bonsai::http_server::auth::RoutingAccessScope {
                tenant_id: Some("acme".into()),
                ..Default::default()
            },
            false,
        ),
        (
            "vrf_only",
            bonsai::http_server::auth::RoutingAccessScope {
                vrf_rd: Some("65000:100".into()),
                ..Default::default()
            },
            false,
        ),
        (
            "speaker_tenant",
            bonsai::http_server::auth::RoutingAccessScope {
                speaker: Some("192.0.2.11".into()),
                tenant_id: Some("acme".into()),
                ..Default::default()
            },
            false,
        ),
        (
            "speaker_vrf",
            bonsai::http_server::auth::RoutingAccessScope {
                speaker: Some("192.0.2.11".into()),
                vrf_rd: Some("65000:100".into()),
                ..Default::default()
            },
            false,
        ),
        (
            "foreign_speaker",
            bonsai::http_server::auth::RoutingAccessScope {
                speaker: Some("192.0.2.19".into()),
                ..Default::default()
            },
            false,
        ),
    ] {
        let result = bonsai::mcp_server::call_tool_with_store_and_routing(
            &store,
            None,
            "query_failure_investigations",
            &serde_json::json!({"device_address": "192.0.2.11", "episode_id": episode_id}),
            &bonsai::mcp_server::ToolExecutionContext {
                role: bonsai::http_server::auth::Role::ApiReadonly,
                scope: Some(scope),
                inventory_registry: Some(registry.clone()),
            },
        )
        .await;
        assert_eq!(result.is_ok(), expect_success, "MCP {case}: {result:?}");
    }

    registry
        .sqlite_store()
        .unwrap()
        .revoke_exporter_binding(&binding_id, "oi6-test")
        .expect("revoke operational binding");
    let (status, revoked) = get_json(&router, &viewer, episodes_uri).await;
    assert_eq!(status, 200, "revoked={revoked}");
    assert!(
        revoked["episodes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["episode_id"] != episode_id),
        "revoked operational authority must hide exact episode evidence: {revoked}"
    );
}

#[tokio::test]
async fn conflicting_operational_scope_binding_does_not_authorize_investigation() {
    let _oi6_serial = serialize_oi6_test().await;
    let (_dir, store, registry, router) = http_harness().await;
    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();
    let sqlite = registry.sqlite_store().expect("sqlite store");
    // Same operational scope and canonical inventory device, but a different
    // collector identity than the registered target. This is not current
    // acquisition authority for the target and must fail closed.
    authorize_scope(&sqlite, SCOPE, "collector-z", DEVICE_IDENTITY);
    let (_, down) = seed_receipts(&sqlite);
    let ep = episode(
        "episode-oi6-conflicting-scope",
        &down,
        "typed-interval-missing",
    );
    write_episode_detection(&store, &ep).await;
    let (status, response) = post_json(
        &router,
        &token,
        "/api/devices/192.0.2.11/failure-investigations",
        serde_json::json!({"episode_id": ep.episode_id, "destination": "10.0.0.9", "vrf": "default"}),
    )
    .await;
    assert_eq!(status, 403, "response={response}");
    assert_eq!(response["error"], "operational_scope_not_authorized");
}

#[tokio::test]
async fn evidence_identity_tracks_missing_receipt_availability_and_equal_time_oi5_selection_is_stable()
 {
    let _oi6_serial = serialize_oi6_test().await;
    let (_dir, store, registry, router) = http_harness().await;
    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();
    let sqlite = registry.sqlite_store().expect("sqlite store");
    authorize_scope(&sqlite, SCOPE, "collector-a", DEVICE_IDENTITY);
    let episode_id = "episode-oi6-identity-evolution";
    let metric_interval = "typed-interval-identity-evolution";
    seed_interface_projection(&store, &typed_metrics_json(metric_interval)).await;
    let opening = "co:00000000000000000000000000000002:0000000000000002".to_string();
    let ep = episode(episode_id, &opening, metric_interval);
    write_episode_detection(&store, &ep).await;
    let revision =
        bonsai::temporal_topology_reconciliation::episode_evidence_revision(&ep).unwrap();
    write_result_detection(
        &store,
        SCOPE,
        DEVICE_IDENTITY,
        episode_id,
        "recon-zz-fixture",
        &revision,
        150,
    )
    .await;
    bonsai::enrichment::native_routes::persist_observation(&store, &native_observation())
        .await
        .unwrap();
    let uri = "/api/devices/192.0.2.11/failure-investigations";
    let body =
        serde_json::json!({"episode_id": episode_id, "destination": "10.0.0.9", "vrf": "default"});
    let (status, missing_response) = post_json(&router, &token, uri, body.clone()).await;
    assert_eq!(status, 200, "missing_response={missing_response}");
    assert_eq!(
        missing_response["investigation"]["evidence_class_outcomes"]["opening_interface_receipt"],
        "missing"
    );

    seed_receipts(&sqlite);
    let (status, available_response) = post_json(&router, &token, uri, body.clone()).await;
    assert_eq!(status, 200, "available_response={available_response}");
    assert_eq!(
        available_response["investigation"]["evidence_class_outcomes"]["opening_interface_receipt"],
        "present_and_validated"
    );
    assert_ne!(
        missing_response["investigation"]["investigation_id"],
        available_response["investigation"]["investigation_id"],
        "missing-to-available evidence transition must produce distinct immutable identity"
    );

    // Equal-time valid OI-5 candidates use stable reconciliation identity,
    // never storage ordering, for deterministic selection.
    for reconciliation in ["recon-zz-equal-time", "recon-aa-equal-time"] {
        write_result_detection(
            &store,
            SCOPE,
            DEVICE_IDENTITY,
            episode_id,
            reconciliation,
            &revision,
            150,
        )
        .await;
    }
    let (status, equal_response) = post_json(&router, &token, uri, body.clone()).await;
    assert_eq!(status, 200, "equal_response={equal_response}");
    assert_eq!(
        equal_response["investigation"]["temporal_topology_reconciliation"]["reconciliation_id"],
        "recon-aa-equal-time"
    );
    let (status, repeat_response) = post_json(&router, &token, uri, body).await;
    assert_eq!(status, 200, "repeat_response={repeat_response}");
    assert_eq!(
        repeat_response["investigation"]["investigation_id"],
        equal_response["investigation"]["investigation_id"]
    );
}

#[tokio::test]
async fn unrelated_oi5_rows_do_not_change_episode_scan_disposition_or_identity() {
    let _oi6_serial = serialize_oi6_test().await;
    let (_dir, store, registry, router) = http_harness().await;
    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();
    let sqlite = registry.sqlite_store().expect("sqlite store");
    authorize_scope(&sqlite, SCOPE, "collector-a", DEVICE_IDENTITY);
    let (_, down) = seed_receipts(&sqlite);
    let metric_interval = "typed-interval-unrelated-scan";
    seed_interface_projection(&store, &typed_metrics_json(metric_interval)).await;
    let episode_id = "episode-oi6-unrelated-scan";
    let ep = episode(episode_id, &down, metric_interval);
    write_episode_detection(&store, &ep).await;
    bonsai::enrichment::native_routes::persist_observation(&store, &native_observation())
        .await
        .unwrap();
    let uri = "/api/devices/192.0.2.11/failure-investigations";
    let body =
        serde_json::json!({"episode_id": episode_id, "destination": "10.0.0.9", "vrf": "default"});
    let (status, before) = post_json(&router, &token, uri, body.clone()).await;
    assert_eq!(status, 200, "before={before}");
    assert_eq!(
        before["investigation"]["evidence_class_outcomes"]["oi5_temporal_reconciliation"],
        "missing"
    );

    for index in 0..=bonsai::deterministic_failure_investigation::MAX_OI5_ROWS_SCANNED {
        write_result_detection(
            &store,
            SCOPE,
            DEVICE_IDENTITY,
            &format!("unrelated-episode-{index}"),
            &format!("recon-unrelated-{index:03}"),
            "unrelated-revision",
            150 + i64::from(index),
        )
        .await;
    }
    let (status, after) = post_json(&router, &token, uri, body).await;
    assert_eq!(status, 200, "after={after}");
    assert_eq!(
        after["investigation"]["evidence_class_outcomes"]["oi5_temporal_reconciliation"], "missing",
        "unrelated rows must not turn another episode's bounded scan into truncation: {after}"
    );
    assert_eq!(
        before["investigation"]["investigation_id"], after["investigation"]["investigation_id"],
        "unrelated rows must not change immutable investigation identity"
    );
}

#[tokio::test]
async fn bounded_admission_rejects_excess_distinct_analysis_and_graph_population_write_is_serialized()
 {
    let _oi6_serial = serialize_oi6_test().await;
    let (_dir, store, registry, router) = http_harness().await;
    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();
    let episode_id = "episode-oi6-capacity";
    seed_complete_evidence(&store, &registry, episode_id).await;
    let uri = "/api/devices/192.0.2.11/failure-investigations";
    // Complete one-time auth-store migration before the concurrency probe;
    // otherwise simultaneous first-use migration failures would be framework
    // 503s rather than the OI-6 admission-control disposition under test.
    let (warm_status, warm_body) = get_json(&router, &token, &format!("{uri}?limit=1")).await;
    assert_eq!(warm_status, 200, "warmup query failed: {warm_body}");
    let mut tasks = Vec::new();
    for destination in ["10.0.0.9", "10.0.0.10", "10.0.0.11"] {
        let task_router = router.clone();
        let task_token = token.clone();
        tasks.push(tokio::spawn(async move {
            post_json(
                &task_router,
                &task_token,
                uri,
                serde_json::json!({"episode_id": episode_id, "destination": destination, "vrf": "default"}),
            )
            .await
        }));
    }
    let mut ok = 0usize;
    let mut capacity = 0usize;
    for task in tasks {
        let (status, response) = task.await.unwrap();
        if status == 200 {
            ok += 1;
        } else if status == 503 && response["error"] == "oi6_analysis_capacity_exhausted" {
            capacity += 1;
        } else {
            panic!("unexpected capacity response status={status} body={response}");
        }
    }
    assert_eq!(
        (ok, capacity),
        (2, 1),
        "two in-flight analyses, third rejected"
    );

    // Exercise the durable population admission primitive directly at a small
    // test ceiling. Use an independent synthetic identity so the two capacity
    // publications above do not consume this deliberately tiny test ceiling.
    let population_device = "inventory:lab:device:population-test";
    let device_address = CanonicalOperationalSubject::new(SCOPE, population_device)
        .unwrap()
        .encode();
    let mut writes = Vec::new();
    for index in 0..4usize {
        let write_store = store.clone();
        let write_address = device_address.clone();
        writes.push(tokio::spawn(async move {
            write_store
                .write_detection_with_identity_population_limit(
                    write_address,
                    bonsai::deterministic_failure_investigation::OI6_INVESTIGATION_RULE_ID.into(),
                    "info".into(),
                    serde_json::json!({"test_population": index}).to_string(),
                    "[]".into(),
                    0,
                    1,
                    String::new(),
                    Vec::new(),
                    Some(format!("population-test-{index}")),
                    population_device.into(),
                    2,
                )
                .await
        }));
    }
    let mut successes = 0usize;
    let mut ceiling_errors = 0usize;
    let mut first_success = None;
    for write in writes {
        match write.await.unwrap() {
            Ok(id) => {
                successes += 1;
                first_success.get_or_insert(id);
            }
            Err(err) if format!("{err:#}").contains("population bound exceeded") => {
                ceiling_errors += 1;
            }
            Err(err) => panic!("unexpected population write error: {err:#}"),
        }
    }
    assert_eq!((successes, ceiling_errors), (2, 2));
    let winner = first_success.expect("one successful stable id");
    let winner_index = winner
        .strip_prefix("population-test-")
        .and_then(|index| index.parse::<usize>().ok())
        .expect("population test id index");
    let retry = store
        .write_detection_with_identity_population_limit(
            device_address.clone(),
            bonsai::deterministic_failure_investigation::OI6_INVESTIGATION_RULE_ID.into(),
            "info".into(),
            serde_json::json!({"test_population": winner_index}).to_string(),
            "[]".into(),
            0,
            1,
            String::new(),
            Vec::new(),
            Some(winner.clone()),
            population_device.into(),
            2,
        )
        .await;
    assert!(
        retry.is_ok(),
        "exact same-id retry must remain permitted: {retry:?}"
    );
    let contradiction = store
        .write_detection_with_identity_population_limit(
            device_address,
            bonsai::deterministic_failure_investigation::OI6_INVESTIGATION_RULE_ID.into(),
            "info".into(),
            serde_json::json!({"test_population": "changed"}).to_string(),
            "[]".into(),
            0,
            1,
            String::new(),
            Vec::new(),
            Some(winner),
            population_device.into(),
            2,
        )
        .await;
    let contradiction = contradiction.expect_err("contradictory same-id content must fail");
    assert!(
        format!("{contradiction:#}").contains("contradictory detection content"),
        "unexpected contradiction error: {contradiction:#}"
    );

    // Cancellation of the awaiting caller must not roll back or orphan the
    // already-dispatched serialized blocking write. Poll once so the write is
    // dispatched, drop the future before completion, then observe the exact
    // stable row becoming durable independently of the cancelled caller.
    let cancellation_device = "inventory:lab:device:cancellation-test";
    let cancellation_id = "population-test-cancelled-caller".to_string();
    let mut cancelled_write = Box::pin(
        store.write_detection_with_identity_population_limit(
            CanonicalOperationalSubject::new(SCOPE, cancellation_device)
                .unwrap()
                .encode(),
            bonsai::deterministic_failure_investigation::OI6_INVESTIGATION_RULE_ID.into(),
            "info".into(),
            serde_json::json!({"test_population": "cancelled"}).to_string(),
            "[]".into(),
            0,
            1,
            String::new(),
            Vec::new(),
            Some(cancellation_id.clone()),
            cancellation_device.into(),
            3,
        ),
    );
    let waker = futures::task::noop_waker();
    let mut cx = std::task::Context::from_waker(&waker);
    assert!(matches!(
        std::future::Future::poll(cancelled_write.as_mut(), &mut cx),
        std::task::Poll::Pending
    ));
    drop(cancelled_write);
    let mut persisted = false;
    for _ in 0..40 {
        let rows = store
            .read_detections_filtered(
                4,
                Some(cancellation_id.clone()),
                None,
                None,
                Some(bonsai::deterministic_failure_investigation::OI6_INVESTIGATION_RULE_ID.into()),
            )
            .await
            .unwrap();
        if !rows.is_empty() {
            persisted = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        persisted,
        "cancelled caller must not prevent dispatched durable write"
    );
}

#[tokio::test]
async fn contradictory_episode_references_are_not_promoted_to_supporting_evidence() {
    let _oi6_serial = serialize_oi6_test().await;
    let (_dir, store, registry, router) = http_harness().await;
    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();
    let sqlite = registry.sqlite_store().expect("sqlite store");
    authorize_scope(&sqlite, SCOPE, "collector-a", DEVICE_IDENTITY);
    let (baseline, down) = seed_receipts(&sqlite);
    let metric_interval = "typed-interval-contradictory-preservation";
    seed_interface_projection(&store, &typed_metrics_json(metric_interval)).await;
    let episode_id = "episode-oi6-contradictory-preservation";
    let mut ep = episode(episode_id, &down, metric_interval);
    ep.contradictory_evidence.push(EpisodeEvidenceRef {
        evidence_id: baseline.clone(),
        evidence_ref: baseline.clone(),
        evidence_revision: String::new(),
        kind: EvidenceKind::InterfaceTransition,
        semantic_type: "interface_up".into(),
        source_type: "synthetic_fixture".into(),
        authority_class: "verified_core_acquisition_execution".into(),
        collector_epoch: "epoch-a".into(),
        collector_sequence: 1,
        authority_epoch: 1,
        authority_instance: 1,
        collector_session_generation: 1,
        execution_generation: 1,
        event_time_ns: 90,
        lifecycle: EvidenceLifecycle::InitialBaseline,
        relationship: "contradictory_observation".into(),
    });
    write_episode_detection(&store, &ep).await;
    let revision =
        bonsai::temporal_topology_reconciliation::episode_evidence_revision(&ep).unwrap();
    write_result_detection(
        &store,
        SCOPE,
        DEVICE_IDENTITY,
        episode_id,
        "recon-contradictory-preservation",
        &revision,
        150,
    )
    .await;
    bonsai::enrichment::native_routes::persist_observation(&store, &native_observation())
        .await
        .unwrap();
    let (status, response) = post_json(
        &router,
        &token,
        "/api/devices/192.0.2.11/failure-investigations",
        serde_json::json!({"episode_id": episode_id, "destination": "10.0.0.9", "vrf": "default"}),
    )
    .await;
    assert_eq!(status, 200, "response={response}");
    let inv = &response["investigation"];
    assert!(
        inv["counterevidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| {
                item["class"] == "durable_interface_observation_receipt_contradictory_evidence"
                    && item["evidence_id"] == baseline
            }),
        "contradictory receipt must retain counterevidence interpretation: {inv}"
    );
    assert!(
        !inv["supporting_evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["evidence_id"] == baseline),
        "contradictory receipt must not be promoted into supporting evidence: {inv}"
    );
    assert_eq!(
        inv["evidence_class_outcomes"]["interface_receipt_references"],
        "present_but_contradictory"
    );
    assert_eq!(inv["outcome"], "completed_incomplete_evidence_chain");
}

#[test]
fn bounded_request_contract_rejects_zone_suffixes_broad_vrfs_and_family_mismatch() {
    let base = bonsai::deterministic_failure_investigation::FailureInvestigationRequest {
        episode_id: "episode".into(),
        destination: "10.0.0.9".into(),
        vrf: "default".into(),
        afi_safi: None,
    };
    let mut zone = base.clone();
    zone.destination = "fe80::1%eth0".into();
    assert!(bonsai::deterministic_failure_investigation::validate_request(&zone).is_err());
    let mut broad_vrf = base.clone();
    broad_vrf.vrf = "tenant acme/*".into();
    assert!(bonsai::deterministic_failure_investigation::validate_request(&broad_vrf).is_err());
    let mut family = base.clone();
    family.afi_safi = Some("ipv6-unicast".into());
    assert!(bonsai::deterministic_failure_investigation::validate_request(&family).is_err());
    let mut long_destination = base;
    long_destination.destination = "1".repeat(129);
    assert!(
        bonsai::deterministic_failure_investigation::validate_request(&long_destination).is_err()
    );
}

#[tokio::test]
async fn serialized_response_byte_ceiling_omits_oversized_documents_explicitly() {
    let _oi6_serial = serialize_oi6_test().await;
    let (_dir, store, registry, router) = http_harness().await;
    let token = bonsai::http_server::mint_jwt("oi5-operator", "operator", &store)
        .await
        .unwrap();
    let sqlite = registry.sqlite_store().expect("sqlite store");
    authorize_scope(&sqlite, SCOPE, "collector-a", DEVICE_IDENTITY);
    let oversized_evidence_id = "x".repeat(5 * 1024 * 1024);
    let episode_id = "episode-oi6-response-ceiling";
    let ep = episode(episode_id, &oversized_evidence_id, "typed-interval-missing");
    write_episode_detection(&store, &ep).await;
    let uri = "/api/devices/192.0.2.11/failure-investigations";
    let (status, response) = post_json(
        &router,
        &token,
        uri,
        serde_json::json!({"episode_id": episode_id, "destination": "10.0.0.9", "vrf": "default"}),
    )
    .await;
    assert_eq!(status, 200, "response={response}");
    assert_eq!(response["response_truncated"], true);
    assert!(
        response.get("investigation").is_none(),
        "oversized investigation document must be omitted from POST response"
    );
    let investigation_id = response["investigation_id"]
        .as_str()
        .expect("stable id retained in truncated POST response")
        .to_string();
    assert!(investigation_id.starts_with("oi6-investigation-v1-"));

    let (status, list) = get_json(
        &router,
        &token,
        &format!("{uri}?investigation_id={investigation_id}"),
    )
    .await;
    assert_eq!(status, 200, "list metadata must remain bounded");
    assert_eq!(list["response_truncated"], true);
    assert!(
        list["results"].as_array().unwrap().is_empty(),
        "oversized row must be omitted rather than exceeding serialized GET budget"
    );
    assert_eq!(list["scan_complete"], true);
}
