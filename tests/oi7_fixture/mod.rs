//! Shared synthetic OI-4/OI-5/OI-6 fixture builders for browser acceptance tests.

//!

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

pub const DEVICE_IDENTITY: &str = "inventory:lab:device:frr1";
pub const FOREIGN_IDENTITY: &str = "inventory:lab:device:frr9";
pub const SCOPE: &str = "lab";

pub fn test_target() -> TargetConfig {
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

pub fn foreign_target() -> TargetConfig {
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

/// Establish the positive operational-scope -> inventory ownership mapping:
/// an active collector binding for the canonical inventory identity in the
/// episode's operational scope, matching the target's collector identity.
pub fn authorize_scope(sqlite: &SqliteStore, scope: &str, collector: &str, device: &str) -> String {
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

pub fn result_json(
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

pub async fn write_result_detection(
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

#[allow(deprecated)]
pub fn structured_oper_state_path_for(interface_name: &str) -> bonsai::proto::gnmi::Path {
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

pub fn receipt(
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

pub fn receipt_for(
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

pub fn seed_receipts(sqlite: &SqliteStore) -> (String, String) {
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
pub fn typed_metric_revision_fixture() -> String {
    // Independently calculated SHA-256 over the exact production revision
    // parts for this fixture: typed-interval-revision, finalized,
    // valid_monotonic_delta, empty utilization qualification, null rate,
    // JSON string delta "3", null utilization ratio, start 90 and end 100,
    // each NUL-separated. Hardcoding catches accidental contract drift.
    "84183ba3bb30f71c8e0e363e7b6737f27fa0306712ae2ed29df38baa564790e1".into()
}

pub fn typed_metrics_json(metric_interval: &str) -> String {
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

pub async fn seed_interface_projection_record(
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

pub async fn seed_interface_projection(store: &GraphStore, typed_metrics_json: &str) {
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

pub fn episode(episode_id: &str, opening_id: &str, metric_interval: &str) -> OperationalEpisode {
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

pub async fn write_episode_detection(store: &GraphStore, episode: &OperationalEpisode) {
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

pub fn native_observation() -> bonsai::enrichment::native_routes::StoredNativeRouteObservation {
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
