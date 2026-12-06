//! BN-024-04 operator API boundary for bounded native FRR interface evidence.
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use bonsai::{
    config::{GnmiSecurityMode, TargetConfig},
    enrichment::frr_interfaces::{
        CaptureEnvelopeAssemblyInput, FRR_INTERFACE_COMMAND, FRR_MAC_COMMAND, FRR_NEIGHBOR_COMMAND,
        FRR_VERSION_COMMAND, FRR_VLAN_COMMAND, RawAcquisitionBatchEnvelope, RawCaptureEnvelope,
        RawCommandCaptureEnvelope, StoredFrrInterfaceShadowObservation, VerifiedHostKey,
        canonical_device_id, invalidate_device_native_interface_state, latest_observation,
        observation_from_capture_envelope, observation_id, persist_degraded_observation,
        persist_observation,
    },
    graph::{ConfigItemRecord, GraphStore},
    http_server::{AppState, mint_jwt, router_from_state},
};
use serde_json::Value;
use sha2::Digest;
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

const ARTIFACT: &str =
    "quay.io/frrouting/frr@sha256:813497af103e972600f6161012b3bf2a2a1c5ea10d09cd1eacd74f1dc510a57b";

struct Harness {
    _dir: TempDir,
    store: Arc<GraphStore>,
    registry: Arc<bonsai::registry::ApiRegistry>,
    router: axum::Router,
}

async fn harness() -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let graph_path = dir.path().join("graph").to_string_lossy().into_owned();
    let store = Arc::new(GraphStore::open(&graph_path, 256 * 1024 * 1024).expect("open graph"));
    for (username, role) in [("bn024-viewer", "viewer"), ("bn024-operator", "operator")] {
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
            .expect("upsert user");
    }
    let state = AppState::new_minimal_with_runtime_dir(
        Arc::clone(&store),
        dir.path().to_str().expect("utf8 tempdir"),
    );
    let registry = Arc::clone(&state.registry);
    let router = router_from_state(state);
    Harness {
        _dir: dir,
        store,
        registry,
        router,
    }
}

async fn token(store: &GraphStore, user: &str, role: &str) -> String {
    mint_jwt(user, role, store).await.expect("mint jwt")
}

async fn set_app_config(store: &GraphStore, name: &str, value: &str) {
    store
        .upsert_config_item(ConfigItemRecord {
            id: format!("app-cfg-{name}"),
            config_class: "app_config".into(),
            vendor: String::new(),
            name: name.into(),
            version: "1".into(),
            content_json: value.into(),
            enabled: true,
            created_by: "bn02404-test".into(),
        })
        .await
        .expect("upsert app_config");
}

async fn scoped_routing_key(store: &GraphStore, name: &str, grant: &str) -> String {
    let (_, key) = store
        .auth_store
        .create_api_key(name, grant, 0)
        .expect("create scoped key");
    key
}

async fn request(
    router: &axum::Router,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(token) = bearer {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let body = if let Some(body) = body {
        req = req.header("content-type", "application/json");
        Body::from(body.to_string())
    } else {
        Body::empty()
    };
    let response = router
        .clone()
        .oneshot(req.body(body).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body bytes");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn request_text(
    router: &axum::Router,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
) -> (StatusCode, String) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(token) = bearer {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let response = router
        .clone()
        .oneshot(req.body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body bytes");
    (
        status,
        String::from_utf8(bytes.to_vec()).expect("utf8 body"),
    )
}

fn rfc3339_ns(ns: i64) -> String {
    chrono::DateTime::from_timestamp_nanos(ns).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn command_capture(
    key: &str,
    command: &str,
    output: &str,
    started_ns: i64,
    duration_ns: i64,
) -> RawCommandCaptureEnvelope {
    RawCommandCaptureEnvelope {
        command_key: key.into(),
        command: command.into(),
        outcome: "complete".into(),
        started_at: Some(rfc3339_ns(started_ns)),
        completed_at: Some(rfc3339_ns(started_ns + duration_ns)),
        started_at_ns: Some(started_ns),
        completed_at_ns: Some(started_ns + duration_ns),
        output: Some(output.into()),
        output_bytes: Some(output.len()),
        output_sha256: Some(sha256_text(output)),
        detail: None,
        stderr_bytes: None,
    }
}

/// Genuine replay envelope assembled in the exact shape emitted by the fixed
/// SSH helper. Command bytes are genuine read-only fixtures; the execution
/// timestamps are synthetic replay metadata and the resulting observation is
/// explicitly classified as replay, never live SSH acquisition.
fn production_raw_envelope(
    started_ns: i64,
    neighbor_output: &str,
    mac_output: &str,
    vlan_output: &str,
) -> RawCaptureEnvelope {
    // `started_ns` is the logical monotonic test ordering token. Replay
    // command intervals are placed slightly before it so current operational
    // analysis never treats synthetic replay timestamps as future evidence;
    // relative ordering between test captures is unchanged.
    let started_ns = started_ns - 1_500_000_000;
    let interface_output = include_str!("fixtures/bn024/l2-vertical/frr2-show-interface.json");
    let version_output =
        include_str!("fixtures/bn024/interface-frr-json/show-version-json-frr-10.6.1.json");
    let mut commands = std::collections::BTreeMap::new();
    commands.insert(
        "version".to_string(),
        command_capture(
            "version",
            FRR_VERSION_COMMAND,
            version_output,
            started_ns,
            100_000_000,
        ),
    );
    commands.insert(
        "interfaces".to_string(),
        command_capture(
            "interfaces",
            FRR_INTERFACE_COMMAND,
            interface_output,
            started_ns + 150_000_000,
            200_000_000,
        ),
    );
    commands.insert(
        "arpnd".to_string(),
        command_capture(
            "arpnd",
            FRR_NEIGHBOR_COMMAND,
            neighbor_output,
            started_ns + 400_000_000,
            100_000_000,
        ),
    );
    commands.insert(
        "mac".to_string(),
        command_capture(
            "mac",
            FRR_MAC_COMMAND,
            mac_output,
            started_ns + 550_000_000,
            100_000_000,
        ),
    );
    commands.insert(
        "vlan".to_string(),
        command_capture(
            "vlan",
            FRR_VLAN_COMMAND,
            vlan_output,
            started_ns + 700_000_000,
            100_000_000,
        ),
    );
    RawCaptureEnvelope {
        host: "172.100.208.12".into(),
        port: 22,
        transport: "verified_ssh_read_only_cli".into(),
        host_key: VerifiedHostKey {
            algorithm: "ssh-ed25519".into(),
            sha256: "SHA256:w/HyErTm6v1GknV7Mcae7K5xUMVnIVDvlFE5TfSoT1E".into(),
        },
        acquisition_batch: RawAcquisitionBatchEnvelope {
            started_at: rfc3339_ns(started_ns),
            started_at_ns: started_ns,
            completed_at: rfc3339_ns(started_ns + 900_000_000),
            completed_at_ns: started_ns + 900_000_000,
            deadline_seconds: 40,
            command_deadline_seconds: None,
            atomic_snapshot: false,
            approved_families: vec![
                "interfaces".into(),
                "arpnd".into(),
                "mac".into(),
                "vlan".into(),
            ],
        },
        commands,
        release_raw: Some("10.6.1_git".into()),
        device_hostname: Some("frr2".into()),
    }
}

fn production_evidence_from_raw(
    raw: RawCaptureEnvelope,
    started_ns: i64,
) -> StoredFrrInterfaceShadowObservation {
    observation_from_capture_envelope(
        raw,
        CaptureEnvelopeAssemblyInput {
            device_id: "containerlab:clab-bonsai-bn003-vrf-frr2".into(),
            device_address: "172.100.208.12".into(),
            collector_id: "bn02404-replay-test".into(),
            release_build: Some(ARTIFACT.into()),
            acquisition_started_at_ns: started_ns - 2_000_000_000,
            acquisition_classification: "genuine_fixture_replay_not_live_ssh".into(),
        },
    )
    .expect("production envelope assembly must produce persistable evidence")
}

fn production_evidence_with_outputs(
    started_ns: i64,
    neighbor_output: &str,
    mac_output: &str,
    vlan_output: &str,
) -> StoredFrrInterfaceShadowObservation {
    production_evidence_from_raw(
        production_raw_envelope(started_ns, neighbor_output, mac_output, vlan_output),
        started_ns,
    )
}

fn empty_l2_outputs() -> (&'static str, &'static str, &'static str) {
    (
        include_str!("fixtures/bn024/l2-vertical/frr2-ip-neigh-show.txt"),
        include_str!("fixtures/bn024/l2-vertical/frr2-bridge-fdb-show.txt"),
        include_str!("fixtures/bn024/l2-vertical/frr2-bridge-c-vlan-show.txt"),
    )
}

fn populated_l2_outputs() -> (&'static str, &'static str, &'static str) {
    (
        include_str!("fixtures/bn024/neighbor/cumulus-spine02-ip-neigh-show.txt"),
        include_str!("fixtures/bn024/neighbor/cumulus-leaf01-bridge-fdb-show.txt"),
        // No populated genuine Linux `bridge -c vlan show` fixture is currently
        // available. This small Linux-shaped populated VLAN context is
        // explicitly synthetic integration input; it is never represented as
        // live or genuine device evidence in the final qualification.
        "port              vlan-id  \neth0              10 PVID Egress Untagged\neth1              20\n",
    )
}

fn evidence() -> StoredFrrInterfaceShadowObservation {
    let (neighbor, mac, vlan) = empty_l2_outputs();
    production_evidence_with_outputs(bonsai::graph::common::now_ns(), neighbor, mac, vlan)
}

fn fresh_evidence() -> StoredFrrInterfaceShadowObservation {
    evidence()
}

fn resealed_fact_with_namespace(fact: &mut Value, namespace: &str) {
    let mut typed: bonsai::typed_facts::TypedFact =
        serde_json::from_value(fact.clone()).expect("decode typed fact");
    typed.subject.namespace = namespace.into();
    typed.seal();
    *fact = serde_json::to_value(typed).expect("encode resealed typed fact");
}

fn sha256_text(text: &str) -> String {
    hex::encode(sha2::Sha256::digest(text.as_bytes()))
}

/// Offline vertical-slice evidence shape built by running the real native
/// normalizers over the genuine captured Linux command outputs in
/// `tests/fixtures/bn024/l2-vertical`. The interface facts come from the
/// committed authorized-lab observation; the added family facts are generated
/// here rather than hand-written so schema validation and provenance remain
/// executable.
fn l2_vertical_evidence() -> StoredFrrInterfaceShadowObservation {
    evidence()
}

fn populated_l2_evidence() -> StoredFrrInterfaceShadowObservation {
    let (neighbor, mac, vlan) = populated_l2_outputs();
    production_evidence_with_outputs(bonsai::graph::common::now_ns(), neighbor, mac, vlan)
}

/// Explicitly synthetic coherent Linux operational relationships used only to
/// prove that the authorized API can consume the real forwarding-domain and
/// neighbor analyzers. Command shape and production normalization/persistence
/// are genuine; the interface-to-neighbor relationship is not represented as
/// live device evidence.
fn coherent_bridge_interface_output() -> String {
    let mut object: serde_json::Map<String, Value> = serde_json::from_str(include_str!(
        "fixtures/bn024/l2-vertical/frr2-show-interface.json"
    ))
    .expect("interface fixture object");
    let template = object
        .get("eth0")
        .expect("eth0 template")
        .as_object()
        .expect("interface object")
        .clone();
    let mut bond = template.clone();
    bond.insert("index".into(), serde_json::json!(10));
    bond.insert(
        "hardwareAddress".into(),
        serde_json::json!("52:54:00:00:13:01"),
    );
    bond.insert("ipAddresses".into(), serde_json::json!([]));
    bond.insert("interfaceSlaveType".into(), serde_json::json!("Bridge"));
    bond.insert("masterIfindex".into(), serde_json::json!(20));
    bond.remove("parentIfindex");
    let mut bridge = template;
    bridge.insert("index".into(), serde_json::json!(20));
    bridge.insert("type".into(), serde_json::json!("Bridge"));
    bridge.insert("interfaceType".into(), serde_json::json!("Bridge"));
    bridge.remove("parentIfindex");
    bridge.insert(
        "hardwareAddress".into(),
        serde_json::json!("52:54:00:00:13:ff"),
    );
    bridge.insert("ipAddresses".into(), serde_json::json!([]));
    bridge.insert("interfaceSlaveType".into(), serde_json::json!("None"));
    object.insert("bond01".into(), Value::Object(bond));
    object.insert("bridge".into(), Value::Object(bridge));
    Value::Object(object).to_string()
}

fn coherent_l2_evidence(started_ns: i64) -> StoredFrrInterfaceShadowObservation {
    let neighbor = "192.0.2.10 dev bond01 lladdr 52:54:00:d6:66:41 REACHABLE";
    let mac = include_str!("fixtures/bn024/neighbor/cumulus-leaf01-bridge-fdb-show.txt");
    let vlan = "port              vlan-id  \nbond01            13\n";
    let mut raw = production_raw_envelope(started_ns, neighbor, mac, vlan);
    let interface_output = coherent_bridge_interface_output();
    let interface = raw.commands.get_mut("interfaces").expect("interface slot");
    interface.output_bytes = Some(interface_output.len());
    interface.output_sha256 = Some(sha256_text(&interface_output));
    interface.output = Some(interface_output);
    production_evidence_from_raw(raw, started_ns)
}

fn target(address: &str, username: Option<String>, password: Option<String>) -> TargetConfig {
    TargetConfig {
        address: address.into(),
        enabled: true,
        vendor: Some("frr".into()),
        username,
        password,
        hostname: Some("frr2".into()),
        external_id: Some("containerlab:clab-bonsai-bn003-vrf-frr2".into()),
        software_build: Some(ARTIFACT.into()),
        ..Default::default()
    }
}

#[tokio::test]
async fn authorized_device_surface_exposes_bounded_shadow_evidence_and_staleness() {
    let h = harness().await;
    let observation = fresh_evidence();
    let address = observation.device_address.clone();
    h.registry
        .add_device_with_audit(target(&address, None, None), "bn02404-test", "test_add")
        .expect("register target");
    persist_observation(&h.store, &observation)
        .await
        .expect("persist genuine evidence shape");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let uri = format!("/api/devices/{address}/native-interfaces/frr");

    let (status, _) = request(&h.router, "GET", &uri, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = request(&h.router, "GET", &uri, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["promotion"], "shadow_only");
    assert_eq!(body["authoritative_projection"], "none");
    assert_eq!(body["freshness"], "fresh");
    assert_eq!(body["evidence"]["facts_emitted"], 6);
    assert_eq!(body["evidence"]["facts_validated"], 6);
    assert_eq!(
        body["evidence"]["interface_output_sha256"],
        "2909f0cbc8247d0ca94a2d7b844c8d5f3676f51371a9583b1314dc98a358f44f"
    );
    assert!(body["evidence"].get("raw_interface_json").is_none());
    assert!(body["evidence"].get("interface_diagnostics").is_none());
    assert!(body["evidence"].get("host_key").is_none());
    assert_eq!(
        body["evidence"]["interpretation_outcome"],
        "complete_usable"
    );
    assert_eq!(body["evidence"]["usable_entity_facts"], 6);
    let replay_error = persist_observation(&h.store, &observation)
        .await
        .expect_err("exact replay must not overwrite newer retained evidence");
    assert!(replay_error.to_string().contains("replayed"));

    // Viewer mutation is denied before any credential/device access. This is
    // the operator-facing denied state; the server remains the authority.
    let collect_uri = format!("{uri}/collect");
    let (status, _) = request(
        &h.router,
        "POST",
        &collect_uri,
        Some(&viewer),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (neighbor, mac, vlan) = empty_l2_outputs();
    // A stale presentation uses a separately constructed, internally
    // consistent historical capture. Mutating only the aggregate timestamp
    // would create contradictory command/fact timing and must fail validation.
    let h2 = harness().await;
    let aged = production_evidence_with_outputs(
        bonsai::graph::common::now_ns() - 2 * 3600 * 1_000_000_000,
        neighbor,
        mac,
        vlan,
    );
    h2.registry
        .add_device_with_audit(target(&address, None, None), "bn02404-test", "test_add")
        .expect("register aged target");
    persist_observation(&h2.store, &aged)
        .await
        .expect("persist aged evidence");
    let viewer2 = token(&h2.store, "bn024-viewer", "viewer").await;
    let (status, body) = request(&h2.router, "GET", &uri, Some(&viewer2), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["freshness"], "stale");
    assert!(body["age_seconds"].as_i64().unwrap() >= 7200);
}

#[tokio::test]
async fn scoped_authorization_and_failed_attempt_visibility_are_enforced() {
    let h = harness().await;
    let observation = fresh_evidence();
    let address = observation.device_address.clone();
    let device = target(&address, None, None);
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register target");
    persist_observation(&h.store, &observation)
        .await
        .expect("persist successful observation");

    let (_, wrong_write_key) = h
        .store
        .auth_store
        .create_api_key(
            "bn024-wrong-device-writer",
            "routing:write:speaker=192.0.2.254",
            0,
        )
        .expect("create wrong-device write key");
    let (_, write_key) = h
        .store
        .auth_store
        .create_api_key(
            "bn024-device-writer",
            &format!(
                "routing:write:speaker={}",
                device
                    .external_id
                    .as_deref()
                    .expect("canonical external id")
            ),
            0,
        )
        .expect("create device write key");
    let (_, address_scoped_write_key) = h
        .store
        .auth_store
        .create_api_key(
            "bn024-address-aliased-writer",
            &format!("routing:write:speaker={address}"),
            0,
        )
        .expect("create address-aliased write key");

    let (_, wrong_read_key) = h
        .store
        .auth_store
        .create_api_key(
            "bn024-wrong-device-reader",
            "routing:read:speaker=192.0.2.254",
            0,
        )
        .expect("create wrong-device read key");
    let (_, read_key) = h
        .store
        .auth_store
        .create_api_key(
            "bn024-device-reader",
            &format!(
                "routing:read:speaker={}",
                device
                    .external_id
                    .as_deref()
                    .expect("canonical external id")
            ),
            0,
        )
        .expect("create device read key");

    let base = format!("/api/devices/{address}/native-interfaces/frr");
    let collect = format!("{base}/collect");
    let (status, _) = request(&h.router, "GET", &base, Some(&wrong_read_key), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "wrong-device read scope");
    let (status, body) = request(&h.router, "GET", &base, Some(&read_key), None).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "device-scoped read must pass: {body}"
    );
    assert_eq!(body["acquisition"]["last_attempt_outcome"], "success");

    let (status, _) = request(
        &h.router,
        "POST",
        &collect,
        Some(&wrong_write_key),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "wrong-device collection scope"
    );
    let (status, _) = request(
        &h.router,
        "POST",
        &collect,
        Some(&address_scoped_write_key),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "an inventory address is not a substitute for canonical device identity"
    );
    // The correctly scoped writer reaches inventory/credential admission. This
    // fixture deliberately has no device credential, so it is refused before
    // any network contact; importantly the scope itself was accepted.
    let (status, _) = request(
        &h.router,
        "POST",
        &collect,
        Some(&write_key),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FAILED_DEPENDENCY);

    // A failed acquisition is explicit additive state: it neither replaces
    // nor refreshes the last successful shadow observation.
    bonsai::enrichment::frr_interfaces::record_acquisition_failure(
        &h.store,
        &device,
        observation.captured_at_ns + 1,
        "capture_transport_or_interpretation_failed",
        "fixed read-only capture or bounded interpretation failed",
    )
    .await
    .expect("record failure");
    let (status, body) = request(&h.router, "GET", &base, Some(&read_key), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "available");
    assert_eq!(body["acquisition"]["last_attempt_outcome"], "failed");
    assert_eq!(
        body["acquisition"]["last_successful_observation_id"],
        observation.observation_id
    );
    assert_eq!(
        body["evidence"]["captured_at_ns"],
        observation.captured_at_ns
    );

    // Ordering is acquisition-start based: an older result cannot overwrite a
    // newer retained observation merely because processing completed later.
    let (neighbor, mac, vlan) = empty_l2_outputs();
    let older = production_evidence_with_outputs(
        observation.capture_started_at_ns.saturating_sub(1),
        neighbor,
        mac,
        vlan,
    );
    let err = persist_observation(&h.store, &older)
        .await
        .expect_err("older acquisition-start result must be rejected");
    assert!(err.to_string().contains("stale or replayed"));

    // If no successful observation exists, the failed attempt is still an
    // explicit operator-visible state rather than an empty successful table.
    let failed_only = "192.0.2.99";
    let mut failed_target = target(failed_only, None, None);
    failed_target.external_id = None;
    failed_target.hostname = None;
    h.registry
        .add_device_with_audit(failed_target.clone(), "bn02404-test", "test_add")
        .expect("register failed-only target");
    bonsai::enrichment::frr_interfaces::record_acquisition_failure(
        &h.store,
        &failed_target,
        observation.capture_started_at_ns + 20,
        "capture_deadline",
        "fixed read-only capture exceeded its absolute deadline",
    )
    .await
    .expect("record failed-only attempt");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let failed_uri = format!("/api/devices/{failed_only}/native-interfaces/frr");
    let (status, body) = request(&h.router, "GET", &failed_uri, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "acquisition_failed");
    assert_eq!(body["evidence"], serde_json::Value::Null);
    assert_eq!(
        body["acquisition"]["last_failure_class"],
        "capture_deadline"
    );
}

#[tokio::test]
async fn invalid_stored_observation_is_not_presented_as_missing_evidence() {
    let h = harness().await;
    let observation = fresh_evidence();
    let address = observation.device_address.clone();
    let device = target(&address, None, None);
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register target");
    bonsai::enrichment::frr_interfaces::record_acquisition_failure(
        &h.store,
        &device,
        observation.capture_started_at_ns,
        "capture_failed",
        "prior failed attempt",
    )
    .await
    .expect("record acquisition state");
    h.store
        .upsert_config_item(ConfigItemRecord {
            id: observation.observation_id.clone(),
            config_class: "native_interface_shadow_observation".into(),
            vendor: "frr".into(),
            name: observation.device_id.clone(),
            version: "2".into(),
            content_json: "{\"corrupted\":true}".into(),
            enabled: true,
            created_by: "bn02404-test".into(),
        })
        .await
        .expect("seed corrupted stored observation");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let uri = format!("/api/devices/{address}/native-interfaces/frr");
    let (status, body) = request(&h.router, "GET", &uri, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["reason_code"], "stored_shadow_observation_invalid");
}

#[tokio::test]
async fn operator_surface_exposes_multifamily_coverage_and_bounded_l2_evidence() {
    let h = harness().await;
    let observation = l2_vertical_evidence();
    let address = observation.device_address.clone();
    h.registry
        .add_device_with_audit(target(&address, None, None), "bn02404-test", "test_add")
        .expect("register target");
    persist_observation(&h.store, &observation)
        .await
        .expect("persist multi-family evidence");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let uri = format!("/api/devices/{address}/native-interfaces/frr");
    let (status, body) = request(&h.router, "GET", &uri, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    assert_eq!(body["evidence"]["facts_emitted"], 6);
    assert_eq!(body["evidence"]["facts_validated"], 6);
    assert!(body["evidence"]["neighbor_output_sha256"].is_string());
    assert!(body["evidence"]["mac_output_sha256"].is_string());
    assert!(body["evidence"]["vlan_output_sha256"].is_string());
    assert_eq!(body["evidence"]["raw_neighbor_output_retained"], true);
    assert_eq!(body["evidence"]["raw_mac_output_retained"], true);
    assert_eq!(body["evidence"]["raw_vlan_output_retained"], true);
    assert!(body["evidence"].get("raw_neighbor_output").is_none());
    assert!(body["evidence"].get("raw_mac_output").is_none());
    assert!(body["evidence"].get("raw_vlan_output").is_none());

    let families = body["evidence"]["normalization_report"]["feature_families"]
        .as_array()
        .expect("feature-family coverage array");
    assert_eq!(families.len(), 4);
    let family = |name: &str| {
        families
            .iter()
            .find(|entry| entry["feature"] == name)
            .unwrap_or_else(|| panic!("missing feature family {name}"))
    };
    let arp = family("arpnd.linux_ip_neigh");
    assert_eq!(arp["facts_emitted"], 0);
    assert_eq!(arp["coverage"]["covered_fact_kind"], "arpnd.neighbor");
    assert_eq!(arp["coverage"]["positive_empty_population"], true);
    assert_eq!(arp["coverage"]["population_coverage"], "complete");
    let mac = family("mac.linux_bridge_fdb");
    assert_eq!(mac["facts_emitted"], 2);
    assert_eq!(mac["coverage"]["covered_fact_kind"], "mac.forwarding");
    assert_eq!(mac["coverage"]["positive_empty_population"], false);
    let vlan = family("vlan.linux_bridge_vlan");
    assert_eq!(vlan["facts_emitted"], 0);
    assert_eq!(vlan["coverage"]["covered_fact_kind"], "vlan.bridge_domain");
    assert_eq!(vlan["coverage"]["positive_empty_population"], true);

    let fact_kinds: Vec<_> = body["evidence"]["facts"]
        .as_array()
        .expect("facts array")
        .iter()
        .filter_map(|fact| fact["fact_kind"].as_str())
        .collect();
    assert!(fact_kinds.contains(&"interface.state"));
    assert!(fact_kinds.contains(&"mac.forwarding"));
    // Positive-empty ARP/VLAN populations are explicit coverage, not fabricated
    // empty entity rows and not evidence about each other's tables.
    assert!(!fact_kinds.contains(&"arpnd.neighbor"));
    assert!(!fact_kinds.contains(&"vlan.bridge_domain"));

    // The bounded operator assessment invokes the existing forwarding-domain
    // and interface-relationship analyzers, but the genuine Linux fixture is
    // ARP/VLAN positive-empty and does not establish a bridge domain. It must
    // therefore expose explicit unresolved prerequisites rather than invent a
    // positive neighbor correlation.
    let assessment = &body["l2_assessment"];
    assert_eq!(assessment["state"], "unresolved_prerequisites");
    assert_eq!(assessment["prerequisite_evidence"]["arpnd_facts"], 0);
    assert_eq!(assessment["prerequisite_evidence"]["mac_facts"], 2);
    assert_eq!(
        assessment["prerequisite_evidence"]["derived_domain_evidence"],
        0
    );
    assert!(assessment["forwarding_domain_derivation"]["report"].is_object());
    assert!(assessment["interface_relationships"].is_object());
    assert_eq!(assessment["authoritative_projection"], "none");
}

#[tokio::test]
async fn nonempty_vlan_facts_survive_production_construction_and_persistence() {
    let h = harness().await;
    let observation = populated_l2_evidence();
    let vlan_facts = observation
        .facts
        .iter()
        .filter(|fact| fact["fact_kind"] == "vlan.bridge_domain")
        .count();
    assert!(
        vlan_facts > 0,
        "populated Linux VLAN fixture must emit typed facts"
    );
    persist_observation(&h.store, &observation)
        .await
        .expect("nonempty multifamily VLAN evidence must pass persistence validation");
    let retained = latest_observation(&h.store, &target(&observation.device_address, None, None))
        .await
        .expect("retained populated observation");
    assert!(
        retained
            .facts
            .iter()
            .any(|fact| fact["fact_kind"] == "vlan.bridge_domain"
                && fact["subject"]["namespace"] == "forwarding")
    );

    let mut wrong_vlan_namespace = observation.clone();
    for fact in &mut wrong_vlan_namespace.facts {
        if fact["fact_kind"] == "vlan.bridge_domain" {
            resealed_fact_with_namespace(fact, "interface");
        }
    }
    let err = persist_observation(&h.store, &wrong_vlan_namespace)
        .await
        .expect_err("VLAN facts must not be admitted in the interface namespace");
    assert!(
        err.to_string().contains("identity mismatch")
            || err.to_string().contains("typed fact is undecodable"),
        "{err}"
    );

    let mut wrong_interface_namespace = observation.clone();
    for fact in &mut wrong_interface_namespace.facts {
        if fact["fact_kind"] == "interface.state" {
            resealed_fact_with_namespace(fact, "forwarding");
        }
    }
    let err = persist_observation(&h.store, &wrong_interface_namespace)
        .await
        .expect_err("interface facts must not be admitted in the forwarding namespace");
    assert!(
        err.to_string().contains("identity mismatch")
            || err.to_string().contains("typed fact is undecodable"),
        "{err}"
    );
}

#[tokio::test]
async fn tampered_family_coverage_and_raw_output_are_rejected() {
    let h = harness().await;
    let observation = populated_l2_evidence();

    let mut wrong_device_coverage = observation.clone();
    let vlan = wrong_device_coverage
        .family_states
        .iter_mut()
        .find(|state| state.fact_kind == "vlan.bridge_domain")
        .expect("vlan state");
    vlan.retained
        .as_mut()
        .expect("retained vlan")
        .coverage
        .as_mut()
        .expect("coverage")["device_id"] = serde_json::Value::String("other-device".into());
    let err = persist_observation(&h.store, &wrong_device_coverage)
        .await
        .expect_err("coverage bound to another device must be rejected");
    assert!(err.to_string().contains("coverage identity"), "{err}");

    let mut wrong_digest = observation.clone();
    wrong_digest.vlan_output_sha256 = Some("0".repeat(64));
    let err = persist_observation(&h.store, &wrong_digest)
        .await
        .expect_err("raw evidence digest tampering must be rejected");
    assert!(
        err.to_string().contains("raw-output identity mismatch"),
        "{err}"
    );

    let mut false_complete = observation.clone();
    let mac = false_complete
        .family_states
        .iter_mut()
        .find(|state| state.fact_kind == "mac.forwarding")
        .expect("mac state");
    let retained = mac.retained.as_mut().expect("retained mac");
    retained.retention_truncated = true;
    retained.facts_omitted_by_retention = 0;
    let err = persist_observation(&h.store, &false_complete)
        .await
        .expect_err("inconsistent retention accounting must be rejected");
    assert!(err.to_string().contains("retention accounting"), "{err}");
}

#[tokio::test]
async fn positive_empty_interface_population_is_coverage_not_a_fabricated_fact() {
    let h = harness().await;
    let (neighbor, mac, vlan) = empty_l2_outputs();
    let started = bonsai::graph::common::now_ns();
    let mut raw = production_raw_envelope(started, neighbor, mac, vlan);
    // Synthetic integration input in the exact FRR object shape: an empty
    // top-level interface map. It is not represented as genuine device
    // evidence; it exercises the positive-empty lifecycle boundary.
    let empty_interfaces = "{}";
    let interface = raw.commands.get_mut("interfaces").expect("interface slot");
    interface.output = Some(empty_interfaces.into());
    interface.output_bytes = Some(empty_interfaces.len());
    interface.output_sha256 = Some(sha256_text(empty_interfaces));
    let observation = production_evidence_from_raw(raw, started);
    let interface_state = observation
        .family_states
        .iter()
        .find(|state| state.fact_kind == "interface.state")
        .expect("interface state");
    let retained = interface_state
        .retained
        .as_ref()
        .expect("positive-empty interface evidence");
    assert!(retained.positive_empty_population);
    assert_eq!(retained.facts_retained, 0);
    assert!(
        !observation
            .facts
            .iter()
            .any(|fact| fact["fact_kind"] == "interface.state"),
        "positive-empty interface coverage must not fabricate an entity/status fact"
    );
    persist_observation(&h.store, &observation)
        .await
        .expect("positive-empty interface evidence must remain persistable bounded evidence");
}

#[tokio::test]
async fn failed_family_preserves_unrelated_last_good_and_positive_empty_can_replace_populated_vlan()
{
    let h = harness().await;
    let (neighbor, mac, vlan) = populated_l2_outputs();
    let started = bonsai::graph::common::now_ns();
    let first = production_evidence_with_outputs(started, neighbor, mac, vlan);
    let initial_arp_facts = first
        .facts
        .iter()
        .filter(|fact| fact["fact_kind"] == "arpnd.neighbor")
        .count();
    assert!(initial_arp_facts > 0);
    persist_observation(&h.store, &first)
        .await
        .expect("persist initial populated multifamily evidence");

    // ARP fails in the newer batch while interface/MAC/VLAN remain valid.
    let (empty_neighbor, empty_mac, empty_vlan) = empty_l2_outputs();
    let _ = (empty_neighbor, empty_mac);
    let mut raw = production_raw_envelope(started + 1_000, neighbor, mac, vlan);
    let arp = raw.commands.get_mut("arpnd").expect("arp slot");
    arp.outcome = "failed".into();
    arp.output = None;
    arp.output_bytes = None;
    arp.output_sha256 = None;
    arp.detail = Some("fixed read-only command failed".into());
    let second = production_evidence_from_raw(raw, started + 1_000);
    persist_observation(&h.store, &second)
        .await
        .expect("partial multifamily batch remains bounded usable evidence");
    let retained = latest_observation(&h.store, &target(&first.device_address, None, None))
        .await
        .expect("merged observation");
    let retained_arp_facts = retained
        .facts
        .iter()
        .filter(|fact| fact["fact_kind"] == "arpnd.neighbor")
        .count();
    assert_eq!(retained_arp_facts, initial_arp_facts);
    let arp_state = retained
        .family_states
        .iter()
        .find(|state| state.fact_kind == "arpnd.neighbor")
        .expect("arp family state");
    assert_eq!(arp_state.latest_attempt.outcome, "failed");
    assert_eq!(
        arp_state
            .retained
            .as_ref()
            .expect("last-good arp")
            .evidence_state,
        "stale_last_usable"
    );
    assert!(
        retained
            .facts
            .iter()
            .any(|fact| fact["fact_kind"] == "mac.forwarding")
    );

    // A later genuinely complete empty VLAN capture is valid replacement
    // evidence within the same scope and can supersede the populated VLAN set.
    let third = production_evidence_with_outputs(started + 2_000, neighbor, mac, empty_vlan);
    persist_observation(&h.store, &third)
        .await
        .expect("positive empty VLAN replacement must persist");
    let retained = latest_observation(&h.store, &target(&first.device_address, None, None))
        .await
        .expect("merged positive-empty observation");
    assert!(
        !retained
            .facts
            .iter()
            .any(|fact| fact["fact_kind"] == "vlan.bridge_domain")
    );
    let vlan_state = retained
        .family_states
        .iter()
        .find(|state| state.fact_kind == "vlan.bridge_domain")
        .expect("vlan family state");
    let vlan_retained = vlan_state
        .retained
        .as_ref()
        .expect("positive empty vlan state");
    assert_eq!(vlan_retained.evidence_state, "current");
    assert!(vlan_retained.positive_empty_population);
    assert_eq!(vlan_retained.facts_retained, 0);
}

#[test]
fn production_constructor_rejects_contradictory_mandatory_version_evidence() {
    let (neighbor, mac, vlan) = empty_l2_outputs();
    let started = bonsai::graph::common::now_ns();
    let mut raw = production_raw_envelope(started, neighbor, mac, vlan);
    raw.release_raw = Some("10.7".into());
    let err = observation_from_capture_envelope(
        raw,
        CaptureEnvelopeAssemblyInput {
            device_id: "containerlab:clab-bonsai-bn003-vrf-frr2".into(),
            device_address: "172.100.208.12".into(),
            collector_id: "bn02404-replay-test".into(),
            release_build: Some(ARTIFACT.into()),
            acquisition_started_at_ns: started - 2_000_000_000,
            acquisition_classification: "genuine_fixture_replay_not_live_ssh".into(),
        },
    )
    .expect_err("contradictory mandatory version evidence must be rejected");
    assert!(
        err.to_string().contains("version JSON contradicts"),
        "{err}"
    );
}

#[tokio::test]
async fn authorized_api_produces_positive_operational_neighbor_analysis() {
    let h = harness().await;
    let observation = coherent_l2_evidence(bonsai::graph::common::now_ns());
    let address = observation.device_address.clone();
    h.registry
        .add_device_with_audit(target(&address, None, None), "bn02404-test", "test_add")
        .expect("register target");
    persist_observation(&h.store, &observation)
        .await
        .expect("persist coherent operational evidence");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let uri = format!("/api/devices/{address}/native-interfaces/frr");
    let (status, body) = request(&h.router, "GET", &uri, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let assessment = &body["l2_assessment"];
    assert_eq!(assessment["state"], "available", "{assessment}");
    assert_eq!(assessment["analysis_mode"], "current_operational");
    assert!(
        assessment["forwarding_domain_derivation"]["derived_domain_evidence"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "{assessment}"
    );
    let reconciliation = &assessment["neighbor_reconciliation"];
    assert_eq!(
        reconciliation["arpnd_facts_considered"], 1,
        "{reconciliation}"
    );
    assert!(
        reconciliation["mac_facts_considered"].as_u64().unwrap_or(0) > 0,
        "{reconciliation}"
    );
    assert_eq!(
        reconciliation["outcome_counts"]["Consistent"], 1,
        "{reconciliation}"
    );
    assert_eq!(reconciliation["results"][0]["outcome"], "consistent");
}

#[tokio::test]
async fn newer_interface_evidence_does_not_refresh_older_retained_vlan_evidence() {
    let h = harness().await;
    let (neighbor, mac, vlan) = populated_l2_outputs();
    let started = bonsai::graph::common::now_ns();
    let first = production_evidence_with_outputs(started, neighbor, mac, vlan);
    let address = first.device_address.clone();
    let device = target(&address, None, None);
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register target");
    persist_observation(&h.store, &first)
        .await
        .expect("persist initial multifamily evidence");

    let mut raw = production_raw_envelope(started + 1_000, neighbor, mac, vlan);
    for key in ["arpnd", "mac", "vlan"] {
        let command = raw.commands.get_mut(key).expect("command slot");
        command.outcome = "failed".into();
        command.output = None;
        command.output_bytes = None;
        command.output_sha256 = None;
        command.detail = Some("fixed read-only command failed".into());
    }
    let second = production_evidence_from_raw(raw, started + 1_000);
    persist_observation(&h.store, &second)
        .await
        .expect("newer interface-only usable evidence must persist");
    let retained = latest_observation(&h.store, &device)
        .await
        .expect("merged observation");
    let interface_state = retained
        .family_states
        .iter()
        .find(|state| state.fact_kind == "interface.state")
        .expect("interface family");
    assert_eq!(
        interface_state
            .retained
            .as_ref()
            .expect("interface retained")
            .evidence_state,
        "current"
    );
    let vlan_state = retained
        .family_states
        .iter()
        .find(|state| state.fact_kind == "vlan.bridge_domain")
        .expect("vlan family");
    let vlan_retained = vlan_state.retained.as_ref().expect("retained vlan");
    assert_eq!(vlan_retained.evidence_state, "stale_last_usable");
    assert_eq!(vlan_retained.capture_id, first.capture_id);
    assert_eq!(vlan_state.latest_attempt.outcome, "failed");

    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let uri = format!("/api/devices/{address}/native-interfaces/frr");
    let (status, body) = request(&h.router, "GET", &uri, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let assessment = &body["l2_assessment"];
    assert_eq!(
        assessment["state"], "unresolved_prerequisites",
        "{assessment}"
    );
    assert!(
        assessment["family_lifecycle"]["excluded_families"]
            .as_array()
            .expect("excluded families")
            .iter()
            .any(|family| family["fact_kind"] == "vlan.bridge_domain"),
        "{assessment}"
    );
}

#[tokio::test]
async fn transport_failure_excludes_stale_last_good_from_current_operational_analysis() {
    let h = harness().await;
    let observation = coherent_l2_evidence(bonsai::graph::common::now_ns());
    let address = observation.device_address.clone();
    let device = target(&address, None, None);
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register target");
    persist_observation(&h.store, &observation)
        .await
        .expect("persist coherent operational evidence");
    bonsai::enrichment::frr_interfaces::record_acquisition_failure(
        &h.store,
        &device,
        observation.captured_at_ns + 1,
        "capture_transport_or_interpretation_failed",
        "newer transport attempt failed before family commands completed",
    )
    .await
    .expect("record newer transport failure");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let uri = format!("/api/devices/{address}/native-interfaces/frr");
    let (status, body) = request(&h.router, "GET", &uri, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let assessment = &body["l2_assessment"];
    assert_eq!(
        assessment["state"], "unresolved_prerequisites",
        "{assessment}"
    );
    assert_eq!(assessment["input_facts"], 0, "{assessment}");
    let excluded = assessment["family_lifecycle"]["excluded_families"]
        .as_array()
        .expect("excluded families");
    assert_eq!(excluded.len(), 4, "{assessment}");
    assert!(
        excluded
            .iter()
            .all(|family| family["evidence_state"] == "stale_last_usable"),
        "{assessment}"
    );
}

#[tokio::test]
async fn observation_older_than_operational_freshness_window_is_not_current_analysis() {
    let h = harness().await;
    let started = bonsai::graph::common::now_ns() - 400 * 1_000_000_000;
    let observation = coherent_l2_evidence(started);
    let address = observation.device_address.clone();
    h.registry
        .add_device_with_audit(target(&address, None, None), "bn02404-test", "test_add")
        .expect("register target");
    persist_observation(&h.store, &observation)
        .await
        .expect("persist old replay evidence");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let uri = format!("/api/devices/{address}/native-interfaces/frr");
    let (status, body) = request(&h.router, "GET", &uri, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let assessment = &body["l2_assessment"];
    assert_eq!(assessment["analysis_mode"], "current_operational");
    assert_eq!(
        assessment["state"], "unresolved_prerequisites",
        "{assessment}"
    );
    assert!(
        assessment["forwarding_domain_derivation"]["report"]["temporally_ineligible_facts"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "{assessment}"
    );
}

#[tokio::test]
async fn per_family_retention_truncation_is_explicit_and_does_not_starve_l2_families() {
    let h = harness().await;
    let base: serde_json::Map<String, Value> = serde_json::from_str(include_str!(
        "fixtures/bn024/l2-vertical/frr2-show-interface.json"
    ))
    .expect("interface fixture object");
    let template = base.get("eth0").expect("eth0 template").clone();
    let mut large = serde_json::Map::new();
    for index in 0..100u64 {
        let mut row = template.clone();
        row["index"] = serde_json::json!(index + 2);
        row["hardwareAddress"] = serde_json::json!(format!("02:00:00:00:00:{index:02x}"));
        row["ipAddresses"] = serde_json::json!([]);
        row.as_object_mut()
            .expect("interface row object")
            .remove("parentIfindex");
        large.insert(format!("eth{index}"), row);
    }
    let large_interface = Value::Object(large).to_string();
    let (neighbor, mac, vlan) = populated_l2_outputs();
    let started = bonsai::graph::common::now_ns();
    let mut raw = production_raw_envelope(started, neighbor, mac, vlan);
    let interface = raw.commands.get_mut("interfaces").expect("interface slot");
    interface.output = Some(large_interface.clone());
    interface.output_bytes = Some(large_interface.len());
    interface.output_sha256 = Some(sha256_text(&large_interface));
    let observation = production_evidence_from_raw(raw, started);

    let interface_state = observation
        .family_states
        .iter()
        .find(|state| state.fact_kind == "interface.state")
        .expect("interface family");
    let interface_retained = interface_state
        .retained
        .as_ref()
        .expect("interface retained");
    assert_eq!(interface_retained.facts_retained, 64);
    assert!(interface_retained.retention_truncated);
    assert!(interface_retained.facts_omitted_by_retention > 0);
    let coverage = interface_retained
        .coverage
        .as_ref()
        .expect("interface coverage");
    assert_eq!(
        coverage["population_coverage"], "complete",
        "source completeness remains distinct from bounded retained completeness"
    );
    assert_eq!(
        interface_state
            .latest_attempt
            .normalization_outcome
            .as_deref(),
        Some("partial_usable")
    );
    assert!(observation.fact_retention_truncated);
    assert!(
        observation
            .facts
            .iter()
            .any(|fact| fact["fact_kind"] == "mac.forwarding"),
        "per-family allocation must prevent interfaces starving MAC evidence"
    );
    assert!(
        observation
            .facts
            .iter()
            .any(|fact| fact["fact_kind"] == "vlan.bridge_domain"),
        "per-family allocation must prevent interfaces starving VLAN evidence"
    );
    persist_observation(&h.store, &observation)
        .await
        .expect("legitimately truncated multifamily evidence remains valid bounded evidence");
}

#[tokio::test]
async fn interface_failure_does_not_discard_independently_valid_l2_families() {
    let h = harness().await;
    let (neighbor, mac, vlan) = populated_l2_outputs();
    let started = bonsai::graph::common::now_ns();
    let mut raw = production_raw_envelope(started, neighbor, mac, vlan);
    let interface = raw.commands.get_mut("interfaces").expect("interface slot");
    interface.outcome = "unsupported".into();
    interface.output = None;
    interface.output_bytes = None;
    interface.output_sha256 = None;
    interface.detail = Some("interface command unsupported".into());
    let observation = production_evidence_from_raw(raw, started);
    assert_eq!(observation.interpretation_outcome, "partial_usable");
    persist_observation(&h.store, &observation)
        .await
        .expect("valid independent L2 families must persist despite interface failure");
    let retained = latest_observation(&h.store, &target(&observation.device_address, None, None))
        .await
        .expect("retained independent family evidence");
    assert!(
        !retained
            .facts
            .iter()
            .any(|fact| fact["fact_kind"] == "interface.state")
    );
    assert!(
        retained
            .facts
            .iter()
            .any(|fact| fact["fact_kind"] == "mac.forwarding")
    );
    assert!(
        retained
            .family_states
            .iter()
            .any(|state| state.fact_kind == "interface.state" && state.retained.is_none())
    );
}

#[tokio::test]
async fn shadow_observation_and_acquisition_state_survive_store_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let graph_path = dir.path().join("graph").to_string_lossy().into_owned();
    let observation = fresh_evidence();
    let address = observation.device_address.clone();
    {
        let store = Arc::new(GraphStore::open(&graph_path, 256 * 1024 * 1024).expect("open graph"));
        persist_observation(&store, &observation)
            .await
            .expect("persist observation");
    }

    let store = Arc::new(GraphStore::open(&graph_path, 256 * 1024 * 1024).expect("reopen graph"));
    let retained = bonsai::enrichment::frr_interfaces::latest_observation(
        &store,
        &target(&address, None, None),
    )
    .await
    .expect("shadow observation must survive restart");
    assert_eq!(retained.captured_at_ns, observation.captured_at_ns);
    assert_eq!(retained.facts_validated, observation.facts_validated);
    let acquisition = bonsai::enrichment::frr_interfaces::acquisition_state(
        &store,
        &target(&address, None, None),
    )
    .await
    .expect("decode acquisition state")
    .expect("acquisition state must survive restart");
    assert_eq!(acquisition.last_attempt_outcome, "success");
    assert_eq!(
        acquisition.last_successful_observation_id.as_deref(),
        Some(observation.observation_id.as_str())
    );
    let replay_error = persist_observation(&store, &observation)
        .await
        .expect_err("restart must not make replayed evidence current");
    assert!(replay_error.to_string().contains("replayed"));
}

#[tokio::test]
async fn canonical_identity_prevents_address_reuse_or_fact_transfer() {
    let h = harness().await;
    let observation = fresh_evidence();
    let address = observation.device_address.clone();
    let device_a = target(&address, None, None);
    persist_observation(&h.store, &observation)
        .await
        .expect("persist canonical evidence");

    let mut device_b = device_a.clone();
    device_b.external_id = Some("containerlab:replacement-device".into());
    assert_ne!(
        canonical_device_id(&device_a),
        canonical_device_id(&device_b)
    );
    let err = latest_observation(&h.store, &device_b)
        .await
        .expect_err("evidence for device A must not decode as device B evidence");
    assert!(err.to_string().contains("shadow evidence unavailable"));

    let retained = latest_observation(&h.store, &device_a)
        .await
        .expect("canonical owner evidence remains readable");
    assert_eq!(retained.device_id, canonical_device_id(&device_a));

    // A corrupted record whose top-level identity was rewritten to device B
    // still carries device A typed-fact subjects and must fail admission.
    let mut corrupted = observation.clone();
    corrupted.device_id = canonical_device_id(&device_b);
    corrupted.observation_id = observation_id(&corrupted.device_id, &corrupted.network_namespace);
    corrupted.session_epoch += 10;
    let err = persist_observation(&h.store, &corrupted)
        .await
        .expect_err("cross-device typed facts must be rejected");
    assert!(err.to_string().contains("identity mismatch"), "{err}");
}

#[tokio::test]
async fn concurrent_persistence_admits_newer_epoch_regardless_of_completion_order() {
    let h = harness().await;
    let base_started = bonsai::graph::common::now_ns();
    let (neighbor, mac, vlan) = empty_l2_outputs();
    let older = production_evidence_with_outputs(base_started, neighbor, mac, vlan);
    let newer = production_evidence_with_outputs(base_started + 1_000, neighbor, mac, vlan);

    let barrier = Arc::new(tokio::sync::Barrier::new(3));
    let mut tasks = Vec::new();
    for observation in [older.clone(), newer.clone()] {
        let store = Arc::clone(&h.store);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            persist_observation(&store, &observation).await
        }));
    }
    barrier.wait().await;
    let mut outcomes = Vec::new();
    for task in tasks {
        outcomes.push(task.await.expect("persistence task"));
    }
    assert!(
        outcomes[1].is_ok(),
        "newer epoch must always be admitted: {outcomes:?}"
    );
    // Whether the older writer won or lost the lock race, it can never remove
    // the newer epoch once that epoch has been admitted.
    let device = target(&newer.device_address, None, None);
    let retained = latest_observation(&h.store, &device)
        .await
        .expect("retained observation");
    assert_eq!(retained.session_epoch, newer.session_epoch);
}

#[tokio::test]
async fn stale_failure_success_and_exact_replay_are_fenced_at_persistence_boundary() {
    let h = harness().await;
    let (neighbor, mac, vlan) = empty_l2_outputs();
    let base_started = bonsai::graph::common::now_ns() - 100;
    let success = production_evidence_with_outputs(base_started, neighbor, mac, vlan);
    let device = target(&success.device_address, None, None);
    persist_observation(&h.store, &success)
        .await
        .expect("initial successful observation");

    // A failure from an acquisition that started before the admitted success
    // may finish later, but cannot overwrite the newer successful attempt.
    let err = bonsai::enrichment::frr_interfaces::record_acquisition_failure(
        &h.store,
        &device,
        success.capture_started_at_ns - 10,
        "capture_failed",
        "older capture finished after newer success",
    )
    .await
    .expect_err("older failure must be rejected at the persistence boundary");
    assert!(err.to_string().contains("stale or replayed"));
    let state = bonsai::enrichment::frr_interfaces::acquisition_state(&h.store, &device)
        .await
        .expect("decode state")
        .expect("state");
    assert_eq!(state.last_attempt_outcome, "success");

    // A newer failure is operator-visible while preserving the last usable
    // observation pointer.
    let newer_failure_started = success.captured_at_ns + 1;
    bonsai::enrichment::frr_interfaces::record_acquisition_failure(
        &h.store,
        &device,
        newer_failure_started,
        "capture_failed",
        "newer capture failed",
    )
    .await
    .expect("newer failure admitted");
    let state = bonsai::enrichment::frr_interfaces::acquisition_state(&h.store, &device)
        .await
        .expect("decode state")
        .expect("state");
    assert_eq!(state.last_attempt_outcome, "failed");
    assert_eq!(
        state.last_successful_observation_id.as_deref(),
        Some(success.observation_id.as_str())
    );

    // An older successful capture completing after that newer failure may be
    // retained as older usable evidence, but it must not erase the newer
    // latest-attempt failure.
    let older_success = production_evidence_with_outputs(base_started + 5, neighbor, mac, vlan);
    persist_observation(&h.store, &older_success)
        .await
        .expect("older usable evidence may be retained without altering latest failure");
    let state = bonsai::enrichment::frr_interfaces::acquisition_state(&h.store, &device)
        .await
        .expect("decode state")
        .expect("state");
    assert_eq!(state.last_attempt_outcome, "failed");
    assert_eq!(
        state.last_successful_capture_started_at_ns,
        Some(older_success.capture_started_at_ns)
    );

    // Repeating the exact same failure does not refresh freshness or attempt
    // metadata.
    let before = bonsai::enrichment::frr_interfaces::acquisition_state(&h.store, &device)
        .await
        .expect("decode state")
        .expect("state");
    let err = bonsai::enrichment::frr_interfaces::record_acquisition_failure(
        &h.store,
        &device,
        newer_failure_started,
        "capture_failed",
        "exact replay",
    )
    .await
    .expect_err("exact replayed failure must be rejected");
    assert!(err.to_string().contains("stale or replayed"));
    let after = bonsai::enrichment::frr_interfaces::acquisition_state(&h.store, &device)
        .await
        .expect("decode state")
        .expect("state");
    assert_eq!(
        after.last_attempt_started_at_ns,
        before.last_attempt_started_at_ns
    );
    assert_eq!(
        after.last_attempt_finished_at_ns,
        before.last_attempt_finished_at_ns
    );
}

#[tokio::test]
async fn degraded_interpretation_preserves_last_usable_evidence() {
    let h = harness().await;
    let observation = fresh_evidence();
    let device = target(&observation.device_address, None, None);
    persist_observation(&h.store, &observation)
        .await
        .expect("persist usable evidence");

    // A later batch whose independent family commands all failed is genuine
    // acquisition-attempt evidence, but it has no replacement populations and
    // therefore cannot erase the retained last-usable observation.
    let initial_logical_started = observation.session_epoch as i64 + 2_000_000_000;
    let started = initial_logical_started + 1_000;
    let (neighbor, mac, vlan) = empty_l2_outputs();
    let mut raw = production_raw_envelope(started, neighbor, mac, vlan);
    for key in ["interfaces", "arpnd", "mac", "vlan"] {
        let command = raw.commands.get_mut(key).expect("command slot");
        command.outcome = "failed".into();
        command.output = None;
        command.output_bytes = None;
        command.output_sha256 = None;
        command.detail = Some("fixed read-only command failed".into());
    }
    let degraded = production_evidence_from_raw(raw, started);
    assert_eq!(degraded.interpretation_outcome, "no_usable_records");
    assert_eq!(degraded.facts.len(), 0);

    let err = persist_observation(&h.store, &degraded)
        .await
        .expect_err("degraded payload must not enter the usable observation slot");
    assert!(
        err.to_string()
            .contains("cannot be admitted as usable evidence")
    );
    persist_degraded_observation(
        &h.store,
        &degraded,
        "capture_failed",
        "independent family command execution failed",
    )
    .await
    .expect("persist degraded attempt evidence");

    let retained = latest_observation(&h.store, &device)
        .await
        .expect("last usable evidence must survive degraded interpretation");
    assert_eq!(retained.session_epoch, observation.session_epoch);
    assert_eq!(retained.usable_entity_facts, 6);
    let state = bonsai::enrichment::frr_interfaces::acquisition_state(&h.store, &device)
        .await
        .expect("decode state")
        .expect("state");
    assert_eq!(state.last_attempt_outcome, "degraded");
    assert_eq!(
        state.last_interpretation_outcome.as_deref(),
        Some("no_usable_records")
    );
    assert_eq!(
        state.last_successful_observation_id.as_deref(),
        Some(observation.observation_id.as_str())
    );
}

#[tokio::test]
async fn pr89_interface_only_observation_remains_readable_replaceable_and_restart_safe() {
    let dir = tempfile::tempdir().expect("tempdir");
    let graph_path = dir.path().join("graph").to_string_lossy().into_owned();
    let started = bonsai::graph::common::now_ns() - 10_000;
    let modern_shape = production_evidence_with_outputs(
        started,
        include_str!("fixtures/bn024/l2-vertical/frr2-ip-neigh-show.txt"),
        include_str!("fixtures/bn024/l2-vertical/frr2-bridge-fdb-show.txt"),
        include_str!("fixtures/bn024/l2-vertical/frr2-bridge-c-vlan-show.txt"),
    );
    let device = target(&modern_shape.device_address, None, None);
    let interface_facts: Vec<Value> = modern_shape
        .facts
        .iter()
        .filter(|fact| fact["fact_kind"] == "interface.state")
        .cloned()
        .collect();
    assert!(!interface_facts.is_empty());

    // Transform the production shape back into the actual merged PR-89
    // interface-only storage contract: no multifamily commands, execution
    // slots, ingestion metadata or family lifecycle fields. In that contract
    // the interface command was the acquisition, so the observation completion
    // is the interface command completion rather than the later multifamily
    // batch boundary. Canonical identity, collector, original capture time,
    // interface facts, digest and acquisition ordering are preserved.
    let interface_completion = modern_shape
        .command_execution
        .iter()
        .find(|command| command.command_key == "interfaces")
        .expect("interface command execution")
        .clone();
    let mut legacy = serde_json::to_value(&modern_shape).expect("serialize shape");
    let object = legacy.as_object_mut().expect("observation object");
    object.insert(
        "acquisition_contract".into(),
        Value::String("frr_vtysh_show_interface_json".into()),
    );
    object.insert("facts".into(), Value::Array(interface_facts.clone()));
    object.insert(
        "facts_emitted".into(),
        serde_json::json!(interface_facts.len()),
    );
    object.insert(
        "facts_validated".into(),
        serde_json::json!(interface_facts.len()),
    );
    object.insert(
        "facts_retained".into(),
        serde_json::json!(interface_facts.len()),
    );
    object.insert(
        "usable_entity_facts".into(),
        serde_json::json!(interface_facts.len()),
    );
    object.insert("status_facts".into(), serde_json::json!(0));
    object.insert(
        "captured_at_ns".into(),
        serde_json::json!(interface_completion.completed_at_ns),
    );
    object.insert(
        "captured_at".into(),
        serde_json::json!(interface_completion.completed_at),
    );
    for key in [
        "neighbor_command",
        "mac_command",
        "vlan_command",
        "neighbor_output_sha256",
        "neighbor_output_bytes",
        "raw_neighbor_output",
        "raw_neighbor_output_omitted_reason",
        "mac_output_sha256",
        "mac_output_bytes",
        "raw_mac_output",
        "raw_mac_output_omitted_reason",
        "vlan_output_sha256",
        "vlan_output_bytes",
        "raw_vlan_output",
        "raw_vlan_output_omitted_reason",
        "ingested_at_ns",
        "ingested_at",
        "command_execution",
        "family_states",
    ] {
        object.remove(key);
    }
    if let Some(report) = object
        .get_mut("normalization_report")
        .and_then(Value::as_object_mut)
    {
        report.remove("feature_families");
    }

    {
        let store = Arc::new(GraphStore::open(&graph_path, 256 * 1024 * 1024).expect("open graph"));
        store
            .upsert_config_item(ConfigItemRecord {
                id: modern_shape.observation_id.clone(),
                config_class: "native_interface_shadow_observation".into(),
                vendor: "frr".into(),
                name: modern_shape.device_id.clone(),
                version: "1".into(),
                content_json: legacy.to_string(),
                enabled: true,
                created_by: "bn02404-upgrade-test".into(),
            })
            .await
            .expect("seed PR-89 interface-only record");

        let upgraded = latest_observation(&store, &device)
            .await
            .expect("PR-89 interface-only evidence must remain readable");
        assert_eq!(
            upgraded.capture_started_at_ns,
            modern_shape.capture_started_at_ns
        );
        assert_eq!(
            upgraded.captured_at_ns,
            interface_completion
                .completed_at_ns
                .expect("interface completion ns")
        );
        assert_eq!(
            upgraded.interface_output_sha256,
            modern_shape.interface_output_sha256
        );
        assert_eq!(
            upgraded
                .facts
                .iter()
                .filter(|fact| fact["fact_kind"] == "interface.state")
                .count(),
            interface_facts.len()
        );
        assert_eq!(upgraded.family_states.len(), 4);
        assert!(
            upgraded
                .family_states
                .iter()
                .any(|state| state.fact_kind == "interface.state" && state.retained.is_some())
        );
        for kind in ["arpnd.neighbor", "mac.forwarding", "vlan.bridge_domain"] {
            let state = upgraded
                .family_states
                .iter()
                .find(|state| state.fact_kind == kind)
                .expect("new family lifecycle");
            assert_eq!(state.latest_attempt.outcome, "not_attempted");
            assert!(state.retained.is_none());
        }

        let (neighbor, mac, vlan) = populated_l2_outputs();
        let replacement = production_evidence_with_outputs(started + 1_000, neighbor, mac, vlan);
        persist_observation(&store, &replacement)
            .await
            .expect("upgraded PR-89 record must be replaceable by multifamily evidence");
    }

    let store = Arc::new(GraphStore::open(&graph_path, 256 * 1024 * 1024).expect("reopen graph"));
    let retained = latest_observation(&store, &device)
        .await
        .expect("replacement must survive restart");
    assert_eq!(retained.family_states.len(), 4);
    assert!(
        retained
            .facts
            .iter()
            .any(|fact| fact["fact_kind"] == "mac.forwarding")
    );
    let acquisition = bonsai::enrichment::frr_interfaces::acquisition_state(&store, &device)
        .await
        .expect("decode acquisition state")
        .expect("acquisition state after restart");
    assert_eq!(acquisition.last_attempt_outcome, "success");
    let attempt = bonsai::enrichment::frr_interfaces::latest_attempt_evidence(&store, &device)
        .await
        .expect("decode latest attempt")
        .expect("latest attempt after restart");
    assert_eq!(attempt.family_states.len(), retained.family_states.len());
    for kind in [
        "interface.state",
        "arpnd.neighbor",
        "mac.forwarding",
        "vlan.bridge_domain",
    ] {
        let retained_state = retained
            .family_states
            .iter()
            .find(|state| state.fact_kind == kind)
            .expect("retained family");
        let attempt_state = attempt
            .family_states
            .iter()
            .find(|state| state.fact_kind == kind)
            .expect("attempt family");
        assert_eq!(retained_state.latest_attempt, attempt_state.latest_attempt);
        assert_eq!(retained_state.retained, attempt_state.retained);
    }
}

#[tokio::test]
async fn removal_invalidates_evidence_without_permanently_poisoning_identity() {
    let h = harness().await;
    let observation = fresh_evidence();
    let device = target(&observation.device_address, None, None);
    persist_observation(&h.store, &observation)
        .await
        .expect("persist evidence");
    let legacy_id = format!(
        "native-frr-interface-{}",
        hex::encode(sha2::Sha256::digest(device.primary_ip().as_bytes()))
    );
    h.store
        .upsert_config_item(ConfigItemRecord {
            id: legacy_id.clone(),
            config_class: "native_interface_shadow_observation".into(),
            vendor: "frr".into(),
            name: device.primary_ip().to_string(),
            version: "1".into(),
            content_json: format!("{{\"legacy\":\"{}\"}}", "x".repeat(160)),
            enabled: true,
            created_by: "bn02404-test".into(),
        })
        .await
        .expect("seed legacy address-keyed evidence");
    invalidate_device_native_interface_state(&h.store, &device)
        .await
        .expect("invalidate device native evidence");
    let legacy = h
        .store
        .get_config_item(&legacy_id)
        .await
        .expect("legacy point lookup")
        .expect("legacy tombstone");
    assert!(
        !legacy.enabled,
        "legacy address-keyed evidence is tombstoned"
    );
    let err = latest_observation(&h.store, &device)
        .await
        .expect_err("invalidated evidence must not be served");
    assert!(err.to_string().contains("shadow evidence unavailable"));

    // If the same canonical identity is deliberately re-registered later, a
    // new acquisition can write fresh evidence. The invalidated payload is not
    // resurrected; it is atomically replaced only by a newer validated result.
    let (neighbor, mac, vlan) = empty_l2_outputs();
    let observation = production_evidence_with_outputs(
        observation.capture_started_at_ns + 1,
        neighbor,
        mac,
        vlan,
    );
    persist_observation(&h.store, &observation)
        .await
        .expect("new validated acquisition after explicit re-registration");
    let retained = latest_observation(&h.store, &device)
        .await
        .expect("fresh evidence readable");
    assert_eq!(retained.session_epoch, observation.session_epoch);
}

/// Genuine end-to-end operator acceptance: production router auth and
/// inventory boundary, fixed verified SSH capture, exact-artifact registry
/// dispatch, typed-fact validation, persistence and authorized retrieval.
#[tokio::test]
#[ignore = "requires authorized live FRR lab, credential env and pinned SSH host key"]
async fn operator_collects_live_frr_shadow_evidence_through_production_api() {
    let host = std::env::var("BONSAI_FRR_LIVE_HOST").expect("live host");
    let username = std::env::var("BONSAI_FRR_LIVE_USERNAME").expect("live username");
    let password = std::env::var("BONSAI_FRR_LIVE_PASSWORD").expect("live password");
    let known_hosts = std::env::var("BONSAI_FRR_LIVE_KNOWN_HOSTS").expect("known hosts");
    let h = harness().await;
    h.store
        .upsert_config_item(ConfigItemRecord {
            id: "bn02404-native-cli-known-hosts".into(),
            config_class: "app_config".into(),
            vendor: String::new(),
            name: "native_cli_known_hosts".into(),
            version: "1".into(),
            content_json: known_hosts,
            enabled: true,
            created_by: "bn02404-test".into(),
        })
        .await
        .expect("pin known hosts");
    h.registry
        .add_device_with_audit(
            target(&host, Some(username), Some(password)),
            "bn02404-test",
            "test_add",
        )
        .expect("register live target");
    let operator = token(&h.store, "bn024-operator", "operator").await;
    let base = format!("/api/devices/{host}/native-interfaces/frr");
    let collect = format!("{base}/collect");
    let (status, body) = request(
        &h.router,
        "POST",
        &collect,
        Some(&operator),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["qualification"], "Qualified");
    assert_eq!(body["shadow_only"], true);
    assert_eq!(body["result"]["facts_emitted"], 6);
    assert_eq!(body["result"]["facts_validated"], 6);
    assert_eq!(body["result"]["usable_entity_facts"], 6);
    assert_eq!(body["result"]["interpretation_outcome"], "complete_usable");
    assert_eq!(
        body["result"]["interface_command"],
        "vtysh -c 'show interface json'"
    );
    assert_eq!(
        body["result"]["interface_output_sha256"],
        "b61b12df7142a9fcfacb4718eb9fc2b3210cd91a68122a87254dd093855c489a"
    );

    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let (status, body) = request(&h.router, "GET", &base, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["promotion"], "shadow_only");
    assert_eq!(body["evidence"]["facts_validated"], 6);
    assert_eq!(body["evidence"]["network_namespace"], "default");
    assert_eq!(
        body["evidence"]["network_namespace_evidence"],
        "fixed verified SSH session in device default network namespace; no namespace override"
    );
}

fn xrd_normalization() -> bonsai::xrd_interface_acquisition::XrdNormalizationSummary {
    bonsai::xrd_interface_acquisition::XrdNormalizationSummary {
        facts_emitted: 1,
        entities_emitted: 1,
        invalid_entities: 0,
        entities_omitted: 0,
        output_facts_omitted: 0,
        addresses_omitted: 0,
        merge_conflicts: 0,
        payload_state: None,
        normalizer_id: Some("xrd-openconfig-test".into()),
        parser_revision: Some("test".into()),
        mapping_revision: Some("test".into()),
        dispatch_profile_id: Some("xrd-test".into()),
        dispatch_profile_fingerprint: Some("test".into()),
        dispatch_qualification: Some("experimental".into()),
        qualification_limitations: Vec::new(),
        report: serde_json::json!({"facts_emitted": 1}),
    }
}

fn xrd_valid_fact(capture_id: &str, capture_sha256: &str, device_id: &str) -> serde_json::Value {
    use bonsai::typed_facts::{
        Completeness, EvidenceRef, FactPayload, FactSource, FactSubject, Lifecycle, Quality,
        TrustClass, TypedFact,
    };
    let fields = serde_json::json!({
        "interface_name": "MgmtEth0/RP0/CPU0/0",
        "administrative_state": {"state":"known","value":"up"},
        "operational_state": {"state":"known","value":"up"},
        "ifindex": {"state":"known","value":1},
        "interface_type": {"state":"known","value":"physical"},
        "mtu": {"state":"known","value":1514},
        "speed": {"state":"unknown"},
        "mac_address": {"state":"unknown"},
        "ip_addresses": {"state":"known","value":[]},
        "ipv6_addresses": {"state":"known","value":[]}
    });
    let mut fact = TypedFact {
        schema_version: bonsai::typed_facts::SCHEMA_VERSION,
        fact_id: String::new(),
        fact_kind: bonsai::interface_facts::FACT_KIND_INTERFACE_STATE.into(),
        subject: FactSubject {
            device_id: device_id.into(),
            scope: None,
            namespace: "interface".into(),
            network_namespace: Some("default".into()),
            entity: Some("MgmtEth0/RP0/CPU0/0".into()),
            vrf: None,
            afi_safi: None,
            plane: Some("operational".into()),
            interface_identity: None,
        },
        source: FactSource {
            collector_id: "bonsai-local".into(),
            source_kind: "gnmi_openconfig".into(),
            capture_id: capture_id.into(),
            session_epoch: 1,
            sequence: 0,
            exporter_id: None,
        },
        observed_at: "2026-01-01T00:00:00.000000001Z".into(),
        ingested_at: None,
        valid_from: None,
        valid_until: None,
        payload: FactPayload {
            produced_by: "native_xrd_openconfig".into(),
            parser_revision: bonsai::xrd_openconfig_interfaces::XRD_OC_PARSER_REVISION.into(),
            mapping_revision: Some(
                bonsai::xrd_openconfig_interfaces::XRD_OC_MAPPING_REVISION.into(),
            ),
            fields: Some(fields),
            state: None,
        },
        payload_sha256: String::new(),
        evidence_sha256: String::new(),
        quality: Quality {
            completeness: Completeness::Complete,
            missing_fields: vec![],
            notes: vec![],
        },
        trust: TrustClass::DeviceAsserted,
        authority: None,
        lifecycle: Lifecycle::Active,
        withdrawn_reason: None,
        superseded_by: None,
        lifecycle_changed_at: None,
        evidence: vec![EvidenceRef {
            kind: "raw_gnmi_subscribe_once".into(),
            sha256: capture_sha256.into(),
            locator: None,
        }],
    };
    fact.seal();
    serde_json::to_value(fact).expect("valid XRd fixture fact")
}

fn xrd_capture(
    capture_id: &str,
    outcome: &str,
    device_id: &str,
) -> bonsai::xrd_interface_acquisition::XrdCaptureResult {
    bonsai::xrd_interface_acquisition::XrdCaptureResult {
        capture_id: capture_id.into(),
        device_id: device_id.into(),
        device_address: "198.51.100.24:57400".into(),
        collector_id: "bonsai-local".into(),
        inventory_revision_ns: 1,
        execution_generation: None,
        profile: bonsai::xrd_interface_acquisition::XRD_INTERFACE_PROFILE.into(),
        acquisition_contract: bonsai::xrd_openconfig_interfaces::XRD_OC_ACQUISITION_CONTRACT.into(),
        subscription_path: bonsai::xrd_interface_acquisition::XRD_SUBSCRIPTION_PATH.into(),
        outcome: outcome.into(),
        failure_detail: None,
        started_at: "2026-01-01T00:00:00Z".into(),
        started_at_ns: 1,
        connected_at: Some("2026-01-01T00:00:00Z".into()),
        sync_at: Some("2026-01-01T00:00:01Z".into()),
        first_response_received_at: Some("2026-01-01T00:00:00Z".into()),
        first_response_received_at_ns: Some(1),
        last_response_received_at: Some("2026-01-01T00:00:01Z".into()),
        last_response_received_at_ns: Some(2),
        gnmi_version: Some("0.10.0".into()),
        advertised_model_revisions: [("openconfig-interfaces".to_string(), "3.0.0".to_string())]
            .into_iter()
            .collect(),
        transport_completed_at: Some("2026-01-01T00:00:01Z".into()),
        transport_completed_at_ns: Some(2),
        completed_at: "2026-01-01T00:00:01Z".into(),
        completed_at_ns: bonsai::graph::common::now_ns() as u64,
        response_count: 2,
        update_count: 1,
        capture_bytes: 100,
        protobuf_message_bytes: 0,
        capture_envelope_bytes: 0,
        capture_sha256: sha256_text(capture_id),
        exact_artifact: true,
        qualification_disposition: "experimental_exact_inventory_artifact_shadow".into(),
        model_revisions: [("openconfig-interfaces".to_string(), "3.0.0".to_string())]
            .into_iter()
            .collect(),
        normalization: Some(xrd_normalization()),
        completeness: bonsai::xrd_interface_acquisition::XrdCaptureCompleteness {
            transport_completion: "complete".into(),
            scoped_synchronization: "established".into(),
            normalization_outcome: "complete".into(),
            population_completeness: "complete".into(),
            field_coverage: "complete".into(),
            durable_publication: "not_attempted".into(),
            latest_usable_evidence: "usable_within_shadow_scope".into(),
        },
        typed_facts: vec![xrd_valid_fact(
            capture_id,
            &sha256_text(capture_id),
            device_id,
        )],
        shadow_only: true,
    }
}

fn xrd_target(address: &str, artifact: Option<&str>) -> TargetConfig {
    TargetConfig {
        address: address.into(),
        enabled: true,
        vendor: Some("xrd".into()),
        hostname: Some("xrd1".into()),
        external_id: Some("netbox:device:xrd1".into()),
        software_build: artifact.map(str::to_string),
        security: Some(GnmiSecurityMode::Plaintext),
        ..Default::default()
    }
}

#[tokio::test]
async fn xrd_openconfig_api_authorization_scope_and_shadow_retrieval_are_enforced() {
    let h = harness().await;
    let address = "198.51.100.24";
    let device = xrd_target(
        &format!("{address}:57400"),
        Some(bonsai::xrd_interface_acquisition::XRD_EXACT_ARTIFACT),
    );
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register xrd target");
    let canonical = bonsai::xrd_interface_acquisition::canonical_device_id(&device);
    let capture = xrd_capture("xrd-api-cap", "completed_within_scope", &canonical);
    bonsai::xrd_interface_acquisition::persist_capture_evidence(&h.store, &capture)
        .await
        .expect("persist xrd evidence");

    let base = format!("/api/devices/{address}/native-interfaces/xrd-openconfig");
    let collect = format!("{base}/collect");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let (status, _) = request(&h.router, "GET", &base, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = request(&h.router, "GET", &base, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["promotion"], "shadow_only");
    assert_eq!(body["authoritative_projection"], "none");
    assert_eq!(
        body["evidence"]["latest_capture"]["capture_id"],
        "xrd-api-cap"
    );
    assert_eq!(body["support"]["exact_inventory_artifact"], true);

    let assessment_uri = format!("/api/devices/{address}/native-interfaces/assessment");
    let (status, assessment) =
        request(&h.router, "GET", &assessment_uri, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::OK, "{assessment}");
    assert_eq!(assessment["vendor"], "cisco.xrd");
    assert_eq!(assessment["feature_states"]["interface_state"], "available");
    assert_eq!(
        assessment["feature_states"]["lldp_adjacency"],
        "unsupported_no_native_lldp_population"
    );
    assert!(
        assessment["envelopes"]
            .as_array()
            .expect("envelopes")
            .iter()
            .any(|envelope| {
                envelope["evidence_family"] == "interfaces"
                    && envelope["clock_qualification"]["alignment"] == "unknown_offset"
            }),
        "XRd interface evidence must use the shared clock-qualified envelope: {assessment}"
    );
    assert!(
        assessment["assessment"]["interfaces"]
            .as_array()
            .expect("interfaces")
            .iter()
            .any(|row| row["canonical_interface"] == "MgmtEth0/RP0/CPU0/0"),
        "validated XRd interface fact must be summarized: {assessment}"
    );
    assert_eq!(assessment["authoritative_projection"], "none");

    let (_, wrong_read_key) = h
        .store
        .auth_store
        .create_api_key(
            "xrd-wrong-reader",
            "routing:read:speaker=netbox:device:other",
            0,
        )
        .expect("wrong reader");
    let (_, read_key) = h
        .store
        .auth_store
        .create_api_key(
            "xrd-reader",
            &format!("routing:read:speaker={canonical}"),
            0,
        )
        .expect("reader");
    let (_, wrong_write_key) = h
        .store
        .auth_store
        .create_api_key(
            "xrd-wrong-writer",
            "routing:write:speaker=netbox:device:other",
            0,
        )
        .expect("wrong writer");
    let (_, write_key) = h
        .store
        .auth_store
        .create_api_key(
            "xrd-writer",
            &format!("routing:write:speaker={canonical}"),
            0,
        )
        .expect("writer");

    let tenant_only = scoped_routing_key(
        &h.store,
        "xrd-tenant-only",
        "routing:read:tenant_id=tenant-a",
    )
    .await;
    let vrf_only =
        scoped_routing_key(&h.store, "xrd-vrf-only", "routing:read:vrf_rd=65000:100").await;
    let speaker_tenant = scoped_routing_key(
        &h.store,
        "xrd-speaker-tenant",
        &format!("routing:read:speaker={canonical},tenant_id=tenant-a"),
    )
    .await;
    let speaker_vrf = scoped_routing_key(
        &h.store,
        "xrd-speaker-vrf",
        &format!("routing:read:speaker={canonical},vrf_rd=65000:100"),
    )
    .await;
    let operator_speaker = scoped_routing_key(
        &h.store,
        "xrd-operator-speaker",
        &format!("routing:write:speaker={canonical}"),
    )
    .await;

    // Default ownership compatibility is audit-only. Tenant/VRF axes stripped
    // from the effective scope must still fail closed through the original grant.
    for (name, key) in [
        ("tenant-only", &tenant_only),
        ("vrf-only", &vrf_only),
        ("speaker+tenant", &speaker_tenant),
        ("speaker+vrf", &speaker_vrf),
    ] {
        let (status, body) = request(&h.router, "GET", &base, Some(key), None).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "audit-only {name} key must not become unrestricted native access: {body}"
        );
    }
    let (status, body) = request(&h.router, "GET", &base, Some(&operator_speaker), None).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "speaker-only operator can read: {body}"
    );

    // Strict mode must preserve speaker-only access and continue to deny the
    // unsupported ownership combinations rather than changing architecture.
    set_app_config(&h.store, "ownership_access_mode", "strict").await;
    let (status, body) = request(&h.router, "GET", &base, Some(&read_key), None).await;
    assert_eq!(status, StatusCode::OK, "strict speaker-only read: {body}");
    for (name, key) in [
        ("tenant-only", &tenant_only),
        ("vrf-only", &vrf_only),
        ("speaker+tenant", &speaker_tenant),
        ("speaker+vrf", &speaker_vrf),
    ] {
        let (status, body) = request(&h.router, "GET", &base, Some(key), None).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "strict {name} key must fail closed: {body}"
        );
    }
    set_app_config(&h.store, "ownership_access_mode", "audit_only").await;

    let (status, _) = request(&h.router, "GET", &base, Some(&wrong_read_key), None).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "foreign speaker read must fail closed"
    );
    let (status, _) = request(&h.router, "GET", &base, Some(&read_key), None).await;
    assert_eq!(status, StatusCode::OK, "authorized speaker read");
    let (status, _) = request(
        &h.router,
        "POST",
        &collect,
        Some(&viewer),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "viewer cannot collect");
    let (status, _) = request(
        &h.router,
        "POST",
        &collect,
        Some(&wrong_write_key),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "foreign speaker collect must fail closed"
    );

    // Make the exact artifact unsupported before invoking the authorized writer:
    // the authorization/scope path is exercised and the profile boundary fails
    // closed before any network acquisition.
    let mut unsupported = device.clone();
    unsupported.software_build = Some("ios-xr/xrd-control-plane:24.4.1".into());
    h.registry
        .update_device_with_audit(unsupported, "bn02404-test", "test_update")
        .expect("update artifact");
    let (status, body) = request(
        &h.router,
        "POST",
        &collect,
        Some(&write_key),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["capture"]["outcome"], "unsupported_profile");
}

fn xrd_selected(path: &str, origin: &str) -> bonsai::config::SelectedSubscriptionPath {
    bonsai::config::SelectedSubscriptionPath {
        path: path.into(),
        origin: origin.into(),
        provenance: "bn02404-test".into(),
        mode: "on_change".into(),
        sample_interval_ns: 0,
        rationale: "authority regression".into(),
        optional: false,
    }
}

struct HeldGnmi {
    requests: Arc<std::sync::Mutex<Vec<bonsai::proto::gnmi::SubscribeRequest>>>,
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

#[tonic::async_trait]
impl bonsai::proto::gnmi::g_nmi_server::GNmi for HeldGnmi {
    async fn capabilities(
        &self,
        _request: tonic::Request<bonsai::proto::gnmi::CapabilityRequest>,
    ) -> Result<tonic::Response<bonsai::proto::gnmi::CapabilityResponse>, tonic::Status> {
        let model = |name: &str, version: &str| bonsai::proto::gnmi::ModelData {
            name: name.into(),
            organization: "controlled-authority-test".into(),
            version: version.into(),
        };
        Ok(tonic::Response::new(
            bonsai::proto::gnmi::CapabilityResponse {
                supported_models: vec![
                    model("openconfig-interfaces", "3.0.0"),
                    model("openconfig-if-ip", "3.5.0"),
                    model("openconfig-if-ethernet", "2.12.1"),
                    model("cisco-xr-openconfig-interfaces-deviations", "2024-02-21"),
                ],
                supported_encodings: vec![bonsai::proto::gnmi::Encoding::JsonIetf as i32],
                g_nmi_version: "0.10.0".into(),
                ..Default::default()
            },
        ))
    }

    type SubscribeStream = tokio_stream::wrappers::ReceiverStream<
        Result<bonsai::proto::gnmi::SubscribeResponse, tonic::Status>,
    >;

    async fn subscribe(
        &self,
        request: tonic::Request<tonic::Streaming<bonsai::proto::gnmi::SubscribeRequest>>,
    ) -> Result<tonic::Response<Self::SubscribeStream>, tonic::Status> {
        let mut inbound = request.into_inner();
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let requests = Arc::clone(&self.requests);
        let started = Arc::clone(&self.started);
        let release = Arc::clone(&self.release);
        tokio::spawn(async move {
            if let Ok(Some(first)) = inbound.message().await {
                requests.lock().expect("requests lock").push(first);
                started.notify_one();
                release.notified().await;
                let _ = tx
                    .send(Ok(bonsai::proto::gnmi::SubscribeResponse {
                        response: Some(
                            bonsai::proto::gnmi::subscribe_response::Response::SyncResponse(true),
                        ),
                        extension: Vec::new(),
                    }))
                    .await;
            }
        });
        Ok(tonic::Response::new(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        ))
    }

    async fn get(
        &self,
        _request: tonic::Request<bonsai::proto::gnmi::GetRequest>,
    ) -> Result<tonic::Response<bonsai::proto::gnmi::GetResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("get"))
    }

    async fn set(
        &self,
        _request: tonic::Request<bonsai::proto::gnmi::SetRequest>,
    ) -> Result<tonic::Response<bonsai::proto::gnmi::SetResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("set"))
    }
}

async fn start_held_gnmi() -> (
    String,
    Arc<tokio::sync::Notify>,
    Arc<tokio::sync::Notify>,
    Arc<std::sync::Mutex<Vec<bonsai::proto::gnmi::SubscribeRequest>>>,
) {
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let service = HeldGnmi {
        requests: Arc::clone(&requests),
        started: Arc::clone(&started),
        release: Arc::clone(&release),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind controlled gNMI");
    let address = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(bonsai::proto::gnmi::g_nmi_server::GNmiServer::new(service))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .expect("controlled gNMI server");
    });
    (address, started, release, requests)
}

fn xrd_fixed_selected() -> bonsai::config::SelectedSubscriptionPath {
    xrd_selected("/interfaces/interface[name=*]", "openconfig-interfaces")
}

async fn post_xrd_collect_owned(
    router: axum::Router,
    address: String,
    key: String,
) -> (StatusCode, Value) {
    request(
        &router,
        "POST",
        &format!("/api/devices/{address}/native-interfaces/xrd-openconfig/collect"),
        Some(&key),
        Some(serde_json::json!({})),
    )
    .await
}

async fn setup_inflight_xrd_collect(
    scenario: &str,
) -> (
    Harness,
    String,
    String,
    Arc<tokio::sync::Notify>,
    Arc<tokio::sync::Notify>,
    tokio::task::JoinHandle<(StatusCode, Value)>,
) {
    let h = harness().await;
    let (gnmi_address, started, release, _) = start_held_gnmi().await;
    let mut device = xrd_target(
        &gnmi_address,
        Some(bonsai::xrd_interface_acquisition::XRD_EXACT_ARTIFACT),
    );
    device.hostname = Some(format!("xrd-inflight-{scenario}"));
    device.external_id = Some(format!("netbox:device:xrd-inflight-{scenario}"));
    device.acquisition = bonsai::config::AcquisitionMode::Explicit;
    device.selected_paths = vec![xrd_fixed_selected()];
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register in-flight target");
    let canonical = bonsai::xrd_interface_acquisition::canonical_device_id(&device);
    let key = scoped_routing_key(
        &h.store,
        &format!("xrd-inflight-{scenario}"),
        &format!("routing:write:speaker={canonical}"),
    )
    .await;
    let without_port = gnmi_address
        .rsplit_once(':')
        .map(|(host, _)| host.to_string())
        .unwrap_or_else(|| gnmi_address.clone());
    let task = tokio::spawn(post_xrd_collect_owned(
        h.router.clone(),
        without_port,
        key.clone(),
    ));
    tokio::time::timeout(std::time::Duration::from_secs(3), started.notified())
        .await
        .expect("controlled Subscribe request started");
    (h, canonical, key, started, release, task)
}

fn schema_binding_config() -> bonsai::config::SchemaBindingConfig {
    bonsai::config::SchemaBindingConfig {
        mode: "schema_bound".into(),
        schema_id: "schema".into(),
        snapshot_id: 1,
        evidence_fingerprint: "evidence".into(),
        plan_id: "plan".into(),
        binding_fingerprint: "binding".into(),
        approval_revision: 1,
        approved_by: "test".into(),
        approved_at_ns: 1,
        ..Default::default()
    }
}

fn activate_fixed_schema_authority(h: &Harness, address: &str) {
    let current = h
        .registry
        .get_device(address)
        .expect("lookup current schema target")
        .expect("current schema target");
    let canonical = bonsai::xrd_interface_acquisition::canonical_device_id(&current);
    let mut bound = current.clone();
    bound.acquisition = bonsai::config::AcquisitionMode::Explicit;
    bound.selected_paths = vec![xrd_fixed_selected()];
    bound.schema_binding = Some(schema_binding_config());
    let now = bonsai::graph::common::now_ns();
    let record = bonsai::sqlite_store::SchemaBindingRecord {
        device_key: canonical,
        device_address: bound.address.clone(),
        mode: "schema_bound".into(),
        policy_json: "{}".into(),
        approved_plan_json: Some(
            serde_json::json!({"selected_paths": bound.selected_paths}).to_string(),
        ),
        approval_revision: 1,
        approval_fingerprint: Some("approval".into()),
        state: "active".into(),
        approved_by: Some("test".into()),
        approved_at_ns: Some(now),
        revoked_by: None,
        revoked_at_ns: None,
        revoke_reason: None,
        created_at_ns: now,
        updated_at_ns: now,
    };
    h.registry
        .activate_schema_binding(
            bound,
            record,
            0,
            current.updated_at_ns,
            "bn02404-test",
            "test_activate_schema_binding",
            None,
        )
        .expect("activate schema-bound authority");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xrd_openconfig_inflight_effective_authority_fencing_is_exact() {
    let (h, canonical, _key, _started, release, task) = setup_inflight_xrd_collect("drop").await;
    let address = h
        .registry
        .list_all_targets()
        .expect("targets")
        .first()
        .expect("target")
        .address
        .clone();
    h.registry
        .add_override(bonsai::registry::PathOverride {
            scope: bonsai::registry::OverrideScope::Device(address.clone()),
            path: "/interfaces/interface[name=*]".into(),
            action: bonsai::registry::OverrideAction::Drop,
            sample_interval_s: None,
            optional: None,
            created_at_ns: 1,
            created_by: "bn02404-test".into(),
        })
        .expect("drop fixed path in flight");
    release.notify_one();
    let (status, body) = task.await.expect("collect task");
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["capture"]["outcome"], "authorization_denied", "{body}");
    assert!(
        body["capture"]["failure_detail"]
            .as_str()
            .unwrap_or_default()
            .contains("effective acquisition authority"),
        "{body}"
    );
    assert_eq!(
        body["capture"]["typed_facts"].as_array().map(Vec::len),
        Some(0)
    );

    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let host = address.rsplit_once(':').map(|(v, _)| v).unwrap_or(&address);
    let (status, retained) = request(
        &h.router,
        "GET",
        &format!("/api/devices/{host}/native-interfaces/xrd-openconfig"),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retained}");
    assert_eq!(
        retained["state"], "no_usable_retained_evidence",
        "{retained}"
    );
    assert!(retained["evidence"].is_null(), "{retained}");
    assert_eq!(
        retained["latest_attempt"]["capture"]["outcome"], "authorization_denied",
        "{retained}"
    );
    assert_eq!(
        retained["latest_attempt"]["device_id"], canonical,
        "{retained}"
    );

    // Unrelated authority-surface churn does not alter the fixed-path witness
    // fingerprint and therefore must not invalidate an otherwise authorized
    // capture. Run it after the first controlled capture has fully released
    // its admission permit: the production non-queueing global bound is two,
    // and concurrent held captures would be artificial test interference.
    let (h, _canonical, _key, _started, release, task) =
        setup_inflight_xrd_collect("unrelated").await;
    let address = h
        .registry
        .list_all_targets()
        .expect("targets")
        .first()
        .expect("target")
        .address
        .clone();
    h.registry
        .add_override(bonsai::registry::PathOverride {
            scope: bonsai::registry::OverrideScope::Device(address.clone()),
            path: "/system".into(),
            action: bonsai::registry::OverrideAction::Add,
            sample_interval_s: Some(10),
            optional: Some(true),
            created_at_ns: 1,
            created_by: "bn02404-test".into(),
        })
        .expect("add unrelated path in flight");
    release.notify_one();
    let (status, body) = task.await.expect("collect task");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["capture"]["outcome"], "completed_within_scope",
        "unrelated override churn must not invalidate the fixed-path witness fingerprint: {body}"
    );

    // Schema approval is part of the same effective authority snapshot. Hold
    // the controlled Subscribe stream, revoke the approval in flight, then
    // prove the acquired bytes are not admitted as authorized usable evidence.
    let h = harness().await;
    let (gnmi_address, started, release, _requests) = start_held_gnmi().await;
    let mut device = xrd_target(
        &gnmi_address,
        Some(bonsai::xrd_interface_acquisition::XRD_EXACT_ARTIFACT),
    );
    device.hostname = Some("xrd-inflight-schema".into());
    device.external_id = Some("netbox:device:xrd-inflight-schema".into());
    device.acquisition = bonsai::config::AcquisitionMode::Explicit;
    device.selected_paths = vec![xrd_fixed_selected()];
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register schema in-flight target");
    activate_fixed_schema_authority(&h, &gnmi_address);
    let authorized = h
        .registry
        .get_device(&gnmi_address)
        .expect("lookup authorized schema target")
        .expect("authorized schema target");
    let canonical = bonsai::xrd_interface_acquisition::canonical_device_id(&authorized);
    let key = scoped_routing_key(
        &h.store,
        "xrd-inflight-schema",
        &format!("routing:write:speaker={canonical}"),
    )
    .await;
    let without_port = gnmi_address
        .rsplit_once(':')
        .map(|(host, _)| host.to_string())
        .unwrap_or_else(|| gnmi_address.clone());
    let task = tokio::spawn(post_xrd_collect_owned(h.router.clone(), without_port, key));
    tokio::time::timeout(std::time::Duration::from_secs(3), started.notified())
        .await
        .expect("schema-controlled Subscribe request started");
    h.registry
        .revoke_schema_binding(
            &gnmi_address,
            "bn02404-test",
            "in-flight schema revocation",
            "test_revoke_schema_binding",
        )
        .expect("revoke schema authority in flight")
        .expect("active schema authority existed");
    release.notify_one();
    let (status, body) = task.await.expect("schema collect task");
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["capture"]["outcome"], "authorization_denied", "{body}");
    assert_eq!(
        body["capture"]["typed_facts"].as_array().map(Vec::len),
        Some(0),
        "schema-revoked transport facts must not be disclosed as authorized evidence: {body}"
    );
}

#[tokio::test]
async fn xrd_openconfig_collect_follows_inventory_acquisition_authority() {
    let h = harness().await;
    let address = "127.0.0.1";
    let mut device = xrd_target(
        &format!("{address}:1"),
        Some(bonsai::xrd_interface_acquisition::XRD_EXACT_ARTIFACT),
    );
    device.acquisition = bonsai::config::AcquisitionMode::Disabled;
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register authority target");
    let canonical = bonsai::xrd_interface_acquisition::canonical_device_id(&device);
    let write_key = scoped_routing_key(
        &h.store,
        "xrd-authority-writer",
        &format!("routing:write:speaker={canonical}"),
    )
    .await;
    let collect = format!("/api/devices/{address}/native-interfaces/xrd-openconfig/collect");
    let post = |key: &str| {
        let router = h.router.clone();
        let collect = collect.clone();
        let key = key.to_string();
        async move {
            request(
                &router,
                "POST",
                &collect,
                Some(&key),
                Some(serde_json::json!({})),
            )
            .await
        }
    };

    let (status, body) = post(&write_key).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["capture"]["outcome"], "authorization_denied");
    assert!(
        body["capture"]["failure_detail"]
            .as_str()
            .unwrap_or_default()
            .contains("disabled"),
        "{body}"
    );

    device.acquisition = bonsai::config::AcquisitionMode::Explicit;
    device.selected_paths = vec![xrd_selected("/system", "openconfig-system")];
    h.registry
        .update_device_with_audit(device.clone(), "bn02404-test", "exclude fixed path")
        .expect("exclude fixed path");
    let (status, body) = post(&write_key).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["capture"]["outcome"], "authorization_denied");
    assert!(
        body["capture"]["failure_detail"]
            .as_str()
            .unwrap_or_default()
            .contains("does not authorize"),
        "{body}"
    );

    device.selected_paths = vec![xrd_selected(
        "/interfaces/interface[name=*]",
        "openconfig-interfaces",
    )];
    h.registry
        .update_device_with_audit(device.clone(), "bn02404-test", "approve fixed path")
        .expect("approve fixed path");
    let (status, body) = post(&write_key).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_ne!(
        body["capture"]["outcome"], "authorization_denied",
        "approved explicit fixed path must reach caller-authorized acquisition rather than fail at plan admission: {body}"
    );

    // Commit and then revoke a schema-bound approval through the real
    // registry/SQLite authority path. Corrupted authority shapes are covered
    // by the focused library unit; this HTTP regression uses the production
    // activation/revocation mechanism rather than weakening device-mutation
    // invariants.
    let current = h
        .registry
        .get_device(&format!("{address}:1"))
        .expect("lookup current authority target")
        .expect("current authority target");
    let canonical = bonsai::xrd_interface_acquisition::canonical_device_id(&current);
    let mut bound = current.clone();
    bound.acquisition = bonsai::config::AcquisitionMode::Explicit;
    bound.selected_paths = vec![xrd_selected(
        "/interfaces/interface[name=*]",
        "openconfig-interfaces",
    )];
    bound.schema_binding = Some(bonsai::config::SchemaBindingConfig {
        mode: "schema_bound".into(),
        schema_id: "schema".into(),
        snapshot_id: 1,
        evidence_fingerprint: "evidence".into(),
        plan_id: "plan".into(),
        binding_fingerprint: "binding".into(),
        approval_revision: 1,
        approved_by: "test".into(),
        approved_at_ns: 1,
        ..Default::default()
    });
    let now = bonsai::graph::common::now_ns();
    let record = bonsai::sqlite_store::SchemaBindingRecord {
        device_key: canonical,
        device_address: bound.address.clone(),
        mode: "schema_bound".into(),
        policy_json: "{}".into(),
        approved_plan_json: Some(
            serde_json::json!({"selected_paths": bound.selected_paths}).to_string(),
        ),
        approval_revision: 1,
        approval_fingerprint: Some("approval".into()),
        state: "active".into(),
        approved_by: Some("test".into()),
        approved_at_ns: Some(now),
        revoked_by: None,
        revoked_at_ns: None,
        revoke_reason: None,
        created_at_ns: now,
        updated_at_ns: now,
    };
    h.registry
        .activate_schema_binding(
            bound,
            record,
            0,
            current.updated_at_ns,
            "bn02404-test",
            "test_activate_schema_binding",
            None,
        )
        .expect("activate schema-bound authority");
    let (status, body) = post(&write_key).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_ne!(
        body["capture"]["outcome"], "authorization_denied",
        "active schema-bound approval of the fixed path must reach caller-authorized acquisition: {body}"
    );

    let revoked = h
        .registry
        .revoke_schema_binding(
            &format!("{address}:1"),
            "bn02404-test",
            "test revocation",
            "test_revoke_schema_binding",
        )
        .expect("revoke schema-bound authority")
        .expect("binding existed");
    assert_eq!(
        revoked.acquisition,
        bonsai::config::AcquisitionMode::Disabled
    );
    assert!(revoked.schema_binding.is_none());
    let (status, body) = post(&write_key).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["capture"]["outcome"], "authorization_denied");
    assert!(
        body["capture"]["failure_detail"]
            .as_str()
            .unwrap_or_default()
            .contains("disabled"),
        "revoked approval must not retain Subscribe authority: {body}"
    );
}

#[tokio::test]
async fn native_assessment_api_input_budget_is_total_and_explicitly_incomplete() {
    let h = harness().await;
    let address = "198.51.100.29";
    let device = xrd_target(
        &format!("{address}:57400"),
        Some(bonsai::xrd_interface_acquisition::XRD_EXACT_ARTIFACT),
    );
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register xrd budget target");
    let canonical = bonsai::xrd_interface_acquisition::canonical_device_id(&device);
    let mut capture = xrd_capture("xrd-budget-cap", "completed_within_scope", &canonical);
    let base_fact: bonsai::typed_facts::TypedFact = serde_json::from_value(xrd_valid_fact(
        "xrd-budget-cap",
        &sha256_text("xrd-budget-cap"),
        &canonical,
    ))
    .expect("decode budget fixture fact");
    capture.typed_facts = (0..2_050usize)
        .map(|index| {
            let mut fact = base_fact.clone();
            let name = format!("GigabitEthernet0/0/0/{index}");
            fact.subject.entity = Some(name.clone());
            fact.payload
                .fields
                .as_mut()
                .expect("interface payload fields")["interface_name"] =
                serde_json::Value::String(name);
            fact.seal();
            serde_json::to_value(fact).expect("serialize budget fact")
        })
        .collect();
    capture.response_count = capture.typed_facts.len();
    capture.update_count = capture.typed_facts.len();
    bonsai::xrd_interface_acquisition::persist_capture_evidence(&h.store, &capture)
        .await
        .expect("persist oversized xrd evidence");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let (status, body) = request(
        &h.router,
        "GET",
        &format!("/api/devices/{address}/native-interfaces/assessment"),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "incomplete_bounded_scan", "{body}");
    assert_eq!(body["output_truncated"], true, "{body}");
    assert_eq!(body["resource_bounds"]["max_input_facts"], 2048, "{body}");
    assert_eq!(body["resource_bounds"]["input_facts_omitted"], 2, "{body}");
    assert!(
        body["assessment"]["limitations"]
            .as_array()
            .expect("limitations")
            .iter()
            .any(|v| v
                .as_str()
                .is_some_and(|s| s.contains("bounded API input omitted 2 retained facts"))),
        "{body}"
    );
}

#[tokio::test]
async fn xrd_openconfig_legitimate_failed_attempts_remain_retrievable() {
    let scenarios = [
        ("disabled", "authorization_denied"),
        ("explicit-excludes-fixed-path", "authorization_denied"),
        ("missing-artifact", "unsupported_profile"),
        ("contradictory-platform", "unsupported_profile"),
    ];
    for (index, (scenario, expected_outcome)) in scenarios.iter().enumerate() {
        let h = harness().await;
        let host_octet = 40 + index;
        let address = format!("198.51.100.{host_octet}");
        let name = format!("xrd-failed-{scenario}");
        let mut device = xrd_target(
            &format!("{address}:57400"),
            Some(bonsai::xrd_interface_acquisition::XRD_EXACT_ARTIFACT),
        );
        device.hostname = Some(name.clone());
        device.external_id = Some(format!("netbox:device:{name}"));
        match *scenario {
            "disabled" => {
                device.acquisition = bonsai::config::AcquisitionMode::Disabled;
            }
            "explicit-excludes-fixed-path" => {
                device.acquisition = bonsai::config::AcquisitionMode::Explicit;
                device.selected_paths = vec![xrd_selected("/system", "openconfig-system")];
            }
            "missing-artifact" => {
                device.software_build = None;
            }
            "contradictory-platform" => {
                device.vendor = Some("arista-eos".into());
                device.inventory_platform = Some("eos".into());
            }
            _ => unreachable!(),
        }
        h.registry
            .add_device_with_audit(device, "bn02404-test", "test_add")
            .expect("register failed-attempt target");
        let operator = token(&h.store, "bn024-operator", "operator").await;
        let viewer = token(&h.store, "bn024-viewer", "viewer").await;
        let base = format!("/api/devices/{address}/native-interfaces/xrd-openconfig");
        let (status, body) = request(
            &h.router,
            "POST",
            &format!("{base}/collect"),
            Some(&operator),
            Some(serde_json::json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{scenario}: {body}");
        assert_eq!(
            body["capture"]["outcome"], *expected_outcome,
            "{scenario}: {body}"
        );

        let (status, body) = request(&h.router, "GET", &base, Some(&viewer), None).await;
        assert_eq!(status, StatusCode::OK, "{scenario}: {body}");
        assert_eq!(
            body["state"], "no_usable_retained_evidence",
            "{scenario}: {body}"
        );
        assert!(body["evidence"].is_null(), "{scenario}: {body}");
        assert_eq!(
            body["latest_attempt"]["capture"]["outcome"], *expected_outcome,
            "{scenario}: {body}"
        );
        assert!(
            body["latest_attempt"]["capture"]["failure_detail"]
                .as_str()
                .is_some_and(|detail| !detail.is_empty()),
            "{scenario} must preserve an explicit failure reason: {body}"
        );
    }
}

#[tokio::test]
async fn xrd_openconfig_prior_usable_evidence_survives_newer_failed_attempt_retrieval() {
    let h = harness().await;
    let address = "198.51.100.49";
    let mut device = xrd_target(
        &format!("{address}:57400"),
        Some(bonsai::xrd_interface_acquisition::XRD_EXACT_ARTIFACT),
    );
    device.hostname = Some("xrd-prior-usable".into());
    device.external_id = Some("netbox:device:xrd-prior-usable".into());
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register prior-usable target");
    let canonical = bonsai::xrd_interface_acquisition::canonical_device_id(&device);
    let capture = xrd_capture("xrd-prior-usable-cap", "completed_within_scope", &canonical);
    bonsai::xrd_interface_acquisition::persist_capture_evidence(&h.store, &capture)
        .await
        .expect("persist prior usable xrd evidence");

    device.acquisition = bonsai::config::AcquisitionMode::Disabled;
    h.registry
        .update_device_with_audit(device, "bn02404-test", "disable acquisition")
        .expect("disable acquisition");
    let operator = token(&h.store, "bn024-operator", "operator").await;
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let base = format!("/api/devices/{address}/native-interfaces/xrd-openconfig");
    let (status, body) = request(
        &h.router,
        "POST",
        &format!("{base}/collect"),
        Some(&operator),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["capture"]["outcome"], "authorization_denied");

    let (status, body) = request(&h.router, "GET", &base, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "available", "{body}");
    assert_eq!(
        body["evidence"]["latest_capture"]["capture_id"],
        "xrd-prior-usable-cap"
    );
    assert_eq!(
        body["latest_attempt"]["capture"]["outcome"],
        "authorization_denied"
    );
    assert_eq!(
        body["current_eligibility"]["state"], "disabled_acquisition",
        "{body}"
    );
}

#[tokio::test]
async fn xrd_openconfig_missing_device_and_missing_evidence_are_explicit() {
    let h = harness().await;
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let (status, _) = request(
        &h.router,
        "GET",
        "/api/devices/203.0.113.99/native-interfaces/xrd-openconfig",
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let address = "198.51.100.25";
    let device = xrd_target(&format!("{address}:57400"), None);
    h.registry
        .add_device_with_audit(device, "bn02404-test", "test_add")
        .expect("register xrd target");
    let (status, body) = request(
        &h.router,
        "GET",
        &format!("/api/devices/{address}/native-interfaces/xrd-openconfig"),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "evidence_unavailable");
    assert_eq!(body["support"]["exact_inventory_artifact"], false);
}

#[tokio::test]
async fn xrd_openconfig_remote_collector_assignment_fails_closed_without_local_fallback() {
    let h = harness().await;
    let address = "198.51.100.26";
    let mut device = xrd_target(
        &format!("{address}:57400"),
        Some(bonsai::xrd_interface_acquisition::XRD_EXACT_ARTIFACT),
    );
    device.collector_id = Some("remote-collector-a".into());
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register remote xrd target");
    let canonical = bonsai::xrd_interface_acquisition::canonical_device_id(&device);
    let (_, write_key) = h
        .store
        .auth_store
        .create_api_key(
            "xrd-remote-writer",
            &format!("routing:write:speaker={canonical}"),
            0,
        )
        .expect("writer");
    let (status, body) = request(
        &h.router,
        "POST",
        &format!("/api/devices/{address}/native-interfaces/xrd-openconfig/collect"),
        Some(&write_key),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason_code"], "remote_collector_capture_unsupported");
}

#[tokio::test]
async fn xrd_openconfig_malformed_retained_evidence_is_explicit_not_empty() {
    let h = harness().await;
    let address = "198.51.100.27";
    let device = xrd_target(
        &format!("{address}:57400"),
        Some(bonsai::xrd_interface_acquisition::XRD_EXACT_ARTIFACT),
    );
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register xrd target");
    let canonical = bonsai::xrd_interface_acquisition::canonical_device_id(&device);
    h.store
        .upsert_config_item(ConfigItemRecord {
            id: bonsai::xrd_interface_acquisition::observation_id(&canonical, "default"),
            config_class: bonsai::xrd_interface_acquisition::XRD_CAPTURE_OBSERVATION_CLASS.into(),
            vendor: "xrd".into(),
            name: canonical.clone(),
            version: "1".into(),
            content_json: "{malformed".into(),
            enabled: true,
            created_by: "xrd-openconfig-interface-acquisition".into(),
        })
        .await
        .expect("seed malformed evidence");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let (status, body) = request(
        &h.router,
        "GET",
        &format!("/api/devices/{address}/native-interfaces/xrd-openconfig"),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["reason_code"], "stored_xrd_evidence_invalid");
}

#[tokio::test]
async fn xrd_openconfig_foreign_or_contradictory_retained_identity_fails_closed() {
    let h = harness().await;
    let address = "198.51.100.28";
    let device = xrd_target(
        &format!("{address}:57400"),
        Some(bonsai::xrd_interface_acquisition::XRD_EXACT_ARTIFACT),
    );
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register xrd target");
    let canonical = bonsai::xrd_interface_acquisition::canonical_device_id(&device);
    let foreign_capture = xrd_capture(
        "xrd-foreign-cap",
        "completed_within_scope",
        "netbox:device:foreign",
    );
    let foreign = bonsai::xrd_interface_acquisition::StoredXrdInterfaceObservation {
        observation_id: bonsai::xrd_interface_acquisition::observation_id(&canonical, "default"),
        device_id: "netbox:device:foreign".into(),
        network_namespace: "default".into(),
        updated_at_ns: foreign_capture.completed_at_ns,
        ingested_at: Some("2026-01-01T00:00:01Z".into()),
        ingested_at_ns: Some(2),
        last_replayed_at: None,
        last_replayed_at_ns: None,
        latest_capture: foreign_capture,
    };
    h.store
        .upsert_config_item(ConfigItemRecord {
            id: bonsai::xrd_interface_acquisition::observation_id(&canonical, "default"),
            config_class: bonsai::xrd_interface_acquisition::XRD_CAPTURE_OBSERVATION_CLASS.into(),
            vendor: "xrd".into(),
            name: canonical.clone(),
            version: "1".into(),
            content_json: serde_json::to_string(&foreign).expect("serialize foreign fixture"),
            enabled: true,
            created_by: "xrd-openconfig-interface-acquisition".into(),
        })
        .await
        .expect("seed foreign evidence");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let (status, body) = request(
        &h.router,
        "GET",
        &format!("/api/devices/{address}/native-interfaces/xrd-openconfig"),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["reason_code"], "stored_xrd_evidence_invalid");
    assert!(
        !body.to_string().contains("netbox:device:foreign"),
        "foreign identity must not be disclosed through diagnostics: {body}"
    );
}

// ---------------------------------------------------------------------------
// BN-024 EOS/cEOS fixed CLI-origin gNMI API controls. These tests exercise the
// production authenticated router and a controlled typed-protobuf gNMI server.
// Fixture bytes are genuine offline vendor artifacts replayed by the server;
// they are not live EOS qualification.
struct ControlledEosGnmi {
    requests: Arc<std::sync::Mutex<Vec<bonsai::proto::gnmi::GetRequest>>>,
    fail_commands: Vec<String>,
    started: Option<Arc<tokio::sync::Notify>>,
    release: Option<Arc<tokio::sync::Notify>>,
}

fn eos_cli_payload(command: &str) -> String {
    match command {
        bonsai::enrichment::eos_l2::EOS_VERSION_COMMAND => {
            r#"{"version":"4.37.0F","modelName":"cEOSLab"}"#.into()
        }
        bonsai::enrichment::eos_l2::EOS_LLDP_COMMAND => {
            include_str!("fixtures/bn024/lldp/eos-leaf02-show-lldp-neighbors-detail.json").into()
        }
        bonsai::enrichment::eos_l2::EOS_ARPND_COMMAND => {
            include_str!("fixtures/bn024/neighbor/eos-leaf02-show-arp-vrf-all.json").into()
        }
        bonsai::enrichment::eos_l2::EOS_MAC_COMMAND => {
            include_str!("fixtures/bn024/neighbor/eos-leaf02-show-mac-address-table-unicast.json")
                .into()
        }
        bonsai::enrichment::eos_l2::EOS_VLAN_COMMAND => {
            include_str!("fixtures/bn024/vlan/eos-leaf02-show-vlan-brief.json").into()
        }
        _ => "{}".into(),
    }
}

#[tonic::async_trait]
impl bonsai::proto::gnmi::g_nmi_server::GNmi for ControlledEosGnmi {
    async fn capabilities(
        &self,
        _request: tonic::Request<bonsai::proto::gnmi::CapabilityRequest>,
    ) -> Result<tonic::Response<bonsai::proto::gnmi::CapabilityResponse>, tonic::Status> {
        Ok(tonic::Response::new(
            bonsai::proto::gnmi::CapabilityResponse::default(),
        ))
    }

    type SubscribeStream = tokio_stream::wrappers::ReceiverStream<
        Result<bonsai::proto::gnmi::SubscribeResponse, tonic::Status>,
    >;

    async fn subscribe(
        &self,
        _request: tonic::Request<tonic::Streaming<bonsai::proto::gnmi::SubscribeRequest>>,
    ) -> Result<tonic::Response<Self::SubscribeStream>, tonic::Status> {
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        Ok(tonic::Response::new(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        ))
    }

    async fn get(
        &self,
        request: tonic::Request<bonsai::proto::gnmi::GetRequest>,
    ) -> Result<tonic::Response<bonsai::proto::gnmi::GetResponse>, tonic::Status> {
        let inner = request.into_inner();
        self.requests
            .lock()
            .expect("EOS request lock")
            .push(inner.clone());
        let Some(path) = inner.path.first() else {
            return Err(tonic::Status::invalid_argument("missing path"));
        };
        if path.origin != "cli" || path.elem.len() != 1 {
            return Err(tonic::Status::invalid_argument(
                "not a fixed cli-origin path",
            ));
        }
        let command = path.elem[0].name.clone();
        if self.fail_commands.iter().any(|failed| failed == &command) {
            return Err(tonic::Status::unavailable("controlled EOS family failure"));
        }
        if command == bonsai::enrichment::eos_l2::EOS_LLDP_COMMAND
            && let (Some(started), Some(release)) = (self.started.as_ref(), self.release.as_ref())
        {
            started.notify_one();
            release.notified().await;
        }
        let fixed = [
            bonsai::enrichment::eos_l2::EOS_VERSION_COMMAND,
            bonsai::enrichment::eos_l2::EOS_LLDP_COMMAND,
            bonsai::enrichment::eos_l2::EOS_ARPND_COMMAND,
            bonsai::enrichment::eos_l2::EOS_MAC_COMMAND,
            bonsai::enrichment::eos_l2::EOS_VLAN_COMMAND,
        ];
        if !fixed.contains(&command.as_str()) {
            return Err(tonic::Status::permission_denied(
                "outside fixed EOS contract",
            ));
        }
        Ok(tonic::Response::new(bonsai::proto::gnmi::GetResponse {
            notification: vec![bonsai::proto::gnmi::Notification {
                update: vec![bonsai::proto::gnmi::Update {
                    path: Some(path.clone()),
                    val: Some(bonsai::proto::gnmi::TypedValue {
                        value: Some(bonsai::proto::gnmi::typed_value::Value::JsonIetfVal(
                            eos_cli_payload(&command).into_bytes(),
                        )),
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }))
    }

    async fn set(
        &self,
        _request: tonic::Request<bonsai::proto::gnmi::SetRequest>,
    ) -> Result<tonic::Response<bonsai::proto::gnmi::SetResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "set is outside the read-only EOS contract",
        ))
    }
}

async fn start_controlled_eos_gnmi(
    fail_commands: Vec<String>,
) -> (
    String,
    Arc<std::sync::Mutex<Vec<bonsai::proto::gnmi::GetRequest>>>,
) {
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let service = ControlledEosGnmi {
        requests: Arc::clone(&requests),
        fail_commands,
        started: None,
        release: None,
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind controlled EOS gNMI");
    let address = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(bonsai::proto::gnmi::g_nmi_server::GNmiServer::new(service))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .expect("controlled EOS gNMI server");
    });
    (address, requests)
}

async fn start_held_controlled_eos_gnmi() -> (
    String,
    Arc<tokio::sync::Notify>,
    Arc<tokio::sync::Notify>,
    Arc<std::sync::Mutex<Vec<bonsai::proto::gnmi::GetRequest>>>,
) {
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let service = ControlledEosGnmi {
        requests: Arc::clone(&requests),
        fail_commands: Vec::new(),
        started: Some(Arc::clone(&started)),
        release: Some(Arc::clone(&release)),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind held EOS gNMI");
    let address = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(bonsai::proto::gnmi::g_nmi_server::GNmiServer::new(service))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .expect("held EOS gNMI server");
    });
    (address, started, release, requests)
}

fn eos_target(address: &str) -> TargetConfig {
    TargetConfig {
        address: address.into(),
        enabled: true,
        vendor: Some("arista.eos".into()),
        hostname: Some("eos-leaf02".into()),
        external_id: Some("netbox:device:eos-leaf02".into()),
        inventory_platform: Some("arista.eos".into()),
        security: Some(GnmiSecurityMode::Plaintext),
        ..Default::default()
    }
}

async fn eos_key(store: &GraphStore, device: &TargetConfig, write: bool) -> String {
    let canonical = bonsai::registry::device_identity_key(device);
    scoped_routing_key(
        store,
        if write { "eos-writer" } else { "eos-reader" },
        &format!(
            "routing:{}:speaker={canonical}",
            if write { "write" } else { "read" }
        ),
    )
    .await
}

fn eos_collect_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[tokio::test]
async fn eos_l2_authenticated_api_collects_exact_fixed_gnmi_cli_contract_and_retrieves_shadow() {
    let _serialize_capture = eos_collect_test_lock().lock().await;
    let h = harness().await;
    let (gnmi_address, requests) = start_controlled_eos_gnmi(Vec::new()).await;
    let mut device = eos_target(&gnmi_address);
    device.external_id = Some("netbox:device:eos-positive".into());
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register EOS target");
    let write_key = eos_key(&h.store, &device, true).await;
    let read_key = eos_key(&h.store, &device, false).await;
    let host = gnmi_address
        .rsplit_once(':')
        .map(|(host, _)| host.to_string())
        .unwrap_or_else(|| gnmi_address.clone());
    let collect = format!("/api/devices/{host}/native-interfaces/eos-l2/collect");
    let (status, body) = request(
        &h.router,
        "POST",
        &collect,
        Some(&write_key),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "completed", "{body}");
    assert!(
        matches!(
            body["outcome"].as_str(),
            Some("success" | "partial_success")
        ),
        "{body}"
    );
    assert_eq!(body["authoritative_projection"], "none", "{body}");
    let requests = requests.lock().expect("EOS requests").clone();
    assert_eq!(requests.len(), 5, "{requests:?}");
    let expected = [
        bonsai::enrichment::eos_l2::EOS_VERSION_COMMAND,
        bonsai::enrichment::eos_l2::EOS_LLDP_COMMAND,
        bonsai::enrichment::eos_l2::EOS_ARPND_COMMAND,
        bonsai::enrichment::eos_l2::EOS_MAC_COMMAND,
        bonsai::enrichment::eos_l2::EOS_VLAN_COMMAND,
    ];
    for (index, request) in requests.iter().enumerate() {
        assert_eq!(request.path.len(), 1);
        assert_eq!(request.path[0].origin, "cli");
        assert_eq!(request.path[0].elem.len(), 1);
        assert_eq!(request.path[0].elem[0].name, expected[index]);
    }

    let latest = format!("/api/devices/{host}/native-interfaces/eos-l2");
    let (status, body) = request(&h.router, "GET", &latest, Some(&read_key), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "available", "{body}");
    assert_eq!(body["promotion"], "shadow_only", "{body}");
    assert_eq!(body["evidence"]["network_namespace"], "default", "{body}");
    assert_eq!(body["evidence"]["atomic_snapshot"], false, "{body}");
    let facts = body["evidence"]["facts"].as_array().expect("facts array");
    for kind in [
        "lldp.neighbor",
        "arpnd.neighbor",
        "mac.forwarding",
        "vlan.bridge_domain",
    ] {
        assert!(
            facts.iter().any(|fact| fact["fact_kind"] == kind),
            "missing {kind}: {body}"
        );
    }
    assert!(
        body["evidence"]["families"]
            .as_array()
            .expect("families")
            .iter()
            .all(|family| family.get("raw_output").is_none()),
        "operator evidence must not expose raw command payloads: {body}"
    );
    assert!(
        body["latest_attempt"]["families"]
            .as_array()
            .expect("attempt families")
            .iter()
            .all(|family| family.get("raw_output").is_none()),
        "latest attempt must not expose raw command payloads: {body}"
    );

    let assessment_uri = format!("/api/devices/{host}/native-interfaces/assessment");
    let (status, assessment) =
        request(&h.router, "GET", &assessment_uri, Some(&read_key), None).await;
    assert_eq!(status, StatusCode::OK, "{assessment}");
    assert_eq!(assessment["vendor"], "arista.eos");
    assert_eq!(assessment["feature_states"]["lldp_adjacency"], "available");
    assert!(
        assessment["envelopes"]
            .as_array()
            .expect("envelopes")
            .iter()
            .any(|envelope| {
                envelope["fact_kind"] == "lldp.neighbor"
                    && envelope["clock_qualification"]["alignment"] == "local_acquisition_only"
            }),
        "EOS LLDP evidence must use the shared local-acquisition clock envelope: {assessment}"
    );
    assert!(
        assessment["assessment"]["lldp_adjacency"]["assessments"]
            .as_array()
            .expect("LLDP assessments")
            .len()
            > 0,
        "retained EOS LLDP facts must produce bounded adjacency assessments: {assessment}"
    );
    assert_eq!(assessment["authoritative_projection"], "none");
}

#[tokio::test]
async fn eos_l2_independent_family_failure_preserves_other_usable_shadow_evidence() {
    let _serialize_capture = eos_collect_test_lock().lock().await;
    let h = harness().await;
    let (gnmi_address, _requests) =
        start_controlled_eos_gnmi(vec![bonsai::enrichment::eos_l2::EOS_ARPND_COMMAND.into()]).await;
    let mut device = eos_target(&gnmi_address);
    device.external_id = Some("netbox:device:eos-family-failure".into());
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register EOS family-failure target");
    let write_key = eos_key(&h.store, &device, true).await;
    let read_key = eos_key(&h.store, &device, false).await;
    let host = gnmi_address
        .rsplit_once(':')
        .map(|(host, _)| host.to_string())
        .unwrap_or_else(|| gnmi_address.clone());
    let collect = format!("/api/devices/{host}/native-interfaces/eos-l2/collect");
    let (status, body) = request(
        &h.router,
        "POST",
        &collect,
        Some(&write_key),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["outcome"], "partial_success", "{body}");

    let latest = format!("/api/devices/{host}/native-interfaces/eos-l2");
    let (status, body) = request(&h.router, "GET", &latest, Some(&read_key), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "available", "{body}");
    assert_eq!(
        body["latest_attempt"]["outcome"], "partial_success",
        "{body}"
    );
    let families = body["evidence"]["families"].as_array().expect("families");
    let family = |feature: &str| {
        families
            .iter()
            .find(|family| family["feature"] == feature)
            .unwrap_or_else(|| panic!("missing family {feature}: {body}"))
    };
    let arp = family("arpnd.eos_json");
    assert_eq!(arp["acquisition_outcome"], "failed", "{body}");
    assert_eq!(arp["facts_retained"], 0, "{body}");
    for feature in ["lldp.eos_json", "mac.eos_table", "vlan.eos_json"] {
        let retained = family(feature);
        assert!(
            retained["facts_retained"].as_u64().unwrap_or(0) > 0,
            "{feature} must retain independent usable facts: {body}"
        );
    }
    let facts = body["evidence"]["facts"].as_array().expect("facts");
    assert!(
        !facts
            .iter()
            .any(|fact| fact["fact_kind"] == "arpnd.neighbor"),
        "failed ARP family must not contribute typed facts: {body}"
    );
    for kind in ["lldp.neighbor", "mac.forwarding", "vlan.bridge_domain"] {
        assert!(
            facts.iter().any(|fact| fact["fact_kind"] == kind),
            "missing independent {kind}: {body}"
        );
    }
}

#[tokio::test]
async fn eos_l2_api_negative_controls_fail_closed() {
    let h = harness().await;
    let (gnmi_address, _requests) = start_controlled_eos_gnmi(Vec::new()).await;
    let device = eos_target(&gnmi_address);
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register EOS target");
    let host = gnmi_address
        .rsplit_once(':')
        .map(|(host, _)| host.to_string())
        .unwrap_or_else(|| gnmi_address.clone());
    let collect = format!("/api/devices/{host}/native-interfaces/eos-l2/collect");

    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let (status, body) = request(
        &h.router,
        "POST",
        &collect,
        Some(&viewer),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let foreign = scoped_routing_key(
        &h.store,
        "eos-foreign",
        "routing:write:speaker=other-device",
    )
    .await;
    let (status, body) = request(
        &h.router,
        "POST",
        &collect,
        Some(&foreign),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let mut disabled = device.clone();
    disabled.address = "127.0.0.2:6030".into();
    disabled.external_id = Some("netbox:device:eos-disabled".into());
    disabled.acquisition = bonsai::config::AcquisitionMode::Disabled;
    h.registry
        .add_device_with_audit(disabled.clone(), "bn02404-test", "test_add")
        .expect("register disabled EOS target");
    let disabled_key = eos_key(&h.store, &disabled, true).await;
    let (status, body) = request(
        &h.router,
        "POST",
        "/api/devices/127.0.0.2/native-interfaces/eos-l2/collect",
        Some(&disabled_key),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason_code"], "acquisition_disabled", "{body}");

    let mut unsupported = device.clone();
    unsupported.address = "127.0.0.3:6030".into();
    unsupported.external_id = Some("netbox:device:not-eos".into());
    unsupported.vendor = Some("frr".into());
    h.registry
        .add_device_with_audit(unsupported.clone(), "bn02404-test", "test_add")
        .expect("register unsupported target");
    let unsupported_key = eos_key(&h.store, &unsupported, true).await;
    let (status, body) = request(
        &h.router,
        "POST",
        "/api/devices/127.0.0.3/native-interfaces/eos-l2/collect",
        Some(&unsupported_key),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["reason_code"], "unsupported_platform", "{body}");
}

#[tokio::test]
async fn eos_l2_explicit_authority_matrix_and_remote_assignment_fail_closed_before_network() {
    let _serialize_capture = eos_collect_test_lock().lock().await;
    let h = harness().await;
    let (gnmi_address, requests) = start_controlled_eos_gnmi(Vec::new()).await;
    let host = gnmi_address
        .rsplit_once(':')
        .map(|(host, _)| host.to_string())
        .unwrap_or_else(|| gnmi_address.clone());
    let collect = format!("/api/devices/{host}/native-interfaces/eos-l2/collect");

    let mut excluded = eos_target(&gnmi_address);
    excluded.external_id = Some("netbox:device:eos-explicit-excluded".into());
    excluded.acquisition = bonsai::config::AcquisitionMode::Explicit;
    h.registry
        .add_device_with_audit(excluded.clone(), "bn02404-test", "test_add")
        .expect("register explicit-excluded EOS target");
    let key = eos_key(&h.store, &excluded, true).await;
    let before = requests.lock().expect("EOS requests").len();
    let (status, body) = request(
        &h.router,
        "POST",
        &collect,
        Some(&key),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        body["reason_code"], "fixed_batch_acquisition_not_authorized",
        "{body}"
    );
    assert_eq!(
        requests.lock().expect("EOS requests").len(),
        before,
        "explicit exclusion must not emit any CLI-origin GET"
    );

    let mut authorized = h
        .registry
        .get_device(&gnmi_address)
        .expect("lookup explicit EOS target")
        .expect("explicit EOS target");
    authorized.selected_paths = [
        bonsai::enrichment::eos_l2::EOS_VERSION_COMMAND,
        bonsai::enrichment::eos_l2::EOS_LLDP_COMMAND,
        bonsai::enrichment::eos_l2::EOS_ARPND_COMMAND,
        bonsai::enrichment::eos_l2::EOS_MAC_COMMAND,
        bonsai::enrichment::eos_l2::EOS_VLAN_COMMAND,
    ]
    .into_iter()
    .map(bonsai::enrichment::eos_l2::eos_cli_selected_path)
    .collect();
    h.registry
        .update_device_with_audit(authorized, "bn02404-test", "authorize_fixed_eos_cli_batch")
        .expect("authorize fixed EOS batch");
    let (status, body) = request(
        &h.router,
        "POST",
        &collect,
        Some(&key),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        requests.lock().expect("EOS requests").len(),
        before + 5,
        "authorized explicit batch must execute exactly the fixed five GETs"
    );

    let mut remote = eos_target("192.0.2.244:6030");
    remote.external_id = Some("netbox:device:eos-remote".into());
    remote.collector_id = Some("remote-collector-a".into());
    h.registry
        .add_device_with_audit(remote.clone(), "bn02404-test", "test_add")
        .expect("register remote EOS target");
    let remote_key = eos_key(&h.store, &remote, true).await;
    let (status, body) = request(
        &h.router,
        "POST",
        "/api/devices/192.0.2.244/native-interfaces/eos-l2/collect",
        Some(&remote_key),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        body["reason_code"], "remote_collector_capture_unsupported",
        "{body}"
    );
}

#[tokio::test]
async fn eos_l2_native_management_scope_matrix_is_not_widened_by_tenant_or_vrf_grants() {
    let h = harness().await;
    let device = eos_target("192.0.2.245:6030");
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register EOS scope target");
    let canonical = bonsai::registry::device_identity_key(&device);
    let read_path = "/api/devices/192.0.2.245/native-interfaces/eos-l2";
    let tenant_only = scoped_routing_key(
        &h.store,
        "eos-tenant-only",
        "routing:read:tenant_id=tenant-a",
    )
    .await;
    let vrf_only =
        scoped_routing_key(&h.store, "eos-vrf-only", "routing:read:vrf_rd=65000:100").await;
    let speaker_tenant_grant = format!("routing:read:speaker={canonical},tenant_id=tenant-a");
    let speaker_tenant =
        scoped_routing_key(&h.store, "eos-speaker-tenant", &speaker_tenant_grant).await;
    let speaker_vrf_grant = format!("routing:read:speaker={canonical},vrf_rd=65000:100");
    let speaker_vrf = scoped_routing_key(&h.store, "eos-speaker-vrf", &speaker_vrf_grant).await;
    let speaker_only = eos_key(&h.store, &device, false).await;

    set_app_config(&h.store, "ownership_access_mode", "strict").await;
    let (status, body) = request(&h.router, "GET", read_path, Some(&speaker_only), None).await;
    assert_eq!(status, StatusCode::OK, "strict speaker-only read: {body}");
    for (name, key) in [
        ("tenant-only", &tenant_only),
        ("vrf-only", &vrf_only),
        ("speaker+tenant", &speaker_tenant),
        ("speaker+vrf", &speaker_vrf),
    ] {
        let (status, body) = request(&h.router, "GET", read_path, Some(key), None).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "strict {name} key must not widen native management-plane access: {body}"
        );
    }

    set_app_config(&h.store, "ownership_access_mode", "audit_only").await;
    for (name, key) in [
        ("tenant-only", &tenant_only),
        ("vrf-only", &vrf_only),
        ("speaker+tenant", &speaker_tenant),
        ("speaker+vrf", &speaker_vrf),
    ] {
        let (status, body) = request(&h.router, "GET", read_path, Some(key), None).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "audit-only {name} key must not become unrestricted native access: {body}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eos_l2_inflight_inventory_authority_mutation_is_not_admitted_as_current_evidence() {
    let _serialize_capture = eos_collect_test_lock().lock().await;
    let h = harness().await;
    let (gnmi_address, started, release, requests) = start_held_controlled_eos_gnmi().await;
    let mut device = eos_target(&gnmi_address);
    device.external_id = Some("netbox:device:eos-inflight".into());
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register in-flight EOS target");
    let write_key = eos_key(&h.store, &device, true).await;
    let read_key = eos_key(&h.store, &device, false).await;
    let host = gnmi_address
        .rsplit_once(':')
        .map(|(host, _)| host.to_string())
        .unwrap_or_else(|| gnmi_address.clone());
    let collect = format!("/api/devices/{host}/native-interfaces/eos-l2/collect");
    let router = h.router.clone();
    let key = write_key.clone();
    let task = tokio::spawn(async move {
        request(
            &router,
            "POST",
            &collect,
            Some(&key),
            Some(serde_json::json!({})),
        )
        .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(3), started.notified())
        .await
        .expect("controlled EOS acquisition reached deterministic hold");
    let mut mutated = h
        .registry
        .get_device(&gnmi_address)
        .expect("lookup in-flight EOS target")
        .expect("in-flight EOS target");
    mutated.hostname = Some("eos-hostname-mutated-inflight".into());
    h.registry
        .update_device_with_audit(mutated, "bn02404-test", "test_mutate_inflight")
        .expect("mutate inventory authority in flight");
    release.notify_one();
    let (status, body) = task.await.expect("EOS collect task");
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        body["reason_code"], "acquisition_authority_changed",
        "{body}"
    );

    let latest = format!("/api/devices/{host}/native-interfaces/eos-l2");
    let (status, retained) = request(&h.router, "GET", &latest, Some(&read_key), None).await;
    assert_eq!(status, StatusCode::OK, "{retained}");
    assert_eq!(
        retained["state"], "no_usable_retained_evidence",
        "{retained}"
    );
    assert!(retained["evidence"].is_null(), "{retained}");
    assert_eq!(
        retained["latest_attempt"]["outcome"], "failed",
        "{retained}"
    );
    assert_eq!(
        retained["latest_attempt"]["failure_class"], "acquisition_authority_changed",
        "{retained}"
    );
    assert!(
        requests
            .lock()
            .expect("EOS requests")
            .iter()
            .any(|request| request.path.first().is_some_and(|path| {
                path.elem
                    .first()
                    .is_some_and(|elem| elem.name == bonsai::enrichment::eos_l2::EOS_LLDP_COMMAND)
            })),
        "controlled acquisition should have reached the held LLDP GET"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eos_l2_inflight_explicit_revocation_and_credential_rotation_are_not_admitted() {
    for scenario in ["explicit_revocation", "credential_rotation"] {
        let _serialize_capture = eos_collect_test_lock().lock().await;
        let h = harness().await;
        let (gnmi_address, started, release, _requests) = start_held_controlled_eos_gnmi().await;
        let mut device = eos_target(&gnmi_address);
        device.external_id = Some(format!("netbox:device:eos-{scenario}"));
        if scenario == "explicit_revocation" {
            device.acquisition = bonsai::config::AcquisitionMode::Explicit;
            device.selected_paths = [
                bonsai::enrichment::eos_l2::EOS_VERSION_COMMAND,
                bonsai::enrichment::eos_l2::EOS_LLDP_COMMAND,
                bonsai::enrichment::eos_l2::EOS_ARPND_COMMAND,
                bonsai::enrichment::eos_l2::EOS_MAC_COMMAND,
                bonsai::enrichment::eos_l2::EOS_VLAN_COMMAND,
            ]
            .into_iter()
            .map(bonsai::enrichment::eos_l2::eos_cli_selected_path)
            .collect();
        } else {
            device.username = Some("eos-original".into());
            device.password = Some("original-password".into());
        }
        h.registry
            .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
            .expect("register in-flight authority target");
        let write_key = eos_key(&h.store, &device, true).await;
        let read_key = eos_key(&h.store, &device, false).await;
        let host = gnmi_address
            .rsplit_once(':')
            .map(|(host, _)| host.to_string())
            .unwrap_or_else(|| gnmi_address.clone());
        let collect = format!("/api/devices/{host}/native-interfaces/eos-l2/collect");
        let router = h.router.clone();
        let key = write_key.clone();
        let task = tokio::spawn(async move {
            request(
                &router,
                "POST",
                &collect,
                Some(&key),
                Some(serde_json::json!({})),
            )
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(3), started.notified())
            .await
            .expect("controlled EOS acquisition reached deterministic hold");
        let mut mutated = h
            .registry
            .get_device(&gnmi_address)
            .expect("lookup in-flight authority target")
            .expect("in-flight authority target");
        if scenario == "explicit_revocation" {
            mutated.selected_paths.pop();
        } else {
            mutated.password = Some("rotated-password".into());
        }
        h.registry
            .update_device_with_audit(mutated, "bn02404-test", "test_authority_mutation")
            .expect("mutate applicable acquisition authority in flight");
        release.notify_one();
        let (status, body) = task.await.expect("EOS collect task");
        assert_eq!(status, StatusCode::CONFLICT, "{scenario}: {body}");
        assert_eq!(
            body["reason_code"], "acquisition_authority_changed",
            "{scenario}: {body}"
        );
        let latest = format!("/api/devices/{host}/native-interfaces/eos-l2");
        let (status, retained) = request(&h.router, "GET", &latest, Some(&read_key), None).await;
        assert_eq!(status, StatusCode::OK, "{scenario}: {retained}");
        assert_eq!(
            retained["state"], "no_usable_retained_evidence",
            "{scenario}: {retained}"
        );
        assert_eq!(
            retained["latest_attempt"]["failure_class"], "acquisition_authority_changed",
            "{scenario}: {retained}"
        );
    }
}

fn srl_valid_fact(
    family: &str,
    capture_id: &str,
    capture_sha256: &str,
    device_id: &str,
) -> serde_json::Value {
    use bonsai::interface_facts::{AdminState, FieldAvailability, ObservedField, OperState};
    use bonsai::typed_facts::{
        Completeness, EvidenceRef, FactPayload, FactSource, FactSubject, Lifecycle, Quality,
        TrustClass, TypedFact,
    };

    fn unknown<T>() -> ObservedField<T> {
        ObservedField {
            state: FieldAvailability::Unknown,
            value: None,
            detail: None,
        }
    }

    let interfaces = family == "interfaces";
    let (kind, namespace, entity, vrf, plane, fields) = if interfaces {
        let payload = bonsai::interface_facts::InterfaceStatePayload {
            interface_name: "ethernet-1/1".into(),
            normalized_name: None,
            administrative_state: ObservedField::known(AdminState::Up),
            operational_state: ObservedField::known(OperState::Up),
            ifindex: unknown(),
            interface_type: unknown(),
            mtu: unknown(),
            speed: unknown(),
            mac_address: unknown(),
            description: None,
            parent_interface: None,
            member_of: None,
            lag_members: None,
            parent_relationship: None,
            master_relationship: None,
            source_conflicts: vec![],
            ip_addresses: None,
            ipv6_addresses: None,
        };
        (
            bonsai::interface_facts::FACT_KIND_INTERFACE_STATE,
            "interface",
            "ethernet-1/1",
            None,
            "operational",
            serde_json::to_value(payload).unwrap(),
        )
    } else {
        let payload = bonsai::network_instance_facts::NetworkInstanceStatePayload {
            network_instance_name: "default".into(),
            instance_type: ObservedField::known("default".to_string()),
            administrative_state: ObservedField::known("enable".to_string()),
            operational_state: ObservedField::known("up".to_string()),
        };
        (
            bonsai::network_instance_facts::FACT_KIND_NETWORK_INSTANCE_STATE,
            "network_instance",
            "default",
            None,
            "operational",
            serde_json::to_value(payload).unwrap(),
        )
    };
    let mut fact = TypedFact {
        schema_version: bonsai::typed_facts::SCHEMA_VERSION,
        fact_id: String::new(),
        fact_kind: kind.into(),
        subject: FactSubject {
            device_id: device_id.into(),
            scope: None,
            namespace: namespace.into(),
            network_namespace: Some("default".into()),
            entity: Some(entity.into()),
            vrf,
            afi_safi: None,
            plane: Some(plane.into()),
            interface_identity: None,
        },
        source: FactSource {
            collector_id: "bonsai-local".into(),
            source_kind: "gnmi_srlinux_native".into(),
            capture_id: format!("{capture_id}-{family}"),
            session_epoch: 1,
            sequence: 0,
            exporter_id: None,
        },
        observed_at: "1970-01-01T00:00:00.000000001Z".into(),
        ingested_at: None,
        valid_from: None,
        valid_until: None,
        payload: FactPayload {
            produced_by: "native_srlinux".into(),
            parser_revision: bonsai::srlinux_native_interfaces::SRLINUX_PARSER_REVISION.into(),
            mapping_revision: Some(
                bonsai::srlinux_native_interfaces::SRLINUX_MAPPING_REVISION.into(),
            ),
            fields: Some(fields),
            state: None,
        },
        payload_sha256: String::new(),
        evidence_sha256: String::new(),
        quality: Quality {
            completeness: Completeness::Unknown,
            missing_fields: vec![],
            notes: vec![],
        },
        trust: TrustClass::DeviceAsserted,
        authority: None,
        lifecycle: Lifecycle::Active,
        withdrawn_reason: None,
        superseded_by: None,
        lifecycle_changed_at: None,
        evidence: vec![EvidenceRef {
            kind: "raw_gnmi_subscribe_once".into(),
            sha256: capture_sha256.into(),
            locator: None,
        }],
    };
    fact.seal();
    serde_json::to_value(fact).unwrap()
}

fn srl_mutate_fact_json(
    value: &serde_json::Value,
    mutate: impl FnOnce(&mut bonsai::typed_facts::TypedFact),
) -> serde_json::Value {
    let mut fact: bonsai::typed_facts::TypedFact =
        serde_json::from_value(value.clone()).expect("valid fixture typed fact");
    mutate(&mut fact);
    fact.seal();
    serde_json::to_value(fact).expect("resealed fixture typed fact")
}

fn srl_mutate_first_fact(
    family: &mut bonsai::srlinux_interface_acquisition::SrlinuxFamilyCapture,
    mutate: impl FnOnce(&mut bonsai::typed_facts::TypedFact),
) {
    family.typed_facts[0] = srl_mutate_fact_json(&family.typed_facts[0], mutate);
}

fn srl_observation(
    canonical: &str,
    capture: &bonsai::srlinux_interface_acquisition::SrlinuxCaptureResult,
) -> bonsai::srlinux_interface_acquisition::StoredSrlinuxObservation {
    bonsai::srlinux_interface_acquisition::StoredSrlinuxObservation {
        observation_id: bonsai::srlinux_interface_acquisition::observation_id(canonical, "default"),
        device_id: canonical.into(),
        network_namespace: "default".into(),
        updated_at_ns: 2,
        ingested_at: Some("2026-01-01T00:00:02Z".into()),
        ingested_at_ns: Some(3),
        last_replayed_at: None,
        last_replayed_at_ns: None,
        interface_family: Some(capture.interface_family.clone()),
        network_instance_family: Some(capture.network_instance_family.clone()),
        latest_batch_identity: capture.capture_id.clone(),
        retained_batch_identities: vec![capture.capture_id.clone()],
        mixed_generation: false,
    }
}

async fn srl_insert_observation_and_expect_invalid(
    h: &Harness,
    base: &str,
    viewer: &str,
    canonical: &str,
    observation: &bonsai::srlinux_interface_acquisition::StoredSrlinuxObservation,
    label: &str,
) {
    h.store
        .upsert_config_item(ConfigItemRecord {
            id: observation.observation_id.clone(),
            config_class: bonsai::srlinux_interface_acquisition::SRLINUX_OBSERVATION_CLASS.into(),
            vendor: "srlinux".into(),
            name: canonical.into(),
            version: "1".into(),
            content_json: serde_json::to_string(observation).unwrap(),
            enabled: true,
            created_by: "srlinux-native-interface-acquisition".into(),
        })
        .await
        .expect("insert mutated observation");
    let (status, body) = request(&h.router, "GET", base, Some(viewer), None).await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{label}: retained contract mutation must fail closed: {body}"
    );
    assert_eq!(
        body["reason_code"], "stored_srlinux_evidence_invalid",
        "{label}"
    );
}

fn srl_family(
    family: &str,
    capture_id: &str,
    usable: bool,
    device_id: &str,
) -> bonsai::srlinux_interface_acquisition::SrlinuxFamilyCapture {
    let interfaces = family == "interfaces";
    bonsai::srlinux_interface_acquisition::SrlinuxFamilyCapture {
        family: family.into(),
        capture_id: format!("{capture_id}-{family}"),
        acquisition_contract: if interfaces {
            bonsai::srlinux_native_interfaces::SRLINUX_INTERFACE_CONTRACT.into()
        } else {
            bonsai::srlinux_native_interfaces::SRLINUX_NETWORK_INSTANCE_CONTRACT.into()
        },
        subscription_path: if interfaces {
            bonsai::srlinux_interface_acquisition::SRLINUX_INTERFACE_PATH.into()
        } else {
            bonsai::srlinux_interface_acquisition::SRLINUX_NETWORK_INSTANCE_PATH.into()
        },
        device_id: device_id.into(),
        network_namespace: "default".into(),
        collector_id: "bonsai-local".into(),
        batch_capture_id: capture_id.into(),
        profile: bonsai::srlinux_interface_acquisition::SRLINUX_PROFILE.into(),
        inventory_revision_ns: 1,
        execution_generation: None,
        exact_artifact: true,
        qualification_disposition: "experimental_exact_profile_shadow_only".into(),
        normalizer_id: usable.then(|| "interface_srlinux_native_normalizer".into()),
        normalizer_revision: usable
            .then(|| bonsai::srlinux_native_interfaces::SRLINUX_PARSER_REVISION.into()),
        mapping_revision: usable
            .then(|| bonsai::srlinux_native_interfaces::SRLINUX_MAPPING_REVISION.into()),
        outcome: if usable {
            "completed_within_scope"
        } else {
            "transport_failed"
        }
        .into(),
        failure_detail: if usable {
            None
        } else {
            Some("controlled failed family".into())
        },
        started_at_ns: 1,
        completed_at_ns: 2,
        first_response_received_at_ns: usable.then_some(1),
        last_response_received_at_ns: usable.then_some(1),
        sync_at_ns: usable.then_some(2),
        transport_completed_at_ns: usable.then_some(2),
        // Synthetic usable families contain one source-timestamped fact at
        // 1970-01-01T00:00:00.000000001Z. Its clock domain is deliberately
        // not compared with local acquisition completion.
        source_event_min_ns: usable.then_some(1),
        source_event_max_ns: usable.then_some(1),
        clock_qualification: if usable {
            bonsai::native_evidence::EvidenceClockQualification::unknown_device_offset()
        } else {
            bonsai::native_evidence::EvidenceClockQualification::local_acquisition_only()
        },
        response_count: if usable { 2 } else { 0 },
        update_count: if usable { 1 } else { 0 },
        capture_bytes: 128,
        protobuf_message_bytes: 64,
        capture_envelope_bytes: 128,
        capture_sha256: sha256_text(&format!("{capture_id}-{family}")),
        advertised_model_revisions: if interfaces {
            [
                (
                    "urn:nokia.com:srlinux:chassis:interfaces:srl_nokia-interfaces".to_string(),
                    "2026-03-31".to_string(),
                ),
                (
                    "urn:nokia.com:srlinux:chassis:if-ip:srl_nokia-if-ip".to_string(),
                    "2026-03-31".to_string(),
                ),
            ]
            .into_iter()
            .collect()
        } else {
            [(
                "urn:nokia.com:srlinux:net-inst:network-instance:srl_nokia-network-instance"
                    .to_string(),
                "2026-03-31".to_string(),
            )]
            .into_iter()
            .collect()
        },
        normalization: usable.then(|| {
            serde_json::json!({
                "normalizer_id": "interface_srlinux_native_normalizer",
                "parser_revision": bonsai::srlinux_native_interfaces::SRLINUX_PARSER_REVISION,
                "mapping_revision": bonsai::srlinux_native_interfaces::SRLINUX_MAPPING_REVISION,
                "decode_failed": false,
                "invalid_entities": 0,
                "entities_omitted": 0,
                "output_facts_omitted": 0,
                "family_records_decoded": 1,
                "family_facts_emitted": 1,
                "facts_emitted": 1
            })
        }),
        typed_facts: if usable {
            vec![srl_valid_fact(
                family,
                capture_id,
                &sha256_text(&format!("{capture_id}-{family}")),
                device_id,
            )]
        } else {
            vec![]
        },
        completeness: [
            (
                "transport_completion".to_string(),
                if usable { "complete" } else { "failed" }.to_string(),
            ),
            (
                "scoped_synchronization".to_string(),
                if usable { "established" } else { "missing" }.to_string(),
            ),
            (
                "normalization_outcome".to_string(),
                if usable { "complete" } else { "not_attempted" }.to_string(),
            ),
            (
                "population_completeness".to_string(),
                if usable {
                    "complete_within_scope"
                } else {
                    "unavailable"
                }
                .to_string(),
            ),
            (
                "field_coverage".to_string(),
                if usable {
                    "explicitly_reported"
                } else {
                    "unknown"
                }
                .to_string(),
            ),
            (
                "durable_publication".to_string(),
                "not_attempted".to_string(),
            ),
            (
                "latest_usable_evidence".to_string(),
                if usable {
                    "usable_within_shadow_scope"
                } else {
                    "not_usable_failed_attempt"
                }
                .to_string(),
            ),
        ]
        .into_iter()
        .collect(),
        usable,
        raw_capture_sha256: sha256_text(&format!("{capture_id}-{family}")),
    }
}

fn srl_capture(
    capture_id: &str,
    outcome: &str,
    device_id: &str,
) -> bonsai::srlinux_interface_acquisition::SrlinuxCaptureResult {
    let usable = outcome == "completed_within_scope";
    bonsai::srlinux_interface_acquisition::SrlinuxCaptureResult {
        capture_id: capture_id.into(),
        device_id: device_id.into(),
        device_address: "198.51.100.34:57400".into(),
        collector_id: "bonsai-local".into(),
        inventory_revision_ns: 1,
        execution_generation: None,
        profile: bonsai::srlinux_interface_acquisition::SRLINUX_PROFILE.into(),
        exact_artifact: true,
        qualification_disposition: "experimental_exact_profile_shadow_only".into(),
        outcome: outcome.into(),
        failure_detail: if usable {
            None
        } else {
            Some("controlled failed capture".into())
        },
        started_at: "2026-01-01T00:00:00Z".into(),
        started_at_ns: 1,
        completed_at: "2026-01-01T00:00:01Z".into(),
        completed_at_ns: 2,
        interface_family: srl_family("interfaces", capture_id, usable, device_id),
        network_instance_family: srl_family("network-instances", capture_id, usable, device_id),
        shadow_only: true,
        non_atomic_snapshot_disclosure: "independent families; not an atomic device snapshot"
            .into(),
    }
}

fn srl_target(address: &str, artifact: Option<&str>) -> TargetConfig {
    TargetConfig {
        address: address.into(),
        enabled: true,
        vendor: Some("nokia.srlinux".into()),
        inventory_platform: Some("nokia.srlinux".into()),
        hostname: Some("srl1".into()),
        external_id: Some("netbox:device:srl1".into()),
        software_build: artifact.map(str::to_string),
        security: Some(GnmiSecurityMode::Plaintext),
        ..Default::default()
    }
}

#[tokio::test]
async fn srlinux_api_authorization_scope_and_independent_shadow_retrieval_are_enforced() {
    let h = harness().await;
    let address = "198.51.100.34";
    let device = srl_target(
        &format!("{address}:57400"),
        Some(bonsai::srlinux_interface_acquisition::SRLINUX_EXACT_ARTIFACT),
    );
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register srlinux target");
    let canonical = bonsai::srlinux_interface_acquisition::canonical_device_id(&device);
    let capture = srl_capture("srl-api-cap", "completed_within_scope", &canonical);
    bonsai::srlinux_interface_acquisition::persist_capture_evidence(&h.store, &capture)
        .await
        .expect("persist srlinux evidence");

    let base = format!("/api/devices/{address}/native-interfaces/srlinux-native");
    let collect = format!("{base}/collect");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let (status, _) = request(&h.router, "GET", &base, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = request(
        &h.router,
        "POST",
        &collect,
        None,
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = request(&h.router, "GET", &base, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["promotion"], "shadow_only");
    assert_eq!(body["authoritative_projection"], "none");
    assert_eq!(body["support"]["exact_inventory_artifact"], true);
    assert_eq!(
        body["evidence"]["interface_family"]["capture_id"],
        "srl-api-cap-interfaces"
    );
    assert_eq!(
        body["evidence"]["network_instance_family"]["capture_id"],
        "srl-api-cap-network-instances"
    );
    assert_eq!(
        body["evidence"]["interface_family"]["typed_facts"][0]["fact_kind"],
        "interface.state"
    );
    assert_eq!(
        body["evidence"]["network_instance_family"]["typed_facts"][0]["fact_kind"],
        "network_instance.state"
    );

    let (_, wrong_read_key) = h
        .store
        .auth_store
        .create_api_key(
            "srl-wrong-reader",
            "routing:read:speaker=netbox:device:other",
            0,
        )
        .expect("wrong reader");
    let (_, read_key) = h
        .store
        .auth_store
        .create_api_key(
            "srl-reader",
            &format!("routing:read:speaker={canonical}"),
            0,
        )
        .expect("reader");
    let tenant_only = scoped_routing_key(
        &h.store,
        "srl-tenant-only",
        "routing:read:tenant_id=tenant-a",
    )
    .await;
    let vrf_only =
        scoped_routing_key(&h.store, "srl-vrf-only", "routing:read:vrf_rd=65000:100").await;
    let speaker_tenant = scoped_routing_key(
        &h.store,
        "srl-speaker-tenant",
        &format!("routing:read:speaker={canonical},tenant_id=tenant-a"),
    )
    .await;

    let (status, _) = request(&h.router, "GET", &base, Some(&wrong_read_key), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = request(&h.router, "GET", &base, Some(&read_key), None).await;
    assert_eq!(status, StatusCode::OK);
    for key in [&tenant_only, &vrf_only, &speaker_tenant] {
        let (status, body) = request(&h.router, "GET", &base, Some(key), None).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "tenant/VRF-constrained key must fail closed: {body}"
        );
    }
    let (status, _) = request(
        &h.router,
        "POST",
        &collect,
        Some(&viewer),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "viewer cannot collect");

    // A synchronized positive-empty family population is retrievable rather
    // than failing closed as malformed usable evidence. It remains categorical
    // positive-empty evidence, not an inferred empty table.
    let mut empty_capture = srl_capture("srl-empty-cap", "completed_within_scope", &canonical);
    empty_capture.completed_at_ns = 3;
    for family in [
        &mut empty_capture.interface_family,
        &mut empty_capture.network_instance_family,
    ] {
        family.completed_at_ns = 3;
        family.typed_facts.clear();
        family.source_event_min_ns = None;
        family.source_event_max_ns = None;
        family.clock_qualification =
            bonsai::native_evidence::EvidenceClockQualification::no_source_events();
        if let Some(report) = family
            .normalization
            .as_mut()
            .and_then(|v| v.as_object_mut())
        {
            report.insert("facts_emitted".into(), serde_json::json!(0));
            report.insert("family_records_decoded".into(), serde_json::json!(0));
            report.insert("family_facts_emitted".into(), serde_json::json!(0));
        }
        family
            .completeness
            .insert("population_completeness".into(), "positive_empty".into());
        family.completeness.insert(
            "latest_usable_evidence".into(),
            "usable_positive_empty_shadow_scope".into(),
        );
    }
    bonsai::srlinux_interface_acquisition::persist_capture_evidence(&h.store, &empty_capture)
        .await
        .expect("persist positive-empty srlinux evidence");
    let (status, body) = request(&h.router, "GET", &base, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["evidence"]["interface_family"]["completeness"]["population_completeness"],
        "positive_empty"
    );
    assert_eq!(
        body["evidence"]["network_instance_family"]["completeness"]["latest_usable_evidence"],
        "usable_positive_empty_shadow_scope"
    );

    let mut unsupported = device.clone();
    unsupported.software_build = Some("ghcr.io/nokia/srlinux:25.7.1".into());
    h.registry
        .update_device_with_audit(unsupported, "bn02404-test", "test_update")
        .expect("update artifact");
    let (_, write_key) = h
        .store
        .auth_store
        .create_api_key(
            "srl-writer",
            &format!("routing:write:speaker={canonical}"),
            0,
        )
        .expect("writer");
    let (status, body) = request(
        &h.router,
        "POST",
        &collect,
        Some(&write_key),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["capture"]["outcome"], "unsupported_profile");
}

#[tokio::test]
async fn srlinux_lossless_nanosecond_api_transport_uses_decimal_strings() {
    let h = harness().await;
    let address = "198.51.100.37";
    let device = srl_target(
        &format!("{address}:57400"),
        Some(bonsai::srlinux_interface_acquisition::SRLINUX_EXACT_ARTIFACT),
    );
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register srlinux target");
    let canonical = bonsai::srlinux_interface_acquisition::canonical_device_id(&device);
    let start = 1_767_225_600_000_000_001u64;
    let complete = 1_767_225_600_001_000_003u64;
    let mut capture = srl_capture("srl-lossless-cap", "completed_within_scope", &canonical);
    capture.started_at_ns = start;
    capture.completed_at_ns = complete;
    capture.inventory_revision_ns = start;
    for family in [
        &mut capture.interface_family,
        &mut capture.network_instance_family,
    ] {
        family.started_at_ns = start;
        family.completed_at_ns = complete;
        family.first_response_received_at_ns = Some(start);
        family.last_response_received_at_ns = Some(start);
        family.sync_at_ns = Some(complete);
        family.transport_completed_at_ns = Some(complete);
        family.inventory_revision_ns = start;
        srl_mutate_first_fact(family, |fact| {
            fact.source.session_epoch = start;
        });
    }
    bonsai::srlinux_interface_acquisition::persist_capture_evidence(&h.store, &capture)
        .await
        .expect("persist high-precision evidence");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let base = format!("/api/devices/{address}/native-interfaces/srlinux-native");
    let (status, text) = request_text(&h.router, "GET", &base, Some(&viewer)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(
        text.contains(&format!("\"completed_at_ns\":\"{complete}\"")),
        "raw JSON must carry exact decimal nanoseconds without JavaScript-number rounding: {text}"
    );
    assert!(
        text.contains(&format!("\"started_at_ns\":\"{start}\"")),
        "raw JSON must carry exact acquisition start nanoseconds"
    );
    assert!(!text.contains("1.767225600001e"));
    assert!(
        text.contains(&format!("\"session_epoch\":\"{start}\"")),
        "typed-fact inventory-revision session identity must use lossless decimal-string API transport: {text}"
    );
    assert!(
        !text.contains(&format!("\"session_epoch\":{start}")),
        "typed-fact session identity must not remain a JavaScript-lossy JSON number"
    );
    let parsed: Value = serde_json::from_str(&text).expect("json body");
    assert_eq!(
        parsed["evidence"]["interface_family"]["completed_at_ns"],
        complete.to_string()
    );
}

#[tokio::test]
async fn srlinux_retained_fact_identity_and_family_slots_fail_closed_through_retrieval() {
    let h = harness().await;
    let address = "198.51.100.36";
    let device = srl_target(
        &format!("{address}:57400"),
        Some(bonsai::srlinux_interface_acquisition::SRLINUX_EXACT_ARTIFACT),
    );
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register srlinux target");
    let canonical = bonsai::srlinux_interface_acquisition::canonical_device_id(&device);
    let capture = srl_capture("srl-integrity-cap", "completed_within_scope", &canonical);
    let valid = srl_observation(&canonical, &capture);
    let base = format!("/api/devices/{address}/native-interfaces/srlinux-native");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;

    h.store
        .upsert_config_item(ConfigItemRecord {
            id: valid.observation_id.clone(),
            config_class: bonsai::srlinux_interface_acquisition::SRLINUX_OBSERVATION_CLASS.into(),
            vendor: "srlinux".into(),
            name: canonical.clone(),
            version: "1".into(),
            content_json: serde_json::to_string(&valid).unwrap(),
            enabled: true,
            created_by: "srlinux-native-interface-acquisition".into(),
        })
        .await
        .expect("insert valid observation");
    let (status, body) = request(&h.router, "GET", &base, Some(&viewer), None).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "valid baseline must retrieve: {body}"
    );

    for scenario in [
        "foreign-device",
        "foreign-namespace",
        "wrong-family-kind",
        "unsupported-kind",
        "wrong-capture",
        "wrong-parser",
        "wrong-mapping",
        "wrong-evidence-digest",
        "invalid-payload",
        "authoritative-trust",
        "positive-empty-contradiction",
        "positive-empty-decoded-contradiction",
        "fact-accounting-contradiction",
        "future-observation-time",
    ] {
        let mut mutated = valid.clone();
        match scenario {
            "foreign-device" => {
                srl_mutate_first_fact(mutated.interface_family.as_mut().unwrap(), |fact| {
                    fact.subject.device_id = "netbox:device:foreign".into();
                })
            }
            "foreign-namespace" => {
                srl_mutate_first_fact(mutated.interface_family.as_mut().unwrap(), |fact| {
                    fact.subject.network_namespace = Some("asic-1".into());
                })
            }
            "wrong-family-kind" => {
                let interface_digest = mutated
                    .interface_family
                    .as_ref()
                    .unwrap()
                    .capture_sha256
                    .clone();
                let interface_capture = mutated
                    .interface_family
                    .as_ref()
                    .unwrap()
                    .capture_id
                    .clone();
                let foreign_kind = srl_valid_fact(
                    "network-instances",
                    "srl-integrity-cap",
                    &interface_digest,
                    &canonical,
                );
                mutated.interface_family.as_mut().unwrap().typed_facts[0] =
                    srl_mutate_fact_json(&foreign_kind, |fact| {
                        fact.source.capture_id = interface_capture;
                    });
            }
            "unsupported-kind" => {
                srl_mutate_first_fact(mutated.interface_family.as_mut().unwrap(), |fact| {
                    fact.fact_kind = "bfd.peer".into();
                })
            }
            "wrong-capture" => {
                srl_mutate_first_fact(mutated.interface_family.as_mut().unwrap(), |fact| {
                    fact.source.capture_id = "srl-integrity-cap-network-instances".into();
                })
            }
            "wrong-parser" => {
                srl_mutate_first_fact(mutated.interface_family.as_mut().unwrap(), |fact| {
                    fact.payload.parser_revision = "wrong-parser".into();
                })
            }
            "wrong-mapping" => {
                srl_mutate_first_fact(mutated.interface_family.as_mut().unwrap(), |fact| {
                    fact.payload.mapping_revision = Some("wrong-mapping".into());
                })
            }
            "wrong-evidence-digest" => {
                srl_mutate_first_fact(mutated.interface_family.as_mut().unwrap(), |fact| {
                    fact.evidence[0].sha256 = "f".repeat(64);
                })
            }
            "invalid-payload" => {
                srl_mutate_first_fact(mutated.interface_family.as_mut().unwrap(), |fact| {
                    fact.payload.fields.as_mut().expect("typed fields")["interface_name"] =
                        serde_json::json!("");
                })
            }
            "authoritative-trust" => {
                srl_mutate_first_fact(mutated.interface_family.as_mut().unwrap(), |fact| {
                    fact.trust = bonsai::typed_facts::TrustClass::Authoritative;
                })
            }
            "positive-empty-contradiction" => {
                let family = mutated.interface_family.as_mut().unwrap();
                family
                    .completeness
                    .insert("population_completeness".into(), "positive_empty".into());
                family.completeness.insert(
                    "latest_usable_evidence".into(),
                    "usable_positive_empty_shadow_scope".into(),
                );
            }
            "positive-empty-decoded-contradiction" => {
                let family = mutated.interface_family.as_mut().unwrap();
                family.typed_facts.clear();
                family
                    .completeness
                    .insert("population_completeness".into(), "positive_empty".into());
                family.completeness.insert(
                    "latest_usable_evidence".into(),
                    "usable_positive_empty_shadow_scope".into(),
                );
                if let Some(report) = family
                    .normalization
                    .as_mut()
                    .and_then(|v| v.as_object_mut())
                {
                    report.insert("facts_emitted".into(), serde_json::json!(0));
                    report.insert("family_facts_emitted".into(), serde_json::json!(0));
                }
            }
            "fact-accounting-contradiction" => {
                let family = mutated.interface_family.as_mut().unwrap();
                if let Some(report) = family
                    .normalization
                    .as_mut()
                    .and_then(|v| v.as_object_mut())
                {
                    report.insert("family_facts_emitted".into(), serde_json::json!(0));
                }
            }
            "future-observation-time" => {
                srl_mutate_first_fact(mutated.interface_family.as_mut().unwrap(), |fact| {
                    fact.observed_at = "2026-01-01T00:00:10Z".into();
                })
            }
            _ => unreachable!(),
        }
        srl_insert_observation_and_expect_invalid(
            &h, &base, &viewer, &canonical, &mutated, scenario,
        )
        .await;
    }

    let mut swapped = valid.clone();
    swapped.interface_family = Some(capture.network_instance_family.clone());
    swapped.network_instance_family = Some(capture.interface_family.clone());
    srl_insert_observation_and_expect_invalid(
        &h,
        &base,
        &viewer,
        &canonical,
        &swapped,
        "swapped-family-slots",
    )
    .await;

    let mut duplicated = valid.clone();
    duplicated.network_instance_family = Some(capture.interface_family.clone());
    srl_insert_observation_and_expect_invalid(
        &h,
        &base,
        &viewer,
        &canonical,
        &duplicated,
        "duplicate-family-population",
    )
    .await;

    let mut interface_facts_in_network_slot = valid.clone();
    interface_facts_in_network_slot
        .network_instance_family
        .as_mut()
        .unwrap()
        .typed_facts = capture.interface_family.typed_facts.clone();
    srl_insert_observation_and_expect_invalid(
        &h,
        &base,
        &viewer,
        &canonical,
        &interface_facts_in_network_slot,
        "interface-facts-in-network-instance-slot",
    )
    .await;
}

#[tokio::test]
async fn srlinux_bounded_large_retained_population_remains_retrievable() {
    let h = harness().await;
    let address = "198.51.100.38";
    let device = srl_target(
        &format!("{address}:57400"),
        Some(bonsai::srlinux_interface_acquisition::SRLINUX_EXACT_ARTIFACT),
    );
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register srlinux target");
    let canonical = bonsai::srlinux_interface_acquisition::canonical_device_id(&device);
    let mut capture = srl_capture("srl-large-cap", "completed_within_scope", &canonical);
    let mut family_fact_counts = Vec::new();
    for family in [
        &mut capture.interface_family,
        &mut capture.network_instance_family,
    ] {
        let family_name = family.family.clone();
        let digest = family.capture_sha256.clone();
        let mut facts = Vec::new();
        for index in 0..1200usize {
            let fact = srl_mutate_fact_json(
                &srl_valid_fact(&family_name, "srl-large-cap", &digest, &canonical),
                |fact| {
                    let entity = if family_name == "interfaces" {
                        format!("ethernet-1/{index}")
                    } else {
                        format!("instance-{index}")
                    };
                    fact.subject.entity = Some(entity.clone());
                    if let Some(fields) = fact.payload.fields.as_mut() {
                        if family_name == "interfaces" {
                            fields["interface_name"] = Value::String(entity);
                        } else {
                            fields["network_instance_name"] = Value::String(entity);
                        }
                    }
                    fact.source.sequence = index as u64;
                    fact.quality.notes.push(format!(
                        "bounded-population-padding-{index:04x}-{}",
                        "x".repeat(420)
                    ));
                },
            );
            facts.push(fact);
            if serde_json::to_string(&facts).unwrap().len() > 1_750_000 {
                break;
            }
        }
        assert!(
            serde_json::to_string(&facts).unwrap().len() > 1_000_000,
            "large bounded regression must exercise substantial retained evidence"
        );
        assert!(
            serde_json::to_string(&facts).unwrap().len() < 2 * 1024 * 1024,
            "fixture must remain inside the per-family retained ceiling"
        );
        family_fact_counts.push((family_name, facts.len()));
        family.typed_facts = facts;
        family.update_count = family.typed_facts.len();
        if let Some(report) = family
            .normalization
            .as_mut()
            .and_then(|v| v.as_object_mut())
        {
            let count = family.typed_facts.len() as u64;
            report.insert("facts_emitted".into(), serde_json::json!(count));
            report.insert("family_facts_emitted".into(), serde_json::json!(count));
            report.insert("family_records_decoded".into(), serde_json::json!(count));
        }
    }
    assert!(
        family_fact_counts.iter().all(|(_, count)| *count > 500),
        "unexpectedly small large-population fixture: {family_fact_counts:?}"
    );
    bonsai::srlinux_interface_acquisition::persist_capture_evidence(&h.store, &capture)
        .await
        .expect("persist bounded large evidence");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let base = format!("/api/devices/{address}/native-interfaces/srlinux-native");
    let (status, text) = request_text(&h.router, "GET", &base, Some(&viewer)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "large retained evidence must remain retrievable"
    );
    assert!(
        text.len() < 12 * 1024 * 1024,
        "combined API response crossed its bounded ceiling: {} bytes",
        text.len()
    );
    assert!(
        text.len() > 3 * 1024 * 1024,
        "response fixture did not exercise duplicated observation plus latest-attempt evidence: {} bytes",
        text.len()
    );
    let parsed: Value = serde_json::from_str(&text).expect("json body");
    for (family_key, fixture_index) in [("interface_family", 0), ("network_instance_family", 1)] {
        let (family_name, count) = &family_fact_counts[fixture_index];
        assert_eq!(
            parsed["evidence"][family_key]["typed_facts"]
                .as_array()
                .unwrap()
                .len(),
            *count,
            "{family_name} observation population truncated"
        );
        assert_eq!(
            parsed["latest_attempt"]["capture"][family_key]["typed_facts"]
                .as_array()
                .unwrap()
                .len(),
            *count,
            "{family_name} latest-attempt population truncated"
        );
    }
}

#[tokio::test]
async fn srlinux_missing_remote_and_malformed_retained_evidence_fail_closed() {
    let h = harness().await;
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let (status, body) = request(
        &h.router,
        "GET",
        "/api/devices/203.0.113.34/native-interfaces/srlinux-native",
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    let address = "198.51.100.35";
    let mut device = srl_target(
        &format!("{address}:57400"),
        Some(bonsai::srlinux_interface_acquisition::SRLINUX_EXACT_ARTIFACT),
    );
    device.hostname = Some("srl-missing".into());
    device.external_id = Some("netbox:device:srl-missing".into());
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register srlinux target");
    let base = format!("/api/devices/{address}/native-interfaces/srlinux-native");
    let (status, body) = request(&h.router, "GET", &base, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "evidence_unavailable");
    assert_eq!(body["evidence"], serde_json::Value::Null);
    assert_eq!(body["latest_attempt"], serde_json::Value::Null);

    // Remote collector assignment is explicit fail-closed authority: no local fallback.
    device.collector_id = Some("remote-collector".into());
    h.registry
        .update_device_with_audit(device.clone(), "bn02404-test", "remote")
        .expect("assign remote collector");
    let (_, write_key) = h
        .store
        .auth_store
        .create_api_key(
            "srl-remote-writer",
            &format!(
                "routing:write:speaker={}",
                bonsai::srlinux_interface_acquisition::canonical_device_id(&device)
            ),
            0,
        )
        .expect("writer");
    let (status, body) = request(
        &h.router,
        "POST",
        &format!("{base}/collect"),
        Some(&write_key),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason_code"], "remote_collector_capture_unsupported");

    // Foreign content behind the correct retained item envelope is not empty evidence.
    device.collector_id = None;
    h.registry
        .update_device_with_audit(device.clone(), "bn02404-test", "local")
        .expect("clear remote collector");
    let canonical = bonsai::srlinux_interface_acquisition::canonical_device_id(&device);
    let namespace = "default";
    let mut foreign = bonsai::srlinux_interface_acquisition::StoredSrlinuxObservation {
        observation_id: bonsai::srlinux_interface_acquisition::observation_id(
            &canonical, namespace,
        ),
        device_id: "netbox:device:foreign".into(),
        network_namespace: namespace.into(),
        updated_at_ns: 2,
        ingested_at: Some("2026-01-01T00:00:01Z".into()),
        ingested_at_ns: Some(3),
        last_replayed_at: None,
        last_replayed_at_ns: None,
        interface_family: Some(srl_family(
            "interfaces",
            "foreign",
            true,
            "netbox:device:foreign",
        )),
        network_instance_family: None,
        latest_batch_identity: "foreign".into(),
        retained_batch_identities: vec!["foreign".into()],
        mixed_generation: false,
    };
    h.store
        .upsert_config_item(ConfigItemRecord {
            id: foreign.observation_id.clone(),
            config_class: bonsai::srlinux_interface_acquisition::SRLINUX_OBSERVATION_CLASS.into(),
            vendor: "srlinux".into(),
            name: canonical.clone(),
            version: "1".into(),
            content_json: serde_json::to_string(&foreign).unwrap(),
            enabled: true,
            created_by: "srlinux-native-interface-acquisition".into(),
        })
        .await
        .expect("insert foreign evidence");
    let (status, body) = request(&h.router, "GET", &base, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["reason_code"], "stored_srlinux_evidence_invalid");

    // The usable boolean alone must not manufacture observation evidence: a
    // retained family claiming usability without its successful transport,
    // synchronization, normalization and exact model-revision chain fails closed.
    foreign.device_id = canonical.clone();
    let mut bad_outcome = foreign.clone();
    bad_outcome
        .interface_family
        .as_mut()
        .expect("interface family")
        .outcome = "transport_failed".into();
    h.store
        .upsert_config_item(ConfigItemRecord {
            id: bad_outcome.observation_id.clone(),
            config_class: bonsai::srlinux_interface_acquisition::SRLINUX_OBSERVATION_CLASS.into(),
            vendor: "srlinux".into(),
            name: canonical.clone(),
            version: "1".into(),
            content_json: serde_json::to_string(&bad_outcome).unwrap(),
            enabled: true,
            created_by: "srlinux-native-interface-acquisition".into(),
        })
        .await
        .expect("insert bad-outcome evidence");
    let (status, body) = request(&h.router, "GET", &base, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["reason_code"], "stored_srlinux_evidence_invalid");

    let mut wrong_revision = foreign.clone();
    wrong_revision
        .interface_family
        .as_mut()
        .expect("interface family")
        .advertised_model_revisions
        .clear();
    h.store
        .upsert_config_item(ConfigItemRecord {
            id: wrong_revision.observation_id.clone(),
            config_class: bonsai::srlinux_interface_acquisition::SRLINUX_OBSERVATION_CLASS.into(),
            vendor: "srlinux".into(),
            name: canonical.clone(),
            version: "1".into(),
            content_json: serde_json::to_string(&wrong_revision).unwrap(),
            enabled: true,
            created_by: "srlinux-native-interface-acquisition".into(),
        })
        .await
        .expect("insert wrong-revision evidence");
    let (status, body) = request(&h.router, "GET", &base, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["reason_code"], "stored_srlinux_evidence_invalid");
}

#[tokio::test]
async fn native_assessment_api_enforces_authorization_and_assesses_frr_retained_evidence() {
    let h = harness().await;
    let observation = fresh_evidence();
    let address = observation.device_address.clone();
    let device = target(&address, None, None);
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register target");
    persist_observation(&h.store, &observation)
        .await
        .expect("persist retained FRR evidence");
    let canonical = canonical_device_id(&device);
    let uri = format!("/api/devices/{address}/native-interfaces/assessment");

    let (status, _) = request(&h.router, "GET", &uri, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let (status, body) = request(&h.router, "GET", &uri, Some(&viewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["schema"], "bonsai-native-interface-assessment-v1");
    assert_eq!(body["canonical_device"], canonical);
    assert_eq!(body["vendor"], "frr");
    assert_eq!(body["promotion"], "shadow_only");
    assert_eq!(body["authoritative_projection"], "none");
    assert_eq!(body["evidence_available"], true);
    assert!(
        body["envelopes"]
            .as_array()
            .expect("envelopes")
            .iter()
            .any(|envelope| {
                envelope["schema"] == "bonsai-native-evidence-envelope-v1"
                    && envelope["fact_kind"] == "interface.state"
                    && envelope["evidence_family"] == "interfaces.frr_json"
                    && envelope["usable"] == true
                    && envelope["shadow_only"] == true
            }),
        "FRR interface family must be exposed through the shared validated envelope: {body}"
    );
    assert!(
        body["assessment"]["interfaces"]
            .as_array()
            .expect("interface rows")
            .len()
            >= 2,
        "validated FRR interface facts must be summarized without acquisition: {body}"
    );
    assert_eq!(
        body["assessment"]["assessment_disposition"],
        "complete_scoped_assessment"
    );
    assert!(
        body["assessment"]["limitations"]
            .as_array()
            .expect("limitations")
            .iter()
            .any(|v| {
                v.as_str()
                    .is_some_and(|s| s.contains("not a current atomic network snapshot"))
            }),
        "mixed-generation qualification must remain visible: {body}"
    );

    let (_, wrong_key) = h
        .store
        .auth_store
        .create_api_key(
            "assessment-wrong-reader",
            "routing:read:speaker=netbox:device:other",
            0,
        )
        .expect("wrong scoped reader");
    let (status, _) = request(&h.router, "GET", &uri, Some(&wrong_key), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (_, exact_key) = h
        .store
        .auth_store
        .create_api_key(
            "assessment-exact-reader",
            &format!("routing:read:speaker={canonical}"),
            0,
        )
        .expect("exact scoped reader");
    let (status, scoped) = request(&h.router, "GET", &uri, Some(&exact_key), None).await;
    assert_eq!(status, StatusCode::OK, "{scoped}");
    assert_eq!(scoped["authorization_scope"]["restricted_key"], true);
}

fn eos_test_command_capture(
    key: &str,
    command: &str,
    output: Option<String>,
    started_ns: u64,
    outcome: &str,
) -> bonsai::enrichment::eos_l2::EosCommandCapture {
    let completed_ns = started_ns + 100_000_000;
    let canonical_output = output.and_then(|text| {
        serde_json::from_str::<Value>(&text)
            .ok()
            .map(|value| serde_json::to_string(&value).expect("canonical json"))
    });
    let digest = canonical_output.as_ref().map(|text| sha256_text(text));
    let output_len = canonical_output.as_ref().map(|text| text.len());
    bonsai::enrichment::eos_l2::EosCommandCapture {
        command_key: key.into(),
        command: command.into(),
        gnmi_path: format!("cli:/{command}"),
        outcome: outcome.into(),
        failure_detail: (outcome != "complete").then(|| "controlled family failure".into()),
        started_at: rfc3339_ns(started_ns as i64),
        completed_at: rfc3339_ns(completed_ns as i64),
        started_at_ns: started_ns,
        completed_at_ns: completed_ns,
        output: canonical_output,
        output_bytes: output_len,
        output_sha256: digest.clone(),
        output_digest_semantics: "sha256_extracted_reserialized_canonical_json".into(),
        wire_output_bytes: output_len,
        wire_output_sha256: digest,
    }
}

fn eos_test_observation(
    device_id: &str,
    address: &str,
    batch_started_ns: u64,
    fail_lldp: bool,
    fail_arp: bool,
) -> bonsai::enrichment::eos_l2::EosL2Observation {
    eos_test_observation_with_collector(
        device_id,
        address,
        batch_started_ns,
        fail_lldp,
        fail_arp,
        "collector-original",
    )
}

fn eos_test_observation_with_collector(
    device_id: &str,
    address: &str,
    batch_started_ns: u64,
    fail_lldp: bool,
    fail_arp: bool,
    collector_id: &str,
) -> bonsai::enrichment::eos_l2::EosL2Observation {
    use bonsai::enrichment::eos_l2::{
        EOS_ARPND_COMMAND, EOS_LLDP_COMMAND, EOS_MAC_COMMAND, EOS_VERSION_COMMAND, EOS_VLAN_COMMAND,
    };
    let outputs = [
        (
            "version",
            EOS_VERSION_COMMAND,
            r#"{"version":"4.37.0F","modelName":"cEOSLab"}"#,
        ),
        (
            "lldp",
            EOS_LLDP_COMMAND,
            include_str!("fixtures/bn024/lldp/eos-leaf02-show-lldp-neighbors-detail.json"),
        ),
        (
            "arpnd",
            EOS_ARPND_COMMAND,
            include_str!("fixtures/bn024/neighbor/eos-leaf02-show-arp-vrf-all.json"),
        ),
        (
            "mac",
            EOS_MAC_COMMAND,
            include_str!("fixtures/bn024/neighbor/eos-leaf02-show-mac-address-table-unicast.json"),
        ),
        (
            "vlan",
            EOS_VLAN_COMMAND,
            include_str!("fixtures/bn024/vlan/eos-leaf02-show-vlan-brief.json"),
        ),
    ];
    let commands = outputs
        .iter()
        .enumerate()
        .map(|(index, (key, command, output))| {
            let failed = (*key == "lldp" && fail_lldp) || (*key == "arpnd" && fail_arp);
            eos_test_command_capture(
                key,
                command,
                (!failed).then(|| (*output).to_string()),
                batch_started_ns + (index as u64 + 1) * 200_000_000,
                if failed { "failed" } else { "complete" },
            )
        })
        .collect();
    bonsai::enrichment::eos_l2::observation_from_command_captures(
        device_id,
        address,
        collector_id,
        7,
        Some(3),
        commands,
    )
    .expect("construct EOS test observation")
}

#[tokio::test]
async fn native_assessment_eos_mixed_generation_family_provenance_survives_failed_advancement() {
    let h = harness().await;
    let address = "198.51.100.61:6030";
    let device = eos_target(address);
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register EOS provenance target");
    let canonical = bonsai::registry::device_identity_key(&device);
    let first_start = 1_767_000_000_000_000_000u64;
    let mut first = eos_test_observation(&canonical, address, first_start, false, false);
    // Simulate a legitimately retained historical row that predates exact
    // command-start provenance. It must remain explicitly unknown rather than
    // inheriting the newer batch start.
    first
        .families
        .iter_mut()
        .find(|family| family.fact_kind == "arpnd.neighbor")
        .expect("arp family")
        .acquisition_started_at_ns = None;
    bonsai::enrichment::eos_l2::persist_observation(&h.store, &first)
        .await
        .expect("persist first EOS observation");
    let second_start = first_start + 20_000_000_000;
    let second = eos_test_observation_with_collector(
        &canonical,
        address,
        second_start,
        false,
        true,
        "collector-successor",
    );
    bonsai::enrichment::eos_l2::persist_observation(&h.store, &second)
        .await
        .expect("persist mixed-generation EOS observation");
    let mut spine = target("10.0.0.21", None, None);
    spine.hostname = Some("spine01".into());
    spine.external_id = Some("containerlab:eos-lldp-spine01-candidate".into());
    h.registry
        .add_device_with_audit(spine, "bn02404-test", "test_add")
        .expect("register LLDP corroborating inventory candidate");

    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let host = address.split(':').next().expect("host");
    let (status, body) = request(
        &h.router,
        "GET",
        &format!("/api/devices/{host}/native-interfaces/assessment"),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let envelopes = body["envelopes"].as_array().expect("envelopes");
    let arp = envelopes
        .iter()
        .find(|envelope| envelope["fact_kind"] == "arpnd.neighbor")
        .expect("retained ARP envelope");
    let lldp = envelopes
        .iter()
        .find(|envelope| envelope["fact_kind"] == "lldp.neighbor")
        .expect("retained LLDP envelope");
    assert_eq!(arp["originating_capture_id"], first.capture_id);
    assert_eq!(lldp["originating_capture_id"], second.capture_id);
    assert_ne!(
        arp["originating_capture_id"],
        lldp["originating_capture_id"]
    );
    assert!(arp["local_acquisition_started_ns"].is_null(), "{arp}");
    assert!(
        arp["provenance_limitations"]
            .as_array()
            .expect("limitations")
            .iter()
            .any(|value| value
                .as_str()
                .is_some_and(|text| { text.contains("acquisition_started_at_ns_not_retained") })),
        "missing historical acquisition start must be explicit: {arp}"
    );
    assert_eq!(arp["collector_id"], "collector-original");
    assert_eq!(
        lldp["collector_id"], "collector-successor",
        "the newer family must not rewrite original collector provenance and vice versa: {body}"
    );
    assert_eq!(body["feature_states"]["lldp_adjacency"], "available");
    assert_eq!(
        body["feature_states"]["vendor_specific_l2"]["arpnd_neighbor"], "available",
        "failed newer ARP acquisition must not erase prior usable family evidence: {body}"
    );
    assert_eq!(
        body["acquisition_lifecycle"]["latest_attempt"].is_null(),
        false,
        "latest attempt lifecycle must remain distinct from retained evidence: {body}"
    );
    let lldp_rows = body["assessment"]["lldp_adjacency"]["assessments"]
        .as_array()
        .expect("LLDP assessment rows");
    let spine_row = lldp_rows
        .iter()
        .find(|row| row["remote_system_name"] == "spine01")
        .expect("spine01 LLDP assessment row");
    assert_eq!(
        spine_row["remote_device_resolution"]["status"], "candidate",
        "hostname/management-address inventory evidence is corroborating candidate evidence, not exact chassis proof: {spine_row}"
    );
    assert_eq!(
        spine_row["remote_interface_resolution"]["status"], "unresolved",
        "a remote port name alone is not a verified remote interface: {spine_row}"
    );
    assert_eq!(
        spine_row["reverse_evidence"], "not_resolvable",
        "missing reciprocal evidence is unavailable/not resolvable, not positively absent: {spine_row}"
    );

    let mut contradictory = eos_test_observation(
        &canonical,
        address,
        second_start + 20_000_000_000,
        false,
        false,
    );
    let family = contradictory
        .families
        .iter_mut()
        .find(|family| family.fact_kind == "arpnd.neighbor")
        .expect("arp family");
    family.acquisition_started_at_ns = Some(family.observed_at_ns + 1);
    assert!(
        bonsai::enrichment::eos_l2::persist_observation(&h.store, &contradictory)
            .await
            .is_err(),
        "contradictory actual same-family timing must remain rejected"
    );
}

#[tokio::test]
async fn native_assessment_eos_unrelated_family_facts_do_not_starve_lldp_input_budget() {
    let h = harness().await;
    let address = "198.51.100.65:6030";
    let device = eos_target(address);
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register EOS relevant-budget target");
    let canonical = bonsai::registry::device_identity_key(&device);
    let mut observation =
        eos_test_observation(&canonical, address, 1_769_000_000_000_000_000, false, false);
    let arp_fact = observation
        .facts
        .iter()
        .find(|fact| fact["fact_kind"] == "arpnd.neighbor")
        .cloned()
        .expect("ARP fixture fact");
    let initial_arp_count = observation
        .facts
        .iter()
        .filter(|fact| fact["fact_kind"] == "arpnd.neighbor")
        .count();
    let additional_unrelated = 2_060usize;
    for _ in 0..additional_unrelated {
        // Duplicate analytical-noise rows are sufficient for this admission
        // control: they are valid typed evidence but irrelevant to the LLDP
        // assessment family, so they must not consume its bounded population.
        observation.facts.push(arp_fact.clone());
    }
    let arp_family = observation
        .families
        .iter_mut()
        .find(|family| family.fact_kind == "arpnd.neighbor")
        .expect("ARP family");
    arp_family.facts_emitted += additional_unrelated;
    arp_family.facts_retained += additional_unrelated;
    observation.facts_emitted += additional_unrelated;
    observation.facts_retained += additional_unrelated;
    let lldp_fact_count = observation
        .facts
        .iter()
        .filter(|fact| fact["fact_kind"] == "lldp.neighbor")
        .count();
    assert!(initial_arp_count + additional_unrelated > 2_048);
    bonsai::enrichment::eos_l2::persist_observation(&h.store, &observation)
        .await
        .expect("persist EOS relevant-budget observation");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let host = address.split(':').next().expect("host");
    let (status, body) = request(
        &h.router,
        "GET",
        &format!("/api/devices/{host}/native-interfaces/assessment"),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["assessment"]["input_coverage"]["lldp"]["admitted_facts"]
            .as_u64()
            .expect("admitted LLDP count") as usize,
        lldp_fact_count,
        "unrelated ARP/MAC/VLAN facts must not starve relevant LLDP evidence: {body}"
    );
    assert_eq!(
        body["assessment"]["input_coverage"]["lldp"]["omitted_relevant_facts"], 0,
        "{body}"
    );
    assert_eq!(body["resource_bounds"]["input_facts_omitted"], 0, "{body}");
    assert_eq!(body["state"], "complete_scoped_assessment", "{body}");
}

#[tokio::test]
async fn native_assessment_eos_failed_family_without_digest_is_lifecycle_not_integrity_failure() {
    let h = harness().await;
    let address = "198.51.100.62:6030";
    let device = eos_target(address);
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register EOS failed-family target");
    let canonical = bonsai::registry::device_identity_key(&device);
    let observation =
        eos_test_observation(&canonical, address, 1_768_000_000_000_000_000, true, false);
    bonsai::enrichment::eos_l2::persist_observation(&h.store, &observation)
        .await
        .expect("persist partial EOS observation");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let host = address.split(':').next().expect("host");
    let (status, body) = request(
        &h.router,
        "GET",
        &format!("/api/devices/{host}/native-interfaces/assessment"),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["feature_states"]["lldp_adjacency"],
        "unusable_or_failed_latest_evidence"
    );
    assert_eq!(
        body["feature_states"]["vendor_specific_l2"]["arpnd_neighbor"],
        "available"
    );
    assert!(
        !body["envelopes"]
            .as_array()
            .expect("envelopes")
            .iter()
            .any(|envelope| envelope["fact_kind"] == "lldp.neighbor"),
        "a digest-less failed family is lifecycle evidence, not a fabricated usable envelope: {body}"
    );
    let families = body["acquisition_lifecycle"]["family_lifecycle"]
        .as_array()
        .expect("family lifecycle");
    let lldp = families
        .iter()
        .find(|family| family["fact_kind"] == "lldp.neighbor")
        .expect("failed lldp lifecycle row");
    assert_eq!(lldp["capture_digest_present"], false);
    assert_eq!(lldp["lifecycle"], "attempt_without_retained_output");
}

#[tokio::test]
async fn native_assessment_frr_historical_family_provenance_survives_unrelated_advancement() {
    let h = harness().await;
    let first_started = bonsai::graph::common::now_ns() - 20_000_000_000;
    let first = production_evidence_with_outputs(first_started, "", "", "");
    let address = first.device_address.clone();
    let device = target(&address, None, None);
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register FRR provenance target");
    bonsai::enrichment::frr_interfaces::persist_observation(&h.store, &first)
        .await
        .expect("persist first FRR observation");

    let (neighbor, mac, vlan) = empty_l2_outputs();
    let mut second_raw =
        production_raw_envelope(first_started + 10_000_000_000, neighbor, mac, vlan);
    let interface_command = second_raw
        .commands
        .get_mut("interfaces")
        .expect("interfaces command");
    interface_command.outcome = "failed".into();
    interface_command.output = None;
    interface_command.output_bytes = None;
    interface_command.output_sha256 = None;
    interface_command.detail = Some("controlled interface family failure".into());
    let second = production_evidence_from_raw(second_raw, first_started + 10_000_000_000);
    bonsai::enrichment::frr_interfaces::persist_observation(&h.store, &second)
        .await
        .expect("persist advanced mixed-generation FRR observation");

    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let (status, body) = request(
        &h.router,
        "GET",
        &format!("/api/devices/{address}/native-interfaces/assessment"),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let interface_retained = second
        .family_states
        .iter()
        .find(|family| family.fact_kind == "interface.state")
        .and_then(|family| family.retained.as_ref());
    assert!(
        interface_retained.is_none(),
        "test setup must fail the newer interface family"
    );
    let envelopes = body["envelopes"].as_array().expect("envelopes");
    let interface = envelopes
        .iter()
        .find(|envelope| envelope["fact_kind"] == "interface.state")
        .expect("historical interface envelope");
    assert_eq!(interface["originating_capture_id"], first.capture_id);
    assert_eq!(interface["batch_capture_id"], first.capture_id);
    assert_eq!(interface["collector_id"], first.collector_id);
    assert_ne!(interface["originating_capture_id"], second.capture_id);
    let first_start = first
        .family_states
        .iter()
        .find(|family| family.fact_kind == "interface.state")
        .and_then(|family| family.retained.as_ref())
        .and_then(|retained| retained.acquisition_started_at_ns)
        .expect("first family start");
    assert_eq!(
        interface["local_acquisition_started_ns"],
        first_start.to_string(),
        "historical freshness must not be renewed by unrelated family advancement: {interface}"
    );
    assert_eq!(body["feature_states"]["interface_state"], "available");
    assert_eq!(
        body["feature_states"]["vendor_specific_l2"]["arpnd_neighbor"], "available",
        "unrelated successful ARP evidence must have outcome-sensitive availability: {body}"
    );
    assert_eq!(
        body["feature_states"]["vendor_specific_l2"]["mac_forwarding"], "available",
        "{body}"
    );
    assert_eq!(
        body["feature_states"]["vendor_specific_l2"]["vlan_bridge_domain"], "available",
        "{body}"
    );
    assert_eq!(
        body["acquisition_lifecycle"]["latest_attempt"].is_null(),
        false,
        "latest failed family attempt must remain distinct: {body}"
    );
}

#[tokio::test]
async fn native_assessment_frr_initial_failed_attempt_is_distinct_from_never_acquired() {
    let h = harness().await;
    let address = "198.51.100.63";
    let mut device = target(address, None, None);
    device.external_id = Some("containerlab:bn024-frr-initial-failed".into());
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register FRR failed-attempt target");
    bonsai::enrichment::frr_interfaces::record_acquisition_failure(
        &h.store,
        &device,
        bonsai::graph::common::now_ns() - 1_000_000_000,
        "transport_failed",
        "controlled initial failure",
    )
    .await
    .expect("record initial FRR failure");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let (status, body) = request(
        &h.router,
        "GET",
        &format!("/api/devices/{address}/native-interfaces/assessment"),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "evidence_unavailable");
    assert_eq!(body["evidence_available"], false);
    assert_eq!(body["acquisition_lifecycle"]["never_acquired"], false);
    assert_eq!(
        body["acquisition_lifecycle"]["latest_attempt"]["outcome"],
        "failed"
    );
    assert_eq!(
        body["feature_states"]["interface_state"],
        "unusable_or_failed_latest_evidence"
    );

    let empty_address = "198.51.100.64";
    let mut empty_device = target(empty_address, None, None);
    empty_device.external_id = Some("containerlab:bn024-frr-never-acquired".into());
    h.registry
        .add_device_with_audit(empty_device, "bn02404-test", "test_add")
        .expect("register never-acquired FRR target");
    let (status, empty) = request(
        &h.router,
        "GET",
        &format!("/api/devices/{empty_address}/native-interfaces/assessment"),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["acquisition_lifecycle"]["never_acquired"], true);
    assert_eq!(empty["feature_states"]["interface_state"], "not_acquired");
}

#[tokio::test]
async fn native_assessment_restricted_candidate_scan_is_authorized_before_truncation() {
    let h = harness().await;
    for index in 0..130u32 {
        let hidden_address = format!("198.51.100.{}", 80 + index);
        let mut hidden = target(&hidden_address, None, None);
        hidden.hostname = Some(format!("hidden-inventory-{index}"));
        hidden.external_id = Some(format!("containerlab:hidden-inventory-{index}"));
        h.registry
            .add_device_with_audit(hidden, "bn02404-test", "test_add")
            .expect("register hidden inventory target");
    }
    let observation = fresh_evidence();
    let address = observation.device_address.clone();
    let device = target(&address, None, None);
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register authorized assessment target");
    persist_observation(&h.store, &observation)
        .await
        .expect("persist authorized FRR evidence");
    let canonical = canonical_device_id(&device);
    let (_, exact_key) = h
        .store
        .auth_store
        .create_api_key(
            "assessment-restricted-scan-reader",
            &format!("routing:read:speaker={canonical}"),
            0,
        )
        .expect("exact scoped reader");
    let (status, body) = request(
        &h.router,
        "GET",
        &format!("/api/devices/{address}/native-interfaces/assessment"),
        Some(&exact_key),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["resource_bounds"]["inventory_identity_candidates_omitted"], 0,
        "hidden unauthorized inventory must not consume the restricted candidate budget: {body}"
    );
    assert_eq!(
        body["resource_bounds"]["inventory_identity_candidates_truncated"],
        false
    );
    assert_eq!(
        body["assessment"]["input_coverage"]["inventory_identity_scan_complete"],
        true
    );
}

#[tokio::test]
async fn native_assessment_api_preserves_srlinux_subinterface_zero_and_attachment_qualification() {
    let h = harness().await;
    let address = "198.51.100.44";
    let device = srl_target(
        &format!("{address}:57400"),
        Some(bonsai::srlinux_interface_acquisition::SRLINUX_EXACT_ARTIFACT),
    );
    h.registry
        .add_device_with_audit(device.clone(), "bn02404-test", "test_add")
        .expect("register srlinux target");
    let canonical = bonsai::srlinux_interface_acquisition::canonical_device_id(&device);
    let mut capture = srl_capture("srl-assessment-cap", "completed_within_scope", &canonical);

    // Make the otherwise minimal fixture an exact structured subinterface-zero
    // occurrence. The canonical entity remains the base interface; index zero
    // is a distinct structured refinement, not a dotted-name inference.
    srl_mutate_first_fact(&mut capture.interface_family, |fact| {
        fact.subject.interface_identity = Some(bonsai::typed_facts::InterfaceSubjectIdentity {
            kind: bonsai::typed_facts::InterfaceIdentityKind::Subinterface,
            parent_entity: Some("ethernet-1/1".into()),
            subinterface_index: Some(0),
            vendor_native_name: Some("ethernet-1/1.0".into()),
        });
        let mut fields = fact.payload.fields.take().expect("fields");
        fields["interface_name"] = serde_json::json!("ethernet-1/1.0");
        fields["parent_interface"] = serde_json::json!("ethernet-1/1");
        fields["ip_addresses"] = serde_json::json!({"state":"known","value":["192.0.2.1/31"]});
        fact.payload.fields = Some(fields);
    });

    let attachment_template = capture.network_instance_family.typed_facts[0].clone();
    let attachment = srl_mutate_fact_json(&attachment_template, |fact| {
        fact.fact_kind =
            bonsai::network_instance_facts::FACT_KIND_NETWORK_INSTANCE_ATTACHMENT.into();
        fact.subject.namespace = "interface".into();
        fact.subject.entity = Some("ethernet-1/1".into());
        fact.subject.vrf = Some("default".into());
        fact.subject.plane = Some("configured".into());
        fact.subject.interface_identity = Some(bonsai::typed_facts::InterfaceSubjectIdentity {
            kind: bonsai::typed_facts::InterfaceIdentityKind::Subinterface,
            parent_entity: Some("ethernet-1/1".into()),
            subinterface_index: Some(0),
            vendor_native_name: Some("ethernet-1/1.0".into()),
        });
        fact.payload.fields = Some(serde_json::json!({
            "network_instance_name": "default",
            "interface_name": "ethernet-1/1",
            "subinterface_index": 0,
            "vendor_native_name": "ethernet-1/1.0",
            "attachment_source": "interface_ref",
            "membership_authority": "configured",
            "operational_state": {"state":"known","value":"up"}
        }));
    });
    capture.network_instance_family.typed_facts.push(attachment);
    capture.network_instance_family.update_count = 2;
    if let Some(report) = capture
        .network_instance_family
        .normalization
        .as_mut()
        .and_then(|v| v.as_object_mut())
    {
        report.insert("facts_emitted".into(), serde_json::json!(2));
        report.insert("family_records_decoded".into(), serde_json::json!(2));
        report.insert("family_facts_emitted".into(), serde_json::json!(2));
    }

    bonsai::srlinux_interface_acquisition::persist_capture_evidence(&h.store, &capture)
        .await
        .expect("persist structured SR Linux evidence");
    let viewer = token(&h.store, "bn024-viewer", "viewer").await;
    let uri = format!("/api/devices/{address}/native-interfaces/assessment");
    let (status, text) = request_text(&h.router, "GET", &uri, Some(&viewer)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let body: Value = serde_json::from_str(&text).expect("assessment json");
    assert_eq!(body["vendor"], "nokia.srlinux");
    assert_eq!(
        body["feature_states"]["network_instance_attachment"],
        "available"
    );
    assert!(
        body["envelopes"]
            .as_array()
            .expect("envelopes")
            .iter()
            .any(|envelope| {
                envelope["evidence_family"] == "network-instances"
                    && envelope["clock_qualification"]["alignment"] == "unknown_offset"
                    && envelope["source_event_min_ns"] == "1"
            }),
        "SR Linux network-instance family must expose source-time and clock qualification losslessly: {body}"
    );
    let interfaces = body["assessment"]["interfaces"]
        .as_array()
        .expect("interfaces");
    let zero = interfaces
        .iter()
        .find(|row| row["subinterface_index"] == 0)
        .expect("subinterface zero row");
    assert_eq!(zero["canonical_interface"], "ethernet-1/1");
    assert_eq!(zero["native_name"], "ethernet-1/1.0");
    assert_eq!(zero["ipv4_addresses"][0], "192.0.2.1/31");
    let attachments = body["assessment"]["network_instance_attachments"]
        .as_array()
        .expect("attachments");
    assert_eq!(attachments.len(), 1, "{body}");
    assert_eq!(attachments[0]["subinterface_index"], 0);
    assert_eq!(attachments[0]["network_instance"], "default");
    assert_eq!(
        attachments[0]["disposition"],
        "configured_attachment_observed_unknown_temporal_compatibility"
    );
    assert!(
        attachments[0]["detail"]
            .as_str()
            .expect("detail")
            .contains("not operational membership"),
        "configured attachment must not become operational membership: {body}"
    );
    assert_eq!(body["authoritative_projection"], "none");
}
