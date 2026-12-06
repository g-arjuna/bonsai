//! BN-024 XRd OpenConfig positive browser acceptance through the authenticated
//! production HTTP API and a controlled typed-protobuf gNMI server.
//!
//! This is controlled-server production-path validation. The semantic update
//! payloads are replayed from the genuine historical XRd 24.4.2 capture; the
//! journey is not represented as new live vendor acquisition.

use base64::Engine as _;
use bonsai::auth_store::AuthUser;
use bonsai::config::{GnmiSecurityMode, TargetConfig};
use bonsai::graph::GraphStore;
use bonsai::http_server::{AppState, hash_password, router_from_state};
use bonsai::proto::gnmi::g_nmi_server::{GNmi, GNmiServer};
use bonsai::proto::gnmi::{
    CapabilityRequest, CapabilityResponse, Encoding, GetRequest, GetResponse, ModelData,
    Notification, SetRequest, SetResponse, SubscribeRequest, SubscribeResponse, Update,
    subscribe_request, subscribe_response, subscription_list, typed_value,
};
use serde_json::Value;
use sha2::Digest;
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::{Request, Response, Status, Streaming, transport::Server};

const GENUINE: &str = include_str!(
    "fixtures/bn025/xrd-openconfig-interfaces/openconfig-interface-root-subscribe-xrd-24.4.2.json"
);

fn playwright_runner_available() -> bool {
    Command::new("npx")
        .args(["playwright", "--version"])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/ui_driver"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn chromium_browser_available() -> bool {
    if std::env::var("HOME").is_err() {
        return false;
    }
    if let Ok(cache) = std::env::var("PLAYWRIGHT_BROWSERS_PATH") {
        return std::path::Path::new(&cache).exists();
    }
    let home = std::env::var("HOME").unwrap();
    std::path::Path::new(&home)
        .join(".cache/ms-playwright")
        .read_dir()
        .map(|mut entries| {
            entries.any(|e| {
                e.ok().is_some_and(|entry| {
                    entry.file_name().to_string_lossy().starts_with("chromium")
                })
            })
        })
        .unwrap_or(false)
}

fn json_path(value: &Value) -> bonsai::proto::gnmi::Path {
    bonsai::proto::gnmi::Path {
        origin: value
            .get("origin")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .into(),
        elem: value
            .get("elem")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|elem| bonsai::proto::gnmi::PathElem {
                name: elem
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .into(),
                key: elem
                    .get("key")
                    .and_then(Value::as_object)
                    .map(|obj| {
                        obj.iter()
                            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.into())))
                            .collect()
                    })
                    .unwrap_or_default(),
            })
            .collect(),
        ..Default::default()
    }
}

fn typed_response(value: &Value) -> SubscribeResponse {
    if value.get("sync_response").and_then(Value::as_bool) == Some(true) {
        return SubscribeResponse {
            response: Some(subscribe_response::Response::SyncResponse(true)),
            extension: Vec::new(),
        };
    }
    let updates = value
        .get("update")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|u| Update {
            path: u.get("path").map(json_path),
            val: Some(bonsai::proto::gnmi::TypedValue {
                value: Some(typed_value::Value::JsonIetfVal(
                    base64::engine::general_purpose::STANDARD
                        .decode(
                            u.pointer("/val/json_ietf_val")
                                .and_then(Value::as_str)
                                .expect("fixture json_ietf_val"),
                        )
                        .expect("fixture base64"),
                )),
            }),
            duplicates: u.get("duplicates").and_then(Value::as_u64).unwrap_or(0) as u32,
            ..Default::default()
        })
        .collect();
    SubscribeResponse {
        response: Some(subscribe_response::Response::Update(Notification {
            timestamp: value
                .get("timestamp")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok())
                .expect("fixture timestamp"),
            prefix: value.get("prefix").map(json_path),
            update: updates,
            ..Default::default()
        })),
        extension: Vec::new(),
    }
}

fn sha256_text(text: &str) -> String {
    hex::encode(sha2::Sha256::digest(text.as_bytes()))
}

fn rfc3339_ns(ns: i64) -> String {
    chrono::DateTime::from_timestamp_nanos(ns).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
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
            let failed = *key == "arpnd" && fail_arp;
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
    .expect("construct EOS mixed-generation observation")
}

fn eos_cli_payload(command: &str) -> Option<String> {
    match command {
        bonsai::enrichment::eos_l2::EOS_VERSION_COMMAND => {
            Some(r#"{"version":"4.37.0F","modelName":"cEOSLab"}"#.into())
        }
        bonsai::enrichment::eos_l2::EOS_LLDP_COMMAND => Some(
            include_str!("fixtures/bn024/lldp/eos-leaf02-show-lldp-neighbors-detail.json").into(),
        ),
        bonsai::enrichment::eos_l2::EOS_ARPND_COMMAND => {
            Some(include_str!("fixtures/bn024/neighbor/eos-leaf02-show-arp-vrf-all.json").into())
        }
        bonsai::enrichment::eos_l2::EOS_MAC_COMMAND => Some(
            include_str!("fixtures/bn024/neighbor/eos-leaf02-show-mac-address-table-unicast.json")
                .into(),
        ),
        bonsai::enrichment::eos_l2::EOS_VLAN_COMMAND => {
            Some(include_str!("fixtures/bn024/vlan/eos-leaf02-show-vlan-brief.json").into())
        }
        _ => None,
    }
}

struct ScriptedGnmi {
    caps: CapabilityResponse,
    responses: Vec<SubscribeResponse>,
    requests: Arc<StdMutex<Vec<SubscribeRequest>>>,
    get_requests: Arc<StdMutex<Vec<GetRequest>>>,
}

#[tonic::async_trait]
impl GNmi for ScriptedGnmi {
    async fn capabilities(
        &self,
        _request: Request<CapabilityRequest>,
    ) -> Result<Response<CapabilityResponse>, Status> {
        Ok(Response::new(self.caps.clone()))
    }

    type SubscribeStream = ReceiverStream<Result<SubscribeResponse, Status>>;

    async fn subscribe(
        &self,
        request: Request<Streaming<SubscribeRequest>>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(16);
        let requests = Arc::clone(&self.requests);
        let responses = self.responses.clone();
        tokio::spawn(async move {
            if let Ok(Some(first)) = inbound.message().await {
                requests.lock().unwrap().push(first);
                for response in responses {
                    if tx.send(Ok(response)).await.is_err() {
                        return;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn get(&self, request: Request<GetRequest>) -> Result<Response<GetResponse>, Status> {
        let inner = request.into_inner();
        self.get_requests
            .lock()
            .expect("controlled GET requests")
            .push(inner.clone());
        let Some(path) = inner.path.first() else {
            return Err(Status::invalid_argument("missing path"));
        };
        if path.origin != "cli" || path.elem.len() != 1 {
            return Err(Status::invalid_argument("not a fixed EOS cli-origin path"));
        }
        let command = path.elem[0].name.clone();
        let Some(payload) = eos_cli_payload(&command) else {
            return Err(Status::permission_denied("outside fixed EOS contract"));
        };
        Ok(Response::new(GetResponse {
            notification: vec![Notification {
                update: vec![Update {
                    path: Some(path.clone()),
                    val: Some(bonsai::proto::gnmi::TypedValue {
                        value: Some(typed_value::Value::JsonIetfVal(payload.into_bytes())),
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }))
    }

    async fn set(&self, _request: Request<SetRequest>) -> Result<Response<SetResponse>, Status> {
        Err(Status::unimplemented("set"))
    }
}

fn exact_caps() -> CapabilityResponse {
    let model = |name: &str, version: &str| ModelData {
        name: name.into(),
        organization: "controlled-browser-test".into(),
        version: version.into(),
    };
    CapabilityResponse {
        supported_models: vec![
            model("openconfig-interfaces", "3.0.0"),
            model("openconfig-if-ip", "3.5.0"),
            model("openconfig-if-ethernet", "2.12.1"),
            model("cisco-xr-openconfig-interfaces-deviations", "2024-02-21"),
        ],
        supported_encodings: vec![Encoding::JsonIetf as i32],
        g_nmi_version: "0.10.0".into(),
        ..Default::default()
    }
}

async fn start_controlled_gnmi() -> (
    String,
    Arc<StdMutex<Vec<SubscribeRequest>>>,
    Arc<StdMutex<Vec<GetRequest>>>,
) {
    start_controlled_gnmi_on("127.0.0.1").await
}

async fn start_controlled_gnmi_on(
    host: &str,
) -> (
    String,
    Arc<StdMutex<Vec<SubscribeRequest>>>,
    Arc<StdMutex<Vec<GetRequest>>>,
) {
    let envelope: Value = serde_json::from_str(GENUINE).unwrap();
    let scripted = envelope["responses"]
        .as_array()
        .unwrap()
        .iter()
        .map(typed_response)
        .collect::<Vec<_>>();
    let requests = Arc::new(StdMutex::new(Vec::new()));
    let get_requests = Arc::new(StdMutex::new(Vec::new()));
    let service = ScriptedGnmi {
        caps: exact_caps(),
        responses: scripted,
        requests: Arc::clone(&requests),
        get_requests: Arc::clone(&get_requests),
    };
    let listener = tokio::net::TcpListener::bind(format!("{host}:0"))
        .await
        .unwrap();
    let address = format!("{host}:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        Server::builder()
            .add_service(GNmiServer::new(service))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    (address, requests, get_requests)
}

async fn spawn_http(router: axum::Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let base = format!("http://127.0.0.1:{port}");
    let handle = tokio::spawn(async move {
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        axum::serve(listener, router).await.unwrap();
    });
    let client = reqwest::Client::new();
    for _ in 0..100 {
        if client.get(format!("{base}/health")).send().await.is_ok() {
            return (base, handle);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("server did not become ready");
}

fn srl_object_response(origin: &str, list: &str, name: &str, payload: Value) -> Value {
    serde_json::json!({
        "timestamp": "1700000000000000000",
        "update": [{
            "path": {"origin": origin, "elem": [{"name": list, "key": {"name": name}}]},
            "val": {"json_ietf_val": base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&payload).unwrap())},
            "duplicates": 0
        }]
    })
}

fn srl_interface_payload() -> Value {
    serde_json::json!({
        "name": "ethernet-1/1",
        "admin-state": "enable",
        "oper-state": "up",
        "ifindex": 11,
        "mtu": 9216,
        "description": "controlled uplink",
        "ethernet": {"port-speed": "25G", "mac-address": "aa:bb:cc:dd:ee:ff"},
        "subinterface": [
            {"index": 0, "type": "srl_nokia-interfaces:routed", "name": "ethernet-1/1.0", "admin-state": "enable", "oper-state": "up", "ifindex": 101, "ip-mtu": 9000,
             "srl_nokia-if-ip:ipv4": {"address": [{"ip-prefix": "192.0.2.1/31"}]},
             "srl_nokia-if-ip:ipv6": {"address": [{"ip-prefix": "2001:db8::1/64"}]}
            },
            {"index": 100, "type": "srl_nokia-interfaces:routed", "name": "ethernet-1/1.100", "admin-state": "disable", "oper-state": "down", "ip-mtu": 1500,
             "srl_nokia-if-ip:ipv4": {"address": [{"ip-prefix": "198.51.100.1/24"}]}
            }
        ]
    })
}

fn srl_network_instance_payload() -> Value {
    serde_json::json!({
        "name": "default",
        "type": "srl_nokia-network-instance:default",
        "admin-state": "enable",
        "oper-state": "up",
        "interface": [
            {"name": "ethernet-1/1.0", "interface-ref": {"interface": "ethernet-1/1", "subinterface": 0}, "oper-state": "up"},
            {"name": "ethernet-1/1.100", "interface-ref": {"interface": "ethernet-1/1", "subinterface": 100}, "oper-state": "down"}
        ]
    })
}

struct ScriptedSrlinuxGnmi {
    interface_responses: Vec<SubscribeResponse>,
    network_instance_responses: Vec<SubscribeResponse>,
    requests: Arc<StdMutex<Vec<SubscribeRequest>>>,
}

#[tonic::async_trait]
impl GNmi for ScriptedSrlinuxGnmi {
    async fn capabilities(
        &self,
        _request: Request<CapabilityRequest>,
    ) -> Result<Response<CapabilityResponse>, Status> {
        let model = |name: &str, version: &str| ModelData {
            name: name.into(),
            organization: "controlled-srlinux-browser-test".into(),
            version: version.into(),
        };
        Ok(Response::new(CapabilityResponse {
            supported_models: vec![
                model(
                    "urn:nokia.com:srlinux:chassis:interfaces:srl_nokia-interfaces",
                    "2026-03-31",
                ),
                model(
                    "urn:nokia.com:srlinux:chassis:if-ip:srl_nokia-if-ip",
                    "2026-03-31",
                ),
                model(
                    "urn:nokia.com:srlinux:net-inst:network-instance:srl_nokia-network-instance",
                    "2026-03-31",
                ),
            ],
            supported_encodings: vec![Encoding::JsonIetf as i32],
            g_nmi_version: "0.10.0".into(),
            ..Default::default()
        }))
    }

    type SubscribeStream = ReceiverStream<Result<SubscribeResponse, Status>>;

    async fn subscribe(
        &self,
        request: Request<Streaming<SubscribeRequest>>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(16);
        let requests = Arc::clone(&self.requests);
        let interface_responses = self.interface_responses.clone();
        let network_instance_responses = self.network_instance_responses.clone();
        tokio::spawn(async move {
            if let Ok(Some(first)) = inbound.message().await {
                let origin = match first.request.as_ref() {
                    Some(subscribe_request::Request::Subscribe(list)) => list
                        .subscription
                        .first()
                        .and_then(|subscription| subscription.path.as_ref())
                        .map(|path| path.origin.clone())
                        .unwrap_or_default(),
                    _ => String::new(),
                };
                requests.lock().unwrap().push(first);
                let responses = if origin == "srl_nokia-interfaces" {
                    interface_responses
                } else if origin == "srl_nokia-network-instance" {
                    network_instance_responses
                } else {
                    Vec::new()
                };
                for response in responses {
                    if tx.send(Ok(response)).await.is_err() {
                        return;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn get(&self, _request: Request<GetRequest>) -> Result<Response<GetResponse>, Status> {
        Err(Status::unimplemented("get"))
    }

    async fn set(&self, _request: Request<SetRequest>) -> Result<Response<SetResponse>, Status> {
        Err(Status::unimplemented("set"))
    }
}

async fn start_controlled_srlinux_gnmi() -> (String, Arc<StdMutex<Vec<SubscribeRequest>>>) {
    let interface_responses = vec![
        typed_response(&srl_object_response(
            "srl_nokia-interfaces",
            "srl_nokia-interfaces:interface",
            "ethernet-1/1",
            srl_interface_payload(),
        )),
        typed_response(&serde_json::json!({"sync_response": true})),
    ];
    let network_instance_responses = vec![
        typed_response(&srl_object_response(
            "srl_nokia-network-instance",
            "srl_nokia-network-instance:network-instance",
            "default",
            srl_network_instance_payload(),
        )),
        typed_response(&serde_json::json!({"sync_response": true})),
    ];
    let requests = Arc::new(StdMutex::new(Vec::new()));
    let service = ScriptedSrlinuxGnmi {
        interface_responses,
        network_instance_responses,
        requests: Arc::clone(&requests),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.3:0").await.unwrap();
    let address = format!("127.0.0.3:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        Server::builder()
            .add_service(GNmiServer::new(service))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    (address, requests)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xrd_openconfig_positive_browser_journey_uses_production_api_and_controlled_gnmi() {
    if !playwright_runner_available() || !chromium_browser_available() {
        panic!(
            "XRd browser acceptance requires Playwright and Chromium; unavailable browser must not produce a passing required test"
        );
    }

    let td = tempfile::tempdir().unwrap();
    // SAFETY: this integration target contains this single browser harness test;
    // its process-local authentication environment cannot race sibling tests.
    unsafe {
        std::env::set_var("BONSAI_REQUIRE_AUTH", "1");
        std::env::remove_var("BONSAI_ADMIN_USERNAME");
        std::env::remove_var("BONSAI_ADMIN_PASSWORD");
    }
    let graph_path = td.path().join("graph.lbug");
    let store = Arc::new(
        GraphStore::open(graph_path.to_str().unwrap(), 128 * 1024 * 1024)
            .expect("open graph store"),
    );
    store
        .auth_store
        .upsert_user(&AuthUser {
            username: "xrdoperator".into(),
            password_hash: hash_password("xrd-operator-pass").expect("hash password"),
            role: "operator".into(),
            enabled: true,
            last_login_ns: 0,
            created_at_ns: 0,
            updated_at_ns: 0,
        })
        .expect("seed operator");

    let (gnmi_address, requests, _get_requests) = start_controlled_gnmi().await;
    let target = TargetConfig {
        address: gnmi_address.clone(),
        enabled: true,
        vendor: Some("xrd".into()),
        hostname: Some("xrd1".into()),
        external_id: Some("netbox:device:xrd1".into()),
        inventory_platform: Some("xrd".into()),
        software_build: Some(bonsai::xrd_interface_acquisition::XRD_EXACT_ARTIFACT.into()),
        security: Some(GnmiSecurityMode::Plaintext),
        ..Default::default()
    };
    let state =
        AppState::new_minimal_with_runtime_dir(Arc::clone(&store), td.path().to_str().unwrap());
    state
        .registry
        .add_device_with_audit(target, "bn024-xrd-browser", "test_add")
        .expect("register controlled xrd target");
    let (base, http) = spawn_http(router_from_state(state.clone())).await;
    let device_address = gnmi_address.clone();

    let evidence = std::env::var_os("XRD_EVIDENCE_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var_os("CARGO_TARGET_DIR")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target"))
                .join("xrd-openconfig-browser-evidence")
                .join(format!("run-{}", std::process::id()))
        });
    let evidence = if evidence.is_absolute() {
        evidence
    } else {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(evidence)
    };
    std::fs::create_dir_all(&evidence).unwrap();
    let output = Command::new("npx")
        .args([
            "playwright",
            "test",
            "xrd-openconfig-controlled.spec.js",
            "--config",
            "playwright.config.js",
            "--reporter=line",
            "--workers=1",
        ])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/ui_driver"))
        .env("BONSAI_URL", &base)
        .env("XRD_OPERATOR_USERNAME", "xrdoperator")
        .env("XRD_OPERATOR_PASSWORD", "xrd-operator-pass")
        .env("XRD_DEVICE_ADDRESS", &device_address)
        .env("XRD_EVIDENCE_DIR", &evidence)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn playwright");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    std::fs::write(evidence.join("playwright.stdout.log"), stdout.as_bytes()).unwrap();
    std::fs::write(evidence.join("playwright.stderr.log"), stderr.as_bytes()).unwrap();
    assert!(
        output.status.success(),
        "XRd controlled browser acceptance failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // Deterministic intercepted UI-state controls are owned by the same
    // mandatory browser target. They are not production transport or backend
    // authorization proof; that proof is the controlled journey above. Keeping
    // them here prevents request-ownership, malformed-response, retry and
    // display-limit regressions from falling outside canonical validation.
    let intercepted_output = Command::new("npx")
        .args([
            "playwright",
            "test",
            "native_xrd_openconfig_interfaces.spec.js",
            "--config",
            "playwright.config.js",
            "--reporter=line",
            "--workers=1",
        ])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/ui_driver"))
        .env("BONSAI_URL", &base)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn intercepted playwright controls");
    let intercepted_stdout = String::from_utf8_lossy(&intercepted_output.stdout);
    let intercepted_stderr = String::from_utf8_lossy(&intercepted_output.stderr);
    std::fs::write(
        evidence.join("playwright-intercepted.stdout.log"),
        intercepted_stdout.as_bytes(),
    )
    .unwrap();
    std::fs::write(
        evidence.join("playwright-intercepted.stderr.log"),
        intercepted_stderr.as_bytes(),
    )
    .unwrap();
    assert!(
        intercepted_output.status.success(),
        "XRd intercepted browser controls failed\nstdout:\n{intercepted_stdout}\nstderr:\n{intercepted_stderr}"
    );

    let recorded = requests.lock().unwrap();
    assert_eq!(
        recorded.len(),
        1,
        "exactly one production Subscribe request"
    );
    let Some(subscribe_request::Request::Subscribe(list)) = recorded[0].request.as_ref() else {
        panic!("expected subscribe list")
    };
    assert_eq!(list.mode, subscription_list::Mode::Once as i32);
    assert_eq!(list.encoding, Encoding::JsonIetf as i32);
    assert!(!list.allow_aggregation);
    assert_eq!(list.subscription.len(), 1);
    let path = list.subscription[0].path.as_ref().unwrap();
    assert_eq!(path.origin, "openconfig-interfaces");
    assert_eq!(path.elem.len(), 2);
    assert_eq!(path.elem[1].key.get("name").map(String::as_str), Some("*"));

    // Server-side retrieval confirms that browser-visible facts were durable
    // production API evidence rather than a browser-side fixture.
    let login = reqwest::Client::new()
        .post(format!("{base}/api/auth/login"))
        .json(&serde_json::json!({"username":"xrdoperator","password":"xrd-operator-pass"}))
        .send()
        .await
        .expect("login request");
    assert_eq!(login.status(), reqwest::StatusCode::OK);
    let login_body: Value = login.json().await.unwrap();
    let token = login_body["token"].as_str().expect("login token");
    let retained = reqwest::Client::new()
        .get(format!(
            "{base}/api/devices/{device_address}/native-interfaces/xrd-openconfig"
        ))
        .bearer_auth(token)
        .send()
        .await
        .expect("retained evidence request");
    assert_eq!(retained.status(), reqwest::StatusCode::OK);
    let retained: Value = retained.json().await.unwrap();
    assert_eq!(retained["state"], "available");
    assert_eq!(retained["promotion"], "shadow_only");
    assert_eq!(
        retained["evidence"]["latest_capture"]["outcome"],
        "completed_within_scope"
    );
    assert!(
        retained["evidence"]["latest_capture"]["typed_facts"]
            .as_array()
            .is_some_and(|facts| facts.len() == 2),
        "expected two retained interface facts: {retained}"
    );

    // Authorized inventory corroboration for EOS LLDP. The hostname and
    // management address corroborate one candidate only; they are not treated
    // as subtype-aware chassis proof or reciprocal evidence.
    state
        .registry
        .add_device_with_audit(
            TargetConfig {
                address: "10.0.0.21:6030".into(),
                enabled: true,
                vendor: Some("arista.eos".into()),
                hostname: Some("spine01".into()),
                external_id: Some("netbox:device:spine01".into()),
                inventory_platform: Some("arista.eos".into()),
                security: Some(GnmiSecurityMode::Plaintext),
                ..Default::default()
            },
            "bn024-spine-inventory",
            "test_add",
        )
        .expect("register authorized spine inventory candidate");

    // EOS/cEOS positive production-path browser journey. The second controlled
    // server accepts only the fixed CLI-origin GET contract for EOS while
    // replaying genuine offline fixture bytes; this is controlled production
    // wiring, not live EOS qualification.
    let (eos_gnmi_address, _eos_subscribe_requests, eos_get_requests) =
        start_controlled_gnmi_on("127.0.0.2").await;
    let eos_target = TargetConfig {
        address: eos_gnmi_address.clone(),
        enabled: true,
        vendor: Some("arista.eos".into()),
        hostname: Some("eos-leaf02".into()),
        external_id: Some("netbox:device:eos-leaf02".into()),
        inventory_platform: Some("arista.eos".into()),
        security: Some(GnmiSecurityMode::Plaintext),
        ..Default::default()
    };
    state
        .registry
        .add_device_with_audit(eos_target, "bn024-eos-browser", "test_add")
        .expect("register controlled EOS target");
    let eos_output = Command::new("npx")
        .args([
            "playwright",
            "test",
            "eos-l2-controlled.spec.js",
            "--config",
            "playwright.config.js",
            "--reporter=line",
            "--workers=1",
        ])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/ui_driver"))
        .env("BONSAI_URL", &base)
        .env("EOS_OPERATOR_USERNAME", "xrdoperator")
        .env("EOS_OPERATOR_PASSWORD", "xrd-operator-pass")
        .env("EOS_DEVICE_ADDRESS", &eos_gnmi_address)
        .env("EOS_EVIDENCE_DIR", &evidence)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn EOS controlled playwright");
    let eos_stdout = String::from_utf8_lossy(&eos_output.stdout);
    let eos_stderr = String::from_utf8_lossy(&eos_output.stderr);
    std::fs::write(
        evidence.join("eos-playwright.stdout.log"),
        eos_stdout.as_bytes(),
    )
    .unwrap();
    std::fs::write(
        evidence.join("eos-playwright.stderr.log"),
        eos_stderr.as_bytes(),
    )
    .unwrap();
    assert!(
        eos_output.status.success(),
        "EOS controlled browser acceptance failed
stdout:
{eos_stdout}
stderr:
{eos_stderr}"
    );

    let eos_intercepted = Command::new("npx")
        .args([
            "playwright",
            "test",
            "native_eos_l2.spec.js",
            "--config",
            "playwright.config.js",
            "--reporter=line",
            "--workers=1",
        ])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/ui_driver"))
        .env("BONSAI_URL", &base)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn EOS intercepted playwright controls");
    let eos_intercepted_stdout = String::from_utf8_lossy(&eos_intercepted.stdout);
    let eos_intercepted_stderr = String::from_utf8_lossy(&eos_intercepted.stderr);
    std::fs::write(
        evidence.join("eos-playwright-intercepted.stdout.log"),
        eos_intercepted_stdout.as_bytes(),
    )
    .unwrap();
    std::fs::write(
        evidence.join("eos-playwright-intercepted.stderr.log"),
        eos_intercepted_stderr.as_bytes(),
    )
    .unwrap();
    assert!(
        eos_intercepted.status.success(),
        "EOS intercepted browser controls failed
stdout:
{eos_intercepted_stdout}
stderr:
{eos_intercepted_stderr}"
    );

    let eos_retained = reqwest::Client::new()
        .get(format!(
            "{base}/api/devices/{eos_gnmi_address}/native-interfaces/eos-l2"
        ))
        .bearer_auth(token)
        .send()
        .await
        .expect("EOS retained evidence request");
    assert_eq!(eos_retained.status(), reqwest::StatusCode::OK);
    let eos_retained: Value = eos_retained.json().await.unwrap();
    assert_eq!(eos_retained["state"], "available");
    assert_eq!(eos_retained["promotion"], "shadow_only");
    assert!(
        eos_retained["evidence"]["facts"]
            .as_array()
            .is_some_and(|facts| facts
                .iter()
                .any(|fact| fact["fact_kind"] == "lldp.neighbor")),
        "expected retained EOS LLDP shadow facts: {eos_retained}"
    );
    let eos_assessment = reqwest::Client::new()
        .get(format!(
            "{base}/api/devices/{eos_gnmi_address}/native-interfaces/assessment"
        ))
        .bearer_auth(token)
        .send()
        .await
        .expect("EOS assessment request");
    assert_eq!(eos_assessment.status(), reqwest::StatusCode::OK);
    let eos_assessment: Value = eos_assessment.json().await.unwrap();
    let adjacency_rows = eos_assessment["assessment"]["lldp_adjacency"]["assessments"]
        .as_array()
        .expect("EOS assessment adjacency rows");
    assert!(
        adjacency_rows.iter().any(|row| {
            row["remote_device_resolution"]["status"] == "candidate"
                && row["remote_device_resolution"]["reason"]
                    .as_str()
                    .is_some_and(|reason| reason.contains("corroborating only"))
        }),
        "authorized hostname/management inventory evidence must remain candidate-only corroboration: {eos_assessment}"
    );
    assert!(
        adjacency_rows
            .iter()
            .any(|row| row["remote_device_resolution"]["status"] == "unresolved"),
        "a remote system without authorized inventory corroboration remains unresolved: {eos_assessment}"
    );
    assert!(
        adjacency_rows.iter().all(|row| {
            matches!(
                row["reverse_evidence"].as_str(),
                Some("coverage_unknown" | "not_resolvable")
            )
        }),
        "missing reciprocal production evidence must be unavailable/unknown, never positively established absence: {eos_assessment}"
    );

    let recorded_gets = eos_get_requests.lock().unwrap();
    assert_eq!(recorded_gets.len(), 5, "exact fixed EOS GET sequence");
    let expected_commands = [
        bonsai::enrichment::eos_l2::EOS_VERSION_COMMAND,
        bonsai::enrichment::eos_l2::EOS_LLDP_COMMAND,
        bonsai::enrichment::eos_l2::EOS_ARPND_COMMAND,
        bonsai::enrichment::eos_l2::EOS_MAC_COMMAND,
        bonsai::enrichment::eos_l2::EOS_VLAN_COMMAND,
    ];
    for (index, request) in recorded_gets.iter().enumerate() {
        assert_eq!(request.path.len(), 1);
        assert_eq!(request.path[0].origin, "cli");
        assert_eq!(request.path[0].elem.len(), 1);
        assert_eq!(request.path[0].elem[0].name, expected_commands[index]);
    }

    // Real stored EOS mixed-generation assessment browser acceptance. This
    // device is intentionally not a controlled gNMI server: no acquisition is
    // triggered. Two vendor-shaped retained observations are persisted through
    // the EOS producer contract, then the browser exercises the production
    // authenticated assessment API against the independently retained families.
    let mixed_address = "198.51.100.166:6030".to_string();
    let mixed_target = TargetConfig {
        address: mixed_address.clone(),
        enabled: true,
        vendor: Some("arista.eos".into()),
        hostname: Some("eos-mixed".into()),
        external_id: Some("netbox:device:eos-mixed".into()),
        inventory_platform: Some("arista.eos".into()),
        security: Some(GnmiSecurityMode::Plaintext),
        ..Default::default()
    };
    state
        .registry
        .add_device_with_audit(mixed_target.clone(), "bn024-eos-mixed-browser", "test_add")
        .expect("register EOS mixed-generation target");
    let mixed_canonical = bonsai::registry::device_identity_key(&mixed_target);
    let first_start = 1_767_000_000_000_000_000u64;
    let mut first = eos_test_observation(
        &mixed_canonical,
        &mixed_address,
        first_start,
        false,
        "collector-original",
    );
    first
        .families
        .iter_mut()
        .find(|family| family.fact_kind == "arpnd.neighbor")
        .expect("ARP family")
        .acquisition_started_at_ns = None;
    bonsai::enrichment::eos_l2::persist_observation(&store, &first)
        .await
        .expect("persist first EOS mixed-generation observation");
    let second = eos_test_observation(
        &mixed_canonical,
        &mixed_address,
        first_start + 20_000_000_000,
        true,
        "collector-successor",
    );
    bonsai::enrichment::eos_l2::persist_observation(&store, &second)
        .await
        .expect("persist mixed-generation EOS observation");

    let mixed_assessment = reqwest::Client::new()
        .get(format!(
            "{base}/api/devices/{mixed_address}/native-interfaces/assessment"
        ))
        .bearer_auth(token)
        .send()
        .await
        .expect("mixed-generation EOS assessment request");
    assert_eq!(mixed_assessment.status(), reqwest::StatusCode::OK);
    let mixed_assessment: Value = mixed_assessment.json().await.unwrap();
    assert_eq!(mixed_assessment["evidence_available"], true);
    assert_eq!(
        mixed_assessment["promotion"], "shadow_only",
        "mixed-generation assessment remains shadow-only: {mixed_assessment}"
    );
    let envelopes = mixed_assessment["envelopes"]
        .as_array()
        .expect("mixed-generation envelope array");
    let arp_envelope = envelopes
        .iter()
        .find(|envelope| envelope["evidence_family"] == "arpnd.eos_json")
        .expect("retained historical ARP envelope");
    let lldp_envelope = envelopes
        .iter()
        .find(|envelope| envelope["evidence_family"] == "lldp.eos_json")
        .expect("retained current LLDP envelope");
    assert_ne!(
        arp_envelope["originating_capture_id"], lldp_envelope["originating_capture_id"],
        "historical ARP evidence must not inherit newer LLDP capture identity: {mixed_assessment}"
    );
    assert_eq!(
        arp_envelope["local_acquisition_started_ns"],
        Value::Null,
        "missing historical ARP start must remain explicit: {mixed_assessment}"
    );
    assert!(
        arp_envelope["provenance_limitations"]
            .as_array()
            .is_some_and(|items| !items.is_empty()),
        "historical provenance limitation must be disclosed on the originating family envelope: {mixed_assessment}"
    );

    let mixed_output = Command::new("npx")
        .args([
            "playwright",
            "test",
            "eos-mixed-assessment-controlled.spec.js",
            "--config",
            "playwright.config.js",
            "--reporter=line",
            "--workers=1",
        ])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/ui_driver"))
        .env("BONSAI_URL", &base)
        .env("EOS_OPERATOR_USERNAME", "xrdoperator")
        .env("EOS_OPERATOR_PASSWORD", "xrd-operator-pass")
        .env("EOS_DEVICE_ADDRESS", &mixed_address)
        .env("EOS_EVIDENCE_DIR", &evidence)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn EOS mixed-generation playwright");
    let mixed_stdout = String::from_utf8_lossy(&mixed_output.stdout);
    let mixed_stderr = String::from_utf8_lossy(&mixed_output.stderr);
    std::fs::write(
        evidence.join("eos-mixed-playwright.stdout.log"),
        mixed_stdout.as_bytes(),
    )
    .unwrap();
    std::fs::write(
        evidence.join("eos-mixed-playwright.stderr.log"),
        mixed_stderr.as_bytes(),
    )
    .unwrap();
    assert!(
        mixed_output.status.success(),
        "EOS mixed-generation browser acceptance failed
stdout:
{mixed_stdout}
stderr:
{mixed_stderr}"
    );

    // SR Linux positive production-path browser journey. The controlled server
    // supplies synthetic typed-protobuf model-contract payloads; this validates
    // production wiring and semantics but is explicitly not live Nokia vendor
    // qualification.
    let (srl_gnmi_address, srl_requests) = start_controlled_srlinux_gnmi().await;
    let srl_target = TargetConfig {
        address: srl_gnmi_address.clone(),
        enabled: true,
        vendor: Some("nokia.srlinux".into()),
        hostname: Some("srl1".into()),
        external_id: Some("netbox:device:srl1".into()),
        inventory_platform: Some("nokia.srlinux".into()),
        software_build: Some(bonsai::srlinux_interface_acquisition::SRLINUX_EXACT_ARTIFACT.into()),
        security: Some(GnmiSecurityMode::Plaintext),
        ..Default::default()
    };
    state
        .registry
        .add_device_with_audit(srl_target, "bn024-srl-browser", "test_add")
        .expect("register controlled SR Linux target");
    let srl_output = Command::new("npx")
        .args([
            "playwright",
            "test",
            "srlinux-controlled.spec.js",
            "--config",
            "playwright.config.js",
            "--reporter=line",
            "--workers=1",
        ])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/ui_driver"))
        .env("BONSAI_URL", &base)
        .env("SRL_OPERATOR_USERNAME", "xrdoperator")
        .env("SRL_OPERATOR_PASSWORD", "xrd-operator-pass")
        .env("SRL_DEVICE_ADDRESS", &srl_gnmi_address)
        .env("SRL_EVIDENCE_DIR", &evidence)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn SR Linux controlled playwright");
    let srl_stdout = String::from_utf8_lossy(&srl_output.stdout);
    let srl_stderr = String::from_utf8_lossy(&srl_output.stderr);
    std::fs::write(
        evidence.join("srlinux-playwright.stdout.log"),
        srl_stdout.as_bytes(),
    )
    .unwrap();
    std::fs::write(
        evidence.join("srlinux-playwright.stderr.log"),
        srl_stderr.as_bytes(),
    )
    .unwrap();
    assert!(
        srl_output.status.success(),
        "SR Linux controlled browser acceptance failed\nstdout:\n{srl_stdout}\nstderr:\n{srl_stderr}"
    );

    let srl_intercepted = Command::new("npx")
        .args([
            "playwright",
            "test",
            "native_srlinux_interfaces.spec.js",
            "--config",
            "playwright.config.js",
            "--reporter=line",
            "--workers=1",
        ])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/ui_driver"))
        .env("BONSAI_URL", &base)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn SR Linux intercepted playwright controls");
    let srl_intercepted_stdout = String::from_utf8_lossy(&srl_intercepted.stdout);
    let srl_intercepted_stderr = String::from_utf8_lossy(&srl_intercepted.stderr);
    std::fs::write(
        evidence.join("srlinux-playwright-intercepted.stdout.log"),
        srl_intercepted_stdout.as_bytes(),
    )
    .unwrap();
    std::fs::write(
        evidence.join("srlinux-playwright-intercepted.stderr.log"),
        srl_intercepted_stderr.as_bytes(),
    )
    .unwrap();
    assert!(
        srl_intercepted.status.success(),
        "SR Linux intercepted browser controls failed\nstdout:\n{srl_intercepted_stdout}\nstderr:\n{srl_intercepted_stderr}"
    );

    let recorded_srl = srl_requests.lock().unwrap();
    assert_eq!(
        recorded_srl.len(),
        2,
        "exactly two independent production Subscribe requests"
    );
    let mut origins = Vec::new();
    for request in recorded_srl.iter() {
        let Some(subscribe_request::Request::Subscribe(list)) = request.request.as_ref() else {
            panic!("expected SR Linux subscribe list")
        };
        assert_eq!(list.mode, subscription_list::Mode::Once as i32);
        assert_eq!(list.encoding, Encoding::JsonIetf as i32);
        assert!(!list.allow_aggregation);
        assert_eq!(list.subscription.len(), 1);
        let path = list.subscription[0].path.as_ref().unwrap();
        origins.push(path.origin.clone());
        assert_eq!(path.elem.len(), 1);
        assert_eq!(path.elem[0].key.get("name").map(String::as_str), Some("*"));
    }
    assert_eq!(
        origins,
        vec!["srl_nokia-interfaces", "srl_nokia-network-instance"]
    );

    let srl_retained = reqwest::Client::new()
        .get(format!(
            "{base}/api/devices/{srl_gnmi_address}/native-interfaces/srlinux-native"
        ))
        .bearer_auth(token)
        .send()
        .await
        .expect("SR Linux retained evidence request");
    assert_eq!(srl_retained.status(), reqwest::StatusCode::OK);
    let srl_retained: Value = srl_retained.json().await.unwrap();
    assert_eq!(srl_retained["state"], "available");
    assert_eq!(srl_retained["promotion"], "shadow_only");
    assert_eq!(
        srl_retained["evidence"]["interface_family"]["typed_facts"]
            .as_array()
            .map(Vec::len),
        Some(3),
        "expected retained SR Linux interface shadow facts: {srl_retained}"
    );
    assert_eq!(
        srl_retained["evidence"]["network_instance_family"]["typed_facts"]
            .as_array()
            .map(Vec::len),
        Some(3),
        "expected retained SR Linux network-instance shadow facts: {srl_retained}"
    );

    http.abort();
}
