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

    http.abort();
}
