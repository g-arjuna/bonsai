#![recursion_limit = "256"]

//! BN-030/OI-7 fixture-backed browser acceptance for the deterministic
//! operational-evidence investigation workbench.
//!
//! This is browser acceptance against synthetic fixture evidence and the real
//! authenticated production HTTP/UI paths. It is not live NOS qualification.

use bonsai::auth_store::AuthUser;
use bonsai::graph::GraphStore;
use bonsai::http_server::{AppState, hash_password, mint_jwt, router_from_state};
use bonsai::sqlite_store::SqliteStore;
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

mod oi7_fixture;
use oi7_fixture::*;

static OI7_BROWSER_PASSWORD_HASHES: OnceLock<(String, String)> = OnceLock::new();

fn browser_password_hashes() -> &'static (String, String) {
    OI7_BROWSER_PASSWORD_HASHES.get_or_init(|| {
        (
            hash_password("oi7-operator-pass").expect("operator hash"),
            hash_password("oi7-viewer-pass").expect("viewer hash"),
        )
    })
}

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

fn seed_browser_users(store: &GraphStore) {
    let (operator_hash, viewer_hash) = browser_password_hashes();
    store
        .auth_store
        .upsert_user(&AuthUser {
            username: "oi7operator".into(),
            password_hash: operator_hash.clone(),
            role: "operator".into(),
            enabled: true,
            last_login_ns: 0,
            created_at_ns: 0,
            updated_at_ns: 0,
        })
        .expect("seed operator");
    store
        .auth_store
        .upsert_user(&AuthUser {
            username: "oi7viewer".into(),
            password_hash: viewer_hash.clone(),
            role: "viewer".into(),
            enabled: true,
            last_login_ns: 0,
            created_at_ns: 0,
            updated_at_ns: 0,
        })
        .expect("seed viewer");
}

async fn seed_base_episode_evidence(sqlite: &SqliteStore, store: &GraphStore) -> String {
    let _binding_id = authorize_scope(sqlite, SCOPE, "collector-a", DEVICE_IDENTITY);
    let (_baseline, down) = seed_receipts(sqlite);
    let metric_interval = "typed-interval-eth1-1";
    seed_interface_projection(store, &typed_metrics_json(metric_interval)).await;
    let ep = episode("ep-oi7-1", &down, metric_interval);
    write_episode_detection(store, &ep).await;
    bonsai::enrichment::native_routes::persist_observation(store, &native_observation())
        .await
        .unwrap();
    bonsai::temporal_topology_reconciliation::episode_evidence_revision(&ep)
        .expect("compute exact browser fixture episode revision")
}

async fn seed_exact_topology_link(store: &GraphStore) {
    let db = store.db();
    tokio::task::spawn_blocking(move || {
        let conn = lbug::Connection::new(&db).expect("graph connection");
        conn.query("CREATE (d:Device {address: '192.0.2.11', hostname: 'frr1', vendor: 'frr'})")
            .expect("create local device");
        conn.query("CREATE (d:Device {address: '192.0.2.12', hostname: 'frr2', vendor: 'frr'})")
            .expect("create remote device");
        conn.query(
            "CREATE (i:Interface {id: '192.0.2.12:eth1', device_address: '192.0.2.12', name: 'eth1', oper_status: 'up', in_pkts: 0, out_pkts: 0, in_octets: 0, out_octets: 0, in_errors: 0, out_errors: 0, carrier_transitions: 0})",
        )
        .expect("create remote interface");
        conn.query(
            "MATCH (a:Interface {id: '192.0.2.11:eth1'}), (b:Interface {id: '192.0.2.12:eth1'}) CREATE (a)-[:CONNECTED_TO]->(b)",
        )
        .expect("create exact topology edge");
    })
    .await
    .expect("topology seed task");
}

async fn browser_harness() -> (
    tempfile::TempDir,
    Arc<GraphStore>,
    Arc<bonsai::registry::ApiRegistry>,
    axum::Router,
    String,
) {
    let td = tempfile::tempdir().unwrap();
    // SAFETY: this integration target contains one serial test and applies its isolated
    // auth policy before opening fixture state.
    unsafe {
        std::env::set_var("BONSAI_REQUIRE_AUTH", "1");
        std::env::remove_var("BONSAI_ADMIN_USERNAME");
        std::env::remove_var("BONSAI_ADMIN_PASSWORD");
    }
    let graph_path = td.path().join("graph.lbug");
    let store = Arc::new(
        GraphStore::open(graph_path.to_str().unwrap(), 256 * 1024 * 1024)
            .expect("open graph store"),
    );
    seed_browser_users(store.as_ref());
    let state =
        AppState::new_minimal_with_runtime_dir(Arc::clone(&store), td.path().to_str().unwrap());
    let registry = Arc::clone(&state.registry);
    registry
        .add_device_with_audit(test_target(), "oi7-browser-test", "test_add")
        .expect("register authorized target");
    registry
        .add_device_with_audit(foreign_target(), "oi7-browser-test", "test_add")
        .expect("register second inventory target");
    let sqlite = registry.sqlite_store().expect("registry sqlite store");
    let episode_revision = seed_base_episode_evidence(&sqlite, store.as_ref()).await;
    seed_exact_topology_link(store.as_ref()).await;
    let router = router_from_state(state);
    (td, store, registry, router, episode_revision)
}

async fn spawn_server(router: axum::Router) -> (String, tokio::task::JoinHandle<()>) {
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
async fn oi7_workbench_positive_incomplete_authorization_and_viewport_browser_acceptance() {
    if std::env::var("CI").is_err()
        && (!playwright_runner_available() || !chromium_browser_available())
    {
        eprintln!("skipping OI-7 browser acceptance: playwright/chromium unavailable");
        return;
    }

    let (_td, store, _registry, router, episode_revision) = browser_harness().await;
    let (base, server) = spawn_server(router).await;

    // First persist the same episode with the reconciliation prerequisite
    // absent. This is retained evidence for the incomplete-evidence journey.
    let operator_token = mint_jwt("oi7operator", "operator", store.as_ref())
        .await
        .expect("mint operator jwt");
    let create = reqwest::Client::new()
        .post(format!(
            "{base}/api/devices/192.0.2.11/failure-investigations"
        ))
        .bearer_auth(&operator_token)
        .json(&serde_json::json!({
            "episode_id": "ep-oi7-1",
            "destination": "10.0.0.9",
            "network_instance": "default",
            "address_family": "ipv4-unicast"
        }))
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .expect("incomplete create response");
    assert_eq!(create.status(), reqwest::StatusCode::OK);
    let incomplete: serde_json::Value = create.json().await.unwrap();
    assert_eq!(
        incomplete["investigation"]["outcome"], "completed_incomplete_evidence_chain",
        "incomplete creation response: {incomplete}"
    );

    // Add the exact OI-5 reconciliation row afterwards. The same operator then
    // creates the positive investigation through the browser; both outcomes are
    // retained under distinct deterministic identities.
    write_result_detection(
        store.as_ref(),
        SCOPE,
        DEVICE_IDENTITY,
        "ep-oi7-1",
        "recon-oi7-positive",
        &episode_revision,
        150,
    )
    .await;

    let evidence =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/bn030/evidence/oi7-browser");
    std::fs::create_dir_all(&evidence).unwrap();
    let output = Command::new("npx")
        .args([
            "playwright",
            "test",
            "oi7-investigation-workbench.spec.js",
            "--config",
            "playwright.config.js",
            "--reporter=line",
            "--workers=1",
        ])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/ui_driver"))
        .env("BONSAI_URL", &base)
        .env("OI7_OPERATOR_USERNAME", "oi7operator")
        .env("OI7_OPERATOR_PASSWORD", "oi7-operator-pass")
        .env("OI7_VIEWER_USERNAME", "oi7viewer")
        .env("OI7_VIEWER_PASSWORD", "oi7-viewer-pass")
        .env("OI7_DEVICE_ADDRESS", "192.0.2.11")
        .env("OI7_EVIDENCE_DIR", &evidence)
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
        "OI-7 browser acceptance failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // Server-side negative control: viewers cannot create even when they know
    // exact syntactically valid inputs. Browser disabled controls are UX, not
    // the authorization boundary.
    let viewer_token = mint_jwt("oi7viewer", "viewer", store.as_ref())
        .await
        .expect("mint viewer jwt");
    let denied = reqwest::Client::new()
        .post(format!(
            "{base}/api/devices/192.0.2.11/failure-investigations"
        ))
        .bearer_auth(&viewer_token)
        .json(&serde_json::json!({
            "episode_id": "ep-oi7-1",
            "destination": "10.0.0.9",
            "network_instance": "default",
            "address_family": "ipv4-unicast"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN);
    server.abort();
}
