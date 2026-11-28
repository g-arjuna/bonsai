//! BN-027 operational IGP evidence: scoped completeness, deterministic
//! duplicate/conflict accounting, transactional persistence across restart,
//! independent family lifecycle, replay ordering and logical LSDB topology.

use bonsai::config::TargetConfig;
use bonsai::enrichment::igp::{
    IGP_FRR_ACQUISITION_PROFILE, IgpEvidenceIdentity, observation_from_normalization,
    persist_observation, read_observation,
};
use bonsai::graph::GraphStore;
use bonsai::igp::{
    FRR_OSPF_LSDB_COMMAND, FRR_OSPF_NEIGHBOR_COMMAND, IgpCaptureContext, IgpCaptureNormalization,
    IgpFamilyNormalizationSummary, IgpProtocol, parse_frr_ospf_lsdb, parse_frr_ospf_neighbors,
};
use bonsai::igp_topology::{LogicalTopologyScope, LogicalVertexKind, derive_logical_topology};
use bonsai::semantic_evidence::ScopedPopulationCoverage;
use std::sync::Arc;

fn context(command: &str) -> IgpCaptureContext {
    let mut context = IgpCaptureContext::new(command, "synthetic_integration_control");
    context.canonical_device = Some("fixture-device".into());
    context.protocol_instance = Some("0".into());
    context
}

fn neighbor_json(vrf: &str, router: &str, iface: &str) -> serde_json::Value {
    serde_json::json!({
        "vrfName": vrf,
        "neighbors": {
            router: [{
                "ifaceAddress": "10.0.0.1",
                "areaId": "0.0.0.0",
                "ifaceName": iface,
                "nbrState": "Full/-",
                "converged": "Full",
                "role": "DR",
                "nbrPriority": 1,
                "upTimeInMsec": 63000,
                "cost": 10,
                "networkType": "broadcast"
            }]
        }
    })
}

#[test]
fn truncated_scope_cannot_establish_positive_empty_coverage() {
    // First 256 retained VRF contexts are empty; the 257th context is omitted
    // by the context bound and contains valid adjacencies. Zero retained
    // records must never become positive-complete evidence in that shape.
    let mut root = serde_json::Map::new();
    for index in 0..256 {
        let vrf = format!("vrf{index:03}");
        root.insert(
            vrf.clone(),
            serde_json::json!({"vrfName": vrf, "neighbors": {}}),
        );
    }
    root.insert(
        "vrf256".into(),
        neighbor_json("vrf256", "192.0.2.2", "eth1"),
    );
    let input = serde_json::to_string(&serde_json::Value::Object(root)).unwrap();
    let parsed = parse_frr_ospf_neighbors(&context(FRR_OSPF_NEIGHBOR_COMMAND), &input).unwrap();
    assert!(parsed.entries.is_empty());
    assert!(parsed.accounting.contexts_omitted > 0);
    assert!(!parsed.positive_empty_population);
    assert_ne!(
        parsed.population_coverage,
        ScopedPopulationCoverage::Complete
    );
}

#[test]
fn genuine_empty_scope_can_establish_positive_empty_coverage() {
    let input = serde_json::json!({
        "default": {"vrfName": "default", "neighbors": {}}
    })
    .to_string();
    let parsed = parse_frr_ospf_neighbors(&context(FRR_OSPF_NEIGHBOR_COMMAND), &input).unwrap();
    assert!(parsed.entries.is_empty());
    assert!(parsed.positive_empty_population);
    assert_eq!(
        parsed.population_coverage,
        ScopedPopulationCoverage::Complete
    );
}

fn conflicting_lsdb_inputs(order: &[usize]) -> String {
    // Three observations of one OSPF router LSA identity: two conflicting
    // variants (A/B link metric) with B repeated. Identity differs only in
    // metric; exact-duplicate elimination must be permutation independent.
    let variants = [
        serde_json::json!({"lsId":"192.0.2.1","advertisedRouter":"192.0.2.1","lsaAge":10,"sequenceNumber":"80000001","checksum":"aaaa","routerLinks":{"a":[{"linkType":"Point-to-Point","neighborRouterId":"192.0.2.2","routerInterfaceAddress":"10.0.0.1","tos0Metric":10}]}}),
        serde_json::json!({"lsId":"192.0.2.1","advertisedRouter":"192.0.2.1","lsaAge":10,"sequenceNumber":"80000001","checksum":"aaaa","routerLinks":{"a":[{"linkType":"Point-to-Point","neighborRouterId":"192.0.2.2","routerInterfaceAddress":"10.0.0.1","tos0Metric":20}]}}),
    ];
    let records: Vec<serde_json::Value> =
        order.iter().map(|index| variants[*index].clone()).collect();
    serde_json::json!({
        "default": {
            "vrfName": "default",
            "routerLinkStates": {"areas": {"0.0.0.0": records}}
        }
    })
    .to_string()
}

fn conflict_signature(input: &str) -> (usize, usize, usize, Vec<Option<u64>>) {
    let parsed = parse_frr_ospf_lsdb(&context(FRR_OSPF_LSDB_COMMAND), input).unwrap();
    let mut metrics: Vec<Option<u64>> = parsed
        .entries
        .iter()
        .flat_map(|entry| entry.advertised_relationships.iter().map(|r| r.metric))
        .collect();
    metrics.sort();
    (
        parsed.entries.len(),
        parsed.accounting.exact_duplicates,
        parsed.accounting.conflicting_identities,
        metrics,
    )
}

#[test]
fn duplicate_and_conflict_accounting_is_permutation_independent() {
    let populations: Vec<Vec<usize>> = vec![
        vec![0, 1, 1],
        vec![1, 0, 1],
        vec![1, 1, 0],
        vec![0, 0, 1],
        vec![0, 1, 0],
        vec![1, 0, 0],
    ];
    let signatures: Vec<_> = populations
        .iter()
        .map(|order| conflict_signature(&conflicting_lsdb_inputs(order)))
        .collect();
    // A,A,B and A,B,B populations contain different duplicate counts, but all
    // permutations of the same multiset must agree. Compare multiset classes.
    let abb: Vec<_> = signatures[..3].to_vec();
    assert!(
        abb.iter().all(|sig| *sig == abb[0]),
        "A,B,B permutations diverge: {abb:?}"
    );
    let aab: Vec<_> = signatures[3..].to_vec();
    assert!(
        aab.iter().all(|sig| *sig == aab[0]),
        "A,A,B permutations diverge: {aab:?}"
    );
    // Both classes retain both conflicting variants exactly once.
    for signature in &signatures {
        assert_eq!(signature.0, 2, "both distinct observations retained");
        assert_eq!(signature.1, 1, "one exact duplicate omitted");
        assert_eq!(signature.2, 1, "one conflicting identity population");
        assert_eq!(signature.3, vec![Some(10), Some(20)]);
    }
}

fn normalization_with_families(
    ospf_neighbors: Option<&str>,
    ospf_lsdb: Option<&str>,
) -> IgpCaptureNormalization {
    let mut normalization = IgpCaptureNormalization {
        adjacencies: Vec::new(),
        link_state_entries: Vec::new(),
        families: Vec::new(),
        diagnostics: Vec::new(),
    };
    for (family, command, input) in [
        ("ospf_neighbors", FRR_OSPF_NEIGHBOR_COMMAND, ospf_neighbors),
        ("ospf_lsdb", FRR_OSPF_LSDB_COMMAND, ospf_lsdb),
    ] {
        if let Some(input) = input {
            if family == "ospf_neighbors" {
                let parsed = parse_frr_ospf_neighbors(&context(command), input).unwrap();
                normalization
                    .adjacencies
                    .extend(parsed.entries.iter().cloned());
                normalization.families.push(IgpFamilyNormalizationSummary {
                    family: family.into(),
                    command: command.into(),
                    outcome: "complete".into(),
                    entries: parsed.entries.len(),
                    positive_empty_population: parsed.positive_empty_population,
                    command_started_at_ns: None,
                    command_completed_at_ns: None,
                    output_bytes: None,
                    output_sha256: None,
                    scope_absent_or_inactive: parsed.scope_absent_or_inactive,
                    population_coverage: parsed.population_coverage,
                    declared_scope: parsed.declared_scope,
                    accounting: parsed.accounting,
                    diagnostics: parsed.diagnostics,
                });
            } else {
                let parsed = parse_frr_ospf_lsdb(&context(command), input).unwrap();
                normalization
                    .link_state_entries
                    .extend(parsed.entries.iter().cloned());
                normalization.families.push(IgpFamilyNormalizationSummary {
                    family: family.into(),
                    command: command.into(),
                    outcome: "complete".into(),
                    entries: parsed.entries.len(),
                    positive_empty_population: parsed.positive_empty_population,
                    command_started_at_ns: None,
                    command_completed_at_ns: None,
                    output_bytes: None,
                    output_sha256: None,
                    scope_absent_or_inactive: parsed.scope_absent_or_inactive,
                    population_coverage: parsed.population_coverage,
                    declared_scope: parsed.declared_scope,
                    accounting: parsed.accounting,
                    diagnostics: parsed.diagnostics,
                });
            }
        } else {
            normalization.families.push(IgpFamilyNormalizationSummary {
                family: family.into(),
                command: command.into(),
                outcome: "failed".into(),
                entries: 0,
                positive_empty_population: false,
                command_started_at_ns: None,
                command_completed_at_ns: None,
                output_bytes: None,
                output_sha256: None,
                scope_absent_or_inactive: false,
                population_coverage: ScopedPopulationCoverage::Unknown,
                declared_scope: bonsai::semantic_evidence::AcquisitionScopeContract::Unknown,
                accounting: Default::default(),
                diagnostics: vec!["command acquisition failed".into()],
            });
        }
    }
    normalization
}

fn test_target() -> TargetConfig {
    TargetConfig {
        address: "192.0.2.11".into(),
        enabled: true,
        vendor: Some("frr".into()),
        username: Some("lab".into()),
        password: Some("lab".into()),
        hostname: Some("frr1".into()),
        external_id: Some("containerlab:clab-bonsai-bn027-frr1".into()),
        software_build: Some(bonsai::nos_features::FRR_1061_STRUCTURED_ARTIFACT.into()),
        ..Default::default()
    }
}

fn observation(
    started: i64,
    normalization: &IgpCaptureNormalization,
) -> bonsai::enrichment::igp::StoredIgpObservation {
    let target = test_target();
    let identity = IgpEvidenceIdentity::new(
        &target,
        IGP_FRR_ACQUISITION_PROFILE,
        "synthetic_integration_control",
        started,
        "192.0.2.11",
    );
    observation_from_normalization(
        identity,
        format!("batch-{started}"),
        started,
        started + 1_000,
        started + 2_000,
        Some("FRRouting 10.6.1".into()),
        hex::encode(bonsai_sha2_placeholder()),
        normalization,
    )
    .expect("observation")
}

fn bonsai_sha2_placeholder() -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b"test-envelope").into()
}

fn populated_neighbor_input() -> String {
    serde_json::json!({
        "default": neighbor_json("default", "192.0.2.2", "eth1")
    })
    .to_string()
}

fn populated_lsdb_input() -> String {
    serde_json::json!({
        "default": {
            "vrfName": "default",
            "routerLinkStates": {"areas": {"0.0.0.0": [
                {"lsId":"192.0.2.1","advertisedRouter":"192.0.2.1","lsaAge":10,"sequenceNumber":"80000001","checksum":"aaaa","routerLinks":{"a":[{"linkType":"Point-to-Point","neighborRouterId":"192.0.2.2","routerInterfaceAddress":"10.0.0.1","tos0Metric":10}]}}
            ]}}
        }
    })
    .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn persistence_survives_restart_and_preserves_independent_family_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let graph_path = dir.path().join("graph").to_string_lossy().into_owned();
    let id;
    {
        let store = GraphStore::open(&graph_path, 256 * 1024 * 1024).unwrap();
        let complete = normalization_with_families(
            Some(&populated_neighbor_input()),
            Some(&populated_lsdb_input()),
        );
        let obs = observation(1_000_000, &complete);
        id = persist_observation(&store, &obs).await.unwrap();

        // Second batch: LSDB acquisition fails; adjacency family advances.
        // The failed family must retain last-good LSDB evidence.
        let partial = normalization_with_families(Some(&populated_neighbor_input()), None);
        let obs2 = observation(2_000_000, &partial);
        persist_observation(&store, &obs2).await.unwrap();
    }
    {
        let store = GraphStore::open(&graph_path, 256 * 1024 * 1024).unwrap();
        let target = test_target();
        let identity = IgpEvidenceIdentity::query(&target, IGP_FRR_ACQUISITION_PROFILE);
        let retained = read_observation(&store, &identity).await.unwrap();
        assert_eq!(retained.batch_identity, "batch-2000000");
        let lsdb = retained.families.get("ospf_lsdb").expect("lsdb family");
        assert_eq!(lsdb.summary.outcome, "failed");
        assert_eq!(
            lsdb.link_state_entries.len(),
            1,
            "failed LSDB family must not erase last-good evidence"
        );
        let neighbors = retained.families.get("ospf_neighbors").expect("neighbors");
        assert_eq!(neighbors.summary.outcome, "complete");
        assert!(!neighbors.adjacencies.is_empty());
    }
    let _ = id;
}

#[tokio::test(flavor = "multi_thread")]
async fn older_start_and_conflicting_replay_are_rejected_exact_replay_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let graph_path = dir.path().join("graph").to_string_lossy().into_owned();
    let store = GraphStore::open(&graph_path, 256 * 1024 * 1024).unwrap();
    let complete = normalization_with_families(
        Some(&populated_neighbor_input()),
        Some(&populated_lsdb_input()),
    );
    let newer = observation(2_000_000, &complete);
    persist_observation(&store, &newer).await.unwrap();

    // Older-start acquisition cannot overwrite newer evidence.
    let older = observation(1_000_000, &complete);
    let error = persist_observation(&store, &older).await.unwrap_err();
    assert!(error.to_string().contains("older-start"), "{error}");

    // Exact replay of the current batch is a no-op.
    persist_observation(&store, &newer).await.unwrap();

    // Same acquisition start with different content is a conflict, never a
    // silent overwrite.
    let mut conflicting = newer.clone();
    conflicting.software_release = Some("FRRouting 9.9.9".into());
    let error = persist_observation(&store, &conflicting).await.unwrap_err();
    assert!(
        error.to_string().contains("equal-position") || error.to_string().contains("older-start"),
        "{error}"
    );
}

#[test]
fn logical_topology_preserves_transit_vertices_and_directed_metrics() {
    let input = serde_json::json!({
        "default": {
            "vrfName": "default",
            "routerLinkStates": {"areas": {"0.0.0.0": [
                {"lsId":"192.0.2.1","advertisedRouter":"192.0.2.1","lsaAge":10,"sequenceNumber":"80000001","checksum":"aaaa","routerLinks":{
                    "a":[{"linkType":"Point-to-Point","neighborRouterId":"192.0.2.2","routerInterfaceAddress":"10.0.0.1","tos0Metric":10}],
                    "b":[{"linkType":"Point-to-Point","neighborRouterId":"192.0.2.2","routerInterfaceAddress":"10.0.1.1","tos0Metric":20}],
                    "c":[{"linkType":"Transit Network","designatedRouterAddress":"10.0.0.2","routerInterfaceAddress":"10.0.0.1","tos0Metric":5}]
                }}
            ]}},
            "networkLinkStates": {"areas": {"0.0.0.0": [
                {"lsId":"10.0.0.2","advertisedRouter":"192.0.2.2","lsaAge":11,"sequenceNumber":"80000002","checksum":"bbbb","attachedRouters":{"a":{"attachedRouterId":"192.0.2.1"},"b":{"attachedRouterId":"192.0.2.2"}}}
            ]}}
        }
    })
    .to_string();
    let parsed = parse_frr_ospf_lsdb(&context(FRR_OSPF_LSDB_COMMAND), &input).unwrap();
    let topology = derive_logical_topology(
        &parsed.entries,
        LogicalTopologyScope {
            protocol: IgpProtocol::Ospfv2,
            network_namespace: "default".into(),
            network_instance: Some("default".into()),
            protocol_instance: Some("0".into()),
            area: Some("0.0.0.0".into()),
            level: None,
            topology_id: None,
        },
    );
    assert!(
        topology
            .vertices
            .iter()
            .any(|v| v.kind == LogicalVertexKind::OspfTransitNetwork)
    );
    // Parallel point-to-point advertisements remain parallel directed edges.
    let p2p: Vec<_> = topology
        .edges
        .iter()
        .filter(|edge| edge.relationship_type == "point_to_point")
        .collect();
    assert_eq!(p2p.len(), 2);
    assert_ne!(p2p[0].id, p2p[1].id);
    // Network LSA attachments are transit-network relationships, never
    // collapsed into pairwise physical links.
    assert_eq!(
        topology
            .edges
            .iter()
            .filter(|edge| edge.relationship_type == "attachedRouter")
            .count(),
        2
    );
    assert!(topology.edges.iter().all(|edge| edge.directed));
    assert_eq!(
        topology.evidence_boundary,
        "advertised_logical_topology_not_physical_connectivity_not_forwarding_state"
    );
    // Every edge retains supporting advertisement references.
    assert!(
        topology
            .edges
            .iter()
            .all(|edge| !edge.evidence_refs.is_empty())
    );
}

// ---- Authorized HTTP query boundary ----

async fn http_harness() -> (
    tempfile::TempDir,
    Arc<GraphStore>,
    Arc<bonsai::registry::ApiRegistry>,
    axum::Router,
) {
    let dir = tempfile::tempdir().unwrap();
    let graph_path = dir.path().join("graph").to_string_lossy().into_owned();
    let store = Arc::new(GraphStore::open(&graph_path, 256 * 1024 * 1024).unwrap());
    store
        .auth_store
        .upsert_user(&bonsai::auth_store::AuthUser {
            username: "bn027-viewer".into(),
            password_hash: "test-verifier".into(),
            role: "viewer".into(),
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
    let router = bonsai::http_server::router_from_state(state);
    (dir, store, registry, router)
}

fn register_target(registry: &bonsai::registry::ApiRegistry, _address: &str) {
    registry
        .add_device_with_audit(test_target(), "bn027-test", "test_add")
        .expect("register inventory target");
}

#[tokio::test(flavor = "multi_thread")]
async fn authorized_query_returns_retained_evidence_and_topology() {
    let (_dir, store, registry, router) = http_harness().await;
    let target = test_target();
    register_target(&registry, "192.0.2.11");
    let complete = normalization_with_families(
        Some(&populated_neighbor_input()),
        Some(&populated_lsdb_input()),
    );
    let obs = observation(1_000_000, &complete);
    persist_observation(&store, &obs).await.unwrap();
    let _ = &target;

    let token = bonsai::http_server::mint_jwt("bn027-viewer", "viewer", &store)
        .await
        .unwrap();
    let request = axum::http::Request::builder()
        .method("GET")
        .uri("/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv2&network_instance=default&area=0.0.0.0&include_topology=true")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let response = tower::ServiceExt::oneshot(router, request).await.unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["authoritative_projection"], "none");
    assert_eq!(body["adjacency_count"], 1);
    assert!(body["link_state_entry_count"].as_u64().unwrap() >= 1);
    let topology = &body["logical_topology"];
    assert!(
        topology["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|edge| { edge["relationship_type"] == "point_to_point" && edge["metric"] == 10 }),
        "logical topology missing directed metric edge: {topology}"
    );
    assert!(
        body["families"]
            .as_array()
            .unwrap()
            .iter()
            .any(|family| family["family"] == "ospf_lsdb")
    );
    // No raw command output or secrets are exposed. Fixed command identity is
    // metadata; retained output text and credential material are not.
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(!text.contains("password"));
    assert!(!text.contains("nbrState"));
}

#[tokio::test(flavor = "multi_thread")]
async fn unauthorized_query_is_rejected_and_missing_evidence_is_explicit() {
    let (_dir, _store, registry, router) = http_harness().await;
    register_target(&registry, "192.0.2.11");
    let request = axum::http::Request::builder()
        .method("GET")
        .uri("/api/devices/192.0.2.11/igp-evidence/frr")
        .body(axum::body::Body::empty())
        .unwrap();
    let response = tower::ServiceExt::oneshot(router.clone(), request)
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);

    let token = bonsai::http_server::mint_jwt("bn027-viewer", "viewer", &_store)
        .await
        .unwrap();
    let request = axum::http::Request::builder()
        .method("GET")
        .uri("/api/devices/192.0.2.11/igp-evidence/frr")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let response = tower::ServiceExt::oneshot(router, request).await.unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["reason_code"], "igp_evidence_unavailable");
}
