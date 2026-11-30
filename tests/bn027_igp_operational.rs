#![recursion_limit = "256"]

//! BN-027 operational IGP evidence: scoped completeness, deterministic
//! duplicate/conflict accounting, transactional persistence across restart,
//! independent family lifecycle, replay ordering and logical LSDB topology.

use bonsai::config::TargetConfig;
use bonsai::enrichment::igp::{
    IGP_FRR_ACQUISITION_PROFILE, IgpEvidenceIdentity, observation_from_normalization,
    persist_observation, read_observation, record_acquisition_failure,
};
use bonsai::graph::GraphStore;
use bonsai::igp::{
    FRR_IGP_CAPTURE_CONTRACT_V1, FRR_ISIS_LSDB_COMMAND, FRR_ISIS_NEIGHBOR_COMMAND,
    FRR_OSPF_LSDB_COMMAND, FRR_OSPF_NEIGHBOR_COMMAND, FRR_OSPFV3_LSDB_COMMAND,
    FRR_OSPFV3_NEIGHBOR_COMMAND, IgpCaptureAdmission, IgpCaptureContext, IgpCaptureNormalization,
    IgpFamilyNormalizationSummary, IgpProtocol, parse_frr_igp_capture_envelope_admitted,
    parse_frr_isis_lsdb, parse_frr_ospf_lsdb, parse_frr_ospf_neighbors, parse_frr_ospfv3_lsdb,
    parse_frr_ospfv3_neighbors,
};
use bonsai::igp_topology::{
    LogicalTopologyInput, LogicalTopologyScope, LogicalVertexKind, derive_logical_topology,
};
use bonsai::semantic_evidence::ScopedPopulationCoverage;
use std::sync::Arc;

fn context(command: &str) -> IgpCaptureContext {
    let mut context = IgpCaptureContext::new(command, "synthetic_integration_control");
    context.canonical_device = Some(bonsai::enrichment::native_routing::canonical_device_id(
        &test_target(),
    ));
    if command != FRR_ISIS_LSDB_COMMAND {
        context.protocol_instance = Some("0".into());
    }
    context.batch_identity = Some("synchronous-synthetic-control-batch".into());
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
    let mut normalization = normalization.clone();
    for summary in &mut normalization.families {
        summary.command_started_at_ns.get_or_insert(started);
        summary
            .command_completed_at_ns
            .get_or_insert(started + 1_000);
    }
    observation_from_normalization(
        identity,
        format!("batch-{started}"),
        started,
        started + 1_000,
        started + 2_000,
        Some("FRRouting 10.6.1".into()),
        hex::encode(bonsai_sha2_placeholder()),
        &normalization,
    )
    .expect("observation")
}

fn bonsai_sha2_placeholder() -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b"test-envelope").into()
}

fn sha256_text(text: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(text.as_bytes()))
}

fn rfc3339_ns(ns: i64) -> String {
    chrono::DateTime::from_timestamp_nanos(ns).to_rfc3339()
}

fn capture_command_json(
    key: &str,
    command: &str,
    outcome: &str,
    output: Option<&str>,
    started_ns: i64,
    completed_ns: i64,
) -> serde_json::Value {
    let mut value = serde_json::json!({
        "command_key": key,
        "command": command,
        "outcome": outcome,
        "started_at": rfc3339_ns(started_ns),
        "completed_at": rfc3339_ns(completed_ns),
        "started_at_ns": started_ns,
        "completed_at_ns": completed_ns,
    });
    if let Some(output) = output {
        value["output"] = serde_json::Value::String(output.into());
        value["output_bytes"] = serde_json::Value::from(output.len());
        value["output_sha256"] = serde_json::Value::String(sha256_text(output));
    }
    value
}

fn legacy_four_family_envelope() -> String {
    let version_output = r#"{"version":"FRRouting 10.1","hostName":"fixture-device"}"#;
    let empty_neighbors = r#"{"default":{"neighbors":{}}}"#;
    let empty_ospf_lsdb = r#"{"default":{"routerLinkStates":{"areas":{}}}}"#;
    let empty_isis = r#"{"areas":[]}"#;
    let mut commands = serde_json::Map::new();
    for (key, command, output, started, completed) in [
        (
            "version",
            "vtysh -c 'show version json'",
            version_output,
            100,
            110,
        ),
        (
            "ospf_neighbors",
            FRR_OSPF_NEIGHBOR_COMMAND,
            empty_neighbors,
            110,
            200,
        ),
        (
            "ospf_lsdb",
            FRR_OSPF_LSDB_COMMAND,
            empty_ospf_lsdb,
            200,
            300,
        ),
        (
            "isis_neighbors",
            FRR_ISIS_NEIGHBOR_COMMAND,
            empty_isis,
            300,
            400,
        ),
        ("isis_lsdb", FRR_ISIS_LSDB_COMMAND, empty_isis, 400, 400),
    ] {
        commands.insert(
            key.into(),
            capture_command_json(key, command, "complete", Some(output), started, completed),
        );
    }
    serde_json::json!({
        "host":"fixture-device",
        "port":22,
        "transport":"verified_ssh_read_only_cli",
        "host_key":{"algorithm":"ssh-ed25519","sha256":"SHA256:fixture"},
        "acquisition_contract":FRR_IGP_CAPTURE_CONTRACT_V1,
        "acquisition_batch":{
            "started_at":rfc3339_ns(100),
            "started_at_ns":100,
            "completed_at":rfc3339_ns(400),
            "completed_at_ns":400,
            "deadline_seconds":40,
            "command_deadline_seconds":15,
            "atomic_snapshot":false,
            "approved_families":["ospf_neighbors","ospf_lsdb","isis_neighbors","isis_lsdb"]
        },
        "commands":serde_json::Value::Object(commands),
        "release_raw":"FRRouting 10.1"
    })
    .to_string()
}

fn normalization_with_ospfv3() -> IgpCaptureNormalization {
    let neighbor_input = r#"{"192.0.2.2%eth1":{"area":"0.0.0.0","interface":"eth1","interfaceIndex":5,"neighborInterfaceIndex":6,"localLinkLocalAddress":"fe80::1","linkLocalAddress":"fe80::2","neighborState":"Full"}}"#;
    let lsdb_input = r#"{"areaScopedLinkStateDb":[{"areaId":"0.0.0.0","lsa":[{"age":1,"type":"Router","linkStateId":"1","advertisingRouter":"192.0.2.1","lsSequenceNumber":1,"checksum":1,"length":80,"lsaDescription":[{"type":"Point-To-Point","metric":10,"interfaceId":5,"neighborInterfaceId":6,"neighborRouterId":"192.0.2.2"}]}]}],"interfaceScopedLinkStateDb":[],"asScopedLinkStateDb":[]}"#;
    let mut normalization = IgpCaptureNormalization {
        adjacencies: Vec::new(),
        link_state_entries: Vec::new(),
        families: Vec::new(),
        diagnostics: Vec::new(),
    };
    let neighbors =
        parse_frr_ospfv3_neighbors(&context(FRR_OSPFV3_NEIGHBOR_COMMAND), neighbor_input).unwrap();
    normalization
        .adjacencies
        .extend(neighbors.entries.iter().cloned());
    normalization.families.push(IgpFamilyNormalizationSummary {
        family: "ospfv3_neighbors".into(),
        command: FRR_OSPFV3_NEIGHBOR_COMMAND.into(),
        outcome: "complete".into(),
        entries: neighbors.entries.len(),
        positive_empty_population: neighbors.positive_empty_population,
        command_started_at_ns: None,
        command_completed_at_ns: None,
        output_bytes: None,
        output_sha256: None,
        scope_absent_or_inactive: neighbors.scope_absent_or_inactive,
        population_coverage: neighbors.population_coverage,
        declared_scope: neighbors.declared_scope,
        accounting: neighbors.accounting,
        diagnostics: neighbors.diagnostics,
    });
    let lsdb = parse_frr_ospfv3_lsdb(&context(FRR_OSPFV3_LSDB_COMMAND), lsdb_input).unwrap();
    normalization
        .link_state_entries
        .extend(lsdb.entries.iter().cloned());
    normalization.families.push(IgpFamilyNormalizationSummary {
        family: "ospfv3_lsdb".into(),
        command: FRR_OSPFV3_LSDB_COMMAND.into(),
        outcome: "complete".into(),
        entries: lsdb.entries.len(),
        positive_empty_population: lsdb.positive_empty_population,
        command_started_at_ns: None,
        command_completed_at_ns: None,
        output_bytes: None,
        output_sha256: None,
        scope_absent_or_inactive: lsdb.scope_absent_or_inactive,
        population_coverage: lsdb.population_coverage,
        declared_scope: lsdb.declared_scope,
        accounting: lsdb.accounting,
        diagnostics: lsdb.diagnostics,
    });
    normalization
}

fn normalization_with_isis_te_sr() -> IgpCaptureNormalization {
    let input = serde_json::json!({
        "areas": [{
            "area": {"name":"core"},
            "levels": [{
                "id": 2,
                "lsps": [{
                    "lsp": {"id":"0000.0000.0001.00-00"},
                    "seqNumber":"0x1",
                    "chksum":"0xaaaa",
                    "holdtime":1000,
                    "segmentRoutingGb":{"ipv4":true,"globalBlockBase":16000,"globalBlockRange":1000},
                    "segmentRoutingLb":{"globalBlockBase":20000,"globalBlockRange":1000},
                    "segmentRoutingAlgorithm":{"0":"SPF"},
                    "msd":8,
                    "extReach":[{
                        "mtId":"Extended",
                        "id":"0000.0000.0002.00",
                        "metric":10,
                        "teMetric":20,
                        "admGroup":"0x4",
                        "maxBandwithBytesSec":"125000000",
                        "maxResBandwithBytesSec":"100000000",
                        "unrsvBandwithBytesSec":{"0":"100000000","1":"100000000","2":"100000000","3":"100000000","4":"100000000","5":"100000000","6":"100000000","7":"100000000"},
                        "avgDelay":{"delay":"Normal","microSec":25},
                        "delayVariationMicroSec":7,
                        "linkPacketLoss":{"loss":"Normal","percentage":"0.001"},
                        "adjSid":[{"sid":24001,"weight":0,"flagF":false,"flagB":false,"flagV":true,"flagL":true,"flagS":false,"flagP":false}]
                    }],
                    "extIpReach":[{
                        "mtId":"Extended",
                        "ipReach":"192.0.2.2/32",
                        "ipReachMetric":10,
                        "subtlvs":{"sr":[{"index":2,"alg":0,"flags":{"node":true,"noPHP":false,"explicitNull":false,"value":false,"local":false,"readvertised":false}}]}
                    }]
                }]
            }]
        }]
    })
    .to_string();
    let parsed = parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), &input).unwrap();
    let mut normalization = IgpCaptureNormalization {
        adjacencies: Vec::new(),
        link_state_entries: parsed.entries.clone(),
        families: Vec::new(),
        diagnostics: Vec::new(),
    };
    normalization.families.push(IgpFamilyNormalizationSummary {
        family: "isis_lsdb".into(),
        command: FRR_ISIS_LSDB_COMMAND.into(),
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
    normalization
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
async fn legacy_v1_replay_survives_upgrade_restart_without_inventing_ospfv3() {
    let dir = tempfile::tempdir().unwrap();
    let graph_path = dir.path().join("graph").to_string_lossy().into_owned();
    let envelope = legacy_four_family_envelope();
    let envelope_digest = sha256_text(&envelope);
    let mut replay_context = IgpCaptureContext::new("envelope", "synthetic_integration_control");
    replay_context.canonical_device = Some(
        bonsai::enrichment::native_routing::canonical_device_id(&test_target()),
    );
    let normalization = parse_frr_igp_capture_envelope_admitted(
        &replay_context,
        &envelope,
        &IgpCaptureAdmission::historical_replay("fixture-device", 22, envelope_digest.clone()),
    )
    .unwrap();
    assert_eq!(normalization.families.len(), 4);
    assert!(
        normalization
            .families
            .iter()
            .all(|family| !family.family.starts_with("ospfv3_"))
    );

    let target = test_target();
    let identity = IgpEvidenceIdentity::new(
        &target,
        IGP_FRR_ACQUISITION_PROFILE,
        "qualified_historical_replay",
        100,
        "fixture-device",
    );
    let observation = observation_from_normalization(
        identity,
        "legacy-v1-batch".into(),
        100,
        400,
        500,
        Some("FRRouting 10.1".into()),
        envelope_digest,
        &normalization,
    )
    .unwrap();
    {
        let store = GraphStore::open(&graph_path, 256 * 1024 * 1024).unwrap();
        persist_observation(&store, &observation).await.unwrap();
    }
    {
        let store = GraphStore::open(&graph_path, 256 * 1024 * 1024).unwrap();
        let query_identity = IgpEvidenceIdentity::query(&target, IGP_FRR_ACQUISITION_PROFILE);
        let retained = read_observation(&store, &query_identity).await.unwrap();
        assert_eq!(retained.acquisition_started_at_ns, Some(100));
        assert_eq!(retained.acquisition_completed_at_ns, Some(400));
        assert_eq!(
            retained.identity.source_provenance,
            "qualified_historical_replay"
        );
        assert_eq!(retained.families.len(), 4);
        assert!(
            retained
                .families
                .keys()
                .all(|family| !family.starts_with("ospfv3_")),
            "v1 restart invented OSPFv3 family evidence: {:?}",
            retained.families.keys().collect::<Vec<_>>()
        );
        let ospf_neighbors = retained.families.get("ospf_neighbors").unwrap();
        assert_eq!(
            ospf_neighbors
                .retained_summary
                .as_ref()
                .unwrap()
                .command_started_at_ns,
            Some(110)
        );
        assert_eq!(
            ospf_neighbors
                .retained_summary
                .as_ref()
                .unwrap()
                .command_completed_at_ns,
            Some(200)
        );
    }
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

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_acquisition_persistence_converges_on_newer_start() {
    let dir = tempfile::tempdir().unwrap();
    let graph_path = dir.path().join("graph").to_string_lossy().into_owned();
    let store = std::sync::Arc::new(GraphStore::open(&graph_path, 256 * 1024 * 1024).unwrap());
    let complete = normalization_with_families(
        Some(&populated_neighbor_input()),
        Some(&populated_lsdb_input()),
    );
    let older = observation(1_000_000, &complete);
    let newer = observation(2_000_000, &complete);
    let (older_result, newer_result) = tokio::join!(
        persist_observation(&store, &older),
        persist_observation(&store, &newer)
    );
    assert!(
        older_result.is_ok() || newer_result.is_ok(),
        "at least one transactional persistence attempt must succeed"
    );
    let target = test_target();
    let identity = IgpEvidenceIdentity::query(&target, IGP_FRR_ACQUISITION_PROFILE);
    let retained = read_observation(&store, &identity).await.unwrap();
    assert_eq!(retained.batch_identity, "batch-2000000");
}

#[tokio::test(flavor = "multi_thread")]
async fn same_batch_and_envelope_digest_with_different_normalization_is_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let graph_path = dir.path().join("graph").to_string_lossy().into_owned();
    let store = GraphStore::open(&graph_path, 256 * 1024 * 1024).unwrap();
    let complete = normalization_with_families(
        Some(&populated_neighbor_input()),
        Some(&populated_lsdb_input()),
    );
    let original = observation(2_000_000, &complete);
    persist_observation(&store, &original).await.unwrap();

    let different = normalization_with_families(None, Some(&populated_lsdb_input()));
    let conflicting = observation(2_000_000, &different);
    assert_eq!(conflicting.batch_identity, original.batch_identity);
    assert_eq!(conflicting.envelope_sha256, original.envelope_sha256);
    let error = persist_observation(&store, &conflicting).await.unwrap_err();
    assert!(
        error.to_string().contains("equal-position"),
        "same digest/different normalization must not be replay: {error}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn legacy_v6_evidence_remains_historical_and_cross_revision_same_position_replay_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let graph_path = dir.path().join("graph").to_string_lossy().into_owned();
    let complete = normalization_with_families(
        Some(&populated_neighbor_input()),
        Some(&populated_lsdb_input()),
    );
    assert!(
        complete
            .adjacencies
            .iter()
            .all(|entry| entry.provenance.parser_revision == bonsai::igp::IGP_PARSER_REVISION)
            && complete
                .link_state_entries
                .iter()
                .all(|entry| entry.provenance.parser_revision == bonsai::igp::IGP_PARSER_REVISION),
        "newly normalized evidence carries the current parser revision"
    );

    let mut legacy_normalization = complete.clone();
    for entry in &mut legacy_normalization.adjacencies {
        Arc::make_mut(&mut entry.provenance).parser_revision =
            "2026-11-29.operational-ospfv3-te-sr-v6".into();
    }
    for entry in &mut legacy_normalization.link_state_entries {
        Arc::make_mut(&mut entry.provenance).parser_revision =
            "2026-11-29.operational-ospfv3-te-sr-v6".into();
    }
    let legacy = observation(2_000_000, &legacy_normalization);
    let current = observation(2_000_000, &complete);
    assert_eq!(legacy.batch_identity, current.batch_identity);
    assert_eq!(legacy.envelope_sha256, current.envelope_sha256);
    assert_ne!(
        legacy.normalization_sha256, current.normalization_sha256,
        "materially different normalizer revisions must not have equivalent semantic fingerprints"
    );

    {
        let store = GraphStore::open(&graph_path, 256 * 1024 * 1024).unwrap();
        persist_observation(&store, &legacy).await.unwrap();
        // Exact same-revision replay remains idempotent.
        persist_observation(&store, &legacy).await.unwrap();
        let error = persist_observation(&store, &current).await.unwrap_err();
        assert!(
            error.to_string().contains("equal-position"),
            "same-position cross-revision normalization must conflict rather than overwrite or false-replay: {error}"
        );
    }
    {
        let store = GraphStore::open(&graph_path, 256 * 1024 * 1024).unwrap();
        let target = test_target();
        let identity = IgpEvidenceIdentity::query(&target, IGP_FRR_ACQUISITION_PROFILE);
        let retained = read_observation(&store, &identity).await.unwrap();
        assert!(
            retained.families.values().all(|family| {
                family
                    .adjacencies
                    .iter()
                    .chain(family.latest_partial_adjacencies.iter())
                    .all(|entry| {
                        entry.provenance.parser_revision == "2026-11-29.operational-ospfv3-te-sr-v6"
                    })
                    && family
                        .link_state_entries
                        .iter()
                        .chain(family.latest_partial_link_state_entries.iter())
                        .all(|entry| {
                            entry.provenance.parser_revision
                                == "2026-11-29.operational-ospfv3-te-sr-v6"
                        })
            }),
            "historical v6 evidence must remain readable without being reclassified as current"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn contradictory_nested_evidence_is_rejected_at_persistence_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let graph_path = dir.path().join("graph").to_string_lossy().into_owned();
    let store = GraphStore::open(&graph_path, 256 * 1024 * 1024).unwrap();
    let complete = normalization_with_families(
        Some(&populated_neighbor_input()),
        Some(&populated_lsdb_input()),
    );
    let mut bad = observation(1_000_000, &complete);
    bad.families.get_mut("ospf_neighbors").unwrap().adjacencies[0].canonical_device =
        Some("different-device".into());
    let error = persist_observation(&store, &bad).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("canonical device identity mismatch"),
        "{error}"
    );

    let mut wrong_command = observation(1_000_000, &complete);
    let entry = &mut wrong_command
        .families
        .get_mut("ospf_neighbors")
        .unwrap()
        .adjacencies[0];
    entry.provenance = std::sync::Arc::new(bonsai::igp::IgpSourceProvenance {
        command: FRR_OSPF_LSDB_COMMAND.into(),
        ..entry.provenance.as_ref().clone()
    });
    let error = persist_observation(&store, &wrong_command)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("command does not match"),
        "{error}"
    );
}

fn synthetic_topology_input<'a>(
    entries: &'a [bonsai::igp::LinkStateEvidence],
    scope: LogicalTopologyScope,
) -> LogicalTopologyInput<'a> {
    LogicalTopologyInput {
        entries,
        scope,
        analysis_time_ns: 1_000_000_000,
        analysis_mode: "synthetic_control".into(),
        source_qualification: "synthetic_control".into(),
        observation_freshness: "synthetic_control".into(),
        population_coverage: ScopedPopulationCoverage::Complete,
        declared_scope: bonsai::semantic_evidence::AcquisitionScopeContract::CompleteScopedTable,
        capture_identity: None,
        observation_started_at_ns: Some(1_000_000_000),
        observation_completed_at_ns: Some(1_000_000_000),
        normalization_omissions: 0,
        retention_omissions: 0,
        input_conflicts: 0,
        legacy_parser_revision_entries: 0,
        resource_limits: Default::default(),
    }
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
    let topology = derive_logical_topology(synthetic_topology_input(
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
    ));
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

#[test]
fn isis_ipv6_multi_topology_metrics_and_reachability_are_scope_specific() {
    let input = serde_json::json!({
        "areas": [{
            "area": {"name": "core"},
            "levels": [{
                "id": 2,
                "lsps": [{
                    "lsp": {"id": "0000.0000.0002.00-00", "ownLSP": true},
                    "pduLen": 160,
                    "seqNumber": "0x00000004",
                    "chksum": "0xaaaa",
                    "holdtime": 1100,
                    "mt": [
                        {"mtid": 0, "mtDescription": "standard", "overloadBit": false, "attachedbit": false},
                        {"mtid": 2, "mtDescription": "ipv6-unicast", "overloadBit": false, "attachedbit": false}
                    ],
                    "extReach": [
                        {"mtId": "Extended", "id": "0000.0000.0001.00", "metric": 10, "localIfaceIp": "10.0.0.1", "remoteIfaceIp": "10.0.0.2"},
                        {"mtId": "MT", "mtName": "ipv6-unicast", "id": "0000.0000.0001.00", "metric": 30, "localIfaceIpv6": "fe80::1", "remoteIfaceIpv6": "fe80::2"}
                    ],
                    "extIpReach": [
                        {"mtId": "Extended", "ipReach": "192.0.2.0/24", "ipReachMetric": 10}
                    ],
                    "ipv6Reach": [
                        {"mtId": "mt", "mtName": "ipv6-unicast", "prefix": "2001:db8::/32", "metric": 30}
                    ]
                }]
            }]
        }]
    })
    .to_string();
    let parsed = parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), &input).unwrap();
    assert_eq!(parsed.entries.len(), 1);
    let entry = &parsed.entries[0];
    assert_eq!(entry.protocol_instance.as_deref(), Some("core"));
    assert_eq!(
        entry.advertised_relationships[0].topology_id_numeric,
        Some(0)
    );
    assert_eq!(
        entry.advertised_relationships[1].topology_id_numeric,
        Some(2)
    );
    assert_eq!(
        entry.reachability_prefixes[1].address_family.as_deref(),
        Some("ipv6-unicast")
    );

    let scope_for = |topology_id: &str| LogicalTopologyScope {
        protocol: IgpProtocol::Isis,
        network_namespace: "default".into(),
        network_instance: None,
        protocol_instance: Some("core".into()),
        area: None,
        level: Some(2),
        topology_id: Some(topology_id.into()),
    };
    let ipv4_topology =
        derive_logical_topology(synthetic_topology_input(&parsed.entries, scope_for("0")));
    assert_eq!(ipv4_topology.edges.len(), 1);
    assert_eq!(ipv4_topology.edges[0].metric, Some(10));
    assert_eq!(
        ipv4_topology.prefixes[0].address_family.as_deref(),
        Some("ipv4-unicast")
    );
    assert!(
        ipv4_topology
            .prefixes
            .iter()
            .all(|prefix| prefix.topology_id.as_deref() == Some("0"))
    );
    let mut implicit_base_scope = scope_for("0");
    implicit_base_scope.topology_id = None;
    let implicit_base_topology = derive_logical_topology(synthetic_topology_input(
        &parsed.entries,
        implicit_base_scope,
    ));
    assert_eq!(
        implicit_base_topology.scope.topology_id.as_deref(),
        Some("0")
    );
    assert_eq!(implicit_base_topology.edges.len(), 1);
    assert_eq!(implicit_base_topology.edges[0].metric, Some(10));
    assert_eq!(
        implicit_base_topology.edges[0].id,
        ipv4_topology.edges[0].id
    );

    let ipv6_topology =
        derive_logical_topology(synthetic_topology_input(&parsed.entries, scope_for("2")));
    assert_eq!(ipv6_topology.edges.len(), 1);
    assert_eq!(ipv6_topology.edges[0].metric, Some(30));
    assert_eq!(
        ipv6_topology.edges[0].local_interface_address.as_deref(),
        Some("fe80::1")
    );
    assert_eq!(
        ipv6_topology.edges[0].remote_interface_address.as_deref(),
        Some("fe80::2")
    );
    assert_eq!(ipv6_topology.prefixes.len(), 1);
    assert_eq!(ipv6_topology.prefixes[0].prefix, "2001:db8::/32");
    assert_eq!(
        ipv6_topology.prefixes[0].address_family.as_deref(),
        Some("ipv6-unicast")
    );
    assert_ne!(
        ipv4_topology.vertices[0].id, ipv6_topology.vertices[0].id,
        "numeric topology identity must participate in scoped vertex identity"
    );

    let mut unknown_mt: serde_json::Value = serde_json::from_str(&input).unwrap();
    unknown_mt["areas"][0]["levels"][0]["lsps"][0]
        .as_object_mut()
        .unwrap()
        .remove("mt");
    let unknown =
        parse_frr_isis_lsdb(&context(FRR_ISIS_LSDB_COMMAND), &unknown_mt.to_string()).unwrap();
    let mt_relationship = &unknown.entries[0].advertised_relationships[1];
    assert_eq!(mt_relationship.topology_id, None);
    assert_eq!(mt_relationship.topology_id_numeric, None);
    assert_eq!(
        mt_relationship.topology_membership,
        Some(bonsai::igp::TopologyMembershipState::Unknown)
    );
    assert_eq!(
        mt_relationship
            .extensions
            .get("topologyDisplay")
            .and_then(serde_json::Value::as_str),
        Some("ipv6-unicast"),
        "vendor topology labels remain display evidence, not authoritative identity"
    );
}

fn empty_neighbor_input() -> String {
    serde_json::json!({
        "default": {"vrfName": "default", "neighbors": {}}
    })
    .to_string()
}

fn with_lsdb_coverage(
    normalization: &mut IgpCaptureNormalization,
    coverage: ScopedPopulationCoverage,
) {
    let summary = normalization
        .families
        .iter_mut()
        .find(|family| family.family == "ospf_lsdb")
        .expect("ospf lsdb summary");
    summary.population_coverage = coverage;
}

#[tokio::test(flavor = "multi_thread")]
async fn complete_retained_population_is_not_replaced_by_partial_normalization() {
    let dir = tempfile::tempdir().unwrap();
    let graph_path = dir.path().join("graph").to_string_lossy().into_owned();
    let store = GraphStore::open(&graph_path, 256 * 1024 * 1024).unwrap();
    let complete = normalization_with_families(
        Some(&populated_neighbor_input()),
        Some(&populated_lsdb_input()),
    );
    persist_observation(&store, &observation(1_000_000, &complete))
        .await
        .unwrap();

    let mut partial = normalization_with_families(
        Some(&populated_neighbor_input()),
        Some(&populated_lsdb_input()),
    );
    with_lsdb_coverage(&mut partial, ScopedPopulationCoverage::Partial);
    persist_observation(&store, &observation(2_000_000, &partial))
        .await
        .unwrap();

    let target = test_target();
    let identity = IgpEvidenceIdentity::query(&target, IGP_FRR_ACQUISITION_PROFILE);
    let retained = read_observation(&store, &identity).await.unwrap();
    let lsdb = retained.families.get("ospf_lsdb").unwrap();
    assert_eq!(
        lsdb.summary.population_coverage,
        ScopedPopulationCoverage::Partial,
        "latest attempt must remain partial"
    );
    assert_eq!(
        lsdb.retained_summary.as_ref().unwrap().population_coverage,
        ScopedPopulationCoverage::Complete,
        "retained evidence must keep its original complete coverage"
    );
    assert_eq!(lsdb.link_state_entries.len(), 1);
    assert_eq!(lsdb.latest_partial_link_state_entries.len(), 1);
    assert_eq!(
        lsdb.retained.as_ref().unwrap().evidence_state,
        "stale_last_usable"
    );
    assert_ne!(
        lsdb.retained.as_ref().unwrap().capture_id,
        lsdb.latest_attempt.capture_id.as_deref().unwrap(),
        "failed/partial latest capture must not rewrite retained capture identity"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn first_partial_population_is_explicitly_partial_current() {
    let dir = tempfile::tempdir().unwrap();
    let graph_path = dir.path().join("graph").to_string_lossy().into_owned();
    let store = GraphStore::open(&graph_path, 256 * 1024 * 1024).unwrap();
    let mut partial = normalization_with_families(
        Some(&populated_neighbor_input()),
        Some(&populated_lsdb_input()),
    );
    with_lsdb_coverage(&mut partial, ScopedPopulationCoverage::Partial);
    persist_observation(&store, &observation(1_000_000, &partial))
        .await
        .unwrap();
    let target = test_target();
    let identity = IgpEvidenceIdentity::query(&target, IGP_FRR_ACQUISITION_PROFILE);
    let retained = read_observation(&store, &identity).await.unwrap();
    let lsdb = retained.families.get("ospf_lsdb").unwrap();
    assert_eq!(lsdb.link_state_entries.len(), 1);
    assert_eq!(
        lsdb.retained.as_ref().unwrap().evidence_state,
        "partial_current"
    );
    assert_eq!(
        lsdb.retained_summary.as_ref().unwrap().population_coverage,
        ScopedPopulationCoverage::Partial
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn valid_empty_and_inactive_scope_can_replace_nonempty_retained_population() {
    let dir = tempfile::tempdir().unwrap();
    let graph_path = dir.path().join("graph").to_string_lossy().into_owned();
    let store = GraphStore::open(&graph_path, 256 * 1024 * 1024).unwrap();
    let populated = normalization_with_families(
        Some(&populated_neighbor_input()),
        Some(&populated_lsdb_input()),
    );
    persist_observation(&store, &observation(1_000_000, &populated))
        .await
        .unwrap();

    let empty =
        normalization_with_families(Some(&empty_neighbor_input()), Some(&populated_lsdb_input()));
    persist_observation(&store, &observation(2_000_000, &empty))
        .await
        .unwrap();
    let target = test_target();
    let identity = IgpEvidenceIdentity::query(&target, IGP_FRR_ACQUISITION_PROFILE);
    let retained = read_observation(&store, &identity).await.unwrap();
    let neighbors = retained.families.get("ospf_neighbors").unwrap();
    assert!(neighbors.adjacencies.is_empty());
    assert!(
        neighbors
            .retained_summary
            .as_ref()
            .unwrap()
            .positive_empty_population
    );
    assert_eq!(
        neighbors.retained.as_ref().unwrap().evidence_state,
        "current"
    );

    let mut inactive =
        normalization_with_families(Some(&empty_neighbor_input()), Some(&populated_lsdb_input()));
    let summary = inactive
        .families
        .iter_mut()
        .find(|family| family.family == "ospf_neighbors")
        .unwrap();
    summary.scope_absent_or_inactive = true;
    summary.positive_empty_population = false;
    summary.population_coverage = ScopedPopulationCoverage::Unknown;
    summary.declared_scope = bonsai::semantic_evidence::AcquisitionScopeContract::Unknown;
    persist_observation(&store, &observation(3_000_000, &inactive))
        .await
        .unwrap();
    let retained = read_observation(&store, &identity).await.unwrap();
    let neighbors = retained.families.get("ospf_neighbors").unwrap();
    assert!(neighbors.adjacencies.is_empty());
    assert!(
        neighbors
            .retained_summary
            .as_ref()
            .unwrap()
            .scope_absent_or_inactive
    );
    assert_eq!(
        neighbors.retained.as_ref().unwrap().evidence_state,
        "current"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn consecutive_failures_preserve_successful_evidence_timing_and_identity() {
    let dir = tempfile::tempdir().unwrap();
    let graph_path = dir.path().join("graph").to_string_lossy().into_owned();
    let store = GraphStore::open(&graph_path, 256 * 1024 * 1024).unwrap();
    let complete = normalization_with_families(
        Some(&populated_neighbor_input()),
        Some(&populated_lsdb_input()),
    );
    persist_observation(&store, &observation(1_000_000, &complete))
        .await
        .unwrap();
    let target = test_target();
    let identity = IgpEvidenceIdentity::query(&target, IGP_FRR_ACQUISITION_PROFILE);
    let before_failure = read_observation(&store, &identity).await.unwrap();
    let original_lsdb_observed_at = before_failure
        .families
        .get("ospf_lsdb")
        .unwrap()
        .retained
        .as_ref()
        .unwrap()
        .observed_at
        .clone();
    record_acquisition_failure(
        &store,
        &target,
        3_000_000,
        "transport_failure",
        "first synthetic failure",
    )
    .await
    .unwrap();
    record_acquisition_failure(
        &store,
        &target,
        4_000_000,
        "transport_failure",
        "second synthetic failure",
    )
    .await
    .unwrap();
    let retained = read_observation(&store, &identity).await.unwrap();
    assert_eq!(retained.acquisition_started_at_ns, Some(1_000_000));
    assert_eq!(retained.acquisition_completed_at_ns, Some(1_001_000));
    assert_eq!(retained.batch_identity, "batch-1000000");
    let attempt = retained.latest_attempt.as_ref().unwrap();
    assert_eq!(attempt.outcome, "failed");
    assert_eq!(attempt.started_at_ns, Some(4_000_000));
    assert_eq!(
        attempt.completed_at_ns, None,
        "a transport failure must not fabricate acquisition completion"
    );
    assert!(
        attempt
            .failure_detail
            .as_deref()
            .unwrap()
            .contains("second")
    );
    let lsdb = retained.families.get("ospf_lsdb").unwrap();
    assert_eq!(lsdb.link_state_entries.len(), 1);
    assert_eq!(lsdb.retained_summary.as_ref().unwrap().outcome, "complete");
    assert_eq!(
        lsdb.retained.as_ref().unwrap().observed_at,
        original_lsdb_observed_at,
        "consecutive failures must preserve the original retained evidence observation identity"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn first_failed_acquisition_is_attempt_only_not_positive_empty_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let graph_path = dir.path().join("graph").to_string_lossy().into_owned();
    let store = GraphStore::open(&graph_path, 256 * 1024 * 1024).unwrap();
    let target = test_target();
    record_acquisition_failure(
        &store,
        &target,
        5_000_000,
        "transport_failure",
        "initial synthetic failure",
    )
    .await
    .unwrap();
    let identity = IgpEvidenceIdentity::query(&target, IGP_FRR_ACQUISITION_PROFILE);
    let retained = read_observation(&store, &identity).await.unwrap();
    assert!(retained.families.is_empty());
    assert_eq!(retained.acquisition_started_at_ns, None);
    assert_eq!(retained.acquisition_completed_at_ns, None);
    let attempt = retained.latest_attempt.as_ref().unwrap();
    assert_eq!(attempt.outcome, "failed");
    assert_eq!(attempt.started_at_ns, Some(5_000_000));
    assert_eq!(attempt.completed_at_ns, None);
}

// ---- Authorized HTTP query boundary ----

async fn http_harness_at(
    dir: &tempfile::TempDir,
) -> (
    Arc<GraphStore>,
    Arc<bonsai::registry::ApiRegistry>,
    axum::Router,
) {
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
    store
        .auth_store
        .upsert_user(&bonsai::auth_store::AuthUser {
            username: "bn027-operator".into(),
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
    let router = bonsai::http_server::router_from_state(state);
    (store, registry, router)
}

async fn http_harness() -> (
    tempfile::TempDir,
    Arc<GraphStore>,
    Arc<bonsai::registry::ApiRegistry>,
    axum::Router,
) {
    let dir = tempfile::tempdir().unwrap();
    let (store, registry, router) = http_harness_at(&dir).await;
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
        .uri("/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv2&network_instance=default&area=0.0.0.0&include_topology=true&analysis_mode=synthetic_control&as_of_ns=1001000")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let response = tower::ServiceExt::oneshot(router.clone(), request)
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["authoritative_projection"], "none");
    assert_eq!(body["adjacency_count"], 1);
    assert!(body["link_state_entry_count"].as_u64().unwrap() >= 1);
    let topology = &body["logical_topology"];
    assert_eq!(topology["analysis_mode"], "synthetic_control");
    assert_eq!(topology["analysis_time_ns"], 1001000);
    assert_eq!(topology["population_coverage"], "complete");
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
    let current_request = axum::http::Request::builder()
        .method("GET")
        .uri("/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv2&network_instance=default&area=0.0.0.0&include_topology=true")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let current_response = tower::ServiceExt::oneshot(router.clone(), current_request)
        .await
        .unwrap();
    assert_eq!(current_response.status(), axum::http::StatusCode::OK);
    let current_bytes = axum::body::to_bytes(current_response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let current_body: serde_json::Value = serde_json::from_slice(&current_bytes).unwrap();
    assert_eq!(
        current_body["analysis_time"]["latest_acquisition_freshness"],
        "stale"
    );
    assert_ne!(
        current_body["logical_topology"]["construction_eligibility"],
        "logical_topology_derived_from_compatible_lsdb_evidence",
        "stale synthetic evidence must not establish a definitive current topology"
    );

    // OSPFv3 follows the same persisted-family and authorized-query path. Its
    // topology remains explicitly provisional because the pinned FRR output
    // does not expose the protocol instance ID, but interface IDs are typed.
    let ospfv3 = normalization_with_ospfv3();
    persist_observation(&store, &observation(3_000_000, &ospfv3))
        .await
        .unwrap();
    let ospfv3_response = tower::ServiceExt::oneshot(
        router.clone(),
        axum::http::Request::builder()
            .method("GET")
            .uri("/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv3&network_instance=default&area=0.0.0.0&include_topology=true&analysis_mode=synthetic_control&as_of_ns=3001000")
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(ospfv3_response.status(), axum::http::StatusCode::OK);
    let ospfv3_bytes = axum::body::to_bytes(ospfv3_response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let ospfv3_body: serde_json::Value = serde_json::from_slice(&ospfv3_bytes).unwrap();
    assert_eq!(ospfv3_body["adjacency_count"], 1);
    assert!(
        ospfv3_body["families"]
            .as_array()
            .unwrap()
            .iter()
            .any(|family| family["family"] == "ospfv3_lsdb")
    );
    let ospfv3_topology = &ospfv3_body["logical_topology"];
    assert_eq!(
        ospfv3_topology["construction_eligibility"],
        "provisional_incomplete_or_unresolved_identity"
    );
    assert!(
        ospfv3_topology["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|edge| edge["relationship_type"] == "point_to_point"
                && edge["local_interface_id"] == "5"
                && edge["remote_interface_id"] == "6"),
        "OSPFv3 topology missing interface-ID-aware edge: {ospfv3_topology}"
    );

    // No raw command output or secrets are exposed. Fixed command identity is
    // metadata; retained output text and credential material are not.
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(!text.contains("password"));
    assert!(!text.contains("nbrState"));
}

#[tokio::test(flavor = "multi_thread")]
async fn ospfv3_independent_family_lifecycle_survives_graphstore_restart_and_query() {
    let dir = tempfile::tempdir().unwrap();
    {
        let (store, registry, _router) = http_harness_at(&dir).await;
        register_target(&registry, "192.0.2.11");
        let complete = normalization_with_ospfv3();
        persist_observation(&store, &observation(1_000_000, &complete))
            .await
            .unwrap();

        // A newer acquisition refreshes the neighbor family while the LSDB
        // command fails. Failure is not empty coverage and must not erase or
        // refresh the last-good OSPFv3 LSDB family.
        let mut neighbor_refresh = normalization_with_ospfv3();
        for summary in &mut neighbor_refresh.families {
            if summary.family == "ospfv3_lsdb" {
                summary.outcome = "failed".into();
                summary.entries = 0;
                summary.positive_empty_population = false;
                summary.population_coverage = ScopedPopulationCoverage::Unknown;
                summary.diagnostics = vec!["synthetic lsdb transport failure".into()];
            }
        }
        neighbor_refresh.link_state_entries.clear();
        persist_observation(&store, &observation(2_000_000, &neighbor_refresh))
            .await
            .unwrap();
        let target = test_target();
        let identity = IgpEvidenceIdentity::query(&target, IGP_FRR_ACQUISITION_PROFILE);
        let retained = read_observation(&store, &identity).await.unwrap();
        let lsdb = retained.families.get("ospfv3_lsdb").unwrap();
        assert_eq!(lsdb.summary.outcome, "failed");
        assert_eq!(lsdb.retained_summary.as_ref().unwrap().outcome, "complete");
        assert_eq!(lsdb.link_state_entries.len(), 1);
        assert_eq!(
            lsdb.retained.as_ref().unwrap().evidence_state,
            "stale_last_usable"
        );
    }

    // Reopen the same GraphStore and execute the authorized query path against
    // retained evidence. This is the same persistence machinery as OSPFv2;
    // OSPFv3 does not have a separate persistence or authorization vertical.
    let (store, registry, router) = http_harness_at(&dir).await;
    if registry
        .list_all_targets()
        .map(|targets| {
            !targets
                .iter()
                .any(|target| target.primary_ip() == "192.0.2.11")
        })
        .unwrap_or(true)
    {
        register_target(&registry, "192.0.2.11");
    }
    let token = bonsai::http_server::mint_jwt("bn027-viewer", "viewer", &store)
        .await
        .unwrap();
    let response = tower::ServiceExt::oneshot(
        router,
        axum::http::Request::builder()
            .method("GET")
            .uri("/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv3&network_instance=default&area=0.0.0.0&include_topology=true&analysis_mode=synthetic_control&as_of_ns=1001000")
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["adjacency_count"], 1);
    let lsdb_family = body["families"]
        .as_array()
        .unwrap()
        .iter()
        .find(|family| family["family"] == "ospfv3_lsdb")
        .expect("ospfv3_lsdb family");
    assert_eq!(lsdb_family["latest_summary"]["outcome"], "failed");
    assert_eq!(lsdb_family["retained_summary"]["outcome"], "complete");
    let topology = &body["logical_topology"];
    assert_eq!(
        topology["construction_eligibility"],
        "provisional_incomplete_or_unresolved_identity"
    );
    assert!(
        topology["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| warning
                .as_str()
                .unwrap_or_default()
                .contains("OSPFv3 Instance ID is unavailable")),
        "missing explicit OSPFv3 instance restriction: {topology}"
    );
    assert!(
        topology["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|edge| edge["relationship_type"] == "point_to_point"
                && edge["local_interface_id"] == "5"
                && edge["remote_interface_id"] == "6"),
        "restart query lost interface-ID-aware OSPFv3 edge: {topology}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn authorized_query_exposes_typed_isis_te_and_sr_evidence_in_entries_and_topology() {
    let (_dir, store, registry, router) = http_harness().await;
    register_target(&registry, "192.0.2.11");
    let normalization = normalization_with_isis_te_sr();
    persist_observation(&store, &observation(1_000_000, &normalization))
        .await
        .unwrap();
    let token = bonsai::http_server::mint_jwt("bn027-viewer", "viewer", &store)
        .await
        .unwrap();
    let response = tower::ServiceExt::oneshot(
        router.clone(),
        axum::http::Request::builder()
            .method("GET")
            .uri("/api/devices/192.0.2.11/igp-evidence/frr?protocol=isis&level=2&include_topology=true&analysis_mode=synthetic_control&as_of_ns=1001000")
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let entry = &body["link_state_entries"][0];
    assert_eq!(
        entry["segment_routing"]["srgb"]["base"], 16000,
        "authorized query lost node SRGB evidence: {body}"
    );
    assert_eq!(
        entry["advertised_relationships"][0]["traffic_engineering"]["metric"], 20,
        "authorized query lost directed TE metric evidence: {body}"
    );
    assert_eq!(
        entry["advertised_relationships"][0]["traffic_engineering"]["unreserved_bandwidth_priority_population_complete"],
        true
    );
    assert_eq!(
        entry["advertised_relationships"][0]["segment_routing"]["adjacency_sids"][0]["sid_semantics"],
        "mpls_label"
    );
    assert_eq!(
        entry["reachability_prefixes"][0]["segment_routing"]["prefix_sids"][0]["sid_semantics"],
        "index_resolution_scope_unestablished"
    );
    let topology = &body["logical_topology"];
    assert!(
        topology["vertices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|vertex| vertex["segment_routing"]["srgb"]["end_inclusive"] == 16999),
        "logical topology did not preserve node SR evidence: {topology}"
    );
    assert!(
        topology["edges"].as_array().unwrap().iter().any(
            |edge| edge["traffic_engineering"]["maximum_bandwidth_bytes_per_second"] == 125000000.0
                && edge["segment_routing"]["adjacency_sids"][0]["sid"] == 24001
        ),
        "logical topology did not preserve directed TE/Adj-SID evidence: {topology}"
    );
    assert!(
        topology["prefixes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|prefix| prefix["segment_routing"]["prefix_sids"][0]["value"] == 2),
        "logical topology did not preserve Prefix-SID evidence: {topology}"
    );

    let edge = topology["edges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|edge| edge["relationship_type"] == "extended_is_reachability")
        .expect("synthetic IS-IS topology has an extended-reachability logical edge");
    let source = edge["source_vertex_id"].as_str().unwrap();
    let target = edge["target_vertex_id"].as_str().unwrap();
    let derived_uri = format!(
        "/api/devices/192.0.2.11/igp-evidence/frr?protocol=isis&level=2&include_topology=true&analysis_mode=synthetic_control&as_of_ns=1001000&include_sr_label_resolution=true&cspf_source_vertex_id={source}&cspf_destination_vertex_id={target}&cspf_metric_selection=igp_metric&cspf_unknown_evidence_policy=exclude_edge"
    );
    let response = tower::ServiceExt::oneshot(
        router.clone(),
        axum::http::Request::builder()
            .method("GET")
            .uri(derived_uri)
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let cspf = &body["logical_cspf"];
    assert_eq!(
        cspf["evidence_boundary"],
        "logical_cspf_from_advertised_topology_and_te_evidence_not_installed_routing_not_forwarding"
    );
    assert_eq!(cspf["source_vertex_id"], source);
    assert_eq!(cspf["destination_vertex_id"], target);
    assert_eq!(cspf["edges_in_topology"], 1);
    assert_eq!(
        cspf["logical_spf"]["paths"][0]["cost"], 10,
        "CSPF did not derive the single advertised IGP-metric logical path: {body}"
    );
    assert!(
        cspf["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|warning| !warning.as_str().unwrap_or_default().contains("installed")),
        "CSPF response language must not imply installed state: {cspf}"
    );

    let resolution = &body["sr_label_resolution"];
    assert_eq!(
        resolution["evidence_boundary"],
        "expected_sr_labels_from_igp_advertised_sid_and_srgb_evidence_not_configured_accepted_lfib_or_forwarding"
    );
    assert_eq!(resolution["prefix_sid_advertisements"], 1);
    assert_eq!(resolution["expected_index_labels_resolved"], 0);
    assert_eq!(resolution["conditional_expected_labels"], 1);
    assert_eq!(
        resolution["resolutions"][0]["resolution_status"],
        "conditional_expected_label_from_retained_srgb"
    );
    assert_eq!(
        resolution["resolutions"][0]["conditional_expected_label"], 16002,
        "the pinned FRR renderer retains one valid SRGB but does not prove that no prior malformed/unsupported range was skipped"
    );
    assert!(resolution["resolutions"][0].get("expected_label").is_none());
    assert_eq!(resolution["resolutions"][0]["srgb_base"], 16000);
    let sr_evidence_refs = resolution["resolutions"][0]["evidence_refs"]
        .as_array()
        .unwrap();
    assert_eq!(
        sr_evidence_refs.len(),
        1,
        "the synthetic prefix and node-SR evidence originate in one shared IS-IS LSP and must deduplicate to exactly that shared evidence identity: {resolution}"
    );
    assert!(
        sr_evidence_refs[0]
            .as_str()
            .unwrap_or_default()
            .starts_with("lsdb-advertisement-"),
        "shared SR evidence reference must retain stable typed LSDB provenance: {resolution}"
    );
    assert_eq!(
        resolution["resolutions"][0]["evidence_refs_omitted"], 0,
        "the repeated shared-LSP reference is deduplicated rather than counted as omitted: {resolution}"
    );
}

async fn assert_cspf_selection_rejected(
    router: axum::Router,
    token: &str,
    query: &str,
    expected_code: &str,
) {
    let response = tower::ServiceExt::oneshot(
        router,
        axum::http::Request::builder()
            .method("GET")
            .uri(format!(
                "/api/devices/192.0.2.11/igp-evidence/frr?analysis_mode=synthetic_control&{query}"
            ))
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        response.status(),
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], expected_code, "{body}");
    assert_eq!(body["reason_code"], expected_code, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn cspf_and_sr_label_resolution_selection_validation_is_fail_closed() {
    let (_dir, store, registry, router) = http_harness().await;
    register_target(&registry, "192.0.2.11");
    let normalization = normalization_with_isis_te_sr();
    persist_observation(&store, &observation(1_000_000, &normalization))
        .await
        .unwrap();
    let token = bonsai::http_server::mint_jwt("bn027-viewer", "viewer", &store)
        .await
        .unwrap();

    for (query, expected_code) in [
        (
            "include_topology=true&cspf_source_vertex_id=source-only",
            "incomplete_cspf_selection",
        ),
        (
            "include_topology=true&cspf_source_vertex_id=a&cspf_destination_vertex_id=d&cspf_metric_selection=igp_metric&cspf_unknown_evidence_policy=exclude_edge&cspf_minimum_unreserved_bandwidth_bytes_per_second=1",
            "invalid_cspf_constraint_selection",
        ),
        (
            "include_topology=true&cspf_source_vertex_id=a&cspf_destination_vertex_id=d&cspf_metric_selection=igp_metric&cspf_unknown_evidence_policy=exclude_edge&cspf_require_all_affinity_bits=2048",
            "invalid_cspf_constraint_selection",
        ),
        (
            "include_topology=true&cspf_source_vertex_id=a&cspf_destination_vertex_id=d&cspf_metric_selection=igp_metric&cspf_unknown_evidence_policy=exclude_edge&cspf_require_all_affinity_bits=x",
            "invalid_cspf_constraint_selection",
        ),
        (
            "include_topology=true&cspf_source_vertex_id=a&cspf_destination_vertex_id=d&cspf_metric_selection=igp_metric&cspf_unknown_evidence_policy=exclude_edge&cspf_maximum_average_delay_microseconds=50",
            "invalid_cspf_constraint_selection",
        ),
        (
            "include_sr_label_resolution=true",
            "incomplete_sr_label_resolution_selection",
        ),
    ] {
        assert_cspf_selection_rejected(router.clone(), &token, query, expected_code).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn fresh_adjacency_does_not_refresh_stale_retained_lsdb_topology_eligibility() {
    let (_dir, store, registry, router) = http_harness().await;
    register_target(&registry, "192.0.2.11");
    let now = bonsai::graph::common::now_ns();
    let old_lsdb_started = now - 400 * 1_000_000_000;
    let complete = normalization_with_families(
        Some(&populated_neighbor_input()),
        Some(&populated_lsdb_input()),
    );
    persist_observation(&store, &observation(old_lsdb_started, &complete))
        .await
        .unwrap();

    // A newer batch refreshes only adjacency evidence; the failed LSDB attempt
    // must not rewrite the older retained LSDB family or its capture timing.
    let latest_started = now - 10 * 1_000_000_000;
    let adjacency_refresh = normalization_with_families(Some(&populated_neighbor_input()), None);
    persist_observation(&store, &observation(latest_started, &adjacency_refresh))
        .await
        .unwrap();

    let token = bonsai::http_server::mint_jwt("bn027-viewer", "viewer", &store)
        .await
        .unwrap();
    let response = tower::ServiceExt::oneshot(
        router.clone(),
        axum::http::Request::builder()
            .method("GET")
            .uri("/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv2&network_instance=default&area=0.0.0.0&include_topology=true")
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let lsdb_family = body["families"]
        .as_array()
        .unwrap()
        .iter()
        .find(|family| family["family"] == "ospf_lsdb")
        .expect("ospf_lsdb family");
    assert_eq!(lsdb_family["latest_summary"]["outcome"], "failed");
    assert_eq!(lsdb_family["retained_summary"]["outcome"], "complete");
    assert_eq!(
        body["logical_topology"]["observation_freshness"], "stale",
        "fresh adjacency evidence must not refresh the retained LSDB family: {body}"
    );
    assert_eq!(
        body["logical_topology"]["construction_eligibility"],
        "provisional_current_operational_evidence_stale_or_unknown"
    );

    // Independent historical analysis uses the requested retained-evidence
    // time explicitly rather than pretending the stale LSDB is operationally
    // current.
    let historical_time = old_lsdb_started + 1_000;
    let historical_response = tower::ServiceExt::oneshot(
        router,
        axum::http::Request::builder()
            .method("GET")
            .uri(format!(
                "/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv2&network_instance=default&area=0.0.0.0&include_topology=true&analysis_mode=historical_retained&as_of_ns={historical_time}"
            ))
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(historical_response.status(), axum::http::StatusCode::OK);
    let bytes = axum::body::to_bytes(historical_response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let historical: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        historical["logical_topology"]["analysis_mode"],
        "historical_retained"
    );
    assert_eq!(
        historical["logical_topology"]["analysis_time_ns"],
        historical_time
    );
    assert_eq!(
        historical["logical_topology"]["construction_eligibility"],
        "logical_topology_derived_from_compatible_lsdb_evidence"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn mixed_retained_lsdb_provenance_restricts_topology_qualification() {
    let (_dir, store, registry, router) = http_harness().await;
    register_target(&registry, "192.0.2.11");
    let two_router_lsdb = serde_json::json!({
        "default": {
            "vrfName": "default",
            "routerLinkStates": {"areas": {"0.0.0.0": [
                {"lsId":"192.0.2.1","advertisedRouter":"192.0.2.1","lsaAge":10,"sequenceNumber":"80000001","checksum":"aaaa","routerLinks":{"a":[{"linkType":"Point-to-Point","neighborRouterId":"192.0.2.2","routerInterfaceAddress":"10.0.0.1","tos0Metric":10}]}},
                {"lsId":"192.0.2.2","advertisedRouter":"192.0.2.2","lsaAge":10,"sequenceNumber":"80000001","checksum":"bbbb","routerLinks":{"a":[{"linkType":"Point-to-Point","neighborRouterId":"192.0.2.1","routerInterfaceAddress":"10.0.0.2","tos0Metric":10}]}}
            ]}}
        }
    })
    .to_string();
    let mut mixed =
        normalization_with_families(Some(&populated_neighbor_input()), Some(&two_router_lsdb));
    assert_eq!(mixed.link_state_entries.len(), 2);
    let legacy_provenance = std::sync::Arc::make_mut(&mut mixed.link_state_entries[1].provenance);
    legacy_provenance.source_provenance = "experimental_shadow_acquisition".into();
    legacy_provenance.parser_revision = "2026-11-28.review-corrected-v2".into();
    persist_observation(&store, &observation(1_000_000, &mixed))
        .await
        .unwrap();

    let token = bonsai::http_server::mint_jwt("bn027-viewer", "viewer", &store)
        .await
        .unwrap();
    let response = tower::ServiceExt::oneshot(
        router,
        axum::http::Request::builder()
            .method("GET")
            .uri("/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv2&network_instance=default&area=0.0.0.0&include_topology=true&analysis_mode=synthetic_control&as_of_ns=1001000")
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        body["logical_topology"]["source_qualification"],
        "mixed_retained_family_provenance"
    );
    assert_eq!(
        body["logical_topology"]["legacy_parser_revision_entries"],
        1
    );
    assert_eq!(
        body["logical_topology"]["construction_eligibility"],
        "provisional_incomplete_or_unresolved_identity"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn scoped_authorization_and_selector_validation_are_enforced() {
    let (_dir, store, registry, router) = http_harness().await;
    register_target(&registry, "192.0.2.11");
    let complete = normalization_with_families(
        Some(&populated_neighbor_input()),
        Some(&populated_lsdb_input()),
    );
    persist_observation(&store, &observation(1_000_000, &complete))
        .await
        .unwrap();

    let canonical = "containerlab:clab-bonsai-bn027-frr1";
    let (_id, key) = store
        .auth_store
        .create_api_key(
            "bn027-scoped",
            &format!("routing:read:speaker={canonical}"),
            0,
        )
        .unwrap();
    let response = tower::ServiceExt::oneshot(
        router.clone(),
        axum::http::Request::builder()
            .method("GET")
            .uri("/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv2")
            .header("authorization", format!("Bearer {key}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);

    let (_id, wrong_key) = store
        .auth_store
        .create_api_key(
            "bn027-wrong-device",
            "routing:read:speaker=containerlab:clab-bonsai-bn027-other",
            0,
        )
        .unwrap();
    let response = tower::ServiceExt::oneshot(
        router.clone(),
        axum::http::Request::builder()
            .method("GET")
            .uri("/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv2")
            .header("authorization", format!("Bearer {wrong_key}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);

    let token = bonsai::http_server::mint_jwt("bn027-viewer", "viewer", &store)
        .await
        .unwrap();
    for uri in [
        "/api/devices/192.0.2.11/igp-evidence/frr?protocol=rip",
        "/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv2&level=2",
        "/api/devices/192.0.2.11/igp-evidence/frr?protocol=isis&area=0.0.0.0",
        "/api/devices/192.0.2.11/igp-evidence/frr?protocol=isis&level=3",
        "/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv2&topology_id=red",
        "/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv2&topology_id=4096",
        "/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv2&topology_id=0",
        "/api/devices/192.0.2.11/igp-evidence/frr?network_instance=",
        "/api/devices/192.0.2.11/igp-evidence/frr?as_of_ns=-1",
        "/api/devices/192.0.2.11/igp-evidence/frr?analysis_mode=guess",
        "/api/devices/192.0.2.11/igp-evidence/frr?analysis_mode=current_operational&as_of_ns=1000",
        "/api/devices/192.0.2.11/igp-evidence/frr?analysis_mode=historical_retained",
    ] {
        let response = tower::ServiceExt::oneshot(
            router.clone(),
            axum::http::Request::builder()
                .method("GET")
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "{uri}"
        );
    }

    let future = bonsai::graph::common::now_ns() + 60 * 1_000_000_000;
    let future_response = tower::ServiceExt::oneshot(
        router.clone(),
        axum::http::Request::builder()
            .method("GET")
            .uri(format!(
                "/api/devices/192.0.2.11/igp-evidence/frr?analysis_mode=historical_retained&as_of_ns={future}"
            ))
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        future_response.status(),
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );

    // Tenant/RD ownership remains audit-only in the established BN-005 policy.
    // The response must expose that mode rather than claiming strict isolation.
    let (_id, tenant_key) = store
        .auth_store
        .create_api_key("bn027-tenant", "routing:read:tenant_id=acme", 0)
        .unwrap();
    let response = tower::ServiceExt::oneshot(
        router.clone(),
        axum::http::Request::builder()
            .method("GET")
            .uri("/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv2")
            .header("authorization", format!("Bearer {tenant_key}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        response.headers().get("x-bonsai-ownership-mode").unwrap(),
        "audit-only"
    );
    assert_eq!(response.status(), axum::http::StatusCode::OK);

    // Authorization is canonical-device scoped, while the inventory selector is
    // the management address. A canonical external id is not silently accepted
    // as a management-address selector.
    let response = tower::ServiceExt::oneshot(
        router.clone(),
        axum::http::Request::builder()
            .method("GET")
            .uri(format!(
                "/api/devices/{canonical}/igp-evidence/frr?protocol=ospfv2"
            ))
            .header("authorization", format!("Bearer {key}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn readonly_viewer_is_denied_collection() {
    let (_dir, store, registry, router) = http_harness().await;
    register_target(&registry, "192.0.2.11");
    let token = bonsai::http_server::mint_jwt("bn027-viewer", "viewer", &store)
        .await
        .unwrap();
    let response = tower::ServiceExt::oneshot(
        router,
        axum::http::Request::builder()
            .method("POST")
            .uri("/api/devices/192.0.2.11/igp-evidence/frr/collect")
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread")]
async fn operator_role_passes_collection_admission_before_environment_dependencies() {
    let (_dir, store, registry, router) = http_harness().await;
    register_target(&registry, "192.0.2.11");
    let token = bonsai::http_server::mint_jwt("bn027-operator", "operator", &store)
        .await
        .unwrap();
    let response = tower::ServiceExt::oneshot(
        router,
        axum::http::Request::builder()
            .method("POST")
            .uri("/api/devices/192.0.2.11/igp-evidence/frr/collect")
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_ne!(
        response.status(),
        axum::http::StatusCode::FORBIDDEN,
        "operator must pass role admission; missing lab dependencies may fail later explicitly"
    );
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

#[tokio::test(flavor = "multi_thread")]
async fn management_address_reassignment_preserves_canonical_evidence_boundary() {
    let (_dir, store, registry, router) = http_harness().await;
    register_target(&registry, "192.0.2.11");
    let complete = normalization_with_families(
        Some(&populated_neighbor_input()),
        Some(&populated_lsdb_input()),
    );
    persist_observation(&store, &observation(1_000_000, &complete))
        .await
        .unwrap();
    let mut moved = test_target();
    moved.address = "192.0.2.12".into();
    assert!(registry.remove_device("192.0.2.11").unwrap().is_some());
    registry
        .add_device_with_audit(moved, "bn027-test", "test_reassign_management_address")
        .expect("reassign inventory management address");

    let token = bonsai::http_server::mint_jwt("bn027-viewer", "viewer", &store)
        .await
        .unwrap();
    for (address, expected) in [
        ("192.0.2.11", axum::http::StatusCode::NOT_FOUND),
        ("192.0.2.12", axum::http::StatusCode::OK),
    ] {
        let response = tower::ServiceExt::oneshot(
            router.clone(),
            axum::http::Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/devices/{address}/igp-evidence/frr?protocol=ospfv2&analysis_mode=synthetic_control&as_of_ns=1001000"
                ))
                .header("authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), expected, "{address}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn authorized_spf_query_uses_scoped_logical_topology_evidence() {
    let (_dir, store, registry, router) = http_harness().await;
    register_target(&registry, "192.0.2.11");
    let complete = normalization_with_families(
        Some(&populated_neighbor_input()),
        Some(&populated_lsdb_input()),
    );
    persist_observation(&store, &observation(1_000_000, &complete))
        .await
        .unwrap();
    let token = bonsai::http_server::mint_jwt("bn027-viewer", "viewer", &store)
        .await
        .unwrap();
    let topology_request = axum::http::Request::builder()
        .method("GET")
        .uri("/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv2&network_instance=default&area=0.0.0.0&include_topology=true&analysis_mode=synthetic_control&as_of_ns=1001000")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let topology_response = tower::ServiceExt::oneshot(router.clone(), topology_request)
        .await
        .unwrap();
    assert_eq!(topology_response.status(), axum::http::StatusCode::OK);
    let bytes = axum::body::to_bytes(topology_response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let vertices = body["logical_topology"]["vertices"].as_array().unwrap();
    let vertex_id = |identity: &str| {
        vertices
            .iter()
            .find(|vertex| vertex["identity"] == identity)
            .unwrap_or_else(|| panic!("missing vertex {identity}: {vertices:?}"))["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let source = vertex_id("192.0.2.1");
    let destination = vertex_id("192.0.2.2");

    let spf_uri = format!(
        "/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv2&network_instance=default&area=0.0.0.0&include_topology=true&analysis_mode=synthetic_control&as_of_ns=1001000&spf_source_vertex_id={source}&spf_destination_vertex_id={destination}"
    );
    let spf_request = axum::http::Request::builder()
        .method("GET")
        .uri(spf_uri)
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let spf_response = tower::ServiceExt::oneshot(router.clone(), spf_request)
        .await
        .unwrap();
    assert_eq!(spf_response.status(), axum::http::StatusCode::OK);
    let bytes = axum::body::to_bytes(spf_response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let spf = &body["logical_spf"];
    assert_eq!(
        spf["calculation_status"],
        "equal_cost_logical_paths_derived_enumeration_complete"
    );
    assert_eq!(spf["equal_cost_path_count"], 1);
    assert_eq!(spf["paths"][0]["cost"], 10);
    assert_eq!(spf["paths"][0]["vertices"][0].as_str().unwrap(), source);
    assert_eq!(
        spf["paths"][0]["vertices"][1].as_str().unwrap(),
        destination
    );
    assert!(
        !spf["paths"][0]["evidence_refs"]
            .as_array()
            .unwrap()
            .is_empty(),
        "SPF path must retain supporting advertisement evidence: {spf}"
    );
    assert_eq!(
        spf["evidence_boundary"],
        "logical_spf_from_advertised_topology_not_installed_routing_not_forwarding"
    );

    let incomplete = axum::http::Request::builder()
        .method("GET")
        .uri(format!(
            "/api/devices/192.0.2.11/igp-evidence/frr?protocol=ospfv2&area=0.0.0.0&include_topology=true&spf_source_vertex_id={source}"
        ))
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let incomplete_response = tower::ServiceExt::oneshot(router, incomplete)
        .await
        .unwrap();
    assert_eq!(
        incomplete_response.status(),
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );
}
