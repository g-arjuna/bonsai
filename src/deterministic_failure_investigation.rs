//! OI-6 bounded deterministic network-failure investigation.
//!
//! This module is deliberately not an agent loop and not a causal RCA engine.
//! It joins one persisted OI-4 operational episode to durable interface
//! receipts, retained typed metric intervals, OI-5 temporal reconciliation and
//! independently acquired native route evidence. Every join is exact and every
//! unavailable or time-misaligned evidence class remains explicit.

use anyhow::{Context, Result, anyhow, bail};
use prost::Message as _;
use serde::Deserialize;
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};

use crate::event_time_correlation::{EvidenceKind, OperationalEpisode};
use crate::graph::GraphStore;
use crate::sqlite_store::SqliteStore;
use crate::telemetry::CanonicalOperationalSubject;

pub const OI6_INVESTIGATION_RULE_ID: &str = "oi6_deterministic_failure_investigation";
pub const OI6_INVESTIGATION_SCHEMA: &str = "oi6-deterministic-failure-investigation-v1";
pub const OI6_EVIDENCE_BOUNDARY: &str = "temporal_operational_logical_and_selected_route_evidence_not_root_cause_not_installed_forwarding_not_measured_reachability_not_service_impact";
pub const OI6_CAUSAL_QUALIFICATION: &str =
    "deterministic_temporal_evidence_chain_only_no_root_cause_claimed";
pub const MAX_INTERFACE_REFS: usize = 12;
pub const MAX_METRIC_REFS: usize = 12;
pub const MAX_OI5_ROWS_SCANNED: u32 = 256;
pub const MAX_OUTPUT_ARRAY_ITEMS: usize = 32;
pub const MAX_PERSISTED_INVESTIGATIONS_PER_DEVICE: u32 = 256;

#[derive(Debug, Clone, Deserialize)]
pub struct FailureInvestigationRequest {
    pub episode_id: String,
    pub destination: String,
    #[serde(default = "default_vrf")]
    pub vrf: String,
    pub afi_safi: Option<String>,
}

fn default_vrf() -> String {
    "default".into()
}

pub fn validate_request(request: &FailureInvestigationRequest) -> Result<std::net::IpAddr> {
    fn valid_bounded(value: &str, max: usize) -> bool {
        !value.trim().is_empty()
            && value.len() <= max
            && !value.chars().any(|c| c.is_control() || c == '\0')
    }
    if !valid_bounded(&request.episode_id, 160) {
        bail!("invalid episode_id");
    }
    if !valid_bounded(&request.vrf, 128) {
        bail!("invalid vrf");
    }
    let address_text = request
        .destination
        .split_once('%')
        .map(|(address, _)| address)
        .unwrap_or(request.destination.as_str());
    let destination = address_text
        .parse::<std::net::IpAddr>()
        .map_err(|_| anyhow!("invalid destination address"))?;
    let derived = match destination {
        std::net::IpAddr::V4(_) => "ipv4-unicast",
        std::net::IpAddr::V6(_) => "ipv6-unicast",
    };
    if let Some(afi) = request.afi_safi.as_deref()
        && afi != derived
    {
        bail!("afi_safi does not match destination address family");
    }
    Ok(destination)
}

fn sha256_text(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    hex::encode(hasher.finalize())
}

fn truncate_strings(values: impl IntoIterator<Item = String>, limit: usize) -> Vec<String> {
    values.into_iter().take(limit).collect()
}

#[derive(Debug, Clone)]
pub struct InterfaceProjectionEvidence {
    pub interface_id: String,
    pub found: bool,
    pub oper_status: String,
    pub device_identity: String,
    pub observation_scope: String,
    pub observation_id: String,
    pub typed_metrics_json: String,
    pub authority_epoch: i64,
    pub authority_instance: i64,
    pub collector_session_generation: i64,
    pub execution_generation: i64,
}

pub async fn read_interface_projection(
    store: &GraphStore,
    interface_id: String,
) -> Result<InterfaceProjectionEvidence> {
    let db = store.db();
    tokio::task::spawn_blocking(move || {
        let conn = lbug::Connection::new(&db).context("interface projection connection")?;
        conn.set_query_timeout(5000);
        let mut stmt = conn
            .prepare(
                "MATCH (i:Interface {id: $id}) RETURN i.oper_status, i.device_identity, \
                 i.observation_scope, i.observation_id, i.typed_interface_metrics_json, \
                 i.authority_epoch, i.authority_instance, i.collector_session_generation, \
                 i.execution_generation",
            )
            .context("prepare interface projection query")?;
        let mut rows = conn
            .execute(
                &mut stmt,
                vec![("id", lbug::Value::String(interface_id.clone()))],
            )
            .context("execute interface projection query")?;
        let Some(row) = rows.next() else {
            return Ok(InterfaceProjectionEvidence {
                interface_id,
                found: false,
                oper_status: String::new(),
                device_identity: String::new(),
                observation_scope: String::new(),
                observation_id: String::new(),
                typed_metrics_json: String::new(),
                authority_epoch: 0,
                authority_instance: 0,
                collector_session_generation: 0,
                execution_generation: 0,
            });
        };
        fn s(v: &lbug::Value) -> String {
            match v {
                lbug::Value::String(s) => s.clone(),
                _ => String::new(),
            }
        }
        fn i(v: &lbug::Value) -> i64 {
            match v {
                lbug::Value::Int64(n) => *n,
                lbug::Value::Int32(n) => i64::from(*n),
                _ => 0,
            }
        }
        Ok(InterfaceProjectionEvidence {
            interface_id,
            found: true,
            oper_status: s(&row[0]),
            device_identity: s(&row[1]),
            observation_scope: s(&row[2]),
            observation_id: s(&row[3]),
            typed_metrics_json: s(&row[4]),
            authority_epoch: i(&row[5]),
            authority_instance: i(&row[6]),
            collector_session_generation: i(&row[7]),
            execution_generation: i(&row[8]),
        })
    })
    .await
    .context("interface projection worker panicked")?
}

fn episode_refs(
    episode: &OperationalEpisode,
) -> Vec<&crate::event_time_correlation::EpisodeEvidenceRef> {
    episode
        .opening_evidence
        .iter()
        .chain(episode.supporting_evidence.iter())
        .chain(episode.contradictory_evidence.iter())
        .collect()
}

fn json_text<'a>(value: &'a JsonValue, key: &str) -> &'a str {
    value.get(key).and_then(JsonValue::as_str).unwrap_or("")
}

fn json_u64_value(value: Option<&JsonValue>) -> Option<u64> {
    value.and_then(|value| {
        value
            .as_u64()
            .or_else(|| value.as_str().and_then(|text| text.parse::<u64>().ok()))
    })
}

fn json_u64_key(value: &JsonValue, key: &str) -> u64 {
    json_u64_value(value.get(key)).unwrap_or(0)
}

fn json_nullable_text(value: Option<&JsonValue>) -> String {
    value.cloned().unwrap_or(JsonValue::Null).to_string()
}

fn validate_receipt_proto(
    receipt: &crate::sqlite_store::StoredObservationReceipt,
    evidence_ref: &crate::event_time_correlation::EpisodeEvidenceRef,
) -> std::result::Result<(), String> {
    let wire = crate::api::pb::TelemetryIngestUpdate::decode(receipt.record_proto.as_slice())
        .map_err(|_| "durable receipt protobuf does not decode".to_string())?;
    if wire.observation_id != receipt.observation_id
        || wire.observation_class != receipt.observation_class
        || wire.collector_id != receipt.collector_id
        || wire.collector_epoch != receipt.collector_epoch
        || wire.collector_sequence != receipt.collector_sequence
        || wire.target != receipt.target_address
        || wire.plan_id != receipt.plan_id
        || wire.session_id != receipt.session_id
        || wire.is_delete != receipt.is_delete
        || wire.collector_received_at_ns != receipt.collector_received_at_ns
        || wire.timestamp_ns != evidence_ref.event_time_ns as i64
    {
        return Err("durable receipt protobuf identity does not exactly match stored receipt or episode reference".into());
    }
    let telemetry = crate::ingest::ingest_update_to_telemetry(wire.clone())
        .map_err(|_| "durable receipt protobuf payload does not decode as telemetry".to_string())?;
    let payload_sha256 =
        crate::observation::payload_digest(&telemetry.path, &telemetry.value, wire.is_delete);
    if payload_sha256 != receipt.payload_sha256 {
        return Err("durable receipt payload digest validation failed".into());
    }
    let evidence_sha256 = crate::observation::immutable_evidence_digest(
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
    if evidence_sha256 != receipt.evidence_sha256 {
        return Err("durable receipt immutable evidence digest validation failed".into());
    }
    if evidence_ref.collector_epoch != receipt.collector_epoch
        || evidence_ref.collector_sequence != receipt.collector_sequence
        || evidence_ref.authority_epoch != receipt.authority_epoch
        || evidence_ref.authority_instance != receipt.authority_instance
        || evidence_ref.collector_session_generation != receipt.collector_session_generation
        || evidence_ref.execution_generation != receipt.execution_generation
        || evidence_ref.collector_epoch.is_empty()
        || evidence_ref.collector_sequence == 0
        || evidence_ref.authority_epoch == 0
        || evidence_ref.authority_instance == 0
        || evidence_ref.collector_session_generation == 0
        || evidence_ref.execution_generation == 0
    {
        return Err(
            "episode evidence reference does not carry exactly matching acquisition authority axes"
                .into(),
        );
    }
    Ok(())
}

fn typed_interval_revision(interval: &JsonValue) -> String {
    let invalidated = json_text(interval, "lifecycle") == "invalidated_not_current";
    let status = if invalidated {
        "invalidated".to_string()
    } else {
        json_text(interval, "status").to_string()
    };
    let start = json_u64_key(interval, "start_event_time_ns");
    let end = json_u64_key(interval, "end_event_time_ns");
    sha256_text(&[
        "typed-interval-revision",
        &status,
        json_text(interval, "qualification"),
        json_text(interval, "utilization_qualification"),
        &json_nullable_text(interval.get("rate")),
        &json_nullable_text(interval.get("delta")),
        &json_nullable_text(interval.get("utilization_ratio")),
        &start.to_string(),
        &end.to_string(),
    ])
}

fn validate_typed_interval(
    interval: &JsonValue,
    evidence_ref: &crate::event_time_correlation::EpisodeEvidenceRef,
    encoded_subject: &str,
    episode: &OperationalEpisode,
) -> std::result::Result<(), String> {
    if json_text(interval, "status") != "finalized" {
        return Err("typed interval is not finalized historical evidence".into());
    }
    if json_text(interval, "consumer_eligibility") != "finalized_historical_interval" {
        return Err(
            "typed interval consumer eligibility is not finalized_historical_interval".into(),
        );
    }
    if json_text(interval, "canonical_subject") != encoded_subject
        || json_text(interval, "interface") != episode.interface_name
    {
        return Err("typed interval canonical subject or interface mismatch".into());
    }
    let authority = interval.get("authority").ok_or_else(|| {
        "typed interval lacks production acquisition authority metadata".to_string()
    })?;
    if json_text(authority, "class") != "verified_core_acquisition_execution"
        || authority
            .get("authority_suppressed")
            .and_then(JsonValue::as_bool)
            .unwrap_or(true)
    {
        return Err(
            "typed interval is not verified, unsuppressed core acquisition evidence".into(),
        );
    }
    if json_text(authority, "canonical_subject") != encoded_subject
        || json_text(authority, "scope")
            != episode
                .canonical_subject
                .split(CanonicalOperationalSubject::SEPARATOR)
                .next()
                .unwrap_or_default()
    {
        return Err("typed interval authority subject or scope mismatch".into());
    }
    if evidence_ref.authority_class != "verified_core_acquisition_execution"
        || evidence_ref.authority_epoch != json_u64_key(authority, "authority_epoch")
        || evidence_ref.authority_instance != json_u64_key(authority, "authority_instance")
        || evidence_ref.collector_session_generation
            != json_u64_key(authority, "collector_session_generation")
        || evidence_ref.execution_generation != json_u64_key(authority, "execution_generation")
        || evidence_ref.authority_epoch == 0
        || evidence_ref.authority_instance == 0
        || evidence_ref.collector_session_generation == 0
        || evidence_ref.execution_generation == 0
    {
        return Err("episode typed metric reference authority axes do not exactly match the retained interval".into());
    }
    if evidence_ref.evidence_revision.is_empty() {
        return Err("episode typed metric reference lacks exact evidence revision".into());
    }
    if evidence_ref.evidence_revision != typed_interval_revision(interval) {
        return Err("episode typed metric reference revision does not match recomputed retained interval revision".into());
    }
    let start = json_u64_key(interval, "start_event_time_ns");
    let end = json_u64_key(interval, "end_event_time_ns");
    if start == 0 || end == 0 || start > end || end != evidence_ref.event_time_ns {
        return Err(
            "typed interval temporal bounds do not exactly match the episode reference".into(),
        );
    }
    if end < episode.observation_time_range_ns.0
        || start > episode.observation_time_range_ns.1
        || end > episode.association_end_event_time_ns
    {
        return Err(
            "typed interval is not temporally compatible with the episode observation window"
                .into(),
        );
    }
    Ok(())
}

fn native_identity_matches(
    identity: Option<&crate::enrichment::native_routing::NativeRoutingIdentity>,
    inventory_identity: Option<&str>,
    acquisition_profile: Option<&str>,
    target: &crate::config::TargetConfig,
    afi_safi: &str,
) -> bool {
    let Some(identity) = identity else {
        return false;
    };
    let expected = crate::enrichment::native_routing::canonical_device_id(target);
    identity.canonical_device_id == expected
        && inventory_identity == Some(expected.as_str())
        && acquisition_profile == Some(crate::enrichment::native_routing::NATIVE_ROUTE_FRR_PROFILE)
        && identity.identity_scope
            == crate::enrichment::native_routing::NATIVE_ROUTING_IDENTITY_SCOPE
        && identity.network_namespace
            == crate::enrichment::native_routing::NATIVE_ROUTING_DEFAULT_NAMESPACE
        && identity.afi_safi == afi_safi
        && identity.acquisition_profile
            == crate::enrichment::native_routing::NATIVE_ROUTE_FRR_PROFILE
}

fn native_temporal_relation(captured_at_ns: i64, episode: &OperationalEpisode) -> &'static str {
    let captured = u64::try_from(captured_at_ns).unwrap_or(0);
    if captured == 0 {
        "unknown_capture_time"
    } else if captured < episode.opening_event_time_ns {
        "before_episode_opening_not_failure_time_evidence"
    } else if let Some(closing) = episode.closing_event_time_ns {
        if captured <= closing {
            "within_opening_and_closing_event_window_capture_time_only"
        } else {
            "after_episode_closing_not_failure_time_evidence"
        }
    } else if captured <= episode.association_end_event_time_ns {
        "within_open_association_window_capture_time_only"
    } else {
        "after_open_episode_association_window_not_failure_time_evidence"
    }
}

/// Build and persist one deterministic investigation. The returned object is
/// exactly the persisted feature document; callers may add transport metadata
/// outside this object. The stable investigation identity is derived from the
/// immutable input evidence digests, not wall-clock time, so a lost response
/// can be retried without duplicating or mutating finalized evidence.
pub async fn build_and_persist_investigation(
    store: &GraphStore,
    sqlite: Option<&SqliteStore>,
    target: &crate::config::TargetConfig,
    request: &FailureInvestigationRequest,
) -> Result<JsonValue> {
    let destination = validate_request(request)?;
    let afi = match destination {
        std::net::IpAddr::V4(_) => "ipv4-unicast",
        std::net::IpAddr::V6(_) => "ipv6-unicast",
    };
    let canonical_device = crate::enrichment::native_routing::canonical_device_id(target);

    let episode_rows = store
        .read_detections_filtered(
            4,
            Some(request.episode_id.clone()),
            None,
            None,
            Some("interface_operational_episode".into()),
        )
        .await
        .context("query exact OI-4 episode")?;
    let episode_row = episode_rows
        .iter()
        .find(|row| row.id == request.episode_id)
        .ok_or_else(|| anyhow!("oi4_episode_unavailable"))?;
    let episode: OperationalEpisode = serde_json::from_str(&episode_row.features_json)
        .context("persisted OI-4 episode is malformed")?;
    if episode.episode_id != request.episode_id {
        bail!("oi4_episode_identity_mismatch");
    }
    let subject = CanonicalOperationalSubject::parse(&episode.canonical_subject)
        .map_err(|err| anyhow!("persisted OI-4 episode canonical subject is malformed: {err}"))?;
    if subject.device_identity != canonical_device {
        bail!("oi4_episode_belongs_to_different_canonical_device");
    }
    let encoded_subject = subject.encode();
    if episode.device_address != crate::registry::strip_port(target.primary_ip()) {
        bail!("oi4_episode_management_address_mismatch");
    }

    let mut supporting_evidence = Vec::new();
    let mut counterevidence = Vec::new();
    let mut missing_prerequisites = Vec::new();
    let mut coverage_limitations = vec![
        "typed metrics are latest persisted projections, not a complete metric receipt journal"
            .to_string(),
        "native route evidence is latest shadow evidence, not temporal installed-route history"
            .to_string(),
        "no measured reachability probe evidence is available in this milestone".to_string(),
    ];
    let mut input_digests = vec![format!(
        "episode_features:{}",
        sha256_text(&[&episode_row.features_json])
    )];

    // Durable critical interface receipt validation for episode evidence refs.
    let refs = episode_refs(&episode);
    let total_interface_refs = refs
        .iter()
        .filter(|r| r.kind == EvidenceKind::InterfaceTransition)
        .count();
    if total_interface_refs > MAX_INTERFACE_REFS {
        coverage_limitations.push(format!(
            "episode interface evidence references exceed the investigation join bound: {total_interface_refs}>{MAX_INTERFACE_REFS}; omitted references are explicit coverage loss"
        ));
    }
    let interface_refs: Vec<_> = refs
        .iter()
        .filter(|r| r.kind == EvidenceKind::InterfaceTransition)
        .take(MAX_INTERFACE_REFS)
        .collect();
    let mut opening_receipt_valid = false;
    let mut receipt_digest_parts = Vec::new();
    if interface_refs.is_empty() {
        missing_prerequisites.push("oi4_episode_has_no_interface_transition_evidence_ref".into());
    }
    for evidence_ref in interface_refs.iter().copied() {
        let receipt = sqlite.and_then(|sqlite| {
            sqlite
                .observation_receipt_durable_identity(&evidence_ref.evidence_id)
                .ok()
                .flatten()
        });
        if let Some(receipt) = receipt {
            let receipt_validation = validate_receipt_proto(&receipt, evidence_ref);
            let exact = receipt_validation.is_ok()
                && receipt.device_identity == subject.device_identity
                && receipt.scope == subject.scope
                && receipt.interface_name == episode.interface_name;
            let opening_exact = evidence_ref.evidence_id == episode.opening_evidence_id
                && evidence_ref.relationship == "opening"
                && receipt.lifecycle == "observed_transition";
            if exact {
                supporting_evidence.push(json!({
                    "class": "durable_interface_observation_receipt",
                    "evidence_id": evidence_ref.evidence_id,
                    "relationship": evidence_ref.relationship,
                    "lifecycle": receipt.lifecycle,
                    "event_time_ns": evidence_ref.event_time_ns.to_string(),
                    "collector": receipt.collector_id,
                    "collector_epoch": receipt.collector_epoch,
                    "collector_sequence": receipt.collector_sequence.to_string(),
                    "authority_epoch": receipt.authority_epoch.to_string(),
                    "authority_instance": receipt.authority_instance.to_string(),
                    "collector_session_generation": receipt.collector_session_generation.to_string(),
                    "execution_generation": receipt.execution_generation.to_string(),
                    "payload_sha256": receipt.payload_sha256,
                    "evidence_sha256": receipt.evidence_sha256,
                    "projection_state": receipt.projection_state,
                    "join_qualification": if opening_exact {
                        "exact_opening_witnessed_transition_receipt"
                    } else {
                        "exact_episode_interface_evidence_receipt"
                    }
                }));
                let receipt_material = serde_json::to_string(&json!({
                    "lifecycle": receipt.lifecycle,
                    "collector_id": receipt.collector_id,
                    "collector_epoch": receipt.collector_epoch,
                    "collector_sequence": receipt.collector_sequence,
                    "target_address": receipt.target_address,
                    "device_identity": receipt.device_identity,
                    "scope": receipt.scope,
                    "interface_name": receipt.interface_name,
                    "plan_id": receipt.plan_id,
                    "session_id": receipt.session_id,
                    "collector_received_at_ns": receipt.collector_received_at_ns,
                    "core_received_at_ns": receipt.core_received_at_ns,
                    "durable_accepted_at_ns": receipt.durable_accepted_at_ns,
                    "authority_epoch": receipt.authority_epoch,
                    "authority_instance": receipt.authority_instance,
                    "collector_session_generation": receipt.collector_session_generation,
                    "execution_generation": receipt.execution_generation,
                    "payload_sha256": receipt.payload_sha256,
                    "projection_state": receipt.projection_state,
                }))
                .context("encode receipt identity for deterministic input digest")?;
                receipt_digest_parts.push(format!(
                    "receipt:{}:{}",
                    evidence_ref.evidence_id,
                    sha256_text(&[&receipt_material, &receipt.evidence_sha256])
                ));
                if opening_exact {
                    opening_receipt_valid = true;
                }
            } else {
                counterevidence.push(json!({
                    "class": "durable_interface_observation_receipt_identity_mismatch",
                    "evidence_id": evidence_ref.evidence_id,
                    "validation_failure": receipt_validation.err().unwrap_or_else(|| "canonical_identity_mismatch".into()),
                    "expected_device_identity": subject.device_identity,
                    "receipt_device_identity": receipt.device_identity,
                    "expected_scope": subject.scope,
                    "receipt_scope": receipt.scope,
                    "expected_interface": episode.interface_name,
                    "receipt_interface": receipt.interface_name
                }));
            }
        } else {
            missing_prerequisites.push(format!(
                "durable_interface_receipt_unavailable:{}",
                evidence_ref.evidence_id
            ));
        }
    }
    if !opening_receipt_valid {
        missing_prerequisites.push(
            "opening_interface_transition_is_not_exactly_validated_against_durable_receipt".into(),
        );
    }
    receipt_digest_parts.sort();
    input_digests.push(format!(
        "interface_receipts:{}",
        sha256_text(
            &receipt_digest_parts
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
        )
    ));

    // Current interface projection is context only; the receipt journal is the
    // durable historical authority. Scoped collisions or legacy/unpositioned
    // state are explicit and never overwrite the episode join.
    let interface_id = format!(
        "{}:{}",
        crate::registry::strip_port(target.primary_ip()),
        episode.interface_name
    );
    let projection = read_interface_projection(store, interface_id.clone()).await?;
    let projection_exact = projection.found
        && projection.device_identity == subject.device_identity
        && projection.observation_scope == subject.scope;
    let projection_json = json!({
        "interface_id": interface_id,
        "found": projection.found,
        "oper_status": projection.oper_status,
        "current_state_semantics": "latest_projection_context_not_failure_time_proof",
        "canonical_identity_exact": projection_exact,
        "observation_id": projection.observation_id,
        "authority_epoch": projection.authority_epoch.to_string(),
        "authority_instance": projection.authority_instance.to_string(),
        "collector_session_generation": projection.collector_session_generation.to_string(),
        "execution_generation": projection.execution_generation.to_string()
    });
    input_digests.push(format!(
        "interface_projection:{}",
        sha256_text(&[&serde_json::to_string(&projection_json)
            .context("encode interface projection for deterministic input identity")?])
    ));
    if projection_exact {
        supporting_evidence.push(json!({
            "class": "durable_interface_projection_context",
            "interface_id": interface_id,
            "oper_status": projection.oper_status,
            "observation_id": projection.observation_id,
            "qualification": "latest_projection_exactly_bound_to_episode_subject_context_only"
        }));
    } else {
        coverage_limitations.push(
            "current interface projection is absent, legacy/unpositioned, or not exactly bound to the episode canonical subject".into(),
        );
    }

    // Typed metric interval linkage. The persisted document retains only the
    // latest per-interface projection, so older interval refs may be absent;
    // absence is coverage loss, not contradictory evidence.
    let typed_raw_sha = if projection.typed_metrics_json.is_empty() {
        "absent".to_string()
    } else {
        sha256_text(&[&projection.typed_metrics_json])
    };
    input_digests.push(format!("typed_projection:{typed_raw_sha}"));
    let typed_doc: Option<JsonValue> = serde_json::from_str(&projection.typed_metrics_json).ok();
    let total_metric_refs = refs
        .iter()
        .filter(|r| r.kind == EvidenceKind::MetricInterval)
        .count();
    if total_metric_refs > MAX_METRIC_REFS {
        coverage_limitations.push(format!(
            "episode typed metric references exceed the investigation join bound: {total_metric_refs}>{MAX_METRIC_REFS}; omitted references are explicit coverage loss"
        ));
    }
    let metric_refs: Vec<_> = refs
        .iter()
        .filter(|r| r.kind == EvidenceKind::MetricInterval)
        .take(MAX_METRIC_REFS)
        .collect();
    let mut exact_metric_links = 0usize;
    for evidence_ref in metric_refs.iter().copied() {
        let mut matched = None;
        if let Some(doc) = typed_doc.as_ref() {
            for section in ["intervals", "provisional_intervals"] {
                if let Some(values) = doc.get(section).and_then(|v| v.as_object()) {
                    for interval in values.values() {
                        if interval.get("interval_id").and_then(|v| v.as_str())
                            == Some(evidence_ref.evidence_id.as_str())
                        {
                            matched = Some((section, interval.clone()));
                            break;
                        }
                    }
                }
                if matched.is_some() {
                    break;
                }
            }
        }
        if let Some((section, interval)) = matched {
            let validation = validate_typed_interval(
                &interval,
                evidence_ref,
                encoded_subject.as_str(),
                &episode,
            );
            if validation.is_ok() {
                exact_metric_links += 1;
                supporting_evidence.push(json!({
                    "class": "typed_interface_metric_interval",
                    "evidence_id": evidence_ref.evidence_id,
                    "relationship": evidence_ref.relationship,
                    "retained_section": section,
                    "metric_id": interval.get("metric_id").cloned().unwrap_or(JsonValue::Null),
                    "interval_id": interval.get("interval_id").cloned().unwrap_or(JsonValue::Null),
                    "status": interval.get("status").cloned().unwrap_or(JsonValue::Null),
                    "qualification": interval.get("qualification").cloned().unwrap_or(JsonValue::Null),
                    "rate": interval.get("rate").cloned().unwrap_or(JsonValue::Null),
                    "rate_unit": interval.get("rate_unit").cloned().unwrap_or(JsonValue::Null),
                    "start_event_time_ns": interval.get("start_event_time_ns").cloned().unwrap_or(JsonValue::Null),
                    "end_event_time_ns": interval.get("end_event_time_ns").cloned().unwrap_or(JsonValue::Null),
                    "consumer_eligibility": interval.get("consumer_eligibility").cloned().unwrap_or(JsonValue::Null),
                    "evidence_revision": evidence_ref.evidence_revision,
                    "join_qualification": "exact_finalized_historical_interval_id_revision_authority_and_temporal_match"
                }));
            } else {
                counterevidence.push(json!({
                    "class": "typed_metric_interval_identity_mismatch",
                    "evidence_id": evidence_ref.evidence_id,
                    "validation_failure": validation.err().unwrap_or_else(|| "unknown".into()),
                    "join_qualification": "same_interval_id_not_exact_episode_evidence_revision_authority_or_temporal_match"
                }));
            }
        } else {
            coverage_limitations.push(format!(
                "typed metric interval {} is not retained in the latest interface projection",
                evidence_ref.evidence_id
            ));
        }
    }
    if !metric_refs.is_empty() && exact_metric_links == 0 {
        coverage_limitations.push(
            "episode references typed metric intervals but none remain exactly linkable in the latest persisted projection".into(),
        );
    }

    // OI-5 temporal reconciliation for the same episode, when present.
    let mut oi5_rows = store
        .read_detection_rule_for_device_identity(
            crate::temporal_reconciliation_service::OI5_RECONCILIATION_RULE_ID.into(),
            canonical_device.clone(),
            MAX_OI5_ROWS_SCANNED + 1,
        )
        .await
        .context("query OI-5 reconciliation evidence")?;
    if oi5_rows.len() > MAX_OI5_ROWS_SCANNED as usize {
        coverage_limitations.push(format!(
            "OI-5 reconciliation row scan hit the investigation bound of {MAX_OI5_ROWS_SCANNED}; rows outside the bounded scan are explicit coverage loss"
        ));
        oi5_rows.truncate(MAX_OI5_ROWS_SCANNED as usize);
    }
    let mut selected_oi5: Option<(
        String,
        crate::temporal_topology_reconciliation::TemporalReconciliationResult,
    )> = None;
    let expected_episode_revision =
        crate::temporal_topology_reconciliation::episode_evidence_revision(&episode)
            .context("recompute exact OI-4 episode evidence revision")?;
    let mut matching_oi5_digests = Vec::new();
    for row in oi5_rows {
        let Ok(result) = serde_json::from_str::<
            crate::temporal_topology_reconciliation::TemporalReconciliationResult,
        >(&row.features_json) else {
            continue;
        };
        if result.episode_id != episode.episode_id {
            continue;
        }
        matching_oi5_digests.push(format!(
            "{}:{}",
            result.reconciliation_id,
            sha256_text(&[&row.features_json])
        ));
        let valid = result.schema_version
            == crate::temporal_topology_reconciliation::TEMPORAL_RECONCILIATION_SCHEMA_VERSION
            && row.id == result.reconciliation_id
            && result.episode_evidence_revision == expected_episode_revision
            && result.canonical_subject == encoded_subject
            && result.device_address == crate::registry::strip_port(target.primary_ip())
            && result.interface_name == episode.interface_name
            && result.dependency.operational_scope == subject.scope
            && result.dependency.canonical_device == canonical_device
            && result.dependency.interface_name == episode.interface_name;
        if valid && selected_oi5.is_none() {
            selected_oi5 = Some((row.id, result));
        } else if !valid {
            counterevidence.push(json!({
                "class": "oi5_reconciliation_identity_or_episode_revision_mismatch",
                "detection_id": row.id,
                "reconciliation_id": result.reconciliation_id,
                "join_qualification": "same_episode_row_not_exact_schema_identity_revision_subject_device_or_dependency_match"
            }));
        }
    }
    matching_oi5_digests.sort();
    if matching_oi5_digests.is_empty() {
        input_digests.push("oi5_result:absent".into());
    } else {
        input_digests.push(format!(
            "oi5_results:{}",
            sha256_text(
                &matching_oi5_digests
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
            )
        ));
    }
    let oi5_json = if let Some((detection_id, result)) = selected_oi5.as_ref() {
        supporting_evidence.push(json!({
            "class": "oi5_temporal_topology_reconciliation",
            "detection_id": detection_id,
            "reconciliation_id": result.reconciliation_id,
            "join_qualification": "exact_episode_id_and_canonical_device_match"
        }));
        json!({
            "present": true,
            "detection_id": detection_id,
            "reconciliation_id": result.reconciliation_id,
            "temporal_relationship": result.temporal_relationship,
            "time_qualification": result.time_qualification,
            "dependency": result.dependency,
            "adjacency_transition_qualification": result.adjacency_transition_qualification,
            "topology_dependency_mapping": result.topology_dependency_mapping,
            "topology_comparison_qualification": result.topology_comparison.qualification,
            "logical_path_comparison": {
                "qualification": result.logical_path_comparison.qualification,
                "reachability_change": result.logical_path_comparison.reachability_change,
                "shortest_cost_change": result.logical_path_comparison.shortest_cost_change,
                "equal_cost_path_set_change": result.logical_path_comparison.equal_cost_path_set_change,
                "evidence_boundary": result.logical_path_comparison.evidence_boundary
            },
            "bmp_control_qualification": result.bmp_control_qualification,
            "causal_qualification": result.causal_qualification,
            "evidence_boundary": result.evidence_boundary,
            "missing_prerequisites": truncate_strings(result.missing_prerequisites.clone(), MAX_OUTPUT_ARRAY_ITEMS),
            "coverage_limitations": truncate_strings(result.coverage_limitations.clone(), MAX_OUTPUT_ARRAY_ITEMS)
        })
    } else {
        missing_prerequisites.push(
            "oi5_temporal_reconciliation_result_unavailable_or_not_exactly_validated_for_episode"
                .into(),
        );
        json!({"present": false, "qualification": "unavailable_or_unvalidated_not_evidence_of_no_topology_change"})
    };

    // Independently acquired native route evidence. This is selected-route
    // shadow evidence only. It is neither installed-route history nor measured
    // reachability, even when positively time-aligned.
    let query_identity = crate::enrichment::native_routing::query_identity(
        target,
        afi,
        crate::enrichment::native_routing::NATIVE_ROUTE_FRR_PROFILE,
    );
    let native_read = crate::enrichment::native_routes::read_observation(
        store,
        Some(&query_identity),
        target.primary_ip(),
        afi,
    )
    .await;
    let mut forwarding_temporally_aligned = false;
    let mut native_capture_time_ns = 0i64;
    let native_json = match native_read {
        Ok((observation, storage_class)) => {
            let identity_verified = storage_class == "canonical_identity"
                && native_identity_matches(
                    observation.routing_identity.as_ref(),
                    observation.inventory_identity.as_deref(),
                    observation.acquisition_profile.as_deref(),
                    target,
                    afi,
                );
            if !identity_verified {
                counterevidence.push(json!({
                    "class": "native_route_identity_not_positively_verified",
                    "storage_identity_class": storage_class
                }));
            }
            native_capture_time_ns = observation.captured_at_ns;
            let resolution = crate::native_routes::resolve_native_next_hop(
                &observation.capture.routes,
                &request.vrf,
                &request.destination,
            );
            let terminal_contains_failed_interface = resolution
                .terminal_interfaces
                .iter()
                .any(|interface| interface == &episode.interface_name);
            let temporal_relation = native_temporal_relation(observation.captured_at_ns, &episode);
            forwarding_temporally_aligned = matches!(
                temporal_relation,
                "within_opening_and_closing_event_window_capture_time_only"
                    | "within_open_association_window_capture_time_only"
            ) && identity_verified;
            let native_encoded = serde_json::to_string(&observation)
                .context("encode native observation for deterministic input identity")?;
            input_digests.push(format!(
                "native_route_observation:{}",
                sha256_text(&[&native_encoded])
            ));
            if identity_verified {
                supporting_evidence.push(json!({
                    "class": "native_route_shadow_observation",
                    "observation_identity": observation.routing_identity.as_ref().map(crate::enrichment::native_routes::observation_identity_key),
                    "capture_id": observation.routing_identity.as_ref().map(|i| i.capture_id.clone()),
                    "join_qualification": "canonical_inventory_identity_verified_independent_acquisition"
                }));
            }
            json!({
                "available": true,
                "storage_identity_class": storage_class,
                "identity_verified": identity_verified,
                "stable_external_inventory_identity": crate::enrichment::native_routing::has_stable_external_identity(target),
                "evidence_class": observation.routing_identity.as_ref().map(|i| i.source_provenance.clone()).unwrap_or("legacy_unverified".into()),
                "captured_at_ns": observation.captured_at_ns.to_string(),
                "capture_started_at_ns": observation.capture_started_at_ns.to_string(),
                "capture_time_quality": "capture_time_not_remote_event_time",
                "temporal_relation_to_episode": temporal_relation,
                "destination": request.destination,
                "vrf": request.vrf,
                "afi_safi": afi,
                "resolution": resolution,
                "failed_interface_in_terminal_interfaces": terminal_contains_failed_interface,
                "forwarding_verification": "not_established_by_native_route_evidence",
                "route_absence_semantics": "absence_in_shadow_capture_is_not_evidence_of_device_route_absence_unless_capture_completeness_is_positively_established"
            })
        }
        Err(err) => {
            let text = format!("{err:#}");
            if !text.contains("native_route_evidence_unavailable") {
                return Err(anyhow!("native_route_evidence_query_failed: {text}"));
            }
            input_digests.push("native_route_observation:absent".into());
            missing_prerequisites.push("native_route_shadow_evidence_unavailable".into());
            json!({
                "available": false,
                "qualification": "unavailable_not_evidence_of_forwarding_or_reachability_state",
                "forwarding_verification": "not_established_by_native_route_evidence"
            })
        }
    };
    if !forwarding_temporally_aligned {
        missing_prerequisites.push(
            "no_positively_time_aligned_independent_forwarding_or_reachability_evidence".into(),
        );
    }

    input_digests.sort();
    let input_digest_material = input_digests.join("\n");
    let investigation_id = format!(
        "oi6-investigation-v1-{}",
        sha256_text(&[
            OI6_INVESTIGATION_SCHEMA,
            &encoded_subject,
            &episode.interface_name,
            &request.destination,
            &request.vrf,
            afi,
            &input_digest_material,
        ])
    );

    let failure_witness_qualification = if opening_receipt_valid {
        "interface_down_transition_witnessed_by_exact_durable_receipt"
    } else {
        "interface_failure_transition_not_positively_witnessed_by_available_durable_receipt"
    };
    let route_relationship = if !native_json["available"].as_bool().unwrap_or(false) {
        "unavailable"
    } else if !native_json["identity_verified"].as_bool().unwrap_or(false) {
        "identity_unverified"
    } else if native_json["failed_interface_in_terminal_interfaces"]
        .as_bool()
        .unwrap_or(false)
    {
        "failed_interface_is_terminal_in_selected_route_shadow_evidence"
    } else if native_json["resolution"]["resolution_state"].as_str() == Some("resolved") {
        "failed_interface_not_terminal_in_resolved_selected_route_shadow_evidence"
    } else {
        "selected_route_resolution_incomplete_or_unresolved"
    };
    let critical_missing = missing_prerequisites.iter().any(|item| {
        item.starts_with("opening_interface_transition")
            || item.starts_with("oi5_temporal")
            || item.starts_with("native_route_shadow")
            || item.starts_with("no_positively_time_aligned")
    });
    let outcome = if critical_missing {
        "completed_incomplete_evidence_chain"
    } else {
        "completed_bounded_temporal_evidence_chain"
    };
    missing_prerequisites.sort();
    missing_prerequisites.dedup();
    coverage_limitations.sort();
    coverage_limitations.dedup();
    let mut latest_input_time = [
        episode.opening_event_time_ns,
        episode.closing_event_time_ns.unwrap_or(0),
        episode.association_end_event_time_ns,
    ]
    .into_iter()
    .max()
    .unwrap_or(0);
    if let Some((_, oi5)) = selected_oi5.as_ref() {
        latest_input_time = latest_input_time
            .max(
                oi5.topology_comparison
                    .before_observation_completed_at_ns
                    .max(0) as u64,
            )
            .max(
                oi5.topology_comparison
                    .after_observation_completed_at_ns
                    .max(0) as u64,
            );
    }
    latest_input_time = latest_input_time.max(native_capture_time_ns.max(0) as u64);

    let result = json!({
        "schema_version": OI6_INVESTIGATION_SCHEMA,
        "investigation_id": investigation_id,
        "episode_id": episode.episode_id,
        "canonical_subject": encoded_subject,
        "device_identity": canonical_device,
        "device_address": target.primary_ip(),
        "interface_name": episode.interface_name,
        "request": {
            "destination": request.destination,
            "vrf": request.vrf,
            "afi_safi": afi
        },
        "outcome": outcome,
        "failure_witness_qualification": failure_witness_qualification,
        "causal_qualification": OI6_CAUSAL_QUALIFICATION,
        "evidence_boundary": OI6_EVIDENCE_BOUNDARY,
        "latest_input_evidence_event_time_ns": latest_input_time.to_string(),
        "interface_observations": {
            "episode_opening_evidence_id": episode.opening_evidence_id,
            "opening_event_time_ns": episode.opening_event_time_ns.to_string(),
            "closing_event_time_ns": episode.closing_event_time_ns.map(|v| v.to_string()),
            "durable_opening_receipt_validated": opening_receipt_valid,
            "projection": projection_json
        },
        "episode": {
            "qualification": episode.qualification,
            "finalization": episode.finalization,
            "coverage": episode.coverage,
            "coverage_reasons": truncate_strings(episode.coverage_reasons.clone(), MAX_OUTPUT_ARRAY_ITEMS),
            "time_quality": episode.time_quality,
            "causal_conclusion": episode.causal_conclusion
        },
        "typed_metric_evidence": {
            "episode_metric_ref_count": metric_refs.len(),
            "exactly_linked_retained_interval_count": exact_metric_links,
            "latest_projection_sha256": typed_raw_sha,
            "historical_use_boundary": "finalized intervals are historical measurements; persistence does not prove present authority"
        },
        "temporal_topology_reconciliation": oi5_json,
        "forwarding_or_reachability_evidence": native_json,
        "logical_path_boundary": "oi5 logical SPF/path consequences are calculated advertised-topology consequences only, not installed forwarding or measured reachability",
        "selected_route_relationship": route_relationship,
        "supporting_evidence": supporting_evidence,
        "counterevidence": counterevidence,
        "explicit_uncertainty": {
            "missing_prerequisites": truncate_strings(missing_prerequisites, MAX_OUTPUT_ARRAY_ITEMS),
            "coverage_limitations": truncate_strings(coverage_limitations, MAX_OUTPUT_ARRAY_ITEMS),
            "absence_of_evidence_is_not_evidence_of_absence": true,
            "passive_or_control_plane_evidence_is_not_packet_forwarding_proof": true
        },
        "input_evidence_digests": input_digests,
        "persistence_contract": {
            "stable_identity": "sha256 over schema, canonical subject, interface, destination scope and exact input evidence digests",
            "retry_semantics": "identical input evidence retries are idempotent; changed evidence produces a distinct investigation identity; contradictory same-id publication fails closed",
            "crash_recovery": "a crash before the response may be retried deterministically; no completed result is claimed unless the stable detection row is durable",
            "retention": "inherits bounded DetectionEvent retention; durable publication is not an indefinite archive"
        },
        "resource_bounds": {
            "max_interface_refs": MAX_INTERFACE_REFS,
            "max_metric_refs": MAX_METRIC_REFS,
            "max_oi5_rows_scanned": MAX_OI5_ROWS_SCANNED,
            "max_output_array_items": MAX_OUTPUT_ARRAY_ITEMS,
            "max_persisted_investigations_per_device": MAX_PERSISTED_INVESTIGATIONS_PER_DEVICE
        },
        "next_checks": [
            "acquire time-aligned independent forwarding or reachability evidence for the destination and network instance",
            "retain temporal native-route or installed-route snapshots if failure-time forwarding evidence is required",
            "use OI-5 query evidence for detailed topology dependency and logical-path comparison drilldown",
            "treat unresolved or absent evidence as unknown rather than healthy or failed"
        ]
    });

    // Enforce the persistent per-device population ceiling atomically with
    // publication inside this core process. Retrying an already persisted
    // stable identity remains free; only a distinct investigation consumes
    // population. The mutex serializes the check/write pair because the graph
    // detection surface does not provide a transactional count-and-insert
    // primitive.
    static PERSISTENCE_ADMISSION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _population_guard = PERSISTENCE_ADMISSION.lock().await;
    let existing_rows = store
        .read_detection_rule_for_device_identity(
            OI6_INVESTIGATION_RULE_ID.into(),
            canonical_device.clone(),
            MAX_PERSISTED_INVESTIGATIONS_PER_DEVICE + 1,
        )
        .await
        .context("query OI-6 persistence population bound")?;
    let already_persisted = existing_rows.iter().any(|row| {
        row.id
            == result
                .get("investigation_id")
                .and_then(JsonValue::as_str)
                .unwrap_or_default()
    });
    if !already_persisted && existing_rows.len() >= MAX_PERSISTED_INVESTIGATIONS_PER_DEVICE as usize
    {
        bail!(
            "oi6_investigation_population_bound_exceeded: distinct deterministic investigations for this canonical device are capped at {MAX_PERSISTED_INVESTIGATIONS_PER_DEVICE}"
        );
    }

    let features_json =
        serde_json::to_string(&result).context("encode OI-6 investigation result")?;
    let now = crate::graph::common::now_ns();
    store
        .write_detection_with_identity(
            encoded_subject,
            OI6_INVESTIGATION_RULE_ID.into(),
            "info".into(),
            features_json,
            "[\"oi6_deterministic_analysis\"]".into(),
            0,
            now,
            String::new(),
            Vec::new(),
            Some(
                result["investigation_id"]
                    .as_str()
                    .unwrap_or_default()
                    .into(),
            ),
        )
        .await
        .context("persist deterministic failure investigation")?;
    Ok(result)
}
