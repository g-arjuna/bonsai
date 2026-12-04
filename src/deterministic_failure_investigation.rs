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

use crate::event_time_correlation::{EvidenceKind, EvidenceLifecycle, OperationalEpisode};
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
    // The supported network-instance contract is deliberately narrow and
    // printable. An operational-scope string, tenant name, URL-ish value or
    // whitespace-bearing token is not silently reinterpreted as a routing VRF.
    if !valid_bounded(&request.vrf, 128)
        || !request
            .vrf
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        bail!("invalid vrf");
    }
    if !valid_bounded(&request.destination, 128) {
        bail!("invalid destination address");
    }
    if request.destination.contains('%') {
        bail!("destination zone suffixes are not supported by the bounded route resolver");
    }
    let destination = request
        .destination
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

fn bounded_json_items(values: Vec<JsonValue>) -> Vec<JsonValue> {
    if values.len() <= MAX_OUTPUT_ARRAY_ITEMS {
        return values;
    }
    let omitted = values.len() - MAX_OUTPUT_ARRAY_ITEMS;
    let mut bounded: Vec<_> = values.into_iter().take(MAX_OUTPUT_ARRAY_ITEMS).collect();
    bounded.push(json!({
        "class": "output_truncation_marker",
        "omitted_items": omitted,
        "truncation": "explicit_response_array_bound"
    }));
    bounded
}

/// Exact episode evidence authorized at the creation boundary. The builder
/// must re-resolve the persisted row and prove that it is byte-identical to
/// this immutable evidence document before joining it. This binds analysis to
/// the authorized subject without claiming that current authorization proves
/// historical acquisition authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedEpisodeBinding {
    pub episode_id: String,
    pub canonical_subject: String,
    pub features_sha256: String,
}

impl AuthorizedEpisodeBinding {
    pub fn new(episode_id: &str, canonical_subject: &str, features_json: &str) -> Self {
        Self {
            episode_id: episode_id.to_string(),
            canonical_subject: canonical_subject.to_string(),
            features_sha256: sha256_text(&[features_json]),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EpisodeEvidenceGroup {
    Opening,
    Supporting,
    Contradictory,
}

impl EpisodeEvidenceGroup {
    fn as_str(self) -> &'static str {
        match self {
            Self::Opening => "opening",
            Self::Supporting => "supporting",
            Self::Contradictory => "contradictory",
        }
    }
}

/// Decode and apply the shared exact device/episode qualification used by
/// HTTP and MCP retrieval. Authority revalidation remains a caller concern;
/// malformed, foreign-device and mismatched-episode rows are indistinguishable
/// here so they cannot be accidentally reinterpreted as authorized evidence.
pub fn decode_investigation_row_for_device(
    features_json: &str,
    canonical_device: &str,
    episode_id: Option<&str>,
    detection_id: &str,
    investigation_id: Option<&str>,
) -> Option<(JsonValue, CanonicalOperationalSubject)> {
    let result = serde_json::from_str::<JsonValue>(features_json).ok()?;
    if result.get("schema_version").and_then(|v| v.as_str()) != Some(OI6_INVESTIGATION_SCHEMA)
        || result.get("device_identity").and_then(|v| v.as_str()) != Some(canonical_device)
        || result.get("investigation_id").and_then(|v| v.as_str()) != Some(detection_id)
        || investigation_id
            .is_some_and(|id| Some(id) != result.get("investigation_id").and_then(|v| v.as_str()))
    {
        return None;
    }
    if episode_id.is_some_and(|id| Some(id) != result.get("episode_id").and_then(|v| v.as_str())) {
        return None;
    }
    let subject_text = result.get("canonical_subject").and_then(|v| v.as_str())?;
    let subject = CanonicalOperationalSubject::parse(subject_text).ok()?;
    if subject.device_identity != canonical_device {
        return None;
    }
    Some((result, subject))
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
) -> Vec<(
    &crate::event_time_correlation::EpisodeEvidenceRef,
    EpisodeEvidenceGroup,
)> {
    episode
        .opening_evidence
        .iter()
        .map(|r| (r, EpisodeEvidenceGroup::Opening))
        .chain(
            episode
                .supporting_evidence
                .iter()
                .map(|r| (r, EpisodeEvidenceGroup::Supporting)),
        )
        .chain(
            episode
                .contradictory_evidence
                .iter()
                .map(|r| (r, EpisodeEvidenceGroup::Contradictory)),
        )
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

#[derive(Debug, Clone)]
struct ValidatedReceiptSemantics {
    oper_status: Option<String>,
    is_delete: bool,
    event_time_ns: u64,
}

/// Decode and validate the immutable receipt, then classify it through the
/// existing OI-1/OI-2 typed oper-state observation contract. Receipt integrity
/// alone is not semantic truth: the payload must actually be a non-ambiguous
/// critical interface oper-state observation for the receipt's interface.
fn validate_receipt_proto(
    receipt: &crate::sqlite_store::StoredObservationReceipt,
    evidence_ref: &crate::event_time_correlation::EpisodeEvidenceRef,
) -> std::result::Result<ValidatedReceiptSemantics, String> {
    if evidence_ref.authority_epoch == 0
        || evidence_ref.authority_instance == 0
        || evidence_ref.collector_session_generation == 0
        || evidence_ref.execution_generation == 0
        || evidence_ref.collector_epoch.is_empty()
        || evidence_ref.collector_sequence == 0
    {
        return Err(
            "historical_evidence_reference_lacks_current_acquisition_authority_axes".into(),
        );
    }
    let wire = crate::api::pb::TelemetryIngestUpdate::decode(receipt.record_proto.as_slice())
        .map_err(|_| "durable_receipt_protobuf_does_not_decode".to_string())?;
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
        return Err("durable_receipt_identity_mismatch".into());
    }
    if receipt.observation_class != crate::observation::CLASS_INTERFACE_OPER_STATE {
        return Err("inappropriate_observation_class".into());
    }
    let telemetry = crate::ingest::ingest_update_to_telemetry(wire.clone())
        .map_err(|_| "durable_receipt_payload_does_not_decode_as_telemetry".to_string())?;
    let payload_sha256 =
        crate::observation::payload_digest(&telemetry.path, &telemetry.value, wire.is_delete);
    if payload_sha256 != receipt.payload_sha256 {
        return Err("durable_receipt_payload_digest_mismatch".into());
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
        return Err("durable_receipt_immutable_evidence_digest_mismatch".into());
    }
    if evidence_ref.collector_epoch != receipt.collector_epoch
        || evidence_ref.collector_sequence != receipt.collector_sequence
        || evidence_ref.authority_epoch != receipt.authority_epoch
        || evidence_ref.authority_instance != receipt.authority_instance
        || evidence_ref.collector_session_generation != receipt.collector_session_generation
        || evidence_ref.execution_generation != receipt.execution_generation
    {
        return Err("episode_reference_authority_axes_mismatch".into());
    }
    if !crate::observation::is_critical_interface_oper_observation(&telemetry) {
        return Err("payload_is_not_supported_critical_interface_oper_state_observation".into());
    }
    let interface_name = crate::observation::interface_name(&telemetry)
        .ok_or_else(|| "payload_interface_path_is_not_exactly_resolvable".to_string())?;
    if interface_name != receipt.interface_name {
        return Err("payload_interface_identity_mismatch".into());
    }
    let oper_status = if wire.is_delete {
        None
    } else {
        match telemetry.classify() {
            crate::telemetry::TelemetryEvent::InterfaceOperStatus {
                if_name,
                oper_status,
            } if if_name == interface_name => Some(oper_status.to_ascii_lowercase()),
            _ => return Err("payload_is_not_interface_oper_state_event".into()),
        }
    };
    let event_time_ns = u64::try_from(wire.timestamp_ns).unwrap_or(0);
    if event_time_ns == 0 || event_time_ns != evidence_ref.event_time_ns {
        return Err("receipt_event_time_mismatch".into());
    }
    Ok(ValidatedReceiptSemantics {
        oper_status,
        is_delete: wire.is_delete,
        event_time_ns,
    })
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

/// Qualify native shadow-capture timing without equating local acquisition
/// time with source-reported remote event time. Positive comparison is only
/// available inside an explicitly declared shared synthetic control time model
/// used by deterministic fixtures. Genuine production evidence currently has
/// no established shared clock domain, so unknown remains the honest verdict.
fn native_temporal_qualification(
    capture_started_at_ns: i64,
    capture_completed_at_ns: i64,
    episode: &OperationalEpisode,
    source_provenance: &str,
) -> &'static str {
    if capture_started_at_ns <= 0
        || capture_completed_at_ns <= 0
        || capture_started_at_ns > capture_completed_at_ns
    {
        return "malformed_capture_acquisition_interval";
    }
    let shared_synthetic_time_model = source_provenance
        == crate::enrichment::native_routing::PROVENANCE_SYNTHETIC_CONTROL
        && episode.time_quality == "synthetic_control_shared_logical_clock";
    if !shared_synthetic_time_model {
        return "unproven_capture_local_acquisition_clock_and_episode_source_event_clock_not_aligned";
    }
    let started = u64::try_from(capture_started_at_ns).unwrap_or(0);
    let completed = u64::try_from(capture_completed_at_ns).unwrap_or(0);
    let Some(closing) = episode.closing_event_time_ns else {
        return "unproven_open_episode_has_no_witnessed_closing_transition_boundary";
    };
    if completed < episode.opening_event_time_ns {
        "before_episode_opening_in_shared_synthetic_time_model_not_failure_time_evidence"
    } else if started > closing {
        "after_episode_closing_in_shared_synthetic_time_model_not_failure_time_evidence"
    } else if started <= episode.opening_event_time_ns || completed >= closing {
        "temporally_unqualified_capture_straddles_uncertain_transition_boundary"
    } else {
        "compatible_capture_interval_entirely_within_witnessed_failure_interval_shared_synthetic_time_model"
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
    authorized_episode: &AuthorizedEpisodeBinding,
) -> Result<JsonValue> {
    let destination = validate_request(request)?;
    let destination_text = destination.to_string();
    let afi = match destination {
        std::net::IpAddr::V4(_) => "ipv4-unicast",
        std::net::IpAddr::V6(_) => "ipv6-unicast",
    };
    if authorized_episode.episode_id != request.episode_id {
        bail!("authorized_episode_identity_mismatch");
    }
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
    if sha256_text(&[&episode_row.features_json]) != authorized_episode.features_sha256 {
        bail!("authorized_episode_evidence_revision_mismatch");
    }
    let episode: OperationalEpisode = serde_json::from_str(&episode_row.features_json)
        .context("persisted OI-4 episode is malformed")?;
    if episode.episode_id != request.episode_id {
        bail!("oi4_episode_identity_mismatch");
    }
    if episode.canonical_subject != authorized_episode.canonical_subject {
        bail!("authorized_episode_subject_mismatch");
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
        .filter(|(r, _)| r.kind == EvidenceKind::InterfaceTransition)
        .count();
    if total_interface_refs > MAX_INTERFACE_REFS {
        coverage_limitations.push(format!(
            "episode interface evidence references exceed the investigation join bound: {total_interface_refs}>{MAX_INTERFACE_REFS}; omitted references are explicit coverage loss"
        ));
    }
    let interface_refs: Vec<_> = refs
        .iter()
        .filter(|(r, _)| r.kind == EvidenceKind::InterfaceTransition)
        .take(MAX_INTERFACE_REFS)
        .copied()
        .collect();
    let mut opening_receipt_valid = false;
    let mut opening_receipt_disposition = "missing";
    let mut opening_down_state_observed_not_transition = false;
    let mut receipt_digest_parts = vec![format!(
        "reference-population:total={total_interface_refs}:evaluated={}:truncated={}",
        interface_refs.len(),
        total_interface_refs.saturating_sub(interface_refs.len())
    )];
    let mut validated_interface_receipts = 0usize;
    let mut contradictory_interface_receipts = 0usize;
    let mut missing_interface_receipts = 0usize;
    if interface_refs.is_empty() {
        missing_prerequisites.push("oi4_episode_has_no_interface_transition_evidence_ref".into());
    }
    for (evidence_ref, evidence_group) in interface_refs.iter().copied() {
        let receipt = sqlite.and_then(|sqlite| {
            sqlite
                .observation_receipt_durable_identity(&evidence_ref.evidence_id)
                .ok()
                .flatten()
        });
        let Some(receipt) = receipt else {
            missing_interface_receipts += 1;
            missing_prerequisites.push(format!(
                "durable_interface_receipt_unavailable:{}",
                evidence_ref.evidence_id
            ));
            receipt_digest_parts.push(format!(
                "receipt-evaluation:{}:{}:{}:missing",
                evidence_ref.evidence_id,
                evidence_group.as_str(),
                evidence_ref.relationship
            ));
            continue;
        };

        let receipt_validation = validate_receipt_proto(&receipt, evidence_ref);
        let canonical_exact = receipt.device_identity == subject.device_identity
            && receipt.scope == subject.scope
            && receipt.interface_name == episode.interface_name;
        let exact = receipt_validation.is_ok() && canonical_exact;
        let validation_failure = receipt_validation
            .as_ref()
            .err()
            .cloned()
            .unwrap_or_else(|| {
                if canonical_exact {
                    String::new()
                } else {
                    "canonical_identity_mismatch".into()
                }
            });
        let opening_candidate = evidence_ref.evidence_id == episode.opening_evidence_id;
        if opening_candidate {
            opening_receipt_disposition = if exact {
                "present_but_contradictory"
            } else {
                "present_but_contradictory"
            };
        }
        let opening_semantic_failure = if exact && opening_candidate {
            let semantics = receipt_validation
                .as_ref()
                .ok()
                .expect("exact implies validated");
            if evidence_group != EpisodeEvidenceGroup::Opening
                || evidence_ref.relationship != "opening_witnessed_transition"
            {
                Some("wrong_opening_evidence_relationship")
            } else if semantics.is_delete {
                Some("opening_observation_is_delete")
            } else if evidence_ref.lifecycle != EvidenceLifecycle::ObservedTransition
                || receipt.lifecycle != "observed_transition"
            {
                Some("opening_lifecycle_is_not_witnessed_transition")
            } else if evidence_ref.semantic_type != "interface_down" {
                Some("opening_event_type_is_not_interface_down")
            } else if evidence_ref.event_time_ns != episode.opening_event_time_ns
                || semantics.event_time_ns != episode.opening_event_time_ns
            {
                Some("opening_event_time_mismatch")
            } else if semantics.oper_status.as_deref() != Some("down") {
                Some("opening_operational_state_is_not_down")
            } else {
                None
            }
        } else {
            None
        };
        let opening_exact = opening_candidate && exact && opening_semantic_failure.is_none();
        if opening_candidate
            && exact
            && receipt_validation
                .as_ref()
                .ok()
                .and_then(|sem| sem.oper_status.as_deref())
                == Some("down")
            && !receipt_validation
                .as_ref()
                .ok()
                .is_some_and(|sem| sem.is_delete)
            && receipt.lifecycle != "observed_transition"
        {
            opening_down_state_observed_not_transition = true;
        }

        if exact && (!opening_candidate || opening_exact) {
            validated_interface_receipts += 1;
            let evidence_json = json!({
                "class": if evidence_group == EpisodeEvidenceGroup::Contradictory {
                    "durable_interface_observation_receipt_contradictory_evidence"
                } else {
                    "durable_interface_observation_receipt"
                },
                "evidence_id": evidence_ref.evidence_id,
                "episode_evidence_group": evidence_group.as_str(),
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
                    "exact_opening_witnessed_interface_down_transition_receipt"
                } else if evidence_group == EpisodeEvidenceGroup::Contradictory {
                    "exact_receipt_preserves_original_contradictory_episode_relationship"
                } else {
                    "exact_episode_interface_evidence_receipt"
                }
            });
            if evidence_group == EpisodeEvidenceGroup::Contradictory {
                contradictory_interface_receipts += 1;
                counterevidence.push(evidence_json);
            } else {
                supporting_evidence.push(evidence_json);
            }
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
                "episode_evidence_group": evidence_group.as_str(),
                "relationship": evidence_ref.relationship,
                "opening_exact": opening_exact,
            }))
            .context("encode receipt identity for deterministic input digest")?;
            receipt_digest_parts.push(format!(
                "receipt-evaluation:{}:{}:{}:validated:{}",
                evidence_ref.evidence_id,
                evidence_group.as_str(),
                evidence_ref.relationship,
                sha256_text(&[&receipt_material, &receipt.evidence_sha256])
            ));
            if opening_exact {
                opening_receipt_valid = true;
                opening_receipt_disposition = "present_and_validated";
            }
        } else {
            contradictory_interface_receipts += 1;
            let failure = if !exact {
                validation_failure
            } else {
                opening_semantic_failure
                    .unwrap_or("opening_semantic_mismatch")
                    .into()
            };
            // The mismatch disposition is intentionally sanitized: foreign or
            // unpositioned receipt device/scope/interface values are not copied
            // into the analytical result or its exposed input digests.
            counterevidence.push(json!({
                "class": "durable_interface_observation_receipt_identity_or_semantic_mismatch",
                "evidence_id": evidence_ref.evidence_id,
                "episode_evidence_group": evidence_group.as_str(),
                "relationship": evidence_ref.relationship,
                "validation_failure": failure,
                "foreign_evidence_content": "withheld_not_authorized_for_episode_subject"
            }));
            receipt_digest_parts.push(format!(
                "receipt-evaluation:{}:{}:{}:invalid:{}",
                evidence_ref.evidence_id,
                evidence_group.as_str(),
                evidence_ref.relationship,
                failure
            ));
        }
    }
    if !opening_receipt_valid {
        missing_prerequisites.push(
            "opening_interface_down_transition_not_semantically_validated_against_exact_durable_receipt".into(),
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
    // durable historical authority. A collision at the management-address/
    // interface lookup key must never disclose another device or scope's
    // operational value, observation identity, authority position or typed
    // metric document. Unauthorized projections are reduced to an explicit
    // disposition before any evidence consumption or digest construction.
    let interface_id = format!(
        "{}:{}",
        crate::registry::strip_port(target.primary_ip()),
        episode.interface_name
    );
    let projection = read_interface_projection(store, interface_id.clone()).await?;
    let projection_exact = projection.found
        && projection.device_identity == subject.device_identity
        && projection.observation_scope == subject.scope;
    let projection_json = if projection_exact {
        json!({
            "interface_id": interface_id,
            "found": true,
            "projection_disposition": "exactly_bound_to_authorized_episode_subject",
            "oper_status": projection.oper_status,
            "current_state_semantics": "latest_projection_context_not_failure_time_proof",
            "canonical_identity_exact": true,
            "observation_id": projection.observation_id,
            "authority_epoch": projection.authority_epoch.to_string(),
            "authority_instance": projection.authority_instance.to_string(),
            "collector_session_generation": projection.collector_session_generation.to_string(),
            "execution_generation": projection.execution_generation.to_string()
        })
    } else {
        json!({
            "interface_id": interface_id,
            "found": projection.found,
            "projection_disposition": if projection.found {
                "present_but_unavailable_conflicting_or_unpositioned_identity"
            } else {
                "unavailable"
            },
            "current_state_semantics": "operational_values_withheld_not_failure_time_proof",
            "canonical_identity_exact": false,
            "foreign_evidence_content": "withheld_not_authorized_for_episode_subject"
        })
    };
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
            "current interface projection is absent, legacy/unpositioned, conflicting, or not exactly bound to the episode canonical subject; operational content was not consumed".into(),
        );
    }

    // Typed metric interval linkage. Typed contents are consumed only after
    // the projection has been exactly bound to the authorized canonical device
    // and operational scope. The persisted document retains only latest
    // projections, so older interval refs may be absent; absence is coverage
    // loss, not contradictory evidence.
    let (typed_raw_sha, typed_doc) = if !projection_exact {
        (
            "not_consumed_unauthorized_conflicting_or_unpositioned_projection".to_string(),
            None,
        )
    } else if projection.typed_metrics_json.is_empty() {
        ("absent".to_string(), None)
    } else {
        (
            sha256_text(&[&projection.typed_metrics_json]),
            serde_json::from_str::<JsonValue>(&projection.typed_metrics_json).ok(),
        )
    };
    input_digests.push(format!("typed_projection:{typed_raw_sha}"));
    let total_metric_refs = refs
        .iter()
        .filter(|(r, _)| r.kind == EvidenceKind::MetricInterval)
        .count();
    if total_metric_refs > MAX_METRIC_REFS {
        coverage_limitations.push(format!(
            "episode typed metric references exceed the investigation join bound: {total_metric_refs}>{MAX_METRIC_REFS}; omitted references are explicit coverage loss"
        ));
    }
    let metric_refs: Vec<_> = refs
        .iter()
        .filter(|(r, _)| r.kind == EvidenceKind::MetricInterval)
        .take(MAX_METRIC_REFS)
        .copied()
        .collect();
    let mut exact_metric_links = 0usize;
    let mut contradictory_metric_links = 0usize;
    let mut missing_metric_links = 0usize;
    let mut malformed_metric_projection = false;
    let mut metric_digest_parts = vec![format!(
        "reference-population:total={total_metric_refs}:evaluated={}:truncated={}:projection={}",
        metric_refs.len(),
        total_metric_refs.saturating_sub(metric_refs.len()),
        typed_raw_sha
    )];
    if projection_exact && !projection.typed_metrics_json.is_empty() && typed_doc.is_none() {
        malformed_metric_projection = true;
        counterevidence.push(json!({
            "class": "typed_metric_projection_malformed",
            "join_qualification": "exactly_bound_projection_document_does_not_decode"
        }));
    }
    for (evidence_ref, evidence_group) in metric_refs.iter().copied() {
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
                let item = json!({
                    "class": if evidence_group == EpisodeEvidenceGroup::Contradictory {
                        "typed_interface_metric_interval_contradictory_evidence"
                    } else {
                        "typed_interface_metric_interval"
                    },
                    "evidence_id": evidence_ref.evidence_id,
                    "episode_evidence_group": evidence_group.as_str(),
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
                    "join_qualification": if evidence_group == EpisodeEvidenceGroup::Contradictory {
                        "exact_interval_preserves_original_contradictory_episode_relationship"
                    } else {
                        "exact_finalized_historical_interval_id_revision_authority_and_temporal_match"
                    }
                });
                if evidence_group == EpisodeEvidenceGroup::Contradictory {
                    contradictory_metric_links += 1;
                    counterevidence.push(item);
                } else {
                    supporting_evidence.push(item);
                }
                metric_digest_parts.push(format!(
                    "metric-evaluation:{}:{}:{}:validated:{}",
                    evidence_ref.evidence_id,
                    evidence_group.as_str(),
                    evidence_ref.relationship,
                    evidence_ref.evidence_revision
                ));
            } else {
                contradictory_metric_links += 1;
                let failure = validation.err().unwrap_or_else(|| "unknown".into());
                counterevidence.push(json!({
                    "class": "typed_metric_interval_identity_mismatch",
                    "evidence_id": evidence_ref.evidence_id,
                    "episode_evidence_group": evidence_group.as_str(),
                    "relationship": evidence_ref.relationship,
                    "validation_failure": failure,
                    "join_qualification": "same_interval_id_not_exact_episode_evidence_revision_authority_or_temporal_match"
                }));
                metric_digest_parts.push(format!(
                    "metric-evaluation:{}:{}:{}:invalid:{}",
                    evidence_ref.evidence_id,
                    evidence_group.as_str(),
                    evidence_ref.relationship,
                    failure
                ));
            }
        } else {
            missing_metric_links += 1;
            let disposition = if !projection_exact {
                "not_evaluated_projection_not_exactly_bound"
            } else if malformed_metric_projection {
                "unavailable_projection_malformed"
            } else {
                "not_retained_in_latest_projection"
            };
            coverage_limitations.push(format!(
                "typed metric interval {} is unavailable for exact investigation linkage ({disposition})",
                evidence_ref.evidence_id
            ));
            metric_digest_parts.push(format!(
                "metric-evaluation:{}:{}:{}:missing:{disposition}",
                evidence_ref.evidence_id,
                evidence_group.as_str(),
                evidence_ref.relationship
            ));
        }
    }
    if !metric_refs.is_empty() && exact_metric_links == 0 {
        coverage_limitations.push(
            "episode references typed metric intervals but none remain exactly linkable in the latest persisted projection".into(),
        );
    }
    metric_digest_parts.sort();
    input_digests.push(format!(
        "typed_metric_evaluations:{}",
        sha256_text(
            &metric_digest_parts
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
        )
    ));
    let typed_metric_outcome = if total_metric_refs == 0 {
        "not_applicable"
    } else if total_metric_refs > MAX_METRIC_REFS {
        "truncated"
    } else if malformed_metric_projection {
        "malformed"
    } else if exact_metric_links == metric_refs.len() && contradictory_metric_links == 0 {
        "present_and_validated"
    } else if contradictory_metric_links > 0 {
        "present_but_contradictory"
    } else if missing_metric_links > 0 {
        "missing"
    } else {
        "unavailable_acquisition_or_storage_failed"
    };

    // OI-5 temporal reconciliation for the same episode, when present. The
    // exact serialized episode key is a storage prefilter only: every returned
    // row is still decoded and semantically validated below. Applying it before
    // ORDER BY/LIMIT prevents unrelated reconciliation rows from changing this
    // episode's bounded-scan completeness or identity.
    let episode_id_needle = format!(
        "\"episode_id\":{}",
        serde_json::to_string(&episode.episode_id)
            .context("encode exact OI-5 episode scan prefilter")?
    );
    let mut oi5_rows = store
        .read_detection_rule_for_device_identity_containing(
            crate::temporal_reconciliation_service::OI5_RECONCILIATION_RULE_ID.into(),
            canonical_device.clone(),
            episode_id_needle,
            MAX_OI5_ROWS_SCANNED + 1,
        )
        .await
        .context("query OI-5 reconciliation evidence")?;
    let oi5_rows_scanned_truncated = oi5_rows.len() > MAX_OI5_ROWS_SCANNED as usize;
    if oi5_rows_scanned_truncated {
        coverage_limitations.push(format!(
            "OI-5 reconciliation row scan hit the investigation bound of {MAX_OI5_ROWS_SCANNED}; rows outside the bounded scan are explicit coverage loss"
        ));
        oi5_rows.truncate(MAX_OI5_ROWS_SCANNED as usize);
    }
    let selected_oi5: Option<(
        String,
        crate::temporal_topology_reconciliation::TemporalReconciliationResult,
    )>;
    let episode_revision_result =
        crate::temporal_topology_reconciliation::episode_evidence_revision(&episode);
    if let Err(err) = episode_revision_result.as_ref() {
        if err.reason_code == "oi4_episode_reference_schema_incomplete" {
            missing_prerequisites.push(
                "oi4_episode_references_are_legacy_or_incomplete_for_current_revision_contract"
                    .into(),
            );
        } else {
            counterevidence.push(json!({
                "class": "oi4_episode_revision_calculation_failed",
                "reason_code": err.reason_code,
                "join_qualification": "episode_revision_identity_cannot_be_established"
            }));
        }
    }
    let expected_episode_revision = episode_revision_result.ok();
    let mut matching_oi5_digests = Vec::new();
    let mut valid_candidates = Vec::new();
    let mut invalid_oi5_candidates = 0usize;
    for row in oi5_rows {
        let Ok(result) = serde_json::from_str::<
            crate::temporal_topology_reconciliation::TemporalReconciliationResult,
        >(&row.features_json) else {
            invalid_oi5_candidates += 1;
            // Malformed rows may only affect identity as a sanitized candidate
            // class. Their storage identifiers and unparsed content are not
            // positively bound to this subject and must not become evidence
            // material in diagnostics or identity input.
            matching_oi5_digests.push("malformed_candidate".into());
            continue;
        };
        if result.episode_id != episode.episode_id {
            continue;
        }
        let valid = expected_episode_revision.as_ref().is_some_and(|expected| {
            result.schema_version
                == crate::temporal_topology_reconciliation::TEMPORAL_RECONCILIATION_SCHEMA_VERSION
                && row.id == result.reconciliation_id
                && result.episode_evidence_revision == *expected
                && result.canonical_subject == encoded_subject
                && result.device_address == crate::registry::strip_port(target.primary_ip())
                && result.interface_name == episode.interface_name
                && result.dependency.operational_scope == subject.scope
                && result.dependency.canonical_device == canonical_device
                && result.dependency.interface_name == episode.interface_name
        });
        if valid {
            // Valid rows are exactly bound to the authorized subject, so their
            // immutable content digest may participate in identity. Invalid or
            // mismatched rows contribute only their sanitized validation
            // disposition, never foreign scope/device content.
            matching_oi5_digests.push(format!(
                "{}:validated:{}",
                result.reconciliation_id,
                sha256_text(&[&row.features_json])
            ));
            valid_candidates.push((row.id, result));
        } else {
            invalid_oi5_candidates += 1;
            matching_oi5_digests.push("invalid_identity_or_revision_candidate".into());
            counterevidence.push(json!({
                "class": "oi5_reconciliation_identity_or_episode_revision_mismatch",
                "detection_id": "withheld_not_positively_bound",
                "reconciliation_id": "withheld_not_positively_bound",
                "join_qualification": if expected_episode_revision.is_none() {
                    "episode_reference_schema_incomplete_current_revision_not_computable"
                } else {
                    "same_episode_row_not_exact_schema_identity_revision_subject_device_or_dependency_match"
                },
                "foreign_or_historical_content": "withheld_not_positively_bound"
            }));
        }
    }
    // Deterministic equal-time candidate selection: ordering from the storage
    // surface is never identity-bearing. The lexicographically smallest stable
    // reconciliation identity wins, with deserialization already exact; equal
    // immutable ids cannot carry conflicting content because publication fails
    // closed at the write boundary.
    valid_candidates.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.reconciliation_id.cmp(&right.1.reconciliation_id))
    });
    selected_oi5 = valid_candidates.into_iter().next();
    matching_oi5_digests.sort();
    input_digests.push(if oi5_rows_scanned_truncated {
        format!("oi5_scan:truncated_at_bound:{MAX_OI5_ROWS_SCANNED}")
    } else {
        "oi5_scan:complete_within_bound".into()
    });
    if matching_oi5_digests.is_empty() {
        input_digests.push(if expected_episode_revision.is_none() {
            "oi5_result:not_evaluated_episode_revision_schema_incomplete".into()
        } else {
            "oi5_result:absent".into()
        });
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
    let oi5_outcome = if selected_oi5.is_some() {
        "present_and_validated"
    } else if oi5_rows_scanned_truncated {
        "truncated"
    } else if expected_episode_revision.is_none() {
        "unavailable_historical_qualification_incomplete"
    } else if invalid_oi5_candidates > 0 {
        "present_but_contradictory"
    } else {
        "missing"
    };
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
    // shadow evidence only. Local acquisition time is not remote event time,
    // canonical device identity is not acquisition-authority continuity, and
    // neither installed nor FIB source flags are independently observed
    // forwarding or measured reachability evidence.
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
    let mut native_capture_time_ns = 0i64;
    let mut native_identity_validated = false;
    let mut native_capture_time_compatible = false;
    let native_outcome: &'static str;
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
            native_identity_validated = identity_verified;
            if !identity_verified {
                counterevidence.push(json!({
                    "class": "native_route_identity_not_positively_verified",
                    "storage_identity_class": storage_class,
                    "foreign_or_legacy_evidence_content": "withheld_not_positively_bound"
                }));
                input_digests.push(format!(
                    "native_route_observation:unverified:{storage_class}"
                ));
                native_outcome = "present_but_contradictory";
                json!({
                    "available": true,
                    "native_route_shadow_evidence_available": true,
                    "storage_identity_class": storage_class,
                    "canonical_identity_validated": false,
                    "evidence_content": "withheld_unverified_or_legacy_identity",
                    "capture_time_qualification": "not_evaluated_identity_unverified",
                    "capture_time_compatible": false,
                    "route_resolution": "not_evaluated_identity_unverified",
                    "installed_forwarding_established": false,
                    "measured_reachability_established": false
                })
            } else {
                native_capture_time_ns = observation.captured_at_ns;
                let source_provenance = observation
                    .routing_identity
                    .as_ref()
                    .map(|identity| identity.source_provenance.clone())
                    .unwrap_or_else(|| "missing".into());
                let temporal_qualification = native_temporal_qualification(
                    observation.capture_started_at_ns,
                    observation.captured_at_ns,
                    &episode,
                    &source_provenance,
                );
                native_capture_time_compatible = temporal_qualification
                    == "compatible_capture_interval_entirely_within_witnessed_failure_interval_shared_synthetic_time_model";
                let capture_has_incomplete_fields =
                    !observation.capture.missing_or_invalid_fields.is_empty()
                        || !observation.capture.unparsed_fields.is_empty()
                        || observation.capture.routes.iter().any(|route| {
                            !route.missing_or_invalid_fields.is_empty()
                                || !route.unparsed_fields.is_empty()
                                || route
                                    .next_hops
                                    .iter()
                                    .any(|nh| !nh.missing_or_invalid_fields.is_empty())
                        });
                let population_completeness = if capture_has_incomplete_fields {
                    "incomplete_or_malformed_route_population_evidence"
                } else {
                    "completeness_not_positively_established_by_shadow_capture_contract"
                };
                let resolution = crate::native_routes::resolve_native_next_hop(
                    &observation.capture.routes,
                    &request.vrf,
                    &destination_text,
                );
                let terminal_contains_failed_interface = resolution
                    .terminal_interfaces
                    .iter()
                    .any(|interface| interface == &episode.interface_name);
                let native_encoded = serde_json::to_string(&observation)
                    .context("encode native observation for deterministic input identity")?;
                input_digests.push(format!(
                    "native_route_observation:{}",
                    sha256_text(&[&native_encoded])
                ));
                supporting_evidence.push(json!({
                    "class": "native_route_shadow_observation",
                    "observation_identity": observation.routing_identity.as_ref().map(crate::enrichment::native_routes::observation_identity_key),
                    "capture_id": observation.routing_identity.as_ref().map(|i| i.capture_id.clone()),
                    "source_provenance": source_provenance,
                    "join_qualification": "canonical_inventory_identity_verified_shadow_acquisition_not_forwarding_proof"
                }));
                if capture_has_incomplete_fields {
                    coverage_limitations.push(
                        "native route shadow capture contains missing, invalid or unparsed route-population fields; route absence and resolution are incomplete evidence".into(),
                    );
                    native_outcome = "malformed";
                } else if native_capture_time_compatible {
                    native_outcome = "present_and_validated";
                } else {
                    native_outcome = "present_but_temporally_unqualified";
                }
                json!({
                    "available": true,
                    "native_route_shadow_evidence_available": true,
                    "storage_identity_class": storage_class,
                    "canonical_identity_validated": true,
                    "stable_external_inventory_identity": crate::enrichment::native_routing::has_stable_external_identity(target),
                    "acquisition_provenance": source_provenance,
                    "synthetic_control_evidence": observation.routing_identity.as_ref().is_some_and(|i| i.source_provenance == crate::enrichment::native_routing::PROVENANCE_SYNTHETIC_CONTROL),
                    "capture_started_at_ns": observation.capture_started_at_ns.to_string(),
                    "capture_completed_at_ns": observation.captured_at_ns.to_string(),
                    "capture_time_domain": "local_acquisition_clock_not_remote_event_time",
                    "capture_time_qualification": temporal_qualification,
                    "capture_time_compatible": native_capture_time_compatible,
                    "route_population_completeness": population_completeness,
                    "destination": destination_text,
                    "vrf": request.vrf,
                    "afi_safi": afi,
                    "resolution": resolution,
                    "failed_interface_in_terminal_interfaces": terminal_contains_failed_interface,
                    "route_resolution_scope": "bounded_recursive_logical_resolution_within_requested_vrf_and_address_family_only",
                    "installed_forwarding_established": false,
                    "measured_reachability_established": false,
                    "forwarding_verification": "not_established_by_native_route_shadow_evidence",
                    "reachability_verification": "not_measured_in_this_milestone",
                    "route_absence_semantics": "absence_in_shadow_capture_is_not_evidence_of_device_route_absence_unless_capture_completeness_is_positively_established"
                })
            }
        }
        Err(err) => {
            let text = format!("{err:#}");
            let storage_failure = !text.contains("native_route_evidence_unavailable");
            input_digests.push(if storage_failure {
                "native_route_observation:unavailable_storage_or_validation_failed".into()
            } else {
                "native_route_observation:absent".into()
            });
            missing_prerequisites.push(if storage_failure {
                "native_route_shadow_evidence_unavailable_acquisition_or_storage_failed".into()
            } else {
                "native_route_shadow_evidence_unavailable".into()
            });
            native_outcome = if storage_failure {
                "unavailable_acquisition_or_storage_failed"
            } else {
                "missing"
            };
            json!({
                "available": false,
                "native_route_shadow_evidence_available": false,
                "qualification": if storage_failure {
                    "unavailable_acquisition_or_storage_failed_not_evidence_of_forwarding_or_reachability_state"
                } else {
                    "unavailable_not_evidence_of_forwarding_or_reachability_state"
                },
                "canonical_identity_validated": false,
                "capture_time_compatible": false,
                "installed_forwarding_established": false,
                "measured_reachability_established": false,
                "forwarding_verification": "not_established_by_native_route_shadow_evidence",
                "reachability_verification": "not_measured_in_this_milestone"
            })
        }
    };
    if native_identity_validated && !native_capture_time_compatible {
        coverage_limitations.push(
            "native route shadow capture timing is not positively aligned with the episode transition time domain; it remains contextual shadow evidence".into(),
        );
    }
    coverage_limitations.push(
        "no independently observed installed forwarding plane or measured reachability evidence is available in this milestone".into(),
    );

    input_digests.sort();
    let input_digest_material = input_digests.join("\n");
    let investigation_id = format!(
        "oi6-investigation-v1-{}",
        sha256_text(&[
            OI6_INVESTIGATION_SCHEMA,
            &encoded_subject,
            &episode.interface_name,
            &destination_text,
            &request.vrf,
            afi,
            &input_digest_material,
        ])
    );

    let failure_witness_qualification = if opening_receipt_valid {
        "interface_down_transition_witnessed_by_exact_durable_receipt"
    } else if opening_down_state_observed_not_transition {
        "interface_down_state_observed_without_witnessed_up_to_down_transition"
    } else {
        "interface_failure_transition_not_positively_witnessed_by_available_durable_receipt"
    };
    let route_relationship = if !native_json["available"].as_bool().unwrap_or(false) {
        "unavailable"
    } else if !native_json["canonical_identity_validated"]
        .as_bool()
        .unwrap_or(false)
    {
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

    let interface_receipt_outcome = if total_interface_refs == 0 {
        "missing"
    } else if total_interface_refs > MAX_INTERFACE_REFS {
        "truncated"
    } else if opening_receipt_valid
        && contradictory_interface_receipts == 0
        && missing_interface_receipts == 0
        && validated_interface_receipts == interface_refs.len()
    {
        "present_and_validated"
    } else if contradictory_interface_receipts > 0 {
        "present_but_contradictory"
    } else if missing_interface_receipts > 0 {
        "missing"
    } else {
        "unavailable_acquisition_or_storage_failed"
    };
    if total_metric_refs > 0 && typed_metric_outcome != "present_and_validated" {
        missing_prerequisites
            .push("referenced_typed_metric_interval_evidence_is_not_completely_validated".into());
    }
    if !native_identity_validated {
        // Exact native shadow evidence is part of this bounded scenario. Its
        // absence or unverified identity makes the chain incomplete, but its
        // temporal uncertainty does not fabricate forwarding evidence.
        if !missing_prerequisites
            .iter()
            .any(|item| item.starts_with("native_route_shadow_evidence"))
        {
            missing_prerequisites
                .push("native_route_shadow_evidence_not_positively_identity_validated".into());
        }
    }
    let mandatory_evidence_complete = opening_receipt_disposition == "present_and_validated"
        && interface_receipt_outcome == "present_and_validated"
        && oi5_outcome == "present_and_validated"
        && (total_metric_refs == 0 || typed_metric_outcome == "present_and_validated")
        && native_outcome == "present_and_validated";
    let outcome = if mandatory_evidence_complete {
        "completed_bounded_temporal_evidence_chain"
    } else {
        "completed_incomplete_evidence_chain"
    };
    let evidence_class_outcomes = json!({
        "opening_interface_receipt": opening_receipt_disposition,
        "interface_receipt_references": interface_receipt_outcome,
        "typed_metric_intervals": typed_metric_outcome,
        "oi5_temporal_reconciliation": oi5_outcome,
        "native_route_shadow_capture": native_outcome,
        "installed_forwarding_plane": "not_applicable_not_established_in_this_milestone",
        "measured_reachability": "not_applicable_not_measured_in_this_milestone",
        "outcome_vocabulary": [
            "present_and_validated",
            "present_but_contradictory",
            "present_but_temporally_unqualified",
            "missing",
            "evicted",
            "truncated",
            "not_applicable",
            "malformed",
            "unavailable_acquisition_or_storage_failed",
            "unavailable_historical_qualification_incomplete"
        ]
    });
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
    // Native capture completion is local acquisition time, not episode event
    // time; it is exposed in its own domain and is never folded into the
    // remote/source-event latest-input timestamp.
    let _ = native_capture_time_ns;

    let result = json!({
        "schema_version": OI6_INVESTIGATION_SCHEMA,
        "investigation_id": investigation_id,
        "episode_id": episode.episode_id,
        "canonical_subject": encoded_subject,
        "device_identity": canonical_device,
        "device_address": target.primary_ip(),
        "interface_name": episode.interface_name,
        "request": {
            "destination": destination_text,
            "vrf": request.vrf,
            "afi_safi": afi
        },
        "outcome": outcome,
        "evidence_class_outcomes": evidence_class_outcomes,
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
        "native_route_shadow_evidence": native_json,
        "logical_path_boundary": "oi5 logical SPF/path consequences are calculated advertised-topology consequences only, not installed forwarding or measured reachability",
        "selected_route_relationship": route_relationship,
        "supporting_evidence": bounded_json_items(supporting_evidence),
        "counterevidence": bounded_json_items(counterevidence),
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
    // immutable publication inside the graph store's serialized blocking write
    // transaction. No async mutex spans this cancellation-sensitive boundary:
    // once dispatched, the same write owner performs the idempotence check,
    // population admission and insertion before releasing the graph write lock.
    let features_json =
        serde_json::to_string(&result).context("encode OI-6 investigation result")?;
    let now = crate::graph::common::now_ns();
    store
        .write_detection_with_identity_population_limit(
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
            canonical_device,
            MAX_PERSISTED_INVESTIGATIONS_PER_DEVICE,
        )
        .await
        .context("persist deterministic failure investigation")?;
    Ok(result)
}
