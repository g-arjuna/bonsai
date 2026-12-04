//! OI-5 production-path pending reconciliation worker and persistence surface.
//!
//! Episodes are consumed from the already persisted OI-4 DetectionEvent surface.
//! Historical IGP inputs come only from immutable temporal retention snapshots.
//! Missing or evicted history remains pending/incomplete; current mutable IGP
//! state is never borrowed as a substitute baseline.

use crate::enrichment::igp::IGP_FRR_ACQUISITION_PROFILE;
use crate::event_time_correlation::OperationalEpisode;
use crate::graph::{ConfigItemDeleteContract, ConfigItemRecord, GraphStore};
use crate::igp::IgpProtocol;
use crate::igp_topology::LogicalTopologyScope;
use crate::telemetry::CanonicalOperationalSubject;
use crate::temporal_igp_retention::{
    GLOBAL_GAP_EVICTION_SCOPE_KEY, TemporalIgpRetentionConfig, read_retention_index,
    read_temporal_snapshot, select_before_after,
};
use crate::temporal_topology_reconciliation::{
    BmpControlEvidence, ClockAlignment, TemporalReconciliationInput, TemporalReconciliationPolicy,
    TemporalReconciliationResult, reconcile_temporal_topology,
};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{BufRead, Read};
use std::sync::Arc;

pub const OI5_RECONCILIATION_RULE_ID: &str = "oi5_temporal_topology_reconciliation";
pub const OI5_PENDING_CONFIG_CLASS: &str = "oi5_temporal_reconciliation_state";
pub const OI5_PENDING_SCHEMA: &str = "oi5-pending-reconciliation-v1";
pub const MAX_EPISODES_PER_SWEEP: u32 = 64;
pub const MAX_BMP_JOURNAL_CONTROL_SCAN_LINES: usize = 100_000;
pub const MAX_BMP_JOURNAL_CONTROL_RECORD_BYTES: usize = 1024 * 1024;
pub const MAX_BMP_JOURNAL_CONTROL_SCAN_BYTES: u64 = 64 * 1024 * 1024;
pub const OI5_DISCOVERY_CURSOR_CLASS: &str = "oi5_temporal_episode_discovery_cursor";
pub const OI5_DISCOVERY_CURSOR_ID: &str = "oi5-temporal-episode-discovery-cursor-v1";
pub const OI5_DISCOVERY_PAGE_SIZE: u32 = 16;
pub const MAX_OI5_PENDING_STATES_PER_SWEEP: u32 = 256;
pub const MAX_OI5_PENDING_ADMITTED_STATES: u64 = 1024;
pub const OI5_TERMINAL_STATE_RETENTION_NS: i64 = 24 * 60 * 60 * 1_000_000_000;
pub const OI5_MALFORMED_DISCOVERY_ACCOUNTING_CLASS: &str =
    "oi5_temporal_malformed_discovery_accounting";
pub const OI5_MALFORMED_DISCOVERY_ACCOUNTING_ID: &str = "oi5-malformed-discovery-accounting-v1";
pub const OI5_MALFORMED_DISCOVERY_ACCOUNTING_SCHEMA: &str = "oi5-malformed-discovery-accounting-v1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Oi5ReconciliationState {
    pub schema_version: String,
    pub state_id: String,
    pub episode_id: String,
    pub episode_evidence_key: String,
    pub canonical_subject: String,
    pub interface_name: String,
    pub status: String,
    pub created_at_ns: i64,
    pub updated_at_ns: i64,
    pub deadline_at_ns: i64,
    pub before_snapshot_id: Option<String>,
    pub after_snapshot_id: Option<String>,
    pub reconciliation_id: Option<String>,
    pub missing_prerequisites: Vec<String>,
    pub last_error: Option<String>,
    #[serde(default)]
    pub retry_count: u32,
    #[serde(default)]
    pub next_retry_at_ns: i64,
}

fn stable_id(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part.as_bytes());
        h.update([0]);
    }
    hex::encode(h.finalize())
}

pub fn reconciliation_state_id(episode_id: &str) -> String {
    format!("oi5-state-{}", stable_id(&[episode_id]))
}

fn state_is_terminal(status: &str) -> bool {
    matches!(
        status,
        "completed" | "completed_incomplete" | "expired_analysis_window" | "failed_closed"
    )
}

fn state_item(state: &Oi5ReconciliationState) -> Result<ConfigItemRecord> {
    Ok(ConfigItemRecord {
        id: state.state_id.clone(),
        config_class: OI5_PENDING_CONFIG_CLASS.into(),
        vendor: "frr".into(),
        name: state.episode_id.clone(),
        version: "1".into(),
        content_json: serde_json::to_string(state)?,
        // Enabled rows are the bounded recovery work queue. Terminal rows stay
        // queryable by exact key but are excluded from pending-state scans.
        enabled: !state_is_terminal(&state.status),
        created_by: "oi5-reconciliation-worker".into(),
    })
}

pub async fn write_reconciliation_state(
    store: &GraphStore,
    state: &Oi5ReconciliationState,
) -> Result<()> {
    store.upsert_config_item(state_item(state)?).await
}

pub async fn read_reconciliation_state(
    store: &GraphStore,
    episode_id: &str,
) -> Result<Option<Oi5ReconciliationState>> {
    let id = reconciliation_state_id(episode_id);
    let Some(item) = store.get_config_item(&id).await? else {
        return Ok(None);
    };
    if item.config_class != OI5_PENDING_CONFIG_CLASS {
        bail!("OI-5 reconciliation state storage-class collision")
    }
    let state: Oi5ReconciliationState = serde_json::from_str(&item.content_json)?;
    if state.schema_version != OI5_PENDING_SCHEMA {
        bail!("OI-5 reconciliation state schema mismatch")
    }
    Ok(Some(state))
}

fn infer_ospfv2_scope(
    before: &crate::temporal_topology_reconciliation::IgpTemporalPopulation,
    episode: &OperationalEpisode,
) -> Result<LogicalTopologyScope, String> {
    let mut scopes =
        BTreeMap::<(String, Option<String>, Option<String>, Option<String>), usize>::new();
    for adjacency in &before.adjacencies {
        if adjacency.protocol != IgpProtocol::Ospfv2
            || adjacency.canonical_device.as_deref() != Some(before.canonical_device.as_str())
            || adjacency.local_interface_name.as_deref() != Some(episode.interface_name.as_str())
        {
            continue;
        }
        let key = (
            adjacency.network_namespace.clone(),
            adjacency.network_instance.clone(),
            adjacency.protocol_instance.clone(),
            adjacency
                .ospf
                .as_ref()
                .and_then(|ospf| ospf.area_id.clone()),
        );
        *scopes.entry(key).or_default() += 1;
    }
    if scopes.len() != 1 {
        return Err(format!(
            "ospfv2 dependency scope is absent or ambiguous ({} scope candidates)",
            scopes.len()
        ));
    }
    let Some(((namespace, network_instance, protocol_instance, area), _)) =
        scopes.into_iter().next()
    else {
        return Err("ospfv2 dependency scope unexpectedly unavailable".into());
    };
    if area.is_none() {
        return Err("ospfv2 dependency area is unestablished".into());
    }
    Ok(LogicalTopologyScope {
        protocol: IgpProtocol::Ospfv2,
        network_namespace: namespace,
        network_instance,
        protocol_instance,
        area,
        level: None,
        topology_id: None,
    })
}

/// Conservative BMP session negative control from the durable BMP journal.
/// Positive stability requires exact trusted device identity, peer-up evidence
/// before the interval, continuing session evidence after it, and no positively
/// mapped peer-down/termination/transport discontinuity inside the interval.
/// Route/forwarding/service stability is explicitly out of scope.
pub fn bmp_control_from_journal(
    path: &std::path::Path,
    canonical_device: &str,
    interval_start_ns: i64,
    interval_end_ns: i64,
) -> BmpControlEvidence {
    let unknown = |reason: &str| BmpControlEvidence::unknown(reason);
    let Ok(file) = std::fs::File::open(path) else {
        return unknown("bmp journal unavailable");
    };
    if interval_start_ns <= 0 || interval_end_ns < interval_start_ns {
        return unknown("bmp control interval is malformed");
    }

    #[derive(Default)]
    struct PeerObservation {
        session_key: String,
        routing_scope: String,
        before_peer_up: Vec<String>,
        after_activity: Vec<String>,
        interval_activity: Vec<String>,
        contradictory: Vec<String>,
    }

    fn bounded_push(values: &mut Vec<String>, value: String) {
        if values.len() < 8 {
            values.push(value);
        }
    }

    fn json_component(value: Option<&serde_json::Value>) -> String {
        value
            .map(|value| serde_json::to_string(value).unwrap_or_else(|_| "null".into()))
            .unwrap_or_else(|| "null".into())
    }

    let mut reader = std::io::BufReader::new(file);
    let mut peers = BTreeMap::<String, PeerObservation>::new();
    let mut session_terminations = Vec::<(String, String)>::new();
    let mut transport_disconnects = Vec::<(String, String)>::new();
    let mut unqualified_mapped_lines = 0usize;
    let mut non_default_scope_lines = 0usize;
    let mut peer_identity_overflow = false;
    let mut first_ns = None::<i64>;
    let mut last_ns = None::<i64>;
    let mut scan_truncated = false;
    let mut malformed_or_unreadable_records = 0usize;
    let mut missing_session_epoch_records = 0usize;

    let mut line_index = 0usize;
    let mut scanned_bytes = 0u64;
    loop {
        if line_index >= MAX_BMP_JOURNAL_CONTROL_SCAN_LINES {
            scan_truncated = true;
            break;
        }
        if scanned_bytes >= MAX_BMP_JOURNAL_CONTROL_SCAN_BYTES {
            scan_truncated = true;
            break;
        }
        let mut line = String::new();
        // `Take` is deliberately re-created for every record so `read_line`
        // can never allocate the complete oversized line before validation.
        // The two-byte slack permits the newline itself while still making an
        // over-limit record positively observable.
        let read_result = {
            let mut limited = (&mut reader).take((MAX_BMP_JOURNAL_CONTROL_RECORD_BYTES + 2) as u64);
            limited.read_line(&mut line)
        };
        let Ok(bytes_read) = read_result else {
            malformed_or_unreadable_records = malformed_or_unreadable_records.saturating_add(1);
            scan_truncated = true;
            break;
        };
        if bytes_read == 0 {
            break;
        }
        scanned_bytes = scanned_bytes.saturating_add(bytes_read as u64);
        if line.len() > MAX_BMP_JOURNAL_CONTROL_RECORD_BYTES {
            malformed_or_unreadable_records = malformed_or_unreadable_records.saturating_add(1);
            scan_truncated = true;
            break;
        }
        line_index = line_index.saturating_add(1);
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
            malformed_or_unreadable_records = malformed_or_unreadable_records.saturating_add(1);
            continue;
        };
        let line_no = line_index;
        if value.get("record_kind").is_some() {
            let speaker = value
                .get("speaker_addr")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let exporter = value
                .get("exporter_instance")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let epoch = value.get("session_epoch").and_then(|v| v.as_u64());
            let ts = value
                .get("disconnected_at")
                .and_then(|v| v.as_str())
                .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
                .and_then(|t| t.timestamp_nanos_opt())
                .unwrap_or(0);
            let key = format!(
                "{speaker}|{exporter}|{}",
                epoch
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "unknown".into())
            );
            if ts >= interval_start_ns
                && ts <= interval_end_ns
                && transport_disconnects.len() < 4096
            {
                transport_disconnects.push((
                    key,
                    format!("bmp-journal-line-{line_no}-transport-disconnect"),
                ));
            }
            continue;
        }

        if value.get("device_id").and_then(|v| v.as_str()) != Some(canonical_device) {
            continue;
        }
        let received = value
            .get("received_at")
            .and_then(|v| v.as_str())
            .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
            .and_then(|t| t.timestamp_nanos_opt())
            .unwrap_or(0);
        if received <= 0 {
            continue;
        }
        first_ns = Some(first_ns.map_or(received, |old| old.min(received)));
        last_ns = Some(last_ns.map_or(received, |old| old.max(received)));

        let speaker = value
            .get("speaker_addr")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let exporter_instance = value
            .get("exporter_instance")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let session_epoch = value.get("session_epoch").and_then(|v| v.as_u64());
        if session_epoch.is_none() {
            missing_session_epoch_records = missing_session_epoch_records.saturating_add(1);
            continue;
        }
        let session_key = format!(
            "{speaker}|{exporter_instance}|{}",
            session_epoch
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".into())
        );
        let id = value
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let reference = format!("bmp-journal-line-{line_no}-{id}");
        let msg_type = value
            .pointer("/payload/type")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        if msg_type == "termination" {
            if received >= interval_start_ns && received <= interval_end_ns {
                session_terminations.push((session_key, reference));
            }
            continue;
        }
        let Some(header) = value.pointer("/payload/peer_header") else {
            continue;
        };
        let authoritative_exporter = exporter_instance.starts_with("vexp:");
        if !authoritative_exporter {
            unqualified_mapped_lines = unqualified_mapped_lines.saturating_add(1);
            continue;
        }
        let zero_distinguisher = header
            .get("peer_distinguisher")
            .and_then(|v| v.as_array())
            .is_some_and(|bytes| {
                bytes.len() == 8 && bytes.iter().all(|byte| byte.as_u64() == Some(0))
            });
        let global_peer = header.get("peer_type").and_then(|v| v.as_str())
            == Some("GlobalInstance")
            && zero_distinguisher
            && header
                .get("peer_address")
                .and_then(|v| v.as_str())
                .is_some_and(|address| address != "0.0.0.0" && address != "::");
        if !global_peer {
            non_default_scope_lines = non_default_scope_lines.saturating_add(1);
            continue;
        }

        let peer_identity = json_component(Some(&serde_json::json!({
            "peer_type": header.get("peer_type").cloned().unwrap_or(serde_json::Value::Null),
            "peer_distinguisher": header.get("peer_distinguisher").cloned().unwrap_or(serde_json::Value::Null),
            "peer_address": header.get("peer_address").cloned().unwrap_or(serde_json::Value::Null),
            "peer_as": header.get("peer_as").cloned().unwrap_or(serde_json::Value::Null),
            "peer_bgp_id": header.get("peer_bgp_id").cloned().unwrap_or(serde_json::Value::Null),
        })));
        let peer_key = format!("{session_key}|peer|{peer_identity}");
        if !peers.contains_key(&peer_key) && peers.len() >= 128 {
            peer_identity_overflow = true;
            continue;
        }
        let observation = peers.entry(peer_key).or_insert_with(|| PeerObservation {
            session_key: session_key.clone(),
            routing_scope: "bmp_global_default_peer".into(),
            ..Default::default()
        });
        if msg_type == "peer_up" && received < interval_start_ns {
            bounded_push(&mut observation.before_peer_up, reference.clone());
        }
        if matches!(msg_type, "route_monitoring" | "stats_report") && received > interval_end_ns {
            bounded_push(&mut observation.after_activity, reference.clone());
        }
        if received >= interval_start_ns && received <= interval_end_ns {
            bounded_push(&mut observation.interval_activity, reference.clone());
            if msg_type == "peer_down" {
                bounded_push(&mut observation.contradictory, reference.clone());
            }
        }
    }

    for (session_key, reference) in session_terminations
        .into_iter()
        .chain(transport_disconnects.into_iter())
    {
        for observation in peers.values_mut() {
            if observation.session_key == session_key {
                bounded_push(&mut observation.contradictory, reference.clone());
            }
        }
    }

    let mut mapped_sessions: Vec<String> = peers.keys().cloned().collect();
    mapped_sessions.sort();
    let mut evidence_refs = Vec::new();
    let mut contradictory = Vec::new();
    if let Some(observation) = peers.values().next() {
        evidence_refs.extend(observation.before_peer_up.iter().take(2).cloned());
        evidence_refs.extend(observation.after_activity.iter().take(2).cloned());
        evidence_refs.extend(observation.interval_activity.iter().take(2).cloned());
        contradictory.extend(observation.contradictory.iter().cloned());
    }
    contradictory.sort();
    contradictory.dedup();
    let routing_scope = peers
        .values()
        .next()
        .map(|observation| observation.routing_scope.clone());
    let revision = format!(
        "bmp-control-v2-{}",
        stable_id(&[
            canonical_device,
            &interval_start_ns.to_string(),
            &interval_end_ns.to_string(),
            &mapped_sessions.join(","),
            &evidence_refs.join(","),
            &contradictory.join(","),
        ])
    );

    let base_limitations = || {
        let mut limitations = vec![
            "bmp global/default peer session evidence only; not prefix reachability, installed routes, forwarding or service impact".to_string(),
        ];
        if unqualified_mapped_lines > 0 {
            limitations.push(
                "legacy or non-verified BMP exporter attribution was present but not accepted as positive authority".into(),
            );
        }
        if non_default_scope_lines > 0 {
            limitations.push(
                "RD/local/Loc-RIB or otherwise non-default BMP peer evidence was not used for the default-scope control".into(),
            );
        }
        if malformed_or_unreadable_records > 0 {
            limitations.push(format!(
                "bmp journal contained {malformed_or_unreadable_records} malformed, oversized or unreadable records"
            ));
        }
        if missing_session_epoch_records > 0 {
            limitations.push(format!(
                "bmp journal contained {missing_session_epoch_records} records without a valid session epoch"
            ));
        }
        limitations
    };

    if scan_truncated
        || peer_identity_overflow
        || malformed_or_unreadable_records > 0
        || missing_session_epoch_records > 0
    {
        let mut limitations = base_limitations();
        limitations.push("bounded BMP journal scan or peer-identity ceiling was reached".into());
        return BmpControlEvidence {
            disposition: "incomplete_visibility".into(),
            mapped_session_identity: mapped_sessions.first().cloned(),
            canonical_device: Some(canonical_device.into()),
            routing_scope,
            observation_started_at_ns: first_ns,
            observation_completed_at_ns: last_ns,
            coverage: "bmp_journal_scan_or_peer_identity_truncated".into(),
            evidence_refs,
            contradictory_evidence_refs: contradictory,
            limitations,
            evidence_revision: revision,
        };
    }
    if peers.len() != 1 {
        let mut limitations = base_limitations();
        limitations.push(if peers.is_empty() {
            "no verified-exporter global/default peer session is positively mapped to the canonical device".into()
        } else {
            "multiple distinct verified global/default peers are visible; OI-5 does not infer which peer is relevant".into()
        });
        return BmpControlEvidence {
            disposition: if peers.is_empty() {
                "unmapped_session".into()
            } else {
                "incomplete_visibility".into()
            },
            mapped_session_identity: mapped_sessions.first().cloned(),
            canonical_device: Some(canonical_device.into()),
            routing_scope,
            observation_started_at_ns: first_ns,
            observation_completed_at_ns: last_ns,
            coverage: if peers.is_empty() {
                "no_positively_mapped_verified_default_session".into()
            } else {
                "multiple_mapped_verified_default_sessions_peer_scope_unresolved".into()
            },
            evidence_refs,
            contradictory_evidence_refs: Vec::new(),
            limitations,
            evidence_revision: revision,
        };
    }

    let Some(observation) = peers.values().next() else {
        return unknown("positive BMP peer observation unexpectedly unavailable");
    };
    if !contradictory.is_empty() {
        return BmpControlEvidence {
            disposition: "observed_change".into(),
            mapped_session_identity: mapped_sessions.first().cloned(),
            canonical_device: Some(canonical_device.into()),
            routing_scope,
            observation_started_at_ns: first_ns,
            observation_completed_at_ns: last_ns,
            coverage: "positive_session_coverage_with_observed_change".into(),
            evidence_refs,
            contradictory_evidence_refs: contradictory,
            limitations: base_limitations(),
            evidence_revision: revision,
        };
    }
    if observation.before_peer_up.is_empty() || observation.after_activity.is_empty() {
        let mut limitations = base_limitations();
        limitations.push("no same-session peer-up before the interval plus continuing route/statistics evidence after it".into());
        limitations.push(
            "bmp journal has no heartbeat contract; absence of messages is not positive stability"
                .into(),
        );
        return BmpControlEvidence {
            disposition: "incomplete_visibility".into(),
            mapped_session_identity: mapped_sessions.first().cloned(),
            canonical_device: Some(canonical_device.into()),
            routing_scope,
            observation_started_at_ns: first_ns,
            observation_completed_at_ns: last_ns,
            coverage: "interval_coverage_incomplete".into(),
            evidence_refs,
            contradictory_evidence_refs: Vec::new(),
            limitations,
            evidence_revision: revision,
        };
    }
    let mut limitations = base_limitations();
    limitations.push(
        "peer establishment before the interval plus activity after it brackets the interval but does not prove uninterrupted session visibility".into(),
    );
    BmpControlEvidence {
        disposition: "incomplete_visibility".into(),
        mapped_session_identity: mapped_sessions.first().cloned(),
        canonical_device: Some(canonical_device.into()),
        routing_scope,
        observation_started_at_ns: first_ns,
        observation_completed_at_ns: last_ns,
        coverage: "same_session_establishment_observed_before_and_activity_after_interval_continuity_unproven".into(),
        evidence_refs,
        contradictory_evidence_refs: Vec::new(),
        limitations,
        evidence_revision: revision,
    }
}

async fn persist_result(store: &GraphStore, result: &TemporalReconciliationResult) -> Result<()> {
    let severity = if result.missing_prerequisites.is_empty() {
        "info"
    } else {
        "warning"
    };
    let features = serde_json::to_string(result)?;
    store
        .write_detection_with_identity(
            result.canonical_subject.clone(),
            OI5_RECONCILIATION_RULE_ID.into(),
            severity.into(),
            features,
            "[\"gnmi\",\"cli\",\"bmp\"]".into(),
            0,
            crate::graph::common::now_ns(),
            String::new(),
            Vec::new(),
            Some(result.reconciliation_id.clone()),
        )
        .await?;
    Ok(())
}

/// Conservative hard analysis-admission deadline for one episode. The first
/// term is the contracted after-capture window; the second is the existing
/// bounded scheduling margin carried by the OI-5 lifecycle. Once this deadline
/// has passed the production worker must not admit a new analysis, even if a
/// snapshot pair is subsequently retained. An analysis already admitted by the
/// worker is allowed to finish so terminal states cannot be overwritten by a
/// concurrent expiry transition.
fn analysis_deadline_ns(receipt_start: i64, policy: TemporalReconciliationPolicy) -> i64 {
    receipt_start
        .saturating_add(policy.max_after_capture_delay_ns)
        .saturating_add(policy.max_capture_separation_ns)
}

/// Process one persisted OI-4 episode. This function is deterministic and
/// idempotent for identical episode/snapshot evidence.
pub async fn process_episode(
    store: &GraphStore,
    episode: &OperationalEpisode,
    bmp_journal_path: Option<&std::path::Path>,
) -> Result<Oi5ReconciliationState> {
    let now = crate::graph::common::now_ns();
    let state_id = reconciliation_state_id(&episode.episode_id);
    let index = read_retention_index(store).await?;
    let subject_for_revision = CanonicalOperationalSubject::parse(&episode.canonical_subject).ok();
    let relevant_snapshot_revisions = subject_for_revision
        .as_ref()
        .map(|subject| {
            index
                .snapshots
                .iter()
                .filter(|snapshot| {
                    snapshot.canonical_device_id == subject.device_identity
                        && snapshot.acquisition_profile == IGP_FRR_ACQUISITION_PROFILE
                })
                .map(|snapshot| {
                    format!(
                        "{}:{}:{}",
                        snapshot.snapshot_id, snapshot.evidence_revision, snapshot.eviction_state
                    )
                })
                .chain(
                    index
                        .coverage_gaps
                        .iter()
                        .filter(|gap| {
                            gap.canonical_device_id == subject.device_identity
                                && gap.acquisition_profile == IGP_FRR_ACQUISITION_PROFILE
                        })
                        .map(|gap| format!("gap:{}:{}", gap.evidence_ref, gap.started_at_ns)),
                )
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let episode_key = stable_id(
        &[
            episode.episode_id.clone(),
            episode.canonical_subject.clone(),
            episode.interface_name.clone(),
            episode.opening_event_time_ns.to_string(),
            episode.association_end_event_time_ns.to_string(),
            episode.finalization.clone(),
            episode.qualification.clone(),
            episode.coverage.clone(),
            serde_json::to_string(&episode.opening_evidence).unwrap_or_default(),
            serde_json::to_string(&episode.supporting_evidence).unwrap_or_default(),
            serde_json::to_string(&episode.contradictory_evidence).unwrap_or_default(),
            episode.coverage_lost_evidence_count.to_string(),
            relevant_snapshot_revisions.join("|"),
            index
                .coverage_gap_evictions
                .iter()
                .map(|summary| {
                    format!(
                        "gap-eviction:{}:{}:{}:{}",
                        summary.scope_key,
                        summary.evicted_count,
                        summary.oldest_evicted_started_at_ns,
                        summary.newest_evicted_started_at_ns
                    )
                })
                .collect::<Vec<_>>()
                .join("|"),
            // Terminal results are intentionally immutable in this narrowed
            // milestone, so BMP journal bytes are not an automatic revision
            // trigger. The bounded BMP control evidence is hashed into each
            // reconciliation result when a snapshot pair is actually analyzed.
            if bmp_journal_path.is_some() {
                "bmp-control-evaluated-at-analysis-terminal-revision-disabled"
            } else {
                "no-bmp-journal"
            }
            .into(),
            crate::temporal_topology_reconciliation::TEMPORAL_RECONCILIATION_SCHEMA_VERSION.into(),
        ]
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>(),
    );
    let existing_state = read_reconciliation_state(store, &episode.episode_id).await?;
    if let Some(existing) = &existing_state
        && state_is_terminal(&existing.status)
    {
        // Terminal snapshot-pair results are immutable in the narrowed OI-5
        // revision contract. A changed evidence key is visible in newly
        // admitted evidence, but does not rewrite a finalized historical result.
        return Ok(existing.clone());
    }
    let (episode_boundary_start, episode_boundary_end, boundary_kind) =
        crate::temporal_topology_reconciliation::episode_observation_boundary_ns(episode);
    let receipt_start = i64::try_from(episode_boundary_start).unwrap_or(0);
    let receipt_end = i64::try_from(episode_boundary_end).unwrap_or(receipt_start);
    let policy = TemporalReconciliationPolicy::default();
    let deadline = analysis_deadline_ns(receipt_start, policy);
    let mut state = Oi5ReconciliationState {
        schema_version: OI5_PENDING_SCHEMA.into(),
        state_id,
        episode_id: episode.episode_id.clone(),
        episode_evidence_key: episode_key,
        canonical_subject: episode.canonical_subject.clone(),
        interface_name: episode.interface_name.clone(),
        status: "pending".into(),
        created_at_ns: existing_state
            .as_ref()
            .map(|state| state.created_at_ns)
            .unwrap_or(now),
        updated_at_ns: now,
        deadline_at_ns: deadline,
        before_snapshot_id: None,
        after_snapshot_id: None,
        reconciliation_id: None,
        missing_prerequisites: Vec::new(),
        last_error: None,
        retry_count: existing_state.as_ref().map_or(0, |state| state.retry_count),
        next_retry_at_ns: existing_state
            .as_ref()
            .map_or(0, |state| state.next_retry_at_ns),
    };
    let subject = match CanonicalOperationalSubject::parse(&episode.canonical_subject) {
        Ok(subject) => subject,
        Err(error) => {
            state.status = "failed_closed".into();
            state.last_error = Some(format!("malformed operational subject: {error}"));
            write_reconciliation_state(store, &state).await?;
            return Ok(state);
        }
    };
    let (before_descriptor, after_descriptor) = select_before_after(
        &index,
        &subject.device_identity,
        IGP_FRR_ACQUISITION_PROFILE,
        receipt_start,
    );
    state.before_snapshot_id = before_descriptor.map(|d| d.snapshot_id.clone());
    state.after_snapshot_id = after_descriptor.map(|d| d.snapshot_id.clone());
    if before_descriptor.is_none() || after_descriptor.is_none() {
        let missing_baseline = before_descriptor.is_none();
        state.status = if missing_baseline {
            "missing_baseline".into()
        } else {
            "awaiting_after_capture".into()
        };
        state.missing_prerequisites.push(if missing_baseline {
            "baseline_temporal_snapshot_unavailable_or_evicted".into()
        } else {
            "after_capture_not_retained_yet".into()
        });
        if now > deadline {
            state.status = "expired_analysis_window".into();
            state.missing_prerequisites.push(if missing_baseline {
                "missing_baseline_analysis_window_expired".into()
            } else {
                "after_capture_not_retained_before_analysis_deadline".into()
            });
            state.next_retry_at_ns = 0;
        } else {
            state.retry_count = state.retry_count.saturating_add(1);
            let backoff_secs = (state.retry_count.min(6) as i64) * 5;
            state.next_retry_at_ns = now.saturating_add(backoff_secs * 1_000_000_000);
        }
        write_reconciliation_state(store, &state).await?;
        return Ok(state);
    }
    let (Some(before_descriptor), Some(after_descriptor)) = (before_descriptor, after_descriptor)
    else {
        state.status = "missing_baseline".into();
        state
            .missing_prerequisites
            .push("selected_snapshot_descriptor_unavailable".into());
        write_reconciliation_state(store, &state).await?;
        return Ok(state);
    };
    let before_record = read_temporal_snapshot(store, &before_descriptor.snapshot_id).await?;
    let after_record = read_temporal_snapshot(store, &after_descriptor.snapshot_id).await?;
    let (Some(before_record), Some(after_record)) = (before_record, after_record) else {
        state
            .missing_prerequisites
            .push("selected_snapshot_evicted_before_analysis".into());
        if now > deadline {
            state.status = "expired_analysis_window".into();
            state
                .missing_prerequisites
                .push("evicted_required_evidence_analysis_window_expired".into());
            state.next_retry_at_ns = 0;
        } else {
            state.status = "snapshot_payload_retry_pending".into();
            state.retry_count = state.retry_count.saturating_add(1);
            let backoff_secs = (state.retry_count.min(6) as i64) * 5;
            state.next_retry_at_ns = now.saturating_add(backoff_secs * 1_000_000_000);
        }
        write_reconciliation_state(store, &state).await?;
        return Ok(state);
    };
    let before =
        crate::temporal_topology_reconciliation::IgpTemporalPopulation::from_retained_observation(
            &before_record.observation,
            "ospf_neighbors",
            "ospf_lsdb",
        );
    let after =
        crate::temporal_topology_reconciliation::IgpTemporalPopulation::from_retained_observation(
            &after_record.observation,
            "ospf_neighbors",
            "ospf_lsdb",
        );
    let (before, after) = match (before, after) {
        (Ok(before), Ok(after)) => (before, after),
        _ => {
            state.status = "failed_closed".into();
            state
                .missing_prerequisites
                .push("retained_snapshot_is_not_validated_comparable_population".into());
            state.next_retry_at_ns = 0;
            write_reconciliation_state(store, &state).await?;
            return Ok(state);
        }
    };
    let scope = match infer_ospfv2_scope(&before, episode) {
        Ok(scope) => scope,
        Err(error) => {
            state.status = "failed_closed".into();
            state.missing_prerequisites.push(error);
            state.next_retry_at_ns = 0;
            write_reconciliation_state(store, &state).await?;
            return Ok(state);
        }
    };
    let bmp_journal_path_for_analysis = bmp_journal_path.map(|path| path.to_path_buf());
    let bmp_device_identity = subject.device_identity.clone();
    // A shared clock is claimed only when both the episode boundary and both
    // capture timestamps carry explicit core-host clock provenance. Remote
    // collector receipt time, legacy episodes, synthetic controls and older
    // durable rows honestly remain ClockAlignment::Unknown. Zero is not an
    // invented cross-clock uncertainty: it is the same realtime clock domain.
    let core_clock = "core_host_realtime_clock";
    let clock_alignment = if boundary_kind != "collector_receipt_clock_unproven"
        && before.acquisition_clock_domain == core_clock
        && before.ingestion_clock_domain == core_clock
        && after.acquisition_clock_domain == core_clock
        && after.ingestion_clock_domain == core_clock
    {
        ClockAlignment::SharedTrustedLocalClock {
            maximum_uncertainty_ns: 0,
        }
    } else {
        ClockAlignment::Unknown
    };
    let gap_overlaps = |started_at_ns: i64| {
        started_at_ns.saturating_add(policy.max_capture_interval_ns)
            >= before.acquisition_completed_at_ns
            && started_at_ns <= after.acquisition_started_at_ns
    };
    let known_gaps = index
        .coverage_gaps
        .iter()
        .filter(|gap| {
            gap.canonical_device_id == subject.device_identity
                && gap.acquisition_profile == IGP_FRR_ACQUISITION_PROFILE
                && gap_overlaps(gap.started_at_ns)
        })
        .count()
        + index
            .coverage_gap_evictions
            .iter()
            .filter(|summary| {
                (summary.scope_key == GLOBAL_GAP_EVICTION_SCOPE_KEY
                    || (summary.canonical_device_id == subject.device_identity
                        && summary.acquisition_profile == IGP_FRR_ACQUISITION_PROFILE))
                    && (gap_overlaps(summary.oldest_evicted_started_at_ns)
                        || gap_overlaps(summary.newest_evicted_started_at_ns)
                        || (summary.oldest_evicted_started_at_ns
                            <= before.acquisition_completed_at_ns
                            && summary.newest_evicted_started_at_ns
                                >= before.acquisition_completed_at_ns))
            })
            .count();
    let analysis_episode = episode.clone();
    let analysis_before = before.clone();
    let analysis_after = after.clone();
    let analysis = tokio::task::spawn_blocking(move || {
        let bmp_control = bmp_journal_path_for_analysis.as_deref().map_or_else(
            || BmpControlEvidence::unknown("bmp journal path unavailable in this runtime"),
            |path| bmp_control_from_journal(path, &bmp_device_identity, receipt_start, receipt_end),
        );
        reconcile_temporal_topology(TemporalReconciliationInput {
            episode: &analysis_episode,
            before: &analysis_before,
            after: &analysis_after,
            scope,
            spf_source_vertex_id: None,
            spf_destination_vertex_id: None,
            bmp_control,
            topology_limits: Default::default(),
            spf_limits: Default::default(),
            temporal_policy: policy,
            clock_alignment,
            known_intervening_coverage_gaps: known_gaps,
        })
    })
    .await?;
    match analysis {
        Ok(result) => {
            persist_result(store, &result).await?;
            state.reconciliation_id = Some(result.reconciliation_id.clone());
            state.missing_prerequisites = result.missing_prerequisites.clone();
            state.status = if result.missing_prerequisites.is_empty() {
                "completed".into()
            } else {
                // OI-5 is intentionally narrowed to finalized snapshot-pair
                // reconciliation. Incomplete terminal results are immutable;
                // pending prerequisite retries occur before a result is finalized,
                // but terminal results are not automatically revised by later
                // evidence in this milestone.
                "completed_incomplete".into()
            };
            state.next_retry_at_ns = 0;
        }
        Err(error) => {
            state.status = "failed_closed".into();
            state.last_error = Some(format!("{}: {}", error.reason_code, error.detail));
        }
    }
    state.updated_at_ns = crate::graph::common::now_ns();
    write_reconciliation_state(store, &state).await?;
    Ok(state)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
struct Oi5DiscoveryCursor {
    fired_at_ns: i64,
    detection_id: String,
}

async fn read_discovery_cursor(store: &GraphStore) -> Result<Oi5DiscoveryCursor> {
    let Some(item) = store.get_config_item(OI5_DISCOVERY_CURSOR_ID).await? else {
        return Ok(Oi5DiscoveryCursor::default());
    };
    if item.config_class != OI5_DISCOVERY_CURSOR_CLASS {
        bail!("OI-5 discovery cursor storage-class collision")
    }
    Ok(serde_json::from_str(&item.content_json)?)
}

async fn write_discovery_cursor(store: &GraphStore, cursor: &Oi5DiscoveryCursor) -> Result<()> {
    store
        .upsert_config_item(ConfigItemRecord {
            id: OI5_DISCOVERY_CURSOR_ID.into(),
            config_class: OI5_DISCOVERY_CURSOR_CLASS.into(),
            vendor: "frr".into(),
            name: "global".into(),
            version: "1".into(),
            content_json: serde_json::to_string(cursor)?,
            enabled: true,
            created_by: "oi5-reconciliation-worker".into(),
        })
        .await
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
struct Oi5MalformedDiscoveryAccounting {
    schema_version: String,
    state_ceiling_not_admitted_count: u64,
    first_detection_id: Option<String>,
    latest_detection_id: Option<String>,
    latest_error_excerpt: String,
    updated_at_ns: i64,
}

impl Default for Oi5MalformedDiscoveryAccounting {
    fn default() -> Self {
        Self {
            schema_version: OI5_MALFORMED_DISCOVERY_ACCOUNTING_SCHEMA.into(),
            state_ceiling_not_admitted_count: 0,
            first_detection_id: None,
            latest_detection_id: None,
            latest_error_excerpt: String::new(),
            updated_at_ns: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MalformedDiscoveryDisposition {
    TerminalStateWritten,
    AlreadyAccounted,
    StateCeilingNotAdmitted,
}

fn bounded_accounting_text(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

async fn record_malformed_discovery_ceiling_drop(
    store: &GraphStore,
    detection_id: &str,
    error: &serde_json::Error,
) -> Result<()> {
    let id = OI5_MALFORMED_DISCOVERY_ACCOUNTING_ID.to_string();
    let detection_id = bounded_accounting_text(detection_id, 256);
    let error_excerpt = bounded_accounting_text(&error.to_string(), 512);
    let now = crate::graph::common::now_ns();
    store
        .compare_write_config_items(vec![id.clone()], move |existing| {
            let current = existing.get(&id).and_then(|item| item.as_ref());
            let mut accounting = match current {
                None => Oi5MalformedDiscoveryAccounting::default(),
                Some(item) => {
                    if item.config_class != OI5_MALFORMED_DISCOVERY_ACCOUNTING_CLASS {
                        anyhow::bail!(
                            "OI-5 malformed discovery accounting storage-class collision"
                        );
                    }
                    let parsed: Oi5MalformedDiscoveryAccounting =
                        serde_json::from_str(&item.content_json)?;
                    if parsed.schema_version != OI5_MALFORMED_DISCOVERY_ACCOUNTING_SCHEMA {
                        anyhow::bail!("OI-5 malformed discovery accounting schema mismatch");
                    }
                    parsed
                }
            };
            accounting.state_ceiling_not_admitted_count = accounting
                .state_ceiling_not_admitted_count
                .saturating_add(1);
            if accounting.first_detection_id.is_none() {
                accounting.first_detection_id = Some(detection_id.clone());
            }
            accounting.latest_detection_id = Some(detection_id.clone());
            accounting.latest_error_excerpt = error_excerpt.clone();
            accounting.updated_at_ns = now;
            let content_json = serde_json::to_string(&accounting)?;
            Ok((
                vec![ConfigItemRecord {
                    id: id.clone(),
                    config_class: OI5_MALFORMED_DISCOVERY_ACCOUNTING_CLASS.into(),
                    vendor: "frr".into(),
                    name: "global".into(),
                    version: "1".into(),
                    content_json,
                    enabled: true,
                    created_by: "oi5-reconciliation-worker".into(),
                }],
                (),
            ))
        })
        .await
}

/// Terminally account one malformed persisted episode payload without letting
/// malformed input bypass the persistent OI-5 state population ceiling. When
/// the ceiling is full the malformed row is not retried forever: discovery may
/// advance because the payload cannot become valid, and the loss of the
/// per-episode terminal row is itself durably accounted in one bounded record.
async fn account_malformed_discovered_episode(
    store: &GraphStore,
    detection_id: &str,
    error: &serde_json::Error,
) -> Result<MalformedDiscoveryDisposition> {
    if read_reconciliation_state(store, detection_id)
        .await?
        .is_some()
    {
        return Ok(MalformedDiscoveryDisposition::AlreadyAccounted);
    }
    let admitted_population = store.count_config_items(OI5_PENDING_CONFIG_CLASS).await?;
    metrics::gauge!("bonsai_oi5_pending_admitted_population").set(admitted_population as f64);
    if admitted_population >= MAX_OI5_PENDING_ADMITTED_STATES {
        metrics::counter!("bonsai_oi5_malformed_episode_state_ceiling_drops_total").increment(1);
        record_malformed_discovery_ceiling_drop(store, detection_id, error).await?;
        return Ok(MalformedDiscoveryDisposition::StateCeilingNotAdmitted);
    }
    let now = crate::graph::common::now_ns();
    write_reconciliation_state(
        store,
        &Oi5ReconciliationState {
            schema_version: OI5_PENDING_SCHEMA.into(),
            state_id: reconciliation_state_id(detection_id),
            episode_id: detection_id.into(),
            episode_evidence_key: String::new(),
            canonical_subject: String::new(),
            interface_name: String::new(),
            status: "failed_closed".into(),
            created_at_ns: now,
            updated_at_ns: now,
            deadline_at_ns: now,
            before_snapshot_id: None,
            after_snapshot_id: None,
            reconciliation_id: None,
            missing_prerequisites: Vec::new(),
            last_error: Some(format!(
                "persisted OI-4 episode payload is malformed: {error}"
            )),
            retry_count: 0,
            next_retry_at_ns: 0,
        },
    )
    .await?;
    Ok(MalformedDiscoveryDisposition::TerminalStateWritten)
}

async fn admit_discovered_episode(
    store: &GraphStore,
    detection_id: &str,
    episode: &OperationalEpisode,
) -> Result<()> {
    if read_reconciliation_state(store, &episode.episode_id)
        .await?
        .is_some()
    {
        return Ok(());
    }
    let admitted_population = store.count_config_items(OI5_PENDING_CONFIG_CLASS).await?;
    if admitted_population >= MAX_OI5_PENDING_ADMITTED_STATES {
        metrics::counter!("bonsai_oi5_pending_admission_overload_total").increment(1);
        metrics::gauge!("bonsai_oi5_pending_admitted_population").set(admitted_population as f64);
        anyhow::bail!(
            "OI-5 pending admission ceiling {} reached; discovery remains unacknowledged",
            MAX_OI5_PENDING_ADMITTED_STATES
        );
    }
    metrics::gauge!("bonsai_oi5_pending_admitted_population").set(admitted_population as f64);
    let now = crate::graph::common::now_ns();
    let policy = TemporalReconciliationPolicy::default();
    let (boundary_start, _, _) =
        crate::temporal_topology_reconciliation::episode_observation_boundary_ns(episode);
    let receipt_start = i64::try_from(boundary_start).unwrap_or(now);
    write_reconciliation_state(
        store,
        &Oi5ReconciliationState {
            schema_version: OI5_PENDING_SCHEMA.into(),
            state_id: reconciliation_state_id(&episode.episode_id),
            episode_id: episode.episode_id.clone(),
            episode_evidence_key: String::new(),
            canonical_subject: episode.canonical_subject.clone(),
            interface_name: episode.interface_name.clone(),
            status: "discovered".into(),
            created_at_ns: now,
            updated_at_ns: now,
            deadline_at_ns: analysis_deadline_ns(receipt_start, policy),
            before_snapshot_id: None,
            after_snapshot_id: None,
            reconciliation_id: None,
            missing_prerequisites: vec!["durable_discovery_admitted_analysis_not_started".into()],
            last_error: None,
            retry_count: 0,
            next_retry_at_ns: 0,
        },
    )
    .await?;
    let _ = detection_id;
    Ok(())
}

async fn reclaim_terminal_states(store: &GraphStore) -> Result<usize> {
    let now = crate::graph::common::now_ns();
    let disabled = store
        .list_disabled_config_items_bounded(OI5_PENDING_CONFIG_CLASS, 64)
        .await?;
    let mut reclaimed = 0usize;
    for item in disabled {
        let Ok(state) = serde_json::from_str::<Oi5ReconciliationState>(&item.content_json) else {
            continue;
        };
        if !(state_is_terminal(&state.status)
            && now.saturating_sub(state.updated_at_ns) > OI5_TERMINAL_STATE_RETENTION_NS)
        {
            continue;
        }
        // Terminal state and its immutable analytical result share one bounded
        // lifecycle. Delete the exact-result row before releasing the state
        // tombstone; a missing row is already reclaimed, while a mismatched row
        // is left intact and blocks this tombstone for operator inspection.
        if let Some(reconciliation_id) = state.reconciliation_id.as_deref() {
            let rows = store
                .read_detections_filtered(
                    1,
                    Some(reconciliation_id.to_string()),
                    None,
                    None,
                    Some(OI5_RECONCILIATION_RULE_ID.into()),
                )
                .await?;
            if let Some(row) = rows.first() {
                let removed = store
                    .delete_detection_if_exact_content(
                        reconciliation_id,
                        OI5_RECONCILIATION_RULE_ID,
                        &row.features_json,
                    )
                    .await?;
                if !removed {
                    continue;
                }
            }
        }
        if store
            .delete_config_item_if_contract(ConfigItemDeleteContract {
                id: item.id.clone(),
                config_class: OI5_PENDING_CONFIG_CLASS.into(),
                expected_version: item.version.clone(),
                expected_content_json: item.content_json.clone(),
                require_disabled: true,
                active_reference: None,
            })
            .await?
        {
            reclaimed = reclaimed.saturating_add(1);
        }
    }
    Ok(reclaimed)
}

fn fair_state_order(
    states: Vec<Oi5ReconciliationState>,
    rotation: usize,
) -> Vec<Oi5ReconciliationState> {
    let mut by_subject: BTreeMap<String, std::collections::VecDeque<Oi5ReconciliationState>> =
        BTreeMap::new();
    for state in states {
        by_subject
            .entry(state.canonical_subject.clone())
            .or_default()
            .push_back(state);
    }
    for queue in by_subject.values_mut() {
        let mut values: Vec<_> = queue.iter().cloned().collect();
        values.sort_by_key(|state| (state.created_at_ns, state.episode_id.clone()));
        *queue = values.into();
    }
    let keys: Vec<String> = by_subject.keys().cloned().collect();
    let mut out = Vec::new();
    if keys.is_empty() {
        return out;
    }
    loop {
        let mut progressed = false;
        for offset in 0..keys.len() {
            let key = &keys[(rotation + offset) % keys.len()];
            if let Some(queue) = by_subject.get_mut(key)
                && let Some(state) = queue.pop_front()
            {
                out.push(state);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WorkerDeadlineDisposition {
    Admissible,
    ActiveAnalysis,
    Expired,
    TerminalOrChanged,
}

/// Enforce the hard worker admission deadline before any state mutation or
/// analysis-permit allocation. The in-flight fence is checked first so an
/// already admitted analysis cannot be terminally expired underneath itself;
/// the terminal write is also compare-written against the exact scanned state
/// so a stale sweep cannot overwrite a finalized or concurrently updated row.
async fn enforce_worker_deadline_before_admission(
    store: &GraphStore,
    state: &Oi5ReconciliationState,
    now: i64,
    in_flight: &tokio::sync::Mutex<std::collections::BTreeSet<String>>,
) -> Result<WorkerDeadlineDisposition> {
    if in_flight.lock().await.contains(&state.episode_id) {
        return Ok(WorkerDeadlineDisposition::ActiveAnalysis);
    }
    if now <= state.deadline_at_ns {
        return Ok(WorkerDeadlineDisposition::Admissible);
    }

    let mut expired = state.clone();
    expired.status = "expired_analysis_window".into();
    if !expired
        .missing_prerequisites
        .iter()
        .any(|item| item == "analysis_window_expired_before_resolution")
    {
        expired
            .missing_prerequisites
            .push("analysis_window_expired_before_resolution".into());
    }
    expired.updated_at_ns = now;
    expired.next_retry_at_ns = 0;

    let expected_content_json = serde_json::to_string(state)?;
    let expected_id = state.state_id.clone();
    let replacement = state_item(&expired)?;
    let written = store
        .compare_write_config_items(vec![expected_id.clone()], move |existing| {
            let matches_scanned_state = existing
                .get(&expected_id)
                .and_then(|item| item.as_ref())
                .is_some_and(|item| {
                    item.config_class == OI5_PENDING_CONFIG_CLASS
                        && item.content_json == expected_content_json
                });
            if !matches_scanned_state {
                return Ok((Vec::new(), false));
            }
            Ok((vec![replacement], true))
        })
        .await?;
    Ok(if written {
        WorkerDeadlineDisposition::Expired
    } else {
        WorkerDeadlineDisposition::TerminalOrChanged
    })
}

async fn account_process_failure(
    store: &GraphStore,
    episode_id: &str,
    error: &anyhow::Error,
) -> Result<()> {
    let Some(mut state) = read_reconciliation_state(store, episode_id).await? else {
        return Ok(());
    };
    if state_is_terminal(&state.status) {
        return Ok(());
    }
    let now = crate::graph::common::now_ns();
    let detail = format!("{error:#}");
    let malformed = detail.contains("schema mismatch")
        || detail.contains("storage-class collision")
        || detail.contains("malformed")
        || detail.contains("missing field")
        || detail.contains("invalid type");
    if malformed {
        state.status = "failed_closed".into();
        state.next_retry_at_ns = 0;
    } else if now > state.deadline_at_ns {
        state.status = "expired_analysis_window".into();
        state
            .missing_prerequisites
            .push("retryable_processing_failure_analysis_window_expired".into());
        state.next_retry_at_ns = 0;
    } else {
        state.status = "processing_retry_pending".into();
        state.retry_count = state.retry_count.saturating_add(1);
        let backoff_secs = (state.retry_count.min(6) as i64) * 5;
        state.next_retry_at_ns = now.saturating_add(backoff_secs * 1_000_000_000);
    }
    state.last_error = Some(detail);
    state.updated_at_ns = now;
    write_reconciliation_state(store, &state).await
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Oi5PendingScan {
    pub eligible_states: Vec<Oi5ReconciliationState>,
    pub next_scan_after_name: String,
    pub scanned_enabled_states: usize,
    pub scan_bound_exhausted: bool,
}

/// Bounded production pending-queue scan shared by the worker and regression
/// coverage. It pages by the durable `name` cursor, evaluates retry/deadline
/// eligibility before imposing the final per-sweep scheduling limit, rotates
/// across the admitted population, and remains bounded even when most rows are
/// deferred. The scan is not a snapshot transaction; each state is re-read and
/// rewritten idempotently by processing, so benign races resolve through the
/// exact state key rather than a durable lease.
pub async fn scan_pending_states_for_scheduling(
    store: &GraphStore,
    initial_after_name: &str,
    now: i64,
    rotation: usize,
) -> Result<Oi5PendingScan> {
    let _ = initial_after_name;
    let page_limit = MAX_OI5_PENDING_STATES_PER_SWEEP;
    let max_pages = (MAX_OI5_PENDING_ADMITTED_STATES as usize)
        .div_ceil(MAX_OI5_PENDING_STATES_PER_SWEEP as usize)
        .max(1);
    // The persistent admission ceiling makes a complete bounded population scan
    // practical (at most four 256-row pages with compiled defaults). This is
    // stronger than a rotating first-window cursor: retry eligibility is always
    // evaluated before the final scheduling limit, so deferred lexicographically
    // early rows cannot starve later work. The durable admission ceiling — not
    // test page sizing — is what bounds this scan.
    let mut after_name = String::new();
    let mut scanned = 0usize;
    let mut eligible = Vec::<Oi5ReconciliationState>::new();
    let mut exhausted = false;
    for _ in 0..max_pages {
        let items = store
            .list_enabled_config_items_after_name_bounded(
                OI5_PENDING_CONFIG_CLASS,
                &after_name,
                page_limit,
            )
            .await?;
        if items.is_empty() {
            break;
        }
        scanned = scanned.saturating_add(items.len());
        after_name = items
            .last()
            .map(|item| item.name.clone())
            .unwrap_or_default();
        let page_len = items.len();
        for item in items {
            let Ok(state) = serde_json::from_str::<Oi5ReconciliationState>(&item.content_json)
            else {
                continue;
            };
            if !state_is_terminal(&state.status)
                && (state.next_retry_at_ns == 0
                    || state.next_retry_at_ns <= now
                    || now > state.deadline_at_ns)
            {
                eligible.push(state);
            }
        }
        if (page_len as u32) < page_limit {
            break;
        }
    }
    if scanned as u64 >= MAX_OI5_PENDING_ADMITTED_STATES {
        exhausted = true;
    }
    let ordered = fair_state_order(eligible, rotation);
    let eligible_states = ordered
        .into_iter()
        .take(MAX_OI5_PENDING_STATES_PER_SWEEP as usize)
        .collect();
    Ok(Oi5PendingScan {
        eligible_states,
        next_scan_after_name: String::new(),
        scanned_enabled_states: scanned,
        scan_bound_exhausted: exhausted,
    })
}

/// Restart-safe durable discovery plus fair bounded scheduling. Detection
/// retention itself is a separate bounded evidence surface: this worker can
/// guarantee eventual admission for episodes still visible to the cursor scan,
/// but cannot recover OI-4 evidence that was evicted before first discovery.
/// That boundary is explicit rather than claiming lossless discovery.
pub fn spawn_temporal_reconciliation_worker(
    store: Arc<GraphStore>,
    bmp_journal_path: Option<std::path::PathBuf>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let config = TemporalIgpRetentionConfig::effective();
        let max_permits = config.max_concurrent_analysis.max(1);
        let semaphore = Arc::new(tokio::sync::Semaphore::new(max_permits));
        let in_flight = Arc::new(tokio::sync::Mutex::new(
            std::collections::BTreeSet::<String>::new(),
        ));
        let active_subjects = Arc::new(tokio::sync::Mutex::new(
            std::collections::BTreeSet::<String>::new(),
        ));
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut sweep = 0u64;
        let mut pending_scan_after_name = String::new();
        loop {
            interval.tick().await;
            sweep = sweep.wrapping_add(1);
            if sweep % 300 == 1 {
                match crate::temporal_igp_retention::maintain_temporal_retention(&store, config)
                    .await
                {
                    Ok(stats) => {
                        metrics::counter!(
                            "bonsai_oi5_retention_maintenance_expired_snapshots_total"
                        )
                        .increment(stats.newly_expired_snapshots as u64);
                        metrics::counter!("bonsai_oi5_retention_snapshot_records_reclaimed_total")
                            .increment(stats.reclaimed_snapshot_records as u64);
                    }
                    Err(error) => {
                        tracing::warn!(%error, "OI-5 temporal retention maintenance failed");
                    }
                }
                match reclaim_terminal_states(&store).await {
                    Ok(reclaimed) => {
                        metrics::counter!("bonsai_oi5_terminal_states_reclaimed_total")
                            .increment(reclaimed as u64);
                    }
                    Err(error) => {
                        tracing::warn!(%error, "OI-5 terminal reconciliation state reclamation failed");
                    }
                }
            }

            // Durable cursor discovery. State admission is written before cursor
            // advancement; a crash can therefore duplicate idempotent admissions but
            // cannot acknowledge an episode whose admission was lost.
            let cursor = match read_discovery_cursor(&store).await {
                Ok(cursor) => cursor,
                Err(error) => {
                    tracing::warn!(%error, "OI-5 discovery cursor read failed");
                    continue;
                }
            };
            match store
                .read_detection_rule_page(
                    "interface_operational_episode".into(),
                    OI5_DISCOVERY_PAGE_SIZE,
                    cursor.fired_at_ns,
                    cursor.detection_id.clone(),
                )
                .await
            {
                Ok(rows) => {
                    metrics::gauge!("bonsai_oi5_discovery_page_rows").set(rows.len() as f64);
                    for row in rows {
                        let next_cursor = Oi5DiscoveryCursor {
                            fired_at_ns: row.fired_at_ns,
                            detection_id: row.id.clone(),
                        };
                        let admitted =
                            match serde_json::from_str::<OperationalEpisode>(&row.features_json) {
                                Ok(episode) => {
                                    admit_discovered_episode(&store, &row.id, &episode).await
                                }
                                Err(error) => {
                                    account_malformed_discovered_episode(&store, &row.id, &error)
                                        .await
                                        .map(|_| ())
                                }
                            };
                        if let Err(error) = admitted {
                            metrics::counter!("bonsai_oi5_discovery_admission_failures_total")
                                .increment(1);
                            tracing::warn!(%error, detection_id=%row.id, "OI-5 durable episode admission failed; cursor not advanced past row");
                            break;
                        }
                        if let Err(error) = write_discovery_cursor(&store, &next_cursor).await {
                            tracing::warn!(%error, detection_id=%row.id, "OI-5 discovery cursor write failed");
                            break;
                        }
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "OI-5 reconciliation worker could not page OI-4 episodes");
                }
            }

            // Enabled state rows are the durable work queue. Terminal rows are
            // disabled in storage and are never candidates for analysis permits.
            let now = crate::graph::common::now_ns();
            let scan = match scan_pending_states_for_scheduling(
                &store,
                &pending_scan_after_name,
                now,
                (sweep as usize).max(0),
            )
            .await
            {
                Ok(scan) => scan,
                Err(error) => {
                    tracing::warn!(%error, "OI-5 reconciliation worker could not scan durable pending states");
                    Oi5PendingScan::default()
                }
            };
            pending_scan_after_name = scan.next_scan_after_name.clone();
            if scan.scan_bound_exhausted {
                metrics::counter!("bonsai_oi5_pending_scan_bound_exhausted_total").increment(1);
            }
            metrics::gauge!("bonsai_oi5_pending_scan_rows").set(scan.scanned_enabled_states as f64);
            let queue_depth = scan.eligible_states.len();
            let oldest_age_ms = scan
                .eligible_states
                .iter()
                .map(|state| now.saturating_sub(state.created_at_ns).max(0) / 1_000_000)
                .max()
                .unwrap_or(0);
            metrics::gauge!("bonsai_oi5_pending_queue_depth").set(queue_depth as f64);
            metrics::gauge!("bonsai_oi5_pending_oldest_age_ms").set(oldest_age_ms as f64);
            let ordered = scan.eligible_states;

            for state in ordered {
                if state.episode_evidence_key.is_empty() || !state_is_terminal(&state.status) {
                    // Exact episode payloads remain in the OI-4 detection surface;
                    // pending state is only scheduling/result metadata. The hard
                    // deadline and in-flight fence are enforced before any worker
                    // mutation, retry accounting or analysis-permit allocation.
                    match enforce_worker_deadline_before_admission(&store, &state, now, &in_flight)
                        .await
                    {
                        Ok(WorkerDeadlineDisposition::Admissible) => {}
                        Ok(WorkerDeadlineDisposition::ActiveAnalysis)
                        | Ok(WorkerDeadlineDisposition::Expired)
                        | Ok(WorkerDeadlineDisposition::TerminalOrChanged) => {
                            continue;
                        }
                        Err(error) => {
                            tracing::warn!(%error, episode_id=%state.episode_id, "OI-5 deadline terminal accounting failed");
                            continue;
                        }
                    }
                    let episode_rows = match store
                        .read_detections_filtered(
                            1,
                            Some(state.episode_id.clone()),
                            None,
                            None,
                            Some("interface_operational_episode".into()),
                        )
                        .await
                    {
                        Ok(rows) => rows,
                        Err(error) => {
                            // A storage/read failure is retryable and must not be
                            // confused with confirmed retention eviction.
                            let mut retry = state.clone();
                            retry.status = "episode_read_retry_pending".into();
                            retry.retry_count = retry.retry_count.saturating_add(1);
                            let backoff_secs = (retry.retry_count.min(6) as i64) * 5;
                            retry.next_retry_at_ns =
                                now.saturating_add(backoff_secs * 1_000_000_000);
                            retry.last_error =
                                Some(format!("temporary episode read failure: {error}"));
                            retry.updated_at_ns = now;
                            metrics::counter!("bonsai_oi5_episode_read_retry_total").increment(1);
                            if let Err(write_error) =
                                write_reconciliation_state(&store, &retry).await
                            {
                                tracing::warn!(%write_error, episode_id=%retry.episode_id, "OI-5 retryable episode-read accounting failed");
                            }
                            continue;
                        }
                    };
                    let episode = match episode_rows.first() {
                        None => {
                            // Successful exact lookup with no row is confirmed retention
                            // eviction/unavailability and is terminally accounted.
                            let mut missing = state.clone();
                            missing.status = "expired_analysis_window".into();
                            missing
                                .missing_prerequisites
                                .push("episode_payload_evicted_or_unavailable".into());
                            missing.last_error = Some(
                                "OI-4 episode detection is no longer visible in retention".into(),
                            );
                            missing.updated_at_ns = now;
                            missing.next_retry_at_ns = 0;
                            if let Err(error) = write_reconciliation_state(&store, &missing).await {
                                tracing::warn!(%error, episode_id=%missing.episode_id, "OI-5 missing-episode terminal accounting failed");
                            }
                            continue;
                        }
                        Some(row) => {
                            match serde_json::from_str::<OperationalEpisode>(&row.features_json) {
                                Ok(episode) => episode,
                                Err(error) => {
                                    let mut malformed = state.clone();
                                    malformed.status = "failed_closed".into();
                                    malformed.last_error = Some(format!(
                                        "persisted OI-4 episode payload is malformed: {error}"
                                    ));
                                    malformed.updated_at_ns = now;
                                    malformed.next_retry_at_ns = 0;
                                    if let Err(write_error) =
                                        write_reconciliation_state(&store, &malformed).await
                                    {
                                        tracing::warn!(%write_error, episode_id=%malformed.episode_id, "OI-5 malformed-episode terminal accounting failed");
                                    }
                                    continue;
                                }
                            }
                        }
                    };
                    {
                        let mut active = in_flight.lock().await;
                        if !active.insert(episode.episode_id.clone()) {
                            continue;
                        }
                        let mut subjects = active_subjects.lock().await;
                        if !subjects.insert(episode.canonical_subject.clone()) {
                            active.remove(&episode.episode_id);
                            continue;
                        }
                    }
                    let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                        in_flight.lock().await.remove(&episode.episode_id);
                        active_subjects
                            .lock()
                            .await
                            .remove(&episode.canonical_subject);
                        continue;
                    };
                    let worker_store = Arc::clone(&store);
                    let path = bmp_journal_path.clone();
                    let worker_in_flight = Arc::clone(&in_flight);
                    let worker_subjects = Arc::clone(&active_subjects);
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(error) =
                            process_episode(&worker_store, &episode, path.as_deref()).await
                        {
                            metrics::counter!("bonsai_oi5_reconciliation_worker_errors_total")
                                .increment(1);
                            tracing::warn!(%error, episode_id = %episode.episode_id, "OI-5 reconciliation processing failed");
                            if let Err(accounting_error) =
                                account_process_failure(&worker_store, &episode.episode_id, &error)
                                    .await
                            {
                                tracing::warn!(%accounting_error, episode_id = %episode.episode_id, "OI-5 processing failure accounting failed");
                            }
                        }
                        worker_in_flight.lock().await.remove(&episode.episode_id);
                        worker_subjects
                            .lock()
                            .await
                            .remove(&episode.canonical_subject);
                    });
                }
            }
        }
    })
}

pub fn default_bmp_journal_path() -> Option<std::path::PathBuf> {
    std::env::var("BONSAI_ROUTING_BMP_JOURNAL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(std::path::PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrichment::igp::{
        IgpEvidenceIdentity, observation_from_normalization, persist_observation,
    };
    use crate::event_time_correlation::{
        CorrelationEvidence, EventTimeCorrelator, EvidenceKind, EvidenceLifecycle,
        SubjectQualification,
    };
    use crate::igp::{
        FRR_OSPF_LSDB_COMMAND, FRR_OSPF_NEIGHBOR_COMMAND, IgpCaptureContext,
        IgpCaptureNormalization, IgpFamilyNormalizationSummary, parse_frr_ospf_lsdb,
        parse_frr_ospf_neighbors,
    };

    const DEVICE: &str = "inventory:lab:device:frr1";
    const SUBJECT_SCOPE: &str = "lab";

    fn graph_path(name: &str) -> String {
        format!("/tmp/oi5-{name}-{}.db", uuid::Uuid::new_v4())
    }

    fn current_rss_kib() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| {
                status
                    .lines()
                    .find(|line| line.starts_with("VmRSS:"))
                    .and_then(|line| {
                        line.split_whitespace()
                            .nth(1)
                            .and_then(|value| value.parse::<u64>().ok())
                    })
            })
            .unwrap_or(0)
    }

    fn command_context(command: &str, batch: &str, start: i64, end: i64) -> IgpCaptureContext {
        let mut context = IgpCaptureContext::new(command, "synthetic_integration_control");
        context.canonical_device = Some(DEVICE.into());
        context.protocol_instance = Some("0".into());
        context.batch_identity = Some(batch.into());
        context.command_started_at_ns = Some(start);
        context.command_completed_at_ns = Some(end);
        context.acquired_at_ns = Some(end);
        context.ingested_at_ns = Some(end + 1);
        context
    }

    fn neighbor_input(state: &str) -> String {
        serde_json::json!({"default":{"vrfName":"default","ospfInstance":0,"neighbors":{"192.0.2.2":[{"ifaceAddress":"10.0.0.2","localIfaceAddress":"10.0.0.1","areaId":"0.0.0.0","ifaceName":"eth1","nbrState":state,"converged":"Full","networkType":"point-to-point"}]}}}).to_string()
    }

    fn empty_neighbor_input() -> String {
        serde_json::json!({"default":{"vrfName":"default","ospfInstance":0,"neighbors":{}}})
            .to_string()
    }

    fn lsdb_input(metric: u64) -> String {
        serde_json::json!({"default":{"vrfName":"default","ospfInstance":0,"routerLinkStates":{"areas":{"0.0.0.0":[
            {"lsaType":"router","linkStateId":"192.0.2.1","advertisingRouter":"192.0.2.1","lsaAge":10,"lsaSeqNumber":"80000001","checksum":"aaaa","routerLinks":{"a":[{"linkType":"another Router (point-to-point)","neighborRouterId":"192.0.2.2","routerInterfaceAddress":"10.0.0.1","tos0Metric":metric}]}},
            {"lsaType":"router","linkStateId":"192.0.2.2","advertisingRouter":"192.0.2.2","lsaAge":10,"lsaSeqNumber":"80000001","checksum":"bbbb","routerLinks":{"a":[{"linkType":"another Router (point-to-point)","neighborRouterId":"192.0.2.1","routerInterfaceAddress":"10.0.0.2","tos0Metric":metric}]}}
        ]}}}}).to_string()
    }

    fn summary<T>(
        family: &str,
        command: &str,
        parsed: &crate::igp::IgpNormalization<T>,
        input: &str,
        start: i64,
        end: i64,
    ) -> IgpFamilyNormalizationSummary {
        IgpFamilyNormalizationSummary {
            family: family.into(),
            command: command.into(),
            outcome: "complete".into(),
            entries: parsed.entries.len(),
            positive_empty_population: parsed.positive_empty_population,
            command_started_at_ns: Some(start),
            command_completed_at_ns: Some(end),
            output_bytes: Some(input.len()),
            output_sha256: Some(parsed.input_sha256.clone()),
            scope_absent_or_inactive: parsed.scope_absent_or_inactive,
            population_coverage: parsed.population_coverage,
            declared_scope: parsed.declared_scope,
            accounting: parsed.accounting.clone(),
            diagnostics: parsed.diagnostics.clone(),
        }
    }

    fn observation(
        neighbors: &str,
        metric: u64,
        batch: &str,
        start: i64,
        end: i64,
    ) -> crate::enrichment::igp::StoredIgpObservation {
        let adj_context = command_context(FRR_OSPF_NEIGHBOR_COMMAND, batch, start, end);
        let lsdb_context = command_context(FRR_OSPF_LSDB_COMMAND, batch, start, end);
        let adjacency = parse_frr_ospf_neighbors(&adj_context, neighbors).unwrap();
        let lsdb = parse_frr_ospf_lsdb(&lsdb_context, &lsdb_input(metric)).unwrap();
        let normalization = IgpCaptureNormalization {
            adjacencies: adjacency.entries.clone(),
            link_state_entries: lsdb.entries.clone(),
            families: vec![
                summary(
                    "ospf_neighbors",
                    FRR_OSPF_NEIGHBOR_COMMAND,
                    &adjacency,
                    neighbors,
                    start,
                    end,
                ),
                summary(
                    "ospf_lsdb",
                    FRR_OSPF_LSDB_COMMAND,
                    &lsdb,
                    &lsdb_input(metric),
                    start,
                    end,
                ),
            ],
            diagnostics: Vec::new(),
        };
        let mut target = crate::config::TargetConfig {
            address: "192.0.2.11".into(),
            enabled: true,
            external_id: Some(DEVICE.into()),
            ..Default::default()
        };
        target.hostname = Some("frr1".into());
        let identity = IgpEvidenceIdentity::new(
            &target,
            IGP_FRR_ACQUISITION_PROFILE,
            "synthetic_integration_control",
            start,
            "192.0.2.11",
        );
        observation_from_normalization(
            identity,
            batch.into(),
            start,
            end,
            end + 1,
            Some("frr-test".into()),
            hex::encode(Sha256::digest(format!("{batch}:{start}:{end}").as_bytes())),
            &normalization,
        )
        .unwrap()
    }

    fn emitted_episode(receipt_start: u64) -> OperationalEpisode {
        let subject = CanonicalOperationalSubject::new(SUBJECT_SCOPE, DEVICE)
            .unwrap()
            .encode();
        let evidence = CorrelationEvidence {
            evidence_id: "critical-fixture-1".into(),
            evidence_ref: "critical-fixture-ref-1".into(),
            evidence_revision: "rev1".into(),
            kind: EvidenceKind::InterfaceTransition,
            semantic_type: "interface_down".into(),
            canonical_subject: subject,
            device_address: "192.0.2.11".into(),
            interface_name: "eth1".into(),
            subject_qualification: SubjectQualification::Exact,
            source_type: "gnmi".into(),
            authority_class: "verified_core_acquisition_execution".into(),
            collector_id: "collector".into(),
            collector_epoch: "1".into(),
            collector_sequence: 1,
            authority_epoch: 1,
            authority_instance: 1,
            collector_session_generation: 1,
            execution_generation: 1,
            continuity_domain: "exec".into(),
            session_id: "session".into(),
            event_time_ns: receipt_start.saturating_sub(100),
            receipt_time_ns: receipt_start,
            time_quality: "source_reported_unverified".into(),
            lifecycle: EvidenceLifecycle::ObservedTransition,
            validity: "current_when_projected".into(),
            coverage: "single_source_completeness_unknown".into(),
            reported_state: "down".into(),
            interval_start_event_time_ns: 0,
            interval_end_event_time_ns: 0,
            detail_json: serde_json::json!({
                "critical_observation": {
                    "collector_received_at_ns": receipt_start,
                    "core_received_at_ns": receipt_start,
                    "durable_accepted_at_ns": receipt_start,
                }
            })
            .to_string(),
        };
        let mut correlator =
            EventTimeCorrelator::new(crate::event_time_correlation::EventTimeCorrelationConfig {
                association_horizon_ns: 10,
                allowed_lateness_ns: 1,
                ..Default::default()
            });
        correlator.record(evidence);
        correlator.finalize_all();
        correlator.drain_outputs().into_iter().next().unwrap()
    }

    fn bmp_line_with_rd(
        device: &str,
        msg_type: &str,
        received: &str,
        epoch: u64,
        rd_last_byte: u8,
    ) -> String {
        serde_json::json!({
            "id": uuid::Uuid::new_v4(),
            "received_at": received,
            "speaker_addr": "192.0.2.11",
            "exporter_instance": "vexp:test",
            "device_id": device,
            "payload": {
                "type": msg_type,
                "peer_header": {
                    "peer_type": "GlobalInstance",
                    "peer_flags": 64,
                    "peer_distinguisher": [0,0,0,0,0,0,0,rd_last_byte],
                    "peer_address": "192.0.2.99",
                    "peer_as": 65001,
                    "peer_bgp_id": "192.0.2.99",
                    "timestamp": received,
                    "rib_type": "AdjRibInPostPolicy"
                }
            },
            "session_epoch": epoch
        })
        .to_string()
    }

    fn bmp_line(device: &str, msg_type: &str, received: &str, epoch: u64) -> String {
        bmp_line_with_rd(device, msg_type, received, epoch, 0)
    }

    #[test]
    fn bmp_positive_stability_requires_mapped_session_coverage_and_is_not_route_proof() {
        let path = std::env::temp_dir().join(format!("oi5-bmp-{}.jsonl", uuid::Uuid::new_v4()));
        let lines = [
            bmp_line(DEVICE, "peer_up", "2026-01-01T00:00:00Z", 7),
            bmp_line(DEVICE, "route_monitoring", "2026-01-01T00:10:01Z", 7),
        ];
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        let start = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:05:00Z")
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap();
        let end = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:06:00Z")
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap();
        let evidence = bmp_control_from_journal(&path, DEVICE, start, end);
        assert_eq!(evidence.disposition, "incomplete_visibility");
        assert_eq!(
            evidence.coverage,
            "same_session_establishment_observed_before_and_activity_after_interval_continuity_unproven"
        );
        assert!(evidence.limitations[0].contains("not prefix reachability"));
        assert!(
            evidence
                .limitations
                .iter()
                .any(|item| item.contains("does not prove uninterrupted"))
        );
        assert!(!evidence.evidence_refs.is_empty());
    }

    #[test]
    fn bmp_cross_vrf_epoch_and_legacy_attribution_do_not_establish_positive_default_control() {
        let path =
            std::env::temp_dir().join(format!("oi5-bmp-scope-{}.jsonl", uuid::Uuid::new_v4()));
        let start = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:05:00Z")
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap();
        let end = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:06:00Z")
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap();

        let lines = [
            bmp_line(DEVICE, "peer_up", "2026-01-01T00:00:00Z", 7),
            bmp_line_with_rd(DEVICE, "peer_up", "2026-01-01T00:00:01Z", 7, 1),
            bmp_line_with_rd(DEVICE, "route_monitoring", "2026-01-01T00:10:01Z", 7, 1),
        ];
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        let evidence = bmp_control_from_journal(&path, DEVICE, start, end);
        assert_eq!(evidence.disposition, "incomplete_visibility");
        assert_eq!(evidence.coverage, "interval_coverage_incomplete");
        assert!(
            evidence
                .limitations
                .iter()
                .any(|item| item.contains("non-default BMP peer evidence"))
        );

        let lines = [
            bmp_line(DEVICE, "peer_up", "2026-01-01T00:00:00Z", 7),
            bmp_line(DEVICE, "route_monitoring", "2026-01-01T00:10:01Z", 8),
        ];
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        let evidence = bmp_control_from_journal(&path, DEVICE, start, end);
        assert_eq!(evidence.disposition, "incomplete_visibility");
        assert!(evidence.coverage.contains("multiple_mapped"));

        let legacy = [
            bmp_line(DEVICE, "peer_up", "2026-01-01T00:00:00Z", 7).replace("vexp:test", "exp:test"),
            bmp_line(DEVICE, "route_monitoring", "2026-01-01T00:10:01Z", 7)
                .replace("vexp:test", "exp:test"),
        ];
        std::fs::write(&path, legacy.join("\n") + "\n").unwrap();
        let evidence = bmp_control_from_journal(&path, DEVICE, start, end);
        assert_eq!(evidence.disposition, "unmapped_session");
        assert_ne!(evidence.disposition, "positively_stable");
    }

    #[test]
    fn bmp_unmapped_peer_or_peer_down_is_not_stable() {
        let path =
            std::env::temp_dir().join(format!("oi5-bmp-negative-{}.jsonl", uuid::Uuid::new_v4()));
        let lines = [
            bmp_line(
                "inventory:lab:device:other",
                "peer_up",
                "2026-01-01T00:00:00Z",
                7,
            ),
            bmp_line(
                "inventory:lab:device:other",
                "route_monitoring",
                "2026-01-01T00:10:01Z",
                7,
            ),
        ];
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        let start = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:05:00Z")
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap();
        let end = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:06:00Z")
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap();
        let evidence = bmp_control_from_journal(&path, DEVICE, start, end);
        assert_eq!(evidence.disposition, "unmapped_session");

        let lines = [
            bmp_line(DEVICE, "peer_up", "2026-01-01T00:00:00Z", 7),
            bmp_line(DEVICE, "peer_down", "2026-01-01T00:05:30Z", 7),
            bmp_line(DEVICE, "route_monitoring", "2026-01-01T00:10:01Z", 7),
        ];
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        let evidence = bmp_control_from_journal(&path, DEVICE, start, end);
        assert_eq!(evidence.disposition, "observed_change");

        let disconnect = serde_json::json!({
            "record_kind": "transport_disconnect",
            "speaker_addr": "192.0.2.11",
            "exporter_instance": "vexp:test",
            "session_epoch": 7,
            "disconnected_at": "2026-01-01T00:05:45Z",
            "reason": "tcp_closed"
        })
        .to_string();
        let lines = [
            bmp_line(DEVICE, "peer_up", "2026-01-01T00:00:00Z", 7),
            disconnect,
            bmp_line(DEVICE, "route_monitoring", "2026-01-01T00:10:01Z", 7),
        ];
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        let evidence = bmp_control_from_journal(&path, DEVICE, start, end);
        assert_eq!(evidence.disposition, "observed_change");
        assert!(
            evidence
                .contradictory_evidence_refs
                .iter()
                .any(|item| item.contains("transport-disconnect"))
        );
    }

    fn pending_state(
        episode_id: &str,
        subject_device: &str,
        retry_at: i64,
        deadline: i64,
    ) -> Oi5ReconciliationState {
        Oi5ReconciliationState {
            schema_version: OI5_PENDING_SCHEMA.into(),
            state_id: reconciliation_state_id(episode_id),
            episode_id: episode_id.into(),
            episode_evidence_key: format!("key-{episode_id}"),
            canonical_subject: CanonicalOperationalSubject::new(SUBJECT_SCOPE, subject_device)
                .unwrap()
                .encode(),
            interface_name: "eth1".into(),
            status: "awaiting_after_capture".into(),
            created_at_ns: 1,
            updated_at_ns: 1,
            deadline_at_ns: deadline,
            before_snapshot_id: None,
            after_snapshot_id: None,
            reconciliation_id: None,
            missing_prerequisites: vec!["after_capture_not_retained_yet".into()],
            last_error: None,
            retry_count: 0,
            next_retry_at_ns: retry_at,
        }
    }

    #[tokio::test]
    async fn production_pending_scan_rotates_beyond_first_page_and_applies_retry_before_limit() {
        let path = graph_path("pending-scan");
        let store = crate::graph::GraphStore::open(&path, 256 * 1024 * 1024).unwrap();
        let now = crate::graph::common::now_ns();
        // The lexicographically first page is entirely deferred. Retry
        // eligibility must be applied before the final scheduling limit rather
        // than repeatedly selecting that same bounded window.
        for i in 0..(MAX_OI5_PENDING_STATES_PER_SWEEP as usize + 20) {
            let id = format!("ep-{i:04}");
            let device = if i % 2 == 0 {
                "inventory:lab:device:frr1"
            } else {
                "inventory:lab:device:frr2"
            };
            let retry = if i < MAX_OI5_PENDING_STATES_PER_SWEEP as usize {
                now + 60 * 1_000_000_000
            } else {
                0
            };
            write_reconciliation_state(
                &store,
                &pending_state(&id, device, retry, now + 600 * 1_000_000_000),
            )
            .await
            .unwrap();
        }
        let scan = scan_pending_states_for_scheduling(&store, "", now, 0)
            .await
            .unwrap();
        assert_eq!(scan.eligible_states.len(), 20);
        assert!(
            scan.eligible_states
                .iter()
                .all(|state| state.episode_id
                    >= format!("ep-{:04}", MAX_OI5_PENDING_STATES_PER_SWEEP))
        );
        assert!(scan.scanned_enabled_states > MAX_OI5_PENDING_STATES_PER_SWEEP as usize);
        // Exercise the same bounded admission shape as the worker: exactly two
        // analysis permits are available for the selected eligible population;
        // remaining work stays durable rather than being spawned unboundedly.
        let permits = std::sync::Arc::new(tokio::sync::Semaphore::new(2));
        let mut held_permits = Vec::new();
        let mut acquired = 0usize;
        for _ in &scan.eligible_states {
            if let Ok(permit) = permits.clone().try_acquire_owned() {
                held_permits.push(permit);
                acquired += 1;
            }
        }
        drop(held_permits);
        assert_eq!(acquired, 2.min(scan.eligible_states.len()));
        if scan.eligible_states.len() > 2 {
            assert_eq!(acquired, 2);
        }

        // With eligible work throughout the queue, the rotating durable-name
        // cursor makes progress beyond the first page on a following sweep.
        for state in scan.eligible_states {
            let mut terminal = state;
            terminal.status = "completed".into();
            write_reconciliation_state(&store, &terminal).await.unwrap();
        }
        let second = scan_pending_states_for_scheduling(
            &store,
            &scan.next_scan_after_name,
            now + 120 * 1_000_000_000,
            1,
        )
        .await
        .unwrap();
        assert!(
            second
                .eligible_states
                .iter()
                .any(|state| state.episode_id.starts_with("ep-")),
            "second scan must continue across the rotating population"
        );
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn pending_admission_ceiling_is_explicit_and_does_not_acknowledge_discovery() {
        let path = graph_path("admission-ceiling");
        let store = crate::graph::GraphStore::open(&path, 256 * 1024 * 1024).unwrap();
        let now = crate::graph::common::now_ns();
        for i in 0..(MAX_OI5_PENDING_ADMITTED_STATES - 1) {
            write_reconciliation_state(
                &store,
                &pending_state(
                    &format!("fill-{i:05}"),
                    "inventory:lab:device:frr1",
                    0,
                    now + 600 * 1_000_000_000,
                ),
            )
            .await
            .unwrap();
        }

        // A malformed payload uses the same persistent population ceiling when
        // capacity exists: it is explicit terminal evidence and consumes the
        // final admitted-state slot rather than bypassing the ceiling.
        let malformed_error = serde_json::from_str::<OperationalEpisode>("not-json").unwrap_err();
        let disposition = account_malformed_discovered_episode(
            &store,
            "malformed-with-capacity",
            &malformed_error,
        )
        .await
        .unwrap();
        assert_eq!(
            disposition,
            MalformedDiscoveryDisposition::TerminalStateWritten
        );
        assert_eq!(
            store
                .count_config_items(OI5_PENDING_CONFIG_CLASS)
                .await
                .unwrap(),
            MAX_OI5_PENDING_ADMITTED_STATES
        );
        let malformed_state = read_reconciliation_state(&store, "malformed-with-capacity")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(malformed_state.status, "failed_closed");
        assert!(
            malformed_state
                .last_error
                .as_deref()
                .unwrap_or_default()
                .contains("persisted OI-4 episode payload is malformed")
        );

        let episode = emitted_episode(now as u64);
        let error = admit_discovered_episode(&store, "det-overflow", &episode)
            .await
            .expect_err("admission ceiling must fail closed");
        assert!(error.to_string().contains("pending admission ceiling"));
        assert!(
            read_reconciliation_state(&store, &episode.episode_id)
                .await
                .unwrap()
                .is_none(),
            "rejected discovery must not be durably acknowledged"
        );

        // At the ceiling, another malformed row must not create unbounded
        // terminal accumulation. It is still safe for discovery to advance
        // because the payload cannot become valid; the dropped terminal row is
        // explicitly accounted in one bounded durable record.
        let disposition = account_malformed_discovered_episode(
            &store,
            "malformed-over-capacity",
            &malformed_error,
        )
        .await
        .unwrap();
        assert_eq!(
            disposition,
            MalformedDiscoveryDisposition::StateCeilingNotAdmitted
        );
        assert_eq!(
            store
                .count_config_items(OI5_PENDING_CONFIG_CLASS)
                .await
                .unwrap(),
            MAX_OI5_PENDING_ADMITTED_STATES
        );
        assert!(
            read_reconciliation_state(&store, "malformed-over-capacity")
                .await
                .unwrap()
                .is_none(),
            "over-ceiling malformed discovery must not add a terminal state"
        );
        let accounting_item = store
            .get_config_item(OI5_MALFORMED_DISCOVERY_ACCOUNTING_ID)
            .await
            .unwrap()
            .expect("durable malformed-admission overload accounting");
        assert_eq!(
            accounting_item.config_class,
            OI5_MALFORMED_DISCOVERY_ACCOUNTING_CLASS
        );
        let accounting: Oi5MalformedDiscoveryAccounting =
            serde_json::from_str(&accounting_item.content_json).unwrap();
        assert_eq!(accounting.state_ceiling_not_admitted_count, 1);
        assert_eq!(
            accounting.first_detection_id.as_deref(),
            Some("malformed-over-capacity")
        );
        assert_eq!(
            accounting.latest_detection_id.as_deref(),
            Some("malformed-over-capacity")
        );
        assert!(!accounting.latest_error_excerpt.is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn worker_deadline_is_hard_and_in_flight_terminal_completion_is_immutable() {
        let path = graph_path("worker-deadline-inflight");
        let store = crate::graph::GraphStore::open(&path, 256 * 1024 * 1024).unwrap();
        let now = crate::graph::common::now_ns();
        let state = pending_state(
            "ep-active-deadline",
            "inventory:lab:device:frr1",
            0,
            now - 1,
        );
        write_reconciliation_state(&store, &state).await.unwrap();
        let mut active = std::collections::BTreeSet::new();
        active.insert(state.episode_id.clone());
        let in_flight = tokio::sync::Mutex::new(active);

        // The worker deadline is a hard admission deadline, but an analysis
        // already admitted before it must not be marked expired underneath
        // itself by a later sweep.
        let disposition = enforce_worker_deadline_before_admission(&store, &state, now, &in_flight)
            .await
            .unwrap();
        assert_eq!(disposition, WorkerDeadlineDisposition::ActiveAnalysis);
        let persisted = read_reconciliation_state(&store, &state.episode_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(persisted.status, state.status);
        assert_ne!(persisted.status, "expired_analysis_window");

        // Simulate the admitted analysis completing after the deadline. Once
        // the in-flight fence is released, a stale sweep using the pre-completion
        // state still cannot overwrite the terminal completion.
        let mut completed = state.clone();
        completed.status = "completed".into();
        completed.reconciliation_id = Some("recon-completed-after-deadline".into());
        completed.updated_at_ns = now + 1;
        write_reconciliation_state(&store, &completed)
            .await
            .unwrap();
        in_flight.lock().await.remove(&state.episode_id);
        let disposition = enforce_worker_deadline_before_admission(&store, &state, now, &in_flight)
            .await
            .unwrap();
        assert_eq!(disposition, WorkerDeadlineDisposition::TerminalOrChanged);
        let persisted = read_reconciliation_state(&store, &state.episode_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(persisted.status, "completed");
        assert_eq!(
            persisted.reconciliation_id.as_deref(),
            Some("recon-completed-after-deadline")
        );

        // Without an in-flight or completed analysis, an overdue unadmitted
        // state is terminally expired and leaves the enabled scheduling queue.
        let overdue = pending_state(
            "ep-overdue-unadmitted",
            "inventory:lab:device:frr1",
            0,
            now - 1,
        );
        write_reconciliation_state(&store, &overdue).await.unwrap();
        let disposition =
            enforce_worker_deadline_before_admission(&store, &overdue, now, &in_flight)
                .await
                .unwrap();
        assert_eq!(disposition, WorkerDeadlineDisposition::Expired);
        let persisted = read_reconciliation_state(&store, &overdue.episode_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(persisted.status, "expired_analysis_window");
        assert!(
            persisted
                .missing_prerequisites
                .iter()
                .any(|item| item == "analysis_window_expired_before_resolution")
        );
        assert!(
            store
                .list_enabled_config_items_bounded(OI5_PENDING_CONFIG_CLASS, 16)
                .await
                .unwrap()
                .iter()
                .all(|item| item.name != overdue.episode_id),
            "expired terminal state must leave the enabled scheduling queue"
        );

        // A state inside the hard admission window remains schedulable.
        let admissible = pending_state(
            "ep-admissible",
            "inventory:lab:device:frr1",
            0,
            now + 60 * 1_000_000_000,
        );
        write_reconciliation_state(&store, &admissible)
            .await
            .unwrap();
        let disposition =
            enforce_worker_deadline_before_admission(&store, &admissible, now, &in_flight)
                .await
                .unwrap();
        assert_eq!(disposition, WorkerDeadlineDisposition::Admissible);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn bmp_oversized_record_is_bounded_and_visibility_is_incomplete() {
        let path =
            std::env::temp_dir().join(format!("oi5-bmp-oversized-{}.jsonl", uuid::Uuid::new_v4()));
        let mut oversized = String::from(r#"{"device_id":""#);
        oversized.push_str(DEVICE);
        oversized.push_str(r#"","pad":""#);
        oversized.push_str(&"x".repeat(MAX_BMP_JOURNAL_CONTROL_RECORD_BYTES));
        oversized.push_str(r#""}"#);
        oversized.push('\n');
        std::fs::write(&path, oversized).unwrap();
        let evidence = bmp_control_from_journal(&path, DEVICE, 1, 2);
        assert_eq!(evidence.disposition, "incomplete_visibility");
        assert_eq!(
            evidence.coverage,
            "bmp_journal_scan_or_peer_identity_truncated"
        );
        assert!(
            evidence
                .limitations
                .iter()
                .any(|item| item.contains("malformed, oversized or unreadable"))
        );
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn fixture_backed_production_path_retention_episode_reconciliation_and_restart() {
        let path = graph_path("production-path");
        let store = crate::graph::GraphStore::open(&path, 256 * 1024 * 1024).unwrap();
        let now = crate::graph::common::now_ns();
        let before_start = now - 120_000_000_000;
        let before_end = before_start + 1_000_000_000;
        let receipt = now - 60_000_000_000;
        let after_start = now - 10_000_000_000;
        let after_end = after_start + 1_000_000_000;
        let before = observation(
            &neighbor_input("Full/-"),
            10,
            "batch-before",
            before_start,
            before_end,
        );
        let after = observation(
            &empty_neighbor_input(),
            20,
            "batch-after",
            after_start,
            after_end,
        );
        persist_observation(&store, &before).await.unwrap();
        persist_observation(&store, &after).await.unwrap();
        let episode = emitted_episode(receipt as u64);
        let rss_before_kib = current_rss_kib();
        let reconciliation_started = std::time::Instant::now();
        let state = process_episode(&store, &episode, None).await.unwrap();
        let reconciliation_wall_us = reconciliation_started.elapsed().as_micros();
        assert!(
            matches!(state.status.as_str(), "completed" | "completed_incomplete"),
            "state: {state:?}"
        );
        assert!(state.reconciliation_id.is_some());
        // Narrowed terminal revision contract: unchanged replay returns the
        // immutable terminal state, and even changed relevant retained evidence
        // does not rewrite the finalized snapshot-pair result in OI-5.
        let unchanged_replay = process_episode(&store, &episode, None).await.unwrap();
        assert_eq!(unchanged_replay, state);
        let changed_after = observation(
            &empty_neighbor_input(),
            30,
            "batch-after-changed",
            after_start + 1_000_000_000,
            after_end + 1_000_000_000,
        );
        persist_observation(&store, &changed_after).await.unwrap();
        let changed_replay = process_episode(&store, &episode, None).await.unwrap();
        assert_eq!(changed_replay, state);
        drop(store);
        let reopened = crate::graph::GraphStore::open(&path, 256 * 1024 * 1024).unwrap();
        let persisted = read_reconciliation_state(&reopened, &episode.episode_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(persisted.reconciliation_id, state.reconciliation_id);
        let detections = reopened
            .read_detections_filtered(
                10,
                state.reconciliation_id.clone(),
                None,
                None,
                Some(OI5_RECONCILIATION_RULE_ID.into()),
            )
            .await
            .unwrap();
        assert_eq!(detections.len(), 1);
        let before_snapshot = read_temporal_snapshot(
            &reopened,
            persisted.before_snapshot_id.as_deref().unwrap_or_default(),
        )
        .await
        .unwrap()
        .unwrap();
        let after_snapshot = read_temporal_snapshot(
            &reopened,
            persisted.after_snapshot_id.as_deref().unwrap_or_default(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            before_snapshot.descriptor.snapshot_bytes,
            serde_json::to_vec(&before_snapshot)
                .map(|v| v.len())
                .unwrap_or(0)
        );
        assert_eq!(
            after_snapshot.descriptor.snapshot_bytes,
            serde_json::to_vec(&after_snapshot)
                .map(|v| v.len())
                .unwrap_or(0)
        );
        let state_bytes = serde_json::to_vec(&persisted).map(|v| v.len()).unwrap_or(0);
        let detection_features_bytes = detections[0].features_json.len();
        let rss_after_kib = current_rss_kib();
        println!(
            "OI5_FIXTURE_MEASUREMENT before_snapshot_bytes={} after_snapshot_bytes={} retained_snapshot_bytes={} reconciliation_wall_us={} detection_features_bytes={} state_bytes={} rss_before_kib={} rss_after_kib={} rss_delta_kib={}",
            before_snapshot.descriptor.snapshot_bytes,
            after_snapshot.descriptor.snapshot_bytes,
            before_snapshot.descriptor.snapshot_bytes + after_snapshot.descriptor.snapshot_bytes,
            reconciliation_wall_us,
            detection_features_bytes,
            state_bytes,
            rss_before_kib,
            rss_after_kib,
            rss_after_kib.saturating_sub(rss_before_kib)
        );
        assert!(
            reopened
                .list_enabled_config_items_bounded(OI5_PENDING_CONFIG_CLASS, 10)
                .await
                .unwrap()
                .is_empty(),
            "terminal reconciliation states must not remain in the recovery work queue"
        );
    }

    #[tokio::test]
    async fn terminal_state_reclamation_is_conditional_and_reclaims_exact_result_lifecycle() {
        let path = graph_path("terminal-reclaim");
        let store = crate::graph::GraphStore::open(&path, 256 * 1024 * 1024).unwrap();
        let now = crate::graph::common::now_ns();
        let mut state = pending_state(
            "ep-terminal-reclaim",
            "inventory:lab:device:frr1",
            0,
            now - 1,
        );
        state.status = "completed_incomplete".into();
        state.updated_at_ns = now - OI5_TERMINAL_STATE_RETENTION_NS - 1_000_000_000;
        state.reconciliation_id = Some("recon-terminal-reclaim".into());
        write_reconciliation_state(&store, &state).await.unwrap();
        let features = serde_json::json!({"fixture":"terminal-result"}).to_string();
        store
            .write_detection_with_identity(
                state.canonical_subject.clone(),
                OI5_RECONCILIATION_RULE_ID.into(),
                "warning".into(),
                features,
                r#"["gnmi"]"#.into(),
                0,
                now,
                String::new(),
                Vec::new(),
                state.reconciliation_id.clone(),
            )
            .await
            .unwrap();
        assert_eq!(reclaim_terminal_states(&store).await.unwrap(), 1);
        assert!(
            read_reconciliation_state(&store, &state.episode_id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .read_detections_filtered(
                    1,
                    state.reconciliation_id.clone(),
                    None,
                    None,
                    Some(OI5_RECONCILIATION_RULE_ID.into()),
                )
                .await
                .unwrap()
                .is_empty(),
            "terminal result must share the bounded lifecycle"
        );

        // A disabled row that changed after enumeration is not reclaimed by a
        // stale terminal-state contract.
        let mut race = pending_state("ep-terminal-race", "inventory:lab:device:frr1", 0, now - 1);
        race.status = "completed".into();
        race.updated_at_ns = now - OI5_TERMINAL_STATE_RETENTION_NS - 1_000_000_000;
        write_reconciliation_state(&store, &race).await.unwrap();
        let enumerated = store
            .list_disabled_config_items_bounded(OI5_PENDING_CONFIG_CLASS, 8)
            .await
            .unwrap()
            .into_iter()
            .find(|item| item.id == race.state_id)
            .unwrap();
        let mut reenabled = race.clone();
        reenabled.status = "awaiting_after_capture".into();
        write_reconciliation_state(&store, &reenabled)
            .await
            .unwrap();
        assert!(
            !store
                .delete_config_item_if_contract(ConfigItemDeleteContract {
                    id: enumerated.id,
                    config_class: OI5_PENDING_CONFIG_CLASS.into(),
                    expected_version: enumerated.version,
                    expected_content_json: enumerated.content_json,
                    require_disabled: true,
                    active_reference: None,
                })
                .await
                .unwrap()
        );
        assert!(
            read_reconciliation_state(&store, &race.episode_id)
                .await
                .unwrap()
                .is_some()
        );
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn missing_baseline_with_after_capture_expires_at_deadline() {
        let path = graph_path("missing-baseline-deadline");
        let store = crate::graph::GraphStore::open(&path, 256 * 1024 * 1024).unwrap();
        let now = crate::graph::common::now_ns();
        let policy = TemporalReconciliationPolicy::default();
        let receipt = now
            - policy.max_after_capture_delay_ns
            - policy.max_capture_separation_ns
            - 1_000_000_000;
        let after_start = receipt + 1_000_000_000;
        let after = observation(
            &empty_neighbor_input(),
            20,
            "batch-after-only",
            after_start,
            after_start + 1_000_000_000,
        );
        persist_observation(&store, &after).await.unwrap();
        let episode = emitted_episode(receipt as u64);
        let state = process_episode(&store, &episode, None).await.unwrap();
        assert_eq!(state.status, "expired_analysis_window");
        assert!(
            state
                .missing_prerequisites
                .iter()
                .any(|item| item == "missing_baseline_analysis_window_expired"),
            "state: {state:?}"
        );
        assert!(
            store
                .list_enabled_config_items_bounded(OI5_PENDING_CONFIG_CLASS, 8)
                .await
                .unwrap()
                .is_empty(),
            "expired terminal state must leave the enabled scheduling queue"
        );
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn pending_after_capture_replay_and_conflict_fail_closed() {
        let path = graph_path("pending-conflict");
        let store = crate::graph::GraphStore::open(&path, 256 * 1024 * 1024).unwrap();
        let now = crate::graph::common::now_ns();
        let before_start = now - 120_000_000_000;
        let before_end = before_start + 1_000_000_000;
        let receipt = now - 60_000_000_000;
        let before = observation(
            &neighbor_input("Full/-"),
            10,
            "batch-before",
            before_start,
            before_end,
        );
        persist_observation(&store, &before).await.unwrap();
        let episode = emitted_episode(receipt as u64);
        let state = process_episode(&store, &episode, None).await.unwrap();
        assert_eq!(state.status, "awaiting_after_capture");
        let recovery_items = store
            .list_enabled_config_items_bounded(OI5_PENDING_CONFIG_CLASS, 10)
            .await
            .unwrap();
        assert_eq!(recovery_items.len(), 1);
        assert_eq!(recovery_items[0].name, episode.episode_id);
        let replay = process_episode(&store, &episode, None).await.unwrap();
        assert_eq!(replay.state_id, state.state_id);

        let byte_ceiling_err = crate::temporal_igp_retention::retain_temporal_observation(
            &store,
            &before,
            crate::temporal_igp_retention::TemporalIgpRetentionConfig {
                max_snapshot_bytes: 1,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(
            byte_ceiling_err
                .to_string()
                .contains("individual byte ceiling")
        );

        let conflict = observation(
            &neighbor_input("Full/-"),
            20,
            "batch-before",
            before_start,
            before_end,
        );
        let err = crate::temporal_igp_retention::retain_temporal_observation(
            &store,
            &conflict,
            crate::temporal_igp_retention::TemporalIgpRetentionConfig::default(),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("conflicting temporal IGP capture identity")
        );
    }

    #[tokio::test]
    async fn intervening_acquisition_gap_is_explicit_in_reconciliation_evidence() {
        let path = graph_path("coverage-gap");
        let store = crate::graph::GraphStore::open(&path, 256 * 1024 * 1024).unwrap();
        let now = crate::graph::common::now_ns();
        let before_start = now - 120_000_000_000;
        let before_end = before_start + 1_000_000_000;
        let receipt = now - 60_000_000_000;
        let after_start = now - 10_000_000_000;
        let after_end = after_start + 1_000_000_000;
        let before = observation(
            &neighbor_input("Full/-"),
            10,
            "batch-before",
            before_start,
            before_end,
        );
        let after = observation(
            &empty_neighbor_input(),
            20,
            "batch-after",
            after_start,
            after_end,
        );
        persist_observation(&store, &before).await.unwrap();
        persist_observation(&store, &after).await.unwrap();
        let mut target = crate::config::TargetConfig {
            address: "192.0.2.11".into(),
            enabled: true,
            external_id: Some(DEVICE.into()),
            ..Default::default()
        };
        target.hostname = Some("frr1".into());
        crate::temporal_igp_retention::record_temporal_acquisition_gap(
            &store,
            &target,
            IGP_FRR_ACQUISITION_PROFILE,
            before_end + 1,
            "command_failed",
            "synthetic gap control",
        )
        .await
        .unwrap();
        let episode = emitted_episode(receipt as u64);
        let state = process_episode(&store, &episode, None).await.unwrap();
        assert_eq!(state.status, "completed_incomplete");
        assert!(
            state
                .missing_prerequisites
                .contains(&"absence_of_known_intervening_coverage_gaps".into())
        );
    }

    fn state_for(episode_id: &str, subject: &str, created: i64) -> Oi5ReconciliationState {
        Oi5ReconciliationState {
            schema_version: OI5_PENDING_SCHEMA.into(),
            state_id: reconciliation_state_id(episode_id),
            episode_id: episode_id.into(),
            episode_evidence_key: "key".into(),
            canonical_subject: subject.into(),
            interface_name: "eth1".into(),
            status: "pending".into(),
            created_at_ns: created,
            updated_at_ns: created,
            deadline_at_ns: created + 1_000,
            before_snapshot_id: None,
            after_snapshot_id: None,
            reconciliation_id: None,
            missing_prerequisites: Vec::new(),
            last_error: None,
            retry_count: 0,
            next_retry_at_ns: 0,
        }
    }

    #[test]
    fn fair_state_order_interleaves_high_rate_and_other_devices() {
        let mut states = Vec::new();
        for i in 0..8 {
            states.push(state_for(&format!("hot-{i}"), "scope\0hot-device", i));
        }
        states.push(state_for("cold-0", "scope\0cold-device", 100));
        states.push(state_for("cold-1", "scope\0cold-device", 101));
        let ordered = fair_state_order(states, 0);
        let first_subjects: Vec<_> = ordered
            .iter()
            .take(4)
            .map(|state| state.canonical_subject.as_str())
            .collect();
        assert!(first_subjects.contains(&"scope\0cold-device"));
        assert!(first_subjects.contains(&"scope\0hot-device"));
        assert_eq!(ordered.len(), 10);
    }

    #[tokio::test]
    async fn durable_discovery_cursor_pages_more_than_latest_sweep_population() {
        let path = graph_path("discovery-pagination");
        let store = crate::graph::GraphStore::open(&path, 256 * 1024 * 1024).unwrap();
        let base = crate::graph::common::now_ns() - 1_000_000;
        for i in 0..(MAX_EPISODES_PER_SWEEP as i64 + 8) {
            let mut episode = emitted_episode(2_000_100);
            episode.episode_id = format!("fixture-episode-{i:03}");
            episode.opening_event_time_ns = episode.opening_event_time_ns.saturating_add(i as u64);
            let features = serde_json::to_string(&episode).unwrap();
            store
                .write_detection_with_identity(
                    "192.0.2.11".into(),
                    "interface_operational_episode".into(),
                    "info".into(),
                    features,
                    "[\"fixture\"]".into(),
                    0,
                    base + i,
                    String::new(),
                    Vec::new(),
                    Some(episode.episode_id.clone()),
                )
                .await
                .unwrap();
        }
        let mut cursor = Oi5DiscoveryCursor::default();
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..8 {
            let page = store
                .read_detection_rule_page(
                    "interface_operational_episode".into(),
                    OI5_DISCOVERY_PAGE_SIZE,
                    cursor.fired_at_ns,
                    cursor.detection_id.clone(),
                )
                .await
                .unwrap();
            if page.is_empty() {
                break;
            }
            for row in page {
                cursor = Oi5DiscoveryCursor {
                    fired_at_ns: row.fired_at_ns,
                    detection_id: row.id.clone(),
                };
                seen.insert(row.id);
            }
        }
        assert_eq!(seen.len(), (MAX_EPISODES_PER_SWEEP + 8) as usize);
        assert!(seen.contains("fixture-episode-000"));
        assert!(seen.contains("fixture-episode-071"));
    }
}
