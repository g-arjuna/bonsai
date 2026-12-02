//! BN-013/OI-4 deterministic event-time correlation for the narrow positively
//! qualified interface/link evidence family.
//!
//! This module is deliberately not a causal RCA engine. It associates exact
//! canonical-subject evidence by source-reported event time and preserves the
//! qualification of that association. Processing time is used only for local
//! scheduling/idle expiry, never as the network event timestamp.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};

fn stable_id(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    format!("{:x}", hasher.finalize())
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SubjectQualification {
    Exact,
    Unresolved,
    Ambiguous,
    Conflicting,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    InterfaceTransition,
    MetricInterval,
    IndependentSignal,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceLifecycle {
    ObservedTransition,
    InitialBaseline,
    ReconnectBaseline,
    Withdrawal,
    UnknownContinuity,
    HistoricalObservation,
    Measurement,
    Unqualified,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct CorrelationEvidence {
    /// Stable original evidence identity. Exact duplicates with this identity
    /// never multiply corroboration.
    pub evidence_id: String,
    /// Durable graph event/receipt/interval reference when one exists.
    pub evidence_ref: String,
    pub kind: EvidenceKind,
    pub semantic_type: String,
    /// Canonical scoped device identity, never merely a management address.
    pub canonical_subject: String,
    /// Compatibility device address for the existing DetectionEvent surface.
    /// This is never the correlation identity.
    pub device_address: String,
    pub interface_name: String,
    pub subject_qualification: SubjectQualification,
    pub source_type: String,
    pub authority_class: String,
    pub event_time_ns: u64,
    pub receipt_time_ns: u64,
    pub time_quality: String,
    pub lifecycle: EvidenceLifecycle,
    pub validity: String,
    pub coverage: String,
    /// Optional state asserted by independent evidence (up/down/unknown).
    pub reported_state: String,
    pub interval_start_event_time_ns: u64,
    pub interval_end_event_time_ns: u64,
    pub detail_json: String,
}

impl CorrelationEvidence {
    pub fn estimated_bytes(&self) -> usize {
        self.evidence_id.len()
            + self.evidence_ref.len()
            + self.semantic_type.len()
            + self.canonical_subject.len()
            + self.device_address.len()
            + self.interface_name.len()
            + self.source_type.len()
            + self.authority_class.len()
            + self.time_quality.len()
            + self.validity.len()
            + self.coverage.len()
            + self.reported_state.len()
            + self.detail_json.len()
            + 256
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EventTimeCorrelationConfig {
    pub association_horizon_ns: u64,
    pub max_subjects: usize,
    pub max_evidence_per_subject: usize,
    pub max_unresolved_evidence: usize,
    pub max_pending_outputs: usize,
    pub max_retained_bytes: usize,
    pub idle_finalize_ns: u64,
}

impl Default for EventTimeCorrelationConfig {
    fn default() -> Self {
        Self {
            association_horizon_ns: 10_000_000_000,
            max_subjects: 4096,
            max_evidence_per_subject: 128,
            max_unresolved_evidence: 2048,
            max_pending_outputs: 1024,
            max_retained_bytes: 16 * 1024 * 1024,
            idle_finalize_ns: 30_000_000_000,
        }
    }
}

impl EventTimeCorrelationConfig {
    pub fn sanitized(mut self) -> Self {
        self.association_horizon_ns = self
            .association_horizon_ns
            .clamp(1_000_000, 3_600_000_000_000);
        self.max_subjects = self.max_subjects.clamp(1, 65_536);
        self.max_evidence_per_subject = self.max_evidence_per_subject.clamp(2, 4096);
        self.max_unresolved_evidence = self.max_unresolved_evidence.clamp(1, 65_536);
        self.max_pending_outputs = self.max_pending_outputs.clamp(1, 65_536);
        self.max_retained_bytes = self.max_retained_bytes.clamp(64 * 1024, 512 * 1024 * 1024);
        self.idle_finalize_ns = self
            .idle_finalize_ns
            .clamp(1_000_000_000, 86_400_000_000_000);
        self
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct EpisodeEvidenceRef {
    pub evidence_id: String,
    pub evidence_ref: String,
    pub kind: EvidenceKind,
    pub semantic_type: String,
    pub source_type: String,
    pub authority_class: String,
    pub event_time_ns: u64,
    pub lifecycle: EvidenceLifecycle,
    pub relationship: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct OperationalEpisode {
    pub episode_id: String,
    pub canonical_subject: String,
    pub device_address: String,
    pub interface_name: String,
    pub opening_evidence_id: String,
    pub opening_event_time_ns: u64,
    pub closing_event_time_ns: Option<u64>,
    pub observation_time_range_ns: (u64, u64),
    pub receipt_time_range_ns: (u64, u64),
    pub time_quality: String,
    pub qualification: String,
    pub coverage: String,
    pub causal_conclusion: String,
    pub opening_evidence: Vec<EpisodeEvidenceRef>,
    pub supporting_evidence: Vec<EpisodeEvidenceRef>,
    pub contradictory_evidence: Vec<EpisodeEvidenceRef>,
    pub unresolved_evidence_count: u64,
    pub coverage_lost_evidence_count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordOutcome {
    Accepted,
    Duplicate,
    UnresolvedSubject,
    CoverageLimited,
    Late,
    Rejected,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CorrelationStats {
    pub input_evidence: u64,
    pub duplicates: u64,
    pub unresolved: u64,
    pub coverage_lost: u64,
    pub late: u64,
    pub rejected: u64,
    pub active_subjects: usize,
    pub retained_evidence: usize,
    pub retained_bytes: usize,
    pub pending_outputs: usize,
    pub episodes_produced: u64,
}

#[derive(Default)]
struct SubjectState {
    evidence: BTreeMap<String, CorrelationEvidence>,
    coverage_lost: u64,
    last_receipt: Option<Instant>,
}

pub struct EventTimeCorrelator {
    config: EventTimeCorrelationConfig,
    subjects: BTreeMap<String, SubjectState>,
    unresolved: VecDeque<CorrelationEvidence>,
    outputs: VecDeque<OperationalEpisode>,
    finalized_through: BTreeMap<String, u64>,
    seen_ids: HashMap<String, ()>,
    seen_order: VecDeque<String>,
    stats: CorrelationStats,
}

impl Default for EventTimeCorrelator {
    fn default() -> Self {
        Self::new(EventTimeCorrelationConfig::default())
    }
}

impl EventTimeCorrelator {
    pub fn new(config: EventTimeCorrelationConfig) -> Self {
        Self {
            config: config.sanitized(),
            subjects: BTreeMap::new(),
            unresolved: VecDeque::new(),
            outputs: VecDeque::new(),
            finalized_through: BTreeMap::new(),
            seen_ids: HashMap::new(),
            seen_order: VecDeque::new(),
            stats: CorrelationStats::default(),
        }
    }

    pub fn config(&self) -> EventTimeCorrelationConfig {
        self.config
    }

    pub fn stats(&self) -> CorrelationStats {
        let mut stats = self.stats.clone();
        stats.active_subjects = self.subjects.len();
        stats.retained_evidence = self.subjects.values().map(|s| s.evidence.len()).sum();
        stats.retained_bytes = self.retained_bytes_estimate();
        stats.pending_outputs = self.outputs.len();
        stats
    }

    pub fn retained_bytes_estimate(&self) -> usize {
        self.subjects
            .values()
            .flat_map(|s| s.evidence.values())
            .map(CorrelationEvidence::estimated_bytes)
            .sum::<usize>()
            + self
                .unresolved
                .iter()
                .map(CorrelationEvidence::estimated_bytes)
                .sum::<usize>()
    }

    fn remember_id(&mut self, id: &str) {
        if self.seen_ids.contains_key(id) {
            return;
        }
        self.seen_ids.insert(id.to_string(), ());
        self.seen_order.push_back(id.to_string());
        let cap = self
            .config
            .max_subjects
            .saturating_mul(self.config.max_evidence_per_subject);
        while self.seen_order.len() > cap.max(1024) {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen_ids.remove(&old);
            }
        }
    }

    pub fn record(&mut self, evidence: CorrelationEvidence) -> RecordOutcome {
        self.stats.input_evidence += 1;
        if evidence.evidence_id.is_empty()
            || evidence.interface_name.is_empty()
            || evidence.event_time_ns == 0
        {
            self.stats.rejected += 1;
            return RecordOutcome::Rejected;
        }
        if self.seen_ids.contains_key(&evidence.evidence_id) {
            self.stats.duplicates += 1;
            return RecordOutcome::Duplicate;
        }
        if evidence.subject_qualification != SubjectQualification::Exact
            || evidence.canonical_subject.is_empty()
        {
            self.stats.unresolved += 1;
            self.remember_id(&evidence.evidence_id);
            self.unresolved.push_back(evidence);
            while self.unresolved.len() > self.config.max_unresolved_evidence {
                self.unresolved.pop_front();
                self.stats.coverage_lost += 1;
            }
            return RecordOutcome::UnresolvedSubject;
        }

        let key = format!(
            "{}\u{1}{}",
            evidence.canonical_subject, evidence.interface_name
        );
        if self
            .finalized_through
            .get(&key)
            .is_some_and(|through| evidence.event_time_ns <= *through)
        {
            self.stats.late += 1;
            return RecordOutcome::Late;
        }
        if !self.subjects.contains_key(&key) && self.subjects.len() >= self.config.max_subjects {
            self.stats.coverage_lost += 1;
            return RecordOutcome::CoverageLimited;
        }
        self.remember_id(&evidence.evidence_id);
        let state = self.subjects.entry(key).or_default();
        let mut limited = false;
        if state.evidence.len() >= self.config.max_evidence_per_subject {
            let victim = state
                .evidence
                .values()
                .min_by_key(|e| {
                    let class_rank = match e.kind {
                        EvidenceKind::MetricInterval => 0u8,
                        EvidenceKind::IndependentSignal => 1u8,
                        EvidenceKind::InterfaceTransition => 2u8,
                    };
                    (class_rank, e.event_time_ns, e.evidence_id.clone())
                })
                .map(|e| e.evidence_id.clone());
            if let Some(victim) = victim {
                state.evidence.remove(&victim);
                state.coverage_lost += 1;
                self.stats.coverage_lost += 1;
                limited = true;
            }
        }
        state.last_receipt = Some(Instant::now());
        state
            .evidence
            .insert(evidence.evidence_id.clone(), evidence);
        while self.retained_bytes_estimate() > self.config.max_retained_bytes {
            let victim_key = self
                .subjects
                .iter()
                .filter_map(|(key, state)| {
                    state
                        .evidence
                        .values()
                        .min_by_key(|e| {
                            let class_rank = match e.kind {
                                EvidenceKind::MetricInterval => 0u8,
                                EvidenceKind::IndependentSignal => 1u8,
                                EvidenceKind::InterfaceTransition => 2u8,
                            };
                            (class_rank, e.event_time_ns, e.evidence_id.clone())
                        })
                        .map(|e| (key.clone(), e.evidence_id.clone()))
                })
                .min_by_key(|(_, id)| id.clone());
            let Some((subject_key, evidence_id)) = victim_key else {
                break;
            };
            if let Some(state) = self.subjects.get_mut(&subject_key) {
                state.evidence.remove(&evidence_id);
                state.coverage_lost += 1;
            }
            self.stats.coverage_lost += 1;
            limited = true;
        }
        if limited {
            RecordOutcome::CoverageLimited
        } else {
            RecordOutcome::Accepted
        }
    }

    fn evidence_ref(e: &CorrelationEvidence, relationship: &str) -> EpisodeEvidenceRef {
        EpisodeEvidenceRef {
            evidence_id: e.evidence_id.clone(),
            evidence_ref: e.evidence_ref.clone(),
            kind: e.kind,
            semantic_type: e.semantic_type.clone(),
            source_type: e.source_type.clone(),
            authority_class: e.authority_class.clone(),
            event_time_ns: e.event_time_ns,
            lifecycle: e.lifecycle,
            relationship: relationship.to_string(),
        }
    }

    fn build_episodes(&self, canonical_key: &str, state: &SubjectState) -> Vec<OperationalEpisode> {
        let mut parts = canonical_key.split('\u{1}');
        let canonical_subject = parts.next().unwrap_or_default().to_string();
        let interface_name = parts.next().unwrap_or_default().to_string();
        let mut ordered: Vec<&CorrelationEvidence> = state.evidence.values().collect();
        ordered.sort_by_key(|e| (e.event_time_ns, e.evidence_id.clone()));

        #[derive(Clone)]
        struct Open {
            opening: CorrelationEvidence,
            transition_refs: Vec<EpisodeEvidenceRef>,
        }
        let mut active: Option<Open> = None;
        let mut skeletons: Vec<(Open, Option<CorrelationEvidence>)> = Vec::new();
        for evidence in ordered
            .iter()
            .copied()
            .filter(|e| e.kind == EvidenceKind::InterfaceTransition)
        {
            if evidence.lifecycle != EvidenceLifecycle::ObservedTransition {
                continue;
            }
            match evidence.semantic_type.as_str() {
                "interface_down" => {
                    if let Some(open) = active.as_mut() {
                        // A repeated DOWN notification is evidence of repeated notification,
                        // not proof of another physical transition while already down.
                        open.transition_refs
                            .push(Self::evidence_ref(evidence, "repeated_down_notification"));
                    } else {
                        active = Some(Open {
                            opening: evidence.clone(),
                            transition_refs: vec![Self::evidence_ref(
                                evidence,
                                "opening_witnessed_transition",
                            )],
                        });
                    }
                }
                "interface_up" => {
                    if let Some(open) = active.take() {
                        if evidence.event_time_ns >= open.opening.event_time_ns {
                            let mut open = open;
                            open.transition_refs
                                .push(Self::evidence_ref(evidence, "closing_witnessed_transition"));
                            skeletons.push((open, Some(evidence.clone())));
                        } else {
                            let mut open = open;
                            open.transition_refs.push(Self::evidence_ref(
                                evidence,
                                "contradictory_out_of_order_recovery",
                            ));
                            skeletons.push((open, None));
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(open) = active.take() {
            skeletons.push((open, None));
        }

        let horizon = self.config.association_horizon_ns;
        let mut episodes = Vec::new();
        for (open, closing) in skeletons {
            let opening_time = open.opening.event_time_ns;
            let close_time = closing.as_ref().map(|e| e.event_time_ns);
            let association_end = close_time.unwrap_or(opening_time).saturating_add(horizon);
            let association_start = opening_time.saturating_sub(horizon);
            let mut supporting = Vec::new();
            let mut contradictory = Vec::new();
            for evidence in ordered.iter().copied() {
                if evidence.kind == EvidenceKind::InterfaceTransition
                    && matches!(
                        evidence.semantic_type.as_str(),
                        "interface_down" | "interface_up"
                    )
                {
                    // UP/DOWN transitions are handled by the deterministic lifecycle
                    // skeleton above; they must not also be counted as independent
                    // corroboration. Recovery evidence before the opening DOWN is
                    // preserved below as contradictory lifecycle evidence.
                    if !(evidence.semantic_type == "interface_up"
                        && evidence.event_time_ns < opening_time
                        && opening_time - evidence.event_time_ns <= horizon)
                    {
                        continue;
                    }
                }
                let (start, end) = if evidence.kind == EvidenceKind::MetricInterval {
                    (
                        evidence.interval_start_event_time_ns.max(1),
                        evidence
                            .interval_end_event_time_ns
                            .max(evidence.event_time_ns),
                    )
                } else {
                    (evidence.event_time_ns, evidence.event_time_ns)
                };
                if end < association_start || start > association_end {
                    continue;
                }
                let contradicts = (!evidence.reported_state.is_empty()
                    && evidence.reported_state != "down"
                    && evidence.reported_state != "unknown")
                    || (evidence.kind == EvidenceKind::InterfaceTransition
                        && evidence.semantic_type == "interface_up"
                        && evidence.event_time_ns < opening_time);
                let relationship = match evidence.kind {
                    EvidenceKind::MetricInterval
                        if evidence.validity.contains("unavailable")
                            || evidence.validity.contains("invalid") =>
                    {
                        "measurement_discontinuity_not_zero_traffic"
                    }
                    EvidenceKind::MetricInterval => "same_subject_metric_corroboration",
                    EvidenceKind::IndependentSignal
                        if evidence.authority_class.contains("unverified") =>
                    {
                        "unverified_candidate_corroboration"
                    }
                    EvidenceKind::IndependentSignal => "same_subject_signal_corroboration",
                    EvidenceKind::InterfaceTransition
                        if evidence.semantic_type == "interface_up"
                            && evidence.event_time_ns < opening_time =>
                    {
                        "contradictory_out_of_order_recovery"
                    }
                    EvidenceKind::InterfaceTransition => "lifecycle_context_not_failure_evidence",
                };
                if contradicts {
                    contradictory.push(Self::evidence_ref(evidence, "contradictory_observation"));
                } else {
                    supporting.push(Self::evidence_ref(evidence, relationship));
                }
            }
            supporting.sort_by_key(|r| (r.event_time_ns, r.evidence_id.clone()));
            contradictory.sort_by_key(|r| (r.event_time_ns, r.evidence_id.clone()));
            let opening_refs = open.transition_refs;
            let mut all_times: Vec<u64> = opening_refs.iter().map(|r| r.event_time_ns).collect();
            all_times.extend(supporting.iter().map(|r| r.event_time_ns));
            all_times.extend(contradictory.iter().map(|r| r.event_time_ns));
            let min_time = all_times.iter().copied().min().unwrap_or(opening_time);
            let max_time = all_times.iter().copied().max().unwrap_or(opening_time);
            let receipt_min = state
                .evidence
                .values()
                .map(|e| e.receipt_time_ns)
                .filter(|v| *v > 0)
                .min()
                .unwrap_or(0);
            let receipt_max = state
                .evidence
                .values()
                .map(|e| e.receipt_time_ns)
                .filter(|v| *v > 0)
                .max()
                .unwrap_or(0);
            let qualification = if close_time.is_none() {
                "finalized_association_open_operational_state"
            } else if state.coverage_lost > 0 {
                "finalized_association_coverage_limited"
            } else {
                "finalized_temporal_same_subject_association"
            };
            let episode_id = stable_id(&[
                "oi4-interface-episode-v1",
                &canonical_subject,
                &interface_name,
                &open.opening.evidence_id,
                &opening_time.to_string(),
            ]);
            episodes.push(OperationalEpisode {
                episode_id,
                canonical_subject: canonical_subject.clone(),
                device_address: open.opening.device_address.clone(),
                interface_name: interface_name.clone(),
                opening_evidence_id: open.opening.evidence_id.clone(),
                opening_event_time_ns: opening_time,
                closing_event_time_ns: close_time,
                observation_time_range_ns: (min_time, max_time),
                receipt_time_range_ns: (receipt_min, receipt_max),
                time_quality: open.opening.time_quality.clone(),
                qualification: qualification.to_string(),
                coverage: if state.coverage_lost > 0 {
                    "partial_known_loss"
                } else {
                    "completeness_unknown"
                }
                .to_string(),
                causal_conclusion: "unresolved_no_root_cause_claimed".to_string(),
                opening_evidence: opening_refs,
                supporting_evidence: supporting,
                contradictory_evidence: contradictory,
                unresolved_evidence_count: self.stats.unresolved,
                coverage_lost_evidence_count: state.coverage_lost,
            });
        }
        episodes.sort_by_key(|e| (e.opening_event_time_ns, e.episode_id.clone()));
        episodes
    }

    fn finalize_subject(&mut self, key: &str) {
        let Some(state) = self.subjects.remove(key) else {
            return;
        };
        if let Some(through) = state.evidence.values().map(|e| e.event_time_ns).max() {
            self.finalized_through.insert(key.to_string(), through);
            if self.finalized_through.len() > self.config.max_subjects {
                if let Some(oldest) = self.finalized_through.keys().next().cloned() {
                    self.finalized_through.remove(&oldest);
                }
            }
        }
        let episodes = self.build_episodes(key, &state);
        self.stats.episodes_produced += episodes.len() as u64;
        for episode in episodes {
            if self.outputs.len() >= self.config.max_pending_outputs {
                self.outputs.pop_front();
                self.stats.coverage_lost += 1;
            }
            self.outputs.push_back(episode);
        }
    }

    pub fn finalize_all(&mut self) {
        let keys: Vec<String> = self.subjects.keys().cloned().collect();
        for key in keys {
            self.finalize_subject(&key);
        }
    }

    /// Processing time may close idle local state for resource/scheduling
    /// reasons. It is never substituted for source event time in membership.
    pub fn drain_idle(&mut self) {
        let idle = Duration::from_nanos(self.config.idle_finalize_ns);
        let keys: Vec<String> = self
            .subjects
            .iter()
            .filter(|(_, state)| state.last_receipt.is_some_and(|t| t.elapsed() >= idle))
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            self.finalize_subject(&key);
        }
    }

    pub fn drain_outputs(&mut self) -> Vec<OperationalEpisode> {
        std::mem::take(&mut self.outputs).into_iter().collect()
    }

    pub fn unresolved_evidence(&self) -> Vec<CorrelationEvidence> {
        self.unresolved.iter().cloned().collect()
    }
}

fn json_str<'a>(v: &'a JsonValue, key: &str) -> &'a str {
    v.get(key).and_then(JsonValue::as_str).unwrap_or("")
}

fn json_u64_value(value: Option<&JsonValue>) -> Option<u64> {
    value.and_then(|value| {
        value
            .as_u64()
            .or_else(|| value.as_str().and_then(|text| text.parse::<u64>().ok()))
    })
}

fn lifecycle_from_str(value: &str) -> EvidenceLifecycle {
    match value {
        "observed_transition" | "" => EvidenceLifecycle::ObservedTransition,
        "baseline_observation" | "initial_baseline" => EvidenceLifecycle::InitialBaseline,
        "reconnect_baseline" => EvidenceLifecycle::ReconnectBaseline,
        "withdrawal" => EvidenceLifecycle::Withdrawal,
        "unknown_continuity" => EvidenceLifecycle::UnknownContinuity,
        "historical" | "historical_observation" => EvidenceLifecycle::HistoricalObservation,
        _ => EvidenceLifecycle::Unqualified,
    }
}

/// Convert a production graph broadcast into qualified correlation evidence.
/// Unsupported event families return None. Syslog/SNMP candidates remain
/// explicitly unverified and never become exact authoritative evidence.
pub fn evidence_from_graph_event(event: &crate::graph::BonsaiEvent) -> Option<CorrelationEvidence> {
    let detail: JsonValue = serde_json::from_str(&event.detail_json).ok()?;
    let event_time_ns = u64::try_from(event.occurred_at_ns).unwrap_or(0);
    if matches!(
        event.event_type.as_str(),
        "interface_down"
            | "interface_up"
            | "interface_oper_status_baseline"
            | "interface_oper_status_withdrawn"
    ) {
        let critical = detail.get("critical_observation")?;
        let scope = json_str(critical, "scope");
        let device = json_str(critical, "device_identity");
        let lifecycle = json_str(critical, "lifecycle");
        let qualified = !scope.is_empty() && !device.is_empty();
        let interface = json_str(&detail, "if_name");
        let observation_id = json_str(critical, "observation_id");
        let fallback = format!("{}:{}", event.state_change_event_id, event.event_type);
        let evidence_id = if observation_id.is_empty() {
            fallback
        } else {
            observation_id.to_string()
        };
        return Some(CorrelationEvidence {
            evidence_id,
            evidence_ref: event.state_change_event_id.clone(),
            kind: EvidenceKind::InterfaceTransition,
            semantic_type: event.event_type.clone(),
            canonical_subject: if qualified {
                format!("{scope}\u{0}{device}")
            } else {
                String::new()
            },
            device_address: event.device_address.clone(),
            interface_name: interface.to_string(),
            subject_qualification: if qualified {
                SubjectQualification::Exact
            } else {
                SubjectQualification::Unresolved
            },
            source_type: event.source_type.clone(),
            authority_class: if qualified {
                "verified_core_acquisition_execution"
            } else {
                "unpositioned_or_legacy"
            }
            .to_string(),
            event_time_ns,
            receipt_time_ns: critical
                .get("collector_received_at_ns")
                .and_then(JsonValue::as_i64)
                .and_then(|v| u64::try_from(v).ok())
                .unwrap_or(0),
            time_quality: json_str(critical, "event_time_quality").to_string(),
            lifecycle: lifecycle_from_str(lifecycle),
            validity: "current_when_projected".to_string(),
            coverage: "single_source_completeness_unknown".to_string(),
            reported_state: json_str(&detail, "new_state").to_string(),
            interval_start_event_time_ns: 0,
            interval_end_event_time_ns: 0,
            detail_json: event.detail_json.clone(),
        });
    }

    if event.event_type == "typed_interface_metric_interval" {
        let canonical_subject = json_str(&detail, "canonical_subject");
        let interface = json_str(&detail, "interface");
        let status = json_str(&detail, "status");
        if !matches!(
            status,
            "finalized" | "provisional" | "invalid" | "unavailable"
        ) {
            return None;
        }
        let qualified = detail
            .get("authority")
            .is_some_and(|a| json_str(a, "class") == "verified_core_acquisition_execution")
            && !canonical_subject.is_empty();
        let end = json_u64_value(detail.get("end_event_time_ns")).unwrap_or(event_time_ns);
        let start = json_u64_value(detail.get("start_event_time_ns")).unwrap_or(end);
        return Some(CorrelationEvidence {
            evidence_id: json_str(&detail, "interval_id").to_string(),
            evidence_ref: json_str(&detail, "interval_id").to_string(),
            kind: EvidenceKind::MetricInterval,
            semantic_type: format!("metric_interval:{}", json_str(&detail, "metric_id")),
            canonical_subject: canonical_subject.to_string(),
            device_address: json_str(&detail, "device_address").to_string(),
            interface_name: interface.to_string(),
            subject_qualification: if qualified {
                SubjectQualification::Exact
            } else {
                SubjectQualification::Unresolved
            },
            source_type: "gnmi_metrics".to_string(),
            authority_class: if qualified {
                "verified_core_acquisition_execution"
            } else {
                "compatibility_unverified"
            }
            .to_string(),
            event_time_ns: end,
            receipt_time_ns: 0,
            time_quality: "source_reported_unverified".to_string(),
            lifecycle: EvidenceLifecycle::Measurement,
            validity: format!("{}:{}", status, json_str(&detail, "qualification")),
            coverage: "observed_partial_coverage_unknown".to_string(),
            reported_state: String::new(),
            interval_start_event_time_ns: start,
            interval_end_event_time_ns: end,
            detail_json: event.detail_json.clone(),
        });
    }

    if matches!(
        event.event_type.as_str(),
        "syslog_fact_candidate" | "snmp_fact_candidate"
    ) {
        let join = detail.get("join")?;
        if json_str(join, "status") != "candidate" {
            return None;
        }
        let probe = join.get("graph_probe")?;
        if json_str(probe, "kind") != "interface"
            || !probe
                .get("matched")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false)
        {
            return None;
        }
        let interface = json_str(probe, "key");
        if interface.is_empty() {
            return None;
        }
        let device_context = detail.get("device_context")?;
        let candidate_device = json_str(device_context, "device_address");
        // This is deliberately not Exact: the current syslog/SNMP ingress is
        // unauthenticated even when the candidate probe is unambiguous.
        return Some(CorrelationEvidence {
            evidence_id: format!("{}:{}", event.source_type, event.state_change_event_id),
            evidence_ref: event.state_change_event_id.clone(),
            kind: EvidenceKind::IndependentSignal,
            semantic_type: format!("{}:{}", event.source_type, json_str(&detail, "fact_type")),
            canonical_subject: candidate_device.to_string(),
            device_address: candidate_device.to_string(),
            interface_name: interface.to_string(),
            subject_qualification: SubjectQualification::Unresolved,
            source_type: event.source_type.clone(),
            authority_class: "unverified_candidate".to_string(),
            event_time_ns,
            receipt_time_ns: 0,
            time_quality: "missing_or_unverified".to_string(),
            lifecycle: EvidenceLifecycle::Unqualified,
            validity: "unverified_candidate".to_string(),
            coverage: "unverified_coverage_unknown".to_string(),
            reported_state: json_str(detail.get("fields")?, "new_state").to_string(),
            interval_start_event_time_ns: 0,
            interval_end_event_time_ns: 0,
            detail_json: event.detail_json.clone(),
        });
    }
    None
}

/// Spawn the production best-effort correlation consumer used by server
/// startup and by production-path integration tests. The input is the existing
/// graph-event broadcast after authority/lifecycle processing; output uses the
/// existing DetectionEvent write authority (the write coordinator when present).
/// Critical receipt durability never depends on this consumer.
pub fn spawn_graph_event_correlation(
    store: std::sync::Arc<crate::graph::GraphStore>,
    coordinator: Option<std::sync::Arc<crate::write_coordinator::WriteCoordinator>>,
    event_rx: tokio::sync::broadcast::Receiver<crate::graph::BonsaiEvent>,
) -> tokio::task::JoinHandle<()> {
    spawn_graph_event_correlation_with_config(
        store,
        coordinator,
        event_rx,
        EventTimeCorrelationConfig::default(),
    )
}

pub fn spawn_graph_event_correlation_with_config(
    store: std::sync::Arc<crate::graph::GraphStore>,
    coordinator: Option<std::sync::Arc<crate::write_coordinator::WriteCoordinator>>,
    mut event_rx: tokio::sync::broadcast::Receiver<crate::graph::BonsaiEvent>,
    config: EventTimeCorrelationConfig,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut correlator = EventTimeCorrelator::new(config);
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                received = event_rx.recv() => {
                    match received {
                        Ok(event) => {
                            if let Some(evidence) = evidence_from_graph_event(&event) {
                                let outcome = correlator.record(evidence);
                                metrics::counter!(
                                    "bonsai_event_time_correlation_input_total",
                                    "outcome" => format!("{:?}", outcome).to_lowercase(),
                                )
                                .increment(1);
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => {
                            metrics::counter!("bonsai_event_time_correlation_broadcast_lagged_total").increment(count);
                            tracing::warn!(count, "event-time correlation input lagged; coverage loss explicit");
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = interval.tick() => correlator.drain_idle(),
            }

            for episode in correlator.drain_outputs() {
                write_episode_detection(&store, coordinator.as_deref(), &episode).await;
            }
        }
    })
}

async fn write_episode_detection(
    store: &crate::graph::GraphStore,
    coordinator: Option<&crate::write_coordinator::WriteCoordinator>,
    episode: &OperationalEpisode,
) {
    let features_json = serde_json::to_string(episode).unwrap_or_default();
    let mut source_types = std::collections::BTreeSet::new();
    let mut source_event_ids = Vec::new();
    for evidence in episode
        .opening_evidence
        .iter()
        .chain(episode.supporting_evidence.iter())
        .chain(episode.contradictory_evidence.iter())
    {
        source_types.insert(evidence.source_type.clone());
        if !evidence.evidence_ref.is_empty() {
            source_event_ids.push(evidence.evidence_ref.clone());
        }
    }
    source_event_ids.sort();
    source_event_ids.dedup();
    let opening_ref = episode
        .opening_evidence
        .first()
        .map(|e| e.evidence_ref.clone())
        .unwrap_or_default();
    let source_types_json =
        serde_json::to_string(&source_types.into_iter().collect::<Vec<_>>()).unwrap_or_default();
    let fired_at_ns = crate::graph::common::now_ns();
    let res = if let Some(coordinator) = coordinator {
        let (reply_to, reply_rx) = tokio::sync::oneshot::channel();
        match coordinator
            .submit_priority(crate::write_coordinator::PriorityWriteRequest::Detection {
                device_address: episode.device_address.clone(),
                rule_id: "interface_operational_episode".to_string(),
                severity: "critical".to_string(),
                features_json: features_json.clone(),
                source_types_json,
                latency_ns: 0,
                fired_at_ns,
                state_change_event_id: opening_ref,
                source_event_ids,
                reply_to,
            })
            .await
        {
            Ok(()) => match reply_rx.await {
                Ok(res) => res,
                Err(e) => Err(anyhow::anyhow!(
                    "event-time correlation write coordinator reply dropped: {e}"
                )),
            },
            Err(e) => Err(e),
        }
    } else {
        store
            .write_detection(
                episode.device_address.clone(),
                "interface_operational_episode".to_string(),
                "critical".to_string(),
                features_json.clone(),
                source_types_json,
                0,
                fired_at_ns,
                opening_ref,
                source_event_ids,
            )
            .await
    };
    match res {
        Ok(detection_id) => {
            metrics::counter!("bonsai_event_time_correlation_episodes_written_total").increment(1);
            tracing::info!(
                detection_id,
                episode_id = %episode.episode_id,
                subject = %episode.canonical_subject,
                interface = %episode.interface_name,
                qualification = %episode.qualification,
                "deterministic interface episode written"
            );
        }
        Err(error) => {
            metrics::counter!("bonsai_event_time_correlation_episode_write_errors_total")
                .increment(1);
            tracing::warn!(%error, episode_id = %episode.episode_id, "failed to write deterministic interface episode");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transition(
        subject: &str,
        iface: &str,
        id: &str,
        state: &str,
        t: u64,
    ) -> CorrelationEvidence {
        CorrelationEvidence {
            evidence_id: id.into(),
            evidence_ref: format!("sce-{id}"),
            kind: EvidenceKind::InterfaceTransition,
            semantic_type: format!("interface_{state}"),
            canonical_subject: subject.into(),
            device_address: "192.0.2.1".into(),
            interface_name: iface.into(),
            subject_qualification: SubjectQualification::Exact,
            source_type: "gnmi".into(),
            authority_class: "verified_core_acquisition_execution".into(),
            event_time_ns: t,
            receipt_time_ns: t + 1,
            time_quality: "source_reported_unverified".into(),
            lifecycle: EvidenceLifecycle::ObservedTransition,
            validity: "current_when_projected".into(),
            coverage: "single_source_completeness_unknown".into(),
            reported_state: state.into(),
            interval_start_event_time_ns: 0,
            interval_end_event_time_ns: 0,
            detail_json: "{}".into(),
        }
    }

    fn metric(
        subject: &str,
        iface: &str,
        id: &str,
        start: u64,
        end: u64,
        validity: &str,
    ) -> CorrelationEvidence {
        CorrelationEvidence {
            evidence_id: id.into(),
            evidence_ref: id.into(),
            kind: EvidenceKind::MetricInterval,
            semantic_type: "metric_interval:interface.receive_octets.v1".into(),
            canonical_subject: subject.into(),
            device_address: "192.0.2.1".into(),
            interface_name: iface.into(),
            subject_qualification: SubjectQualification::Exact,
            source_type: "gnmi_metrics".into(),
            authority_class: "verified_core_acquisition_execution".into(),
            event_time_ns: end,
            receipt_time_ns: end + 1,
            time_quality: "source_reported_unverified".into(),
            lifecycle: EvidenceLifecycle::Measurement,
            validity: validity.into(),
            coverage: "observed_partial_coverage_unknown".into(),
            reported_state: String::new(),
            interval_start_event_time_ns: start,
            interval_end_event_time_ns: end,
            detail_json: "{}".into(),
        }
    }

    fn signal(
        subject: &str,
        iface: &str,
        id: &str,
        state: &str,
        t: u64,
        qualification: SubjectQualification,
    ) -> CorrelationEvidence {
        CorrelationEvidence {
            evidence_id: id.into(),
            evidence_ref: id.into(),
            kind: EvidenceKind::IndependentSignal,
            semantic_type: "snmp:link".into(),
            canonical_subject: subject.into(),
            device_address: "192.0.2.1".into(),
            interface_name: iface.into(),
            subject_qualification: qualification,
            source_type: "snmp".into(),
            authority_class: "unverified_candidate".into(),
            event_time_ns: t,
            receipt_time_ns: t + 1,
            time_quality: "missing_or_unverified".into(),
            lifecycle: EvidenceLifecycle::Unqualified,
            validity: "unverified_candidate".into(),
            coverage: "unverified_coverage_unknown".into(),
            reported_state: state.into(),
            interval_start_event_time_ns: 0,
            interval_end_event_time_ns: 0,
            detail_json: "{}".into(),
        }
    }

    fn finish(c: &mut EventTimeCorrelator) -> Vec<OperationalEpisode> {
        c.finalize_all();
        c.drain_outputs()
    }

    #[test]
    fn normal_corroboration_is_one_qualified_association_without_causation() {
        let mut c = EventTimeCorrelator::default();
        c.record(transition("scope\0dev", "eth1", "down1", "down", 100));
        c.record(metric(
            "scope\0dev",
            "eth1",
            "m1",
            90,
            105,
            "finalized:valid",
        ));
        let out = finish(&mut c);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].canonical_subject, "scope\0dev");
        assert_eq!(out[0].supporting_evidence.len(), 1);
        assert_eq!(out[0].causal_conclusion, "unresolved_no_root_cause_claimed");
    }

    #[test]
    fn out_of_order_arrival_has_equivalent_final_membership() {
        let mut a = EventTimeCorrelator::default();
        a.record(transition("scope\0dev", "eth1", "down1", "down", 100));
        a.record(metric(
            "scope\0dev",
            "eth1",
            "m1",
            90,
            105,
            "finalized:valid",
        ));
        let out_a = finish(&mut a);
        let mut b = EventTimeCorrelator::default();
        b.record(metric(
            "scope\0dev",
            "eth1",
            "m1",
            90,
            105,
            "finalized:valid",
        ));
        b.record(transition("scope\0dev", "eth1", "down1", "down", 100));
        let out_b = finish(&mut b);
        assert_eq!(out_a, out_b);
    }

    #[test]
    fn simultaneous_failures_on_distinct_interfaces_do_not_merge() {
        let mut c = EventTimeCorrelator::default();
        c.record(transition("scope\0dev", "eth1", "d1", "down", 100));
        c.record(transition("scope\0dev", "eth2", "d2", "down", 101));
        let out = finish(&mut c);
        assert_eq!(out.len(), 2);
        assert_ne!(out[0].interface_name, out[1].interface_name);
    }

    #[test]
    fn unresolved_subject_is_never_wildcard_promoted() {
        let mut c = EventTimeCorrelator::default();
        c.record(transition("scope\0dev", "eth1", "d1", "down", 100));
        assert_eq!(
            c.record(signal(
                "",
                "eth1",
                "s1",
                "down",
                101,
                SubjectQualification::Unresolved
            )),
            RecordOutcome::UnresolvedSubject
        );
        let out = finish(&mut c);
        assert_eq!(out.len(), 1);
        assert!(out[0].supporting_evidence.is_empty());
    }

    #[test]
    fn scope_isolation_prevents_cross_scope_association() {
        let mut c = EventTimeCorrelator::default();
        c.record(transition("scope-a\0dev", "eth1", "d1", "down", 100));
        c.record(metric(
            "scope-b\0dev",
            "eth1",
            "m1",
            90,
            105,
            "finalized:valid",
        ));
        let out = finish(&mut c);
        assert_eq!(out.len(), 1);
        assert!(out[0].supporting_evidence.is_empty());
    }

    #[test]
    fn reconnect_baseline_does_not_create_witnessed_failure() {
        let mut c = EventTimeCorrelator::default();
        let mut e = transition("scope\0dev", "eth1", "base1", "down", 100);
        e.lifecycle = EvidenceLifecycle::ReconnectBaseline;
        e.semantic_type = "interface_oper_status_baseline".into();
        c.record(e);
        assert!(finish(&mut c).is_empty());
    }

    #[test]
    fn metric_discontinuity_is_not_zero_traffic_or_failure_attribution() {
        let mut c = EventTimeCorrelator::default();
        c.record(transition("scope\0dev", "eth1", "d1", "down", 100));
        c.record(metric(
            "scope\0dev",
            "eth1",
            "m1",
            90,
            105,
            "finalized:unavailable_reset",
        ));
        let out = finish(&mut c);
        assert_eq!(
            out[0].supporting_evidence[0].relationship,
            "measurement_discontinuity_not_zero_traffic"
        );
    }

    #[test]
    fn repeated_transitions_are_distinct_episodes() {
        let mut c = EventTimeCorrelator::default();
        c.record(transition("scope\0dev", "eth1", "d1", "down", 100));
        c.record(transition("scope\0dev", "eth1", "u1", "up", 120));
        c.record(transition("scope\0dev", "eth1", "d2", "down", 140));
        let out = finish(&mut c);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].closing_event_time_ns, Some(120));
        assert_eq!(out[1].closing_event_time_ns, None);
    }

    #[test]
    fn contradictory_evidence_is_preserved_not_overruled_by_arrival_order() {
        let mut c = EventTimeCorrelator::default();
        c.record(transition("scope\0dev", "eth1", "d1", "down", 100));
        c.record(signal(
            "scope\0dev",
            "eth1",
            "s1",
            "up",
            101,
            SubjectQualification::Exact,
        ));
        let out = finish(&mut c);
        assert_eq!(out[0].contradictory_evidence.len(), 1);
    }

    #[test]
    fn duplicates_replay_late_and_resource_bounds_are_explicit() {
        let config = EventTimeCorrelationConfig {
            max_evidence_per_subject: 3,
            ..Default::default()
        };
        let mut c = EventTimeCorrelator::new(config);
        let d = transition("scope\0dev", "eth1", "d1", "down", 100);
        c.record(d.clone());
        assert_eq!(c.record(d), RecordOutcome::Duplicate);
        let unresolved = signal(
            "",
            "eth1",
            "candidate-1",
            "down",
            101,
            SubjectQualification::Unresolved,
        );
        assert_eq!(
            c.record(unresolved.clone()),
            RecordOutcome::UnresolvedSubject
        );
        assert_eq!(c.record(unresolved), RecordOutcome::Duplicate);
        c.record(metric(
            "scope\0dev",
            "eth1",
            "m1",
            90,
            101,
            "finalized:valid",
        ));
        c.record(metric(
            "scope\0dev",
            "eth1",
            "m2",
            91,
            102,
            "finalized:valid",
        ));
        c.record(metric(
            "scope\0dev",
            "eth1",
            "m3",
            92,
            103,
            "finalized:valid",
        ));
        assert!(c.stats().coverage_lost > 0);
        let out = finish(&mut c);
        assert!(!out.is_empty());
        assert!(out[0].coverage.contains("partial") || out[0].qualification.contains("coverage"));
        assert_eq!(
            c.record(metric(
                "scope\0dev",
                "eth1",
                "late-m",
                90,
                101,
                "finalized:valid"
            )),
            RecordOutcome::Late
        );
        c.record(transition("scope\0dev", "eth1", "d2", "down", 200));
        let later = finish(&mut c);
        assert_eq!(later.len(), 1);
        assert_eq!(later[0].opening_event_time_ns, 200);
    }

    #[test]
    fn controlled_resource_workload_is_bounded_and_reportable() {
        let mut c = EventTimeCorrelator::default();
        let started = std::time::Instant::now();
        let mut input = 0u64;
        for device in 0..32u64 {
            for interface in 0..4u64 {
                let subject = format!("scope\0dev{device}");
                let iface = format!("eth{interface}");
                let base = 1_000_000 + device * 1_000 + interface * 10;
                let down = transition(
                    &subject,
                    &iface,
                    &format!("d-{device}-{interface}"),
                    "down",
                    base,
                );
                let up = transition(
                    &subject,
                    &iface,
                    &format!("u-{device}-{interface}"),
                    "up",
                    base + 5,
                );
                // Deliberately inject corroboration before the opening transition.
                c.record(metric(
                    &subject,
                    &iface,
                    &format!("m-{device}-{interface}"),
                    base - 5,
                    base + 1,
                    "finalized:valid",
                ));
                c.record(down.clone());
                c.record(down);
                c.record(up);
                c.record(signal(
                    "",
                    &iface,
                    &format!("ambiguous-{device}-{interface}"),
                    "down",
                    base + 1,
                    SubjectQualification::Unresolved,
                ));
                input += 5;
            }
        }
        c.finalize_all();
        let episodes = c.drain_outputs();
        let stats = c.stats();
        let elapsed = started.elapsed();
        eprintln!(
            "oi4_resource_workload input={input} episodes={} active_groups={} pending_outputs={} retained_evidence={} retained_bytes={} duplicates={} late={} ambiguous={} coverage_lost={} wall_ms={}",
            episodes.len(),
            stats.active_subjects,
            stats.pending_outputs,
            stats.retained_evidence,
            stats.retained_bytes,
            stats.duplicates,
            stats.late,
            stats.unresolved,
            stats.coverage_lost,
            elapsed.as_millis()
        );
        assert_eq!(episodes.len(), 128);
        assert_eq!(stats.duplicates, 128);
        assert_eq!(stats.unresolved, 128);
        assert_eq!(stats.coverage_lost, 0);
        assert!(stats.retained_bytes <= c.config().max_retained_bytes);
    }
}
