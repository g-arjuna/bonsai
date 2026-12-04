//! BN-013/OI-4 deterministic event-time correlation for the narrow positively
//! qualified interface/link evidence family.
//!
//! This module is deliberately not a causal RCA engine. It associates exact
//! canonical-subject evidence by source-reported event time and preserves the
//! qualification of that association. Processing time is used only for local
//! scheduling/idle fallback, never as the network event timestamp.
//!
//! Contract terms used by this implementation:
//! - association horizon: the event-time window around a witnessed opening/closing
//!   transition in which evidence may be associated;
//! - allowed lateness: additional event-time slack before an association becomes
//!   immutable;
//! - event-time progress: the maximum positively positioned event-time boundary
//!   observed for one subject;
//! - association finalization: emission after association end + allowed lateness
//!   is at or below event-time progress;
//! - processing-time idle fallback: a conservative resource/shutdown finalizer
//!   whose output is explicitly incomplete event-time coverage;
//! - operational recovery state: a recovery observation after finalization is
//!   later evidence about operational state, never a retroactive mutation of an
//!   immutable finalized association.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};

use crate::telemetry::CanonicalOperationalSubject;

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

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceLifecycle {
    ObservedTransition,
    InitialBaseline,
    ReconnectBaseline,
    RepeatedEquivalent,
    Withdrawal,
    UnknownContinuity,
    HistoricalObservation,
    StaleEvidence,
    Measurement,
    Unqualified,
}

/// One piece of correlation input. `evidence_id` is the stable underlying
/// evidence identity; `evidence_revision` distinguishes an exact retransmission
/// from a legitimate lifecycle revision (notably finalized → invalidated typed
/// metric evidence). Authority fields reuse the OI-1/OI-2/OI-3 acquisition
/// authority contract rather than introducing a competing identity.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct CorrelationEvidence {
    pub evidence_id: String,
    /// Durable graph event/receipt/typed interval reference when one exists.
    /// The kind field determines how this reference may be used; a metric
    /// interval reference is not a StateChangeEvent identifier.
    pub evidence_ref: String,
    pub evidence_revision: String,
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
    pub collector_id: String,
    pub collector_epoch: String,
    pub collector_sequence: u64,
    pub authority_epoch: u64,
    pub authority_instance: u64,
    pub collector_session_generation: u64,
    pub execution_generation: u64,
    pub continuity_domain: String,
    pub session_id: String,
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
            + self.evidence_revision.len()
            + self.semantic_type.len()
            + self.canonical_subject.len()
            + self.device_address.len()
            + self.interface_name.len()
            + self.source_type.len()
            + self.authority_class.len()
            + self.collector_id.len()
            + self.collector_epoch.len()
            + self.continuity_domain.len()
            + self.session_id.len()
            + self.time_quality.len()
            + self.validity.len()
            + self.coverage.len()
            + self.reported_state.len()
            + self.detail_json.len()
            + 384
    }

    pub fn event_end_ns(&self) -> u64 {
        if self.kind == EvidenceKind::MetricInterval {
            self.interval_end_event_time_ns.max(self.event_time_ns)
        } else {
            self.event_time_ns
        }
    }

    fn authority_rank(&self) -> Option<(u64, u64, u64, u64)> {
        (self.authority_epoch > 0 && self.execution_generation > 0).then(|| {
            (
                self.authority_epoch,
                self.authority_instance,
                self.collector_session_generation,
                self.execution_generation,
            )
        })
    }

    /// Event-time fences are meaningful only inside one verified acquisition
    /// authority/continuity domain. Unpositioned evidence shares the explicit
    /// zero domain and can never share a fence with verified execution evidence.
    fn authority_domain(&self) -> AuthorityDomain {
        self.authority_rank().unwrap_or((0, 0, 0, 0))
    }

    /// Approximate deterministic retention priority. Higher is more valuable.
    /// Qualified lifecycle evidence is preferred over independent signals and
    /// numeric context; within one class newer event-time evidence is preferred.
    fn retention_priority(&self) -> (u8, u64, String) {
        let class = match (self.kind, self.lifecycle) {
            (EvidenceKind::InterfaceTransition, EvidenceLifecycle::ObservedTransition) => 5,
            (EvidenceKind::InterfaceTransition, EvidenceLifecycle::Withdrawal) => 4,
            (EvidenceKind::InterfaceTransition, _) => 3,
            (EvidenceKind::IndependentSignal, _) => 2,
            (EvidenceKind::MetricInterval, EvidenceLifecycle::Withdrawal) => 2,
            (EvidenceKind::MetricInterval, _) => 1,
        };
        (class, self.event_end_ns(), self.evidence_id.clone())
    }

    fn revision_fingerprint(&self) -> String {
        if !self.evidence_revision.is_empty() {
            return self.evidence_revision.clone();
        }
        stable_id(&[
            "implicit-evidence-revision",
            &format!("{:?}", self.kind),
            &self.semantic_type,
            &self.event_time_ns.to_string(),
            &self.reported_state,
            &format!("{:?}", self.lifecycle),
            &self.validity,
        ])
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EventTimeCorrelationConfig {
    /// Event-time half-window used for association membership.
    pub association_horizon_ns: u64,
    /// Additional event-time lateness after the association end before the
    /// association becomes immutable.
    pub allowed_lateness_ns: u64,
    pub max_subjects: usize,
    pub max_evidence_per_subject: usize,
    pub max_unresolved_evidence: usize,
    pub max_pending_outputs: usize,
    pub max_retained_bytes: usize,
    /// Processing-time fallback. The effective fallback is at least
    /// association_horizon + allowed_lateness so the idle path does not close
    /// a subject before the supported event-time lateness contract has expired.
    pub idle_finalize_ns: u64,
    pub max_duplicate_evidence_ids: usize,
    pub max_finalized_subjects: usize,
    pub max_evidence_bytes: usize,
    pub max_output_episode_bytes: usize,
}

impl Default for EventTimeCorrelationConfig {
    fn default() -> Self {
        Self {
            association_horizon_ns: 10_000_000_000,
            allowed_lateness_ns: 2_000_000_000,
            max_subjects: 4096,
            max_evidence_per_subject: 128,
            max_unresolved_evidence: 2048,
            max_pending_outputs: 1024,
            max_retained_bytes: 16 * 1024 * 1024,
            idle_finalize_ns: 30_000_000_000,
            max_duplicate_evidence_ids: 65_536,
            max_finalized_subjects: 4096,
            max_evidence_bytes: 256 * 1024,
            max_output_episode_bytes: 1024 * 1024,
        }
    }
}

impl EventTimeCorrelationConfig {
    pub fn sanitized(mut self) -> Self {
        self.association_horizon_ns = self.association_horizon_ns.clamp(1, 3_600_000_000_000);
        self.allowed_lateness_ns = self.allowed_lateness_ns.min(3_600_000_000_000);
        self.max_subjects = self.max_subjects.clamp(1, 65_536);
        self.max_evidence_per_subject = self.max_evidence_per_subject.clamp(2, 4096);
        self.max_unresolved_evidence = self.max_unresolved_evidence.clamp(1, 65_536);
        self.max_pending_outputs = self.max_pending_outputs.clamp(1, 65_536);
        self.max_retained_bytes = self.max_retained_bytes.clamp(64 * 1024, 512 * 1024 * 1024);
        self.idle_finalize_ns = self
            .idle_finalize_ns
            .clamp(1_000_000_000, 86_400_000_000_000);
        self.max_duplicate_evidence_ids = self.max_duplicate_evidence_ids.clamp(128, 1_048_576);
        self.max_finalized_subjects = self.max_finalized_subjects.clamp(1, 65_536);
        self.max_evidence_bytes = self.max_evidence_bytes.clamp(1024, 4 * 1024 * 1024);
        self.max_output_episode_bytes = self.max_output_episode_bytes.clamp(4096, 16 * 1024 * 1024);
        self
    }

    fn effective_idle_ns(&self) -> u64 {
        self.idle_finalize_ns.max(
            self.association_horizon_ns
                .saturating_add(self.allowed_lateness_ns),
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct EpisodeEvidenceRef {
    pub evidence_id: String,
    pub evidence_ref: String,
    /// Exact source evidence revision. Older persisted episodes may not carry
    /// this field; consumers must treat that absence as an explicit evidence
    /// limitation rather than assume revision identity.
    #[serde(default)]
    pub evidence_revision: String,
    pub kind: EvidenceKind,
    pub semantic_type: String,
    pub source_type: String,
    pub authority_class: String,
    #[serde(default)]
    pub collector_epoch: String,
    #[serde(default)]
    pub collector_sequence: u64,
    #[serde(default)]
    pub authority_epoch: u64,
    #[serde(default)]
    pub authority_instance: u64,
    #[serde(default)]
    pub collector_session_generation: u64,
    #[serde(default)]
    pub execution_generation: u64,
    pub event_time_ns: u64,
    pub lifecycle: EvidenceLifecycle,
    pub relationship: String,
}

impl EpisodeEvidenceRef {
    fn estimated_bytes(&self) -> usize {
        self.evidence_id.len()
            + self.evidence_ref.len()
            + self.evidence_revision.len()
            + self.semantic_type.len()
            + self.source_type.len()
            + self.authority_class.len()
            + self.collector_epoch.len()
            + self.relationship.len()
            + 176
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct OperationalEpisode {
    /// Stable deterministic episode identity used as the idempotent detection
    /// publication identity. It is not a StateChangeEvent id.
    pub episode_id: String,
    pub canonical_subject: String,
    pub device_address: String,
    pub interface_name: String,
    pub opening_evidence_id: String,
    pub opening_event_time_ns: u64,
    pub closing_event_time_ns: Option<u64>,
    pub association_end_event_time_ns: u64,
    pub event_time_progress_ns: u64,
    pub observation_time_range_ns: (u64, u64),
    /// Collector receipt range (possibly remote-clock evidence). Retained for
    /// provenance only; it is not a core-clock ordering boundary.
    pub receipt_time_range_ns: (u64, u64),
    /// Core-host ingest boundary range when present in durable receipt metadata.
    #[serde(default)]
    pub core_received_time_range_ns: (u64, u64),
    /// Core-host durable admission boundary range when present. This is the
    /// preferred boundary for core-local before/after reconciliation.
    #[serde(default)]
    pub durable_admission_time_range_ns: (u64, u64),
    pub time_quality: String,
    pub qualification: String,
    pub finalization: String,
    pub coverage: String,
    pub coverage_reasons: Vec<String>,
    pub causal_conclusion: String,
    pub opening_evidence: Vec<EpisodeEvidenceRef>,
    pub supporting_evidence: Vec<EpisodeEvidenceRef>,
    pub contradictory_evidence: Vec<EpisodeEvidenceRef>,
    pub unresolved_evidence_count: u64,
    pub coverage_lost_evidence_count: u64,
}

impl OperationalEpisode {
    pub fn estimated_bytes(&self) -> usize {
        let refs = self
            .opening_evidence
            .iter()
            .chain(self.supporting_evidence.iter())
            .chain(self.contradictory_evidence.iter())
            .map(EpisodeEvidenceRef::estimated_bytes)
            .sum::<usize>();
        refs + self.episode_id.len()
            + self.canonical_subject.len()
            + self.device_address.len()
            + self.interface_name.len()
            + self.opening_evidence_id.len()
            + self.time_quality.len()
            + self.qualification.len()
            + self.finalization.len()
            + self.coverage.len()
            + self.coverage_reasons.iter().map(String::len).sum::<usize>()
            + self.causal_conclusion.len()
            + 384
    }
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
    pub conflicting_evidence: u64,
    pub input_loss_events: u64,
    pub output_capacity_loss: u64,
    pub detection_write_failures: u64,
    pub pruned_finalized_evidence: u64,
    pub ambiguous_ordering: u64,
    pub active_subjects: usize,
    pub retained_evidence: usize,
    pub retained_bytes: usize,
    pub pending_outputs: usize,
    pub duplicate_identities: usize,
    pub finalized_subject_watermarks: usize,
    pub episodes_produced: u64,
}

type AuthorityDomain = (u64, u64, u64, u64);

fn critical_receipt_field_ns(evidence: &CorrelationEvidence, field: &str) -> Option<u64> {
    let detail = serde_json::from_str::<JsonValue>(&evidence.detail_json).ok()?;
    detail
        .get("critical_observation")?
        .get(field)?
        .as_i64()
        .and_then(|v| u64::try_from(v).ok())
        .filter(|v| *v > 0)
}

fn critical_time_range_ns<'a>(
    associated: impl Iterator<Item = &'a CorrelationEvidence>,
    field: &str,
) -> (u64, u64) {
    let values = associated
        .filter_map(|e| critical_receipt_field_ns(e, field))
        .collect::<Vec<_>>();
    (
        values.iter().copied().min().unwrap_or(0),
        values.iter().copied().max().unwrap_or(0),
    )
}

#[derive(Default)]
struct SubjectState {
    evidence: BTreeMap<String, CorrelationEvidence>,
    coverage_lost: u64,
    coverage_reasons: BTreeSet<String>,
    last_receipt: Option<Instant>,
    /// Maximum positively positioned event-time boundary observed for each
    /// verified authority/continuity domain. A replacement execution may have
    /// a lower device clock and must not inherit the obsolete execution's fence.
    event_time_progress_by_authority: BTreeMap<AuthorityDomain, u64>,
    /// End of the newest finalized association within each authority domain.
    finalized_association_end_by_authority: BTreeMap<AuthorityDomain, u64>,
    emitted_episode_ids: BTreeSet<String>,
}

pub struct EventTimeCorrelator {
    config: EventTimeCorrelationConfig,
    subjects: BTreeMap<String, SubjectState>,
    unresolved: VecDeque<CorrelationEvidence>,
    outputs: VecDeque<OperationalEpisode>,
    finalized_through: BTreeMap<String, BTreeMap<AuthorityDomain, u64>>,
    seen_revisions: HashMap<String, String>,
    seen_order: VecDeque<String>,
    generation_loss_reasons: BTreeSet<String>,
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
            seen_revisions: HashMap::new(),
            seen_order: VecDeque::new(),
            generation_loss_reasons: BTreeSet::new(),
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
        stats.duplicate_identities = self.seen_revisions.len();
        stats.finalized_subject_watermarks = self.finalized_through.len();
        stats
    }

    /// Approximate retained-state accounting across every retained population:
    /// active evidence, unresolved evidence, output episodes, duplicate/finalization
    /// bookkeeping, subject keys, emitted episode ids and variable-length strings.
    pub fn retained_bytes_estimate(&self) -> usize {
        let subject_bytes = self
            .subjects
            .iter()
            .map(|(key, state)| {
                key.len()
                    + 128
                    + state
                        .evidence
                        .values()
                        .map(CorrelationEvidence::estimated_bytes)
                        .sum::<usize>()
                    + state
                        .emitted_episode_ids
                        .iter()
                        .map(|id| id.len() + 32)
                        .sum::<usize>()
                    + state
                        .coverage_reasons
                        .iter()
                        .map(String::len)
                        .sum::<usize>()
                    + (state.event_time_progress_by_authority.len()
                        + state.finalized_association_end_by_authority.len())
                        * 48
            })
            .sum::<usize>();
        let unresolved_bytes = self
            .unresolved
            .iter()
            .map(CorrelationEvidence::estimated_bytes)
            .sum::<usize>();
        let output_bytes = self
            .outputs
            .iter()
            .map(OperationalEpisode::estimated_bytes)
            .sum::<usize>();
        let seen_bytes = self
            .seen_revisions
            .iter()
            .map(|(id, revision)| id.len() + revision.len() + 64)
            .sum::<usize>();
        let finalized_bytes = self
            .finalized_through
            .iter()
            .map(|(key, domains)| key.len() + 32 + domains.len() * 48)
            .sum::<usize>();
        subject_bytes + unresolved_bytes + output_bytes + seen_bytes + finalized_bytes + 1024
    }

    fn remember_id(&mut self, evidence: &CorrelationEvidence) {
        let id = evidence.evidence_id.clone();
        let is_new = !self.seen_revisions.contains_key(&id);
        self.seen_revisions
            .insert(id.clone(), evidence.revision_fingerprint());
        if is_new {
            self.seen_order.push_back(id);
        }
        while self.seen_order.len() > self.config.max_duplicate_evidence_ids {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen_revisions.remove(&old);
            }
        }
    }

    fn revision_permitted(
        &self,
        evidence: &CorrelationEvidence,
        fingerprint: &str,
    ) -> Result<bool, ()> {
        let Some(existing) = self.seen_revisions.get(&evidence.evidence_id) else {
            return Ok(true);
        };
        if existing == fingerprint {
            return Ok(false);
        }
        // A typed metric interval may legitimately progress from provisional
        // context to finalized measurement, or from measurement to explicit
        // invalid/unavailable lifecycle evidence. A changed finalized measurement
        // with the same immutable identity is contradictory input, not a revision.
        if evidence.kind == EvidenceKind::MetricInterval {
            let retained = self
                .subjects
                .values()
                .find_map(|state| state.evidence.get(&evidence.evidence_id));
            let provisional_to_finalized = retained.is_some_and(|old| {
                old.validity.starts_with("provisional")
                    && evidence.validity.starts_with("finalized")
            });
            let explicit_invalidation = matches!(evidence.lifecycle, EvidenceLifecycle::Withdrawal)
                && (evidence.validity.starts_with("invalid")
                    || evidence.validity.starts_with("unavailable")
                    || evidence.validity.contains("invalidated"));
            if (provisional_to_finalized || explicit_invalidation)
                && !existing.starts_with("invalidated")
            {
                return Ok(true);
            }
        }
        Err(())
    }

    fn subject_key(evidence: &CorrelationEvidence) -> String {
        format!(
            "{}\u{1}{}",
            evidence.canonical_subject, evidence.interface_name
        )
    }

    fn active_late_boundary(&self, key: &str, authority: AuthorityDomain) -> u64 {
        let active = self
            .subjects
            .get(key)
            .and_then(|s| s.finalized_association_end_by_authority.get(&authority))
            .copied()
            .unwrap_or(0);
        let finalized = self
            .finalized_through
            .get(key)
            .and_then(|domains| domains.get(&authority))
            .copied()
            .unwrap_or(0);
        active.max(finalized)
    }

    pub fn record(&mut self, evidence: CorrelationEvidence) -> RecordOutcome {
        self.stats.input_evidence += 1;
        if evidence.evidence_id.is_empty()
            || evidence.interface_name.is_empty()
            || evidence.event_time_ns == 0
            || evidence.estimated_bytes() > self.config.max_evidence_bytes
        {
            self.stats.rejected += 1;
            return RecordOutcome::Rejected;
        }
        if evidence.lifecycle == EvidenceLifecycle::Unqualified
            && evidence.kind == EvidenceKind::InterfaceTransition
        {
            // Missing lifecycle metadata never manufactures a witnessed transition.
            self.stats.rejected += 1;
            return RecordOutcome::Rejected;
        }

        let fingerprint = evidence.revision_fingerprint();
        match self.revision_permitted(&evidence, &fingerprint) {
            Ok(true) => {}
            Ok(false) => {
                self.stats.duplicates += 1;
                return RecordOutcome::Duplicate;
            }
            Err(()) => {
                self.stats.conflicting_evidence += 1;
                self.stats.rejected += 1;
                return RecordOutcome::Rejected;
            }
        }

        if evidence.subject_qualification != SubjectQualification::Exact
            || evidence.canonical_subject.is_empty()
        {
            self.stats.unresolved += 1;
            self.remember_id(&evidence);
            self.unresolved.push_back(evidence);
            while self.unresolved.len() > self.config.max_unresolved_evidence {
                self.unresolved.pop_front();
                self.stats.coverage_lost += 1;
            }
            self.enforce_retained_bytes();
            return RecordOutcome::UnresolvedSubject;
        }

        let key = Self::subject_key(&evidence);
        let evidence_end = evidence.event_end_ns();
        let authority_domain = evidence.authority_domain();
        if evidence_end <= self.active_late_boundary(&key, authority_domain)
            && evidence.lifecycle != EvidenceLifecycle::Withdrawal
        {
            self.stats.late += 1;
            return RecordOutcome::Late;
        }
        if !self.subjects.contains_key(&key) && self.subjects.len() >= self.config.max_subjects {
            self.stats.coverage_lost += 1;
            return RecordOutcome::CoverageLimited;
        }

        let incoming_priority = evidence.retention_priority();
        if let Some(state) = self.subjects.get(&key)
            && state.evidence.len() >= self.config.max_evidence_per_subject
            && !state.evidence.contains_key(&evidence.evidence_id)
        {
            let victim = state
                .evidence
                .values()
                .min_by_key(|e| e.retention_priority())
                .map(|e| (e.evidence_id.clone(), e.retention_priority()));
            if let Some((victim_id, victim_priority)) = victim {
                if victim_priority >= incoming_priority {
                    if let Some(state) = self.subjects.get_mut(&key) {
                        state.coverage_lost += 1;
                        state
                            .coverage_reasons
                            .insert("evidence_capacity_loss".to_string());
                    }
                    self.stats.coverage_lost += 1;
                    return RecordOutcome::CoverageLimited;
                }
                // Removal is performed below after insertion ownership is established.
                let _ = victim_id;
            }
        }

        self.remember_id(&evidence);
        let mut limited = false;
        {
            let state = self.subjects.entry(key.clone()).or_default();
            if state.evidence.len() >= self.config.max_evidence_per_subject
                && !state.evidence.contains_key(&evidence.evidence_id)
            {
                if let Some(victim) = state
                    .evidence
                    .values()
                    .min_by_key(|e| e.retention_priority())
                    .map(|e| e.evidence_id.clone())
                {
                    state.evidence.remove(&victim);
                    state.coverage_lost += 1;
                    state
                        .coverage_reasons
                        .insert("evidence_capacity_loss".to_string());
                    self.stats.coverage_lost += 1;
                    limited = true;
                }
            }
            state.last_receipt = Some(Instant::now());
            state
                .event_time_progress_by_authority
                .entry(authority_domain)
                .and_modify(|progress| *progress = (*progress).max(evidence_end))
                .or_insert(evidence_end);
            state
                .coverage_reasons
                .extend(self.generation_loss_reasons.iter().cloned());
            state
                .evidence
                .insert(evidence.evidence_id.clone(), evidence);
        }
        self.enforce_retained_bytes();
        // Finalization is driven by the production periodic scheduling pass rather
        // than input arrival itself. This keeps association publication timing
        // explicit and testable without requiring processing-time inactivity.
        if limited || self.retained_bytes_estimate() > self.config.max_retained_bytes {
            RecordOutcome::CoverageLimited
        } else {
            RecordOutcome::Accepted
        }
    }

    /// Record known loss between acquisition/graph broadcast and this consumer.
    /// Because a broadcast lag does not identify the missing subjects, qualify
    /// the correlation generation and all currently open subjects conservatively;
    /// do not fabricate exact lost subjects.
    pub fn note_input_loss(&mut self, count: u64) {
        self.stats.input_loss_events = self.stats.input_loss_events.saturating_add(count);
        self.stats.coverage_lost = self.stats.coverage_lost.saturating_add(count);
        self.generation_loss_reasons
            .insert("known_broadcast_input_loss".to_string());
        for state in self.subjects.values_mut() {
            state.coverage_lost = state.coverage_lost.saturating_add(count);
            state
                .coverage_reasons
                .insert("known_broadcast_input_loss".to_string());
        }
    }

    fn enforce_retained_bytes(&mut self) {
        while self.retained_bytes_estimate() > self.config.max_retained_bytes {
            // Duplicate/replay bookkeeping is useful protection but must not itself
            // defeat the total retained-state budget. Evicting it only shortens the
            // documented finite replay horizon; it does not rewrite retained evidence.
            if let Some(old) = self.seen_order.pop_front() {
                self.seen_revisions.remove(&old);
                continue;
            }
            if self.unresolved.pop_front().is_some() {
                self.stats.coverage_lost += 1;
                continue;
            }
            let victim = self
                .subjects
                .iter()
                .filter_map(|(key, state)| {
                    state
                        .evidence
                        .values()
                        .min_by_key(|e| e.retention_priority())
                        .map(|e| (key.clone(), e.evidence_id.clone(), e.retention_priority()))
                })
                .min_by_key(|(_, _, priority)| priority.clone());
            if let Some((subject_key, evidence_id, _)) = victim {
                if let Some(state) = self.subjects.get_mut(&subject_key) {
                    state.evidence.remove(&evidence_id);
                    state.coverage_lost += 1;
                    state
                        .coverage_reasons
                        .insert("retained_byte_budget_loss".to_string());
                }
                self.stats.coverage_lost += 1;
                continue;
            }
            if self.outputs.pop_front().is_some() {
                self.stats.output_capacity_loss += 1;
                continue;
            }
            // Capacity eviction can leave subject shells containing only keys,
            // fences and bookkeeping. Those shells are still retained bytes and
            // must participate in enforcement; otherwise the loop would silently
            // stop above its configured ceiling once no evidence rows remain.
            let empty_subject = self
                .subjects
                .iter()
                .find(|(_, state)| state.evidence.is_empty())
                .map(|(key, _)| key.clone());
            if let Some(subject_key) = empty_subject {
                if let Some(state) = self.subjects.remove(&subject_key)
                    && !state.finalized_association_end_by_authority.is_empty()
                {
                    let persisted = self
                        .finalized_through
                        .entry(subject_key.clone())
                        .or_default();
                    for (domain, end) in state.finalized_association_end_by_authority {
                        persisted
                            .entry(domain)
                            .and_modify(|existing| *existing = (*existing).max(end))
                            .or_insert(end);
                    }
                }
                self.stats.coverage_lost += 1;
                self.generation_loss_reasons
                    .insert("retained_byte_budget_subject_bookkeeping_loss".to_string());
                continue;
            }
            // Finality fences are correctness metadata and are therefore the last
            // population evicted. If the configured ceiling cannot hold even those
            // fences, losing one is explicit coverage degradation rather than a
            // silent unlimited-bookkeeping violation.
            if let Some(subject_key) = self.finalized_through.keys().next().cloned() {
                self.finalized_through.remove(&subject_key);
                self.stats.coverage_lost += 1;
                self.generation_loss_reasons
                    .insert("retained_byte_budget_finality_fence_loss".to_string());
                continue;
            }
            break;
        }
    }

    fn evidence_ref(e: &CorrelationEvidence, relationship: &str) -> EpisodeEvidenceRef {
        EpisodeEvidenceRef {
            evidence_id: e.evidence_id.clone(),
            evidence_ref: e.evidence_ref.clone(),
            evidence_revision: e.evidence_revision.clone(),
            kind: e.kind,
            semantic_type: e.semantic_type.clone(),
            source_type: e.source_type.clone(),
            authority_class: e.authority_class.clone(),
            collector_epoch: e.collector_epoch.clone(),
            collector_sequence: e.collector_sequence,
            authority_epoch: e.authority_epoch,
            authority_instance: e.authority_instance,
            collector_session_generation: e.collector_session_generation,
            execution_generation: e.execution_generation,
            event_time_ns: e.event_time_ns,
            lifecycle: e.lifecycle,
            relationship: relationship.to_string(),
        }
    }

    /// Positive ordering uses execution authority first. Device timestamps never
    /// supersede authority-generation ordering. Event time is used only inside
    /// a compatible positional/time domain; equality or unknown continuity is
    /// explicitly unordered rather than resolved through fingerprint ordering.
    fn positively_ordered_before(a: &CorrelationEvidence, b: &CorrelationEvidence) -> bool {
        match (a.authority_rank(), b.authority_rank()) {
            (Some(ar), Some(br)) if ar != br => return ar < br,
            (Some(_), None) | (None, Some(_)) => return false,
            (Some(_), Some(_)) => {}
            (None, None) => {}
        }
        if !a.collector_epoch.is_empty()
            && !b.collector_epoch.is_empty()
            && a.collector_epoch != b.collector_epoch
        {
            return false;
        }
        if a.collector_sequence > 0
            && b.collector_sequence > 0
            && a.collector_sequence != b.collector_sequence
        {
            return a.collector_sequence < b.collector_sequence;
        }
        if a.event_time_ns != b.event_time_ns && a.time_quality == b.time_quality {
            return a.event_time_ns < b.event_time_ns;
        }
        false
    }

    fn sortable_position(e: &CorrelationEvidence) -> (u64, u64, u64, u64, u64, u64) {
        (
            e.authority_epoch,
            e.authority_instance,
            e.collector_session_generation,
            e.execution_generation,
            e.collector_sequence,
            e.event_time_ns,
        )
    }

    fn intervals_overlap_failure(
        evidence: &CorrelationEvidence,
        opening: u64,
        closing: Option<u64>,
        horizon: u64,
    ) -> bool {
        let failure_end = closing.unwrap_or(opening.saturating_add(horizon));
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
        start <= failure_end && end >= opening
    }

    fn metric_rate(evidence: &CorrelationEvidence) -> Option<f64> {
        serde_json::from_str::<JsonValue>(&evidence.detail_json)
            .ok()
            .and_then(|v| v.get("rate").and_then(JsonValue::as_f64))
    }

    fn traffic_rate_unit(metric_id: &str) -> Option<&'static str> {
        match metric_id {
            "interface.receive_octets.v1" | "interface.transmit_octets.v1" => Some("bits/second"),
            "interface.receive_packets.v1" | "interface.transmit_packets.v1" => {
                Some("packets/second")
            }
            _ => None,
        }
    }

    /// Positive zero-rate corroboration is deliberately narrower than numeric
    /// equality. Zero errors/discards are healthy-interface evidence, not
    /// evidence that traffic stopped; a measurement from another acquisition
    /// execution, counter-continuity domain or clock domain remains temporal
    /// context rather than positive corroboration.
    fn positively_qualified_zero_traffic_measurement(
        evidence: &CorrelationEvidence,
        opening: &CorrelationEvidence,
    ) -> bool {
        if evidence.lifecycle != EvidenceLifecycle::Measurement
            || evidence.canonical_subject != opening.canonical_subject
            || evidence.interface_name != opening.interface_name
            || evidence.authority_rank() != opening.authority_rank()
            || evidence.authority_rank().is_none()
            || evidence.authority_class != "verified_core_acquisition_execution"
            || opening.authority_class != "verified_core_acquisition_execution"
            || evidence.time_quality != opening.time_quality
            || evidence.continuity_domain.is_empty()
            || evidence.session_id.is_empty()
            || evidence.validity != "finalized:valid_monotonic_delta"
        {
            return false;
        }
        let Some(metric_id) = evidence.semantic_type.strip_prefix("metric_interval:") else {
            return false;
        };
        let Some(expected_unit) = Self::traffic_rate_unit(metric_id) else {
            return false;
        };
        let Ok(detail) = serde_json::from_str::<JsonValue>(&evidence.detail_json) else {
            return false;
        };
        detail.get("rate_unit").and_then(JsonValue::as_str) == Some(expected_unit)
            && detail.get("rate").and_then(JsonValue::as_f64) == Some(0.0)
    }

    fn episode_progress_domain(
        opening: &CorrelationEvidence,
        closing: Option<&CorrelationEvidence>,
    ) -> AuthorityDomain {
        let opening_domain = opening.authority_domain();
        closing.map_or(opening_domain, |close| {
            opening_domain.max(close.authority_domain())
        })
    }

    fn build_episodes(
        &self,
        canonical_key: &str,
        state: &SubjectState,
        finalization: &str,
    ) -> Vec<(OperationalEpisode, AuthorityDomain)> {
        let mut parts = canonical_key.split('\u{1}');
        let canonical_subject = parts.next().unwrap_or_default().to_string();
        let interface_name = parts.next().unwrap_or_default().to_string();
        let mut ordered: Vec<&CorrelationEvidence> = state.evidence.values().collect();
        ordered.sort_by_key(|e| (Self::sortable_position(e), e.evidence_id.clone()));

        #[derive(Clone)]
        struct Open {
            opening: CorrelationEvidence,
            transition_refs: Vec<EpisodeEvidenceRef>,
        }
        let mut active: Option<Open> = None;
        let mut skeletons: Vec<(Open, Option<CorrelationEvidence>)> = Vec::new();
        let mut ambiguous_transition_ids = BTreeSet::new();
        let transitions: Vec<&CorrelationEvidence> = ordered
            .iter()
            .copied()
            .filter(|e| e.kind == EvidenceKind::InterfaceTransition)
            .collect();
        for pair in transitions.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            if a.event_time_ns == b.event_time_ns
                && a.collector_sequence == b.collector_sequence
                && a.authority_rank() == b.authority_rank()
                && matches!(a.semantic_type.as_str(), "interface_down" | "interface_up")
                && matches!(b.semantic_type.as_str(), "interface_down" | "interface_up")
                && a.semantic_type != b.semantic_type
            {
                ambiguous_transition_ids.insert(a.evidence_id.clone());
                ambiguous_transition_ids.insert(b.evidence_id.clone());
            }
        }

        for evidence in transitions.iter().copied() {
            if evidence.lifecycle != EvidenceLifecycle::ObservedTransition
                || ambiguous_transition_ids.contains(&evidence.evidence_id)
            {
                continue;
            }
            match evidence.semantic_type.as_str() {
                "interface_down" => {
                    if let Some(open) = active.as_mut() {
                        let repeated_inside_opening_horizon =
                            Self::positively_ordered_before(&open.opening, evidence)
                                && evidence.event_time_ns
                                    <= open
                                        .opening
                                        .event_time_ns
                                        .saturating_add(self.config.association_horizon_ns);
                        if repeated_inside_opening_horizon {
                            open.transition_refs
                                .push(Self::evidence_ref(evidence, "repeated_down_notification"));
                        } else {
                            // A DOWN far beyond the retained opening horizon is not proof
                            // that one failure persisted indefinitely. Close the prior
                            // association as historically open and start a separately
                            // qualified operational episode; missing recovery remains explicit.
                            let completed = open.clone();
                            skeletons.push((completed, None));
                            *open = Open {
                                opening: evidence.clone(),
                                transition_refs: vec![Self::evidence_ref(
                                    evidence,
                                    "opening_witnessed_transition",
                                )],
                            };
                        }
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
                    if let Some(open) = active.as_mut()
                        && Self::positively_ordered_before(&open.opening, evidence)
                    {
                        let mut completed = open.clone();
                        completed
                            .transition_refs
                            .push(Self::evidence_ref(evidence, "closing_witnessed_transition"));
                        skeletons.push((completed, Some(evidence.clone())));
                        active = None;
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
            let failure_end = close_time.unwrap_or(opening_time.saturating_add(horizon));
            // The horizon is applied once around the relevant transition boundary:
            // closing+horizon for witnessed recovery, opening+horizon while the
            // failure interval remains historically open. Applying it twice would
            // manufacture retained completeness beyond the configured contract.
            let association_end = close_time.unwrap_or(opening_time).saturating_add(horizon);
            let association_start = opening_time.saturating_sub(horizon);
            let mut supporting = Vec::new();
            let mut contradictory = Vec::new();
            for evidence in ordered.iter().copied() {
                if open
                    .transition_refs
                    .iter()
                    .any(|r| r.evidence_id == evidence.evidence_id)
                {
                    continue;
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

                let mut contradicts = false;
                let relationship = match evidence.kind {
                    EvidenceKind::MetricInterval => {
                        if evidence.lifecycle == EvidenceLifecycle::Withdrawal
                            || evidence.validity.contains("invalidated")
                        {
                            "invalidated_metric_evidence_not_corroboration"
                        } else if evidence.validity.contains("unavailable")
                            || evidence.validity.contains("invalid")
                        {
                            "measurement_discontinuity"
                        } else if evidence.validity.starts_with("finalized")
                            && close_time.is_some()
                            && start <= opening_time
                            && end >= failure_end
                            && Self::metric_rate(evidence) == Some(0.0)
                            && Self::positively_qualified_zero_traffic_measurement(
                                evidence,
                                &open.opening,
                            )
                        {
                            // Narrow deterministic positive rule: a finalized valid
                            // interval with exactly zero observed rate across the
                            // complete witnessed failure interval corroborates the
                            // failure hypothesis. Anything else remains context.
                            "qualified_zero_rate_corroboration"
                        } else if evidence.time_quality != open.opening.time_quality {
                            "temporal_metric_context_clock_uncertain"
                        } else {
                            "temporal_metric_context"
                        }
                    }
                    EvidenceKind::IndependentSignal => {
                        let overlaps_failure = Self::intervals_overlap_failure(
                            evidence,
                            opening_time,
                            close_time,
                            horizon,
                        );
                        if evidence.reported_state == "up" && overlaps_failure {
                            contradicts = true;
                            "contradictory_overlapping_observation"
                        } else if evidence.authority_class.contains("unverified") {
                            "unverified_candidate_context"
                        } else if evidence.reported_state == "down" && overlaps_failure {
                            "qualified_independent_signal_corroboration"
                        } else {
                            "temporal_signal_context"
                        }
                    }
                    EvidenceKind::InterfaceTransition => match evidence.lifecycle {
                        EvidenceLifecycle::ReconnectBaseline => {
                            if evidence.reported_state == "up"
                                || evidence.semantic_type.contains("up")
                            {
                                "reconnect_baseline_state_uncertainty_not_witnessed_recovery"
                            } else {
                                "reconnect_baseline_state_context"
                            }
                        }
                        EvidenceLifecycle::InitialBaseline => {
                            if evidence.event_time_ns < opening_time {
                                "prior_compatible_state"
                            } else {
                                "baseline_state_context"
                            }
                        }
                        EvidenceLifecycle::Withdrawal => "withdrawal_not_operational_recovery",
                        EvidenceLifecycle::UnknownContinuity => "unknown_continuity_context",
                        EvidenceLifecycle::ObservedTransition
                            if evidence.semantic_type == "interface_up"
                                && Self::positively_ordered_before(evidence, &open.opening) =>
                        {
                            "prior_compatible_state"
                        }
                        EvidenceLifecycle::ObservedTransition
                            if evidence.semantic_type == "interface_up"
                                && close_time.is_some_and(|close| {
                                    Self::positively_ordered_before(&open.opening, evidence)
                                        && evidence.event_time_ns > close
                                }) =>
                        {
                            "subsequent_compatible_state"
                        }
                        EvidenceLifecycle::ObservedTransition
                            if ambiguous_transition_ids.contains(&evidence.evidence_id) =>
                        {
                            "unknown_temporal_ordering"
                        }
                        EvidenceLifecycle::Unqualified => "unqualified_lifecycle_observation",
                        _ => "lifecycle_context_not_failure_evidence",
                    },
                };
                if contradicts {
                    contradictory.push(Self::evidence_ref(evidence, relationship));
                } else {
                    supporting.push(Self::evidence_ref(evidence, relationship));
                }
            }
            supporting.sort_by_key(|r| (r.event_time_ns, r.evidence_id.clone()));
            contradictory.sort_by_key(|r| (r.event_time_ns, r.evidence_id.clone()));
            let opening_refs = open.transition_refs;
            let mut associated_ids = BTreeSet::new();
            for r in opening_refs
                .iter()
                .chain(supporting.iter())
                .chain(contradictory.iter())
            {
                associated_ids.insert(r.evidence_id.clone());
            }
            let associated: Vec<&CorrelationEvidence> = state
                .evidence
                .values()
                .filter(|e| associated_ids.contains(&e.evidence_id))
                .collect();
            let mut all_times: Vec<u64> = opening_refs.iter().map(|r| r.event_time_ns).collect();
            all_times.extend(supporting.iter().map(|r| r.event_time_ns));
            all_times.extend(contradictory.iter().map(|r| r.event_time_ns));
            let min_time = all_times.iter().copied().min().unwrap_or(opening_time);
            let max_time = all_times.iter().copied().max().unwrap_or(opening_time);
            let receipt_min = associated
                .iter()
                .map(|e| e.receipt_time_ns)
                .filter(|v| *v > 0)
                .min()
                .unwrap_or(0);
            let receipt_max = associated
                .iter()
                .map(|e| e.receipt_time_ns)
                .filter(|v| *v > 0)
                .max()
                .unwrap_or(0);
            let core_received_range =
                critical_time_range_ns(associated.iter().copied(), "core_received_at_ns");
            let durable_admission_range =
                critical_time_range_ns(associated.iter().copied(), "durable_accepted_at_ns");
            let mut coverage_reasons = state.coverage_reasons.iter().cloned().collect::<Vec<_>>();
            coverage_reasons.extend(self.generation_loss_reasons.iter().cloned());
            coverage_reasons.sort();
            coverage_reasons.dedup();
            let coverage_limited = state.coverage_lost > 0 || !coverage_reasons.is_empty();
            let progress_domain = Self::episode_progress_domain(&open.opening, closing.as_ref());
            let applicable_event_time_progress = state
                .event_time_progress_by_authority
                .get(&progress_domain)
                .copied()
                .unwrap_or(0);
            let event_time_complete = applicable_event_time_progress
                >= association_end.saturating_add(self.config.allowed_lateness_ns);
            let qualification = if finalization != "event_time_progress" {
                "processing_fallback_association_incomplete_event_time_coverage"
            } else if close_time.is_none() {
                if coverage_limited {
                    "finalized_open_association_coverage_limited"
                } else {
                    "finalized_open_association_not_current_operational_state"
                }
            } else if coverage_limited {
                "finalized_association_coverage_limited"
            } else if !event_time_complete {
                "finalized_association_event_time_coverage_unknown"
            } else {
                "finalized_temporal_same_subject_association"
            };
            let coverage = if coverage_limited {
                "partial_known_loss"
            } else if finalization != "event_time_progress" {
                "incomplete_processing_time_fallback"
            } else {
                "completeness_unknown"
            };
            let episode_id = stable_id(&[
                "oi4-interface-episode-v1",
                &canonical_subject,
                &interface_name,
                &open.opening.evidence_id,
                &opening_time.to_string(),
            ]);
            episodes.push((
                OperationalEpisode {
                    episode_id,
                    canonical_subject: canonical_subject.clone(),
                    device_address: open.opening.device_address.clone(),
                    interface_name: interface_name.clone(),
                    opening_evidence_id: open.opening.evidence_id.clone(),
                    opening_event_time_ns: opening_time,
                    closing_event_time_ns: close_time,
                    association_end_event_time_ns: association_end,
                    event_time_progress_ns: applicable_event_time_progress,
                    observation_time_range_ns: (min_time, max_time),
                    receipt_time_range_ns: (receipt_min, receipt_max),
                    core_received_time_range_ns: core_received_range,
                    durable_admission_time_range_ns: durable_admission_range,
                    time_quality: open.opening.time_quality.clone(),
                    qualification: qualification.to_string(),
                    finalization: finalization.to_string(),
                    coverage: coverage.to_string(),
                    coverage_reasons,
                    causal_conclusion: "unresolved_no_root_cause_claimed".to_string(),
                    opening_evidence: opening_refs,
                    supporting_evidence: supporting,
                    contradictory_evidence: contradictory,
                    unresolved_evidence_count: self.stats.unresolved,
                    coverage_lost_evidence_count: state.coverage_lost,
                },
                progress_domain,
            ));
        }
        episodes.sort_by_key(|(e, _)| (e.opening_event_time_ns, e.episode_id.clone()));
        episodes
    }

    fn enqueue_episode(&mut self, episode: OperationalEpisode) {
        if episode.estimated_bytes() > self.config.max_output_episode_bytes {
            self.stats.output_capacity_loss += 1;
            return;
        }
        while self.outputs.len() >= self.config.max_pending_outputs {
            self.outputs.pop_front();
            self.stats.output_capacity_loss += 1;
        }
        self.outputs.push_back(episode);
        self.enforce_retained_bytes();
    }

    fn advance_subject_event_time(&mut self, key: &str) {
        let episodes = {
            let Some(state) = self.subjects.get(key) else {
                return;
            };
            self.build_episodes(key, state, "event_time_progress")
        };
        let mut emitted = Vec::new();
        let mut newest_ends = self
            .subjects
            .get(key)
            .map(|s| s.finalized_association_end_by_authority.clone())
            .unwrap_or_default();
        for (mut episode, progress_domain) in episodes {
            let progress = episode.event_time_progress_ns;
            let boundary = episode
                .association_end_event_time_ns
                .saturating_add(self.config.allowed_lateness_ns);
            if boundary <= progress {
                newest_ends
                    .entry(progress_domain)
                    .and_modify(|end| *end = (*end).max(episode.association_end_event_time_ns))
                    .or_insert(episode.association_end_event_time_ns);
                // Publication content must be stable for the same bounded association
                // even when additional newer traffic arrived before the periodic pass.
                // This field is the finalization fence, not a volatile high-water mark.
                episode.event_time_progress_ns = boundary;
                emitted.push(episode);
            }
        }
        let mut newly_emitted = Vec::new();
        {
            let Some(state) = self.subjects.get_mut(key) else {
                return;
            };
            state.finalized_association_end_by_authority = newest_ends;
            for episode in emitted {
                if state.emitted_episode_ids.insert(episode.episode_id.clone()) {
                    newly_emitted.push(episode);
                }
            }
            // Event-time retention is not evidence loss: once progress has moved
            // beyond horizon+lateness inside the evidence's own authority domain,
            // older evidence can no longer join a future association in that domain.
            // A replacement execution with a lower device clock has an independent
            // fence and must not be pruned by the obsolete execution's high-water mark.
            let progress_by_authority = state.event_time_progress_by_authority.clone();
            let finalized_by_authority = state.finalized_association_end_by_authority.clone();
            let retention_span = self
                .config
                .association_horizon_ns
                .saturating_add(self.config.allowed_lateness_ns);
            let before = state.evidence.len();
            state.evidence.retain(|_, e| {
                let domain = e.authority_domain();
                let progress = progress_by_authority
                    .get(&domain)
                    .copied()
                    .unwrap_or(e.event_end_ns());
                let floor = progress.saturating_sub(retention_span);
                let finalized_end = finalized_by_authority.get(&domain).copied().unwrap_or(0);
                e.event_end_ns() >= floor || e.event_end_ns() > finalized_end
            });
            self.stats.pruned_finalized_evidence = self
                .stats
                .pruned_finalized_evidence
                .saturating_add((before - state.evidence.len()) as u64);
        }
        self.stats.episodes_produced = self
            .stats
            .episodes_produced
            .saturating_add(newly_emitted.len() as u64);
        for episode in newly_emitted {
            self.enqueue_episode(episode);
        }
    }

    /// Event-time finalization pass. This is the production scheduling mechanism:
    /// it can emit eligible associations while the subject remains active and
    /// does not require processing inactivity.
    pub fn finalize_event_time_ready(&mut self) {
        let keys: Vec<String> = self.subjects.keys().cloned().collect();
        for key in keys {
            self.advance_subject_event_time(&key);
        }
    }

    fn finalize_subject(&mut self, key: &str, finalization: &str) {
        let Some(mut state) = self.subjects.remove(key) else {
            return;
        };
        // A forced fallback emits associations that have not necessarily reached
        // event-time finality. They are explicitly qualified as incomplete.
        self.advance_subject_event_time(key);
        let episodes = self.build_episodes(key, &state, finalization);
        let mut newest_ends = state.finalized_association_end_by_authority.clone();
        let mut emitted_count = 0u64;
        for (mut episode, progress_domain) in episodes {
            newest_ends
                .entry(progress_domain)
                .and_modify(|end| *end = (*end).max(episode.association_end_event_time_ns))
                .or_insert(episode.association_end_event_time_ns);
            if state.emitted_episode_ids.insert(episode.episode_id.clone()) {
                if episode.finalization == "event_time_progress" {
                    episode.finalization = finalization.to_string();
                }
                emitted_count += 1;
                self.enqueue_episode(episode);
            }
        }
        if newest_ends.values().any(|end| *end > 0) {
            let persisted = self.finalized_through.entry(key.to_string()).or_default();
            for (domain, end) in newest_ends {
                persisted
                    .entry(domain)
                    .and_modify(|existing| *existing = (*existing).max(end))
                    .or_insert(end);
            }
            while self.finalized_through.len() > self.config.max_finalized_subjects {
                if let Some(oldest) = self.finalized_through.keys().next().cloned() {
                    self.finalized_through.remove(&oldest);
                }
            }
        }
        self.stats.episodes_produced = self.stats.episodes_produced.saturating_add(emitted_count);
        state.evidence.clear();
    }

    /// Forced finalization used by tests and shutdown-like explicit drains. It is
    /// not the production evidence of event-time completeness.
    pub fn finalize_all(&mut self) {
        self.finalize_event_time_ready();
        let keys: Vec<String> = self.subjects.keys().cloned().collect();
        for key in keys {
            self.finalize_subject(&key, "manual_finalize_incomplete_event_time_coverage");
        }
    }

    /// Processing-time idle fallback at a caller-controlled instant. The effective
    /// idle duration is never below horizon+lateness; output remains explicitly
    /// incomplete event-time coverage rather than proof of operational state.
    pub fn drain_idle_at(&mut self, now: Instant) {
        self.finalize_event_time_ready();
        let idle = Duration::from_nanos(self.config.effective_idle_ns());
        let keys: Vec<String> = self
            .subjects
            .iter()
            .filter(|(_, state)| {
                state
                    .last_receipt
                    .is_some_and(|t| now.duration_since(t) >= idle || t > now)
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            self.finalize_subject(
                &key,
                "processing_idle_fallback_incomplete_event_time_coverage",
            );
        }
    }

    pub fn drain_idle(&mut self) {
        self.drain_idle_at(Instant::now());
    }

    /// Production periodic scheduling: bounded event-time finalization first,
    /// then conservative processing-time idle fallback.
    pub fn process_periodic(&mut self, now: Instant) {
        self.drain_idle_at(now);
    }

    pub fn note_detection_write_failure(&mut self) {
        self.stats.detection_write_failures += 1;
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

fn json_u64_key(v: &JsonValue, key: &str) -> u64 {
    json_u64_value(v.get(key)).unwrap_or(0)
}

fn lifecycle_from_str(value: &str) -> EvidenceLifecycle {
    match value {
        "observed_transition" => EvidenceLifecycle::ObservedTransition,
        "baseline_observation" | "initial_baseline" => EvidenceLifecycle::InitialBaseline,
        "reconnect_baseline" => EvidenceLifecycle::ReconnectBaseline,
        "repeated_equivalent_observation" => EvidenceLifecycle::RepeatedEquivalent,
        "withdrawal" => EvidenceLifecycle::Withdrawal,
        "unknown_interval" | "unknown_continuity" => EvidenceLifecycle::UnknownContinuity,
        "historical" | "historical_observation" => EvidenceLifecycle::HistoricalObservation,
        "stale_evidence" => EvidenceLifecycle::StaleEvidence,
        _ => EvidenceLifecycle::Unqualified,
    }
}

fn authority_fields_from_critical(
    critical: &JsonValue,
) -> (String, String, u64, u64, u64, u64, u64) {
    (
        json_str(critical, "collector_id").to_string(),
        json_str(critical, "collector_epoch").to_string(),
        json_u64_key(critical, "collector_sequence"),
        json_u64_key(critical, "authority_epoch"),
        json_u64_key(critical, "authority_instance"),
        json_u64_key(critical, "collector_session_generation"),
        json_u64_key(critical, "execution_generation"),
    )
}

fn authority_fields_from_metric(authority: &JsonValue) -> (String, u64, u64, u64, u64) {
    (
        json_str(authority, "collector_id").to_string(),
        json_u64_key(authority, "authority_epoch"),
        json_u64_key(authority, "authority_instance"),
        json_u64_key(authority, "collector_session_generation"),
        json_u64_key(authority, "execution_generation"),
    )
}

/// Convert a production graph broadcast into qualified correlation evidence.
/// Unsupported event families return None. Provisional metric intervals are not
/// presented as finalized corroboration; only positively eligible finalized
/// typed intervals and explicit invalidation/lifecycle evidence enter the
/// authoritative association slice.
pub fn evidence_from_graph_event(event: &crate::graph::BonsaiEvent) -> Option<CorrelationEvidence> {
    let detail: JsonValue = serde_json::from_str(&event.detail_json).ok()?;
    let event_time_ns = u64::try_from(event.occurred_at_ns).unwrap_or(0);
    if matches!(
        event.event_type.as_str(),
        "interface_down"
            | "interface_up"
            | "interface_oper_status_baseline"
            | "interface_oper_status_withdrawn"
            | "interface_oper_status_lifecycle"
    ) {
        let critical = detail.get("critical_observation")?;
        let scope = json_str(critical, "scope");
        let device = json_str(critical, "device_identity");
        let lifecycle = lifecycle_from_str(json_str(critical, "lifecycle"));
        let (
            collector_id,
            collector_epoch,
            collector_sequence,
            authority_epoch,
            authority_instance,
            session_gen,
            exec_gen,
        ) = authority_fields_from_critical(critical);
        let canonical_operational_subject = CanonicalOperationalSubject::new(scope, device).ok();
        let qualified = canonical_operational_subject.is_some()
            && authority_epoch > 0
            && exec_gen > 0
            && lifecycle != EvidenceLifecycle::Unqualified;
        let interface = json_str(&detail, "if_name");
        let observation_id = json_str(critical, "observation_id");
        let fallback = format!("{}:{}", event.state_change_event_id, event.event_type);
        let evidence_id = if observation_id.is_empty() {
            fallback
        } else {
            observation_id.to_string()
        };
        return Some(CorrelationEvidence {
            evidence_id: evidence_id.clone(),
            // Critical operational evidence references the durable admission
            // observation identity. It is not coerced into a StateChangeEvent
            // identifier merely because the broadcast compatibility event has
            // no graph event node.
            evidence_ref: if observation_id.is_empty() {
                event.state_change_event_id.clone()
            } else {
                observation_id.to_string()
            },
            evidence_revision: String::new(),
            kind: EvidenceKind::InterfaceTransition,
            semantic_type: event.event_type.clone(),
            canonical_subject: if qualified {
                canonical_operational_subject
                    .as_ref()
                    .map(|subject| subject.encode())
                    .unwrap_or_default()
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
            collector_id,
            collector_epoch,
            collector_sequence,
            authority_epoch,
            authority_instance,
            collector_session_generation: session_gen,
            execution_generation: exec_gen,
            continuity_domain: String::new(),
            session_id: String::new(),
            event_time_ns,
            receipt_time_ns: critical
                .get("collector_received_at_ns")
                .and_then(JsonValue::as_i64)
                .and_then(|v| u64::try_from(v).ok())
                .unwrap_or(0),
            time_quality: json_str(critical, "event_time_quality").to_string(),
            lifecycle,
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
        let lifecycle_json = json_str(&detail, "lifecycle");
        let invalidated = lifecycle_json == "invalidated_not_current";
        if status == "provisional" {
            return None;
        }
        if !matches!(status, "finalized" | "invalid" | "unavailable" | "") && !invalidated {
            return None;
        }
        let authority = detail.get("authority").cloned().unwrap_or(JsonValue::Null);
        let authority_class = json_str(&authority, "class");
        let suppressed = authority
            .get("authority_suppressed")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false)
            || authority_class == "authority_suppressed_core_execution";
        let (collector_id, authority_epoch, authority_instance, session_gen, exec_gen) =
            authority_fields_from_metric(&authority);
        let qualified = authority_class == "verified_core_acquisition_execution"
            && !suppressed
            && authority_epoch > 0
            && exec_gen > 0
            && !canonical_subject.is_empty();
        let end = if invalidated {
            json_u64_value(detail.get("event_time_ns")).unwrap_or(event_time_ns)
        } else {
            json_u64_value(detail.get("end_event_time_ns")).unwrap_or(event_time_ns)
        };
        let start = if invalidated {
            end
        } else {
            json_u64_value(detail.get("start_event_time_ns")).unwrap_or(end)
        };
        let metric_id = json_str(&detail, "metric_id");
        let qualification = json_str(&detail, "qualification");
        let status_or_invalid = if invalidated { "invalidated" } else { status };
        let interval_id = json_str(&detail, "interval_id");
        let evidence_id = if !interval_id.is_empty() {
            interval_id.to_string()
        } else if invalidated {
            stable_id(&[
                "typed-metric-invalidation",
                canonical_subject,
                interface,
                metric_id,
                json_str(&detail, "continuity_domain"),
            ])
        } else {
            return None;
        };
        let revision = stable_id(&[
            "typed-interval-revision",
            status_or_invalid,
            qualification,
            json_str(&detail, "utilization_qualification"),
            &detail
                .get("rate")
                .cloned()
                .unwrap_or(JsonValue::Null)
                .to_string(),
            &detail
                .get("delta")
                .cloned()
                .unwrap_or(JsonValue::Null)
                .to_string(),
            &detail
                .get("utilization_ratio")
                .cloned()
                .unwrap_or(JsonValue::Null)
                .to_string(),
            &start.to_string(),
            &end.to_string(),
        ]);
        return Some(CorrelationEvidence {
            evidence_id,
            evidence_ref: if invalidated {
                format!("typed-metric-invalidation:{metric_id}:{end}")
            } else {
                interval_id.to_string()
            },
            evidence_revision: revision,
            kind: EvidenceKind::MetricInterval,
            semantic_type: if invalidated {
                format!("metric_invalidated:{metric_id}")
            } else {
                format!("metric_interval:{metric_id}")
            },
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
                "verified_core_acquisition_execution".to_string()
            } else if suppressed {
                "authority_suppressed_core_execution".to_string()
            } else {
                "compatibility_unverified".to_string()
            },
            collector_id,
            collector_epoch: String::new(),
            collector_sequence: 0,
            authority_epoch,
            authority_instance,
            collector_session_generation: session_gen,
            execution_generation: exec_gen,
            continuity_domain: json_str(&detail, "continuity_domain").to_string(),
            session_id: json_str(&detail, "session_id").to_string(),
            event_time_ns: end,
            receipt_time_ns: 0,
            time_quality: "source_reported_unverified".to_string(),
            lifecycle: if invalidated {
                EvidenceLifecycle::Withdrawal
            } else {
                EvidenceLifecycle::Measurement
            },
            validity: format!("{}:{}", status_or_invalid, qualification),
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
        // The current syslog/SNMP candidate ingress does not establish a complete
        // positively qualified canonical interface mapping. Transport/exporter
        // binding may authenticate part of the lineage, but exact interface
        // subject mapping remains unverified in this increment.
        return Some(CorrelationEvidence {
            evidence_id: format!("{}:{}", event.source_type, event.state_change_event_id),
            evidence_ref: event.state_change_event_id.clone(),
            evidence_revision: String::new(),
            kind: EvidenceKind::IndependentSignal,
            semantic_type: format!("{}:{}", event.source_type, json_str(&detail, "fact_type")),
            canonical_subject: candidate_device.to_string(),
            device_address: candidate_device.to_string(),
            interface_name: interface.to_string(),
            subject_qualification: SubjectQualification::Unresolved,
            source_type: event.source_type.clone(),
            authority_class: "unverified_candidate_incomplete_subject_binding".to_string(),
            collector_id: String::new(),
            collector_epoch: String::new(),
            collector_sequence: 0,
            authority_epoch: 0,
            authority_instance: 0,
            collector_session_generation: 0,
            execution_generation: 0,
            continuity_domain: String::new(),
            session_id: String::new(),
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
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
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
                            correlator.note_input_loss(count);
                            metrics::counter!("bonsai_event_time_correlation_broadcast_lagged_total").increment(count);
                            tracing::warn!(count, "event-time correlation input lagged; coverage loss propagated");
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            // Consumer termination must not silently discard buffered
                            // associations. Force one explicitly incomplete final drain;
                            // publication remains best-effort and bounded rather than
                            // durable exactly-once delivery.
                            correlator.finalize_all();
                            for episode in correlator.drain_outputs() {
                                if !write_episode_detection(&store, coordinator.as_deref(), &episode).await {
                                    correlator.note_detection_write_failure();
                                }
                            }
                            break;
                        }
                    }
                }
                _ = interval.tick() => correlator.process_periodic(Instant::now()),
            }

            for episode in correlator.drain_outputs() {
                if !write_episode_detection(&store, coordinator.as_deref(), &episode).await {
                    correlator.note_detection_write_failure();
                }
            }
        }
    })
}

async fn write_episode_detection(
    store: &crate::graph::GraphStore,
    coordinator: Option<&crate::write_coordinator::WriteCoordinator>,
    episode: &OperationalEpisode,
) -> bool {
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
        // TRIGGERED_BY is exclusively a StateChangeEvent relationship. Typed
        // metric interval references remain structured inside features_json and
        // are never coerced into graph event node identifiers.
        if !evidence.evidence_ref.is_empty()
            && evidence.kind != EvidenceKind::MetricInterval
            && evidence.kind != EvidenceKind::InterfaceTransition
        {
            source_event_ids.push(evidence.evidence_ref.clone());
        }
    }
    source_event_ids.sort();
    source_event_ids.dedup();
    let opening_ref = episode
        .opening_evidence
        .first()
        .filter(|e| {
            e.kind != EvidenceKind::MetricInterval && e.kind != EvidenceKind::InterfaceTransition
        })
        .map(|e| e.evidence_ref.clone())
        .unwrap_or_default();
    let source_types_json =
        serde_json::to_string(&source_types.into_iter().collect::<Vec<_>>()).unwrap_or_default();
    // fired_at is detection publication time. The opening event timestamp remains
    // only in the structured episode and must not be reinterpreted as occurrence time.
    let fired_at_ns = crate::graph::common::now_ns();
    let mut last_error = None;
    for attempt in 0..2u8 {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let res = if let Some(coordinator) = coordinator {
            let (reply_to, reply_rx) = tokio::sync::oneshot::channel();
            match coordinator
                .submit_priority(crate::write_coordinator::PriorityWriteRequest::Detection {
                    device_address: episode.device_address.clone(),
                    rule_id: "interface_operational_episode".to_string(),
                    severity: "critical".to_string(),
                    features_json: features_json.clone(),
                    source_types_json: source_types_json.clone(),
                    latency_ns: 0,
                    fired_at_ns,
                    state_change_event_id: opening_ref.clone(),
                    source_event_ids: source_event_ids.clone(),
                    detection_id: Some(episode.episode_id.clone()),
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
                .write_detection_with_identity(
                    episode.device_address.clone(),
                    "interface_operational_episode".to_string(),
                    "critical".to_string(),
                    features_json.clone(),
                    source_types_json.clone(),
                    0,
                    fired_at_ns,
                    opening_ref.clone(),
                    source_event_ids.clone(),
                    Some(episode.episode_id.clone()),
                )
                .await
        };
        match res {
            Ok(detection_id) => {
                metrics::counter!("bonsai_event_time_correlation_episodes_written_total")
                    .increment(1);
                if attempt > 0 {
                    metrics::counter!(
                        "bonsai_event_time_correlation_episode_write_retry_success_total"
                    )
                    .increment(1);
                }
                tracing::info!(
                    detection_id,
                    episode_id = %episode.episode_id,
                    subject = %episode.canonical_subject,
                    interface = %episode.interface_name,
                    qualification = %episode.qualification,
                    "deterministic interface episode written"
                );
                return true;
            }
            Err(error) => {
                last_error = Some(error);
            }
        }
    }
    metrics::counter!("bonsai_event_time_correlation_episode_write_errors_total").increment(1);
    if let Some(error) = last_error {
        tracing::warn!(%error, episode_id = %episode.episode_id, "failed to write deterministic interface episode after bounded retry");
    }
    false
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
            evidence_revision: String::new(),
            kind: EvidenceKind::InterfaceTransition,
            semantic_type: format!("interface_{state}"),
            canonical_subject: subject.into(),
            device_address: "192.0.2.1".into(),
            interface_name: iface.into(),
            subject_qualification: SubjectQualification::Exact,
            source_type: "gnmi".into(),
            authority_class: "verified_core_acquisition_execution".into(),
            collector_id: "col".into(),
            collector_epoch: "00000000000000000001".into(),
            collector_sequence: t / 10 + 1,
            authority_epoch: 1,
            authority_instance: 1,
            collector_session_generation: 1,
            execution_generation: 1,
            continuity_domain: "exec1".into(),
            session_id: "session".into(),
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
            evidence_revision: format!("rev-{validity}"),
            kind: EvidenceKind::MetricInterval,
            semantic_type: "metric_interval:interface.receive_octets.v1".into(),
            canonical_subject: subject.into(),
            device_address: "192.0.2.1".into(),
            interface_name: iface.into(),
            subject_qualification: SubjectQualification::Exact,
            source_type: "gnmi_metrics".into(),
            authority_class: "verified_core_acquisition_execution".into(),
            collector_id: "col".into(),
            collector_epoch: String::new(),
            collector_sequence: 0,
            authority_epoch: 1,
            authority_instance: 1,
            collector_session_generation: 1,
            execution_generation: 1,
            continuity_domain: "exec1".into(),
            session_id: "session".into(),
            event_time_ns: end,
            receipt_time_ns: end + 1,
            time_quality: "source_reported_unverified".into(),
            lifecycle: EvidenceLifecycle::Measurement,
            validity: validity.into(),
            coverage: "observed_partial_coverage_unknown".into(),
            reported_state: String::new(),
            interval_start_event_time_ns: start,
            interval_end_event_time_ns: end,
            detail_json: "{\"rate\":null}".into(),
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
        let mut e = transition(subject, iface, id, state, t);
        e.kind = EvidenceKind::IndependentSignal;
        e.semantic_type = "snmp:link".into();
        e.subject_qualification = qualification;
        e.source_type = "snmp".into();
        e.authority_class = "unverified_candidate".into();
        e.lifecycle = EvidenceLifecycle::Unqualified;
        e.validity = "unverified_candidate".into();
        e
    }

    fn fast_config() -> EventTimeCorrelationConfig {
        EventTimeCorrelationConfig {
            association_horizon_ns: 10,
            allowed_lateness_ns: 5,
            ..Default::default()
        }
    }

    fn finish(c: &mut EventTimeCorrelator) -> Vec<OperationalEpisode> {
        c.finalize_all();
        c.drain_outputs()
    }

    #[test]
    fn continuous_metric_traffic_finalizes_without_subject_inactivity() {
        let mut c = EventTimeCorrelator::new(fast_config());
        c.record(transition("scope\0dev", "eth1", "down1", "down", 100));
        assert!(c.drain_outputs().is_empty());
        for i in 1..8 {
            let end = 100 + i * 10;
            c.record(metric(
                "scope\0dev",
                "eth1",
                &format!("m{i}"),
                end - 9,
                end,
                "finalized:valid_monotonic_delta",
            ));
        }
        c.process_periodic(Instant::now());
        let out = c.drain_outputs();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].finalization, "event_time_progress");
        assert!(c.stats().active_subjects <= 1);
    }

    #[test]
    fn delayed_evidence_inside_lateness_joins_and_outside_is_late() {
        let mut c = EventTimeCorrelator::new(fast_config());
        c.record(transition("scope\0dev", "eth1", "down1", "down", 100));
        c.record(metric(
            "scope\0dev",
            "eth1",
            "progress",
            113,
            114,
            "finalized:valid_monotonic_delta",
        ));
        // association end is 110; boundary including lateness is 115, so no finalize yet.
        assert!(c.drain_outputs().is_empty());
        c.record(metric(
            "scope\0dev",
            "eth1",
            "late-inside",
            95,
            105,
            "finalized:valid_monotonic_delta",
        ));
        c.record(metric(
            "scope\0dev",
            "eth1",
            "progress2",
            120,
            130,
            "finalized:valid_monotonic_delta",
        ));
        c.process_periodic(Instant::now());
        let out = c.drain_outputs();
        assert_eq!(out.len(), 1);
        assert!(
            out[0]
                .supporting_evidence
                .iter()
                .any(|r| r.evidence_id == "late-inside")
        );
        assert_eq!(
            c.record(metric(
                "scope\0dev",
                "eth1",
                "late-outside",
                95,
                104,
                "finalized:valid_monotonic_delta"
            )),
            RecordOutcome::Late
        );
    }

    #[test]
    fn idle_fallback_is_explicitly_incomplete_not_current_state() {
        let mut c = EventTimeCorrelator::new(EventTimeCorrelationConfig {
            association_horizon_ns: 10,
            allowed_lateness_ns: 5,
            idle_finalize_ns: 1_000_000_000,
            ..Default::default()
        });
        c.record(transition("scope\0dev", "eth1", "down1", "down", 100));
        let start = Instant::now();
        c.drain_idle_at(
            start + Duration::from_nanos(c.config().effective_idle_ns()) + Duration::from_millis(1),
        );
        let out = c.drain_outputs();
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].finalization,
            "processing_idle_fallback_incomplete_event_time_coverage"
        );
        assert!(out[0].qualification.contains("incomplete"));
    }

    #[test]
    fn recovery_after_finalized_open_association_is_not_retroactive_or_current_down() {
        let mut c = EventTimeCorrelator::new(fast_config());
        c.record(transition("scope\0dev", "eth1", "down1", "down", 100));
        c.record(metric(
            "scope\0dev",
            "eth1",
            "progress",
            120,
            130,
            "finalized:valid_monotonic_delta",
        ));
        c.process_periodic(Instant::now());
        let out = c.drain_outputs();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].closing_event_time_ns, None);
        assert!(
            out[0]
                .qualification
                .contains("not_current_operational_state")
        );
        let recovery = transition("scope\0dev", "eth1", "up-later", "up", 121);
        assert_eq!(c.record(recovery), RecordOutcome::Accepted);
        assert!(
            c.drain_outputs().is_empty(),
            "post-boundary recovery must not mutate the finalized episode"
        );
    }

    #[test]
    fn provisional_is_not_finalized_corroboration_and_exact_replay_deduplicates() {
        let mut c = EventTimeCorrelator::default();
        let mut provisional = metric(
            "scope\0dev",
            "eth1",
            "m1",
            90,
            105,
            "provisional:valid_monotonic_delta",
        );
        provisional.evidence_revision = "provisional-rev".into();
        // Direct evidence construction can express provisional; conversion filters it in production.
        c.record(provisional);
        let mut finalized = metric(
            "scope\0dev",
            "eth1",
            "m1",
            90,
            105,
            "finalized:valid_monotonic_delta",
        );
        finalized.evidence_revision = "finalized-rev".into();
        assert_eq!(
            c.record(finalized.clone()),
            RecordOutcome::Accepted,
            "provisional evidence must not block legitimate finalized progression"
        );
        assert_eq!(c.record(finalized), RecordOutcome::Duplicate);
    }

    #[test]
    fn explicit_metric_invalidation_is_a_lifecycle_revision_not_duplicate() {
        let mut c = EventTimeCorrelator::default();
        let mut finalized = metric(
            "scope\0dev",
            "eth1",
            "m1",
            90,
            105,
            "finalized:valid_monotonic_delta",
        );
        finalized.evidence_revision = "finalized-rev".into();
        assert_eq!(c.record(finalized), RecordOutcome::Accepted);
        let mut invalidated = metric(
            "scope\0dev",
            "eth1",
            "m1",
            90,
            105,
            "invalidated:valid_monotonic_delta",
        );
        invalidated.lifecycle = EvidenceLifecycle::Withdrawal;
        invalidated.evidence_revision = "invalidated-rev".into();
        assert_eq!(c.record(invalidated), RecordOutcome::Accepted);
    }

    #[test]
    fn up_preceding_down_is_prior_compatible_state_not_contradiction() {
        let mut c = EventTimeCorrelator::default();
        c.record(transition("scope\0dev", "eth1", "up-before", "up", 90));
        c.record(transition("scope\0dev", "eth1", "down1", "down", 100));
        let out = finish(&mut c);
        assert_eq!(out.len(), 1);
        assert!(out[0].contradictory_evidence.is_empty());
        assert!(
            out[0]
                .supporting_evidence
                .iter()
                .any(|r| r.relationship == "prior_compatible_state")
        );
    }

    #[test]
    fn up_after_recovery_is_subsequent_compatible_state() {
        let mut c = EventTimeCorrelator::default();
        c.record(transition("scope\0dev", "eth1", "down1", "down", 100));
        c.record(transition("scope\0dev", "eth1", "up1", "up", 110));
        c.record(transition("scope\0dev", "eth1", "up2", "up", 120));
        let out = finish(&mut c);
        assert_eq!(out.len(), 1);
        assert!(out[0].contradictory_evidence.is_empty());
    }

    #[test]
    fn overlapping_exact_up_is_genuine_contradiction() {
        let mut c = EventTimeCorrelator::default();
        c.record(transition("scope\0dev", "eth1", "down1", "down", 100));
        c.record(signal(
            "scope\0dev",
            "eth1",
            "s1",
            "up",
            105,
            SubjectQualification::Exact,
        ));
        let out = finish(&mut c);
        assert_eq!(out[0].contradictory_evidence.len(), 1);
        assert_eq!(
            out[0].contradictory_evidence[0].relationship,
            "contradictory_overlapping_observation"
        );
    }

    #[test]
    fn nonzero_metric_is_temporal_context_not_positive_corroboration() {
        let mut c = EventTimeCorrelator::default();
        c.record(transition("scope\0dev", "eth1", "down1", "down", 100));
        let mut m = metric(
            "scope\0dev",
            "eth1",
            "m1",
            90,
            105,
            "finalized:valid_monotonic_delta",
        );
        m.detail_json = "{\"rate\":1000.0}".into();
        c.record(m);
        let out = finish(&mut c);
        assert_eq!(
            out[0].supporting_evidence[0].relationship,
            "temporal_metric_context"
        );
    }

    #[test]
    fn zero_rate_covering_witnessed_failure_is_narrow_qualified_corroboration() {
        let mut c = EventTimeCorrelator::default();
        c.record(transition("scope\0dev", "eth1", "down1", "down", 100));
        c.record(transition("scope\0dev", "eth1", "up1", "up", 110));
        let mut m = metric(
            "scope\0dev",
            "eth1",
            "m1",
            90,
            115,
            "finalized:valid_monotonic_delta",
        );
        m.detail_json = "{\"rate\":0.0,\"rate_unit\":\"bits/second\"}".into();
        c.record(m);
        let out = finish(&mut c);
        assert!(
            out[0]
                .supporting_evidence
                .iter()
                .any(|r| r.relationship == "qualified_zero_rate_corroboration")
        );
    }

    #[test]
    fn reconnect_baseline_up_is_uncertainty_not_witnessed_recovery() {
        let mut c = EventTimeCorrelator::default();
        c.record(transition("scope\0dev", "eth1", "down1", "down", 100));
        let mut baseline = transition("scope\0dev", "eth1", "base-up", "up", 110);
        baseline.lifecycle = EvidenceLifecycle::ReconnectBaseline;
        baseline.semantic_type = "interface_oper_status_baseline".into();
        baseline.authority_epoch = 2;
        baseline.execution_generation = 2;
        c.record(baseline);
        let out = finish(&mut c);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].closing_event_time_ns, None);
        assert!(out[0].supporting_evidence.iter().any(
            |r| r.relationship == "reconnect_baseline_state_uncertainty_not_witnessed_recovery"
        ));
    }

    #[test]
    fn replacement_session_ordering_uses_authority_not_device_clock() {
        let mut c = EventTimeCorrelator::default();
        c.record(transition("scope\0dev", "eth1", "down1", "down", 100));
        let mut up = transition("scope\0dev", "eth1", "up1", "up", 90);
        up.authority_epoch = 2;
        up.execution_generation = 2;
        up.collector_sequence = 1;
        c.record(up);
        let out = finish(&mut c);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].closing_event_time_ns, Some(90));
    }

    #[test]
    fn obsolete_session_higher_timestamp_does_not_close_newer_failure() {
        let mut c = EventTimeCorrelator::default();
        let mut up_old = transition("scope\0dev", "eth1", "up-old", "up", 200);
        up_old.authority_epoch = 1;
        up_old.execution_generation = 1;
        c.record(up_old);
        let mut down_new = transition("scope\0dev", "eth1", "down-new", "down", 100);
        down_new.authority_epoch = 2;
        down_new.execution_generation = 2;
        c.record(down_new);
        let out = finish(&mut c);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].closing_event_time_ns, None);
    }

    #[test]
    fn same_timestamp_down_up_is_unknown_order_not_fingerprint_resolved() {
        let mut c = EventTimeCorrelator::default();
        let mut down = transition("scope\0dev", "eth1", "down1", "down", 100);
        down.collector_sequence = 0;
        let mut up = transition("scope\0dev", "eth1", "up1", "up", 100);
        up.collector_sequence = 0;
        c.record(down);
        c.record(up);
        let out = finish(&mut c);
        assert!(out.is_empty());
    }

    #[test]
    fn missing_lifecycle_is_rejected_not_witnessed_transition() {
        let mut c = EventTimeCorrelator::default();
        let mut down = transition("scope\0dev", "eth1", "down1", "down", 100);
        down.lifecycle = EvidenceLifecycle::Unqualified;
        assert_eq!(c.record(down), RecordOutcome::Rejected);
        assert!(finish(&mut c).is_empty());
    }

    #[test]
    fn withdrawal_while_open_is_not_operational_recovery() {
        let mut c = EventTimeCorrelator::default();
        c.record(transition("scope\0dev", "eth1", "down1", "down", 100));
        let mut withdrawal = transition("scope\0dev", "eth1", "w1", "down", 110);
        withdrawal.lifecycle = EvidenceLifecycle::Withdrawal;
        withdrawal.semantic_type = "interface_oper_status_withdrawn".into();
        c.record(withdrawal);
        let out = finish(&mut c);
        assert_eq!(out[0].closing_event_time_ns, None);
        assert!(
            out[0]
                .supporting_evidence
                .iter()
                .any(|r| r.relationship == "withdrawal_not_operational_recovery")
        );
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
        assert!(
            out[0]
                .supporting_evidence
                .iter()
                .all(|r| r.evidence_id != "s1")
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
    fn receipt_time_range_describes_only_episode_evidence() {
        let mut c = EventTimeCorrelator::default();
        let mut down_a = transition("scope\0dev", "eth1", "d1", "down", 100);
        down_a.receipt_time_ns = 1_000;
        c.record(down_a);
        let mut far_down = transition("scope\0dev", "eth1", "d2", "down", 100_000_000_000);
        far_down.receipt_time_ns = 999_999;
        c.record(far_down);
        let out = finish(&mut c);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].receipt_time_range_ns, (1_000, 1_000));
    }

    #[test]
    fn broadcast_loss_is_propagated_to_open_episode_coverage() {
        let mut c = EventTimeCorrelator::new(fast_config());
        c.record(transition("scope\0dev", "eth1", "down1", "down", 100));
        c.note_input_loss(2);
        c.record(metric(
            "scope\0dev",
            "eth1",
            "progress",
            120,
            130,
            "finalized:valid_monotonic_delta",
        ));
        c.process_periodic(Instant::now());
        let out = c.drain_outputs();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].coverage, "partial_known_loss");
        assert!(
            out[0]
                .coverage_reasons
                .contains(&"known_broadcast_input_loss".to_string())
        );
    }

    #[test]
    fn typed_metric_conversion_preserves_finalized_lifecycle_and_revision_contract() {
        fn event_for(status: &str, rate: f64, invalidated: bool) -> crate::graph::BonsaiEvent {
            let mut detail = serde_json::json!({
                "interval_id": "interval-1",
                "metric_id": "interface.receive_octets.v1",
                "interface": "eth1",
                "canonical_subject": "scope\0dev",
                "continuity_domain": "exec1",
                "session_id": "session",
                "start_event_time_ns": "90",
                "end_event_time_ns": "105",
                "delta": "100",
                "rate": rate,
                "qualification": "valid_monotonic_delta",
                "status": status,
                "authority": {
                    "class": "verified_core_acquisition_execution",
                    "collector_id": "col",
                    "authority_epoch": 1,
                    "authority_instance": 1,
                    "collector_session_generation": 1,
                    "execution_generation": 1
                }
            });
            if invalidated {
                detail["status"] = serde_json::json!("");
                detail["lifecycle"] = serde_json::json!("invalidated_not_current");
                detail["event_time_ns"] = serde_json::json!("110");
            }
            crate::graph::BonsaiEvent {
                device_address: "192.0.2.1".into(),
                event_type: "typed_interface_metric_interval".into(),
                detail_json: detail.to_string(),
                occurred_at_ns: 105,
                state_change_event_id: String::new(),
                source_type: "gnmi_metrics".into(),
            }
        }

        assert!(evidence_from_graph_event(&event_for("provisional", 10.0, false)).is_none());
        let finalized = evidence_from_graph_event(&event_for("finalized", 10.0, false))
            .expect("finalized conversion");
        assert_eq!(finalized.evidence_id, "interval-1");
        let mut c = EventTimeCorrelator::default();
        assert_eq!(c.record(finalized.clone()), RecordOutcome::Accepted);
        assert_eq!(c.record(finalized), RecordOutcome::Duplicate);

        // A changed finalized immutable measurement is contradictory input, not a
        // silent replacement or exact duplicate.
        let changed = evidence_from_graph_event(&event_for("finalized", 20.0, false))
            .expect("changed finalized conversion");
        assert_eq!(c.record(changed), RecordOutcome::Rejected);

        // Explicit invalidation is a lifecycle revision of the same typed interval
        // identity rather than duplicate finalized evidence.
        let invalidated = evidence_from_graph_event(&event_for("finalized", 10.0, true))
            .expect("invalidation conversion");
        assert_eq!(invalidated.evidence_id, "interval-1");
        assert_eq!(invalidated.lifecycle, EvidenceLifecycle::Withdrawal);
        assert_eq!(c.record(invalidated), RecordOutcome::Accepted);
    }

    #[test]
    fn same_retained_evidence_is_deterministic_across_processing_delays() {
        fn build(delay_newer_progress: bool) -> OperationalEpisode {
            let mut c = EventTimeCorrelator::new(fast_config());
            c.record(transition("scope\0dev", "eth1", "down1", "down", 100));
            c.record(metric(
                "scope\0dev",
                "eth1",
                "progress",
                120,
                130,
                "finalized:valid_monotonic_delta",
            ));
            if delay_newer_progress {
                c.process_periodic(Instant::now());
                c.record(metric(
                    "scope\0dev",
                    "eth1",
                    "newer-outside-association",
                    190,
                    200,
                    "finalized:valid_monotonic_delta",
                ));
            } else {
                c.record(metric(
                    "scope\0dev",
                    "eth1",
                    "newer-outside-association",
                    190,
                    200,
                    "finalized:valid_monotonic_delta",
                ));
                c.process_periodic(Instant::now());
            }
            let episodes = c.drain_outputs();
            assert_eq!(episodes.len(), 1);
            episodes.into_iter().next().expect("episode")
        }

        assert_eq!(build(true), build(false));
    }

    #[test]
    fn resource_accounting_includes_bookkeeping_and_bounds_oversized_evidence() {
        let config = EventTimeCorrelationConfig {
            max_evidence_bytes: 600,
            max_duplicate_evidence_ids: 128,
            ..Default::default()
        };
        let mut c = EventTimeCorrelator::new(config);
        let mut big = transition("scope\0dev", "eth1", "big", "down", 100);
        big.detail_json = "x".repeat(4096);
        assert_eq!(c.record(big), RecordOutcome::Rejected);
        c.record(transition("scope\0dev", "eth1", "down", "down", 100));
        assert!(
            c.retained_bytes_estimate()
                > c.subjects
                    .values()
                    .map(|s| s
                        .evidence
                        .values()
                        .map(CorrelationEvidence::estimated_bytes)
                        .sum::<usize>())
                    .sum::<usize>()
        );
    }

    #[test]
    fn finalized_old_authority_does_not_fence_replacement_execution_clock_reversal() {
        let mut c = EventTimeCorrelator::new(fast_config());
        c.record(transition("scope\0dev", "eth1", "a-down", "down", 100));
        c.record(transition("scope\0dev", "eth1", "a-up", "up", 110));
        c.record(metric(
            "scope\0dev",
            "eth1",
            "a-progress",
            125,
            130,
            "finalized:valid_monotonic_delta",
        ));
        c.process_periodic(Instant::now());
        let first = c.drain_outputs();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].opening_event_time_ns, 100);

        // Execution B is positively ordered after execution A even though the
        // device clock moved backwards. Its reconnect baseline and witnessed
        // transition must not be rejected by execution A's finalized fence.
        let mut baseline = transition("scope\0dev", "eth1", "b-baseline", "up", 50);
        baseline.lifecycle = EvidenceLifecycle::ReconnectBaseline;
        baseline.semantic_type = "interface_oper_status_baseline".into();
        baseline.authority_epoch = 2;
        baseline.execution_generation = 2;
        assert_eq!(c.record(baseline), RecordOutcome::Accepted);
        let mut down_b = transition("scope\0dev", "eth1", "b-down", "down", 60);
        down_b.authority_epoch = 2;
        down_b.execution_generation = 2;
        assert_eq!(c.record(down_b), RecordOutcome::Accepted);

        // A high timestamp carried by the obsolete authority is historical
        // evidence for that old domain only. It must not advance event-time
        // progress for replacement execution B.
        let mut old_high = metric(
            "scope\0dev",
            "eth1",
            "a-obsolete-high-progress",
            990,
            1_000,
            "finalized:valid_monotonic_delta",
        );
        old_high.authority_epoch = 1;
        old_high.execution_generation = 1;
        assert_eq!(c.record(old_high), RecordOutcome::Accepted);
        c.process_periodic(Instant::now());
        assert!(
            c.drain_outputs().is_empty(),
            "obsolete-authority high watermark must not finalize replacement evidence"
        );

        let mut new_progress = metric(
            "scope\0dev",
            "eth1",
            "b-progress",
            95,
            100,
            "finalized:valid_monotonic_delta",
        );
        new_progress.authority_epoch = 2;
        new_progress.execution_generation = 2;
        assert_eq!(c.record(new_progress), RecordOutcome::Accepted);
        c.process_periodic(Instant::now());
        let episodes = c.drain_outputs();
        assert_eq!(episodes.len(), 1);
        assert_eq!(episodes[0].opening_evidence_id, "b-down");
        assert_eq!(episodes[0].opening_event_time_ns, 60);
    }

    #[test]
    fn zero_rate_corroboration_requires_traffic_unit_authority_time_and_continuity() {
        for case in 0..7 {
            let mut c = EventTimeCorrelator::default();
            c.record(transition("scope\0dev", "eth1", "down1", "down", 100));
            c.record(transition("scope\0dev", "eth1", "up1", "up", 110));
            let (start, end) = if case == 6 { (95, 105) } else { (90, 115) };
            let mut m = metric(
                "scope\0dev",
                "eth1",
                "m1",
                start,
                end,
                "finalized:valid_monotonic_delta",
            );
            let (metric_id, rate_unit) = match case {
                1 => ("interface.receive_packets.v1", "packets/second"),
                2 => ("interface.receive_errors.v1", "errors/second"),
                _ => ("interface.receive_octets.v1", "bits/second"),
            };
            m.semantic_type = format!("metric_interval:{metric_id}");
            m.detail_json = format!("{{\"rate\":0.0,\"rate_unit\":\"{rate_unit}\"}}");
            match case {
                3 => {
                    m.execution_generation = 2;
                }
                4 => {
                    m.time_quality = "independent_unsynchronized_clock".into();
                }
                5 => {
                    m.validity = "finalized:unknown_discontinuity".into();
                }
                _ => {}
            }
            c.record(m);
            let out = finish(&mut c);
            assert_eq!(out.len(), 1);
            let qualified = out[0]
                .supporting_evidence
                .iter()
                .any(|r| r.relationship == "qualified_zero_rate_corroboration");
            assert_eq!(qualified, case <= 1, "case {case} qualification mismatch");
        }
    }

    #[test]
    fn capacity_rejected_lower_priority_evidence_marks_subject_coverage_loss() {
        let mut c = EventTimeCorrelator::new(EventTimeCorrelationConfig {
            max_evidence_per_subject: 2,
            ..Default::default()
        });
        c.record(transition("scope\0dev", "eth1", "down1", "down", 100));
        c.record(metric(
            "scope\0dev",
            "eth1",
            "newer-high-priority-context",
            290,
            300,
            "finalized:valid_monotonic_delta",
        ));
        assert_eq!(
            c.record(metric(
                "scope\0dev",
                "eth1",
                "older-lower-priority-context",
                100,
                110,
                "finalized:valid_monotonic_delta",
            )),
            RecordOutcome::CoverageLimited
        );
        let out = finish(&mut c);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].coverage_lost_evidence_count, 1);
        assert!(
            out[0]
                .coverage_reasons
                .contains(&"evidence_capacity_loss".to_string())
        );
        assert_eq!(out[0].coverage, "partial_known_loss");
    }

    #[test]
    fn retained_byte_budget_includes_empty_subject_bookkeeping() {
        let config = EventTimeCorrelationConfig {
            max_subjects: 256,
            max_evidence_per_subject: 2,
            max_unresolved_evidence: 128,
            max_pending_outputs: 8,
            max_retained_bytes: 64 * 1024,
            max_duplicate_evidence_ids: 128,
            max_finalized_subjects: 8,
            max_evidence_bytes: 4096,
            max_output_episode_bytes: 16 * 1024,
            ..Default::default()
        };
        let mut c = EventTimeCorrelator::new(config);
        for i in 0..220u64 {
            let subject = format!("scope\0bookkeeping-dev-{i:03}");
            let iface = format!("eth{i:03}{}", "x".repeat(160));
            c.record(metric(
                &subject,
                &iface,
                &format!("bookkeeping-metric-{i}"),
                100 + i,
                200 + i,
                "finalized:valid_monotonic_delta",
            ));
        }
        let stats = c.stats();
        assert!(
            stats.retained_bytes <= config.max_retained_bytes,
            "retained bookkeeping escaped ceiling: {} > {}",
            stats.retained_bytes,
            config.max_retained_bytes
        );
        assert!(stats.coverage_lost > 0);
        assert!(stats.active_subjects < 220);
    }
}
