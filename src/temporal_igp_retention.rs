//! Bounded durable temporal IGP evidence retention for OI-5.
//!
//! The current-state IGP ConfigItem intentionally remains a latest/last-good
//! projection. This module stores immutable, content-addressed capture
//! revisions separately and maintains one bounded global index. It never
//! reconstructs history from mutable current state and never gives replayed
//! evidence newer authority.

use crate::enrichment::igp::{StoredIgpObservation, validate_stored_observation};
use crate::graph::{ConfigItemDeleteContract, ConfigItemRecord, GraphStore};
use crate::semantic_evidence::{AcquisitionScopeContract, ScopedPopulationCoverage};
use crate::temporal_topology_reconciliation::IgpTemporalPopulation;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const TEMPORAL_IGP_RETENTION_SCHEMA: &str = "oi5-temporal-igp-retention-v1";
pub const TEMPORAL_IGP_INDEX_CLASS: &str = "igp_temporal_retention_index";
pub const TEMPORAL_IGP_SNAPSHOT_CLASS: &str = "igp_temporal_evidence_snapshot";
pub const TEMPORAL_IGP_INDEX_ID: &str = "oi5-temporal-igp-retention-index-v1";
pub const MAX_TEMPORAL_INDEX_ENTRIES: usize = 512;
pub const MAX_TEMPORAL_GAP_ENTRIES: usize = 256;
pub const MAX_DISABLED_SNAPSHOT_TOMBSTONES: usize = 512;
pub const MAX_TEMPORAL_GAP_EVICTION_SUMMARIES: usize = 256;
pub const GLOBAL_GAP_EVICTION_SCOPE_KEY: &str = "global\u{0}coverage-accounting-incomplete";
pub const GLOBAL_GAP_EVICTION_DEVICE: &str = "multiple_or_unknown_devices";
pub const GLOBAL_GAP_EVICTION_PROFILE: &str = "multiple_or_unknown_profiles";

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TemporalIgpRetentionConfig {
    pub retention_age_ns: i64,
    pub max_snapshots_per_scope: usize,
    pub max_global_snapshot_bytes: usize,
    pub max_snapshot_bytes: usize,
    pub max_concurrent_analysis: usize,
}

impl TemporalIgpRetentionConfig {
    /// Effective runtime configuration. Defaults are the safe compiled values;
    /// operators may bound or widen them through explicit environment overrides
    /// without a configuration-file redesign. Invalid values fail closed to the
    /// compiled default rather than disabling a bound.
    pub fn effective() -> Self {
        let mut config = Self::default();
        if let Some(v) = env_usize("BONSAI_OI5_RETENTION_MAX_SNAPSHOTS_PER_SCOPE") {
            config.max_snapshots_per_scope = v.max(1);
        }
        if let Some(v) = env_usize("BONSAI_OI5_RETENTION_MAX_GLOBAL_SNAPSHOT_BYTES") {
            config.max_global_snapshot_bytes = v.max(1024);
        }
        if let Some(v) = env_usize("BONSAI_OI5_RETENTION_MAX_SNAPSHOT_BYTES") {
            config.max_snapshot_bytes = v.max(1024);
        }
        if let Some(v) = env_usize("BONSAI_OI5_RETENTION_AGE_NS") {
            config.retention_age_ns = (v as i64).max(1_000_000);
        }
        if let Some(v) = env_usize("BONSAI_OI5_MAX_CONCURRENT_ANALYSIS") {
            config.max_concurrent_analysis = v.clamp(1, 64);
        }
        config
    }
}

fn env_usize(name: &str) -> Option<usize> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

impl Default for TemporalIgpRetentionConfig {
    fn default() -> Self {
        Self {
            // Fifteen minutes covers ordinary scheduled before/after capture
            // selection while keeping fixture-scale and small-production LSDB
            // copies bounded. Tightening is safe because misses become explicit
            // unavailable-history rather than borrowed current evidence.
            retention_age_ns: 15 * 60 * 1_000_000_000,
            max_snapshots_per_scope: 32,
            max_global_snapshot_bytes: 256 * 1024 * 1024,
            max_snapshot_bytes: 16 * 1024 * 1024,
            max_concurrent_analysis: 2,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TemporalIgpSnapshotDescriptor {
    pub snapshot_id: String,
    pub capture_id: String,
    pub batch_identity: String,
    pub canonical_device_id: String,
    pub identity_scope: String,
    pub network_namespace: String,
    pub acquisition_profile: String,
    pub acquisition_started_at_ns: i64,
    pub acquisition_completed_at_ns: i64,
    pub ingested_at_ns: i64,
    pub evidence_revision: String,
    pub content_sha256: String,
    pub snapshot_bytes: usize,
    pub acquisition_authority: String,
    pub synthetic_control: bool,
    pub adjacency_coverage: ScopedPopulationCoverage,
    pub lsdb_coverage: ScopedPopulationCoverage,
    pub declared_scope: AcquisitionScopeContract,
    pub eviction_state: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TemporalIgpCoverageGap {
    pub scope_key: String,
    pub canonical_device_id: String,
    pub acquisition_profile: String,
    pub started_at_ns: i64,
    pub gap_kind: String,
    pub detail: String,
    pub evidence_ref: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TemporalIgpGapEvictionSummary {
    pub scope_key: String,
    pub canonical_device_id: String,
    pub acquisition_profile: String,
    pub evicted_count: usize,
    pub oldest_evicted_started_at_ns: i64,
    pub newest_evicted_started_at_ns: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TemporalIgpRetentionIndex {
    pub schema_version: String,
    pub snapshots: Vec<TemporalIgpSnapshotDescriptor>,
    pub coverage_gaps: Vec<TemporalIgpCoverageGap>,
    #[serde(default)]
    pub coverage_gap_evictions: Vec<TemporalIgpGapEvictionSummary>,
    pub retained_bytes: usize,
    pub evicted_snapshot_count: usize,
    #[serde(default)]
    pub disabled_snapshot_tombstones: usize,
    pub last_updated_at_ns: i64,
}

impl Default for TemporalIgpRetentionIndex {
    fn default() -> Self {
        Self {
            schema_version: TEMPORAL_IGP_RETENTION_SCHEMA.into(),
            snapshots: Vec::new(),
            coverage_gaps: Vec::new(),
            coverage_gap_evictions: Vec::new(),
            retained_bytes: 0,
            evicted_snapshot_count: 0,
            disabled_snapshot_tombstones: 0,
            last_updated_at_ns: 0,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TemporalIgpSnapshotRecord {
    pub schema_version: String,
    pub descriptor: TemporalIgpSnapshotDescriptor,
    pub observation: StoredIgpObservation,
    pub stored_at_ns: i64,
}

fn sha256_json<T: Serialize>(value: &T) -> Result<String> {
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(value)?)))
}

fn scope_key(descriptor: &TemporalIgpSnapshotDescriptor) -> String {
    format!(
        "{}\u{0}{}\u{0}{}\u{0}{}",
        descriptor.canonical_device_id,
        descriptor.identity_scope,
        descriptor.network_namespace,
        descriptor.acquisition_profile
    )
}

fn snapshot_item_id(snapshot_id: &str) -> String {
    format!("oi5-temporal-igp-snapshot-{snapshot_id}")
}

fn validate_index(index: &TemporalIgpRetentionIndex) -> Result<()> {
    if index.schema_version != TEMPORAL_IGP_RETENTION_SCHEMA {
        bail!("temporal IGP retention index schema mismatch")
    }
    if index.snapshots.len() > MAX_TEMPORAL_INDEX_ENTRIES
        || index.coverage_gaps.len() > MAX_TEMPORAL_GAP_ENTRIES
    {
        bail!("temporal IGP retention index bounds exceeded")
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut accounted_bytes = 0usize;
    for snapshot in &index.snapshots {
        if !ids.insert(snapshot.snapshot_id.clone()) {
            bail!("duplicate temporal IGP snapshot descriptor")
        }
        if snapshot.snapshot_id.is_empty()
            || snapshot.capture_id.is_empty()
            || snapshot.batch_identity.is_empty()
            || snapshot.content_sha256.len() != 64
            || !snapshot
                .content_sha256
                .chars()
                .all(|c| c.is_ascii_hexdigit())
            || snapshot.snapshot_bytes == 0
            || snapshot.acquisition_started_at_ns <= 0
            || snapshot.acquisition_completed_at_ns < snapshot.acquisition_started_at_ns
            || snapshot.eviction_state != "retained"
        {
            bail!("malformed temporal IGP snapshot descriptor accounting")
        }
        accounted_bytes = accounted_bytes.saturating_add(snapshot.snapshot_bytes);
    }
    if index.coverage_gap_evictions.len() > MAX_TEMPORAL_GAP_EVICTION_SUMMARIES {
        bail!("temporal IGP gap eviction summary bound exceeded")
    }
    for gap in &index.coverage_gaps {
        if gap.scope_key.is_empty()
            || gap.canonical_device_id.is_empty()
            || gap.acquisition_profile.is_empty()
            || gap.started_at_ns <= 0
            || gap.evidence_ref.is_empty()
        {
            bail!("malformed temporal IGP coverage gap accounting")
        }
    }
    for summary in &index.coverage_gap_evictions {
        if summary.scope_key.is_empty()
            || summary.canonical_device_id.is_empty()
            || summary.acquisition_profile.is_empty()
            || summary.evicted_count == 0
            || summary.oldest_evicted_started_at_ns <= 0
            || summary.newest_evicted_started_at_ns < summary.oldest_evicted_started_at_ns
        {
            bail!("malformed temporal IGP gap eviction summary accounting")
        }
    }
    if index.disabled_snapshot_tombstones > MAX_DISABLED_SNAPSHOT_TOMBSTONES {
        bail!("temporal IGP disabled snapshot tombstone bound exceeded")
    }
    if accounted_bytes != index.retained_bytes {
        bail!("temporal IGP retention index byte accounting mismatch")
    }
    Ok(())
}

fn load_index(item: Option<&ConfigItemRecord>) -> Result<TemporalIgpRetentionIndex> {
    let Some(item) = item.filter(|item| item.enabled) else {
        return Ok(TemporalIgpRetentionIndex::default());
    };
    if item.config_class != TEMPORAL_IGP_INDEX_CLASS {
        bail!("temporal IGP retention index storage-class collision")
    }
    let index: TemporalIgpRetentionIndex =
        serde_json::from_str(&item.content_json).context("invalid temporal IGP retention index")?;
    validate_index(&index)?;
    Ok(index)
}

fn descriptor_for(
    observation: &StoredIgpObservation,
    population: &IgpTemporalPopulation,
    snapshot_bytes: usize,
    content_sha256: String,
) -> TemporalIgpSnapshotDescriptor {
    let snapshot_id = format!(
        "snap-{}",
        hex::encode(Sha256::digest(
            format!(
                "{}\u{0}{}\u{0}{}",
                observation.identity.canonical_device_id,
                observation.identity.capture_id,
                population.evidence_revision
            )
            .as_bytes()
        ))
    );
    TemporalIgpSnapshotDescriptor {
        snapshot_id,
        capture_id: observation.identity.capture_id.clone(),
        batch_identity: observation.batch_identity.clone(),
        canonical_device_id: observation.identity.canonical_device_id.clone(),
        identity_scope: observation.identity.identity_scope.clone(),
        network_namespace: observation.identity.network_namespace.clone(),
        acquisition_profile: observation.identity.acquisition_profile.clone(),
        acquisition_started_at_ns: population.acquisition_started_at_ns,
        acquisition_completed_at_ns: population.acquisition_completed_at_ns,
        ingested_at_ns: observation.ingested_at_ns,
        evidence_revision: population.evidence_revision.clone(),
        content_sha256,
        snapshot_bytes,
        acquisition_authority: population.acquisition_authority.clone(),
        synthetic_control: population.synthetic_control,
        adjacency_coverage: population.adjacency_family.population_coverage,
        lsdb_coverage: population.lsdb_family.population_coverage,
        declared_scope: population.lsdb_family.declared_scope,
        eviction_state: "retained".into(),
    }
}

fn account_evicted_gaps(
    index: &mut TemporalIgpRetentionIndex,
    evicted: Vec<TemporalIgpCoverageGap>,
) {
    for gap in evicted {
        if let Some(summary) = index
            .coverage_gap_evictions
            .iter_mut()
            .find(|summary| summary.scope_key == gap.scope_key)
        {
            summary.evicted_count = summary.evicted_count.saturating_add(1);
            summary.oldest_evicted_started_at_ns =
                summary.oldest_evicted_started_at_ns.min(gap.started_at_ns);
            summary.newest_evicted_started_at_ns =
                summary.newest_evicted_started_at_ns.max(gap.started_at_ns);
        } else {
            index
                .coverage_gap_evictions
                .push(TemporalIgpGapEvictionSummary {
                    scope_key: gap.scope_key,
                    canonical_device_id: gap.canonical_device_id,
                    acquisition_profile: gap.acquisition_profile,
                    evicted_count: 1,
                    oldest_evicted_started_at_ns: gap.started_at_ns,
                    newest_evicted_started_at_ns: gap.started_at_ns,
                });
        }
    }
    index
        .coverage_gap_evictions
        .sort_by_key(|summary| summary.scope_key.clone());
    if index.coverage_gap_evictions.len() > MAX_TEMPORAL_GAP_EVICTION_SUMMARIES {
        // Scope-specific accounting is preferred, but the summary surface itself
        // is bounded. When distinct scopes exceed capacity, conservatively fold
        // the overflow into one global interval. This preserves the fact that
        // detailed accounting was lost; it must never be interpreted as complete
        // coverage for any scope.
        let mut existing_global = None;
        let mut scoped = Vec::new();
        for summary in index.coverage_gap_evictions.drain(..) {
            if summary.scope_key == GLOBAL_GAP_EVICTION_SCOPE_KEY {
                existing_global = Some(summary);
            } else {
                scoped.push(summary);
            }
        }
        let keep_scoped_len = MAX_TEMPORAL_GAP_EVICTION_SUMMARIES - 1;
        let dropped = if scoped.len() > keep_scoped_len {
            scoped.split_off(keep_scoped_len)
        } else {
            Vec::new()
        };
        let mut global = existing_global.unwrap_or(TemporalIgpGapEvictionSummary {
            scope_key: GLOBAL_GAP_EVICTION_SCOPE_KEY.into(),
            canonical_device_id: GLOBAL_GAP_EVICTION_DEVICE.into(),
            acquisition_profile: GLOBAL_GAP_EVICTION_PROFILE.into(),
            evicted_count: 0,
            oldest_evicted_started_at_ns: i64::MAX,
            newest_evicted_started_at_ns: 0,
        });
        for summary in dropped {
            global.evicted_count = global.evicted_count.saturating_add(summary.evicted_count);
            global.oldest_evicted_started_at_ns = global
                .oldest_evicted_started_at_ns
                .min(summary.oldest_evicted_started_at_ns);
            global.newest_evicted_started_at_ns = global
                .newest_evicted_started_at_ns
                .max(summary.newest_evicted_started_at_ns);
        }
        if global.evicted_count == 0 {
            global.evicted_count = 1;
            global.oldest_evicted_started_at_ns = 1;
            global.newest_evicted_started_at_ns = 1;
        }
        scoped.insert(0, global);
        index.coverage_gap_evictions = scoped;
    }
}

fn drain_gap_ceiling(index: &mut TemporalIgpRetentionIndex) {
    index.coverage_gaps.sort_by_key(|gap| {
        (
            gap.started_at_ns,
            gap.scope_key.clone(),
            gap.evidence_ref.clone(),
        )
    });
    if index.coverage_gaps.len() > MAX_TEMPORAL_GAP_ENTRIES {
        let excess = index.coverage_gaps.len() - MAX_TEMPORAL_GAP_ENTRIES;
        let evicted: Vec<_> = index.coverage_gaps.drain(0..excess).collect();
        account_evicted_gaps(index, evicted);
    }
}

fn enforce_bounds(
    index: &mut TemporalIgpRetentionIndex,
    config: TemporalIgpRetentionConfig,
    now_ns: i64,
) -> Vec<String> {
    index.snapshots.sort_by_key(|snapshot| {
        (
            snapshot.canonical_device_id.clone(),
            snapshot.acquisition_started_at_ns,
            snapshot.capture_id.clone(),
        )
    });
    let mut evicted = Vec::new();
    loop {
        let mut remove_index: Option<usize> = None;
        for scope in index
            .snapshots
            .iter()
            .map(scope_key)
            .collect::<std::collections::BTreeSet<_>>()
        {
            let positions: Vec<usize> = index
                .snapshots
                .iter()
                .enumerate()
                .filter(|(_, snapshot)| scope_key(snapshot) == scope)
                .map(|(position, _)| position)
                .collect();
            if positions.len() > config.max_snapshots_per_scope {
                remove_index = positions.first().copied();
                break;
            }
        }
        if remove_index.is_none() {
            remove_index = index.snapshots.iter().position(|snapshot| {
                now_ns.saturating_sub(snapshot.ingested_at_ns) > config.retention_age_ns
            });
        }
        if remove_index.is_none() && index.retained_bytes > config.max_global_snapshot_bytes {
            remove_index = index
                .snapshots
                .iter()
                .enumerate()
                .min_by_key(|(_, snapshot)| {
                    (snapshot.ingested_at_ns, snapshot.acquisition_started_at_ns)
                })
                .map(|(position, _)| position);
        }
        if remove_index.is_none() && index.snapshots.len() > MAX_TEMPORAL_INDEX_ENTRIES {
            remove_index = index
                .snapshots
                .iter()
                .enumerate()
                .min_by_key(|(_, snapshot)| {
                    (snapshot.ingested_at_ns, snapshot.acquisition_started_at_ns)
                })
                .map(|(position, _)| position);
        }
        let Some(position) = remove_index else { break };
        let removed = index.snapshots.remove(position);
        index.retained_bytes = index.retained_bytes.saturating_sub(removed.snapshot_bytes);
        index.evicted_snapshot_count = index.evicted_snapshot_count.saturating_add(1);
        index.disabled_snapshot_tombstones = index.disabled_snapshot_tombstones.saturating_add(1);
        evicted.push(removed.snapshot_id);
    }
    index.coverage_gaps.sort_by_key(|gap| {
        (
            gap.started_at_ns,
            gap.scope_key.clone(),
            gap.evidence_ref.clone(),
        )
    });
    drain_gap_ceiling(index);
    evicted
}

/// Retain one immutable capture revision. Exact replay is idempotent; an equal
/// capture identity with different content is a conflict. Unsupported or
/// incomplete OI-5 prerequisites cause an error rather than silently treating
/// the capture as a comparable population.
pub async fn retain_temporal_observation(
    store: &GraphStore,
    observation: &StoredIgpObservation,
    config: TemporalIgpRetentionConfig,
) -> Result<String> {
    validate_stored_observation(observation)?;
    let population = IgpTemporalPopulation::from_retained_observation(
        observation,
        "ospf_neighbors",
        "ospf_lsdb",
    )
    .map_err(|e| {
        anyhow::anyhow!("retained observation is not an OI-5 comparable population: {e}")
    })?;
    let now = crate::graph::common::now_ns();
    let record_shell = TemporalIgpSnapshotRecord {
        schema_version: TEMPORAL_IGP_RETENTION_SCHEMA.into(),
        descriptor: descriptor_for(observation, &population, 0, String::new()),
        observation: observation.clone(),
        stored_at_ns: now,
    };
    let content_sha256 = sha256_json(&(&record_shell.observation, &population.evidence_revision))?;
    let mut record = record_shell;
    record.descriptor.content_sha256 = content_sha256;
    // The byte accounting field is itself serialized. Iterate the fixed point
    // so retained_bytes and the individual ceiling describe the actual stored
    // revision, not a smaller shell with a zero-valued byte field.
    let mut encoded = serde_json::to_string(&record)?;
    let mut converged = false;
    for _ in 0..32 {
        let declared_len = encoded.len();
        record.descriptor.snapshot_bytes = declared_len;
        let next = serde_json::to_string(&record)?;
        if next.len() == declared_len {
            encoded = next;
            converged = true;
            break;
        }
        encoded = next;
    }
    if !converged {
        bail!("temporal IGP snapshot byte accounting did not converge")
    }
    if encoded.len() > config.max_snapshot_bytes {
        bail!("temporal IGP snapshot exceeds individual byte ceiling")
    }
    let descriptor = record.descriptor.clone();
    let snapshot_id = descriptor.snapshot_id.clone();
    let closure_snapshot_id = snapshot_id.clone();
    let snapshot_store_id = snapshot_item_id(&snapshot_id);
    let final_encoded = encoded;
    let snapshot_name = descriptor.canonical_device_id.clone();
    store
        .compare_write_config_items(
            vec![
                TEMPORAL_IGP_INDEX_ID.to_string(),
                snapshot_store_id.clone(),
            ],
            move |existing| {
                let mut index = load_index(existing.get(TEMPORAL_IGP_INDEX_ID).and_then(|x| x.as_ref()))?;
                if index.disabled_snapshot_tombstones >= MAX_DISABLED_SNAPSHOT_TOMBSTONES {
                    bail!("temporal IGP disabled snapshot reclamation ceiling reached; new capture retention is explicitly coverage loss")
                }
                let reactivating_tombstone = if let Some(Some(prior_snapshot_item)) =
                    existing.get(&snapshot_store_id)
                {
                    if prior_snapshot_item.config_class != TEMPORAL_IGP_SNAPSHOT_CLASS {
                        bail!("temporal IGP snapshot storage-class collision")
                    }
                    if prior_snapshot_item.enabled {
                        let prior: TemporalIgpSnapshotRecord =
                            serde_json::from_str(&prior_snapshot_item.content_json)
                                .context("invalid prior temporal IGP snapshot")?;
                        if prior.descriptor.content_sha256 == descriptor.content_sha256
                            && prior.descriptor.capture_id == descriptor.capture_id
                        {
                            return Ok((Vec::new(), ()));
                        }
                        bail!("conflicting temporal IGP capture identity rejected")
                    }
                    true
                } else {
                    false
                };
                if let Some(prior) = index
                    .snapshots
                    .iter()
                    .find(|snapshot| snapshot.snapshot_id == descriptor.snapshot_id)
                {
                    if prior.content_sha256 != descriptor.content_sha256 {
                        bail!("conflicting temporal IGP capture identity rejected")
                    }
                    return Ok((Vec::new(), ()));
                }
                if index.snapshots.iter().any(|snapshot| {
                    snapshot.canonical_device_id == descriptor.canonical_device_id
                        && snapshot.identity_scope == descriptor.identity_scope
                        && snapshot.network_namespace == descriptor.network_namespace
                        && snapshot.acquisition_profile == descriptor.acquisition_profile
                        && snapshot.capture_id == descriptor.capture_id
                        && snapshot.content_sha256 != descriptor.content_sha256
                }) {
                    bail!("conflicting temporal IGP capture identity rejected")
                }
                if reactivating_tombstone {
                    index.disabled_snapshot_tombstones =
                        index.disabled_snapshot_tombstones.saturating_sub(1);
                }
                index.snapshots.push(descriptor.clone());
                index.retained_bytes = index.retained_bytes.saturating_add(descriptor.snapshot_bytes);
                index.last_updated_at_ns = now;
                let evicted_ids = enforce_bounds(&mut index, config, now);
                if evicted_ids.iter().any(|id| id == &closure_snapshot_id) {
                    bail!("temporal IGP snapshot cannot be retained within global bounds without self-eviction")
                }
                validate_index(&index)?;
                let index_json = serde_json::to_string(&index)?;
                let mut writes = vec![
                    ConfigItemRecord {
                        id: TEMPORAL_IGP_INDEX_ID.into(),
                        config_class: TEMPORAL_IGP_INDEX_CLASS.into(),
                        vendor: "frr".into(),
                        name: "global".into(),
                        version: "1".into(),
                        content_json: index_json,
                        enabled: true,
                        created_by: "oi5-temporal-retention".into(),
                    },
                    ConfigItemRecord {
                        id: snapshot_store_id.clone(),
                        config_class: TEMPORAL_IGP_SNAPSHOT_CLASS.into(),
                        vendor: "frr".into(),
                        name: snapshot_name,
                        version: "1".into(),
                        content_json: final_encoded,
                        enabled: true,
                        created_by: "oi5-temporal-retention".into(),
                    },
                ];
                for evicted_id in evicted_ids {
                    if evicted_id != closure_snapshot_id {
                        writes.push(ConfigItemRecord {
                            id: snapshot_item_id(&evicted_id),
                            config_class: TEMPORAL_IGP_SNAPSHOT_CLASS.into(),
                            vendor: "frr".into(),
                            name: "evicted".into(),
                            version: "1".into(),
                            content_json: String::new(),
                            enabled: false,
                            created_by: "oi5-temporal-retention".into(),
                        });
                    }
                }
                Ok((writes, ()))
            },
        )
        .await?;
    Ok(snapshot_id)
}

/// Record a failed or partial acquisition as explicit coverage-gap evidence.
/// Failures never rewrite or substitute an immutable snapshot.
pub async fn record_temporal_acquisition_gap(
    store: &GraphStore,
    target: &crate::config::TargetConfig,
    acquisition_profile: &str,
    started_at_ns: i64,
    gap_kind: &str,
    detail: &str,
) -> Result<()> {
    if started_at_ns <= 0 || gap_kind.trim().is_empty() || gap_kind.len() > 96 {
        bail!("temporal IGP coverage-gap metadata is malformed")
    }
    let canonical = crate::enrichment::native_routing::canonical_device_id(target);
    let detail: String = detail
        .chars()
        .filter(|c| !c.is_control() && *c != '\0')
        .take(200)
        .collect();
    let scope_key = format!(
        "{}\u{0}{}\u{0}{}\u{0}{}",
        canonical,
        crate::enrichment::native_routing::NATIVE_ROUTING_IDENTITY_SCOPE,
        crate::enrichment::native_routing::NATIVE_ROUTING_DEFAULT_NAMESPACE,
        acquisition_profile
    );
    let evidence_ref = format!(
        "igp-acquisition-gap-{}",
        hex::encode(Sha256::digest(
            format!("{scope_key}\0{started_at_ns}\0{gap_kind}\0{detail}").as_bytes()
        ))
    );
    let canonical_for_closure = canonical.clone();
    let detail_for_closure = detail.clone();
    let gap_kind = gap_kind.to_string();
    let acquisition_profile_owned = acquisition_profile.to_string();
    store
        .compare_write_config_items(vec![TEMPORAL_IGP_INDEX_ID.to_string()], move |existing| {
            let mut index =
                load_index(existing.get(TEMPORAL_IGP_INDEX_ID).and_then(|x| x.as_ref()))?;
            if index.coverage_gaps.iter().any(|gap| {
                gap.scope_key == scope_key
                    && gap.started_at_ns == started_at_ns
                    && gap.evidence_ref == evidence_ref
            }) {
                return Ok((Vec::new(), ()));
            }
            if index.coverage_gaps.iter().any(|gap| {
                gap.scope_key == scope_key
                    && gap.started_at_ns == started_at_ns
                    && (gap.gap_kind != gap_kind || gap.detail != detail_for_closure)
            }) {
                bail!("equal-position conflicting temporal IGP acquisition gap rejected")
            }
            index.coverage_gaps.push(TemporalIgpCoverageGap {
                scope_key,
                canonical_device_id: canonical_for_closure,
                acquisition_profile: acquisition_profile_owned,
                started_at_ns,
                gap_kind,
                detail: detail_for_closure,
                evidence_ref,
            });
            index.last_updated_at_ns = crate::graph::common::now_ns();
            index.coverage_gaps.sort_by_key(|gap| {
                (
                    gap.started_at_ns,
                    gap.scope_key.clone(),
                    gap.evidence_ref.clone(),
                )
            });
            drain_gap_ceiling(&mut index);
            validate_index(&index)?;
            Ok((
                vec![ConfigItemRecord {
                    id: TEMPORAL_IGP_INDEX_ID.into(),
                    config_class: TEMPORAL_IGP_INDEX_CLASS.into(),
                    vendor: "frr".into(),
                    name: "global".into(),
                    version: "1".into(),
                    content_json: serde_json::to_string(&index)?,
                    enabled: true,
                    created_by: "oi5-temporal-retention".into(),
                }],
                (),
            ))
        })
        .await?;
    Ok(())
}

/// Record explicit coverage loss when only canonical scope identity is
/// available (for example a temporal-retention write failure after the IGP
/// current-state transaction). This is deliberately conservative uncertainty
/// evidence, not proof that acquisition itself failed.
pub async fn record_temporal_acquisition_gap_for_scope(
    store: &GraphStore,
    canonical_device_id: &str,
    acquisition_profile: &str,
    started_at_ns: i64,
    gap_kind: &str,
    detail: &str,
) -> Result<()> {
    if started_at_ns <= 0 || gap_kind.trim().is_empty() || gap_kind.len() > 96 {
        bail!("temporal IGP coverage-gap metadata is malformed")
    }
    let detail: String = detail
        .chars()
        .filter(|c| !c.is_control() && *c != '\0')
        .take(200)
        .collect();
    let scope_key = format!(
        "{}\u{0}{}\u{0}{}\u{0}{}",
        canonical_device_id,
        crate::enrichment::native_routing::NATIVE_ROUTING_IDENTITY_SCOPE,
        crate::enrichment::native_routing::NATIVE_ROUTING_DEFAULT_NAMESPACE,
        acquisition_profile
    );
    let evidence_ref = format!(
        "igp-coverage-gap-{}",
        hex::encode(Sha256::digest(
            format!("{scope_key}\0{started_at_ns}\0{gap_kind}\0{detail}").as_bytes()
        ))
    );
    let canonical = canonical_device_id.to_string();
    let profile = acquisition_profile.to_string();
    let kind = gap_kind.to_string();
    store
        .compare_write_config_items(vec![TEMPORAL_IGP_INDEX_ID.to_string()], move |existing| {
            let mut index =
                load_index(existing.get(TEMPORAL_IGP_INDEX_ID).and_then(|x| x.as_ref()))?;
            if index
                .coverage_gaps
                .iter()
                .any(|gap| gap.evidence_ref == evidence_ref)
            {
                return Ok((Vec::new(), ()));
            }
            index.coverage_gaps.push(TemporalIgpCoverageGap {
                scope_key,
                canonical_device_id: canonical,
                acquisition_profile: profile,
                started_at_ns,
                gap_kind: kind,
                detail,
                evidence_ref,
            });
            index.last_updated_at_ns = crate::graph::common::now_ns();
            drain_gap_ceiling(&mut index);
            validate_index(&index)?;
            Ok((
                vec![ConfigItemRecord {
                    id: TEMPORAL_IGP_INDEX_ID.into(),
                    config_class: TEMPORAL_IGP_INDEX_CLASS.into(),
                    vendor: "frr".into(),
                    name: "global".into(),
                    version: "1".into(),
                    content_json: serde_json::to_string(&index)?,
                    enabled: true,
                    created_by: "oi5-temporal-retention".into(),
                }],
                (),
            ))
        })
        .await
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TemporalRetentionMaintenanceStats {
    pub newly_expired_snapshots: usize,
    pub reclaimed_snapshot_records: usize,
}

async fn account_snapshot_tombstone_reclaimed(store: &GraphStore) -> Result<()> {
    store
        .compare_write_config_items(vec![TEMPORAL_IGP_INDEX_ID.to_string()], |existing| {
            let mut index =
                load_index(existing.get(TEMPORAL_IGP_INDEX_ID).and_then(|x| x.as_ref()))?;
            index.disabled_snapshot_tombstones =
                index.disabled_snapshot_tombstones.saturating_sub(1);
            index.last_updated_at_ns = crate::graph::common::now_ns();
            validate_index(&index)?;
            Ok((
                vec![ConfigItemRecord {
                    id: TEMPORAL_IGP_INDEX_ID.into(),
                    config_class: TEMPORAL_IGP_INDEX_CLASS.into(),
                    vendor: "frr".into(),
                    name: "global".into(),
                    version: "1".into(),
                    content_json: serde_json::to_string(&index)?,
                    enabled: true,
                    created_by: "oi5-temporal-retention".into(),
                }],
                (),
            ))
        })
        .await
}

/// Periodic retention maintenance independent of new capture arrivals. The
/// index remains the durable eviction/coverage accounting surface; disabled
/// snapshot payload rows are reclaimed opportunistically in bounded batches.
/// Physical Ladybug file compaction is a database-engine concern and is not
/// claimed here.
pub async fn maintain_temporal_retention(
    store: &GraphStore,
    config: TemporalIgpRetentionConfig,
) -> Result<TemporalRetentionMaintenanceStats> {
    let now = crate::graph::common::now_ns();
    let mut stats = TemporalRetentionMaintenanceStats::default();
    let pre_index = read_retention_index(store).await?;
    let mut write_ids = vec![TEMPORAL_IGP_INDEX_ID.to_string()];
    write_ids.extend(
        pre_index
            .snapshots
            .iter()
            .map(|snapshot| snapshot_item_id(&snapshot.snapshot_id)),
    );
    let evicted_ids = store
        .compare_write_config_items(write_ids, move |existing| {
            let mut index =
                load_index(existing.get(TEMPORAL_IGP_INDEX_ID).and_then(|x| x.as_ref()))?;
            let before: std::collections::BTreeSet<String> = index
                .snapshots
                .iter()
                .map(|snapshot| snapshot.snapshot_id.clone())
                .collect();
            let mut evicted = enforce_bounds(&mut index, config, now);
            evicted.retain(|id| before.contains(id));
            if evicted.is_empty() {
                return Ok((Vec::new(), Vec::new()));
            }
            index.last_updated_at_ns = now;
            validate_index(&index)?;
            let mut writes = vec![ConfigItemRecord {
                id: TEMPORAL_IGP_INDEX_ID.into(),
                config_class: TEMPORAL_IGP_INDEX_CLASS.into(),
                vendor: "frr".into(),
                name: "global".into(),
                version: "1".into(),
                content_json: serde_json::to_string(&index)?,
                enabled: true,
                created_by: "oi5-temporal-retention".into(),
            }];
            // Payload rows are first atomically disabled with the index update;
            // reclamation below removes a bounded number of those tombstones in
            // later exact-class transactions.
            for evicted_id in &evicted {
                writes.push(ConfigItemRecord {
                    id: snapshot_item_id(evicted_id),
                    config_class: TEMPORAL_IGP_SNAPSHOT_CLASS.into(),
                    vendor: "frr".into(),
                    name: "evicted".into(),
                    version: "1".into(),
                    content_json: String::new(),
                    enabled: false,
                    created_by: "oi5-temporal-retention".into(),
                });
            }
            Ok((writes, evicted))
        })
        .await?;
    stats.newly_expired_snapshots = evicted_ids.len();
    let disabled = store
        .list_disabled_config_items_bounded(TEMPORAL_IGP_SNAPSHOT_CLASS, 64)
        .await?;
    for item in disabled {
        let snapshot_id = item
            .id
            .strip_prefix("oi5-temporal-igp-snapshot-")
            .unwrap_or(item.id.as_str())
            .to_string();
        if store
            .delete_config_item_if_contract(ConfigItemDeleteContract {
                id: item.id.clone(),
                config_class: TEMPORAL_IGP_SNAPSHOT_CLASS.into(),
                expected_version: item.version.clone(),
                expected_content_json: item.content_json.clone(),
                require_disabled: true,
                active_reference: Some((
                    TEMPORAL_IGP_INDEX_ID.into(),
                    TEMPORAL_IGP_INDEX_CLASS.into(),
                    format!("\"{}\"", snapshot_id),
                )),
            })
            .await?
        {
            // Delete first, then conservatively decrement the serialized
            // tombstone account. A crash between the two overcounts tombstones
            // and can only fail closed by throttling future retention admission.
            account_snapshot_tombstone_reclaimed(store).await?;
            stats.reclaimed_snapshot_records = stats.reclaimed_snapshot_records.saturating_add(1);
        }
    }
    Ok(stats)
}

pub async fn read_retention_index(store: &GraphStore) -> Result<TemporalIgpRetentionIndex> {
    let item = store.get_config_item(TEMPORAL_IGP_INDEX_ID).await?;
    load_index(item.as_ref())
}

pub async fn read_temporal_snapshot(
    store: &GraphStore,
    snapshot_id: &str,
) -> Result<Option<TemporalIgpSnapshotRecord>> {
    let item = store
        .get_config_item(&snapshot_item_id(snapshot_id))
        .await?
        .filter(|item| item.enabled);
    let Some(item) = item else { return Ok(None) };
    if item.config_class != TEMPORAL_IGP_SNAPSHOT_CLASS {
        bail!("temporal IGP snapshot storage-class collision")
    }
    let record: TemporalIgpSnapshotRecord = serde_json::from_str(&item.content_json)?;
    if record.schema_version != TEMPORAL_IGP_RETENTION_SCHEMA {
        bail!("temporal IGP snapshot schema mismatch")
    }
    let population = IgpTemporalPopulation::from_retained_observation(
        &record.observation,
        "ospf_neighbors",
        "ospf_lsdb",
    )
    .map_err(|e| {
        anyhow::anyhow!("stored temporal snapshot is not a valid comparable population: {e}")
    })?;
    validate_stored_observation(&record.observation)?;
    let expected_content = sha256_json(&(&record.observation, &population.evidence_revision))?;
    let descriptor = &record.descriptor;
    let expected_snapshot_id = format!(
        "snap-{}",
        hex::encode(Sha256::digest(
            format!(
                "{}\u{0}{}\u{0}{}",
                record.observation.identity.canonical_device_id,
                record.observation.identity.capture_id,
                population.evidence_revision
            )
            .as_bytes()
        ))
    );
    if descriptor.snapshot_id != snapshot_id
        || descriptor.snapshot_id != expected_snapshot_id
        || descriptor.capture_id != record.observation.identity.capture_id
        || descriptor.batch_identity != record.observation.batch_identity
        || descriptor.canonical_device_id != record.observation.identity.canonical_device_id
        || descriptor.identity_scope != record.observation.identity.identity_scope
        || descriptor.network_namespace != record.observation.identity.network_namespace
        || descriptor.acquisition_profile != record.observation.identity.acquisition_profile
        || descriptor.acquisition_started_at_ns != population.acquisition_started_at_ns
        || descriptor.acquisition_completed_at_ns != population.acquisition_completed_at_ns
        || descriptor.ingested_at_ns != record.observation.ingested_at_ns
        || descriptor.evidence_revision != population.evidence_revision
        || descriptor.content_sha256 != expected_content
        || descriptor.snapshot_bytes != item.content_json.len()
    {
        bail!("temporal IGP snapshot descriptor/content integrity mismatch")
    }
    // The index association is part of the durable contract. A live payload not
    // described byte-for-byte by the enabled index cannot be selected as history.
    let index = read_retention_index(store).await?;
    if !index.snapshots.iter().any(|entry| entry == descriptor) {
        bail!("temporal IGP snapshot is not exactly associated with the retention index")
    }
    Ok(Some(record))
}

/// Deterministically select the newest complete-enough baseline before the
/// episode receipt boundary and the earliest distinct capture after it. A gap
/// or eviction returns no substitute; callers must preserve incomplete state.
pub fn select_before_after<'a>(
    index: &'a TemporalIgpRetentionIndex,
    canonical_device_id: &str,
    acquisition_profile: &str,
    episode_receipt_start_ns: i64,
) -> (
    Option<&'a TemporalIgpSnapshotDescriptor>,
    Option<&'a TemporalIgpSnapshotDescriptor>,
) {
    // Candidate selection must skip nearer evidence that cannot support the
    // comparison at all. Otherwise one partial, evicted, wrong-scope or
    // synthetic/replay capture permanently hides an older/newer usable capture.
    // Authority pairing is enforced below so live evidence is never silently
    // compared with a synthetic control or a different authority generation.
    let mut candidates: Vec<_> = index
        .snapshots
        .iter()
        .filter(|snapshot| {
            snapshot.canonical_device_id == canonical_device_id
                && snapshot.acquisition_profile == acquisition_profile
                && snapshot.identity_scope
                    == crate::enrichment::native_routing::NATIVE_ROUTING_IDENTITY_SCOPE
                && snapshot.network_namespace
                    == crate::enrichment::native_routing::NATIVE_ROUTING_DEFAULT_NAMESPACE
                && snapshot.eviction_state == "retained"
                && snapshot.adjacency_coverage == ScopedPopulationCoverage::Complete
                && snapshot.lsdb_coverage == ScopedPopulationCoverage::Complete
                && snapshot.declared_scope == AcquisitionScopeContract::CompleteScopedTable
                && matches!(
                    snapshot.acquisition_authority.as_str(),
                    "admitted_live_acquisition"
                        | "qualified_historical_replay_no_live_authority"
                        | "synthetic_control_no_operational_authority"
                )
        })
        .collect();
    candidates.sort_by_key(|snapshot| {
        (
            snapshot.acquisition_started_at_ns,
            snapshot.capture_id.clone(),
        )
    });
    let before = candidates
        .iter()
        .filter(|snapshot| snapshot.acquisition_completed_at_ns <= episode_receipt_start_ns)
        .max_by_key(|snapshot| {
            (
                snapshot.acquisition_completed_at_ns,
                snapshot.capture_id.clone(),
            )
        })
        .copied();
    let after = candidates
        .iter()
        .filter(|snapshot| {
            snapshot.acquisition_started_at_ns >= episode_receipt_start_ns
                && Some(snapshot.capture_id.as_str()) != before.map(|b| b.capture_id.as_str())
                && Some(snapshot.batch_identity.as_str())
                    != before.map(|b| b.batch_identity.as_str())
                && before.is_none_or(|b| {
                    b.acquisition_authority == snapshot.acquisition_authority
                        && b.synthetic_control == snapshot.synthetic_control
                })
        })
        .min_by_key(|snapshot| {
            (
                snapshot.acquisition_started_at_ns,
                snapshot.capture_id.clone(),
            )
        })
        .copied();
    (before, after)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(
        id: &str,
        device: &str,
        start: i64,
        end: i64,
        bytes: usize,
    ) -> TemporalIgpSnapshotDescriptor {
        TemporalIgpSnapshotDescriptor {
            snapshot_id: id.into(),
            capture_id: format!("capture-{id}"),
            batch_identity: format!("batch-{id}"),
            canonical_device_id: device.into(),
            identity_scope: "inventory".into(),
            network_namespace: "default".into(),
            acquisition_profile: "profile".into(),
            acquisition_started_at_ns: start,
            acquisition_completed_at_ns: end,
            ingested_at_ns: end,
            evidence_revision: format!("rev-{id}"),
            content_sha256: "0".repeat(64),
            snapshot_bytes: bytes,
            acquisition_authority: "admitted_live_acquisition".into(),
            synthetic_control: false,
            adjacency_coverage: ScopedPopulationCoverage::Complete,
            lsdb_coverage: ScopedPopulationCoverage::Complete,
            declared_scope: AcquisitionScopeContract::CompleteScopedTable,
            eviction_state: "retained".into(),
        }
    }

    #[test]
    fn before_after_selection_is_deterministic_and_does_not_borrow_current_evidence() {
        let mut index = TemporalIgpRetentionIndex::default();
        index.snapshots.push(descriptor("old", "dev", 10, 20, 1));
        index
            .snapshots
            .push(descriptor("baseline", "dev", 30, 40, 1));
        index.snapshots.push(descriptor("after", "dev", 60, 70, 1));
        index
            .snapshots
            .push(descriptor("other-device", "other", 30, 40, 1));
        let (before, after) = select_before_after(&index, "dev", "profile", 50);
        assert_eq!(before.unwrap().snapshot_id, "baseline");
        assert_eq!(after.unwrap().snapshot_id, "after");
        let (before, after) = select_before_after(&index, "dev", "profile", 35);
        assert_eq!(before.unwrap().snapshot_id, "old");
        assert!(after.is_none() || after.unwrap().acquisition_started_at_ns >= 35);
    }

    #[test]
    fn global_byte_and_age_bounds_evict_oldest_without_borrowing_current_evidence() {
        let byte_config = TemporalIgpRetentionConfig {
            retention_age_ns: i64::MAX,
            max_snapshots_per_scope: 10,
            max_global_snapshot_bytes: 3,
            max_snapshot_bytes: usize::MAX,
            max_concurrent_analysis: 1,
        };
        let mut index = TemporalIgpRetentionIndex::default();
        for (id, start, bytes) in [("old", 10, 2usize), ("newer", 20, 2usize)] {
            index
                .snapshots
                .push(descriptor(id, "dev", start, start + 1, bytes));
            index.retained_bytes += bytes;
        }
        let evicted = enforce_bounds(&mut index, byte_config, 100);
        assert_eq!(evicted, vec!["old"]);
        assert_eq!(index.retained_bytes, 2);
        assert_eq!(index.snapshots[0].snapshot_id, "newer");

        let age_config = TemporalIgpRetentionConfig {
            retention_age_ns: 50,
            max_global_snapshot_bytes: usize::MAX,
            ..byte_config
        };
        let mut aged = TemporalIgpRetentionIndex::default();
        for (id, start, bytes) in [("old", 10, 2usize), ("newer", 20, 2usize)] {
            aged.snapshots
                .push(descriptor(id, "dev", start, start + 1, bytes));
            aged.retained_bytes += bytes;
        }
        assert_eq!(
            enforce_bounds(&mut aged, age_config, 100),
            vec!["old", "newer"]
        );
        assert!(aged.snapshots.is_empty());
    }

    #[test]
    fn out_of_order_insert_order_and_count_eviction_are_deterministic() {
        let config = TemporalIgpRetentionConfig {
            retention_age_ns: i64::MAX,
            max_snapshots_per_scope: 2,
            max_global_snapshot_bytes: usize::MAX,
            max_snapshot_bytes: usize::MAX,
            max_concurrent_analysis: 1,
        };
        let mut index = TemporalIgpRetentionIndex::default();
        for (id, start) in [("late", 30), ("early", 10), ("middle", 20)] {
            index
                .snapshots
                .push(descriptor(id, "dev", start, start + 1, 1));
            index.retained_bytes += 1;
        }
        let evicted = enforce_bounds(&mut index, config, 100);
        assert_eq!(evicted, vec!["early"]);
        let ids: Vec<_> = index
            .snapshots
            .iter()
            .map(|s| s.snapshot_id.as_str())
            .collect();
        assert_eq!(ids, vec!["middle", "late"]);
        assert_eq!(index.evicted_snapshot_count, 1);
    }

    #[test]
    fn unusable_nearest_capture_does_not_obscure_eligible_before_after_candidate() {
        let mut index = TemporalIgpRetentionIndex::default();
        index
            .snapshots
            .push(descriptor("eligible-before", "dev", 10, 20, 1));
        let mut partial_before = descriptor("partial-nearest-before", "dev", 30, 40, 1);
        partial_before.lsdb_coverage = ScopedPopulationCoverage::Partial;
        index.snapshots.push(partial_before);
        let mut partial_after = descriptor("partial-nearest-after", "dev", 50, 55, 1);
        partial_after.adjacency_coverage = ScopedPopulationCoverage::Partial;
        index.snapshots.push(partial_after);
        index
            .snapshots
            .push(descriptor("eligible-after", "dev", 60, 70, 1));
        let (before, after) = select_before_after(&index, "dev", "profile", 45);
        assert_eq!(before.unwrap().snapshot_id, "eligible-before");
        assert_eq!(after.unwrap().snapshot_id, "eligible-after");

        let mut synthetic_after = descriptor("synthetic-after", "dev", 60, 70, 1);
        synthetic_after.acquisition_authority = "synthetic_control_no_operational_authority".into();
        synthetic_after.synthetic_control = true;
        index.snapshots.clear();
        index
            .snapshots
            .push(descriptor("live-before", "dev", 10, 20, 1));
        index.snapshots.push(synthetic_after);
        index
            .snapshots
            .push(descriptor("live-after", "dev", 80, 90, 1));
        let (_, after) = select_before_after(&index, "dev", "profile", 45);
        assert_eq!(after.unwrap().snapshot_id, "live-after");
    }

    #[test]
    fn evicted_coverage_gaps_leave_scope_qualified_uncertainty_accounting() {
        let mut index = TemporalIgpRetentionIndex::default();
        for i in 0..(MAX_TEMPORAL_GAP_ENTRIES + 3) {
            index.coverage_gaps.push(TemporalIgpCoverageGap {
                scope_key: "dev-scope".into(),
                canonical_device_id: "dev".into(),
                acquisition_profile: "profile".into(),
                started_at_ns: i as i64 + 10,
                gap_kind: "test_gap".into(),
                detail: String::new(),
                evidence_ref: format!("gap-{i}"),
            });
        }
        drain_gap_ceiling(&mut index);
        assert_eq!(index.coverage_gaps.len(), MAX_TEMPORAL_GAP_ENTRIES);
        let summary = index
            .coverage_gap_evictions
            .iter()
            .find(|summary| summary.scope_key == "dev-scope")
            .expect("eviction summary");
        assert_eq!(summary.evicted_count, 3);
        assert_eq!(summary.oldest_evicted_started_at_ns, 10);
        assert_eq!(summary.newest_evicted_started_at_ns, 12);
        assert!(validate_index(&index).is_ok());
    }

    #[test]
    fn coverage_summary_exhaustion_preserves_global_uncertainty_accounting() {
        let mut index = TemporalIgpRetentionIndex::default();
        // Overflow the distinct-scope summary capacity itself. Detailed scope
        // accounting cannot all remain, but the global interval must preserve
        // the fact that historical coverage accounting is incomplete.
        for scope in 0..(MAX_TEMPORAL_GAP_EVICTION_SUMMARIES + 5) {
            let scope_key = format!("scope-{scope}");
            account_evicted_gaps(
                &mut index,
                vec![TemporalIgpCoverageGap {
                    scope_key,
                    canonical_device_id: format!("dev-{scope}"),
                    acquisition_profile: "profile".into(),
                    started_at_ns: 100 + scope as i64,
                    gap_kind: "test_gap".into(),
                    detail: String::new(),
                    evidence_ref: format!("gap-{scope}"),
                }],
            );
        }
        assert_eq!(
            index.coverage_gap_evictions.len(),
            MAX_TEMPORAL_GAP_EVICTION_SUMMARIES
        );
        let global = index
            .coverage_gap_evictions
            .iter()
            .find(|summary| summary.scope_key == GLOBAL_GAP_EVICTION_SCOPE_KEY)
            .expect("global fallback summary");
        assert!(global.evicted_count >= 5);
        assert!(global.oldest_evicted_started_at_ns > 0);
        assert!(global.newest_evicted_started_at_ns >= global.oldest_evicted_started_at_ns);
        assert!(validate_index(&index).is_ok());
    }

    #[tokio::test]
    async fn conditional_reclamation_survives_reactivation_and_index_reference_race() {
        let path = format!("/tmp/oi5-conditional-reclaim-{}.db", uuid::Uuid::new_v4());
        let store = crate::graph::GraphStore::open(&path, 256 * 1024 * 1024).unwrap();
        let snapshot_id = "snap-race";
        let item_id = snapshot_item_id(snapshot_id);
        let mut index = TemporalIgpRetentionIndex::default();
        index
            .snapshots
            .push(descriptor(snapshot_id, "dev", 10, 20, 1));
        index.retained_bytes = 1;
        store
            .upsert_config_item(ConfigItemRecord {
                id: TEMPORAL_IGP_INDEX_ID.into(),
                config_class: TEMPORAL_IGP_INDEX_CLASS.into(),
                vendor: "frr".into(),
                name: "global".into(),
                version: "1".into(),
                content_json: serde_json::to_string(&index).unwrap(),
                enabled: true,
                created_by: "test".into(),
            })
            .await
            .unwrap();
        let disabled_content = String::new();
        store
            .upsert_config_item(ConfigItemRecord {
                id: item_id.clone(),
                config_class: TEMPORAL_IGP_SNAPSHOT_CLASS.into(),
                vendor: "frr".into(),
                name: "evicted".into(),
                version: "1".into(),
                content_json: disabled_content.clone(),
                enabled: false,
                created_by: "test".into(),
            })
            .await
            .unwrap();

        // Enumeration sees a disabled tombstone. Before deletion, replay /
        // retention reactivates the same record with live payload content.
        let enumerated = store
            .list_disabled_config_items_bounded(TEMPORAL_IGP_SNAPSHOT_CLASS, 8)
            .await
            .unwrap()
            .pop()
            .expect("disabled candidate");
        store
            .upsert_config_item(ConfigItemRecord {
                id: item_id.clone(),
                config_class: TEMPORAL_IGP_SNAPSHOT_CLASS.into(),
                vendor: "frr".into(),
                name: "dev".into(),
                version: "1".into(),
                content_json: r#"{"live":true}"#.into(),
                enabled: true,
                created_by: "test".into(),
            })
            .await
            .unwrap();
        let deleted = store
            .delete_config_item_if_contract(crate::graph::ConfigItemDeleteContract {
                id: enumerated.id.clone(),
                config_class: TEMPORAL_IGP_SNAPSHOT_CLASS.into(),
                expected_version: enumerated.version.clone(),
                expected_content_json: enumerated.content_json.clone(),
                require_disabled: true,
                active_reference: Some((
                    TEMPORAL_IGP_INDEX_ID.into(),
                    TEMPORAL_IGP_INDEX_CLASS.into(),
                    format!("\"{}\"", snapshot_id),
                )),
            })
            .await
            .unwrap();
        assert!(
            !deleted,
            "reactivated/indexed payload must not be reclaimed"
        );
        let surviving = store.get_config_item(&item_id).await.unwrap().unwrap();
        assert!(surviving.enabled);
        assert_eq!(surviving.content_json, r#"{"live":true}"#);
        let surviving_index = read_retention_index(&store).await.unwrap();
        assert!(
            surviving_index
                .snapshots
                .iter()
                .any(|snapshot| snapshot.snapshot_id == snapshot_id)
        );

        // A stale disabled tombstone that is genuinely unreferenced may still be
        // reclaimed using its exact enumerated revision/content contract.
        store
            .upsert_config_item(ConfigItemRecord {
                id: item_id.clone(),
                config_class: TEMPORAL_IGP_SNAPSHOT_CLASS.into(),
                vendor: "frr".into(),
                name: "evicted".into(),
                version: "1".into(),
                content_json: disabled_content.clone(),
                enabled: false,
                created_by: "test".into(),
            })
            .await
            .unwrap();
        let mut unreferenced = TemporalIgpRetentionIndex::default();
        unreferenced.retained_bytes = 0;
        store
            .upsert_config_item(ConfigItemRecord {
                id: TEMPORAL_IGP_INDEX_ID.into(),
                config_class: TEMPORAL_IGP_INDEX_CLASS.into(),
                vendor: "frr".into(),
                name: "global".into(),
                version: "1".into(),
                content_json: serde_json::to_string(&unreferenced).unwrap(),
                enabled: true,
                created_by: "test".into(),
            })
            .await
            .unwrap();
        let enumerated = store
            .list_disabled_config_items_bounded(TEMPORAL_IGP_SNAPSHOT_CLASS, 8)
            .await
            .unwrap()
            .pop()
            .expect("disabled candidate");
        let deleted = store
            .delete_config_item_if_contract(crate::graph::ConfigItemDeleteContract {
                id: enumerated.id.clone(),
                config_class: TEMPORAL_IGP_SNAPSHOT_CLASS.into(),
                expected_version: enumerated.version.clone(),
                expected_content_json: enumerated.content_json.clone(),
                require_disabled: true,
                active_reference: Some((
                    TEMPORAL_IGP_INDEX_ID.into(),
                    TEMPORAL_IGP_INDEX_CLASS.into(),
                    format!("\"{}\"", snapshot_id),
                )),
            })
            .await
            .unwrap();
        assert!(deleted);
        assert!(store.get_config_item(&item_id).await.unwrap().is_none());
        let _ = std::fs::remove_file(path);
    }
}
