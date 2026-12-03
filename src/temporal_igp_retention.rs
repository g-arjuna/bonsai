//! Bounded durable temporal IGP evidence retention for OI-5.
//!
//! The current-state IGP ConfigItem intentionally remains a latest/last-good
//! projection. This module stores immutable, content-addressed capture
//! revisions separately and maintains one bounded global index. It never
//! reconstructs history from mutable current state and never gives replayed
//! evidence newer authority.

use crate::enrichment::igp::{StoredIgpObservation, validate_stored_observation};
use crate::graph::{ConfigItemRecord, GraphStore};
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

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TemporalIgpRetentionConfig {
    pub retention_age_ns: i64,
    pub max_snapshots_per_scope: usize,
    pub max_global_snapshot_bytes: usize,
    pub max_snapshot_bytes: usize,
    pub max_concurrent_analysis: usize,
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
pub struct TemporalIgpRetentionIndex {
    pub schema_version: String,
    pub snapshots: Vec<TemporalIgpSnapshotDescriptor>,
    pub coverage_gaps: Vec<TemporalIgpCoverageGap>,
    pub retained_bytes: usize,
    pub evicted_snapshot_count: usize,
    pub last_updated_at_ns: i64,
}

impl Default for TemporalIgpRetentionIndex {
    fn default() -> Self {
        Self {
            schema_version: TEMPORAL_IGP_RETENTION_SCHEMA.into(),
            snapshots: Vec::new(),
            coverage_gaps: Vec::new(),
            retained_bytes: 0,
            evicted_snapshot_count: 0,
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
    for snapshot in &index.snapshots {
        if !ids.insert(snapshot.snapshot_id.clone()) {
            bail!("duplicate temporal IGP snapshot descriptor")
        }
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
        evicted.push(removed.snapshot_id);
    }
    index.coverage_gaps.sort_by_key(|gap| {
        (
            gap.started_at_ns,
            gap.scope_key.clone(),
            gap.evidence_ref.clone(),
        )
    });
    if index.coverage_gaps.len() > MAX_TEMPORAL_GAP_ENTRIES {
        let excess = index.coverage_gaps.len() - MAX_TEMPORAL_GAP_ENTRIES;
        index.coverage_gaps.drain(0..excess);
    }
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
                if let Some(Some(prior_snapshot_item)) = existing.get(&snapshot_store_id) {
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
                }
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
            if index.coverage_gaps.len() > MAX_TEMPORAL_GAP_ENTRIES {
                let excess = index.coverage_gaps.len() - MAX_TEMPORAL_GAP_ENTRIES;
                index.coverage_gaps.drain(0..excess);
            }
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
    let mut candidates: Vec<_> = index
        .snapshots
        .iter()
        .filter(|snapshot| {
            snapshot.canonical_device_id == canonical_device_id
                && snapshot.acquisition_profile == acquisition_profile
                && snapshot.eviction_state == "retained"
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
}
