use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use lru::LruCache;
use prost::Message;
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tonic::Request;
use tonic::codec::CompressionEncoding;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use tracing::{info, warn};

use crate::api::pb::{
    AssignmentUpdate, CollectorIdentity, CollectorStats, DeviceAssignment, InterfaceSummary,
    PollYangDiscoveryJobsRequest, TelemetryIngestUpdate as ProtoTelemetryIngestUpdate,
    bonsai_graph_client::BonsaiGraphClient,
};
use crate::config::{
    BackpressureConfig, CollectorConfig, CollectorFilterConfig, CollectorQueueConfig,
    RuntimeConfig, RuntimeTlsConfig,
};
use crate::counter_summarizer::CounterSummarizer;
use crate::event_bus::InProcessBus;
use crate::subscription_sessions::SessionLifecycleEvent;
use crate::subscription_status::SubscriptionPlan;
use crate::telemetry::{TelemetryEvent, TelemetryUpdate};

// ── Sharded LRU cache (C-6/C-7) ──────────────────────────────────────────────

const CACHE_SHARDS: usize = 16;

/// 16-shard LRU cache that spreads Mutex contention across shards by key hash.
/// Each shard holds an independent LruCache with a per-shard capacity.
struct ShardedLruCache<V> {
    shards: Vec<Mutex<LruCache<String, V>>>,
}

impl<V> ShardedLruCache<V> {
    fn new(per_shard_cap: usize) -> Self {
        let cap = NonZeroUsize::new(per_shard_cap.max(64)).unwrap();
        let shards = (0..CACHE_SHARDS)
            .map(|_| Mutex::new(LruCache::new(cap)))
            .collect();
        Self { shards }
    }

    fn shard_idx(&self, key: &str) -> usize {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        key.hash(&mut h);
        (h.finish() as usize) % CACHE_SHARDS
    }

    /// Shrink each shard's capacity to `pct` percent of its current capacity,
    /// evicting the LRU entries. Called by the resource governor under memory pressure.
    fn shrink_to_pct(&self, pct: usize) {
        let pct = pct.clamp(10, 90);
        for shard in &self.shards {
            let mut cache = shard.lock().unwrap();
            let new_cap = ((cache.cap().get() * pct) / 100).max(64);
            cache.resize(NonZeroUsize::new(new_cap).unwrap());
        }
    }

    /// Atomic check-then-update within a single shard lock.
    /// Returns `true` if `skip_if(existing)` held — caller should drop the update.
    /// Returns `false` and inserts `new_value` if the predicate did not hold or the key was absent.
    fn check_debounce(&self, key: &str, new_value: V, skip_if: impl Fn(&V) -> bool) -> bool {
        let idx = self.shard_idx(key);
        let mut cache = self.shards[idx].lock().unwrap();
        if let Some(existing) = cache.peek(key)
            && skip_if(existing)
        {
            return true;
        }
        cache.put(key.to_string(), new_value);
        false
    }
}

/// Compute a per-shard LRU capacity from a byte budget.
/// `entry_bytes` is the estimated memory cost of one entry including key String heap + value + node overhead.
fn shard_cap_from_budget(total_budget_bytes: usize, entry_bytes: usize) -> usize {
    let total_entries = total_budget_bytes / entry_bytes.max(1);
    (total_entries / CACHE_SHARDS).max(64)
}

// ── TelemetryDebouncer ────────────────────────────────────────────────────────

pub struct TelemetryDebouncer {
    last_counter_write: ShardedLruCache<Instant>,
    debounce_window: Duration,
    queue_depth: Arc<AtomicUsize>,
    queue_capacity: usize,
    backpressure: BackpressureConfig,
    last_oper_status_write: ShardedLruCache<Instant>,
    last_state_write: ShardedLruCache<(Instant, String)>,
    state_debounce_window: Duration,
}

impl TelemetryDebouncer {
    pub fn new(
        debounce_secs: u64,
        queue_depth: Arc<AtomicUsize>,
        backpressure: BackpressureConfig,
        queue_capacity: usize,
        debounce_memory_bytes: usize,
    ) -> Self {
        let state_debounce_secs = (debounce_secs / 2).clamp(10, 30);

        // Divide the RAM budget equally across three caches; estimate bytes per entry:
        //   counter/oper_status: String key ~48b + Instant 16b + LRU node ~64b = ~128b
        //   state: String key ~48b + (Instant 16b + String value ~48b) + LRU node ~64b = ~256b
        let budget_per_cache = debounce_memory_bytes / 3;
        let counter_shard_cap = shard_cap_from_budget(budget_per_cache, 128);
        let oper_shard_cap = shard_cap_from_budget(budget_per_cache, 128);
        let state_shard_cap = shard_cap_from_budget(budget_per_cache, 256);

        tracing::debug!(
            counter_total = counter_shard_cap * CACHE_SHARDS,
            oper_status_total = oper_shard_cap * CACHE_SHARDS,
            state_total = state_shard_cap * CACHE_SHARDS,
            shards = CACHE_SHARDS,
            budget_mb = debounce_memory_bytes / 1024 / 1024,
            "ingest debounce cache sizing"
        );

        Self {
            last_counter_write: ShardedLruCache::new(counter_shard_cap),
            debounce_window: Duration::from_secs(debounce_secs),
            queue_depth,
            queue_capacity,
            backpressure,
            last_oper_status_write: ShardedLruCache::new(oper_shard_cap),
            last_state_write: ShardedLruCache::new(state_shard_cap),
            state_debounce_window: Duration::from_secs(state_debounce_secs),
        }
    }

    /// Shrink all three debounce caches to `pct` percent of current capacity,
    /// evicting LRU entries. Called by the resource governor under soft/hard memory pressure.
    /// Soft pressure: shrink to 50%. Hard pressure: shrink to 25%.
    pub fn shrink_debounce_caches(&self, pct: usize) {
        self.last_counter_write.shrink_to_pct(pct);
        self.last_oper_status_write.shrink_to_pct(pct);
        self.last_state_write.shrink_to_pct(pct);
        tracing::info!(pct, "ingest: debounce caches shrunk under memory pressure");
        metrics::counter!(
            "bonsai_governance_action_total",
            "action" => "debounce_cache_shrink",
            "reason" => "memory_pressure",
        )
        .increment(1);
    }

    pub fn should_drop(&self, update: &TelemetryUpdate) -> bool {
        // T1-1: Structural pre-validation — drop updates with empty target or path.
        if update.target.is_empty() || update.path.is_empty() {
            metrics::counter!(
                "bonsai_ingest_validation_drops_total",
                "reason" => "empty_target_or_path"
            )
            .increment(1);
            return true;
        }

        let depth = self.queue_depth.load(Ordering::Relaxed);
        let fill_pct = if self.queue_capacity > 0 {
            (depth as u64 * 100) / (self.queue_capacity as u64)
        } else {
            0
        };

        let classified = update.classify();

        // M5.2B review B8: gNMI observations carrying subscription
        // session provenance are coverage evidence — debounce keys bind
        // only (target, path[, if_name]), not the session, so an
        // unchanged ON_CHANGE value across a reconnect would be dropped
        // and the new session could never establish coverage. These
        // updates bypass debounce entirely and reach the verifier (and
        // graph writer) raw; overload is still bounded downstream by
        // the event-bus router, whose rejection aborts the ingest
        // stream explicitly rather than silently dropping evidence.
        if update.source_protocol == "gnmi" && !update.session_id.is_empty() {
            return false;
        }

        // Value-aware debounce: drop non-counter updates whose value hasn't changed within the window.
        // State changes (different value) always pass through immediately.
        match &classified {
            TelemetryEvent::InterfaceStats { .. } | TelemetryEvent::Ignored => {}
            _ => {
                let key = format!("{}/{}", update.target, update.path);
                let value_str = update.value.to_string();
                let now = Instant::now();
                let window = self.state_debounce_window;
                let dropped = self.last_state_write.check_debounce(
                    &key,
                    (now, value_str.clone()),
                    |(last_time, last_value)| {
                        *last_value == value_str && now.duration_since(*last_time) < window
                    },
                );
                if dropped {
                    metrics::counter!(
                        "bonsai_ingest_debounce_drops_total",
                        "reason" => "topology_unchanged"
                    )
                    .increment(1);
                    return true;
                }
            }
        }

        match &classified {
            TelemetryEvent::InterfaceStats { if_name } => {
                if fill_pct >= self.backpressure.level_1_pct {
                    metrics::counter!("bonsai_ingest_backpressure_drops_total", "reason" => "level_1_counter").increment(1);
                    return true;
                }

                if !self.debounce_window.is_zero() {
                    let key = format!("{}:{}", update.target, if_name);
                    let now = Instant::now();
                    let window = self.debounce_window;
                    if self
                        .last_counter_write
                        .check_debounce(&key, now, |t| now.duration_since(*t) < window)
                    {
                        return true;
                    }
                }
            }
            TelemetryEvent::InterfaceOperStatus { if_name, .. }
                if fill_pct >= self.backpressure.level_2_pct =>
            {
                let key = format!("{}:{}", update.target, if_name);
                let now = Instant::now();
                if self.last_oper_status_write.check_debounce(&key, now, |t| {
                    now.duration_since(*t) < Duration::from_secs(6)
                }) {
                    metrics::counter!("bonsai_ingest_backpressure_drops_total", "reason" => "level_2_oper_status").increment(1);
                    return true;
                }
            }
            _ => {}
        }

        false
    }
}

const FORWARDER_RECONNECT_DELAY: Duration = Duration::from_secs(5);
const COMPRESSION_STATS_INTERVAL: u64 = 1_000;
const QUEUE_DATA_FILE: &str = "queue.dat";
const QUEUE_ACK_FILE: &str = "queue.ack";
const QUEUE_RECORD_HEADER_BYTES: u64 = 20;
const QUEUE_RECORD_HEADER_BYTES_LEGACY: u64 = 12;
const QUEUE_RECORD_V2_FLAG: u32 = 0x8000_0000;

pub fn telemetry_to_ingest_update(
    collector_id: &str,
    update: &TelemetryUpdate,
) -> Result<ProtoTelemetryIngestUpdate> {
    Ok(ProtoTelemetryIngestUpdate {
        collector_id: collector_id.to_string(),
        plan_id: update.plan_id.clone(),
        session_id: update.session_id.clone(),
        source_protocol: update.source_protocol.clone(),
        gnmi_path: encode_gnmi_paths(&update.gnmi_path),
        is_delete: update.is_delete,
        target: update.target.clone(),
        vendor: update.vendor.clone(),
        hostname: update.hostname.clone(),
        role: update.role.clone(),
        site: update.site.clone(),
        timestamp_ns: update.timestamp_ns,
        path: update.path.clone(),
        value_msgpack: rmp_serde::to_vec(&update.value)
            .context("failed to serialize telemetry value as MessagePack")?,
        protocol_version: crate::api::PROTOCOL_VERSION,
        interface_summary: None,
        observation_id: update
            .critical_observation
            .as_ref()
            .map(|m| m.observation_id.clone())
            .unwrap_or_default(),
        observation_class: update
            .critical_observation
            .as_ref()
            .map(|m| m.observation_class.clone())
            .unwrap_or_default(),
        collector_epoch: update
            .critical_observation
            .as_ref()
            .map(|m| m.collector_epoch.clone())
            .unwrap_or_default(),
        collector_sequence: update
            .critical_observation
            .as_ref()
            .map(|m| m.collector_sequence)
            .unwrap_or_default(),
        collector_received_at_ns: update
            .critical_observation
            .as_ref()
            .map(|m| m.collector_received_at_ns)
            .unwrap_or_default(),
        event_time_quality: update
            .critical_observation
            .as_ref()
            .map(|m| m.event_time_quality.clone())
            .unwrap_or_default(),
    })
}

pub fn summary_to_ingest_update(
    collector_id: &str,
    template: Option<&TelemetryUpdate>,
    summary: InterfaceSummary,
) -> Result<ProtoTelemetryIngestUpdate> {
    // target and if_name are already on the summary; use template metadata when available.
    // M5.2B: an aggregate window may span observations from different
    // subscription sessions, so a summary must NEVER inherit the
    // template's plan/session identity — derived summaries are
    // explicitly non-authoritative for raw subscription coverage.
    Ok(ProtoTelemetryIngestUpdate {
        collector_id: collector_id.to_string(),
        plan_id: String::new(),
        session_id: String::new(),
        source_protocol: "gnmi_summary".to_string(),
        gnmi_path: Vec::new(),
        is_delete: false,
        target: template.map_or_else(|| summary.target.clone(), |t| t.target.clone()),
        vendor: template.map_or_else(String::new, |t| t.vendor.clone()),
        hostname: template.map_or_else(String::new, |t| t.hostname.clone()),
        role: template.map_or_else(String::new, |t| t.role.clone()),
        site: template.map_or_else(String::new, |t| t.site.clone()),
        timestamp_ns: template.map_or(0, |t| t.timestamp_ns),
        path: template.map_or_else(String::new, |t| t.path.clone()),
        value_msgpack: Vec::new(),
        protocol_version: crate::api::PROTOCOL_VERSION,
        interface_summary: Some(summary),
        observation_id: String::new(),
        observation_class: String::new(),
        collector_epoch: String::new(),
        collector_sequence: 0,
        collector_received_at_ns: 0,
        event_time_quality: String::new(),
    })
}

pub fn ingest_update_to_telemetry(update: ProtoTelemetryIngestUpdate) -> Result<TelemetryUpdate> {
    if let Some(summary) = update.interface_summary {
        return Ok(TelemetryUpdate {
            plan_id: update.plan_id,
            session_id: update.session_id,
            source_protocol: update.source_protocol,
            gnmi_path: Vec::new(),
            is_delete: false,
            collector_id: String::new(),
            target: update.target,
            vendor: update.vendor,
            hostname: update.hostname,
            role: update.role,
            site: update.site,
            timestamp_ns: update.timestamp_ns,
            path: format!("{}/summary", update.path),
            value: interface_summary_to_json(summary),

            metric_authority: None,
            critical_observation: None,
        });
    }

    let value = rmp_serde::from_slice(&update.value_msgpack)
        .with_context(|| format!("invalid telemetry value_msgpack for path '{}'", update.path))?;
    let gnmi_path = decode_gnmi_paths(&update.gnmi_path).context("invalid telemetry gnmi_path")?;
    let critical_observation = if update.observation_class.is_empty() {
        None
    } else {
        Some(crate::telemetry::CriticalObservationMetadata {
            observation_id: update.observation_id.clone(),
            observation_class: update.observation_class.clone(),
            collector_id: update.collector_id.clone(),
            collector_epoch: update.collector_epoch.clone(),
            collector_sequence: update.collector_sequence,
            collector_received_at_ns: update.collector_received_at_ns,
            core_received_at_ns: 0,
            durable_accepted_at_ns: 0,
            event_time_quality: update.event_time_quality.clone(),
            // Canonical scope is a core-admission decision, not collector
            // payload evidence. The trusted ingest/replay boundary fills these
            // fields before publication.
            device_identity: String::new(),
            scope: String::new(),
            authority_epoch: 0,
            authority_instance: 0,
            collector_session_generation: 0,
            execution_generation: 0,
            lifecycle: String::new(),
            recovery_replay: false,
        })
    };

    Ok(TelemetryUpdate {
        plan_id: update.plan_id,
        session_id: update.session_id,
        source_protocol: update.source_protocol,
        gnmi_path,
        is_delete: update.is_delete,
        collector_id: String::new(),
        target: update.target,
        vendor: update.vendor,
        hostname: update.hostname,
        role: update.role,
        site: update.site,
        timestamp_ns: update.timestamp_ns,
        path: update.path,
        value,
        critical_observation,
        metric_authority: None,
    })
}

/// `gnmi_path` wire framing: each structured path is a u32-LE length
/// prefix followed by its prost-encoded `gnmi.Path`. prost bytes avoid
/// a cross-package proto import; empty bytes decode to an empty vec
/// (non-gNMI producers carry no structured evidence).
fn encode_gnmi_paths(paths: &[crate::proto::gnmi::Path]) -> Vec<u8> {
    let mut out = Vec::new();
    for path in paths {
        let encoded = path.encode_to_vec();
        out.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        out.extend_from_slice(&encoded);
    }
    out
}

fn decode_gnmi_paths(bytes: &[u8]) -> Result<Vec<crate::proto::gnmi::Path>> {
    let mut paths = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        if rest.len() < 4 {
            anyhow::bail!("truncated gnmi_path frame");
        }
        let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
        rest = &rest[4..];
        if rest.len() < len {
            anyhow::bail!("truncated gnmi_path frame payload");
        }
        paths.push(
            crate::proto::gnmi::Path::decode(&rest[..len]).context("invalid gnmi_path frame")?,
        );
        rest = &rest[len..];
    }
    Ok(paths)
}

fn interface_summary_to_json(summary: InterfaceSummary) -> serde_json::Value {
    let mut counters = serde_json::Map::new();
    for c in summary.counters {
        counters.insert(
            c.counter_name,
            serde_json::json!({
                "min": c.min,
                "max": c.max,
                "mean": c.mean,
                "delta": c.delta,
            }),
        );
    }
    serde_json::json!({
        "interface_summary": {
            "window_secs": summary.window_secs,
            "counters": counters,
        }
    })
}

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
struct CollectorEpochState {
    epoch_ms: u64,
    counter: u16,
    random: u16,
}

/// Allocate a strictly ordered collector process epoch in the fixed-width
/// 20-char lowercase hex wire format: 48 bits of millisecond time (12 hex),
/// a 16-bit persistent restart counter (4 hex), and a 16-bit per-startup
/// random discriminator (4 hex). The state file is updated atomically before
/// the epoch may be used. If the clock is unchanged or moves backwards, the
/// persisted counter/epoch advances instead of reusing the prior sequence
/// space. The random discriminator is never the ordering authority while the
/// state file survives because the counter occupies more significant bits;
/// it only prevents accidental identity reuse if that state file is lost
/// while queue data survives. Corrupt state is startup-fatal because guessing
/// could reassign observation identities.
fn allocate_collector_epoch(dir: &Path) -> Result<String> {
    const EPOCH_MS_MASK: u64 = (1_u64 << 48) - 1;
    let path = dir.join("collector-epoch.json");
    let prior = if path.exists() {
        let raw = fs::read_to_string(&path).with_context(|| {
            format!("failed to read collector epoch state '{}'", path.display())
        })?;
        Some(
            serde_json::from_str::<CollectorEpochState>(&raw).with_context(|| {
                format!(
                    "collector epoch state '{}' is corrupt; refusing to risk identity reuse",
                    path.display()
                )
            })?,
        )
    } else {
        None
    };
    let now_ms = (now_unix_ns() / 1_000_000) as u64 & EPOCH_MS_MASK;
    use rand::RngCore;
    let startup_random = rand::rngs::OsRng.next_u32() as u16;
    let next = match prior {
        Some(state) if now_ms <= state.epoch_ms => {
            if state.counter == u16::MAX {
                CollectorEpochState {
                    epoch_ms: state.epoch_ms.saturating_add(1) & EPOCH_MS_MASK,
                    counter: 0,
                    random: startup_random,
                }
            } else {
                CollectorEpochState {
                    epoch_ms: state.epoch_ms,
                    counter: state.counter + 1,
                    random: startup_random,
                }
            }
        }
        _ => CollectorEpochState {
            epoch_ms: now_ms,
            counter: 0,
            random: startup_random,
        },
    };
    if next.epoch_ms == 0 {
        anyhow::bail!("collector epoch time evidence is missing or wrapped to zero");
    }
    let tmp_path = dir.join("collector-epoch.json.tmp");
    {
        let mut tmp = File::create(&tmp_path).with_context(|| {
            format!(
                "failed to create collector epoch state '{}'",
                tmp_path.display()
            )
        })?;
        tmp.write_all(&serde_json::to_vec(&next)?)?;
        tmp.write_all(b"\n")?;
        tmp.sync_all()?;
    }
    fs::rename(&tmp_path, &path).with_context(|| {
        format!(
            "failed to publish collector epoch state '{}'",
            path.display()
        )
    })?;
    sync_parent_dir(&path)?;
    Ok(format!(
        "{:012x}{:04x}{:04x}",
        next.epoch_ms, next.counter, next.random
    ))
}

/// Journal-first admission boundary for the selected critical interface
/// observation family. This reuses the existing collector disk queue; it is
/// not a second spool. The volatile bus fanout still serves local consumers,
/// but forwarding correctness no longer depends on that lossy handoff.
pub struct CriticalObservationAdmission {
    queue: Arc<CollectorQueue>,
    collector_id: String,
    collector_epoch: String,
    next_sequence: AtomicU64,
}

impl CriticalObservationAdmission {
    pub fn new(queue: Arc<CollectorQueue>, collector_id: &str) -> Result<Self> {
        let collector_epoch = allocate_collector_epoch(&queue.identity_dir())?;
        Ok(Self {
            queue,
            collector_id: collector_id.to_string(),
            collector_epoch,
            next_sequence: AtomicU64::new(1),
        })
    }

    /// Install using the exact queue instance later drained by the core
    /// forwarder. Sharing the mutex is required: independent handles to the
    /// same files would not provide atomic multi-write record framing.
    pub fn install(
        bus: &Arc<InProcessBus>,
        queue: Arc<CollectorQueue>,
        collector_id: &str,
    ) -> Result<()> {
        let admission = Self::new(queue, collector_id)?;
        bus.set_critical_admission_hook(Arc::new(admission));
        Ok(())
    }

    fn decorate(
        &self,
        update: &TelemetryUpdate,
        sequence: u64,
    ) -> Result<ProtoTelemetryIngestUpdate> {
        let mut proto = telemetry_to_ingest_update(&self.collector_id, update)?;
        let mut id_material = Sha256::new();
        id_material.update(self.collector_id.as_bytes());
        id_material.update(b"\0");
        id_material.update(self.collector_epoch.as_bytes());
        let principal_digest = format!("{:x}", id_material.finalize());
        proto.observation_id = format!("co:{}:{sequence:016x}", &principal_digest[..32]);
        proto.observation_class = crate::observation::CLASS_INTERFACE_OPER_STATE.to_string();
        proto.collector_epoch = self.collector_epoch.clone();
        proto.collector_sequence = sequence;
        proto.collector_received_at_ns = now_unix_ns();
        proto.event_time_quality =
            crate::observation::event_time_quality(update.timestamp_ns).to_string();
        Ok(proto)
    }
}

impl crate::event_bus::CriticalAdmissionHook for CriticalObservationAdmission {
    fn admit_critical(&self, update: &TelemetryUpdate) -> Result<bool> {
        // Forwarded/core-originated updates already carry collector identity;
        // the hook only admits device-facing observations produced locally.
        if !update.collector_id.is_empty()
            || !crate::observation::is_critical_interface_oper_observation(update)
        {
            return Ok(false);
        }
        let sequence = self.next_sequence.fetch_add(1, Ordering::Relaxed);
        let proto = self.decorate(update, sequence)?;
        self.queue.append_critical(proto, &self.collector_id)?;
        metrics::counter!(
            "bonsai_critical_observations_collector_admitted_total",
            "collector_id" => self.collector_id.clone()
        )
        .increment(1);
        Ok(true)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CriticalReplayStats {
    pub rows_read: usize,
    pub republished: usize,
    pub authority_suppressed: usize,
    pub deferred: usize,
    pub permanently_unresolved: usize,
}

/// Replay one bounded, fair page of the core's durable critical-observation
/// receipt journal. The encoded record is the originally admitted evidence,
/// never a newly synthesized observation. Recovery is intentionally batched:
/// volatile bus overload defers the remainder to a later pass rather than
/// failing startup or claiming a completion boundary that does not exist.
pub fn replay_critical_observation_receipts(
    store: &crate::sqlite_store::SqliteStore,
    registry: &crate::registry::ApiRegistry,
    bus: &InProcessBus,
    limit: usize,
) -> Result<CriticalReplayStats> {
    const MAX_REPLAY_BATCH_BYTES: usize = 16 * 1024 * 1024;
    const CURSOR_KEY: &str = "critical_observation_replay_cursor";
    let cursor = store
        .get_setting(CURSOR_KEY)?
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let rows = store.observation_receipts_for_replay(limit, MAX_REPLAY_BATCH_BYTES, cursor)?;
    let mut stats = CriticalReplayStats {
        rows_read: rows.len(),
        republished: 0,
        authority_suppressed: 0,
        deferred: 0,
        permanently_unresolved: 0,
    };
    let mut last_completed_pk = cursor;
    for row in rows {
        let restored = (|| -> Result<(
            ProtoTelemetryIngestUpdate,
            crate::telemetry::TelemetryUpdate,
        )> {
            let wire = ProtoTelemetryIngestUpdate::decode(row.record_proto.as_slice())
                .with_context(|| {
                    format!("failed to decode durable receipt '{}'", row.observation_id)
                })?;
            crate::observation::validate_transport_identity(
                &wire.observation_id,
                &wire.collector_epoch,
                wire.collector_sequence,
            )
            .map_err(|detail| {
                anyhow::anyhow!(
                    "durable receipt '{}' has invalid transport identity: {}",
                    row.observation_id,
                    detail
                )
            })?;
            let telemetry = ingest_update_to_telemetry(wire.clone()).with_context(|| {
                format!("failed to restore durable receipt '{}'", row.observation_id)
            })?;
            // A syntactically valid protobuf is not sufficient recovery
            // evidence: the retained bytes must reproduce the exact immutable
            // payload/evidence fingerprints and scalar identity admitted into
            // SQLite. This detects contradictory durable records before any
            // current-state publication while leaving independent rows usable.
            let payload_sha256 = crate::observation::payload_digest(
                &telemetry.path,
                &telemetry.value,
                wire.is_delete,
            );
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
            let identity_matches = wire.observation_id == row.observation_id
                && wire.observation_class == row.observation_class
                && wire.collector_id == row.collector_id
                && wire.collector_epoch == row.collector_epoch
                && wire.collector_sequence == row.collector_sequence
                && telemetry.target == row.target_address
                && wire.plan_id == row.plan_id
                && wire.session_id == row.session_id
                && wire.is_delete == row.is_delete
                && payload_sha256 == row.payload_sha256
                && evidence_sha256 == row.evidence_sha256;
            if !identity_matches {
                anyhow::bail!(
                    "durable receipt '{}' retained protobuf does not match its admitted immutable receipt identity/fingerprint",
                    row.observation_id
                );
            }
            Ok((wire, telemetry))
        })();
        let Ok((wire, mut telemetry)) = restored else {
            let error = restored.err().expect("checked Err");
            stats.permanently_unresolved += 1;
            warn!(%error, observation_id = %row.observation_id, "durable critical receipt is not replayable");
            if let Err(mark_error) = store.mark_observation_projection(
                &row.observation_id,
                "permanent_unresolved",
                &error.to_string(),
            ) {
                warn!(%mark_error, observation_id = %row.observation_id, "failed to mark corrupt replay receipt unresolved");
            }
            last_completed_pk = row.receipt_pk;
            continue;
        };

        // Replay is recovery of evidence already admitted at the authenticated
        // ingest boundary, not a new grant of authority. Revalidate the exact
        // admitted canonical subject: same address + same collector + nonempty
        // external id is insufficient. The current external identity must equal
        // the durable device identity, and the originally admitted scope must
        // still be an active binding scope for that collector.
        let target = registry
            .find_by_canonical_address(&telemetry.target)
            .context("replay device registry lookup failed")?;
        let binding_scope_valid = store
            .list_exporter_bindings(
                Some(&row.scope),
                Some(crate::collector_auth::COLLECTOR_PROTOCOL),
                false,
            )
            .context("replay collector binding lookup failed")?
            .iter()
            .any(|binding| binding.exporter_id == wire.collector_id);
        let authority_valid = target.as_ref().is_some_and(|target| {
            target.enabled
                && target.collector_id.as_deref() == Some(wire.collector_id.as_str())
                && target.external_id.as_deref() == Some(row.device_identity.as_str())
        }) && binding_scope_valid
            && wire.observation_class == crate::observation::CLASS_INTERFACE_OPER_STATE
            && crate::observation::interface_name(&telemetry).is_some();
        if !authority_valid {
            stats.authority_suppressed += 1;
            if let Err(error) = store.mark_observation_projection(
                &row.observation_id,
                "authority_suppressed",
                "current registry assignment/canonical subject/scope does not authorize this receipt",
            ) {
                warn!(%error, observation_id = %row.observation_id, "failed to mark replay authority suppression");
            }
            metrics::counter!(
                "bonsai_critical_observation_replay_authority_suppressed_total",
                "collector_id" => wire.collector_id.clone()
            )
            .increment(1);
            last_completed_pk = row.receipt_pk;
            continue;
        }
        let target = target.expect("checked above");
        telemetry.collector_id = wire.collector_id.clone();
        if let Some(metadata) = telemetry.critical_observation.as_mut() {
            metadata.collector_id = wire.collector_id.clone();
            metadata.device_identity = row.device_identity.clone();
            metadata.scope = row.scope.clone();
            metadata.authority_epoch = row.authority_epoch;
            metadata.authority_instance = row.authority_instance;
            metadata.collector_session_generation = row.collector_session_generation;
            metadata.execution_generation = row.execution_generation;
            metadata.lifecycle = row.lifecycle.clone();
            metadata.recovery_replay = true;
        }
        telemetry.vendor = target.vendor.clone().unwrap_or_default();
        telemetry.hostname = target.hostname.clone().unwrap_or_default();
        telemetry.role = target.role.clone().unwrap_or_default();
        telemetry.site = target.site.clone().unwrap_or_default();

        match bus.publish(telemetry) {
            crate::event_bus::PublishOutcome::Enqueued => {
                stats.republished += 1;
                last_completed_pk = row.receipt_pk;
            }
            crate::event_bus::PublishOutcome::Overloaded
            | crate::event_bus::PublishOutcome::AdmissionFailed => {
                // Leave the row pending and leave the cursor before it. A full
                // downstream lane pauses recovery; it is not evidence loss and
                // does not make startup fail closed after the journal itself
                // has already been opened successfully.
                stats.deferred += 1;
                break;
            }
        }
    }
    if last_completed_pk != cursor {
        store.set_setting(CURSOR_KEY, &last_completed_pk.to_string())?;
    }
    Ok(stats)
}

pub async fn run_core_forwarder(
    bus: Arc<InProcessBus>,
    core_endpoint: String,
    collector_id: String,
    collector_config: CollectorConfig,
    shared_queue: Arc<CollectorQueue>,
    tls_config: RuntimeTlsConfig,
    shutdown: tokio::sync::watch::Receiver<bool>,
    queue_depth_counter: Arc<AtomicU64>,
    queue_bytes_counter: Arc<AtomicU64>,
    queue_max_bytes_counter: Arc<AtomicU64>,
    diag_state: Option<crate::collector::diagnostic_server::DiagnosticState>,
) {
    let queue = shared_queue;
    let writer_collector_id = collector_id.clone();
    let writer_queue = Arc::clone(&queue);
    let writer_shutdown = shutdown.clone();
    let filter_config = collector_config.filter.clone();
    let queue_writer = tokio::spawn(async move {
        if let Err(error) = queue_bus_updates(
            bus,
            writer_collector_id.clone(),
            writer_queue,
            filter_config,
            writer_shutdown,
        )
        .await
        {
            warn!(collector_id = %writer_collector_id, %error, "collector queue writer stopped");
        }
    });
    let queue_logger = tokio::spawn(log_queue_status(
        collector_id.clone(),
        Arc::clone(&queue),
        shutdown.clone(),
        queue_depth_counter,
        queue_bytes_counter,
        queue_max_bytes_counter,
        diag_state,
    ));
    let mut shutdown = shutdown;

    loop {
        if *shutdown.borrow() {
            queue_writer.abort();
            queue_logger.abort();
            return;
        }

        match forward_once(
            Arc::clone(&queue),
            &core_endpoint,
            &collector_id,
            &tls_config,
            shutdown.clone(),
        )
        .await
        {
            Ok(()) => return,
            Err(error) => {
                warn!(
                    %core_endpoint,
                    %collector_id,
                    %error,
                    delay = ?FORWARDER_RECONNECT_DELAY,
                    "collector forwarder disconnected"
                );
            }
        }

        tokio::select! {
            _ = shutdown.changed() => {
                queue_writer.abort();
                queue_logger.abort();
                return;
            }
            _ = tokio::time::sleep(FORWARDER_RECONNECT_DELAY) => {}
        }
    }
}

async fn forward_once(
    queue: Arc<CollectorQueue>,
    core_endpoint: &str,
    collector_id: &str,
    tls_config: &RuntimeTlsConfig,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let channel = connect_core_channel(core_endpoint, tls_config)
        .await
        .with_context(|| format!("failed to connect to core ingest endpoint '{core_endpoint}'"))?;
    let mut client = BonsaiGraphClient::new(channel).send_compressed(CompressionEncoding::Zstd);

    info!(
        %core_endpoint,
        %collector_id,
        compression = "zstd",
        mtls = tls_config.enabled,
        "collector forwarder connected to core"
    );

    drain_queue_to_core(&mut client, queue, collector_id, shutdown).await
}

async fn drain_queue_to_core(
    client: &mut BonsaiGraphClient<Channel>,
    queue: Arc<CollectorQueue>,
    collector_id: &str,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let mut compression_stats = CompressionStats::default();
    loop {
        if *shutdown.borrow() {
            return Ok(());
        }

        let batch = queue
            .next_batch(collector_id)
            .context("failed to read collector queue batch")?;
        if batch.records.is_empty() {
            tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                _ = queue.notified() => {}
            }
            continue;
        }

        let updates: Vec<_> = batch
            .records
            .iter()
            .map(|record| {
                compression_stats.observe(collector_id, &record.update);
                record.update.clone()
            })
            .collect();
        let response = client
            .telemetry_ingest(Request::new(tokio_stream::iter(updates)))
            .await
            .context("core telemetry ingest stream failed")?
            .into_inner();
        if !response.error.is_empty() {
            anyhow::bail!("core rejected telemetry ingest stream: {}", response.error);
        }

        // H2/R3 acknowledgement contract: the core consumes the ENTIRE
        // client stream before responding — every record is either
        // `accepted` (enqueued to the event bus) or `rejected`
        // (permanently refused: authorization denial, malformed
        // payload, protocol skew). A received response therefore means
        // the whole batch was processed — but ONLY an exactly
        // consistent accounting (`accepted + rejected == submitted`,
        // checked arithmetic) proves it. An inconsistent or impossible
        // response is a protocol violation: bail WITHOUT acking so the
        // batch is retained and replayed — a loud failure, never
        // silent record loss.
        //
        // Compatibility: pre-`rejected` cores report `accepted` only,
        // but their accepted count already equals the submitted count
        // (they had no permanent per-record rejections), so the strict
        // equality still holds for old cores. A response whose
        // protocol_version is major-skewed cannot be trusted to honor
        // the contract at all — also retained.
        match crate::api::check_protocol_compat(
            response.protocol_version,
            crate::api::PROTOCOL_VERSION_CURRENT,
        ) {
            crate::api::VersionCompat::Compatible => {}
            crate::api::VersionCompat::MinorSkew { client, server: _ } => {
                warn!(
                    %collector_id,
                    core_version = client,
                    collector_version = crate::api::PROTOCOL_VERSION_CURRENT,
                    "core ingest response protocol version minor skew"
                );
            }
            crate::api::VersionCompat::MajorSkew { client, server } => {
                anyhow::bail!(
                    "core ingest response protocol version major skew \
                     (core={client} collector={server}); batch retained for replay"
                );
            }
        }
        let accepted = response.accepted;
        let rejected = response.rejected;
        let duplicate_already_durable = response.duplicate_already_durable;
        let batch_len = u64::try_from(batch.records.len())
            .context("collector queue batch length exceeds u64")?;
        let accounted = accepted
            .checked_add(rejected)
            .and_then(|n| n.checked_add(duplicate_already_durable));
        if accounted != Some(batch_len) {
            anyhow::bail!(
                "core ingest accounting mismatch: accepted={accepted} \
                 rejected={rejected} duplicate={duplicate_already_durable} \
                 submitted={batch_len}; batch retained for replay"
            );
        }

        // Critical observations may retire ONLY when the core explicitly
        // reports a durable or terminal per-record outcome. A v6-or-older
        // core cannot express that contract; keep the batch for replay rather
        // than advancing the collector checkpoint across volatile acceptance.
        let critical_ids: std::collections::BTreeSet<&str> = batch
            .records
            .iter()
            .filter(|record| {
                record.update.observation_class == crate::observation::CLASS_INTERFACE_OPER_STATE
            })
            .map(|record| record.update.observation_id.as_str())
            .collect();
        if critical_ids.is_empty() && !response.outcomes.is_empty() {
            anyhow::bail!(
                "core returned {} receipt outcomes for a batch without critical observations; batch retained",
                response.outcomes.len()
            );
        }
        if !critical_ids.is_empty() {
            if response.protocol_version < 7 {
                anyhow::bail!(
                    "core protocol {} lacks critical durable receipt outcomes; batch retained",
                    response.protocol_version
                );
            }
            let mut seen = std::collections::BTreeSet::new();
            let mut durable_count = 0_u64;
            let mut duplicate_count = 0_u64;
            let mut terminal_count = 0_u64;
            for outcome in &response.outcomes {
                if !critical_ids.contains(outcome.observation_id.as_str()) {
                    anyhow::bail!(
                        "core returned receipt outcome for unknown observation '{}'; batch retained",
                        outcome.observation_id
                    );
                }
                if !seen.insert(outcome.observation_id.as_str()) {
                    anyhow::bail!(
                        "core returned duplicate receipt outcomes for observation '{}'; batch retained",
                        outcome.observation_id
                    );
                }
                match outcome.disposition.as_str() {
                    "durably_accepted" => durable_count += 1,
                    "duplicate_already_durable" => duplicate_count += 1,
                    "terminal_rejection" => terminal_count += 1,
                    other => anyhow::bail!(
                        "core returned unknown critical outcome '{other}'; batch retained"
                    ),
                }
            }
            if seen.len() != critical_ids.len()
                || durable_count != response.durably_accepted
                || duplicate_count != response.duplicate_already_durable
            {
                anyhow::bail!(
                    "core critical receipt outcome mismatch: critical={} outcomes={} \
                     durable={}/{} duplicate={}/{}; batch retained",
                    critical_ids.len(),
                    seen.len(),
                    durable_count,
                    response.durably_accepted,
                    duplicate_count,
                    response.duplicate_already_durable
                );
            }
            metrics::counter!(
                "bonsai_critical_observations_core_durable_total",
                "collector_id" => collector_id.to_string()
            )
            .increment(durable_count);
            metrics::counter!(
                "bonsai_critical_observations_core_duplicate_total",
                "collector_id" => collector_id.to_string()
            )
            .increment(duplicate_count);
            metrics::counter!(
                "bonsai_critical_observations_core_terminal_total",
                "collector_id" => collector_id.to_string()
            )
            .increment(terminal_count);
        }
        let accepted = accepted as usize;
        let rejected = rejected as usize;
        let ack_offset = batch.records[batch.records.len() - 1].next_offset;
        queue
            .ack(batch.generation, ack_offset, collector_id)
            .context("failed to ack collector queue records")?;

        metrics::counter!("bonsai_queue_drained_total", "collector_id" => collector_id.to_string())
            .increment(accepted as u64);
        if rejected > 0 {
            metrics::counter!("bonsai_queue_rejected_total", "collector_id" => collector_id.to_string())
                .increment(rejected as u64);
        }

        info!(
            accepted = response.accepted,
            rejected = response.rejected,
            queued_remaining = queue
                .stats()
                .map(|stats| stats.pending_records)
                .unwrap_or(0),
            "collector queue batch delivered"
        );
    }
}

async fn connect_core_channel(core_endpoint: &str, tls: &RuntimeTlsConfig) -> Result<Channel> {
    let mut endpoint = Endpoint::from_shared(core_endpoint.to_string())
        .with_context(|| format!("invalid core ingest endpoint '{core_endpoint}'"))?;
    if tls.enabled {
        if !core_endpoint.trim_start().starts_with("https://") {
            anyhow::bail!(
                "runtime.tls.enabled requires runtime.core_ingest_endpoint to use https://"
            );
        }
        endpoint = endpoint
            .tls_config(client_tls_config(tls)?)
            .context("failed to configure runtime.tls for collector client")?;
    }
    endpoint
        .connect()
        .await
        .context("collector failed to connect to core")
}

fn client_tls_config(tls: &RuntimeTlsConfig) -> Result<ClientTlsConfig> {
    let ca_path = required_tls_path(tls.ca_cert.as_deref(), "runtime.tls.ca_cert")?;
    let cert_path = required_tls_path(tls.cert.as_deref(), "runtime.tls.cert")?;
    let key_path = required_tls_path(tls.key.as_deref(), "runtime.tls.key")?;
    let ca = fs::read(ca_path)
        .with_context(|| format!("failed to read runtime.tls.ca_cert '{ca_path}'"))?;
    let cert = fs::read(cert_path)
        .with_context(|| format!("failed to read runtime.tls.cert '{cert_path}'"))?;
    let key = fs::read(key_path)
        .with_context(|| format!("failed to read runtime.tls.key '{key_path}'"))?;

    let mut config = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca))
        .identity(Identity::from_pem(cert, key));
    if let Some(server_name) = tls.server_name.as_deref().filter(|value| !value.is_empty()) {
        config = config.domain_name(server_name.to_string());
    }
    Ok(config)
}

fn required_tls_path<'a>(value: Option<&'a str>, field: &str) -> Result<&'a str> {
    value
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("{field} is required when runtime.tls.enabled = true"))
}

async fn queue_bus_updates(
    bus: Arc<InProcessBus>,
    collector_id: String,
    queue: Arc<CollectorQueue>,
    filter_config: CollectorFilterConfig,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let (sub, mut rx) = crate::event_bus::MpscSubscriber::new(
        "collector_forwarder",
        4096,
        crate::event_bus::OverflowPolicy::DropNewest,
    );
    bus.add_subscriber(sub).await;

    let mode = filter_config.counter_forward_mode.to_lowercase();

    if mode == "summary" {
        queue_bus_updates_summary(&mut rx, &collector_id, queue, filter_config, &mut shutdown).await
    } else {
        queue_bus_updates_debounced(&mut rx, &collector_id, queue, filter_config, &mut shutdown)
            .await
    }
}

async fn queue_bus_updates_debounced(
    rx: &mut tokio::sync::mpsc::Receiver<std::sync::Arc<TelemetryUpdate>>,
    collector_id: &str,
    queue: Arc<CollectorQueue>,
    filter_config: CollectorFilterConfig,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let mut last_forward: HashMap<String, Instant> = HashMap::new();
    let debounce_window = Duration::from_secs(filter_config.counter_debounce_secs);
    let mode = filter_config.counter_forward_mode.to_lowercase();

    loop {
        let update = tokio::select! {
            _ = shutdown.changed() => return Ok(()),
            received = rx.recv() => received,
        };

        match update {
            Some(update) => {
                let session_bearing_gnmi =
                    update.source_protocol == "gnmi" && !update.session_id.is_empty();
                if mode != "raw" && !session_bearing_gnmi {
                    let classified = update.classify();
                    if let TelemetryEvent::InterfaceStats { if_name } = classified {
                        let key = format!("{}:{}", update.target, if_name);
                        let now = Instant::now();
                        if let Some(last) = last_forward.get(&key)
                            && now.duration_since(*last) < debounce_window
                        {
                            continue;
                        }
                        last_forward.insert(key, now);
                    }
                }
                if crate::observation::is_critical_interface_oper_observation(&update) {
                    // Journal-first admission already placed this observation
                    // in the same collector queue before volatile fanout.
                    continue;
                }
                let proto = telemetry_to_ingest_update(collector_id, &update)?;
                queue.append(proto, collector_id)?;
            }
            None => return Ok(()),
        }
    }
}

async fn queue_bus_updates_summary(
    rx: &mut tokio::sync::mpsc::Receiver<std::sync::Arc<TelemetryUpdate>>,
    collector_id: &str,
    queue: Arc<CollectorQueue>,
    filter_config: CollectorFilterConfig,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let mut summarizer = CounterSummarizer::new(filter_config.counter_window_secs);
    let flush_idle_secs = filter_config.counter_flush_idle_secs;
    // Timer fires slightly more often than the idle threshold to catch stale windows promptly.
    let flush_check_interval = Duration::from_secs(flush_idle_secs.max(10) / 2);
    let mut flush_timer = tokio::time::interval(flush_check_interval);

    loop {
        tokio::select! {
            _ = shutdown.changed() => return Ok(()),
            _ = flush_timer.tick() => {
                for summary in summarizer.flush_stale(flush_idle_secs) {
                    let proto = summary_to_ingest_update(collector_id, None, summary)?;
                    queue.append(proto, collector_id)?;
                    metrics::counter!("bonsai_summaries_emitted_total", "collector_id" => collector_id.to_string()).increment(1);
                }
            }
            received = rx.recv() => {
                match received {
                    Some(update) => {
                        if crate::observation::is_critical_interface_oper_observation(&update) {
                            continue;
                        }
                        let classified = update.classify();
                        if let TelemetryEvent::InterfaceStats { .. } = classified {
                            // M5.2B: observations carrying authoritative
                            // session provenance must reach the core raw —
                            // a mixed-session aggregate can never stand in
                            // for per-session receive evidence.
                            if update.source_protocol == "gnmi" && !update.session_id.is_empty() {
                                let proto = telemetry_to_ingest_update(collector_id, &update)?;
                                queue.append(proto, collector_id)?;
                            } else if let Some(summary) = summarizer.observe(&update) {
                                // Counter update: feed the summarizer.
                                let proto = summary_to_ingest_update(collector_id, Some(&update), summary)?;
                                queue.append(proto, collector_id)?;
                                metrics::counter!("bonsai_summaries_emitted_total", "collector_id" => collector_id.to_string()).increment(1);
                            }
                            // Raw counter update is intentionally dropped — the summary carries the data.
                        } else {
                            // Non-counter event (state change, BGP, etc.): forward raw.
                            let proto = telemetry_to_ingest_update(collector_id, &update)?;
                            queue.append(proto, collector_id)?;
                        }
                    }
                    None => return Ok(()),
                }
            }
        }
    }
}

async fn log_queue_status(
    collector_id: String,
    queue: Arc<CollectorQueue>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    queue_depth_counter: Arc<AtomicU64>,
    queue_bytes_counter: Arc<AtomicU64>,
    queue_max_bytes_counter: Arc<AtomicU64>,
    diag_state: Option<crate::collector::diagnostic_server::DiagnosticState>,
) {
    let interval_seconds = queue.log_interval_seconds();
    if interval_seconds == 0 {
        return;
    }

    let mut interval = tokio::time::interval(Duration::from_secs(interval_seconds));
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = interval.tick() => {
                match queue.stats() {
                    Ok(stats) => {
                        log_queue_stats(&collector_id, &stats);
                        queue_depth_counter.store(stats.pending_records, Ordering::Relaxed);
                        queue_bytes_counter.store(stats.data_file_bytes, Ordering::Relaxed);
                        queue_max_bytes_counter.store(stats.max_bytes, Ordering::Relaxed);
                        if let Some(ref ds) = diag_state {
                            ds.update_queue_depth(stats.pending_records);
                        }
                    }
                    Err(error) => warn!(%collector_id, %error, "failed to read collector queue status"),
                }
            }
        }
    }
}

#[derive(Clone)]
struct QueuedRecord {
    update: ProtoTelemetryIngestUpdate,
    next_offset: u64,
}

struct QueueBatch {
    generation: u64,
    records: Vec<QueuedRecord>,
}

#[derive(Debug, Default)]
struct QueueStats {
    pending_records: u64,
    pending_bytes: u64,
    data_file_bytes: u64,
    max_bytes: u64,
    max_age_hours: u64,
}

pub struct CollectorQueue {
    inner: Mutex<CollectorQueueInner>,
    notify: tokio::sync::Notify,
    drain_batch_size: usize,
    log_interval_seconds: u64,
}

struct CollectorQueueInner {
    data_path: PathBuf,
    ack_path: PathBuf,
    max_bytes: u64,
    max_age_hours: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct QueueCheckpoint {
    version: u32,
    generation: u64,
    offset: u64,
}

impl QueueCheckpoint {
    fn legacy(offset: u64) -> Self {
        Self {
            version: 2,
            generation: 0,
            offset,
        }
    }
}

impl CollectorQueue {
    pub fn open(config: CollectorQueueConfig) -> Result<Self> {
        fs::create_dir_all(&config.path)
            .with_context(|| format!("failed to create collector queue dir '{}'", config.path))?;
        let data_path = Path::new(&config.path).join(QUEUE_DATA_FILE);
        let ack_path = Path::new(&config.path).join(QUEUE_ACK_FILE);
        let inner = CollectorQueueInner {
            data_path,
            ack_path,
            max_bytes: config.max_bytes,
            max_age_hours: config.max_age_hours,
        };
        if !inner.ack_path.exists() {
            inner.write_checkpoint(QueueCheckpoint::legacy(0))?;
        }
        let checkpoint = inner.read_checkpoint()?;
        let active_path = inner.data_path_for_generation(checkpoint.generation);
        if checkpoint.generation == 0 {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&active_path)
                .with_context(|| {
                    format!(
                        "failed to open collector queue data '{}'",
                        active_path.display()
                    )
                })?;
        } else if !active_path.exists() {
            anyhow::bail!(
                "collector queue checkpoint references missing generation {} data file '{}'; refusing to invent an empty queue",
                checkpoint.generation,
                active_path.display()
            );
        }
        let data_len = fs::metadata(&active_path)
            .with_context(|| {
                format!(
                    "failed to stat collector queue data '{}'",
                    active_path.display()
                )
            })?
            .len();
        if checkpoint.offset > data_len {
            anyhow::bail!(
                "collector queue checkpoint offset {} exceeds generation {} data length {}; refusing to skip or invent records",
                checkpoint.offset,
                checkpoint.generation,
                data_len
            );
        }

        Ok(Self {
            inner: Mutex::new(inner),
            notify: tokio::sync::Notify::new(),
            drain_batch_size: config.drain_batch_size.max(1),
            log_interval_seconds: config.log_interval_seconds,
        })
    }

    fn identity_dir(&self) -> PathBuf {
        self.inner
            .lock()
            .expect("collector queue lock poisoned")
            .data_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    }

    fn append(&self, update: ProtoTelemetryIngestUpdate, collector_id: &str) -> Result<()> {
        let mut inner = self.inner.lock().expect("collector queue lock poisoned");
        inner.append(update)?;
        let stats = inner.stats()?;
        if stats.max_bytes > 0 && stats.data_file_bytes > stats.max_bytes {
            warn!(
                %collector_id,
                pending_records = stats.pending_records,
                pending_bytes = stats.pending_bytes,
                max_bytes = stats.max_bytes,
                "collector queue exceeds configured max_bytes; oldest non-critical records will be dropped on next drain"
            );
        }
        drop(inner);
        self.notify.notify_waiters();
        Ok(())
    }

    /// Append selected critical evidence with a fail-closed configured-byte
    /// check. Unlike legacy best-effort records, critical observations are
    /// never silently evicted to make room for newer evidence: exhaustion is
    /// admission failure/backpressure.
    fn append_critical(
        &self,
        update: ProtoTelemetryIngestUpdate,
        collector_id: &str,
    ) -> Result<()> {
        let mut inner = self.inner.lock().expect("collector queue lock poisoned");
        inner.append_critical(update, collector_id)?;
        drop(inner);
        self.notify.notify_waiters();
        Ok(())
    }

    fn next_batch(&self, collector_id: &str) -> Result<QueueBatch> {
        let mut inner = self.inner.lock().expect("collector queue lock poisoned");
        inner.enforce_limits(collector_id)?;
        inner.next_batch(self.drain_batch_size, collector_id)
    }

    fn ack(&self, generation: u64, offset: u64, collector_id: &str) -> Result<()> {
        let mut inner = self.inner.lock().expect("collector queue lock poisoned");
        inner.write_ack_for_generation(generation, offset)?;
        inner.compact_reclaim_acked(collector_id)
    }

    fn stats(&self) -> Result<QueueStats> {
        let inner = self.inner.lock().expect("collector queue lock poisoned");
        inner.stats()
    }

    async fn notified(&self) {
        self.notify.notified().await;
    }

    fn log_interval_seconds(&self) -> u64 {
        self.log_interval_seconds
    }
}

impl CollectorQueueInner {
    fn data_path_for_generation(&self, generation: u64) -> PathBuf {
        if generation == 0 {
            self.data_path.clone()
        } else {
            self.data_path
                .with_file_name(format!("queue-{generation:016}.dat"))
        }
    }

    fn append(&mut self, update: ProtoTelemetryIngestUpdate) -> Result<()> {
        let payload = update.encode_to_vec();
        if payload.len() > u32::MAX as usize {
            anyhow::bail!("collector queue record exceeds u32 length limit");
        }
        if payload.len() > crate::observation::MAX_OBSERVATION_RECORD_BYTES {
            anyhow::bail!(
                "collector queue record exceeds {} byte bounded receipt limit",
                crate::observation::MAX_OBSERVATION_RECORD_BYTES
            );
        }

        let checkpoint = self.read_checkpoint()?;
        let active_path = self.data_path_for_generation(checkpoint.generation);
        let mut file = OpenOptions::new()
            .append(true)
            .open(&active_path)
            .with_context(|| {
                format!(
                    "failed to append collector queue '{}'",
                    active_path.display()
                )
            })?;
        write_record_payload(&mut file, now_unix_ns(), &payload)?;
        file.sync_data()?;
        Ok(())
    }

    fn append_critical(
        &mut self,
        update: ProtoTelemetryIngestUpdate,
        collector_id: &str,
    ) -> Result<()> {
        if self.max_bytes > 0 {
            let encoded_len = update.encoded_len() as u64 + QUEUE_RECORD_HEADER_BYTES;
            let checkpoint = self.read_checkpoint()?;
            let active_path = self.data_path_for_generation(checkpoint.generation);
            // Acknowledged prefix bytes are reclaimable queue overhead, not
            // outstanding evidence. Charge critical admission against the
            // unacknowledged tail so ordinary traffic that has already received
            // a terminal core disposition cannot unnecessarily deny critical
            // durability merely because compaction has not run yet.
            let current_len = fs::metadata(&active_path)?
                .len()
                .saturating_sub(checkpoint.offset);
            if current_len.saturating_add(encoded_len) > self.max_bytes {
                metrics::counter!(
                    "bonsai_critical_observation_queue_full_total",
                    "collector_id" => collector_id.to_string()
                )
                .increment(1);
                anyhow::bail!(
                    "collector queue critical admission byte limit exhausted                      (current={current_len} record={encoded_len} max={})",
                    self.max_bytes
                );
            }
        }
        self.append(update)
    }

    fn next_batch(&mut self, limit: usize, collector_id: &str) -> Result<QueueBatch> {
        let checkpoint = self.read_checkpoint()?;
        let mut offset = checkpoint.offset;
        let active_path = self.data_path_for_generation(checkpoint.generation);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&active_path)
            .with_context(|| {
                format!("failed to read collector queue '{}'", active_path.display())
            })?;
        let len = file.metadata()?.len();
        if offset > len {
            anyhow::bail!(
                "collector queue checkpoint offset {offset} exceeds generation {} data length {len}; refusing to skip records",
                checkpoint.generation
            );
        }

        file.seek(SeekFrom::Start(offset))?;
        let mut records = Vec::new();
        while records.len() < limit {
            match read_record(&mut file, offset)? {
                Some(record) => {
                    offset = record.next_offset;
                    let critical = record.update.observation_class
                        == crate::observation::CLASS_INTERFACE_OPER_STATE;
                    if self.is_expired(record.enqueued_at_ns) && !critical {
                        // Do not advance the durable checkpoint here. The
                        // checkpoint may cover only a contiguous prefix whose
                        // records all have terminal dispositions. Retention
                        // enforcement rewrites expired holes explicitly on the
                        // next queue cycle. Critical evidence is exempt from
                        // age eviction: expiry must never silently erase a
                        // positively admitted critical observation before a
                        // core disposition.
                        warn!(
                            %collector_id,
                            next_offset = record.next_offset,
                            "expired collector queue record blocks checkpoint; retention enforcement required"
                        );
                        break;
                    }
                    records.push(QueuedRecord {
                        update: record.update,
                        next_offset: record.next_offset,
                    });
                }
                None => break,
            }
        }

        Ok(QueueBatch {
            generation: checkpoint.generation,
            records,
        })
    }

    fn enforce_limits(&mut self, collector_id: &str) -> Result<()> {
        let records = self.unacked_records()?;
        let mut retained = Vec::new();
        let mut dropped_expired = 0_u64;
        let mut expired_critical_retained = 0_u64;
        for record in records {
            let critical =
                record.update.observation_class == crate::observation::CLASS_INTERFACE_OPER_STATE;
            if self.is_expired(record.enqueued_at_ns) && !critical {
                dropped_expired += 1;
            } else {
                if critical && self.is_expired(record.enqueued_at_ns) {
                    expired_critical_retained += 1;
                }
                retained.push(record);
            }
        }
        if expired_critical_retained > 0 {
            metrics::counter!(
                "bonsai_critical_observation_queue_expired_retained_total",
                "collector_id" => collector_id.to_string()
            )
            .increment(expired_critical_retained);
            warn!(
                %collector_id,
                expired_critical_retained,
                "expired critical observations retained; critical receipt evidence is exempt from age eviction"
            );
        }

        let mut dropped_for_size = 0_u64;
        if self.max_bytes > 0 {
            while retained_size(&retained) > self.max_bytes {
                let Some(pos) = retained.iter().position(|record| {
                    record.update.observation_class
                        != crate::observation::CLASS_INTERFACE_OPER_STATE
                }) else {
                    warn!(
                        %collector_id,
                        retained_bytes = retained_size(&retained),
                        max_bytes = self.max_bytes,
                        "collector queue over byte limit with only critical evidence retained; new critical admission is backpressured"
                    );
                    break;
                };
                let dropped = retained.remove(pos);
                if !dropped.update.observation_class.is_empty() {
                    metrics::counter!(
                        "bonsai_collector_queue_critical_retention_gap_total",
                        "collector_id" => collector_id.to_string()
                    )
                    .increment(1);
                }
                dropped_for_size += 1;
            }
        }

        if dropped_expired > 0 || dropped_for_size > 0 || self.read_ack()? > 0 {
            self.rewrite_records(&retained)?;
            warn!(
                %collector_id,
                dropped_expired,
                dropped_for_size,
                retained = retained.len(),
                "collector queue retention compacted records"
            );
        }
        Ok(())
    }

    fn compact_reclaim_acked(&mut self, collector_id: &str) -> Result<()> {
        let ack = self.read_ack()?;
        if ack == 0 {
            return Ok(());
        }
        let records = self.unacked_records()?;
        self.rewrite_records(&records)?;
        if !records.is_empty() {
            info!(
                %collector_id,
                retained = records.len(),
                "collector queue compacted acked records"
            );
        }
        Ok(())
    }

    fn unacked_records(&self) -> Result<Vec<RawQueuedRecord>> {
        let checkpoint = self.read_checkpoint()?;
        let mut offset = checkpoint.offset;
        let active_path = self.data_path_for_generation(checkpoint.generation);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&active_path)?;
        let len = file.metadata()?.len();
        if offset > len {
            anyhow::bail!(
                "collector queue checkpoint offset {offset} exceeds generation {} data length {len}; refusing to invent an empty queue",
                checkpoint.generation
            );
        }
        file.seek(SeekFrom::Start(offset))?;

        let mut records = Vec::new();
        while let Some(record) = read_record(&mut file, offset)? {
            offset = record.next_offset;
            records.push(record);
        }
        Ok(records)
    }

    /// Atomically replace the active generation with the retained unacked
    /// records. Generationed data files avoid the crash window inherent in
    /// overwriting one shared data file: the old generation remains readable
    /// until the new generation is fully synced and the checkpoint is
    /// atomically published. Orphaned generations are crash debris, never
    /// queue input.
    fn rewrite_records(&mut self, records: &[RawQueuedRecord]) -> Result<()> {
        let current = self.read_checkpoint()?;
        let next_generation = current
            .generation
            .checked_add(1)
            .context("collector queue generation exhausted")?;
        let new_path = self.data_path_for_generation(next_generation);
        let tmp_path = new_path.with_extension("dat.tmp");
        {
            let mut tmp = File::create(&tmp_path)?;
            for record in records {
                write_raw_record(&mut tmp, record)?;
            }
            tmp.sync_data()?;
        }
        fs::rename(&tmp_path, &new_path)?;
        sync_parent_dir(&new_path)?;
        self.write_checkpoint(QueueCheckpoint {
            version: 2,
            generation: next_generation,
            offset: 0,
        })?;

        let old_path = self.data_path_for_generation(current.generation);
        if old_path != new_path
            && old_path.exists()
            && let Err(error) = fs::remove_file(&old_path)
        {
            warn!(
                %error,
                path = %old_path.display(),
                "failed to remove superseded collector queue generation"
            );
        }
        Ok(())
    }

    fn stats(&self) -> Result<QueueStats> {
        let checkpoint = self.read_checkpoint()?;
        let active_path = self.data_path_for_generation(checkpoint.generation);
        let data_file_bytes = fs::metadata(&active_path)?.len();
        let records = self.unacked_records()?;
        Ok(QueueStats {
            pending_records: records.len() as u64,
            pending_bytes: retained_size(&records),
            data_file_bytes,
            max_bytes: self.max_bytes,
            max_age_hours: self.max_age_hours,
        })
    }

    fn read_checkpoint(&self) -> Result<QueueCheckpoint> {
        let raw = fs::read_to_string(&self.ack_path).with_context(|| {
            format!(
                "failed to read collector queue ack '{}'",
                self.ack_path.display()
            )
        })?;
        let trimmed = raw.trim();
        if let Ok(offset) = trimmed.parse::<u64>() {
            // Compatibility with pre-generation queues: a bare integer is a
            // generation-zero byte offset in legacy queue.dat.
            return Ok(QueueCheckpoint::legacy(offset));
        }
        let checkpoint: QueueCheckpoint = serde_json::from_str(trimmed).with_context(|| {
            format!(
                "collector queue ack '{}' is corrupt; refusing to invent a checkpoint",
                self.ack_path.display()
            )
        })?;
        if checkpoint.version != 2 {
            anyhow::bail!(
                "collector queue checkpoint version {} is unsupported",
                checkpoint.version
            );
        }
        Ok(checkpoint)
    }

    fn read_ack(&self) -> Result<u64> {
        Ok(self.read_checkpoint()?.offset)
    }

    fn write_ack_for_generation(&self, generation: u64, offset: u64) -> Result<()> {
        let checkpoint = self.read_checkpoint()?;
        if checkpoint.generation != generation {
            anyhow::bail!(
                "collector queue batch generation {} is stale; active generation is {} (offset retained)",
                generation,
                checkpoint.generation
            );
        }
        if offset < checkpoint.offset {
            anyhow::bail!(
                "collector queue acknowledgement moved backwards from {} to {}; retained for operator inspection",
                checkpoint.offset,
                offset
            );
        }
        let active_path = self.data_path_for_generation(checkpoint.generation);
        let data_len = fs::metadata(&active_path)?.len();
        if offset > data_len {
            anyhow::bail!(
                "collector queue acknowledgement offset {offset} exceeds generation {generation} data length {data_len}"
            );
        }
        self.write_checkpoint(QueueCheckpoint {
            version: 2,
            generation,
            offset,
        })
    }

    fn write_checkpoint(&self, checkpoint: QueueCheckpoint) -> Result<()> {
        // Atomic checkpoint publication: a crash must expose either the old
        // or new checkpoint, never a half-written JSON object. Because compacted
        // data lives in a generationed file, a checkpoint always names the exact
        // data generation to which its byte offset belongs.
        let tmp_path = self.ack_path.with_extension("ack.tmp");
        {
            let mut tmp = File::create(&tmp_path).with_context(|| {
                format!(
                    "failed to create collector queue ack checkpoint '{}'",
                    tmp_path.display()
                )
            })?;
            tmp.write_all(&serde_json::to_vec(&checkpoint)?)?;
            tmp.write_all(b"\n")?;
            tmp.sync_all()?;
        }
        fs::rename(&tmp_path, &self.ack_path).with_context(|| {
            format!(
                "failed to publish collector queue ack '{}'",
                self.ack_path.display()
            )
        })?;
        sync_parent_dir(&self.ack_path)
    }

    fn is_expired(&self, enqueued_at_ns: i64) -> bool {
        if self.max_age_hours == 0 {
            return false;
        }
        let max_age_ns = self.max_age_hours.saturating_mul(3_600_000_000_000);
        let age_ns = now_unix_ns().saturating_sub(enqueued_at_ns);
        age_ns as u64 > max_age_ns
    }
}

#[derive(Clone)]
struct RawQueuedRecord {
    enqueued_at_ns: i64,
    payload: Vec<u8>,
    update: ProtoTelemetryIngestUpdate,
    next_offset: u64,
}

fn sync_parent_dir(path: &Path) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .with_context(|| format!("failed to sync queue directory '{}'", parent.display()))
}

fn read_record(file: &mut File, offset: u64) -> Result<Option<RawQueuedRecord>> {
    let file_len = file.metadata()?.len();
    if offset >= file_len {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(offset))?;

    let mut len_bytes = [0_u8; 4];
    if !read_part_or_truncate_tail(file, &mut len_bytes, offset)? {
        return Ok(None);
    }
    let raw_len = u32::from_le_bytes(len_bytes);
    let v2 = (raw_len & QUEUE_RECORD_V2_FLAG) != 0;
    let payload_len = (raw_len & !QUEUE_RECORD_V2_FLAG) as usize;
    if payload_len == 0 || payload_len > crate::observation::MAX_OBSERVATION_RECORD_BYTES {
        anyhow::bail!(
            "collector queue record at offset {offset} has invalid payload length {payload_len}; refusing to treat corruption as a checkpointable empty queue"
        );
    }

    let mut enqueued_bytes = [0_u8; 8];
    if !read_part_or_truncate_tail(file, &mut enqueued_bytes, offset)? {
        return Ok(None);
    }
    let enqueued_at_ns = i64::from_le_bytes(enqueued_bytes);

    let mut checksum_bytes = [0_u8; 8];
    if v2 && !read_part_or_truncate_tail(file, &mut checksum_bytes, offset)? {
        return Ok(None);
    }

    let mut payload = vec![0_u8; payload_len];
    if !read_part_or_truncate_tail(file, &mut payload, offset)? {
        return Ok(None);
    }
    if v2 {
        let expected = u64::from_le_bytes(checksum_bytes);
        let actual = queue_record_checksum(enqueued_at_ns, &payload);
        if expected != actual {
            anyhow::bail!(
                "collector queue record at offset {offset} failed checksum verification; refusing to project or skip corrupt evidence"
            );
        }
    }

    let update = ProtoTelemetryIngestUpdate::decode(payload.as_slice()).with_context(|| {
        format!("failed to decode collector queue protobuf record at offset {offset}")
    })?;
    let header_bytes = if v2 {
        QUEUE_RECORD_HEADER_BYTES
    } else {
        QUEUE_RECORD_HEADER_BYTES_LEGACY
    };
    let next_offset = offset + header_bytes + payload_len as u64;

    Ok(Some(RawQueuedRecord {
        enqueued_at_ns,
        payload,
        update,
        next_offset,
    }))
}

fn read_part_or_truncate_tail(file: &mut File, buf: &mut [u8], record_start: u64) -> Result<bool> {
    let mut read = 0_usize;
    while read < buf.len() {
        match file.read(&mut buf[read..]) {
            Ok(0) => {
                // A short trailing frame is the expected process-crash shape:
                // the append was never positively acknowledged, so recovery
                // exposes exactly the durable prefix and drops the torn tail.
                file.set_len(record_start)?;
                return Ok(false);
            }
            Ok(n) => read += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(true)
}

fn queue_record_checksum(enqueued_at_ns: i64, payload: &[u8]) -> u64 {
    // FNV-1a over the immutable record content. This is corruption detection,
    // not a security authenticator; transport/source authenticity remains at
    // the authenticated ingest boundary.
    let mut hash = 0xcbf29ce484222325_u64;
    for byte in enqueued_at_ns.to_le_bytes().iter().chain(payload.iter()) {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn write_record_payload(file: &mut File, enqueued_at_ns: i64, payload: &[u8]) -> Result<()> {
    let encoded_len = (payload.len() as u32) | QUEUE_RECORD_V2_FLAG;
    file.write_all(&encoded_len.to_le_bytes())?;
    file.write_all(&enqueued_at_ns.to_le_bytes())?;
    file.write_all(&queue_record_checksum(enqueued_at_ns, payload).to_le_bytes())?;
    file.write_all(payload)?;
    Ok(())
}

fn write_raw_record(file: &mut File, record: &RawQueuedRecord) -> Result<()> {
    write_record_payload(file, record.enqueued_at_ns, &record.payload)
}

fn retained_size(records: &[RawQueuedRecord]) -> u64 {
    records
        .iter()
        .map(|record| QUEUE_RECORD_HEADER_BYTES + record.payload.len() as u64)
        .sum()
}

fn log_queue_stats(collector_id: &str, stats: &QueueStats) {
    metrics::gauge!("bonsai_collector_queue_depth", "collector_id" => collector_id.to_string())
        .set(stats.pending_records as f64);

    let utilization = if stats.max_bytes > 0 {
        stats.data_file_bytes as f64 / stats.max_bytes as f64
    } else {
        0.0
    };
    if stats.max_bytes > 0 && utilization >= 0.80 {
        warn!(
            %collector_id,
            pending_records = stats.pending_records,
            pending_bytes = stats.pending_bytes,
            data_file_bytes = stats.data_file_bytes,
            max_bytes = stats.max_bytes,
            max_age_hours = stats.max_age_hours,
            utilization,
            "collector queue nearing max_bytes"
        );
    } else {
        info!(
            %collector_id,
            pending_records = stats.pending_records,
            pending_bytes = stats.pending_bytes,
            data_file_bytes = stats.data_file_bytes,
            max_bytes = stats.max_bytes,
            max_age_hours = stats.max_age_hours,
            "collector queue status"
        );
    }
}

/// Reads the resident set size of the current process in bytes.
/// Uses /proc/self/status on Linux. Returns 0 on unsupported platforms.
fn read_process_memory_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if line.starts_with("VmRSS:") {
                    let kb: u64 = line
                        .split_whitespace()
                        .nth(1)
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    return kb * 1024;
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(i64::MAX as u128) as i64
}

#[derive(Default)]
struct CompressionStats {
    messages: u64,
    uncompressed_bytes: usize,
    framed_batch: Vec<u8>,
}

impl CompressionStats {
    fn observe(&mut self, collector_id: &str, update: &ProtoTelemetryIngestUpdate) {
        self.messages += 1;
        self.uncompressed_bytes += update.encoded_len();
        if let Err(error) = update.encode_length_delimited(&mut self.framed_batch) {
            warn!(%collector_id, %error, "failed to encode ingest update for compression estimate");
            return;
        }

        if self.messages >= COMPRESSION_STATS_INTERVAL {
            self.log_and_reset(collector_id);
        }
    }

    fn log_and_reset(&mut self, collector_id: &str) {
        if self.framed_batch.is_empty() {
            self.reset();
            return;
        }

        match zstd_size(&self.framed_batch) {
            Ok(compressed_bytes) if compressed_bytes > 0 => {
                let compression_ratio = self.uncompressed_bytes as f64 / compressed_bytes as f64;
                let reduction_percent =
                    100.0 * (1.0 - compressed_bytes as f64 / self.uncompressed_bytes as f64);
                info!(
                    %collector_id,
                    compression = "zstd",
                    messages = self.messages,
                    uncompressed_bytes = self.uncompressed_bytes,
                    estimated_compressed_bytes = compressed_bytes,
                    compression_ratio,
                    reduction_percent,
                    "collector ingest compression estimate"
                );
            }
            Ok(_) => {}
            Err(error) => {
                warn!(%collector_id, %error, "failed to estimate ingest zstd compression");
            }
        }
        self.reset();
    }

    fn reset(&mut self) {
        self.messages = 0;
        self.uncompressed_bytes = 0;
        self.framed_batch.clear();
    }
}

fn zstd_size(bytes: &[u8]) -> Result<usize> {
    Ok(zstd::bulk::compress(bytes, 3)
        .context("failed to estimate zstd-compressed ingest batch")?
        .len())
}

#[cfg(test)]
mod tests {
    use prost::Message;
    use serde_json::json;

    use super::{
        CollectorQueue, RawQueuedRecord, client_tls_config, connect_core_channel,
        create_ingest_client, drain_queue_to_core, ingest_update_to_telemetry, queue_bus_updates,
        telemetry_to_ingest_update, zstd_size,
    };
    use crate::config::{
        CollectorFilterConfig, CollectorQueueConfig, RuntimeConfig, RuntimeTlsConfig,
    };
    use crate::event_bus::InProcessBus;
    use crate::telemetry::TelemetryUpdate;
    use std::time::Duration;

    #[test]
    fn telemetry_ingest_proto_round_trips_msgpack_payload() {
        let update = TelemetryUpdate {
            plan_id: String::new(),
            session_id: String::new(),
            source_protocol: String::new(),
            gnmi_path: Vec::new(),
            is_delete: false,
            collector_id: String::new(),
            target: "10.0.0.1:57400".to_string(),
            vendor: "nokia_srl".to_string(),
            hostname: "srl1".to_string(),
            role: String::new(),
            site: String::new(),
            timestamp_ns: 123,
            path: "interface[name=ethernet-1/1]/statistics".to_string(),
            value: json!({"in-packets": "42"}),

            metric_authority: None,
            critical_observation: None,
        };

        let proto = telemetry_to_ingest_update("collector-a", &update).unwrap();
        assert_eq!(proto.collector_id, "collector-a");
        assert!(!proto.value_msgpack.is_empty());

        let round_trip = ingest_update_to_telemetry(proto).unwrap();
        assert_eq!(round_trip.target, update.target);
        assert_eq!(round_trip.vendor, update.vendor);
        assert_eq!(round_trip.hostname, update.hostname);
        assert_eq!(round_trip.timestamp_ns, update.timestamp_ns);
        assert_eq!(round_trip.path, update.path);
        assert_eq!(round_trip.value, update.value);
    }

    #[test]
    fn telemetry_ingest_msgpack_counter_payload_is_smaller_than_json_baseline() {
        let mut msgpack_wire_bytes = 0;
        let mut json_wire_bytes = 0;
        let mut msgpack_payload_bytes = 0;
        let mut json_payload_bytes = 0;

        for index in 0_u64..1_000 {
            let update = TelemetryUpdate {
                plan_id: String::new(),
                session_id: String::new(),
                source_protocol: String::new(),
                gnmi_path: Vec::new(),
                is_delete: false,
                collector_id: String::new(),
                target: "10.0.0.1:57400".to_string(),
                vendor: "nokia_srl".to_string(),
                hostname: "srl1".to_string(),
                role: String::new(),
                site: String::new(),
                timestamp_ns: 1_777_777_000_000_000_000 + index as i64,
                path: "interfaces/interface[name=ethernet-1/1]/state/counters/in-octets"
                    .to_string(),
                value: json!(1_234_567_890_123_456_789_u64 + index),

                metric_authority: None,
                critical_observation: None,
            };

            let proto = telemetry_to_ingest_update("collector-a", &update).unwrap();
            let json_payload = serde_json::to_vec(&update.value).unwrap();

            msgpack_wire_bytes += proto.encoded_len();
            msgpack_payload_bytes += proto.value_msgpack.len();
            json_payload_bytes += json_payload.len();

            let mut old_json_proto = proto.clone();
            old_json_proto.value_msgpack.clear();
            json_wire_bytes +=
                old_json_proto.encoded_len() + len_delimited_field_size(7, json_payload.len());
        }

        let payload_reduction = 1.0 - (msgpack_payload_bytes as f64 / json_payload_bytes as f64);
        assert!(
            payload_reduction >= 0.30,
            "expected MessagePack counter payloads to be at least 30% smaller; json={json_payload_bytes}, msgpack={msgpack_payload_bytes}, reduction={payload_reduction:.2}"
        );
        assert!(
            msgpack_wire_bytes < json_wire_bytes,
            "expected MessagePack ingest wire bytes to be smaller; json={json_wire_bytes}, msgpack={msgpack_wire_bytes}"
        );
    }

    #[test]
    fn telemetry_ingest_zstd_estimate_reduces_repetitive_batch() {
        let mut batch = Vec::new();
        let mut uncompressed_bytes = 0;

        for index in 0_i64..1_000 {
            let update = TelemetryUpdate {
                plan_id: String::new(),
                session_id: String::new(),
                source_protocol: String::new(),
                gnmi_path: Vec::new(),
                is_delete: false,
                collector_id: String::new(),
                target: "10.0.0.1:57400".to_string(),
                vendor: "nokia_srl".to_string(),
                hostname: "srl1".to_string(),
                role: String::new(),
                site: String::new(),
                timestamp_ns: 1_777_777_000_000_000_000 + index,
                path: "interface[name=ethernet-1/1]/statistics".to_string(),
                value: json!({
                    "in-octets": 1_234_567_890_i64 + index,
                    "out-octets": 9_876_543_210_i64 + index,
                    "in-packets": 44_000_i64 + index,
                    "out-packets": 55_000_i64 + index
                }),

                metric_authority: None,
                critical_observation: None,
            };
            let proto = telemetry_to_ingest_update("collector-a", &update).unwrap();
            uncompressed_bytes += proto.encoded_len();
            proto.encode_length_delimited(&mut batch).unwrap();
        }

        let compressed_bytes = zstd_size(&batch).unwrap();
        let reduction = 1.0 - (compressed_bytes as f64 / uncompressed_bytes as f64);
        assert!(
            reduction >= 0.40,
            "expected zstd to reduce repetitive ingest batch by at least 40%; raw={uncompressed_bytes}, zstd={compressed_bytes}, reduction={reduction:.2}"
        );
    }

    #[test]
    fn collector_queue_replays_after_restart_and_ack() {
        let tempdir = tempfile::tempdir().unwrap();
        let queue = CollectorQueue::open(queue_config(tempdir.path(), 10_000, 24)).unwrap();
        let first = sample_proto("collector-a", 1);
        let second = sample_proto("collector-a", 2);

        queue.append(first.clone(), "collector-a").unwrap();
        queue.append(second.clone(), "collector-a").unwrap();
        drop(queue);

        let reopened = CollectorQueue::open(queue_config(tempdir.path(), 10_000, 24)).unwrap();
        let batch = reopened.next_batch("collector-a").unwrap();

        assert_eq!(batch.records.len(), 2);
        assert_eq!(batch.records[0].update.timestamp_ns, first.timestamp_ns);
        assert_eq!(batch.records[1].update.timestamp_ns, second.timestamp_ns);

        reopened
            .ack(
                batch.generation,
                batch.records.last().unwrap().next_offset,
                "collector-a",
            )
            .unwrap();
        assert_eq!(reopened.stats().unwrap().pending_records, 0);
    }

    #[test]
    fn collector_queue_retention_drops_expired_and_oversized_records() {
        let tempdir = tempfile::tempdir().unwrap();
        let mut queue = CollectorQueue::open(queue_config(tempdir.path(), 180, 1)).unwrap();
        let old = sample_proto("collector-a", 1);
        let fresh_a = sample_proto("collector-a", 2);
        let fresh_b = sample_proto("collector-a", 3);

        {
            let inner = queue.inner.get_mut().unwrap();
            let old_payload = old.encode_to_vec();
            let fresh_a_payload = fresh_a.encode_to_vec();
            let fresh_b_payload = fresh_b.encode_to_vec();
            let very_old = super::now_unix_ns() - 2 * 3_600_000_000_000_i64;
            let now = super::now_unix_ns();
            inner
                .rewrite_records(&[
                    raw_record(old, old_payload, very_old),
                    raw_record(fresh_a.clone(), fresh_a_payload, now),
                    raw_record(fresh_b.clone(), fresh_b_payload, now),
                ])
                .unwrap();
        }

        let batch = queue.next_batch("collector-a").unwrap();

        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.records[0].update.timestamp_ns, fresh_b.timestamp_ns);
    }

    #[test]
    fn expired_record_hole_does_not_advance_checkpoint_past_pending_prefix() {
        let tempdir = tempfile::tempdir().unwrap();
        let mut queue = CollectorQueue::open(queue_config(tempdir.path(), 100_000, 1)).unwrap();
        let valid_a = sample_proto("collector-a", 11);
        let expired_b = sample_proto("collector-a", 12);
        let valid_c = sample_proto("collector-a", 13);
        let now = super::now_unix_ns();
        let expired = now - 2 * 3_600_000_000_000_i64;
        {
            let inner = queue.inner.get_mut().unwrap();
            inner
                .rewrite_records(&[
                    raw_record(valid_a.clone(), valid_a.encode_to_vec(), now),
                    raw_record(expired_b.clone(), expired_b.encode_to_vec(), expired),
                    raw_record(valid_c.clone(), valid_c.encode_to_vec(), now),
                ])
                .unwrap();
        }

        // Exercise the checkpoint scanner directly. Public next_batch first
        // runs retention enforcement; the hole can still occur when expiry
        // happens between enforcement and batch assembly, which is the race
        // this regression closes.
        let batch = {
            let mut inner = queue.inner.lock().unwrap();
            inner.next_batch(10, "collector-a").unwrap()
        };
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.records[0].update.timestamp_ns, valid_a.timestamp_ns);
        let ack = {
            let inner = queue.inner.lock().unwrap();
            inner.read_ack().unwrap()
        };
        assert_eq!(ack, 0, "expired hole must not commit past pending record A");
    }

    #[test]
    fn corrupt_ack_checkpoint_fails_closed_instead_of_resetting_to_zero() {
        let tempdir = tempfile::tempdir().unwrap();
        let queue = CollectorQueue::open(queue_config(tempdir.path(), 100_000, 1)).unwrap();
        queue
            .append(sample_proto("collector-a", 21), "collector-a")
            .unwrap();
        std::fs::write(tempdir.path().join("queue.ack"), "not-an-offset").unwrap();
        assert!(queue.next_batch("collector-a").is_err());
    }

    #[test]
    fn generationed_compaction_rejects_stale_batch_acknowledgement() {
        let tempdir = tempfile::tempdir().unwrap();
        let queue = CollectorQueue::open(queue_config(tempdir.path(), 100_000, 24)).unwrap();
        queue
            .append(sample_proto("collector-a", 41), "collector-a")
            .unwrap();
        queue
            .append(sample_proto("collector-a", 42), "collector-a")
            .unwrap();
        let batch = queue.next_batch("collector-a").unwrap();
        assert_eq!(batch.records.len(), 2);
        let stale_generation = batch.generation;
        let stale_offset = batch.records[0].next_offset;
        queue
            .ack(
                stale_generation,
                batch.records[1].next_offset,
                "collector-a",
            )
            .unwrap();
        assert_eq!(queue.stats().unwrap().pending_records, 0);

        let error = queue
            .ack(stale_generation, stale_offset, "collector-a")
            .expect_err(
                "an outstanding older-generation batch must not acknowledge the compacted queue",
            );
        assert!(error.to_string().contains("stale"), "{error}");
    }

    #[test]
    fn orphaned_rewritten_generation_is_ignored_until_checkpoint_publication() {
        let tempdir = tempfile::tempdir().unwrap();
        let queue = CollectorQueue::open(queue_config(tempdir.path(), 100_000, 24)).unwrap();
        let first = sample_proto("collector-a", 43);
        let second = sample_proto("collector-a", 44);
        queue.append(first.clone(), "collector-a").unwrap();
        queue.append(second.clone(), "collector-a").unwrap();
        let batch = queue.next_batch("collector-a").unwrap();
        queue
            .ack(
                batch.generation,
                batch.records[0].next_offset,
                "collector-a",
            )
            .unwrap();
        let checkpoint = {
            let inner = queue.inner.lock().unwrap();
            inner.read_checkpoint().unwrap()
        };
        assert!(checkpoint.generation >= 1);

        // Simulate crash debris: a fully written next generation existed, but
        // the checkpoint never published it. Recovery must continue from the
        // old checkpointed generation rather than treating crash debris as input.
        let orphan_path = tempdir
            .path()
            .join(format!("queue-{:016}.dat", checkpoint.generation + 1));
        std::fs::write(&orphan_path, b"orphaned crash debris").unwrap();
        // A partially written temporary generation is crash debris as well;
        // recovery must never scan it as queue input.
        std::fs::write(
            tempdir
                .path()
                .join(format!("queue-{:016}.dat.tmp", checkpoint.generation + 2)),
            b"partial temporary generation",
        )
        .unwrap();
        drop(queue);

        let reopened = CollectorQueue::open(queue_config(tempdir.path(), 100_000, 24)).unwrap();
        let replay = reopened.next_batch("collector-a").unwrap();
        assert_eq!(replay.generation, checkpoint.generation);
        assert_eq!(replay.records.len(), 1);
        assert_eq!(replay.records[0].update.timestamp_ns, second.timestamp_ns);
    }

    #[test]
    fn missing_checkpointed_generation_fails_closed() {
        let tempdir = tempfile::tempdir().unwrap();
        let queue = CollectorQueue::open(queue_config(tempdir.path(), 100_000, 24)).unwrap();
        queue
            .append(sample_proto("collector-a", 45), "collector-a")
            .unwrap();
        let batch = queue.next_batch("collector-a").unwrap();
        queue
            .ack(
                batch.generation,
                batch.records[0].next_offset,
                "collector-a",
            )
            .unwrap();
        let generation = {
            let inner = queue.inner.lock().unwrap();
            inner.read_checkpoint().unwrap().generation
        };
        drop(queue);
        std::fs::remove_file(tempdir.path().join(format!("queue-{generation:016}.dat"))).unwrap();
        let error = match CollectorQueue::open(queue_config(tempdir.path(), 100_000, 24)) {
            Ok(_) => panic!("missing checkpointed generation must not become an empty queue"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("missing generation"), "{error}");
    }

    #[test]
    fn torn_final_record_is_not_interpreted_as_valid() {
        let tempdir = tempfile::tempdir().unwrap();
        let queue = CollectorQueue::open(queue_config(tempdir.path(), 100_000, 24)).unwrap();
        let valid = sample_proto("collector-a", 46);
        queue.append(valid.clone(), "collector-a").unwrap();
        let valid_len = std::fs::metadata(tempdir.path().join("queue.dat"))
            .unwrap()
            .len();
        // Crash shape: the next frame length is complete but the payload is absent.
        let mut torn = (10_u32 | super::QUEUE_RECORD_V2_FLAG)
            .to_le_bytes()
            .to_vec();
        torn.extend_from_slice(&super::now_unix_ns().to_le_bytes()[..4]);
        let mut data = std::fs::read(tempdir.path().join("queue.dat")).unwrap();
        data.extend_from_slice(&torn);
        std::fs::write(tempdir.path().join("queue.dat"), data).unwrap();

        let batch = queue.next_batch("collector-a").unwrap();
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.records[0].update.timestamp_ns, valid.timestamp_ns);
        assert_eq!(
            std::fs::metadata(tempdir.path().join("queue.dat"))
                .unwrap()
                .len(),
            valid_len,
            "only the unacknowledged torn tail may be truncated"
        );
    }

    #[test]
    fn checksum_corruption_fails_closed_instead_of_becoming_empty_queue() {
        let tempdir = tempfile::tempdir().unwrap();
        let queue = CollectorQueue::open(queue_config(tempdir.path(), 100_000, 24)).unwrap();
        queue
            .append(sample_proto("collector-a", 47), "collector-a")
            .unwrap();
        let path = tempdir.path().join("queue.dat");
        let mut data = std::fs::read(&path).unwrap();
        // v2 header is length+timestamp+checksum (16 bytes); flip the first payload byte.
        data[super::QUEUE_RECORD_HEADER_BYTES as usize] ^= 0x5a;
        std::fs::write(&path, data).unwrap();
        let error = match queue.next_batch("collector-a") {
            Ok(_) => panic!("checksum corruption must fail closed"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("checksum"), "{error}");
    }

    #[test]
    fn legacy_generation_zero_queue_remains_readable_and_migrates_on_ack() {
        let tempdir = tempfile::tempdir().unwrap();
        let data_path = tempdir.path().join("queue.dat");
        let update = sample_proto("collector-a", 48);
        let payload = update.encode_to_vec();
        let mut legacy = Vec::new();
        legacy.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        legacy.extend_from_slice(&super::now_unix_ns().to_le_bytes());
        legacy.extend_from_slice(&payload);
        std::fs::write(&data_path, legacy).unwrap();
        std::fs::write(tempdir.path().join("queue.ack"), b"0").unwrap();

        let queue = CollectorQueue::open(queue_config(tempdir.path(), 100_000, 24)).unwrap();
        let batch = queue.next_batch("collector-a").unwrap();
        assert_eq!(batch.generation, 0);
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.records[0].update.timestamp_ns, update.timestamp_ns);
        queue
            .ack(
                batch.generation,
                batch.records[0].next_offset,
                "collector-a",
            )
            .unwrap();
        assert_eq!(queue.stats().unwrap().pending_records, 0);
        let checkpoint = {
            let inner = queue.inner.lock().unwrap();
            inner.read_checkpoint().unwrap()
        };
        assert!(checkpoint.generation >= 1);
        assert!(
            tempdir
                .path()
                .join(format!("queue-{:016}.dat", checkpoint.generation))
                .exists()
        );
    }

    #[test]
    fn expired_critical_observation_is_retained_and_forwarded() {
        let tempdir = tempfile::tempdir().unwrap();
        let mut queue = CollectorQueue::open(queue_config(tempdir.path(), 100_000, 1)).unwrap();
        let mut critical = sample_proto("collector-a", 49);
        critical.observation_class = crate::observation::CLASS_INTERFACE_OPER_STATE.to_string();
        critical.observation_id = "obs-critical-expired".to_string();
        let ordinary = sample_proto("collector-a", 50);
        let expired = super::now_unix_ns() - 2 * 3_600_000_000_000_i64;
        {
            let inner = queue.inner.get_mut().unwrap();
            inner
                .rewrite_records(&[
                    raw_record(critical.clone(), critical.encode_to_vec(), expired),
                    raw_record(ordinary.clone(), ordinary.encode_to_vec(), expired),
                ])
                .unwrap();
        }
        let batch = queue.next_batch("collector-a").unwrap();
        assert_eq!(batch.records.len(), 1);
        assert_eq!(
            batch.records[0].update.observation_id,
            "obs-critical-expired"
        );
    }

    #[test]
    fn critical_append_is_backpressured_at_configured_byte_bound() {
        let tempdir = tempfile::tempdir().unwrap();
        let probe = sample_proto("collector-a", 31);
        let mut critical = probe.clone();
        critical.observation_class = crate::observation::CLASS_INTERFACE_OPER_STATE.to_string();
        critical.observation_id = "obs-1".to_string();
        let record_bytes = critical.encode_to_vec().len() as u64 + super::QUEUE_RECORD_HEADER_BYTES;
        let queue = CollectorQueue::open(queue_config(tempdir.path(), record_bytes, 1)).unwrap();
        queue.append_critical(critical, "collector-a").unwrap();

        let mut second = sample_proto("collector-a", 32);
        second.observation_class = crate::observation::CLASS_INTERFACE_OPER_STATE.to_string();
        second.observation_id = "obs-2".to_string();
        let error = queue
            .append_critical(second, "collector-a")
            .expect_err("critical admission must fail at configured queue bound");
        assert!(error.to_string().contains("byte limit exhausted"));
        assert_eq!(queue.stats().unwrap().pending_records, 1);
    }

    fn critical_oper_update(state: &str) -> TelemetryUpdate {
        TelemetryUpdate {
            plan_id: "plan-a".to_string(),
            session_id: "session-a".to_string(),
            source_protocol: "gnmi".to_string(),
            gnmi_path: Vec::new(),
            is_delete: false,
            collector_id: String::new(),
            target: "192.0.2.10:57400".to_string(),
            vendor: "nokia_srl".to_string(),
            hostname: "leaf-a".to_string(),
            role: String::new(),
            site: String::new(),
            timestamp_ns: 42,
            path: "interface[name=ethernet-1/1]".to_string(),
            value: json!({"oper-state": state}),

            metric_authority: None,
            critical_observation: None,
        }
    }

    #[test]
    fn collector_epoch_allocation_is_restart_ordered_and_fails_closed_on_corruption() {
        let tempdir = tempfile::tempdir().unwrap();
        let first = super::allocate_collector_epoch(tempdir.path()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1));
        let second = super::allocate_collector_epoch(tempdir.path()).unwrap();
        assert_eq!(first.len(), 20);
        assert_eq!(second.len(), 20);
        assert!(
            first
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert!(
            first < second,
            "restart epochs must remain lexicographically ordered: {first} !< {second}"
        );
        std::fs::write(tempdir.path().join("collector-epoch.json"), b"corrupt").unwrap();
        assert!(super::allocate_collector_epoch(tempdir.path()).is_err());
    }

    #[tokio::test]
    async fn critical_admission_journals_observation_before_bus_fanout() {
        let tempdir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(tempdir.path(), 100_000, 1)).unwrap(),
        );
        let bus = crate::event_bus::InProcessBus::new(16);
        super::CriticalObservationAdmission::install(
            &bus,
            std::sync::Arc::clone(&queue),
            "collector-a",
        )
        .unwrap();

        let outcome = bus.publish(critical_oper_update("down"));
        assert_eq!(outcome, crate::event_bus::PublishOutcome::Enqueued);
        let batch = queue.next_batch("collector-a").unwrap();
        assert_eq!(batch.records.len(), 1);
        let wire = &batch.records[0].update;
        assert_eq!(
            wire.observation_class,
            crate::observation::CLASS_INTERFACE_OPER_STATE
        );
        assert!(!wire.observation_id.is_empty());
        assert!(!wire.collector_epoch.is_empty());
        assert_eq!(wire.collector_sequence, 1);
        assert!(wire.collector_received_at_ns > 0);
        assert_eq!(wire.event_time_quality, "source_reported_unverified");
    }

    #[tokio::test]
    async fn failed_critical_admission_does_not_publish_through_broadcast_tap() {
        let tempdir = tempfile::tempdir().unwrap();
        let queue =
            std::sync::Arc::new(CollectorQueue::open(queue_config(tempdir.path(), 1, 1)).unwrap());
        let bus = crate::event_bus::InProcessBus::new(16);
        super::CriticalObservationAdmission::install(
            &bus,
            std::sync::Arc::clone(&queue),
            "collector-a",
        )
        .unwrap();
        let mut tap = bus.subscribe();

        let outcome = bus.publish(critical_oper_update("down"));
        assert_eq!(outcome, crate::event_bus::PublishOutcome::AdmissionFailed);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), tap.recv())
                .await
                .is_err(),
            "failed durable admission must not leak through the broadcast tap"
        );
        assert_eq!(queue.stats().unwrap().pending_records, 0);
    }

    #[tokio::test]
    async fn critical_admission_assigns_monotonic_positions_across_updates() {
        let tempdir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(tempdir.path(), 100_000, 1)).unwrap(),
        );
        let bus = crate::event_bus::InProcessBus::new(16);
        super::CriticalObservationAdmission::install(
            &bus,
            std::sync::Arc::clone(&queue),
            "collector-a",
        )
        .unwrap();
        assert_eq!(
            bus.publish(critical_oper_update("up")),
            crate::event_bus::PublishOutcome::Enqueued
        );
        assert_eq!(
            bus.publish(critical_oper_update("down")),
            crate::event_bus::PublishOutcome::Enqueued
        );
        let batch = queue.next_batch("collector-a").unwrap();
        assert_eq!(batch.records.len(), 2);
        assert_eq!(batch.records[0].update.collector_sequence, 1);
        assert_eq!(batch.records[1].update.collector_sequence, 2);
        assert_eq!(
            batch.records[0].update.collector_epoch,
            batch.records[1].update.collector_epoch
        );
        assert_ne!(
            batch.records[0].update.observation_id,
            batch.records[1].update.observation_id
        );
    }

    #[tokio::test]
    async fn critical_admission_control_workload_is_bounded_and_measurable() {
        let tempdir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(tempdir.path(), 10_000_000, 1)).unwrap(),
        );
        let bus = crate::event_bus::InProcessBus::new(1024);
        super::CriticalObservationAdmission::install(
            &bus,
            std::sync::Arc::clone(&queue),
            "collector-a",
        )
        .unwrap();
        let started = std::time::Instant::now();
        let before_rss = super::read_process_memory_bytes();
        for i in 0..200_u64 {
            let mut update = critical_oper_update(if i % 2 == 0 { "up" } else { "down" });
            update.target = format!("192.0.2.{}:57400", 10 + (i % 8));
            update.path = format!("interface[name=ethernet-1/{}]", (i % 16) + 1);
            assert_eq!(
                bus.publish(update),
                crate::event_bus::PublishOutcome::Enqueued
            );
        }
        let elapsed = started.elapsed();
        let stats = queue.stats().unwrap();
        let after_rss = super::read_process_memory_bytes();
        assert_eq!(stats.pending_records, 200);
        println!(
            "critical_control_workload observations=200 elapsed_ms={} append_per_sec={:.1} queue_bytes={} rss_before={} rss_after={}",
            elapsed.as_millis(),
            200.0 / elapsed.as_secs_f64().max(0.000001),
            stats.data_file_bytes,
            before_rss,
            after_rss
        );
    }

    #[test]
    fn forwarder_classification_selects_delete_at_interface_container() {
        let mut update = critical_oper_update("down");
        update.is_delete = true;
        update.value = serde_json::Value::Null;
        assert!(crate::observation::is_critical_interface_oper_observation(
            &update
        ));
    }

    #[test]
    fn collector_tls_config_requires_ca_cert_and_identity() {
        let tls = RuntimeTlsConfig {
            enabled: true,
            ..Default::default()
        };
        let error = client_tls_config(&tls).unwrap_err().to_string();

        assert!(error.contains("runtime.tls.ca_cert"));
    }

    #[tokio::test]
    async fn collector_tls_rejects_http_endpoint_when_enabled() {
        let tls = RuntimeTlsConfig {
            enabled: true,
            ca_cert: Some("missing-ca.pem".to_string()),
            cert: Some("missing-cert.pem".to_string()),
            key: Some("missing-key.pem".to_string()),
            server_name: Some("bonsai-core.local".to_string()),
        };
        let error = connect_core_channel("http://127.0.0.1:50051", &tls)
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("https://"));
    }

    fn len_delimited_field_size(field_number: u32, payload_len: usize) -> usize {
        varint_size(((field_number << 3) | 2) as u64)
            + varint_size(payload_len as u64)
            + payload_len
    }

    fn varint_size(mut value: u64) -> usize {
        let mut size = 1;
        while value >= 0x80 {
            value >>= 7;
            size += 1;
        }
        size
    }

    fn session_bearing_metric_update(
        path: &str,
        value: serde_json::Value,
        timestamp_ns: i64,
        delete: bool,
    ) -> TelemetryUpdate {
        TelemetryUpdate {
            plan_id: "plan-forwarding".to_string(),
            session_id: "session-forwarding".to_string(),
            source_protocol: "gnmi".to_string(),
            gnmi_path: Vec::new(),
            is_delete: delete,
            collector_id: "collector-forwarding".to_string(),
            target: "10.0.0.1:57400".to_string(),
            vendor: "srlinux".to_string(),
            hostname: "srl1".to_string(),
            role: "leaf".to_string(),
            site: "dc-a".to_string(),
            timestamp_ns,
            path: path.to_string(),
            value,
            metric_authority: None,
            critical_observation: None,
        }
    }

    #[tokio::test]
    async fn collector_forwarding_modes_preserve_session_bearing_metric_evidence() {
        for mode in ["raw", "debounced", "summary"] {
            let tempdir = tempfile::tempdir().unwrap();
            let bus = InProcessBus::new(64);
            let queue = std::sync::Arc::new(
                CollectorQueue::open(queue_config(tempdir.path(), 1024 * 1024, 24)).unwrap(),
            );
            let filter = CollectorFilterConfig {
                counter_debounce_secs: 3600,
                counter_forward_mode: mode.to_string(),
                counter_window_secs: 3600,
                counter_flush_idle_secs: 3600,
            };
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let worker = tokio::spawn(queue_bus_updates(
                std::sync::Arc::clone(&bus),
                "collector-forwarding".to_string(),
                std::sync::Arc::clone(&queue),
                filter,
                shutdown_rx,
            ));
            tokio::time::sleep(Duration::from_millis(50)).await;

            let counter_path = "interfaces/interface[name=Ethernet1]/state/counters";
            let speed_path = "interfaces/interface[name=Ethernet1]/ethernet/state";
            for update in [
                session_bearing_metric_update(counter_path, json!({"in-octets": 100}), 1, false),
                // Session-bearing counter evidence must not be debounced or
                // summarized away even when it arrives inside the window.
                session_bearing_metric_update(counter_path, json!({"in-octets": 200}), 2, false),
                session_bearing_metric_update(
                    speed_path,
                    json!({"negotiated-port-speed": "SPEED_1GB"}),
                    3,
                    false,
                ),
                session_bearing_metric_update(
                    "interfaces/interface[name=Ethernet1]/state/counters/in-octets",
                    serde_json::Value::Null,
                    4,
                    true,
                ),
            ] {
                assert_eq!(
                    bus.publish(update),
                    crate::event_bus::PublishOutcome::Enqueued
                );
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = shutdown_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(2), worker).await;
            let batch = queue.next_batch("collector-forwarding").unwrap();
            assert_eq!(
                batch.records.len(),
                4,
                "mode {mode} dropped or transformed session-bearing metric evidence"
            );
            assert!(
                batch.records.iter().all(|record| {
                    record.update.session_id == "session-forwarding"
                        && record.update.plan_id == "plan-forwarding"
                        && record.update.source_protocol == "gnmi"
                }),
                "mode {mode} lost required session provenance: {:?}",
                batch.records.len()
            );
            assert!(
                batch
                    .records
                    .iter()
                    .any(|record| record.update.is_delete
                        && record.update.path.ends_with("in-octets")),
                "mode {mode} did not forward withdrawal evidence"
            );
        }
    }

    fn sample_proto(collector_id: &str, index: i64) -> crate::api::pb::TelemetryIngestUpdate {
        telemetry_to_ingest_update(
            collector_id,
            &TelemetryUpdate {
                plan_id: String::new(),
                session_id: String::new(),
                source_protocol: String::new(),
                gnmi_path: Vec::new(),
                is_delete: false,
                collector_id: String::new(),
                target: "10.0.0.1:57400".to_string(),
                vendor: "nokia_srl".to_string(),
                hostname: "srl1".to_string(),
                role: String::new(),
                site: String::new(),
                timestamp_ns: index,
                path: "interface[name=ethernet-1/1]/statistics".to_string(),
                value: json!({"in-packets": index}),

                metric_authority: None,
                critical_observation: None,
            },
        )
        .unwrap()
    }

    fn queue_config(
        path: &std::path::Path,
        max_bytes: u64,
        max_age_hours: u64,
    ) -> CollectorQueueConfig {
        CollectorQueueConfig {
            path: path.to_string_lossy().into_owned(),
            max_bytes,
            max_age_hours,
            drain_batch_size: 1_000,
            log_interval_seconds: 0,
        }
    }

    fn raw_record(
        update: crate::api::pb::TelemetryIngestUpdate,
        payload: Vec<u8>,
        enqueued_at_ns: i64,
    ) -> RawQueuedRecord {
        RawQueuedRecord {
            enqueued_at_ns,
            payload,
            update,
            next_offset: 0,
        }
    }

    // ── H2: drain_queue_to_core acknowledgement contract ──────────────────
    //
    // The core consumes the ENTIRE client stream before responding, so a
    // received TelemetryIngestResponse means every record in the batch
    // was processed — `accepted` and `rejected` are truthful counts, and
    // the queue may retire the whole batch. These tests run the REAL
    // forwarder against a real (development-compat) core server; only
    // undecodable payloads are rejected there.

    struct DevCore {
        addr: std::net::SocketAddr,
        _dir: tempfile::TempDir,
        _server: tokio::task::JoinHandle<()>,
        // Keeps the never-drained subscriber channel alive for the
        // bus-saturation test; dropping it would close the channel and
        // unblock the router.
        _blocked_rx:
            Option<tokio::sync::mpsc::Receiver<std::sync::Arc<crate::telemetry::TelemetryUpdate>>>,
    }

    async fn start_dev_core() -> DevCore {
        start_dev_core_mode(None, false).await
    }

    /// `bus` injects a custom event bus (e.g. a tiny router with a
    /// permanently-blocked subscriber to force router-queue overload);
    /// `saturate` registers a BlockProducer subscriber that is never
    /// drained.
    async fn start_dev_core_mode(
        bus: Option<std::sync::Arc<InProcessBus>>,
        saturate: bool,
    ) -> DevCore {
        use crate::api::{BonsaiGraphServer, CoreService};
        use crate::assignment::CollectorManager;
        use crate::collector_auth::AuthPolicy;
        use crate::credentials::CredentialVault;
        use crate::event_bus::{InProcessBus, MpscSubscriber, OverflowPolicy};
        use crate::graph::GraphStore;
        use crate::registry::ApiRegistry;
        use crate::sidecar_registry::SidecarRegistry;
        use tokio::net::TcpListener;
        use tokio_stream::wrappers::TcpListenerStream;
        use tonic::transport::Server;

        let dir = tempfile::tempdir().unwrap();
        unsafe { std::env::set_var("BONSAI_DRAIN_TEST_VAULT_PASSPHRASE", "pw") };
        let graph = std::sync::Arc::new(
            GraphStore::open(
                dir.path().join("graph.db").to_str().unwrap(),
                256 * 1024 * 1024,
            )
            .unwrap(),
        );
        let registry = std::sync::Arc::new(
            ApiRegistry::open(dir.path().join("registry.json"), vec![]).unwrap(),
        );
        let credentials = std::sync::Arc::new(
            CredentialVault::open(
                dir.path().join("vault"),
                "BONSAI_DRAIN_TEST_VAULT_PASSPHRASE",
            )
            .unwrap(),
        );
        let bus = bus.unwrap_or_else(|| InProcessBus::new(1024));
        let mut blocked_rx = None;
        if saturate {
            // A subscriber whose queue is never drained: the router
            // blocks on it once its 1-slot queue fills, so the bounded
            // router channel backs up and publish() reports overload.
            let (sub, rx) = MpscSubscriber::new("blocked", 1, OverflowPolicy::BlockProducer);
            bus.add_subscriber(sub).await;
            blocked_rx = Some(rx);
        }
        let manager = std::sync::Arc::new(CollectorManager::new(
            std::sync::Arc::clone(&registry),
            std::sync::Arc::clone(&credentials),
            vec![],
        ));
        let sidecars = std::sync::Arc::new(SidecarRegistry::new(vec![]));
        let svc = CoreService::new(
            graph,
            std::sync::Arc::clone(&registry),
            credentials,
            bus,
            None,
            Some(manager),
            sidecars,
            registry.sqlite_store(),
            None,
            None,
        )
        .with_auth_policy(AuthPolicy::DevelopmentCompat);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            Server::builder()
                .add_service(BonsaiGraphServer::new(svc))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        DevCore {
            addr,
            _dir: dir,
            _server: server,
            _blocked_rx: blocked_rx,
        }
    }

    fn drain_runtime(addr: std::net::SocketAddr) -> RuntimeConfig {
        let mut cfg = RuntimeConfig::default();
        cfg.core_ingest_endpoint = format!("http://{addr}");
        cfg.tls.enabled = false;
        cfg
    }

    /// A permanently-rejected record: msgpack byte 0xc1 is reserved and
    /// fails decode on the core — the record is retired, never retried.
    fn poison_proto(collector_id: &str, index: i64) -> crate::api::pb::TelemetryIngestUpdate {
        let mut u = sample_proto(collector_id, index);
        u.value_msgpack = vec![0xc1];
        u
    }

    async fn wait_queue_drained(queue: &CollectorQueue) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if queue.stats().unwrap().pending_records == 0 {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "queue did not drain: {:?}",
                queue.stats().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test]
    async fn drain_acks_whole_batch_with_interleaved_rejections() {
        let core = start_dev_core().await;
        let dir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(dir.path(), 1_000_000, 24)).unwrap(),
        );
        // Interleaved accepted/rejected records in ONE batch: the core
        // consumes the entire stream before responding, so the whole
        // batch — including the rejected middle record — is processed
        // and retired exactly once.
        for (i, u) in [
            sample_proto("collector-a", 1),
            poison_proto("collector-a", 2),
            sample_proto("collector-a", 3),
            poison_proto("collector-a", 4),
            sample_proto("collector-a", 5),
        ]
        .into_iter()
        .enumerate()
        {
            let _ = i;
            queue.append(u, "collector-a").unwrap();
        }

        let mut client = create_ingest_client(&drain_runtime(core.addr))
            .await
            .unwrap();
        let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        let q = std::sync::Arc::clone(&queue);
        let drain =
            tokio::spawn(
                async move { drain_queue_to_core(&mut client, q, "collector-a", sd_rx).await },
            );
        wait_queue_drained(&queue).await;
        sd_tx.send(true).unwrap();
        drain.await.unwrap().unwrap();
        assert_eq!(queue.stats().unwrap().pending_records, 0);
    }

    #[tokio::test]
    async fn drain_retires_fully_rejected_batch_without_blocking() {
        let core = start_dev_core().await;
        let dir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(dir.path(), 1_000_000, 24)).unwrap(),
        );
        // Entire batch permanently rejected (all poison): retired, not
        // replayed forever — and the NEXT legitimate batch still flows.
        queue
            .append(poison_proto("collector-a", 1), "collector-a")
            .unwrap();
        queue
            .append(poison_proto("collector-a", 2), "collector-a")
            .unwrap();
        queue
            .append(sample_proto("collector-a", 3), "collector-a")
            .unwrap();

        let mut client = create_ingest_client(&drain_runtime(core.addr))
            .await
            .unwrap();
        let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        let q = std::sync::Arc::clone(&queue);
        let drain =
            tokio::spawn(
                async move { drain_queue_to_core(&mut client, q, "collector-a", sd_rx).await },
            );
        wait_queue_drained(&queue).await;
        sd_tx.send(true).unwrap();
        drain.await.unwrap().unwrap();
        assert_eq!(queue.stats().unwrap().pending_records, 0);
    }

    #[tokio::test]
    async fn drain_retains_records_on_retryable_core_failure() {
        let core = start_dev_core().await;
        let dir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(dir.path(), 1_000_000, 24)).unwrap(),
        );
        queue
            .append(sample_proto("collector-a", 1), "collector-a")
            .unwrap();
        queue
            .append(sample_proto("collector-a", 2), "collector-a")
            .unwrap();

        let mut client = create_ingest_client(&drain_runtime(core.addr))
            .await
            .unwrap();
        // Core dies mid-operation: the RPC fails BEFORE a response, so
        // no acknowledgement is written and both records are retained
        // for replay (at-least-once).
        core._server.abort();
        tokio::time::sleep(Duration::from_millis(200)).await;

        let (_sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        let q = std::sync::Arc::clone(&queue);
        let result = tokio::time::timeout(
            Duration::from_secs(15),
            drain_queue_to_core(&mut client, q, "collector-a", sd_rx),
        )
        .await
        .expect("drain must return on core failure, not hang");
        assert!(result.is_err(), "core outage must surface as drain error");
        assert_eq!(
            queue.stats().unwrap().pending_records,
            2,
            "unacknowledged records must survive a failed drain for replay"
        );
    }

    // ── R3: scripted-core drain contract tests ──────────────────────────
    //
    // A minimal BonsaiGraph stub that consumes the whole client stream
    // then returns a SCRIPTED TelemetryIngestResponse — used to prove
    // the collector refuses to acknowledge inconsistent, impossible or
    // protocol-incompatible accounting.

    struct ScriptedCore {
        accepted: u64,
        rejected: u64,
        protocol_version: u32,
        duplicate_already_durable: u64,
        durably_accepted: u64,
        outcomes: Vec<crate::api::pb::TelemetryIngestRecordOutcome>,
        error: String,
        seen: std::sync::Arc<std::sync::Mutex<Vec<crate::api::pb::TelemetryIngestUpdate>>>,
    }

    #[tonic::async_trait]
    impl crate::api::BonsaiGraph for ScriptedCore {
        type RegisterCollectorStream = tokio_stream::wrappers::ReceiverStream<
            std::result::Result<crate::api::pb::AssignmentUpdate, tonic::Status>,
        >;
        type StreamEventsStream = tokio_stream::wrappers::ReceiverStream<
            std::result::Result<crate::api::pb::StateEvent, tonic::Status>,
        >;

        async fn telemetry_ingest(
            &self,
            request: tonic::Request<tonic::Streaming<crate::api::pb::TelemetryIngestUpdate>>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::TelemetryIngestResponse>,
            tonic::Status,
        > {
            let mut stream = request.into_inner();
            while let Some(update) = stream
                .message()
                .await
                .map_err(|e| tonic::Status::unavailable(e.to_string()))?
            {
                self.seen.lock().unwrap().push(update);
            }
            if !self.error.is_empty() {
                return Err(tonic::Status::unavailable(&self.error));
            }
            Ok(tonic::Response::new(
                crate::api::pb::TelemetryIngestResponse {
                    accepted: self.accepted,
                    error: String::new(),
                    protocol_version: self.protocol_version,
                    rejected: self.rejected,
                    duplicate_already_durable: self.duplicate_already_durable,
                    durably_accepted: self.durably_accepted,
                    outcomes: self.outcomes.clone(),
                },
            ))
        }

        // All RPCs other than telemetry_ingest are unused by the drain
        // path — written out explicitly because #[async_trait] cannot
        // desugar async fns emitted by an inner macro_rules! call.
        async fn subscription_lifecycle(
            &self,
            _r: tonic::Request<tonic::Streaming<crate::api::pb::SubscriptionLifecycleEvent>>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::SubscriptionLifecycleResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("subscription_lifecycle"))
        }

        async fn get_leader(
            &self,
            _r: tonic::Request<crate::api::pb::GetLeaderRequest>,
        ) -> std::result::Result<tonic::Response<crate::api::pb::GetLeaderResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("get_leader"))
        }
        async fn register_collector(
            &self,
            _r: tonic::Request<crate::api::pb::CollectorIdentity>,
        ) -> std::result::Result<tonic::Response<Self::RegisterCollectorStream>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("register_collector"))
        }
        async fn heartbeat(
            &self,
            _r: tonic::Request<crate::api::pb::CollectorStats>,
        ) -> std::result::Result<tonic::Response<crate::api::pb::HeartbeatAck>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("heartbeat"))
        }
        async fn poll_yang_discovery_jobs(
            &self,
            _r: tonic::Request<crate::api::pb::PollYangDiscoveryJobsRequest>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::PollYangDiscoveryJobsResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("poll_yang_discovery_jobs"))
        }
        async fn submit_yang_discovery_result(
            &self,
            _r: tonic::Request<crate::api::pb::YangDiscoveryResult>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::YangDiscoveryResultAck>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("submit_yang_discovery_result"))
        }
        async fn query(
            &self,
            _r: tonic::Request<crate::api::pb::QueryRequest>,
        ) -> std::result::Result<tonic::Response<crate::api::pb::QueryResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("query"))
        }
        async fn get_devices(
            &self,
            _r: tonic::Request<crate::api::pb::GetDevicesRequest>,
        ) -> std::result::Result<tonic::Response<crate::api::pb::GetDevicesResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("get_devices"))
        }
        async fn get_interfaces(
            &self,
            _r: tonic::Request<crate::api::pb::GetInterfacesRequest>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::GetInterfacesResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("get_interfaces"))
        }
        async fn get_bgp_neighbors(
            &self,
            _r: tonic::Request<crate::api::pb::GetBgpNeighborsRequest>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::GetBgpNeighborsResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("get_bgp_neighbors"))
        }
        async fn get_topology(
            &self,
            _r: tonic::Request<crate::api::pb::GetTopologyRequest>,
        ) -> std::result::Result<tonic::Response<crate::api::pb::GetTopologyResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("get_topology"))
        }
        async fn list_managed_devices(
            &self,
            _r: tonic::Request<crate::api::pb::ListManagedDevicesRequest>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::ListManagedDevicesResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("list_managed_devices"))
        }
        async fn add_device(
            &self,
            _r: tonic::Request<crate::api::pb::AddDeviceRequest>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::DeviceMutationResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("add_device"))
        }
        async fn update_device(
            &self,
            _r: tonic::Request<crate::api::pb::UpdateDeviceRequest>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::DeviceMutationResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("update_device"))
        }
        async fn remove_device(
            &self,
            _r: tonic::Request<crate::api::pb::RemoveDeviceRequest>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::DeviceMutationResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("remove_device"))
        }
        async fn discover_device(
            &self,
            _r: tonic::Request<crate::api::pb::DiscoverRequest>,
        ) -> std::result::Result<tonic::Response<crate::api::pb::DiscoveryReport>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("discover_device"))
        }
        async fn list_sites(
            &self,
            _r: tonic::Request<crate::api::pb::ListSitesRequest>,
        ) -> std::result::Result<tonic::Response<crate::api::pb::ListSitesResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("list_sites"))
        }
        async fn add_site(
            &self,
            _r: tonic::Request<crate::api::pb::AddSiteRequest>,
        ) -> std::result::Result<tonic::Response<crate::api::pb::SiteMutationResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("add_site"))
        }
        async fn update_site(
            &self,
            _r: tonic::Request<crate::api::pb::UpdateSiteRequest>,
        ) -> std::result::Result<tonic::Response<crate::api::pb::SiteMutationResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("update_site"))
        }
        async fn list_credentials(
            &self,
            _r: tonic::Request<crate::api::pb::ListCredentialsRequest>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::ListCredentialsResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("list_credentials"))
        }
        async fn add_credential(
            &self,
            _r: tonic::Request<crate::api::pb::AddCredentialRequest>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::CredentialMutationResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("add_credential"))
        }
        async fn remove_credential(
            &self,
            _r: tonic::Request<crate::api::pb::RemoveCredentialRequest>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::CredentialMutationResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("remove_credential"))
        }
        async fn stream_events(
            &self,
            _r: tonic::Request<crate::api::pb::StreamEventsRequest>,
        ) -> std::result::Result<tonic::Response<Self::StreamEventsStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("stream_events"))
        }
        async fn detection_ingest(
            &self,
            _r: tonic::Request<tonic::Streaming<crate::api::pb::DetectionEventIngest>>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::DetectionIngestResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("detection_ingest"))
        }
        async fn create_detection(
            &self,
            _r: tonic::Request<crate::api::pb::CreateDetectionRequest>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::CreateDetectionResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("create_detection"))
        }
        async fn create_remediation(
            &self,
            _r: tonic::Request<crate::api::pb::CreateRemediationRequest>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::CreateRemediationResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("create_remediation"))
        }
        async fn push_remediation(
            &self,
            _r: tonic::Request<crate::api::pb::PushRemediationRequest>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::PushRemediationResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("push_remediation"))
        }
        async fn register_sidecar(
            &self,
            _r: tonic::Request<crate::api::pb::RegisterSidecarRequest>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::RegisterSidecarResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("register_sidecar"))
        }
        async fn sidecar_heartbeat(
            &self,
            _r: tonic::Request<crate::api::pb::SidecarHeartbeatRequest>,
        ) -> std::result::Result<
            tonic::Response<crate::api::pb::SidecarHeartbeatResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented("sidecar_heartbeat"))
        }
    }

    struct ScriptedCoreHandle {
        addr: std::net::SocketAddr,
        seen: std::sync::Arc<std::sync::Mutex<Vec<crate::api::pb::TelemetryIngestUpdate>>>,
        _server: tokio::task::JoinHandle<()>,
    }

    async fn start_scripted_core(
        accepted: u64,
        rejected: u64,
        protocol_version: u32,
    ) -> ScriptedCoreHandle {
        use crate::api::BonsaiGraphServer;
        use tokio::net::TcpListener;
        use tokio_stream::wrappers::TcpListenerStream;
        use tonic::transport::Server;

        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let svc = ScriptedCore {
            accepted,
            rejected,
            protocol_version,
            duplicate_already_durable: 0,
            durably_accepted: 0,
            outcomes: Vec::new(),
            error: String::new(),
            seen: std::sync::Arc::clone(&seen),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            Server::builder()
                .add_service(BonsaiGraphServer::new(svc))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        ScriptedCoreHandle {
            addr,
            seen,
            _server: server,
        }
    }

    async fn start_scripted_core_with_outcomes(
        accepted: u64,
        rejected: u64,
        duplicate_already_durable: u64,
        durably_accepted: u64,
        outcomes: Vec<crate::api::pb::TelemetryIngestRecordOutcome>,
        protocol_version: u32,
    ) -> ScriptedCoreHandle {
        use crate::api::BonsaiGraphServer;
        use tokio::net::TcpListener;
        use tokio_stream::wrappers::TcpListenerStream;
        use tonic::transport::Server;

        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let svc = ScriptedCore {
            accepted,
            rejected,
            protocol_version,
            duplicate_already_durable,
            durably_accepted,
            outcomes,
            error: String::new(),
            seen: std::sync::Arc::clone(&seen),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            Server::builder()
                .add_service(BonsaiGraphServer::new(svc))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        ScriptedCoreHandle {
            addr,
            seen,
            _server: server,
        }
    }

    fn scripted_outcome(
        observation_id: &str,
        disposition: &str,
    ) -> crate::api::pb::TelemetryIngestRecordOutcome {
        crate::api::pb::TelemetryIngestRecordOutcome {
            observation_id: observation_id.to_string(),
            disposition: disposition.to_string(),
            detail: String::new(),
        }
    }

    fn scripted_critical_proto(id: &str, sequence: u64) -> crate::api::pb::TelemetryIngestUpdate {
        let mut update = sample_proto("collector-a", sequence.min(i64::MAX as u64) as i64);
        update.observation_class = crate::observation::CLASS_INTERFACE_OPER_STATE.to_string();
        update.observation_id = id.to_string();
        update.collector_epoch = "00000000000000000001".to_string();
        update.collector_sequence = sequence.max(1);
        update.collector_received_at_ns = super::now_unix_ns();
        update.event_time_quality = "source_reported_unverified".to_string();
        update
    }

    /// Run one drain session against `addr` until the queue empties,
    /// the drain task exits (error), or the deadline passes — then
    /// signal shutdown and return the drain's own result.
    async fn run_drain_once(
        addr: std::net::SocketAddr,
        queue: &std::sync::Arc<CollectorQueue>,
    ) -> Result<(), anyhow::Error> {
        let mut client = create_ingest_client(&drain_runtime(addr)).await?;
        let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        let q = std::sync::Arc::clone(queue);
        let drain =
            tokio::spawn(
                async move { drain_queue_to_core(&mut client, q, "collector-a", sd_rx).await },
            );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if drain.is_finished() || queue.stats().map(|s| s.pending_records).unwrap_or(0) == 0 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "drain did not settle: {:?}",
                queue.stats()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = sd_tx.send(true);
        drain
            .await
            .map_err(|e| anyhow::anyhow!("drain task panicked: {e}"))?
    }

    #[tokio::test]
    async fn drain_acks_consistent_scripted_batch() {
        // Old-core shape: accepted-only accounting where accepted ==
        // submitted (pre-rejected cores never permanently rejected).
        let core = start_scripted_core(3, 0, crate::api::PROTOCOL_VERSION_CURRENT).await;
        let dir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(dir.path(), 1_000_000, 24)).unwrap(),
        );
        for i in 0..3 {
            queue
                .append(sample_proto("collector-a", i), "collector-a")
                .unwrap();
        }
        run_drain_once(core.addr, &queue).await.unwrap();
        // Drain loop continues waiting for more work — shutdown via drop
        // is fine; assert the batch was acked.
        assert_eq!(queue.stats().unwrap().pending_records, 0);
        assert_eq!(core.seen.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn drain_retains_batch_on_accounting_mismatch() {
        // Core claims accepted=1, rejected=0 for a 2-record batch —
        // inconsistent accounting must NOT advance the ack offset.
        let core = start_scripted_core(1, 0, crate::api::PROTOCOL_VERSION_CURRENT).await;
        let dir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(dir.path(), 1_000_000, 24)).unwrap(),
        );
        queue
            .append(sample_proto("collector-a", 1), "collector-a")
            .unwrap();
        queue
            .append(sample_proto("collector-a", 2), "collector-a")
            .unwrap();
        let err = run_drain_once(core.addr, &queue).await.unwrap_err();
        assert!(err.to_string().contains("accounting mismatch"), "{err}");
        assert_eq!(
            queue.stats().unwrap().pending_records,
            2,
            "mismatched accounting must retain the whole batch for replay"
        );
        assert_eq!(
            core.seen.lock().unwrap().len(),
            2,
            "core consumed the stream"
        );
    }

    #[tokio::test]
    async fn drain_retains_batch_on_impossible_counts() {
        // u64::MAX + u64::MAX overflows checked arithmetic — impossible
        // accounting must be rejected without acking.
        let core =
            start_scripted_core(u64::MAX, u64::MAX, crate::api::PROTOCOL_VERSION_CURRENT).await;
        let dir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(dir.path(), 1_000_000, 24)).unwrap(),
        );
        queue
            .append(sample_proto("collector-a", 1), "collector-a")
            .unwrap();
        let err = run_drain_once(core.addr, &queue).await.unwrap_err();
        assert!(err.to_string().contains("accounting mismatch"), "{err}");
        assert_eq!(queue.stats().unwrap().pending_records, 1);
    }

    #[tokio::test]
    async fn drain_retains_batch_on_protocol_version_skew() {
        // Response protocol_version = 0 predates version negotiation —
        // major skew, contract untrustworthy, batch retained.
        let core = start_scripted_core(1, 0, 0).await;
        let dir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(dir.path(), 1_000_000, 24)).unwrap(),
        );
        queue
            .append(sample_proto("collector-a", 1), "collector-a")
            .unwrap();
        let err = run_drain_once(core.addr, &queue).await.unwrap_err();
        assert!(err.to_string().contains("major skew"), "{err}");
        assert_eq!(queue.stats().unwrap().pending_records, 1);
    }

    #[tokio::test]
    async fn drain_replays_retained_batch_after_core_recovers() {
        // Restart/replay: a retained batch is delivered again once the
        // core returns a consistent response.
        let bad = start_scripted_core(0, 0, crate::api::PROTOCOL_VERSION_CURRENT).await;
        let dir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(dir.path(), 1_000_000, 24)).unwrap(),
        );
        queue
            .append(sample_proto("collector-a", 1), "collector-a")
            .unwrap();
        queue
            .append(sample_proto("collector-a", 2), "collector-a")
            .unwrap();
        // First core under-reports (accepted=0 for 2 records) → retained.
        run_drain_once(bad.addr, &queue).await.unwrap_err();
        assert_eq!(queue.stats().unwrap().pending_records, 2);
        bad._server.abort();

        // "Restarted" core reports consistent accounting → replay acks.
        let good = start_scripted_core(2, 0, crate::api::PROTOCOL_VERSION_CURRENT).await;
        run_drain_once(good.addr, &queue).await.unwrap();
        assert_eq!(queue.stats().unwrap().pending_records, 0);
        assert_eq!(
            good.seen.lock().unwrap().len(),
            2,
            "replay delivered both records"
        );
    }

    #[tokio::test]
    async fn drain_acks_critical_batch_with_exact_v7_durable_outcome() {
        let critical = scripted_critical_proto("obs-critical-1", 1);
        let outcomes = vec![scripted_outcome("obs-critical-1", "durably_accepted")];
        let core = start_scripted_core_with_outcomes(
            2,
            0,
            0,
            1,
            outcomes,
            crate::api::PROTOCOL_VERSION_CURRENT,
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(dir.path(), 1_000_000, 24)).unwrap(),
        );
        queue
            .append(sample_proto("collector-a", 10), "collector-a")
            .unwrap();
        queue
            .append_critical(critical.clone(), "collector-a")
            .unwrap();
        run_drain_once(core.addr, &queue).await.unwrap();
        assert_eq!(queue.stats().unwrap().pending_records, 0);
        assert_eq!(core.seen.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn drain_acks_critical_duplicate_and_terminal_dispositions() {
        for (disposition, accepted, rejected, duplicate) in [
            ("duplicate_already_durable", 0_u64, 0_u64, 1_u64),
            ("terminal_rejection", 0_u64, 1_u64, 0_u64),
        ] {
            let outcomes = vec![scripted_outcome("obs-critical-d", disposition)];
            let core = start_scripted_core_with_outcomes(
                accepted,
                rejected,
                duplicate,
                0,
                outcomes,
                crate::api::PROTOCOL_VERSION_CURRENT,
            )
            .await;
            let dir = tempfile::tempdir().unwrap();
            let queue = std::sync::Arc::new(
                CollectorQueue::open(queue_config(dir.path(), 1_000_000, 24)).unwrap(),
            );
            queue
                .append_critical(scripted_critical_proto("obs-critical-d", 2), "collector-a")
                .unwrap();
            run_drain_once(core.addr, &queue).await.unwrap_or_else(|e| {
                panic!("{disposition} must be a valid terminal accounting: {e}")
            });
            assert_eq!(queue.stats().unwrap().pending_records, 0);
        }
    }

    #[tokio::test]
    async fn drain_retains_critical_batch_for_legacy_core_without_outcomes() {
        let core = start_scripted_core(1, 0, 6).await;
        let dir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(dir.path(), 1_000_000, 24)).unwrap(),
        );
        queue
            .append_critical(
                scripted_critical_proto("obs-critical-legacy", 3),
                "collector-a",
            )
            .unwrap();
        let err = run_drain_once(core.addr, &queue).await.unwrap_err();
        assert!(
            err.to_string().contains("lacks critical durable receipt"),
            "{err}"
        );
        assert_eq!(queue.stats().unwrap().pending_records, 1);
    }

    #[tokio::test]
    async fn drain_retains_critical_batch_on_missing_outcome() {
        let core = start_scripted_core_with_outcomes(
            1,
            0,
            0,
            1,
            Vec::new(),
            crate::api::PROTOCOL_VERSION_CURRENT,
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(dir.path(), 1_000_000, 24)).unwrap(),
        );
        queue
            .append_critical(
                scripted_critical_proto("obs-critical-missing", 4),
                "collector-a",
            )
            .unwrap();
        let err = run_drain_once(core.addr, &queue).await.unwrap_err();
        assert!(err.to_string().contains("outcome mismatch"), "{err}");
        assert_eq!(queue.stats().unwrap().pending_records, 1);
    }

    #[tokio::test]
    async fn drain_retains_critical_batch_on_duplicate_outcome_identity() {
        let outcomes = vec![
            scripted_outcome("obs-critical-dup", "durably_accepted"),
            scripted_outcome("obs-critical-dup", "durably_accepted"),
        ];
        let core = start_scripted_core_with_outcomes(
            1,
            0,
            0,
            1,
            outcomes,
            crate::api::PROTOCOL_VERSION_CURRENT,
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(dir.path(), 1_000_000, 24)).unwrap(),
        );
        queue
            .append_critical(
                scripted_critical_proto("obs-critical-dup", 5),
                "collector-a",
            )
            .unwrap();
        let err = run_drain_once(core.addr, &queue).await.unwrap_err();
        assert!(
            err.to_string().contains("duplicate receipt outcomes"),
            "{err}"
        );
        assert_eq!(queue.stats().unwrap().pending_records, 1);
    }

    #[tokio::test]
    async fn drain_retains_critical_batch_on_unknown_or_malformed_outcomes() {
        for (outcomes, expected) in [
            (
                vec![scripted_outcome("obs-other", "durably_accepted")],
                "unknown observation",
            ),
            (
                vec![scripted_outcome("obs-critical-bad", "accepted")],
                "unknown critical outcome",
            ),
        ] {
            let core = start_scripted_core_with_outcomes(
                1,
                0,
                0,
                1,
                outcomes,
                crate::api::PROTOCOL_VERSION_CURRENT,
            )
            .await;
            let dir = tempfile::tempdir().unwrap();
            let queue = std::sync::Arc::new(
                CollectorQueue::open(queue_config(dir.path(), 1_000_000, 24)).unwrap(),
            );
            queue
                .append_critical(
                    scripted_critical_proto("obs-critical-bad", 6),
                    "collector-a",
                )
                .unwrap();
            let err = run_drain_once(core.addr, &queue).await.unwrap_err();
            assert!(err.to_string().contains(expected), "{err}");
            assert_eq!(queue.stats().unwrap().pending_records, 1);
        }
    }

    #[tokio::test]
    async fn drain_retains_critical_batch_on_outcome_count_contradiction() {
        let outcomes = vec![scripted_outcome("obs-critical-count", "durably_accepted")];
        let core = start_scripted_core_with_outcomes(
            1,
            0,
            0,
            0,
            outcomes,
            crate::api::PROTOCOL_VERSION_CURRENT,
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(dir.path(), 1_000_000, 24)).unwrap(),
        );
        queue
            .append_critical(
                scripted_critical_proto("obs-critical-count", 7),
                "collector-a",
            )
            .unwrap();
        let err = run_drain_once(core.addr, &queue).await.unwrap_err();
        assert!(err.to_string().contains("outcome mismatch"), "{err}");
        assert_eq!(queue.stats().unwrap().pending_records, 1);
    }

    #[tokio::test]
    async fn drain_retains_batch_when_outcomes_are_returned_without_critical_records() {
        let outcomes = vec![scripted_outcome("obs-not-in-batch", "durably_accepted")];
        let core = start_scripted_core_with_outcomes(
            1,
            0,
            0,
            1,
            outcomes,
            crate::api::PROTOCOL_VERSION_CURRENT,
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(dir.path(), 1_000_000, 24)).unwrap(),
        );
        queue
            .append(sample_proto("collector-a", 8), "collector-a")
            .unwrap();
        let err = run_drain_once(core.addr, &queue).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("batch without critical observations"),
            "{err}"
        );
        assert_eq!(queue.stats().unwrap().pending_records, 1);
    }

    /// R3 bus semantics: when the bounded event-bus router queue is
    /// full, `publish()` reports overload and `telemetry_ingest`
    /// aborts the stream WITHOUT a response — the collector retains the
    /// entire batch for replay instead of acknowledging a silent drop.
    #[tokio::test]
    async fn drain_retains_batch_on_bus_router_overload() {
        // Tiny router (capacity 4) + permanently-blocked subscriber.
        let bus = InProcessBus::new(4);
        let core = start_dev_core_mode(Some(bus), true).await;
        let dir = tempfile::tempdir().unwrap();
        let queue = std::sync::Arc::new(
            CollectorQueue::open(queue_config(dir.path(), 1_000_000, 24)).unwrap(),
        );
        for i in 0..10 {
            queue
                .append(sample_proto("collector-a", i), "collector-a")
                .unwrap();
        }

        let mut client = create_ingest_client(&drain_runtime(core.addr))
            .await
            .unwrap();
        let (_sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        let q = std::sync::Arc::clone(&queue);
        let result = tokio::time::timeout(
            Duration::from_secs(15),
            drain_queue_to_core(&mut client, q, "collector-a", sd_rx),
        )
        .await
        .expect("drain must return on bus overload, not hang");
        assert!(result.is_err(), "bus overload must surface as drain error");
        assert_eq!(
            queue.stats().unwrap().pending_records,
            10,
            "overload must retain the whole batch — no silent delivery loss"
        );
    }
}

/// Convert an internal lifecycle event to its wire form. The collector
/// id is stamped here from the authenticated session identity — never
/// trusted from event content.
fn lifecycle_event_to_proto(
    collector_id: &str,
    ev: &SessionLifecycleEvent,
) -> crate::api::pb::SubscriptionLifecycleEvent {
    let binding = ev.schema_binding.as_ref();
    crate::api::pb::SubscriptionLifecycleEvent {
        collector_id: collector_id.to_string(),
        device_address: ev.target.clone(),
        plan_id: ev.plan_id.clone(),
        session_id: ev.session_id.clone(),
        state: ev.state.clone(),
        transition_seq: ev.transition_seq,
        authority_epoch: ev.authority_epoch,
        assignment_generation: ev.assignment_generation,
        collector_session_generation: ev.collector_session_generation,
        execution_generation: ev.execution_generation,
        occurred_at_ns: ev.occurred_at_ns,
        detail: ev.detail.clone(),
        protocol_version: crate::api::PROTOCOL_VERSION,
        submitted_paths: ev
            .submitted_paths
            .iter()
            .map(|e| crate::api::pb::SubscriptionPath {
                path: e.path.clone(),
                origin: e.origin.clone(),
                mode: e.mode.clone(),
                sample_interval_ns: e.sample_interval_ns,
                ..Default::default()
            })
            .collect(),
        acquisition: ev.acquisition.clone(),
        schema_binding_mode: binding.map(|b| b.mode.clone()).unwrap_or_default(),
        schema_id: binding.map(|b| b.schema_id.clone()).unwrap_or_default(),
        evidence_fingerprint: binding
            .map(|b| b.evidence_fingerprint.clone())
            .unwrap_or_default(),
        binding_fingerprint: binding
            .map(|b| b.binding_fingerprint.clone())
            .unwrap_or_default(),
        approval_revision: binding.map(|b| b.approval_revision).unwrap_or(0),
        snapshot_id: binding.map(|b| b.snapshot_id).unwrap_or(0),
        datastore: binding
            .and_then(|b| b.datastore.clone())
            .unwrap_or_default(),
        approved_by: binding.map(|b| b.approved_by.clone()).unwrap_or_default(),
        schema_binding_plan_id: binding.map(|b| b.plan_id.clone()).unwrap_or_default(),
    }
}

pub async fn run_collector_manager(
    cfg: Arc<RuntimeConfig>,
    _collector_cfg: Arc<CollectorConfig>,
    bus: Arc<InProcessBus>,
    subscription_plan_tx: Option<mpsc::Sender<SubscriptionPlan>>,
    mut shutdown: watch::Receiver<bool>,
    queue_depth_counter: Arc<AtomicU64>,
    queue_bytes_counter: Arc<AtomicU64>,
    queue_max_bytes_counter: Arc<AtomicU64>,
    diag_state: Option<crate::collector::diagnostic_server::DiagnosticState>,
    supervisor: Option<crate::receiver_supervisor::SharedReceiverSupervisor>,
) -> Result<()> {
    let collector_id = cfg.collector_id.clone();
    let hostname = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_else(|| "unknown".to_string());

    let startup_instant = Instant::now();
    let mut subscribers: crate::subscriber::SubscriberHandleMap =
        crate::subscriber::SubscriberHandleMap::new();
    // Authoritative subscription-lifecycle channel (M5.2B): bounded,
    // never silently dropped — a full channel applies backpressure to
    // the emitting subscriber rather than losing a terminal transition.
    // A dedicated forwarder task owns the receiver and maintains its own
    // core connection so lifecycle evidence survives assignment-stream
    // reconnects; stale (epoch, generation) stamps are fenced core-side.
    let (lifecycle_tx, lifecycle_rx) = mpsc::channel::<SessionLifecycleEvent>(1024);
    {
        let fwd_cfg = Arc::clone(&cfg);
        let fwd_id = collector_id.clone();
        let fwd_shutdown = shutdown.clone();
        tokio::spawn(run_lifecycle_forwarder(
            fwd_cfg,
            fwd_id,
            lifecycle_rx,
            fwd_shutdown,
        ));
    }
    let lifecycle_tx = Some(lifecycle_tx);
    // Last (authority_epoch, generation) applied — persists across
    // reconnects. Core numbers generations per collector id within an
    // authority epoch; a core restart produces a NEW epoch, so delayed
    // previous-epoch updates and stale generations are both fenced.
    let mut last_authority_epoch: u64 = 0;
    let mut last_applied_generation: u64 = 0;
    // Bounded disconnect policy: subscribers survive a brief assignment
    // stream outage but are stopped once the lease expires. The lease is
    // measured from stream loss and is only RENEWED by an accepted full
    // sync — a bare TCP/gRPC connection or registration never renews
    // stale assignment authority.
    let mut disconnected_since: Option<Instant> = None;
    // M6E: current assignment view for remote-discovery execution.
    // address → TargetConfig with Core-resolved credentials, updated
    // from every accepted assignment stream message. Secrets live only
    // in this process memory — never in job rows, evidence or logs.
    let discovery_targets: Arc<Mutex<HashMap<String, crate::config::TargetConfig>>> =
        Arc::new(Mutex::new(HashMap::new()));

    loop {
        let mut client = match create_ingest_client(&cfg).await {
            Ok(c) => c,
            Err(error) => {
                warn!(%error, %collector_id, "failed to connect to core for assignments; retrying in 5s");
                tokio::select! {
                    _ = shutdown.changed() => return Ok(()),
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {
                        enforce_assignment_disconnect_lease(&mut subscribers, &mut disconnected_since).await;
                        continue;
                    }
                }
            }
        };

        info!(
            %collector_id,
            %hostname,
            protocol_version = crate::api::PROTOCOL_VERSION,
            "collector registering with core"
        );

        let req = CollectorIdentity {
            collector_id: collector_id.clone(),
            hostname: hostname.clone(),
            protocol_version: crate::api::PROTOCOL_VERSION,
            auth_token: std::env::var("BONSAI_COLLECTOR_TOKEN").unwrap_or_default(),
            // M6E explicit capability: this build executes bounded
            // read-only remote discovery jobs. Pre-contract cores simply
            // never dispatch any.
            features: vec![crate::yang_discovery::YANG_DISCOVERY_FEATURE.to_string()],
        };

        let mut stream = match client.register_collector(req).await {
            Ok(s) => {
                if let Some(ref ds) = diag_state {
                    ds.mark_registered();
                }
                s.into_inner()
            }
            Err(error) => {
                warn!(%error, %collector_id, "failed to register collector; retrying in 5s");
                tokio::select! {
                    _ = shutdown.changed() => {
                        crate::subscriber::stop_all_subscribers(&mut subscribers).await;
                        return Ok(());
                    }
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {
                        enforce_assignment_disconnect_lease(&mut subscribers, &mut disconnected_since).await;
                        continue;
                    }
                }
            }
        };
        // Registration alone does NOT renew assignment authority: the
        // disconnect lease keeps running until an accepted full sync.
        if disconnected_since.is_none() {
            disconnected_since = Some(Instant::now());
        }

        // M6E: spawn the bounded discovery poller for this connection.
        // It shares the assignment client channel (cloned) and the
        // assignment-derived target map; device I/O runs in isolated
        // workers so a hung gNMI device can never block heartbeats,
        // assignment updates or shutdown.
        let mut discovery_task = Some(tokio::spawn(run_discovery_poller(
            client.clone(),
            collector_id.clone(),
            Arc::clone(&discovery_targets),
            shutdown.clone(),
        )));

        let mut heartbeat_interval = tokio::time::interval(Duration::from_secs(30));
        // Independent lease enforcement inside the connected loop: a
        // half-open or nonresponsive assignment channel must not renew
        // authority — only an accepted full sync does.
        let mut lease_interval = tokio::time::interval(Duration::from_secs(5));

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    info!("collector manager shutting down");
                    crate::subscriber::stop_all_subscribers(&mut subscribers).await;
                    if let Some(t) = discovery_task.take() {
                        t.abort();
                    }
                    return Ok(());
                }
                msg = stream.message() => {
                    match msg {
                        Ok(Some(update)) => {
                            // M6E hardening: fence → discovery targets →
                            // subscriber reconciliation is ONE path —
                            // the discovery cache can never mirror an
                            // update the executor rejected.
                            let renewed = handle_fenced_assignment_update(
                                update,
                                &bus,
                                &subscription_plan_tx,
                                &mut subscribers,
                                &mut last_authority_epoch,
                                &mut last_applied_generation,
                                &lifecycle_tx,
                                &discovery_targets,
                            )
                            .await;
                            // Authority is renewed ONLY by an accepted
                            // full sync — never by connection alone.
                            if renewed {
                                disconnected_since = None;
                            }
                        }
                        Ok(None) => {
                            warn!("assignment stream closed by core; reconnecting");
                            if disconnected_since.is_none() {
                                disconnected_since = Some(Instant::now());
                            }
                            if let Some(t) = discovery_task.take() {
                                t.abort();
                            }
                            break;
                        }
                        Err(error) => {
                            warn!(%error, "assignment stream error; reconnecting");
                            if disconnected_since.is_none() {
                                disconnected_since = Some(Instant::now());
                            }
                            if let Some(t) = discovery_task.take() {
                                t.abort();
                            }
                            break;
                        }
                    }
                }
                _ = lease_interval.tick() => {
                    enforce_assignment_disconnect_lease(&mut subscribers, &mut disconnected_since).await;
                }
                _ = heartbeat_interval.tick() => {
                    let sub_count = subscribers.len() as u32;
                    let queue_depth = queue_depth_counter.load(Ordering::Relaxed);
                    let queue_bytes = queue_bytes_counter.load(Ordering::Relaxed);
                    let queue_max = queue_max_bytes_counter.load(Ordering::Relaxed);
                    let queue_utilization_pct = if queue_max > 0 {
                        (queue_bytes as f32 / queue_max as f32) * 100.0
                    } else {
                        0.0_f32
                    };
                    let uptime = startup_instant.elapsed().as_secs() as i64;
                    let memory_used_bytes = read_process_memory_bytes();

                    // Snapshot receiver statuses from the supervisor.
                    let receiver_snapshots: Vec<crate::api::pb::CollectorReceiverStatus> =
                        if let Some(ref sup) = supervisor {
                            let guard = sup.read().await;
                            guard.status_snapshot().into_iter().map(|s| {
                                crate::api::pb::CollectorReceiverStatus {
                                    name: s.name,
                                    state: format!("{:?}", s.state).to_lowercase(),
                                    addr: s.addr,
                                    packet_count: s.packet_count,
                                    error_count: s.error_count,
                                    last_error: s.last_error.unwrap_or_default(),
                                }
                            }).collect()
                        } else {
                            vec![]
                        };

                    // Push receiver statuses into DiagnosticState.
                    if let Some(ref ds) = diag_state {
                        let entries: Vec<crate::collector::diagnostic_server::ReceiverStatusEntry> =
                            receiver_snapshots.iter().map(|r| {
                                crate::collector::diagnostic_server::ReceiverStatusEntry {
                                    name: r.name.clone(),
                                    state: r.state.clone(),
                                    addr: r.addr.clone(),
                                    packet_count: r.packet_count,
                                    error_count: r.error_count,
                                    last_error: if r.last_error.is_empty() { None } else { Some(r.last_error.clone()) },
                                }
                            }).collect();
                        ds.update_stats(queue_depth, sub_count, Vec::new());
                        ds.update_receiver_statuses(entries);
                    }

                    let stats = CollectorStats {
                        collector_id: collector_id.clone(),
                        queue_depth_updates: queue_depth,
                        subscription_count: sub_count,
                        uptime_secs: uptime,
                        queue_bytes,
                        queue_utilization_pct,
                        active_subscribers: sub_count,
                        failed_subscribers: 0,
                        memory_used_bytes,
                        recent_warn_count: 0,
                        recent_error_count: 0,
                        receiver_statuses: receiver_snapshots,
                        applied_assignment_generation: last_applied_generation,
                        authority_epoch: last_authority_epoch,
                    };
                    if let Err(error) = client.heartbeat(stats).await {
                        warn!(%error, "failed to send heartbeat");
                    }
                }
            }
        }
    }
}

/// Dedicated lifecycle-evidence forwarder (M5.2B). Maintains its own
/// core connection independent of the assignment stream: connects
/// lazily on the first event, reconnects with backoff on failure, and
/// buffers events in the bounded channel while disconnected. Events
/// carry the (authority_epoch, assignment_generation) stamp from when
/// they were emitted, so delayed delivery across a core restart is
/// fenced by the core's epoch check — a stale lifecycle event can never
/// become current authority.
/// Upper bound on the per-session latest-event resend index used to heal
/// lifecycle delivery across stream reconnects (M5.2B B3).
const LIFECYCLE_RESEND_INDEX_CAP: usize = 4096;

/// Bounded latest-state resend index for the lifecycle forwarder
/// (M5.2B review B10). Retains the newest event per
/// (target, session_id); eviction is true LRU by last-note order, so a
/// frequently updated live session is never evicted in favor of a stale
/// terminal record — the old FIFO-by-first-seen order could drop live
/// sessions under churn. `drain` replays in note order; per-session
/// `transition_seq` remains the authoritative ordering core-side, so
/// cross-session replay order carries no authority semantics.
#[derive(Default)]
struct LifecycleResendIndex {
    entries: HashMap<(String, String), (u64, SessionLifecycleEvent)>,
    clock: u64,
}

impl LifecycleResendIndex {
    fn note(&mut self, ev: &SessionLifecycleEvent) {
        self.clock += 1;
        let key = (ev.target.clone(), ev.session_id.clone());
        if !self.entries.contains_key(&key) && self.entries.len() >= LIFECYCLE_RESEND_INDEX_CAP {
            if let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(_, (seq, _))| *seq)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&victim);
                metrics::counter!("bonsai_lifecycle_resend_evicted_total").increment(1);
            }
        }
        self.entries.insert(key, (self.clock, ev.clone()));
    }

    /// Newest event per session, oldest-noted first.
    fn drain(&self) -> Vec<SessionLifecycleEvent> {
        let mut ordered: Vec<&(u64, SessionLifecycleEvent)> = self.entries.values().collect();
        ordered.sort_by_key(|(seq, _)| *seq);
        ordered.into_iter().map(|(_, ev)| ev.clone()).collect()
    }
}

#[cfg(test)]
mod lifecycle_resend_tests {
    use super::{
        LIFECYCLE_RESEND_INDEX_CAP, LIFECYCLE_SHUTDOWN_DRAIN_TIMEOUT, LifecycleResendIndex,
        drain_lifecycle_shutdown_queue,
    };
    use crate::subscription_sessions::SessionLifecycleEvent;

    fn ev(session_id: &str, seq: u64) -> SessionLifecycleEvent {
        SessionLifecycleEvent {
            collector_id: "c1".to_string(),
            target: "dut:57400".to_string(),
            plan_id: "plan-1".to_string(),
            session_id: session_id.to_string(),
            state: "synchronized".to_string(),
            transition_seq: seq,
            authority_epoch: 1,
            assignment_generation: 1,
            authority_instance: 0,
            collector_session_generation: 0,
            execution_generation: 0,
            occurred_at_ns: 0,
            detail: String::new(),
            submitted_paths: Vec::new(),
            acquisition: String::new(),
            schema_binding: None,
        }
    }

    #[test]
    fn resend_index_keeps_latest_per_session_and_drains_in_note_order() {
        let mut idx = LifecycleResendIndex::default();
        idx.note(&ev("s1", 1));
        idx.note(&ev("s2", 1));
        // Newer transition for s1 replaces the older record.
        idx.note(&ev("s1", 2));
        let drained = idx.drain();
        assert_eq!(drained.len(), 2);
        let s1 = drained.iter().find(|e| e.session_id == "s1").unwrap();
        assert_eq!(s1.transition_seq, 2, "latest per session wins");
    }

    #[test]
    fn resend_index_eviction_is_lru_not_fifo() {
        let mut idx = LifecycleResendIndex::default();
        // Fill the index, then refresh the FIRST session so it becomes
        // most-recently-noted; churn must evict a stale session instead.
        idx.note(&ev("keep", 1));
        for i in 0..LIFECYCLE_RESEND_INDEX_CAP {
            idx.note(&ev(&format!("flood-{i}"), 1));
        }
        // 'keep' was noted first and would be the FIFO victim; refresh it.
        idx.note(&ev("keep", 2));
        // One more distinct session forces exactly one eviction.
        idx.note(&ev("trigger", 1));
        let drained = idx.drain();
        assert!(
            drained
                .iter()
                .any(|e| e.session_id == "keep" && e.transition_seq == 2)
        );
        assert!(drained.iter().any(|e| e.session_id == "trigger"));
        assert_eq!(drained.len(), LIFECYCLE_RESEND_INDEX_CAP);
        // The evicted victim is the least-recently-noted flood entry,
        // never the refreshed live session.
        assert!(!drained.iter().any(|e| e.session_id == "flood-0"));
    }

    #[tokio::test]
    async fn shutdown_drain_waits_for_inflight_terminal_event() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<SessionLifecycleEvent>(1);
        tx.send(ev("s1", 1)).await.unwrap();
        let producer = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            // Bounded shutdown emit lands after the forwarder already
            // observed the shutdown signal.
            tx.send(ev("s1", 2)).await.unwrap();
        });

        let mut idx = LifecycleResendIndex::default();
        drain_lifecycle_shutdown_queue(&mut rx, &mut idx).await;
        producer.await.unwrap();

        let drained = idx.drain();
        assert_eq!(drained.len(), 1, "latest per session wins");
        assert_eq!(drained[0].session_id, "s1");
        assert_eq!(drained[0].transition_seq, 2);
    }

    #[tokio::test]
    async fn shutdown_drain_is_bounded_when_sender_stays_open() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<SessionLifecycleEvent>(1);
        let mut idx = LifecycleResendIndex::default();
        let started = std::time::Instant::now();
        drain_lifecycle_shutdown_queue(&mut rx, &mut idx).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= LIFECYCLE_SHUTDOWN_DRAIN_TIMEOUT,
            "drain must wait out the bounded grace, got {elapsed:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "drain must stay bounded, got {elapsed:?}"
        );
        assert!(idx.drain().is_empty());
        drop(tx);
    }
}

#[cfg(test)]
mod schema_binding_proto_tests {
    use super::lifecycle_event_to_proto;
    use crate::subscription_sessions::SessionLifecycleEvent;

    #[test]
    fn lifecycle_proto_echoes_binding_without_conflating_plan_ids() {
        let ev = SessionLifecycleEvent {
            collector_id: "c1".to_string(),
            target: "10.0.0.9:57400".to_string(),
            plan_id: "submitted-manifest-plan".to_string(),
            session_id: "sess-1".to_string(),
            state: "submitted".to_string(),
            transition_seq: 1,
            authority_epoch: 3,
            assignment_generation: 4,
            authority_instance: 0,
            collector_session_generation: 2,
            execution_generation: 5,
            occurred_at_ns: 123,
            detail: String::new(),
            submitted_paths: Vec::new(),
            acquisition: "explicit".to_string(),
            schema_binding: Some(crate::config::SchemaBindingConfig {
                mode: "schema_bound".to_string(),
                schema_id: "a".repeat(64),
                snapshot_id: 7,
                content_id: Some("content-1".to_string()),
                datastore: Some("ietf-datastores:operational".to_string()),
                evidence_fingerprint: "ev-fp".to_string(),
                plan_id: "approved-schema-plan".to_string(),
                binding_fingerprint: "bind-fp".to_string(),
                approval_revision: 2,
                collector_id: Some("c1".to_string()),
                approved_by: "admin".to_string(),
                approved_at_ns: 99,
            }),
        };
        let proto = lifecycle_event_to_proto("c1", &ev);
        assert_eq!(proto.plan_id, "submitted-manifest-plan");
        assert_eq!(proto.schema_binding_plan_id, "approved-schema-plan");
        assert_eq!(proto.schema_binding_mode, "schema_bound");
        assert_eq!(proto.schema_id, "a".repeat(64));
        assert_eq!(proto.snapshot_id, 7);
        assert_eq!(proto.evidence_fingerprint, "ev-fp");
        assert_eq!(proto.binding_fingerprint, "bind-fp");
        assert_eq!(proto.approval_revision, 2);
        assert_eq!(proto.datastore, "ietf-datastores:operational");
        assert_eq!(proto.approved_by, "admin");
    }
}

const LIFECYCLE_SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);
const LIFECYCLE_SHUTDOWN_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// Grace for in-flight producers to finish bounded shutdown emits before
/// the forwarder snapshots the resend index. Covers the subscriber-side
/// `LIFECYCLE_SHUTDOWN_SEND_TIMEOUT` plus scheduling slack; still bounded.
const LIFECYCLE_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_millis(750);

/// Drain lifecycle evidence until producers disconnect or the bounded
/// shutdown grace expires. `try_recv` alone races orderly teardown: the
/// forwarder can observe shutdown before a subscriber's bounded
/// `send_timeout` enqueues its terminal transition.
async fn drain_lifecycle_shutdown_queue(
    rx: &mut mpsc::Receiver<SessionLifecycleEvent>,
    resend_index: &mut LifecycleResendIndex,
) {
    let deadline = tokio::time::Instant::now() + LIFECYCLE_SHUTDOWN_DRAIN_TIMEOUT;
    loop {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(ev)) => resend_index.note(&ev),
            Ok(None) | Err(_) => break,
        }
    }
}

/// Drain queued lifecycle evidence through the durable forwarding path on
/// collector shutdown. Delivery stays bounded: one reconnect attempt plus a
/// single streaming RPC deadline, never an unbounded wait.
async fn flush_lifecycle_shutdown(
    cfg: &Arc<RuntimeConfig>,
    collector_id: &str,
    resend_index: &mut LifecycleResendIndex,
    resend: &mut std::collections::VecDeque<SessionLifecycleEvent>,
    rx: &mut mpsc::Receiver<SessionLifecycleEvent>,
) {
    drain_lifecycle_shutdown_queue(rx, resend_index).await;
    resend.clear();
    let events = resend_index.drain();
    if events.is_empty() {
        return;
    }
    let mut client = match tokio::time::timeout(
        LIFECYCLE_SHUTDOWN_CONNECT_TIMEOUT,
        create_ingest_client(cfg),
    )
    .await
    {
        Ok(Ok(client)) => client,
        Ok(Err(error)) => {
            warn!(%error, "collector lifecycle shutdown flush could not connect to core");
            return;
        }
        Err(_) => {
            warn!("collector lifecycle shutdown flush timed out connecting to core");
            return;
        }
    };
    let protos = events
        .into_iter()
        .map(|ev| lifecycle_event_to_proto(collector_id, &ev))
        .collect::<Vec<_>>();
    match tokio::time::timeout(
        LIFECYCLE_SHUTDOWN_FLUSH_TIMEOUT,
        client.subscription_lifecycle(Request::new(tokio_stream::iter(protos))),
    )
    .await
    {
        Ok(Ok(response)) => {
            let result = response.into_inner();
            if result.rejected > 0 || !result.error.is_empty() {
                warn!(
                    accepted = result.accepted,
                    rejected = result.rejected,
                    error = %result.error,
                    "collector lifecycle shutdown flush incomplete"
                );
            }
            metrics::counter!("bonsai_subscription_lifecycle_forwarded_total")
                .increment(result.accepted as u64);
            metrics::counter!("bonsai_subscription_lifecycle_rejected_total")
                .increment(result.rejected as u64);
        }
        Ok(Err(status)) => {
            warn!(%status, "collector lifecycle shutdown flush rejected by core");
        }
        Err(_) => {
            warn!("collector lifecycle shutdown flush timed out");
        }
    }
}

#[doc(hidden)]
pub async fn run_lifecycle_forwarder(
    cfg: Arc<RuntimeConfig>,
    collector_id: String,
    mut rx: mpsc::Receiver<SessionLifecycleEvent>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    // Reliable-delivery index (M5.2B B3): the newest event per
    // (target, session_id) is retained so a dead RPC stream can be
    // healed on reconnect. Lifecycle transitions are monotonic per
    // session (transition_seq), so resending the latest state is
    // idempotent core-side — already-applied sequences dedup, lost
    // terminal states are restored. Events still queued in a dead
    // stream's request channel are covered by this resend.
    let mut resend_index = LifecycleResendIndex::default();
    // Resend backlog drained ahead of fresh rx events on reconnect so
    // older evidence never overtakes newer.
    let mut resend: std::collections::VecDeque<SessionLifecycleEvent> =
        std::collections::VecDeque::new();

    'outer: loop {
        // Next outbound event: resend backlog first (older evidence),
        // then fresh producer events. With an empty backlog and no
        // producers this parks until shutdown — no idle RPC is opened.
        let first = if let Some(ev) = resend.pop_front() {
            Some(ev)
        } else {
            tokio::select! {
                _ = shutdown.changed() => {
                    flush_lifecycle_shutdown(&cfg, &collector_id, &mut resend_index, &mut resend, &mut rx).await;
                    return Ok(());
                }
                ev = rx.recv() => ev,
            }
        };
        let Some(first) = first else {
            return Ok(()); // all producers gone
        };
        resend_index.note(&first);

        let client = loop {
            match create_ingest_client(&cfg).await {
                Ok(c) => break c,
                Err(error) => {
                    warn!(%error, %collector_id, "lifecycle forwarder: core connect failed; retrying in 5s");
                    tokio::select! {
                        _ = shutdown.changed() => {
                            flush_lifecycle_shutdown(&cfg, &collector_id, &mut resend_index, &mut resend, &mut rx).await;
                            return Ok(());
                        }
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                    }
                }
            }
        };

        let (req_tx, req_rx) = mpsc::channel::<crate::api::pb::SubscriptionLifecycleEvent>(256);
        let (done_tx, mut done_rx) = mpsc::channel::<()>(1);
        {
            let mut lc_client = client.clone();
            tokio::spawn(async move {
                let stream = tokio_stream::wrappers::ReceiverStream::new(req_rx);
                let outcome = async {
                    let resp = lc_client
                        .subscription_lifecycle(Request::new(stream))
                        .await
                        .map_err(|e| e.to_string())?;
                    // Exactly one terminal response after the client
                    // stream closes; surface rejections honestly.
                    let r = resp.into_inner();
                    if r.rejected > 0 || !r.error.is_empty() {
                        warn!(
                            accepted = r.accepted,
                            rejected = r.rejected,
                            error = %r.error,
                            "core rejected subscription lifecycle records"
                        );
                        metrics::counter!("bonsai_subscription_lifecycle_rejected_total")
                            .increment(r.rejected);
                    }
                    Ok::<(), String>(())
                }
                .await;
                if let Err(error) = outcome {
                    warn!(%error, "subscription lifecycle RPC stream failed");
                }
                let _ = done_tx.send(()).await;
            });
        }

        // Deliver the already-selected first event, then stream the
        // rest — resend backlog ahead of fresh rx events.
        if req_tx
            .send(lifecycle_event_to_proto(&collector_id, &first))
            .await
            .is_err()
        {
            warn!("lifecycle RPC request channel closed");
            continue 'outer;
        }
        loop {
            // Pick the next outbound event: resend backlog first so
            // healed older evidence never overtakes newer events.
            let next = if let Some(ev) = resend.pop_front() {
                Some(ev)
            } else {
                tokio::select! {
                    _ = shutdown.changed() => {
                        drop(req_tx);
                        flush_lifecycle_shutdown(&cfg, &collector_id, &mut resend_index, &mut resend, &mut rx).await;
                        return Ok(());
                    }
                    _ = done_rx.recv() => {
                        warn!("subscription lifecycle RPC stream ended; reconnecting");
                        metrics::counter!("bonsai_subscription_lifecycle_stream_reconnects_total").increment(1);
                        // req_tx drops here → client stream closes → RPC ends.
                        tokio::select! {
                            _ = shutdown.changed() => {
                                drop(req_tx);
                                flush_lifecycle_shutdown(&cfg, &collector_id, &mut resend_index, &mut resend, &mut rx).await;
                                return Ok(());
                            }
                            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                        }
                        // Heal: resend the newest event per session.
                        // Core dedups by transition_seq, so this is
                        // idempotent for already-applied states and
                        // restores any lost terminal transition.
                        resend.extend(resend_index.drain());
                        continue 'outer;
                    }
                    ev = rx.recv() => ev,
                }
            };
            match next {
                Some(ev) => {
                    resend_index.note(&ev);
                    let proto = lifecycle_event_to_proto(&collector_id, &ev);
                    let sent = tokio::select! {
                        _ = shutdown.changed() => {
                            drop(req_tx);
                            flush_lifecycle_shutdown(&cfg, &collector_id, &mut resend_index, &mut resend, &mut rx).await;
                            return Ok(());
                        }
                        _ = done_rx.recv() => {
                            warn!("subscription lifecycle RPC stream ended; reconnecting");
                            metrics::counter!("bonsai_subscription_lifecycle_stream_reconnects_total").increment(1);
                            tokio::select! {
                                _ = shutdown.changed() => {
                                    drop(req_tx);
                                    flush_lifecycle_shutdown(&cfg, &collector_id, &mut resend_index, &mut resend, &mut rx).await;
                                    return Ok(());
                                }
                                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                            }
                            resend.extend(resend_index.drain());
                            continue 'outer;
                        }
                        r = req_tx.send(proto) => r,
                    };
                    if sent.is_err() {
                        warn!("lifecycle RPC request channel closed");
                        continue 'outer;
                    }
                }
                None => return Ok(()),
            }
        }
    }
}

/// Bounded disconnected-assignment policy (M5.2A): while the assignment
/// stream is down the collector keeps its last-applied subscribers for at
/// most this long, then stops them. Stale remote authority is never held
/// indefinitely; recovery inside the lease preserves streams.
pub const DISCONNECTED_ASSIGNMENT_LEASE: Duration = Duration::from_secs(90);

/// Authority fence evaluation for one assignment update — the SINGLE
/// acceptance decision shared by subscription handling AND the
/// discovery target cache (M6E hardening). Returns `Some(renewed)`
/// when the update is accepted (`renewed` = authoritative full sync
/// that renews the disconnect lease), `None` when rejected. A rejected
/// update mutates NEITHER subscriber state NOR discovery targets.
///
/// Authority fencing is (authority_epoch, generation) lexicographic:
/// - `authority_epoch == 0` → legacy core: only strictly newer
///   `generation` values mutate state.
/// - Newer epoch → accepted ONLY as a full sync (new authority must be
///   established by authoritative synchronization, never by an
///   incremental or stale-epoch message); generation expectation resets.
/// - Same epoch → only strictly newer generations apply.
/// - Older epoch → always rejected (delayed previous-authority update).
pub fn assignment_update_fence(
    update: &AssignmentUpdate,
    last_authority_epoch: &mut u64,
    last_applied_generation: &mut u64,
) -> Option<bool> {
    let mut renewed = false;
    if update.authority_epoch == 0 {
        // Legacy core without epoch fencing.
        if update.generation > 0 {
            if update.generation <= *last_applied_generation {
                tracing::debug!(
                    update_generation = update.generation,
                    last_applied_generation = *last_applied_generation,
                    "stale or duplicate assignment generation ignored"
                );
                return None;
            }
            *last_applied_generation = update.generation;
        }
    } else if update.authority_epoch < *last_authority_epoch {
        tracing::debug!(
            update_epoch = update.authority_epoch,
            last_epoch = *last_authority_epoch,
            "stale authority epoch rejected"
        );
        return None;
    } else if update.authority_epoch > *last_authority_epoch {
        // New authority epoch: only a full sync may establish it.
        if !update.is_full_sync {
            tracing::debug!(
                update_epoch = update.authority_epoch,
                "incremental update for unseen authority epoch rejected"
            );
            return None;
        }
        *last_authority_epoch = update.authority_epoch;
        *last_applied_generation = update.generation;
        renewed = true;
    } else {
        // Same epoch: strictly newer generation required.
        if update.generation <= *last_applied_generation {
            tracing::debug!(
                update_generation = update.generation,
                last_applied_generation = *last_applied_generation,
                "stale or duplicate assignment generation ignored"
            );
            return None;
        }
        *last_applied_generation = update.generation;
        if update.is_full_sync {
            renewed = true;
        }
    }
    Some(renewed)
}

/// Apply one assignment update to the local subscriber set.
///
/// The update is fenced by [`assignment_update_fence`] FIRST; only an
/// accepted update reaches subscriber reconciliation — and only an
/// accepted update may update the discovery target cache.
#[allow(clippy::too_many_arguments)]
pub async fn handle_assignment_update(
    update: AssignmentUpdate,
    bus: &Arc<InProcessBus>,
    subscription_plan_tx: &Option<mpsc::Sender<SubscriptionPlan>>,
    subscribers: &mut crate::subscriber::SubscriberHandleMap,
    last_authority_epoch: &mut u64,
    last_applied_generation: &mut u64,
    lifecycle_tx: &Option<mpsc::Sender<SessionLifecycleEvent>>,
) -> bool {
    let Some(renewed) =
        assignment_update_fence(&update, last_authority_epoch, last_applied_generation)
    else {
        return false;
    };
    apply_assignment_update(update, bus, subscription_plan_tx, subscribers, lifecycle_tx).await;
    renewed
}

/// The REAL collector assignment path (M6E hardening): fence the
/// update, mirror ACCEPTED assignments into the discovery target
/// cache, then reconcile subscribers. A rejected update mutates
/// neither — discovery credentials can never be restored or cleared
/// by stale authority. Returns true iff an authoritative full sync
/// renewed the disconnect lease.
#[allow(clippy::too_many_arguments)]
pub async fn handle_fenced_assignment_update(
    update: AssignmentUpdate,
    bus: &Arc<InProcessBus>,
    subscription_plan_tx: &Option<mpsc::Sender<SubscriptionPlan>>,
    subscribers: &mut crate::subscriber::SubscriberHandleMap,
    last_authority_epoch: &mut u64,
    last_applied_generation: &mut u64,
    lifecycle_tx: &Option<mpsc::Sender<SessionLifecycleEvent>>,
    discovery_targets: &Arc<Mutex<HashMap<String, crate::config::TargetConfig>>>,
) -> bool {
    let Some(renewed) =
        assignment_update_fence(&update, last_authority_epoch, last_applied_generation)
    else {
        return false;
    };
    update_discovery_targets(discovery_targets, &update);
    apply_assignment_update(update, bus, subscription_plan_tx, subscribers, lifecycle_tx).await;
    renewed
}

/// Apply an ACCEPTED assignment update: reconcile subscribers and
/// emit lifecycle events. Assumes the fence already admitted the
/// update — call [`assignment_update_fence`] first.
async fn apply_assignment_update(
    update: AssignmentUpdate,
    bus: &Arc<InProcessBus>,
    subscription_plan_tx: &Option<mpsc::Sender<SubscriptionPlan>>,
    subscribers: &mut crate::subscriber::SubscriberHandleMap,
    lifecycle_tx: &Option<mpsc::Sender<SessionLifecycleEvent>>,
) {
    // Assignment authority stamped on every lifecycle transition this
    // update produces: the (epoch, generation) the collector applied.
    let authority_epoch = update.authority_epoch;
    let assignment_generation = update.generation;
    let lifecycle = lifecycle_tx
        .as_ref()
        .map(|tx| crate::subscriber::LifecycleHandle {
            tx: tx.clone(),
            authority_epoch,
            assignment_generation,
            collector_session_generation: update.collector_session_generation,
        });

    if update.is_full_sync {
        info!(
            generation = update.generation,
            "full assignment sync received, reconciling subscribers"
        );
        let assigned_addresses: std::collections::HashSet<String> = update
            .assignments
            .iter()
            .filter(|a| !a.rejected)
            .filter_map(|a| a.device.as_ref().map(|d| d.address.clone()))
            .collect();

        let current_addresses: Vec<String> = subscribers.keys().cloned().collect();
        for addr in current_addresses {
            if !assigned_addresses.contains(&addr) {
                info!(address = %addr, "assignment withdrawn — stopping subscriber");
                crate::subscriber::stop_subscriber(&addr, subscribers).await;
            }
        }
    }

    for assignment in update.assignments {
        // Capture the address BEFORE conversion: a malformed or
        // unconvertible device must still stop any obsolete subscriber —
        // it may have been retained by the full-sync address set.
        let address_hint = assignment
            .device
            .as_ref()
            .map(|d| d.address.clone())
            .unwrap_or_default();
        let Some(device) = assignment.device else {
            continue;
        };
        let mut target = match crate::api::target_from_managed_device(Some(device)) {
            Ok(t) => t,
            Err(e) => {
                // Fail closed: an unconvertible replacement must not
                // preserve stale acquisition authority.
                warn!(
                    address = %address_hint,
                    error = %e,
                    "invalid device in assignment — stopping any subscriber"
                );
                if !address_hint.is_empty() {
                    crate::subscriber::stop_subscriber(&address_hint, subscribers).await;
                    let stub = crate::config::TargetConfig {
                        address: address_hint.clone(),
                        ..Default::default()
                    };
                    publish_assignment_plan_status(
                        subscription_plan_tx,
                        &stub,
                        "rejected",
                        format!("invalid assignment device: {e:#}"),
                    );
                }
                continue;
            }
        };

        // Core sends resolved credentials
        target.username = Some(assignment.username);
        target.password = Some(assignment.password);

        if assignment.rejected {
            warn!(
                address = %target.address,
                reason = %assignment.reject_reason,
                "assignment rejected by core — ensuring no subscriber runs"
            );
            crate::subscriber::stop_subscriber(&target.address, subscribers).await;
            publish_assignment_plan_status(
                subscription_plan_tx,
                &target,
                "rejected",
                assignment.reject_reason.clone(),
            );
            if let Some(h) = &lifecycle {
                let plan = crate::subscriber::planned_subscription_plan_for_target(&target);
                crate::subscriber::SessionEmitter::for_plan(h, &target.address, &plan.plan_id)
                    .with_schema_binding(target.schema_binding.clone())
                    .emit_plan("failed", &assignment.reject_reason)
                    .await;
            }
            continue;
        }

        match crate::subscriber::spawn_subscriber_with_creds(
            target.clone(),
            bus,
            None, // debouncer is local to core
            subscription_plan_tx.as_ref(),
            subscribers,
            lifecycle.as_ref(),
        )
        .await
        {
            Ok(crate::subscriber::SpawnOutcome::Unchanged) => {}
            Ok(crate::subscriber::SpawnOutcome::Started) => {
                info!(address = %target.address, "assigned subscriber (re)started");
            }
            Ok(crate::subscriber::SpawnOutcome::Stopped) => {
                info!(address = %target.address, "assignment requires no acquisition — stream stopped");
            }
            Err(error) => {
                // Fail closed: an invalid replacement must not preserve
                // an obsolete insecure or broader subscription.
                warn!(address = %target.address, %error, "assigned subscriber failed to start");
                crate::subscriber::stop_subscriber(&target.address, subscribers).await;
                publish_assignment_plan_status(
                    subscription_plan_tx,
                    &target,
                    "rejected",
                    format!("{error:#}"),
                );
                if let Some(h) = &lifecycle {
                    let plan = crate::subscriber::planned_subscription_plan_for_target(&target);
                    crate::subscriber::SessionEmitter::for_plan(h, &target.address, &plan.plan_id)
                        .with_schema_binding(target.schema_binding.clone())
                        .emit_plan("failed", format!("{error:#}"))
                        .await;
                }
            }
        }
    }
}

/// Enforce the bounded disconnected-assignment lease: once the
/// assignment stream has been down longer than
/// `DISCONNECTED_ASSIGNMENT_LEASE`, every remaining subscriber is
/// stopped so stale remote authority cannot persist indefinitely.
/// Called on each reconnect retry; a no-op while connected or inside
/// the lease.
pub async fn enforce_assignment_disconnect_lease(
    subscribers: &mut crate::subscriber::SubscriberHandleMap,
    disconnected_since: &mut Option<Instant>,
) {
    let Some(since) = *disconnected_since else {
        return;
    };
    if since.elapsed() < DISCONNECTED_ASSIGNMENT_LEASE || subscribers.is_empty() {
        return;
    }
    warn!(
        lease_secs = DISCONNECTED_ASSIGNMENT_LEASE.as_secs(),
        held_subscribers = subscribers.len(),
        "assignment stream disconnect lease expired — stopping subscribers"
    );
    crate::subscriber::stop_all_subscribers(subscribers).await;
}

/// Publish a non-acquiring plan status (rejected/disabled) for an
/// assignment outcome. Uses the deterministic plan identity of the
/// target's acquisition config so status lands on the same plan the
/// operator sees; paths are cleared — nothing was requested.
fn publish_assignment_plan_status(
    subscription_plan_tx: &Option<mpsc::Sender<SubscriptionPlan>>,
    target: &crate::config::TargetConfig,
    state: &str,
    detail: String,
) {
    let Some(tx) = subscription_plan_tx else {
        return;
    };
    let mut plan = crate::subscriber::planned_subscription_plan_for_target(target);
    plan.state = state.to_string();
    plan.detail = detail;
    plan.paths.clear();
    if tx.try_send(plan).is_err() {
        warn!(address = %target.address, "subscription plan status channel full — status dropped");
    }
}

async fn create_ingest_client(
    cfg: &RuntimeConfig,
) -> Result<BonsaiGraphClient<tonic::transport::Channel>> {
    let mut endpoint = tonic::transport::Endpoint::from_shared(cfg.core_ingest_endpoint.clone())?;

    if cfg.tls.enabled {
        let tls = client_tls_config(&cfg.tls)?;
        endpoint = endpoint.tls_config(tls)?;
    }

    let channel = endpoint.connect().await?;
    Ok(BonsaiGraphClient::new(channel))
}

// ── M6E authenticated remote-collector YANG discovery ────────────────────────

/// How often the collector polls Core for pending discovery jobs.
const DISCOVERY_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Bounded concurrent device-discovery workers — a hung gNMI device can
/// never starve heartbeats, assignment updates or other jobs.
const DISCOVERY_MAX_CONCURRENT_JOBS: usize = 2;

/// Mirror the assignment stream into the discovery target map. Only
/// non-rejected, convertible assignments produce targets; rejected or
/// unconvertible devices are removed so stale credentials can never be
/// used for discovery.
fn update_discovery_targets(
    targets: &Arc<Mutex<HashMap<String, crate::config::TargetConfig>>>,
    update: &AssignmentUpdate,
) {
    let mut map = targets.lock().unwrap();
    if update.is_full_sync {
        map.clear();
    }
    for assignment in &update.assignments {
        let address = assignment
            .device
            .as_ref()
            .map(|d| d.address.clone())
            .unwrap_or_default();
        if assignment.rejected || address.is_empty() {
            map.remove(&address);
            continue;
        }
        match discovery_target_from_assignment(assignment) {
            Some(target) => {
                map.insert(target.address.clone(), target);
            }
            None => {
                map.remove(&address);
            }
        }
    }
}

/// Same conversion `handle_assignment_update` performs — Core-resolved
/// credentials arrive on the assignment, never from job payloads.
fn discovery_target_from_assignment(
    assignment: &DeviceAssignment,
) -> Option<crate::config::TargetConfig> {
    let device = assignment.device.clone()?;
    let mut target = crate::api::target_from_managed_device(Some(device)).ok()?;
    target.username = Some(assignment.username.clone());
    target.password = Some(assignment.password.clone());
    Some(target)
}

/// Bounded poller: obtains Core-issued discovery jobs over the existing
/// authenticated collector channel and executes them in OWNED workers.
/// Never blocks the assignment stream, heartbeats or shutdown.
///
/// Worker lifetime (M6E hardening): every spawned worker is tracked in a
/// `JoinSet` owned by THIS poller generation plus a per-job cancel
/// channel. Aborting the poller (assignment-stream disconnect or
/// shutdown) drops the JoinSet, which aborts every in-flight device
/// read — a blocked gNMI Get can never outlive its authority. Core
/// `cancelled_job_ids` and devices leaving the accepted assignment
/// view cancel the matching workers promptly; reconnects spawn a fresh
/// poller+JoinSet so obsolete worker authority is never revived.
pub async fn run_discovery_poller(
    mut client: BonsaiGraphClient<Channel>,
    collector_id: String,
    targets: Arc<Mutex<HashMap<String, crate::config::TargetConfig>>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let sem = Arc::new(tokio::sync::Semaphore::new(DISCOVERY_MAX_CONCURRENT_JOBS));
    // job_id → (assigned target address, cancel sender). Bounded by
    // Core's per-collector job caps; entries are removed as workers
    // finish so reconnects cannot accumulate stale handles.
    let mut workers: tokio::task::JoinSet<String> = tokio::task::JoinSet::new();
    let mut worker_meta: HashMap<String, (String, watch::Sender<bool>)> = HashMap::new();
    let mut interval = tokio::time::interval(DISCOVERY_POLL_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                // JoinSet drop aborts every tracked worker; explicit
                // abort keeps teardown deterministic.
                workers.abort_all();
                return;
            }
            _ = interval.tick() => {}
        }
        // Reap finished workers and forget their cancel handles.
        while let Some(joined) = workers.try_join_next() {
            match joined {
                Ok(job_id) => {
                    worker_meta.remove(&job_id);
                }
                Err(error) => {
                    if !error.is_cancelled() {
                        tracing::debug!(%error, "yang discovery worker failed");
                    }
                }
            }
        }
        // Fence workers whose device lost its accepted assignment —
        // reassignment/withdrawal must not let a worker keep using
        // obsolete credentials. Core-side admission fences results
        // regardless; this bounds the device I/O itself.
        {
            let map = targets.lock().unwrap();
            let stale: Vec<String> = worker_meta
                .iter()
                .filter(|(_, (address, _))| !map.contains_key(address))
                .map(|(job_id, _)| job_id.clone())
                .collect();
            drop(map);
            for job_id in stale {
                if let Some((_, cancel)) = worker_meta.remove(&job_id) {
                    let _ = cancel.send(true);
                }
            }
        }
        let req = PollYangDiscoveryJobsRequest {
            collector_id: collector_id.clone(),
            protocol_version: crate::api::PROTOCOL_VERSION,
        };
        let resp = match client.poll_yang_discovery_jobs(req).await {
            Ok(r) => r.into_inner(),
            Err(error) => {
                tracing::debug!(%error, %collector_id, "yang discovery poll failed");
                continue;
            }
        };
        // A pre-contract core/session gets an explicit unsupported
        // signal and zero executable jobs.
        if !resp.discovery_supported {
            continue;
        }
        // Core-cancelled jobs: withdraw local execution authority now —
        // the worker stops before submitting rather than finishing
        // device I/O under a dead job.
        for job_id in &resp.cancelled_job_ids {
            if let Some((_, cancel)) = worker_meta.get(job_id) {
                let _ = cancel.send(true);
            }
        }
        for job in resp.jobs {
            // Resolve the device strictly from the local assignment
            // view — a job can only run against a currently assigned,
            // credential-bearing target. Unknown devices are skipped;
            // the durable deadline bounds the wait.
            let target = {
                let map = targets.lock().unwrap();
                map.get(&job.device_address).cloned().or_else(|| {
                    let canonical = crate::registry::canonical_device_key(&job.device_address);
                    map.values()
                        .find(|t| crate::registry::canonical_device_key(&t.address) == canonical)
                        .cloned()
                })
            };
            let Some(target) = target else {
                continue;
            };
            // Never run the same durable job twice concurrently in
            // this poller generation.
            if worker_meta.contains_key(&job.job_id) {
                continue;
            }
            let datastore = if job.datastore.is_empty() {
                None
            } else {
                Some(job.datastore.clone())
            };
            let sem = Arc::clone(&sem);
            let mut worker_client = client.clone();
            let worker_id = collector_id.clone();
            let mut worker_shutdown = shutdown.clone();
            let (cancel_tx, mut cancel_rx) = watch::channel(false);
            worker_meta.insert(job.job_id.clone(), (target.address.clone(), cancel_tx));
            let worker_job_id = job.job_id.clone();
            workers.spawn(async move {
                // Bound concurrency AND cancellation while waiting for
                // a permit — a queued worker must not pin a slot past
                // its authority.
                let _permit = tokio::select! {
                    _ = cancel_rx.changed() => return worker_job_id,
                    _ = worker_shutdown.changed() => return worker_job_id,
                    permit = sem.acquire_owned() => match permit {
                        Ok(p) => p,
                        Err(_) => return worker_job_id,
                    },
                };
                let submission = tokio::select! {
                    _ = cancel_rx.changed() => return worker_job_id,
                    _ = worker_shutdown.changed() => return worker_job_id,
                    submission = crate::yang_discovery::execute_discovery_job(
                        &target,
                        datastore.as_deref(),
                        job.deadline_ns,
                    ) => submission,
                };
                let result = crate::yang_discovery::submission_to_result(
                    &job,
                    &worker_id,
                    submission,
                    crate::api::PROTOCOL_VERSION,
                );
                // A failed submit leaves the job dispatched until its
                // deadline or a fresh session redispatches it — Core
                // remains the authority on acceptance.
                match worker_client.submit_yang_discovery_result(result).await {
                    Ok(ack) => {
                        let ack = ack.into_inner();
                        if !ack.accepted {
                            tracing::debug!(
                                job_id = %job.job_id,
                                reason = %ack.reason,
                                "core rejected discovery result"
                            );
                        }
                    }
                    Err(error) => {
                        tracing::debug!(%error, job_id = %job.job_id, "discovery result submit failed");
                    }
                }
                worker_job_id
            });
        }
    }
}
