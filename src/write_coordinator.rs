use anyhow::{Context, Result};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};

/// Sent by the write coordinator when an unmatched detection fires and
/// `auto_investigate_unmatched` is enabled. The HTTP layer consumes this
/// after AppState is available to create and spawn the investigation.
#[derive(Debug)]
pub struct AutoInvestigateRequest {
    pub detection_id: String,
    pub device_address: String,
    pub rule_id: String,
}

use crate::graph::{GraphStore, SubscriptionStatusWrite};
use crate::resource_governor::GovernorHandle;
use crate::telemetry::TelemetryUpdate;

static GLOBAL_QUEUE_DEPTH: AtomicUsize = AtomicUsize::new(0);
static GLOBAL_QUEUE_CAPACITY: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Clone, Copy, Default)]
pub struct CoordinatorSnapshot {
    pub queue_depth: usize,
    pub queue_capacity: usize,
    pub queue_pct: u64,
}

pub fn snapshot() -> CoordinatorSnapshot {
    let depth = GLOBAL_QUEUE_DEPTH.load(Ordering::Relaxed);
    let capacity = GLOBAL_QUEUE_CAPACITY.load(Ordering::Relaxed);
    let pct = if capacity > 0 {
        (depth as u64 * 100) / capacity as u64
    } else {
        0
    };
    CoordinatorSnapshot {
        queue_depth: depth,
        queue_capacity: capacity,
        queue_pct: pct,
    }
}

/// Explicit disposition for a synchronously acknowledged critical graph write.
/// `Applied` includes exact idempotent re-application; both are terminal
/// successful receipt dispositions. `HistoricalNotCurrent` means the graph
/// transaction succeeded as a fenced no-op because newer authoritative evidence
/// already owns current state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CriticalProjectionDisposition {
    Applied,
    HistoricalNotCurrent,
    /// The canonical graph entity is owned by a different scoped subject and
    /// the current graph identity model cannot represent both unambiguously.
    AuthoritySuppressed,
}

/// High-throughput telemetry and subscription updates — batched.
pub enum WriteRequest {
    /// Batchable telemetry updates.
    Telemetry(TelemetryUpdate),
    /// Critical durable-receipt projection. Critical updates are written
    /// synchronously after any ordinary batch is flushed so the caller receives
    /// an explicit graph-commit outcome; queue insertion is never treated as
    /// projection completion.
    CriticalTelemetry {
        update: TelemetryUpdate,
        reply_to: oneshot::Sender<Result<CriticalProjectionDisposition>>,
    },
    /// Subscription status tracking — coalesced, never interrupts telemetry batch.
    SubscriptionStatus(SubscriptionStatusWrite),
}

/// Low-volume priority writes that need the freshest graph state.
/// Kept on a separate small channel so they never force-flush the telemetry batch.
pub enum PriorityWriteRequest {
    /// Detection events.
    Detection {
        device_address: String,
        rule_id: String,
        severity: String,
        features_json: String,
        source_types_json: String,
        latency_ns: i64,
        fired_at_ns: i64,
        state_change_event_id: String,
        source_event_ids: Vec<String>,
        /// Optional stable idempotent detection identity. Ordinary detections
        /// leave this None and retain generated UUID behavior.
        detection_id: Option<String>,
        /// Response sender for the generated or existing ID.
        reply_to: oneshot::Sender<Result<String>>,
    },
    /// Remediation actions.
    Remediation {
        detection_id: String,
        action: String,
        status: String,
        detail_json: String,
        attempted_at_ns: i64,
        completed_at_ns: i64,
        /// Response sender for the generated ID.
        reply_to: oneshot::Sender<Result<String>>,
    },
}

#[cfg(test)]
pub struct CriticalExecutionTestGate {
    pub entered: tokio::sync::Barrier,
    pub release: tokio::sync::Barrier,
}

#[cfg(test)]
impl CriticalExecutionTestGate {
    pub fn new() -> Self {
        Self {
            entered: tokio::sync::Barrier::new(2),
            release: tokio::sync::Barrier::new(2),
        }
    }

    async fn wait(&self) {
        self.entered.wait().await;
        self.release.wait().await;
    }
}

#[derive(Clone)]
pub struct WriteCoordinatorConfig {
    pub batch_size: usize,
    pub flush_interval: Duration,
    pub queue_capacity: usize,
    /// When set, the coordinator consults write pressure and memory pressure flags
    /// to expand the effective batch size under load (C4-N2 / T6-1).
    pub governor: Option<GovernorHandle>,
    /// When Some, auto-proposals are enabled and this library is consulted on every Detection write.
    pub playbook_library: Option<std::sync::Arc<crate::playbook::PlaybookLibrary>>,
    pub auto_propose: bool,
    /// When Some, unmatched detections are forwarded here so the HTTP layer
    /// can spawn an AI investigation after AppState is available.
    pub investigation_tx: Option<mpsc::Sender<AutoInvestigateRequest>>,
    /// Shared registry slot used to revalidate critical projection authority
    /// at dequeue/execution time. The pre-enqueue check alone cannot fence an
    /// assignment withdrawn while the write waited in the bounded coordinator
    /// queue.
    pub critical_authority_registry:
        Option<Arc<std::sync::Mutex<Option<Arc<crate::registry::ApiRegistry>>>>>,
    /// Shared collector-manager slot used to verify that the admitted
    /// assignment-authority instance and collector registration generation are
    /// still current when the queued write executes.
    pub critical_authority_manager:
        Option<Arc<std::sync::Mutex<Option<Arc<crate::assignment::CollectorManager>>>>>,
    /// Session registry used to verify that the observation's execution is
    /// still the open fence-head execution at projection time. Terminal or
    /// superseded executions remain durable evidence but cannot mutate current
    /// state merely because no newer graph fence exists.
    pub critical_session_registry:
        Option<Arc<crate::subscription_sessions::SubscriptionSessionRegistry>>,
    #[cfg(test)]
    pub critical_execution_test_gate: Option<Arc<CriticalExecutionTestGate>>,
}

impl Default for WriteCoordinatorConfig {
    fn default() -> Self {
        Self {
            batch_size: 256,
            flush_interval: Duration::from_secs(1),
            queue_capacity: 4096,
            governor: None,
            playbook_library: None,
            auto_propose: false,
            investigation_tx: None,
            critical_authority_registry: None,
            critical_authority_manager: None,
            critical_session_registry: None,
            #[cfg(test)]
            critical_execution_test_gate: None,
        }
    }
}

pub struct WriteCoordinator {
    tx: mpsc::Sender<WriteRequest>,
    priority_tx: mpsc::Sender<PriorityWriteRequest>,
    depth: Arc<AtomicUsize>,
    capacity: usize,
}

impl WriteCoordinator {
    pub fn new(
        store: Arc<GraphStore>,
        cfg: WriteCoordinatorConfig,
        depth: Arc<AtomicUsize>,
    ) -> Self {
        let capacity = cfg.queue_capacity;
        GLOBAL_QUEUE_CAPACITY.store(capacity, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(capacity);
        let (priority_tx, priority_rx) = mpsc::channel(256);
        let depth_clone = Arc::clone(&depth);

        tokio::spawn(async move {
            run_coordinator(rx, priority_rx, store, cfg, depth_clone).await;
        });

        Self {
            tx,
            priority_tx,
            depth,
            capacity,
        }
    }

    pub async fn submit(&self, req: WriteRequest) -> Result<()> {
        let res = self
            .tx
            .send(req)
            .await
            .context("write coordinator channel closed");
        self.update_depth_metric();
        res
    }

    pub fn try_submit(&self, req: WriteRequest) -> Result<()> {
        let res = self
            .tx
            .try_send(req)
            .context("write coordinator channel full or closed");
        self.update_depth_metric();
        res
    }

    pub async fn submit_priority(&self, req: PriorityWriteRequest) -> Result<()> {
        self.priority_tx
            .send(req)
            .await
            .context("write coordinator priority channel closed")
    }

    pub fn queue_depth(&self) -> usize {
        self.depth.load(Ordering::Relaxed)
    }

    pub fn queue_fill_pct(&self) -> u64 {
        (self.queue_depth() as u64 * 100) / (self.capacity as u64)
    }

    fn update_depth_metric(&self) {
        let current_depth = self.capacity - self.tx.capacity();
        self.depth.store(current_depth, Ordering::Relaxed);
        metrics::gauge!("bonsai_write_coordinator_queue_depth").set(current_depth as f64);

        // G6: Track queue saturation events
        let fill_pct = (current_depth as u64 * 100) / (self.capacity as u64);
        if fill_pct >= 95 {
            metrics::counter!("bonsai_queue_saturation_total", "threshold" => "95pct").increment(1);
        } else if fill_pct >= 80 {
            metrics::counter!("bonsai_queue_saturation_total", "threshold" => "80pct").increment(1);
        }
    }
}

fn critical_authority_current(
    registry_slot: &Arc<std::sync::Mutex<Option<Arc<crate::registry::ApiRegistry>>>>,
    manager_slot: &Arc<std::sync::Mutex<Option<Arc<crate::assignment::CollectorManager>>>>,
    session_registry: &Arc<crate::subscription_sessions::SubscriptionSessionRegistry>,
    update: &TelemetryUpdate,
) -> bool {
    let Some(metadata) = update.critical_observation.as_ref() else {
        return false;
    };
    let Some(registry) = registry_slot.lock().unwrap().clone() else {
        return false;
    };
    let target_ok = registry
        .find_by_canonical_address(&update.target)
        .ok()
        .flatten()
        .is_some_and(|target| {
            target.enabled
                && target.collector_id.as_deref() == Some(metadata.collector_id.as_str())
                && target.external_id.as_deref() == Some(metadata.device_identity.as_str())
        });
    if !target_ok {
        return false;
    }
    let binding_scope_valid = registry
        .sqlite_store()
        .and_then(|store| {
            store
                .list_exporter_bindings(
                    Some(&metadata.scope),
                    Some(crate::collector_auth::COLLECTOR_PROTOCOL),
                    false,
                )
                .ok()
        })
        .is_some_and(|bindings| {
            bindings
                .iter()
                .any(|binding| binding.exporter_id == metadata.collector_id)
        });
    if !binding_scope_valid {
        return false;
    }
    // Restart/periodic recovery republication carries immutable evidence from
    // a prior execution domain. Requiring that original session or core-boot
    // authority instance to remain active would make recovery impossible after
    // the very restart it is meant to repair. Recovery therefore requalifies
    // against the current canonical assignment and active scope binding above;
    // staleness/replacement remains fenced by the durable lifecycle and graph
    // authority position. Live queued telemetry receives no such exemption:
    // withdrawal or execution replacement between admission and dequeue fails
    // closed below.
    if metadata.recovery_replay {
        return true;
    }
    let Some(manager) = manager_slot.lock().unwrap().clone() else {
        return false;
    };
    if !manager.authority_instance_is_current(
        &metadata.collector_id,
        &update.target,
        metadata.authority_epoch,
        metadata.authority_instance,
    ) || manager.active_session_generation(&metadata.collector_id)
        != Some(metadata.collector_session_generation)
    {
        return false;
    }
    session_registry
        .verified_session_execution(
            &update.target,
            &update.plan_id,
            &update.session_id,
            &metadata.collector_id,
        )
        .is_some_and(|(rank, open_head_execution)| {
            open_head_execution
                && rank.epoch == metadata.authority_epoch
                && rank.instance == metadata.authority_instance
                && rank.session_gen == metadata.collector_session_generation
                && rank.exec_gen == metadata.execution_generation
        })
}

fn metric_authority_current(
    registry_slot: &Arc<std::sync::Mutex<Option<Arc<crate::registry::ApiRegistry>>>>,
    manager_slot: &Arc<std::sync::Mutex<Option<Arc<crate::assignment::CollectorManager>>>>,
    session_registry: &Arc<crate::subscription_sessions::SubscriptionSessionRegistry>,
    update: &TelemetryUpdate,
) -> bool {
    let Some(metadata) = update.metric_authority.as_ref() else {
        return false;
    };
    let Some(registry) = registry_slot.lock().unwrap().clone() else {
        return false;
    };
    let target_ok = registry
        .find_by_canonical_address(&update.target)
        .ok()
        .flatten()
        .is_some_and(|target| {
            target.enabled
                && target.collector_id.as_deref() == Some(metadata.collector_id.as_str())
                && target.external_id.as_deref() == Some(metadata.device_identity.as_str())
        });
    if !target_ok {
        return false;
    }
    let binding_scope_valid = registry
        .sqlite_store()
        .and_then(|store| {
            store
                .list_exporter_bindings(
                    Some(&metadata.scope),
                    Some(crate::collector_auth::COLLECTOR_PROTOCOL),
                    false,
                )
                .ok()
        })
        .is_some_and(|bindings| {
            bindings
                .iter()
                .any(|binding| binding.exporter_id == metadata.collector_id)
        });
    if !binding_scope_valid {
        return false;
    }
    let Some(manager) = manager_slot.lock().unwrap().clone() else {
        return false;
    };
    if !manager.authority_instance_is_current(
        &metadata.collector_id,
        &update.target,
        metadata.authority_epoch,
        metadata.authority_instance,
    ) || manager.active_session_generation(&metadata.collector_id)
        != Some(metadata.collector_session_generation)
    {
        return false;
    }
    session_registry
        .verified_session_execution(
            &update.target,
            &update.plan_id,
            &update.session_id,
            &metadata.collector_id,
        )
        .is_some_and(|(rank, open_head_execution)| {
            open_head_execution
                && rank.epoch == metadata.authority_epoch
                && rank.instance == metadata.authority_instance
                && rank.session_gen == metadata.collector_session_generation
                && rank.exec_gen == metadata.execution_generation
        })
}

async fn run_coordinator(
    mut rx: mpsc::Receiver<WriteRequest>,
    mut priority_rx: mpsc::Receiver<PriorityWriteRequest>,
    store: Arc<GraphStore>,
    cfg: WriteCoordinatorConfig,
    depth: Arc<AtomicUsize>,
) {
    info!(
        batch_size = cfg.batch_size,
        flush_interval = ?cfg.flush_interval,
        "write coordinator started"
    );

    let mut telemetry_batch: Vec<TelemetryUpdate> = Vec::with_capacity(cfg.batch_size);
    // Subscription status writes are cheap MERGE upserts. Accumulating them here
    // and flushing alongside the telemetry batch (on timer or when batch is full)
    // prevents each subscription renewal from interrupting mid-batch writes.
    let mut sub_status_pending: Vec<SubscriptionStatusWrite> = Vec::with_capacity(64);
    let mut flush_timer = tokio::time::interval(cfg.flush_interval);
    flush_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        // Under write pressure, expand batch size to 2× to make each DB write
        // cover more rows and reduce per-write overhead (C4-N2 / T6-1).
        let effective_batch = cfg
            .governor
            .as_ref()
            .filter(|g| g.write_pressure_active())
            .map(|_| cfg.batch_size * 2)
            .unwrap_or(cfg.batch_size);

        // biased: priority_rx is checked first on every iteration so Detection/Remediation
        // writes are never starved, but they also never interrupt a filling telemetry batch
        // because they arrive on a separate channel.
        tokio::select! {
            biased;
            preq = priority_rx.recv() => match preq {
                Some(PriorityWriteRequest::Detection { device_address, rule_id, severity, features_json, source_types_json, latency_ns, fired_at_ns, state_change_event_id, source_event_ids, detection_id, reply_to }) => {
                    // Flush pending telemetry so the detection sees the latest graph state.
                    if !telemetry_batch.is_empty() {
                        flush_telemetry_batch(&store, &cfg, &mut telemetry_batch).await;
                    }
                    if !sub_status_pending.is_empty() {
                        flush_sub_status_batch(&store, &mut sub_status_pending).await;
                    }
                    let res = store.write_detection_with_identity(device_address.clone(), rule_id.clone(), severity, features_json.clone(), source_types_json, latency_ns, fired_at_ns, state_change_event_id, source_event_ids, detection_id).await;
                    let vendor = extract_vendor(&features_json);
                    let association_only = rule_id == "interface_operational_episode"
                        || rule_id == crate::temporal_reconciliation_service::OI5_RECONCILIATION_RULE_ID
                        || rule_id == crate::deterministic_failure_investigation::OI6_INVESTIGATION_RULE_ID;
                    let playbook_matched = if association_only {
                        true
                    } else if cfg.auto_propose {
                        if let (Ok(det_id), Some(lib)) = (&res, &cfg.playbook_library) {
                            let vendor_ref = vendor.as_deref();
                            if let Some(pb) = lib.find(&rule_id, vendor_ref) {
                                let trust_key = crate::remediation::trust::TrustKey::new(
                                    &rule_id, "", "", &pb.name,
                                ).to_storage_key();
                                let steps = serde_json::to_string(&pb.steps)
                                    .unwrap_or_else(|_| "[]".to_string());
                                if let Err(e) = store.write_remediation_proposal(
                                    det_id.clone(),
                                    pb.name.clone(),
                                    trust_key,
                                    steps,
                                    "[]".to_string(),
                                    fired_at_ns,
                                ).await {
                                    warn!(error = %e, rule_id = %rule_id, "auto-proposal write failed");
                                }
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    } else {
                        // When auto_propose is off we still track whether a playbook
                        // exists so the auto-investigate gate works correctly.
                        cfg.playbook_library.as_ref()
                            .and_then(|lib| lib.find(&rule_id, vendor.as_deref()))
                            .is_some()
                    };

                    if let (Ok(det_id), Some(tx)) = (&res, &cfg.investigation_tx) {
                        if !association_only && !playbook_matched {
                            let req = AutoInvestigateRequest {
                                detection_id: det_id.clone(),
                                device_address: device_address.clone(),
                                rule_id: rule_id.clone(),
                            };
                            if let Err(e) = tx.try_send(req) {
                                warn!(error = %e, rule_id = %rule_id, "auto-investigate channel full or closed");
                            }
                        }
                    }
                    let _ = reply_to.send(res);
                }
                Some(PriorityWriteRequest::Remediation { detection_id, action, status, detail_json, attempted_at_ns, completed_at_ns, reply_to }) => {
                    if !telemetry_batch.is_empty() {
                        flush_telemetry_batch(&store, &cfg, &mut telemetry_batch).await;
                    }
                    if !sub_status_pending.is_empty() {
                        flush_sub_status_batch(&store, &mut sub_status_pending).await;
                    }
                    let res = store.write_remediation(detection_id, action, status, detail_json, attempted_at_ns, completed_at_ns).await;
                    let _ = reply_to.send(res);
                }
                None => break,
            },
            req = rx.recv() => match req {
                Some(WriteRequest::Telemetry(u)) => {
                    telemetry_batch.push(u);
                    if telemetry_batch.len() >= effective_batch {
                        flush_telemetry_batch(&store, &cfg, &mut telemetry_batch).await;
                        flush_sub_status_batch(&store, &mut sub_status_pending).await;
                    }
                }
                Some(WriteRequest::CriticalTelemetry { update, reply_to }) => {
                    // Preserve admission order across the ordinary batch boundary,
                    // then commit this critical observation as an individually
                    // acknowledged graph write. This reuses the single graph
                    // writer/store; it is not a second projection path.
                    if !telemetry_batch.is_empty() {
                        flush_telemetry_batch(&store, &cfg, &mut telemetry_batch).await;
                    }
                    if !sub_status_pending.is_empty() {
                        flush_sub_status_batch(&store, &mut sub_status_pending).await;
                    }
                    #[cfg(test)]
                    if let Some(gate) = cfg.critical_execution_test_gate.as_ref() {
                        gate.wait().await;
                    }
                    let receipt_is_historical = update.critical_observation.as_ref().is_some_and(
                        |metadata| {
                            metadata.lifecycle
                                == crate::observation::ObservationLifecycle::StaleEvidence.as_str()
                        },
                    );
                    let execution_authority_valid = match (
                        cfg.critical_authority_registry.as_ref(),
                        cfg.critical_authority_manager.as_ref(),
                        cfg.critical_session_registry.as_ref(),
                    ) {
                        (Some(registry), Some(manager), Some(sessions)) => {
                            critical_authority_current(registry, manager, sessions, &update)
                        }
                        // In the production wiring all three authority inputs are
                        // mandatory. Missing validation machinery must fail closed,
                        // not silently fall back to transport-order fencing.
                        _ => false,
                    };
                    let result = if receipt_is_historical {
                        Ok(CriticalProjectionDisposition::HistoricalNotCurrent)
                    } else if !execution_authority_valid {
                        Ok(CriticalProjectionDisposition::AuthoritySuppressed)
                    } else {
                        match store.write(update.clone()).await {
                            Ok(()) => {
                                let metadata = update.critical_observation.as_ref();
                                let if_name = crate::observation::interface_name(&update);
                                match (metadata, if_name) {
                                    (Some(metadata), Some(if_name)) => store
                                        .critical_interface_projection_state(&update.target, &if_name)
                                        .await
                                        .map(|projection| {
                                            if projection.observation_id == metadata.observation_id {
                                                CriticalProjectionDisposition::Applied
                                            } else if !metadata.device_identity.is_empty()
                                                && !projection.device_identity.is_empty()
                                                && (projection.device_identity != metadata.device_identity
                                                    || projection.observation_scope != metadata.scope)
                                            {
                                                CriticalProjectionDisposition::AuthoritySuppressed
                                            } else {
                                                CriticalProjectionDisposition::HistoricalNotCurrent
                                            }
                                        }),
                                    _ => Err(anyhow::anyhow!(
                                        "critical telemetry lacks structured interface projection identity"
                                    )),
                                }
                            }
                            Err(error) => Err(error),
                        }
                    };
                    if let Err(error) = &result {
                        warn!(%error, "critical telemetry graph projection failed");
                    }
                    let _ = reply_to.send(result);
                }
                Some(WriteRequest::SubscriptionStatus(s)) => {
                    // Coalesce — do not flush the telemetry batch on every subscription tick.
                    sub_status_pending.push(s);
                    if sub_status_pending.len() >= 128 {
                        flush_sub_status_batch(&store, &mut sub_status_pending).await;
                    }
                }
                None => break,
            },
            _ = flush_timer.tick() => {
                if !telemetry_batch.is_empty() {
                    flush_telemetry_batch(&store, &cfg, &mut telemetry_batch).await;
                }
                if !sub_status_pending.is_empty() {
                    flush_sub_status_batch(&store, &mut sub_status_pending).await;
                }
            }
        }

        let current_depth = cfg.queue_capacity.saturating_sub(rx.capacity());
        depth.store(current_depth, Ordering::Relaxed);
        GLOBAL_QUEUE_DEPTH.store(current_depth, Ordering::Relaxed);
        metrics::gauge!("bonsai_write_coordinator_queue_depth").set(current_depth as f64);
    }

    info!("write coordinator stopping");
}

fn revalidate_metric_authority_batch(
    cfg: &WriteCoordinatorConfig,
    updates: &mut [TelemetryUpdate],
) {
    // Metric authority is revalidated at graph execution time, not only at
    // authenticated ingress. Revocation/replacement while the bounded write
    // queue waited must not let device timestamps or stale sessions mutate
    // authoritative typed measurements. The raw update remains eligible for
    // legacy compatibility projection with the authority removed.
    if let (Some(registry), Some(manager), Some(sessions)) = (
        cfg.critical_authority_registry.as_ref(),
        cfg.critical_authority_manager.as_ref(),
        cfg.critical_session_registry.as_ref(),
    ) {
        for update in updates {
            if update.metric_authority.is_some()
                && !metric_authority_current(registry, manager, sessions, update)
            {
                metrics::counter!("bonsai_interface_metric_authority_suppressed_total")
                    .increment(1);
                if let Some(metadata) = update.metric_authority.as_mut() {
                    metadata.authority_suppressed = true;
                }
            }
        }
    } else {
        for update in updates {
            if update.metric_authority.is_some() {
                metrics::counter!("bonsai_interface_metric_authority_suppressed_total")
                    .increment(1);
                if let Some(metadata) = update.metric_authority.as_mut() {
                    metadata.authority_suppressed = true;
                }
            }
        }
    }
}

async fn flush_telemetry_batch(
    store: &Arc<GraphStore>,
    cfg: &WriteCoordinatorConfig,
    batch: &mut Vec<TelemetryUpdate>,
) {
    let mut updates = std::mem::replace(batch, Vec::with_capacity(batch.capacity()));
    revalidate_metric_authority_batch(cfg, &mut updates);
    let otlp_count = updates
        .iter()
        .filter(|u| u.path == "streaming/otlp/span" || u.path == "streaming/otlp/metrics")
        .count();
    if otlp_count > 0 {
        tracing::debug!(
            batch_len = updates.len(),
            otlp_count,
            "flush_telemetry_batch contains OTLP updates"
        );
    }
    if let Err(e) = store.write_batch(updates).await {
        warn!(error = %e, "telemetry batch write failed");
    }
}

fn extract_vendor(features_json: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(features_json).ok()?;
    v.get("vendor")
        .or_else(|| v.get("device_vendor"))
        .and_then(|s| s.as_str())
        .map(|s| s.to_string())
}

async fn flush_sub_status_batch(
    store: &Arc<GraphStore>,
    pending: &mut Vec<SubscriptionStatusWrite>,
) {
    let writes = std::mem::replace(pending, Vec::with_capacity(pending.capacity()));
    for s in writes {
        if let Err(e) = store.write_subscription_status(s).await {
            warn!(error = %e, "subscription status write failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry_identity::{
        BindingProvenance, BindingStatus, CanonicalDevice, TrustedBinding,
    };

    const TARGET: &str = "192.0.2.20:57400";
    const COLLECTOR: &str = "collector-a";
    const DEVICE_IDENTITY: &str = "inventory:dc-a:device:rtr-a";
    const SCOPE: &str = "scope-a";

    fn critical_update(sequence: u64, observation_id: &str) -> TelemetryUpdate {
        TelemetryUpdate {
            target: TARGET.to_string(),
            vendor: "nokia_srl".to_string(),
            hostname: "leaf-a".to_string(),
            role: "leaf".to_string(),
            site: "dc-a".to_string(),
            timestamp_ns: 100 + sequence as i64,
            path: "srl_nokia-interfaces:interface[name=ethernet-1/1]".to_string(),
            value: serde_json::json!({"oper-state": "up"}),
            plan_id: "plan-a".to_string(),
            session_id: "session-a".to_string(),
            source_protocol: "gnmi".to_string(),
            gnmi_path: Vec::new(),
            is_delete: false,
            collector_id: COLLECTOR.to_string(),
            metric_authority: None,
            critical_observation: Some(crate::telemetry::CriticalObservationMetadata {
                observation_id: observation_id.to_string(),
                observation_class: crate::observation::CLASS_INTERFACE_OPER_STATE.to_string(),
                collector_id: COLLECTOR.to_string(),
                collector_epoch: "00000000000000000001".to_string(),
                collector_sequence: sequence,
                collector_received_at_ns: 101 + sequence as i64,
                core_received_at_ns: 0,
                durable_accepted_at_ns: 0,
                event_time_quality: "source_reported_unverified".to_string(),
                device_identity: DEVICE_IDENTITY.to_string(),
                scope: SCOPE.to_string(),
                authority_epoch: 0,
                authority_instance: 0,
                collector_session_generation: 0,
                execution_generation: 1,
                lifecycle: "observed_transition".to_string(),
                recovery_replay: false,
            }),
        }
    }

    struct AuthorityFixture {
        registry: Arc<crate::registry::ApiRegistry>,
        manager: Arc<crate::assignment::CollectorManager>,
        sessions: Arc<crate::subscription_sessions::SubscriptionSessionRegistry>,
        authority_epoch: u64,
        authority_instance: u64,
        collector_session_generation: u64,
    }

    fn bind_collector_scope(registry: &crate::registry::ApiRegistry) {
        let sqlite = registry.sqlite_store().expect("sqlite store");
        let device = CanonicalDevice {
            device_id: String::new(),
            address: format!("collector:{COLLECTOR}"),
            site: Some(SCOPE.to_string()),
            hostname: None,
            created_at_ns: 0,
            updated_at_ns: 0,
            created_by: String::new(),
            updated_by: String::new(),
        };
        let dev = sqlite.upsert_canonical_device(&device, "test").unwrap();
        let binding = TrustedBinding {
            binding_id: crate::sqlite_store::SqliteStore::new_binding_id(),
            scope: SCOPE.to_string(),
            protocol: crate::collector_auth::COLLECTOR_PROTOCOL.to_string(),
            exporter_id: COLLECTOR.to_string(),
            device_id: dev.device_id,
            match_transport: None,
            match_reported_identity: None,
            match_exporter_claim: None,
            match_observation_domain: None,
            match_ingress_credential: Some("sha256:test".to_string()),
            provenance: BindingProvenance::OperatorProvisioned,
            status: BindingStatus::Active,
            created_at_ns: 0,
            updated_at_ns: 0,
            created_by: String::new(),
            updated_by: String::new(),
        };
        sqlite.upsert_exporter_binding(&binding, "test").unwrap();
    }

    async fn authority_fixture(dir: &tempfile::TempDir) -> AuthorityFixture {
        unsafe { std::env::set_var("BONSAI_WC_TEST_VAULT", "test-passphrase") };
        let registry = Arc::new(
            crate::registry::ApiRegistry::open(dir.path().join("registry.json"), vec![])
                .expect("registry"),
        );
        let target = crate::config::TargetConfig {
            address: TARGET.to_string(),
            enabled: true,
            collector_id: Some(COLLECTOR.to_string()),
            external_id: Some(DEVICE_IDENTITY.to_string()),
            ..Default::default()
        };
        registry.add_device(target).expect("add target");
        bind_collector_scope(&registry);
        let credentials = Arc::new(
            crate::credentials::CredentialVault::open(
                dir.path().join("vault"),
                "BONSAI_WC_TEST_VAULT",
            )
            .expect("vault"),
        );
        let sessions = Arc::new(crate::subscription_sessions::SubscriptionSessionRegistry::new());
        let manager = Arc::new(
            crate::assignment::CollectorManager::new(Arc::clone(&registry), credentials, vec![])
                .with_session_registry(Arc::clone(&sessions)),
        );
        let (mut assignment_rx, collector_session_generation) = manager
            .register_collector(
                COLLECTOR.to_string(),
                crate::api::PROTOCOL_VERSION_CURRENT,
                true,
            )
            .await
            .expect("register collector");
        let first = tokio::time::timeout(Duration::from_secs(2), assignment_rx.recv())
            .await
            .expect("assignment sync timeout")
            .expect("assignment sync");
        let authority_epoch = first.authority_epoch;
        let authority_instance = manager
            .session_authority_instance(COLLECTOR, TARGET, authority_epoch, first.generation)
            .expect("current authority instance");
        let outcome = sessions.apply(
            &crate::subscription_sessions::SessionLifecycleEvent {
                collector_id: COLLECTOR.to_string(),
                target: TARGET.to_string(),
                plan_id: "plan-a".to_string(),
                session_id: "session-a".to_string(),
                state: crate::subscription_sessions::state::SUBMITTED.to_string(),
                transition_seq: 1,
                authority_epoch,
                assignment_generation: first.generation,
                authority_instance,
                collector_session_generation,
                execution_generation: 1,
                occurred_at_ns: 1,
                detail: String::new(),
                submitted_paths: Vec::new(),
                acquisition: "automatic".to_string(),
                schema_binding: None,
            },
            true,
        );
        assert_eq!(outcome, crate::subscription_sessions::ApplyOutcome::Applied);
        // Keep the assignment receiver alive inside the fixture lifetime by
        // leaking only this tiny test receiver; dropping it does not withdraw
        // authority, but keeping it avoids depending on channel-close behavior.
        std::mem::forget(assignment_rx);
        AuthorityFixture {
            registry,
            manager,
            sessions,
            authority_epoch,
            authority_instance,
            collector_session_generation,
        }
    }

    fn qualified_update(fixture: &AuthorityFixture, sequence: u64, id: &str) -> TelemetryUpdate {
        let mut update = critical_update(sequence, id);
        let metadata = update.critical_observation.as_mut().unwrap();
        metadata.authority_epoch = fixture.authority_epoch;
        metadata.authority_instance = fixture.authority_instance;
        metadata.collector_session_generation = fixture.collector_session_generation;
        update
    }

    fn metric_authority_update(
        fixture: &AuthorityFixture,
        session_id: &str,
        execution_generation: u64,
    ) -> TelemetryUpdate {
        let mut update = critical_update(1, "metric-obs");
        update.critical_observation = None;
        update.metric_authority = Some(crate::telemetry::MetricAuthorityMetadata {
            device_identity: DEVICE_IDENTITY.to_string(),
            scope: SCOPE.to_string(),
            collector_id: COLLECTOR.to_string(),
            authority_epoch: fixture.authority_epoch,
            authority_instance: fixture.authority_instance,
            collector_session_generation: fixture.collector_session_generation,
            execution_generation,
            authority_suppressed: false,
        });
        update.session_id = session_id.to_string();
        update
    }

    fn metric_authority_config(
        fixture: &AuthorityFixture,
    ) -> (
        Arc<std::sync::Mutex<Option<Arc<crate::registry::ApiRegistry>>>>,
        Arc<std::sync::Mutex<Option<Arc<crate::assignment::CollectorManager>>>>,
    ) {
        (
            Arc::new(std::sync::Mutex::new(Some(Arc::clone(&fixture.registry)))),
            Arc::new(std::sync::Mutex::new(Some(Arc::clone(&fixture.manager)))),
        )
    }

    fn coordinator_fixture(
        graph: Arc<GraphStore>,
        fixture: &AuthorityFixture,
        gate: Option<Arc<CriticalExecutionTestGate>>,
    ) -> WriteCoordinator {
        let registry_slot = Arc::new(std::sync::Mutex::new(Some(Arc::clone(&fixture.registry))));
        let manager_slot = Arc::new(std::sync::Mutex::new(Some(Arc::clone(&fixture.manager))));
        WriteCoordinator::new(
            graph,
            WriteCoordinatorConfig {
                critical_authority_registry: Some(registry_slot),
                critical_authority_manager: Some(manager_slot),
                critical_session_registry: Some(Arc::clone(&fixture.sessions)),
                critical_execution_test_gate: gate,
                ..Default::default()
            },
            Arc::new(AtomicUsize::new(0)),
        )
    }

    async fn submit_one(
        coordinator: &WriteCoordinator,
        update: TelemetryUpdate,
    ) -> Result<CriticalProjectionDisposition> {
        let (tx, rx) = oneshot::channel();
        coordinator
            .submit(WriteRequest::CriticalTelemetry {
                update,
                reply_to: tx,
            })
            .await
            .expect("submit");
        rx.await.expect("reply")
    }

    #[tokio::test]
    async fn metric_authority_revalidation_is_exact_and_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fixture = authority_fixture(&dir).await;
        let (registry_slot, manager_slot) = metric_authority_config(&fixture);

        let valid = metric_authority_update(&fixture, "session-a", 1);
        assert!(metric_authority_current(
            &registry_slot,
            &manager_slot,
            &fixture.sessions,
            &valid
        ));
        let cfg = WriteCoordinatorConfig {
            critical_authority_registry: Some(Arc::clone(&registry_slot)),
            critical_authority_manager: Some(Arc::clone(&manager_slot)),
            critical_session_registry: Some(Arc::clone(&fixture.sessions)),
            ..Default::default()
        };
        let mut batch = vec![valid.clone()];
        revalidate_metric_authority_batch(&cfg, &mut batch);
        assert!(
            batch[0].metric_authority.is_some(),
            "currently valid authority must survive graph-time revalidation"
        );

        for (label, mut update) in [
            (
                "fabricated session identity",
                metric_authority_update(&fixture, "fabricated-session", 1),
            ),
            (
                "obsolete execution generation",
                metric_authority_update(&fixture, "session-a", 99),
            ),
        ] {
            assert!(
                !metric_authority_current(
                    &registry_slot,
                    &manager_slot,
                    &fixture.sessions,
                    &update
                ),
                "{label} must not validate"
            );
            update.metric_authority.as_mut().unwrap().authority_epoch = fixture.authority_epoch;
            let mut batch = vec![update];
            revalidate_metric_authority_batch(&cfg, &mut batch);
            assert!(
                batch[0]
                    .metric_authority
                    .as_ref()
                    .is_some_and(|authority| authority.authority_suppressed),
                "{label} must be fail-closed marked authority-suppressed"
            );
        }

        // Assignment revocation/reassignment invalidates authority even when
        // the session record is still present.
        let mut target = fixture
            .registry
            .find_by_canonical_address(TARGET)
            .expect("lookup")
            .expect("target");
        target.collector_id = Some("other-collector".to_string());
        fixture
            .registry
            .update_device(target)
            .expect("reassign target");
        let reassigned = metric_authority_update(&fixture, "session-a", 1);
        assert!(!metric_authority_current(
            &registry_slot,
            &manager_slot,
            &fixture.sessions,
            &reassigned
        ));

        // Restore the assignment so the next negative result is attributable
        // to execution replacement rather than the revocation just tested.
        let mut target = fixture
            .registry
            .find_by_canonical_address(TARGET)
            .expect("lookup")
            .expect("target");
        target.collector_id = Some(COLLECTOR.to_string());
        fixture
            .registry
            .update_device(target)
            .expect("restore assignment");

        // A replacement execution becomes the open head; the prior execution
        // remains historical evidence but cannot mutate current authoritative
        // metric state regardless of its device timestamp.
        let replacement = crate::subscription_sessions::SessionLifecycleEvent {
            collector_id: COLLECTOR.to_string(),
            target: TARGET.to_string(),
            plan_id: "plan-a".to_string(),
            session_id: "session-b".to_string(),
            state: crate::subscription_sessions::state::SUBMITTED.to_string(),
            transition_seq: 1,
            authority_epoch: fixture.authority_epoch,
            assignment_generation: 1,
            authority_instance: fixture.authority_instance,
            collector_session_generation: fixture.collector_session_generation,
            execution_generation: 2,
            occurred_at_ns: 2,
            detail: String::new(),
            submitted_paths: Vec::new(),
            acquisition: "automatic".to_string(),
            schema_binding: None,
        };
        assert_eq!(
            fixture.sessions.apply(&replacement, true),
            crate::subscription_sessions::ApplyOutcome::Applied
        );
        let old_execution = metric_authority_update(&fixture, "session-a", 1);
        assert!(!metric_authority_current(
            &registry_slot,
            &manager_slot,
            &fixture.sessions,
            &old_execution
        ));

        // Missing validation machinery is not permissive: authority is removed
        // before typed processing rather than trusted on transport order.
        let mut batch = vec![metric_authority_update(&fixture, "session-b", 2)];
        revalidate_metric_authority_batch(&WriteCoordinatorConfig::default(), &mut batch);
        assert!(
            batch[0]
                .metric_authority
                .as_ref()
                .is_some_and(|authority| authority.authority_suppressed)
        );
    }

    #[tokio::test]
    async fn critical_projection_revalidates_full_execution_authority_before_graph_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        let graph = Arc::new(
            GraphStore::open(
                dir.path().join("graph.db").to_str().expect("utf8"),
                128 * 1024 * 1024,
            )
            .expect("graph"),
        );
        let fixture = authority_fixture(&dir).await;
        let coordinator = coordinator_fixture(Arc::clone(&graph), &fixture, None);
        assert_eq!(
            submit_one(&coordinator, qualified_update(&fixture, 1, "obs-valid"))
                .await
                .expect("valid graph write"),
            CriticalProjectionDisposition::Applied
        );

        // A scope binding revoked after admission is revalidated at execution.
        let sqlite = fixture.registry.sqlite_store().expect("sqlite");
        let binding = sqlite
            .list_exporter_bindings(
                Some(SCOPE),
                Some(crate::collector_auth::COLLECTOR_PROTOCOL),
                false,
            )
            .expect("bindings")
            .into_iter()
            .find(|b| b.exporter_id == COLLECTOR)
            .expect("collector binding");
        sqlite
            .revoke_exporter_binding(&binding.binding_id, "test")
            .expect("revoke binding");
        assert_eq!(
            submit_one(
                &coordinator,
                qualified_update(&fixture, 2, "obs-scope-revoked")
            )
            .await
            .expect("revoked graph outcome"),
            CriticalProjectionDisposition::AuthoritySuppressed
        );
    }

    #[tokio::test]
    async fn authority_withdrawal_between_queue_and_dequeue_is_deterministically_suppressed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let graph = Arc::new(
            GraphStore::open(
                dir.path().join("graph.db").to_str().expect("utf8"),
                128 * 1024 * 1024,
            )
            .expect("graph"),
        );
        let fixture = authority_fixture(&dir).await;
        let gate = Arc::new(CriticalExecutionTestGate::new());
        let coordinator =
            coordinator_fixture(Arc::clone(&graph), &fixture, Some(Arc::clone(&gate)));
        let (tx, rx) = oneshot::channel();
        coordinator
            .submit(WriteRequest::CriticalTelemetry {
                update: qualified_update(&fixture, 1, "obs-withdrawn-mid-queue"),
                reply_to: tx,
            })
            .await
            .expect("submit critical");

        // The test gate proves the request was accepted into the coordinator
        // lane and reached dequeue. Withdraw authority before releasing the
        // execution-time validation point.
        gate.entered.wait().await;
        fixture
            .registry
            .assign_device_with_audit(TARGET, None, "test", "withdraw")
            .expect("withdraw assignment");
        fixture.manager.resync_collector(COLLECTOR).await;
        gate.release.wait().await;

        assert_eq!(
            rx.await.expect("reply").expect("graph outcome"),
            CriticalProjectionDisposition::AuthoritySuppressed
        );
        let projection = graph
            .critical_interface_projection_state(TARGET, "ethernet-1/1")
            .await
            .expect("projection state");
        assert!(
            projection.observation_id.is_empty(),
            "withdrawn authority must not establish current graph state: {projection:?}"
        );
    }

    #[tokio::test]
    async fn scoped_identity_collision_returns_authority_suppressed_without_merging_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        let graph = Arc::new(
            GraphStore::open(
                dir.path().join("graph.db").to_str().expect("utf8"),
                128 * 1024 * 1024,
            )
            .expect("graph"),
        );
        let fixture = authority_fixture(&dir).await;
        // Authorize a replacement collector in a second scope so ordinary
        // execution-time assignment/binding validation passes. The collision
        // must then be detected from the scoped canonical projection subject
        // rather than being conflated with ordinary binding absence.
        let sqlite = fixture.registry.sqlite_store().expect("sqlite");
        let device = CanonicalDevice {
            device_id: String::new(),
            address: "collector:collector-b".to_string(),
            site: Some("scope-b".to_string()),
            hostname: None,
            created_at_ns: 0,
            updated_at_ns: 0,
            created_by: String::new(),
            updated_by: String::new(),
        };
        let dev = sqlite.upsert_canonical_device(&device, "test").unwrap();
        let binding = TrustedBinding {
            binding_id: crate::sqlite_store::SqliteStore::new_binding_id(),
            scope: "scope-b".to_string(),
            protocol: crate::collector_auth::COLLECTOR_PROTOCOL.to_string(),
            exporter_id: "collector-b".to_string(),
            device_id: dev.device_id,
            match_transport: None,
            match_reported_identity: None,
            match_exporter_claim: None,
            match_observation_domain: None,
            match_ingress_credential: Some("sha256:scope-b".to_string()),
            provenance: BindingProvenance::OperatorProvisioned,
            status: BindingStatus::Active,
            created_at_ns: 0,
            updated_at_ns: 0,
            created_by: String::new(),
            updated_by: String::new(),
        };
        sqlite.upsert_exporter_binding(&binding, "test").unwrap();
        let coordinator = coordinator_fixture(Arc::clone(&graph), &fixture, None);
        assert_eq!(
            submit_one(&coordinator, qualified_update(&fixture, 1, "obs-scope-a"))
                .await
                .expect("first projection"),
            CriticalProjectionDisposition::Applied
        );
        fixture
            .registry
            .assign_device_with_audit(
                TARGET,
                Some("collector-b".to_string()),
                "test",
                "replace with scope-b collector",
            )
            .expect("assign replacement collector");

        let mut conflicting = qualified_update(&fixture, 2, "obs-scope-b");
        let metadata = conflicting.critical_observation.as_mut().unwrap();
        metadata.collector_id = "collector-b".to_string();
        metadata.scope = "scope-b".to_string();
        // Recovery replay deliberately requalifies current assignment/binding
        // without requiring the earlier collector's volatile execution. That
        // isolates this regression on scoped canonical-subject suppression.
        metadata.recovery_replay = true;
        assert_eq!(
            submit_one(&coordinator, conflicting)
                .await
                .expect("conflict outcome"),
            CriticalProjectionDisposition::AuthoritySuppressed,
            "same external device identity in a different scope must not silently migrate or merge"
        );
        let projection = graph
            .critical_interface_projection_state(TARGET, "ethernet-1/1")
            .await
            .expect("projection state");
        assert_eq!(projection.observation_id, "obs-scope-a");
        assert_eq!(projection.observation_scope, SCOPE);
    }

    #[tokio::test]
    async fn recovery_replay_requalifies_current_assignment_without_original_open_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let graph = Arc::new(
            GraphStore::open(
                dir.path().join("graph.db").to_str().expect("utf8"),
                128 * 1024 * 1024,
            )
            .expect("graph"),
        );
        let fixture = authority_fixture(&dir).await;
        let coordinator = coordinator_fixture(Arc::clone(&graph), &fixture, None);
        let mut replay = qualified_update(&fixture, 1, "obs-recovery-replay");
        replay
            .critical_observation
            .as_mut()
            .unwrap()
            .recovery_replay = true;
        fixture
            .sessions
            .retire_target(TARGET, "core restart ended original session");
        assert_eq!(
            submit_one(&coordinator, replay)
                .await
                .expect("replay outcome"),
            CriticalProjectionDisposition::Applied,
            "bounded recovery replay must not require the pre-restart session to remain open"
        );
    }

    #[tokio::test]
    async fn stale_receipt_completes_historical_without_current_state_write_or_active_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let graph = Arc::new(
            GraphStore::open(
                dir.path().join("graph.db").to_str().expect("utf8"),
                128 * 1024 * 1024,
            )
            .expect("graph"),
        );
        let fixture = authority_fixture(&dir).await;
        let coordinator = coordinator_fixture(Arc::clone(&graph), &fixture, None);
        let mut stale = qualified_update(&fixture, 1, "obs-stale");
        stale.critical_observation.as_mut().unwrap().lifecycle =
            crate::observation::ObservationLifecycle::StaleEvidence
                .as_str()
                .to_string();
        fixture.sessions.retire_target(TARGET, "session complete");
        assert_eq!(
            submit_one(&coordinator, stale)
                .await
                .expect("historical outcome"),
            CriticalProjectionDisposition::HistoricalNotCurrent
        );
        let projection = graph
            .critical_interface_projection_state(TARGET, "ethernet-1/1")
            .await
            .expect("projection state");
        assert!(
            projection.observation_id.is_empty(),
            "historical receipt must not establish state on an empty graph"
        );
    }
}
