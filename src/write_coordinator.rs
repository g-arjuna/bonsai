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
        /// Response sender for the generated ID.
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
    slot: &Arc<std::sync::Mutex<Option<Arc<crate::registry::ApiRegistry>>>>,
    update: &TelemetryUpdate,
) -> bool {
    let Some(metadata) = update.critical_observation.as_ref() else {
        return false;
    };
    let registry = slot.lock().unwrap().clone();
    registry.is_some_and(|registry| {
        registry
            .find_by_canonical_address(&update.target)
            .ok()
            .flatten()
            .is_some_and(|target| {
                target.enabled
                    && target.collector_id.as_deref() == Some(metadata.collector_id.as_str())
                    && target.external_id.as_deref() == Some(metadata.device_identity.as_str())
            })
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
                Some(PriorityWriteRequest::Detection { device_address, rule_id, severity, features_json, source_types_json, latency_ns, fired_at_ns, state_change_event_id, source_event_ids, reply_to }) => {
                    // Flush pending telemetry so the detection sees the latest graph state.
                    if !telemetry_batch.is_empty() {
                        flush_telemetry_batch(&store, &mut telemetry_batch).await;
                    }
                    if !sub_status_pending.is_empty() {
                        flush_sub_status_batch(&store, &mut sub_status_pending).await;
                    }
                    let res = store.write_detection(device_address.clone(), rule_id.clone(), severity, features_json.clone(), source_types_json, latency_ns, fired_at_ns, state_change_event_id, source_event_ids).await;
                    let vendor = extract_vendor(&features_json);
                    let playbook_matched = if cfg.auto_propose {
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
                        if !playbook_matched {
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
                        flush_telemetry_batch(&store, &mut telemetry_batch).await;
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
                        flush_telemetry_batch(&store, &mut telemetry_batch).await;
                        flush_sub_status_batch(&store, &mut sub_status_pending).await;
                    }
                }
                Some(WriteRequest::CriticalTelemetry { update, reply_to }) => {
                    // Preserve admission order across the ordinary batch boundary,
                    // then commit this critical observation as an individually
                    // acknowledged graph write. This reuses the single graph
                    // writer/store; it is not a second projection path.
                    if !telemetry_batch.is_empty() {
                        flush_telemetry_batch(&store, &mut telemetry_batch).await;
                    }
                    if !sub_status_pending.is_empty() {
                        flush_sub_status_batch(&store, &mut sub_status_pending).await;
                    }
                    let execution_authority_valid = cfg
                        .critical_authority_registry
                        .as_ref()
                        .is_none_or(|slot| critical_authority_current(slot, &update));
                    let result = if !execution_authority_valid {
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
                                                && projection.device_identity != metadata.device_identity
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
                    flush_telemetry_batch(&store, &mut telemetry_batch).await;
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

async fn flush_telemetry_batch(store: &Arc<GraphStore>, batch: &mut Vec<TelemetryUpdate>) {
    let updates = std::mem::replace(batch, Vec::with_capacity(batch.capacity()));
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

    fn critical_update(sequence: u64, observation_id: &str) -> TelemetryUpdate {
        TelemetryUpdate {
            target: "192.0.2.20:57400".to_string(),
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
            collector_id: "collector-a".to_string(),
            critical_observation: Some(crate::telemetry::CriticalObservationMetadata {
                observation_id: observation_id.to_string(),
                observation_class: crate::observation::CLASS_INTERFACE_OPER_STATE.to_string(),
                collector_id: "collector-a".to_string(),
                collector_epoch: "00000000000000000001".to_string(),
                collector_sequence: sequence,
                collector_received_at_ns: 101 + sequence as i64,
                event_time_quality: "source_reported_unverified".to_string(),
                device_identity: "inventory:dc-a:device:rtr-a".to_string(),
                scope: "scope-a".to_string(),
                authority_epoch: 1,
                authority_instance: 1,
                collector_session_generation: 1,
                execution_generation: 1,
                lifecycle: "observed_transition".to_string(),
            }),
        }
    }

    #[tokio::test]
    async fn critical_projection_revalidates_registry_authority_before_graph_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        let graph = Arc::new(
            GraphStore::open(
                dir.path().join("graph.db").to_str().expect("utf8"),
                128 * 1024 * 1024,
            )
            .expect("graph"),
        );
        let registry = Arc::new(
            crate::registry::ApiRegistry::open(dir.path().join("registry.json"), vec![])
                .expect("registry"),
        );
        let target = crate::config::TargetConfig {
            address: "192.0.2.20:57400".to_string(),
            enabled: true,
            collector_id: Some("collector-a".to_string()),
            external_id: Some("inventory:dc-a:device:rtr-a".to_string()),
            ..Default::default()
        };
        registry.add_device(target).expect("add target");
        let registry_slot = Arc::new(std::sync::Mutex::new(Some(registry)));
        let depth = Arc::new(AtomicUsize::new(0));
        let coordinator = WriteCoordinator::new(
            graph,
            WriteCoordinatorConfig {
                critical_authority_registry: Some(Arc::clone(&registry_slot)),
                ..Default::default()
            },
            depth,
        );

        let (tx, rx) = oneshot::channel();
        coordinator
            .submit(WriteRequest::CriticalTelemetry {
                update: critical_update(1, "obs-valid"),
                reply_to: tx,
            })
            .await
            .expect("submit valid");
        assert_eq!(
            rx.await.expect("valid reply").expect("valid graph write"),
            CriticalProjectionDisposition::Applied
        );

        // Registry authority is re-evaluated when the critical write executes,
        // not merely when it entered the coordinator queue. A withdrawn or
        // reassigned device therefore cannot mutate canonical current state.
        let registry = registry_slot.lock().unwrap().clone().expect("registry");
        let mut reassigned = registry
            .find_by_canonical_address("192.0.2.20:57400")
            .expect("lookup")
            .expect("target");
        reassigned.collector_id = Some("collector-b".to_string());
        registry
            .update_device_with_audit(reassigned, "test", "reassign")
            .expect("reassign");
        let (tx, rx) = oneshot::channel();
        coordinator
            .submit(WriteRequest::CriticalTelemetry {
                update: critical_update(2, "obs-revoked"),
                reply_to: tx,
            })
            .await
            .expect("submit revoked");
        assert_eq!(
            rx.await
                .expect("revoked reply")
                .expect("revoked graph outcome"),
            CriticalProjectionDisposition::AuthoritySuppressed
        );
    }
}
