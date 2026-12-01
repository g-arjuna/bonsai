use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex, watch};
use tracing::{info, warn};

use crate::config::{SyslogConfig, TargetConfig};
use crate::event_bus::InProcessBus;
use crate::receiver_supervisor::SharedReceiverSupervisor;
use crate::resource_governor::GovernorHandle;
use crate::shun::{ShunEngine, ShunOutcome};
use crate::streaming::netflow::{encode_key_component, resolve_flow_identity};
use crate::telemetry::TelemetryUpdate;
use crate::telemetry_identity::{IdentityResolution, TelemetrySourceIdentity};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SyslogCategory {
    Auth,
    Hardware,
    Software,
    Protocol,
    License,
    Custom,
}

impl SyslogCategory {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::Hardware => "hardware",
            Self::Software => "software",
            Self::Protocol => "protocol",
            Self::License => "license",
            Self::Custom => "custom",
        }
    }

    fn from_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auth" => Some(Self::Auth),
            "hardware" => Some(Self::Hardware),
            "software" => Some(Self::Software),
            "protocol" => Some(Self::Protocol),
            "license" => Some(Self::License),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SyslogEvent {
    pub timestamp_ns: i64,
    pub priority: Option<u8>,
    pub facility: Option<u8>,
    pub severity: Option<u8>,
    pub hostname: String,
    pub app_name: String,
    pub proc_id: String,
    pub msg_id: String,
    pub category: SyslogCategory,
    pub message: String,
    pub raw: String,
    pub transport: String,
    pub peer_addr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyslogFact {
    pub timestamp_ns: i64,
    pub fact_type: String,
    pub category: String,
    pub hostname: String,
    pub source_vendor: String,
    pub message: String,
    pub raw: String,
    pub transport: String,
    pub peer_addr: String,
    #[serde(default)]
    pub field_schema: BTreeMap<String, String>,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

pub async fn run_syslog_receiver(
    cfg: SyslogConfig,
    pattern_dir: String,
    targets: Vec<TargetConfig>,
    bus: Arc<InProcessBus>,
    shutdown: watch::Receiver<bool>,
    governor: Option<GovernorHandle>,
    shun_engine: Option<Arc<ShunEngine>>,
    pattern_rx: Option<watch::Receiver<Arc<SyslogFactExtractor>>>,
    supervisor: Option<SharedReceiverSupervisor>,
) -> Result<()> {
    let archive = SyslogArchive::open(&cfg.archive_path).await?;
    let fact_extractor = Arc::new(SyslogFactExtractor::load_from_dir(&pattern_dir));
    let target_map = Arc::new(SyslogTargetMap::new(&targets));
    let collector_id = cfg.collector_id.clone();
    let governor = governor.map(Arc::new);
    let shun_engine: Option<Arc<ShunEngine>> = shun_engine;
    let mut tasks = Vec::new();

    if !cfg.udp_addr.trim().is_empty() {
        let socket = UdpSocket::bind(&cfg.udp_addr)
            .await
            .with_context(|| format!("bind syslog UDP listener at {}", cfg.udp_addr))?;
        info!(addr = %cfg.udp_addr, "syslog UDP listener started");
        tasks.push(tokio::spawn(run_udp(
            socket,
            Arc::clone(&bus),
            archive.clone(),
            Arc::clone(&fact_extractor),
            Arc::clone(&target_map),
            collector_id.clone(),
            cfg.max_frame_bytes,
            shutdown.clone(),
            governor.clone(),
            shun_engine.clone(),
            pattern_rx.clone(),
            supervisor.clone(),
        )));
    }

    if !cfg.tcp_addr.trim().is_empty() {
        let listener = TcpListener::bind(&cfg.tcp_addr)
            .await
            .with_context(|| format!("bind syslog TCP listener at {}", cfg.tcp_addr))?;
        info!(addr = %cfg.tcp_addr, "syslog TCP listener started");
        tasks.push(tokio::spawn(run_tcp(
            listener,
            Arc::clone(&bus),
            archive.clone(),
            Arc::clone(&fact_extractor),
            Arc::clone(&target_map),
            collector_id,
            cfg.max_frame_bytes,
            TcpDeadlines::from_config(&cfg),
            shutdown.clone(),
            governor.clone(),
            shun_engine.clone(),
        )));
    }

    if tasks.is_empty() {
        warn!("syslog receiver enabled but both udp_addr and tcp_addr are empty");
        return Ok(());
    }

    for task in tasks {
        if let Err(error) = task.await {
            warn!(%error, "syslog receiver task panicked");
        }
    }

    Ok(())
}

/// BN-021e: per-source provisional identity context for syslog.
///
/// Syslog has no authenticated ingress: the observed transport endpoint
/// (UDP packet sender / TCP connection peer) is evidence only, and the
/// hostname/structured-data claims inside the message are self-reported.
/// Neither can mint a canonical `device_id`. The provisional
/// `syslogsrc/...` key scopes source-level correlation without ever
/// collapsing unrelated exporters.
#[derive(Clone)]
struct SyslogSource {
    /// Collision-resistant provisional key:
    /// `syslogsrc/{collector}/{transport}/{peer}[/conn{id}]`.
    source_key: String,
    /// "udp" | "tcp" — observed transport protocol.
    transport: &'static str,
    /// Observed transport endpoint `ip:port`, evidence only.
    peer_endpoint: String,
    collector_id: String,
    /// Per-connection discriminator for TCP (None for UDP).
    connection_id: Option<u64>,
}

impl SyslogSource {
    fn udp(peer: &str, collector_id: &str) -> Self {
        Self::build("udp", peer, collector_id, None)
    }

    fn tcp(peer: &str, collector_id: &str, connection_id: u64) -> Self {
        Self::build("tcp", peer, collector_id, Some(connection_id))
    }

    fn build(
        transport: &'static str,
        peer_endpoint: &str,
        collector_id: &str,
        connection_id: Option<u64>,
    ) -> Self {
        let mut key = format!(
            "syslogsrc/{}/{}/{}",
            encode_key_component(collector_id),
            transport,
            peer_endpoint
        );
        if let Some(conn) = connection_id {
            key.push_str(&format!("/conn{conn}"));
        }
        Self {
            source_key: key,
            transport,
            peer_endpoint: peer_endpoint.to_string(),
            collector_id: collector_id.to_string(),
            connection_id,
        }
    }

    /// Provisional identity envelope. Plain syslog transports can never
    /// produce a transport-attested `VerifiedIngressPrincipal`, so
    /// resolution is always provisional — bindings cannot claim this
    /// observation.
    fn identity(&self, reported_hostname: &str) -> TelemetrySourceIdentity {
        let mut identity = TelemetrySourceIdentity::observed(self.peer_endpoint.clone())
            .with_protocol("syslog")
            .with_exporter(self.source_key.clone())
            .with_collector(self.collector_id.clone());
        if !reported_hostname.trim().is_empty() {
            identity = identity.with_reported(reported_hostname);
        }
        identity
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_udp(
    socket: UdpSocket,
    bus: Arc<InProcessBus>,
    archive: SyslogArchive,
    mut fact_extractor: Arc<SyslogFactExtractor>,
    target_map: Arc<SyslogTargetMap>,
    collector_id: String,
    max_frame_bytes: usize,
    mut shutdown: watch::Receiver<bool>,
    governor: Option<Arc<GovernorHandle>>,
    shun_engine: Option<Arc<ShunEngine>>,
    mut pattern_rx: Option<watch::Receiver<Arc<SyslogFactExtractor>>>,
    supervisor: Option<SharedReceiverSupervisor>,
) {
    let mut buf = vec![0_u8; max_frame_bytes.max(1)];
    loop {
        let pattern_changed = async {
            match pattern_rx.as_mut() {
                Some(rx) => {
                    rx.changed().await.ok();
                    true
                }
                None => std::future::pending::<bool>().await,
            }
        };
        tokio::select! {
            _ = shutdown.changed() => {
                info!("syslog UDP listener stopping");
                break;
            }
            _ = pattern_changed => {
                if let Some(rx) = pattern_rx.as_ref() {
                    fact_extractor = rx.borrow().clone();
                    info!("syslog UDP: hot-reloaded pattern extractor");
                }
            }
            recv = socket.recv_from(&mut buf) => {
                match recv {
                    Ok((n, peer)) => {
                        if let Some(ref sup) = supervisor {
                            if let Ok(mut s) = sup.try_write() {
                                s.record_packet("syslog");
                            }
                        }
                        let raw = String::from_utf8_lossy(&buf[..n]).trim_end().to_string();
                        let src = SyslogSource::udp(&peer.to_string(), &collector_id);
                        handle_frame(
                            raw,
                            &src,
                            &bus,
                            &archive,
                            &fact_extractor,
                            &target_map,
                            governor.as_deref(),
                            shun_engine.as_deref(),
                        )
                        .await;
                    }
                    Err(error) => warn!(%error, "syslog UDP receive failed"),
                }
            }
        }
    }
}

// D4-1 T9: Maximum concurrent TCP connections to prevent resource exhaustion.
const MAX_TCP_CONNECTIONS: usize = 128;

/// M3 availability bounds for TCP connections: how long the receiver
/// waits for the first complete frame, for idle gaps between frames,
/// and for completion of a partially buffered frame.
#[derive(Clone, Copy)]
struct TcpDeadlines {
    initial: Duration,
    idle: Duration,
    frame: Duration,
}

impl TcpDeadlines {
    fn from_config(cfg: &crate::config::SyslogConfig) -> Self {
        Self {
            initial: Duration::from_secs(cfg.tcp_initial_timeout_secs),
            idle: Duration::from_secs(cfg.tcp_idle_timeout_secs),
            frame: Duration::from_secs(cfg.tcp_frame_timeout_secs),
        }
    }
}

/// Deadline for the next socket read on a TCP connection.
/// `first_frame` bounds the whole first frame cumulatively; `partial`
/// selects the frame-completion deadline once any bytes are buffered.
fn tcp_read_deadline(
    first_frame: bool,
    partial: bool,
    started: Instant,
    deadlines: &TcpDeadlines,
) -> Duration {
    if first_frame {
        deadlines.initial.saturating_sub(started.elapsed())
    } else if partial {
        deadlines.frame
    } else {
        deadlines.idle
    }
}

fn note_tcp_timeout(phase: &'static str, src: &SyslogSource) {
    metrics::counter!("bonsai_syslog_tcp_timeouts_total", "phase" => phase).increment(1);
    warn!(peer = %src.peer_endpoint, phase, "syslog TCP read deadline exceeded");
}

/// Await one `fill_buf` under the connection deadline and shutdown
/// signal. Returns `None` when the caller should close the connection
/// (timeout, EOF-error path handled by caller via empty check).
enum TcpBuf<'a> {
    Data(&'a [u8]),
    Eof,
    Timeout,
    Shutdown,
}

async fn tcp_fill_buf<'a, R: tokio::io::AsyncBufRead + Unpin>(
    reader: &'a mut R,
    deadline: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<TcpBuf<'a>, std::io::Error> {
    if deadline.is_zero() {
        return Ok(TcpBuf::Timeout);
    }
    tokio::select! {
        _ = shutdown.changed() => Ok(TcpBuf::Shutdown),
        res = tokio::time::timeout(deadline, reader.fill_buf()) => match res {
            Ok(Ok(buf)) if buf.is_empty() => Ok(TcpBuf::Eof),
            Ok(Ok(buf)) => Ok(TcpBuf::Data(buf)),
            Ok(Err(error)) => Err(error),
            Err(_) => Ok(TcpBuf::Timeout),
        },
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_tcp(
    listener: TcpListener,
    bus: Arc<InProcessBus>,
    archive: SyslogArchive,
    fact_extractor: Arc<SyslogFactExtractor>,
    target_map: Arc<SyslogTargetMap>,
    collector_id: String,
    max_frame_bytes: usize,
    deadlines: TcpDeadlines,
    mut shutdown: watch::Receiver<bool>,
    governor: Option<Arc<GovernorHandle>>,
    shun_engine: Option<Arc<ShunEngine>>,
) {
    let conn_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // BN-021e: monotonically increasing per-connection discriminator so
    // sequential TCP sessions from one peer never share a source key.
    let conn_seq = Arc::new(std::sync::atomic::AtomicU64::new(0));

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                info!("syslog TCP listener stopping");
                break;
            }
            accept = listener.accept() => {
                match accept {
                    Ok((stream, peer)) => {
                        let current = conn_count.load(std::sync::atomic::Ordering::Relaxed);
                        if current >= MAX_TCP_CONNECTIONS {
                            warn!(peer = %peer, limit = MAX_TCP_CONNECTIONS, "syslog TCP connection limit reached — rejecting");
                            metrics::counter!("bonsai_syslog_tcp_rejected_total").increment(1);
                            drop(stream);
                            continue;
                        }
                        conn_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        metrics::gauge!("bonsai_syslog_tcp_connections").set((current + 1) as f64);

                        let bus = Arc::clone(&bus);
                        let archive = archive.clone();
                        let fact_extractor = Arc::clone(&fact_extractor);
                        let target_map = Arc::clone(&target_map);
                        let governor = governor.clone();
                        let shun_engine = shun_engine.clone();
                        let conn_count = Arc::clone(&conn_count);
                        let conn_seq = Arc::clone(&conn_seq);
                        let conn_shutdown_rx = shutdown.clone();
                        let collector_id = collector_id.clone();
                        tokio::spawn(async move {
                            // D4-1 T9: RFC 6587 dual-mode TCP framing.
                            // Auto-detect: if stream starts with an ASCII digit, use
                            // octet-counting (e.g. "128 <pri>..."). Otherwise newline framing.
                            let mut reader = BufReader::new(stream);
                            let peer_str = peer.to_string();
                            let connection_id = conn_seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let src = SyslogSource::tcp(&peer_str, &collector_id, connection_id);
                            let started = Instant::now();
                            let mut conn_shutdown = conn_shutdown_rx;

                            // Peek first byte to detect framing mode, bounded by
                            // the initial-frame deadline.
                            let octet_counting = match tcp_fill_buf(
                                &mut reader,
                                deadlines.initial,
                                &mut conn_shutdown,
                            )
                            .await
                            {
                                Ok(TcpBuf::Data(buf)) => Some(buf[0].is_ascii_digit()),
                                Ok(TcpBuf::Eof) | Ok(TcpBuf::Shutdown) => None,
                                Ok(TcpBuf::Timeout) => {
                                    note_tcp_timeout("initial", &src);
                                    None
                                }
                                Err(error) => {
                                    warn!(%error, peer = %peer_str, "syslog TCP peek failed");
                                    None
                                }
                            };

                            if let Some(octet_counting) = octet_counting {
                                if octet_counting {
                                    run_tcp_octet_counting(
                                        &mut reader, max_frame_bytes, &src,
                                        &bus, &archive, &fact_extractor, &target_map,
                                        governor.as_deref(), shun_engine.as_deref(),
                                        &deadlines, &mut conn_shutdown, started,
                                    ).await;
                                } else {
                                    run_tcp_newline(
                                        &mut reader, max_frame_bytes, &src,
                                        &bus, &archive, &fact_extractor, &target_map,
                                        governor.as_deref(), shun_engine.as_deref(),
                                        &deadlines, &mut conn_shutdown, started,
                                    ).await;
                                }
                            }

                            let prev = conn_count.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                            metrics::gauge!("bonsai_syslog_tcp_connections").set((prev.saturating_sub(1)) as f64);
                        });
                    }
                    Err(error) => warn!(%error, "syslog TCP accept failed"),
                }
            }
        }
    }
}

// D4-1 T9: Newline-delimited TCP framing (legacy BSD syslog).
// M3: bounded — frames never exceed max_frame_bytes, every read is
// deadline-bounded (initial / idle / frame-completion), and shutdown
// cancels in-flight reads so connection slots are always released.
#[allow(clippy::too_many_arguments)]
async fn run_tcp_newline<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_frame_bytes: usize,
    src: &SyslogSource,
    bus: &Arc<InProcessBus>,
    archive: &SyslogArchive,
    fact_extractor: &SyslogFactExtractor,
    target_map: &SyslogTargetMap,
    governor: Option<&GovernorHandle>,
    shun_engine: Option<&ShunEngine>,
    deadlines: &TcpDeadlines,
    shutdown: &mut watch::Receiver<bool>,
    started: Instant,
) {
    let mut first_frame = true;
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    loop {
        buf.clear();
        // Assemble one newline-terminated frame without ever buffering
        // more than max_frame_bytes of unterminated payload.
        loop {
            let partial = !buf.is_empty();
            let deadline = tcp_read_deadline(first_frame, partial, started, deadlines);
            let phase = if first_frame {
                "initial"
            } else if partial {
                "frame"
            } else {
                "idle"
            };
            enum Step {
                Line(usize),
                More(usize),
                Eof,
                Oversize,
            }
            let step = match tcp_fill_buf(reader, deadline, shutdown).await {
                Ok(TcpBuf::Data(avail)) => {
                    if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                        buf.extend_from_slice(&avail[..=pos]);
                        Step::Line(pos + 1)
                    } else if buf.len() + avail.len() > max_frame_bytes {
                        Step::Oversize
                    } else {
                        buf.extend_from_slice(avail);
                        Step::More(avail.len())
                    }
                }
                Ok(TcpBuf::Eof) => Step::Eof,
                Ok(TcpBuf::Timeout) => {
                    note_tcp_timeout(phase, src);
                    return;
                }
                Ok(TcpBuf::Shutdown) => return,
                Err(error) => {
                    warn!(%error, peer = %src.peer_endpoint, "syslog TCP read failed");
                    return;
                }
            };
            match step {
                Step::Line(consumed) => {
                    reader.consume(consumed);
                    break;
                }
                Step::More(consumed) => reader.consume(consumed),
                Step::Eof => return,
                Step::Oversize => {
                    warn!(peer = %src.peer_endpoint, limit = max_frame_bytes, "syslog TCP newline frame exceeded limit");
                    metrics::counter!("bonsai_syslog_tcp_oversize_total").increment(1);
                    return;
                }
            }
        }
        handle_frame(
            String::from_utf8_lossy(&buf).trim_end().to_string(),
            src,
            bus,
            archive,
            fact_extractor,
            target_map,
            governor,
            shun_engine,
        )
        .await;
        first_frame = false;
    }
}

// D4-1 T9: RFC 6587 octet-counting TCP framing.
// Format: "<MSG_LEN> <syslog message>" where MSG_LEN is ASCII decimal length of the
// syslog message that follows the space after the length.
#[allow(clippy::too_many_arguments)]
async fn run_tcp_octet_counting<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_frame_bytes: usize,
    src: &SyslogSource,
    bus: &Arc<InProcessBus>,
    archive: &SyslogArchive,
    fact_extractor: &SyslogFactExtractor,
    target_map: &SyslogTargetMap,
    governor: Option<&GovernorHandle>,
    shun_engine: Option<&ShunEngine>,
    deadlines: &TcpDeadlines,
    shutdown: &mut watch::Receiver<bool>,
    started: Instant,
) {
    let mut first_frame = true;
    let mut len_buf = String::with_capacity(8);
    loop {
        // Read the length prefix: digits followed by a space. Each read
        // is bounded by the idle deadline (or the cumulative initial
        // deadline for the first frame).
        len_buf.clear();
        let mut found_space = false;
        loop {
            let deadline = tcp_read_deadline(first_frame, false, started, deadlines);
            let phase = if first_frame { "initial" } else { "idle" };
            let available = match tcp_fill_buf(reader, deadline, shutdown).await {
                Ok(TcpBuf::Data(buf)) => buf,
                Ok(TcpBuf::Eof) | Ok(TcpBuf::Shutdown) => return,
                Ok(TcpBuf::Timeout) => {
                    note_tcp_timeout(phase, src);
                    return;
                }
                Err(error) => {
                    warn!(%error, peer = %src.peer_endpoint, "syslog TCP octet-counting read failed");
                    return;
                }
            };
            // Scan for space separator within available bytes.
            let mut consumed = 0;
            let mut invalid = false;
            for &b in available {
                consumed += 1;
                if b == b' ' {
                    found_space = true;
                    break;
                }
                if !b.is_ascii_digit() || len_buf.len() > 7 {
                    // Not a valid octet-counting length; abort.
                    invalid = true;
                    break;
                }
                len_buf.push(b as char);
            }
            reader.consume(consumed);
            if invalid {
                warn!(peer = %src.peer_endpoint, "syslog TCP octet-counting: invalid length prefix");
                metrics::counter!("bonsai_syslog_tcp_protocol_errors_total").increment(1);
                return;
            }
            if found_space {
                break;
            }
        }

        let msg_len: usize = match len_buf.parse() {
            Ok(n) if n <= max_frame_bytes => n,
            Ok(n) => {
                warn!(peer = %src.peer_endpoint, bytes = n, "syslog TCP octet-counted frame exceeded limit");
                metrics::counter!("bonsai_syslog_tcp_oversize_total").increment(1);
                return;
            }
            Err(_) => {
                warn!(peer = %src.peer_endpoint, len = %len_buf, "syslog TCP octet-counting: invalid length");
                metrics::counter!("bonsai_syslog_tcp_protocol_errors_total").increment(1);
                return;
            }
        };

        // Read exactly msg_len bytes under the frame-completion deadline.
        let mut msg_buf = vec![0u8; msg_len];
        let deadline = tcp_read_deadline(first_frame, true, started, deadlines);
        let phase = if first_frame { "initial" } else { "frame" };
        if deadline.is_zero() {
            note_tcp_timeout(phase, src);
            return;
        }
        let read_res = tokio::select! {
            _ = shutdown.changed() => return,
            res = tokio::time::timeout(deadline, reader.read_exact(&mut msg_buf)) => res,
        };
        match read_res {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                warn!(%error, peer = %src.peer_endpoint, "syslog TCP octet-counting: incomplete frame");
                return;
            }
            Err(_) => {
                note_tcp_timeout(phase, src);
                return;
            }
        }

        let raw = String::from_utf8_lossy(&msg_buf).trim_end().to_string();
        handle_frame(
            raw,
            src,
            bus,
            archive,
            fact_extractor,
            target_map,
            governor,
            shun_engine,
        )
        .await;
        first_frame = false;
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_frame(
    raw: String,
    src: &SyslogSource,
    bus: &Arc<InProcessBus>,
    archive: &SyslogArchive,
    fact_extractor: &SyslogFactExtractor,
    target_map: &SyslogTargetMap,
    governor: Option<&GovernorHandle>,
    shun_engine: Option<&ShunEngine>,
) {
    if raw.is_empty() {
        return;
    }

    let event = parse_syslog(&raw, src.transport, &src.peer_endpoint, now_ns());
    metrics::counter!(
        "bonsai_syslog_events_total",
        "category" => event.category.as_str(),
        "transport" => src.transport.to_string()
    )
    .increment(1);

    if let Err(error) = archive.append(&event).await {
        warn!(%error, "failed to archive syslog event");
        metrics::counter!("bonsai_syslog_archive_errors_total").increment(1);
    }

    // BN-021e: hostname→target matching is a *candidate hypothesis* only.
    // A syslog hostname is self-reported message content — it can select
    // vendor patterns and annotate evidence, but it can never authorize
    // canonical device attribution.
    let target = target_map.resolve(&event);
    let facts = fact_extractor.extract(&event, &target.candidate_vendor());
    let resolution = resolve_flow_identity(&src.identity(&event.hostname), &[], None);
    let identity_json = provisional_identity_json(src, &target, &resolution, &event.hostname);

    // Suppress SRL infrastructure noise apps that produce no routing-relevant events.
    // These apps (e.g. sr_grpc_server TLS profile chatter) can account for 90%+ of
    // syslog volume on an idle lab node. Archive is already written above.
    const SYSLOG_NOISE_APPS: &[&str] = &["sr_grpc_server"];
    if SYSLOG_NOISE_APPS.contains(&event.app_name.as_str()) {
        metrics::counter!("bonsai_syslog_noise_suppressed_total").increment(1);
        return;
    }

    // Shun evaluation (D4-2 T2): drop or rate-limit before bus publish.
    // Archive write above is intentionally before this check. Device-
    // scoped rules match the unique candidate address (same semantics as
    // before — the hostname claim was always self-reported); otherwise
    // the provisional source key is used so global rules still apply.
    if let Some(engine) = shun_engine {
        let fact_type_refs: Vec<&str> = facts.iter().map(|f| f.fact_type.as_str()).collect();
        let shun_scope = match target.candidate_status {
            SyslogCandidateStatus::Unique => target.address.clone(),
            _ => src.source_key.clone(),
        };
        match engine.evaluate(&shun_scope, &event.message, &fact_type_refs) {
            ShunOutcome::Dropped { rule_id } => {
                metrics::counter!("bonsai_syslog_shunned_total", "action" => "drop").increment(1);
                tracing::debug!(rule_id, "syslog event dropped by shun rule");
                return;
            }
            ShunOutcome::RateLimited { rule_id } => {
                metrics::counter!("bonsai_syslog_shunned_total", "action" => "rate_limit")
                    .increment(1);
                tracing::debug!(rule_id, "syslog event rate-limited by shun rule");
                return;
            }
            ShunOutcome::Pass => {}
        }
    }

    // Under rate shedding or memory pressure, skip bus publish to relieve pipeline
    // pressure. Raw data is still archived above so no telemetry is permanently lost.
    // Memory pressure shedding (D2-10 T5): `should_shed()` covers both rate_shedding_active
    // and memory_pressure_active so the governor flag actually reduces RSS by avoiding
    // downstream graph writes, not just emitting a metric.
    if governor.is_some_and(|g| g.should_shed()) {
        metrics::counter!("bonsai_syslog_shed_total").increment(1);
        return;
    }

    // Publish under the provisional source key. `target` is never a
    // canonical device address; candidate attributes ride inside `value`
    // as an explicit hypothesis for downstream read-only correlation.
    bus.publish(TelemetryUpdate {
        plan_id: String::new(),
        session_id: String::new(),
        source_protocol: "syslog".to_string(),
        gnmi_path: Vec::new(),
        is_delete: false,
        collector_id: String::new(),
        target: src.source_key.clone(),
        vendor: target.candidate_vendor().to_string(),
        hostname: event.hostname.clone(),
        role: target.candidate_role().to_string(),
        site: target.candidate_site().to_string(),
        timestamp_ns: event.timestamp_ns,
        path: format!("signals/syslog/{}", event.category.as_str()),
        value: with_identity(
            serde_json::to_value(&event).unwrap_or_else(|_| json!({ "raw": raw })),
            &identity_json,
        ),

        metric_authority: None,
        critical_observation: None,
    });

    for fact in facts {
        bus.publish(TelemetryUpdate {
            plan_id: String::new(),
            session_id: String::new(),
            source_protocol: "syslog".to_string(),
            gnmi_path: Vec::new(),
            is_delete: false,
            collector_id: String::new(),
            target: src.source_key.clone(),
            vendor: target.candidate_vendor().to_string(),
            hostname: fact.hostname.clone(),
            role: target.candidate_role().to_string(),
            site: target.candidate_site().to_string(),
            timestamp_ns: fact.timestamp_ns,
            path: format!("signals/syslog_fact/{}", fact.fact_type),
            value: with_identity(
                serde_json::to_value(&fact)
                    .unwrap_or_else(|_| json!({ "message": event.message, "raw": raw })),
                &identity_json,
            ),

            metric_authority: None,
            critical_observation: None,
        });
    }
}

/// Merge the provisional identity envelope into a serialized
/// SyslogEvent/SyslogFact payload. All identity fields are evidence —
/// the graph projection treats them as hints for read-only probes only.
fn with_identity(mut value: serde_json::Value, identity: &serde_json::Value) -> serde_json::Value {
    if let serde_json::Value::Object(map) = &mut value {
        if let serde_json::Value::Object(id_map) = identity {
            for (k, v) in id_map {
                map.insert(k.clone(), v.clone());
            }
        }
    }
    value
}

/// Build the provisional identity evidence object carried by every
/// published syslog update. `candidate` records the deterministic
/// hostname-match hypothesis (unique / ambiguous / unresolved) — it is
/// never an authoritative join.
fn provisional_identity_json(
    src: &SyslogSource,
    target: &ResolvedTarget,
    resolution: &IdentityResolution,
    reported_hostname: &str,
) -> serde_json::Value {
    let candidate = match target.candidate_status {
        SyslogCandidateStatus::Unique => json!({
            "status": "unique_hostname_match",
            "device_address": target.address,
            "hostname": target.hostname,
            "vendor": target.vendor,
            "role": target.role,
            "site": target.site,
        }),
        SyslogCandidateStatus::Ambiguous => json!({
            "status": "ambiguous_hostname_match",
            "hostname": reported_hostname,
            "alternatives": target.candidate_addresses,
        }),
        SyslogCandidateStatus::Unresolved => json!({
            "status": "unresolved",
            "hostname": reported_hostname,
        }),
    };
    json!({
        "source_key": src.source_key,
        "exporter_id": src.source_key,
        "identity_status": serde_json::to_value(resolution.status)
            .unwrap_or(serde_json::Value::Null),
        "device_id": resolution.device_id,
        "canonical_exporter_id": resolution.canonical_exporter_id,
        "identity_resolution": serde_json::to_value(resolution)
            .unwrap_or(serde_json::Value::Null),
        "transport_source": src.peer_endpoint,
        "transport_protocol": src.transport,
        "collector_id": src.collector_id,
        "connection_id": src.connection_id,
        "reported_hostname": reported_hostname,
        "candidate": candidate,
        "authority": "unverified",
    })
}

#[derive(Clone)]
struct SyslogArchive {
    file: Option<Arc<Mutex<tokio::fs::File>>>,
}

#[derive(Clone, Default)]
struct SyslogTargetMap {
    entries: Vec<SyslogTargetEntry>,
}

#[derive(Clone)]
struct SyslogTargetEntry {
    hostname: String,
    address: String,
    vendor: String,
    role: String,
    site: String,
}

/// How the self-reported syslog hostname relates to configured targets.
/// This is a *hypothesis* for evidence annotation and read-only graph
/// probes — never authorization for canonical device state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyslogCandidateStatus {
    /// Exactly one configured target claims this hostname.
    Unique,
    /// Multiple configured targets share the hostname (e.g. same name in
    /// different sites/tenants) — no arbitrary selection is permitted.
    Ambiguous,
    /// No configured target matches; the hostname is unknown.
    Unresolved,
}

#[derive(Clone)]
struct ResolvedTarget {
    /// Candidate device address — populated only for `Unique` matches.
    address: String,
    hostname: String,
    vendor: String,
    role: String,
    site: String,
    candidate_status: SyslogCandidateStatus,
    /// All matching configured addresses — populated for `Ambiguous`.
    candidate_addresses: Vec<String>,
}

impl ResolvedTarget {
    /// Vendor used for fact-pattern selection. Only a unique hostname
    /// match may steer pattern choice; ambiguous/unresolved stay empty.
    fn candidate_vendor(&self) -> &str {
        match self.candidate_status {
            SyslogCandidateStatus::Unique => &self.vendor,
            _ => "",
        }
    }

    fn candidate_role(&self) -> &str {
        match self.candidate_status {
            SyslogCandidateStatus::Unique => &self.role,
            _ => "",
        }
    }

    fn candidate_site(&self) -> &str {
        match self.candidate_status {
            SyslogCandidateStatus::Unique => &self.site,
            _ => "",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct SyslogPatternCatalog {
    #[serde(default)]
    vendor: String,
    #[serde(default)]
    patterns: Vec<String>,
    #[serde(default)]
    facts: Vec<SyslogFactPattern>,
}

#[derive(Debug, Clone, Deserialize)]
struct SyslogFactPattern {
    #[serde(default)]
    fact_type: String,
    #[serde(default)]
    category: String,
    regex: String,
    #[serde(default)]
    field_schema: BTreeMap<String, String>,
}

#[derive(Clone, Default)]
pub struct SyslogFactExtractor {
    patterns: Vec<CompiledSyslogFactPattern>,
}

impl SyslogFactExtractor {
    pub fn pattern_count(&self) -> usize {
        self.patterns.len()
    }
}

#[derive(Clone)]
struct CompiledSyslogFactPattern {
    vendor: String,
    fact_type: String,
    category: Option<SyslogCategory>,
    regex: Regex,
    field_schema: BTreeMap<String, String>,
}

impl SyslogArchive {
    async fn open(path: &str) -> Result<Self> {
        if path.trim().is_empty() {
            return Ok(Self { file: None });
        }
        if let Some(parent) = Path::new(path).parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create syslog archive directory {}", parent.display()))?;
        }
        let file = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .await
            .with_context(|| format!("open syslog archive {}", path))?;
        Ok(Self {
            file: Some(Arc::new(Mutex::new(file))),
        })
    }

    async fn append(&self, event: &SyslogEvent) -> Result<()> {
        let Some(file) = &self.file else {
            return Ok(());
        };
        let mut line = serde_json::to_vec(event).context("serialize syslog event")?;
        line.push(b'\n');
        let mut file = file.lock().await;
        file.write_all(&line)
            .await
            .context("write syslog archive line")?;
        // tokio::fs::File::write_all returns once bytes are accepted into its
        // internal buffer — the blocking write(2) may still be in flight.
        // flush() drains the pending operation so a returned Ok means the
        // line is actually in the file (forensic archive ordering).
        file.flush().await.context("flush syslog archive line")?;
        Ok(())
    }
}

impl SyslogTargetMap {
    fn new(targets: &[TargetConfig]) -> Self {
        let entries = targets
            .iter()
            .filter_map(|target| {
                let hostname = target.hostname.as_ref()?.trim();
                if hostname.is_empty() {
                    return None;
                }
                Some(SyslogTargetEntry {
                    hostname: hostname.to_ascii_lowercase(),
                    address: target.address.clone(),
                    vendor: target.vendor.clone().unwrap_or_default(),
                    role: target.role.clone().unwrap_or_default(),
                    site: target.site.clone().unwrap_or_default(),
                })
            })
            .collect();
        Self { entries }
    }

    /// Resolve the *claimed* hostname against configured targets.
    ///
    /// BN-021e: this is candidate correlation, not identity resolution.
    /// The returned fields annotate evidence and steer fact-pattern
    /// selection; they must never be treated as canonical device
    /// attribution. Ambiguous hostname claims (e.g. the same hostname in
    /// two sites) resolve to `Ambiguous` with no single candidate rather
    /// than silently picking the first entry.
    fn resolve(&self, event: &SyslogEvent) -> ResolvedTarget {
        let hostname = event.hostname.trim().to_ascii_lowercase();
        let matches: Vec<&SyslogTargetEntry> = self
            .entries
            .iter()
            .filter(|entry| entry.hostname == hostname)
            .collect();

        match matches.as_slice() {
            [entry] => ResolvedTarget {
                // Bare IP candidate — strip any gNMI port so a future
                // verified binding lands on the same Device node.
                address: crate::registry::strip_port(&entry.address).to_string(),
                hostname: entry.hostname.clone(),
                vendor: entry.vendor.clone(),
                role: entry.role.clone(),
                site: entry.site.clone(),
                candidate_status: SyslogCandidateStatus::Unique,
                candidate_addresses: Vec::new(),
            },
            [] => ResolvedTarget {
                address: String::new(),
                hostname: event.hostname.clone(),
                vendor: String::new(),
                role: String::new(),
                site: String::new(),
                candidate_status: SyslogCandidateStatus::Unresolved,
                candidate_addresses: Vec::new(),
            },
            many => ResolvedTarget {
                address: String::new(),
                hostname: event.hostname.clone(),
                vendor: String::new(),
                role: String::new(),
                site: String::new(),
                candidate_status: SyslogCandidateStatus::Ambiguous,
                candidate_addresses: many
                    .iter()
                    .map(|entry| crate::registry::strip_port(&entry.address).to_string())
                    .collect(),
            },
        }
    }
}

impl SyslogFactExtractor {
    pub fn load_from_dir(dir: &str) -> Self {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Self::default();
        };
        let mut patterns = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Ok(catalog) = serde_yaml::from_str::<SyslogPatternCatalog>(&raw) else {
                continue;
            };
            for fact in catalog.facts {
                if fact.fact_type.trim().is_empty() || fact.regex.trim().is_empty() {
                    continue;
                }
                let regex = match Regex::new(&fact.regex) {
                    Ok(regex) => regex,
                    Err(error) => {
                        warn!(
                            path = %path.display(),
                            fact_type = %fact.fact_type,
                            %error,
                            "invalid syslog fact regex"
                        );
                        continue;
                    }
                };
                let category = if fact.category.trim().is_empty() {
                    None
                } else {
                    SyslogCategory::from_str(&fact.category)
                };
                patterns.push(CompiledSyslogFactPattern {
                    vendor: catalog.vendor.to_ascii_lowercase(),
                    fact_type: fact.fact_type,
                    category,
                    regex,
                    field_schema: fact.field_schema,
                });
            }
        }
        Self { patterns }
    }

    /// Load patterns from in-memory YAML strings (typically from ConfigItem DB).
    /// Each entry is (name, yaml_content). Falls back to `load_from_dir` if empty.
    pub fn load_from_yaml_strings(items: &[(String, String)], fallback_dir: &str) -> Self {
        if items.is_empty() {
            return Self::load_from_dir(fallback_dir);
        }
        let mut patterns = Vec::new();
        for (name, raw) in items {
            let Ok(catalog) = serde_yaml::from_str::<SyslogPatternCatalog>(raw) else {
                warn!(name = %name, "skipping invalid syslog pattern from DB");
                continue;
            };
            for fact in catalog.facts {
                if fact.fact_type.trim().is_empty() || fact.regex.trim().is_empty() {
                    continue;
                }
                let regex = match Regex::new(&fact.regex) {
                    Ok(regex) => regex,
                    Err(error) => {
                        warn!(
                            name = %name,
                            fact_type = %fact.fact_type,
                            %error,
                            "invalid syslog fact regex from DB"
                        );
                        continue;
                    }
                };
                let category = if fact.category.trim().is_empty() {
                    None
                } else {
                    SyslogCategory::from_str(&fact.category)
                };
                patterns.push(CompiledSyslogFactPattern {
                    vendor: catalog.vendor.to_ascii_lowercase(),
                    fact_type: fact.fact_type,
                    category,
                    regex,
                    field_schema: fact.field_schema,
                });
            }
        }
        info!(
            source = "db",
            count = patterns.len(),
            "loaded syslog fact patterns"
        );
        Self { patterns }
    }

    fn extract(&self, event: &SyslogEvent, vendor: &str) -> Vec<SyslogFact> {
        let vendor = vendor.to_ascii_lowercase();
        self.patterns
            .iter()
            .filter(|pattern| {
                vendor.is_empty() || pattern.vendor.is_empty() || vendor.contains(&pattern.vendor)
            })
            .filter(|pattern| {
                pattern
                    .category
                    .as_ref()
                    .is_none_or(|cat| cat == &event.category)
            })
            .filter_map(|pattern| {
                let captures = pattern.regex.captures(&event.message)?;
                let mut fields = BTreeMap::new();
                for name in pattern.regex.capture_names().flatten() {
                    if let Some(value) = captures.name(name) {
                        let value = value.as_str().trim();
                        if !value.is_empty() {
                            fields.insert(name.to_string(), value.to_string());
                        }
                    }
                }
                if fields.is_empty() {
                    return None;
                }
                Some(SyslogFact {
                    timestamp_ns: event.timestamp_ns,
                    fact_type: pattern.fact_type.clone(),
                    category: event.category.as_str().to_string(),
                    hostname: event.hostname.clone(),
                    source_vendor: vendor.clone(),
                    message: event.message.clone(),
                    raw: event.raw.clone(),
                    transport: event.transport.clone(),
                    peer_addr: event.peer_addr.clone(),
                    field_schema: pattern.field_schema.clone(),
                    fields,
                })
            })
            .collect()
    }
}

pub fn parse_syslog_fixture(
    pattern_dir: &str,
    raw: &str,
    vendor: &str,
    transport: &str,
    peer_addr: &str,
    timestamp_ns: i64,
) -> (SyslogEvent, Vec<SyslogFact>) {
    let event = parse_syslog(raw, transport, peer_addr, timestamp_ns);
    let extractor = SyslogFactExtractor::load_from_dir(pattern_dir);
    let facts = extractor.extract(&event, vendor);
    (event, facts)
}

pub fn matches_syslog_config_change_trigger(
    pattern_dir: &str,
    vendor: &str,
    message: &str,
) -> bool {
    let Ok(entries) = std::fs::read_dir(pattern_dir) else {
        return false;
    };
    let vendor = vendor.to_ascii_lowercase();
    let message = message.to_ascii_lowercase();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(catalog) = serde_yaml::from_str::<SyslogPatternCatalog>(&raw) else {
            continue;
        };
        let vendor_match = catalog.vendor.trim().is_empty()
            || vendor.contains(&catalog.vendor.to_ascii_lowercase());
        if vendor_match
            && catalog
                .patterns
                .iter()
                .any(|pattern| message.contains(&pattern.to_ascii_lowercase()))
        {
            return true;
        }
    }
    false
}

pub fn parse_syslog(raw: &str, transport: &str, peer_addr: &str, timestamp_ns: i64) -> SyslogEvent {
    let (priority, rest) = parse_priority(raw);
    let (hostname, app_name, proc_id, msg_id, message) = if rest.starts_with("1 ") {
        parse_rfc5424(rest).unwrap_or_else(|| parse_legacy(rest))
    } else {
        parse_legacy(rest)
    };
    let category = classify_message(&message);
    let facility = priority.map(|pri| pri / 8);
    let severity = priority.map(|pri| pri % 8);

    SyslogEvent {
        timestamp_ns,
        priority,
        facility,
        severity,
        hostname,
        app_name,
        proc_id,
        msg_id,
        category,
        message,
        raw: raw.to_string(),
        transport: transport.to_string(),
        peer_addr: peer_addr.to_string(),
    }
}

fn parse_priority(raw: &str) -> (Option<u8>, &str) {
    let Some(after_lt) = raw.strip_prefix('<') else {
        return (None, raw);
    };
    let Some(end) = after_lt.find('>') else {
        return (None, raw);
    };
    let pri = after_lt[..end].parse::<u8>().ok();
    (pri, &after_lt[end + 1..])
}

fn parse_rfc5424(rest: &str) -> Option<(String, String, String, String, String)> {
    let mut parts = rest.splitn(8, ' ');
    let version = parts.next()?;
    if version != "1" {
        return None;
    }
    let _timestamp = parts.next()?;
    let hostname = normalise_nil(parts.next()?);
    let app_name = normalise_nil(parts.next()?);
    let proc_id = normalise_nil(parts.next()?);
    let msg_id = normalise_nil(parts.next()?);
    let structured_or_message = parts.next().unwrap_or("");
    let message_tail = parts.next().unwrap_or("");
    let message = if structured_or_message.starts_with('[') || structured_or_message == "-" {
        message_tail
    } else if message_tail.is_empty() {
        structured_or_message
    } else {
        return Some((
            hostname,
            app_name,
            proc_id,
            msg_id,
            format!("{structured_or_message} {message_tail}"),
        ));
    };
    Some((hostname, app_name, proc_id, msg_id, message.to_string()))
}

fn parse_legacy(rest: &str) -> (String, String, String, String, String) {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() >= 5
        && tokens[0].len() == 3
        && tokens[1].parse::<u8>().is_ok()
        && tokens[2].contains(':')
    {
        let hostname = tokens[3].to_string();
        let message = tokens[4..].join(" ");
        return (
            hostname,
            String::new(),
            String::new(),
            String::new(),
            message,
        );
    }
    if tokens.len() >= 2 {
        return (
            tokens[0].to_string(),
            String::new(),
            String::new(),
            String::new(),
            tokens[1..].join(" "),
        );
    }
    (
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        rest.to_string(),
    )
}

fn normalise_nil(value: &str) -> String {
    if value == "-" {
        String::new()
    } else {
        value.to_string()
    }
}

fn classify_message(message: &str) -> SyslogCategory {
    let text = message.to_ascii_lowercase();
    if contains_any(
        &text,
        &["auth", "login failed", "failed password", "aaa", "ssh"],
    ) {
        SyslogCategory::Auth
    } else if contains_any(
        &text,
        &["fan", "psu", "power", "temperature", "thermal", "fru"],
    ) {
        SyslogCategory::Hardware
    } else if contains_any(
        &text,
        &["crash", "panic", "core", "process restart", "restarted"],
    ) {
        SyslogCategory::Software
    } else if contains_any(
        &text,
        &["bgp", "bfd", "ospf", "isis", "is-is", "lldp", "stp"],
    ) {
        SyslogCategory::Protocol
    } else if contains_any(&text, &["license", "licence", "subscription expired"]) {
        SyslogCategory::License
    } else {
        SyslogCategory::Custom
    }
}

fn contains_any(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| text.contains(needle))
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use serde::Deserialize;

    #[test]
    fn parses_rfc5424_auth_failure() {
        let event = parse_syslog(
            "<34>1 2026-05-09T12:00:00Z leaf1 sshd 123 ID47 - Failed password for admin",
            "udp",
            "127.0.0.1:5514",
            42,
        );
        assert_eq!(event.priority, Some(34));
        assert_eq!(event.facility, Some(4));
        assert_eq!(event.severity, Some(2));
        assert_eq!(event.hostname, "leaf1");
        assert_eq!(event.app_name, "sshd");
        assert_eq!(event.category, SyslogCategory::Auth);
        assert_eq!(event.timestamp_ns, 42);
    }

    #[test]
    fn parses_legacy_protocol_message() {
        let event = parse_syslog(
            "<165>May  9 12:00:00 srl-leaf1 BGP neighbor 10.1.0.1 down",
            "tcp",
            "127.0.0.1:6514",
            99,
        );
        assert_eq!(event.hostname, "srl-leaf1");
        assert_eq!(event.severity, Some(5));
        assert_eq!(event.category, SyslogCategory::Protocol);
        assert!(event.message.contains("BGP neighbor"));
    }

    #[test]
    fn classifies_hardware_and_license_messages() {
        assert_eq!(
            classify_message("PSU failure detected"),
            SyslogCategory::Hardware
        );
        assert_eq!(
            classify_message("license will expire soon"),
            SyslogCategory::License
        );
    }

    #[test]
    fn resolves_syslog_hostname_to_managed_target() {
        let targets = vec![TargetConfig {
            acquisition: Default::default(),
            extra_ips: Vec::new(),
            optional: false,
            paths: Vec::new(),
            address: "10.0.0.5:57400".to_string(),
            enabled: true,
            tls_domain: None,
            ca_cert: None,
            vendor: Some("nokia_srl".to_string()),
            credential_alias: None,
            username_env: None,
            password_env: None,
            username: None,
            password: None,
            hostname: Some("srl-leaf1".to_string()),
            role: Some("leaf".to_string()),
            site: Some("dc-a".to_string()),
            collector_id: None,
            selected_paths: Vec::new(),
            created_at_ns: 0,
            updated_at_ns: 0,
            created_by: String::new(),
            updated_by: String::new(),
            last_operator_action: String::new(),
            external_id: None,
            inventory_only: false,
            inventory_platform: None,
            inventory_status: None,
            inventory_tenant: None,
            software_build: None,
            security: None,
            client_cert: None,
            client_key: None,
            schema_binding: None,
        }];
        let map = SyslogTargetMap::new(&targets);
        let event = parse_syslog(
            "<165>May  9 12:00:00 srl-leaf1 BGP neighbor 10.1.0.1 down",
            "udp",
            "127.0.0.1:5514",
            1,
        );
        let resolved = map.resolve(&event);
        assert_eq!(resolved.address, "10.0.0.5");
        assert_eq!(resolved.vendor, "nokia_srl");
        assert_eq!(resolved.role, "leaf");
        assert_eq!(resolved.site, "dc-a");
    }

    #[test]
    fn extracts_named_syslog_fact_fields() {
        let extractor = SyslogFactExtractor {
            patterns: vec![CompiledSyslogFactPattern {
                vendor: "nokia".to_string(),
                fact_type: "bgp_neighbor".to_string(),
                category: Some(SyslogCategory::Protocol),
                regex: Regex::new(
                    r"(?i)bgp neighbor (?P<peer_address>\d+\.\d+\.\d+\.\d+) (?P<new_state>down|up|established|idle)",
                )
                .expect("regex"),
                field_schema: BTreeMap::from([
                    ("peer_address".to_string(), "string".to_string()),
                    ("new_state".to_string(), "string".to_string()),
                ]),
            }],
        };
        let event = parse_syslog(
            "<165>May  9 12:00:00 srl-leaf1 BGP neighbor 10.1.0.1 down",
            "udp",
            "127.0.0.1:5514",
            5,
        );

        let facts = extractor.extract(&event, "nokia_srl");

        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].fact_type, "bgp_neighbor");
        assert_eq!(
            facts[0].fields.get("peer_address").map(String::as_str),
            Some("10.1.0.1")
        );
        assert_eq!(
            facts[0].fields.get("new_state").map(String::as_str),
            Some("down")
        );
        assert_eq!(
            facts[0]
                .field_schema
                .get("peer_address")
                .map(String::as_str),
            Some("string")
        );
    }

    #[test]
    fn matches_config_change_patterns_for_vendor() {
        let dir =
            std::env::temp_dir().join(format!("bonsai-syslog-pattern-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp pattern dir");
        std::fs::write(
            dir.join("cisco-iosxr.yaml"),
            r#"vendor: cisco-iosxr
patterns:
  - "configuration committed"
facts: []
"#,
        )
        .expect("write pattern file");

        assert!(matches_syslog_config_change_trigger(
            dir.to_str().expect("utf8 path"),
            "cisco-iosxr",
            "running configuration committed by operator"
        ));
        assert!(!matches_syslog_config_change_trigger(
            dir.to_str().expect("utf8 path"),
            "juniper-junos",
            "running configuration committed by operator"
        ));
    }

    #[derive(Debug, Deserialize)]
    struct FixtureCase {
        fixture_id: String,
        vendor: String,
        raw: String,
        expected_category: String,
        #[serde(default)]
        expected_fact_type: String,
        #[serde(default)]
        expected_fields: BTreeMap<String, String>,
        #[serde(default)]
        expected_signal_trigger: bool,
        #[serde(default)]
        adversarial: bool,
    }

    #[test]
    fn syslog_fixture_catalog_matches_expected_fields() {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let pattern_dir = repo_root.join("config").join("syslog_patterns");
        let fixture_dir = repo_root.join("tests").join("syslog_fixtures");

        let mut fixture_count = 0usize;
        let mut adversarial_count = 0usize;

        for entry in std::fs::read_dir(&fixture_dir).expect("read fixture dir") {
            let entry = entry.expect("fixture entry");
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("yaml") {
                continue;
            }

            let raw = std::fs::read_to_string(&path).expect("fixture file");
            let fixture: FixtureCase = serde_yaml::from_str(&raw).expect("fixture yaml");
            let (event, facts) = parse_syslog_fixture(
                pattern_dir.to_str().expect("utf8 pattern dir"),
                &fixture.raw,
                &fixture.vendor,
                "udp",
                "127.0.0.1:5514",
                123,
            );
            let config_change_trigger = matches_syslog_config_change_trigger(
                pattern_dir.to_str().expect("utf8 pattern dir"),
                &fixture.vendor,
                &event.message,
            );

            fixture_count += 1;
            adversarial_count += usize::from(fixture.adversarial);

            assert_eq!(
                event.category.as_str(),
                fixture.expected_category,
                "fixture {} category mismatch",
                fixture.fixture_id
            );
            assert_eq!(
                config_change_trigger, fixture.expected_signal_trigger,
                "fixture {} config trigger mismatch",
                fixture.fixture_id
            );

            if fixture.expected_fact_type.is_empty() {
                continue;
            }

            let fact = facts
                .iter()
                .find(|fact| fact.fact_type == fixture.expected_fact_type)
                .unwrap_or_else(|| {
                    panic!(
                        "fixture {} missing fact type {} in {:?}",
                        fixture.fixture_id,
                        fixture.expected_fact_type,
                        facts.iter().map(|fact| &fact.fact_type).collect::<Vec<_>>()
                    )
                });

            for (key, expected_value) in &fixture.expected_fields {
                let actual_value = fact.fields.get(key).unwrap_or_else(|| {
                    panic!(
                        "fixture {} missing field {} in {:?}",
                        fixture.fixture_id, key, fact.fields
                    )
                });
                assert_eq!(
                    actual_value, expected_value,
                    "fixture {} field {} mismatch",
                    fixture.fixture_id, key
                );
            }
        }

        assert_eq!(fixture_count, 44, "expected 44 committed syslog fixtures");
        assert!(
            adversarial_count >= 1,
            "expected at least one adversarial syslog fixture"
        );
    }
}
