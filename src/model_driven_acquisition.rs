//! Reusable model-driven gNMI Subscribe ONCE acquisition seam.
//!
//! This module is deliberately crate-private and profile-driven. It is not a
//! generic gNMI request execution API: consumers supply an approved immutable
//! profile (fixed path, models, encoding and bounds), while this seam owns the
//! shared typed-protobuf transport, authentication metadata, TLS channel,
//! capability prerequisites, deadline/cancellation handling and conversion to
//! the canonical offline JSON-IETF capture representation consumed by typed
//! normalizers. XRd OpenConfig interfaces are the first consumer.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use base64::Engine as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::MetadataValue;
use tonic::transport::Channel;

use crate::gnmi_security::ConnSecurity;
use crate::proto::gnmi::g_nmi_client::GNmiClient;
use crate::proto::gnmi::{
    CapabilityRequest, CapabilityResponse, Encoding, ModelData, Path, PathElem, SubscribeRequest,
    Subscription, SubscriptionList, SubscriptionMode, subscribe_request, subscribe_response,
    subscription_list, typed_value,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OnceTransportOutcome {
    MissingSchemaPrerequisites,
    AuthorizationDenied,
    CompletedWithinScope,
    Partial,
    Truncated,
    Malformed,
    TimedOut,
    Cancelled,
    TransportFailed,
}

impl OnceTransportOutcome {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::MissingSchemaPrerequisites => "missing_schema_prerequisites",
            Self::AuthorizationDenied => "authorization_denied",
            Self::CompletedWithinScope => "completed_within_scope",
            Self::Partial => "partial",
            Self::Truncated => "truncated",
            Self::Malformed => "malformed",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
            Self::TransportFailed => "transport_failed",
        }
    }
}

/// Approved fixed acquisition shape. Constructing one of these values is a
/// compile-time/profile-authoring act inside Core, not user-controlled input.
#[derive(Clone)]
pub(crate) struct ModelDrivenOnceProfile {
    pub(crate) profile_id: &'static str,
    pub(crate) acquisition_contract: &'static str,
    pub(crate) subscription_path: &'static str,
    pub(crate) origin: &'static str,
    pub(crate) path: Vec<PathElem>,
    pub(crate) use_models: Vec<ModelData>,
    pub(crate) required_models: Vec<(&'static str, &'static str)>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct OnceTransportLimits {
    /// Per-connection/RPC initiation ceiling. Each phase uses the smaller of
    /// this value and the remaining overall deadline.
    pub(crate) connect_timeout: Duration,
    /// Stream-consumption ceiling after Subscribe initiation. The complete
    /// operation is still bounded by `overall_deadline`.
    pub(crate) acquire_timeout: Duration,
    /// End-to-end deadline covering connection, capability discovery,
    /// Subscribe initiation, stream consumption and terminal conversion.
    pub(crate) overall_deadline: Duration,
    pub(crate) max_responses: usize,
    /// Transport-enforced ceiling on decoded gNMI update entries before any
    /// normalizer work. This is distinct from output-fact budget enforcement.
    pub(crate) max_updates: usize,
    pub(crate) max_response_bytes: usize,
    pub(crate) max_aggregate_capture_bytes: usize,
}

impl Default for OnceTransportLimits {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            acquire_timeout: Duration::from_secs(20),
            overall_deadline: Duration::from_secs(20),
            max_responses: 1024,
            max_updates: 4096,
            max_response_bytes: 4 * 1024 * 1024,
            max_aggregate_capture_bytes: 8 * 1024 * 1024,
        }
    }
}

pub(crate) struct OnceTransportRequest {
    pub(crate) target_address: String,
    pub(crate) username: Option<String>,
    pub(crate) password: Option<String>,
    pub(crate) conn_security: ConnSecurity,
    pub(crate) cancellation: Option<tokio::sync::watch::Receiver<bool>>,
    pub(crate) limits: OnceTransportLimits,
}

#[derive(Clone, Debug)]
pub(crate) struct OnceTransportCapture {
    pub(crate) outcome: OnceTransportOutcome,
    pub(crate) failure_detail: Option<String>,
    pub(crate) capabilities: Option<CapabilityResponse>,
    pub(crate) model_revisions: BTreeMap<String, String>,
    pub(crate) connected_at_ns: Option<u64>,
    pub(crate) sync_at_ns: Option<u64>,
    pub(crate) transport_completed_at_ns: u64,
    pub(crate) first_response_received_at_ns: Option<u64>,
    pub(crate) last_response_received_at_ns: Option<u64>,
    pub(crate) response_count: usize,
    pub(crate) update_count: usize,
    /// Encoded typed-protobuf message bytes observed before JSON conversion.
    pub(crate) protobuf_message_bytes: usize,
    /// Conservative capture-envelope accounting used by transport admission:
    /// decoded JSON-IETF representation plus protobuf input size and response
    /// framing overhead. This is distinct from final serialized capture bytes.
    pub(crate) capture_envelope_bytes: usize,
    pub(crate) capture_json: String,
    pub(crate) capture_bytes: usize,
    pub(crate) capture_sha256: String,
}

pub(crate) fn unix_ns_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

pub(crate) async fn connect_channel(
    conn_security: &ConnSecurity,
    target: &str,
    timeout: Duration,
) -> Result<Channel> {
    let endpoint = format!("{}://{}", conn_security.scheme(), target);
    let mut builder = Channel::from_shared(endpoint.clone())
        .context("invalid gNMI endpoint")?
        .timeout(timeout);
    if let Some(tls) = conn_security.client_tls_config()? {
        builder = builder.tls_config(tls).context("gNMI TLS config failed")?;
    }
    let channel = tokio::time::timeout(timeout, builder.connect())
        .await
        .with_context(|| format!("gNMI connect deadline elapsed for {endpoint}"))?
        .with_context(|| format!("failed to connect to {endpoint}"))?;
    if !conn_security.effective.is_tls() {
        metrics::counter!(
            "bonsai_gnmi_plaintext_dial_total",
            "mode" => conn_security.effective.label()
        )
        .increment(1);
    }
    Ok(channel)
}

pub(crate) fn auth_request<T>(
    mut req: tonic::Request<T>,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<tonic::Request<T>> {
    crate::gnmi_security::validate_auth_metadata(username, password)?;
    if let Some(u) = username {
        req.metadata_mut().insert(
            "username",
            MetadataValue::try_from(u).context("invalid username metadata")?,
        );
    }
    if let Some(p) = password {
        req.metadata_mut().insert(
            "password",
            MetadataValue::try_from(p).context("invalid password metadata")?,
        );
    }
    Ok(req)
}

fn path_json(path: Option<&Path>) -> Value {
    let Some(path) = path else {
        return json!({"elem": []});
    };
    let mut out = json!({
        "elem": path.elem.iter().map(|elem| json!({
            "name": elem.name,
            "key": elem.key,
        })).collect::<Vec<_>>()
    });
    if !path.origin.is_empty() {
        out["origin"] = json!(path.origin);
    }
    if !path.target.is_empty() {
        out["target"] = json!(path.target);
    }
    out
}

// The generated protobuf enum retains the deprecated gNMI error variant for
// wire compatibility. Matching it here is validation of legacy wire input,
// not use of the deprecated client operation; there is no alternate enum
// shape that can represent that inbound variant.
#[allow(deprecated)]
fn response_to_capture_json(
    response: &crate::proto::gnmi::SubscribeResponse,
    received_at_ns: u64,
) -> std::result::Result<Value, String> {
    match response.response.as_ref() {
        Some(subscribe_response::Response::SyncResponse(sync)) => {
            if !sync {
                return Err("typed protobuf sync_response was false".into());
            }
            Ok(json!({"sync_response": true, "received_at": received_at_ns.to_string()}))
        }
        Some(subscribe_response::Response::Update(notification)) => {
            if notification.atomic {
                return Err("typed protobuf atomic notification unsupported".into());
            }
            let timestamp = u64::try_from(notification.timestamp)
                .map_err(|_| "typed protobuf notification timestamp is negative".to_string())?;
            let updates = notification
                .update
                .iter()
                .map(|update| {
                    let val = match update.val.as_ref().and_then(|v| v.value.as_ref()) {
                        Some(typed_value::Value::JsonIetfVal(bytes)) => {
                            json!({"json_ietf_val": base64::engine::general_purpose::STANDARD.encode(bytes)})
                        }
                        _ => return Err("typed protobuf update value is not JSON_IETF".to_string()),
                    };
                    Ok(json!({
                        "path": path_json(update.path.as_ref()),
                        "val": val,
                        "duplicates": update.duplicates,
                    }))
                })
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let mut out = json!({
                "timestamp": timestamp.to_string(),
                "received_at": received_at_ns.to_string(),
                "update": updates,
                "atomic": notification.atomic,
            });
            if let Some(prefix) = notification.prefix.as_ref() {
                out["prefix"] = path_json(Some(prefix));
            }
            if !notification.delete.is_empty() {
                out["delete"] = Value::Array(
                    notification
                        .delete
                        .iter()
                        .map(|p| path_json(Some(p)))
                        .collect(),
                );
            }
            Ok(out)
        }
        Some(subscribe_response::Response::Error(_)) => {
            Err("typed protobuf response carried deprecated error variant".into())
        }
        None => Err("typed protobuf response carried no response variant".into()),
    }
}

fn rpc_failure_outcome(operation: &str, status: &tonic::Code) -> OnceTransportOutcome {
    use tonic::Code;
    match status {
        Code::Unauthenticated | Code::PermissionDenied => OnceTransportOutcome::AuthorizationDenied,
        Code::Unimplemented | Code::InvalidArgument | Code::FailedPrecondition => {
            OnceTransportOutcome::MissingSchemaPrerequisites
        }
        Code::DeadlineExceeded => OnceTransportOutcome::TimedOut,
        _ => {
            let _ = operation;
            OnceTransportOutcome::TransportFailed
        }
    }
}

fn subscription_request(profile: &ModelDrivenOnceProfile) -> SubscribeRequest {
    SubscribeRequest {
        request: Some(subscribe_request::Request::Subscribe(SubscriptionList {
            prefix: None,
            subscription: vec![Subscription {
                path: Some(Path {
                    origin: profile.origin.into(),
                    elem: profile.path.clone(),
                    ..Default::default()
                }),
                mode: SubscriptionMode::TargetDefined as i32,
                sample_interval: 0,
                suppress_redundant: false,
                heartbeat_interval: 0,
            }],
            qos: None,
            mode: subscription_list::Mode::Once as i32,
            allow_aggregation: false,
            use_models: profile.use_models.clone(),
            encoding: Encoding::JsonIetf as i32,
            updates_only: false,
        })),
        extension: Vec::new(),
    }
}

fn model_revisions(
    profile: &ModelDrivenOnceProfile,
    caps: &CapabilityResponse,
) -> std::result::Result<BTreeMap<String, String>, String> {
    if !caps
        .supported_encodings
        .iter()
        .any(|encoding| *encoding == Encoding::JsonIetf as i32)
    {
        return Err("device capabilities do not advertise JSON_IETF encoding".into());
    }
    let mut revisions = BTreeMap::new();
    for (name, expected) in &profile.required_models {
        let matching = caps
            .supported_models
            .iter()
            .filter(|m| m.name == *name)
            .collect::<Vec<_>>();
        if matching.is_empty() {
            return Err(format!(
                "required model '{name}' is absent from capabilities"
            ));
        }
        if matching.len() > 1 {
            // A duplicate advertisement is contradictory capability evidence,
            // not a choice the client may silently resolve. This remains a
            // prerequisite check only: exact advertisement is not independent
            // effective-YANG conformance proof.
            return Err(format!(
                "required model '{name}' has conflicting duplicate capability advertisements"
            ));
        }
        let model = matching[0];
        if model.version != *expected {
            return Err(format!(
                "model '{name}' revision/version '{}' does not equal qualified '{expected}'",
                model.version
            ));
        }
        revisions.insert((*name).to_string(), model.version.clone());
    }
    Ok(revisions)
}

fn empty_capture_json() -> String {
    json!({"ok": false, "error": "acquisition did not reach subscribe completion", "count": 0, "responses": []})
        .to_string()
}

const MAX_FAILURE_DETAIL_CHARS: usize = 512;

/// Device-generated diagnostic text is untrusted. Keep it bounded and control-
/// character free. RPC server messages are generally not persisted at all;
/// this sanitizer is a second layer for local/model diagnostics that are
/// useful to operators.
fn sanitize_failure_detail(raw: &str) -> String {
    let mut out = String::new();
    let mut pending_space = false;
    for ch in raw.chars() {
        if out.chars().count() >= MAX_FAILURE_DETAIL_CHARS {
            out.push_str("…[truncated]");
            break;
        }
        if ch.is_control() && !matches!(ch, '\t' | '\n' | '\r') {
            continue;
        }
        if ch.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(ch);
    }
    out
}

fn remaining_deadline(started: tokio::time::Instant, deadline: Duration) -> Option<Duration> {
    let elapsed = started.elapsed();
    (elapsed < deadline).then_some(deadline - elapsed)
}

fn phase_timeout(
    started: tokio::time::Instant,
    limits: &OnceTransportLimits,
    phase: Duration,
) -> Option<Duration> {
    remaining_deadline(started, limits.overall_deadline).map(|remaining| remaining.min(phase))
}

pub(crate) async fn cancellation_observed(rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            // Loss of the cancellation authority is fail-closed for this
            // experimental acquisition path: do not continue an orphaned
            // network operation outside the owned request lifecycle.
            return;
        }
    }
}

fn finish_capture(
    outcome: OnceTransportOutcome,
    failure_detail: Option<String>,
    capabilities: Option<CapabilityResponse>,
    model_revisions: BTreeMap<String, String>,
    connected_at_ns: Option<u64>,
    sync_at_ns: Option<u64>,
    response_count: usize,
    update_count: usize,
    capture_json: String,
) -> OnceTransportCapture {
    let capture_sha256 = hex::encode(Sha256::digest(capture_json.as_bytes()));
    OnceTransportCapture {
        outcome,
        failure_detail: failure_detail.map(|detail| sanitize_failure_detail(&detail)),
        capabilities,
        model_revisions,
        connected_at_ns,
        sync_at_ns,
        transport_completed_at_ns: unix_ns_now(),
        first_response_received_at_ns: None,
        last_response_received_at_ns: None,
        response_count,
        update_count,
        protobuf_message_bytes: 0,
        capture_envelope_bytes: 0,
        capture_bytes: capture_json.len(),
        capture_json,
        capture_sha256,
    }
}

/// Execute the fixed approved profile as one bounded typed-protobuf ONCE
/// acquisition. The approved capture boundary is the first terminal
/// `sync_response` required by gNMI ONCE semantics. Responses before that
/// marker are typed-protobuf decoded, bounded and converted; content after
/// terminal synchronization is intentionally outside the accepted capture
/// boundary and is neither consumed nor claimed as validated. Cancellation
/// closes the client RPC by dropping the streaming future; no helper task or
/// detached blocking worker is created here.
pub(crate) async fn subscribe_once_capture(
    profile: &ModelDrivenOnceProfile,
    mut request: OnceTransportRequest,
) -> OnceTransportCapture {
    let empty = empty_capture_json();
    if profile.profile_id.trim().is_empty()
        || profile.acquisition_contract.trim().is_empty()
        || profile.subscription_path.trim().is_empty()
    {
        return finish_capture(
            OnceTransportOutcome::Malformed,
            Some("approved model-driven acquisition profile identity is incomplete".into()),
            None,
            BTreeMap::new(),
            None,
            None,
            0,
            0,
            empty,
        );
    }
    let operation_started = tokio::time::Instant::now();
    if request.cancellation.as_ref().is_some_and(|rx| *rx.borrow()) {
        return finish_capture(
            OnceTransportOutcome::Cancelled,
            Some("capture cancelled before transport connect".into()),
            None,
            BTreeMap::new(),
            None,
            None,
            0,
            0,
            empty,
        );
    }

    let Some(connect_timeout) = phase_timeout(
        operation_started,
        &request.limits,
        request.limits.connect_timeout,
    ) else {
        return finish_capture(
            OnceTransportOutcome::TimedOut,
            Some("overall acquisition deadline elapsed before transport connect".into()),
            None,
            BTreeMap::new(),
            None,
            None,
            0,
            0,
            empty,
        );
    };
    let connect_op = connect_channel(
        &request.conn_security,
        &request.target_address,
        connect_timeout,
    );
    let connect_result = if let Some(cancel) = request.cancellation.as_mut() {
        tokio::select! {
            _ = cancellation_observed(cancel) => None,
            result = connect_op => Some(result),
        }
    } else {
        Some(connect_op.await)
    };
    let channel = match connect_result {
        Some(Ok(channel)) => channel,
        Some(Err(e)) => {
            return finish_capture(
                OnceTransportOutcome::TransportFailed,
                Some(format!("{e:#}")),
                None,
                BTreeMap::new(),
                None,
                None,
                0,
                0,
                empty,
            );
        }
        None => {
            return finish_capture(
                OnceTransportOutcome::Cancelled,
                Some("capture cancelled during transport connect".into()),
                None,
                BTreeMap::new(),
                None,
                None,
                0,
                0,
                empty,
            );
        }
    };
    let connected_at_ns = Some(unix_ns_now());
    let mut client =
        GNmiClient::new(channel).max_decoding_message_size(request.limits.max_response_bytes);
    let caps_request = match auth_request(
        tonic::Request::new(CapabilityRequest::default()),
        request.username.as_deref(),
        request.password.as_deref(),
    ) {
        Ok(req) => req,
        Err(e) => {
            return finish_capture(
                OnceTransportOutcome::AuthorizationDenied,
                Some(format!("{e:#}")),
                None,
                BTreeMap::new(),
                connected_at_ns,
                None,
                0,
                0,
                empty,
            );
        }
    };
    let Some(capability_timeout) = phase_timeout(
        operation_started,
        &request.limits,
        request.limits.connect_timeout,
    ) else {
        return finish_capture(
            OnceTransportOutcome::TimedOut,
            Some("overall acquisition deadline elapsed before capabilities RPC".into()),
            None,
            BTreeMap::new(),
            connected_at_ns,
            None,
            0,
            0,
            empty,
        );
    };
    let caps_op = tokio::time::timeout(capability_timeout, client.capabilities(caps_request));
    let caps_result = if let Some(cancel) = request.cancellation.as_mut() {
        tokio::select! {
            _ = cancellation_observed(cancel) => None,
            result = caps_op => Some(result),
        }
    } else {
        Some(caps_op.await)
    };
    let caps = match caps_result {
        Some(Ok(Ok(response))) => response.into_inner(),
        Some(Ok(Err(e))) => {
            return finish_capture(
                rpc_failure_outcome("capabilities", &e.code()),
                Some(format!(
                    "capabilities RPC failed with typed gRPC status {:?}; untrusted server diagnostic omitted",
                    e.code()
                )),
                None,
                BTreeMap::new(),
                connected_at_ns,
                None,
                0,
                0,
                empty,
            );
        }
        Some(Err(_)) => {
            return finish_capture(
                OnceTransportOutcome::TimedOut,
                Some("capabilities RPC deadline elapsed".into()),
                None,
                BTreeMap::new(),
                connected_at_ns,
                None,
                0,
                0,
                empty,
            );
        }
        None => {
            return finish_capture(
                OnceTransportOutcome::Cancelled,
                Some("capture cancelled during capability discovery".into()),
                None,
                BTreeMap::new(),
                connected_at_ns,
                None,
                0,
                0,
                empty,
            );
        }
    };
    let revisions = match model_revisions(profile, &caps) {
        Ok(revisions) => revisions,
        Err(e) => {
            return finish_capture(
                OnceTransportOutcome::MissingSchemaPrerequisites,
                Some(e),
                Some(caps),
                BTreeMap::new(),
                connected_at_ns,
                None,
                0,
                0,
                empty,
            );
        }
    };

    let (tx, rx) = tokio::sync::mpsc::channel(1);
    if tx.send(subscription_request(profile)).await.is_err() {
        return finish_capture(
            OnceTransportOutcome::TransportFailed,
            Some("failed to submit typed subscribe request".into()),
            Some(caps),
            revisions,
            connected_at_ns,
            None,
            0,
            0,
            empty,
        );
    }
    drop(tx);
    let stream = ReceiverStream::new(rx);
    let sub_req = match auth_request(
        tonic::Request::new(stream),
        request.username.as_deref(),
        request.password.as_deref(),
    ) {
        Ok(v) => v,
        Err(e) => {
            return finish_capture(
                OnceTransportOutcome::AuthorizationDenied,
                Some(format!("{e:#}")),
                Some(caps),
                revisions,
                connected_at_ns,
                None,
                0,
                0,
                empty,
            );
        }
    };
    let Some(subscribe_timeout) = phase_timeout(
        operation_started,
        &request.limits,
        request.limits.connect_timeout,
    ) else {
        return finish_capture(
            OnceTransportOutcome::TimedOut,
            Some("overall acquisition deadline elapsed before Subscribe initiation".into()),
            Some(caps),
            revisions,
            connected_at_ns,
            None,
            0,
            0,
            empty,
        );
    };
    let subscribe_op = tokio::time::timeout(subscribe_timeout, client.subscribe(sub_req));
    let subscribe_result = if let Some(cancel) = request.cancellation.as_mut() {
        tokio::select! {
            _ = cancellation_observed(cancel) => None,
            result = subscribe_op => Some(result),
        }
    } else {
        Some(subscribe_op.await)
    };
    let mut inbound = match subscribe_result {
        Some(Ok(Ok(response))) => response.into_inner(),
        Some(Ok(Err(e))) => {
            return finish_capture(
                rpc_failure_outcome("subscribe", &e.code()),
                Some(format!(
                    "subscribe RPC failed with typed gRPC status {:?}; untrusted server diagnostic omitted",
                    e.code()
                )),
                Some(caps),
                revisions,
                connected_at_ns,
                None,
                0,
                0,
                empty,
            );
        }
        Some(Err(_)) => {
            return finish_capture(
                OnceTransportOutcome::TimedOut,
                Some("subscribe RPC initiation deadline elapsed".into()),
                Some(caps),
                revisions,
                connected_at_ns,
                None,
                0,
                0,
                empty,
            );
        }
        None => {
            return finish_capture(
                OnceTransportOutcome::Cancelled,
                Some("capture cancelled during Subscribe initiation".into()),
                Some(caps),
                revisions,
                connected_at_ns,
                None,
                0,
                0,
                empty,
            );
        }
    };

    let mut responses = Vec::new();
    let mut sync_seen = false;
    let mut sync_at_ns = None;
    let mut first_response_received_at_ns = None::<u64>;
    let mut last_response_received_at_ns = None::<u64>;
    // Envelope accounting starts with a conservative fixed object/framing
    // allowance. Every accepted response then contributes its protobuf input
    // size, decoded JSON representation size, and array separator overhead.
    let mut aggregate_envelope_bytes = 128usize;
    let mut protobuf_message_bytes = 0usize;
    let mut update_count = 0usize;
    let mut terminal_detail = None::<String>;
    let Some(stream_timeout) =
        remaining_deadline(operation_started, request.limits.overall_deadline)
            .map(|remaining| remaining.min(request.limits.acquire_timeout))
    else {
        return finish_capture(
            OnceTransportOutcome::TimedOut,
            Some("overall acquisition deadline elapsed before stream consumption".into()),
            Some(caps),
            revisions,
            connected_at_ns,
            None,
            0,
            0,
            empty,
        );
    };
    let read_result = tokio::time::timeout(stream_timeout, async {
        loop {
            if request
                .cancellation
                .as_ref()
                .is_some_and(|rx| *rx.borrow())
            {
                terminal_detail = Some("capture cancelled by authorized execution owner".into());
                return OnceTransportOutcome::Cancelled;
            }
            let message = if let Some(cancel) = request.cancellation.as_mut() {
                tokio::select! {
                    _ = cancellation_observed(cancel) => {
                        terminal_detail = Some("capture cancelled by authorized execution owner".into());
                        return OnceTransportOutcome::Cancelled;
                    }
                    message = inbound.message() => message,
                }
            } else {
                inbound.message().await
            };
            match message {
                Ok(Some(response)) => {
                    let received_at_ns = unix_ns_now();
                    if first_response_received_at_ns.is_none() {
                        first_response_received_at_ns = Some(received_at_ns);
                    }
                    last_response_received_at_ns = Some(received_at_ns);
                    if responses.len() >= request.limits.max_responses {
                        terminal_detail = Some(format!(
                            "response count exceeded {}",
                            request.limits.max_responses
                        ));
                        return OnceTransportOutcome::Truncated;
                    }
                    let response_updates = if let Some(subscribe_response::Response::Update(ref n)) = response.response {
                        n.update.len()
                    } else {
                        0
                    };
                    if update_count.saturating_add(response_updates) > request.limits.max_updates {
                        terminal_detail = Some(format!(
                            "update count exceeded {}",
                            request.limits.max_updates
                        ));
                        return OnceTransportOutcome::Truncated;
                    }
                    let protobuf_bytes = prost::Message::encoded_len(&response);
                    let capture_json = match response_to_capture_json(&response, received_at_ns) {
                        Ok(v) => v,
                        Err(e) => {
                            terminal_detail = Some(e);
                            return OnceTransportOutcome::Malformed;
                        }
                    };
                    let encoded = capture_json.to_string();
                    if encoded.len() > request.limits.max_response_bytes {
                        terminal_detail = Some(format!(
                            "individual response bytes exceeded {}",
                            request.limits.max_response_bytes
                        ));
                        return OnceTransportOutcome::Truncated;
                    }
                    protobuf_message_bytes = protobuf_message_bytes.saturating_add(protobuf_bytes);
                    aggregate_envelope_bytes = aggregate_envelope_bytes
                        .saturating_add(encoded.len())
                        .saturating_add(protobuf_bytes)
                        .saturating_add(1);
                    if aggregate_envelope_bytes > request.limits.max_aggregate_capture_bytes {
                        terminal_detail = Some(format!(
                            "aggregate capture envelope bytes exceeded {}",
                            request.limits.max_aggregate_capture_bytes
                        ));
                        return OnceTransportOutcome::Truncated;
                    }
                    update_count = update_count.saturating_add(response_updates);
                    if matches!(
                        response.response,
                        Some(subscribe_response::Response::SyncResponse(true))
                    ) {
                        sync_seen = true;
                        sync_at_ns = Some(received_at_ns);
                    }
                    responses.push(capture_json);
                    if sync_seen {
                        return OnceTransportOutcome::CompletedWithinScope;
                    }
                }
                Ok(None) => {
                    return if sync_seen {
                        OnceTransportOutcome::CompletedWithinScope
                    } else {
                        terminal_detail =
                            Some("transport terminated before initial synchronization".into());
                        OnceTransportOutcome::Partial
                    };
                }
                Err(e) => {
                    terminal_detail = Some(format!(
                        "subscribe stream failed with typed gRPC status {:?}; untrusted server diagnostic omitted",
                        e.code()
                    ));
                    return OnceTransportOutcome::TransportFailed;
                }
            }
        }
    })
    .await;
    let transport_outcome = match read_result {
        Ok(outcome) => outcome,
        Err(_) => {
            terminal_detail = Some(format!(
                "overall/stream acquisition deadline {:?} elapsed",
                request
                    .limits
                    .overall_deadline
                    .min(request.limits.acquire_timeout)
            ));
            OnceTransportOutcome::TimedOut
        }
    };
    let capture = json!({
        "ok": transport_outcome == OnceTransportOutcome::CompletedWithinScope,
        "error": if transport_outcome == OnceTransportOutcome::CompletedWithinScope { Value::Null } else { json!(terminal_detail.clone().unwrap_or_else(|| transport_outcome.as_str().into())) },
        "count": responses.len(),
        "responses": responses,
    })
    .to_string();
    let mut finished = finish_capture(
        transport_outcome,
        terminal_detail,
        Some(caps),
        revisions,
        connected_at_ns,
        sync_at_ns,
        responses.len(),
        update_count,
        capture,
    );
    finished.first_response_received_at_ns = first_response_received_at_ns;
    finished.last_response_received_at_ns = last_response_received_at_ns;
    finished.protobuf_message_bytes = protobuf_message_bytes;
    finished.capture_envelope_bytes = aggregate_envelope_bytes;
    finished
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::gnmi::g_nmi_server::{GNmi, GNmiServer};
    use crate::proto::gnmi::{
        GetRequest, GetResponse, Notification, SetRequest, SetResponse, SubscribeResponse, Update,
        subscribe_response, typed_value,
    };
    use std::sync::{Arc, Mutex as StdMutex};
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
    use tonic::{Request, Response, Status, Streaming, transport::Server};

    fn test_profile() -> ModelDrivenOnceProfile {
        ModelDrivenOnceProfile {
            profile_id: "test-profile",
            acquisition_contract: "test-contract",
            subscription_path: "/test",
            origin: "openconfig-interfaces",
            path: vec![PathElem {
                name: "interfaces".into(),
                key: Default::default(),
            }],
            use_models: vec![],
            required_models: vec![],
        }
    }

    struct ControlledGnmi {
        responses: Vec<SubscribeResponse>,
        hang_after_subscribe: bool,
        requests: Arc<StdMutex<Vec<SubscribeRequest>>>,
    }

    #[tonic::async_trait]
    impl GNmi for ControlledGnmi {
        async fn capabilities(
            &self,
            _request: Request<CapabilityRequest>,
        ) -> Result<Response<CapabilityResponse>, Status> {
            Ok(Response::new(CapabilityResponse {
                supported_models: vec![],
                supported_encodings: vec![Encoding::JsonIetf as i32],
                g_nmi_version: "0.10.0".into(),
                ..Default::default()
            }))
        }

        type SubscribeStream = ReceiverStream<Result<SubscribeResponse, Status>>;

        async fn subscribe(
            &self,
            request: Request<Streaming<SubscribeRequest>>,
        ) -> Result<Response<Self::SubscribeStream>, Status> {
            let mut inbound = request.into_inner();
            let (tx, rx) = mpsc::channel(16);
            let requests = Arc::clone(&self.requests);
            let responses = self.responses.clone();
            let hang = self.hang_after_subscribe;
            tokio::spawn(async move {
                if let Ok(Some(first)) = inbound.message().await {
                    requests.lock().unwrap().push(first);
                    for response in responses {
                        if tx.send(Ok(response)).await.is_err() {
                            return;
                        }
                    }
                    if hang {
                        std::future::pending::<()>().await;
                    }
                }
            });
            Ok(Response::new(ReceiverStream::new(rx)))
        }

        async fn get(
            &self,
            _request: Request<GetRequest>,
        ) -> Result<Response<GetResponse>, Status> {
            Err(Status::unimplemented("get"))
        }

        async fn set(
            &self,
            _request: Request<SetRequest>,
        ) -> Result<Response<SetResponse>, Status> {
            Err(Status::unimplemented("set"))
        }
    }

    async fn start_controlled(
        responses: Vec<SubscribeResponse>,
        hang_after_subscribe: bool,
    ) -> String {
        let requests = Arc::new(StdMutex::new(Vec::new()));
        let service = ControlledGnmi {
            responses,
            hang_after_subscribe,
            requests,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move {
            Server::builder()
                .add_service(GNmiServer::new(service))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        address
    }

    fn transport_request(address: String, limits: OnceTransportLimits) -> OnceTransportRequest {
        OnceTransportRequest {
            target_address: address,
            username: None,
            password: None,
            conn_security: ConnSecurity::plaintext(true),
            cancellation: None,
            limits,
        }
    }

    fn update_response(payload: Vec<u8>) -> SubscribeResponse {
        SubscribeResponse {
            response: Some(subscribe_response::Response::Update(Notification {
                timestamp: 1,
                update: vec![Update {
                    path: Some(Path {
                        origin: "openconfig-interfaces".into(),
                        elem: vec![PathElem {
                            name: "interfaces".into(),
                            key: Default::default(),
                        }],
                        ..Default::default()
                    }),
                    val: Some(crate::proto::gnmi::TypedValue {
                        value: Some(typed_value::Value::JsonIetfVal(payload)),
                    }),
                    duplicates: 0,
                    ..Default::default()
                }],
                ..Default::default()
            })),
            extension: Vec::new(),
        }
    }

    #[test]
    fn cancellation_flag_is_observed_before_connect() {
        let (_tx, rx) = tokio::sync::watch::channel(true);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let capture = rt.block_on(subscribe_once_capture(
            &test_profile(),
            OnceTransportRequest {
                target_address: "127.0.0.1:1".into(),
                username: None,
                password: None,
                conn_security: ConnSecurity::plaintext(true),
                cancellation: Some(rx),
                limits: OnceTransportLimits::default(),
            },
        ));
        assert_eq!(capture.outcome, OnceTransportOutcome::Cancelled);
    }

    #[tokio::test]
    async fn subscribe_deadline_is_enforced_when_server_holds_stream_open() {
        let address = start_controlled(Vec::new(), true).await;
        let capture = subscribe_once_capture(
            &test_profile(),
            transport_request(
                address,
                OnceTransportLimits {
                    connect_timeout: Duration::from_secs(2),
                    acquire_timeout: Duration::from_millis(50),
                    ..Default::default()
                },
            ),
        )
        .await;
        assert_eq!(capture.outcome, OnceTransportOutcome::TimedOut);
        assert!(
            capture
                .failure_detail
                .as_deref()
                .is_some_and(|d| d.contains("deadline"))
        );
    }

    #[tokio::test]
    async fn individual_response_capture_ceiling_is_truncated_not_success() {
        let payload = vec![b'x'; 100 * 1024];
        let address = start_controlled(vec![update_response(payload)], false).await;
        let capture = subscribe_once_capture(
            &test_profile(),
            transport_request(
                address,
                OnceTransportLimits {
                    max_response_bytes: 128 * 1024,
                    ..Default::default()
                },
            ),
        )
        .await;
        assert_eq!(capture.outcome, OnceTransportOutcome::Truncated);
        assert!(
            capture
                .failure_detail
                .as_deref()
                .is_some_and(|d| d.contains("individual response bytes"))
        );
    }

    #[test]
    fn duplicate_required_model_advertisement_is_rejected() {
        let mut profile = test_profile();
        profile.required_models = vec![("openconfig-interfaces", "3.0.0")];
        let model = || crate::proto::gnmi::ModelData {
            name: "openconfig-interfaces".into(),
            organization: "test".into(),
            version: "3.0.0".into(),
        };
        let caps = CapabilityResponse {
            supported_models: vec![model(), model()],
            supported_encodings: vec![Encoding::JsonIetf as i32],
            g_nmi_version: "0.10.0".into(),
            ..Default::default()
        };
        let err = model_revisions(&profile, &caps).expect_err("duplicate advertisements");
        assert!(err.contains("conflicting duplicate"), "{err}");
    }

    #[tokio::test]
    async fn terminal_sync_is_the_accepted_once_capture_boundary() {
        let sync = SubscribeResponse {
            response: Some(subscribe_response::Response::SyncResponse(true)),
            extension: Vec::new(),
        };
        // Malformed/non-JSON content after terminal synchronization is outside
        // the accepted ONCE capture boundary. The transport completes at sync
        // and does not claim to validate post-sync behavior.
        let address =
            start_controlled(vec![sync, update_response(b"not-json".to_vec())], false).await;
        let capture = subscribe_once_capture(
            &test_profile(),
            transport_request(address, OnceTransportLimits::default()),
        )
        .await;
        assert_eq!(capture.outcome, OnceTransportOutcome::CompletedWithinScope);
        assert_eq!(capture.response_count, 1);
        assert!(capture.sync_at_ns.is_some());
    }

    #[tokio::test]
    async fn aggregate_capture_ceiling_is_truncated_not_success() {
        let payload = vec![b'x'; 100 * 1024];
        let address = start_controlled(vec![update_response(payload)], false).await;
        let capture = subscribe_once_capture(
            &test_profile(),
            transport_request(
                address,
                OnceTransportLimits {
                    max_response_bytes: 256 * 1024,
                    max_aggregate_capture_bytes: 128 * 1024,
                    ..Default::default()
                },
            ),
        )
        .await;
        assert_eq!(capture.outcome, OnceTransportOutcome::Truncated);
        assert!(
            capture
                .failure_detail
                .as_deref()
                .is_some_and(|d| d.contains("aggregate capture envelope bytes"))
        );
    }
}
