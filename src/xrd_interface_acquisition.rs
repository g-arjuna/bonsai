//! BN-024 model-driven XRd OpenConfig interface snapshot acquisition.
//!
//! This module owns the typed protobuf Subscribe ONCE transport capture and
//! hands its canonical JSON-IETF representation to the single existing XRd
//! normalizer. It is intentionally narrow: exact XRd OpenConfig interface
//! evidence only, never arbitrary gNMI execution or generic OpenConfig
//! qualification.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::MetadataValue;
use tonic::transport::Channel;

use crate::config::TargetConfig;
use crate::gnmi_security::ConnSecurity;
use crate::interface_normalizer::{CaptureOutcome, NormalizerLimits};
use crate::proto::gnmi::g_nmi_client::GNmiClient;
use crate::proto::gnmi::{
    CapabilityRequest, CapabilityResponse, Encoding, ModelData, Path, PathElem, SubscribeRequest,
    Subscription, SubscriptionList, SubscriptionMode, subscribe_request, subscribe_response,
    subscription_list, typed_value,
};
use crate::xrd_openconfig_interfaces::{
    XRD_OC_ACQUISITION_CONTRACT, XrdOpenConfigInterfaceObservation,
};

pub const XRD_INTERFACE_PROFILE: &str = "xrd-openconfig-interfaces-subscribe-once";
pub const XRD_EXACT_ARTIFACT: &str = "ios-xr/xrd-control-plane:24.4.2";
pub const XRD_SUBSCRIPTION_PATH: &str = "/openconfig-interfaces:interfaces/interface[name=*]";
pub const XRD_CAPTURE_OBSERVATION_CLASS: &str = "xrd_interface_shadow_observation";
pub const XRD_CAPTURE_ATTEMPT_CLASS: &str = "xrd_interface_latest_attempt";

const CONNECT_TIMEOUT_SECS: u64 = 10;
const ACQUIRE_TIMEOUT_SECS: u64 = 20;
const MAX_RESPONSES: usize = 1024;
const MAX_AGGREGATE_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
const MAX_STORED_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum XrdCaptureOutcome {
    AdmissionRejected,
    UnsupportedProfile,
    MissingSchemaPrerequisites,
    AuthorizationDenied,
    Connecting,
    Acquiring,
    InitialSyncReceived,
    CompletedWithinScope,
    Partial,
    Truncated,
    Malformed,
    TimedOut,
    Cancelled,
    TransportFailed,
    PersistenceFailed,
}

impl XrdCaptureOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AdmissionRejected => "admission_rejected",
            Self::UnsupportedProfile => "unsupported_profile",
            Self::MissingSchemaPrerequisites => "missing_schema_prerequisites",
            Self::AuthorizationDenied => "authorization_denied",
            Self::Connecting => "connecting",
            Self::Acquiring => "acquiring",
            Self::InitialSyncReceived => "initial_sync_received",
            Self::CompletedWithinScope => "completed_within_scope",
            Self::Partial => "partial",
            Self::Truncated => "truncated",
            Self::Malformed => "malformed",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
            Self::TransportFailed => "transport_failed",
            Self::PersistenceFailed => "persistence_failed",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct XrdProfileQualification {
    pub disposition: String,
    pub exact_artifact: bool,
    pub shadow_only: bool,
    pub detail: String,
    pub model_revisions: BTreeMap<String, String>,
}

pub fn qualify_xrd_profile(
    target: &TargetConfig,
    caps: &CapabilityResponse,
) -> std::result::Result<XrdProfileQualification, String> {
    if !caps
        .supported_encodings
        .iter()
        .any(|encoding| *encoding == Encoding::JsonIetf as i32)
    {
        return Err("device capabilities do not advertise JSON_IETF encoding".into());
    }
    let required = [
        ("openconfig-interfaces", "3.0.0"),
        ("openconfig-if-ip", "3.5.0"),
        ("openconfig-if-ethernet", "2.12.1"),
        ("cisco-xr-openconfig-interfaces-deviations", "2024-02-21"),
    ];
    let mut revisions = BTreeMap::new();
    for (name, expected) in required {
        let Some(model) = caps.supported_models.iter().find(|m| m.name == name) else {
            return Err(format!(
                "required model '{name}' is absent from capabilities"
            ));
        };
        if model.version != expected {
            return Err(format!(
                "model '{name}' revision/version '{}' does not equal qualified '{expected}'",
                model.version
            ));
        }
        revisions.insert(name.to_string(), model.version.clone());
    }
    match target.software_build.as_deref().map(str::trim) {
        Some(XRD_EXACT_ARTIFACT) => Ok(XrdProfileQualification {
            disposition: "qualified_exact_artifact_shadow".into(),
            exact_artifact: true,
            shadow_only: true,
            detail: "inventory-declared immutable artifact exactly matches ios-xr/xrd-control-plane:24.4.2; capability evidence remains schema prerequisite evidence, not proof of complete schema conformance".into(),
            model_revisions: revisions,
        }),
        Some(other) => Err(format!(
            "inventory software artifact '{other}' is not the exact qualified XRd artifact"
        )),
        None => Err(
            "exact immutable inventory software artifact is absent; manual version assertions are not release qualification".into(),
        ),
    }
}

#[derive(Clone)]
pub struct XrdCaptureRequest {
    pub target: TargetConfig,
    pub username: Option<String>,
    pub password: Option<String>,
    pub conn_security: ConnSecurity,
    pub collector_id: String,
    pub capture_id: String,
    pub execution_generation: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct XrdNormalizationSummary {
    pub facts_emitted: usize,
    pub entities_emitted: usize,
    pub invalid_entities: usize,
    pub entities_omitted: usize,
    pub output_facts_omitted: usize,
    pub payload_state: Option<String>,
    pub report: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct XrdCaptureResult {
    pub capture_id: String,
    pub device_id: String,
    pub device_address: String,
    pub collector_id: String,
    pub execution_generation: u64,
    pub profile: String,
    pub acquisition_contract: String,
    pub subscription_path: String,
    pub outcome: String,
    pub failure_detail: Option<String>,
    pub started_at: String,
    pub started_at_ns: u64,
    pub connected_at: Option<String>,
    pub sync_at: Option<String>,
    pub completed_at: String,
    pub completed_at_ns: u64,
    pub response_count: usize,
    pub update_count: usize,
    pub capture_bytes: usize,
    pub capture_sha256: String,
    pub exact_artifact: bool,
    pub qualification_disposition: String,
    pub model_revisions: BTreeMap<String, String>,
    pub normalization: Option<XrdNormalizationSummary>,
    #[serde(default)]
    pub typed_facts: Vec<Value>,
    pub shadow_only: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredXrdInterfaceObservation {
    pub observation_id: String,
    pub device_id: String,
    pub network_namespace: String,
    pub updated_at_ns: u64,
    pub latest_capture: XrdCaptureResult,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredXrdInterfaceAttempt {
    pub attempt_id: String,
    pub device_id: String,
    pub network_namespace: String,
    pub updated_at_ns: u64,
    pub capture: XrdCaptureResult,
}

pub fn canonical_device_id(target: &TargetConfig) -> String {
    crate::registry::device_identity_key(target)
}

fn observation_key(domain: &str, device_id: &str, namespace: &str) -> String {
    format!(
        "xrd-interface-{domain}-{}",
        hex::encode(Sha256::digest(
            format!("bonsai.xrd-interface.v1\0{domain}\0{device_id}\0{namespace}").as_bytes()
        ))
    )
}

pub fn observation_id(device_id: &str, namespace: &str) -> String {
    observation_key("shadow-observation", device_id, namespace)
}

pub fn latest_attempt_id(device_id: &str, namespace: &str) -> String {
    observation_key("latest-attempt", device_id, namespace)
}

fn unix_ns_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

fn rfc3339_now() -> String {
    rfc3339_from_unix_ns(unix_ns_now()).unwrap_or_else(|| "1970-01-01T00:00:00Z".into())
}

fn rfc3339_from_unix_ns(ns: u64) -> Option<String> {
    chrono::DateTime::from_timestamp((ns / 1_000_000_000) as i64, (ns % 1_000_000_000) as u32)
        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
}

async fn connect_channel(conn_security: &ConnSecurity, target: &str) -> Result<Channel> {
    let endpoint = format!("{}://{}", conn_security.scheme(), target);
    let mut builder = Channel::from_shared(endpoint.clone())
        .context("invalid gNMI endpoint")?
        .timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS));
    if let Some(tls) = conn_security.client_tls_config()? {
        builder = builder.tls_config(tls).context("gNMI TLS config failed")?;
    }
    let channel = builder
        .connect()
        .await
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

fn auth_request<T>(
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
    json!({
        "origin": path.origin,
        "target": path.target,
        "elem": path.elem.iter().map(|elem| json!({
            "name": elem.name,
            "key": elem.key,
        })).collect::<Vec<_>>()
    })
}

fn response_to_capture_json(
    response: &crate::proto::gnmi::SubscribeResponse,
) -> std::result::Result<Value, String> {
    match response.response.as_ref() {
        Some(subscribe_response::Response::SyncResponse(sync)) => {
            if !sync {
                return Err("typed protobuf sync_response was false".into());
            }
            Ok(json!({"sync_response": true}))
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
                "update": updates,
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

fn subscription_request() -> SubscribeRequest {
    let interface = PathElem {
        name: "interface".into(),
        key: BTreeMap::from([("name".to_string(), "*".to_string())])
            .into_iter()
            .collect(),
    };
    SubscribeRequest {
        request: Some(subscribe_request::Request::Subscribe(SubscriptionList {
            prefix: None,
            subscription: vec![Subscription {
                path: Some(Path {
                    element: Vec::new(),
                    origin: "openconfig-interfaces".into(),
                    elem: vec![
                        PathElem {
                            name: "interfaces".into(),
                            key: Default::default(),
                        },
                        interface,
                    ],
                    target: String::new(),
                }),
                mode: SubscriptionMode::TargetDefined as i32,
                sample_interval: 0,
                suppress_redundant: false,
                heartbeat_interval: 0,
            }],
            qos: None,
            mode: subscription_list::Mode::Once as i32,
            allow_aggregation: false,
            use_models: vec![
                ModelData {
                    name: "openconfig-interfaces".into(),
                    organization: "OpenConfig working group".into(),
                    version: "3.0.0".into(),
                },
                ModelData {
                    name: "openconfig-if-ip".into(),
                    organization: "OpenConfig working group".into(),
                    version: "3.5.0".into(),
                },
                ModelData {
                    name: "openconfig-if-ethernet".into(),
                    organization: "OpenConfig working group".into(),
                    version: "2.12.1".into(),
                },
            ],
            encoding: Encoding::JsonIetf as i32,
            updates_only: false,
        })),
        extension: Vec::new(),
    }
}

/// Execute one bounded typed-protobuf Subscribe ONCE acquisition and normalize it.
/// Network access remains caller-authorized; this function does not resolve
/// inventory scope or mutate persistence by itself.
pub async fn acquire_once(req: XrdCaptureRequest) -> XrdCaptureResult {
    let started_ns = unix_ns_now();
    let started_at = rfc3339_from_unix_ns(started_ns).unwrap_or_else(rfc3339_now);
    let device_id = canonical_device_id(&req.target);
    let mut result = XrdCaptureResult {
        capture_id: req.capture_id.clone(),
        device_id,
        device_address: req.target.address.clone(),
        collector_id: req.collector_id.clone(),
        execution_generation: req.execution_generation,
        profile: XRD_INTERFACE_PROFILE.into(),
        acquisition_contract: XRD_OC_ACQUISITION_CONTRACT.into(),
        subscription_path: XRD_SUBSCRIPTION_PATH.into(),
        outcome: XrdCaptureOutcome::Connecting.as_str().into(),
        failure_detail: None,
        started_at,
        started_at_ns: started_ns,
        connected_at: None,
        sync_at: None,
        completed_at: String::new(),
        completed_at_ns: 0,
        response_count: 0,
        update_count: 0,
        capture_bytes: 0,
        capture_sha256: String::new(),
        exact_artifact: false,
        qualification_disposition: "unqualified".into(),
        model_revisions: BTreeMap::new(),
        normalization: None,
        typed_facts: Vec::new(),
        shadow_only: true,
    };
    let finish =
        |outcome: XrdCaptureOutcome, detail: Option<String>, result: &mut XrdCaptureResult| {
            let done = unix_ns_now();
            result.outcome = outcome.as_str().into();
            result.failure_detail = detail;
            result.completed_at_ns = done;
            result.completed_at = rfc3339_from_unix_ns(done).unwrap_or_else(rfc3339_now);
        };

    let channel = match connect_channel(&req.conn_security, &req.target.address).await {
        Ok(channel) => channel,
        Err(e) => {
            finish(
                XrdCaptureOutcome::TransportFailed,
                Some(format!("{e:#}")),
                &mut result,
            );
            return result;
        }
    };
    result.connected_at = Some(rfc3339_now());
    let mut client = GNmiClient::new(channel);
    let caps = match auth_request(
        tonic::Request::new(CapabilityRequest::default()),
        req.username.as_deref(),
        req.password.as_deref(),
    ) {
        Ok(cap_req) => match client.capabilities(cap_req).await {
            Ok(response) => response.into_inner(),
            Err(e) => {
                finish(
                    XrdCaptureOutcome::MissingSchemaPrerequisites,
                    Some(format!("capabilities probe failed: {e}")),
                    &mut result,
                );
                return result;
            }
        },
        Err(e) => {
            finish(
                XrdCaptureOutcome::AuthorizationDenied,
                Some(format!("{e:#}")),
                &mut result,
            );
            return result;
        }
    };
    let qualification = match qualify_xrd_profile(&req.target, &caps) {
        Ok(q) => q,
        Err(e) => {
            finish(XrdCaptureOutcome::UnsupportedProfile, Some(e), &mut result);
            return result;
        }
    };
    result.exact_artifact = qualification.exact_artifact;
    result.qualification_disposition = qualification.disposition.clone();
    result.model_revisions = qualification.model_revisions.clone();
    result.outcome = XrdCaptureOutcome::Acquiring.as_str().into();

    let (tx, rx) = tokio::sync::mpsc::channel(1);
    if tx.send(subscription_request()).await.is_err() {
        finish(
            XrdCaptureOutcome::TransportFailed,
            Some("failed to submit typed subscribe request".into()),
            &mut result,
        );
        return result;
    }
    drop(tx);
    let stream = ReceiverStream::new(rx);
    let sub_req = match auth_request(
        tonic::Request::new(stream),
        req.username.as_deref(),
        req.password.as_deref(),
    ) {
        Ok(v) => v,
        Err(e) => {
            finish(
                XrdCaptureOutcome::AuthorizationDenied,
                Some(format!("{e:#}")),
                &mut result,
            );
            return result;
        }
    };
    let mut inbound = match client.subscribe(sub_req).await {
        Ok(response) => response.into_inner(),
        Err(e) => {
            finish(
                XrdCaptureOutcome::TransportFailed,
                Some(format!("subscribe RPC failed: {e}")),
                &mut result,
            );
            return result;
        }
    };

    let mut responses = Vec::new();
    let mut sync_seen = false;
    let mut aggregate_bytes = 0usize;
    let mut terminal_detail = None::<String>;
    let read_result = tokio::time::timeout(Duration::from_secs(ACQUIRE_TIMEOUT_SECS), async {
        loop {
            match inbound.message().await {
                Ok(Some(response)) => {
                    if responses.len() >= MAX_RESPONSES {
                        terminal_detail = Some(format!("response count exceeded {MAX_RESPONSES}"));
                        return XrdCaptureOutcome::Truncated;
                    }
                    let capture_json = match response_to_capture_json(&response) {
                        Ok(v) => v,
                        Err(e) => {
                            terminal_detail = Some(e);
                            return XrdCaptureOutcome::Malformed;
                        }
                    };
                    let encoded = capture_json.to_string();
                    aggregate_bytes = aggregate_bytes.saturating_add(encoded.len());
                    if aggregate_bytes > MAX_AGGREGATE_CAPTURE_BYTES {
                        terminal_detail = Some(format!(
                            "aggregate capture bytes exceeded {MAX_AGGREGATE_CAPTURE_BYTES}"
                        ));
                        return XrdCaptureOutcome::Truncated;
                    }
                    if let Some(subscribe_response::Response::Update(ref n)) = response.response {
                        result.update_count = result.update_count.saturating_add(n.update.len());
                    }
                    if matches!(
                        response.response,
                        Some(subscribe_response::Response::SyncResponse(true))
                    ) {
                        sync_seen = true;
                        result.sync_at = Some(rfc3339_now());
                    }
                    responses.push(capture_json);
                    if sync_seen {
                        return XrdCaptureOutcome::CompletedWithinScope;
                    }
                }
                Ok(None) => {
                    return if sync_seen {
                        XrdCaptureOutcome::CompletedWithinScope
                    } else {
                        terminal_detail =
                            Some("transport terminated before initial synchronization".into());
                        XrdCaptureOutcome::Partial
                    };
                }
                Err(e) => {
                    terminal_detail = Some(format!("subscribe stream error: {e}"));
                    return XrdCaptureOutcome::TransportFailed;
                }
            }
        }
    })
    .await;
    let transport_outcome = match read_result {
        Ok(outcome) => outcome,
        Err(_) => {
            terminal_detail = Some(format!(
                "acquisition deadline {ACQUIRE_TIMEOUT_SECS}s elapsed"
            ));
            XrdCaptureOutcome::TimedOut
        }
    };
    result.response_count = responses.len();
    let capture = json!({
        "ok": transport_outcome == XrdCaptureOutcome::CompletedWithinScope,
        "error": if transport_outcome == XrdCaptureOutcome::CompletedWithinScope { Value::Null } else { json!(terminal_detail.clone().unwrap_or_else(|| transport_outcome.as_str().into())) },
        "count": responses.len(),
        "responses": responses,
    })
    .to_string();
    result.capture_bytes = capture.len();
    result.capture_sha256 = hex::encode(Sha256::digest(capture.as_bytes()));

    let capture_outcome = match transport_outcome {
        XrdCaptureOutcome::CompletedWithinScope => CaptureOutcome::Complete,
        XrdCaptureOutcome::Truncated => CaptureOutcome::Truncated,
        XrdCaptureOutcome::TimedOut => CaptureOutcome::TimedOut,
        XrdCaptureOutcome::Partial
        | XrdCaptureOutcome::TransportFailed
        | XrdCaptureOutcome::Malformed => CaptureOutcome::Failed,
        _ => CaptureOutcome::Unknown,
    };
    let observed_at = rfc3339_now();
    let mut context = crate::interface_normalizer::ObservationContext::minimal(
        &result.device_id,
        &req.collector_id,
        &req.capture_id,
        &observed_at,
    );
    context.network_namespace = Some("default");
    context.platform = Some("xrd");
    context.release_build = req.target.software_build.as_deref();
    context.session_epoch = 0;
    context.sequence = req.execution_generation;
    let command = crate::interface_normalizer::CommandCapture {
        output: &capture,
        outcome: capture_outcome,
        captured_at: Some(result.started_at.as_str()),
    };
    let obs = XrdOpenConfigInterfaceObservation {
        context,
        capture: command,
        acquisition_contract: XRD_OC_ACQUISITION_CONTRACT,
    };
    let output = crate::xrd_openconfig_interfaces::normalize_xrd_openconfig_interfaces(
        &obs,
        NormalizerLimits::default(),
    );
    result.typed_facts = output
        .facts
        .iter()
        .filter_map(|fact| serde_json::to_value(fact).ok())
        .collect();
    let payload_state = output
        .facts
        .iter()
        .find_map(|fact| fact.payload.state)
        .map(|state| format!("{state:?}").to_lowercase());
    result.normalization = Some(XrdNormalizationSummary {
        facts_emitted: output.report.facts_emitted,
        entities_emitted: output
            .report
            .entities_accepted
            .unwrap_or(output.report.interfaces_observed),
        invalid_entities: output.report.invalid_entities,
        entities_omitted: output.report.entities_omitted,
        output_facts_omitted: output.report.output_facts_omitted,
        payload_state,
        report: serde_json::to_value(&output.report).unwrap_or(Value::Null),
    });

    let final_outcome = if transport_outcome != XrdCaptureOutcome::CompletedWithinScope {
        transport_outcome
    } else if output.report.facts_rejected > 0 || output.report.invalid_entities > 0 {
        XrdCaptureOutcome::Partial
    } else {
        XrdCaptureOutcome::CompletedWithinScope
    };
    finish(final_outcome, terminal_detail, &mut result);
    result
}

pub fn observation_item(
    observation: &StoredXrdInterfaceObservation,
) -> Result<crate::graph::ConfigItemRecord> {
    let content_json = serde_json::to_string(observation)?;
    if content_json.len() > MAX_STORED_BYTES {
        bail!("xrd interface shadow observation exceeds bounded stored byte limit")
    }
    Ok(crate::graph::ConfigItemRecord {
        id: observation.observation_id.clone(),
        config_class: XRD_CAPTURE_OBSERVATION_CLASS.into(),
        vendor: "xrd".into(),
        name: observation.device_id.clone(),
        version: "1".into(),
        content_json,
        enabled: true,
        created_by: "xrd-openconfig-interface-acquisition".into(),
    })
}

pub fn attempt_item(attempt: &StoredXrdInterfaceAttempt) -> Result<crate::graph::ConfigItemRecord> {
    let content_json = serde_json::to_string(attempt)?;
    if content_json.len() > MAX_STORED_BYTES {
        bail!("xrd interface attempt exceeds bounded stored byte limit")
    }
    Ok(crate::graph::ConfigItemRecord {
        id: attempt.attempt_id.clone(),
        config_class: XRD_CAPTURE_ATTEMPT_CLASS.into(),
        vendor: "xrd".into(),
        name: attempt.device_id.clone(),
        version: "1".into(),
        content_json,
        enabled: true,
        created_by: "xrd-openconfig-interface-acquisition".into(),
    })
}
