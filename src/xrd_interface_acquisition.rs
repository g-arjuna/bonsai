//! BN-024 model-driven XRd OpenConfig interface snapshot acquisition.
//!
//! This module is the XRd OpenConfig interface consumer of the reusable
//! model-driven Subscribe ONCE transport seam. It owns exact artifact/profile
//! admission, fixed XRd model/path selection, typed normalization dispatch and
//! durable shadow evidence shaping. It is intentionally narrow: exact XRd
//! OpenConfig interface evidence only, never arbitrary gNMI execution or
//! generic OpenConfig qualification.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::TargetConfig;
use crate::gnmi_security::ConnSecurity;
use crate::interface_normalizer::CaptureOutcome;
use crate::normalizer_registry::NormalizerRegistry;
use crate::nos_features::{ProfileQuery, builtin_registry};
use crate::typed_facts::PayloadState;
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

#[derive(Clone)]
pub struct XrdCaptureRequest {
    pub target: TargetConfig,
    pub username: Option<String>,
    pub password: Option<String>,
    pub conn_security: ConnSecurity,
    pub cancellation: Option<tokio::sync::watch::Receiver<bool>>,
    pub collector_id: String,
    pub capture_id: String,
    /// Inventory configuration revision fenced before/after the manual
    /// snapshot. This is inventory authority only; it is NOT collector
    /// execution-generation authority.
    pub inventory_revision_ns: u64,
    /// Per-collector execution generation when acquisition is executed by an
    /// established collector authority. Local manual snapshots have no such
    /// authority and therefore carry `None` rather than reusing the inventory
    /// revision as a lookalike execution generation.
    pub execution_generation: Option<u64>,
    /// Effective applicable acquisition-plan paths after registry overrides.
    /// `None` in narrow library callers means the target's stored selection.
    pub effective_selected_paths: Option<Vec<crate::config::SelectedSubscriptionPath>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct XrdNormalizationSummary {
    pub facts_emitted: usize,
    pub entities_emitted: usize,
    pub invalid_entities: usize,
    pub entities_omitted: usize,
    pub output_facts_omitted: usize,
    #[serde(default)]
    pub addresses_omitted: usize,
    #[serde(default)]
    pub merge_conflicts: usize,
    pub payload_state: Option<String>,
    #[serde(default)]
    pub normalizer_id: Option<String>,
    #[serde(default)]
    pub parser_revision: Option<String>,
    #[serde(default)]
    pub mapping_revision: Option<String>,
    #[serde(default)]
    pub dispatch_profile_id: Option<String>,
    #[serde(default)]
    pub dispatch_profile_fingerprint: Option<String>,
    #[serde(default)]
    pub dispatch_qualification: Option<String>,
    #[serde(default)]
    pub qualification_limitations: Vec<String>,
    pub report: Value,
}

/// Explicit acquisition completeness axes. These are deliberately categorical
/// evidence states, not an invented aggregate quality percentage.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct XrdCaptureCompleteness {
    /// typed-protobuf transport completion independent of synchronization.
    pub transport_completion: String,
    /// whether terminal initial-sync evidence established the approved ONCE scope.
    pub scoped_synchronization: String,
    /// normalizer execution/interpretation outcome.
    pub normalization_outcome: String,
    /// entity-population coverage within the approved base-interface scope.
    pub population_completeness: String,
    /// field-level interpretation coverage for retained population facts.
    pub field_coverage: String,
    /// durable publication state at the acquisition boundary. The persistence
    /// API response carries the authoritative write disposition separately.
    pub durable_publication: String,
    /// whether this capture itself is usable latest evidence.
    pub latest_usable_evidence: String,
}

impl Default for XrdCaptureCompleteness {
    fn default() -> Self {
        Self {
            transport_completion: "not_completed".into(),
            scoped_synchronization: "not_established".into(),
            normalization_outcome: "not_attempted".into(),
            population_completeness: "unknown".into(),
            field_coverage: "unknown".into(),
            durable_publication: "not_attempted".into(),
            latest_usable_evidence: "not_usable".into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct XrdCaptureResult {
    pub capture_id: String,
    pub device_id: String,
    pub device_address: String,
    pub collector_id: String,
    /// Inventory configuration revision that authorized admission. This is
    /// deliberately separate from collector execution authority.
    #[serde(default)]
    pub inventory_revision_ns: u64,
    /// Established collector execution generation. `None` for the local
    /// manual shadow snapshot path; never fabricated from inventory revision.
    #[serde(default)]
    pub execution_generation: Option<u64>,
    pub profile: String,
    pub acquisition_contract: String,
    pub subscription_path: String,
    pub outcome: String,
    pub failure_detail: Option<String>,
    pub started_at: String,
    pub started_at_ns: u64,
    pub connected_at: Option<String>,
    pub sync_at: Option<String>,
    #[serde(default)]
    pub first_response_received_at: Option<String>,
    #[serde(default)]
    pub first_response_received_at_ns: Option<u64>,
    #[serde(default)]
    pub last_response_received_at: Option<String>,
    #[serde(default)]
    pub last_response_received_at_ns: Option<u64>,
    #[serde(default)]
    pub gnmi_version: Option<String>,
    #[serde(default)]
    pub advertised_model_revisions: BTreeMap<String, String>,
    #[serde(default)]
    pub transport_completed_at: Option<String>,
    #[serde(default)]
    pub transport_completed_at_ns: Option<u64>,
    pub completed_at: String,
    pub completed_at_ns: u64,
    pub response_count: usize,
    pub update_count: usize,
    pub capture_bytes: usize,
    /// Encoded typed-protobuf input bytes accepted before conversion.
    #[serde(default)]
    pub protobuf_message_bytes: usize,
    /// Conservative transport envelope accounting used for admission,
    /// distinct from decoded JSON capture bytes and persisted record bytes.
    #[serde(default)]
    pub capture_envelope_bytes: usize,
    pub capture_sha256: String,
    pub exact_artifact: bool,
    pub qualification_disposition: String,
    pub model_revisions: BTreeMap<String, String>,
    pub normalization: Option<XrdNormalizationSummary>,
    #[serde(default)]
    pub completeness: XrdCaptureCompleteness,
    #[serde(default)]
    pub typed_facts: Vec<Value>,
    pub shadow_only: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredXrdInterfaceObservation {
    pub observation_id: String,
    pub device_id: String,
    pub network_namespace: String,
    /// Capture completion revision used for deterministic latest fencing.
    /// This is not local ingestion or replay time.
    pub updated_at_ns: u64,
    /// First local durable ingestion of this observation content.
    #[serde(default)]
    pub ingested_at: Option<String>,
    #[serde(default)]
    pub ingested_at_ns: Option<u64>,
    /// Latest exact replay/admission check of the same capture content.
    /// Replay metadata never creates a new capture or observation identity.
    #[serde(default)]
    pub last_replayed_at: Option<String>,
    #[serde(default)]
    pub last_replayed_at_ns: Option<u64>,
    pub latest_capture: XrdCaptureResult,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredXrdInterfaceAttempt {
    pub attempt_id: String,
    pub device_id: String,
    pub network_namespace: String,
    /// Capture completion revision used for deterministic latest fencing.
    /// This is not local ingestion or replay time.
    pub updated_at_ns: u64,
    /// First local durable ingestion of this attempt content.
    #[serde(default)]
    pub ingested_at: Option<String>,
    #[serde(default)]
    pub ingested_at_ns: Option<u64>,
    /// Latest exact replay/admission check of the same capture content.
    /// Replay metadata never creates a new capture or observation identity.
    #[serde(default)]
    pub last_replayed_at: Option<String>,
    #[serde(default)]
    pub last_replayed_at_ns: Option<u64>,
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

fn xrd_once_profile() -> crate::model_driven_acquisition::ModelDrivenOnceProfile {
    use crate::proto::gnmi::{ModelData, PathElem};
    let model = |name: &str, version: &str| ModelData {
        name: name.into(),
        organization: "OpenConfig working group".into(),
        version: version.into(),
    };
    crate::model_driven_acquisition::ModelDrivenOnceProfile {
        profile_id: XRD_INTERFACE_PROFILE,
        acquisition_contract: XRD_OC_ACQUISITION_CONTRACT,
        subscription_path: XRD_SUBSCRIPTION_PATH,
        origin: "openconfig-interfaces",
        path: vec![
            PathElem {
                name: "interfaces".into(),
                key: Default::default(),
            },
            PathElem {
                name: "interface".into(),
                key: [("name".to_string(), "*".to_string())]
                    .into_iter()
                    .collect(),
            },
        ],
        use_models: vec![
            model("openconfig-interfaces", "3.0.0"),
            model("openconfig-if-ip", "3.5.0"),
            model("openconfig-if-ethernet", "2.12.1"),
        ],
        required_models: vec![
            ("openconfig-interfaces", "3.0.0"),
            ("openconfig-if-ip", "3.5.0"),
            ("openconfig-if-ethernet", "2.12.1"),
            ("cisco-xr-openconfig-interfaces-deviations", "2024-02-21"),
        ],
    }
}

fn map_transport_outcome(
    outcome: crate::model_driven_acquisition::OnceTransportOutcome,
) -> XrdCaptureOutcome {
    use crate::model_driven_acquisition::OnceTransportOutcome as T;
    match outcome {
        T::MissingSchemaPrerequisites => XrdCaptureOutcome::MissingSchemaPrerequisites,
        T::AuthorizationDenied => XrdCaptureOutcome::AuthorizationDenied,
        T::CompletedWithinScope => XrdCaptureOutcome::CompletedWithinScope,
        T::Partial => XrdCaptureOutcome::Partial,
        T::Truncated => XrdCaptureOutcome::Truncated,
        T::Malformed => XrdCaptureOutcome::Malformed,
        T::TimedOut => XrdCaptureOutcome::TimedOut,
        T::Cancelled => XrdCaptureOutcome::Cancelled,
        T::TransportFailed => XrdCaptureOutcome::TransportFailed,
    }
}

/// Structured wire path represented by [`XRD_SUBSCRIPTION_PATH`]. The display
/// constant carries the OpenConfig module prefix; configured acquisition plans
/// use bare gNMI path elements plus the Path.origin field.
pub const XRD_SUBSCRIPTION_GNMI_PATH: &str = "/interfaces/interface[name=*]";

/// Canonical authority witnesses whose configured observation scope covers the
/// fixed XRd feature path. This is deliberately narrower than the complete
/// effective plan: unrelated additions/removals do not alter the fingerprint,
/// while replacing or removing the path that actually authorized the feature
/// does. Returned keys are structured gNMI identities, not provenance strings.
pub(crate) fn fixed_path_authorization_witnesses(
    selected: &[crate::config::SelectedSubscriptionPath],
) -> Result<Vec<String>, String> {
    let fixed = crate::gnmi_path::parse_path("openconfig-interfaces", XRD_SUBSCRIPTION_GNMI_PATH)
        .map_err(|e| format!("fixed XRd acquisition path is invalid: {e}"))?;
    let mut witnesses = Vec::new();
    for path in selected {
        let parsed = crate::gnmi_path::parse_path(&path.origin, &path.path).map_err(|e| {
            format!(
                "effective acquisition plan path '{}' is malformed: {e}",
                path.path
            )
        })?;
        if crate::gnmi_path::observation_covers(&parsed, &fixed) {
            witnesses.push(crate::gnmi_path::canonical_key(&parsed));
        }
    }
    witnesses.sort();
    witnesses.dedup();
    Ok(witnesses)
}

fn selected_plan_covers_fixed_path(
    selected: &[crate::config::SelectedSubscriptionPath],
) -> Result<bool, String> {
    Ok(!fixed_path_authorization_witnesses(selected)?.is_empty())
}

/// Evaluate the existing inventory acquisition authority for the fixed manual
/// shadow snapshot. This does not create a parallel authority mechanism:
///
/// * `disabled` means no Subscribe RPC, including this manual snapshot;
/// * `explicit` means the effective applicable selected-path plan is the
///   complete desired acquisition plan, so it must cover the fixed feature
///   path (a broader approved ancestor is also explicit authorization);
/// * a schema-bound approval must be present in its active `schema_bound`
///   shape before its manifest is trusted;
/// * `automatic` retains the established capability/profile-derived local
///   acquisition semantics. The operator-invoked fixed read-only profile is
///   the approved manual snapshot capability in that mode and remains clearly
///   separated from continuous subscription approval.
///
/// The function is deliberately evaluated before network access and re-fenced
/// by the caller against inventory/collector/credential revision changes after
/// acquisition.
pub fn fixed_manual_snapshot_authorization(
    target: &TargetConfig,
    effective_selected_paths: Option<&[crate::config::SelectedSubscriptionPath]>,
) -> Result<(), String> {
    match target.acquisition {
        crate::config::AcquisitionMode::Disabled => {
            return Err(
                "target acquisition mode is disabled; no Subscribe RPC is authorized".into(),
            );
        }
        crate::config::AcquisitionMode::Automatic => {}
        crate::config::AcquisitionMode::Explicit => {
            let paths = effective_selected_paths.unwrap_or(&target.selected_paths);
            if !selected_plan_covers_fixed_path(paths)? {
                return Err(format!(
                    "explicit acquisition plan does not authorize fixed path '{XRD_SUBSCRIPTION_PATH}'"
                ));
            }
        }
    }
    if let Some(binding) = target.schema_binding.as_ref() {
        if binding.mode != "schema_bound"
            || binding.approval_revision == 0
            || binding.plan_id.trim().is_empty()
            || binding.binding_fingerprint.trim().is_empty()
        {
            return Err(
                "applicable schema-bound acquisition approval is unavailable or malformed".into(),
            );
        }
    }
    Ok(())
}

/// Execute one bounded typed-protobuf Subscribe ONCE acquisition through the
/// reusable model-driven transport seam and normalize it with the XRd adapter.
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
        inventory_revision_ns: req.inventory_revision_ns,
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
        first_response_received_at: None,
        first_response_received_at_ns: None,
        last_response_received_at: None,
        last_response_received_at_ns: None,
        gnmi_version: None,
        advertised_model_revisions: BTreeMap::new(),
        transport_completed_at: None,
        transport_completed_at_ns: None,
        completed_at: String::new(),
        completed_at_ns: 0,
        response_count: 0,
        update_count: 0,
        capture_bytes: 0,
        protobuf_message_bytes: 0,
        capture_envelope_bytes: 0,
        capture_sha256: String::new(),
        exact_artifact: false,
        qualification_disposition: "unqualified".into(),
        model_revisions: BTreeMap::new(),
        normalization: None,
        completeness: XrdCaptureCompleteness::default(),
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

    // Applied inventory acquisition authority precedes any Subscribe RPC.
    // Explicit selected-path plans are complete desired acquisition plans;
    // the manual fixed-profile snapshot must not bypass an exclusion, a
    // disablement, or a malformed/unavailable schema-bound approval.
    if let Err(detail) =
        fixed_manual_snapshot_authorization(&req.target, req.effective_selected_paths.as_deref())
    {
        finish(
            XrdCaptureOutcome::AuthorizationDenied,
            Some(detail),
            &mut result,
        );
        return result;
    }

    // Exact immutable artifact qualification is inventory-authority evidence
    // and is evaluated before any network acquisition. Manual platform or
    // version assertions never manufacture release identity. Declared vendor
    // and inventory-platform labels are admission evidence too: either may be
    // absent when inventory only carries the immutable artifact, but a present
    // non-Cisco/non-XRd label is a contradiction and fails closed.
    let declared_labels = [
        req.target.vendor.as_deref(),
        req.target.inventory_platform.as_deref(),
    ]
    .into_iter()
    .flatten()
    .map(str::trim)
    .filter(|label| !label.is_empty())
    .map(str::to_ascii_lowercase)
    .collect::<Vec<_>>();
    if declared_labels.iter().any(|label| {
        !(label.contains("xrd")
            || label.contains("iosxr")
            || label.contains("ios-xr")
            || label.contains("cisco"))
    }) {
        finish(
            XrdCaptureOutcome::UnsupportedProfile,
            Some(format!(
                "declared inventory platform/vendor labels {declared_labels:?} conflict with the exact XRd artifact boundary"
            )),
            &mut result,
        );
        return result;
    }
    match req.target.software_build.as_deref().map(str::trim) {
        Some(XRD_EXACT_ARTIFACT) => {
            result.exact_artifact = true;
            result.qualification_disposition =
                "experimental_exact_inventory_artifact_shadow".into();
        }
        Some(other) => {
            finish(
                XrdCaptureOutcome::UnsupportedProfile,
                Some(format!(
                    "inventory software artifact '{other}' is not the exact qualified XRd artifact"
                )),
                &mut result,
            );
            return result;
        }
        None => {
            finish(
                XrdCaptureOutcome::UnsupportedProfile,
                Some("exact immutable inventory software artifact is absent; manual version assertions are not release qualification".into()),
                &mut result,
            );
            return result;
        }
    }

    result.outcome = XrdCaptureOutcome::Acquiring.as_str().into();
    let transport = crate::model_driven_acquisition::subscribe_once_capture(
        &xrd_once_profile(),
        crate::model_driven_acquisition::OnceTransportRequest {
            target_address: req.target.address.clone(),
            username: req.username.clone(),
            password: req.password.clone(),
            conn_security: req.conn_security.clone(),
            cancellation: req.cancellation.clone(),
            limits: crate::model_driven_acquisition::OnceTransportLimits {
                connect_timeout: Duration::from_secs(CONNECT_TIMEOUT_SECS),
                acquire_timeout: Duration::from_secs(ACQUIRE_TIMEOUT_SECS),
                overall_deadline: Duration::from_secs(ACQUIRE_TIMEOUT_SECS),
                max_responses: MAX_RESPONSES,
                max_updates: 4096,
                max_response_bytes: MAX_STORED_BYTES,
                max_aggregate_capture_bytes: MAX_AGGREGATE_CAPTURE_BYTES,
            },
        },
    )
    .await;
    let transport_outcome = map_transport_outcome(transport.outcome);
    result.connected_at = transport.connected_at_ns.and_then(rfc3339_from_unix_ns);
    result.sync_at = transport.sync_at_ns.and_then(rfc3339_from_unix_ns);
    result.first_response_received_at_ns = transport.first_response_received_at_ns;
    result.first_response_received_at = transport
        .first_response_received_at_ns
        .and_then(rfc3339_from_unix_ns);
    result.last_response_received_at_ns = transport.last_response_received_at_ns;
    result.last_response_received_at = transport
        .last_response_received_at_ns
        .and_then(rfc3339_from_unix_ns);
    if let Some(caps) = transport.capabilities.as_ref() {
        result.gnmi_version = Some(caps.g_nmi_version.clone());
        result.advertised_model_revisions = caps
            .supported_models
            .iter()
            .take(64)
            .filter_map(|model| {
                let valid = !model.name.is_empty()
                    && model.name.chars().count() <= 128
                    && model.version.chars().count() <= 64
                    && !model.name.chars().any(char::is_control)
                    && !model.version.chars().any(char::is_control);
                valid.then(|| (model.name.clone(), model.version.clone()))
            })
            .collect();
    }
    result.transport_completed_at_ns = Some(transport.transport_completed_at_ns);
    result.transport_completed_at = rfc3339_from_unix_ns(transport.transport_completed_at_ns);
    result.response_count = transport.response_count;
    result.update_count = transport.update_count;
    result.capture_bytes = transport.capture_bytes;
    result.protobuf_message_bytes = transport.protobuf_message_bytes;
    result.capture_envelope_bytes = transport.capture_envelope_bytes;
    result.capture_sha256 = transport.capture_sha256.clone();
    result.model_revisions = transport.model_revisions.clone();
    result.completeness.transport_completion = match transport_outcome {
        XrdCaptureOutcome::CompletedWithinScope => "complete",
        XrdCaptureOutcome::Partial => "partial",
        XrdCaptureOutcome::Truncated => "truncated",
        XrdCaptureOutcome::TimedOut => "timed_out",
        XrdCaptureOutcome::Cancelled => "cancelled",
        XrdCaptureOutcome::Malformed => "malformed",
        XrdCaptureOutcome::TransportFailed => "failed",
        _ => "not_completed",
    }
    .into();
    result.completeness.scoped_synchronization = if transport.sync_at_ns.is_some() {
        "established".into()
    } else {
        "missing".into()
    };
    let capture = transport.capture_json;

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
    context.platform = Some("cisco.iosxr");
    context.release_build = req.target.software_build.as_deref();
    context.session_epoch = 0;
    context.sequence = req.inventory_revision_ns;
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
    // Dispatch through the existing receipt-bound normalizer registry rather
    // than calling the parser as an ad-hoc production shortcut. The exact
    // inventory artifact selects the approved XRd 24.4.2 profile, while the
    // dispatch remains explicitly experimental because the device capture does
    // not itself report exact release/build identity.
    let selection = builtin_registry().select_receipt(&ProfileQuery {
        platform: "cisco.iosxr".into(),
        version: "24.4.2".into(),
        release: None,
        hardware: None,
    });
    let run = match NormalizerRegistry::builtin().dispatch_xrd_openconfig_experimental(
        &selection,
        "interfaces.openconfig_gnmi",
        &obs,
    ) {
        Ok(run) => run,
        Err(e) => {
            finish(
                XrdCaptureOutcome::MissingSchemaPrerequisites,
                Some(format!(
                    "receipt-bound XRd normalizer dispatch failed closed: {e:?}"
                )),
                &mut result,
            );
            return result;
        }
    };
    let output = run.output;
    // Durable/API `typed_facts` are retained interface-entity facts. Global
    // fail-closed control facts remain represented through outcome, failure
    // detail and normalization report rather than masquerading as interface
    // evidence.
    result.typed_facts = output
        .facts
        .iter()
        .filter_map(|fact| serde_json::to_value(fact).ok())
        .filter(|fact| {
            fact.pointer("/subject/entity")
                .and_then(Value::as_str)
                .is_some_and(|entity| !entity.is_empty())
        })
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
        addresses_omitted: output.report.addresses_omitted,
        merge_conflicts: output.report.merge_conflicts,
        payload_state,
        normalizer_id: Some(run.normalizer_id.clone()),
        parser_revision: Some(run.normalizer_revision.clone()),
        mapping_revision: run.mapping_revision.clone(),
        dispatch_profile_id: Some(run.profile_id.clone()),
        dispatch_profile_fingerprint: run.profile_fingerprint.clone(),
        dispatch_qualification: Some(format!("{:?}", run.qualification)),
        qualification_limitations: run.qualification_limitations.clone(),
        report: serde_json::to_value(&output.report).unwrap_or(Value::Null),
    });

    let invalid_input = output
        .facts
        .iter()
        .any(|fact| fact.payload.state == Some(PayloadState::InvalidInput));
    let status_payload_state = output.facts.iter().find_map(|fact| fact.payload.state);
    let positively_empty = status_payload_state == Some(PayloadState::Empty);
    let no_usable_records = status_payload_state == Some(PayloadState::NoUsableRecords);
    let output_budget_exhausted = status_payload_state == Some(PayloadState::OutputBudgetExhausted)
        || output.report.output_facts_omitted > 0;
    let population_resource_truncated =
        output.report.entities_omitted > 0 || output_budget_exhausted;
    let entity_or_fact_loss =
        output.report.invalid_entities > 0 || output.report.facts_rejected > 0;
    let field_level_loss = output.report.addresses_omitted > 0 || output.report.merge_conflicts > 0;

    result.completeness.normalization_outcome = if invalid_input {
        "malformed_input"
    } else if population_resource_truncated {
        "resource_truncated"
    } else if entity_or_fact_loss || field_level_loss {
        "partial"
    } else if transport_outcome == XrdCaptureOutcome::CompletedWithinScope {
        "complete"
    } else {
        "degraded_input"
    }
    .into();
    result.completeness.population_completeness = if positively_empty {
        "positively_empty"
    } else if no_usable_records {
        "no_usable_records"
    } else if population_resource_truncated {
        "truncated"
    } else if entity_or_fact_loss {
        "partial"
    } else if transport_outcome == XrdCaptureOutcome::CompletedWithinScope {
        "complete"
    } else {
        "unknown"
    }
    .into();
    result.completeness.field_coverage = if field_level_loss || entity_or_fact_loss {
        "partial"
    } else if transport_outcome == XrdCaptureOutcome::CompletedWithinScope {
        "complete"
    } else {
        "unknown"
    }
    .into();

    let final_outcome = if transport_outcome != XrdCaptureOutcome::CompletedWithinScope {
        transport_outcome
    } else if invalid_input || no_usable_records {
        XrdCaptureOutcome::Malformed
    } else if population_resource_truncated {
        XrdCaptureOutcome::Truncated
    } else if entity_or_fact_loss || field_level_loss {
        XrdCaptureOutcome::Partial
    } else {
        XrdCaptureOutcome::CompletedWithinScope
    };
    result.completeness.latest_usable_evidence =
        if final_outcome == XrdCaptureOutcome::CompletedWithinScope {
            "usable_within_shadow_scope"
        } else {
            "not_usable"
        }
        .into();
    finish(final_outcome, transport.failure_detail, &mut result);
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XrdEvidenceWriteDisposition {
    Published,
    ReplayedSameCapture,
    /// A concurrently published newer attempt already occupies the latest
    /// record; the older completion was serialized but is not current.
    RetainedNewerCapture,
}

fn bounded_persisted_failure_detail(raw: &str) -> String {
    const MAX_DETAIL_CHARS: usize = 512;
    let mut out = String::new();
    let mut pending_space = false;
    for ch in raw.chars() {
        if out.chars().count() >= MAX_DETAIL_CHARS {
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

/// Persist one XRd capture through the existing compare/write config-item
/// transaction boundary. Observation records are mutable latest-usable state,
/// not immutable historical evidence; every attempt is represented in the
/// latest-attempt record. A repeated capture identity is replay-safe only when
/// its content digest is identical; contradictory same-identity content is
/// rejected rather than overwriting history.
pub async fn persist_capture_evidence(
    store: &crate::graph::GraphStore,
    capture: &XrdCaptureResult,
) -> Result<XrdEvidenceWriteDisposition> {
    // Failure detail is device/server-influenced diagnostic text. Bound and
    // sanitize it at the durability boundary while preserving typed outcome
    // codes as the machine-readable failure identity.
    let mut capture = capture.clone();
    capture.failure_detail = capture
        .failure_detail
        .as_deref()
        .map(bounded_persisted_failure_detail);
    let capture = &capture;
    let device_id = capture.device_id.clone();
    let namespace = "default".to_string();
    let updated_at_ns = capture.completed_at_ns;
    let ingested_at_ns = unix_ns_now();
    let ingested_at = rfc3339_from_unix_ns(ingested_at_ns);
    let attempt = StoredXrdInterfaceAttempt {
        attempt_id: latest_attempt_id(&device_id, &namespace),
        device_id: device_id.clone(),
        network_namespace: namespace.clone(),
        updated_at_ns,
        ingested_at: ingested_at.clone(),
        ingested_at_ns: Some(ingested_at_ns),
        last_replayed_at: None,
        last_replayed_at_ns: None,
        capture: capture.clone(),
    };
    let observation = StoredXrdInterfaceObservation {
        observation_id: observation_id(&device_id, &namespace),
        device_id,
        network_namespace: namespace,
        updated_at_ns,
        ingested_at: ingested_at.clone(),
        ingested_at_ns: Some(ingested_at_ns),
        last_replayed_at: None,
        last_replayed_at_ns: None,
        latest_capture: capture.clone(),
    };
    let attempt_record = attempt_item(&attempt)?;
    let usable = capture.outcome == XrdCaptureOutcome::CompletedWithinScope.as_str();
    let observation_record = if usable {
        Some(observation_item(&observation)?)
    } else {
        None
    };
    let capture_identity = capture.capture_id.clone();
    let capture_value = serde_json::to_value(capture)?;
    let replayed_at_ns = ingested_at_ns;
    let replayed_at = ingested_at.clone();
    let ids = vec![
        attempt_record.id.clone(),
        observation.observation_id.clone(),
    ];
    store
        .compare_write_config_items(ids, move |existing| {
            for record in existing.values().flatten() {
                if ![XRD_CAPTURE_ATTEMPT_CLASS, XRD_CAPTURE_OBSERVATION_CLASS]
                    .contains(&record.config_class.as_str())
                {
                    bail!("stored XRd evidence class conflict")
                }
            }

            let old_attempt = existing
                .get(&attempt_record.id)
                .and_then(|record| record.as_ref())
                .map(|record| {
                    serde_json::from_str::<StoredXrdInterfaceAttempt>(&record.content_json).map_err(
                        |_| anyhow::anyhow!("stored XRd latest-attempt evidence is undecodable"),
                    )
                })
                .transpose()?;
            let old_observation = existing
                .get(&observation.observation_id)
                .and_then(|record| record.as_ref())
                .map(|record| {
                    serde_json::from_str::<StoredXrdInterfaceObservation>(&record.content_json)
                        .map_err(|_| {
                            anyhow::anyhow!("stored XRd shadow observation evidence is undecodable")
                        })
                })
                .transpose()?;

            // Replay identity is validated against BOTH mutable latest-state
            // records. A successful capture can remain latest-usable even when
            // a newer failed capture occupies latest-attempt; replaying that
            // successful capture is therefore still identity-visible here.
            let attempt_same_identity = old_attempt
                .as_ref()
                .is_some_and(|old| old.capture.capture_id == capture_identity);
            let observation_same_identity = old_observation
                .as_ref()
                .is_some_and(|old| old.latest_capture.capture_id == capture_identity);
            if attempt_same_identity || observation_same_identity {
                if attempt_same_identity
                    && serde_json::to_value(&old_attempt.as_ref().expect("same attempt").capture)?
                        != capture_value
                {
                    bail!("contradictory content for same XRd capture identity")
                }
                if observation_same_identity
                    && serde_json::to_value(
                        &old_observation
                            .as_ref()
                            .expect("same observation")
                            .latest_capture,
                    )? != capture_value
                {
                    bail!("contradictory content for same XRd capture identity")
                }

                // Exact replay is an admission check, never a new capture and
                // never a freshness/observation-time forge. Update replay
                // metadata only on records that already carry this exact
                // identity; do not displace an unrelated newer latest-attempt.
                let mut writes = Vec::new();
                if attempt_same_identity {
                    let mut replay_attempt = old_attempt.expect("same attempt");
                    replay_attempt.last_replayed_at = replayed_at.clone();
                    replay_attempt.last_replayed_at_ns = Some(replayed_at_ns);
                    writes.push(attempt_item(&replay_attempt)?);
                }
                if observation_same_identity {
                    let mut replay_observation = old_observation.expect("same observation");
                    replay_observation.last_replayed_at = replayed_at.clone();
                    replay_observation.last_replayed_at_ns = Some(replayed_at_ns);
                    writes.push(observation_item(&replay_observation)?);
                }
                return Ok((writes, XrdEvidenceWriteDisposition::ReplayedSameCapture));
            }

            let new_order = (updated_at_ns, capture_identity.clone());
            let mut writes = Vec::new();

            // Latest-attempt ordering is strictly attempt ordering. Compare/
            // write serialization is the concurrency boundary; an older
            // completion must not overwrite a newer attempt merely because it
            // reached persistence later.
            let write_attempt = old_attempt.as_ref().is_none_or(|old| {
                (old.capture.completed_at_ns, old.capture.capture_id.clone()) < new_order
            });
            if write_attempt {
                writes.push(attempt_record.clone());
            }

            // Latest-usable ordering is related but distinct. A newer failed
            // attempt must not erase or suppress an older successful usable
            // observation; conversely a stale success must not displace a
            // newer usable observation merely because its attempt ordering is
            // being retained separately.
            if let Some(record) = observation_record.clone() {
                let write_observation = old_observation.as_ref().is_none_or(|old| {
                    (
                        old.latest_capture.completed_at_ns,
                        old.latest_capture.capture_id.clone(),
                    ) < new_order
                });
                if write_observation {
                    writes.push(record);
                }
            }

            if writes.is_empty() {
                Ok((writes, XrdEvidenceWriteDisposition::RetainedNewerCapture))
            } else {
                Ok((writes, XrdEvidenceWriteDisposition::Published))
            }
        })
        .await
}

#[cfg(test)]
mod production_path_tests {
    use super::*;
    use crate::proto::gnmi::g_nmi_server::{GNmi, GNmiServer};
    use crate::proto::gnmi::{
        CapabilityRequest, CapabilityResponse, Encoding, GetRequest, GetResponse, ModelData,
        Notification, SetRequest, SetResponse, SubscribeResponse, Update, subscribe_request,
        subscribe_response, subscription_list, typed_value,
    };
    use base64::Engine as _;
    use std::sync::{Arc, Mutex as StdMutex};
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
    use tonic::{Request, Response, Status, Streaming, transport::Server};

    static XRD_STORE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    const GENUINE: &str = include_str!(
        "../tests/fixtures/bn025/xrd-openconfig-interfaces/openconfig-interface-root-subscribe-xrd-24.4.2.json"
    );

    fn json_path(value: &Value) -> crate::proto::gnmi::Path {
        crate::proto::gnmi::Path {
            origin: value
                .get("origin")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .into(),
            elem: value
                .get("elem")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|elem| crate::proto::gnmi::PathElem {
                    name: elem
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .into(),
                    key: elem
                        .get("key")
                        .and_then(Value::as_object)
                        .map(|obj| {
                            obj.iter()
                                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.into())))
                                .collect()
                        })
                        .unwrap_or_default(),
                })
                .collect(),
            ..Default::default()
        }
    }

    fn typed_response(value: &Value) -> SubscribeResponse {
        if value.get("sync_response").and_then(Value::as_bool) == Some(true) {
            return SubscribeResponse {
                response: Some(subscribe_response::Response::SyncResponse(true)),
                extension: Vec::new(),
            };
        }
        let updates = value
            .get("update")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|u| Update {
                path: u.get("path").map(json_path),
                val: Some(crate::proto::gnmi::TypedValue {
                    value: Some(typed_value::Value::JsonIetfVal(
                        base64::engine::general_purpose::STANDARD
                            .decode(
                                u.pointer("/val/json_ietf_val")
                                    .and_then(Value::as_str)
                                    .expect("fixture json_ietf_val"),
                            )
                            .expect("fixture base64"),
                    )),
                }),
                duplicates: u.get("duplicates").and_then(Value::as_u64).unwrap_or(0) as u32,
                ..Default::default()
            })
            .collect();
        SubscribeResponse {
            response: Some(subscribe_response::Response::Update(Notification {
                timestamp: value
                    .get("timestamp")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse().ok())
                    .expect("fixture timestamp"),
                prefix: value.get("prefix").map(json_path),
                update: updates,
                ..Default::default()
            })),
            extension: Vec::new(),
        }
    }

    struct ScriptedGnmi {
        caps: CapabilityResponse,
        responses: Vec<SubscribeResponse>,
        requests: Arc<StdMutex<Vec<crate::proto::gnmi::SubscribeRequest>>>,
        capability_error: Option<Status>,
        subscribe_error: Option<Status>,
    }

    #[tonic::async_trait]
    impl GNmi for ScriptedGnmi {
        async fn capabilities(
            &self,
            _request: Request<CapabilityRequest>,
        ) -> Result<Response<CapabilityResponse>, Status> {
            if let Some(error) = &self.capability_error {
                return Err(error.clone());
            }
            Ok(Response::new(self.caps.clone()))
        }

        type SubscribeStream = ReceiverStream<Result<SubscribeResponse, Status>>;

        async fn subscribe(
            &self,
            request: Request<Streaming<crate::proto::gnmi::SubscribeRequest>>,
        ) -> Result<Response<Self::SubscribeStream>, Status> {
            if let Some(error) = &self.subscribe_error {
                return Err(error.clone());
            }
            let mut inbound = request.into_inner();
            let (tx, rx) = mpsc::channel(16);
            let requests = Arc::clone(&self.requests);
            let responses = self.responses.clone();
            tokio::spawn(async move {
                if let Ok(Some(first)) = inbound.message().await {
                    requests.lock().unwrap().push(first);
                    for response in responses {
                        if tx.send(Ok(response)).await.is_err() {
                            return;
                        }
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

    fn exact_caps() -> CapabilityResponse {
        let model = |name: &str, version: &str| ModelData {
            name: name.into(),
            organization: "controlled-test".into(),
            version: version.into(),
        };
        CapabilityResponse {
            supported_models: vec![
                model("openconfig-interfaces", "3.0.0"),
                model("openconfig-if-ip", "3.5.0"),
                model("openconfig-if-ethernet", "2.12.1"),
                model("cisco-xr-openconfig-interfaces-deviations", "2024-02-21"),
            ],
            supported_encodings: vec![Encoding::JsonIetf as i32],
            g_nmi_version: "0.10.0".into(),
            ..Default::default()
        }
    }

    async fn start_server(
        caps: CapabilityResponse,
        responses: Vec<SubscribeResponse>,
    ) -> (
        String,
        Arc<StdMutex<Vec<crate::proto::gnmi::SubscribeRequest>>>,
    ) {
        let requests = Arc::new(StdMutex::new(Vec::new()));
        let service = ScriptedGnmi {
            caps,
            responses,
            requests: Arc::clone(&requests),
            capability_error: None,
            subscribe_error: None,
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
        (address, requests)
    }

    async fn start_server_with_capability_error(
        error: Status,
    ) -> (
        String,
        Arc<StdMutex<Vec<crate::proto::gnmi::SubscribeRequest>>>,
    ) {
        let requests = Arc::new(StdMutex::new(Vec::new()));
        let service = ScriptedGnmi {
            caps: exact_caps(),
            responses: Vec::new(),
            requests: Arc::clone(&requests),
            capability_error: Some(error),
            subscribe_error: None,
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
        (address, requests)
    }

    fn target(address: &str) -> TargetConfig {
        TargetConfig {
            address: address.into(),
            enabled: true,
            software_build: Some(XRD_EXACT_ARTIFACT.into()),
            ..Default::default()
        }
    }

    fn request(target: TargetConfig) -> XrdCaptureRequest {
        XrdCaptureRequest {
            target,
            username: None,
            password: None,
            conn_security: ConnSecurity::plaintext(true),
            cancellation: None,
            collector_id: "core-test".into(),
            capture_id: "capture-test".into(),
            inventory_revision_ns: 1,
            execution_generation: Some(1),
            effective_selected_paths: None,
        }
    }

    fn selected(path: &str, origin: &str) -> crate::config::SelectedSubscriptionPath {
        crate::config::SelectedSubscriptionPath {
            path: path.into(),
            origin: origin.into(),
            provenance: "bn024-test".into(),
            mode: "on_change".into(),
            sample_interval_ns: 0,
            rationale: "test".into(),
            optional: false,
        }
    }

    #[test]
    fn fixed_manual_snapshot_follows_existing_acquisition_authority() {
        let mut target = target("198.51.100.40:57400");

        target.acquisition = crate::config::AcquisitionMode::Disabled;
        let err = fixed_manual_snapshot_authorization(&target, None).expect_err("disabled");
        assert!(err.contains("disabled"), "{err}");

        target.acquisition = crate::config::AcquisitionMode::Automatic;
        fixed_manual_snapshot_authorization(&target, None)
            .expect("automatic local manual snapshot capability");

        target.acquisition = crate::config::AcquisitionMode::Explicit;
        target.selected_paths = vec![selected(
            "/interfaces/interface[name=*]",
            "openconfig-interfaces",
        )];
        fixed_manual_snapshot_authorization(&target, None).expect("explicit exact approved path");

        target.selected_paths = vec![selected("/interfaces", "openconfig-interfaces")];
        fixed_manual_snapshot_authorization(&target, None)
            .expect("explicit approved ancestor covers fixed scope");

        target.selected_paths = vec![selected("/system", "openconfig-system")];
        let err = fixed_manual_snapshot_authorization(&target, None).expect_err("excluded path");
        assert!(err.contains("does not authorize"), "{err}");
    }

    #[test]
    fn fixed_manual_snapshot_requires_active_schema_bound_approval_when_present() {
        let mut target = target("198.51.100.41:57400");
        target.acquisition = crate::config::AcquisitionMode::Explicit;
        target.selected_paths = vec![selected(
            "/interfaces/interface[name=*]",
            "openconfig-interfaces",
        )];
        target.schema_binding = Some(crate::config::SchemaBindingConfig {
            mode: "revoked".into(),
            schema_id: "schema".into(),
            snapshot_id: 1,
            evidence_fingerprint: "evidence".into(),
            plan_id: "plan".into(),
            binding_fingerprint: "binding".into(),
            approval_revision: 1,
            approved_by: "test".into(),
            approved_at_ns: 1,
            ..Default::default()
        });
        let err = fixed_manual_snapshot_authorization(&target, None).expect_err("revoked binding");
        assert!(err.contains("schema-bound"), "{err}");

        target.schema_binding.as_mut().expect("binding").mode = "schema_bound".into();
        fixed_manual_snapshot_authorization(&target, None)
            .expect("active schema-bound approval shape");
    }

    #[tokio::test]
    async fn production_once_path_replays_genuine_xrd_capture_and_publishes_typed_facts() {
        let envelope: Value = serde_json::from_str(GENUINE).unwrap();
        let scripted = envelope["responses"]
            .as_array()
            .unwrap()
            .iter()
            .map(typed_response)
            .collect::<Vec<_>>();
        let (address, requests) = start_server(exact_caps(), scripted).await;
        let result = acquire_once(request(target(&address))).await;
        assert_eq!(result.outcome, "completed_within_scope", "{result:?}");
        assert_eq!(result.response_count, 9);
        assert_eq!(result.typed_facts.len(), 2);
        assert!(result.exact_artifact);
        assert!(result.shadow_only);
        assert_eq!(
            result
                .model_revisions
                .get("openconfig-interfaces")
                .map(String::as_str),
            Some("3.0.0")
        );
        let mgmt = result
            .typed_facts
            .iter()
            .find(|fact| {
                fact.pointer("/subject/entity").and_then(Value::as_str)
                    == Some("MgmtEth0/RP0/CPU0/0")
            })
            .expect("management typed fact");
        assert_eq!(
            mgmt.pointer("/payload/fields/mtu/value")
                .and_then(Value::as_u64),
            Some(1514)
        );

        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let Some(subscribe_request::Request::Subscribe(list)) = requests[0].request.as_ref() else {
            panic!("expected subscribe list")
        };
        assert_eq!(list.mode, subscription_list::Mode::Once as i32);
        assert_eq!(list.encoding, Encoding::JsonIetf as i32);
        assert!(!list.allow_aggregation);
        assert_eq!(list.subscription.len(), 1);
        let path = list.subscription[0].path.as_ref().unwrap();
        assert_eq!(path.origin, "openconfig-interfaces");
        assert_eq!(path.elem.len(), 2);
        assert_eq!(path.elem[1].key.get("name").map(String::as_str), Some("*"));
        assert!(
            list.use_models
                .iter()
                .any(|m| m.name == "openconfig-interfaces" && m.version == "3.0.0")
        );
    }

    #[tokio::test]
    async fn production_once_missing_required_model_is_fail_closed() {
        let mut caps = exact_caps();
        caps.supported_models
            .retain(|m| m.name != "openconfig-if-ethernet");
        let (address, requests) = start_server(caps, Vec::new()).await;
        let result = acquire_once(request(target(&address))).await;
        assert_eq!(result.outcome, "missing_schema_prerequisites");
        assert!(
            result
                .typed_facts
                .iter()
                .all(|fact| fact.pointer("/subject/entity").is_none_or(Value::is_null))
        );
        assert!(requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn production_once_permission_denied_is_authorization_failure_not_schema_success() {
        let (address, requests) =
            start_server_with_capability_error(Status::permission_denied("bad credentials")).await;
        let result = acquire_once(request(target(&address))).await;
        assert_eq!(result.outcome, "authorization_denied");
        assert!(result.typed_facts.is_empty());
        assert!(requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn production_once_transport_close_before_sync_is_partial_not_empty_success() {
        let envelope: Value = serde_json::from_str(GENUINE).unwrap();
        let scripted = envelope["responses"]
            .as_array()
            .unwrap()
            .iter()
            .take(8)
            .map(typed_response)
            .collect::<Vec<_>>();
        let (address, _) = start_server(exact_caps(), scripted).await;
        let result = acquire_once(request(target(&address))).await;
        assert_eq!(result.outcome, "partial");
        assert_eq!(result.response_count, 8);
        assert_ne!(
            result
                .normalization
                .as_ref()
                .and_then(|n| n.payload_state.as_deref()),
            Some("complete")
        );
    }

    #[tokio::test]
    async fn exact_artifact_inventory_boundary_rejects_unqualified_release_before_network() {
        let (address, requests) = start_server(exact_caps(), Vec::new()).await;
        let mut target = target(&address);
        target.software_build = Some("ios-xr/xrd-control-plane:24.4.1".into());
        let result = acquire_once(request(target)).await;
        assert_eq!(result.outcome, "unsupported_profile");
        assert!(requests.lock().unwrap().is_empty());
    }
    #[tokio::test]
    async fn disabled_acquisition_authority_rejects_before_network() {
        let (address, requests) = start_server(exact_caps(), Vec::new()).await;
        let mut target = target(&address);
        target.acquisition = crate::config::AcquisitionMode::Disabled;
        let result = acquire_once(request(target)).await;
        assert_eq!(result.outcome, "authorization_denied");
        assert!(
            result
                .failure_detail
                .as_deref()
                .unwrap_or_default()
                .contains("acquisition mode is disabled")
        );
        assert!(requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn contradictory_declared_platform_is_rejected_before_network() {
        let (address, requests) = start_server(exact_caps(), Vec::new()).await;
        let mut target = target(&address);
        target.vendor = Some("frr".into());
        target.inventory_platform = Some("frr".into());
        let result = acquire_once(request(target)).await;
        assert_eq!(result.outcome, "unsupported_profile");
        assert!(
            result
                .failure_detail
                .as_deref()
                .unwrap_or_default()
                .contains("conflict")
        );
        assert!(requests.lock().unwrap().is_empty());
    }

    fn stored_capture(id: &str, outcome: &str, device: &str) -> XrdCaptureResult {
        XrdCaptureResult {
            capture_id: id.into(),
            device_id: device.into(),
            device_address: "127.0.0.1:1".into(),
            collector_id: "core-test".into(),
            inventory_revision_ns: 1,
            execution_generation: Some(1),
            profile: XRD_INTERFACE_PROFILE.into(),
            acquisition_contract: XRD_OC_ACQUISITION_CONTRACT.into(),
            subscription_path: XRD_SUBSCRIPTION_PATH.into(),
            outcome: outcome.into(),
            failure_detail: None,
            started_at: "2026-01-01T00:00:00Z".into(),
            started_at_ns: 1,
            connected_at: None,
            sync_at: None,
            first_response_received_at: None,
            first_response_received_at_ns: None,
            last_response_received_at: None,
            last_response_received_at_ns: None,
            gnmi_version: None,
            advertised_model_revisions: BTreeMap::new(),
            transport_completed_at: None,
            transport_completed_at_ns: None,
            completed_at: "2026-01-01T00:00:01Z".into(),
            completed_at_ns: 2,
            response_count: 1,
            update_count: 1,
            capture_bytes: 10,
            protobuf_message_bytes: 0,
            capture_envelope_bytes: 0,
            capture_sha256: format!("digest-{id}-{outcome}"),
            exact_artifact: true,
            qualification_disposition: "experimental_exact_inventory_artifact_shadow".into(),
            model_revisions: BTreeMap::new(),
            normalization: None,
            completeness: XrdCaptureCompleteness::default(),
            typed_facts: Vec::new(),
            shadow_only: true,
        }
    }

    #[tokio::test]
    async fn durable_shadow_persistence_reopen_replay_contradiction_and_partial_fence() {
        let _store_test_guard = XRD_STORE_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("graph.db");
        let path_string = path.to_string_lossy().to_string();
        let store = crate::graph::GraphStore::open(&path_string, 128 * 1024 * 1024).unwrap();
        let complete = stored_capture("cap-a", "completed_within_scope", "device-a");
        assert_eq!(
            persist_capture_evidence(&store, &complete).await.unwrap(),
            XrdEvidenceWriteDisposition::Published
        );
        assert_eq!(
            persist_capture_evidence(&store, &complete).await.unwrap(),
            XrdEvidenceWriteDisposition::ReplayedSameCapture
        );
        let replay_record = store
            .get_config_item(&latest_attempt_id("device-a", "default"))
            .await
            .unwrap()
            .expect("replay attempt retained");
        let replayed: StoredXrdInterfaceAttempt =
            serde_json::from_str(&replay_record.content_json).unwrap();
        assert!(replayed.ingested_at_ns.is_some());
        assert!(replayed.last_replayed_at_ns.is_some());
        assert_ne!(
            replayed.ingested_at_ns,
            Some(replayed.capture.completed_at_ns),
            "local ingestion is distinct from capture completion"
        );
        let mut contradictory = complete.clone();
        contradictory.capture_sha256 = "different-same-capture".into();
        assert!(
            persist_capture_evidence(&store, &contradictory)
                .await
                .is_err()
        );

        let partial = stored_capture("cap-partial", "partial", "device-a");
        persist_capture_evidence(&store, &partial).await.unwrap();
        let observation_record = store
            .get_config_item(&observation_id("device-a", "default"))
            .await
            .unwrap()
            .expect("observation retained");
        let observation: StoredXrdInterfaceObservation =
            serde_json::from_str(&observation_record.content_json).unwrap();
        assert_eq!(observation.latest_capture.capture_id, "cap-a");
        let attempt_record = store
            .get_config_item(&latest_attempt_id("device-a", "default"))
            .await
            .unwrap()
            .expect("attempt retained");
        let attempt: StoredXrdInterfaceAttempt =
            serde_json::from_str(&attempt_record.content_json).unwrap();
        assert_eq!(attempt.capture.capture_id, "cap-partial");
        drop(store);

        let reopened = crate::graph::GraphStore::open(&path_string, 128 * 1024 * 1024).unwrap();
        let reread = reopened
            .get_config_item(&observation_id("device-a", "default"))
            .await
            .unwrap()
            .expect("observation survives reopen");
        let reread: StoredXrdInterfaceObservation =
            serde_json::from_str(&reread.content_json).unwrap();
        assert_eq!(reread.latest_capture.capture_id, "cap-a");
        assert!(reread.latest_capture.shadow_only);
        assert!(reread.ingested_at_ns.is_some());
        assert!(reread.last_replayed_at_ns.is_some());
    }

    #[tokio::test]
    async fn durable_shadow_identity_is_isolated_across_devices_and_scopes() {
        let _store_test_guard = XRD_STORE_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("graph.db").to_string_lossy().to_string();
        let store = crate::graph::GraphStore::open(&path, 128 * 1024 * 1024).unwrap();
        let a = stored_capture("cap-a", "completed_within_scope", "device-a");
        let b = stored_capture("cap-b", "completed_within_scope", "device-b");
        persist_capture_evidence(&store, &a).await.unwrap();
        persist_capture_evidence(&store, &b).await.unwrap();
        assert_ne!(
            observation_id("device-a", "default"),
            observation_id("device-b", "default")
        );
        assert_ne!(
            observation_id("device-a", "default"),
            observation_id("device-a", "other")
        );
        assert!(
            store
                .get_config_item(&observation_id("device-a", "default"))
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_config_item(&observation_id("device-b", "default"))
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn durable_shadow_concurrent_publication_keeps_deterministically_newest_attempt() {
        let _store_test_guard = XRD_STORE_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("graph.db").to_string_lossy().to_string();
        let store =
            std::sync::Arc::new(crate::graph::GraphStore::open(&path, 128 * 1024 * 1024).unwrap());
        let mut older = stored_capture("cap-older", "completed_within_scope", "device-a");
        older.completed_at_ns = 10;
        let mut newer = stored_capture("cap-newer", "completed_within_scope", "device-a");
        newer.completed_at_ns = 20;
        let first_store = std::sync::Arc::clone(&store);
        let second_store = std::sync::Arc::clone(&store);
        let first =
            tokio::spawn(async move { persist_capture_evidence(&first_store, &older).await });
        let second =
            tokio::spawn(async move { persist_capture_evidence(&second_store, &newer).await });
        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();
        let attempt_record = store
            .get_config_item(&latest_attempt_id("device-a", "default"))
            .await
            .unwrap()
            .expect("latest attempt");
        let attempt: StoredXrdInterfaceAttempt =
            serde_json::from_str(&attempt_record.content_json).unwrap();
        assert_eq!(attempt.capture.capture_id, "cap-newer");
        let observation_record = store
            .get_config_item(&observation_id("device-a", "default"))
            .await
            .unwrap()
            .expect("latest observation");
        let observation: StoredXrdInterfaceObservation =
            serde_json::from_str(&observation_record.content_json).unwrap();
        assert_eq!(observation.latest_capture.capture_id, "cap-newer");
    }

    #[tokio::test]
    async fn durable_shadow_retained_evidence_byte_ceiling_fails_closed() {
        let _store_test_guard = XRD_STORE_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("graph.db").to_string_lossy().to_string();
        let store = crate::graph::GraphStore::open(&path, 128 * 1024 * 1024).unwrap();
        let mut capture = stored_capture("cap-oversize", "completed_within_scope", "device-a");
        capture.typed_facts.push(serde_json::json!({
            "fact_id": "oversize",
            "subject": {"entity": "MgmtEth0/RP0/CPU0/0", "network_namespace": "default"},
            "payload": {"padding": "x".repeat(MAX_STORED_BYTES)}
        }));
        let error = persist_capture_evidence(&store, &capture)
            .await
            .expect_err("oversized evidence must fail before publication");
        assert!(error.to_string().contains("bounded stored byte limit"));
        assert!(
            store
                .get_config_item(&observation_id("device-a", "default"))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn production_once_cancellation_is_fail_closed_before_network() {
        let (_tx, rx) = tokio::sync::watch::channel(true);
        let mut req = request(target("127.0.0.1:1"));
        req.cancellation = Some(rx);
        let result = acquire_once(req).await;
        assert_eq!(result.outcome, "cancelled");
        assert!(
            result
                .typed_facts
                .iter()
                .all(|fact| fact.pointer("/subject/entity").is_none_or(Value::is_null))
        );
    }
    #[tokio::test]
    async fn production_once_malformed_json_ietf_payload_is_malformed_not_success() {
        let envelope: Value = serde_json::from_str(GENUINE).unwrap();
        let mut scripted = envelope["responses"]
            .as_array()
            .unwrap()
            .iter()
            .map(typed_response)
            .collect::<Vec<_>>();
        if let Some(subscribe_response::Response::Update(notification)) =
            scripted[0].response.as_mut()
            && let Some(typed) = notification.update[0].val.as_mut()
        {
            typed.value = Some(typed_value::Value::JsonIetfVal(b"{".to_vec()));
        }
        let (address, _) = start_server(exact_caps(), scripted).await;
        let result = acquire_once(request(target(&address))).await;
        assert_eq!(result.outcome, "malformed", "{result:?}");
        assert_eq!(
            result
                .normalization
                .as_ref()
                .and_then(|n| n.payload_state.as_deref()),
            Some("invalidinput")
        );
    }
}
