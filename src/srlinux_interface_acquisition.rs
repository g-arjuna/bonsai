//! Bounded SR Linux native interface/network-instance acquisition and shadow
//! persistence (BN-024-06/07). The transport seam is the shared typed-protobuf
//! model-driven Subscribe-ONCE machinery; the two feature families remain
//! independently identified, timed, normalized and retained.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::TargetConfig;
use crate::gnmi_security::ConnSecurity;
use crate::normalizer_registry::NormalizerRegistry;
use crate::nos_features::{ProfileQuery, builtin_registry};

pub const SRLINUX_PROFILE: &str = "srlinux-native-interface-network-instance-once-v1";
pub const SRLINUX_EXACT_ARTIFACT: &str =
    "ghcr.io/nokia/srlinux@sha256:ad3d4a533674cf2e2e7321fef38806a6c66e3d56a3e8693c45fc2b4206078dd6";
pub const SRLINUX_INTERFACE_PATH: &str = "/srl_nokia-interfaces:interface[name=*]";
pub const SRLINUX_INTERFACE_GNMI_PATH: &str = "/interface[name=*]";
pub const SRLINUX_NETWORK_INSTANCE_PATH: &str =
    "/srl_nokia-network-instance:network-instance[name=*]";
pub const SRLINUX_NETWORK_INSTANCE_GNMI_PATH: &str = "/network-instance[name=*]";
pub const SRLINUX_OBSERVATION_CLASS: &str = "srlinux_interface_shadow_observation";
pub const SRLINUX_ATTEMPT_CLASS: &str = "srlinux_interface_latest_attempt";
pub const SRLINUX_KEY_DOMAIN: &str = "bonsai.srlinux-interfaces.v1";

const MAX_STORED_BYTES: usize = 5 * 1024 * 1024;

#[derive(Clone)]
pub struct SrlinuxCaptureRequest {
    pub target: TargetConfig,
    pub username: Option<String>,
    pub password: Option<String>,
    pub conn_security: ConnSecurity,
    pub cancellation: Option<tokio::sync::watch::Receiver<bool>>,
    pub collector_id: String,
    pub capture_id: String,
    pub inventory_revision_ns: u64,
    pub execution_generation: Option<u64>,
    pub effective_selected_paths: Option<Vec<crate::config::SelectedSubscriptionPath>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SrlinuxFamilyCapture {
    pub family: String,
    pub capture_id: String,
    pub acquisition_contract: String,
    pub subscription_path: String,
    pub outcome: String,
    pub failure_detail: Option<String>,
    pub started_at_ns: u64,
    pub completed_at_ns: u64,
    pub first_response_received_at_ns: Option<u64>,
    pub last_response_received_at_ns: Option<u64>,
    pub sync_at_ns: Option<u64>,
    pub transport_completed_at_ns: Option<u64>,
    pub response_count: usize,
    pub update_count: usize,
    pub capture_bytes: usize,
    pub protobuf_message_bytes: usize,
    pub capture_envelope_bytes: usize,
    pub capture_sha256: String,
    pub advertised_model_revisions: BTreeMap<String, String>,
    pub normalization: Option<Value>,
    pub typed_facts: Vec<Value>,
    pub completeness: BTreeMap<String, String>,
    pub usable: bool,
    /// Raw capture is not duplicated in durable state. The digest and typed
    /// evidence references are retained; the exact capture content remains
    /// available to the admission/write transaction only within this attempt.
    #[serde(default)]
    pub raw_capture_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SrlinuxCaptureResult {
    pub capture_id: String,
    pub device_id: String,
    pub device_address: String,
    pub collector_id: String,
    pub inventory_revision_ns: u64,
    pub execution_generation: Option<u64>,
    pub profile: String,
    pub exact_artifact: bool,
    pub qualification_disposition: String,
    pub outcome: String,
    pub failure_detail: Option<String>,
    pub started_at: String,
    pub started_at_ns: u64,
    pub completed_at: String,
    pub completed_at_ns: u64,
    pub interface_family: SrlinuxFamilyCapture,
    pub network_instance_family: SrlinuxFamilyCapture,
    pub shadow_only: bool,
    pub non_atomic_snapshot_disclosure: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredSrlinuxObservation {
    pub observation_id: String,
    pub device_id: String,
    pub network_namespace: String,
    pub updated_at_ns: u64,
    pub ingested_at: Option<String>,
    pub ingested_at_ns: Option<u64>,
    pub last_replayed_at: Option<String>,
    pub last_replayed_at_ns: Option<u64>,
    pub interface_family: Option<SrlinuxFamilyCapture>,
    pub network_instance_family: Option<SrlinuxFamilyCapture>,
    pub latest_batch_identity: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredSrlinuxAttempt {
    pub attempt_id: String,
    pub device_id: String,
    pub network_namespace: String,
    pub updated_at_ns: u64,
    pub ingested_at: Option<String>,
    pub ingested_at_ns: Option<u64>,
    pub last_replayed_at: Option<String>,
    pub last_replayed_at_ns: Option<u64>,
    pub capture: SrlinuxCaptureResult,
}

pub fn canonical_device_id(target: &TargetConfig) -> String {
    crate::registry::device_identity_key(target)
}

fn key(kind: &str, device_id: &str, namespace: &str) -> String {
    format!(
        "srlinux-interface-{kind}-{}",
        hex::encode(Sha256::digest(
            format!("{SRLINUX_KEY_DOMAIN}\0{kind}\0{device_id}\0{namespace}").as_bytes()
        ))
    )
}

pub fn observation_id(device_id: &str, namespace: &str) -> String {
    key("shadow-observation", device_id, namespace)
}

pub fn latest_attempt_id(device_id: &str, namespace: &str) -> String {
    key("latest-attempt", device_id, namespace)
}

fn unix_ns_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

fn rfc3339_from_ns(ns: u64) -> String {
    chrono::DateTime::from_timestamp((ns / 1_000_000_000) as i64, (ns % 1_000_000_000) as u32)
        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".into())
}

fn sha256_text(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

fn fixed_profile(
    family: &'static str,
    path: &'static str,
    origin: &'static str,
    contract: &'static str,
) -> crate::model_driven_acquisition::ModelDrivenOnceProfile {
    use crate::proto::gnmi::ModelData;
    let parsed = crate::gnmi_path::parse_path(origin, path).expect("fixed SR Linux path");
    let model = |name: &str, version: &str| ModelData {
        name: name.into(),
        organization: "Nokia".into(),
        version: version.into(),
    };
    let (use_models, required_models) = if family == "interfaces" {
        (
            vec![
                model(
                    "urn:nokia.com:srlinux:chassis:interfaces:srl_nokia-interfaces",
                    "2026-03-31",
                ),
                model(
                    "urn:nokia.com:srlinux:chassis:if-ip:srl_nokia-if-ip",
                    "2026-03-31",
                ),
            ],
            vec![
                (
                    "urn:nokia.com:srlinux:chassis:interfaces:srl_nokia-interfaces",
                    "2026-03-31",
                ),
                (
                    "urn:nokia.com:srlinux:chassis:if-ip:srl_nokia-if-ip",
                    "2026-03-31",
                ),
            ],
        )
    } else {
        (
            vec![model(
                "urn:nokia.com:srlinux:net-inst:network-instance:srl_nokia-network-instance",
                "2026-03-31",
            )],
            vec![(
                "urn:nokia.com:srlinux:net-inst:network-instance:srl_nokia-network-instance",
                "2026-03-31",
            )],
        )
    };
    crate::model_driven_acquisition::ModelDrivenOnceProfile {
        profile_id: SRLINUX_PROFILE,
        acquisition_contract: contract,
        subscription_path: if family == "interfaces" {
            SRLINUX_INTERFACE_PATH
        } else {
            SRLINUX_NETWORK_INSTANCE_PATH
        },
        origin,
        path: parsed.elem,
        use_models,
        required_models,
    }
}

pub(crate) fn fixed_path_authorization_witnesses(
    selected: &[crate::config::SelectedSubscriptionPath],
) -> Result<Vec<String>, String> {
    let mut witnesses = Vec::new();
    for (origin, path) in [
        ("srl_nokia-interfaces", SRLINUX_INTERFACE_GNMI_PATH),
        (
            "srl_nokia-network-instance",
            SRLINUX_NETWORK_INSTANCE_GNMI_PATH,
        ),
    ] {
        let fixed = crate::gnmi_path::parse_path(origin, path)
            .map_err(|e| format!("fixed SR Linux acquisition path is invalid: {e}"))?;
        for selected_path in selected {
            let parsed = crate::gnmi_path::parse_path(&selected_path.origin, &selected_path.path)
                .map_err(|e| {
                format!(
                    "effective acquisition plan path '{}' is malformed: {e}",
                    selected_path.path
                )
            })?;
            if crate::gnmi_path::observation_covers(&parsed, &fixed) {
                witnesses.push(crate::gnmi_path::canonical_key(&parsed));
            }
        }
    }
    witnesses.sort();
    witnesses.dedup();
    Ok(witnesses)
}

pub fn conflicting_inventory_labels(target: &TargetConfig) -> Vec<String> {
    [
        target.vendor.as_deref(),
        target.inventory_platform.as_deref(),
    ]
    .into_iter()
    .flatten()
    .map(str::trim)
    .filter(|label| !label.is_empty())
    .filter(|label| crate::platform_registry::normalize_platform_id(label) != "nokia.srlinux")
    .map(str::to_string)
    .collect()
}

/// Evaluate existing inventory acquisition authority for the fixed manual
/// shadow snapshot. Disabled means no network access; explicit mode must
/// cover both approved fixed family paths; schema-bound approval must retain
/// its active shape. No SR Linux-specific permission system is created.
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
            let witnesses = fixed_path_authorization_witnesses(paths)?;
            if witnesses.len() < 2 {
                return Err(
                    "explicit acquisition plan does not authorize both fixed SR Linux interface and network-instance paths"
                        .into(),
                );
            }
        }
    }
    if let Some(binding) = target.schema_binding.as_ref()
        && (binding.mode != "schema_bound"
            || binding.approval_revision == 0
            || binding.plan_id.trim().is_empty()
            || binding.binding_fingerprint.trim().is_empty())
    {
        return Err(
            "applicable schema-bound acquisition approval is unavailable or malformed".into(),
        );
    }
    Ok(())
}

fn transport_limits() -> crate::model_driven_acquisition::OnceTransportLimits {
    crate::model_driven_acquisition::OnceTransportLimits {
        connect_timeout: Duration::from_secs(10),
        acquire_timeout: Duration::from_secs(20),
        overall_deadline: Duration::from_secs(24),
        max_responses: 1024,
        max_updates: 4096,
        max_response_bytes: 4 * 1024 * 1024,
        max_aggregate_capture_bytes: 8 * 1024 * 1024,
    }
}

async fn capture_family(
    req: &SrlinuxCaptureRequest,
    family: &'static str,
    capture_id: String,
) -> (
    SrlinuxFamilyCapture,
    crate::model_driven_acquisition::OnceTransportCapture,
) {
    let (origin, gnmi_path, contract) = if family == "interfaces" {
        (
            "srl_nokia-interfaces",
            SRLINUX_INTERFACE_GNMI_PATH,
            crate::srlinux_native_interfaces::SRLINUX_INTERFACE_CONTRACT,
        )
    } else {
        (
            "srl_nokia-network-instance",
            SRLINUX_NETWORK_INSTANCE_GNMI_PATH,
            crate::srlinux_native_interfaces::SRLINUX_NETWORK_INSTANCE_CONTRACT,
        )
    };
    let profile = fixed_profile(family, gnmi_path, origin, contract);
    let started = unix_ns_now();
    let transport = crate::model_driven_acquisition::subscribe_once_capture(
        &profile,
        crate::model_driven_acquisition::OnceTransportRequest {
            target_address: req.target.address.clone(),
            username: req.username.clone(),
            password: req.password.clone(),
            conn_security: req.conn_security.clone(),
            cancellation: req.cancellation.clone(),
            limits: transport_limits(),
        },
    )
    .await;
    let family_capture = SrlinuxFamilyCapture {
        family: family.into(),
        capture_id,
        acquisition_contract: contract.into(),
        subscription_path: profile.subscription_path.into(),
        outcome: transport.outcome.as_str().into(),
        failure_detail: transport.failure_detail.clone(),
        started_at_ns: started,
        completed_at_ns: transport.transport_completed_at_ns,
        first_response_received_at_ns: transport.first_response_received_at_ns,
        last_response_received_at_ns: transport.last_response_received_at_ns,
        sync_at_ns: transport.sync_at_ns,
        transport_completed_at_ns: Some(transport.transport_completed_at_ns),
        response_count: transport.response_count,
        update_count: transport.update_count,
        capture_bytes: transport.capture_bytes,
        protobuf_message_bytes: transport.protobuf_message_bytes,
        capture_envelope_bytes: transport.capture_envelope_bytes,
        capture_sha256: transport.capture_sha256.clone(),
        advertised_model_revisions: transport.model_revisions.clone(),
        normalization: None,
        typed_facts: vec![],
        completeness: BTreeMap::from([
            (
                "transport_completion".into(),
                match transport.outcome {
                    crate::model_driven_acquisition::OnceTransportOutcome::CompletedWithinScope => {
                        "complete"
                    }
                    crate::model_driven_acquisition::OnceTransportOutcome::Partial => "partial",
                    crate::model_driven_acquisition::OnceTransportOutcome::Truncated => "truncated",
                    crate::model_driven_acquisition::OnceTransportOutcome::TimedOut => "timed_out",
                    crate::model_driven_acquisition::OnceTransportOutcome::Cancelled => "cancelled",
                    crate::model_driven_acquisition::OnceTransportOutcome::Malformed => "malformed",
                    crate::model_driven_acquisition::OnceTransportOutcome::TransportFailed => {
                        "failed"
                    }
                    _ => "not_completed",
                }
                .into(),
            ),
            (
                "scoped_synchronization".into(),
                if transport.sync_at_ns.is_some() {
                    "established"
                } else {
                    "missing"
                }
                .into(),
            ),
            ("normalization_outcome".into(), "not_attempted".into()),
            ("population_completeness".into(), "unknown".into()),
            ("field_coverage".into(), "unknown".into()),
            ("durable_publication".into(), "not_attempted".into()),
            ("latest_usable_evidence".into(), "not_usable".into()),
        ]),
        usable: false,
        raw_capture_sha256: transport.capture_sha256.clone(),
    };
    (family_capture, transport)
}

fn family_from_normalization(
    mut family: SrlinuxFamilyCapture,
    capture_json: &str,
    outcome: crate::interface_normalizer::CaptureOutcome,
    captured_at: &str,
    facts: &[Value],
    report: Value,
) -> SrlinuxFamilyCapture {
    let _ = outcome;
    let _ = captured_at;
    if family.outcome
        != crate::model_driven_acquisition::OnceTransportOutcome::CompletedWithinScope.as_str()
    {
        return family;
    }

    let decoded_entities =
        match crate::srlinux_native_interfaces::validate_family_capture_for_family(
            capture_json,
            &family.family,
        ) {
            Ok(count) => count,
            Err(e) => {
                family.outcome = "malformed_source_records".into();
                family.failure_detail = Some(format!(
                    "{} family source decoding failed closed: {e}",
                    family.family
                ));
                family.usable = false;
                family.normalization = Some(report);
                family
                    .completeness
                    .insert("normalization_outcome".into(), "invalid_input".into());
                family
                    .completeness
                    .insert("population_completeness".into(), "unavailable".into());
                family.completeness.insert(
                    "latest_usable_evidence".into(),
                    "not_usable_failed_attempt".into(),
                );
                return family;
            }
        };

    family.typed_facts = facts.to_vec();
    family.normalization = Some(report.clone());
    let invalid_entities = report
        .get("invalid_entities")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let entities_omitted = report
        .get("entities_omitted")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output_facts_omitted = report
        .get("output_facts_omitted")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    family
        .completeness
        .insert("normalization_outcome".into(), "complete".into());
    family
        .completeness
        .insert("field_coverage".into(), "explicitly_reported".into());

    if decoded_entities == 0 && facts.is_empty() {
        family
            .completeness
            .insert("population_completeness".into(), "positive_empty".into());
        family.completeness.insert(
            "latest_usable_evidence".into(),
            "usable_positive_empty_shadow_scope".into(),
        );
        family.usable = true;
    } else if decoded_entities > 0 && facts.is_empty() {
        family.outcome = "no_usable_records".into();
        family.failure_detail = Some(format!(
            "{} family decoded {decoded_entities} entities but produced no usable typed facts",
            family.family
        ));
        family
            .completeness
            .insert("population_completeness".into(), "unavailable".into());
        family.completeness.insert(
            "latest_usable_evidence".into(),
            "not_usable_failed_attempt".into(),
        );
        family.usable = false;
    } else if invalid_entities > 0 || entities_omitted > 0 || output_facts_omitted > 0 {
        family.outcome = "partial".into();
        family.failure_detail = Some(format!(
            "{} family normalization was partial: invalid_entities={invalid_entities}, entities_omitted={entities_omitted}, output_facts_omitted={output_facts_omitted}",
            family.family
        ));
        family
            .completeness
            .insert("population_completeness".into(), "partial_capture".into());
        family.completeness.insert(
            "latest_usable_evidence".into(),
            "not_usable_partial_attempt".into(),
        );
        family.usable = false;
    } else {
        family.completeness.insert(
            "population_completeness".into(),
            "complete_within_scope".into(),
        );
        family.completeness.insert(
            "latest_usable_evidence".into(),
            "usable_within_shadow_scope".into(),
        );
        family.usable = true;
    }
    family
}

fn scoped_family_report(
    report: &Value,
    metrics: crate::srlinux_native_interfaces::SrlinuxFamilyNormalizationMetrics,
) -> Value {
    let mut scoped = report.clone();
    if let Some(obj) = scoped.as_object_mut() {
        obj.insert(
            "invalid_entities".into(),
            Value::from(metrics.invalid_entities),
        );
        obj.insert(
            "entities_omitted".into(),
            Value::from(metrics.entities_omitted),
        );
        obj.insert(
            "output_facts_omitted".into(),
            Value::from(metrics.output_facts_omitted),
        );
        obj.insert(
            "family_records_decoded".into(),
            Value::from(metrics.records_decoded),
        );
        obj.insert(
            "family_facts_emitted".into(),
            Value::from(metrics.facts_emitted),
        );
    }
    scoped
}

fn preflight_family(
    family: &str,
    capture_id: String,
    outcome: &str,
    detail: &str,
    now_ns: u64,
) -> SrlinuxFamilyCapture {
    let (contract, path) = if family == "interfaces" {
        (
            crate::srlinux_native_interfaces::SRLINUX_INTERFACE_CONTRACT,
            SRLINUX_INTERFACE_PATH,
        )
    } else {
        (
            crate::srlinux_native_interfaces::SRLINUX_NETWORK_INSTANCE_CONTRACT,
            SRLINUX_NETWORK_INSTANCE_PATH,
        )
    };
    SrlinuxFamilyCapture {
        family: family.into(),
        capture_id,
        acquisition_contract: contract.into(),
        subscription_path: path.into(),
        outcome: outcome.into(),
        failure_detail: Some(detail.into()),
        started_at_ns: now_ns,
        completed_at_ns: now_ns,
        first_response_received_at_ns: None,
        last_response_received_at_ns: None,
        sync_at_ns: None,
        transport_completed_at_ns: None,
        response_count: 0,
        update_count: 0,
        capture_bytes: 0,
        protobuf_message_bytes: 0,
        capture_envelope_bytes: 0,
        capture_sha256: sha256_text(""),
        advertised_model_revisions: BTreeMap::new(),
        normalization: None,
        typed_facts: vec![],
        completeness: BTreeMap::from([
            ("transport_completion".into(), "not_attempted".into()),
            ("scoped_synchronization".into(), "not_applicable".into()),
            ("normalization_outcome".into(), "not_attempted".into()),
            ("population_completeness".into(), "unavailable".into()),
            ("field_coverage".into(), "unknown".into()),
            ("durable_publication".into(), "not_attempted".into()),
            (
                "latest_usable_evidence".into(),
                "not_usable_failed_attempt".into(),
            ),
        ]),
        usable: false,
        raw_capture_sha256: sha256_text(""),
    }
}

fn preflight_failure_result(
    req: SrlinuxCaptureRequest,
    outcome: &str,
    detail: String,
    exact: bool,
    started: String,
    started_ns: u64,
) -> SrlinuxCaptureResult {
    let completed_ns = unix_ns_now();
    let device_id = canonical_device_id(&req.target);
    let interface = preflight_family(
        "interfaces",
        format!("{}-interfaces", req.capture_id),
        outcome,
        &detail,
        started_ns,
    );
    let network_instance = preflight_family(
        "network-instances",
        format!("{}-network-instances", req.capture_id),
        outcome,
        &detail,
        started_ns,
    );
    SrlinuxCaptureResult {
        capture_id: req.capture_id,
        device_id,
        device_address: req.target.address,
        collector_id: req.collector_id,
        inventory_revision_ns: req.inventory_revision_ns,
        execution_generation: req.execution_generation,
        profile: SRLINUX_PROFILE.into(),
        exact_artifact: exact,
        qualification_disposition: if exact {
            "experimental_exact_profile_shadow_only".into()
        } else {
            "unsupported_exact_artifact".into()
        },
        outcome: outcome.into(),
        failure_detail: Some(detail),
        started_at: started,
        started_at_ns: started_ns,
        completed_at: rfc3339_from_ns(completed_ns),
        completed_at_ns: completed_ns,
        interface_family: interface,
        network_instance_family: network_instance,
        shadow_only: true,
        non_atomic_snapshot_disclosure:
            "independently acquired family evidence; no atomic device snapshot or continuous validity interval is claimed"
                .into(),
    }
}

/// Execute the two scoped read-only acquisitions sequentially through the
/// shared transport seam, then normalize them as independent evidence
/// families. Network access is caller-authorized; this function does not
/// mutate persistence.
pub async fn acquire_once(req: SrlinuxCaptureRequest) -> SrlinuxCaptureResult {
    let started_ns = unix_ns_now();
    let started = rfc3339_from_ns(started_ns);
    let device_id = canonical_device_id(&req.target);
    let exact = req.target.software_build.as_deref() == Some(SRLINUX_EXACT_ARTIFACT);
    let conflicting_labels = conflicting_inventory_labels(&req.target);
    if !conflicting_labels.is_empty() {
        return preflight_failure_result(
            req,
            "unsupported_profile",
            format!(
                "declared inventory platform/vendor labels {conflicting_labels:?} conflict with the exact Nokia SR Linux artifact boundary"
            ),
            exact,
            started,
            started_ns,
        );
    }
    if !exact {
        return preflight_failure_result(
            req,
            "unsupported_profile",
            format!(
                "inventory software artifact does not exactly match qualified SR Linux artifact {SRLINUX_EXACT_ARTIFACT}"
            ),
            exact,
            started,
            started_ns,
        );
    }
    if let Err(detail) =
        fixed_manual_snapshot_authorization(&req.target, req.effective_selected_paths.as_deref())
    {
        return preflight_failure_result(
            req,
            "authorization_denied",
            detail,
            exact,
            started,
            started_ns,
        );
    }
    let interface_capture_id = format!("{}-interfaces", req.capture_id);
    let ni_capture_id = format!("{}-network-instances", req.capture_id);
    let (mut interface, interface_transport) =
        capture_family(&req, "interfaces", interface_capture_id).await;
    let (mut network_instance, ni_transport) =
        capture_family(&req, "network-instances", ni_capture_id).await;

    let observed_at = rfc3339_from_ns(unix_ns_now());
    let mut context = crate::interface_normalizer::ObservationContext::minimal(
        &device_id,
        &req.collector_id,
        &req.capture_id,
        &observed_at,
    );
    context.network_namespace = Some("default");
    context.platform = Some("nokia.srlinux");
    context.release_build = req.target.software_build.as_deref();
    context.sequence = req.inventory_revision_ns;
    let observation = crate::srlinux_native_interfaces::SrlinuxNativeObservation {
        interface_capture: crate::interface_normalizer::CommandCapture {
            output: &interface_transport.capture_json,
            outcome: if interface.outcome
                == crate::model_driven_acquisition::OnceTransportOutcome::CompletedWithinScope
                    .as_str()
            {
                crate::interface_normalizer::CaptureOutcome::Complete
            } else {
                crate::interface_normalizer::CaptureOutcome::Failed
            },
            captured_at: Some(started.as_str()),
        },
        network_instance_capture: crate::interface_normalizer::CommandCapture {
            output: &ni_transport.capture_json,
            outcome: if network_instance.outcome
                == crate::model_driven_acquisition::OnceTransportOutcome::CompletedWithinScope
                    .as_str()
            {
                crate::interface_normalizer::CaptureOutcome::Complete
            } else {
                crate::interface_normalizer::CaptureOutcome::Failed
            },
            captured_at: Some(started.as_str()),
        },
        context,
    };
    // Dispatch through the receipt-bound normalizer registry. Exact inventory
    // artifact admission is performed by the API/acquisition fence; the
    // dispatch remains explicitly experimental because exact device-reported
    // release identity is not yet independently acquired.
    let selection = builtin_registry().select_receipt(&ProfileQuery {
        platform: "nokia.srlinux".into(),
        version: "26.3.1".into(),
        release: None,
        hardware: None,
    });
    let run = match NormalizerRegistry::builtin().dispatch_srlinux_native_experimental(
        &selection,
        "interfaces.srlinux_native",
        &observation,
    ) {
        Ok(run) => run,
        Err(e) => {
            let detail = format!("receipt-bound SR Linux normalizer dispatch failed closed: {e:?}");
            for family in [&mut interface, &mut network_instance] {
                if family.outcome
                    == crate::model_driven_acquisition::OnceTransportOutcome::CompletedWithinScope
                        .as_str()
                {
                    family.outcome = "missing_schema_prerequisites".into();
                    family.failure_detail = Some(detail.clone());
                    family.usable = false;
                    family
                        .completeness
                        .insert("normalization_outcome".into(), "failed_closed".into());
                    family
                        .completeness
                        .insert("population_completeness".into(), "unavailable".into());
                }
            }
            let completed_ns = unix_ns_now();
            return SrlinuxCaptureResult {
                capture_id: req.capture_id,
                device_id,
                device_address: req.target.address,
                collector_id: req.collector_id,
                inventory_revision_ns: req.inventory_revision_ns,
                execution_generation: req.execution_generation,
                profile: SRLINUX_PROFILE.into(),
                exact_artifact: exact,
                qualification_disposition: if exact {
                    "experimental_exact_profile_shadow_only".into()
                } else {
                    "unsupported_exact_artifact".into()
                },
                outcome: "missing_schema_prerequisites".into(),
                failure_detail: Some(detail),
                started_at: started,
                started_at_ns: started_ns,
                completed_at: rfc3339_from_ns(completed_ns),
                completed_at_ns: completed_ns,
                interface_family: interface,
                network_instance_family: network_instance,
                shadow_only: true,
                non_atomic_snapshot_disclosure:
                    "independently acquired family evidence; no atomic device snapshot or continuous validity interval is claimed"
                        .into(),
            };
        }
    };
    // The receipt-bound dispatch above owns qualification. Re-evaluate the same
    // bounded input once with family-local accounting; this duplicate decode is
    // deterministic and bounded, and avoids weakening the shared report schema
    // with SR Linux-specific fields.
    let mut detailed_limits = crate::interface_normalizer::NormalizerLimits::default();
    detailed_limits.max_entities = detailed_limits.max_entities.min(2048);
    detailed_limits.max_input_bytes = detailed_limits.max_input_bytes.min(12 * 1024 * 1024);
    detailed_limits.max_output_facts = detailed_limits.max_output_facts.min(8192);
    let (normalized, breakdown) =
        crate::srlinux_native_interfaces::normalize_srlinux_native_interfaces_with_breakdown(
            &observation,
            detailed_limits,
        );
    let facts: Vec<Value> = normalized
        .facts
        .iter()
        .filter_map(|f| serde_json::to_value(f).ok())
        .collect();
    let mut report = serde_json::to_value(&normalized.report).unwrap_or(Value::Null);
    if let Some(obj) = report.as_object_mut() {
        obj.insert(
            "normalizer_id".into(),
            Value::String(run.normalizer_id.clone()),
        );
        obj.insert(
            "parser_revision".into(),
            Value::String(run.normalizer_revision.clone()),
        );
        if let Some(revision) = run.mapping_revision.clone() {
            obj.insert("mapping_revision".into(), Value::String(revision));
        }
        obj.insert(
            "dispatch_profile_id".into(),
            Value::String(run.profile_id.clone()),
        );
        if let Some(fp) = run.profile_fingerprint.clone() {
            obj.insert("dispatch_profile_fingerprint".into(), Value::String(fp));
        }
        obj.insert(
            "dispatch_qualification".into(),
            Value::String(format!("{:?}", run.qualification)),
        );
        obj.insert(
            "qualification_limitations".into(),
            serde_json::to_value(&run.qualification_limitations).unwrap_or(Value::Null),
        );
    }
    let interface_facts: Vec<Value> = facts
        .iter()
        .filter(|v| v.get("fact_kind").and_then(Value::as_str) == Some("interface.state"))
        .cloned()
        .collect();
    let ni_facts: Vec<Value> = facts
        .iter()
        .filter(|v| {
            v.get("fact_kind")
                .and_then(Value::as_str)
                .is_some_and(|k| k.starts_with("network_instance."))
        })
        .cloned()
        .collect();
    interface = family_from_normalization(
        interface,
        &interface_transport.capture_json,
        crate::interface_normalizer::CaptureOutcome::Complete,
        &started,
        &interface_facts,
        scoped_family_report(&report, breakdown.interfaces),
    );
    network_instance = family_from_normalization(
        network_instance,
        &ni_transport.capture_json,
        crate::interface_normalizer::CaptureOutcome::Complete,
        &started,
        &ni_facts,
        scoped_family_report(&report, breakdown.network_instances),
    );

    let completed_ns = unix_ns_now();
    let outcome = match (interface.usable, network_instance.usable) {
        (true, true) => "completed_within_scope",
        (true, false) | (false, true) => "partial",
        _ if interface.outcome == "cancelled" || network_instance.outcome == "cancelled" => {
            "cancelled"
        }
        _ => "failed",
    };
    let detail = [&interface, &network_instance]
        .into_iter()
        .filter_map(|f| {
            f.failure_detail
                .as_ref()
                .map(|d| format!("{}: {d}", f.family))
        })
        .next();
    SrlinuxCaptureResult {
        capture_id: req.capture_id,
        device_id,
        device_address: req.target.address,
        collector_id: req.collector_id,
        inventory_revision_ns: req.inventory_revision_ns,
        execution_generation: req.execution_generation,
        profile: SRLINUX_PROFILE.into(),
        exact_artifact: exact,
        qualification_disposition: if exact {
            "experimental_exact_profile_shadow_only".into()
        } else {
            "unsupported_exact_artifact".into()
        },
        outcome: outcome.into(),
        failure_detail: detail,
        started_at: started,
        started_at_ns: started_ns,
        completed_at: rfc3339_from_ns(completed_ns),
        completed_at_ns: completed_ns,
        interface_family: interface,
        network_instance_family: network_instance,
        shadow_only: true,
        non_atomic_snapshot_disclosure:
            "independently acquired family evidence; no atomic device snapshot or continuous validity interval is claimed"
                .into(),
    }
}

fn config_item(
    id: String,
    class: &str,
    device_id: &str,
    content: String,
) -> Result<crate::graph::ConfigItemRecord> {
    if content.len() > MAX_STORED_BYTES {
        bail!("srlinux retained evidence exceeds bounded stored byte limit")
    }
    Ok(crate::graph::ConfigItemRecord {
        id,
        config_class: class.into(),
        vendor: "srlinux".into(),
        name: device_id.into(),
        version: "1".into(),
        content_json: content,
        enabled: true,
        created_by: "srlinux-native-interface-acquisition".into(),
    })
}

pub fn observation_item(
    observation: &StoredSrlinuxObservation,
) -> Result<crate::graph::ConfigItemRecord> {
    config_item(
        observation.observation_id.clone(),
        SRLINUX_OBSERVATION_CLASS,
        &observation.device_id,
        serde_json::to_string(observation)?,
    )
}

pub fn attempt_item(attempt: &StoredSrlinuxAttempt) -> Result<crate::graph::ConfigItemRecord> {
    config_item(
        attempt.attempt_id.clone(),
        SRLINUX_ATTEMPT_CLASS,
        &attempt.device_id,
        serde_json::to_string(attempt)?,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SrlinuxEvidenceWriteDisposition {
    Published,
    ReplayedSameCapture,
    RetainedNewerCapture,
}

fn complete_usable(family: &SrlinuxFamilyCapture) -> bool {
    family.usable
        && family.outcome
            == crate::model_driven_acquisition::OnceTransportOutcome::CompletedWithinScope.as_str()
}

fn family_newer(newer: &SrlinuxFamilyCapture, older: Option<&SrlinuxFamilyCapture>) -> bool {
    older.is_none_or(|old| {
        (old.completed_at_ns, old.capture_id.clone())
            < (newer.completed_at_ns, newer.capture_id.clone())
    })
}

/// Persist attempt and independently merge usable family evidence. A failed
/// family attempt never erases unrelated valid retained evidence. Complete
/// positive-empty family observations may replace older usable observations
/// because they carry explicit scoped synchronization and population
/// completeness rather than an inferred empty table.
pub async fn persist_capture_evidence(
    store: &crate::graph::GraphStore,
    capture: &SrlinuxCaptureResult,
) -> Result<SrlinuxEvidenceWriteDisposition> {
    let namespace = "default".to_string();
    let ingested_ns = unix_ns_now();
    let ingested = rfc3339_from_ns(ingested_ns);
    let attempt = StoredSrlinuxAttempt {
        attempt_id: latest_attempt_id(&capture.device_id, &namespace),
        device_id: capture.device_id.clone(),
        network_namespace: namespace.clone(),
        updated_at_ns: capture.completed_at_ns,
        ingested_at: Some(ingested.clone()),
        ingested_at_ns: Some(ingested_ns),
        last_replayed_at: None,
        last_replayed_at_ns: None,
        capture: capture.clone(),
    };
    let observation_id = observation_id(&capture.device_id, &namespace);
    let attempt_record = attempt_item(&attempt)?;
    let capture_identity = capture.capture_id.clone();
    let capture_value = serde_json::to_value(capture)?;
    let replayed_at = ingested.clone();
    let replayed_at_ns = ingested_ns;
    let ids = vec![attempt_record.id.clone(), observation_id.clone()];
    let capture_owned = capture.clone();
    store
        .compare_write_config_items(ids, move |existing| {
            for record in existing.values().flatten() {
                if ![SRLINUX_ATTEMPT_CLASS, SRLINUX_OBSERVATION_CLASS]
                    .contains(&record.config_class.as_str())
                {
                    bail!("stored SR Linux evidence class conflict")
                }
                if record.vendor != "srlinux"
                    || record.created_by != "srlinux-native-interface-acquisition"
                {
                    bail!("stored SR Linux evidence ownership conflict")
                }
            }
            let old_attempt = existing
                .get(&attempt_record.id)
                .and_then(|r| r.as_ref())
                .map(|r| serde_json::from_str::<StoredSrlinuxAttempt>(&r.content_json))
                .transpose()
                .map_err(|_| {
                    anyhow::anyhow!("stored SR Linux latest-attempt evidence is undecodable")
                })?;
            let old_observation = existing
                .get(&observation_id)
                .and_then(|r| r.as_ref())
                .map(|r| serde_json::from_str::<StoredSrlinuxObservation>(&r.content_json))
                .transpose()
                .map_err(|_| {
                    anyhow::anyhow!("stored SR Linux observation evidence is undecodable")
                })?;

            let same_attempt = old_attempt
                .as_ref()
                .is_some_and(|old| old.capture.capture_id == capture_identity);
            if same_attempt {
                if serde_json::to_value(&old_attempt.as_ref().expect("checked").capture)?
                    != capture_value
                {
                    bail!("contradictory content for same SR Linux capture identity")
                }
                let mut replay = old_attempt.expect("checked");
                replay.last_replayed_at = Some(replayed_at.clone());
                replay.last_replayed_at_ns = Some(replayed_at_ns);
                return Ok((
                    vec![attempt_item(&replay)?],
                    SrlinuxEvidenceWriteDisposition::ReplayedSameCapture,
                ));
            }

            let mut writes = Vec::new();
            if old_attempt.as_ref().is_none_or(|old| {
                (old.capture.completed_at_ns, old.capture.capture_id.clone())
                    < (capture_owned.completed_at_ns, capture_identity.clone())
            }) {
                writes.push(attempt_record.clone());
            }

            let mut merged = old_observation.clone().unwrap_or(StoredSrlinuxObservation {
                observation_id: observation_id.clone(),
                device_id: capture_owned.device_id.clone(),
                network_namespace: namespace.clone(),
                updated_at_ns: capture_owned.completed_at_ns,
                ingested_at: Some(ingested.clone()),
                ingested_at_ns: Some(ingested_ns),
                last_replayed_at: None,
                last_replayed_at_ns: None,
                interface_family: None,
                network_instance_family: None,
                latest_batch_identity: capture_identity.clone(),
            });
            let mut changed = false;
            if complete_usable(&capture_owned.interface_family)
                && family_newer(
                    &capture_owned.interface_family,
                    merged.interface_family.as_ref(),
                )
            {
                merged.interface_family = Some(capture_owned.interface_family.clone());
                changed = true;
            }
            if complete_usable(&capture_owned.network_instance_family)
                && family_newer(
                    &capture_owned.network_instance_family,
                    merged.network_instance_family.as_ref(),
                )
            {
                merged.network_instance_family =
                    Some(capture_owned.network_instance_family.clone());
                changed = true;
            }
            if changed {
                merged.updated_at_ns = capture_owned.completed_at_ns;
                merged.latest_batch_identity = capture_identity.clone();
                writes.push(observation_item(&merged)?);
            }
            if writes.is_empty() {
                Ok((
                    writes,
                    SrlinuxEvidenceWriteDisposition::RetainedNewerCapture,
                ))
            } else {
                Ok((writes, SrlinuxEvidenceWriteDisposition::Published))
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
        Notification, PathElem, SetRequest, SetResponse, SubscribeResponse, Update,
        subscribe_request, subscribe_response, subscription_list, typed_value,
    };
    use serde_json::json;
    use std::sync::{Arc, Mutex as StdMutex};
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
    use tonic::{Request, Response, Status, Streaming, transport::Server};

    static SRLINUX_STORE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn object_path(origin: &str, list: &str, name: &str) -> crate::proto::gnmi::Path {
        crate::proto::gnmi::Path {
            origin: origin.into(),
            elem: vec![PathElem {
                name: list.into(),
                key: BTreeMap::from([("name".to_string(), name.to_string())])
                    .into_iter()
                    .collect(),
            }],
            ..Default::default()
        }
    }

    fn object_response(
        origin: &str,
        list: &str,
        entries: Vec<(&str, Value)>,
        timestamp: i64,
    ) -> SubscribeResponse {
        let update = entries
            .into_iter()
            .map(|(name, payload)| Update {
                path: Some(object_path(origin, list, name)),
                val: Some(crate::proto::gnmi::TypedValue {
                    value: Some(typed_value::Value::JsonIetfVal(
                        serde_json::to_vec(&payload).expect("payload json"),
                    )),
                }),
                duplicates: 0,
                ..Default::default()
            })
            .collect();
        SubscribeResponse {
            response: Some(subscribe_response::Response::Update(Notification {
                timestamp,
                update,
                ..Default::default()
            })),
            extension: Vec::new(),
        }
    }

    fn sync_response() -> SubscribeResponse {
        SubscribeResponse {
            response: Some(subscribe_response::Response::SyncResponse(true)),
            extension: Vec::new(),
        }
    }

    fn interface_payload() -> Value {
        json!({
            "name": "ethernet-1/1",
            "admin-state": "enable",
            "oper-state": "up",
            "ifindex": 11,
            "mtu": 9216,
            "description": "uplink",
            "ethernet": {"port-speed": "25G", "mac-address": "aa:bb:cc:dd:ee:ff"},
            "subinterface": [
                {"index": 0, "type": "srl_nokia-interfaces:routed", "name": "ethernet-1/1.0", "admin-state": "enable", "oper-state": "up", "ifindex": 101, "ip-mtu": 9000,
                 "srl_nokia-if-ip:ipv4": {"address": [{"ip-prefix": "192.0.2.1/31"}]},
                 "srl_nokia-if-ip:ipv6": {"address": [{"ip-prefix": "2001:db8::1/64"}]}
                },
                {"index": 100, "type": "srl_nokia-interfaces:routed", "name": "ethernet-1/1.100", "admin-state": "disable", "oper-state": "down", "ip-mtu": 1500,
                 "srl_nokia-if-ip:ipv4": {"address": [{"ip-prefix": "198.51.100.1/24"}]}
                }
            ]
        })
    }

    fn network_instance_payload() -> Value {
        json!({
            "name": "default",
            "type": "srl_nokia-network-instance:default",
            "admin-state": "enable",
            "oper-state": "up",
            "interface": [
                {"name": "ethernet-1/1.0", "interface-ref": {"interface": "ethernet-1/1", "subinterface": 0}, "oper-state": "up"},
                {"name": "ethernet-1/1.100", "interface-ref": {"interface": "ethernet-1/1", "subinterface": 100}, "oper-state": "down"}
            ]
        })
    }

    fn interface_responses() -> Vec<SubscribeResponse> {
        vec![
            object_response(
                "srl_nokia-interfaces",
                "interface",
                vec![("ethernet-1/1", interface_payload())],
                1_700_000_000_000_000_000,
            ),
            sync_response(),
        ]
    }

    fn network_instance_responses() -> Vec<SubscribeResponse> {
        vec![
            object_response(
                "srl_nokia-network-instance",
                "network-instance",
                vec![("default", network_instance_payload())],
                1_700_000_001_000_000_000,
            ),
            sync_response(),
        ]
    }

    struct ScriptedGnmi {
        caps: CapabilityResponse,
        interface_responses: Vec<SubscribeResponse>,
        network_instance_responses: Vec<SubscribeResponse>,
        requests: Arc<StdMutex<Vec<crate::proto::gnmi::SubscribeRequest>>>,
    }

    #[tonic::async_trait]
    impl GNmi for ScriptedGnmi {
        async fn capabilities(
            &self,
            _request: Request<CapabilityRequest>,
        ) -> Result<Response<CapabilityResponse>, Status> {
            Ok(Response::new(self.caps.clone()))
        }

        type SubscribeStream = ReceiverStream<Result<SubscribeResponse, Status>>;

        async fn subscribe(
            &self,
            request: Request<Streaming<crate::proto::gnmi::SubscribeRequest>>,
        ) -> Result<Response<Self::SubscribeStream>, Status> {
            let mut inbound = request.into_inner();
            let (tx, rx) = mpsc::channel(16);
            let requests = Arc::clone(&self.requests);
            let interface_responses = self.interface_responses.clone();
            let network_instance_responses = self.network_instance_responses.clone();
            tokio::spawn(async move {
                if let Ok(Some(first)) = inbound.message().await {
                    let origin = first
                        .request
                        .as_ref()
                        .and_then(|request| match request {
                            subscribe_request::Request::Subscribe(list) => list
                                .subscription
                                .first()
                                .and_then(|sub| sub.path.as_ref().map(|path| path.origin.clone())),
                            _ => None,
                        })
                        .unwrap_or_default();
                    requests.lock().unwrap().push(first);
                    let responses = if origin == "srl_nokia-interfaces" {
                        interface_responses
                    } else {
                        network_instance_responses
                    };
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
        let model = |name: &str| ModelData {
            name: name.into(),
            organization: "Nokia".into(),
            version: "2026-03-31".into(),
        };
        CapabilityResponse {
            supported_models: vec![
                model("urn:nokia.com:srlinux:chassis:interfaces:srl_nokia-interfaces"),
                model("urn:nokia.com:srlinux:chassis:if-ip:srl_nokia-if-ip"),
                model("urn:nokia.com:srlinux:net-inst:network-instance:srl_nokia-network-instance"),
            ],
            supported_encodings: vec![Encoding::JsonIetf as i32],
            g_nmi_version: "0.10.0".into(),
            ..Default::default()
        }
    }

    async fn start_server(
        caps: CapabilityResponse,
        interface_responses: Vec<SubscribeResponse>,
        network_instance_responses: Vec<SubscribeResponse>,
    ) -> (
        String,
        Arc<StdMutex<Vec<crate::proto::gnmi::SubscribeRequest>>>,
    ) {
        let requests = Arc::new(StdMutex::new(Vec::new()));
        let service = ScriptedGnmi {
            caps,
            interface_responses,
            network_instance_responses,
            requests: Arc::clone(&requests),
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
            software_build: Some(SRLINUX_EXACT_ARTIFACT.into()),
            ..Default::default()
        }
    }

    fn request(target: TargetConfig) -> SrlinuxCaptureRequest {
        SrlinuxCaptureRequest {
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
            provenance: "bn024-srlinux-test".into(),
            mode: "on_change".into(),
            sample_interval_ns: 0,
            rationale: "test".into(),
            optional: false,
        }
    }

    #[test]
    fn fixed_manual_snapshot_requires_both_native_family_paths() {
        let mut target = target("198.51.100.40:57400");
        target.acquisition = crate::config::AcquisitionMode::Disabled;
        let err = fixed_manual_snapshot_authorization(&target, None).expect_err("disabled");
        assert!(err.contains("disabled"), "{err}");

        target.acquisition = crate::config::AcquisitionMode::Automatic;
        fixed_manual_snapshot_authorization(&target, None).expect("automatic manual snapshot");

        target.acquisition = crate::config::AcquisitionMode::Explicit;
        target.selected_paths = vec![
            selected("/interface[name=*]", "srl_nokia-interfaces"),
            selected("/network-instance[name=*]", "srl_nokia-network-instance"),
        ];
        fixed_manual_snapshot_authorization(&target, None).expect("both exact fixed paths");

        target.selected_paths.pop();
        let err = fixed_manual_snapshot_authorization(&target, None).expect_err("incomplete plan");
        assert!(err.contains("both fixed SR Linux"), "{err}");
    }

    #[tokio::test]
    async fn production_once_path_uses_two_exact_native_scopes_and_preserves_independent_facts() {
        let (address, requests) = start_server(
            exact_caps(),
            interface_responses(),
            network_instance_responses(),
        )
        .await;
        let result = acquire_once(request(target(&address))).await;
        assert_eq!(result.outcome, "completed_within_scope", "{result:?}");
        assert!(result.interface_family.usable, "{result:?}");
        assert!(result.network_instance_family.usable, "{result:?}");
        assert_eq!(result.interface_family.typed_facts.len(), 3);
        assert_eq!(result.network_instance_family.typed_facts.len(), 3);
        assert!(result.exact_artifact);
        assert!(result.shadow_only);
        assert_eq!(
            result.interface_family.capture_id,
            "capture-test-interfaces"
        );
        assert_eq!(
            result.network_instance_family.capture_id,
            "capture-test-network-instances"
        );
        assert_ne!(
            result.interface_family.capture_sha256,
            result.network_instance_family.capture_sha256
        );

        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 2, "two independent Subscribe RPCs");
        let mut origins = Vec::new();
        for request in requests.iter() {
            let Some(subscribe_request::Request::Subscribe(list)) = request.request.as_ref() else {
                panic!("expected subscribe list")
            };
            assert_eq!(list.mode, subscription_list::Mode::Once as i32);
            assert_eq!(list.encoding, Encoding::JsonIetf as i32);
            assert!(!list.allow_aggregation);
            assert_eq!(list.subscription.len(), 1);
            let path = list.subscription[0].path.as_ref().unwrap();
            origins.push(path.origin.clone());
            assert_eq!(path.elem.len(), 1);
            assert_eq!(path.elem[0].key.get("name").map(String::as_str), Some("*"));
        }
        assert_eq!(
            origins,
            vec!["srl_nokia-interfaces", "srl_nokia-network-instance"]
        );
    }

    #[tokio::test]
    async fn malformed_network_instance_family_does_not_poison_valid_interface_family() {
        let mut contradictory = network_instance_payload();
        contradictory["oper-state"] = json!("down");
        let bad_network = vec![
            object_response(
                "srl_nokia-network-instance",
                "network-instance",
                vec![
                    ("default", network_instance_payload()),
                    ("default", contradictory),
                ],
                1_700_000_001_000_000_000,
            ),
            sync_response(),
        ];
        let (address, _) = start_server(exact_caps(), interface_responses(), bad_network).await;
        let result = acquire_once(request(target(&address))).await;
        assert_eq!(result.outcome, "partial", "{result:?}");
        assert!(result.interface_family.usable, "{result:?}");
        assert_eq!(result.interface_family.typed_facts.len(), 3);
        assert!(!result.network_instance_family.usable, "{result:?}");
        assert_eq!(
            result.network_instance_family.outcome,
            "malformed_source_records"
        );
    }

    #[tokio::test]
    async fn missing_required_native_model_fails_closed_before_that_family_subscribes() {
        let mut caps = exact_caps();
        caps.supported_models
            .retain(|m| m.name != "urn:nokia.com:srlinux:chassis:if-ip:srl_nokia-if-ip");
        let (address, requests) =
            start_server(caps, interface_responses(), network_instance_responses()).await;
        let result = acquire_once(request(target(&address))).await;
        assert_eq!(result.outcome, "partial", "{result:?}");
        assert_eq!(
            result.interface_family.outcome,
            "missing_schema_prerequisites"
        );
        assert!(!result.interface_family.usable);
        assert!(result.network_instance_family.usable, "{result:?}");
        let requests = requests.lock().unwrap();
        assert_eq!(
            requests.len(),
            1,
            "only the network-instance family may subscribe"
        );
        let Some(subscribe_request::Request::Subscribe(list)) = requests[0].request.as_ref() else {
            panic!("expected subscribe list")
        };
        assert_eq!(
            list.subscription[0].path.as_ref().unwrap().origin,
            "srl_nokia-network-instance"
        );
    }

    #[tokio::test]
    async fn exact_artifact_disabled_and_conflicting_platform_all_reject_before_network() {
        let (address, requests) = start_server(exact_caps(), Vec::new(), Vec::new()).await;

        let mut wrong_artifact = target(&address);
        wrong_artifact.software_build = Some("ghcr.io/nokia/srlinux:25.7.1".into());
        let result = acquire_once(request(wrong_artifact)).await;
        assert_eq!(result.outcome, "unsupported_profile");
        assert!(requests.lock().unwrap().is_empty());

        let mut disabled = target(&address);
        disabled.acquisition = crate::config::AcquisitionMode::Disabled;
        let result = acquire_once(request(disabled)).await;
        assert_eq!(result.outcome, "authorization_denied");
        assert!(requests.lock().unwrap().is_empty());

        let mut conflicting = target(&address);
        conflicting.vendor = Some("arista.eos".into());
        let result = acquire_once(request(conflicting)).await;
        assert_eq!(result.outcome, "unsupported_profile");
        assert!(requests.lock().unwrap().is_empty());
    }

    fn stored_family(
        family: &str,
        capture_id: &str,
        completed_ns: u64,
        outcome: &str,
        usable: bool,
        facts: usize,
    ) -> SrlinuxFamilyCapture {
        let (contract, path) = if family == "interfaces" {
            (
                crate::srlinux_native_interfaces::SRLINUX_INTERFACE_CONTRACT,
                SRLINUX_INTERFACE_PATH,
            )
        } else {
            (
                crate::srlinux_native_interfaces::SRLINUX_NETWORK_INSTANCE_CONTRACT,
                SRLINUX_NETWORK_INSTANCE_PATH,
            )
        };
        SrlinuxFamilyCapture {
            family: family.into(),
            capture_id: capture_id.into(),
            acquisition_contract: contract.into(),
            subscription_path: path.into(),
            outcome: outcome.into(),
            failure_detail: None,
            started_at_ns: completed_ns.saturating_sub(1),
            completed_at_ns: completed_ns,
            first_response_received_at_ns: Some(completed_ns),
            last_response_received_at_ns: Some(completed_ns),
            sync_at_ns: Some(completed_ns),
            transport_completed_at_ns: Some(completed_ns),
            response_count: 1,
            update_count: facts,
            capture_bytes: 10,
            protobuf_message_bytes: 0,
            capture_envelope_bytes: 0,
            capture_sha256: sha256_text(&format!("{capture_id}-{family}-{outcome}")),
            advertised_model_revisions: BTreeMap::new(),
            normalization: None,
            typed_facts: (0..facts)
                .map(|i| json!({"fact_id": format!("{family}-{i}")}))
                .collect(),
            completeness: BTreeMap::from([
                ("transport_completion".into(), "complete".into()),
                ("scoped_synchronization".into(), "established".into()),
                ("normalization_outcome".into(), "complete".into()),
                (
                    "population_completeness".into(),
                    "complete_within_scope".into(),
                ),
            ]),
            usable,
            raw_capture_sha256: sha256_text(&format!("raw-{capture_id}-{family}")),
        }
    }

    fn stored_capture(
        id: &str,
        device: &str,
        completed_ns: u64,
        interface_outcome: &str,
        network_outcome: &str,
    ) -> SrlinuxCaptureResult {
        SrlinuxCaptureResult {
            capture_id: id.into(),
            device_id: device.into(),
            device_address: "127.0.0.1:1".into(),
            collector_id: "core-test".into(),
            inventory_revision_ns: 1,
            execution_generation: Some(1),
            profile: SRLINUX_PROFILE.into(),
            exact_artifact: true,
            qualification_disposition: "experimental_exact_profile_shadow_only".into(),
            outcome: if interface_outcome == "completed_within_scope"
                && network_outcome == "completed_within_scope"
            {
                "completed_within_scope".into()
            } else {
                "partial".into()
            },
            failure_detail: None,
            started_at: "2026-01-01T00:00:00Z".into(),
            started_at_ns: completed_ns.saturating_sub(2),
            completed_at: "2026-01-01T00:00:01Z".into(),
            completed_at_ns: completed_ns,
            interface_family: stored_family(
                "interfaces",
                &format!("{id}-interfaces"),
                completed_ns,
                interface_outcome,
                interface_outcome == "completed_within_scope",
                2,
            ),
            network_instance_family: stored_family(
                "network-instances",
                &format!("{id}-network-instances"),
                completed_ns,
                network_outcome,
                network_outcome == "completed_within_scope",
                1,
            ),
            shadow_only: true,
            non_atomic_snapshot_disclosure: "independent".into(),
        }
    }

    #[tokio::test]
    async fn durable_independent_family_lifecycle_reopen_replay_and_failed_family_fence() {
        let _store_test_guard = SRLINUX_STORE_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("graph.db").to_string_lossy().to_string();
        let store = crate::graph::GraphStore::open(&path, 128 * 1024 * 1024).unwrap();
        let complete = stored_capture(
            "cap-a",
            "device-a",
            20,
            "completed_within_scope",
            "completed_within_scope",
        );
        assert_eq!(
            persist_capture_evidence(&store, &complete).await.unwrap(),
            SrlinuxEvidenceWriteDisposition::Published
        );
        assert_eq!(
            persist_capture_evidence(&store, &complete).await.unwrap(),
            SrlinuxEvidenceWriteDisposition::ReplayedSameCapture
        );
        let mut contradictory = complete.clone();
        contradictory.interface_family.capture_sha256 = sha256_text("different-same-capture");
        assert!(
            persist_capture_evidence(&store, &contradictory)
                .await
                .is_err()
        );

        let partial = stored_capture(
            "cap-partial",
            "device-a",
            30,
            "completed_within_scope",
            "malformed_source_records",
        );
        persist_capture_evidence(&store, &partial).await.unwrap();
        let record = store
            .get_config_item(&observation_id("device-a", "default"))
            .await
            .unwrap()
            .expect("observation retained");
        let observation: StoredSrlinuxObservation =
            serde_json::from_str(&record.content_json).unwrap();
        assert_eq!(
            observation.interface_family.as_ref().unwrap().capture_id,
            "cap-partial-interfaces",
            "the independently valid interface family may advance"
        );
        assert_eq!(
            observation
                .network_instance_family
                .as_ref()
                .unwrap()
                .capture_id,
            "cap-a-network-instances",
            "the failed network-instance family must not erase prior valid evidence"
        );
        let attempt_record = store
            .get_config_item(&latest_attempt_id("device-a", "default"))
            .await
            .unwrap()
            .expect("latest attempt retained");
        let attempt: StoredSrlinuxAttempt =
            serde_json::from_str(&attempt_record.content_json).unwrap();
        assert_eq!(attempt.capture.capture_id, "cap-partial");
        drop(store);

        let reopened = crate::graph::GraphStore::open(&path, 128 * 1024 * 1024).unwrap();
        let reread = reopened
            .get_config_item(&observation_id("device-a", "default"))
            .await
            .unwrap()
            .expect("observation survives reopen");
        let reread: StoredSrlinuxObservation = serde_json::from_str(&reread.content_json).unwrap();
        assert_eq!(
            reread.network_instance_family.as_ref().unwrap().capture_id,
            "cap-a-network-instances"
        );
        assert!(reread.interface_family.as_ref().unwrap().usable);
    }

    #[tokio::test]
    async fn durable_positive_empty_family_can_replace_prior_populated_family() {
        let _store_test_guard = SRLINUX_STORE_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("graph.db").to_string_lossy().to_string();
        let store = crate::graph::GraphStore::open(&path, 128 * 1024 * 1024).unwrap();
        let populated = stored_capture(
            "cap-populated",
            "device-a",
            20,
            "completed_within_scope",
            "completed_within_scope",
        );
        persist_capture_evidence(&store, &populated).await.unwrap();
        let mut empty = stored_capture(
            "cap-empty",
            "device-a",
            30,
            "completed_within_scope",
            "completed_within_scope",
        );
        empty.interface_family.typed_facts.clear();
        empty.interface_family.update_count = 0;
        persist_capture_evidence(&store, &empty).await.unwrap();
        let record = store
            .get_config_item(&observation_id("device-a", "default"))
            .await
            .unwrap()
            .expect("observation retained");
        let observation: StoredSrlinuxObservation =
            serde_json::from_str(&record.content_json).unwrap();
        assert_eq!(
            observation.interface_family.as_ref().unwrap().capture_id,
            "cap-empty-interfaces"
        );
        assert!(
            observation
                .interface_family
                .as_ref()
                .unwrap()
                .typed_facts
                .is_empty()
        );
        assert_eq!(
            observation
                .network_instance_family
                .as_ref()
                .unwrap()
                .capture_id,
            "cap-empty-network-instances"
        );
    }
}
