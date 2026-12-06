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

/// Lossless nanosecond transport at the serialized API/evidence boundary.
/// Numeric legacy stored values remain accepted, but writes and API responses
/// use decimal strings so exact u64 nanosecond identity survives JavaScript.
mod ns_json {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        match serde_json::Value::deserialize(deserializer)? {
            serde_json::Value::String(s)
                if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) =>
            {
                s.parse::<u64>().map_err(D::Error::custom)
            }
            serde_json::Value::Number(n) => n
                .as_u64()
                .ok_or_else(|| D::Error::custom("nanosecond value is not unsigned")),
            _ => Err(D::Error::custom(
                "nanosecond value must be a decimal string",
            )),
        }
    }

    pub mod opt {
        use serde::{Deserialize, Deserializer, Serializer};

        pub fn serialize<S: Serializer>(
            value: &Option<u64>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match value {
                Some(v) => serializer.serialize_some(&v.to_string()),
                None => serializer.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<u64>, D::Error> {
            let value = Option::<serde_json::Value>::deserialize(deserializer)?;
            match value {
                None | Some(serde_json::Value::Null) => Ok(None),
                Some(serde_json::Value::String(s))
                    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    s.parse::<u64>().map(Some).map_err(serde::de::Error::custom)
                }
                Some(serde_json::Value::Number(n)) => n
                    .as_u64()
                    .map(Some)
                    .ok_or_else(|| serde::de::Error::custom("nanosecond value is not unsigned")),
                _ => Err(serde::de::Error::custom(
                    "nanosecond value must be a decimal string",
                )),
            }
        }
    }
}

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
// The combined response intentionally carries both the latest attempt and
// independently retained observation. A per-family typed-fact byte ceiling
// keeps the worst duplicated publication inside the bounded stored/API
// envelope instead of admitting evidence that cannot be retrieved losslessly.
const MAX_FAMILY_TYPED_FACT_BYTES: usize = 2 * 1024 * 1024;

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
    /// Canonical device/network namespace and collector provenance for this
    /// independently retained family. Positive-empty families have no typed
    /// facts from which this context could otherwise be recovered.
    pub device_id: String,
    pub network_namespace: String,
    pub collector_id: String,
    pub batch_capture_id: String,
    pub profile: String,
    #[serde(with = "ns_json")]
    pub inventory_revision_ns: u64,
    pub execution_generation: Option<u64>,
    pub exact_artifact: bool,
    pub qualification_disposition: String,
    pub normalizer_id: Option<String>,
    pub normalizer_revision: Option<String>,
    pub mapping_revision: Option<String>,
    #[serde(with = "ns_json")]
    pub started_at_ns: u64,
    #[serde(with = "ns_json")]
    pub completed_at_ns: u64,
    #[serde(with = "ns_json::opt", default)]
    pub first_response_received_at_ns: Option<u64>,
    #[serde(with = "ns_json::opt", default)]
    pub last_response_received_at_ns: Option<u64>,
    #[serde(with = "ns_json::opt", default)]
    pub sync_at_ns: Option<u64>,
    #[serde(with = "ns_json::opt", default)]
    pub transport_completed_at_ns: Option<u64>,
    /// Same-source notification event interval, when the normalized family
    /// contains source-timestamped facts. These values are deliberately not
    /// compared with the local acquisition interval: the clocks are separate.
    #[serde(with = "ns_json::opt", default)]
    pub source_event_min_ns: Option<u64>,
    #[serde(with = "ns_json::opt", default)]
    pub source_event_max_ns: Option<u64>,
    #[serde(default)]
    pub clock_qualification: crate::native_evidence::EvidenceClockQualification,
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
    #[serde(with = "ns_json")]
    pub inventory_revision_ns: u64,
    pub execution_generation: Option<u64>,
    pub profile: String,
    pub exact_artifact: bool,
    pub qualification_disposition: String,
    pub outcome: String,
    pub failure_detail: Option<String>,
    pub started_at: String,
    #[serde(with = "ns_json")]
    pub started_at_ns: u64,
    pub completed_at: String,
    #[serde(with = "ns_json")]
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
    #[serde(with = "ns_json")]
    pub updated_at_ns: u64,
    pub ingested_at: Option<String>,
    #[serde(with = "ns_json::opt", default)]
    pub ingested_at_ns: Option<u64>,
    pub last_replayed_at: Option<String>,
    #[serde(with = "ns_json::opt", default)]
    pub last_replayed_at_ns: Option<u64>,
    pub interface_family: Option<SrlinuxFamilyCapture>,
    pub network_instance_family: Option<SrlinuxFamilyCapture>,
    /// Most recent admission batch. This is ingestion lineage only and is
    /// not evidence that every retained family came from that batch; the
    /// authoritative generation remains each family's own provenance.
    pub latest_batch_identity: String,
    #[serde(default)]
    pub retained_batch_identities: Vec<String>,
    #[serde(default)]
    pub mixed_generation: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredSrlinuxAttempt {
    pub attempt_id: String,
    pub device_id: String,
    pub network_namespace: String,
    #[serde(with = "ns_json")]
    pub updated_at_ns: u64,
    pub ingested_at: Option<String>,
    #[serde(with = "ns_json::opt", default)]
    pub ingested_at_ns: Option<u64>,
    pub last_replayed_at: Option<String>,
    #[serde(with = "ns_json::opt", default)]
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

fn validate_family_identity(
    family: &SrlinuxFamilyCapture,
    expected_family: &str,
    expected_device: &str,
    expected_namespace: &str,
) -> std::result::Result<(), String> {
    let (contract, path) = if expected_family == "interfaces" {
        (
            crate::srlinux_native_interfaces::SRLINUX_INTERFACE_CONTRACT,
            SRLINUX_INTERFACE_PATH,
        )
    } else if expected_family == "network-instances" {
        (
            crate::srlinux_native_interfaces::SRLINUX_NETWORK_INSTANCE_CONTRACT,
            SRLINUX_NETWORK_INSTANCE_PATH,
        )
    } else {
        return Err("unknown retained SR Linux family slot".into());
    };
    if family.family != expected_family
        || family.acquisition_contract != contract
        || family.subscription_path != path
    {
        return Err("retained family identity/contract does not match its storage slot".into());
    }
    if family.capture_id.is_empty()
        || family.batch_capture_id.is_empty()
        || family.capture_id != format!("{}-{expected_family}", family.batch_capture_id)
    {
        return Err("retained family capture identity is malformed".into());
    }
    if family.device_id != expected_device || family.network_namespace != expected_namespace {
        return Err("retained family subject device/namespace is foreign".into());
    }
    if family.collector_id.trim().is_empty() || family.profile != SRLINUX_PROFILE {
        return Err("retained family collector/profile provenance is invalid".into());
    }
    if family.inventory_revision_ns == 0 {
        return Err("retained family lacks inventory authority revision".into());
    }
    let expected_disposition = if family.exact_artifact {
        "experimental_exact_profile_shadow_only"
    } else {
        "unsupported_exact_artifact"
    };
    if family.qualification_disposition != expected_disposition {
        return Err("retained family artifact qualification is contradictory".into());
    }
    if family.capture_sha256.len() != 64
        || !family.capture_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        || family.raw_capture_sha256 != family.capture_sha256
    {
        return Err("retained family capture digest is malformed or inconsistent".into());
    }
    if family.started_at_ns == 0
        || family.completed_at_ns < family.started_at_ns
        || family
            .first_response_received_at_ns
            .is_some_and(|v| v < family.started_at_ns || v > family.completed_at_ns)
        || family
            .last_response_received_at_ns
            .is_some_and(|v| v < family.started_at_ns || v > family.completed_at_ns)
        || family
            .sync_at_ns
            .is_some_and(|v| v < family.started_at_ns || v > family.completed_at_ns)
    {
        return Err("retained family acquisition timestamps are contradictory".into());
    }
    Ok(())
}

fn exact_family_model_revisions(family: &SrlinuxFamilyCapture) -> bool {
    let expected: BTreeMap<String, String> = if family.family == "interfaces" {
        BTreeMap::from([
            (
                "urn:nokia.com:srlinux:chassis:interfaces:srl_nokia-interfaces".into(),
                "2026-03-31".into(),
            ),
            (
                "urn:nokia.com:srlinux:chassis:if-ip:srl_nokia-if-ip".into(),
                "2026-03-31".into(),
            ),
        ])
    } else {
        BTreeMap::from([(
            "urn:nokia.com:srlinux:net-inst:network-instance:srl_nokia-network-instance".into(),
            "2026-03-31".into(),
        )])
    };
    family.advertised_model_revisions == expected
}

fn rfc3339_to_ns(value: &str) -> Option<u64> {
    let dt = chrono::DateTime::parse_from_rfc3339(value).ok()?;
    let secs = u64::try_from(dt.timestamp()).ok()?;
    Some(secs.saturating_mul(1_000_000_000) + u64::from(dt.timestamp_subsec_nanos()))
}

fn fact_source_event_interval(
    facts: &[Value],
) -> std::result::Result<(Option<u64>, Option<u64>), String> {
    let mut min = None::<u64>;
    let mut max = None::<u64>;
    for value in facts {
        let observed = value
            .get("observed_at")
            .and_then(Value::as_str)
            .ok_or_else(|| "typed fact lacks a source observation time".to_string())?;
        let ns = rfc3339_to_ns(observed)
            .ok_or_else(|| "typed fact source observation time is malformed".to_string())?;
        min = Some(min.map_or(ns, |v: u64| v.min(ns)));
        max = Some(max.map_or(ns, |v: u64| v.max(ns)));
    }
    Ok((min, max))
}

fn validate_retained_family_facts(
    family: &SrlinuxFamilyCapture,
    expected_device: &str,
    expected_namespace: &str,
) -> std::result::Result<(), String> {
    family
        .clock_qualification
        .validate()
        .map_err(|e| format!("retained family clock qualification is invalid: {e}"))?;
    if family.source_event_min_ns.is_some() != family.source_event_max_ns.is_some() {
        return Err("retained family source-event interval is half-populated".into());
    }
    if let (Some(min), Some(max)) = (family.source_event_min_ns, family.source_event_max_ns) {
        if min > max {
            return Err("retained family source-event interval is contradictory".into());
        }
        if family.clock_qualification.alignment
            != crate::native_evidence::ClockAlignment::UnknownOffset
        {
            return Err(
                "retained family source events lack explicit unknown clock-offset qualification"
                    .into(),
            );
        }
    } else if !family.typed_facts.is_empty() {
        return Err("retained typed facts lack a family source-event interval".into());
    } else if family.usable
        && family.clock_qualification.alignment
            != crate::native_evidence::ClockAlignment::NoSourceEvents
    {
        return Err(
            "positive-empty retained family lacks explicit no-source-events clock qualification"
                .into(),
        );
    }
    for value in &family.typed_facts {
        let fact: crate::typed_facts::TypedFact = serde_json::from_value(value.clone())
            .map_err(|_| "retained typed fact is not a valid typed-fact document".to_string())?;
        fact.validate()
            .map_err(|_| "retained typed fact failed canonical validation".to_string())?;
        let interface_kind = crate::interface_facts::FACT_KIND_INTERFACE_STATE;
        let state_kind = crate::network_instance_facts::FACT_KIND_NETWORK_INSTANCE_STATE;
        let attachment_kind = crate::network_instance_facts::FACT_KIND_NETWORK_INSTANCE_ATTACHMENT;
        let expected_plane = match family.family.as_str() {
            "interfaces" if fact.fact_kind == interface_kind => "operational",
            "network-instances" if fact.fact_kind == state_kind => "operational",
            "network-instances" if fact.fact_kind == attachment_kind => "configured",
            _ => return Err("retained typed fact kind does not belong to its family slot".into()),
        };
        if fact.subject.device_id != expected_device
            || fact.subject.network_namespace.as_deref() != Some(expected_namespace)
            || fact.subject.scope.is_some()
            || fact.subject.plane.as_deref() != Some(expected_plane)
        {
            return Err(
                "retained typed fact subject identity is foreign to the evidence family".into(),
            );
        }
        if fact.source.collector_id != family.collector_id
            || fact.source.capture_id != family.capture_id
            || fact.source.source_kind != "gnmi_srlinux_native"
            || fact.source.session_epoch != family.inventory_revision_ns
        {
            return Err(
                "retained typed fact collector/capture provenance does not match its family".into(),
            );
        }
        if fact.payload.produced_by != "native_srlinux"
            || fact.payload.parser_revision
                != crate::srlinux_native_interfaces::SRLINUX_PARSER_REVISION
            || fact.payload.mapping_revision.as_deref()
                != Some(crate::srlinux_native_interfaces::SRLINUX_MAPPING_REVISION)
        {
            return Err("retained typed fact parser/mapping provenance is incorrect".into());
        }
        if !fact
            .evidence
            .iter()
            .any(|ev| ev.sha256 == family.capture_sha256)
        {
            return Err(
                "retained typed fact is not corroborated by its family evidence digest".into(),
            );
        }
        let Some(observed_ns) = rfc3339_to_ns(&fact.observed_at) else {
            return Err("retained typed fact observation time is malformed".into());
        };
        // `observed_at` is device notification source time, while
        // completion/receipt fields use the local acquisition clock. They are
        // intentionally never ordered against one another. A fact may only be
        // checked inside the same source-event interval carried by its family.
        if let (Some(min), Some(max)) = (family.source_event_min_ns, family.source_event_max_ns)
            && (observed_ns < min || observed_ns > max)
        {
            return Err(
                "retained typed fact source observation time is outside its family source-event interval".into(),
            );
        }
        if fact.trust != crate::typed_facts::TrustClass::DeviceAsserted
            || fact.authority.is_some()
            || fact.lifecycle != crate::typed_facts::Lifecycle::Active
        {
            return Err(
                "retained typed fact carries unsupported authority, trust or lifecycle".into(),
            );
        }
    }
    Ok(())
}

pub fn validate_successful_family(
    family: &SrlinuxFamilyCapture,
    expected_family: &str,
    expected_device: &str,
    expected_namespace: &str,
) -> std::result::Result<(), String> {
    if !family.usable {
        return Err("retained family is not usable".into());
    }
    validate_family_identity(family, expected_family, expected_device, expected_namespace)?;
    if !exact_family_model_revisions(family) {
        return Err("retained family model revisions are not the exact qualified revisions".into());
    }
    if !family.exact_artifact || family.outcome != "completed_within_scope" {
        return Err(
            "usable retained family does not have exact-artifact completed acquisition".into(),
        );
    }
    if family.sync_at_ns.is_none() || family.transport_completed_at_ns.is_none() {
        return Err("usable retained family lacks synchronization/transport completion".into());
    }
    if family.normalizer_id.as_deref() != Some("interface_srlinux_native_normalizer")
        || family.normalizer_revision.as_deref()
            != Some(crate::srlinux_native_interfaces::SRLINUX_PARSER_REVISION)
        || family.mapping_revision.as_deref()
            != Some(crate::srlinux_native_interfaces::SRLINUX_MAPPING_REVISION)
    {
        return Err("usable retained family normalizer provenance is incorrect".into());
    }
    let report = family
        .normalization
        .as_ref()
        .ok_or_else(|| "usable retained family lacks normalization report".to_string())?;
    if report.get("normalizer_id").and_then(Value::as_str) != family.normalizer_id.as_deref()
        || report.get("parser_revision").and_then(Value::as_str)
            != family.normalizer_revision.as_deref()
        || report.get("mapping_revision").and_then(Value::as_str)
            != family.mapping_revision.as_deref()
        || report.get("decode_failed").and_then(Value::as_bool) != Some(false)
        || report.get("invalid_entities").and_then(Value::as_u64) != Some(0)
        || report.get("entities_omitted").and_then(Value::as_u64) != Some(0)
        || report.get("output_facts_omitted").and_then(Value::as_u64) != Some(0)
    {
        return Err(
            "usable retained family normalization report is incomplete or contradictory".into(),
        );
    }
    let decoded_entities = report
        .get("family_records_decoded")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            "usable retained family lacks scoped decoded-population accounting".to_string()
        })?;
    let emitted_facts = report
        .get("family_facts_emitted")
        .and_then(Value::as_u64)
        .ok_or_else(|| "usable retained family lacks scoped typed-fact accounting".to_string())?;
    if emitted_facts != family.typed_facts.len() as u64 {
        return Err(
            "usable retained family typed-fact population contradicts normalization accounting"
                .into(),
        );
    }

    let get = |key: &str| family.completeness.get(key).map(String::as_str);
    if get("transport_completion") != Some("complete")
        || get("scoped_synchronization") != Some("established")
        || get("normalization_outcome") != Some("complete")
        || get("field_coverage") != Some("explicitly_reported")
    {
        return Err("usable retained family completeness categories are contradictory".into());
    }
    match get("population_completeness") {
        Some("positive_empty") => {
            if !family.typed_facts.is_empty()
                || decoded_entities != 0
                || get("latest_usable_evidence") != Some("usable_positive_empty_shadow_scope")
            {
                return Err(
                    "positive-empty family contradicts its retained facts or decoded population"
                        .into(),
                );
            }
        }
        Some("complete_within_scope") => {
            if family.typed_facts.is_empty()
                || decoded_entities == 0
                || get("latest_usable_evidence") != Some("usable_within_shadow_scope")
            {
                return Err(
                    "populated complete family has contradictory usability/population state".into(),
                );
            }
        }
        _ => return Err("usable retained family has unsupported population completeness".into()),
    }
    validate_retained_family_facts(family, expected_device, expected_namespace)
}

pub fn validate_capture_contract(
    capture: &SrlinuxCaptureResult,
    expected_device: &str,
    expected_namespace: &str,
) -> std::result::Result<(), String> {
    if capture.capture_id.trim().is_empty()
        || capture.device_id != expected_device
        || capture.collector_id.trim().is_empty()
        || capture.profile != SRLINUX_PROFILE
        || !capture.shadow_only
        || capture.inventory_revision_ns == 0
        || capture.started_at_ns == 0
        || capture.completed_at_ns < capture.started_at_ns
    {
        return Err("capture batch identity/timing/shadow contract is invalid".into());
    }
    let expected_disposition = if capture.exact_artifact {
        "experimental_exact_profile_shadow_only"
    } else {
        "unsupported_exact_artifact"
    };
    if capture.qualification_disposition != expected_disposition {
        return Err("capture artifact qualification is contradictory".into());
    }
    for (family, slot) in [
        (&capture.interface_family, "interfaces"),
        (&capture.network_instance_family, "network-instances"),
    ] {
        validate_family_identity(family, slot, expected_device, expected_namespace)?;
        if family.batch_capture_id != capture.capture_id
            || family.collector_id != capture.collector_id
            || family.inventory_revision_ns != capture.inventory_revision_ns
            || family.execution_generation != capture.execution_generation
            || family.exact_artifact != capture.exact_artifact
            || family.qualification_disposition != capture.qualification_disposition
        {
            return Err("family provenance does not agree with its originating batch".into());
        }
        if family.usable {
            validate_successful_family(family, slot, expected_device, expected_namespace)?;
        } else {
            validate_retained_family_facts(family, expected_device, expected_namespace)?;
        }
    }
    let usable_families = usize::from(capture.interface_family.usable)
        + usize::from(capture.network_instance_family.usable);
    match capture.outcome.as_str() {
        "completed_within_scope" => {
            if !capture.exact_artifact || usable_families != 2 {
                return Err("batch completion contradicts family usability".into());
            }
        }
        "partial" => {
            if usable_families != 1 {
                return Err("partial batch outcome contradicts family usability".into());
            }
        }
        "unsupported_profile"
        | "authorization_denied"
        | "missing_schema_prerequisites"
        | "transport_failed"
        | "timed_out"
        | "cancelled"
        | "malformed"
        | "failed"
        | "admission_rejected"
        | "malformed_source_records"
        | "no_usable_records"
        | "truncated"
        | "persistence_failed" => {
            // A failed/cancelled/otherwise non-admissible batch is retained
            // as attempt evidence only. It must never introduce a newly usable
            // family that a later read could mistake for current evidence.
            // Previously retained independent family evidence remains owned by
            // the observation transaction and is outside this batch's payload.
            if usable_families != 0 {
                return Err(
                    "non-admissible batch outcome carries newly usable family evidence".into(),
                );
            }
        }
        _ => return Err("capture outcome is outside the bounded outcome vocabulary".into()),
    }
    Ok(())
}

fn retained_latest_batch_identity(observation: &StoredSrlinuxObservation) -> Option<String> {
    let families = [
        observation.interface_family.as_ref(),
        observation.network_instance_family.as_ref(),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    let newest_completed = families.iter().map(|family| family.completed_at_ns).max()?;
    // Capture ids are identities, not ordering authority. Completion time is
    // the ordering evidence; the deterministic string ordering here only
    // breaks the practically impossible exact-tie case and is never used to
    // advance a family.
    families
        .iter()
        .filter(|family| family.completed_at_ns == newest_completed)
        .map(|family| family.batch_capture_id.clone())
        .max()
}

pub fn validate_observation_record(
    observation: &StoredSrlinuxObservation,
    expected_device: &str,
    expected_namespace: &str,
) -> std::result::Result<(), String> {
    if observation.observation_id != observation_id(expected_device, expected_namespace)
        || observation.device_id != expected_device
        || observation.network_namespace != expected_namespace
        || observation.updated_at_ns == 0
    {
        return Err("retained observation identity is invalid".into());
    }
    if observation.interface_family.is_none() && observation.network_instance_family.is_none() {
        return Err("observation retains no independently usable family".into());
    }
    let mut families = Vec::new();
    if let Some(interface) = observation.interface_family.as_ref() {
        validate_successful_family(interface, "interfaces", expected_device, expected_namespace)?;
        families.push(interface);
    }
    if let Some(network_instance) = observation.network_instance_family.as_ref() {
        validate_successful_family(
            network_instance,
            "network-instances",
            expected_device,
            expected_namespace,
        )?;
        families.push(network_instance);
    }
    if families.len() == 2 && families[0].capture_id == families[1].capture_id {
        return Err("observation family slots duplicate the same family capture identity".into());
    }
    let mut batches = families
        .iter()
        .map(|family| family.batch_capture_id.clone())
        .collect::<Vec<_>>();
    batches.sort();
    batches.dedup();
    if observation.retained_batch_identities != batches
        || observation.mixed_generation != (batches.len() > 1)
        || retained_latest_batch_identity(observation).as_deref()
            != Some(observation.latest_batch_identity.as_str())
    {
        return Err(
            "observation mixed-generation metadata misrepresents retained family provenance".into(),
        );
    }
    let newest = families
        .iter()
        .map(|family| family.completed_at_ns)
        .max()
        .unwrap_or(0);
    if observation.updated_at_ns != newest {
        return Err("observation revision does not equal newest retained family completion".into());
    }
    if observation
        .ingested_at_ns
        .zip(observation.last_replayed_at_ns)
        .is_some_and(|(ingested, replayed)| replayed < ingested)
    {
        return Err("observation replay timestamp precedes ingestion".into());
    }
    Ok(())
}

pub fn validate_attempt_record(
    attempt: &StoredSrlinuxAttempt,
    expected_device: &str,
    expected_namespace: &str,
) -> std::result::Result<(), String> {
    if attempt.attempt_id != latest_attempt_id(expected_device, expected_namespace)
        || attempt.device_id != expected_device
        || attempt.network_namespace != expected_namespace
        || attempt.updated_at_ns != attempt.capture.completed_at_ns
    {
        return Err("retained attempt identity/revision is invalid".into());
    }
    if attempt
        .ingested_at_ns
        .zip(attempt.last_replayed_at_ns)
        .is_some_and(|(ingested, replayed)| replayed < ingested)
    {
        return Err("attempt replay timestamp precedes ingestion".into());
    }
    validate_capture_contract(&attempt.capture, expected_device, expected_namespace)
}

pub(crate) fn validate_storage_envelope(
    id: &str,
    config_class: &str,
    vendor: &str,
    name: &str,
    version: &str,
    enabled: bool,
    created_by: &str,
    expected_id: &str,
    expected_class: &str,
    expected_device: &str,
) -> bool {
    enabled
        && id == expected_id
        && config_class == expected_class
        && vendor == "srlinux"
        && name == expected_device
        && version == "1"
        && created_by == "srlinux-native-interface-acquisition"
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
        device_id: canonical_device_id(&req.target),
        network_namespace: "default".into(),
        collector_id: req.collector_id.clone(),
        batch_capture_id: req.capture_id.clone(),
        profile: SRLINUX_PROFILE.into(),
        inventory_revision_ns: req.inventory_revision_ns,
        execution_generation: req.execution_generation,
        exact_artifact: req.target.software_build.as_deref() == Some(SRLINUX_EXACT_ARTIFACT),
        qualification_disposition: if req.target.software_build.as_deref()
            == Some(SRLINUX_EXACT_ARTIFACT)
        {
            "experimental_exact_profile_shadow_only".into()
        } else {
            "unsupported_exact_artifact".into()
        },
        normalizer_id: None,
        normalizer_revision: None,
        mapping_revision: None,
        subscription_path: profile.subscription_path.into(),
        outcome: transport.outcome.as_str().into(),
        failure_detail: transport.failure_detail.clone(),
        started_at_ns: started,
        completed_at_ns: transport.transport_completed_at_ns,
        first_response_received_at_ns: transport.first_response_received_at_ns,
        last_response_received_at_ns: transport.last_response_received_at_ns,
        sync_at_ns: transport.sync_at_ns,
        transport_completed_at_ns: Some(transport.transport_completed_at_ns),
        source_event_min_ns: None,
        source_event_max_ns: None,
        clock_qualification:
            crate::native_evidence::EvidenceClockQualification::local_acquisition_only(),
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
    facts: &[Value],
    report: Value,
) -> SrlinuxFamilyCapture {
    if family.outcome
        != crate::model_driven_acquisition::OnceTransportOutcome::CompletedWithinScope.as_str()
    {
        return family;
    }

    let typed_fact_bytes = serde_json::to_string(facts)
        .map(|v| v.len())
        .unwrap_or(usize::MAX);
    if typed_fact_bytes > MAX_FAMILY_TYPED_FACT_BYTES {
        let mut bounded_report = report.clone();
        if let Some(obj) = bounded_report.as_object_mut() {
            obj.insert("typed_fact_bytes".into(), Value::from(typed_fact_bytes));
            obj.insert(
                "typed_fact_byte_ceiling".into(),
                Value::from(MAX_FAMILY_TYPED_FACT_BYTES),
            );
        }
        family.typed_facts = Vec::new();
        family.normalization = Some(bounded_report);
        family.outcome = "truncated".into();
        family.failure_detail = Some(format!(
            "{} family typed evidence is {typed_fact_bytes} bytes, exceeding the bounded retained-family ceiling {MAX_FAMILY_TYPED_FACT_BYTES}; partial evidence is not admitted as complete",
            family.family
        ));
        family
            .completeness
            .insert("normalization_outcome".into(), "resource_exhausted".into());
        family
            .completeness
            .insert("population_completeness".into(), "partial_capture".into());
        family.completeness.insert(
            "latest_usable_evidence".into(),
            "not_usable_truncated".into(),
        );
        family.usable = false;
        return family;
    }

    match fact_source_event_interval(facts) {
        Ok((min, max)) => {
            family.source_event_min_ns = min;
            family.source_event_max_ns = max;
            family.clock_qualification = if min.is_some() {
                crate::native_evidence::EvidenceClockQualification::unknown_device_offset()
            } else {
                crate::native_evidence::EvidenceClockQualification::no_source_events()
            };
        }
        Err(detail) => {
            family.source_event_min_ns = None;
            family.source_event_max_ns = None;
            family.clock_qualification =
                crate::native_evidence::EvidenceClockQualification::local_acquisition_only();
            family.outcome = "malformed_source_records".into();
            family.failure_detail = Some(format!(
                "{} family source observation time could not be validated: {detail}",
                family.family
            ));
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
            family.usable = false;
        }
    }
    family.typed_facts = facts.to_vec();
    family.normalizer_id = report
        .get("normalizer_id")
        .and_then(Value::as_str)
        .map(str::to_string);
    family.normalizer_revision = report
        .get("parser_revision")
        .and_then(Value::as_str)
        .map(str::to_string);
    family.mapping_revision = report
        .get("mapping_revision")
        .and_then(Value::as_str)
        .map(str::to_string);
    family.normalization = Some(report.clone());
    let invalid_entities = report
        .get("invalid_entities")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    let entities_omitted = report
        .get("entities_omitted")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    let output_facts_omitted = report
        .get("output_facts_omitted")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    let decoded_entities = report
        .get("family_records_decoded")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    let decode_failed = report
        .get("decode_failed")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    family
        .completeness
        .insert("field_coverage".into(), "explicitly_reported".into());

    if decode_failed {
        family.outcome = "malformed_source_records".into();
        family.failure_detail = Some(format!(
            "{} family normalization could not authoritatively decode/deduplicate the scoped source population",
            family.family
        ));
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
        family.usable = false;
    } else if invalid_entities > 0 || entities_omitted > 0 || output_facts_omitted > 0 {
        family.outcome = "partial".into();
        family.failure_detail = Some(format!(
            "{} family normalization was partial: invalid_entities={invalid_entities}, entities_omitted={entities_omitted}, output_facts_omitted={output_facts_omitted}",
            family.family
        ));
        family
            .completeness
            .insert("normalization_outcome".into(), "partial".into());
        family
            .completeness
            .insert("population_completeness".into(), "partial_capture".into());
        family.completeness.insert(
            "latest_usable_evidence".into(),
            "not_usable_partial_attempt".into(),
        );
        family.usable = false;
    } else {
        family
            .completeness
            .insert("normalization_outcome".into(), "complete".into());
        if decoded_entities == u64::MAX || (decoded_entities == 0 && !facts.is_empty()) {
            family.outcome = "invalid_input".into();
            family.failure_detail = Some(format!(
                "{} family normalization contradicted the decoded population/typed-fact relationship",
                family.family
            ));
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
            family.usable = false;
        } else if decoded_entities == 0 && facts.is_empty() {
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
    }
    family
}

fn scoped_family_report(
    report: &Value,
    metrics: crate::srlinux_native_interfaces::SrlinuxFamilyNormalizationMetrics,
) -> Value {
    let mut scoped = report.clone();
    if let Some(obj) = scoped.as_object_mut() {
        obj.insert("decode_failed".into(), Value::from(metrics.decode_failed));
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
    req: &SrlinuxCaptureRequest,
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
        device_id: canonical_device_id(&req.target),
        network_namespace: "default".into(),
        collector_id: req.collector_id.clone(),
        batch_capture_id: req.capture_id.clone(),
        profile: SRLINUX_PROFILE.into(),
        inventory_revision_ns: req.inventory_revision_ns,
        execution_generation: req.execution_generation,
        exact_artifact: req.target.software_build.as_deref() == Some(SRLINUX_EXACT_ARTIFACT),
        qualification_disposition: if req.target.software_build.as_deref()
            == Some(SRLINUX_EXACT_ARTIFACT)
        {
            "experimental_exact_profile_shadow_only".into()
        } else {
            "unsupported_exact_artifact".into()
        },
        normalizer_id: None,
        normalizer_revision: None,
        mapping_revision: None,
        subscription_path: path.into(),
        outcome: outcome.into(),
        failure_detail: Some(detail.into()),
        started_at_ns: now_ns,
        completed_at_ns: now_ns,
        first_response_received_at_ns: None,
        last_response_received_at_ns: None,
        sync_at_ns: None,
        transport_completed_at_ns: None,
        source_event_min_ns: None,
        source_event_max_ns: None,
        clock_qualification:
            crate::native_evidence::EvidenceClockQualification::local_acquisition_only(),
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
        &req,
        "interfaces",
        format!("{}-interfaces", req.capture_id),
        outcome,
        &detail,
        started_ns,
    );
    let network_instance = preflight_family(
        &req,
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
    context.session_epoch = req.inventory_revision_ns;
    context.sequence = 0;
    let interface_family_capture_id = format!("{}-interfaces", req.capture_id);
    let network_instance_family_capture_id = format!("{}-network-instances", req.capture_id);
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
        interface_capture_id: &interface_family_capture_id,
        network_instance_capture_id: &network_instance_family_capture_id,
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
    // The receipt-bound registry execution is the single authoritative
    // normalization execution. Its exact fact population and family-local
    // accounting are published; no second decoder/normalizer run may diverge
    // from the admitted receipt/profile/resource envelope.
    let normalizer_id = run.normalizer_id.clone();
    let normalizer_revision = run.normalizer_revision.clone();
    let mapping_revision = run.mapping_revision.clone();
    let profile_id = run.profile_id.clone();
    let profile_fingerprint = run.profile_fingerprint.clone();
    let qualification = format!("{:?}", run.qualification);
    let qualification_limitations =
        serde_json::to_value(&run.qualification_limitations).unwrap_or(Value::Null);
    let breakdown = run.srlinux_family_breakdown.unwrap_or_default();
    let normalized = run.output;
    let facts: Vec<Value> = normalized
        .facts
        .iter()
        .filter_map(|f| serde_json::to_value(f).ok())
        .collect();
    let mut report = serde_json::to_value(&normalized.report).unwrap_or(Value::Null);
    if let Some(obj) = report.as_object_mut() {
        obj.insert("normalizer_id".into(), Value::String(normalizer_id.clone()));
        obj.insert(
            "parser_revision".into(),
            Value::String(normalizer_revision.clone()),
        );
        if let Some(revision) = mapping_revision.clone() {
            obj.insert("mapping_revision".into(), Value::String(revision));
        }
        obj.insert("dispatch_profile_id".into(), Value::String(profile_id));
        if let Some(fp) = profile_fingerprint {
            obj.insert("dispatch_profile_fingerprint".into(), Value::String(fp));
        }
        obj.insert(
            "dispatch_qualification".into(),
            Value::String(qualification),
        );
        obj.insert(
            "qualification_limitations".into(),
            qualification_limitations,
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
        &interface_facts,
        scoped_family_report(&report, breakdown.interfaces),
    );
    network_instance = family_from_normalization(
        network_instance,
        &ni_facts,
        scoped_family_report(&report, breakdown.network_instances),
    );

    let batch_cancelled =
        interface.outcome == "cancelled" || network_instance.outcome == "cancelled";
    if batch_cancelled {
        for family in [&mut interface, &mut network_instance] {
            if family.usable {
                family.usable = false;
                family.completeness.insert(
                    "latest_usable_evidence".into(),
                    "not_usable_cancelled_before_publication".into(),
                );
                family.failure_detail = Some(format!(
                    "{} family acquisition completed, but batch cancellation before durable publication prevents admission as current evidence",
                    family.family
                ));
            }
        }
    }
    let completed_ns = unix_ns_now();
    let outcome = if batch_cancelled {
        // Cancellation is a batch admission boundary, not a partially usable
        // family ordering accident: no newly acquired population may become
        // current evidence after client cancellation.
        "cancelled"
    } else {
        match (interface.usable, network_instance.usable) {
            (true, true) => "completed_within_scope",
            (true, false) | (false, true) => "partial",
            _ => "failed",
        }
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
    // Only positively later completion time is newer observation authority.
    // A lexicographically larger capture identity is never freshness evidence;
    // equal-time distinct generations remain ambiguous and cannot displace the
    // retained family.
    older.is_none_or(|old| old.completed_at_ns < newer.completed_at_ns)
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
    validate_capture_contract(capture, &capture.device_id, &namespace).map_err(|e| {
        anyhow::anyhow!("candidate SR Linux capture failed evidence validation: {e}")
    })?;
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
    validate_attempt_record(&attempt, &capture.device_id, &namespace).map_err(|e| {
        anyhow::anyhow!("candidate SR Linux attempt failed evidence validation: {e}")
    })?;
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
            for (id, record) in existing.iter() {
                if let Some(record) = record {
                    let expected_class = if *id == attempt_record.id {
                        SRLINUX_ATTEMPT_CLASS
                    } else if *id == observation_id {
                        SRLINUX_OBSERVATION_CLASS
                    } else {
                        bail!("unexpected SR Linux evidence record in transaction")
                    };
                    if !validate_storage_envelope(
                        &record.id,
                        &record.config_class,
                        &record.vendor,
                        &record.name,
                        &record.version,
                        record.enabled,
                        &record.created_by,
                        id,
                        expected_class,
                        &capture_owned.device_id,
                    ) {
                        bail!("stored SR Linux evidence envelope is foreign, disabled or malformed")
                    }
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
            if let Some(old) = old_attempt.as_ref() {
                validate_attempt_record(old, &capture_owned.device_id, &namespace).map_err(|e| {
                    anyhow::anyhow!("stored SR Linux latest-attempt evidence is invalid: {e}")
                })?;
            }
            let old_observation = existing
                .get(&observation_id)
                .and_then(|r| r.as_ref())
                .map(|r| serde_json::from_str::<StoredSrlinuxObservation>(&r.content_json))
                .transpose()
                .map_err(|_| {
                    anyhow::anyhow!("stored SR Linux observation evidence is undecodable")
                })?;
            if let Some(old) = old_observation.as_ref() {
                validate_observation_record(old, &capture_owned.device_id, &namespace).map_err(|e| {
                    anyhow::anyhow!("stored SR Linux observation evidence is invalid: {e}")
                })?;
            }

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
                validate_attempt_record(&replay, &capture_owned.device_id, &namespace)
                    .map_err(|e| anyhow::anyhow!("replayed SR Linux attempt invalid: {e}"))?;
                return Ok((
                    vec![attempt_item(&replay)?],
                    SrlinuxEvidenceWriteDisposition::ReplayedSameCapture,
                ));
            }

            // A batch can remain represented in independently retained family
            // evidence even after a newer failed/partial attempt displaced it
            // as latest attempt. Replay identity is therefore checked against
            // every retained family generation as well as the mutable attempt.
            let mut represented_exact = false;
            if let Some(old) = old_observation.as_ref() {
                for (new_family, old_family) in [
                    (&capture_owned.interface_family, old.interface_family.as_ref()),
                    (
                        &capture_owned.network_instance_family,
                        old.network_instance_family.as_ref(),
                    ),
                ] {
                    if let Some(old_family) = old_family
                        && old_family.batch_capture_id == capture_identity
                    {
                        if serde_json::to_value(old_family)? != serde_json::to_value(new_family)? {
                            bail!(
                                "contradictory replay content for independently retained SR Linux family identity"
                            )
                        }
                        represented_exact = true;
                    }
                }
            }
            if represented_exact {
                // Observation-preserving replay. Do not update top-level
                // observation replay or freshness metadata: in mixed-generation
                // retention that would falsely refresh an unrelated older family.
                return Ok((Vec::new(), SrlinuxEvidenceWriteDisposition::ReplayedSameCapture));
            }

            if let Some(old) = old_attempt.as_ref() {
                if old.capture.completed_at_ns == capture_owned.completed_at_ns
                    && old.capture.capture_id != capture_identity
                {
                    bail!("same-time distinct SR Linux batch identities are contradictory")
                }
            }

            let mut writes = Vec::new();
            if old_attempt.as_ref().is_none_or(|old| {
                old.capture.completed_at_ns < capture_owned.completed_at_ns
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
                retained_batch_identities: Vec::new(),
                mixed_generation: false,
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
                merged.updated_at_ns = [
                    merged.interface_family.as_ref(),
                    merged.network_instance_family.as_ref(),
                ]
                .into_iter()
                .flatten()
                .map(|family| family.completed_at_ns)
                .max()
                .unwrap_or(capture_owned.completed_at_ns);
                let mut batches = [
                    merged.interface_family.as_ref(),
                    merged.network_instance_family.as_ref(),
                ]
                .into_iter()
                .flatten()
                .map(|family| family.batch_capture_id.clone())
                .collect::<Vec<_>>();
                batches.sort();
                batches.dedup();
                merged.mixed_generation = batches.len() > 1;
                merged.retained_batch_identities = batches;
                merged.latest_batch_identity = retained_latest_batch_identity(&merged)
                    .ok_or_else(|| anyhow::anyhow!("merged SR Linux observation has no retained family identity"))?;
                merged.ingested_at = Some(ingested.clone());
                merged.ingested_at_ns = Some(ingested_ns);
                validate_observation_record(&merged, &capture_owned.device_id, &namespace)
                    .map_err(|e| anyhow::anyhow!("merged SR Linux observation invalid: {e}"))?;
                let observation_record = observation_item(&merged)?;
                let combined = observation_record.content_json.len() + attempt_record.content_json.len();
                if combined > 10 * 1024 * 1024 {
                    bail!("combined retained SR Linux evidence exceeds bounded API retrieval envelope")
                }
                writes.push(observation_record);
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

    type HoldControl = (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);

    struct ScriptedGnmi {
        caps: CapabilityResponse,
        interface_responses: Vec<SubscribeResponse>,
        network_instance_responses: Vec<SubscribeResponse>,
        requests: Arc<StdMutex<Vec<crate::proto::gnmi::SubscribeRequest>>>,
        interface_hold: Option<HoldControl>,
        network_instance_hold: Option<HoldControl>,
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
            let interface_hold = self.interface_hold.clone();
            let network_instance_hold = self.network_instance_hold.clone();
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
                    let (responses, hold) = if origin == "srl_nokia-interfaces" {
                        (interface_responses, interface_hold)
                    } else {
                        (network_instance_responses, network_instance_hold)
                    };
                    let last_index = responses.len().saturating_sub(1);
                    for (index, response) in responses.into_iter().enumerate() {
                        if index == last_index
                            && let Some((started, release)) = hold.as_ref()
                        {
                            started.notify_one();
                            release.notified().await;
                        }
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

    async fn start_server_controlled(
        caps: CapabilityResponse,
        interface_responses: Vec<SubscribeResponse>,
        network_instance_responses: Vec<SubscribeResponse>,
        interface_hold: Option<HoldControl>,
        network_instance_hold: Option<HoldControl>,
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
            interface_hold,
            network_instance_hold,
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

    async fn start_server(
        caps: CapabilityResponse,
        interface_responses: Vec<SubscribeResponse>,
        network_instance_responses: Vec<SubscribeResponse>,
    ) -> (
        String,
        Arc<StdMutex<Vec<crate::proto::gnmi::SubscribeRequest>>>,
    ) {
        start_server_controlled(
            caps,
            interface_responses,
            network_instance_responses,
            None,
            None,
        )
        .await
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

    fn hold_control() -> HoldControl {
        (
            Arc::new(tokio::sync::Notify::new()),
            Arc::new(tokio::sync::Notify::new()),
        )
    }

    fn cancellation_request(
        target: TargetConfig,
        cancellation: tokio::sync::watch::Receiver<bool>,
        capture_id: &str,
    ) -> SrlinuxCaptureRequest {
        let mut req = request(target);
        req.cancellation = Some(cancellation);
        req.capture_id = capture_id.into();
        req
    }

    #[tokio::test]
    async fn cancellation_during_first_family_stops_batch_before_second_family() {
        let interface_hold = hold_control();
        let (address, requests) = start_server_controlled(
            exact_caps(),
            interface_responses(),
            network_instance_responses(),
            Some(interface_hold.clone()),
            None,
        )
        .await;
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(acquire_once(cancellation_request(
            target(&address),
            cancel_rx,
            "cancel-first",
        )));
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            interface_hold.0.notified(),
        )
        .await
        .expect("first family reached held final response");
        cancel_tx.send(true).expect("send cancellation");
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("cancelled acquisition completes")
            .expect("acquisition task");
        interface_hold.1.notify_one();
        assert_eq!(result.outcome, "cancelled", "{result:?}");
        assert!(!result.interface_family.usable);
        assert!(!result.network_instance_family.usable);
        assert_eq!(requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn cancellation_after_first_success_during_second_family_blocks_partial_publication() {
        let network_hold = hold_control();
        let (address, requests) = start_server_controlled(
            exact_caps(),
            interface_responses(),
            network_instance_responses(),
            None,
            Some(network_hold.clone()),
        )
        .await;
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(acquire_once(cancellation_request(
            target(&address),
            cancel_rx,
            "cancel-second",
        )));
        tokio::time::timeout(std::time::Duration::from_secs(3), network_hold.0.notified())
            .await
            .expect("second family reached held final response after first success");
        cancel_tx.send(true).expect("send cancellation");
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("cancelled acquisition completes")
            .expect("acquisition task");
        network_hold.1.notify_one();
        assert_eq!(result.outcome, "cancelled", "{result:?}");
        assert!(!result.interface_family.usable);
        assert!(!result.network_instance_family.usable);
        assert_eq!(requests.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn cancelled_capture_publication_retains_failed_attempt_without_current_evidence() {
        let _store_test_guard = SRLINUX_STORE_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("graph.db").to_string_lossy().to_string();
        let store = crate::graph::GraphStore::open(&path, 128 * 1024 * 1024).unwrap();
        let mut capture = stored_capture(
            "cap-cancelled",
            "device-a",
            20,
            "completed_within_scope",
            "completed_within_scope",
        );
        capture.outcome = "cancelled".into();
        capture.failure_detail = Some(
            "acquisition cancelled before durable publication; newly acquired facts were not admitted".into(),
        );
        for family in [
            &mut capture.interface_family,
            &mut capture.network_instance_family,
        ] {
            family.typed_facts.clear();
            family.normalization = None;
            family.usable = false;
            family
                .completeness
                .insert("normalization_outcome".into(), "cancelled".into());
            family
                .completeness
                .insert("population_completeness".into(), "unknown".into());
            family
                .completeness
                .insert("field_coverage".into(), "unknown".into());
            family
                .completeness
                .insert("latest_usable_evidence".into(), "not_usable".into());
        }
        persist_capture_evidence(&store, &capture)
            .await
            .expect("cancelled attempt is legitimately retrievable");
        assert!(
            store
                .get_config_item(&observation_id("device-a", "default"))
                .await
                .unwrap()
                .is_none(),
            "cancellation before publication must not admit current observation evidence"
        );
        let attempt = store
            .get_config_item(&latest_attempt_id("device-a", "default"))
            .await
            .unwrap()
            .expect("cancelled latest attempt retained");
        let attempt: StoredSrlinuxAttempt = serde_json::from_str(&attempt.content_json).unwrap();
        assert_eq!(attempt.capture.outcome, "cancelled");
        assert!(attempt.capture.interface_family.typed_facts.is_empty());
    }

    fn valid_shadow_fact(
        family: &str,
        capture_id: &str,
        capture_sha256: &str,
        device: &str,
        completed_ns: u64,
        index: usize,
    ) -> Value {
        use crate::interface_facts::{
            AdminState, FieldAvailability, InterfaceStatePayload, ObservedField, OperState,
        };
        use crate::typed_facts::{
            Completeness, EvidenceRef, FactPayload, FactSource, FactSubject, Lifecycle, Quality,
            TrustClass, TypedFact,
        };

        fn unknown<T>() -> ObservedField<T> {
            ObservedField {
                state: FieldAvailability::Unknown,
                value: None,
                detail: None,
            }
        }
        let (kind, entity, namespace, vrf, identity, fields) = if family == "interfaces" {
            let name = format!("ethernet-1/{index}");
            let payload = InterfaceStatePayload {
                interface_name: name.clone(),
                normalized_name: None,
                administrative_state: ObservedField::known(AdminState::Up),
                operational_state: ObservedField::known(OperState::Up),
                ifindex: unknown(),
                interface_type: unknown(),
                mtu: unknown(),
                speed: unknown(),
                mac_address: unknown(),
                description: None,
                parent_interface: None,
                member_of: None,
                lag_members: None,
                parent_relationship: None,
                master_relationship: None,
                source_conflicts: vec![],
                ip_addresses: None,
                ipv6_addresses: None,
            };
            (
                crate::interface_facts::FACT_KIND_INTERFACE_STATE,
                name.clone(),
                "interface",
                None,
                Some(crate::typed_facts::InterfaceSubjectIdentity {
                    kind: crate::typed_facts::InterfaceIdentityKind::Physical,
                    parent_entity: None,
                    subinterface_index: None,
                    vendor_native_name: Some(name),
                }),
                serde_json::to_value(payload).unwrap(),
            )
        } else {
            let name = format!("default{index}");
            let payload = crate::network_instance_facts::NetworkInstanceStatePayload {
                network_instance_name: name.clone(),
                instance_type: unknown(),
                administrative_state: unknown(),
                operational_state: unknown(),
            };
            (
                crate::network_instance_facts::FACT_KIND_NETWORK_INSTANCE_STATE,
                name,
                "network_instance",
                None,
                None,
                serde_json::to_value(payload).unwrap(),
            )
        };
        let mut fact = TypedFact {
            schema_version: crate::typed_facts::SCHEMA_VERSION,
            fact_id: String::new(),
            fact_kind: kind.into(),
            subject: FactSubject {
                device_id: device.into(),
                scope: None,
                namespace: namespace.into(),
                network_namespace: Some("default".into()),
                entity: Some(entity),
                vrf,
                afi_safi: None,
                plane: Some("operational".into()),
                interface_identity: identity,
            },
            source: FactSource {
                collector_id: "core-test".into(),
                source_kind: "gnmi_srlinux_native".into(),
                capture_id: capture_id.into(),
                session_epoch: 1,
                sequence: 0,
                exporter_id: None,
            },
            observed_at: rfc3339_from_ns(completed_ns),
            ingested_at: None,
            valid_from: None,
            valid_until: None,
            payload: FactPayload {
                produced_by: "native_srlinux".into(),
                parser_revision: crate::srlinux_native_interfaces::SRLINUX_PARSER_REVISION.into(),
                mapping_revision: Some(
                    crate::srlinux_native_interfaces::SRLINUX_MAPPING_REVISION.into(),
                ),
                fields: Some(fields),
                state: None,
            },
            payload_sha256: String::new(),
            evidence_sha256: String::new(),
            quality: Quality {
                completeness: Completeness::Unknown,
                missing_fields: vec![],
                notes: vec![],
            },
            trust: TrustClass::DeviceAsserted,
            authority: None,
            lifecycle: Lifecycle::Active,
            withdrawn_reason: None,
            superseded_by: None,
            lifecycle_changed_at: None,
            evidence: vec![EvidenceRef {
                kind: "raw_gnmi_subscribe_once_test".into(),
                sha256: capture_sha256.into(),
                locator: None,
            }],
        };
        fact.seal();
        serde_json::to_value(fact).unwrap()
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
            device_id: "device-a".into(),
            network_namespace: "default".into(),
            collector_id: "core-test".into(),
            batch_capture_id: capture_id
                .strip_suffix("-interfaces")
                .or_else(|| capture_id.strip_suffix("-network-instances"))
                .unwrap_or(capture_id)
                .to_string(),
            profile: SRLINUX_PROFILE.into(),
            inventory_revision_ns: 1,
            execution_generation: Some(1),
            exact_artifact: true,
            qualification_disposition: "experimental_exact_profile_shadow_only".into(),
            normalizer_id: Some("interface_srlinux_native_normalizer".into()),
            normalizer_revision: Some(
                crate::srlinux_native_interfaces::SRLINUX_PARSER_REVISION.into(),
            ),
            mapping_revision: Some(
                crate::srlinux_native_interfaces::SRLINUX_MAPPING_REVISION.into(),
            ),
            started_at_ns: completed_ns.saturating_sub(1),
            completed_at_ns: completed_ns,
            first_response_received_at_ns: Some(completed_ns),
            last_response_received_at_ns: Some(completed_ns),
            sync_at_ns: Some(completed_ns),
            transport_completed_at_ns: Some(completed_ns),
            source_event_min_ns: (facts > 0).then_some(completed_ns),
            source_event_max_ns: (facts > 0).then_some(completed_ns),
            clock_qualification: if facts > 0 {
                crate::native_evidence::EvidenceClockQualification::unknown_device_offset()
            } else {
                crate::native_evidence::EvidenceClockQualification::no_source_events()
            },
            response_count: 1,
            update_count: facts,
            capture_bytes: 10,
            protobuf_message_bytes: 0,
            capture_envelope_bytes: 0,
            capture_sha256: sha256_text(&format!("{capture_id}-{family}-{outcome}")),
            advertised_model_revisions: if family == "interfaces" {
                BTreeMap::from([
                    (
                        "urn:nokia.com:srlinux:chassis:interfaces:srl_nokia-interfaces".into(),
                        "2026-03-31".into(),
                    ),
                    (
                        "urn:nokia.com:srlinux:chassis:if-ip:srl_nokia-if-ip".into(),
                        "2026-03-31".into(),
                    ),
                ])
            } else {
                BTreeMap::from([(
                    "urn:nokia.com:srlinux:net-inst:network-instance:srl_nokia-network-instance"
                        .into(),
                    "2026-03-31".into(),
                )])
            },
            normalization: usable.then(|| {
                json!({
                    "normalizer_id": "interface_srlinux_native_normalizer",
                    "parser_revision": crate::srlinux_native_interfaces::SRLINUX_PARSER_REVISION,
                    "mapping_revision": crate::srlinux_native_interfaces::SRLINUX_MAPPING_REVISION,
                    "decode_failed": false,
                    "invalid_entities": 0,
                    "entities_omitted": 0,
                    "output_facts_omitted": 0,
                    "family_records_decoded": facts,
                    "family_facts_emitted": facts,
                    "facts_emitted": facts
                })
            }),
            typed_facts: (0..facts)
                .map(|i| {
                    valid_shadow_fact(
                        family,
                        capture_id,
                        &sha256_text(&format!("{capture_id}-{family}-{outcome}")),
                        "device-a",
                        completed_ns,
                        i,
                    )
                })
                .collect(),
            completeness: BTreeMap::from([
                ("transport_completion".into(), "complete".into()),
                ("scoped_synchronization".into(), "established".into()),
                ("normalization_outcome".into(), "complete".into()),
                (
                    "population_completeness".into(),
                    "complete_within_scope".into(),
                ),
                ("field_coverage".into(), "explicitly_reported".into()),
                (
                    "latest_usable_evidence".into(),
                    "usable_within_shadow_scope".into(),
                ),
            ]),
            usable,
            raw_capture_sha256: sha256_text(&format!("{capture_id}-{family}-{outcome}")),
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

    #[test]
    fn source_time_ahead_of_local_acquisition_clock_remains_structurally_valid() {
        let mut capture = stored_capture(
            "cap-clock",
            "device-a",
            20,
            "completed_within_scope",
            "completed_within_scope",
        );
        let future_ns = capture.interface_family.completed_at_ns + 5_000_000_000;
        let fact_value = capture.interface_family.typed_facts[0].clone();
        let mut fact: crate::typed_facts::TypedFact = serde_json::from_value(fact_value).unwrap();
        fact.observed_at = rfc3339_from_ns(future_ns);
        fact.seal();
        capture.interface_family.typed_facts[0] = serde_json::to_value(fact).unwrap();
        capture.interface_family.source_event_min_ns =
            Some(capture.interface_family.completed_at_ns);
        capture.interface_family.source_event_max_ns = Some(future_ns);
        capture.interface_family.clock_qualification =
            crate::native_evidence::EvidenceClockQualification::unknown_device_offset();
        validate_capture_contract(&capture, "device-a", "default")
            .expect("source clock ahead of local acquisition clock is qualified, not invalid");
        assert_eq!(
            capture.interface_family.clock_qualification.alignment,
            crate::native_evidence::ClockAlignment::UnknownOffset
        );
    }

    #[test]
    fn non_admissible_batch_outcome_rejects_newly_usable_family() {
        let mut capture = stored_capture(
            "cap-negative-usability",
            "device-a",
            20,
            "completed_within_scope",
            "completed_within_scope",
        );
        capture.outcome = "failed".into();
        let err = validate_capture_contract(&capture, "device-a", "default")
            .expect_err("failed batch cannot introduce usable evidence");
        assert!(err.contains("non-admissible batch"), "{err}");

        capture.interface_family.usable = false;
        capture.interface_family.outcome = "transport_failed".into();
        capture.network_instance_family.usable = false;
        capture.network_instance_family.outcome = "transport_failed".into();
        validate_capture_contract(&capture, "device-a", "default")
            .expect("failed batch with no newly usable family is legitimate attempt evidence");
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

        // Replay of batch A after batch B advanced only the interface family
        // remains represented through the retained network-instance family.
        // It is a durable no-op: it neither forges a new observation time nor
        // displaces the newer independently retained interface generation.
        assert_eq!(
            persist_capture_evidence(&store, &complete).await.unwrap(),
            SrlinuxEvidenceWriteDisposition::ReplayedSameCapture
        );
        let record_after_replay = store
            .get_config_item(&observation_id("device-a", "default"))
            .await
            .unwrap()
            .expect("observation retained after replay");
        let observation_after_replay: StoredSrlinuxObservation =
            serde_json::from_str(&record_after_replay.content_json).unwrap();
        assert_eq!(
            observation_after_replay
                .interface_family
                .as_ref()
                .unwrap()
                .capture_id,
            "cap-partial-interfaces"
        );
        assert_eq!(
            observation_after_replay
                .network_instance_family
                .as_ref()
                .unwrap()
                .capture_id,
            "cap-a-network-instances"
        );
        assert!(observation_after_replay.mixed_generation);
        assert_eq!(
            observation_after_replay.retained_batch_identities,
            vec!["cap-a".to_string(), "cap-partial".to_string()]
        );
        let attempt_record = store
            .get_config_item(&latest_attempt_id("device-a", "default"))
            .await
            .unwrap()
            .expect("latest attempt retained after replay");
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
        empty.interface_family.source_event_min_ns = None;
        empty.interface_family.source_event_max_ns = None;
        empty.interface_family.clock_qualification =
            crate::native_evidence::EvidenceClockQualification::no_source_events();
        if let Some(report) = empty
            .interface_family
            .normalization
            .as_mut()
            .and_then(|v| v.as_object_mut())
        {
            report.insert("facts_emitted".into(), json!(0));
            report.insert("family_records_decoded".into(), json!(0));
            report.insert("family_facts_emitted".into(), json!(0));
        }
        empty
            .interface_family
            .completeness
            .insert("population_completeness".into(), "positive_empty".into());
        empty.interface_family.completeness.insert(
            "latest_usable_evidence".into(),
            "usable_positive_empty_shadow_scope".into(),
        );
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
