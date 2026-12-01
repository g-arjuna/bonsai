//! OI-3 / BN-025-02 / BN-026-04 — typed interface metric intelligence.
//!
//! This module is intentionally narrower than a stream processor.  It
//! implements the production interface-counter slice only: positively mapped
//! counter/gauge extraction, lossless `u64` values, source-continuity domains,
//! bounded same-source event-time ordering, reset/wrap qualification and
//! directional rate/utilization calculation.  Raw counter samples, qualified
//! intervals and derived rates remain distinct objects.

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

use crate::telemetry::TelemetryUpdate;

pub const INTERFACE_METRICS_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum MetricKind {
    Counter,
    Gauge,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum MetricDirection {
    Ingress,
    Egress,
    NotApplicable,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceMetric {
    ReceiveOctets,
    TransmitOctets,
    ReceivePackets,
    TransmitPackets,
    ReceiveErrors,
    TransmitErrors,
    ReceiveDiscards,
    TransmitDiscards,
    OperationalSpeed,
}

impl InterfaceMetric {
    pub fn id(self) -> &'static str {
        match self {
            Self::ReceiveOctets => "interface.receive_octets.v1",
            Self::TransmitOctets => "interface.transmit_octets.v1",
            Self::ReceivePackets => "interface.receive_packets.v1",
            Self::TransmitPackets => "interface.transmit_packets.v1",
            Self::ReceiveErrors => "interface.receive_errors.v1",
            Self::TransmitErrors => "interface.transmit_errors.v1",
            Self::ReceiveDiscards => "interface.receive_discards.v1",
            Self::TransmitDiscards => "interface.transmit_discards.v1",
            Self::OperationalSpeed => "interface.operational_speed.v1",
        }
    }

    pub fn kind(self) -> MetricKind {
        match self {
            Self::OperationalSpeed => MetricKind::Gauge,
            _ => MetricKind::Counter,
        }
    }

    pub fn unit(self) -> &'static str {
        match self {
            Self::ReceiveOctets | Self::TransmitOctets => "octets",
            Self::ReceivePackets | Self::TransmitPackets => "packets",
            Self::ReceiveErrors | Self::TransmitErrors => "errors",
            Self::ReceiveDiscards | Self::TransmitDiscards => "discarded_packets",
            Self::OperationalSpeed => "bits/second",
        }
    }

    pub fn direction(self) -> MetricDirection {
        match self {
            Self::ReceiveOctets
            | Self::ReceivePackets
            | Self::ReceiveErrors
            | Self::ReceiveDiscards => MetricDirection::Ingress,
            Self::TransmitOctets
            | Self::TransmitPackets
            | Self::TransmitErrors
            | Self::TransmitDiscards => MetricDirection::Egress,
            Self::OperationalSpeed => MetricDirection::NotApplicable,
        }
    }

    pub fn rate_unit(self) -> Option<&'static str> {
        match self {
            Self::ReceiveOctets | Self::TransmitOctets => Some("bits/second"),
            Self::ReceivePackets | Self::TransmitPackets => Some("packets/second"),
            Self::ReceiveErrors | Self::TransmitErrors => Some("errors/second"),
            Self::ReceiveDiscards | Self::TransmitDiscards => Some("discarded_packets/second"),
            Self::OperationalSpeed => None,
        }
    }

    /// Positively established counter width from the supported model contract.
    /// OpenConfig counter64 and the SR Linux uint64 statistics leaves used in
    /// this slice are 64-bit counters. Width is evidence about the model, not
    /// inference from the JSON magnitude.
    pub fn width(self) -> Option<u8> {
        match self.kind() {
            MetricKind::Counter => Some(64),
            MetricKind::Gauge => None,
        }
    }

    pub fn all() -> [Self; 9] {
        [
            Self::ReceiveOctets,
            Self::TransmitOctets,
            Self::ReceivePackets,
            Self::TransmitPackets,
            Self::ReceiveErrors,
            Self::TransmitErrors,
            Self::ReceiveDiscards,
            Self::TransmitDiscards,
            Self::OperationalSpeed,
        ]
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MetricValueState {
    Observed,
    NotObserved,
    ExplicitlyUnavailable,
    InvalidRepresentation,
    UnsupportedMetric,
    Withdrawn,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MetricIssue {
    pub metric_id: Option<String>,
    pub state: MetricValueState,
    pub reason: String,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypedMetricSample {
    pub metric: InterfaceMetric,
    pub interface_name: String,
    pub subject_class: &'static str,
    pub value: u64,
    pub width: Option<u8>,
    pub event_time_ns: u64,
    pub event_time_quality: String,
    pub continuity_domain: String,
    pub reset_marker: Option<String>,
    pub collector_id: String,
    pub plan_id: String,
    pub session_id: String,
    pub source_protocol: String,
    pub target: String,
    pub source_path: String,
    pub evidence_key: String,
    pub sample_fingerprint: String,
}

impl TypedMetricSample {
    pub fn observation_identity(&self) -> String {
        stable_hash(&[
            "metric-observation-v1",
            self.metric.id(),
            &self.continuity_domain,
            &self.interface_name,
            &self.event_time_ns.to_string(),
            &self.value.to_string(),
            &self.sample_fingerprint,
        ])
    }
}

#[derive(Clone, Debug)]
pub struct MetricExtraction {
    pub samples: Vec<TypedMetricSample>,
    pub issues: Vec<MetricIssue>,
    pub interface_name: Option<String>,
    pub unsupported_subject: bool,
}

fn stable_hash(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part.as_bytes());
        h.update([0x1f]);
    }
    hex::encode(h.finalize())
}

fn local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

/// Extract the structured interface identity evidence carried in the update.
/// Flattened paths remain a compatibility fallback for old tests/producers;
/// when structured gNMI evidence is present it is authoritative and a mixed
/// identity rejects extraction instead of collapsing interfaces.
fn structured_interface_identity(
    update: &TelemetryUpdate,
) -> Result<(Option<String>, bool), String> {
    let mut names = std::collections::BTreeSet::new();
    let mut subinterface = false;
    for path in &update.gnmi_path {
        for elem in &path.elem {
            match local_name(&elem.name) {
                "interface" => {
                    if let Some(name) = elem
                        .key
                        .get("name")
                        .or_else(|| elem.key.get("interface-name"))
                    {
                        names.insert(name.clone());
                    }
                }
                "subinterface" => subinterface = true,
                _ => {}
            }
        }
    }
    if names.len() > 1 {
        return Err("mixed structured interface identities in one metric observation".into());
    }
    Ok((names.into_iter().next(), subinterface))
}

fn path_interface_name(path: &str) -> Option<String> {
    crate::telemetry::extract_bracketed(path, "interfaces/interface[name=")
        .or_else(|| crate::telemetry::extract_bracketed(path, "interface[name="))
        .or_else(|| crate::telemetry::extract_bracketed(path, "interface[interface-name="))
}

fn json_u64(value: &JsonValue) -> Result<u64, &'static str> {
    match value {
        JsonValue::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(u)
            } else {
                Err("numeric value is not an exact unsigned integer")
            }
        }
        JsonValue::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.starts_with('+') {
                return Err("string value is not an unsigned integer");
            }
            trimmed
                .parse::<u64>()
                .map_err(|_| "string value is not an exact unsigned integer")
        }
        _ => Err("value is not a numeric or decimal-string unsigned integer"),
    }
}

fn find_values<'a>(obj: &'a JsonValue, leaf: &str) -> Vec<(&'a str, &'a JsonValue)> {
    let Some(map) = obj.as_object() else {
        return Vec::new();
    };
    let suffix = format!(":{leaf}");
    map.iter()
        .filter_map(|(key, value)| {
            if key == leaf || key.ends_with(&suffix) {
                Some((key.as_str(), value))
            } else {
                None
            }
        })
        .collect()
}

#[derive(Clone, Copy)]
struct Mapping {
    metric: InterfaceMetric,
    openconfig_leaf: &'static str,
    srl_leaf: &'static str,
}

const COUNTER_MAPPINGS: &[Mapping] = &[
    Mapping {
        metric: InterfaceMetric::ReceiveOctets,
        openconfig_leaf: "in-octets",
        srl_leaf: "in-octets",
    },
    Mapping {
        metric: InterfaceMetric::TransmitOctets,
        openconfig_leaf: "out-octets",
        srl_leaf: "out-octets",
    },
    Mapping {
        metric: InterfaceMetric::ReceivePackets,
        openconfig_leaf: "in-pkts",
        srl_leaf: "in-packets",
    },
    Mapping {
        metric: InterfaceMetric::TransmitPackets,
        openconfig_leaf: "out-pkts",
        srl_leaf: "out-packets",
    },
    Mapping {
        metric: InterfaceMetric::ReceiveErrors,
        openconfig_leaf: "in-errors",
        srl_leaf: "in-error-packets",
    },
    Mapping {
        metric: InterfaceMetric::TransmitErrors,
        openconfig_leaf: "out-errors",
        srl_leaf: "out-error-packets",
    },
    Mapping {
        metric: InterfaceMetric::ReceiveDiscards,
        openconfig_leaf: "in-discards",
        srl_leaf: "in-discarded-packets",
    },
    Mapping {
        metric: InterfaceMetric::TransmitDiscards,
        openconfig_leaf: "out-discards",
        srl_leaf: "out-discarded-packets",
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PathProfile {
    OpenConfigInterfaceCounters,
    SrlInterfaceStatistics,
    OpenConfigEthernetState,
    Unsupported,
}

fn path_profile(path: &str) -> PathProfile {
    if path.contains("interfaces/interface[name=") {
        if path.contains("/subinterfaces/subinterface") {
            return PathProfile::Unsupported;
        }
        if path.contains("/ethernet/state") {
            return PathProfile::OpenConfigEthernetState;
        }
        if path.contains("/state/counters") {
            return PathProfile::OpenConfigInterfaceCounters;
        }
    }
    if path.contains("interface[name=") && path.contains("/statistics") {
        if path.contains("/subinterface") {
            return PathProfile::Unsupported;
        }
        return PathProfile::SrlInterfaceStatistics;
    }
    PathProfile::Unsupported
}

fn scalar_leaf(path: &str) -> Option<&str> {
    path.rsplit('/').next().filter(|leaf| !leaf.is_empty())
}

fn event_time_quality(timestamp_ns: u64) -> String {
    if timestamp_ns > 0 {
        "source_reported_unverified".to_string()
    } else {
        "missing".to_string()
    }
}

fn continuity_domain(update: &TelemetryUpdate) -> String {
    // Session identity is a positive continuity boundary. Collector identity
    // is included even when it is empty so unauthenticated/dev and verified
    // paths cannot silently share one domain. Source position/sequence numbers
    // are deliberately not compared across domains.
    stable_hash(&[
        "metric-continuity-v1",
        &update.target,
        &update.collector_id,
        &update.plan_id,
        &update.session_id,
    ])
}

fn reset_marker_from_value(value: &JsonValue) -> Option<String> {
    // Positive reset/discontinuity continuity is a composite of every explicit
    // marker present in the observation. A natural wrap is qualified only when
    // those markers are unchanged; marker absence or change leaves the decrease
    // an unknown discontinuity rather than a guessed reset/wrap.
    let mut parts = Vec::new();
    for key in ["last-clear", "discontinuity-time", "last-discontinuity"] {
        for (evidence_key, marker) in find_values(value, key) {
            let encoded = if let Some(text) = marker.as_str() {
                if text.is_empty() {
                    None
                } else {
                    Some(format!("{evidence_key}=string:{text}"))
                }
            } else {
                json_u64(marker)
                    .ok()
                    .map(|value| format!("{evidence_key}=u64:{value}"))
            };
            if let Some(encoded) = encoded {
                parts.push(encoded);
            }
        }
    }
    parts.sort();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("|"))
    }
}

fn make_sample(
    update: &TelemetryUpdate,
    metric: InterfaceMetric,
    interface_name: &str,
    value: u64,
    evidence_key: &str,
    reset_marker: Option<String>,
) -> TypedMetricSample {
    let domain = continuity_domain(update);
    let event_time_ns = u64::try_from(update.timestamp_ns).unwrap_or(0);
    let fingerprint = stable_hash(&[
        "metric-sample-v1",
        metric.id(),
        interface_name,
        &domain,
        &update.timestamp_ns.to_string(),
        &value.to_string(),
        &update.path,
        evidence_key,
        reset_marker.as_deref().unwrap_or(""),
    ]);
    TypedMetricSample {
        metric,
        interface_name: interface_name.to_string(),
        subject_class: "physical_interface",
        value,
        width: metric.width(),
        event_time_ns,
        event_time_quality: event_time_quality(event_time_ns),
        continuity_domain: domain,
        reset_marker,
        collector_id: update.collector_id.clone(),
        plan_id: update.plan_id.clone(),
        session_id: update.session_id.clone(),
        source_protocol: update.source_protocol.clone(),
        target: update.target.clone(),
        source_path: update.path.clone(),
        evidence_key: evidence_key.to_string(),
        sample_fingerprint: fingerprint,
    }
}

fn extract_counter_leaf_values(
    update: &TelemetryUpdate,
    profile: PathProfile,
    interface_name: &str,
    extraction: &mut MetricExtraction,
) {
    let reset_marker = reset_marker_from_value(&update.value);
    for mapping in COUNTER_MAPPINGS {
        let leaf = match profile {
            PathProfile::OpenConfigInterfaceCounters => mapping.openconfig_leaf,
            PathProfile::SrlInterfaceStatistics => mapping.srl_leaf,
            _ => continue,
        };
        let mut candidates = find_values(&update.value, leaf);
        // Compatibility with scalar-leaf producers: the value itself may be
        // the scalar rather than an object when the flattened path names the
        // leaf. Grouped production gNMI updates normally use the object form.
        if candidates.is_empty()
            && scalar_leaf(&update.path) == Some(leaf)
            && !update.value.is_object()
        {
            candidates.push((leaf, &update.value));
        }
        if candidates.is_empty() {
            continue;
        }
        if candidates.len() > 1 {
            extraction.issues.push(MetricIssue {
                metric_id: Some(mapping.metric.id().to_string()),
                state: MetricValueState::InvalidRepresentation,
                reason: format!(
                    "contradictory or duplicate aliases for '{leaf}' in one observation; refusing arbitrary field-order resolution"
                ),
                path: update.path.clone(),
            });
            continue;
        }
        let (evidence_key, raw) = candidates[0];
        match json_u64(raw) {
            Ok(value) => extraction.samples.push(make_sample(
                update,
                mapping.metric,
                interface_name,
                value,
                evidence_key,
                reset_marker.clone(),
            )),
            Err(reason) => extraction.issues.push(MetricIssue {
                metric_id: Some(mapping.metric.id().to_string()),
                state: MetricValueState::InvalidRepresentation,
                reason: reason.to_string(),
                path: update.path.clone(),
            }),
        }
    }
}

fn speed_token_bps(token: &str) -> Option<u64> {
    // OpenConfig speed identities are decimal megabits/second. Only the
    // pinned OpenConfig identity local names are accepted; foreign-module
    // identityrefs are unsupported/invalid rather than coerced.
    let local = local_name(token);
    let mbps: u64 = match local {
        "SPEED_10MB" => 10,
        "SPEED_100MB" => 100,
        "SPEED_1GB" => 1_000,
        "SPEED_2_5GB" => 2_500,
        "SPEED_5GB" => 5_000,
        "SPEED_10GB" => 10_000,
        "SPEED_25GB" => 25_000,
        "SPEED_40GB" => 40_000,
        "SPEED_50GB" => 50_000,
        "SPEED_100GB" => 100_000,
        "SPEED_200GB" => 200_000,
        "SPEED_400GB" => 400_000,
        "SPEED_800GB" => 800_000,
        _ => return None,
    };
    Some(mbps.saturating_mul(1_000_000))
}

fn json_string(value: &JsonValue) -> Option<&str> {
    value.as_str()
}

fn json_bool(value: Option<&JsonValue>) -> Option<bool> {
    value.and_then(|v| v.as_bool())
}

fn extract_speed(
    update: &TelemetryUpdate,
    interface_name: &str,
    extraction: &mut MetricExtraction,
) {
    let mut negotiated: Option<&JsonValue> = None;
    let mut forced: Option<&JsonValue> = None;
    let mut auto_negotiate: Option<&JsonValue> = None;
    if update.value.is_object() {
        negotiated = find_values(&update.value, "negotiated-port-speed")
            .first()
            .map(|(_, v)| *v);
        forced = find_values(&update.value, "port-speed")
            .first()
            .map(|(_, v)| *v);
        auto_negotiate = find_values(&update.value, "auto-negotiate")
            .first()
            .map(|(_, v)| *v);
    } else {
        match scalar_leaf(&update.path) {
            Some("negotiated-port-speed") => negotiated = Some(&update.value),
            Some("port-speed") => forced = Some(&update.value),
            Some("auto-negotiate") => auto_negotiate = Some(&update.value),
            _ => {}
        }
    }

    let mut selected_token: Option<&str> = None;
    let mut evidence_key = "negotiated-port-speed";
    let mut unavailable_reason: Option<String> = None;
    if let Some(token) = negotiated.and_then(json_string) {
        if local_name(token) != "SPEED_UNKNOWN" {
            selected_token = Some(token);
        } else {
            unavailable_reason = Some("negotiated operational speed is SPEED_UNKNOWN".to_string());
        }
    }
    if selected_token.is_none() {
        if let (Some(token), Some(false)) =
            (forced.and_then(json_string), json_bool(auto_negotiate))
        {
            // OpenConfig establishes that a forced port-speed is operational
            // only when auto-negotiation is disabled.
            selected_token = Some(token);
            evidence_key = "port-speed+auto-negotiate=false";
        } else if unavailable_reason.is_none()
            && (forced.is_some() || auto_negotiate.is_some() || negotiated.is_some())
        {
            unavailable_reason = Some(
                "operational speed is not positively established (negotiated speed absent/unknown and forced-speed prerequisites incomplete)"
                    .to_string(),
            );
        }
    }

    if let Some(token) = selected_token {
        match speed_token_bps(token) {
            Some(value) => extraction.samples.push(make_sample(
                update,
                InterfaceMetric::OperationalSpeed,
                interface_name,
                value,
                evidence_key,
                None,
            )),
            None => extraction.issues.push(MetricIssue {
                metric_id: Some(InterfaceMetric::OperationalSpeed.id().to_string()),
                state: MetricValueState::UnsupportedMetric,
                reason: format!("unmapped or foreign operational speed identity '{token}'"),
                path: update.path.clone(),
            }),
        }
    } else if let Some(reason) = unavailable_reason {
        extraction.issues.push(MetricIssue {
            metric_id: Some(InterfaceMetric::OperationalSpeed.id().to_string()),
            state: MetricValueState::ExplicitlyUnavailable,
            reason,
            path: update.path.clone(),
        });
    }
}

/// Extract positively mapped interface metric samples from one production
/// telemetry update. Missing leaves produce no sample at all; they are never
/// coerced to zero. Unsupported native paths likewise produce no samples.
pub fn extract_interface_metrics(update: &TelemetryUpdate) -> MetricExtraction {
    let mut extraction = MetricExtraction {
        samples: Vec::new(),
        issues: Vec::new(),
        interface_name: None,
        unsupported_subject: false,
    };
    if update.is_delete {
        // Metric withdrawal projection is deliberately conservative in this
        // slice: the tombstone remains raw evidence, but we do not fabricate a
        // fresh zero or a rate across withdrawal.
        return extraction;
    }
    let profile = path_profile(&update.path);
    if profile == PathProfile::Unsupported {
        if matches!(
            update.classify(),
            crate::telemetry::TelemetryEvent::InterfaceStats { .. }
        ) {
            extraction.interface_name = path_interface_name(&update.path);
            extraction.unsupported_subject = true;
            extraction.issues.push(MetricIssue {
                metric_id: None,
                state: MetricValueState::UnsupportedMetric,
                reason: "interface counter path is not a positively supported OI-3 OpenConfig/SR Linux typed metric subject; legacy compatibility evidence remains separate and untyped".to_string(),
                path: update.path.clone(),
            });
        }
        return extraction;
    }
    let structured = structured_interface_identity(update);
    let flat_name = path_interface_name(&update.path);
    let (structured_name, structured_subinterface) = match structured {
        Ok(v) => v,
        Err(reason) => {
            extraction.issues.push(MetricIssue {
                metric_id: None,
                state: MetricValueState::InvalidRepresentation,
                reason,
                path: update.path.clone(),
            });
            return extraction;
        }
    };
    let interface_name = match (structured_name, flat_name) {
        (Some(structured), Some(flat)) if structured != flat => {
            extraction.issues.push(MetricIssue {
                metric_id: None,
                state: MetricValueState::InvalidRepresentation,
                reason: format!(
                    "structured interface identity '{structured}' conflicts with flattened path identity '{flat}'"
                ),
                path: update.path.clone(),
            });
            return extraction;
        }
        (Some(name), _) | (None, Some(name)) => name,
        (None, None) => return extraction,
    };
    extraction.interface_name = Some(interface_name.clone());
    if structured_subinterface || update.path.contains("/subinterface") {
        extraction.unsupported_subject = true;
        extraction.issues.push(MetricIssue {
            metric_id: None,
            state: MetricValueState::UnsupportedMetric,
            reason: "subinterface metric subject is structured but unsupported in the OI-3 physical-interface slice; it was not collapsed into the parent".to_string(),
            path: update.path.clone(),
        });
        return extraction;
    }

    match profile {
        PathProfile::OpenConfigInterfaceCounters | PathProfile::SrlInterfaceStatistics => {
            extract_counter_leaf_values(update, profile, &interface_name, &mut extraction);
        }
        PathProfile::OpenConfigEthernetState => {
            extract_speed(update, &interface_name, &mut extraction);
        }
        PathProfile::Unsupported => {}
    }
    if update.timestamp_ns <= 0 && !extraction.samples.is_empty() {
        extraction.issues.push(MetricIssue {
            metric_id: None,
            state: MetricValueState::InvalidRepresentation,
            reason: "metric observation has no source event timestamp".to_string(),
            path: update.path.clone(),
        });
    }
    extraction
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IntervalQualification {
    InitialBaseline,
    ValidMonotonicDelta,
    PositivelyQualifiedWrap,
    PositivelyEstablishedReset,
    UnknownDiscontinuity,
    DuplicateSample,
    LateSample,
    InvalidInterval,
    MissingSample,
    ExcessiveSamplingGap,
    TimestampReversal,
    SourceReplacement,
    StateEvicted,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IntervalStatus {
    Provisional,
    Finalized,
    Invalid,
    Unavailable,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DerivedInterval {
    pub interval_id: String,
    pub metric_id: String,
    pub interface_name: String,
    pub start_event_time_ns: u64,
    pub end_event_time_ns: u64,
    pub elapsed_ns: u64,
    pub start_value: u64,
    pub end_value: u64,
    pub delta: u128,
    pub rate: Option<f64>,
    pub rate_unit: Option<String>,
    pub qualification: IntervalQualification,
    pub status: IntervalStatus,
    pub reason: String,
    pub speed_bps: Option<u64>,
    pub utilization_ratio: Option<f64>,
    pub utilization_qualification: Option<String>,
}

impl DerivedInterval {
    pub fn finalize(&mut self) {
        if self.status == IntervalStatus::Provisional {
            self.status = IntervalStatus::Finalized;
        }
    }
}

#[derive(Clone, Debug)]
pub struct SeriesProjection {
    pub sample: Option<TypedMetricSample>,
    /// Latest finalized authoritative interval. Provisional evidence is
    /// exposed separately and must not be presented as finalized measurement.
    pub interval: Option<DerivedInterval>,
    pub provisional_interval: Option<DerivedInterval>,
    pub duplicate_count: u64,
    pub late_count: u64,
    pub invalid_interval_count: u64,
    pub eviction_count: u64,
    pub last_outcome: String,
}

#[derive(Clone, Debug)]
pub struct MetricProcessOutput {
    pub interface_name: Option<String>,
    pub projections: BTreeMap<InterfaceMetric, SeriesProjection>,
    pub issues: Vec<MetricIssue>,
    pub unsupported_subject: bool,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct InterfaceMetricProcessorConfig {
    pub enabled: bool,
    pub max_series: usize,
    pub max_samples_per_series: usize,
    pub max_reorder_ns: u64,
    pub max_interval_ns: u64,
    pub max_baseline_age_ns: u64,
    pub speed_max_age_ns: u64,
}

impl Default for InterfaceMetricProcessorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_series: 8192,
            max_samples_per_series: 32,
            max_reorder_ns: 5_000_000_000,
            max_interval_ns: 180_000_000_000,
            max_baseline_age_ns: 300_000_000_000,
            speed_max_age_ns: 86_400_000_000_000,
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SampleKey {
    event_time_ns: u64,
    fingerprint: String,
}

struct CounterSeriesState {
    continuity_domain: String,
    samples: BTreeMap<SampleKey, TypedMetricSample>,
    newest_seen_ns: u64,
    finalized_through_ns: u64,
    latest_interval: Option<DerivedInterval>,
    latest_provisional_interval: Option<DerivedInterval>,
    seen_interval_ids: std::collections::HashSet<String>,
    duplicate_count: u64,
    late_count: u64,
    invalid_interval_count: u64,
    eviction_count: u64,
    last_outcome: String,
}

impl CounterSeriesState {
    fn new(domain: String) -> Self {
        Self {
            continuity_domain: domain,
            samples: BTreeMap::new(),
            newest_seen_ns: 0,
            finalized_through_ns: 0,
            latest_interval: None,
            latest_provisional_interval: None,
            seen_interval_ids: std::collections::HashSet::new(),
            duplicate_count: 0,
            late_count: 0,
            invalid_interval_count: 0,
            eviction_count: 0,
            last_outcome: "initial".to_string(),
        }
    }

    fn reset_for_domain(&mut self, domain: String) {
        *self = Self::new(domain);
        self.last_outcome = "source_replacement_fresh_baseline".to_string();
    }
}

struct GaugeSeriesState {
    continuity_domain: String,
    newest_seen_ns: u64,
    current: Option<TypedMetricSample>,
    seen_fingerprints: std::collections::HashSet<String>,
    duplicate_count: u64,
    late_count: u64,
    last_outcome: String,
}

impl GaugeSeriesState {
    fn new(domain: String) -> Self {
        Self {
            continuity_domain: domain,
            newest_seen_ns: 0,
            current: None,
            seen_fingerprints: std::collections::HashSet::new(),
            duplicate_count: 0,
            late_count: 0,
            last_outcome: "initial".to_string(),
        }
    }
}

/// Bounded event-time metric processor. State is deliberately volatile and
/// bounded: it is not the critical receipt journal and it is not an unbounded
/// historical metrics database. A restart conservatively creates a fresh
/// continuity baseline rather than claiming cross-restart source continuity.
pub struct InterfaceMetricProcessor {
    config: InterfaceMetricProcessorConfig,
    counters: HashMap<String, CounterSeriesState>,
    gauges: HashMap<String, GaugeSeriesState>,
}

impl Default for InterfaceMetricProcessor {
    fn default() -> Self {
        Self::new(InterfaceMetricProcessorConfig::default())
    }
}

impl InterfaceMetricProcessor {
    pub fn new(config: InterfaceMetricProcessorConfig) -> Self {
        Self {
            config,
            counters: HashMap::new(),
            gauges: HashMap::new(),
        }
    }

    pub fn config(&self) -> InterfaceMetricProcessorConfig {
        self.config
    }

    pub fn active_series(&self) -> usize {
        self.counters.len() + self.gauges.len()
    }

    pub fn pending_samples(&self) -> usize {
        self.counters.values().map(|s| s.samples.len()).sum()
    }

    fn series_id(sample: &TypedMetricSample) -> String {
        format!(
            "{}\u{0}{}\u{0}{}",
            sample.target,
            sample.interface_name,
            sample.metric.id()
        )
    }

    fn enforce_series_bound(&mut self, reserving_new_series: bool) {
        let effective_limit = if reserving_new_series {
            self.config.max_series.saturating_sub(1)
        } else {
            self.config.max_series
        };
        while self.counters.len() + self.gauges.len() > effective_limit {
            // Evict the counter series with the oldest newest-observed event
            // time. This is explicit coverage loss, never silent reuse.
            if let Some((key, _)) = self
                .counters
                .iter()
                .min_by_key(|(_, state)| state.newest_seen_ns)
                .map(|(k, s)| (k.clone(), s.newest_seen_ns))
            {
                if let Some(mut state) = self.counters.remove(&key) {
                    state.eviction_count = state.eviction_count.saturating_add(1);
                    metrics::counter!("bonsai_interface_metric_series_evictions_total")
                        .increment(1);
                }
            } else if let Some(key) = self.gauges.keys().next().cloned() {
                self.gauges.remove(&key);
                metrics::counter!("bonsai_interface_metric_series_evictions_total").increment(1);
            } else {
                break;
            }
        }
    }

    fn observe_gauge(&mut self, sample: TypedMetricSample) -> SeriesProjection {
        let key = Self::series_id(&sample);
        self.enforce_series_bound(!self.gauges.contains_key(&key));
        let state = self
            .gauges
            .entry(key)
            .or_insert_with(|| GaugeSeriesState::new(sample.continuity_domain.clone()));
        let mut stale_domain = false;
        if state.continuity_domain != sample.continuity_domain {
            if state.newest_seen_ns > 0 && sample.event_time_ns < state.newest_seen_ns {
                state.late_count = state.late_count.saturating_add(1);
                state.last_outcome = "late_stale_source_domain_evidence".to_string();
                stale_domain = true;
            } else {
                *state = GaugeSeriesState::new(sample.continuity_domain.clone());
                state.last_outcome = "source_replacement_fresh_baseline".to_string();
            }
        }
        if stale_domain {
            // Preserve the replacement source as current.
        } else if state.seen_fingerprints.contains(&sample.sample_fingerprint) {
            state.duplicate_count = state.duplicate_count.saturating_add(1);
            state.last_outcome = "duplicate_sample".to_string();
        } else if sample.event_time_ns == 0 {
            state.last_outcome = "missing_event_time".to_string();
        } else if sample.event_time_ns < state.newest_seen_ns {
            state.late_count = state.late_count.saturating_add(1);
            state.last_outcome = "late_gauge_evidence_not_current".to_string();
        } else {
            state
                .seen_fingerprints
                .insert(sample.sample_fingerprint.clone());
            state.newest_seen_ns = sample.event_time_ns;
            state.current = Some(sample.clone());
            state.last_outcome = "observed".to_string();
        }
        SeriesProjection {
            sample: state.current.clone(),
            interval: None,
            provisional_interval: None,
            duplicate_count: state.duplicate_count,
            late_count: state.late_count,
            invalid_interval_count: 0,
            eviction_count: 0,
            last_outcome: state.last_outcome.clone(),
        }
    }

    fn evaluate_pair(
        &self,
        previous: &TypedMetricSample,
        current: &TypedMetricSample,
    ) -> DerivedInterval {
        let elapsed_ns = current.event_time_ns.saturating_sub(previous.event_time_ns);
        let metric = current.metric;
        let mut delta: u128 = 0;
        let mut qualification = IntervalQualification::ValidMonotonicDelta;
        let mut status = IntervalStatus::Provisional;
        let mut reason = String::new();

        if current.event_time_ns == 0 || previous.event_time_ns == 0 {
            qualification = IntervalQualification::InvalidInterval;
            status = IntervalStatus::Invalid;
            reason = "missing source event timestamp".to_string();
        } else if current.event_time_ns <= previous.event_time_ns {
            qualification = IntervalQualification::TimestampReversal;
            status = IntervalStatus::Invalid;
            reason = "interval timestamps are not strictly increasing".to_string();
        } else if elapsed_ns > self.config.max_interval_ns {
            qualification = IntervalQualification::ExcessiveSamplingGap;
            status = IntervalStatus::Invalid;
            reason = format!(
                "event-time gap {elapsed_ns} ns exceeds configured maximum {} ns",
                self.config.max_interval_ns
            );
        } else if previous.continuity_domain != current.continuity_domain {
            qualification = IntervalQualification::SourceReplacement;
            status = IntervalStatus::Invalid;
            reason = "source continuity domains differ".to_string();
        } else if previous.reset_marker.is_some()
            && current.reset_marker.is_some()
            && previous.reset_marker != current.reset_marker
        {
            qualification = IntervalQualification::PositivelyEstablishedReset;
            status = IntervalStatus::Invalid;
            reason = "positive counter-clear/discontinuity marker changed across the interval"
                .to_string();
        } else if current.value >= previous.value {
            delta = (current.value - previous.value) as u128;
        } else {
            let continuity_positive =
                previous.reset_marker.is_some() && previous.reset_marker == current.reset_marker;
            if continuity_positive && previous.width == current.width && current.width.is_some() {
                let width = current.width.expect("checked");
                if width == 64 || width == 32 {
                    let modulus = 1u128 << width;
                    delta = (modulus - previous.value as u128) + current.value as u128;
                    qualification = IntervalQualification::PositivelyQualifiedWrap;
                    reason = format!(
                        "counter decrease qualified as {width}-bit wrap because width is established, source continuity is unchanged, and the explicit counter-clear marker is unchanged"
                    );
                } else {
                    qualification = IntervalQualification::UnknownDiscontinuity;
                    status = IntervalStatus::Invalid;
                    reason = format!("unsupported counter width {width} for wrap arithmetic");
                }
            } else {
                qualification = IntervalQualification::UnknownDiscontinuity;
                status = IntervalStatus::Invalid;
                reason = "counter decreased without positive continuity evidence sufficient to distinguish wrap from reset".to_string();
            }
        }

        let rate = if status != IntervalStatus::Invalid {
            match metric {
                InterfaceMetric::ReceiveOctets | InterfaceMetric::TransmitOctets => {
                    // u128 intermediate keeps exact integer delta and bit
                    // conversion lossless. f64 is used only for the derived
                    // measurement representation.
                    Some(
                        (delta.saturating_mul(8).saturating_mul(1_000_000_000)) as f64
                            / elapsed_ns as f64,
                    )
                }
                InterfaceMetric::OperationalSpeed => None,
                _ => Some((delta.saturating_mul(1_000_000_000)) as f64 / elapsed_ns as f64),
            }
        } else {
            None
        };

        let parts = [
            "metric-interval-v1",
            metric.id(),
            &current.interface_name,
            &current.continuity_domain,
            &previous.event_time_ns.to_string(),
            &current.event_time_ns.to_string(),
            &previous.value.to_string(),
            &current.value.to_string(),
        ];
        DerivedInterval {
            interval_id: stable_hash(&parts),
            metric_id: metric.id().to_string(),
            interface_name: current.interface_name.clone(),
            start_event_time_ns: previous.event_time_ns,
            end_event_time_ns: current.event_time_ns,
            elapsed_ns,
            start_value: previous.value,
            end_value: current.value,
            delta,
            rate,
            rate_unit: metric.rate_unit().map(str::to_string),
            qualification,
            status,
            reason,
            speed_bps: None,
            utilization_ratio: None,
            utilization_qualification: None,
        }
    }

    fn speed_state_for(&self, sample: &TypedMetricSample) -> Option<&GaugeSeriesState> {
        let speed_sample = TypedMetricSample {
            metric: InterfaceMetric::OperationalSpeed,
            interface_name: sample.interface_name.clone(),
            subject_class: sample.subject_class,
            value: 0,
            width: None,
            event_time_ns: 0,
            event_time_quality: String::new(),
            continuity_domain: sample.continuity_domain.clone(),
            reset_marker: None,
            collector_id: sample.collector_id.clone(),
            plan_id: sample.plan_id.clone(),
            session_id: sample.session_id.clone(),
            source_protocol: sample.source_protocol.clone(),
            target: sample.target.clone(),
            source_path: String::new(),
            evidence_key: String::new(),
            sample_fingerprint: String::new(),
        };
        self.gauges.get(&Self::series_id(&speed_sample))
    }

    fn qualify_utilization(&self, interval: &mut DerivedInterval, sample: &TypedMetricSample) {
        if !matches!(
            sample.metric,
            InterfaceMetric::ReceiveOctets | InterfaceMetric::TransmitOctets
        ) {
            return;
        }
        let Some(speed_state) = self.speed_state_for(sample) else {
            interval.utilization_qualification = Some("operational_speed_unknown".to_string());
            return;
        };
        let Some(speed) = speed_state.current.as_ref() else {
            interval.utilization_qualification = Some("operational_speed_unknown".to_string());
            return;
        };
        if speed.continuity_domain != sample.continuity_domain {
            interval.utilization_qualification =
                Some("operational_speed_source_domain_changed".to_string());
            return;
        }
        if speed.value == 0 {
            interval.utilization_qualification = Some("operational_speed_zero_invalid".to_string());
            return;
        }
        if speed.event_time_ns > interval.start_event_time_ns
            && speed.event_time_ns <= interval.end_event_time_ns
        {
            interval.utilization_qualification =
                Some("operational_speed_changed_during_interval".to_string());
            return;
        }
        if interval
            .end_event_time_ns
            .saturating_sub(speed.event_time_ns)
            > self.config.speed_max_age_ns
        {
            interval.utilization_qualification = Some("operational_speed_stale".to_string());
            return;
        }
        if speed.event_time_ns > interval.end_event_time_ns {
            interval.utilization_qualification =
                Some("operational_speed_observed_after_interval".to_string());
            return;
        }
        let Some(rate) = interval.rate else {
            interval.utilization_qualification = Some("underlying_rate_invalid".to_string());
            return;
        };
        interval.speed_bps = Some(speed.value);
        interval.utilization_ratio = Some(rate / speed.value as f64);
        interval.utilization_qualification = Some("qualified_directional_utilization".to_string());
    }

    fn recompute_latest_interval(&mut self, key: &str) {
        let config = self.config;
        let Some(state) = self.counters.get(key) else {
            return;
        };
        let ordered: Vec<TypedMetricSample> = state.samples.values().cloned().collect();
        if ordered.len() < 2 {
            let state = self.counters.get_mut(key).expect("series present");
            state.latest_provisional_interval = None;
            if !ordered.is_empty() {
                state.last_outcome = "initial_baseline".to_string();
            }
            return;
        }

        let mut evaluated = Vec::new();
        for pair in ordered.windows(2) {
            let previous = &pair[0];
            let newest = &pair[1];
            let mut interval = self.evaluate_pair(previous, newest);
            self.qualify_utilization(&mut interval, newest);
            let finalizable = {
                let state = self.counters.get(key).expect("series present");
                state.newest_seen_ns
                    > interval
                        .end_event_time_ns
                        .saturating_add(config.max_reorder_ns)
            };
            if finalizable && interval.status == IntervalStatus::Provisional {
                interval.finalize();
            }
            evaluated.push((interval, finalizable));
        }

        let mut latest_finalized: Option<DerivedInterval> = None;
        let mut latest_provisional: Option<DerivedInterval> = None;
        let mut new_invalid = 0u64;
        {
            let state = self.counters.get_mut(key).expect("series present");
            for (interval, _) in &evaluated {
                if interval.status == IntervalStatus::Invalid
                    && state.seen_interval_ids.insert(interval.interval_id.clone())
                {
                    new_invalid = new_invalid.saturating_add(1);
                }
            }
        }
        for (interval, finalizable) in evaluated {
            if finalizable {
                if latest_finalized
                    .as_ref()
                    .is_none_or(|current| interval.end_event_time_ns >= current.end_event_time_ns)
                {
                    latest_finalized = Some(interval);
                }
            } else if latest_provisional
                .as_ref()
                .is_none_or(|current| interval.end_event_time_ns >= current.end_event_time_ns)
            {
                latest_provisional = Some(interval);
            }
        }

        let state = self.counters.get_mut(key).expect("series present");
        state.invalid_interval_count = state.invalid_interval_count.saturating_add(new_invalid);
        if let Some(interval) = latest_finalized.as_ref() {
            state.finalized_through_ns = state.finalized_through_ns.max(interval.end_event_time_ns);
        }
        state.latest_interval = latest_finalized;
        state.latest_provisional_interval = latest_provisional;
        state.last_outcome = match (&state.latest_interval, &state.latest_provisional_interval) {
            (Some(finalized), _) => {
                format!("finalized_{:?}", finalized.qualification).to_lowercase()
            }
            (None, Some(provisional)) => {
                format!("provisional_{:?}", provisional.qualification).to_lowercase()
            }
            (None, None) => "initial_baseline".to_string(),
        };
    }

    fn observe_counter(&mut self, sample: TypedMetricSample) -> SeriesProjection {
        let key = Self::series_id(&sample);
        self.enforce_series_bound(!self.counters.contains_key(&key));
        if !self.counters.contains_key(&key) {
            self.counters.insert(
                key.clone(),
                CounterSeriesState::new(sample.continuity_domain.clone()),
            );
        }
        let mut duplicate = false;
        let mut late = false;
        {
            let state = self.counters.get_mut(&key).expect("series present");
            if state.newest_seen_ns > 0
                && sample.event_time_ns > state.newest_seen_ns
                && sample.event_time_ns - state.newest_seen_ns > self.config.max_baseline_age_ns
            {
                let domain = sample.continuity_domain.clone();
                state.reset_for_domain(domain);
                state.last_outcome = "baseline_expired_fresh_baseline".to_string();
            }
            if state.continuity_domain != sample.continuity_domain {
                if state.newest_seen_ns > 0 && sample.event_time_ns < state.newest_seen_ns {
                    state.late_count = state.late_count.saturating_add(1);
                    state.last_outcome = "late_stale_source_domain_evidence".to_string();
                    late = true;
                } else {
                    state.reset_for_domain(sample.continuity_domain.clone());
                }
            }
            let sample_key = SampleKey {
                event_time_ns: sample.event_time_ns,
                fingerprint: sample.sample_fingerprint.clone(),
            };
            if late {
                // Domain-stale evidence is counted above and must not enter
                // the replacement series ordering buffer.
            } else if state
                .samples
                .values()
                .any(|existing| existing.sample_fingerprint == sample.sample_fingerprint)
            {
                state.duplicate_count = state.duplicate_count.saturating_add(1);
                state.last_outcome = "duplicate_sample".to_string();
                duplicate = true;
            } else if sample.event_time_ns == 0 {
                state.invalid_interval_count = state.invalid_interval_count.saturating_add(1);
                state.last_outcome = "missing_event_time".to_string();
            } else if state.newest_seen_ns > 0
                && sample
                    .event_time_ns
                    .saturating_add(self.config.max_reorder_ns)
                    < state.newest_seen_ns
            {
                state.late_count = state.late_count.saturating_add(1);
                state.last_outcome = "late_evidence_beyond_reorder_bound".to_string();
                late = true;
            } else {
                state.newest_seen_ns = state.newest_seen_ns.max(sample.event_time_ns);
                state.samples.insert(sample_key, sample.clone());
                while state.samples.len() > self.config.max_samples_per_series {
                    if state.samples.pop_first().is_some() {
                        state.eviction_count = state.eviction_count.saturating_add(1);
                        state.last_outcome = "sample_state_evicted_coverage_loss".to_string();
                        metrics::counter!("bonsai_interface_metric_sample_evictions_total")
                            .increment(1);
                    }
                }
            }
        }
        if !duplicate && !late {
            self.recompute_latest_interval(&key);
            // Re-check finalization of the current latest interval when the
            // newest evidence advanced but did not form a newer pair yet.
            let needs_finalization = {
                let state = self.counters.get(&key).expect("series present");
                state.latest_interval.as_ref().is_some_and(|interval| {
                    interval.status == IntervalStatus::Provisional
                        && state.newest_seen_ns
                            > interval
                                .end_event_time_ns
                                .saturating_add(self.config.max_reorder_ns)
                })
            };
            if needs_finalization {
                let state = self.counters.get_mut(&key).expect("series present");
                if let Some(interval) = state.latest_interval.as_mut() {
                    interval.finalize();
                    state.finalized_through_ns =
                        state.finalized_through_ns.max(interval.end_event_time_ns);
                    state.last_outcome = state.last_outcome.replacen("provisional", "finalized", 1);
                }
            }
        }
        let state = self.counters.get(&key).expect("series present");
        let current_sample = state
            .samples
            .iter()
            .next_back()
            .map(|(_, sample)| sample.clone());
        SeriesProjection {
            sample: current_sample,
            interval: state.latest_interval.clone(),
            provisional_interval: state.latest_provisional_interval.clone(),
            duplicate_count: state.duplicate_count,
            late_count: state.late_count,
            invalid_interval_count: state.invalid_interval_count,
            eviction_count: state.eviction_count,
            last_outcome: state.last_outcome.clone(),
        }
    }

    /// Process one production telemetry update. Extraction and processing are
    /// intentionally fused at the graph-writer boundary so tests exercise the
    /// same semantics as production rather than an isolated calculator.
    pub fn process_update(&mut self, update: &TelemetryUpdate) -> MetricProcessOutput {
        let extraction = extract_interface_metrics(update);
        if !self.config.enabled || self.config.max_series == 0 {
            return MetricProcessOutput {
                interface_name: extraction.interface_name,
                projections: BTreeMap::new(),
                issues: Vec::new(),
                unsupported_subject: extraction.unsupported_subject,
            };
        }
        let mut output = MetricProcessOutput {
            interface_name: extraction.interface_name.clone(),
            projections: BTreeMap::new(),
            issues: extraction.issues.clone(),
            unsupported_subject: extraction.unsupported_subject,
        };
        for sample in extraction.samples {
            let metric = sample.metric;
            let projection = if sample.metric.kind() == MetricKind::Gauge {
                self.observe_gauge(sample)
            } else {
                self.observe_counter(sample)
            };
            output.projections.insert(metric, projection);
        }
        metrics::gauge!("bonsai_interface_metric_active_series").set(self.active_series() as f64);
        metrics::gauge!("bonsai_interface_metric_pending_samples")
            .set(self.pending_samples() as f64);
        output
    }

    /// Direct deterministic replay helper used by regression tests. It feeds
    /// the same production extraction/processor path for a supplied arrival
    /// order and snapshots the resulting interval identities/statuses. It does
    /// not bypass extraction.
    pub fn replay_result_identity(
        updates: &[TelemetryUpdate],
    ) -> BTreeMap<String, (String, String, String)> {
        let mut processor = Self::default();
        for update in updates {
            processor.process_update(update);
        }
        let mut out = BTreeMap::new();
        for (key, state) in &processor.counters {
            let interval = state.latest_interval.as_ref().map(|interval| {
                (
                    interval.interval_id.clone(),
                    format!("{:?}", interval.status),
                    format!("{:?}", interval.qualification),
                )
            });
            if let Some(identity) = interval {
                out.insert(key.clone(), identity);
            }
        }
        out
    }
}

// ── Versioned graph/API evidence projection ─────────────────────────────────

fn sample_json(sample: &TypedMetricSample, projection: &SeriesProjection) -> JsonValue {
    serde_json::json!({
        "metric_id": sample.metric.id(),
        "schema_version": INTERFACE_METRICS_SCHEMA_VERSION,
        "kind": sample.metric.kind(),
        "unit": sample.metric.unit(),
        "direction": sample.metric.direction(),
        "width": sample.width,
        "subject": {
            "interface": sample.interface_name,
            "class": sample.subject_class,
        },
        "value": sample.value.to_string(),
        "value_state": "observed",
        "event_time_ns": sample.event_time_ns.to_string(),
        "event_time_quality": sample.event_time_quality,
        "receipt_time": "not_available_on_metric_path",
        "position": {
            "sample_fingerprint": sample.sample_fingerprint,
            "observation_identity": sample.observation_identity(),
        },
        "continuity_domain": sample.continuity_domain,
        "reset_marker": sample.reset_marker.as_ref(),
        "source": {
            "target": sample.target,
            "collector_id": sample.collector_id,
            "plan_id": sample.plan_id,
            "session_id": sample.session_id,
            "protocol": sample.source_protocol,
            "path": sample.source_path,
            "evidence_key": sample.evidence_key,
        },
        "lifecycle": "current",
        "coverage": "observed_partial_coverage_unknown",
        "duplicate_count": projection.duplicate_count.to_string(),
        "late_count": projection.late_count.to_string(),
        "invalid_interval_count": projection.invalid_interval_count.to_string(),
        "eviction_count": projection.eviction_count.to_string(),
        "last_outcome": projection.last_outcome,
    })
}

fn interval_json(interval: &DerivedInterval) -> JsonValue {
    serde_json::json!({
        "interval_id": interval.interval_id,
        "metric_id": interval.metric_id,
        "interface": interval.interface_name,
        "start_event_time_ns": interval.start_event_time_ns.to_string(),
        "end_event_time_ns": interval.end_event_time_ns.to_string(),
        "elapsed_ns": interval.elapsed_ns.to_string(),
        "start_value": interval.start_value.to_string(),
        "end_value": interval.end_value.to_string(),
        "delta": interval.delta.to_string(),
        "rate": interval.rate,
        "rate_unit": interval.rate_unit,
        "qualification": interval.qualification,
        "status": interval.status,
        "reason": interval.reason,
        "speed_bps": interval.speed_bps.map(|v| v.to_string()),
        "utilization_ratio": interval.utilization_ratio,
        "utilization_qualification": interval.utilization_qualification,
    })
}

fn parse_json_u64(value: Option<&JsonValue>) -> u64 {
    value
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

fn empty_interface_metrics_state() -> JsonValue {
    serde_json::json!({
        "schema_version": INTERFACE_METRICS_SCHEMA_VERSION,
        "metrics": {},
        "intervals": {},
        "provisional_intervals": {},
        "issues": [],
        "unsupported_subject": false,
        "ordering_policy": {
            "kind": "bounded_same_source_event_time_reorder",
            "max_reorder_ns": InterfaceMetricProcessorConfig::default().max_reorder_ns.to_string(),
            "max_interval_ns": InterfaceMetricProcessorConfig::default().max_interval_ns.to_string(),
            "finalization": "same-series newest event time strictly beyond interval end plus max_reorder_ns",
            "not_a_global_completeness_watermark": true,
        }
    })
}

/// Merge one processor output into the versioned per-interface evidence JSON.
/// Integers that must survive browser/JavaScript consumers are strings. A
/// partial update touches only the metrics present in `output`; absent metrics
/// retain their prior observation timestamps and lifecycle.
pub fn merge_metric_output_json(existing: Option<&str>, output: &MetricProcessOutput) -> String {
    let mut state = existing
        .and_then(|raw| serde_json::from_str::<JsonValue>(raw).ok())
        .filter(|value| {
            value.get("schema_version").and_then(|v| v.as_u64())
                == Some(INTERFACE_METRICS_SCHEMA_VERSION as u64)
        })
        .unwrap_or_else(empty_interface_metrics_state);
    if state.get("metrics").and_then(|v| v.as_object()).is_none() {
        state["metrics"] = serde_json::json!({});
    }
    if state.get("intervals").and_then(|v| v.as_object()).is_none() {
        state["intervals"] = serde_json::json!({});
    }
    if state
        .get("provisional_intervals")
        .and_then(|v| v.as_object())
        .is_none()
    {
        state["provisional_intervals"] = serde_json::json!({});
    }

    for (metric, projection) in &output.projections {
        let metric_id = metric.id();
        if let Some(sample) = projection.sample.as_ref() {
            let replace = state["metrics"][metric_id]
                .get("event_time_ns")
                .map(|v| parse_json_u64(Some(v)) <= sample.event_time_ns)
                .unwrap_or(true);
            if replace {
                state["metrics"][metric_id] = sample_json(sample, projection);
            }
        }
        if let Some(interval) = projection.interval.as_ref() {
            let replace = state["intervals"][metric_id]
                .get("end_event_time_ns")
                .map(|v| parse_json_u64(Some(v)) <= interval.end_event_time_ns)
                .unwrap_or(true);
            if replace {
                state["intervals"][metric_id] = interval_json(interval);
            }
            // Once an authoritative interval exists, stale provisional data
            // for the same measurement generation must not linger as current.
            state["provisional_intervals"][metric_id] = JsonValue::Null;
        }
        if let Some(interval) = projection.provisional_interval.as_ref() {
            let replace = state["provisional_intervals"][metric_id]
                .get("end_event_time_ns")
                .map(|v| parse_json_u64(Some(v)) <= interval.end_event_time_ns)
                .unwrap_or(true);
            if replace {
                state["provisional_intervals"][metric_id] = interval_json(interval);
            }
        }
    }

    if !output.issues.is_empty() {
        let mut issues = state
            .get("issues")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for issue in &output.issues {
            issues.push(serde_json::json!({
                "metric_id": issue.metric_id,
                "state": issue.state,
                "reason": issue.reason,
                "path": issue.path,
            }));
        }
        let len = issues.len();
        if len > 32 {
            issues = issues.into_iter().skip(len - 32).collect();
        }
        state["issues"] = JsonValue::Array(issues);
    }
    if output.unsupported_subject {
        state["unsupported_subject"] = JsonValue::Bool(true);
    }
    state.to_string()
}

#[cfg(test)]
mod test_projection_helpers {
    use super::*;

    #[test]
    fn merge_does_not_replace_newer_metric_with_late_sample() {
        let update = TelemetryUpdate {
            plan_id: "p".into(),
            session_id: "s".into(),
            source_protocol: "gnmi".into(),
            gnmi_path: vec![],
            is_delete: false,
            collector_id: "c".into(),
            target: "d".into(),
            vendor: String::new(),
            hostname: String::new(),
            role: String::new(),
            site: String::new(),
            timestamp_ns: 10,
            path: "interfaces/interface[name=eth0]/state/counters".into(),
            value: serde_json::json!({"in-octets": 100}),
            critical_observation: None,
        };
        let mut processor = InterfaceMetricProcessor::default();
        let newer = processor.process_update(&update);
        let merged = merge_metric_output_json(None, &newer);
        assert!(merged.contains("\"event_time_ns\":\"10\""));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn latest_interval(projection: &SeriesProjection) -> DerivedInterval {
        projection
            .interval
            .clone()
            .or_else(|| projection.provisional_interval.clone())
            .expect("test expects a derived interval")
    }

    fn update(path: &str, value: JsonValue, ts: i64, session: &str) -> TelemetryUpdate {
        TelemetryUpdate {
            plan_id: "plan".into(),
            session_id: session.into(),
            source_protocol: "gnmi".into(),
            gnmi_path: Vec::new(),
            is_delete: false,
            collector_id: "collector-a".into(),
            target: "10.0.0.1:57400".into(),
            vendor: "nokia_srl".into(),
            hostname: "dut".into(),
            role: String::new(),
            site: String::new(),
            timestamp_ns: ts,
            path: path.into(),
            value,
            critical_observation: None,
        }
    }

    fn oc(ts: i64, in_octets: u64, session: &str) -> TelemetryUpdate {
        update(
            "interfaces/interface[name=Ethernet1]/state/counters",
            json!({"in-octets": in_octets, "last-clear": 100u64}),
            ts,
            session,
        )
    }

    #[test]
    fn unsigned_full_range_is_lossless() {
        for value in [
            0u64,
            1,
            4_294_967_295,
            9_223_372_036_854_775_807,
            9_223_372_036_854_775_808,
            u64::MAX,
        ] {
            let extraction = extract_interface_metrics(&oc(1, value, "s"));
            assert_eq!(extraction.samples[0].value, value);
        }
    }

    #[test]
    fn invalid_or_negative_values_are_not_zero() {
        for value in [json!(-1), json!("-1"), json!("junk"), json!(1.5)] {
            let u = update(
                "interfaces/interface[name=Ethernet1]/state/counters",
                json!({"in-octets": value}),
                1,
                "s",
            );
            let extraction = extract_interface_metrics(&u);
            assert!(extraction.samples.is_empty());
            assert_eq!(
                extraction.issues[0].state,
                MetricValueState::InvalidRepresentation
            );
        }
    }

    #[test]
    fn valid_monotonic_rate_uses_actual_event_time() {
        let mut p = InterfaceMetricProcessor::default();
        p.process_update(&oc(1_000_000_000, 1_000, "s"));
        let out = p.process_update(&oc(3_500_000_000, 3_500, "s"));
        let interval = latest_interval(&out.projections[&InterfaceMetric::ReceiveOctets]);
        assert_eq!(interval.delta, 2_500);
        assert_eq!(interval.elapsed_ns, 2_500_000_000);
        assert!((interval.rate.unwrap() - 8_000.0).abs() < 0.001);
        assert_eq!(
            interval.qualification,
            IntervalQualification::ValidMonotonicDelta
        );
    }

    #[test]
    fn exact_duplicates_do_not_create_duplicate_intervals() {
        let mut p = InterfaceMetricProcessor::default();
        p.process_update(&oc(1, 100, "s"));
        p.process_update(&oc(2, 200, "s"));
        let before =
            InterfaceMetricProcessor::replay_result_identity(&[oc(1, 100, "s"), oc(2, 200, "s")]);
        let after = InterfaceMetricProcessor::replay_result_identity(&[
            oc(1, 100, "s"),
            oc(2, 200, "s"),
            oc(2, 200, "s"),
            oc(1, 100, "s"),
        ]);
        assert_eq!(before, after);
    }

    #[test]
    fn decrease_without_positive_continuity_is_unknown_discontinuity() {
        let mut p = InterfaceMetricProcessor::default();
        p.process_update(&update(
            "/interface[name=ethernet-1/1]/statistics",
            json!({"in-octets": 1000}),
            1_000_000_000,
            "s",
        ));
        let out = p.process_update(&update(
            "/interface[name=ethernet-1/1]/statistics",
            json!({"in-octets": 10}),
            2_000_000_000,
            "s",
        ));
        let interval = latest_interval(&out.projections[&InterfaceMetric::ReceiveOctets]);
        assert_eq!(
            interval.qualification,
            IntervalQualification::UnknownDiscontinuity
        );
        assert!(interval.rate.is_none());
    }

    #[test]
    fn unchanged_last_clear_and_width_qualify_wrap() {
        let mut p = InterfaceMetricProcessor::default();
        let marker = "2026-01-01T00:00:00Z";
        p.process_update(&update(
            "/interface[name=ethernet-1/1]/statistics",
            json!({"in-octets": (u64::MAX - 10).to_string(), "last-clear": marker}),
            1_000_000_000,
            "s",
        ));
        let out = p.process_update(&update(
            "/interface[name=ethernet-1/1]/statistics",
            json!({"in-octets": 10, "last-clear": marker}),
            2_000_000_000,
            "s",
        ));
        let interval = latest_interval(&out.projections[&InterfaceMetric::ReceiveOctets]);
        assert_eq!(
            interval.qualification,
            IntervalQualification::PositivelyQualifiedWrap
        );
        assert_eq!(interval.delta, 21);
        assert_eq!(interval.rate, Some(168.0));
    }

    #[test]
    fn shuffled_replay_within_bound_is_deterministic() {
        let a = oc(1_000_000_000, 100, "s");
        let b = oc(2_000_000_000, 200, "s");
        let c = oc(3_000_000_000, 300, "s");
        let original =
            InterfaceMetricProcessor::replay_result_identity(&[a.clone(), b.clone(), c.clone()]);
        let shuffled =
            InterfaceMetricProcessor::replay_result_identity(&[c.clone(), a.clone(), b.clone()]);
        assert_eq!(original, shuffled);
    }

    #[test]
    fn speed_and_directional_utilization_are_independent() {
        let mut p = InterfaceMetricProcessor::default();
        p.process_update(&update(
            "/interfaces/interface[name=Ethernet1]/ethernet/state",
            json!({"negotiated-port-speed":"SPEED_1GB"}),
            500_000_000,
            "s",
        ));
        p.process_update(&oc(1_000_000_000, 0, "s"));
        let out = p.process_update(&oc(2_000_000_000, 125_000_000, "s"));
        let interval = latest_interval(&out.projections[&InterfaceMetric::ReceiveOctets]);
        assert_eq!(interval.speed_bps, Some(1_000_000_000));
        assert!((interval.utilization_ratio.unwrap() - 1.0).abs() < 0.0001);
    }

    #[test]
    fn unsupported_native_interface_counters_are_explicitly_unsupported() {
        let extraction = extract_interface_metrics(&update(
            "/interfaces/interface[interface-name=GigabitEthernet0/0/0/0]/generic-counters",
            json!({"packets-received": 10}),
            1_000_000_000,
            "s",
        ));
        assert!(extraction.unsupported_subject);
        assert!(extraction.samples.is_empty());
        assert_eq!(
            extraction.issues[0].state,
            MetricValueState::UnsupportedMetric
        );
    }

    #[test]
    fn excessive_gap_is_invalid_not_a_rate() {
        let mut p = InterfaceMetricProcessor::default();
        p.process_update(&oc(1_000_000_000, 100, "s"));
        let out = p.process_update(&oc(200_000_000_000, 200, "s"));
        let interval = latest_interval(&out.projections[&InterfaceMetric::ReceiveOctets]);
        assert_eq!(
            interval.qualification,
            IntervalQualification::ExcessiveSamplingGap
        );
        assert_eq!(interval.status, IntervalStatus::Invalid);
        assert!(interval.rate.is_none());
    }

    #[test]
    fn session_replacement_creates_fresh_baseline() {
        let mut p = InterfaceMetricProcessor::default();
        p.process_update(&oc(1_000_000_000, 100, "s1"));
        p.process_update(&oc(2_000_000_000, 200, "s1"));
        let out = p.process_update(&oc(3_000_000_000, 10, "s2"));
        let projection = &out.projections[&InterfaceMetric::ReceiveOctets];
        assert!(projection.interval.is_none());
        assert!(projection.provisional_interval.is_none());
        assert_eq!(projection.last_outcome, "initial_baseline");
    }

    #[test]
    fn series_bound_is_enforced() {
        let mut config = InterfaceMetricProcessorConfig::default();
        config.max_series = 1;
        let mut p = InterfaceMetricProcessor::new(config);
        p.process_update(&oc(1_000_000_000, 100, "s"));
        let mut other = oc(1_000_000_000, 100, "s");
        other.path = "/interfaces/interface[name=Ethernet2]/state/counters".into();
        p.process_update(&other);
        assert!(p.active_series() <= 1);
    }
}
