//! OI-3 / BN-025-02 / BN-026-04 — typed interface metric intelligence.
//!
//! This module is intentionally narrower than a stream processor. It implements
//! the production physical-interface counter/speed slice only: exact structured
//! OpenConfig/SR Linux path qualification, lossless `u64` values, canonical
//! scoped-subject identity, verified acquisition-authority ordering, bounded
//! same-source event-time reordering, explicit lifecycle invalidation,
//! reset/wrap qualification and directional rate/utilization calculation.
//!
//! Flattened-only telemetry remains legacy compatibility input to the graph
//! writer. It is not promoted to authoritative typed measurement state unless
//! structured gNMI evidence and core-qualified acquisition authority are both
//! present.

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use crate::telemetry::{MetricAuthorityMetadata, TelemetryUpdate};

pub const INTERFACE_METRICS_SCHEMA_VERSION: u32 = 2;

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

    fn counters() -> [Self; 8] {
        [
            Self::ReceiveOctets,
            Self::TransmitOctets,
            Self::ReceivePackets,
            Self::TransmitPackets,
            Self::ReceiveErrors,
            Self::TransmitErrors,
            Self::ReceiveDiscards,
            Self::TransmitDiscards,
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
    AuthorityUnverified,
    AmbiguousEvidence,
    CollectionDiscontinuity,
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
    /// Acquisition-continuity domain. This is an authority/session identity,
    /// not a device timestamp and not merely a management address.
    pub continuity_domain: String,
    pub reset_marker: Option<String>,
    pub collector_id: String,
    pub plan_id: String,
    pub session_id: String,
    pub source_protocol: String,
    pub target: String,
    pub source_path: String,
    pub evidence_key: String,
    /// Raw evidence representation fingerprint.
    pub sample_fingerprint: String,
    /// Canonical semantic fingerprint used for exact duplicate detection. It
    /// deliberately excludes permitted representation differences such as a
    /// module-qualified JSON alias or scalar/grouped gNMI encoding.
    pub semantic_fingerprint: String,
    /// Core-qualified canonical scoped subject and execution position. `None`
    /// means compatibility/provisional evidence only.
    pub authority: Option<MetricAuthorityMetadata>,
}

impl TypedMetricSample {
    pub fn observation_identity(&self) -> String {
        stable_hash(&[
            "metric-observation-v2",
            self.metric.id(),
            &self.canonical_subject_key(),
            &self.continuity_domain,
            &self.interface_name,
            &self.event_time_ns.to_string(),
            &self.value.to_string(),
            &self.sample_fingerprint,
        ])
    }

    pub fn canonical_subject_key(&self) -> String {
        self.authority
            .as_ref()
            .map(|authority| authority.canonical_subject())
            .unwrap_or_else(|| format!("unverified\0{}", self.target))
    }

    pub fn authority_rank(&self) -> Option<(u64, u64, u64, u64)> {
        self.authority.as_ref().map(|authority| authority.rank())
    }
}

/// Explicit lifecycle invalidation for one typed metric. A partial notification
/// that merely omits a leaf never produces this object; withdrawal, invalid
/// evidence, unavailable speed and positively established discontinuity do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetricInvalidation {
    pub metric: InterfaceMetric,
    pub interface_name: String,
    pub state: MetricValueState,
    pub reason: String,
    pub event_time_ns: u64,
    pub continuity_domain: String,
    pub collector_id: String,
    pub plan_id: String,
    pub session_id: String,
    pub target: String,
    pub source_path: String,
    pub authority: Option<MetricAuthorityMetadata>,
}

impl MetricInvalidation {
    pub fn canonical_subject_key(&self) -> String {
        self.authority
            .as_ref()
            .map(|authority| authority.canonical_subject())
            .unwrap_or_else(|| format!("unverified\0{}", self.target))
    }

    pub fn authority_rank(&self) -> Option<(u64, u64, u64, u64)> {
        self.authority.as_ref().map(|authority| authority.rank())
    }
}

#[derive(Clone, Debug)]
pub struct MetricExtraction {
    pub samples: Vec<TypedMetricSample>,
    pub invalidations: Vec<MetricInvalidation>,
    pub issues: Vec<MetricIssue>,
    pub interface_name: Option<String>,
    pub unsupported_subject: bool,
    /// True when only flattened/legacy evidence exists. Such input remains
    /// useful to legacy compatibility projections but is not typed authority.
    pub compatibility_only: bool,
}

fn stable_hash(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part.as_bytes());
        h.update([0x1f]);
    }
    hex::encode(h.finalize())
}

fn split_qualified(name: &str) -> (Option<&str>, &str) {
    name.split_once(':')
        .map(|(module, local)| (Some(module), local))
        .unwrap_or((None, name))
}

fn local_name(name: &str) -> &str {
    split_qualified(name).1
}

fn module_allowed(name: &str, allowed: &[&str]) -> bool {
    match split_qualified(name).0 {
        None => true,
        Some(module) => allowed.contains(&module),
    }
}

fn elem_is(elem: &crate::proto::gnmi::PathElem, local: &str, allowed_modules: &[&str]) -> bool {
    split_qualified(&elem.name).1 == local && module_allowed(&elem.name, allowed_modules)
}

fn elem_interface_name(elem: &crate::proto::gnmi::PathElem) -> Option<&str> {
    elem.key
        .get("name")
        .or_else(|| elem.key.get("interface-name"))
        .map(String::as_str)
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

/// Find exact JSON-IETF aliases for one leaf. Unknown module-qualified
/// lookalikes are ambiguous evidence, not silently stripped local names.
fn find_exact_values<'a>(
    obj: &'a JsonValue,
    leaf: &str,
    allowed_modules: &[&str],
) -> Result<Vec<(&'a str, &'a JsonValue)>, String> {
    let Some(map) = obj.as_object() else {
        return Ok(Vec::new());
    };
    let mut accepted = Vec::new();
    let mut foreign = Vec::new();
    for (key, value) in map {
        if local_name(key) != leaf {
            continue;
        }
        if module_allowed(key, allowed_modules) {
            accepted.push((key.as_str(), value));
        } else {
            foreign.push(key.as_str());
        }
    }
    if !foreign.is_empty() {
        return Err(format!(
            "foreign-module lookalike alias(es) for '{leaf}': {}",
            foreign.join(",")
        ));
    }
    if accepted.len() > 1 {
        return Err(format!(
            "conflicting module-qualified aliases for '{leaf}' in one observation"
        ));
    }
    Ok(accepted)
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

const OC_INTERFACE_MODULES: &[&str] = &["openconfig-interfaces"];
const OC_ETHERNET_MODULES: &[&str] = &["openconfig-if-ethernet"];
const SRL_INTERFACE_MODULES: &[&str] = &["srl_nokia-interfaces"];
const RESET_MARKER_LEAVES: &[&str] = &["last-clear", "discontinuity-time", "last-discontinuity"];
const SPEED_LEAVES: &[&str] = &["negotiated-port-speed", "port-speed", "auto-negotiate"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum PathProfile {
    OpenConfigInterfaceCounters,
    SrlInterfaceStatistics,
    OpenConfigEthernetState,
    Unsupported,
}

impl PathProfile {
    fn allowed_modules(self) -> &'static [&'static str] {
        match self {
            Self::OpenConfigInterfaceCounters => OC_INTERFACE_MODULES,
            Self::SrlInterfaceStatistics => SRL_INTERFACE_MODULES,
            Self::OpenConfigEthernetState => OC_ETHERNET_MODULES,
            Self::Unsupported => &[],
        }
    }
}

#[derive(Clone, Debug)]
struct StructuredMetricPath {
    profile: PathProfile,
    interface_name: String,
    leaf: Option<String>,
    metrics: Vec<InterfaceMetric>,
    subinterface: bool,
    foreign_origin: bool,
}

fn counter_metric_for_leaf(profile: PathProfile, leaf: &str) -> Option<InterfaceMetric> {
    COUNTER_MAPPINGS.iter().find_map(|mapping| {
        let expected = match profile {
            PathProfile::OpenConfigInterfaceCounters => mapping.openconfig_leaf,
            PathProfile::SrlInterfaceStatistics => mapping.srl_leaf,
            _ => return None,
        };
        (expected == leaf).then_some(mapping.metric)
    })
}

/// Classify the small exact OI-3 structured-path profile. Shape alone is not
/// enough: the origin and module qualification must also be positively
/// supported. Unsupported foreign lookalikes remain foreign evidence.
fn classify_structured_metric_path(
    path: &crate::proto::gnmi::Path,
) -> Option<StructuredMetricPath> {
    let elems = &path.elem;
    if elems.iter().any(|elem| {
        matches!(
            split_qualified(&elem.name).1,
            "subinterface" | "subinterfaces"
        )
    }) {
        let interface_name = elems
            .iter()
            .find(|elem| split_qualified(&elem.name).1 == "interface")
            .and_then(elem_interface_name)
            .unwrap_or("")
            .to_string();
        return Some(StructuredMetricPath {
            profile: PathProfile::Unsupported,
            interface_name,
            leaf: None,
            metrics: Vec::new(),
            subinterface: true,
            foreign_origin: false,
        });
    }

    // OpenConfig interfaces/interface/state/counters[/leaf].
    if matches!(elems.len(), 4 | 5)
        && elem_is(&elems[0], "interfaces", OC_INTERFACE_MODULES)
        && elem_is(&elems[1], "interface", OC_INTERFACE_MODULES)
        && elem_is(&elems[2], "state", OC_INTERFACE_MODULES)
        && elem_is(&elems[3], "counters", OC_INTERFACE_MODULES)
    {
        let interface_name = elem_interface_name(&elems[1])?.to_string();
        let leaf = elems
            .get(4)
            .map(|elem| split_qualified(&elem.name).1.to_string());
        let leaf_ok = leaf.as_deref().is_none_or(|leaf| {
            elems
                .get(4)
                .is_some_and(|elem| module_allowed(&elem.name, OC_INTERFACE_MODULES))
                && (counter_metric_for_leaf(PathProfile::OpenConfigInterfaceCounters, leaf)
                    .is_some()
                    || RESET_MARKER_LEAVES.contains(&leaf))
        });
        if elems.len() == 5 && !leaf_ok {
            return None;
        }
        let metrics = if elems.len() == 4 {
            InterfaceMetric::counters().to_vec()
        } else {
            leaf.as_deref()
                .and_then(|leaf| {
                    counter_metric_for_leaf(PathProfile::OpenConfigInterfaceCounters, leaf)
                })
                .into_iter()
                .collect()
        };
        return Some(StructuredMetricPath {
            profile: PathProfile::OpenConfigInterfaceCounters,
            interface_name,
            leaf,
            metrics,
            subinterface: false,
            foreign_origin: !path.origin.is_empty() && path.origin != "openconfig",
        });
    }

    // OpenConfig interfaces/interface/ethernet/state[/speed-leaf].
    if matches!(elems.len(), 4 | 5)
        && elem_is(&elems[0], "interfaces", OC_INTERFACE_MODULES)
        && elem_is(&elems[1], "interface", OC_INTERFACE_MODULES)
        && elem_is(&elems[2], "ethernet", OC_ETHERNET_MODULES)
        && elem_is(&elems[3], "state", OC_ETHERNET_MODULES)
    {
        let interface_name = elem_interface_name(&elems[1])?.to_string();
        let leaf = elems
            .get(4)
            .map(|elem| split_qualified(&elem.name).1.to_string());
        if let Some(leaf) = leaf.as_deref() {
            let elem = elems.get(4).expect("leaf checked");
            if !module_allowed(&elem.name, OC_ETHERNET_MODULES) || !SPEED_LEAVES.contains(&leaf) {
                return None;
            }
        }
        return Some(StructuredMetricPath {
            profile: PathProfile::OpenConfigEthernetState,
            interface_name,
            leaf,
            metrics: vec![InterfaceMetric::OperationalSpeed],
            subinterface: false,
            foreign_origin: !path.origin.is_empty() && path.origin != "openconfig",
        });
    }

    // SR Linux interface/statistics[/leaf]. The first element is commonly
    // module-qualified as srl_nokia-interfaces:interface; later elements may
    // be unqualified or carry the same module.
    if matches!(elems.len(), 2 | 3)
        && path.origin.is_empty()
        && elem_is(&elems[0], "interface", SRL_INTERFACE_MODULES)
        && elem_is(&elems[1], "statistics", SRL_INTERFACE_MODULES)
    {
        let interface_name = elem_interface_name(&elems[0])?.to_string();
        let leaf = elems
            .get(2)
            .map(|elem| split_qualified(&elem.name).1.to_string());
        if let Some(leaf) = leaf.as_deref() {
            let elem = elems.get(2).expect("leaf checked");
            if !module_allowed(&elem.name, SRL_INTERFACE_MODULES)
                || (counter_metric_for_leaf(PathProfile::SrlInterfaceStatistics, leaf).is_none()
                    && !RESET_MARKER_LEAVES.contains(&leaf))
            {
                return None;
            }
        }
        let metrics = if elems.len() == 2 {
            InterfaceMetric::counters().to_vec()
        } else {
            leaf.as_deref()
                .and_then(|leaf| counter_metric_for_leaf(PathProfile::SrlInterfaceStatistics, leaf))
                .into_iter()
                .collect()
        };
        return Some(StructuredMetricPath {
            profile: PathProfile::SrlInterfaceStatistics,
            interface_name,
            leaf,
            metrics,
            subinterface: false,
            foreign_origin: false,
        });
    }

    None
}

fn structured_interface_identity(
    update: &TelemetryUpdate,
) -> Result<(Option<String>, bool), String> {
    let mut names = std::collections::BTreeSet::new();
    let mut subinterface = false;
    for path in &update.gnmi_path {
        for elem in &path.elem {
            match local_name(&elem.name) {
                "interface" => {
                    if let Some(name) = elem_interface_name(elem) {
                        names.insert(name.to_string());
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

fn event_time_quality(timestamp_ns: u64) -> String {
    if timestamp_ns > 0 {
        "source_reported_unverified".to_string()
    } else {
        "missing".to_string()
    }
}

fn continuity_domain(
    update: &TelemetryUpdate,
    authority: Option<&MetricAuthorityMetadata>,
) -> String {
    if let Some(authority) = authority {
        return stable_hash(&[
            "metric-continuity-v2",
            &authority.scope,
            &authority.device_identity,
            &authority.collector_id,
            &update.plan_id,
            &update.session_id,
            &authority.authority_epoch.to_string(),
            &authority.authority_instance.to_string(),
            &authority.collector_session_generation.to_string(),
            &authority.execution_generation.to_string(),
        ]);
    }
    stable_hash(&[
        "metric-continuity-unverified-v1",
        &update.target,
        &update.collector_id,
        &update.plan_id,
        &update.session_id,
    ])
}

fn reset_marker_from_value(
    update: &TelemetryUpdate,
    profile: PathProfile,
    structured_leafs: &BTreeMap<String, usize>,
    extraction: &mut MetricExtraction,
) -> Option<String> {
    let mut parts = Vec::new();
    let Some(obj) = update.value.as_object() else {
        return None;
    };
    for key in RESET_MARKER_LEAVES {
        match find_exact_values(&update.value, key, profile.allowed_modules()) {
            Ok(values) => {
                if values.is_empty() {
                    continue;
                }
                if !structured_leafs.contains_key(*key) {
                    extraction.issues.push(MetricIssue {
                        metric_id: None,
                        state: MetricValueState::InvalidRepresentation,
                        reason: format!(
                            "reset/discontinuity marker '{key}' lacks a corresponding structured leaf path"
                        ),
                        path: update.path.clone(),
                    });
                    continue;
                }
                for (evidence_key, marker) in values {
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
                    } else {
                        extraction.issues.push(MetricIssue {
                            metric_id: None,
                            state: MetricValueState::InvalidRepresentation,
                            reason: format!("reset/discontinuity marker '{key}' is not a nonempty string or unsigned integer"),
                            path: update.path.clone(),
                        });
                    }
                }
            }
            Err(reason) => extraction.issues.push(MetricIssue {
                metric_id: None,
                state: MetricValueState::InvalidRepresentation,
                reason,
                path: update.path.clone(),
            }),
        }
    }
    let _ = obj;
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
    let authority = update.metric_authority.clone();
    let domain = continuity_domain(update, authority.as_ref());
    let event_time_ns = u64::try_from(update.timestamp_ns).unwrap_or(0);
    let canonical_subject = authority
        .as_ref()
        .map(|authority| authority.canonical_subject())
        .unwrap_or_else(|| format!("unverified\0{}", update.target));
    let semantic_fingerprint = stable_hash(&[
        "metric-semantic-v2",
        metric.id(),
        &canonical_subject,
        interface_name,
        &domain,
        &event_time_ns.to_string(),
        &value.to_string(),
        evidence_key,
        reset_marker.as_deref().unwrap_or(""),
    ]);
    let fingerprint = stable_hash(&[
        "metric-sample-v2",
        &semantic_fingerprint,
        &update.path,
        &update.timestamp_ns.to_string(),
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
        semantic_fingerprint,
        authority,
    }
}

fn make_invalidation(
    update: &TelemetryUpdate,
    metric: InterfaceMetric,
    interface_name: &str,
    state: MetricValueState,
    reason: impl Into<String>,
) -> MetricInvalidation {
    let authority = update.metric_authority.clone();
    MetricInvalidation {
        metric,
        interface_name: interface_name.to_string(),
        state,
        reason: reason.into(),
        event_time_ns: u64::try_from(update.timestamp_ns).unwrap_or(0),
        continuity_domain: continuity_domain(update, authority.as_ref()),
        collector_id: update.collector_id.clone(),
        plan_id: update.plan_id.clone(),
        session_id: update.session_id.clone(),
        target: update.target.clone(),
        source_path: update.path.clone(),
        authority,
    }
}

fn push_issue_and_invalidation(
    update: &TelemetryUpdate,
    extraction: &mut MetricExtraction,
    metric: InterfaceMetric,
    interface_name: &str,
    state: MetricValueState,
    reason: impl Into<String>,
) {
    let reason = reason.into();
    extraction.issues.push(MetricIssue {
        metric_id: Some(metric.id().to_string()),
        state,
        reason: reason.clone(),
        path: update.path.clone(),
    });
    extraction.invalidations.push(make_invalidation(
        update,
        metric,
        interface_name,
        state,
        reason,
    ));
}

fn scalar_leaf(path: &str) -> Option<&str> {
    path.rsplit('/').next().filter(|leaf| !leaf.is_empty())
}

fn extract_counter_leaf_values(
    update: &TelemetryUpdate,
    profile: PathProfile,
    interface_name: &str,
    metric_bindings: &BTreeMap<InterfaceMetric, String>,
    structured_leafs: &BTreeMap<String, usize>,
    extraction: &mut MetricExtraction,
) {
    let reset_marker = reset_marker_from_value(update, profile, structured_leafs, extraction);
    for mapping in COUNTER_MAPPINGS {
        let leaf = match profile {
            PathProfile::OpenConfigInterfaceCounters => mapping.openconfig_leaf,
            PathProfile::SrlInterfaceStatistics => mapping.srl_leaf,
            _ => continue,
        };
        if !metric_bindings.contains_key(&mapping.metric) {
            // A value-shaped leaf without its own structured leaf path cannot
            // be promoted by an unrelated structured path.
            if update.value.is_object()
                && !find_exact_values(&update.value, leaf, profile.allowed_modules())
                    .unwrap_or_default()
                    .is_empty()
            {
                extraction.issues.push(MetricIssue {
                    metric_id: Some(mapping.metric.id().to_string()),
                    state: MetricValueState::InvalidRepresentation,
                    reason: format!(
                        "counter leaf '{leaf}' is present in the value but lacks a corresponding positively qualified structured leaf path"
                    ),
                    path: update.path.clone(),
                });
            }
            continue;
        }

        let candidates = if update.value.is_object() {
            match find_exact_values(&update.value, leaf, profile.allowed_modules()) {
                Ok(values) => values,
                Err(reason) => {
                    push_issue_and_invalidation(
                        update,
                        extraction,
                        mapping.metric,
                        interface_name,
                        MetricValueState::InvalidRepresentation,
                        reason,
                    );
                    continue;
                }
            }
        } else if scalar_leaf(&update.path).is_some_and(|scalar| local_name(scalar) == leaf) {
            vec![(leaf, &update.value)]
        } else {
            Vec::new()
        };
        if candidates.is_empty() {
            extraction.issues.push(MetricIssue {
                metric_id: Some(mapping.metric.id().to_string()),
                state: MetricValueState::InvalidRepresentation,
                reason: format!(
                    "structured leaf '{leaf}' is present but the grouped value has no exactly matching leaf value"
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
                local_name(evidence_key),
                reset_marker.clone(),
            )),
            Err(reason) => push_issue_and_invalidation(
                update,
                extraction,
                mapping.metric,
                interface_name,
                MetricValueState::InvalidRepresentation,
                reason,
            ),
        }
    }
}

fn speed_token_bps(token: &str) -> Result<Option<u64>, ()> {
    let (module, local) = split_qualified(token);
    if !module.is_none_or(|module| module == "openconfig-if-ethernet") {
        return Err(());
    }
    let mbps: u64 = match local {
        "SPEED_10MB" => 10,
        "SPEED_100MB" => 100,
        "SPEED_1GB" => 1_000,
        "SPEED_2500MB" | "SPEED_2_5GB" => 2_500,
        "SPEED_5GB" => 5_000,
        "SPEED_10GB" => 10_000,
        "SPEED_25GB" => 25_000,
        "SPEED_40GB" => 40_000,
        "SPEED_50GB" => 50_000,
        "SPEED_100GB" => 100_000,
        "SPEED_200GB" => 200_000,
        "SPEED_400GB" => 400_000,
        "SPEED_800GB" => 800_000,
        _ => return Ok(None),
    };
    Ok(Some(mbps.saturating_mul(1_000_000)))
}

fn speed_token_is_unknown(token: &str) -> bool {
    split_qualified(token).1 == "SPEED_UNKNOWN"
}

fn json_string(value: &JsonValue) -> Option<&str> {
    value.as_str()
}

fn json_bool(value: Option<&JsonValue>) -> Option<bool> {
    value.and_then(|v| v.as_bool())
}

fn speed_value_for<'a>(
    update: &'a TelemetryUpdate,
    leaf: &str,
    bindings: &BTreeMap<String, usize>,
) -> Result<Option<&'a JsonValue>, String> {
    if update.value.is_object() {
        if !bindings.contains_key(leaf) {
            return Ok(None);
        }
        Ok(find_exact_values(&update.value, leaf, OC_ETHERNET_MODULES)?
            .first()
            .map(|(_, value)| *value))
    } else if scalar_leaf(&update.path).is_some_and(|scalar| local_name(scalar) == leaf) {
        Ok(Some(&update.value))
    } else {
        Ok(None)
    }
}

fn extract_speed(
    update: &TelemetryUpdate,
    interface_name: &str,
    structured_leafs: &BTreeMap<String, usize>,
    extraction: &mut MetricExtraction,
) {
    let negotiated = match speed_value_for(update, "negotiated-port-speed", structured_leafs) {
        Ok(value) => value,
        Err(reason) => {
            push_issue_and_invalidation(
                update,
                extraction,
                InterfaceMetric::OperationalSpeed,
                interface_name,
                MetricValueState::InvalidRepresentation,
                reason,
            );
            return;
        }
    };
    let forced = match speed_value_for(update, "port-speed", structured_leafs) {
        Ok(value) => value,
        Err(reason) => {
            push_issue_and_invalidation(
                update,
                extraction,
                InterfaceMetric::OperationalSpeed,
                interface_name,
                MetricValueState::InvalidRepresentation,
                reason,
            );
            return;
        }
    };
    let auto_negotiate = match speed_value_for(update, "auto-negotiate", structured_leafs) {
        Ok(value) => value,
        Err(reason) => {
            push_issue_and_invalidation(
                update,
                extraction,
                InterfaceMetric::OperationalSpeed,
                interface_name,
                MetricValueState::InvalidRepresentation,
                reason,
            );
            return;
        }
    };

    let mut selected_token: Option<&str> = None;
    let mut evidence_key = "negotiated-port-speed";
    let mut unavailable_reason: Option<String> = None;
    if let Some(token) = negotiated.and_then(json_string) {
        if !speed_token_is_unknown(token) {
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
            Ok(Some(value)) => extraction.samples.push(make_sample(
                update,
                InterfaceMetric::OperationalSpeed,
                interface_name,
                value,
                evidence_key,
                None,
            )),
            Ok(None) => push_issue_and_invalidation(
                update,
                extraction,
                InterfaceMetric::OperationalSpeed,
                interface_name,
                MetricValueState::UnsupportedMetric,
                format!("unmapped operational speed identity '{token}'"),
            ),
            Err(()) => push_issue_and_invalidation(
                update,
                extraction,
                InterfaceMetric::OperationalSpeed,
                interface_name,
                MetricValueState::InvalidRepresentation,
                format!("foreign-module operational speed identityref '{token}'"),
            ),
        }
    } else if let Some(reason) = unavailable_reason {
        push_issue_and_invalidation(
            update,
            extraction,
            InterfaceMetric::OperationalSpeed,
            interface_name,
            MetricValueState::ExplicitlyUnavailable,
            reason,
        );
    }
}

/// Extract positively mapped interface metric samples and lifecycle
/// invalidations from one production telemetry update. Missing leaves produce
/// no sample and no invalidation; they are never coerced to zero and never
/// destroy unrelated valid metric continuity.
pub fn extract_interface_metrics(update: &TelemetryUpdate) -> MetricExtraction {
    let mut extraction = MetricExtraction {
        samples: Vec::new(),
        invalidations: Vec::new(),
        issues: Vec::new(),
        interface_name: None,
        unsupported_subject: false,
        compatibility_only: false,
    };

    let mut structured_paths = Vec::new();
    let mut foreign_lookalike = false;
    for path in &update.gnmi_path {
        if let Some(classified) = classify_structured_metric_path(path) {
            foreign_lookalike |= classified.foreign_origin;
            structured_paths.push(classified);
        }
    }

    let classified_names = structured_paths
        .iter()
        .map(|path| path.interface_name.as_str())
        .collect::<HashSet<_>>();
    if classified_names.len() > 1 {
        extraction.issues.push(MetricIssue {
            metric_id: None,
            state: MetricValueState::InvalidRepresentation,
            reason:
                "structured metric evidence mixes multiple interface identities in one notification"
                    .to_string(),
            path: update.path.clone(),
        });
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
    if let (Some(classified), Some(structured)) =
        (classified_names.iter().next(), structured_name.as_ref())
        && *classified != structured.as_str()
    {
        extraction.issues.push(MetricIssue {
            metric_id: None,
            state: MetricValueState::InvalidRepresentation,
            reason: format!(
                "qualified metric interface identity '{classified}' conflicts with structured path identity '{structured}'"
            ),
            path: update.path.clone(),
        });
        return extraction;
    }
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

    if structured_subinterface || structured_paths.iter().any(|path| path.subinterface) {
        extraction.unsupported_subject = true;
        extraction.issues.push(MetricIssue {
            metric_id: None,
            state: MetricValueState::UnsupportedMetric,
            reason: "subinterface metric subject is structured but unsupported in the OI-3 physical-interface slice; it was not collapsed into the parent".to_string(),
            path: update.path.clone(),
        });
        return extraction;
    }

    if update.gnmi_path.is_empty() {
        extraction.compatibility_only = true;
        if matches!(
            update.classify(),
            crate::telemetry::TelemetryEvent::InterfaceStats { .. }
        ) || update.path.contains("/ethernet/state")
        {
            extraction.issues.push(MetricIssue {
                metric_id: None,
                state: MetricValueState::AuthorityUnverified,
                reason: "flattened-only interface metric evidence lacks structured gNMI path qualification; retained only as legacy compatibility evidence".to_string(),
                path: update.path.clone(),
            });
        }
        return extraction;
    }

    if structured_paths.is_empty() || foreign_lookalike {
        extraction.unsupported_subject = true;
        extraction.issues.push(MetricIssue {
            metric_id: None,
            state: MetricValueState::UnsupportedMetric,
            reason: "interface metric path is not a positively supported OI-3 OpenConfig/SR Linux structured metric subject or uses a foreign origin".to_string(),
            path: update.path.clone(),
        });
        return extraction;
    }

    let mut metric_bindings: BTreeMap<InterfaceMetric, String> = BTreeMap::new();
    let mut structured_leafs: BTreeMap<String, usize> = BTreeMap::new();
    let mut profiles = BTreeMap::new();
    for classified in &structured_paths {
        profiles.insert(classified.profile, true);
        if let Some(leaf) = classified.leaf.as_ref() {
            *structured_leafs.entry(leaf.clone()).or_insert(0) += 1;
        }
        if let Some(leaf) = classified.leaf.as_ref() {
            for metric in &classified.metrics {
                if metric.kind() == MetricKind::Counter
                    || *metric == InterfaceMetric::OperationalSpeed
                {
                    if metric_bindings.insert(*metric, leaf.clone()).is_some() {
                        extraction.issues.push(MetricIssue {
                            metric_id: Some(metric.id().to_string()),
                            state: MetricValueState::AmbiguousEvidence,
                            reason: "duplicate structured paths for one metric leaf in a single observation".to_string(),
                            path: update.path.clone(),
                        });
                    }
                }
            }
        }
    }

    if update.is_delete {
        // Deletes at a metric leaf invalidate exactly that metric. Deletes at
        // a supported counter/ethernet container invalidate the whole metric
        // family represented by that container. They never fabricate zero.
        let mut invalidated = BTreeMap::new();
        for classified in &structured_paths {
            for metric in &classified.metrics {
                invalidated.insert(*metric, true);
            }
        }
        for metric in invalidated.keys() {
            extraction.invalidations.push(make_invalidation(
                update,
                *metric,
                &interface_name,
                MetricValueState::Withdrawn,
                "explicit gNMI withdrawal invalidated the current metric observation and continuity baseline",
            ));
        }
        return extraction;
    }

    for (profile, _) in profiles {
        match profile {
            PathProfile::OpenConfigInterfaceCounters | PathProfile::SrlInterfaceStatistics => {
                extract_counter_leaf_values(
                    update,
                    profile,
                    &interface_name,
                    &metric_bindings,
                    &structured_leafs,
                    &mut extraction,
                );
            }
            PathProfile::OpenConfigEthernetState => {
                extract_speed(update, &interface_name, &structured_leafs, &mut extraction);
            }
            PathProfile::Unsupported => {}
        }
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
    AmbiguousSameTimestamp,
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
    pub authority: Option<MetricAuthorityMetadata>,
    pub canonical_subject: String,
    pub continuity_domain: String,
    pub session_id: String,
}

impl DerivedInterval {
    pub fn finalize(&mut self) {
        if self.status == IntervalStatus::Provisional {
            self.status = IntervalStatus::Finalized;
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProjectionDisposition {
    NoChange,
    ReplaceCurrent,
    InvalidateCurrent,
}

impl Default for ProjectionDisposition {
    fn default() -> Self {
        Self::NoChange
    }
}

#[derive(Clone, Debug)]
pub struct SeriesProjection {
    pub sample: Option<TypedMetricSample>,
    pub sample_disposition: ProjectionDisposition,
    /// Latest finalized authoritative interval. Provisional evidence is
    /// exposed separately and must not be presented as finalized measurement.
    pub interval: Option<DerivedInterval>,
    pub interval_disposition: ProjectionDisposition,
    pub provisional_interval: Option<DerivedInterval>,
    pub provisional_disposition: ProjectionDisposition,
    pub duplicate_count: u64,
    pub late_count: u64,
    pub invalid_interval_count: u64,
    pub eviction_count: u64,
    pub last_outcome: String,
    /// Exact lifecycle invalidation that produced an InvalidateCurrent
    /// disposition. Retaining it in the projection prevents graph merging from
    /// collapsing invalid representation, withdrawal, speed unavailability and
    /// authority suppression into one generic discontinuity.
    pub invalidation: Option<MetricInvalidation>,
    /// True for exact duplicate retries that must remain able to repair a
    /// previously lost graph projection. False for stale/late/rejected input.
    pub source_accepted: bool,
}

impl Default for SeriesProjection {
    fn default() -> Self {
        Self {
            sample: None,
            sample_disposition: ProjectionDisposition::NoChange,
            interval: None,
            interval_disposition: ProjectionDisposition::NoChange,
            provisional_interval: None,
            provisional_disposition: ProjectionDisposition::NoChange,
            duplicate_count: 0,
            late_count: 0,
            invalid_interval_count: 0,
            eviction_count: 0,
            last_outcome: "initial".to_string(),
            invalidation: None,
            source_accepted: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SeriesEvictionNotice {
    pub metric_id: String,
    pub interface_name: String,
    pub target: String,
    pub canonical_subject: String,
    pub scope: String,
    pub device_identity: String,
    pub continuity_domain: String,
    pub authority: Option<MetricAuthorityMetadata>,
    pub evicted_through_event_time_ns: u64,
    pub eviction_generation: u64,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct MetricProcessOutput {
    pub interface_name: Option<String>,
    pub projections: BTreeMap<InterfaceMetric, SeriesProjection>,
    pub issues: Vec<MetricIssue>,
    pub unsupported_subject: bool,
    pub compatibility_only: bool,
    pub eviction_notices: Vec<SeriesEvictionNotice>,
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
    pub max_duplicate_ids_per_series: usize,
    pub max_invalid_interval_ids_per_series: usize,
    /// Maximum retained undelivered series-eviction tombstones. These notices
    /// are important correctness evidence, but they are still volatile
    /// processor memory and therefore have their own explicit bound.
    pub max_pending_eviction_notices: usize,
    pub max_retained_bytes: usize,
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
            max_duplicate_ids_per_series: 64,
            max_invalid_interval_ids_per_series: 128,
            max_pending_eviction_notices: 1024,
            max_retained_bytes: 32 * 1024 * 1024,
        }
    }
}

impl InterfaceMetricProcessorConfig {
    pub fn sanitized(mut self) -> Self {
        if self.max_series > 0 {
            self.max_series = self.max_series.clamp(1, 65_536);
        }
        self.max_samples_per_series = self.max_samples_per_series.clamp(2, 256);
        self.max_duplicate_ids_per_series = self.max_duplicate_ids_per_series.clamp(2, 4096);
        self.max_invalid_interval_ids_per_series =
            self.max_invalid_interval_ids_per_series.clamp(2, 8192);
        self.max_pending_eviction_notices = self.max_pending_eviction_notices.clamp(2, 8192);
        self.max_retained_bytes = self.max_retained_bytes.clamp(64 * 1024, 512 * 1024 * 1024);
        self.max_reorder_ns = self.max_reorder_ns.min(3_600_000_000_000);
        self.max_interval_ns = self.max_interval_ns.max(1);
        self.max_baseline_age_ns = self.max_baseline_age_ns.max(1);
        self.speed_max_age_ns = self.speed_max_age_ns.max(1);
        self
    }
}

#[derive(Clone)]
struct SampleSlot {
    sample: TypedMetricSample,
    conflicted: bool,
}

#[derive(Clone)]
struct BoundedIds {
    capacity: usize,
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl BoundedIds {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(2),
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }

    fn insert(&mut self, id: String) -> bool {
        if self.set.contains(&id) {
            return false;
        }
        self.set.insert(id.clone());
        self.order.push_back(id);
        while self.order.len() > self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
        true
    }

    fn len(&self) -> usize {
        self.set.len()
    }
}

#[derive(Clone)]
struct CounterSeriesState {
    metric: InterfaceMetric,
    continuity_domain: String,
    authority_rank: (u64, u64, u64, u64),
    authority: MetricAuthorityMetadata,
    subject_key: String,
    scope: String,
    device_identity: String,
    target: String,
    collector_id: String,
    plan_id: String,
    session_id: String,
    interface_name: String,
    samples: BTreeMap<u64, SampleSlot>,
    newest_seen_ns: u64,
    finalized_through_ns: u64,
    continuity_floor_ns: u64,
    latest_interval: Option<DerivedInterval>,
    latest_provisional_interval: Option<DerivedInterval>,
    seen_invalid_interval_ids: BoundedIds,
    duplicate_ids: BoundedIds,
    duplicate_count: u64,
    late_count: u64,
    invalid_interval_count: u64,
    eviction_count: u64,
    current_sample_invalidated: bool,
    current_interval_invalidated: bool,
    lifecycle_invalidation: Option<MetricInvalidation>,
    last_outcome: String,
}

impl CounterSeriesState {
    fn new(sample: &TypedMetricSample, config: &InterfaceMetricProcessorConfig) -> Self {
        let authority = sample.authority.clone().unwrap_or_default();
        Self {
            metric: sample.metric,
            continuity_domain: sample.continuity_domain.clone(),
            authority_rank: authority.rank(),
            authority: authority.clone(),
            subject_key: sample.canonical_subject_key(),
            scope: authority.scope,
            device_identity: authority.device_identity,
            target: sample.target.clone(),
            collector_id: sample.collector_id.clone(),
            plan_id: sample.plan_id.clone(),
            session_id: sample.session_id.clone(),
            interface_name: sample.interface_name.clone(),
            samples: BTreeMap::new(),
            newest_seen_ns: 0,
            finalized_through_ns: 0,
            continuity_floor_ns: 0,
            latest_interval: None,
            latest_provisional_interval: None,
            seen_invalid_interval_ids: BoundedIds::new(config.max_invalid_interval_ids_per_series),
            duplicate_ids: BoundedIds::new(config.max_duplicate_ids_per_series),
            duplicate_count: 0,
            late_count: 0,
            invalid_interval_count: 0,
            eviction_count: 0,
            // A newly created volatile series cannot prove that persisted
            // current evidence belongs to this processor generation. Publish an
            // explicit invalidation until a fresh finalized interval exists.
            current_sample_invalidated: false,
            current_interval_invalidated: true,
            lifecycle_invalidation: None,
            last_outcome: "initial".to_string(),
        }
    }

    fn reset_for_domain(&mut self, sample: &TypedMetricSample, outcome: &str) {
        let evictions = self.eviction_count;
        let config_invalid_capacity = self.seen_invalid_interval_ids.capacity;
        let config_duplicate_capacity = self.duplicate_ids.capacity;
        let mut fresh = Self::new(
            sample,
            &InterfaceMetricProcessorConfig {
                enabled: true,
                max_series: 1,
                max_samples_per_series: 2,
                max_reorder_ns: 1,
                max_interval_ns: 1,
                max_baseline_age_ns: 1,
                speed_max_age_ns: 1,
                max_duplicate_ids_per_series: config_duplicate_capacity,
                max_invalid_interval_ids_per_series: config_invalid_capacity,
                max_pending_eviction_notices: 2,
                max_retained_bytes: 64 * 1024,
            },
        );
        fresh.eviction_count = evictions;
        fresh.current_sample_invalidated = true;
        fresh.current_interval_invalidated = true;
        fresh.last_outcome = outcome.to_string();
        *self = fresh;
    }
}

#[derive(Clone)]
struct GaugeEvidence {
    sample: Option<TypedMetricSample>,
    invalid_reason: Option<String>,
    fingerprint: String,
}

impl GaugeEvidence {
    fn bytes(&self) -> usize {
        self.sample.as_ref().map_or(128, sample_estimated_bytes)
            + self.invalid_reason.as_ref().map_or(0, |s| s.len())
    }
}

#[derive(Clone)]
struct GaugeSeriesState {
    metric: InterfaceMetric,
    continuity_domain: String,
    authority_rank: (u64, u64, u64, u64),
    authority: MetricAuthorityMetadata,
    subject_key: String,
    scope: String,
    device_identity: String,
    target: String,
    collector_id: String,
    plan_id: String,
    session_id: String,
    interface_name: String,
    evidence: BTreeMap<u64, GaugeEvidence>,
    newest_seen_ns: u64,
    duplicate_ids: BoundedIds,
    duplicate_count: u64,
    late_count: u64,
    eviction_count: u64,
    current_sample_invalidated: bool,
    lifecycle_invalidation: Option<MetricInvalidation>,
    last_outcome: String,
}

impl GaugeSeriesState {
    fn new(sample: &TypedMetricSample, config: &InterfaceMetricProcessorConfig) -> Self {
        let authority = sample.authority.clone().unwrap_or_default();
        Self {
            metric: sample.metric,
            continuity_domain: sample.continuity_domain.clone(),
            authority_rank: authority.rank(),
            authority: authority.clone(),
            subject_key: sample.canonical_subject_key(),
            scope: authority.scope,
            device_identity: authority.device_identity,
            target: sample.target.clone(),
            collector_id: sample.collector_id.clone(),
            plan_id: sample.plan_id.clone(),
            session_id: sample.session_id.clone(),
            interface_name: sample.interface_name.clone(),
            evidence: BTreeMap::new(),
            newest_seen_ns: 0,
            duplicate_ids: BoundedIds::new(config.max_duplicate_ids_per_series),
            duplicate_count: 0,
            late_count: 0,
            eviction_count: 0,
            current_sample_invalidated: false,
            lifecycle_invalidation: None,
            last_outcome: "initial".to_string(),
        }
    }

    fn reset_for_domain(&mut self, sample: &TypedMetricSample, outcome: &str) {
        let evictions = self.eviction_count;
        let duplicate_capacity = self.duplicate_ids.capacity;
        let mut fresh = Self::new(
            sample,
            &InterfaceMetricProcessorConfig {
                enabled: true,
                max_series: 1,
                max_samples_per_series: 2,
                max_reorder_ns: 1,
                max_interval_ns: 1,
                max_baseline_age_ns: 1,
                speed_max_age_ns: 1,
                max_duplicate_ids_per_series: duplicate_capacity,
                max_invalid_interval_ids_per_series: 2,
                max_pending_eviction_notices: 2,
                max_retained_bytes: 64 * 1024,
            },
        );
        fresh.eviction_count = evictions;
        fresh.current_sample_invalidated = true;
        fresh.last_outcome = outcome.to_string();
        *self = fresh;
    }

    fn current_valid_sample(&self) -> Option<TypedMetricSample> {
        self.evidence
            .iter()
            .next_back()
            .and_then(|(_, evidence)| evidence.sample.clone())
    }
}

fn sample_estimated_bytes(sample: &TypedMetricSample) -> usize {
    256 + sample.interface_name.len()
        + sample.continuity_domain.len()
        + sample.reset_marker.as_ref().map_or(0, |s| s.len())
        + sample.collector_id.len()
        + sample.plan_id.len()
        + sample.session_id.len()
        + sample.source_protocol.len()
        + sample.target.len()
        + sample.source_path.len()
        + sample.evidence_key.len()
        + sample.sample_fingerprint.len()
        + sample.semantic_fingerprint.len()
        + sample.authority.as_ref().map_or(0, |authority| {
            authority.scope.len() + authority.device_identity.len() + authority.collector_id.len()
        })
}

fn authority_is_qualified(authority: Option<&MetricAuthorityMetadata>) -> bool {
    authority.is_some_and(|authority| {
        !authority.authority_suppressed
            && !authority.device_identity.is_empty()
            && !authority.scope.is_empty()
            && authority.authority_epoch > 0
            && authority.authority_instance > 0
            && authority.execution_generation > 0
    })
}

/// Bounded event-time metric processor. State is deliberately volatile and
/// bounded: it is not the critical receipt journal and it is not an unbounded
/// historical metrics database. A restart conservatively creates a fresh
/// continuity baseline rather than claiming cross-restart source continuity.
pub struct InterfaceMetricProcessor {
    config: InterfaceMetricProcessorConfig,
    counters: HashMap<String, CounterSeriesState>,
    gauges: HashMap<String, GaugeSeriesState>,
    pending_eviction_notices: VecDeque<SeriesEvictionNotice>,
    dropped_eviction_notices_total: u64,
    series_eviction_total: u64,
}

impl Default for InterfaceMetricProcessor {
    fn default() -> Self {
        Self::new(InterfaceMetricProcessorConfig::default())
    }
}

impl InterfaceMetricProcessor {
    pub fn new(config: InterfaceMetricProcessorConfig) -> Self {
        Self {
            config: config.sanitized(),
            counters: HashMap::new(),
            gauges: HashMap::new(),
            pending_eviction_notices: VecDeque::new(),
            dropped_eviction_notices_total: 0,
            series_eviction_total: 0,
        }
    }

    pub fn config(&self) -> InterfaceMetricProcessorConfig {
        self.config
    }

    pub fn active_series(&self) -> usize {
        self.counters.len() + self.gauges.len()
    }

    pub fn pending_samples(&self) -> usize {
        self.counters
            .values()
            .map(|s| s.samples.len())
            .sum::<usize>()
            + self
                .gauges
                .values()
                .map(|s| s.evidence.len())
                .sum::<usize>()
    }

    pub fn duplicate_bookkeeping_entries(&self) -> usize {
        self.counters
            .values()
            .map(|s| s.duplicate_ids.len())
            .sum::<usize>()
            + self
                .gauges
                .values()
                .map(|s| s.duplicate_ids.len())
                .sum::<usize>()
    }

    /// Cumulative series evictions plus retained per-series sample/gauge
    /// evictions. Series eviction is cumulative because the evicted state is
    /// deliberately discarded; counting only live states would erase the
    /// coverage-loss signal.
    pub fn eviction_count(&self) -> u64 {
        self.series_eviction_total
            + self
                .counters
                .values()
                .map(|state| state.eviction_count)
                .sum::<u64>()
            + self
                .gauges
                .values()
                .map(|state| state.eviction_count)
                .sum::<u64>()
    }

    pub fn invalid_interval_bookkeeping_entries(&self) -> usize {
        self.counters
            .values()
            .map(|s| s.seen_invalid_interval_ids.len())
            .sum()
    }

    pub fn dropped_eviction_notice_count(&self) -> u64 {
        self.dropped_eviction_notices_total
    }

    pub fn retained_bytes_estimate(&self) -> usize {
        let counter_bytes = self
            .counters
            .values()
            .map(|state| {
                512 + state
                    .samples
                    .values()
                    .map(|slot| sample_estimated_bytes(&slot.sample))
                    .sum::<usize>()
                    + state
                        .duplicate_ids
                        .order
                        .iter()
                        .map(|s| s.len() + 16)
                        .sum::<usize>()
                    + state
                        .seen_invalid_interval_ids
                        .order
                        .iter()
                        .map(|s| s.len() + 16)
                        .sum::<usize>()
            })
            .sum::<usize>();
        let gauge_bytes = self
            .gauges
            .values()
            .map(|state| {
                512 + state
                    .evidence
                    .values()
                    .map(GaugeEvidence::bytes)
                    .sum::<usize>()
                    + state
                        .duplicate_ids
                        .order
                        .iter()
                        .map(|s| s.len() + 16)
                        .sum::<usize>()
            })
            .sum::<usize>();
        let notice_bytes = self
            .pending_eviction_notices
            .iter()
            .map(|notice| {
                256 + notice.metric_id.len()
                    + notice.interface_name.len()
                    + notice.target.len()
                    + notice.canonical_subject.len()
                    + notice.scope.len()
                    + notice.device_identity.len()
                    + notice.continuity_domain.len()
                    + notice.reason.len()
            })
            .sum::<usize>();
        counter_bytes + gauge_bytes + notice_bytes
    }

    fn series_id_for_parts(
        canonical_subject: &str,
        interface_name: &str,
        metric: InterfaceMetric,
    ) -> String {
        format!(
            "{}\u{0}{}\u{0}{}",
            canonical_subject,
            interface_name,
            metric.id()
        )
    }

    fn series_id(sample: &TypedMetricSample) -> String {
        Self::series_id_for_parts(
            &sample.canonical_subject_key(),
            &sample.interface_name,
            sample.metric,
        )
    }

    fn invalidation_series_id(invalidation: &MetricInvalidation) -> String {
        Self::series_id_for_parts(
            &invalidation.canonical_subject_key(),
            &invalidation.interface_name,
            invalidation.metric,
        )
    }

    fn eviction_notice_for_counter(
        state: &CounterSeriesState,
        metric_id: &str,
        reason: &str,
    ) -> SeriesEvictionNotice {
        SeriesEvictionNotice {
            metric_id: metric_id.to_string(),
            interface_name: state.interface_name.clone(),
            target: state.target.clone(),
            canonical_subject: state.subject_key.clone(),
            scope: state.scope.clone(),
            device_identity: state.device_identity.clone(),
            continuity_domain: state.continuity_domain.clone(),
            authority: Some(state.authority.clone()),
            evicted_through_event_time_ns: state.newest_seen_ns,
            eviction_generation: state.eviction_count,
            reason: reason.to_string(),
        }
    }

    fn eviction_notice_for_gauge(
        state: &GaugeSeriesState,
        metric_id: &str,
        reason: &str,
    ) -> SeriesEvictionNotice {
        SeriesEvictionNotice {
            metric_id: metric_id.to_string(),
            interface_name: state.interface_name.clone(),
            target: state.target.clone(),
            canonical_subject: state.subject_key.clone(),
            scope: state.scope.clone(),
            device_identity: state.device_identity.clone(),
            continuity_domain: state.continuity_domain.clone(),
            authority: Some(state.authority.clone()),
            evicted_through_event_time_ns: state.newest_seen_ns,
            eviction_generation: state.eviction_count,
            reason: reason.to_string(),
        }
    }

    fn trim_pending_eviction_notices(&mut self) {
        while self.pending_eviction_notices.len() > self.config.max_pending_eviction_notices {
            self.pending_eviction_notices.pop_front();
            self.dropped_eviction_notices_total =
                self.dropped_eviction_notices_total.saturating_add(1);
            metrics::counter!("bonsai_interface_metric_eviction_notice_drops_total").increment(1);
        }
    }

    fn evict_one_series(&mut self, reason: &str) -> bool {
        let counter_candidate = self
            .counters
            .iter()
            .min_by_key(|(_, state)| state.newest_seen_ns)
            .map(|(key, state)| (key.clone(), state.newest_seen_ns));
        let gauge_candidate = self
            .gauges
            .iter()
            .min_by_key(|(_, state)| state.newest_seen_ns)
            .map(|(key, state)| (key.clone(), state.newest_seen_ns));
        let evict_counter = match (counter_candidate.as_ref(), gauge_candidate.as_ref()) {
            (Some((_, counter_ts)), Some((_, gauge_ts))) => counter_ts <= gauge_ts,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => return false,
        };
        if evict_counter {
            let key = counter_candidate.expect("checked").0;
            if let Some(mut state) = self.counters.remove(&key) {
                state.eviction_count = state.eviction_count.saturating_add(1);
                let metric_id = key.rsplit('\u{0}').next().unwrap_or("unknown");
                self.series_eviction_total = self.series_eviction_total.saturating_add(1);
                let mut notice = Self::eviction_notice_for_counter(&state, metric_id, reason);
                // The acknowledgement key must distinguish repeated eviction of
                // the same re-created continuity. Per-series eviction_count restarts
                // at zero after re-creation, so use the processor-wide monotonic
                // eviction position as the notice generation.
                notice.eviction_generation = self.series_eviction_total;
                self.pending_eviction_notices.push_back(notice);
                self.trim_pending_eviction_notices();
                metrics::counter!("bonsai_interface_metric_series_evictions_total").increment(1);
                return true;
            }
        } else {
            let key = gauge_candidate.expect("checked").0;
            if let Some(mut state) = self.gauges.remove(&key) {
                state.eviction_count = state.eviction_count.saturating_add(1);
                let metric_id = key.rsplit('\u{0}').next().unwrap_or("unknown");
                self.series_eviction_total = self.series_eviction_total.saturating_add(1);
                let mut notice = Self::eviction_notice_for_gauge(&state, metric_id, reason);
                notice.eviction_generation = self.series_eviction_total;
                self.pending_eviction_notices.push_back(notice);
                self.trim_pending_eviction_notices();
                metrics::counter!("bonsai_interface_metric_series_evictions_total").increment(1);
                return true;
            }
        }
        false
    }

    fn enforce_bounds(&mut self, reserving_new_series: bool) {
        let effective_limit = if reserving_new_series {
            self.config.max_series.saturating_sub(1)
        } else {
            self.config.max_series
        };
        while self.counters.len() + self.gauges.len() > effective_limit {
            if !self.evict_one_series("series_count_bound") {
                break;
            }
        }
        // Every iteration makes finite progress: while any series is live one
        // series is removed; once no series remains, undeliverable eviction
        // notices themselves are discarded as explicit coverage loss. There is
        // therefore no arbitrary retry guard that can leave the configured byte
        // ceiling silently unenforced.
        while self.retained_bytes_estimate() > self.config.max_retained_bytes {
            if self.evict_one_series("retained_byte_bound") {
                continue;
            }
            if !self.pending_eviction_notices.is_empty() {
                self.pending_eviction_notices.pop_front();
                self.dropped_eviction_notices_total =
                    self.dropped_eviction_notices_total.saturating_add(1);
                metrics::counter!("bonsai_interface_metric_eviction_notice_drops_total")
                    .increment(1);
                continue;
            }
            break;
        }
    }

    pub fn acknowledge_eviction_notices(&mut self, notices: &[SeriesEvictionNotice]) {
        if notices.is_empty() {
            return;
        }
        let acknowledged: HashSet<(String, String, String, u64)> = notices
            .iter()
            .map(|notice| {
                (
                    notice.metric_id.clone(),
                    notice.canonical_subject.clone(),
                    notice.continuity_domain.clone(),
                    notice.eviction_generation,
                )
            })
            .collect();
        self.pending_eviction_notices.retain(|notice| {
            !acknowledged.contains(&(
                notice.metric_id.clone(),
                notice.canonical_subject.clone(),
                notice.continuity_domain.clone(),
                notice.eviction_generation,
            ))
        });
    }

    fn counter_invalidation_context(state: &CounterSeriesState) -> MetricInvalidation {
        state
            .lifecycle_invalidation
            .clone()
            .unwrap_or_else(|| MetricInvalidation {
                metric: state.metric,
                interface_name: state.interface_name.clone(),
                state: MetricValueState::CollectionDiscontinuity,
                reason: state.last_outcome.clone(),
                event_time_ns: state.newest_seen_ns,
                continuity_domain: state.continuity_domain.clone(),
                collector_id: state.collector_id.clone(),
                plan_id: state.plan_id.clone(),
                session_id: state.session_id.clone(),
                target: state.target.clone(),
                source_path: String::new(),
                authority: Some(state.authority.clone()),
            })
    }

    fn gauge_invalidation_context(state: &GaugeSeriesState) -> MetricInvalidation {
        state
            .lifecycle_invalidation
            .clone()
            .unwrap_or_else(|| MetricInvalidation {
                metric: state.metric,
                interface_name: state.interface_name.clone(),
                state: MetricValueState::CollectionDiscontinuity,
                reason: state.last_outcome.clone(),
                event_time_ns: state.newest_seen_ns,
                continuity_domain: state.continuity_domain.clone(),
                collector_id: state.collector_id.clone(),
                plan_id: state.plan_id.clone(),
                session_id: state.session_id.clone(),
                target: state.target.clone(),
                source_path: String::new(),
                authority: Some(state.authority.clone()),
            })
    }

    fn gauge_projection(state: &GaugeSeriesState, source_accepted: bool) -> SeriesProjection {
        let sample = state.current_valid_sample();
        let sample_disposition = if state.current_sample_invalidated {
            ProjectionDisposition::InvalidateCurrent
        } else if sample.is_some() {
            ProjectionDisposition::ReplaceCurrent
        } else {
            ProjectionDisposition::NoChange
        };
        SeriesProjection {
            sample,
            sample_disposition,
            duplicate_count: state.duplicate_count,
            late_count: state.late_count,
            eviction_count: state.eviction_count,
            last_outcome: state.last_outcome.clone(),
            invalidation: if state.current_sample_invalidated {
                Some(Self::gauge_invalidation_context(state))
            } else {
                None
            },
            source_accepted,
            ..Default::default()
        }
    }

    fn resource_rejection_projection() -> SeriesProjection {
        SeriesProjection {
            last_outcome: "resource_bound_evicted_current_series".to_string(),
            eviction_count: 1,
            source_accepted: false,
            ..Default::default()
        }
    }

    fn observe_gauge(
        &mut self,
        sample: TypedMetricSample,
    ) -> (
        SeriesProjection,
        BTreeMap<InterfaceMetric, SeriesProjection>,
    ) {
        let key = Self::series_id(&sample);
        self.enforce_bounds(!self.gauges.contains_key(&key));
        let config = self.config;
        let mut source_accepted = false;
        {
            let state = self
                .gauges
                .entry(key.clone())
                .or_insert_with(|| GaugeSeriesState::new(&sample, &config));
            if state.continuity_domain != sample.continuity_domain {
                let new_rank = sample.authority_rank().unwrap_or_default();
                if new_rank > state.authority_rank {
                    state.reset_for_domain(&sample, "source_replacement_fresh_baseline");
                } else {
                    state.late_count = state.late_count.saturating_add(1);
                    state.last_outcome = if new_rank == state.authority_rank {
                        "authority_identity_conflict".to_string()
                    } else {
                        "obsolete_lower_authority_evidence".to_string()
                    };
                    return (Self::gauge_projection(state, false), BTreeMap::new());
                }
            }
            if state.duplicate_ids.contains(&sample.semantic_fingerprint) {
                state.duplicate_count = state.duplicate_count.saturating_add(1);
                state.last_outcome = "duplicate_sample".to_string();
                return (Self::gauge_projection(state, true), BTreeMap::new());
            }
            if sample.event_time_ns == 0 {
                state.last_outcome = "missing_event_time".to_string();
                return (Self::gauge_projection(state, false), BTreeMap::new());
            }
            if state.newest_seen_ns > 0
                && sample
                    .event_time_ns
                    .saturating_add(self.config.max_reorder_ns)
                    < state.newest_seen_ns
            {
                state.late_count = state.late_count.saturating_add(1);
                state.last_outcome = "late_evidence_beyond_reorder_bound".to_string();
                return (Self::gauge_projection(state, false), BTreeMap::new());
            }

            let evidence = GaugeEvidence {
                sample: Some(sample.clone()),
                invalid_reason: None,
                fingerprint: sample.semantic_fingerprint.clone(),
            };
            match state.evidence.get_mut(&sample.event_time_ns) {
                Some(existing) => {
                    if existing.fingerprint == sample.semantic_fingerprint {
                        state.duplicate_count = state.duplicate_count.saturating_add(1);
                        state.last_outcome = "duplicate_sample".to_string();
                        return (Self::gauge_projection(state, true), BTreeMap::new());
                    }
                    *existing = GaugeEvidence {
                        sample: None,
                        invalid_reason: Some(
                            "contradictory same-timestamp speed evidence".to_string(),
                        ),
                        fingerprint: stable_hash(&[
                            "contradictory-speed",
                            &sample.event_time_ns.to_string(),
                            &sample.continuity_domain,
                        ]),
                    };
                    state.current_sample_invalidated = true;
                    state.lifecycle_invalidation = None;
                    state.last_outcome = "contradictory_same_timestamp_evidence".to_string();
                }
                None => {
                    state.evidence.insert(sample.event_time_ns, evidence);
                    state
                        .duplicate_ids
                        .insert(sample.semantic_fingerprint.clone());
                    source_accepted = true;
                    state.current_sample_invalidated = false;
                    state.lifecycle_invalidation = None;
                    state.last_outcome = "observed".to_string();
                }
            }
            state.newest_seen_ns = state.newest_seen_ns.max(sample.event_time_ns);
            while state.evidence.len() > self.config.max_samples_per_series {
                if state.evidence.pop_first().is_some() {
                    state.eviction_count = state.eviction_count.saturating_add(1);
                    state.last_outcome = "gauge_evidence_evicted_coverage_loss".to_string();
                    metrics::counter!("bonsai_interface_metric_sample_evictions_total")
                        .increment(1);
                }
            }
        }

        let affected = self.recompute_speed_dependent_counters(&sample);
        self.enforce_bounds(false);
        let projection = self
            .gauges
            .get(&key)
            .map(|state| Self::gauge_projection(state, source_accepted))
            .unwrap_or_else(Self::resource_rejection_projection);
        (projection, affected)
    }

    fn invalidate_gauge(
        &mut self,
        invalidation: MetricInvalidation,
    ) -> (
        SeriesProjection,
        BTreeMap<InterfaceMetric, SeriesProjection>,
    ) {
        let key = Self::invalidation_series_id(&invalidation);
        self.enforce_bounds(!self.gauges.contains_key(&key));
        let config = self.config;
        let seed = TypedMetricSample {
            metric: invalidation.metric,
            interface_name: invalidation.interface_name.clone(),
            subject_class: "physical_interface",
            value: 0,
            width: None,
            event_time_ns: invalidation.event_time_ns,
            event_time_quality: event_time_quality(invalidation.event_time_ns),
            continuity_domain: invalidation.continuity_domain.clone(),
            reset_marker: None,
            collector_id: invalidation.collector_id.clone(),
            plan_id: invalidation.plan_id.clone(),
            session_id: invalidation.session_id.clone(),
            source_protocol: "gnmi".to_string(),
            target: invalidation.target.clone(),
            source_path: invalidation.source_path.clone(),
            evidence_key: String::new(),
            sample_fingerprint: String::new(),
            semantic_fingerprint: String::new(),
            authority: invalidation.authority.clone(),
        };
        {
            let state = self
                .gauges
                .entry(key.clone())
                .or_insert_with(|| GaugeSeriesState::new(&seed, &config));
            if state.continuity_domain != invalidation.continuity_domain {
                let new_rank = invalidation.authority_rank().unwrap_or_default();
                if new_rank > state.authority_rank {
                    state.reset_for_domain(&seed, "source_replacement_fresh_baseline");
                } else {
                    state.late_count = state.late_count.saturating_add(1);
                    state.last_outcome = "obsolete_lower_authority_invalidation".to_string();
                    return (Self::gauge_projection(state, false), BTreeMap::new());
                }
            }
            let event_time = invalidation.event_time_ns;
            if event_time != 0
                && state.newest_seen_ns > 0
                && event_time.saturating_add(self.config.max_reorder_ns) < state.newest_seen_ns
            {
                state.late_count = state.late_count.saturating_add(1);
                state.last_outcome = "late_invalidation_beyond_reorder_bound".to_string();
                return (Self::gauge_projection(state, false), BTreeMap::new());
            }
            let fingerprint = stable_hash(&[
                "speed-invalidation",
                &invalidation.continuity_domain,
                &event_time.to_string(),
                &invalidation.reason,
            ]);
            if event_time == 0 {
                state.evidence.clear();
            } else if let Some(existing) = state.evidence.get(&event_time) {
                if existing.fingerprint == fingerprint {
                    state.duplicate_count = state.duplicate_count.saturating_add(1);
                    state.last_outcome = "duplicate_invalidation".to_string();
                } else {
                    state.evidence.insert(
                        event_time,
                        GaugeEvidence {
                            sample: None,
                            invalid_reason: Some(
                                "contradictory same-timestamp speed lifecycle evidence".to_string(),
                            ),
                            fingerprint: stable_hash(&[
                                "contradictory-speed-invalidation",
                                &invalidation.continuity_domain,
                                &event_time.to_string(),
                            ]),
                        },
                    );
                    state.last_outcome = "contradictory_same_timestamp_evidence".to_string();
                }
                state.newest_seen_ns = state.newest_seen_ns.max(event_time);
            } else {
                state.evidence.insert(
                    event_time,
                    GaugeEvidence {
                        sample: None,
                        invalid_reason: Some(invalidation.reason.clone()),
                        fingerprint,
                    },
                );
                state.newest_seen_ns = state.newest_seen_ns.max(event_time);
                state.last_outcome = "current_speed_invalidated".to_string();
            }
            while state.evidence.len() > self.config.max_samples_per_series {
                if state.evidence.pop_first().is_some() {
                    state.eviction_count = state.eviction_count.saturating_add(1);
                    metrics::counter!("bonsai_interface_metric_sample_evictions_total")
                        .increment(1);
                }
            }
            state.current_sample_invalidated = state
                .evidence
                .iter()
                .next_back()
                .is_none_or(|(_, evidence)| evidence.sample.is_none());
            state.lifecycle_invalidation = Some(invalidation.clone());
            if !matches!(
                state.last_outcome.as_str(),
                "duplicate_invalidation" | "contradictory_same_timestamp_evidence"
            ) {
                state.last_outcome = "current_speed_invalidated".to_string();
            }
        }

        let affected = self.recompute_speed_dependent_counters(&seed);
        self.enforce_bounds(false);
        let projection = self
            .gauges
            .get(&key)
            .map(|state| {
                let mut projection = Self::gauge_projection(state, true);
                projection.invalidation = Some(invalidation.clone());
                projection
            })
            .unwrap_or_else(Self::resource_rejection_projection);
        (projection, affected)
    }

    fn speed_state_for(&self, sample: &TypedMetricSample) -> Option<&GaugeSeriesState> {
        let key = Self::series_id_for_parts(
            &sample.canonical_subject_key(),
            &sample.interface_name,
            InterfaceMetric::OperationalSpeed,
        );
        self.gauges.get(&key)
    }

    fn speed_evidence_at<'a>(
        state: &'a GaugeSeriesState,
        event_time: u64,
    ) -> Option<&'a GaugeEvidence> {
        state
            .evidence
            .range(..=event_time)
            .next_back()
            .map(|(_, evidence)| evidence)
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
        if speed_state.continuity_domain != sample.continuity_domain {
            interval.utilization_qualification =
                Some("operational_speed_source_domain_changed".to_string());
            return;
        }
        let Some(start_evidence) =
            Self::speed_evidence_at(speed_state, interval.start_event_time_ns)
        else {
            interval.utilization_qualification =
                Some("operational_speed_unknown_at_interval_start".to_string());
            return;
        };
        let Some(start_speed) = start_evidence.sample.as_ref() else {
            interval.utilization_qualification =
                Some("operational_speed_unavailable_at_interval_start".to_string());
            return;
        };
        if start_speed.value == 0 {
            interval.utilization_qualification = Some("operational_speed_zero_invalid".to_string());
            return;
        }
        for (_, evidence) in speed_state
            .evidence
            .range((interval.start_event_time_ns + 1)..=interval.end_event_time_ns)
        {
            if evidence.sample.is_none() {
                interval.utilization_qualification =
                    Some("operational_speed_became_unavailable_during_interval".to_string());
                return;
            }
            if evidence
                .sample
                .as_ref()
                .is_some_and(|speed| speed.value != start_speed.value)
            {
                interval.utilization_qualification =
                    Some("operational_speed_changed_during_interval".to_string());
                return;
            }
        }
        if interval
            .end_event_time_ns
            .saturating_sub(start_speed.event_time_ns)
            > self.config.speed_max_age_ns
        {
            interval.utilization_qualification = Some("operational_speed_stale".to_string());
            return;
        }
        let Some(rate) = interval.rate else {
            interval.utilization_qualification = Some("underlying_rate_invalid".to_string());
            return;
        };
        interval.speed_bps = Some(start_speed.value);
        interval.utilization_ratio = Some(rate / start_speed.value as f64);
        interval.utilization_qualification = Some("qualified_directional_utilization".to_string());
    }

    fn enforce_wrap_plausibility(interval: &mut DerivedInterval) {
        if interval.qualification != IntervalQualification::PositivelyQualifiedWrap {
            return;
        }
        if !matches!(
            interval.metric_id.as_str(),
            "interface.receive_octets.v1" | "interface.transmit_octets.v1"
        ) {
            interval.qualification = IntervalQualification::UnknownDiscontinuity;
            interval.status = IntervalStatus::Invalid;
            interval.rate = None;
            interval.reason = "counter decrease cannot be qualified as wrap without semantically applicable capacity evidence".to_string();
            return;
        }
        let Some(speed_bps) = interval.speed_bps else {
            interval.qualification = IntervalQualification::UnknownDiscontinuity;
            interval.status = IntervalStatus::Invalid;
            interval.rate = None;
            interval.reason = "counter decrease cannot be qualified as wrap without operational-speed plausibility evidence".to_string();
            return;
        };
        // Use a factor-of-two tolerance for sampling jitter and identity rounding,
        // but reject the classic modest-value decrease that would imply many
        // orders of magnitude more traffic than physical capacity.
        let capacity_bits =
            (speed_bps as u128).saturating_mul(interval.elapsed_ns as u128) / 1_000_000_000u128;
        let allowed_bits = capacity_bits.saturating_mul(2).max(1024);
        if interval.delta.saturating_mul(8) > allowed_bits {
            interval.qualification = IntervalQualification::UnknownDiscontinuity;
            interval.status = IntervalStatus::Invalid;
            interval.rate = None;
            interval.utilization_ratio = None;
            interval.utilization_qualification = Some("implausible_wrapped_delta".to_string());
            interval.reason =
                "counter decrease implies wrapped growth exceeding plausible operational capacity"
                    .to_string();
        }
    }

    fn evaluate_pair(
        &self,
        previous: &TypedMetricSample,
        previous_conflicted: bool,
        current: &TypedMetricSample,
        current_conflicted: bool,
    ) -> DerivedInterval {
        let elapsed_ns = current.event_time_ns.saturating_sub(previous.event_time_ns);
        let metric = current.metric;
        let mut delta: u128 = 0;
        let mut qualification = IntervalQualification::ValidMonotonicDelta;
        let mut status = IntervalStatus::Provisional;
        let mut reason = String::new();

        if previous_conflicted || current_conflicted {
            qualification = IntervalQualification::AmbiguousSameTimestamp;
            status = IntervalStatus::Invalid;
            reason =
                "same-timestamp contradictory evidence cannot be selected as an interval endpoint"
                    .to_string();
        } else if current.event_time_ns == 0 || previous.event_time_ns == 0 {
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
        } else if previous.width != current.width {
            qualification = IntervalQualification::InvalidInterval;
            status = IntervalStatus::Invalid;
            reason = "counter width evidence changed across the interval".to_string();
        } else if previous.reset_marker.is_none() || current.reset_marker.is_none() {
            if current.value >= previous.value {
                delta = (current.value - previous.value) as u128;
            } else {
                qualification = IntervalQualification::UnknownDiscontinuity;
                status = IntervalStatus::Invalid;
                reason = "counter decreased while reset/discontinuity marker evidence was missing at one or both endpoints".to_string();
            }
        } else if previous.reset_marker != current.reset_marker {
            qualification = IntervalQualification::PositivelyEstablishedReset;
            status = IntervalStatus::Invalid;
            reason = "positive counter-clear/discontinuity marker changed across the interval"
                .to_string();
        } else if current.value >= previous.value {
            delta = (current.value - previous.value) as u128;
        } else {
            let width = current.width.unwrap_or(0);
            if width == 64 {
                let modulus = 1u128 << width;
                delta = (modulus - previous.value as u128) + current.value as u128;
                qualification = IntervalQualification::PositivelyQualifiedWrap;
                reason = "counter decrease is a conditional wrap candidate pending operational-capacity plausibility".to_string();
            } else {
                qualification = IntervalQualification::UnknownDiscontinuity;
                status = IntervalStatus::Invalid;
                reason = format!("unsupported counter width {width} for wrap arithmetic");
            }
        }

        let rate = if status != IntervalStatus::Invalid {
            match metric {
                InterfaceMetric::ReceiveOctets | InterfaceMetric::TransmitOctets => Some(
                    (delta.saturating_mul(8).saturating_mul(1_000_000_000)) as f64
                        / elapsed_ns as f64,
                ),
                InterfaceMetric::OperationalSpeed => None,
                _ => Some((delta.saturating_mul(1_000_000_000)) as f64 / elapsed_ns as f64),
            }
        } else {
            None
        };

        let interval_id = stable_hash(&[
            "metric-interval-v2",
            metric.id(),
            &current.canonical_subject_key(),
            &current.interface_name,
            &current.continuity_domain,
            &previous.semantic_fingerprint,
            &current.semantic_fingerprint,
            &previous.event_time_ns.to_string(),
            &current.event_time_ns.to_string(),
            &previous.value.to_string(),
            &current.value.to_string(),
            previous.reset_marker.as_deref().unwrap_or(""),
            current.reset_marker.as_deref().unwrap_or(""),
        ]);
        DerivedInterval {
            interval_id,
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
            authority: current.authority.clone(),
            canonical_subject: current.canonical_subject_key(),
            continuity_domain: current.continuity_domain.clone(),
            session_id: current.session_id.clone(),
        }
    }

    fn mark_provisional_utilization_currently_unavailable(
        interval: &mut DerivedInterval,
        reason: &str,
    ) {
        if interval.status != IntervalStatus::Provisional {
            return;
        }
        interval.speed_bps = None;
        interval.utilization_ratio = None;
        interval.utilization_qualification = Some(reason.to_string());
    }

    fn recompute_speed_dependent_counters(
        &mut self,
        speed_sample: &TypedMetricSample,
    ) -> BTreeMap<InterfaceMetric, SeriesProjection> {
        let keys: Vec<String> = self
            .counters
            .iter()
            .filter(|(_, state)| {
                state.subject_key == speed_sample.canonical_subject_key()
                    && state.interface_name == speed_sample.interface_name
                    && state.continuity_domain == speed_sample.continuity_domain
            })
            .map(|(key, _)| key.clone())
            .collect();
        let speed_key = Self::series_id_for_parts(
            &speed_sample.canonical_subject_key(),
            &speed_sample.interface_name,
            InterfaceMetric::OperationalSpeed,
        );
        let speed_currently_unavailable = self
            .gauges
            .get(&speed_key)
            .is_none_or(|state| state.current_sample_invalidated);
        let mut affected = BTreeMap::new();
        for key in keys {
            self.recompute_latest_interval(&key);
            if speed_currently_unavailable
                && let Some(state) = self.counters.get_mut(&key)
                && let Some(interval) = state.latest_provisional_interval.as_mut()
            {
                // A finalized historical measurement is immutable. A still-
                // provisional current calculation, however, must not continue
                // to advertise positive utilization while current speed
                // availability/eligibility is explicitly unknown, withdrawn,
                // contradictory or evicted.
                Self::mark_provisional_utilization_currently_unavailable(
                    interval,
                    "operational_speed_currently_unavailable",
                );
            }
            if let Some(state) = self.counters.get(&key) {
                affected.insert(state.metric, Self::counter_projection(state, true));
            }
        }
        affected
    }

    fn recompute_latest_interval(&mut self, key: &str) {
        let config = self.config;
        let Some(state) = self.counters.get(key) else {
            return;
        };
        let ordered: Vec<(TypedMetricSample, bool)> = state
            .samples
            .values()
            .map(|slot| (slot.sample.clone(), slot.conflicted))
            .collect();
        if ordered.len() < 2 {
            let state = self.counters.get_mut(key).expect("series present");
            state.latest_provisional_interval = None;
            if !ordered.is_empty() && state.last_outcome == "observed" {
                state.last_outcome = "initial_baseline".to_string();
            }
            return;
        }

        let mut evaluated = Vec::new();
        for pair in ordered.windows(2) {
            let (previous, previous_conflicted) = &pair[0];
            let (current, current_conflicted) = &pair[1];
            if previous.event_time_ns < state.continuity_floor_ns
                || current.event_time_ns <= state.finalized_through_ns
            {
                continue;
            }
            let mut interval =
                self.evaluate_pair(previous, *previous_conflicted, current, *current_conflicted);
            self.qualify_utilization(&mut interval, current);
            Self::enforce_wrap_plausibility(&mut interval);
            let finalizable = state.newest_seen_ns
                > interval
                    .end_event_time_ns
                    .saturating_add(config.max_reorder_ns)
                && interval.status == IntervalStatus::Provisional;
            if finalizable {
                interval.finalize();
            }
            evaluated.push(interval);
        }

        let state = self.counters.get_mut(key).expect("series present");
        let mut latest_finalized = state.latest_interval.clone();
        let mut latest_provisional: Option<DerivedInterval> = None;
        let mut new_invalid = 0u64;
        let mut continuity_floor = state.continuity_floor_ns;
        let mut finalized_through = state.finalized_through_ns;
        let mut current_interval_invalidated = state.current_interval_invalidated;

        for interval in evaluated {
            if interval.status == IntervalStatus::Invalid {
                if state
                    .seen_invalid_interval_ids
                    .insert(interval.interval_id.clone())
                {
                    new_invalid = new_invalid.saturating_add(1);
                }
                continuity_floor = continuity_floor.max(interval.end_event_time_ns);
                current_interval_invalidated = true;
            }
            if interval.status == IntervalStatus::Finalized {
                if latest_finalized
                    .as_ref()
                    .is_none_or(|current| interval.end_event_time_ns > current.end_event_time_ns)
                {
                    finalized_through = finalized_through.max(interval.end_event_time_ns);
                    current_interval_invalidated = false;
                    latest_finalized = Some(interval);
                }
            } else if latest_provisional
                .as_ref()
                .is_none_or(|current| interval.end_event_time_ns >= current.end_event_time_ns)
            {
                latest_provisional = Some(interval);
            }
        }

        state.invalid_interval_count = state.invalid_interval_count.saturating_add(new_invalid);
        state.continuity_floor_ns = continuity_floor;
        state.finalized_through_ns = finalized_through;
        state.current_interval_invalidated = current_interval_invalidated;
        state.latest_interval = latest_finalized;
        state.latest_provisional_interval = latest_provisional;
        state.last_outcome = match (&state.latest_interval, &state.latest_provisional_interval) {
            (_, Some(provisional)) if provisional.status == IntervalStatus::Invalid => {
                format!("invalid_{:?}", provisional.qualification).to_lowercase()
            }
            (Some(finalized), _) if !state.current_interval_invalidated => {
                format!("finalized_{:?}", finalized.qualification).to_lowercase()
            }
            (_, Some(provisional)) => {
                format!("provisional_{:?}", provisional.qualification).to_lowercase()
            }
            _ if state.current_interval_invalidated => "current_interval_invalidated".to_string(),
            _ => "initial_baseline".to_string(),
        };
    }

    fn counter_projection(state: &CounterSeriesState, source_accepted: bool) -> SeriesProjection {
        let current_sample = state
            .samples
            .iter()
            .next_back()
            .map(|(_, slot)| slot.sample.clone());
        let sample_disposition = if state.current_sample_invalidated {
            ProjectionDisposition::InvalidateCurrent
        } else if current_sample.is_some() {
            ProjectionDisposition::ReplaceCurrent
        } else {
            ProjectionDisposition::NoChange
        };
        let interval = if state.current_interval_invalidated {
            None
        } else {
            state.latest_interval.clone()
        };
        let interval_disposition = if state.current_interval_invalidated {
            ProjectionDisposition::InvalidateCurrent
        } else if interval.is_some() {
            ProjectionDisposition::ReplaceCurrent
        } else {
            ProjectionDisposition::NoChange
        };
        let provisional_disposition = if state.latest_provisional_interval.is_some() {
            ProjectionDisposition::ReplaceCurrent
        } else if state.current_interval_invalidated || source_accepted {
            ProjectionDisposition::InvalidateCurrent
        } else {
            ProjectionDisposition::NoChange
        };
        SeriesProjection {
            sample: current_sample,
            sample_disposition,
            interval,
            interval_disposition,
            provisional_interval: state.latest_provisional_interval.clone(),
            provisional_disposition,
            duplicate_count: state.duplicate_count,
            late_count: state.late_count,
            invalid_interval_count: state.invalid_interval_count,
            eviction_count: state.eviction_count,
            last_outcome: state.last_outcome.clone(),
            invalidation: if state.current_sample_invalidated || state.current_interval_invalidated
            {
                Some(Self::counter_invalidation_context(state))
            } else {
                None
            },
            source_accepted,
        }
    }

    fn observe_counter(&mut self, sample: TypedMetricSample) -> SeriesProjection {
        let key = Self::series_id(&sample);
        self.enforce_bounds(!self.counters.contains_key(&key));
        let config = self.config;
        if !self.counters.contains_key(&key) {
            self.counters
                .insert(key.clone(), CounterSeriesState::new(&sample, &config));
        }
        let mut source_accepted = false;
        {
            let state = self.counters.get_mut(&key).expect("series present");
            if state.continuity_domain != sample.continuity_domain {
                let new_rank = sample.authority_rank().unwrap_or_default();
                if new_rank > state.authority_rank {
                    state.reset_for_domain(&sample, "source_replacement_fresh_baseline");
                } else {
                    state.late_count = state.late_count.saturating_add(1);
                    state.last_outcome = if new_rank == state.authority_rank {
                        "authority_identity_conflict".to_string()
                    } else {
                        "obsolete_lower_authority_evidence".to_string()
                    };
                    return Self::counter_projection(state, false);
                }
            }
            if state.newest_seen_ns > 0
                && sample.event_time_ns > state.newest_seen_ns
                && sample.event_time_ns - state.newest_seen_ns > self.config.max_baseline_age_ns
            {
                state.reset_for_domain(&sample, "baseline_expired_fresh_baseline");
            }
            if state.continuity_floor_ns > 0 && sample.event_time_ns <= state.continuity_floor_ns {
                state.late_count = state.late_count.saturating_add(1);
                state.last_outcome = "pre_invalidation_retransmission_rejected".to_string();
                return Self::counter_projection(state, false);
            }
            if state.duplicate_ids.contains(&sample.semantic_fingerprint) {
                state.duplicate_count = state.duplicate_count.saturating_add(1);
                state.last_outcome = "duplicate_sample".to_string();
                return Self::counter_projection(state, true);
            }
            if sample.event_time_ns == 0 {
                state.invalid_interval_count = state.invalid_interval_count.saturating_add(1);
                state.last_outcome = "missing_event_time".to_string();
                return Self::counter_projection(state, false);
            }
            if state.finalized_through_ns > 0 && sample.event_time_ns <= state.finalized_through_ns
            {
                state.late_count = state.late_count.saturating_add(1);
                state.last_outcome = "late_evidence_beyond_finalization_horizon".to_string();
                return Self::counter_projection(state, false);
            }
            if state.newest_seen_ns > 0
                && sample
                    .event_time_ns
                    .saturating_add(self.config.max_reorder_ns)
                    < state.newest_seen_ns
            {
                state.late_count = state.late_count.saturating_add(1);
                state.last_outcome = "late_evidence_beyond_reorder_bound".to_string();
                return Self::counter_projection(state, false);
            }

            match state.samples.get_mut(&sample.event_time_ns) {
                Some(existing) => {
                    if existing.sample.semantic_fingerprint == sample.semantic_fingerprint {
                        state.duplicate_count = state.duplicate_count.saturating_add(1);
                        state.last_outcome = "duplicate_sample".to_string();
                        return Self::counter_projection(state, true);
                    }
                    existing.conflicted = true;
                    state.invalid_interval_count = state.invalid_interval_count.saturating_add(1);
                    state.current_sample_invalidated = true;
                    state.current_interval_invalidated = true;
                    state.last_outcome = "contradictory_same_timestamp_evidence".to_string();
                }
                None => {
                    state.samples.insert(
                        sample.event_time_ns,
                        SampleSlot {
                            sample: sample.clone(),
                            conflicted: false,
                        },
                    );
                    state
                        .duplicate_ids
                        .insert(sample.semantic_fingerprint.clone());
                    state.newest_seen_ns = state.newest_seen_ns.max(sample.event_time_ns);
                    state.current_sample_invalidated = false;
                    state.last_outcome = "observed".to_string();
                    source_accepted = true;
                }
            }
            while state.samples.len() > self.config.max_samples_per_series {
                if state.samples.pop_first().is_some() {
                    state.eviction_count = state.eviction_count.saturating_add(1);
                    state.last_outcome = "sample_state_evicted_coverage_loss".to_string();
                    metrics::counter!("bonsai_interface_metric_sample_evictions_total")
                        .increment(1);
                }
            }
        }
        self.recompute_latest_interval(&key);
        self.enforce_bounds(false);
        self.counters
            .get(&key)
            .map(|state| Self::counter_projection(state, source_accepted))
            .unwrap_or_else(Self::resource_rejection_projection)
    }

    fn invalidate_counter(&mut self, invalidation: MetricInvalidation) -> SeriesProjection {
        let key = Self::invalidation_series_id(&invalidation);
        self.enforce_bounds(!self.counters.contains_key(&key));
        let config = self.config;
        let seed = TypedMetricSample {
            metric: invalidation.metric,
            interface_name: invalidation.interface_name.clone(),
            subject_class: "physical_interface",
            value: 0,
            width: invalidation.metric.width(),
            event_time_ns: invalidation.event_time_ns,
            event_time_quality: event_time_quality(invalidation.event_time_ns),
            continuity_domain: invalidation.continuity_domain.clone(),
            reset_marker: None,
            collector_id: invalidation.collector_id.clone(),
            plan_id: invalidation.plan_id.clone(),
            session_id: invalidation.session_id.clone(),
            source_protocol: "gnmi".to_string(),
            target: invalidation.target.clone(),
            source_path: invalidation.source_path.clone(),
            evidence_key: String::new(),
            sample_fingerprint: String::new(),
            semantic_fingerprint: String::new(),
            authority: invalidation.authority.clone(),
        };
        {
            let state = self
                .counters
                .entry(key.clone())
                .or_insert_with(|| CounterSeriesState::new(&seed, &config));
            if state.continuity_domain != invalidation.continuity_domain {
                let new_rank = invalidation.authority_rank().unwrap_or_default();
                if new_rank > state.authority_rank {
                    state.reset_for_domain(&seed, "source_replacement_fresh_baseline");
                } else {
                    state.late_count = state.late_count.saturating_add(1);
                    state.last_outcome = "obsolete_lower_authority_invalidation".to_string();
                    return Self::counter_projection(state, false);
                }
            }

            let event_time = invalidation.event_time_ns;
            if event_time != 0 && event_time <= state.finalized_through_ns {
                // Finalization is the explicit immutability boundary. A
                // withdrawal inside (or before) an already finalized interval
                // is late lifecycle evidence: it may be counted as coverage,
                // but it cannot rewrite or erase the finalized measurement.
                state.late_count = state.late_count.saturating_add(1);
                state.last_outcome = "late_invalidation_beyond_finalization_horizon".to_string();
                return Self::counter_projection(state, false);
            }
            if event_time != 0
                && state.newest_seen_ns > 0
                && event_time.saturating_add(self.config.max_reorder_ns) < state.newest_seen_ns
            {
                // A lifecycle marker outside the supported correction horizon is
                // retained only as late coverage evidence. It must not destroy
                // newer current continuity or rewrite finalized calculations.
                state.late_count = state.late_count.saturating_add(1);
                state.last_outcome = "late_invalidation_beyond_reorder_bound".to_string();
                return Self::counter_projection(state, false);
            }

            let prior_newest = state.newest_seen_ns;
            if event_time == 0 {
                state.samples.clear();
                state.continuity_floor_ns = state.continuity_floor_ns.max(prior_newest);
            } else {
                let mut post_invalidation = state.samples.split_off(&event_time);
                // The withdrawal marker is inclusive: only a sample at the
                // exact withdrawal event time is pre/within the discontinuity.
                // Never discard the first strictly later post-withdrawal sample.
                if post_invalidation
                    .first_key_value()
                    .is_some_and(|(sample_time, _)| *sample_time == event_time)
                {
                    post_invalidation.pop_first();
                }
                state.samples = post_invalidation;
                state.continuity_floor_ns = state.continuity_floor_ns.max(event_time);
                state.newest_seen_ns = state.newest_seen_ns.max(event_time);
            }
            state.latest_interval = None;
            state.latest_provisional_interval = None;
            state.current_sample_invalidated = state.samples.is_empty();
            state.current_interval_invalidated = true;
            state.lifecycle_invalidation = Some(invalidation.clone());
            state.last_outcome = match invalidation.state {
                MetricValueState::Withdrawn => "current_metric_withdrawn".to_string(),
                MetricValueState::InvalidRepresentation => {
                    "invalid_evidence_continuity_break".to_string()
                }
                MetricValueState::AuthorityUnverified => {
                    "authority_suppressed_not_current".to_string()
                }
                _ => "current_metric_invalidated".to_string(),
            };
        }
        self.recompute_latest_interval(&key);
        self.enforce_bounds(false);
        self.counters
            .get(&key)
            .map(|state| {
                let mut projection = Self::counter_projection(state, true);
                projection.invalidation = Some(invalidation.clone());
                projection
            })
            .unwrap_or_else(Self::resource_rejection_projection)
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
                compatibility_only: extraction.compatibility_only,
                eviction_notices: Vec::new(),
            };
        }
        let mut output = MetricProcessOutput {
            interface_name: extraction.interface_name.clone(),
            projections: BTreeMap::new(),
            issues: extraction.issues.clone(),
            unsupported_subject: extraction.unsupported_subject,
            compatibility_only: extraction.compatibility_only,
            eviction_notices: Vec::new(),
        };

        let authority_suppressed = update
            .metric_authority
            .as_ref()
            .is_some_and(|authority| authority.authority_suppressed);
        if authority_suppressed
            && (!extraction.samples.is_empty() || !extraction.invalidations.is_empty())
        {
            output.issues.push(MetricIssue {
                metric_id: None,
                state: MetricValueState::AuthorityUnverified,
                reason: "metric authority failed graph-execution-time revalidation; evidence is retained only as authority-suppressed compatibility evidence and invalidates the matching prior continuity".to_string(),
                path: update.path.clone(),
            });
            output.compatibility_only = true;
            for mut invalidation in extraction.invalidations {
                // Authority suppression is an execution-validity fact learned at
                // graph execution time, not a device-event-time lifecycle point.
                // Event-time zero is the conservative whole-continuity fence;
                // otherwise an out-of-order suppressed observation could leave
                // newer evidence from the same revoked execution apparently current.
                invalidation.event_time_ns = 0;
                let metric = invalidation.metric;
                if metric.kind() == MetricKind::Gauge {
                    let (projection, affected) = self.invalidate_gauge(invalidation);
                    output.projections.insert(metric, projection);
                    output.projections.extend(affected);
                } else {
                    let projection = self.invalidate_counter(invalidation);
                    output.projections.insert(metric, projection);
                }
            }
            for sample in extraction.samples {
                let invalidation = MetricInvalidation {
                    metric: sample.metric,
                    interface_name: sample.interface_name,
                    state: MetricValueState::AuthorityUnverified,
                    reason: "authority revoked or replaced before graph execution; suppressed evidence must not remain current".to_string(),
                    event_time_ns: 0,
                    continuity_domain: sample.continuity_domain,
                    collector_id: sample.collector_id,
                    plan_id: sample.plan_id,
                    session_id: sample.session_id,
                    target: sample.target,
                    source_path: sample.source_path,
                    authority: sample.authority,
                };
                let metric = invalidation.metric;
                if metric.kind() == MetricKind::Gauge {
                    let (projection, affected) = self.invalidate_gauge(invalidation);
                    output.projections.insert(metric, projection);
                    output.projections.extend(affected);
                } else {
                    let projection = self.invalidate_counter(invalidation);
                    output.projections.insert(metric, projection);
                }
            }
            output.eviction_notices = self.pending_eviction_notices.iter().cloned().collect();
            return output;
        }

        let authority_missing = !authority_is_qualified(update.metric_authority.as_ref());
        if authority_missing
            && (!extraction.samples.is_empty() || !extraction.invalidations.is_empty())
        {
            output.issues.push(MetricIssue {
                metric_id: None,
                state: MetricValueState::AuthorityUnverified,
                reason: "typed metric evidence lacks verified canonical acquisition authority; retained only as compatibility/provisional evidence".to_string(),
                path: update.path.clone(),
            });
            output.compatibility_only = true;
            return output;
        }

        for invalidation in extraction.invalidations {
            let metric = invalidation.metric;
            if metric.kind() == MetricKind::Gauge {
                let (projection, affected) = self.invalidate_gauge(invalidation);
                output.projections.insert(metric, projection);
                output.projections.extend(affected);
            } else {
                let projection = self.invalidate_counter(invalidation);
                output.projections.insert(metric, projection);
            }
        }
        for sample in extraction.samples {
            let metric = sample.metric;
            if sample.metric.kind() == MetricKind::Gauge {
                let (projection, affected) = self.observe_gauge(sample);
                output.projections.insert(metric, projection);
                for (affected_metric, affected_projection) in affected {
                    output
                        .projections
                        .insert(affected_metric, affected_projection);
                }
            } else {
                let projection = self.observe_counter(sample);
                output.projections.insert(metric, projection);
            }
        }
        output.eviction_notices = self.pending_eviction_notices.iter().cloned().collect();
        metrics::gauge!("bonsai_interface_metric_active_series").set(self.active_series() as f64);
        metrics::gauge!("bonsai_interface_metric_pending_samples")
            .set(self.pending_samples() as f64);
        metrics::gauge!("bonsai_interface_metric_retained_bytes_estimate")
            .set(self.retained_bytes_estimate() as f64);
        metrics::gauge!("bonsai_interface_metric_duplicate_bookkeeping_entries")
            .set(self.duplicate_bookkeeping_entries() as f64);
        metrics::gauge!("bonsai_interface_metric_invalid_interval_bookkeeping_entries")
            .set(self.invalid_interval_bookkeeping_entries() as f64);
        if self.dropped_eviction_notices_total > 0 {
            output.issues.push(MetricIssue {
                metric_id: None,
                state: MetricValueState::CollectionDiscontinuity,
                reason: format!(
                    "resource ceiling discarded {} pending eviction tombstone(s); persisted measurements may conservatively remain non-current until a new authoritative baseline",
                    self.dropped_eviction_notices_total
                ),
                path: update.path.clone(),
            });
        }
        output
    }

    #[cfg(test)]
    pub(crate) fn set_config_for_test(&mut self, config: InterfaceMetricProcessorConfig) {
        self.config = config;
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

fn authority_json(authority: Option<&MetricAuthorityMetadata>) -> JsonValue {
    match authority {
        Some(authority) => serde_json::json!({
            "class": if authority.authority_suppressed {
                "authority_suppressed_core_execution"
            } else {
                "verified_core_acquisition_execution"
            },
            "authority_suppressed": authority.authority_suppressed,
            "device_identity": authority.device_identity,
            "scope": authority.scope,
            "collector_id": authority.collector_id,
            "authority_epoch": authority.authority_epoch.to_string(),
            "authority_instance": authority.authority_instance.to_string(),
            "collector_session_generation": authority.collector_session_generation.to_string(),
            "execution_generation": authority.execution_generation.to_string(),
            "canonical_subject": authority.canonical_subject(),
        }),
        None => serde_json::json!({
            "class": "compatibility_unverified",
        }),
    }
}

/// Conservative consumer eligibility for persisted typed metric evidence.
/// Persistence alone never proves present authority: the processor is volatile,
/// an eviction tombstone can be dropped under resource pressure, acquisition can
/// stop, and authority can be withdrawn without a subsequent metric observation.
/// Correlation and other consumers may use finalized intervals as historical
/// event-time measurements, but must revalidate exact authority/session continuity
/// before using a last-known sample as evidence of a present condition.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PersistedMetricEligibility {
    InvalidatedNotCurrent,
    FinalizedHistoricalInterval,
    ProvisionalLastKnownUnvalidated,
    LastKnownUnvalidated,
    Ineligible,
}

pub fn classify_persisted_sample_eligibility(value: &JsonValue) -> PersistedMetricEligibility {
    if value.is_null() {
        return PersistedMetricEligibility::Ineligible;
    }
    if value.get("lifecycle").and_then(|v| v.as_str()) == Some("invalidated_not_current") {
        return PersistedMetricEligibility::InvalidatedNotCurrent;
    }
    if value.get("lifecycle").and_then(|v| v.as_str()) == Some("current")
        && value.get("value_state").and_then(|v| v.as_str()) == Some("observed")
    {
        return PersistedMetricEligibility::LastKnownUnvalidated;
    }
    PersistedMetricEligibility::Ineligible
}

pub fn classify_persisted_interval_eligibility(value: &JsonValue) -> PersistedMetricEligibility {
    if value.is_null() {
        return PersistedMetricEligibility::Ineligible;
    }
    if value.get("lifecycle").and_then(|v| v.as_str()) == Some("invalidated_not_current") {
        return PersistedMetricEligibility::InvalidatedNotCurrent;
    }
    match value.get("status").and_then(|v| v.as_str()) {
        Some("finalized") => PersistedMetricEligibility::FinalizedHistoricalInterval,
        Some("provisional") => PersistedMetricEligibility::ProvisionalLastKnownUnvalidated,
        _ => PersistedMetricEligibility::Ineligible,
    }
}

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
            "canonical_subject": sample.canonical_subject_key(),
        },
        "value": sample.value.to_string(),
        "value_state": "observed",
        "event_time_ns": sample.event_time_ns.to_string(),
        "event_time_quality": sample.event_time_quality,
        "receipt_time": "not_available_on_metric_path",
        "position": {
            "sample_fingerprint": sample.sample_fingerprint,
            "semantic_fingerprint": sample.semantic_fingerprint,
            "observation_identity": sample.observation_identity(),
        },
        "continuity_domain": sample.continuity_domain,
        "reset_marker": sample.reset_marker.as_ref(),
        "authority": authority_json(sample.authority.as_ref()),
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
        "currentness": {
            "classification": PersistedMetricEligibility::LastKnownUnvalidated,
            "present_authority": "not_proven_by_persistence",
            "consumer_fence": "positive current-state reasoning requires exact authority/session/continuity revalidation at consumption time",
        },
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
        "canonical_subject": interval.canonical_subject,
        "continuity_domain": interval.continuity_domain,
        "session_id": interval.session_id,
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
        "consumer_eligibility": match interval.status {
            IntervalStatus::Finalized => PersistedMetricEligibility::FinalizedHistoricalInterval,
            IntervalStatus::Provisional => PersistedMetricEligibility::ProvisionalLastKnownUnvalidated,
            _ => PersistedMetricEligibility::Ineligible,
        },
        "present_authority": "not_proven_by_persistence",
        "speed_bps": interval.speed_bps.map(|v| v.to_string()),
        "utilization_ratio": interval.utilization_ratio,
        "utilization_qualification": interval.utilization_qualification,
        "authority": authority_json(interval.authority.as_ref()),
    })
}

fn invalidation_json(
    metric: InterfaceMetric,
    interface_name: &str,
    invalidation: Option<&MetricInvalidation>,
    projection: &SeriesProjection,
    kind: &str,
) -> JsonValue {
    serde_json::json!({
        "metric_id": metric.id(),
        "schema_version": INTERFACE_METRICS_SCHEMA_VERSION,
        "subject": {
            "interface": invalidation
                .or(projection.invalidation.as_ref())
                .map(|i| i.interface_name.clone())
                .unwrap_or_else(|| interface_name.to_string()),
            "class": "physical_interface",
            "canonical_subject": invalidation
                .or(projection.invalidation.as_ref())
                .map(|i| i.canonical_subject_key()),
        },
        "continuity_domain": invalidation
            .or(projection.invalidation.as_ref())
            .map(|i| i.continuity_domain.clone()),
        "value_state": invalidation
            .or(projection.invalidation.as_ref())
            .map(|i| i.state)
            .unwrap_or(MetricValueState::CollectionDiscontinuity),
        "lifecycle": "invalidated_not_current",
        "invalidation_kind": kind,
        "reason": invalidation
            .or(projection.invalidation.as_ref())
            .map(|i| i.reason.clone())
            .unwrap_or_else(|| projection.last_outcome.clone()),
        "event_time_ns": invalidation
            .or(projection.invalidation.as_ref())
            .map(|i| i.event_time_ns.to_string()),
        "authority": authority_json(
            invalidation
                .or(projection.invalidation.as_ref())
                .and_then(|i| i.authority.as_ref())
        ),
        "source": invalidation
            .or(projection.invalidation.as_ref())
            .map(|i| serde_json::json!({
                "target": i.target,
                "collector_id": i.collector_id,
                "plan_id": i.plan_id,
                "session_id": i.session_id,
                "path": i.source_path,
            })),
        "last_outcome": projection.last_outcome,
    })
}

fn parse_json_u64(value: Option<&JsonValue>) -> u64 {
    value
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

fn json_authority_part(value: &JsonValue, key: &str) -> Option<u64> {
    value
        .get("authority")?
        .get(key)?
        .as_str()?
        .parse::<u64>()
        .ok()
}

fn json_authority_rank(value: &JsonValue) -> Option<(u64, u64, u64, u64)> {
    Some((
        json_authority_part(value, "authority_epoch")?,
        json_authority_part(value, "authority_instance")?,
        json_authority_part(value, "collector_session_generation")?,
        json_authority_part(value, "execution_generation")?,
    ))
}

fn json_authority_text<'a>(value: &'a JsonValue, key: &str) -> Option<&'a str> {
    value.get("authority")?.get(key)?.as_str()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MergeAuthorityDecision {
    Replace,
    Keep,
    ScopedCollision,
    AuthorityConflict,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MergeEffectKind {
    Replacement,
    Invalidation,
    Removal,
}

#[derive(Clone)]
struct MergeEffectContext {
    authority: Option<MetricAuthorityMetadata>,
    canonical_subject: String,
    continuity_domain: String,
    event_time_ns: u64,
    kind: MergeEffectKind,
}

impl MergeEffectContext {
    fn replacement_for_sample(sample: &TypedMetricSample) -> Self {
        Self {
            authority: sample.authority.clone(),
            canonical_subject: sample.canonical_subject_key(),
            continuity_domain: sample.continuity_domain.clone(),
            event_time_ns: sample.event_time_ns,
            kind: MergeEffectKind::Replacement,
        }
    }

    fn replacement_for_interval(interval: &DerivedInterval) -> Self {
        Self {
            authority: interval.authority.clone(),
            canonical_subject: interval.canonical_subject.clone(),
            continuity_domain: interval.continuity_domain.clone(),
            event_time_ns: interval.end_event_time_ns,
            kind: MergeEffectKind::Replacement,
        }
    }

    fn invalidation_for(invalidation: &MetricInvalidation) -> Self {
        Self {
            authority: invalidation.authority.clone(),
            canonical_subject: invalidation.canonical_subject_key(),
            continuity_domain: invalidation.continuity_domain.clone(),
            event_time_ns: invalidation.event_time_ns,
            kind: MergeEffectKind::Invalidation,
        }
    }

    fn eviction_for(notice: &SeriesEvictionNotice) -> Self {
        Self {
            authority: notice.authority.clone(),
            canonical_subject: notice.canonical_subject.clone(),
            continuity_domain: notice.continuity_domain.clone(),
            event_time_ns: notice.evicted_through_event_time_ns,
            kind: MergeEffectKind::Invalidation,
        }
    }

    fn removal_from(mut base: Self) -> Self {
        base.kind = MergeEffectKind::Removal;
        base
    }
}

fn projection_effect_context(projection: &SeriesProjection) -> Option<MergeEffectContext> {
    if let Some(invalidation) = projection.invalidation.as_ref() {
        return Some(MergeEffectContext::invalidation_for(invalidation));
    }
    if let Some(sample) = projection.sample.as_ref() {
        return Some(MergeEffectContext::replacement_for_sample(sample));
    }
    if let Some(interval) = projection.interval.as_ref() {
        return Some(MergeEffectContext::replacement_for_interval(interval));
    }
    projection
        .provisional_interval
        .as_ref()
        .map(MergeEffectContext::replacement_for_interval)
}

fn json_event_time_ns(value: &JsonValue) -> u64 {
    parse_json_u64(
        value
            .get("event_time_ns")
            .or_else(|| value.get("end_event_time_ns")),
    )
}

fn json_continuity_domain<'a>(value: &'a JsonValue) -> Option<&'a str> {
    value.get("continuity_domain")?.as_str()
}

fn json_canonical_subject<'a>(value: &'a JsonValue) -> Option<&'a str> {
    json_authority_text(value, "canonical_subject")
        .or_else(|| value.get("subject")?.get("canonical_subject")?.as_str())
}

#[derive(Clone, PartialEq, Eq)]
enum PersistedInterfaceOwnership {
    Unestablished,
    Owned(String),
    Conflicted,
}

fn scanned_metric_subjects(state: &JsonValue) -> BTreeSet<String> {
    let mut subjects = BTreeSet::new();
    for section in ["metrics", "intervals", "provisional_intervals"] {
        if let Some(entries) = state.get(section).and_then(|v| v.as_object()) {
            for value in entries.values() {
                if let Some(subject) = json_canonical_subject(value)
                    && !subject.is_empty()
                {
                    subjects.insert(subject.to_string());
                }
            }
        }
    }
    subjects
}

fn persisted_interface_ownership(state: &JsonValue) -> PersistedInterfaceOwnership {
    let explicit = state
        .get("interface_ownership")
        .and_then(|owner| owner.get("canonical_subject"))
        .and_then(|v| v.as_str())
        .filter(|subject| !subject.is_empty())
        .map(str::to_string);
    let scanned = scanned_metric_subjects(state);
    if scanned.len() > 1 {
        return PersistedInterfaceOwnership::Conflicted;
    }
    match (explicit, scanned.iter().next()) {
        (Some(explicit), Some(scanned)) if explicit.as_str() != scanned.as_str() => {
            PersistedInterfaceOwnership::Conflicted
        }
        (Some(explicit), _) => PersistedInterfaceOwnership::Owned(explicit),
        (None, Some(scanned)) => PersistedInterfaceOwnership::Owned(scanned.clone()),
        (None, None) => {
            if state
                .get("interface_ownership")
                .and_then(|owner| owner.get("state"))
                .and_then(|v| v.as_str())
                == Some("conflicted")
            {
                PersistedInterfaceOwnership::Conflicted
            } else {
                PersistedInterfaceOwnership::Unestablished
            }
        }
    }
}

fn establish_interface_owner(state: &mut JsonValue, context: &MergeEffectContext) {
    let authority = context.authority.as_ref();
    state["interface_ownership"] = serde_json::json!({
        "state": "established",
        "canonical_subject": context.canonical_subject.clone(),
        "scope": authority.map(|a| a.scope.as_str()),
        "device_identity": authority.map(|a| a.device_identity.as_str()),
        "established_by_authority": authority_json(authority),
        "established_event_time_ns": context.event_time_ns.to_string(),
        "policy": "one_canonical_scoped_subject_per_legacy_interface_document_fail_closed",
        "reason": "the legacy Interface node is keyed by management address and interface name; unlike per-metric fencing, this interface-level owner prevents different scoped subjects from silently sharing the document",
    });
}

fn mark_interface_owner_conflict(state: &mut JsonValue, reason: &str) {
    state["interface_ownership"] = serde_json::json!({
        "state": "conflicted",
        "canonical_subject": JsonValue::Null,
        "policy": "one_canonical_scoped_subject_per_legacy_interface_document_fail_closed",
        "reason": reason,
    });
}

fn active_projection_context(projection: &SeriesProjection) -> Option<MergeEffectContext> {
    let has_effect = projection.sample_disposition != ProjectionDisposition::NoChange
        || projection.interval_disposition != ProjectionDisposition::NoChange
        || projection.provisional_disposition != ProjectionDisposition::NoChange;
    if has_effect {
        projection_effect_context(projection)
    } else {
        None
    }
}

/// Apply the interface-level ownership fence before any per-metric merge. The
/// metric-level fence is necessary but not sufficient when one legacy Interface
/// node is shared by scoped evidence: without this wrapper, subject A could own
/// `receive_octets` while subject B silently owned `transmit_octets` in the
/// same document. The fence is deliberately fail-closed rather than a multi-
/// tenant graph migration.
fn enforce_interface_level_ownership(
    state: &mut JsonValue,
    output: &MetricProcessOutput,
) -> MetricProcessOutput {
    let mut filtered = output.clone();
    let mut contexts: Vec<MergeEffectContext> = Vec::new();
    let mut projection_subjects: BTreeMap<InterfaceMetric, String> = BTreeMap::new();
    for notice in &output.eviction_notices {
        contexts.push(MergeEffectContext::eviction_for(notice));
    }
    for (metric, projection) in &output.projections {
        if let Some(context) = active_projection_context(projection) {
            projection_subjects.insert(*metric, context.canonical_subject.clone());
            contexts.push(context);
        }
    }
    if contexts.is_empty() {
        return filtered;
    }

    let output_subjects: BTreeSet<String> = contexts
        .iter()
        .map(|context| context.canonical_subject.clone())
        .filter(|subject| !subject.is_empty())
        .collect();
    let ownership = persisted_interface_ownership(state);
    let owner = match ownership {
        PersistedInterfaceOwnership::Owned(owner) => Some(owner),
        PersistedInterfaceOwnership::Conflicted => None,
        PersistedInterfaceOwnership::Unestablished if output_subjects.len() == 1 => {
            let subject = output_subjects.iter().next().expect("one subject").clone();
            if let Some(context) = contexts
                .iter()
                .find(|context| context.canonical_subject == subject && context.authority.is_some())
            {
                establish_interface_owner(state, context);
                Some(subject)
            } else {
                None
            }
        }
        PersistedInterfaceOwnership::Unestablished => {
            mark_interface_owner_conflict(
                state,
                "one typed metric output carried multiple canonical scoped subjects for the same legacy interface document; all effects suppressed",
            );
            None
        }
    };

    let mut blocked_metrics: BTreeSet<String> = BTreeSet::new();
    let mut blocked_notices = 0usize;
    let Some(owner) = owner else {
        for (metric, projection) in filtered.projections.iter_mut() {
            if projection_subjects.contains_key(metric) {
                blocked_metrics.insert(metric.id().to_string());
                *projection = SeriesProjection::default();
            }
        }
        blocked_notices = filtered.eviction_notices.len();
        filtered.eviction_notices.clear();
        if !blocked_metrics.is_empty() || blocked_notices > 0 {
            filtered.issues.push(MetricIssue {
                metric_id: None,
                state: MetricValueState::UnsupportedMetric,
                reason: "interface ownership is unestablished or conflicted; typed metric effects suppressed fail-closed rather than sharing a legacy interface document".to_string(),
                path: "typed_metric_persistence".to_string(),
            });
        }
        return filtered;
    };

    filtered.eviction_notices.retain(|notice| {
        let keep = notice.canonical_subject == owner;
        if !keep {
            blocked_notices = blocked_notices.saturating_add(1);
        }
        keep
    });
    for (metric, projection) in filtered.projections.iter_mut() {
        if projection_subjects
            .get(metric)
            .is_some_and(|subject| subject != &owner)
        {
            blocked_metrics.insert(metric.id().to_string());
            *projection = SeriesProjection::default();
        }
    }
    if !blocked_metrics.is_empty() || blocked_notices > 0 {
        filtered.issues.push(MetricIssue {
            metric_id: None,
            state: MetricValueState::UnsupportedMetric,
            reason: format!(
                "typed metric evidence for a different canonical scoped subject suppressed by the interface ownership fence (blocked metrics: {}, blocked eviction notices: {})",
                blocked_metrics.iter().cloned().collect::<Vec<_>>().join(","),
                blocked_notices
            ),
            path: "typed_metric_persistence".to_string(),
        });
    }
    filtered
}

/// Compare one intended persisted effect with the already persisted effect for
/// the same metric part. Authority rank orders source replacement. Event time
/// orders evidence only after canonical subject, execution rank and continuity
/// domain have all been established. In particular, `Keep` is never permission
/// to mutate state and missing incoming authority/continuity is fail-closed.
fn merge_authority_decision(
    existing: &JsonValue,
    incoming: &MergeEffectContext,
) -> MergeAuthorityDecision {
    if existing.is_null() {
        return MergeAuthorityDecision::Replace;
    }
    let Some(new_authority) = incoming.authority.as_ref() else {
        return MergeAuthorityDecision::Keep;
    };
    if incoming.canonical_subject.is_empty() || incoming.continuity_domain.is_empty() {
        return MergeAuthorityDecision::Keep;
    }
    let new_rank = new_authority.rank();
    let Some(existing_rank) = json_authority_rank(existing) else {
        // Older/incomplete typed persistence cannot prove a newer verified
        // execution wrong. It is compatibility state and may be repaired by a
        // fully qualified incoming effect; the inverse is never allowed.
        return MergeAuthorityDecision::Replace;
    };
    let existing_subject = json_canonical_subject(existing).unwrap_or("");
    if !existing_subject.is_empty() && existing_subject != incoming.canonical_subject {
        return MergeAuthorityDecision::ScopedCollision;
    }
    if new_rank > existing_rank {
        return MergeAuthorityDecision::Replace;
    }
    if new_rank < existing_rank {
        return MergeAuthorityDecision::Keep;
    }

    let existing_continuity = json_continuity_domain(existing).unwrap_or("");
    if existing_continuity.is_empty() || existing_continuity != incoming.continuity_domain {
        // Same numeric authority rank with missing or different continuity is
        // contradictory execution evidence. It is not ordered by device time.
        return MergeAuthorityDecision::AuthorityConflict;
    }

    let existing_event_time = json_event_time_ns(existing);
    match incoming.kind {
        MergeEffectKind::Replacement => {
            if incoming.event_time_ns >= existing_event_time {
                MergeAuthorityDecision::Replace
            } else {
                MergeAuthorityDecision::Keep
            }
        }
        MergeEffectKind::Invalidation | MergeEffectKind::Removal => {
            // A missing event-time lifecycle marker is a conservative current
            // discontinuity inside the exact same execution. For a point sample
            // the marker invalidates evidence at or before its event-time
            // position. For an interval the correct fence is its start time: a
            // withdrawal inside (or after) the interval makes that interval
            // non-current, while a withdrawal strictly before the interval
            // start must not erase valid post-withdrawal evidence.
            let existing_start_time = parse_json_u64(existing.get("start_event_time_ns"));
            let fence_time = if existing_start_time > 0 {
                existing_start_time
            } else {
                existing_event_time
            };
            if incoming.event_time_ns == 0
                || fence_time == 0
                || incoming.event_time_ns >= fence_time
            {
                MergeAuthorityDecision::Replace
            } else {
                MergeAuthorityDecision::Keep
            }
        }
    }
}

fn persisted_inconsistency_tombstone(
    metric_id: &str,
    reference: &JsonValue,
    reason: &str,
) -> JsonValue {
    serde_json::json!({
        "metric_id": metric_id,
        "schema_version": INTERFACE_METRICS_SCHEMA_VERSION,
        "subject": reference.get("subject").cloned().unwrap_or_else(|| serde_json::json!({})),
        "value_state": MetricValueState::CollectionDiscontinuity,
        "lifecycle": "invalidated_not_current",
        "invalidation_kind": "authority_domain_inconsistency",
        "reason": reason,
        "event_time_ns": reference.get("event_time_ns").cloned().unwrap_or(JsonValue::Null),
        "continuity_domain": reference.get("continuity_domain").cloned().unwrap_or(JsonValue::Null),
        "authority": reference.get("authority").cloned().unwrap_or(JsonValue::Null),
    })
}

fn persisted_identity(value: &JsonValue) -> Option<(String, String, (u64, u64, u64, u64))> {
    if value.is_null()
        || value.get("lifecycle").and_then(|v| v.as_str()) == Some("invalidated_not_current")
    {
        return None;
    }
    Some((
        json_canonical_subject(value)?.to_string(),
        json_continuity_domain(value)?.to_string(),
        json_authority_rank(value)?,
    ))
}

fn reconcile_current_metric_consistency(state: &mut JsonValue, metric_id: &str) {
    let sample_identity = persisted_identity(&state["metrics"][metric_id]);
    let interval_identity = persisted_identity(&state["intervals"][metric_id]);
    let provisional_identity = persisted_identity(&state["provisional_intervals"][metric_id]);
    let consistent_with_sample = |identity: &Option<(String, String, (u64, u64, u64, u64))>| match (
        identity,
        &sample_identity,
    ) {
        (Some((subject, continuity, _)), Some((sample_subject, sample_continuity, _))) => {
            subject == sample_subject && continuity == sample_continuity
        }
        _ => true,
    };
    if !consistent_with_sample(&interval_identity) {
        let reference = state["metrics"][metric_id].clone();
        state["intervals"][metric_id] = persisted_inconsistency_tombstone(
            metric_id,
            &reference,
            "current sample and finalized interval belong to different scoped authority/continuity domains; derived interval suppressed",
        );
        append_limited_issue(
            state,
            merge_collision_issue(
                metric_id,
                "inconsistent current sample/interval authority domains; derived interval suppressed",
            ),
        );
    }
    if !consistent_with_sample(&provisional_identity) {
        state["provisional_intervals"][metric_id] = JsonValue::Null;
        append_limited_issue(
            state,
            merge_collision_issue(
                metric_id,
                "inconsistent current sample/provisional interval authority domains; provisional interval removed",
            ),
        );
    }
}

fn empty_interface_metrics_state() -> JsonValue {
    serde_json::json!({
        "schema_version": INTERFACE_METRICS_SCHEMA_VERSION,
        "metrics": {},
        "intervals": {},
        "provisional_intervals": {},
        "issues": [],
        "unsupported_subject": false,
        "interface_ownership": {
            "state": "unestablished",
            "canonical_subject": JsonValue::Null,
            "policy": "one_canonical_scoped_subject_per_legacy_interface_document_fail_closed",
        },
        "consumer_eligibility_contract": {
            "persisted_measurements_are_last_known_not_presently_authoritative": true,
            "positive_current_reasoning_requires": [
                "lifecycle current and value_state observed",
                "exact canonical scoped subject and continuity domain",
                "authority not suppressed",
                "positive consumption-time revalidation that the same acquisition authority/session remains eligible"
            ],
            "dropped_eviction_notice_behavior": "the affected exact measurement may remain persisted only as last-known/unvalidated evidence; the global drop counter does not prove per-series invalidation",
            "core_restart_behavior": "volatile processor continuity is not proof across restart; persisted samples remain last-known until a fresh authoritative baseline/continuity is observed",
            "inactive_source_behavior": "absence of later observations is not a withdrawal and does not fabricate failure; it also does not keep last-known evidence presently authoritative",
            "authority_withdrawal_behavior": "without a subsequent authoritative metric observation, persisted evidence remains historical/last-known rather than presently authoritative",
            "historical_use": "finalized intervals remain usable as historical event-time measurements within their documented qualification even when they are not current"
        },
        "ordering_policy": {
            "kind": "bounded_same_source_event_time_reorder_with_core_authority_fence",
            "max_reorder_ns": InterfaceMetricProcessorConfig::default().max_reorder_ns.to_string(),
            "max_interval_ns": InterfaceMetricProcessorConfig::default().max_interval_ns.to_string(),
            "authority_order": "(authority_epoch, authority_instance, collector_session_generation, execution_generation); device event time never orders source replacement",
            "finalization": "immutable after same-series newest event time strictly beyond interval end plus max_reorder_ns; later evidence cannot mutate finalized measurements",
            "not_a_global_completeness_watermark": true,
        }
    })
}

fn append_limited_issue(state: &mut JsonValue, issue: JsonValue) {
    let mut issues = state
        .get("issues")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    issues.push(issue);
    let len = issues.len();
    if len > 32 {
        issues = issues.into_iter().skip(len - 32).collect();
    }
    state["issues"] = JsonValue::Array(issues);
}

fn merge_collision_issue(metric_id: &str, reason: &str) -> JsonValue {
    serde_json::json!({
        "metric_id": metric_id,
        "state": MetricValueState::UnsupportedMetric,
        "reason": reason,
        "path": "typed_metric_persistence",
    })
}

/// Merge one processor output into the versioned per-interface evidence JSON.
/// Integers that must survive browser/JavaScript consumers are strings. The
/// processor's explicit projection dispositions — not absent `Option`s or
/// device timestamps alone — decide replacement and invalidation. Authority
/// rank is the source-replacement order; event time orders samples only inside
/// the same verified execution.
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
    if state.get("interface_ownership").is_none() {
        state["interface_ownership"] =
            empty_interface_metrics_state()["interface_ownership"].clone();
    }
    if state.get("consumer_eligibility_contract").is_none() {
        state["consumer_eligibility_contract"] =
            empty_interface_metrics_state()["consumer_eligibility_contract"].clone();
    }
    let filtered_output = enforce_interface_level_ownership(&mut state, output);
    let output = &filtered_output;

    // Processor eviction is explicit projection intent. Tombstones are applied
    // before replacement projections from the same output so a fresh baseline
    // may succeed them, while the authority/event-time fence prevents a delayed
    // eviction notice from erasing newer evidence in the same continuity.
    for notice in &output.eviction_notices {
        let metric_id = notice.metric_id.as_str();
        let context = MergeEffectContext::eviction_for(notice);
        let tombstone = serde_json::json!({
            "metric_id": metric_id,
            "schema_version": INTERFACE_METRICS_SCHEMA_VERSION,
            "subject": {
                "interface": notice.interface_name,
                "class": "physical_interface",
                "canonical_subject": notice.canonical_subject,
            },
            "value_state": MetricValueState::CollectionDiscontinuity,
            "lifecycle": "invalidated_not_current",
            "invalidation_kind": "processor_series_evicted",
            "reason": format!("typed metric continuity state evicted ({}); persisted measurement is historical, not current", notice.reason),
            "event_time_ns": notice.evicted_through_event_time_ns.to_string(),
            "continuity_domain": notice.continuity_domain,
            "eviction_generation": notice.eviction_generation.to_string(),
            "authority": authority_json(notice.authority.as_ref()),
            "source": {
                "target": notice.target,
            },
        });
        for section in ["metrics", "intervals"] {
            match merge_authority_decision(&state[section][metric_id], &context) {
                MergeAuthorityDecision::Replace => {
                    state[section][metric_id] = tombstone.clone();
                }
                MergeAuthorityDecision::Keep => {}
                MergeAuthorityDecision::ScopedCollision
                | MergeAuthorityDecision::AuthorityConflict => {
                    append_limited_issue(
                        &mut state,
                        merge_collision_issue(
                            metric_id,
                            "eviction notice could not establish the exact persisted scoped authority/continuity domain; tombstone suppressed",
                        ),
                    );
                }
            }
        }
        match merge_authority_decision(&state["provisional_intervals"][metric_id], &context) {
            MergeAuthorityDecision::Replace => {
                state["provisional_intervals"][metric_id] = JsonValue::Null;
            }
            MergeAuthorityDecision::Keep => {}
            MergeAuthorityDecision::ScopedCollision | MergeAuthorityDecision::AuthorityConflict => {
                append_limited_issue(
                    &mut state,
                    merge_collision_issue(
                        metric_id,
                        "eviction notice could not establish the exact provisional-interval authority/continuity domain; removal suppressed",
                    ),
                );
            }
        }
        if metric_id == InterfaceMetric::OperationalSpeed.id() {
            for dependent in [
                InterfaceMetric::ReceiveOctets.id(),
                InterfaceMetric::TransmitOctets.id(),
            ] {
                let provisional = &mut state["provisional_intervals"][dependent];
                if !provisional.is_null()
                    && json_canonical_subject(provisional)
                        == Some(notice.canonical_subject.as_str())
                    && json_continuity_domain(provisional)
                        == Some(notice.continuity_domain.as_str())
                {
                    provisional["speed_bps"] = JsonValue::Null;
                    provisional["utilization_ratio"] = JsonValue::Null;
                    provisional["utilization_qualification"] = JsonValue::String(
                        "operational_speed_evicted_currently_unavailable".to_string(),
                    );
                }
            }
        }
        append_limited_issue(
            &mut state,
            serde_json::json!({
                "metric_id": metric_id,
                "state": MetricValueState::CollectionDiscontinuity,
                "reason": format!("processor eviction discarded metric continuity state: {}", notice.reason),
                "path": "typed_metric_processor",
            }),
        );
    }

    for (metric, projection) in &output.projections {
        let metric_id = metric.id();
        match projection.sample_disposition {
            ProjectionDisposition::ReplaceCurrent => {
                if let Some(sample) = projection.sample.as_ref() {
                    let context = MergeEffectContext::replacement_for_sample(sample);
                    match merge_authority_decision(&state["metrics"][metric_id], &context) {
                        MergeAuthorityDecision::Replace => {
                            state["metrics"][metric_id] = sample_json(sample, projection);
                        }
                        MergeAuthorityDecision::Keep => {}
                        MergeAuthorityDecision::ScopedCollision
                        | MergeAuthorityDecision::AuthorityConflict => append_limited_issue(
                            &mut state,
                            merge_collision_issue(
                                metric_id,
                                "same graph interface cannot represent metric evidence for a different or conflicting scoped authority/continuity domain; typed sample suppressed",
                            ),
                        ),
                    }
                }
            }
            ProjectionDisposition::InvalidateCurrent => {
                if let Some(context) = projection_effect_context(projection) {
                    let invalidation = invalidation_json(
                        *metric,
                        output.interface_name.as_deref().unwrap_or(""),
                        None,
                        projection,
                        "metric_sample_invalidated",
                    );
                    match merge_authority_decision(&state["metrics"][metric_id], &context) {
                        MergeAuthorityDecision::Replace => {
                            state["metrics"][metric_id] = invalidation;
                        }
                        MergeAuthorityDecision::Keep => {}
                        MergeAuthorityDecision::ScopedCollision
                        | MergeAuthorityDecision::AuthorityConflict => append_limited_issue(
                            &mut state,
                            merge_collision_issue(
                                metric_id,
                                "sample invalidation does not match the persisted scoped authority/continuity domain; invalidation suppressed",
                            ),
                        ),
                    }
                }
            }
            ProjectionDisposition::NoChange => {}
        }

        match projection.interval_disposition {
            ProjectionDisposition::ReplaceCurrent => {
                if let Some(interval) = projection.interval.as_ref() {
                    let context = MergeEffectContext::replacement_for_interval(interval);
                    match merge_authority_decision(&state["intervals"][metric_id], &context) {
                        MergeAuthorityDecision::Replace => {
                            state["intervals"][metric_id] = interval_json(interval);
                            state["provisional_intervals"][metric_id] = JsonValue::Null;
                        }
                        MergeAuthorityDecision::Keep => {}
                        MergeAuthorityDecision::ScopedCollision
                        | MergeAuthorityDecision::AuthorityConflict => append_limited_issue(
                            &mut state,
                            merge_collision_issue(
                                metric_id,
                                "scoped authority/continuity conflict suppressed typed interval persistence",
                            ),
                        ),
                    }
                }
            }
            ProjectionDisposition::InvalidateCurrent => {
                if let Some(context) = projection_effect_context(projection) {
                    let invalidation = invalidation_json(
                        *metric,
                        output.interface_name.as_deref().unwrap_or(""),
                        None,
                        projection,
                        "metric_interval_invalidated",
                    );
                    match merge_authority_decision(&state["intervals"][metric_id], &context) {
                        MergeAuthorityDecision::Replace => {
                            state["intervals"][metric_id] = invalidation;
                        }
                        MergeAuthorityDecision::Keep => {}
                        MergeAuthorityDecision::ScopedCollision
                        | MergeAuthorityDecision::AuthorityConflict => append_limited_issue(
                            &mut state,
                            merge_collision_issue(
                                metric_id,
                                "interval invalidation does not match the persisted scoped authority/continuity domain; invalidation suppressed",
                            ),
                        ),
                    }
                }
            }
            ProjectionDisposition::NoChange => {}
        }

        match projection.provisional_disposition {
            ProjectionDisposition::ReplaceCurrent => {
                if let Some(interval) = projection.provisional_interval.as_ref() {
                    let context = MergeEffectContext::replacement_for_interval(interval);
                    match merge_authority_decision(
                        &state["provisional_intervals"][metric_id],
                        &context,
                    ) {
                        MergeAuthorityDecision::Replace => {
                            state["provisional_intervals"][metric_id] = interval_json(interval);
                        }
                        MergeAuthorityDecision::Keep => {}
                        MergeAuthorityDecision::ScopedCollision
                        | MergeAuthorityDecision::AuthorityConflict => append_limited_issue(
                            &mut state,
                            merge_collision_issue(
                                metric_id,
                                "scoped authority/continuity conflict suppressed provisional interval persistence",
                            ),
                        ),
                    }
                }
            }
            ProjectionDisposition::InvalidateCurrent => {
                if let Some(context) =
                    projection_effect_context(projection).map(MergeEffectContext::removal_from)
                {
                    match merge_authority_decision(
                        &state["provisional_intervals"][metric_id],
                        &context,
                    ) {
                        MergeAuthorityDecision::Replace => {
                            state["provisional_intervals"][metric_id] = JsonValue::Null;
                        }
                        MergeAuthorityDecision::Keep => {}
                        MergeAuthorityDecision::ScopedCollision
                        | MergeAuthorityDecision::AuthorityConflict => append_limited_issue(
                            &mut state,
                            merge_collision_issue(
                                metric_id,
                                "provisional interval removal does not match the persisted scoped authority/continuity domain; removal suppressed",
                            ),
                        ),
                    }
                }
            }
            ProjectionDisposition::NoChange => {}
        }
        reconcile_current_metric_consistency(&mut state, metric_id);
    }

    if !output.issues.is_empty() {
        for issue in &output.issues {
            append_limited_issue(
                &mut state,
                serde_json::json!({
                    "metric_id": issue.metric_id,
                    "state": issue.state,
                    "reason": issue.reason,
                    "path": issue.path,
                }),
            );
        }
    }
    if output.unsupported_subject {
        state["unsupported_subject"] = JsonValue::Bool(true);
    }
    state.to_string()
}

/// Whether the typed sample effect represented by this projection would win
/// the persisted authority fence for the current-sample part of the typed
/// document. Legacy compatibility writes use this exact decision rather than
/// independently interpreting raw JSON timestamps or values.
pub(crate) fn typed_sample_effect_wins(
    state_json: Option<&JsonValue>,
    metric_id: &str,
    projection: &SeriesProjection,
) -> bool {
    let existing = state_json
        .and_then(|state| state.get("metrics"))
        .and_then(|metrics| metrics.get(metric_id))
        .cloned()
        .unwrap_or(JsonValue::Null);
    let context = match projection.sample_disposition {
        ProjectionDisposition::ReplaceCurrent => projection
            .sample
            .as_ref()
            .map(MergeEffectContext::replacement_for_sample),
        ProjectionDisposition::InvalidateCurrent => projection_effect_context(projection),
        ProjectionDisposition::NoChange => None,
    };
    context.is_some_and(|context| {
        merge_authority_decision(&existing, &context) == MergeAuthorityDecision::Replace
    })
}

/// Whether one eviction notice would win the persisted authority fence for the
/// current-sample part of the typed document. Compatibility columns are a
/// projection of current typed evidence, so a delayed/obsolete eviction must not
/// clear a newer legacy value when its typed tombstone itself is rejected.
pub(crate) fn typed_eviction_effect_wins(
    state_json: Option<&JsonValue>,
    metric_id: &str,
    notice: &SeriesEvictionNotice,
) -> bool {
    let existing = state_json
        .and_then(|state| state.get("metrics"))
        .and_then(|metrics| metrics.get(metric_id))
        .cloned()
        .unwrap_or(JsonValue::Null);
    let context = MergeEffectContext::eviction_for(notice);
    merge_authority_decision(&existing, &context) == MergeAuthorityDecision::Replace
}

/// True when the persisted typed document carries a complete verified typed
/// authority for this metric, even if the current value is invalidated. Such
/// authority remains the semantic fence: unverified legacy/summary evidence
/// must not resurrect or replace the compatibility representation.
pub(crate) fn typed_metric_has_qualified_authority(
    state_json: Option<&JsonValue>,
    metric_id: &str,
) -> bool {
    let Some(metric) = state_json
        .and_then(|state| state.get("metrics"))
        .and_then(|metrics| metrics.get(metric_id))
    else {
        return false;
    };
    json_authority_rank(metric).is_some()
        && metric
            .get("authority")
            .and_then(|authority| authority.get("authority_suppressed"))
            .and_then(|v| v.as_bool())
            == Some(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::gnmi::{Path, PathElem};
    use serde_json::json;
    use std::collections::HashMap;

    fn elem(name: &str, key: Option<(&str, &str)>) -> PathElem {
        let mut keys = HashMap::new();
        if let Some((k, v)) = key {
            keys.insert(k.to_string(), v.to_string());
        }
        PathElem {
            name: name.to_string(),
            key: keys,
        }
    }

    fn oc_counter_leaf(interface: &str, leaf: &str) -> Path {
        Path {
            origin: "openconfig".to_string(),
            elem: vec![
                elem("openconfig-interfaces:interfaces", None),
                elem("openconfig-interfaces:interface", Some(("name", interface))),
                elem("openconfig-interfaces:state", None),
                elem("openconfig-interfaces:counters", None),
                elem(&format!("openconfig-interfaces:{leaf}"), None),
            ],
            ..Default::default()
        }
    }

    fn oc_speed_leaf(interface: &str, leaf: &str) -> Path {
        Path {
            origin: "openconfig".to_string(),
            elem: vec![
                elem("openconfig-interfaces:interfaces", None),
                elem("openconfig-interfaces:interface", Some(("name", interface))),
                elem("openconfig-if-ethernet:ethernet", None),
                elem("openconfig-if-ethernet:state", None),
                elem(&format!("openconfig-if-ethernet:{leaf}"), None),
            ],
            ..Default::default()
        }
    }

    fn authority(exec: u64) -> MetricAuthorityMetadata {
        MetricAuthorityMetadata {
            device_identity: "inventory:test:device:device-a".to_string(),
            scope: "scope-a".to_string(),
            collector_id: "collector-a".to_string(),
            authority_epoch: 7,
            authority_instance: 1,
            collector_session_generation: 3,
            execution_generation: exec,
            authority_suppressed: false,
        }
    }

    fn base_update(
        timestamp_ns: i64,
        path: String,
        value: JsonValue,
        gnmi_path: Vec<Path>,
        exec: u64,
    ) -> TelemetryUpdate {
        TelemetryUpdate {
            target: "192.0.2.10:57400".to_string(),
            vendor: "srlinux".to_string(),
            hostname: "leaf1".to_string(),
            role: String::new(),
            site: String::new(),
            timestamp_ns,
            path,
            value,
            plan_id: "plan-a".to_string(),
            session_id: format!("session-{exec}"),
            source_protocol: "gnmi".to_string(),
            gnmi_path,
            is_delete: false,
            collector_id: "collector-a".to_string(),
            critical_observation: None,
            metric_authority: Some(authority(exec)),
        }
    }

    fn counter_update(
        timestamp_ns: i64,
        interface: &str,
        value: u64,
        exec: u64,
    ) -> TelemetryUpdate {
        base_update(
            timestamp_ns,
            format!("/interfaces/interface[name={interface}]/state/counters"),
            json!({"in-octets": value.to_string(), "last-clear": "2026-12-01T00:00:00Z"}),
            vec![
                oc_counter_leaf(interface, "in-octets"),
                oc_counter_leaf(interface, "last-clear"),
            ],
            exec,
        )
    }

    fn counter_delete(timestamp_ns: i64, interface: &str, exec: u64) -> TelemetryUpdate {
        let mut update = base_update(
            timestamp_ns,
            format!("/interfaces/interface[name={interface}]/state/counters/in-octets"),
            JsonValue::Null,
            vec![oc_counter_leaf(interface, "in-octets")],
            exec,
        );
        update.is_delete = true;
        update
    }

    fn speed_delete(timestamp_ns: i64, interface: &str, exec: u64) -> TelemetryUpdate {
        let mut update = base_update(
            timestamp_ns,
            format!("/interfaces/interface[name={interface}]/ethernet/state/negotiated-port-speed"),
            JsonValue::Null,
            vec![oc_speed_leaf(interface, "negotiated-port-speed")],
            exec,
        );
        update.is_delete = true;
        update
    }

    fn speed_update(timestamp_ns: i64, interface: &str, token: &str, exec: u64) -> TelemetryUpdate {
        base_update(
            timestamp_ns,
            format!("/interfaces/interface[name={interface}]/ethernet/state"),
            json!({"negotiated-port-speed": token}),
            vec![oc_speed_leaf(interface, "negotiated-port-speed")],
            exec,
        )
    }

    #[test]
    fn interface_metrics_authority_replacement_ignores_device_timestamp_order() {
        let mut processor = InterfaceMetricProcessor::default();
        processor.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        let second = processor.process_update(&counter_update(2_000_000_000, "eth0", 200, 1));
        let interval = second.projections[&InterfaceMetric::ReceiveOctets]
            .provisional_interval
            .as_ref()
            .expect("provisional interval");
        assert_eq!(interval.delta, 100);
        assert_eq!(interval.rate, Some(800.0));

        // Higher-rank replacement authority has a lower device timestamp: it
        // creates a fresh baseline rather than being rejected as stale.
        let replacement = processor.process_update(&counter_update(1_500_000_000, "eth0", 50, 2));
        let projection = &replacement.projections[&InterfaceMetric::ReceiveOctets];
        assert_eq!(projection.last_outcome, "initial_baseline");
        assert!(projection.interval.is_none());
        assert!(projection.provisional_interval.is_none());

        // Delayed obsolete authority with a newer device timestamp cannot
        // regain metric authority or mutate the replacement baseline.
        let obsolete = processor.process_update(&counter_update(3_000_000_000, "eth0", 900, 1));
        let projection = &obsolete.projections[&InterfaceMetric::ReceiveOctets];
        assert_eq!(projection.last_outcome, "obsolete_lower_authority_evidence");
        assert!(!projection.source_accepted);
    }

    #[test]
    fn interface_metrics_authority_suppression_invalidates_matching_current_series() {
        let mut processor = InterfaceMetricProcessor::default();
        processor.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        let second = processor.process_update(&counter_update(2_000_000_000, "eth0", 200, 1));
        assert!(
            second.projections[&InterfaceMetric::ReceiveOctets]
                .provisional_interval
                .is_some()
        );

        let mut suppressed = counter_update(3_000_000_000, "eth0", 300, 1);
        suppressed
            .metric_authority
            .as_mut()
            .expect("authority")
            .authority_suppressed = true;
        let output = processor.process_update(&suppressed);
        let projection = &output.projections[&InterfaceMetric::ReceiveOctets];
        assert_eq!(projection.last_outcome, "authority_suppressed_not_current");
        assert_eq!(
            projection.sample_disposition,
            ProjectionDisposition::InvalidateCurrent
        );
        assert_eq!(
            projection.interval_disposition,
            ProjectionDisposition::InvalidateCurrent
        );
        assert!(projection.provisional_interval.is_none());
        assert!(output.compatibility_only);
        assert!(
            output
                .issues
                .iter()
                .any(|issue| issue.state == MetricValueState::AuthorityUnverified)
        );
    }

    #[test]
    fn interface_metrics_withdrawal_breaks_continuity_but_omission_does_not() {
        let mut processor = InterfaceMetricProcessor::default();
        processor.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        processor.process_update(&counter_update(2_000_000_000, "eth0", 200, 1));
        let withdrawn = processor.process_update(&counter_delete(3_000_000_000, "eth0", 1));
        let projection = &withdrawn.projections[&InterfaceMetric::ReceiveOctets];
        assert_eq!(
            projection.sample_disposition,
            ProjectionDisposition::InvalidateCurrent
        );
        assert_eq!(
            projection.interval_disposition,
            ProjectionDisposition::InvalidateCurrent
        );

        // The first post-withdrawal value is a fresh baseline, not a rate
        // across the withdrawn interval.
        let after = processor.process_update(&counter_update(4_000_000_000, "eth0", 200, 1));
        let projection = &after.projections[&InterfaceMetric::ReceiveOctets];
        assert!(projection.interval.is_none());
        assert!(projection.provisional_interval.is_none());

        // A partial grouped notification with no unrelated leaf creates no
        // invalidation; the same metric can continue when next observed.
        processor.process_update(&counter_update(5_000_000_000, "eth0", 250, 1));
        let continued = processor.process_update(&counter_update(6_000_000_000, "eth0", 350, 1));
        let interval = continued.projections[&InterfaceMetric::ReceiveOctets]
            .provisional_interval
            .as_ref()
            .expect("continued interval");
        assert_eq!(interval.delta, 100);
    }

    #[test]
    fn interface_metrics_same_timestamp_contradiction_suppresses_authoritative_rate() {
        let mut processor = InterfaceMetricProcessor::default();
        processor.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        processor.process_update(&counter_update(1_000_000_000, "eth0", 200, 1));
        let out = processor.process_update(&counter_update(2_000_000_000, "eth0", 300, 1));
        let projection = &out.projections[&InterfaceMetric::ReceiveOctets];
        let interval = projection
            .provisional_interval
            .as_ref()
            .expect("invalid interval evidence");
        assert_eq!(interval.status, IntervalStatus::Invalid);
        assert_eq!(
            interval.qualification,
            IntervalQualification::AmbiguousSameTimestamp
        );
        assert!(interval.rate.is_none());
    }

    #[test]
    fn interface_metrics_unverified_authority_is_compatibility_only() {
        let mut update = counter_update(1_000_000_000, "eth0", 100, 1);
        update.metric_authority = None;
        let mut processor = InterfaceMetricProcessor::default();
        let out = processor.process_update(&update);
        assert!(out.compatibility_only);
        assert!(out.projections.is_empty());
        assert!(
            out.issues
                .iter()
                .any(|issue| issue.state == MetricValueState::AuthorityUnverified)
        );
    }

    #[test]
    fn interface_metrics_rejects_foreign_speed_identityref() {
        let extraction = extract_interface_metrics(&speed_update(
            1_000_000_000,
            "eth0",
            "foreign-module:SPEED_100GB",
            1,
        ));
        assert!(extraction.samples.is_empty());
        assert!(
            extraction
                .invalidations
                .iter()
                .any(
                    |invalidation| invalidation.metric == InterfaceMetric::OperationalSpeed
                        && invalidation.state == MetricValueState::InvalidRepresentation
                )
        );
    }

    #[test]
    fn interface_metrics_speed_as_of_and_finalized_interval_stability() {
        let mut processor = InterfaceMetricProcessor::default();
        processor.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        processor.process_update(&counter_update(2_000_000_000, "eth0", 200, 1));
        // Late-but-in-bound speed evidence requalifies the still-pending
        // interval before a later sample finalizes it.
        processor.process_update(&speed_update(
            500_000_000,
            "eth0",
            "openconfig-if-ethernet:SPEED_100GB",
            1,
        ));
        let fin = processor.process_update(&counter_update(10_000_000_000, "eth0", 300, 1));
        let interval = fin.projections[&InterfaceMetric::ReceiveOctets]
            .interval
            .as_ref()
            .expect("finalized interval");
        assert_eq!(interval.status, IntervalStatus::Finalized);
        assert_eq!(interval.start_event_time_ns, 1_000_000_000);
        assert_eq!(interval.end_event_time_ns, 2_000_000_000);
        assert_eq!(interval.speed_bps, Some(100_000_000_000));
        assert_eq!(interval.utilization_ratio, Some(800.0 / 100_000_000_000.0));
        let stable_id = interval.interval_id.clone();
        let stable_ratio = interval.utilization_ratio;

        // A later speed observation must not retroactively mutate the
        // finalized interval.
        let later = processor.process_update(&speed_update(
            11_000_000_000,
            "eth0",
            "openconfig-if-ethernet:SPEED_10GB",
            1,
        ));
        assert!(
            later
                .projections
                .contains_key(&InterfaceMetric::OperationalSpeed)
        );
        let unchanged = processor.process_update(&counter_update(12_000_000_000, "eth0", 400, 1));
        let interval = unchanged.projections[&InterfaceMetric::ReceiveOctets]
            .interval
            .as_ref()
            .expect("finalized interval retained");
        assert_eq!(interval.interval_id, stable_id);
        assert_eq!(interval.utilization_ratio, stable_ratio);
    }

    #[test]
    fn interface_metrics_reordered_event_time_replay_is_deterministic() {
        let ordered = vec![
            speed_update(500_000_000, "eth0", "openconfig-if-ethernet:SPEED_100GB", 1),
            counter_update(1_000_000_000, "eth0", 100, 1),
            counter_update(2_000_000_000, "eth0", 200, 1),
            counter_update(10_000_000_000, "eth0", 300, 1),
        ];
        let reordered = vec![
            counter_update(2_000_000_000, "eth0", 200, 1),
            counter_update(1_000_000_000, "eth0", 100, 1),
            speed_update(500_000_000, "eth0", "openconfig-if-ethernet:SPEED_100GB", 1),
            counter_update(10_000_000_000, "eth0", 300, 1),
        ];
        let snapshot = |updates: &[TelemetryUpdate]| {
            let mut processor = InterfaceMetricProcessor::default();
            for update in updates {
                processor.process_update(update);
            }
            let state = processor.counters.values().next().expect("counter series");
            let interval = state.latest_interval.as_ref().expect("finalized interval");
            (
                interval.interval_id.clone(),
                interval.start_event_time_ns,
                interval.end_event_time_ns,
                interval.elapsed_ns,
                interval.delta,
                interval.rate,
                interval.speed_bps,
                interval.utilization_ratio,
                interval.status.clone(),
                interval.qualification.clone(),
            )
        };
        assert_eq!(snapshot(&ordered), snapshot(&reordered));
    }

    #[test]
    fn interface_metrics_speed_unknown_and_withdrawal_invalidate_speed_evidence() {
        let extraction = extract_interface_metrics(&speed_update(
            1_000_000_000,
            "eth0",
            "openconfig-if-ethernet:SPEED_UNKNOWN",
            1,
        ));
        assert!(
            extraction
                .invalidations
                .iter()
                .any(
                    |invalidation| invalidation.metric == InterfaceMetric::OperationalSpeed
                        && invalidation.state == MetricValueState::ExplicitlyUnavailable
                )
        );

        let mut processor = InterfaceMetricProcessor::default();
        processor.process_update(&speed_update(
            1_000_000_000,
            "eth0",
            "openconfig-if-ethernet:SPEED_100GB",
            1,
        ));
        let withdrawn = processor.process_update(&speed_delete(2_000_000_000, "eth0", 1));
        let projection = &withdrawn.projections[&InterfaceMetric::OperationalSpeed];
        assert_eq!(
            projection.sample_disposition,
            ProjectionDisposition::InvalidateCurrent
        );
        assert_eq!(projection.last_outcome, "current_speed_invalidated");
    }

    #[test]
    fn interface_metrics_bounded_series_eviction_and_duplicate_bookkeeping() {
        let mut processor = InterfaceMetricProcessor::new(InterfaceMetricProcessorConfig {
            max_series: 2,
            max_samples_per_series: 2,
            max_duplicate_ids_per_series: 4,
            max_invalid_interval_ids_per_series: 4,
            ..InterfaceMetricProcessorConfig::default()
        });
        for interface in ["a", "b", "c", "d"] {
            processor.process_update(&counter_update(1_000_000_000, interface, 100, 1));
        }
        assert!(processor.active_series() <= 2);
        assert!(processor.eviction_count() > 0);
        for _ in 0..10 {
            processor.process_update(&counter_update(1_000_000_000, "c", 100, 1));
        }
        assert!(processor.duplicate_bookkeeping_entries() <= 8);
    }

    fn current_rss_bytes() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| {
                status
                    .lines()
                    .find(|line| line.starts_with("VmRSS:"))
                    .and_then(|line| line.split_whitespace().nth(1)?.parse::<u64>().ok())
            })
            .unwrap_or(0)
            .saturating_mul(1024)
    }

    #[test]
    fn interface_metrics_repeated_eviction_notice_generations_are_unique() {
        let mut processor = InterfaceMetricProcessor::new(InterfaceMetricProcessorConfig {
            max_series: 1,
            ..InterfaceMetricProcessorConfig::default()
        });
        processor.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        let first = processor.process_update(&counter_update(1_000_000_000, "eth1", 100, 1));
        assert_eq!(first.eviction_notices.len(), 1);
        let second = processor.process_update(&counter_update(2_000_000_000, "eth0", 200, 1));
        let generations = second
            .eviction_notices
            .iter()
            .map(|notice| notice.eviction_generation)
            .collect::<Vec<_>>();
        assert_eq!(generations.len(), 2);
        assert_ne!(generations[0], generations[1]);
        assert!(generations.iter().all(|generation| *generation > 0));
    }

    #[test]
    fn interface_metrics_resource_workload_reaches_configured_ceiling() {
        let started = std::time::Instant::now();
        let mut processor = InterfaceMetricProcessor::new(InterfaceMetricProcessorConfig {
            max_series: 64,
            max_samples_per_series: 8,
            max_duplicate_ids_per_series: 16,
            max_invalid_interval_ids_per_series: 16,
            max_retained_bytes: 1024 * 1024,
            ..InterfaceMetricProcessorConfig::default()
        });
        let mut updates = 0u64;
        // Series churn, ordinary event-time intervals, duplicate retries,
        // late samples and large but valid interface/provenance strings. This
        // is intentionally volatile processor load, not a durable-history test.
        for round in 0..40u64 {
            for interface_index in 0..200u64 {
                let interface = format!("ethernet-1/{interface_index}-{}", "x".repeat(32));
                let ts = 1_000_000_000u64 + round * 1_000_000_000;
                let value = round * 1000 + interface_index;
                let output =
                    processor.process_update(&counter_update(ts as i64, &interface, value, 1));
                // The production graph writer acknowledges notices after a
                // successful persistence boundary; model that successful lane
                // here so the workload measures retained active series rather
                // than an artificial permanently failed notice channel.
                processor.acknowledge_eviction_notices(&output.eviction_notices);
                updates += 1;
                if round % 5 == 0 && interface_index % 17 == 0 {
                    // Exact duplicate retry.
                    let output =
                        processor.process_update(&counter_update(ts as i64, &interface, value, 1));
                    processor.acknowledge_eviction_notices(&output.eviction_notices);
                    updates += 1;
                }
                if round > 4 && interface_index % 23 == 0 {
                    // Late/out-of-order sample inside or beyond the reordering
                    // horizon depending on the round.
                    let output = processor.process_update(&counter_update(
                        (ts - 400_000_000) as i64,
                        &interface,
                        value.saturating_sub(1),
                        1,
                    ));
                    processor.acknowledge_eviction_notices(&output.eviction_notices);
                    updates += 1;
                }
            }
        }
        let wall = started.elapsed();
        let active = processor.active_series();
        let pending = processor.pending_samples();
        let duplicates = processor.duplicate_bookkeeping_entries();
        let invalid_ids = processor.invalid_interval_bookkeeping_entries();
        let retained = processor.retained_bytes_estimate();
        let evictions = processor.eviction_count();
        let rss = current_rss_bytes();
        println!(
            "oi3_resource_workload updates={updates} wall_ms={} rate_updates_per_sec={:.0} active_series={active} pending_samples={pending} duplicate_bookkeeping={duplicates} invalid_interval_bookkeeping={invalid_ids} retained_estimate_bytes={retained} evictions={evictions} peak_or_current_rss_bytes={rss}",
            wall.as_millis(),
            updates as f64 / wall.as_secs_f64().max(0.001),
        );
        assert_eq!(
            active, 64,
            "bounded workload should retain the configured active-series ceiling"
        );
        assert!(
            pending <= 64 * 8,
            "pending samples exceeded analytical ceiling"
        );
        assert!(duplicates <= 64 * 16);
        assert!(invalid_ids <= 64 * 16);
        assert!(retained <= 1024 * 1024 + 4096);
        assert!(evictions > 0, "series churn should exercise eviction");
    }

    #[test]
    fn interface_metrics_invalidation_heavy_resource_workload_is_bounded() {
        let started = std::time::Instant::now();
        let mut processor = InterfaceMetricProcessor::new(InterfaceMetricProcessorConfig {
            max_series: 32,
            max_samples_per_series: 4,
            max_duplicate_ids_per_series: 8,
            max_invalid_interval_ids_per_series: 8,
            max_pending_eviction_notices: 32,
            max_retained_bytes: 512 * 1024,
            ..InterfaceMetricProcessorConfig::default()
        });
        let mut updates = 0u64;
        for round in 0..120u64 {
            let interface = format!("eth-invalid-{}", round % 48);
            let base = 1_000_000_000 + round * 2_000_000_000;
            for (value, offset) in [
                (10_000u64 - round, 0u64),
                (9_000u64 - round, 1_000_000_000u64),
            ] {
                let output = processor.process_update(&counter_update(
                    (base + offset) as i64,
                    &interface,
                    value,
                    1,
                ));
                processor.acknowledge_eviction_notices(&output.eviction_notices);
                updates += 1;
            }
            let ts = base + 1_500_000_000;
            let update = if round % 2 == 0 {
                speed_delete(ts as i64, &interface, 1)
            } else {
                speed_update(ts as i64, &interface, "SPEED_UNKNOWN", 1)
            };
            let output = processor.process_update(&update);
            processor.acknowledge_eviction_notices(&output.eviction_notices);
            updates += 1;
        }
        let wall = started.elapsed();
        let retained = processor.retained_bytes_estimate();
        let rss = current_rss_bytes();
        println!(
            "oi3_invalidation_workload updates={updates} wall_ms={} rate_updates_per_sec={:.0} active_series={} invalid_interval_bookkeeping={} retained_estimate_bytes={retained} evictions={} dropped_eviction_notices={} peak_or_current_rss_bytes={rss}",
            wall.as_millis(),
            updates as f64 / wall.as_secs_f64().max(0.001),
            processor.active_series(),
            processor.invalid_interval_bookkeeping_entries(),
            processor.eviction_count(),
            processor.dropped_eviction_notice_count(),
        );
        assert!(processor.invalid_interval_bookkeeping_entries() > 0);
        assert!(processor.invalid_interval_bookkeeping_entries() <= 32 * 8);
        assert!(retained <= 512 * 1024 + 4096);
        assert!(processor.active_series() <= 32);
    }

    #[test]
    fn interface_metrics_persisted_eligibility_is_conservatively_last_known() {
        let mut processor = InterfaceMetricProcessor::default();
        processor.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        processor.process_update(&counter_update(2_000_000_000, "eth0", 200, 1));
        let finalized = processor.process_update(&counter_update(10_000_000_000, "eth0", 300, 1));
        let persisted = merge_metric_output_json(None, &finalized);
        let json: JsonValue = serde_json::from_str(&persisted).expect("persisted json");
        let sample = &json["metrics"][InterfaceMetric::ReceiveOctets.id()];
        let interval = &json["intervals"][InterfaceMetric::ReceiveOctets.id()];

        assert_eq!(sample["lifecycle"], "current");
        assert_eq!(
            classify_persisted_sample_eligibility(sample),
            PersistedMetricEligibility::LastKnownUnvalidated
        );
        assert_eq!(
            sample["currentness"]["present_authority"],
            "not_proven_by_persistence"
        );
        assert_eq!(
            classify_persisted_interval_eligibility(interval),
            PersistedMetricEligibility::FinalizedHistoricalInterval
        );
        assert_eq!(
            json["consumer_eligibility_contract"]["persisted_measurements_are_last_known_not_presently_authoritative"],
            true
        );

        // If a resource-bound eviction notice is dropped, no tombstone reaches
        // this document. The remaining sample is still not positive current
        // authority; it is only last-known/unvalidated evidence. The same
        // conservative classification covers core restart, inactive source and
        // authority withdrawal without a subsequent metric observation.
        assert_eq!(
            classify_persisted_sample_eligibility(sample),
            PersistedMetricEligibility::LastKnownUnvalidated
        );

        let withdrawn = processor.process_update(&counter_delete(11_000_000_000, "eth0", 1));
        let merged = merge_metric_output_json(Some(&persisted), &withdrawn);
        let json: JsonValue = serde_json::from_str(&merged).expect("withdrawn json");
        let sample = &json["metrics"][InterfaceMetric::ReceiveOctets.id()];
        assert_eq!(
            classify_persisted_sample_eligibility(sample),
            PersistedMetricEligibility::InvalidatedNotCurrent
        );
    }

    #[test]
    fn interface_metrics_delayed_eviction_fence_does_not_beat_newer_current_evidence() {
        let mut processor = InterfaceMetricProcessor::default();
        let accepted = processor.process_update(&counter_update(3_000_000_000, "eth0", 300, 2));
        let persisted = merge_metric_output_json(None, &accepted);
        let persisted_json: JsonValue = serde_json::from_str(&persisted).expect("persisted json");
        let sample = accepted
            .projections
            .get(&InterfaceMetric::ReceiveOctets)
            .and_then(|projection| projection.sample.as_ref())
            .expect("accepted sample");
        let notice = SeriesEvictionNotice {
            metric_id: InterfaceMetric::ReceiveOctets.id().to_string(),
            interface_name: sample.interface_name.clone(),
            target: sample.target.clone(),
            canonical_subject: sample.canonical_subject_key(),
            scope: sample.authority.as_ref().expect("authority").scope.clone(),
            device_identity: sample
                .authority
                .as_ref()
                .expect("authority")
                .device_identity
                .clone(),
            continuity_domain: sample.continuity_domain.clone(),
            authority: sample.authority.clone(),
            evicted_through_event_time_ns: 2_000_000_000,
            eviction_generation: 1,
            reason: "test delayed eviction".to_string(),
        };
        assert!(!typed_eviction_effect_wins(
            Some(&persisted_json),
            InterfaceMetric::ReceiveOctets.id(),
            &notice
        ));

        let mut old_processor = InterfaceMetricProcessor::default();
        let old = old_processor.process_update(&counter_update(1_000_000_000, "eth0", 100, 2));
        let old_persisted = merge_metric_output_json(None, &old);
        let old_json: JsonValue = serde_json::from_str(&old_persisted).expect("old json");
        assert!(typed_eviction_effect_wins(
            Some(&old_json),
            InterfaceMetric::ReceiveOctets.id(),
            &notice
        ));
    }

    #[test]
    fn interface_metrics_merge_withdrawal_removes_stale_current_interval() {
        let mut processor = InterfaceMetricProcessor::default();
        processor.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        let valid = processor.process_update(&counter_update(2_000_000_000, "eth0", 200, 1));
        let persisted = merge_metric_output_json(None, &valid);
        let withdrawn = processor.process_update(&counter_delete(3_000_000_000, "eth0", 1));
        let persisted = merge_metric_output_json(Some(&persisted), &withdrawn);
        let json: JsonValue = serde_json::from_str(&persisted).unwrap();
        let interval = &json["intervals"][InterfaceMetric::ReceiveOctets.id()];
        assert_eq!(interval["lifecycle"], "invalidated_not_current");
        assert!(interval.get("rate").is_none() || interval["rate"].is_null());
    }

    fn with_scope(mut update: TelemetryUpdate, scope: &str) -> TelemetryUpdate {
        if let Some(authority) = update.metric_authority.as_mut() {
            authority.scope = scope.to_string();
        }
        update
    }

    fn merged_metric<'a>(persisted: &'a str, metric: InterfaceMetric) -> serde_json::Value {
        let json: serde_json::Value = serde_json::from_str(persisted).unwrap();
        json["metrics"][metric.id()].clone()
    }

    #[test]
    fn interface_metrics_persisted_invalidation_respects_authority_and_scope_fence() {
        // Current authoritative execution B persisted; obsolete execution A
        // withdrawal from a restarted processor must not erase it.
        let mut authoritative = InterfaceMetricProcessor::default();
        authoritative.process_update(&counter_update(1_000_000_000, "eth0", 100, 2));
        let accepted = authoritative.process_update(&counter_update(2_000_000_000, "eth0", 200, 2));
        let persisted = merge_metric_output_json(None, &accepted);

        let mut obsolete = InterfaceMetricProcessor::default();
        let obsolete_withdrawal =
            obsolete.process_update(&counter_delete(3_000_000_000, "eth0", 1));
        let merged = merge_metric_output_json(Some(&persisted), &obsolete_withdrawal);
        let metric = merged_metric(&merged, InterfaceMetric::ReceiveOctets);
        assert_eq!(metric["lifecycle"], "current");
        assert_eq!(metric["value"], "200");
        assert_eq!(metric["authority"]["execution_generation"], "2");

        // Same external device/interface, different acquisition scope: a scope-B
        // withdrawal must not invalidate scope-A evidence.
        let mut scoped = InterfaceMetricProcessor::default();
        let withdrawal = scoped.process_update(&with_scope(
            counter_delete(4_000_000_000, "eth0", 1),
            "scope-b",
        ));
        let merged = merge_metric_output_json(Some(&persisted), &withdrawal);
        let metric = merged_metric(&merged, InterfaceMetric::ReceiveOctets);
        assert_eq!(metric["lifecycle"], "current");
        assert_eq!(metric["authority"]["scope"], "scope-a");
        assert_eq!(metric["value"], "200");

        // Restarted same-authority processor emitting an older lifecycle marker:
        // event-time fencing still protects the newer sample.
        let mut restarted = InterfaceMetricProcessor::default();
        let old_withdrawal = restarted.process_update(&counter_delete(1_500_000_000, "eth0", 2));
        let merged = merge_metric_output_json(Some(&persisted), &old_withdrawal);
        let metric = merged_metric(&merged, InterfaceMetric::ReceiveOctets);
        assert_eq!(metric["lifecycle"], "current");
        assert_eq!(metric["value"], "200");
    }

    #[test]
    fn interface_metrics_persisted_replacement_is_authority_ordered_not_timestamp_ordered() {
        let mut first = InterfaceMetricProcessor::default();
        first.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        let first_newer_time =
            first.process_update(&counter_update(10_000_000_000, "eth0", 900, 1));
        let persisted = merge_metric_output_json(None, &first_newer_time);

        // Higher-rank replacement with rollback of the device clock wins.
        let mut replacement_processor = InterfaceMetricProcessor::default();
        let replacement =
            replacement_processor.process_update(&counter_update(5_000_000_000, "eth0", 50, 2));
        let merged = merge_metric_output_json(Some(&persisted), &replacement);
        let metric = merged_metric(&merged, InterfaceMetric::ReceiveOctets);
        assert_eq!(metric["value"], "50");
        assert_eq!(metric["event_time_ns"], "5000000000");
        assert_eq!(metric["authority"]["execution_generation"], "2");

        // Historical lower-rank evidence carrying a newer device timestamp does
        // not supersede that authoritative replacement.
        let mut historical = InterfaceMetricProcessor::default();
        historical.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        let historical_newer =
            historical.process_update(&counter_update(11_000_000_000, "eth0", 999, 1));
        let merged = merge_metric_output_json(Some(&merged), &historical_newer);
        let metric = merged_metric(&merged, InterfaceMetric::ReceiveOctets);
        assert_eq!(metric["value"], "50");
        assert_eq!(metric["authority"]["execution_generation"], "2");
    }

    #[test]
    fn interface_metrics_stale_provisional_output_cannot_replace_newer_persisted_projection() {
        let mut processor = InterfaceMetricProcessor::default();
        processor.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        let stale = processor.process_update(&counter_update(2_000_000_000, "eth0", 200, 1));
        let newer = processor.process_update(&counter_update(10_000_000_000, "eth0", 300, 1));
        let persisted = merge_metric_output_json(None, &newer);
        let merged = merge_metric_output_json(Some(&persisted), &stale);
        let json: serde_json::Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(
            json["provisional_intervals"][InterfaceMetric::ReceiveOctets.id()]["end_event_time_ns"],
            "10000000000"
        );
        assert_eq!(
            json["metrics"][InterfaceMetric::ReceiveOctets.id()]["event_time_ns"],
            "10000000000"
        );
    }

    #[test]
    fn interface_metrics_withdrawal_clears_only_affected_metric_and_provisional_interval() {
        let mut processor = InterfaceMetricProcessor::default();
        let path = "/interfaces/interface[name=eth0]/state/counters".to_string();
        let update = base_update(
            1_000_000_000,
            path.clone(),
            json!({"in-octets": "100", "out-octets": "200", "last-clear": "2026-12-01T00:00:00Z"}),
            vec![
                oc_counter_leaf("eth0", "in-octets"),
                oc_counter_leaf("eth0", "out-octets"),
                oc_counter_leaf("eth0", "last-clear"),
            ],
            1,
        );
        processor.process_update(&update);
        let mut second = update.clone();
        second.timestamp_ns = 2_000_000_000;
        second.value =
            json!({"in-octets": "150", "out-octets": "260", "last-clear": "2026-12-01T00:00:00Z"});
        let accepted = processor.process_update(&second);
        let persisted = merge_metric_output_json(None, &accepted);
        let withdrawal = processor.process_update(&counter_delete(3_000_000_000, "eth0", 1));
        let merged = merge_metric_output_json(Some(&persisted), &withdrawal);
        let json: serde_json::Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(
            json["metrics"][InterfaceMetric::ReceiveOctets.id()]["lifecycle"],
            "invalidated_not_current"
        );
        assert!(json["provisional_intervals"][InterfaceMetric::ReceiveOctets.id()].is_null());
        assert_eq!(
            json["metrics"][InterfaceMetric::TransmitOctets.id()]["lifecycle"],
            "current"
        );
        assert_eq!(
            json["metrics"][InterfaceMetric::TransmitOctets.id()]["value"],
            "260"
        );
        assert_eq!(
            json["provisional_intervals"][InterfaceMetric::TransmitOctets.id()]["end_event_time_ns"],
            "2000000000"
        );
    }

    #[test]
    fn interface_metrics_speed_projection_is_returned_immediately_for_dependent_counters() {
        let mut processor = InterfaceMetricProcessor::default();
        processor.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        processor.process_update(&counter_update(2_000_000_000, "eth0", 200, 1));

        let speed = processor.process_update(&speed_update(500_000_000, "eth0", "SPEED_1GB", 1));
        let affected = speed
            .projections
            .get(&InterfaceMetric::ReceiveOctets)
            .expect("speed output must include dependent counter projection");
        let provisional = affected
            .provisional_interval
            .as_ref()
            .expect("provisional interval");
        assert_eq!(provisional.speed_bps, Some(1_000_000_000));
        assert_eq!(provisional.utilization_ratio, Some(0.0000008));
        assert_eq!(
            provisional.utilization_qualification.as_deref(),
            Some("qualified_directional_utilization")
        );

        let unknown =
            processor.process_update(&speed_update(2_500_000_000, "eth0", "SPEED_UNKNOWN", 1));
        let affected = unknown
            .projections
            .get(&InterfaceMetric::ReceiveOctets)
            .expect("speed unknown output must include dependent counter projection");
        let provisional = affected
            .provisional_interval
            .as_ref()
            .expect("provisional interval after speed unknown");
        assert_eq!(provisional.speed_bps, None);
        assert_eq!(provisional.utilization_ratio, None);
        assert_ne!(
            provisional.utilization_qualification.as_deref(),
            Some("qualified")
        );

        let withdrawn = processor.process_update(&speed_delete(3_000_000_000, "eth0", 1));
        let affected = withdrawn
            .projections
            .get(&InterfaceMetric::ReceiveOctets)
            .expect("speed withdrawal output must include dependent counter projection");
        let provisional = affected
            .provisional_interval
            .as_ref()
            .expect("provisional interval after speed withdrawal");
        assert_eq!(provisional.speed_bps, None);
        assert_eq!(provisional.utilization_ratio, None);
    }

    #[test]
    fn interface_metrics_speed_change_repeated_speed_and_lifecycle_contradiction_are_explicit() {
        let mut processor = InterfaceMetricProcessor::default();
        processor.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        processor.process_update(&counter_update(2_000_000_000, "eth0", 200, 1));
        processor.process_update(&speed_update(500_000_000, "eth0", "SPEED_1GB", 1));
        let changed =
            processor.process_update(&speed_update(1_500_000_000, "eth0", "SPEED_10GB", 1));
        let affected = changed
            .projections
            .get(&InterfaceMetric::ReceiveOctets)
            .expect("speed change affects dependent interval");
        let interval = affected.provisional_interval.as_ref().expect("provisional");
        assert_eq!(interval.utilization_ratio, None);
        assert_eq!(
            interval.utilization_qualification.as_deref(),
            Some("operational_speed_changed_during_interval")
        );

        // Repeated equivalent speed evidence must not withdraw positive speed
        // eligibility by itself.
        let repeated =
            processor.process_update(&speed_update(1_600_000_000, "eth0", "SPEED_10GB", 1));
        let gauge = &repeated.projections[&InterfaceMetric::OperationalSpeed];
        assert_ne!(
            gauge.sample_disposition,
            ProjectionDisposition::InvalidateCurrent
        );

        // Valid speed and lifecycle invalidation at one event-time position are
        // contradictory evidence, never a silently selected positive speed.
        let mut contradictory = InterfaceMetricProcessor::default();
        contradictory.process_update(&speed_update(1_000_000_000, "eth0", "SPEED_1GB", 1));
        let conflict = contradictory.process_update(&speed_delete(1_000_000_000, "eth0", 1));
        let gauge = &conflict.projections[&InterfaceMetric::OperationalSpeed];
        assert_eq!(gauge.last_outcome, "contradictory_same_timestamp_evidence");
        assert_eq!(
            gauge.sample_disposition,
            ProjectionDisposition::InvalidateCurrent
        );
    }

    #[test]
    fn interface_metrics_scoped_or_stale_eviction_notice_cannot_erase_newer_persisted_evidence() {
        let mut processor = InterfaceMetricProcessor::default();
        processor.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        let accepted = processor.process_update(&counter_update(4_000_000_000, "eth0", 200, 1));
        let persisted = merge_metric_output_json(None, &accepted);
        let make_notice = |scope: &str, event_time: u64, continuity: &str| SeriesEvictionNotice {
            metric_id: InterfaceMetric::ReceiveOctets.id().to_string(),
            interface_name: "eth0".to_string(),
            target: "192.0.2.10:57400".to_string(),
            canonical_subject: format!("{}\0inventory:test:device:device-a", scope),
            scope: scope.to_string(),
            device_identity: "inventory:test:device:device-a".to_string(),
            continuity_domain: continuity.to_string(),
            authority: Some(MetricAuthorityMetadata {
                scope: scope.to_string(),
                ..authority(1)
            }),
            evicted_through_event_time_ns: event_time,
            eviction_generation: 1,
            reason: "test eviction".to_string(),
        };
        let output_for = |notice| MetricProcessOutput {
            interface_name: Some("eth0".to_string()),
            projections: BTreeMap::new(),
            issues: Vec::new(),
            unsupported_subject: false,
            compatibility_only: false,
            eviction_notices: vec![notice],
        };

        // Scope collision: a same-interface eviction in another scope is not
        // permission to erase scope-a evidence.
        let sample = accepted.projections[&InterfaceMetric::ReceiveOctets]
            .sample
            .as_ref()
            .expect("sample");
        let foreign_scope = make_notice("scope-b", 5_000_000_000, &sample.continuity_domain);
        let merged = merge_metric_output_json(Some(&persisted), &output_for(foreign_scope));
        assert_eq!(
            merged_metric(&merged, InterfaceMetric::ReceiveOctets)["value"],
            "200"
        );

        // Same continuity but an eviction fence older than the current sample:
        // delayed notice delivery must not erase newer evidence.
        let stale = make_notice("scope-a", 2_000_000_000, &sample.continuity_domain);
        let merged = merge_metric_output_json(Some(&persisted), &output_for(stale));
        assert_eq!(
            merged_metric(&merged, InterfaceMetric::ReceiveOctets)["value"],
            "200"
        );
    }

    #[test]
    fn interface_metrics_late_withdrawal_cannot_rewrite_finalized_interval() {
        let mut processor = InterfaceMetricProcessor::default();
        processor.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        processor.process_update(&counter_update(2_000_000_000, "eth0", 200, 1));
        let finalized = processor.process_update(&counter_update(10_000_000_000, "eth0", 300, 1));
        let finalized_id = finalized.projections[&InterfaceMetric::ReceiveOctets]
            .interval
            .as_ref()
            .expect("finalized interval")
            .interval_id
            .clone();

        // The withdrawal falls inside the finalized interval but arrives after
        // finalization. It is explicit late evidence, not permission to rewrite
        // immutable history.
        let late = processor.process_update(&counter_delete(1_500_000_000, "eth0", 1));
        let projection = &late.projections[&InterfaceMetric::ReceiveOctets];
        assert_eq!(
            projection.last_outcome,
            "late_invalidation_beyond_finalization_horizon"
        );
        assert_eq!(
            projection
                .interval
                .as_ref()
                .expect("finalized interval retained")
                .interval_id,
            finalized_id
        );
        assert_ne!(
            projection.interval_disposition,
            ProjectionDisposition::InvalidateCurrent
        );
    }

    #[test]
    fn interface_metrics_event_time_invalidation_ordering_is_deterministic() {
        // T1: counter=100, T3: counter=300, then delayed T2 withdrawal. The
        // strictly post-withdrawal T3 sample remains a current baseline, but no
        // rate may span the T2 discontinuity.
        let mut processor = InterfaceMetricProcessor::default();
        processor.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        processor.process_update(&counter_update(3_000_000_000, "eth0", 300, 1));
        let delayed = processor.process_update(&counter_delete(2_000_000_000, "eth0", 1));
        let projection = &delayed.projections[&InterfaceMetric::ReceiveOctets];
        assert_eq!(
            projection.sample.as_ref().map(|sample| sample.value),
            Some(300)
        );
        assert_eq!(projection.last_outcome, "current_metric_withdrawn");
        assert!(projection.provisional_interval.is_none());
        assert_eq!(
            projection.interval_disposition,
            ProjectionDisposition::InvalidateCurrent
        );

        // Independent ordering case: T1 counter, T2 withdrawal, delayed T1
        // retransmission, then T3 post-withdrawal evidence. The retransmission
        // must not resurrect continuity; T3 is only a fresh baseline.
        let mut processor = InterfaceMetricProcessor::default();
        processor.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        processor.process_update(&counter_delete(2_000_000_000, "eth0", 1));
        let retransmitted =
            processor.process_update(&counter_update(1_000_000_000, "eth0", 100, 1));
        let projection = &retransmitted.projections[&InterfaceMetric::ReceiveOctets];
        assert_eq!(
            projection.last_outcome,
            "pre_invalidation_retransmission_rejected"
        );
        assert!(projection.sample.is_none());
        assert!(projection.provisional_interval.is_none());

        let post = processor.process_update(&counter_update(3_000_000_000, "eth0", 200, 1));
        let projection = &post.projections[&InterfaceMetric::ReceiveOctets];
        assert_eq!(projection.last_outcome, "initial_baseline");
        assert_eq!(
            projection.sample.as_ref().map(|sample| sample.value),
            Some(200)
        );
        assert!(projection.provisional_interval.is_none());
    }

    #[test]
    fn interface_metrics_self_eviction_is_coverage_loss_not_panic() {
        let mut processor = InterfaceMetricProcessor::new(InterfaceMetricProcessorConfig {
            max_series: 8,
            max_retained_bytes: 64 * 1024,
            ..InterfaceMetricProcessorConfig::default()
        });
        let mut update = counter_update(1_000_000_000, "eth0", 100, 1);
        update.session_id = "x".repeat(128 * 1024);
        let output = processor.process_update(&update);
        let projection = &output.projections[&InterfaceMetric::ReceiveOctets];
        assert_eq!(
            projection.last_outcome,
            "resource_bound_evicted_current_series"
        );
        assert!(projection.sample.is_none());
        assert!(!output.eviction_notices.is_empty());
        assert!(processor.counters.is_empty());
    }

    #[test]
    fn interface_metrics_distinct_gauge_invalidation_evidence_is_bounded() {
        let mut processor = InterfaceMetricProcessor::new(InterfaceMetricProcessorConfig {
            max_samples_per_series: 2,
            ..InterfaceMetricProcessorConfig::default()
        });
        processor.process_update(&speed_update(1_000_000_000, "eth0", "SPEED_1GB", 1));
        for ts in 2..40 {
            let update = if ts % 2 == 0 {
                speed_delete(ts * 1_000_000_000, "eth0", 1)
            } else {
                speed_update(ts * 1_000_000_000, "eth0", "SPEED_UNKNOWN", 1)
            };
            processor.process_update(&update);
        }
        let key = InterfaceMetricProcessor::series_id_for_parts(
            &authority(1).canonical_subject(),
            "eth0",
            InterfaceMetric::OperationalSpeed,
        );
        let gauge = processor.gauges.get(&key).expect("gauge state");
        assert!(gauge.evidence.len() <= 2);
        assert!(processor.retained_bytes_estimate() < 256 * 1024);
    }

    #[test]
    fn interface_metrics_invalid_interval_bookkeeping_is_nonzero_and_bounded() {
        let mut processor = InterfaceMetricProcessor::new(InterfaceMetricProcessorConfig {
            max_invalid_interval_ids_per_series: 2,
            ..InterfaceMetricProcessorConfig::default()
        });
        processor.process_update(&speed_update(500_000_000, "eth0", "SPEED_1GB", 1));
        for index in 0..8u64 {
            let base = 1_000_000_000 + index * 2_000_000_000;
            processor.process_update(&counter_update(base as i64, "eth0", 1_000 - index, 1));
            // Decrease with the same reset marker is not a positive reset; in
            // a width-64 counter it is a possible wrap candidate but ineligible
            // as a valid interval, producing explicit invalid bookkeeping.
            processor.process_update(&counter_update(
                (base + 1_000_000_000) as i64,
                "eth0",
                900 - index,
                1,
            ));
        }
        assert!(processor.invalid_interval_bookkeeping_entries() > 0);
        assert!(processor.invalid_interval_bookkeeping_entries() <= 2);
    }
}
