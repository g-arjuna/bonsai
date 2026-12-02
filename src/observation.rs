//! Typed operational-observation helpers for the first durable critical
//! interface slice (OI-1/OI-2).
//!
//! This module deliberately does not define a second semantic fact model.
//! It supplies the transport/receipt identity, lifecycle classification and
//! bounded payload fingerprints needed before a gNMI interface oper-state
//! update is normalized into typed facts or graph projections.

use sha2::{Digest, Sha256};

use crate::telemetry::TelemetryUpdate;

/// Observation class carried on the collector/core ingest protocol for the
/// selected durable slice. Unknown/absent classes remain legacy best-effort.
pub const CLASS_INTERFACE_OPER_STATE: &str = "interface.oper_state";

/// Current wire implementation revision for critical-observation metadata.
/// This is metadata revision, not the Bonsai service protocol version.
pub const CRITICAL_OBSERVATION_METADATA_REVISION: u32 = 1;

/// A bounded maximum encoded protobuf observation accepted by the collector
/// queue. Existing telemetry values are small; this limit prevents a malformed
/// or adversarial producer from turning the durable receipt path into an
/// unbounded allocation/write amplification mechanism.
pub const MAX_OBSERVATION_RECORD_BYTES: usize = 1024 * 1024;

/// Bounded core receipt-store limits for the first critical slice. These are
/// deliberately conservative control-plane evidence limits, not a general
/// telemetry-retention claim.
pub const MAX_CRITICAL_RECEIPT_ROWS: u64 = 100_000;
pub const MAX_CRITICAL_RECEIPT_BYTES: u64 = 1024 * 1024 * 1024;
/// Independent bound for terminal negative-disposition copies. Positive
/// receipt evidence remains governed by MAX_CRITICAL_RECEIPT_BYTES.
pub const MAX_CRITICAL_REJECTION_BYTES: u64 = 256 * 1024 * 1024;

/// Durable receipt lifecycle classification. These values describe what the
/// observation itself proves. In particular, a first observed down state is a
/// baseline observation, not evidence that Bonsai witnessed an up→down event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationLifecycle {
    Baseline,
    ObservedTransition,
    RepeatedEquivalent,
    ReconnectBaseline,
    Withdrawal,
    StaleEvidence,
    UnknownInterval,
}

impl ObservationLifecycle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Baseline => "baseline_observation",
            Self::ObservedTransition => "observed_transition",
            Self::RepeatedEquivalent => "repeated_equivalent_observation",
            Self::ReconnectBaseline => "reconnect_baseline",
            Self::Withdrawal => "withdrawal",
            Self::StaleEvidence => "stale_evidence",
            Self::UnknownInterval => "unknown_interval",
        }
    }
}

/// True when this decoded update belongs to the narrow production-critical
/// family selected for durable receipt: provenance-bearing gNMI interface
/// oper-state observations, including explicit deletes at an interface path.
///
/// Session/plan provenance is required. Unprovenanced legacy telemetry remains
/// on the pre-existing volatile path rather than silently claiming durability.
pub fn is_critical_interface_oper_observation(update: &TelemetryUpdate) -> bool {
    if update.source_protocol != "gnmi" || update.plan_id.is_empty() || update.session_id.is_empty()
    {
        return false;
    }
    interface_name(update).is_some()
}

fn valid_interface_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control)
}

fn local_elem_name(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, local)| local)
}

/// Prefer the structured gNMI evidence path for interface identity. The
/// flattened classifier string does not escape key values and is retained only
/// as a legacy/test fallback; production critical admission requires structured
/// provenance separately. All grouped structured entries must resolve to one
/// interface key. Different physical/subinterface names remain exact distinct
/// key values — no dotted-name relationship is inferred.
fn structured_interface_name(update: &TelemetryUpdate) -> Option<String> {
    let mut selected: Option<String> = None;
    for path in &update.gnmi_path {
        let mut in_path: Option<&str> = None;
        for elem in &path.elem {
            if local_elem_name(&elem.name) == "interface" {
                if in_path.is_some() {
                    return None;
                }
                let name = elem.key.get("name")?;
                if !valid_interface_name(name) {
                    return None;
                }
                in_path = Some(name.as_str());
            }
        }
        let name = in_path?;
        match selected.as_deref() {
            None => selected = Some(name.to_string()),
            Some(existing) if existing == name => {}
            Some(_) => return None,
        }
    }
    selected
}

/// Structured delete qualification for the supported critical oper-state
/// family. Every grouped path must resolve to the selected interface and end
/// either at the interface container or at an exact supported oper-state leaf.
fn structured_delete_is_oper_state(update: &TelemetryUpdate, selected: &str) -> bool {
    !update.gnmi_path.is_empty()
        && update.gnmi_path.iter().all(|path| {
            let mut interface_index = None;
            for (index, elem) in path.elem.iter().enumerate() {
                if local_elem_name(&elem.name) == "interface" {
                    if interface_index.is_some() {
                        return false;
                    }
                    interface_index = Some(index);
                }
            }
            let Some(index) = interface_index else {
                return false;
            };
            if path.elem[index].key.get("name").map(String::as_str) != Some(selected) {
                return false;
            }
            let tail = path.elem[index + 1..]
                .iter()
                .map(|elem| local_elem_name(&elem.name))
                .collect::<Vec<_>>()
                .join("/");
            tail.is_empty()
                || tail == "oper-state"
                || tail == "oper-status"
                || tail == "state/oper-status"
        })
}

/// Structured positive qualification for the supported oper-state family.
/// The structured evidence must terminate at the interface container, the
/// state container, or an exact oper-state leaf. Merely carrying the same
/// interface key for an unrelated leaf never authenticates an oper-state
/// payload.
fn structured_positive_is_oper_state(update: &TelemetryUpdate, selected: &str) -> bool {
    !update.gnmi_path.is_empty()
        && update.gnmi_path.iter().all(|path| {
            let mut interface_index = None;
            for (index, elem) in path.elem.iter().enumerate() {
                if local_elem_name(&elem.name) == "interface" {
                    if interface_index.is_some() {
                        return false;
                    }
                    interface_index = Some(index);
                }
            }
            let Some(index) = interface_index else {
                return false;
            };
            if path.elem[index].key.get("name").map(String::as_str) != Some(selected) {
                return false;
            }
            let tail = path.elem[index + 1..]
                .iter()
                .map(|elem| local_elem_name(&elem.name))
                .collect::<Vec<_>>()
                .join("/");
            tail.is_empty()
                || tail == "state"
                || tail == "oper-state"
                || tail == "oper-status"
                || tail == "state/oper-status"
        })
}

fn flattened_interface_name(path: &str) -> Option<(String, String)> {
    let start = path.find("interface[name=")? + "interface[name=".len();
    let rest = &path[start..];
    let end = rest.find(']')?;
    let name = &rest[..end];
    if !valid_interface_name(name) {
        return None;
    }
    Some((name.to_string(), rest[end + 1..].to_string()))
}

/// Extract the structured interface identity used by the supported native and
/// OpenConfig interface oper-state paths. Returns None for unrelated paths.
pub fn interface_name(update: &TelemetryUpdate) -> Option<String> {
    if !update.path.contains("interface[name=") {
        return None;
    }
    let (flattened_name, flattened_tail) = flattened_interface_name(&update.path)?;
    let name = if update.gnmi_path.is_empty() {
        flattened_name
    } else {
        let structured = structured_interface_name(update)?;
        if structured != flattened_name {
            return None;
        }
        if !update.is_delete && !structured_positive_is_oper_state(update, &structured) {
            return None;
        }
        structured
    };
    // Deletes are critical only at the interface container or at the exact
    // supported oper-state leaf. A delete of an unrelated child/statistics
    // leaf must not be admitted as oper-state evidence merely because the
    // interface key appears in its path.
    if update.is_delete {
        let valid = if update.gnmi_path.is_empty() {
            flattened_tail.is_empty()
                || flattened_tail == "/oper-state"
                || flattened_tail == "/oper-status"
                || flattened_tail == "/state/oper-status"
        } else {
            structured_delete_is_oper_state(update, &name)
        };
        return valid.then_some(name);
    }
    match update.classify() {
        crate::telemetry::TelemetryEvent::InterfaceOperStatus { .. } => Some(name),
        _ => None,
    }
}

/// Canonical payload fingerprint used for idempotency/conflict detection.
/// serde_json's default map representation is key-ordered, so serializing the
/// decoded Value is deterministic for equivalent JSON content. Path and
/// delete semantics are included so a tombstone never aliases a value update.
pub fn payload_digest(path: &str, value: &serde_json::Value, is_delete: bool) -> String {
    let canonical = serde_json::json!({
        "path": path,
        "delete": is_delete,
        "value": value,
    })
    .to_string();
    sha256_hex(canonical.as_bytes())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn canonical_gnmi_path(path: &crate::proto::gnmi::Path) -> serde_json::Value {
    serde_json::json!({
        "origin": path.origin,
        "target": path.target,
        "elem": path.elem.iter().map(|elem| {
            let mut keys: Vec<_> = elem.key.iter().collect();
            keys.sort_by(|a, b| a.0.cmp(b.0));
            serde_json::json!({
                "name": elem.name,
                "key": keys.into_iter().map(|(k, v)| serde_json::json!([k, v])).collect::<Vec<_>>(),
            })
        }).collect::<Vec<_>>(),
    })
}

/// Canonical immutable evidence fingerprint for durable receipt equivalence.
/// It binds the source-claimed subject/session/provenance, source event-time
/// evidence, collector receipt time, structured gNMI paths and normalized
/// payload semantics. Core-resolved inventory metadata, mutable processing
/// state and transport retry annotations are deliberately excluded.
#[allow(clippy::too_many_arguments)]
pub fn immutable_evidence_digest(
    observation_id: &str,
    observation_class: &str,
    collector_id: &str,
    collector_epoch: &str,
    collector_sequence: u64,
    target_address: &str,
    plan_id: &str,
    session_id: &str,
    source_protocol: &str,
    event_time_ns: i64,
    event_time_quality: &str,
    collector_received_at_ns: i64,
    gnmi_path: &[crate::proto::gnmi::Path],
    payload_sha256: &str,
) -> String {
    let canonical = serde_json::json!({
        "observation_id": observation_id,
        "observation_class": observation_class,
        "collector_id": collector_id,
        "collector_epoch": collector_epoch,
        "collector_sequence": collector_sequence,
        "target_address": target_address,
        "plan_id": plan_id,
        "session_id": session_id,
        "source_protocol": source_protocol,
        "event_time_ns": event_time_ns,
        "event_time_quality": event_time_quality,
        "collector_received_at_ns": collector_received_at_ns,
        "gnmi_path": gnmi_path.iter().map(canonical_gnmi_path).collect::<Vec<_>>(),
        "payload_sha256": payload_sha256,
    })
    .to_string();
    sha256_hex(canonical.as_bytes())
}

/// Core-owned authority position used before collector-local transport order.
/// The first four fields totally order assignment/session replacements under
/// Core authority. Collector epoch/sequence participate only inside the same
/// authority/execution domain, so collector clock skew in an obsolete domain
/// cannot fence evidence from a newer authoritative assignment.
pub type AuthorityPosition = (u64, u64, u64, u64, String, u64);

pub fn authority_position_cmp(
    left: &AuthorityPosition,
    right: &AuthorityPosition,
) -> std::cmp::Ordering {
    let left_rank = (left.0, left.1, left.2, left.3);
    let right_rank = (right.0, right.1, right.2, right.3);
    left_rank
        .cmp(&right_rank)
        .then_with(|| left.4.cmp(&right.4))
        .then_with(|| left.5.cmp(&right.5))
}

/// Classify an oper-state observation against the prior observation accepted
/// for the same durable subject. This is receipt evidence classification, not
/// a graph mutation decision.
pub fn classify_lifecycle(
    prior_state: Option<&str>,
    current_state: Option<&str>,
    is_delete: bool,
    reconnect_baseline: bool,
) -> ObservationLifecycle {
    if is_delete {
        return ObservationLifecycle::Withdrawal;
    }
    let Some(current) = current_state.map(str::trim).filter(|s| !s.is_empty()) else {
        return ObservationLifecycle::UnknownInterval;
    };
    match prior_state.map(str::trim).filter(|s| !s.is_empty()) {
        None if reconnect_baseline => ObservationLifecycle::ReconnectBaseline,
        None => ObservationLifecycle::Baseline,
        Some(prior) if prior.eq_ignore_ascii_case(current) => {
            ObservationLifecycle::RepeatedEquivalent
        }
        Some(_) => ObservationLifecycle::ObservedTransition,
    }
}

/// Explicit qualification of the device event-time axis. gNMI timestamps are
/// source-reported evidence, not automatically trusted device time.
pub fn event_time_quality(timestamp_ns: i64) -> &'static str {
    if timestamp_ns > 0 {
        "source_reported_unverified"
    } else {
        "missing"
    }
}

/// Validate the externally supplied immutable observation identity fields.
/// `sequence == 0` is reserved for legacy/absent sequence semantics.
pub fn validate_transport_identity(
    observation_id: &str,
    collector_epoch: &str,
    collector_sequence: u64,
) -> Result<(), String> {
    if observation_id.is_empty() || observation_id.len() > 256 {
        return Err("observation_id missing or exceeds 256 bytes".to_string());
    }
    if observation_id.chars().any(char::is_control) {
        return Err("observation_id contains control characters".to_string());
    }
    // Collector epochs are fixed-width lowercase hexadecimal process-start
    // positions (millisecond time, persistent restart counter, then a
    // per-startup random discriminator). The fixed width is semantic:
    // lexicographic comparisons are source-position ordering comparisons for
    // fencing stale replay/evidence; the random tail is a loss-of-state
    // collision guard, not the ordering authority while state survives.
    if collector_epoch.len() != 20
        || !collector_epoch
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("collector_epoch must be fixed-width lowercase hex".to_string());
    }
    if collector_sequence == 0 {
        return Err("collector_sequence must be non-zero".to_string());
    }
    if collector_sequence > i64::MAX as u64 {
        return Err(
            "collector_sequence exceeds the supported SQLite/graph signed integer range"
                .to_string(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::TelemetryEvent;

    fn update(path: &str, value: serde_json::Value) -> TelemetryUpdate {
        TelemetryUpdate {
            plan_id: "plan".to_string(),
            session_id: "session".to_string(),
            source_protocol: "gnmi".to_string(),
            gnmi_path: Vec::new(),
            is_delete: false,
            collector_id: String::new(),
            target: "192.0.2.1:57400".to_string(),
            vendor: "srl".to_string(),
            hostname: "leaf".to_string(),
            role: String::new(),
            site: String::new(),
            timestamp_ns: 1,
            path: path.to_string(),
            value,

            metric_authority: None,
            critical_observation: None,
        }
    }

    fn structured_path(elements: Vec<(&str, Option<&str>)>) -> crate::proto::gnmi::Path {
        crate::proto::gnmi::Path {
            origin: String::new(),
            elem: elements
                .into_iter()
                .map(|(name, interface_name)| {
                    let mut key = std::collections::HashMap::new();
                    if let Some(value) = interface_name {
                        key.insert("name".to_string(), value.to_string());
                    }
                    crate::proto::gnmi::PathElem {
                        name: name.to_string(),
                        key,
                    }
                })
                .collect(),
            target: String::new(),
            ..Default::default()
        }
    }

    #[test]
    fn structured_gnmi_interface_identity_governs_critical_extraction() {
        let mut u = update(
            "srl_nokia-interfaces:interface[name=ethernet-1/1]",
            serde_json::json!({"oper-state":"down"}),
        );
        u.gnmi_path = vec![structured_path(vec![(
            "srl_nokia-interfaces:interface",
            Some("ethernet-1/1"),
        )])];
        assert_eq!(interface_name(&u).as_deref(), Some("ethernet-1/1"));
    }

    #[test]
    fn mixed_structured_interface_keys_never_collapse_into_one_subject() {
        let mut u = update(
            "srl_nokia-interfaces:interface[name=ethernet-1/1]",
            serde_json::json!({"oper-state":"down"}),
        );
        u.gnmi_path = vec![
            structured_path(vec![(
                "srl_nokia-interfaces:interface",
                Some("ethernet-1/1"),
            )]),
            structured_path(vec![(
                "srl_nokia-interfaces:interface",
                Some("ethernet-1/2"),
            )]),
        ];
        assert_eq!(interface_name(&u), None);
    }

    #[test]
    fn structured_delete_must_target_interface_or_supported_oper_leaf() {
        let mut container_delete = update(
            "srl_nokia-interfaces:interface[name=ethernet-1/1]",
            serde_json::Value::Null,
        );
        container_delete.is_delete = true;
        container_delete.gnmi_path = vec![structured_path(vec![(
            "srl_nokia-interfaces:interface",
            Some("ethernet-1/1"),
        )])];
        assert_eq!(
            interface_name(&container_delete).as_deref(),
            Some("ethernet-1/1")
        );

        let mut statistics_delete = container_delete.clone();
        statistics_delete.gnmi_path = vec![structured_path(vec![
            ("srl_nokia-interfaces:interface", Some("ethernet-1/1")),
            ("statistics", None),
        ])];
        assert_eq!(interface_name(&statistics_delete), None);
    }

    #[test]
    fn critical_srl_oper_state_is_selected() {
        let u = update(
            "srl_nokia-interfaces:interface[name=ethernet-1/1]",
            serde_json::json!({"oper-state":"down"}),
        );
        assert!(matches!(
            u.classify(),
            TelemetryEvent::InterfaceOperStatus { .. }
        ));
        assert!(is_critical_interface_oper_observation(&u));
        assert_eq!(interface_name(&u).as_deref(), Some("ethernet-1/1"));
    }

    #[test]
    fn unprovenanced_or_unrelated_updates_are_not_selected() {
        let mut u = update(
            "interface[name=ethernet-1/1]",
            serde_json::json!({"oper-state":"up"}),
        );
        u.session_id.clear();
        assert!(!is_critical_interface_oper_observation(&u));

        let mut stats = update(
            "interface[name=ethernet-1/1]/statistics",
            serde_json::json!({"in-octets":"10"}),
        );
        stats.session_id = "session".to_string();
        assert!(!is_critical_interface_oper_observation(&stats));
    }

    #[test]
    fn unrelated_interface_child_delete_is_not_critical() {
        let mut u = update(
            "interface[name=ethernet-1/1]/statistics",
            serde_json::Value::Null,
        );
        u.is_delete = true;
        assert!(!is_critical_interface_oper_observation(&u));
        u.path = "interface[name=ethernet-1/1]/oper-state".to_string();
        assert!(is_critical_interface_oper_observation(&u));
    }

    #[test]
    fn digest_distinguishes_delete_from_value() {
        let value = serde_json::json!({"oper-state":"up"});
        assert_ne!(
            payload_digest("interface[name=x]", &value, false),
            payload_digest("interface[name=x]", &serde_json::Value::Null, true)
        );
    }

    fn evidence_digest_fixture(
        event_time_ns: i64,
        collector_received_at_ns: i64,
        plan_id: &str,
        session_id: &str,
        gnmi_path: &[crate::proto::gnmi::Path],
        payload_sha256: &str,
    ) -> String {
        immutable_evidence_digest(
            "obs-1",
            CLASS_INTERFACE_OPER_STATE,
            "collector-a",
            "00000000000000000001",
            1,
            "192.0.2.1:57400",
            plan_id,
            session_id,
            "gnmi",
            event_time_ns,
            "source_reported_unverified",
            collector_received_at_ns,
            gnmi_path,
            payload_sha256,
        )
    }

    #[test]
    fn immutable_evidence_digest_binds_timing_provenance_path_and_payload() {
        let path = structured_path(vec![
            ("interfaces", None),
            ("interface", Some("ethernet-1/1")),
            ("state", None),
            ("oper-status", None),
        ]);
        let base = evidence_digest_fixture(10, 11, "plan", "session", &[path.clone()], "payload-a");
        assert_eq!(
            base,
            evidence_digest_fixture(10, 11, "plan", "session", &[path.clone()], "payload-a"),
            "exact retry evidence is equivalent"
        );
        for (name, digest) in [
            (
                "source event time",
                evidence_digest_fixture(11, 11, "plan", "session", &[path.clone()], "payload-a"),
            ),
            (
                "collector receipt time",
                evidence_digest_fixture(10, 12, "plan", "session", &[path.clone()], "payload-a"),
            ),
            (
                "plan provenance",
                evidence_digest_fixture(10, 11, "plan-b", "session", &[path.clone()], "payload-a"),
            ),
            (
                "session provenance",
                evidence_digest_fixture(10, 11, "plan", "session-b", &[path.clone()], "payload-a"),
            ),
            (
                "normalized payload",
                evidence_digest_fixture(10, 11, "plan", "session", &[path.clone()], "payload-b"),
            ),
        ] {
            assert_ne!(
                base, digest,
                "{name} must change immutable evidence identity"
            );
        }

        let mut changed_path = path.clone();
        changed_path.elem[1]
            .key
            .insert("name".to_string(), "ethernet-1/2".to_string());
        assert_ne!(
            base,
            evidence_digest_fixture(10, 11, "plan", "session", &[changed_path], "payload-a"),
            "structured gnmi path must change immutable evidence identity"
        );

        let mut delete_payload = payload_digest(
            "interface[name=ethernet-1/1]",
            &serde_json::Value::Null,
            true,
        );
        assert_ne!(
            payload_digest(
                "interface[name=ethernet-1/1]",
                &serde_json::Value::Null,
                false
            ),
            delete_payload,
            "delete semantics are part of the normalized payload digest"
        );
        delete_payload.push('x');
        assert_ne!(
            base,
            evidence_digest_fixture(10, 11, "plan", "session", &[path], &delete_payload),
            "changed delete/payload digest must conflict"
        );
    }

    #[test]
    fn transport_sequence_outside_signed_storage_range_is_rejected() {
        assert!(
            validate_transport_identity("obs", "00000000000000000001", i64::MAX as u64).is_ok()
        );
        assert!(
            validate_transport_identity("obs", "00000000000000000001", i64::MAX as u64 + 1)
                .unwrap_err()
                .contains("signed integer range")
        );
    }

    #[test]
    fn first_down_is_baseline_not_transition() {
        assert_eq!(
            classify_lifecycle(None, Some("down"), false, false),
            ObservationLifecycle::Baseline
        );
        assert_eq!(
            classify_lifecycle(Some("up"), Some("down"), false, false),
            ObservationLifecycle::ObservedTransition
        );
        assert_eq!(
            classify_lifecycle(Some("up"), Some("up"), false, false),
            ObservationLifecycle::RepeatedEquivalent
        );
        assert_eq!(
            classify_lifecycle(Some("up"), None, true, false),
            ObservationLifecycle::Withdrawal
        );
    }
}
