//! Nokia SR Linux native interface and network-instance normalization
//! (BN-024-06/07).
//!
//! The accepted input is the repository's bounded typed-protobuf gNMI
//! Subscribe-ONCE capture envelope. Native namespace ownership is explicit:
//! `srl_nokia-interfaces` list entries supply interface/subinterface state
//! and addressing, while `srl_nokia-network-instance` list entries supply
//! network-instance identity/state and configured subinterface attachment.
//! The two independently acquired families are never merged into a claimed
//! atomic device snapshot. Missing, malformed, unsupported and contradictory
//! evidence remain categorical.

use base64::Engine as _;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

use crate::interface_facts::{
    AdminState, FieldAvailability, InterfaceStatePayload, InterfaceType, MasterKind,
    MasterRelationship, ObservedField, OperState, SpeedObservation, SpeedUnit,
};
use crate::interface_normalizer::{
    FieldCoverage, InterfaceDiagnostic, NormalizationOutput, NormalizationReport, NormalizerLimits,
    ObservationContext, SourceCaptureReport, addr_field, sanitize_bounded, unavailable,
};
use crate::network_instance_facts::{
    FACT_KIND_NETWORK_INSTANCE_ATTACHMENT, FACT_KIND_NETWORK_INSTANCE_STATE,
    NetworkInstanceAttachmentPayload, NetworkInstanceStatePayload,
};
use crate::typed_facts::{
    Completeness, EvidenceRef, FactPayload, FactSource, FactSubject, InterfaceIdentityKind,
    InterfaceSubjectIdentity, Lifecycle, PayloadState, Quality, TrustClass, TypedFact,
};

pub const SRLINUX_INTERFACE_CONTRACT: &str = "srlinux_native_interfaces_gnmi_once_v1";
pub const SRLINUX_NETWORK_INSTANCE_CONTRACT: &str = "srlinux_native_network_instances_gnmi_once_v1";
pub const SRLINUX_PARSER_REVISION: &str = "srlinux-native-interface-normalizer-2026-03-31-r1";
pub const SRLINUX_MAPPING_REVISION: &str = "srlinux-native-interface-map-2026-03-31-r1";

const MAX_RESPONSES_PER_FAMILY: usize = 1024;
const MAX_INTERFACE_ENTITIES: usize = 1024;
const MAX_SUBINTERFACES_PER_INTERFACE: usize = 256;
const MAX_ADDRESSES_PER_FAMILY: usize = 64;
const MAX_JSON_NESTING_DEPTH: usize = 64;
const IFACE_ORIGIN: &str = "srl_nokia-interfaces";
const NETINST_ORIGIN: &str = "srl_nokia-network-instance";

/// Versioned input for the two independent native families. Each capture is
/// a complete bounded Subscribe-ONCE operation for its own approved path;
/// the pair is evidence scope composition, not an atomic snapshot.
pub struct SrlinuxNativeObservation<'a> {
    pub interface_capture: crate::interface_normalizer::CommandCapture<'a>,
    pub network_instance_capture: crate::interface_normalizer::CommandCapture<'a>,
    /// Originating capture identity of the interface family. The batch
    /// context capture identity is admission metadata only; typed facts must
    /// carry the independently retained family capture identity.
    pub interface_capture_id: &'a str,
    /// Originating capture identity of the network-instance family.
    pub network_instance_capture_id: &'a str,
    pub context: ObservationContext<'a>,
}

#[derive(Clone, Debug)]
struct DecodedEntity {
    key: String,
    payload: Value,
    timestamp_ns: u64,
}

#[derive(Clone, Debug)]
struct DecodedFamily {
    entities: Vec<DecodedEntity>,
    response_count: usize,
    min_timestamp_ns: Option<u64>,
    max_timestamp_ns: Option<u64>,
}

fn evidence_for_capture(output: &str, locator: &str) -> Vec<EvidenceRef> {
    vec![EvidenceRef {
        kind: format!("raw_gnmi_subscribe_once_{locator}"),
        sha256: crate::interface_normalizer::sha256_hex(output.as_bytes()),
        locator: None,
    }]
}

fn rfc3339_from_ns(ns: u64) -> Option<String> {
    let secs = (ns / 1_000_000_000) as i64;
    let nanos = (ns % 1_000_000_000) as u32;
    chrono::DateTime::from_timestamp(secs, nanos).map(|dt| dt.to_rfc3339())
}

fn parse_timestamp(value: Option<&Value>, context: &str) -> Result<u64, String> {
    let Some(value) = value else {
        return Err(format!("{context} lacks gNMI notification timestamp"));
    };
    let ns = match value {
        Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s
            .parse::<u64>()
            .map_err(|_| format!("{context} timestamp is outside u64 nanoseconds range"))?,
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| format!("{context} timestamp is not an unsigned nanoseconds integer"))?,
        _ => return Err(format!("{context} timestamp is malformed")),
    };
    if ns > i64::MAX as u64 {
        return Err(format!("{context} timestamp exceeds gNMI int64 range"));
    }
    Ok(ns)
}

#[derive(Default)]
struct PathElemRep {
    name: String,
    keys: BTreeMap<String, String>,
}

#[derive(Default)]
struct PathRep {
    origin: Option<String>,
    target: Option<String>,
    elem: Vec<PathElemRep>,
}

fn read_path(path: Option<&Value>, context: &str) -> Result<PathRep, String> {
    let Some(path) = path else {
        return Ok(PathRep::default());
    };
    let object = path
        .as_object()
        .ok_or_else(|| format!("{context} gNMI path is not an object"))?;
    if object.contains_key("element") {
        return Err(format!(
            "{context} uses deprecated/contradictory gNMI path element encoding; elem is required"
        ));
    }
    let mut out = PathRep::default();
    if let Some(origin) = object.get("origin") {
        let origin = origin
            .as_str()
            .ok_or_else(|| format!("{context} path origin is not a string"))?;
        if !crate::gnmi_path::valid_origin(origin) {
            return Err(format!("{context} path origin '{origin}' is malformed"));
        }
        out.origin = Some(origin.into());
    }
    if let Some(target) = object.get("target") {
        let target = target
            .as_str()
            .ok_or_else(|| format!("{context} path target is not a string"))?;
        if !target.is_empty() {
            out.target = Some(target.into());
        }
    }
    let empty = Vec::new();
    let elems = match object.get("elem") {
        None => &empty,
        Some(v) => v
            .as_array()
            .ok_or_else(|| format!("{context} path elem is not an array"))?,
    };
    if elems.len() > 16 {
        return Err(format!("{context} path exceeds bounded elem depth"));
    }
    for (index, elem) in elems.iter().enumerate() {
        let name = elem
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{context} path elem {index} lacks string name"))?;
        if name.is_empty() || name.chars().any(|c| c.is_control()) {
            return Err(format!("{context} path elem {index} has invalid name"));
        }
        let mut keys = BTreeMap::new();
        if let Some(object) = elem.get("key") {
            let object = object
                .as_object()
                .ok_or_else(|| format!("{context} path elem {index} key is not an object"))?;
            for (k, v) in object {
                let v = v.as_str().ok_or_else(|| {
                    format!("{context} path elem {index} key '{k}' is not a string")
                })?;
                if k.is_empty() || keys.insert(k.clone(), v.into()).is_some() {
                    return Err(format!(
                        "{context} path elem {index} has invalid/duplicate key"
                    ));
                }
            }
        }
        out.elem.push(PathElemRep {
            name: name.into(),
            keys,
        });
    }
    Ok(out)
}

fn local_list_name<'a>(name: &'a str, module: &str) -> Result<&'a str, String> {
    match name.split_once(':') {
        None => Ok(name),
        Some((prefix, local))
            if prefix == module && local == "interface"
                || prefix == module && local == "network-instance" =>
        {
            Ok(local)
        }
        Some((prefix, local)) => Err(format!(
            "foreign or unexpected module qualification '{prefix}:{local}'"
        )),
    }
}

fn object_identity(
    prefix: Option<&Value>,
    update: &Value,
    context: &str,
    module: &str,
    list_name: &str,
) -> Result<String, String> {
    let prefix_rep = read_path(prefix, context)?;
    let update_rep = read_path(update.get("path"), context)?;
    for target in [prefix_rep.target.as_deref(), update_rep.target.as_deref()]
        .into_iter()
        .flatten()
    {
        return Err(format!(
            "{context} carries gNMI path target '{target}', but this capture contract has no authenticated target-binding axis"
        ));
    }
    let origin = match (prefix_rep.origin.as_deref(), update_rep.origin.as_deref()) {
        (Some(a), Some(b)) if a != b => {
            return Err(format!(
                "{context} has conflicting prefix origin '{a}' and update origin '{b}'"
            ));
        }
        (Some(a), _) => Some(a),
        (_, Some(b)) => Some(b),
        (None, None) => None,
    };
    if let Some(origin) = origin
        && origin != module
    {
        return Err(format!(
            "{context} uses origin '{origin}', outside qualified '{module}' subscription scope"
        ));
    }
    let mut elems = prefix_rep.elem;
    elems.extend(update_rep.elem);
    if elems.len() != 1 {
        return Err(format!(
            "{context} is outside the qualified {list_name}[key=*] object-level subtree or uses unsupported leaf-level paths"
        ));
    }
    let elem = &elems[0];
    let local = local_list_name(&elem.name, module)?;
    if local != list_name {
        return Err(format!(
            "{context} list '{local}' is outside qualified '{list_name}' scope"
        ));
    }
    if elem.keys.len() != 1 || !elem.keys.contains_key("name") {
        return Err(format!(
            "{context} {list_name} path does not carry exactly the native 'name' key"
        ));
    }
    let key = elem.keys.get("name").expect("checked").clone();
    if key.is_empty() {
        return Err(format!("{context} {list_name} name key is empty"));
    }
    Ok(key)
}

fn json_depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(json_depth).max().unwrap_or(0),
        Value::Object(items) => 1 + items.values().map(json_depth).max().unwrap_or(0),
        _ => 1,
    }
}

fn decode_family_capture(
    raw: &str,
    family: &str,
    module: &str,
    list_name: &str,
) -> Result<DecodedFamily, String> {
    crate::xrd_openconfig_interfaces::reject_duplicate_json_keys(raw.as_bytes())
        .map_err(|e| format!("{family} capture envelope has ambiguous JSON identity: {e}"))?;
    let top: Value =
        serde_json::from_str(raw).map_err(|e| format!("{family} invalid capture JSON: {e}"))?;
    let top_object = top
        .as_object()
        .ok_or_else(|| format!("{family} capture envelope is not an object"))?;
    for key in top_object.keys() {
        if !matches!(key.as_str(), "ok" | "error" | "count" | "responses") {
            return Err(format!(
                "{family} capture envelope has unexpected field '{key}'"
            ));
        }
    }
    if top.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(format!(
            "{family} capture envelope does not report a successful subscribe-once operation"
        ));
    }
    if top.get("error").is_some_and(|v| !v.is_null()) {
        return Err(format!(
            "{family} capture envelope reports ok=true with non-null error"
        ));
    }
    let responses = top
        .get("responses")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{family} capture envelope missing responses array"))?;
    let count = top
        .get("count")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{family} capture envelope missing numeric count"))?;
    if count as usize != responses.len() {
        return Err(format!(
            "{family} capture count {count} disagrees with {} responses",
            responses.len()
        ));
    }
    if responses.len() > MAX_RESPONSES_PER_FAMILY {
        return Err(format!(
            "{family} capture contains {} responses, exceeding bounded response ceiling",
            responses.len()
        ));
    }
    let sync_count = responses
        .iter()
        .filter(|r| r.get("sync_response").and_then(Value::as_bool) == Some(true))
        .count();
    if sync_count != 1
        || responses
            .last()
            .and_then(|r| r.get("sync_response"))
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err(format!(
            "{family} capture does not carry exactly one terminal sync_response"
        ));
    }

    let mut entities = Vec::new();
    let mut response_count = 0usize;
    let mut min_ts = None;
    let mut max_ts = None;
    for (response_index, response) in responses.iter().enumerate() {
        let rcontext = format!("{family} response {response_index}");
        let response_object = response
            .as_object()
            .ok_or_else(|| format!("{rcontext} is not an object"))?;
        if let Some(sync) = response.get("sync_response") {
            if sync.as_bool() != Some(true) {
                return Err(format!(
                    "{rcontext} carries non-boolean or false sync_response state"
                ));
            }
            for key in response_object.keys() {
                if !matches!(key.as_str(), "sync_response" | "received_at") {
                    return Err(format!(
                        "{rcontext} sync_response carries unexpected/update/delete field '{key}'"
                    ));
                }
            }
            if response_object.len() != 2 {
                return Err(format!(
                    "{rcontext} terminal sync response lacks exact lossless receipt timestamp"
                ));
            }
            parse_timestamp(response.get("received_at"), &format!("{rcontext} receipt"))?;
            continue;
        }
        response_count += 1;
        for key in response_object.keys() {
            if !matches!(
                key.as_str(),
                "timestamp" | "received_at" | "update" | "atomic" | "prefix" | "delete"
            ) {
                return Err(format!("{rcontext} has unexpected response field '{key}'"));
            }
        }
        match response.get("atomic") {
            None => {}
            Some(Value::Bool(false)) => {}
            Some(Value::Bool(true)) => {
                return Err(format!(
                    "{rcontext} uses unsupported atomic notification semantics"
                ));
            }
            Some(_) => return Err(format!("{rcontext} atomicity metadata is not boolean")),
        }
        match response.get("delete") {
            None => {}
            Some(Value::Array(v)) if v.is_empty() => {}
            Some(Value::Array(_)) => {
                return Err(format!(
                    "{rcontext} carries delete semantics unsupported by the retained ONCE object contract"
                ));
            }
            Some(_) => return Err(format!("{rcontext} delete metadata is not an array")),
        }
        let timestamp = parse_timestamp(response.get("timestamp"), &rcontext)?;
        parse_timestamp(response.get("received_at"), &format!("{rcontext} receipt"))?;
        min_ts = Some(min_ts.map_or(timestamp, |v: u64| v.min(timestamp)));
        max_ts = Some(max_ts.map_or(timestamp, |v: u64| v.max(timestamp)));
        let updates = response
            .get("update")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("{rcontext} lacks update array"))?;
        for (update_index, update) in updates.iter().enumerate() {
            let ucontext = format!("{rcontext} update {update_index}");
            let update_object = update
                .as_object()
                .ok_or_else(|| format!("{ucontext} is not an object"))?;
            for key in update_object.keys() {
                if !matches!(key.as_str(), "path" | "val" | "duplicates") {
                    return Err(format!("{ucontext} has unexpected update field '{key}'"));
                }
            }
            if update.get("duplicates").and_then(Value::as_u64) != Some(0) {
                return Err(format!(
                    "{ucontext} uses coalesced duplicates; lifecycle interpretation unsupported"
                ));
            }
            let key =
                object_identity(response.get("prefix"), update, &ucontext, module, list_name)?;
            let val = update
                .get("val")
                .and_then(Value::as_object)
                .ok_or_else(|| format!("{ucontext} typed value is not an object"))?;
            if val.len() != 1 || !val.contains_key("json_ietf_val") {
                return Err(format!(
                    "{ucontext} typed value is not exactly one json_ietf_val"
                ));
            }
            let encoded = val["json_ietf_val"]
                .as_str()
                .ok_or_else(|| format!("{ucontext} json_ietf_val is not base64 text"))?;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|_| format!("{ucontext} json_ietf_val is invalid base64"))?;
            crate::xrd_openconfig_interfaces::reject_duplicate_json_keys(&decoded)
                .map_err(|e| format!("{ucontext} JSON-IETF payload has ambiguous identity: {e}"))?;
            let payload: Value = serde_json::from_slice(&decoded)
                .map_err(|e| format!("{ucontext} JSON-IETF payload invalid: {e}"))?;
            if !payload.is_object() {
                return Err(format!(
                    "{ucontext} {list_name} entry payload is not an object"
                ));
            }
            if json_depth(&payload) > MAX_JSON_NESTING_DEPTH {
                return Err(format!(
                    "{ucontext} JSON-IETF payload exceeds bounded nesting depth"
                ));
            }
            entities.push(DecodedEntity {
                key,
                payload,
                timestamp_ns: timestamp,
            });
        }
    }
    Ok(DecodedFamily {
        entities,
        response_count,
        min_timestamp_ns: min_ts,
        max_timestamp_ns: max_ts,
    })
}

fn module_key<'a>(
    object: &'a Value,
    local: &str,
    expected_module: &str,
    unqualified_valid: bool,
) -> Result<Option<&'a Value>, String> {
    let mut matches = Vec::new();
    if let Some(map) = object.as_object() {
        for (key, value) in map {
            let is_local = key == local
                || key
                    .rsplit_once(':')
                    .is_some_and(|(_, suffix)| suffix == local);
            if !is_local {
                continue;
            }
            if key == local && !unqualified_valid {
                return Err(format!(
                    "unqualified '{local}' is not valid at this augmented native path; '{expected_module}:{local}' is required"
                ));
            }
            if let Some((prefix, _)) = key.rsplit_once(':')
                && prefix != expected_module
            {
                return Err(format!(
                    "foreign module representation '{key}' cannot satisfy consumed native field '{expected_module}:{local}'"
                ));
            }
            matches.push((key, value));
        }
    }
    match matches.len() {
        0 => Ok(None),
        1 => Ok(Some(matches[0].1)),
        _ => Err(format!(
            "contradictory qualified/unqualified representations of consumed native field '{local}'"
        )),
    }
}

fn leaf_value<'a>(object: &'a Value, key: &str, module: &str) -> Result<Option<&'a Value>, String> {
    module_key(object, key, module, true)
}

fn string_leaf_module<'a>(
    object: &'a Value,
    key: &str,
    module: &str,
) -> Result<Option<&'a str>, String> {
    match leaf_value(object, key, module)? {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(format!("leaf '{key}' is not a string")),
    }
}

fn u32_leaf_module(object: &Value, key: &str, module: &str) -> Result<Option<u32>, String> {
    match leaf_value(object, key, module)? {
        None => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .map(Some)
            .ok_or_else(|| format!("leaf '{key}' is outside uint32 range")),
        Some(_) => Err(format!("leaf '{key}' is not an unsigned integer")),
    }
}

fn native_identity_local<'a>(value: &'a str, allowed_modules: &[&str]) -> Result<&'a str, String> {
    match value.rsplit_once(':') {
        None => Ok(value),
        Some((prefix, local)) if allowed_modules.contains(&prefix) => Ok(local),
        Some((prefix, _)) => Err(format!(
            "foreign-module type identity prefix '{prefix}' is outside native ownership"
        )),
    }
}

fn strict_object_container<'a>(
    object: &'a Value,
    local: &str,
    expected_module: &str,
    unqualified_valid: bool,
) -> Result<Option<&'a Value>, String> {
    match module_key(object, local, expected_module, unqualified_valid)? {
        None => Ok(None),
        Some(v) if v.is_object() => Ok(Some(v)),
        Some(_) => Err(format!(
            "present native container '{local}' is malformed (not an object)"
        )),
    }
}

fn strict_array_field<'a>(
    object: &'a Value,
    local: &str,
    expected_module: &str,
    unqualified_valid: bool,
) -> Result<Option<&'a Vec<Value>>, String> {
    match module_key(object, local, expected_module, unqualified_valid)? {
        None => Ok(None),
        Some(Value::Array(items)) => Ok(Some(items)),
        Some(_) => Err(format!(
            "present native list '{local}' is malformed (not an array)"
        )),
    }
}

fn admin_field(
    raw: Option<&str>,
    detail_absent: &str,
) -> Result<ObservedField<AdminState>, String> {
    Ok(match raw {
        None => unavailable(FieldAvailability::Unknown, Some(detail_absent)),
        Some("enable") => ObservedField::known(AdminState::Up),
        Some("disable") => ObservedField::known(AdminState::Down),
        Some(_) => return Err("admin-state is outside native enable/disable vocabulary".into()),
    })
}

fn oper_field(raw: Option<&str>, detail_absent: &str) -> Result<ObservedField<OperState>, String> {
    Ok(match raw {
        None => unavailable(FieldAvailability::Unknown, Some(detail_absent)),
        Some("up") => ObservedField::known(OperState::Up),
        Some("down") => ObservedField::known(OperState::Down),
        Some("testing") => ObservedField::known(OperState::Testing),
        Some(_) => return Err("oper-state is outside native up/down/testing vocabulary".into()),
    })
}

fn numeric_mtu(value: Option<u32>, detail_absent: &str) -> ObservedField<u32> {
    value.map_or_else(
        || unavailable(FieldAvailability::Unknown, Some(detail_absent)),
        ObservedField::known,
    )
}

fn native_speed(value: Option<&Value>) -> Result<ObservedField<SpeedObservation>, String> {
    let Some(value) = value else {
        return Ok(unavailable(
            FieldAvailability::Unsupported,
            Some(
                "native SR Linux interface state has no positively established operational-speed leaf in this bounded contract",
            ),
        ));
    };
    let Some(raw) = value.as_str() else {
        return Err("ethernet port-speed is not a string".into());
    };
    let upper = raw.to_ascii_uppercase();
    let multiplier = if upper.ends_with('G') {
        1_000u64
    } else if upper.ends_with('M') {
        1u64
    } else {
        return Ok(unavailable(
            FieldAvailability::Invalid,
            Some(format!("unrecognized native speed token '{raw}'")),
        ));
    };
    let number = upper.trim_end_matches(['G', 'M']);
    let parsed: u64 = match number.parse() {
        Ok(v) if v > 0 => v,
        _ => {
            return Ok(unavailable(
                FieldAvailability::Invalid,
                Some(format!("unrecognized native speed token '{raw}'")),
            ));
        }
    };
    Ok(ObservedField::known(SpeedObservation {
        value: parsed.saturating_mul(multiplier),
        unit: SpeedUnit::MegabitsPerSecond,
    }))
}

fn mac_field(raw: Option<&str>) -> ObservedField<String> {
    match raw {
        None => unavailable(FieldAvailability::Unknown, Some("MAC address not observed")),
        Some(v) => match crate::interface_facts::normalize_mac(v) {
            Some(mac) => ObservedField::known(mac),
            None => unavailable(
                FieldAvailability::Invalid,
                Some("native MAC address failed canonical validation"),
            ),
        },
    }
}

fn interface_kind(base_name: &str) -> InterfaceType {
    if base_name.starts_with("ethernet-") || base_name.starts_with("mgmt") {
        InterfaceType::Physical
    } else if base_name.starts_with("lag") {
        InterfaceType::PortChannel
    } else if base_name.starts_with("irb") {
        InterfaceType::Svi
    } else if base_name.starts_with("lo") || base_name.starts_with("system") {
        InterfaceType::Loopback
    } else {
        InterfaceType::Unknown
    }
}

fn base_fact(
    obs: &SrlinuxNativeObservation<'_>,
    entry: &DecodedEntity,
    evidence: Vec<EvidenceRef>,
) -> Result<(TypedFact, InterfaceDiagnostic, usize), String> {
    let value = &entry.payload;
    let payload_name = string_leaf_module(value, "name", IFACE_ORIGIN)?
        .ok_or_else(|| "interface entry lacks payload name identity leaf".to_string())?;
    if payload_name != entry.key {
        return Err(format!(
            "interface payload name '{payload_name}' disagrees with path key '{}'",
            entry.key
        ));
    }
    let name = entry.key.clone();
    let admin = admin_field(
        string_leaf_module(value, "admin-state", IFACE_ORIGIN)?,
        "interface admin-state not observed",
    )?;
    let oper = oper_field(
        string_leaf_module(value, "oper-state", IFACE_ORIGIN)?,
        "interface oper-state not observed",
    )?;
    let ifindex = u32_leaf_module(value, "ifindex", IFACE_ORIGIN)?
        .map(|v| v as u64)
        .map_or_else(
            || unavailable(FieldAvailability::Unknown, Some("ifindex not observed")),
            ObservedField::known,
        );
    let mtu = numeric_mtu(
        u32_leaf_module(value, "mtu", IFACE_ORIGIN)?,
        "interface MTU not observed",
    );
    let ethernet = strict_object_container(value, "ethernet", IFACE_ORIGIN, true)?;
    let speed = if let Some(ethernet) = ethernet {
        native_speed(leaf_value(ethernet, "port-speed", IFACE_ORIGIN)?)?
    } else {
        unavailable(
            FieldAvailability::Unsupported,
            Some("speed is not exposed for this interface kind in the bounded native contract"),
        )
    };
    let mut mac_conflicts = Vec::new();
    let mac = if let Some(ethernet) = ethernet {
        let configured_value = leaf_value(ethernet, "mac-address", IFACE_ORIGIN)?;
        let hardware_value = leaf_value(ethernet, "hw-mac-address", IFACE_ORIGIN)?;
        let configured = configured_value.and_then(Value::as_str);
        let hardware = hardware_value.and_then(Value::as_str);
        if configured_value.is_some_and(|v| !v.is_string())
            || hardware_value.is_some_and(|v| !v.is_string())
        {
            return Err("present native MAC leaf is malformed (not a string)".into());
        }
        match (configured, hardware) {
            (Some(a), Some(b))
                if crate::interface_facts::normalize_mac(a)
                    != crate::interface_facts::normalize_mac(b) =>
            {
                mac_conflicts.push(crate::interface_facts::SourceFieldConflict {
                    field: "mac_address".into(),
                    effective_source: "hw-mac-address".into(),
                    effective_value: b.into(),
                    alternate_source: "mac-address".into(),
                    alternate_value: a.into(),
                    resolution: crate::interface_facts::ConflictResolution::AlternatePreferred,
                });
                mac_field(hardware)
            }
            (_, Some(hw)) => mac_field(Some(hw)),
            (Some(cfg), None) => mac_field(Some(cfg)),
            (None, None) => mac_field(None),
        }
    } else {
        unavailable(
            FieldAvailability::Unsupported,
            Some(
                "MAC address is not exposed for this interface kind in the bounded native contract",
            ),
        )
    };
    let description =
        string_leaf_module(value, "description", IFACE_ORIGIN)?.map(|s| sanitize_bounded(s, 240));
    let name_derived_type = interface_kind(&name);
    let typed = InterfaceStatePayload {
        interface_name: name.clone(),
        normalized_name: None,
        administrative_state: admin,
        operational_state: oper,
        ifindex,
        interface_type: unavailable(
            FieldAvailability::Unknown,
            Some(format!(
                "base interface object has no positively modeled native type leaf; name-derived vendor classification would be {name_derived_type:?} but is not asserted as observed type"
            )),
        ),
        mtu,
        speed,
        mac_address: mac,
        description,
        parent_interface: None,
        member_of: None,
        lag_members: None,
        parent_relationship: None,
        master_relationship: None,
        source_conflicts: mac_conflicts,
        ip_addresses: None,
        ipv6_addresses: None,
    };
    let fields = serde_json::to_value(&typed).map_err(|e| e.to_string())?;
    let observed =
        rfc3339_from_ns(entry.timestamp_ns).unwrap_or_else(|| obs.context.observed_at.into());
    let mut fact = TypedFact {
        schema_version: crate::typed_facts::SCHEMA_VERSION,
        fact_id: String::new(),
        fact_kind: crate::interface_facts::FACT_KIND_INTERFACE_STATE.into(),
        subject: FactSubject {
            device_id: obs.context.device_id.into(),
            scope: obs.context.scope.map(str::to_string),
            namespace: "interface".into(),
            network_namespace: obs.context.network_namespace.map(str::to_string),
            entity: Some(name.clone()),
            vrf: None,
            afi_safi: None,
            plane: Some("operational".into()),
            interface_identity: None,
        },
        source: FactSource {
            collector_id: obs.context.collector_id.into(),
            source_kind: "gnmi_srlinux_native".into(),
            capture_id: obs.interface_capture_id.into(),
            session_epoch: obs.context.session_epoch,
            sequence: obs.context.sequence,
            exporter_id: None,
        },
        observed_at: observed,
        ingested_at: None,
        valid_from: None,
        valid_until: None,
        payload: FactPayload {
            produced_by: "native_srlinux".into(),
            parser_revision: SRLINUX_PARSER_REVISION.into(),
            mapping_revision: Some(SRLINUX_MAPPING_REVISION.into()),
            fields: Some(fields),
            state: None,
        },
        payload_sha256: String::new(),
        evidence_sha256: String::new(),
        quality: Quality {
            completeness: Completeness::Unknown,
            missing_fields: vec![],
            notes: vec![
                "SR Linux native non-atomic object-level Subscribe-ONCE evidence; validity interval unknown".into(),
                "configured/operational distinctions are preserved only for positively modeled leaves".into(),
            ],
        },
        trust: TrustClass::DeviceAsserted,
        authority: None,
        lifecycle: Lifecycle::Active,
        withdrawn_reason: None,
        superseded_by: None,
        lifecycle_changed_at: None,
        evidence,
    };
    fact.seal();
    let diagnostic = InterfaceDiagnostic {
        ifname: name.clone(),
        ifname_raw: None,
        vrf: None,
        ifindex: u32_leaf_module(value, "ifindex", IFACE_ORIGIN)?.map(|v| v as u64),
        admin_state_raw: string_leaf_module(value, "admin-state", IFACE_ORIGIN)?
            .map(str::to_string),
        oper_state_raw: string_leaf_module(value, "oper-state", IFACE_ORIGIN)?.map(str::to_string),
        type_raw: Some(format!("name_derived:{name_derived_type:?}")),
        mtu_raw: u32_leaf_module(value, "mtu", IFACE_ORIGIN)?.map(|v| v.to_string()),
        speed_raw: ethernet
            .and_then(|e| leaf_value(e, "port-speed", IFACE_ORIGIN).ok().flatten())
            .and_then(Value::as_str)
            .map(str::to_string),
        mac_raw: ethernet
            .and_then(|e| {
                leaf_value(e, "mac-address", IFACE_ORIGIN)
                    .ok()
                    .flatten()
                    .or_else(|| leaf_value(e, "hw-mac-address", IFACE_ORIGIN).ok().flatten())
            })
            .and_then(Value::as_str)
            .map(str::to_string),
        master_raw: None,
        vlan_raw: None,
        ip_addresses: vec![],
        ipv6_addresses: vec![],
        addresses_omitted: 0,
        conflict_fields: vec![],
    };
    Ok((fact, diagnostic, 1))
}

fn subinterface_entries(value: &Value) -> Result<Vec<&Value>, String> {
    let Some(arr) = strict_array_field(value, "subinterface", IFACE_ORIGIN, true)? else {
        return Ok(vec![]);
    };
    if arr.len() > MAX_SUBINTERFACES_PER_INTERFACE {
        return Err(format!(
            "interface carries {} subinterfaces, exceeding per-interface bound {MAX_SUBINTERFACES_PER_INTERFACE}",
            arr.len()
        ));
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in arr {
        if !entry.is_object() {
            return Err("subinterface entry is not an object".into());
        }
        let index = u32_leaf_module(entry, "index", IFACE_ORIGIN)?
            .ok_or_else(|| "subinterface lacks index key".to_string())?;
        if !seen.insert(index) {
            return Err(format!("duplicate subinterface index {index}"));
        }
        if let Some(name) = string_leaf_module(entry, "name", IFACE_ORIGIN)? {
            let parent = string_leaf_module(value, "name", IFACE_ORIGIN)?.unwrap_or_default();
            let expected = format!("{parent}.{index}");
            if name != expected {
                return Err(format!(
                    "subinterface native name '{name}' disagrees with schema key identity '{expected}'"
                ));
            }
        }
        out.push(entry);
    }
    Ok(out)
}

fn address_values(subinterface: &Value, family: &str) -> Result<Vec<String>, String> {
    let container = strict_object_container(subinterface, family, "srl_nokia-if-ip", false)?;
    let Some(container) = container else {
        return Ok(vec![]);
    };
    let arr = match strict_array_field(container, "address", "srl_nokia-if-ip", true)? {
        Some(items) => items,
        None => return Ok(vec![]),
    };
    if arr.len() > MAX_ADDRESSES_PER_FAMILY {
        return Err(format!(
            "{family} carries {} addresses, exceeding bounded native model ceiling",
            arr.len()
        ));
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in arr {
        let prefix = string_leaf_module(entry, "ip-prefix", "srl_nokia-if-ip")?
            .ok_or_else(|| format!("{family} address lacks ip-prefix key"))?;
        if !seen.insert(prefix.to_string()) {
            return Err(format!("duplicate {family} address identity '{prefix}'"));
        }
        if !crate::interface_facts::valid_addr_entry(prefix, family == "ipv6") {
            return Err(format!(
                "{family} address '{prefix}' failed independent validation"
            ));
        }
        out.push(prefix.to_string());
    }
    Ok(out)
}

fn subinterface_fact(
    obs: &SrlinuxNativeObservation<'_>,
    base_name: &str,
    subinterface: &Value,
    timestamp_ns: u64,
    evidence: Vec<EvidenceRef>,
) -> Result<TypedFact, String> {
    let index = u32_leaf_module(subinterface, "index", IFACE_ORIGIN)?
        .ok_or_else(|| "subinterface lacks index key".to_string())?;
    let native_name = format!("{base_name}.{index}");
    if let Some(observed_name) = string_leaf_module(subinterface, "name", IFACE_ORIGIN)?
        && observed_name != native_name
    {
        return Err(format!(
            "subinterface name '{observed_name}' disagrees with structured parent/index identity '{native_name}'"
        ));
    }
    let admin = admin_field(
        string_leaf_module(subinterface, "admin-state", IFACE_ORIGIN)?,
        "subinterface admin-state not observed",
    )?;
    let oper = oper_field(
        string_leaf_module(subinterface, "oper-state", IFACE_ORIGIN)?,
        "subinterface oper-state not observed",
    )?;
    let ifindex = u32_leaf_module(subinterface, "ifindex", IFACE_ORIGIN)?
        .map(|v| v as u64)
        .map_or_else(
            || {
                unavailable(
                    FieldAvailability::Unknown,
                    Some("subinterface ifindex not observed"),
                )
            },
            ObservedField::known,
        );
    let mtu = numeric_mtu(
        u32_leaf_module(subinterface, "ip-mtu", IFACE_ORIGIN)?,
        "subinterface IP MTU not observed; distinct from base-interface MTU",
    );
    let v4 = address_values(subinterface, "ipv4")?;
    let v6 = address_values(subinterface, "ipv6")?;
    let ip_addresses = Some(addr_field(
        &v4,
        false,
        0,
        "IPv4 container/address population not positively observed",
    ));
    let ipv6_addresses = Some(addr_field(
        &v6,
        true,
        0,
        "IPv6 container/address population not positively observed",
    ));
    let sub_type = match string_leaf_module(subinterface, "type", IFACE_ORIGIN)? {
        Some(raw) => Some(native_identity_local(raw, &[IFACE_ORIGIN, "srl_nokia-if"])?),
        None => None,
    };
    let detail = match sub_type {
        Some("routed") => InterfaceType::Routed,
        Some("bridged") => InterfaceType::Virtual,
        Some(_) => return Err("subinterface type identity is recognized as native but outside the bounded routed/bridged feature contract".into()),
        None => InterfaceType::Unknown,
    };
    let identity = InterfaceSubjectIdentity {
        kind: InterfaceIdentityKind::Subinterface,
        parent_entity: Some(base_name.into()),
        subinterface_index: Some(index),
        vendor_native_name: Some(native_name.clone()),
    };
    let parent_relationship = Some(MasterRelationship {
        target: base_name.into(),
        kind: MasterKind::Parent,
    });
    let typed = InterfaceStatePayload {
        interface_name: native_name.clone(),
        normalized_name: None,
        administrative_state: admin,
        operational_state: oper,
        ifindex,
        interface_type: ObservedField::known(detail),
        mtu,
        speed: unavailable(
            FieldAvailability::Unsupported,
            Some(
                "subinterface logical capacity/speed is not exposed as physical speed in the bounded native contract",
            ),
        ),
        mac_address: unavailable(
            FieldAvailability::Unsupported,
            Some("subinterface MAC is not positively exposed by the bounded native contract"),
        ),
        description: None,
        parent_interface: Some(base_name.into()),
        member_of: None,
        lag_members: None,
        parent_relationship,
        master_relationship: None,
        source_conflicts: vec![],
        ip_addresses,
        ipv6_addresses,
    };
    let fields = serde_json::to_value(&typed).map_err(|e| e.to_string())?;
    let mut fact = TypedFact {
        schema_version: crate::typed_facts::SCHEMA_VERSION,
        fact_id: String::new(),
        fact_kind: crate::interface_facts::FACT_KIND_INTERFACE_STATE.into(),
        subject: FactSubject {
            device_id: obs.context.device_id.into(),
            scope: obs.context.scope.map(str::to_string),
            namespace: "interface".into(),
            network_namespace: obs.context.network_namespace.map(str::to_string),
            entity: Some(base_name.into()),
            vrf: None,
            afi_safi: None,
            plane: Some("operational".into()),
            interface_identity: Some(identity),
        },
        source: FactSource {
            collector_id: obs.context.collector_id.into(),
            source_kind: "gnmi_srlinux_native".into(),
            capture_id: obs.interface_capture_id.into(),
            session_epoch: obs.context.session_epoch,
            sequence: obs.context.sequence,
            exporter_id: None,
        },
        observed_at: rfc3339_from_ns(timestamp_ns).unwrap_or_else(|| obs.context.observed_at.into()),
        ingested_at: None,
        valid_from: None,
        valid_until: None,
        payload: FactPayload {
            produced_by: "native_srlinux".into(),
            parser_revision: SRLINUX_PARSER_REVISION.into(),
            mapping_revision: Some(SRLINUX_MAPPING_REVISION.into()),
            fields: Some(fields),
            state: None,
        },
        payload_sha256: String::new(),
        evidence_sha256: String::new(),
        quality: Quality {
            completeness: Completeness::Unknown,
            missing_fields: vec![],
            notes: vec![
                "structured subinterface identity comes from native index/type keys, never dotted-name splitting".into(),
                "base-interface MTU and subinterface IP MTU remain distinct".into(),
            ],
        },
        trust: TrustClass::DeviceAsserted,
        authority: None,
        lifecycle: Lifecycle::Active,
        withdrawn_reason: None,
        superseded_by: None,
        lifecycle_changed_at: None,
        evidence,
    };
    fact.seal();
    Ok(fact)
}

fn string_availability(raw: Option<&str>, absent: &str) -> ObservedField<String> {
    raw.map_or_else(
        || unavailable(FieldAvailability::Unknown, Some(absent)),
        |v| ObservedField::known(v.to_string()),
    )
}

fn network_instance_facts(
    obs: &SrlinuxNativeObservation<'_>,
    entry: &DecodedEntity,
    evidence: Vec<EvidenceRef>,
) -> Result<Vec<TypedFact>, String> {
    let value = &entry.payload;
    let payload_name = string_leaf_module(value, "name", NETINST_ORIGIN)?
        .ok_or_else(|| "network-instance entry lacks payload name identity leaf".to_string())?;
    if payload_name != entry.key {
        return Err(format!(
            "network-instance payload name '{payload_name}' disagrees with path key '{}'",
            entry.key
        ));
    }
    let ni_name = entry.key.clone();
    let ni_type = match string_leaf_module(value, "type", NETINST_ORIGIN)? {
        Some(raw) => Some(native_identity_local(raw, &[NETINST_ORIGIN])?),
        None => None,
    };
    let state_payload = NetworkInstanceStatePayload {
        network_instance_name: ni_name.clone(),
        instance_type: string_availability(ni_type, "network-instance type not observed"),
        administrative_state: string_availability(
            string_leaf_module(value, "admin-state", NETINST_ORIGIN)?,
            "network-instance admin-state not observed",
        ),
        operational_state: string_availability(
            string_leaf_module(value, "oper-state", NETINST_ORIGIN)?,
            "network-instance oper-state not observed",
        ),
    };
    let observed =
        rfc3339_from_ns(entry.timestamp_ns).unwrap_or_else(|| obs.context.observed_at.into());
    let make_fact = |fact_kind: &str,
                     entity: Option<String>,
                     vrf: Option<String>,
                     identity: Option<InterfaceSubjectIdentity>,
                     fields: Value,
                     notes: Vec<String>| {
        let mut fact = TypedFact {
            schema_version: crate::typed_facts::SCHEMA_VERSION,
            fact_id: String::new(),
            fact_kind: fact_kind.into(),
            subject: FactSubject {
                device_id: obs.context.device_id.into(),
                scope: obs.context.scope.map(str::to_string),
                namespace: if fact_kind == FACT_KIND_NETWORK_INSTANCE_ATTACHMENT {
                    // Attachment subjects are exact interface/subinterface
                    // occurrences; the network instance is carried in `vrf`.
                    "interface".into()
                } else {
                    "network_instance".into()
                },
                network_namespace: obs.context.network_namespace.map(str::to_string),
                entity,
                vrf,
                afi_safi: None,
                plane: Some(if fact_kind == FACT_KIND_NETWORK_INSTANCE_ATTACHMENT {
                    "configured".into()
                } else {
                    "operational".into()
                }),
                interface_identity: identity,
            },
            source: FactSource {
                collector_id: obs.context.collector_id.into(),
                source_kind: "gnmi_srlinux_native".into(),
                capture_id: obs.network_instance_capture_id.into(),
                session_epoch: obs.context.session_epoch,
                sequence: obs.context.sequence,
                exporter_id: None,
            },
            observed_at: observed.clone(),
            ingested_at: None,
            valid_from: None,
            valid_until: None,
            payload: FactPayload {
                produced_by: "native_srlinux".into(),
                parser_revision: SRLINUX_PARSER_REVISION.into(),
                mapping_revision: Some(SRLINUX_MAPPING_REVISION.into()),
                fields: Some(fields),
                state: None,
            },
            payload_sha256: String::new(),
            evidence_sha256: String::new(),
            quality: Quality {
                completeness: Completeness::Unknown,
                missing_fields: vec![],
                notes,
            },
            trust: TrustClass::DeviceAsserted,
            authority: None,
            lifecycle: Lifecycle::Active,
            withdrawn_reason: None,
            superseded_by: None,
            lifecycle_changed_at: None,
            evidence: evidence.clone(),
        };
        fact.seal();
        fact
    };

    let mut facts = Vec::new();
    facts.push(make_fact(
        FACT_KIND_NETWORK_INSTANCE_STATE,
        Some(ni_name.clone()),
        None,
        None,
        serde_json::to_value(&state_payload).map_err(|e| e.to_string())?,
        vec![
            "network-instance name/type is retained as native evidence and is never conflated with a route distinguisher".into(),
        ],
    ));

    let attachments = strict_array_field(value, "interface", NETINST_ORIGIN, true)?;
    if let Some(attachments) = attachments {
        if attachments.len() > 4096 {
            return Err(
                "network-instance interface attachment population exceeds bounded ceiling".into(),
            );
        }
        let mut seen = BTreeSet::new();
        for attachment in attachments {
            if !attachment.is_object() {
                return Err("network-instance interface attachment is not an object".into());
            }
            let legacy_name = string_leaf_module(attachment, "name", NETINST_ORIGIN)?;
            let structured =
                strict_object_container(attachment, "interface-ref", NETINST_ORIGIN, true)?;
            let (base, index, source_kind) = if let Some(reference) = structured {
                let base = string_leaf_module(reference, "interface", NETINST_ORIGIN)?
                    .ok_or_else(|| "interface-ref attachment lacks interface leaf".to_string())?;
                let index = u32_leaf_module(reference, "subinterface", NETINST_ORIGIN)?
                    .ok_or_else(|| {
                        "interface-ref attachment lacks subinterface leaf".to_string()
                    })?;
                // The legacy list key is an opaque native key in the pinned
                // model evidence, not positive composition authority. Do not
                // split it or require a dotted spelling; the structured
                // interface/subinterface reference is the exact attachment
                // identity.
                let _legacy_key_was_present = legacy_name.is_some();
                (base.to_string(), index, "interface_ref")
            } else {
                return Err(
                    "attachment lacks structured interface-ref evidence; the legacy list key alone is not positive subinterface identity authority"
                        .into(),
                );
            };
            if !seen.insert((base.clone(), index)) {
                return Err(format!(
                    "duplicate network-instance attachment identity '{base}.{index}'"
                ));
            }
            let oper = string_leaf_module(attachment, "oper-state", NETINST_ORIGIN)?;
            let payload = NetworkInstanceAttachmentPayload {
                network_instance_name: ni_name.clone(),
                interface_name: base.clone(),
                subinterface_index: index,
                vendor_native_name: legacy_name.map(str::to_string),
                attachment_source: source_kind.into(),
                membership_authority: "configured".into(),
                operational_state: oper.map(|raw| {
                    if matches!(raw, "up" | "down" | "unknown") {
                        ObservedField::known(raw.to_string())
                    } else {
                        unavailable(
                            FieldAvailability::Invalid,
                            Some("attachment oper-state outside native vocabulary"),
                        )
                    }
                }),
            };
            let identity = InterfaceSubjectIdentity {
                kind: InterfaceIdentityKind::Subinterface,
                parent_entity: Some(base.clone()),
                subinterface_index: Some(index),
                vendor_native_name: legacy_name.map(str::to_string),
            };
            facts.push(make_fact(
                FACT_KIND_NETWORK_INSTANCE_ATTACHMENT,
                Some(base.clone()),
                Some(ni_name.clone()),
                Some(identity),
                serde_json::to_value(&payload).map_err(|e| e.to_string())?,
                vec![
                    "configured attachment evidence only; operational membership is not inferred".into(),
                    "no route distinguisher, forwarding installation, reachability or topology authority is claimed".into(),
                ],
            ));
        }
    }
    Ok(facts)
}

fn invalid_output(
    obs: &SrlinuxNativeObservation<'_>,
    reason: String,
    limits: NormalizerLimits,
) -> NormalizationOutput {
    let bytes = obs.interface_capture.output.len() + obs.network_instance_capture.output.len();
    let mut evidence = evidence_for_capture(obs.interface_capture.output, "srlinux_interfaces");
    evidence.extend(evidence_for_capture(
        obs.network_instance_capture.output,
        "srlinux_network_instances",
    ));
    let mut fact = TypedFact {
        schema_version: crate::typed_facts::SCHEMA_VERSION,
        fact_id: String::new(),
        fact_kind: crate::interface_facts::FACT_KIND_INTERFACE_STATE.into(),
        subject: FactSubject {
            device_id: obs.context.device_id.into(),
            scope: obs.context.scope.map(str::to_string),
            namespace: "interface".into(),
            network_namespace: obs.context.network_namespace.map(str::to_string),
            entity: None,
            vrf: None,
            afi_safi: None,
            plane: Some("operational".into()),
            interface_identity: None,
        },
        source: FactSource {
            collector_id: obs.context.collector_id.into(),
            source_kind: "gnmi_srlinux_native".into(),
            capture_id: obs.context.capture_id.into(),
            session_epoch: obs.context.session_epoch,
            sequence: obs.context.sequence,
            exporter_id: None,
        },
        observed_at: obs.context.observed_at.into(),
        ingested_at: None,
        valid_from: None,
        valid_until: None,
        payload: FactPayload {
            produced_by: "native_srlinux".into(),
            parser_revision: SRLINUX_PARSER_REVISION.into(),
            mapping_revision: Some(SRLINUX_MAPPING_REVISION.into()),
            fields: None,
            state: Some(PayloadState::InvalidInput),
        },
        payload_sha256: String::new(),
        evidence_sha256: String::new(),
        quality: Quality {
            completeness: Completeness::Unknown,
            missing_fields: vec![],
            notes: vec![sanitize_bounded(&reason, 200)],
        },
        trust: TrustClass::DeviceAsserted,
        authority: None,
        lifecycle: Lifecycle::Active,
        withdrawn_reason: None,
        superseded_by: None,
        lifecycle_changed_at: None,
        evidence,
    };
    fact.seal();
    let facts = if fact.validate().is_ok() {
        vec![fact]
    } else {
        vec![]
    };
    NormalizationOutput {
        facts,
        interfaces: vec![],
        report: empty_report(bytes, vec![reason], limits),
    }
}

fn empty_report(bytes: usize, notes: Vec<String>, limits: NormalizerLimits) -> NormalizationReport {
    NormalizationReport {
        nos: "nokia_srlinux",
        applicability: "nokia srlinux native interfaces/network-instance gnmi subscribe-once",
        interfaces_observed: 0,
        records_decoded: Some(0),
        entities_encountered: Some(0),
        entities_accepted: Some(0),
        status_facts_emitted: Some(1),
        validated_field_coverage: Some(BTreeMap::new()),
        expected_interface_total: None,
        facts_emitted: 0,
        duplicate_ifnames: 0,
        merge_conflicts: 0,
        unparsed_lines: 0,
        field_coverage: BTreeMap::new(),
        sources: vec![
            SourceCaptureReport {
                source: SRLINUX_INTERFACE_CONTRACT,
                outcome: crate::interface_normalizer::CaptureOutcome::Unknown,
                parsed: false,
                rejected: bytes > limits.max_input_bytes,
                bytes,
                captured_at: None,
            },
            SourceCaptureReport {
                source: SRLINUX_NETWORK_INSTANCE_CONTRACT,
                outcome: crate::interface_normalizer::CaptureOutcome::Unknown,
                parsed: false,
                rejected: false,
                bytes: 0,
                captured_at: None,
            },
        ],
        entities_omitted: 0,
        addresses_omitted: 0,
        invalid_entities: 0,
        facts_rejected: 0,
        output_facts_omitted: 0,
        conflicts_omitted: 0,
        context_error: None,
        capture_skew_seconds: None,
        notes,
    }
}

fn dedupe_entities(
    decoded: DecodedFamily,
    family: &str,
    max_entities: usize,
) -> Result<(Vec<DecodedEntity>, usize), String> {
    let mut by_key: BTreeMap<String, DecodedEntity> = BTreeMap::new();
    let mut omitted = 0usize;
    for entity in decoded.entities {
        match by_key.get(&entity.key) {
            None => {
                if by_key.len() >= max_entities {
                    omitted += 1;
                } else {
                    by_key.insert(entity.key.clone(), entity);
                }
            }
            Some(existing) if existing.payload == entity.payload => {
                // Repeated object-level updates with identical content are a
                // replay within one ONCE capture. Preserve the latest source
                // notification timestamp rather than treating it as a second
                // population row.
                let timestamp = entity.timestamp_ns.max(existing.timestamp_ns);
                let key = entity.key.clone();
                by_key.insert(
                    key,
                    DecodedEntity {
                        key: entity.key,
                        payload: entity.payload,
                        timestamp_ns: timestamp,
                    },
                );
            }
            Some(_) => {
                return Err(format!(
                    "{family} carries contradictory object updates for entity '{}'",
                    entity.key
                ));
            }
        }
    }
    Ok((by_key.into_values().collect(), omitted))
}

/// Per-family normalization accounting for independent SR Linux retention.
/// These counters deliberately remain semantic normalization metadata; they
/// do not merge the independent capture generations into an atomic snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SrlinuxFamilyNormalizationMetrics {
    /// Family decoding/deduplication failed or the execution-wide resource
    /// envelope prevented authoritative family interpretation. This blocks
    /// positive-empty classification independently of emitted entity counts.
    pub decode_failed: bool,
    pub invalid_entities: usize,
    pub entities_omitted: usize,
    pub output_facts_omitted: usize,
    pub records_decoded: usize,
    pub facts_emitted: usize,
}

/// Interface and network-instance normalization outcomes for one combined
/// receipt-bound normalizer run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SrlinuxNormalizationBreakdown {
    pub interfaces: SrlinuxFamilyNormalizationMetrics,
    pub network_instances: SrlinuxFamilyNormalizationMetrics,
}

/// Normalize the two independent native families. A malformed family makes
/// that family invalid; neither family is silently converted into confirmed
/// empty state, and interface/network-instance timestamps remain independent.
pub fn normalize_srlinux_native_interfaces_with_breakdown(
    obs: &SrlinuxNativeObservation<'_>,
    limits: NormalizerLimits,
) -> (NormalizationOutput, SrlinuxNormalizationBreakdown) {
    let total_bytes =
        obs.interface_capture.output.len() + obs.network_instance_capture.output.len();
    if total_bytes > limits.max_input_bytes {
        return (
            invalid_output(
                obs,
                format!(
                    "combined input exceeds bounded byte ceiling {}",
                    limits.max_input_bytes
                ),
                limits,
            ),
            SrlinuxNormalizationBreakdown {
                interfaces: SrlinuxFamilyNormalizationMetrics {
                    decode_failed: true,
                    ..Default::default()
                },
                network_instances: SrlinuxFamilyNormalizationMetrics {
                    decode_failed: true,
                    ..Default::default()
                },
            },
        );
    }
    if obs.context.device_id.is_empty()
        || obs.context.collector_id.is_empty()
        || obs.context.capture_id.is_empty()
    {
        return (
            invalid_output(
                obs,
                "observation context identity is incomplete".into(),
                limits,
            ),
            SrlinuxNormalizationBreakdown {
                interfaces: SrlinuxFamilyNormalizationMetrics {
                    decode_failed: true,
                    ..Default::default()
                },
                network_instances: SrlinuxFamilyNormalizationMetrics {
                    decode_failed: true,
                    ..Default::default()
                },
            },
        );
    }

    let mut family_errors: Vec<String> = Vec::new();
    let mut interface_decode_failed = false;
    let mut network_instance_decode_failed = false;
    let interfaces_decoded =
        if obs.interface_capture.outcome == crate::interface_normalizer::CaptureOutcome::Complete {
            match decode_family_capture(
                obs.interface_capture.output,
                "interfaces",
                IFACE_ORIGIN,
                "interface",
            ) {
                Ok(v) => Some(v),
                Err(e) => {
                    interface_decode_failed = true;
                    family_errors.push(format!("interface family invalid: {e}"));
                    None
                }
            }
        } else {
            interface_decode_failed = true;
            family_errors.push("interface family acquisition did not complete within scope".into());
            None
        };
    let network_instances_decoded = if obs.network_instance_capture.outcome
        == crate::interface_normalizer::CaptureOutcome::Complete
    {
        match decode_family_capture(
            obs.network_instance_capture.output,
            "network-instances",
            NETINST_ORIGIN,
            "network-instance",
        ) {
            Ok(v) => Some(v),
            Err(e) => {
                network_instance_decode_failed = true;
                family_errors.push(format!("network-instance family invalid: {e}"));
                None
            }
        }
    } else {
        network_instance_decode_failed = true;
        family_errors
            .push("network-instance family acquisition did not complete within scope".into());
        None
    };
    let interface_temporal = interfaces_decoded.as_ref().map(|decoded| {
        (
            decoded.response_count,
            decoded.min_timestamp_ns,
            decoded.max_timestamp_ns,
        )
    });
    let network_instance_temporal = network_instances_decoded.as_ref().map(|decoded| {
        (
            decoded.response_count,
            decoded.min_timestamp_ns,
            decoded.max_timestamp_ns,
        )
    });
    let (interfaces, interface_entities_omitted) = match interfaces_decoded {
        Some(decoded) => match dedupe_entities(
            decoded,
            "interfaces",
            MAX_INTERFACE_ENTITIES.min(limits.max_entities),
        ) {
            Ok(v) => v,
            Err(e) => {
                interface_decode_failed = true;
                family_errors.push(format!("interface family invalid: {e}"));
                (Vec::new(), 0)
            }
        },
        None => (Vec::new(), 0),
    };
    let (network_instances, ni_entities_omitted) = match network_instances_decoded {
        Some(decoded) => match dedupe_entities(
            decoded,
            "network-instances",
            MAX_INTERFACE_ENTITIES.min(limits.max_entities),
        ) {
            Ok(v) => v,
            Err(e) => {
                network_instance_decode_failed = true;
                family_errors.push(format!("network-instance family invalid: {e}"));
                (Vec::new(), 0)
            }
        },
        None => (Vec::new(), 0),
    };

    let mut facts = Vec::new();
    let mut diagnostics = Vec::new();
    let mut coverage: BTreeMap<String, FieldCoverage> = BTreeMap::new();
    let mut interface_invalid_entities = 0usize;
    let mut ni_invalid_entities = 0usize;
    let mut interface_output_facts_omitted = 0usize;
    let mut ni_output_facts_omitted = 0usize;
    let mut rejected = Vec::new();
    let interface_evidence =
        evidence_for_capture(obs.interface_capture.output, "srlinux_interfaces");
    let ni_evidence = evidence_for_capture(
        obs.network_instance_capture.output,
        "srlinux_network_instances",
    );

    for entry in interfaces.iter().take(limits.max_entities) {
        match base_fact(obs, entry, interface_evidence.clone()) {
            Ok((fact, diagnostic, _)) => {
                let subinterfaces = match subinterface_entries(&entry.payload) {
                    Ok(v) => v,
                    Err(e) => {
                        interface_invalid_entities += 1;
                        rejected.push(format!("interface '{}': {e}", entry.key));
                        continue;
                    }
                };
                if fact.validate().is_err() {
                    interface_invalid_entities += 1;
                    rejected.push(format!(
                        "interface '{}' failed canonical validation",
                        entry.key
                    ));
                    continue;
                }
                let subinterface_count = subinterfaces.len();
                if facts.len() >= limits.max_output_facts {
                    interface_output_facts_omitted += 1 + subinterface_count;
                    continue;
                }
                facts.push(fact);
                diagnostics.push(diagnostic);
                for (sub_index, sub) in subinterfaces.into_iter().enumerate() {
                    if facts.len() >= limits.max_output_facts {
                        interface_output_facts_omitted += subinterface_count - sub_index;
                        break;
                    }
                    match subinterface_fact(
                        obs,
                        &entry.key,
                        sub,
                        entry.timestamp_ns,
                        interface_evidence.clone(),
                    ) {
                        Ok(fact) if fact.validate().is_ok() => facts.push(fact),
                        Ok(_) => {
                            interface_invalid_entities += 1;
                            rejected.push(format!(
                                "subinterface of '{}' failed canonical validation",
                                entry.key
                            ));
                        }
                        Err(e) => {
                            interface_invalid_entities += 1;
                            rejected.push(format!("subinterface of '{}': {e}", entry.key));
                        }
                    }
                }
            }
            Err(e) => {
                interface_invalid_entities += 1;
                rejected.push(format!("interface '{}': {e}", entry.key));
            }
        }
    }

    for entry in network_instances.iter().take(limits.max_entities) {
        match network_instance_facts(obs, entry, ni_evidence.clone()) {
            Ok(mut generated) => {
                let remaining_capacity = limits.max_output_facts.saturating_sub(facts.len());
                if generated.len() > remaining_capacity {
                    ni_output_facts_omitted += generated.len() - remaining_capacity;
                }
                for fact in generated.drain(..).take(remaining_capacity) {
                    match fact.validate() {
                        Ok(()) => facts.push(fact),
                        Err(error) => {
                            ni_invalid_entities += 1;
                            rejected.push(format!(
                                "network-instance '{}' generated invalid typed fact: {error:?}",
                                entry.key
                            ));
                        }
                    }
                }
            }
            Err(e) => {
                ni_invalid_entities += 1;
                rejected.push(format!("network-instance '{}': {e}", entry.key));
            }
        }
    }

    for fact in &facts {
        if fact.fact_kind == crate::interface_facts::FACT_KIND_INTERFACE_STATE
            && let Some(fields) = fact.payload.fields.as_ref()
        {
            for (key, value) in [
                ("administrative_state", fields.get("administrative_state")),
                ("operational_state", fields.get("operational_state")),
                ("ifindex", fields.get("ifindex")),
                ("mtu", fields.get("mtu")),
                ("speed", fields.get("speed")),
                ("mac_address", fields.get("mac_address")),
            ] {
                if let Some(value) = value
                    && let Ok(field) = serde_json::from_value::<ObservedField<Value>>(value.clone())
                {
                    coverage.entry(key.into()).or_default().record(&field);
                }
            }
        }
    }

    // A subinterface cannot be positively established as a configured member
    // of two different network instances in this bounded contract. Duplicate
    // identical evidence within one instance is already deduplicated; cross-
    // instance exact-identity collisions are contradictory membership evidence,
    // so neither side is displayed as positively established.
    let mut attachment_owner: BTreeMap<(String, u32), String> = BTreeMap::new();
    let mut contradictory_attachments = BTreeSet::new();
    for fact in &facts {
        if fact.fact_kind != FACT_KIND_NETWORK_INSTANCE_ATTACHMENT {
            continue;
        }
        let Some(fields) = fact.payload.fields.as_ref() else {
            continue;
        };
        let interface_name = fields
            .get("interface_name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let subinterface_index = fields
            .get("subinterface_index")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        let network_instance = fields
            .get("network_instance_name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let Some(index) = subinterface_index else {
            continue;
        };
        let key = (interface_name, index);
        match attachment_owner.get(&key) {
            None => {
                attachment_owner.insert(key, network_instance);
            }
            Some(existing) if existing != &network_instance => {
                contradictory_attachments.insert(key);
            }
            Some(_) => {}
        }
    }
    let mut contradictory_attachment_facts = 0usize;
    if !contradictory_attachments.is_empty() {
        facts.retain(|fact| {
            if fact.fact_kind != FACT_KIND_NETWORK_INSTANCE_ATTACHMENT {
                return true;
            }
            let Some(fields) = fact.payload.fields.as_ref() else {
                return true;
            };
            let key = (
                fields
                    .get("interface_name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                fields
                    .get("subinterface_index")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(u32::MAX),
            );
            let keep = !contradictory_attachments.contains(&key);
            if !keep {
                contradictory_attachment_facts += 1;
            }
            keep
        });
    }

    let invalid_entities = interface_invalid_entities + ni_invalid_entities;
    let output_facts_omitted = interface_output_facts_omitted + ni_output_facts_omitted;
    let interface_fact_count = facts
        .iter()
        .filter(|f| f.fact_kind == crate::interface_facts::FACT_KIND_INTERFACE_STATE)
        .count();
    let mut notes = vec![
        "interface and network-instance families have independent capture generations and observation timestamps".into(),
        "configured attachment evidence is not operational membership, forwarding installation or authoritative topology".into(),
        "no atomic cross-family device snapshot is claimed".into(),
    ];
    for (label, temporal) in [
        ("interface", interface_temporal),
        ("network-instance", network_instance_temporal),
    ] {
        if let Some((responses, min, max)) = temporal {
            notes.push(format!(
                "{label} family decoded {responses} notification responses with source timestamp range ns {}..{}; local receipt and acquisition lifecycle times remain distinct",
                min.map_or_else(|| "none".into(), |v| v.to_string()),
                max.map_or_else(|| "none".into(), |v| v.to_string())
            ));
        }
    }
    for error in family_errors.iter().take(4) {
        notes.push(sanitize_bounded(error, 180));
    }
    if facts.is_empty() {
        notes.push("no usable interface or network-instance records; this is not confirmed empty device state".into());
    }
    if contradictory_attachment_facts > 0 {
        notes.push(format!(
            "{contradictory_attachment_facts} attachment facts omitted because exact interface/subinterface identity was claimed by multiple network instances; no membership was guessed"
        ));
    }
    if interface_entities_omitted + ni_entities_omitted > 0 {
        notes.push(format!(
            "{} entities omitted at resource limits",
            interface_entities_omitted + ni_entities_omitted
        ));
    }
    for sample in rejected.iter().take(8) {
        notes.push(format!("rejected: {}", sanitize_bounded(sample, 160)));
    }

    let skew = None;

    let output = NormalizationOutput {
        interfaces: diagnostics,
        report: NormalizationReport {
            nos: "nokia_srlinux",
            applicability: "nokia srlinux native interfaces/network-instance gnmi subscribe-once",
            interfaces_observed: interface_fact_count,
            records_decoded: Some(interfaces.len() + network_instances.len()),
            entities_encountered: Some(
                interfaces.len() + network_instances.len() + invalid_entities,
            ),
            entities_accepted: Some(interface_fact_count),
            status_facts_emitted: Some(0),
            validated_field_coverage: Some(coverage.clone()),
            expected_interface_total: None,
            facts_emitted: facts.len(),
            duplicate_ifnames: 0,
            merge_conflicts: 0,
            unparsed_lines: 0,
            field_coverage: coverage,
            sources: vec![
                SourceCaptureReport {
                    source: SRLINUX_INTERFACE_CONTRACT,
                    outcome: obs.interface_capture.outcome,
                    parsed: obs.interface_capture.outcome
                        == crate::interface_normalizer::CaptureOutcome::Complete,
                    rejected: false,
                    bytes: obs.interface_capture.output.len(),
                    captured_at: obs.interface_capture.captured_at.map(str::to_string),
                },
                SourceCaptureReport {
                    source: SRLINUX_NETWORK_INSTANCE_CONTRACT,
                    outcome: obs.network_instance_capture.outcome,
                    parsed: obs.network_instance_capture.outcome
                        == crate::interface_normalizer::CaptureOutcome::Complete,
                    rejected: false,
                    bytes: obs.network_instance_capture.output.len(),
                    captured_at: obs.network_instance_capture.captured_at.map(str::to_string),
                },
            ],
            entities_omitted: interface_entities_omitted + ni_entities_omitted,
            addresses_omitted: 0,
            invalid_entities,
            facts_rejected: contradictory_attachment_facts,
            output_facts_omitted,
            conflicts_omitted: 0,
            context_error: None,
            capture_skew_seconds: skew,
            notes,
        },
        facts,
    };
    let breakdown = SrlinuxNormalizationBreakdown {
        interfaces: SrlinuxFamilyNormalizationMetrics {
            decode_failed: interface_decode_failed,
            invalid_entities: interface_invalid_entities,
            entities_omitted: interface_entities_omitted,
            output_facts_omitted: interface_output_facts_omitted,
            records_decoded: interfaces.len(),
            facts_emitted: interface_fact_count,
        },
        network_instances: SrlinuxFamilyNormalizationMetrics {
            decode_failed: network_instance_decode_failed,
            invalid_entities: ni_invalid_entities,
            entities_omitted: ni_entities_omitted,
            output_facts_omitted: ni_output_facts_omitted,
            records_decoded: network_instances.len(),
            facts_emitted: output
                .facts
                .iter()
                .filter(|fact| fact.fact_kind.starts_with("network_instance."))
                .count(),
        },
    };
    (output, breakdown)
}

/// Normalize the two independent native families through the established
/// registry-facing output shape. Use the detailed variant when independent
/// per-family retention decisions need exact family-local accounting.
pub fn normalize_srlinux_native_interfaces(
    obs: &SrlinuxNativeObservation<'_>,
    limits: NormalizerLimits,
) -> NormalizationOutput {
    normalize_srlinux_native_interfaces_with_breakdown(obs, limits).0
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn capture(entries: Vec<(&str, Value)>, module: &str, list: &str) -> String {
        let updates = entries
            .into_iter()
            .map(|(name, payload)| {
                let encoded = base64::engine::general_purpose::STANDARD
                    .encode(serde_json::to_vec(&payload).unwrap());
                json!({
                    "path": {"origin": module, "elem": [{"name": list, "key": {"name": name}}]},
                    "val": {"json_ietf_val": encoded},
                    "duplicates": 0
                })
            })
            .collect::<Vec<_>>();
        let mut responses = Vec::new();
        if !updates.is_empty() {
            responses.push(json!({
                "timestamp": "1700000000000000000",
                "received_at": "1700000000000000001",
                "update": updates,
                "atomic": false
            }));
        }
        responses.push(json!({"sync_response": true, "received_at": "1700000000000000002"}));
        json!({"ok": true, "error": null, "responses": responses, "count": responses.len()})
            .to_string()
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

    fn observation<'a>(
        interfaces: &'a str,
        instances: &'a str,
        iface_outcome: crate::interface_normalizer::CaptureOutcome,
        ni_outcome: crate::interface_normalizer::CaptureOutcome,
    ) -> SrlinuxNativeObservation<'a> {
        SrlinuxNativeObservation {
            interface_capture: crate::interface_normalizer::CommandCapture {
                output: interfaces,
                outcome: iface_outcome,
                captured_at: Some("2023-11-14T22:13:20Z"),
            },
            network_instance_capture: crate::interface_normalizer::CommandCapture {
                output: instances,
                outcome: ni_outcome,
                captured_at: Some("2023-11-14T22:13:21Z"),
            },
            interface_capture_id: "cap1-interfaces",
            network_instance_capture_id: "cap1-network-instances",
            context: {
                let mut context = ObservationContext::minimal(
                    "dev1",
                    "collector1",
                    "cap1",
                    "2023-11-14T22:13:22Z",
                );
                context.network_namespace = Some("default");
                context
            },
        }
    }

    fn normalized(interfaces: &str, instances: &str) -> NormalizationOutput {
        normalized_with(
            interfaces,
            instances,
            crate::interface_normalizer::CaptureOutcome::Complete,
            crate::interface_normalizer::CaptureOutcome::Complete,
        )
    }

    fn normalized_with(
        interfaces: &str,
        instances: &str,
        io: crate::interface_normalizer::CaptureOutcome,
        no: crate::interface_normalizer::CaptureOutcome,
    ) -> NormalizationOutput {
        let obs = observation(interfaces, instances, io, no);
        normalize_srlinux_native_interfaces(&obs, NormalizerLimits::default())
    }

    fn empty_capture(module: &str) -> String {
        capture(
            vec![],
            module,
            if module == IFACE_ORIGIN {
                "interface"
            } else {
                "network-instance"
            },
        )
    }

    #[test]
    fn positive_structured_interfaces_addresses_and_attachments() {
        let interfaces = capture(
            vec![("ethernet-1/1", interface_payload())],
            IFACE_ORIGIN,
            "interface",
        );
        let instances = capture(
            vec![("default", network_instance_payload())],
            NETINST_ORIGIN,
            "network-instance",
        );
        let out = normalized(&interfaces, &instances);
        let interface_facts = out
            .facts
            .iter()
            .filter(|f| f.fact_kind == "interface.state")
            .count();
        assert_eq!(interface_facts, 3);
        let sub100 = out
            .facts
            .iter()
            .find(|f| {
                f.subject
                    .interface_identity
                    .as_ref()
                    .and_then(|i| i.subinterface_index)
                    == Some(100)
            })
            .expect("structured non-zero subinterface fact");
        assert_eq!(sub100.subject.entity.as_deref(), Some("ethernet-1/1"));
        assert_eq!(
            sub100
                .subject
                .interface_identity
                .as_ref()
                .unwrap()
                .parent_entity
                .as_deref(),
            Some("ethernet-1/1")
        );
        assert!(sub100.validate().is_ok());
        let fields = sub100.payload.fields.as_ref().unwrap();
        assert_eq!(fields["ip_addresses"]["value"][0], "198.51.100.1/24");
        assert_eq!(fields["mtu"]["value"], 1500);
        let state_facts = out
            .facts
            .iter()
            .filter(|f| f.fact_kind == FACT_KIND_NETWORK_INSTANCE_STATE)
            .count();
        let attachments = out
            .facts
            .iter()
            .filter(|f| f.fact_kind == FACT_KIND_NETWORK_INSTANCE_ATTACHMENT)
            .count();
        assert_eq!(
            (state_facts, attachments),
            (1, 2),
            "notes={:?}",
            out.report.notes
        );
        assert!(out.facts.iter().all(|f| f.validate().is_ok()));
    }

    #[test]
    fn genuine_style_module_prefixed_object_paths_without_response_origin_are_accepted() {
        let interfaces = capture(
            vec![("ethernet-1/1", interface_payload())],
            IFACE_ORIGIN,
            "interface",
        );
        let mut envelope: Value = serde_json::from_str(&interfaces).unwrap();
        for response in envelope["responses"].as_array_mut().unwrap() {
            if let Some(updates) = response
                .as_object_mut()
                .and_then(|object| object.get_mut("update"))
                .and_then(Value::as_array_mut)
            {
                for update in updates {
                    let path = update["path"].as_object_mut().unwrap();
                    path.remove("origin");
                    path["elem"][0]["name"] = json!("srl_nokia-interfaces:interface");
                }
            }
        }
        let instances = capture(
            vec![("default", network_instance_payload())],
            NETINST_ORIGIN,
            "network-instance",
        );
        let out = normalized(&envelope.to_string(), &instances);
        assert_eq!(
            out.facts
                .iter()
                .filter(|fact| fact.fact_kind == "interface.state")
                .count(),
            3,
            "notes={:?}",
            out.report.notes
        );
    }

    #[test]
    fn opaque_legacy_attachment_key_is_not_split_or_cross_checked_when_interface_ref_is_exact() {
        let mut ni = network_instance_payload();
        ni["interface"][0]["name"] = json!("ethernet-1/1");
        let interfaces = capture(
            vec![("ethernet-1/1", interface_payload())],
            IFACE_ORIGIN,
            "interface",
        );
        let instances = capture(vec![("default", ni)], NETINST_ORIGIN, "network-instance");
        let out = normalized(&interfaces, &instances);
        let attachments = out
            .facts
            .iter()
            .filter(|fact| fact.fact_kind == FACT_KIND_NETWORK_INSTANCE_ATTACHMENT)
            .count();
        assert_eq!(attachments, 2, "notes={:?}", out.report.notes);
        assert!(out.facts.iter().all(|fact| fact.validate().is_ok()));
    }

    #[test]
    fn legacy_attachment_key_without_interface_ref_is_not_positive_subinterface_identity() {
        let mut ni = network_instance_payload();
        for attachment in ni["interface"].as_array_mut().unwrap() {
            attachment.as_object_mut().unwrap().remove("interface-ref");
        }
        let interfaces = capture(
            vec![("ethernet-1/1", interface_payload())],
            IFACE_ORIGIN,
            "interface",
        );
        let instances = capture(vec![("default", ni)], NETINST_ORIGIN, "network-instance");
        let out = normalized(&interfaces, &instances);
        assert!(
            !out.facts
                .iter()
                .any(|fact| fact.fact_kind == FACT_KIND_NETWORK_INSTANCE_ATTACHMENT),
            "legacy-only keys must not become exact attachment facts: {:?}",
            out.report.notes
        );
        assert!(out.report.invalid_entities > 0);
    }

    #[test]
    fn failed_network_instance_family_does_not_erase_interface_normalization() {
        let interfaces = capture(
            vec![("ethernet-1/1", interface_payload())],
            IFACE_ORIGIN,
            "interface",
        );
        let empty = empty_capture(NETINST_ORIGIN);
        let out = normalized_with(
            &interfaces,
            &empty,
            crate::interface_normalizer::CaptureOutcome::Complete,
            crate::interface_normalizer::CaptureOutcome::Failed,
        );
        assert!(out.facts.iter().any(|f| f.fact_kind == "interface.state"));
        assert!(
            !out.facts
                .iter()
                .any(|f| f.fact_kind == FACT_KIND_NETWORK_INSTANCE_ATTACHMENT)
        );
        assert!(
            out.report
                .notes
                .iter()
                .any(|n| n.contains("network-instance family acquisition"))
        );
    }

    #[test]
    fn foreign_namespace_is_not_accepted_as_interface_evidence() {
        let foreign = capture(
            vec![("ethernet-1/1", interface_payload())],
            "openconfig-interfaces",
            "interface",
        );
        let empty = empty_capture(NETINST_ORIGIN);
        let out = normalized(&foreign, &empty);
        assert!(!out.facts.iter().any(|f| f.fact_kind == "interface.state"));
        assert!(
            out.report
                .notes
                .iter()
                .any(|n| n.contains("interface family invalid"))
        );
    }

    #[test]
    fn key_payload_mismatch_is_rejected() {
        let mut bad = interface_payload();
        bad["name"] = json!("ethernet-1/2");
        let interfaces = capture(vec![("ethernet-1/1", bad)], IFACE_ORIGIN, "interface");
        let empty = empty_capture(NETINST_ORIGIN);
        let out = normalized(&interfaces, &empty);
        assert!(!out.facts.iter().any(|f| f.fact_kind == "interface.state"));
        assert!(out.report.invalid_entities > 0);
    }

    #[test]
    fn contradictory_same_entity_object_updates_make_family_unusable() {
        let mut second = interface_payload();
        second["oper-state"] = json!("down");
        let interfaces = capture(
            vec![
                ("ethernet-1/1", interface_payload()),
                ("ethernet-1/1", second),
            ],
            IFACE_ORIGIN,
            "interface",
        );
        let empty = empty_capture(NETINST_ORIGIN);
        let out = normalized(&interfaces, &empty);
        assert!(!out.facts.iter().any(|f| f.fact_kind == "interface.state"));
        assert!(
            out.report
                .notes
                .iter()
                .any(|n| n.contains("contradictory object updates"))
        );
    }

    #[test]
    fn missing_terminal_sync_is_incomplete_not_positive_empty() {
        let mut envelope: Value = serde_json::from_str(&capture(
            vec![("ethernet-1/1", interface_payload())],
            IFACE_ORIGIN,
            "interface",
        ))
        .unwrap();
        envelope["responses"].as_array_mut().unwrap().pop();
        envelope["count"] = json!(envelope["responses"].as_array().unwrap().len());
        let empty = empty_capture(NETINST_ORIGIN);
        let out = normalized(&envelope.to_string(), &empty);
        assert!(!out.facts.iter().any(|f| f.fact_kind == "interface.state"));
        assert!(
            out.report
                .notes
                .iter()
                .any(|note| note.contains("terminal sync_response"))
        );
    }

    #[test]
    fn contradictory_cross_instance_membership_is_not_positively_presented() {
        let mut second = network_instance_payload();
        second["name"] = json!("blue");
        let interfaces = capture(
            vec![("ethernet-1/1", interface_payload())],
            IFACE_ORIGIN,
            "interface",
        );
        let instances = capture(
            vec![("default", network_instance_payload()), ("blue", second)],
            NETINST_ORIGIN,
            "network-instance",
        );
        let out = normalized(&interfaces, &instances);
        assert!(
            !out.facts
                .iter()
                .any(|fact| fact.fact_kind == FACT_KIND_NETWORK_INSTANCE_ATTACHMENT)
        );
        assert!(
            out.report
                .notes
                .iter()
                .any(|note| note.contains("multiple network instances"))
        );
        assert!(out.report.facts_rejected > 0);
    }

    #[test]
    fn excessive_json_nesting_is_rejected_as_resource_exhaustion() {
        let mut nested = json!({});
        for depth in 0..70 {
            nested = json!({"x": nested, "depth": depth});
        }
        let mut bad = interface_payload();
        bad["unknown-deep"] = nested;
        let interfaces = capture(vec![("ethernet-1/1", bad)], IFACE_ORIGIN, "interface");
        let empty = empty_capture(NETINST_ORIGIN);
        let out = normalized(&interfaces, &empty);
        assert!(!out.facts.iter().any(|f| f.fact_kind == "interface.state"));
        assert!(
            out.report
                .notes
                .iter()
                .any(|note| note.contains("nesting depth"))
        );
    }

    #[test]
    fn duplicate_json_keys_are_rejected_before_map_decoding() {
        let duplicate = br#"{"name":"ethernet-1/1","name":"ethernet-1/2"}"#;
        let encoded = base64::engine::general_purpose::STANDARD.encode(duplicate);
        let raw = json!({"ok":true,"error":null,"count":2,"responses":[
            {"timestamp":"1700000000000000000","received_at":"1700000000000000001","update":[{"path":{"origin":IFACE_ORIGIN,"elem":[{"name":"interface","key":{"name":"ethernet-1/1"}}]},"val":{"json_ietf_val":encoded},"duplicates":0}],"atomic":false},
            {"sync_response":true,"received_at":"1700000000000000002"}
        ]}).to_string();
        let empty = empty_capture(NETINST_ORIGIN);
        let out = normalized(&raw, &empty);
        assert!(!out.facts.iter().any(|f| f.fact_kind == "interface.state"));
        assert!(
            out.report
                .notes
                .iter()
                .any(|n| n.contains("ambiguous identity")),
            "notes={:?}",
            out.report.notes
        );
    }

    #[test]
    fn foreign_or_invalid_path_module_representation_of_consumed_leaf_is_not_missing() {
        for key in ["foreign:admin-state", "srl_nokia-if-ip:admin-state"] {
            let mut bad = interface_payload();
            bad.as_object_mut().unwrap().remove("admin-state");
            bad[key] = json!("enable");
            let interfaces = capture(vec![("ethernet-1/1", bad)], IFACE_ORIGIN, "interface");
            let empty = empty_capture(NETINST_ORIGIN);
            let out = normalized(&interfaces, &empty);
            assert!(
                !out.facts.iter().any(|f| f.fact_kind == "interface.state"),
                "{key} must not be treated as absent native evidence: {:?}",
                out.report.notes
            );
            assert!(out.report.invalid_entities > 0);
        }
    }

    #[test]
    fn simultaneous_qualified_and_unqualified_consumed_leaf_is_contradictory() {
        let mut bad = interface_payload();
        bad["srl_nokia-interfaces:admin-state"] = json!("enable");
        let interfaces = capture(vec![("ethernet-1/1", bad)], IFACE_ORIGIN, "interface");
        let empty = empty_capture(NETINST_ORIGIN);
        let out = normalized(&interfaces, &empty);
        assert!(!out.facts.iter().any(|f| f.fact_kind == "interface.state"));
        assert!(out.report.invalid_entities > 0);
    }

    #[test]
    fn foreign_module_type_identity_is_not_recognized_by_local_suffix() {
        let mut bad = interface_payload();
        bad["subinterface"][0]["type"] = json!("foreign-module:routed");
        let interfaces = capture(vec![("ethernet-1/1", bad)], IFACE_ORIGIN, "interface");
        let empty = empty_capture(NETINST_ORIGIN);
        let out = normalized(&interfaces, &empty);
        assert!(
            out.facts
                .iter()
                .filter(|f| f.fact_kind == "interface.state")
                .count()
                < 3
        );
        assert!(out.report.invalid_entities > 0);
    }

    #[test]
    fn malformed_attachment_containers_are_distinct_from_absent_or_empty_population() {
        let interfaces = capture(
            vec![("ethernet-1/1", interface_payload())],
            IFACE_ORIGIN,
            "interface",
        );
        for mutation in [
            "missing",
            "empty",
            "wrong-type",
            "malformed-entry",
            "missing-ref",
        ] {
            let mut ni = network_instance_payload();
            match mutation {
                "missing" => {
                    ni.as_object_mut().unwrap().remove("interface");
                }
                "empty" => ni["interface"] = json!([]),
                "wrong-type" => ni["interface"] = json!({}),
                "malformed-entry" => ni["interface"] = json!(["not-an-object"]),
                "missing-ref" => {
                    for attachment in ni["interface"].as_array_mut().unwrap() {
                        attachment.as_object_mut().unwrap().remove("interface-ref");
                    }
                }
                _ => unreachable!(),
            }
            let instances = capture(vec![("default", ni)], NETINST_ORIGIN, "network-instance");
            let out = normalized(&interfaces, &instances);
            let state = out
                .facts
                .iter()
                .filter(|fact| fact.fact_kind == FACT_KIND_NETWORK_INSTANCE_STATE)
                .count();
            let attachments = out
                .facts
                .iter()
                .filter(|fact| fact.fact_kind == FACT_KIND_NETWORK_INSTANCE_ATTACHMENT)
                .count();
            match mutation {
                "missing" | "empty" => {
                    assert_eq!((state, attachments), (1, 0), "{mutation}");
                    assert_eq!(out.report.invalid_entities, 0, "{mutation}");
                }
                _ => {
                    assert_eq!(attachments, 0, "{mutation}");
                    assert!(
                        out.report.invalid_entities > 0,
                        "{mutation}: {:?}",
                        out.report.notes
                    );
                }
            }
        }
    }

    #[test]
    fn malformed_ip_ethernet_and_optional_field_semantics_are_explicit() {
        let empty = empty_capture(NETINST_ORIGIN);
        let positive = capture(
            vec![("ethernet-1/1", interface_payload())],
            IFACE_ORIGIN,
            "interface",
        );
        let positive_count = normalized(&positive, &empty)
            .facts
            .iter()
            .filter(|f| f.fact_kind == "interface.state")
            .count();
        assert_eq!(positive_count, 3);

        for (path, value) in [
            (vec!["subinterface", "0", "srl_nokia-if-ip:ipv4"], json!([])),
            (
                vec!["subinterface", "0", "srl_nokia-if-ip:ipv4", "address"],
                json!({}),
            ),
            (vec!["ethernet"], json!([])),
            (vec!["ethernet", "port-speed"], json!(25000)),
            (vec!["ethernet", "mac-address"], json!(42)),
        ] {
            let mut bad = interface_payload();
            let mut cursor = &mut bad;
            for component in path.iter().take(path.len() - 1) {
                let index = component.parse::<usize>();
                cursor = match index {
                    Ok(i) => &mut cursor[i],
                    Err(_) => &mut cursor[*component],
                };
            }
            cursor[*path.last().unwrap()] = value;
            let interfaces = capture(vec![("ethernet-1/1", bad)], IFACE_ORIGIN, "interface");
            let out = normalized(&interfaces, &empty);
            assert!(
                out.facts
                    .iter()
                    .filter(|f| f.fact_kind == "interface.state")
                    .count()
                    < positive_count,
                "malformed {path:?} must invalidate affected evidence: {:?}",
                out.report.notes
            );
            assert!(out.report.invalid_entities > 0);
        }
    }

    #[test]
    fn unqualified_foreign_augmentation_and_unknown_extension_contracts_are_distinct() {
        let mut bad = interface_payload();
        let ipv4 = bad["subinterface"][0]
            .as_object_mut()
            .unwrap()
            .remove("srl_nokia-if-ip:ipv4")
            .unwrap();
        bad["subinterface"][0]["ipv4"] = ipv4;
        let interfaces = capture(vec![("ethernet-1/1", bad)], IFACE_ORIGIN, "interface");
        let empty = empty_capture(NETINST_ORIGIN);
        let out = normalized(&interfaces, &empty);
        assert!(out.report.invalid_entities > 0);

        let mut extension = interface_payload();
        extension["vendor-unconsumed-extension"] = json!({"ignored": true});
        let interfaces = capture(vec![("ethernet-1/1", extension)], IFACE_ORIGIN, "interface");
        let out = normalized(&interfaces, &empty);
        assert_eq!(
            out.facts
                .iter()
                .filter(|f| f.fact_kind == "interface.state")
                .count(),
            3,
            "unrelated unknown extension must not invalidate bounded consumed evidence"
        );
    }

    #[test]
    fn malformed_envelope_metadata_is_not_equivalent_to_omission() {
        let base: Value = serde_json::from_str(&capture(
            vec![("ethernet-1/1", interface_payload())],
            IFACE_ORIGIN,
            "interface",
        ))
        .unwrap();
        let empty = empty_capture(NETINST_ORIGIN);
        for mutate in ["atomic", "delete", "sync-extra", "unexpected"] {
            let mut envelope = base.clone();
            match mutate {
                "atomic" => envelope["responses"][0]["atomic"] = json!("false"),
                "delete" => envelope["responses"][0]["delete"] = json!({}),
                "sync-extra" => envelope["responses"][1]["update"] = json!([]),
                "unexpected" => envelope["responses"][0]["unexpected"] = json!(true),
                _ => unreachable!(),
            }
            let out = normalized(&envelope.to_string(), &empty);
            assert!(
                !out.facts.iter().any(|f| f.fact_kind == "interface.state"),
                "{mutate} malformed envelope metadata was accepted"
            );
        }
    }

    #[test]
    fn output_fact_budget_is_enforced_before_base_and_family_accounting_is_local() {
        let interfaces = capture(
            vec![("ethernet-1/1", interface_payload())],
            IFACE_ORIGIN,
            "interface",
        );
        let instances = capture(
            vec![("default", network_instance_payload())],
            NETINST_ORIGIN,
            "network-instance",
        );
        let obs = observation(
            &interfaces,
            &instances,
            crate::interface_normalizer::CaptureOutcome::Complete,
            crate::interface_normalizer::CaptureOutcome::Complete,
        );
        let (out, breakdown) = normalize_srlinux_native_interfaces_with_breakdown(
            &obs,
            NormalizerLimits {
                max_output_facts: 2,
                ..Default::default()
            },
        );
        assert_eq!(out.facts.len(), 2);
        assert_eq!(
            out.report.output_facts_omitted,
            breakdown.interfaces.output_facts_omitted
                + breakdown.network_instances.output_facts_omitted
        );
        assert!(breakdown.interfaces.output_facts_omitted > 0);
        assert!(!breakdown.interfaces.decode_failed);
    }
}
