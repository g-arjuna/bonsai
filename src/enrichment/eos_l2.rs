//! BN-024 EOS/cEOS fixed CLI-origin gNMI L2 shadow acquisition.
//!
//! This module is intentionally narrow: five fixed read-only EOS show-command
//! paths are acquired through the existing authenticated/secured gNMI transport
//! and dispatched to the already qualified offline EOS typed normalizers. It is
//! not a generic CLI executor and does not authorize topology or forwarding
//! projection.

use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tonic::Request;

use crate::config::TargetConfig;
use crate::gnmi_security::ConnSecurity;
use crate::graph::{ConfigItemRecord, GraphStore};
use crate::interface_normalizer::{CaptureOutcome, CommandCapture, ObservationContext};
use crate::lldp_normalizer::{
    LLDP_MAPPING_REVISION, LLDP_PARSER_REVISION, LldpObservation, LldpStructuredSource,
    normalize_lldp_neighbors,
};
use crate::neighbor_normalizer::{
    ArpndObservation, ArpndSourceProfile, MacObservation, MacSourceProfile,
    NEIGHBOR_MAPPING_REVISION, NEIGHBOR_PARSER_REVISION, normalize_arpnd, normalize_mac,
};
use crate::proto::gnmi::g_nmi_client::GNmiClient;
use crate::proto::gnmi::{Encoding, GetRequest, Path, PathElem, typed_value};
use crate::vlan_normalizer::{
    VLAN_MAPPING_REVISION, VLAN_PARSER_REVISION, VlanObservation, VlanSourceProfile, normalize_vlan,
};

/// Exact nanosecond timestamp representation at the JSON boundary. Epoch
/// nanoseconds exceed JavaScript's exact integer range, so API/storage JSON
/// serializes them as decimal strings. Deserialization accepts legacy numeric
/// controlled-test records only when they are exact nonnegative integers; the
/// canonical representation remains a string.
mod ns_json {
    use serde::{Deserialize, Deserializer, Serializer};
    use serde_json::Value;

    fn parse(value: Value) -> Result<u64, String> {
        match value {
            Value::String(text) => {
                if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err("nanosecond timestamp string is not decimal".into());
                }
                text.parse::<u64>()
                    .map_err(|_| "nanosecond timestamp exceeds u64".into())
            }
            Value::Number(number) => number.as_u64().ok_or_else(|| {
                "numeric nanosecond timestamp is not an exact nonnegative integer".into()
            }),
            _ => {
                Err("nanosecond timestamp is neither a decimal string nor an exact integer".into())
            }
        }
    }

    pub fn serialize<S>(value: &u64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<u64, D::Error>
    where
        D: Deserializer<'de>,
    {
        parse(Value::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }

    pub fn serialize_opt<S>(value: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(value) => serializer.serialize_str(&value.to_string()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize_opt<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Option::<Value>::deserialize(deserializer)?;
        value
            .map(parse)
            .transpose()
            .map_err(serde::de::Error::custom)
    }
}

pub const EOS_L2_PROFILE: &str = "eos-cli-gnmi-l2-shadow-v1";
pub const EOS_L2_ACQUISITION_CONTRACT: &str = "eos_gnmi_cli_l2_read_only_v1";
pub const EOS_VERSION_COMMAND: &str = "show version";
pub const EOS_LLDP_COMMAND: &str = "show lldp neighbors detail";
pub const EOS_ARPND_COMMAND: &str = "show arp vrf all";
pub const EOS_MAC_COMMAND: &str = "show mac-address-table unicast";
pub const EOS_VLAN_COMMAND: &str = "show vlan brief";
pub const EOS_LLDP_FEATURE: &str = "lldp.eos_json";
pub const EOS_ARPND_FEATURE: &str = "arpnd.eos_json";
pub const EOS_MAC_FEATURE: &str = "mac.eos_table";
pub const EOS_VLAN_FEATURE: &str = "vlan.eos_json";

const PER_GET_TIMEOUT: Duration = Duration::from_secs(10);
const BATCH_DEADLINE: Duration = Duration::from_secs(45);
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_BATCH_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_FACTS_PER_FAMILY: usize = 1024;

#[derive(Clone)]
pub struct EosL2CaptureRequest {
    pub target: TargetConfig,
    pub username: Option<String>,
    pub password: Option<String>,
    pub conn_security: ConnSecurity,
    pub cancellation: Option<tokio::sync::watch::Receiver<bool>>,
    /// Explicit-mode effective selected-path plan resolved by the HTTP
    /// authority boundary. `None` means the inventory-resident plan without
    /// overrides; production explicit mode always supplies the resolved plan.
    pub effective_selected_paths: Option<Vec<crate::config::SelectedSubscriptionPath>>,
    pub collector_id: String,
    pub inventory_revision_ns: u64,
    pub execution_generation: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct EosCommandCapture {
    pub command_key: String,
    pub command: String,
    pub gnmi_path: String,
    pub outcome: String,
    #[serde(default)]
    pub failure_detail: Option<String>,
    pub started_at: String,
    pub completed_at: String,
    #[serde(
        serialize_with = "ns_json::serialize",
        deserialize_with = "ns_json::deserialize"
    )]
    pub started_at_ns: u64,
    #[serde(
        serialize_with = "ns_json::serialize",
        deserialize_with = "ns_json::deserialize"
    )]
    pub completed_at_ns: u64,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default)]
    pub output_bytes: Option<usize>,
    #[serde(default)]
    pub output_sha256: Option<String>,
    /// Digest semantics for `output_sha256`/`output_bytes`: the bounded JSON
    /// payload extracted from the CLI wrapper and reserialized in serde_json
    /// canonical representation. This is not claimed to be the exact wire byte
    /// sequence. Wire size/digest are retained separately below.
    #[serde(default = "canonical_output_digest_semantics")]
    pub output_digest_semantics: String,
    #[serde(default)]
    pub wire_output_bytes: Option<usize>,
    #[serde(default)]
    pub wire_output_sha256: Option<String>,
}

impl EosCommandCapture {
    pub fn capture_outcome(&self) -> CaptureOutcome {
        match self.outcome.as_str() {
            "complete" => CaptureOutcome::Complete,
            "timed_out" => CaptureOutcome::TimedOut,
            "unsupported" => CaptureOutcome::Unsupported,
            "not_attempted" => CaptureOutcome::Unavailable,
            _ => CaptureOutcome::Failed,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EosFamilyResult {
    pub feature: String,
    pub fact_kind: String,
    pub command_key: String,
    /// Capture generation that produced this independently retained family.
    /// It can differ from the observation's latest batch capture when a newer
    /// family failed and prior independently usable evidence was preserved.
    pub capture_id: String,
    /// Original fixed-batch identity in which this family was acquired. In the
    /// current fixed CLI contract this is the same generation as `capture_id`;
    /// retaining it separately prevents a merged observation header from
    /// becoming the provenance authority for historical families.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_capture_id: Option<String>,
    /// Collector identity that originated this family. Historical records that
    /// predate per-family provenance leave this unknown rather than inheriting
    /// the newest batch collector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collector_id: Option<String>,
    /// Inventory authority revision applicable when this family was acquired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory_revision_ns: Option<u64>,
    /// Collector execution generation applicable when this family was acquired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_generation: Option<u64>,
    /// Start of the command acquisition that originated this family. This is
    /// intentionally independent from the newest batch start in mixed-generation
    /// retained evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acquisition_started_at: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "ns_json::serialize_opt",
        deserialize_with = "ns_json::deserialize_opt"
    )]
    pub acquisition_started_at_ns: Option<u64>,
    /// Originating normalizer/parser/mapping provenance for this independent
    /// family. It is retained per family because mixed-generation evidence must
    /// not inherit parser identity from a newer batch after software revision
    /// advancement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalizer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalizer_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping_revision: Option<String>,
    pub observed_at: String,
    #[serde(
        serialize_with = "ns_json::serialize",
        deserialize_with = "ns_json::deserialize"
    )]
    pub observed_at_ns: u64,
    pub output_bytes: Option<usize>,
    pub output_sha256: Option<String>,
    pub raw_output: Option<String>,
    pub raw_output_omitted_reason: Option<String>,
    pub support_state: String,
    pub acquisition_outcome: String,
    pub normalization_outcome: String,
    pub positive_empty_population: bool,
    pub facts_emitted: usize,
    pub facts_retained: usize,
    pub facts_omitted_by_retention: usize,
    /// Why this family occupies the retained-evidence slot. Latest-attempt
    /// records retain the batch-local value `latest_batch_result`; merged
    /// usable observations use an explicit current/prior/partial reason.
    #[serde(default = "latest_batch_retention_basis")]
    pub retention_basis: String,
    /// Digest semantics for retained command output. The digest is over the
    /// extracted, reserialized canonical JSON evidence input, not over exact
    /// gNMI wire bytes. Wire byte identity remains on the command capture.
    #[serde(default = "canonical_output_digest_semantics")]
    pub output_digest_semantics: String,
    pub report: Value,
    pub coverage: Option<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EosL2Observation {
    pub device_id: String,
    pub device_address: String,
    pub collector_id: String,
    pub profile: String,
    pub acquisition_contract: String,
    pub transport: String,
    pub platform: String,
    pub release_raw: String,
    pub network_namespace: String,
    pub capture_id: String,
    pub started_at: String,
    #[serde(
        serialize_with = "ns_json::serialize",
        deserialize_with = "ns_json::deserialize"
    )]
    pub started_at_ns: u64,
    pub completed_at: String,
    #[serde(
        serialize_with = "ns_json::serialize",
        deserialize_with = "ns_json::deserialize"
    )]
    pub completed_at_ns: u64,
    pub atomic_snapshot: bool,
    #[serde(
        serialize_with = "ns_json::serialize",
        deserialize_with = "ns_json::deserialize"
    )]
    pub inventory_revision_ns: u64,
    pub execution_generation: Option<u64>,
    pub shadow_only: bool,
    pub qualification: String,
    pub commands: Vec<EosCommandCapture>,
    pub families: Vec<EosFamilyResult>,
    pub facts: Vec<Value>,
    pub facts_emitted: usize,
    pub facts_retained: usize,
    pub fact_retention_truncated: bool,
    pub interpretation_outcome: String,
    pub normalization_report: Value,
}

fn now_ns() -> u64 {
    crate::model_driven_acquisition::unix_ns_now()
}

fn rfc3339_now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn sha256_text(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

fn canonical_output_digest_semantics() -> String {
    "sha256_extracted_reserialized_canonical_json".into()
}

fn latest_batch_retention_basis() -> String {
    "latest_batch_result".into()
}

fn fixed_cli_contracts() -> [(&'static str, &'static str, &'static str, &'static str); 4] {
    [
        (
            EOS_LLDP_FEATURE,
            "cli_show_lldp_neighbors_detail",
            LLDP_PARSER_REVISION,
            LLDP_MAPPING_REVISION,
        ),
        (
            EOS_ARPND_FEATURE,
            "cli_show_arp_vrf_all",
            NEIGHBOR_PARSER_REVISION,
            NEIGHBOR_MAPPING_REVISION,
        ),
        (
            EOS_MAC_FEATURE,
            "cli_show_mac_address_table_unicast",
            NEIGHBOR_PARSER_REVISION,
            NEIGHBOR_MAPPING_REVISION,
        ),
        (
            EOS_VLAN_FEATURE,
            "cli_show_vlan_brief",
            VLAN_PARSER_REVISION,
            VLAN_MAPPING_REVISION,
        ),
    ]
}

fn fixed_family_normalizer_provenance(
    feature: &str,
) -> Option<(&'static str, &'static str, &'static str)> {
    match feature {
        EOS_LLDP_FEATURE => Some((
            "lldp_arista_eos_json_normalizer",
            LLDP_PARSER_REVISION,
            LLDP_MAPPING_REVISION,
        )),
        EOS_ARPND_FEATURE => Some((
            "arpnd_eos_show_arp_vrf_all_json_normalizer",
            NEIGHBOR_PARSER_REVISION,
            NEIGHBOR_MAPPING_REVISION,
        )),
        EOS_MAC_FEATURE => Some((
            "mac_eos_show_mac_address_table_unicast_json_normalizer",
            NEIGHBOR_PARSER_REVISION,
            NEIGHBOR_MAPPING_REVISION,
        )),
        EOS_VLAN_FEATURE => Some((
            "vlan_eos_show_vlan_brief_json_normalizer",
            VLAN_PARSER_REVISION,
            VLAN_MAPPING_REVISION,
        )),
        _ => None,
    }
}

fn fixed_commands() -> [(&'static str, &'static str); 5] {
    [
        ("version", EOS_VERSION_COMMAND),
        ("lldp", EOS_LLDP_COMMAND),
        ("arpnd", EOS_ARPND_COMMAND),
        ("mac", EOS_MAC_COMMAND),
        ("vlan", EOS_VLAN_COMMAND),
    ]
}

#[allow(deprecated)]
fn cli_path(command: &str) -> Path {
    Path {
        origin: "cli".into(),
        elem: vec![PathElem {
            name: command.into(),
            key: Default::default(),
        }],
        target: String::new(),
        element: Vec::new(),
    }
}

fn path_text(command: &str) -> String {
    format!("cli:/{command}")
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|left, right| left.0.cmp(right.0));
            Value::Object(
                entries
                    .into_iter()
                    .map(|(key, value)| (key.clone(), canonicalize_json(value)))
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

fn strict_json_value(bytes: &[u8]) -> Result<Value> {
    if bytes.len() > MAX_OUTPUT_BYTES {
        bail!("gNMI CLI JSON value exceeds bounded capture size")
    }
    crate::xrd_openconfig_interfaces::reject_duplicate_json_keys(bytes)
        .map_err(|error| anyhow::anyhow!("gNMI CLI JSON object identity is ambiguous: {error}"))?;
    Ok(serde_json::from_slice(bytes).context("gNMI CLI JSON value is malformed")?)
}

fn strict_json_str(text: &str) -> Result<Value> {
    strict_json_value(text.as_bytes())
}

fn canonical_json_string(value: &Value) -> Result<String> {
    let encoded = serde_json::to_string(&canonicalize_json(value))
        .context("canonical JSON reserialization failed")?;
    if encoded.len() > MAX_OUTPUT_BYTES {
        bail!("fixed EOS CLI payload exceeds bounded capture size")
    }
    Ok(encoded)
}

fn extract_cli_payload(value: &Value, command: &str) -> Result<Value> {
    if let Some(obj) = value.as_object() {
        if obj.len() == 1 {
            let (key, inner) = obj.iter().next().expect("len checked");
            if key == command {
                return Ok(inner.clone());
            }
            // The documented EOS wire shape is a one-command wrapper. An
            // unwrapped fixture shape may also be a one-key object (for
            // example `{ "vrfs": ... }`), so only another show-command key is
            // treated as a contradictory wrapper; native payload keys remain
            // subject to the existing typed normalizer schema validation.
            if key.starts_with("show ") {
                bail!("fixed EOS CLI response carries the wrong command wrapper")
            }
        } else if obj.contains_key(command) {
            bail!("fixed EOS CLI response wrapper carries unexpected sibling content")
        }
    }
    Ok(value.clone())
}

struct CliPayload {
    canonical_json: String,
    wire_bytes: usize,
    wire_sha256: String,
}

fn typed_json_value(update: &crate::proto::gnmi::Update) -> Result<(Value, usize, String)> {
    if update.duplicates != 0 {
        bail!("fixed EOS CLI response carries coalesced duplicate update state")
    }
    #[allow(deprecated)]
    if update.value.is_some() {
        bail!("fixed EOS CLI response carries contradictory deprecated value content")
    }
    let value = update
        .val
        .as_ref()
        .and_then(|v| v.value.as_ref())
        .context("gNMI CLI update has no typed value")?;
    let bytes = match value {
        typed_value::Value::JsonVal(bytes) | typed_value::Value::JsonIetfVal(bytes) => bytes,
        _ => bail!("gNMI CLI update value is not JSON or JSON_IETF"),
    };
    if bytes.len() > MAX_OUTPUT_BYTES {
        bail!("gNMI CLI JSON value exceeds bounded capture size")
    }
    let wire_sha256 = hex::encode(Sha256::digest(bytes));
    Ok((strict_json_value(bytes)?, bytes.len(), wire_sha256))
}

struct ResponsePathShape {
    origin: Option<String>,
    target: Option<String>,
    elems: Vec<PathElem>,
}

fn response_path_shape(path: Option<&Path>, context: &str) -> Result<ResponsePathShape> {
    let Some(path) = path else {
        return Ok(ResponsePathShape {
            origin: None,
            target: None,
            elems: Vec::new(),
        });
    };
    if !path.element.is_empty() {
        bail!("{context} uses deprecated gNMI path element encoding")
    }
    if path.elem.len() > 1 {
        bail!("{context} carries unexpected additional CLI path elements")
    }
    for elem in &path.elem {
        if elem.name.is_empty() || elem.name.starts_with('/') || !elem.key.is_empty() {
            bail!("{context} carries an unsupported CLI path element or key")
        }
    }
    Ok(ResponsePathShape {
        origin: (!path.origin.is_empty()).then(|| path.origin.clone()),
        target: (!path.target.is_empty()).then(|| path.target.clone()),
        elems: path.elem.clone(),
    })
}

/// Validate the complete effective response identity for one fixed CLI-origin
/// GET. Accepted wire shapes are deliberately narrow and match the documented
/// Arista structured-management contract plus the established fixture inputs:
/// exactly one non-atomic notification, exactly one typed JSON update, no
/// delete/deprecated/duplicate content, and composition of prefix+update to
/// exactly the single requested command element. The command may be carried
/// wholly in the update path (the common direct EOS shape) or wholly in the
/// notification prefix (the supported prefix-relative encoding). Origin may be
/// inherited from either side or omitted entirely; omission is safe only
/// because this response is bound to a fixed single-path `cli` GET request. An
/// explicit foreign origin is never equivalent. Nonempty path targets must be
/// the exact connected endpoint; a foreign target fails closed.
fn validate_cli_response_identity(
    response: &crate::proto::gnmi::GetResponse,
    command: &str,
    connected_target: &str,
) -> Result<()> {
    if response.notification.len() != 1 {
        bail!(
            "fixed EOS CLI-origin GET returned {} notifications for one fixed command",
            response.notification.len()
        )
    }
    let notification = &response.notification[0];
    if notification.timestamp < 0 {
        bail!("fixed EOS CLI response carries a contradictory negative notification timestamp")
    }
    if notification.atomic {
        bail!("fixed EOS CLI response falsely carries atomic-notification semantics")
    }
    if !notification.delete.is_empty() {
        bail!("fixed EOS CLI read-only GET response carries unexpected delete content")
    }
    if notification.update.len() != 1 {
        bail!(
            "fixed EOS CLI-origin GET returned {} updates for one fixed command",
            notification.update.len()
        )
    }
    let update = &notification.update[0];
    let prefix = response_path_shape(notification.prefix.as_ref(), "notification prefix")?;
    let update_path = response_path_shape(update.path.as_ref(), "update path")?;
    let mut origins = Vec::new();
    for origin in [prefix.origin.as_deref(), update_path.origin.as_deref()]
        .into_iter()
        .flatten()
    {
        if origins.iter().any(|seen| *seen != origin) {
            bail!("fixed EOS CLI response carries conflicting prefix/update origins")
        }
        origins.push(origin);
    }
    if let Some(origin) = origins.first()
        && *origin != "cli"
    {
        bail!("fixed EOS CLI response carries foreign origin '{origin}'")
    }
    for target in [prefix.target.as_deref(), update_path.target.as_deref()]
        .into_iter()
        .flatten()
    {
        if target != connected_target {
            bail!("fixed EOS CLI response carries a foreign or unbound path target")
        }
    }
    let mut combined = prefix.elems;
    combined.extend(update_path.elems);
    if combined.len() != 1 || combined[0].name != command || !combined[0].key.is_empty() {
        bail!("fixed EOS CLI response path does not identify exactly the requested command")
    }
    Ok(())
}

async fn get_cli_command(
    client: &mut GNmiClient<tonic::transport::Channel>,
    command: &str,
    username: Option<&str>,
    password: Option<&str>,
    deadline: Instant,
    connected_target: &str,
    cancellation: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<CliPayload> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .context("EOS L2 acquisition batch deadline exhausted")?;
    let timeout = remaining.min(PER_GET_TIMEOUT);
    let request = auth_request_with_metadata(
        Request::new(GetRequest {
            path: vec![cli_path(command)],
            r#type: crate::proto::gnmi::get_request::DataType::Operational as i32,
            encoding: Encoding::JsonIetf as i32,
            ..Default::default()
        }),
        username,
        password,
    )?;
    let rpc = tokio::time::timeout(timeout, client.get(request));
    let response = if let Some(mut cancel) = cancellation {
        tokio::select! {
            _ = crate::model_driven_acquisition::cancellation_observed(&mut cancel) => {
                bail!("fixed EOS CLI-origin GET cancelled in flight for {command}")
            }
            result = rpc => result
                .with_context(|| format!("fixed EOS CLI-origin GET timed out for {command}"))?
                .with_context(|| format!("fixed EOS CLI-origin GET failed for {command}"))?
                .into_inner(),
        }
    } else {
        rpc.await
            .with_context(|| format!("fixed EOS CLI-origin GET timed out for {command}"))?
            .with_context(|| format!("fixed EOS CLI-origin GET failed for {command}"))?
            .into_inner()
    };
    validate_cli_response_identity(&response, command, connected_target)?;
    let update = &response.notification[0].update[0];
    let (wire_value, wire_bytes, wire_sha256) = typed_json_value(update)?;
    let payload = extract_cli_payload(&wire_value, command)?;
    let canonical_json = canonical_json_string(&payload)?;
    Ok(CliPayload {
        canonical_json,
        wire_bytes,
        wire_sha256,
    })
}

fn auth_request_with_metadata<T>(
    req: tonic::Request<T>,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<tonic::Request<T>> {
    crate::model_driven_acquisition::auth_request(req, username, password)
}

fn validate_version_document(value: &Value) -> Result<String> {
    let object = value
        .as_object()
        .context("device identity/version evidence is not a structured object")?;
    let release = object
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .context("device identity/version evidence lacks release identity")?;
    let model = object
        .get("modelName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .context("device identity/version evidence lacks platform model identity")?;
    // This increment is experimental virtual EOS/cEOS shadow acquisition.
    // Physical model numbers (for example DCS-*) are not qualification evidence
    // for this contract, while foreign platforms are rejected even when they
    // carry a nonempty version string.
    let arista_manufacturer = object
        .get("mfgName")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|manufacturer| manufacturer.to_ascii_lowercase().contains("arista"));
    if let Some(manufacturer) = object.get("mfgName").and_then(Value::as_str).map(str::trim)
        && !manufacturer.is_empty()
        && !manufacturer.to_ascii_lowercase().contains("arista")
    {
        bail!("device identity/version evidence reports a foreign platform manufacturer")
    }
    // A cEOS/vEOS model string is itself platform corroboration. Physical
    // Arista model numbers generally do not contain the string EOS, so require
    // independent Arista manufacturer corroboration for those models. Accepting
    // that identity is only admission to experimental shadow acquisition; it is
    // not physical-platform or exact-release qualification.
    if !model.to_ascii_lowercase().contains("eos") && !arista_manufacturer {
        bail!("device identity/version evidence lacks EOS/cEOS or Arista platform corroboration")
    }
    if let Some(internal) = object
        .get("internalVersion")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let release_core = release.split_whitespace().next().unwrap_or(release);
        let internal_core = internal.split_whitespace().next().unwrap_or(internal);
        if !(release_core.starts_with(internal_core) || internal_core.starts_with(release_core)) {
            bail!("device identity/version evidence carries contradictory release fields")
        }
    }
    Ok(release.to_string())
}

fn validate_version_output(output: &str) -> Result<String> {
    let value = strict_json_str(output).context("device identity/version evidence is malformed")?;
    validate_version_document(&value)
}

fn validate_inventory_platform_identity(target: &TargetConfig) -> Result<()> {
    if crate::platform_registry::resolve_target_platform(target).platform_id != "arista.eos" {
        bail!("device identity/version evidence contradicted by non-EOS inventory vendor platform")
    }
    if let Some(inventory_platform) = target.inventory_platform.as_deref().map(str::trim)
        && !inventory_platform.is_empty()
        && crate::platform_registry::normalize_platform_id(inventory_platform) != "arista.eos"
    {
        bail!("device identity/version evidence contradicted by inventory platform declaration")
    }
    Ok(())
}

fn validate_feature_profile_contract() -> Result<()> {
    let profile = crate::nos_features::builtin_profiles()
        .into_iter()
        .find(|profile| profile.profile_id == EOS_L2_PROFILE)
        .context("EOS L2 fixture-only feature profile is unavailable")?;
    let errors = crate::nos_features::ProfileRegistry::validate_profile(&profile);
    if !errors.is_empty() {
        bail!(
            "EOS L2 feature profile is internally invalid: {}",
            errors.join("; ")
        )
    }
    if profile.platform_family != "arista.eos"
        || profile.verification != "fixture_only"
        || !profile.verified_namespaces.iter().any(|ns| ns == "default")
    {
        bail!("EOS L2 feature profile qualification boundary mismatch")
    }
    let expected = [
        (
            EOS_LLDP_FEATURE,
            "lldp_arista_eos_json_normalizer",
            LLDP_PARSER_REVISION,
            LLDP_MAPPING_REVISION,
            "cli_show_lldp_neighbors_detail",
        ),
        (
            EOS_ARPND_FEATURE,
            "arpnd_eos_show_arp_vrf_all_json_normalizer",
            NEIGHBOR_PARSER_REVISION,
            NEIGHBOR_MAPPING_REVISION,
            "cli_show_arp_vrf_all",
        ),
        (
            EOS_MAC_FEATURE,
            "mac_eos_show_mac_address_table_unicast_json_normalizer",
            NEIGHBOR_PARSER_REVISION,
            NEIGHBOR_MAPPING_REVISION,
            "cli_show_mac_address_table_unicast",
        ),
        (
            EOS_VLAN_FEATURE,
            "vlan_eos_show_vlan_brief_json_normalizer",
            VLAN_PARSER_REVISION,
            VLAN_MAPPING_REVISION,
            "cli_show_vlan_brief",
        ),
    ];
    for (feature, normalizer_id, parser, mapping, contract) in expected {
        let flag = profile
            .features
            .get(feature)
            .with_context(|| format!("EOS L2 feature profile lacks {feature}"))?;
        if !flag.enabled
            || flag.promotion != crate::nos_features::PromotionState::Shadow
            || flag.support != crate::nos_features::SupportState::Supported
        {
            bail!("EOS L2 feature {feature} is not enabled as fixture-only shadow evidence")
        }
        let normalizer = flag
            .normalizer
            .as_ref()
            .with_context(|| format!("EOS L2 feature {feature} has no normalizer binding"))?;
        if normalizer.id != normalizer_id
            || normalizer.revision != parser
            || normalizer.mapping_revision.as_deref() != Some(mapping)
        {
            bail!(
                "EOS L2 feature {feature} parser or mapping revision is not the registered implementation"
            )
        }
        let declares_contract = flag.acquisition.iter().any(|item| {
            item.kind == crate::nos_features::AcquisitionKind::Gnmi
                && item
                    .contracts
                    .iter()
                    .any(|value| value == EOS_L2_ACQUISITION_CONTRACT)
                && item.contracts.iter().any(|value| value == contract)
        });
        if !declares_contract {
            bail!(
                "EOS L2 feature {feature} does not declare the fixed CLI-origin acquisition contract"
            )
        }
    }
    Ok(())
}

pub fn eos_cli_selected_path(command: &str) -> crate::config::SelectedSubscriptionPath {
    crate::config::SelectedSubscriptionPath {
        path: format!("/{command}"),
        origin: "cli".into(),
        provenance: "operator explicit fixed EOS L2 batch authorization".into(),
        mode: "manual_once".into(),
        sample_interval_ns: 0,
        rationale: "exact fixed read-only CLI-origin GET batch member".into(),
        optional: false,
    }
}

/// Exact fixed CLI-batch authorization witnesses. Unlike XRd's hierarchical
/// model-driven path, EOS command identity is one opaque CLI path element:
/// `show` is not a schema ancestor of `show version`. Consequently explicit
/// mode must contain each exact `/show ...` element with origin `cli`; a
/// broader or unrelated CLI/model path never authorizes this batch.
pub fn fixed_cli_batch_authorization_witnesses(
    selected: &[crate::config::SelectedSubscriptionPath],
) -> Result<Vec<String>, String> {
    let mut witnesses = Vec::new();
    for (_, command) in fixed_commands() {
        let expected = cli_path(command);
        let expected_key = crate::gnmi_path::canonical_key(&expected);
        let raw = format!("/{command}");
        let parsed = crate::gnmi_path::parse_path("cli", &raw)
            .map_err(|error| format!("fixed EOS CLI authority path is invalid: {error}"))?;
        if crate::gnmi_path::canonical_key(&parsed) != expected_key {
            return Err("fixed EOS CLI authority path encoding is inconsistent".into());
        }
        if selected.iter().any(|path| {
            crate::gnmi_path::parse_path(&path.origin, &path.path)
                .map(|candidate| crate::gnmi_path::canonical_key(&candidate) == expected_key)
                .unwrap_or(false)
        }) {
            witnesses.push(expected_key);
        }
    }
    witnesses.sort();
    witnesses.dedup();
    Ok(witnesses)
}

/// Existing inventory acquisition authority for this fixed manual batch.
///
/// * disabled denies network access;
/// * automatic is the documented local manual capability bounded by the
///   immutable fixture-only EOS L2 feature profile;
/// * explicit requires exact effective `cli` selected-path witnesses for all
///   five commands (not merely a non-disabled mode or an arbitrary CLI GET);
/// * malformed/revoked schema-bound approval state fails closed when present.
///
/// Overrides are resolved by the caller. `None` uses only inventory-resident
/// selected paths and is appropriate for tests/direct callers that have no
/// override authority; production explicit mode passes the resolved effective
/// plan and fails closed before reaching this function if that authority is
/// unavailable.
pub fn fixed_manual_cli_batch_authorization(
    target: &TargetConfig,
    effective_selected_paths: Option<&[crate::config::SelectedSubscriptionPath]>,
) -> Result<(), String> {
    validate_feature_profile_contract()
        .map_err(|error| format!("EOS L2 feature authority unavailable: {error:#}"))?;
    validate_inventory_platform_identity(target)
        .map_err(|error| format!("EOS inventory platform authority is contradictory: {error:#}"))?;
    match target.acquisition {
        crate::config::AcquisitionMode::Disabled => {
            return Err(
                "target acquisition mode is disabled; no EOS CLI-origin GET is authorized".into(),
            );
        }
        crate::config::AcquisitionMode::Automatic => {}
        crate::config::AcquisitionMode::Explicit => {
            let paths = effective_selected_paths.unwrap_or(&target.selected_paths);
            for selected in paths {
                crate::gnmi_path::parse_path(&selected.origin, &selected.path).map_err(
                    |error| {
                        format!(
                            "explicit EOS acquisition path '{}' is malformed: {error}",
                            selected.path
                        )
                    },
                )?;
            }
            let witnesses = fixed_cli_batch_authorization_witnesses(paths)?;
            if witnesses.len() != fixed_commands().len() {
                return Err(
                    "explicit acquisition plan does not authorize every fixed EOS CLI-origin GET in the five-command batch"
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

fn sanitized_capture_failure(text: &str) -> (&'static str, String) {
    if text.contains("cancelled") {
        (
            "failed",
            "fixed EOS CLI-origin acquisition cancelled".into(),
        )
    } else if text.contains("deadline exhausted") {
        (
            "not_attempted",
            "fixed EOS acquisition batch deadline was exhausted".into(),
        )
    } else if text.contains("timed out") {
        ("timed_out", "fixed EOS CLI-origin GET timed out".into())
    } else if text.contains("UNIMPLEMENTED") || text.contains("not supported") {
        (
            "unsupported",
            "fixed EOS CLI-origin GET is unsupported by the target".into(),
        )
    } else if text.contains("JSON")
        || text.contains("response")
        || text.contains("path")
        || text.contains("duplicate")
        || text.contains("wrapper")
        || text.contains("typed value")
    {
        (
            "failed",
            "fixed EOS CLI-origin response was malformed or outside the approved response identity"
                .into(),
        )
    } else {
        (
            "failed",
            "fixed EOS CLI-origin transport request failed".into(),
        )
    }
}

async fn capture_commands(req: &EosL2CaptureRequest) -> Result<Vec<EosCommandCapture>> {
    // Applied inventory acquisition authority precedes any network access even
    // when this library seam is invoked outside the HTTP handler. Production
    // explicit mode supplies the resolved effective plan; `None` is inventory-
    // resident authority only, never an empty-override fallback.
    fixed_manual_cli_batch_authorization(&req.target, req.effective_selected_paths.as_deref())
        .map_err(|detail| {
            anyhow::anyhow!("fixed EOS CLI batch acquisition is not authorized: {detail}")
        })?;
    if let Some(cancel) = req.cancellation.as_ref()
        && *cancel.borrow()
    {
        bail!("EOS L2 acquisition cancelled before transport connection")
    }
    let batch_started = Instant::now();
    let deadline = batch_started + BATCH_DEADLINE;
    let connect_timeout = deadline
        .checked_duration_since(Instant::now())
        .context("EOS L2 acquisition batch deadline exhausted")?
        .min(PER_GET_TIMEOUT);
    let connect = crate::model_driven_acquisition::connect_channel(
        &req.conn_security,
        &req.target.address,
        connect_timeout,
    );
    let channel = if let Some(mut cancel) = req.cancellation.clone() {
        tokio::select! {
            _ = crate::model_driven_acquisition::cancellation_observed(&mut cancel) => {
                bail!("EOS L2 acquisition cancelled during transport connection")
            }
            result = connect => result?,
        }
    } else {
        connect.await?
    };
    // Bound the protobuf decoder before untrusted output is materialized.
    // JSON-IETF framing/metadata overhead is small compared with the fixed
    // 1 MiB command-output contract; oversized responses fail as transport
    // data instead of being fully decoded into memory.
    let mut client =
        GNmiClient::new(channel).max_decoding_message_size(MAX_OUTPUT_BYTES + 64 * 1024);
    let mut captures = Vec::new();
    let mut batch_output_bytes = 0usize;
    let mut batch_output_budget_exhausted = false;
    for (key, command) in fixed_commands() {
        if let Some(cancel) = req.cancellation.as_ref()
            && *cancel.borrow()
        {
            bail!("EOS L2 acquisition cancelled before remaining fixed commands")
        }
        let started_at_ns = now_ns();
        let started_at = rfc3339_now();
        let result = get_cli_command(
            &mut client,
            command,
            req.username.as_deref(),
            req.password.as_deref(),
            deadline,
            &req.target.address,
            req.cancellation.clone(),
        )
        .await;
        let completed_at_ns = now_ns();
        let completed_at = rfc3339_now();
        let (outcome, output, detail, output_bytes, output_sha256, wire_bytes, wire_sha256) =
            match result {
                Ok(payload) => {
                    let output = payload.canonical_json;
                    let bytes = output.len();
                    let sha256 = sha256_text(&output);
                    batch_output_bytes = batch_output_bytes.saturating_add(bytes);
                    if batch_output_bytes > MAX_BATCH_OUTPUT_BYTES {
                        batch_output_budget_exhausted = true;
                        (
                        "failed".to_string(),
                        None,
                        Some(
                            "fixed EOS acquisition exceeded the 4 MiB batch output ceiling; output discarded"
                                .to_string(),
                        ),
                        Some(bytes),
                        Some(sha256),
                        Some(payload.wire_bytes),
                        Some(payload.wire_sha256),
                    )
                    } else {
                        (
                            "complete".to_string(),
                            Some(output),
                            None,
                            Some(bytes),
                            Some(sha256),
                            Some(payload.wire_bytes),
                            Some(payload.wire_sha256),
                        )
                    }
                }
                Err(error) => {
                    let text = error.to_string();
                    let (outcome, detail) = sanitized_capture_failure(&text);
                    (
                        outcome.to_string(),
                        None,
                        Some(detail),
                        None,
                        None,
                        None,
                        None,
                    )
                }
            };
        captures.push(EosCommandCapture {
            command_key: key.into(),
            command: command.into(),
            gnmi_path: path_text(command),
            outcome,
            failure_detail: detail,
            started_at,
            completed_at,
            started_at_ns,
            completed_at_ns,
            output_bytes,
            output_sha256,
            output_digest_semantics: canonical_output_digest_semantics(),
            wire_output_bytes: wire_bytes,
            wire_output_sha256: wire_sha256,
            output,
        });
        if key == "version" {
            let version_capture = captures.last().expect("version just pushed");
            if version_capture.outcome != "complete" {
                break;
            }
            let output = version_capture
                .output
                .as_deref()
                .context("mandatory EOS version output is unavailable")?;
            // Admit device-reported platform/release identity before any of
            // the four feature commands are executed. Malformed,
            // contradictory or foreign-platform identity prevents subsequent
            // network access rather than merely failing normalization later.
            validate_version_output(output)?;
        }
        if batch_output_budget_exhausted {
            break;
        }
    }
    for (key, command) in fixed_commands() {
        if captures.iter().any(|c| c.command_key == key) {
            continue;
        }
        let now = now_ns();
        let rfc = rfc3339_now();
        captures.push(EosCommandCapture {
            command_key: key.into(),
            command: command.into(),
            gnmi_path: path_text(command),
            outcome: "not_attempted".into(),
            failure_detail: Some(
                "fixed EOS acquisition sequence did not reach this command".into(),
            ),
            started_at: rfc.clone(),
            completed_at: rfc,
            started_at_ns: now,
            completed_at_ns: now,
            output: None,
            output_bytes: None,
            output_sha256: None,
            output_digest_semantics: canonical_output_digest_semantics(),
            wire_output_bytes: None,
            wire_output_sha256: None,
        });
    }
    Ok(captures)
}

fn context<'a>(
    device_id: &'a str,
    collector_id: &'a str,
    capture_id: &'a str,
    observed_at: &'a str,
    session_epoch: u64,
    sequence: u64,
    release_raw: &'a str,
) -> ObservationContext<'a> {
    let mut context = ObservationContext::minimal(device_id, collector_id, capture_id, observed_at);
    context.session_epoch = session_epoch;
    context.sequence = sequence;
    context.network_namespace = Some("default");
    context.platform = Some("arista.eos");
    context.release_raw = Some(release_raw);
    context
}

fn command_for<'a>(commands: &'a [EosCommandCapture], key: &str) -> &'a EosCommandCapture {
    commands
        .iter()
        .find(|command| command.command_key == key)
        .expect("fixed command set")
}

fn cap_facts(
    facts: &[crate::typed_facts::TypedFact],
) -> (Vec<crate::typed_facts::TypedFact>, usize) {
    if facts.len() <= MAX_FACTS_PER_FAMILY {
        return (facts.to_vec(), 0);
    }
    (
        facts[..MAX_FACTS_PER_FAMILY].to_vec(),
        facts.len() - MAX_FACTS_PER_FAMILY,
    )
}

fn entity_count(facts: &[crate::typed_facts::TypedFact]) -> usize {
    facts
        .iter()
        .filter(|fact| fact.subject.entity.is_some() && fact.payload.fields.is_some())
        .count()
}

fn entity_facts_only(
    facts: &[crate::typed_facts::TypedFact],
) -> Vec<crate::typed_facts::TypedFact> {
    // Normalizers may additionally emit one entity-less lifecycle/status fact
    // for capture failure or positive-empty interpretation. The EOS family
    // lifecycle and coverage report already carry that state. Retained shadow
    // facts in this acquisition contract are entity evidence only; a failed
    // family must not contribute a same-kind status document that can be
    // mistaken for a retained neighbor/forwarding population.
    facts
        .iter()
        .filter(|fact| fact.subject.entity.is_some() && fact.payload.fields.is_some())
        .cloned()
        .collect()
}

fn outcome_from_parts(
    capture_outcome: CaptureOutcome,
    positive_empty: bool,
    entities: usize,
    malformed: usize,
    omitted: usize,
    rejected: usize,
    refused: bool,
) -> &'static str {
    if capture_outcome != CaptureOutcome::Complete {
        return match capture_outcome {
            CaptureOutcome::Unsupported => "unsupported_release_or_format",
            CaptureOutcome::Unavailable => "capture_unavailable",
            CaptureOutcome::TimedOut => "capture_timed_out",
            _ => "capture_failed",
        };
    }
    if positive_empty
        && entities == 0
        && malformed == 0
        && omitted == 0
        && rejected == 0
        && !refused
    {
        return "genuine_complete_empty";
    }
    if entities > 0 {
        if malformed == 0 && omitted == 0 && rejected == 0 && !refused {
            "complete_usable"
        } else {
            "partial_usable"
        }
    } else if refused {
        "invalid_input"
    } else {
        "no_usable_records"
    }
}

fn serialize_facts(facts: &[crate::typed_facts::TypedFact]) -> Result<Vec<Value>> {
    facts
        .iter()
        .map(serde_json::to_value)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("typed EOS L2 fact serialization failed")
}

/// Single production normalization constructor used by live acquisition and
/// fixture/envelope tests. Inputs are fixed command captures only.
pub fn observation_from_command_captures(
    device_id: &str,
    device_address: &str,
    collector_id: &str,
    inventory_revision_ns: u64,
    execution_generation: Option<u64>,
    commands: Vec<EosCommandCapture>,
) -> Result<EosL2Observation> {
    if commands.len() != fixed_commands().len() {
        bail!("EOS L2 capture does not carry the exact fixed command set")
    }
    for (key, command) in fixed_commands() {
        let capture = command_for(&commands, key);
        if capture.command != command || capture.gnmi_path != path_text(command) {
            bail!("EOS L2 fixed command contract mismatch for {key}")
        }
    }
    let version = command_for(&commands, "version");
    if version.outcome != "complete" {
        bail!("mandatory EOS version/release identity capture failed")
    }
    let version_output = version
        .output
        .as_deref()
        .context("mandatory EOS version output is unavailable")?;
    let version_json = strict_json_str(version_output)
        .context("mandatory EOS version output is malformed or ambiguous JSON")?;
    let release_raw = validate_version_document(&version_json)?;
    let started = commands
        .iter()
        .map(|command| command.started_at_ns)
        .min()
        .unwrap_or_default();
    let completed = commands
        .iter()
        .map(|command| command.completed_at_ns)
        .max()
        .unwrap_or_default();
    if started == 0 || completed < started {
        bail!("EOS L2 command timing is contradictory")
    }
    let capture_id = format!("eos-l2-capture-{started}");

    let mut families = Vec::new();
    let mut all_facts = Vec::new();
    let mut emitted_total = 0usize;
    let mut retained_total = 0usize;
    let mut retention_truncated = false;

    // LLDP.
    let lldp_cmd = command_for(&commands, "lldp");
    let lldp_output = lldp_cmd.output.as_deref().unwrap_or("");
    let lldp_capture = CommandCapture::new(lldp_output, lldp_cmd.capture_outcome())
        .captured_at(&lldp_cmd.completed_at);
    let lldp_run = normalize_lldp_neighbors(&LldpObservation {
        source: LldpStructuredSource::AristaEosJson,
        capture: lldp_capture,
        context: context(
            device_id,
            collector_id,
            &capture_id,
            &lldp_cmd.completed_at,
            started,
            1,
            &release_raw,
        ),
    });
    let lldp_entities = entity_count(&lldp_run.facts);
    let lldp_positive_empty = lldp_entities == 0
        && lldp_run.report.neighbors_decoded == 0
        && lldp_run.report.empty_local_interfaces > 0
        && lldp_run.report.invalid_records == 0
        && lldp_run.report.context_error.is_none();
    let lldp_invalid_input = lldp_run
        .facts
        .iter()
        .any(|fact| fact.payload.state == Some(crate::typed_facts::PayloadState::InvalidInput));
    let lldp_outcome = outcome_from_parts(
        lldp_cmd.capture_outcome(),
        lldp_positive_empty,
        lldp_entities,
        lldp_run.report.invalid_records,
        lldp_run.report.output_facts_omitted + lldp_entities.saturating_sub(MAX_FACTS_PER_FAMILY),
        lldp_run.report.facts_rejected,
        lldp_run.report.context_error.is_some() || lldp_invalid_input,
    );
    let lldp_entity_facts = entity_facts_only(&lldp_run.facts);
    let (lldp_retained, lldp_omitted) = cap_facts(&lldp_entity_facts);
    retention_truncated |= lldp_omitted > 0;
    emitted_total += lldp_entity_facts.len();
    retained_total += lldp_retained.len();
    all_facts.extend(serialize_facts(&lldp_retained)?);
    families.push(EosFamilyResult {
        feature: EOS_LLDP_FEATURE.into(),
        fact_kind: "lldp.neighbor".into(),
        command_key: "lldp".into(),
        capture_id: capture_id.clone(),
        batch_capture_id: Some(capture_id.clone()),
        collector_id: Some(collector_id.to_string()),
        inventory_revision_ns: Some(inventory_revision_ns),
        execution_generation,
        acquisition_started_at: Some(lldp_cmd.started_at.clone()),
        acquisition_started_at_ns: Some(lldp_cmd.started_at_ns),
        normalizer_id: Some("lldp_arista_eos_json_normalizer".into()),
        normalizer_revision: Some(LLDP_PARSER_REVISION.into()),
        mapping_revision: Some(LLDP_MAPPING_REVISION.into()),
        observed_at: lldp_cmd.completed_at.clone(),
        observed_at_ns: lldp_cmd.completed_at_ns,
        output_bytes: lldp_cmd.output_bytes,
        output_sha256: lldp_cmd.output_sha256.clone(),
        raw_output: lldp_cmd
            .output
            .clone()
            .filter(|output| output.len() <= 1024 * 1024),
        raw_output_omitted_reason: if lldp_cmd.output.is_none() {
            Some("command output unavailable or capture failed".into())
        } else if lldp_cmd
            .output
            .as_ref()
            .is_some_and(|output| output.len() > 1024 * 1024)
        {
            Some("raw output exceeds 1 MiB shadow retention bound".into())
        } else {
            None
        },
        support_state: "supported".into(),
        acquisition_outcome: lldp_cmd.outcome.clone(),
        normalization_outcome: lldp_outcome.into(),
        positive_empty_population: lldp_positive_empty,
        facts_emitted: lldp_entity_facts.len(),
        facts_retained: lldp_retained.len(),
        facts_omitted_by_retention: lldp_omitted,
        retention_basis: latest_batch_retention_basis(),
        output_digest_semantics: canonical_output_digest_semantics(),
        report: serde_json::to_value(&lldp_run.report)?,
        coverage: Some(serde_json::json!({
            "covered_interfaces": lldp_run.report.covered_interfaces,
            "empty_local_interfaces": lldp_run.report.empty_local_interface_names,
            "neighbors_decoded": lldp_run.report.neighbors_decoded,
        })),
    });

    // ARP/ND.
    let arp_cmd = command_for(&commands, "arpnd");
    let arp_output = arp_cmd.output.as_deref().unwrap_or("");
    let arp_run = normalize_arpnd(&ArpndObservation {
        profile: ArpndSourceProfile::EosShowArpVrfAllJson,
        capture: CommandCapture::new(arp_output, arp_cmd.capture_outcome())
            .captured_at(&arp_cmd.completed_at),
        context: context(
            device_id,
            collector_id,
            &capture_id,
            &arp_cmd.completed_at,
            started,
            2,
            &release_raw,
        ),
        interface_identities: None,
    });
    let arp_entities = entity_count(&arp_run.facts);
    let arp_outcome = outcome_from_parts(
        arp_cmd.capture_outcome(),
        arp_run.coverage.positive_empty_population,
        arp_entities,
        arp_run.report.malformed_records,
        arp_run.report.input_records_omitted
            + arp_run.report.output_facts_omitted
            + arp_entities.saturating_sub(MAX_FACTS_PER_FAMILY),
        arp_run.report.facts_rejected,
        arp_run.report.refusal_reason.is_some(),
    );
    let arp_entity_facts = entity_facts_only(&arp_run.facts);
    let (arp_retained, arp_omitted) = cap_facts(&arp_entity_facts);
    retention_truncated |= arp_omitted > 0;
    emitted_total += arp_entity_facts.len();
    retained_total += arp_retained.len();
    all_facts.extend(serialize_facts(&arp_retained)?);
    families.push(EosFamilyResult {
        feature: EOS_ARPND_FEATURE.into(),
        fact_kind: "arpnd.neighbor".into(),
        command_key: "arpnd".into(),
        capture_id: capture_id.clone(),
        batch_capture_id: Some(capture_id.clone()),
        collector_id: Some(collector_id.to_string()),
        inventory_revision_ns: Some(inventory_revision_ns),
        execution_generation,
        acquisition_started_at: Some(arp_cmd.started_at.clone()),
        acquisition_started_at_ns: Some(arp_cmd.started_at_ns),
        normalizer_id: Some("arpnd_eos_show_arp_vrf_all_json_normalizer".into()),
        normalizer_revision: Some(NEIGHBOR_PARSER_REVISION.into()),
        mapping_revision: Some(NEIGHBOR_MAPPING_REVISION.into()),
        observed_at: arp_cmd.completed_at.clone(),
        observed_at_ns: arp_cmd.completed_at_ns,
        output_bytes: arp_cmd.output_bytes,
        output_sha256: arp_cmd.output_sha256.clone(),
        raw_output: arp_cmd
            .output
            .clone()
            .filter(|output| output.len() <= 1024 * 1024),
        raw_output_omitted_reason: if arp_cmd.output.is_none() {
            Some("command output unavailable or capture failed".into())
        } else if arp_cmd
            .output
            .as_ref()
            .is_some_and(|output| output.len() > 1024 * 1024)
        {
            Some("raw output exceeds 1 MiB shadow retention bound".into())
        } else {
            None
        },
        support_state: "supported".into(),
        acquisition_outcome: arp_cmd.outcome.clone(),
        normalization_outcome: arp_outcome.into(),
        positive_empty_population: arp_run.coverage.positive_empty_population,
        facts_emitted: arp_entity_facts.len(),
        facts_retained: arp_retained.len(),
        facts_omitted_by_retention: arp_omitted,
        retention_basis: latest_batch_retention_basis(),
        output_digest_semantics: canonical_output_digest_semantics(),
        report: serde_json::to_value(&arp_run.report)?,
        coverage: Some(serde_json::to_value(&arp_run.coverage)?),
    });

    // MAC/FDB.
    let mac_cmd = command_for(&commands, "mac");
    let mac_output = mac_cmd.output.as_deref().unwrap_or("");
    let mac_run = normalize_mac(&MacObservation {
        profile: MacSourceProfile::EosShowMacAddressTableUnicastJson,
        capture: CommandCapture::new(mac_output, mac_cmd.capture_outcome())
            .captured_at(&mac_cmd.completed_at),
        context: context(
            device_id,
            collector_id,
            &capture_id,
            &mac_cmd.completed_at,
            started,
            3,
            &release_raw,
        ),
        interface_identities: None,
    });
    let mac_entities = entity_count(&mac_run.facts);
    let mac_outcome = outcome_from_parts(
        mac_cmd.capture_outcome(),
        mac_run.coverage.positive_empty_population,
        mac_entities,
        mac_run.report.malformed_records,
        mac_run.report.input_records_omitted
            + mac_run.report.output_facts_omitted
            + mac_entities.saturating_sub(MAX_FACTS_PER_FAMILY),
        mac_run.report.facts_rejected,
        mac_run.report.refusal_reason.is_some(),
    );
    let mac_entity_facts = entity_facts_only(&mac_run.facts);
    let (mac_retained, mac_omitted) = cap_facts(&mac_entity_facts);
    retention_truncated |= mac_omitted > 0;
    emitted_total += mac_entity_facts.len();
    retained_total += mac_retained.len();
    all_facts.extend(serialize_facts(&mac_retained)?);
    families.push(EosFamilyResult {
        feature: EOS_MAC_FEATURE.into(),
        fact_kind: "mac.forwarding".into(),
        command_key: "mac".into(),
        capture_id: capture_id.clone(),
        batch_capture_id: Some(capture_id.clone()),
        collector_id: Some(collector_id.to_string()),
        inventory_revision_ns: Some(inventory_revision_ns),
        execution_generation,
        acquisition_started_at: Some(mac_cmd.started_at.clone()),
        acquisition_started_at_ns: Some(mac_cmd.started_at_ns),
        normalizer_id: Some("mac_eos_show_mac_address_table_unicast_json_normalizer".into()),
        normalizer_revision: Some(NEIGHBOR_PARSER_REVISION.into()),
        mapping_revision: Some(NEIGHBOR_MAPPING_REVISION.into()),
        observed_at: mac_cmd.completed_at.clone(),
        observed_at_ns: mac_cmd.completed_at_ns,
        output_bytes: mac_cmd.output_bytes,
        output_sha256: mac_cmd.output_sha256.clone(),
        raw_output: mac_cmd
            .output
            .clone()
            .filter(|output| output.len() <= 1024 * 1024),
        raw_output_omitted_reason: if mac_cmd.output.is_none() {
            Some("command output unavailable or capture failed".into())
        } else if mac_cmd
            .output
            .as_ref()
            .is_some_and(|output| output.len() > 1024 * 1024)
        {
            Some("raw output exceeds 1 MiB shadow retention bound".into())
        } else {
            None
        },
        support_state: "supported".into(),
        acquisition_outcome: mac_cmd.outcome.clone(),
        normalization_outcome: mac_outcome.into(),
        positive_empty_population: mac_run.coverage.positive_empty_population,
        facts_emitted: mac_entity_facts.len(),
        facts_retained: mac_retained.len(),
        facts_omitted_by_retention: mac_omitted,
        retention_basis: latest_batch_retention_basis(),
        output_digest_semantics: canonical_output_digest_semantics(),
        report: serde_json::to_value(&mac_run.report)?,
        coverage: Some(serde_json::to_value(&mac_run.coverage)?),
    });

    // VLAN.
    let vlan_cmd = command_for(&commands, "vlan");
    let vlan_output = vlan_cmd.output.as_deref().unwrap_or("");
    let vlan_run = normalize_vlan(&VlanObservation {
        profile: VlanSourceProfile::EosShowVlanBriefJson,
        capture: CommandCapture::new(vlan_output, vlan_cmd.capture_outcome())
            .captured_at(&vlan_cmd.completed_at),
        context: context(
            device_id,
            collector_id,
            &capture_id,
            &vlan_cmd.completed_at,
            started,
            4,
            &release_raw,
        ),
    });
    let vlan_entities = entity_count(&vlan_run.facts);
    let vlan_outcome = outcome_from_parts(
        vlan_cmd.capture_outcome(),
        vlan_run.coverage.positive_empty_population,
        vlan_entities,
        vlan_run.report.malformed_records,
        vlan_run.report.input_records_omitted
            + vlan_run.report.output_facts_omitted
            + vlan_entities.saturating_sub(MAX_FACTS_PER_FAMILY),
        vlan_run.report.facts_rejected,
        vlan_run.report.refusal_reason.is_some(),
    );
    let vlan_entity_facts = entity_facts_only(&vlan_run.facts);
    let (vlan_retained, vlan_omitted) = cap_facts(&vlan_entity_facts);
    retention_truncated |= vlan_omitted > 0;
    emitted_total += vlan_entity_facts.len();
    retained_total += vlan_retained.len();
    all_facts.extend(serialize_facts(&vlan_retained)?);
    families.push(EosFamilyResult {
        feature: EOS_VLAN_FEATURE.into(),
        fact_kind: "vlan.bridge_domain".into(),
        command_key: "vlan".into(),
        capture_id: capture_id.clone(),
        batch_capture_id: Some(capture_id.clone()),
        collector_id: Some(collector_id.to_string()),
        inventory_revision_ns: Some(inventory_revision_ns),
        execution_generation,
        acquisition_started_at: Some(vlan_cmd.started_at.clone()),
        acquisition_started_at_ns: Some(vlan_cmd.started_at_ns),
        normalizer_id: Some("vlan_eos_show_vlan_brief_json_normalizer".into()),
        normalizer_revision: Some(VLAN_PARSER_REVISION.into()),
        mapping_revision: Some(VLAN_MAPPING_REVISION.into()),
        observed_at: vlan_cmd.completed_at.clone(),
        observed_at_ns: vlan_cmd.completed_at_ns,
        output_bytes: vlan_cmd.output_bytes,
        output_sha256: vlan_cmd.output_sha256.clone(),
        raw_output: vlan_cmd
            .output
            .clone()
            .filter(|output| output.len() <= 1024 * 1024),
        raw_output_omitted_reason: if vlan_cmd.output.is_none() {
            Some("command output unavailable or capture failed".into())
        } else if vlan_cmd
            .output
            .as_ref()
            .is_some_and(|output| output.len() > 1024 * 1024)
        {
            Some("raw output exceeds 1 MiB shadow retention bound".into())
        } else {
            None
        },
        support_state: "supported".into(),
        acquisition_outcome: vlan_cmd.outcome.clone(),
        normalization_outcome: vlan_outcome.into(),
        positive_empty_population: vlan_run.coverage.positive_empty_population,
        facts_emitted: vlan_entity_facts.len(),
        facts_retained: vlan_retained.len(),
        facts_omitted_by_retention: vlan_omitted,
        retention_basis: latest_batch_retention_basis(),
        output_digest_semantics: canonical_output_digest_semantics(),
        report: serde_json::to_value(&vlan_run.report)?,
        coverage: Some(serde_json::to_value(&vlan_run.coverage)?),
    });

    for family in &mut families {
        let Some((normalizer_id, parser_revision, mapping_revision)) =
            fixed_family_normalizer_provenance(&family.feature)
        else {
            bail!("internal EOS L2 fixed family normalizer provenance is unavailable")
        };
        family.normalizer_id = Some(normalizer_id.into());
        family.normalizer_revision = Some(parser_revision.into());
        family.mapping_revision = Some(mapping_revision.into());
    }
    // Canonical command output is retained once in the command capture
    // lifecycle. Family entries carry digest/byte accounting and point back to
    // that capture rather than duplicating up to four additional copies of
    // large vendor payloads in the same observation envelope.
    for family in &mut families {
        if family.raw_output.is_some() {
            family.raw_output = None;
            family.raw_output_omitted_reason = Some(
                "canonical output retained once in the corresponding command capture; family carries digest and byte accounting"
                    .into(),
            );
        }
    }
    let usable = families.iter().any(|family| {
        matches!(
            family.normalization_outcome.as_str(),
            "complete_usable" | "partial_usable" | "genuine_complete_empty"
        )
    });
    let all_complete = families.iter().all(|family| {
        matches!(
            family.normalization_outcome.as_str(),
            "complete_usable" | "genuine_complete_empty"
        )
    });
    let interpretation_outcome = if !usable {
        "no_usable_records"
    } else if all_complete {
        "complete_usable"
    } else {
        "partial_usable"
    };
    let report = serde_json::json!({
        "profile": EOS_L2_PROFILE,
        "atomic_snapshot": false,
        "feature_families": families.iter().map(family_report_value).collect::<Result<Vec<_>>>()?,
        "facts_emitted": emitted_total,
        "facts_retained": retained_total,
        "fact_retention_truncated": retention_truncated,
        "release_identity_source": EOS_VERSION_COMMAND,
        "feature_normalizer_receipts": fixed_cli_contracts().iter().map(|(feature, contract, parser, mapping)| serde_json::json!({
            "feature": feature,
            "cli_contract": contract,
            "parser_revision": parser,
            "mapping_revision": mapping,
            "feature_profile": EOS_L2_PROFILE,
        })).collect::<Vec<_>>(),
        "qualification_limitations": [
            "controlled/offline structured evidence only; exact live EOS/cEOS release qualification is not established",
            "sequential fixed CLI-origin GETs are not an atomic device snapshot",
            "independent family retention may combine different capture generations; use family capture_id and observed_at_ns rather than the batch timestamp alone",
            "base interface-state acquisition is outside this bounded batch; compound interface evidence remains unresolved",
            "MAC/FDB observations are not installed-forwarding or reachability proof"
        ],
    });
    Ok(EosL2Observation {
        device_id: device_id.into(),
        device_address: device_address.into(),
        collector_id: collector_id.into(),
        profile: EOS_L2_PROFILE.into(),
        acquisition_contract: EOS_L2_ACQUISITION_CONTRACT.into(),
        transport: "gnmi_cli_origin_get".into(),
        platform: "arista.eos".into(),
        release_raw,
        network_namespace: "default".into(),
        capture_id,
        started_at: commands
            .iter()
            .min_by_key(|command| command.started_at_ns)
            .map(|command| command.started_at.clone())
            .unwrap_or_else(rfc3339_now),
        started_at_ns: started,
        completed_at: commands
            .iter()
            .max_by_key(|command| command.completed_at_ns)
            .map(|command| command.completed_at.clone())
            .unwrap_or_else(rfc3339_now),
        completed_at_ns: completed,
        atomic_snapshot: false,
        inventory_revision_ns,
        execution_generation,
        shadow_only: true,
        qualification: "experimental_shadow_controlled_structured".into(),
        commands,
        families,
        facts: all_facts,
        facts_emitted: emitted_total,
        facts_retained: retained_total,
        fact_retention_truncated: retention_truncated,
        interpretation_outcome: interpretation_outcome.into(),
        normalization_report: report,
    })
}

/// Acquire the fixed EOS batch and normalize it into retained-shadow shape.
pub async fn collect_normalize_eos_l2(req: &EosL2CaptureRequest) -> Result<EosL2Observation> {
    let device_id = crate::registry::device_identity_key(&req.target);
    let commands = capture_commands(req).await?;
    observation_from_command_captures(
        &device_id,
        &req.target.primary_ip(),
        &req.collector_id,
        req.inventory_revision_ns,
        req.execution_generation,
        commands,
    )
}

pub const EOS_L2_OBSERVATION_CLASS: &str = "eos_l2_shadow_observation";
pub const EOS_L2_ATTEMPT_CLASS: &str = "eos_l2_latest_attempt";
pub const EOS_L2_ACQUISITION_CLASS: &str = "eos_l2_acquisition_state";
const EOS_L2_KEY_DOMAIN: &str = "bonsai.eos-l2.v1";
const MAX_STORED_OBSERVATION_BYTES: usize = 5 * 1024 * 1024;
const MAX_STORED_ATTEMPT_BYTES: usize = 1024 * 1024;
const MAX_STORED_STATE_BYTES: usize = 1024 * 1024;

fn eos_key(kind: &str, device_id: &str, network_namespace: &str) -> String {
    let material =
        format!("{EOS_L2_KEY_DOMAIN}\0{kind}\0{EOS_L2_PROFILE}\0{device_id}\0{network_namespace}");
    format!(
        "eos-l2-{kind}-{}",
        hex::encode(Sha256::digest(material.as_bytes()))
    )
}

pub fn observation_id(device_id: &str, network_namespace: &str) -> String {
    eos_key("shadow-observation", device_id, network_namespace)
}

fn latest_attempt_id(device_id: &str, network_namespace: &str) -> String {
    eos_key("latest-attempt", device_id, network_namespace)
}

fn acquisition_state_id(device_id: &str, network_namespace: &str) -> String {
    eos_key("acquisition-state", device_id, network_namespace)
}

fn usable_family(family: &EosFamilyResult) -> bool {
    matches!(
        family.normalization_outcome.as_str(),
        "complete_usable" | "partial_usable" | "genuine_complete_empty"
    )
}

fn usable_observation(observation: &EosL2Observation) -> bool {
    matches!(
        observation.interpretation_outcome.as_str(),
        "complete_usable" | "partial_usable" | "genuine_complete_empty"
    )
}

fn fact_kind(fact: &Value) -> Option<&str> {
    fact.get("fact_kind").and_then(Value::as_str)
}

fn facts_for_kind(facts: &[Value], kind: &str) -> Vec<Value> {
    facts
        .iter()
        .filter(|fact| fact_kind(fact) == Some(kind))
        .cloned()
        .collect()
}

fn validate_retained_typed_facts(observation: &EosL2Observation) -> Result<()> {
    let expected_kinds = [
        "lldp.neighbor",
        "arpnd.neighbor",
        "mac.forwarding",
        "vlan.bridge_domain",
    ];
    for encoded in &observation.facts {
        let fact: crate::typed_facts::TypedFact = serde_json::from_value(encoded.clone())
            .context("retained EOS L2 fact is not a decodable typed-fact document")?;
        fact.validate()
            .map_err(|error| anyhow::anyhow!("retained EOS L2 typed fact is invalid: {error}"))?;
        if !expected_kinds.contains(&fact.fact_kind.as_str()) {
            bail!("retained EOS L2 fact kind is outside the fixed feature contract")
        }
        let Some(family) = observation
            .families
            .iter()
            .find(|family| family.fact_kind == fact.fact_kind)
        else {
            bail!("retained EOS L2 typed fact has no originating fixed family")
        };
        if fact.subject.device_id != observation.device_id
            || fact.subject.network_namespace.as_deref()
                != Some(observation.network_namespace.as_str())
            || fact.subject.scope.is_some()
            || fact.subject.plane.as_deref() != Some("operational")
        {
            bail!("retained EOS L2 typed fact canonical identity or scope mismatch")
        }
        // Capture identity embeds the batch start timestamp used as the typed
        // fact session epoch (`eos-l2-capture-{started}`). For mixed-generation
        // retention the family — not the latest batch header — is the correct
        // provenance authority, so validate the fact against its own retained
        // family generation rather than incorrectly requiring every retained
        // fact to belong to the newest command batch.
        let family_session_epoch = family
            .capture_id
            .strip_prefix("eos-l2-capture-")
            .and_then(|suffix| suffix.parse::<u64>().ok())
            .context(
                "retained EOS L2 family capture identity is outside the fixed generation format",
            )?;
        if fact.source.capture_id != family.capture_id
            || fact.source.session_epoch != family_session_epoch
            || fact.observed_at != family.observed_at
            || family
                .collector_id
                .as_deref()
                .is_some_and(|collector| fact.source.collector_id != collector)
            || (family.capture_id == observation.capture_id
                && fact.source.collector_id != observation.collector_id)
        {
            bail!("retained EOS L2 typed fact provenance does not match its family capture")
        }
        if fact.trust != crate::typed_facts::TrustClass::DeviceAsserted
            || fact.authority.is_some()
            || fact.lifecycle != crate::typed_facts::Lifecycle::Active
        {
            bail!(
                "retained EOS L2 typed fact claims authority or lifecycle outside shadow evidence"
            )
        }
        if let Some(sha) = family.output_sha256.as_ref() {
            if let Some(raw) = family.raw_output.as_ref()
                && sha256_text(raw) != *sha
            {
                bail!("retained EOS L2 family raw output does not match its digest")
            }
            if !fact
                .evidence
                .iter()
                .any(|evidence| evidence.kind == "raw_output" && evidence.sha256 == *sha)
            {
                bail!("retained EOS L2 typed fact evidence does not corroborate family output")
            }
        }
    }
    Ok(())
}

fn expected_eos_family_normalizer(
    fact_kind: &str,
) -> Option<(&'static str, &'static str, &'static str)> {
    match fact_kind {
        "lldp.neighbor" => Some((
            "lldp_arista_eos_json_normalizer",
            LLDP_PARSER_REVISION,
            LLDP_MAPPING_REVISION,
        )),
        "arpnd.neighbor" => Some((
            "arpnd_eos_show_arp_vrf_all_json_normalizer",
            NEIGHBOR_PARSER_REVISION,
            NEIGHBOR_MAPPING_REVISION,
        )),
        "mac.forwarding" => Some((
            "mac_eos_show_mac_address_table_unicast_json_normalizer",
            NEIGHBOR_PARSER_REVISION,
            NEIGHBOR_MAPPING_REVISION,
        )),
        "vlan.bridge_domain" => Some((
            "vlan_eos_show_vlan_brief_json_normalizer",
            VLAN_PARSER_REVISION,
            VLAN_MAPPING_REVISION,
        )),
        _ => None,
    }
}

fn validate_observation(observation: &EosL2Observation) -> Result<()> {
    if observation.device_id.trim().is_empty()
        || observation.device_address.trim().is_empty()
        || observation.collector_id.trim().is_empty()
        || observation.capture_id.trim().is_empty()
    {
        bail!("EOS L2 observation identity is incomplete")
    }
    if observation.profile != EOS_L2_PROFILE
        || observation.acquisition_contract != EOS_L2_ACQUISITION_CONTRACT
        || observation.transport != "gnmi_cli_origin_get"
        || observation.platform != "arista.eos"
        || !observation.shadow_only
        || observation.atomic_snapshot
    {
        bail!("EOS L2 observation acquisition/trust contract mismatch")
    }
    if observation.network_namespace != "default"
        || observation.release_raw.trim().is_empty()
        || observation.completed_at_ns < observation.started_at_ns
        || observation.capture_id != format!("eos-l2-capture-{}", observation.started_at_ns)
    {
        bail!("EOS L2 observation metadata or capture generation is internally inconsistent")
    }
    if observation.commands.len() != fixed_commands().len() || observation.families.len() != 4 {
        bail!("EOS L2 observation does not carry the exact fixed command/family set")
    }
    for (key, command) in fixed_commands() {
        let matching = observation
            .commands
            .iter()
            .filter(|capture| capture.command_key == key)
            .collect::<Vec<_>>();
        if matching.len() != 1 {
            bail!("EOS L2 fixed command lifecycle state is missing or duplicated for {key}")
        }
        let capture = matching[0];
        if capture.command != command
            || capture.gnmi_path != path_text(command)
            || capture.started_at_ns == 0
            || capture.completed_at_ns < capture.started_at_ns
        {
            bail!("EOS L2 fixed command identity or timing is inconsistent for {key}")
        }
        if capture.outcome == "complete" {
            let output = capture
                .output
                .as_deref()
                .context("complete EOS L2 command lacks retained command output")?;
            let actual_sha256 = sha256_text(output);
            if capture.output_bytes != Some(output.len())
                || capture.output_sha256.as_deref() != Some(actual_sha256.as_str())
                || capture.output_digest_semantics != canonical_output_digest_semantics()
            {
                bail!(
                    "EOS L2 command output accounting, digest or digest semantics are inconsistent for {key}"
                )
            }
            if key == "version" {
                let release = validate_version_output(output)
                    .context("retained EOS L2 mandatory version/platform evidence is invalid")?;
                if release != observation.release_raw {
                    bail!(
                        "retained EOS L2 release identity does not corroborate mandatory version evidence"
                    )
                }
            }
        } else if capture.output.is_some() {
            bail!("EOS L2 unsuccessful command carries contradictory successful output for {key}")
        }
    }
    if observation
        .commands
        .iter()
        .find(|capture| capture.command_key == "version")
        .is_none_or(|capture| capture.outcome != "complete")
    {
        bail!("retained EOS L2 observation lacks complete mandatory version/platform evidence")
    }
    let expected_families = [
        (EOS_LLDP_FEATURE, "lldp.neighbor", "lldp"),
        (EOS_ARPND_FEATURE, "arpnd.neighbor", "arpnd"),
        (EOS_MAC_FEATURE, "mac.forwarding", "mac"),
        (EOS_VLAN_FEATURE, "vlan.bridge_domain", "vlan"),
    ];
    for (index, (feature, fact_kind, command_key)) in expected_families.iter().enumerate() {
        let Some(family) = observation.families.get(index) else {
            bail!("EOS L2 fixed family lifecycle state is missing for {feature}")
        };
        if family.feature != *feature
            || family.fact_kind != *fact_kind
            || family.command_key != *command_key
        {
            bail!("EOS L2 family lifecycle state is outside the exact ordered fixed contract")
        }
        if family.capture_id.trim().is_empty()
            || family.observed_at.trim().is_empty()
            || family.observed_at_ns == 0
            || family.support_state != "supported"
        {
            bail!("EOS L2 family provenance or support state is inconsistent for {feature}")
        }
        if family
            .collector_id
            .as_deref()
            .is_some_and(|collector| collector.trim().is_empty())
            || family
                .batch_capture_id
                .as_deref()
                .is_some_and(|capture| capture.trim().is_empty())
        {
            bail!("EOS L2 family retained provenance identity is malformed for {feature}")
        }
        if let Some(started) = family.acquisition_started_at_ns {
            if started == 0 || started > family.observed_at_ns {
                bail!("EOS L2 family acquisition timing is contradictory for {feature}")
            }
        }
        if family.normalizer_id.as_deref().is_some_and(str::is_empty)
            || family
                .normalizer_revision
                .as_deref()
                .is_some_and(str::is_empty)
            || family
                .mapping_revision
                .as_deref()
                .is_some_and(str::is_empty)
        {
            bail!("EOS L2 family normalizer provenance is malformed for {feature}")
        }
        let Some((expected_normalizer, expected_parser, expected_mapping)) =
            expected_eos_family_normalizer(fact_kind)
        else {
            bail!("EOS L2 internal normalizer contract is missing for {feature}")
        };
        if family
            .normalizer_id
            .as_deref()
            .is_some_and(|value| value != expected_normalizer)
            || family
                .normalizer_revision
                .as_deref()
                .is_some_and(|value| value != expected_parser)
            || family
                .mapping_revision
                .as_deref()
                .is_some_and(|value| value != expected_mapping)
        {
            bail!(
                "EOS L2 family normalizer provenance contradicts the qualified parser contract for {feature}"
            )
        }
        if family
            .batch_capture_id
            .as_deref()
            .is_some_and(|batch| batch != family.capture_id)
        {
            bail!(
                "EOS L2 family originating batch identity contradicts its capture generation for {feature}"
            )
        }
        if !matches!(
            family.normalization_outcome.as_str(),
            "complete_usable"
                | "partial_usable"
                | "genuine_complete_empty"
                | "no_usable_records"
                | "invalid_input"
                | "capture_failed"
                | "capture_unavailable"
                | "capture_timed_out"
                | "unsupported_release_or_format"
        ) || !matches!(
            family.acquisition_outcome.as_str(),
            "complete" | "failed" | "timed_out" | "unsupported" | "not_attempted"
        ) {
            bail!("EOS L2 family outcome is outside the contract for {feature}")
        }
        if !usable_family(family) && family.facts_retained != 0 {
            bail!("unusable EOS L2 family contributes contradictory typed facts for {feature}")
        }
        let acquisition_complete = family.acquisition_outcome == "complete";
        if acquisition_complete {
            if family.output_sha256.is_none()
                || family.output_bytes.is_none()
                || matches!(
                    family.normalization_outcome.as_str(),
                    "capture_failed"
                        | "capture_unavailable"
                        | "capture_timed_out"
                        | "unsupported_release_or_format"
                )
            {
                bail!(
                    "EOS L2 complete command acquisition lacks captured-output evidence for {feature}"
                )
            }
        } else if family.output_sha256.is_some()
            || family.output_bytes.is_some()
            || matches!(
                family.normalization_outcome.as_str(),
                "complete_usable"
                    | "partial_usable"
                    | "genuine_complete_empty"
                    | "invalid_input"
                    | "no_usable_records"
            )
            || family.facts_emitted != 0
            || family.facts_retained != 0
        {
            bail!("EOS L2 non-complete command acquisition is contradictory for {feature}")
        }
        if family.positive_empty_population
            && family.normalization_outcome != "genuine_complete_empty"
        {
            bail!("EOS L2 positive-empty family state is inconsistent for {feature}")
        }
    }
    if observation.facts_retained != observation.facts.len()
        || observation.facts_emitted
            != observation
                .families
                .iter()
                .map(|family| family.facts_emitted)
                .sum::<usize>()
        || observation.facts_retained
            != observation
                .families
                .iter()
                .map(|family| family.facts_retained)
                .sum::<usize>()
    {
        bail!("EOS L2 retained fact accounting is inconsistent")
    }
    for family in &observation.families {
        let retained_for_kind = facts_for_kind(&observation.facts, &family.fact_kind).len();
        if family.facts_retained != retained_for_kind
            || family.facts_retained > family.facts_emitted
            || family.facts_omitted_by_retention
                != family.facts_emitted.saturating_sub(family.facts_retained)
        {
            bail!(
                "EOS L2 family retained fact accounting is inconsistent for {}",
                family.feature
            )
        }
        let command = observation
            .commands
            .iter()
            .find(|command| command.command_key == family.command_key)
            .context("EOS L2 family has no corresponding fixed command evidence")?;
        if family.capture_id == observation.capture_id {
            if family.observed_at != command.completed_at
                || family.observed_at_ns != command.completed_at_ns
                || family.output_bytes != command.output_bytes
                || family.output_sha256 != command.output_sha256
                || family.acquisition_outcome != command.outcome
                || family
                    .acquisition_started_at_ns
                    .is_some_and(|started| started != command.started_at_ns)
                || family
                    .collector_id
                    .as_deref()
                    .is_some_and(|collector| collector != observation.collector_id)
                || family
                    .inventory_revision_ns
                    .is_some_and(|revision| revision != observation.inventory_revision_ns)
                || family
                    .execution_generation
                    .is_some_and(|generation| Some(generation) != observation.execution_generation)
            {
                bail!(
                    "EOS L2 current-generation family does not corroborate command evidence for {}",
                    family.feature
                )
            }
        } else if family.retention_basis == latest_batch_retention_basis() {
            bail!("EOS L2 family capture generation and retention basis are contradictory")
        }
        if let Some(raw) = family.raw_output.as_ref() {
            let actual = sha256_text(raw);
            if family.output_bytes != Some(raw.len())
                || family.output_sha256.as_deref() != Some(actual.as_str())
            {
                bail!("EOS L2 family retained output accounting or digest is inconsistent")
            }
        } else if family.raw_output_omitted_reason.is_none() {
            bail!("EOS L2 family omits raw output without an explicit omission reason")
        }
        if family.positive_empty_population && family.facts_retained != 0 {
            bail!("EOS L2 positive-empty family carries contradictory entity facts")
        }
        if family.output_digest_semantics != canonical_output_digest_semantics()
            || family.retention_basis.trim().is_empty()
        {
            bail!("EOS L2 family digest or retention provenance is outside the contract")
        }
    }
    validate_retained_typed_facts(observation)?;
    Ok(())
}

fn complete_family(family: &EosFamilyResult) -> bool {
    matches!(
        family.normalization_outcome.as_str(),
        "complete_usable" | "genuine_complete_empty"
    )
}

fn retained_prior_family(
    prior: &EosL2Observation,
    mut family: EosFamilyResult,
    basis: &str,
) -> Result<EosFamilyResult> {
    family.retention_basis = basis.into();
    if family.raw_output.is_none() {
        // Once a family is retained across a newer batch, the latest command
        // array no longer contains its source-generation output. That output
        // is therefore not duplication: it is the only reproducible raw
        // evidence for this mixed-generation family. Recover it from the
        // prior observation's validated command capture rather than comparing
        // the family to the wrong batch or silently losing provenance.
        let command = prior
            .commands
            .iter()
            .find(|command| command.command_key == family.command_key)
            .context("prior EOS L2 family has no source-generation command capture")?;
        let output = command
            .output
            .as_ref()
            .context("prior usable EOS L2 family lacks source-generation output evidence")?;
        family.raw_output = Some(output.clone());
        family.raw_output_omitted_reason = None;
    }
    Ok(family)
}

fn family_report_value(family: &EosFamilyResult) -> Result<Value> {
    let mut summary = family.clone();
    summary.raw_output = None;
    if summary.raw_output_omitted_reason.is_none() {
        summary.raw_output_omitted_reason = Some(
            "raw output retained once in the authoritative family/command evidence; report carries digest and byte accounting"
                .into(),
        );
    }
    serde_json::to_value(&summary)
        .context("EOS L2 family normalization report serialization failed")
}

fn merge_family_observation(
    prior: Option<&EosL2Observation>,
    candidate: &EosL2Observation,
) -> Result<EosL2Observation> {
    let mut merged = candidate.clone();
    let mut merged_facts = Vec::new();
    let mut merged_families = Vec::new();
    for family in &candidate.families {
        let prior_family = prior.and_then(|observation| {
            observation
                .families
                .iter()
                .find(|prior_family| prior_family.feature == family.feature)
        });
        if complete_family(family) {
            // Complete newer evidence — including a genuine positive-empty
            // population — replaces the previous population in the same
            // authorized scope. A positive-empty completion is not failure or
            // truncation and therefore does not silently preserve stale facts.
            let mut current = family.clone();
            current.retention_basis = if family.positive_empty_population {
                "latest_batch_complete_positive_empty_replacement".into()
            } else {
                "latest_batch_complete".into()
            };
            merged_facts.extend(facts_for_kind(&candidate.facts, &family.fact_kind));
            merged_families.push(current);
        } else if family.normalization_outcome == "partial_usable" {
            if let Some(prior_family) =
                prior_family.filter(|prior_family| complete_family(prior_family))
            {
                // Never replace a complete retained population with a degraded
                // partial newer decode while presenting both as equivalent
                // latest usable evidence. The latest attempt still records the
                // partial decode separately in the attempt record.
                merged_facts.extend(facts_for_kind(
                    prior
                        .expect("prior family implies prior observation")
                        .facts
                        .as_slice(),
                    &prior_family.fact_kind,
                ));
                merged_families.push(retained_prior_family(
                    prior.expect("prior family implies prior observation"),
                    prior_family.clone(),
                    "prior_complete_retained_after_partial_batch",
                )?);
            } else {
                // Partial evidence may fill an otherwise empty or already
                // partial slot, but its qualification remains explicit through
                // `partial_usable`, accounting counters and this basis.
                let mut current = family.clone();
                current.retention_basis = if prior_family.is_some_and(usable_family) {
                    "latest_batch_partial_replaces_prior_partial".into()
                } else {
                    "latest_batch_partial_first_usable_evidence".into()
                };
                merged_facts.extend(facts_for_kind(&candidate.facts, &family.fact_kind));
                merged_families.push(current);
            }
        } else if let Some(prior_family) =
            prior_family.filter(|prior_family| usable_family(prior_family))
        {
            // Missing, malformed, truncated, unsupported or failed newer
            // evidence is not withdrawal of the prior population.
            merged_facts.extend(facts_for_kind(
                prior
                    .expect("prior family implies prior observation")
                    .facts
                    .as_slice(),
                &prior_family.fact_kind,
            ));
            let basis = if complete_family(prior_family) {
                "prior_complete_retained_after_unusable_batch"
            } else {
                "prior_partial_retained_after_unusable_batch"
            };
            merged_families.push(retained_prior_family(
                prior.expect("prior family implies prior observation"),
                prior_family.clone(),
                basis,
            )?);
        } else {
            // Failed/unusable first-use evidence remains visible as a family
            // outcome but contributes no typed facts.
            merged_families.push(family.clone());
        }
    }
    merged.families = merged_families;
    merged.facts = merged_facts;
    merged.facts_retained = merged.facts.len();
    merged.facts_emitted = merged
        .families
        .iter()
        .map(|family| family.facts_emitted)
        .sum();
    merged.fact_retention_truncated = merged
        .families
        .iter()
        .any(|family| family.facts_omitted_by_retention > 0);
    let any_usable = merged.families.iter().any(usable_family);
    let all_complete = merged.families.iter().all(|family| {
        matches!(
            family.normalization_outcome.as_str(),
            "complete_usable" | "genuine_complete_empty"
        )
    });
    merged.interpretation_outcome = if !any_usable {
        "no_usable_records".into()
    } else if all_complete {
        "complete_usable".into()
    } else {
        "partial_usable".into()
    };
    // Keep the latest batch outcome distinct from the merged retained
    // population. A fully usable merged population does not prove that the
    // latest non-atomic batch completed successfully when one family was
    // retained from an earlier generation after a newer failure.
    merged.normalization_report["latest_batch_interpretation_outcome"] =
        Value::from(candidate.interpretation_outcome.clone());
    merged.normalization_report["retained_population_interpretation_outcome"] =
        Value::from(merged.interpretation_outcome.clone());
    merged.normalization_report["mixed_generation_retention"] = Value::from(
        merged
            .families
            .iter()
            .any(|family| family.capture_id != candidate.capture_id),
    );
    merged.normalization_report["feature_families"] = Value::Array(
        merged
            .families
            .iter()
            .map(family_report_value)
            .collect::<Result<Vec<_>>>()?,
    );
    merged.normalization_report["facts_retained"] = Value::from(merged.facts_retained);
    merged.normalization_report["facts_emitted"] = Value::from(merged.facts_emitted);
    validate_observation(&merged)?;
    Ok(merged)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EosL2AcquisitionAttempt {
    pub attempt_id: String,
    pub device_id: String,
    pub device_address: String,
    pub network_namespace: String,
    #[serde(
        serialize_with = "ns_json::serialize",
        deserialize_with = "ns_json::deserialize"
    )]
    pub started_at_ns: u64,
    #[serde(
        serialize_with = "ns_json::serialize",
        deserialize_with = "ns_json::deserialize"
    )]
    pub finished_at_ns: u64,
    pub outcome: String,
    pub failure_class: Option<String>,
    pub failure_detail: Option<String>,
    pub interpretation_outcome: Option<String>,
    pub capture_id: Option<String>,
    pub observation_id: Option<String>,
    #[serde(
        serialize_with = "ns_json::serialize",
        deserialize_with = "ns_json::deserialize"
    )]
    pub inventory_revision_ns: u64,
    pub execution_generation: Option<u64>,
    pub facts_emitted: usize,
    pub facts_retained: usize,
    pub families: Vec<EosFamilyResult>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EosL2AcquisitionState {
    pub device_id: String,
    pub device_address: String,
    pub network_namespace: String,
    #[serde(
        serialize_with = "ns_json::serialize",
        deserialize_with = "ns_json::deserialize"
    )]
    pub updated_at_ns: u64,
    #[serde(
        serialize_with = "ns_json::serialize",
        deserialize_with = "ns_json::deserialize"
    )]
    pub last_attempt_started_at_ns: u64,
    #[serde(
        serialize_with = "ns_json::serialize",
        deserialize_with = "ns_json::deserialize"
    )]
    pub last_attempt_finished_at_ns: u64,
    pub last_attempt_outcome: String,
    pub last_failure_class: Option<String>,
    pub last_failure_detail: Option<String>,
    pub consecutive_failures: u32,
    pub last_successful_observation_id: Option<String>,
    #[serde(
        default,
        serialize_with = "ns_json::serialize_opt",
        deserialize_with = "ns_json::deserialize_opt"
    )]
    pub last_successful_capture_started_at_ns: Option<u64>,
    pub last_interpretation_outcome: Option<String>,
    pub families: Vec<EosFamilyResult>,
}

fn lifecycle_family_summaries(families: &[EosFamilyResult]) -> Vec<EosFamilyResult> {
    families
        .iter()
        .map(|family| {
            let mut summary = family.clone();
            if summary.raw_output.is_some() {
                summary.raw_output = None;
                summary.raw_output_omitted_reason = Some(
                    "canonical output retained once in the usable observation record; lifecycle summary carries digest and byte accounting only"
                        .into(),
                );
            }
            summary
        })
        .collect()
}

fn attempt_from_observation(
    observation: &EosL2Observation,
    failure_class: Option<&str>,
    failure_detail: Option<&str>,
) -> EosL2AcquisitionAttempt {
    let outcome = match observation.interpretation_outcome.as_str() {
        "complete_usable" | "genuine_complete_empty" => "success",
        "partial_usable" => "partial_success",
        _ => "degraded",
    };
    EosL2AcquisitionAttempt {
        attempt_id: latest_attempt_id(&observation.device_id, &observation.network_namespace),
        device_id: observation.device_id.clone(),
        device_address: observation.device_address.clone(),
        network_namespace: observation.network_namespace.clone(),
        started_at_ns: observation.started_at_ns,
        finished_at_ns: observation.completed_at_ns,
        outcome: outcome.into(),
        failure_class: failure_class.map(str::to_string),
        failure_detail: failure_detail.map(str::to_string),
        interpretation_outcome: Some(observation.interpretation_outcome.clone()),
        capture_id: Some(observation.capture_id.clone()),
        observation_id: usable_observation(observation).then_some(observation_id(
            &observation.device_id,
            &observation.network_namespace,
        )),
        inventory_revision_ns: observation.inventory_revision_ns,
        execution_generation: observation.execution_generation,
        facts_emitted: observation.facts_emitted,
        facts_retained: observation.facts_retained,
        families: lifecycle_family_summaries(&observation.families),
    }
}

fn failure_attempt(
    target: &TargetConfig,
    started_at_ns: u64,
    finished_at_ns: u64,
    failure_class: &str,
    failure_detail: &str,
) -> EosL2AcquisitionAttempt {
    let device_id = crate::registry::device_identity_key(target);
    EosL2AcquisitionAttempt {
        attempt_id: latest_attempt_id(&device_id, "default"),
        device_id,
        device_address: target.primary_ip().to_string(),
        network_namespace: "default".into(),
        started_at_ns,
        finished_at_ns,
        outcome: "failed".into(),
        failure_class: Some(failure_class.into()),
        failure_detail: Some(failure_detail.chars().take(240).collect()),
        interpretation_outcome: None,
        capture_id: None,
        observation_id: None,
        inventory_revision_ns: target.updated_at_ns.max(0) as u64,
        execution_generation: None,
        facts_emitted: 0,
        facts_retained: 0,
        families: Vec::new(),
    }
}

fn validate_family_lifecycle(families: &[EosFamilyResult], what: &str) -> Result<()> {
    if !families.is_empty() && families.len() != 4 {
        bail!("{what} family lifecycle population is neither empty nor the exact fixed set")
    }
    let expected = [
        (EOS_LLDP_FEATURE, "lldp.neighbor", "lldp"),
        (EOS_ARPND_FEATURE, "arpnd.neighbor", "arpnd"),
        (EOS_MAC_FEATURE, "mac.forwarding", "mac"),
        (EOS_VLAN_FEATURE, "vlan.bridge_domain", "vlan"),
    ];
    for (feature, fact_kind, command_key) in expected {
        let matching = families
            .iter()
            .filter(|family| family.feature == feature)
            .collect::<Vec<_>>();
        if families.is_empty() {
            break;
        }
        if matching.len() != 1 {
            bail!("{what} missing or duplicated fixed family lifecycle state for {feature}")
        }
        let family = matching[0];
        if family.fact_kind != fact_kind
            || family.command_key != command_key
            || family.support_state != "supported"
            || family.capture_id.trim().is_empty()
            || family.observed_at.trim().is_empty()
            || family.observed_at_ns == 0
            || family.output_digest_semantics != canonical_output_digest_semantics()
            || family.retention_basis.trim().is_empty()
        {
            bail!(
                "{what} family identity, provenance or digest semantics are invalid for {feature}"
            )
        }
        if family
            .collector_id
            .as_deref()
            .is_some_and(|collector| collector.trim().is_empty())
            || family
                .batch_capture_id
                .as_deref()
                .is_some_and(|capture| capture.trim().is_empty())
            || family
                .batch_capture_id
                .as_deref()
                .is_some_and(|batch| batch != family.capture_id)
        {
            bail!("{what} family retained provenance identity is malformed for {feature}")
        }
        if let Some(started) = family.acquisition_started_at_ns {
            if started == 0 || started > family.observed_at_ns {
                bail!("{what} family acquisition timing is contradictory for {feature}")
            }
        }
        if family.normalizer_id.as_deref().is_some_and(str::is_empty)
            || family
                .normalizer_revision
                .as_deref()
                .is_some_and(str::is_empty)
            || family
                .mapping_revision
                .as_deref()
                .is_some_and(str::is_empty)
        {
            bail!("{what} family normalizer provenance is malformed for {feature}")
        }
        if family
            .capture_id
            .strip_prefix("eos-l2-capture-")
            .and_then(|suffix| suffix.parse::<u64>().ok())
            .is_none()
        {
            bail!("{what} family capture identity is outside the fixed generation format")
        }
        if !matches!(
            family.normalization_outcome.as_str(),
            "complete_usable"
                | "partial_usable"
                | "genuine_complete_empty"
                | "no_usable_records"
                | "invalid_input"
                | "capture_failed"
                | "capture_unavailable"
                | "capture_timed_out"
                | "unsupported_release_or_format"
        ) || !matches!(
            family.acquisition_outcome.as_str(),
            "complete" | "failed" | "timed_out" | "unsupported" | "not_attempted"
        ) {
            bail!("{what} family outcome is outside the contract for {feature}")
        }
        let acquisition_complete = family.acquisition_outcome == "complete";
        if acquisition_complete {
            if family.output_sha256.is_none()
                || family.output_bytes.is_none()
                || matches!(
                    family.normalization_outcome.as_str(),
                    "capture_failed"
                        | "capture_unavailable"
                        | "capture_timed_out"
                        | "unsupported_release_or_format"
                )
            {
                bail!(
                    "{what} complete command acquisition lacks captured-output evidence for {feature}"
                )
            }
        } else if family.output_sha256.is_some()
            || family.output_bytes.is_some()
            || matches!(
                family.normalization_outcome.as_str(),
                "complete_usable"
                    | "partial_usable"
                    | "genuine_complete_empty"
                    | "invalid_input"
                    | "no_usable_records"
            )
            || family.facts_emitted != 0
            || family.facts_retained != 0
        {
            bail!("{what} non-complete command acquisition is contradictory for {feature}")
        }
        if family.positive_empty_population
            && (family.normalization_outcome != "genuine_complete_empty"
                || family.facts_retained != 0)
        {
            bail!("{what} positive-empty family state is contradictory for {feature}")
        }
        if family.facts_retained > family.facts_emitted
            || family.facts_omitted_by_retention
                != family.facts_emitted.saturating_sub(family.facts_retained)
        {
            bail!("{what} family fact accounting is inconsistent for {feature}")
        }
        if family.raw_output.is_some() {
            bail!("{what} duplicates raw family output outside the authoritative evidence record")
        }
        if family.raw_output_omitted_reason.is_none() {
            bail!("{what} omits raw family output without an explicit reason")
        }
    }
    Ok(())
}

fn validate_attempt_identity(
    attempt: &EosL2AcquisitionAttempt,
    target: &TargetConfig,
) -> Result<()> {
    let device_id = crate::registry::device_identity_key(target);
    if attempt.attempt_id != latest_attempt_id(&device_id, "default")
        || attempt.device_id != device_id
        || attempt.network_namespace != "default"
        || attempt.started_at_ns == 0
        || attempt.finished_at_ns < attempt.started_at_ns
    {
        bail!("EOS L2 latest-attempt canonical identity or timing is inconsistent")
    }
    if !matches!(
        attempt.outcome.as_str(),
        "success" | "partial_success" | "degraded" | "failed"
    ) {
        bail!("EOS L2 latest-attempt outcome is outside the contract")
    }
    if attempt.outcome == "failed" && attempt.failure_class.is_none() {
        bail!("EOS L2 failed latest-attempt lacks an explicit failure class")
    }
    validate_family_lifecycle(&attempt.families, "EOS L2 latest-attempt")
}

fn validate_acquisition_state_identity(
    state: &EosL2AcquisitionState,
    target: &TargetConfig,
) -> Result<()> {
    let device_id = crate::registry::device_identity_key(target);
    if state.device_id != device_id
        || state.network_namespace != "default"
        || state.updated_at_ns == 0
        || state.last_attempt_finished_at_ns < state.last_attempt_started_at_ns
    {
        bail!("EOS L2 acquisition-state canonical identity or timing is inconsistent")
    }
    if !matches!(
        state.last_attempt_outcome.as_str(),
        "none" | "success" | "partial_success" | "degraded" | "failed"
    ) {
        bail!("EOS L2 acquisition-state outcome is outside the contract")
    }
    validate_family_lifecycle(&state.families, "EOS L2 acquisition-state")
}

fn merge_state(
    prior: Option<EosL2AcquisitionState>,
    attempt: &EosL2AcquisitionAttempt,
) -> EosL2AcquisitionState {
    let mut state = prior.unwrap_or_else(|| EosL2AcquisitionState {
        device_id: attempt.device_id.clone(),
        device_address: attempt.device_address.clone(),
        network_namespace: attempt.network_namespace.clone(),
        updated_at_ns: 0,
        last_attempt_started_at_ns: 0,
        last_attempt_finished_at_ns: 0,
        last_attempt_outcome: "none".into(),
        last_failure_class: None,
        last_failure_detail: None,
        consecutive_failures: 0,
        last_successful_observation_id: None,
        last_successful_capture_started_at_ns: None,
        last_interpretation_outcome: None,
        families: Vec::new(),
    });
    if attempt.started_at_ns < state.last_attempt_started_at_ns {
        return state;
    }
    let failed = matches!(attempt.outcome.as_str(), "failed" | "degraded");
    state.consecutive_failures = if failed {
        if matches!(state.last_attempt_outcome.as_str(), "failed" | "degraded") {
            state.consecutive_failures.saturating_add(1)
        } else {
            1
        }
    } else {
        0
    };
    state.device_address = attempt.device_address.clone();
    state.last_attempt_started_at_ns = attempt.started_at_ns;
    state.last_attempt_finished_at_ns = attempt.finished_at_ns;
    state.last_attempt_outcome = attempt.outcome.clone();
    state.last_failure_class = attempt.failure_class.clone();
    state.last_failure_detail = attempt.failure_detail.clone();
    state.last_interpretation_outcome = attempt.interpretation_outcome.clone();
    if let Some(observation_id) = attempt.observation_id.as_ref() {
        state.last_successful_observation_id = Some(observation_id.clone());
        state.last_successful_capture_started_at_ns = Some(attempt.started_at_ns);
    }
    if !attempt.families.is_empty() {
        state.families = lifecycle_family_summaries(&attempt.families);
    }
    state.updated_at_ns = crate::graph::common::now_ns() as u64;
    state
}

fn decode_item<T: for<'de> Deserialize<'de>>(
    item: Option<ConfigItemRecord>,
    class: &str,
    what: &str,
) -> Result<Option<T>> {
    let Some(item) = item else { return Ok(None) };
    if item.config_class != class {
        bail!("{what} storage class mismatch")
    }
    if !item.enabled {
        return Ok(None);
    }
    serde_json::from_str(&item.content_json)
        .with_context(|| format!("{what} is undecodable; refusing overwrite or reuse"))
}

fn decode_expected_item<T: for<'de> Deserialize<'de>>(
    item: Option<ConfigItemRecord>,
    expected_id: &str,
    class: &str,
    device_id: &str,
    what: &str,
) -> Result<Option<T>> {
    if let Some(record) = item.as_ref() {
        if record.id != expected_id
            || record.config_class != class
            || record.vendor != "arista"
            || record.name != device_id
            || record.version != "1"
            || record.created_by != "eos-l2-collector"
        {
            bail!("{what} storage envelope identity is outside the EOS L2 contract")
        }
    }
    decode_item(item, class, what)
}

fn config_item(id: String, class: &str, device_id: &str, content: String) -> ConfigItemRecord {
    ConfigItemRecord {
        id,
        config_class: class.into(),
        vendor: "arista".into(),
        name: device_id.into(),
        version: "1".into(),
        content_json: content,
        enabled: true,
        created_by: "eos-l2-collector".into(),
    }
}

async fn persist_attempt_transaction(
    store: &GraphStore,
    observation: Option<EosL2Observation>,
    attempt: EosL2AcquisitionAttempt,
) -> Result<()> {
    let observation_key = observation_id(&attempt.device_id, &attempt.network_namespace);
    let attempt_key = attempt.attempt_id.clone();
    let state_key = acquisition_state_id(&attempt.device_id, &attempt.network_namespace);
    let ids = vec![
        observation_key.clone(),
        attempt_key.clone(),
        state_key.clone(),
    ];
    store
        .compare_write_config_items(ids, move |existing| {
            let prior_observation: Option<EosL2Observation> = decode_expected_item(
                existing.get(&observation_key).cloned().flatten(),
                &observation_key,
                EOS_L2_OBSERVATION_CLASS,
                &attempt.device_id,
                "EOS L2 shadow evidence",
            )?;
            let prior_attempt: Option<EosL2AcquisitionAttempt> = decode_expected_item(
                existing.get(&attempt_key).cloned().flatten(),
                &attempt_key,
                EOS_L2_ATTEMPT_CLASS,
                &attempt.device_id,
                "EOS L2 latest-attempt evidence",
            )?;
            let prior_state: Option<EosL2AcquisitionState> = decode_expected_item(
                existing.get(&state_key).cloned().flatten(),
                &state_key,
                EOS_L2_ACQUISITION_CLASS,
                &attempt.device_id,
                "EOS L2 acquisition state",
            )?;
            if let Some(prior) = prior_attempt.as_ref() {
                if prior.attempt_id != attempt_key
                    || prior.device_id != attempt.device_id
                    || prior.network_namespace != attempt.network_namespace
                {
                    bail!("EOS L2 prior latest-attempt canonical identity mismatch")
                }
                validate_family_lifecycle(&prior.families, "EOS L2 prior latest-attempt")?;
                if serde_json::to_string(prior)? == serde_json::to_string(&attempt)? {
                    // Exact replay of the admitted mutable-latest record is a
                    // durable no-op: no new acquisition time, no failure-count
                    // mutation and no replacement of retained family provenance.
                    // A same-identity replay carrying different content falls
                    // through to the fail-closed stale/contradictory rejection.
                    return Ok((Vec::new(), ()));
                }
            }
            if let Some(prior) = prior_observation.as_ref() {
                validate_observation(prior)?;
            }
            if let Some(prior) = prior_state.as_ref()
                && (prior.device_id != attempt.device_id
                    || prior.network_namespace != attempt.network_namespace)
            {
                bail!("EOS L2 prior acquisition-state canonical identity mismatch")
            }
            if prior_attempt.as_ref().is_some_and(|prior| {
                attempt.started_at_ns <= prior.started_at_ns
                    || (attempt.inventory_revision_ns < prior.inventory_revision_ns
                        && attempt.execution_generation == prior.execution_generation)
            }) {
                bail!("stale or replayed EOS L2 acquisition attempt rejected")
            }
            let mut writes = Vec::new();
            if let Some(candidate) = observation.as_ref() {
                if let Some(prior) = prior_observation.as_ref() {
                    if prior.device_id != candidate.device_id
                        || prior.network_namespace != candidate.network_namespace
                    {
                        bail!("EOS L2 shadow observation canonical identity mismatch")
                    }
                    if candidate.started_at_ns <= prior.started_at_ns {
                        bail!("stale or replayed EOS L2 shadow observation rejected")
                    }
                }
                let merged = merge_family_observation(prior_observation.as_ref(), candidate)?;
                let content = serde_json::to_string(&merged)?;
                if content.len() > MAX_STORED_OBSERVATION_BYTES {
                    bail!("bounded EOS L2 shadow observation exceeds storage limit")
                }
                writes.push(config_item(
                    observation_key.clone(),
                    EOS_L2_OBSERVATION_CLASS,
                    &merged.device_id,
                    content,
                ));
            }
            let attempt_content = serde_json::to_string(&attempt)?;
            if attempt_content.len() > MAX_STORED_ATTEMPT_BYTES {
                bail!("bounded EOS L2 latest-attempt evidence exceeds storage limit")
            }
            writes.push(config_item(
                attempt_key.clone(),
                EOS_L2_ATTEMPT_CLASS,
                &attempt.device_id,
                attempt_content,
            ));
            let state = merge_state(prior_state, &attempt);
            let state_content = serde_json::to_string(&state)?;
            if state_content.len() > MAX_STORED_STATE_BYTES {
                bail!("bounded EOS L2 acquisition state exceeds storage limit")
            }
            writes.push(config_item(
                state_key.clone(),
                EOS_L2_ACQUISITION_CLASS,
                &state.device_id,
                state_content,
            ));
            Ok((writes, ()))
        })
        .await
}

pub async fn persist_observation(
    store: &GraphStore,
    observation: &EosL2Observation,
) -> Result<String> {
    validate_observation(observation)?;
    if !usable_observation(observation) {
        bail!("degraded EOS L2 interpretation cannot be admitted as usable evidence")
    }
    let attempt = attempt_from_observation(observation, None, None);
    persist_attempt_transaction(store, Some(observation.clone()), attempt).await?;
    Ok(observation_id(
        &observation.device_id,
        &observation.network_namespace,
    ))
}

pub async fn persist_degraded_observation(
    store: &GraphStore,
    observation: &EosL2Observation,
    failure_class: &str,
    failure_detail: &str,
) -> Result<String> {
    validate_observation(observation)?;
    if usable_observation(observation) {
        bail!("usable EOS L2 observation cannot be persisted as degraded")
    }
    let attempt = attempt_from_observation(observation, Some(failure_class), Some(failure_detail));
    let id = attempt.attempt_id.clone();
    persist_attempt_transaction(store, None, attempt).await?;
    Ok(id)
}

pub async fn record_acquisition_failure(
    store: &GraphStore,
    target: &TargetConfig,
    started_at_ns: u64,
    failure_class: &str,
    failure_detail: &str,
) -> Result<()> {
    let finished_at_ns = crate::graph::common::now_ns() as u64;
    let attempt = failure_attempt(
        target,
        started_at_ns,
        finished_at_ns,
        failure_class,
        failure_detail,
    );
    persist_attempt_transaction(store, None, attempt).await
}

pub struct EosL2RetainedBundle {
    pub acquisition: Option<EosL2AcquisitionState>,
    pub latest_attempt: Option<EosL2AcquisitionAttempt>,
    pub observation: Option<EosL2Observation>,
}

/// Coherently load the three records published by the mutable latest-state
/// transaction. The read itself is serialized with compare/write publication,
/// preventing a response composed from different storage revisions. The
/// records retain legitimate lifecycle differences (latest failed attempt vs
/// older usable family generations); coherence means one storage view plus
/// valid cross-record identity, not one fabricated capture generation.
pub async fn latest_retained_bundle(
    store: &GraphStore,
    target: &TargetConfig,
) -> Result<EosL2RetainedBundle> {
    let device_id = crate::registry::device_identity_key(target);
    let observation_key = observation_id(&device_id, "default");
    let attempt_key = latest_attempt_id(&device_id, "default");
    let state_key = acquisition_state_id(&device_id, "default");
    let ids = vec![
        observation_key.clone(),
        attempt_key.clone(),
        state_key.clone(),
    ];
    let items = store.get_config_items_coherent(&ids).await?;
    let observation: Option<EosL2Observation> = decode_expected_item(
        items.get(&observation_key).cloned().flatten(),
        &observation_key,
        EOS_L2_OBSERVATION_CLASS,
        &device_id,
        "EOS L2 shadow evidence",
    )?;
    let latest_attempt: Option<EosL2AcquisitionAttempt> = decode_expected_item(
        items.get(&attempt_key).cloned().flatten(),
        &attempt_key,
        EOS_L2_ATTEMPT_CLASS,
        &device_id,
        "EOS L2 latest-attempt evidence",
    )?;
    let acquisition: Option<EosL2AcquisitionState> = decode_expected_item(
        items.get(&state_key).cloned().flatten(),
        &state_key,
        EOS_L2_ACQUISITION_CLASS,
        &device_id,
        "EOS L2 acquisition state",
    )?;
    if let Some(observation) = observation.as_ref() {
        if observation.device_id != device_id || observation.network_namespace != "default" {
            bail!("EOS L2 shadow observation canonical identity mismatch")
        }
        validate_observation(observation)?;
    }
    if let Some(attempt) = latest_attempt.as_ref() {
        validate_attempt_identity(attempt, target)?;
    }
    if let Some(state) = acquisition.as_ref() {
        validate_acquisition_state_identity(state, target)?;
    }
    let populated = [
        observation.is_some(),
        latest_attempt.is_some(),
        acquisition.is_some(),
    ];
    if populated.iter().any(|present| *present) && populated.iter().any(|present| !present) {
        // The production transaction publishes all three records together.
        // A missing member is therefore partial/corrupt lifecycle evidence,
        // not a trustworthy absent state. (A usable observation may be absent
        // only before the first successful evidence admission, in which case
        // no successful lifecycle reference may exist.)
        if !(observation.is_none() && latest_attempt.is_some() && acquisition.is_some()) {
            bail!("EOS L2 retained lifecycle records are an incomplete transactional view")
        }
    }
    if observation.is_none()
        && (latest_attempt
            .as_ref()
            .and_then(|attempt| attempt.observation_id.as_ref())
            .is_some()
            || acquisition
                .as_ref()
                .and_then(|state| state.last_successful_observation_id.as_ref())
                .is_some())
    {
        bail!("EOS L2 lifecycle evidence references a missing retained observation")
    }
    if let (Some(attempt), Some(state)) = (latest_attempt.as_ref(), acquisition.as_ref()) {
        if attempt.started_at_ns != state.last_attempt_started_at_ns
            || attempt.finished_at_ns != state.last_attempt_finished_at_ns
            || attempt.outcome != state.last_attempt_outcome
        {
            bail!(
                "EOS L2 latest-attempt and acquisition-state records are not transactionally coherent"
            )
        }
    }
    Ok(EosL2RetainedBundle {
        acquisition,
        latest_attempt,
        observation,
    })
}

pub async fn acquisition_state(
    store: &GraphStore,
    target: &TargetConfig,
) -> Result<Option<EosL2AcquisitionState>> {
    let device_id = crate::registry::device_identity_key(target);
    let id = acquisition_state_id(&device_id, "default");
    let state: Option<EosL2AcquisitionState> = decode_expected_item(
        store.get_config_item(&id).await?,
        &id,
        EOS_L2_ACQUISITION_CLASS,
        &device_id,
        "EOS L2 acquisition state",
    )?;
    if let Some(state) = state.as_ref() {
        validate_acquisition_state_identity(state, target)?;
    }
    Ok(state)
}

pub async fn latest_attempt_evidence(
    store: &GraphStore,
    target: &TargetConfig,
) -> Result<Option<EosL2AcquisitionAttempt>> {
    let device_id = crate::registry::device_identity_key(target);
    let id = latest_attempt_id(&device_id, "default");
    let attempt: Option<EosL2AcquisitionAttempt> = decode_expected_item(
        store.get_config_item(&id).await?,
        &id,
        EOS_L2_ATTEMPT_CLASS,
        &device_id,
        "EOS L2 latest-attempt evidence",
    )?;
    if let Some(attempt) = attempt.as_ref() {
        validate_attempt_identity(attempt, target)?;
    }
    Ok(attempt)
}

pub async fn latest_observation(
    store: &GraphStore,
    target: &TargetConfig,
) -> Result<EosL2Observation> {
    let device_id = crate::registry::device_identity_key(target);
    let id = observation_id(&device_id, "default");
    let observation: EosL2Observation = decode_expected_item(
        store.get_config_item(&id).await?,
        &id,
        EOS_L2_OBSERVATION_CLASS,
        &device_id,
        "EOS L2 shadow evidence",
    )?
    .context("EOS L2 shadow evidence unavailable")?;
    if observation.device_id != device_id || observation.network_namespace != "default" {
        bail!("EOS L2 shadow observation canonical identity mismatch")
    }
    validate_observation(&observation)?;
    Ok(observation)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture(key: &str, output: Option<String>) -> EosCommandCapture {
        let command = fixed_commands()
            .into_iter()
            .find(|(k, _)| *k == key)
            .unwrap()
            .1;
        let output_sha256 = output.as_ref().map(|s| sha256_text(s));
        let output_bytes = output.as_ref().map(|s| s.len());
        EosCommandCapture {
            command_key: key.into(),
            command: command.into(),
            gnmi_path: path_text(command),
            outcome: if output.is_some() {
                "complete"
            } else {
                "failed"
            }
            .into(),
            failure_detail: output.is_none().then_some("controlled failure".into()),
            started_at: "2021-06-06T22:59:34.000Z".into(),
            completed_at: "2021-06-06T22:59:35.000Z".into(),
            started_at_ns: 1,
            completed_at_ns: 2,
            output,
            output_bytes,
            output_sha256: output_sha256.clone(),
            output_digest_semantics: canonical_output_digest_semantics(),
            wire_output_bytes: output_bytes,
            wire_output_sha256: output_sha256,
        }
    }

    fn fixture(path: &str) -> String {
        std::fs::read_to_string(path).unwrap()
    }

    fn controlled_commands() -> Vec<EosCommandCapture> {
        vec![
            capture(
                "version",
                Some(r#"{"version":"4.37.0F","modelName":"cEOSLab"}"#.into()),
            ),
            capture(
                "lldp",
                Some(fixture(
                    "tests/fixtures/bn024/lldp/eos-leaf02-show-lldp-neighbors-detail.json",
                )),
            ),
            capture(
                "arpnd",
                Some(fixture(
                    "tests/fixtures/bn024/neighbor/eos-leaf02-show-arp-vrf-all.json",
                )),
            ),
            capture(
                "mac",
                Some(fixture(
                    "tests/fixtures/bn024/neighbor/eos-leaf02-show-mac-address-table-unicast.json",
                )),
            ),
            capture(
                "vlan",
                Some(fixture(
                    "tests/fixtures/bn024/vlan/eos-leaf02-show-vlan-brief.json",
                )),
            ),
        ]
    }

    use crate::proto::gnmi::g_nmi_server::{GNmi, GNmiServer};
    use crate::proto::gnmi::{
        CapabilityRequest, CapabilityResponse, GetRequest, GetResponse, Notification, SetRequest,
        SetResponse, SubscribeRequest, SubscribeResponse, TypedValue, Update,
    };
    use std::sync::{Arc, Mutex as StdMutex};
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
    use tonic::{Request, Response, Status, Streaming, transport::Server};

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum TestResponseShape {
        Direct,
        PrefixRelative,
        WrongOrigin,
        ForeignTarget,
        AdditionalElement,
        WrongCommand,
        DuplicateUpdates,
        DeleteContent,
        MissingTypedValue,
        UnsupportedTypedValue,
        MalformedVersion,
    }

    struct ControlledEosGnmi {
        requests: Arc<StdMutex<Vec<(GetRequest, Option<String>, Option<String>)>>>,
        fail_commands: Vec<String>,
        response_shape: TestResponseShape,
        hold_lldp: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    }

    fn cli_payload(command: &str) -> String {
        match command {
            EOS_VERSION_COMMAND => r#"{"version":"4.37.0F","modelName":"cEOSLab"}"#.into(),
            EOS_LLDP_COMMAND => {
                fixture("tests/fixtures/bn024/lldp/eos-leaf02-show-lldp-neighbors-detail.json")
            }
            EOS_ARPND_COMMAND => {
                fixture("tests/fixtures/bn024/neighbor/eos-leaf02-show-arp-vrf-all.json")
            }
            EOS_MAC_COMMAND => fixture(
                "tests/fixtures/bn024/neighbor/eos-leaf02-show-mac-address-table-unicast.json",
            ),
            EOS_VLAN_COMMAND => {
                fixture("tests/fixtures/bn024/vlan/eos-leaf02-show-vlan-brief.json")
            }
            _ => "{}".into(),
        }
    }

    #[tonic::async_trait]
    impl GNmi for ControlledEosGnmi {
        async fn capabilities(
            &self,
            _request: Request<CapabilityRequest>,
        ) -> Result<Response<CapabilityResponse>, Status> {
            Ok(Response::new(CapabilityResponse::default()))
        }

        type SubscribeStream = ReceiverStream<Result<SubscribeResponse, Status>>;

        async fn subscribe(
            &self,
            _request: Request<Streaming<SubscribeRequest>>,
        ) -> Result<Response<Self::SubscribeStream>, Status> {
            let (_tx, rx) = mpsc::channel(1);
            Ok(Response::new(ReceiverStream::new(rx)))
        }

        async fn get(&self, request: Request<GetRequest>) -> Result<Response<GetResponse>, Status> {
            let username = request
                .metadata()
                .get("username")
                .and_then(|value| value.to_str().ok())
                .map(str::to_string);
            let password = request
                .metadata()
                .get("password")
                .and_then(|value| value.to_str().ok())
                .map(str::to_string);
            let inner = request.into_inner();
            self.requests
                .lock()
                .unwrap()
                .push((inner.clone(), username, password));
            let Some(path) = inner.path.first() else {
                return Err(Status::invalid_argument("missing path"));
            };
            if path.origin != "cli" || path.elem.len() != 1 {
                return Err(Status::invalid_argument("non fixed cli-origin path"));
            }
            let command = path.elem[0].name.clone();
            if self.fail_commands.iter().any(|failed| failed == &command) {
                return Err(Status::unavailable("controlled family failure"));
            }
            if !fixed_commands().iter().any(|(_, fixed)| *fixed == command) {
                return Err(Status::permission_denied("command outside fixed contract"));
            }
            if command == EOS_LLDP_COMMAND
                && let Some((started, release)) = self.hold_lldp.as_ref()
            {
                started.notify_one();
                release.notified().await;
            }
            let payload = if command == EOS_VERSION_COMMAND
                && self.response_shape == TestResponseShape::MalformedVersion
            {
                r#"{"modelName":"cEOSLab"}"#.into()
            } else {
                cli_payload(&command)
            };
            let typed_value = match self.response_shape {
                TestResponseShape::MissingTypedValue => None,
                TestResponseShape::UnsupportedTypedValue => Some(TypedValue {
                    value: Some(crate::proto::gnmi::typed_value::Value::StringVal(
                        "unsupported typed value".into(),
                    )),
                }),
                _ => Some(TypedValue {
                    value: Some(crate::proto::gnmi::typed_value::Value::JsonIetfVal(
                        payload.into_bytes(),
                    )),
                }),
            };
            let mut response_path = path.clone();
            let mut prefix = None;
            match self.response_shape {
                TestResponseShape::PrefixRelative => {
                    let mut carried = path.clone();
                    carried.target = String::new();
                    prefix = Some(carried);
                    response_path = Path::default();
                }
                TestResponseShape::WrongOrigin => response_path.origin = "openconfig".into(),
                TestResponseShape::ForeignTarget => response_path.target = "foreign-device".into(),
                TestResponseShape::AdditionalElement => response_path.elem.push(PathElem {
                    name: "unexpected".into(),
                    key: Default::default(),
                }),
                TestResponseShape::WrongCommand => {
                    response_path.elem[0].name = EOS_MAC_COMMAND.into();
                }
                _ => {}
            }
            let mut updates = vec![Update {
                path: Some(response_path.clone()),
                val: typed_value,
                ..Default::default()
            }];
            if self.response_shape == TestResponseShape::DuplicateUpdates {
                updates.push(Update {
                    path: Some(response_path),
                    val: updates[0].val.clone(),
                    ..Default::default()
                });
            }
            let mut notification = Notification {
                update: updates,
                prefix,
                ..Default::default()
            };
            if self.response_shape == TestResponseShape::DeleteContent {
                notification.delete.push(path.clone());
            }
            Ok(Response::new(GetResponse {
                notification: vec![notification],
                ..Default::default()
            }))
        }

        async fn set(
            &self,
            _request: Request<SetRequest>,
        ) -> Result<Response<SetResponse>, Status> {
            Err(Status::unimplemented(
                "set is outside the read-only contract",
            ))
        }
    }

    async fn start_controlled_eos_gnmi(
        fail_commands: Vec<String>,
    ) -> (
        String,
        Arc<StdMutex<Vec<(GetRequest, Option<String>, Option<String>)>>>,
    ) {
        start_controlled_eos_gnmi_with_shape(fail_commands, TestResponseShape::Direct).await
    }

    async fn start_controlled_eos_gnmi_with_shape(
        fail_commands: Vec<String>,
        response_shape: TestResponseShape,
    ) -> (
        String,
        Arc<StdMutex<Vec<(GetRequest, Option<String>, Option<String>)>>>,
    ) {
        let requests = Arc::new(StdMutex::new(Vec::new()));
        let service = ControlledEosGnmi {
            requests: Arc::clone(&requests),
            fail_commands,
            response_shape,
            hold_lldp: None,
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

    async fn start_held_lldp_controlled_eos_gnmi() -> (
        String,
        Arc<tokio::sync::Notify>,
        Arc<tokio::sync::Notify>,
        Arc<StdMutex<Vec<(GetRequest, Option<String>, Option<String>)>>>,
    ) {
        let requests = Arc::new(StdMutex::new(Vec::new()));
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let service = ControlledEosGnmi {
            requests: Arc::clone(&requests),
            fail_commands: Vec::new(),
            response_shape: TestResponseShape::Direct,
            hold_lldp: Some((Arc::clone(&started), Arc::clone(&release))),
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
        (address, started, release, requests)
    }

    fn gnmi_target(address: &str) -> TargetConfig {
        TargetConfig {
            address: address.into(),
            enabled: true,
            vendor: Some("arista.eos".into()),
            hostname: Some("eos-leaf02".into()),
            external_id: Some("eos-leaf02".into()),
            updated_at_ns: 7,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn controlled_gnmi_cli_origin_gets_exact_fixed_sequence_and_normalizes() {
        let (address, requests) = start_controlled_eos_gnmi(Vec::new()).await;
        let target = gnmi_target(&address);
        let observation = collect_normalize_eos_l2(&EosL2CaptureRequest {
            target: target.clone(),
            username: Some("operator".into()),
            password: Some("secret".into()),
            conn_security: ConnSecurity::plaintext(true),
            cancellation: None,
            effective_selected_paths: None,
            collector_id: "test-collector".into(),
            inventory_revision_ns: 7,
            execution_generation: None,
        })
        .await
        .unwrap();
        assert_eq!(observation.release_raw, "4.37.0F");
        assert!(observation.facts_retained > 0);
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 5);
        let expected = fixed_commands();
        for (index, (request, username, password)) in requests.iter().enumerate() {
            assert_eq!(username.as_deref(), Some("operator"));
            assert_eq!(password.as_deref(), Some("secret"));
            assert_eq!(request.path.len(), 1);
            assert_eq!(request.path[0].origin, "cli");
            assert_eq!(request.path[0].elem.len(), 1);
            assert_eq!(request.path[0].elem[0].name, expected[index].1);
            assert_eq!(
                request.r#type,
                crate::proto::gnmi::get_request::DataType::Operational as i32
            );
        }
    }

    #[tokio::test]
    async fn controlled_family_failure_preserves_other_family_outcomes() {
        let (address, _requests) = start_controlled_eos_gnmi(vec![EOS_LLDP_COMMAND.into()]).await;
        let target = gnmi_target(&address);
        let observation = collect_normalize_eos_l2(&EosL2CaptureRequest {
            target,
            username: None,
            password: None,
            conn_security: ConnSecurity::plaintext(true),
            cancellation: None,
            effective_selected_paths: None,
            collector_id: "test-collector".into(),
            inventory_revision_ns: 7,
            execution_generation: None,
        })
        .await
        .unwrap();
        let lldp = observation
            .families
            .iter()
            .find(|family| family.feature == EOS_LLDP_FEATURE)
            .unwrap();
        assert_eq!(lldp.normalization_outcome, "capture_failed");
        assert!(
            observation
                .families
                .iter()
                .any(|family| family.feature == EOS_MAC_FEATURE
                    && matches!(
                        family.normalization_outcome.as_str(),
                        "complete_usable" | "partial_usable" | "genuine_complete_empty"
                    ))
        );
        assert_eq!(observation.interpretation_outcome, "partial_usable");
    }

    #[tokio::test]
    async fn pre_cancelled_acquisition_fails_before_transport_connection() {
        let (_tx, rx) = tokio::sync::watch::channel(true);
        let error = collect_normalize_eos_l2(&EosL2CaptureRequest {
            target: gnmi_target("127.0.0.1:1"),
            username: None,
            password: None,
            conn_security: ConnSecurity::plaintext(true),
            cancellation: Some(rx),
            effective_selected_paths: None,
            collector_id: "test-collector".into(),
            inventory_revision_ns: 7,
            execution_generation: None,
        })
        .await
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cancelled before transport connection")
        );
    }

    #[tokio::test]
    async fn in_flight_get_cancellation_stops_fixed_batch_before_remaining_commands() {
        let (address, started, release, requests) = start_held_lldp_controlled_eos_gnmi().await;
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            collect_normalize_eos_l2(&EosL2CaptureRequest {
                target: gnmi_target(&address),
                username: None,
                password: None,
                conn_security: ConnSecurity::plaintext(true),
                cancellation: Some(cancel_rx),
                effective_selected_paths: None,
                collector_id: "test-collector".into(),
                inventory_revision_ns: 7,
                execution_generation: None,
            })
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(3), started.notified())
            .await
            .expect("controlled acquisition reached the held in-flight LLDP GET");
        cancel_tx.send(true).expect("send cancellation");
        release.notify_one();
        let error = task
            .await
            .expect("acquisition task")
            .expect_err("in-flight cancellation must fail closed");
        assert!(error.to_string().contains("cancelled"), "{error:#}");
        assert_eq!(
            requests.lock().unwrap().len(),
            2,
            "cancellation during the second fixed GET must prevent the remaining feature commands"
        );
    }

    #[test]
    fn eos_fixture_batch_normalizes_all_four_independent_l2_families() {
        let observation = observation_from_command_captures(
            "eos-leaf02",
            "127.0.0.1:6030",
            "test-collector",
            7,
            None,
            controlled_commands(),
        )
        .unwrap();
        assert_eq!(observation.release_raw, "4.37.0F");
        assert_eq!(
            observation.qualification, "experimental_shadow_controlled_structured",
            "controlled version identity must not become exact-release qualification"
        );
        assert!(!observation.atomic_snapshot);
        assert_eq!(observation.families.len(), 4);
        assert!(observation.facts_retained > 0);
        for family in &observation.families {
            assert!(
                matches!(
                    family.normalization_outcome.as_str(),
                    "complete_usable" | "partial_usable" | "genuine_complete_empty"
                ),
                "{}: {}",
                family.feature,
                family.normalization_outcome
            );
        }
        assert!(
            observation
                .facts
                .iter()
                .any(|fact| fact["fact_kind"] == "lldp.neighbor")
        );
        assert!(
            observation
                .facts
                .iter()
                .any(|fact| fact["fact_kind"] == "arpnd.neighbor")
        );
        assert!(
            observation
                .facts
                .iter()
                .any(|fact| fact["fact_kind"] == "mac.forwarding")
        );
        assert!(
            observation
                .facts
                .iter()
                .any(|fact| fact["fact_kind"] == "vlan.bridge_domain")
        );
    }

    #[test]
    fn failed_lldp_family_does_not_erase_independent_mac_vlan_and_arp_facts() {
        let mut commands = controlled_commands();
        commands[1] = capture("lldp", None);
        let observation = observation_from_command_captures(
            "eos-leaf02",
            "127.0.0.1:6030",
            "test-collector",
            7,
            None,
            commands,
        )
        .unwrap();
        assert_eq!(
            observation.families[0].normalization_outcome,
            "capture_failed"
        );
        assert!(
            observation
                .facts
                .iter()
                .all(|fact| fact["fact_kind"] != "lldp.neighbor")
        );
        assert!(
            observation
                .facts
                .iter()
                .any(|fact| fact["fact_kind"] == "arpnd.neighbor")
        );
        assert!(
            observation
                .facts
                .iter()
                .any(|fact| fact["fact_kind"] == "mac.forwarding")
        );
        assert!(
            observation
                .facts
                .iter()
                .any(|fact| fact["fact_kind"] == "vlan.bridge_domain")
        );
        assert_eq!(observation.interpretation_outcome, "partial_usable");
    }

    fn test_target() -> TargetConfig {
        TargetConfig {
            address: "192.0.2.44:6030".into(),
            enabled: true,
            vendor: Some("arista.eos".into()),
            hostname: Some("eos-leaf02".into()),
            external_id: Some("eos-leaf02".into()),
            updated_at_ns: 7,
            ..Default::default()
        }
    }

    fn observation_with_lldp_failure(failed: bool) -> EosL2Observation {
        let mut commands = controlled_commands();
        if failed {
            commands[1] = capture("lldp", None);
        }
        observation_from_command_captures(
            "eos-leaf02",
            "192.0.2.44",
            "test-collector",
            7,
            None,
            commands,
        )
        .unwrap()
    }

    fn observation_with_custom_outputs_at(
        started_at_ns: u64,
        lldp_output: Option<String>,
        vlan_output: Option<String>,
    ) -> EosL2Observation {
        let mut commands = controlled_commands();
        if let Some(output) = lldp_output {
            commands[1] = capture("lldp", Some(output));
        }
        if let Some(output) = vlan_output {
            commands[4] = capture("vlan", Some(output));
        }
        for command in &mut commands {
            command.started_at_ns = started_at_ns;
            command.completed_at_ns = started_at_ns + 1;
        }
        observation_from_command_captures(
            "eos-leaf02",
            "192.0.2.44",
            "test-collector",
            7,
            None,
            commands,
        )
        .unwrap()
    }

    fn observation_at(started_at_ns: u64, failed_lldp: bool) -> EosL2Observation {
        let mut commands = controlled_commands();
        for command in &mut commands {
            command.started_at_ns = started_at_ns;
            command.completed_at_ns = started_at_ns + 1;
        }
        if failed_lldp {
            commands[1].outcome = "failed".into();
            commands[1].failure_detail = Some("controlled failure".into());
            commands[1].output = None;
            commands[1].output_bytes = None;
            commands[1].output_sha256 = None;
            commands[1].wire_output_bytes = None;
            commands[1].wire_output_sha256 = None;
        }
        observation_from_command_captures(
            "eos-leaf02",
            "192.0.2.44",
            "test-collector",
            7,
            None,
            commands,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn durable_persistence_survives_restart_and_rejects_stale_replay() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eos-l2-test.db");
        let target = test_target();
        let observation = observation_at(100, false);
        {
            let store = GraphStore::open(path.to_str().unwrap(), 256 * 1024 * 1024).unwrap();
            persist_observation(&store, &observation).await.unwrap();
            let attempt = latest_attempt_evidence(&store, &target)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(attempt.outcome, "success");
        }
        {
            let store = GraphStore::open(path.to_str().unwrap(), 256 * 1024 * 1024).unwrap();
            let retained = latest_observation(&store, &target).await.unwrap();
            assert_eq!(retained.device_id, "eos-leaf02");
            assert!(
                retained
                    .facts
                    .iter()
                    .any(|fact| fact["fact_kind"] == "lldp.neighbor")
            );
            let replay = observation_at(99, false);
            let error = persist_observation(&store, &replay).await.unwrap_err();
            assert!(error.to_string().contains("stale or replayed"));
        }
    }

    #[tokio::test]
    async fn newer_failed_lldp_family_preserves_prior_usable_lldp_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eos-l2-family-test.db");
        let target = test_target();
        let first = observation_at(100, false);
        let second = observation_at(300, true);
        let store = GraphStore::open(path.to_str().unwrap(), 256 * 1024 * 1024).unwrap();
        persist_observation(&store, &first).await.unwrap();
        persist_observation(&store, &second).await.unwrap();
        let retained = latest_observation(&store, &target).await.unwrap();
        assert!(
            retained
                .facts
                .iter()
                .any(|fact| fact["fact_kind"] == "lldp.neighbor")
        );
        assert!(
            retained
                .facts
                .iter()
                .any(|fact| fact["fact_kind"] == "mac.forwarding")
        );
        let attempt = latest_attempt_evidence(&store, &target)
            .await
            .unwrap()
            .unwrap();
        let lldp = attempt
            .families
            .iter()
            .find(|family| family.feature == EOS_LLDP_FEATURE)
            .unwrap();
        assert_eq!(lldp.normalization_outcome, "capture_failed");
        assert_eq!(
            lldp.capture_id, second.capture_id,
            "latest-attempt lifecycle must describe the failed newer LLDP attempt"
        );
        let retained_lldp = retained
            .families
            .iter()
            .find(|family| family.feature == EOS_LLDP_FEATURE)
            .unwrap();
        assert_eq!(
            retained_lldp.capture_id, first.capture_id,
            "failed newer LLDP evidence must not erase the prior usable family"
        );
        let mac = retained
            .families
            .iter()
            .find(|family| family.feature == EOS_MAC_FEATURE)
            .unwrap();
        assert_eq!(
            mac.capture_id, second.capture_id,
            "an unrelated successful family must advance independently"
        );
        assert_ne!(
            retained_lldp.capture_id, mac.capture_id,
            "mixed-generation retention must remain explicit in the usable population"
        );
    }

    #[test]
    fn tampered_command_digest_and_fact_accounting_are_fail_closed() {
        let observation = observation_from_command_captures(
            "eos-leaf02",
            "127.0.0.1:6030",
            "test-collector",
            7,
            None,
            controlled_commands(),
        )
        .unwrap();
        let mut tampered = observation.clone();
        tampered.commands[1].output_sha256 = Some("0".repeat(64));
        assert!(
            validate_observation(&tampered)
                .unwrap_err()
                .to_string()
                .contains("digest")
        );
        let mut miscounted = observation;
        miscounted.families[0].facts_retained += 1;
        assert!(
            validate_observation(&miscounted)
                .unwrap_err()
                .to_string()
                .contains("retained fact accounting")
        );
    }

    #[test]
    fn malformed_successful_version_is_fail_closed() {
        let mut commands = controlled_commands();
        commands[0].output = Some("{\"modelName\":\"cEOSLab\"}".into());
        let error = observation_from_command_captures(
            "eos-leaf02",
            "127.0.0.1:6030",
            "test-collector",
            7,
            None,
            commands,
        )
        .unwrap_err();
        assert!(error.to_string().contains("lacks release identity"));
    }

    fn response_with_path(
        _command: &str,
        prefix: Option<Path>,
        update_path: Option<Path>,
    ) -> GetResponse {
        GetResponse {
            notification: vec![Notification {
                timestamp: 1,
                prefix,
                update: vec![Update {
                    path: update_path,
                    val: Some(TypedValue {
                        value: Some(crate::proto::gnmi::typed_value::Value::JsonIetfVal(
                            b"{}".to_vec(),
                        )),
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn direct_cli_path(command: &str) -> Path {
        cli_path(command)
    }

    async fn collect_controlled_shape(shape: TestResponseShape) -> Result<EosL2Observation> {
        let (address, _requests) = start_controlled_eos_gnmi_with_shape(Vec::new(), shape).await;
        collect_normalize_eos_l2(&EosL2CaptureRequest {
            target: gnmi_target(&address),
            username: None,
            password: None,
            conn_security: ConnSecurity::plaintext(true),
            cancellation: None,
            effective_selected_paths: None,
            collector_id: "test-collector".into(),
            inventory_revision_ns: 7,
            execution_generation: None,
        })
        .await
    }

    #[tokio::test]
    async fn controlled_server_valid_prefix_relative_response_is_accepted() {
        let observation = collect_controlled_shape(TestResponseShape::PrefixRelative)
            .await
            .expect("supported prefix-relative controlled response");
        assert!(observation.facts_retained > 0);
    }

    #[tokio::test]
    async fn rejected_mandatory_version_identity_prevents_feature_commands() {
        let (address, requests) =
            start_controlled_eos_gnmi_with_shape(Vec::new(), TestResponseShape::MalformedVersion)
                .await;
        let error = collect_normalize_eos_l2(&EosL2CaptureRequest {
            target: gnmi_target(&address),
            username: None,
            password: None,
            conn_security: ConnSecurity::plaintext(true),
            cancellation: None,
            effective_selected_paths: None,
            collector_id: "test-collector".into(),
            inventory_revision_ns: 7,
            execution_generation: None,
        })
        .await
        .expect_err("malformed mandatory version identity must fail closed");
        assert!(
            format!("{error:#}").contains("lacks release identity"),
            "{error:#}"
        );
        let requests = requests.lock().unwrap();
        assert_eq!(
            requests.len(),
            1,
            "feature commands must not execute after mandatory version rejection"
        );
        assert_eq!(requests[0].0.path[0].elem[0].name, EOS_VERSION_COMMAND);
    }

    #[tokio::test]
    async fn controlled_server_foreign_or_malformed_response_identities_fail_closed() {
        for shape in [
            TestResponseShape::WrongOrigin,
            TestResponseShape::ForeignTarget,
            TestResponseShape::AdditionalElement,
            TestResponseShape::WrongCommand,
            TestResponseShape::DuplicateUpdates,
            TestResponseShape::DeleteContent,
            TestResponseShape::MissingTypedValue,
            TestResponseShape::UnsupportedTypedValue,
        ] {
            let error = collect_controlled_shape(shape.clone())
                .await
                .expect_err(&format!("{shape:?} must fail closed"));
            let text = format!("{error:#}");
            assert!(
                text.contains("fixed EOS CLI-origin")
                    || text.contains("mandatory EOS version/release identity capture failed"),
                "{shape:?}: {text}"
            );
        }
    }

    #[test]
    fn fixed_cli_response_identity_accepts_only_exact_direct_or_prefix_relative_shape() {
        let target = "127.0.0.1:6030";
        let command = EOS_LLDP_COMMAND;
        validate_cli_response_identity(
            &response_with_path(command, None, Some(direct_cli_path(command))),
            command,
            target,
        )
        .expect("direct response");

        let mut prefix = direct_cli_path(command);
        prefix.target = target.into();
        let empty_update = Path::default();
        validate_cli_response_identity(
            &response_with_path(command, Some(prefix), Some(empty_update)),
            command,
            target,
        )
        .expect("supported prefix-relative response");

        let mut wrong_origin = direct_cli_path(command);
        wrong_origin.origin = "openconfig".into();
        let error = validate_cli_response_identity(
            &response_with_path(command, None, Some(wrong_origin)),
            command,
            target,
        )
        .unwrap_err();
        assert!(error.to_string().contains("foreign origin"), "{error:#}");

        let mut foreign_target = direct_cli_path(command);
        foreign_target.target = "foreign-device".into();
        let error = validate_cli_response_identity(
            &response_with_path(command, None, Some(foreign_target)),
            command,
            target,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("foreign or unbound path target"),
            "{error:#}"
        );

        let mut additional = direct_cli_path(command);
        additional.elem.push(PathElem {
            name: "unexpected".into(),
            key: Default::default(),
        });
        assert!(
            validate_cli_response_identity(
                &response_with_path(command, None, Some(additional)),
                command,
                target,
            )
            .is_err()
        );
        assert!(
            validate_cli_response_identity(
                &response_with_path(command, None, Some(direct_cli_path(EOS_MAC_COMMAND))),
                command,
                target,
            )
            .is_err()
        );

        let mut duplicate = response_with_path(command, None, Some(direct_cli_path(command)));
        duplicate.notification[0].update.push(Update {
            path: Some(direct_cli_path(command)),
            ..Default::default()
        });
        assert!(validate_cli_response_identity(&duplicate, command, target).is_err());

        let mut delete = response_with_path(command, None, Some(direct_cli_path(command)));
        delete.notification[0].delete.push(direct_cli_path(command));
        assert!(validate_cli_response_identity(&delete, command, target).is_err());

        let mut missing_value = response_with_path(command, None, Some(direct_cli_path(command)));
        missing_value.notification[0].update[0].val = None;
        validate_cli_response_identity(&missing_value, command, target).unwrap();
        assert!(typed_json_value(&missing_value.notification[0].update[0]).is_err());

        let mut unsupported_value =
            response_with_path(command, None, Some(direct_cli_path(command)));
        unsupported_value.notification[0].update[0].val = Some(TypedValue {
            value: Some(crate::proto::gnmi::typed_value::Value::StringVal(
                "not json".into(),
            )),
        });
        assert!(typed_json_value(&unsupported_value.notification[0].update[0]).is_err());
    }

    #[test]
    fn strict_json_and_wrapper_controls_reject_ambiguous_or_wrong_payloads() {
        assert!(strict_json_str(r#"{"a":1,"a":2}"#).is_err());
        assert!(strict_json_str(r#"{"outer":{"a":1,"a":2}}"#).is_err());
        assert!(strict_json_str("{\"a\":").is_err());
        let deep = format!("{}1{}", "[".repeat(300), "]".repeat(300));
        assert!(strict_json_str(&deep).is_err());
        assert!(
            extract_cli_payload(&serde_json::json!({EOS_MAC_COMMAND: {}}), EOS_LLDP_COMMAND,)
                .is_err()
        );
        assert!(
            extract_cli_payload(
                &serde_json::json!({EOS_LLDP_COMMAND: {}, "unexpected": true}),
                EOS_LLDP_COMMAND,
            )
            .is_err()
        );
        assert!(
            extract_cli_payload(
                &serde_json::json!({EOS_LLDP_COMMAND: {"ok": true}}),
                EOS_LLDP_COMMAND,
            )
            .is_ok()
        );
    }

    #[test]
    fn version_platform_admission_matrix_is_fail_closed() {
        assert_eq!(
            validate_version_output(
                r#"{"version":"4.37.0F","modelName":"cEOSLab","mfgName":"Arista"}"#
            )
            .unwrap(),
            "4.37.0F"
        );
        assert!(validate_version_output(r#"{"modelName":"cEOSLab"}"#).is_err());
        assert!(validate_version_output("not json").is_err());
        assert!(
            validate_version_output(r#"{"version":"7.0","modelName":"cisco-xrd"}"#).is_err(),
            "foreign platform with nonempty version must not be admitted"
        );
        assert_eq!(
            validate_version_output(
                r#"{"version":"4.37.0F","modelName":"DCS-7050SX3-48YC8","mfgName":"Arista"}"#
            )
            .unwrap(),
            "4.37.0F",
            "Arista-corroborated physical identity may be admitted without implying hardware qualification"
        );
        assert!(
            validate_version_output(
                r#"{"version":"4.37.0F","modelName":"cEOSLab","mfgName":"OtherVendor"}"#
            )
            .is_err()
        );
        assert!(
            validate_version_output(
                r#"{"version":"4.37.0F","internalVersion":"4.36.0F","modelName":"cEOSLab"}"#
            )
            .is_err(),
            "contradictory release fields fail closed"
        );

        let mut foreign_inventory = gnmi_target("192.0.2.50:6030");
        foreign_inventory.vendor = Some("frr".into());
        foreign_inventory.inventory_platform = Some("frr".into());
        assert!(fixed_manual_cli_batch_authorization(&foreign_inventory, None).is_err());
    }

    #[test]
    fn retained_foreign_or_tampered_typed_fact_is_rejected_without_identifier_disclosure() {
        let observation = observation_with_lldp_failure(false);
        let mut tampered = observation.clone();
        let mut typed: crate::typed_facts::TypedFact =
            serde_json::from_value(tampered.facts[0].clone()).unwrap();
        typed.subject.device_id = "foreign-device".into();
        typed.seal();
        tampered.facts[0] = serde_json::to_value(typed).unwrap();
        let error = validate_observation(&tampered).unwrap_err();
        let text = error.to_string();
        assert!(text.contains("canonical identity"), "{text}");
        assert!(
            !text.contains("foreign-device"),
            "diagnostic leaked foreign identity: {text}"
        );

        let mut wrong_capture = observation.clone();
        wrong_capture.families[0].capture_id = "foreign-capture".into();
        assert!(validate_observation(&wrong_capture).is_err());

        let mut wrong_bytes = observation.clone();
        wrong_bytes.families[0].output_bytes = wrong_bytes.families[0].output_bytes.map(|v| v + 1);
        assert!(validate_observation(&wrong_bytes).is_err());

        let mut wrong_digest = observation.clone();
        wrong_digest.families[0].output_sha256 = Some("0".repeat(64));
        assert!(validate_observation(&wrong_digest).is_err());

        let mut unexpected_kind = observation.clone();
        unexpected_kind
            .facts
            .push(serde_json::json!({"fact_kind":"unexpected.kind"}));
        unexpected_kind.facts_retained += 1;
        assert!(validate_observation(&unexpected_kind).is_err());
    }

    #[tokio::test]
    async fn exact_replay_is_durable_noop_and_contradictory_replay_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eos-l2-replay-test.db");
        let target = test_target();
        let first = observation_at(100, false);
        let store = GraphStore::open(path.to_str().unwrap(), 256 * 1024 * 1024).unwrap();
        persist_observation(&store, &first).await.unwrap();
        let before = latest_attempt_evidence(&store, &target)
            .await
            .unwrap()
            .unwrap();
        persist_observation(&store, &first).await.unwrap();
        let after = latest_attempt_evidence(&store, &target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(before.started_at_ns, after.started_at_ns);
        assert_eq!(before.finished_at_ns, after.finished_at_ns);
        assert_eq!(before.facts_retained, after.facts_retained);

        let mut contradictory = first.clone();
        contradictory.device_address = "192.0.2.99".into();
        let error = persist_observation(&store, &contradictory)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("stale or replayed"), "{error:#}");
    }

    #[tokio::test]
    async fn partial_newer_family_does_not_replace_complete_prior_family() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eos-l2-partial-retention-test.db");
        let target = test_target();
        let first = observation_at(100, false);
        let mut second = observation_at(300, false);
        second.families[0].normalization_outcome = "partial_usable".into();
        second.interpretation_outcome = "partial_usable".into();
        let store = GraphStore::open(path.to_str().unwrap(), 256 * 1024 * 1024).unwrap();
        persist_observation(&store, &first).await.unwrap();
        persist_observation(&store, &second).await.unwrap();
        let retained = latest_observation(&store, &target).await.unwrap();
        let lldp = retained
            .families
            .iter()
            .find(|family| family.feature == EOS_LLDP_FEATURE)
            .unwrap();
        assert_eq!(lldp.capture_id, first.capture_id);
        assert_eq!(
            lldp.retention_basis,
            "prior_complete_retained_after_partial_batch"
        );
        assert_eq!(retained.interpretation_outcome, "complete_usable");
        assert_eq!(
            retained.normalization_report["latest_batch_interpretation_outcome"],
            "partial_usable"
        );
        assert_eq!(
            retained.normalization_report["retained_population_interpretation_outcome"],
            "complete_usable"
        );
    }

    #[tokio::test]
    async fn malformed_first_partial_and_positive_empty_family_retention_are_explicit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eos-l2-retention-matrix-test.db");
        let target = test_target();
        let store = GraphStore::open(path.to_str().unwrap(), 256 * 1024 * 1024).unwrap();

        // A first partially usable family may be retained only with prominent
        // partial provenance; it is not complete population coverage.
        let mut first_partial = observation_at(100, false);
        first_partial.families[0].normalization_outcome = "partial_usable".into();
        first_partial.interpretation_outcome = "partial_usable".into();
        persist_observation(&store, &first_partial).await.unwrap();
        let retained = latest_observation(&store, &target).await.unwrap();
        assert_eq!(
            retained.families[0].retention_basis,
            "latest_batch_partial_first_usable_evidence"
        );
        assert_eq!(retained.interpretation_outcome, "partial_usable");

        // Malformed newer evidence is not withdrawal of the complete prior
        // family population, even when other families advance independently.
        let first_complete = observation_at(200, false);
        persist_observation(&store, &first_complete).await.unwrap();
        let malformed =
            observation_with_custom_outputs_at(300, Some("{\"malformed-lldp\":".into()), None);
        assert_eq!(malformed.families[0].normalization_outcome, "invalid_input");
        assert_eq!(malformed.interpretation_outcome, "partial_usable");
        persist_observation(&store, &malformed).await.unwrap();
        let retained = latest_observation(&store, &target).await.unwrap();
        assert_eq!(retained.families[0].capture_id, first_complete.capture_id);
        assert_eq!(
            retained.families[0].retention_basis,
            "prior_complete_retained_after_unusable_batch"
        );
        assert_eq!(retained.families[2].capture_id, malformed.capture_id);

        // A genuinely complete positive-empty newer family is authoritative
        // within the same scope and may replace a previously populated family.
        let positive_empty = observation_with_custom_outputs_at(
            400,
            None,
            Some(r#"{"sourceDetail":"","vlans":{}}"#.into()),
        );
        assert_eq!(
            positive_empty.families[3].normalization_outcome,
            "genuine_complete_empty"
        );
        assert!(positive_empty.families[3].positive_empty_population);
        persist_observation(&store, &positive_empty).await.unwrap();
        let retained = latest_observation(&store, &target).await.unwrap();
        assert_eq!(retained.families[3].capture_id, positive_empty.capture_id);
        assert!(retained.families[3].positive_empty_population);
        assert_eq!(retained.families[3].facts_retained, 0);
        assert!(
            retained
                .facts
                .iter()
                .all(|fact| fact["fact_kind"] != "vlan.bridge_domain"),
            "positive-empty replacement must remove the previous VLAN entity population"
        );
    }

    #[tokio::test]
    async fn coherent_bundle_rejects_incomplete_or_foreign_lifecycle_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eos-l2-coherent-test.db");
        let target = test_target();
        let first = observation_at(100, false);
        let store = GraphStore::open(path.to_str().unwrap(), 256 * 1024 * 1024).unwrap();
        persist_observation(&store, &first).await.unwrap();
        let bundle = latest_retained_bundle(&store, &target).await.unwrap();
        assert!(bundle.observation.is_some());
        assert!(bundle.latest_attempt.is_some());
        assert!(bundle.acquisition.is_some());

        let device_id = crate::registry::device_identity_key(&target);
        let attempt_key = latest_attempt_id(&device_id, "default");
        let state_key = acquisition_state_id(&device_id, "default");
        let original_attempt = latest_attempt_evidence(&store, &target)
            .await
            .unwrap()
            .unwrap();
        let original_state = bundle.acquisition.clone().unwrap();
        let foreign_attempt = EosL2AcquisitionAttempt {
            device_id: "foreign-device".into(),
            ..original_attempt.clone()
        };
        store
            .upsert_config_item(config_item(
                attempt_key.clone(),
                EOS_L2_ATTEMPT_CLASS,
                &device_id,
                serde_json::to_string(&foreign_attempt).unwrap(),
            ))
            .await
            .unwrap();
        assert!(latest_retained_bundle(&store, &target).await.is_err());

        store
            .upsert_config_item(config_item(
                attempt_key,
                EOS_L2_ATTEMPT_CLASS,
                &device_id,
                serde_json::to_string(&original_attempt).unwrap(),
            ))
            .await
            .unwrap();
        let foreign_state = EosL2AcquisitionState {
            device_id: "foreign-device".into(),
            ..original_state
        };
        store
            .upsert_config_item(config_item(
                state_key,
                EOS_L2_ACQUISITION_CLASS,
                &device_id,
                serde_json::to_string(&foreign_state).unwrap(),
            ))
            .await
            .unwrap();
        assert!(latest_retained_bundle(&store, &target).await.is_err());
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn coherent_retrieval_during_publication_never_composes_mixed_revisions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eos-l2-coherent-concurrency-test.db");
        let target = test_target();
        let first = observation_at(100, false);
        let store = Arc::new(GraphStore::open(path.to_str().unwrap(), 256 * 1024 * 1024).unwrap());
        persist_observation(&store, &first).await.unwrap();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let writer = {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            tokio::spawn(async move {
                barrier.wait().await;
                for started in [200_u64, 300, 400, 500, 600] {
                    persist_observation(&store, &observation_at(started, false))
                        .await
                        .unwrap();
                }
            })
        };
        barrier.wait().await;
        let mut coherent_reads = 0usize;
        for _ in 0..32 {
            let bundle = latest_retained_bundle(&store, &target)
                .await
                .expect("every concurrent retrieval must be one coherent validated storage view");
            if let (Some(observation), Some(attempt), Some(state)) = (
                bundle.observation.as_ref(),
                bundle.latest_attempt.as_ref(),
                bundle.acquisition.as_ref(),
            ) {
                assert_eq!(attempt.started_at_ns, state.last_attempt_started_at_ns);
                assert_eq!(attempt.finished_at_ns, state.last_attempt_finished_at_ns);
                assert_eq!(attempt.outcome, state.last_attempt_outcome);
                assert_eq!(
                    observation.started_at_ns, attempt.started_at_ns,
                    "successful publication must keep the usable observation and latest attempt in one revision"
                );
                coherent_reads += 1;
            }
        }
        writer.await.expect("serialized writer");
        assert!(coherent_reads > 0);
        let final_bundle = latest_retained_bundle(&store, &target).await.unwrap();
        assert_eq!(
            final_bundle.latest_attempt.unwrap().started_at_ns,
            600,
            "final serialized publication must be visible after the writer completes"
        );
    }

    #[test]
    fn fixed_batch_authorization_matrix_is_exact_and_fail_closed() {
        let mut target = test_target();
        assert!(fixed_manual_cli_batch_authorization(&target, None).is_ok());

        target.acquisition = crate::config::AcquisitionMode::Disabled;
        assert!(fixed_manual_cli_batch_authorization(&target, None).is_err());

        target.acquisition = crate::config::AcquisitionMode::Explicit;
        target.selected_paths.clear();
        assert!(fixed_manual_cli_batch_authorization(&target, None).is_err());

        let exact = [
            EOS_VERSION_COMMAND,
            EOS_LLDP_COMMAND,
            EOS_ARPND_COMMAND,
            EOS_MAC_COMMAND,
            EOS_VLAN_COMMAND,
        ]
        .into_iter()
        .map(eos_cli_selected_path)
        .collect::<Vec<_>>();
        target.selected_paths = exact.clone();
        assert!(fixed_manual_cli_batch_authorization(&target, None).is_ok());
        assert_eq!(
            fixed_cli_batch_authorization_witnesses(&exact)
                .unwrap()
                .len(),
            5
        );

        target.selected_paths = exact[..4].to_vec();
        assert!(fixed_manual_cli_batch_authorization(&target, None).is_err());

        target.selected_paths = exact.clone();
        target.selected_paths[0].path = "/show version[strict=true]".into();
        assert!(fixed_manual_cli_batch_authorization(&target, None).is_err());

        target.selected_paths = exact.clone();
        target.selected_paths[0].path = "/show version[".into();
        assert!(fixed_manual_cli_batch_authorization(&target, None).is_err());

        target.selected_paths = exact;
        target.inventory_platform = Some("cisco.iosxe".into());
        assert!(fixed_manual_cli_batch_authorization(&target, None).is_err());
    }

    #[test]
    fn nanosecond_timestamps_serialize_as_lossless_decimal_strings() {
        let mut observation = observation_with_lldp_failure(false);
        observation.started_at_ns = 9_007_199_254_740_993;
        observation.completed_at_ns = 9_007_199_254_740_994;
        observation.inventory_revision_ns = 9_007_199_254_740_995;
        observation.commands[0].started_at_ns = 9_007_199_254_740_993;
        observation.commands[0].completed_at_ns = 9_007_199_254_740_994;
        observation.families[0].observed_at_ns = 9_007_199_254_740_994;

        let encoded = serde_json::to_value(&observation).unwrap();
        assert_eq!(
            encoded["started_at_ns"],
            serde_json::json!("9007199254740993")
        );
        assert_eq!(
            encoded["inventory_revision_ns"],
            serde_json::json!("9007199254740995")
        );
        assert_eq!(
            encoded["commands"][0]["completed_at_ns"],
            serde_json::json!("9007199254740994")
        );
        assert_eq!(
            encoded["families"][0]["observed_at_ns"],
            serde_json::json!("9007199254740994")
        );
        let decoded: EosL2Observation = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.started_at_ns, 9_007_199_254_740_993);
        assert_eq!(decoded.inventory_revision_ns, 9_007_199_254_740_995);

        let attempt = attempt_from_observation(&observation, None, None);
        let encoded_attempt = serde_json::to_value(&attempt).unwrap();
        assert_eq!(
            encoded_attempt["started_at_ns"],
            serde_json::json!("9007199254740993")
        );
        let decoded_attempt: EosL2AcquisitionAttempt =
            serde_json::from_value(encoded_attempt).unwrap();
        assert_eq!(decoded_attempt.started_at_ns, 9_007_199_254_740_993);
    }
}
