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
use crate::lldp_normalizer::{LldpObservation, LldpStructuredSource, normalize_lldp_neighbors};
use crate::neighbor_normalizer::{
    ArpndObservation, ArpndSourceProfile, MacObservation, MacSourceProfile, normalize_arpnd,
    normalize_mac,
};
use crate::proto::gnmi::g_nmi_client::GNmiClient;
use crate::proto::gnmi::{Encoding, GetRequest, Path, PathElem, typed_value};
use crate::vlan_normalizer::{VlanObservation, VlanSourceProfile, normalize_vlan};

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
    pub started_at_ns: u64,
    pub completed_at_ns: u64,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default)]
    pub output_bytes: Option<usize>,
    #[serde(default)]
    pub output_sha256: Option<String>,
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
    pub observed_at: String,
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
    pub started_at_ns: u64,
    pub completed_at: String,
    pub completed_at_ns: u64,
    pub atomic_snapshot: bool,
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

fn extract_cli_payload(value: &Value, command: &str) -> Result<Value> {
    if let Some(obj) = value.as_object()
        && obj.len() == 1
        && let Some(inner) = obj.get(command)
    {
        return Ok(inner.clone());
    }
    Ok(value.clone())
}

fn typed_json_value(update: &crate::proto::gnmi::Update) -> Result<Value> {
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
    Ok(serde_json::from_slice(bytes).context("gNMI CLI JSON value is malformed")?)
}

async fn get_cli_command(
    client: &mut GNmiClient<tonic::transport::Channel>,
    command: &str,
    username: Option<&str>,
    password: Option<&str>,
    deadline: Instant,
) -> Result<String> {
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
    let response = tokio::time::timeout(timeout, client.get(request))
        .await
        .with_context(|| format!("fixed EOS CLI-origin GET timed out for {command}"))?
        .with_context(|| format!("fixed EOS CLI-origin GET failed for {command}"))?
        .into_inner();
    let mut matches = Vec::new();
    for notification in &response.notification {
        for update in &notification.update {
            let name_matches = update
                .path
                .as_ref()
                .and_then(|path| path.elem.last())
                .is_some_and(|elem| elem.name == command || elem.name == format!("/{command}"));
            if name_matches {
                matches.push(typed_json_value(update)?);
            }
        }
    }
    if matches.len() != 1 {
        bail!(
            "fixed EOS CLI-origin GET returned {} matching values for {}",
            matches.len(),
            command
        )
    }
    let payload = extract_cli_payload(&matches[0], command)?;
    let encoded = serde_json::to_string(&payload)?;
    if encoded.len() > MAX_OUTPUT_BYTES {
        bail!("fixed EOS CLI payload exceeds bounded capture size")
    }
    Ok(encoded)
}

fn auth_request_with_metadata<T>(
    req: tonic::Request<T>,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<tonic::Request<T>> {
    crate::model_driven_acquisition::auth_request(req, username, password)
}

async fn capture_commands(req: &EosL2CaptureRequest) -> Result<Vec<EosCommandCapture>> {
    if let Some(cancel) = req.cancellation.as_ref()
        && *cancel.borrow()
    {
        bail!("EOS L2 acquisition cancelled before transport connection")
    }
    let batch_started = Instant::now();
    let deadline = batch_started + BATCH_DEADLINE;
    let channel = crate::model_driven_acquisition::connect_channel(
        &req.conn_security,
        &req.target.address,
        PER_GET_TIMEOUT,
    )
    .await?;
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
            break;
        }
        let started_at_ns = now_ns();
        let started_at = rfc3339_now();
        let result = get_cli_command(
            &mut client,
            command,
            req.username.as_deref(),
            req.password.as_deref(),
            deadline,
        )
        .await;
        let completed_at_ns = now_ns();
        let completed_at = rfc3339_now();
        let (outcome, output, detail, output_bytes, output_sha256) = match result {
            Ok(output) => {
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
                    )
                } else {
                    (
                        "complete".to_string(),
                        Some(output),
                        None,
                        Some(bytes),
                        Some(sha256),
                    )
                }
            }
            Err(error) => {
                let text = error.to_string();
                let outcome = if text.contains("deadline exhausted") {
                    "not_attempted"
                } else if text.contains("timed out") {
                    "timed_out"
                } else if text.contains("UNIMPLEMENTED") || text.contains("not supported") {
                    "unsupported"
                } else {
                    "failed"
                };
                (
                    outcome.to_string(),
                    None,
                    Some(text.chars().take(240).collect()),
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
            output,
        });
        if batch_output_budget_exhausted
            || (key == "version" && captures.last().is_some_and(|c| c.outcome != "complete"))
        {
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
    let version_json: Value = serde_json::from_str(version_output)
        .context("mandatory EOS version output is malformed JSON")?;
    let release_raw = version_json
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .context("mandatory EOS version output lacks release identity")?
        .to_string();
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
    let lldp_outcome = outcome_from_parts(
        lldp_cmd.capture_outcome(),
        lldp_positive_empty,
        lldp_entities,
        lldp_run.report.invalid_records,
        lldp_run.report.output_facts_omitted,
        lldp_run.report.facts_rejected,
        lldp_run.report.context_error.is_some(),
    );
    let (lldp_retained, lldp_omitted) = cap_facts(&lldp_run.facts);
    retention_truncated |= lldp_omitted > 0;
    emitted_total += lldp_run.facts.len();
    retained_total += lldp_retained.len();
    all_facts.extend(serialize_facts(&lldp_retained)?);
    families.push(EosFamilyResult {
        feature: EOS_LLDP_FEATURE.into(),
        fact_kind: "lldp.neighbor".into(),
        command_key: "lldp".into(),
        capture_id: capture_id.clone(),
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
        facts_emitted: lldp_run.facts.len(),
        facts_retained: lldp_retained.len(),
        facts_omitted_by_retention: lldp_omitted,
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
        arp_run.report.input_records_omitted + arp_run.report.output_facts_omitted,
        arp_run.report.facts_rejected,
        arp_run.report.refusal_reason.is_some(),
    );
    let (arp_retained, arp_omitted) = cap_facts(&arp_run.facts);
    retention_truncated |= arp_omitted > 0;
    emitted_total += arp_run.facts.len();
    retained_total += arp_retained.len();
    all_facts.extend(serialize_facts(&arp_retained)?);
    families.push(EosFamilyResult {
        feature: EOS_ARPND_FEATURE.into(),
        fact_kind: "arpnd.neighbor".into(),
        command_key: "arpnd".into(),
        capture_id: capture_id.clone(),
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
        facts_emitted: arp_run.facts.len(),
        facts_retained: arp_retained.len(),
        facts_omitted_by_retention: arp_omitted,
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
        mac_run.report.input_records_omitted + mac_run.report.output_facts_omitted,
        mac_run.report.facts_rejected,
        mac_run.report.refusal_reason.is_some(),
    );
    let (mac_retained, mac_omitted) = cap_facts(&mac_run.facts);
    retention_truncated |= mac_omitted > 0;
    emitted_total += mac_run.facts.len();
    retained_total += mac_retained.len();
    all_facts.extend(serialize_facts(&mac_retained)?);
    families.push(EosFamilyResult {
        feature: EOS_MAC_FEATURE.into(),
        fact_kind: "mac.forwarding".into(),
        command_key: "mac".into(),
        capture_id: capture_id.clone(),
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
        facts_emitted: mac_run.facts.len(),
        facts_retained: mac_retained.len(),
        facts_omitted_by_retention: mac_omitted,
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
        vlan_run.report.input_records_omitted + vlan_run.report.output_facts_omitted,
        vlan_run.report.facts_rejected,
        vlan_run.report.refusal_reason.is_some(),
    );
    let (vlan_retained, vlan_omitted) = cap_facts(&vlan_run.facts);
    retention_truncated |= vlan_omitted > 0;
    emitted_total += vlan_run.facts.len();
    retained_total += vlan_retained.len();
    all_facts.extend(serialize_facts(&vlan_retained)?);
    families.push(EosFamilyResult {
        feature: EOS_VLAN_FEATURE.into(),
        fact_kind: "vlan.bridge_domain".into(),
        command_key: "vlan".into(),
        capture_id: capture_id.clone(),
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
        facts_emitted: vlan_run.facts.len(),
        facts_retained: vlan_retained.len(),
        facts_omitted_by_retention: vlan_omitted,
        report: serde_json::to_value(&vlan_run.report)?,
        coverage: Some(serde_json::to_value(&vlan_run.coverage)?),
    });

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
        "feature_families": families,
        "facts_emitted": emitted_total,
        "facts_retained": retained_total,
        "fact_retention_truncated": retention_truncated,
        "release_identity_source": EOS_VERSION_COMMAND,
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
    {
        bail!("EOS L2 observation metadata is internally inconsistent")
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
            {
                bail!("EOS L2 command output accounting or digest is inconsistent for {key}")
            }
        } else if capture.output.is_some() {
            bail!("EOS L2 unsuccessful command carries contradictory successful output for {key}")
        }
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
        ) {
            bail!("EOS L2 family normalization outcome is outside the contract for {feature}")
        }
        if !usable_family(family) && family.facts_retained != 0 {
            bail!("unusable EOS L2 family contributes contradictory typed facts for {feature}")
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
    }
    Ok(())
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
        if usable_family(family) {
            merged_facts.extend(facts_for_kind(&candidate.facts, &family.fact_kind));
            merged_families.push(family.clone());
        } else if let Some(prior_family) =
            prior_family.filter(|prior_family| usable_family(prior_family))
        {
            merged_facts.extend(facts_for_kind(
                prior
                    .expect("prior family implies prior observation")
                    .facts
                    .as_slice(),
                &prior_family.fact_kind,
            ));
            merged_families.push(prior_family.clone());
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
    merged.normalization_report["feature_families"] = serde_json::to_value(&merged.families)?;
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
    pub started_at_ns: u64,
    pub finished_at_ns: u64,
    pub outcome: String,
    pub failure_class: Option<String>,
    pub failure_detail: Option<String>,
    pub interpretation_outcome: Option<String>,
    pub capture_id: Option<String>,
    pub observation_id: Option<String>,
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
    pub updated_at_ns: u64,
    pub last_attempt_started_at_ns: u64,
    pub last_attempt_finished_at_ns: u64,
    pub last_attempt_outcome: String,
    pub last_failure_class: Option<String>,
    pub last_failure_detail: Option<String>,
    pub consecutive_failures: u32,
    pub last_successful_observation_id: Option<String>,
    pub last_successful_capture_started_at_ns: Option<u64>,
    pub last_interpretation_outcome: Option<String>,
    pub families: Vec<EosFamilyResult>,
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
        families: observation.families.clone(),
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
    for feature in [
        EOS_LLDP_FEATURE,
        EOS_ARPND_FEATURE,
        EOS_MAC_FEATURE,
        EOS_VLAN_FEATURE,
    ] {
        if families
            .iter()
            .filter(|family| family.feature == feature)
            .count()
            > 1
        {
            bail!("{what} duplicated fixed family lifecycle state for {feature}")
        }
    }
    if families.iter().any(|family| {
        ![
            EOS_LLDP_FEATURE,
            EOS_ARPND_FEATURE,
            EOS_MAC_FEATURE,
            EOS_VLAN_FEATURE,
        ]
        .contains(&family.feature.as_str())
    }) {
        bail!("{what} carries evidence outside the fixed EOS family contract")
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
        state.families = attempt.families.clone();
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
            let prior_observation: Option<EosL2Observation> = decode_item(
                existing.get(&observation_key).cloned().flatten(),
                EOS_L2_OBSERVATION_CLASS,
                "EOS L2 shadow evidence",
            )?;
            let prior_attempt: Option<EosL2AcquisitionAttempt> = decode_item(
                existing.get(&attempt_key).cloned().flatten(),
                EOS_L2_ATTEMPT_CLASS,
                "EOS L2 latest-attempt evidence",
            )?;
            let prior_state: Option<EosL2AcquisitionState> = decode_item(
                existing.get(&state_key).cloned().flatten(),
                EOS_L2_ACQUISITION_CLASS,
                "EOS L2 acquisition state",
            )?;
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
            writes.push(config_item(
                attempt_key.clone(),
                EOS_L2_ATTEMPT_CLASS,
                &attempt.device_id,
                serde_json::to_string(&attempt)?,
            ));
            let state = merge_state(prior_state, &attempt);
            writes.push(config_item(
                state_key.clone(),
                EOS_L2_ACQUISITION_CLASS,
                &state.device_id,
                serde_json::to_string(&state)?,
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

pub async fn acquisition_state(
    store: &GraphStore,
    target: &TargetConfig,
) -> Result<Option<EosL2AcquisitionState>> {
    let device_id = crate::registry::device_identity_key(target);
    let id = acquisition_state_id(&device_id, "default");
    let state: Option<EosL2AcquisitionState> = decode_item(
        store.get_config_item(&id).await?,
        EOS_L2_ACQUISITION_CLASS,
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
    let attempt: Option<EosL2AcquisitionAttempt> = decode_item(
        store.get_config_item(&id).await?,
        EOS_L2_ATTEMPT_CLASS,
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
    let observation: EosL2Observation = decode_item(
        store.get_config_item(&id).await?,
        EOS_L2_OBSERVATION_CLASS,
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
            output_sha256,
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

    struct ControlledEosGnmi {
        requests: Arc<StdMutex<Vec<(GetRequest, Option<String>, Option<String>)>>>,
        fail_commands: Vec<String>,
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
            let payload = cli_payload(&command);
            Ok(Response::new(GetResponse {
                notification: vec![Notification {
                    update: vec![Update {
                        path: Some(path.clone()),
                        val: Some(TypedValue {
                            value: Some(crate::proto::gnmi::typed_value::Value::JsonIetfVal(
                                payload.into_bytes(),
                            )),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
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
        let requests = Arc::new(StdMutex::new(Vec::new()));
        let service = ControlledEosGnmi {
            requests: Arc::clone(&requests),
            fail_commands,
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
        assert!(observation.facts.iter().all(
            |fact| fact["fact_kind"] != "lldp.neighbor" || fact["subject"]["entity"].is_null()
        ));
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

    #[tokio::test]
    async fn durable_persistence_survives_restart_and_rejects_stale_replay() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eos-l2-test.db");
        let target = test_target();
        let mut observation = observation_with_lldp_failure(false);
        observation.started_at_ns = 100;
        observation.completed_at_ns = 200;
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
            let mut replay = observation.clone();
            replay.started_at_ns = 99;
            replay.completed_at_ns = 199;
            let error = persist_observation(&store, &replay).await.unwrap_err();
            assert!(error.to_string().contains("stale or replayed"));
        }
    }

    #[tokio::test]
    async fn newer_failed_lldp_family_preserves_prior_usable_lldp_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eos-l2-family-test.db");
        let target = test_target();
        let mut first = observation_with_lldp_failure(false);
        first.started_at_ns = 100;
        first.completed_at_ns = 200;
        let mut second = observation_with_lldp_failure(true);
        second.started_at_ns = 300;
        second.completed_at_ns = 400;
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
}
