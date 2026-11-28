//! Inventory-bound persistence for normalized IGP shadow evidence.
//!
//! One ConfigItem stores one acquisition batch per canonical device/profile.
//! Family lifecycle remains independent inside that batch: a failed or malformed
//! family updates only its latest-attempt evidence and never erases unrelated
//! last-good retained evidence. This is retained shadow evidence, not an
//! authoritative routing database or forwarding projection.

use crate::{
    enrichment::native_routing::{
        AcquisitionOrderDecision, NATIVE_ROUTING_DEFAULT_NAMESPACE, NATIVE_ROUTING_IDENTITY_SCOPE,
        acquisition_order_decision, canonical_device_id, validate_acquisition_interval,
    },
    graph::{ConfigItemRecord, GraphStore},
    igp::{
        IgpAdjacencyEvidence, IgpCaptureNormalization, IgpFamilyNormalizationSummary,
        LinkStateEvidence,
    },
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const IGP_FRR_ACQUISITION_PROFILE: &str = "frr.fixed-readonly-igp-operational-v1";
pub const IGP_OBSERVATION_CONFIG_CLASS: &str = "igp_observation";
pub const MAX_STORED_IGP_OBSERVATION_BYTES: usize = 24 * 1024 * 1024;
pub const MAX_STORED_IGP_FAMILY_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IgpEvidenceIdentity {
    pub canonical_device_id: String,
    pub identity_scope: String,
    pub network_namespace: String,
    pub acquisition_profile: String,
    pub source_provenance: String,
    pub capture_id: String,
}

impl IgpEvidenceIdentity {
    pub fn new(
        target: &crate::config::TargetConfig,
        acquisition_profile: &str,
        source_provenance: &str,
        capture_started_at_ns: i64,
        acquisition_address: &str,
    ) -> Self {
        let canonical_device_id = canonical_device_id(target);
        let capture_material = format!(
            "bonsai.igp.capture.v1\0{canonical_device_id}\0{acquisition_profile}\0{capture_started_at_ns}\0{acquisition_address}"
        );
        Self {
            canonical_device_id,
            identity_scope: NATIVE_ROUTING_IDENTITY_SCOPE.into(),
            network_namespace: NATIVE_ROUTING_DEFAULT_NAMESPACE.into(),
            acquisition_profile: acquisition_profile.into(),
            source_provenance: source_provenance.into(),
            capture_id: format!(
                "igp-capture-{}",
                hex::encode(Sha256::digest(capture_material.as_bytes()))
            ),
        }
    }

    pub fn query(target: &crate::config::TargetConfig, acquisition_profile: &str) -> Self {
        Self {
            canonical_device_id: canonical_device_id(target),
            identity_scope: NATIVE_ROUTING_IDENTITY_SCOPE.into(),
            network_namespace: NATIVE_ROUTING_DEFAULT_NAMESPACE.into(),
            acquisition_profile: acquisition_profile.into(),
            source_provenance: "current-query-scope".into(),
            capture_id: "current-query-scope".into(),
        }
    }
}

fn valid_component(value: &str, max: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= max
        && !value.chars().any(|c| c.is_control() || c == '\0')
}

pub fn validate_identity(identity: &IgpEvidenceIdentity) -> Result<()> {
    if identity.identity_scope != NATIVE_ROUTING_IDENTITY_SCOPE {
        bail!("IGP identity scope is not the approved inventory scope")
    }
    if identity.network_namespace != NATIVE_ROUTING_DEFAULT_NAMESPACE {
        bail!("unsupported IGP network namespace")
    }
    if identity.acquisition_profile != IGP_FRR_ACQUISITION_PROFILE {
        bail!("IGP acquisition profile is not approved")
    }
    if !valid_component(&identity.canonical_device_id, 512)
        || !valid_component(&identity.capture_id, 160)
        || !valid_component(&identity.source_provenance, 128)
    {
        bail!("IGP canonical/capture/provenance identity is malformed")
    }
    Ok(())
}

pub fn observation_identity_key(identity: &IgpEvidenceIdentity) -> String {
    let material = format!(
        "bonsai.igp.observation.v1\0{}\0{}\0{}\0{}",
        identity.canonical_device_id,
        identity.identity_scope,
        identity.network_namespace,
        identity.acquisition_profile
    );
    format!(
        "igp-observation-{}",
        hex::encode(Sha256::digest(material.as_bytes()))
    )
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredIgpFamilySnapshot {
    pub family: String,
    pub command: String,
    pub summary: IgpFamilyNormalizationSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adjacencies: Vec<IgpAdjacencyEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub link_state_entries: Vec<LinkStateEvidence>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredIgpObservation {
    pub identity: IgpEvidenceIdentity,
    pub batch_identity: String,
    pub acquisition_started_at_ns: i64,
    pub acquisition_completed_at_ns: i64,
    /// Ingestion is local processing metadata, never source observation time.
    pub ingested_at_ns: i64,
    pub software_release: Option<String>,
    pub envelope_sha256: String,
    #[serde(default)]
    pub families: std::collections::BTreeMap<String, StoredIgpFamilySnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

fn semantic_json(observation: &StoredIgpObservation) -> serde_json::Value {
    let mut value = serde_json::to_value(observation).expect("serialize IGP observation");
    if let Some(object) = value.as_object_mut() {
        object.remove("ingested_at_ns");
    }
    value
}

fn validate_stored_observation(observation: &StoredIgpObservation) -> Result<()> {
    validate_identity(&observation.identity)?;
    validate_acquisition_interval(
        "IGP evidence",
        observation.acquisition_started_at_ns,
        None,
        observation.acquisition_completed_at_ns,
        Some(observation.ingested_at_ns),
    )?;
    if !valid_component(&observation.batch_identity, 512)
        || observation.envelope_sha256.len() != 64
        || !observation
            .envelope_sha256
            .chars()
            .all(|c| c.is_ascii_hexdigit())
    {
        bail!("IGP batch or envelope identity is malformed")
    }
    if observation.families.len() > 4 {
        bail!("IGP observation exceeds fixed family boundary")
    }
    for (family, snapshot) in &observation.families {
        if family != &snapshot.family
            || !matches!(
                family.as_str(),
                "ospf_neighbors" | "ospf_lsdb" | "isis_neighbors" | "isis_lsdb"
            )
        {
            bail!("IGP family storage identity mismatch")
        }
        if snapshot.adjacencies.len() > MAX_STORED_IGP_FAMILY_ENTRIES
            || snapshot.link_state_entries.len() > MAX_STORED_IGP_FAMILY_ENTRIES
        {
            bail!("IGP retained family population exceeds bounded admission envelope")
        }
        if !snapshot.adjacencies.is_empty() && !snapshot.link_state_entries.is_empty() {
            bail!("IGP family cannot mix adjacency and LSDB entries")
        }
    }
    if serde_json::to_vec(observation)?.len() > MAX_STORED_IGP_OBSERVATION_BYTES {
        bail!("IGP retained observation exceeds bounded storage envelope")
    }
    Ok(())
}

fn family_retained(snapshot: &StoredIgpFamilySnapshot) -> bool {
    snapshot.summary.outcome == "complete"
        || snapshot.summary.positive_empty_population
        || snapshot.summary.scope_absent_or_inactive
}

fn merge_family(
    family: &str,
    prior: Option<&StoredIgpFamilySnapshot>,
    candidate: Option<&StoredIgpFamilySnapshot>,
) -> Option<StoredIgpFamilySnapshot> {
    match (prior, candidate) {
        (None, None) => None,
        (Some(prior), None) => Some(prior.clone()),
        (None, Some(candidate)) => {
            if family_retained(candidate) || candidate.link_state_entries.is_empty() {
                Some(candidate.clone())
            } else {
                Some(candidate.clone())
            }
        }
        (Some(prior), Some(candidate)) => {
            let mut merged = candidate.clone();
            // Independent failure/malformed interpretation is latest-attempt
            // evidence only. Preserve the last usable normalized population.
            if !family_retained(candidate) && family_retained(prior) {
                merged.adjacencies = prior.adjacencies.clone();
                merged.link_state_entries = prior.link_state_entries.clone();
                merged.summary.positive_empty_population = false;
            }
            let _ = family;
            Some(merged)
        }
    }
}

fn merge_observations(
    prior: &StoredIgpObservation,
    candidate: &StoredIgpObservation,
) -> StoredIgpObservation {
    let mut merged = candidate.clone();
    for family in ["ospf_neighbors", "ospf_lsdb", "isis_neighbors", "isis_lsdb"] {
        let value = merge_family(
            family,
            prior.families.get(family),
            candidate.families.get(family),
        );
        if let Some(value) = value {
            merged.families.insert(family.into(), value);
        }
    }
    merged
}

/// Build the production-shaped stored observation from one admitted normalized
/// capture. This function is shared by live collection, qualified replay and
/// integration controls so persistence semantics cannot diverge.
pub fn observation_from_normalization(
    identity: IgpEvidenceIdentity,
    batch_identity: String,
    acquisition_started_at_ns: i64,
    acquisition_completed_at_ns: i64,
    ingested_at_ns: i64,
    software_release: Option<String>,
    envelope_sha256: String,
    normalization: &IgpCaptureNormalization,
) -> Result<StoredIgpObservation> {
    let mut families = std::collections::BTreeMap::new();
    for summary in &normalization.families {
        let mut snapshot = StoredIgpFamilySnapshot {
            family: summary.family.clone(),
            command: summary.command.clone(),
            summary: summary.clone(),
            adjacencies: Vec::new(),
            link_state_entries: Vec::new(),
        };
        match summary.family.as_str() {
            "ospf_neighbors" | "isis_neighbors" => {
                if family_retained(&snapshot) {
                    snapshot.adjacencies = normalization
                        .adjacencies
                        .iter()
                        .filter(|entry| entry.provenance.command == summary.command)
                        .cloned()
                        .collect();
                }
            }
            "ospf_lsdb" | "isis_lsdb" => {
                if family_retained(&snapshot) {
                    snapshot.link_state_entries = normalization
                        .link_state_entries
                        .iter()
                        .filter(|entry| entry.provenance.command == summary.command)
                        .cloned()
                        .collect();
                }
            }
            _ => bail!("unapproved IGP family in normalization result"),
        }
        families.insert(summary.family.clone(), snapshot);
    }
    let observation = StoredIgpObservation {
        identity,
        batch_identity,
        acquisition_started_at_ns,
        acquisition_completed_at_ns,
        ingested_at_ns,
        software_release,
        envelope_sha256,
        families,
        diagnostics: normalization.diagnostics.clone(),
    };
    validate_stored_observation(&observation)?;
    Ok(observation)
}

pub async fn persist_observation(
    store: &GraphStore,
    observation: &StoredIgpObservation,
) -> Result<String> {
    validate_stored_observation(observation)?;
    let id = observation_identity_key(&observation.identity);
    let write_id = id.clone();
    let candidate = observation.clone();
    let candidate_semantic = semantic_json(&candidate);
    let candidate_started = candidate.acquisition_started_at_ns;
    let name = candidate.identity.canonical_device_id.clone();
    store
        .compare_write_config_items(vec![id.clone()], move |existing| {
            let final_observation = if let Some(Some(prior)) = existing.get(&write_id) {
                if prior.config_class != IGP_OBSERVATION_CONFIG_CLASS {
                    bail!("IGP persistence storage-class collision")
                }
                let prior_observation: StoredIgpObservation =
                    serde_json::from_str(&prior.content_json)
                        .context("invalid prior IGP observation")?;
                validate_stored_observation(&prior_observation)?;
                if prior_observation.batch_identity == candidate.batch_identity
                    && prior_observation.envelope_sha256 == candidate.envelope_sha256
                    && prior_observation.acquisition_started_at_ns == candidate_started
                {
                    // Identical batch identity and envelope digest describe the
                    // same acquisition evidence; reprocessing is a deterministic
                    // no-op even though the stored record may already merge
                    // last-good family populations. Metadata that cannot differ
                    // for one genuine envelope is still compared fail-closed.
                    if prior_observation.software_release == candidate.software_release {
                        return Ok((Vec::new(), ()));
                    }
                    bail!("equal-position conflicting IGP observation rejected")
                }
                match acquisition_order_decision(
                    Some((
                        prior_observation.acquisition_started_at_ns,
                        &semantic_json(&prior_observation),
                    )),
                    candidate_started,
                    &candidate_semantic,
                ) {
                    AcquisitionOrderDecision::RejectOlder => {
                        bail!("older-start IGP acquisition cannot overwrite newer evidence")
                    }
                    AcquisitionOrderDecision::EqualPositionConflict => {
                        bail!("equal-position conflicting IGP observation rejected")
                    }
                    AcquisitionOrderDecision::ExactReplay => return Ok((Vec::new(), ())),
                    AcquisitionOrderDecision::AcceptNewer => {
                        merge_observations(&prior_observation, &candidate)
                    }
                }
            } else {
                candidate.clone()
            };
            validate_stored_observation(&final_observation)?;
            let final_json = serde_json::to_string(&final_observation)?;
            Ok((
                vec![ConfigItemRecord {
                    id: write_id.clone(),
                    config_class: IGP_OBSERVATION_CONFIG_CLASS.into(),
                    vendor: "frr".into(),
                    name,
                    version: "1".into(),
                    content_json: final_json,
                    enabled: true,
                    created_by: "igp-collector".into(),
                }],
                (),
            ))
        })
        .await?;
    Ok(id)
}

pub async fn read_observation(
    store: &GraphStore,
    identity: &IgpEvidenceIdentity,
) -> Result<StoredIgpObservation> {
    validate_identity(identity)?;
    let id = observation_identity_key(identity);
    let item = store
        .get_config_item(&id)
        .await?
        .filter(|item| item.enabled)
        .context("igp_evidence_unavailable: collect registered device state first")?;
    if item.config_class != IGP_OBSERVATION_CONFIG_CLASS {
        bail!("IGP storage-class mismatch")
    }
    let observation: StoredIgpObservation = serde_json::from_str(&item.content_json)?;
    validate_stored_observation(&observation)?;
    if observation.identity.canonical_device_id != identity.canonical_device_id
        || observation.identity.network_namespace != identity.network_namespace
        || observation.identity.acquisition_profile != identity.acquisition_profile
    {
        bail!("IGP observation canonical identity mismatch")
    }
    Ok(observation)
}

use crate::credentials::ResolvedCredential;
use crate::enrichment::frr_interfaces::{NativeCaptureAdmission, run_capture_helper_bounded};
use crate::igp::{
    FRR_ISIS_LSDB_COMMAND, FRR_ISIS_NEIGHBOR_COMMAND, FRR_OSPF_LSDB_COMMAND,
    FRR_OSPF_NEIGHBOR_COMMAND, IgpCaptureAdmission, IgpCaptureContext,
    parse_frr_igp_capture_envelope_admitted,
};
use std::path::Path;

const CAPTURE_DEADLINE_SECS: u64 = 45;
const HELPER_BATCH_DEADLINE_SECS: u64 = 40;

pub fn approved_igp_families() -> std::collections::BTreeSet<String> {
    ["ospf_neighbors", "ospf_lsdb", "isis_neighbors", "isis_lsdb"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

/// Production-shaped live acquisition: verified-SSH fixed read-only capture,
/// trusted admission validation, shared normalization, then a stored
/// observation ready for the transactional persistence boundary. The helper
/// connection itself is the host-key trust enforcement point (paramiko
/// RejectPolicy against the explicitly pinned known-hosts database); the
/// envelope-reported fingerprint is corroborating evidence validated for
/// structure and endpoint consistency by the admission boundary.
pub async fn collect_normalize_frr_igp(
    target: &crate::config::TargetConfig,
    credentials: &ResolvedCredential,
    known_hosts: Option<&Path>,
    collector_id: &str,
    admission: &NativeCaptureAdmission,
) -> Result<StoredIgpObservation> {
    if crate::platform_registry::resolve_target_platform(target).platform_id != "frr" {
        bail!("frr IGP collector requires a standalone-frr inventory target")
    }
    let address = target.primary_ip();
    address
        .parse::<std::net::IpAddr>()
        .context("frr IGP collection requires an inventory IP address")?;
    let known_hosts = known_hosts
        .context("pinned SSH host-key configuration is required for native IGP collection")?;
    if target.software_build.as_deref() != Some(crate::nos_features::FRR_1061_STRUCTURED_ARTIFACT) {
        bail!(
            "frr IGP shadow dispatch refused: exact qualified software build metadata is absent or does not match the supported artifact"
        )
    }
    let _ = collector_id;
    let device_id = canonical_device_id(target);
    if admission.device_key() != device_id {
        bail!("native IGP acquisition admission identity mismatch")
    }
    let families = approved_igp_families();
    let _started = crate::graph::common::now_ns();
    let python = std::env::var_os("BONSAI_PYTHON_BIN")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            let local = std::path::PathBuf::from(".venv/bin/python3");
            if local.exists() {
                local
            } else {
                std::path::PathBuf::from("python3")
            }
        });
    let mut cmd = tokio::process::Command::new(python);
    cmd.kill_on_drop(true)
        .arg("scripts/frr_igp_capture.py")
        .arg("--host")
        .arg(address)
        .arg("--username")
        .arg(&credentials.username)
        .arg("--families")
        .arg(families.iter().cloned().collect::<Vec<_>>().join(","))
        .env("BONSAI_CAPTURE_PASSWORD", credentials.password.as_str())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    cmd.arg("--known-hosts").arg(known_hosts);
    let output = run_capture_helper_bounded(
        &mut cmd,
        std::time::Duration::from_secs(CAPTURE_DEADLINE_SECS),
    )
    .await?;
    if !output.status.success() {
        bail!(
            "frr IGP capture failed (helper stderr {} bytes); verify credentials and pinned SSH host keys",
            output.stderr_bytes
        )
    }
    if output.stdout_bytes == 0 {
        bail!("frr IGP capture helper produced no envelope")
    }
    let envelope_sha256 = hex::encode(Sha256::digest(&output.stdout));
    let envelope_text =
        String::from_utf8(output.stdout).context("frr IGP capture envelope is not valid UTF-8")?;
    let envelope_json: serde_json::Value =
        serde_json::from_str(&envelope_text).context("invalid frr IGP capture envelope")?;
    let batch = envelope_json
        .get("acquisition_batch")
        .cloned()
        .context("frr IGP capture envelope is missing acquisition batch metadata")?;
    let batch_started_ns = batch
        .get("started_at_ns")
        .and_then(serde_json::Value::as_i64)
        .context("IGP envelope is missing batch start time")?;
    let batch_completed_ns = batch
        .get("completed_at_ns")
        .and_then(serde_json::Value::as_i64)
        .context("IGP envelope is missing batch completion time")?;
    if batch
        .get("deadline_seconds")
        .and_then(serde_json::Value::as_u64)
        != Some(HELPER_BATCH_DEADLINE_SECS)
    {
        bail!("IGP helper batch deadline does not match the approved acquisition deadline")
    }
    let release_raw = envelope_json
        .get("release_raw")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    let envelope_host = envelope_json
        .get("host")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let trust = IgpCaptureAdmission::live(address.to_string(), 22).with_approved_families(families);
    let ingested = crate::graph::common::now_ns();
    let mut base_context =
        IgpCaptureContext::new("igp-batch", "admitted_live_acquisition_envelope");
    base_context.canonical_device = Some(device_id.clone());
    base_context.software_release = release_raw.clone();
    base_context.acquired_at_ns = Some(batch_completed_ns);
    base_context.ingested_at_ns = Some(ingested);
    let normalization =
        parse_frr_igp_capture_envelope_admitted(&base_context, &envelope_text, &trust)?;
    let identity = IgpEvidenceIdentity::new(
        target,
        IGP_FRR_ACQUISITION_PROFILE,
        "admitted_live_acquisition_envelope",
        batch_started_ns,
        &address.to_string(),
    );
    let batch_identity = format!(
        "igp-batch-{}",
        hex::encode(Sha256::digest(
            format!(
                "{device_id}\0{batch_started_ns}\0{}\0{envelope_sha256}",
                envelope_host
            )
            .as_bytes()
        ))
    );
    observation_from_normalization(
        identity,
        batch_identity,
        batch_started_ns,
        batch_completed_ns,
        ingested,
        release_raw,
        envelope_sha256,
        &normalization,
    )
}

/// Record a failed acquisition attempt without touching retained family
/// evidence. Failure state is kept in the attempt fields of a fresh merged
/// observation only when a prior observation exists; otherwise no observation
/// is created, so absence of evidence stays explicit rather than fabricating
/// empty coverage.
pub async fn record_acquisition_failure(
    store: &GraphStore,
    target: &crate::config::TargetConfig,
    attempt_started_at_ns: i64,
    failure_class: &str,
    detail: &str,
) -> Result<()> {
    let identity = IgpEvidenceIdentity::query(target, IGP_FRR_ACQUISITION_PROFILE);
    let existing = match read_observation(store, &identity).await {
        Ok(observation) => observation,
        Err(_) => return Ok(()),
    };
    let mut updated = existing.clone();
    updated.diagnostics.push(format!(
        "acquisition_failure:{failure_class}:{}",
        detail.chars().take(200).collect::<String>()
    ));
    while updated.diagnostics.len() > 16 {
        updated.diagnostics.remove(0);
    }
    // The failed attempt is newer acquisition-attempt metadata; the retained
    // batch identity, envelope digest and family populations remain those of
    // the last usable evidence because the failure produced none.
    updated.acquisition_started_at_ns = attempt_started_at_ns;
    updated.acquisition_completed_at_ns = attempt_started_at_ns + 1;
    updated.ingested_at_ns = crate::graph::common::now_ns();
    persist_observation(store, &updated).await?;
    Ok(())
}

pub const FIXED_COMMANDS: [&str; 4] = [
    FRR_OSPF_NEIGHBOR_COMMAND,
    FRR_OSPF_LSDB_COMMAND,
    FRR_ISIS_NEIGHBOR_COMMAND,
    FRR_ISIS_LSDB_COMMAND,
];
