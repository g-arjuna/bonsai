//! Shared bounded raw capture-envelope primitives for fixed-command verified
//! SSH acquisition helpers.
//!
//! This module intentionally contains only the envelope identity, timing and
//! digest mechanics already proven by the native FRR acquisition path. It is
//! not a general SSH acquisition framework: each feature family still owns its
//! fixed command plan, admission policy and semantic normalization.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VerifiedHostKey {
    pub algorithm: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawCommandCaptureEnvelope {
    pub command_key: String,
    pub command: String,
    pub outcome: String,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub completed_at: Option<String>,
    #[serde(default)]
    pub started_at_ns: Option<i64>,
    #[serde(default)]
    pub completed_at_ns: Option<i64>,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default)]
    pub output_bytes: Option<usize>,
    #[serde(default)]
    pub output_sha256: Option<String>,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub stderr_bytes: Option<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawAcquisitionBatchEnvelope {
    pub started_at: String,
    pub started_at_ns: i64,
    pub completed_at: String,
    pub completed_at_ns: i64,
    pub deadline_seconds: u64,
    #[serde(default)]
    pub command_deadline_seconds: Option<u64>,
    pub atomic_snapshot: bool,
    /// Feature families admitted by the approved Rust acquisition plan and
    /// passed to the fixed helper. `version` is mandatory identity evidence
    /// and is not a feature family. Missing/empty is not executable evidence.
    #[serde(default)]
    pub approved_families: Vec<String>,
}

pub fn sha256_text(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

pub fn rfc3339_precision_tolerance_ns(value: &str) -> Option<i64> {
    let time_part = value.split_once('T').map(|(_, time)| time).unwrap_or(value);
    let zone_start = time_part
        .find('Z')
        .or_else(|| time_part.find('+'))
        .or_else(|| time_part.rfind('-'))
        .unwrap_or(time_part.len());
    let local_time = &time_part[..zone_start];
    let fraction_digits = local_time
        .rsplit_once('.')
        .map(|(_, fraction)| fraction.len())
        .unwrap_or(0);
    if fraction_digits == 0 {
        return Some(1_000_000_000);
    }
    let zeros = fraction_digits.min(9) as u32;
    Some(10i64.pow(9_u32.saturating_sub(zeros)))
}

pub fn validate_timing_pair(
    label: &str,
    started_at: Option<&str>,
    completed_at: Option<&str>,
    started_at_ns: Option<i64>,
    completed_at_ns: Option<i64>,
) -> Result<(i64, i64)> {
    let (Some(started_text), Some(completed_text), Some(started_ns), Some(completed_ns)) =
        (started_at, completed_at, started_at_ns, completed_at_ns)
    else {
        bail!("{label} lacks execution timing evidence")
    };
    let started_time = crate::semantic_evidence::parse_time(started_text)
        .ok_or_else(|| anyhow::anyhow!("{label} start timestamp is not RFC-3339"))?;
    let completed_time = crate::semantic_evidence::parse_time(completed_text)
        .ok_or_else(|| anyhow::anyhow!("{label} completion timestamp is not RFC-3339"))?;
    let parsed_started_ns = started_time.timestamp_nanos_opt().ok_or_else(|| {
        anyhow::anyhow!("{label} start timestamp is outside the representable range")
    })?;
    let parsed_completed_ns = completed_time.timestamp_nanos_opt().ok_or_else(|| {
        anyhow::anyhow!("{label} completion timestamp is outside the representable range")
    })?;
    let started_tolerance = rfc3339_precision_tolerance_ns(started_text)
        .ok_or_else(|| anyhow::anyhow!("{label} start timestamp precision is invalid"))?;
    let completed_tolerance = rfc3339_precision_tolerance_ns(completed_text)
        .ok_or_else(|| anyhow::anyhow!("{label} completion timestamp precision is invalid"))?;
    let started_delta = (parsed_started_ns as i128 - started_ns as i128).abs();
    let completed_delta = (parsed_completed_ns as i128 - completed_ns as i128).abs();
    if started_delta > i128::from(started_tolerance)
        || completed_delta > i128::from(completed_tolerance)
    {
        bail!("{label} RFC-3339 and epoch-nanosecond timing evidence disagree")
    }
    if started_ns > completed_ns {
        bail!("{label} command start is after its completion")
    }
    Ok((started_ns, completed_ns))
}

pub fn validate_command_capture(
    commands: &BTreeMap<String, RawCommandCaptureEnvelope>,
    key: &str,
    expected_command: &str,
    evidence_name: &str,
    max_output_bytes: usize,
) -> Result<()> {
    let command = commands
        .get(key)
        .ok_or_else(|| anyhow::anyhow!("{evidence_name} envelope is missing command slot {key}"))?;
    if command.command_key != key || command.command != expected_command {
        bail!("{evidence_name} envelope identity/contract mismatch")
    }
    let valid_outcome = matches!(
        command.outcome.as_str(),
        "complete" | "failed" | "timed_out" | "unsupported" | "truncated" | "not_attempted"
    );
    if !valid_outcome {
        bail!("{evidence_name} envelope command {key} has an unknown execution outcome")
    }
    validate_timing_pair(
        &format!("{evidence_name} envelope command {key}"),
        command.started_at.as_deref(),
        command.completed_at.as_deref(),
        command.started_at_ns,
        command.completed_at_ns,
    )?;
    if let Some(output) = command.output.as_ref() {
        if output.len() > max_output_bytes {
            bail!("{evidence_name} capture exceeds helper bounds")
        }
        if command.output_bytes != Some(output.len())
            || command.output_sha256.as_deref() != Some(sha256_text(output).as_str())
        {
            bail!("{evidence_name} envelope command {key} output digest/count mismatch")
        }
    } else if command.output_bytes.is_some() || command.output_sha256.is_some() {
        bail!("{evidence_name} envelope command {key} has output metadata without output bytes")
    }
    match command.outcome.as_str() {
        "complete" if command.output.is_none() => {
            bail!("{evidence_name} envelope command {key} is missing successful output")
        }
        "unsupported" | "not_attempted" if command.output.is_some() => {
            bail!(
                "{evidence_name} envelope command {key} cannot carry output for its execution outcome"
            )
        }
        "failed" | "timed_out"
            if command
                .output
                .as_ref()
                .is_some_and(|output| output.is_empty()) =>
        {
            bail!(
                "{evidence_name} envelope command {key} represents a failed capture through synthesized empty output"
            )
        }
        _ => {}
    }
    Ok(())
}

pub fn validate_host_key_evidence(host_key: &VerifiedHostKey, evidence_name: &str) -> Result<()> {
    if host_key.algorithm.trim().is_empty()
        || !host_key.sha256.starts_with("SHA256:")
        || host_key.sha256.len() <= "SHA256:".len()
    {
        bail!("{evidence_name} envelope lacks verified host-key evidence")
    }
    Ok(())
}
