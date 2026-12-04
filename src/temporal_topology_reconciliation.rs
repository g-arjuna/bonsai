//! OI-5 temporal topology/protocol evidence reconciliation.
//!
//! This module connects an OI-4 operational episode to positively mapped IGP
//! adjacency evidence, advertised before/after topology and the existing
//! bounded logical SPF implementation. Every edge remains independently
//! qualified. The result is never root-cause, installed-routing, forwarding or
//! service-impact proof.

use crate::enrichment::igp::StoredIgpObservation;
use crate::event_time_correlation::OperationalEpisode;
use crate::igp::{IgpAdjacencyEvidence, IgpIdentityCompleteness, IgpProtocol, LinkStateEvidence};
use crate::igp_spf::{LogicalSpfInput, LogicalSpfResult, SpfResourceLimits, calculate_logical_spf};
use crate::igp_topology::{
    LogicalTopology, LogicalTopologyInput, LogicalTopologyResourceLimits, LogicalTopologyScope,
    LogicalVertexKind, derive_logical_topology,
};
use crate::semantic_evidence::{AcquisitionScopeContract, ScopedPopulationCoverage};
use crate::telemetry::CanonicalOperationalSubject;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const TEMPORAL_RECONCILIATION_SCHEMA_VERSION: &str = "oi5-temporal-reconciliation-v2";
pub const TOPOLOGY_COMPARISON_SEMANTICS: &str =
    "ospfv2_logical_vertices_directed_edges_edge_metrics_and_reachability_prefix_attributes-v1";
pub const TEMPORAL_RECONCILIATION_EVIDENCE_BOUNDARY: &str =
    "temporally_compatible_operational_igp_advertised_topology_logical_path_evidence";
pub const LOGICAL_PATH_SEMANTIC_BOUNDARY: &str =
    "logical_path_consequence_not_installed_routing_not_forwarding_not_service_impact";
pub const MAX_DEPENDENCY_CANDIDATES: usize = 32;
pub const MAX_TOPOLOGY_DIFFERENCE_ITEMS: usize = 512;
pub const MAX_TOPOLOGY_COMPARISON_BYTES: usize = 256 * 1024;
pub const MAX_CHAIN_EDGES: usize = 16;
pub const MAX_RECONCILIATION_OUTPUT_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TemporalReconciliationError {
    pub reason_code: String,
    pub detail: String,
}

impl std::fmt::Display for TemporalReconciliationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.reason_code, self.detail)
    }
}
impl std::error::Error for TemporalReconciliationError {}

type ReconcileResult<T> = Result<T, TemporalReconciliationError>;

fn error<T>(reason_code: &str, detail: impl Into<String>) -> ReconcileResult<T> {
    Err(TemporalReconciliationError {
        reason_code: reason_code.into(),
        detail: detail.into(),
    })
}

fn stable_hash<T: Serialize>(value: &T) -> ReconcileResult<String> {
    let encoded = serde_json::to_vec(value).map_err(|e| TemporalReconciliationError {
        reason_code: "evidence_identity_serialization_failed".into(),
        detail: e.to_string(),
    })?;
    Ok(hex::encode(Sha256::digest(encoded)))
}

/// Exact episode input-evidence revision used by OI-5 identity. The evidence
/// references are hashed as complete typed references, including exact source
/// revisions and acquisition-authority axes, so a revised or re-authored piece
/// of evidence cannot silently reuse a stale reconciliation result.
pub fn episode_evidence_revision(
    episode: &OperationalEpisode,
) -> Result<String, TemporalReconciliationError> {
    // Schema boundary for the hardened OI-6 revision contract: references
    // persisted before exact source revisions/authority axes existed must not
    // be silently reinterpreted as if those axes had been present. They are
    // explicitly incomplete legacy evidence. Interface receipts require the
    // positional collector axes; typed metric intervals do not independently
    // expose collector epoch/sequence but must carry their exact source
    // revision plus the shared execution authority axes.
    for evidence in episode
        .opening_evidence
        .iter()
        .chain(episode.supporting_evidence.iter())
        .chain(episode.contradictory_evidence.iter())
    {
        let shared_authority_complete = evidence.authority_epoch > 0
            && evidence.authority_instance > 0
            && evidence.collector_session_generation > 0
            && evidence.execution_generation > 0;
        let kind_contract_complete = match evidence.kind {
            crate::event_time_correlation::EvidenceKind::InterfaceTransition => {
                !evidence.collector_epoch.is_empty() && evidence.collector_sequence > 0
            }
            crate::event_time_correlation::EvidenceKind::MetricInterval => {
                !evidence.evidence_revision.is_empty()
            }
            crate::event_time_correlation::EvidenceKind::IndependentSignal => true,
        };
        if !shared_authority_complete || !kind_contract_complete {
            return Err(TemporalReconciliationError {
                reason_code: "oi4_episode_reference_schema_incomplete".into(),
                detail: "episode evidence references predate or lack exact source revision/acquisition-authority axes; treating them as current-contract input would silently reinterpret immutable historical evidence".into(),
            });
        }
    }
    let opening: Vec<_> = episode.opening_evidence.iter().collect();
    let supporting: Vec<_> = episode.supporting_evidence.iter().collect();
    let contradictory: Vec<_> = episode.contradictory_evidence.iter().collect();
    let hash = stable_hash(&(
        &episode.episode_id,
        &episode.canonical_subject,
        &episode.interface_name,
        episode.opening_event_time_ns,
        episode.association_end_event_time_ns,
        opening,
        supporting,
        contradictory,
        &episode.qualification,
        &episode.finalization,
    ))?;
    Ok(format!("oi4-episode-revision-{hash}"))
}

fn serialized_len<T: Serialize>(value: &T) -> ReconcileResult<usize> {
    serde_json::to_vec(value)
        .map(|v| v.len())
        .map_err(|e| TemporalReconciliationError {
            reason_code: "reconciliation_output_serialization_failed".into(),
            detail: e.to_string(),
        })
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

fn normalization_omissions(accounting: &crate::igp::IgpResourceAccounting) -> usize {
    accounting
        .records_omitted
        .saturating_add(accounting.relationships_omitted)
        .saturating_add(accounting.prefixes_omitted)
        .saturating_add(accounting.extension_fields_omitted)
        .saturating_add(usize::from(accounting.extension_bytes_omitted > 0))
        .saturating_add(accounting.typed_extension_items_omitted)
        .saturating_add(usize::from(accounting.typed_extension_bytes_omitted > 0))
        .saturating_add(accounting.diagnostics_omitted)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct IgpTemporalFamilyEvidence {
    pub family: String,
    pub command: String,
    pub capture_id: String,
    pub batch_identity: String,
    pub acquisition_started_at_ns: Option<i64>,
    pub acquisition_completed_at_ns: Option<i64>,
    pub population_coverage: ScopedPopulationCoverage,
    pub declared_scope: AcquisitionScopeContract,
    pub positive_empty_population: bool,
    pub scope_absent_or_inactive: bool,
    pub source_qualification: String,
    pub raw_output_sha256: Option<String>,
    pub output_bytes: Option<usize>,
    pub normalized_evidence_digest: String,
    pub parser_revisions: Vec<String>,
    pub normalization_omissions: usize,
    pub retention_omissions: usize,
    pub input_conflicts: usize,
    pub legacy_parser_revision_entries: usize,
    pub records_retained: usize,
    pub retained_evidence_state: String,
    pub latest_attempt_outcome: Option<String>,
    pub latest_attempt_failure_class: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct IgpTemporalPopulation {
    pub schema_version: String,
    pub canonical_device: String,
    pub identity_scope: String,
    pub network_namespace: String,
    pub acquisition_profile: String,
    pub capture_id: String,
    pub batch_identity: String,
    pub acquisition_started_at_ns: i64,
    pub acquisition_completed_at_ns: i64,
    pub ingested_at_ns: i64,
    #[serde(default)]
    pub acquisition_clock_domain: String,
    #[serde(default)]
    pub ingestion_clock_domain: String,
    pub envelope_sha256: String,
    pub normalization_sha256: Option<String>,
    pub software_release: Option<String>,
    pub acquisition_authority: String,
    pub synthetic_control: bool,
    pub adjacency_family: IgpTemporalFamilyEvidence,
    pub lsdb_family: IgpTemporalFamilyEvidence,
    pub adjacencies: Vec<IgpAdjacencyEvidence>,
    pub link_state_entries: Vec<LinkStateEvidence>,
    pub latest_attempt_outcome: Option<String>,
    pub latest_attempt_failure_class: Option<String>,
    pub evidence_revision: String,
}

fn family_evidence<T: Serialize>(
    observation: &StoredIgpObservation,
    family_name: &str,
    entries: &[T],
    provenance: Vec<&crate::igp::IgpSourceProvenance>,
) -> ReconcileResult<IgpTemporalFamilyEvidence> {
    let family =
        observation
            .families
            .get(family_name)
            .ok_or_else(|| TemporalReconciliationError {
                reason_code: "missing_retained_family".into(),
                detail: format!("retained observation lacks family {family_name}"),
            })?;
    let retained = family
        .retained
        .as_ref()
        .ok_or_else(|| TemporalReconciliationError {
            reason_code: "missing_retained_family".into(),
            detail: format!("family {family_name} has no retained evidence state"),
        })?;
    let summary = family
        .retained_summary
        .as_ref()
        .ok_or_else(|| TemporalReconciliationError {
            reason_code: "missing_retained_family".into(),
            detail: format!("family {family_name} has no retained normalization summary"),
        })?;
    if summary.family != family_name || family.family != family_name {
        return error(
            "retained_family_identity_mismatch",
            "retained family names differ",
        );
    }
    let mut batches = BTreeSet::new();
    let mut parser_revisions = BTreeSet::new();
    let mut raw_digests = BTreeSet::new();
    let mut provenance_classes = BTreeSet::new();
    let mut legacy = 0usize;
    for item in &provenance {
        if let Some(batch) = &item.batch_identity {
            batches.insert(batch.clone());
        }
        parser_revisions.insert(item.parser_revision.clone());
        raw_digests.insert(item.raw_sha256.clone());
        provenance_classes.insert(item.source_provenance.clone());
        if item.parser_revision != crate::igp::IGP_PARSER_REVISION {
            legacy += 1;
        }
    }
    if batches.len() > 1 {
        return error(
            "mixed_capture_membership",
            "retained family entries span multiple acquisition batches",
        );
    }
    if raw_digests.len() > 1 {
        return error(
            "conflicting_raw_evidence",
            "retained family entries have conflicting raw evidence digests",
        );
    }
    let batch_identity = batches
        .iter()
        .next()
        .cloned()
        .unwrap_or_else(|| observation.batch_identity.clone());
    let nested_started = provenance
        .iter()
        .filter_map(|p| p.command_started_at_ns)
        .min();
    let nested_completed = provenance
        .iter()
        .filter_map(|p| p.command_completed_at_ns)
        .max();
    let mut sorted_entry_hashes = Vec::with_capacity(entries.len());
    for entry in entries {
        sorted_entry_hashes.push(stable_hash(entry)?);
    }
    sorted_entry_hashes.sort();
    let normalized_evidence_digest = stable_hash(&sorted_entry_hashes)?;
    let source_qualification = if provenance_classes.len() == 1 {
        provenance_classes
            .into_iter()
            .next()
            .unwrap_or_else(|| "unknown_retained_family_provenance".into())
    } else if provenance_classes.is_empty() {
        if summary.positive_empty_population || summary.scope_absent_or_inactive {
            observation.identity.source_provenance.clone()
        } else {
            "no_selected_retained_family_evidence".into()
        }
    } else {
        "mixed_retained_family_provenance".into()
    };
    Ok(IgpTemporalFamilyEvidence {
        family: family_name.into(),
        command: summary.command.clone(),
        capture_id: retained.capture_id.clone(),
        batch_identity,
        acquisition_started_at_ns: summary.command_started_at_ns.or(nested_started),
        acquisition_completed_at_ns: summary.command_completed_at_ns.or(nested_completed),
        population_coverage: summary.population_coverage,
        declared_scope: summary.declared_scope,
        positive_empty_population: summary.positive_empty_population,
        scope_absent_or_inactive: summary.scope_absent_or_inactive,
        source_qualification,
        raw_output_sha256: summary
            .output_sha256
            .clone()
            .or_else(|| raw_digests.into_iter().next()),
        output_bytes: summary.output_bytes,
        normalized_evidence_digest,
        parser_revisions: parser_revisions.into_iter().collect(),
        normalization_omissions: normalization_omissions(&summary.accounting),
        retention_omissions: retained.facts_omitted_by_retention,
        input_conflicts: summary.accounting.conflicting_identities,
        legacy_parser_revision_entries: legacy,
        records_retained: entries.len(),
        retained_evidence_state: retained.evidence_state.clone(),
        latest_attempt_outcome: Some(family.latest_attempt.outcome.clone()),
        latest_attempt_failure_class: family.latest_attempt.detail.clone(),
    })
}

impl IgpTemporalPopulation {
    /// Construct a temporal reconciliation input only from validated retained
    /// family evidence. Latest-attempt metadata is preserved as failure/gap
    /// context but never substitutes for the retained last-good population.
    pub fn from_retained_observation(
        observation: &StoredIgpObservation,
        adjacency_family: &str,
        lsdb_family: &str,
    ) -> ReconcileResult<Self> {
        let adjacency_snapshot = observation.families.get(adjacency_family).ok_or_else(|| {
            TemporalReconciliationError {
                reason_code: "missing_retained_family".into(),
                detail: format!("missing adjacency family {adjacency_family}"),
            }
        })?;
        let lsdb_snapshot =
            observation
                .families
                .get(lsdb_family)
                .ok_or_else(|| TemporalReconciliationError {
                    reason_code: "missing_retained_family".into(),
                    detail: format!("missing LSDB family {lsdb_family}"),
                })?;
        let adjacency_prov = adjacency_snapshot
            .adjacencies
            .iter()
            .map(|e| e.provenance.as_ref())
            .collect();
        let lsdb_prov = lsdb_snapshot
            .link_state_entries
            .iter()
            .map(|e| e.provenance.as_ref())
            .collect();
        let adjacency_family_evidence = family_evidence(
            observation,
            adjacency_family,
            &adjacency_snapshot.adjacencies,
            adjacency_prov,
        )?;
        let lsdb_family_evidence = family_evidence(
            observation,
            lsdb_family,
            &lsdb_snapshot.link_state_entries,
            lsdb_prov,
        )?;
        let started =
            observation
                .acquisition_started_at_ns
                .ok_or_else(|| TemporalReconciliationError {
                    reason_code: "invalid_capture_interval".into(),
                    detail: "retained observation lacks acquisition start".into(),
                })?;
        let completed =
            observation
                .acquisition_completed_at_ns
                .ok_or_else(|| TemporalReconciliationError {
                    reason_code: "invalid_capture_interval".into(),
                    detail: "retained observation lacks acquisition completion".into(),
                })?;
        let nested: Vec<&str> = adjacency_snapshot
            .adjacencies
            .iter()
            .map(|e| e.provenance.source_provenance.as_str())
            .chain(
                lsdb_snapshot
                    .link_state_entries
                    .iter()
                    .map(|e| e.provenance.source_provenance.as_str()),
            )
            .collect();
        let synthetic = observation.identity.source_provenance == "synthetic_integration_control"
            || nested.iter().any(|p| *p == "synthetic_integration_control");
        let historical = nested.iter().any(|p| *p == "qualified_historical_replay")
            || observation.identity.source_provenance == "qualified_historical_replay";
        let acquisition_authority = if synthetic {
            "synthetic_control_no_operational_authority"
        } else if historical {
            "qualified_historical_replay_no_live_authority"
        } else if observation.identity.source_provenance == "experimental_shadow_acquisition" {
            "experimental_shadow_acquisition"
        } else if matches!(
            observation.identity.source_provenance.as_str(),
            "feature_qualified_operational_acquisition" | "admitted_live_acquisition_envelope"
        ) {
            "admitted_live_acquisition"
        } else {
            "unqualified_or_mixed_provenance"
        }
        .to_string();
        let mut population = Self {
            schema_version: TEMPORAL_RECONCILIATION_SCHEMA_VERSION.into(),
            canonical_device: observation.identity.canonical_device_id.clone(),
            identity_scope: observation.identity.identity_scope.clone(),
            network_namespace: observation.identity.network_namespace.clone(),
            acquisition_profile: observation.identity.acquisition_profile.clone(),
            capture_id: observation.identity.capture_id.clone(),
            batch_identity: observation.batch_identity.clone(),
            acquisition_started_at_ns: started,
            acquisition_completed_at_ns: completed,
            ingested_at_ns: observation.ingested_at_ns,
            acquisition_clock_domain: if observation.acquisition_clock_domain.is_empty() {
                "unknown_clock_domain".into()
            } else {
                observation.acquisition_clock_domain.clone()
            },
            ingestion_clock_domain: if observation.ingestion_clock_domain.is_empty() {
                "unknown_clock_domain".into()
            } else {
                observation.ingestion_clock_domain.clone()
            },
            envelope_sha256: observation.envelope_sha256.clone(),
            normalization_sha256: observation.normalization_sha256.clone(),
            software_release: observation.software_release.clone(),
            acquisition_authority,
            synthetic_control: synthetic,
            adjacency_family: adjacency_family_evidence,
            lsdb_family: lsdb_family_evidence,
            adjacencies: adjacency_snapshot.adjacencies.clone(),
            link_state_entries: lsdb_snapshot.link_state_entries.clone(),
            latest_attempt_outcome: observation
                .latest_attempt
                .as_ref()
                .map(|a| a.outcome.clone()),
            latest_attempt_failure_class: observation
                .latest_attempt
                .as_ref()
                .and_then(|a| a.failure_class.clone()),
            evidence_revision: String::new(),
        };
        population.evidence_revision = format!(
            "igp-population-revision-{}",
            stable_hash(&(
                TEMPORAL_RECONCILIATION_SCHEMA_VERSION,
                &population.canonical_device,
                &population.capture_id,
                &population.batch_identity,
                &population.envelope_sha256,
                &population.normalization_sha256,
                &population.adjacency_family.normalized_evidence_digest,
                &population.lsdb_family.normalized_evidence_digest,
                &population.adjacency_family.parser_revisions,
                &population.lsdb_family.parser_revisions,
            ))?
        );
        validate_population(&population)?;
        Ok(population)
    }

    /// Explicit synthetic control constructor. It cannot acquire live or
    /// historical authority and is intentionally separate from the retained
    /// production constructor above.
    #[allow(clippy::too_many_arguments)]
    pub fn synthetic_control(
        capture_id: &str,
        batch_identity: &str,
        canonical_device: &str,
        start: i64,
        end: i64,
        adjacency_coverage: ScopedPopulationCoverage,
        lsdb_coverage: ScopedPopulationCoverage,
        declared_scope: AcquisitionScopeContract,
        adjacencies: Vec<IgpAdjacencyEvidence>,
        link_state_entries: Vec<LinkStateEvidence>,
    ) -> ReconcileResult<Self> {
        let family = |family: &str,
                      command: &str,
                      coverage: ScopedPopulationCoverage,
                      digest: String|
         -> IgpTemporalFamilyEvidence {
            IgpTemporalFamilyEvidence {
                family: family.into(),
                command: command.into(),
                capture_id: capture_id.into(),
                batch_identity: batch_identity.into(),
                acquisition_started_at_ns: Some(start),
                acquisition_completed_at_ns: Some(end),
                population_coverage: coverage,
                declared_scope,
                positive_empty_population: false,
                scope_absent_or_inactive: false,
                source_qualification: "synthetic_integration_control".into(),
                raw_output_sha256: None,
                output_bytes: None,
                normalized_evidence_digest: digest,
                parser_revisions: vec![crate::igp::IGP_PARSER_REVISION.into()],
                normalization_omissions: 0,
                retention_omissions: 0,
                input_conflicts: 0,
                legacy_parser_revision_entries: 0,
                records_retained: 0,
                retained_evidence_state: "synthetic_control".into(),
                latest_attempt_outcome: Some("synthetic_control".into()),
                latest_attempt_failure_class: None,
            }
        };
        let mut adjacency_hashes = Vec::new();
        for item in &adjacencies {
            adjacency_hashes.push(stable_hash(item)?);
        }
        adjacency_hashes.sort();
        let mut lsdb_hashes = Vec::new();
        for item in &link_state_entries {
            lsdb_hashes.push(stable_hash(item)?);
        }
        lsdb_hashes.sort();
        let mut out = Self {
            schema_version: TEMPORAL_RECONCILIATION_SCHEMA_VERSION.into(),
            canonical_device: canonical_device.into(),
            identity_scope: crate::enrichment::native_routing::NATIVE_ROUTING_IDENTITY_SCOPE.into(),
            network_namespace: crate::enrichment::native_routing::NATIVE_ROUTING_DEFAULT_NAMESPACE
                .into(),
            acquisition_profile: "synthetic_control".into(),
            capture_id: capture_id.into(),
            batch_identity: batch_identity.into(),
            acquisition_started_at_ns: start,
            acquisition_completed_at_ns: end,
            ingested_at_ns: end,
            acquisition_clock_domain: "unknown_clock_domain".into(),
            ingestion_clock_domain: "unknown_clock_domain".into(),
            envelope_sha256: stable_hash(&("synthetic-envelope", capture_id, batch_identity))?,
            normalization_sha256: None,
            software_release: None,
            acquisition_authority: "synthetic_control_no_operational_authority".into(),
            synthetic_control: true,
            adjacency_family: family(
                "ospf_neighbors",
                crate::igp::FRR_OSPF_NEIGHBOR_COMMAND,
                adjacency_coverage,
                stable_hash(&adjacency_hashes)?,
            ),
            lsdb_family: family(
                "ospf_lsdb",
                crate::igp::FRR_OSPF_LSDB_COMMAND,
                lsdb_coverage,
                stable_hash(&lsdb_hashes)?,
            ),
            adjacencies,
            link_state_entries,
            latest_attempt_outcome: Some("synthetic_control".into()),
            latest_attempt_failure_class: None,
            evidence_revision: String::new(),
        };
        out.adjacency_family.records_retained = out.adjacencies.len();
        out.lsdb_family.records_retained = out.link_state_entries.len();
        out.evidence_revision = format!(
            "igp-population-revision-{}",
            stable_hash(&(
                TEMPORAL_RECONCILIATION_SCHEMA_VERSION,
                &out.canonical_device,
                &out.capture_id,
                &out.batch_identity,
                &out.envelope_sha256,
                &out.normalization_sha256,
                &out.adjacency_family.normalized_evidence_digest,
                &out.lsdb_family.normalized_evidence_digest,
                &out.adjacency_family.parser_revisions,
                &out.lsdb_family.parser_revisions,
            ))?
        );
        validate_population(&out)?;
        Ok(out)
    }
}

fn validate_population(population: &IgpTemporalPopulation) -> ReconcileResult<()> {
    CanonicalOperationalSubject::new("oi5-population-validation", &population.canonical_device)
        .map_err(|detail| TemporalReconciliationError {
            reason_code: "invalid_canonical_device".into(),
            detail,
        })?;
    if population.identity_scope != crate::enrichment::native_routing::NATIVE_ROUTING_IDENTITY_SCOPE
        || population.network_namespace
            != crate::enrichment::native_routing::NATIVE_ROUTING_DEFAULT_NAMESPACE
    {
        return error(
            "unsupported_identity_scope",
            "IGP temporal population is outside the approved inventory/default scope",
        );
    }
    if population.acquisition_started_at_ns <= 0
        || population.acquisition_completed_at_ns < population.acquisition_started_at_ns
    {
        return error(
            "invalid_capture_interval",
            "population capture interval is malformed",
        );
    }
    for family in [&population.adjacency_family, &population.lsdb_family] {
        if let (Some(started), Some(completed)) = (
            family.acquisition_started_at_ns,
            family.acquisition_completed_at_ns,
        ) {
            if started <= 0
                || completed < started
                || started < population.acquisition_started_at_ns
                || completed > population.acquisition_completed_at_ns
            {
                return error(
                    "invalid_family_capture_interval",
                    "family acquisition interval is malformed or outside the retained capture interval",
                );
            }
        }
    }
    if !valid_digest(&population.envelope_sha256) {
        return error(
            "malformed_evidence_digest",
            "population envelope digest is malformed",
        );
    }
    let mut adjacency_hashes = Vec::with_capacity(population.adjacencies.len());
    for item in &population.adjacencies {
        adjacency_hashes.push(stable_hash(item)?);
    }
    adjacency_hashes.sort();
    if stable_hash(&adjacency_hashes)? != population.adjacency_family.normalized_evidence_digest {
        return error(
            "normalized_evidence_digest_mismatch",
            "adjacency population content does not match its declared normalized digest",
        );
    }
    let mut lsdb_hashes = Vec::with_capacity(population.link_state_entries.len());
    for item in &population.link_state_entries {
        lsdb_hashes.push(stable_hash(item)?);
    }
    lsdb_hashes.sort();
    if stable_hash(&lsdb_hashes)? != population.lsdb_family.normalized_evidence_digest {
        return error(
            "normalized_evidence_digest_mismatch",
            "LSDB population content does not match its declared normalized digest",
        );
    }
    for adjacency in &population.adjacencies {
        if adjacency.canonical_device.as_deref() != Some(population.canonical_device.as_str())
            || adjacency.identity_scope != population.identity_scope
            || adjacency.network_namespace != population.network_namespace
        {
            return error(
                "cross_scope_evidence",
                "adjacency evidence does not belong to the population identity/scope",
            );
        }
        if adjacency.provenance.batch_identity.as_deref()
            != Some(population.adjacency_family.batch_identity.as_str())
        {
            return error(
                "capture_membership_unestablished",
                "adjacency provenance is not a member of the retained capture batch",
            );
        }
    }
    for entry in &population.link_state_entries {
        if entry.canonical_device.as_deref() != Some(population.canonical_device.as_str())
            || entry.identity_scope != population.identity_scope
            || entry.network_namespace != population.network_namespace
        {
            return error(
                "cross_scope_evidence",
                "LSDB evidence does not belong to the population identity/scope",
            );
        }
        if entry.provenance.batch_identity.as_deref()
            != Some(population.lsdb_family.batch_identity.as_str())
        {
            return error(
                "capture_membership_unestablished",
                "LSDB provenance is not a member of the retained capture batch",
            );
        }
    }
    let expected_revision = format!(
        "igp-population-revision-{}",
        stable_hash(&(
            TEMPORAL_RECONCILIATION_SCHEMA_VERSION,
            &population.canonical_device,
            &population.capture_id,
            &population.batch_identity,
            &population.envelope_sha256,
            &population.normalization_sha256,
            &population.adjacency_family.normalized_evidence_digest,
            &population.lsdb_family.normalized_evidence_digest,
            &population.adjacency_family.parser_revisions,
            &population.lsdb_family.parser_revisions,
        ))?
    );
    if population.evidence_revision != expected_revision {
        return error(
            "population_revision_mismatch",
            "population evidence revision does not bind the validated population content and provenance",
        );
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct BmpControlEvidence {
    pub disposition: String,
    pub mapped_session_identity: Option<String>,
    pub canonical_device: Option<String>,
    pub routing_scope: Option<String>,
    pub observation_started_at_ns: Option<i64>,
    pub observation_completed_at_ns: Option<i64>,
    pub coverage: String,
    pub evidence_refs: Vec<String>,
    pub contradictory_evidence_refs: Vec<String>,
    pub limitations: Vec<String>,
    pub evidence_revision: String,
}

impl BmpControlEvidence {
    pub fn unknown(reason: &str) -> Self {
        Self {
            disposition: "unknown_state".into(),
            mapped_session_identity: None,
            canonical_device: None,
            routing_scope: None,
            observation_started_at_ns: None,
            observation_completed_at_ns: None,
            coverage: "coverage_unavailable".into(),
            evidence_refs: Vec::new(),
            contradictory_evidence_refs: Vec::new(),
            limitations: vec![reason.into()],
            evidence_revision: "bmp-control-unknown-v1".into(),
        }
    }
}

impl Default for BmpControlEvidence {
    fn default() -> Self {
        Self::unknown("bmp control evidence was not supplied")
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClockAlignment {
    /// No defensible cross-clock ordering is available. Receipt and capture
    /// intervals are preserved, but physical ordering remains uncertain.
    Unknown,
    /// Episode receipt timestamps and IGP acquisition timestamps were both
    /// generated by the same trusted local clock domain. Device event times
    /// remain source-reported and are not compared directly.
    SharedTrustedLocalClock { maximum_uncertainty_ns: u64 },
}

impl Default for ClockAlignment {
    fn default() -> Self {
        Self::Unknown
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TemporalReconciliationPolicy {
    pub max_capture_interval_ns: i64,
    pub max_capture_separation_ns: i64,
    pub max_baseline_age_ns: i64,
    pub max_after_capture_delay_ns: i64,
}

impl Default for TemporalReconciliationPolicy {
    fn default() -> Self {
        Self {
            max_capture_interval_ns: 60 * 1_000_000_000,
            max_capture_separation_ns: 10 * 60 * 1_000_000_000,
            max_baseline_age_ns: 15 * 60 * 1_000_000_000,
            max_after_capture_delay_ns: 15 * 60 * 1_000_000_000,
        }
    }
}

#[derive(Clone, Debug)]
pub struct TemporalReconciliationInput<'a> {
    pub episode: &'a OperationalEpisode,
    pub before: &'a IgpTemporalPopulation,
    pub after: &'a IgpTemporalPopulation,
    pub scope: LogicalTopologyScope,
    /// Explicit endpoints for focused analysis. Production normally leaves
    /// these empty so the positively mapped dependency endpoints are used.
    pub spf_source_vertex_id: Option<&'a str>,
    pub spf_destination_vertex_id: Option<&'a str>,
    pub bmp_control: BmpControlEvidence,
    pub topology_limits: LogicalTopologyResourceLimits,
    pub spf_limits: SpfResourceLimits,
    pub temporal_policy: TemporalReconciliationPolicy,
    pub clock_alignment: ClockAlignment,
    pub known_intervening_coverage_gaps: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DependencyEvidence {
    pub qualification: String,
    pub interface_name: String,
    pub operational_scope: String,
    pub canonical_device: String,
    pub igp_identity_scope: String,
    pub network_namespace: String,
    pub local_protocol_identity: Option<String>,
    pub remote_protocol_identity: Option<String>,
    pub local_interface_address: Option<String>,
    pub remote_interface_address: Option<String>,
    pub remote_identity_kind: Option<String>,
    pub routing_context: Option<String>,
    pub protocol_domain: Option<String>,
    pub link_direction: String,
    pub candidate_count: usize,
    pub candidate_limit_exceeded: bool,
    pub conflicting_duplicate_count: usize,
    pub mapping_evidence_refs: Vec<String>,
    pub validity_interval_ns: Option<(i64, i64)>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TopologyDependencyMapping {
    pub qualification: String,
    pub before_edge_id: Option<String>,
    pub after_edge_id: Option<String>,
    pub mapping_kind: String,
    pub local_router_identity: Option<String>,
    pub remote_router_identity: Option<String>,
    pub local_interface_address: Option<String>,
    pub remote_interface_address: Option<String>,
    pub unresolved_reason: Option<String>,
    pub before_edge_evidence_refs: Vec<String>,
    pub after_edge_evidence_refs: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TopologyComparison {
    pub qualification: String,
    pub comparison_semantics: String,
    pub before_topology_content_identity: Option<String>,
    pub after_topology_content_identity: Option<String>,
    pub before_topology_evidence_identity: Option<String>,
    pub after_topology_evidence_identity: Option<String>,
    pub before_capture_id: String,
    pub after_capture_id: String,
    pub before_observation_completed_at_ns: i64,
    pub after_observation_completed_at_ns: i64,
    pub edges_only_before: Vec<String>,
    pub edges_only_after: Vec<String>,
    pub metric_changes: Vec<(String, Option<u64>, Option<u64>)>,
    pub ambiguous_parallel_edge_keys: Vec<String>,
    pub prefixes_only_before: Vec<String>,
    pub prefixes_only_after: Vec<String>,
    pub prefix_attribute_changes: Vec<String>,
    pub omitted_difference_items: usize,
    pub output_byte_limit_reached: bool,
    pub coverage_limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct LogicalPathComparison {
    pub qualification: String,
    pub before_calculation_status: String,
    pub after_calculation_status: String,
    pub before_distance_status: String,
    pub after_distance_status: String,
    pub before_path_enumeration_status: String,
    pub after_path_enumeration_status: String,
    pub before_equal_cost_path_count: Option<usize>,
    pub after_equal_cost_path_count: Option<usize>,
    pub reachability_change: String,
    pub shortest_cost_change: String,
    pub equal_cost_path_set_change: String,
    pub before_costs: Vec<u64>,
    pub after_costs: Vec<u64>,
    pub before_paths: Vec<Vec<String>>,
    pub after_paths: Vec<Vec<String>>,
    pub mapped_edge_in_before_path: bool,
    pub mapped_edge_in_after_path: bool,
    pub resource_or_truncation_limitations: Vec<String>,
    pub evidence_boundary: String,
    pub calculation_references: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct EvidenceChainEdge {
    pub relationship_type: String,
    pub qualification: String,
    pub supporting_evidence_refs: Vec<String>,
    pub validity_or_observation_interval_ns: Option<(i64, i64)>,
    pub missing_prerequisites: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TemporalReconciliationResult {
    pub schema_version: String,
    pub reconciliation_subject_id: String,
    pub reconciliation_id: String,
    pub episode_id: String,
    pub episode_evidence_revision: String,
    pub canonical_subject: String,
    pub device_address: String,
    pub interface_name: String,
    pub protocol_scope: LogicalTopologyScope,
    pub temporal_relationship: String,
    pub time_qualification: String,
    pub dependency: DependencyEvidence,
    pub adjacency_transition_qualification: String,
    pub topology_dependency_mapping: TopologyDependencyMapping,
    pub topology_comparison: TopologyComparison,
    pub logical_path_comparison: LogicalPathComparison,
    pub bmp_control_qualification: String,
    pub evidence_chain: Vec<EvidenceChainEdge>,
    pub missing_prerequisites: Vec<String>,
    pub coverage_limitations: Vec<String>,
    pub contradictory_evidence: Vec<String>,
    pub causal_qualification: String,
    pub evidence_boundary: String,
    pub resource_limitations: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, PartialOrd, Ord, Serialize, Deserialize)]
struct AdjacencySemanticKey {
    canonical_device: String,
    identity_scope: String,
    network_namespace: String,
    network_instance: Option<String>,
    protocol_instance: Option<String>,
    protocol_domain: Option<String>,
    local_interface_name: String,
    local_interface_address: Option<String>,
    remote_interface_address: Option<String>,
    local_router_identity: String,
    remote_protocol_identity: String,
    remote_identity_kind: String,
    network_type: Option<String>,
}

#[derive(Clone)]
struct QualifiedAdjacency<'a> {
    adjacency: &'a IgpAdjacencyEvidence,
    key: AdjacencySemanticKey,
    evidence_ref: String,
    rejection: Option<String>,
}

fn protocol_domain(adjacency: &IgpAdjacencyEvidence) -> Option<String> {
    match adjacency.protocol {
        IgpProtocol::Ospfv2 | IgpProtocol::Ospfv3 => adjacency
            .ospf
            .as_ref()
            .and_then(|ospf| ospf.area_id.clone()),
        IgpProtocol::Isis => adjacency
            .isis
            .as_ref()
            .and_then(|isis| isis.level.map(|l| l.to_string())),
    }
}

fn scope_matches(adjacency: &IgpAdjacencyEvidence, scope: &LogicalTopologyScope) -> bool {
    adjacency.protocol == scope.protocol
        && adjacency.network_namespace == scope.network_namespace
        && adjacency.network_instance == scope.network_instance
        && adjacency.protocol_instance == scope.protocol_instance
        && match scope.protocol {
            IgpProtocol::Ospfv2 | IgpProtocol::Ospfv3 => {
                adjacency
                    .ospf
                    .as_ref()
                    .and_then(|ospf| ospf.area_id.as_deref())
                    == scope.area.as_deref()
            }
            IgpProtocol::Isis => adjacency.isis.as_ref().and_then(|isis| isis.level) == scope.level,
        }
}

fn adjacency_evidence_ref(adjacency: &IgpAdjacencyEvidence) -> ReconcileResult<String> {
    #[derive(Serialize)]
    struct AdjacencyEvidenceIdentity<'a> {
        protocol: crate::igp::IgpProtocol,
        canonical_device: &'a Option<String>,
        identity_scope: &'a str,
        network_namespace: &'a str,
        network_instance: &'a Option<String>,
        protocol_instance: &'a Option<String>,
        local_interface_name: &'a Option<String>,
        local_interface_address: &'a Option<String>,
        remote_interface_address: &'a Option<String>,
        remote_adjacency_identity: &'a str,
        remote_identity_kind: &'a str,
        state: &'a Option<String>,
        convergence_state: &'a Option<String>,
        ospf: &'a Option<crate::igp::OspfAdjacencyDetails>,
        batch_identity: &'a Option<String>,
        raw_sha256: &'a str,
        parser_revision: &'a str,
    }
    Ok(format!(
        "igp-adjacency-evidence-v1-{}",
        stable_hash(&AdjacencyEvidenceIdentity {
            protocol: adjacency.protocol,
            canonical_device: &adjacency.canonical_device,
            identity_scope: &adjacency.identity_scope,
            network_namespace: &adjacency.network_namespace,
            network_instance: &adjacency.network_instance,
            protocol_instance: &adjacency.protocol_instance,
            local_interface_name: &adjacency.local_interface_name,
            local_interface_address: &adjacency.local_interface_address,
            remote_interface_address: &adjacency.remote_interface_address,
            remote_adjacency_identity: &adjacency.remote_adjacency_identity,
            remote_identity_kind: &adjacency.remote_identity_kind,
            state: &adjacency.state,
            convergence_state: &adjacency.convergence_state,
            ospf: &adjacency.ospf,
            batch_identity: &adjacency.provenance.batch_identity,
            raw_sha256: &adjacency.provenance.raw_sha256,
            parser_revision: &adjacency.provenance.parser_revision,
        })?
    ))
}

fn qualify_adjacency<'a>(
    adjacency: &'a IgpAdjacencyEvidence,
    population: &IgpTemporalPopulation,
    subject: &CanonicalOperationalSubject,
    episode_interface: &str,
    scope: &LogicalTopologyScope,
) -> ReconcileResult<Option<QualifiedAdjacency<'a>>> {
    if adjacency.local_interface_name.as_deref() != Some(episode_interface)
        || !scope_matches(adjacency, scope)
    {
        return Ok(None);
    }
    let evidence_ref = adjacency_evidence_ref(adjacency)?;
    let reject = |reason: &str| {
        Ok(Some(QualifiedAdjacency {
            adjacency,
            key: AdjacencySemanticKey {
                canonical_device: String::new(),
                identity_scope: String::new(),
                network_namespace: String::new(),
                network_instance: None,
                protocol_instance: None,
                protocol_domain: None,
                local_interface_name: episode_interface.into(),
                local_interface_address: None,
                remote_interface_address: None,
                local_router_identity: String::new(),
                remote_protocol_identity: String::new(),
                remote_identity_kind: String::new(),
                network_type: None,
            },
            evidence_ref: evidence_ref.clone(),
            rejection: Some(reason.into()),
        }))
    };
    if adjacency.canonical_device.as_deref() != Some(subject.device_identity.as_str()) {
        return reject("canonical_device_mismatch");
    }
    if subject
        .validate_igp_inventory_compatibility(
            &adjacency.identity_scope,
            &population.canonical_device,
        )
        .is_err()
    {
        return reject("identity_scope_incompatible");
    }
    if adjacency.identity_scope != population.identity_scope
        || adjacency.network_namespace != population.network_namespace
        || adjacency.network_namespace != scope.network_namespace
    {
        return reject("network_scope_mismatch");
    }
    if adjacency.identity_conflict
        || !matches!(
            adjacency.identity_completeness,
            IgpIdentityCompleteness::CompleteScopedSemanticIdentity
                | IgpIdentityCompleteness::TopologyEligible
        )
    {
        return reject("identity_incomplete_or_conflicting");
    }
    if adjacency.remote_adjacency_identity.trim().is_empty()
        || adjacency
            .remote_adjacency_identity
            .chars()
            .any(char::is_control)
        || adjacency.remote_identity_kind.trim().is_empty()
    {
        return reject("remote_protocol_identity_malformed");
    }
    if adjacency.lifecycle != "directly_observed"
        || adjacency.acquisition_coverage != "single_fixed_command_bounded"
    {
        return reject("authority_or_lifecycle_unqualified");
    }
    if adjacency.provenance.batch_identity.as_deref()
        != Some(population.adjacency_family.batch_identity.as_str())
    {
        return reject("capture_membership_unestablished");
    }
    // FRR OSPFv2 neighbor output often does not expose the local router ID.
    // Do not substitute inventory identity; preserve it as unknown here and
    // let LSDB/interface evidence either establish it positively or leave
    // topology linkage unresolved.
    let local_router_identity = adjacency
        .ospf
        .as_ref()
        .and_then(|ospf| ospf.router_id.clone())
        .unwrap_or_default();
    let key = AdjacencySemanticKey {
        canonical_device: adjacency.canonical_device.clone().unwrap_or_default(),
        identity_scope: adjacency.identity_scope.clone(),
        network_namespace: adjacency.network_namespace.clone(),
        network_instance: adjacency.network_instance.clone(),
        protocol_instance: adjacency.protocol_instance.clone(),
        protocol_domain: protocol_domain(adjacency),
        local_interface_name: episode_interface.into(),
        local_interface_address: adjacency.local_interface_address.clone(),
        remote_interface_address: adjacency.remote_interface_address.clone(),
        local_router_identity,
        remote_protocol_identity: adjacency.remote_adjacency_identity.clone(),
        remote_identity_kind: adjacency.remote_identity_kind.clone(),
        network_type: adjacency
            .ospf
            .as_ref()
            .and_then(|ospf| ospf.network_type.clone()),
    };
    Ok(Some(QualifiedAdjacency {
        adjacency,
        key,
        evidence_ref,
        rejection: None,
    }))
}

fn select_dependency<'a>(
    population: &'a IgpTemporalPopulation,
    subject: &CanonicalOperationalSubject,
    episode_interface: &str,
    scope: &LogicalTopologyScope,
) -> ReconcileResult<(
    String,
    Option<QualifiedAdjacency<'a>>,
    Vec<QualifiedAdjacency<'a>>,
    bool,
    usize,
    usize,
)> {
    let mut candidates = Vec::new();
    let mut truncated = false;
    for adjacency in &population.adjacencies {
        if let Some(candidate) =
            qualify_adjacency(adjacency, population, subject, episode_interface, scope)?
        {
            if candidates.len() >= MAX_DEPENDENCY_CANDIDATES {
                truncated = true;
                break;
            }
            candidates.push(candidate);
        }
    }
    let positive: Vec<_> = candidates
        .iter()
        .filter(|c| c.rejection.is_none())
        .collect();
    let rejected = candidates.len().saturating_sub(positive.len());
    let mut compatible: BTreeMap<AdjacencySemanticKey, Vec<&QualifiedAdjacency<'_>>> =
        BTreeMap::new();
    let mut conflicts = 0usize;
    for candidate in positive {
        compatible
            .entry(candidate.key.clone())
            .or_default()
            .push(candidate);
    }
    let mut selected: Option<&QualifiedAdjacency<'_>> = None;
    if compatible.len() == 1 {
        if let Some(group) = compatible.values().next() {
            let first = group[0];
            let semantic_state = (
                &first.adjacency.state,
                &first.adjacency.convergence_state,
                &first.adjacency.lifecycle,
                &first.adjacency.provenance.batch_identity,
                &first.adjacency.provenance.raw_sha256,
            );
            let compatible_duplicates = group.iter().all(|item| {
                (
                    &item.adjacency.state,
                    &item.adjacency.convergence_state,
                    &item.adjacency.lifecycle,
                    &item.adjacency.provenance.batch_identity,
                    &item.adjacency.provenance.raw_sha256,
                ) == semantic_state
            });
            if compatible_duplicates {
                selected = Some(first);
            } else {
                conflicts += group.len().saturating_sub(1);
            }
        }
    } else if compatible.len() > 1 {
        conflicts = compatible.len().saturating_sub(1);
    }
    let qualification = if truncated {
        "dependency_unknown_candidate_limit_exceeded"
    } else if candidates.is_empty() {
        "dependency_not_observed"
    } else if selected.is_some() {
        "dependency_positively_established"
    } else if conflicts > 0 || compatible.len() > 1 {
        "dependency_ambiguous_conflicting_or_multiple_neighbors"
    } else {
        "dependency_unqualified_incomplete_identity_or_provenance"
    };
    let selected = selected.cloned();
    Ok((
        qualification.into(),
        selected,
        candidates,
        truncated,
        rejected,
        conflicts,
    ))
}

fn topology_input<'a>(
    population: &'a IgpTemporalPopulation,
    scope: LogicalTopologyScope,
    limits: LogicalTopologyResourceLimits,
) -> LogicalTopologyInput<'a> {
    LogicalTopologyInput {
        entries: &population.link_state_entries,
        scope,
        analysis_time_ns: population.acquisition_completed_at_ns,
        analysis_mode: if population.synthetic_control {
            "synthetic_control".into()
        } else {
            "historical_retained".into()
        },
        source_qualification: population.lsdb_family.source_qualification.clone(),
        observation_freshness: "historical".into(),
        population_coverage: population.lsdb_family.population_coverage,
        declared_scope: population.lsdb_family.declared_scope,
        capture_identity: Some(population.lsdb_family.capture_id.clone()),
        observation_started_at_ns: population.lsdb_family.acquisition_started_at_ns,
        observation_completed_at_ns: population.lsdb_family.acquisition_completed_at_ns,
        normalization_omissions: population.lsdb_family.normalization_omissions,
        retention_omissions: population.lsdb_family.retention_omissions,
        input_conflicts: population.lsdb_family.input_conflicts,
        legacy_parser_revision_entries: population.lsdb_family.legacy_parser_revision_entries,
        resource_limits: limits,
    }
}

fn topology_content_identity(topology: &LogicalTopology) -> ReconcileResult<String> {
    #[derive(Serialize)]
    struct VertexIdentity<'a> {
        kind: &'a LogicalVertexKind,
        identity: &'a str,
        identity_kind: &'a str,
        unresolved: bool,
    }
    #[derive(Serialize)]
    struct EdgeIdentity<'a> {
        source: &'a str,
        target: &'a str,
        relationship_type: &'a str,
        directed: bool,
        metric: Option<u64>,
        metric_source: &'a str,
        topology_id: &'a Option<String>,
        local_interface_address: &'a Option<String>,
        remote_interface_address: &'a Option<String>,
        local_interface_id: &'a Option<String>,
        remote_interface_id: &'a Option<String>,
        resolution_status: &'a str,
    }
    #[derive(Serialize)]
    struct PrefixIdentity<'a> {
        prefix: &'a str,
        advertiser_vertex_id: &'a str,
        metric: Option<u64>,
        external: Option<bool>,
        address_family: &'a Option<String>,
        attachment_state: &'a Option<String>,
    }
    let mut vertices: Vec<_> = topology
        .vertices
        .iter()
        .map(|v| VertexIdentity {
            kind: &v.kind,
            identity: &v.identity,
            identity_kind: &v.identity_kind,
            unresolved: v.unresolved,
        })
        .collect();
    vertices.sort_by_key(|v| (v.identity, v.identity_kind, v.unresolved));
    let mut edges: Vec<_> = topology
        .edges
        .iter()
        .map(|edge| EdgeIdentity {
            source: &edge.source_vertex_id,
            target: &edge.target_vertex_id,
            relationship_type: &edge.relationship_type,
            directed: edge.directed,
            metric: edge.metric,
            metric_source: &edge.metric_source,
            topology_id: &edge.topology_id,
            local_interface_address: &edge.local_interface_address,
            remote_interface_address: &edge.remote_interface_address,
            local_interface_id: &edge.local_interface_id,
            remote_interface_id: &edge.remote_interface_id,
            resolution_status: &edge.resolution_status,
        })
        .collect();
    edges.sort_by(|left, right| {
        (
            left.source,
            left.target,
            left.relationship_type,
            left.directed,
            left.topology_id,
            left.local_interface_address,
            left.remote_interface_address,
            left.local_interface_id,
            left.remote_interface_id,
            left.metric,
            left.metric_source,
            left.resolution_status,
        )
            .cmp(&(
                right.source,
                right.target,
                right.relationship_type,
                right.directed,
                right.topology_id,
                right.local_interface_address,
                right.remote_interface_address,
                right.local_interface_id,
                right.remote_interface_id,
                right.metric,
                right.metric_source,
                right.resolution_status,
            ))
    });
    let mut prefixes: Vec<_> = topology
        .prefixes
        .iter()
        .map(|p| PrefixIdentity {
            prefix: &p.prefix,
            advertiser_vertex_id: &p.advertiser_vertex_id,
            metric: p.metric,
            external: p.external,
            address_family: &p.address_family,
            attachment_state: &p.attachment_state,
        })
        .collect();
    prefixes.sort_by(|left, right| {
        (
            left.prefix,
            left.advertiser_vertex_id,
            left.metric,
            left.external,
            left.address_family,
            left.attachment_state,
        )
            .cmp(&(
                right.prefix,
                right.advertiser_vertex_id,
                right.metric,
                right.external,
                right.address_family,
                right.attachment_state,
            ))
    });
    Ok(format!(
        "logical-topology-content-v1-{}",
        stable_hash(&(TOPOLOGY_COMPARISON_SEMANTICS, vertices, edges, prefixes))?
    ))
}

fn topology_evidence_identity(
    topology: &LogicalTopology,
    population: &IgpTemporalPopulation,
) -> ReconcileResult<String> {
    Ok(format!(
        "logical-topology-evidence-v1-{}",
        stable_hash(&(
            TEMPORAL_RECONCILIATION_SCHEMA_VERSION,
            &topology.scope,
            &topology.capture_identity,
            &population.evidence_revision,
            &population.lsdb_family.normalized_evidence_digest,
            topology.input_advertisements,
            topology.compatible_advertisements,
            topology.excluded_advertisements,
        ))?
    ))
}

fn limited_total(
    collections: &mut [Vec<String>],
    metric_changes: &mut Vec<(String, Option<u64>, Option<u64>)>,
) -> (usize, bool) {
    let mut total: usize = collections.iter().map(Vec::len).sum::<usize>() + metric_changes.len();
    let original = total;
    let mut remaining = MAX_TOPOLOGY_DIFFERENCE_ITEMS;
    for collection in collections.iter_mut() {
        let keep = collection.len().min(remaining);
        collection.truncate(keep);
        remaining = remaining.saturating_sub(keep);
    }
    let keep_metrics = metric_changes.len().min(remaining);
    metric_changes.truncate(keep_metrics);
    total = collections.iter().map(Vec::len).sum::<usize>() + metric_changes.len();
    (original.saturating_sub(total), original > total)
}

fn topology_edge_comparison_key(edge: &crate::igp_topology::LogicalTopologyEdge) -> String {
    fn field(hasher: &mut Sha256, value: &str) {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    fn optional(hasher: &mut Sha256, value: &Option<String>) {
        match value {
            Some(value) => {
                hasher.update([1]);
                field(hasher, value);
            }
            None => hasher.update([0]),
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(b"logical-edge-content-key-v1\0");
    field(&mut hasher, &edge.source_vertex_id);
    field(&mut hasher, &edge.target_vertex_id);
    field(&mut hasher, &edge.relationship_type);
    hasher.update([u8::from(edge.directed)]);
    optional(&mut hasher, &edge.topology_id);
    optional(&mut hasher, &edge.local_interface_address);
    optional(&mut hasher, &edge.remote_interface_address);
    optional(&mut hasher, &edge.local_interface_id);
    optional(&mut hasher, &edge.remote_interface_id);
    format!(
        "logical-edge-content-key-{}",
        hex::encode(hasher.finalize())
    )
}

fn compare_topologies(
    before: &LogicalTopology,
    after: &LogicalTopology,
    before_identity: &str,
    after_identity: &str,
    before_evidence_identity: &str,
    after_evidence_identity: &str,
    input: &TemporalReconciliationInput<'_>,
) -> ReconcileResult<TopologyComparison> {
    let mut before_edge_groups: BTreeMap<String, Vec<_>> = BTreeMap::new();
    let mut after_edge_groups: BTreeMap<String, Vec<_>> = BTreeMap::new();
    for edge in &before.edges {
        before_edge_groups
            .entry(topology_edge_comparison_key(edge))
            .or_default()
            .push(edge);
    }
    for edge in &after.edges {
        after_edge_groups
            .entry(topology_edge_comparison_key(edge))
            .or_default()
            .push(edge);
    }
    let mut edges_only_before: Vec<String> = before_edge_groups
        .keys()
        .filter(|id| !after_edge_groups.contains_key(*id))
        .cloned()
        .collect();
    let mut edges_only_after: Vec<String> = after_edge_groups
        .keys()
        .filter(|id| !before_edge_groups.contains_key(*id))
        .cloned()
        .collect();
    let mut metric_changes = Vec::new();
    let mut ambiguous_parallel_edge_keys = Vec::new();
    for (key, before_group) in &before_edge_groups {
        let Some(after_group) = after_edge_groups.get(key) else {
            continue;
        };
        if before_group.len() != 1 || after_group.len() != 1 {
            ambiguous_parallel_edge_keys.push(key.clone());
            continue;
        }
        let before_edge = before_group[0];
        let after_edge = after_group[0];
        if before_edge.metric != after_edge.metric {
            metric_changes.push((key.clone(), before_edge.metric, after_edge.metric));
        }
    }
    let prefix_key = |p: &crate::igp_topology::LogicalTopologyPrefix| {
        format!(
            "{}|{}|{}|{:?}|{:?}",
            p.prefix,
            p.advertiser_vertex_id,
            p.address_family.as_deref().unwrap_or(""),
            p.external,
            p.attachment_state
        )
    };
    let before_prefixes: BTreeMap<_, _> =
        before.prefixes.iter().map(|p| (prefix_key(p), p)).collect();
    let after_prefixes: BTreeMap<_, _> =
        after.prefixes.iter().map(|p| (prefix_key(p), p)).collect();
    let mut prefixes_only_before: Vec<String> = before_prefixes
        .keys()
        .filter(|id| !after_prefixes.contains_key(*id))
        .cloned()
        .collect();
    let mut prefixes_only_after: Vec<String> = after_prefixes
        .keys()
        .filter(|id| !before_prefixes.contains_key(*id))
        .cloned()
        .collect();
    let mut prefix_attribute_changes = Vec::new();
    for (id, before_prefix) in &before_prefixes {
        if let Some(after_prefix) = after_prefixes.get(id)
            && (before_prefix.metric != after_prefix.metric
                || before_prefix.external != after_prefix.external
                || before_prefix.attachment_state != after_prefix.attachment_state)
        {
            prefix_attribute_changes.push(format!(
                "{id}|metric:{:?}->{:?}|external:{:?}->{:?}",
                before_prefix.metric,
                after_prefix.metric,
                before_prefix.external,
                after_prefix.external
            ));
        }
    }
    let mut truncated_count;
    {
        let mut collections = [
            &mut edges_only_before,
            &mut edges_only_after,
            &mut prefixes_only_before,
            &mut prefixes_only_after,
            &mut prefix_attribute_changes,
        ];
        let mut vecs: Vec<Vec<String>> = collections.iter_mut().map(|v| (*v).clone()).collect();
        let (omitted, _) = limited_total(&mut vecs, &mut metric_changes);
        truncated_count = omitted;
        edges_only_before = vecs.remove(0);
        edges_only_after = vecs.remove(0);
        prefixes_only_before = vecs.remove(0);
        prefixes_only_after = vecs.remove(0);
        prefix_attribute_changes = vecs.remove(0);
    }
    let used_items = edges_only_before.len()
        + edges_only_after.len()
        + prefixes_only_before.len()
        + prefixes_only_after.len()
        + prefix_attribute_changes.len()
        + metric_changes.len();
    let ambiguous_original = ambiguous_parallel_edge_keys.len();
    let ambiguous_keep =
        ambiguous_original.min(MAX_TOPOLOGY_DIFFERENCE_ITEMS.saturating_sub(used_items));
    ambiguous_parallel_edge_keys.truncate(ambiguous_keep);
    truncated_count += ambiguous_original.saturating_sub(ambiguous_keep);
    let mut coverage_limitations = Vec::new();
    for (label, population, topology) in [
        ("before", input.before, before),
        ("after", input.after, after),
    ] {
        if population.lsdb_family.population_coverage != ScopedPopulationCoverage::Complete
            || population.lsdb_family.declared_scope
                != AcquisitionScopeContract::CompleteScopedTable
        {
            coverage_limitations.push(format!(
                "{label}:partial_or_unknown_lsdb_coverage_omission_is_not_withdrawal"
            ));
        }
        if population.lsdb_family.normalization_omissions > 0
            || population.lsdb_family.retention_omissions > 0
            || population.lsdb_family.input_conflicts > 0
            || population.lsdb_family.legacy_parser_revision_entries > 0
        {
            coverage_limitations.push(format!(
                "{label}:normalization_retention_conflict_or_legacy_parser_accounting nonzero"
            ));
        }
        if topology.omitted_vertices > 0
            || topology.omitted_edges > 0
            || topology.omitted_prefixes > 0
        {
            coverage_limitations.push(format!(
                "{label}:topology_projection_resource_bound_reached"
            ));
        }
    }
    if before.construction_eligibility != "logical_topology_derived_from_compatible_lsdb_evidence"
        || after.construction_eligibility
            != "logical_topology_derived_from_compatible_lsdb_evidence"
    {
        coverage_limitations.push("topology_construction_not_definitive".into());
    }
    if truncated_count > 0 {
        coverage_limitations.push(
            "topology_difference_output_truncated_no_uniqueness_or_completeness_conclusion".into(),
        );
    }
    let mut comparison = TopologyComparison {
        qualification: String::new(),
        comparison_semantics: TOPOLOGY_COMPARISON_SEMANTICS.into(),
        before_topology_content_identity: Some(before_identity.into()),
        after_topology_content_identity: Some(after_identity.into()),
        before_topology_evidence_identity: Some(before_evidence_identity.into()),
        after_topology_evidence_identity: Some(after_evidence_identity.into()),
        before_capture_id: input.before.capture_id.clone(),
        after_capture_id: input.after.capture_id.clone(),
        before_observation_completed_at_ns: input.before.acquisition_completed_at_ns,
        after_observation_completed_at_ns: input.after.acquisition_completed_at_ns,
        edges_only_before,
        edges_only_after,
        metric_changes,
        ambiguous_parallel_edge_keys,
        prefixes_only_before,
        prefixes_only_after,
        prefix_attribute_changes,
        omitted_difference_items: truncated_count,
        output_byte_limit_reached: false,
        coverage_limitations: coverage_limitations.clone(),
    };
    let mut bytes = serialized_len(&comparison)?;
    if bytes > MAX_TOPOLOGY_COMPARISON_BYTES {
        comparison.output_byte_limit_reached = true;
        comparison.edges_only_before.clear();
        comparison.edges_only_after.clear();
        comparison.metric_changes.clear();
        comparison.ambiguous_parallel_edge_keys.clear();
        comparison.prefixes_only_before.clear();
        comparison.prefixes_only_after.clear();
        comparison.prefix_attribute_changes.clear();
        comparison.omitted_difference_items = comparison.omitted_difference_items.max(1);
        comparison
            .coverage_limitations
            .push("topology_comparison_byte_limit_reached_details_suppressed".into());
        bytes = serialized_len(&comparison)?;
        let _ = bytes;
    }
    if !comparison.ambiguous_parallel_edge_keys.is_empty()
        && !comparison.coverage_limitations.iter().any(|item| {
            item == "parallel_or_unresolved_edge_instances_ambiguous_metric_comparison_suppressed"
        })
    {
        comparison.coverage_limitations.push(
            "parallel_or_unresolved_edge_instances_ambiguous_metric_comparison_suppressed".into(),
        );
    }
    comparison.qualification = if !comparison.coverage_limitations.is_empty() {
        "advertised_topology_comparison_coverage_limited".into()
    } else if before_identity == after_identity {
        "selected_logical_topology_projection_unchanged_in_selected_complete_captures".into()
    } else {
        "selected_logical_topology_projection_difference_observed".into()
    };
    Ok(comparison)
}

fn vertex_for_router<'a>(
    topology: &'a LogicalTopology,
    router: &str,
) -> Option<&'a crate::igp_topology::LogicalTopologyVertex> {
    topology
        .vertices
        .iter()
        .find(|v| v.kind == LogicalVertexKind::OspfRouter && v.identity == router && !v.unresolved)
}

fn map_dependency_to_topology(
    dependency: &DependencyEvidence,
    before_topology: &LogicalTopology,
    after_topology: &LogicalTopology,
) -> TopologyDependencyMapping {
    let mut mapping = TopologyDependencyMapping {
        qualification: "dependency_unresolved_topology_linkage_suppressed".into(),
        before_edge_id: None,
        after_edge_id: None,
        mapping_kind: "unmapped".into(),
        local_router_identity: dependency.local_protocol_identity.clone(),
        remote_router_identity: dependency.remote_protocol_identity.clone(),
        local_interface_address: None,
        remote_interface_address: None,
        unresolved_reason: Some("dependency unresolved".into()),
        before_edge_evidence_refs: Vec::new(),
        after_edge_evidence_refs: Vec::new(),
    };
    if dependency.qualification != "dependency_positively_established" {
        return mapping;
    }
    let Some(remote) = dependency.remote_protocol_identity.as_deref() else {
        mapping.unresolved_reason = Some("remote protocol router identity missing".into());
        return mapping;
    };
    if dependency.remote_identity_kind.as_deref() != Some("ospf_neighbor_router_id") {
        mapping.unresolved_reason =
            Some("remote protocol identity is not a positively established OSPF router id".into());
        return mapping;
    }
    let Some(remote_vertex) = vertex_for_router(before_topology, remote) else {
        mapping.unresolved_reason =
            Some("remote router vertex absent or unresolved in before topology".into());
        return mapping;
    };
    let interface_matches = |edge: &&crate::igp_topology::LogicalTopologyEdge| {
        dependency
            .local_interface_address
            .as_ref()
            .is_none_or(|address| edge.local_interface_address.as_ref() == Some(address))
            && dependency
                .remote_interface_address
                .as_ref()
                .is_none_or(|address| {
                    edge.remote_interface_address.is_none()
                        || edge.remote_interface_address.as_ref() == Some(address)
                })
    };
    let mut inferred_local = dependency
        .local_protocol_identity
        .clone()
        .filter(|v| !v.is_empty());
    if inferred_local.is_none() {
        let local_identities: BTreeSet<&str> = before_topology
            .edges
            .iter()
            .filter(|edge| {
                edge.target_vertex_id == remote_vertex.id
                    && edge.directed
                    && edge.relationship_type == "point_to_point"
                    && interface_matches(&edge)
            })
            .filter_map(|edge| {
                before_topology
                    .vertices
                    .iter()
                    .find(|vertex| vertex.id == edge.source_vertex_id && !vertex.unresolved)
                    .map(|vertex| vertex.identity.as_str())
            })
            .collect();
        if local_identities.len() == 1 {
            inferred_local = local_identities.into_iter().next().map(str::to_string);
        }
    }
    let Some(local) = inferred_local.as_deref() else {
        mapping.unresolved_reason = Some("local protocol router identity absent from neighbor evidence and not uniquely established by LSDB/interface evidence".into());
        return mapping;
    };
    mapping.local_router_identity = Some(local.to_string());
    let Some(local_vertex) = vertex_for_router(before_topology, local) else {
        mapping.unresolved_reason =
            Some("local router vertex absent or unresolved in before topology".into());
        return mapping;
    };
    let candidates: Vec<_> = before_topology
        .edges
        .iter()
        .filter(|edge| {
            edge.source_vertex_id == local_vertex.id
                && edge.target_vertex_id == remote_vertex.id
                && edge.directed
                && edge.relationship_type == "point_to_point"
                && interface_matches(&edge)
        })
        .collect();
    if candidates.is_empty() {
        if before_topology.edges.iter().any(|edge| {
            edge.source_vertex_id == local_vertex.id
                && (edge.relationship_type == "transit_network"
                    || edge.target_vertex_id.contains("transit"))
        }) {
            mapping.mapping_kind = "ospf_broadcast_transit_network".into();
            mapping.unresolved_reason = Some("broadcast network adjacency is not a direct router-to-router edge; positive DR/transit evidence is required".into());
        } else {
            mapping.unresolved_reason =
                Some("no positively matching directed point-to-point advertised edge".into());
        }
        return mapping;
    }
    if candidates.len() != 1 {
        mapping.mapping_kind = "ospf_parallel_point_to_point_links".into();
        mapping.unresolved_reason = Some("parallel advertised links remain distinct but interface-address evidence is insufficient for a unique mapping".into());
        return mapping;
    }
    let edge = candidates[0];
    mapping.qualification = "topology_dependency_positively_mapped".into();
    mapping.mapping_kind = "ospfv2_directed_point_to_point_advertised_edge".into();
    mapping.before_edge_id = Some(edge.id.clone());
    mapping.before_edge_evidence_refs = edge.evidence_refs.clone();
    mapping.local_interface_address = edge.local_interface_address.clone();
    mapping.remote_interface_address = edge.remote_interface_address.clone();
    let before_key = topology_edge_comparison_key(edge);
    let after_matches: Vec<_> = after_topology
        .edges
        .iter()
        .filter(|after_edge| topology_edge_comparison_key(after_edge) == before_key)
        .collect();
    mapping.after_edge_id = if after_matches.len() == 1 {
        mapping.after_edge_evidence_refs = after_matches[0].evidence_refs.clone();
        Some(after_matches[0].id.clone())
    } else {
        None
    };
    mapping.unresolved_reason = None;
    mapping
}

fn spf_limitations(result: &LogicalSpfResult, label: &str) -> Vec<String> {
    let mut out = Vec::new();
    if result.resource_bound_exhausted {
        out.push(format!("{label}:spf_resource_bound_exhausted"));
    }
    if result.path_enumeration_truncated || result.enumeration_work_limit_exhausted {
        out.push(format!("{label}:path_enumeration_truncated"));
    }
    if result.predecessors_truncated > 0 {
        out.push(format!("{label}:predecessor_truncated"));
    }
    if result.additional_equal_cost_alternatives_unknown
        || result.omitted_equal_cost_alternatives > 0
    {
        out.push(format!("{label}:equal_cost_alternatives_incomplete"));
    }
    if result.missing_metric_edges_excluded > 0
        || result.overflow_edges_excluded > 0
        || result.unresolved_or_ineligible_edges_excluded > 0
        || result.malformed_edges_excluded > 0
    {
        out.push(format!("{label}:eligible_edges_excluded_or_malformed"));
    }
    if result.evidence_refs_truncated {
        out.push(format!("{label}:path_evidence_refs_truncated"));
    }
    out
}

fn spf_calculation_reference(
    label: &str,
    result: &LogicalSpfResult,
    topology_evidence_identity: &str,
) -> ReconcileResult<String> {
    Ok(format!(
        "logical-spf-calculation-v1-{label}-{}",
        stable_hash(&(
            TEMPORAL_RECONCILIATION_SCHEMA_VERSION,
            topology_evidence_identity,
            &result.source_vertex_id,
            &result.destination_vertex_id,
            &result.calculation_status,
            &result.distance_status,
            &result.path_enumeration_status,
            result.equal_cost_path_count,
            result.omitted_equal_cost_alternatives,
            result.additional_equal_cost_alternatives_unknown,
            result.resource_bound_exhausted,
            result.predecessors_truncated,
            result.path_enumeration_truncated,
            result
                .paths
                .iter()
                .map(|p| (&p.edges, p.cost))
                .collect::<Vec<_>>(),
            &result.topology_analysis_time_ns,
        ))?
    ))
}

fn compare_spf(
    before: &LogicalSpfResult,
    after: &LogicalSpfResult,
    before_topology_evidence_identity: &str,
    after_topology_evidence_identity: &str,
    topology_limitations: &[String],
    mapped_edge_key: Option<&str>,
    before_edge_key_by_id: &BTreeMap<String, String>,
    after_edge_key_by_id: &BTreeMap<String, String>,
) -> ReconcileResult<LogicalPathComparison> {
    let canonical_paths = |result: &LogicalSpfResult, keys: &BTreeMap<String, String>| {
        result
            .paths
            .iter()
            .map(|path| {
                path.edges
                    .iter()
                    .map(|edge| keys.get(edge).cloned().unwrap_or_else(|| edge.clone()))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    };
    let before_paths: Vec<Vec<String>> = canonical_paths(before, before_edge_key_by_id);
    let after_paths: Vec<Vec<String>> = canonical_paths(after, after_edge_key_by_id);
    let before_costs: Vec<u64> = before.paths.iter().map(|path| path.cost).collect();
    let after_costs: Vec<u64> = after.paths.iter().map(|path| path.cost).collect();
    let mut limitations = topology_limitations.to_vec();
    limitations.extend(spf_limitations(before, "before"));
    limitations.extend(spf_limitations(after, "after"));
    limitations.sort();
    limitations.dedup();

    let before_reachable_definitive =
        before.distance_status == "established" && !before.paths.is_empty();
    let after_reachable_definitive =
        after.distance_status == "established" && !after.paths.is_empty();
    let before_unreachable_definitive = before.calculation_status
        == "destination_unreachable_in_complete_eligible_logical_topology";
    let after_unreachable_definitive =
        after.calculation_status == "destination_unreachable_in_complete_eligible_logical_topology";
    let reachability_change = if before_reachable_definitive && after_unreachable_definitive {
        "reachable_to_unreachable_in_complete_eligible_logical_topology"
    } else if before_unreachable_definitive && after_reachable_definitive {
        "unreachable_to_reachable_in_complete_eligible_logical_topology"
    } else if before_reachable_definitive && after_reachable_definitive {
        "reachable_in_both_complete_eligible_logical_topologies"
    } else {
        "reachability_unknown_or_provisional"
    };

    let before_cost = before_costs.iter().copied().min();
    let after_cost = after_costs.iter().copied().min();
    let shortest_cost_change = match (
        before.distance_status.as_str(),
        after.distance_status.as_str(),
        before_cost,
        after_cost,
    ) {
        ("established", "established", Some(b), Some(a)) if b == a => {
            "shortest_path_cost_unchanged"
        }
        ("established", "established", Some(_), Some(_)) => "shortest_path_cost_changed",
        ("established", "established", _, _) => "shortest_path_cost_unknown",
        _ => "shortest_path_cost_not_comparable",
    };
    let before_path_set_complete = before.path_enumeration_status == "complete"
        && !before.additional_equal_cost_alternatives_unknown
        && before.equal_cost_path_count.is_some();
    let after_path_set_complete = after.path_enumeration_status == "complete"
        && !after.additional_equal_cost_alternatives_unknown
        && after.equal_cost_path_count.is_some();
    let equal_cost_path_set_change = if before_path_set_complete && after_path_set_complete {
        if before_paths.iter().cloned().collect::<BTreeSet<_>>()
            == after_paths.iter().cloned().collect::<BTreeSet<_>>()
        {
            "equal_cost_path_set_unchanged"
        } else {
            "equal_cost_path_set_changed"
        }
    } else if before.paths.is_empty() && after.paths.is_empty() {
        "equal_cost_path_set_not_applicable_no_established_path"
    } else {
        "equal_cost_path_set_partial_or_unknown_not_absent"
    };
    let mapped_before = mapped_edge_key.is_some_and(|edge| {
        before_paths
            .iter()
            .any(|path| path.iter().any(|item| item == edge))
    });
    let mapped_after = mapped_edge_key.is_some_and(|edge| {
        after_paths
            .iter()
            .any(|path| path.iter().any(|item| item == edge))
    });
    let provisional = !limitations.is_empty()
        || reachability_change == "reachability_unknown_or_provisional"
        || before.calculation_status
            == "destination_unknown_because_topology_or_enumeration_incomplete"
        || after.calculation_status
            == "destination_unknown_because_topology_or_enumeration_incomplete";
    let qualification = if provisional {
        "logical_path_comparison_suppressed_or_provisional"
    } else if reachability_change.starts_with("reachable_to_unreachable")
        || reachability_change.starts_with("unreachable_to_reachable")
    {
        "logical_reachability_changed"
    } else if shortest_cost_change == "shortest_path_cost_changed" {
        "logical_shortest_path_cost_changed"
    } else if equal_cost_path_set_change == "equal_cost_path_set_changed" {
        "logical_equal_cost_path_set_changed"
    } else {
        "logical_path_unchanged"
    };
    Ok(LogicalPathComparison {
        qualification: qualification.into(),
        before_calculation_status: before.calculation_status.clone(),
        after_calculation_status: after.calculation_status.clone(),
        before_distance_status: before.distance_status.clone(),
        after_distance_status: after.distance_status.clone(),
        before_path_enumeration_status: before.path_enumeration_status.clone(),
        after_path_enumeration_status: after.path_enumeration_status.clone(),
        before_equal_cost_path_count: before.equal_cost_path_count,
        after_equal_cost_path_count: after.equal_cost_path_count,
        reachability_change: reachability_change.into(),
        shortest_cost_change: shortest_cost_change.into(),
        equal_cost_path_set_change: equal_cost_path_set_change.into(),
        before_costs,
        after_costs,
        before_paths,
        after_paths,
        mapped_edge_in_before_path: mapped_before,
        mapped_edge_in_after_path: mapped_after,
        resource_or_truncation_limitations: limitations,
        evidence_boundary: LOGICAL_PATH_SEMANTIC_BOUNDARY.into(),
        calculation_references: vec![
            spf_calculation_reference("before", before, before_topology_evidence_identity)?,
            spf_calculation_reference("after", after, after_topology_evidence_identity)?,
        ],
    })
}

/// Select the observation boundary supported by the episode evidence. Durable
/// core admission is preferred because it is the only boundary that can be in
/// the core clock domain without trusting a remote collector. Legacy/synthetic
/// evidence falls back to collector receipt explicitly as non-core evidence.
pub fn episode_observation_boundary_ns(episode: &OperationalEpisode) -> (u64, u64, &'static str) {
    if episode.durable_admission_time_range_ns.0 > 0 {
        (
            episode.durable_admission_time_range_ns.0,
            episode.durable_admission_time_range_ns.1,
            "core_durable_admission_receipt",
        )
    } else if episode.core_received_time_range_ns.0 > 0 {
        (
            episode.core_received_time_range_ns.0,
            episode.core_received_time_range_ns.1,
            "core_ingest_receipt",
        )
    } else {
        (
            episode.receipt_time_range_ns.0,
            episode.receipt_time_range_ns.1,
            "collector_receipt_clock_unproven",
        )
    }
}

fn temporal_qualification(
    input: &TemporalReconciliationInput<'_>,
) -> (String, String, Vec<String>) {
    let mut missing = Vec::new();
    let before = input.before;
    let after = input.after;
    if before.acquisition_started_at_ns <= 0
        || before.acquisition_completed_at_ns < before.acquisition_started_at_ns
        || after.acquisition_started_at_ns <= 0
        || after.acquisition_completed_at_ns < after.acquisition_started_at_ns
    {
        missing.push("well_formed_capture_intervals".into());
    }
    if before.capture_id == after.capture_id || before.batch_identity == after.batch_identity {
        missing.push("distinct_before_after_captures".into());
    }
    if after.acquisition_started_at_ns <= before.acquisition_completed_at_ns {
        missing.push("non_overlapping_ordered_before_after_captures".into());
    }
    if before
        .acquisition_completed_at_ns
        .saturating_sub(before.acquisition_started_at_ns)
        > input.temporal_policy.max_capture_interval_ns
        || after
            .acquisition_completed_at_ns
            .saturating_sub(after.acquisition_started_at_ns)
            > input.temporal_policy.max_capture_interval_ns
    {
        missing.push("capture_interval_within_configured_limit".into());
    }
    let separation = after
        .acquisition_started_at_ns
        .saturating_sub(before.acquisition_completed_at_ns);
    if separation > input.temporal_policy.max_capture_separation_ns {
        missing.push("capture_separation_within_configured_limit".into());
    }
    if input.before.canonical_device != input.after.canonical_device
        || input.before.identity_scope != input.after.identity_scope
        || input.before.network_namespace != input.after.network_namespace
        || input.before.acquisition_profile != input.after.acquisition_profile
    {
        missing.push("comparable_identity_scope_and_acquisition_profile".into());
    }
    let authority_qualified = |authority: &str| {
        matches!(
            authority,
            "admitted_live_acquisition"
                | "qualified_historical_replay_no_live_authority"
                | "synthetic_control_no_operational_authority"
        )
    };
    if input.before.acquisition_authority != input.after.acquisition_authority
        || !authority_qualified(&input.before.acquisition_authority)
        || !authority_qualified(&input.after.acquisition_authority)
    {
        missing.push("qualified_comparable_acquisition_authority".into());
    }
    if input.before.acquisition_authority == "qualified_historical_replay_no_live_authority"
        || input.after.acquisition_authority == "qualified_historical_replay_no_live_authority"
    {
        missing.push("current_operational_authority_not_acquired_by_historical_replay".into());
    }
    if input.before.synthetic_control || input.after.synthetic_control {
        missing.push("operational_authority_not_acquired_by_synthetic_control".into());
    }
    if input.known_intervening_coverage_gaps > 0 {
        missing.push("absence_of_known_intervening_coverage_gaps".into());
    }
    let (episode_boundary_start, _episode_boundary_end, boundary_kind) =
        episode_observation_boundary_ns(input.episode);
    if input.episode.opening_event_time_ns == 0
        || input.episode.observation_time_range_ns.0 > input.episode.observation_time_range_ns.1
        || episode_boundary_start == 0
        || input.episode.finalization != "event_time_progress"
        || !input.episode.qualification.starts_with("finalized_")
        || input.episode.coverage == "partial_known_loss"
        || input.episode.coverage == "incomplete_processing_time_fallback"
        || input.episode.coverage_lost_evidence_count > 0
    {
        missing.push("usable_finalized_episode_time_ranges".into());
    }
    if boundary_kind == "collector_receipt_clock_unproven" {
        missing.push("core_durable_episode_receipt_boundary".into());
    }
    let Ok(episode_receipt_start) = i64::try_from(episode_boundary_start) else {
        missing.push("timestamp_conversion_without_overflow".into());
        return (
            "ordering_uncertain_or_outside_selected_capture_interval".into(),
            "episode_receipt_timestamp_not_representable".into(),
            missing,
        );
    };
    if before.acquisition_completed_at_ns > episode_receipt_start {
        missing.push("baseline_capture_completed_before_episode_receipt".into());
    } else if episode_receipt_start - before.acquisition_completed_at_ns
        > input.temporal_policy.max_baseline_age_ns
    {
        missing.push("baseline_capture_within_configured_age_limit".into());
    }
    if after.acquisition_started_at_ns < episode_receipt_start {
        missing.push("after_capture_started_after_episode_receipt".into());
    } else if after.acquisition_started_at_ns - episode_receipt_start
        > input.temporal_policy.max_after_capture_delay_ns
    {
        missing.push("after_capture_within_configured_delay_limit".into());
    }
    match input.clock_alignment {
        ClockAlignment::Unknown => {
            missing.push("defensible_episode_receipt_capture_clock_alignment".into());
            (
                "ordering_uncertain_clock_domains_not_aligned".into(),
                "device_event_time_is_source_reported_unverified_and_capture_receipt_clock_alignment_is_unknown".into(),
                missing,
            )
        }
        ClockAlignment::SharedTrustedLocalClock {
            maximum_uncertainty_ns,
        } if missing.is_empty() => {
            let uncertainty = i64::try_from(maximum_uncertainty_ns).unwrap_or(i64::MAX);
            let before_boundary_margin =
                episode_receipt_start.saturating_sub(before.acquisition_completed_at_ns);
            let after_boundary_margin = after
                .acquisition_started_at_ns
                .saturating_sub(episode_receipt_start);
            if before_boundary_margin < uncertainty {
                missing.push("before_episode_boundary_margin_exceeds_clock_uncertainty".into());
            }
            if after_boundary_margin < uncertainty {
                missing.push("episode_after_boundary_margin_exceeds_clock_uncertainty".into());
            }
            if before_boundary_margin < uncertainty || after_boundary_margin < uncertainty {
                (
                    "ordering_uncertain_clock_uncertainty_exceeds_receipt_boundary_margin".into(),
                    "before_or_after_receipt_boundary_margin_is_not_larger_than_the_declared_clock_uncertainty".into(),
                    missing,
                )
            } else {
                (
                    "before_capture_precedes_episode_receipt_and_after_capture_follows_episode_receipt_in_shared_local_time".into(),
                    "conservative_core_durable_receipt_ordering_device_reported_event_time_not_directly_trusted".into(),
                    missing,
                )
            }
        }
        ClockAlignment::SharedTrustedLocalClock { .. } => (
            "ordering_uncertain_or_outside_selected_capture_interval".into(),
            "capture_episode_temporal_prerequisites_incomplete".into(),
            missing,
        ),
    }
}

fn bmp_qualification(evidence: &BmpControlEvidence) -> String {
    match evidence.disposition.as_str() {
        "positively_stable"
            if evidence.mapped_session_identity.is_some()
                && evidence.canonical_device.is_some()
                && evidence.observation_started_at_ns.is_some()
                && evidence.observation_completed_at_ns.is_some()
                && !evidence.evidence_refs.is_empty()
                && evidence.contradictory_evidence_refs.is_empty()
                && evidence.coverage == "complete_interval_coverage" =>
        {
            "positively_mapped_bgp_session_remained_established_under_qualified_coverage_not_reachability_not_forwarding"
        }
        "observed_change" => "positively_mapped_bgp_session_or_routing_change_observed_in_interval",
        "incomplete_visibility" => "bmp_visibility_incomplete_bgp_state_unknown_not_assumed_stable_or_failed",
        "unmapped_session" => "bmp_session_identity_not_positively_mapped_bgp_state_unknown",
        "contradictory" => "bmp_control_evidence contradictory_bgp_state_unknown",
        _ => "bmp_coverage_unavailable_bgp_state_unknown_not_assumed_stable_or_failed",
    }
    .into()
}

/// Reconcile one operational episode with two independently admitted temporal
/// IGP populations. Malformed identities or input boundaries are errors;
/// semantically absent prerequisites remain explicit in the returned evidence.
pub fn reconcile_temporal_topology(
    input: TemporalReconciliationInput<'_>,
) -> ReconcileResult<TemporalReconciliationResult> {
    validate_population(input.before)?;
    validate_population(input.after)?;
    let episode = input.episode;
    let subject =
        CanonicalOperationalSubject::parse(&episode.canonical_subject).map_err(|detail| {
            TemporalReconciliationError {
                reason_code: "malformed_operational_subject".into(),
                detail,
            }
        })?;
    subject
        .validate_igp_inventory_compatibility(
            &input.before.identity_scope,
            &input.before.canonical_device,
        )
        .map_err(|detail| TemporalReconciliationError {
            reason_code: "subject_inventory_scope_incompatible".into(),
            detail,
        })?;
    if episode.interface_name.trim().is_empty()
        || episode.interface_name.len() > 256
        || episode.interface_name.chars().any(char::is_control)
    {
        return error(
            "malformed_interface_identity",
            "episode interface identity is empty, control-bearing or too long",
        );
    }

    let (temporal_relationship, time_qualification, mut temporal_missing) =
        temporal_qualification(&input);
    let (
        dependency_qualification,
        selected_before,
        candidates,
        candidate_limit,
        rejected_candidates,
        conflicting_duplicates,
    ) = select_dependency(
        input.before,
        &subject,
        &episode.interface_name,
        &input.scope,
    )?;
    let candidate_refs: Vec<String> = candidates.iter().map(|c| c.evidence_ref.clone()).collect();
    let mut dependency = DependencyEvidence {
        qualification: dependency_qualification.clone(),
        interface_name: episode.interface_name.clone(),
        operational_scope: subject.scope.clone(),
        canonical_device: subject.device_identity.clone(),
        igp_identity_scope: input.before.identity_scope.clone(),
        network_namespace: input.before.network_namespace.clone(),
        local_protocol_identity: None,
        remote_protocol_identity: None,
        local_interface_address: None,
        remote_interface_address: None,
        remote_identity_kind: None,
        routing_context: input.scope.network_instance.clone(),
        protocol_domain: input
            .scope
            .area
            .clone()
            .or_else(|| input.scope.level.map(|level| level.to_string())),
        link_direction: "local_interface_to_remote_protocol_adjacency_only".into(),
        candidate_count: candidates.len(),
        candidate_limit_exceeded: candidate_limit,
        conflicting_duplicate_count: conflicting_duplicates,
        mapping_evidence_refs: candidate_refs.clone(),
        validity_interval_ns: Some((
            input
                .before
                .adjacency_family
                .acquisition_started_at_ns
                .unwrap_or(input.before.acquisition_started_at_ns),
            input
                .before
                .adjacency_family
                .acquisition_completed_at_ns
                .unwrap_or(input.before.acquisition_completed_at_ns),
        )),
    };
    let mut adjacency_transition =
        "dependency_unresolved_no_adjacency_transition_conclusion".to_string();
    let mut adjacency_refs = candidate_refs.clone();
    let mut contradictory = Vec::new();
    if let Some(before_adjacency) = &selected_before {
        dependency.remote_protocol_identity =
            Some(before_adjacency.key.remote_protocol_identity.clone());
        dependency.remote_identity_kind = Some(before_adjacency.key.remote_identity_kind.clone());
        dependency.local_protocol_identity =
            (!before_adjacency.key.local_router_identity.is_empty())
                .then(|| before_adjacency.key.local_router_identity.clone());
        dependency.local_interface_address = before_adjacency.key.local_interface_address.clone();
        dependency.remote_interface_address = before_adjacency.key.remote_interface_address.clone();
        adjacency_refs = vec![before_adjacency.evidence_ref.clone()];
        let (
            after_qualification,
            _selected_after,
            after_candidates,
            after_limit,
            _,
            after_conflicts,
        ) = select_dependency(input.after, &subject, &episode.interface_name, &input.scope)?;
        if after_limit {
            adjacency_transition = "adjacency_after_state_unknown_candidate_limit_exceeded".into();
        } else {
            let exact_after: Vec<_> = after_candidates
                .iter()
                .filter(|candidate| {
                    candidate.rejection.is_none() && candidate.key == before_adjacency.key
                })
                .collect();
            if after_qualification == "dependency_ambiguous_conflicting_or_multiple_neighbors"
                || after_conflicts > 0
            {
                adjacency_transition =
                    "adjacency_after_state_unknown_conflicting_duplicates".into();
                contradictory.push("after_capture_conflicting_adjacency_duplicates".into());
            } else if exact_after.len() > 1 {
                adjacency_transition =
                    "adjacency_after_state_unknown_conflicting_duplicates".into();
                contradictory.push("after_capture_conflicting_adjacency_duplicates".into());
            } else if let Some(after) = exact_after.first() {
                adjacency_refs.push(after.evidence_ref.clone());
                adjacency_transition = if after.adjacency.state != before_adjacency.adjacency.state
                    || after.adjacency.convergence_state
                        != before_adjacency.adjacency.convergence_state
                {
                    "adjacency_state_transition_observed".into()
                } else {
                    "adjacency_state_unchanged_in_selected_captures".into()
                };
            } else if input.after.adjacency_family.population_coverage
                == ScopedPopulationCoverage::Complete
                && input.after.adjacency_family.declared_scope
                    == AcquisitionScopeContract::CompleteScopedTable
                && input.after.adjacency_family.normalization_omissions == 0
                && input.after.adjacency_family.retention_omissions == 0
                && input.after.adjacency_family.input_conflicts == 0
            {
                adjacency_transition =
                    "adjacency_absent_in_complete_after_capture_not_positive_withdrawal".into();
            } else {
                adjacency_transition = "adjacency_after_state_unknown_incomplete_coverage".into();
            }
        }
    }
    if candidate_limit {
        temporal_missing.push("dependency_candidate_search_not_exhaustive".into());
    }
    if rejected_candidates > 0 {
        temporal_missing.push("all_dependency_candidates_independently_qualified".into());
    }

    let before_topology = derive_logical_topology(topology_input(
        input.before,
        input.scope.clone(),
        input.topology_limits,
    ));
    let after_topology = derive_logical_topology(topology_input(
        input.after,
        input.scope.clone(),
        input.topology_limits,
    ));
    let before_topology_identity = topology_content_identity(&before_topology)?;
    let after_topology_identity = topology_content_identity(&after_topology)?;
    let before_topology_evidence_identity =
        topology_evidence_identity(&before_topology, input.before)?;
    let after_topology_evidence_identity =
        topology_evidence_identity(&after_topology, input.after)?;
    let topology_comparison = compare_topologies(
        &before_topology,
        &after_topology,
        &before_topology_identity,
        &after_topology_identity,
        &before_topology_evidence_identity,
        &after_topology_evidence_identity,
        &input,
    )?;
    let mut topology_dependency_mapping =
        map_dependency_to_topology(&dependency, &before_topology, &after_topology);
    if topology_dependency_mapping.qualification == "topology_dependency_positively_mapped" {
        if let Some(edge_id) = &topology_dependency_mapping.before_edge_id {
            let mapped_key = before_topology
                .edges
                .iter()
                .find(|edge| &edge.id == edge_id)
                .map(topology_edge_comparison_key);
            if mapped_key
                .as_ref()
                .is_some_and(|key| topology_comparison.edges_only_before.contains(key))
            {
                topology_dependency_mapping.qualification =
                    "positively_mapped_edge_absent_in_after_capture_not_withdrawal_proof".into();
            } else if mapped_key.as_ref().is_some_and(|key| {
                topology_comparison
                    .metric_changes
                    .iter()
                    .any(|(id, _, _)| id == key)
            }) {
                topology_dependency_mapping.qualification =
                    "positively_mapped_edge_metric_changed".into();
            } else if topology_dependency_mapping.after_edge_id.is_some() {
                topology_dependency_mapping.qualification =
                    "positively_mapped_edge_unchanged_in_selected_projection".into();
            } else {
                topology_dependency_mapping.qualification =
                    "positively_mapped_edge_after_state_unknown".into();
            }
        }
    }

    let endpoint_pair = match (input.spf_source_vertex_id, input.spf_destination_vertex_id) {
        (Some(source), Some(destination)) => Some((source.to_string(), destination.to_string())),
        _ => {
            let edge_id = topology_dependency_mapping.before_edge_id.as_deref();
            edge_id
                .and_then(|id| before_topology.edges.iter().find(|edge| edge.id == id))
                .map(|edge| (edge.source_vertex_id.clone(), edge.target_vertex_id.clone()))
        }
    };
    let empty_before = LogicalSpfResult {
        source_vertex_id: String::new(),
        destination_vertex_id: String::new(),
        calculation_status: "not_calculated_no_positively_mapped_endpoint".into(),
        equal_cost_path_count: None,
        returned_path_count: 0,
        omitted_equal_cost_alternatives: 0,
        additional_equal_cost_alternatives_unknown: true,
        distance_status: "not_established".into(),
        path_enumeration_status: "no_path".into(),
        enumeration_work: 0,
        enumeration_work_limit_exhausted: false,
        evidence_refs_truncated: false,
        paths: Vec::new(),
        topology_construction_eligibility: before_topology.construction_eligibility.clone(),
        topology_analysis_mode: before_topology.analysis_mode.clone(),
        topology_analysis_time_ns: before_topology.analysis_time_ns,
        relaxations: 0,
        resource_bound_exhausted: false,
        missing_metric_edges_excluded: 0,
        overflow_edges_excluded: 0,
        unresolved_or_ineligible_edges_excluded: 0,
        malformed_edges_excluded: 0,
        predecessors_truncated: 0,
        path_enumeration_truncated: false,
        path_length_bound_exhausted: false,
        zero_cost_cycle_edges_avoided: 0,
        evidence_boundary: LOGICAL_PATH_SEMANTIC_BOUNDARY.into(),
        warnings: vec!["SPF endpoints were not positively established".into()],
    };
    let empty_after = LogicalSpfResult {
        topology_construction_eligibility: after_topology.construction_eligibility.clone(),
        topology_analysis_mode: after_topology.analysis_mode.clone(),
        topology_analysis_time_ns: after_topology.analysis_time_ns,
        ..empty_before.clone()
    };
    let (before_spf, after_spf) = if let Some((source, destination)) = endpoint_pair {
        (
            calculate_logical_spf(LogicalSpfInput {
                topology: &before_topology,
                source_vertex_id: &source,
                destination_vertex_id: &destination,
                resource_limits: input.spf_limits,
            }),
            calculate_logical_spf(LogicalSpfInput {
                topology: &after_topology,
                source_vertex_id: &source,
                destination_vertex_id: &destination,
                resource_limits: input.spf_limits,
            }),
        )
    } else {
        (empty_before, empty_after)
    };
    let before_edge_key_by_id: BTreeMap<String, String> = before_topology
        .edges
        .iter()
        .map(|edge| (edge.id.clone(), topology_edge_comparison_key(edge)))
        .collect();
    let after_edge_key_by_id: BTreeMap<String, String> = after_topology
        .edges
        .iter()
        .map(|edge| (edge.id.clone(), topology_edge_comparison_key(edge)))
        .collect();
    let mapped_edge_key = topology_dependency_mapping
        .before_edge_id
        .as_deref()
        .and_then(|id| before_edge_key_by_id.get(id))
        .cloned();
    let logical_path_comparison = compare_spf(
        &before_spf,
        &after_spf,
        &before_topology_evidence_identity,
        &after_topology_evidence_identity,
        &topology_comparison.coverage_limitations,
        mapped_edge_key.as_deref(),
        &before_edge_key_by_id,
        &after_edge_key_by_id,
    )?;

    let bmp_control_qualification = bmp_qualification(&input.bmp_control);
    let mut missing = temporal_missing;
    if input.before.acquisition_authority == "admitted_live_acquisition"
        || input.after.acquisition_authority == "admitted_live_acquisition"
    {
        // OI-5 retained captures do not yet carry a durable authority-generation
        // key or collector-binding epoch. Equality of the coarse provenance
        // classification string is therefore not evidence that before/after
        // captures and the operational episode belong to one authority
        // generation. Retain the analytical comparison — including positive
        // capture/receipt temporal ordering — but do not positively qualify
        // cross-protocol causality from unproven authority.
        missing.push("cross_protocol_historical_authority_generation_unproven".into());
    }
    if dependency.qualification != "dependency_positively_established" {
        missing.push("exact_interface_to_adjacency_dependency".into());
    }
    if topology_dependency_mapping.qualification
        == "dependency_unresolved_topology_linkage_suppressed"
    {
        missing.push("positive_dependency_to_advertised_topology_mapping".into());
    }
    if topology_comparison.qualification == "advertised_topology_comparison_coverage_limited" {
        missing.push("complete_comparable_before_after_lsdb_coverage".into());
    }
    if logical_path_comparison.qualification == "logical_path_comparison_suppressed_or_provisional"
    {
        missing.push("comparable_complete_logical_spf_result".into());
    }
    if matches!(
        input.bmp_control.disposition.as_str(),
        "observed_change" | "contradictory"
    ) {
        missing.push("independent_bmp_control_evidence_not_contradictory".into());
    }
    missing.sort();
    missing.dedup();
    let mut coverage_limitations = topology_comparison.coverage_limitations.clone();
    coverage_limitations.extend(
        logical_path_comparison
            .resource_or_truncation_limitations
            .clone(),
    );
    coverage_limitations.sort();
    coverage_limitations.dedup();
    contradictory.extend(
        episode
            .contradictory_evidence
            .iter()
            .map(|item| item.evidence_ref.clone())
            .take(8),
    );
    contradictory.sort();
    contradictory.dedup();

    let episode_evidence_revision = episode_evidence_revision(&episode)?;
    let reconciliation_subject_id = format!(
        "oi5-reconciliation-subject-v1-{}",
        stable_hash(&(
            &episode.episode_id,
            &episode.canonical_subject,
            &episode.interface_name,
            &input.scope,
        ))?
    );
    let reconciliation_id = format!(
        "oi5-reconciliation-v2-{}",
        stable_hash(&(
            TEMPORAL_RECONCILIATION_SCHEMA_VERSION,
            &reconciliation_subject_id,
            &episode_evidence_revision,
            &input.before.evidence_revision,
            &input.after.evidence_revision,
            &before_topology_evidence_identity,
            &after_topology_evidence_identity,
            &before_spf.source_vertex_id,
            &before_spf.destination_vertex_id,
            &input.bmp_control.evidence_revision,
            &input.temporal_policy,
            &input.clock_alignment,
            input.known_intervening_coverage_gaps,
            (
                input.topology_limits.max_vertices,
                input.topology_limits.max_edges,
                input.topology_limits.max_prefixes,
            ),
            (
                input.spf_limits.max_relaxations,
                input.spf_limits.max_predecessors_per_vertex,
                input.spf_limits.max_equal_cost_paths,
                input.spf_limits.max_path_vertices,
                input.spf_limits.max_path_evidence_refs,
                input.spf_limits.max_enumeration_work,
            ),
            "existing-bounded-logical-spf-v1",
        ))?
    );

    let mut chain = vec![
        EvidenceChainEdge {
            relationship_type: "operational_episode_to_exact_interface".into(),
            qualification: "positively_scoped_interface_subject".into(),
            supporting_evidence_refs: episode
                .opening_evidence
                .iter()
                .map(|item| item.evidence_ref.clone())
                .take(4)
                .collect(),
            validity_or_observation_interval_ns: Some((
                i64::try_from(episode.observation_time_range_ns.0).unwrap_or(0),
                i64::try_from(episode.observation_time_range_ns.1).unwrap_or(0),
            )),
            missing_prerequisites: Vec::new(),
        },
        EvidenceChainEdge {
            relationship_type: "interface_to_igp_adjacency_dependency".into(),
            qualification: dependency.qualification.clone(),
            supporting_evidence_refs: adjacency_refs.clone(),
            validity_or_observation_interval_ns: dependency.validity_interval_ns,
            missing_prerequisites: if dependency.qualification
                == "dependency_positively_established"
            {
                Vec::new()
            } else {
                vec!["exact_temporally_valid_dependency_mapping".into()]
            },
        },
        EvidenceChainEdge {
            relationship_type: "dependency_to_igp_adjacency_transition".into(),
            qualification: adjacency_transition.clone(),
            supporting_evidence_refs: adjacency_refs.clone(),
            validity_or_observation_interval_ns: Some((
                input
                    .before
                    .adjacency_family
                    .acquisition_completed_at_ns
                    .unwrap_or(input.before.acquisition_completed_at_ns),
                input
                    .after
                    .adjacency_family
                    .acquisition_completed_at_ns
                    .unwrap_or(input.after.acquisition_completed_at_ns),
            )),
            missing_prerequisites: if dependency.qualification
                == "dependency_positively_established"
            {
                Vec::new()
            } else {
                vec!["exact_temporally_valid_dependency_mapping".into()]
            },
        },
        EvidenceChainEdge {
            relationship_type: "igp_adjacency_dependency_to_mapped_advertised_edge".into(),
            qualification: topology_dependency_mapping.qualification.clone(),
            supporting_evidence_refs: topology_dependency_mapping
                .before_edge_evidence_refs
                .iter()
                .chain(topology_dependency_mapping.after_edge_evidence_refs.iter())
                .cloned()
                .collect(),
            validity_or_observation_interval_ns: Some((
                input.before.acquisition_completed_at_ns,
                input.after.acquisition_completed_at_ns,
            )),
            missing_prerequisites: topology_dependency_mapping
                .unresolved_reason
                .iter()
                .cloned()
                .collect(),
        },
        EvidenceChainEdge {
            relationship_type: "independent_advertised_topology_projection_comparison".into(),
            qualification: topology_comparison.qualification.clone(),
            supporting_evidence_refs: vec![
                before_topology_evidence_identity.clone(),
                after_topology_evidence_identity.clone(),
            ],
            validity_or_observation_interval_ns: Some((
                input.before.acquisition_completed_at_ns,
                input.after.acquisition_completed_at_ns,
            )),
            missing_prerequisites: topology_comparison.coverage_limitations.clone(),
        },
        EvidenceChainEdge {
            relationship_type: "advertised_topology_to_logical_path_consequence".into(),
            qualification: logical_path_comparison.qualification.clone(),
            supporting_evidence_refs: logical_path_comparison.calculation_references.clone(),
            validity_or_observation_interval_ns: Some((
                input.before.acquisition_completed_at_ns,
                input.after.acquisition_completed_at_ns,
            )),
            missing_prerequisites: logical_path_comparison
                .resource_or_truncation_limitations
                .clone(),
        },
        EvidenceChainEdge {
            relationship_type: "independent_bmp_control_evidence".into(),
            qualification: bmp_control_qualification.clone(),
            supporting_evidence_refs: input.bmp_control.evidence_refs.clone(),
            validity_or_observation_interval_ns: match (
                input.bmp_control.observation_started_at_ns,
                input.bmp_control.observation_completed_at_ns,
            ) {
                (Some(start), Some(end)) => Some((start, end)),
                _ => None,
            },
            missing_prerequisites: input.bmp_control.limitations.clone(),
        },
    ];
    chain.truncate(MAX_CHAIN_EDGES);

    let causal_qualification = if !missing.is_empty() {
        "no_temporal_causal_qualification_prerequisites_incomplete"
    } else if adjacency_transition == "adjacency_state_transition_observed"
        && matches!(
            topology_dependency_mapping.qualification.as_str(),
            "positively_mapped_edge_absent_in_after_capture_not_withdrawal_proof"
                | "positively_mapped_edge_metric_changed"
        )
    {
        // Both the exact operational dependency transition and the mapped
        // advertised-edge consequence must be present. An unrelated topology
        // difference, a mere mapped-edge existence result, or an independent
        // logical-path difference never substitutes for that linkage.
        "temporally_compatible_dependency_evidence_not_root_cause"
    } else {
        "temporally_compatible_no_positively_linked_consequence_not_root_cause"
    };
    let mut resource_limitations = logical_path_comparison
        .resource_or_truncation_limitations
        .clone();
    if topology_comparison.output_byte_limit_reached {
        resource_limitations.push("topology_comparison_output_byte_limit_reached".into());
    }
    if topology_comparison.omitted_difference_items > 0 {
        resource_limitations.push("topology_difference_item_limit_reached".into());
    }
    resource_limitations.sort();
    resource_limitations.dedup();

    let result = TemporalReconciliationResult {
        schema_version: TEMPORAL_RECONCILIATION_SCHEMA_VERSION.into(),
        reconciliation_subject_id,
        reconciliation_id,
        episode_id: episode.episode_id.clone(),
        episode_evidence_revision,
        canonical_subject: episode.canonical_subject.clone(),
        device_address: episode.device_address.clone(),
        interface_name: episode.interface_name.clone(),
        protocol_scope: input.scope,
        temporal_relationship,
        time_qualification,
        dependency,
        adjacency_transition_qualification: adjacency_transition,
        topology_dependency_mapping,
        topology_comparison,
        logical_path_comparison,
        bmp_control_qualification,
        evidence_chain: chain,
        missing_prerequisites: missing,
        coverage_limitations,
        contradictory_evidence: contradictory,
        causal_qualification: causal_qualification.into(),
        evidence_boundary: TEMPORAL_RECONCILIATION_EVIDENCE_BOUNDARY.into(),
        resource_limitations,
    };
    if serialized_len(&result)? > MAX_RECONCILIATION_OUTPUT_BYTES {
        return error(
            "reconciliation_output_too_large",
            "bounded reconciliation output ceiling was exceeded",
        );
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_time_correlation::{
        CorrelationEvidence, EpisodeEvidenceRef, EventTimeCorrelationConfig, EventTimeCorrelator,
        EvidenceKind, EvidenceLifecycle, SubjectQualification,
    };
    use crate::igp::{
        FRR_OSPF_LSDB_COMMAND, FRR_OSPF_NEIGHBOR_COMMAND, IgpCaptureContext, parse_frr_ospf_lsdb,
        parse_frr_ospf_neighbors,
    };

    const DEVICE: &str = "inventory:lab:device:frr1";
    const SUBJECT_SCOPE: &str = "lab";

    fn context(command: &str) -> IgpCaptureContext {
        let mut context = IgpCaptureContext::new(command, "synthetic_integration_control");
        context.canonical_device = Some(DEVICE.into());
        context.protocol_instance = Some("0".into());
        context.batch_identity = Some("test-batch".into());
        context.command_started_at_ns = Some(1);
        context.command_completed_at_ns = Some(2);
        context.acquired_at_ns = Some(2);
        context
    }

    fn neighbor_input(state: &str) -> String {
        serde_json::json!({
            "default": {"vrfName":"default","ospfInstance":0,"neighbors":{"192.0.2.2":[{
                "ifaceAddress":"10.0.0.2","localIfaceAddress":"10.0.0.1","areaId":"0.0.0.0","ifaceName":"eth1",
                "nbrState":state,"converged":"Full","role":"DR","nbrPriority":1,
                "upTimeInMsec":63000,"cost":10,"networkType":"point-to-point"
            }]}}
        })
        .to_string()
    }

    fn neighbor_input_without_local_interface(state: &str) -> String {
        serde_json::json!({
            "default": {"vrfName":"default","ospfInstance":0,"neighbors":{"192.0.2.2":[{
                "ifaceAddress":"10.0.0.2","areaId":"0.0.0.0","ifaceName":"eth1",
                "nbrState":state,"converged":"Full","networkType":"point-to-point"
            }]}}
        })
        .to_string()
    }

    fn parallel_lsdb_input(metric: u64) -> String {
        serde_json::json!({
            "default": {"vrfName":"default","ospfInstance":0,"routerLinkStates":{"areas":{"0.0.0.0":[
                {"lsaType":"router","linkStateId":"192.0.2.1","advertisingRouter":"192.0.2.1","lsaAge":10,
                 "lsaSeqNumber":"80000001","checksum":"aaaa","routerLinks":{
                    "a":[{"linkType":"another Router (point-to-point)","neighborRouterId":"192.0.2.2","routerInterfaceAddress":"10.0.0.1","tos0Metric":metric}],
                    "b":[{"linkType":"another Router (point-to-point)","neighborRouterId":"192.0.2.2","routerInterfaceAddress":"10.0.0.3","tos0Metric":metric}]
                 }},
                {"lsaType":"router","linkStateId":"192.0.2.2","advertisingRouter":"192.0.2.2","lsaAge":10,
                 "lsaSeqNumber":"80000001","checksum":"bbbb","routerLinks":{"a":[{
                    "linkType":"another Router (point-to-point)","neighborRouterId":"192.0.2.1","routerInterfaceAddress":"10.0.0.2","tos0Metric":metric
                 }]}}
            ]}}}
        })
        .to_string()
    }

    fn reversed_lsdb_input(metric: u64) -> String {
        serde_json::json!({
            "default": {"vrfName":"default","ospfInstance":0,"routerLinkStates":{"areas":{"0.0.0.0":[
                {"lsaType":"router","linkStateId":"192.0.2.2","advertisingRouter":"192.0.2.2","lsaAge":10,
                 "lsaSeqNumber":"80000001","checksum":"bbbb","routerLinks":{"a":[{
                    "linkType":"another Router (point-to-point)","neighborRouterId":"192.0.2.1",
                    "routerInterfaceAddress":"10.0.0.2","tos0Metric":metric
                 }]}},
                {"lsaType":"router","linkStateId":"192.0.2.1","advertisingRouter":"192.0.2.1","lsaAge":10,
                 "lsaSeqNumber":"80000001","checksum":"aaaa","routerLinks":{"a":[{
                    "linkType":"another Router (point-to-point)","neighborRouterId":"192.0.2.2",
                    "routerInterfaceAddress":"10.0.0.1","tos0Metric":metric
                 }]}}
            ]}}}
        })
        .to_string()
    }

    fn empty_neighbor_input() -> String {
        serde_json::json!({"default":{"vrfName":"default","ospfInstance":0,"neighbors":{}}})
            .to_string()
    }

    fn lsdb_input(metric: u64) -> String {
        serde_json::json!({
            "default": {"vrfName":"default","ospfInstance":0,"routerLinkStates":{"areas":{"0.0.0.0":[
                {"lsaType":"router","linkStateId":"192.0.2.1","advertisingRouter":"192.0.2.1","lsaAge":10,
                 "lsaSeqNumber":"80000001","checksum":"aaaa","routerLinks":{"a":[{
                    "linkType":"another Router (point-to-point)","neighborRouterId":"192.0.2.2",
                    "routerInterfaceAddress":"10.0.0.1","tos0Metric":metric
                 }]}},
                {"lsaType":"router","linkStateId":"192.0.2.2","advertisingRouter":"192.0.2.2","lsaAge":10,
                 "lsaSeqNumber":"80000001","checksum":"bbbb","routerLinks":{"a":[{
                    "linkType":"another Router (point-to-point)","neighborRouterId":"192.0.2.1",
                    "routerInterfaceAddress":"10.0.0.2","tos0Metric":metric
                 }]}}
            ]}}}
        })
        .to_string()
    }

    fn isolated_lsdb_input() -> String {
        serde_json::json!({
            "default": {"vrfName":"default","ospfInstance":0,"routerLinkStates":{"areas":{"0.0.0.0":[
                {"lsaType":"router","linkStateId":"192.0.2.1","advertisingRouter":"192.0.2.1","lsaAge":10,
                 "lsaSeqNumber":"80000001","checksum":"aaaa","routerLinks":{}},
                {"lsaType":"router","linkStateId":"192.0.2.2","advertisingRouter":"192.0.2.2","lsaAge":10,
                 "lsaSeqNumber":"80000001","checksum":"bbbb","routerLinks":{}}
            ]}}}
        })
        .to_string()
    }

    fn scope() -> LogicalTopologyScope {
        LogicalTopologyScope {
            protocol: IgpProtocol::Ospfv2,
            network_namespace: "default".into(),
            network_instance: Some("default".into()),
            protocol_instance: Some("0".into()),
            area: Some("0.0.0.0".into()),
            level: None,
            topology_id: None,
        }
    }

    fn population(
        capture_id: &str,
        start: i64,
        end: i64,
        neighbors: &str,
        metric: u64,
    ) -> IgpTemporalPopulation {
        let mut adj_ctx = context(FRR_OSPF_NEIGHBOR_COMMAND);
        adj_ctx.batch_identity = Some(format!("batch-{capture_id}"));
        let mut lsdb_ctx = context(FRR_OSPF_LSDB_COMMAND);
        lsdb_ctx.batch_identity = Some(format!("batch-{capture_id}"));
        let adj = parse_frr_ospf_neighbors(&adj_ctx, neighbors).unwrap();
        let lsdb = parse_frr_ospf_lsdb(&lsdb_ctx, &lsdb_input(metric)).unwrap();
        IgpTemporalPopulation::synthetic_control(
            capture_id,
            &format!("batch-{capture_id}"),
            DEVICE,
            start,
            end,
            adj.population_coverage,
            lsdb.population_coverage,
            lsdb.declared_scope,
            adj.entries,
            lsdb.entries,
        )
        .unwrap()
    }

    fn population_with_entries(
        capture_id: &str,
        start: i64,
        end: i64,
        adjacencies: Vec<IgpAdjacencyEvidence>,
        link_state_entries: Vec<LinkStateEvidence>,
    ) -> IgpTemporalPopulation {
        IgpTemporalPopulation::synthetic_control(
            capture_id,
            &format!("batch-{capture_id}"),
            DEVICE,
            start,
            end,
            ScopedPopulationCoverage::Complete,
            ScopedPopulationCoverage::Complete,
            AcquisitionScopeContract::CompleteScopedTable,
            adjacencies,
            link_state_entries,
        )
        .unwrap()
    }

    fn manual_episode(interface: &str) -> OperationalEpisode {
        OperationalEpisode {
            episode_id: format!("episode-{interface}"),
            canonical_subject: CanonicalOperationalSubject::new(SUBJECT_SCOPE, DEVICE)
                .unwrap()
                .encode(),
            device_address: "192.0.2.11".into(),
            interface_name: interface.into(),
            opening_evidence_id: "critical-1".into(),
            opening_event_time_ns: 2_000_000,
            closing_event_time_ns: None,
            association_end_event_time_ns: 2_100_000,
            event_time_progress_ns: 2_100_000,
            observation_time_range_ns: (2_000_000, 2_100_000),
            receipt_time_range_ns: (2_000_100, 2_100_100),
            core_received_time_range_ns: (2_000_100, 2_100_100),
            durable_admission_time_range_ns: (2_000_100, 2_100_100),
            time_quality: "source_reported_unverified".into(),
            qualification: "finalized_temporal_same_subject_association".into(),
            finalization: "event_time_progress".into(),
            coverage: "completeness_unknown".into(),
            coverage_reasons: Vec::new(),
            causal_conclusion: "unresolved_no_root_cause_claimed".into(),
            opening_evidence: vec![EpisodeEvidenceRef {
                evidence_id: "critical-1".into(),
                evidence_ref: "critical-evidence-ref-1".into(),
                evidence_revision: String::new(),
                kind: EvidenceKind::InterfaceTransition,
                semantic_type: "interface_oper_state".into(),
                source_type: "gnmi".into(),
                authority_class: "verified_core_acquisition_execution".into(),
                collector_epoch: "epoch-1".into(),
                collector_sequence: 1,
                authority_epoch: 1,
                authority_instance: 1,
                collector_session_generation: 1,
                execution_generation: 1,
                event_time_ns: 2_000_000,
                lifecycle: EvidenceLifecycle::ObservedTransition,
                relationship: "opening".into(),
            }],
            supporting_evidence: Vec::new(),
            contradictory_evidence: Vec::new(),
            unresolved_evidence_count: 0,
            coverage_lost_evidence_count: 0,
        }
    }

    fn correlation_evidence(subject: &str, iface: &str, id: &str, t: u64) -> CorrelationEvidence {
        CorrelationEvidence {
            evidence_id: id.into(),
            evidence_ref: format!("obs-{id}"),
            evidence_revision: "rev1".into(),
            kind: EvidenceKind::InterfaceTransition,
            semantic_type: "interface_down".into(),
            canonical_subject: subject.into(),
            device_address: "192.0.2.11".into(),
            interface_name: iface.into(),
            subject_qualification: SubjectQualification::Exact,
            source_type: "gnmi".into(),
            authority_class: "verified_core_acquisition_execution".into(),
            collector_id: "collector".into(),
            collector_epoch: "1".into(),
            collector_sequence: t,
            authority_epoch: 1,
            authority_instance: 1,
            collector_session_generation: 1,
            execution_generation: 1,
            continuity_domain: "exec".into(),
            session_id: "session".into(),
            event_time_ns: t,
            receipt_time_ns: t + 100,
            time_quality: "source_reported_unverified".into(),
            lifecycle: EvidenceLifecycle::ObservedTransition,
            validity: "current_when_projected".into(),
            coverage: "single_source_completeness_unknown".into(),
            reported_state: "down".into(),
            interval_start_event_time_ns: 0,
            interval_end_event_time_ns: 0,
            detail_json: "{}".into(),
        }
    }

    fn emitted_episode() -> OperationalEpisode {
        let subject = CanonicalOperationalSubject::new(SUBJECT_SCOPE, DEVICE)
            .unwrap()
            .encode();
        let mut c = EventTimeCorrelator::new(EventTimeCorrelationConfig {
            association_horizon_ns: 10,
            allowed_lateness_ns: 1,
            ..Default::default()
        });
        c.record(correlation_evidence(&subject, "eth1", "down1", 2_000_000));
        c.finalize_all();
        let episodes = c.drain_outputs();
        assert_eq!(episodes.len(), 1);
        episodes.into_iter().next().unwrap()
    }

    fn reconcile<'a>(
        episode: &'a OperationalEpisode,
        before: &'a IgpTemporalPopulation,
        after: &'a IgpTemporalPopulation,
    ) -> TemporalReconciliationResult {
        reconcile_temporal_topology(TemporalReconciliationInput {
            episode,
            before,
            after,
            scope: scope(),
            spf_source_vertex_id: None,
            spf_destination_vertex_id: None,
            bmp_control: BmpControlEvidence::default(),
            topology_limits: Default::default(),
            spf_limits: Default::default(),
            temporal_policy: TemporalReconciliationPolicy {
                max_capture_interval_ns: 10_000_000,
                max_capture_separation_ns: 10_000_000,
                max_baseline_age_ns: 10_000_000,
                max_after_capture_delay_ns: 10_000_000,
            },
            clock_alignment: ClockAlignment::SharedTrustedLocalClock {
                maximum_uncertainty_ns: 1_000,
            },
            known_intervening_coverage_gaps: 0,
        })
        .unwrap()
    }

    #[test]
    fn real_oi4_correlator_episode_identity_decodes_and_maps() {
        let episode = emitted_episode();
        let before = population(
            "before",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        );
        let after = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 20);
        let result = reconcile(&episode, &before, &after);
        assert_eq!(
            result.dependency.qualification,
            "dependency_positively_established"
        );
        assert_eq!(result.dependency.canonical_device, DEVICE);
        assert_eq!(result.dependency.operational_scope, SUBJECT_SCOPE);
    }

    #[test]
    fn malformed_subject_and_cross_scope_device_are_rejected_or_unobserved() {
        let mut episode = manual_episode("eth1");
        episode.canonical_subject = format!("physical_interface|{DEVICE}");
        let before = population(
            "before",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        );
        let after = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 20);
        let err = reconcile_temporal_topology(TemporalReconciliationInput {
            episode: &episode,
            before: &before,
            after: &after,
            scope: scope(),
            spf_source_vertex_id: None,
            spf_destination_vertex_id: None,
            bmp_control: BmpControlEvidence::default(),
            topology_limits: Default::default(),
            spf_limits: Default::default(),
            temporal_policy: TemporalReconciliationPolicy::default(),
            clock_alignment: ClockAlignment::Unknown,
            known_intervening_coverage_gaps: 0,
        })
        .unwrap_err();
        assert_eq!(err.reason_code, "malformed_operational_subject");
    }

    #[test]
    fn exact_mapping_adjacency_absence_topology_metric_change_and_logical_cost_change() {
        let before = population(
            "before",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        );
        let after = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 20);
        let episode = manual_episode("eth1");
        let result = reconcile(&episode, &before, &after);
        assert_eq!(
            result.dependency.qualification,
            "dependency_positively_established"
        );
        assert_eq!(
            result.adjacency_transition_qualification,
            "adjacency_absent_in_complete_after_capture_not_positive_withdrawal"
        );
        assert_eq!(
            result.topology_comparison.qualification,
            "selected_logical_topology_projection_difference_observed"
        );
        assert_eq!(result.topology_comparison.metric_changes.len(), 2);
        assert!(
            result
                .topology_dependency_mapping
                .qualification
                .starts_with("positively_mapped_edge")
        );
        assert_eq!(
            result.logical_path_comparison.qualification,
            "logical_shortest_path_cost_changed"
        );
        assert_eq!(result.logical_path_comparison.before_costs, vec![10]);
        assert_eq!(result.logical_path_comparison.after_costs, vec![20]);
        assert!(
            result
                .evidence_chain
                .iter()
                .any(|e| e.relationship_type == "independent_bmp_control_evidence")
        );
    }

    #[test]
    fn unknown_clock_alignment_preserves_evidence_but_suppresses_causal_qualification() {
        let before = population(
            "before",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        );
        let after = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 20);
        let episode = manual_episode("eth1");
        let mut input = TemporalReconciliationInput {
            episode: &episode,
            before: &before,
            after: &after,
            scope: scope(),
            spf_source_vertex_id: None,
            spf_destination_vertex_id: None,
            bmp_control: BmpControlEvidence::default(),
            topology_limits: Default::default(),
            spf_limits: Default::default(),
            temporal_policy: TemporalReconciliationPolicy {
                max_capture_interval_ns: 10_000_000,
                max_capture_separation_ns: 10_000_000,
                max_baseline_age_ns: 10_000_000,
                max_after_capture_delay_ns: 10_000_000,
            },
            clock_alignment: ClockAlignment::Unknown,
            known_intervening_coverage_gaps: 0,
        };
        let result = reconcile_temporal_topology(input.clone()).unwrap();
        assert_eq!(
            result.temporal_relationship,
            "ordering_uncertain_clock_domains_not_aligned"
        );
        assert_eq!(
            result.causal_qualification,
            "no_temporal_causal_qualification_prerequisites_incomplete"
        );
        input.clock_alignment = ClockAlignment::SharedTrustedLocalClock {
            maximum_uncertainty_ns: 1,
        };
        let ordered = reconcile_temporal_topology(input).unwrap();
        assert_ne!(ordered.temporal_relationship, result.temporal_relationship);
    }

    #[test]
    fn reversed_overlapping_and_stale_capture_inputs_are_not_temporally_qualified() {
        let before = population(
            "before",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        );
        let after = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 20);
        let episode = manual_episode("eth1");
        let reversed = reconcile_temporal_topology(TemporalReconciliationInput {
            episode: &episode,
            before: &after,
            after: &before,
            scope: scope(),
            spf_source_vertex_id: None,
            spf_destination_vertex_id: None,
            bmp_control: BmpControlEvidence::default(),
            topology_limits: Default::default(),
            spf_limits: Default::default(),
            temporal_policy: TemporalReconciliationPolicy::default(),
            clock_alignment: ClockAlignment::SharedTrustedLocalClock {
                maximum_uncertainty_ns: 1,
            },
            known_intervening_coverage_gaps: 0,
        })
        .unwrap();
        assert!(
            reversed
                .missing_prerequisites
                .contains(&"non_overlapping_ordered_before_after_captures".into())
        );
    }

    #[test]
    fn partial_lsdb_coverage_does_not_fabricate_withdrawal_or_definitive_path_change() {
        let before = population(
            "before",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        );
        let mut after = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 20);
        after.lsdb_family.population_coverage = ScopedPopulationCoverage::Partial;
        let episode = manual_episode("eth1");
        let result = reconcile(&episode, &before, &after);
        assert_eq!(
            result.topology_comparison.qualification,
            "advertised_topology_comparison_coverage_limited"
        );
        assert_eq!(
            result.logical_path_comparison.qualification,
            "logical_path_comparison_suppressed_or_provisional"
        );
    }

    #[test]
    fn conflicting_duplicates_and_candidate_exhaustion_do_not_establish_uniqueness() {
        let baseline = population(
            "before",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        );
        let mut duplicate_adjacencies = baseline.adjacencies.clone();
        let mut duplicate = duplicate_adjacencies[0].clone();
        duplicate.state = Some("Down".into());
        duplicate_adjacencies.push(duplicate);
        let before = population_with_entries(
            "before",
            1_000_000,
            1_900_000,
            duplicate_adjacencies,
            baseline.link_state_entries.clone(),
        );
        let after = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 20);
        let episode = manual_episode("eth1");
        let result = reconcile(&episode, &before, &after);
        assert_eq!(
            result.dependency.qualification,
            "dependency_ambiguous_conflicting_or_multiple_neighbors"
        );

        let mut crowded_adjacencies = baseline.adjacencies.clone();
        for _ in 0..MAX_DEPENDENCY_CANDIDATES {
            let mut item = crowded_adjacencies[0].clone();
            item.remote_adjacency_identity.push_str(".x");
            crowded_adjacencies.push(item);
        }
        let crowded = population_with_entries(
            "before",
            1_000_000,
            1_900_000,
            crowded_adjacencies,
            baseline.link_state_entries.clone(),
        );
        let crowded_result = reconcile(&episode, &crowded, &after);
        assert!(crowded_result.dependency.candidate_limit_exceeded);
        assert_eq!(
            crowded_result.dependency.qualification,
            "dependency_unknown_candidate_limit_exceeded"
        );
    }

    #[test]
    fn replay_identity_is_deterministic_and_different_evidence_has_different_revision() {
        let before = population(
            "before",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        );
        let after = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 20);
        let after_changed = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 30);
        let episode = manual_episode("eth1");
        let first = reconcile(&episode, &before, &after);
        let second = reconcile(&episode, &before, &after);
        assert_eq!(first.reconciliation_id, second.reconciliation_id);
        let changed = reconcile(&episode, &before, &after_changed);
        assert_ne!(first.reconciliation_id, changed.reconciliation_id);
        assert_ne!(
            first.logical_path_comparison.calculation_references[0],
            "spf-before-"
        );
    }

    #[test]
    fn tampered_population_content_is_rejected_instead_of_trusting_declared_digests() {
        let mut before = population(
            "before",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        );
        before.adjacencies.clear();
        let after = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 20);
        let episode = manual_episode("eth1");
        let err = reconcile_temporal_topology(TemporalReconciliationInput {
            episode: &episode,
            before: &before,
            after: &after,
            scope: scope(),
            spf_source_vertex_id: None,
            spf_destination_vertex_id: None,
            bmp_control: BmpControlEvidence::default(),
            topology_limits: Default::default(),
            spf_limits: Default::default(),
            temporal_policy: TemporalReconciliationPolicy::default(),
            clock_alignment: ClockAlignment::SharedTrustedLocalClock {
                maximum_uncertainty_ns: 1,
            },
            known_intervening_coverage_gaps: 0,
        })
        .unwrap_err();
        assert_eq!(err.reason_code, "normalized_evidence_digest_mismatch");
    }

    #[test]
    fn unrelated_interface_and_cross_device_population_do_not_establish_dependency() {
        let before = population(
            "before",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        );
        let after = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 20);
        let unrelated = manual_episode("eth2");
        let result = reconcile(&unrelated, &before, &after);
        assert_eq!(result.dependency.qualification, "dependency_not_observed");
        assert_eq!(
            result.adjacency_transition_qualification,
            "dependency_unresolved_no_adjacency_transition_conclusion"
        );

        let foreign_device = "inventory:lab:device:frr2";
        let mut adj_ctx = context(FRR_OSPF_NEIGHBOR_COMMAND);
        adj_ctx.batch_identity = Some("batch-foreign".into());
        let mut lsdb_ctx = context(FRR_OSPF_LSDB_COMMAND);
        lsdb_ctx.batch_identity = Some("batch-foreign".into());
        let mut adj = parse_frr_ospf_neighbors(&adj_ctx, &neighbor_input("Full/-")).unwrap();
        let mut lsdb = parse_frr_ospf_lsdb(&lsdb_ctx, &lsdb_input(10)).unwrap();
        for entry in &mut adj.entries {
            entry.canonical_device = Some(foreign_device.into());
        }
        for entry in &mut lsdb.entries {
            entry.canonical_device = Some(foreign_device.into());
        }
        let foreign = IgpTemporalPopulation::synthetic_control(
            "foreign",
            "batch-foreign",
            foreign_device,
            1_000_000,
            1_900_000,
            adj.population_coverage,
            lsdb.population_coverage,
            lsdb.declared_scope,
            adj.entries,
            lsdb.entries,
        )
        .unwrap();
        let err = reconcile_temporal_topology(TemporalReconciliationInput {
            episode: &manual_episode("eth1"),
            before: &foreign,
            after: &after,
            scope: scope(),
            spf_source_vertex_id: None,
            spf_destination_vertex_id: None,
            bmp_control: BmpControlEvidence::default(),
            topology_limits: Default::default(),
            spf_limits: Default::default(),
            temporal_policy: TemporalReconciliationPolicy::default(),
            clock_alignment: ClockAlignment::Unknown,
            known_intervening_coverage_gaps: 0,
        })
        .unwrap_err();
        assert!(matches!(
            err.reason_code.as_str(),
            "normalized_evidence_digest_mismatch"
                | "population_revision_mismatch"
                | "subject_inventory_scope_incompatible"
        ));
    }

    #[test]
    fn stale_baseline_episode_outside_interval_and_authority_replacement_are_not_causally_qualified()
     {
        let before = population(
            "before",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        );
        let after = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 20);
        let mut episode = manual_episode("eth1");
        // The comparison boundary is the core durable admission time, not the
        // remote collector receipt. Moving only the remote receipt must not
        // move the episode outside the capture interval.
        episode.receipt_time_range_ns = (5_000_000, 5_100_000);
        let remote_only = reconcile(&episode, &before, &after);
        assert!(
            !remote_only
                .missing_prerequisites
                .iter()
                .any(|item| item.contains("after_capture") || item.contains("baseline_capture"))
        );
        episode.core_received_time_range_ns = (5_000_000, 5_100_000);
        episode.durable_admission_time_range_ns = (5_000_000, 5_100_000);
        let result = reconcile(&episode, &before, &after);
        assert!(
            result
                .missing_prerequisites
                .iter()
                .any(|item| item.contains("after_capture") || item.contains("baseline_capture"))
        );
        assert_eq!(
            result.causal_qualification,
            "no_temporal_causal_qualification_prerequisites_incomplete"
        );

        let mut replaced = population(
            "replacement",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        );
        replaced.acquisition_authority = "experimental_shadow_acquisition".into();
        let result = reconcile(&episode, &replaced, &after);
        assert!(
            result
                .missing_prerequisites
                .contains(&"qualified_comparable_acquisition_authority".into())
        );
    }

    #[test]
    fn lsdb_input_permutation_preserves_semantic_topology_content_identity() {
        let before = population(
            "before",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        );
        let mut adj_ctx = context(FRR_OSPF_NEIGHBOR_COMMAND);
        adj_ctx.batch_identity = Some("batch-before".into());
        let mut lsdb_ctx = context(FRR_OSPF_LSDB_COMMAND);
        lsdb_ctx.batch_identity = Some("batch-before".into());
        let adj = parse_frr_ospf_neighbors(&adj_ctx, &neighbor_input("Full/-")).unwrap();
        let permuted_lsdb = parse_frr_ospf_lsdb(&lsdb_ctx, &reversed_lsdb_input(10)).unwrap();
        let permuted_before = IgpTemporalPopulation::synthetic_control(
            "before",
            "batch-before",
            DEVICE,
            1_000_000,
            1_900_000,
            adj.population_coverage,
            permuted_lsdb.population_coverage,
            permuted_lsdb.declared_scope,
            adj.entries,
            permuted_lsdb.entries,
        )
        .unwrap();
        let after = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 20);
        let episode = manual_episode("eth1");
        let normal = reconcile(&episode, &before, &after);
        let permuted = reconcile(&episode, &permuted_before, &after);
        assert_eq!(
            normal.topology_comparison.before_topology_content_identity,
            permuted
                .topology_comparison
                .before_topology_content_identity
        );
        assert_ne!(
            normal.topology_comparison.before_topology_evidence_identity,
            permuted
                .topology_comparison
                .before_topology_evidence_identity,
            "distinct raw evidence must retain distinct evidence identity even when semantic topology content is unchanged"
        );
    }

    #[test]
    fn unmodified_projection_is_not_reported_as_a_topology_difference() {
        let before = population(
            "before",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        );
        let after = population("after", 2_200_000, 2_900_000, &neighbor_input("Full/-"), 10);
        let episode = manual_episode("eth1");
        let result = reconcile(&episode, &before, &after);
        assert_eq!(
            result.topology_comparison.qualification,
            "selected_logical_topology_projection_unchanged_in_selected_complete_captures"
        );
        assert!(result.topology_comparison.metric_changes.is_empty());
        assert_eq!(
            result.logical_path_comparison.qualification,
            "logical_path_unchanged"
        );
    }

    #[test]
    fn parallel_links_are_not_collapsed_or_guessed_when_interface_evidence_is_missing() {
        let mut adj_ctx = context(FRR_OSPF_NEIGHBOR_COMMAND);
        adj_ctx.batch_identity = Some("batch-before".into());
        let mut lsdb_ctx = context(FRR_OSPF_LSDB_COMMAND);
        lsdb_ctx.batch_identity = Some("batch-before".into());
        let adj =
            parse_frr_ospf_neighbors(&adj_ctx, &neighbor_input_without_local_interface("Full/-"))
                .unwrap();
        let lsdb = parse_frr_ospf_lsdb(&lsdb_ctx, &parallel_lsdb_input(10)).unwrap();
        let before = IgpTemporalPopulation::synthetic_control(
            "before",
            "batch-before",
            DEVICE,
            1_000_000,
            1_900_000,
            adj.population_coverage,
            lsdb.population_coverage,
            lsdb.declared_scope,
            adj.entries,
            lsdb.entries,
        )
        .unwrap();
        let after = population("after", 2_200_000, 2_900_000, &empty_neighbor_input(), 20);
        let result = reconcile(&manual_episode("eth1"), &before, &after);
        assert_eq!(
            result.dependency.qualification,
            "dependency_positively_established"
        );
        assert_eq!(
            result.topology_dependency_mapping.qualification,
            "dependency_unresolved_topology_linkage_suppressed"
        );
        assert!(
            result
                .topology_dependency_mapping
                .unresolved_reason
                .as_deref()
                .unwrap_or_default()
                .contains("parallel")
        );
    }

    #[test]
    fn complete_empty_after_topology_supports_logical_reachability_loss_without_forwarding_claim() {
        let before = population(
            "before",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        );
        let mut lsdb_ctx = context(FRR_OSPF_LSDB_COMMAND);
        lsdb_ctx.batch_identity = Some("batch-after".into());
        let isolated_lsdb = parse_frr_ospf_lsdb(&lsdb_ctx, &isolated_lsdb_input()).unwrap();
        let after = population_with_entries(
            "after",
            2_200_000,
            2_900_000,
            Vec::new(),
            isolated_lsdb.entries,
        );
        let result = reconcile(&manual_episode("eth1"), &before, &after);
        assert_eq!(
            result.logical_path_comparison.reachability_change,
            "reachable_to_unreachable_in_complete_eligible_logical_topology"
        );
        assert_eq!(
            result.logical_path_comparison.qualification,
            "logical_reachability_changed"
        );
        assert_eq!(
            result.logical_path_comparison.evidence_boundary,
            LOGICAL_PATH_SEMANTIC_BOUNDARY
        );
    }

    fn temporal_input<'a>(
        episode: &'a OperationalEpisode,
        before: &'a IgpTemporalPopulation,
        after: &'a IgpTemporalPopulation,
        clock_alignment: ClockAlignment,
    ) -> TemporalReconciliationInput<'a> {
        TemporalReconciliationInput {
            episode,
            before,
            after,
            scope: scope(),
            spf_source_vertex_id: None,
            spf_destination_vertex_id: None,
            bmp_control: BmpControlEvidence::default(),
            topology_limits: Default::default(),
            spf_limits: Default::default(),
            temporal_policy: TemporalReconciliationPolicy {
                max_capture_interval_ns: 10_000_000,
                max_capture_separation_ns: 10_000_000,
                max_baseline_age_ns: 10_000_000,
                max_after_capture_delay_ns: 10_000_000,
            },
            clock_alignment,
            known_intervening_coverage_gaps: 0,
        }
    }

    fn operationally_qualified_fixture(
        mut population: IgpTemporalPopulation,
    ) -> IgpTemporalPopulation {
        population.synthetic_control = false;
        population.acquisition_authority = "admitted_live_acquisition".into();
        population.acquisition_clock_domain = "core_host_realtime_clock".into();
        population.ingestion_clock_domain = "core_host_realtime_clock".into();
        population
    }

    #[test]
    fn clock_domain_boundaries_are_core_durable_not_remote_collector_receipt() {
        let before = operationally_qualified_fixture(population(
            "before",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        ));
        let after = operationally_qualified_fixture(population(
            "after",
            2_200_000,
            2_900_000,
            &empty_neighbor_input(),
            20,
        ));
        let positive = ClockAlignment::SharedTrustedLocalClock {
            maximum_uncertainty_ns: 1,
        };
        let expected = "before_capture_precedes_episode_receipt_and_after_capture_follows_episode_receipt_in_shared_local_time";

        for skew in [-20_000_000i64, 20_000_000i64] {
            let mut episode = manual_episode("eth1");
            episode.receipt_time_range_ns = (
                (2_000_100i64 + skew).max(1) as u64,
                (2_100_100i64 + skew).max(1) as u64,
            );
            let result =
                reconcile_temporal_topology(temporal_input(&episode, &before, &after, positive))
                    .unwrap();
            assert_eq!(
                result.temporal_relationship, expected,
                "remote collector skew must not replace the durable core boundary"
            );
        }

        let mut delayed = manual_episode("eth1");
        delayed.receipt_time_range_ns = (5_000_000, 5_000_100);
        delayed.core_received_time_range_ns = (5_000_000, 5_000_100);
        delayed.durable_admission_time_range_ns = (5_000_000, 5_000_100);
        let result =
            reconcile_temporal_topology(temporal_input(&delayed, &before, &after, positive))
                .unwrap();
        assert!(
            result
                .missing_prerequisites
                .iter()
                .any(|item| item.contains("after_capture") || item.contains("baseline_capture"))
        );
        assert_eq!(
            result.causal_qualification,
            "no_temporal_causal_qualification_prerequisites_incomplete"
        );

        let episode = manual_episode("eth1");
        let uncertain = reconcile_temporal_topology(temporal_input(
            &episode,
            &before,
            &after,
            ClockAlignment::SharedTrustedLocalClock {
                maximum_uncertainty_ns: 150_000,
            },
        ))
        .unwrap();
        assert!(
            uncertain
                .missing_prerequisites
                .iter()
                .any(|item| item.contains("boundary_margin_exceeds_clock_uncertainty"))
        );
        assert_eq!(
            uncertain.temporal_relationship,
            "ordering_uncertain_clock_uncertainty_exceeds_receipt_boundary_margin"
        );

        let mut incomplete = manual_episode("eth1");
        incomplete.coverage = "partial_known_loss".into();
        incomplete.coverage_lost_evidence_count = 1;
        let result =
            reconcile_temporal_topology(temporal_input(&incomplete, &before, &after, positive))
                .unwrap();
        assert!(
            result
                .missing_prerequisites
                .contains(&"usable_finalized_episode_time_ranges".into())
        );
        assert_eq!(
            result.causal_qualification,
            "no_temporal_causal_qualification_prerequisites_incomplete"
        );

        let episode = manual_episode("eth1");
        let synthetic_before = population(
            "before",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        );
        let synthetic = reconcile_temporal_topology(temporal_input(
            &episode,
            &synthetic_before,
            &after,
            positive,
        ))
        .unwrap();
        assert!(
            synthetic
                .missing_prerequisites
                .contains(&"operational_authority_not_acquired_by_synthetic_control".into())
        );

        let before_live = operationally_qualified_fixture(before.clone());
        let mut after_replay = operationally_qualified_fixture(after.clone());
        after_replay.acquisition_authority = "qualified_historical_replay_no_live_authority".into();
        let replay = reconcile_temporal_topology(temporal_input(
            &episode,
            &before_live,
            &after_replay,
            positive,
        ))
        .unwrap();
        assert!(
            replay
                .missing_prerequisites
                .contains(&"qualified_comparable_acquisition_authority".into())
                || replay.missing_prerequisites.contains(
                    &"current_operational_authority_not_acquired_by_historical_replay".into()
                )
        );
    }

    #[test]
    fn cross_source_consequence_requires_linked_dependency_not_independent_topology_change() {
        let before = operationally_qualified_fixture(population(
            "before",
            1_000_000,
            1_900_000,
            &neighbor_input("Full/-"),
            10,
        ));
        let linked_after = operationally_qualified_fixture(population(
            "after",
            2_200_000,
            2_900_000,
            &neighbor_input("Down/-"),
            20,
        ));
        let episode = manual_episode("eth1");
        let clock = ClockAlignment::SharedTrustedLocalClock {
            maximum_uncertainty_ns: 1,
        };
        let linked =
            reconcile_temporal_topology(temporal_input(&episode, &before, &linked_after, clock))
                .unwrap();
        assert_eq!(
            linked.adjacency_transition_qualification,
            "adjacency_state_transition_observed"
        );
        assert_eq!(
            linked.topology_dependency_mapping.qualification,
            "positively_mapped_edge_metric_changed"
        );
        // Live-acquisition captures do not carry durable authority-generation
        // evidence in this milestone, so cross-protocol causality is explicitly
        // authority-unproven even when the analytical dependency evidence is
        // complete. The analytical observations are retained rather than
        // fabricated into positive causal qualification.
        assert_eq!(
            linked.causal_qualification,
            "no_temporal_causal_qualification_prerequisites_incomplete"
        );
        assert!(
            linked
                .missing_prerequisites
                .contains(&"cross_protocol_historical_authority_generation_unproven".into()),
            "missing: {:?}",
            linked.missing_prerequisites
        );

        let unrelated_after = operationally_qualified_fixture(population(
            "after",
            2_200_000,
            2_900_000,
            &neighbor_input("Full/-"),
            20,
        ));
        let unrelated =
            reconcile_temporal_topology(temporal_input(&episode, &before, &unrelated_after, clock))
                .unwrap();
        assert_eq!(
            unrelated.adjacency_transition_qualification,
            "adjacency_state_unchanged_in_selected_captures"
        );
        assert_eq!(
            unrelated.topology_dependency_mapping.qualification,
            "positively_mapped_edge_metric_changed"
        );
        assert_eq!(
            unrelated.causal_qualification,
            "no_temporal_causal_qualification_prerequisites_incomplete"
        );
        assert!(
            unrelated
                .missing_prerequisites
                .contains(&"cross_protocol_historical_authority_generation_unproven".into()),
            "missing: {:?}",
            unrelated.missing_prerequisites
        );
    }
}
