//! SQLite-based config store for registry, enrichers, adapters, settings.
//!
//! Replaces JSON file persistence with SQLite for:
//! - Device registry (ApiRegistry)
//! - Enricher configs (EnricherRegistry)
//! - Output adapter configs (OutputAdapterRegistry)
//! - Streaming settings (surgical TOML replacement)
//!
//! Provides:
//! - Versioned schema with migrations
//! - Audit trail for all mutations
//! - Transactional writes
//! - Migration path from existing JSON files

use anyhow::{Context, Result, anyhow};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// File name of the config database inside a runtime directory.
pub const CONFIG_DB_FILE_NAME: &str = "bonsai_config.db";
const DB_FILE: &str = CONFIG_DB_FILE_NAME;
/// Schema version the management service migrates to. Read-only
/// consumers (routing service) compare against this and fail closed
/// when the database is older.
pub const CURRENT_SCHEMA_VERSION: i64 = 19;

/// True when an `ALTER TABLE ... ADD COLUMN` failed only because the
/// column already exists (i.e. a previous migration attempt partially
/// applied). Any other error is a genuine migration failure.
/// Public monotonic-ish Unix-nanos helper for receipt accounting.
pub fn now_ns_public() -> i64 {
    now_ns()
}

fn is_duplicate_column_error(error: &rusqlite::Error) -> bool {
    error.to_string().contains("duplicate column name")
}

/// Decode a stored `acquisition` column. NULL/empty = legacy default
/// (Automatic); an unparseable value is a hard read error — a corrupted
/// intent must never silently degrade to automatic collection.
fn acquisition_from_col(
    value: Option<String>,
    col: usize,
) -> std::result::Result<crate::config::AcquisitionMode, rusqlite::Error> {
    match value.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(crate::config::AcquisitionMode::Automatic),
        Some(raw) => crate::config::AcquisitionMode::parse(raw).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                col,
                rusqlite::types::Type::Text,
                format!("invalid stored acquisition mode '{raw}'").into(),
            )
        }),
    }
}

/// Decode a stored `security` column. NULL/empty = legacy inference;
/// an unparseable value is a hard read error — never a silent downgrade.
fn security_from_col(
    value: Option<String>,
    col: usize,
) -> std::result::Result<Option<crate::config::GnmiSecurityMode>, rusqlite::Error> {
    match value.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(raw) => crate::config::GnmiSecurityMode::parse(raw)
            .map(Some)
            .ok_or_else(|| {
                rusqlite::Error::FromSqlConversionFailure(
                    col,
                    rusqlite::types::Type::Text,
                    format!("invalid stored security mode '{raw}'").into(),
                )
            }),
    }
}

/// Decode a stored `schema_binding_json` column. NULL/empty = no schema-bound
/// approval; corrupt JSON is a hard read error — a persisted approval must
/// never silently degrade to legacy acquisition.
fn schema_binding_from_col(
    value: Option<String>,
    col: usize,
) -> std::result::Result<Option<crate::config::SchemaBindingConfig>, rusqlite::Error> {
    match value.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(raw) => serde_json::from_str(raw).map(Some).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                col,
                rusqlite::types::Type::Text,
                format!("invalid stored schema binding: {e}").into(),
            )
        }),
    }
}

/// Verify that every expected column exists on `devices`. Migration
/// callers use this so `user_version` only advances after the schema is
/// actually complete — a silently swallowed ALTER can never pass.
fn verify_device_columns(db: &Connection, columns: &[&str]) -> Result<()> {
    let mut stmt = db.prepare("PRAGMA table_info(devices)")?;
    let present: std::collections::HashSet<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<std::result::Result<_, _>>()?;
    for column in columns {
        if !present.contains(*column) {
            anyhow::bail!("devices column '{column}' missing after migration");
        }
    }
    Ok(())
}

/// SQLite config store with versioned schema and audit trail.
pub struct SqliteStore {
    db: Arc<Mutex<Connection>>,
    config_replicator: Option<Arc<crate::ha_coordinator::ConfigReplicator>>,
    /// Process-local authorization epoch (BN-021g H3/H6). Incremented on
    /// every `exporter_bindings` mutation so `CollectorAuthz` decision
    /// caches invalidate immediately instead of waiting out the TTL.
    /// Cross-process mutations are still bounded by the cache TTL.
    authz_epoch: AtomicU64,
}

// ── OI-1/OI-2 durable critical operational-observation receipt ─────────────

/// Input to the durable critical-observation admission boundary.
#[derive(Debug, Clone)]
pub struct NewObservationReceipt {
    pub observation_id: String,
    pub observation_class: String,
    pub collector_id: String,
    pub collector_epoch: String,
    pub collector_sequence: u64,
    pub target_address: String,
    pub device_identity: String,
    pub scope: String,
    pub interface_name: String,
    pub plan_id: String,
    pub session_id: String,
    pub oper_state: Option<String>,
    pub is_delete: bool,
    pub lifecycle: String,
    pub event_time_ns: i64,
    pub event_time_quality: String,
    pub collector_received_at_ns: i64,
    pub core_received_at_ns: i64,
    pub payload_sha256: String,
    /// Canonical immutable source-evidence fingerprint. `payload_sha256` is
    /// only the normalized value fingerprint; this digest additionally binds
    /// immutable timing, structured path and source/session provenance.
    pub evidence_sha256: String,
    pub authority_epoch: u64,
    pub authority_instance: u64,
    pub collector_session_generation: u64,
    pub execution_generation: u64,
    /// Verified but non-current historical execution evidence. It remains
    /// durable/admissible but must not own current projection merely because
    /// no evidence from the replacement execution has been received yet.
    pub historical_only: bool,
    pub value_json: String,
    pub record_proto: Vec<u8>,
}

/// Atomic admission result for a new critical observation receipt. Quota
/// exhaustion is deliberately distinct from a terminal rejection: the collector
/// must retain and retry the batch instead of checkpointing evidence away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservationReceiptAdmission {
    DurablyAccepted {
        lifecycle: String,
        stale_for_current_projection: bool,
        core_received_at_ns: i64,
        durable_accepted_at_ns: i64,
    },
    DuplicateAlreadyDurable,
    Conflict,
    QuotaExhausted,
}

/// Durable receipt row sufficient for deterministic restart replay and for
/// exact duplicate reconstruction without reinterpreting the evidence under
/// newly granted authority.
#[derive(Debug, Clone)]
pub struct StoredObservationReceipt {
    pub receipt_pk: i64,
    pub observation_id: String,
    pub observation_class: String,
    pub collector_id: String,
    pub collector_epoch: String,
    pub collector_sequence: u64,
    pub target_address: String,
    pub device_identity: String,
    pub scope: String,
    pub interface_name: String,
    pub plan_id: String,
    pub session_id: String,
    pub is_delete: bool,
    pub lifecycle: String,
    pub payload_sha256: String,
    pub evidence_sha256: String,
    pub authority_epoch: u64,
    pub authority_instance: u64,
    pub collector_session_generation: u64,
    pub execution_generation: u64,
    pub collector_received_at_ns: i64,
    pub core_received_at_ns: i64,
    pub durable_accepted_at_ns: i64,
    pub projection_state: String,
    pub record_proto: Vec<u8>,
}

impl SqliteStore {
    /// Atomically admit one critical observation receipt. Duplicate lookup,
    /// conflict detection, quota accounting, source-position qualification,
    /// lifecycle classification and insertion share one IMMEDIATE transaction,
    /// so concurrent ingest workers cannot independently observe the same
    /// remaining capacity or race position fencing. Positive receipt evidence
    /// is immutable: conflicts never overwrite it.
    pub fn admit_observation_receipt(
        &self,
        record: &NewObservationReceipt,
        max_rows: u64,
        max_bytes: u64,
    ) -> Result<ObservationReceiptAdmission> {
        for (field, value) in [
            ("collector_sequence", record.collector_sequence),
            ("authority_epoch", record.authority_epoch),
            ("authority_instance", record.authority_instance),
            (
                "collector_session_generation",
                record.collector_session_generation,
            ),
            ("execution_generation", record.execution_generation),
        ] {
            if value > i64::MAX as u64 {
                anyhow::bail!(
                    "observation receipt {field} exceeds the supported SQLite signed integer range"
                );
            }
        }
        let now = now_ns();
        let mut db = self.db.lock().unwrap();
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("begin critical observation admission transaction")?;

        let outcome = (|| -> Result<ObservationReceiptAdmission> {
            let existing = tx
                .query_row(
                    "SELECT collector_id, collector_epoch, collector_sequence, target_address,
                            device_identity, scope, interface_name, plan_id, session_id,
                            is_delete, payload_sha256, evidence_sha256
                     FROM operational_observation_receipts WHERE observation_id = ?1",
                    params![record.observation_id],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, String>(5)?,
                            row.get::<_, String>(6)?,
                            row.get::<_, String>(7)?,
                            row.get::<_, String>(8)?,
                            row.get::<_, i64>(9)?,
                            row.get::<_, String>(10)?,
                            row.get::<_, String>(11)?,
                        ))
                    },
                )
                .optional()
                .context("query existing observation receipt in admission transaction")?;

            if let Some(existing) = existing {
                let equivalent = existing.0 == record.collector_id
                    && existing.1 == record.collector_epoch
                    && existing.2 == record.collector_sequence as i64
                    && existing.3 == record.target_address
                    && existing.4 == record.device_identity
                    && existing.5 == record.scope
                    && existing.6 == record.interface_name
                    && existing.7 == record.plan_id
                    && existing.8 == record.session_id
                    && existing.9 == if record.is_delete { 1 } else { 0 }
                    && existing.10 == record.payload_sha256
                    && existing.11 == record.evidence_sha256;
                if equivalent {
                    return Ok(ObservationReceiptAdmission::DuplicateAlreadyDurable);
                }
                tx.execute(
                    "UPDATE operational_observation_receipts
                     SET conflict_count = conflict_count + 1, last_conflict_at_ns = ?2,
                         updated_at_ns = ?2
                     WHERE observation_id = ?1",
                    params![record.observation_id, now],
                )
                .context("record contradictory observation conflict")?;
                return Ok(ObservationReceiptAdmission::Conflict);
            }

            let rows = tx
                .query_row(
                    "SELECT COUNT(*) FROM operational_observation_receipts",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .context("count observation receipts in admission transaction")?
                .max(0) as u64;
            let bytes = tx
                .query_row(
                    "SELECT COALESCE(SUM(LENGTH(record_proto)), 0) FROM operational_observation_receipts",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .context("measure observation receipts in admission transaction")?
                .max(0) as u64;
            let incoming_bytes = record.record_proto.len() as u64;
            if rows.saturating_add(1) > max_rows || bytes.saturating_add(incoming_bytes) > max_bytes
            {
                return Ok(ObservationReceiptAdmission::QuotaExhausted);
            }

            type PositionRow = (i64, i64, i64, i64, String, i64);
            let latest_position = tx
                .query_row(
                    "SELECT authority_epoch, authority_instance, collector_session_generation,
                            execution_generation, collector_epoch, collector_sequence
                     FROM operational_observation_receipts
                     WHERE device_identity = ?1 AND scope = ?2 AND interface_name = ?3
                     ORDER BY authority_epoch DESC, authority_instance DESC,
                              collector_session_generation DESC, execution_generation DESC,
                              collector_epoch DESC, collector_sequence DESC, receipt_pk DESC
                     LIMIT 1",
                    params![record.device_identity, record.scope, record.interface_name],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, i64>(5)?,
                        ))
                    },
                )
                .optional()
                .context("query latest interface receipt position in admission transaction")?;
            let incoming_position: crate::observation::AuthorityPosition = (
                record.authority_epoch,
                record.authority_instance,
                record.collector_session_generation,
                record.execution_generation,
                record.collector_epoch.clone(),
                record.collector_sequence,
            );
            let stale_for_current_projection = record.historical_only
                || latest_position
                    .as_ref()
                    .is_some_and(|latest: &PositionRow| {
                        let latest_position: crate::observation::AuthorityPosition = (
                            latest.0.max(0) as u64,
                            latest.1.max(0) as u64,
                            latest.2.max(0) as u64,
                            latest.3.max(0) as u64,
                            latest.4.clone(),
                            latest.5.max(0) as u64,
                        );
                        crate::observation::authority_position_cmp(
                            &incoming_position,
                            &latest_position,
                        ) == std::cmp::Ordering::Less
                    });

            // Lifecycle continuity is a source-order property, not an admission-row
            // property. Select the nearest lower collector sequence in the same
            // verified session, including withdrawals/unknown rows because either
            // one breaks positive-state continuity.
            let session_predecessor = tx
                .query_row(
                    "SELECT oper_state, is_delete FROM operational_observation_receipts
                     WHERE device_identity = ?1 AND scope = ?2 AND interface_name = ?3
                       AND plan_id = ?4 AND session_id = ?5
                       AND collector_sequence < ?6
                       AND lifecycle != 'stale_evidence'
                     ORDER BY collector_sequence DESC LIMIT 1",
                    params![
                        record.device_identity,
                        record.scope,
                        record.interface_name,
                        record.plan_id,
                        record.session_id,
                        record.collector_sequence as i64,
                    ],
                    |row| Ok((row.get::<_, Option<String>>(0)?, row.get::<_, i64>(1)? != 0)),
                )
                .optional()
                .context("query session lifecycle predecessor in admission transaction")?;
            let continuity_interrupted =
                session_predecessor
                    .as_ref()
                    .is_some_and(|(state, is_delete)| {
                        *is_delete
                            || state.is_none()
                            || state
                                .as_deref()
                                .is_some_and(|state| state.eq_ignore_ascii_case("unknown"))
                    });
            let session_prior = session_predecessor
                .as_ref()
                .and_then(|(state, is_delete)| (!*is_delete).then_some(state.as_deref()).flatten());
            let any_prior_exists = tx
                .query_row(
                    "SELECT EXISTS(
                       SELECT 1 FROM operational_observation_receipts
                       WHERE device_identity = ?1 AND scope = ?2 AND interface_name = ?3
                         AND is_delete = 0 AND oper_state IS NOT NULL
                     )",
                    params![record.device_identity, record.scope, record.interface_name],
                    |row| row.get::<_, i64>(0),
                )
                .context("query lifecycle history in admission transaction")?
                != 0;
            let reconnect_baseline = session_prior.is_none() && any_prior_exists;
            let lifecycle = if stale_for_current_projection {
                crate::observation::ObservationLifecycle::StaleEvidence
            } else if !record.is_delete
                && record
                    .oper_state
                    .as_deref()
                    .is_some_and(|state| state.eq_ignore_ascii_case("unknown"))
            {
                crate::observation::ObservationLifecycle::UnknownInterval
            } else if !record.is_delete && record.oper_state.is_some() && continuity_interrupted {
                // A withdrawal/unknown interval means the new state is current
                // evidence, not a continuously witnessed transition.
                crate::observation::ObservationLifecycle::UnknownInterval
            } else {
                crate::observation::classify_lifecycle(
                    session_prior,
                    record.oper_state.as_deref(),
                    record.is_delete,
                    reconnect_baseline,
                )
            };
            let lifecycle = lifecycle.as_str().to_string();

            let inserted = tx.execute(
                "INSERT INTO operational_observation_receipts (
                    observation_id, observation_class, collector_id, collector_epoch,
                    collector_sequence, target_address, device_identity, scope,
                    interface_name, plan_id, session_id, oper_state, is_delete,
                    lifecycle, event_time_ns, event_time_quality,
                    collector_received_at_ns, core_received_at_ns, durable_accepted_at_ns,
                    payload_sha256, evidence_sha256, authority_epoch, authority_instance,
                    collector_session_generation, execution_generation,
                    value_json, record_proto, projection_state,
                    conflict_count, created_at_ns, updated_at_ns
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,'untracked',0,?28,?28)",
                params![
                    record.observation_id,
                    record.observation_class,
                    record.collector_id,
                    record.collector_epoch,
                    record.collector_sequence as i64,
                    record.target_address,
                    record.device_identity,
                    record.scope,
                    record.interface_name,
                    record.plan_id,
                    record.session_id,
                    record.oper_state,
                    if record.is_delete { 1 } else { 0 },
                    lifecycle,
                    record.event_time_ns,
                    record.event_time_quality,
                    record.collector_received_at_ns,
                    record.core_received_at_ns,
                    now,
                    record.payload_sha256,
                    record.evidence_sha256,
                    record.authority_epoch as i64,
                    record.authority_instance as i64,
                    record.collector_session_generation as i64,
                    record.execution_generation as i64,
                    record.value_json,
                    record.record_proto,
                    now,
                ],
            );
            match inserted {
                Ok(_) => Ok(ObservationReceiptAdmission::DurablyAccepted {
                    lifecycle,
                    stale_for_current_projection,
                    core_received_at_ns: record.core_received_at_ns,
                    durable_accepted_at_ns: now,
                }),
                Err(rusqlite::Error::SqliteFailure(err, _))
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    // No row with this observation-id existed, so the unique
                    // collector/epoch/sequence position is already owned by
                    // different evidence. That is a conflict, never an overwrite.
                    Ok(ObservationReceiptAdmission::Conflict)
                }
                Err(e) => Err(e).context("insert operational observation receipt"),
            }
        })();

        let outcome = outcome?;
        tx.commit()
            .context("commit critical observation admission transaction")?;
        Ok(outcome)
    }

    /// Return whether an observation-id row already exists with exactly the
    /// same immutable identity and payload content. This lookup lets the
    /// admission path classify replays as duplicates before applying stale
    /// source-position fencing.
    pub fn observation_receipt_equivalence(
        &self,
        record: &NewObservationReceipt,
    ) -> Result<Option<bool>> {
        let db = self.db.lock().unwrap();
        let existing = db
            .query_row(
                "SELECT collector_id, collector_epoch, collector_sequence, target_address,
                        device_identity, scope, interface_name, plan_id, session_id,
                        is_delete, payload_sha256, evidence_sha256
                 FROM operational_observation_receipts WHERE observation_id = ?1",
                params![record.observation_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, i64>(9)?,
                        row.get::<_, String>(10)?,
                        row.get::<_, String>(11)?,
                    ))
                },
            )
            .optional()
            .context("query existing observation receipt")?;
        let Some(existing) = existing else {
            return Ok(None);
        };
        Ok(Some(
            existing.0 == record.collector_id.as_str()
                && existing.1 == record.collector_epoch.as_str()
                && existing.2 == record.collector_sequence as i64
                && existing.3 == record.target_address.as_str()
                && existing.4 == record.device_identity.as_str()
                && existing.5 == record.scope.as_str()
                && existing.6 == record.interface_name.as_str()
                && existing.7 == record.plan_id.as_str()
                && existing.8 == record.session_id.as_str()
                && existing.9 == if record.is_delete { 1 } else { 0 }
                && existing.10 == record.payload_sha256.as_str()
                && existing.11 == record.evidence_sha256.as_str(),
        ))
    }

    /// Latest accepted non-delete oper-state for the scoped canonical subject,
    /// used only for receipt lifecycle classification.
    pub fn latest_interface_receipt_state(
        &self,
        device_identity: &str,
        scope: &str,
        interface_name: &str,
    ) -> Result<Option<String>> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT oper_state FROM operational_observation_receipts
             WHERE device_identity = ?1 AND scope = ?2 AND interface_name = ?3
               AND is_delete = 0 AND oper_state IS NOT NULL
               AND lifecycle != 'stale_evidence'
             ORDER BY authority_epoch DESC, authority_instance DESC,
                      collector_session_generation DESC, execution_generation DESC,
                      collector_epoch DESC, collector_sequence DESC LIMIT 1",
            params![device_identity, scope, interface_name],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()
        .context("query latest interface receipt state")
        .map(Option::flatten)
    }

    /// Lifecycle label recorded for one immutable receipt. This is diagnostic
    /// receipt evidence, not a projection-processing acknowledgement.
    pub fn observation_receipt_lifecycle(&self, observation_id: &str) -> Result<Option<String>> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT lifecycle FROM operational_observation_receipts WHERE observation_id = ?1",
            params![observation_id],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .context("query observation receipt lifecycle")
    }

    /// Latest accepted non-delete oper-state for the exact device subscription
    /// session. Lifecycle classification is session-aware: the first value in
    /// a new session is a reconnect baseline, not proof that Bonsai witnessed
    /// the intervening transition.
    pub fn latest_interface_receipt_state_in_session(
        &self,
        device_identity: &str,
        scope: &str,
        interface_name: &str,
        plan_id: &str,
        session_id: &str,
    ) -> Result<Option<String>> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT oper_state FROM operational_observation_receipts
             WHERE device_identity = ?1 AND scope = ?2 AND interface_name = ?3
               AND plan_id = ?4 AND session_id = ?5
               AND is_delete = 0 AND oper_state IS NOT NULL
             ORDER BY receipt_pk DESC LIMIT 1",
            params![device_identity, scope, interface_name, plan_id, session_id],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()
        .context("query latest session interface receipt state")
        .map(Option::flatten)
    }

    /// Latest accepted source position for the scoped interface subject.
    /// The epoch is lexical because collector epochs are fixed-width hex
    /// process-start identifiers; malformed foreign epochs never become
    /// ordering authority beyond equality comparison.
    pub fn latest_interface_receipt_position(
        &self,
        device_identity: &str,
        scope: &str,
        interface_name: &str,
    ) -> Result<Option<(String, u64)>> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT collector_epoch, collector_sequence FROM operational_observation_receipts
             WHERE device_identity = ?1 AND scope = ?2 AND interface_name = ?3
             ORDER BY authority_epoch DESC, authority_instance DESC,
                      collector_session_generation DESC, execution_generation DESC,
                      collector_epoch DESC, collector_sequence DESC, receipt_pk DESC LIMIT 1",
            params![device_identity, scope, interface_name],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64)),
        )
        .optional()
        .context("query latest interface receipt position")
    }

    /// Bounded fair replay input. Rows are selected after `after_receipt_pk`,
    /// wrapping at the journal end, so suppressed or failing old rows cannot
    /// starve newer independent evidence. Authority-suppressed rows may be
    /// revalidated while the bounded retry budget remains; persistent failure
    /// does not cause unbounded recovery work. Collection is bounded by both
    /// row count and encoded protobuf bytes.
    pub fn observation_receipts_for_replay(
        &self,
        limit: usize,
        max_bytes: usize,
        after_receipt_pk: i64,
    ) -> Result<Vec<StoredObservationReceipt>> {
        let db = self.db.lock().unwrap();
        let read_page = |after_pk: i64| -> Result<Vec<StoredObservationReceipt>> {
            let mut stmt = db.prepare(
                "SELECT receipt_pk, observation_id, observation_class, collector_id,
                        collector_epoch, collector_sequence, target_address, device_identity,
                        scope, interface_name, plan_id, session_id, is_delete, lifecycle,
                        payload_sha256, evidence_sha256, authority_epoch, authority_instance,
                        collector_session_generation, execution_generation, collector_received_at_ns,
                        core_received_at_ns, durable_accepted_at_ns, projection_state,
                        record_proto
                 FROM operational_observation_receipts
                 WHERE (projection_state IN ('untracked','projection_failed')
                        OR (projection_state = 'authority_suppressed'
                            AND projection_attempt_count < 8))
                   AND receipt_pk > ?1
                 ORDER BY receipt_pk ASC LIMIT ?2",
            )?;
            let mut rows = stmt.query(params![after_pk, limit as i64])?;
            let mut out = Vec::new();
            let mut bytes = 0usize;
            while let Some(row) = rows.next()? {
                let record_proto: Vec<u8> = row.get(24)?;
                let record_len = record_proto.len();
                if !out.is_empty() && bytes.saturating_add(record_len) > max_bytes {
                    break;
                }
                if out.is_empty() || bytes.saturating_add(record_len) <= max_bytes {
                    bytes = bytes.saturating_add(record_len);
                    out.push(StoredObservationReceipt {
                        receipt_pk: row.get(0)?,
                        observation_id: row.get(1)?,
                        observation_class: row.get(2)?,
                        collector_id: row.get(3)?,
                        collector_epoch: row.get(4)?,
                        collector_sequence: row.get::<_, i64>(5)?.max(0) as u64,
                        target_address: row.get(6)?,
                        device_identity: row.get(7)?,
                        scope: row.get(8)?,
                        interface_name: row.get(9)?,
                        plan_id: row.get(10)?,
                        session_id: row.get(11)?,
                        is_delete: row.get::<_, i64>(12)? != 0,
                        lifecycle: row.get(13)?,
                        payload_sha256: row.get(14)?,
                        evidence_sha256: row.get(15)?,
                        authority_epoch: row.get::<_, i64>(16)?.max(0) as u64,
                        authority_instance: row.get::<_, i64>(17)?.max(0) as u64,
                        collector_session_generation: row.get::<_, i64>(18)?.max(0) as u64,
                        execution_generation: row.get::<_, i64>(19)?.max(0) as u64,
                        collector_received_at_ns: row.get(20)?,
                        core_received_at_ns: row.get(21)?,
                        durable_accepted_at_ns: row.get(22)?,
                        projection_state: row.get(23)?,
                        record_proto,
                    });
                }
                if out.len() >= limit {
                    break;
                }
            }
            Ok(out)
        };
        let first = read_page(after_receipt_pk)?;
        if !first.is_empty() {
            return Ok(first);
        }
        // Fair wraparound. This also covers a cursor left at the final row.
        read_page(0).context("read observation replay rows")
    }

    /// Fetch the complete durable identity/authority metadata for one receipt.
    /// Exact transport retries use this original admitted context; they must
    /// not be reinterpreted under whatever assignment/session authority happens
    /// to be current when the retry arrives.
    pub fn observation_receipt_durable_identity(
        &self,
        observation_id: &str,
    ) -> Result<Option<StoredObservationReceipt>> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT receipt_pk, observation_id, observation_class, collector_id,
                    collector_epoch, collector_sequence, target_address, device_identity,
                    scope, interface_name, plan_id, session_id, is_delete, lifecycle,
                    payload_sha256, evidence_sha256, authority_epoch, authority_instance,
                    collector_session_generation, execution_generation, collector_received_at_ns,
                    core_received_at_ns, durable_accepted_at_ns, projection_state,
                    record_proto
             FROM operational_observation_receipts WHERE observation_id = ?1",
            params![observation_id],
            |row| {
                Ok(StoredObservationReceipt {
                    receipt_pk: row.get(0)?,
                    observation_id: row.get(1)?,
                    observation_class: row.get(2)?,
                    collector_id: row.get(3)?,
                    collector_epoch: row.get(4)?,
                    collector_sequence: row.get::<_, i64>(5)?.max(0) as u64,
                    target_address: row.get(6)?,
                    device_identity: row.get(7)?,
                    scope: row.get(8)?,
                    interface_name: row.get(9)?,
                    plan_id: row.get(10)?,
                    session_id: row.get(11)?,
                    is_delete: row.get::<_, i64>(12)? != 0,
                    lifecycle: row.get(13)?,
                    payload_sha256: row.get(14)?,
                    evidence_sha256: row.get(15)?,
                    authority_epoch: row.get::<_, i64>(16)?.max(0) as u64,
                    authority_instance: row.get::<_, i64>(17)?.max(0) as u64,
                    collector_session_generation: row.get::<_, i64>(18)?.max(0) as u64,
                    execution_generation: row.get::<_, i64>(19)?.max(0) as u64,
                    collector_received_at_ns: row.get(20)?,
                    core_received_at_ns: row.get(21)?,
                    durable_accepted_at_ns: row.get(22)?,
                    projection_state: row.get(23)?,
                    record_proto: row.get(24)?,
                })
            },
        )
        .optional()
        .context("query durable observation receipt identity")
    }

    /// Mark the graph-projection outcome for a durably received observation.
    /// This acknowledgement is written only after the graph write transaction
    /// returns successfully; volatile event-bus enqueue never uses this path.
    pub fn mark_observation_projection(
        &self,
        observation_id: &str,
        state: &str,
        detail: &str,
    ) -> Result<bool> {
        if !matches!(
            state,
            "projected"
                | "historical_not_current"
                | "projection_failed"
                | "authority_suppressed"
                | "permanent_unresolved"
                | "untracked"
        ) {
            anyhow::bail!("unsupported observation projection state '{state}'");
        }
        let detail = detail.chars().take(512).collect::<String>();
        let now = now_ns();
        let db = self.db.lock().unwrap();
        // Retryable projection failure is bounded. After eight recorded
        // failures the row becomes explicitly permanent rather than causing
        // an unbounded periodic retry loop; the original receipt remains
        // retained as historical evidence either way.
        let effective_state = if state == "projection_failed" {
            "CASE WHEN projection_attempt_count + 1 >= 8 THEN 'permanent_unresolved' ELSE 'projection_failed' END"
        } else {
            "?2"
        };
        let sql = format!(
            "UPDATE operational_observation_receipts
             SET projection_state = {effective_state}, projection_error = ?3,
                 projection_completed_at_ns = ?4, updated_at_ns = ?4,
                 projection_attempt_count = projection_attempt_count + CASE WHEN ?2 IN ('projection_failed','authority_suppressed') THEN 1 ELSE 0 END
             WHERE observation_id = ?1
               AND projection_state NOT IN ('projected','historical_not_current','permanent_unresolved')"
        );
        let changed = db.execute(&sql, params![observation_id, state, detail, now])?;
        Ok(changed == 1)
    }

    /// Explicitly requeue one authority-suppressed receipt after an operator
    /// has restored the intended assignment/binding. Automatic periodic replay
    /// stops at the bounded retry budget; this narrow recovery operation is
    /// the deliberate boundary that admits the retained receipt to one fresh
    /// bounded replay cycle. It never resurrects projected, historical or
    /// permanently unresolved rows.
    pub fn requeue_authority_suppressed_observation_projection(
        &self,
        observation_id: &str,
    ) -> Result<bool> {
        let now = now_ns();
        let db = self.db.lock().unwrap();
        let changed = db.execute(
            "UPDATE operational_observation_receipts
             SET projection_attempt_count = 0,
                 projection_error = 'operator authority restoration requeue',
                 projection_completed_at_ns = NULL,
                 updated_at_ns = ?2
             WHERE observation_id = ?1
               AND projection_state = 'authority_suppressed'",
            params![observation_id, now],
        )?;
        Ok(changed == 1)
    }

    pub fn count_pending_observation_projection(&self) -> Result<u64> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT COUNT(*) FROM operational_observation_receipts
             WHERE projection_state IN ('untracked','projection_failed')
                OR (projection_state = 'authority_suppressed' AND projection_attempt_count < 8)",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|n| n as u64)
        .context("count pending observation projections")
    }

    pub fn count_observation_receipts(&self) -> Result<u64> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT COUNT(*) FROM operational_observation_receipts",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|n| n as u64)
        .context("count observation receipts")
    }

    pub fn observation_receipt_storage_bytes(&self) -> Result<u64> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT COALESCE(SUM(LENGTH(record_proto)), 0) FROM operational_observation_receipts",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|n| n as u64)
        .context("measure observation receipt storage")
    }

    /// Record a terminal critical-observation disposition. This is not
    /// positive evidence and never authorizes projection; it exists so a
    /// rejected critical record is an explicit durable outcome rather than a
    /// silent checkpoint skip. Identical retry content is idempotent.
    pub fn record_observation_rejection(
        &self,
        rejection_key: &str,
        observation_id: Option<&str>,
        observation_class: &str,
        collector_id: &str,
        collector_epoch: Option<&str>,
        collector_sequence: Option<u64>,
        target_address: Option<&str>,
        interface_name: Option<&str>,
        rejection_reason: &str,
        record_proto: &[u8],
    ) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT OR IGNORE INTO operational_observation_rejections (
                rejection_key, observation_id, observation_class, collector_id,
                collector_epoch, collector_sequence, target_address, interface_name,
                rejection_reason, record_proto, rejected_at_ns
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![
                rejection_key,
                observation_id,
                observation_class,
                collector_id,
                collector_epoch,
                collector_sequence.map(|v| v as i64),
                target_address,
                interface_name,
                rejection_reason,
                record_proto,
                now_ns(),
            ],
        )
        .context("insert terminal observation rejection")?;
        Ok(())
    }

    /// Atomically admit a terminal rejection under the negative ledger's row
    /// and payload-byte bounds. Exact retry of an already recorded rejection
    /// remains cheap even when the ledger is full. `Ok(false)` means quota
    /// exhaustion: no terminal outcome was recorded, so callers must not
    /// represent the rejection as durable.
    pub fn admit_observation_rejection(
        &self,
        rejection_key: &str,
        observation_id: Option<&str>,
        observation_class: &str,
        collector_id: &str,
        collector_epoch: Option<&str>,
        collector_sequence: Option<u64>,
        target_address: Option<&str>,
        interface_name: Option<&str>,
        rejection_reason: &str,
        record_proto: &[u8],
        max_rows: u64,
        max_bytes: u64,
    ) -> Result<bool> {
        let mut db = self.db.lock().unwrap();
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("begin critical rejection admission transaction")?;
        let outcome = (|| -> Result<bool> {
            let exists = tx
                .query_row(
                    "SELECT 1 FROM operational_observation_rejections WHERE rejection_key = ?1",
                    params![rejection_key],
                    |row| row.get::<_, i64>(0),
                )
                .optional()
                .context("query existing observation rejection in admission transaction")?
                .is_some();
            if exists {
                return Ok(true);
            }
            let rows = tx
                .query_row(
                    "SELECT COUNT(*) FROM operational_observation_rejections",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .context("count observation rejections in admission transaction")?
                .max(0) as u64;
            let bytes = tx
                .query_row(
                    "SELECT COALESCE(SUM(LENGTH(record_proto)), 0) FROM operational_observation_rejections",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .context("measure observation rejections in admission transaction")?
                .max(0) as u64;
            if rows.saturating_add(1) > max_rows
                || bytes.saturating_add(record_proto.len() as u64) > max_bytes
            {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO operational_observation_rejections (
                    rejection_key, observation_id, observation_class, collector_id,
                    collector_epoch, collector_sequence, target_address, interface_name,
                    rejection_reason, record_proto, rejected_at_ns
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                params![
                    rejection_key,
                    observation_id,
                    observation_class,
                    collector_id,
                    collector_epoch,
                    collector_sequence.map(|v| v as i64),
                    target_address,
                    interface_name,
                    rejection_reason,
                    record_proto,
                    now_ns(),
                ],
            )
            .context("insert terminal observation rejection in admission transaction")?;
            Ok(true)
        })()?;
        tx.commit()
            .context("commit critical rejection admission transaction")?;
        Ok(outcome)
    }

    pub fn count_observation_rejections(&self) -> Result<u64> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT COUNT(*) FROM operational_observation_rejections",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|n| n as u64)
        .context("count observation rejections")
    }

    pub fn observation_rejection_storage_bytes(&self) -> Result<u64> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT COALESCE(SUM(LENGTH(record_proto)), 0) FROM operational_observation_rejections",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|n| n as u64)
        .context("measure observation rejection storage")
    }
}

impl SqliteStore {
    /// Open or create the config store at an explicit database file path,
    /// running migrations if needed. Used by the management service.
    pub fn open_file(db_path: &Path) -> Result<Self> {
        let db = Connection::open(db_path)
            .with_context(|| format!("failed to open SQLite DB at '{}'", db_path.display()))?;

        let store = Self {
            db: Arc::new(Mutex::new(db)),
            config_replicator: None,
            authz_epoch: AtomicU64::new(0),
        };

        store.init_schema()?;
        store.enable_wal()?;

        Ok(store)
    }

    /// Open the config store READ-ONLY for consumers that must never
    /// mutate the shared management database (BN-021c routing service).
    ///
    /// Unlike [`Self::open_file`] this performs NO schema migration and
    /// does NOT enable WAL — a read-only handle cannot create tables,
    /// bump `user_version`, or change journal mode even accidentally.
    /// The database is expected to already be at the current schema
    /// (managed by the `bonsai` service); callers can inspect
    /// [`Self::schema_version`] and must fail closed when binding
    /// tables are absent. Deferred lifecycle limitation: binding
    /// changes are only visible to NEW connections — an already
    /// resolved `exp:*` speaker keeps its scope until reconnect.
    pub fn open_file_readonly(db_path: &Path) -> Result<Self> {
        let db = Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| {
            format!(
                "failed to open SQLite DB read-only at '{}'",
                db_path.display()
            )
        })?;

        Ok(Self {
            db: Arc::new(Mutex::new(db)),
            config_replicator: None,
            authz_epoch: AtomicU64::new(0),
        })
    }

    /// Current process-local authorization epoch. `CollectorAuthz`
    /// stamps cached decisions with this value; a change means every
    /// cached binding/capability decision must be re-evaluated.
    pub fn authz_epoch(&self) -> u64 {
        self.authz_epoch.load(Ordering::SeqCst)
    }

    fn bump_authz_epoch(&self) {
        self.authz_epoch.fetch_add(1, Ordering::SeqCst);
    }

    /// Read a free-form setting value (stored as TEXT). Returns None
    /// when the key is absent. Used for small durable coordination
    /// values such as the assignment-authority epoch high-water mark.
    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db
            .prepare("SELECT value FROM settings WHERE key = ?1")
            .context("prepare settings read")?;
        let mut rows = stmt.query([key]).context("query settings")?;
        match rows.next().context("settings row")? {
            Some(row) => Ok(Some(row.get::<_, String>(0).context("settings value")?)),
            None => Ok(None),
        }
    }

    /// Write a free-form setting value (stored as TEXT).
    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO settings (key, value, updated_at_ns) VALUES (?1, ?2, ?3) \
             ON CONFLICT(key) DO UPDATE SET value = ?2, updated_at_ns = ?3",
            rusqlite::params![key, value, now_ns()],
        )
        .context("upsert setting")?;
        Ok(())
    }

    /// Current schema version recorded in the database (`user_version`).
    /// Read-only safe; returns 0 for a pre-versioned/empty database.
    pub fn schema_version(&self) -> Result<i64> {
        let db = self.db.lock().unwrap();
        db.query_row("PRAGMA user_version", [], |row| row.get(0))
            .context("failed to read SQLite schema version")
    }

    /// Open or create the config store, running migrations if needed.
    pub fn open(runtime_dir: &Path) -> Result<Self> {
        Self::open_file(&runtime_dir.join(DB_FILE))
    }

    fn init_schema(&self) -> Result<()> {
        self.migrate()
    }

    fn enable_wal(&self) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;",
        )?;
        Ok(())
    }

    /// Run schema migrations to bring DB to current version.
    fn migrate(&self) -> Result<()> {
        let db = self.db.lock().unwrap();
        let user_version: i64 = db
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap_or(0);

        if user_version == CURRENT_SCHEMA_VERSION {
            return Ok(());
        }

        tracing::info!(
            from = user_version,
            to = CURRENT_SCHEMA_VERSION,
            "migrating config store schema"
        );

        // Version 1: Initial schema
        if user_version < 1 {
            db.execute_batch(r#"
                CREATE TABLE IF NOT EXISTS devices (
                    address TEXT PRIMARY KEY,
                    enabled INTEGER DEFAULT 1,
                    hostname TEXT,
                    tls_domain TEXT,
                    vendor TEXT,
                    credential_alias TEXT,
                    username_env TEXT,
                    role TEXT,
                    site TEXT,
                    collector_id TEXT,
                    username TEXT,
                    password TEXT,
                    password_env TEXT,
                    ca_cert TEXT,
                    paths TEXT, -- JSON array
                    optional INTEGER DEFAULT 0,
                    created_at_ns INTEGER,
                    updated_at_ns INTEGER,
                    created_by TEXT,
                    updated_by TEXT,
                    last_operator_action TEXT
                );

                CREATE TABLE IF NOT EXISTS enrichers (
                    name TEXT PRIMARY KEY,
                    enricher_type TEXT,
                    enabled INTEGER DEFAULT 0,
                    base_url TEXT,
                    credential_alias TEXT,
                    poll_interval_secs INTEGER DEFAULT 0,
                    environment_scope TEXT, -- JSON array
                    extra TEXT, -- JSON
                    created_at_ns INTEGER,
                    updated_at_ns INTEGER
                );

                CREATE TABLE IF NOT EXISTS adapters (
                    name TEXT PRIMARY KEY,
                    adapter_type TEXT,
                    enabled INTEGER DEFAULT 0,
                    endpoint_url TEXT,
                    credential_alias TEXT,
                    topic TEXT,
                    environment_scope TEXT, -- JSON array
                    extra TEXT, -- JSON
                    created_at_ns INTEGER,
                    updated_at_ns INTEGER
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT, -- JSON
                    updated_at_ns INTEGER
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    table_name TEXT,
                    operation TEXT, -- INSERT, UPDATE, DELETE
                    record_key TEXT,
                    actor TEXT,
                    action TEXT,
                    timestamp_ns INTEGER,
                    old_value TEXT, -- JSON
                    new_value TEXT -- JSON
                );

                CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp_ns);

                -- G5: Collector registration audit log
                CREATE TABLE IF NOT EXISTS collector_registrations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    collector_id TEXT,
                    hostname TEXT,
                    protocol_version INTEGER,
                    peer_ip TEXT,
                    cert_fingerprint TEXT,
                    timestamp_ns INTEGER,
                    success INTEGER DEFAULT 1,
                    rejection_reason TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_collector_reg_timestamp ON collector_registrations(timestamp_ns);
            "#).context("failed to create schema v1")?;
        }

        if user_version < 2 {
            let _ = db.execute(
                "ALTER TABLE devices ADD COLUMN enabled INTEGER DEFAULT 1",
                [],
            );
            let _ = db.execute("ALTER TABLE devices ADD COLUMN tls_domain TEXT", []);
            let _ = db.execute("ALTER TABLE devices ADD COLUMN credential_alias TEXT", []);
            let _ = db.execute("ALTER TABLE devices ADD COLUMN username_env TEXT", []);
            let _ = db.execute("ALTER TABLE devices ADD COLUMN password TEXT", []);

            db.execute("PRAGMA user_version=2", [])
                .context("failed to set schema version")?;
        }

        // Version 3: BN-021b canonical device identity + trusted exporter bindings.
        // Additive only — existing `devices` rows and address-keyed consumers
        // are untouched.
        if user_version < 3 {
            db.execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS canonical_devices (
                    device_id TEXT PRIMARY KEY,
                    address TEXT NOT NULL,
                    site TEXT,
                    hostname TEXT,
                    created_at_ns INTEGER,
                    updated_at_ns INTEGER,
                    created_by TEXT,
                    updated_by TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_canonical_devices_address
                    ON canonical_devices(address);

                CREATE TABLE IF NOT EXISTS exporter_bindings (
                    binding_id TEXT PRIMARY KEY,
                    scope TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    exporter_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    match_transport TEXT,
                    match_reported_identity TEXT,
                    match_exporter_claim TEXT,
                    match_observation_domain INTEGER,
                    provenance TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at_ns INTEGER,
                    updated_at_ns INTEGER,
                    created_by TEXT,
                    updated_by TEXT
                );

                -- One canonical exporter identity per (scope, protocol).
                CREATE UNIQUE INDEX IF NOT EXISTS idx_exporter_bindings_canonical
                    ON exporter_bindings(scope, protocol, exporter_id);
                CREATE INDEX IF NOT EXISTS idx_exporter_bindings_device
                    ON exporter_bindings(device_id);
            "#,
            )
            .context("failed to create schema v3")?;

            db.execute("PRAGMA user_version=3", [])
                .context("failed to set schema version")?;
        }

        // Version 4: BN-021f verified-ingress credential pinning.
        // Additive only — `match_ingress_credential` stores the
        // "sha256:<hex>" fingerprint of the authorized mTLS client
        // certificate. NULL means the binding can never authorize a
        // verified-ingress resolution (and remains claim-matchable in
        // legacy compatibility mode).
        if user_version < 4 {
            let _ = db.execute(
                "ALTER TABLE exporter_bindings ADD COLUMN match_ingress_credential TEXT",
                [],
            );

            db.execute("PRAGMA user_version=4", [])
                .context("failed to set schema version")?;
        }

        // Version 5: BN-021g R4 — global collector identity uniqueness.
        // Additive only: two partial unique indexes enforce, at the
        // database level (including concurrent provisioning), that an
        // ACTIVE `protocol='collector'` binding's `exporter_id`
        // (the collector id) is globally unique across scopes and
        // credentials, and that each ingress credential pins at most
        // one collector identity. If pre-existing ambiguous rows make
        // an index un-creatable we log loudly and continue — runtime
        // authorization still fails closed on ambiguous rows and
        // provisioning checks still reject new conflicts.
        if user_version < 5 {
            for (name, sql) in [
                // General credential lookup index: `find_credential_bindings`
                // and `credential_binding_permits` filter on
                // `match_ingress_credential` across ALL protocols —
                // without this they full-scan exporter_bindings.
                (
                    "idx_exporter_bindings_credential",
                    "CREATE INDEX IF NOT EXISTS idx_exporter_bindings_credential ON exporter_bindings(match_ingress_credential)",
                ),
                (
                    "idx_exporter_bindings_collector_identity",
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_exporter_bindings_collector_identity ON exporter_bindings(exporter_id) WHERE protocol = 'collector' AND status = 'active'",
                ),
                (
                    "idx_exporter_bindings_collector_credential",
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_exporter_bindings_collector_credential ON exporter_bindings(match_ingress_credential) WHERE protocol = 'collector' AND status = 'active'",
                ),
            ] {
                if let Err(e) = db.execute_batch(sql) {
                    tracing::error!(
                        index = name,
                        error = %e,
                        "collector uniqueness index could not be created — \
                         existing ambiguous exporter_bindings rows detected; \
                         authorization fails closed on ambiguous rows and \
                         new conflicting provisioning is still rejected"
                    );
                }
            }

            db.execute("PRAGMA user_version=5", [])
                .context("failed to set schema version")?;
        }

        // Version 6: BN-015-U1 inventory-only onboarding. Persist the
        // external source identity, the inventory-only marker, and the
        // operator-selected subscription/extra-IP lists so registry
        // state survives restart (the devices table previously dropped
        // selected_paths/extra_ips on every sqlite-backed reload).
        //
        // Migration discipline: an "already exists" column error means a
        // previous partial run — safe to continue. ANY other ALTER
        // failure aborts the migration BEFORE user_version advances, and
        // the resulting schema is verified column-by-column so a
        // half-applied v6 can never be reported as migrated.
        if user_version < 6 {
            for sql in [
                "ALTER TABLE devices ADD COLUMN external_id TEXT",
                "ALTER TABLE devices ADD COLUMN inventory_only INTEGER DEFAULT 0",
                "ALTER TABLE devices ADD COLUMN selected_paths TEXT",
                "ALTER TABLE devices ADD COLUMN extra_ips TEXT",
            ] {
                match db.execute_batch(sql) {
                    Ok(()) => {}
                    Err(e) if is_duplicate_column_error(&e) => {}
                    Err(e) => return Err(e).context("schema v6 migration failed on devices ALTER"),
                }
            }
            verify_device_columns(
                &db,
                &[
                    "external_id",
                    "inventory_only",
                    "selected_paths",
                    "extra_ips",
                ],
            )
            .context("schema v6 verification failed")?;
            db.execute("PRAGMA user_version=6", [])
                .context("failed to set schema version")?;
        }

        // Version 7: BN-015-U1 hardening — atomic external-identity
        // uniqueness and declared inventory metadata (platform,
        // lifecycle status, tenant). Additive only.
        //
        // `idx_devices_external_id` is the persistence-boundary
        // enforcement that makes concurrent imports unable to establish
        // duplicate external identities, including across processes
        // sharing this database. It is a partial unique index so
        // locally registered devices (NULL external_id) are unaffected.
        // If pre-existing ambiguous rows make the index un-creatable the
        // migration FAILS CLOSED: user_version stays at 6 and startup
        // reports the conflict instead of silently picking a winner.
        if user_version < 7 {
            for sql in [
                "ALTER TABLE devices ADD COLUMN inventory_platform TEXT",
                "ALTER TABLE devices ADD COLUMN inventory_status TEXT",
                "ALTER TABLE devices ADD COLUMN inventory_tenant TEXT",
            ] {
                match db.execute_batch(sql) {
                    Ok(()) => {}
                    Err(e) if is_duplicate_column_error(&e) => {}
                    Err(e) => return Err(e).context("schema v7 migration failed on devices ALTER"),
                }
            }
            verify_device_columns(
                &db,
                &["inventory_platform", "inventory_status", "inventory_tenant"],
            )
            .context("schema v7 column verification failed")?;

            db.execute_batch(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_external_id \
                 ON devices(external_id) \
                 WHERE external_id IS NOT NULL AND external_id != ''",
            )
            .context(
                "schema v7 failed: existing devices contain duplicate external_id values; \
                 resolve the ambiguity before upgrading",
            )?;

            db.execute("PRAGMA user_version=7", [])
                .context("failed to set schema version")?;
        }

        // Version 8: M4/M5.1 explicit operator intent persistence.
        // `acquisition` (automatic/explicit/disabled) and the transport
        // security contract (security mode + mTLS client cert/key
        // references) were previously dropped by the column-wise devices
        // table — a sqlite-backed restart silently reverted explicit
        // acquisition plans to automatic and lost security intent.
        // Additive only; absent values keep legacy inference.
        if user_version < 8 {
            for sql in [
                "ALTER TABLE devices ADD COLUMN acquisition TEXT",
                "ALTER TABLE devices ADD COLUMN security TEXT",
                "ALTER TABLE devices ADD COLUMN client_cert TEXT",
                "ALTER TABLE devices ADD COLUMN client_key TEXT",
            ] {
                match db.execute_batch(sql) {
                    Ok(()) => {}
                    Err(e) if is_duplicate_column_error(&e) => {}
                    Err(e) => return Err(e).context("schema v8 migration failed on devices ALTER"),
                }
            }
            verify_device_columns(
                &db,
                &["acquisition", "security", "client_cert", "client_key"],
            )
            .context("schema v8 verification failed")?;
            db.execute("PRAGMA user_version=8", [])
                .context("failed to set schema version")?;
        }

        // Version 9: M6C-1 device-effective YANG applicability evidence.
        // Durable, bounded snapshots binding (device identity, catalogue
        // schema_id, module-set content-id, datastore, evidence
        // fingerprint, timestamps, resolver result, raw evidence JSON).
        // Additive only; history is retained per device_key and pruned
        // to a bounded count — never overwritten in place.
        if user_version < 9 {
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS yang_applicability_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_key TEXT NOT NULL,
                    device_address TEXT NOT NULL,
                    collector_id TEXT,
                    schema_id TEXT,
                    content_id TEXT,
                    datastore TEXT,
                    overall_status TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    capabilities_json TEXT,
                    yang_library_json TEXT,
                    evidence_fingerprint TEXT NOT NULL,
                    observed_at_ns INTEGER,
                    evaluated_at_ns INTEGER NOT NULL,
                    error TEXT,
                    created_at_ns INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_yas_device
                    ON yang_applicability_snapshots(device_key, evaluated_at_ns DESC);",
            )
            .context("schema v9 migration failed")?;
            db.execute("PRAGMA user_version=9", [])
                .context("failed to set schema version")?;
        }

        // Version 10: M6C-2 durable schema-binding policy and approved
        // plan bindings. One row per device key keeps activation state
        // atomic with audit metadata; plan payloads are stored as JSON
        // and revalidated before use — never trusted from clients.
        if user_version < 10 {
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS schema_bindings (
                    device_key TEXT PRIMARY KEY,
                    device_address TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    policy_json TEXT NOT NULL,
                    approved_plan_json TEXT,
                    approval_revision INTEGER NOT NULL DEFAULT 0,
                    approval_fingerprint TEXT,
                    state TEXT NOT NULL,
                    approved_by TEXT,
                    approved_at_ns INTEGER,
                    revoked_by TEXT,
                    revoked_at_ns INTEGER,
                    revoke_reason TEXT,
                    created_at_ns INTEGER NOT NULL,
                    updated_at_ns INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_schema_bindings_state
                    ON schema_bindings(state, updated_at_ns DESC);",
            )
            .context("schema v10 migration failed")?;
            db.execute("PRAGMA user_version=10", [])
                .context("failed to set schema version")?;
        }

        // Version 11: M6C-2 schema-bound acquisition approval on the
        // device row itself. `schema_bindings` remains the audit/policy
        // record; the devices column is the authoritative runtime binding
        // so registry load, assignment build, and lifecycle verification
        // all observe the same committed approval.
        if user_version < 11 {
            match db.execute_batch("ALTER TABLE devices ADD COLUMN schema_binding_json TEXT") {
                Ok(()) => {}
                Err(e) if is_duplicate_column_error(&e) => {}
                Err(e) => return Err(e).context("schema v11 migration failed on devices ALTER"),
            }
            verify_device_columns(&db, &["schema_binding_json"])
                .context("schema v11 verification failed")?;
            db.execute("PRAGMA user_version=11", [])
                .context("failed to set schema version")?;
        }

        // Version 12: M6E authenticated remote-collector YANG discovery.
        // Durable bounded job metadata (never credentials, tokens or
        // private keys) plus explicit evidence-provenance columns on
        // applicability snapshots so collector-observed and Core-observed
        // evidence are never conflated. Existing snapshot rows read back
        // as executor='legacy_unknown' — old unknown evidence is never
        // silently reclassified as collector-attested.
        if user_version < 12 {
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS yang_discovery_jobs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id TEXT NOT NULL UNIQUE,
                    device_key TEXT NOT NULL,
                    device_address TEXT NOT NULL,
                    collector_id TEXT NOT NULL,
                    datastore TEXT,
                    operation TEXT NOT NULL,
                    state TEXT NOT NULL,
                    authority_epoch INTEGER NOT NULL,
                    assignment_generation INTEGER NOT NULL,
                    collector_session_generation INTEGER,
                    created_at_ns INTEGER NOT NULL,
                    deadline_ns INTEGER NOT NULL,
                    dispatched_at_ns INTEGER,
                    finished_at_ns INTEGER,
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    result_classification TEXT,
                    reason_code TEXT,
                    snapshot_id INTEGER,
                    evidence_fingerprint TEXT,
                    result_digest TEXT,
                    diagnostics_json TEXT,
                    created_by TEXT,
                    updated_at_ns INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ydj_device
                    ON yang_discovery_jobs(device_key, id DESC);
                CREATE INDEX IF NOT EXISTS idx_ydj_state
                    ON yang_discovery_jobs(state, deadline_ns);",
            )
            .context("schema v12 discovery-jobs migration failed")?;
            for column in [
                "executor TEXT",
                "observing_collector_id TEXT",
                "discovery_job_id TEXT",
                "collector_session_generation INTEGER",
                "authority_epoch INTEGER",
                "evidence_received_at_ns INTEGER",
            ] {
                let ddl = format!("ALTER TABLE yang_applicability_snapshots ADD COLUMN {column}");
                match db.execute(&ddl, []) {
                    Ok(_) => {}
                    Err(e) if is_duplicate_column_error(&e) => {}
                    Err(e) => {
                        return Err(e).context("schema v12 snapshot provenance migration failed");
                    }
                }
            }
            db.execute("PRAGMA user_version=12", [])
                .context("failed to set schema version")?;
        }

        // Version 13: M6E admission hardening. `device_revision` records
        // the device configuration revision (TargetConfig.updated_at_ns)
        // the job was dispatched against, so evidence gathered under
        // obsolete connection settings can never be admitted. The
        // 'admitting' state plus `admission_token` implement single-
        // winner result admission: exactly one submission owns the
        // snapshot+completion commit.
        if user_version < 13 {
            // Per-column ALTERs tolerate duplicate-column errors: a
            // rewound user_version can re-run this step against a
            // table that already carries the columns (same convention
            // as the v12 provenance columns above).
            for ddl in [
                "ALTER TABLE yang_discovery_jobs ADD COLUMN device_revision INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE yang_discovery_jobs ADD COLUMN admission_token TEXT",
            ] {
                match db.execute(ddl, []) {
                    Ok(_) => {}
                    Err(e) if is_duplicate_column_error(&e) => {}
                    Err(e) => {
                        return Err(e)
                            .context("schema v13 discovery-job admission migration failed");
                    }
                }
            }
            db.execute("PRAGMA user_version=13", [])
                .context("failed to set schema version")?;
        }

        // Version 14: M6F-F per-device schema authority. Durable mapping
        // from canonical device identity to an explicitly selected
        // compiled schema bundle. Absence of a row means the device
        // follows the globally active catalogue — existing deployments
        // need no backfill and behave exactly as before.
        if user_version < 14 {
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS device_schema_selections (
                    device_key TEXT PRIMARY KEY,
                    device_address TEXT NOT NULL,
                    schema_id TEXT NOT NULL,
                    selection_source TEXT NOT NULL,
                    selected_by TEXT,
                    note TEXT,
                    selection_revision INTEGER NOT NULL DEFAULT 1,
                    created_at_ns INTEGER NOT NULL,
                    updated_at_ns INTEGER NOT NULL
                );",
            )
            .context("schema v14 device-schema-selection migration failed")?;
            db.execute("PRAGMA user_version=14", [])
                .context("failed to set schema version")?;
        }

        // Version 15: M6G durable selection epoch. `selection_revision`
        // lived on the selection row, so clearing a selection reset the
        // observable revision to 0 — an ABA hole where a stale client
        // holding expected=0 could overwrite a newer selection after
        // select → clear → reselect. The epoch table survives row
        // deletion and increments on EVERY committed selection mutation
        // (set or clear), making the fencing token monotonic for the
        // life of the device identity.
        if user_version < 15 {
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS device_schema_selection_epochs (
                    device_key TEXT PRIMARY KEY,
                    epoch INTEGER NOT NULL
                );
                INSERT OR IGNORE INTO device_schema_selection_epochs
                    (device_key, epoch)
                SELECT device_key, selection_revision
                FROM device_schema_selections;",
            )
            .context("schema v15 selection-epoch migration failed")?;
            db.execute("PRAGMA user_version=15", [])
                .context("failed to set schema version")?;
        }

        // Version 16: BN-024-04 declared software artifact/build identity.
        // This is nullable declared qualification metadata, never attested
        // device evidence; existing rows correctly remain NULL/unknown.
        if user_version < 16 {
            match db.execute_batch("ALTER TABLE devices ADD COLUMN software_build TEXT") {
                Ok(()) => {}
                Err(e) if is_duplicate_column_error(&e) => {}
                Err(e) => {
                    return Err(e).context("schema v16 software-build migration failed");
                }
            }
            verify_device_columns(&db, &["software_build"])
                .context("schema v16 verification failed")?;
            db.execute("PRAGMA user_version=16", [])
                .context("failed to set schema version")?;
        }

        // Version 17: OI-1/OI-2 durable critical operational observation
        // receipt. This is a bounded admission journal for the selected
        // interface.oper_state family, not a second graph authority or a
        // universal telemetry history. The encoded TelemetryIngestUpdate is
        // retained so restart replay uses the originally admitted evidence.
        if user_version < 17 {
            db.execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS operational_observation_receipts (
                    receipt_pk INTEGER PRIMARY KEY AUTOINCREMENT,
                    observation_id TEXT NOT NULL UNIQUE,
                    observation_class TEXT NOT NULL,
                    collector_id TEXT NOT NULL,
                    collector_epoch TEXT NOT NULL,
                    collector_sequence INTEGER NOT NULL,
                    target_address TEXT NOT NULL,
                    device_identity TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    interface_name TEXT NOT NULL,
                    plan_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    oper_state TEXT,
                    is_delete INTEGER NOT NULL,
                    lifecycle TEXT NOT NULL,
                    event_time_ns INTEGER NOT NULL,
                    event_time_quality TEXT NOT NULL,
                    collector_received_at_ns INTEGER NOT NULL,
                    core_received_at_ns INTEGER NOT NULL,
                    durable_accepted_at_ns INTEGER NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    value_json TEXT NOT NULL,
                    record_proto BLOB NOT NULL,
                    projection_state TEXT NOT NULL DEFAULT 'untracked',
                    conflict_count INTEGER NOT NULL DEFAULT 0,
                    last_conflict_at_ns INTEGER,
                    created_at_ns INTEGER NOT NULL,
                    updated_at_ns INTEGER NOT NULL,
                    UNIQUE(collector_id, collector_epoch, collector_sequence)
                );
                CREATE INDEX IF NOT EXISTS idx_oor_subject_order
                    ON operational_observation_receipts(device_identity, interface_name, receipt_pk);
                CREATE INDEX IF NOT EXISTS idx_oor_projection
                    ON operational_observation_receipts(projection_state, receipt_pk);
                CREATE INDEX IF NOT EXISTS idx_oor_time
                    ON operational_observation_receipts(durable_accepted_at_ns);

                CREATE TABLE IF NOT EXISTS operational_observation_rejections (
                    rejection_key TEXT PRIMARY KEY,
                    observation_id TEXT,
                    observation_class TEXT NOT NULL,
                    collector_id TEXT NOT NULL,
                    collector_epoch TEXT,
                    collector_sequence INTEGER,
                    target_address TEXT,
                    interface_name TEXT,
                    rejection_reason TEXT NOT NULL,
                    record_proto BLOB NOT NULL,
                    rejected_at_ns INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_oor_rejections_time
                    ON operational_observation_rejections(rejected_at_ns);
                "#,
            )
            .context("schema v17 operational-observation-receipt migration failed")?;
            db.execute("PRAGMA user_version=17", [])
                .context("failed to set schema version")?;
        }

        // Version 18: explicit projection-completion bookkeeping for the
        // durable critical receipt slice. `untracked`/`projection_failed` rows
        // remain eligible for bounded replay; `projected` is written only after
        // the graph write transaction completes.
        if user_version < 18 {
            for statement in [
                "ALTER TABLE operational_observation_receipts ADD COLUMN projection_error TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE operational_observation_receipts ADD COLUMN projection_completed_at_ns INTEGER",
            ] {
                if let Err(error) = db.execute(statement, []) {
                    if !is_duplicate_column_error(&error) {
                        return Err(error)
                            .context("schema v18 observation projection migration failed");
                    }
                }
            }
            db.execute("PRAGMA user_version=18", [])
                .context("failed to set schema version")?;
        }

        // Version 19: authority-qualified ordering and immutable evidence
        // fingerprints for critical observation receipts. Collector transport
        // epochs are meaningful only within one collector ordering domain;
        // core-owned assignment/session rank columns establish replacement
        // precedence before collector-local epoch/sequence comparison.
        if user_version < 19 {
            for statement in [
                "ALTER TABLE operational_observation_receipts ADD COLUMN evidence_sha256 TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE operational_observation_receipts ADD COLUMN authority_epoch INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE operational_observation_receipts ADD COLUMN authority_instance INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE operational_observation_receipts ADD COLUMN collector_session_generation INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE operational_observation_receipts ADD COLUMN execution_generation INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE operational_observation_receipts ADD COLUMN projection_attempt_count INTEGER NOT NULL DEFAULT 0",
            ] {
                if let Err(error) = db.execute(statement, []) {
                    if !is_duplicate_column_error(&error) {
                        return Err(error)
                            .context("schema v19 observation receipt migration failed");
                    }
                }
            }
            db.execute_batch(
                "CREATE INDEX IF NOT EXISTS idx_oor_subject_authority
                 ON operational_observation_receipts(device_identity, scope, interface_name,
                     authority_epoch, authority_instance, collector_session_generation,
                     execution_generation, collector_epoch, collector_sequence);",
            )
            .context("schema v19 observation authority index migration failed")?;
            db.execute("PRAGMA user_version=19", [])
                .context("failed to set schema version")?;
        }

        Ok(())
    }

    /// Migrate existing JSON files to SQLite on first run.
    pub fn migrate_from_json(&self, runtime_dir: &Path) -> Result<()> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;

        // Check if we already have data
        let device_count: i64 = tx
            .query_row("SELECT COUNT(*) FROM devices", [], |row| row.get(0))
            .unwrap_or(0);
        if device_count > 0 {
            tracing::info!("config store already has data, skipping JSON migration");
            return Ok(());
        }

        tracing::info!("migrating JSON files to SQLite config store");

        // Migrate registry JSON
        let registry_path = runtime_dir.join("bonsai-registry.json");
        if registry_path.exists() {
            if let Ok(raw) = std::fs::read_to_string(&registry_path) {
                if let Ok(registry_state) =
                    serde_json::from_str::<crate::registry::RegistryState>(&raw)
                {
                    let count = registry_state.targets.len();
                    for (address, target) in registry_state.targets {
                        let paths_json = serde_json::to_string(&target.paths).unwrap_or_default();
                        let selected_paths_json =
                            serde_json::to_string(&target.selected_paths).unwrap_or_default();
                        let extra_ips_json =
                            serde_json::to_string(&target.extra_ips).unwrap_or_default();
                        tx.execute(
                            "INSERT INTO devices (address, enabled, hostname, tls_domain, vendor, credential_alias, username_env, role, site, collector_id, username, password, password_env, ca_cert, paths, optional, created_at_ns, updated_at_ns, created_by, updated_by, last_operator_action, external_id, inventory_only, selected_paths, extra_ips, inventory_platform, inventory_status, inventory_tenant, acquisition, security, client_cert, client_key, software_build) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33)",
                            params![
                                address,
                                target.enabled,
                                target.hostname,
                                target.tls_domain,
                                target.vendor,
                                target.credential_alias,
                                target.username_env,
                                target.role,
                                target.site,
                                target.collector_id,
                                target.username,
                                target.password,
                                target.password_env,
                                target.ca_cert,
                                paths_json,
                                target.optional,
                                target.created_at_ns,
                                target.updated_at_ns,
                                target.created_by,
                                target.updated_by,
                                target.last_operator_action,
                                target.external_id,
                                target.inventory_only,
                                selected_paths_json,
                                extra_ips_json,
                                target.inventory_platform,
                                target.inventory_status,
                                target.inventory_tenant,
                                target.acquisition.as_str(),
                                target.security.map(|m| m.as_str()),
                                target.client_cert,
                                target.client_key,
                                target.software_build,
                            ],
                        )
                        .with_context(|| {
                            format!(
                                "failed to migrate device '{}' from JSON registry",
                                address
                            )
                        })?;
                    }
                    tracing::info!("migrated {} devices from JSON", count);
                }
            }
        }

        // Migrate enricher configs JSON
        let enricher_path = runtime_dir.join("enrichment_configs.json");
        if enricher_path.exists() {
            if let Ok(raw) = std::fs::read_to_string(&enricher_path) {
                if let Ok(configs) =
                    serde_json::from_str::<Vec<crate::enrichment::EnricherConfig>>(&raw)
                {
                    let count = configs.len();
                    for config in configs {
                        let scope_json =
                            serde_json::to_string(&config.environment_scope).unwrap_or_default();
                        let extra_json = serde_json::to_string(&config.extra).unwrap_or_default();
                        tx.execute(
                            "INSERT INTO enrichers (name, enricher_type, enabled, base_url, credential_alias, poll_interval_secs, environment_scope, extra) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                            params![
                                config.name,
                                config.enricher_type,
                                config.enabled,
                                config.base_url,
                                config.credential_alias,
                                config.poll_interval_secs,
                                scope_json,
                                extra_json,
                            ],
                        ).ok();
                    }
                    tracing::info!("migrated {} enrichers from JSON", count);
                }
            }
        }

        // Migrate adapter configs JSON
        let adapter_path = runtime_dir.join("adapter_configs.json");
        if adapter_path.exists() {
            if let Ok(raw) = std::fs::read_to_string(&adapter_path) {
                if let Ok(configs) =
                    serde_json::from_str::<Vec<crate::output::OutputAdapterConfig>>(&raw)
                {
                    let count = configs.len();
                    for config in configs {
                        let scope_json =
                            serde_json::to_string(&config.environment_scope).unwrap_or_default();
                        let extra_json = serde_json::to_string(&config.extra).unwrap_or_default();
                        tx.execute(
                            "INSERT INTO adapters (name, adapter_type, enabled, endpoint_url, credential_alias, topic, environment_scope, extra) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                            params![
                                config.name,
                                config.adapter_type,
                                config.enabled,
                                config.endpoint_url,
                                config.credential_alias,
                                config.topic,
                                scope_json,
                                extra_json,
                            ],
                        ).ok();
                    }
                    tracing::info!("migrated {} adapters from JSON", count);
                }
            }
        }

        tx.commit()?;
        Ok(())
    }

    /// Write an audit log entry.
    pub fn audit(
        &self,
        table: &str,
        operation: &str,
        key: &str,
        actor: &str,
        action: &str,
        old: Option<&str>,
        new: Option<&str>,
    ) -> Result<()> {
        let db = self.db.lock().unwrap();
        audit_row(&db, table, operation, key, actor, action, old, new)
    }

    // ── Device registry ─────────────────────────────────────────────────────────

    pub fn list_devices(&self) -> Result<Vec<crate::config::TargetConfig>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare("SELECT address, enabled, hostname, tls_domain, vendor, credential_alias, username_env, role, site, collector_id, username, password, password_env, ca_cert, paths, optional, created_at_ns, updated_at_ns, created_by, updated_by, last_operator_action, external_id, inventory_only, selected_paths, extra_ips, inventory_platform, inventory_status, inventory_tenant, acquisition, security, client_cert, client_key, schema_binding_json, software_build FROM devices")?;
        let rows = stmt.query_map([], |row| {
            let paths_json: String = row.get(14)?;
            let paths: Vec<String> = serde_json::from_str(&paths_json).unwrap_or_default();
            let selected_paths: Vec<crate::config::SelectedSubscriptionPath> = row
                .get::<_, Option<String>>(23)?
                .and_then(|j| serde_json::from_str(&j).ok())
                .unwrap_or_default();
            let extra_ips: Vec<String> = row
                .get::<_, Option<String>>(24)?
                .and_then(|j| serde_json::from_str(&j).ok())
                .unwrap_or_default();
            Ok(crate::config::TargetConfig {
                address: row.get(0)?,
                enabled: row.get(1)?,
                hostname: row.get(2)?,
                tls_domain: row.get(3)?,
                vendor: row.get(4)?,
                credential_alias: row.get(5)?,
                username_env: row.get(6)?,
                role: row.get(7)?,
                site: row.get(8)?,
                collector_id: row.get(9)?,
                username: row.get(10)?,
                password: row.get(11)?,
                password_env: row.get(12)?,
                ca_cert: row.get(13)?,
                paths,
                optional: row.get(15)?,
                created_at_ns: row.get(16)?,
                updated_at_ns: row.get(17)?,
                created_by: row.get(18)?,
                updated_by: row.get(19)?,
                last_operator_action: row.get(20)?,
                external_id: row.get(21)?,
                inventory_only: row.get::<_, i64>(22)? != 0,
                selected_paths,
                extra_ips,
                inventory_platform: row.get(25)?,
                inventory_status: row.get(26)?,
                inventory_tenant: row.get(27)?,
                acquisition: acquisition_from_col(row.get(28)?, 28)?,
                security: security_from_col(row.get(29)?, 29)?,
                client_cert: row.get(30)?,
                client_key: row.get(31)?,
                schema_binding: schema_binding_from_col(row.get(32)?, 32)?,
                software_build: row.get(33)?,
                ..Default::default()
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow!("failed to collect devices: {e}"))
    }

    pub fn get_device(&self, address: &str) -> Result<Option<crate::config::TargetConfig>> {
        let db = self.db.lock().unwrap();
        let result = db.query_row(
            "SELECT address, enabled, hostname, tls_domain, vendor, credential_alias, username_env, role, site, collector_id, username, password, password_env, ca_cert, paths, optional, created_at_ns, updated_at_ns, created_by, updated_by, last_operator_action, external_id, inventory_only, selected_paths, extra_ips, inventory_platform, inventory_status, inventory_tenant, acquisition, security, client_cert, client_key, schema_binding_json, software_build FROM devices WHERE address = ?1",
            params![address],
            |row| {
                let paths_json: String = row.get(14)?;
                let paths: Vec<String> = serde_json::from_str(&paths_json).unwrap_or_default();
                let selected_paths: Vec<crate::config::SelectedSubscriptionPath> = row
                    .get::<_, Option<String>>(23)?
                    .and_then(|j| serde_json::from_str(&j).ok())
                    .unwrap_or_default();
                let extra_ips: Vec<String> = row
                    .get::<_, Option<String>>(24)?
                    .and_then(|j| serde_json::from_str(&j).ok())
                    .unwrap_or_default();
                Ok(crate::config::TargetConfig {
                    address: row.get(0)?,
                    enabled: row.get(1)?,
                    hostname: row.get(2)?,
                    tls_domain: row.get(3)?,
                    vendor: row.get(4)?,
                    credential_alias: row.get(5)?,
                    username_env: row.get(6)?,
                    role: row.get(7)?,
                    site: row.get(8)?,
                    collector_id: row.get(9)?,
                    username: row.get(10)?,
                    password: row.get(11)?,
                    password_env: row.get(12)?,
                    ca_cert: row.get(13)?,
                    paths,
                    optional: row.get(15)?,
                    created_at_ns: row.get(16)?,
                    updated_at_ns: row.get(17)?,
                    created_by: row.get(18)?,
                    updated_by: row.get(19)?,
                    last_operator_action: row.get(20)?,
                    external_id: row.get(21)?,
                    inventory_only: row.get::<_, i64>(22)? != 0,
                    selected_paths,
                    extra_ips,
                    inventory_platform: row.get(25)?,
                    inventory_status: row.get(26)?,
                    inventory_tenant: row.get(27)?,
                    acquisition: acquisition_from_col(row.get(28)?, 28)?,
                    security: security_from_col(row.get(29)?, 29)?,
                    client_cert: row.get(30)?,
                    client_key: row.get(31)?,
                    schema_binding: schema_binding_from_col(row.get(32)?, 32)?,
                    software_build: row.get(33)?,
                    ..Default::default()
                })
            },
        );
        match result {
            Ok(d) => Ok(Some(d)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn upsert_device(
        &self,
        device: &crate::config::TargetConfig,
        actor: &str,
        action: &str,
    ) -> Result<()> {
        let old = self
            .get_device(&device.address)?
            .map(|d| serde_json::to_string(&d).unwrap());
        let new = serde_json::to_string(device).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
            .unwrap_or(0);

        let paths_json = serde_json::to_string(&device.paths).unwrap_or_default();
        let selected_paths_json = serde_json::to_string(&device.selected_paths).unwrap_or_default();
        let extra_ips_json = serde_json::to_string(&device.extra_ips).unwrap_or_default();
        let schema_binding_json = device
            .schema_binding
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;

        {
            let db = self.db.lock().unwrap();
            db.execute(
                "INSERT INTO devices (address, enabled, hostname, tls_domain, vendor, credential_alias, username_env, role, site, collector_id, username, password, password_env, ca_cert, paths, optional, created_at_ns, updated_at_ns, created_by, updated_by, last_operator_action, external_id, inventory_only, selected_paths, extra_ips, inventory_platform, inventory_status, inventory_tenant, acquisition, security, client_cert, client_key, schema_binding_json, software_build) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34) ON CONFLICT(address) DO UPDATE SET enabled=?2, hostname=?3, tls_domain=?4, vendor=?5, credential_alias=?6, username_env=?7, role=?8, site=?9, collector_id=?10, username=?11, password=?12, password_env=?13, ca_cert=?14, paths=?15, optional=?16, updated_at_ns=?18, updated_by=?20, last_operator_action=?21, external_id=?22, inventory_only=?23, selected_paths=?24, extra_ips=?25, inventory_platform=?26, inventory_status=?27, inventory_tenant=?28, acquisition=?29, security=?30, client_cert=?31, client_key=?32, schema_binding_json=?33, software_build=?34",
                params![
                    device.address,
                    device.enabled,
                    device.hostname,
                    device.tls_domain,
                    device.vendor,
                    device.credential_alias,
                    device.username_env,
                    device.role,
                    device.site,
                    device.collector_id,
                    device.username,
                    device.password,
                    device.password_env,
                    device.ca_cert,
                    paths_json,
                    device.optional,
                    device.created_at_ns,
                    now,
                    device.created_by,
                    actor,
                    action,
                    device.external_id,
                    device.inventory_only,
                    selected_paths_json,
                    extra_ips_json,
                    device.inventory_platform,
                    device.inventory_status,
                    device.inventory_tenant,
                    device.acquisition.as_str(),
                    device.security.map(|m| m.as_str()),
                    device.client_cert,
                    device.client_key,
                    schema_binding_json,
                    device.software_build,
                ],
            )?;
        }

        self.audit(
            "devices",
            "UPSERT",
            &device.address,
            actor,
            action,
            old.as_deref(),
            Some(&new),
        )?;

        // G3 Session 5: Publish config change to etcd
        if let Some(ref replicator) = self.config_replicator {
            let change = crate::ha_coordinator::ConfigChange {
                change_type: crate::ha_coordinator::ConfigChangeType::Upsert,
                table: "devices".to_string(),
                key: device.address.clone(),
                value: Some(new),
                timestamp_ns: now,
                node_id: replicator.node_id.clone(),
            };
            let replicator = Arc::clone(replicator);
            tokio::spawn(async move {
                if let Err(e) = replicator.publish_change(change).await {
                    tracing::error!(error = %e, "failed to publish config change");
                }
            });
        }

        Ok(())
    }

    pub fn delete_device(&self, address: &str, actor: &str) -> Result<()> {
        let old_device = self.get_device(address)?;
        let old = old_device
            .as_ref()
            .map(|d| serde_json::to_string(d).unwrap());
        let rows = {
            let db = self.db.lock().unwrap();
            let rows = db.execute("DELETE FROM devices WHERE address = ?1", params![address])?;
            if rows > 0 {
                db.execute(
                    "DELETE FROM schema_bindings WHERE device_address = ?1",
                    params![address],
                )?;
                // M6F-F: the durable schema selection is device authority —
                // it must not outlive the device row, or a re-enrolled
                // device would silently inherit a stale schema binding
                // (and retention would protect its bundle forever).
                if let Some(device) = &old_device {
                    let device_key = device
                        .external_id
                        .clone()
                        .unwrap_or_else(|| crate::registry::canonical_device_key(&device.address));
                    db.execute(
                        "DELETE FROM device_schema_selections WHERE device_key = ?1",
                        params![device_key],
                    )?;
                }
            }
            rows
        };
        if rows > 0 {
            self.audit(
                "devices",
                "DELETE",
                address,
                actor,
                "registry_remove_device",
                old.as_deref(),
                None,
            )?;

            // G3 Session 5: Publish config change to etcd
            if let Some(ref replicator) = self.config_replicator {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
                    .unwrap_or(0);
                let change = crate::ha_coordinator::ConfigChange {
                    change_type: crate::ha_coordinator::ConfigChangeType::Delete,
                    table: "devices".to_string(),
                    key: address.to_string(),
                    value: None,
                    timestamp_ns: now,
                    node_id: replicator.node_id.clone(),
                };
                let replicator = Arc::clone(replicator);
                tokio::spawn(async move {
                    if let Err(e) = replicator.publish_change(change).await {
                        tracing::error!(error = %e, "failed to publish config change");
                    }
                });
            }
        }
        Ok(())
    }

    // ── Enricher registry ───────────────────────────────────────────────────────

    pub fn list_enrichers(&self) -> Result<Vec<crate::enrichment::EnricherConfig>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare("SELECT name, enricher_type, enabled, base_url, credential_alias, poll_interval_secs, environment_scope, extra, created_at_ns, updated_at_ns FROM enrichers")?;
        let rows = stmt.query_map([], |row| {
            let scope_json: String = row.get(6)?;
            let scope: Vec<String> = serde_json::from_str(&scope_json).unwrap_or_default();
            let extra_json: String = row.get(7)?;
            let extra: serde_json::Value =
                serde_json::from_str(&extra_json).unwrap_or(serde_json::Value::Null);
            Ok(crate::enrichment::EnricherConfig {
                name: row.get(0)?,
                enricher_type: row.get(1)?,
                enabled: row.get(2)?,
                base_url: row.get(3)?,
                credential_alias: row.get(4)?,
                poll_interval_secs: row.get(5)?,
                environment_scope: scope,
                extra,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow!("failed to collect enrichers: {e}"))
    }

    pub fn upsert_enricher(
        &self,
        config: &crate::enrichment::EnricherConfig,
        actor: &str,
    ) -> Result<()> {
        let old = self
            .list_enrichers()?
            .iter()
            .find(|e| e.name == config.name)
            .map(|d| serde_json::to_string(d).unwrap());
        let new = serde_json::to_string(config).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
            .unwrap_or(0);

        let scope_json = serde_json::to_string(&config.environment_scope).unwrap_or_default();
        let extra_json = serde_json::to_string(&config.extra).unwrap_or_default();

        {
            let db = self.db.lock().unwrap();
            db.execute(
                "INSERT INTO enrichers (name, enricher_type, enabled, base_url, credential_alias, poll_interval_secs, environment_scope, extra, created_at_ns, updated_at_ns) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) ON CONFLICT(name) DO UPDATE SET enricher_type=?2, enabled=?3, base_url=?4, credential_alias=?5, poll_interval_secs=?6, environment_scope=?7, extra=?8, updated_at_ns=?10",
                params![
                    config.name,
                    config.enricher_type,
                    config.enabled,
                    config.base_url,
                    config.credential_alias,
                    config.poll_interval_secs,
                    scope_json,
                    extra_json,
                    now,
                    now,
                ],
            )?;
        }

        self.audit(
            "enrichers",
            "UPSERT",
            &config.name,
            actor,
            "enricher_upsert",
            old.as_deref(),
            Some(&new),
        )?;

        // G3 Session 5: Publish config change to etcd
        if let Some(ref replicator) = self.config_replicator {
            let change = crate::ha_coordinator::ConfigChange {
                change_type: crate::ha_coordinator::ConfigChangeType::Upsert,
                table: "enrichers".to_string(),
                key: config.name.clone(),
                value: Some(new),
                timestamp_ns: now,
                node_id: replicator.node_id.clone(),
            };
            let replicator = Arc::clone(replicator);
            tokio::spawn(async move {
                if let Err(e) = replicator.publish_change(change).await {
                    tracing::error!(error = %e, "failed to publish config change");
                }
            });
        }

        Ok(())
    }

    pub fn delete_enricher(&self, name: &str, actor: &str) -> Result<()> {
        let old = self
            .list_enrichers()?
            .iter()
            .find(|e| e.name == name)
            .map(|d| serde_json::to_string(d).unwrap());
        let rows = {
            let db = self.db.lock().unwrap();
            db.execute("DELETE FROM enrichers WHERE name = ?1", params![name])?
        };
        if rows > 0 {
            self.audit(
                "enrichers",
                "DELETE",
                name,
                actor,
                "enricher_remove",
                old.as_deref(),
                None,
            )?;

            // G3 Session 5: Publish config change to etcd
            if let Some(ref replicator) = self.config_replicator {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
                    .unwrap_or(0);
                let change = crate::ha_coordinator::ConfigChange {
                    change_type: crate::ha_coordinator::ConfigChangeType::Delete,
                    table: "enrichers".to_string(),
                    key: name.to_string(),
                    value: None,
                    timestamp_ns: now,
                    node_id: replicator.node_id.clone(),
                };
                let replicator = Arc::clone(replicator);
                tokio::spawn(async move {
                    if let Err(e) = replicator.publish_change(change).await {
                        tracing::error!(error = %e, "failed to publish config change");
                    }
                });
            }
        }
        Ok(())
    }

    // ── Adapter registry ───────────────────────────────────────────────────────

    pub fn list_adapters(&self) -> Result<Vec<crate::output::OutputAdapterConfig>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare("SELECT name, adapter_type, enabled, endpoint_url, credential_alias, topic, environment_scope, extra, created_at_ns, updated_at_ns FROM adapters")?;
        let rows = stmt.query_map([], |row| {
            let scope_json: String = row.get(6)?;
            let scope: Vec<String> = serde_json::from_str(&scope_json).unwrap_or_default();
            let extra_json: String = row.get(7)?;
            let extra: serde_json::Value =
                serde_json::from_str(&extra_json).unwrap_or(serde_json::Value::Null);
            Ok(crate::output::OutputAdapterConfig {
                name: row.get(0)?,
                adapter_type: row.get(1)?,
                enabled: row.get(2)?,
                endpoint_url: row.get(3)?,
                credential_alias: row.get(4)?,
                topic: row.get(5)?,
                environment_scope: scope,
                extra,
                flush_interval_secs: 30,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow!("failed to collect adapters: {e}"))
    }

    pub fn upsert_adapter(
        &self,
        config: &crate::output::OutputAdapterConfig,
        actor: &str,
    ) -> Result<()> {
        let old = self
            .list_adapters()?
            .iter()
            .find(|a| a.name == config.name)
            .map(|d| serde_json::to_string(d).unwrap());
        let new = serde_json::to_string(config).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
            .unwrap_or(0);

        let scope_json = serde_json::to_string(&config.environment_scope).unwrap_or_default();
        let extra_json = serde_json::to_string(&config.extra).unwrap_or_default();

        {
            let db = self.db.lock().unwrap();
            db.execute(
                "INSERT INTO adapters (name, adapter_type, enabled, endpoint_url, credential_alias, topic, environment_scope, extra, created_at_ns, updated_at_ns) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) ON CONFLICT(name) DO UPDATE SET adapter_type=?2, enabled=?3, endpoint_url=?4, credential_alias=?5, topic=?6, environment_scope=?7, extra=?8, updated_at_ns=?10",
                params![
                    config.name,
                    config.adapter_type,
                    config.enabled,
                    config.endpoint_url,
                    config.credential_alias,
                    config.topic,
                    scope_json,
                    extra_json,
                    now,
                    now,
                ],
            )?;
        }

        self.audit(
            "adapters",
            "UPSERT",
            &config.name,
            actor,
            "adapter_upsert",
            old.as_deref(),
            Some(&new),
        )?;

        // G3 Session 5: Publish config change to etcd
        if let Some(ref replicator) = self.config_replicator {
            let change = crate::ha_coordinator::ConfigChange {
                change_type: crate::ha_coordinator::ConfigChangeType::Upsert,
                table: "adapters".to_string(),
                key: config.name.clone(),
                value: Some(new),
                timestamp_ns: now,
                node_id: replicator.node_id.clone(),
            };
            let replicator = Arc::clone(replicator);
            tokio::spawn(async move {
                if let Err(e) = replicator.publish_change(change).await {
                    tracing::error!(error = %e, "failed to publish config change");
                }
            });
        }

        Ok(())
    }

    pub fn delete_adapter(&self, name: &str, actor: &str) -> Result<()> {
        let old = self
            .list_adapters()?
            .iter()
            .find(|a| a.name == name)
            .map(|d| serde_json::to_string(d).unwrap());
        let rows = {
            let db = self.db.lock().unwrap();
            db.execute("DELETE FROM adapters WHERE name = ?1", params![name])?
        };
        if rows > 0 {
            self.audit(
                "adapters",
                "DELETE",
                name,
                actor,
                "adapter_remove",
                old.as_deref(),
                None,
            )?;

            // G3 Session 5: Publish config change to etcd
            if let Some(ref replicator) = self.config_replicator {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
                    .unwrap_or(0);
                let change = crate::ha_coordinator::ConfigChange {
                    change_type: crate::ha_coordinator::ConfigChangeType::Delete,
                    table: "adapters".to_string(),
                    key: name.to_string(),
                    value: None,
                    timestamp_ns: now,
                    node_id: replicator.node_id.clone(),
                };
                let replicator = Arc::clone(replicator);
                tokio::spawn(async move {
                    if let Err(e) = replicator.publish_change(change).await {
                        tracing::error!(error = %e, "failed to publish config change");
                    }
                });
            }
        }
        Ok(())
    }

    // ── Collector registration audit ─────────────────────────────────────────────

    pub fn log_collector_registration(
        &self,
        collector_id: &str,
        hostname: &str,
        protocol_version: u32,
        peer_ip: Option<&str>,
        cert_fingerprint: Option<&str>,
        success: bool,
        rejection_reason: Option<&str>,
    ) -> Result<()> {
        let db = self.db.lock().unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
            .unwrap_or(0);

        db.execute(
            "INSERT INTO collector_registrations (collector_id, hostname, protocol_version, peer_ip, cert_fingerprint, timestamp_ns, success, rejection_reason) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                collector_id,
                hostname,
                protocol_version as i64,
                peer_ip,
                cert_fingerprint,
                now,
                success,
                rejection_reason,
            ],
        )?;
        Ok(())
    }

    // ── Canonical device identity (BN-021b) ─────────────────────────────────
    //
    // `canonical_devices` maps an opaque, stable `device_id` to the
    // device's CURRENT address. The `devices` table remains address-keyed
    // for existing consumers; these tables are additive and do not
    // re-key it.

    /// Generate a fresh canonical device id.
    pub fn new_canonical_device_id() -> String {
        format!("dev-{}", uuid::Uuid::new_v4())
    }

    /// Generate a fresh binding id.
    pub fn new_binding_id() -> String {
        format!("bind-{}", uuid::Uuid::new_v4())
    }

    /// Register or update a canonical device. `device_id` is the stable
    /// key: re-upserting with the same `device_id` and a new `address`
    /// models a management-address change — same canonical identity, no
    /// duplicate device. An empty `device_id` mints a new one.
    pub fn upsert_canonical_device(
        &self,
        device: &crate::telemetry_identity::CanonicalDevice,
        actor: &str,
    ) -> Result<crate::telemetry_identity::CanonicalDevice> {
        use crate::telemetry_identity::CanonicalDevice;
        let now = now_ns();
        let existing = if device.device_id.is_empty() {
            None
        } else {
            self.get_canonical_device(&device.device_id)?
        };

        let stored = CanonicalDevice {
            device_id: if device.device_id.is_empty() {
                Self::new_canonical_device_id()
            } else {
                device.device_id.clone()
            },
            address: device.address.trim().to_string(),
            site: device.site.clone(),
            hostname: device.hostname.clone(),
            created_at_ns: existing.as_ref().map(|d| d.created_at_ns).unwrap_or(now),
            updated_at_ns: now,
            created_by: existing
                .as_ref()
                .map(|d| d.created_by.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| actor.to_string()),
            updated_by: actor.to_string(),
        };
        if stored.address.is_empty() {
            anyhow::bail!("canonical device address must not be empty");
        }

        let old = existing
            .as_ref()
            .map(|d| serde_json::to_string(d).unwrap_or_default());
        let new = serde_json::to_string(&stored).unwrap_or_default();

        {
            let db = self.db.lock().unwrap();
            db.execute(
                "INSERT INTO canonical_devices (device_id, address, site, hostname, created_at_ns, updated_at_ns, created_by, updated_by) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(device_id) DO UPDATE SET address=?2, site=?3, hostname=?4, updated_at_ns=?6, updated_by=?8",
                params![
                    stored.device_id,
                    stored.address,
                    stored.site,
                    stored.hostname,
                    stored.created_at_ns,
                    stored.updated_at_ns,
                    stored.created_by,
                    stored.updated_by,
                ],
            )?;
        }

        self.audit(
            "canonical_devices",
            "UPSERT",
            &stored.device_id,
            actor,
            "canonical_device_upsert",
            old.as_deref(),
            Some(&new),
        )?;

        Ok(stored)
    }

    pub fn get_canonical_device(
        &self,
        device_id: &str,
    ) -> Result<Option<crate::telemetry_identity::CanonicalDevice>> {
        use crate::telemetry_identity::CanonicalDevice;
        let db = self.db.lock().unwrap();
        let result = db.query_row(
            "SELECT device_id, address, site, hostname, created_at_ns, updated_at_ns, created_by, updated_by FROM canonical_devices WHERE device_id = ?1",
            params![device_id],
            |row| {
                Ok(CanonicalDevice {
                    device_id: row.get(0)?,
                    address: row.get(1)?,
                    site: row.get(2)?,
                    hostname: row.get(3)?,
                    created_at_ns: row.get(4)?,
                    updated_at_ns: row.get(5)?,
                    created_by: row.get(6)?,
                    updated_by: row.get(7)?,
                })
            },
        );
        match result {
            Ok(d) => Ok(Some(d)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// All canonical devices currently registered at `address`. May
    /// return multiple rows across scopes/sites — address is evidence,
    /// not identity.
    pub fn find_canonical_devices_by_address(
        &self,
        address: &str,
    ) -> Result<Vec<crate::telemetry_identity::CanonicalDevice>> {
        use crate::telemetry_identity::CanonicalDevice;
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(
            "SELECT device_id, address, site, hostname, created_at_ns, updated_at_ns, created_by, updated_by FROM canonical_devices WHERE address = ?1",
        )?;
        let rows = stmt.query_map(params![address], |row| {
            Ok(CanonicalDevice {
                device_id: row.get(0)?,
                address: row.get(1)?,
                site: row.get(2)?,
                hostname: row.get(3)?,
                created_at_ns: row.get(4)?,
                updated_at_ns: row.get(5)?,
                created_by: row.get(6)?,
                updated_by: row.get(7)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow!("failed to collect canonical devices: {e}"))
    }

    pub fn list_canonical_devices(
        &self,
    ) -> Result<Vec<crate::telemetry_identity::CanonicalDevice>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(
            "SELECT device_id, address, site, hostname, created_at_ns, updated_at_ns, created_by, updated_by FROM canonical_devices",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(crate::telemetry_identity::CanonicalDevice {
                device_id: row.get(0)?,
                address: row.get(1)?,
                site: row.get(2)?,
                hostname: row.get(3)?,
                created_at_ns: row.get(4)?,
                updated_at_ns: row.get(5)?,
                created_by: row.get(6)?,
                updated_by: row.get(7)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow!("failed to collect canonical devices: {e}"))
    }

    // ── Trusted exporter bindings (BN-021b) ─────────────────────────────────
    //
    // Bindings are created ONLY through these provisioning methods
    // (operator/inventory paths). Telemetry ingestion must never call
    // them; there is no API that derives a binding from observed data.

    /// Create or update a trusted exporter binding.
    ///
    /// Validation (fail-closed):
    /// - scope/protocol/exporter_id/device_id must be non-empty;
    /// - `device_id` must reference an existing canonical device;
    /// - no other ACTIVE binding may already own (scope, protocol,
    ///   exporter_id) — canonical exporter ids are unique per scope;
    /// - the new binding must not overlap an existing ACTIVE binding
    ///   that resolves to a different (device_id, exporter_id) pair —
    ///   overlapping claims are rejected rather than arbitrarily
    ///   first-match selected.
    ///
    /// Re-upserting the same `binding_id` updates match constraints
    /// idempotently.
    pub fn upsert_exporter_binding(
        &self,
        binding: &crate::telemetry_identity::TrustedBinding,
        actor: &str,
    ) -> Result<crate::telemetry_identity::TrustedBinding> {
        use crate::telemetry_identity::{BindingStatus, TrustedBinding};

        for (name, value) in [
            ("scope", binding.scope.as_str()),
            ("protocol", binding.protocol.as_str()),
            ("exporter_id", binding.exporter_id.as_str()),
            ("device_id", binding.device_id.as_str()),
        ] {
            if value.trim().is_empty() {
                anyhow::bail!("exporter binding {name} must not be empty");
            }
        }
        if self.get_canonical_device(&binding.device_id)?.is_none() {
            anyhow::bail!(
                "exporter binding references unknown canonical device '{}'",
                binding.device_id
            );
        }

        let now = now_ns();
        let existing = self.get_exporter_binding(&binding.binding_id)?;

        let stored = TrustedBinding {
            binding_id: binding.binding_id.clone(),
            scope: binding.scope.trim().to_string(),
            protocol: binding.protocol.trim().to_string(),
            exporter_id: binding.exporter_id.trim().to_string(),
            device_id: binding.device_id.trim().to_string(),
            match_transport: binding.match_transport.clone(),
            match_reported_identity: binding.match_reported_identity.clone(),
            match_exporter_claim: binding.match_exporter_claim.clone(),
            match_observation_domain: binding.match_observation_domain,
            match_ingress_credential: binding.match_ingress_credential.clone(),
            provenance: binding.provenance,
            status: BindingStatus::Active,
            created_at_ns: existing.as_ref().map(|b| b.created_at_ns).unwrap_or(now),
            updated_at_ns: now,
            created_by: existing
                .as_ref()
                .map(|b| b.created_by.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| actor.to_string()),
            updated_by: actor.to_string(),
        };

        // Reject conflicting claims against other active bindings.
        for other in
            self.list_exporter_bindings(Some(&stored.scope), Some(&stored.protocol), true)?
        {
            if other.binding_id == stored.binding_id || !other.is_active() {
                continue;
            }
            let same_canonical = other.scope == stored.scope
                && other.protocol == stored.protocol
                && other.exporter_id == stored.exporter_id;
            if same_canonical {
                anyhow::bail!(
                    "exporter identity '{}'/{} is already bound by '{}'",
                    stored.protocol,
                    stored.exporter_id,
                    other.binding_id
                );
            }
            if crate::telemetry_identity::bindings_overlap(&stored, &other)
                && (other.device_id != stored.device_id || other.exporter_id != stored.exporter_id)
            {
                anyhow::bail!(
                    "binding overlaps active binding '{}' with a different canonical pair",
                    other.binding_id
                );
            }
        }

        // BN-021g R4: `protocol = 'collector'` identity is GLOBAL —
        // collector ids are not scoped. Enforce across ALL scopes:
        //   - one active binding per collector id (any credential);
        //   - one collector identity per ingress credential.
        // The partial unique indexes (schema v5) make this atomic at
        // the database level; these checks produce precise errors and
        // cover databases where index creation was skipped.
        if stored.protocol == crate::collector_auth::COLLECTOR_PROTOCOL {
            for other in self.list_exporter_bindings(
                None,
                Some(crate::collector_auth::COLLECTOR_PROTOCOL),
                false,
            )? {
                if other.binding_id == stored.binding_id {
                    continue;
                }
                if other.exporter_id == stored.exporter_id {
                    anyhow::bail!(
                        "collector identity '{}' is already bound by '{}'",
                        stored.exporter_id,
                        other.binding_id
                    );
                }
                if let (Some(new_cred), Some(old_cred)) = (
                    stored.match_ingress_credential.as_deref(),
                    other.match_ingress_credential.as_deref(),
                ) && new_cred == old_cred
                {
                    anyhow::bail!(
                        "credential is already bound to collector identity '{}'",
                        other.exporter_id
                    );
                }
            }
        }

        let old = existing
            .as_ref()
            .map(|b| serde_json::to_string(b).unwrap_or_default());
        let new = serde_json::to_string(&stored).unwrap_or_default();

        {
            let db = self.db.lock().unwrap();
            db.execute(
                "INSERT INTO exporter_bindings (binding_id, scope, protocol, exporter_id, device_id, match_transport, match_reported_identity, match_exporter_claim, match_observation_domain, match_ingress_credential, provenance, status, created_at_ns, updated_at_ns, created_by, updated_by) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16) ON CONFLICT(binding_id) DO UPDATE SET scope=?2, protocol=?3, exporter_id=?4, device_id=?5, match_transport=?6, match_reported_identity=?7, match_exporter_claim=?8, match_observation_domain=?9, match_ingress_credential=?10, provenance=?11, status=?12, updated_at_ns=?14, updated_by=?16",
                params![
                    stored.binding_id,
                    stored.scope,
                    stored.protocol,
                    stored.exporter_id,
                    stored.device_id,
                    stored.match_transport,
                    stored.match_reported_identity,
                    stored.match_exporter_claim,
                    stored.match_observation_domain.map(|d| d as i64),
                    stored.match_ingress_credential,
                    provenance_str(stored.provenance),
                    status_str(stored.status),
                    stored.created_at_ns,
                    stored.updated_at_ns,
                    stored.created_by,
                    stored.updated_by,
                ],
            )?;
        }

        // Invalidate authorization caches BEFORE audit persistence:
        // a committed binding mutation must invalidate cached
        // decisions even if the audit write subsequently fails.
        self.bump_authz_epoch();
        self.audit(
            "exporter_bindings",
            "UPSERT",
            &stored.binding_id,
            actor,
            "exporter_binding_upsert",
            old.as_deref(),
            Some(&new),
        )?;

        Ok(stored)
    }

    pub fn get_exporter_binding(
        &self,
        binding_id: &str,
    ) -> Result<Option<crate::telemetry_identity::TrustedBinding>> {
        let db = self.db.lock().unwrap();
        let result = db.query_row(
            "SELECT binding_id, scope, protocol, exporter_id, device_id, match_transport, match_reported_identity, match_exporter_claim, match_observation_domain, match_ingress_credential, provenance, status, created_at_ns, updated_at_ns, created_by, updated_by FROM exporter_bindings WHERE binding_id = ?1",
            params![binding_id],
            |row| binding_from_row(row),
        );
        match result {
            Ok(b) => Ok(Some(b)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// List bindings, optionally filtered by scope/protocol. Revoked
    /// bindings are excluded unless `include_revoked` is set — revoked
    /// bindings must never claim observations.
    pub fn list_exporter_bindings(
        &self,
        scope: Option<&str>,
        protocol: Option<&str>,
        include_revoked: bool,
    ) -> Result<Vec<crate::telemetry_identity::TrustedBinding>> {
        let db = self.db.lock().unwrap();
        let mut sql = String::from(
            "SELECT binding_id, scope, protocol, exporter_id, device_id, match_transport, match_reported_identity, match_exporter_claim, match_observation_domain, match_ingress_credential, provenance, status, created_at_ns, updated_at_ns, created_by, updated_by FROM exporter_bindings WHERE 1=1",
        );
        if !include_revoked {
            sql.push_str(" AND status != 'revoked'");
        }
        if scope.is_some() {
            sql.push_str(" AND scope = ?1");
        }
        if protocol.is_some() {
            sql.push_str(if scope.is_some() {
                " AND protocol = ?2"
            } else {
                " AND protocol = ?1"
            });
        }
        let mut stmt = db.prepare(&sql)?;
        let params_vec: Vec<rusqlite::types::Value> = match (scope, protocol) {
            (Some(s), Some(p)) => vec![
                rusqlite::types::Value::Text(s.to_string()),
                rusqlite::types::Value::Text(p.to_string()),
            ],
            (Some(s), None) => vec![rusqlite::types::Value::Text(s.to_string())],
            (None, Some(p)) => vec![rusqlite::types::Value::Text(p.to_string())],
            (None, None) => vec![],
        };
        let rows = stmt.query_map(rusqlite::params_from_iter(params_vec), |row| {
            binding_from_row(row)
        })?;
        rows.collect::<Result<Vec<crate::telemetry_identity::TrustedBinding>, _>>()
            .map_err(|e| anyhow!("failed to collect exporter bindings: {e}"))
    }

    /// Indexed lookup for credential-pinned bindings (BN-021g authz).
    /// Returns ACTIVE bindings matching the optional protocol and
    /// exporter-id constraints for an exact `match_ingress_credential`
    /// fingerprint. Bounded by `LIMIT` — callers needing ambiguity
    /// detection request enough rows to see duplicates.
    pub fn find_credential_bindings(
        &self,
        protocol: Option<&str>,
        exporter_id: Option<&str>,
        credential: &str,
    ) -> Result<Vec<crate::telemetry_identity::TrustedBinding>> {
        let db = self.db.lock().unwrap();
        let mut sql = String::from(
            "SELECT binding_id, scope, protocol, exporter_id, device_id, match_transport, match_reported_identity, match_exporter_claim, match_observation_domain, match_ingress_credential, provenance, status, created_at_ns, updated_at_ns, created_by, updated_by FROM exporter_bindings WHERE status = 'active' AND match_ingress_credential = ?1",
        );
        if protocol.is_some() {
            sql.push_str(" AND protocol = ?2");
        }
        if exporter_id.is_some() {
            sql.push_str(if protocol.is_some() {
                " AND exporter_id = ?3"
            } else {
                " AND exporter_id = ?2"
            });
        }
        sql.push_str(" LIMIT 16");
        let mut stmt = db.prepare(&sql)?;
        let params_vec: Vec<rusqlite::types::Value> = match (protocol, exporter_id) {
            (Some(p), Some(e)) => vec![
                rusqlite::types::Value::Text(credential.to_string()),
                rusqlite::types::Value::Text(p.to_string()),
                rusqlite::types::Value::Text(e.to_string()),
            ],
            (Some(p), None) => vec![
                rusqlite::types::Value::Text(credential.to_string()),
                rusqlite::types::Value::Text(p.to_string()),
            ],
            (None, Some(e)) => vec![
                rusqlite::types::Value::Text(credential.to_string()),
                rusqlite::types::Value::Text(e.to_string()),
            ],
            (None, None) => vec![rusqlite::types::Value::Text(credential.to_string())],
        };
        let rows = stmt.query_map(rusqlite::params_from_iter(params_vec), |row| {
            binding_from_row(row)
        })?;
        rows.collect::<Result<Vec<crate::telemetry_identity::TrustedBinding>, _>>()
            .map_err(|e| anyhow!("failed to collect credential bindings: {e}"))
    }

    /// Whether at least one ACTIVE binding pins this credential for the
    /// given protocol (`None` = any protocol). Indexed `LIMIT 1` probe —
    /// never enumerates the binding table.
    pub fn credential_binding_permits(
        &self,
        protocol: Option<&str>,
        credential: &str,
    ) -> Result<bool> {
        let db = self.db.lock().unwrap();
        let sql = if protocol.is_some() {
            "SELECT 1 FROM exporter_bindings WHERE status = 'active' AND match_ingress_credential = ?1 AND protocol = ?2 LIMIT 1"
        } else {
            "SELECT 1 FROM exporter_bindings WHERE status = 'active' AND match_ingress_credential = ?1 LIMIT 1"
        };
        let mut stmt = db.prepare(sql)?;
        let params_vec: Vec<rusqlite::types::Value> = match protocol {
            Some(p) => vec![
                rusqlite::types::Value::Text(credential.to_string()),
                rusqlite::types::Value::Text(p.to_string()),
            ],
            None => vec![rusqlite::types::Value::Text(credential.to_string())],
        };
        let mut rows = stmt.query(rusqlite::params_from_iter(params_vec))?;
        Ok(rows.next()?.is_some())
    }

    /// ACTIVE `"collector"` bindings pinned to this credential — the
    /// collector-scoped read boundary (BN-021g H5). Returns full binding
    /// rows (NOT `SELECT DISTINCT`): the same collector id provisioned
    /// under multiple scopes must remain visible so the caller can apply
    /// the same fail-closed ambiguity rule used for ingest.
    pub fn collector_bindings_for_credential(
        &self,
        credential: &str,
    ) -> Result<Vec<crate::telemetry_identity::TrustedBinding>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(
            "SELECT binding_id, scope, protocol, exporter_id, device_id, match_transport, match_reported_identity, match_exporter_claim, match_observation_domain, match_ingress_credential, provenance, status, created_at_ns, updated_at_ns, created_by, updated_by FROM exporter_bindings WHERE status = 'active' AND protocol = 'collector' AND match_ingress_credential = ?1 LIMIT 1024",
        )?;
        let rows = stmt.query_map(params![credential], |row| binding_from_row(row))?;
        rows.collect::<Result<Vec<crate::telemetry_identity::TrustedBinding>, _>>()
            .map_err(|e| anyhow!("failed to collect collector scope bindings: {e}"))
    }

    /// ACTIVE `"collector"` bindings for a collector identity
    /// (`exporter_id`) across ALL scopes and credentials — the global
    /// uniqueness read used by authorization to fail closed on
    /// ambiguous pre-existing rows (BN-021g R4). Returns full rows so
    /// the caller can count distinct credentials, never `SELECT
    /// DISTINCT` (which would hide the ambiguity).
    pub fn collector_bindings_for_exporter(
        &self,
        exporter_id: &str,
    ) -> Result<Vec<crate::telemetry_identity::TrustedBinding>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(
            "SELECT binding_id, scope, protocol, exporter_id, device_id, match_transport, match_reported_identity, match_exporter_claim, match_observation_domain, match_ingress_credential, provenance, status, created_at_ns, updated_at_ns, created_by, updated_by FROM exporter_bindings WHERE status = 'active' AND protocol = 'collector' AND exporter_id = ?1 LIMIT 1024",
        )?;
        let rows = stmt.query_map(params![exporter_id], |row| binding_from_row(row))?;
        rows.collect::<Result<Vec<crate::telemetry_identity::TrustedBinding>, _>>()
            .map_err(|e| anyhow!("failed to collect collector identity bindings: {e}"))
    }

    /// Explicitly invalidate a binding. Revocation is the only supported
    /// "unbind" operation — bindings are never silently deleted, keeping
    /// the audit trail intact.
    pub fn revoke_exporter_binding(
        &self,
        binding_id: &str,
        actor: &str,
    ) -> Result<crate::telemetry_identity::TrustedBinding> {
        use crate::telemetry_identity::BindingStatus;
        let existing = self
            .get_exporter_binding(binding_id)?
            .ok_or_else(|| anyhow!("exporter binding '{binding_id}' does not exist"))?;
        let now = now_ns();
        let mut updated = existing.clone();
        updated.status = BindingStatus::Revoked;
        updated.updated_at_ns = now;
        updated.updated_by = actor.to_string();

        {
            let db = self.db.lock().unwrap();
            db.execute(
                "UPDATE exporter_bindings SET status = ?2, updated_at_ns = ?3, updated_by = ?4 WHERE binding_id = ?1",
                params![
                    binding_id,
                    status_str(updated.status),
                    updated.updated_at_ns,
                    updated.updated_by,
                ],
            )?;
        }

        // Invalidate authorization caches BEFORE audit persistence —
        // see `upsert_exporter_binding`.
        self.bump_authz_epoch();
        self.audit(
            "exporter_bindings",
            "REVOKE",
            binding_id,
            actor,
            "exporter_binding_revoke",
            Some(&serde_json::to_string(&existing).unwrap_or_default()),
            Some(&serde_json::to_string(&updated).unwrap_or_default()),
        )?;

        Ok(updated)
    }

    // ── M6C-2 schema-bound acquisition policy ─────────────────────────

    /// Read the durable schema-binding policy/approval row for a device
    /// identity key (external_id when present, else canonical address).
    pub fn get_schema_binding(&self, device_key: &str) -> Result<Option<SchemaBindingRecord>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(
            "SELECT device_key, device_address, mode, policy_json,
                    approved_plan_json, approval_revision, approval_fingerprint,
                    state, approved_by, approved_at_ns, revoked_by,
                    revoked_at_ns, revoke_reason, created_at_ns, updated_at_ns
             FROM schema_bindings WHERE device_key = ?1",
        )?;
        let mut rows = stmt.query([device_key])?;
        match rows.next()? {
            Some(row) => Ok(Some(schema_binding_row(row)?)),
            None => Ok(None),
        }
    }

    /// Bounded listing for audit/diagnostic surfaces.
    pub fn list_schema_bindings(&self, limit: usize) -> Result<Vec<SchemaBindingRecord>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(
            "SELECT device_key, device_address, mode, policy_json,
                    approved_plan_json, approval_revision, approval_fingerprint,
                    state, approved_by, approved_at_ns, revoked_by,
                    revoked_at_ns, revoke_reason, created_at_ns, updated_at_ns
             FROM schema_bindings ORDER BY updated_at_ns DESC, device_key ASC LIMIT ?1",
        )?;
        let mut rows = stmt.query(params![limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(schema_binding_row(row)?);
        }
        Ok(out)
    }

    // ── M6F-F per-device schema selection ────────────────────────────

    /// Read the durable schema-selection row for a device identity key.
    /// `None` means the device follows the globally active catalogue.
    pub fn get_device_schema_selection(
        &self,
        device_key: &str,
    ) -> Result<Option<DeviceSchemaSelection>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(
            "SELECT device_key, device_address, schema_id, selection_source,
                    selected_by, note, selection_revision, created_at_ns, updated_at_ns
             FROM device_schema_selections WHERE device_key = ?1",
        )?;
        let mut rows = stmt.query([device_key])?;
        match rows.next()? {
            Some(row) => Ok(Some(device_schema_selection_row(row)?)),
            None => Ok(None),
        }
    }

    /// List every durable schema selection (bounded by device count).
    pub fn list_device_schema_selections(&self) -> Result<Vec<DeviceSchemaSelection>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(
            "SELECT device_key, device_address, schema_id, selection_source,
                    selected_by, note, selection_revision, created_at_ns, updated_at_ns
             FROM device_schema_selections ORDER BY device_key ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(device_schema_selection_row(row)?);
        }
        Ok(out)
    }

    /// Upsert a device schema selection. Re-selecting the same schema_id
    /// keeps `selection_revision` stable only when provenance is
    /// unchanged; any change bumps the revision so in-flight previews and
    /// approvals fenced on it fail closed. The mutation is audit-logged.
    /// Returns the stored row.
    pub fn set_device_schema_selection(
        &self,
        selection: &DeviceSchemaSelection,
        actor: &str,
        action: &str,
    ) -> Result<DeviceSchemaSelection> {
        self.upsert_device_schema_selection(selection, None, actor, action)
    }

    /// Fenced variant of [`Self::set_device_schema_selection`]:
    /// `expected_selection_revision` must equal the stored
    /// `selection_revision` — or `0` when no selection row exists —
    /// verified INSIDE the same transaction as the write. A stale admin
    /// request fails with [`SelectionRevisionConflict`] instead of
    /// silently overwriting a newer selection (last-writer-wins is not
    /// an authority model).
    pub fn set_device_schema_selection_fenced(
        &self,
        selection: &DeviceSchemaSelection,
        expected_selection_revision: i64,
        actor: &str,
        action: &str,
    ) -> Result<DeviceSchemaSelection> {
        self.upsert_device_schema_selection(
            selection,
            Some(expected_selection_revision),
            actor,
            action,
        )
    }

    /// Current durable selection epoch for `device_key` inside `tx`:
    /// the epochs table is authoritative; a selection row's
    /// `selection_revision` is the fallback for rows predating v15;
    /// 0 means the device has never had a selection mutation.
    fn selection_epoch_tx(
        tx: &rusqlite::Transaction<'_>,
        device_key: &str,
        row_revision: Option<i64>,
    ) -> Result<i64> {
        let epoch = tx
            .query_row(
                "SELECT epoch FROM device_schema_selection_epochs WHERE device_key = ?1",
                [device_key],
                |r| r.get::<_, i64>(0),
            )
            .optional()?;
        Ok(epoch.or(row_revision).unwrap_or(0))
    }

    /// Durable selection epoch for `device_key` — the fencing token
    /// clients must echo as `expected_selection_revision`. Monotonic
    /// across select → clear → reselect (never resets to 0).
    pub fn selection_epoch(&self, device_key: &str) -> Result<i64> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        let row_rev = tx
            .query_row(
                "SELECT selection_revision FROM device_schema_selections WHERE device_key = ?1",
                [device_key],
                |r| r.get::<_, i64>(0),
            )
            .optional()?;
        let epoch = Self::selection_epoch_tx(&tx, device_key, row_rev)?;
        tx.commit()?;
        Ok(epoch)
    }

    fn upsert_device_schema_selection(
        &self,
        selection: &DeviceSchemaSelection,
        expected_revision: Option<i64>,
        actor: &str,
        action: &str,
    ) -> Result<DeviceSchemaSelection> {
        let now = now_ns();
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        let existing = {
            let mut stmt = tx.prepare(
                "SELECT selection_revision, created_at_ns FROM device_schema_selections
                 WHERE device_key = ?1",
            )?;
            let mut rows = stmt.query([&selection.device_key])?;
            match rows.next()? {
                Some(r) => Some((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
                None => None,
            }
        };
        let current_epoch =
            Self::selection_epoch_tx(&tx, &selection.device_key, existing.map(|(rev, _)| rev))?;
        if let Some(expected) = expected_revision {
            if current_epoch != expected {
                return Err(SelectionRevisionConflict {
                    expected,
                    current: current_epoch,
                }
                .into());
            }
        }
        let (revision, created_at) = match existing {
            Some((rev, created)) => {
                // Same schema + same provenance is idempotent; anything
                // else is a new selection epoch.
                let same = tx
                    .query_row(
                        "SELECT schema_id, selection_source, selected_by, note
                         FROM device_schema_selections WHERE device_key = ?1",
                        [&selection.device_key],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, Option<String>>(2)?,
                                r.get::<_, Option<String>>(3)?,
                            ))
                        },
                    )
                    .optional()?;
                match same {
                    Some((sid, src, by, note))
                        if sid == selection.schema_id
                            && src == selection.selection_source
                            && by == selection.selected_by
                            && note == selection.note =>
                    {
                        (rev, created)
                    }
                    _ => (current_epoch + 1, created),
                }
            }
            None => (current_epoch + 1, now),
        };
        if revision != current_epoch {
            tx.execute(
                "INSERT INTO device_schema_selection_epochs (device_key, epoch)
                 VALUES (?1, ?2)
                 ON CONFLICT(device_key) DO UPDATE SET epoch = excluded.epoch",
                params![selection.device_key, revision],
            )
            .context("upsert device schema selection epoch")?;
        }
        tx.execute(
            "INSERT INTO device_schema_selections (
                device_key, device_address, schema_id, selection_source,
                selected_by, note, selection_revision, created_at_ns, updated_at_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(device_key) DO UPDATE SET
                device_address = excluded.device_address,
                schema_id = excluded.schema_id,
                selection_source = excluded.selection_source,
                selected_by = excluded.selected_by,
                note = excluded.note,
                selection_revision = excluded.selection_revision,
                updated_at_ns = excluded.updated_at_ns",
            params![
                selection.device_key,
                selection.device_address,
                selection.schema_id,
                selection.selection_source,
                selection.selected_by,
                selection.note,
                revision,
                created_at,
                now,
            ],
        )
        .context("upsert device schema selection")?;
        let stored = DeviceSchemaSelection {
            selection_revision: revision,
            created_at_ns: created_at,
            updated_at_ns: now,
            ..selection.clone()
        };
        audit_row(
            &tx,
            "device_schema_selections",
            "upsert",
            &selection.device_key,
            actor,
            action,
            None,
            Some(&serde_json::to_string(&stored)?),
        )?;
        tx.commit()?;
        Ok(stored)
    }

    /// Remove a device schema selection — the device reverts to the
    /// globally active catalogue. The mutation is audit-logged.
    /// Returns true when a row was deleted.
    pub fn clear_device_schema_selection(
        &self,
        device_key: &str,
        actor: &str,
        action: &str,
    ) -> Result<bool> {
        self.clear_device_schema_selection_inner(device_key, None, actor, action)
    }

    /// Fenced variant of [`Self::clear_device_schema_selection`]:
    /// `expected_selection_revision` must equal the stored revision (0
    /// when no row exists) inside the delete transaction — a stale
    /// clear cannot race a newer selection into an inconsistent state.
    pub fn clear_device_schema_selection_fenced(
        &self,
        device_key: &str,
        expected_selection_revision: i64,
        actor: &str,
        action: &str,
    ) -> Result<bool> {
        self.clear_device_schema_selection_inner(
            device_key,
            Some(expected_selection_revision),
            actor,
            action,
        )
    }

    fn clear_device_schema_selection_inner(
        &self,
        device_key: &str,
        expected_revision: Option<i64>,
        actor: &str,
        action: &str,
    ) -> Result<bool> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        let existing = tx
            .query_row(
                "SELECT device_address, schema_id, selection_revision FROM device_schema_selections WHERE device_key = ?1",
                [device_key],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?;
        let current_epoch =
            Self::selection_epoch_tx(&tx, device_key, existing.as_ref().map(|(_, _, rev)| *rev))?;
        if let Some(expected) = expected_revision {
            if current_epoch != expected {
                return Err(SelectionRevisionConflict {
                    expected,
                    current: current_epoch,
                }
                .into());
            }
        }
        let deleted = tx.execute(
            "DELETE FROM device_schema_selections WHERE device_key = ?1",
            [device_key],
        )?;
        if deleted > 0 {
            // The epoch survives the row deletion — a later stale
            // request fenced on the pre-clear epoch still conflicts.
            tx.execute(
                "INSERT INTO device_schema_selection_epochs (device_key, epoch)
                 VALUES (?1, ?2)
                 ON CONFLICT(device_key) DO UPDATE SET epoch = excluded.epoch",
                params![device_key, current_epoch + 1],
            )
            .context("bump device schema selection epoch")?;
            audit_row(
                &tx,
                "device_schema_selections",
                "delete",
                device_key,
                actor,
                action,
                existing
                    .as_ref()
                    .map(|(a, s, _)| format!("{a}@{s}"))
                    .as_deref(),
                None,
            )?;
        }
        tx.commit()?;
        Ok(deleted > 0)
    }

    /// Compiled-bundle schema_ids that MUST survive retention: every
    /// explicit device selection plus every active schema-bound approval
    /// (both the audit row and the authoritative device-row binding).
    /// Callers use this to protect referenced bundles from eviction;
    /// a read failure propagates so retention can fail closed.
    pub fn compiled_schema_references(&self) -> Result<BTreeSet<String>> {
        let mut out = BTreeSet::new();
        {
            let db = self.db.lock().unwrap();
            let mut stmt = db.prepare("SELECT schema_id FROM device_schema_selections")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                out.insert(row.get::<_, String>(0)?);
            }
        }
        // Active approvals pin their approved schema. Reference discovery
        // fails CLOSED: an active schema-bound record whose schema
        // identity cannot be established is corrupt authority state —
        // retention must suspend (error → callers skip eviction) rather
        // than infer the bundle is unreferenced. Legitimately absent
        // bindings (no row / revoked / non-schema_bound mode) are simply
        // skipped; they carry no schema authority.
        for record in self.list_schema_bindings(usize::MAX)? {
            if record.state != "active" || record.mode != "schema_bound" {
                continue;
            }
            let policy: serde_json::Value = serde_json::from_str(&record.policy_json)
                .with_context(|| {
                    format!(
                        "active schema binding for '{}' has unparseable policy_json",
                        record.device_key
                    )
                })?;
            let sid = policy
                .get("schema_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .with_context(|| {
                    format!(
                        "active schema binding for '{}' policy lacks a schema_id",
                        record.device_key
                    )
                })?;
            out.insert(sid.to_string());
        }
        {
            let db = self.db.lock().unwrap();
            let mut stmt = db.prepare(
                "SELECT address, schema_binding_json FROM devices WHERE schema_binding_json IS NOT NULL",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let address: String = row.get(0)?;
                let raw: String = row.get(1)?;
                // Typed decode — the runtime authority column must satisfy
                // the SchemaBindingConfig contract. A malformed value is
                // corrupt authority state, not an absent reference.
                let binding: crate::config::SchemaBindingConfig = serde_json::from_str(&raw)
                    .with_context(|| {
                        format!("device '{address}' has unparseable schema_binding_json")
                    })?;
                if binding.mode == "schema_bound" {
                    if binding.schema_id.is_empty() {
                        anyhow::bail!("device '{address}' schema binding lacks a schema_id");
                    }
                    out.insert(binding.schema_id);
                }
            }
        }
        Ok(out)
    }

    /// Atomically commit an approved schema-bound acquisition: the device
    /// row's runtime binding, the durable policy/plan audit row, and both
    /// audit entries land in one SQLite transaction. `expected_revision`
    /// is the previously persisted `approval_revision` (0 when none); the
    /// supplied record must carry exactly `expected_revision + 1`, so a
    /// stale approval can never overwrite a newer one.
    pub fn activate_schema_binding(
        &self,
        device_key: &str,
        device: &crate::config::TargetConfig,
        record: &SchemaBindingRecord,
        expected_revision: i64,
        actor: &str,
        action: &str,
        expected_effective_schema_id: Option<&str>,
    ) -> Result<SchemaBindingRecord> {
        if record.device_key != device_key || record.device_address != device.address {
            anyhow::bail!("schema binding record does not match target device");
        }
        if record.approval_revision != expected_revision + 1 {
            anyhow::bail!(
                "schema binding approval_revision {} does not follow expected revision {}",
                record.approval_revision,
                expected_revision
            );
        }
        let old_target = self.get_device(&device.address)?;
        let old_json = old_target
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?
            .unwrap_or_default();
        let new_json = serde_json::to_string(device)?;
        let old_record = self.get_schema_binding(device_key)?;
        let old_record_json = old_record
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?
            .unwrap_or_default();
        let new_record_json = serde_json::to_string(record)?;
        let schema_binding_json = device
            .schema_binding
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let selected_paths_json = serde_json::to_string(&device.selected_paths)?;
        let now = now_ns();

        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        // M6F-F durable authority boundary: an approval may only commit
        // while its schema identity equals the device's CURRENT effective
        // schema — the durable selection row when present, else the
        // caller-supplied active-catalogue identity. This closes the
        // selection-change/approval-activation race inside the same
        // serialized transaction domain as the selection write itself.
        if let Some(default_schema_id) = expected_effective_schema_id
            && let Some(binding) = device.schema_binding.as_ref()
            && binding.mode == "schema_bound"
        {
            let selected: Option<String> = tx
                .query_row(
                    "SELECT schema_id FROM device_schema_selections WHERE device_key = ?1",
                    [device_key],
                    |r| r.get(0),
                )
                .optional()?;
            let effective = selected.as_deref().unwrap_or(default_schema_id);
            if binding.schema_id != effective {
                anyhow::bail!(
                    "schema-bound activation rejected: device effective schema is '{}' but approval derives from '{}'",
                    effective,
                    binding.schema_id
                );
            }
        }
        let current_revision: Option<i64> = tx
            .query_row(
                "SELECT approval_revision FROM schema_bindings WHERE device_key = ?1",
                [device_key],
                |row| row.get(0),
            )
            .ok();
        let current_revision = current_revision.unwrap_or(0);
        if current_revision != expected_revision {
            anyhow::bail!(
                "schema binding revision changed during activation: expected {}, found {}",
                expected_revision,
                current_revision
            );
        }

        tx.execute(
            "UPDATE devices SET acquisition = ?2, selected_paths = ?3,
                    schema_binding_json = ?4, inventory_only = ?5,
                    updated_at_ns = ?6, updated_by = ?7, last_operator_action = ?8
             WHERE address = ?1",
            params![
                device.address,
                device.acquisition.as_str(),
                selected_paths_json,
                schema_binding_json,
                device.inventory_only,
                now,
                actor,
                action,
            ],
        )
        .context("activate schema binding on device row")?;

        tx.execute(
            "INSERT INTO schema_bindings (
                device_key, device_address, mode, policy_json, approved_plan_json,
                approval_revision, approval_fingerprint, state, approved_by,
                approved_at_ns, revoked_by, revoked_at_ns, revoke_reason,
                created_at_ns, updated_at_ns
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)
             ON CONFLICT(device_key) DO UPDATE SET
                device_address = excluded.device_address,
                mode = excluded.mode,
                policy_json = excluded.policy_json,
                approved_plan_json = excluded.approved_plan_json,
                approval_revision = excluded.approval_revision,
                approval_fingerprint = excluded.approval_fingerprint,
                state = excluded.state,
                approved_by = excluded.approved_by,
                approved_at_ns = excluded.approved_at_ns,
                revoked_by = NULL,
                revoked_at_ns = NULL,
                revoke_reason = NULL,
                updated_at_ns = excluded.updated_at_ns",
            params![
                record.device_key,
                record.device_address,
                record.mode,
                record.policy_json,
                record.approved_plan_json,
                record.approval_revision,
                record.approval_fingerprint,
                record.state,
                record.approved_by,
                record.approved_at_ns,
                record.revoked_by,
                record.revoked_at_ns,
                record.revoke_reason,
                record.created_at_ns,
                record.updated_at_ns,
            ],
        )
        .context("upsert schema binding policy")?;

        audit_row(
            &tx,
            "devices",
            "UPDATE",
            &device.address,
            actor,
            action,
            Some(&old_json),
            Some(&new_json),
        )?;
        audit_row(
            &tx,
            "schema_bindings",
            "UPSERT",
            device_key,
            actor,
            action,
            (!old_record_json.is_empty()).then_some(old_record_json.as_str()),
            Some(&new_record_json),
        )?;
        tx.commit()?;
        Ok(record.clone())
    }

    /// Revoke the durable schema-bound approval for a device. The device
    /// row loses its runtime binding and acquisition is disabled so no
    /// delayed lifecycle event or stale assignment can keep collecting
    /// under the revoked plan. The policy row is retained for audit.
    pub fn revoke_schema_binding(
        &self,
        device_key: &str,
        device_address: &str,
        actor: &str,
        reason: &str,
        action: &str,
    ) -> Result<SchemaBindingRecord> {
        let old_target = self.get_device(device_address)?;
        let old_json = old_target
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?
            .unwrap_or_default();
        let old_record = self
            .get_schema_binding(device_key)?
            .ok_or_else(|| anyhow!("no schema binding for device key '{device_key}'"))?;
        let old_record_json = serde_json::to_string(&old_record)?;
        let now = now_ns();
        let mut revoked = old_record.clone();
        revoked.state = "revoked".to_string();
        revoked.revoked_by = Some(actor.to_string());
        revoked.revoked_at_ns = Some(now);
        revoked.revoke_reason = Some(reason.to_string());
        revoked.updated_at_ns = now;
        let new_record_json = serde_json::to_string(&revoked)?;

        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        tx.execute(
            "UPDATE devices SET schema_binding_json = NULL,
                    acquisition = ?2, updated_at_ns = ?3,
                    updated_by = ?4, last_operator_action = ?5
             WHERE address = ?1",
            params![
                device_address,
                crate::config::AcquisitionMode::Disabled.as_str(),
                now,
                actor,
                action,
            ],
        )
        .context("revoke schema binding on device row")?;
        tx.execute(
            "UPDATE schema_bindings SET state = ?2, revoked_by = ?3,
                    revoked_at_ns = ?4, revoke_reason = ?5, updated_at_ns = ?6
             WHERE device_key = ?1",
            params![
                device_key,
                revoked.state,
                revoked.revoked_by,
                revoked.revoked_at_ns,
                revoked.revoke_reason,
                revoked.updated_at_ns,
            ],
        )
        .context("revoke schema binding policy")?;
        audit_row(
            &tx,
            "devices",
            "UPDATE",
            device_address,
            actor,
            action,
            Some(&old_json),
            None,
        )?;
        audit_row(
            &tx,
            "schema_bindings",
            "REVOKE",
            device_key,
            actor,
            action,
            Some(&old_record_json),
            Some(&new_record_json),
        )?;
        tx.commit()?;
        Ok(revoked)
    }

    // ── M6C-1 YANG applicability snapshots ────────────────────────────

    /// Persist one device applicability snapshot (append-only history).
    /// Returns the new row id. Rows beyond
    /// [`YANG_APPLICABILITY_HISTORY`] per device_key are pruned.
    pub fn save_yang_applicability_snapshot(
        &self,
        snap: &YangApplicabilitySnapshotRow,
    ) -> Result<i64> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        tx.execute(
            "INSERT INTO yang_applicability_snapshots (
                device_key, device_address, collector_id, schema_id,
                content_id, datastore, overall_status, outcome,
                result_json, capabilities_json, yang_library_json,
                evidence_fingerprint, observed_at_ns, evaluated_at_ns,
                error, created_at_ns, executor, observing_collector_id,
                discovery_job_id, collector_session_generation,
                authority_epoch, evidence_received_at_ns
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,
                       ?17,?18,?19,?20,?21,?22)",
            params![
                snap.device_key,
                snap.device_address,
                snap.collector_id,
                snap.schema_id,
                snap.content_id,
                snap.datastore,
                snap.overall_status,
                snap.outcome,
                snap.result_json,
                snap.capabilities_json,
                snap.yang_library_json,
                snap.evidence_fingerprint,
                snap.observed_at_ns,
                snap.evaluated_at_ns,
                snap.error,
                snap.created_at_ns,
                snap.executor,
                snap.observing_collector_id,
                snap.discovery_job_id,
                snap.collector_session_generation,
                snap.authority_epoch,
                snap.evidence_received_at_ns,
            ],
        )
        .context("insert yang applicability snapshot")?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "DELETE FROM yang_applicability_snapshots
             WHERE device_key = ?1 AND id NOT IN (
                 SELECT id FROM yang_applicability_snapshots
                 WHERE device_key = ?1
                 ORDER BY evaluated_at_ns DESC, id DESC
                 LIMIT ?2
             )",
            params![snap.device_key, YANG_APPLICABILITY_HISTORY],
        )
        .context("prune yang applicability history")?;
        tx.commit()?;
        Ok(id)
    }

    /// Fetch one snapshot row by id. Schema-binding expiry checks must
    /// evaluate the APPROVED evidence row, not merely the latest
    /// snapshot for the device.
    pub fn get_yang_applicability_snapshot(
        &self,
        id: i64,
    ) -> Result<Option<YangApplicabilitySnapshotRow>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(&format!(
            "SELECT {SNAPSHOT_COLS} FROM yang_applicability_snapshots WHERE id = ?1"
        ))?;
        let mut rows = stmt.query([id])?;
        match rows.next()? {
            Some(row) => Ok(Some(snapshot_row(row)?)),
            None => Ok(None),
        }
    }

    /// Latest snapshot for a device identity key, if any.
    pub fn latest_yang_applicability_snapshot(
        &self,
        device_key: &str,
    ) -> Result<Option<YangApplicabilitySnapshotRow>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(&format!(
            "SELECT {SNAPSHOT_COLS} FROM yang_applicability_snapshots
             WHERE device_key = ?1
             ORDER BY evaluated_at_ns DESC, id DESC
             LIMIT 1"
        ))?;
        let mut rows = stmt.query([device_key])?;
        match rows.next()? {
            Some(row) => Ok(Some(snapshot_row(row)?)),
            None => Ok(None),
        }
    }

    /// Bounded snapshot history for a device identity key (newest first).
    pub fn list_yang_applicability_snapshots(
        &self,
        device_key: &str,
        limit: usize,
    ) -> Result<Vec<YangApplicabilitySnapshotRow>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(&format!(
            "SELECT {SNAPSHOT_COLS} FROM yang_applicability_snapshots
             WHERE device_key = ?1
             ORDER BY evaluated_at_ns DESC, id DESC
             LIMIT ?2"
        ))?;
        let mut rows = stmt.query(params![device_key, limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(snapshot_row(row)?);
        }
        Ok(out)
    }

    // ── M6E durable remote-discovery jobs ────────────────────────────

    /// Persist a new queued discovery job. Returns the row id.
    pub fn create_yang_discovery_job(&self, job: &YangDiscoveryJobRow) -> Result<i64> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO yang_discovery_jobs (
                job_id, device_key, device_address, collector_id, datastore,
                operation, state, authority_epoch, assignment_generation,
                collector_session_generation, created_at_ns, deadline_ns,
                dispatched_at_ns, finished_at_ns, attempt_count,
                result_classification, reason_code, snapshot_id,
                evidence_fingerprint, result_digest, diagnostics_json,
                created_by, updated_at_ns, device_revision, admission_token
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,
                       ?16,?17,?18,?19,?20,?21,?22,?23,?24,?25)",
            params![
                job.job_id,
                job.device_key,
                job.device_address,
                job.collector_id,
                job.datastore,
                job.operation,
                job.state,
                job.authority_epoch,
                job.assignment_generation,
                job.collector_session_generation,
                job.created_at_ns,
                job.deadline_ns,
                job.dispatched_at_ns,
                job.finished_at_ns,
                job.attempt_count,
                job.result_classification,
                job.reason_code,
                job.snapshot_id,
                job.evidence_fingerprint,
                job.result_digest,
                job.diagnostics_json,
                job.created_by,
                job.updated_at_ns,
                job.device_revision,
                job.admission_claim,
            ],
        )
        .context("insert yang discovery job")?;
        let id = db.last_insert_rowid();
        self.prune_yang_discovery_jobs_locked(&db)?;
        Ok(id)
    }

    fn prune_yang_discovery_jobs_locked(&self, db: &Connection) -> Result<()> {
        db.execute(
            "DELETE FROM yang_discovery_jobs WHERE id NOT IN (
                SELECT id FROM yang_discovery_jobs ORDER BY id DESC
                LIMIT ?1
             )",
            params![YANG_DISCOVERY_JOB_HISTORY],
        )
        .context("prune yang discovery job history")?;
        Ok(())
    }

    pub fn get_yang_discovery_job(&self, job_id: &str) -> Result<Option<YangDiscoveryJobRow>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(
            "SELECT id, job_id, device_key, device_address, collector_id,
                    datastore, operation, state, authority_epoch,
                    assignment_generation, collector_session_generation,
                    created_at_ns, deadline_ns, dispatched_at_ns,
                    finished_at_ns, attempt_count, result_classification,
                    reason_code, snapshot_id, evidence_fingerprint,
                    result_digest, diagnostics_json, created_by, updated_at_ns,
                    device_revision, admission_token
             FROM yang_discovery_jobs WHERE job_id = ?1",
        )?;
        let mut rows = stmt.query([job_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(discovery_job_row(row)?)),
            None => Ok(None),
        }
    }

    /// Active (non-terminal) jobs for one device, newest first.
    pub fn active_yang_discovery_jobs_for_device(
        &self,
        device_key: &str,
    ) -> Result<Vec<YangDiscoveryJobRow>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(
            "SELECT id, job_id, device_key, device_address, collector_id,
                    datastore, operation, state, authority_epoch,
                    assignment_generation, collector_session_generation,
                    created_at_ns, deadline_ns, dispatched_at_ns,
                    finished_at_ns, attempt_count, result_classification,
                    reason_code, snapshot_id, evidence_fingerprint,
                    result_digest, diagnostics_json, created_by, updated_at_ns,
                    device_revision, admission_token
             FROM yang_discovery_jobs
             WHERE device_key = ?1
               AND state IN ('queued','dispatched','admitting')
             ORDER BY id DESC",
        )?;
        let mut rows = stmt.query([device_key])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(discovery_job_row(row)?);
        }
        Ok(out)
    }

    /// Active (non-terminal) jobs for one collector, oldest first.
    pub fn active_yang_discovery_jobs_for_collector(
        &self,
        collector_id: &str,
    ) -> Result<Vec<YangDiscoveryJobRow>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(
            "SELECT id, job_id, device_key, device_address, collector_id,
                    datastore, operation, state, authority_epoch,
                    assignment_generation, collector_session_generation,
                    created_at_ns, deadline_ns, dispatched_at_ns,
                    finished_at_ns, attempt_count, result_classification,
                    reason_code, snapshot_id, evidence_fingerprint,
                    result_digest, diagnostics_json, created_by, updated_at_ns,
                    device_revision, admission_token
             FROM yang_discovery_jobs
             WHERE collector_id = ?1
               AND state IN ('queued','dispatched','admitting')
             ORDER BY id ASC",
        )?;
        let mut rows = stmt.query([collector_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(discovery_job_row(row)?);
        }
        Ok(out)
    }

    /// Count of active jobs for a collector / device / globally.
    pub fn count_active_yang_discovery_jobs(
        &self,
        collector_id: Option<&str>,
        device_key: Option<&str>,
    ) -> Result<i64> {
        let db = self.db.lock().unwrap();
        let (sql, args): (&str, Vec<Box<dyn rusqlite::types::ToSql>>) =
            match (collector_id, device_key) {
                (Some(c), Some(d)) => (
                    "SELECT COUNT(*) FROM yang_discovery_jobs
                 WHERE state IN ('queued','dispatched','admitting')
                   AND collector_id = ?1 AND device_key = ?2",
                    vec![Box::new(c.to_string()), Box::new(d.to_string())],
                ),
                (Some(c), None) => (
                    "SELECT COUNT(*) FROM yang_discovery_jobs
                 WHERE state IN ('queued','dispatched','admitting') AND collector_id = ?1",
                    vec![Box::new(c.to_string())],
                ),
                (None, Some(d)) => (
                    "SELECT COUNT(*) FROM yang_discovery_jobs
                 WHERE state IN ('queued','dispatched','admitting') AND device_key = ?1",
                    vec![Box::new(d.to_string())],
                ),
                (None, None) => (
                    "SELECT COUNT(*) FROM yang_discovery_jobs
                 WHERE state IN ('queued','dispatched','admitting')",
                    vec![],
                ),
            };
        let mut stmt = db.prepare(sql)?;
        let params: Vec<&dyn rusqlite::types::ToSql> = args.iter().map(|a| a.as_ref()).collect();
        let count: i64 = stmt.query_row(params.as_slice(), |r| r.get(0))?;
        Ok(count)
    }

    /// Dispatchable jobs for a collector: queued, or previously
    /// dispatched under a stale session generation (re-delivery after
    /// reconnect), still within deadline. Newest first, bounded.
    pub fn dispatchable_yang_discovery_jobs(
        &self,
        collector_id: &str,
        current_session_generation: i64,
        now_ns: i64,
        limit: usize,
    ) -> Result<Vec<YangDiscoveryJobRow>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(
            "SELECT id, job_id, device_key, device_address, collector_id,
                    datastore, operation, state, authority_epoch,
                    assignment_generation, collector_session_generation,
                    created_at_ns, deadline_ns, dispatched_at_ns,
                    finished_at_ns, attempt_count, result_classification,
                    reason_code, snapshot_id, evidence_fingerprint,
                    result_digest, diagnostics_json, created_by, updated_at_ns,
                    device_revision, admission_token
             FROM yang_discovery_jobs
             WHERE collector_id = ?1
               AND state IN ('queued','dispatched')
               AND deadline_ns > ?2
               AND (state = 'queued'
                    OR collector_session_generation IS NULL
                    OR collector_session_generation < ?3)
             ORDER BY id ASC
             LIMIT ?4",
        )?;
        let mut rows = stmt.query(params![
            collector_id,
            now_ns,
            current_session_generation,
            limit as i64
        ])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(discovery_job_row(row)?);
        }
        Ok(out)
    }

    /// Atomically transition a job to `dispatched` under the given
    /// collector session generation AND current assignment authority.
    /// Dispatch re-stamps `authority_epoch`, `assignment_generation` and
    /// `device_revision` so a job queued while its collector was offline
    /// (or under a superseded assignment view) is fenced by the values
    /// Core actually delivered — never by stale queue-time stamps.
    /// Fails (returns false) when the job already reached a terminal
    /// state or was completed — idempotent re-delivery only updates the
    /// stamps and attempt count.
    #[allow(clippy::too_many_arguments)]
    pub fn mark_yang_discovery_job_dispatched(
        &self,
        job_id: &str,
        session_generation: i64,
        authority_epoch: i64,
        assignment_generation: i64,
        device_revision: i64,
        now_ns: i64,
    ) -> Result<bool> {
        let db = self.db.lock().unwrap();
        let changed = db.execute(
            "UPDATE yang_discovery_jobs
             SET state = 'dispatched',
                 collector_session_generation = ?2,
                 authority_epoch = ?3,
                 assignment_generation = ?4,
                 device_revision = ?5,
                 dispatched_at_ns = COALESCE(dispatched_at_ns, ?6),
                 attempt_count = attempt_count + 1,
                 updated_at_ns = ?6
             WHERE job_id = ?1
               AND state IN ('queued','dispatched')
               AND deadline_ns > ?6",
            params![
                job_id,
                session_generation,
                authority_epoch,
                assignment_generation,
                device_revision,
                now_ns
            ],
        )?;
        Ok(changed == 1)
    }

    /// Single-winner admission claim (M6E hardening): atomically move a
    /// dispatched job to `admitting` under a fresh claim token. Exactly
    /// one concurrent submission can win; losers observe the job already
    /// claimed/terminal and must not persist evidence.
    pub fn claim_yang_discovery_job_admission(
        &self,
        job_id: &str,
        admission_token: &str,
        now_ns: i64,
    ) -> Result<bool> {
        let db = self.db.lock().unwrap();
        let changed = db.execute(
            "UPDATE yang_discovery_jobs
             SET state = 'admitting',
                 admission_token = ?2,
                 updated_at_ns = ?3
             WHERE job_id = ?1
               AND state = 'dispatched'
               AND deadline_ns > ?3",
            params![job_id, admission_token, now_ns],
        )?;
        Ok(changed == 1)
    }

    /// Release an admission claim back to dispatchable state after an
    /// internal (non-evidence) failure — the job may be re-executed and
    /// resubmitted within its deadline. Fenced on the claim token so a
    /// superseded claimant can never reopen a job another owner
    /// finished. The session stamp is cleared so the next poll
    /// redispatches under the current session.
    pub fn release_yang_discovery_job_admission(
        &self,
        job_id: &str,
        admission_token: &str,
        now_ns: i64,
    ) -> Result<bool> {
        let db = self.db.lock().unwrap();
        let changed = db.execute(
            "UPDATE yang_discovery_jobs
             SET state = 'dispatched',
                 collector_session_generation = NULL,
                 admission_token = NULL,
                 updated_at_ns = ?3
             WHERE job_id = ?1
               AND state = 'admitting'
               AND admission_token = ?2",
            params![job_id, admission_token, now_ns],
        )?;
        Ok(changed == 1)
    }

    /// Atomic admission commit (M6E hardening): persist the resolved
    /// applicability snapshot AND mark the job completed in ONE
    /// transaction, fenced on the admission claim token. Inside the
    /// transaction the out-of-order fence is re-evaluated: a newer
    /// completed job for the same device can never be superseded by
    /// this older in-flight admission — in that case the job is marked
    /// `superseded` and NO snapshot is written.
    ///
    /// Returns [`YangAdmissionCommit::ClaimLost`] when the claim was
    /// lost (job finished/cancelled/re-claimed concurrently); the
    /// transaction is rolled back so no authoritative snapshot can
    /// diverge from job state.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_yang_discovery_admission(
        &self,
        job_id: &str,
        device_key: &str,
        admission_token: &str,
        snapshot: &YangApplicabilitySnapshotRow,
        result_digest: &str,
        diagnostics_json: Option<&str>,
        now_ns: i64,
    ) -> Result<YangAdmissionCommit> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;

        // Recheck currency inside the commit: the newest COMPLETED job
        // for this device must not be overtaken by this older admission.
        let job_row_id: i64 = tx.query_row(
            "SELECT id FROM yang_discovery_jobs WHERE job_id = ?1",
            [job_id],
            |row| row.get(0),
        )?;
        let latest_completed: Option<i64> = match tx.query_row(
            "SELECT id FROM yang_discovery_jobs
             WHERE device_key = ?1 AND state = 'completed'
             ORDER BY id DESC LIMIT 1",
            [device_key],
            |row| row.get(0),
        ) {
            Ok(id) => Some(id),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(e).context("latest completed discovery job"),
        };
        if latest_completed.is_some_and(|latest| latest > job_row_id) {
            let changed = tx.execute(
                "UPDATE yang_discovery_jobs
                 SET state = 'superseded',
                     result_classification = 'superseded_by_newer_job',
                     reason_code = 'superseded_by_newer_job',
                     admission_token = NULL,
                     finished_at_ns = ?2,
                     updated_at_ns = ?2
                 WHERE job_id = ?1
                   AND state = 'admitting'
                   AND admission_token = ?3",
                params![job_id, now_ns, admission_token],
            )?;
            tx.commit()?;
            return Ok(if changed == 1 {
                YangAdmissionCommit::Superseded
            } else {
                YangAdmissionCommit::ClaimLost
            });
        }

        // Snapshot insert — identical column set to
        // save_yang_applicability_snapshot, inside THIS transaction.
        tx.execute(
            "INSERT INTO yang_applicability_snapshots (
                device_key, device_address, collector_id, schema_id,
                content_id, datastore, overall_status, outcome,
                result_json, capabilities_json, yang_library_json,
                evidence_fingerprint, observed_at_ns, evaluated_at_ns,
                error, created_at_ns, executor, observing_collector_id,
                discovery_job_id, collector_session_generation,
                authority_epoch, evidence_received_at_ns
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,
                       ?17,?18,?19,?20,?21,?22)",
            params![
                snapshot.device_key,
                snapshot.device_address,
                snapshot.collector_id,
                snapshot.schema_id,
                snapshot.content_id,
                snapshot.datastore,
                snapshot.overall_status,
                snapshot.outcome,
                snapshot.result_json,
                snapshot.capabilities_json,
                snapshot.yang_library_json,
                snapshot.evidence_fingerprint,
                snapshot.observed_at_ns,
                snapshot.evaluated_at_ns,
                snapshot.error,
                snapshot.created_at_ns,
                snapshot.executor,
                snapshot.observing_collector_id,
                snapshot.discovery_job_id,
                snapshot.collector_session_generation,
                snapshot.authority_epoch,
                snapshot.evidence_received_at_ns,
            ],
        )
        .context("insert yang applicability snapshot (admission commit)")?;
        let snapshot_id = tx.last_insert_rowid();
        tx.execute(
            "DELETE FROM yang_applicability_snapshots
             WHERE device_key = ?1 AND id NOT IN (
                 SELECT id FROM yang_applicability_snapshots
                 WHERE device_key = ?1
                 ORDER BY evaluated_at_ns DESC, id DESC
                 LIMIT ?2
             )",
            params![snapshot.device_key, YANG_APPLICABILITY_HISTORY],
        )
        .context("prune yang applicability history (admission commit)")?;

        let changed = tx.execute(
            "UPDATE yang_discovery_jobs
             SET state = 'completed',
                 result_classification = 'completed',
                 reason_code = NULL,
                 snapshot_id = ?2,
                 evidence_fingerprint = ?3,
                 result_digest = ?4,
                 diagnostics_json = COALESCE(?5, diagnostics_json),
                 admission_token = NULL,
                 finished_at_ns = ?6,
                 updated_at_ns = ?6
             WHERE job_id = ?1
               AND state = 'admitting'
               AND admission_token = ?7",
            params![
                job_id,
                snapshot_id,
                snapshot.evidence_fingerprint,
                result_digest,
                diagnostics_json,
                now_ns,
                admission_token,
            ],
        )?;
        if changed != 1 {
            // Claim lost mid-commit: roll back so the snapshot insert
            // cannot diverge from job state.
            drop(tx);
            return Ok(YangAdmissionCommit::ClaimLost);
        }
        tx.commit()?;
        Ok(YangAdmissionCommit::Completed { snapshot_id })
    }

    /// Terminal transition with result classification. Guarded: only a
    /// pending job may finish; an already-terminal job is never
    /// overwritten (idempotent / out-of-order safety).
    #[allow(clippy::too_many_arguments)]
    pub fn finish_yang_discovery_job(
        &self,
        job_id: &str,
        state: &str,
        result_classification: Option<&str>,
        reason_code: Option<&str>,
        snapshot_id: Option<i64>,
        evidence_fingerprint: Option<&str>,
        result_digest: Option<&str>,
        diagnostics_json: Option<&str>,
        now_ns: i64,
    ) -> Result<bool> {
        let db = self.db.lock().unwrap();
        let changed = db.execute(
            "UPDATE yang_discovery_jobs
             SET state = ?2,
                 result_classification = ?3,
                 reason_code = ?4,
                 snapshot_id = ?5,
                 evidence_fingerprint = ?6,
                 result_digest = COALESCE(?7, result_digest),
                 diagnostics_json = COALESCE(?8, diagnostics_json),
                 admission_token = NULL,
                 finished_at_ns = ?9,
                 updated_at_ns = ?9
             WHERE job_id = ?1
               AND state IN ('queued','dispatched','admitting')",
            params![
                job_id,
                state,
                result_classification,
                reason_code,
                snapshot_id,
                evidence_fingerprint,
                result_digest,
                diagnostics_json,
                now_ns,
            ],
        )?;
        Ok(changed == 1)
    }

    /// Id of the newest COMPLETED discovery job for a device — used to
    /// fence out-of-order results: an older job completing after a newer
    /// one must not supersede current evidence.
    pub fn latest_completed_yang_discovery_job_id(&self, device_key: &str) -> Result<Option<i64>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(
            "SELECT id FROM yang_discovery_jobs
             WHERE device_key = ?1 AND state = 'completed'
             ORDER BY id DESC LIMIT 1",
        )?;
        let mut rows = stmt.query([device_key])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get(0)?)),
            None => Ok(None),
        }
    }

    /// Bounded job history for one device (newest first).
    pub fn list_yang_discovery_jobs(
        &self,
        device_key: &str,
        limit: usize,
    ) -> Result<Vec<YangDiscoveryJobRow>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare(
            "SELECT id, job_id, device_key, device_address, collector_id,
                    datastore, operation, state, authority_epoch,
                    assignment_generation, collector_session_generation,
                    created_at_ns, deadline_ns, dispatched_at_ns,
                    finished_at_ns, attempt_count, result_classification,
                    reason_code, snapshot_id, evidence_fingerprint,
                    result_digest, diagnostics_json, created_by, updated_at_ns,
                    device_revision, admission_token
             FROM yang_discovery_jobs
             WHERE device_key = ?1
             ORDER BY id DESC LIMIT ?2",
        )?;
        let mut rows = stmt.query(params![device_key, limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(discovery_job_row(row)?);
        }
        Ok(out)
    }

    /// Restart reconciliation: expire every non-terminal job whose
    /// deadline passed, and cancel jobs whose recorded authority epoch
    /// no longer matches Core's current epoch. Returns counts.
    pub fn reconcile_yang_discovery_jobs_on_boot(
        &self,
        current_authority_epoch: i64,
        now_ns: i64,
    ) -> Result<(usize, usize)> {
        let db = self.db.lock().unwrap();
        let expired = db.execute(
            "UPDATE yang_discovery_jobs
             SET state = 'timed_out', reason_code = 'deadline_exceeded',
                 finished_at_ns = ?1, updated_at_ns = ?1
             WHERE state IN ('queued','dispatched','admitting') AND deadline_ns <= ?1",
            params![now_ns],
        )?;
        let stale = db.execute(
            "UPDATE yang_discovery_jobs
             SET state = 'stale_authority', reason_code = 'authority_epoch_superseded',
                 finished_at_ns = ?1, updated_at_ns = ?1
             WHERE state IN ('queued','dispatched','admitting')
               AND authority_epoch != ?2",
            params![now_ns, current_authority_epoch],
        )?;
        // Interrupted admissions are honest: the snapshot+completion
        // commit is one transaction, so a job still 'admitting' after a
        // restart provably persisted NO authoritative snapshot. Return
        // it to dispatchable state (session stamp cleared) so a fresh
        // authenticated poll can re-issue it inside the deadline —
        // never silently completed, never left wedged.
        let recovered = db.execute(
            "UPDATE yang_discovery_jobs
             SET state = 'dispatched', collector_session_generation = NULL,
                 admission_token = NULL, updated_at_ns = ?1
             WHERE state = 'admitting'",
            params![now_ns],
        )?;
        if recovered > 0 {
            tracing::info!(
                recovered,
                "recovered interrupted discovery admissions on boot"
            );
        }
        Ok((expired, stale))
    }
}

/// Durable M6C-2 schema-binding policy/approval row. `approved_plan_json`
/// and `policy_json` are audit payloads produced server-side; the runtime
/// authority remains the `devices.schema_binding_json` column.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SchemaBindingRecord {
    pub device_key: String,
    pub device_address: String,
    pub mode: String,
    pub policy_json: String,
    pub approved_plan_json: Option<String>,
    pub approval_revision: i64,
    pub approval_fingerprint: Option<String>,
    pub state: String,
    pub approved_by: Option<String>,
    pub approved_at_ns: Option<i64>,
    pub revoked_by: Option<String>,
    pub revoked_at_ns: Option<i64>,
    pub revoke_reason: Option<String>,
    pub created_at_ns: i64,
    pub updated_at_ns: i64,
}

fn schema_binding_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SchemaBindingRecord> {
    Ok(SchemaBindingRecord {
        device_key: row.get(0)?,
        device_address: row.get(1)?,
        mode: row.get(2)?,
        policy_json: row.get(3)?,
        approved_plan_json: row.get(4)?,
        approval_revision: row.get(5)?,
        approval_fingerprint: row.get(6)?,
        state: row.get(7)?,
        approved_by: row.get(8)?,
        approved_at_ns: row.get(9)?,
        revoked_by: row.get(10)?,
        revoked_at_ns: row.get(11)?,
        revoke_reason: row.get(12)?,
        created_at_ns: row.get(13)?,
        updated_at_ns: row.get(14)?,
    })
}

/// M6F-F durable per-device schema selection: which compiled bundle a
/// canonical device identity is bound to, who selected it and when.
/// Absence of a row means the device follows the globally active
/// catalogue (backward-compatible default).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct DeviceSchemaSelection {
    pub device_key: String,
    pub device_address: String,
    pub schema_id: String,
    /// "admin" (explicit operator selection) or "evidence"
    /// (deterministic evidence-assisted selection).
    pub selection_source: String,
    pub selected_by: Option<String>,
    pub note: Option<String>,
    /// Monotonic per-device selection epoch — bumped on every change so
    /// previews/approvals fenced on it fail closed.
    pub selection_revision: i64,
    pub created_at_ns: i64,
    pub updated_at_ns: i64,
}

fn device_schema_selection_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceSchemaSelection> {
    Ok(DeviceSchemaSelection {
        device_key: row.get(0)?,
        device_address: row.get(1)?,
        schema_id: row.get(2)?,
        selection_source: row.get(3)?,
        selected_by: row.get(4)?,
        note: row.get(5)?,
        selection_revision: row.get(6)?,
        created_at_ns: row.get(7)?,
        updated_at_ns: row.get(8)?,
    })
}

/// Optimistic-concurrency precondition failure for schema selection:
/// the caller's `expected_selection_revision` did not match the stored
/// `selection_revision` (0 when no selection exists) at transaction
/// time. Callers must surface this as a conflict, never retry silently.
#[derive(Clone, Debug)]
pub struct SelectionRevisionConflict {
    pub expected: i64,
    pub current: i64,
}

impl std::fmt::Display for SelectionRevisionConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "schema selection revision conflict: expected {}, current {}",
            self.expected, self.current
        )
    }
}

impl std::error::Error for SelectionRevisionConflict {}

/// One persisted M6C-1 applicability snapshot row. JSON payloads are
/// stored as TEXT; the typed decoding lives in `yang_applicability`.
#[derive(Clone, Debug)]
pub struct YangApplicabilitySnapshotRow {
    pub id: i64,
    pub device_key: String,
    pub device_address: String,
    pub collector_id: Option<String>,
    pub schema_id: Option<String>,
    pub content_id: Option<String>,
    pub datastore: Option<String>,
    pub overall_status: String,
    pub outcome: String,
    pub result_json: String,
    pub capabilities_json: Option<String>,
    pub yang_library_json: Option<String>,
    pub evidence_fingerprint: String,
    pub observed_at_ns: Option<i64>,
    pub evaluated_at_ns: i64,
    pub error: Option<String>,
    pub created_at_ns: i64,
    /// M6E-G evidence provenance: "core_direct" | "authenticated_collector"
    /// | "legacy_unknown" (pre-M6E rows). Never silently upgraded.
    pub executor: Option<String>,
    /// Authenticated collector identity that performed discovery
    /// (collector-origin evidence only — never the merely-assigned id).
    pub observing_collector_id: Option<String>,
    pub discovery_job_id: Option<String>,
    pub collector_session_generation: Option<i64>,
    pub authority_epoch: Option<i64>,
    /// Core receipt timestamp for collector-submitted evidence.
    pub evidence_received_at_ns: Option<i64>,
}

/// Outcome of the atomic discovery-admission commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum YangAdmissionCommit {
    /// Snapshot persisted and job completed in one transaction.
    Completed { snapshot_id: i64 },
    /// A newer completed job exists for the device — this admission was
    /// marked superseded and wrote no snapshot.
    Superseded,
    /// The admission claim was lost to a concurrent transition; nothing
    /// was persisted.
    ClaimLost,
}

/// Durable M6E remote-discovery job row. Contains NO credentials, tokens,
/// private keys or passwords — connection material stays in the secure
/// assignment-delivery path on the collector.
#[derive(Clone, Debug)]
pub struct YangDiscoveryJobRow {
    pub id: i64,
    pub job_id: String,
    pub device_key: String,
    pub device_address: String,
    pub collector_id: String,
    pub datastore: Option<String>,
    pub operation: String,
    pub state: String,
    pub authority_epoch: i64,
    pub assignment_generation: i64,
    pub collector_session_generation: Option<i64>,
    pub created_at_ns: i64,
    pub deadline_ns: i64,
    pub dispatched_at_ns: Option<i64>,
    pub finished_at_ns: Option<i64>,
    pub attempt_count: i64,
    pub result_classification: Option<String>,
    pub reason_code: Option<String>,
    pub snapshot_id: Option<i64>,
    pub evidence_fingerprint: Option<String>,
    /// sha256 over the canonical submitted evidence — idempotent
    /// duplicate detection without storing the payload twice.
    pub result_digest: Option<String>,
    pub diagnostics_json: Option<String>,
    pub created_by: Option<String>,
    pub updated_at_ns: i64,
    /// Device configuration revision (`TargetConfig.updated_at_ns`) the
    /// job was dispatched against. Evidence admitted for a job whose
    /// recorded revision no longer matches the live device config is
    /// rejected — it may have been gathered with obsolete connection
    /// settings (M6E hardening).
    pub device_revision: i64,
    /// Single-winner admission claim token (M6E hardening). Set while
    /// state='admitting'; the commit is fenced on it so exactly one
    /// submission can persist the authoritative snapshot.
    pub admission_claim: Option<String>,
}

/// Bounded per-device snapshot history retained in SQLite.
pub const YANG_APPLICABILITY_HISTORY: i64 = 16;
/// Bounded retained discovery-job history (diagnostics only).
pub const YANG_DISCOVERY_JOB_HISTORY: i64 = 512;
/// Maximum pending (non-terminal) discovery jobs per collector.
pub const YANG_DISCOVERY_MAX_ACTIVE_PER_COLLECTOR: i64 = 8;
/// Maximum pending discovery jobs per device (dedup bound).
pub const YANG_DISCOVERY_MAX_ACTIVE_PER_DEVICE: i64 = 2;
/// Global bound on the queued+dispatched job set.
pub const YANG_DISCOVERY_MAX_ACTIVE_TOTAL: i64 = 256;
/// Default job deadline (ns) — discovery is a bounded control-plane op.
pub const YANG_DISCOVERY_DEFAULT_DEADLINE_NS: i64 = 120 * 1_000_000_000;
/// Hard cap on a single job deadline.
pub const YANG_DISCOVERY_MAX_DEADLINE_NS: i64 = 600 * 1_000_000_000;
/// Maximum serialized evidence payload per direction (bytes).
pub const YANG_DISCOVERY_MAX_EVIDENCE_BYTES: usize = 4 * 1024 * 1024;

/// Upper bound on one serialized `YangDiscoveryResult` gRPC message:
/// both evidence payloads at their individual caps plus diagnostics
/// and scalar fields. tonic's default 4 MiB decode limit would reject
/// legitimate maximum-size submissions before admission bounds run.
pub const YANG_DISCOVERY_MAX_RESULT_MESSAGE_BYTES: usize =
    2 * YANG_DISCOVERY_MAX_EVIDENCE_BYTES + 1024 * 1024;
/// Maximum diagnostics entries retained per job.
pub const YANG_DISCOVERY_MAX_DIAGNOSTICS: usize = 64;
/// Maximum jobs returned by one collector poll.
pub const YANG_DISCOVERY_MAX_POLL_BATCH: usize = 8;

const SNAPSHOT_COLS: &str = "id, device_key, device_address, collector_id, schema_id,
        content_id, datastore, overall_status, outcome,
        result_json, capabilities_json, yang_library_json,
        evidence_fingerprint, observed_at_ns, evaluated_at_ns,
        error, created_at_ns, executor, observing_collector_id,
        discovery_job_id, collector_session_generation, authority_epoch,
        evidence_received_at_ns";

fn snapshot_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<YangApplicabilitySnapshotRow> {
    Ok(YangApplicabilitySnapshotRow {
        id: row.get(0)?,
        device_key: row.get(1)?,
        device_address: row.get(2)?,
        collector_id: row.get(3)?,
        schema_id: row.get(4)?,
        content_id: row.get(5)?,
        datastore: row.get(6)?,
        overall_status: row.get(7)?,
        outcome: row.get(8)?,
        result_json: row.get(9)?,
        capabilities_json: row.get(10)?,
        yang_library_json: row.get(11)?,
        evidence_fingerprint: row.get(12)?,
        observed_at_ns: row.get(13)?,
        evaluated_at_ns: row.get(14)?,
        error: row.get(15)?,
        created_at_ns: row.get(16)?,
        executor: row.get(17)?,
        observing_collector_id: row.get(18)?,
        discovery_job_id: row.get(19)?,
        collector_session_generation: row.get(20)?,
        authority_epoch: row.get(21)?,
        evidence_received_at_ns: row.get(22)?,
    })
}

fn discovery_job_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<YangDiscoveryJobRow> {
    Ok(YangDiscoveryJobRow {
        id: row.get(0)?,
        job_id: row.get(1)?,
        device_key: row.get(2)?,
        device_address: row.get(3)?,
        collector_id: row.get(4)?,
        datastore: row.get(5)?,
        operation: row.get(6)?,
        state: row.get(7)?,
        authority_epoch: row.get(8)?,
        assignment_generation: row.get(9)?,
        collector_session_generation: row.get(10)?,
        created_at_ns: row.get(11)?,
        deadline_ns: row.get(12)?,
        dispatched_at_ns: row.get(13)?,
        finished_at_ns: row.get(14)?,
        attempt_count: row.get(15)?,
        result_classification: row.get(16)?,
        reason_code: row.get(17)?,
        snapshot_id: row.get(18)?,
        evidence_fingerprint: row.get(19)?,
        result_digest: row.get(20)?,
        diagnostics_json: row.get(21)?,
        created_by: row.get(22)?,
        updated_at_ns: row.get(23)?,
        device_revision: row.get(24)?,
        admission_claim: row.get(25)?,
    })
}

fn audit_row(
    db: &Connection,
    table: &str,
    operation: &str,
    key: &str,
    actor: &str,
    action: &str,
    old: Option<&str>,
    new: Option<&str>,
) -> Result<()> {
    let now = now_ns();
    db.execute(
        "INSERT INTO audit_log (table_name, operation, record_key, actor, action, timestamp_ns, old_value, new_value) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![table, operation, key, actor, action, now, old, new],
    )?;
    Ok(())
}

fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

fn provenance_str(p: crate::telemetry_identity::BindingProvenance) -> &'static str {
    use crate::telemetry_identity::BindingProvenance::*;
    match p {
        OperatorProvisioned => "operator_provisioned",
        InventoryImport => "inventory_import",
        Migration => "migration",
    }
}

fn provenance_from_str(s: &str) -> crate::telemetry_identity::BindingProvenance {
    use crate::telemetry_identity::BindingProvenance::*;
    match s {
        "inventory_import" => InventoryImport,
        "migration" => Migration,
        _ => OperatorProvisioned,
    }
}

fn status_str(s: crate::telemetry_identity::BindingStatus) -> &'static str {
    use crate::telemetry_identity::BindingStatus::*;
    match s {
        Active => "active",
        Revoked => "revoked",
    }
}

fn status_from_str(s: &str) -> crate::telemetry_identity::BindingStatus {
    use crate::telemetry_identity::BindingStatus::*;
    match s {
        "revoked" => Revoked,
        _ => Active,
    }
}

fn binding_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::telemetry_identity::TrustedBinding> {
    let domain: Option<i64> = row.get(8)?;
    Ok(crate::telemetry_identity::TrustedBinding {
        binding_id: row.get(0)?,
        scope: row.get(1)?,
        protocol: row.get(2)?,
        exporter_id: row.get(3)?,
        device_id: row.get(4)?,
        match_transport: row.get(5)?,
        match_reported_identity: row.get(6)?,
        match_exporter_claim: row.get(7)?,
        match_observation_domain: domain.map(|d| d as u32),
        match_ingress_credential: row.get(9)?,
        provenance: provenance_from_str(&row.get::<_, String>(10)?),
        status: status_from_str(&row.get::<_, String>(11)?),
        created_at_ns: row.get(12)?,
        updated_at_ns: row.get(13)?,
        created_by: row.get(14)?,
        updated_by: row.get(15)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TargetConfig;

    /// The devices-table shape as of schema v5 (v1 columns; the v2 ALTERs
    /// all targeted columns v1 already created, so they were no-ops).
    const DEVICES_V5_DDL: &str = r#"
        CREATE TABLE devices (
            address TEXT PRIMARY KEY,
            enabled INTEGER DEFAULT 1,
            hostname TEXT,
            tls_domain TEXT,
            vendor TEXT,
            credential_alias TEXT,
            username_env TEXT,
            role TEXT,
            site TEXT,
            collector_id TEXT,
            username TEXT,
            password TEXT,
            password_env TEXT,
            ca_cert TEXT,
            paths TEXT,
            optional INTEGER DEFAULT 0,
            created_at_ns INTEGER,
            updated_at_ns INTEGER,
            created_by TEXT,
            updated_by TEXT,
            last_operator_action TEXT
        );

        CREATE TABLE audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            table_name TEXT,
            operation TEXT,
            record_key TEXT,
            actor TEXT,
            action TEXT,
            timestamp_ns INTEGER,
            old_value TEXT,
            new_value TEXT
        );
    "#;

    fn v6_extra_columns() -> &'static str {
        ", external_id TEXT, inventory_only INTEGER DEFAULT 0, \
         selected_paths TEXT, extra_ips TEXT"
    }

    fn seed_device_row(conn: &Connection, address: &str) {
        conn.execute(
            "INSERT INTO devices (address, enabled, paths, optional, created_at_ns, \
             updated_at_ns, created_by, updated_by, last_operator_action) \
             VALUES (?1, 1, '[]', 0, 1, 2, 'seed', 'seed', 'seed')",
            params![address],
        )
        .expect("seed device row");
    }

    fn open_at(dir: &tempfile::TempDir) -> Result<SqliteStore> {
        SqliteStore::open_file(&dir.path().join(DB_FILE))
    }

    fn observation_receipt(id: &str, sequence: u64, digest: &str) -> NewObservationReceipt {
        NewObservationReceipt {
            observation_id: id.to_string(),
            observation_class: crate::observation::CLASS_INTERFACE_OPER_STATE.to_string(),
            collector_id: "collector-a".to_string(),
            collector_epoch: "epoch-a".to_string(),
            collector_sequence: sequence,
            target_address: "192.0.2.1:57400".to_string(),
            device_identity: "inventory:device:1".to_string(),
            scope: "scope-a".to_string(),
            interface_name: "ethernet-1/1".to_string(),
            plan_id: "plan".to_string(),
            session_id: "session".to_string(),
            oper_state: Some("down".to_string()),
            is_delete: false,
            lifecycle: "baseline_observation".to_string(),
            event_time_ns: 10,
            event_time_quality: "source_reported_unverified".to_string(),
            collector_received_at_ns: 11,
            core_received_at_ns: 12,
            payload_sha256: digest.to_string(),
            evidence_sha256: format!("evidence-{digest}"),
            authority_epoch: 0,
            authority_instance: 0,
            collector_session_generation: 0,
            execution_generation: 0,
            historical_only: false,
            value_json: "{\"oper-state\":\"down\"}".to_string(),
            record_proto: format!("proto-{id}-{digest}").into_bytes(),
        }
    }

    #[test]
    fn observation_receipt_identity_is_idempotent_and_conflict_is_not_overwritten() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        let original = observation_receipt("obs-1", 1, "digest-a");

        assert!(matches!(
            store
                .admit_observation_receipt(&original, 10, 1_000_000)
                .expect("insert"),
            ObservationReceiptAdmission::DurablyAccepted { .. }
        ));
        assert_eq!(
            store
                .admit_observation_receipt(&original, 10, 1_000_000)
                .expect("duplicate"),
            ObservationReceiptAdmission::DuplicateAlreadyDurable
        );
        assert_eq!(store.count_observation_receipts().expect("count"), 1);

        let contradictory = observation_receipt("obs-1", 1, "digest-b");
        assert_eq!(
            store
                .admit_observation_receipt(&contradictory, 10, 1_000_000)
                .expect("conflict"),
            ObservationReceiptAdmission::Conflict
        );
        assert_eq!(store.count_observation_receipts().expect("count"), 1);
        let replay = store
            .observation_receipts_for_replay(10, 1024 * 1024, 0)
            .expect("replay");
        assert_eq!(replay.len(), 1);
        assert_eq!(replay[0].record_proto, original.record_proto);
        assert_eq!(
            store
                .latest_interface_receipt_state("inventory:device:1", "scope-a", "ethernet-1/1")
                .expect("latest"),
            Some("down".to_string())
        );
    }

    #[test]
    fn observation_receipt_survives_store_reopen_and_remains_idempotent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let original = observation_receipt("obs-restart", 7, "digest-restart");
        {
            let store = open_at(&dir).expect("open");
            assert!(matches!(
                store
                    .admit_observation_receipt(&original, 10, 1_000_000)
                    .expect("insert"),
                ObservationReceiptAdmission::DurablyAccepted { .. }
            ));
        }

        // Reopening the same SQLite file is the controlled restart boundary:
        // durable receipt identity/content must survive even though no core
        // acknowledgement or projection completion is implied by the row.
        let reopened = open_at(&dir).expect("reopen");
        let replay = reopened
            .observation_receipts_for_replay(10, 1024 * 1024, 0)
            .expect("replay");
        assert_eq!(replay.len(), 1);
        assert_eq!(replay[0].observation_id, "obs-restart");
        assert_eq!(replay[0].record_proto, original.record_proto);
        assert_eq!(
            reopened
                .admit_observation_receipt(&original, 10, 1_000_000)
                .expect("duplicate after reopen"),
            ObservationReceiptAdmission::DuplicateAlreadyDurable
        );
        assert_eq!(reopened.count_observation_receipts().expect("count"), 1);
    }

    #[test]
    fn observation_receipt_replay_is_in_durable_admission_order() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        store
            .admit_observation_receipt(&observation_receipt("obs-2", 2, "digest-2"), 10, 1_000_000)
            .expect("insert 2");
        store
            .admit_observation_receipt(&observation_receipt("obs-1", 1, "digest-1"), 10, 1_000_000)
            .expect("insert 1");
        let replay = store
            .observation_receipts_for_replay(10, 1024 * 1024, 0)
            .expect("replay");
        assert_eq!(replay.len(), 2);
        assert_eq!(replay[0].observation_id, "obs-2");
        assert_eq!(replay[1].observation_id, "obs-1");
    }

    #[test]
    fn atomic_admission_preserves_delayed_stale_evidence_without_making_it_current() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        let mut newer = observation_receipt("obs-newer", 103, "digest-newer");
        newer.oper_state = Some("up".to_string());
        assert!(matches!(
            store
                .admit_observation_receipt(&newer, 10, 1_000_000)
                .expect("newer admission"),
            ObservationReceiptAdmission::DurablyAccepted {
                stale_for_current_projection: false,
                ..
            }
        ));

        let mut delayed = observation_receipt("obs-delayed", 102, "digest-delayed");
        delayed.oper_state = Some("down".to_string());
        match store
            .admit_observation_receipt(&delayed, 10, 1_000_000)
            .expect("delayed admission")
        {
            ObservationReceiptAdmission::DurablyAccepted {
                lifecycle,
                stale_for_current_projection,
                ..
            } => {
                assert!(stale_for_current_projection);
                assert_eq!(lifecycle, "stale_evidence");
            }
            other => panic!("delayed valid historical evidence must be retained, got {other:?}"),
        }
        assert_eq!(store.count_observation_receipts().expect("count"), 2);
        assert_eq!(
            store
                .observation_receipt_lifecycle("obs-delayed")
                .expect("lifecycle"),
            Some("stale_evidence".to_string())
        );
        // The latest current-state qualification remains the newer position;
        // the delayed row is historical evidence rather than terminal loss.
        assert_eq!(
            store
                .latest_interface_receipt_position("inventory:device:1", "scope-a", "ethernet-1/1")
                .expect("latest position"),
            Some(("epoch-a".to_string(), 103))
        );
    }

    #[test]
    fn changed_immutable_evidence_with_same_identity_is_conflict_not_duplicate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        let original = observation_receipt("obs-immutable", 1, "digest-same");
        assert!(matches!(
            store
                .admit_observation_receipt(&original, 10, 1_000_000)
                .expect("original"),
            ObservationReceiptAdmission::DurablyAccepted { .. }
        ));
        let mut changed_timing = original.clone();
        changed_timing.evidence_sha256 = "evidence-changed-event-time".to_string();
        assert_eq!(
            store
                .admit_observation_receipt(&changed_timing, 10, 1_000_000)
                .expect("changed retry"),
            ObservationReceiptAdmission::Conflict
        );
        assert_eq!(store.count_observation_receipts().expect("count"), 1);
    }

    #[test]
    fn authority_generation_orders_collector_replacement_before_transport_epoch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        let mut old_collector = observation_receipt("obs-old-authority", 9, "digest-old");
        old_collector.authority_epoch = 1;
        old_collector.authority_instance = 1;
        old_collector.collector_epoch = "zz-future-skewed".to_string();
        old_collector.oper_state = Some("up".to_string());
        assert!(matches!(
            store
                .admit_observation_receipt(&old_collector, 10, 1_000_000)
                .expect("old authority"),
            ObservationReceiptAdmission::DurablyAccepted { .. }
        ));

        let mut new_collector = observation_receipt("obs-new-authority", 1, "digest-new");
        new_collector.authority_epoch = 1;
        new_collector.authority_instance = 2;
        new_collector.collector_id = "collector-b".to_string();
        new_collector.collector_epoch = "aa-correct-clock".to_string();
        new_collector.session_id = "session-replacement".to_string();
        new_collector.oper_state = Some("down".to_string());
        match store
            .admit_observation_receipt(&new_collector, 10, 1_000_000)
            .expect("new authority")
        {
            ObservationReceiptAdmission::DurablyAccepted {
                lifecycle,
                stale_for_current_projection,
                ..
            } => {
                assert!(!stale_for_current_projection);
                assert_eq!(lifecycle, "reconnect_baseline");
            }
            other => {
                panic!("new authority must not be fenced by old collector clock, got {other:?}")
            }
        }
        assert_eq!(
            store
                .latest_interface_receipt_position("inventory:device:1", "scope-a", "ethernet-1/1")
                .expect("latest position"),
            Some(("aa-correct-clock".to_string(), 1))
        );
    }

    #[test]
    fn delayed_stale_sequence_does_not_redefine_lifecycle_predecessor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        for (id, seq, state) in [("obs-101", 101, "up"), ("obs-103", 103, "up")] {
            let mut rec = observation_receipt(id, seq, id);
            rec.oper_state = Some(state.to_string());
            store
                .admit_observation_receipt(&rec, 10, 1_000_000)
                .expect("initial admission");
        }
        let mut late = observation_receipt("obs-102", 102, "digest-late");
        late.oper_state = Some("down".to_string());
        match store
            .admit_observation_receipt(&late, 10, 1_000_000)
            .expect("late admission")
        {
            ObservationReceiptAdmission::DurablyAccepted { lifecycle, .. } => {
                assert_eq!(lifecycle, "stale_evidence")
            }
            other => panic!("late row must be retained as stale evidence, got {other:?}"),
        }
        let mut next = observation_receipt("obs-104", 104, "digest-next");
        next.oper_state = Some("up".to_string());
        match store
            .admit_observation_receipt(&next, 10, 1_000_000)
            .expect("next admission")
        {
            ObservationReceiptAdmission::DurablyAccepted { lifecycle, .. } => {
                assert_eq!(
                    lifecycle, "repeated_equivalent_observation",
                    "late sequence 102 must not become the continuous predecessor of 104"
                )
            }
            other => panic!("sequence 104 admission failed: {other:?}"),
        }
    }

    #[test]
    fn withdrawal_breaks_positive_state_continuity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        let mut up = observation_receipt("obs-up", 1, "digest-up");
        up.oper_state = Some("up".to_string());
        store
            .admit_observation_receipt(&up, 10, 1_000_000)
            .expect("up");
        let mut withdrawal = observation_receipt("obs-withdraw", 2, "digest-withdraw");
        withdrawal.oper_state = None;
        withdrawal.is_delete = true;
        store
            .admit_observation_receipt(&withdrawal, 10, 1_000_000)
            .expect("withdrawal");
        let mut down = observation_receipt("obs-down-after-withdrawal", 3, "digest-down");
        down.oper_state = Some("down".to_string());
        match store
            .admit_observation_receipt(&down, 10, 1_000_000)
            .expect("down")
        {
            ObservationReceiptAdmission::DurablyAccepted { lifecycle, .. } => {
                assert_eq!(lifecycle, "unknown_interval")
            }
            other => panic!("down after withdrawal failed: {other:?}"),
        }
    }

    #[test]
    fn lifecycle_classification_covers_required_transition_boundaries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        let cases = [
            (
                "obs-first-down",
                1,
                Some("down"),
                false,
                "baseline_observation",
            ),
            ("obs-up", 2, Some("up"), false, "observed_transition"),
            ("obs-down", 3, Some("down"), false, "observed_transition"),
            (
                "obs-down-repeat",
                4,
                Some("down"),
                false,
                "repeated_equivalent_observation",
            ),
            ("obs-unknown", 5, Some("unknown"), false, "unknown_interval"),
            (
                "obs-up-after-unknown",
                6,
                Some("up"),
                false,
                "unknown_interval",
            ),
            ("obs-withdrawal", 7, None, true, "withdrawal"),
            (
                "obs-down-after-withdrawal",
                8,
                Some("down"),
                false,
                "unknown_interval",
            ),
        ];
        for (id, sequence, state, delete, expected) in cases {
            let mut rec = observation_receipt(id, sequence, id);
            rec.oper_state = state.map(str::to_string);
            rec.is_delete = delete;
            match store
                .admit_observation_receipt(&rec, 20, 1_000_000)
                .expect("admission")
            {
                ObservationReceiptAdmission::DurablyAccepted { lifecycle, .. } => {
                    assert_eq!(lifecycle, expected, "{id}")
                }
                other => panic!("{id} admission failed: {other:?}"),
            }
        }

        let mut reconnect = observation_receipt("obs-reconnect", 9, "digest-reconnect");
        reconnect.session_id = "session-reconnected".to_string();
        reconnect.oper_state = Some("down".to_string());
        match store
            .admit_observation_receipt(&reconnect, 20, 1_000_000)
            .expect("reconnect admission")
        {
            ObservationReceiptAdmission::DurablyAccepted { lifecycle, .. } => {
                assert_eq!(lifecycle, "reconnect_baseline")
            }
            other => panic!("reconnect admission failed: {other:?}"),
        }
    }

    #[test]
    fn observation_receipt_positions_outside_signed_storage_range_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        let mut rec = observation_receipt("obs-range", 1, "digest-range");
        rec.collector_sequence = i64::MAX as u64 + 1;
        let error = store
            .admit_observation_receipt(&rec, 10, 1_000_000)
            .expect_err("out-of-range sequence must fail closed");
        assert!(
            error.to_string().contains("signed integer range"),
            "{error:#}"
        );
        assert_eq!(store.count_observation_receipts().expect("count"), 0);
    }

    #[test]
    fn replay_input_enforces_count_and_byte_budget_and_wraps_fairly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        for (id, sequence) in [("obs-r1", 1), ("obs-r2", 2), ("obs-r3", 3)] {
            let mut rec = observation_receipt(id, sequence, id);
            rec.record_proto = vec![b'x'; 32 + sequence as usize];
            store
                .admit_observation_receipt(&rec, 10, 1_000_000)
                .expect("insert");
        }
        assert_eq!(
            store
                .observation_receipts_for_replay(2, 1024, 0)
                .expect("count page")
                .len(),
            2,
            "row-count page bound must be enforced"
        );
        let byte_page = store
            .observation_receipts_for_replay(10, 70, 0)
            .expect("byte page");
        assert_eq!(
            byte_page.len(),
            2,
            "33+34 bytes fit; adding the third 35-byte row exceeds 70"
        );
        let first_pk = byte_page[0].receipt_pk;
        let wrapped = store
            .observation_receipts_for_replay(10, 1024, first_pk + 2)
            .expect("wrapped page");
        assert_eq!(
            wrapped[0].observation_id, "obs-r1",
            "cursor wrap must remain fair"
        );
    }

    #[test]
    fn projection_retry_budget_becomes_explicitly_permanent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        store
            .admit_observation_receipt(
                &observation_receipt("obs-retry", 1, "digest"),
                10,
                1_000_000,
            )
            .expect("insert");
        for _ in 0..7 {
            assert!(
                store
                    .mark_observation_projection("obs-retry", "projection_failed", "retryable")
                    .expect("mark failure")
            );
            assert_eq!(
                store
                    .observation_receipts_for_replay(10, 1024, 0)
                    .expect("still replayable")
                    .len(),
                1
            );
        }
        assert!(
            store
                .mark_observation_projection("obs-retry", "projection_failed", "retryable")
                .expect("final failure")
        );
        assert!(
            store
                .observation_receipts_for_replay(10, 1024, 0)
                .expect("terminal replay page")
                .is_empty(),
            "retry budget exhaustion must end repeated recovery work"
        );
        assert_eq!(
            store
                .count_pending_observation_projection()
                .expect("pending"),
            0,
            "permanent unresolved evidence is retained but is not pending recovery work"
        );
    }

    #[test]
    fn authority_suppression_retry_budget_is_bounded_without_destroying_evidence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        store
            .admit_observation_receipt(
                &observation_receipt("obs-suppressed", 1, "digest"),
                10,
                1_000_000,
            )
            .expect("insert");
        for _ in 0..8 {
            assert!(
                store
                    .mark_observation_projection(
                        "obs-suppressed",
                        "authority_suppressed",
                        "assignment unavailable"
                    )
                    .expect("mark suppression")
            );
        }
        assert!(
            store
                .observation_receipts_for_replay(10, 1024, 0)
                .expect("replay page")
                .is_empty(),
            "persistent authority suppression must not cause unbounded retry work"
        );
        assert_eq!(
            store
                .count_pending_observation_projection()
                .expect("pending"),
            0
        );
        assert_eq!(
            store.count_observation_receipts().expect("count"),
            1,
            "suppressed evidence remains durably retained even after automatic recovery stops"
        );

        // Automatic reconsideration deliberately ends at the budget. Recovery
        // after authority restoration is an explicit operator requeue of the
        // retained row, which starts one fresh bounded replay cycle rather
        // than silently retrying forever.
        assert!(
            store
                .requeue_authority_suppressed_observation_projection("obs-suppressed")
                .expect("operator requeue")
        );
        assert_eq!(
            store
                .observation_receipts_for_replay(10, 1024, 0)
                .expect("requeued replay page")
                .len(),
            1
        );
        assert_eq!(
            store
                .count_pending_observation_projection()
                .expect("pending after requeue"),
            1
        );
    }

    #[test]
    fn atomic_admission_enforces_quota_and_position_conflict_without_overwrite() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        let first = observation_receipt("obs-quota-1", 1, "digest-1");
        assert!(matches!(
            store
                .admit_observation_receipt(&first, 1, 1_000_000)
                .expect("first"),
            ObservationReceiptAdmission::DurablyAccepted { .. }
        ));
        assert_eq!(
            store
                .admit_observation_receipt(&first, 1, 1_000_000)
                .expect("duplicate"),
            ObservationReceiptAdmission::DuplicateAlreadyDurable,
            "an exact retry remains cheap even when the positive journal is full"
        );

        let second = observation_receipt("obs-quota-2", 2, "digest-2");
        assert_eq!(
            store
                .admit_observation_receipt(&second, 1, 1_000_000)
                .expect("quota"),
            ObservationReceiptAdmission::QuotaExhausted
        );

        let mut same_position = observation_receipt("obs-position-conflict", 1, "digest-x");
        same_position.observation_id = "obs-position-conflict".to_string();
        assert_eq!(
            store
                .admit_observation_receipt(&same_position, 10, 1_000_000)
                .expect("position conflict"),
            ObservationReceiptAdmission::Conflict
        );
        assert_eq!(store.count_observation_receipts().expect("count"), 1);
    }

    #[test]
    fn concurrent_atomic_admissions_cannot_exceed_row_quota() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = std::sync::Arc::new(open_at(&dir).expect("open"));
        let mut handles = Vec::new();
        for worker in 0..4_u64 {
            let store = std::sync::Arc::clone(&store);
            handles.push(std::thread::spawn(move || {
                let mut accepted = 0_u64;
                for i in 0..10_u64 {
                    let n = worker * 10 + i;
                    let record = observation_receipt(
                        &format!("obs-concurrent-{n}"),
                        n + 1,
                        &format!("digest-{n}"),
                    );
                    if matches!(
                        store
                            .admit_observation_receipt(&record, 10, 1_000_000)
                            .expect("admission"),
                        ObservationReceiptAdmission::DurablyAccepted { .. }
                    ) {
                        accepted += 1;
                    }
                }
                accepted
            }));
        }
        let accepted: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(accepted, 10);
        assert_eq!(store.count_observation_receipts().expect("count"), 10);
    }

    #[test]
    fn atomic_rejection_admission_is_bounded_and_duplicate_retry_is_cheap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        assert!(
            store
                .admit_observation_rejection(
                    "rej-1",
                    Some("obs-rej-1"),
                    crate::observation::CLASS_INTERFACE_OPER_STATE,
                    "collector-a",
                    Some("00000000000000000001"),
                    Some(1),
                    Some("192.0.2.1:57400"),
                    Some("ethernet-1/1"),
                    "test rejection",
                    b"payload-1",
                    1,
                    1_000,
                )
                .expect("first rejection")
        );
        assert!(
            store
                .admit_observation_rejection(
                    "rej-1",
                    Some("obs-rej-1"),
                    crate::observation::CLASS_INTERFACE_OPER_STATE,
                    "collector-a",
                    Some("00000000000000000001"),
                    Some(1),
                    Some("192.0.2.1:57400"),
                    Some("ethernet-1/1"),
                    "test rejection",
                    b"payload-1",
                    1,
                    1_000,
                )
                .expect("duplicate rejection"),
            "exact retry remains durable even at the full row bound"
        );
        assert!(
            !store
                .admit_observation_rejection(
                    "rej-2",
                    Some("obs-rej-2"),
                    crate::observation::CLASS_INTERFACE_OPER_STATE,
                    "collector-a",
                    Some("00000000000000000001"),
                    Some(2),
                    Some("192.0.2.1:57400"),
                    Some("ethernet-1/1"),
                    "test rejection",
                    b"payload-2",
                    1,
                    1_000,
                )
                .expect("quota rejection")
        );
        assert_eq!(store.count_observation_rejections().expect("count"), 1);
    }

    #[test]
    fn projection_completion_controls_replay_eligibility() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        for (sequence, id) in ["obs-projected", "obs-failed", "obs-untracked"]
            .into_iter()
            .enumerate()
        {
            store
                .admit_observation_receipt(
                    &observation_receipt(id, sequence as u64 + 1, "digest"),
                    10,
                    1_000_000,
                )
                .expect("insert");
        }
        store
            .mark_observation_projection("obs-projected", "projected", "")
            .expect("mark projected");
        store
            .mark_observation_projection("obs-failed", "projection_failed", "write failed")
            .expect("mark failed");
        let replay_ids: Vec<_> = store
            .observation_receipts_for_replay(10, 1024 * 1024, 0)
            .expect("replay")
            .into_iter()
            .map(|row| row.observation_id)
            .collect();
        assert_eq!(replay_ids, vec!["obs-failed", "obs-untracked"]);
        assert_eq!(
            store.count_pending_observation_projection().expect("count"),
            2
        );
        assert!(
            store
                .mark_observation_projection("obs-failed", "bogus", "")
                .is_err()
        );
    }

    #[test]
    fn fresh_database_reaches_v8_with_inventory_columns_and_index() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        assert_eq!(
            store.schema_version().expect("version"),
            CURRENT_SCHEMA_VERSION
        );

        let db = store.db.lock().unwrap();
        let mut stmt = db
            .prepare("PRAGMA table_info(devices)")
            .expect("table_info");
        let cols: std::collections::HashSet<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .expect("query")
            .collect::<std::result::Result<_, _>>()
            .expect("collect");
        for col in [
            "external_id",
            "inventory_only",
            "selected_paths",
            "extra_ips",
            "inventory_platform",
            "inventory_status",
            "inventory_tenant",
            "acquisition",
            "security",
            "client_cert",
            "client_key",
            "schema_binding_json",
            "software_build",
        ] {
            assert!(cols.contains(col), "missing column {col}");
        }
        let index_count: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' \
                 AND name='idx_devices_external_id'",
                [],
                |r| r.get(0),
            )
            .expect("index query");
        assert_eq!(index_count, 1, "external_id unique index must exist");
    }

    #[test]
    fn v5_database_upgrades_to_v8_preserving_rows_and_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join(DB_FILE);
        {
            let conn = Connection::open(&db_path).expect("open raw");
            conn.execute_batch(DEVICES_V5_DDL).expect("v5 ddl");
            conn.execute(
                "INSERT INTO devices (address, enabled, hostname, vendor, role, site, \
                 paths, created_at_ns, updated_at_ns, created_by, updated_by, \
                 last_operator_action) \
                 VALUES ('10.0.0.1', 1, 'r1', 'arista', 'router', 'dc1', \
                 '[\"/interfaces\"]', 5, 6, 'seed', 'seed', 'seed')",
                [],
            )
            .expect("seed v5 row");
            conn.execute("PRAGMA user_version=5", []).expect("set v5");
        }

        let store = SqliteStore::open_file(&db_path).expect("migrate v5->v8");
        assert_eq!(
            store.schema_version().expect("version"),
            CURRENT_SCHEMA_VERSION
        );

        let devices = store.list_devices().expect("list");
        assert_eq!(devices.len(), 1);
        let d = &devices[0];
        assert_eq!(d.address, "10.0.0.1");
        assert_eq!(d.hostname.as_deref(), Some("r1"));
        assert_eq!(d.vendor.as_deref(), Some("arista"));
        assert_eq!(d.paths, vec!["/interfaces".to_string()]);
        assert_eq!(d.external_id, None);
        assert!(!d.inventory_only);
        assert!(d.selected_paths.is_empty());
        assert!(d.extra_ips.is_empty());
        // v8 columns default to legacy inference / automatic acquisition.
        assert_eq!(d.security, None);
        assert_eq!(d.acquisition, crate::config::AcquisitionMode::Automatic);
        assert!(d.client_cert.is_none());
        assert!(d.client_key.is_none());
        assert_eq!(d.software_build, None);

        // selected_paths / extra_ips round-trip through upsert+read.
        let mut updated = d.clone();
        updated.selected_paths = vec![crate::config::SelectedSubscriptionPath {
            path: "/interfaces".to_string(),
            ..Default::default()
        }];
        updated.extra_ips = vec!["10.0.0.9".to_string()];
        updated.software_build = Some("example.test/frr@sha256:abc".to_string());
        store
            .upsert_device(&updated, "test", "roundtrip")
            .expect("upsert");
        let reread = store.get_device("10.0.0.1").expect("get").expect("some");
        assert_eq!(reread.selected_paths.len(), 1);
        assert_eq!(reread.selected_paths[0].path, "/interfaces");
        assert_eq!(reread.extra_ips, vec!["10.0.0.9".to_string()]);
        assert_eq!(reread.hostname.as_deref(), Some("r1"));
        assert_eq!(
            reread.software_build.as_deref(),
            Some("example.test/frr@sha256:abc")
        );
    }

    #[test]
    fn partial_v6_columns_are_tolerated_but_verified() {
        // Simulate a crashed v6 migration: external_id exists, the other
        // v6 columns and all v7 columns do not, user_version still 5.
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join(DB_FILE);
        {
            let conn = Connection::open(&db_path).expect("open raw");
            conn.execute_batch(DEVICES_V5_DDL).expect("v5 ddl");
            conn.execute_batch("ALTER TABLE devices ADD COLUMN external_id TEXT")
                .expect("partial column");
            seed_device_row(&conn, "10.0.0.2");
            conn.execute("PRAGMA user_version=5", []).expect("set v5");
        }

        let store = SqliteStore::open_file(&db_path).expect("migrate partial v6");
        assert_eq!(
            store.schema_version().expect("version"),
            CURRENT_SCHEMA_VERSION
        );
        let devices = store.list_devices().expect("list");
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].address, "10.0.0.2");
    }

    #[test]
    fn v7_fails_closed_on_duplicate_external_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join(DB_FILE);
        {
            let conn = Connection::open(&db_path).expect("open raw");
            let v6_ddl = format!(
                "CREATE TABLE devices (address TEXT PRIMARY KEY, enabled INTEGER DEFAULT 1, \
                 hostname TEXT, tls_domain TEXT, vendor TEXT, credential_alias TEXT, \
                 username_env TEXT, role TEXT, site TEXT, collector_id TEXT, username TEXT, \
                 password TEXT, password_env TEXT, ca_cert TEXT, paths TEXT, \
                 optional INTEGER DEFAULT 0, created_at_ns INTEGER, updated_at_ns INTEGER, \
                 created_by TEXT, updated_by TEXT, last_operator_action TEXT{})",
                v6_extra_columns()
            );
            conn.execute_batch(&v6_ddl).expect("v6 ddl");
            for addr in ["10.0.0.3", "10.0.0.4"] {
                conn.execute(
                    "INSERT INTO devices (address, enabled, paths, external_id, \
                     inventory_only, created_at_ns, updated_at_ns) \
                     VALUES (?1, 0, '[]', 'netbox:https:nb:443:device:7', 1, 1, 2)",
                    params![addr],
                )
                .expect("seed dup external_id");
            }
            conn.execute("PRAGMA user_version=6", []).expect("set v6");
        }

        let result = SqliteStore::open_file(&db_path);
        let err = match result {
            Ok(_) => panic!("duplicate external_id must fail migration closed"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("duplicate") || format!("{err:#}").contains("external_id"),
            "unexpected error: {err:#}"
        );

        // user_version must NOT have advanced past the failed migration.
        let conn = Connection::open(&db_path).expect("reopen raw");
        let v: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .expect("version");
        assert_eq!(v, 6, "failed v7 migration must not advance user_version");
    }

    #[test]
    fn external_id_unique_index_rejects_concurrent_style_duplicates() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");

        let mut first = TargetConfig {
            address: "10.0.0.10".to_string(),
            enabled: false,
            inventory_only: true,
            external_id: Some("netbox:https:nb:443:device:99".to_string()),
            ..Default::default()
        };
        store
            .upsert_device(&first, "test", "insert")
            .expect("first insert");

        // Same external identity under a DIFFERENT address must be
        // rejected at the persistence boundary — not merged, not
        // silently duplicated.
        let mut second = first.clone();
        second.address = "10.0.0.11".to_string();
        let err = store
            .upsert_device(&second, "test", "insert")
            .expect_err("duplicate external_id must fail at sqlite boundary");
        assert!(
            format!("{err:#}").contains("UNIQUE") || format!("{err:#}").contains("unique"),
            "unexpected error: {err:#}"
        );

        // NULL external_id rows (local devices) are unaffected by the
        // partial index.
        first.external_id = None;
        first.address = "10.0.0.12".to_string();
        store
            .upsert_device(&first, "test", "insert")
            .expect("null id ok");
        let mut third = first.clone();
        third.address = "10.0.0.13".to_string();
        store
            .upsert_device(&third, "test", "insert")
            .expect("second null id ok");
    }

    #[test]
    fn schema_binding_activation_is_atomic_revisioned_and_revocable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        let binding = crate::config::SchemaBindingConfig {
            mode: "schema_bound".to_string(),
            schema_id: "a".repeat(64),
            snapshot_id: 7,
            content_id: Some("content-1".to_string()),
            datastore: Some("ietf-datastores:operational".to_string()),
            evidence_fingerprint: "ev-fp".to_string(),
            plan_id: "plan-1".to_string(),
            binding_fingerprint: "bind-fp".to_string(),
            approval_revision: 1,
            collector_id: Some("c1".to_string()),
            approved_by: "admin".to_string(),
            approved_at_ns: 123,
        };
        let mut device = TargetConfig {
            address: "10.0.0.30".to_string(),
            enabled: true,
            collector_id: Some("c1".to_string()),
            acquisition: crate::config::AcquisitionMode::Explicit,
            selected_paths: vec![crate::config::SelectedSubscriptionPath {
                path: "/interfaces".to_string(),
                mode: "ON_CHANGE".to_string(),
                ..Default::default()
            }],
            schema_binding: Some(binding.clone()),
            ..Default::default()
        };
        store
            .upsert_device(&device, "test", "seed")
            .expect("seed device");
        let record = SchemaBindingRecord {
            device_key: "10.0.0.30".to_string(),
            device_address: device.address.clone(),
            mode: "schema_bound".to_string(),
            policy_json: "{}".to_string(),
            approved_plan_json: Some("{}".to_string()),
            approval_revision: 1,
            approval_fingerprint: Some(binding.binding_fingerprint.clone()),
            state: "active".to_string(),
            approved_by: Some("admin".to_string()),
            approved_at_ns: Some(123),
            revoked_by: None,
            revoked_at_ns: None,
            revoke_reason: None,
            created_at_ns: 1,
            updated_at_ns: 1,
        };
        store
            .activate_schema_binding("10.0.0.30", &device, &record, 0, "admin", "activate", None)
            .expect("activate");
        let reread = store.get_device("10.0.0.30").expect("get").expect("some");
        assert_eq!(reread.schema_binding, Some(binding.clone()));
        assert_eq!(reread.acquisition, crate::config::AcquisitionMode::Explicit);
        let stored = store
            .get_schema_binding("10.0.0.30")
            .expect("binding")
            .expect("some");
        assert_eq!(stored.state, "active");
        assert_eq!(stored.approval_revision, 1);

        // A stale approval revision cannot overwrite the committed one.
        device.schema_binding = Some(crate::config::SchemaBindingConfig {
            approval_revision: 2,
            ..binding.clone()
        });
        let stale = record.clone();
        assert!(
            store
                .activate_schema_binding("10.0.0.30", &device, &stale, 0, "admin", "activate", None)
                .is_err(),
            "stale expected_revision must fail closed"
        );

        let revoked = store
            .revoke_schema_binding("10.0.0.30", "10.0.0.30", "admin", "rollback", "revoke")
            .expect("revoke");
        assert_eq!(revoked.state, "revoked");
        assert_eq!(revoked.revoke_reason.as_deref(), Some("rollback"));
        let after = store.get_device("10.0.0.30").expect("get").expect("some");
        assert_eq!(after.schema_binding, None);
        assert_eq!(after.acquisition, crate::config::AcquisitionMode::Disabled);
        let stored = store
            .get_schema_binding("10.0.0.30")
            .expect("binding")
            .expect("some");
        assert_eq!(stored.state, "revoked");
        assert_eq!(
            stored.approval_revision, 1,
            "revocation must not rewrite approval revision"
        );
    }

    #[test]
    fn malformed_persisted_json_recovers_to_empty_lists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        {
            let db = store.db.lock().unwrap();
            db.execute(
                "INSERT INTO devices (address, enabled, paths, optional, created_at_ns, \
                 updated_at_ns, created_by, updated_by, last_operator_action, \
                 selected_paths, extra_ips) \
                 VALUES ('10.0.0.20', 0, '[]', 0, 1, 2, 't', 't', 't', \
                 'not-json', '{\"broken\"')",
                [],
            )
            .expect("seed malformed");
        }
        let devices = store.list_devices().expect("list");
        assert_eq!(devices.len(), 1);
        // Defined recovery: unparseable JSON list columns degrade to
        // empty rather than fabricating values or crashing the read.
        assert!(devices[0].selected_paths.is_empty());
        assert!(devices[0].extra_ips.is_empty());
    }

    // ── M6F-F Phase A: retention reference integrity + commit boundary ──

    fn bound_device(address: &str, schema_id: &str) -> TargetConfig {
        TargetConfig {
            address: address.to_string(),
            enabled: true,
            collector_id: Some("c1".to_string()),
            acquisition: crate::config::AcquisitionMode::Explicit,
            schema_binding: Some(crate::config::SchemaBindingConfig {
                mode: "schema_bound".to_string(),
                schema_id: schema_id.to_string(),
                snapshot_id: 1,
                content_id: None,
                datastore: None,
                evidence_fingerprint: "fp".to_string(),
                plan_id: "p".to_string(),
                binding_fingerprint: format!("bf-{schema_id}"),
                approval_revision: 1,
                collector_id: Some("c1".to_string()),
                approved_by: "admin".to_string(),
                approved_at_ns: 1,
            }),
            ..Default::default()
        }
    }

    fn binding_record(address: &str, schema_id: &str) -> SchemaBindingRecord {
        SchemaBindingRecord {
            device_key: crate::registry::canonical_device_key(address),
            device_address: address.to_string(),
            mode: "schema_bound".to_string(),
            policy_json: format!("{{\"schema_id\":\"{schema_id}\"}}"),
            approved_plan_json: None,
            approval_revision: 1,
            approval_fingerprint: Some(format!("bf-{schema_id}")),
            state: "active".to_string(),
            approved_by: Some("admin".to_string()),
            approved_at_ns: Some(1),
            revoked_by: None,
            revoked_at_ns: None,
            revoke_reason: None,
            created_at_ns: 1,
            updated_at_ns: 1,
        }
    }

    fn insert_binding_row(store: &SqliteStore, policy_json: &str, state: &str, mode: &str) {
        let db = store.db.lock().unwrap();
        db.execute(
            "INSERT INTO schema_bindings (
                device_key, device_address, mode, policy_json, approved_plan_json,
                approval_revision, approval_fingerprint, state, approved_by,
                approved_at_ns, revoked_by, revoked_at_ns, revoke_reason,
                created_at_ns, updated_at_ns
             ) VALUES ('10.0.0.41', '10.0.0.41', ?1, ?2, NULL, 1, 'fp', ?3,
                       'admin', 1, NULL, NULL, NULL, 1, 1)",
            params![mode, policy_json, state],
        )
        .expect("insert binding row");
    }

    #[test]
    fn compiled_schema_references_fails_closed_on_corrupt_authority() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        assert!(store.compiled_schema_references().expect("refs").is_empty());

        // Malformed device-row runtime binding → error, never a silent skip.
        let device = bound_device("10.0.0.40", "ysc-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        store.upsert_device(&device, "test", "seed").expect("seed");
        {
            let db = store.db.lock().unwrap();
            db.execute(
                "UPDATE devices SET schema_binding_json = '{corrupt' WHERE address = '10.0.0.40'",
                [],
            )
            .expect("corrupt device binding");
        }
        assert!(
            store.compiled_schema_references().is_err(),
            "malformed device-row binding must suspend reference discovery"
        );
        {
            let db = store.db.lock().unwrap();
            db.execute(
                "UPDATE devices SET schema_binding_json = NULL WHERE address = '10.0.0.40'",
                [],
            )
            .expect("restore");
        }
        assert!(store.compiled_schema_references().expect("refs").is_empty());

        // Valid device-row binding contributes its schema_id.
        store
            .upsert_device(&device, "test", "seed")
            .expect("reseed");
        let refs = store.compiled_schema_references().expect("refs");
        assert!(refs.contains("ysc-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));

        // Malformed ACTIVE durable policy → error.
        insert_binding_row(&store, "{not json", "active", "schema_bound");
        assert!(store.compiled_schema_references().is_err());
        {
            let db = store.db.lock().unwrap();
            db.execute(
                "DELETE FROM schema_bindings WHERE device_key = '10.0.0.41'",
                [],
            )
            .expect("clean");
        }

        // Active durable record missing schema_id → error.
        insert_binding_row(&store, "{}", "active", "schema_bound");
        assert!(store.compiled_schema_references().is_err());
        {
            let db = store.db.lock().unwrap();
            db.execute(
                "UPDATE schema_bindings SET state = 'revoked' WHERE device_key = '10.0.0.41'",
                [],
            )
            .expect("revoke");
        }
        // Revoked records carry no authority — discovery succeeds again.
        let refs = store.compiled_schema_references().expect("refs");
        assert_eq!(refs.len(), 1);
        assert!(refs.contains("ysc-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));

        // Active durable policy contributes a SECOND distinct reference —
        // policy and device-row authority are unioned, never reconciled
        // by guessing which one is right.
        {
            let db = store.db.lock().unwrap();
            db.execute(
                "UPDATE schema_bindings SET state = 'active', policy_json = ?1 \
                 WHERE device_key = '10.0.0.41'",
                params!["{\"schema_id\":\"ysc-cccccccccccccccccccccccccccccccc\"}"],
            )
            .expect("reactivate");
        }
        let refs = store.compiled_schema_references().expect("refs");
        assert!(refs.contains("ysc-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
        assert!(refs.contains("ysc-cccccccccccccccccccccccccccccccc"));
    }

    #[test]
    fn schema_activation_rejects_binding_diverging_from_effective_schema() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_at(&dir).expect("open");
        let address = "10.0.0.42";
        let schema_a = "ysc-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let schema_b = "ysc-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let schema_c = "ysc-cccccccccccccccccccccccccccccccc";
        let device = bound_device(address, schema_a);
        store.upsert_device(&device, "test", "seed").expect("seed");
        let record = binding_record(address, schema_a);

        // No selection row: the caller-supplied active identity is the
        // effective schema. Mismatch → reject; match → commit.
        assert!(
            store
                .activate_schema_binding(
                    &crate::registry::canonical_device_key(address),
                    &device,
                    &record,
                    0,
                    "admin",
                    "activate",
                    Some(schema_b),
                )
                .is_err(),
            "approval diverging from effective schema must fail closed"
        );
        store
            .activate_schema_binding(
                &crate::registry::canonical_device_key(address),
                &device,
                &record,
                0,
                "admin",
                "activate",
                Some(schema_a),
            )
            .expect("matching effective schema commits");

        // A durable selection row overrides the supplied default INSIDE
        // the transaction — the commit boundary, not caller sequencing.
        let mut approval2 = record.clone();
        approval2.approval_revision = 2;
        approval2.state = "active".to_string();
        let device2 = bound_device(address, schema_c);
        store
            .set_device_schema_selection(
                &DeviceSchemaSelection {
                    device_key: crate::registry::canonical_device_key(address),
                    device_address: address.to_string(),
                    schema_id: schema_b.to_string(),
                    selection_source: "admin".to_string(),
                    selected_by: Some("admin".to_string()),
                    note: None,
                    selection_revision: 0,
                    created_at_ns: 0,
                    updated_at_ns: 0,
                },
                "admin",
                "test",
            )
            .expect("select");
        // Binding claims schema_c; selection says schema_b; supplied
        // default says schema_a — the durable row wins and rejects.
        assert!(
            store
                .activate_schema_binding(
                    &crate::registry::canonical_device_key(address),
                    &device2,
                    &approval2,
                    1,
                    "admin",
                    "activate",
                    Some(schema_a),
                )
                .is_err(),
            "durable selection must override the caller-supplied default"
        );
        // Binding matching the selection commits.
        let device3 = bound_device(address, schema_b);
        let mut approval3 = record.clone();
        approval3.approval_revision = 2;
        store
            .activate_schema_binding(
                &crate::registry::canonical_device_key(address),
                &device3,
                &approval3,
                1,
                "admin",
                "activate",
                Some(schema_a),
            )
            .expect("binding matching durable selection commits");
    }
}
