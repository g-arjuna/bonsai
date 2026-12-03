//! OI-4 controlled resource measurement for the deterministic event-time
//! correlator. This is a bounded synthetic workload, not an enterprise-scale
//! performance claim.

use bonsai::event_time_correlation::{
    CorrelationEvidence, EventTimeCorrelator, EvidenceKind, EvidenceLifecycle, SubjectQualification,
};

fn transition(subject: &str, iface: &str, id: &str, state: &str, t: u64) -> CorrelationEvidence {
    CorrelationEvidence {
        evidence_id: id.into(),
        evidence_ref: format!("sce-{id}"),
        evidence_revision: String::new(),
        kind: EvidenceKind::InterfaceTransition,
        semantic_type: format!("interface_{state}"),
        canonical_subject: subject.into(),
        device_address: "192.0.2.1".into(),
        interface_name: iface.into(),
        subject_qualification: SubjectQualification::Exact,
        source_type: "gnmi".into(),
        authority_class: "verified_core_acquisition_execution".into(),
        collector_id: "col".into(),
        collector_epoch: "00000000000000000001".into(),
        collector_sequence: t / 10 + 1,
        authority_epoch: 1,
        authority_instance: 1,
        collector_session_generation: 1,
        execution_generation: 1,
        continuity_domain: "exec1".into(),
        session_id: "session".into(),
        event_time_ns: t,
        receipt_time_ns: t + 1,
        time_quality: "source_reported_unverified".into(),
        lifecycle: EvidenceLifecycle::ObservedTransition,
        validity: "current_when_projected".into(),
        coverage: "single_source_completeness_unknown".into(),
        reported_state: state.into(),
        interval_start_event_time_ns: 0,
        interval_end_event_time_ns: 0,
        detail_json: "{}".into(),
    }
}

fn metric(subject: &str, iface: &str, id: &str, start: u64, end: u64) -> CorrelationEvidence {
    CorrelationEvidence {
        evidence_id: id.into(),
        evidence_ref: id.into(),
        evidence_revision: format!("finalized:{start}:{end}"),
        kind: EvidenceKind::MetricInterval,
        semantic_type: "metric_interval:interface.receive_octets.v1".into(),
        canonical_subject: subject.into(),
        device_address: "192.0.2.1".into(),
        interface_name: iface.into(),
        subject_qualification: SubjectQualification::Exact,
        source_type: "gnmi_metrics".into(),
        authority_class: "verified_core_acquisition_execution".into(),
        collector_id: "col".into(),
        collector_epoch: String::new(),
        collector_sequence: 0,
        authority_epoch: 1,
        authority_instance: 1,
        collector_session_generation: 1,
        execution_generation: 1,
        continuity_domain: "exec1".into(),
        session_id: "session".into(),
        event_time_ns: end,
        receipt_time_ns: end + 1,
        time_quality: "source_reported_unverified".into(),
        lifecycle: EvidenceLifecycle::Measurement,
        validity: "finalized:valid_monotonic_delta".into(),
        coverage: "observed_partial_coverage_unknown".into(),
        reported_state: String::new(),
        interval_start_event_time_ns: start,
        interval_end_event_time_ns: end,
        detail_json: "{}".into(),
    }
}

fn unresolved(iface: &str, id: &str, t: u64) -> CorrelationEvidence {
    let mut evidence = transition("", iface, id, "down", t);
    evidence.kind = EvidenceKind::IndependentSignal;
    evidence.semantic_type = "snmp:link_down".into();
    evidence.canonical_subject.clear();
    evidence.subject_qualification = SubjectQualification::Unresolved;
    evidence.authority_class = "unverified_candidate".into();
    evidence
}

#[test]
fn controlled_workload_reports_pre_and_post_finalize_bounds() {
    let mut correlator = EventTimeCorrelator::default();
    let started = std::time::Instant::now();
    let mut input = 0u64;
    for device in 0..32u64 {
        for interface in 0..4u64 {
            let subject = format!("scope\0dev{device}");
            let iface = format!("eth{interface}");
            let base = 1_000_000 + device * 1_000 + interface * 10;
            let down = transition(
                &subject,
                &iface,
                &format!("d-{device}-{interface}"),
                "down",
                base,
            );
            let up = transition(
                &subject,
                &iface,
                &format!("u-{device}-{interface}"),
                "up",
                base + 5,
            );
            correlator.record(metric(
                &subject,
                &iface,
                &format!("m-{device}-{interface}"),
                base - 5,
                base + 1,
            ));
            correlator.record(down.clone());
            correlator.record(down);
            correlator.record(up);
            correlator.record(unresolved(
                &iface,
                &format!("ambiguous-{device}-{interface}"),
                base + 1,
            ));
            input += 5;
        }
    }

    let pre_finalize = correlator.stats();
    correlator.finalize_all();
    let post_finalize_before_drain = correlator.stats();
    let episodes = correlator.drain_outputs();
    let post_drain = correlator.stats();
    let elapsed = started.elapsed();
    println!(
        "oi4_resource_measurement input={input} episodes={} \
         pre_active_groups={} pre_retained_evidence={} pre_retained_bytes={} \
         post_finalize_pending_outputs={} post_finalize_retained_evidence={} \
         post_drain_active_groups={} post_drain_pending_outputs={} post_drain_retained_evidence={} \
         post_drain_retained_bytes={} duplicates={} late={} unresolved={} coverage_lost={} wall_ms={}",
        episodes.len(),
        pre_finalize.active_subjects,
        pre_finalize.retained_evidence,
        pre_finalize.retained_bytes,
        post_finalize_before_drain.pending_outputs,
        post_finalize_before_drain.retained_evidence,
        post_drain.active_subjects,
        post_drain.pending_outputs,
        post_drain.retained_evidence,
        post_drain.retained_bytes,
        post_drain.duplicates,
        post_drain.late,
        post_drain.unresolved,
        post_drain.coverage_lost,
        elapsed.as_millis()
    );
    assert_eq!(episodes.len(), 128);
    assert_eq!(pre_finalize.active_subjects, 128);
    assert_eq!(pre_finalize.retained_evidence, 384);
    assert_eq!(post_finalize_before_drain.pending_outputs, 128);
    assert_eq!(post_drain.duplicates, 128);
    assert_eq!(post_drain.unresolved, 128);
    assert_eq!(post_drain.coverage_lost, 0);
    assert!(pre_finalize.retained_bytes <= correlator.config().max_retained_bytes);
}

#[test]
fn bounded_populations_survive_repeated_pressure_and_slow_consumer() {
    use bonsai::event_time_correlation::EventTimeCorrelationConfig;
    use std::time::{Duration, Instant};

    let config = EventTimeCorrelationConfig {
        association_horizon_ns: 50,
        allowed_lateness_ns: 10,
        max_subjects: 8,
        max_evidence_per_subject: 4,
        max_unresolved_evidence: 128,
        max_pending_outputs: 8,
        max_retained_bytes: 64 * 1024,
        idle_finalize_ns: 1_000_000_000,
        max_duplicate_evidence_ids: 128,
        max_finalized_subjects: 8,
        max_evidence_bytes: 1024,
        max_output_episode_bytes: 16 * 1024,
    };
    let mut correlator = EventTimeCorrelator::new(config);
    let subject = "scope\0pressure-dev";

    // Continuous metric traffic must not prevent event-time finalization, while
    // per-subject capacity pressure must be explicit coverage loss.
    correlator.record(transition(
        subject,
        "eth-c",
        "continuous-down",
        "down",
        1_000,
    ));
    let mut continuous_episodes = 0usize;
    for i in 0..80u64 {
        let end = 1_100 + i * 100;
        correlator.record(metric(
            subject,
            "eth-c",
            &format!("continuous-metric-{i}"),
            end - 90,
            end,
        ));
        // Production scheduling is the periodic event-time finalization pass,
        // not input arrival itself.
        correlator.process_periodic(Instant::now());
        continuous_episodes += correlator.drain_outputs().len();
    }
    assert!(continuous_episodes >= 1);
    let continuous_stats = correlator.stats();
    assert!(continuous_stats.coverage_lost > 0);
    assert!(continuous_stats.retained_bytes <= config.max_retained_bytes);

    // Oversized evidence is explicitly rejected rather than truncated into
    // exact authoritative evidence.
    let mut oversized = transition(subject, "eth-c", "oversized", "down", 20_000);
    oversized.detail_json = "x".repeat(4096);
    assert_eq!(
        correlator.record(oversized),
        bonsai::event_time_correlation::RecordOutcome::Rejected
    );

    // Long-lived duplicate bookkeeping is bounded. Replaying exact evidence is
    // deduplicated within the finite configured replay horizon; unique inputs
    // eventually evict old duplicate identities without unbounded growth.
    let original = transition(subject, "eth-c", "duplicate-anchor", "down", 21_000);
    correlator.record(original.clone());
    for _ in 0..200 {
        correlator.record(original.clone());
    }
    for i in 0..180u64 {
        correlator.record(metric(
            subject,
            "eth-c",
            &format!("duplicate-churn-{i}"),
            22_000 + i * 10,
            22_005 + i * 10,
        ));
    }

    // Large unresolved evidence remains isolated and bounded.
    for i in 0..200u64 {
        correlator.record(unresolved(
            "eth-unknown",
            &format!("unresolved-{i}"),
            30_000 + i,
        ));
    }

    // Slow output consumer: produce repeated finalized subject churn while
    // deliberately not draining outputs. Pending episodes and finalized
    // watermarks remain independently bounded and eviction is counted.
    for batch in 0..4u64 {
        for n in 0..8u64 {
            let subject = format!("scope\0churn-dev-{batch}-{n}");
            let base = 100_000 + batch * 10_000 + n * 1_000;
            correlator.record(transition(
                &subject,
                "eth0",
                &format!("churn-down-{batch}-{n}"),
                "down",
                base,
            ));
            correlator.record(transition(
                &subject,
                "eth0",
                &format!("churn-up-{batch}-{n}"),
                "up",
                base + 10,
            ));
            correlator.record(metric(
                &subject,
                "eth0",
                &format!("churn-progress-{batch}-{n}"),
                base + 20,
                base + 200,
            ));
        }
        correlator.drain_idle_at(Instant::now() + Duration::from_secs(10));
    }

    let stats = correlator.stats();
    println!(
        "oi4_pressure_measurement active_subjects={} retained_evidence={} retained_bytes={} \
         unresolved_retained={} pending_outputs={} duplicate_identities={} finalized_watermarks={} \
         duplicates={} unresolved_inputs={} coverage_lost={} output_capacity_loss={} rejected={}",
        stats.active_subjects,
        stats.retained_evidence,
        stats.retained_bytes,
        correlator.unresolved_evidence().len(),
        stats.pending_outputs,
        stats.duplicate_identities,
        stats.finalized_subject_watermarks,
        stats.duplicates,
        stats.unresolved,
        stats.coverage_lost,
        stats.output_capacity_loss,
        stats.rejected,
    );
    assert!(stats.duplicates >= 199);
    assert!(stats.unresolved >= 200);
    assert!(correlator.unresolved_evidence().len() <= config.max_unresolved_evidence);
    assert!(stats.pending_outputs <= config.max_pending_outputs);
    assert!(stats.duplicate_identities <= config.max_duplicate_evidence_ids);
    assert!(stats.finalized_subject_watermarks <= config.max_finalized_subjects);
    assert!(stats.active_subjects <= config.max_subjects);
    assert!(stats.retained_bytes <= config.max_retained_bytes);
    assert!(stats.coverage_lost > 0);
    assert!(stats.output_capacity_loss > 0);
    assert!(stats.rejected >= 1);
}
