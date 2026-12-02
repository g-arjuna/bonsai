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
        kind: EvidenceKind::InterfaceTransition,
        semantic_type: format!("interface_{state}"),
        canonical_subject: subject.into(),
        device_address: "192.0.2.1".into(),
        interface_name: iface.into(),
        subject_qualification: SubjectQualification::Exact,
        source_type: "gnmi".into(),
        authority_class: "verified_core_acquisition_execution".into(),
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
        kind: EvidenceKind::MetricInterval,
        semantic_type: "metric_interval:interface.receive_octets.v1".into(),
        canonical_subject: subject.into(),
        device_address: "192.0.2.1".into(),
        interface_name: iface.into(),
        subject_qualification: SubjectQualification::Exact,
        source_type: "gnmi_metrics".into(),
        authority_class: "verified_core_acquisition_execution".into(),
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
