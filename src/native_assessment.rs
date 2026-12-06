//! Bounded cross-NOS interface/adjacency assessment over validated retained
//! typed facts. Pure semantics only: no acquisition, no graph mutation and no
//! browser-side inference. The module composes the existing interface and
//! LLDP relationship engines rather than replacing them.

use serde::Serialize;

use crate::interface_relationships::InterfaceRelationshipReport;
use crate::lldp_relationships::{
    AdjacencyReconciliationInput, AdjacencyReconciliationOutput, CaptureCoverageEvidence,
    DeviceIdentityEvidence, ReconciliationLimits,
};
use crate::network_instance_facts::{
    FACT_KIND_NETWORK_INSTANCE_ATTACHMENT, NetworkInstanceAttachmentPayload,
};
use crate::semantic_evidence::FreshnessPolicy;
use crate::typed_facts::{InterfaceIdentityKind, TypedFact};

pub const MAX_ASSESSMENT_FACTS: usize = 20_000;
pub const MAX_RELATIONSHIP_OUTPUT: usize = 8_192;
pub const MAX_IDENTITY_CANDIDATES: usize = 64;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct NetworkInstanceAttachmentAssessment {
    pub interface: String,
    pub subinterface_index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_namespace: Option<String>,
    pub network_instance: String,
    pub disposition: String,
    pub configured_source: String,
    pub interface_fact_ids: Vec<String>,
    pub attachment_fact_ids: Vec<String>,
    pub capture_ids: Vec<String>,
    pub observed_at: Vec<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct AssessedInterfaceSummary {
    pub interface: String,
    pub canonical_interface: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_namespace: Option<String>,
    pub identity_kind: Option<String>,
    pub subinterface_index: Option<u32>,
    pub native_name: String,
    pub administrative_state: Option<String>,
    pub operational_state: Option<String>,
    pub interface_type: Option<String>,
    pub parent_interface: Option<String>,
    pub member_of: Option<String>,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub fact_id: String,
    pub capture_id: String,
    pub collector_id: String,
    pub observed_at: String,
    pub lifecycle: String,
    pub evidence_disposition: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct NativeInterfaceAdjacencyAssessment {
    pub interfaces: Vec<AssessedInterfaceSummary>,
    pub interface_relationships: InterfaceRelationshipReport,
    pub network_instance_attachments: Vec<NetworkInstanceAttachmentAssessment>,
    pub lldp_adjacency: Option<AdjacencyReconciliationOutput>,
    pub assessment_disposition: String,
    pub limitations: Vec<String>,
    pub truncated: bool,
}

fn decode_attachment(fact: &TypedFact) -> Option<NetworkInstanceAttachmentPayload> {
    if fact.fact_kind != FACT_KIND_NETWORK_INSTANCE_ATTACHMENT || fact.validate().is_err() {
        return None;
    }
    serde_json::from_value(fact.payload.fields.clone()?).ok()
}

fn interface_matches(
    fact: &TypedFact,
    device: &str,
    network_namespace: &Option<String>,
    interface: &str,
    subinterface_index: u32,
) -> bool {
    fact.fact_kind == crate::interface_facts::FACT_KIND_INTERFACE_STATE
        && fact.subject.device_id == device
        && &fact.subject.network_namespace == network_namespace
        && fact.subject.entity.as_deref() == Some(interface)
        && fact
            .subject
            .interface_identity
            .as_ref()
            .is_some_and(|identity| {
                identity.kind == InterfaceIdentityKind::Subinterface
                    && identity.subinterface_index == Some(subinterface_index)
            })
}

/// Assess exact structured network-instance attachment evidence. Attachment
/// is configured source evidence only; temporal compatibility with independent
/// interface capture intervals is explicit and no operational membership or
/// forwarding inference is emitted.
pub fn assess_network_instance_attachments(
    interface_facts: &[TypedFact],
    network_instance_facts: &[TypedFact],
) -> Vec<NetworkInstanceAttachmentAssessment> {
    use std::collections::BTreeMap;
    let mut grouped: BTreeMap<
        (String, Option<String>, String, u32),
        Vec<(&TypedFact, NetworkInstanceAttachmentPayload)>,
    > = BTreeMap::new();
    for fact in network_instance_facts {
        if let Some(payload) = decode_attachment(fact) {
            grouped
                .entry((
                    fact.subject.device_id.clone(),
                    fact.subject.network_namespace.clone(),
                    payload.interface_name.clone(),
                    payload.subinterface_index,
                ))
                .or_default()
                .push((fact, payload));
        }
    }
    let mut out = Vec::new();
    for ((device, network_namespace, interface, index), rows) in grouped {
        let instance_names: std::collections::BTreeSet<_> = rows
            .iter()
            .map(|(_, p)| p.network_instance_name.clone())
            .collect();
        let attachment_fact_ids: Vec<_> = rows.iter().map(|(f, _)| f.fact_id.clone()).collect();
        let capture_ids: Vec<_> = rows
            .iter()
            .map(|(f, _)| f.source.capture_id.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let observed_at: Vec<_> = rows
            .iter()
            .map(|(f, _)| f.observed_at.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let matching: Vec<_> = interface_facts
            .iter()
            .filter(|fact| interface_matches(fact, &device, &network_namespace, &interface, index))
            .collect();
        let interface_fact_ids: Vec<_> = matching.iter().map(|f| f.fact_id.clone()).collect();
        let network_instance = if instance_names.len() == 1 {
            instance_names.iter().next().cloned().unwrap_or_default()
        } else {
            "<multiple-contradictory-instances>".into()
        };
        let (disposition, detail) = if instance_names.len() > 1 {
            (
                "contradictory_configured_attachment",
                "multiple network instances claim the same exact structured subinterface; neither membership is positively presented",
            )
        } else if matching.is_empty() {
            (
                "configured_attachment_unresolved_interface_target",
                "configured attachment exists but no validated exact structured interface target is retained",
            )
        } else {
            let interface_captures: std::collections::BTreeSet<_> = matching
                .iter()
                .map(|f| f.source.capture_id.as_str())
                .collect();
            let same_capture = interface_captures.len() == 1
                && capture_ids.len() == 1
                && interface_captures.iter().next() == Some(&capture_ids[0].as_str());
            if same_capture {
                (
                    "configured_attachment_positively_established_within_evidence_scope",
                    "exact structured subinterface target is present in the same retained evidence scope; configured attachment only, not operational membership",
                )
            } else {
                (
                    "configured_attachment_observed_unknown_temporal_compatibility",
                    "exact structured target and attachment come from independently acquired evidence intervals; configured attachment only, not operational membership",
                )
            }
        };
        out.push(NetworkInstanceAttachmentAssessment {
            interface,
            subinterface_index: index,
            network_namespace,
            network_instance,
            disposition: disposition.into(),
            configured_source: rows
                .first()
                .map(|(_, p)| p.attachment_source.clone())
                .unwrap_or_else(|| "unknown".into()),
            interface_fact_ids,
            attachment_fact_ids,
            capture_ids,
            observed_at,
            detail: detail.into(),
        });
    }
    out
}

fn observed_string<T: serde::Serialize>(
    field: &crate::interface_facts::ObservedField<T>,
) -> Option<String> {
    (field.state == crate::interface_facts::FieldAvailability::Known)
        .then(|| field.value.as_ref())
        .flatten()
        .and_then(|value| serde_json::to_value(value).ok())
        .and_then(|value| {
            value
                .as_str()
                .map(str::to_string)
                .or_else(|| Some(value.to_string()))
        })
}

/// Bounded display/assessment summary of exact retained interface facts.
/// This does not merge or canonicalize separate occurrences: one row is one
/// validated fact so mixed-generation and conflicting observations remain
/// visible to the pure relationship engine and operator.
pub fn summarize_interface_facts(interface_facts: &[TypedFact]) -> Vec<AssessedInterfaceSummary> {
    let mut rows = Vec::new();
    for fact in interface_facts {
        if fact.fact_kind != crate::interface_facts::FACT_KIND_INTERFACE_STATE
            || fact.validate().is_err()
        {
            continue;
        }
        let Some(payload_value) = fact.payload.fields.clone() else {
            continue;
        };
        let Ok(payload) =
            serde_json::from_value::<crate::interface_facts::InterfaceStatePayload>(payload_value)
        else {
            continue;
        };
        // Canonical identity comes only from the typed subject. A native
        // display/interface payload field is evidence and must never be
        // promoted into canonical identity for an entity-less fact.
        let Some(canonical) = fact.subject.entity.clone() else {
            continue;
        };
        let identity = fact.subject.interface_identity.as_ref();
        rows.push(AssessedInterfaceSummary {
            interface: canonical.clone(),
            canonical_interface: canonical,
            network_namespace: fact.subject.network_namespace.clone(),
            identity_kind: identity.map(|i| format!("{:?}", i.kind).to_ascii_lowercase()),
            subinterface_index: identity.and_then(|i| i.subinterface_index),
            native_name: payload.interface_name,
            administrative_state: observed_string(&payload.administrative_state),
            operational_state: observed_string(&payload.operational_state),
            interface_type: observed_string(&payload.interface_type),
            parent_interface: payload.parent_interface,
            member_of: payload.member_of,
            ipv4_addresses: payload
                .ip_addresses
                .as_ref()
                .and_then(|field| field.value.clone())
                .unwrap_or_default(),
            ipv6_addresses: payload
                .ipv6_addresses
                .as_ref()
                .and_then(|field| field.value.clone())
                .unwrap_or_default(),
            fact_id: fact.fact_id.clone(),
            capture_id: fact.source.capture_id.clone(),
            collector_id: fact.source.collector_id.clone(),
            observed_at: fact.observed_at.clone(),
            lifecycle: format!("{:?}", fact.lifecycle).to_ascii_lowercase(),
            evidence_disposition: "validated_retained_shadow_fact_mixed_generation_possible".into(),
        });
    }
    rows.sort_by(|a, b| {
        (
            &a.canonical_interface,
            a.subinterface_index,
            &a.capture_id,
            &a.fact_id,
        )
            .cmp(&(
                &b.canonical_interface,
                b.subinterface_index,
                &b.capture_id,
                &b.fact_id,
            ))
    });
    rows
}

/// Compose the existing pure interface and LLDP analyzers with explicit
/// bounded input. `interface_facts` and `lldp_facts` must already come from
/// validated retained-evidence readers; this function intentionally does not
/// accept raw storage bytes or raw device output.
pub fn analyze_native_interface_adjacency(
    interface_facts: &[TypedFact],
    network_instance_facts: &[TypedFact],
    lldp_facts: &[TypedFact],
    device_identities: &[DeviceIdentityEvidence],
    capture_coverage: &[CaptureCoverageEvidence],
    as_of: &str,
) -> NativeInterfaceAdjacencyAssessment {
    let total = interface_facts.len() + network_instance_facts.len() + lldp_facts.len();
    let truncated = total > MAX_ASSESSMENT_FACTS;
    // Bound every input population, not merely the interface slice. Equal
    // deterministic partitions are intentionally conservative: a large
    // interface population must not starve attachment or adjacency evidence,
    // and the combined input can never exceed the assessment ceiling.
    let (interface_budget, network_instance_budget, lldp_budget) = if truncated {
        let interface_budget = MAX_ASSESSMENT_FACTS / 3;
        let network_instance_budget = MAX_ASSESSMENT_FACTS / 3;
        (
            interface_budget,
            network_instance_budget,
            MAX_ASSESSMENT_FACTS - interface_budget - network_instance_budget,
        )
    } else {
        (
            MAX_ASSESSMENT_FACTS,
            MAX_ASSESSMENT_FACTS,
            MAX_ASSESSMENT_FACTS,
        )
    };
    let interface_facts = &interface_facts[..interface_facts.len().min(interface_budget)];
    let network_instance_facts =
        &network_instance_facts[..network_instance_facts.len().min(network_instance_budget)];
    let lldp_facts = &lldp_facts[..lldp_facts.len().min(lldp_budget)];
    let interfaces = summarize_interface_facts(interface_facts);
    let interface_relationships =
        crate::interface_relationships::analyze_interface_relationships(interface_facts);
    let network_instance_attachments =
        assess_network_instance_attachments(interface_facts, network_instance_facts);
    let lldp_adjacency = if lldp_facts.is_empty() {
        None
    } else {
        Some(crate::lldp_relationships::reconcile_lldp_adjacency(
            &AdjacencyReconciliationInput {
                lldp_facts,
                interface_facts,
                device_identities,
                capture_coverage,
                as_of,
                coverage_freshness: FreshnessPolicy::default(),
                limits: Some(ReconciliationLimits {
                    max_input_facts: MAX_ASSESSMENT_FACTS,
                    max_interface_facts: MAX_ASSESSMENT_FACTS,
                    max_candidates: MAX_IDENTITY_CANDIDATES,
                    max_diagnostics: 128,
                    max_output_assessments: MAX_RELATIONSHIP_OUTPUT,
                }),
            },
        ))
    };
    let mut limitations = vec![
        "retained shadow evidence assessment only; not a current atomic network snapshot".into(),
        "mixed capture batches and unknown source-clock alignment prohibit cross-domain ordering claims".into(),
        "configured network-instance attachment is not operational membership, forwarding installation or reachability".into(),
        "LLDP adjacency is evidence assessment, not authoritative topology discovery".into(),
    ];
    if truncated {
        limitations.push("input population exceeded the bounded assessment ceiling; output is explicitly truncated".into());
    }
    NativeInterfaceAdjacencyAssessment {
        interfaces,
        interface_relationships,
        network_instance_attachments,
        lldp_adjacency,
        assessment_disposition: if truncated {
            "incomplete_bounded_scan".into()
        } else {
            "complete_scoped_assessment".into()
        },
        limitations,
        truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    use crate::typed_facts::{
        Completeness, EvidenceRef, FactPayload, FactSource, FactSubject, InterfaceIdentityKind,
        InterfaceSubjectIdentity, Lifecycle, Quality, SCHEMA_VERSION, TrustClass, TypedFact,
    };

    const TS: &str = "2026-01-01T00:00:00+00:00";

    fn seal(mut fact: TypedFact) -> TypedFact {
        fact.seal();
        fact.validate().expect("synthetic fact valid");
        fact
    }

    fn seal_unvalidated(mut fact: TypedFact) -> TypedFact {
        fact.seal();
        fact
    }

    fn base_fact(
        kind: &str,
        entity: &str,
        capture: &str,
        sequence: u64,
        fields: serde_json::Value,
    ) -> TypedFact {
        seal_unvalidated(TypedFact {
            schema_version: SCHEMA_VERSION,
            fact_id: String::new(),
            fact_kind: kind.into(),
            subject: FactSubject {
                device_id: "srl-a".into(),
                scope: None,
                namespace: if kind
                    == crate::network_instance_facts::FACT_KIND_NETWORK_INSTANCE_STATE
                {
                    "network_instance".into()
                } else {
                    "interface".into()
                },
                network_namespace: Some("default".into()),
                entity: Some(entity.into()),
                vrf: None,
                afi_safi: None,
                plane: Some(
                    if kind == crate::network_instance_facts::FACT_KIND_NETWORK_INSTANCE_ATTACHMENT
                    {
                        "configured"
                    } else {
                        "operational"
                    }
                    .into(),
                ),
                interface_identity: None,
            },
            source: FactSource {
                collector_id: "collector-a".into(),
                source_kind: "gnmi_srlinux_native".into(),
                capture_id: capture.into(),
                session_epoch: 1,
                sequence,
                exporter_id: None,
            },
            observed_at: TS.into(),
            ingested_at: None,
            valid_from: None,
            valid_until: None,
            payload: FactPayload {
                produced_by: "native_srlinux".into(),
                parser_revision: "test-parser".into(),
                mapping_revision: Some("test-mapping".into()),
                fields: Some(fields),
                state: None,
            },
            payload_sha256: String::new(),
            evidence_sha256: String::new(),
            quality: Quality {
                completeness: Completeness::Complete,
                missing_fields: vec![],
                notes: vec![],
            },
            trust: TrustClass::DeviceAsserted,
            authority: None,
            lifecycle: Lifecycle::Active,
            withdrawn_reason: None,
            superseded_by: None,
            lifecycle_changed_at: None,
            evidence: vec![EvidenceRef {
                kind: "synthetic".into(),
                sha256: "a".repeat(64),
                locator: None,
            }],
        })
    }

    fn interface_payload(native: &str) -> serde_json::Value {
        json!({
            "interface_name": native,
            "administrative_state": {"state":"known","value":"up"},
            "operational_state": {"state":"known","value":"up"},
            "ifindex": {"state":"known","value":1},
            "interface_type": {"state":"known","value":"physical"},
            "mtu": {"state":"known","value":1500},
            "speed": {"state":"unknown"},
            "mac_address": {"state":"unknown"},
            "ip_addresses": {"state":"known","value":["192.0.2.1/31"]},
            "ipv6_addresses": {"state":"known","value":[]}
        })
    }

    fn interface_fact(native: &str, index: Option<u32>, capture: &str, sequence: u64) -> TypedFact {
        let base = native.split('.').next().unwrap_or(native);
        let mut fact = base_fact(
            crate::interface_facts::FACT_KIND_INTERFACE_STATE,
            base,
            capture,
            sequence,
            interface_payload(native),
        );
        if let Some(index) = index {
            fact.subject.interface_identity = Some(InterfaceSubjectIdentity {
                kind: InterfaceIdentityKind::Subinterface,
                parent_entity: Some(base.into()),
                subinterface_index: Some(index),
                vendor_native_name: Some(native.into()),
            });
        } else {
            fact.subject.interface_identity = Some(InterfaceSubjectIdentity {
                kind: InterfaceIdentityKind::Physical,
                parent_entity: None,
                subinterface_index: None,
                vendor_native_name: Some(native.into()),
            });
        }
        seal(fact)
    }

    fn attachment_fact(
        interface: &str,
        index: u32,
        network_instance: &str,
        capture: &str,
        sequence: u64,
    ) -> TypedFact {
        let payload = json!({
            "network_instance_name": network_instance,
            "interface_name": interface,
            "subinterface_index": index,
            "vendor_native_name": format!("{interface}.{index}"),
            "attachment_source": "interface_ref",
            "membership_authority": "configured"
        });
        let mut fact = base_fact(
            crate::network_instance_facts::FACT_KIND_NETWORK_INSTANCE_ATTACHMENT,
            interface,
            capture,
            sequence,
            payload,
        );
        fact.subject.plane = Some("configured".into());
        fact.subject.vrf = Some(network_instance.into());
        fact.subject.interface_identity = Some(InterfaceSubjectIdentity {
            kind: InterfaceIdentityKind::Subinterface,
            parent_entity: Some(interface.into()),
            subinterface_index: Some(index),
            vendor_native_name: Some(format!("{interface}.{index}")),
        });
        seal(fact)
    }

    #[test]
    fn subinterface_zero_attachment_is_exact_and_not_conflated_with_base() {
        let interfaces = vec![
            interface_fact("ethernet-1/1", None, "iface-cap", 1),
            interface_fact("ethernet-1/1.0", Some(0), "iface-cap", 2),
        ];
        let attachments = vec![attachment_fact("ethernet-1/1", 0, "red", "ni-cap", 3)];
        let out = assess_network_instance_attachments(&interfaces, &attachments);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].subinterface_index, 0);
        assert_eq!(
            out[0].disposition,
            "configured_attachment_observed_unknown_temporal_compatibility"
        );
        assert_eq!(out[0].network_instance, "red");
    }

    #[test]
    fn same_capture_nonzero_subinterface_attachment_is_positive_within_scope_only() {
        let interfaces = vec![interface_fact("ethernet-1/1.100", Some(100), "same-cap", 1)];
        let attachments = vec![attachment_fact("ethernet-1/1", 100, "red", "same-cap", 2)];
        let out = assess_network_instance_attachments(&interfaces, &attachments);
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].disposition,
            "configured_attachment_positively_established_within_evidence_scope"
        );
        assert!(out[0].detail.contains("not operational membership"));
    }

    #[test]
    fn missing_and_contradictory_attachment_targets_remain_distinct() {
        let interfaces = vec![interface_fact("ethernet-1/1.10", Some(10), "iface-cap", 1)];
        let missing = assess_network_instance_attachments(
            &interfaces,
            &[attachment_fact("ethernet-1/1", 11, "red", "ni-cap", 2)],
        );
        assert_eq!(
            missing[0].disposition,
            "configured_attachment_unresolved_interface_target"
        );

        let contradictory = assess_network_instance_attachments(
            &interfaces,
            &[
                attachment_fact("ethernet-1/1", 10, "red", "ni-cap", 2),
                attachment_fact("ethernet-1/1", 10, "blue", "ni-cap", 3),
            ],
        );
        assert_eq!(
            contradictory[0].disposition,
            "contradictory_configured_attachment"
        );
    }

    #[test]
    fn network_namespace_is_part_of_exact_attachment_target_identity() {
        let mut interface = interface_fact("ethernet-1/1.0", Some(0), "iface-cap", 1);
        interface.subject.network_namespace = Some("asic-1".into());
        interface = seal(interface);
        let attachment = attachment_fact("ethernet-1/1", 0, "red", "ni-cap", 2);
        let out = assess_network_instance_attachments(&[interface], &[attachment]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].network_namespace.as_deref(), Some("default"));
        assert_eq!(
            out[0].disposition,
            "configured_attachment_unresolved_interface_target"
        );
    }

    #[test]
    fn interface_summary_preserves_zero_index_addresses_and_generation_identity() {
        let rows = summarize_interface_facts(&[
            interface_fact("ethernet-1/1", None, "cap-base", 1),
            interface_fact("ethernet-1/1.0", Some(0), "cap-subif", 2),
        ]);
        assert_eq!(rows.len(), 2);
        let subif = rows
            .iter()
            .find(|r| r.subinterface_index == Some(0))
            .expect("zero row");
        assert_eq!(subif.canonical_interface, "ethernet-1/1");
        assert_eq!(subif.native_name, "ethernet-1/1.0");
        assert_eq!(subif.ipv4_addresses, vec!["192.0.2.1/31"]);
        assert_eq!(subif.capture_id, "cap-subif");
        let base = rows
            .iter()
            .find(|r| r.subinterface_index.is_none())
            .expect("base row");
        assert_eq!(base.native_name, "ethernet-1/1");
    }
}
