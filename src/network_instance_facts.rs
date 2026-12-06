//! Typed payload contracts for retained network-instance shadow evidence
//! (BN-024-06/07). These payloads are observation-plane evidence only: they
//! do not imply installed forwarding, reachability, authoritative topology,
//! or graph promotion.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::interface_facts::{FieldAvailability, ObservedField};
use crate::typed_facts::FactError;

pub const FACT_KIND_NETWORK_INSTANCE_STATE: &str = "network_instance.state";
pub const FACT_KIND_NETWORK_INSTANCE_ATTACHMENT: &str = "network_instance.attachment";

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 255 && !s.chars().any(|c| c.is_control())
}

fn check_field<T>(
    field: &ObservedField<T>,
    name: &'static str,
    extra: impl Fn(&T) -> bool,
) -> Result<(), FactError> {
    match field.state {
        FieldAvailability::Known => {
            let Some(v) = &field.value else {
                return Err(FactError::InvalidField(name));
            };
            if !extra(v) {
                return Err(FactError::InvalidField(name));
            }
        }
        _ => {
            if field.value.is_some() {
                return Err(FactError::InvalidField(name));
            }
        }
    }
    if field
        .detail
        .as_deref()
        .is_some_and(|d| d.len() > 200 || d.chars().any(|c| c.is_control()))
    {
        return Err(FactError::InvalidField(name));
    }
    Ok(())
}

/// Operational observation of one network instance. The type vocabulary is
/// deliberately carried as an observed native string: SR Linux exposes
/// type identities including `default`, `ip-vrf`, `mac-vrf`, `host` and
/// service-specific types, and this contract must not collapse unknown
/// future identities into a guessed boolean.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct NetworkInstanceStatePayload {
    pub network_instance_name: String,
    pub instance_type: ObservedField<String>,
    pub administrative_state: ObservedField<String>,
    pub operational_state: ObservedField<String>,
}

/// Positive configured attachment evidence for one exact subinterface in
/// one exact network instance. `attachment_source` records which native
/// model representation supplied the evidence. The bounded SR Linux
/// normalizer accepts only structured `interface-ref` leaves as positive
/// subinterface authority; legacy-key labels are reserved for a separately
/// validated future source and are never split as dotted-name evidence.
/// This is configured attachment evidence; operational membership must not
/// be inferred from it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct NetworkInstanceAttachmentPayload {
    pub network_instance_name: String,
    pub interface_name: String,
    pub subinterface_index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_native_name: Option<String>,
    pub attachment_source: String,
    pub membership_authority: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operational_state: Option<ObservedField<String>>,
}

fn validate_common_instance(payload: &NetworkInstanceStatePayload) -> Result<(), FactError> {
    if !valid_name(&payload.network_instance_name) {
        return Err(FactError::InvalidField("network_instance_name"));
    }
    check_field(&payload.instance_type, "instance_type", |v| valid_name(v))?;
    check_field(&payload.administrative_state, "administrative_state", |v| {
        matches!(v.as_str(), "enable" | "disable")
    })?;
    check_field(&payload.operational_state, "operational_state", |v| {
        matches!(v.as_str(), "up" | "down" | "unknown")
    })?;
    Ok(())
}

fn validate_common_attachment(payload: &NetworkInstanceAttachmentPayload) -> Result<(), FactError> {
    if !valid_name(&payload.network_instance_name) {
        return Err(FactError::InvalidField("network_instance_name"));
    }
    if !valid_name(&payload.interface_name) {
        return Err(FactError::InvalidField("interface_name"));
    }
    if payload
        .vendor_native_name
        .as_deref()
        .is_some_and(|v| !valid_name(v))
    {
        return Err(FactError::InvalidField("vendor_native_name"));
    }
    if !matches!(
        payload.attachment_source.as_str(),
        "interface_ref" | "legacy_list_key" | "interface_ref_and_legacy_key"
    ) {
        return Err(FactError::InvalidField("attachment_source"));
    }
    if payload.membership_authority != "configured" {
        return Err(FactError::InvalidField("membership_authority"));
    }
    if let Some(state) = &payload.operational_state {
        check_field(state, "operational_state", |v| {
            matches!(v.as_str(), "up" | "down" | "unknown")
        })?;
    }
    Ok(())
}

pub fn validate_network_instance_payload(fields: &Value) -> Result<(), FactError> {
    let payload: NetworkInstanceStatePayload = serde_json::from_value(fields.clone())
        .map_err(|_| FactError::InvalidField("payload.fields.network_instance.state"))?;
    validate_common_instance(&payload)
}

pub fn validate_attachment_payload(fields: &Value) -> Result<(), FactError> {
    let payload: NetworkInstanceAttachmentPayload = serde_json::from_value(fields.clone())
        .map_err(|_| FactError::InvalidField("payload.fields.network_instance.attachment"))?;
    validate_common_attachment(&payload)
}
