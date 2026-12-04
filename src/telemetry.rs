use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

/// Versioned canonical operational-subject contract shared by OI-4 and its
/// consumers. The separator is NUL exactly because normal inventory identity
/// components reject control characters. Parsing is deliberately strict: a
/// malformed subject is unresolved evidence, never a best-effort split.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalOperationalSubject {
    /// Core admission/binding scope under which the operational evidence was
    /// authorized. This is not the IGP inventory identity-scope string.
    pub scope: String,
    /// Canonical inventory device identity. Management addresses are not
    /// accepted as a fallback by this contract.
    pub device_identity: String,
}

impl CanonicalOperationalSubject {
    pub const SEPARATOR: char = '\u{0}';
    pub const MAX_COMPONENT_BYTES: usize = 512;

    pub fn new(
        scope: impl Into<String>,
        device_identity: impl Into<String>,
    ) -> Result<Self, String> {
        let subject = Self {
            scope: scope.into(),
            device_identity: device_identity.into(),
        };
        subject.validate()?;
        Ok(subject)
    }

    fn valid_component(value: &str) -> bool {
        !value.trim().is_empty()
            && value == value.trim()
            && value.len() <= Self::MAX_COMPONENT_BYTES
            && !value.chars().any(char::is_control)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !Self::valid_component(&self.scope) {
            return Err(
                "canonical operational subject scope is empty, malformed or too long".into(),
            );
        }
        if !Self::valid_component(&self.device_identity) {
            return Err(
                "canonical operational subject device identity is empty, malformed or too long"
                    .into(),
            );
        }
        // The canonical identity must be a stable namespaced inventory/external
        // identity, not the weaker management-address fallback. Bare IPv4/IPv6
        // literals and unqualified hostnames are therefore unsupported for
        // cross-protocol reconciliation even though legacy inventory rows may
        // still use them as address-keyed fallbacks.
        let namespaced = self
            .device_identity
            .split_once(':')
            .is_some_and(|(namespace, remainder)| !namespace.is_empty() && !remainder.is_empty());
        if self.device_identity.parse::<std::net::IpAddr>().is_ok() || !namespaced {
            return Err(
                "canonical operational subject device identity is not a stable namespaced inventory identity"
                    .into(),
            );
        }
        Ok(())
    }

    pub fn encode(&self) -> String {
        format!("{}{}{}", self.scope, Self::SEPARATOR, self.device_identity)
    }

    pub fn parse(encoded: &str) -> Result<Self, String> {
        if encoded.is_empty() || encoded.len() > Self::MAX_COMPONENT_BYTES * 2 + 1 {
            return Err("canonical operational subject is empty or too long".into());
        }
        let mut parts = encoded.split(Self::SEPARATOR);
        let scope = parts.next().unwrap_or_default();
        let device = parts.next().unwrap_or_default();
        if parts.next().is_some() {
            return Err("canonical operational subject contains ambiguous extra separators".into());
        }
        Self::new(scope, device)
    }

    /// Explicit compatibility mapping to retained IGP evidence. OI-4's scope
    /// is an operational authorization scope; retained IGP evidence instead
    /// carries the fixed inventory identity scope. A match therefore requires
    /// the exact canonical inventory device identity and the approved IGP
    /// inventory scope, and never treats equal device text in another identity
    /// scope as ownership.
    pub fn validate_igp_inventory_compatibility(
        &self,
        igp_identity_scope: &str,
        igp_canonical_device: &str,
    ) -> Result<(), String> {
        self.validate()?;
        if igp_identity_scope != crate::enrichment::native_routing::NATIVE_ROUTING_IDENTITY_SCOPE {
            return Err("IGP evidence identity scope is not the approved inventory scope".into());
        }
        if igp_canonical_device != self.device_identity {
            return Err("OI-4 canonical device and IGP canonical inventory device differ".into());
        }
        Ok(())
    }
}

/// Transport/receipt metadata for the narrowly selected critical
/// operational-observation family. This metadata is not a semantic fact and
/// does not replace `TypedFact::fact_id`; it preserves the immutable
/// collector-assigned observation position across durable receipt, replay and
/// projection so replayed evidence can be fenced idempotently.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CriticalObservationMetadata {
    pub observation_id: String,
    pub observation_class: String,
    /// Authenticated collector identity established at the trusted ingest boundary.
    /// Empty for legacy/directly constructed non-durable observations.
    pub collector_id: String,
    pub collector_epoch: String,
    pub collector_sequence: u64,
    pub collector_received_at_ns: i64,
    /// Core-host realtime-clock time when the trusted ingest boundary received
    /// the admission request. Zero means no core-local receipt measurement is
    /// available (legacy/direct in-process evidence).
    pub core_received_at_ns: i64,
    /// Core-host realtime-clock time at which the durable receipt transaction
    /// accepted the immutable evidence. Zero means the evidence has no durable
    /// core admission boundary.
    pub durable_accepted_at_ns: i64,
    pub event_time_quality: String,
    /// Canonical inventory identity and authorization scope resolved at the
    /// core admission boundary. These are intentionally absent from the
    /// collector-assigned transport identity: collectors provide evidence
    /// about a target, while the trusted core registry decides which canonical
    /// scoped subject that evidence may affect. Empty means legacy/unscoped
    /// test or pre-admission data and must not be treated as cross-scope
    /// authority.
    pub device_identity: String,
    pub scope: String,
    /// Core-owned assignment/execution ordering established at admission.
    /// These are not collector transport clocks: collector epoch/sequence are
    /// compared only after this authority rank is equal.
    pub authority_epoch: u64,
    pub authority_instance: u64,
    pub collector_session_generation: u64,
    pub execution_generation: u64,
    /// Durable receipt lifecycle classification assigned at atomic admission.
    /// Empty means legacy/directly constructed data that has no durable
    /// classification and must not be treated as witnessed transition evidence.
    pub lifecycle: String,
    /// Internal core-only marker for bounded recovery republication. Replay is
    /// allowed to requalify against current registry/binding authority without
    /// requiring the original pre-restart session to remain open; live queued
    /// telemetry does not receive that allowance. This flag is never accepted
    /// from collector wire input.
    pub recovery_replay: bool,
}

/// Core-qualified acquisition authority for typed metric evidence. This is
/// deliberately lighter than the critical receipt metadata: it carries the
/// canonical scoped subject and execution rank needed for deterministic metric
/// continuity, but it is not a durable receipt position and does not make the
/// numeric path critical evidence.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricAuthorityMetadata {
    /// Canonical inventory external identity resolved by the trusted core.
    pub device_identity: String,
    /// Collector binding/inventory scope resolved by the trusted core.
    pub scope: String,
    /// Authenticated collector that owns the verified acquisition execution.
    pub collector_id: String,
    pub authority_epoch: u64,
    pub authority_instance: u64,
    pub collector_session_generation: u64,
    pub execution_generation: u64,
    /// Set only by the trusted core write path when authority that was valid
    /// at ingress failed graph-execution-time revalidation. The metadata is
    /// retained so the typed processor can suppress the exact prior continuity
    /// domain fail-closed; it is no longer proof of current authority.
    pub authority_suppressed: bool,
}

impl MetricAuthorityMetadata {
    pub fn rank(&self) -> (u64, u64, u64, u64) {
        (
            self.authority_epoch,
            self.authority_instance,
            self.collector_session_generation,
            self.execution_generation,
        )
    }

    pub fn canonical_subject(&self) -> String {
        CanonicalOperationalSubject::new(&self.scope, &self.device_identity)
            .map(|subject| subject.encode())
            .unwrap_or_default()
    }
}

/// A single decoded gNMI update forwarded from any subscriber task.
#[derive(Debug, Clone)]
pub struct TelemetryUpdate {
    pub target: String,
    pub vendor: String,
    /// Configured hostname for this device (e.g. "srl1"). Empty when not configured.
    pub hostname: String,
    pub role: String,
    pub site: String,
    pub timestamp_ns: i64,
    pub path: String,
    pub value: JsonValue,
    /// Acquisition plan identity that produced this observation (gNMI
    /// subscriber path only). Empty for non-plan producers and legacy data.
    pub plan_id: String,
    /// Device-facing subscription session that produced this observation.
    /// A new value is minted per Subscribe session; empty for producers
    /// without session provenance. Late data from a previous session must
    /// not satisfy current-session coverage.
    pub session_id: String,
    /// Producer protocol provenance (M5.2B): "gnmi" for device-facing
    /// gNMI subscription observations; empty for producers without an
    /// explicit protocol claim. Only "gnmi" observations carrying a
    /// registered current session may satisfy gNMI subscription coverage.
    pub source_protocol: String,
    /// Resolved structured gNMI path (notification prefix + update path
    /// elements, origin resolved) for device-facing subscription
    /// observations. This is the authoritative evidence path — `path`
    /// remains the flattened classifier/projection representation.
    /// Empty for non-gNMI producers and legacy data; such observations
    /// can never satisfy gNMI subscription coverage. Multiple entries
    /// occur when scalar leaves sharing a parent were grouped into one
    /// container-shaped update — each entry is one leaf's full path.
    pub gnmi_path: Vec<crate::proto::gnmi::Path>,
    /// Delete/tombstone evidence (M5.2B B3): true when this update
    /// reports that the resolved gNMI path was deleted from the
    /// device's data tree (gNMI `Notification.delete`). Carries no
    /// value; `value` is Null. Only updates from the current
    /// authorized session may invalidate subscription coverage.
    pub is_delete: bool,
    /// Authenticated collector identity that DELIVERED this observation,
    /// stamped by the core ingest boundary from the transport-verified
    /// collector grant — never decoded from the telemetry payload
    /// (M5.2B review B1). Empty for trusted in-process producers and
    /// unauthenticated development-compat ingestion; a non-empty value
    /// must equal the current session's owning collector for the
    /// observation to satisfy subscription coverage.
    pub collector_id: String,
    /// Present only for the selected critical durable-receipt observation
    /// family. Legacy/best-effort telemetry leaves this absent and follows
    /// the pre-existing volatile projection semantics.
    pub critical_observation: Option<CriticalObservationMetadata>,
    /// Core-qualified acquisition authority for the narrow typed interface
    /// metric family. This is populated only after registry assignment and
    /// subscription-session verification; absent means compatibility or
    /// provisional evidence, never authoritative typed measurement state.
    pub metric_authority: Option<MetricAuthorityMetadata>,
}

/// Classified form of a TelemetryUpdate after path parsing.
pub enum TelemetryEvent {
    InterfaceStats {
        if_name: String,
    },
    InterfaceSummary {
        if_name: String,
    },
    InterfaceDescription {
        if_name: String,
        description: String,
    },
    BfdSessionState {
        if_name: String,
        local_discriminator: String,
        /// Pre-extracted state object for blob-style updates.
        /// When None, callers read fields directly from `TelemetryUpdate::value`.
        state_value: Option<serde_json::Value>,
    },
    IsisAdjacencyState {
        system_id: String,
        if_name: String,
    },
    BgpNeighborState {
        peer_address: String,
        /// Pre-extracted `state` object for blob-style updates (e.g. XRd network-instances).
        /// When None, callers read fields directly from `TelemetryUpdate::value`.
        state_value: Option<serde_json::Value>,
    },
    LldpNeighbor {
        local_if: String,
        neighbor_id: String,
        /// Pre-normalized `{"chassis-id", "system-name", "port-id"}` for vendors
        /// whose native format differs from the flat-field shape expected by graph.rs.
        state_value: Option<serde_json::Value>,
    },
    /// Service discovery from interface descriptions
    ServiceEndpoint {
        if_name: String,
        service_type: String,
        service_name: String,
        confidence: f64,
    },
    /// QoS policy changes
    QoSPolicyChange {
        policy_name: String,
        action: String,
        interface_name: Option<String>,
    },
    /// Interface operational status change (up/down). Emitted as a BonsaiEvent;
    /// the Interface node itself is not updated (oper-status is not a counter).
    InterfaceOperStatus {
        if_name: String,
        oper_status: String,
    },
    SyslogEvent {
        category: String,
    },
    SyslogFact {
        fact_type: String,
    },
    SnmpTrap {
        event_type: String,
    },
    /// Structured fact extracted from SNMP varbinds via OID pattern matching.
    SnmpFact {
        fact_type: String,
    },
    /// gNMI ON_CHANGE notification on a subscribed config_path (admin-state, ingress-vni, etc.)
    ConfigChange {
        yang_path: String,
        new_value: serde_json::Value,
    },
    BmpPeerState,
    BmpRouteMonitoring,
    BmpInitiation,
    /// D4-11 T2: BMP STATISTICS_REPORT — update BgpSession stats counters.
    BmpStatisticsReport,
    BgpLsState,
    /// D4-20 T3: Environmental sensor reading — temperature, voltage, power, fan speed.
    EnvSensor {
        component_name: String,
        sensor_type: String,
    },
    /// D4-20 T3: Optical transceiver diagnostics — Rx/Tx power, temperature, bias.
    OpticsDiagnostics {
        if_name: String,
    },
    OtlpSpan {
        service_name: String,
        peer_address: String,
    },
    /// D4-10 T2: OTLP metric data point — updates Application node properties.
    /// `value` is `None` for histograms (cumulative count/sum evidence is
    /// carried in the payload fields instead) and must never be
    /// fabricated — a missing numeric is not a reported zero.
    OtlpMetrics {
        service_name: String,
        metric_name: String,
        value: Option<f64>,
        peer_address: String,
    },
    NetflowRecord {
        exporter_address: String,
        /// BN-021d: provisional per-source exporter key
        /// (`flowsrc/...`) — unique per collector/transport endpoint/
        /// protocol/observation-domain, never a canonical device id.
        exporter_id: String,
        src_address: String,
        /// BN-021d review: source port is part of the flow identity —
        /// two 5-tuples differing only in source port are distinct
        /// flows and must not merge into one AppFlow node.
        src_port: i64,
        dst_address: String,
        dst_port: i64,
        protocol: String,
        bytes_per_sec: f64,
        packets_per_sec: f64,
    },
    /// sFlow v5 sampled flow record — same AppFlow graph path as NetflowRecord.
    /// BN-021e: `exporter_id` is the provisional `sflowsrc/...` source key;
    /// `exporter_address` is the observed transport IP (evidence only).
    SflowRecord {
        exporter_address: String,
        exporter_id: String,
        src_address: String,
        /// Source port is part of the flow identity (full 5-tuple).
        src_port: i64,
        dst_address: String,
        dst_port: i64,
        protocol: String,
        bytes_per_sec: f64,
        packets_per_sec: f64,
        sampling_rate: u32,
    },
    /// sFlow v5 counter sample. BN-021e: `exporter_id` is the provisional
    /// `sflowsrc/...` source key — counter evidence is source-scoped and
    /// must not update canonical Interface state without verified ingress.
    SflowCounters {
        exporter_address: String,
        exporter_id: String,
        if_index: u32,
        if_speed: u64,
        in_octets: u64,
        out_octets: u64,
        in_errors: u32,
        out_errors: u32,
        in_discards: u32,
        out_discards: u32,
    },
    /// Coherent optical channel parameters (gNMI openconfig-terminal-device or SNMP DWDM MIB).
    OpticalChannel {
        channel_name: String,
    },
    /// PDU / UPS / PSU status update from SNMP trap or polling.
    PowerUnit {
        unit_name: String,
        kind: String,
    },
    Ignored,
}

/// Graph-authority class of a classified observation (BN-021g H1).
///
/// This is the SINGLE authority decision shared by the ingest
/// authorization boundary (`api.rs`) and the graph writer
/// (`graph/mod.rs`): both consume [`TelemetryEvent`], so the class a
/// record is authorized under is exactly the class the writer will
/// project — the writer can never reinterpret an authorized
/// representation as a different authority class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationAuthority {
    /// Source-scoped provisional evidence keyed by `*src/...` source
    /// keys (OTLP, NetFlow/IPFIX, sFlow, syslog, SNMP). These writers
    /// fail closed downstream: they never create canonical Device
    /// state, `CARRIES_FLOW`, or host-endpoint edges, and mark all
    /// identity `unverified`/`provisional`.
    Provisional,
    /// Canonical device/routing state (interfaces, BFD, IS-IS, BGP
    /// neighbors, LLDP, BMP, BGP-LS, config, environmental, optics,
    /// service/QoS projections). An authenticated collector may only
    /// project these for registry devices assigned to it.
    CanonicalDevice,
    /// The classifier produced no graph effect. Authorization is
    /// irrelevant — nothing is written.
    Ignored,
}

impl TelemetryEvent {
    /// Exhaustive authority classification. Adding a `TelemetryEvent`
    /// variant is a compile error here until an explicit authority
    /// decision is made — unknown event types can never silently
    /// become authorized canonical observations.
    pub fn authority(&self) -> ObservationAuthority {
        match self {
            TelemetryEvent::SyslogEvent { .. }
            | TelemetryEvent::SyslogFact { .. }
            | TelemetryEvent::SnmpTrap { .. }
            | TelemetryEvent::SnmpFact { .. }
            | TelemetryEvent::OtlpSpan { .. }
            | TelemetryEvent::OtlpMetrics { .. }
            | TelemetryEvent::NetflowRecord { .. }
            | TelemetryEvent::SflowRecord { .. }
            | TelemetryEvent::SflowCounters { .. } => ObservationAuthority::Provisional,
            TelemetryEvent::Ignored => ObservationAuthority::Ignored,
            // Every remaining variant writes canonical device/routing
            // state and is listed explicitly: a NEW TelemetryEvent
            // variant fails to compile here until it receives an
            // explicit authority decision.
            TelemetryEvent::InterfaceStats { .. }
            | TelemetryEvent::InterfaceSummary { .. }
            | TelemetryEvent::InterfaceDescription { .. }
            | TelemetryEvent::BfdSessionState { .. }
            | TelemetryEvent::IsisAdjacencyState { .. }
            | TelemetryEvent::BgpNeighborState { .. }
            | TelemetryEvent::LldpNeighbor { .. }
            | TelemetryEvent::ServiceEndpoint { .. }
            | TelemetryEvent::QoSPolicyChange { .. }
            | TelemetryEvent::InterfaceOperStatus { .. }
            | TelemetryEvent::ConfigChange { .. }
            | TelemetryEvent::BmpPeerState
            | TelemetryEvent::BmpRouteMonitoring
            | TelemetryEvent::BmpInitiation
            | TelemetryEvent::BmpStatisticsReport
            | TelemetryEvent::BgpLsState
            | TelemetryEvent::EnvSensor { .. }
            | TelemetryEvent::OpticsDiagnostics { .. }
            | TelemetryEvent::OpticalChannel { .. }
            | TelemetryEvent::PowerUnit { .. } => ObservationAuthority::CanonicalDevice,
        }
    }
}

impl TelemetryUpdate {
    pub fn classify(&self) -> TelemetryEvent {
        // ── Summarized paths (Collector summary mode) ───────────────────────
        if self.path.ends_with("/summary") {
            if let Some(name) = extract_bracketed(&self.path, "interface[name=") {
                return TelemetryEvent::InterfaceSummary { if_name: name };
            }
            if let Some(name) = extract_bracketed(&self.path, "interfaces/interface[name=") {
                return TelemetryEvent::InterfaceSummary { if_name: name };
            }
        }

        // ── SR Linux native paths ──────────────────────────────────────────────
        // interface[name=X]/statistics
        if self.path.contains("interface[name=")
            && self.path.ends_with("/statistics")
            && let Some(name) = extract_bracketed(&self.path, "interface[name=")
        {
            return TelemetryEvent::InterfaceStats { if_name: name };
        }

        // network-instance[name=default]/protocols/bgp/neighbor[peer-address=X]
        if self.path.contains("bgp/neighbor[peer-address=")
            && self.path.ends_with(']')
            && let Some(addr) = extract_bracketed(&self.path, "bgp/neighbor[peer-address=")
            && self.value.get("session-state").is_some()
        {
            return TelemetryEvent::BgpNeighborState {
                peer_address: addr,
                state_value: None,
            };
        }

        // SRL native: system/lldp/interface[name=X]/neighbor[id=Y]
        if self.path.contains("lldp/interface[name=")
            && self.path.contains("/neighbor[id=")
            && self.path.ends_with(']')
            && (self.is_delete || self.value.get("chassis-id").is_some())
            && let (Some(local_if), Some(neighbor_id)) = (
                extract_bracketed(&self.path, "lldp/interface[name="),
                extract_bracketed(&self.path, "neighbor[id="),
            )
        {
            return TelemetryEvent::LldpNeighbor {
                local_if,
                neighbor_id,
                state_value: None,
            };
        }

        // OC LLDP (cEOS): lldp/interfaces/interface[name=X]/neighbors/neighbor[id=Y]/state
        // cEOS sends chassis-id and system-name/port-id in SEPARATE notifications,
        // so trigger on any useful LLDP field, not just chassis-id.
        if self.path.contains("lldp/interfaces/interface[name=")
            && self.path.contains("/neighbors/neighbor[id=")
            && (self.path.ends_with("/state") || self.path.ends_with(']'))
            && (self.is_delete
                || json_find(&self.value, "chassis-id").is_some()
                || json_find(&self.value, "system-name").is_some()
                || json_find(&self.value, "port-id").is_some())
            && let (Some(local_if), Some(neighbor_id)) = (
                extract_bracketed(&self.path, "lldp/interfaces/interface[name="),
                extract_bracketed(&self.path, "neighbor[id="),
            )
        {
            return TelemetryEvent::LldpNeighbor {
                local_if,
                neighbor_id,
                state_value: None,
            };
        }

        // ── OpenConfig paths (XRd OC, cEOS, cRPD BGP) ────────────────────────
        // interfaces/interface[name=X]/state/counters
        if self.path.contains("interfaces/interface[name=")
            && self.path.ends_with("/state/counters")
            && let Some(name) = extract_bracketed(&self.path, "interfaces/interface[name=")
        {
            return TelemetryEvent::InterfaceStats { if_name: name };
        }

        // Interface description for service discovery
        if self.path.contains("interfaces/interface[name=")
            && self.path.ends_with("/state/description")
            && let Some(name) = extract_bracketed(&self.path, "interfaces/interface[name=")
            && let Some(description) = self.value.as_str()
        {
            return TelemetryEvent::InterfaceDescription {
                if_name: name,
                description: description.to_string(),
            };
        }

        // Enhanced interface counters for baseline computation
        if self.path.contains("interfaces/interface[name=")
            && (self.path.ends_with("/state/counters/in-octets")
                || self.path.ends_with("/state/counters/out-octets"))
            && let Some(name) = extract_bracketed(&self.path, "interfaces/interface[name=")
        {
            return TelemetryEvent::InterfaceStats { if_name: name };
        }

        // SRL native BFD: bfd/network-instance[name=X]/peer[local-discriminator=Y]
        // Peer sessions live under network-instance, not subinterface (subinterface holds config only).
        if self.path.contains("bfd/network-instance[name=")
            && self.path.contains("/peer[local-discriminator=")
            && (self.path.ends_with(']') || self.path.ends_with("/state"))
            && json_find(&self.value, "session-state").is_some()
            && let (Some(if_name), Some(local_discriminator)) = (
                extract_bracketed(&self.path, "network-instance[name="),
                extract_bracketed(&self.path, "peer[local-discriminator="),
            )
        {
            return TelemetryEvent::BfdSessionState {
                if_name,
                local_discriminator,
                state_value: None,
            };
        }

        // OpenConfig BFD: bfd/interfaces/interface[id=X]/peers/peer[local-discriminator=Y]/state
        if self.path.contains("bfd/interfaces/interface[id=")
            && self.path.contains("/peers/peer[local-discriminator=")
            && (self.path.ends_with("/state") || self.path.ends_with(']'))
            && json_find(&self.value, "session-state").is_some()
            && let (Some(if_name), Some(local_discriminator)) = (
                extract_bracketed(&self.path, "interface[id="),
                extract_bracketed(&self.path, "peer[local-discriminator="),
            )
        {
            return TelemetryEvent::BfdSessionState {
                if_name,
                local_discriminator,
                state_value: None,
            };
        }

        // .../bgp/neighbors/neighbor[neighbor-address=X] or .../neighbor[neighbor-address=X]/state
        if self.path.contains("neighbors/neighbor[neighbor-address=")
            && (self.path.ends_with(']') || self.path.ends_with("/state"))
            && self.value.get("session-state").is_some()
            && let Some(addr) = extract_bracketed(&self.path, "neighbor[neighbor-address=")
        {
            return TelemetryEvent::BgpNeighborState {
                peer_address: addr,
                state_value: None,
            };
        }

        // XRd ON_CHANGE BGP: path="network-instances", value is a partial OC tree blob.
        // Each notification covers exactly one neighbor. Navigate the nested JSON to extract
        // neighbor-address and state without requiring a specific sub-path.
        if self.path == "network-instances"
            && let Some(event) = walk_xrd_bgp_blob(&self.value)
        {
            return event;
        }

        // ── Cisco IOS-XR native (infra-statsd-oper generic-counters) ──────────
        // XRd drops the Cisco-IOS-XR-infra-statsd-oper: module prefix in responses,
        // so match on the key/tail patterns only. Key is `interface-name` (not `name`).
        if self.path.contains("interface[interface-name=")
            && self.path.ends_with("/generic-counters")
            && let Some(name) = extract_bracketed(&self.path, "interface[interface-name=")
        {
            return TelemetryEvent::InterfaceStats { if_name: name };
        }

        // ── Cisco IOS-XR native LLDP (ethernet-lldp-oper detail) ────────────────
        // path: lldp/nodes/node[node-name=X]/neighbors/details/detail[interface-name=Y][device-id=Z]
        // XRd drops the module prefix; keys: interface-name (local), device-id (neighbor system-name).
        if self.path.contains("lldp/nodes/node[node-name=")
            && self.path.contains("[interface-name=")
            && self.path.contains("[device-id=")
            && (self.is_delete || self.value.get("lldp-neighbor").is_some())
            && let (Some(local_if), Some(neighbor_id)) = (
                extract_bracketed(&self.path, "interface-name="),
                extract_bracketed(&self.path, "device-id="),
            )
        {
            let state_value = walk_xr_lldp_blob(&self.value);
            return TelemetryEvent::LldpNeighbor {
                local_if,
                neighbor_id,
                state_value,
            };
        }

        // ── SRL native oper-state (ON_CHANGE) ────────────────────────────────
        // Subscribed to interface[name=*]/oper-state (a scalar leaf).
        // The subscriber's leaf-grouping collects it at the parent container:
        //   path  = srl_nokia-interfaces:interface[name=X]   (no /oper-state suffix)
        //   value = {"oper-state": "up"|"down"}
        // Guard on the oper-state key so statistics updates at the same container don't match.
        if self.path.contains("interface[name=")
            && json_find(&self.value, "oper-state").is_some()
            && let Some(name) = extract_bracketed(&self.path, "interface[name=")
        {
            let status = json_str(&self.value, "oper-state").to_string();
            if !status.is_empty() {
                return TelemetryEvent::InterfaceOperStatus {
                    if_name: name,
                    oper_status: status,
                };
            }
        }

        // ── OC oper-status (cEOS leaf update) ────────────────────────────────
        // interfaces/interface[name=X]/state → {"oper-status": "UP"/"DOWN"}
        if self.path.contains("interfaces/interface[name=")
            && (self.path.ends_with("/state") || self.path.ends_with(']'))
            && json_find(&self.value, "oper-status").is_some()
            && let Some(name) = extract_bracketed(&self.path, "interface[name=")
        {
            let status = json_str(&self.value, "oper-status").to_lowercase();
            if !status.is_empty() {
                return TelemetryEvent::InterfaceOperStatus {
                    if_name: name,
                    oper_status: status,
                };
            }
        }

        // SRL native IS-IS adjacency.
        // SRL path: ...isis/instance[name=main]/interface[interface-name=Y]/adjacency[neighbor-system-id=A][adjacency-level=L2]
        // The adjacency node may appear with keys in either order.
        if self.path.contains("isis/instance[name=")
            && (self.path.contains("/adjacency[neighbor-system-id=")
                || self.path.contains("/adjacency[adjacency-level="))
        {
            let system_id = extract_bracketed(&self.path, "adjacency[neighbor-system-id=")
                .or_else(|| extract_bracketed(&self.path, "neighbor-system-id="));
            let if_name = extract_bracketed(&self.path, "interface[interface-name=");
            if let (Some(sid), Some(iface)) = (system_id, if_name) {
                return TelemetryEvent::IsisAdjacencyState {
                    system_id: sid,
                    if_name: iface,
                };
            }
        }

        if self.path.starts_with("signals/syslog/")
            && let Some(category) = self.path.rsplit('/').next()
            && !category.is_empty()
            && self.value.get("message").is_some()
        {
            return TelemetryEvent::SyslogEvent {
                category: category.to_string(),
            };
        }

        if self.path.starts_with("signals/syslog_fact/")
            && let Some(fact_type) = self.path.rsplit('/').next()
            && !fact_type.is_empty()
            && self.value.get("fields").is_some()
        {
            return TelemetryEvent::SyslogFact {
                fact_type: fact_type.to_string(),
            };
        }

        if self.path.starts_with("signals/snmp_fact/")
            && let Some(fact_type) = self.path.rsplit('/').next()
            && !fact_type.is_empty()
        {
            return TelemetryEvent::SnmpFact {
                fact_type: fact_type.to_string(),
            };
        }

        if self.path.starts_with("signals/snmp/")
            && let Some(event_type) = self.path.rsplit('/').next()
            && !event_type.is_empty()
        {
            return TelemetryEvent::SnmpTrap {
                event_type: event_type.to_string(),
            };
        }

        // Detect config-path subscriptions by known config leaf/container names.
        // These match paths from the config_paths: sections of path profiles.
        let leaf = self.path.rsplit('/').next().unwrap_or("");
        if matches!(
            leaf,
            "admin-state" | "ingress-vni" | "config" | "as-number" | "action"
        ) && !self
            .value
            .as_object()
            .map(|o| o.is_empty())
            .unwrap_or(false)
        {
            return TelemetryEvent::ConfigChange {
                yang_path: self.path.clone(),
                new_value: self.value.clone(),
            };
        }

        if self.path == "streaming/otlp/span" {
            let service_name = self
                .value
                .get("service_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let peer_address = self
                .value
                .get("peer_address")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            return TelemetryEvent::OtlpSpan {
                service_name,
                peer_address,
            };
        }

        if self.path == "streaming/otlp/metrics" {
            let service_name = self
                .value
                .get("service_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let metric_name = self
                .value
                .get("metric_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let value = self.value.get("value").and_then(|v| v.as_f64());
            let peer_address = self
                .value
                .get("peer_address")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            return TelemetryEvent::OtlpMetrics {
                service_name,
                metric_name,
                value,
                peer_address,
            };
        }

        if self.path == "streaming/netflow/flow" {
            let exporter_address = self
                .value
                .get("exporter_address")
                .and_then(|v| v.as_str())
                .unwrap_or(&self.target)
                .to_string();
            let src_address = self
                .value
                .get("src_address")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let src_port = self
                .value
                .get("src_port")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let dst_address = self
                .value
                .get("dst_address")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let dst_port = self
                .value
                .get("dst_port")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let protocol = self
                .value
                .get("protocol")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let bytes_per_sec = self
                .value
                .get("bytes_per_sec")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let packets_per_sec = self
                .value
                .get("packets_per_sec")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let exporter_id = self
                .value
                .get("exporter_id")
                .and_then(|v| v.as_str())
                .unwrap_or(exporter_address.as_str())
                .to_string();
            return TelemetryEvent::NetflowRecord {
                exporter_address,
                exporter_id,
                src_address,
                src_port,
                dst_address,
                dst_port,
                protocol,
                bytes_per_sec,
                packets_per_sec,
            };
        }

        if matches!(
            self.path.as_str(),
            "streaming/bmp/peer-up" | "streaming/bmp/peer-down" | "streaming/bmp/peer-state"
        ) {
            return TelemetryEvent::BmpPeerState;
        }

        if self.path == "streaming/bmp/route-monitoring" {
            return TelemetryEvent::BmpRouteMonitoring;
        }

        if self.path == "streaming/bmp/statistics" {
            return TelemetryEvent::BmpStatisticsReport;
        }

        if self.path == "streaming/sflow/flow" {
            let exporter_address = self
                .value
                .get("exporter_address")
                .and_then(|v| v.as_str())
                .unwrap_or(&self.target)
                .to_string();
            let exporter_id = self
                .value
                .get("exporter_id")
                .and_then(|v| v.as_str())
                .unwrap_or(exporter_address.as_str())
                .to_string();
            let src_address = self
                .value
                .get("src_address")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let src_port = self
                .value
                .get("src_port")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let dst_address = self
                .value
                .get("dst_address")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let dst_port = self
                .value
                .get("dst_port")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let protocol = self
                .value
                .get("protocol")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let bytes_per_sec = self
                .value
                .get("bytes_per_sec")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let packets_per_sec = self
                .value
                .get("packets_per_sec")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let sampling_rate = self
                .value
                .get("sampling_rate")
                .and_then(|v| v.as_u64())
                .unwrap_or(1) as u32;
            return TelemetryEvent::SflowRecord {
                exporter_address,
                exporter_id,
                src_address,
                src_port,
                dst_address,
                dst_port,
                protocol,
                bytes_per_sec,
                packets_per_sec,
                sampling_rate,
            };
        }

        if self.path == "streaming/sflow/counters" {
            let exporter_address = self
                .value
                .get("exporter_address")
                .and_then(|v| v.as_str())
                .unwrap_or(&self.target)
                .to_string();
            let exporter_id = self
                .value
                .get("exporter_id")
                .and_then(|v| v.as_str())
                .unwrap_or(exporter_address.as_str())
                .to_string();
            let if_index = self
                .value
                .get("if_index")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32;
            let if_speed = self
                .value
                .get("if_speed")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let in_octets = self
                .value
                .get("in_octets")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let out_octets = self
                .value
                .get("out_octets")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let in_errors = self
                .value
                .get("in_errors")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32;
            let out_errors = self
                .value
                .get("out_errors")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32;
            let in_discards = self
                .value
                .get("in_discards")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32;
            let out_discards = self
                .value
                .get("out_discards")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32;
            return TelemetryEvent::SflowCounters {
                exporter_address,
                exporter_id,
                if_index,
                if_speed,
                in_octets,
                out_octets,
                in_errors,
                out_errors,
                in_discards,
                out_discards,
            };
        }

        if self.path == "streaming/bmp/initiation" {
            return TelemetryEvent::BmpInitiation;
        }

        if self.path.starts_with("streaming/bgp-ls/") {
            return TelemetryEvent::BgpLsState;
        }

        // ── D4-20 T3: Environmental sensors (SRL chassis/component temp, XR envmon, OC platform) ──
        // SRL: platform/chassis/environment/temperature or platform/component[name=X]/temperature
        // XR:  Cisco-IOS-XR-envmon-oper:environment-monitoring/...
        // OC:  components/component[name=X]/state or components/component[name=X]/properties
        if (self.path.contains("platform/chassis/environment")
            || self.path.contains("platform/component")
            || self.path.contains("environment-monitoring")
            || (self.path.starts_with("components/component")
                && (self.path.ends_with("/state") || self.path.ends_with(']'))))
            && (json_find(&self.value, "temperature").is_some()
                || json_find(&self.value, "current-temperature").is_some()
                || json_find(&self.value, "temperature-input").is_some()
                || json_find(&self.value, "voltage").is_some()
                || json_find(&self.value, "fan-speed").is_some())
        {
            let component_name = extract_bracketed(&self.path, "component[name=")
                .or_else(|| extract_bracketed(&self.path, "component["))
                .unwrap_or_else(|| "chassis".to_string());
            let sensor_type = if json_find(&self.value, "fan-speed").is_some() {
                "fan"
            } else if json_find(&self.value, "voltage").is_some() {
                "voltage"
            } else {
                "temperature"
            };
            return TelemetryEvent::EnvSensor {
                component_name,
                sensor_type: sensor_type.to_string(),
            };
        }

        // ── D4-20 T3: Optics diagnostics (SRL transceiver, XR optics-oper, OC transceiver) ──
        // SRL: interface[name=X]/transceiver
        // XR:  optics-oper/optics-ports/optics-port[name=X]
        // OC:  components/component/transceiver
        if (self.path.contains("/transceiver") || self.path.contains("optics-ports/optics-port"))
            && (json_find(&self.value, "rx-power").is_some()
                || json_find(&self.value, "rx-optical-power").is_some()
                || json_find(&self.value, "receive-power").is_some()
                || json_find(&self.value, "tx-power").is_some())
        {
            let if_name = extract_bracketed(&self.path, "interface[name=")
                .or_else(|| extract_bracketed(&self.path, "optics-port[name="))
                .or_else(|| extract_bracketed(&self.path, "component[name="))
                .unwrap_or_default();
            return TelemetryEvent::OpticsDiagnostics { if_name };
        }

        TelemetryEvent::Ignored
    }
}

/// Walk an XRd `network-instances` blob to extract a single BGP neighbor state.
/// XRd sends one partial tree per neighbor: network-instance.protocols.protocol.bgp.neighbors.neighbor.
fn walk_xrd_bgp_blob(value: &JsonValue) -> Option<TelemetryEvent> {
    let neighbor = value
        .get("network-instance")?
        .get("protocols")?
        .get("protocol")?
        .get("bgp")?
        .get("neighbors")?
        .get("neighbor")?;
    let peer_address = neighbor.get("neighbor-address")?.as_str()?.to_string();
    let state = neighbor.get("state")?;
    json_find(state, "session-state")?;
    Some(TelemetryEvent::BgpNeighborState {
        peer_address,
        state_value: Some(state.clone()),
    })
}

/// Normalize an XRd `lldp/nodes/.../detail` blob.
///
/// Explicit BN-024 event boundary:
/// Multiple entries preserved in telemetry event: IMPLEMENTED
/// Typed model-driven normalization: PENDING
/// Multiple-neighbor downstream persistence: PENDING
/// Lifecycle-safe graph projection: PENDING
///
/// XR native represents `lldp-neighbor` either as one object or as an array.
/// The previous extraction silently selected index zero. Preserve every entry
/// in `neighbors` while retaining the first entry's flat keys at top level for
/// compatibility with the legacy graph writer. Missing fields stay absent in
/// the per-neighbor entries rather than being manufactured as empty strings;
/// the legacy writer remains responsible for its own compatibility coercion.
fn walk_xr_lldp_blob(value: &JsonValue) -> Option<JsonValue> {
    let nbr = value.get("lldp-neighbor")?;
    let entries: Vec<&JsonValue> = if let Some(items) = nbr.as_array() {
        items.iter().collect()
    } else {
        vec![nbr]
    };
    if entries.is_empty() {
        return None;
    }
    let mut normalized = Vec::with_capacity(entries.len());
    for entry in entries {
        let mut out = serde_json::Map::new();
        if let Some(v) = json_find(entry, "chassis-id").and_then(|v| v.as_str()) {
            out.insert("chassis-id".into(), v.into());
        }
        if let Some(v) = json_find(entry, "port-id-detail").and_then(|v| v.as_str()) {
            out.insert("port-id".into(), v.into());
        }
        if let Some(v) = entry
            .get("detail")
            .and_then(|d| json_find(d, "system-name"))
            .and_then(|v| v.as_str())
            .or_else(|| json_find(entry, "system-name").and_then(|v| v.as_str()))
        {
            out.insert("system-name".into(), v.into());
        }
        normalized.push(JsonValue::Object(out));
    }
    let mut top = normalized[0].as_object()?.clone();
    top.insert("neighbors".into(), JsonValue::Array(normalized));
    Some(JsonValue::Object(top))
}

#[cfg(test)]
mod tests {
    #[test]
    fn canonical_operational_subject_requires_exactly_two_strict_namespaced_components() {
        let subject =
            super::CanonicalOperationalSubject::new("lab", "inventory:lab:device:frr1").unwrap();
        assert_eq!(subject.encode(), "lab\u{0}inventory:lab:device:frr1");
        assert!(super::CanonicalOperationalSubject::parse(&subject.encode()).is_ok());
        for (scope, device) in [
            ("", "inventory:lab:device:frr1"),
            (" lab", "inventory:lab:device:frr1"),
            ("lab", ""),
            ("lab", "192.0.2.11"),
            ("lab", "frr1"),
            ("lab", "inventory:"),
            ("lab", ":frr1"),
        ] {
            assert!(
                super::CanonicalOperationalSubject::new(scope, device).is_err(),
                "malformed subject component accepted: {scope:?}/{device:?}"
            );
        }
        assert!(
            super::CanonicalOperationalSubject::parse("lab\0inventory:lab:device:frr1\0extra")
                .is_err()
        );
    }

    use super::{TelemetryEvent, TelemetryUpdate, walk_xr_lldp_blob};

    #[test]
    fn xr_lldp_multi_neighbor_blob_preserves_every_entry() {
        let value = serde_json::json!({
            "lldp-neighbor": [
                {"chassis-id": "aa:aa:aa:aa:aa:01", "port-id-detail": "GigabitEthernet0/0/0/1", "detail": {"system-name": "leaf1"}},
                {"chassis-id": "aa:aa:aa:aa:aa:02", "port-id-detail": "GigabitEthernet0/0/0/2", "detail": {"system-name": "leaf2"}}
            ]
        });
        let out = walk_xr_lldp_blob(&value).expect("multi-neighbor blob");
        let neighbors = out
            .get("neighbors")
            .and_then(|v| v.as_array())
            .expect("neighbor array");
        assert_eq!(neighbors.len(), 2);
        assert_eq!(
            neighbors[0].get("chassis-id").and_then(|v| v.as_str()),
            Some("aa:aa:aa:aa:aa:01")
        );
        assert_eq!(
            neighbors[1].get("chassis-id").and_then(|v| v.as_str()),
            Some("aa:aa:aa:aa:aa:02")
        );
        assert_eq!(
            out.get("chassis-id").and_then(|v| v.as_str()),
            Some("aa:aa:aa:aa:aa:01")
        );
    }

    #[test]
    fn xr_lldp_event_boundary_preserves_multi_entry_state_value() {
        let update = TelemetryUpdate {
            target: "xrd1".into(),
            vendor: "cisco".into(),
            hostname: "xrd1".into(),
            role: "spine".into(),
            site: "lab".into(),
            timestamp_ns: 1,
            path: "lldp/nodes/node[node-name=0/RP0/CPU0]/neighbors/details/detail[interface-name=GigabitEthernet0/0/0/0][device-id=leaf1]".into(),
            value: serde_json::json!({
                "lldp-neighbor": [
                    {"chassis-id":"aa:aa:aa:aa:aa:01","port-id-detail":"GigabitEthernet0/0/0/1","detail":{"system-name":"leaf1"}},
                    {"chassis-id":"aa:aa:aa:aa:aa:02","port-id-detail":"GigabitEthernet0/0/0/2","detail":{"system-name":"leaf2"}}
                ]
            }),
            plan_id: String::new(),
            session_id: String::new(),
            source_protocol: String::new(),
            gnmi_path: vec![],
            is_delete: false,
            collector_id: String::new(),
            metric_authority: None,
            critical_observation: None,
        };
        let TelemetryEvent::LldpNeighbor { state_value, .. } = update.classify() else {
            panic!("XR native detail must classify as LLDP neighbor");
        };
        let neighbors = state_value
            .as_ref()
            .and_then(|v| v.get("neighbors"))
            .and_then(|v| v.as_array())
            .expect("event boundary carries all normalized entries");
        assert_eq!(neighbors.len(), 2);
    }

    #[test]
    fn xr_lldp_missing_identity_fields_remain_absent_not_empty_strings() {
        let value = serde_json::json!({"lldp-neighbor": {"chassis-id": "aa:aa:aa:aa:aa:01"}});
        let out = walk_xr_lldp_blob(&value).expect("single-neighbor blob");
        let first = out.get("neighbors").and_then(|v| v.as_array()).unwrap();
        assert!(first[0].get("system-name").is_none());
        assert!(first[0].get("port-id").is_none());
    }
}

pub(crate) fn extract_bracketed(path: &str, prefix: &str) -> Option<String> {
    let start = path.find(prefix)? + prefix.len();
    let rest = &path[start..];
    let end = rest.find(']')?;
    Some(rest[..end].to_string())
}

/// Look up a JSON key, also accepting namespace-prefixed variants (cEOS JSON_IETF
/// returns keys like `"openconfig-interfaces:in-pkts"` instead of `"in-pkts"`).
pub(crate) fn json_find<'a>(obj: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    if let Some(v) = obj.get(key) {
        return Some(v);
    }
    let suffix = format!(":{key}");
    obj.as_object()?
        .iter()
        .find_map(|(k, v)| if k.ends_with(&suffix) { Some(v) } else { None })
}

/// Extract an i64 trying each key in order; first present key wins.
/// SR Linux sends counter values as quoted strings ("in-packets": "646").
pub fn json_i64(obj: &JsonValue, key: &str) -> i64 {
    match json_find(obj, key) {
        Some(JsonValue::Number(n)) => n.as_i64().unwrap_or(0),
        Some(JsonValue::String(s)) => s.parse().unwrap_or(0),
        _ => 0,
    }
}

/// Like json_i64 but tries multiple key names — handles SRL native vs OpenConfig naming.
pub fn json_i64_multi(obj: &JsonValue, keys: &[&str]) -> i64 {
    for key in keys {
        if json_find(obj, key).is_some() {
            return json_i64(obj, key);
        }
    }
    0
}

pub fn json_str<'a>(obj: &'a JsonValue, key: &str) -> &'a str {
    json_find(obj, key).and_then(|v| v.as_str()).unwrap_or("")
}

pub fn json_f64(obj: &JsonValue, key: &str) -> f64 {
    match json_find(obj, key) {
        Some(JsonValue::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(JsonValue::String(s)) => s.parse().unwrap_or(0.0),
        _ => 0.0,
    }
}
