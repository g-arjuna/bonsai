# Existing production correlation audit — OI-4 baseline

## Production entry points

`src/graph/mod.rs::write_state_change_event` persists canonical `StateChangeEvent` rows and then calls `semantic_key_for_event`/`CorrelationBuffer::record`. Provisional syslog/SNMP/OTLP events use `write_provisional_state_change_event`; they preserve source-scoped evidence but do not upsert canonical devices and do not write `REPORTED_BY` edges. Interface oper-state transitions enter through `emit_oper_status_event`; explicit deletes enter through `emit_oper_status_withdrawal`. Typed OI-3 metric samples/intervals enter through `write_interface` and `write_interface_metric_evidence_only` after the bounded `InterfaceMetricProcessor` revalidates canonical authority and lifecycle.

`src/server_startup.rs` drains the legacy correlation buffer every 10 seconds and writes `DetectionEvent` rows through the existing priority write-coordinator path when available, otherwise `GraphStore::write_detection`. Observability HTTP consumers (`detections`, incident grouping, investigation chain/trace surfaces) read those existing `DetectionEvent` and `StateChangeEvent` rows. MCP/investigation consumers use the same graph read model.

## Legacy semantics confirmed

- `CorrelationKey` is `(device_address, semantic_type, sub_key)`; device address is a management/bare address, not canonical scoped identity.
- `PendingCorrelation::opened_at` is `Instant::now()`. Expiration is processing/arrival-time based (`elapsed()`), so collector delay, core scheduling and replay speed change membership.
- Empty sub-key wildcard matching attaches to exactly one currently active candidate; therefore arrival order can decide the subject. A rich later key can upgrade an empty-sub-key slot. This is compatibility alert coalescing, not positive evidence identity.
- The first-arriving signal supplies `first_signal_ns` and `detail_json`; later evidence only contributes IDs/source types. First arrival is not earliest event time, highest authority, cause or best explanation.
- Active slots are a map keyed by correlation key. Expired slots are also accumulated in an internal vector until a sweep. There is no explicit total memory/byte/cardinality bound independent of source cardinality and consumer delay.
- The legacy buffer remains in place for compatibility notification coalescing. OI-4 does not treat it as authoritative evidence correlation or remove existing consumers in this increment.

## Identity/time/durability findings

- Critical gNMI interface observations carry durable receipt identity, lifecycle, canonical scoped device identity/scope, collector receipt time and authority position after the trusted ingest path.
- Legacy/unpositioned interface observations lack that authority and must not seed authoritative episodes.
- OI-3 typed metric samples and finalized/provisional intervals carry exact canonical scoped subject, continuity domain, event-time bounds, authority rank and lifecycle/validity qualification. Persisted measurements are conservative last-known evidence, not automatically current authority.
- Syslog and SNMP facts are currently unauthenticated candidate evidence even when a unique candidate probe exists. They may corroborate only as explicitly unverified/unresolved evidence; they must never wildcard-promote into exact subject association. No positively authenticated syslog/SNMP interface ingress exists in the inspected production path, so OI-4 does not fabricate one.
- Critical receipt durability is separate from correlation delivery. Broadcast input and detection output are best-effort derived evidence; losing them is coverage loss, not loss of the original critical receipt.
