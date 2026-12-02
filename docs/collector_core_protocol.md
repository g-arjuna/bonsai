# Collector-Core Protocol Contract

This document defines the versioned gRPC contract between Bonsai Collectors and the Bonsai Core.

## Protocol Versioning

The protocol uses a single monotonic integer `protocol_version` field in key ingest messages.

- **Current Version**: 7
- **Compatibility Policy**:
  - **Minor Skew**: Core logs a warning if a collector's version differs but is within the same major version (currently all v1).
  - **Major Skew**: Core may reject connections if the version is incompatible.

## RPC Surface

### `TelemetryIngest(stream TelemetryIngestUpdate) -> TelemetryIngestResponse`

Used by collectors to push decoded telemetry events to the core.

#### `TelemetryIngestUpdate`
| Field | Type | Description |
|---|---|---|
| `collector_id` | `string` | Stable identity of the collector. |
| `target` | `string` | IP:Port of the network device. |
| `vendor` | `string` | Device vendor (e.g., `nokia_srl`, `cisco_xr`). |
| `hostname` | `string` | Hostname of the device. |
| `timestamp_ns` | `int64` | Time of observation at the collector. |
| `path` | `string` | Normalized gNMI path. |
| `value_msgpack` | `bytes` | MessagePack encoded telemetry value (used in `raw` and `debounced` modes). |
| `protocol_version`| `uint32` | Version of the protocol used by the collector. |
| `interface_summary`| `InterfaceSummary` | Aggregated counter stats (used in `summary` mode). |

#### `TelemetryIngestResponse`
| Field | Type | Description |
|---|---|---|
| `accepted` | `uint64` | Number of records successfully processed. |
| `rejected` | `uint64` | Number of records **permanently** rejected (authorization denial, malformed payload, protocol major skew). |
| `error` | `string` | Error message if processing failed. |
| `protocol_version`| `uint32` | Version of the protocol used by the core. |

#### Acknowledgement contract (BN-021g H2)

The core consumes the **entire** client stream before sending
`TelemetryIngestResponse`. Every submitted record ends in exactly one
of two outcomes:

- **accepted** — decoded, authorized and published to the event bus;
- **rejected** — permanently refused (per-record authorization denial,
  undecodable payload, protocol major skew). Rejected records are
  *retired* by the collector: they are never replayed.

Therefore `accepted + rejected == records submitted` and the collector
queue may acknowledge (retire) the whole batch once the response
arrives. A response is only sent after the full stream is consumed —
if the RPC errors instead (network failure, store outage, retryable
internal error), **no** acknowledgement is written and the entire
batch is retained for at-least-once replay.

Caveats:

- "Accepted" means published to the in-memory event bus, not a
  durably committed graph write — at-least-once delivery, never
  exactly-once.
- Rejection is per-record and interleaving-safe: a denied record never
  blocks later legitimate records in the same batch.
- Protocol-version skew is verified on **every** record, not just the
  first: `check_protocol_compat` classifies equal versions as
  `Compatible`, non-equal same-major versions as `MinorSkew` (logged,
  record processed) and difference ≥10 or version 0 as `MajorSkew`
  (record permanently rejected). A major-skew record arriving after
  compatible records in the same stream is still rejected.
- The collector validates the response before acknowledging: the
  response `protocol_version` must not be major-skewed, and
  `accepted + rejected` must exactly equal the submitted record count
  (checked arithmetic — impossible or inconsistent accounting is a
  protocol violation). On any violation the collector writes **no**
  acknowledgement and retains the whole batch for replay — loud
  failure, never silent record loss.
- Cores predating `rejected` (field absent → 0) still consumed the
  whole stream and had no permanent per-record rejections, so their
  `accepted` count equals the submitted count and the strict equality
  still holds — old cores remain compatible.

## OI-1/OI-2 critical interface observation receipt (protocol v7)

Protocol v7 adds additive metadata for one explicitly selected critical
observation family: provenance-bearing gNMI interface oper-state observations
(`observation_class = "interface.oper_state"`). Records without
`observation_class` remain ordinary best-effort telemetry and are not
reinterpreted as durable evidence.

For a critical record the collector assigns immutable transport identity
before volatile event-bus fanout and journals the record first in the existing
collector disk queue:

- `observation_id`: stable idempotency key bound to the authenticated
  collector identity, collector process epoch and collector-local sequence;
- `collector_epoch` / `collector_sequence`: restart/replay identity dimensions
  (not a claimed device-generated gNMI sequence);
- `collector_received_at_ns`: collector receipt time, kept distinct from the
  source timestamp;
- `event_time_quality`: `source_reported_unverified` or `missing`; receipt
  time is never relabelled as device event time.

`TelemetryIngestResponse` remains backward compatible for legacy records:
`accepted` remains the volatile core-publish disposition and `rejected` is
terminal rejection. Critical records use disjoint receipt dispositions; a
replay duplicate may still be republished for projection recovery but is
counted as a duplicate rather than relabelled as a new acceptance. Two
new disjoint counts apply only to critical records: `durably_accepted` means
the immutable encoded observation was committed to the Core SQLite receipt
journal before volatile publication, and `duplicate_already_durable` means the
same immutable identity/content was already present. Per-record `outcomes` use
`durably_accepted`, `duplicate_already_durable` or `terminal_rejection`. A v7
collector must not advance its forwarding checkpoint across a critical record
unless that record has one of these explicit outcomes. For mixed batches the
accounting invariant is therefore:

```text
accepted + rejected + duplicate_already_durable == submitted
```

For batches containing no critical records the pre-v7 equality is unchanged
because the duplicate count is zero.

Durable acceptance is a replayable receipt boundary, not proof of graph
projection. Core startup performs one bounded initial replay pass in durable
admission order; it is not a claim that recovery finishes before live ingest
opens. A periodic bounded retry pass then replays rows whose projection state
remains `untracked`, `projection_failed` or retry-bounded
`authority_suppressed`. Count and byte limits are enforced while reading each
page, and a fair durable cursor prevents an early corrupt or suppressed row
from starving independent later receipts. Replay reapplies the current
assignment/canonical-inventory boundary and the active scoped collector
binding: retained evidence whose collector assignment, canonical identity or
scope authorization has been revoked remains durable but is not republished as
authoritative telemetry. Before publication, replay also re-decodes the retained
protobuf and verifies its scalar receipt identity plus payload/evidence
digests against the originally admitted immutable fingerprint. A malformed or
contradictory row is marked `permanent_unresolved` without blocking independent
receipts. The graph-writer subscriber uses the
single write coordinator's synchronous critical-write acknowledgement; only a
successful graph transaction marks a receipt `projected`, while a successful
fenced no-op is recorded distinctly as `historical_not_current` or
`authority_suppressed`. Event-bus enqueue, writer-queue insertion and
downstream broadcast delivery never count as projection completion. Retryable
projection failure is bounded and becomes explicitly permanent rather than
causing unbounded retry activity. Authority-suppressed automatic reconsideration
is likewise bounded at eight recorded attempts. After that budget, recovery is
not promised to be automatic: an operator must first restore the intended
assignment/binding and then explicitly requeue the retained receipt for one
fresh bounded replay cycle (`requeue_authority_suppressed_observation_projection`).
This is a narrow recovery operation, not a general-purpose recovery UI. The
narrow critical family bypasses the
best-effort signal-policy drop surface after authenticated admission so a
policy-disabled gNMI write cannot masquerade as successful critical projection.

Duplicate replay may be republished only while recovery is still needed
(`untracked`, retryable `projection_failed` or retry-bounded
`authority_suppressed`). An exact retry is answered from the originally admitted
immutable evidence and authority metadata; it is not reinterpreted under newly
granted authority. Retries after the original session completes or after
assignment authority is replaced remain idempotent duplicates when the immutable
evidence matches, while changed immutable evidence under the same observation
identity is contradictory and terminal. Already `projected` or
`historical_not_current` receipts are not unnecessarily republished. Projection
carries the immutable collector epoch/sequence
position and fences duplicate or stale source positions instead of fabricating
a second transition. Collector epochs are fixed-width hexadecimal positions
made from millisecond time, a persistent restart counter and a per-startup
random discriminator guarding state-file loss; they are not claimed to be
device-generated ordering. Once critical positioned evidence
exists for a subject, unpositioned legacy telemetry cannot overwrite that
positioned state. A first observed down state is receipt-classified as a
baseline observation, not as a witnessed up→down transition. A new subscription
session begins with a reconnect baseline. Explicit gNMI deletes are
withdrawals. A delayed valid observation at an older but unowned position is
retained as `stale_evidence`; it is ineligible to overwrite newer current
projection but is not terminally destroyed as historical evidence. A different
observation at the same collector/epoch/sequence position is a conflict and is
terminally rejected.

Session qualification distinguishes an open verified execution from fully
synchronized coverage. The production collector emits `submitted` before initial
baseline observations and `synchronized` only after the device sync marker, but
lifecycle and telemetry travel on independent core-facing streams. Core critical
admission therefore treats the verified open fence-head execution
(`submitted`/`synchronizing`/`synchronized`) as current execution evidence while
keeping synchronized coverage authority restricted to the existing synchronized
session contract. If the lifecycle record has not yet arrived, admission uses a
short bounded qualification wait for that exact verified session claim; an
unknown or fabricated claim never acquires authority, and expiry remains an
explicit rejection rather than unverified admission. Initial baseline values do
not fabricate synchronized coverage or witnessed transitions.

Critical interface identity is extracted from the structured gNMI path
evidence when present and production admission requires that evidence; the
flattened display path remains only classifier compatibility input. Physical
interfaces and subinterfaces are exact distinct key values, never inferred
from dotted display-name shape. Critical graph projection deliberately uses
the existing canonical interface entity (`management-address:interface-name`)
shared by ordinary, native and critical evidence; it does not create a second
`crit-if` authority. The selected operational receipt path preserves scoped
evidence identity in SQLite and on projection metadata, but current-state
graph projection is restricted to subjects representable unambiguously by
that existing canonical graph identity. Conflicting same-address scoped
subjects are retained as receipt evidence but are explicitly suppressed from
graph mutation rather than merged incorrectly or represented through a second
interface authority. Scope is part of the canonical projection subject: the same
external device identity in a different scope is a conflicting scoped subject,
not a silent migration or merge. Legitimate operator-intended scope migration is
therefore explicit operational maintenance in this increment — retire/rebuild the
affected canonical graph state or perform a future scoped graph migration — it is
not inferred from telemetry. This is not full multi-tenant graph identity support.

Current-state freshness is ordered first by core-owned authority position
(`authority_epoch`, `authority_instance`, verified collector-session
generation and execution generation), then by collector-local transport epoch
and sequence inside that authority domain. Collector-local epochs are never
compared across independent authority domains. Graph rows carry an explicit
`projection_authority_state`: rows migrated before the fence are the narrow
all-zero `legacy` shape, while positioned rows must have complete consistent
authority/source metadata. Partial, contradictory, negative, unexpectedly
typed or unreadable authority metadata fails closed and must not be interpreted
as safely unpositioned state. Critical lifecycle metadata is propagated into
graph event generation: witnessed transitions may emit transition events,
while baseline/reconnect/unknown-interval evidence updates current state
without fabricating an up→down transition; stale historical evidence is
suppressed from current projection. In particular, `stale_evidence` can never
become current state merely because the graph is empty, rebuilt or contains only
legacy unpositioned interface state.

Execution-time qualification is performed again when the single write
coordinator dequeues a critical write. Live telemetry must still match the
canonical target, active scoped binding, current assignment-authority instance,
collector registration generation and open fence-head execution. This fences the
deterministic withdrawal window between durable admission and graph execution.
Recovery replay cannot require the original pre-restart session or core-boot
authority instance to remain active; instead it revalidates current canonical
assignment and active scoped binding while durable lifecycle and graph authority
positions continue to fence obsolete evidence. Authority validation and graph
mutation are not one atomic cross-store transaction: a revocation can still
interleave after validation and before the graph commit. The remaining race is
narrowed by the single writer and execution-time check, but no stronger
cross-store linearizability is claimed.

Terminal critical rejections — including authenticated but undecodable
critical payloads — are recorded in a bounded Core rejection ledger before the
checkpoint may retire them. Unauthenticated critical input is not written to
that ledger and fails the stream before mutation. The ledger is negative disposition
evidence only; it never authorizes projection.

The selected boundary is intentionally narrow. It is not universal telemetry
durability, a second collector spool, a second event bus, a second graph
authority, or a claim that events lost before collector receipt can be
reconstructed. Current implementation limits are one MiB per encoded record,
100,000 critical receipt rows, 1 GiB of positive critical receipt payload
bytes and 256 MiB of bounded terminal-rejection copies; collector queue
exhaustion backpressures critical admission rather than
silently falling back to the volatile path. Critical records are exempt from
collector-queue age/size eviction while unacknowledged; if only critical
evidence remains above the configured byte limit, new critical admission is
backpressured and the queue emits operator metrics/logs rather than silently
discarding evidence. There is no separate collector retention-gap spool.

Core positive receipt retention is deliberately fail-closed in this slice:
`projected` rows are retained as duplicate/conflict and bounded historical
evidence, no age-, count- or projection-based reclamation is implemented, and
new distinct receipts become retryable-quota failures once the row or payload
byte bound is reached. SQLite page free space and WAL file growth are not
independently bounded beyond payload accounting. This is a bounded operational
limitation, not a sustainable long-term time-series retention contract.

Deployment-mode boundary: the durable journal-first collector admission hook is
installed in remote collector-only mode before device-facing producers can
publish. Combined `mode=all` local in-process acquisition remains on the
pre-existing volatile path in this increment and is explicitly outside the
durable-receipt claim; core-only mode does not acquire device telemetry. Remote
collector replay/forwarded records already carry collector identity and cannot
re-enter the collector admission hook.

## OI-3 typed interface metric boundary

The durable receipt contract intentionally carries observation time, receipt
time, canonical scoped interface identity, lifecycle and source/session
provenance as separate fields so typed counters can reuse them. OI-3 implements
that narrow production slice for positively supported physical-interface
OpenConfig and SR Linux counter paths plus OpenConfig operational speed:
metric kind, lossless unsigned value, semantic unit, direction, counter width,
source continuity domain, source event time, bounded same-source reorder,
reset/wrap qualification, interval status and directional utilization are
represented in the versioned `typed_interface_metrics_json` evidence document.
Both the structured object form and the explicitly qualified scalar leaf form
of those same supported counter paths use the production typed metric path;
scalar support does not broaden the metric-family or NOS profile.
Exact u64 values and timestamps are decimal strings in that document; legacy
INT64 graph/API fields are compatibility-only and remain absent when a value
is missing, invalid, contradictory or unrepresentable.

Numeric metric authority is core-generated after authenticated ingest; it is
not a collector-supplied permission field. Qualification binds the registry
assignment, canonical external device identity, scoped collector binding,
verified collector session and current open fence-head execution. The single
write coordinator revalidates that authority when a batch reaches graph
execution. Revoked/replaced authority is marked `authority_suppressed` and
therefore cannot update authoritative current typed metric state, although
non-authoritative raw/compatibility evidence may still be retained. Device
event time orders samples only inside a verified acquisition domain; it is not
a substitute for authority ordering.

Persisted typed metric effects share one authority fence: current sample
replacement/invalidation, finalized and provisional interval mutation,
eviction tombstones and legacy compatibility updates are each qualified by the
canonical scoped subject, external device identity, collector binding, source
session/continuity generation and core-generated authority execution. A merge
decision of `Keep` is not permission to mutate persisted state, and missing or
obsolete invalidation authority cannot erase newer evidence. Eviction notices
are routed by the evicted owner identity rather than the triggering device or
interface-name collision, and delayed eviction/invalidation cannot invalidate
a newer continuity generation. Finalized historical intervals are immutable;
speed establishment, change, withdrawal, contradiction or eviction requalifies
only current/provisional utilization state and is emitted for graph
persistence immediately rather than waiting for an unrelated counter sample.
Legacy counter compatibility follows the accepted typed disposition, so
suppressed, stale, scoped-colliding or unrepresentable observations cannot
independently replace or clear compatibility fields.

The persisted document also has an interface-level ownership fence. The legacy
`Interface` node remains keyed by management address and interface name, so it
cannot represent two canonical scoped subjects at once. The first verified
typed effect establishes the document's canonical scoped owner; effects for a
different canonical scoped subject are suppressed fail-closed even when their
metric IDs do not collide (for example scope A receive-octets versus scope B
transmit-octets). This is a correctness fence, not a multi-tenant graph
migration.

`lifecycle = "current"` in `typed_interface_metrics_json` means latest
persisted evidence in its continuity, not proof of present authority. Every
sample is explicitly `last_known_unvalidated` for consumer purposes and every
interval carries a conservative eligibility classification. If an eviction
notice is dropped, the core restarts, a source stops producing observations,
or authority is withdrawn without a subsequent metric observation, the exact
persisted measurement may remain visible only as historical/last-known
evidence. A global eviction-notice drop counter does not prove per-series
invalidation. Correlation and other consumers must not use such a sample as a
presently authoritative condition unless they positively revalidate the exact
canonical subject, continuity domain, authority and session at consumption
time. Finalized intervals remain usable as historical event-time measurements
within their documented qualification; they are not current-state proof.

This is not a general time-series database or universal metric ABI. XR/Junos
native interface counters remain explicit unsupported typed subjects while
their legacy compatibility projection is preserved. The processor state is
volatile and bounded; restart creates a fresh conservative baseline rather
than claiming cross-restart source continuity. Prometheus remote-write remains
an f64 output conversion boundary and is not the canonical exact metric
representation.

Legacy counter summarization is compatibility evidence only. Session-bearing
gNMI counter observations bypass both debounce dropping and mixed-session
summary substitution so per-session event-time evidence reaches the core raw.
Mixed legacy summaries never overwrite newer typed metric evidence.

## Forwarding Modes

The collector can be configured in one of three forwarding modes via `[collector.filter.counter_forward_mode]`:

### 1. `raw`
Every decoded gNMI update is forwarded immediately to the core. No filtering is performed.

### 2. `debounced` (Default)
Legacy counter updates without authoritative gNMI session provenance are filtered at the collector side. If multiple updates for the same (device, interface) arrive within the `counter_debounce_secs` window, only the first one is forwarded; others are dropped. Session-bearing gNMI counter observations are always forwarded raw because debounce would destroy event-time continuity evidence.

### 3. `summary`
Legacy counter updates without authoritative gNMI session provenance are aggregated into 60-second UTC-aligned windows. A single `InterfaceSummary` message is sent per interface per minute, containing compatibility `min`, `max`, `mean` and wall-clock `delta` values. These summaries are not typed OI-3 rates and are not reset/counter-wrap qualified. Session-bearing gNMI counter observations bypass summarization and are forwarded raw.

Non-counter events (e.g., BGP state changes, interface oper-status) are always forwarded immediately regardless of the mode.

## M6E — Authenticated remote YANG discovery

Two additive RPCs on the collector→Core channel carry bounded,
Core-issued YANG discovery jobs. They reuse the same mTLS/token
authenticated session as registration, heartbeat and telemetry; there
is no inbound collector management server.

### Capability advertisement

`CollectorIdentity.features` (repeated string) advertises explicit
capabilities. Remote discovery requires BOTH
`protocol_version >= 6` (`YANG_DISCOVERY_CONTRACT_VERSION`) AND the
`yang_discovery_v1` feature flag on the collector's **active** session.
A session lacking either receives `discovery_supported=false` and zero
executable jobs — a pre-contract collector can never be handed work it
cannot understand.

### `PollYangDiscoveryJobs(PollYangDiscoveryJobsRequest) -> PollYangDiscoveryJobsResponse`

Collector-initiated bounded poll (the collector drives; Core never
pushes jobs into the assignment stream, so subscription lifecycle is
untouched). Requires a transport-attested, credential-bound collector
principal — a shared PSK alone never authorizes credential-bearing
remote discovery.

Request: `collector_id`, `protocol_version`.
Response: `jobs` (bounded batch, stamped with the current
`collector_session_generation`, `authority_epoch`,
`assignment_generation`, device identity, datastore, deadline),
`cancelled_job_ids`, `discovery_supported`.

Core-side poll semantics: lazily expires deadline-passed jobs,
cancels jobs whose device binding is gone (`device_removed`) or whose
authority was superseded (`device_binding_changed` →
`stale_authority`), and re-delivers `dispatched` jobs under a NEW
session generation after reconnect. Duplicate delivery is expected
and safe.

### `SubmitYangDiscoveryResult(YangDiscoveryResult) -> YangDiscoveryResultAck`

Submits bounded discovery evidence (or an explicit job-level failure
outcome). Core validates, in order: authenticated principal ==
claimed `collector_id` == job's assigned collector; job exists,
pending and within deadline; session generation, authority epoch and
assignment generation still current; canonical device identity and
current assignment; protocol compatibility; payload size and JSON
structural validity; observation-time bounds; out-of-order fencing
(older jobs never supersede newer accepted evidence).

Only then does Core deserialize the evidence, load the verified active
catalogue, resolve effective applicability with the M6C-1 resolver and
persist a normal snapshot — identical to the Core-direct path.

Ack: `accepted`, `reason` (machine-readable rejection/failure
classification), `snapshot_id`, `duplicate` (idempotent replay of an
identical completed result).

### Evidence contents and limits

`capabilities_json` / `yang_library_json` carry the serialized
`CapabilityEvidence` / `YangLibraryOutcome` produced by the same
acquisition primitives as Core-direct discovery. Bounds:
`YANG_DISCOVERY_MAX_EVIDENCE_BYTES` (4 MiB per payload),
`YANG_DISCOVERY_MAX_DIAGNOSTICS` (64), module/module-set/recursion
bounds inside the shared parser, per-collector (8), per-device (2) and
global (256) active-job caps, 8-job poll batch, 90 s collector-side
execution budget inside the durable job deadline (default 120 s,
max 600 s). Oversized payloads are rejected outright — never truncated
into apparently complete evidence.

### What the collector must never do

No gNMI Set, no Subscribe changes, no subscription restarts, no
approval of collection plans, no authoritative path decisions, no
arbitrary network targets, no credentials in job payloads, evidence,
snapshots, logs or durable job rows. A hung device is isolated in a
bounded worker (max 2 concurrent per collector) and cannot block
heartbeats, assignment updates, withdrawal or shutdown.
