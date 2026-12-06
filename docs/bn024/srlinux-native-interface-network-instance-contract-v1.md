# Nokia SR Linux native interface/network-instance contract v1

Date: 2026-12-06 UTC. This document records the bounded BN-024-06/07
shadow-only vertical slice. It is a feature contract and evidence audit, not
live vendor qualification and not authoritative projection approval.

## Source and artifact audit

Genuine historical SR Linux evidence establishes:

- virtual-lab artifact `ghcr.io/nokia/srlinux@sha256:ad3d4a533674cf2e2e7321fef38806a6c66e3d56a3e8693c45fc2b4206078dd6`;
- observed software description/version family `SRLinux-v26.3.1-410-g98ed16c774c` on platform `7220 IXR-D2L` in the M6F laboratory evidence;
- gNMI `0.10.0` and JSON_IETF support;
- capability model identities/revisions:
  - `urn:nokia.com:srlinux:chassis:interfaces:srl_nokia-interfaces` `2026-03-31`;
  - `urn:nokia.com:srlinux:chassis:if-ip:srl_nokia-if-ip` `2026-03-31`;
  - `urn:nokia.com:srlinux:net-inst:network-instance:srl_nokia-network-instance` `2026-03-31`;
- schema applicability for `/interface[name]/subinterface[index]`, subinterface IPv4/IPv6 address list entries and `/network-instance[name]/interface` attachment structures.

Important evidence limitation: the preserved genuine `subscribe-once.json`
captured `/interface[name=*]/statistics`; it proves live model/gNMI
interoperability for that narrow statistics subscription, but it does **not**
contain sufficient operational interface hierarchy, addressing or
network-instance attachment payloads for independent expected-value semantic
qualification. No genuine captured network-instance object population was
located in the audited M6 evidence. Controlled typed-protobuf payloads used by
the implementation are therefore model-contract controls, not genuine vendor
capture artifacts and not live qualification.

## Bounded acquisition contract

Profile: `srlinux-native-interface-network-instance-once-v1`.

Exact inventory artifact required:
`ghcr.io/nokia/srlinux@sha256:ad3d4a533674cf2e2e7321fef38806a6c66e3d56a3e8693c45fc2b4206078dd6`.
This is virtual SR Linux artifact qualification only. It does not transfer to
physical Nokia hardware, SR OS, other SR Linux releases, optics, queues or ASIC
behavior.

Two independent bounded typed-protobuf Subscribe ONCE acquisitions are used:

1. origin `srl_nokia-interfaces`, path `/srl_nokia-interfaces:interface[name=*]`;
2. origin `srl_nokia-network-instance`, path `/srl_nokia-network-instance:network-instance[name=*]`.

The implementation reuses the shared model-driven transport seam: connection,
credential metadata, TLS/plaintext security resolution, capability discovery,
encoding selection, deadlines, cancellation and bounded response accounting.
It does not implement a second gNMI client framework. The two families are
independent captures; they are not an atomic device snapshot.

Receipt-bound dispatch is used through the existing `NormalizerRegistry`, but
that registry still cannot atomically express a complete multifamily capture
envelope or independent retention lifecycle. This is the same architectural
limitation carried forward from the FRR/EOS multifamily slices. The SR Linux
implementation therefore keeps family-specific validation inside the bounded
normalizer/acquisition implementation: each raw family capture must match its
fixed contract before normalization, while registry dispatch still supplies
implementation identity, revision, applicability and resource-limit admission.
This limitation must not be read as blanket multifamily registry support.

The accepted normalized source shape is deliberately narrow: object-valued
JSON_IETF updates at the exact native list identity, with strict path/module
ownership, key/payload identity consistency, exactly one terminal
`sync_response`, duplicate-key rejection, no deletes, no coalesced duplicates
and no atomic-notification interpretation. Leaf-level granular update merging
is unsupported in this increment and must fail closed rather than being
misread as an empty or complete population.

## Semantic contract

Interface evidence covers base interfaces and structured subinterfaces where
positively present:

- canonical inventory device and network namespace;
- base native interface name;
- structured subinterface index, including real index `0` and non-zero indexes;
- parent/child relationship;
- native interface type identity;
- administrative and operational state (`up/down/testing` for interface
  operational state; `lower-layer-down` is an oper-down reason, not an
  operational-state token);
- ifindex, MTU and subinterface IP MTU as distinct values;
- native speed tokens normalized to Mbps when positively present;
- canonical MAC address;
- description where present;
- IPv4 and IPv6 prefix strings validated as unicast address/prefix evidence.

Dotted names are never split to infer structured identity. Subinterface
identity comes from the native `subinterface[index]` key plus explicit native
name agreement when the name leaf is present in the accepted object payload.

Network-instance evidence covers native name, native type token and observed
administrative/operational state. A network-instance name is not a route
distinguisher. The default instance is just the native instance named
`default`; no VRF/RD semantics are invented.

Configured attachment evidence requires structured
`interface-ref.interface` plus `interface-ref.subinterface`. The legacy
network-instance `interface/name` list key is treated as an opaque native key
and is not independent dotted-subinterface authority. If structured evidence
is absent, no positive attachment fact is emitted. Exact interface/subinterface
identity claimed by multiple network instances is contradictory: neither
membership is positively presented. Attachment evidence is configured source
evidence only; it is not operational membership, forwarding installation,
reachability or topology authority.

## Normalization, temporal behavior and lifecycle

The normalizer preserves source notification timestamps in explicit notes and
keeps them distinct from local receipt, acquisition start/completion,
normalization and persistence ingestion times. It does not fabricate validity
intervals. Repeated identical object updates are replay evidence; contradictory
same-entity object updates make the family unusable. Malformed or incomplete
families are not positive-empty populations. Positive-empty replacement is
permitted only for a synchronized complete family with no malformed, omitted
or resource-limited population evidence.

Interface and network-instance families retain independent capture IDs,
collector identity, model revisions, timestamps, outcomes, completeness,
digests, typed facts and latest-attempt evidence. A failed family does not
erase unrelated valid retained evidence. Mixed-generation family evidence is
not combined into a claimed current relationship snapshot.

## API/UI and qualification boundary

Authenticated retrieval and operator-only manual collection are exposed under
`/api/devices/{address}/native-interfaces/srlinux-native`. Speaker-scoped keys
must match the canonical inventory identity; tenant/VRF-constrained scoped
keys fail closed because this native surface has no tenant/RD ownership axis.
Remote collector assignment is explicit unsupported authority with no local
fallback. Automatic and explicit acquisition authority remain distinct;
disabled or explicit-plan-excluded acquisition is denied before network use.
Inventory, credential, collector or effective acquisition authority changes
during capture prevent usable publication.

DeviceDrawer presents the interface/subinterface hierarchy, addresses,
network-instance facts and configured attachment labels with per-family
outcomes/freshness. Presentation limits are explicit and are not population
counts. The UI must not infer operational membership, forwarding, reachability,
authoritative topology or graph promotion.

Current qualification ceiling:

- controlled production-path wiring: PASS (typed-protobuf controlled server through production acquisition and authenticated API);
- shadow persistence/API/UI exposure: focused validation PASS;
- genuine live interface/network-instance payload validation: NOT_EXECUTED;
- authoritative projection: NOT_PROMOTED;
- canonical L0-L3 for this increment: NOT_EXECUTED pending independent review.
