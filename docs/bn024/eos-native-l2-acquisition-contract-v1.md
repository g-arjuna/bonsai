# BN-024 EOS/cEOS native L2 acquisition contract v1

Status: review-candidate contract for the bounded EOS/cEOS increment. This is
experimental retained shadow evidence only. It is not live vendor qualification,
not authoritative topology/forwarding projection, and not broad EOS support.

## Source audit

Existing implementation assets inspected before implementation:

- `src/platform_registry.rs`: canonical platform `arista.eos`; aliases include
  `arista_ceos` and `ceos`; supported model declarations are `openconfig` and
  `arista-exp-eos`; no verified-lab field is claimed.
- `src/lldp_normalizer.rs`: offline typed Arista EOS
  `show lldp neighbors detail` normalization.
- `src/neighbor_normalizer.rs`: offline typed EOS `show arp vrf all` and
  `show mac-address-table unicast` normalization.
- `src/vlan_normalizer.rs`: offline typed EOS `show vlan brief` normalization.
- `tests/fixtures/bn024/{lldp,neighbor,vlan}`: genuine pinned SuzieQ-derived
  EOS leaf02 payloads at upstream revision
  `75198b5585ebef91f0659b6b1ec3c964cc2cd1ad` (Apache-2.0). The local EOS release
  is explicitly unknown in the fixture provenance.
- `scripts/frr_interface_capture.py` and `src/enrichment/frr_interfaces.rs`:
  existing fixed-command verified-SSH multifamily acquisition/persistence
  architecture used as a reference for independent family outcomes and
  retained-evidence lifecycle, not as a source of EOS transport behavior.
- `ui/src/lib/DeviceDrawer.svelte`: existing native multifamily evidence panel
  and family outcome presentation patterns.

Existing cEOS/gNMI and BMP connectivity evidence is not treated as structured
native L2 qualification. No production eAPI client exists in the repository.

## Selected feature batch

The bounded batch is exactly:

1. `lldp.eos_json` — source-native LLDP adjacency evidence.
2. `arpnd.eos_json` — ARP neighbor resolution evidence.
3. `mac.eos_table` — unicast MAC/FDB observations.
4. `vlan.eos_json` — VLAN database/membership evidence.

Base interface-state acquisition is not part of this batch. Interface identity
is therefore limited to source-native names and identities already present in
the typed normalizer inputs. Compound interface evidence (for example
`Vlan30, Vxlan1`) remains unresolved compound evidence; it must not be split
into fabricated subinterface, forwarding or attachment relationships.

The upstream EOS MAC service also has a separate VXLAN remote-table command.
That family is deliberately outside this increment.

## Acquisition transport

Selected transport: fixed, inventory-authorized, read-only gNMI GET using
the EOS `cli` origin. Fixed command paths are contract constants:

- `cli:/show version` — mandatory release identity;
- `cli:/show lldp neighbors detail`;
- `cli:/show arp vrf all`;
- `cli:/show mac-address-table unicast`;
- `cli:/show vlan brief`.

Rationale: Arista's Open Management documentation explicitly documents
read-only `cli`-origin GET for show commands and shows the returned JSON
document shape. The strongest genuine artifacts and existing typed
normalizers use those same structured CLI JSON shapes. Existing Bonsai gNMI
security, credential metadata, deadline and controlled-server infrastructure
is directly reusable, while interactive EOS SSH shell scraping would introduce
weaker prompt/terminal parsing and eAPI would require a new transport. This is
not generic CLI execution: only the five fixed read-only contract paths above
may be requested.

Commands execute as separate bounded gNMI GET RPCs in a fixed sequence. The batch is not an
atomic device snapshot. Each command is capped at 1 MiB of structured JSON
payload and the batch is capped at 4 MiB; the tonic protobuf decoder is also
capped before untrusted payloads are materialized. Every command preserves
independent outcome, timing, digest, byte count, output-discard/truncation
classification and positive-empty versus missing/failed output. There is no
shell stderr in this transport. Device output is never placed in API error
detail.

Independent families may be retained from different capture generations when a
newer family-specific acquisition fails. Family `capture_id`,
`observed_at`/`observed_at_ns`, output digest and byte accounting are therefore
the authoritative per-family provenance. The top-level command array describes
the latest batch execution; it must not be read as proof that every retained
family is from that same batch. API freshness is bounded by the oldest retained
family and mixed-generation retention is explicit.

## Authority, identity and persistence boundary

The production path must preserve the corrected PR #112 semantics:

- canonical inventory identity, never management-address or hostname reuse;
- original and effective restricted-key scope enforcement;
- no local acquisition fallback for remote-assigned devices;
- inventory revision and execution generation are separate axes;
- applicable acquisition authority is fail-closed when unavailable;
- owned-worker admission is retained through blocking persistence;
- latest usable and latest attempt are distinct;
- failed family acquisition never erases unrelated usable family evidence;
- malformed successful retrieval bodies are explicit errors, not empty state;
- positive-empty populations remain distinct from unavailable evidence;
- no historical validity interval is fabricated from capture time;
- shadow evidence never promotes topology, reachability or installed forwarding.

EOS release qualification is intentionally conservative. Runtime `show version`
identity is evidence about the acquired device, but the genuine offline fixture
has no release. Controlled replay of genuine fixtures is controlled production
wiring evidence only; it is not live EOS or physical-platform qualification.
Unsupported/contradictory release or platform declarations fail closed.

## Normalization contract

The existing typed normalizers are reused rather than rewritten:

- `LldpStructuredSource::AristaEosJson`;
- `ArpndSourceProfile::EosShowArpVrfAllJson`;
- `MacSourceProfile::EosShowMacAddressTableUnicastJson`;
- `VlanSourceProfile::EosShowVlanBriefJson`.

The acquisition layer must preserve their semantics: canonical device/scope,
VRF/network-instance context, source-native interface identity, neighbor
address family, MAC normalization, dynamic/static distinctions, source
timestamps, positive-empty semantics, unsupported/missing fields, malformed
records, duplicate/conflicting evidence, population and field-level coverage.
Cross-family reconciliation is out of scope unless identity, scope and temporal
compatibility are positively established.

## Operator contract

DeviceDrawer contextual exposure must allow an authorized operator to:

1. identify an eligible EOS/cEOS device;
2. initiate a bounded read-only capture;
3. inspect independent LLDP/ARP/MAC/VLAN family outcomes;
4. inspect retained typed facts for the implemented subset;
5. distinguish fresh, stale, missing, partial, positive-empty, unsupported,
   denied, unavailable and mixed-family-generation evidence;
6. understand that all displayed evidence is retained shadow data.

The UI must not present LLDP as verified physical topology, MAC/FDB as measured
reachability or installed forwarding proof, or sequential CLI output as an
atomic snapshot.

## Evidence classification

Evidence must be labeled exactly as one or more of:

- genuine historical artifact (the pinned SuzieQ-derived fixtures);
- offline normalization expected-value validation;
- controlled production acquisition using a structured-source harness;
- actual live acquisition, only if an authorized endpoint was really used;
- exact-release operational qualification, only when both release identity and
  live/controlled source provenance establish it.

A controlled replay is not live EOS qualification. cEOS evidence must not be
generalized to physical EOS hardware families.

## Publication-time authority boundary (implementation note)

EOS acquisition snapshots the complete registered inventory target encoding,
canonical device identity, resolved credential material and transport-security
decision at admission, then revalidates that snapshot after bounded transport
and before durable usable publication. A mutation rejects newly acquired bytes
with `acquisition_authority_changed`, records a fact-free failed latest attempt
where persistence remains available, and never replaces prior usable evidence.
This is intentionally fail-closed and conservative. It is not a distributed
transaction across inventory, credential storage, gNMI transport and graph
persistence; a crash or mutation inside the narrow post-validation/persistence
window is bounded by compare/write replay fencing and must be reported as a
remaining race rather than hidden.

## Canonical manifest registration

EOS authenticated API regressions are included in the existing mandatory
`bn02404_native_interface_api` integration target. EOS controlled production
browser and intercepted UI-state controls are included in the existing
mandatory `bn024_xrd_openconfig_browser` target alongside the XRd controls, so
canonical L2/L3 already execute them whenever those registered targets run. The
target names are historical; the EOS coverage is explicit in their source and
validation evidence rather than a separate skipped target.
