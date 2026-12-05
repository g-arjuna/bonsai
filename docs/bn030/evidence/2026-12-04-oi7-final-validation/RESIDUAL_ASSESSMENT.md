# OI-7 residual engineering assessment

Date: 2026-12-05 local time  
Assessed implementation: `a161a388c68898cac853354e7907297ae58727df`

This assessment is intentionally narrow. It does not start another OI-7 correction cycle and does not redesign topology, retention or authorization infrastructure.

## 1. Historical evidence revision binding

**Disposition: nonblocking bounded follow-up; no release-blocking defect confirmed.**

The immutable OI-6 investigation is the authoritative historical result. It contains an `episode_features:<sha256>` input digest over the exact serialized OI-4 DetectionEvent features document used at creation. The subsequently retrieved operational-episode document currently exposes the backend-computed `episode_evidence_revision` contract, but that revision is not the same digest as the OI-6 raw `episode_features` input digest. It also hashes a defined semantic subset rather than every serialized field.

The immutable OI-4 DetectionEvent write contract rejects contradictory same-id writes while the row is retained, and exact id plus canonical subject/interface/device validation is therefore strong evidence against substitution in normal retained operation. It is not, by itself, a complete proof of byte-level equivalence across retention eviction followed by independent recreation/replay, because the episode id is derived from opening identity rather than the complete serialized episode payload. Schema evolution can also make raw serialized equality intentionally conservative.

Consequence: exact revision equivalence between the immutable investigation input and later supplementary detail cannot be universally established from the current contracts. This does **not** invalidate the immutable investigation result or the canonical candidate: the OI-6 result remains authoritative, missing detail is not reconstructed, and unavailable detail is already explicit. However, the supplementary-detail wording must not be broadened into a stronger exactness claim in future work.

Bounded follow-up ownership: BN-030/BN-013 operator-evidence hardening. Preferred correction is a backend-defined, versioned episode evidence digest/comparison contract (not browser-side hashing of arbitrary serialized documents), or conservative presentation that labels supplementary detail as historically unverified unless backend equality is established. No immutable historical investigation result should be rewritten.

## 2. Authorization refresh lifecycle

**Disposition: nonblocking bounded follow-up; no release-blocking defect confirmed.**

Current server behavior is the enforcement boundary: operational episodes, temporal reconciliation and retained investigations are reauthorized at retrieval time, and current operational scope is revalidated server-side. The OI-7 refresh path revalidates the displayed retained investigation by exact stable identity and clears the detail when it is no longer visible or when a current 401/403 is received. The browser acceptance includes actual revocation invalidating stale displayed investigation detail on refresh.

The manual refresh is scoped to retained investigation results; it is not a complete revalidation of every cached episode, reconciliation row or topology context object already present in the browser. Those objects are historical cached observations, not proof that the current principal remains authorized. There is no continuous authorization polling, correctly.

Because the workbench does not need to claim that cached browser state is currently authorized, this is not a release-blocking defect. A bounded follow-up should make any future general “refresh context” action revalidate all displayed evidence classes or label the button’s narrower semantics even more explicitly. Device switching/reset already clears subject state.

## 3. Topology relationship qualification

**Disposition: existing contract already sufficient for the bounded OI-7 use.**

The graph helper counts a relationship as qualified only when the local retained interface projection carries the same canonical device identity and a non-empty operational scope. Blank legacy identity remains unqualified and conflicting identity is not counted as usable context. The API explicitly states the boundary: qualified exact device/interface adjacency presence in retained topology only; no forwarding path, installed forwarding or reachability is inferred.

The contract does not claim independent physical cabling verification, remote-endpoint verification, forwarding correctness or historical acquisition authority beyond the retained projection. This limitation must be preserved. Broader provenance, remote endpoint qualification and physical/forwarding validation remain owned by the topology and native multi-NOS backlog, not OI-7.

## 4. Bounded OI-5 candidate completeness

**Disposition: existing contract already sufficient, with a nonblocking presentation improvement available.**

The corrected OI-6 implementation incorporates OI-5 scan-truncation disposition into deterministic identity (`oi5_scan:truncated_at_bound` versus `oi5_scan:complete_within_bound`) and records scan bound exhaustion as explicit coverage loss. A valid selected candidate therefore cannot silently reuse the same immutable investigation identity as a state with incomplete candidate coverage.

`present_and_validated` describes the selected candidate's validation state, not proof that the searched population was complete. The complete-versus-truncated population distinction is present in deterministic identity and explicit uncertainty/coverage evidence. No immutable historical investigation result should be changed.

Nonblocking follow-up: expose the candidate-selection versus searched-population distinction more directly in operator presentation rather than requiring the operator to infer it from coverage limitation text.

## 5. Timestamp transport compatibility

**Disposition: nonblocking bounded follow-up; no release-blocking defect confirmed.**

Nanosecond fields are serialized losslessly as JSON strings in the OI-5/OI-6/operational-episode evidence surfaces because JSON numbers cannot represent all nanosecond identities exactly for JavaScript consumers. The OI-7 UI accepts both safe integers and decimal strings and preserves exact text identity; browser acceptance covers this behavior.

In-repository consumers/tests were updated for the string representation, and no unrelated API surface uses the helper. Nevertheless, the representation boundary should be explicitly versioned or documented in the affected API/MCP payloads before external consumers rely on it, because OI-5 existed before this UI increment and external clients could otherwise assume `_ns` fields are always JSON numbers. This is a documentation/compatibility hardening item, not a reason to invalidate the canonical candidate: the new representation is intentional, deterministic and necessary for lossless browser consumption.

Bounded follow-up ownership: BN-013/BN-030 API contract documentation. Do not silently extend the representation change to unrelated API contracts.

## Overall residual disposition

No confirmed release-blocking defect is identified in this narrow assessment. The canonical candidate remains valid for exact implementation `a161a388c68898cac853354e7907297ae58727df`. The follow-ups above are bounded correctness/evidence-qualification improvements for the next appropriate BN-013/BN-030 increment; they do not justify another broad OI-7 correction cycle.
