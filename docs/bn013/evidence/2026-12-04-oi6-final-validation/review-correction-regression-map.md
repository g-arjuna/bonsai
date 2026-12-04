# OI-6 independent-review correction-to-regression map

Validated implementation content: `b288c1b04d248ef0b5cf51f3ae9c4ac23204a2c5`.
This map covers the prior independent-review findings consolidated during the
OI-6 review rounds. Earlier harness/test-expectation corrections remain
preserved in `../2026-12-04-oi6-focused-validation/correction-history.md`; the
semantic production corrections below are those carried by `b288c1b`.

| Independent-review finding / required correction | Implementation resolution | Named regression |
|---|---|---|
| Restricted-key MCP authorization omitted `query_failure_investigations` from the resource-scoped tool allowlist | Registered the investigation query consistently with the HTTP/API authorization model and retained fail-closed speaker/scope checks | `restricted_key_matrix_fail_closed_for_unrelatable_tenant_and_vrf_scopes`; `deterministic_investigation_joins_all_evidence_is_persistent_idempotent_and_explicitly_bounded` |
| Cross-device, foreign-speaker, unrelatable tenant/VRF and malformed target evidence could be consumed or disclosed as if episode-bound | Creation binds the authorized immutable episode; retrieval decodes exact rows by device/episode; mismatched projections/devices/scopes are sanitized before consumption or disclosure | `unregistered_foreign_episode_and_malformed_destination_fail_closed`; `foreign_conflicting_projection_is_sanitized_in_persisted_http_and_mcp_results`; `restricted_key_matrix_fail_closed_for_unrelatable_tenant_and_vrf_scopes`; `conflicting_operational_scope_binding_does_not_authorize_investigation` |
| Post-creation authorization revocation was not revalidated before disclosure | Target identity and current operational scope are revalidated after analysis and before response disclosure; reads also revalidate current authority | `deterministic_investigation_joins_all_evidence_is_persistent_idempotent_and_explicitly_bounded`; `conflicting_operational_scope_binding_does_not_authorize_investigation` |
| Opening interface-down receipt acceptance trusted row/digest identity without validating the typed protobuf payload semantics | Durable receipt protobuf is decoded and payload/immutable digests recomputed; lifecycle, critical class, exact interface, event time, non-delete state and `down` semantics are validated | `semantically_inappropriate_opening_receipts_fail_despite_correct_digests` |
| Contradictory episode references could be promoted into supporting evidence or silently dropped | Episode references preserve opening/supporting/contradictory groups; exact contradictory receipts/typed intervals are retained as counterevidence rather than support | `contradictory_episode_references_are_not_promoted_to_supporting_evidence` |
| Evidence incompleteness was implicit or could be misread as success | Added explicit evidence-class outcomes and terminal incomplete dispositions for missing, evicted, unavailable, malformed, truncated, contradictory, unqualified or not-applicable classes | `incomplete_evidence_persists_completed_incomplete_result_without_fabricating_reachability`; `evidence_identity_tracks_missing_receipt_availability_and_equal_time_oi5_selection_is_stable` |
| Native shadow-route acquisition/local time was at risk of being interpreted as episode source event time | Native temporal qualification explicitly separates local acquisition/capture time from episode source event time; positive timing only in an explicitly shared synthetic control time model | `native_shadow_temporal_population_and_recursive_negative_controls_remain_explicit` |
| Result identity omitted evaluated evidence dispositions and could collide across materially different evidence outcomes | Deterministic identity now covers schema, subject, interface, destination scope and sorted exact input evidence digest material including evaluated dispositions; equal-time OI-5 selection is stable | `evidence_identity_tracks_missing_receipt_availability_and_equal_time_oi5_selection_is_stable`; `concurrent_creation_is_idempotent_operator_only_and_restart_retrieval_preserves_identity` |
| Population admission and immutable stable-id publication were not one serialized transaction | `write_detection_with_identity_population_limit` serializes exact replay, conflict rejection, per-device population admission and insertion inside one graph write transaction | `bounded_admission_rejects_excess_distinct_analysis_and_graph_population_write_is_serialized` |
| Concurrent creation/admission and cancellation behavior was insufficiently bounded or cancellation-unsafe | Creation uses a process-wide bounded semaphore and deadline; permits remain held by the worker through completion/persistence; write ownership is synchronous and serialized rather than async-lock dependent | `bounded_admission_rejects_excess_distinct_analysis_and_graph_population_write_is_serialized`; `concurrent_creation_is_idempotent_operator_only_and_restart_retrieval_preserves_identity` |
| HTTP/MCP retrieval semantics diverged and broad scans or oversized output could violate bounded disclosure | HTTP and MCP share exact row decode/qualification, authority checks, scan-completeness disclosure and response-byte ceilings | `restricted_key_matrix_fail_closed_for_unrelatable_tenant_and_vrf_scopes`; `serialized_response_byte_ceiling_omits_oversized_documents_explicitly`; `bounded_request_contract_rejects_zone_suffixes_broad_vrfs_and_family_mismatch` |
| Legacy episode evidence references lacking current schema/revision metadata could be reinterpreted as current evidence | Incomplete legacy references fail closed as schema-incomplete historical evidence; rows are not rewritten or over-qualified | `legacy_episode_reference_schema_is_incomplete_not_reinterpreted_or_rewritten` |
| OI-4/OI-5/OI-6 association-only analytical rows could enter legacy incident grouping, trigger auto-investigation, or feed remediation playbooks as independent operational failures | Analytical rows are excluded from legacy grouping, auto-investigation triggering and remediation/playbook proposal routing | `deterministic_investigation_joins_all_evidence_is_persistent_idempotent_and_explicitly_bounded`; focused library filter `observability_tests` (5 tests) |
| Earlier review harness error: test expected non-contract `device_not_registered` label | Corrected the test expectation to the actual shared authenticated API contract `native_device_not_found`; production behavior was not changed merely to match the wrong expectation | `unregistered_foreign_episode_and_malformed_destination_fail_closed` |
| Earlier review harness error: concurrent integration tests interfered through the process-global admission semaphore | Serialized OI-6 integration tests with `OI6_TEST_SERIAL`/`serialize_oi6_test()` without weakening production capacity assertions | Entire `bn013_oi6_failure_investigation` binary, final 16/16 execution |

Preserved intermediate failure evidence is intentionally retained in
`../2026-12-04-oi6-focused-validation/` and in this directory
(`oi6-focused-final.log`, `oi6-focused-final2.log`, `oi6-capacity-diagnostic.log`).
No failure log is represented as final passing evidence.

## Final frozen-candidate addendum

The independent-review production corrections above remain exactly those of
`b288c1b`. Final canonical validation was executed against
`41da155c7534e8f4f673856e32a2095de349f8c2`, which adds no production change;
its only non-evidence source difference is one test-only line in
`tests/bn005_closeout.rs` explicitly classifying `query_failure_investigations`
as device-bound in the BN-005 policy/scope matrix. That classification matches
the production authorization behavior already present in `src/mcp_server.rs`
and closes the canonical audit omission. Named regression:
`advertised_tools_have_an_explicit_role_and_scope_support_matrix` (focused
1/1, complete BN-005 11/11, canonical BN-005 11/11).
