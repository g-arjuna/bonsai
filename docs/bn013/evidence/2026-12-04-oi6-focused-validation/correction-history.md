# OI-6 focused-validation correction history

This directory intentionally preserves failure evidence instead of only the final passing run.

## `focused-test-prefix-failure.log`

Exact preserved output of the original three-test behavioral run before the first corrections:

- `deterministic_investigation_joins_all_evidence_is_persistent_idempotent_and_explicitly_bounded` failed because the resource-scoped MCP allowlist did not permit `query_failure_investigations` for restricted API keys.
- `unregistered_foreign_episode_and_malformed_destination_fail_closed` failed because the test expected the non-contract label `device_not_registered`; the actual authenticated API contract implemented by shared `lookup_target` is `native_device_not_found`.
- `incomplete_evidence_persists_completed_incomplete_result_without_fabricating_reachability` already passed.

The test expectation was corrected to `native_device_not_found` because that is the intended shared API-contract label produced by `lookup_target`; production behavior was not changed merely to match an unexpected response. The MCP defect was a production registration omission and was corrected in the scoped tool allowlists.

## `focused-test-review-viewer-rbac-failure.log`

Review-round failure evidence for the added viewer/RBAC regression. The first version of the regression authenticated the viewer request incorrectly and received `401 unauthorized` instead of exercising the intended Operator-role failure. The authentication/setup defect was corrected without weakening the production RBAC assertion.

## `focused-test-review-operator-label-failure.log`

Review-round failure evidence showing `4 passed; 1 failed` in 9.43 s. The failure was the test-side expected error-label comparison (`Null` versus `operator_role_required`) before the regression used the actual response field correctly.

## Additional bounded-run correction

A subsequent review-round run of the five-test suite failed with `3 passed; 2 failed` in 11.26 s because the process-global OI-6 admission semaphore is shared across concurrently running test cases. This exposed cross-test interference rather than production evidence corruption. The integration tests were serialized with `OI6_TEST_SERIAL`/`serialize_oi6_test()` without weakening assertions or changing production behavior. The terminal output was observed in the active validation shell but was not separately captured as a complete raw log before later correction; this limitation is explicit rather than reconstructed.

## Final passing evidence

- `focused-test-final2.log`: final authoritative 5/5 pass in 39.34 s.
- `focused-test-final.log`: prior independent 5/5 pass in 37.25 s.
- `focused-test.log`: early corrected 3/3 warm pass in 8.16 s.
- `native-routes-regression.log`: 24/24 pass in 4.45 s.
- `temporal-library-regression.log`: 41/41 pass in 13.76 s.
