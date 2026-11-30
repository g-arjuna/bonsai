# OI-1/OI-2 critical interface receipt focused evidence (in progress)

Scope: provenance-bearing gNMI interface oper-state observations only.

This directory is the focused pre-review evidence location for the candidate on
`feat/bn008-operational-evidence-durable-receipt`. Canonical L0-L3 and L4 were
not executed for this increment.

Preserved failed attempts:

1. Initial graph-focused compile failed with E0308 because new tests passed
   `&str` where `read_events_history` expects `Option<String>`.
2. First BN-021g critical integration compile failed with E0599 because the
   SQLite lifecycle helper was added while the library compile was already in
   progress; the integration test initially saw stale library metadata.

Neither failed attempt is counted as validation. Final executed results are
recorded below only after the exact candidate verification completes.

Executed focused results so far:

- `cargo test -p bonsai --lib --profile ci --offline critical_interface -- --test-threads=1 --nocapture`: PASS, 3 passed / 0 failed / 1038 filtered; compile 5m10s; graph replay idempotence, stale fencing and withdrawal tests passed. This run predates the final lower-authority/replay-bound refinements and is not sufficient final verification.
- `cargo test -p bonsai --test bn021g_collector_trust_foundation --profile ci --offline critical -- --test-threads=1 --nocapture`: PASS, 3 passed / 0 failed / 32 filtered in 6.53s after 6m21s compile. Covered authenticated durable acceptance, exact duplicate, contradictory identity conflict, stale source position, baseline/reconnect/transition lifecycle, unauthorized foreign target, noncanonical target, projection metadata/fencing, revoked-assignment replay suppression and restored-authority replay with inventory-owned metadata.
