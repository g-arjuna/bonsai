# Bonsai Resource Contract

This document states the bounded-resource guarantees for bonsai and explains where to
verify them at runtime.

## Memory (RSS)

| Scenario | Expected RSS ceiling | Notes |
|----------|---------------------|-------|
| Idle (no devices) | < 100 MB | Base runtime |
| 4-device lab (steady state) | < 500 MB | After 15-min warm-up |
| 12-device lab (steady state) | < 1.5 GB | Scales with device × path count |

**What bounds memory**:
- `[graph] buffer_pool_bytes` — **LadybugDB buffer pool (dominant factor)**. Default: `min(2 GiB, 25% of RAM)` for core; `min(256 MiB, 10% of RAM)` for collector. Set explicitly to override. Pre-v12 this defaulted to ~80% of system RAM (the 9 GB bug).
- `[retention] enabled = true` (default) limits `StateChangeEvent` accumulation in lbug.
- `[retention] max_age_hours` (default 24) rolls old events out of the graph.
- `[retention] max_state_change_events` (default 10000) hard-caps total event count.
- `[event_bus] capacity` (default 512) caps broadcast channel queue depth. Worst-case bound: `capacity × max_message_size × subscriber_count`.
- `[archive] max_batch_rows` (default 1000) caps in-flight archive buffer.
- `CounterSummarizer.max_entries` (default 1024) caps legacy compatibility summarizer state.
- `[graph.typed_interface_metrics] max_series` (default 8192) caps live typed interface metric series in the volatile continuity processor; `max_samples_per_series` (default 32) caps same-source event-time reorder state per series. `max_duplicate_ids_per_series` (default 64) and `max_invalid_interval_ids_per_series` (default 128) cap retry/invalid-interval identity bookkeeping independently, `max_pending_eviction_notices` (default 1024, clamped to 2–8192) caps unacknowledged eviction tombstones, and `max_retained_bytes` (default 32 MiB) is the approximate processor-wide retained-state budget. Bounds are enforced after counter/gauge insertion and invalidation; if enforcement evicts or rejects the currently processed series, the result is explicit coverage loss/resource rejection rather than a panic or silent reuse. Eviction is explicit coverage loss (`bonsai_interface_metric_series_evictions_total` / `bonsai_interface_metric_sample_evictions_total`), never silent reuse; evicted series invalidate persisted current projections instead of leaving stale rates current when their tombstone is delivered. Pending-notice overflow increments `bonsai_interface_metric_eviction_notice_drops_total` and remains explicit coverage loss, but that global counter does not prove which persisted series was invalidated. Persisted typed samples are therefore explicitly `last_known_unvalidated`: a dropped notice, core restart, inactive source or authority withdrawal without a subsequent metric observation leaves only historical/last-known evidence, not presently authoritative current state. Consumers must positively revalidate exact authority/session/continuity before present-state reasoning. `max_reorder_ns`, `max_interval_ns`, `max_baseline_age_ns`, and `speed_max_age_ns` bound ordering/freshness decisions and are restart-required startup configuration. Observable processor state includes `bonsai_interface_metric_active_series`, `bonsai_interface_metric_pending_samples`, `bonsai_interface_metric_retained_bytes_estimate`, `bonsai_interface_metric_duplicate_bookkeeping_entries`, and `bonsai_interface_metric_invalid_interval_bookkeeping_entries`.
- Graph-writer debounce map: LruCache, capacity 1024 entries (bounded; pre-v12 was an unbounded HashMap).
- OI-4 deterministic event-time correlation state is independently bounded. The initial fixed contract caps active exact interface subjects (4096), evidence per subject (128), unresolved evidence (2048), duplicate evidence identities (65,536), finalized subject watermarks (4096), pending output episodes (1024), one evidence record (256 KiB), one output episode (1 MiB), and total approximate retained correlator state (16 MiB). The byte estimate includes active evidence, unresolved evidence, pending outputs, duplicate/finalization bookkeeping, subject keys, emitted episode bookkeeping and variable-length strings. Capacity exhaustion is explicit coverage/output loss, never silent exactness or cross-subject merging. Broadcast lag is propagated as known correlation input loss; best-effort correlation does not affect durable critical receipt delivery.

**Observable**: `bonsai_memory_rss_bytes` (Prometheus gauge, sampled every 60s).

**CI assertion**: `.github/workflows/memory-budget.yml` — bonsai with no devices for
10 minutes; fails if peak RSS exceeds 1.5 GB.

---

## Archive (Parquet on disk)

| Config | Default | Behaviour when exceeded |
|--------|---------|------------------------|
| `[storage] max_archive_bytes` | 10 GB | Log warning at `warn_threshold_pct`%; log error at 100% |
| `[archive] writer_max_idle_secs` | 7200 (2h) | Idle partition writers force-closed |

**Observable**: `bonsai_archive_disk_bytes`, `bonsai_archive_disk_use_pct`.

**Compression**: ZSTD level 12 with dictionary encoding for low-cardinality columns.
Typical compression ratio: 8-15× over raw telemetry JSON, depending on value diversity.
Observable: `bonsai_archive_last_compression_ppm` (parts-per-million; divide by 1e6 for ratio).

---

## Graph database (lbug)

| Config | Default | Notes |
|--------|---------|-------|
| `[storage] max_graph_bytes` | 5 GB | Logged when exceeded; does not auto-delete |
| `[retention] max_age_hours` | 24 | StateChangeEvents older than N hours are pruned |
| `[retention] max_state_change_events` | 10000 | Prune oldest events past this count |

**Observable**: `bonsai_graph_disk_bytes`, `bonsai_graph_disk_use_pct`.

---

## Event bus

| Config | Default | Notes |
|--------|---------|-------|
| `[event_bus] capacity` | 512 | `tokio::sync::broadcast` channel depth (reduced from 2048 in v12) |

When any subscriber lags and the channel is >50% full, bonsai logs a warning and increments
`bonsai_event_bus_slow_subscriber_warnings_total`.

When the channel is 100% full, the broadcast channel drops the oldest message for lagging
receivers (they receive `RecvError::Lagged`). This is logged by each consumer.

**Observable**: `bonsai_event_bus_depth`, `bonsai_event_bus_receivers`,
`bonsai_event_bus_slow_subscriber_warnings_total`.

---

## Disk usage summary (Operations UI)

The Operations workspace in the UI shows:
- Current RSS (MB) with 24h trendline
- Archive size on disk + percent of cap
- Graph DB size + percent of cap
- Archive compression ratio (last batch)

All panels use data from `/api/_test/status` (T3-5, Sprint 3).

---

## Tuning for larger deployments

For labs with more than 12 devices or longer retention windows:

```toml
[retention]
enabled = true
max_age_hours = 48          # extend to 48h history
max_state_change_events = 50000

[event_bus]
capacity = 4096             # headroom for more subscribers

[storage]
max_archive_bytes = 53687091200   # 50 GB
max_graph_bytes = 10737418240     # 10 GB

[archive]
compression_level = 12      # keep at 12; level 22 not worth CPU cost

[graph.typed_interface_metrics]
max_series = 8192
max_samples_per_series = 32
max_reorder_ns = 5000000000
max_interval_ns = 180000000000
max_baseline_age_ns = 300000000000
speed_max_age_ns = 86400000000000
```

Memory footprint scales approximately as:
`RSS ≈ 100 MB base + N_devices × 30 MB + N_retained_events / 10000 × 200 MB`
