# 11 — Observability, CLI Diagnostics, Simulation, Benchmarks, Samples & System Tests

| Field | Value |
|---|---|
| **Crates** | [`aeron-tools`](../crates/aeron-tools/), [`aeron-insights`](../crates/aeron-insights/), [`aeron-sim`](../crates/aeron-sim/), [`aeron-benchmarks`](../crates/aeron-benchmarks/), [`aeron-samples`](../crates/aeron-samples/), [`aeron-system-tests`](../crates/aeron-system-tests/) |
| **Binaries** | **Tools:** `aeron-stat`, `error-stat`, `loss-stat`, `backlog-stat`, `cnc-inspect`<br>**Insights:** `aeron-insights`, `aeron-insights-http-exporter`, `aeron-insights-push-exporter`<br>**Benchmarks:** `bench-ping-pong`, `bench-ipc-throughput`, `bench-basic-publisher`, `bench-basic-subscriber`, `bench-streaming-publisher`<br>**Samples:** `basic-publisher`, `basic-subscriber`, `streaming-publisher`, `rate-subscriber`, `ping`, `pong`, `mdc-publisher`, `archive-sample`, `cluster-sample` |
| **Cargo features** | None |
| **Extension spec(s)** | [03 — Cluster Insights](../docs/extensions/03-cluster-insights.md) |
| **Maturity** | Production-ready (pure Rust) |

## When to Use / When Not to Use

- **Use `aeron-tools` when:** debugging one local `aeron.dir` (`cnc.dat` / `loss-report.dat`) interactively in terminal or `--json`.
- **Use `aeron-insights` when:** scraping or pushing Prometheus metrics across Driver, Archive, Cluster, Standby, and Transition nodes or auditing cluster/ATS crypto inventory.
- **Use `aeron-sim` when:** testing transport/protocol edge cases deterministically without threads, sockets, or wall-clock flake.
- **Use `aeron-benchmarks` / `aeron-samples` / `aeron-system-tests` when:** profiling latency/throughput, onboarding via working CLI examples, or running fault/soak/Java/C interop verification.

---

## Local Single-Driver Diagnostics (`aeron-tools`)

All 5 binaries resolve `AERON_DIR` env var or `default_aeron_dir()`, accept `--dir`/`-d`/`-Daeron.dir=...`, `--json`, `-v`/`--version`, `-h`/`--help`, and exit `1` on invalid flags or CnC errors ([`crates/aeron-tools/src/lib.rs`](../crates/aeron-tools/src/lib.rs)):

| Binary | Purpose | Extra Flags & Notes |
|---|---|---|
| `aeron-stat` | Print allocated `cnc.dat` counters | `--type <id>`, `--counter <id>`, `--watch <ms>`, `--count <n>` (`---` between watch frames) |
| `error-stat` | Read `cnc.dat` distinct error log | `--since <ms>` (default `0`) |
| `loss-stat` | Read `loss-report.dat` loss observations | Exits `0` with empty list if `loss-report.dat` does not exist |
| `backlog-stat` | Per-`(session_id, stream_id)` sender & subscriber backlogs | `publisher_position - sender_position` and `hwm - sub_pos` |
| `cnc-inspect` | Inspect `cnc.dat` header, PID, version, buffer slice offsets | Reports `meta_data`, `to_driver`, `to_clients`, `counters_*`, `error_log` |

---

## Fleet Observability & Prometheus (`aeron-insights`)

`aeron-insights` reads `-Daeron.observable.sources=<comma-separated files or dirs>` (scanning directories **non-recursively** for `*.properties` files) across Driver, Archive, Cluster, Standby, and Transition mark/CnC files.

- **Custom Counter CSV (`aeron.insights.exporter.counters.custom`):** CSV rows `typeId,name,help,COUNTER|GAUGE` requiring `typeId > 1000` (metric names auto-prefixed with `custom_`).
- **Grafana Dashboard:** [`crates/aeron-insights/dashboards/aeron-cluster-insights.json`](../crates/aeron-insights/dashboards/aeron-cluster-insights.json) provides a ready-to-import dashboard for exported cluster, archive, driver, and crypto metrics.

### Binaries

| Binary | Purpose & Endpoints / Subcommands | Key Properties & Defaults |
|---|---|---|
| `aeron-insights` | 12 CLI subcommands: `processing-time`, `loss`, `cluster-log`, `backpressure`, `hardware-sanity-check`, `diagnostic`, `describe-file <path>` *(no sources req)*, `log-buffers`, `directory`, `cluster-status`, `errors`, `crypto-inventory` | `aeron.observable.sources` (req except `describe-file` / `--help`); exits `1` on errors |
| `aeron-insights-http-exporter` | HTTP/1.1 Prometheus exporter: `GET /` or `/metrics` (Prometheus 0.0.4), `GET /health` (`200 OK`), cap `16` concurrent conns (`503` above cap), `3s` I/O timeout | `aeron.insights.exporter.listen.host` (`"localhost"`), `.port` (`8080`), `.counters.custom`; handles `SIGINT`/`SIGTERM` |
| `aeron-insights-push-exporter` | Periodic HTTP `PUT` to `<addr>/metrics/job/<job>/instance/<instance>` | `aeron.insights.exporter.pushgateway.address` (**`http://` only**), `.job`, `.instance` (all req), `.interval` (`1s`, min `1ms`) |

---

## Deterministic Virtual-Clock Simulator (`aeron-sim`)

[`aeron-sim`](../crates/aeron-sim/src/lib.rs) executes real in-memory 3-term `LogBuffers`, `term_rebuilder`, `term_reader::read_bounded`, `UnicastFlowControl`, `CubicCongestionControl`/`StaticWindowCongestionControl`, `LossDetector`, and `RetransmitHandler` over a single-threaded virtual network with zero OS threads, sockets, or wall-clock reads (verified under Miri):

- **`SimClock`:** Virtual nanosecond clock (`advance_ns`, `set_ns`, `nano_time`, `epoch_ms`).
- **`SimRng`:** Deterministic `SplitMix64` PRNG (`from_seed`, `next_u64`, `next_f64`, `gen_range_u64`, `chance`).
- **`SimNetwork` (`SimTransport` trait):** Min-heap packet queue ordered by `(deliver_at_ns, seq)` with `FaultProfile { loss_rate, dup_rate, base_latency_ns, jitter_ns }` and directional partitions (`partition(src, dst)`, `heal`, `heal_all`). Tracks `NetworkStats`.
- **`SimulatedStream` (`SimStreamConfig`):** `offer`, `step(advance_ns)`, `poll_subscriber(limit)`, `pause_subscriber`, `partition_data`, `partition_control`, `check_liveness_timeout`, `trace() -> StreamTrace`.
- **Limitations:** Simulates a single unicast stream (`SENDER_ENDPOINT = EndpointId(1)` ↔ `RECEIVER_ENDPOINT = EndpointId(2)`) rather than full `MediaDriver` conductor/CnC rings or MDC/multicast; tail heartbeat fires every `5,000 ns` and `SM` every `2,000 ns`; `offer()` rejects framed payloads exceeding 1 term (`MaxPositionExceeded`).

---

## Benchmarks (`aeron-benchmarks`)

Provides `HdrHistogram` (`1 ns`..`~140 s`, `< 0.2%` error, coordinated-omission backfill), `ResourceUsage` (`getrusage` RSS + minor/major faults), `BenchDriver`, and 5 binaries (all supporting `--quick` and `-h`/`--help`/`-v`/`--version`):

| Binary | Measures | Key Flags & Defaults |
|---|---|---|
| `bench-ping-pong` | RTT latency (with `HdrHistogram::record_corrected_value` + throughput/RSS) on streams `1001`/`1002` | `--messages` (`100k`), `--warmup` (`10k`), `--size` (`32`), `--rate` (`0` = unthrottled), `--channel` (`aeron:ipc`), `--external-driver DIR`, `--pin C1,C2`, `--quick` (`200`/`1k`) |
| `bench-ipc-throughput` | 2-thread `aeron:ipc` `offer` + `FragmentAssembler` throughput (samples 1-in-64 offers) | `--messages` (`500k`), `--size` (`64`), `--term-length` (`4m`), `--external-driver DIR`, `--quick` (`10k`) |
| `bench-basic-publisher` | Standalone `ExclusivePublication::offer` rate (samples 1-in-16 offers) | `--dir`, `--channel` (`aeron:ipc`), `--stream` (`1001`), `--messages` (`50k`), `--size` (`64`), `--quick` (`1k`) |
| `bench-basic-subscriber` | Standalone `FragmentAssembler` receive rate (no histogram) | Same as `bench-basic-publisher` + `--ready-file PATH` |
| `bench-streaming-publisher` | 2-thread `try_claim` + `commit` throughput on stream `1300` (samples 1-in-32) | `--messages` (`200k`), `--size` (`64`), `--channel` (`aeron:ipc`), `--external-driver DIR`, `--quick` (`5k`) |

*(Caveat: only `bench-ping-pong` supports `--warmup`, `--rate`, and `--pin`; throughput binaries have no warmup phase, and `aeron_benchmarks::now_ns` uses a process-static monotonic `Instant` ignoring its `_clock` parameter.)*

---

## Sample Applications (`aeron-samples`)

9 runnable CLI binaries (`--help`/`--version` exit `0`, invalid flags exit `2`, runtime errors exit `1`, handle `SIGINT`/`SIGTERM`):

| Binary | Demonstrates | Driver Default & Key Flags |
|---|---|---|
| `basic-publisher` | Basic `Publication::offer` | External (`--embedded` for in-process); `--channel aeron:udp?endpoint=localhost:20121`, `--stream 1001`, `--messages 10` |
| `basic-subscriber` | `Subscription::poll` + `FragmentAssembler` | External (`--embedded`); `--fragment-limit 10`, `--ready-file`, `--quiet` |
| `streaming-publisher` | High-rate `ExclusivePublication::try_claim` + `RateReporter` | External (`--embedded`); `--messages 100000`, `--size 64`, `--term-length 1048576` |
| `rate-subscriber` | High-rate poll + periodic `RateReporter` | External (`--embedded`); `--fragment-limit 256`, `--report-interval-ms 1000`, `--ready-file` |
| `ping` / `pong` | UDP/IPC RTT ping-pong (`SystemNanoClock` + percentiles) | External (`--embedded`); `--ping-channel ...:20123`, `--pong-channel ...:20124`, streams `1002`/`1003` |
| `mdc-publisher` | Multi-Destination-Cast (`dynamic` / `manual`) | External (`--embedded`); `--mode dynamic\|manual`, `--control 127.0.0.1:40456`, `--destination HOST:PORT` |
| `archive-sample` | Record + stop + catalog query + replay | **Embedded by default** (pass `--no-embedded` for external); `--channel aeron:ipc`, `--stream 1033`, `--replay-stream 1034`, `--archive-dir` |
| `cluster-sample` | Single-node `ClusteredMediaDriver` + `ClusteredServiceContainer` + `AeronCluster` | Always embedded; **only** accepts `--messages` (`10`) and `--timeout-secs` (`15`) |

---

## System Tests, Fuzz/Soak Script & CI (`aeron-system-tests`)

[`crates/aeron-system-tests/`](../crates/aeron-system-tests/) provides shared harnesses (`TestDir`, `ChildGuard`, `alloc_udp_ports`, `launch_driver`, Java compilation/spawning helpers) and 6 integration suites:

- **Default `cargo test -p aeron-system-tests` suites:**
  - `multi_driver_tests.rs` (8 tests): multi-driver unicast fragmentation/term rotation, `BufferClaim` commit & abort-padding, reconnects, MDC dynamic/manual, MDS & spy `ssc`, session-specific/positioned pubs, `fc=min`/`max`/`tagged`, response echo & revoke.
  - `fault_injection_tests.rs` (8 tests): single/burst/multi-gap/cross-term NAK recovery, control-frame loss (`SETUP`/`SM`/`NAK`), seeded bidirectional random loss, unreliable gap-fill, client timeout error handler, untethered window limit & rejoin, stalled claim unblock.
  - `decoder_fuzz_tests.rs` (6 tests): protocol frames/options, control commands, URI/properties/durations, service codecs, SBE XML, ATS decoders (`AERON_FUZZ_ITERS` default `5_000`, `AERON_FUZZ_SEED`).
  - `soak_tests.rs` (5 `#[test]` functions: 4 soak tests + `sigkill_archive_recovery_worker` child helper): Archive restart/UDP loss, 3-node Cluster partition & rolling restart, 3-node Sequencer failover & dedup (`AERON_SOAK_MSGS` default `40`), and `SIGKILL` crash-recovery.
- **`#[ignore]` cross-runtime interop suites** (via [`java/InteropClient.java`](../crates/aeron-system-tests/java/InteropClient.java) and [`java/InteropArchiveCluster.java`](../crates/aeron-system-tests/java/InteropArchiveCluster.java); skip silently unless `AERON_INTEROP_REQUIRE_JAVA=1` or `AERON_INTEROP_REQUIRE_C=1`):
  - `interop_tests.rs` (6 `#[ignore]` tests): Rust ↔ Java `MediaDriver` and Rust ↔ C `aeronmd`/samples.
  - `archive_cluster_interop_tests.rs` (4 `#[ignore]` tests): Rust ↔ Java Archive and Cluster.
- **Pinned Linux runner, standalone fuzzing & CI:** [`scripts/linux_bench_and_soak.sh`](../scripts/linux_bench_and_soak.sh) runs `taskset`-pinned release benchmarks (`bench-ipc-throughput`, `bench-ping-pong`), `decoder_fuzz_tests` (`100_000` iters), and multi-round `soak_tests`; [`fuzz/`](../fuzz/README.md) provides a standalone offline coverage-guided ASan fuzz workspace with 8 fuzz targets plus `verify_findings`; [`.github/workflows/rust.yml`](../.github/workflows/rust.yml) runs Ubuntu/macOS/Windows tests + Clippy, Miri (`aeron-common`, `aeron-sim`), TSan, benchmark smoke, and live C + Java interop.

---

## Gotchas, Invariants & Known Limitations

- **`aeron-insights` directory scanning is non-recursive:** Only top-level `*.properties` files inside a source directory are loaded.
- **Pushgateway exporter is plain `http://` only:** `https://` addresses are rejected by `push_once`.
- **`archive-sample` & `cluster-sample` CLI asymmetry:** `archive-sample` uses `--no-embedded` (inverted from the other samples' `--embedded`), and `cluster-sample` ignores `--dir`/`--embedded`/`--channel`.
- **`hardware-sanity-check` scope:** Reports OS, architecture, CPU count (`< 2` warning), `aeron.dir` existence, and `cnc.dat` size, plus Unix OS/resource limits (`write_unix_system_limits`) and per-source filesystem space (`statvfs`) — it does not inspect kernel `sysctl` / hugepage / NIC tuning.
