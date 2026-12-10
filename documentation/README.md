# Aeron Rust Documentation (`v1.55.0`)

| Field | Value |
|---|---|
| **Workspace Version** | `1.55.0` (Rust edition `2021`, `resolver = "2"`, Apache-2.0) |
| **Upstream Baseline** | Aeron `1.55.0-SNAPSHOT` (commit `4f763607b1`), built on [`agrona`](https://github.com/discrete-instruments/agrona-rust) `v3.0.1` |
| **Workspace Scope** | 18 crates, 34 executable binaries, 1 example (`latency_probe`), 9 extension specs |
| **Protocol Parity** | Wire frames, `cnc.dat` (`0.2.0`), control protocol (`1.0.0`), Archive (`101` v14), and Cluster (`111` v18) interoperable with upstream Java and C Aeron |

> **Repository Layout:** This repository contains both the upstream Java/C source directories (`aeron-client/`, `aeron-driver/`, `aeron-archive/`, `aeron-cluster/`, etc.) and the pure-Rust workspace under `crates/`. Inside `documentation/`, the numbered guides (`01`–`12`) explain **when to use, why to use, runtime behavior, and Rust/CLI APIs** for humans and coding agents, while [`docs/extensions/`](../docs/extensions/README.md) holds the low-level implementation specifications (`01`–`09`) for the optional extensions.

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph Apps["Applications & Tooling"]
        UserApp["Your Rust App"]
        Mapper["sbe-domain-mapper (proc-macros)"]
        Async["aeron-async (Future wrappers)"]
        SelectorClient["aeron-selector::SelectorClient (!Send)"]
        Tools["aeron-tools (5 local CLIs)"]
        Insights["aeron-insights (CLI + Prometheus exporters)"]
    end

    subgraph Services["Stateful & Consensus Services"]
        Archive["aeron-archive + Retention Regulator"]
        Cluster["aeron-cluster (Raft + Services + Standby)"]
        Sequencer["aeron-sequencer (Total-order + Dedup + ReadIndex)"]
    end

    subgraph Core["Core Messaging & Transport"]
        Client["aeron-client (Aeron, Publications, Subscriptions)"]
        Driver["aeron-driver (MediaDriver / aeronmd)"]
        ATS["aeron-ats (AES-256-GCM + PQC / Hybrid / Classical)"]
        Bypass["Transport Seam (UDP, VMA, DPDK*, EF_VI*)"]
        Common["aeron-common + agrona (SHM, Ring/Broadcast, LogBuffer, Codecs)"]
    end

    UserApp --> Client
    UserApp --> Async --> Client
    UserApp --> SelectorClient --> Client
    UserApp --> Mapper
    UserApp --> Archive --> Client
    UserApp --> Cluster --> Archive
    UserApp --> Sequencer --> Cluster
    Client --> Common
    Driver --> Common
    Driver --> ATS --> Common
    Driver --> Bypass --> Common
    Tools --> Common
    Insights --> Archive
    Insights --> Cluster
```

*\*`dpdk`, `efvi`, `io_uring`, and `af_xdp` have important wiring/hardware caveats; see the [Implementation Maturity Matrix](#implementation-maturity-matrix) and [Doc 06](./06-kernel-bypass-and-custom-transports.md) before selecting them.*

---

## Choose Your Stack (Decision Guide)

```mermaid
flowchart TD
    Start["What are you building?"] --> Q1{"Need durable replay or fault-tolerant consensus?"}
    Q1 -- "No: low-latency pub/sub" --> Q2{"How will your app wait for I/O?"}
    Q2 -- "Tight spin / manual poll loop" --> Sync["aeron-client + aeron-driver"]
    Q2 -- "async/.await (Tokio, smol, custom)" --> AsyncFlow["aeron-async + aeron-client"]
    Q2 -- "Block on 100s of subs at low CPU / C++" --> SelFlow["aeron-selector (aeronsd + SelectorClient)"]
    Q1 -- "Record & replay streams only" --> ArchFlow["aeron-archive + aeron-data-retention-regulator"]
    Q1 -- "Fault-tolerant replicated state machine" --> Q3{"Where does state machine logic live?"}
    Q3 -- "In-cluster deterministic service(s)" --> ClusFlow["aeron-cluster (ClusteredService)"]
    Q3 -- "Decoupled apps tailing a total-order log" --> SeqFlow["aeron-sequencer (SequencerExtension)"]
```

### Use-Case to Crate & Binary Selector

| Use Case | Use This Crate / Binary | Why Use It | Guide |
|---|---|---|---|
| Shared-memory primitives, lock-free buffers, `PropertyStore`, URI builder | `aeron-common` (`agrona`) | Zero-copy `AtomicBuffer`, `MappedFile`, `ManyToOneRingBuffer`, `LogBuffers`, `AgentRunner` | [Doc 01](./01-foundations-and-primitives.md) |
| Choosing IPC vs UDP vs multicast vs MDC/MDS vs spy URIs | `aeron-common` + `aeron-driver` | Single URI grammar configures transport, flow control, congestion control, and windowing | [Doc 02](./02-channels-uris-and-messaging-patterns.md) |
| Running an embedded or standalone Media Driver | `aeron-driver` (`aeronmd`) | Manages term logs, NAK recovery, flow/congestion control, and UDP/IPC routing | [Doc 03](./03-media-driver-and-reliability.md) |
| Zero-allocation synchronous publishing and polling | `aeron-client` | `ExclusivePublication` (`&mut self`), `ConcurrentPublication` (`&self`), `Subscription`, `BufferClaim` | [Doc 04](./04-client-publishing-subscribing-and-async.md) |
| Integrating Aeron streams into Rust `async` executors | `aeron-async` | Executor-agnostic `Future`s with background backoff waker (`YieldImmediate` / `Backoff`) | [Doc 04](./04-client-publishing-subscribing-and-async.md) |
| Blocking readiness over many sparse subscriptions or C/C++ FFI | `aeron-selector` (`aeronsd`) | Out-of-process `mio::Poll` daemon coalescing readiness without burning a spin core | [Doc 04](./04-client-publishing-subscribing-and-async.md) |
| Encrypting & authenticating UDP/MDC traffic (incl. PQC / CNSA 2.0) | `aeron-ats` (`aeron-ats-keygen`) | Wire-level `AES-256-GCM` + `HKDF-SHA384` with Hybrid P-384+ML-KEM-1024, CNSA 2.0, or Classical | [Doc 05](./05-transport-security-ats.md) |
| Kernel-bypass UDP or custom `Transport` provider | `aeron-driver::transport` (`aeronmd_dpdk`) | Pluggable `Transport` trait; `VmaTransport` (`LD_PRELOAD`), plus DPDK/EF_VI seams | [Doc 06](./06-kernel-bypass-and-custom-transports.md) |
| Recording streams to disk, bounded/live replay, replication, `ReplayMerge` | `aeron-archive` (`aeron-archived`, `aeron-archive-tool`) | SBE `101` v14 durable `.rec` segments, CRC-32/32C checksums, live+replay seamless merge | [Doc 07](./07-archiving-replay-and-retention.md) |
| Automated pruning of old archive segments/recordings | `aeron-data-retention-regulator` | 9 composable retention policies (recovery-safe, length, regex/log match, age, cascade) | [Doc 07](./07-archiving-replay-and-retention.md) |
| Raft consensus cluster, snapshots, warm backup, DR standby | `aeron-cluster` (`aeron-cluster-tool`) | Deterministic replicated services, `ClusterBackup`, non-voting `ClusterStandby` + `TransitionModule` | [Doc 08](./08-cluster-consensus-and-standby.md) |
| Total-order sequencer with dedup & linearizable `ReadIndex` | `aeron-sequencer` | Embeds via `ConsensusModuleExtension` (`service_count == 0`) with Active/Active + Canary apps | [Doc 09](./09-cluster-sequencer.md) |
| Compile-time zero-boilerplate SBE XML ↔ Rust domain mapping | `sbe-domain-mapper` (+ `core`, `macros`) | Generates Adapter/Proxy traits from SBE XML & `#[sbe_message]` with `include_bytes!` watches | [Doc 10](./10-sbe-domain-mapper.md) |
| Inspecting a single local Media Driver (`cnc.dat`, `loss-report.dat`) | `aeron-tools` (5 binaries) | Zero-daemon local inspection of counters, distinct errors, loss events, and subscriber backlog | [Doc 11](./11-observability-tooling-testing-and-samples.md) |
| Fleet Prometheus scraping/pushing & crypto compliance inventory | `aeron-insights` (3 binaries) | Aggregates Driver/Archive/Cluster/Standby sources into Prometheus `/metrics` or Pushgateway | [Doc 11](./11-observability-tooling-testing-and-samples.md) |
| Deterministic unit/protocol testing under packet loss & partitions | `aeron-sim` | Single-threaded virtual clock + PRNG + fault-injecting `SimNetwork` (Miri-safe) | [Doc 11](./11-observability-tooling-testing-and-samples.md) |
| Measuring RTT, throughput, RSS, and page faults | `aeron-benchmarks` (5 binaries) | Coordinated-omission `HdrHistogram` and resource usage reporting across IPC/UDP | [Doc 11](./11-observability-tooling-testing-and-samples.md) |
| Learning via runnable IPC, UDP, MDC, Archive, and Cluster demos | `aeron-samples` (9 binaries) | Ready-to-run CLI examples matching upstream Aeron samples | [Doc 11](./11-observability-tooling-testing-and-samples.md) |
| Cross-runtime Java/C interop, fault injection, fuzzing, and crash soak | `aeron-system-tests` | Multi-driver, NAK recovery, deterministic fuzzing, `SIGKILL` recovery, Java/C interop | [Doc 11](./11-observability-tooling-testing-and-samples.md) |

---

## Implementation Maturity Matrix

Use this matrix before choosing transport bypass features or assuming parity with commercial C/Java Aeron extensions:

| Component | Status | Exact Runtime Behavior |
|---|---|---|
| Core messaging (`aeron-common`, `aeron-client`, `aeron-driver` UDP/IPC) | **Production-ready (pure Rust)** | Full wire/`cnc.dat`/control-protocol parity, verified against Java and C `aeronmd` in CI. |
| `aeron-archive` + Data Retention Regulator | **Production-ready (pure Rust)** | Full recording, replay, `ReplayMerge`, replication, checksums, challenge auth, 9 retention policies. |
| `aeron-cluster` + Standby + Extension Seam | **Production-ready (pure Rust)** | Raft election, services, timers, backup, standby, `TransitionModule`, `ConsensusModuleExtension`. |
| `aeron-sequencer` | **Production-ready (pure Rust)** | Total-order sequencing, gap detection, bounded dedup, `ReadIndex`, replay/snapshot services, apps. |
| `aeron-ats` (Hybrid / CNSA 2.0 / Classical) | **Production-ready (pure Rust)** | Wired by default (`ats` feature); `AES-256-GCM`, `HKDF-SHA384`, `ML-KEM-1024`, `P-384`, `ML-DSA-87`/`RSA`. |
| `aeron-selector`, `aeron-async`, `sbe-domain-mapper` | **Production-ready (pure Rust)** | Full TCP selector (`aeronsd` + C/C++ `cdylib`), executor-agnostic futures, compile-time SBE codegen. |
| `aeron-tools`, `aeron-insights`, `aeron-sim`, `aeron-benchmarks`, `aeron-samples`, `aeron-system-tests` | **Production-ready (pure Rust)** | All binaries and test suites functional (`aeron-insights` Pushgateway supports plain `http://` only). |
| `VmaTransport` / `UdpVmaBackend` (`feature = "vma"`) | **`LD_PRELOAD` socket wrapper** | Wired into `DriverConductor`; uses `std::net::UdpSocket` intended for `LD_PRELOAD=libvma.so` / `onload` and honestly reports `VmaRxMode::DataCopy` even when `prefer_zc` is `true`. `vma-sys` FFI decls are unreferenced. |
| `UdpGsoGroTransport` (`linux.rs`) | **Wired on Linux (`"udp-gso"`)** | Real Linux `UDP_GRO`/`UDP_SEGMENT` `setsockopt` + `sendmsg`, wired into `DriverConductor` on Linux (rejected on non-Linux). |
| `DpdkRuntime` (`dpdk`, `dpdk-sys`) & `EfviRuntime` (`efvi`, `efvi-sys`) | **Factory-injected / no live NIC PMD** | `open()` returns `Err(AeronError::Configuration(...))` when no `DpdkPortFactory` / `EfviDeviceFactory` is supplied (no silent fallback to mock backends); `MockLoopbackPmd` / `MockEfviDevice` remain available for tests and explicit `--mock` runs; `dpdk-sys` only calls `rte_eal_init` and `efvi-sys` bindings are unreferenced. |
| `IoUringTransport` (`linux.rs`) | **Unimplemented (explicit error)** | Validates configuration and fails loudly with `Err(AeronError::IllegalState(...))` (no silent `UdpSocket` fallback). |
| `AfXdpTransport` (`linux.rs`) | **Unimplemented (explicit error)** | Validates configuration and fails loudly with `Err(AeronError::IllegalState(...))` (no silent raw socket open). |

---

## Documentation Map & Reading Paths

| Doc | Title | Covers |
|---|---|---|
| [01](./01-foundations-and-primitives.md) | Foundations, Shared Memory & Concurrency Primitives | `aeron-common`, `agrona`, `MappedFile`, `AtomicBuffer`, `Agent`, `IdleStrategy`, `LogBuffers`, `PropertyStore`, errors |
| [02](./02-channels-uris-and-messaging-patterns.md) | Channel URIs & Messaging Patterns | URI grammar, IPC, UDP unicast/multicast, MDC, MDS, response, tags, spy streams, all URI parameters |
| [03](./03-media-driver-and-reliability.md) | Operating & Embedding the Media Driver | `aeron-driver`, `aeronmd`, `ThreadingMode`, flow/congestion control, NAK/loss, interceptors, `latency_probe` |
| [04](./04-client-publishing-subscribing-and-async.md) | Client Messaging: Core, Async Futures & Transport Selector | `aeron-client`, `aeron-async`, `aeron-selector` (`aeronsd`, C/C++ FFI), zero-alloc polling & `BufferClaim` |
| [05](./05-transport-security-ats.md) | Transport Security & Post-Quantum Cryptography (ATS) | `aeron-ats`, `aeron-ats-keygen`, `Hybrid`/`Cnsa2`/`Classical`, wire frames, `ats.conf`, counters `65..=74` |
| [06](./06-kernel-bypass-and-custom-transports.md) | Transport Provider Seam & Kernel-Bypass Providers | `Transport` seam, `l2.rs`, DPDK, EF_VI, VMA, Linux experimental transports, maturity & limitations |
| [07](./07-archiving-replay-and-retention.md) | Durable Recording, Replay, Replication & Retention | `aeron-archive`, `aeron-archived`, `aeron-archive-tool`, `ReplayMerge`, `aeron-data-retention-regulator` |
| [08](./08-cluster-consensus-and-standby.md) | Fault-Tolerant Consensus, Backup & Standby | `aeron-cluster`, Raft `Election`, `ClusteredService`, `ClusterBackup`, `ClusterStandby`, `TransitionModule`, `aeron-cluster-tool` |
| [09](./09-cluster-sequencer.md) | Total-Order Log Platform (Cluster Sequencer) | `aeron-sequencer`, `SequencerExtension`, dedup, `ReadIndex`, `ReplayService`, `SnapshotService`, Active/Active & Canary |
| [10](./10-sbe-domain-mapper.md) | Compile-Time SBE Domain Mapping | `sbe-domain-mapper`, `core`, `macros`, Adapter/Proxy generation, manifest/package discovery, runtime views |
| [11](./11-observability-tooling-testing-and-samples.md) | Observability, CLI Diagnostics, Simulation, Benchmarks, Samples & System Tests | `aeron-tools`, `aeron-insights`, `aeron-sim`, `aeron-benchmarks`, `aeron-samples`, `aeron-system-tests`, CI |
| [12](./12-reference-abi-counters-and-index.md) | Reference: ABI Versions, Wire/SHM Layouts, Counter Registry & Complete Index | Versions, frame/command IDs, `cnc.dat`/logbuffer offsets, all counter IDs, 18-crate & 34-binary indices |

### Suggested Reading Paths

- **Application Developer (Messaging):** [Doc 02](./02-channels-uris-and-messaging-patterns.md) → [Doc 04](./04-client-publishing-subscribing-and-async.md) → [Doc 10](./10-sbe-domain-mapper.md) (if using SBE) → [Doc 11 (Samples)](./11-observability-tooling-testing-and-samples.md#sample-applications-aeron-samples)
- **Systems / Cluster Engineer:** [Doc 01](./01-foundations-and-primitives.md) → [Doc 03](./03-media-driver-and-reliability.md) → [Doc 07](./07-archiving-replay-and-retention.md) → [Doc 08](./08-cluster-consensus-and-standby.md) → [Doc 09](./09-cluster-sequencer.md)
- **Operator / SRE:** [Doc 03 (`aeronmd`)](./03-media-driver-and-reliability.md#standalone-aeronmd-cli--signals) → [Doc 05 (ATS Keys)](./05-transport-security-ats.md#key-generation--configuration-workflow) → [Doc 07 (Retention & Tools)](./07-archiving-replay-and-retention.md) → [Doc 11 (`aeron-tools` & `aeron-insights`)](./11-observability-tooling-testing-and-samples.md)
- **AI Coding Agent:** Start here → [Doc 12](./12-reference-abi-counters-and-index.md) (exact IDs, layouts, crate/binary index, consolidated gotchas) → target capability guide (`01`–`11`).

---

## Quick Build, Feature & Platform Guide

### Building & Testing

```bash
# Build the default workspace (includes ATS in aeron-driver)
cargo build --workspace

# Build a release media driver without ATS
cargo build --release -p aeron-driver --no-default-features --bin aeronmd

# Build DPDK/EF_VI/VMA transport feature variants in aeron-driver
cargo test -p aeron-driver --features dpdk,efvi,vma --test transport_seam_conformance_tests

# Run fast workspace unit/integration checks (excludes heavy suites as in CI)
cargo test --workspace --exclude aeron-driver --exclude aeron-archive --exclude aeron-cluster --exclude aeron-sequencer --exclude aeron-samples --exclude aeron-system-tests
```

### `aeron-driver` Cargo Features

| Feature | Default? | Effect |
|---|---|---|
| `ats` | **Yes** | Links `aeron-ats` and enables built-in ATS interceptor loading (`aeron_transport_security_channel_interceptor_load`) + `latency_probe` example. |
| `dpdk` | No | Compiles L2 codecs (`l2.rs`), `dpdk` transport module, and bins `aeronmd_dpdk`, `dpdk_arp_tool`, `dpdk_ping_raw`. |
| `dpdk-sys` | No | Implies `dpdk`; adds raw Linux `librte_*` `extern "C"` declarations and calls `rte_eal_init` in `aeronmd_dpdk`. |
| `efvi` | No | Compiles `l2.rs` and `efvi` transport module (`MockEfviDevice` available for tests/injection; runtime requires explicit `EfviDeviceFactory`). |
| `efvi-sys` | No | Implies `efvi`; declares unreferenced `libciul1` `extern "C"` FFI signatures on Linux. |
| `vma` | No | Compiles `vma` transport module (`UdpVmaBackend` `LD_PRELOAD` wrapper + `MockVmaHub`). |
| `vma-sys` | No | Implies `vma`; declares unreferenced `libonload_ext` / `libvma` `extern "C"` FFI signatures on Linux. |

### Platform & Default Directory Notes

- **Default `aeron.dir` (`default_aeron_dir()`):** On Linux, uses `/dev/shm/aeron-$USER` if `/dev/shm` exists; otherwise (macOS, Windows, or Linux without `/dev/shm`) uses `std::env::temp_dir()/aeron-$USER`. Override with `AERON_DIR` or `-Daeron.dir=...`.
- **CPU Pinning:** `apply_thread_affinity` uses `sched_setaffinity` on Linux only (only applied in `ThreadingMode::Dedicated`); it is a no-op on macOS and Windows.
- **Signals:** Daemon binaries (`aeronmd`, `aeron-archived`, `aeron-insights-http-exporter`, `aeron-insights-push-exporter`, `aeronsd`, `aeron-samples`) handle `SIGINT` everywhere and `SIGTERM` under `#[cfg(unix)]`.

---

## All 18 Workspace Crates at a Glance

| Crate | Path | Role | Guide(s) |
|---|---|---|---|
| `aeron-common` | [`crates/aeron-common/`](../crates/aeron-common/) | Shared memory, Agrona primitives, URIs, wire/control codecs, log buffers, `PropertyStore` | [01](./01-foundations-and-primitives.md), [02](./02-channels-uris-and-messaging-patterns.md), [12](./12-reference-abi-counters-and-index.md) |
| `aeron-client` | [`crates/aeron-client/`](../crates/aeron-client/) | Zero-alloc client (`Aeron`, `ExclusivePublication`, `ConcurrentPublication`, `Subscription`, `Image`) | [04](./04-client-publishing-subscribing-and-async.md) |
| `aeron-driver` | [`crates/aeron-driver/`](../crates/aeron-driver/) | `MediaDriver`, `aeronmd`, UDP/IPC transport, flow/congestion control, interceptors, bypass seams | [03](./03-media-driver-and-reliability.md), [06](./06-kernel-bypass-and-custom-transports.md) |
| `aeron-async` | [`crates/aeron-async/`](../crates/aeron-async/) | Executor-agnostic `Future` wrappers and background backoff waker | [04](./04-client-publishing-subscribing-and-async.md) |
| `aeron-selector` | [`crates/aeron-selector/`](../crates/aeron-selector/) | `aeronsd` `mio::Poll` readiness daemon, `!Send` `SelectorClient`, C/C++ `cdylib` FFI | [04](./04-client-publishing-subscribing-and-async.md) |
| `aeron-ats` | [`crates/aeron-ats/`](../crates/aeron-ats/) | Pure-Rust ATS (`AES-256-GCM`, `HKDF-SHA384`, PQC `ML-KEM-1024`/`ML-DSA-87`, `P-384`, `RSA`) & `aeron-ats-keygen` | [05](./05-transport-security-ats.md) |
| `aeron-archive` | [`crates/aeron-archive/`](../crates/aeron-archive/) | Recording, replay, `ReplayMerge`, replication, `Catalog`, `aeron-archived`, retention regulator, CLI | [07](./07-archiving-replay-and-retention.md) |
| `aeron-cluster` | [`crates/aeron-cluster/`](../crates/aeron-cluster/) | Raft consensus, `ClusteredService`, timers, `ClusterBackup`, `ClusterStandby`, `TransitionModule`, extension seam | [08](./08-cluster-consensus-and-standby.md) |
| `aeron-sequencer` | [`crates/aeron-sequencer/`](../crates/aeron-sequencer/) | Total-order sequencer (`ConsensusModuleExtension`), dedup, `ReadIndex`, replay & snapshot services | [09](./09-cluster-sequencer.md) |
| `sbe-domain-mapper` | [`crates/sbe-domain-mapper/`](../crates/sbe-domain-mapper/) | User-facing proc-macro re-exports, runtime `DataView`s, `SbeError`, `wire` helpers | [10](./10-sbe-domain-mapper.md) |
| `sbe-domain-mapper-core` | [`crates/sbe-domain-mapper/core/`](../crates/sbe-domain-mapper/core/) | XML schema parser (`roxmltree`), source scanner, mapping planner, AST codegen (`syn`) | [10](./10-sbe-domain-mapper.md) |
| `sbe-domain-mapper-macros` | [`crates/sbe-domain-mapper/macros/`](../crates/sbe-domain-mapper/macros/) | Proc-macro attributes (`generate_adapter_base`, `generate_proxy_base`, `SbeDomain`, etc.) | [10](./10-sbe-domain-mapper.md) |
| `aeron-tools` | [`crates/aeron-tools/`](../crates/aeron-tools/) | 5 local CnC/loss diagnostics CLIs (`aeron-stat`, `error-stat`, `loss-stat`, `backlog-stat`, `cnc-inspect`) | [11](./11-observability-tooling-testing-and-samples.md) |
| `aeron-insights` | [`crates/aeron-insights/`](../crates/aeron-insights/) | Fleet diagnostics CLI (`aeron-insights`), Prometheus HTTP & Pushgateway exporters, crypto inventory | [11](./11-observability-tooling-testing-and-samples.md) |
| `aeron-sim` | [`crates/aeron-sim/`](../crates/aeron-sim/) | Deterministic single-threaded virtual-clock network simulator (`SimNetwork`, `SimulatedStream`) | [11](./11-observability-tooling-testing-and-samples.md) |
| `aeron-benchmarks` | [`crates/aeron-benchmarks/`](../crates/aeron-benchmarks/) | 5 latency/throughput benchmark CLIs + `HdrHistogram` + `ResourceUsage` | [11](./11-observability-tooling-testing-and-samples.md) |
| `aeron-samples` | [`crates/aeron-samples/`](../crates/aeron-samples/) | 9 runnable sample CLIs (basic pub/sub, streaming, ping/pong, MDC, archive, cluster) | [11](./11-observability-tooling-testing-and-samples.md) |
| `aeron-system-tests` | [`crates/aeron-system-tests/`](../crates/aeron-system-tests/) | Multi-driver, fault-injection, fuzz, crash-recovery soak, and live Java/C interop suites | [11](./11-observability-tooling-testing-and-samples.md) |

---

## Extension Specifications Cross-Reference

Implementation-level wire/state-machine specs live in [`docs/extensions/`](../docs/extensions/README.md):

- [01 — Cluster Standby](../docs/extensions/01-cluster-standby.md) → [Doc 08](./08-cluster-consensus-and-standby.md)
- [02 — Transport Kernel Bypass (DPDK)](../docs/extensions/02-transport-kernel-bypass-dpdk.md) → [Doc 06](./06-kernel-bypass-and-custom-transports.md)
- [03 — Cluster Insights](../docs/extensions/03-cluster-insights.md) → [Doc 11](./11-observability-tooling-testing-and-samples.md)
- [04 — SBE Domain Mapper](../docs/extensions/04-sbe-domain-mapper.md) → [Doc 10](./10-sbe-domain-mapper.md)
- [05 — Transport Selector](../docs/extensions/05-transport-selector.md) → [Doc 04](./04-client-publishing-subscribing-and-async.md)
- [06 — Transport Security (ATS)](../docs/extensions/06-transport-security-ats.md) → [Doc 05](./05-transport-security-ats.md)
- [07 — Data Retention Regulator](../docs/extensions/07-data-retention-regulator.md) → [Doc 07](./07-archiving-replay-and-retention.md)
- [08 — Cluster Sequencer](../docs/extensions/08-cluster-sequencer.md) → [Doc 09](./09-cluster-sequencer.md)
- [09 — EF_VI and VMA on the Transport Seam](../docs/extensions/09-transport-efvi-vma.md) → [Doc 06](./06-kernel-bypass-and-custom-transports.md)
