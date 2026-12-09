# Aeron Rust Port — Architecture & Roadmap

Pure Rust 1:1 port of upstream Aeron (`1.55.0-SNAPSHOT`, baseline commit `4f763607b1`), maintaining strict wire, control-protocol, and shared-memory layout parity alongside idiomatic Rust safety improvements.

## Phase 1 (Complete): Core Messaging & Media Driver

### Crate Mapping

| Rust Crate / Target | Upstream Aeron Modules | Responsibilities |
|---|---|---|
| [`aeron-common`](crates/aeron-common/Cargo.toml) | `aeron-client` C/Java common primitives & Agrona (`v3.0.1`) | `agrona` (`UnsafeBuffer`, `AlignedBuffer`, `MappedFile`, `ManyToOneRingBuffer`, `BroadcastTransmitter`/`CopyBroadcastReceiver`, `CountersManager`/`CountersReader`, `DistinctErrorLog`, `ManyToOneConcurrentArrayQueue`, clocks, idle strategies), `Agent` / `AgentRunner` / `AgentInvoker`, `CncFileDescriptor` (`0.2.0`), UDP frame codecs, 18/13 control protocol codecs, `ChannelUri`, log-buffer descriptor/scanner/rebuilder/gap-filler/unblocker/claim RAII |
| [`aeron-client`](crates/aeron-client/Cargo.toml) | `aeron-client` Java/C client | `Aeron`, `Context`, `DriverProxy`, `DriverEventsAdapter`, `ClientConductor`, `ConcurrentPublication` (`&self`), `ExclusivePublication` (`&mut self`), `Subscription`, `Image`, `Counter`, `CncFile`, `FragmentAssembler` / `ControlledFragmentAssembler`, `AsyncRegistration` polling |
| [`aeron-driver`](crates/aeron-driver/Cargo.toml) | `aeron-driver` Java/C driver | `MediaDriver`, `Context`, `SystemCounters` (all 46 descriptors), `LossReport` (`loss-report.dat`), `FileStoreLogFactory`, `UdpChannel` + `NameResolver`, `SendChannelEndpoint` / `ReceiveChannelEndpoint` / `DataPacketDispatcher`, `FlowControl` (`Unicast`, `Max`, `Min`, `Tagged`), `CongestionControl` (`Static`, `Cubic`), `LossDetector` + `RetransmitHandler`, `IpcPublication`, `NetworkPublication`, `PublicationImage`, `Sender`, `Receiver`, `DriverConductor`, `Dedicated` / `SharedNetwork` / `Shared` / `Invoker` threading modes, `LossGenerator` |
| [`aeronmd`](crates/aeron-driver/src/bin/aeronmd.rs) | `aeronmd` binary | Standalone media driver daemon executable with signal handling (`SIGINT` / `SIGTERM`) |

### Wire & Shared-Memory Parity

- **`cnc.dat` (`CNC_VERSION = 0.2.0`)**: Identical 128-byte header metadata, MPSC ring buffer (`to-driver`), broadcast buffer (`to-clients`), 512-byte counter metadata + 128-byte counter values buffers, and distinct error log layout (`RECORD_ALIGNMENT = 32`).
- **Control Protocol (`CONTROL_PROTOCOL_SEMANTIC_VERSION = 1.0.0`)**: All 18 client-to-driver request messages (`0x01..=0x12`) and all 13 driver-to-client response events (`0x0F01..=0x0F0D`).
- **Log Buffer & Client Enhancements**: 3 term partitions + 4096-byte `LogMetaDataDescriptor` including recent upstream HEAD `#2292`–`#2296` fixes, plus `Image::mtu_length()`, `ExclusivePublication::append_padding` / `offer_block` / `validate_block`, and stable `transport_id` tracking across `ReceiveChannelEndpoint` and `PublicationImageReceiver` (`active_transport_count` for `ReplayMerge`).
- **UDP Transport**: `DATA`, 32-byte wire `PAD`, `SETUP`, `SM`, `NAK`, `ERR`, `RTTM`, `RSP_SETUP`, `RES` frame headers; unicast, multicast, MDC (`manual` / `dynamic`), MDS, and `aeron-spy:` (`ssc`).

### Idiomatic Rust Safety Improvements

- Raw-pointer POSIX `MAP_SHARED` backing (`MappedFile`) with explicit atomic/unaligned accessors avoids Rust stacked-borrows / mutable-aliasing UB across IPC/shared-memory buffers.
- `BufferClaim` and `RingBufferClaim` implement `Drop` to automatically abort uncommitted claims into padding frames instead of stalling the term buffer on early returns or panics.
- `ExclusivePublication` enforces single-writer exclusivity statically via `&mut self`, while `ConcurrentPublication` safely allows `&self` multi-producer publishing.
- Non-allocating `Result<i64, OfferError>` distinguishes stream positions from `BackPressured`, `NotConnected`, `AdminAction`, `Closed`, and `MaxPositionExceeded`.

---

## Agrona Foundation (`agrona` `v3.0.1`)

Ten of the eighteen workspace members share [`agrona`](Cargo.toml) (`tag = "v3.0.1"`) directly as the foundational low-latency concurrency, buffer, and primitive-collection layer mirroring Java Aeron's Agrona dependency (`aeron-common` re-exports core types for `aeron-async`, `aeron-ats`, `aeron-insights`, `aeron-samples`, and `aeron-system-tests`; the three `sbe-domain-mapper` crates have no runtime `aeron-common` dependency):

- **`aeron-common`**: `UnsafeBuffer` / `AlignedBuffer` backing `AtomicBuffer` / `AlignedBuffer`, `MappedFile`, `ManyToOneRingBuffer` (wrapped with RAII `RingBufferClaim` auto-abort on `Drop`), `BroadcastTransmitter` / `CopyBroadcastReceiver`, `CountersReader` / `AtomicCounter` / `CountersManager`, `DistinctErrorLog` / `ErrorLogReader`, `ManyToOneConcurrentArrayQueue`, `EpochClock` / `NanoClock` (`System*`, `Cached*`), and `BusySpin` / `Yielding` / `NoOp` / `Sleeping` / `Backoff` idle strategies.
- **`aeron-driver`**: `BiInt2ObjectMap<usize>` for zero-allocation `(session_id, stream_id)` image routing in `DataPacketDispatcher`.
- **`aeron-archive`**: `Crc32` / `Crc32c` frame checksums plus `Prim2ObjectHashMap` (`control_sessions`, `active_recordings`) and `Prim2PrimHashMap` (`replay_tokens`).
- **`aeron-cluster` & `aeron-sequencer`**: `DeadlineTimerWheel` + `Prim2PrimHashMap` (`WheelTimerService`), `Prim2ObjectHashMap` (`sessions` in consensus/service/sequencer), `Crc32` snapshot integrity checks, and `PriorityHeapTimerService` (`POLL_LIMIT = 20`, saturating TTL clamp).

---

## Phase 2 (Complete): `aeron-archive`

| Rust Crate / Target | Upstream Aeron Modules | Responsibilities |
|---|---|---|
| [`aeron-archive`](crates/aeron-archive/Cargo.toml) | `aeron-archive` SBE codecs, server, client, counters | SBE schema `101` v14 control/event codecs & mark schema `100` v2, `Catalog` (`archive.catalog` memory-mapped dynamic growth + CRC verification + unstopped tail recovery), `ArchiveMarkFile` (`archive-mark.dat` v3.1.0 + `DistinctErrorLog`), `agrona` `Crc32` / `Crc32c` frame checksums, `RecordingPos` (type 100) & `ArchiveCounters` (`101..=113`), `RecordingWriter` / `RecordingSession` (`block_poll` + positional POSIX `.rec` segment rollover + 32B pad compression), `ReplaySession` (checksum verification + `offer_block` + `append_padding` + live tailing & bounded replay), `ReplicationSession` (non-blocking cross-archive replication), `ArchiveConductor` (`Dedicated` / `Shared` / `Invoker`), `ChallengeAuthenticator` / `AuthorisationService`, `AeronArchive` client, and `ReplayMerge` |
| [`aeron-archived`](crates/aeron-archive/src/bin/aeron_archived.rs) | Archive daemon | Standalone archive daemon executable with environment config and signal handling (`SIGINT` / `SIGTERM`) |

---

## Phase 3 (Complete): `aeron-cluster` & `aeron-cluster-tool`

| Rust Crate / Target | Upstream Aeron Modules | Responsibilities |
|---|---|---|
| [`aeron-cluster`](crates/aeron-cluster/Cargo.toml) | `aeron-cluster` SBE codecs, consensus module, clustered service, backup, client | SBE cluster codecs (`aeron.cluster.codecs`, consensus, mark file schema `100` v3), `RecordingLog` & `NodeStateFile` crash-safe persistence, Raft `Election` (Canvass -> CandidateBallot -> LeaderBallot -> Follower/Leader transitions, idempotent `RequestVote`, leader failover), `ConsensusModule` + `ConsensusModuleAgent` (ingress/egress, IPC & UDP log replication via `aeron-archive`, commit position Quorum tracking, dynamic membership/standby transitions), `ClusteredService` / `ClusteredServiceContainer` (`Cluster` context, `ClientSession`, deterministic `IndexedHeapTimerService` & `agrona::DeadlineTimerWheel` `WheelTimerService`, snapshots), `ClusterBackup` catch-up & sync, `ChallengeAuthenticator`, `AeronCluster` client, and `ClusterNode` harness (2 unit tests + 10 IPC/UDP integration tests passing) |
| [`aeron-cluster-tool`](crates/aeron-cluster/src/bin/aeron_cluster_tool.rs) | `ClusterTool` CLI | Standalone cluster operations CLI for describing node state, inspecting `RecordingLog`, listing members, and issuing administrative/shutdown commands |

---

## Extensions Progress (`docs/extensions`)

### Batch 1 (Complete)
- **Core Prerequisites**: Reserved/extension counter type IDs (ATS `65..=74` + legacy `70..=79`, DPDK `75..=95`, Cluster Standby/Transition/Snapshot duration `227..=237`, Selector `300..=303`), `PropertyStore` (`-D` > env > later/earlier properties > defaults, `@null`), 4-byte aligned UDP option headers (`OPT_HDR_*`), `Catalog::open_read_only`, `:0` wildcard local sockaddr resolution, `RecordingLog` standby snapshot & read-only support, `AllowBackupAndStandbyAuthorisationService`, `StandbySnapshot` (`81`) & `TransitionNode` (`200`) codecs.
- **07 — Data Retention Regulator** (`crates/aeron-archive/src/retention/`, [`aeron-data-retention-regulator`](crates/aeron-archive/src/bin/aeron_data_retention_regulator.rs)): All 9 composable retention policies, `SegmentFileBackingUpStrategy` + reconnect, `TransitionModule` `recording.log` discovery, dry-run mode, and `retention_tests` (5/5 passing).
- **01 — Cluster Standby** (`crates/aeron-cluster/src/standby/`, [`aeron-cluster-tool`](crates/aeron-cluster/src/bin/aeron_cluster_tool.rs)): Non-voting `ClusterStandbyAgent` / `ClusterStandby`, `:0` wildcard vs 3 split endpoints validation, daisy-chain `BackupQuery` serving, `StandbySnapshot` replication + gating, `TransitionModule` (`STANDBY`/`CONSENSUS`), new `aeron-cluster-tool` subcommands, and `standby_tests` (4/4 passing).
- **03 — Cluster Insights** ([`aeron-insights`](crates/aeron-insights/Cargo.toml)): Non-recursive `*.properties` loader, Prometheus text exposition + HTTP/1.1 exporter (`aeron-insights-http-exporter`), Push Gateway client (`aeron-insights-push-exporter`), custom counter CSV loader (`typeId > 1000`, `custom_` prefix), full CLI (`aeron-insights`) incl. `crypto-inventory`, and `insights_tests` (3/3 passing).

### Batch 2 (Complete)
- **06 — Transport Security (ATS) with PQC** ([`aeron-ats`](crates/aeron-ats/Cargo.toml), [`aeron-ats-keygen`](crates/aeron-ats/src/bin/aeron_ats_keygen.rs), `crates/aeron-common/src/{ats.rs, interceptor.rs}`, `crates/aeron-driver/src/interceptor.rs`): Pure-Rust crypto-agile ATS aligned with CNSA 2.0 / NSA CSA PP-26-4956 (`SecP384r1MLKEM1024` + `ML-DSA-87`/`RSA` hybrid default, strict `cnsa2` `ML-KEM-1024` + `ML-DSA-87`, and classical `P-384` + `RSA`), 4-byte aligned option headers, full channel interceptor chains, §2 `ats` URI enforcement, counters `65..=74`, and live UDP/MDC/re-key/tamper integration tests.

### Batch 3 (Complete)
- **05 — Transport Selector** ([`aeron-selector`](crates/aeron-selector/Cargo.toml), [`aeronsd`](crates/aeron-selector/src/bin/aeronsd.rs), [`aeron_selector.h`](crates/aeron-selector/include/aeron_selector.h)): `mio`-based async polling daemon (`kqueue`/`epoll`), `0.2.0` binary framing over UDS/TCP, driver version check (`>= 1.43.0`), `CycleHistogram`, counters `300..=303`, `aeron-client` `try_bind_selector`/`has_available_data`, `!Send + !Sync` `SelectorClient` + C/C++ FFI, and `selector_tests` (4/4 passing).
- **04 — SBE Domain Mapper** ([`sbe-domain-mapper`](crates/sbe-domain-mapper/Cargo.toml), [`sbe-domain-mapper-core`](crates/sbe-domain-mapper/core/Cargo.toml), [`sbe-domain-mapper-macros`](crates/sbe-domain-mapper/macros/Cargo.toml)): `roxmltree` SBE XML schema parser + `sbe-schema-manifest.txt` discovery, `syn` AST deterministic codegen for Adapter (`from`/`into`) and Proxy (`Offer`/`TryClaim`) with `SELF`, `sinceVersion`, `NullVal`, ASCII/UTF-8 sequence `DataView`s, zero-alloc fast paths into `ManyToOneRingBuffer`, and `sbe_mapper_tests` (3/3 passing).
- **Shared `Transport` Provider Seam** (`crates/aeron-driver/src/transport/provider.rs` from `09` §1–§2): `Transport` trait + reference `UdpSocketTransport`, `SenderRxForwardingRing` + `should_forward_to_sender`, fail-open `CounterAlloc`, `validate_bypass_context`/`validate_bypass_channel`, and lock-free `SendChannelEndpoint`/`ReceiveChannelEndpoint` integration.
- **02 — Transport Kernel Bypass (DPDK)** (`crates/aeron-driver/src/transport/dpdk/`, [`aeronmd_dpdk`](crates/aeron-driver/src/bin/aeronmd_dpdk.rs), [`dpdk_arp_tool`](crates/aeron-driver/src/bin/dpdk_arp_tool.rs), [`dpdk_ping_raw`](crates/aeron-driver/src/bin/dpdk_ping_raw.rs)): `dpdk` + Linux `dpdk-sys` features, `DpdkPort` trait (`MockLoopbackPmd`/`MockSwitchPort` impls; `dpdk-sys` provides raw Linux `extern "C"` declarations and `init_eal` with no live hardware PMD backend wired yet), Ethernet II/ARP/IPv4 (TOS & bitmap fragment reassembly)/UDP codecs, counters `75..=79, 82..=95` (without removed `80`/`81`), live UDP + DPDK coexistence, Hybrid PQC ATS over DPDK, and `transport_dpdk_tests` (6/6 passing).

### Batch 4 (Complete — Experimental / Extension Implementations)
- **09 — Kernel-Bypass Transports (`EF_VI`, `VMA`, & Linux experimental seams)** (`crates/aeron-driver/src/transport/{l2,efvi,vma,linux}.rs`, `transport_seam_conformance_tests`): Shared L2 Ethernet/ARP/IPv4/UDP packet codecs & UNIX privilege drop helpers (`l2.rs`); Solarflare `EF_VI` provider (`efvi` / `efvi-sys` raw unreferenced `libciul1` FFI decls; `MockEfviDevice`/`MockEfviSwitchPort` mock impls compiled under `feature = "efvi"` with no live hardware backend wired yet), 5-stage RAII teardown, preallocated TX/RX rings, zero hot-path allocations, ARP table + static overrides, counters `50..=60`; Mellanox/NVIDIA `VMA` provider (`vma` / `vma-sys` raw unreferenced FFI decls; `UdpVmaBackend` standard `UdpSocket` wrapper suitable for `LD_PRELOAD` plus `MockVmaBackend`), modeled extra-API zero-copy vs standard-copy RX accounting, env passthrough, counters `61..=63`; single-bypass-port enforcement, `UDP`+`EF_VI`/`VMA` coexistence, Hybrid PQC ATS end-to-end transport parity, and unified `transport_seam_conformance_tests` (4/4 passing under `--features dpdk,efvi,vma`). `linux.rs` also defines `IoUringTransport` (`SYS_io_uring_setup` setup over synchronous `UdpSocket` I/O) and `AfXdpTransport` (raw socket open with no-op `send`/`poll_recv`), neither wired into driver launch (and empty stubs on non-Linux).
- **08 — Cluster Sequencer** (`crates/aeron-cluster/src/{extension,consensus,client,backup,timer}.rs`, [`aeron-sequencer`](crates/aeron-sequencer/Cargo.toml)): `ConsensusModuleExtension` / `ConsensusModuleControl` / `ConsensusControlState` / `ConsensusControlHandle` seam in `aeron-cluster` (`service_count == 0` bidirectional mutual exclusion, exact `SnapshotMarker::End` boundary `[cluster state][extension state]` composition, header-inclusive ingress vs 8-byte-stripped log callbacks, `consensus_work` election gating, `AgentTermination` clean shutdown, foreign-schema skip in `EgressPoller`); `EventCodeType::Sequencer = 4` + dense `SequencerEventCode`; 63 `SEQUENCER_*` counters (`500..=570` omitting `506`, `527..=530`, `532..=534`); `aeron-sequencer` total-order sequencing, contiguous message ID gap detection, bounded snapshotted `(clientId, correlationId)` dedup cache, ReadIndex `LinearizableSequenceIndexTask` / `FrontendReadBatcher`, `SnapshotService`, `ReplayService`, Active/Active + Canary modes, and `sequencer_tests` (8/8 passing).

---

## Phase 4 (Complete): `aeron-samples` & `aeron-system-tests`

| Rust Crate / Target | Upstream Aeron Modules | Responsibilities |
|---|---|---|
| [`aeron-samples`](crates/aeron-samples/Cargo.toml) | `aeron-samples` Java/C examples | 9 interactive CLI sample binaries (`basic-publisher`, `basic-subscriber`, `streaming-publisher`, `rate-subscriber`, `ping`, `pong`, `mdc-publisher`, `archive-sample`, `cluster-sample`) with `--embedded` / `--dir` selection, `SIGINT`/`SIGTERM` shutdown, `--help`/`--version`, and `samples_tests` (7/7 passing) |
| [`aeron-system-tests`](crates/aeron-system-tests/Cargo.toml) | `aeron-system-tests` Java/C++ suites & cross-runtime CI | Multi-driver UDP suite (`multi_driver_tests`, 8/8 passing), fault-injection suite (`fault_injection_tests`, 8/8 passing alongside mixed-`tether` & per-subscription untethered timeout overrides in `driver_conductor.rs`/`ipc_publication.rs`, `driver_parity_tests` 9/9), Archive/Cluster/Sequencer crash-loss-partition soak suite (`soak_tests`, 3/3 passing), `InteropClient.java` + `interop_tests` (6 `#[ignore]` core IPC/UDP/C-sample tests: 3/3 live Java ↔ Rust passing on JDK 17; 3 C `aeronmd`/samples wired into [`.github/workflows/rust.yml`](.github/workflows/rust.yml)), plus `InteropArchiveCluster.java` & `archive_cluster_interop_tests` (4/4 live Java ↔ Rust Archive & Cluster tests passing on JDK 17 and wired into CI) |

- **CI & Portability Hardening (beyond Phase 4):** Fixed Windows `usable_space` (`GetDiskFreeSpaceExW` in `mapped_file.rs`), Miri `AtomicBuffer::from_slice` `read_only` provenance in `atomic_buffer.rs` and `#[cfg(miri)]` RNG seeding in `bitutil.rs`, `rustc 1.100.0` clippy lints (`drain_collect`, `needless_range_loop`, `manual_unwrap_or_default`, Windows `unused_variables`), MSRV-1.80 `compare_exchange_weak` replacements for deprecated `fetch_update` in `aeron-ats`/`aeron-insights`, and `interop_tests` C `aeronmd` `cnc.dat` readiness + UDP flow-control interleaving.
- **Unpinned macOS M4 Max Benchmark Snapshot (`--release` vs Java `1.55.0-SNAPSHOT` on JDK 17, 3-trial medians, `ThreadingMode::Shared`, `BackoffIdleStrategy(10, 20, 1us, 1ms)`, NOT pinned Linux & NOT C `aeronmd`):**
  - `bench-ipc-throughput` (`500k × 64B`): Rust **`32.53M` msgs/s** (`1,985 MiB/s`, `p50=42 ns`, `p99=916 ns`, `p99.9=1.42 µs`, `max=5.58 µs`, `majflt=0`, **`38.7 MiB` RSS**, up from `9.50M` msgs/s at `cb9bf1c929`) vs Java `19.64M` msgs/s (`1,199 MiB/s`, `offer_p50=42 ns`, `offer_p99=917 ns`, `offer_p99.9=6.96 µs`, `max=39.54 µs`, `158.1 MiB` RSS)
  - `bench-ping-pong` IPC (`20k` warmup + `100k × 32B`): Rust **`6.30M` rtt/s** (`p50=125 ns`, `p99=250 ns`, `p99.9=2.42 µs`, `p99.99=6.54 µs`, **`20.8 MiB` RSS**, up from `4.68M` rtt/s at `cb9bf1c929`) vs Java `3.52M` rtt/s (`p50=166 ns`, `p99=1,542 ns`, `p99.9=3.58 µs`, `p99.99=16.04 µs`, `154.9 MiB` RSS)
  - `bench-ping-pong` UDP loopback (`20k` warmup + `100k × 32B`): Rust **`51.9k` rtt/s** (`p50=17.86 µs`, `p99=28.83 µs`, **`27.0 MiB` RSS**, up from `49.4k` rtt/s at `cb9bf1c929`) vs Java `48.5k` rtt/s (`p50=18.83 µs`, `p99=33.00 µs`, `186.7 MiB` RSS)
- **Known remaining gaps outside this port:** Linux kernel-bypass hardware backends (`dpdk-sys`, `efvi-sys`, `vma-sys`, `IoUringTransport`, `AfXdpTransport`) remain mock / `UdpSocket`-wrapper / unreferenced raw FFI layers not exercised on live Linux NICs; upstream C `aeronmd` interop (green in Ubuntu CI), Miri, Windows builds, and pinned Linux / C `aeronmd` benchmarks remain verified on CI / dedicated Linux hardware rather than this macOS host (`cmake` absent locally).
