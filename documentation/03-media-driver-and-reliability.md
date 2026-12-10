# 03 — Operating & Embedding the Media Driver

| Field | Value |
|---|---|
| **Crates** | [`aeron-driver`](../crates/aeron-driver/) |
| **Binaries** | `aeronmd` (plus DPDK-feature bins in [Doc 06](./06-kernel-bypass-and-custom-transports.md)); Example: `latency_probe` (`ats`) |
| **Cargo features** | `default = ["ats"]`, `ats`, `dpdk`, `dpdk-sys`, `efvi`, `efvi-sys`, `vma`, `vma-sys` |
| **Extension spec(s)** | [02 — DPDK](../docs/extensions/02-transport-kernel-bypass-dpdk.md), [06 — ATS](../docs/extensions/06-transport-security-ats.md), [09 — EF_VI & VMA](../docs/extensions/09-transport-efvi-vma.md) |
| **Maturity** | Production-ready (pure Rust for IPC, UDP, interceptors, ATS, flow/congestion control; see [Doc 06](./06-kernel-bypass-and-custom-transports.md) for bypass providers) |

## When to Use / When Not to Use

- **Run standalone `aeronmd` when:** multiple client processes on the same host share one Aeron directory (`cnc.dat` + term logs), you want an IPC/UDP broker independent of application restarts, or you are interoperating with Java/C clients on the same machine.
- **Embed `MediaDriver` when:** you have a single-process deployment, embedded tests/benchmarks, or need programmatic `Context` injection (custom `InterceptorFactory`, `LossGenerator`, bypass port/device factories, or `ThreadingMode::Invoker`).

---

## Architecture

```mermaid
flowchart LR
    Clients["aeron-client(s)"] -- "cnc.dat to-driver MPSC ring" --> Conductor["DriverConductor"]
    Conductor -- "cnc.dat to-clients broadcast" --> Clients
    Conductor -- "Raw logs & SHM" --> Logs["MappedRawLog (3 terms + 4096B meta)"]
    Conductor <-- "SenderProxy / ConductorProxy" --> Sender["Sender"]
    Conductor <-- "ReceiverProxy / ConductorProxy" --> Receiver["Receiver"]
    Sender -- "InterceptorChains::outgoing" --> TxTransport["Transport (UDP / Bypass)"]
    RxTransport["Transport (UDP / Bypass)"] -- "InterceptorChains::incoming" --> Receiver
    Receiver -- "SenderRxForwardingRing / Proxy (SM, NAK, RTTM, ATS_SM)" --> Sender
    Receiver -- "LossReport" --> LossFile["loss-report.dat"]
```

- **`DriverConductor` ([`driver_conductor.rs`](../crates/aeron-driver/src/driver_conductor.rs)):** Handles client commands, allocates `IpcPublication` / `NetworkPublication` / `PublicationImage` resources, manages client liveness (`10s` default) and stalled-claim unblocking (`15s` default), manages untethered subscriber states, and coordinates transport/interceptor setup.
- **`Sender` ([`sender.rs`](../crates/aeron-driver/src/sender.rs)) & `Receiver` ([`receiver.rs`](../crates/aeron-driver/src/receiver.rs)):** Drive network TX/RX, `SETUP`/`SM`/`NAK`/`RTTM`/`ERR` frames, `FlowControl`, `CongestionControl`, `LossDetector`, and `RetransmitHandler`.
- **`SystemCounters` ([`system_counters.rs`](../crates/aeron-driver/src/system_counters.rs)):** Pre-allocates all 46 system counters (`0..=45`, type ID `0`) in `cnc.dat` on startup (see [Doc 12](./12-reference-abi-counters-and-index.md#unified-counter-type-id-registry)).

---

## Embedding `MediaDriver` & Threading Modes

```rust
use aeron_driver::{Context, MediaDriver, ThreadingMode};

let ctx = Context::new()
    .set_aeron_dir("/tmp/my-aeron-driver")
    .set_dir_delete_on_start(true)
    .set_dir_delete_on_shutdown(true)
    .set_threading_mode(ThreadingMode::Shared);

let mut driver = MediaDriver::launch(ctx)?;
// Or quick defaults: let mut driver = MediaDriver::launch_embedded()?;
// ... run application ...
driver.close(); // also runs automatically on Drop
```

### `ThreadingMode` Selection

| Mode | OS Threads | Agent Mapping | CPU Affinity Support | Best For |
|---|---|---|---|---|
| `Dedicated` *(default)* | 3 (`sender`, `receiver`, `conductor`) | One `AgentRunner` per agent | Yes (Linux `sched_setaffinity`) | Production low-latency & required by kernel-bypass validation |
| `SharedNetwork` | 2 (`sender-receiver`, `conductor`) | `CompositeAgent` for network + dedicated conductor | No | Moderate CPU budgets keeping network I/O isolated from conductor |
| `Shared` | 1 (`media-driver`) | Single `CompositeAgent([sender, receiver, conductor])` | No | Local dev, benchmarks, containers with few cores |
| `Invoker` | 0 spawned | 3 `AgentInvoker`s; call `driver.do_work()` or `driver.conductor_do_work()` manually | Caller-controlled | Deterministic/single-threaded embeddings |

---

## Configuration: `Context`, Environment Variables & `PropertyStore`

[`aeron_driver::Context`](../crates/aeron-driver/src/context.rs) has two distinct configuration paths—knowing which keys each path reads avoids silent misconfiguration:

1. **`Context::new()`** calls `apply_env()` and initializes defaults:
   - **Env vars read by `Context::new()`:** `AERON_DIR`, `AERON_DIR_DELETE_ON_START`, `AERON_DIR_DELETE_ON_SHUTDOWN`, `AERON_THREADING_MODE`, `AERON_TERM_BUFFER_LENGTH` (`16 MiB`), `AERON_IPC_TERM_BUFFER_LENGTH` (`64 MiB`), `AERON_MTU_LENGTH` (`1408`), `AERON_CLIENT_LIVENESS_TIMEOUT` (`10s`), `AERON_DRIVER_IDLE_STRATEGY` (`BackoffIdleStrategy(10, 20, 1us, 1ms)`), `AERON_UDP_CHANNEL_OUTGOING_INTERCEPTORS`, `AERON_UDP_CHANNEL_INCOMING_INTERCEPTORS`, `AERON_DRIVER_DYNAMIC_LIBRARIES`, `AERON_CONDUCTOR_CPU_AFFINITY`, `AERON_SENDER_CPU_AFFINITY`, `AERON_RECEIVER_CPU_AFFINITY`, `AERON_TRANSPORT_PROVIDER` (`"udp"`), `AERON_PRINT_CONFIGURATION`, `AERON_PRE_TOUCH_MAPPED_MEMORY`, `AERON_TERM_BUFFER_LOCK_MEMORY`.
   - **Other key defaults:** `file_page_size = 4096`, `conductor_buffer_length = 1 MiB + 768`, `to_clients_buffer_length = 1 MiB + 128`, `counters_values_buffer_length = 8 MiB`, `error_buffer_length = 4 MiB`, `loss_report_buffer_length = 1 MiB`, `initial_window_length = 128 KiB`, `max_resend = 16`, `publication_linger_timeout_ns = 5s`, `image_liveness_timeout_ns = 10s`, `publication_unblock_timeout_ns = 15s`, `publication_connection_timeout_ns = 5s`, `status_message_timeout_ns = 200ms`, `untethered_window_limit_timeout_ns = 5s`, `untethered_linger_timeout_ns = -1` (auto = window limit), `untethered_resting_timeout_ns = 10s`, `flow_control_receiver_timeout_ns = 5s`, `unicast_flow_control_supplier = "unicast"`, `multicast_flow_control_supplier = "max"`.
   - **`Context::small_buffers()`** shrinks term lengths to `64 KiB`, initial window to `32 KiB`, ring/broadcast/counters/error/loss buffers to `64 KiB`, and disables storage checks (`perform_storage_checks = false`)—ideal for unit tests and dense multi-driver fixtures.

2. **`Context::from_property_store(&store)`** starts from `Context::new()` (so env vars still apply first) and **only** overrides the following `.properties` / `-D` keys (plus `aeron.dpdk.*`, `aeron.efvi.*`, `aeron.vma.*` when compiled):
   - `aeron.dir`, `aeron.threading.mode`
   - `aeron.conductor.cpu.affinity`, `aeron.sender.cpu.affinity`, `aeron.receiver.cpu.affinity`
   - `aeron.transport.provider`, `aeron.print.configuration`
   - `aeron.pre.touch.mapped.memory`, `aeron.term.buffer.lock.memory`
   - `aeron.udp.channel.outgoing.interceptors`, `aeron.udp.channel.incoming.interceptors`, `aeron.driver.dynamic.libraries`
   - `aeron.dir.delete.on.start`, `aeron.dir.delete.on.shutdown`

   *(All other driver settings—such as term buffer lengths, MTU, timeouts, and idle strategy—must be passed via their `AERON_*` environment variables or `Context::set_*` builders rather than `.properties` files.)*

---

## Standalone `aeronmd` CLI & Signals

Binary: `aeronmd` ([`crates/aeron-driver/src/bin/aeronmd.rs`](../crates/aeron-driver/src/bin/aeronmd.rs)).

```bash
cargo run --release -p aeron-driver --bin aeronmd -- \
  -Daeron.dir=/dev/shm/aeron-prod \
  -Daeron.threading.mode=Dedicated \
  -Daeron.dir.delete.on.start=true \
  /etc/aeron/driver.properties
```

- **Flags:** `-v` / `--version`, `-h` / `--help`, `-Dkey=value` (strict: bare `-Dkey` without `=` fails with exit code `2`), and positional `.properties` file paths.
- **Signals:** Installs `SIGINT` everywhere and `SIGTERM` under `#[cfg(unix)]`; polls every `100ms` until signaled or `driver.is_terminated()`, then calls `driver.close()`.

---

## Reliability, Flow Control & Congestion Control

- **Flow Control ([`flow_control.rs`](../crates/aeron-driver/src/flow_control.rs)):**
  - `UnicastFlowControl` (default for unicast): tracks the single receiver's window and status messages.
  - `MulticastFlowControl` (default for multicast/MDC): `Max` (tracks fastest receiver, never stalls group on slow receiver), `Min` (paces to slowest live receiver, respecting `group_min_size`), and `Tagged` (filters receivers matching `group_tag`, defaulting to `0` if omitted). `Min`/`Tagged` prune receivers on timeout (`on_idle`) and immediately on `SM_EOS_FLAG`.
- **Congestion Control ([`congestion_control.rs`](../crates/aeron-driver/src/congestion_control.rs)):**
  - `StaticWindowCongestionControl` (`cc=static`, default): fixed window `min(initial_window, term_length / 2)`.
  - `CubicCongestionControl` (`cc=cubic`): RFC 8312 cubic window growth + TCP-friendly region + fast convergence (`C = 0.4`, `BETA = 0.7`), measuring RTT every `100ms` via `RTTM` frames.
- **Loss Detection, Retransmit & Reporting:**
  - `LossDetector` ([`loss_detector.rs`](../crates/aeron-driver/src/loss_detector.rs)) uses `StaticFeedbackDelayGenerator` (unicast) or `OptimalMulticastDelayGenerator` (randomized multicast backoff).
  - `RetransmitHandler` ([`retransmit_handler.rs`](../crates/aeron-driver/src/retransmit_handler.rs)) bounds outstanding resends by `max_resend`, deduplicates overlapping NAKs, applies `delay_ns`/`linger_ns`, and increments `SYSTEM_COUNTER_ID_RETRANSMIT_OVERFLOW (37)` on overflow.
  - `LossReport` ([`loss_report.rs`](../crates/aeron-driver/src/loss_report.rs)) records 64-byte aligned loss observations into `loss-report.dat` (readable via `loss-stat`).
  - `LossGenerator` (`FixedLossGenerator` / `RandomLossGenerator`) can be injected on `Context` for deterministic loss testing.
- **Stalled Claims & Slow Untethered Subscribers:**
  - Uncommitted `BufferClaim`s older than `publication_unblock_timeout_ns` (`15s`) are unblocked by `DriverConductor` via `term_unblocker` (`SYSTEM_COUNTER_ID_UNBLOCKED_PUBLICATIONS = 19`).
  - Subscriptions with `tether=false` transition through `TetherState` using `untethered_window_limit_timeout_ns` (`5s`), `untethered_linger_timeout_ns` (auto = window limit unless overridden), and `untethered_resting_timeout_ns` (`10s`) before rejoining (`rejoin=true`).

---

## Channel Interceptor Pipeline ([`interceptor.rs`](../crates/aeron-driver/src/interceptor.rs))

`InterceptorChains` wraps outgoing and incoming UDP frame pipelines (`ChannelInterceptor` trait in `aeron_common::interceptor`):

- **Resolution precedence:**
  1. `Context::custom_interceptor_factories` (`register_interceptor_factory(symbol, factory)`)
  2. Built-in ATS loader (`"aeron_transport_security_channel_interceptor_load"`, compiled when `feature = "ats"` is enabled)
  3. On Unix, `probe_dynamic_symbol` via `libc::dlopen`/`dlsym` — note that external C shared-library interceptors **cannot** be invoked directly over FFI and return `AeronError::Configuration` asking for a Rust `InterceptorFactory` registration.
- **Re-entrancy & Deduplication:** Uses `PollThreadGuard` + `reentrant_tx` buffering in `SendChannelEndpoint` and `ReceiveChannelEndpoint` so interceptor-generated control replies (such as `ATS_SM`) never deadlock the transport mutex during `poll_recv`. Interceptors appearing in both chains are deduplicated via `Arc::as_ptr`.

---

## Latency Probe Example

`crates/aeron-driver/examples/latency_probe.rs` (requires `ats`, which is enabled by default) benchmarks IPC 64B throughput, IPC 64B RTT, UDP loopback 64B RTT (skipping gracefully if sandboxed), and ATS `AES-256-GCM` 256B encrypt/decrypt latency:

```bash
cargo run --release -p aeron-driver --example latency_probe
```

---

## Gotchas, Invariants & Known Limitations

- **External C dynamic interceptor libraries are not executable:** Even if `AERON_DRIVER_DYNAMIC_LIBRARIES` points to a valid `.so`/`.dylib` exporting a C symbol, `aeron-driver` errors with `AeronError::Configuration` requiring a Rust `InterceptorFactory`.
- **`Context::from_property_store` subset:** Only the keys listed above are read from `.properties`; use `AERON_*` env vars or Rust `Context` setters for `AERON_TERM_BUFFER_LENGTH`, `AERON_MTU_LENGTH`, `AERON_DRIVER_IDLE_STRATEGY`, and interceptor lists.
- **Platform caveats:** `apply_thread_affinity` is Linux-only and only runs in `ThreadingMode::Dedicated`; `SIGTERM` signal handling in `aeronmd` is `#[cfg(unix)]` only.
- **Single bypass provider:** `MediaDriver::launch` rejects configuring more than one of `dpdk`, `efvi`, or `vma` simultaneously.
- **Minor upstream/source details:** `CreatePublicationImage` currently ignores `flags` (`flags: _`) in `DriverConductor::process_conductor_commands`; `SystemCounters` stamps `"rust-1.55.0"` as the software git SHA.
