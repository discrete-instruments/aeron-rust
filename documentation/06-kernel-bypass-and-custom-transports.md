# 06 — Transport Provider Seam & Kernel-Bypass Providers

| Field | Value |
|---|---|
| **Crates** | [`aeron-driver`](../crates/aeron-driver/) (`src/transport/*`) |
| **Binaries** | `aeronmd_dpdk`, `dpdk_arp_tool`, `dpdk_ping_raw` *(all require `--features dpdk`)* |
| **Cargo features** | `dpdk`, `dpdk-sys`, `efvi`, `efvi-sys`, `vma`, `vma-sys` *(none enabled by default)* |
| **Extension spec(s)** | [02 — DPDK](../docs/extensions/02-transport-kernel-bypass-dpdk.md), [09 — EF_VI & VMA](../docs/extensions/09-transport-efvi-vma.md) |
| **Maturity** | **Mixed** — see maturity matrix immediately below before use |

> **Important Maturity Notice:** Core `UdpSocketTransport`, the `Transport` seam, and the pure-Rust Ethernet/ARP/IPv4/UDP codecs (`l2.rs`) are production-ready, `UdpGsoGroTransport` (`"udp-gso"`) is wired on Linux, and `VmaTransport` works via `LD_PRELOAD=libvma.so` / `onload` (honestly reporting `VmaRxMode::DataCopy` even when zero-copy is preferred). However, **live hardware NIC backends are NOT wired** for `dpdk-sys`, `efvi-sys`, `io_uring`, or `af_xdp`: `DpdkRuntime::open` and `EfviRuntime::open` fail loudly with `AeronError::Configuration` unless an explicit `DpdkPortFactory` / `EfviDeviceFactory` is injected (with `MockLoopbackPmd` / `MockEfviDevice` reserved for tests and explicit `--mock` CLI invocations), and `IoUringTransport::new` / `AfXdpTransport::new` fail loudly with `Err(AeronError::IllegalState(...))`.

## Provider Maturity & Wiring Matrix

| Provider / Type | Feature Flag | Wired in `DriverConductor`? | Actual Runtime Backend |
|---|---|---|---|
| `UdpSocketTransport` | *(always on)* | Yes (`"udp"`) | Real OS UDP sockets (Linux `recvmmsg` batch-16 with `MSG_TRUNC` resize; portable `recv`/`recv_from` up to 32 elsewhere). |
| `VmaTransport` / `UdpVmaBackend` | `vma` (`vma-sys`) | Yes (`"vma"`) | `std::net::UdpSocket` wrapper designed for `LD_PRELOAD=libvma.so` or `onload`, honestly reporting `VmaRxMode::DataCopy` even when `prefer_zc` is `true` (`MockVmaHub` for tests; `vma-sys` FFI unreferenced). |
| `DpdkRuntime` / `DpdkTransportHandle` | `dpdk` (`dpdk-sys`) | Yes (`"dpdk"`) | Pure-Rust L2/ARP/IPv4/UDP + explicit `DpdkPortFactory`; `open()` fails with `AeronError::Configuration` if no factory is supplied (`MockLoopbackPmd` / `MockDpdkSwitch` for tests/explicit `--mock`). `dpdk-sys` only calls `rte_eal_init` (no live PMD `DpdkPort` impl). |
| `EfviRuntime` / `EfviTransportHandle` | `efvi` (`efvi-sys`) | Yes (`"efvi"`) | Pure-Rust L2 + 5-stage RAII `EfviResources` + explicit `EfviDeviceFactory`; `open()` fails with `AeronError::Configuration` if no factory is supplied (`MockEfviDevice` for tests). `efvi-sys` `libciul1` bindings are unreferenced. |
| `UdpGsoGroTransport` (`linux.rs`) | *(always on)* | **Yes on Linux (`"udp-gso"`)** | Real Linux `UDP_GRO`/`UDP_SEGMENT` `setsockopt` + `sendmsg` (with chunked fallback on `EINVAL`/`EOPNOTSUPP`), wired into `DriverConductor` on Linux (rejected on non-Linux). |
| `IoUringTransport` (`linux.rs`) | *(always on)* | **No (explicit error)** | Validates `IoUringConfig` and returns `Err(AeronError::IllegalState(...))` (no silent `UdpSocket` fallback). |
| `AfXdpTransport` (`linux.rs`) | *(always on)* | **No (explicit error)** | Validates `AfXdpConfig` and returns `Err(AeronError::IllegalState(...))` (no silent raw socket open). |

## When to Use / When Not to Use

- **Use `UdpSocketTransport` when:** running standard UDP unicast/multicast/MDC/MDS across Linux, macOS, or Windows.
- **Use `VmaTransport` (`vma`) when:** deploying on Linux with Mellanox/NVIDIA VMA or Solarflare Onload via `LD_PRELOAD` and you want VMA counter reporting (`61..=63`) + `ONLOAD_*`/`VMA_*` env passthrough.
- **Use `DpdkRuntime` / `EfviRuntime` when:** developing/testing L2 framing, ARP, fragmentation, ATS-over-L2, or plugging in your own `DpdkPortFactory` / `EfviDeviceFactory` implementation.
- **Do not select `dpdk`, `efvi`, `io_uring`, or `af_xdp` expecting turnkey hardware kernel-bypass** without supplying your own backend implementation and driver wiring.

---

## Shared `Transport` Provider Seam (`provider.rs`)

[`crates/aeron-driver/src/transport/provider.rs`](../crates/aeron-driver/src/transport/provider.rs) defines the transport abstraction shared by `SendChannelEndpoint` and `ReceiveChannelEndpoint`:

- **`pub trait Transport: Send`:** `name()`, `mtu()`, `local_addr()`, `send(&mut self, data, dst)`, `poll_recv(&mut self, buf, handler)`, `maintenance(&mut self, now_ns)`, `close(&mut self)`. Constants: `DEFAULT_DEVICE_MTU = 1500`, `MIN_BYPASS_MTU = 576`, `UDP_TRANSPORT_RECV_BUF_LEN = 65_536`.
- **Single RX → Sender Control Forwarding:** `SenderRxForwardingRing` wraps a `ManyToOneRingBuffer` (`FORWARD_RING_RECORD_HEADER_LEN = 16`, `FORWARD_RING_MSG_TYPE_ID = 1`) with `RingDrainGuard` single-consumer CAS. `should_forward_to_sender(header_type)` forwards `HDR_TYPE_NAK`, `HDR_TYPE_SM`, `HDR_TYPE_ERR`, `HDR_TYPE_RTTM`, `HDR_TYPE_RSP_SETUP`, and `HDR_TYPE_ATS_SM`. Record layout: `[0..4] dest_ip`, `[4..6] dest_port_le`, `[6..10] src_ip`, `[10..12] src_port_le`, `[12..16] len_le`, `[16..] payload`.
- **Fail-Open Counters (`CounterAlloc`):** `alloc_or_degrade` allocates transport counters without failing transport creation if CnC counter space runs out (`is_degraded()`).
- **Bypass Validation Helpers:**
  - `validate_bypass_context(ctx)` requires `ThreadingMode::Dedicated` and 3 distinct non-None CPU affinities (`conductor_cpu_affinity`, `sender_cpu_affinity`, `receiver_cpu_affinity`).
  - `validate_bypass_channel(udp, requested_mtu, device_mtu)` requires IPv4-only, unicast-only, `requested_mtu >= 576`, clamping down to `device_mtu` (and minus `64` bytes if `ats=true`).
- **Provider Selection:** `Context::set_default_transport_provider(...)` / `AERON_TRANSPORT_PROVIDER` or per-URI `?transport=udp|dpdk|efvi|vma`. `MediaDriver::launch` rejects activating more than one bypass provider simultaneously.

---

## Shared L2 Packet Codecs (`l2.rs`)

Compiled under `#[cfg(any(feature = "dpdk", feature = "efvi"))]`, [`l2.rs`](../crates/aeron-driver/src/transport/l2.rs) provides pure-Rust:
- `EthHeader`, `ArpPacket`, `Ipv4Header`, `UdpHeader` codecs and RFC 1071 `internet_checksum` / `udp_ipv4_checksum` / `verify_udp_checksum`.
- `Ipv4Reassembler` (32 slots, `5s` timeout, 8-byte bitmap tracking, RFC 5722 overlap rejection).
- `PendingArpReplyQueue` (used by DPDK and EF_VI to buffer and flush ARP replies on the TX path).
- `parse_mac`, `format_mac`, `parse_mac_overrides` (`StaticMacOverride`), `is_valid_unicast_mac`, `is_valid_arp_peer_ip`, and `drop_unix_privileges`.

---

## Provider Details

### 1. DPDK (`dpdk`, `dpdk-sys`)

Located in [`crates/aeron-driver/src/transport/dpdk/`](../crates/aeron-driver/src/transport/dpdk/mod.rs):

- **Config (`DpdkConfig`):** Loaded from env (`AERON_DPDK_*`) or `PropertyStore` (`aeron.dpdk.*`). Key defaults: `port_id=0`, `src_ipv4=127.0.0.1`, `subnet_mask=255.255.255.0`, `src_mac=02:00:00:00:00:01`, `mtu=1500`, `tx_queue_size=2048`, `rx_queue_size=4096`, `mbuf_pool_size=4096`, `mempool_cache_size=512`, `arp_timeout_ms=30000`, `rx_ring_size=128KiB+TRAILER_LENGTH`.
- **Runtime & Trait:** `DpdkPort` (`Send + Sync`), `DpdkPortFactory` (inject via `Context::set_dpdk_port_factory`), `ArpTable` (256-entry cache, `1s` retry throttle), `DpdkMempool`, `DpdkRuntime`, `DpdkTransportHandle`.
- **DPDK Binaries (require `--features dpdk`):**
  - `aeronmd_dpdk` (`[<EAL args> --] [-v|--version] [aeron.properties ...]`): forces `default_transport_provider = "dpdk"`. Strictly forbids EAL flags (`-l`, `-c`, `-n`, `-m`, `-w`, `-b`, `-a`, `--no-huge`, `--no-telemetry`, `--in-memory`, `--file-prefix`, `--proc-type`, `--socket-mem`, `--lcores`, `--allow=`) after `--`, forbids Aeron args before `--`, parses both simple (`0@1,2@3`) and grouped (`(0,1)@2,(3,4)@5`) `--lcores` map forms via `extract_eal_lcores`, and calls `dpdk::port::linux_sys::init_eal` only on Linux + `dpdk-sys` when EAL args are non-empty.
  - `dpdk_arp_tool` (`--target <ipv4>` plus `--src`, `--gateway`, `--mask`, `--src-mac`, `--port`, `--timeout-ms`, `--mock`).
  - `dpdk_ping_raw` (`-s`, `-l <ip:port|ip>`, `-r <ip:port|ip>`, `-m <mac>`, `--target`, `--src`, `--count`, `--port`, `--mock`).
  - *Note:* Both `dpdk_arp_tool` and `dpdk_ping_raw` share CLI helpers in [`src/bin/dpdk_common/mod.rs`](../crates/aeron-driver/src/bin/dpdk_common/mod.rs), require `--mock` explicitly for `MockLoopbackPmd` probing, and exit `1` without it.
- **Counters (`75..=79, 82..=95`, omitting removed `80`/`81`):** `75` port_info, `76` transport, `77` nobufs, `78` tx_eagain, `79` error, `82` pkts, `83` bytes, `84` missed_packets, `85` arp_miss, `86` rx_sender_discard, `87` poller, `88` queue_drop_count, `89` checksum_failure, `90` fragmented_packets, `91` mempool_available, `92` extended_stats, `93` rx_unsupported_ethertype, `94` rx_unsupported_protocol, `95` rx_receiver_discard.

### 2. Solarflare EF_VI (`efvi`, `efvi-sys`)

Located in [`crates/aeron-driver/src/transport/efvi.rs`](../crates/aeron-driver/src/transport/efvi.rs):

- **Config (`EfviConfig`):** `aeron.efvi.*` / `AERON_EFVI_*` (same defaults as DPDK except `DEFAULT_EFVI_SRC_MAC = 02:EF:00:00:00:01`).
- **Lifecycle & Trait:** `EfviDevice` (`Send + Sync`), `EfviDeviceFactory` (`Context::set_efvi_device_factory`), `EfviTxPool`, `EfviRuntime`, `EfviTransportHandle`, and `EfviResources` implementing 5-stage RAII teardown (`DriverHandle` → `ProtectionDomain` → `VirtualInterface` → `Memreg` → `Filter`, unwound in reverse on drop).
- **Counters (`50..=60`):** `50` port_info, `51` transport, `52` tx_nobufs, `53` tx_eagain, `54` tx_error, `55` rx_discard, `56` rx_invalid, `57` rx_pkts, `58` rx_bytes, `59` tx_pkts, `60` tx_bytes.

### 3. Mellanox/NVIDIA VMA & Onload (`vma`, `vma-sys`)

Located in [`crates/aeron-driver/src/transport/vma.rs`](../crates/aeron-driver/src/transport/vma.rs):

- **Config (`VmaConfig`):** `aeron.vma.*` / `AERON_VMA_*` (`port_id=0`, `src_ipv4=127.0.0.1`, `mtu=1500`, `rx_queue_size=4096`, `tx_queue_size=2048`, `zero_copy_enabled=true`), plus `passthrough_env_vars()` preserving `ONLOAD_*` and `VMA_*` variables.
- **Backends:** `VmaSocketBackend` (`Send`), `VmaSocketFactory` (`Context::set_vma_socket_factory`), `UdpVmaBackend` (`std::net::UdpSocket` wrapper for `LD_PRELOAD=libvma.so` / `onload`, honestly reporting `VmaRxMode::DataCopy` even when zero-copy is preferred), `MockVmaHub` / `MockVmaBackend`, `VmaRuntime`, `VmaTransport`.
- **Counters (`61..=63`):** `61` `VMA_TRANSPORTS_TYPE_ID`, `62` `VMA_RX_ZERO_COPY_BYTES_TYPE_ID`, `63` `VMA_RX_DATA_COPY_BYTES_TYPE_ID` (`VmaRxMode::{ZeroCopy, DataCopy}`).

### 4. Linux Experimental Transports (`linux.rs`)

[`crates/aeron-driver/src/transport/linux.rs`](../crates/aeron-driver/src/transport/linux.rs) provides `UdpGsoGroTransport` (`GsoGroConfig`), `IoUringTransport` (`IoUringConfig`), and `AfXdpTransport` (`AfXdpConfig`, `UmemRingDescriptor`). `DriverConductor::resolve_transport_provider` wires `"udp-gso"` into `UdpGsoGroTransport` on Linux (rejecting it on non-Linux) and rejects `"io_uring"` and `"af_xdp"` (whose constructors validate config and return `Err(AeronError::IllegalState(...))`).

---

## Coexistence & Layering with ATS

- Standard `udp` channels and a configured bypass provider (`dpdk`, `efvi`, or `vma`) can coexist in the same `MediaDriver` via per-URI `?transport=udp` vs `?transport=dpdk` (verified in `transport_dpdk_tests` and `transport_seam_conformance_tests`).
- Hybrid PQC ATS (`?ats=true`) runs transparently above the `Transport` seam (`InterceptorChains` execute before `transport.send()` and after `transport.poll_recv()`), clamping bypass MTU by `64` bytes.

---

## Gotchas, Invariants & Known Limitations

- **Unwired / factory-gated bypass paths:** `DpdkRuntime::open` and `EfviRuntime::open` require explicit factory injection (failing with `AeronError::Configuration` rather than silently mocking); `IoUringTransport::new` and `AfXdpTransport::new` return `Err(AeronError::IllegalState(...))`; `UdpGsoGroTransport` (`"udp-gso"`) is wired on Linux only; `vma-sys` FFI bindings remain unreferenced.
- **`DpdkRuntime::poll_sender_rx` flushes ARP only:** Updates `cached_now_ns` and drains queued ARP replies via `flush_pending_arp_replies()`, while sender-bound control packets (`SM`, `NAK`, `ATS_SM`) still rely on `Receiver` calling `DpdkRuntime::poll_rx` to push into per-binding `SenderRxForwardingRing`s.
- **MDS bypass dispatch:** `DriverConductor::on_add_rcv_destination` constructs bypass receive transports (`dpdk`/`efvi`/`vma`, plus `udp-gso` on Linux) and attaches them via `ReceiveChannelEndpoint::add_destination_transport` (calling `ReceiveChannelEndpoint::add_destination` directly on a non-`"udp"` endpoint returns `Err(AeronError::InvalidChannel(...))`).
- **Strict bypass context rules:** Running with `dpdk`/`efvi`/`vma` requires `ThreadingMode::Dedicated` and 3 distinct CPU affinity IDs (`conductor`, `sender`, `receiver`).
