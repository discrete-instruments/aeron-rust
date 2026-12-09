# Kernel-Bypass Transports on the Transport Seam: EF_VI and VMA

Companion to [`02-transport-kernel-bypass-dpdk.md`](02-transport-kernel-bypass-dpdk.md).
That document specifies DPDK as a transport; this one extracts the **seam** those transports
share and specifies two further providers on it — EF_VI and VMA. Read 02 first: everything
provider-specific about DPDK (its counters, its host setup, its tools) stays there.

Both providers here are already budgeted for: their counter type ids are reserved in the open
baseline (`EF_VI` `50..=60`, `VMA` `61..=63`), so adding them costs a provider, not a protocol
change, and no id has to be negotiated.

## 1. What must already be true

The seam only works if these hold. They are preconditions, not suggestions:

1. **The socket path is already a provider.** `crates/aeron-driver/src/transport.rs` currently
   owns `Option<UdpSocket>` inline plus a `mds_destinations` map of per-`transport_id` sockets
   (`send_to`, `poll_for_control`, `poll_for_data` at lines 324, 543, 585). Extract that into a
   `UdpSocketTransport` provider with no behaviour change first. Every later provider is then
   additive and the socket path remains the reference implementation.
2. **Frame semantics are provider-agnostic.** `is_frame_valid`, `frame_type`, the
   `ControlMode`/manual-control logic, and the receiver's forwarding set live above the
   provider. A provider sees opaque datagrams plus a destination.
3. **`DEDICATED` threading with distinct affinity** is enforced for every bypass provider
   (sender, receiver, conductor on separate cores), and the provider refuses to start without
   it.
4. **One bypass port per driver**, IPv4 and unicast only.

## 2. The seam

### 2.1 Trait

```rust
pub trait Transport: Send {
    /// Stable provider name for diagnostics and channel validation: "udp", "efvi", "vma", "dpdk".
    fn name(&self) -> &'static str;
    /// Payload MTU. Must be >= 576 and <= the device MTU minus headers.
    fn mtu(&self) -> usize;
    /// Locally bound address, after any provider-side resolution.
    fn local_addr(&self) -> SocketAddr;
    /// Enqueue/send one datagram. Returns bytes sent, or 0 when back-pressured.
    fn send(&mut self, packet: &[u8], dest: SocketAddr) -> usize;
    /// Drain all currently received datagrams into `sink`, which validates and dispatches.
    /// Returns the number handed over.
    fn poll_recv(&mut self, sink: &mut dyn FnMut(&[u8], SocketAddr)) -> usize;
    /// Provider-specific maintenance on the slow tick (ARP refresh, link check, stats).
    fn maintenance(&mut self, now_ns: i64);
    fn close(&mut self);
}
```

Non-negotiable properties:

- `send` and `poll_recv` are **non-blocking and allocation-free** on the hot path.
- `send` returning `0` is back-pressure, never an error. Errors surface as an `ERR` frame and
  a counter bump, not a panic.
- `poll_recv` owns the buffer: the row points into provider memory valid until the next
  poll. The sink must not retain it.
- No provider may reorder within a flow; the sender's retransmit logic assumes enqueue order.
- No provider may drop silently — every drop increments a counter.

### 2.2 Ownership

`SendChannelEndpoint` and `ReceiveChannelEndpoint` hold `Box<dyn Transport>` keyed by
`transport_id`, matching today's `mds_destinations` shape. `has_transport`, `send_to`,
`poll_for_control`, `poll_for_data` delegate. Provider construction is a match on the resolved
channel, so a single driver can hold a socket transport and a bypass transport at once.

### 2.3 Receiver-to-sender forwarding

Bypass providers receive on the receiver thread but must hand sender-consumed frames to the
sender thread. Reuse the ring buffer from §4 of 02 unchanged:

- forward exactly `NAK`, `SM`, `ERR`, `RTTM`, `RSP_SETUP`, `ATS_SM`;
- terminate everything else locally;
- `discard` counters for the local-terminate case, `queue drop` for a full ring, `invalid
  packets` for a malformed frame.

The socket provider may keep its current direct path; it is not required to forward.

### 2.4 Counters

The endpoint hands the provider a `CounterAlloc` at open time. The provider allocates its
reserved ids and **fails open** (starts degraded, logs) if an id is taken.

Label conventions are shared with DPDK and are part of the contract:

- port descriptor: `<PROVIDER> - local: <addr>/<mac> rx: <q>/<size> tx: <q>/<size> <mtu>`
- transport descriptor: `<PROVIDER> transport: <SENDER|RECEIVER> bind <addr> ttl <ttl>`
- every descriptor carries the affinity so it can be attributed to a core

### 2.5 Common invariants

| Invariant | Enforced |
|---|---|
| Single bypass port | second open fails with `ConfigurationException` |
| IPv4 only | `aeron:udp6` or a v6 literal rejected |
| Unicast only | `aeron:udp?endpoint=…,control-mode=…` with a multicast group rejected |
| MTU sanity | `mtu < 576` rejected; `mtu > device` clamped and logged |
| Affinity | unset conductor/sender/receiver affinity refused |
| Threading mode | anything but `DEDICATED` refused |
| Graceful close | `close` idempotent; send after close returns 0 |

### 2.6 URI surface

`transport=<name>` selects a provider (`udp` default, `efvi`, `vma`). A channel naming a
bypass provider on an `aeronmd` without that provider loaded is a hard error, mirroring how
`ats` behaves on a driver with no interceptors.

## 3. Provider: EF_VI

### 3.1 Model

EF_VI is Solarflare/AMD's user-level API over their adapters: a virtual interface with its own
TX and RX rings driven by `ef_vi_receive`/`ef_vi_transmit` and drained with `ef_eventq_poll`,
with memory registered for DMA. It is the same class of thing as DPDK but through the vendor's
own interface rather than a vfio-bound port, and the interface likewise disappears from the
kernel stack.

Construction: `ef_driver_handle_open` → `ef_pd_alloc` → `ef_vi_alloc_from_pd` with the TX/RX
ring depths → `ef_memreg_alloc` for a page-aligned pinned buffer pool → `ef_filter_spec` for
the local MAC/destinations. Teardown in reverse; every allocation has an owning RAII wrapper
so a failed partial open cannot leak rings.

### 3.2 Addressing

- Destinations are `MAC + IPv4 (+ UDP port)`, so the provider keeps its own ARP table and
  needs the local IP and subnet gateway as configuration, exactly like DPDK.
- ARP resolution happens on the sender thread; a miss enqueues the request and drops the
  packet rather than blocking.
- TTL is per transport and appears in the transport counter label.

### 3.3 Counters

| Id | Constant | Semantics |
|---|---|---|
| 50 | `EF_VI_PORT_INFO` | Port descriptor label carrier (address, MAC, queue depths, MTU). |
| 51 | `EF_VI_TRANSPORT` | Per-transport label carrier: affinity, bind address, TTL. |
| 52 | `EF_VI_TX_NOBUFS` | TX buffer acquisition failed — pool exhausted. |
| 53 | `EF_VI_TX_EAGAIN` | Packets not sent due to device DMA queue back-pressure. |
| 54 | `EF_VI_TX_ERROR` | Packets the device failed to transmit. |
| 55 | `EF_VI_RX_DISCARD` | Packets received with no transport for them and not forwardable. |
| 56 | `EF_VI_RX_INVALID` | Packets rejected as malformed. |
| 57 | `EF_VI_RX_PKTS` | Packets received. |
| 58 | `EF_VI_RX_BYTES` | Bytes received. |
| 59 | `EF_VI_TX_PKTS` | Packets sent. |
| 60 | `EF_VI_TX_BYTES` | Bytes sent. |

Note the difference from DPDK: EF_VI folds the two discard classes into one `RX_DISCARD` and
has a distinct `RX_INVALID` for malformed frames, where DPDK separates sender- versus
receiver-side discard and puts malformed frames on the shared `invalid packets` counter. Both
`52`/`53` map exactly onto DPDK `77`/`78`.

### 3.4 Restrictions

Unicast, IPv4, one port. Poll mode. `DEDICATED` and affinity mandatory. Pinned, page-aligned
memory for ring buffers. Adapter and its kernel module must be present and the interface not
`UP` in the normal stack. Privilege (or a setuid helper / `CAP_NET_RAW` plus module access) is
required at open.

### 3.5 Configuration

Property keys are not published; adopt the DPDK names under an `aeron.efvi.` prefix and
confirm against a reference build:

`aeron.efvi.local.ipv4.address`, `aeron.efvi.gateway.ipv4.address`, `aeron.efvi.mtu`,
`aeron.efvi.tx.queue.size`, `aeron.efvi.rx.queue.size`, `aeron.efvi.port.id`,
`aeron.efvi.sender.rx.ring.buffer.size`, `aeron.efvi.mempool.cache.size`,
`aeron.efvi.mempool.per.queue`, `aeron.efvi.user`, `aeron.efvi.group`.

Defaults mirror DPDK: MTU device-specific, TX queue `2048`, RX queue `4096`, port id `0`,
sender ring `64KB + trailer`, cache `512`, per-queue `false`.

## 4. Provider: VMA

### 4.1 Model

VMA (Onload) is a user-space TCP/UDP stack over the same class of adapter, reached through the
**sockets API** preserved — so this provider is a near-drop-in over `UdpSocketTransport` and
needs no ARP, no header construction, and no forwarding ring. It is the cheapest bypass
provider to adopt and the one to land first.

Two RX paths exist and must be treated as distinct:

- **zero-copy** — the application's buffer is registered and the NIC DMAs into it;
- **data-copy** — the stack copies into a stack buffer.

Counters separate them precisely so an operator can see how much traffic is actually
accelerated. A configuration that silently collapses to the copy path is a performance
regression that shows up in `62` versus `63`, not in latency alone.

### 4.2 Counters

| Id | Constant | Semantics |
|---|---|---|
| 61 | `VMA_TRANSPORTS` | Number of active accelerated transports. |
| 62 | `VMA_RX_ZERO_COPY_BYTES` | Bytes received on the zero-copy path. |
| 63 | `VMA_RX_DATA_COPY_BYTES` | Bytes received on the data-copy path. |

VMA needs no port/transport descriptor counters (Onload reports device state itself) and no
TX failure counters; the stack surfaces those through the socket error path.

### 4.3 Restrictions

Unicast, IPv4, one port. Poll mode. `DEDICATED` and affinity. Onload must be installed, its
kernel module loaded, and the stack licensed for the host. Stacks are selected per process, so
the provider opens the socket inside the stack's context rather than externally.

### 4.4 Configuration

`aeron.vma.mtu`, `aeron.vma.rx.queue.size`, `aeron.vma.tx.queue.size`,
`aeron.vma.zero.copy.enabled` (default `true`; disabling forces the copy path for
comparison), plus the stack's own `ONLOAD_*` / `VMA_*` environment which the provider passes
through untouched. MTU and queue defaults as DPDK.

## 5. Conformance suite

One suite, run against every provider, so a new provider cannot quietly diverge:

- [ ] forward exactly `NAK`, `SM`, `ERR`, `RTTM`, `RSP_SETUP`, `ATS_SM`; terminate the rest
- [ ] `discard` on local terminate, `queue drop` on a full ring, `invalid packets` on malformed
- [ ] `send` returns 0 under back-pressure and does not error
- [ ] `poll_recv` rows are valid until the next poll
- [ ] no allocation on the hot path (counting allocator in tests)
- [ ] MTU below 576 rejected; above device clamped and logged
- [ ] second port rejected; IPv6 and multicast channels rejected
- [ ] unset affinity and `SHARED*` threading refused
- [ ] reserved counter ids allocated exactly once and released on close
- [ ] descriptor labels carry the affinity
- [ ] `close` idempotent; send after close returns 0
- [ ] partial open failure leaks no ring or mempool
- [ ] standby catch-up through the provider does not stick in `CANVASS` (the DPDK regression
      of `1.48.10`)
- [ ] ATS frames survive the provider unchanged

## 6. Port plan

1. Extract `UdpSocketTransport`; delete no behaviour.
2. Introduce the trait, `transport=` resolution, invariant checks, and the conformance suite
   against the socket provider.
3. `VmaTransport` (types 61–63): thin, socket-shaped.
4. `EfviTransport` (types 50–60): ARP, header construction, rings, memreg.
5. Re-point DPDK at the trait and delete its bespoke endpoint plumbing, keeping its
   counters and forwarding rules.

Feature-gate each behind `vma` / `efvi` cargo features, as `dpdk` is.

## 7. Verification

- [ ] The socket path is still the default and unchanged under the default feature set.
- [ ] A driver can hold one socket and one bypass transport simultaneously.
- [ ] No frame-type branch exists inside any provider.
- [ ] VMA `62`/`63` split is observable and accurate.
- [ ] EF_VI `55` versus `56` distinguish discard from invalid.
- [ ] Ids 50–63 are used by exactly the listed provider.
