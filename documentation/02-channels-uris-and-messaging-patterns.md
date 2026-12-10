# 02 — Channel URIs & Messaging Patterns

| Field | Value |
|---|---|
| **Crates** | [`aeron-common`](../crates/aeron-common/) (`channel_uri.rs`), [`aeron-driver`](../crates/aeron-driver/) (`udp_channel.rs`) |
| **Binaries** | None |
| **Cargo features** | `ats`, `dpdk`, `efvi`, `vma` (enable `ats` / `transport` URI parameters) |
| **Extension spec(s)** | [06 — ATS](../docs/extensions/06-transport-security-ats.md) (`ats` param), [09 — Transport Seam](../docs/extensions/09-transport-efvi-vma.md) (`transport` param) |
| **Maturity** | Production-ready (pure Rust) |

## When to Use / When Not to Use

- **Use this guide when:** deciding whether a stream should use `ipc` or `udp`, configuring unicast/multicast/MDC/MDS/response/tagged/spy channels, or setting per-stream overrides (`term-length`, `mtu`, `fc`, `cc`, `tether`, `ats`, `transport`).
- **Do not put per-channel parameters on every client arbitrarily:** in Aeron, endpoints sharing the same UDP socket (`endpoint` / `control` / `interface`) share channel-level resources and must not conflict on incompatible channel flags (such as `ats=true` vs `ats=false`, or mismatched MTU/window sizes).

---

## URI Grammar & Programmatic Construction

Aeron URIs follow the grammar (max `MAX_URI_LENGTH = 4095` bytes):

```text
[aeron-spy:]aeron:<media>[?key1=val1|key2=val2...]
```

- **`media`:** `"ipc"` (`IPC_MEDIA`) or `"udp"` (`UDP_MEDIA`).
- **Optional prefix:** `"aeron-spy:"` (`SPY_PREFIX`), valid on **subscriptions only** (`DriverConductor` rejects spy publications).
- **Programmatic API ([`channel_uri.rs`](../crates/aeron-common/src/channel_uri.rs)):**
  - `ChannelUri::parse(uri)` inspects scheme, media, prefix, and query map, and supports `replace_endpoint_wildcard_port(&bound)`.
  - `ChannelUriStringBuilder` constructs validated URIs safely without manual string concatenation.
  - `InferableBoolean`: `ForceTrue`, `ForceFalse`, `Infer`.

```rust
use aeron_common::channel_uri::{ChannelUriStringBuilder, InferableBoolean};

let uri = ChannelUriStringBuilder::new()
    .media("udp")
    .endpoint("127.0.0.1:40123")
    .term_length(1024 * 1024)
    .mtu(1408)
    .reliable(InferableBoolean::ForceTrue)
    .build()?;
// => "aeron:udp?endpoint=127.0.0.1:40123|term-length=1048576|mtu=1408|reliable=true"
```

---

## Messaging Pattern Cookbook

| Pattern | When to Use | Publication URI | Subscription URI | Driver Semantics & Pitfalls |
|---|---|---|---|---|
| **IPC** | Same-host ultra-low latency (shared memory only, zero network) | `aeron:ipc` | `aeron:ipc` | Uses `ipc_term_buffer_length` (`64 MiB` default). Rejects `ats=true`. |
| **UDP Unicast** | 1-to-1 or N-to-1 over IP | `aeron:udp?endpoint=host:40123` | `aeron:udp?endpoint=0.0.0.0:40123` (or `:0` ephemeral) | `UnicastFlowControl` default. Ephemeral `:0` resolves via `Subscription::resolved_endpoint()` or `DRIVER_LOCAL_SOCKADDR_TYPE_ID (14)`. |
| **UDP Multicast** | 1-to-many fan-out over L2/L3 multicast | `aeron:udp?endpoint=224.0.1.1:40456\|interface=192.168.1.0/24` | `aeron:udp?endpoint=224.0.1.1:40456\|interface=192.168.1.0/24` | **Odd-last-octet rule:** data IP must have an odd last byte; control channel automatically uses `data_ip + 1` on the same port. Default `fc=max`. |
| **MDC Dynamic** | 1-to-many unicast where receivers initiate join | `aeron:udp?control=10.0.0.1:40456\|control-mode=dynamic` | `aeron:udp?endpoint=0.0.0.0:0\|control=10.0.0.1:40456\|control-mode=dynamic` | Explicit `control` required on pub. Subscribers send `SM`s to `control` and register dynamically. |
| **MDC Manual** | 1-to-many unicast controlled explicitly by publisher | `aeron:udp?control-mode=manual` | `aeron:udp?endpoint=10.0.0.2:40123` | Publisher calls `pub_.add_destination("aeron:udp?endpoint=10.0.0.2:40123")` / `remove_destination` / `remove_destination_by_id`. |
| **MDS (Multi-Destination Subscription)** | Single subscriber aggregating multiple upstream sources | `aeron:udp?endpoint=10.0.0.2:40123` (+ second source) | `aeron:udp?control-mode=manual` | Subscriber calls `sub.add_destination(...)` / `remove_destination(...)`. `DriverConductor::on_add_rcv_destination` constructs bypass receive transports (`dpdk`/`efvi`/`vma`, plus `udp-gso` on Linux) and attaches them via `ReceiveChannelEndpoint::add_destination_transport` (calling `ReceiveChannelEndpoint::add_destination` directly on non-`"udp"` returns `Err(AeronError::InvalidChannel(...))`). |
| **Response Channel** | Server replying to a client's dynamic correlation stream | Server: `aeron:udp?control-mode=response\|response-correlation-id=<id>` | Client: `aeron:udp?endpoint=0.0.0.0:0\|control-mode=response` | Client sends `response-correlation-id` (`Image::correlation_id` or `prototype`) so server targets client's return socket. |
| **Tagged Channels** | Sharing one driver UDP socket across publications/subscriptions | `aeron:udp?tags=1001,1002\|endpoint=...` then `aeron:udp?tags=1001` | `aeron:udp?tags=2001\|endpoint=...` then `aeron:udp?tags=2001` | Tag-only URIs inherit the existing send/receive endpoint's canonical form (`#{tag_id}`); `session-id=tag:<id>` shares a session ID. |
| **Spy Stream** | Zero-copy local tap of an outgoing UDP publication | `aeron:udp?endpoint=10.0.0.2:40123` | `aeron-spy:aeron:udp?endpoint=10.0.0.2:40123` | Subscription-only. Add `ssc=true` (`spy-simulate-connection`) if publisher should proceed without remote UDP receivers. |
| **Explicit Replay/Position** | Resuming/aligning term state (`aeron-archive` replay) | `aeron:udp?endpoint=host:port\|init-term-id=X\|term-id=Y\|term-offset=Z\|session-id=S` | `aeron:udp?endpoint=host:port` | `init-term-id`, `term-id`, and `term-offset` must be provided as a complete triad of 3 parameters. |

---

## Complete Channel URI Parameter Reference

All constants and keys below are defined in [`crates/aeron-common/src/channel_uri.rs`](../crates/aeron-common/src/channel_uri.rs) and parsed by [`crates/aeron-driver/src/udp_channel.rs`](../crates/aeron-driver/src/udp_channel.rs) / [`driver_conductor.rs`](../crates/aeron-driver/src/driver_conductor.rs):

### Addressing, Routing & Tags

| Key | Example / Values | Meaning |
|---|---|---|
| `endpoint` | `host:port` / `0.0.0.0:0` | Target destination (pub) or local bind address (sub). |
| `interface` | `192.168.1.0/24` / `10.0.0.5:40123` | Local interface IP, CIDR `/N` prefix, and optional source port. |
| `control` | `host:port` | MDC control endpoint address. |
| `control-mode` | `dynamic`, `manual`, `response` | Selects MDC mode or response-channel semantics. |
| `ttl` | `0..=255` | IP multicast time-to-live. |
| `tags` | `100` or `100,101` | Comma-separated `channel_tag[,entity_tag]` for socket/entity sharing. |
| `response-endpoint` | `host:port` | Override destination endpoint for `control-mode=response`. |
| `response-correlation-id` | `<i64>` or `prototype` | Links a response publication to the initiating image/subscription. |
| `stream-id` | `<i32>` | Optional stream ID embedded in URI. |
| `session-id` | `<i32>` or `tag:<id>` | Pins session ID or derives it from an entity tag. |
| `alias` | `my-stream` | Human-readable label shown in counter descriptions. |

### Buffers, Windows & Lifecycle

| Key | Example / Values | Meaning |
|---|---|---|
| `term-length` | `64k`, `16m`, `1048576` | Power-of-two term partition length (`64 KiB..=1 GiB`). |
| `mtu` | `1408`, `8192` | Maximum transmission unit (aligned to `32`; clamped by `-64` B if ATS is enabled on bypass). |
| `init-term-id` / `term-id` / `term-offset` | `<i32>` / `<i32>` / `<usize>` | Initial stream position triad (all 3 required together). |
| `pub-wnd` | `512k` | Publication window length override (`<= term_length / 2`). |
| `rcv-wnd` | `128k` | Receiver window length override (`<= term_length / 2`). |
| `linger` | `5s`, `0` | Publication linger timeout after close (set `0` on `ReplayMerge`). |
| `reliable` | `true` / `false` | Enables NAK retransmission (`false` skips lost gaps via `term_gap_filler`). |
| `sparse` | `true` / `false` | Sparse log file allocation override. |
| `eos` | `true` / `false` | Controls whether end-of-stream (`SM_EOS_FLAG`) is sent on close. |
| `rejoin` | `true` / `false` | Allows rejoining an active stream after timeout/untethered state. |
| `tether` | `true` / `false` | `false` marks a subscription untethered so slow consumption won't back-pressure others. |
| `group` | `true` / `false` | Marks multicast/MDC group semantics (`SETUP_GROUP_FLAG`). |
| `ssc` | `true` / `false` | Spy simulates connection so publisher is `is_connected() == true` with only local spies. |
| `max-resend` | `1..=4096` | Overrides `RetransmitHandler` max outstanding resends. |
| `nak-delay` | `1ms` | Overrides receiver NAK feedback delay. |
| `untethered-window-limit-timeout` | `5s` | Per-subscription override before untethered consumer enters linger. |
| `untethered-linger-timeout` | `5s` | Per-subscription override for untethered linger phase. |
| `untethered-resting-timeout` | `10s` | Per-subscription override for untethered resting phase before rejoin. |

### Flow Control, Congestion Control, Sockets, Security & Transport

| Key | Example / Values | Meaning |
|---|---|---|
| `fc` | `unicast`, `max`, `min[,g:<tag>[/<min>]][,t:<dur>]`, `tagged[,g:<tag>[/<min>]][,t:<dur>]` | Selects flow-control strategy, group tag (`0` default), min receiver threshold, and receiver timeout. |
| `cc` | `static`, `cubic` | Selects static window or RFC 8312 Cubic congestion control. |
| `gtag` | `<i64>` | Receiver group tag advertised in `SM` frames for `fc=tagged`. |
| `so-sndbuf` / `so-rcvbuf` | `2m` | OS socket `SO_SNDBUF` / `SO_RCVBUF` sizes. |
| `so-tos` | `0..=255` | IP `IP_TOS` / DSCP byte. |
| `ats` | `true` / `false` | Requires or forbids ATS encryption on this UDP channel ([Doc 05](./05-transport-security-ats.md)). |
| `transport` | `udp`, `dpdk`, `efvi`, `vma` | Selects per-channel transport provider ([Doc 06](./06-kernel-bypass-and-custom-transports.md)). |
| `media-rcv-ts-offset` / `channel-rcv-ts-offset` / `channel-snd-ts-offset` | `reserved` / `<offset>` | Defined in `channel_uri.rs`, **not wired** into timestamp injection in `aeron-driver`. |

---

## Gotchas, Invariants & Known Limitations

- **Multicast odd-IP requirement:** Multicast URIs reject even last octets on the data IP because Aeron reserves `data_ip + 1` for the control socket.
- **Canonical channel suffixes:** URIs without an explicit `endpoint`/`control` or using `:0` ephemeral ports are suffixed in canonical form with `#{tag_id}` or `-{atomic_seq}` (unless `is_destination = true`).
- **Unwired timestamp offsets:** `media-rcv-ts-offset`, `channel-rcv-ts-offset`, and `channel-snd-ts-offset` exist as URI parameter constants/builder methods in `channel_uri.rs` for upstream compatibility, but `Sender`/`Receiver`/`ReceiveChannelEndpoint` do not currently write hardware/kernel timestamps at those offsets.
- **MDS + kernel bypass:** `DriverConductor::on_add_rcv_destination` constructs bypass receive transports (`dpdk`/`efvi`/`vma`, plus `udp-gso` on Linux) and attaches them via `ReceiveChannelEndpoint::add_destination_transport`, whereas calling `ReceiveChannelEndpoint::add_destination` directly on a non-`"udp"` endpoint returns `Err(AeronError::InvalidChannel(...))`.
