# Transport Kernel Bypass (DPDK)

> Shared provider seam: [`09-transport-efvi-vma.md`](09-transport-efvi-vma.md). This document
> holds the DPDK specifics — its counters, host setup and tools. Read 09 for the trait both
> providers implement.

Kernel bypass takes the user-space data path straight to the NIC's TX and RX ring buffers,
skipping sockets, socket buffers, IP stack, qdisc, NAPI, and the driver. It exists because
the syscall path cannot be made fast enough: a 10GigE adapter sustains tens of millions of
packets per second, while BSD-socket UDP processing saturates a core at roughly 500 kpps —
less than half of one 10GigE link. Meltdown/Spectre mitigations have since raised syscall
cost again.

The APIs are poll-mode, zero-copy, lock-free and wait-free to match Aeron's non-blocking
network interaction. Because there is no syscall trap, latency is lower and far more
predictable.

Flow control and congestion control stay above UDP, exactly as for the socket transport,
so WAN use needs no separate implementation. Extensions load into the driver with no client
API change.

## 1. Support matrix

DPDK is a Linux Foundation project. The transport binds DPDK directly and supports the
major NICs plus AWS Nitro instances; implementations are similar per NIC but each is
coded, and Nitro cards are supported explicitly.

Restrictions:

- IPv4 only, no IPv6.
- Unicast only, no multicast.
- One DPDK port/interface per driver.
- Installs as a separate executable, `aeronmd_dpdk`, run instead of `aeronmd`.
- CPU affinity is mandatory: sender, receiver and conductor pinned to distinct cores. With
  no affinity all three collapse onto one core and throughput falls off a cliff.
- `DEDICATED` threading mode only.

Tested PMDs: `net_ena` (AWS ENA), `net_gve` (GCP GCE), `net_ixgbe` (Intel).

Binding a device to DPDK unbinds it from its kernel driver, which removes it from
`ip`, `ss`, `ethtool` and friends. It is then owned solely by the process.

DPDK is the lowest latency and highest single-thread throughput available on a given link.
Residual latency comes from Nitro wakeup, firewalls and other network hops.

## 2. Process model

```
aeronmd_dpdk <EAL parameters> -- <Aeron system properties> <Aeron property files>
```

- Everything before `--` is a DPDK EAL parameter
  (`https://doc.dpdk.org/guides/linux_gsg/linux_eal_parameters.html`).
- Everything after `--` is Aeron configuration, as standalone `-D` properties, then
  property files after the standalone properties.
- `-v` prints Aeron version information.
- `AERON_PRINT_CONFIGURATION=true` dumps the resolved configuration at start.

Recommended EAL options:

- `--no-telemetry` — disable DPDK telemetry collection.
- `-l 0` — disable DPDK's own thread management. Do not run application threads on core 0,
  and specifically never pin conductor/sender/receiver there; pick another core for `-l`.

```bash
sudo --preserve-env "${DIR}/aeronmd_dpdk" --no-telemetry -l 0 \
  -- -Daeron.print.configuration=true "${DIR}/test.properties"
```

`test.properties`:

```properties
aeron.conductor.cpu.affinity=5
aeron.sender.cpu.affinity=6
aeron.receiver.cpu.affinity=7
```

Environment variables, standalone properties and property files can be combined.

For non-root runs on AWS the process still starts privileged and drops:

- `AERON_DPDK_USER` — user to switch to after DPDK setup.
- `AERON_DPDK_GROUP` — group to switch to after DPDK setup.
- `AERON_DIR` — must be set explicitly after the drop.

## 3. Configuration

All accept either environment form or `-Daeron.dpdk.*` property form.

| Property | Env | Default | Meaning |
|---|---|---|---|
| `aeron.dpdk.local.ipv4.address` | `AERON_DPDK_LOCAL_IPV4_ADDRESS` | — | Local interface address. Omit on AWS; resolved automatically. |
| `aeron.dpdk.gateway.ipv4.address` | `AERON_DPDK_GATEWAY_IPV4_ADDRESS` | — | Subnet gateway address. Omit on AWS; resolved automatically. |
| `aeron.dpdk.mtu` | `AERON_DPDK_MTU` | driver-specific (e.g. `9000` on ENA) | Device MTU. |
| `aeron.dpdk.tx.queue.size` | `AERON_DPDK_TX_QUEUE_SIZE` | `2048` | TX queue depth in packets; clamped to the NIC maximum. |
| `aeron.dpdk.rx.queue.size` | `AERON_DPDK_RX_QUEUE_SIZE` | `4096` | RX queue depth in packets; clamped to the NIC maximum. |
| `aeron.dpdk.port.id` | `AERON_DPDK_PORT_ID` | `0` | DPDK port id; only meaningful with multiple provisioned devices. |
| `aeron.dpdk.sender.rx.ring.buffer.size` | `AERON_DPDK_SENDER_RX_RING_BUFFER_SIZE` | `64KB + AERON_RB_TRAILER_LENGTH` | Ring buffer carrying receiver→sender packets. |
| `aeron.dpdk.tx.mempool.cache.size` | `AERON_DPDK_TX_MEMPOOL_CACHE_SIZE` | `512` | TX mempool cache. |
| `aeron.dpdk.rx.mempool.cache.size` | `AERON_DPDK_RX_MEMPOOL_CACHE_SIZE` | `512` | RX mempool cache (documented under the TX key name; take the distinct RX key). |
| `aeron.dpdk.tx.mempool.per.queue` | `AERON_DPDK_TX_MEMPOOL_PER_QUEUE` | `false` | One TX mempool per queue. |
| `aeron.dpdk.tx.mempool.ops` | `AERON_DPDK_TX_MEMPOOL_OPS` | unset | Named TX mempool ops instead of the default. |
| `aeron.dpdk.rx.mempool.ops` | `AERON_DPDK_RX_MEMPOOL_OPS` | unset | Named RX mempool ops instead of the default. |

UDP socket traffic class is honoured: the IP header's Type of Service field is set from the
channel's traffic class.

## 4. Thread topology

One `dpdk_poller` per direction. The receiver thread terminates packets locally or forwards
them to the sender thread over the sender RX ring buffer when the packet is a
sender-consumed frame type. Sending happens on the sender thread only.

Forwarding rule — forward exactly `NAK`, `SM`, `ERR`, `RTTM`, `RSP_SETUP`, `ATS_SM`;
discard the rest. This bound matters: with MDC log data the leader sends to every
destination whether connected or not, so an unbounded forward fills the sender queue and
drops the `SM`s needed to establish a connection, wedging new nodes in `CANVASS`.

Aligned reassembly buffers are allocated once per poller, not per packet.

## 5. Counters

All allocated with `AERON_SYSTEM_COUNTER_TYPE_ID` style keys in the CnC file.

| Counter label | Type id |
|---|---|
| `DPDK - local: <addr>/<mac> rx: <q>/<size> tx: <q>/<size> <mtu>` | 75 (`AERON_COUNTER_DPDK_TYPE_ID`) |
| `DPDK transport: <AFFINITY> bind <address> ttl <ttl>` | 76 (`_TRANSPORT_`) |
| `DPDK TX no buffers` | 77 (`_NOBUFS_`) |
| `DPDK RX no buffers` | 77 (`_NOBUFS_`, DPDK ethstats) |
| `DPDK TX EAGAIN` | 78 (`_TX_EAGAIN_`) |
| `DPDK TX ERROR` | 79 (`_ERROR_`, DPDK ethstats) |
| `DPDK RX ERROR` | 79 (`_ERROR_`, DPDK ethstats) |
| `DPDK TX packets` | 82 (`_PKTS_`) |
| `DPDK RX packets` | 82 (`_PKTS_`) |
| `DPDK TX Bytes` | 83 (`_BYTES_`) |
| `DPDK RX Bytes` | 83 (`_BYTES_`) |
| `DPDK RX Missed` | 84 (`_MISSED_PACKETS_`) |
| `DPDK ARP Misses` | 85 (`_ARP_MISS_`; 84 before `1.47.3`) |
| `DPDK RX Sender DISCARD` | 86 (`_RX_SENDER_DISCARD_`) |
| `DPDK poll count <AFFINITY>` | 87 (`_POLLER_`) |
| `DPDK RX Sender Queue Drop` | 88 (`_QUEUE_DROP_COUNT_`) |
| `DPDK Checksum Failures` | 89 (`_CHECKSUM_FAILURE_`) |
| `DPDK Fragmented Packets` | 90 (`_FRAGMENTED_PACKETS_`) |
| `DPDK RX Mempool Available` | 91 (`_MEMPOOL_AVAILABLE_`) |
| `DPDK TX Sender Mempool Available` | 91 |
| `DPDK TX Receiver Mempool Available` | 91 |
| `DPDK *` (extended, device-specific) | 92 (`_EXTENDED_STATS_`) |
| `DPDK RX Unsupported Ethernet Type` | 93 |
| `DPDK RX Unsupported Protocol` | 94 |
| `DPDK RX Receiver DISCARD` | 95 |

Removed in `1.48.0` and must not be re-added: `_RX_DISCARD_NON_IP_` (80),
`_RX_DISCARD_NON_UDP_` (81).

Semantics worth calling out:

- **`TX Sender DISCARD`** increments when a received packet is forwarded to sender and no
  transport exists for it.
- **`RX Receiver DISCARD`** increments when a received packet contains Aeron payload and no
  local transport exists *and* it must not be forwarded.
- **`RX Sender Queue Drop`** increments when a packet cannot be enqueued onto the
  receiver→sender forwarding queue.
- **`Invalid packets`** (existing system counter) increments instead for malformed frames.
- **`ARP Misses`** should be `1` shortly after start (the gateway MAC resolved once). A
  growing value means a wrong gateway.
- **`Checksum Failures`** uses the device checksum for unfragmented packets and a manual
  computation when reassembling fragments; failures are dropped.
- Extended `DPDK *` counters are the raw `rte_eth_xstats` set, refreshed once per second.
  Many overlap the specific counters above.
- `RX Unsupported Ethernet Type` covers anything but `IPV4 (0x0800)` — e.g. `VLAN
  (0x8100)`, `IPV6 (0x86dd)`. `RX Unsupported Protocol` covers anything but `UDP (17)` —
  e.g. `IGMP (2)`, `TCP (6)`.

## 6. Host setup

### 6.1 Huge pages

DPDK maps memory with huge pages so PMD devices can DMA into it.

```bash
$ echo 1024 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
```

1024 × 2 MB = 2 GB, enough for the bindings. Add more if term buffers also use huge pages.

Non-root:

```bash
$ sudo chgrp <group> /dev/hugepages
$ sudo chmod 0775 /dev/hugepages
```

### 6.2 IOMMU

Root:

```bash
echo 1 | sudo tee /sys/module/vfio/parameters/enable_unsafe_noiommu_mode
```

Non-root: add `iommu=on intel_iommu=on vfio_iommu_type1.allow_unsafe_interrupts=1` to the
kernel command line and disable unsafe mode:

```bash
echo 0 | sudo tee /sys/module/vfio/parameters/enable_unsafe_noiommu_mode
```

IOMMU support is scarce in virtualised environments, especially AWS, which is why the
privileged-start-then-drop pattern is the AWS default.

### 6.3 Device binding

`vfio-pci` is required (`uio` is older and untested for this transport):

```bash
sudo modprobe vfio-pci
```

Find the device with `dpdk-devbind.py --status-dev net`, then:

```bash
$ sudo ip link set enp72s0f0 down
$ sudo ./dpdk-devbind.py -u 0000:48:00.0
$ sudo ./dpdk-devbind.py -b vfio-pci 0000:48:00.0
```

The interface must not be `UP` locally before rebinding. Device references are PCI
addresses, not names.

Non-root needs the IOMMU group device file unlocked:

```bash
$ readlink '/sys/bus/pci/devices/0000:48:00.0/iommu_group'   # -> .../iommu_groups/52
$ sudo chgrp <group> /dev/vfio/52
$ sudo chmod 0660 /dev/vfio/52
```

### 6.4 AWS quick path

Two ENA-capable instances (`c5n.2xlarge` works), Python 3 and `libnuma` installed, one
extra interface attached to each, local IP plus gateway IP bound, one interface reserved for
Aeron DPDK data, a security group permitting all UDP inside the group on every interface,
then the root path above. Ubuntu 20.04 and Rocky Linux 8 have been tested.

## 7. Troubleshooting

Tools, root only, parameters after `--`:

- `dpdk_arp_tool` — ARP debugging.
- `dpdk_ping_raw` — DPDK-path ping/pong.

```bash
# ping host
$ sudo ./dpdk_ping_raw -- -s -l <ping_addr>:<ping_port> -r <pong_addr>:<pong_port> -m <pong_mac_addr>

# pong host
$ sudo ./dpdk_ping_raw -- -l <pong_addr>:<pong_port> -r <ping_addr>:<ping_port> -m <ping_mac_addr>
```

To test with ordinary tools, unbind DPDK (`-u`), `ip link set ... up`, test, then rebind.

`aeronmd_dpdk` itself cannot capture packets. Both debug tools are compiled with DPDK
packet-capture support; capture is compile-time only and needs the DPDK capture framework
tooling.

## 8. Port plan

1. `crates/aeron-driver/src/transport/dpdk/` behind a `dpdk` cargo feature; keep
   `Transport`/`SendChannelEndpoint`/`ReceiveChannelEndpoint` as the seam so the socket and
   DPDK paths share the sender/receiver agents.
2. `src/bin/aeronmd_dpdk.rs` with the `--` split, EAL passthrough, `-v`, and privileged-start
   then `setgid`/`setuid` from `AERON_DPDK_USER`/`AERON_DPDK_GROUP`.
3. Own IPv4/UDP header construction, ARP cache with gateway resolution, checksum, IP
   fragment reassembly, TOS from traffic class.
4. Mempools per direction with the cache and per-queue knobs.
5. Counters 75-95 plus the forwarding rule of §4.

The `dpdk-sys` binding or a hand-written `bindgen` over `rte_eal.h`/`rte_ethdev.h` are both
viable; EAL must be initialised before any port access and torn down after the driver stops.

## 9. Verification checklist

- [ ] `aeronmd_dpdk` rejects EAL options after `--` and Aeron properties before it.
- [ ] `-l 0` plus distinct conductor/sender/receiver affinity required, refused otherwise.
- [ ] IPv6 and multicast channels rejected.
- [ ] Second DPDK port rejected.
- [ ] Only `NAK`, `SM`, `ERR`, `RTTM`, `RSP_SETUP`, `ATS_SM` forwarded into the sender ring.
- [ ] Queue sizes clamped to the NIC maximum.
- [ ] `ARP Misses` stays at `1` after a successful start.
- [ ] `RX Unsupported Ethernet Type` counts VLAN and IPv6.
- [ ] Counters 80/81 absent.
- [ ] Interface disappears from `ip link` after binding.
- [ ] Cluster rolling upgrade through DPDK does not stick in `CANVASS`.
