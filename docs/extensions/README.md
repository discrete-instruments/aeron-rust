# Extension Specifications

Implementation-level specifications for the optional Aeron components that sit on top of
the open transport, archive, and cluster protocols. Each document is written so an
implementer can extend this Rust port without access to the reference binaries.

These are not user guides. They specify wire formats, state machines, configuration keys,
counter type ids, and failure semantics.

| # | Spec | Surface |
|---|---|---|
| 01 | [Cluster Standby](01-cluster-standby.md) | `aeron-cluster` — standby node, transition module, standby snapshots |
| 02 | [Transport Kernel Bypass (DPDK)](02-transport-kernel-bypass-dpdk.md) | `aeron-driver` — `aeronmd_dpdk`, NIC TX/RX rings |
| 03 | [Cluster Insights](03-cluster-insights.md) | tooling — CnC/mark-file readers, Prometheus exporters, CLI |
| 04 | [SBE Domain Mapper](04-sbe-domain-mapper.md) | codegen — SBE↔domain adapter/proxy generation |
| 05 | [Transport Selector](05-transport-selector.md) | `aeron-driver` + client — `aeronsd` readiness daemon |
| 06 | [Transport Security (ATS)](06-transport-security-ats.md) | `aeron-common` protocol + `aeron-driver` interceptor chain |
| 07 | [Data Retention Regulator](07-data-retention-regulator.md) | `aeron-archive` — retention policy engine |
| 08 | [Cluster Sequencer](08-cluster-sequencer.md) | `aeron-cluster` extension + `aeron-sequencer` — total-order log platform |
| 09 | [EF_VI and VMA on the Transport Seam](09-transport-efvi-vma.md) | `aeron-driver` — transport trait + two further bypass providers |

## Cross-cutting conventions

- **Parity rule.** Wire layouts, counter type ids, property names, and file names must match
  the reference implementations exactly. Anything that crosses a process or host boundary is
  ABI, not an implementation detail.
- **Property resolution order** (all components): explicit code/context value → system
  property → properties file (later files over earlier files) → default.
- **Naming.** Rust keeps the upstream names for messages, counters, and properties so the
  spec, the C/Java sources, and this port can be diffed directly.
- **Counter allocation.** Counters are Aeron counters in the CnC counter file; type ids are
  declared in `crates/aeron-driver/src/system_counters.rs` (upstream `AeronCounters`).
- **`unspecified`** marks behaviour the reference documentation does not pin down. Verify
  against the reference binary before relying on it.

## Baseline

Upstream baseline is `1.55.0-SNAPSHOT` at commit `4f763607b1`, matching
[`../../PORTING_ROADMAP.md`](../../PORTING_ROADMAP.md). Every document states the minimum
protocol version it needs.

## Where the code goes

| Spec | Primary location |
|---|---|
| 01 | `crates/aeron-cluster/src/standby/` (new), `src/bin/aeron_cluster_tool.rs`, `src/codecs.rs` |
| 02 | `crates/aeron-driver/src/transport/dpdk/` (new), `src/bin/aeronmd_dpdk.rs` |
| 03 | `crates/aeron-insights/` (new) |
| 04 | `crates/sbe-domain-mapper/` (new proc-macro crate) |
| 05 | `crates/aeron-selector/` (new), `aeron_selector.h`-equivalent FFI header |
| 06 | `crates/aeron-common/src/protocol/ats/` (new), `aeron-driver/src/channel_interceptor.rs` (new) |
| 07 | `crates/aeron-archive/src/retention/` (new) |
| 08 | `crates/aeron-cluster/src/extension.rs` (new) + `crates/aeron-sequencer/` (new: sequencer, `snapshot/`, `replay/`, `client/`) |
| 09 | `crates/aeron-driver/src/transport/` — trait extraction, `vma.rs`, `efvi.rs` (the DPDK spec of 02 shares this seam) |

## Reading order

`09` depends on the seam that `02` presupposes, so land the socket-provider extraction before
either. `08` depends on `01` (standby) and `07` (retention) because both consume the snapshots
its snapshot service stores. Everything else is independent.

## Precedence

Where a document here and a document 02 conflict on transport detail, 02 is DPDK-specific and
09 is the seam; the seam wins for anything shared.
