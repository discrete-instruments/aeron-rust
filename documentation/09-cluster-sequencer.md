# 09 — Total-Order Log Platform (Cluster Sequencer)

| Field | Value |
|---|---|
| **Crates** | [`aeron-sequencer`](../crates/aeron-sequencer/) |
| **Binaries** | `aeron_sequencer_replay_service`, `aeron_sequencer_snapshot_service` |
| **Cargo features** | None |
| **Extension spec(s)** | [08 — Cluster Sequencer](../docs/extensions/08-cluster-sequencer.md) |
| **Maturity** | Production-ready (pure Rust) |

## When to Use / When Not to Use

- **Use `aeron-sequencer` when:** you want Raft-replicated **total-order sequencing** with `(clientId, correlationId)` deduplication, strict per-session `messageId` gap detection, and linearizable `ReadIndex` serving—while keeping your actual business state machines in decoupled `ActiveActive`, `ActivePassive`, or `Canary` application processes (`SequencerApplication`).
- **Use `aeron-cluster` `ClusteredService` instead when:** you want Aeron Cluster to host and snapshot your business state machine directly inside `ClusteredServiceContainer` without external replay/snapshot services.

---

## Architecture

```mermaid
flowchart LR
    App["SequencerClient + SequencerApplication (ActiveActive / Canary / ActivePassive)"]
    CM["ConsensusModule (service_count = 0)"]
    Ext["SequencerExtension (Dedup + Gap Detect + Sequence Index + ReadIndex)"]
    Arch["Aeron Archive (Committed Raft Log)"]
    Replay["ReplayService (Term Index + Sequence Range Replay)"]
    Snap["SnapshotService (InMemory / FileSystem + CRC-32)"]

    App -- "SequencerIngressMessage / LinearizableReadRequest (schema 200)" --> CM
    CM <-- "ConsensusModuleExtension seam" --> Ext
    CM -- "Append SequenceEntry" --> Arch
    CM -- "SequencerEgressResponse / LinearizableReadResponse" --> App
    Replay -- "Tail / Load Log" --> Arch
    Replay -- "SequenceEntry replay" --> App
    App <-- "Snapshot store / load" --> Snap
```

---

## `SequencerExtension` & Core Guarantees

[`SequencerExtension`](../crates/aeron-sequencer/src/lib.rs) implements `aeron_cluster::extension::ConsensusModuleExtension` and therefore **must** run on a `ConsensusModuleContext` with `.service_count(0)` (see [Doc 08](./08-cluster-consensus-and-standby.md#consensusmodule-election--consensusmodulecontext)).

- **Configuration (`SequencerConfig`):** `dedup_capacity: usize` (`1024` default), `snapshot_version: i32` (`1` default), `snapshot_timeout_ns: i64` (`10_000_000_000` default). Supports `SequencerConfig::from_property_store` (`aeron.sequencer.dedup.capacity`, `aeron.sequencer.snapshot.version`, `aeron.sequencer.snapshot.timeout`).
- **Session Pinning & Contiguous Gap Detection:**
  - `validate_and_pin_session` validates `transport_session_id` and `client_id` before pinning a session.
  - Strict contiguity: the first `message_id` on a fresh session (`greatest_message_id < 0`) must be `0`, and every subsequent message must satisfy `message_id == prev + 1`; mismatches return `SequencerError::MessageGap { session_id, expected, actual }`.
- **Bounded Deduplication ([`dedup.rs`](../crates/aeron-sequencer/src/dedup.rs)):**
  - `BoundedDedupCache` (`DedupKey`, `DedupEntry`) is a FIFO-evicting bounded `(client_id, correlation_id)` map returning cached `(sequence_index, response)` on retries, paired with `in_flight` key tracking between ingress acceptance and quorum commit.
- **Linearizable `ReadIndex` ([`lib.rs`](../crates/aeron-sequencer/src/lib.rs), [`client/mod.rs`](../crates/aeron-sequencer/src/client/mod.rs)):**
  - `SequencerExtension` queues `LinearizableReadRequest` in `pending_reads` and emits `LinearizableReadResponse` with checked `committed_sequence_index + 1` once `ConsensusControlHandle::quorum_confirmed_for_term(leadership_term_id, arrived_ns)` confirms leadership quorum.
  - Off-cluster frontends batch and gate reads via `LinearizableSequenceIndexTask`, `ParkedReadSlot`, and `FrontendReadBatcher` (`drain_servable(consumed_seq, last_read_seq)` requires both `>= confirmed - 1`).
- **Self-Delimiting Snapshot Composition:**
  - Emits SBE `SNAPSHOT_BEGIN` → `SNAPSHOT_SESSION`* → `SNAPSHOT_DEDUP`* → `SNAPSHOT_TIMER`* → `SNAPSHOT_GROUP_HWM`* → `SNAPSHOT_CLIENT_PRINCIPAL`* → `SNAPSHOT_END` inside the cluster snapshot boundary (`SnapshotMark::End`), computing IEEE CRC-32 strictly over the message bodies (`SBE_HEADER_LENGTH..`) of `SNAPSHOT_BEGIN..=SNAPSHOT_TIMER` (`10..=13`).
  - Enforces the restore invariant `begin.committed_sequence_index + 1 == begin.next_sequence_index == end.next_sequence_index` plus matching CRC-32.

---

## Application Client, Rollout Modes, Replay & Snapshots

### `SequencerClient` & `SequencerApplication` ([`client/mod.rs`](../crates/aeron-sequencer/src/client/mod.rs))

- **`SequencerClient`:** Wraps `AeronCluster` to send `send_message(...)` and `send_linearizable_read(correlation_id)` and decode `poll_responses() -> Vec<SequencerClientEvent>` (`Egress(SequencerEgressResponse)` or `LinearizableRead(LinearizableReadResponse)`).
- **`SequencerApplication` & `ApplicationMode`:**
  - `ActiveActive`: `can_write() == true`; multiple instances compete to submit writes while `(client_id, correlation_id)` dedup prevents double-execution.
  - `ActivePassive`: read-only follower (`can_write() == false`, `try_write` returns `Err(SequencerError::ReadOnlyMode)`).
  - `Canary`: tails live `SequenceEntry` stream read-only to validate new code before calling `promote_to_active_active(&mut self)`.
  - `ApplicationState`: `Initializing`, `Active`, `Recovering`, `Stopping`, `Stopped`, `Faulted`.
  - **Tailing note:** `on_sequence_entry` accepts any initial `message_id` when a session is first observed (requiring `prev + 1` thereafter) and succeeds in all modes (`ActivePassive`, `Canary`, `ActiveActive`) so passive/canary instances can stay in sync.

### `ReplayService` ([`replay/mod.rs`](../crates/aeron-sequencer/src/replay/mod.rs))

Indexes leadership terms (`TermIndexEntry`, `register_term`, `index_term`, `load_from_archive`) and serves sequence-range replays (`ReplayEntry`, `ReplaySession`, `start_replay`, `poll_replay`, `stop_replay`, `trim_before`).

### `SnapshotService` ([`snapshot/mod.rs`](../crates/aeron-sequencer/src/snapshot/mod.rs))

Manages async/queued application snapshot operations (`SnapshotActivityState`, `SnapshotMetadata`, `QueuedSnapshotOp`, `store`, `load`, `list`, `find_latest`, `describe`, `invalidate`, `revalidate`, `delete`, `replicate_to`) over pluggable `SnapshotStorageModule` backends:
- `InMemorySnapshotStorage`: fast test/in-memory storage.
- `FileSystemSnapshotStorage`: writes `snapshot-<id>.bin` and `snapshot-<id>.meta` atomically via `.tmp` + `sync_all` + `rename`, storing byte length and IEEE CRC-32 in `.meta` and verifying both on `get`.

---

## Wiring `SequencerExtension` & Sending Sequenced Messages

```rust
use std::sync::Arc;
use aeron_archive::ArchiveContext;
use aeron_cluster::{AeronCluster, ClusteredMediaDriver, ConsensusModuleContext};
use aeron_driver::Context as DriverContext;
use aeron_sequencer::client::{SequencerClient, SequencerClientEvent};
use aeron_sequencer::{SequencerConfig, SequencerExtension};

let driver_ctx = DriverContext::new().small_buffers().set_dir_delete_on_start(true);
let aeron_dir = driver_ctx.aeron_dir().to_path_buf();
let archive_ctx = ArchiveContext::new()
    .small_buffers()
    .aeron_directory_name(&aeron_dir)
    .delete_archive_on_start(true);

let cm_ctx = ConsensusModuleContext::new()
    .service_count(0) // REQUIRED when using ConsensusModuleExtension
    .delete_dir_on_start(true)
    .consensus_module_extension(Arc::new(|| {
        Box::new(SequencerExtension::new(SequencerConfig::default()))
    }));

let _node = ClusteredMediaDriver::launch(driver_ctx, archive_ctx, cm_ctx)?;
// Wait until leader election completes, then connect:
let cluster = AeronCluster::connect_ipc(&aeron_dir)?;
let mut client = SequencerClient::new(cluster);

client.send_message(1, 100, 0, 0, 1_000_000, b"order-new")?;
for event in client.poll_responses() {
    if let SequencerClientEvent::Egress(resp) = event {
        println!("seq={} status={:?}", resp.sequence_index, resp.status);
    }
}
```

---

## Schemas, Events, Counters & Errors

- **SBE Schema ([`codecs.rs`](../crates/aeron-sequencer/src/codecs.rs)):** `SEQUENCER_SCHEMA_ID = 200`, `SEQUENCER_SCHEMA_VERSION = 1`, `SBE_HEADER_LENGTH = 8`. Templates: `1=SESSION_OPEN_META`, `2=SEQUENCER_INGRESS_MESSAGE`, `3=SEQUENCE_ENTRY`, `4=SEQUENCER_EGRESS_RESPONSE`, `5=LINEARIZABLE_READ_REQUEST`, `6=LINEARIZABLE_READ_RESPONSE`, `10=SNAPSHOT_BEGIN`, `11=SNAPSHOT_SESSION`, `12=SNAPSHOT_DEDUP`, `13=SNAPSHOT_TIMER`, `14=SNAPSHOT_END`, `24=SNAPSHOT_GROUP_HWM`, `25=SNAPSHOT_CLIENT_PRINCIPAL`.
- **Events ([`events.rs`](../crates/aeron-sequencer/src/events.rs)):** `EVENT_CODE_TYPE = 4`, `SequencerEventCode` (`1..=15`).
- **Counters (`500..=570`, [`counters.rs`](../crates/aeron-sequencer/src/counters.rs)):** `63` assigned type IDs (`506`, `527..=530`, `532..=534` unassigned). `SequencerCounters` (`500..=505, 526`) allocates real Aeron CnC counters in `SequencerExtension::on_start`, and `ApplicationCounters::allocate`, `ReplayServiceCounters::allocate`, and `SnapshotServiceCounters::allocate` allocate Aeron CnC counters when given an `Aeron` client (whereas their `::new()` constructors default to local in-memory `AtomicI64` `SeqCounter::local` counters).
- **Errors (`SequencerError`):** `Codec`, `Configuration`, `InvalidState`, `NotFound`, `OutOfBounds`, `ReadOnlyMode`, `Storage`, `Aeron`, `Io`, `MessageGap { session_id, expected, actual }`.

---

## Gotchas, Invariants & Known Limitations

- **`service_count == 0` is enforced strictly:** Leaving the default `service_count = 1` on `ConsensusModuleContext` when attaching `SequencerExtension` fails `conclude()`.
- **First `message_id` must be `0` on `SequencerExtension`:** Unlike `SequencerApplication::on_sequence_entry` (which accepts any initial `message_id` when tailing an existing stream mid-log), `SequencerExtension` requires `message_id == 0` for the first message of a new session.
- **Extension timer expiry callback:** `SequencerExtension::with_timer_handler` and `SequencerExtension::set_timer_handler` allow attaching a custom `SequencerTimerHandler` for expired internal timers (otherwise internal timers fall back to an unhandled no-op).
- **Local vs CnC counters:** `ApplicationCounters::new()`, `ReplayServiceCounters::new()`, and `SnapshotServiceCounters::new()` default to local `AtomicI64` backing; use their `::allocate(&aeron, cluster_id)` constructors to register `cnc.dat` counters.
