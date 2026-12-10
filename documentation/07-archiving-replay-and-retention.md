# 07 — Durable Recording, Replay, Replication & Retention

| Field | Value |
|---|---|
| **Crates** | [`aeron-archive`](../crates/aeron-archive/) |
| **Binaries** | `aeron-archived`, `aeron-archive-tool`, `aeron-data-retention-regulator` |
| **Cargo features** | None |
| **Extension spec(s)** | [07 — Data Retention Regulator](../docs/extensions/07-data-retention-regulator.md) |
| **Maturity** | Production-ready (pure Rust) |

## When to Use / When Not to Use

- **Use `aeron-archive` when:** you need durable on-disk stream recording (`.rec` segments), bounded or live-tailing replay, cross-host stream replication, seamless catchup-to-live merging (`ReplayMerge`), or retention pruning (`aeron-data-retention-regulator`).
- **Do not use `aeron-archive` alone when:** you need multi-node Raft consensus or deterministic replicated state transitions across failures (use [`aeron-cluster`](./08-cluster-consensus-and-standby.md) or [`aeron-sequencer`](./09-cluster-sequencer.md), both of which build on `aeron-archive`).

---

## Deployment Modes & `ArchiveContext`

1. **Embedded (`ArchivingMediaDriver`):** `ArchivingMediaDriver::launch_embedded()` or `launch(driver_ctx, archive_ctx)` runs `MediaDriver` and `Archive` in-process with deterministic teardown order.
2. **Attached (`Archive::launch(ctx)`):** Connects over IPC or UDP to an already-running `MediaDriver`.
3. **Standalone daemon (`aeron-archived`):** [`crates/aeron-archive/src/bin/aeron_archived.rs`](../crates/aeron-archive/src/bin/aeron_archived.rs) parses `-v`/`--version`, `-h`/`--help`, `-Dkey=value`, and `[properties_file ...]`, applies env vars + properties, and handles `SIGINT` + Unix `SIGTERM`. If `control_channel` is `None` and `control_channel_enabled` is not `false`, `aeron-archived` defaults `control_channel` to `"aeron:udp?endpoint=localhost:8010"` (whereas `ArchiveContext::new()` defaults `control_channel` to `None` and `control_channel_enabled` to `false`).

### Threading Modes, Env Vars & Properties

- **`ArchiveThreadingMode`:** `Dedicated` *(default: separate `ArchiveConductor`, `RecorderAgent`, `ReplayerAgent` threads)* or `Shared` *(single combined agent)*.
- **Env vars (`ArchiveContext::apply_env`):** `AERON_ARCHIVE_DIR`, `AERON_ARCHIVE_CONTROL_CHANNEL`, `AERON_ARCHIVE_CONTROL_STREAM_ID`, `AERON_ARCHIVE_LOCAL_CONTROL_CHANNEL`, `AERON_ARCHIVE_LOCAL_CONTROL_STREAM_ID`, `AERON_ARCHIVE_REPLICATION_CHANNEL`, `AERON_ARCHIVE_RECORDING_EVENTS_CHANNEL`, `AERON_ARCHIVE_THREADING_MODE`.
- **Property keys (`ArchiveContext::apply_properties`):** `aeron.dir`, `aeron.archive.dir` (`"aeron-archive"`), `aeron.archive.mark.file.dir`, `aeron.archive.id`, `aeron.archive.control.channel`, `aeron.archive.control.stream.id` (`10`), `aeron.archive.control.channel.enabled`, `aeron.archive.local.control.channel` (`"aeron:ipc"`), `aeron.archive.local.control.stream.id` (`10`), `aeron.archive.recording.events.channel`, `aeron.archive.recording.events.stream.id` (`30`), `aeron.archive.recording.events.enabled` (`false`), `aeron.archive.replication.channel` (`"aeron:udp?endpoint=localhost:0"`), `aeron.archive.threading.mode`, `aeron.archive.segment.file.length` (`128 MiB`), `aeron.archive.file.sync.level` (`0`), `aeron.archive.catalog.capacity` (`1 MiB`), `aeron.archive.file.io.max.length` (`1 MiB`), `aeron.archive.max.concurrent.recordings` (`128`), `aeron.archive.max.concurrent.replays` (`128`), `aeron.archive.connect.timeout` (`5s`), `aeron.archive.control.session.timeout` (`10s`), `aeron.archive.replay.token.timeout` (`60s`), `aeron.archive.dir.delete.on.start`, `aeron.archive.record.checksum`, `aeron.archive.replay.checksum`.
- **Internal bounds:** `MAX_CONTROL_MESSAGE_BYTES = 64 KiB`, `MAX_DEFAULT_ASSEMBLED_MESSAGE_BYTES = 16 MiB`, `MAX_CONTROL_SESSIONS = 1024`, `MAX_PENDING_CONTROL_SESSIONS = 64`, `MAX_REPLAY_TOKENS = 4096`.

---

## Recording, Replay, Replication & `ReplayMerge`

### Recording & Checksums

- `RecordingWriter` / `RecordingSession` records streams into `<recording_id>-<segment_base_position>.rec` segment files via `block_poll`, rolling over on `segment_file_length`.
- `HDR_TYPE_PAD` frames are compressed on disk to header-only (`32B` `DATA_HEADER_LENGTH`).
- Optional frame checksums (`Checksum` trait: [`Crc32`](../crates/aeron-archive/src/checksum.rs) `"CRC-32"` or `Crc32c` `"CRC-32C"`, lookup via `checksum_by_name`) are stored inside `DATA_SESSION_ID_FIELD_OFFSET` (`bytes 24..28`) of each segment frame header.
- Live recorded position is published via `RecordingPos` (`ARCHIVE_RECORDING_POSITION_TYPE_ID = 100`).

### Replay & Replication

- **Replay (`ReplaySession`):** `Init → Replay → Inactive → Done`. Reads `.rec` segments up to `stop_position` or tails live `RecordingPos`:
  - `REPLAY_ALL_AND_FOLLOW = -1` (tails live stream)
  - `REPLAY_ALL_AND_STOP = -2` (stops at current stop/recorded position)
  - Supports `ReplayParams` (`position`, `length`, `bounding_limit_counter_id` for flow-controlled bounded replay, `file_io_max_length`, `replay_token`), verifies checksums if `replay_checksum` is configured, and patches `session_id`/`stream_id` in replayed `DATA` headers.
- **Replication (`ReplicationSession`):** Connects to remote source archive (handling `Challenge` auth), queries descriptor and `get_max_recorded_position`, starts local recording (with optional `live_destination` MDC manual control), issues `ReplayRequest` (`replay_token = -1` or `TaggedReplicateRequest`), and sends `KeepAliveRequest`s.

### Client API (`AeronArchive`)

```rust
use aeron_archive::{
    AeronArchive, ArchiveContext, ArchivingMediaDriver, SourceLocation, REPLAY_ALL_AND_STOP,
};
use aeron_driver::Context as DriverContext;

let mut amd = ArchivingMediaDriver::launch(
    DriverContext::new().small_buffers().set_dir_delete_on_start(true),
    ArchiveContext::new().small_buffers().delete_archive_on_start(true),
)?;
let aeron_dir = amd.driver().aeron_directory_name().to_string();

let mut archive = AeronArchive::connect_local(&aeron_dir)?;
let mut pub_ = archive.add_recorded_exclusive_publication("aeron:ipc", 1033)?;
while !pub_.is_connected() {
    std::hint::spin_loop();
}
let _pos = pub_.offer(b"persisted-event").unwrap();

let rec_id = archive
    .find_last_matching_recording(0, 10, "aeron:ipc", 1033, &[])?
    .expect("recording exists");
let desc = archive.list_recording(rec_id)?.unwrap();
archive.stop_recording(&desc.stripped_channel, 1033)?;

let (_replay_session_id, sub) =
    archive.replay(rec_id, 0, REPLAY_ALL_AND_STOP, "aeron:ipc", 1034)?;
// Poll `sub` as usual; close `archive` and `amd` on shutdown.
```

*(Also available: `AeronArchive::connect_udp`, `ReplayMerge`, `ArchiveProxy`, `ControlResponsePoller`, `RecordingDescriptorPoller`, `RecordingEventsPoller`, `add_recorded_publication`, `truncate_recording`, `purge_recording`, `detach_segments`, `attach_segments`, `purge_segments`, `migrate_segments`, `update_channel`, `get_replay_token`, `replicate`.)*

### Seamless Catchup to Live (`ReplayMerge`)

`ReplayMerge` catches up a subscriber from historical archive storage and transitions onto the live stream without duplicate delivery or lost messages, using a single `control-mode=manual` MDS subscription (`LIVE_ADD_MAX_WINDOW = 32 KiB`, `MERGE_PROGRESS_TIMEOUT_MS = 5000`):

```mermaid
stateDiagram-v2
    [*] --> ResolveReplayPort
    ResolveReplayPort --> GetMaxRecordedPosition: "Resolve :0 replay destination"
    GetMaxRecordedPosition --> AwaitReplayImage: "Start replay (linger=0, eos=false, session-id)"
    AwaitReplayImage --> CatchupReplay: "Replay Image arrives"
    CatchupReplay --> AwaitLiveCatchup: "Within LIVE_ADD_MAX_WINDOW of max_pos; add live destination"
    AwaitLiveCatchup --> Merged: "active_transport_count >= 2 & pos >= max_pos"
    ResolveReplayPort --> Failed: "Timeout / Error"
    GetMaxRecordedPosition --> Failed: "Timeout / Error"
    AwaitReplayImage --> Failed: "Timeout / Error"
    CatchupReplay --> Failed: "Timeout / Error"
    AwaitLiveCatchup --> Failed: "Timeout / Error"
    Merged --> Closed: "close()"
```

---

## Security & On-Disk Layout

- **Auth & Authorisation ([`security.rs`](../crates/aeron-archive/src/security.rs)):** `Authenticator` (`DefaultAuthenticator`, `ChallengeAuthenticator` using `constant_time_eq`), `CredentialsSupplier` (`NullCredentialsSupplier`, `StaticCredentialsSupplier`), `AuthorisationService` (`AllowAllAuthorisationService`).
- **SBE Schemas ([`codecs.rs`](../crates/aeron-archive/src/codecs.rs)):** Archive control/catalog schema `101` v14 (protocol `1.12.0`); mark file schema `100` v2 (`MarkFileHeader` template `200`, `128B`).
- **`archive-mark.dat` ([`mark_file.rs`](../crates/aeron-archive/src/mark_file.rs)):** Version `3.1.0`, `8192B` header + `DistinctErrorLog`. `ArchiveMarkFile::create` writes `version = 0` until `signal_ready` stamps `ACTIVITY_TIMESTAMP_OFFSET` and `ARCHIVE_SEMANTIC_VERSION`.
- **`archive.catalog` ([`catalog.rs`](../crates/aeron-archive/src/catalog.rs)):** `DEFAULT_CATALOG_CAPACITY = 1 MiB`, `64B` alignment. `CatalogHeader` (`32B`) + `RecordingDescriptorHeader` (`32B`: length, `RecordingState::{Valid, Invalid, Deleted}`, CRC-32 checksum). Supports `open_read_only`, crash-safe append-then-tombstone `update_channel`, `compact` (unmapping before `rename` on Windows), `verify` (`CatalogVerifyReport`), `truncate_recording_offline`, `migrate_segments_offline`, and `recover_stop_position`.
- **Counters (`100..=117`) & Errors:** Counters `100..=113` cover `RecordingPos`, errors, control sessions, cycle times, and recorder/replayer read/write bytes and timings (`114..=117` cover persistent subscriptions; see [Doc 12](./12-reference-abi-counters-and-index.md)). `ArchiveErrorCode` covers `0..=16`.

---

## `aeron-archive-tool` CLI Reference

Usage: `aeron-archive-tool <archive-dir> <command> [args]` ([`aeron_archive_tool.rs`](../crates/aeron-archive/src/bin/aeron_archive_tool.rs)):

| Command | Arguments | Action |
|---|---|---|
| `describe` | `[recording-id]` | Describe one recording (or all valid entries if ID omitted) |
| `describe-all` | — | Describe all entries including `Invalid`/`Deleted` |
| `count-entries` | — | Count active catalog entries |
| `max-entries` | — | Report max catalog capacity entries |
| `pid` | — | Print archive PID from `archive-mark.dat` |
| `errors` | — | Dump distinct errors from `archive-mark.dat` |
| `mark-file` | — | Print `archive-mark.dat` header metadata |
| `dump` | `[data-file-limit]` | Dump catalog + segment frame headers |
| `verify` | `[recording-id] [checksum:crc32\|crc32c]` | Verify segment frame alignment and optional checksums |
| `truncate` | `<recording-id> <new-stop-position>` | Offline segment/catalog truncation |
| `compact` | — | Compact tombstoned descriptors out of `archive.catalog` |
| `update-channel` | `<recording-id> <new-channel> [--force]` | Rewrite recording channel descriptor |
| `migrate` | `[checksum:crc32\|crc32c]` | Offline segment migration / checksum stamping |

---

## Data Retention Regulator (`aeron-data-retention-regulator`)

Automates purging/detaching old archive segments and expired recordings according to a composable [`DataRetentionPolicy`](../crates/aeron-archive/src/retention/policies.rs) tree.

### Configuration & Exit Codes

```bash
cargo run --release -p aeron-archive --bin aeron-data-retention-regulator -- \
  -Daeron.archive.dir=/var/lib/aeron/archive \
  -Daeron.data.retention.root.policy=root \
  -Daeron.data.retention.dry.run=true \
  /etc/aeron/retention.properties
```

| Key | Default | Meaning |
|---|---|---|
| `aeron.archive.dir` | *(required)* | Target archive directory |
| `aeron.data.retention.root.policy` | *(required)* | Name of root policy under `aeron.data.retention.policies.<name>.*` |
| `aeron.data.retention.dry.run` | `false` | Evaluate & notify `DryRunListener` (`RecordingDryRunListener`) without mutating archive |
| `aeron.data.retention.execute.timeout` | `0ns` | Retry budget (`0` = single attempt) |
| `aeron.data.retention.execute.retry.period` | `10s` | Delay between retries |
| `aeron.archive.control.response.stream.id` | `20240712` | Control response stream ID for regulator client |
| `aeron.data.retention.backing.up.strategy` | *(none)* | CLI accepts empty or `*NoOpBackingUpStrategy` only; custom `SegmentFileBackingUpStrategy` requires Rust `DataRetentionRegulatorContext` |

**Binary exit codes:** `1` (usage), `2` (configuration), `3` (I/O), `4` (Aeron), `5` (timeout).

### All 9 Composable `DataRetentionPolicy` Classes

| Class | Config Keys (`aeron.data.retention.policies.<name>.*`) | Behavior |
|---|---|---|
| `RetainEnoughDataForRecoveryPolicy` | `snapshot.count` (`>=1`, default `1`), `include.standby.snapshots` (`false`), `cluster.dir`, `standby.dir`, `cluster.id` | Preserves archive segments needed for the latest N snapshots (auto-discovers active `recording.log` via CnC counter `224` or `transition-state` marker fallback). |
| `RetainLengthPolicy` | `length` (size string, e.g. `10g`) | Retains at least `length` bytes behind live `RecordingPos` (falls back to last segment base position). |
| `MatchingStreamsPolicy` | `original.channel.fragment` (regex), `stream.id`, `inner.policy` | Applies `inner.policy` only to recordings matching channel regex / stream ID. |
| `MatchingRecordingLogPolicy` | `inner.policy`, `cluster.dir`, `standby.dir`, `cluster.id` | Applies `inner.policy` only to recordings referenced in cluster/standby `recording.log`. |
| `RetainMaxOfPolicy` | `inner.policies` (comma-separated) | Keeps the union (lowest `min_position`, highest `max_position`) across child policies. |
| `RetainMinOfPolicy` | `inner.policies` | Keeps the intersection across child policies. |
| `CascadePolicy` | `inner.policies` | Evaluates child policies sequentially; later policies override/merge extent decisions. |
| `DeleteRecordingsAfterPeriodPolicy` | `period`, `period.unit` (`DAYS` default) | Deletes entire stopped recordings older than `period`. |
| `DeleteSegmentsAfterPeriodPolicy` | `period`, `period.unit` (`DAYS`), `retention.mode` (`NO_RETENTION` default) | Detaches/deletes segments whose timestamp exceeds `period`. |

```properties
# Example: keep at least 10 GiB AND enough data for 2 recovery snapshots
aeron.data.retention.root.policy=safe_root
aeron.data.retention.policies.safe_root.class=RetainMaxOfPolicy
aeron.data.retention.policies.safe_root.inner.policies=recovery,size_cap

aeron.data.retention.policies.recovery.class=RetainEnoughDataForRecoveryPolicy
aeron.data.retention.policies.recovery.snapshot.count=2
aeron.data.retention.policies.recovery.cluster.dir=/var/lib/aeron/cluster

aeron.data.retention.policies.size_cap.class=RetainLengthPolicy
aeron.data.retention.policies.size_cap.length=10g
```

---

## Gotchas, Invariants & Known Limitations

- **`aeron-archived` vs `ArchiveContext::new()` control channel default:** `aeron-archived` defaults `control_channel` to `"aeron:udp?endpoint=localhost:8010"` when enabled/unset, whereas programmatic `ArchiveContext::new()` leaves `control_channel = None` and `control_channel_enabled = false`.
- **Custom backup strategy in CLI:** Passing any class name other than `*NoOpBackingUpStrategy` in `aeron.data.retention.backing.up.strategy` fails CLI validation (`RetentionError::Configuration`); construct `DataRetentionRegulatorContext` in Rust to attach a custom `SegmentFileBackingUpStrategy`.
- **Segment stop verification:** `verify_segment_file` stops scanning cleanly if it encounters a zero-length frame (`flen == 0`).
