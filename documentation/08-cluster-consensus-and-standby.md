# 08 — Fault-Tolerant Consensus, Backup & Standby

| Field | Value |
|---|---|
| **Crates** | [`aeron-cluster`](../crates/aeron-cluster/) |
| **Binaries** | `aeron-cluster-tool` |
| **Cargo features** | None |
| **Extension spec(s)** | [01 — Cluster Standby](../docs/extensions/01-cluster-standby.md) (and [08 — Cluster Sequencer](../docs/extensions/08-cluster-sequencer.md) for extension seam) |
| **Maturity** | Production-ready (pure Rust) |

## When to Use / When Not to Use

| Component | Use When | Do Not Use When |
|---|---|---|
| **`ClusteredService` (`service_count >= 1`)** | You want replicated, deterministic in-cluster state machines with Raft failover, snapshots, and client sessions. | You only need single-node durable replay ([Doc 07](./07-archiving-replay-and-retention.md)) or a decoupled log sequencer (`service_count == 0`, [Doc 09](./09-cluster-sequencer.md)). |
| **`ConsensusModuleExtension` (`service_count == 0`)** | You are building a custom consensus-embedded protocol engine (`aeron-sequencer` uses this). | Standard application business logic fits inside `ClusteredService`. |
| **`ClusterBackup`** | You need warm catch-up / off-cluster snapshot + log backups pulled from the live cluster. | You need an active, heartbeat-monitored DR standby ready to promote via `TransitionModule` (use `ClusterStandby`). |
| **`ClusterStandby` + `TransitionModule`** | You maintain a non-voting DR node replicating logs & standby snapshots across sites with fast promotion to consensus member. | You just want another voting Raft member (`cluster_members`). |

---

## Cluster Node Architecture

```mermaid
flowchart TB
    Client["AeronCluster Client"] -- "Ingress (UDP / IPC, stream 101)" --> CM["ConsensusModuleAgent (Raft + Election + Timers)"]
    CM -- "Egress (stream 102)" --> Client
    CM -- "Local Log Record / Replay" --> Arch["Archive (RecordingLog + .rec)"]
    CM <-- "Peer Consensus (UDP, stream 108)" --> Peers["Other Cluster Members"]
    CM -- "Service stream 104 / Replay stream 103" --> Svc["ClusteredServiceContainer (service_id 0..N-1)"]
    Svc -- "CM stream 105 (egress, timers, close)" --> CM
    Svc -- "Snapshot streams 106 / 107" --> Arch
```

> **Type Note:** There is **no** public `ClusterNode` struct in `aeron-cluster` (`ClusterNode` only exists as a private helper in `crates/aeron-cluster/tests/cluster_tests.rs`). In production code, launch [`ClusteredMediaDriver`](../crates/aeron-cluster/src/consensus.rs) + [`ClusteredServiceContainer`](../crates/aeron-cluster/src/service.rs) (or `ConsensusModule::launch` alongside an existing `ArchivingMediaDriver`).

---

## `ConsensusModule`, `Election` & `ConsensusModuleContext`

- **Launching:**
  - `ClusteredMediaDriver::launch(driver_ctx, archive_ctx, consensus_ctx)` starts `ArchivingMediaDriver` and `ConsensusModule` and closes them in reverse order.
  - `ConsensusModule::launch(ctx)` (threaded) or `ConsensusModule::launch_invoked(ctx)` (manual stepping).
- **Key `ConsensusModuleContext` defaults:** `cluster_id = 0`, `member_id = 0`, `appointed_leader_id = NULL_VALUE`, `service_count = 1`, `app_version = 1`, `cluster_dir = "aeron-cluster"`, `ingress_channel = "aeron:ipc"` (`stream=101`), `consensus_channel = "aeron:udp"` (`stream=108`), `log_channel = "aeron:ipc"` (`stream=100`), `service_channel = "aeron:ipc"` (`stream=104`), `consensus_module_channel = "aeron:ipc"` (`stream=105`), `snapshot_channel = "aeron:ipc"` (`stream=107`), `replay_channel = "aeron:ipc"` (`stream=103`), `archive_control_request_channel = "aeron:ipc"` (`stream=10`), `archive_control_response_channel = "aeron:ipc"` (`stream=20`), `session_timeout_ns = 10s`, `startup_canvass_timeout_ns = 400ms`, `election_timeout_ns = 1s`, `leader_heartbeat_interval_ns = 100ms`, `leader_heartbeat_timeout_ns = 1.5s`, `time_unit = ClusterTimeUnit::Millis`, `file_sync_level = 0`, `delete_dir_on_start = false`, `error_buffer_length = 1 MiB`, `liveness_timeout_ms = 10_000`, `authorisation_service = AllowBackupAndStandbyAuthorisationService`, `accept_standby_snapshots = false`, `snapshot_duration_threshold_ns = 1s`, `slow_tick_interval_ns = 10ms`.
- **Mutual-exclusion invariants in `ConsensusModuleContext::conclude()`:**
  1. Setting `consensus_module_extension_name` without `consensus_module_extension_factory` fails with `ClusterError::Configuration`.
  2. `consensus_module_extension_factory.is_some()` requires `service_count == 0`.
  3. `consensus_module_extension_factory.is_none()` requires `service_count != 0`.
- **Property store note:** `ConsensusModuleContext::apply_property_store` currently reads only `aeron.cluster.consensus.module.extension`; configure other cluster fields using builder methods on `ConsensusModuleContext`.
- **Raft `Election` ([`election.rs`](../crates/aeron-cluster/src/election.rs), [`member.rs`](../crates/aeron-cluster/src/member.rs)):** 18-state `ElectionState` (`0..=17`) managing Canvass, CandidateBallot, LeaderBallot, Follower/Leader log replication, idempotent `RequestVote`, and quorum helpers (`quorum_threshold`, `quorum_position`, `has_active_quorum`, `compare_log`).

---

## Deterministic `ClusteredService` & Timers

Every node replays the same committed log through [`ClusteredService`](../crates/aeron-cluster/src/service.rs), so service callbacks must be **100% deterministic**—use `cluster.time()` (not wall clock), `cluster.schedule_timer()` (not OS timers), and deterministic RNG seeded from log events.

- **Service Lifecycle & Callbacks:**
  - Required: `on_start`, `on_session_open`, `on_session_close`, `on_session_message`, `on_timer_event`, `on_take_snapshot`.
  - Optional: `on_role_change`, `on_terminate`, `on_new_leadership_term_event`, `do_background_work`.
- **`Cluster` & `ClientSession`:**
  - `cluster.offer_session(session_id, payload)` / `session.offer(term_id, time, payload)` / `offer_vectored(...)` prepend the 32B `SessionMessageHeader`. On followers and during recovery replay (`response_publication` is `None`), `ClientSession::offer` returns `Ok(MOCKED_OFFER_POSITION)` (`1`).
  - `cluster.schedule_timer(correlation_id, deadline)` / `cancel_timer(correlation_id)` / `close_client_session(session_id)` / `cluster.offer(payload)` (service-to-cluster log message).
- **Timers ([`timer.rs`](../crates/aeron-cluster/src/timer.rs)):** `TimerService` trait (`POLL_LIMIT = 20`, `clamp_deadline`) with two implementations: `IndexedHeapTimerService` *(aliased `PriorityHeapTimerService`, used by `ConsensusModuleAgent`)* and `WheelTimerService` (backed by `agrona::DeadlineTimerWheel`).
- **Launch:** `ClusteredServiceContainer::launch(service_ctx, service)` or `launch_invoked(...)` for manual stepping.

```rust
use aeron_client::{ExclusivePublication, Image};
use aeron_cluster::{
    AeronCluster, ClientSession, CloseReason, Cluster, ClusteredMediaDriver, ClusteredService,
    ClusteredServiceContainer, ClusteredServiceContainerContext, ConsensusModuleContext,
};
use aeron_common::logbuffer::Header;

struct EchoService;

impl ClusteredService for EchoService {
    fn on_start(&mut self, _cluster: &mut Cluster, _snapshot: Option<&Image>) {}
    fn on_session_open(&mut self, _cluster: &mut Cluster, _sid: i64, _ts: i64) {}
    fn on_session_close(&mut self, _c: &mut Cluster, _sid: i64, _ts: i64, _r: CloseReason) {}
    fn on_session_message(
        &mut self,
        cluster: &mut Cluster,
        cluster_session_id: i64,
        _timestamp: i64,
        buffer: &[u8],
        _header: &Header,
    ) {
        let _ = cluster.offer_session(cluster_session_id, buffer);
    }
    fn on_timer_event(&mut self, _cluster: &mut Cluster, _corr_id: i64, _ts: i64) {}
    fn on_take_snapshot(&mut self, _cluster: &mut Cluster, _pub: &mut ExclusivePublication) {}
}
```

---

## Cluster Client (`AeronCluster`)

[`AeronCluster`](../crates/aeron-cluster/src/client.rs) connects over IPC (`AeronCluster::connect_ipc(aeron_dir)`) or multi-node UDP (`AeronCluster::connect_endpoints(aeron_dir, "0=host0:9010,1=host1:9010", egress_ch)` or `AeronCluster::connect(ctx)`):

- `offer(&mut self, payload)` (prepends 32B `SessionMessageHeader`), `offer_raw(&mut self, data)` (for extension schema payloads), `send_keep_alive()`, `send_admin_request_to_take_snapshot(corr_id)`.
- `poll_egress() -> Vec<EgressEvent>` (`Message`, `SessionEvent`, `NewLeader`, `AdminResponse`) or callback-based `poll_egress_with(&mut impl EgressListener)` / `EgressPoller`. Automatically tracks `NewLeaderEvent` failovers and skips foreign SBE schema IDs (such as schema `200` in `aeron-sequencer`).

---

## On-Disk Files & Schemas ([`state_files.rs`](../crates/aeron-cluster/src/state_files.rs))

- **SBE Schemas ([`codecs.rs`](../crates/aeron-cluster/src/codecs.rs)):** Cluster schema `111` v18 (client protocol `0.3.0`, consensus protocol `1.0.0`); mark file schema `110` v2; node state schema `112` v10.
- **`recording.log`:** `RecordingLog` storing `64B`-aligned `RecordingLogEntry` records (`ENTRY_TYPE_TERM = 0`, `ENTRY_TYPE_SNAPSHOT = 1`, `ENTRY_TYPE_STANDBY_SNAPSHOT = 2`, invalid flag `1 << 31`, `MAX_ENTRY_LENGTH = 4096`), computing `RecoveryPlan`.
- **`node-state.dat`:** `1 MiB` mapped `NodeStateFile` persisting `CandidateTerm` (`candidate_term_id`, `timestamp`, `log_position`) across restarts so Raft never votes twice in the same term.
- **Mark files:** `cluster-mark.dat`, `transition-mark.dat`, and `cluster-mark-service-<service_id>.dat` (`8192B` header + `DistinctErrorLog`, `10s` liveness timeout).

---

## `ConsensusModuleExtension` Seam ([`extension.rs`](../crates/aeron-cluster/src/extension.rs))

Used when `service_count == 0` (see [`aeron-sequencer`](./09-cluster-sequencer.md) for the flagship implementation):

- **Traits & Handles:** `ConsensusModuleExtension` (`on_start`, `do_work`, `slow_tick_work`, `consensus_work`, `on_election_complete`, `on_new_leadership_term`, `on_prepare_for_new_leadership`, `on_session_opened`/`closed`, `on_ingress_extension_message`, `on_log_extension_message`, `on_take_snapshot`, `close`), `ConsensusModuleControl`, `ConsensusControlState` (leader `log_publication` + follower `leader_log_subscription`), and `ConsensusControlHandle` (`quorum_confirmed_after`, `enqueue_egress`, `enqueue_close_session`).
- **Framing & Snapshot Composition:** Ingress extension messages pass the full SBE header + payload, whereas log extension messages pass the 8B-stripped log body (`SBE_MESSAGE_HEADER_LENGTH`). Snapshots compose `[cluster state][extension state]` delimited at the exact `SnapshotMark::End` boundary.

---

## `ClusterBackup`, `ClusterStandby` & `TransitionModule`

- **`ClusterBackup` ([`backup.rs`](../crates/aeron-cluster/src/backup.rs)):** Queries live cluster via `BackupQuery` / `BackupResponse`, replicates snapshots and log segments into a backup `cluster_dir`, and records `BackupSyncResult`.
- **`ClusterStandby` ([`standby/agent.rs`](../crates/aeron-cluster/src/standby/agent.rs), [`standby/context.rs`](../crates/aeron-cluster/src/standby/context.rs)):** Non-voting node replicating logs and snapshots (including daisy-chain `BackupQuery` serving and `StandbySnapshot` replication into `ConsensusModule` when `accept_standby_snapshots = true`). Snapshot replication timeouts are configurable (`ConsensusModuleContext::snapshot_replication_timeout_ns` / `aeron.cluster.snapshot.replication.timeout` and `ClusterStandbyContext::snapshot_replication_timeout_ns` / `aeron.cluster.standby.snapshot.replication.timeout` falling back to `aeron.cluster.backup.progress.timeout`), failing closed on timeout rather than committing partially replicated recordings.
  - **Endpoint validation (`ClusterStandbyContext::conclude`):** Requires non-empty `cluster_consensus_endpoints` and `cluster_member_id != NULL_VALUE`. Either `response_endpoint` must end with `:0` **or** all 3 split endpoints (`catchup_endpoint`, `cluster_consensus_response_endpoint`, `cluster_archive_response_endpoint`) must be set and mutually distinct.
  - **Properties (`ClusterStandbyContext::from_properties`):** Supports `aeron.dir`, `aeron.cluster.dir`, `aeron.cluster.standby.dir`, `aeron.cluster.id`, `aeron.cluster.member.id`, `aeron.cluster.standby.{response,catchup,consensus.response,archive.response}.endpoint`, `aeron.cluster.{consensus,archive}.endpoints`, `aeron.cluster.standby.archive.endpoint` (falls back to `"localhost:8010"` if unset), `heartbeat.{interval,timeout}`, `snapshot.interval`, `aeron.cluster.standby.snapshot.replication.timeout`, `log.replication.timeout`, `delete.dir.on.start`, and `aeron.cluster.standby.cycle.threshold` *(not `aeron.cluster.cycle.threshold`)*. Use `ClusterStandbyContext::attach_service_containers(true)` when standby snapshots should capture both `ConsensusModule` (`-1`) and attached service state.
- **`TransitionModule` ([`standby/transition.rs`](../crates/aeron-cluster/src/standby/transition.rs)):** Handles `TEMPLATE_TRANSITION_NODE (200)` / toggle commands to promote `STANDBY` → `CONSENSUS` (copying `standby_dir/recording.log` to `consensus_dir/recording.log` when directories differ, or removing `cluster-mark.dat` if shared, before launching `ConsensusModule`).

---

## `aeron-cluster-tool` CLI Reference

Usage: `aeron-cluster-tool <cluster-dir> <command> [args]` ([`aeron_cluster_tool.rs`](../crates/aeron-cluster/src/bin/aeron_cluster_tool.rs)):

| Category | Subcommands |
|---|---|
| **Inspection** | `pid`, `describe`, `describe-transition`, `recording-log`, `node-state`, `recovery-plan`, `list-members`, `errors` |
| **Snapshots & Recovery** | `seed-node-state`, `invalidate-latest-snapshot`, `snapshot`, `standby-snapshot`, `replicate-standby-snapshot` |
| **Standby & Transition** | `transition`, `transition-as-member`, `reset-standby` |
| **Control Toggles & Lifecycle** | `suspend`, `resume`, `shutdown`, `abort` |

---

## Gotchas, Invariants & Known Limitations

- **Snapshot session principal:** `PendingMessageTrackerSnapshot` is emitted and validated during CM snapshot save/load, while `load_cm_snapshot` still restores `CmSnapshotSession` without `encoded_principal` (initializing restored session `encoded_principal` to `Vec::new()`).
- **Follower `ClientSession::offer`:** Returns `Ok(1)` (`MOCKED_OFFER_POSITION`) on followers and during recovery replay when `response_publication` is `None`.
- **`ConsensusModuleAgent` timer backend:** Uses `IndexedHeapTimerService` directly (`WheelTimerService` is available in `aeron_cluster::timer` for services/extensions).
- **`ConsensusModuleContext::apply_property_store`:** Reads `aeron.cluster.members`, `aeron.cluster.accept.standby.snapshots`, `aeron.cluster.standby.snapshot.notification.processing.delay`, `aeron.cluster.fail.on.standby.snapshot.replication.error`, `aeron.cluster.close.recovered.sessions.on.start`, `aeron.cluster.member.endpoints`, `aeron.cluster.standby.member.ids`, `aeron.cluster.cycle.threshold`, `aeron.cluster.consensus.module.extension`, `aeron.cluster.snapshot.replication.timeout`, `aeron.cluster.pending.message.capacity`, and `aeron.cluster.require.hostname.endpoints`; use Rust builder methods for all other `ConsensusModuleContext` fields.
