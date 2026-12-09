# Cluster Standby

**Minimum protocol version:** cluster semantics `5.4`, codec schema version `11`
(`StandbySnapshot`), `2` (`BackupQuery.version`), `16` (`BackupQuery.logPosition`),
`10` (`BackupResponse.memberId`).

## 1. Model

A standby node is a **variant of a consensus module node**. It receives a log stream
replayed out of an existing cluster's archive and drives a suite of clustered service
nodes from it. It differs from a consensus module in three ways that define the whole
feature:

1. It does **not** participate in consensus — it never votes, canvasses, nominates, or
   stands for election.
2. It applies **no backpressure** to the main cluster's log. It runs as far behind as it
   likes; a slow standby is invisible to the critical path.
3. It never appends to the cluster log itself. All ingress is replay.

The standby maintains full application state in memory, so failing over is a matter of
seconds rather than a log replay. Data loss is bounded by whatever was in flight at the
moment of failure — replication is asynchronous, never synchronous.

Topology roles:

| Role | Description |
|---|---|
| Warm DR | Replicate the cluster log to another zone/region/DC; seed a fresh cluster from the replicated state. |
| Offload | Run services that are too slow for the critical path (query service, persistent egress). |
| Daisy chain | A standby pulls its log from another standby instead of from the cluster. |
| Snapshot host | Take snapshots with the cluster still running. |
| Node replacement | Transition in place to a full cluster member after a host failure. |

Standby nodes are addressed by `clusterMemberId` from the same id space as the live
cluster. A 3-node cluster with two standbys and one spare assigns `0,1,2` to the cluster
and `3,4,5` to the standbys/spare.

## 2. Component set

| Module | Purpose |
|---|---|
| `ClusterStandby` | The standby agent itself (`ClusterStandby.launch(ctx)`). |
| `TransitionModule` | Supervisor that stops the standby and starts a `ConsensusModule` (`TransitionModule.launch(ctx)`). |
| `PremiumClusterTool` | `ClusterTool` superset with the standby commands. |

`TransitionModule.Context` wraps both child contexts:

```java
final TransitionModule.Context ctx = new TransitionModule.Context()
    .consensusModuleContext(consensusModuleCtx)
    .clusterStandbyContext(standbyCtx);
TransitionModule mod = TransitionModule.launch(ctx);
```

The `ConsensusModule.Context` handed to the transition module must carry the
`clusterMembers` of the cluster the node will join after transition. For node replacement
that is the *existing* cluster's member list; for DR it is the *new* cluster's list.

## 3. Channels

The standby's network surface is seven named channels. Roles are fixed by the reference
implementation, not by the operator.

| Channel | Direction | Carries |
|---|---|---|
| `a` | standby → cluster | `BackupQuery`, and the `ChallengeResponse` for authentication |
| `b` | cluster → standby | `BackupResponse`, `Challenge`, `SessionEvent` |
| `c` | cluster archive → standby | log replay |
| `d` | standby → standby | `BackupQuery` when daisy-chained |
| `e` | standby → standby | `BackupResponse` when daisy-chained |
| `f` | standby → standby | archive control for the standby's own archive |
| `g` | standby archive → standby | log replay between standbys |

Channels `a`/`b` and `d`/`e` are the same request/response pair, differing only in peer.
The endpoint the standby advertises for `b`, `c`, `e`, and `g` is a single
`responseEndpoint`; the cluster and the upstream standby both send back to it.

## 4. Configuration

### 4.1 Standby context

| Property | Context method | Required | Notes |
|---|---|---|---|
| `aeron.cluster.consensus.endpoints` | `clusterConsensusEndpoints(String)` | yes | Comma-separated `host:port` list of the cluster's **consensus** endpoints (channel `a`). A list so cluster faults are survivable. For a daisy-chained node this holds the upstream standby's `standbyConsensusEndpoint` instead. |
| `aeron.cluster.member.id` | `clusterMemberId(int)` | yes | Id from the cluster id space. |
| `aeron.cluster.standby.response.endpoint` | `responseEndpoint(String)` | yes | Channel `b`/`c` return path. **Must use port `0`** unless the three split endpoints below are all set. Host must resolve to a locally bound, cluster-reachable address. |
| `aeron.cluster.standby.consensus.endpoint` | `standbyConsensusEndpoint(String)` | for chaining | Channel `d`. Locally bound, standby-reachable. |
| `aeron.cluster.standby.archive.endpoint` | `standbyArchiveEndpoint(String)` | for chaining | Channel `f`. Must equal this node's `Archive.controlChannel`. |
| `aeron.cluster.standby.catchup.endpoint` | `catchupEndpoint(String)` | fixed-port mode | Overrides `responseEndpoint` for the catchup channel. |
| `aeron.cluster.standby.consensus.response.endpoint` | `clusterConsensusResponseEndpoint(String)` | fixed-port mode | Overrides `responseEndpoint` for consensus responses. |
| `aeron.cluster.standby.archive.response.endpoint` | `clusterArchiveResponseEndpoint(String)` | fixed-port mode | Overrides `responseEndpoint` for archive responses. |
| `aeron.cluster.standby.snapshot.enabled` | `standbySnapshotsEnabled(boolean)` | no | Default `true`. Standby-mode only; ignored after transition. |
| `aeron.cluster.standby.snapshot.notifications.enabled` | `standbySnapshotNotificationsEnabled(boolean)` | no | Default `false`. |
| `aeron.cluster.standby.cycle.threshold` | — | no | Duty-cycle slow threshold. Distinct from `aeron.cluster.cycle.threshold`; using the consensus module property is a bug. |
| `aeron.cluster.standby.dir` | — | no | Standby directory, used by the retention regulator. |
| `aeron.cluster.clock` | — | no | Fully qualified clock class (e.g. `io.aeron.cluster.NanosecondClusterClock`). |

If any of `catchupEndpoint`, `clusterConsensusResponseEndpoint`,
`clusterArchiveResponseEndpoint` is unset it falls back to `responseEndpoint`. The three
cannot share a value — their channel transport configurations differ, so identical values
clash.

The property keys for those three are derived from the method names on the
`aeron.cluster.standby.` prefix and are not printed in the reference documentation; confirm
them against a reference build before shipping.

```properties
aeron.cluster.consensus.endpoints=node-a:20001,node-b:20101,node-c:20201
aeron.cluster.standby.response.endpoint=node-d:0
aeron.cluster.standby.consensus.endpoint=node-d:20301
aeron.cluster.standby.archive.endpoint=node-d:20304
aeron.cluster.member.id=3
```

### 4.2 Cluster-side context

| Property | Context method | Default | Notes |
|---|---|---|---|
| `aeron.cluster.members` | `clusterMembers(String)` | — | Must include every member, including standby ids. |
| `aeron.cluster.accept.standby.snapshots` | `acceptStandbySnapshots(boolean)` | `false` | Must be `true` on every cluster node that may recover from a standby snapshot. |
| `aeron.cluster.standby.snapshot.notification.processing.delay` | `standbySnapshotNotificationProcessingDelayNs(long)` | `0` | Delay before a received notification is recorded in the recording log. |
| `aeron.cluster.member.endpoints` | `memberEndpoints()` | — | Full endpoint list, used to derive per-member archive/consensus channels. |

Setting `acceptStandbySnapshots` allocates a counter of type
`CLUSTER_STANDBY_SNAPSHOT_COUNTER_TYPE_ID` labelled `Cluster standby snapshots received`.

### 4.3 Endpoint tuple layout

`aeron.cluster.members` entries are pipe-separated; each entry is comma-separated:

```
memberId,ingressEndpoint,consensusEndpoint,logEndpoint,catchupEndpoint[,archiveEndpoint[,archiveResponseEndpoint[,egressResponseEndpoint]]]
```

Index: `0` id, `1` ingress, `2` consensus, `3` log, `4` catchup, `5` archive,
`6` archive response, `7` egress response. `clusterConsensusEndpoints` on a standby points
at index `2` of each live member.

Member endpoints must be **host names**, not IP literals, or node replacement cannot work
(§9). Name resolution is pluggable per media driver (DNS, `/etc/hosts`, custom resolver).

## 5. Backup query exchange

The standby discovers cluster configuration — archive endpoints in particular — through a
request/response exchange on the consensus channel. `ClusterBackupAgent` is the reference
of the same shape and its constants are normative for the standby.

### 5.1 `BackupQuery` (id `77`)

| Field | Id | Type | Version |
|---|---|---|---|
| `correlationId` | 1 | int64 | — |
| `responseStreamId` | 2 | int32 | — |
| `version` | 3 | version_t, optional | 2 |
| `logPosition` | 6 | int64, optional | 16 |
| `responseChannel` | 4 | varAscii (uint32 length prefix) | — |
| `encodedCredentials` | 5 | varData (uint32 length prefix) | — |

`logPosition` is `Long.MAX_VALUE` when the caller wants the latest. `version` carries the
protocol semantic version.

### 5.2 `BackupResponse` (id `78`)

| Field | Id | Type | Version |
|---|---|---|---|
| `correlationId` | 1 | int64 | — |
| `logRecordingId` | 2 | int64 | — |
| `logLeadershipTermId` | 3 | int64 | — |
| `logTermBaseLogPosition` | 4 | int64 | — |
| `lastLeadershipTermId` | 5 | int64 | — |
| `lastTermBaseLogPosition` | 6 | int64 | — |
| `commitPositionCounterId` | 7 | int32 | — |
| `leaderMemberId` | 8 | int32 | — |
| `memberId` | 17 | int32 | 10 |
| `snapshots[]` | 9 | group (`blockLength`,`numInGroup` header) | — |
| 　`recordingId` | 10 | int64 | — |
| 　`leadershipTermId` | 11 | int64 | — |
| 　`termBaseLogPosition` | 12 | int64 | — |
| 　`logPosition` | 13 | int64 | — |
| 　`timestamp` | 14 | time_t | — |
| 　`serviceId` | 15 | int32 | — |
| `clusterMembers` | 16 | varAscii | — |

`memberId` is the responder. A response with `memberId == NULL_VALUE` (from an older node)
means "retry against a compatible node". `leaderMemberId` is validated against the
response: a responder whose leader is not acceptable causes the current publication to be
excluded and the query retried.

Snapshots already present locally at the same `logPosition` are skipped; the rest are
queued for retrieval.

### 5.3 Timers

| Property | Default |
|---|---|
| `aeron.cluster.backup.interval` | 1 hour |
| `aeron.cluster.backup.response.timeout` | 5 s |
| `aeron.cluster.backup.progress.timeout` | 10 s |
| `aeron.cluster.backup.cool.down.interval` | 30 s |

A response timeout resets the publication selection. Expiry of the progress timeout raises
`TimeoutException("progress has stalled", WARN)` and moves to the cool-down state. The
retention regulator reuses these and honours their unit suffixes (`ns`, `us`, `ms`, `s`).

### 5.4 Authentication

The cluster node runs an `AuthorisationService` that must accept, under
`MessageHeaderDecoder.SCHEMA_ID` (cluster schema `111`), the template ids `77`
(`BackupQuery`), `79` (`HeartbeatRequest`) and `81` (`StandbySnapshot`) as action ids.
That is exactly `AllowBackupAndStandbyAuthorisationService`, which has been the default
since `1.49.0`.

If the service challenges, the node answers on channel `b` with `ChallengeResponse`
carrying `correlationId`, `clusterSessionId`, and the encoded response:
`credentialsSupplier().onChallenge(encodedChallenge)`. `SessionEvent` with
`ERROR`/`AUTHENTICATION_REJECTED` is terminal; `REDIRECT` means exclude the current
publication and retry.

## 6. State machine

```
SETUP_LOG → STANDBY → (TRANSITIONING) → CONSENSUS
     ↓          ↓
  COOL_DOWN ←──┘
```

- **`SETUP_LOG`** — establish the replay: start the remote archive recording and wait
  until replay has actually started and the archive is recording. Remote archive errors
  are surfaced on the standby, not swallowed. Replay `session-id` is generated with
  `BitUtil.generateRandomisedId()` to avoid standby/standby collisions.
- **`STANDBY`** — poll the log image, apply to services, optionally snapshot.
- **`COOL_DOWN`** — entered on any exception in the main event loop (debounced) so
  resource construction does not spin. Registration failures are converted to exceptions
  so an unresolvable cluster host reaches this state rather than wedging.
- **`CONSENSUS`** — reached only through transition. Terminating if the transition errors.

If `recordingId` is already known at startup the log recording is stopped first, so a
standby restart while its archive stays up does not accumulate recordings.

On transition, sessions are closed; sessions recovered from a snapshot are loaded into the
standby so the service state does not diverge.

## 7. Standby snapshots

- Triggered from the **leader** via the cluster tool (`standby-snapshot`), because the
  instruction must still enter the log.
- Enabled per standby by `standbySnapshotsEnabled`; only the standbys that run the same
  service set should enable it.
- The snapshot is stored on the standby's own archive. A `StandbySnapshot` message (id
  `81`) is then fanned out to cluster members:

| Field | Id | Type |
|---|---|---|
| `correlationId` | 1 | int64 |
| `version` | 2 | int32 |
| `responseStreamId` | 3 | int32 |
| `snapshots[]` | 4 | group |
| 　`recordingId` | 5 | int64 |
| 　`leadershipTermId` | 6 | int64 |
| 　`termBaseLogPosition` | 7 | int64 |
| 　`logPosition` | 8 | int64 |
| 　`timestamp` | 9 | int64 |
| 　`serviceId` | 10 | int32 |
| 　`archiveEndpoint` | 11 | varAscii |
| `responseChannel` | 12 | varAscii |
| `encodedCredentials` | 13 | varData |

- Notification timeout applies **per member**, not to the group, so one unresolvable host
  does not block the rest. Unresolvable members are skipped.
- Receivers buffer the notification and only apply it once the commit position has passed
  the snapshot's log position (otherwise a snapshot ahead of committed state could be
  adopted).
- The notification is recorded as a recording-log entry of type
  `ENTRY_TYPE_STANDBY_SNAPSHOT` (`2`), which serialises an archive endpoint after the
  fixed fields and **requires a non-empty endpoint**. Entry is invalidated like any other
  when superseded.
- On recovery a node picks the newest valid snapshot it knows of — local or standby — and
  replicates it from the standby's archive *before* snapshot load and log replay.
- If a snapshot named by the cluster is missing from the node's archive (manual cleanup),
  the standby terminates with an error.
- On-demand pre-replication: `replicate-standby-snapshot`.

## 8. Tooling

`PremiumClusterTool <dir> <command>` for standby directories:

| Command | Effect |
|---|---|
| `standby-snapshot` | Trigger a snapshot on standbys; must run against the leader. |
| `replicate-standby-snapshot` | Pull a standby snapshot to the cluster ahead of restart. |
| `transition [delay]` | Convert a standby into a consensus module of the new cluster. |
| `transition-as-member <memberId> [delay]` | Convert into member `memberId` of the existing cluster. |
| `reset-standby` | Move the recording log aside to reset a standby. |
| `errors` | Print errors from the transition-module and standby mark files. |
| `describe-transition` | Describe from the correct directories. |

Relevant to all of these: `aeron.cluster.tool.timeout`,
`aeron.cluster.tool.delay`, `aeron.cluster.tool.replay.channel` (default `aeron:ipc`),
`aeron.cluster.tool.replay.stream.id` (default `103`). The tool exits non-zero on error.

`transition` / `transition-as-member` also accept a programmatic `TransitionNode` message
instead of the CLI.

## 9. Node replacement procedure

Assumes `node-b` (id `1`) failed and `node-d` is the standby running a transition module
configured with the existing cluster's member list.

1. Stop the host running `node-b`.
2. If it was leader, wait for a new leader election.
3. Repoint `node-b`'s name at `node-d`'s address in the naming service.
4. `PremiumClusterTool /path/to/cluster/dir transition-as-member 1 60s`.

Step 3 is why member endpoints must be names: `node-d` adopts the failed node's hostname so
every other member's channel configuration stays valid. The 60s is the transition delay.

## 10. Counters

| Counter | Type | Notes |
|---|---|---|
| `aeronsd`-style per-client counters | — | See selector spec. |
| duty-cycle max/breach counters | labels must not collide with standby-agent counters | |
| `Cluster standby snapshots received` | `CLUSTER_STANDBY_SNAPSHOT_COUNTER_TYPE_ID` | cluster side, only when accepting |
| `TRANSITION_MODULE_CONTROL_TOGGLE` | deprecated | still written by samples/transition module |

## 11. Failure semantics

| Condition | Behaviour |
|---|---|
| Exception in standby event loop | `COOL_DOWN`, then retry. |
| Transition error | Terminal; standby shuts down. |
| Local archive disconnect | Fatal. |
| Remote archive disconnect | `WARN`. |
| Replay fails / disconnect from cluster archive | Full remote error propagated. |
| Cluster name unresolvable | Exception, then `COOL_DOWN`. |
| Snapshot named by cluster absent from archive | Terminate with error. |
| Snapshot notification endpoint unreachable | Skipped per member. |
| Unhandled publication in sender queue during catchup | Terminate early; only `NAK`, `SM`, `ERR`, `RTTM`, `RSP_SETUP`, `ATS_SM` are forwarded. |

## 12. Port plan

Already present and to be reused: `BackupQuery` (`77`), `HeartbeatRequest` (`79`) and
`HeartbeatResponse` (`80`) in `crates/aeron-cluster/src/codecs.rs`; the backup query loop in
`src/backup.rs` (`ClusterBackup`); `member.rs` endpoint parsing; the tool binary at
`src/bin/aeron_cluster_tool.rs`.

Missing and required:

1. `crates/aeron-cluster/src/standby/` with a `ClusterStandby` agent, states as an enum with
   the transition graph of §6.
2. `StandbySnapshot` (`81`) and `BackupResponse` (`78`) codecs at schema version `11`, plus
   `ENTRY_TYPE_STANDBY_SNAPSHOT` in the recording log with the non-empty-endpoint invariant.
3. A `TransitionModule` supervisor owning both the standby and consensus module contexts.
4. The standby tool commands of §8 in `src/bin/aeron_cluster_tool.rs`.
5. An `AllowBackupAndStandbyAuthorisationService` equivalent as the default
   `AuthorisationService`.

Constraints:

- Standby must never enter the election state machine.
- Replay and archive clients poll on a slow duty cycle so the remote archive does not
  disconnect them (a fast poll reads as idle and drops the session).
- The response endpoint defaults to an ephemeral port; the three split endpoints exist
  precisely so firewalls can be configured with fixed ports.

## 13. Verification checklist

- [ ] `clusterConsensusEndpoints` resolves to index 2 of each member tuple.
- [ ] `responseEndpoint` wildcard enforced when split endpoints absent.
- [ ] Split endpoints mutually distinct.
- [ ] Standby does not vote; cluster forms leadership with the standby present and absent.
- [ ] Slow standby creates no backpressure on the cluster's log.
- [ ] `BackupQuery` from an older (`memberId == NULL_VALUE`) responder triggers retry.
- [ ] Snapshot notification applied only after commit position passes snapshot position.
- [ ] Notification timeout is per member.
- [ ] `recording.log` rejects `ENTRY_TYPE_STANDBY_SNAPSHOT` without endpoint.
- [ ] Restart with known `recordingId` stops the stale recording.
- [ ] Transition closes all sessions.
- [ ] `transition-as-member` succeeds after the hostname repoint.
- [ ] Ledger of `HDR_TYPE_ATS_SM` forwarding survives — DPDK must not drop it.
