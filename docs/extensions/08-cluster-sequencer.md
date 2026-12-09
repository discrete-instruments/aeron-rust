# Cluster Sequencer

**Status:** the largest item in this catalogue and the one everything else in the enterprise
stack sits on. It is not a transport feature — it is a *platform* built on top of the cluster
in this repository, and it uses an extension seam that already exists in the open baseline.

**Minimum protocol version:** extension seam (`ConsensusModuleExtension`,
`ConsensusControlState`, `ConsensusModuleControl`), cluster schema `111` with foreign-schema
tolerance in `EgressPoller`, event code type `SEQUENCER(4)`, counters `500..=570`.

## 1. Model

A single, strongly consistent, totally ordered replicated log that **many independently
deployed state-machine applications attach to**. The log is the product. Applications are
not part of the cluster's topology and are not clustered services.

Guarantees the design claims, and how each is realised:

| Property | Mechanism |
|---|---|
| Total order over all input | One log; every input is an entry, sequenced by the cluster |
| Exactly-once delivery to applications | Per-message identity plus a dedup cache whose state is *inside* snapshots |
| Durability | An input is **accepted** only once the entry has been copied to a majority of cluster nodes |
| Survivors are never behind | Majority rule: only one group can hold a majority, so survivors are current by construction and need no arbitration |
| Consistency under degraded links | Writes wait for whichever of the other two nodes answers first, not a designated partner |
| Deterministic recovery | Replay the same code path from a periodic checkpoint — no separate recovery mode |
| Deterministic time | Timers fire on the cluster's log-derived clock, identically on every node and on replay |
| Availability during faults | Active/active service pairs race to write, fastest wins, so a GC pause or scheduler hiccup on one does not stall the service |
| Safe version rollout | Canary SMRs consume live data; rolling upgrades for applications and infrastructure |
| Latency | Published target: sub-100 µs RTT at p99.9 |

Threat model boundary: node, host, rack, and zone failure are absorbed. Region failure is a
disaster-recovery event, handled by Cluster Standby (§01 of this folder) rather than by this
component.

## 2. Position relative to Cluster

Reused unchanged: raft consensus and leader election, the replicated log, ingress sessions,
egress, back-pressure, flow control, snapshot recording machinery, and timers.

Added by this component:

- the **Consensus Module extension** implementation that sequences application traffic;
- a **Snapshot Service** and a **Replay Service**;
- an application-side SDK and a class of off-cluster stateless **frontends**;
- an **exactly-once** delivery protocol and its dedup state;
- **linearizable read** confirmation;
- a distinct **schema** and event code space.

Hard invariant: an extension and clustered services are mutually exclusive.
`ConsensusModule.onCreate` throws `"service count must be zero when ConsensusModuleExtension
is enabled"` and `"zero services are only supported when ConsensusModuleExtension is
enabled"`. A Sequencer node is a consensus module with `serviceCount = 0` and an extension.

## 3. The extension seam

### 3.1 Registration

```
aeron.cluster.consensus.module.extension = <fully qualified class name>
```

Instantiated reflectively with a no-arg constructor via
`ConsensusModule.Configuration.newConsensusModuleExtension()`; also settable through
`ConsensusModule.Context.consensusModuleExtension(supplier)` and readable through the
getter of the same name. The interface is `@InternalApi` and extends `AutoCloseable`; the
consensus module closes it in teardown.

### 3.2 Callbacks

| Callback | When | Contract |
|---|---|---|
| `onStart(ConsensusModuleControl cmc, Image snapshotImage)` | Once at startup | `snapshotImage` is the previous snapshot (null when none) — load state from it. On a fresh start the module calls `onStart(this, null)`. |
| `doWork(long nowNs)` | Every duty cycle | Return 0 for "no work" to feed the idle strategy. Throw `AgentTerminationException` to shut down. |
| `slowTickWork(long nowNs)` | Low frequency | Same contract as `doWork`. |
| `consensusWork(long nowNs)` | Only when no election is in progress | Same contract; sequencing work belongs here so elections stay clean. |
| `onElectionComplete(ConsensusControlState state)` | Election complete, new term publication added | Follower gets a state without a publication. |
| `onNewLeadershipTerm(ConsensusControlState state)` | New term, control state changed | |
| `onPrepareForNewLeadership()` | Before an election, new term | Quiesce term-scoped work. |
| `onSessionOpened(long clusterSessionId)` | Session opened | Ids are unique and never reused. |
| `onSessionClosed(long clusterSessionId, CloseReason reason)` | Session closed | Release per-session state. |
| `onIngressExtensionMessage(blockLength, templateId, schemaId, actingVersion, buffer, offset, length, header)` | Ingress arrived | Returns `ControlledFragmentHandler.Action` for stream position. `offset`/`length` cover the **header-inclusive** frame. |
| `onLogExtensionMessage(blockLength, templateId, schemaId, actingVersion, buffer, offset, length, header)` | Committed log entry, follower or recovery | Same, except the module **strips the 8-byte message header** before the call: `offset += ENCODED_LENGTH`, `length -= ENCODED_LENGTH`. |
| `onTakeSnapshot(ExclusivePublication snapshotPublication)` | During a cluster snapshot | Append extension state to the publication. Back-pressure is normal; idle and retry. |
| `close()` | Teardown | |

**No reentrant Aeron client calls** inside the ingress and log callbacks — undefined
behaviour. Use the callbacks' `doWork` decomposition instead.

### 3.3 Snapshot composition

The consensus module owns the snapshot recording. It creates an exclusive publication on
`snapshotChannel`/`snapshotStreamId`, starts a local archive recording of it, waits for the
recording counter, writes its **own** `snapshotState(publication, leadershipTermId,
termBaseLogPosition, logPosition)`, then calls `onTakeSnapshot(publication)` so the
extension appends its state into the same recording, and finally
`awaitRecordingComplete(recordingId, publication.position(), …)`.

A snapshot is therefore `[cluster state][extension state]` in one recording with one
`recordingId`, appended to the recording log against the same log position. Extension state
must be self-delimiting and version-tagged, because its own `onStart` reads it back.

### 3.4 Control surface

`ConsensusModuleControl`: `memberId()`, `time()` (cluster time, per `timeUnit()`),
`timeUnit()`, `idleStrategy()`, `context()`, `aeron()`, `archive()`,
`authorisationService()`, `getClientSession(long)` → `ClusterClientSession`, `closeClusterSession(long)`,
`commitPositionCounterId()`, `clusterId()`, `clusterMember()`.

`ClusterClientSession` exposes `id()`, `isOpen()`, and `timeOfLastActivityNs()` (get/set).

`ConsensusControlState`: `isLeader()` (true iff there is a log publication),
`logPublication()` (null on a follower), `logRecordingId()`, `leadershipTermId()`,
`leaderLogSubscription()` (null on a follower; on a leader an image joined at the election
log position).

The extension appends to the log **through the log publication** in the control state. It
does not own the log itself.

## 4. Schema separation

Sequencer traffic uses its own schema id, never the cluster's `111`.

Four places the two mix, each already handled in the baseline:

1. **Ingress dispatch.** `ConsensusModuleAgent.onExtensionMessage` routes a frame to
   `onIngressExtensionMessage`. With no extension registered it records
   `"expected schemaId=111, actual=<n>"` and continues.
2. **Egress.** `EgressPoller.onFragment` returns `Action.CONTINUE` for any schema that is not
   `111` — comment: `// skip unknown schemas`. An application egress stream carries cluster
   frames and application frames interleaved and must skip the foreign ones.
3. **Log replay.** `onReplayExtensionMessage` takes every non-`111` frame and calls
   `onLogExtensionMessage` with the header stripped. With no extension it throws.
4. **Backup.** `ClusterBackupAgent.onFragment` currently **throws** on a non-`111` frame —
   worth confirming, since a Sequencer cluster is also expected to be backup-capable.

Sequence entries carry their own header, the equivalent of `SessionMessageHeader` but with
sequence identity. The baseline's `SessionMessageHeader` is only
`{leadershipTermId, clusterSessionId, timestamp}`, so message id and sequence index are
extension fields — nothing in the open schema carries them.

## 5. Sequence identity

Three distinct identities, each with its own monotonic counter:

| Identity | Counter | Meaning |
|---|---|---|
| **Sequence index** | `500 SEQUENCER_INDEX` | Position in the total order, assigned by the leader on append. This is the log's linearisation point. |
| **Message id** | `502 SEQUENCER_SESSION_GREATEST_MESSAGE_ID` | Per-session monotonic id, so a consumer can detect a missing message and a resend can be de-duplicated. |
| **Greatest committed message id** | `526 SEQUENCER_APPLICATION_GREATEST_COMMITTED_MESSAGE_ID` | Highest message id the Sequencer has told the application is committed. |

Supporting counters: `503 SEQUENCER_SESSION_MESSAGES` (count in session),
`504 SEQUENCER_SESSION_GREATEST_MESSAGE_TIMESTAMP` (arrival time of that message),
`501 SEQUENCER_GROUP_HWM` (high-water mark across all sessions of the application group),
`507 SEQUENCER_APPLICATION_SEQUENCE_INDEX` (index the application has reached).

Ordering rules that follow:

- The leader assigns the sequence index at append. The index is final only when the entry
  commits; consumers see the committed prefix.
- Per-session message ids are contiguous; a gap is a detectable loss, not a silent hole.
- `greatest_committed_message_id` advances only on commit, so an application that serves at
  or below it serves only committed state.
- Group HWM is the bound used to decide how far a group of sessions may be served.

## 6. Exactly-once

Every request carries `(clientId, correlationId)` as its idempotency key.

- The state machine caches responses keyed by that pair.
- A retry inside the cache window re-emits the cached response instead of re-applying.
- **The dedup cache is part of the snapshot**, so a retry that crosses a crash or a failover
  still gets the original answer rather than a double application.

Consequences the implementer must hold to:

- A synthetic id (sequence index alone) is not sufficient as a dedup key; it changes on
  re-submission.
- Eviction must be bounded and the bound must be part of the snapshot, otherwise the cache
  grows without limit across generations.
- Cache entries must be captured at the log position of their response, so replay
  reconstructs them deterministically.
- Ids are per client session; a session's ids are never reused after close.

## 7. Linearizable reads

Reads never enter the log. They are served by off-cluster frontends, which must not serve
stale local state from a node that merely believes it is leader.

The rule is etcd's ReadIndex rule, implemented as `LinearizableSequenceIndexTask` (a public
task type, so applications queue rather than build it):

1. A reader needs confirmation is **submitted** (`ingress.submit(task)`).
2. The task completes only after a **quorum has confirmed leadership after the request
   arrived** — not before it, which is what makes it a linearisation point.
3. Non-negative completion value is a committed index proven current: serve reads at or
   below it.
4. Negative completion value is a decline (election, partition, term change).

Frontend protocol around it:

- Readers are parked in batches, one slot each, with `required` set to the confirmed index
  minus one (the gate).
- Serving is gated on the consumed sequence index reaching `required` and then
  `lastReadSequenceIndex >= required`.
- On decline, re-park the whole batch onto a **fresh generation**, whose own confirmation
  covers them.
- Count declines. A sustained decline rate is a leadership-stability signal.

Frontends are stateless and restartable; that is why the read path does not need to be in the
log, and why the batched pump stays small.

## 8. Snapshot Service

A separate service, addressed by its own sessions, that owns snapshot persistence. Verbs,
each with its own operation counters:

| Verb | Total | Active | Errors |
|---|---|---|---|
| store | 561 | 538 | 552 |
| load | 562 | 539 | 553 |
| list | 563 | 566 | 554 |
| find-latest | 564 | 567 | — |
| describe | 569 | 568 | 570 |
| admin — delete / invalidate / revalidate | 565 | 550 | 555 |
| replicate | — | 540 | — |

Also tracked: active sessions (`549`), queued-but-not-started operations across all sessions
(`551`), and storage-module errors surfaced to the service (`556`). Service state (`544`) and
agent max cycle time / threshold breaches (`547`, `548`).

Semantics:

- Snapshots are stored against a **sequence index** and a log position — a snapshot names the
  point it is of, not just "latest".
- `find-latest` resolves the newest valid snapshot for a given claim; `describe` returns
  metadata without loading; `list` enumerates.
- `invalidate` and `revalidate` are admin inverses; `delete` removes.
- Persistence goes through a pluggable **storage module** — its errors surface as `556`, and
  terminal per-verb failures as the corresponding error counters.
- Replication moves snapshots between nodes for catch-up; active replications are counted.

Application-side view: `515` load duration (ms), `516` store duration (ms), `517` take-snapshot
failures, `518` take-snapshot count, `557` last stored sequence index, `558` last loaded
sequence index, `560` load failures observed by the application, and `559` activity state:

| Value | State |
|---|---|
| 0 | idle |
| 1 | storing |
| 2 | loading |

## 9. Replay Service

Serves log ranges to applications and to catch-up consumers, from a term-indexed cache.

- `520`/`521` replay index **minimum** sequence index and log position.
- `522`/`523` replay index **maximum** sequence index and log position.
- `524`/`525` replay index **initial** sequence index and log position.
- `542` sequence index the log replay client has read.
- `537` replay job id; `531` active replay sessions; `543` service state.
- `535` terms indexed by the cache; `536` total terms known to the cache. The gap between
  them is the indexing backlog.
- Agent max cycle time and threshold breaches: `545`, `546`.

Initial versus minimum matters: a replay starts at *initial* and is bounded below by
*minimum*, so a client can be handed a start point without having to reason about trim.

## 10. Timers

Deterministic timers, with the timer correlation id doubling as the event's identity — a
lease id in the worked example.

Built on the baseline `TimerService`:

| Member | Contract |
|---|---|
| `scheduleTimerForCorrelationId(correlationId, deadline)` | Arm/replace a timer. |
| `cancelTimerByCorrelationId(correlationId)` | Disarm; returns whether it existed. |
| `poll(now)` | Dispatch expired timers to the `TimerHandler`; capped at `POLL_LIMIT = 20` per poll; stops early if the handler returns `false`, which means "keep it armed". |
| `snapshot(TimerSnapshotTaker)` | Serialise all non-expired timers as `(correlationId, deadline)`. |
| `currentTime(now)` | Set cluster time from the cluster, for implementations that need it. |

Time comes from the cluster, not the wall clock, so expiry lands at the same log position on
every node and on replay. Deadlines are the cluster clock's epoch plus a TTL, so overflow at
large TTLs must clamp to "never" rather than wrap negative and fire immediately.

`PriorityHeapTimerService` and `WheelTimerService` are both available.

## 11. Availability modes and operations

- **Active/active** — redundant service instances read the same log and compete to write;
  the fastest wins, so a stall on one is invisible. Requires the exactly-once protocol of §6
  or the losers' writes double-apply.
- **Active/passive** — a second instance consumes without writing.
- **Canary SMRs** — a new version consumes live data without writing, then is promoted.
- **Rolling upgrades** — of applications and of the cluster itself.
- Deployment is cloud-native and multicast-free; dedicated hardware is also supported.

## 12. Counters

All in `AeronCounters`. Ids `506`, `527..=530`, `532..=534` are unused and must stay
unassigned.

| Id | Constant | Note |
|---|---|---|
| 500 | `SEQUENCER_INDEX` | sequence index |
| 501 | `SEQUENCER_GROUP_HWM` | group high-water mark |
| 502 | `SEQUENCER_SESSION_GREATEST_MESSAGE_ID` | per session |
| 503 | `SEQUENCER_SESSION_MESSAGES` | per session |
| 504 | `SEQUENCER_SESSION_GREATEST_MESSAGE_TIMESTAMP` | per session |
| 505 | `SEQUENCER_CLIENT_SNAPSHOT_ID` | next snapshot id |
| 507 | `SEQUENCER_APPLICATION_SEQUENCE_INDEX` | |
| 508 | `SEQUENCER_APPLICATION_STATE` | |
| 509 | `SEQUENCER_APPLICATION_ERROR_COUNT` | |
| 510 | `SEQUENCER_APPLICATION_MAX_SERVICE_TIME` | |
| 511 | `SEQUENCER_APPLICATION_SERVICE_TIME_THRESHOLD_EXCEEDED_COUNT` | |
| 512 | `SEQUENCER_APPLICATION_INTERVAL_SERVICE_TIME` | last interval total |
| 513 | `SEQUENCER_APPLICATION_INTERVAL_MAX_SERVICE_TIME` | last interval max |
| 514 | `SEQUENCER_APPLICATION_INTERVAL_TOTAL_INVOCATIONS` | last interval |
| 515 | `SEQUENCER_APPLICATION_SNAPSHOT_LOAD_TIME` | ms |
| 516 | `SEQUENCER_APPLICATION_SNAPSHOT_STORE_TIME` | ms |
| 517 | `SEQUENCER_APPLICATION_TAKE_SNAPSHOT_FAILURES` | |
| 518 | `SEQUENCER_APPLICATION_TAKE_SNAPSHOT_COUNT` | |
| 519 | `SEQUENCER_APPLICATION_SESSION_ID` | app's session with the sequencer |
| 520–525 | `SEQUENCER_REPLAY_INDEX_{MIN,MAX,INITIAL}_{SEQUENCE_INDEX,SEQUENCE_LOG_POSITION}` | |
| 526 | `SEQUENCER_APPLICATION_GREATEST_COMMITTED_MESSAGE_ID` | |
| 531 | `SEQUENCER_REPLAY_SERVICE_SESSION_COUNT` | |
| 535 | `SEQUENCER_REPLAY_SERVICE_INDEXED_TERM_COUNT` | |
| 536 | `SEQUENCER_REPLAY_SERVICE_TOTAL_TERM_COUNT` | |
| 537 | `SEQUENCER_REPLAY_SERVICE_REPLAY_JOB` | |
| 538–544 | `SEQUENCER_SNAPSHOT_SERVICE_*` / `SEQUENCER_REPLAY_SERVICE_STATE` | see §8/§9 |
| 545–548 | replay/snapshot service max cycle time and threshold breaches | |
| 549–556 | snapshot service sessions, admin, queue, per-verb errors, storage errors | §8 |
| 557–560 | app snapshot last stored/loaded index, activity state, load errors | §8 |
| 561–570 | snapshot service operation totals and describe active/total/errors | §8 |

Logging: `EventCodeType.SEQUENCER(4)`, `get(4)` → `SEQUENCER`. A `SequencerEventCode` enum
would carry its own dense id space from 1, following `ClusterEventCode`'s pattern
(`EVENT_CODE_TYPE = SEQUENCER.getTypeCode()`, uniqueness-checked at class init).

## 13. Port plan

New crate `crates/aeron-sequencer`, plus one change in `aeron-cluster`:

1. `ConsensusModuleExtension` as a Rust trait in `aeron-cluster`, with `ConsensusModuleControl`,
   `ConsensusControlState`, `ClusterClientSession`, and the router in the consensus module
   agent that dispatches non-`111` schemas. Enforce the `serviceCount == 0` invariant both
   ways. Snapshot composition per §3.3. Keep the ingress/log offset asymmetry.
2. `EgressPoller` skip for foreign schemas.
3. Sequencer schema + codecs: session-open with `clientId`/`correlationId`, message entries
   with message id, and the sequence-entry header carrying sequence index.
4. `sequencer` (extension) with sequence assignment, group HWM, dedup, commit tracking.
5. `snapshot-service` and `replay-service` crates with the verb sets, storage-module trait,
   and operation counters.
6. `LinearizableSequenceIndexTask` in the client crate.
7. Client SDK, canary and active/active modes.

Crate layout:

```
crates/aeron-sequencer/src/lib.rs        extension, sequencing, dedup, commit tracking
crates/aeron-sequencer/src/snapshot/     snapshot service, storage module trait
crates/aeron-sequencer/src/replay/       replay service, term cache, replay index
crates/aeron-sequencer/src/client/       task type, dedup key, app SDK
```

Ordering: after Cluster (ingress, egress, snapshots, timers) is solid; independent of ATS,
DPDK, EF_VI, VMA, Insights, and the mapper. Standby (§01) and the retention regulator (§07)
should land first, since the snapshot service stores snapshots that both consume.

## 14. Open questions

Not pinned down by public material — resolve against a reference build before implementing:

- The Sequencer schema id and the full wire layout of sequence entries and session opens.
- Dedup cache eviction policy and its bound; what exactly is snapshotted (whole cache or a
  watermark).
- Frontend ↔ Sequencer contract: how a frontend submits a task, how it parks readers, how
  serving is handed back.
- Storage module interface (put/get/list/delete signatures, integrity, error taxonomy that
  maps to counters 552–556).
- Configuration keys for both services; only the cluster-side
  `aeron.cluster.consensus.module.extension` is known.
- Whether `ClusterBackupAgent` should skip foreign schemas (it throws today).
- How `applicationState` (`508`) is encoded and which transitions are legal.

## 15. Verification checklist

- [ ] Extension and clustered services are mutually exclusive in both directions.
- [ ] `onLogExtensionMessage` receives the buffer *after* the 8-byte header, with matching
      shrunk length; `onIngressExtensionMessage` receives it header-inclusive.
- [ ] Snapshot recording is `[cluster state][extension state]` in one `recordingId` at one
      log position, with the extension appended after `snapshotState`.
- [ ] `onStart` receives the snapshot `Image` on recovery and `null` on a fresh start.
- [ ] `consensusWork` is not called during an election.
- [ ] Log append goes through `ConsensusControlState.logPublication()`; followers have none.
- [ ] Non-`111` frames reach the extension on ingress and replay; `EgressPoller` skips them.
- [ ] Sequence index is assigned at append and only advances consumers after commit.
- [ ] Message ids are contiguous per session; a gap is detectable.
- [ ] Retry of `(clientId, correlationId)` returns the cached response, including across a
      crash and across a failover.
- [ ] Dedup cache survives snapshot load and is bounded.
- [ ] Linearizable read completes only after a quorum confirms leadership *after* arrival.
- [ ] A decline re-parks the batch on a fresh generation and increments the decline count.
- [ ] Reads are served only at or below the confirmed index minus one.
- [ ] Timer expiry lands at the same log position on replay; deadlines clamp instead of
      wrapping; `poll` stops at `POLL_LIMIT` and honours `false`.
- [ ] Snapshot `find-latest` returns by claim, not by wall clock.
- [ ] `invalidate` then `revalidate` restores validity.
- [ ] Replay is bounded below by minimum and starts at initial.
- [ ] Ids 506, 527–530, 532–534 remain unused.
- [ ] `EventCodeType.get(4)` yields `SEQUENCER`; `SequencerEventCode` ids are dense from 1
      and uniqueness-checked.
- [ ] Active/active pair: a stalled writer cannot double-apply.
- [ ] A canary consumer reads live data without writing.
