# Data Retention Regulator

Bounds disk consumption in Aeron Cluster and Aeron Archive by regulating how long data
lives. It is a policy engine over archive recordings plus a small executor that applies the
resulting extent instructions.

## 1. Model

Two halves:

1. **Policy tree.** A root `DataRetentionPolicy`. Leaves decide, composites combine. The
   tree is a coherent retention strategy; a leaf alone is a single rule.
2. **Regulator.** Enumerates the archive's recordings, asks the root policy about each, and
   applies what comes back.

For each recording, `evaluate` must answer four questions and encode them in a
`RecordingExtentInstruction`:

| Question | Encoding |
|---|---|
| Does the policy apply? | `null` means no |
| Adjust the start position, i.e. detach segments? | `newStartSegment` |
| Delete segments? | segment deletion set |
| Delete the whole recording? | purge flag |

A `null` leaves the recording untouched.

The regulator then detaches segments, deletes segments, or purges, per instruction. It does
not stop on a bad recording: a failure (e.g. an active replay) is recorded, the loop
continues, and the failed step is retried on the next run.

## 2. `RecordingExtentInstruction`

- `newStartSegment` — the earliest segment to keep. Everything before it is detached.
- The deletion set — segments to remove.
- The purge flag — remove the recording entirely.

`min(a, b)` combines two instructions and must prefer **a non-null `newStartSegment` from
`a` over a null from `b`**. Taking `b`'s null discards `a`'s detach decision and is a known
regression class.

## 3. Backing up

Before any segment deletion or purge the regulator runs the `SegmentFileBackingUpStrategy`
from its `Context`. Default: no backup.

If the strategy throws, or returns `false` to mean "asynchronous, not finished", the
regulator does **not** delete. On the next run, if the policy still says delete, it backs up
again first.

Real strategies ship segments to object storage; because they may take minutes, the archive
control connection must tolerate a long absence — a backup longer than 8 minutes previously
dropped the archive client with "client is closed".

## 4. Dry run

Nothing is deleted; actions are logged. Three entry points, all equivalent:

- system property `aeron.data.retention.dry.run=true`
- `DataRetentionRegulator.Context#dryRunListener`
- `DataRetentionRegulator#executeDryRun(DryRunListener)`

Dry-run output should not compute a new start position earlier than the current one.

## 5. Invocation

### 5.1 Programmatic

```java
final DataRetentionRegulator.Context context = new DataRetentionRegulator.Context()
    .archiveDir(archiveDir)
    .rootPolicy(policy);

try (DataRetentionRegulator regulator = new DataRetentionRegulator(context))
{
    boolean ok = regulator.execute();
}
```

`execute()` returns `false` when backing up was incomplete or an archive operation failed, so
the caller can retry.

`Context`:

- `archiveContext` defaults to `null`; it is built in `conclude()` from the archive's mark
  file using `archiveDirName`, so the archive's own control channels are used.
- there is no `aeronDirectoryName`; it comes from the mark file.
- it does not extend `CommonContext`.
- `rootPolicy(DataRetentionPolicy)`.
- `dryRunListener(DryRunListener)`.
- `SegmentFileBackingUpStrategy` strategy.

### 5.2 CLI

```java
java \
    --add-opens java.base/jdk.internal.misc=ALL-UNNAMED \
    -Daeron.archive.dir=/path/to/archive/dir \
    -jar /path/to/aeron-data-retention-regulator-all.jar \
    a.properties b.properties
```

Precedence, highest first: system properties (`-D…`), then later property files, then
earlier property files. `b.properties` beats `a.properties`; `-Dfoo.bar=baz` beats both.

Automatic retry when `aeron.data.retention.execute.timeout` is a positive duration: retry
every `aeron.data.retention.execute.retry.period` (default `10 s`) until success or timeout.
Both accept `ns`, `us`, `ms`, `s`. Default timeout `0` means no retry.

Backing-up strategy class comes from `aeron.data.retention.backing.up.strategy`, which must
name a no-arg-constructible `SegmentFileBackingUpStrategy`.

The archive control response stream id defaults to `20240712` (was `20`; `20` collides with
other archives' clients).

## 6. Property namespaces

```
aeron.data.retention.root.policy=<name>
aeron.data.retention.policies.<name>.class=<implementation class>
aeron.data.retention.policies.<name>.<param>=<value>
```

Composite policies reference children by name:

```
aeron.data.retention.policies.<name>.inner.policies=a,b
aeron.data.retention.policies.<name>.inner.policy=a
```

`<name>` is arbitrary; the root name binds the tree.

## 7. Policies

### 7.1 `RetainEnoughDataForRecoveryPolicy`

Keeps the last N snapshots plus the log following the **earliest** kept snapshot, so a node
can recover.

- Detaches and deletes log segments before the earliest kept snapshot.
- Deletes now-unneeded snapshot recordings.
- Considers only valid snapshots.
- Until `recording.log` is readable it claims all data of all recordings, so no sibling
  policy deletes the log by accident.
- With `standbyDirName` and `clusterId` set it assumes a `TransitionModule` and chooses
  snapshots from whichever `recording.log` is active: the consensus module's in `CONSENSUS`
  state, the standby's in `STANDBY` state.
- Against a bare `ClusterStandby` set `clusterDirName` (or `cluster.dir`) to the standby
  directory instead.
- `clusterId`, `clusterDirName`, `standbyDirName` fall back to `aeron.cluster.id`,
  `aeron.cluster.dir`, `aeron.cluster.standby.dir`.

| Parameter | Meaning |
|---|---|
| `snapshot.count` | snapshots to keep |
| `include.standby.snapshots` | include standby-sourced snapshots in the count |
| `cluster.dir` | consensus module directory |
| `standby.dir` | standby directory (TransitionModule case) |
| `cluster.id` | cluster id |

```properties
aeron.data.retention.root.policy=myPolicy
aeron.data.retention.policies.myPolicy.class=…RetainEnoughDataForRecoveryPolicy
aeron.data.retention.policies.myPolicy.snapshot.count=5
aeron.data.retention.policies.myPolicy.include.standby.snapshots=true
aeron.data.retention.policies.myPolicy.cluster.dir=/path/to/consensus
aeron.data.retention.policies.myPolicy.standby.dir=/path/to/standby
aeron.data.retention.policies.myPolicy.cluster.id=1
```

### 7.2 `RetainLengthPolicy`

Keeps at least the trailing N bytes per recording; detaches and deletes segments before the
window.

```properties
aeron.data.retention.policies.myPolicy.class=…RetainLengthPolicy
aeron.data.retention.policies.myPolicy.length=10g
```

`length` accepts unit suffixes (`10g`).

### 7.3 `MatchingStreamsPolicy`

Applies an inner policy to recordings matching a channel URI predicate and/or stream id.

- Either predicate alone suffices; both means both must match.
- Properties: `original.channel.fragment` is a **regular expression** matched against part of
  the original channel URI; `stream.id` matches the stream id; `inner.policy` names the
  child.
- URI fragments need shell/Java escaping: `alias\=foo(\\||$)` matches `alias=foo` at a `|`
  or end.

```properties
aeron.data.retention.policies.myPolicy.class=…MatchingStreamsPolicy
aeron.data.retention.policies.myPolicy.original.channel.fragment=alias\=foo(\\||$)
aeron.data.retention.policies.myPolicy.stream.id=1
aeron.data.retention.policies.myPolicy.inner.policy=myInnerPolicy
aeron.data.retention.policies.myInnerPolicy.class=…RetainLengthPolicy
aeron.data.retention.policies.myInnerPolicy.length=10g
```

Non-matching recordings get `null`.

### 7.4 `MatchingRecordingLogPolicy`

Applies an inner policy to the consensus module's **log** recording.

- Same `recording.log` unreadable rule as §7.1: claim everything.
- Same `TransitionModule` / `CONSENSUS` / `STANDBY` selection; the two recordings are
  normally identical.
- Same directory fallbacks; set `cluster.dir` to the standby directory for a bare standby.
- Must **propagate its evaluation context to the inner policy** — a leaf such as
  `DeleteSegmentsAfterPeriodPolicy` needs `epochClock` and fails without it.

Properties: `cluster.dir`, `standby.dir`, `cluster.id`, `inner.policy`.

### 7.5 `RetainMaxOfPolicy`

Combines children by keeping the maximum each asks for — the safe way to say "5 snapshots
**and** 10 GB per recording" without one rule truncating the other. `inner.policies` is a
comma list.

### 7.6 `RetainMinOfPolicy`

Combines children by keeping the minimum. Less safe than max; useful when the tightest bound
wins deliberately.

### 7.7 `DeleteRecordingsAfterPeriodPolicy`

Deletes recordings that **stopped** at least the retention period ago. Unlike the retain
policies it expresses no retention, so it never stops a sibling deleting earlier.

Properties: `period`, `period.unit` (`DAYS`, `HOURS`, `MINUTES`, `SECONDS`, …).

Must measure from the **stop** timestamp, not the start. Measuring from start deleted active
recordings' data prematurely.

### 7.8 `DeleteSegmentsAfterPeriodPolicy`

Scans segments from the recording start and detaches plus deletes those not modified within
the retention period, stopping at the first segment modified inside it.

Properties: `period`, `period.unit`, `retention.mode`.

| Mode | Coverage |
|---|---|
| `NO_RETENTION` (default) | Covers a recording only when it has segments due for deletion. |
| `RETENTION_UNTIL_DELETION` | Covers every recording; proposes a start from the earliest segment modified inside the period, or the most recent segment if none was. |

`RETENTION_UNTIL_DELETION` is what makes the policy composable under `RetainMaxOfPolicy`:
without it, a sibling that reports "nothing to keep" lets the max collapse.

Partial (incomplete) segment files are not detached once "expired".

### 7.9 `CascadePolicy`

Tries children in order and applies the first that **covers** the recording, i.e. that has
an opinion on its extent. `inner.policies` is a comma list.

Typical use: delete stopped recordings after 10 days, but keep 10 GB of each until then —
cascade `DeleteRecordingsAfterPeriodPolicy` then `RetainLengthPolicy`.

## 8. Recording metadata

Policies receive recording metadata: channel URI, stream id, start position, and
`maxRecordedPosition` / `startTimestamp` / `stopTimestamp`.

Correctness rules learned from a regression where metadata was mispopulated:

- `maxRecordedPosition` correct for stopped recordings and `-1` for active ones;
- `startTimestamp` is the start time, not `maxRecordedPosition`;
- `stopTimestamp` is the stop time, not `startTimestamp`.

Getting these wrong makes `RetainLengthPolicy` keep all active recordings,
`DeleteSegmentsAfterPeriodPolicy` delete nothing from active recordings, and the
delete-after-period policy compute the period from the wrong end (and fail outright on
active recordings).

`SegmentFileBoundary` and `RecordingMetadata` must be publicly constructible so downstream
tests can build policy trees without heavy mocking.

## 9. Port plan

`crates/aeron-archive/src/retention/`:

```rust
trait DataRetentionPolicy {
    fn evaluate(&self, ctx: &EvalContext, meta: &RecordingMetadata)
        -> Result<Option<RecordingExtentInstruction>, RetentionError>;
}

struct RecordingExtentInstruction {
    new_start_segment: Option<SegmentBoundary>,
    delete_segments: BTreeSet<SegmentBoundary>,
    purge: bool,
}
```

- `min` follows §2 exactly, with a unit test for `(Some, None)`.
- Executor walks `Catalog` recordings in id order; per-recording failures are collected and
  the walk continues.
- Backing up is a trait object returning `BackupOutcome::{Done, Pending, Failed}`; only
  `Done` permits deletion.
- `execute() -> Result<bool, _>`; retry loop driven by the two timeout properties.
- Property parsing with the namespace of §6, deep-merged in precedence order.
- `TransitionModule` awareness: read the active `recording.log`, `CONSENSUS` vs `STANDBY`.
- Dry run via a listener; no mutations.

Reuse `catalog.rs` for recording enumeration, `mark_file.rs` for control channel discovery,
and the existing archive client for segment detach/delete/purge.

## 10. Verification checklist

- [ ] Policy applies → instruction; does not apply → `null` and untouched recording.
- [ ] `min` keeps `a`'s `newStartSegment` when `b`'s is null.
- [ ] Unreadable `recording.log` → retain all data.
- [ ] `MatchingRecordingLogPolicy` propagates the evaluation context.
- [ ] `DeleteSegmentsAfterPeriodPolicy` mode changes coverage as specified.
- [ ] `RetainMaxOfPolicy` really keeps the union.
- [ ] `CascadePolicy` takes the first covering child.
- [ ] Backing up `false`/throw blocks deletion; next run retries the backup.
- [ ] Backup longer than 8 minutes does not drop the archive client.
- [ ] `execute()` returns `false` on any failure.
- [ ] CLI precedence: system property > later file > earlier file.
- [ ] Retry honours `execute.timeout` and `execute.retry.period` with unit suffixes.
- [ ] Active recording has `maxRecordedPosition = -1`.
- [ ] Dry run mutates nothing.
- [ ] Bare `ClusterStandby` works with `cluster.dir` set to the standby directory.
- [ ] Partial expired segments left attached.
- [ ] Control response stream id `20240712`.
