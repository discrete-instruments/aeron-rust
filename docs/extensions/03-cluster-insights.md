# Cluster Insights

Insights turns the internals of a running stack into accessible, interpreted data. Three
delivery surfaces:

1. **Prometheus exporters** — pull the data into a monitoring system.
2. **Sample dashboard** — a worked interpretation of that data.
3. **CLI** — deeper analysis of data that is not numeric or not a time series (error logs,
   configuration, directory contents).

Insights reads the **on-disk control files** the components already maintain: the CnC file
in the media driver directory, and the archive and cluster data directories plus their mark
files. Nothing is instrumented into the components.

Counters, `AeronStat`, error logs, `describe-file`, and log-buffer metadata are the raw
substrate; the whole feature is a reader.

## 1. Observable property files

Every monitored component is described by a properties file. Sources are supplied as a
comma-delimited list on `aeron.observable.sources`. An entry may be a file or a directory;
a directory is scanned **non-recursively** for `*.properties`.

```bash
-Daeron.observable.sources=/aeron/config/
-Daeron.observable.sources=/aeron/config/driver.properties,/aeron/config/archive.properties,/aeron/config/cluster.properties
```

Schemas:

| type | Keys |
|---|---|
| `driver` | `directory` (Aeron directory) |
| `archive` | `id` (archive instance id), `directory` (archive mark-file directory) |
| `cluster` | `id` (cluster instance id), `archiveId` (the cluster's archive id), `directory` (cluster mark-file directory) |

Example archive file:

```properties
type=archive
version=0
directory=/aeron/data/archive
id=1
```

`version` carries a schema version. The monitoring target (OS) is modelled as
`type=driver`.

## 2. HTTP exporter

`insights-prometheus-exporter-http-server.jar`, a server alongside each node that
Prometheus scrapes directly. The common choice; needs no extra infrastructure.

| Property | Default | Notes |
|---|---|---|
| `aeron.observable.sources` | — | Mandatory. |
| `aeron.insights.exporter.listen.host` | `localhost` | Bind interface. |
| `aeron.insights.exporter.listen.port` | `8080` | Bind port. |
| `aeron.insights.exporter.counters.custom` | `custom-counters.csv` | Custom counter file. |

```bash
java -Daeron.observable.sources=/aeron/config/ \
    -Daeron.insights.exporter.listen.host=${HOSTNAME} \
    -Daeron.insights.exporter.counters.custom=/aeron/config/example-counters.csv \
    -jar /aeron/libs/insights-prometheus-exporter-http-server.jar
```

## 3. Push exporter

`insights-prometheus-exporter-push-client.jar`, a push client to a Prometheus Push Gateway
scraped centrally. Preferable when security rules forbid a listening server on production
hosts.

| Property | Default | Notes |
|---|---|---|
| `aeron.observable.sources` | — | Mandatory. |
| `aeron.insights.exporter.pushgateway.address` | — | Mandatory base URI. |
| `aeron.insights.exporter.job` | — | Mandatory job name. |
| `aeron.insights.exporter.instance` | — | Mandatory instance name/address. |
| `aeron.insights.exporter.interval` | `1s` | Publish period. |
| `aeron.insights.exporter.counters.custom` | `custom-counters.csv` | |

```bash
java -Daeron.observable.sources=/aeron/config/ \
    -Daeron.insights.exporter.pushgateway.address=http://172.18.100.31:9091 \
    -Daeron.insights.exporter.job=aeron-insights \
    -Daeron.insights.exporter.instance=172.18.100.20:8080 \
    -Daeron.insights.exporter.counters.custom=/aeron/config/example-counters.csv \
    -jar /aeron/libs/insights-prometheus-exporter-push-client.jar
```

Scraping a Push Gateway **requires** `honor_labels: true` so the metrics are attributed to
the pushing instance rather than the gateway.

## 4. Exposition format

Prometheus text exposition. Each sample is `# HELP name text`, `# TYPE name counter|gauge`,
then `name{labels} value`.

```
# HELP insights_timestamp_seconds Time at which metrics were collected
# TYPE insights_timestamp_seconds gauge
insights_timestamp_seconds 1.741857723923E9
# HELP driver_heartbeat_age_seconds Driver heartbeat age. How long it has been since the last media driver heartbeat.
# TYPE driver_heartbeat_age_seconds gauge
driver_heartbeat_age_seconds 0.099
```

- Values are doubles, possibly in scientific notation; `NaN`, `+Inf`, `-Inf` are legal.
- Metric names are prefixed by producer: `driver`, `archive`, `cluster`, `insights`
  (exporter self-metrics), `custom`.
- `help` is surfaced as a Grafana metric-explorer tooltip; it must describe interpretation,
  not restate the name.

### 4.1 Labels and cardinality

Labels appear in braces after the name and express cardinality:

| Cardinality | Label |
|---|---|
| per-driver | none |
| per-driver-agent | `agent` |
| per-stream | `streamId` |
| per-archive | `archiveId` |
| per-archive-agent | `agent` + `archiveId` |
| per-cluster | `clusterId` |
| per-clustered-service | `clusterId` + `serviceId` |

System metrics are guaranteed at most once per driver and carry no label — cardinality-one
metrics must not invent one.

```
driver_max_cycle_time_seconds{agent="conductor"} 0.014726482
archive_max_cycle_time_seconds{archiveId="1",agent="archive-recorder"} 0.006716045
```

## 5. Metric catalogue

Wherever a metric name appears, that exact name, type, unit suffix and label set is the
contract.

### 5.1 Timestamps

| Metric | Type | Threshold |
|---|---|---|
| `insights_timestamp_seconds` | gauge | collection time |

### 5.2 Cluster status

| Metric | Type | Meaning |
|---|---|---|
| `cluster_activity_age_seconds` | gauge | Age of cluster activity. Nodes refresh about 1 Hz; ≤ ~1 s is normal. |
| `driver_heartbeat_age_seconds` | gauge | Age of driver heartbeat. Refreshed about 1 Hz; ≤ ~1 s is normal. |
| `cluster_consensus_module_state` | gauge | Consensus module state, see table below. |
| `cluster_election_state` | gauge | Election state, see table below. |
| `cluster_node_role` | gauge | Node role, see table below. |
| `cluster_commit_position_total` | counter | Log position replicated to a quorum. Roughly equal across nodes; must increase under traffic. |
| `cluster_valid_snapshots` | gauge | Count of valid snapshots; falls as old snapshots are removed. |
| `cluster_last_snapshot_timestamp_seconds` | gauge | Timestamp of the newest valid snapshot. |

`cluster_consensus_module_state`:

| Value | State |
|---|---|
| 0 | `INIT` — starting up, recovering |
| 1 | `ACTIVE` — ingress and expired timers appended |
| 2 | `SUSPENDED` — ingress and timers suspended |
| 3 | `SNAPSHOT` — snapshot in progress |
| 4 | `QUITTING` — shutting down once services ack, no snapshot |
| 5 | `TERMINATING` — terminating |
| 6 | `CLOSED` — terminal |

`cluster_election_state`:

| Value | State |
|---|---|
| 0 | `INIT` — consolidate local state, prepare for new leadership |
| 1 | `CANVASS` — canvass members, assess candidacy |
| 2 | `NOMINATE` — request votes |
| 3 | `CANDIDATE_BALLOT` — await candidacy ballot |
| 4 | `FOLLOWER_BALLOT` — await ballot after voting |
| 5 | `LEADER_LOG_REPLICATION` — followers replicate missing entries |
| 6 | `LEADER_REPLAY` — replay local log for the new term |
| 7 | `LEADER_INIT` — initialise term state |
| 8 | `LEADER_READY` — publish term and commit position |
| 9 | `FOLLOWER_LOG_REPLICATION` — replicate missing entries from leader |
| 10 | `FOLLOWER_REPLAY` — replay local log |
| 11 | `FOLLOWER_CATCHUP_INIT` — prepare catchup replay |
| 12 | `FOLLOWER_CATCHUP_AWAIT` — await catchup replay |
| 13 | `FOLLOWER_CATCHUP` — catch up to live log merge |
| 14 | `FOLLOWER_LOG_INIT` — prepare to join live log |
| 15 | `FOLLOWER_LOG_AWAIT` — await live log |
| 16 | `FOLLOWER_READY` — publish append position |
| 17 | `CLOSED` — new leader established |

Steady state is `17`. Everything else is transient.

`cluster_node_role`: `0` follower, `1` candidate, `2` leader. Exactly one leader; candidates
only during elections.

`cluster_valid_snapshots` is distinct from `snapshots_taken`: `snapshots_taken` resets on
restart and ignores invalidation.

### 5.3 Archive status

| Metric | Type | Meaning |
|---|---|---|
| `archive_control_sessions` | gauge | Archive control connections. ≥ 1, the cluster node itself. |
| `archive_recording_sessions` | gauge | Active recording sessions. ≥ 1, the cluster node itself. |

### 5.4 Errors

Distinct-error-log population per component: `driver_errors_total`, `archive_errors_total`,
`cluster_errors_total`, `cluster_service_errors_total`. Counts only errors routed through
the Aeron error handler; application-caught errors are invisible. Non-zero ever means an
error occurred; the CLI `errors` command gives detail and time.

### 5.5 Processing time

Two families: `*_max_*_seconds` (worst observed duration) and
`*_threshold_exceeded_total` (breaches of the slow threshold, default 1 s, per-operation
override via `aeron.driver.conductor.cycle.threshold` and siblings).

Instrumented operations and their metric families:

| Operation | Metrics |
|---|---|
| Driver conductor duty cycle | `driver_max_cycle_time_seconds{agent="conductor"}`, `driver_cycle_time_threshold_exceeded_total{agent="conductor"}` |
| Driver sender duty cycle | `...{agent="sender"}` |
| Driver receiver duty cycle | `...{agent="receiver"}` |
| Name resolution | `driver_name_resolver_max_time_seconds`, `driver_name_resolver_time_threshold_exceeded_total` |
| Archive conductor duty cycle | `archive_max_cycle_time_seconds{agent="archive-conductor"}` + threshold |
| Archive recorder duty cycle | `...{agent="archive-recorder"}` + threshold |
| Archive recorder disk write | `archive_recorder_max_write_time_seconds` |
| Archive replayer duty cycle | `...{agent="archive-replayer"}` + threshold |
| Archive replayer disk read | `archive_replayer_max_read_time_seconds` |
| Consensus module duty cycle | `cluster_max_cycle_time_seconds`, `cluster_cycle_time_threshold_exceeded_total` |
| Clustered service duty cycle | `cluster_service_max_cycle_time_seconds`, `cluster_service_cycle_time_threshold_exceeded_total` |
| CM snapshot | `cluster_max_snapshot_duration_seconds`, `cluster_snapshot_duration_threshold_exceeded_total` |
| Service snapshot | `cluster_service_snapshot_duration_threshold_exceeded_total` |

Shared-threading archives have no recorder or replayer agents, so only conductor metrics
exist there.

The service-snapshot row names both `cluster_snapshot_duration_threshold_exceeded_total` and
`cluster_service_snapshot_duration_threshold_exceeded_total`; emit both and let the service
one sit under the `serviceId` label so operators can tell which service breached.

### 5.6 Packet loss

| Metric | Type | Meaning |
|---|---|---|
| `driver_nak_messages_sent_total` | counter | Receiver-detected loss with a NAK issued. |
| `driver_nak_messages_received_total` | counter | Sender told to resend. |
| `driver_loss_gap_fills_total` | counter | Loss detected with reliable transmission disabled. |
| `driver_retransmits_sent_total` | counter | Packets resent in response to NAKs. |

### 5.7 Traffic

| Metric | Type | Meaning |
|---|---|---|
| `driver_bytes_sent_total` | counter | Bytes sent; rising under traffic. |
| `driver_bytes_received_total` | counter | Bytes received. |
| `driver_sender_bpe_total` | counter | Aggregate backpressure events; plus per-stream `driver_sender_bpe_total{streamId}`. Zero is healthy. |

### 5.8 Problem indicators (all zero when healthy)

| Metric | Meaning |
|---|---|
| `cluster_timed_out_clients_total` | Clients disconnected for inactivity. |
| `driver_invalid_packets_total` | Unparseable packets, e.g. shorter than a header. |
| `driver_short_sends_total` | Socket send shorter than the packet; packet not sent. |
| `driver_free_fails_total` | Unused-resource cleanup failures, e.g. a log buffer still mapped. |
| `driver_unblocked_publications_total` | Publication claim never committed. |
| `driver_unblocked_commands_total` | toDriver command claim never committed (crashed client). |
| `driver_client_timeouts_total` | Clients closed on timeout. |
| `driver_error_frames_sent_total` | Error frames sent, e.g. too many publications. |
| `driver_error_frames_received_total` | Error frames received. |
| `driver_flow_control_over_runs_total` | Packets beyond the flow-control window; this receiver is behind its peers. |

## 6. Custom counters

Application counters are opt-in by `typeId` (must be > 1000; below that is reserved),
supplied as CSV with columns `typeId,name,help,type`. `type` is `COUNTER` (monotonic,
resets on restart) or `GAUGE` (both directions).

```
1000, message_count, The number of messages that have been processed, COUNTER
```

Exported names get a `custom_` prefix. Names must satisfy Prometheus name rules and should
follow the naming and unit conventions. One instance per custom type — the Prometheus
label mechanism is not supported for them.

## 7. CLI

```
Usage: LocalInsightsMain [-Daeron.observable.sources=<path(s)>] <command>
```

One command per invocation. `--help` / `-h` lists them.

| Command | Purpose |
|---|---|
| `processing-time` | Duty-cycle and IO durations per component. |
| `loss` | Packet loss detail. |
| `cluster-log` | Cluster log insight. |
| `backpressure` | Observed backpressure. |
| `hardware-sanity-check` | Host suitability for production. |
| `diagnostic` | Multiple problem classes at once (errors, loss, …). |
| `describe-file` | Describe a file or directory. |
| `log-buffers` | Log buffer detail. |
| `directory` | Directory insight. |
| `cluster-status` | Cluster status. |
| `errors` | Observed errors. |

### 7.1 Output shapes

`cluster-status`:

```
  Cluster ID: 0
  Last driver heartbeat: 2025-03-19 11:31:41+0000 (GMT) - 558 ms ago
  Last cluster activity: 2025-03-19 11:31:42+0000 (GMT) - 149 ms ago
  Member ID: 1
  Leadership term ID: 1
  Consensus module state: ACTIVE
  Cluster node role: LEADER
  Cluster election state: CLOSED
  Log position: 4,576
```

`loss`:

```
! #OBSERVATION_COUNT,TOTAL_BYTES_LOST,FIRST_OBSERVATION,LAST_OBSERVATION,SESSION_ID,STREAM_ID,CHANNEL,SOURCE
! 64,4736,2025-03-18 18:46:03.959+0000,2025-03-18 18:46:15.762+0000,480590929,108,aeron:udp?endpoint=node1:9103|term-length=64k,172.18.100.10:46581

! Total number of NAKs received: 63
! Total number of NAKs sent:     64
  Loss gaps filled:              0
! First NAK sent:                2025-03-18 18:46:03+0000 (UTC). (13,087 ms ago)
! Last NAK sent:                 2025-03-18 18:46:15+0000 (UTC). (1,284 ms ago)
```

`processing-time` — grouped by component (`===== Processing times for the Media Driver =====`, `... Archive ...`), per agent, with a leading `!` on any value over threshold. `name-resolver` reports resolution time, `recorder`/`replayer` add write/read times.

`errors` — per component (`Error report for Clustered Service 0`), totals, distinct count,
most recent timestamp, full stack traces, then `No errors recorded for: <component>` lines
for the clean ones.

`describe-file` — file type, prose description, then counts:

```
  Describe File: /dev/shm/aeron-root/cnc.dat
  Type: Media Driver Command and Control file
  Description: Prevents multiple media drivers from using the same directory. Contains buffers to facilitate communication between the driver and its clients, aeron counters, and the driver error log.
  Last heartbeat was 995 milliseconds ago
  Found 143 counters
  Found 8 publications
  Found 9 subscriptions
  Found 0 errors
```

```
  Describe File: /aeron/data/archive/archive.catalog
  Type: Archive Catalog File
  Description: Tracks recordings and their Segment files.  It contains a series of RecordingDescriptor records.
  Found 1 recording
```

## 8. Logging

Java Util Logging. Override the config with `java.util.logging.config.file`; the default
`insights-logging.properties` ships inside the jars.

## 9. Port plan

`crates/aeron-insights/` with four separable pieces:

1. `observable` — property-file parsing, directory scan, source loading.
2. `metrics/` — readers over `cnc.dat` (counters, publications, subscriptions, distinct
   error log), archive `mark.dat`/`archive.catalog`, cluster mark file. Reuse
   `aeron-common`'s `CountersReader`, `DistinctErrorLog`, and mark-file parsing rather than
   re-implementing.
3. `export/` — exposition writer plus a hand-rolled HTTP/1.1 server (pull) and a Push
   Gateway client (push, honouring the interval).
4. `cli` — command dispatch with the output shapes of §7.1.

Cross-cutting: compute name, type, help and label set from the counter descriptor and
cardinality, never from the value. Cardinality must be resolved per counter type, not
inferred at emit time.

## 10. Verification checklist

- [ ] Directory sources scanned non-recursively for `*.properties` only.
- [ ] `aeron.observable.sources` mandatory for both exporters.
- [ ] Push exporter requires all four push properties.
- [ ] Doubles incl. scientific notation and `NaN`/`±Inf` round-trip.
- [ ] `agent`, `streamId`, `archiveId`, `clusterId`, `serviceId` emitted per the cardinality
      table.
- [ ] System metrics carry no label.
- [ ] `cluster_election_state` reads `17` when idle.
- [ ] `cluster_valid_snapshots` drops on invalidation while `snapshots_taken` does not.
- [ ] Shared-threading archive exports no recorder/replayer agent metrics.
- [ ] Custom counters below type id 1001 rejected.
- [ ] `custom_` prefix applied.
- [ ] Every processing-time family has both the max and the threshold counter.
- [ ] `honor_labels: true` documented for the push path.
