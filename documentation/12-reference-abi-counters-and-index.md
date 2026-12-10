# 12 — Reference: ABI Versions, Wire/SHM Layouts, Counter Registry & Complete Index

| Field | Value |
|---|---|
| **Crates** | All 18 workspace crates |
| **Binaries** | All 32 workspace binaries (`31` `[[bin]]` targets + `aeronsd`) + `latency_probe` example |
| **Cargo features** | `aeron-driver`: `ats` (default), `dpdk`, `dpdk-sys`, `efvi`, `efvi-sys`, `vma`, `vma-sys` |
| **Extension spec(s)** | All (`01`–`09` under [`docs/extensions/`](../docs/extensions/README.md)) |
| **Maturity** | Reference index verified directly against `crates/` source |

---

## Protocol, File & SBE Schema Versions

| Surface | Constant / Version | Source |
|---|---|---|
| Aeron Software Version | `1.55.0-SNAPSHOT` (`AERON_VERSION_MAJOR=1, MINOR=55, PATCH=0`) | [`crates/aeron-common/src/bitutil.rs`](../crates/aeron-common/src/bitutil.rs) |
| `cnc.dat` | `CNC_VERSION = 0.2.0` (`META_DATA_LENGTH = 128`) | [`crates/aeron-common/src/cnc.rs`](../crates/aeron-common/src/cnc.rs) |
| Client ↔ Driver Control Protocol | `CONTROL_PROTOCOL_SEMANTIC_VERSION = 1.0.0` (`1 << 16`) | [`crates/aeron-common/src/command.rs`](../crates/aeron-common/src/command.rs) |
| Wire Transport Version | `CURRENT_VERSION = 0`, `FRAME_ALIGNMENT = 32`, `MAX_UDP_PAYLOAD_LENGTH = 65_504` | [`crates/aeron-common/src/protocol.rs`](../crates/aeron-common/src/protocol.rs) |
| Archive Control & Catalog SBE | Schema `101` v14 (protocol `1.12.0`; `archive_id` since `1.11.0`) | [`crates/aeron-archive/src/codecs.rs`](../crates/aeron-archive/src/codecs.rs) |
| Archive Mark File (`archive-mark.dat`) | Schema `100` v2, Template `200`, Mark version `3.1.0` | [`crates/aeron-archive/src/mark_file.rs`](../crates/aeron-archive/src/mark_file.rs) |
| Cluster SBE (`Cluster`, `Consensus`, `Standby`) | Schema `111` v18 (client `0.3.0`, consensus `1.0.0`) | [`crates/aeron-cluster/src/codecs.rs`](../crates/aeron-cluster/src/codecs.rs) |
| Cluster Mark & Node State SBE | Mark schema `110` v2; Node state schema `112` v10 | [`crates/aeron-cluster/src/codecs.rs`](../crates/aeron-cluster/src/codecs.rs) |
| Sequencer SBE | Schema `200` v1 (`SBE_HEADER_LENGTH = 8`) | [`crates/aeron-sequencer/src/codecs.rs`](../crates/aeron-sequencer/src/codecs.rs) |
| Transport Selector (`aeronsd`) | Protocol `0.2.0`, Min Driver `1.43.0`, `MAX_FRAME_PAYLOAD_LEN = 64 KiB` | [`crates/aeron-selector/src/protocol.rs`](../crates/aeron-selector/src/protocol.rs) |

---

## Wire Frame Types & Option Headers (`protocol.rs`)

### UDP Frame Types (`HDR_TYPE_*`)

| Value | Name | Purpose |
|---|---|---|
| `0x00` | `HDR_TYPE_PAD` | Padding frame (32B header-only on disk in Archive) |
| `0x01` | `HDR_TYPE_DATA` | Unencrypted data frame |
| `0x02` | `HDR_TYPE_NAK` | Loss negative-acknowledgement (plus 60B auth trailer when ATS is active) |
| `0x03` | `HDR_TYPE_SM` | Status Message (window / flow control) |
| `0x04` | `HDR_TYPE_ERR` | Error frame |
| `0x05` | `HDR_TYPE_SETUP` | Stream setup frame |
| `0x06` | `HDR_TYPE_RTTM` | Round-trip time measurement (`cc=cubic`) |
| `0x07` | `HDR_TYPE_RES` | Resolution / name-resolution frame |
| `0x08` | `HDR_TYPE_ATS_DATA` | ATS encrypted data frame |
| `0x09` | `HDR_TYPE_ATS_SETUP` | ATS authenticated handshake setup |
| `0x0A` | `HDR_TYPE_ATS_SM` | ATS handshake reply or compact-authenticated SM |
| `0x0B` | `HDR_TYPE_RSP_SETUP` | Response-channel setup |
| `-1` | `HDR_TYPE_EXT` | Extension frame |

### Option Headers (`OPT_HDR_ALIGNMENT = 4`, `OPTION_HEADER_IGNORE_FLAG = 0x8000`)

`RES = 0x0000`, `ATS = 0x0001..=0x02FF` (`0x0001..=0x0007`, `0x0010..=0x0015`, `I = 0` mandatory), `COMP = 0x0300..=0x03FF`, `EXT = 0x7FFF`.

---

## Client ↔ Driver Control Protocol (`command.rs`)

- **Client → Driver (`to-driver` MPSC ring, `0x01..=0x12`):** `0x01 ADD_PUBLICATION`, `0x02 REMOVE_PUBLICATION` (`REMOVE_PUBLICATION_FLAG_REVOKE = 0x1`), `0x03 ADD_EXCLUSIVE_PUBLICATION`, `0x04 ADD_SUBSCRIPTION`, `0x05 REMOVE_SUBSCRIPTION`, `0x06 CLIENT_KEEPALIVE`, `0x07 ADD_DESTINATION`, `0x08 REMOVE_DESTINATION`, `0x09 ADD_COUNTER`, `0x0A REMOVE_COUNTER`, `0x0B CLIENT_CLOSE`, `0x0C ADD_RCV_DESTINATION`, `0x0D REMOVE_RCV_DESTINATION`, `0x0E TERMINATE_DRIVER`, `0x0F ADD_STATIC_COUNTER`, `0x10 REJECT_IMAGE`, `0x11 REMOVE_DESTINATION_BY_ID`, `0x12 GET_NEXT_AVAILABLE_SESSION_ID`.
- **Driver → Client (`to-clients` broadcast, `0x0F01..=0x0F0D`):** `0x0F01 ON_ERROR`, `0x0F02 ON_AVAILABLE_IMAGE`, `0x0F03 ON_PUBLICATION_READY`, `0x0F04 ON_OPERATION_SUCCESS`, `0x0F05 ON_UNAVAILABLE_IMAGE`, `0x0F06 ON_EXCLUSIVE_PUBLICATION_READY`, `0x0F07 ON_SUBSCRIPTION_READY`, `0x0F08 ON_COUNTER_READY`, `0x0F09 ON_UNAVAILABLE_COUNTER`, `0x0F0A ON_CLIENT_TIMEOUT`, `0x0F0B ON_STATIC_COUNTER`, `0x0F0C ON_PUBLICATION_ERROR`, `0x0F0D ON_NEXT_AVAILABLE_SESSION_ID`.

---

## Shared-Memory Layouts

### `cnc.dat` 128-Byte Header & Regions (`cnc.rs`)

| Offset | Field | Region Following Header (page-aligned) |
|---|---|---|
| `0` | `cnc_version` (`0.2.0`) | 1. `to-driver` MPSC ring (`+ 768` trailer) |
| `4` | `to_driver_len` | 2. `to-clients` broadcast (`+ 128` trailer) |
| `8` | `to_clients_len` | 3. `counters-metadata` (`512B` per slot) |
| `12` | `counters_metadata_len` | 4. `counters-values` (`128B` per slot) |
| `16` | `counters_values_len` | 5. `error-log` (`DistinctErrorLog`, `RECORD_ALIGNMENT = 8`, `HEADER_LENGTH = 24`) |
| `20` | `error_log_len` | — |
| `24` | `client_liveness_timeout_ns` | — |
| `32` | `start_timestamp_ms` | — |
| `40` | `pid` | — |
| `48` | `file_page_size` | — |

### Log Buffer Metadata Offsets (`LogMetaDataDescriptor`)

3 term partitions (`64 KiB..=1 GiB`) followed by `LOG_META_DATA_LENGTH = 4096` bytes:
`0` `TERM_TAIL_COUNTERS_OFFSET` (`3 * 8B`), `24` `LOG_ACTIVE_TERM_COUNT_OFFSET`, `128` `LOG_END_OF_STREAM_POSITION_OFFSET`, `136` `LOG_IS_CONNECTED_OFFSET`, `140` `LOG_ACTIVE_TRANSPORT_COUNT_OFFSET`, `256` `LOG_CORRELATION_ID_OFFSET`, `264` `LOG_INITIAL_TERM_ID_OFFSET`, `268` `LOG_DEFAULT_FRAME_HEADER_LENGTH_OFFSET`, `272` `LOG_MTU_LENGTH_OFFSET`, `276` `LOG_TERM_LENGTH_OFFSET`, `280` `LOG_PAGE_SIZE_OFFSET`, `284` `LOG_PUBLICATION_WINDOW_LENGTH_OFFSET`, `288` `LOG_RECEIVER_WINDOW_LENGTH_OFFSET`, `292..=312` `LOG_SOCKET_*`, `316` `LOG_MAX_RESEND_OFFSET`, `320` `LOG_DEFAULT_FRAME_HEADER_OFFSET` (max `128B`), `448` `LOG_ENTITY_TAG_OFFSET`, `456` `LOG_RESPONSE_CORRELATION_ID_OFFSET`, `464..=480` timeouts, `488..=497` flags (`LOG_TYPE_OFFSET = 497`: `0`=Concurrent, `1`=Exclusive, `2`=Image), `500` `LOG_UNTETHERED_LINGER_TIMEOUT_NS_OFFSET`.

---

## Unified Counter Type ID Registry

All IDs below are defined in [`crates/aeron-common/src/counters.rs`](../crates/aeron-common/src/counters.rs) and [`crates/aeron-driver/src/system_counters.rs`](../crates/aeron-driver/src/system_counters.rs):

### System Counters (`0..=45`, `DRIVER_SYSTEM_COUNTER_TYPE_ID = 0`)

| ID | Constant | ID | Constant |
|---|---|---|---|
| `0` | `SYSTEM_COUNTER_ID_BYTES_SENT` | `23` | `SYSTEM_COUNTER_ID_LOSS_GAP_FILLS` |
| `1` | `SYSTEM_COUNTER_ID_BYTES_RECEIVED` | `24` | `SYSTEM_COUNTER_ID_CLIENT_TIMEOUTS` |
| `2` | `SYSTEM_COUNTER_ID_RECEIVER_PROXY_FAILS` | `25` | `SYSTEM_COUNTER_ID_RESOLUTION_CHANGES` |
| `3` | `SYSTEM_COUNTER_ID_SENDER_PROXY_FAILS` | `26` | `SYSTEM_COUNTER_ID_CONDUCTOR_MAX_CYCLE_TIME` |
| `4` | `SYSTEM_COUNTER_ID_CONDUCTOR_PROXY_FAILS` | `27` | `SYSTEM_COUNTER_ID_CONDUCTOR_CYCLE_TIME_THRESHOLD_EXCEEDED` |
| `5` | `SYSTEM_COUNTER_ID_NAK_MESSAGES_SENT` | `28` | `SYSTEM_COUNTER_ID_SENDER_MAX_CYCLE_TIME` |
| `6` | `SYSTEM_COUNTER_ID_NAK_MESSAGES_RECEIVED` | `29` | `SYSTEM_COUNTER_ID_SENDER_CYCLE_TIME_THRESHOLD_EXCEEDED` |
| `7` | `SYSTEM_COUNTER_ID_STATUS_MESSAGES_SENT` | `30` | `SYSTEM_COUNTER_ID_RECEIVER_MAX_CYCLE_TIME` |
| `8` | `SYSTEM_COUNTER_ID_STATUS_MESSAGES_RECEIVED` | `31` | `SYSTEM_COUNTER_ID_RECEIVER_CYCLE_TIME_THRESHOLD_EXCEEDED` |
| `9` | `SYSTEM_COUNTER_ID_HEARTBEATS_SENT` | `32` | `SYSTEM_COUNTER_ID_NAME_RESOLVER_MAX_TIME` |
| `10` | `SYSTEM_COUNTER_ID_HEARTBEATS_RECEIVED` | `33` | `SYSTEM_COUNTER_ID_NAME_RESOLVER_TIME_THRESHOLD_EXCEEDED` |
| `11` | `SYSTEM_COUNTER_ID_RETRANSMITS_SENT` | `34` | `SYSTEM_COUNTER_ID_AERON_VERSION` |
| `12` | `SYSTEM_COUNTER_ID_FLOW_CONTROL_UNDER_RUNS` | `35` | `SYSTEM_COUNTER_ID_BYTES_CURRENTLY_MAPPED` |
| `13` | `SYSTEM_COUNTER_ID_FLOW_CONTROL_OVER_RUNS` | `36` | `SYSTEM_COUNTER_ID_RETRANSMITTED_BYTES` |
| `14` | `SYSTEM_COUNTER_ID_INVALID_PACKETS` | `37` | `SYSTEM_COUNTER_ID_RETRANSMIT_OVERFLOW` |
| `15` | `SYSTEM_COUNTER_ID_ERRORS` | `38` | `SYSTEM_COUNTER_ID_ERROR_FRAMES_RECEIVED` |
| `16` | `SYSTEM_COUNTER_ID_SHORT_SENDS` | `39` | `SYSTEM_COUNTER_ID_ERROR_FRAMES_SENT` |
| `17` | `SYSTEM_COUNTER_ID_FREE_FAILS` | `40` | `SYSTEM_COUNTER_ID_PUBLICATIONS_REVOKED` |
| `18` | `SYSTEM_COUNTER_ID_SENDER_FLOW_CONTROL_LIMITS` | `41` | `SYSTEM_COUNTER_ID_PUBLICATION_IMAGES_REVOKED` |
| `19` | `SYSTEM_COUNTER_ID_UNBLOCKED_PUBLICATIONS` | `42` | `SYSTEM_COUNTER_ID_IMAGES_REJECTED` |
| `20` | `SYSTEM_COUNTER_ID_UNBLOCKED_COMMANDS` | `43` | `SYSTEM_COUNTER_ID_CONTROL_PROTOCOL_VERSION` |
| `21` | `SYSTEM_COUNTER_ID_POSSIBLE_TTL_ASYMMETRY` | `44` | `SYSTEM_COUNTER_ID_STATUS_MESSAGES_REJECTED` |
| `22` | `SYSTEM_COUNTER_ID_CONTROLLABLE_IDLE_STRATEGY` | `45` | `SYSTEM_COUNTER_ID_NATIVE_RESOURCE_AGENT_PROXY_FAILS` |

### Driver, Transport & Extension Counter Type Ranges

| Range | Subsystem | Assigned IDs & Notes |
|---|---|---|
| `1..=21` *(no `8`)* | Core Driver | `1` `pub-lmt`, `2` `snd-pos`, `3` `rcv-hwm`, `4` `sub-pos`, `5` `rcv-pos`, `6` `snd-channel`, `7` `rcv-channel`, `9` `snd-lmt`, `10` per-image, `11` client-heartbeat, `12` `pub-pos`, `13` `snd-bpe`, `14` `local-sockaddr`, `15` resolver neighbors, `16` resolver cache, `17` FC receivers, `18` `mdc-num-dest`, `19` `snd-naks-received`, `20` `rcv-naks-sent`, `21` bootstrap neighbor |
| `50..=60` | EF_VI | `50` port_info, `51` transport, `52` tx_nobufs, `53` tx_eagain, `54` tx_error, `55` rx_discard, `56` rx_invalid, `57` rx_pkts, `58` rx_bytes, `59` tx_pkts, `60` tx_bytes |
| `61..=63` | VMA / Onload | `61` transports, `62` rx_zero_copy_bytes, `63` rx_data_copy_bytes |
| `65..=74` | ATS | `65` transports, `66` discards_non_ats, `67` bytes_encrypted, `68` bytes_decrypted, `69` aead_errors, `70` rsa_key_unknown, `71` ec_key_sig_errors, `72` unicast_re_keyings, `73` re_keying_rsa_key_mismatch, `74` dropped_sm *(legacy read range `70..=79`)* |
| `75..=95` *(no `80`, `81`)* | DPDK | `75` port_info, `76` transport, `77` nobufs, `78` tx_eagain, `79` error, `82` pkts, `83` bytes, `84` missed_packets, `85` arp_miss, `86` rx_sender_discard, `87` poller, `88` queue_drop_count, `89` checksum_failure, `90` fragmented_packets, `91` mempool_available, `92` extended_stats, `93` rx_unsupported_eth_type, `94` rx_unsupported_protocol, `95` rx_receiver_discard |
| `100..=117` | Archive | `100` `RecordingPos`, `101` error_count, `102` control_sessions, `103..=104` max_cycle/threshold, `105..=107` recorder write time/bytes, `108..=110` replayer read time/bytes, `111..=112` rec/replay session counts, `113` control_session, `114..=117` persistent subscription |
| `200..=241` *(no `206`, `225`)* | Cluster / Standby / Transition | `200..=205` CM state/role/toggle/commit/recovery/snapshot, `207` election_state, `208..=211` backup, `212..=219` errors & cycle times, `220..=223` standby, `224`/`226` transition state/errors, `227..=230` standby/transition cycles, `231..=232` standby src/snapshot, `233` `NODE_CONTROL_TOGGLE_TYPE_ID`, `234..=237` snapshot durations, `238..=241` election count, leadership term, backup snapshots, cluster session |
| `300..=303` | Selector | `300` clients, `301` subscriptions, `302` max cycle time, `303` cycle threshold exceeded |
| `500..=570` *(63 IDs; no `506`, `527..=530`, `532..=534`)* | Sequencer | `500..=505, 526` `SequencerCounters` (CnC); `507..=519, 541, 557..=560` `ApplicationCounters`; `520..=525, 531, 535..=537, 542..=543, 545..=546` `ReplayServiceCounters`; `538..=540, 544, 547..=556, 561..=570` `SnapshotServiceCounters` |
| `> 1000` | Insights Custom | User CSV custom counters (`custom_` prefix) |

---

## Complete 18-Crate Index

| Crate | Path | Type(s) | Features | Maturity | Primary Guide |
|---|---|---|---|---|---|
| `aeron-common` | [`crates/aeron-common/`](../crates/aeron-common/) | `lib` | — | Production-ready | [Doc 01](./01-foundations-and-primitives.md) |
| `aeron-client` | [`crates/aeron-client/`](../crates/aeron-client/) | `lib` | — | Production-ready | [Doc 04](./04-client-publishing-subscribing-and-async.md) |
| `aeron-driver` | [`crates/aeron-driver/`](../crates/aeron-driver/) | `lib` + 4 bins + 1 ex | `ats` (def), `dpdk*`, `efvi*`, `vma*` | Mixed (UDP/ATS ready; bypass see Doc 06) | [Doc 03](./03-media-driver-and-reliability.md), [Doc 06](./06-kernel-bypass-and-custom-transports.md) |
| `aeron-async` | [`crates/aeron-async/`](../crates/aeron-async/) | `lib` | — | Production-ready | [Doc 04](./04-client-publishing-subscribing-and-async.md) |
| `aeron-selector` | [`crates/aeron-selector/`](../crates/aeron-selector/) | `rlib` + `cdylib` + bin | — | Production-ready | [Doc 04](./04-client-publishing-subscribing-and-async.md) |
| `aeron-ats` | [`crates/aeron-ats/`](../crates/aeron-ats/) | `lib` + bin | — | Production-ready | [Doc 05](./05-transport-security-ats.md) |
| `aeron-archive` | [`crates/aeron-archive/`](../crates/aeron-archive/) | `lib` + 3 bins | — | Production-ready | [Doc 07](./07-archiving-replay-and-retention.md) |
| `aeron-cluster` | [`crates/aeron-cluster/`](../crates/aeron-cluster/) | `lib` + bin | — | Production-ready | [Doc 08](./08-cluster-consensus-and-standby.md) |
| `aeron-sequencer` | [`crates/aeron-sequencer/`](../crates/aeron-sequencer/) | `lib` | — | Production-ready | [Doc 09](./09-cluster-sequencer.md) |
| `sbe-domain-mapper` | [`crates/sbe-domain-mapper/`](../crates/sbe-domain-mapper/) | `lib` | — | Production-ready | [Doc 10](./10-sbe-domain-mapper.md) |
| `sbe-domain-mapper-core` | [`crates/sbe-domain-mapper/core/`](../crates/sbe-domain-mapper/core/) | `lib` | — | Production-ready | [Doc 10](./10-sbe-domain-mapper.md) |
| `sbe-domain-mapper-macros` | [`crates/sbe-domain-mapper/macros/`](../crates/sbe-domain-mapper/macros/) | `proc-macro` | — | Production-ready | [Doc 10](./10-sbe-domain-mapper.md) |
| `aeron-tools` | [`crates/aeron-tools/`](../crates/aeron-tools/) | `lib` + 5 bins | — | Production-ready | [Doc 11](./11-observability-tooling-testing-and-samples.md) |
| `aeron-insights` | [`crates/aeron-insights/`](../crates/aeron-insights/) | `lib` + 3 bins | — | Production-ready | [Doc 11](./11-observability-tooling-testing-and-samples.md) |
| `aeron-sim` | [`crates/aeron-sim/`](../crates/aeron-sim/) | `lib` | — | Production-ready | [Doc 11](./11-observability-tooling-testing-and-samples.md) |
| `aeron-benchmarks` | [`crates/aeron-benchmarks/`](../crates/aeron-benchmarks/) | `lib` + 5 bins | — | Production-ready | [Doc 11](./11-observability-tooling-testing-and-samples.md) |
| `aeron-samples` | [`crates/aeron-samples/`](../crates/aeron-samples/) | `lib` + 9 bins | — | Production-ready | [Doc 11](./11-observability-tooling-testing-and-samples.md) |
| `aeron-system-tests` | [`crates/aeron-system-tests/`](../crates/aeron-system-tests/) | `lib` + tests (`publish=false`) | — | Production-ready | [Doc 11](./11-observability-tooling-testing-and-samples.md) |

---

## Complete 34-Binary + 1-Example Index

| Target | Crate (`-p`) | Feature | Purpose | Guide |
|---|---|---|---|---|
| `aeronmd` | `aeron-driver` | — | Standalone Media Driver daemon | [03](./03-media-driver-and-reliability.md) |
| `aeronmd_dpdk` | `aeron-driver` | `dpdk` | DPDK EAL + Aeron Media Driver daemon | [06](./06-kernel-bypass-and-custom-transports.md) |
| `dpdk_arp_tool` | `aeron-driver` | `dpdk` | DPDK ARP probe utility (requires `--mock` for loopback) | [06](./06-kernel-bypass-and-custom-transports.md) |
| `dpdk_ping_raw` | `aeron-driver` | `dpdk` | Raw DPDK ICMP/UDP ping probe (requires `--mock` for loopback) | [06](./06-kernel-bypass-and-custom-transports.md) |
| `latency_probe` *(example)* | `aeron-driver` | `ats` *(def)* | IPC/UDP/ATS microbenchmark example | [03](./03-media-driver-and-reliability.md) |
| `aeron-ats-keygen` | `aeron-ats` | — | Generate `ML-DSA-87`/`RSA` keys + `ats.conf` | [05](./05-transport-security-ats.md) |
| `aeronsd` | `aeron-selector` | — | `mio::Poll` TCP subscription readiness daemon | [04](./04-client-publishing-subscribing-and-async.md) |
| `aeron-archived` | `aeron-archive` | — | Standalone Archive daemon | [07](./07-archiving-replay-and-retention.md) |
| `aeron-archive-tool` | `aeron-archive` | — | Offline catalog/segment inspection & repair CLI | [07](./07-archiving-replay-and-retention.md) |
| `aeron-data-retention-regulator` | `aeron-archive` | — | Composable archive retention policy runner | [07](./07-archiving-replay-and-retention.md) |
| `aeron-cluster-tool` | `aeron-cluster` | — | Cluster/Standby/Transition inspection & control CLI | [08](./08-cluster-consensus-and-standby.md) |
| `aeron_sequencer_replay_service` | `aeron-sequencer` | — | Standalone sequence-log indexing & replay runner | [09](./09-cluster-sequencer.md) |
| `aeron_sequencer_snapshot_service` | `aeron-sequencer` | — | Standalone filesystem snapshot daemon/CLI | [09](./09-cluster-sequencer.md) |
| `aeron-stat` | `aeron-tools` | — | Live `cnc.dat` counter table/watch CLI | [11](./11-observability-tooling-testing-and-samples.md) |
| `error-stat` | `aeron-tools` | — | `cnc.dat` distinct error log reader | [11](./11-observability-tooling-testing-and-samples.md) |
| `loss-stat` | `aeron-tools` | — | `loss-report.dat` reader | [11](./11-observability-tooling-testing-and-samples.md) |
| `backlog-stat` | `aeron-tools` | — | Per-stream sender & subscriber backlog CLI | [11](./11-observability-tooling-testing-and-samples.md) |
| `cnc-inspect` | `aeron-tools` | — | `cnc.dat` metadata & buffer layout inspector | [11](./11-observability-tooling-testing-and-samples.md) |
| `aeron-insights` | `aeron-insights` | — | Fleet diagnostic & `crypto-inventory` CLI | [11](./11-observability-tooling-testing-and-samples.md) |
| `aeron-insights-http-exporter` | `aeron-insights` | — | Prometheus `/metrics` HTTP/1.1 exporter | [11](./11-observability-tooling-testing-and-samples.md) |
| `aeron-insights-push-exporter` | `aeron-insights` | — | Prometheus Pushgateway `http://` exporter | [11](./11-observability-tooling-testing-and-samples.md) |
| `bench-ping-pong` | `aeron-benchmarks` | — | RTT `HdrHistogram` ping-pong benchmark | [11](./11-observability-tooling-testing-and-samples.md) |
| `bench-ipc-throughput` | `aeron-benchmarks` | — | 2-thread `aeron:ipc` throughput benchmark | [11](./11-observability-tooling-testing-and-samples.md) |
| `bench-basic-publisher` | `aeron-benchmarks` | — | Standalone publisher offer rate benchmark | [11](./11-observability-tooling-testing-and-samples.md) |
| `bench-basic-subscriber` | `aeron-benchmarks` | — | Standalone subscriber receive rate benchmark | [11](./11-observability-tooling-testing-and-samples.md) |
| `bench-streaming-publisher` | `aeron-benchmarks` | — | 2-thread `try_claim` throughput benchmark | [11](./11-observability-tooling-testing-and-samples.md) |
| `basic-publisher` | `aeron-samples` | — | Basic `Publication::offer` sample | [11](./11-observability-tooling-testing-and-samples.md) |
| `basic-subscriber` | `aeron-samples` | — | Basic `FragmentAssembler` subscriber sample | [11](./11-observability-tooling-testing-and-samples.md) |
| `streaming-publisher` | `aeron-samples` | — | `ExclusivePublication::try_claim` rate sample | [11](./11-observability-tooling-testing-and-samples.md) |
| `rate-subscriber` | `aeron-samples` | — | High-rate subscriber with `RateReporter` | [11](./11-observability-tooling-testing-and-samples.md) |
| `ping` | `aeron-samples` | — | Ping RTT sample client | [11](./11-observability-tooling-testing-and-samples.md) |
| `pong` | `aeron-samples` | — | Echo server paired with `ping` | [11](./11-observability-tooling-testing-and-samples.md) |
| `mdc-publisher` | `aeron-samples` | — | Dynamic/manual MDC publisher sample | [11](./11-observability-tooling-testing-and-samples.md) |
| `archive-sample` | `aeron-samples` | — | Self-contained record + replay sample (`--no-embedded`) | [11](./11-observability-tooling-testing-and-samples.md) |
| `cluster-sample` | `aeron-samples` | — | Self-contained single-node cluster echo sample | [11](./11-observability-tooling-testing-and-samples.md) |

---

## Extension Specifications Cross-Reference

- [01 — Cluster Standby](../docs/extensions/01-cluster-standby.md) → [`aeron-cluster` (`src/standby/`)](../crates/aeron-cluster/src/standby/mod.rs) → [Doc 08](./08-cluster-consensus-and-standby.md)
- [02 — Transport Kernel Bypass (DPDK)](../docs/extensions/02-transport-kernel-bypass-dpdk.md) → [`aeron-driver` (`src/transport/dpdk/`)](../crates/aeron-driver/src/transport/dpdk/mod.rs) → [Doc 06](./06-kernel-bypass-and-custom-transports.md)
- [03 — Cluster Insights](../docs/extensions/03-cluster-insights.md) → [`aeron-insights`](../crates/aeron-insights/) → [Doc 11](./11-observability-tooling-testing-and-samples.md)
- [04 — SBE Domain Mapper](../docs/extensions/04-sbe-domain-mapper.md) → [`sbe-domain-mapper`](../crates/sbe-domain-mapper/) → [Doc 10](./10-sbe-domain-mapper.md)
- [05 — Transport Selector](../docs/extensions/05-transport-selector.md) → [`aeron-selector`](../crates/aeron-selector/) → [Doc 04](./04-client-publishing-subscribing-and-async.md)
- [06 — Transport Security (ATS)](../docs/extensions/06-transport-security-ats.md) → [`aeron-ats`](../crates/aeron-ats/) + `aeron-common::ats` + `aeron-driver::interceptor` → [Doc 05](./05-transport-security-ats.md)
- [07 — Data Retention Regulator](../docs/extensions/07-data-retention-regulator.md) → [`aeron-archive` (`src/retention/`)](../crates/aeron-archive/src/retention/mod.rs) → [Doc 07](./07-archiving-replay-and-retention.md)
- [08 — Cluster Sequencer](../docs/extensions/08-cluster-sequencer.md) → [`aeron-cluster` (`src/extension.rs`)](../crates/aeron-cluster/src/extension.rs) + [`aeron-sequencer`](../crates/aeron-sequencer/) → [Doc 09](./09-cluster-sequencer.md)
- [09 — EF_VI and VMA on the Transport Seam](../docs/extensions/09-transport-efvi-vma.md) → [`aeron-driver` (`src/transport/`)](../crates/aeron-driver/src/transport/mod.rs) → [Doc 06](./06-kernel-bypass-and-custom-transports.md)

---

## Consolidated Gotchas & Source Discrepancies Checklist (For AI Agents)

1. **`ClusterNode` is not public:** Never generate code referencing `aeron_cluster::ClusterNode`; use `ClusteredMediaDriver::launch` + `ClusteredServiceContainer::launch` (or `ConsensusModule::launch`).
2. **Kernel bypass backends:** `dpdk`, `efvi`, `io_uring`, and `af_xdp` have no live hardware NIC backend wired out of the box (`DpdkRuntime::open` / `EfviRuntime::open` require explicit factory injection; `IoUringTransport::new` / `AfXdpTransport::new` fail loudly with `IllegalState`); `UdpGsoGroTransport` (`"udp-gso"`) is wired on Linux only; `VmaTransport` works via `LD_PRELOAD=libvma.so` / `onload` and honestly reports `VmaRxMode::DataCopy`.
3. **MDS bypass dispatch:** `DriverConductor::on_add_rcv_destination` constructs bypass receive transports (`dpdk`/`efvi`/`vma`, plus `udp-gso` on Linux) and attaches them via `ReceiveChannelEndpoint::add_destination_transport`, while calling `ReceiveChannelEndpoint::add_destination` directly on non-`"udp"` returns `Err(AeronError::InvalidChannel(...))`.
4. **External C interceptors:** `aeron-driver` probes `dlopen`/`dlsym` on Unix and rejects external C libraries—register custom interceptors in Rust via `Context::register_interceptor_factory`.
5. **Property loading gaps:** `aeron_client::Context` has no `from_property_store`; `aeron_driver::Context::from_property_store` reads a subset of driver properties (including `outgoing.interceptors`, `incoming.interceptors`, and `dynamic.libraries`, plus `dpdk`/`efvi`/`vma`); `ConsensusModuleContext::apply_property_store` reads 12 cluster/standby/extension properties rather than all builder fields.
6. **Timestamp URI offsets unwired:** `media-rcv-ts-offset`, `channel-rcv-ts-offset`, and `channel-snd-ts-offset` are URI constants only and are not injected by `aeron-driver`.
7. **`DistinctErrorLog` alignment:** `RECORD_ALIGNMENT = 8`, `HEADER_LENGTH = 24` in `error_log.rs` (not `32` as noted in `PORTING_ROADMAP.md`).
8. **`SelectorDaemon` socket & client thread affinity:** `aeronsd` binds TCP only (`aeron.selector.address`), and `SelectorClient` + C FFI `aeron_selector_t` are strictly `!Send` + `!Sync` / creator-thread bound.
9. **`SequencerExtension` requirements:** Requires `service_count == 0`, expects first `message_id == 0` on new sessions, and supports custom `with_timer_handler`/`set_timer_handler`; `ApplicationCounters`/`ReplayServiceCounters`/`SnapshotServiceCounters` expose `::allocate` for `cnc.dat` counters alongside local `::new()`.
10. **SBE Proxy panics vs Adapter errors:** `#[generate_proxy_base]` range checks `assert!` (panic) on out-of-range values, whereas `#[generate_adapter_base]` returns `Err(SbeError::OutOfRange)`.
11. **`aeron-insights` quirks:** Directory source scanning is non-recursive (`*.properties`), and `aeron-insights-push-exporter` accepts plain `http://` Pushgateway URLs only.
12. **`aeron-samples` CLI quirks:** `archive-sample` embeds by default (`--no-embedded` to attach); `cluster-sample` accepts only `--messages` and `--timeout-secs`.
