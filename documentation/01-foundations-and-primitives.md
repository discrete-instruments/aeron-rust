# 01 — Foundations, Shared Memory & Concurrency Primitives

| Field | Value |
|---|---|
| **Crates** | [`aeron-common`](../crates/aeron-common/) (re-exports `agrona` `v3.0.1`) |
| **Binaries** | None |
| **Cargo features** | None |
| **Extension spec(s)** | [06 — Transport Security (ATS)](../docs/extensions/06-transport-security-ats.md) (shared wire/interceptor traits) |
| **Maturity** | Production-ready (pure Rust) |

## When to Use / When Not to Use

- **Use `aeron-common` directly when:** you are writing low-level tooling, custom `ChannelInterceptor`s, custom `Agent` runners, inspecting `cnc.dat` / `LogBuffers` / `DistinctErrorLog` / `CountersReader`, building `ChannelUri` strings programmatically, or loading `.properties` + `-D` overrides via `PropertyStore`.
- **Do not use `aeron-common` alone when:** you just want to publish or subscribe to streams (use [`aeron-client`](./04-client-publishing-subscribing-and-async.md)) or run a driver (use [`aeron-driver`](./03-media-driver-and-reliability.md)). Both re-export the user-facing types you normally need.

---

## Memory & File Layer (`MappedFile`, `AtomicBuffer`, `AlignedBuffer`)

Aeron avoids mutable-aliasing undefined behavior across `MAP_SHARED` IPC regions by backing shared-memory views with raw-pointer buffers rather than `&mut [u8]` slices.

- **`MappedFile` ([`mapped_file.rs`](../crates/aeron-common/src/mapped_file.rs)):** Wraps `Arc<agrona::io_util::MappedFile>`.
  - Lifecycle: `MappedFile::create_new(path, len, sparse)`, `MappedFile::map_existing(path, read_only)`.
  - Memory control: `pre_touch()`, `pre_touch_read()`, `pre_touch_write()`, `advise(MemoryAdvice)`, `lock_memory()`, `unlock_memory()`, `sync_range(offset, len)` (`msync` on Unix, `FlushViewOfFile` on Windows).
  - Views: `as_atomic_buffer()` (`unsafe` — caller must ensure the `MappedFile` outlives the returned `AtomicBuffer` and must not write through a read-only mapping) and `slice(offset, len) -> BufferSlice` (owned handle holding the `Arc<AgronaMappedFile>` alive safely).
  - Cross-platform file utilities: `read_at`, `read_exact_at`, `write_all_at`, `try_lock_file`, and `usable_space` (implemented for Unix and Windows; returns `Err` on unsupported targets).
- **`AtomicBuffer` ([`atomic_buffer.rs`](../crates/aeron-common/src/concurrent/atomic_buffer.rs)):** A 2-word `Copy` handle (`Send + Sync`) around a base pointer and `len_and_ro`.
  - Constructors: `from_unsafe_buffer`, `from_raw` (`unsafe`), `from_slice(&[u8])` (sets the high `READ_ONLY_BIT` on `len_and_ro` for Miri provenance safety), `from_mut_slice(&mut [u8])` (`unsafe`), `sub_buffer(offset, len)`, `bounds_check(offset, len)`.
  - Memory orderings: plain (`get_*` / `put_*`), relaxed, acquire/release (`*_ordered` / `get_long_volatile` / `put_long_ordered`), CAS (`compare_and_set_*`), and FAA (`get_and_add_*`).
  - String helpers: `put_string_ascii`, `try_get_string_ascii`.
- **`AlignedBuffer`:** Cache-line aligned (`CACHE_LINE_LENGTH = 64`) owned heap buffer wrapping `agrona::buffer::AtomicAlignedBuffer`.

---

## Lock-Free Concurrency Primitives (`aeron_common::concurrent`)

All concurrent IPC structures live in [`crates/aeron-common/src/concurrent/`](../crates/aeron-common/src/concurrent/mod.rs):

| Type | Pattern | Key Semantics & Safety |
|---|---|---|
| `ManyToOneRingBuffer` + `RingBufferClaim<'a>` | MPSC variable-length ring buffer (`cnc.dat` `to-driver`) | `try_claim(msg_type_id, len)` returns `Option<RingBufferClaim>`. **RAII safety:** `Drop` automatically aborts uncommitted claims (`HDR_TYPE_PAD`-style padding record) so panics or early returns never wedge the ring. `write`/`read` return `WriteResult::{Success, Full, Error}` and `ReadAction::{Abort, Break, Commit, Continue}`. |
| `BroadcastTransmitter` / `BroadcastReceiver` | SPMC broadcast buffer (`cnc.dat` `to-clients`) | `BroadcastReceiver` wraps `CopyBroadcastReceiver`; if a slow reader falls more than buffer capacity behind, `receive_next` detects the lap (`AeronError::BroadcastLapped`). |
| `ManyToOneConcurrentArrayQueue<T>` | Bounded lock-free MPSC queue | Used internally for zero-lock driver/conductor message passing. |
| `CountersManager` / `CountersReader` / `AtomicCounter` | 512B metadata + 128B value counter slots | `CountersManager` allocates/frees slots; `CountersReader` reads `type_id`, `key`, `label`, `registration_id`, `owner_id`, and atomic `i64` values. |
| `ReadableCounter` / `HeartbeatTimestamp` / `ChannelEndpointStatus` | Typed counter helpers ([`counters.rs`](../crates/aeron-common/src/counters.rs)) | `find_local_sockaddr`, `find_local_sockaddrs`, `resolve_wildcard_channel` resolve `:0` ephemeral ports from `DRIVER_LOCAL_SOCKADDR_TYPE_ID (14)` counters where `ChannelEndpointStatus::ACTIVE (1)`. |
| `DistinctErrorLog` | Deduplicated timestamped error log ([`error_log.rs`](../crates/aeron-common/src/concurrent/error_log.rs)) | Keys entries by `error_code:description` to avoid filling SHM with duplicate errors. Read via `read_error_log` / `has_errors`. **Note:** `HEADER_LENGTH = 24` and `RECORD_ALIGNMENT = 8` (via Agrona `DistinctErrorLog`, differing from `PORTING_ROADMAP.md` line 18 which says 32). |

---

## Agent Model & Idle Strategies

Aeron components implement [`Agent`](../crates/aeron-common/src/concurrent/agent.rs) (`on_start`, `do_work -> usize`, `on_close`, `role_name`) and execute under either:

- **`AgentRunner`:** Spawns a dedicated OS thread running `do_work()` in a loop, invoking `IdleStrategy::idle(work_count)` and forwarding errors to an `ErrorHandler` (`default_error_handler` by default). Stops cleanly on `close()` or `Drop`.
- **`AgentInvoker`:** Runs `on_start()`, single-step `invoke()`, and `on_close()` on the caller's thread (used by `ThreadingMode::Invoker`, `aeron-client`'s `use_conductor_agent_invoker`, and `SelectorDaemon`).
- **`CompositeAgent`:** Combines multiple `Agent`s onto a single thread (used by `ThreadingMode::Shared` and `SharedNetwork`).

### Idle Strategies (`idle_strategy.rs`)

| Strategy | Name (`idle_strategy_by_name`) | Behavior on `work_count == 0` | When to Use |
|---|---|---|---|
| `BusySpinIdleStrategy` | `"spin"` / `"busyspin"` | `std::hint::spin_loop()` | Dedicated pinned cores demanding lowest tail latency at 100% CPU |
| `YieldingIdleStrategy` | `"yield"` / `"yielding"` | `std::thread::yield_now()` | Shared cores where OS scheduler preemption is acceptable |
| `NoOpIdleStrategy` | `"noop"` | Does nothing | Manual `Invoker` loops where the caller controls pacing |
| `SleepingIdleStrategy` | `"sleep"` / `"sleeping"` | Sleeps fixed duration (`16 ms` default in client) | Low-CPU background clients / control loops |
| `BackoffIdleStrategy` | `"backoff"` (default) | Spins `10`× → yields `20`× → exponential sleep `1 µs`..`1 ms` | Best general-purpose default across driver agents |
| `ControllableIdleStrategy` | `"controllable"` | Dynamically switches mode via a CnC counter (`SYSTEM_COUNTER_ID_CONTROLLABLE_IDLE_STRATEGY = 22`) | Runtime-tunable deployments |

---

## Clocks, Bit Utilities & Event Logging

- **Clocks ([`clock.rs`](../crates/aeron-common/src/clock.rs)):** `NanoClock` (`SystemNanoClock`, `CachedNanoClock`) and `EpochClock` (`SystemEpochClock`, `CachedEpochClock`). Cached clocks avoid repeated OS clock syscalls inside tight agent duty cycles.
- **Bit & Parse Utilities (`bitutil.rs`, re-exported at root):**
  - Alignment: `align`, `align_i32`, `align_u64`, `is_aligned`, `is_power_of_two`, `CACHE_LINE_LENGTH` (`64`), `NULL_VALUE` (`-1`), `NULL_VALUE_I64` (`-1`).
  - Human-readable parsers: `parse_duration_ns("100ms")`, `parse_size("16m")` (supports `k`/`m`/`g` suffixes).
  - Versioning: `AERON_VERSION_MAJOR` (`1`), `AERON_VERSION_MINOR` (`55`), `AERON_VERSION_PATCH` (`0`), `AERON_VERSION_TXT` (`"1.55.0-SNAPSHOT"`), `semantic_version_compose`, `semantic_version_major`, `semantic_version_minor`, `semantic_version_patch`, `semantic_version_to_string`.
- **Event Code Types ([`logging.rs`](../crates/aeron-common/src/logging.rs)):** `EventCodeType` (`Driver = 0`, `Archive = 1`, `Cluster = 2`, `Standby = 3`, `Sequencer = 4`, `User = 0xFFFF`).

---

## Log Buffer Layout & `BufferClaim` ([`logbuffer/`](../crates/aeron-common/src/logbuffer/mod.rs))

Every Aeron stream (IPC or UDP) is backed by a 3-partition circular `LogBuffers`:

- **Layout:** 3 equal power-of-two term partitions (`64 KiB`..`1 GiB`) + a `4096`-byte `LogMetaDataDescriptor` tail section (see [Doc 12](./12-reference-abi-counters-and-index.md#log-buffer-metadata-offsets-logmetadatadescriptor) for exact byte offsets).
- **`Header` & `HeaderWriter`:** Wraps the 32-byte `DataHeaderFlyweight` (`frame_length`, `version`, `flags`, `type`, `term_offset`, `session_id`, `stream_id`, `term_id`, `reserved_value`).
- **`BufferClaim<'a>` RAII:** Returned by `try_claim`. Calling `commit()` release-stores the positive frame length so subscribers observe the message; calling `abort()`—or dropping `BufferClaim` without committing—marks the frame as `HDR_TYPE_PAD` (`0x00`) and release-stores positive length so subsequent messages are never blocked by a crashed/panicked claim.
- **Term Helpers:**
  - `term_reader` (`read`, `read_bounded`, `read_bounded_with_close`, `controlled_read_bounded_with_close`, returning `ControlledAction::{Abort, Break, Commit, Continue}`)
  - `term_scanner::scan_for_availability`, `term_block_scanner::scan`
  - `term_rebuilder::insert` (receiver packet insertion)
  - `term_gap_scanner::scan_for_gap`, `term_gap_filler::try_fill_gap` (loss detection and unreliable gap skip)
  - `term_unblocker::unblock_term` / `unblock_log_buffer` (recovers stalled uncommitted claims or crashed producers)

---

## Configuration Resolution (`PropertyStore`)

[`PropertyStore`](../crates/aeron-common/src/properties.rs) resolves configuration keys in strict precedence order (highest to lowest):

1. **Explicit overrides** (`set_override` / `-Dkey=value` CLI flags)
2. **Environment variables** (`lookup_env_property`: checks the exact key first, e.g. `aeron.dir`, then uppercases and replaces `.` and `-` with `_`, e.g. `AERON_DIR`)
3. **`.properties` files** (`load_file` / `load_str`; later files override earlier ones; supports Java `.properties` escapes and line continuations)
4. **Call-site default**

**Special rules:**
- Setting a property to `@null` (`SystemUtil::NULL_PROPERTY_VALUE`) in any higher tier suppresses lower tiers and causes `PropertyStore::get()` to return `None`.
- `PropertyStore::from_cli_args` treats bare `-Dkey` (without `=`) as `"true"`, whereas `aeronmd`'s own CLI parser explicitly rejects bare `-Dkey` and requires `-Dkey=value`.

---

## Unified Errors ([`error.rs`](../crates/aeron-common/src/error.rs))

- **`OfferError`** (non-allocating publish hot-path error):
  - `NotConnected` (`-1`), `BackPressured` (`-2`), `AdminAction` (`-3`, e.g., term rotation in progress), `Closed` (`-4`), `MaxPositionExceeded` (`-5`).
- **`ErrorCode`** (`#[repr(i32)]` `0..=14`, plus `UnknownCodeValue = -1`): wire/control-protocol error codes (`InvalidChannel = 1`, `UnknownSubscription = 2`, `UnknownPublication = 3`, `ChannelEndpointError = 4`, `UnknownCounter = 5`, `UnknownCommandTypeId = 6`, `MalformedCommand = 7`, `NotSupported = 8`, `UnknownHost = 9`, `ResourceTemporarilyUnavailable = 10`, `GenericError = 11`, `StorageSpace = 12`, `ImageRejected = 13`, `PublicationRevoked = 14`).
- **`AeronError`:** High-level enum (`Io`, `DriverTimeout`, `ClientTimeout`, `ConductorServiceTimeout`, `Registration`, `ControlProtocol`, `InvalidChannel`, `Configuration`, `StorageSpace`, `BroadcastLapped`, `BufferFull`, `IllegalArgument`, `IllegalState`, `Closed`, `VersionMismatch`, `ActiveDriver`).

> **Cross-links:** Channel URIs live in `channel_uri.rs` ([Doc 02](./02-channels-uris-and-messaging-patterns.md)); interceptor traits and ATS option headers live in `interceptor.rs` and `ats.rs` ([Doc 03](./03-media-driver-and-reliability.md), [Doc 05](./05-transport-security-ats.md)); `cnc.dat`, `command.rs`, and `protocol.rs` wire definitions are indexed in [Doc 12](./12-reference-abi-counters-and-index.md).

---

## Gotchas, Invariants & Known Limitations

- **`DistinctErrorLog` alignment:** `error_log.rs` uses `RECORD_ALIGNMENT = 8` and `HEADER_LENGTH = 24` (via Agrona), not `32` as stated in `PORTING_ROADMAP.md`.
- **`AtomicBuffer` lifetime:** `MappedFile::as_atomic_buffer()` is `unsafe` because `AtomicBuffer` is `Copy` and does not track the mmap's lifetime; prefer `MappedFile::slice()` (`BufferSlice`) whenever passing owned views across structs.
- **`BufferClaim` Drop safety:** Always let `BufferClaim` go out of scope or call `commit()`/`abort()` explicitly—never `mem::forget` an uncommitted `BufferClaim`, or the publication will stall until `publication_unblock_timeout_ns` (`15s` default) unblocks it.
