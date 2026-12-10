# 04 — Client Messaging: Core, Async Futures & Transport Selector

| Field | Value |
|---|---|
| **Crates** | [`aeron-client`](../crates/aeron-client/), [`aeron-async`](../crates/aeron-async/), [`aeron-selector`](../crates/aeron-selector/) |
| **Binaries** | `aeronsd` (from `aeron-selector`; also builds `libaeron_selector` `rlib` + `cdylib` with C/C++ headers) |
| **Cargo features** | None |
| **Extension spec(s)** | [05 — Transport Selector](../docs/extensions/05-transport-selector.md) |
| **Maturity** | Production-ready (pure Rust) |

## When to Use / When Not to Use

| API Layer | Use When | Avoid When |
|---|---|---|
| **`aeron-client`** | You want lowest tail latency, zero heap allocations on the hot path, tight poll/spin loops, or full control over `BufferClaim` / `ControlledAction` / `Image`. | You must integrate inside a Tokio/`async-std` task without blocking an executor thread, or sleep across 100s of idle subscriptions. |
| **`aeron-async`** | You are writing `async`/`.await` application code with any Rust executor and want non-blocking futures with backoff waking. | You need absolute minimum nanosecond RTT (the background waker timer adds microsecond wakeups unless using `YieldImmediate`). |
| **`aeron-selector` (`aeronsd`)** | One process blocks on dozens/hundreds of low-traffic subscriptions (or embeds from C/C++ via `cdylib`) and wants kernel-level `kqueue`/`epoll` wakeup instead of spinning. | Every subscription receives continuous high-rate traffic (normal `Subscription::poll` is faster and avoids a TCP hop to `aeronsd`). |

---

## Core Client (`aeron-client`)

### Connecting & Client `Context`

[`aeron_client::Context`](../crates/aeron-client/src/context.rs) reads environment variables on `Context::new()` (it does **not** have a `from_property_store` constructor):

| Env Var / Field | Default | Meaning |
|---|---|---|
| `AERON_DIR` | `default_aeron_dir()` | Directory containing `cnc.dat` and log buffers. |
| `AERON_DRIVER_TIMEOUT` | `10_000` ms | Driver liveness timeout before client errors. |
| `AERON_CLIENT_RESOURCE_LINGER_DURATION` | `3s` | Linger before freeing client-owned resources. |
| `AERON_CLIENT_CLOSE_LINGER_DURATION` | `0` | Delay before closing client resources. |
| `AERON_CLIENT_IDLE_SLEEP_DURATION` | `16ms` | Builds client conductor `SleepingIdleStrategy`. |
| `AERON_CLIENT_PRE_TOUCH_MAPPED_MEMORY` | `false` | Pre-touches mapped log buffers on open. |
| `AERON_CLIENT_NAME` | `""` | Client label (truncated to `100` bytes on UTF-8 boundary). |
| `keepalive_interval_ns` | `500ms` | Heartbeat cadence to `DriverConductor`. |
| `use_conductor_agent_invoker` | `false` | When `true`, caller drives conductor via `aeron.conductor_do_work()`. |

`Context` also registers optional event callbacks: `AvailableImageHandler`, `UnavailableImageHandler`, `AvailableCounterHandler`, `UnavailableCounterHandler`, `CloseClientHandler`, and `PublicationErrorFrameHandler`.

### `Aeron` Lifecycle & Registrations

[`Aeron::connect(ctx)`](../crates/aeron-client/src/aeron.rs) maps `cnc.dat` (`CncFile`), validates driver readiness, and starts `ClientConductorAgent` (or prepares manual `conductor_do_work()`):

- **Synchronous & async-poll registrations:** `add_publication` / `async_add_publication`, `add_exclusive_publication` / `async_add_exclusive_publication`, `add_subscription` / `async_add_subscription` (and `*_with_handlers`), `add_counter` / `async_add_counter`, `add_static_counter` / `async_add_static_counter`. `AsyncRegistration<T>` exposes `correlation_id()` and non-blocking `poll() -> Result<Option<T>>`.
- **Utilities:** `get_next_available_session_id(stream_id)`, `Aeron::request_driver_termination(dir, token)`, `counters_reader()`, `try_bind_selector()`, `close()` (and `Drop`).

### `ExclusivePublication` vs `ConcurrentPublication`

| Property | `ExclusivePublication` | `ConcurrentPublication` |
|---|---|---|
| **Thread safety** | `Send`, **`!Sync`** | `Send + Sync` (returned as `Arc<ConcurrentPublication>`) |
| **Hot-path `&` mutability** | Takes **`&mut self`** (compile-time single-writer exclusivity) | Takes **`&self`** (multi-producer FAA tail updates) |
| **Position limit cache** | Maintains local `position_limit_cache` + non-FAA writes | Atomic term tail + shared `position_limit` read |
| **Extra block/padding APIs** | `append_padding`, `append_padding_raw`, `validate_block`, `offer_block`, `offer_block_raw` *(panics if `validate_block` fails)* | Standard `offer*` and `try_claim` |

Shared publication methods ([`publication.rs`](../crates/aeron-client/src/publication.rs)):
- **Publishing:** `offer`, `offer_with_reserved_value`, `offer_two`, `offer_vectored`, `offer_with_reserved_value_supplier`, `try_claim(length) -> Result<(i64, BufferClaim<'_>), OfferError>`.
- **Error handling (`OfferError`):** Every `offer*` and `try_claim` returns `Result<i64, OfferError>` (`NotConnected`, `BackPressured`, `AdminAction`, `Closed`, `MaxPositionExceeded`). Retry on `BackPressured` and `AdminAction` (and `NotConnected` while awaiting subscribers).
- **`BufferClaim<'a>` safety:** Write payload via `claim.put_bytes(...)` / `claim.buffer()` and call `claim.commit()`. If dropped without `commit()`, `BufferClaim::drop` automatically converts the frame into `HDR_TYPE_PAD` so the stream never wedges.
- **Lifecycle & MDC:** `revoke()`, `revoke_on_close()`, `close()` (+ `Drop`), `add_destination`, `remove_destination`, `remove_destination_by_id` (and `async_*`), `local_socket_addresses()`, `available_window()`, `position_limit()`, `channel_status()`.

### `Subscription`, `Image` & Fragment Reassembly

- **`Subscription` ([`subscription.rs`](../crates/aeron-client/src/subscription.rs)):**
  - Uses a thread-local 8-slot `SUBSCRIPTION_IMAGE_CACHE` keyed by `(instance_id, images_version)` so `poll` and `controlled_poll` incur **zero heap allocations** (verified by [`zero_alloc_hot_path.rs`](../crates/aeron-client/tests/zero_alloc_hot_path.rs) using a custom `CountingAlloc` global allocator).
  - Polling: `poll`, `controlled_poll`, `block_poll`, `raw_poll`.
  - Inspection & MDS: `images()`, `image_at_index`, `image_by_session_id`, `for_each_image`, `resolved_endpoint()`, `try_resolve_channel_endpoint_port()`, `local_socket_addresses()`, `add_destination` / `remove_destination` (and `async_*`).
- **`Image` ([`image.rs`](../crates/aeron-client/src/image.rs)):**
  - Enforces non-reentrant polling via `PollGuard` (`AtomicBool` CAS; nested or concurrent polls on the same `Image` return `0`).
  - Methods: `poll`, `controlled_poll`, `bounded_poll`, `bounded_controlled_poll`, `block_poll`, `raw_poll`, `has_available_data()`, `has_available_data_at(pos)`, `set_position(pos)`, `reject(reason)`, `mtu_length()`, `active_transport_count()`, `is_end_of_stream()`, `end_of_stream_position()`, `is_publication_revoked()`.
- **`ControlledAction` semantics:**
  - `Continue`: advance local offset and flush subscriber position at poll end.
  - `Commit`: advance and flush `subscriber_position` immediately.
  - `Break`: advance through current fragment and stop polling.
  - `Abort`: stop without advancing past current fragment (on `Subscription::controlled_poll`, stops across all remaining images too).
- **Fragment Assemblers ([`fragment_assembler.rs`](../crates/aeron-client/src/fragment_assembler.rs)):**
  - Multi-session (`Subscription`): `FragmentAssembler` and `ControlledFragmentAssembler` (using stack `InlineHeader` scratch so `Abort` restores `BufferBuilder` limits cleanly).
  - Single-session (`Image`): `ImageFragmentAssembler` and `ImageControlledFragmentAssembler`.

```rust
use aeron_client::{
    Aeron, Context, FragmentAssembler, OfferError,
};
use aeron_common::logbuffer::Header;

let aeron = Aeron::connect(Context::new())?;
let sub = aeron.add_subscription("aeron:ipc", 1001)?;
let mut pub_ = aeron.add_exclusive_publication("aeron:ipc", 1001)?;

while !pub_.is_connected() {
    std::hint::spin_loop();
}

// 1. Copy-based offer
loop {
    match pub_.offer(b"hello aeron") {
        Ok(_pos) => break,
        Err(OfferError::BackPressured | OfferError::AdminAction) => std::hint::spin_loop(),
        Err(e) => return Err(aeron_common::AeronError::IllegalState(e.to_string())),
    }
}

// 2. Zero-copy try_claim (Drop auto-aborts to padding if not committed)
if let Ok((_pos, mut claim)) = pub_.try_claim(16) {
    claim.put_bytes(b"zero-copy-frame!");
    claim.commit();
}

// 3. Zero-allocation fragment reassembly poll
let mut assembler = FragmentAssembler::new(|msg: &[u8], hdr: &Header| {
    println!("session={} len={} msg={:?}", hdr.session_id(), msg.len(), msg);
});
while sub.poll(|data, hdr| assembler.on_fragment(data, hdr), 10) > 0 {}
```

---

## Executor-Agnostic Futures (`aeron-async`)

[`aeron-async`](../crates/aeron-async/src/lib.rs) wraps `aeron-client` in standard `std::future::Future` types with **no Tokio or `async-std` dependency**:

- **`PollStrategy` ([`waker.rs`](../crates/aeron-async/src/waker.rs)):**
  - `PollStrategy::YieldImmediate`: calls `cx.waker().wake_by_ref()` immediately when not ready.
  - `PollStrategy::Backoff { initial, max }` *(default: `initial = 50 µs`, `max = 1 ms`)*: registers the task's `Waker` on a lazy singleton background thread (`"aeron-async-waker"`) backed by a `BTreeMap<(Instant, u64), Waker>` + `Condvar`. Never sleeps on executor threads, deduplicates via `will_wake`, tolerates poisoned mutexes or panicking wakers, and cancels on completion or `Drop`.
- **Wrappers & Futures:**
  - `AsyncPublication` (wraps `Arc<ConcurrentPublication>`): `wait_connected() -> WaitConnected`, `offer(&[u8]) -> OfferFuture`, `try_claim_and_commit(len, fill) -> ClaimCommitFuture`.
  - `AsyncExclusivePublication` (wraps `ExclusivePublication`, preserving `&mut self` single-writer exclusivity): `wait_connected() -> WaitConnected`, `offer(&mut self, &[u8]) -> ExclusiveOfferFuture`.
  - `AsyncSubscription` (wraps `Subscription`): `next_fragment() -> NextFragmentFuture`, `next_message() -> NextMessageFuture` (reassembles fragmented messages per `session_id`, caps at 64 fragments per poll and re-wakes if capped, and prunes builders for closed images).

```rust
use aeron_async::{AsyncExclusivePublication, AsyncSubscription, PollStrategy};

// Inside any async fn (Tokio, smol, futures::executor::block_on, etc.):
let mut async_pub = AsyncExclusivePublication::with_strategy(
    exclusive_pub,
    PollStrategy::default(),
);
let mut async_sub = AsyncSubscription::new(subscription);

async_pub.wait_connected().await?;
let pos = async_sub.inner().image_count(); // underlying sync handles remain accessible
let _pos = async_pub.offer(b"async payload").await?;
let msg: Vec<u8> = async_sub.next_message().await?;
```

---

## Transport Selector (`aeron-selector` & `aeronsd`)

[`aeron-selector`](../crates/aeron-selector/) moves busy subscription polling out of your application into a single-threaded [`SelectorDaemon`](../crates/aeron-selector/src/daemon.rs) (`aeronsd`) powered by `mio::Poll` (`kqueue`/`epoll`).

### How It Works

1. `aeronsd` connects to the Media Driver using `use_conductor_agent_invoker = true`, checks `SYSTEM_COUNTER_ID_AERON_VERSION >= 1.43.0`, and binds a non-blocking **TCP** listener (`aeron.selector.address`, default `127.0.0.1:0`).
2. `SelectorClient::connect(&aeron, addr)` enforces a **1:1 binding** to the `Aeron` client via `aeron.try_bind_selector()` (returning `SelectorError::AlreadyBound` if a second client tries to bind the same `Aeron` handle).
3. Calling `register_subscription(&sub)` resolves `:0` wildcard channels via `resolve_wildcard_channel` and registers `(sub_registration_id, stream_id, channel)` with `aeronsd`.
4. `SelectorDaemon` subscribes to the stream inside `aeronsd` and advances its own `Image` positions to track the app's `DRIVER_SUBSCRIPTION_POSITION_TYPE_ID (4)` counters so the daemon never back-pressures the publisher.
5. `SelectorClient::await_ready(timeout)` blocks on the TCP socket until `ReadyNotify` arrives, then populates `ready_registration_ids()`.

### `aeronsd` CLI, Config & Counters

```bash
cargo run --release -p aeron-selector --bin aeronsd -- \
  -d /dev/shm/aeron-prod \
  -a 127.0.0.1:40999 \
  -t 1000000000 \
  -c 1
```

| CLI Flag | Property Key | Default | Notes |
|---|---|---|---|
| `-d`, `--dir <path>` | `aeron.dir` | `default_aeron_dir()` | Aeron directory |
| `-a`, `--address <ip:port>` | `aeron.selector.address` | `127.0.0.1:0` | TCP bind `SocketAddr` |
| `-t`, `--cycle-threshold-ns <ns>` | `aeron.selector.cycle.time.threshold` | `1_000_000_000` (1 s) | Must be `> 0`; tracked via `CycleHistogram` |
| `-c`, `--client-id <id>` | `aeron.selector.client.id` | `1` | Daemon counter label ID |
| `-Dkey=value` / `[file.properties]` | Any above | — | Standard `PropertyStore` precedence |

- **Wire protocol (`0.2.0`, `SELECTOR_COMMIT = "rust-1.55.0"`):** `[4B u32_le payload_len][1B msg_type][body...]` (`MAX_FRAME_PAYLOAD_LEN = 64 KiB`). Frame types: `0x01 ClientHello`, `0x02 ServerHello`, `0x03 RegisterSubscription`, `0x04 UnregisterSubscription`, `0x05 Ack`, `0x06 WaitReady`, `0x07 ReadyNotify`, `0x08 Close`, `0x7F Error` (`1`=version mismatch, `2`=duplicate client, `3`=invalid request, `4`=driver error). Compatibility requires matching `(major, minor)`.
- **Daemon Counters (`300..=303`):** `300` clients, `301` subscriptions, `302` max cycle time (ns), `303` cycle threshold exceeded count.

### C & C++ FFI (`cdylib`)

`crates/aeron-selector` compiles both `rlib` and `cdylib` (`libaeron_selector`), exposing [`include/aeron_selector.h`](../crates/aeron-selector/include/aeron_selector.h), [`include/aeron_selector_version.h`](../crates/aeron-selector/include/aeron_selector_version.h) (`0.2.0`), and header-only C++ RAII wrapper [`include/AeronSelector.h`](../crates/aeron-selector/include/AeronSelector.h) (`aeron::selector::SelectorClient`):

- `aeron_selector_version_text`, `aeron_selector_version_major`, `aeron_selector_version_minor`, `aeron_selector_version_patch`
- `aeron_selector_connect_raw(out_selector, aeron_handle, daemon_addr)`
- `aeron_selector_register_subscription_raw(selector, subscription_handle, resolved_channel_override)`
- `aeron_selector_unregister_subscription_raw(selector, registration_id)`
- `aeron_selector_await_ready(selector, timeout_ns) -> int64_t` (`>= 0` count, `-1` on error)
- `aeron_selector_ready_count(selector)`, `aeron_selector_ready_id_at(selector, index)`
- `aeron_selector_close(selector)`, `aeron_selector_errmsg()` (thread-local NUL-terminated error string)

All FFI entry points wrap calls in `std::panic::catch_unwind` and enforce strict creator-thread affinity.

---

## Gotchas, Invariants & Known Limitations

- **`SelectorClient` is `!Send` + `!Sync`:** Both Rust `SelectorClient` (`PhantomData<*mut ()>`) and C FFI `aeron_selector_t` verify the calling `ThreadId` at runtime (`SelectorError::WrongThread`), including on `close`.
- **`SelectorDaemon` transport:** Binds a TCP `SocketAddr` (`TcpListener::bind`), not a Unix domain socket.
- **`Image` non-reentrancy:** Calling `Image::poll` from inside an `Image::poll` callback on the same `Image` immediately returns `0` because of `PollGuard`.
- **`ExclusivePublication::offer_block_raw` panics** if `validate_block` fails; prefer `offer_block` which returns `Result<i64, OfferError>` after validation or check `validate_block` first.
- **`aeron_client::Context` has no `from_property_store`:** Configure client settings via `Context::set_*` methods or the `AERON_*` environment variables read in `Context::new()`.
