# Transport Selector

## 1. Model

Continuous polling is the default and the lowest-latency option, but it burns a core per
subscriber regardless of traffic. Selector lets the application thread **sleep** when no
subscription has data, and wakes it from the OS the moment a message arrives. The trade is a
small added latency for a large reduction in CPU, which is the right trade for low-rate
subscriptions and the wrong one for the critical path.

An application uses **two** clients:

- the ordinary Aeron client, which still owns subscriptions, publications, send and receive;
- the selector client, which does nothing but wait for readiness.

Readiness is decided by a separate single-threaded daemon using the Aeron C API across the
`Subscription`s and `Image`s in play.

## 2. Components

### 2.1 `aeronsd`

Single-threaded native daemon, one process, serving every selector client for a given media
driver. It polls for data availability and signals the waiting client. **Linux only** — it
is built on `epoll`.

Start it after a media driver `1.43.0`+ is running:

```sh
$ aeronsd
```

On start it writes a message to stdout and allocates counters in `AeronStat`:

```
 37 :                    0 - aeronsd clients: clientId=1 version=0.0.1-SNAPSHOT commit=6b7860b8f3 pid=42912 address=127.0.0.1:45135
 38 :                    0 - aeronsd subscriptions: clientId=1
 39 :            2,029,239 - aeronsd max cycle time in ns: clientId=1
 40 :                    0 - aeronsd cycle time threshold exceeded count: clientId=1 threshold=1000000000ns
```

`aeronsd -h` lists the options. Buffering: stdout is flushed after every message when not
attached to a terminal, so a redirected log is live.

Termination: `SIGINT` and `SIGTERM` both shut down gracefully with exit status `0`.

### 2.2 Client library

Language-specific; the C form is `libaeron_selector.so` with `aeron_selector.h`,
`AeronSelector.h` and `aeron_selector_version.h`. Requires the Aeron C client, or the Aeron
C wrapper client, or the Aeron Java client depending on binding.

Distribution layout:

```
aeron-selector/
├── bin/
│   └── aeronsd
├── extensions-build.info
├── include/
│   ├── aeron_selector.h
│   ├── AeronSelector.h
│   └── aeron_selector_version.h
├── lib/
│   ├── libaeron_selector.so
│   └── libaeron.so
└── README.md
```

`aeronsd` and `libaeron_selector.so` link against `libaeron`, **not** `libaeron_driver`: the
only driver-side information needed is the Aeron version, which
`AERON_SYSTEM_COUNTER_AERON_VERSION` (from `libaeron_driver`) and
`AERON_SYSTEM_COUNTER_ID_AERON_VERSION` (from `libaeron`) both expose. `libaeron` ships
beside the daemon, and the daemon's rpath is set the same way as `aeronmd`'s.

## 3. Semantics

- **Await with timeout.** A selector read blocks up to a caller-supplied timeout and returns
  whether anything is ready. The application then polls the relevant subscriptions for the
  ready window and returns to waiting.
- **1:1 client to selector.** All subscriptions of one Aeron client instance use that
  client's one selector instance. Two selectors against one Aeron client is a validation
  error.
- **One thread.** All subscriptions and images under a selector share a single application
  thread for the notification and the processing that follows.
- **Not thread-safe.** Never call a selector instance from more than one thread.
- **Latency.** Waking a sleeping thread costs time; the selector is expected to add some.

## 4. Counters

Type ids are already reserved in the OSS baseline (`AeronCounters`), so the daemon only
allocates with them:

| Type id | Constant | Label template |
|---|---|---|
| 300 | `SELECTOR_CLIENTS_COUNTER_TYPE_ID` | `aeronsd clients: clientId=<id> version=<v> commit=<sha> pid=<pid> address=<ip:port>` |
| 301 | `SELECTOR_SUBSCRIPTIONS_COUNTER_TYPE_ID` | `aeronsd subscriptions: clientId=<id>` |
| 302 | `SELECTOR_MAX_CYCLE_TIME_TYPE_ID` | `aeronsd max cycle time in ns: clientId=<id>` |
| 303 | `SELECTOR_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID` | `aeronsd cycle time threshold exceeded count: clientId=<id> threshold=<ns>ns` |

Counter 300 is a label carrier (value stays `0`). 301 is a gauge. 302 is the worst observed
daemon cycle in nanoseconds. 303 is a breach counter.

The client id is assigned per connection; `version`, `commit` and `pid` identify the build
and process. The threshold is carried in the label rather than as a separate counter, so the
breach count and the threshold it was measured against are always read together.

In `AeronStat` output the leading integer is the counter **index** in the counters file, not
the type id — e.g. `39 : 2,029,239 - aeronsd max cycle time in ns` is index 39 holding a
type 302 counter.

## 5. Compatibility

- Client and daemon versions must agree; a `0.2.0` client will not talk to a `0.1.x`
  daemon.
- Multiple selector clients for one Aeron client are rejected as of `0.2.0`.
- Media driver `1.43.0` minimum.

## 6. Port plan

Two deliverables:

1. **Daemon.** `crates/aeron-selector/src/bin/aeronsd.rs`. Rust has no reason to spawn a
   process for this, but the wire contract is the point, so the daemon stays a separate
   binary. Use `epoll` via `mio` on Linux; readiness is computed by polling the driver-side
   subscription and image state through the Aeron client. Single-threaded duty cycle with an
   HDR-histogram cycle timer for counters 39/40.
2. **Client.** `crates/aeron-selector/src/lib.rs` plus an `aeron_selector.h` FFI surface for
   C compatibility. Shape:

```rust
pub struct SelectorClient { /* 1:1 with an Aeron client */ }

impl SelectorClient {
    pub fn await_ready(&mut self, timeout: Duration) -> Result<usize, SelectorError>;
}
```

Bind the client to the Aeron client at construction and reject a second binding.

Control socket: the daemon listens on loopback, the client connects. Register the
subscription set on the daemon, receive readiness, tear down on close. Keep the protocol
version in the handshake so mismatched versions fail loudly, as `0.2.0` does.

Counters go through the existing `CountersManager`, with the threshold in the label.

## 7. Verification checklist

- [ ] `aeronsd` binds an ephemeral loopback port and prints the client line with
      `clientId`, `version`, `commit`, `pid`, `address`.
- [ ] Counter 40 label carries `threshold=<ns>ns` and matches the configured value.
- [ ] Two selectors on one Aeron client rejected.
- [ ] `SIGINT` and `SIGTERM` exit `0`.
- [ ] Stdout flushed per line when not a tty.
- [ ] Cross-thread use from two threads produces a use-after-move style failure, not
      corruption.
- [ ] `aeronsd` runs against media driver `1.43.0`.
- [ ] `libaeron_selector` and `aeronsd` link only `libaeron`.
- [ ] Version mismatch in handshake refused.
- [ ] Await returns immediately when data is already pending, without sleeping.
