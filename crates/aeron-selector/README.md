# aeron-selector

Single-threaded Aeron Transport Selector readiness daemon (`aeronsd`), Rust `SelectorClient`, and C/C++ FFI bindings (`libaeron_selector`).

## Architecture

- **`aeronsd` (`src/bin/aeronsd.rs`)**: Single-threaded readiness daemon using `mio` (epoll/kqueue) and an Aeron client instance. It polls monitored subscriptions and wakes sleeping clients when data becomes available. `aeron-selector` links `aeron-client` only (no dependency on `aeron-driver`).
- **`SelectorClient` (`src/client.rs`)**: Single-threaded (`!Send + !Sync`) TCP client bound 1:1 to an `Aeron` instance. Binding a second selector to the same `Aeron` client or accessing a handle from another thread fails safely (`AlreadyBound` / `WrongThread`).
- **C / C++ Headers (`include/`)**:
  - `aeron_selector.h`: C FFI (`aeron_selector_connect_raw`, `aeron_selector_register_subscription_raw`, `aeron_selector_register_subscription_by_id`, `aeron_selector_unregister_subscription`, `aeron_selector_unregister_subscription_raw`, `aeron_selector_await_ready`, `aeron_selector_ready_count`, `aeron_selector_ready_id_at`, `aeron_selector_close`, `aeron_selector_errmsg`).
  - `AeronSelector.h`: RAII C++ wrapper (`aeron::selector::SelectorClient`).
  - `aeron_selector_version.h`: Selector library version constants (`0.3.0`).

## CLI Options (`aeronsd`)

- `-h`, `--help` — Print usage and exit `0`.
- `-v`, `--version` — Print selector version/commit and exit `0`.
- `-d`, `--dir <path>` — Aeron directory (`aeron.dir`, must be non-empty).
- `-a`, `--address <ip:port>` — Control TCP bind address (`aeron.selector.address`, default `127.0.0.1:0`).
- `-t`, `--cycle-threshold-ns <ns>` — Cycle threshold in nanoseconds (`aeron.selector.cycle.time.threshold`, default `1000000000`).
- `-c`, `--client-id <id>` — Selector daemon client identifier (`aeron.selector.client.id`, default `1`).
- Also accepts `-Dkey=value` overrides and positional `.properties` files.
- Flushes stdout after every line when piped and exits cleanly with `0` on `SIGINT` / `SIGTERM`.

## Counters (`AeronStat`)

| Type ID | Name | Semantics |
| --- | --- | --- |
| `300` | `SELECTOR_CLIENTS_COUNTER_TYPE_ID` | Label carrier (`clientId`, `version`, `commit`, `pid`, `address`); numeric value stays `0`. |
| `301` | `SELECTOR_SUBSCRIPTIONS_COUNTER_TYPE_ID` | Active registered subscription count gauge. |
| `302` | `SELECTOR_MAX_CYCLE_TIME_TYPE_ID` | Worst observed daemon duty-cycle latency (ns). |
| `303` | `SELECTOR_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID` | Duty-cycle breach counter (label includes `threshold=<ns>ns`). |

## Compatibility

- Selector wire protocol: `0.3.0` (`major.minor` must match between client and daemon).
- Duplicate `SelectorClient` connections sharing the same `Aeron` `clientId` are rejected.
- Minimum Media Driver version: `1.43.0`.
