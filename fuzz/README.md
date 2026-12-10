# `aeron-fuzz` — Coverage-Guided Fuzzing & Security PoC Verification

Standalone Cargo workspace for fuzzing `aeron-rust` without modifying root `Cargo.toml` or `Cargo.lock`.

## Offline Coverage-Guided ASan Runner (macOS / Linux Nightly)

Because `cargo-fuzz` / `libfuzzer-sys` is not vendored in the offline cargo cache, `fuzz/src/lib.rs` provides an in-process LLVM SanitizerCoverage (`__sanitizer_cov_8bit_counters_init`) + AFL-bucketed edge feedback engine compatible with `-Z sanitizer=address`.

### Build all 8 targets (with ASan + 8-bit inline edge counters)

On Apple Silicon (`aarch64-apple-darwin`; pass `--target` so build scripts / proc-macros are not sanitized):

```bash
RUSTFLAGS="-C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=3 -C llvm-args=-sanitizer-coverage-inline-8bit-counters -Z sanitizer=address" \
  cargo +nightly build --release --offline --manifest-path fuzz/Cargo.toml --target-dir fuzz/target --target aarch64-apple-darwin --bins
```

### Run a target

```bash
ASAN_OPTIONS=detect_leaks=0:quarantine_size_mb=64:allocator_may_return_null=1 \
FUZZ_SECONDS=30 \
RUST_BACKTRACE=1 \
  ./fuzz/target/aarch64-apple-darwin/release/ats_incoming_packet
```

Environment variables:
- `FUZZ_SECONDS` (default `30`): time budget in seconds.
- `FUZZ_MAX_ITERS` (optional): hard cap on total executions.
- `FUZZ_SEED` (default `0x4145524f4e5f434f`): SplitMix64 seed (hex with/without `0x` or decimal).
- `FUZZ_SLOW_MS` (default `500`): threshold in milliseconds to save slow inputs under `fuzz/artifacts/<target>/`.
- `FUZZ_STOP_ON_CRASH` (default `1`): stop on first panic and minimize crash artifact.
- `FUZZ_TRACE_LAST` (default `0`): set to `1` to flush `fuzz/artifacts/<target>/last-input.bin` before every exec (useful for capturing aborting signals such as stack overflows).

Replay a single input file deterministically:

```bash
./fuzz/target/aarch64-apple-darwin/release/sbe_schema_xml fuzz/artifacts/sbe_schema_xml/crash-...bin
```

## Run PoC Verification Suite

```bash
cargo run --release --offline --manifest-path fuzz/Cargo.toml --target-dir fuzz/target --example verify_findings
```

## Switching to `cargo +nightly fuzz` / libFuzzer on Linux CI

All 11 files in `fuzz/fuzz_targets/` are written with `#![cfg_attr(feature = "libfuzzer", no_main)]` and a `libfuzzer_sys::fuzz_target!` entry point gated by `#[cfg(feature = "libfuzzer")]`. On an online Linux x86_64/ARM64 CI runner:

1. Uncomment `libfuzzer-sys = { version = "0.4", optional = true }` in `fuzz/Cargo.toml` and change `libfuzzer = ["dep:libfuzzer-sys"]`.
2. Build and run with `cargo +nightly fuzz` or:
   ```bash
   RUSTFLAGS="-C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=3 -C llvm-args=-sanitizer-coverage-inline-8bit-counters -C llvm-args=-sanitizer-coverage-trace-compares -C llvm-args=-sanitizer-coverage-pc-table -Z sanitizer=address" \
     cargo +nightly run --release --features libfuzzer --manifest-path fuzz/Cargo.toml --target x86_64-unknown-linux-gnu --bin ats_incoming_packet -- -max_total_time=14400
   ```

## Coverage Note on `SessionAssembler` & Additional Targets

`aeron_cluster::codecs::SessionAssembler::{on_fragment, on_controlled_fragment}` is exercised directly in `archive_cluster_sequencer_codecs` (alongside all 43 `aeron-sequencer` codec decoders and bounded `BufferBuilder` assembly). Additional targets `selector_frame`, `sbe_codegen_proxy`, and `insights_http_parser` cover `aeron-selector` wire frames, `sbe-domain-mapper` proxy generation, and `aeron-insights` HTTP/Prometheus parsing without adding external dependencies.
