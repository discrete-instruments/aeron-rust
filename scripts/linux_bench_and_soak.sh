#!/usr/bin/env bash
set -euo pipefail

# Pinned Linux benchmark and multi-round release soak/fuzz runner.
# Usage: CPU_SET=0-3 SOAK_ROUNDS=5 AERON_SOAK_MSGS=200 AERON_FUZZ_ITERS=100000 ./scripts/linux_bench_and_soak.sh

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
CPU_SET="${CPU_SET:-0-3}"
PING_PINS="${PING_PINS:-0,1}"
SOAK_ROUNDS="${SOAK_ROUNDS:-3}"
AERON_SOAK_MSGS="${AERON_SOAK_MSGS:-100}"
AERON_FUZZ_ITERS="${AERON_FUZZ_ITERS:-100000}"

run_pinned() {
  if command -v taskset >/dev/null 2>&1; then
    taskset -c "$CPU_SET" "$@"
  else
    "$@"
  fi
}

echo "[1/4] Building release workspace & benchmark binaries..."
cargo build --release --workspace --bins --tests

echo "[2/4] Running pinned IPC throughput & ping-pong benchmarks..."
run_pinned "$TARGET_DIR/release/bench-ipc-throughput" --messages 2000000 --size 64
if [ -n "$PING_PINS" ]; then
  run_pinned "$TARGET_DIR/release/bench-ping-pong" --messages 500000 --size 32 --pin "$PING_PINS"
else
  run_pinned "$TARGET_DIR/release/bench-ping-pong" --messages 500000 --size 32
fi

echo "[3/4] Running release decoder fuzz suite (AERON_FUZZ_ITERS=$AERON_FUZZ_ITERS)..."
AERON_FUZZ_ITERS="$AERON_FUZZ_ITERS" cargo test --release -p aeron-system-tests --test decoder_fuzz_tests

echo "[4/4] Running $SOAK_ROUNDS release soak & crash-recovery rounds (AERON_SOAK_MSGS=$AERON_SOAK_MSGS)..."
for round in $(seq 1 "$SOAK_ROUNDS"); do
  echo "  -> soak round $round/$SOAK_ROUNDS"
  AERON_SOAK_MSGS="$AERON_SOAK_MSGS" run_pinned cargo test --release -p aeron-system-tests --test soak_tests
done
