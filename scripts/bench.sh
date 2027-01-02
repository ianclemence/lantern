#!/usr/bin/env bash
# Empirical performance probes. Release build, warm cache, medians.
#
#   scripts/bench.sh
#
# The probes are ignored tests so a normal `cargo test` never pays for them.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== core hot paths =="
cargo test -p lantern-core --release --test perf_probe probe_hotpath -- --ignored --nocapture

echo "== storage hot paths =="
cargo test -p lantern-core --release --test perf_probe -- --ignored --nocapture

echo
echo "== report rendering =="
cargo test -p lantern-agent --release --test perf_probe -- --ignored --nocapture

echo
echo "== chat transcript rendering =="
cargo test -p lantern-cli --release --bin lantern -- --ignored --nocapture probe_transcript_render

echo
echo "== CLI cold commands (warm page cache) =="
cargo build --release --bin lantern >/dev/null
BIN=./target/release/lantern python3 - <<'PY'
import os, subprocess, time, statistics
bin = os.environ["BIN"]
cmds = [
    ("version", [bin, "--version"]),
    ("status", [bin, "status"]),
    ("flows", [bin, "flows"]),
    ("reports", [bin, "reports"]),
    ("tools", [bin, "tools"]),
    ("skills", [bin, "skills", "list"]),
]
for name, cmd in cmds:
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    samples = []
    for _ in range(20):
        t = time.perf_counter()
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        samples.append((time.perf_counter() - t) * 1000)
    print(f"{name:10s} median {statistics.median(samples):8.1f} ms  min {min(samples):8.1f}")
PY
