#!/usr/bin/env bash
# Run the benchmark harness inside a locked-down container.
# Usage: benchmarks/run_isolated.sh SAMPLES_DIR [LABELS_JSON]
#   SAMPLES_DIR  directory of sample roots (see run_sample.py), mounted READ-ONLY
#   LABELS_JSON  optional labels file, mounted read-only
# The result JSON lands in benchmarks/results/<timestamp>.json (the only writable mount).
#
# Isolation: no network, read-only root fs, no capabilities, no privilege escalation,
# memory and process limits, non-root user, nothing from the host environment passed in.
# This is a container, not a VM: for the nastiest samples prefer a disposable VM.
set -eu
cd "$(dirname "$0")/.."
SAMPLES=${1:?usage: run_isolated.sh SAMPLES_DIR [LABELS_JSON]}
LABELS=${2:-}
SAMPLES=$(cd "$SAMPLES" && pwd)
OUT=benchmarks/results
mkdir -p "$OUT"
STAMP=$(date +%Y%m%d-%H%M%S)

docker build -q -f benchmarks/Dockerfile -t chain-guard-bench . >/dev/null

ARGS=(--samples /samples --out "/results/$STAMP.json")
MOUNTS=(-v "$SAMPLES:/samples:ro" -v "$(pwd)/$OUT:/results")
if [ -n "$LABELS" ]; then
  MOUNTS+=(-v "$(cd "$(dirname "$LABELS")" && pwd)/$(basename "$LABELS"):/labels.json:ro")
  ARGS+=(--labels /labels.json)
fi

docker run --rm \
  --network none \
  --read-only --tmpfs /tmp:rw,size=256m \
  --cap-drop ALL --security-opt no-new-privileges \
  --memory 1g --pids-limit 256 \
  --env-file /dev/null \
  "${MOUNTS[@]}" \
  chain-guard-bench "${ARGS[@]}"
echo "result: $OUT/$STAMP.json"
