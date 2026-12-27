#!/usr/bin/env bash
# T0.3: Run Tetragon standalone in Docker to capture exec, file-open, and TCP connect events.
# MUST be executed on the Ubuntu 24.04 VM with root, kernel >= 5.15, and BTF at /sys/kernel/btf/vmlinux.
# Output is written as JSONL to OUT_FILE (default: data/runs/tetragon_live.jsonl).

set -euo pipefail

OUT_FILE="${1:-data/runs/tetragon_live.jsonl}"
POLICY_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$(dirname "$OUT_FILE")"

echo "[T0.3] Starting Tetragon standalone (writing JSONL to $OUT_FILE)..."
echo "[T0.3] NOTE: Verify standalone flags in the Ubuntu 24.04 VM (Tetragon image version may differ)."

docker run --rm --name agenttrace-tetragon \
  --privileged \
  --pid=host \
  --cgroupns=host \
  -v /sys/kernel/btf/vmlinux:/var/lib/tetragon/btf:ro \
  -v /sys/kernel/debug:/sys/kernel/debug:ro \
  -v /sys/fs/bpf:/sys/fs/bpf \
  -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  -v "${POLICY_DIR}/agenttrace_policy.yaml:/etc/tetragon/agenttrace_policy.yaml:ro" \
  quay.io/cilium/tetragon:v1.2.0 \
  --export-filename=- \
  --tracing-policy=/etc/tetragon/agenttrace_policy.yaml \
  | tee "$OUT_FILE"
