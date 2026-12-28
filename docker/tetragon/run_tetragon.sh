#!/usr/bin/env bash
# T0.3: Run Tetragon standalone in Docker to capture exec, file-open, and TCP connect events.
# Flags verified against quay.io/cilium/tetragon:v1.2.0 --help:
#   --export-file-max-size-mb int   (default 10)  -> 100 MB
#   --export-file-max-backups int   (default 5)   -> 10 backups (~1 GB retention)
#   --export-file-perm string       (default 600) -> 644 (readable by host user)

set -euo pipefail

OUT_FILE="${1:-data/runs/tetragon_live.jsonl}"
POLICY_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="$(cd "$(dirname "$OUT_FILE")" && pwd)"
OUT_BASE="$(basename "$OUT_FILE")"
mkdir -p "$OUT_DIR"
touch "${OUT_DIR}/${OUT_BASE}"

echo "[T0.3] Starting Tetragon standalone (writing clean JSONL to ${OUT_DIR}/${OUT_BASE}, 100MB x 10 backups)..."

docker run -d --rm --name agenttrace-tetragon \
  --privileged \
  --pid=host \
  --cgroupns=host \
  -v /sys/kernel/btf/vmlinux:/var/lib/tetragon/btf:ro \
  -v /sys/kernel/debug:/sys/kernel/debug:ro \
  -v /sys/fs/bpf:/sys/fs/bpf \
  -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  -v "${POLICY_DIR}/agenttrace_policy.yaml:/etc/tetragon/agenttrace_policy.yaml:ro" \
  -v "${OUT_DIR}:/export" \
  quay.io/cilium/tetragon:v1.2.0 \
  --export-filename="/export/${OUT_BASE}" \
  --export-file-max-size-mb=100 \
  --export-file-max-backups=10 \
  --export-file-perm=644 \
  --tracing-policy=/etc/tetragon/agenttrace_policy.yaml
