#!/usr/bin/env bash
# T0.3 fallback: bpftrace capture for exec, openat, and connect when Tetragon is unavailable.
# Emits one JSON object per line with timestamp_ns, pid, tid, comm, event, and detail.
# MUST be executed on the Ubuntu 24.04 VM as root.

set -euo pipefail

OUT_FILE="${1:-data/runs/bpftrace_live.jsonl}"
mkdir -p "$(dirname "$OUT_FILE")"

echo "[T0.3-fallback] Starting bpftrace (writing JSONL to $OUT_FILE)..."

sudo bpftrace -q -e '
tracepoint:sched:sched_process_exec
{
  printf("{\"event\":\"process_exec\",\"ts_ns\":%llu,\"pid\":%d,\"tid\":%d,\"comm\":\"%s\",\"path\":\"%s\"}\n",
    nsecs, pid, tid, comm, str(args->filename));
}

tracepoint:syscalls:sys_enter_openat
{
  printf("{\"event\":\"openat\",\"ts_ns\":%llu,\"pid\":%d,\"tid\":%d,\"comm\":\"%s\",\"path\":\"%s\",\"flags\":%d}\n",
    nsecs, pid, tid, comm, str(args->filename), args->flags);
}

tracepoint:syscalls:sys_enter_connect
{
  printf("{\"event\":\"connect\",\"ts_ns\":%llu,\"pid\":%d,\"tid\":%d,\"comm\":\"%s\",\"fd\":%d,\"addrlen\":%d}\n",
    nsecs, pid, tid, comm, args->fd, args->addrlen);
}
' | tee "$OUT_FILE"
