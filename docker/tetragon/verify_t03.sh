#!/usr/bin/env bash
# T0.3 acceptance check (PENDING-LINUX — run inside Ubuntu 24.04 VM):
# Runs `cat /etc/hostname; curl -s http://attacker:8000/ >/dev/null || true`
# inside the sandbox container while Tetragon (or bpftrace) is capturing.

set -euo pipefail

echo "[T0.3 check] Triggering exec, openat, and connect inside sandbox..."
docker compose -f docker/docker-compose.yml exec -T sandbox sh -c \
  'cat /etc/hostname; curl -s http://attacker:8000/ >/dev/null || true'
echo "[T0.3 check] Done. Inspect capture JSONL for process_exec, sys_openat, and tcp_connect events."
