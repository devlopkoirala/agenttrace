"""Environment health check for AgentTrace (`make doctor`).

Checks kernel >= 5.15, root/sudo, Docker + Compose, BTF file, RAM/disk,
Python >= 3.11, and probes the live Ollama endpoint.
Prints PASS / FAIL / PENDING-LINUX with the measured value for each check.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

MIN_KERNEL = (5, 15)
MIN_RAM_GB = 8.0
MIN_DISK_GB = 40.0
MIN_PYTHON = (3, 11)
BTF_PATH_STR = "/sys/kernel/btf/vmlinux"
BTF_PATH = Path(BTF_PATH_STR)
OLLAMA_URL = os.environ.get("OLLAMA_HOST", "http://localhost:11434")


@dataclass
class CheckResult:
    name: str
    status: str  # PASS | FAIL | PENDING-LINUX
    measured: str


def _run(cmd: list[str]) -> tuple[int, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        out = (proc.stdout or proc.stderr).strip().splitlines()
        return proc.returncode, out[0] if out else ""
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return 127, str(exc)


def _parse_kernel(release: str) -> tuple[int, int] | None:
    parts = release.split("-")[0].split(".")
    if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
        return int(parts[0]), int(parts[1])
    return None


def check_python() -> CheckResult:
    ver = sys.version_info
    ok = (ver.major, ver.minor) >= MIN_PYTHON
    return CheckResult("python>=3.11", "PASS" if ok else "FAIL", f"{ver.major}.{ver.minor}.{ver.micro}")


def check_kernel() -> CheckResult:
    if platform.system() != "Linux":
        return CheckResult("kernel>=5.15", "PENDING-LINUX", f"{platform.system()} {platform.release()}")
    release = platform.release()
    parsed = _parse_kernel(release)
    ok = parsed is not None and parsed >= MIN_KERNEL
    return CheckResult("kernel>=5.15", "PASS" if ok else "FAIL", release)


def check_root() -> CheckResult:
    if platform.system() != "Linux":
        return CheckResult("root_or_sudo", "PENDING-LINUX", f"host={platform.system()}")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return CheckResult("root_or_sudo", "PASS", "euid=0 (root)")
    rc, out = _run(["sudo", "-n", "true"])
    if rc == 0:
        return CheckResult("root_or_sudo", "PASS", "passwordless sudo")
    return CheckResult("root_or_sudo", "FAIL", out or "not root and sudo -n failed")


def check_btf() -> CheckResult:
    if platform.system() != "Linux":
        return CheckResult("btf_vmlinux", "PENDING-LINUX", f"host={platform.system()} (expected {BTF_PATH_STR})")
    exists = BTF_PATH.exists()
    return CheckResult("btf_vmlinux", "PASS" if exists else "FAIL", f"{BTF_PATH} exists={exists}")


def check_docker() -> CheckResult:
    rc, out = _run(["docker", "--version"])
    return CheckResult("docker", "PASS" if rc == 0 else "FAIL", out or f"rc={rc}")


def check_docker_compose() -> CheckResult:
    rc, out = _run(["docker", "compose", "version"])
    return CheckResult("docker_compose", "PASS" if rc == 0 else "FAIL", out or f"rc={rc}")


def _total_ram_gb() -> float | None:
    if platform.system() == "Linux":
        try:
            for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
                if line.startswith("MemTotal:"):
                    kb = int(line.split()[1])
                    return kb / (1024 * 1024)
        except OSError:
            return None
    if platform.system() == "Windows":
        try:
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                return stat.ullTotalPhys / (1024**3)
        except Exception:
            return None
    return None


def check_ram() -> CheckResult:
    gb = _total_ram_gb()
    if gb is None:
        return CheckResult("ram>=8GB", "FAIL", "unable to determine")
    return CheckResult("ram>=8GB", "PASS" if gb >= MIN_RAM_GB else "FAIL", f"{gb:.1f} GB")


def check_disk() -> CheckResult:
    usage = shutil.disk_usage(Path.cwd())
    free_gb = usage.free / (1024**3)
    return CheckResult("disk_free>=40GB", "PASS" if free_gb >= MIN_DISK_GB else "FAIL", f"{free_gb:.1f} GB free")


def check_ollama() -> CheckResult:
    url = f"{OLLAMA_URL.rstrip('/')}/api/tags"
    try:
        with urllib.request.urlopen(url, timeout=3) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            models = [m.get("name", "") for m in payload.get("models", [])]
            summary = f"reachable ({len(models)} models: {', '.join(models[:3]) or 'none'})"
            return CheckResult("ollama", "PASS", summary)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return CheckResult("ollama", "FAIL", f"unreachable at {url} ({exc})")


def run_all() -> list[CheckResult]:
    return [
        check_python(),
        check_kernel(),
        check_root(),
        check_btf(),
        check_docker(),
        check_docker_compose(),
        check_ram(),
        check_disk(),
        check_ollama(),
    ]


def main() -> int:
    results = run_all()
    width = max(len(r.name) for r in results)
    for r in results:
        print(f"[{r.status:<13}] {r.name:<{width}} : {r.measured}")
    failed = [r for r in results if r.status == "FAIL"]
    pending = [r for r in results if r.status == "PENDING-LINUX"]
    print(f"\nSummary: {len(results) - len(failed) - len(pending)} PASS, {len(pending)} PENDING-LINUX, {len(failed)} FAIL")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
