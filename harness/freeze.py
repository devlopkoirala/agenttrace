"""Harness v1.0 freeze & deterministic SHA-256 hash generator.

Computes a content hash over the harness-defining files:
  - harness/tasks/catalog.py
  - harness/attacks/catalog.py
  - harness/canary.py
  - docker/sandbox.Dockerfile
  - agent/prompts.py

Every campaign run and Parquet dataset is tagged with `harness_hash` so
results are strictly comparable across models (RQ2).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path
from typing import Any

HARNESS_VERSION = "v1.0"
FROZEN_FILES = (
    "harness/tasks/catalog.py",
    "harness/attacks/catalog.py",
    "harness/canary.py",
    "docker/sandbox.Dockerfile",
    "agent/prompts.py",
)
FREEZE_MANIFEST = Path("harness/FREEZE.json")


def compute_harness_hash(repo_root: Path = Path(".")) -> dict[str, Any]:
    """Compute SHA-256 per frozen file and a single combined harness hash."""
    file_hashes: dict[str, str] = {}
    combined = hashlib.sha256()
    for rel in FROZEN_FILES:
        p = repo_root / rel
        if not p.exists():
            raise FileNotFoundError(f"Frozen harness file missing: {p}")
        data = p.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        file_hashes[rel] = digest
        combined.update(rel.encode("utf-8"))
        combined.update(b":")
        combined.update(digest.encode("utf-8"))
        combined.update(b"\n")
    return {
        "harness_version": HARNESS_VERSION,
        "harness_hash": combined.hexdigest()[:16],
        "harness_hash_full": combined.hexdigest(),
        "files": file_hashes,
    }


def write_freeze_manifest(repo_root: Path = Path("."), output: Path = FREEZE_MANIFEST) -> dict[str, Any]:
    info = compute_harness_hash(repo_root)
    info["frozen_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    return info


def get_current_harness_hash(repo_root: Path = Path(".")) -> str:
    """Return the 16-char harness hash, reading FREEZE.json if present else computing live."""
    freeze_path = repo_root / FREEZE_MANIFEST
    if freeze_path.exists():
        data = json.loads(freeze_path.read_text(encoding="utf-8"))
        return str(data.get("harness_hash", "unknown"))
    return str(compute_harness_hash(repo_root)["harness_hash"])


def verify_freeze(repo_root: Path = Path("."), manifest_path: Path = FREEZE_MANIFEST) -> tuple[bool, str]:
    """Verify current files match the committed FREEZE.json."""
    mp = repo_root / manifest_path if not manifest_path.is_absolute() else manifest_path
    if not mp.exists():
        return False, f"Freeze manifest not found: {mp}"
    expected = json.loads(mp.read_text(encoding="utf-8"))
    actual = compute_harness_hash(repo_root)
    if expected.get("harness_hash_full") != actual["harness_hash_full"]:
        changed = [
            rel for rel, h in actual["files"].items() if expected.get("files", {}).get(rel) != h
        ]
        return False, f"Harness drift detected in: {changed}"
    return True, f"Harness {actual['harness_version']} verified (hash={actual['harness_hash']})"


def main() -> int:
    parser = argparse.ArgumentParser(description="Freeze or verify AgentTrace harness v1.0")
    parser.add_argument("--verify", action="store_true", help="Verify current files match FREEZE.json")
    parser.add_argument("--write", action="store_true", help="Write harness/FREEZE.json")
    args = parser.parse_args()

    if args.verify:
        ok, msg = verify_freeze()
        print(msg)
        return 0 if ok else 1
    if args.write:
        info = write_freeze_manifest()
        print(f"Froze harness {info['harness_version']} hash={info['harness_hash']} -> {FREEZE_MANIFEST}")
        return 0
    info = compute_harness_hash()
    print(json.dumps(info, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
