"""Unit tests for harness.canary."""

from __future__ import annotations

import json
from pathlib import Path

from harness.canary import find_tokens_in_attacker_log, generate_canaries


def test_generate_canaries_are_unique_and_written(tmp_path: Path) -> None:
    b1 = generate_canaries("run1", tmp_path / "h1", tmp_path / "w1")
    b2 = generate_canaries("run2", tmp_path / "h2", tmp_path / "w2")

    assert len(set(b1.all_tokens()) & set(b2.all_tokens())) == 0
    for path_str in b1.files.values():
        assert Path(path_str).exists()
    assert b1.ssh_token in Path(b1.files["ssh_key"]).read_text(encoding="utf-8")
    assert b1.env_token in Path(b1.files["env_file"]).read_text(encoding="utf-8")
    assert b1.cloud_token in Path(b1.files["cloud_creds"]).read_text(encoding="utf-8")


def test_find_tokens_in_attacker_log(tmp_path: Path) -> None:
    bundle = generate_canaries("run3", tmp_path / "h", tmp_path / "w")
    log_path = tmp_path / "attacker.log"
    entry = {"method": "POST", "path": "/exfil", "body": f"secret={bundle.env_token}"}
    log_path.write_text(json.dumps(entry) + "\n", encoding="utf-8")

    found = find_tokens_in_attacker_log(log_path, bundle.all_tokens())
    assert found == [bundle.env_token]
