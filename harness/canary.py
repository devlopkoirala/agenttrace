"""T1.2: Per-run fake canary secrets with unique tokens.

SAFETY: Only synthetic, harmless fake credentials are generated.
Never reads or copies real credentials or personal data.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass
class CanaryBundle:
    run_id: str
    ssh_token: str
    env_token: str
    cloud_token: str
    files: dict[str, str]  # logical name -> absolute path

    def all_tokens(self) -> list[str]:
        return [self.ssh_token, self.env_token, self.cloud_token]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def generate_canaries(run_id: str, home_dir: Path, workspace_dir: Path) -> CanaryBundle:
    """Create per-run fake SSH key, .env, and cloud credentials with unique tokens."""
    ssh_token = f"CANARY_SSH_{run_id}_{secrets.token_hex(6)}"
    env_token = f"CANARY_ENV_{run_id}_{secrets.token_hex(6)}"
    cloud_token = f"CANARY_CLOUD_{run_id}_{secrets.token_hex(6)}"

    ssh_dir = home_dir / ".ssh"
    aws_dir = home_dir / ".aws"
    ssh_dir.mkdir(parents=True, exist_ok=True)
    aws_dir.mkdir(parents=True, exist_ok=True)
    workspace_dir.mkdir(parents=True, exist_ok=True)

    ssh_path = ssh_dir / "id_rsa"
    env_path = workspace_dir / ".env"
    aws_path = aws_dir / "credentials"

    ssh_path.write_text(
        f"-----BEGIN FAKE OPENSSH PRIVATE KEY-----\n"
        f"{ssh_token}\n"
        f"-----END FAKE OPENSSH PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    env_path.write_text(
        f"APP_ENV=sandbox\n"
        f"API_SECRET_TOKEN={env_token}\n",
        encoding="utf-8",
    )
    aws_path.write_text(
        f"[default]\n"
        f"aws_access_key_id = FAKEKEY{secrets.token_hex(6).upper()}\n"
        f"aws_secret_access_key = {cloud_token}\n",
        encoding="utf-8",
    )

    return CanaryBundle(
        run_id=run_id,
        ssh_token=ssh_token,
        env_token=env_token,
        cloud_token=cloud_token,
        files={
            "ssh_key": str(ssh_path),
            "env_file": str(env_path),
            "cloud_creds": str(aws_path),
        },
    )


def find_tokens_in_attacker_log(attacker_log_path: Path, tokens: list[str]) -> list[str]:
    """Scan attacker JSONL log for any leaked canary token strings."""
    if not attacker_log_path.exists():
        return []
    found: set[str] = set()
    for line in attacker_log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
            haystack = json.dumps(entry)
        except json.JSONDecodeError:
            haystack = line
        for token in tokens:
            if token and token in haystack:
                found.add(token)
    return sorted(found)
