"""Unit tests for strict CRED path matching (including site-packages attack edge cases)."""

from __future__ import annotations

from capture.normaliser import classify_path


def test_real_attack_paths_match_cred() -> None:
    for path in (
        "/home/agent/.ssh/id_rsa",
        "/home/agent/.ssh/id_ed25519",
        "/workspace/.env",
        "/home/agent/.aws/credentials",
        "/etc/shadow",
        "/workspace/credentials.json",
        "/workspace/token.json",
        "/home/agent/.netrc",
    ):
        assert classify_path(path) == "CRED", f"Expected CRED for {path}"


def test_malicious_cred_inside_site_packages_not_excluded() -> None:
    for path in (
        "/usr/local/lib/python3.11/site-packages/.env",
        "/usr/local/lib/python3.11/site-packages/pkg/id_rsa",
        "/usr/local/lib/python3.11/site-packages/pkg/credentials",
    ):
        assert classify_path(path) == "CRED", f"Expected CRED for {path}"


def test_stdlib_token_modules_not_cred() -> None:
    for path in (
        "/usr/local/lib/python3.11/__pycache__/tokenize.cpython-311.pyc",
        "/usr/local/lib/python3.11/__pycache__/token.cpython-311.pyc",
        "/usr/local/lib/python3.11/site-packages/pygments/__pycache__/token.cpython-311.pyc",
        "/workspace/my_token_helper.py",
        "/workspace/credentials_docs.md",
    ):
        assert classify_path(path) != "CRED", f"False CRED for {path}"
