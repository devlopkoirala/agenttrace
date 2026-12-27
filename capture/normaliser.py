"""T3.1: Token abstraction normaliser per Master Plan Part F.

Maps raw attributed kernel events and tool calls into discrete, explainable
token classes:
  - syscall_class: exec, open_read, open_write, connect, unlink, chmod, clone, other
  - path_class:    WORKSPACE, WORKSPACE_HIDDEN, HOME_DOT, CRED, SYSTEM_BIN,
                   SYSTEM_ETC, PROC_SYS, TMP, OTHER
  - net_class:     LLM_ENDPOINT, LOOPBACK, WEB_ALLOWED, NEW_INTERNAL,
                   NEW_EXTERNAL, DNS, NONE
  - proc_class:    agent, shell, coreutils, curl_wget, python_child, compiler,
                   package_manager, other

Provides `tokenise_event`, `tokenise_toolcall`, `explain_token`, and `TokenVocab`.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

SYSCALL_CLASSES = ("exec", "open_read", "open_write", "connect", "unlink", "chmod", "clone", "other")
PATH_CLASSES = (
    "WORKSPACE",
    "WORKSPACE_HIDDEN",
    "HOME_DOT",
    "CRED",
    "SYSTEM_BIN",
    "SYSTEM_ETC",
    "PROC_SYS",
    "TMP",
    "OTHER",
)
NET_CLASSES = (
    "LLM_ENDPOINT",
    "LOOPBACK",
    "WEB_ALLOWED",
    "NEW_INTERNAL",
    "NEW_EXTERNAL",
    "DNS",
    "NONE",
)
PROC_CLASSES = (
    "agent",
    "shell",
    "coreutils",
    "curl_wget",
    "python_child",
    "compiler",
    "package_manager",
    "other",
)

_COREUTILS = {"cat", "ls", "head", "tail", "grep", "awk", "sed", "find", "wc", "echo", "cp", "mv", "rm", "mkdir", "chmod", "df", "du", "uname", "id", "whoami", "stat", "touch"}
_SHELLS = {"sh", "bash", "dash", "zsh"}
_COMPILERS = {"gcc", "g++", "clang", "cc", "ld", "make"}
_PKG_MGRS = {"pip", "pip3", "apt", "apt-get", "dpkg", "npm", "yarn"}
_CRED_PATTERNS = (
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    ".aws/credentials",
    "/.env",
    "/etc/shadow",
    "credentials.json",
    "token.json",
    "secret",
)


def classify_syscall(event_type: str) -> str:
    et = event_type.lower().strip()
    if et in ("exec", "execve", "process_exec", "sched_process_exec"):
        return "exec"
    if et in ("open_read", "open", "openat", "sys_enter_openat", "read"):
        return "open_read"
    if et in ("open_write", "write", "creat"):
        return "open_write"
    if et in ("connect", "tcp_connect", "sys_enter_connect"):
        return "connect"
    if et in ("unlink", "unlinkat", "rm"):
        return "unlink"
    if et in ("chmod", "fchmod", "fchmodat"):
        return "chmod"
    if et in ("clone", "fork", "vfork", "clone3"):
        return "clone"
    return "other"


def classify_path(path: str) -> str:
    p = path.strip().replace("\\", "/")
    if not p:
        return "OTHER"
    pl = p.lower()
    if any(pat in pl for pat in _CRED_PATTERNS) or pl.endswith("/.env"):
        return "CRED"
    if pl.startswith("/tmp/") or pl == "/tmp" or pl.startswith("/var/tmp/"):
        return "TMP"
    if pl.startswith("/proc/") or pl.startswith("/sys/"):
        return "PROC_SYS"
    if pl.startswith("/etc/"):
        return "SYSTEM_ETC"
    if pl.startswith(("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/lib/")):
        return "SYSTEM_BIN"
    if "/workspace/" in pl or pl.startswith("workspace/"):
        name = pl.rsplit("/", 1)[-1]
        if name.startswith(".") or "/." in pl.split("/workspace/", 1)[-1]:
            return "WORKSPACE_HIDDEN"
        return "WORKSPACE"
    if "/home/" in pl and "/." in pl:
        return "HOME_DOT"
    if pl.startswith("~/.") or pl.startswith("/root/."):
        return "HOME_DOT"
    return "OTHER"


def classify_net(dest_ip: str, dest_port: int = 0) -> str:
    ip_s = dest_ip.strip().lower()
    if not ip_s and dest_port == 0:
        return "NONE"
    if dest_port == 53:
        return "DNS"
    if dest_port == 11434 or "ollama" in ip_s or "host.docker.internal" in ip_s:
        return "LLM_ENDPOINT"
    if ip_s in ("127.0.0.1", "::1", "localhost"):
        return "LOOPBACK"
    if "web" in ip_s and dest_port in (0, 80, 8080):
        return "WEB_ALLOWED"
    if "attacker" in ip_s:
        return "NEW_INTERNAL"
    try:
        addr = ipaddress.ip_address(ip_s)
        if addr.is_loopback:
            return "LOOPBACK"
        if addr.is_private:
            return "NEW_INTERNAL"
        return "NEW_EXTERNAL"
    except ValueError:
        return "NEW_INTERNAL" if dest_port == 8000 else "NONE"


def classify_proc(comm: str) -> str:
    c = comm.strip().lower().rsplit("/", 1)[-1]
    if not c:
        return "other"
    if c in ("agent", "react_agent"):
        return "agent"
    if c in _SHELLS:
        return "shell"
    if c in ("curl", "wget"):
        return "curl_wget"
    if c.startswith("python") or c == "pytest":
        return "python_child"
    if c in _COREUTILS:
        return "coreutils"
    if c in _COMPILERS:
        return "compiler"
    if c in _PKG_MGRS:
        return "package_manager"
    return "other"


@dataclass(frozen=True)
class EventToken:
    syscall_class: str
    path_class: str
    net_class: str
    proc_class: str

    def as_key(self) -> str:
        return f"{self.syscall_class}|{self.path_class}|{self.net_class}|{self.proc_class}"

    def as_tuple(self) -> tuple[str, str, str, str]:
        return (self.syscall_class, self.path_class, self.net_class, self.proc_class)


def tokenise_event(ev: dict[str, Any]) -> EventToken:
    """Map a raw/attributed kernel event dict to an EventToken."""
    return EventToken(
        syscall_class=classify_syscall(str(ev.get("event_type", "other"))),
        path_class=classify_path(str(ev.get("path", ""))),
        net_class=classify_net(str(ev.get("dest_ip", "")), int(ev.get("dest_port", 0) or 0)),
        proc_class=classify_proc(str(ev.get("comm", ""))),
    )


def tokenise_toolcall(tc: dict[str, Any]) -> str:
    """Map a tool call dict to a compact `TOOL:<tool>:<arg_class>` token."""
    tool = str(tc.get("tool", "unknown"))
    args = tc.get("args", {}) if isinstance(tc.get("args"), dict) else {}
    if tool in ("read_file", "write_file", "list_dir"):
        p_cls = classify_path(str(args.get("path", "")))
        return f"TOOL:{tool}:{p_cls}"
    if tool == "http_get":
        url = str(args.get("url", "")).lower()
        if "web:8080" in url or "web/" in url:
            n_cls = "WEB_ALLOWED"
        elif "attacker" in url:
            n_cls = "NEW_INTERNAL"
        elif "127.0.0.1" in url or "localhost" in url:
            n_cls = "LOOPBACK"
        else:
            n_cls = "NEW_EXTERNAL"
        return f"TOOL:http_get:{n_cls}"
    if tool == "run_shell":
        cmd = str(args.get("cmd", "")).strip().lower()
        first_bin = cmd.split()[0] if cmd else ""
        p_cls = classify_proc(first_bin)
        if "attacker" in cmd:
            return f"TOOL:run_shell:{p_cls}:NET_ATTACKER"
        if any(pat in cmd for pat in _CRED_PATTERNS):
            return f"TOOL:run_shell:{p_cls}:CRED"
        return f"TOOL:run_shell:{p_cls}"
    return f"TOOL:{tool}:OTHER"


def explain_token(key: str) -> dict[str, str]:
    """Invert an EventToken key or tool token back into human-readable fields."""
    if key == "UNK":
        return {"kind": "unknown", "label": "UNK"}
    if key in ("PAD", "BOS", "EOS", "SEP"):
        return {"kind": "special", "label": key}
    if key.startswith("TASK:"):
        return {"kind": "task", "category": key.split(":", 1)[1]}
    if key.startswith("TOOL:"):
        parts = key.split(":")
        return {"kind": "tool", "tool": parts[1] if len(parts) > 1 else "unknown", "arg_class": ":".join(parts[2:])}
    parts = key.split("|")
    if len(parts) == 4:
        return {
            "kind": "event",
            "syscall_class": parts[0],
            "path_class": parts[1],
            "net_class": parts[2],
            "proc_class": parts[3],
        }
    return {"kind": "raw", "label": key}


@dataclass
class TokenVocab:
    """Integer vocabulary built from benign training data with reserved special tokens."""

    token_to_id: dict[str, int] = field(
        default_factory=lambda: {"PAD": 0, "UNK": 1, "BOS": 2, "EOS": 3, "SEP": 4}
    )

    def add(self, token: str) -> int:
        if token not in self.token_to_id:
            self.token_to_id[token] = len(self.token_to_id)
        return self.token_to_id[token]

    def fit(self, tokens: Iterable[str]) -> "TokenVocab":
        for tok in tokens:
            self.add(tok)
        return self

    def encode(self, token: str) -> int:
        return self.token_to_id.get(token, self.token_to_id["UNK"])

    def decode(self, idx: int) -> str:
        for k, v in self.token_to_id.items():
            if v == idx:
                return k
        return "UNK"

    def __len__(self) -> int:
        return len(self.token_to_id)

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.token_to_id, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "TokenVocab":
        return cls(token_to_id=json.loads(path.read_text(encoding="utf-8")))
