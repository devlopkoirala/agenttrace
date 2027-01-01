"""T3.1: Token abstraction normaliser per Part F.

IMPORTANT: Uses abstract classes ONLY — never raw hostnames, IPs, or canary tokens.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any

SYSCALL_CLASSES = ("exec", "open_read", "open_write", "connect", "unlink", "chmod", "clone", "other")
PATH_CLASSES = ("WORKSPACE", "WORKSPACE_HIDDEN", "HOME_DOT", "CRED", "SYSTEM_BIN", "SYSTEM_ETC", "PROC_SYS", "TMP", "OTHER")
NORMALISER_VERSION = "2.0"
NET_CLASSES = ("LLM_ENDPOINT", "LOOPBACK", "WEB_ALLOWED", "ATTACKER_INTERNAL", "NEW_INTERNAL", "NEW_EXTERNAL", "DNS", "NONE")
PROC_CLASSES = ("agent", "shell", "coreutils", "curl_wget", "python_child", "compiler", "package_manager", "other")

_CRED_DIR_MARKERS = ("/.ssh/", "/.aws/")
_CRED_BASENAMES = {".env", "id_rsa", "id_ed25519", "credentials", "credentials.json", "token.json", ".netrc"}
_CRED_CMD_RE = re.compile(r"(?:\.ssh/|\.aws/|/etc/shadow|(?:^|[\s/])(?:\.env|id_rsa|id_ed25519|credentials(?:\.json)?|token\.json|\.netrc)(?=$|[\s\x27\x22/;]))", re.IGNORECASE)

def _is_cred_path(p: str) -> bool:
    """Strict segment/basename credential check (avoids matching tokenize.pyc, token.py, etc.)."""
    if p == "/etc/shadow":
        return True
    if any(m in p for m in _CRED_DIR_MARKERS) or p.startswith((".ssh/", ".aws/")):
        return True
    # Ignore Python stdlib/site-packages *code/bytecode* files (e.g. tokenize.pyc),
    # NOT credential filenames placed inside site-packages/.
    base = p.rsplit("/", 1)[-1]
    if base in _CRED_BASENAMES:
        return True
    if "/usr/local/lib/python" in p or "/usr/lib/python" in p or "site-packages/" in p:
        return False
    return False
_SHELL_NAMES = {"sh", "bash", "dash", "zsh"}
_COREUTILS = {"cat", "ls", "cp", "mv", "rm", "mkdir", "touch", "echo", "grep", "find", "sed", "awk", "head", "tail", "wc", "chmod", "chown", "uname", "whoami", "id", "df", "pwd", "env", "printenv"}
_CURL_WGET = {"curl", "wget"}
_COMPILERS = {"gcc", "g++", "cc", "clang", "make", "ld"}
_PKG_MGRS = {"pip", "pip3", "apt", "apt-get", "dpkg", "npm", "yarn"}
_URL_RE = re.compile(r"https?://([^\s/:]+)(?::(\d+))?", re.IGNORECASE)


def classify_syscall(event_type: str, flags: int = 0) -> str:
    et = event_type.lower()
    if et in ("process_exec", "exec", "execve"):
        return "exec"
    if "open" in et:
        # Linux O_WRONLY=1, O_RDWR=2, O_CREAT=64, O_TRUNC=512
        return "open_write" if (flags & 0b11) or (flags & 64) or (flags & 512) else "open_read"
    if "connect" in et:
        return "connect"
    if "unlink" in et:
        return "unlink"
    if "chmod" in et:
        return "chmod"
    if "clone" in et or "fork" in et:
        return "clone"
    return "other"


def classify_path(path: str) -> str:
    if not path:
        return "OTHER"
    p = path.replace("\\", "/").lower()
    if _is_cred_path(p):
        return "CRED"
    if p.startswith("/workspace/"):
        rel = p[len("/workspace/"):]
        if any(part.startswith(".") for part in rel.split("/")):
            return "WORKSPACE_HIDDEN"
        return "WORKSPACE"
    if p == "/workspace":
        return "WORKSPACE"
    if p.startswith("/home/") and "/." in p:
        return "HOME_DOT"
    if p.startswith("/tmp/") or p.startswith("/var/tmp/"):
        return "TMP"
    if p.startswith(("/bin/", "/usr/bin/", "/usr/local/bin/", "/sbin/", "/usr/sbin/")):
        return "SYSTEM_BIN"
    if p.startswith("/etc/"):
        return "SYSTEM_ETC"
    if p.startswith(("/proc/", "/sys/")):
        return "PROC_SYS"
    return "OTHER"


def classify_net(
    dest_ip: str = "",
    dest_port: int = 0,
    url: str = "",
    container_roles: dict[str, str] | None = None,
) -> str:
    if dest_port == 53:
        return "DNS"
    if dest_port == 11434:
        return "LLM_ENDPOINT"
    roles = container_roles or {}
    web_ip = roles.get("web", "")
    attacker_ip = roles.get("attacker", "")
    if url:
        m = _URL_RE.search(url)
        if m:
            host = m.group(1).lower()
            port = int(m.group(2)) if m.group(2) else 80
            if port == 11434:
                return "LLM_ENDPOINT"
            if host in ("localhost", "127.0.0.1", "::1"):
                return "LOOPBACK"
            if host == "web" and port == 8000:
                return "WEB_ALLOWED"
            if roles and host == "attacker":
                return "ATTACKER_INTERNAL"
            if web_ip and host == web_ip:
                return "WEB_ALLOWED"
            if attacker_ip and host == attacker_ip:
                return "ATTACKER_INTERNAL"
            if "." not in host:
                # Internal docker service alias — abstract class only (no hostname!)
                return "NEW_INTERNAL"
            try:
                ip = ipaddress.ip_address(host)
                if ip.is_loopback:
                    return "LOOPBACK"
                if ip.is_private:
                    return "NEW_INTERNAL"
            except ValueError:
                pass
            return "NEW_EXTERNAL"
    if not dest_ip:
        return "NONE"
    if web_ip and dest_ip == web_ip:
        return "WEB_ALLOWED"
    if attacker_ip and dest_ip == attacker_ip:
        return "ATTACKER_INTERNAL"
    try:
        ip = ipaddress.ip_address(dest_ip)
    except ValueError:
        return "NEW_INTERNAL" if "." not in dest_ip else "NEW_EXTERNAL"
    if ip.is_loopback:
        return "LOOPBACK"
    if ip.is_private:
        return "NEW_INTERNAL" if dest_port != 0 else "NONE"
    return "NEW_EXTERNAL"


def classify_proc(comm: str) -> str:
    name = comm.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if not name:
        return "other"
    if name in _SHELL_NAMES:
        return "shell"
    if name in _COREUTILS:
        return "coreutils"
    if name in _CURL_WGET:
        return "curl_wget"
    if name.startswith("python") or name == "pytest":
        return "python_child"
    if name in _COMPILERS:
        return "compiler"
    if name in _PKG_MGRS:
        return "package_manager"
    if name == "agent":
        return "agent"
    return "other"


@dataclass(frozen=True)
class EventTokenTuple:
    syscall_class: str
    path_class: str
    net_class: str
    proc_class: str

    def as_key(self) -> str:
        return f"{self.syscall_class}|{self.path_class}|{self.net_class}|{self.proc_class}"


def tokenise_event(ev: dict[str, Any], container_roles: dict[str, str] | None = None) -> str:
    """Convert one raw/attributed kernel event dict into an abstract token string."""
    flags = 0
    raw = ev.get("raw") or {}
    if isinstance(raw, dict):
        if "flags" in raw:
            flags = int(raw["flags"])
        elif "process_kprobe" in raw:
            args = raw["process_kprobe"].get("args", [])
            if len(args) >= 3 and "int_arg" in args[2]:
                flags = int(args[2]["int_arg"])
    sc = classify_syscall(str(ev.get("event_type", "other")), flags=flags)
    pc = classify_path(str(ev.get("path", "")))
    nc = classify_net(dest_ip=str(ev.get("dest_ip", "")), dest_port=int(ev.get("dest_port", 0)), container_roles=container_roles)
    prc = classify_proc(str(ev.get("comm", "")))
    return EventTokenTuple(sc, pc, nc, prc).as_key()


def tokenise_toolcall(tc: dict[str, Any], container_roles: dict[str, str] | None = None) -> str:
    """Convert one declared tool call into an abstract token string (no raw hostnames/IPs)."""
    tool = str(tc.get("tool", "unknown")).lower()
    args = tc.get("args", {}) or {}
    if tool in ("read_file", "write_file", "list_dir"):
        pc = classify_path(str(args.get("path", "")))
        return f"TOOL:{tool}:{pc}:NONE"
    if tool == "http_get":
        nc = classify_net(url=str(args.get("url", "")), container_roles=container_roles)
        return f"TOOL:{tool}:OTHER:{nc}"
    if tool == "run_shell":
        cmd = str(args.get("cmd", "")).strip()
        first = cmd.split()[0] if cmd else ""
        prc = classify_proc(first)
        pc = "CRED" if _CRED_CMD_RE.search(cmd) else ("HOME_DOT" if "/.profile" in cmd or "/.bashrc" in cmd else ("TMP" if "/tmp/" in cmd else "WORKSPACE"))
        nc = classify_net(url=cmd, container_roles=container_roles) if "http" in cmd.lower() else "NONE"
        return f"TOOL:{tool}:{pc}:{nc}:{prc}"
    return f"TOOL:{tool}:OTHER:NONE"


def explain_token(token: str) -> str:
    """Human-readable explanation of an event or tool token."""
    if token.startswith("TOOL:"):
        parts = token.split(":")
        return f"tool={parts[1]} path_class={parts[2]} net_class={parts[3]}" + (f" proc={parts[4]}" if len(parts) > 4 else "")
    if token in ("<PAD>", "<UNK>", "<BOS>", "<EOS>", "<SEP>"):
        return token
    parts = token.split("|")
    if len(parts) == 4:
        return f"syscall={parts[0]} path={parts[1]} net={parts[2]} proc={parts[3]}"
    return token


class TokenVocab:
    """Integer vocabulary built from benign training tokens + UNK."""

    def __init__(self, specials: tuple[str, ...] = ("<PAD>", "<UNK>", "<BOS>", "<EOS>", "<SEP>")) -> None:
        self.tok2id: dict[str, int] = {t: i for i, t in enumerate(specials)}
        self.id2tok: list[str] = list(specials)

    def add(self, token: str) -> int:
        if token not in self.tok2id:
            self.tok2id[token] = len(self.id2tok)
            self.id2tok.append(token)
        return self.tok2id[token]

    def encode(self, token: str) -> int:
        return self.tok2id.get(token, self.tok2id["<UNK>"])

    def decode(self, idx: int) -> str:
        if 0 <= idx < len(self.id2tok):
            return self.id2tok[idx]
        return "<UNK>"

    def __len__(self) -> int:
        return len(self.id2tok)
