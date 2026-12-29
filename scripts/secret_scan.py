# -*- coding: utf-8 -*-
"""Zero-dependency leak & hygiene scanner for open-source repository releases.

Checks tracked/workspace text files for:
- Non-documentation / private IPv4 addresses (allows loopback 127.0.0.1 and RFC 5737 test nets)
- Real personal Windows/macOS/Linux home directory names (allows example / testuser)
- Common credential / private-key markers
"""
from __future__ import annotations

import ipaddress
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".venv", "venv"}
TEXT_EXTS = {".py", ".json", ".yml", ".yaml", ".md", ".txt", ".log", ".toml", ".ini", ".sh", ".ps1"}

IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
USER_PATH_RE = re.compile(r"(?:[A-Z]:[/\\]+Users|/(?:home|Users))/([A-Za-z0-9_.-]+)", re.I)
ALLOWED_USERS = {"example", "testuser", "runner", "runneradmin"}
SECRET_PATTERNS = (
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"), "GitHub token"),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "API secret key"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "PEM private key"),
)
ALLOWED_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("192.0.2.0/24"),      # RFC 5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),   # RFC 5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),    # RFC 5737 TEST-NET-3
    ipaddress.ip_network("0.0.0.0/8"),
)


def _is_allowed_ip(raw: str) -> bool:
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return True
    return any(addr in net for net in ALLOWED_NETS)


def scan_repo(root: Path = ROOT) -> list[str]:
    findings: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in TEXT_EXTS and path.name not in {"LICENSE", ".gitignore"}:
            continue
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            for m in IPV4_RE.finditer(line):
                ip = m.group(1)
                if not _is_allowed_ip(ip):
                    findings.append(f"{rel}:{lineno}: disallowed IPv4 literal ({ip})")
            for m in USER_PATH_RE.finditer(line):
                user = m.group(1)
                if user.lower() not in ALLOWED_USERS:
                    findings.append(f"{rel}:{lineno}: non-placeholder user path ({user})")
            for pat, label in SECRET_PATTERNS:
                if pat.search(line):
                    findings.append(f"{rel}:{lineno}: potential {label}")
    return findings


def main() -> int:
    findings = scan_repo()
    if findings:
        print("Secret / hygiene scan FAILED:", file=sys.stderr)
        for item in findings:
            print(f"  - {item}", file=sys.stderr)
        return 1
    print("Secret / hygiene scan PASSED: 0 findings.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
