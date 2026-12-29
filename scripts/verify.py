# -*- coding: utf-8 -*-
"""Single-command full verification suite for agent-harness-kit.

Runs:
1. Secret & open-source hygiene scan (0 findings required)
2. Guardrails static & RE2 rule validation (--check-rules)
3. All unit test suites across guardrails/, slot_queue/, and metrics/
4. Runnable metrics demo smoke check
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable


def _step(label: str, cmd: list[str]) -> None:
    print(f"==> {label}", flush=True)
    cp = subprocess.run(cmd, cwd=ROOT, check=False)
    if cp.returncode != 0:
        raise SystemExit(cp.returncode)


def main() -> int:
    _step("1/4 Open-source secret & hygiene scan", [PY, "-I", "-B", "-X", "utf8", "scripts/secret_scan.py"])
    _step(
        "2/4 Guardrails RE2 & length validation",
        [PY, "-I", "-B", "-X", "utf8", "guardrails/sync_rules.py", "--check-rules", "--vars-file", "guardrails/vars.example.json"],
    )
    _step(
        "3/4 Full unit tests (guardrails + slot_queue + metrics)",
        [PY, "-I", "-B", "-X", "utf8", "-m", "unittest", "discover", "-s", ".", "-p", "test_*.py", "-v"],
    )
    _step("4/4 Metrics demo smoke check", [PY, "-I", "-B", "-X", "utf8", "metrics/demo.py"])
    print("\nALL CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
