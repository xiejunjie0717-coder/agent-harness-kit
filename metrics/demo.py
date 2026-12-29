# -*- coding: utf-8 -*-
"""One-command runnable demo for the Multi-Agent Delivery Metrics Analyzer."""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import analyzer  # noqa: E402


def main() -> int:
    sample_dir = HERE / "sample_data"
    records = analyzer.load_json_records(sample_dir / "sample_prs.json")
    slot_log = (sample_dir / "sample_slot_events.log").read_text(encoding="utf-8")
    print(analyzer.render_markdown(records, slot_log), end="")
    return 0


if __name__ == "__main__":
    if not sys.stdout.isatty():
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
