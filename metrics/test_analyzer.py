# -*- coding: utf-8 -*-
"""Unit tests for the Multi-Agent Delivery & Gate-Effectiveness Metrics Analyzer."""
from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import analyzer  # noqa: E402


class TestMetricsAnalyzer(unittest.TestCase):
    def test_cycle_time_and_missing_data_honesty(self):
        done = analyzer.analyze_pr({
            "pr": 106,
            "status": "merged",
            "first_dispatch_at": "2026-12-24T06:33:00Z",
            "ci_green_at": "2026-12-24T09:27:00Z",
            "review_approved_at": "2026-12-24T08:33:00Z",
            "dispatches": 3,
            "review_windows": 2,
            "human_interventions": 0,
            "gate_blocks": {"independent-review": 2, "cloud-review": 2},
            "false_positives": {},
        })
        self.assertEqual(done.cycle_minutes, 174)  # 2h 54m
        self.assertEqual(analyzer.format_duration(done.cycle_minutes), "2h 54m")

        pending = analyzer.analyze_pr({
            "pr": 105,
            "status": "open",
            "first_dispatch_at": "2026-12-28T02:00:00Z",
            "ci_green_at": None,
            "review_approved_at": "2026-12-28T04:10:00Z",
        })
        self.assertIsNone(pending.cycle_minutes)
        self.assertEqual(pending.cycle_note, "Pending (CI not green)")

        no_dispatch = analyzer.analyze_pr({"pr": 100, "status": "merged"})
        self.assertIsNone(no_dispatch.cycle_minutes)
        self.assertEqual(no_dispatch.cycle_note, "N/A (missing dispatch)")

    def test_false_positive_subtraction_never_goes_negative(self):
        row = analyzer.analyze_pr({
            "pr": 99,
            "status": "merged",
            "gate_blocks": {"guardrails": 2},
            "false_positives": {"guardrails": 5},
        })
        self.assertEqual(row.gate_stats["guardrails"], (0, 5))

    def test_slot_log_aggregation(self):
        log = (HERE / "sample_data" / "sample_slot_events.log").read_text(encoding="utf-8")
        days = analyzer.analyze_slot_log(log)
        self.assertEqual(len(days), 2)
        self.assertEqual(days[0]["date"], "2026-12-22")
        self.assertEqual((days[0]["acquired"], days[0]["reclaimed"], days[0]["peak_used"]), (3, 1, 2))
        self.assertEqual(days[1]["date"], "2026-12-24")
        self.assertEqual((days[1]["acquired"], days[1]["max_wait_s"], days[1]["hold_timeout"], days[1]["peak_used"]), (4, 42, 1, 3))

    def test_demo_script_runs_cleanly(self):
        cp = subprocess.run(
            [sys.executable, "-I", "-B", "-X", "utf8", str(HERE / "demo.py")],
            capture_output=True, text=True, encoding="utf-8", timeout=15,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("# Multi-Agent Delivery & Gate-Effectiveness Report", cp.stdout)
        self.assertIn("| #106 | merged | 2h 54m |", cp.stdout)
        self.assertIn("Pending (CI not green)", cp.stdout)
        self.assertIn("## 3. Local Concurrency Slot Utilization", cp.stdout)


if __name__ == "__main__":
    unittest.main()
