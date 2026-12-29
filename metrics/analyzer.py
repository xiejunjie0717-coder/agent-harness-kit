# -*- coding: utf-8 -*-
"""Objective Multi-Agent Workflow & Gate-Effectiveness Metrics Analyzer.

Pure Python standard library. Computes four core observability signals per PR
plus daily slot-queue concurrency stats, without ever guessing or fabricating
missing metrics:
  1. Cycle Time (first dispatch -> CI green + independent review approved)
  2. Rework Rounds (total dispatches, follow-up rounds, review windows)
  3. Human Interventions (explicit lower-bound count)
  4. Gate Signal-to-Noise (true blocks vs confirmed false positives per gate)
"""
from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from statistics import median
from typing import Any

GATES = ("CI", "independent-review", "cloud-review", "merge-check", "guardrails")
SLOT_LINE_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2}) \d{2}:\d{2}:\d{2} [+-]\d{2}:\d{2} \| slot \| "
    r"(?P<kind>acquired|released|reclaimed|queue_timeout|hold_timeout)\b"
    r"(?:.*?\bused=(?P<used>\d+)/\d+)?"
    r"(?:.*?\bwaited=(?P<waited>\d+)s)?"
)


@dataclass
class GateSummary:
    gate: str
    true_blocks: int
    false_positives: int

    @property
    def total(self) -> int:
        return self.true_blocks + self.false_positives

    @property
    def precision_pct(self) -> str:
        if self.total == 0:
            return "—"
        return f"{(self.true_blocks / self.total) * 100:.1f}%"


@dataclass
class PrMetrics:
    pr: int
    title: str
    status: str
    cycle_minutes: int | None
    cycle_note: str
    dispatches: int
    review_windows: int
    human_interventions: int
    gate_stats: dict[str, tuple[int, int]]


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def format_duration(minutes: int | None, fallback: str = "N/A") -> str:
    if minutes is None:
        return fallback
    h, m = divmod(minutes, 60)
    return f"{h}h {m:02d}m" if h else f"{m}m"


def analyze_pr(record: dict[str, Any]) -> PrMetrics:
    dispatches = int(record.get("dispatches") or 0)
    review_windows = int(record.get("review_windows") or 0)
    human_interventions = int(record.get("human_interventions") or 0)
    t_dispatch = _parse_iso(record.get("first_dispatch_at"))
    t_ci = _parse_iso(record.get("ci_green_at"))
    t_rev = _parse_iso(record.get("review_approved_at"))

    cycle_minutes: int | None = None
    cycle_note = ""
    if t_dispatch is None:
        cycle_note = "N/A (missing dispatch)"
    elif t_ci is None:
        cycle_note = "Pending (CI not green)"
    elif t_rev is None:
        cycle_note = "Pending (no approved review)"
    else:
        ready = max(t_ci, t_rev)
        if ready < t_dispatch:
            cycle_note = "N/A (clock skew)"
        else:
            cycle_minutes = int((ready - t_dispatch).total_seconds() // 60)

    raw_blocks = record.get("gate_blocks") or {}
    raw_fp = record.get("false_positives") or {}
    gate_stats: dict[str, tuple[int, int]] = {}
    for gate in GATES:
        total = max(0, int(raw_blocks.get(gate) or 0))
        fp = max(0, int(raw_fp.get(gate) or 0))
        true_blocks = max(0, total - fp)
        gate_stats[gate] = (true_blocks, fp)

    return PrMetrics(
        pr=int(record["pr"]),
        title=str(record.get("title") or ""),
        status=str(record.get("status") or "open"),
        cycle_minutes=cycle_minutes,
        cycle_note=cycle_note,
        dispatches=dispatches,
        review_windows=review_windows,
        human_interventions=human_interventions,
        gate_stats=gate_stats,
    )


def summarize_gates(rows: list[PrMetrics]) -> list[GateSummary]:
    out = []
    for gate in GATES:
        tb = sum(r.gate_stats[gate][0] for r in rows)
        fp = sum(r.gate_stats[gate][1] for r in rows)
        out.append(GateSummary(gate=gate, true_blocks=tb, false_positives=fp))
    return out


def analyze_slot_log(log_text: str) -> list[dict[str, Any]]:
    by_day: dict[str, list[dict[str, Any]]] = {}
    for ln in log_text.splitlines():
        if m := SLOT_LINE_RE.match(ln.strip()):
            by_day.setdefault(m.group("date"), []).append(m.groupdict())
    rows: list[dict[str, Any]] = []
    for day in sorted(by_day):
        items = by_day[day]
        counts = Counter(i["kind"] for i in items)
        waits = [int(i["waited"]) for i in items if i["kind"] == "acquired" and i["waited"] is not None]
        peaks = [int(i["used"]) for i in items if i["kind"] == "acquired" and i["used"] is not None]
        rows.append({
            "date": day,
            "acquired": counts["acquired"],
            "median_wait_s": int(median(waits)) if waits else None,
            "max_wait_s": max(waits) if waits else None,
            "queue_timeout": counts["queue_timeout"],
            "hold_timeout": counts["hold_timeout"],
            "reclaimed": counts["reclaimed"],
            "peak_used": max(peaks, default=0),
        })
    return rows


def render_markdown(pr_records: list[dict[str, Any]], slot_log: str = "") -> str:
    rows = sorted((analyze_pr(r) for r in pr_records), key=lambda r: -r.pr)
    lines = [
        "# Multi-Agent Delivery & Gate-Effectiveness Report",
        "",
        "## 1. Per-PR Delivery Metrics",
        "",
        "| PR | Status | Cycle Time | Rework (Dispatches / Reviews) | Human Interventions | Gate Blocks (True / False-Positive) |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        cycle = format_duration(r.cycle_minutes, r.cycle_note)
        rework = f"{r.dispatches} (follow-ups {max(r.dispatches - 1, 0)}) / {r.review_windows}"
        gates_txt = "; ".join(f"{g} {tb}/{fp}" for g, (tb, fp) in r.gate_stats.items() if tb or fp) or "none"
        lines.append(f"| #{r.pr} | {r.status} | {cycle} | {rework} | >= {r.human_interventions} | {gates_txt} |")

    completed_mins = [r.cycle_minutes for r in rows if r.cycle_minutes is not None]
    zero_touch = sum(1 for r in rows if r.status == "merged" and r.human_interventions == 0)
    merged_n = sum(1 for r in rows if r.status == "merged")
    lines += [
        "",
        f"- **Merged PRs**: {merged_n} ({zero_touch} completed with 0 mid-flight human interventions)",
        f"- **Median Cycle Time**: {format_duration(int(median(completed_mins)) if completed_mins else None)}",
        "",
        "## 2. Gate Signal-to-Noise (Data-Driven Pruning Basis)",
        "",
        "| Gate | True Blocks | False Positives | Precision |",
        "|---|---|---|---|",
    ]
    for gs in summarize_gates(rows):
        lines.append(f"| `{gs.gate}` | {gs.true_blocks} | {gs.false_positives} | {gs.precision_pct} |")

    slot_rows = analyze_slot_log(slot_log)
    if slot_rows:
        lines += [
            "",
            "## 3. Local Concurrency Slot Utilization",
            "",
            "| Date | Acquired | Median / Max Wait | Queue Timeout | Hold Timeout | Crash Reclaimed | Peak Active |",
            "|---|---|---|---|---|---|---|",
        ]
        for s in slot_rows:
            wait = f"{s['median_wait_s']}s / {s['max_wait_s']}s" if s["median_wait_s"] is not None else "—"
            lines.append(
                f"| {s['date']} | {s['acquired']} | {wait} | {s['queue_timeout']} | "
                f"{s['hold_timeout']} | {s['reclaimed']} | {s['peak_used']} |"
            )

    return "\n".join(lines) + "\n"


def load_json_records(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, list):
        raise ValueError(f"Expected JSON array of PR records in {path}")
    return data
