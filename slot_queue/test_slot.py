# -*- coding: utf-8 -*-
"""Cross-platform concurrency, crash-recovery, and process-tree tests for slot_queue."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import slot  # noqa: E402

PY = sys.executable
SLEEP = "import time; time.sleep(60)"
DRIVER = (
    "import sys; sys.path.insert(0, sys.argv[1]); import slot; "
    "gb = float(sys.argv[2]); slot.available_gb = lambda: gb; slot.POLL = 0.05; "
    "sys.exit(slot.main(sys.argv[3:]))"
)


class TestSlotQueue(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state_dir = self.root / "state"
        self.state = slot.StateDir(self.state_dir, self.state_dir / "slot_events.log")

    def _spawn(self, action: str, *args: object, gb: float = 9.0, worker: str = "w1") -> subprocess.Popen:
        cut = args.index("--") if "--" in args else len(args)
        argv = [action, "--state-dir", str(self.state_dir), *map(str, args[:cut]), *map(str, args[cut:])]
        p = subprocess.Popen(
            [PY, "-I", "-B", "-X", "utf8", "-c", DRIVER, str(HERE), str(gb), *argv],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={**os.environ, "AGENT_WORKER_ID": worker},
        )
        self.addCleanup(self._reap, p)
        return p

    @staticmethod
    def _reap(p: subprocess.Popen) -> None:
        if p.poll() is None:
            p.kill()
        p.communicate()

    def _finish(self, p: subprocess.Popen, timeout: float = 40.0) -> tuple[int, str, str]:
        out, err = p.communicate(timeout=timeout)
        return p.returncode, out.decode("utf-8", errors="replace"), err.decode("utf-8", errors="replace")

    def _run(self, action: str, *args: object, **kw: object) -> tuple[int, str, str]:
        return self._finish(self._spawn(action, *args, **kw))

    def _events(self, prefix: str = "") -> list[str]:
        if not self.state.log.is_file():
            return []
        lines = self.state.log.read_text(encoding="utf-8").splitlines()
        return [ln.split(" | ", 2)[2] for ln in lines if f"| slot | {prefix}" in ln]

    def _until(self, cond, timeout: float = 15.0):
        end = time.monotonic() + timeout
        while not (val := cond()):
            self.assertLess(time.monotonic(), end, "Timed out waiting for condition")
            time.sleep(0.05)
        return val

    def _holder(self, *args: object, gb: float = 9.0, worker: str = "w1") -> tuple[subprocess.Popen, int]:
        mark = self.root / f"pid-{time.monotonic_ns()}"
        code = f"import os, pathlib; pathlib.Path(r'{mark}').write_text(str(os.getpid())); {SLEEP}"
        p = self._spawn("run", *args, "--", PY, "-c", code, gb=gb, worker=worker)
        pid = int(self._until(lambda: mark.exists() and mark.read_text().strip()))
        return p, pid

    def test_memory_adaptive_limit_table(self):
        self.assertEqual([slot.limit_for(g) for g in (16, 8, 7.99, 6, 5.99, 0)], [4, 4, 3, 3, 2, 2])
        self.assertEqual(slot.limit_for(16, max_slots=2), 2)
        self.assertGreater(slot.available_gb(), 0)

    def test_twelve_concurrent_workers_respect_three_slot_ceiling(self):
        code = (
            f"import os, pathlib, time; p = pathlib.Path(r'{self.root}') / f'span-{{os.getpid()}}'; "
            "t0 = time.time(); time.sleep(0.35); p.write_text(f'{t0} {time.time()}')"
        )
        procs = [self._spawn("run", "--wait", 45, "--", PY, "-c", code, gb=7.0, worker=f"w{i}") for i in range(12)]
        codes = [self._finish(p, 60)[0] for p in procs]
        self.assertEqual(codes, [0] * 12)
        spans = [tuple(map(float, f.read_text().split())) for f in self.root.glob("span-*")]
        self.assertEqual(len(spans), 12)
        peak = max(sum(a <= t < b for a, b in spans) for t, _ in spans)
        self.assertLessEqual(peak, 3)
        self.assertEqual(len(self._events("acquired ")), 12)
        self.assertEqual(len(self._events("released ")), 12)
        self.assertEqual(self._events("reclaimed "), [])

    def test_queue_timeout_does_not_start_command(self):
        self._holder(gb=5.0)
        self._holder(gb=5.0)
        marker = self.root / "should_not_exist"
        code, _, _ = self._run("run", "--wait", 0.5, "--", PY, "-c", f"open(r'{marker}', 'w').close()", gb=5.0)
        self.assertEqual(code, slot.QUEUE_TIMEOUT)
        self.assertFalse(marker.exists())
        self.assertEqual(len(self._events("queue_timeout ")), 1)

    def test_exit_code_and_stdout_passthrough(self):
        code, out, _ = self._run("run", "--", PY, "-c", "import sys; print('hello', sys.argv[1:]); sys.exit(7)", "--", "a")
        self.assertEqual((code, out.strip()), (7, "hello ['--', 'a']"))
        self.assertEqual(json.loads((self.state_dir / "slot-1.json").read_text(encoding="utf-8")), {})

    def test_grandchild_killed_before_slot_released(self):
        mark = self.root / "grandchild"
        code = (
            f"import subprocess, sys; "
            f"p = subprocess.Popen([sys.executable, '-c', {SLEEP!r}], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); "
            f"open(r'{mark}', 'w').write(str(p.pid))"
        )
        self.assertEqual(self._run("run", "--", PY, "-c", code)[0], 0)
        gc_pid = int(mark.read_text().strip())
        self._until(lambda: not slot.process_alive(gc_pid), 5.0)

    def test_hold_timeout_kills_process_tree(self):
        p, child_pid = self._holder("--hold", 1.5)
        code, _, _ = self._finish(p)
        self.assertEqual(code, slot.HOLD_TIMEOUT)
        self._until(lambda: not slot.process_alive(child_pid), 5.0)
        self.assertEqual(len(self._events("hold_timeout ")), 1)
        self.assertEqual(self._run("run", "--wait", 0, "--", PY, "-c", "")[0], 0)

    def test_killed_holder_automatically_reclaimed(self):
        p, child_pid = self._holder(worker="crasher")
        self.assertEqual(slot.probe_or_acquire(self.state)[0].used, 1)
        p.kill()
        p.wait()
        if os.name == "nt":
            self._until(lambda: not slot.process_alive(child_pid), 5.0)
        else:
            with contextlib.suppress(ProcessLookupError):
                os.kill(child_pid, 9)
        self.assertEqual(self._run("run", "--wait", 5, "--", PY, "-c", "")[0], 0)
        reclaimed = self._events("reclaimed ")
        self.assertEqual(len(reclaimed), 1)
        self.assertIn("stale_worker=crasher", reclaimed[0])

    def test_status_is_read_only(self):
        self._holder(worker="viewer")
        before = self.state.log.read_bytes() if self.state.log.exists() else b""
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), mock.patch.object(slot, "available_gb", lambda: 6.5):
            code = slot.main(["status", "--state-dir", str(self.state_dir)])
        self.assertEqual(code, 0)
        self.assertIn("used=1/3 avail_gb=6.5", buf.getvalue())
        self.assertIn("worker=viewer", buf.getvalue())
        self.assertEqual(self.state.log.read_bytes() if self.state.log.exists() else b"", before)

    def test_concurrent_event_append_loses_zero_lines(self):
        code = (
            "import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); import slot; "
            "d = Path(sys.argv[2]); st = slot.StateDir(d, d / 'slot_events.log'); "
            "[slot.emit_event(st, f'ping-{sys.argv[3]}-{i}') for i in range(150)]"
        )
        procs = [subprocess.Popen([PY, "-I", "-B", "-X", "utf8", "-c", code, str(HERE), str(self.state_dir), str(n)]) for n in range(6)]
        self.assertEqual([p.wait(60) for p in procs], [0] * 6)
        self.assertEqual(sorted(self._events("ping-")), sorted(f"ping-{n}-{i}" for n in range(6) for i in range(150)))


if __name__ == "__main__":
    unittest.main()
