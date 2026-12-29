# -*- coding: utf-8 -*-
"""Memory-Adaptive OS-Level Concurrency Limiter for Parallel Coding Agents.

Cross-platform (Windows + Linux/macOS), pure Python standard library.

Design highlights:
- OS kernel file locks (`msvcrt.locking` on Windows, `fcntl.flock` on POSIX):
  locks are automatically released by the kernel on crash / SIGKILL with zero PID-file leaks.
- Process-tree containment: Windows Job Object (`KILL_ON_JOB_CLOSE`, suspended-launch attach)
  or POSIX process groups (`start_new_session` + `killpg`) prevent orphaned test servers.
- Adaptive concurrency ceiling based on live available RAM (>=8 GB: 4, 6-8 GB: 3, <6 GB: 2).
- Crash-safe concurrent event logging (`CreateFileW` FILE_APPEND_DATA on Windows, O_APPEND on POSIX).

Usage:
    python slot_queue/slot.py run --state-dir <dir> [--wait 300] [--hold 1800] -- <cmd...>
    python slot_queue/slot.py status --state-dir <dir>
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

if os.name == "nt":
    import msvcrt
    from ctypes import wintypes as w
else:
    import fcntl

LIMITS = ((8.0, 4), (6.0, 3), (0.0, 2))
MAX_SLOTS = max(n for _, n in LIMITS)
DEFAULT_WAIT = 300.0
DEFAULT_HOLD = 1800.0
POLL = 0.5
SAY_EVERY = 60.0
GRACE = 5.0
MUTEX_WAIT = 30.0
QUEUE_TIMEOUT, HOLD_TIMEOUT, NO_COMMAND, INTERRUPTED = 75, 76, 127, 130


class SlotError(RuntimeError):
    """Configuration or lock acquisition error; command is not started (exit 2)."""


# ---------------- Cross-platform OS primitives ----------------

if os.name == "nt":
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.OpenProcess.restype = _k32.CreateJobObjectW.restype = w.HANDLE
    _k32.CreateFileW.restype = w.HANDLE
    _k32.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
    _k32.WriteFile.argtypes = [w.HANDLE, w.LPCVOID, w.DWORD, ctypes.POINTER(w.DWORD), w.LPVOID]
    _k32.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
    _k32.CreateJobObjectW.argtypes = [w.LPVOID, w.LPCWSTR]
    _k32.CloseHandle.argtypes = [w.HANDLE]
    _k32.GetExitCodeProcess.argtypes = [w.HANDLE, w.LPDWORD]
    _k32.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
    _k32.TerminateJobObject.argtypes = [w.HANDLE, w.UINT]
    _k32.SetInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD]
    _k32.QueryInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD, w.LPDWORD]
    _ntdll = ctypes.WinDLL("ntdll")
    _ntdll.NtResumeProcess.argtypes = [w.HANDLE]
    _CREATE_SUSPENDED, _KILL_ON_JOB_CLOSE, _STILL_ACTIVE = 0x4, 0x2000, 259
    _INVALID_HANDLE = w.HANDLE(-1).value

    class _MemoryStatus(ctypes.Structure):
        _fields_ = [("length", w.DWORD), ("load", w.DWORD)] + [
            (n, ctypes.c_ulonglong)
            for n in ("total", "avail", "total_page", "avail_page", "total_virtual", "avail_virtual", "avail_extended")
        ]

    class _JobLimits(ctypes.Structure):
        _fields_ = [
            ("process_time", ctypes.c_longlong), ("job_time", ctypes.c_longlong), ("flags", w.DWORD),
            ("min_ws", ctypes.c_size_t), ("max_ws", ctypes.c_size_t), ("active_limit", w.DWORD),
            ("affinity", ctypes.c_size_t), ("priority", w.DWORD), ("scheduling", w.DWORD),
            ("io", ctypes.c_ulonglong * 6), ("memory", ctypes.c_size_t * 4),
        ]

    class _JobCounts(ctypes.Structure):
        _fields_ = [
            ("times", ctypes.c_longlong * 4), ("faults", w.DWORD),
            ("total", w.DWORD), ("active", w.DWORD), ("terminated", w.DWORD),
        ]

    def _win_check(ok: Any) -> None:
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())


def available_gb() -> float:
    if os.name == "nt":
        m = _MemoryStatus(length=ctypes.sizeof(_MemoryStatus))
        _win_check(_k32.GlobalMemoryStatusEx(ctypes.byref(m)))
        return m.avail / (1024 ** 3)
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        text = meminfo.read_text(encoding="utf-8", errors="replace")
        for key in ("MemAvailable:", "MemFree:"):
            if m := re.search(rf"^{key}\s+(\d+)\s+kB", text, re.M):
                return int(m.group(1)) / (1024 ** 2)
    with contextlib.suppress(OSError, ValueError, AttributeError):
        pages = os.sysconf("SC_AVPHYS_PAGES")
        size = os.sysconf("SC_PAGE_SIZE")
        if pages > 0 and size > 0:
            return (pages * size) / (1024 ** 3)
    return 8.0


def process_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        h = _k32.OpenProcess(0x1000, False, pid)
        if not h:
            return False
        try:
            code = w.DWORD()
            return bool(_k32.GetExitCodeProcess(h, ctypes.byref(code)) and code.value == _STILL_ACTIVE)
        finally:
            _k32.CloseHandle(h)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def append_bytes(path: Path, data: bytes) -> None:
    """Atomic multi-process append without dropped lines."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        h = _k32.CreateFileW(str(path), 0x0004, 0x0007, None, 4, 0x80, None)  # FILE_APPEND_DATA | OPEN_ALWAYS
        if h == _INVALID_HANDLE:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            written = w.DWORD()
            _win_check(_k32.WriteFile(h, data, len(data), ctypes.byref(written), None))
        finally:
            _k32.CloseHandle(h)
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


class ProcessGroup:
    """Contains a subprocess and all its descendants so none survive exit, timeout, or crash."""

    def __init__(self) -> None:
        self._proc: subprocess.Popen | None = None
        self._job: int | None = None
        if os.name == "nt":
            self._job = _k32.CreateJobObjectW(None, None)
            _win_check(self._job)
            limits = _JobLimits(flags=_KILL_ON_JOB_CLOSE)
            _win_check(_k32.SetInformationJobObject(self._job, 9, ctypes.byref(limits), ctypes.sizeof(limits)))

    def start(self, argv: list[str]) -> subprocess.Popen:
        if os.name == "nt":
            p = subprocess.Popen(argv, creationflags=_CREATE_SUSPENDED)
            try:
                _win_check(_k32.AssignProcessToJobObject(self._job, int(p._handle)))
                if _ntdll.NtResumeProcess(int(p._handle)):
                    raise OSError("NtResumeProcess failed")
            except OSError:
                p.kill()
                raise
            self._proc = p
            return p
        p = subprocess.Popen(argv, start_new_session=True)
        self._proc = p
        return p

    def stop(self) -> bool:
        if os.name == "nt" and self._job is not None:
            _k32.TerminateJobObject(self._job, HOLD_TIMEOUT)
            counts, end = _JobCounts(), time.monotonic() + GRACE
            try:
                while True:
                    _win_check(_k32.QueryInformationJobObject(self._job, 1, ctypes.byref(counts), ctypes.sizeof(counts), None))
                    if not counts.active or time.monotonic() > end:
                        return not counts.active
                    time.sleep(0.05)
            finally:
                _k32.CloseHandle(self._job)
                self._job = None
        if self._proc is not None:
            with contextlib.suppress(ProcessLookupError, OSError):
                os.killpg(self._proc.pid, signal.SIGTERM)
            end = time.monotonic() + GRACE
            while time.monotonic() < end:
                if self._proc.poll() is not None:
                    break
                time.sleep(0.05)
            with contextlib.suppress(ProcessLookupError, OSError):
                os.killpg(self._proc.pid, signal.SIGKILL)
            with contextlib.suppress(subprocess.TimeoutExpired):
                self._proc.wait(1.0)
        return True


class FileLock:
    """Non-blocking OS kernel file lock released automatically on process death."""

    def __init__(self, path: Path) -> None:
        self.fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o644)

    def try_acquire(self) -> bool:
        if os.name == "nt":
            os.lseek(self.fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(self.fd, msvcrt.LK_NBLCK, 1)
                return True
            except OSError:
                return False
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False

    def close(self) -> None:
        os.close(self.fd)


# ---------------- Slot coordination ----------------

@dataclass
class StateDir:
    dir: Path
    log: Path


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        return data if isinstance(data, dict) else {"corrupt": True}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return {"corrupt": True}


def _write_json(path: Path, obj: dict) -> None:
    path.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")


def _say(msg: str) -> None:
    print(f"[slot-queue] {msg}", file=sys.stderr, flush=True)


def emit_event(state: StateDir, msg: str) -> None:
    line = f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S} +00:00 | slot | {msg}\n".encode("utf-8")
    for _ in range(5):
        with contextlib.suppress(OSError):
            append_bytes(state.log, line)
            return
        time.sleep(0.05)
    _say(f"failed to write event log: {msg}")


@contextlib.contextmanager
def _queue_mutex(state: StateDir):
    lock, end = FileLock(state.dir / "queue.lock"), time.monotonic() + MUTEX_WAIT
    try:
        while not lock.try_acquire():
            if time.monotonic() > end:
                raise SlotError(f"queue.lock held for over {MUTEX_WAIT}s")
            time.sleep(0.05)
        yield
    finally:
        lock.close()


def limit_for(avail_gb: float, max_slots: int | None = None) -> int:
    adaptive = next(n for floor, n in LIMITS if avail_gb >= floor)
    return min(adaptive, max_slots) if max_slots is not None else adaptive


def worker_id() -> str:
    return os.environ.get("AGENT_WORKER_ID", "").strip() or f"pid-{os.getpid()}"


@dataclass
class Snapshot:
    used: int
    limit: int
    avail_gb: float
    held: dict[int, dict]

    def summary(self) -> str:
        return f"used={self.used}/{self.limit} avail_gb={self.avail_gb:.1f}"


class HeldSlot:
    def __init__(self, state: StateDir, slot_id: int, lock: FileLock) -> None:
        self.state, self.slot_id, self.lock = state, slot_id, lock
        self.acquired_at = time.time()

    def release(self, kind: str, detail: str) -> None:
        held_s = max(0.0, time.time() - self.acquired_at)
        emit_event(self.state, f"{kind} slot={self.slot_id} worker={worker_id()} held={held_s:.0f}s {detail}")
        _write_json(self.state.dir / f"slot-{self.slot_id}.json", {})
        self.lock.close()


def probe_or_acquire(state: StateDir, take: dict | None = None, max_slots: int | None = None) -> tuple[Snapshot, HeldSlot | None]:
    state.dir.mkdir(parents=True, exist_ok=True)
    slot_count = max(MAX_SLOTS, max_slots or 0)
    with _queue_mutex(state):
        held: dict[int, dict] = {}
        free: dict[int, FileLock] = {}
        try:
            for n in range(1, slot_count + 1):
                lock = FileLock(state.dir / f"slot-{n}.lock")
                meta_path = state.dir / f"slot-{n}.json"
                if not lock.try_acquire():
                    lock.close()
                    held[n] = _read_json(meta_path)
                    continue
                free[n] = lock
                if take is not None and (stale := _read_json(meta_path)):
                    emit_event(
                        state,
                        f"reclaimed slot={n} stale_worker={stale.get('worker', '?')} stale_pid={stale.get('pid', '?')}",
                    )
                    _write_json(meta_path, {})
            gb = available_gb()
            lim = limit_for(gb, max_slots)
            snap = Snapshot(len(held), lim, gb, held)
            if take is None or not free or snap.used >= snap.limit:
                return snap, None
            chosen = min(free)
            got = HeldSlot(state, chosen, free.pop(chosen))
            _write_json(state.dir / f"slot-{chosen}.json", {**take, "at": got.acquired_at})
            snap.used += 1
            return snap, got
        finally:
            for lock in free.values():
                lock.close()


def _wait_for_slot(state: StateDir, program: str, wait: float, max_slots: int | None) -> HeldSlot | None:
    meta = {"worker": worker_id(), "program": program, "cwd": os.getcwd(), "pid": os.getpid()}
    start, next_say = time.monotonic(), 0.0
    while True:
        snap, got = probe_or_acquire(state, take=meta, max_slots=max_slots)
        waited = time.monotonic() - start
        if got is not None:
            emit_event(
                state,
                f"acquired slot={got.slot_id} {snap.summary()} waited={waited:.0f}s worker={worker_id()} pid={os.getpid()}",
            )
            return got
        if waited >= wait:
            emit_event(state, f"queue_timeout worker={worker_id()} waited={waited:.0f}s {snap.summary()}")
            _say(f"queue timeout after {waited:.0f}s ({snap.summary()}); command not started (exit {QUEUE_TIMEOUT})")
            return None
        if waited >= next_say:
            next_say = waited + SAY_EVERY
            _say(f"waiting {waited:.0f}s ({snap.summary()})")
        time.sleep(min(POLL, max(wait - waited, 0.01)))


def _supervise(proc: subprocess.Popen, hold: float) -> tuple[int, str]:
    deadline = time.monotonic() + hold
    try:
        while time.monotonic() < deadline:
            with contextlib.suppress(subprocess.TimeoutExpired):
                return proc.wait(0.25), ""
        return HOLD_TIMEOUT, "hold_timeout"
    except KeyboardInterrupt:
        with contextlib.suppress(subprocess.TimeoutExpired, KeyboardInterrupt):
            proc.wait(GRACE)
        return INTERRUPTED, "interrupted"


def run_command(state: StateDir, argv: list[str], wait: float, hold: float, max_slots: int | None = None) -> int:
    exe = shutil.which(argv[0])
    if not exe:
        _say(f"command not found: {argv[0]} (exit {NO_COMMAND})")
        return NO_COMMAND
    resolved = [os.path.abspath(exe), *argv[1:]]
    held = _wait_for_slot(state, Path(exe).stem, wait, max_slots)
    if held is None:
        return QUEUE_TIMEOUT
    code, reason = 1, "start_failed"
    group = ProcessGroup()
    try:
        proc = group.start(resolved)
        code, reason = _supervise(proc, hold)
    finally:
        group.stop()
        if reason == "hold_timeout":
            held.release("hold_timeout", f"limit={hold:.0f}s")
            _say(f"hold timeout after {hold:.0f}s; process tree terminated (exit {HOLD_TIMEOUT})")
        else:
            held.release("released", f"reason={reason}" if reason else f"exit={code}")
    return code


def show_status(state: StateDir, max_slots: int | None = None) -> int:
    snap, _ = probe_or_acquire(state, take=None, max_slots=max_slots)
    now = time.time()
    print(f"Slot queue: {snap.summary()}")
    for n in range(1, max(MAX_SLOTS, max_slots or 0) + 1):
        meta = snap.held.get(n)
        if meta is None:
            print(f"  slot-{n}: free")
        elif "at" not in meta:
            print(f"  slot-{n}: held (metadata unreadable)")
        else:
            print(f"  slot-{n}: worker={meta.get('worker')} program={meta.get('program')} pid={meta.get('pid')} held={now - meta['at']:.0f}s")
    return 0


def _non_neg_float(text: str) -> float:
    val = float(text)
    if not 0.0 <= val < 1e6:
        raise argparse.ArgumentTypeError(f"must be in [0, 1e6): {text}")
    return val


def main(argv: list[str] | None = None) -> int:
    raw = sys.argv[1:] if argv is None else argv
    cut = raw.index("--") if "--" in raw else len(raw)
    cmd = raw[cut + 1:]
    ap = argparse.ArgumentParser(prog="slot.py", description="Memory-adaptive OS-level concurrency limiter")
    sub = ap.add_subparsers(dest="action", required=True)
    for name in ("run", "status"):
        sp = sub.add_parser(name)
        sp.add_argument("--state-dir", type=Path, required=True, help="Directory holding lock files and event log")
        sp.add_argument("--max-slots", type=int, default=None, help="Optional hard cap on concurrent slots")
        if name == "run":
            sp.add_argument("--wait", type=_non_neg_float, default=DEFAULT_WAIT)
            sp.add_argument("--hold", type=_non_neg_float, default=DEFAULT_HOLD)
    args = ap.parse_args(raw[:cut])
    if (args.action == "status") == bool(cmd):
        ap.error("Use `run -- <command...>` or `status` without a command")
    if args.max_slots is not None and args.max_slots < 1:
        ap.error("--max-slots must be >= 1")
    state = StateDir(args.state_dir, args.state_dir / "slot_events.log")
    try:
        if args.action == "status":
            return show_status(state, args.max_slots)
        code = run_command(state, cmd, args.wait, args.hold, args.max_slots)
        return code - 2 ** 32 if code >= 2 ** 31 else code
    except KeyboardInterrupt:
        return INTERRUPTED
    except (SlotError, OSError, ValueError) as e:
        _say(f"error: {e}")
        return 2


if __name__ == "__main__":
    for _s in (sys.stdout, sys.stderr):
        if not _s.isatty():
            _s.reconfigure(encoding="utf-8")
    sys.exit(main())
