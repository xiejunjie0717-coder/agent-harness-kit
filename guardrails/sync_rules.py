# -*- coding: utf-8 -*-
"""Declarative Pure-RE2 Guardrail Renderer, Validator, and Three-Lock Atomic Syncer.

Pure Python standard library (<= 350 lines). Zero external runtime dependencies;
automatically uses real C++ `google-re2` when installed (e.g., in Linux CI).

Usage:
    python guardrails/sync_rules.py --check-rules --vars-file guardrails/vars.example.json
    python guardrails/sync_rules.py --what-if --vars-file guardrails/vars.example.json --target <settings.json>
    python guardrails/sync_rules.py --apply --plan-sha <sha> --vars-file <vars.json> --target <settings.json>
    python guardrails/sync_rules.py --rollback <backup.json> --target <settings.json>
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
DEFAULT_RULES = HERE / "rules.example.json"
MAX_CMD_REGEX_LEN = 260
DEFAULT_HOME_READ_DENY = [".ssh", ".claude", ".claude.json", ".codex", ".config", ".docker", "AppData"]
VALID_PREFIXES = ("command(", "read_file(", "write_file(", "read_url(", "execute_url(")
RE2_FORBIDDEN = (
    (re.compile(r"\(\?[=!]"), "lookahead (?= / (?!)"),
    (re.compile(r"\(\?<[=!]"), "lookbehind (?<= / (?<!)"),
    (re.compile(r"\(\?>"), "atomic group (?>)"),
    (re.compile(r"(?<!\\)[*+?}]\+"), "possessive quantifier (*+/++/?+/}+)"),
    (re.compile(r"\\[1-9]|\\k<|\(\?P="), "backreference"),
    (re.compile(r"\(\?\(|\(\?#|(?<!\\)(?:\\\\)*\\Z|\(\?[imsU-]*[auxL]"), "conditional/comment/\\Z/non-RE2 flag"),
)
PLACEHOLDER_RE = re.compile(r"\{\{([A-Z0-9_]+)\}\}")
CHAR_CLASS_RE = re.compile(r"\[(?:\\.|[^\]\\])*\]")


class RuleError(ValueError):
    """Raised on rule parsing, placeholder injection, RE2 validation, or atomic sync errors."""


def sha256_hex(data: bytes) -> str: return hashlib.sha256(data).hexdigest().upper()
def _load_json(path: Path) -> Any: return json.loads(path.read_bytes().decode("utf-8-sig"))
def _norm_slash(path: str) -> str: return path.strip().replace("\\", "/").rstrip("/")
def _path_regex(path: str) -> str: return "[\\\\/]+".join(re.escape(p) for p in _norm_slash(path).split("/") if p)


def normalize_vars(raw: dict[str, Any]) -> dict[str, Any]:
    path_keys = {
        "HOME", "HANDBOOK_ROOT", "PROJECT_HANDBOOK", "REPO_ROOT",
        "WORK_ROOT", "RULES_ADDON_FILE", "PROJECT_REDLINE_FILE",
    }
    v = {k: (_norm_slash(val) if k in path_keys and isinstance(val, str) else val) for k, val in raw.items()}
    for req_k in ("HOME", "HANDBOOK_ROOT", "REPO_ROOT", "WORK_ROOT"):
        if not isinstance(v.get(req_k), str) or not v[req_k]:
            raise RuleError(f"Required path variable {req_k} must be a non-empty string")
    hb = v["HANDBOOK_ROOT"]
    hb_name = Path(hb).name if hb else ""
    v.setdefault("HOME_REGEX", _path_regex(v["HOME"]))
    v.setdefault("HANDBOOK_NAME_REGEX", re.escape(hb_name) if hb_name else "")
    protected = v.get("PROTECTED_DIRS") or ([hb_name] if hb_name else [])
    v.setdefault("PROTECTED_DIRS_REGEX", "|".join(re.escape(str(x)) for x in protected if str(x).strip()))
    hosts = [str(h).strip() for h in (v.get("SENSITIVE_HOSTS") or []) if str(h).strip()]
    v["SENSITIVE_HOSTS"] = hosts
    v["SENSITIVE_HOSTS_ALT"] = ("|" + "|".join(re.escape(h) for h in hosts)) if hosts else ""
    markers = [str(m).strip() for m in (v.get("APPROVAL_MARKERS") or []) if str(m).strip()]
    v.setdefault("APPROVAL_MARKERS_REGEX", "|".join(re.escape(m) for m in markers))
    v.setdefault("BYPASS_ENV_PREFIX_REGEX", re.escape(str(v.get("BYPASS_ENV_PREFIX") or "HARNESS_")))
    v.setdefault("LAND_BIN_REGEX", re.escape(str(v.get("LAND_BIN") or "")))
    v.setdefault("LAND_SUB_REGEX", re.escape(str(v.get("LAND_SUB") or "")))
    extra = [str(s).strip() for s in (v.get("ENV_EXTRA_SUFFIXES") or []) if str(s).strip()]
    v["ENV_EXTRA_SUFFIXES_ALT"] = ("|" + "|".join(re.escape(s) for s in extra)) if extra else ""
    v["HOME_READ_DENY"] = list(v.get("HOME_READ_DENY") or DEFAULT_HOME_READ_DENY)
    return v


def resolve_vars(vars_file: Path) -> dict[str, Any]:
    if not vars_file.is_file():
        raise RuleError(f"Variables file not found: {vars_file}")
    raw = _load_json(vars_file)
    if not isinstance(raw, dict):
        raise RuleError(f"--vars-file must be a JSON object: {vars_file}")
    return normalize_vars(raw)


def _subst(template: str, variables: dict[str, Any], ctx: str) -> str:
    def rep(m: re.Match[str]) -> str:
        name = m.group(1)
        if name not in variables or not isinstance(variables[name], str):
            raise RuleError(f"{ctx}: missing string placeholder {{{{{name}}}}}")
        return variables[name]

    out = PLACEHOLDER_RE.sub(rep, template)
    if "{{" in out or "}}" in out:
        raise RuleError(f"{ctx}: unexpanded placeholder remains: {out[:120]}")
    return out


def validate_re2_pattern(pattern: str, rule_id: str, max_len: int | None = MAX_CMD_REGEX_LEN) -> None:
    if max_len is not None and len(pattern) > max_len:
        raise RuleError(f"{rule_id}: regex length {len(pattern)} exceeds limit {max_len}")
    stripped = CHAR_CLASS_RE.sub("X", pattern)
    for bad_re, label in RE2_FORBIDDEN:
        if bad_re.search(stripped):
            raise RuleError(f"{rule_id}: forbidden non-RE2 construct ({label}): {pattern[:100]}")
    no_flag = re.sub(r"^\(\?[imsU-]+\)", "", stripped)
    if no_flag.startswith("|") or stripped.endswith("|") or any(
        tok in stripped for tok in ("(|", "|)", "||", "(?:|", "()", "(?:)")
    ):
        raise RuleError(f"{rule_id}: empty branch or empty group risks wildcard match: {pattern[:100]}")
    try:
        re.compile(pattern)
    except re.error as e:
        raise RuleError(f"{rule_id}: Python re compile failed ({e}): {pattern[:100]}") from e
    try:
        import re2 as google_re2  # type: ignore[import-not-found]
        google_re2.compile(pattern)
    except ImportError:
        pass
    except Exception as e:  # noqa: BLE001
        raise RuleError(f"{rule_id}: Google RE2 compile failed ({e}): {pattern[:100]}") from e


def _expand_entries(entries: list[dict[str, Any]], variables: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for entry in entries:
        rid = entry.get("id", "?")
        if "expand_list" in entry:
            items = variables.get(entry["expand_list"])
            if not isinstance(items, list):
                raise RuleError(f"{rid}: missing list placeholder {entry['expand_list']}")
            out.extend(_subst(entry["template"], {**variables, "ITEM": str(item)}, rid) for item in items)
        else:
            out.append(_subst(entry["rule"], variables, rid))
    return out


def validate_permissions_obj(obj: Any) -> None:
    if not isinstance(obj, dict) or not isinstance(obj.get("permissions"), dict):
        raise RuleError("Target JSON must contain a 'permissions' object")
    perm = obj["permissions"]
    for sec in ("deny", "ask", "allow"):
        lst = perm.get(sec)
        if not isinstance(lst, list) or not all(isinstance(x, str) for x in lst):
            raise RuleError(f"permissions.{sec} must be a list of strings")
        if len(set(lst)) != len(lst):
            raise RuleError(f"permissions.{sec} contains duplicate rules")
        for r in lst:
            if not r.startswith(VALID_PREFIXES) or not r.endswith(")"):
                raise RuleError(f"permissions.{sec} has invalid rule format: {r[:80]}")
            if r.startswith("command(regex:"):
                validate_re2_pattern(
                    r[len("command(regex:"):-1],
                    sec,
                    max_len=MAX_CMD_REGEX_LEN if sec == "deny" else None,
                )


def render_permissions(rules_path: Path, variables: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    spec = _load_json(rules_path)
    cmd_rules, cmd_meta = [], []
    for item in spec.get("command_deny", []):
        rid = item["id"]
        if (reqs := item.get("requires_all") or []) and not all(variables.get(k) for k in reqs):
            continue
        pat = _subst(item["pattern"], variables, rid)
        validate_re2_pattern(pat, rid, max_len=MAX_CMD_REGEX_LEN)
        cmd_rules.append(f"command(regex:{pat})")
        cmd_meta.append({"id": rid, "category": item.get("category", ""), "len": len(pat), "pattern": pat})
    obj = {
        "permissions": {
            "deny": (
                cmd_rules
                + _expand_entries(spec.get("file_deny", []), variables)
                + _expand_entries(spec.get("url_deny", []), variables)
            ),
            "ask": [],
            "allow": _expand_entries(spec.get("allow", []), variables),
        }
    }
    validate_permissions_obj(obj)
    return obj, cmd_meta


def build_plan(rules_path: Path, variables: dict[str, Any], target: Path | None) -> dict[str, Any]:
    rendered, cmd_meta = render_permissions(rules_path, variables)
    if target is not None and target.is_file():
        old_bytes = target.read_bytes()
        old_obj = json.loads(old_bytes.decode("utf-8-sig"))
        if not isinstance(old_obj, dict):
            raise RuleError(f"Target file root must be a JSON object: {target}")
        old_sha = sha256_hex(old_bytes)
    else:
        old_obj, old_sha = {}, "EMPTY"
    new_bytes = (
        json.dumps({**old_obj, "permissions": rendered["permissions"]}, ensure_ascii=False, indent=4) + "\n"
    ).encode("utf-8")
    old_perm = old_obj.get("permissions") if isinstance(old_obj.get("permissions"), dict) else {}
    diff = {}
    for sec in ("deny", "ask", "allow"):
        ol, nl = list(old_perm.get(sec) or []), rendered["permissions"][sec]
        oset, nset = set(ol), set(nl)
        diff[sec] = {
            "added": [r for r in nl if r not in oset],
            "removed": [r for r in ol if r not in nset],
            "kept": [r for r in nl if r in oset],
        }
    return {
        "plan_sha256": sha256_hex(f"{old_sha}\n".encode("utf-8") + new_bytes),
        "old_sha256": old_sha,
        "new_sha256": sha256_hex(new_bytes),
        "new_bytes": new_bytes,
        "diff": diff,
        "cmd_meta": cmd_meta,
        "permissions": rendered["permissions"],
    }


def _atomic_write(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".sync_rules_", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def apply_plan(plan: dict[str, Any], target: Path, expected_sha: str) -> tuple[Path | None, str]:
    if expected_sha.strip().upper() != plan["plan_sha256"]:
        raise RuleError(
            f"PlanSha256 mismatch: expected {expected_sha.strip().upper()}, computed {plan['plan_sha256']} (write refused)"
        )
    validate_permissions_obj(json.loads(plan["new_bytes"].decode("utf-8")))
    backup_path: Path | None = None
    if target.is_file():
        orig = target.read_bytes()
        orig_sha = sha256_hex(orig)
        if orig_sha != plan["old_sha256"]:
            raise RuleError(
                f"Target changed after planning (TOCTOU write refused): expected {plan['old_sha256']}, got {orig_sha}"
            )
        backup_path = target.with_name(f"{target.name}.bak.{dt.datetime.now().strftime('%Y%m%d-%H%M%S-%f')}")
        _atomic_write(backup_path, orig)
        if sha256_hex(backup_path.read_bytes()) != orig_sha:
            raise RuleError(f"Backup SHA256 verification failed: {backup_path}")
    elif plan["old_sha256"] != "EMPTY":
        raise RuleError(f"Target disappeared after planning (TOCTOU write refused): expected {plan['old_sha256']}")
    _atomic_write(target, plan["new_bytes"])
    written_sha = sha256_hex(target.read_bytes())
    if written_sha != plan["new_sha256"]:
        raise RuleError("Post-write SHA256 verification mismatch")
    return backup_path, written_sha


def rollback_file(backup_path: Path, target: Path) -> str:
    if not backup_path.is_file():
        raise RuleError(f"Backup file not found: {backup_path}")
    data = backup_path.read_bytes()
    parsed = json.loads(data.decode("utf-8-sig"))
    perm = parsed.get("permissions") if isinstance(parsed, dict) else None
    if not isinstance(parsed, dict) or (
        "permissions" in parsed
        and (not isinstance(perm, dict) or any(k in perm and (not isinstance(perm[k], list) or not all(isinstance(x, str) for x in perm[k])) for k in ("deny", "ask", "allow")))
    ):
        raise RuleError(f"Invalid backup JSON structure: {backup_path}")
    want_sha = sha256_hex(data)
    _atomic_write(target, data)
    got_sha = sha256_hex(target.read_bytes())
    if got_sha != want_sha:
        raise RuleError(f"Post-rollback SHA256 mismatch: expected {want_sha}, got {got_sha}")
    return got_sha


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Declarative pure-RE2 guardrail renderer and atomic syncer")
    ap.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    ap.add_argument("--vars-file", type=Path, default=HERE / "vars.example.json")
    ap.add_argument("--target", type=Path)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--what-if", action="store_true", help="Read-only preview and PlanSha256 calculation")
    mode.add_argument("--apply", action="store_true", help="Atomically write target with PlanSha256 + TOCTOU checks")
    mode.add_argument("--rollback", type=Path, metavar="BACKUP", help="Atomically restore a previous backup")
    mode.add_argument("--check-rules", action="store_true", help="Validate rules and RE2 compatibility only")
    ap.add_argument("--plan-sha", help="PlanSha256 printed by --what-if (required for --apply)")
    args = ap.parse_args(argv)
    try:
        if args.rollback is not None:
            if args.target is None:
                raise RuleError("--rollback requires --target")
            print(f"Rolled back: {args.target} <- {args.rollback}\nSha256: {rollback_file(args.rollback, args.target)}")
            return 0
        variables = resolve_vars(args.vars_file)
        if args.check_rules:
            perms, meta = render_permissions(args.rules, variables)
            print(
                f"OK: command_deny={len(meta)} (max len {max(m['len'] for m in meta)} <= {MAX_CMD_REGEX_LEN}), "
                f"total_deny={len(perms['permissions']['deny'])}, allow={len(perms['permissions']['allow'])}"
            )
            return 0
        plan = build_plan(args.rules, variables, args.target)
        if args.what_if:
            p = plan["permissions"]
            print(
                f"Target: {args.target or '(not specified)'}\n"
                f"Command deny: {len(plan['cmd_meta'])} rules (max {max(m['len'] for m in plan['cmd_meta'])} <= {MAX_CMD_REGEX_LEN}) | "
                f"Total deny {len(p['deny'])} / ask {len(p['ask'])} / allow {len(p['allow'])}"
            )
            for sec in ("deny", "ask", "allow"):
                d = plan["diff"][sec]
                print(f"[{sec}] added {len(d['added'])} / removed {len(d['removed'])} / kept {len(d['kept'])}")
                for r in d["added"]:
                    print(f"  + {r}")
                for r in d["removed"]:
                    print(f"  - {r}")
            print(f"OldSha256: {plan['old_sha256']}\nNewSha256: {plan['new_sha256']}\nPlanSha256: {plan['plan_sha256']}")
            return 0
        if args.target is None or not args.plan_sha:
            raise RuleError("--apply requires both --target and --plan-sha")
        backup, written_sha = apply_plan(plan, args.target, args.plan_sha)
        print(f"Applied: {args.target}\nBackup: {backup or '(new file)'}\nNewSha256: {written_sha}")
        return 0
    except (RuleError, KeyError, ValueError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    for _s in (sys.stdout, sys.stderr):
        if not _s.isatty():
            _s.reconfigure(encoding="utf-8")
    sys.exit(main())
