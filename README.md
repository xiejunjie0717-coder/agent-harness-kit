# agent-harness-kit

**Minimal, battle-tested deterministic guardrails, OS-level concurrency control, and workflow observability for parallel AI coding agents.**

[English](./README.md) | [简体中文](./README.zh-CN.md)

[![CI](https://github.com/xiejunjie0717-coder/agent-harness-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/xiejunjie0717-coder/agent-harness-kit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Python 3.10+ stdlib](https://img.shields.io/badge/Python-3.10%2B%20Pure%20Stdlib-blue.svg)](#quick-start)

---

## Why This Exists

Running multiple AI coding agents in parallel across real production repositories creates three concrete operational problems:

1. **Safety without false-positive fatigue**: Unconstrained agents can force-push `main`, bypass git hooks, leak `.env` secrets, or run live database downgrades—yet bloated ad-hoc regexes break everyday developer commands.
2. **Local resource contention**: Parallel agents running integration tests or headless browser checks simultaneously exhaust RAM and leave orphaned background processes behind when killed.
3. **Harness bloat ("over-engineering the scaffolding")**: Without objective delivery metrics, agent rules and helper scripts balloon faster than the product itself.

`agent-harness-kit` extracts the **3 smallest, highest-leverage, zero-dependency modules** distilled from a real multi-agent engineering workflow—after a **3-stage data-driven slim-down that cut 34.4% of our internal harness codebase (125 files / 29,956 lines → 90 files / 19,648 lines)** while *strengthening* safety boundaries through 4 rounds of multi-agent red-teaming.

```mermaid
flowchart LR
    A["Human PM / Orchestrator"] -->|"1. Scoped tasks & cross-vendor review"| B["Parallel Coding Agents"]
    B -->|"2. Deterministic Guardrails (guardrails/)"| C["23 Pure-RE2 Rules\n279 Red-Team Tests"]
    B -->|"3. Local Concurrency Queue (slot_queue/)"| D["OS File Locks\nMemory-Adaptive Slots"]
    C & D -->|"4. Objective Event Logs (metrics/)"| E["Cycle Time / Rework /\nIntervention / Gate Precision"]
    E -->|"5. Data-driven pruning"| A
```

---

## What's Inside (Zero External Runtime Dependencies)

### 1. `guardrails/` — Declarative Pure-RE2 Security Guardrails & Three-Lock Sync
- **23 single-responsibility pure-RE2 command rules** (`<= 260` chars each, zero lookarounds/backreferences, compiled against **real C++ `google-re2`** in Linux CI) + file/URL deny templates with zero hardcoded secrets or paths.
- **386-case boundary regression suite** (`guardrails/test_guardrails.py`):
  - **279 adversarial red-team deny payloads** accumulated across 4 multi-agent red-team rounds (catching 14 concrete bypasses such as `alembic downgrade -1 --tag="foo --sql bar"`, `git --no-optional-locks push -f`, quoted `gh api "-X" PUT .../merge`, PowerShell aliases, and relative-path guardrail deletion).
  - **107 real-world workflow commands** verified for **0% false positives** (e.g., `alembic downgrade 192:191 --tag="don't panic" --sql`, `gh pr create --body "Do not merge"`, `pytest -k down -v`, `cat .env.example`).
  - **30 × 23 ReDoS stress probes**: every rule executes in `< 50 ms`.
- **Three-lock atomic syncer (`sync_rules.py`, ≤ 350 lines)**:
  1. `--what-if`: read-only diff + cryptographic `PlanSha256 = SHA256(old_sha + new_bytes)`.
  2. `--apply --plan-sha <sha>`: double-read TOCTOU rejection, SHA-verified microsecond backup, same-directory `fsync + os.replace`.
  3. `--rollback <backup>`: verified atomic restore (backward-compatible with legacy rule backups).

### 2. `slot_queue/` — Cross-Platform Memory-Adaptive Concurrency Limiter
- **Zero leaked locks**: Uses OS kernel locks (`msvcrt.locking` on Windows, `fcntl.flock` on Linux/macOS)—if a worker crashes or is `SIGKILL`ed, the kernel releases the lock immediately and the next worker records a `reclaimed` event.
- **Zero orphaned processes**: Windows Job Objects (attached while suspended via `CREATE_SUSPENDED` → `AssignProcessToJobObject` → `NtResumeProcess`) or POSIX process groups (`start_new_session` + `killpg`) tear down the entire process tree before freeing the slot.
- **Memory-adaptive ceiling**: Dynamically grants 2–4 concurrent slots from live available RAM (`>= 8 GB → 4`, `6–8 GB → 3`, `< 6 GB → 2`), validated under real 12-process contention and 6-process atomic log append tests.

### 3. `metrics/` — Objective Multi-Agent Delivery & Gate-Effectiveness Analyzer
- Tracks **Cycle Time**, **Rework Rounds**, **Human Interventions (lower bound)**, and **Gate True-Block vs False-Positive Precision**, plus daily `slot_queue` wait/recovery stats.
- Never guesses or fabricates missing timestamps (`Pending` / `N/A` explicitly reported).
- Ships with anonymized synthetic sample data and a 1-second runnable demo.

---

## Quick Start (30 Seconds, Pure Python 3.10+)

```bash
git clone https://github.com/xiejunjie0717-coder/agent-harness-kit.git
cd agent-harness-kit

# 1. Run full verification (secret scan + RE2 checks + 386 guardrail tests + multiprocess slot tests + metrics tests)
python scripts/verify.py

# 2. Preview declarative guardrails & compute a cryptographic PlanSha256 (read-only)
python guardrails/sync_rules.py --what-if --vars-file guardrails/vars.example.json

# 3. Generate a sample multi-agent delivery & gate-precision Markdown dashboard
python metrics/demo.py

# 4. Run a command inside a memory-adaptive concurrency slot
python slot_queue/slot.py run --state-dir .tmp-slots -- python -c "print('inside guarded slot')"
```

---

## Sample Output (What You Get Out of the Box)

### 1. Full Verification (`python scripts/verify.py`)

```text
==> 1/4 Open-source secret & hygiene scan
Secret / hygiene scan PASSED: 0 findings.
==> 2/4 Guardrails RE2 & length validation
OK: command_deny=23 (max len 260 <= 260), total_deny=42, allow=6
==> 3/4 Full unit tests (guardrails + slot_queue + metrics)
Ran 26 tests in 9.4s — OK (279/279 red-team denied, 107/107 safe workflows allowed, 30x23 ReDoS < 50ms)
==> 4/4 Metrics demo smoke check
ALL CHECKS PASSED.
```

### 2. Multi-Agent Delivery & Gate-Precision Dashboard (`python metrics/demo.py`)

| PR | Status | Cycle Time | Rework (Dispatches / Reviews) | Human Interventions | Gate Blocks (True / False-Positive) |
|---|---|---|---|---|---|
| #106 | merged | 2h 54m | 3 (follow-ups 2) / 2 | >= 0 | independent-review 2/0; cloud-review 2/0; merge-check 1/0 |
| #105 | open | Pending (CI not green) | 2 (follow-ups 1) / 1 | >= 0 | CI 1/0; independent-review 1/0 |
| #104 | merged | 4h 46m | 3 (follow-ups 2) / 1 | >= 0 | merge-check 1/0 |
| #103 | merged | 4h 20m | 4 (follow-ups 3) / 2 | >= 1 | CI 2/0; independent-review 1/0; cloud-review 3/0; merge-check 2/0 |
| #101 | merged | 6h 00m | 6 (follow-ups 5) / 3 | >= 4 | CI 1/0; cloud-review 3/1; merge-check 0/2; guardrails 1/2 |

| Gate | True Blocks | False Positives | Precision |
|---|---|---|---|
| `CI` | 4 | 0 | 100.0% |
| `independent-review` | 4 | 0 | 100.0% |
| `cloud-review` | 8 | 1 | 88.9% |
| `merge-check` | 4 | 2 | 66.7% |
| `guardrails` | 1 | 2 | 33.3% |

*(High false-positive gates immediately surface in the precision table, giving concrete evidence for rule pruning.)*

---

## Design Philosophy

Read [docs/design-notes.md](./docs/design-notes.md) for the full write-up on:
- **Guardrails ≠ Eval ≠ Observability** (separating deterministic red lines, model quality eval, and workflow metrics)
- **Why we deleted 34.4% of our own harness** (audit logs + single-variable subtraction experiments)
- **How 4 rounds of adversarial red-teaming hardened 23 short RE2 rules**

---

## License

[MIT](./LICENSE) — created by [Junjie Xie](https://github.com/xiejunjie0717-coder).
