<div align="center">

<img src="./docs/assets/banner.svg" alt="agent-harness-kit — Deterministic Guardrails, OS Concurrency Queue & Delivery Metrics for AI Coding Agents" width="100%" />

<br />

**[English](./README.md) · [简体中文](./README.zh-CN.md) · [Design Notes](./docs/design-notes.md)**

[![CI](https://github.com/xiejunjie0717-coder/agent-harness-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/xiejunjie0717-coder/agent-harness-kit/actions/workflows/ci.yml)
[![Python 3.10+ Stdlib](https://img.shields.io/badge/Python-3.10%2B%20Zero%20Deps-3776AB?logo=python&logoColor=white)](#30-second-quick-start)
[![Red-Team Guardrails](https://img.shields.io/badge/Red--Team%20Tests-279%20Deny%20%7C%20107%20Allow-10B981)](#1-guardrails--declarative-pure-re2-security-guardrails--three-lock-sync)
[![Google RE2 Verified](https://img.shields.io/badge/RE2-C%2B%2B%20google--re2%20Verified-0EA5E9)](#1-guardrails--declarative-pure-re2-security-guardrails--three-lock-sync)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B)](./LICENSE)

<p>
  <strong>Run 3–5 AI coding agents in parallel without them nuking your repo, OOM-crashing your laptop, or drowning you in bloated agent scripts.</strong><br />
  Drop-in, zero-dependency <strong>safety guardrails</strong>, <strong>OS-level concurrency locks</strong>, and <strong>delivery metrics</strong> for <strong>Claude Code</strong>, <strong>Gemini CLI (Antigravity)</strong>, and <strong>OpenAI Codex</strong>.
</p>

</div>

---

## What Does This Project Do? (In 10 Seconds)

`agent-harness-kit` is **not** another heavy agent framework that forces you to rewrite your workflow. It is a **drop-in safety & governance layer** made of 3 independent Python standard-library tools you can adopt one by one:

1. **Stop agents from breaking things (`guardrails/`)** — Blocks catastrophic commands (`git push --force`, live DB downgrades, `.env` leaks, unauthorized PR merges) using 23 short pure-RE2 rules, without breaking everyday developer commands.
2. **Stop parallel agents from crashing your machine (`slot_queue/`)** — Automatically queues heavy local test suites & preview servers based on live free RAM using OS kernel file locks, cleaning up crashed or orphaned processes automatically.
3. **Measure whether your agent setup actually saves time (`metrics/`)** — Tracks PR cycle time, rework rounds, human interventions, and gate false-positive rates so you can delete noisy rules instead of accumulating scaffolding bloat.

---

## Why `agent-harness-kit`?

When teams scale from one AI coding assistant to **3–5 parallel coding agents** working on real repositories, three failure modes appear immediately:

| Common Failure Mode | Ad-Hoc Scaffolding | `agent-harness-kit` |
|---|---|---|
| **Dangerous CLI actions** (`git push -f`, live `alembic downgrade`, `.env` leaks, `gh pr merge`) | Bloated 1,000+ char regexes that break normal commands and still miss quoting/flag bypasses | **23 single-responsibility pure-RE2 rules** (`<= 260` chars, compiled with real C++ `google-re2`), hardened by **4 rounds of multi-agent red-teaming** (**279 deny / 107 zero-FP allow**) |
| **Parallel test / browser OOM & zombie processes** | Manual lock tables or PID lockfiles that permanently deadlock on worker crash | **OS kernel file locks** (`msvcrt` / `fcntl.flock`) + **process-tree containment** (Windows Job Objects / POSIX `killpg`) + **RAM-adaptive 2–4 slot ceiling** |
| **Harness over-engineering ("scaffolding bloat")** | Adding more scripts & prompts after every bug without measuring ROI | **Objective delivery & gate-precision metrics** that drove a **3-stage −34.4% codebase slim-down** (`125 files / 29,956 LOC → 90 files / 19,648 LOC`) |

```mermaid
flowchart LR
    A["Human PM / Orchestrator"] -->|"1. Scoped tasks & cross-vendor review"| B["Parallel Coding Agents\n(Claude Code / Gemini / Codex)"]
    B -->|"2. Deterministic Guardrails (guardrails/)"| C["23 Pure-RE2 Rules\n279 Red-Team Tests"]
    B -->|"3. Local Concurrency Queue (slot_queue/)"| D["OS File Locks\nRAM-Adaptive 2–4 Slots"]
    C & D -->|"4. Objective Event Logs (metrics/)"| E["Cycle Time · Rework ·\nInterventions · Gate Precision"]
    E -->|"5. Data-driven pruning"| A
```

---

## Core Modules (100% Pure Python 3.10+ Standard Library)

### 1. `guardrails/` — Declarative Pure-RE2 Security Guardrails & Three-Lock Sync

- **Pure RE2 linear-time guarantee**: Zero lookarounds, zero backreferences, zero possessive quantifiers, `<= 260` chars per command rule, verified against **real C++ `google-re2`** in Ubuntu CI and stress-tested across **30 × 23 ReDoS adversarial payloads** (`< 50 ms` each).
- **4-round multi-agent red-team battle-tested (`guardrails/test_guardrails.py`)**:
  - **279 adversarial bypass payloads** — 100% blocked in both `search` and `fullmatch` modes (closing 14 real-world bypasses including `alembic downgrade -1 --tag="foo --sql bar"`, `git --no-optional-locks push -f`, quoted `gh api "-X" PUT .../merge`, PowerShell aliases `cpi`/`spps`/`Env:`, and relative-path guardrail deletion).
  - **107 legitimate developer commands** — **0% false positives** (`alembic downgrade 192:191 --tag="don't panic" --sql`, `gh pr create --body "Do not merge"`, `pytest -k down -v`, `cat .env.example`, `npm test -- publish.test.ts`).
- **Three-lock atomic config syncer (`guardrails/sync_rules.py`, ≤ 350 LOC)**:
  1. `--what-if`: read-only diff + cryptographic `PlanSha256 = SHA256(old_sha + new_bytes)`.
  2. `--apply --plan-sha <sha>`: double-read TOCTOU rejection, SHA-verified microsecond backup, same-directory `fsync + os.replace`.
  3. `--rollback <backup>`: verified atomic restore (backward-compatible with legacy `> 260` char backups).

<details>
<summary><strong>Click to inspect all 23 declarative guardrail categories (CMD01–CMD23 + File/URL rules)</strong></summary>

| Category | Rules | Protects Against | Explicitly Allows |
|---|---|---|---|
| **GitHub CLI & API** | `CMD01`–`CMD07` | `gh pr merge/review`, `repo/issue/release delete`, REST `DELETE` & `/merge`/`/reviews`/`/protection` writes, GraphQL mutations & opaque file/var injection, approval-marker forgery | `gh pr create --body "... merge ..."`, `gh api` GET calls, `resolveReviewThread` |
| **Git Push & Hooks** | `CMD11`–`CMD13` | `git push -f/--force/+refspec`, direct push to `main`, `--no-verify`, `core.hooksPath`, `LEFTHOOK=0` / `HARNESS_*` overrides (incl. global flags like `--no-optional-locks`) | Feature-branch pushes, `git commit -m "push -f main"`, read-only env inspection |
| **Database Safety** | `CMD20`–`CMD21` | `DROP DATABASE`, `dropdb`, SQL `TRUNCATE`, live `alembic downgrade` without standalone `--sql` (blocks `# --sql`, `--tag="foo --sql bar"`, nested quotes) | Offline `alembic downgrade ... --sql`, Unix `truncate -s`, grep for SQL keywords |
| **Credentials & Guardrails** | `CMD08`–`CMD10`, `CMD14`–`CMD16`, `FILE01`–`FILE09`, `URL01`–`URL02` | `ssh/scp/sftp`, staging/prod hosts, `.env*`/`.secret`/`.pem`/SSH keys, editing/deleting guardrails, policies, or `.gemini`/`.claude`/`.ssh` via CLI verbs, `sed -i/-ri/-ibak`, or `>` | `.env.example`, `.env.*.example`, read-only policy inspection, normal workspace edits |
| **Docker / Processes / Packages** | `CMD17`–`CMD19`, `CMD22`–`CMD23` | `pkill`/`taskkill`/`Stop-Process`/`spps`/`wmic`, `docker compose down -v`, `docker prune`/`volume rm`, `npm/pnpm/yarn publish`, `npx -y`, `pnpm/yarn dlx` | `docker compose down`, `pytest -k down -v`, `npm test`, `npm logout`, `npm exec -- tsc` |

</details>

### 2. `slot_queue/` — Cross-Platform Memory-Adaptive Concurrency Limiter

- **Crash-proof OS kernel locks**: `msvcrt.locking` on Windows and `fcntl.flock` on Linux/macOS—if an agent crashes or is force-killed, the kernel releases the slot immediately and the next worker records a `reclaimed` event.
- **Orphan-proof process trees**: Windows Job Objects (`CREATE_SUSPENDED` → `AssignProcessToJobObject` → `NtResumeProcess`) and POSIX process groups (`start_new_session` + `os.killpg`) terminate all child/grandchild processes before freeing a slot.
- **RAM-adaptive ceiling**: Dynamically grants 2–4 concurrent slots from live available memory (`>= 8 GB → 4`, `6–8 GB → 3`, `< 6 GB → 2`), proven by 12-process contention and 6-process atomic event-append tests.

### 3. `metrics/` — Multi-Agent Delivery & Gate-Precision Analyzer

- Measures **Cycle Time**, **Rework Rounds**, **Human Interventions (lower bound)**, and **Gate True-Block vs False-Positive Precision**, plus daily `slot_queue` wait/recovery summaries.
- Strict honesty invariant: never fabricates or extrapolates missing timestamps (explicitly reports `Pending` / `N/A`).

---

## 30-Second Quick Start

```bash
git clone https://github.com/xiejunjie0717-coder/agent-harness-kit.git
cd agent-harness-kit

# 1. Full verification (secret scan + RE2 check + 386 guardrail tests + multiprocess slot tests + metrics)
python scripts/verify.py

# 2. Preview declarative guardrails & compute PlanSha256 (read-only)
python guardrails/sync_rules.py --what-if --vars-file guardrails/vars.example.json

# 3. Generate a sample multi-agent delivery & gate-precision Markdown report
python metrics/demo.py

# 4. Run any heavy test command inside a RAM-adaptive concurrency slot
python slot_queue/slot.py run --state-dir .tmp-slots -- python -c "print('inside guarded slot')"
```

---

## Sample Output (No Clone Required)

### Full Verification (`python scripts/verify.py`)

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

### Delivery & Gate Signal-to-Noise Dashboard (`python metrics/demo.py`)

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

*(Low-precision gates surface immediately, providing objective evidence for pruning noisy rules.)*

---

## Frequently Asked Questions (FAQ)

### What is the difference between Guardrails, Eval, and Observability for AI Agents?
- **Guardrails** enforce deterministic, zero-tolerance safety boundaries (e.g., blocking `git push --force`, live DB downgrades, or `.env` leaks) and are tested with adversarial deny/allow regression suites (`guardrails/`).
- **Eval** measures probabilistic model output quality (e.g., RAG Recall@k, task completion accuracy, hallucination rate).
- **Observability** tracks workflow economics (cycle time, rework, human interventions, and gate precision in `metrics/`) so teams prune scaffolding that costs more friction than it prevents.

### How do I stop AI coding agents (Claude Code / Gemini CLI / Codex) from running destructive git or database commands without breaking normal workflows?
Use short, single-responsibility **pure-RE2** deny rules paired with an anti-false-positive workflow test suite. For example, `CMD21` uses a pure-RE2 complement automaton to block live `alembic downgrade` while safely allowing offline `alembic downgrade ... --sql`—and blocking comment/quote smuggling like `alembic downgrade -1 --tag="foo --sql bar"`.

### How do I prevent multiple parallel coding agents from crashing a workstation with OOM or leaked test servers?
Wrap heavy test suites and local preview servers with `slot_queue/slot.py run`. It enforces a RAM-adaptive concurrency cap via OS kernel file locks (`msvcrt` / `fcntl.flock`) and wraps child processes in Windows Job Objects or POSIX process groups so crashed or timed-out agents never leak locks or orphan processes.

### Why did you delete 34.4% of your own internal agent harness?
Read the full engineering post-mortem in [docs/design-notes.md](./docs/design-notes.md): audit logs and a single-variable subtraction experiment (cutting startup context by 62% with zero error regression) proved that smaller deterministic primitives outperform sprawling prompt playbooks and monster regex compilers.

---

## License

[MIT](./LICENSE) — designed & maintained by [Junjie Xie](https://github.com/xiejunjie0717-coder).
