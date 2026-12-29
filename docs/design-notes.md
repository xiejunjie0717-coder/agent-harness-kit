# Architecture & Design Notes

This document captures the product and engineering trade-offs behind `agent-harness-kit`—specifically what we kept, what we deleted, and why.

## 1. Three Distinct Layers: Guardrails ≠ Eval ≠ Observability

In multi-agent engineering, teams routinely conflate three separate problems under the vague label of "evaluation":

| Layer | Question It Answers | Correct Mechanism | Example in This Kit |
|---|---|---|---|
| **Guardrails (Deterministic Safety)** | *Will the agent cross a non-negotiable red line?* | Linear-time RE2 rules, OS isolation, atomic config sync, red-team regression suites | `guardrails/`: 23 pure-RE2 rules, 279 adversarial deny cases + 107 safe workflow cases |
| **Eval (Capability Quality)** | *Did the model produce an accurate, useful answer or patch?* | Domain-specific golden sets, Recall@k, rubric grading, cross-vendor independent review | External RAG / task evals + cross-vendor PR review |
| **Observability (Workflow Economics)** | *Is this harness speeding up delivery or creating self-inflicted friction?* | Cycle time, rework rounds, human interventions, gate true-block vs false-positive rates | `metrics/`: per-PR delivery & gate precision tables |

Mixing these layers causes bad engineering decisions: treating regex unit tests as "LLM Eval" hides model quality gaps, while trying to fix flaky prompts with more regexes turns guardrails into an unmaintainable wall of false positives.

---

## 2. Why We Deleted 34.4% of Our Own Harness

When orchestrating parallel coding agents across real repositories, harness code naturally grows like weeds: every failure tempts you to add a new script, a new playbook paragraph, or another regex branch.

Before our three-stage slim-down, our internal harness had grown to **125 files / 29,956 lines**, including a single **1,352-character command regex** and multi-layer config compilers. Maintaining the harness began competing with shipping product work.

Instead of guessing what to cut, we ran **data-driven pruning**:

1. **Audit logs revealed dead weight**: 81% of CI notifications required manual coordinator handoff, and unused automation modules added maintenance overhead with zero delivery gain → archived dead modules and consolidated redundant checkers.
2. **Single-variable subtraction experiment**: On a complex backend PR, we stripped verbose step-by-step playbook micro-instructions (shrinking startup context by **62%**, from ~21 KB to ~8 KB). Post-mortem analysis showed **0 of 6** errors were caused by removing the playbook steps.
3. **Declarative RE2 guardrail refactor**: Replaced a ~3,135-line multi-layer compiler with a single declarative JSON ruleset + 345-line stdlib syncer, then ran **4 rounds of multi-agent adversarial red-teaming**, uncovering and closing **14 concrete bypasses** (such as `alembic downgrade -1 --tag="foo --sql bar"`, `git --no-optional-locks push -f`, and relative-path self-deletion of guardrail files).

**Outcome**: Active tool code dropped from **125 files / 29,956 lines → 90 files / 19,648 lines (−35 files, −10,308 lines, −34.4%)**, while guardrail coverage became demonstrably stronger and verified against real C++ `google-re2`.

---

## 3. Why Pure RE2 + 260-Character Cap + Three-Lock Atomic Sync?

- **Pure RE2 (no backtracking)**: Many agent runtimes evaluate permission rules using Google RE2 or linear-time engines. Disallowing lookarounds, backreferences, and possessive quantifiers guarantees $O(N)$ matching and eliminates ReDoS risk (all 23 rules tested `< 50 ms` across 30 long adversarial strings).
- **260-character budget**: Forces complex multi-clause monster rules (like the old 1,352-char GitHub API rule) to be decomposed into small, single-responsibility rules that humans can actually audit.
- **Three-lock sync (`--what-if` → `--apply --plan-sha` → `--rollback`)**: Modifying an agent's global permission file is a high-stakes operation. Binding `--apply` to `SHA256(old_file_sha + new_bytes)`, re-reading the target to block TOCTOU races, writing via same-directory `fsync + os.replace`, and taking a SHA-verified microsecond backup prevents silent misconfigurations.

---

## 4. Why OS Kernel File Locks + Process Containment (`slot_queue`)?

When 3–4 coding agents run database integration tests or headless browsers simultaneously on a single workstation, naive approaches fail in predictable ways:
- **Manual booking tables** waste orchestrator turns and go stale.
- **PID lockfiles** leak permanently whenever a worker is force-killed or crashes, blocking every subsequent agent.

`slot_queue/slot.py` delegates lock lifecycle to the **OS kernel** (`msvcrt.locking` on Windows, `fcntl.flock` on POSIX). When a process dies for any reason, the kernel unlocks immediately and the next worker cleanly logs a `reclaimed` event. Wrapping child commands in a **Windows Job Object** (`CREATE_SUSPENDED` → `AssignProcessToJobObject` → `NtResumeProcess`) or **POSIX process group** guarantees that orphaned dev servers and test runners never survive timeout or crash.
