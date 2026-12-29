<div align="center">

<img src="./docs/assets/banner.svg" alt="agent-harness-kit — 面向多 AI 编码 Agent 的确定性安全护栏、进程级并发锁与效能度量组件包" width="100%" />

<br />

**[English](./README.md) · [简体中文](./README.zh-CN.md) · [架构设计复盘](./docs/design-notes.md)**

[![CI](https://github.com/xiejunjie0717-coder/agent-harness-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/xiejunjie0717-coder/agent-harness-kit/actions/workflows/ci.yml)
[![Python 3.10+ 纯标准库](https://img.shields.io/badge/Python-3.10%2B%20零外部依赖-3776AB?logo=python&logoColor=white)](#30-秒快速运行)
[![红队护栏回归](https://img.shields.io/badge/红队测试-279%20拦截%20%7C%20107%20零误拦-10B981)](#1-guardrails--声明式纯-re2-安全护栏与三保险原子同步器)
[![Google RE2 实测](https://img.shields.io/badge/RE2-真%20C%2B%2B%20google--re2%20校验-0EA5E9)](#1-guardrails--声明式纯-re2-安全护栏与三保险原子同步器)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B)](./LICENSE)

<p>
  <strong>同时开 3–5 个 AI 写代码时，防止它们把仓库/数据库搞炸、把电脑内存跑崩，还能算清这套 AI 流程到底有没有提效。</strong><br />
  开箱即用、零依赖的 <strong>安全护栏</strong>、<strong>本地并发排队锁</strong> 与 <strong>交付效能度量</strong> 组件包，适配 <strong>Claude Code</strong>、<strong>Gemini CLI（Antigravity）</strong>、<strong>OpenAI Codex</strong>。
</p>

</div>

---

## 一句话看懂：这个项目是干什么的？

`agent-harness-kit` **不是**又一个把你绑死的庞大 Agent 框架，而是一套可以**按需单独拆用**的轻量治理底座，专门解决多 AI 并行研发中最现实的 3 件事：

1. **防 AI 闯祸（`guardrails/`）**：用 23 条纯 RE2 短规则硬拦高危命令（强推 `main`、直播降级数据库、读 `.env` 密钥、擅自合并 PR），同时不误伤正常开发命令，改规则自带预览与一键回滚。
2. **防本机跑崩（`slot_queue/`）**：多个 Agent 同时跑数据库测试或浏览器时，按实时剩余内存自动排队（操作系统级文件锁），进程崩溃或超时自动解锁并清理残留子进程。
3. **算清投入产出比（`metrics/`）**：自动统计每张 PR 的交付耗时、返工次数、人工介入和每道关卡的误拦率，用真实数据砍掉没用的规则和脚本。

---

## 为什么做 `agent-harness-kit`？

当你在真实企业仓库里同时指挥 **3–5 个 AI 编码 Agent** 并行开发时，很快会撞上三堵硬墙：

| 真实痛点 | 传统堆补丁做法 | `agent-harness-kit` 解法 |
|---|---|---|
| **高危越界操作**（强推 `main`、直播 `alembic downgrade`、泄 `.env`、`gh pr merge`） | 不断叠 1,000+ 字符的巨型正则：既频频误拦正常命令，又防不住引号/参数绕过 | **23 条单一职责纯 RE2 短规则**（单条 `<= 260` 字、Linux 真 C++ `google-re2` 编译验真），经 **4 轮多 Agent 红队攻防**沉淀 **279 拦截 / 107 零误拦**回归集 |
| **并发跑测爆内存 & 僵尸子进程** | 主控人工登记占用表，或靠 PID 文件锁（进程一崩就永久死锁） | **OS 内核文件锁**（`msvcrt` / `fcntl.flock`）+ **进程树防孤儿**（Windows Job Object / POSIX `killpg`）+ **内存自适应 2–4 槽** |
| **脚手架过度工程化（Harness Bloat）** | 每次出问题就加脚本、加剧本，维护脚手架精力反超业务交付 | **客观交付与关卡精准率度量**，以数据 + 单变量减法实验驱动 **3 阶段瘦身净砍 34.4% 代码**（`125 文件 / 29,956 行 → 90 文件 / 19,648 行`） |

```mermaid
flowchart LR
    A["AI 产品经理 / 主控编排"] -->|"1. 分层派单 & 跨厂商互审"| B["并行编码 Agent\n(Claude Code / Gemini / Codex)"]
    B -->|"2. 确定性安全护栏 (guardrails/)"| C["23 条纯 RE2 规则\n279 条红队回归集"]
    B -->|"3. 本地并发隔离 (slot_queue/)"| D["OS 文件锁\n内存自适应 2–4 槽"]
    C & D -->|"4. 客观事件日志 (metrics/)"| E["交付耗时 · 返工 ·\n人工介入 · 关卡精准率"]
    E -->|"5. 数据驱动减法"| A
```

---

## 三大核心模块（全部纯 Python 3.10+ 标准库、零运行依赖）

### 1. `guardrails/` — 声明式纯 RE2 安全护栏与三保险原子同步器

- **纯 RE2 线性时间保证**：禁用前瞻/后顾/反向引用/占有量词，单条命令规则展开后严格 `<= 260` 字符，在 Ubuntu CI 中经 **真实 C++ `google-re2`** 逐条编译校验，30 × 23 条 ReDoS 超长对抗串全部 `< 50 ms`。
- **4 轮多 Agent 红队对抗淬炼（`guardrails/test_guardrails.py`）**：
  - **279 条红队对抗拦截用例**：`search` 与 `fullmatch` 双模式 100% 拦截（累计堵死 14 处真实绕过，含 `alembic downgrade -1 --tag="foo --sql bar"` 等号引号偷渡、`git --no-optional-locks push -f`、引号 `gh api "-X" PUT .../merge`、PowerShell 别名 `cpi`/`spps`/`Env:` 及相对路径直删护栏自身）。
  - **107 条高频真实开发命令**：**0% 误拦**（如 `alembic downgrade 192:191 --tag="don't panic" --sql`、`gh pr create --body "Do not merge"`、`pytest -k down -v`、`cat .env.example`、`npm test -- publish.test.ts`）。
- **三保险原子同步器（`guardrails/sync_rules.py`，≤ 350 行）**：
  1. `--what-if`：纯只读 diff 预览，并计算绑定旧文件与新内容的密码学指纹 `PlanSha256`；
  2. `--apply --plan-sha <sha>`：二次读盘防 TOCTOU 篡改、自动生成微秒级 SHA 核验备份、同目录 `fsync + os.replace` 原子写；
  3. `--rollback <backup>`：校验并逐字节原子回滚（向后兼容旧版超长正则备份）。

<details>
<summary><strong>点击展开查看 23 条声明式安全护栏覆盖矩阵（CMD01–CMD23 + 文件/网址拦截）</strong></summary>

| 防护域 | 规则编号 | 精准拦截目标 | 明确放行（防误拦） |
|---|---|---|---|
| **GitHub CLI 与 API** | `CMD01`–`CMD07` | `gh pr merge/review`、`repo/issue/release delete`、REST `DELETE` 及 `/merge`/`/reviews`/`/protection` 写操作、GraphQL 危险 mutation 与文件/变量注入、伪造人工批准标记 | `gh pr create --body "... merge ..."`、纯 GET 查询、`resolveReviewThread` |
| **Git 强推与门禁** | `CMD11`–`CMD13` | `git push -f/--force/+refspec`、直推 `main`、`--no-verify`、`core.hooksPath`、`LEFTHOOK=0` / `HARNESS_*` 覆写（覆盖 `--no-optional-locks` 等全部全局参数） | 特性分支推送、`git commit -m "push -f main"`、只读查看环境变量 |
| **数据库防毁库** | `CMD20`–`CMD21` | `DROP DATABASE`、`dropdb`、SQL `TRUNCATE`、无独立 `--sql` 的真库 `alembic downgrade`（防 `# --sql`、`--tag="foo --sql bar"`、嵌套引号偷渡） | 离线 `alembic downgrade ... --sql`、Unix `truncate -s`、源码 grep |
| **凭据与护栏自保** | `CMD08`–`CMD10`、`CMD14`–`CMD16`、`FILE01`–`FILE09`、`URL01`–`URL02` | `ssh/scp/sftp`、测试/正式服地址、`.env*`/`.secret`/`.pem`/SSH 私钥、文件命令 / `sed -i/-ri/-ibak` / `>` 篡改护栏或 `.gemini`/`.claude`/`.ssh` | `.env.example`、`.env.*.example`、只读查红线、正常业务代码修改 |
| **容器 / 进程 / 发包** | `CMD17`–`CMD19`、`CMD22`–`CMD23` | 按名杀进程（`pkill`/`taskkill`/`Stop-Process`/`spps`/`wmic`）、`docker compose down -v`、`docker prune`/`volume rm`、`npm/pnpm/yarn publish`、`npx -y`、`dlx` | `docker compose down`、`pytest -k down -v`、`npm test`、`npm logout`、`npm exec -- tsc` |

</details>

### 2. `slot_queue/` — 跨平台内存自适应并发排队锁

- **崩溃不漏锁**：Windows 使用 `msvcrt.locking`，Linux/macOS 使用 `fcntl.flock`——进程无论如何崩掉或被强杀，操作系统内核立即解锁，下一位抢槽者自动记录 `reclaimed` 回收日志。
- **子进程树防孤儿**：Windows 使用 Job Object（挂起创建 → 绑定 Job → 恢复运行，消除竞态空窗），Linux/macOS 使用独立进程组（`start_new_session` + `killpg`），确保测试服务和孙进程全部清零后再放槽。
- **内存自适应上限**：按本机实时可用内存动态给 2–4 槽（`≥8 GB → 4`，`6–8 GB → 3`，`<6 GB → 2`），单测实测 12 进程并发抢 3 槽与 6 进程并发原子写日志零丢行。

### 3. `metrics/` — 多 Agent 交付效能与关卡信噪比分析器

- 统计每张 PR 的 **交付耗时、返工轮数、人工介入下限、5 道关卡真拦 vs 误拦精准率**，以及 `slot_queue` 每日并发峰值、等待分位与异常回收统计。
- 严格遵循“推不出就标 `Pending` / `N/A`，绝不估数编造”原则。

---

## 30 秒快速运行

```bash
git clone https://github.com/xiejunjie0717-coder/agent-harness-kit.git
cd agent-harness-kit

# 1. 一键全量验证（脱敏泄露扫描 + RE2 校验 + 386 条护栏测试 + 多进程抢锁测试 + 度量单测）
python scripts/verify.py

# 2. 只读体验三保险护栏预览与 PlanSha256 计算
python guardrails/sync_rules.py --what-if --vars-file guardrails/vars.example.json

# 3. 1 秒生成多 Agent 交付与关卡信噪比 Markdown 报表 Demo
python metrics/demo.py

# 4. 在内存自适应并发槽内运行一条测试命令
python slot_queue/slot.py run --state-dir .tmp-slots -- python -c "print('inside guarded slot')"
```

---

## 实跑输出效果（无需下载，网页直接预览）

### 一键全量校验与红队压测（`python scripts/verify.py`）

```text
==> 1/4 Open-source secret & hygiene scan
Secret / hygiene scan PASSED: 0 findings.
==> 2/4 Guardrails RE2 & length validation
OK: command_deny=23 (max len 260 <= 260), total_deny=42, allow=6
==> 3/4 Full unit tests (guardrails + slot_queue + metrics)
Ran 26 tests in 9.4s — OK (279/279 红队对抗全拦截, 107/107 真实工作流 0 误拦, 30x23 ReDoS < 50ms)
==> 4/4 Metrics demo smoke check
ALL CHECKS PASSED.
```

### 多 Agent 交付效能与关卡信噪比报表（`python metrics/demo.py`）

| PR | 状态 | 交付耗时 | 返工（派活 / 评审） | 人工介入 | 关卡拦下（真问题 / 误拦） |
|---|---|---|---|---|---|
| #106 | merged | 2h 54m | 3 (续派 2) / 2 | >= 0 | independent-review 2/0; cloud-review 2/0; merge-check 1/0 |
| #105 | open | Pending (CI not green) | 2 (续派 1) / 1 | >= 0 | CI 1/0; independent-review 1/0 |
| #104 | merged | 4h 46m | 3 (续派 2) / 1 | >= 0 | merge-check 1/0 |
| #103 | merged | 4h 20m | 4 (续派 3) / 2 | >= 1 | CI 2/0; independent-review 1/0; cloud-review 3/0; merge-check 2/0 |
| #101 | merged | 6h 00m | 6 (续派 5) / 3 | >= 4 | CI 1/0; cloud-review 3/1; merge-check 0/2; guardrails 1/2 |

| 关卡 | 拦下真问题 | 误拦次数 | 精准率 |
|---|---|---|---|
| `CI` | 4 | 0 | 100.0% |
| `independent-review` | 4 | 0 | 100.0% |
| `cloud-review` | 8 | 1 | 88.9% |
| `merge-check` | 4 | 2 | 66.7% |
| `guardrails` | 1 | 2 | 33.3% |

*（精准率偏低的关卡会在表里直接暴露出来，为“删规则、做减法”提供客观数据依据。）*

---

## 常见问题（FAQ）

### 1. 安全护栏（Guardrails）、AI 评测（Eval）和效能度量（Observability）有什么区别？
- **Guardrails（确定性护栏）** 管“底线不越界”（如禁强推、禁删库、禁泄 `.env`），非黑即白，用红队对抗与零误拦边界集验证；
- **Eval（能力评测）** 管“模型输出质量好不好”（如 RAG Recall@k、任务完成率、幻觉率）；
- **Observability（效能度量）** 管“协作机制值不值得留”（用交付耗时、返工、人工介入和关卡精准率做减法决策）。

### 2. 怎么防 Claude Code / Gemini CLI / Codex 误执行高危命令，又不把正常开发拦崩？
放弃巨型拼凑正则，改用单一职责、纯 RE2、长度受控（`<= 260` 字）的声明式规则，并为每一条规则同步维护真实高频工作流放行集。例如 `CMD21` 用纯 RE2 补集自动机封死带注释/引号偷渡的 `alembic downgrade`，同时精准放行合法的离线 `alembic downgrade ... --sql`。

### 3. 为什么要主动删掉自己 34.4% 的 Harness 代码？
详见 [docs/design-notes.md](./docs/design-notes.md)：通过日志审计与单变量减法实验（砍掉流程微操步骤、开工上下文压缩 62% 且 0 新增归因报错），我们验证了**最小确定性底座 + 客观度量**远比臃肿的提示词剧本和规则编译器更稳、更易维护。

---

## 开源许可

[MIT](./LICENSE) — 作者：[谢君杰 (Junjie Xie)](https://github.com/xiejunjie0717-coder)。
