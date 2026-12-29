# agent-harness-kit

**面向多 AI 编码 Agent 并行研发的极简确定性安全护栏、进程级并发排队锁与效能度量组件包。**

[English](./README.md) | [简体中文](./README.zh-CN.md)

[![CI](https://github.com/xiejunjie0717-coder/agent-harness-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/xiejunjie0717-coder/agent-harness-kit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Python 3.10+ 纯标准库](https://img.shields.io/badge/Python-3.10%2B%20纯标准库-blue.svg)](#30-秒快速运行)

---

## 为什么要做这个仓库？

在真实企业代码仓中指挥多个 AI 编码 Agent 并行开发，很快会碰到三个核心工程治理问题：

1. **安全红线 vs 误拦疲劳**：不加约束，Agent 可能强推 `main`、绕过 git hooks、读取 `.env` 密钥或直接对数据库执行降级；但不断往上叠“补丁式巨型正则”，又会把正常的 `gh pr create`、`pytest -k down -v`、离线 `alembic --sql` 拦得寸步难行。
2. **本机资源争抢与僵尸进程**：多个并行 Agent 同时跑连库测试或无头浏览器会打爆内存；靠人工维护占用表效率低，靠 PID 文件锁一旦进程崩掉就会永久死锁。
3. **脚手架过度工程化（Harness Bloat）**：没有客观度量数据，外围规则和编排脚本的维护成本很快会反超业务交付本身。

`agent-harness-kit` 从真实多 Agent 研发协作体系中提炼出**最通用、零外部依赖、高复用价值的 3 个核心模块**——这也是我们在完成 **3 阶段数据驱动瘦身（现役工具净砍 34.4% 代码：125 文件 / 29,956 行 → 90 文件 / 19,648 行）** 与 **4 轮多 Agent 红队攻防** 后留下的最小精华底座。

```mermaid
flowchart LR
    A["AI 产品经理 / 主控编排"] -->|"1. 分层派单 & 跨厂商互审"| B["并行编码 Agent"]
    B -->|"2. 确定性安全护栏 (guardrails/)"| C["23 条纯 RE2 规则\n279 条红队回归集"]
    B -->|"3. 本地并发隔离 (slot_queue/)"| D["OS 文件锁\n内存自适应 2–4 槽"]
    C & D -->|"4. 客观事件日志 (metrics/)"| E["交付耗时 / 返工轮数 /\n人工介入 / 关卡精准率"]
    E -->|"5. 数据驱动减法"| A
```

---

## 核心理念：把三层能力彻底拆清

在 AI Agent 落地中，最容易混淆的是把“安全护栏”“模型评测”和“流程度量”混为一谈：

- **Guardrails（确定性护栏）**：管“底线绝对不越界”，非黑即白、线性时间确定性执行，靠红队对抗与零误拦边界集做回归验证；
- **Eval（能力评测）**：管“模型输出好不好”（如 RAG Recall@k、任务完成率、幻觉率）；
- **Observability（效能度量）**：管“这套协作机制值不值得留”，用单 PR 周期、返工、人工介入和关卡误拦率做减法决策。

更多反过度工程化复盘与单变量减法实验记录，见 [docs/design-notes.md](./docs/design-notes.md)。

---

## 三大核心模块（全部纯 Python 3.10+ 标准库）

### 1. `guardrails/` — 声明式纯 RE2 安全护栏与三保险原子同步器
- **23 条单一职责纯 RE2 命令规则**：每条展开后严格 `<= 260` 字符、零回溯风险，在 GitHub Actions `ubuntu-latest` 中使用 **真实 C++ `google-re2`** 逐条编译验证；全部敏感路径/主机均以占位符注入，零硬编码。
- **386 条边界回归测试集（`guardrails/test_guardrails.py`）**：
  - **279 条红队对抗拦截用例**：沉淀自 4 轮多 Agent 独立红队攻防（累计提前挖出并修清 14 处真绕过，如 `alembic downgrade -1 --tag="foo --sql bar"` 等号引号偷渡、`git --no-optional-locks push -f`、引号包裹 `gh api "-X" PUT .../merge`、相对路径直删护栏自身等），在 `search` 与 `fullmatch` 双模式下 100% 拦截。
  - **107 条高频真实开发命令**：严格 **0% 误拦**（如 `alembic downgrade 192:191 --tag="don't panic" --sql`、`gh pr create --body "Do not merge"`、`pytest -k down -v`、`cat .env.example`）。
  - **30 × 23 ReDoS 线性性能压测**：全部对抗超长串耗时 `< 50 ms`。
- **三保险原子装机（`sync_rules.py`，≤ 350 行）**：
  1. `--what-if`：纯只读 diff 预览，并计算绑定旧文件与新内容的密码学指纹 `PlanSha256`；
  2. `--apply --plan-sha <sha>`：二次读盘防 TOCTOU 并发篡改、自动生成微秒级 SHA 核验备份、同目录 `fsync + os.replace` 原子替换；
  3. `--rollback <backup>`：校验并逐字节原子回滚（向后兼容旧版超长正则备份）。

### 2. `slot_queue/` — 跨平台内存自适应并发排队锁
- **崩溃不漏锁**：采用操作系统内核文件锁（Windows `msvcrt.locking` / Linux & macOS `fcntl.flock`），包装进程无论以何种方式退出或被强杀，内核立即自动解锁，下一位抢槽者自动记下 `reclaimed` 回收事件。
- **子进程树防孤儿**：Windows 使用 Job Object（`CREATE_SUSPENDED` 挂起创建 → 绑定 Job → 恢复运行，消除竞态空窗），Linux/macOS 使用独立进程组（`start_new_session` + `killpg`），确保超时或崩溃时测试服务器和孙进程全部清理干净。
- **内存自适应上限**：按实时可用内存动态给 2–4 个并发槽（`≥8 GB → 4`，`6–8 GB → 3`，`<6 GB → 2`），单测覆盖 12 进程并发抢 3 槽、崩溃回收与 6 进程并发原子写日志零丢行。

### 3. `metrics/` — 多 Agent 交付效能与关卡信噪比分析器
- 自动统计每张 PR 的 **交付耗时、返工轮数、人工介入下限、5 道关卡真拦 vs 误拦精准率**，并汇总 `slot_queue` 每日并发峰值、等待分位与异常回收次数。
- 严格遵循“推不出就标 `Pending` / `N/A`，绝不臆测编造数字”的度量口径，内置全脱敏合成样本一键可跑。

---

## 30 秒快速运行

无需安装任何第三方依赖，clone 即可运行全套验证与 Demo：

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

## 实跑输出效果（无需本地安装，直接预览）

### 1. 一键全量校验与红队压测（`python scripts/verify.py`）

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

### 2. 多 Agent 交付效能与关卡信噪比报表（`python metrics/demo.py`）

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

## 开源许可

[MIT](./LICENSE) — 作者：[谢君杰 (Junjie Xie)](https://github.com/xiejunjie0717-coder)。
