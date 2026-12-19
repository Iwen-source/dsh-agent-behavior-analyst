<div align="center">

# DSH Agent Behavior Analyst

**五端通用的 AI Agent 会话日志复盘与行为诊断技能（`v0.5.12` Beta）**

*Evidence-anchored post-mortem diagnostics & copy-pasteable prompt patches for DSH, Claude Code, Codex CLI, WorkBuddy, and Antigravity.*

<p>
  <img src="https://img.shields.io/badge/Version-v0.5.12-2F81F7?style=flat-square" alt="Version v0.5.12" />
  <img src="https://img.shields.io/badge/Python-%E2%89%A5%203.9-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python >= 3.9" />
  <img src="https://img.shields.io/badge/Runtime%20Deps-Zero%20Required-10B981?style=flat-square" alt="Zero Required Deps" />
  <img src="https://img.shields.io/badge/Rules-R01%E2%80%93R20-6366F1?style=flat-square" alt="R01-R20 Rules" />
  <img src="https://img.shields.io/badge/Tests-331%20Cases-0EA5E9?style=flat-square" alt="331 Tests" />
  <img src="https://img.shields.io/badge/License-MIT-F59E0B?style=flat-square" alt="MIT License" />
</p>

<p>
  <a href="#五端支持矩阵">五端支持</a> ·
  <a href="#诊断流水线架构">架构流水线</a> ·
  <a href="#快速安装作为-agent-skill">快速安装</a> ·
  <a href="#作为命令行工具使用">CLI 用法</a> ·
  <a href="#规则清单r01r20">R01–R20 规则</a> ·
  <a href="#开发与测试">开发与测试</a> ·
  <a href="https://www.skills.sh/iwen-source/dsh-agent-behavior-analyst/dsh-agent-behavior-analyst">skills.sh</a>
</p>

</div>

---

## 为什么需要它

Agent 跑完一次长任务，你往往只知道「结果不对」，却说不清**哪一步开始偏航**。本技能自动识别五端原生会话日志（及通用 JSONL / 纯文本对话），把原始事件转化为**带日志锚点（行号 / 事件序号）的根因诊断与可复制 Prompt 补丁**：

- **目标漂移与死循环**：为什么从第 7 步开始反复读同一文件？三次工具失败后为何还在原参数空转？
- **上下文衰退与成本**：上下文涨到 70 万 token 时是否遗忘了开头的铁律？钱（token）花在哪、缓存命中率是否正常？
- **约束失效与委派浪费**：明明禁止修改 `data/` 为何还是写了？子代理是否真的在干活，还是父代理把活重做了一遍？

> **明确边界**：专注 Agent 行为复盘与提示词/工作流策略修正——不做日志基础设施搭建、不做业务代码报错定位、不做通用 AI 理论科普、不做模型评测。

---

## 五端支持矩阵

| 客户端 | 安装方式（建议钉版本 `v0.5.12`） | 原生解析（R01–R20） | 默认日志路径 |
| --- | --- | --- | --- |
| **DeepSeek Harness (DSH)** | 桌面端「添加插件」/ `dsh plugin add`（`#tag` 已在 DSH desktop 实机验证） | ✅ `dsh-v4` 原生解析 | `<DSH>/sessions/<ws>/<id>/session.v4.jsonl.zstd` |
| **Claude Code** | `claude plugin marketplace add` / `npx skills add` | ✅ `claude-code` 原生适配器 | `~/.claude/projects/<project>/<sessionId>.jsonl` |
| **Codex CLI** | `npx skills add` / `git clone --branch v0.5.12` 放入 `~/.codex/skills/` | ✅ `codex` 原生适配器 | `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl` |
| **WorkBuddy** | `git clone --branch v0.5.12` 放入 `~/.workbuddy/skills/` | ✅ `workbuddy` 原生适配器 | `~/.workbuddy/projects/<project>/<sessionId>.jsonl` |
| **Antigravity (AGY)** | `npx skills add` / 原生 `plugin.json`（按目录约定发现，待宿主实机验证） | ✅ `antigravity` 原生适配器 | `~/.gemini/antigravity/brain/<id>/.system_generated/logs/transcript.jsonl` |

---

## 诊断流水线架构

### 1. 五端归一化与证据锚定流水线

```mermaid
flowchart TB
    classDef src fill:#1E3A8A,stroke:#60A5FA,color:#FFFFFF,stroke-width:1.5px
    classDef guard fill:#7C2D12,stroke:#FDBA74,color:#FFFFFF,stroke-width:1.5px
    classDef core fill:#0F766E,stroke:#5EEAD4,color:#FFFFFF,stroke-width:1.5px
    classDef rule fill:#4C1D95,stroke:#A78BFA,color:#FFFFFF,stroke-width:1.5px
    classDef out fill:#14532D,stroke:#4ADE80,color:#FFFFFF,stroke-width:1.5px

    subgraph Input["五端原生日志与通用输入"]
        L1["DSH v4<br/>.jsonl.zstd"]:::src
        L2["Claude Code / WorkBuddy<br/>projects/*.jsonl"]:::src
        L3["Codex CLI / Antigravity<br/>rollout / transcript.jsonl"]:::src
        L4["通用 JSONL / 纯文本 / stdin"]:::src
    end

    subgraph Guard["只读安全边界 (reader.py)"]
        R["会话根白名单校验 · 体积上限防护<br/>符号链接拦截 · 多帧 zstd / gzip 安全解压"]:::guard
    end

    subgraph Norm["归一化与强制脱敏内核"]
        A["adapters.py + model.py<br/>callId 精确配对 · 硬/软信号分离 · 真实用户 vs 系统注入分列"]:::core
        D["redact.py<br/>API Key / Bearer / JWT / PEM / PII / 本机路径强制打码"]:::guard
    end

    subgraph Engine["规则引擎与五维诊断 (rules.py)"]
        E1["维度 1-2：目标漂移 · 无效重试 · 工具低效"]:::rule
        E2["维度 3-4：上下文衰退 · 真实 token 缓存口径 · 约束失效"]:::rule
        E3["维度 5：子代理委派效率 · PTC 扇出分析 · E1/E2/E3 置信分级"]:::rule
    end

    subgraph Output["确定性交付 (render.py)"]
        O["结论先行 Markdown / JSON 报告<br/>行号/事件序号锚点 + 可复制 Prompt 修复补丁"]:::out
    end

    L1 & L2 & L3 & L4 --> R --> A --> D
    D --> E1 & E2 & E3
    E1 & E2 & E3 --> O
```

### 核心工程亮点

- **零必选依赖 & 五端标准分发**：纯 Python ≥ 3.9 标准库即可运行；同时内置 DSH `dsh.bundle`（`package.json` + `cordis.patch.yml` + `dsh/index.js`）、Claude Code / WorkBuddy 插件清单、Antigravity `plugin.json` 及标准 `SKILL.md` 布局，支持任意 CWD 自动定位。
- **校准的 token 成本口径**：严格采用 `prompt = inputTokens + cacheReadTokens + cacheWriteTokens`、`cacheHit = cacheRead / prompt`，修正将 `inputTokens` 误作上下文规模（真实会话可低估 5 倍）的常见陷阱。
- **硬信号 / 软信号严格分离**：结构化字段（`isError`、`status`、`turn/end.reason`）计为硬证据；正文中的 `"error"` 字样仅列作软信号，绝不污染失败率；系统注入（`<system-reminder>` 等）与真实用户输入分列，跨天恢复（间隔 ≥ 1h）不误判为空转。
- **PTC 扇出与完整性自检**：区分根调用与 `tool/ptc-dispatch` 子调用（扇出为 1 即暴露 PTC 负收益）；`--check` 对坏行、seq 回退、配对缺失、重复结果与样本门槛执行强校验（异常直接退出码 `2`）。
- **纵深安全加固**：默认强制对 `sk-*`、Bearer、JWT、AKIA、GitHub/Slack/Google 密钥、PEM 私钥、邮箱、手机号、内网 IP 与 `C:\Users\<用户名>` 打码后再输出；历史日志与工具正文一律视为只读不可信数据，详见 [SECURITY.md](SECURITY.md)。

---

## 快速安装（作为 Agent Skill）

运行环境要求：**Python >= 3.9**（纯标准库即可运行；执行前自动探测可用解释器，版本不足时友好报错）。

> [!NOTE]
> **DSH `.jsonl.zstd` 日志解码说明**：DSH 将会话写入多帧 zstd（`session.v4.jsonl.zstd`）。自 `v0.5.3` 起扫描器默认仅使用纯 Python `zstandard` 包解码，不静默回退外部解压程序，请先在技能所用解释器中执行 `pip install zstandard`（缺包时报错或提示显式加 `--allow-external-decompressors`）。`.jsonl` / `.json` / `.gz` 等格式无额外依赖。

> [!TIP]
> 建议**钉住发布 tag（如 `v0.5.12`）或指定 commit SHA**，不要长期跟随 `main` HEAD。

```bash
# 方式一：DeepSeek Harness（DSH）插件安装器 / CLI（已在 DSH desktop profile 实机验证）
dsh plugin --profile desktop add https://github.com/Iwen-source/dsh-agent-behavior-analyst.git#v0.5.12

# 方式二：npx skills 通用安装（Claude Code / Codex / Antigravity / Cursor / Cline 等）
npx skills add https://github.com/Iwen-source/dsh-agent-behavior-analyst.git#v0.5.12

# 方式三：Claude Code / WorkBuddy 插件市场（.claude-plugin/marketplace.json）
claude plugin marketplace add https://github.com/Iwen-source/dsh-agent-behavior-analyst.git#v0.5.12
claude plugin install dsh-agent-behavior-analyst@iwen-skills

# 方式四：Antigravity 原生插件（仓库根提供 plugin.json + skills/）
git clone --branch v0.5.12 --depth 1 https://github.com/Iwen-source/dsh-agent-behavior-analyst.git ~/.gemini/config/plugins/dsh-agent-behavior-analyst
```

也支持手动 `git clone --branch v0.5.12 --depth 1` 后，将 `skills/dsh-agent-behavior-analyst/` 复制到项目级（`./.agents/skills/`、`./.claude/skills/`、`./.workbuddy/skills/`）或用户全局技能目录（`~/.agents/skills/`、`~/.claude/skills/`、`~/.codex/skills/`、`~/.workbuddy/skills/`、`~/.gemini/config/skills/`、`~/.gemini/antigravity/skills/`、`~/.dsh/skills/`）。

安装完成后，直接对 Agent 说 **「帮我分析这段会话日志」「复盘这次对话」「这个代理为什么总是失败」** 即可自动触发，按五维诊断产出四块报告：`【行为诊断总览】`、`【逐条诊断与策略】`、`【立即行动清单】`、`【诊断边界与数据缺口】`。

<details>
<summary><strong>展开查看：安装后验证、DSH 适配原理、实机验证记录与升级/卸载指南</strong></summary>

### 安装后验证

1. **核对插件装配**：DSH 桌面端「插件」列表应显示 `dsh-agent-behavior-analyst` 已启用；命令行可检查 `<DSH_HOME>/profiles/<profile>/package.json` 的 `dependencies` 与 `node_modules/<包名>/package.json` 版本号（`dsh profile <name> dump-config` 对 Electron 托管的 `desktop` profile 不可用，属正常设计）。
2. **核对技能是否进入真实会话上下文**（唯一可靠判据）：新建会话发一句话后运行：
   ```bash
   python tools/check_skill_registration.py --since-minutes 30
   # 预期：技能数 N · 含 dsh-agent-behavior-analyst：是  →  判定：通过
   ```
   原理：DSH 每次请求会将 `<available_skills>` 写入 `session.v4.jsonl.zstd`，目录变更时重发清单；脚本仅核对最后一块，确保模型实际收到最新目录。
3. **核对 CLI 版本**：
   ```bash
   dsh-log-scan --version
   # 预期输出：dsh-log-scan 0.5.12
   # 未安装 CLI 时可直跑：python -B skills/dsh-agent-behavior-analyst/scripts/dsh_log_scan.py --version
   ```

> **同名旧副本提示**：DSH 技能分层优先级为 `project > runtime > user`。若曾手工复制旧版到项目或宿主技能目录，请先移走旧目录，避免高优先级旧副本覆盖插件版本。
>
> **DSH 适配层说明**：根目录 `package.json` + `cordis.patch.yml` + `dsh/index.js` 只读取随包 `SKILL.md` 并无条件调用 `ctx.skills.register()`（不起子进程、不联网、不写文件）；刻意不预调用 async 的 `get()/list()`，规避 `Promise` 恒为真导致跳过注册的问题（v0.5.5–v0.5.6 曾复现）。

### 实机验证记录

- **v0.5.7（2026-12-05，Windows 11 · DSH `0.2.2-rc.5` · node `24.21.0` · pnpm `11.28.5`）**：`dsh plugin --profile desktop add "...git#v0.5.7"` → `EXIT=0`；冷启动后技能数 `28 → 29`，注入描述与 `SKILL.md` frontmatter 逐字一致。
- **v0.5.8（2026-12-05，Windows 11 · DSH desktop profile）**：`tools/check_skill_registration.py` 在真实注入块检出本技能（`session-ad5dabf9` `L22`）；自然语言触发完整跑通 `tool/ptc-dispatch` → `SKILL.md` → `dsh_log_scan.py`（`session-e8c76ba2` 报告自洽）；彻底退出 DSH 后完成同 tag 重装与 `remove → add` 演练，15/15 核心文件 SHA256 完全一致（`__pycache__` 差异已于 v0.5.9 修复）。
- `v0.5.12` 的装机验证由验收方在 DSH 关闭窗口另排，完成前不提前写入。

### 升级、卸载与故障恢复

1. **退出宿主再操作**：DSH 运行时会还原/竞争 `node_modules`，卸载或重装前请确认 `DeepSeek Harness` 进程数为 `0`。
2. **文件层幂等说明**：同 tag 重装与 `remove → add` 保持文件层逐位一致（29 文件 SHA256 相同），但磁盘 `mtime` 会更新且 pnpm 会将 `github:` 规范化为 `git+https://...`。
3. **常规升级步骤**：退出 DSH → `dsh plugin --profile desktop remove dsh-agent-behavior-analyst` → `dsh plugin --profile desktop add "https://github.com/Iwen-source/dsh-agent-behavior-analyst.git#v0.5.12"`，确认 `package.json` 与 `cordis.patch.yml` 无重复条目。
4. **DSH 启动异常恢复**：打开 profile 下的 `cordis.patch.yml`，删除多余或全部 `id: dsh-agent-behavior-analyst` 条目保存，重启 DSH 正常后再于退出状态重新安装单一版本。

</details>

---

## 作为命令行工具使用

```bash
# 方式一：标准零依赖安装（提供 dsh-log-scan 命令；需解析 .zstd 再选装 pip install ".[zstd]"）
pip install .
dsh-log-scan --version

# 方式二：零安装 / 离线直跑（无需 pip、不写 .pyc、任意 CWD 可用）
python -B skills/dsh-agent-behavior-analyst/scripts/dsh_log_scan.py --version
python -B skills/dsh-agent-behavior-analyst/scripts/dsh_log_scan.py skills/dsh-agent-behavior-analyst/examples/sample_session.v4.jsonl --check
```

> 离线环境或 `setuptools < 78.1.1` 下如遇构建隔离限制，建议直接使用**方式二零安装直跑**。PowerShell 中可将 `dsh-log-scan` 替换为 `python skills\dsh-agent-behavior-analyst\scripts\dsh_log_scan.py`。

### 常用命令速查

```bash
# 1) 体检排序：按病灶分找出最值得复盘的会话
dsh-log-scan ~/.dsh/sessions --list

# 2) 扫描单个会话（支持 .jsonl.zstd / .jsonl / .json / .jsonl.gz / stdin）
dsh-log-scan ~/.dsh/sessions/<workspace>/<sessionId>/session.v4.jsonl.zstd

# 3) 完整性自检 + 对外分享路径脱敏
dsh-log-scan session.v4.jsonl.zstd --check --redact-paths

# 4) 输出 JSON 接入流水线 / 使用自定义阈值基线
dsh-log-scan session.jsonl --format json --out report.json
dsh-log-scan session.jsonl --config skills/dsh-agent-behavior-analyst/examples/thresholds.json

# 5) 关联子代理会话，评估第五维委派效率
dsh-log-scan "~/.dsh/sessions/<workspace>/parent/session.v4.jsonl.zstd" --link-subagents

# 6) 管道输入 & 去时间戳（便于两次输出做 diff）
type conversation.txt | dsh-log-scan -
dsh-log-scan session.jsonl --no-timestamp --out a.md
```

### 路径安全策略（默认白名单）

为防止日志正文中的提示词注入诱导 Agent 递归扫描敏感目录，自动枚举类操作默认仅放行五端会话根目录（`~/.dsh/sessions`、`~/.claude/projects`、`~/.codex/sessions`、`~/.workbuddy/projects`、`~/.gemini/antigravity/brain` 及对应环境变量根目录）：

- **默认放行**：五个默认会话根内的全部操作、`stdin`（`-`），以及显式指定的单个文件路径（会话根外单文件仅在 `stderr` 给出确认提示）。
- **默认阻断（退出码 `2`）**：会话根外的 `--list`、`--link-subagents` 与目录级自动枚举；确需执行时请显式传入 `--allow-outside-session-roots`。
- **外置解压器保护**：仅当显式传入 `--allow-external-decompressors` 时，才按 `Node.js 18+` → `zstd` → `7z` 顺序回退，且仅从受信系统目录查找可执行文件。

---

## 报告输出预览

以下节选自内置样例 `skills/dsh-agent-behavior-analyst/examples/sample_session.v4.jsonl` 的实际输出（结论先行 Markdown）：

```markdown
## 1. 结论摘要

- 事件 **40** 条，工具调用 **5** 次（失败 4，80.0%），轮次 **2**。
- 峰值上下文 **34800** token（窗口占比 27.2%），缓存命中 **73.0%**。
- 首条结论：**[R02][high] 同一调用失败后原样重试**
- 分级统计：高危 1 / 中危 5 / 低危 0；未评估检查项 1 条。

## 18. 逐条诊断与策略

### [R02][high] 同一调用失败后原样重试

1 组调用参数完全相同且全部失败，最多的一组是 glob ×3（L14–L18）。这是最典型的空转：模型没有拿到新信息，却再次提交同一请求。

**根因**：模型在同一失败上原地重试，没有换参数或换路径；通常意味着缺少'失败后先看返回体'的约束。（E2）（待验证的假设）
**证据**：`L14 event=12` glob ×3，参数：{"pattern":"data/*.csv"}
**建议动作（prompt）**：同一工具同一参数失败一次后，禁止原样重试；必须先读取错误原文并改参数或换工具。
**验收**：重跑后 R02 不再触发（无 all_failed 重复组）
```

---

## 五个诊断维度

| 维度 | 核心关注点 | 主要证据锚点 |
| --- | --- | --- |
| **一、目标漂移与循环死锁** | 偏离初始目标、无效重试、同参死循环 | `无效重试` / `用户消息` / `轮次概览` |
| **二、工具调用效率与序列** | 本可并行却串行、冗余读取、参数错误 | `工具调用` / `连续单调用步骤` / `PTC 扇出` |
| **三、上下文健康度与记忆衰退** | 上下文将满仍塞大结果、遗忘早期约束 | `上下文与成本` / `约束候选` / `用户重复指令` |
| **四、提示词与约束失效** | 忽略禁止项、约束冲突或审批摩擦 | `约束候选` / `审批摩擦` / `错误聚类` |
| **五、子代理协作与委派效率** | 委派槽位缺失、父代理空等或重复返工 | `子代理` / `后台任务` / `时间线长间隔` |

> 完整诊断手册见 [`diagnosis-playbook.md`](skills/dsh-agent-behavior-analyst/references/diagnosis-playbook.md)，DSH v4 字段速查见 [`dsh-log-format.md`](skills/dsh-agent-behavior-analyst/references/dsh-log-format.md)。

---

## 规则清单（R01–R20）

所有默认阈值单一来源自 `scanlib/rules.py` 的 `DEFAULTS`，均可通过 `--config` 覆盖（模板见 [`thresholds.json`](skills/dsh-agent-behavior-analyst/examples/thresholds.json)）：

| ID | 触发条件（默认阈值） | 维度 |
| --- | --- | --- |
| **R01** | 工具失败率 ≥ 8%（分母为配对结果数；≥ 15% 且样本 ≥ 20 次升 `high`） | 工具效率 |
| **R02** | 同参调用重复 ≥ 2 次且全部失败（≥ 3 次升 `high`） | 无效重试 |
| **R03** | 同一文件被重复读取 ≥ 3 次且非全失败 | 工具效率 |
| **R04** | 中止轮占比 ≥ 20%（≥ 10 轮正常评级；< 10 轮且中止 ≥ 2 次报 `low`） | 目标漂移 |
| **R05** | 审批被拒 ≥ 1 次 | 提示词失效 |
| **R06** | prompt 峰值占窗 ≥ 60%（≥ 85% 升 `high`） | 上下文健康 |
| **R07** | 上下文压缩 ≥ 3 次，或压缩摘要 < 200 字 | 上下文健康 |
| **R08** | 缓存命中率 < 50%（≥ 5 个样本） | 成本 |
| **R09** | LLM 重试 ≥ 3 次 | 工具效率 |
| **R10** | 后台任务失败 ≥ 1 次 | 工具效率 |
| **R11** | 同一用户指令被重复交代 ≥ 2 次（相似度 ≥ 0.80） | 目标漂移 |
| **R12** | 真实用户约束 ≥ 12 条（表格/标题/问句不计；单条消息 ≥ 8 条降为 `low`） | 提示词失效 |
| **R13** | 连续 ≥ 4 步各只调一次只读工具（≥ 8 步升 `high`） | 工具效率 |
| **R14** | 发起型委派提示词四槽位缺目标/输出/验收（≥ 3 次委派才评；缺 ≥ 2 槽升 `medium`） | 子代理 |
| **R15** | 工具返回体积 p95 ≥ 20,000 字符 | 上下文健康 |
| **R16** | 两次交互之间静默 ≥ 5 分钟（轮次结束/审批等待不计） | 工具效率 |
| **R17** | 日志完整性异常（坏行 / 坏参数 / 缺配对 / seq 回退 / 重复结果） | 数据质量 |
| **R18** | 样本不足（< 20 事件或 < 3 次工具调用或无完整轮次） | 数据质量 |
| **R19** | 压缩后写入调用触及压缩前否定型用户约束，且有唯一配对成功结果（E1 强证） | 上下文健康 |
| **R20** | 后段用户消息首条目标词覆盖 0% 且 ≥ 2 处显式纠偏（主动换题算目标变更，跳过） | 目标漂移 |

---

## 目录结构

<details>
<summary><strong>展开查看完整仓库结构</strong></summary>

```text
dsh-agent-behavior-analyst/
├── README.md / CHANGELOG.md / AUDIT.md / SECURITY.md / LICENSE
├── pyproject.toml                       # pip 安装与 dsh-log-scan 入口（requires-python >=3.9）
├── package.json / cordis.patch.yml      # DSH dsh.bundle 插件清单与挂载补丁
├── plugin.json                          # Antigravity 原生插件清单
├── dsh/index.js                         # DSH 适配层：只读注册 SKILL.md
├── .claude-plugin/                      # Claude Code / WorkBuddy 插件市场与清单
├── .github/workflows/tests.yml          # ruff==0.17.6 + 三平台 × Python 3.9/3.12 CI
├── tools/
│   ├── check_skill_registration.py      # DSH 真实会话注入块核对脚本
│   ├── preflight.py                     # 发布前本地门禁（单测 / 编译 / 样例 / ruff）
│   └── verify_claims.py                 # 清单版本、阈值键集、规则数与代码卫生校验
├── skills/dsh-agent-behavior-analyst/
│   ├── SKILL.md                         # 技能入口：硬规则、信任边界、五端定位、四步流程
│   ├── examples/                        # 合成样例 sample_session.v4.jsonl 与 thresholds.json
│   ├── references/                      # diagnosis-playbook / dsh-log-format / supported-formats / output-template
│   └── scripts/
│       ├── dsh_log_scan.py              # 独立入口（内置 Python >=3.9 守卫）
│       └── scanlib/                     # adapters / reader / redact / model / dsh / generic / rules / render / cli
└── tests/                               # 13 个测试模块共 331 条回归测试 + golden 快照
```

</details>

---

## 开发与测试

提交或发布前请执行本地门禁 `preflight.py`（完整镜像 CI 的单测、编译、样例自检与 `ruff==0.17.6` 检查）：

```bash
python -B tools/preflight.py            # 全部门禁（含 py3.9 / py3.10 矩阵，需 uv）
python -B tools/preflight.py --quick    # 仅跑当前解释器
python -B tools/verify_claims.py --check-docs
```

单独运行测试或静态检查：

```bash
python -B -m unittest discover -s tests -v
pytest tests/ -q
python -W error::SyntaxWarning -m compileall -q skills/dsh-agent-behavior-analyst/scripts
python -m ruff check .
```

---

## 设计原则与已知局限

1. **不认识就不猜**：字段名按候选键探测，缺失报 `unknown`，绝不补造。
2. **证据锚定与只读边界**：统计仅定位嫌疑区间，结论必须回溯脱敏证据；日志正文一律视为不可信数据。
3. **缺口透明**：样本不足时通过 R18 显式声明边界；扫描进行中会话时，未返回的最后一条 `tool/call` 归入「在途」，不误报日志损坏。
4. **脱敏先于输出**：内置模式匹配打码密钥、令牌、邮箱、手机号与内网 IP；对外分享报告前建议加 `--redact-paths` 并人工复核一遍（高熵无前缀自定义凭据仍需人工确认）。

<details>
<summary><strong>展开查看已知局限（8 项）</strong></summary>

- 规则阈值是通用起点，探索型与交付型任务请用 `--config` 校准。
- R13「只读串行」仅在连续 ≥ 4 步单次只读调用时触发，避免误伤正常编码节奏。
- 纯文本对话记录仅支持时间线重建，统计置信度较低，报告会明确标注。
- 日志被截断时缺失 `tool/call` 的结果归为未配对，不做猜测。
- PTC 子调用与根调用分表统计，不直接加总。
- 多帧 zstd 依赖 `zstandard` 或显式开启的外置解压器；缺失时明确提示安装指引。
- R20 为低召回规则，仅报「显式纠偏 + 首条目标词完全消失」的交集，围绕同一交付物返工不报漂移。
- 截断/脱敏 fixture 不用于验证体积类规则（R06/R15），此类规则由合成用例覆盖。

</details>

---

## License

[MIT](LICENSE)
