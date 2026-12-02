# DSH Agent Behavior Analyst

**DSH 代理行为分析师** — 一个用于复盘 AI Agent 会话日志的技能（skill）：从 DSH / DeepSeek Harness 的会话记录里找出目标漂移、无效重试、工具低效、上下文衰退、约束失效和委派浪费，并给出带日志锚点（行号 / 事件序号）的 Prompt 补丁、Workflow 修正与配置调整。

> A skill for post-mortem analysis of AI agent session logs: it turns a DSH / DeepSeek Harness session dump into evidence-anchored diagnoses and copy-pasteable prompt patches.

---

## 它解决什么问题

Agent 跑完一次长任务，你只知道"结果不太对"，却说不清哪一步开始不对。这个技能回答的是：

- 这个 Agent 为什么在第 7 步开始反复读同一个文件？
- 三次工具失败之后它为什么不换策略，还在用同一个参数重试？
- 上下文涨到 70 万 token、窗口只剩 30% 时，它是不是把开头写的"铁律"忘了？
- 我给了它"禁止修改 data/"的约束，它为什么还是写了？
- 子代理到底有没有干活，还是父代理把同样的活重做了一遍？
- 这一次会话里，钱（token）主要花在哪，缓存命中率正常吗？

它**不**做的事：不搭建日志系统、不做代码报错定位、不写通用 AI 理论科普、不给法律意见。

## 核心特性

- **DSH v4 原生解析**：直接读 `session.v4.jsonl.zstd`（多帧 zstd 自动解码），按 `callId` 把 `tool/call` 与 `tool/result` 关联，用 `isError` 判定失败，而不是靠关键词猜。
- **token 口径正确**：`prompt = inputTokens + cacheReadTokens + cacheWriteTokens`，`total = totalTokens`，缓存命中率 = `cacheRead / prompt`。把 `inputTokens` 当上下文规模是这类工具最常见的错（在真实会话上会低估 5 倍）。
- **规则引擎**：20 条可解释规则（R01–R20）把统计翻译成"结论 + 证据行 + 补丁"，每条都带严重度、置信等级（E1/E2/E3）与验证方式；数据不足时规则显式跳过，不硬造结论。
- **结论先行**：报告第一节就是"最该修的三件事"，后面才是数据表；可疑信号按维度归到"漂移 / 工具 / 上下文 / 提示词 / 协作"。
- **硬信号 / 软信号分离**：结构化字段（`isError`、`status`、`turn/end.reason`）算硬证据；文本里出现 "error" 字样只算软信号，单独列出，不污染失败率。
- **PTC 扇出分析**：区分根调用与 `tool/ptc-dispatch` 子调用，统计每次 `run_code` 实际调度了几个子工具——扇出为 1 说明用 PTC 反而不划算。
- **系统注入不冒充用户**：`user/message` 里混着 `<system-reminder>`、`Time sampled…`、技能清单、审批策略变更，报告按 `用户 / 系统注入 / 代理消息` 分列，只有真实用户输入参与"目标漂移 / 重复交代 / 约束抽取"；跨天恢复（间隔 ≥1 小时）也不算"空转"。
- **成本、轮次与压缩**：token 分类、缓存命中、prompt 峰值与窗口余量、轮次终止原因（completed / aborted）、每轮最大跳变、compaction 耗时与摘要长度。
- **失败链路**：LLM 重试码、流式响应异常、审批通过/拒绝、后台任务失败。
- **完整性自检**：`--check` 报告坏行、seq 回退、call/result 不配对、参数非法（它们决定报告可信度）。
- **锚点齐全 + 自动脱敏**：每条信号带行号与事件序号；`sk-*`、Bearer、JWT、AKIA、GitHub/Slack/Google 密钥、PEM 私钥、邮箱、手机号、内网 IP、`C:\Users\<用户名>` 一律打码后再输出。

## 快速开始

```bash
# 方式一：作为命令行工具（推荐）
pip install -e ".[zstd]"      # zstd 可选，装了最省事
dsh-log-scan --version

# 方式二：不安装，直接跑
python skills/dsh-agent-behavior-analyst/scripts/dsh_log_scan.py --help
```

读取 zstd 日志按顺序尝试，任一可用即可：`zstandard` 包 → Node.js 18+（`node:zlib`）→ `zstd` / 7-Zip 命令行。

### 命令行

```bash
# 1) 先体检：哪个会话最值得复盘（"病灶分" = (失败 + 重试×2 + 中止×3)÷调用数 × 活跃度阻尼）
dsh-log-scan ~/.dsh/sessions --list

# 2) 扫一个会话（.jsonl.zstd / .jsonl / .json / .jsonl.gz / stdin 都行）
dsh-log-scan ~/.dsh/sessions/<workspace>/<sessionId>/session.v4.jsonl.zstd
dsh-log-scan ~/.dsh/sessions/<workspace>/<sessionId>        # 直接给会话目录也行

# 3) 先看日志完整性，再决定信不信报告
dsh-log-scan session.v4.jsonl.zstd --check

# 4) 输出 JSON 给流水线；调阈值做团队基线
#    JSON 里的中文一律转义成 \uXXXX，管道/重定向在任何编码下都能解析
dsh-log-scan session.jsonl --format json --out report.json
dsh-log-scan session.jsonl --config skills/dsh-agent-behavior-analyst/examples/thresholds.json

# 5) 子代理是独立会话文件：父会话要评估第五维就加关联
dsh-log-scan "sessions/.../parent/session.v4.jsonl.zstd" --link-subagents

# 6) 从管道读
type conversation.txt | dsh-log-scan -

# 7) 两次运行做 diff 时去掉时间戳
dsh-log-scan session.jsonl --no-timestamp --out a.md
```

所有阈值只有一个来源（`scanlib/rules.py` 的 `DEFAULTS`）；报告里的"信号总表"也读同一份阈值，不会出现"规则关了、信号还在报"的情况。

Windows PowerShell 里把 `dsh-log-scan` 换成 `python skills\dsh-agent-behavior-analyst\scripts\dsh_log_scan.py`，路径加引号即可。

### 作为技能使用

支持通过 `npx skills`、Claude Code 插件市场一键安装，或将 `skills/dsh-agent-behavior-analyst/` 目录放入技能目录（任何读取 `SKILL.md` 的 Agent 都能用，运行环境要求 Python >= 3.9）：

```bash
# 方式一：npx skills（支持 skills.sh 生态检索）
npx skills add Iwen-source/dsh-agent-behavior-analyst

# 方式二：Claude Code 插件市场（.claude-plugin/marketplace.json）
claude plugin marketplace add Iwen-source/dsh-agent-behavior-analyst
claude plugin install dsh-agent-behavior-analyst@dsh-agent-behavior-analyst
```

- Claude Code：`~/.claude/skills/dsh-agent-behavior-analyst`
- DeepSeek Harness：`<DSH 数据目录>/skills/dsh-agent-behavior-analyst`
- 其他兼容 Agent Skills 的客户端：放进它约定的 skills 目录

之后说"帮我分析这段 DSH 日志""这个代理为什么总是失败"，技能会被触发：先跑扫描，再按五维诊断产出四块报告。

## 输出长什么样

报告是结论先行的 markdown，第一节直接给三件事（节选，来自 `skills/dsh-agent-behavior-analyst/examples/sample_session.v4.jsonl`）：

```text
## 1. 结论摘要

- 事件 **40** 条，工具调用 **5** 次（失败 4，80.0%），轮次 **2**。
- 峰值上下文 **34800** token（窗口占比 27.2%），缓存命中 **73.0%**。
- 首条结论：**[R02][high] 同一调用失败后原样重试**
- 分级统计：高危 1 / 中危 5 / 低危 0；未评估检查项 0 条。

## 3. 快速体检

| 指标         | 值    | 说明                   |
| ------------ | ----- | ---------------------- |
| 工具调用     | 5     | -                      |
| 失败调用     | 4     | isError=真             |
| 失败率       | 80.0% | 样本 <20 次时仅作参考  |
| 轮次         | 2     | turn/start 计数        |
| 步骤         | 4     | step/start 计数        |
| LLM 调用     | 4     | assistant/message 计数 |
| PTC 子调用   | 0     | 根调用 0 个            |
| 结果体积 p95 | 109   | 字符                   |

## 18. 逐条诊断与策略

### [R02][high] 同一调用失败后原样重试

1 组调用参数完全相同且全部失败，最多的一组是 glob ×3（L14–L18）。这是最典型的空转：模型没有拿到新信息，却再次提交同一请求。

**证据**

- `L14 event=12` glob ×3，参数：{"pattern":"data/*.csv"}

**建议动作（prompt）**：同一工具同一参数失败一次后，禁止原样重试；必须先读取错误原文并改参数或换工具。

**验收**：重跑后 R02 不再触发（无 all_failed 重复组）
```

技能在此基础上产出四块报告：`【行为诊断总览】`、`【逐条诊断与策略】`、`【立即行动清单】`、`【诊断边界与数据缺口】`。

## 规则清单

| ID | 触发条件（默认阈值） | 维度 |
| --- | --- | --- |
| R01 | 工具失败率 ≥ 8%（≥15% 升 high） | 工具 |
| R02 | 同参调用重复 ≥ 2 次且全部失败 | 漂移 |
| R03 | 同一文件被重复读取 ≥ 3 次 | 工具 |
| R04 | 中止轮占比 ≥ 20%（且 ≥10 轮；200 轮里 1 次不报） | 漂移 |
| R05 | 审批被拒 ≥ 1 次 | 提示词 |
| R06 | prompt 峰值占窗 ≥ 60%（≥85% 升 high） | 上下文 |
| R07 | 压缩 ≥ 3 次，或摘要 < 200 字 | 上下文 |
| R08 | 缓存命中率 < 50% | 上下文 |
| R09 | LLM 重试 ≥ 3 次 | 漂移 |
| R10 | 后台任务失败 ≥ 1 次 | 协作 |
| R11 | 同一用户指令被重复交代 ≥ 2 次 | 提示词 |
| R12 | 真实用户约束 ≥ 12 条（表格行/标题/问句不计；系统提示词规模改为软信号；≥8 条来自同一条消息时降为 low——那是说明书不是冗余） | 提示词 |
| R13 | 连续 ≥4 步各只调一次只读工具（≥8 步升 high；不再用"单调用占比"） | 工具 |
| R14 | 发起型委派（`subagent`/`subagent_fork`/`task`/`workflow`）提示词四槽位缺目标/输出/验收（输入可缺省；目标槽含质检/复核/审查/验收等动作词；≥2 槽缺失升 medium） | 协作 |
| R15 | 工具返回 p95 ≥ 20000 字符 | 工具 |
| R16 | 两次交互之间静默 ≥ 5 分钟（轮次结束/审批后等待不算） | 漂移 |
| R17 | 日志完整性异常（坏行/缺配对/seq 回退） | 数据 |
| R18 | 样本不足（< 20 事件或 < 3 次工具调用） | 数据 |
| R19 | 压缩后的写入调用触及压缩前的否定型用户约束，且日志记录唯一配对的成功结果（E1，复核实际影响）。多次摘要均未保留约束特征词可单列为 E3 线索 | 上下文健康 |
| R20 | 后段用户消息里首条目标词**一条不剩**（覆盖 0%），且 ≥2 处显式纠偏（"不是我要的/跑偏了/不放行"）；用户说"这题不做了/换成别的"算目标变更，跳过。只报交集：后段还提过任一目标词就是返工，不报漂移 | 目标漂移 |

阈值都可以用 `--config` 覆盖（示例见 [`skills/dsh-agent-behavior-analyst/examples/thresholds.json`](skills/dsh-agent-behavior-analyst/examples/thresholds.json)）。

## 五个诊断维度

| 维度 | 关注点 | 主要锚点 |
| --- | --- | --- |
| 一、目标漂移与循环死锁 | 偏离初始目标；无效重试；同参死循环 | `无效重试` / `用户消息` / `轮次概览` |
| 二、工具调用效率与序列 | 本可并行却串行；冗余读取；参数错误 | `工具调用` / `连续单调用步骤` / `PTC 扇出` |
| 三、上下文健康度与记忆衰退 | 上下文将满仍塞无关信息；遗忘早期约束 | `上下文与成本` / `约束候选` / `用户重复指令` |
| 四、提示词与约束失效 | 忽略禁止项；约束太弱或被覆盖 | `约束候选` / `审批摩擦` / `错误聚类` |
| 五、子代理协作与委派效率 | 委派指令不清；父代理空等或重做 | `子代理` / `后台任务` / `时间线长间隔` |

加 `--link-subagents` 时，子会话记录的 `parentSession` 须与父会话匹配。缺少该字段时可按标签或时间推断。报告汇总"子代理合计耗时 ÷ 父会话墙钟"——占比很低时，长时间无事件更可能是父代理自己在跑长任务，而不是空等；多个子代理并行时耗时区间会重叠，合计可能超过墙钟。首屏的轮次是**父会话自身**的 `turn/start`，括号里才是"含子会话合计"。

详细阈值、常见误判和"证据不足怎么写"在 [`skills/dsh-agent-behavior-analyst/references/diagnosis-playbook.md`](skills/dsh-agent-behavior-analyst/references/diagnosis-playbook.md)；事件字段速查在 [`skills/dsh-agent-behavior-analyst/references/dsh-log-format.md`](skills/dsh-agent-behavior-analyst/references/dsh-log-format.md)。

## 目录结构

```text
dsh-agent-behavior-analyst/
├── README.md / CHANGELOG.md / LICENSE / .gitignore
├── pyproject.toml                 # pip 安装、dsh-log-scan 入口
├── .claude-plugin/
│   └── marketplace.json           # Claude Code 插件市场清单
├── .github/workflows/tests.yml    # 三平台 × Python 3.9/3.12
├── skills/
│   └── dsh-agent-behavior-analyst/
│       ├── SKILL.md               # 技能入口：硬规则、四步流程、输出规范
│       ├── examples/
│       │   ├── sample_session.v4.jsonl  # 合成样例（死循环/审批拒绝/压缩/重试/中止轮）
│       │   └── thresholds.json          # 阈值的可复制模板
│       ├── references/
│       │   ├── diagnosis-playbook.md    # 五维信号、阈值、误判排除
│       │   ├── dsh-log-format.md        # DSH v4 事件与字段速查
│       │   └── output-template.md       # 报告骨架、Prompt 补丁库、配置建议库
│       └── scripts/
│           ├── dsh_log_scan.py          # 兼容入口（等价于 python -m scanlib）
│           └── scanlib/
│               ├── reader.py            # 多帧 zstd / gz / stdin / 编码回退
│               ├── model.py             # 事件模型、指纹、错误归一、脱敏引用
│               ├── dsh.py               # DSH v4 流式分析器
│               ├── generic.py           # 通用 JSONL/纯文本回退
│               ├── rules.py             # R01–R20 规则引擎
│               ├── render.py            # 结论先行的 markdown / JSON 渲染
│               └── cli.py               # 参数、体检清单、自检
└── tests/
    ├── fixtures/
    │   ├── real-58events.v4.jsonl.gz   # 真实会话派生（脱敏+截断，含工具调用）
    │   ├── real-30events.v4.jsonl.gz   # 真实会话派生（样本不足路径）
    │   ├── *.golden.json               # 上面两份的计数/结论快照
    │   └── synthetic-user-prompts.json # R20 锚点（按真实测量值重造，不含真实原文）
    ├── test_evidence_integrity.py      # 锚点与证据完整性测试（9 条）
    ├── test_reader_security.py         # 读取边界与外部解压器安全测试（11 条）
    └── test_scan.py                    # 主回归测试（143 条；三文件合计 163 条回归测试）
```

## 开发与测试

```bash
python -m unittest discover -s tests -v     # 163 tests, 纯标准库
python skills/dsh-agent-behavior-analyst/scripts/dsh_log_scan.py skills/dsh-agent-behavior-analyst/examples/sample_session.v4.jsonl --check
python -m ruff check .                      # 需要先 pip install ruff，配置在 pyproject.toml

# 在真实的 3.9 上验一遍（本机默认 3.13，用 uv 拉一个 3.9）
uv python install 3.9
uv run --python 3.9 python -B -m unittest discover -s tests
```

测试覆盖：约束冲突（正向/否定/Windows 路径/C 盘与 Unix 都覆盖）、同一子句转正与引号转述、父子会话关联（parentSession 优先、不串号）、多帧 zstd 解码、坏行容错、callId 关联、token 口径、规则阈值与阈值覆盖、R14 四槽位、R20 目标漂移（命中/返工不命中/目标变更/真实验收会话不命中）、真实日志 golden 快照、3.9 语法兼容（ast 按 feature_version 解析 + 联合类型注解必须懒求值；另在 CPython 3.9.25 上实跑全量）、半截报告不崩、CJK 表格对齐、章节号连续、--no-timestamp、--list 排序、CLI 退出码、脱敏不泄露、通用模式硬/软失败分离、用户消息来源分类（system-reminder / tool-jobs 通知 / 代理消息都不算用户）、在途调用不算日志损坏、小样本不报缺事件、R16 等待判据。

扫描自己正在跑的会话时，最后一条 `tool/call` 还没有结果属于"在途"，报告会在"诊断边界"表里单列，不计入日志损坏。

## 设计原则

1. **不认识就不猜**：字段名按候选键探测，探不到报 `unknown`，不补造。
2. **统计只用来定位嫌疑区间**：结论必须回到原文片段确认；统计命中但原文不支持，就写"复核后不成立"。
3. **样本不够就拒答**：少于 20 个事件或 3 次工具调用时只输出缺口清单。
4. **脱敏先于输出**：日志里常有密钥与个人信息——默认打码密钥/账号名/邮箱/电话，本机路径保留方便回溯，对外分享前加 `--redact-paths`。
5. **不越界**：只做行为与策略分析，不臆测日志里不存在的事件。

## 已知局限

- 规则阈值是通用起点，不是绝对标准；不同任务类型（探索型 vs 交付型）应各自校准，`--config` 就是为此准备的。
- "只读串行"只在同一工具连续 ≥4 步时提示：编码型会话本来就一步一次调用，用占比判定会全员误报。
- 纯文本对话记录只能做时间线重建，统计置信度低，报告会明确标注。
- 日志被截断时 `tool/result` 可能找不到对应的 `tool/call`，归为未配对而不是猜一个。
- PTC 子调用与根调用是两套计数，分表呈现，不做加总。
- 多帧 zstd 依赖外部解码能力；没有 `zstandard` 也没有 Node/zstd CLI 时给出安装指引而不是静默失败。
- **R20 是低召回规则**：只认"用户口头否认 + 首条目标词整体消失"的交集。25 份真实会话里 0 命中（对照检验：A/B 与 v0.3.5 逐文件结论完全一致），因为那批会话里用户要么全程只发 1–3 条消息，要么一边退回一边仍在谈同一份交付物。这类会话说的是"返工"，不是"漂移"，别硬套 R20。
- 截断/脱敏过的 fixture 不能用来验证"体积类"规则（R06/R15）：字符数被缩短后阈值天然不触发，这些规则由合成用例覆盖。

## 隐私提醒

日志可能包含密钥、客户数据、内网地址。脚本默认脱敏后才输出，但**在上传日志或报告到任何地方之前，请自己再核对一遍**。`--no-redact` 只应在完全本地的场景使用；要把报告发给别人，先加 `--redact-paths`（绝对路径整体换成 `<path>`），`--check` 的路径默认也会压成 `盘符\...\末两级`。

## License

[MIT](LICENSE)



