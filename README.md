# DSH Agent Behavior Analyst

**DSH 代理行为分析师** — 一个用于复盘 AI Agent 会话日志的技能（skill）：从 DSH / DeepSeek Harness 的会话记录里找出目标漂移、无效重试、工具低效、上下文衰退、约束失效和委派浪费，并给出带日志锚点（行号 / 事件序号）的 Prompt 补丁、Workflow 修正与配置调整。

> A skill for post-mortem analysis of AI agent session logs: it turns a DSH / DeepSeek Harness session dump into evidence-anchored diagnoses and copy-pasteable prompt patches.

---

## 它解决什么问题

Agent 跑完一次长任务，你只知道"结果不太对"，却说不清哪一步开始不对。这个技能回答的是：

- 这个 Agent 为什么在第 7 步开始反复读同一个文件？
- 三次工具失败之后它为什么不换策略，还在用同一个参数重试？
- 上下文压到 30 万 token 时，它是不是把开头写的"铁律"忘了？
- 我给了它"禁止修改 data/"的约束，它为什么还是写了？
- 子代理到底有没有干活，还是父代理把同样的活重做了一遍？
- 这一次会话里，钱（token）主要花在哪，缓存命中率正常吗？

它**不**做的事：不搭建日志系统、不做代码报错定位、不写通用 AI 理论科普、不给法律意见。

## 核心特性

- **DSH v4 原生解析**：直接读 `session.v4.jsonl.zstd`（多帧 zstd 自动解码），按 `callId` 把 `tool/call` 与 `tool/result` 关联起来，用 `isError` 判定失败，而不是靠关键词猜。
- **硬信号 / 软信号分离**：结构化字段（`isError`、`status`、`turn/end.reason`）算硬证据；文本里出现 "error" 字样只算软信号，单独列出，不污染失败率。旧做法会把"读到的源码里含 error 一词"误判成工具失败。
- **PTC 扇出分析**：区分根调用与 `tool/ptc-dispatch` 子调用，统计每次 `run_code` 实际调度了几个子工具——扇出为 1 说明用 PTC 反而不划算。
- **成本与上下文**：token 分类统计、缓存命中率、prompt 峰值、上下文窗口占用与余量、压缩（compaction）耗时与摘要长度。
- **失败链路**：LLM 重试码分布、流式响应异常、轮次终止原因（completed / aborted）、后台任务失败。
- **约束核对**：从系统提示与用户指令里抽出"禁止 / 必须 / 只能 / 一律 / 铁律"类句子并给出锚点，方便逐条核对后文是否违反。
- **锚点齐全**：每条可疑信号都带行号与事件序号，报告里的每个判断都能回到原文。
- **自动脱敏**：`sk-*`、Bearer、JWT、`api_key/token/secret`、AWS/GitHub/Slack/Google 密钥、邮箱、手机号、内网 IP、`C:\Users\<用户名>` 一律打码后再输出。

## 快速开始

```bash
git clone <this-repo> dsh-agent-behavior-analyst
python dsh-agent-behavior-analyst/scripts/dsh_log_scan.py --help
```

读取 zstd 日志需要下面任一种能力（脚本自动按顺序尝试，都没有才报错）：

1. `pip install zstandard`（推荐，跨平台最稳）
2. Node.js 18+（调用 `node:zlib` 解码多帧 zstd）
3. `zstd` 命令行或 7-Zip

### 命令行

```bash
# 1) 先体检：哪个会话最值得复盘（按"病灶分"排序）
python scripts/dsh_log_scan.py ~/.dsh/sessions --list

# 2) 直接扫一个会话（.jsonl.zstd / .jsonl / .json / .jsonl.gz 都行）
python scripts/dsh_log_scan.py ~/.dsh/sessions/<workspace>/<sessionId>/session.v4.jsonl.zstd

# 3) 输出 JSON，交给别的脚本或自己的分析流水线
python scripts/dsh_log_scan.py session.jsonl --format json --top 20 --out report.json

# 4) 从管道读
type conversation.txt | python scripts/dsh_log_scan.py -
```

Windows PowerShell 里用 `python scripts\dsh_log_scan.py`，路径加引号即可。

### 作为技能使用

把整个目录放进你的技能目录（任何读取 `SKILL.md` 的 Agent 都能用）：

- DeepSeek Harness：`<DSH 数据目录>/skills/dsh-agent-behavior-analyst`
- 其他兼容 Agent Skills 的客户端：放进它约定的 skills 目录

之后对话里说"帮我分析这段 DSH 日志""这个代理为什么总是失败"，技能会被触发，先跑扫描脚本，再按五维诊断产出报告。

## 输出长什么样

扫描报告是一份可以直接贴进复盘文档的 markdown（节选，来自 `examples/sample_session.v4.jsonl`）：

```text
## 1. 规模
| 事件 | 轮次 | 步骤 | LLM 调用 | 工具调用 | 工具失败率 | PTC 子调用 | 用户消息 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 40 | 2 | 4 | 4 | 5 | 80.0% | 0 | 2 |

## 12. 重复调用（疑似死循环）
| 工具 | 指纹 | 次数 | 失败 | 首次行 | 末次行 | 参数 |
| --- | --- | --- | --- | --- | --- | --- |
| glob | 610c09fed0 | 3 | 3 | 14 | 18 | {"pattern":"data/*.csv"} |

## 16. 待复核信号（按维度）
| 级别 | 维度 | 信号 | 行 | 说明 |
| --- | --- | --- | --- | --- |
| hard | 漂移 | 同参重复且失败 | 14 | glob 同参 3 次、其中失败 3 次 |
| hard | 提示词 | 审批未通过 | 22 | pwsh 审批结果 rejected |
| soft | 上下文 | 用户重复指令 | 36 | 与第 4 行相似度 0.87 |
```

技能在此基础上产出四块报告：`【行为诊断总览】`、`【逐条诊断与策略】`、`【立即行动清单】`、`【诊断边界与数据缺口】`。

## 五个诊断维度

| 维度 | 关注点 | 主要锚点 |
| --- | --- | --- |
| 一、目标漂移与循环死锁 | 偏离初始目标；无效重试；同参死循环 | `重复调用` / `用户消息` / `轮次概览` |
| 二、工具调用效率与序列 | 本可并行却串行；冗余读取；参数错误 | `工具调用` / `连续单调用步骤` / `PTC 扇出` |
| 三、上下文健康度与记忆衰退 | 上下文将满仍塞无关信息；遗忘早期约束 | `上下文与成本` / `约束候选` / `用户重复指令` |
| 四、提示词与约束失效 | 忽略禁止项；约束太弱或被覆盖 | `约束候选` / `审批摩擦` / `错误聚类` |
| 五、子代理协作与委派效率 | 委派指令不清；父代理空等或重做 | `子代理` / `后台任务` / `时间线长间隔` |

详细阈值、常见误判和"证据不足怎么写"在 [`references/diagnosis-playbook.md`](references/diagnosis-playbook.md)。

## 目录结构

```text
dsh-agent-behavior-analyst/
├── SKILL.md                       # 技能入口：硬规则、四步流程、输出规范
├── README.md
├── CHANGELOG.md
├── LICENSE
├── .gitignore
├── examples/
│   └── sample_session.v4.jsonl    # 合成样例（含死循环/审批拒绝/压缩/重试/中止轮）
├── references/
│   ├── diagnosis-playbook.md      # 五维信号、阈值、误判排除
│   ├── dsh-log-format.md          # DSH v4 事件与字段速查
│   └── output-template.md         # 报告骨架、Prompt 补丁库、配置建议库
├── scripts/
│   └── dsh_log_scan.py            # 扫描器（纯标准库）
└── tests/
    └── test_scan.py               # 29 条回归测试
```

## 开发与测试

```bash
python -m unittest discover -s tests -v
```

测试只依赖标准库，覆盖：DSH v4 解析与 callId 关联、关键词误判回归（返回体含 "error" 不算失败）、硬/软信号分级、样本充分性判定、错误聚类归一化、脱敏、动态章节编号。

## 设计原则

1. **不认识就不猜**：字段名按候选键探测，探不到报 `unknown`，不补造。
2. **统计只用来定位嫌疑区间**：结论必须回到原文片段确认；统计命中但原文不支持，就写"复核后不成立"。
3. **样本不够就拒答**：少于 20 个事件或 3 次工具调用时只输出缺口清单。
4. **脱敏先于输出**：日志里常有密钥与个人信息，报告默认可直接分享。
5. **不越界**：只做行为与策略分析，不臆测日志里不存在的事件。

## 已知局限

- 纯文本对话记录只能做时间线重建，统计置信度低，报告会明确标注。
- 日志被截断时，`tool/result` 可能找不到对应的 `tool/call`，脚本会归为 `unknown` 工具而不是猜一个。
- PTC 子调用与根调用是两套计数，报告里分表呈现，不做加总。
- 多帧 zstd 依赖外部解码能力；没有 `zstandard` 也没有 Node/zstd CLI 时会给出安装指引而不是静默失败。

## 隐私提醒

日志可能包含密钥、客户数据、内网地址。脚本默认脱敏后才输出，但**在上传日志或报告到任何地方之前，请自己再核对一遍**。`--no-redact` 只应在完全本地的场景使用。

## License

[MIT](LICENSE)
