# DSH v4 会话日志速查

本文件是 `scripts/dsh_log_scan.py` 的配套说明：日志长什么样、哪些字段可信、哪些坑会让分析跑偏。

## 1. 文件在哪

```
<DSH 数据目录>/sessions/<workspace 编码>/<sessionId>/session.v4.jsonl.zstd
```

- workspace 编码是把绝对路径里的非字母数字替换成 `-`（如 `D:\DeepSeek Harness` → `--D-DeepSeek~0020...`），**不要自己拼**，用 `--list` 或列目录。
- 目录里可能同时有 `session.v4.jsonl.zstd`、`.jsonl`（旧版或导出）、附件文件。主记录是 `session.v4.jsonl.zstd`。
- 新会话常常是"空壳"：只有 1 个 `session` 事件、0 个工具调用。`--list` 里工具数为 0 的就是。

## 2. 编码：多帧拼接 zstd

```text
28 B5 2F FD ... 28 B5 2F FD ... 28 B5 2F FD ...
└─ 帧1(JSONL) ─┘ └─ 帧2(JSONL) ─┘ └─ 帧3 ─┘
```

- 一个文件里是**很多个独立 zstd 帧首尾相接**，每帧压一段追加写的 JSONL。
- 单帧流式解码器遇第二帧会提前停止或报错（如 Node 的 `createZstdDecompress` 报 `ZSTD_error_prefix_unknown`）；手工排查时不要误判为"文件损坏"。
- 正确做法：使用支持跨帧读取的解码器（`read_across_frames=True`），或按 magic `28 B5 2F FD` 切分后逐帧解压拼接。

扫描器默认**仅使用 Python `zstandard`**（不自动调用外部进程）；仅当显式传入 `--allow-external-decompressors` 时，才按序回退以下外部解压器（且可执行文件仅限受信系统目录，拒绝用户可写目录）：

```python
# 1) zstandard（默认且推荐）
import zstandard as zstd
data = zstd.ZstdDecompressor().stream_reader(f, read_across_frames=True).read()

# 2) node:zlib（需显式 --allow-external-decompressors，脚本内置流式逐帧解码）
#    流式 zlib.createZstdDecompress（含 ZSTD_d_windowLogMax 窗口上限）+ 按 decoder.bytesWritten 逐帧推进

# 3) 命令行（需显式 --allow-external-decompressors，zstd 或 7-Zip）
zstd -d -c session.v4.jsonl.zstd > session.jsonl
7z e -so session.v4.jsonl.zstd > session.jsonl
```

## 3. 事件公共结构

```json
{"type": "tool/call", "seq": 912, "time": 1764400000000, "data": {...}}
```

| 字段 | 说明 |
|---|---|
| `type` | 事件类型，见下表 |
| `seq` | 会话内单调递增序号，**做锚点最稳**（行号会因追加/整理而变） |
| `time` | 毫秒 epoch，可算时延与停顿 |
| `data` | 载荷，字段随类型变化 |

首行固定是会话头：

```json
{"type":"session","version":4,"id":"session-...","createdAt":...,"cwd":"D:\\...","parentSession":null,"origin":"...","delegationDepth":0,"agentPreset":"..."}
```

`origin`/`parentSession`/`delegationDepth` 在子代理会话里有值，可用来判断"这是不是子代理"。

## 4. 事件类型与关键字段

按用途分组，只列有分析价值的。括号里是实测频次（本机 25 个会话合计），帮你判断哪些是噪声。

### 4.1 会话骨架

| type | 关键 data 字段 | 用途 |
|---|---|---|
| `session` | `version,id,createdAt,cwd,parentSession,origin,delegationDepth,agentPreset` | 会话身份；v4 判定 |
| `turn/start` | `turn` | 轮次边界（用户消息 → 一轮） |
| `turn/end` | `turn,reason{kind}`，`kind ∈ completed\|aborted` | 中止轮 = 用户中途打断/失败退出 |
| `step/start` / `step/end` | `turn,step` | 一个 step = 一次模型推理 + 其工具调用 |
| `request/header` | `header{config{provider,model},tools[]}` | 实际使用的模型与工具集（判断工具被裁掉） |
| `request/context` | `provider,model,contextWindow,systemPromptUpdate` | **上下文窗口大小的唯一来源**（实测 1048576） |
| `model/selection` / `agent-preset/selected` / `plan/mode` / `sandbox/mode` / `approval/policy` / `permission/preset` | 各种当前设置 | 环境漂移（中途换模型/换审批策略） |

### 4.2 工具调用（分析核心）

| type | 关键 data 字段 | 说明 |
|---|---|---|
| `tool/call` | `callId,name,arguments(JSON 字符串),turn,step` | 工具名与入参**都在这里** |
| `tool/result` | `message{toolCallId,content,isError,id}` | **只有 callId，没有工具名**；`isError` 是唯一可靠的失败信号 |
| `tool/ptc-dispatch-start` / `tool/ptc-dispatch` | `rootCallId,parentCallId,subCallId,name,arguments,isError,content` | PTC 模式下 run_code 内部调用的子工具，**不产生 tool/call** |

三条铁律：

1. **工具名不能从 `tool/result` 取**。旧版脚本靠"最近一次带工具名的事件"归因，会错配。
2. **失败只能信 `isError`**（通用日志退化为结构化 `status/ok/success` 字段）。正文里出现 `error` 字样不算——读到含 `handle_error()` 的源码、日志文件、报错文档都会命中。
3. **`tool/call` 与 `tool/result` 数量可以不相等**（超时、中止、重试）。一对一关联用 `callId`；关联不上的归 `unknown`，不要凑。

### 4.3 模型与成本

| type | 关键 data 字段 | 说明 |
|---|---|---|
| `assistant/message` | `message,usage{inputTokens,outputTokens,cacheReadTokens,cacheWriteTokens,totalTokens},turn,step` | 成本分析主表；**不是每个事件都带 usage** |
| `assistant/attempt` | `stream`（dict 值数组，元素 `.chunk.type=="finish"`，`.reason.kind`/`.reason.failure.message`） | 流式层的失败在此，`type=error` 说明这次尝试没产出消息 |
| `llm/retry` | `failure{message,code},retry,maxRetries,policyKey,delayMs` | 如 `code=TRANSPORT`；重试次数是成本的隐性来源 |
| `llm/retry-started` | 同上 | 重试真正开始的时点 |

**一次调用的 token 怎么拆**（实测样本 `input=4408, output=584, cacheRead=18176, cacheWrite=0, total=23168`）：

```
prompt = inputTokens + cacheReadTokens + cacheWriteTokens
total   = prompt + outputTokens
命中率   = cacheReadTokens / prompt
上下文占用 = prompt / request.context.contextWindow
```

> 关键：`inputTokens` 只是**未命中缓存的那一段**。把 `inputTokens` 当"上下文占用"会低估一个数量级（真实会话实测 726560 vs 149181）。90%+ 命中是正常长会话；持续 <70% 说明前缀在反复变（系统提示改动、工具集变化、首条消息差异、参数抖动）。

### 4.4 上下文管理

| type | 关键 data 字段 | 说明 |
|---|---|---|
| `compaction/start` | `compactionId` | 压缩开始 |
| `compaction/summary` | `compactionId,summary` | 摘要正文 → 算长度，判断丢了多少 |
| `compaction/end` | `compactionId` | 压缩收尾 |
| `compaction/prune` | `shadowedRange,shadowedSeqs,shadowedTokenCount` | 被动裁剪；被裁剪的 token 数就是"忘掉的历史" |

### 4.5 审批与权限

| type | 关键 data 字段 | 说明 |
|---|---|---|
| `approval/asked` | `id,toolName,callId,reason` | 用户被弹窗 |
| `approval/decided` | `id,outcome`，如 `allowed-once` / `rejected` | **`rejected` 后仍做同类操作 = 硬信号** |

### 4.6 后台任务与子代理

| type | 关键 data 字段 | 说明 |
|---|---|---|
| `job/registered` | `jobId,kind,label,toolCall` | 后台任务登记（实测 1650 次，噪声大，只看 failed） |
| `job/settled` | `jobId,kind,label,startedAt,finishedAt,status`，`status ∈ completed\|failed` | 失败任务是否被处理 |
| `subagent/descriptor` | `mode,label,provider,agentModel,agentReasoningEffort` | 委派了什么类型的子代理 |
| `subagent/catalog` | 可用子代理目录 | 判断"能不能委派" |
| `agent/inbox/spliced` | 子代理消息注入 | 父代理收到子代理结果 |
| `deliverables/presented` | 交付物 | 产出是否落地 |

### 4.7 用户与消息

| type | 关键 data 字段 | 说明 |
|---|---|---|
| `user/message` | `content[]`，元素 `type ∈ text\|image` | **不带 turn**，需按 turn/start 推断 |
| `system/message` | `content` | 系统注入 |
| `developer/message` | `content` | 开发者注入 |
| `agent/inbox/spliced` | 来自其他代理的消息 | 不是用户说的 |
| `session/title` / `working-directory/change` / `workspace/changes` | — | 标题与目录变更 |

### 4.8 噪声事件（别统计进"对话轮次"）

`session-log-deepseek/delivery-accepted`、`web/deepseek-search-llm-request`、`session/title-llm-request`、`session/end-seed`、`command/run`+`command/done`（permission/compact 类命令）。
一个 700+ 事件的会话里，真正的"模型-工具"事件可能只有 300 个。

## 5. 计数口径（最容易错的地方）

| 指标 | 正确口径 | 错误口径 |
|---|---|---|
| 工具调用数 | `tool/call` 数 | 把 `tool/ptc-dispatch` 加上 |
| 工具失败率 | `isError=true` 的 result / 关联上的 result | 用正文关键词匹配 |
| PTC 扇出 | 每个 `rootCallId` 下的 distinct `subCallId` | 用 `tool/call` 算 |
| 轮次数 | distinct `turn`，优先 `turn/start` | 用 `user/message` 数（一条消息可能是补充说明） |
| prompt 峰值 | 单次 `inputTokens + cacheReadTokens + cacheWriteTokens` 的最大值 | 只取 `inputTokens`（会低估数倍）；把 `totalTokens` 当 prompt（含输出） |
| 上下文占用 | 峰值 prompt / `request/context.contextWindow` | 猜窗口大小（1M / 200K / 128K 都可能） |
| 缓存命中率 | ΣcacheReadTokens / Σprompt | `cacheRead/inputTokens`（能算出 >100%） |
| 压缩次数 | 协议式取 distinct `compactionId`（`compaction/start`）；工具式取 `tool/call` 中 `name=compress` 的有效摘要调用（`arguments.content`） | 数 `compaction/summary`（可能重试多次）或忽略工具式 `compress` |

## 6. 报告章节 ↔ 事件映射

`dsh-log-scan` 的 md 报告固定 20 节（节号按实际出现的章节动态编，不保证与下面序号一一对应，看标题即可）。每一节都能回溯到确定的字段，便于交叉验证：

| 报告章节 | 数据来源 | 备注 |
|---|---|---|
| 结论摘要 | `evaluation.findings`（规则引擎） | 放首条最高优先级结论（`findings[0]`，带 `[R0x][severity]`）、规则总账与分级统计 |
| 诊断边界与数据缺口 | `report.adequacy` + `integrity` + 跳过的规则 | 缺什么数据、哪条规则因数据不足没评 |
| 快速体检 | `counts` + `usage` | 一屏看完 |
| 工具使用与失败 | `tool/call` + 关联 result 的 isError | 失败率分母是"关联上的 result" |
| 无效重试与重复调用 | `tool/call` 指纹（`name + 规范化参数`） | 全失败/部分失败分开看 |
| 上下文与缓存成本 | `assistant/message.usage` + `request/context.contextWindow` | prompt = input+cacheRead+cacheWrite |
| 轮次与步骤 | `turn/start`、`turn/end.reason`、`step/start` | 轮次终止原因与单步工具数 |
| 压缩与裁剪 | `compaction/*`、`compaction/prune` 及工具式 `tool/call(name=compress)` | 含压缩后约束复核（R19）与工具表次数对账 |
| 审批与权限 | `approval/asked` + `approval/decided.outcome` | rejected 是硬信号 |
| 模型重试与中断 | `llm/retry`、`assistant/attempt.stream[].chunk.reason` | error 尝试也要计 |
| 后台任务 | `job/settled.status` | 只看 failed |
| 子代理与委派 | `delegation_calls`（spawn/control 分开）+ `--link-subagents` 的 `children` | 子代理是独立文件，见 §6.1 |
| 用户输入与目标 | `user/message` 的 kind 分类（用户/系统注入/代理消息/附件/压缩摘要） | 只有"用户"类才算意图；含目标漂移测量（R20：首条目标词 vs 后段覆盖 + 纠偏语） |
| 约束清单 | user/developer/system 正文里的约束句 | 表格行、标题、问句已排除 |
| 并行与串行 | `step` 分组 + 只读工具集 | 只看"连续 ≥4 步各调一次只读" |
| 错误聚类 | 错误正文归一化 | 不用参数聚类 |
| 信号总表 | `report.signals`（全部读 `--config` 阈值） | 软信号不进结论 |
| 逐条诊断与策略 | `findings` 全文 | 每条含 root_cause/impact/evidence/patch/verify |
| 原始事件类型 | `type` 直方图 | 判断日志类型与噪声占比 |
| 建议的下一步 | 空报告时给可执行命令 | 扫描失败时也有用 |

### 6.1 子代理为什么在父会话里看不到

- 子代理（`subagent` / `subagent_fork`）在**多数部署里另开一个独立会话文件**，父会话只记录"发起调用的 `tool/call`"与"结果回流"（`agent/inbox/spliced`）；
  但这不是唯一记法：有的部署只在父会话里写 `subagent/descriptor` 与 `job/settled`（`producerReported` 指向子代理），
  此时子代理**没有**独立文件。先看父会话里有没有 `subagent/descriptor`，再决定要不要找子会话文件。
- 子会话里才有 `subagent/descriptor`（`mode,label,provider,agentModel`），
  且首行 `session` 事件带 **`parentSession`（父会话 id）**、`origin:"subagent"`、`delegationDepth:1`。
- 因此父会话扫出 `subagents=[]` 是正常的；要评估第五维，用 `--link-subagents`：
  优先按子会话的 `parentSession` 精确关联（同 workspace 并发多个父会话也不会串号），
  label 命中与"发起调用时间 ±5 分钟"只作兜底。
- 关联后 children 表带 轮次/工具/失败/耗时，可以回答"父代理空等 > 子代理耗时 2 倍"。
- 关联不上就只能写"未关联到子会话"，**不能据此判断"委派没落地"**。

## 7. 版本差异与缺失

- 旧版（v3 及更早）没有 `tool/ptc-dispatch`、`agent/inbox/spliced`、`compaction/prune`，脚本会自动跳过缺失章节。
- 不同渠道（web / IM）可能不写 `origin`；`--list` 的"来源"列会退化为 `dsh-v4`。
- 日志被外部工具截断时，尾部可能出现半行 JSON——脚本跳过坏行并在"数据缺口"里报数。
- 有些会话的 `usage` 完全缺失（早期版本或中断），此时成本章节显示"无数据"而不是 0。

## 8. 锚点怎么读

- `L128 event=912`：`L` 是事件在 JSONL 里的行号，`event` 是 `data.seq`。
- 行号会因日志追加/截断而漂移，**seq 更稳**；对不上时以 seq 为准，行号只作定位提示。
- 通用格式（非 DSH）没有 seq，锚点退化为 `L###`。
