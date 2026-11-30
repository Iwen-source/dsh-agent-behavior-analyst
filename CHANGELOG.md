# Changelog

## v0.3.0 — 2026-11-30

把 1800 行单文件拆成包，并加上规则引擎与完整性自检：报告从"一堆表"变成"结论 + 证据 + 补丁"。

### Added
- `scripts/scanlib/` 包：`reader`（多帧 zstd / gz / stdin / 编码回退）、`model`（事件模型、指纹、错误归一）、`dsh`（DSH v4 流式分析器）、`generic`（通用回退）、`rules`（R01–R18）、`render`（markdown/JSON）、`cli`。
- **规则引擎 R01–R19**：每条 finding 带 `severity / dimension / title / detail / evidence(行号+原文) / patch / verify / confidence`；无法评估时显式跳过并记入 `rule_errors`。
- **R19 压缩后约束复核**：把每次 `compaction/summary` 的摘要文本与压缩前的用户硬约束做特征词保留率比对（<0.5 才报，E3 需回原文确认），回答"压缩之后那条铁律还在不在"。
- **R13 改为只读串行窗口**：连续 ≥4 步各只调一次只读工具（read/read_image/grep/glob…）才报，不再用"单调用步骤占比"（编码型会话会全员误报）。
- **结论先行报告**：第 1 节"最该修的三件事"，第 20 节"建议的下一步"按维度生成。
- `--check`：坏行、seq 回退、缺事件、call/result 未配对、参数非法、样本判定六项完整性自检，异常时退出码 2。
- `--config`：阈值 JSON 覆盖，样例 `examples/thresholds.json`。
- `--version`；`pyproject.toml`（`dsh-log-scan` 入口、可选 `zstd` 依赖）；`.github/workflows/tests.yml`（三平台 × Python 3.9/3.12 + 构建 wheel）。
- 流式分析：只驻留事件级对象，不拼整份文本；`MAX_INFLATE_BYTES` 兜底。

### Changed
- `scripts/dsh_log_scan.py` 变为 thin shim，实现全部进 `scanlib`。
- 报告章节重排为 20 节，新增"信号总表""逐条诊断与策略""建议的下一步"。
- `--list` 用会话目录名（`session-xxxxxxxx`）而不是统一的 `session.v4.jsonl.zstd` 区分行。
- 用户消息表新增 `—` 占位与 200 字摘录，避免超长粘贴撑爆表格。
- 单行 `{"events":[...]}` 包装体先拆一层再当事件流。
- **用户消息分类**：`user/message` 里混有 `<system-reminder>`、`Time sampled…`、技能清单、审批策略变更等系统注入，现在按 `用户 / 系统注入 / 代理消息` 分列，只有真实用户输入参与目标漂移与约束抽取。
- 跨天恢复会话（间隔 ≥ 1 小时）不再被当成"长时间空转"。
- 轮次结束/审批之后的静默（等父代理派活、等人工点点）不计入空转，单独统计为 `waiting_gaps`。
- 图片/文件附件行（`<path>…</path><type>image</type>`）归为"附件"，不再当成用户指令参与重复交代判定。
- R12"约束密度过高"只数真实用户约束，系统提示词规模改为软信号"系统提示词偏大"（>20000 字符）。

### Fixed
- **上下文规模低估约 5 倍**：prompt 应为 `inputTokens + cacheReadTokens + cacheWriteTokens`，此前只取 `inputTokens`。真实会话实测峰值 726560（69.3% 窗口），旧值 149181。
- **"用户重复交代"假阳性**：把系统注入的时间戳/技能清单当用户重复输入，并因短消息共用词而误报；改为只对真实用户、≥24 字、`difflib` 相似度 ≥0.80 判定。
- `--config` 一度不生效（读的是 `thresholds` 子键，而文件是扁平结构），且非法 JSON 会抛 traceback；现在三种错误都给中文提示并退出 1。
- 纯文本模式下像 JSON 的坏行被静默吞掉，`--check` 显示"坏行 0"；现在计数并退出 2。
- `rules.evaluate` 遇不完整报告直接 `KeyError`：新增 rep 归一化 + 逐规则容错。
- `r06` 的 `%` 格式化把裸 `85%` 当占位符，真实会话扫描崩溃。
- `generic` 模式因缺 `tool/function/command` 键把工具事件当普通事件，`tool_errors` 恒为 0。
- 脱敏：JWT 短签名漏打码且正则括号不平衡会抛 `re.error`；补 Slack/Teams webhook、PEM 私钥；`sk-` 门槛降到 12 位。
- CJK 表格分隔行宽度错乱；`_next_steps` 编号出现 `1,1,1,4,5`；`生成时间` 显示 `-`；`--list` 每行同名。

## v0.2.0 — 2026-11-30

首个面向开源的版本：扫描器重写为 DSH v4 原生解析，补齐文档、样例与测试。

### Added
- `references/dsh-log-format.md`：DSH v4 事件与字段速查、多帧 zstd 解码、计数口径、脚本章节映射。
- `examples/sample_session.v4.jsonl`：40 行合成会话，覆盖死循环、审批拒绝、压缩、重试、中止轮、后台任务失败。
- `tests/test_scan.py`：29 条回归测试（解析、关联、分级、脱敏、渲染）。
- `README.md`、`LICENSE`（MIT）、`.gitignore`、`CHANGELOG.md`。
- 报告新增四块输出中的【诊断边界与数据缺口】，修正原技能"说四块只给三块"的矛盾。
- 扫描器新增：目录体检 `--list`、stdin、`.jsonl.zstd`/`.gz`、`--format json`、`--no-redact`。
- 扫描器新增指标：PTC 扇出、缓存命中率、上下文窗口余量、压缩记录、审批摩擦、LLM 重试、后台任务、子代理、时间线长间隔、样本充分性。
- 证据分级（E1/E2/E3）与"硬信号/软信号"分离；待复核信号按维度汇总。

### Changed
- 失败判定改为 `isError` / 结构化状态字段；正文关键词命中降为软线索，不再污染失败率。
- 工具名从 `tool/call` 取，`tool/result` 仅按 `callId` 关联；关联不上归 `unknown`。
- 重复调用指纹改为"JSON 规范化后哈希"，key 顺序与空白不再影响判定。
- 约束抽取按 user → developer → system 分源配额，不再被系统提示样板规则占满。
- 章节编号改为输出时动态重排，条件跳章不再出现 5→8→12 的断号。

### Fixed
- `.jsonl.zstd` 多帧文件只解第一帧导致的事件缺失。
- `median` 用 `sum//2` 计算的无意义值。
- 用户消息因缺少 `turn` 字段而显示 `turn=None`。
- `llm/retry` 表格"步"列显示 `None`。
- `\bonly\b` 命中 `read-only` 的约束误抽。

## v0.1.0 — 初始版本

五维诊断框架 + 通用 JSONL/文本解析脚本 + 报告模板。
