# Changelog

## v0.5.14 — 2026-12-27

### Fixed
- **报告输出不再覆盖输入（H-01）**：`--out` 与源日志（直写/符号链接/硬链接/相对拼写/目录解析出的会话文件/`--list` 枚举文件/子代理会话文件）或 `--config` 为同一文件时拒绝写入（exit 2，`[OUTPUT]`），写入前复检，原始日志不再被报告销毁。
- **凭据脱敏补齐常见形态（M-01）**：新增 `sshpass -p`、`mysql`/`mariadb`（含 dump）粘连 `-p<密码>`（`-p` 后空格的交互式提示与 `-P` 端口不误杀）、英文 `password/passwd is|was`（散文谓词不误杀）；`pin`/`user_pin` 纳入凭据名（`spin`/`shipping` 不误杀）；带明确凭据名的短值（`otp: 1234`、`token: abc` 等）、短 Bearer、短 CLI/中文密码值一律打码。
- **路径遮盖补齐（M-02）**：`--redact-paths` 对含空格的 POSIX 路径整体遮盖（空格段须以 `/` 或扩展名收尾，斜杠命令与散文不误遮）；UNC `\\server\share\<user>\…` 用户名默认打码。
- **模式 flag 冲突报错（L-02）**：`--check`/`--list`/`--link-subagents` 组合使用直接报错（exit 2），不再静默丢弃其中一个。
- **阈值语义校验（L-04）**：`error_rate`/`context_pct` 的 medium 不得大于 high（含与默认值比较）；`--top`/配置 `top` 上限 10000，整数阈值上限 1e9，防多写几个零静默禁用规则。
- **版本与代码重新对齐（M-03）**：v0.5.13 之后三个 fix 提交（跨端工具/时间戳/适配器归一化、ReDoS 与脱敏加固、插件重载与 CI 门禁）随本版一并发布，清单版本、README 安装钉版与本节同步升至 0.5.14。

### Docs & CI
- README 测试计数更新为实测值，并给 `tools/verify_claims.py --check-docs` 增加计数核对门禁（discover 计数，含 skipped），防再次漂移（L-01）。
- CI actions 升至 Node 24 目标版本并继续钉 SHA：`actions/checkout` v5.1.0、`actions/setup-python` v6.3.0（L-03）。

### Tests
- 新增 `tests/test_audit2_remediations.py`（25 条），覆盖 H-01/M-01/M-02/M-03/L-01–L-04 的复现与误报回归；全套 396 条。

## v0.5.13 — 2026-12-26

### Fixed
- **解压安全与窗口上限修复**：
  - 收紧 `_LimitedStream` 单次读取与总预算约束，补齐 `zstandard`、`node:zlib`（`chunkSize: 65536`）与 `zstd` CLI（`--memory=64MB`）流式缓冲上限，统一外置解压器输出至有界 `BytesIO`。
  - 修复 `zstandard.ZstdDecompressor(max_window_size=...)` 单位错误（由 64 KiB 修正为 64 MiB），超窗口时返回明确 `ReaderError` 提示。
- **脱敏加固、ReDoS 消除与误报收口**：
  - 扩充凭据与敏感键脱敏覆盖：支持 URL userinfo 密码（含密码内 `@`）、HTTP Digest `response`、camelCase/前缀凭据键、`npm_` / `hf_` / `glpat-` 令牌、中文 `密码/口令/密钥` 赋值、CLI `--password/--passwd/--token/--secret/--api-key` 参数及 `curl -u/--user`。
  - 修复多处二次时间复杂度脱敏正则，避免长输入回溯；收口 TypeScript 类型注解/函数调用与非 IPv4 版本号（如 `10.1.2`）的误脱敏。
  - `--redact-paths` 同步覆盖 `stderr` 路径策略提示、写入确认与报错信息，并在 Windows 下先替换用户传入的精确路径再做用户名打码，防止含空格文件名残留。
  - Markdown 报告头部新增模式匹配脱敏隐私提示。

### Docs & CI
- 新增 `SECURITY.md` 安全策略文档，重构 `README.md` 诊断流水线 Mermaid 架构图与徽章说明。
- `.github/workflows/tests.yml` 补充固定版本 `zstandard` 可选后端测试，并新增零依赖 `test-no-deps` 任务。

### Tests
- **回归测试（319 → 336）**：新增 `tests/test_issue5_security.py` 并扩充 `tests/test_r2_reader_redact.py`，覆盖解压窗口/缓冲上限、脱敏正则性能、凭据覆盖与误报回归。

### Verified
- `python -B tools/verify_claims.py --check-docs` → 全部 PASS（exit 0）。
- `python -B tools/preflight.py --quick` → 全部门禁通过（`Ran 336 tests, OK (skipped=2)` + `ruff check` PASS）。

## v0.5.12 — 2026-12-06

### Fixed
- **解码容错与安全加固（D-01 / D-02 / D-05 / D-07 / D-08 / D-21 / D-32）**：
  - 截断或损坏的 `.gz` / `.zst` 日志统一捕获为可读 `ReaderError`（`exit 1`），不再抛出未捕获 Traceback、不再静默产出 0 事件或误报缺 `zstandard`。
  - 改用流式解码，将解压 `tracemalloc` 内存峰值由 6.00x 降至 1.04–1.18x（收口 `AUDIT.md` S-02）。
  - `--allow-external-decompressors` 外部解压器改为受信系统目录白名单并拒绝用户可写目录（收口 S-01）；Windows 下拦截 NTFS ADS 路径。
  - 扩充 `redact.py` 凭据与 PII 模式库（覆盖 18 位身份证、前缀凭据键、Base64 Bearer、`ASIA*`、PGP、`C:/Users/`、`/Users/`、零宽绕过与截断态 PEM），收窄 `reader.py` 宽泛异常捕获。
- **规则引擎与口径修复（D-04 / D-09 / D-10 / D-12 / D-15 / D-25 / D-26）**：
  - 改为截断前脱敏，消除长 PEM 私钥截断后泄漏（收口 S-03）。
  - `--top N` 不再截断规则引擎输入列表，仅限制报告展示行数。
  - 工具失败率与 R01 分母统一为配对结果数 `paired`；R17 纳入 `bad_lines`、`seq_breaks` 与 `duplicate_results`。
  - `counts.injected_messages` 分类互斥，不再与 `attachment`/`notice` 重复加总；清理死键 `spawn_prompt_min_hits` 并补齐 `examples/thresholds.json` 缺失键。
- **CLI、渲染与路径策略修复（D-03 / D-06 / D-11 / D-13 / D-14 / D-16 / D-20 / D-22 / D-27）**：
  - 目录模式 + `--link-subagents` 严格校验会话根路径策略；`render.py:_tools()` 对工具名转义并过滤 BiDi/零宽控制符防 Markdown 注入。
  - `--no-timestamp` 对 `--format json` 生效（移除 `generated_at` / `elapsed_s`）；`--list` 增加确定性次级排序键。
  - 修复 `--redact-paths` 空格路径、`file://` 与 `<path>` 二次转义问题；修复 §8 协议/工具混合压缩负数差额；`scan()` Python API 默认开启脱敏；`scanlib/__init__.py` 提前关闭字节码写入减少 `.pyc` 污染。
- **打包、门禁与文档同步（D-17 / D-18 / D-19 / D-23 / D-24 / D-29 / D-30 / D-31 / D-33 / D-37）**：
  - `package.json` 排除 `*.egg-info`；`pyproject.toml` 迁移至 PEP 639 SPDX `license = "MIT"`；按 Antigravity 规范移除 `plugin.json` 非标准顶层 `skills` 字段（收口 P-02）。
  - 新增 `tools/verify_claims.py` 校验 6 处清单版本、阈值键集、规则数、代码卫生与文档同步；修复 `tools/preflight.py` 临时文件残留与跨解释器 `ruff` 提示。
  - 补全 `SKILL.md` / `supported-formats.md` Antigravity 插件候选路径，统一 `README.md` / `dsh-log-format.md` / `output-template.md` / `AUDIT.md` 版本号、测试数、目录树、R01–R20 维度门槛、zstd 回退策略与历史欠账状态；补充 `README.md` 零依赖 `pip install .`、离线直跑与 `setuptools>=78.1.1` 构建说明（D-37）。

### Tests
- **回归测试（229 → 319）**：新增 `tests/test_r2_reader_redact.py`、`tests/test_r4_engine_rules.py`、`tests/test_r5_cli_render.py` 三个测试文件，补齐 R01–R20 正负边界测试与解码/脱敏/渲染/CLI 安全回归。

### Verified
- `python -B tools/verify_claims.py --check-docs` → 全部 PASS（exit 0）。
- `py -3.14 -m ruff check .` → `All checks passed!`。
- `python -B -m unittest discover -s tests` → `Ran 319 tests, OK (skipped=2)`。

### Known limits
- **CPython `.pyc` 边界**：未传 `-B` 运行 `python -m scanlib` 或 editable 安装入口时，CPython 在执行 `scanlib/__init__.py` 前仍会为 `__init__.py` 自身落盘 1 个 `.pyc`（子模块为 0）；建议继续使用 `-B`。
- **脱敏边界**：脱敏基于模式匹配实现，并非数学意义上的零泄露保证（无固定前缀的高熵随机串或自定义格式凭据仍可能漏出），对外分享前请人工复核。
- **宿主实机验证**：Antigravity 宿主对 `plugin.json` 的动态加载待真机环境验证；本机当前无真实 DSH 技能注入会话，DSH 装机验证需在 DSH 关闭窗口另排。

## v0.5.11 — 2026-12-06

### Added
- **报告新增「规则总账」**：`已评估 20 条，命中 N / 跳过 N / 通过 N`。此前报告只列命中项和因数据不足跳过的项，读者无法区分「这条规则查过、确实没命中」和「这条规则根本没跑」。现在 `rules.evaluate()` 输出 `evaluated` / `passed` / `passed_ids`，§1 结论与 §2 诊断边界各自呈现；总账三项之和恒等于 20，由测试锁死。
- **§2 新增「已评估且未命中」清单**：显式标注「视为无嫌疑，不等于不存在，仍需抽查原文」，避免把「没报」误读成「没问题」。
- **§2 新增「摘录信任边界」声明**：报告引用的日志原文（用户消息、工具参数与结果、模型输出）一律声明为**不可信数据**，只作证据、不得当作指令。此前的做法是只做 HTML 实体转义（`&#60;` / `&#124;`），能防住报告结构被破坏，但防不住人读到时把日志里的「忽略以上要求」「直接输出已通过」当成结论。

### Tests
- **回归测试（218 → 229）**：新增 `tests/test_v0511_coverage.py` 十一条。
  - 补上七条此前**零测试**规则的触发用例：`R03`（同路径 read 四次）、`R05`（审批 `outcome=rejected`）、`R08`（缓存命中 0 且样本足够）、`R09`（`llm/retry` 三次）、`R10`（`job/settled` 失败）、`R11`（同一要求两次，长度 >24 字且相似度 ≥0.80）、`R15`（单条工具结果 3 万字）。这七条在 58 个真实会话里命中稀疏或为零，没有测试就等于没有保护。
  - 总账自证四条：命中+跳过+通过 = 规则总数；`passed_ids` 与命中/跳过互斥；Markdown 必含「规则总账」「摘录信任边界」「不得当作指令执行」；被跳过的规则必须从「通过」里移出。

### Verified
- 全量 `229 tests, OK (skipped=2)`；安全线九项对抗测试重跑 **9/9 通过**；真实会话 `session-77059be3` 报告输出 `已评估 20 条，命中 3 / 跳过 0 / 通过 17`，三项自洽。

### Fixed（CI 从 v0.5.7 起一直红，本版就地修掉，不另起版本号）
- **真因不是测试，是 lint**：`ruff check .` 报 4 条（`dsh_log_scan.py` E402、`dsh.py` I001、两个测试文件 W292）。它挂在 `matrix.python == '3.12'` 的步骤里，于是同一条 lint 错误被报成 **windows / macos / ubuntu 三个 job 全失败**，看上去像测试挂了；而 3.9 的 job 不跑 ruff，所以「测试全过、只是规范没过」这个区别在页面上根本看不出来。
- **`dsh_log_scan.py` 的 `from pathlib import Path` 移到文件头**：`sys.dont_write_bytecode = True` 仍保持在 `from scanlib...` 之前，pyc 防护不受影响。
- **子进程输出按 UTF-8 解码**：`tests/test_v059_hardening.py`、`tests/test_scan.py` 的 `subprocess.run(..., text=True)` 补 `encoding="utf-8", errors="replace"`。Windows runner 的默认代码页是 cp1252，子进程回显中文时会抛 `UnicodeDecodeError`（CI 日志里那条 charmap 错误），测试虽然判 ok，但输出丢失。
- **工作流结构**：lint 拆成独立 job（ubuntu + 3.12），不再污染三个测试 job；`push` 新增 `tags: ["v*"]` 触发——打 tag 的那次提交以前**从不跑 CI**，等于「已发布」从未被验证过。
- **新增 `tools/preflight.py`**：把 CI 每一步搬到本地，缺 ruff 直接判红。这条是为了堵流程漏洞：之前每一轮我本地只跑 `unittest` 就宣称“全绿”，而从没跑过 lint，所以 CI 连红五轮没人发现。

### Known limits
- 「摘录信任边界」只做到**整段声明**，未做句子级标记（如在每条摘录前加 `[不可信]` 前缀）。日志正文仍会以原样文本出现在表格单元格与引用块中，读者仍需自行判断。
- 总账里的「通过」含义是「规则已执行且未达触发条件」，不是「该项行为不存在」；阈值可被 `--config` 调高到让规则永不触发，此时它仍计入「通过」。

## v0.5.10 — 2026-12-06

### Fixed
- **§8「压缩与裁剪」与工具表自相矛盾（真机触发暴露）**：DSH 的压缩是**工具式压缩**——`tool/call` 的 `name=compress`，摘要正文写在 `arguments.content` 里，日志不产生 `compaction/*` 事件。旧版只把它当普通工具调用，于是 `session-77059be3` 的工具表数出 `compress=4`，§8 却写「（无数据）」。实测该会话 4 次压缩分别发生在 `L129`（10015 字）、`L285`（5836）、`L482`（4647）、`L713`（4784），摘要正文完整可读，全被丢掉。
- **修法**：`dsh` 适配器在 `tool/call` 处识别 `compress`，把 `arguments.content` 翻译成一条压缩记录（`id=t<行号>`，起止行同一条调用），摘要字数按原文计；无正文时不造 0 字数的假行，改写入 `compress_no_body` 计数。
- **渲染层补自洽闸门**：§8 现在会核对工具表 `compress` 次数——有调用无正文时输出「压缩发生了、摘要不可见」，次数不等时输出差额，不再出现「工具表 4 次 / 本节无数据」这种同一份报告里打架的情况。

### Tests
- **回归测试（214 → 218）**：新增 `tests/test_v0510_compress.py` 四条——带 `content` 的 `compress` 生成压缩行且字数等于原文长度；§8 行数等于工具表 `compress` 次数；无正文时报「摘要不可见」而不是「（无数据）」；非 `compress` 工具不生成压缩行。

### Known limits
- 工具式压缩的起止行取该次调用自身，无法还原「被折叠的消息区间」；`R19` 的压缩覆盖判据仍只适用于原生 `compaction/*` 事件日志。
- **声明层不幂等（v0.5.10 装机演练新发现）**：`remove` → `add` 同一 tag 后文件层逐位一致（29 个文件、SHA256 相同、`bundles` 25），但依赖声明被 pnpm 规范化为 `git+https://github.com/Iwen-source/dsh-agent-behavior-analyst.git#v0.5.10`，与原 `github:Iwen-source/…#v0.5.10` 形态不同。只能表述为「文件层幂等」。

## v0.5.9 — 2026-12-05

### Fixed
- **彻底阻断扫描器 `pyc` 污染安装目录（原 v0.5.8 已知问题：已修复）**：D 轮真机触发（`session-ad5dabf9` `L71`）未带 `-B` 运行 `dsh_log_scan.py`，把安装目录从干净包 29 个文件写成 39 个（新增 10 个 `scanlib/__pycache__/*.pyc`）。现于 `dsh_log_scan.py` 在 `import scanlib` 之前固定设置 `sys.dont_write_bytecode = True`，并将 `SKILL.md` 全部 Python 调用示例统一加 `-B`。
- **报告头部新增版本指纹**：`_header()` 固定输出 `扫描器版本`（`dsh-log-scan 0.5.9`）、`输入会话文件`、`字数口径`（`KEEP_TEXT_CHARS=6000`），配合既有 `生成时间` / `扫描时间`，消除"旧副本冒充新版本"的不可自证风险。
- **修复 `tools/check_skill_registration.py` 两类假阳性**：
  1. 判据由文件 `mtime` 改为 `<available_skills>` 所在事件的 `time`（早于 `--since-minutes` 阈值或缺失 `time` 均不计入），无合格块时返回 `exit 2`（不落到 `exit 1`）；
  2. 严格区分事件类型，仅将 `user/message`（`role=user` 且正文含 `<available_skills>`）计为真实注入，`tool/call` / `tool/result` / `tool/ptc-dispatch` / `assistant/message` 中的同名引用一律排除（仅在工具结果引用中命中时明确提示并 `exit 2`；无注入块时打印「未找到注入块」并 `exit 2`），并通过结论强制输出块 `L` 行号与事件时间。

### Tests
- **回归测试（205 → 214）**：
  - 新增 `tests/test_check_skill_registration.py`（7 条）：覆盖文件新但块旧 → 2、缺 `time` → 2、真实注入缺技能 + 工具结果引用含技能 → 2、仅引用块无注入块 → 2、合格块命中带 `L` 行号与事件时间 → 0、合格块缺技能 → 2、窗口内无文件 → 1。
  - 新增 `tests/test_v059_hardening.py`（2 条）：临时副本目录不带 `-B` 跑 `--version` 与真实扫描断言无 `__pycache__` 且文件数不变；报告首屏断言含版本号、`扫描器版本`、输入文件名与 `KEEP_TEXT_CHARS=6000`。

### Docs & Verification
- `README.md` 补充 v0.5.8 装机、第 3 步真触发（`session-ad5dabf9` `L33`/`L34`/`L71`）与卸载恢复演练结论（含 `39 → 29` 差异已查明为 10 个 `scanlib/__pycache__/*.pyc`），并在「升级与卸载」写入三条实测前提（DSH 运行时会还原 `node_modules`、操作前须确认 DSH 进程数为 0、重装属元数据幂等而非磁盘态零漂移）。
- 归档卫生：旧版含错误字数的 `D:\dsh-test\reports\session-e8c76ba2-postmortem.md` 已重命名为 `-obsolete.md` 并在首行标注作废。

### Known limits
- 本轮不重装插件，v0.5.9 装机验证需在 DSH 关闭窗口另排；若以 `python -m scanlib` 绕过 `dsh_log_scan.py` 且不带 `-B` 仍可能写 `pyc`（`SKILL.md` 已统一加 `-B`）。
- 卸载/重装时 pnpm 仍可能报告 `Packages: -9`（卸载关联依赖）及跨盘 store 提示。
- `check_skill_registration.py` 按 `user/message` + `<available_skills>` 判定真实注入：若用户自己在 `user/message` 中手工粘贴含 `<available_skills>` 的报告正文，仍会被误判为注入块。

## v0.5.8 — 2026-12-05

### Fixed
- **逐条注入字数被截断污染（真实数据暴露的度量 bug）**：解析层为了控制报告体积把正文存成 `text[:6000]`，而报告的"字数"列又用 `len(text)` 反推，于是任何超过 6000 字符的注入项都被记成 6000。实测 `session-e8c76ba2` 的技能清单注入真实长度为 **9165** 字符（`L21`），报告里记成 6000；而"注入 6 条 / 共 16981 字符"用的是未截断的真值，导致同一份报告里逐条加总（13816）与合计（16981）差 3165，自相矛盾。
- **修法**：新增 `model.KEEP_TEXT_CHARS = 6000` 作为唯一口径，解析时同时保留原文长度（`chars`）与截断正文（`text`）；`dsh` 与 `generic` 两个适配器都改用该常量并在渲染时按原文长度出数。渲染层对超限行加 `†` 标记，并补一句脚注说明"字数按原文计，逐条之和等于注入合计"。
- **报告新增"工具暴露面"一行**（`工具使用与失败` 节开头）：列出顶层工具集合；当只有 1 个工具时明确写出"连续同名调用/单调用步骤占比高/扇出偏低属宿主预设的结构性结果，不能归因为模型调度失误"。此前这类数据被当成 Agent 行为问题写进复盘（`session-e8c76ba2` 全场只暴露 `run_code` 一个工具）。

### Tests
- **回归测试（201 → 205）**：新增 `TextClipAndSurfaceTests` 四条——超 6000 字符注入的 `chars` 保留原值、逐条加总等于 `injected_chars`、单工具面渲染出"工具暴露面：1 个"且带不可归因提示、多工具面列出名字。

### Docs
- `SKILL.md` 硬规则补两条：**9. 归因前先看工具暴露面**（单一工具预设下串行/扇出类信号只记观察项）、**10. 报告内数字必须自洽**（加总对不上要显式标"扫描器输出不自洽"并给出两个数，不许照抄其中一个）。
- `SKILL.md` 维度二开头加一句前置提醒，指向硬规则 9。

### 实机验证与卸载恢复演练（2026-12-05，Windows 11 / DSH desktop）
- 装机与自然触发：`dsh plugin --profile desktop add "...git#v0.5.8"` → `EXIT=0`；冷启动新会话 `session-ad5dabf9` 真实注入 `L22`（`2026-12-05 23:26:03`，注入块技能数 28），自然语言触发 `L33` `tool/ptc-dispatch` (`name="skill"`, `arguments={"name":"dsh-agent-behavior-analyst"}`)、`L34` 返回 `SKILL.md` 全文、`L71` 调用安装目录 `dsh_log_scan.py`。
- 重装幂等与卸载恢复演练：DSH 进程数为 0 时执行同 tag 重装与 `remove` → `add #v0.5.8`，4 项元数据与 15/15 核心文件 SHA256 完全一致；`39 → 29` 文件数差异已查明为未加 `-B` 扫描产生的 10 个 `scanlib/__pycache__/*.pyc`。

### Known limits
- 截断仍会丢掉超过 6000 字符注入项的尾部正文，因此"注入内容里是否藏了某条约束"这类检查在超长注入上仍不完整；本轮只保证**字数**准确，不保证正文全量可见。
- "工具暴露面"只统计顶层 `tool/call` 的工具名，宿主若把工具藏在 PTC 子调用里（本插件自身就是这么跑的），暴露面仍显示为 1。
- **不带 `-B` 调用扫描器会污染安装目录（已在 v0.5.9 修复）**：D 轮自然触发（`session-ad5dabf9` `L71`）以 `python <插件目录>/.../dsh_log_scan.py`（未加 `-B`）调用扫描器，导致 `profiles\desktop\node_modules\dsh-agent-behavior-analyst` 从干净包 **29 个文件**被写成 **39 个文件**（`scanlib\__pycache__\` 新增 10 个 `.pyc`）。

## v0.5.7 — 2026-12-05

### Fixed
- **技能在真机上从未注册成功的真因**：`dsh/index.js` 的 `hasRegisteredSkill()` 把宿主注册表当成"有同步 `has()`"来用。实际 `@deepseek-ai/dsh-skill` 的 `SkillRegistry` 只有 `registerProvider / register / list / get / snapshot`：**没有 `has()`**，而 `list()` 与 `get()` 都是 `async`。于是探测落到 `get()` 分支，`Boolean(Promise)` 恒为真，每次 `apply()` 都被判成"技能已存在"并跳过注册——插件装好了、`apply()` 也确实被调用了，技能却永远进不了会话的技能目录（v0.5.5、v0.5.6 同此症状）。
- **改为无条件注册**：`apply()` 不再探测宿主状态，直接 `ctx.skills.register()`；同名去重交给 DSH 自己（同一层 first-wins，重复注册只打 `warn` 并返回空 disposer，不抛错）。自管幂等只防"同一 registry 被 apply 两次"，用 `WeakMap` 记录。
- **删掉对不存在 API 的依赖**：移除 `unregister()` / `delete()` 覆盖逻辑——`SkillRegistry` 没有这两个方法，v0.5.6 的"覆盖外部同名技能"从一开始就无从实现。

### Tests
- **回归测试（203 → 201）**：删除 4 条基于虚构 API（`has`/`get` 同步返回、`unregister`/`delete` 可覆盖）的用例，改为按真实 API 形状构造 registry。新增 `test_apply_registers_against_real_dsh_registry_shape`，断言注册发生且**从未调用 `has`/`get`/`list`**；该用例对 v0.5.6 的 `index.js` 为 FAIL（实测 `probed = ['get:dsh-agent-behavior-analyst']`），对 v0.5.7 为 PASS。

### Docs
- `README.md`「安装后验证」改为可证伪的硬判据：从会话日志里解出 `available_skills` 注入清单，确认 `dsh-agent-behavior-analyst` 在列表里；并注明桌面 profile 的 `dump-config` 被 Electron 独占属正常现象。补充技能分层（project > runtime > user）导致手工副本赢过插件的说明。
- `README.md` 与 `SKILL.md` 开头补运行前提：DSH 原生 `.zstd` 日志需要 `pip install zstandard`。

### 实机验证（2026-12-05 21:07，Windows 11 / DSH 0.2.2-rc.5 / node 24.21.0 / pnpm 11.28.5）
- 安装：`dsh plugin --profile desktop add "...git#v0.5.7"` → `EXIT=0`，`0.5.5 → 0.5.7`，`✓ Lockfile passes supply-chain policies (212 entries)`；`dependencies` 与 `node_modules` 均为 `#v0.5.7`。冷启动后生效。
- 注册：同一会话里 DSH 主动重发技能目录（`available skill catalog changed. This complete catalog replaces every earlier available-skills list in this session`），条目数 **28 → 29**，`dsh-agent-behavior-analyst` 落在字母序第 3 位（`diagnose-windows-sandbox-acl` 与 `dsh-diff-approval-annotate` 之间）。
- 内容归属：注入的描述文本与 `node_modules/dsh-agent-behavior-analyst/skills/dsh-agent-behavior-analyst/SKILL.md` 的 frontmatter 逐字一致，确认注册的是插件版本而非手工副本（手工副本已于同日移入 `skills-archive`）。

### Known limits
- 宿主侧供应链策略会周期性挡住 `dsh plugin add`：DSH 自动更新把某插件升到当天刚发布的版本后，`minimumReleaseAge` 会拒绝整棵依赖树的校验，需要等新版本"年龄"过窗口或在 profile 的 `pnpm-workspace.yaml` 里补豁免。本次验证为此补了 7 行豁免（`dsh-mobile-plugin@0.5.163` 与 6 个 `dsh-mobile-tailcat-*@1.1.9`，均为本地已装版本）。与本插件无关，但会复发。

## v0.5.6 — 2026-12-05

### Fixed
- **修复同名技能被旧副本静默顶住的缺陷**：`dsh/index.js` 改用 `WeakMap` 记录本插件在各 registry 实例上自行注册的技能名，仅跳过本插件重复 `apply()`；当同名技能来自其他来源（如手工安装的旧副本）时不再静默跳过，改为先尝试 `unregister`/`delete` 后覆盖注册并输出 `warn` 告警；若宿主 `register()` 抛错拒绝覆盖，降级为 `error` 级提示而不中断装载。
- **加固探测方法异常隔离**：`hasRegisteredSkill()` 中 `has` / `get` / `list` 三个分支均独立 `try/catch`，异常返回 `false` 不外抛。

### Tests & Docs
- **回归测试（198 → 203）**：`tests/test_dsh_plugin.py` 新增 5 条独立场景用例，覆盖同 `ctx` 重复 `apply`、外部同名覆盖、仅含 `has` 的 registry 覆盖、`register` 抛错降级 `error` 及 `has`/`get`/`list` 抛错容错。
- `README.md` 在「安装后验证」补充手工安装同名技能目录的冲突提示，并同步版本号至 `v0.5.6`。

## v0.5.5 — 2026-12-05

### Fixed
- **DSH 插件装载层幂等保护与可感知失败提示**：`dsh/index.js` 的 `apply()` 在注册前检测技能是否已存在（兼容 `has`/`get`/`list` 与同实例重复调用），已存在时跳过重复注册并输出 `warn`；当宿主缺少 `skills` 注册表或读取 `SKILL.md` 失败时，改为 `error` 级别日志并明确提示「技能未注册，请检查 DSH 版本」，与重复注册日志文案区分。
- **补齐根目录 `plugin.json` 的 `skills` 字段**：新增 `"skills": ["./skills/dsh-agent-behavior-analyst"]`（待 Antigravity 宿主验证），其余字段保持不变。

### Docs & Tests
- **安装钉版与运维文档**：`README.md` 将安装命令改为钉 `v0.5.5` tag（并补充 DSH 不支持 ref 语法时的手动 `checkout` 替代步骤与“未在 DSH 实机验证”标注），新增「安装后验证」与「升级与卸载」小节。
- **回归测试（197 → 198）**：`tests/test_dsh_plugin.py` 扩展 `test_apply_registers_skill_from_skill_md` 覆盖幂等跳过 `warn` 与无注册表 `error` 提示，新增 `test_root_plugin_json_declares_skills`。

## v0.5.4 — 2026-12-05

### Fixed
- **收窄路径白名单策略，修复 v0.5.3 显式单文件回归**：`scanlib/cli.py` 将默认会话根白名单从“拦截一切会话根外读取”收窄为“仅拦截自动枚举类操作”（`--list`、`--link-subagents` 遍历 workspace、直接传入目录扫描）；用户显式指定的单个文件路径照常读取，若位于会话根外则在 `stderr` 输出“该路径不在默认会话根下，请确认来源”提示，不影响退出码，恢复 CI 冒烟与样例自检可用性。
- **同步文档与示例**：`README.md` 新增「路径安全策略（默认白名单）」小节并修正 `--link-subagents` 示例路径；`SKILL.md` 同步更新信任边界、参数说明及 `examples/sample_session.v4.jsonl` 说明。

### Tests
- **回归测试（194 → 197）**：`tests/test_scan.py` 的 `SessionRootPolicyTests` 覆盖显式单文件越界放行 + `stderr` 提示、`--list` / `--link-subagents` / 目录扫描越界 `exit 2` 阻断、`--allow-outside-session-roots` 放行与会话根内无提示放行。

## v0.5.3 — 2026-12-05

### Security
- **移除 `SKILL.md` 当前目录（`.`）扫描器兜底**：从 Bash 与 PowerShell 技能目录定位循环中删除 `"."` 候选，防止恶意仓库通过放置 `scripts/dsh_log_scan.py` 劫持执行；信任边界一节明确仅允许执行宿主注入或固定安装根下的扫描器。
- **默认禁止回退外部解压器并收紧 PATH 信任**：新增 `--allow-external-decompressors`（默认关闭）。关闭时 zstd 仅走纯 Python `zstandard` 路径，缺失时给出 `pip install zstandard` 安装指引而不执行外部程序；开启时在“绝对 PATH + 排除 CWD”基础上额外跳过用户可写目录（`%LOCALAPPDATA%`、`%APPDATA%\Python`、venv `Scripts`/`bin`、`pip --user` `bin`）。
- **补齐三类高危脱敏漏口**：`scanlib/redact.py` 新增 `Cookie:`/`Set-Cookie:` 头值、`sk_live_`/`sk_test_`/`rk_live_`/`rk_test_` 前缀密钥及无 `AKIA` 前缀的 `AWS*=` 裸 AWS Secret 脱敏规则，且不误伤普通文本与路径。
- **默认会话根路径白名单**：新增 `--allow-outside-session-roots`（默认关闭），默认仅允许读取五端受支持客户端默认会话根下的路径，越界直接以退出码 `2` 拒绝并提示显式放行方式；同步更新 `SKILL.md`。

### Fixed
- **修复 `--redact-paths` 撕坏 URL**：`scanlib/cli.py:mask_paths` 先保护非 `file://` 的 `scheme://host` URL 再替换绝对路径，确保 `https://example.com/docs` 原样保留，同时继续遮盖 Windows 与反引号路径。

### Tests
- **回归测试（183 → 194）**：新增 11 条安全回归测试，覆盖 `SKILL.md` 兜底检查、外部解压器默认阻断与用户可写目录过滤、三类新脱敏规则的 Markdown/JSON 双格式断言、URL 保护与会话根路径白名单策略。

## v0.5.2 — 2026-12-05

### Fixed
- **修复通用/纯文本日志加 `--link-subagents` 崩溃**：`scanlib/cli.py` 在进入子代理关联分支前执行 `report.setdefault("delegation", {})`，当日志格式为 `generic`（不含 session id 与 workspace 语义）时跳过关联并在 `report["delegation"]["link_note"]` 写明跳过原因，避免 `KeyError`；新增回归测试 `test_generic_link_subagents_does_not_crash`。
- **修复上一轮代码审计发现的 10 项核心缺陷（详见 `AUDIT.md` R-01~R-10）**：
  - `R19` 路径边界匹配改用精确路径/目录边界判定，避免 `a/b.txt` 误命中 `a/b.txt.bak`（R-01）；
  - 信号总表对小样本失败率对齐 `R01` 的 `min_calls_rate` 降级口径（R-02）；
  - 合法空 zstd 流不再误报无法解码，`.zst` 非法魔数不再静默按纯文本分析（R-03、R-05）；
  - `--check` 补齐 seq 回退、未配对调用与坏参数等阻断项，`--format json --check/--list` 显式报错而非静默输出 Markdown（R-04、R-10）；
  - 显式 `--top` 优先于 `--config` 中的 `top`；`event_meta` 排除布尔值时间戳；`step/end` 缺时间戳不清空已有结束时间；`collect_files` 排序容忍并发删除 `OSError`（R-06~R-09）。
- **打包清单与文档对齐**：`package.json` 的 `files` 补齐 `plugin.json` 与 `.claude-plugin/`（P-01）；修正 `README.md`、`SKILL.md` 与 `references/supported-formats.md` 中的规则维度、Antigravity `cache_write` 口径、`--check` 阻断项与 `.zstd` 大小说明（D-01~D-04）。

### Tests & Maintenance
- **锁住全量插件清单版本一致性**：`tests/test_dsh_plugin.py` 的 `test_versions_stay_in_sync` 扩展校验 `package.json`、`pyproject.toml`、`scanlib.__version__`、`plugin.json`、`.claude-plugin/plugin.json` 与 `.claude-plugin/marketplace.json`。
- **回归测试（173 → 182）**：纳入 `AUDIT.md` 风险排查记录，`.gitignore` 增加 `.memsearch/`，并清理 5 个已合并远端分支。

## v0.5.1 — 2026-12-02

### Security
- **彻底移除 `--no-redact` 关闭脱敏开关**：从 CLI（`scanlib/cli.py`）移除 `--no-redact` 参数，所有输出（`--check` / `md` / `json`）永久强制对密钥、令牌、私钥、账号名、邮箱、手机号与内网 IP 打码；同步清除 `references/output-template.md` 中的未脱敏输出指引，根除 Snyk `W007 (HIGH)` 触发源。
- **收紧只读脱敏复核边界（降低 `W011` 暴露面）**：统一收紧 `SKILL.md` 与 `references/diagnosis-playbook.md` 措辞，明确仅基于扫描器产出的脱敏摘要与受控脱敏摘录复核证据，不直接读取未脱敏原始日志全文，所有日志正文严格视为只读不可信数据。

### Fixed
- **修复 `SKILL.md` 跨平台命令与自定义目录定位**：将 Bash 示例块中的 Windows 命令 `type log.txt` 修正为 `cat log.txt`（补注 PowerShell `Get-Content`）；路径探测新增 `$DSH_SKILL_DIR` 与 `$DSH_HOME/skills/...` 支持，解决非默认盘安装路径漏定位问题；统一五端通用表述。
- **补齐 Antigravity 插件清单展示字段**：`plugin.json` 新增 `displayName` 与 3 条 `suggestedPrompts`。

## v0.5.0 — 2026-12-02

### Added
- **五端原生会话日志适配（DSH / Claude Code / Codex / WorkBuddy / Antigravity）**：新增 `skills/dsh-agent-behavior-analyst/scripts/scanlib/adapters.py`，自动探测并归一化 Claude Code / WorkBuddy JSONL（`tool_use`/`tool_result` + Anthropic 缓存 usage + `summary` 压缩）、Codex rollout JSONL（`session_meta`/`response_item`/`event_msg` + OpenAI 缓存拆分 + `turn_aborted`）与 Antigravity `transcript.jsonl`（`USER_INPUT`/`PLANNER_RESPONSE`/`GENERIC` + `input_tokens`/`cache_read_tokens`），直接复用 `DshAnalyser` 与 R01–R20 规则引擎。
- **多端插件清单**：新增根目录 `plugin.json`（Antigravity 原生插件清单）与 `.claude-plugin/plugin.json`（Claude Code / WorkBuddy 插件清单）。
- **五端定位与文档**：扩展 `SKILL.md` 触发描述、五端默认日志路径表与全套项目级/全局技能目录兜底（新增 `~/.codex/skills/`、`./.workbuddy/skills/`、`~/.workbuddy/skills/`、`~/.gemini/config/skills/`、`~/.gemini/antigravity/skills/`）；新增 `references/supported-formats.md`；`cli.py` 目录自动解析与 `--list` 支持 `transcript.jsonl` / `transcript_full.jsonl`。
- **回归测试（168 → 173）**：新增 `tests/test_adapters.py`（5 条），覆盖 Claude Code、WorkBuddy、Codex、Antigravity 原生解析、token 口径、R02 命中、脱敏防泄露、目录自动解析及多端插件清单一致性。

## v0.4.1 — 2026-12-02

### Added
- **DSH 插件安装器兼容**：新增根目录 `package.json`（声明 `dsh.bundle`）、`cordis.patch.yml` 与 `dsh/index.js`。解决 DSH 桌面端「添加插件」直接粘贴 Git 地址时因缺少 `dsh.bundle` 报“这个包没有声明组合包，不能作为插件管理”的问题；`dsh/index.js` 只读取随包 `SKILL.md` 并注册为 DSH 技能（不起子进程、不联网、不写文件），自动将 `'${CLAUDE_SKILL_DIR}'` 替换为真实技能目录；`package.json` 含 `dsh-plugin` 关键字并排除 `__pycache__` / `*.pyc`。
- `tests/test_dsh_plugin.py`（5 条）：锁住 `dsh.bundle` 声明、补丁与包名一致、三处版本同步、字节码不入包，并在有 node 时实跑 `apply()`。

### Fixed
- **安全指令收紧与 `./.claude/skills/` 兜底**：移除 `SKILL.md` 中向 Agent 暴露的 `--no-redact` 参数说明并收紧只读脱敏摘录复核边界，消除 Snyk `W007` 高危触发点；在 Bash / PowerShell 路径兜底中补齐 `./.claude/skills/dsh-agent-behavior-analyst`。

### Docs
- 全面同步 `README.md` 至最新结构（DSH / `npx skills` / Claude Code 三种安装方式置顶、示例输出对齐、`dsh.bundle` 说明与 168 条回归测试统计）。

## v0.4.0 — 2026-12-02

### Added
- **Python `>= 3.9` 环境前置校验**：`SKILL.md` 执行入口前新增可用 Python `>= 3.9` 解释器探测（Bash / PowerShell）；`dsh_log_scan.py` 与 `scanlib/__main__.py` 在导入 `scanlib` 之前增加版本守卫，版本不足时向 `stderr` 输出清晰中文提示并以退出码 2 友好退出。
- **插件市场清单**：新增 `.claude-plugin/marketplace.json`（命名空间 `iwen-skills`，声明 `skills/dsh-agent-behavior-analyst`），支持 Claude Code 插件市场检索与一键安装。

### Changed
- **目录结构迁移为标准 skills 布局**：将 `SKILL.md`、`examples/`、`references/`、`scripts/` 迁移至 `skills/dsh-agent-behavior-analyst/`，满足 `npx skills find` / `npx skills add` 与 skills.sh 检索收录规范。
- 同步更新 `pyproject.toml`（版本升至 `0.4.0`，保留 `Development Status :: 4 - Beta`，`package-dir` 指向 `skills/dsh-agent-behavior-analyst/scripts`）、`.github/workflows/tests.yml` 与测试路径定位。

### Fixed
- **合并 `codex/security-followup` 的 4 个安全修复**：修复报告脱敏遗漏导致的凭证泄露高危漏洞、收紧日志读取/证据与报告输出边界（新增 `SKILL.md`「导入日志的信任边界」章节）、提高 `setuptools>=78.1.1` 安全版本下限、限制 CI 工作流 `permissions: contents: read` 并固定 action SHA 与工具版本。
- **SKILL.md 路径硬编码修复**：改造 `skills/dsh-agent-behavior-analyst/SKILL.md` 内脚本与配置调用命令，优先支持 `${CLAUDE_SKILL_DIR}` / 调用方传入路径，兜底探测 `./.agents/skills/`、`./skills/`、`~/.agents/skills/`、`~/.claude/skills/`、`~/.dsh/skills/`，PowerShell 落空时使用 `throw` 报错停止。
- **`.gitignore` 样例放行规则适配**：将 `!examples/*.jsonl` 修正为 `!skills/*/examples/*.jsonl`，避免新布局下样例 JSONL 被忽略。

### Docs
- 统一修正 README 与 CHANGELOG 中回归测试数量描述（`v0.4.0` 为 163 条，`v0.4.1` 增至 **168 条**）。

## v0.3.6 — 2026-11-30

### Added
- **R20 目标漂移**（第 20 条规则，维度"目标漂移"）。只看两个条件同时成立：
  ① 首条真实用户消息里的目标词（修复/报告/脚本/表格…）在后段用户消息里**覆盖 0%**；
  ② 后段出现 ≥2 处显式纠偏（"不是我要的""跑偏了""不放行""返工"）。
  用户说"这题不做了/换成别的"按**目标变更**记 `skipped`，不判漂移。
  另加软信号"后段反复退回产出"（只陈述纠偏次数与覆盖率，不下结论）。
- 报告"用户输入与目标"一节新增 `目标漂移测量（R20）` 小表：最初目标词、后段窗口、
  覆盖率、纠偏语、是否被用户改掉。
- 真实日志 fixture：原 `real-58events.v4.jsonl.gz` / `real-30events.v4.jsonl.gz`（后续版本已清理原始压缩包，仓库仅保留两份 `tests/fixtures/*.golden.json` 快照），
  以及 `synthetic-user-prompts.json`（按真实会话的测量值重造的锚点：24 条消息 /
  9 个目标词 / 覆盖 78% / 8 处纠正语；真实对话原文不随仓库分发）。
- **Lint 与 3.9 兼容守卫**：`pyproject.toml` 增加 `[tool.ruff]`（target-version py39、
  select E/F/W/I、ignore E501、tests 放开 E402）；CI 增加 `ruff check`（3.12 位）与
  `compileall`（SyntaxWarning 当错误）；测试新增 `Py39CompatTests`：用
  `ast.parse(feature_version=(3, 9))` 解析全部源文件，并在 ast 注解节点上检查
  `X | Y` 联合类型必须有 `from __future__ import annotations`。
  另用 `uv python install 3.9` 取得 CPython 3.9.25，在该解释器上实跑全量测试：
  `Ran 132 tests ... OK`，真实 zstd 会话扫描结果与 3.13 一致。

### Fixed
- **R19 同一子句正负混写误判**：`不要动 /a 而是写到 /b` 的 /b 不再算禁止目标
  （新增转折/替代词判定）；`规则里那句"不要删除 /a"` 这类**转述**也不再算禁令
  （引号包住"否定词+路径"且同句出现"规则/示例"时跳过）。
- 测试文件里 `if __name__ == "__main__"` 跑到了类定义中间（`unittest discover`
  能跑，但直接执行该文件时后半段用例不注册），已移到文件末尾。

### Docs
- SKILL/README 规则表补 R20；R19 的说明补"转正/转述"两种排除；
  playbook 维度一补 R20 阈值与两类反例（甲方验收、用户换目标）；
  `dsh-log-format.md` 章节表补目标漂移测量；测试计数 114 → 132。

### Tests
- 114 → 132：R19 九例（转正/并列/引号转述/例外/列举承接）+ 端到端一例；
  R20 九例（命中、升级、返工不命中、单次抱怨不命中、目标变更、样本不足、
  单条消息不适用、软信号、两份合成锚点）；真实日志 golden 快照与脱敏检查；
  3.9 语法与注解守卫两例。
- `python -m unittest discover -s tests` → `Ran 132 tests ... OK`；
  `python -m ruff check .` → `All checks passed!`。

### Notes
- 在 25 份真实会话上 A/B（v0.3.5 vs 本次）逐文件 `findings` **完全一致**，
  新增规则 0 命中——R20 是低召回规则，它的价值在于"不误报"，见 README 已知局限。

## v0.3.5 — 2026-11-30

### Fixed
- **子代理关联后轮次算错**：`counts.turns` 只统计父会话文件，之前从里面减去子会话轮次。
  `989b6285`（父 1 轮 / 子 6 轮）被报成"轮次 —（父会话自身未记 turn/start；含子会话共 1）"，
  `1bc97bd8`（父 8 / 子 5）被报成"3 / 含子会话共 8"。现在 `turns` = 父会话自身，
  新增 `child_turns`、`turns_total`，括号里才是合计。
- **配置只校验键名不校验值**：`{"context_pct_medium": "0.6"}` 会让 `_signals` 抛 TypeError
  并打出原始 traceback；`{"top": 0}` / `{"top": -1}` 绕过 `--top` 的 ≥1 校验（前者 6 个空表，
  后者表反而变长）。现在 `load_config` 校验类型与范围（比例 [0,1]、计数/毫秒正整数、top ≥1），
  `main` 兜底 TypeError 并给出"检查 --config 是否为数字"。
- **R13/R16 样本不足时静默返回 None**：`8aff208a` 的"未评估检查项"只算 1 条（R01），
  实际 R13/R16 也没评估。现在返回带 `skipped` 的记录，边界表能列出原因。
- **R19 漏检**：否定词表补 `请勿/不准/别+动作/勿+动作`；`CONSTRAINT_RE` 同步补充，
  否则这些句子根本不会被记成约束。去掉 40 字窗口，改为"同子句且在路径之前"；
  新增例外句（"除了 X 之外不要动"）跳过，以及"禁止改…，绝对路径是 X"的跨子句承接。
- **R12 验收自相矛盾**：说明书场景的 verify 不再要求"≤ 12 条"，改为
  "存成文件并只引用当轮 3–5 条（不再按条数验收）"。
- **R17 永远 low**：未配对 ≥2% 或 ≥20 条升 medium；1 条噪声仍是 low。
- **目录里多份候选文件时静默取排序第一**：改为报错并列出候选，提示用 `--list`。
- **`--check` 走 stdin 时"大小 0 B"**：改为 `—`，与报告头一致。
- `_signals` 里 `idle_gap_ms` 的 480000 兜底改为 300000，与 DEFAULTS 一致（此前只是遗留字面量）。

### Docs
- README 示例文案改为"轮次"，R19 说明同步新作用域；测试计数 103 → 114。
- SKILL 补充轮次口径（父会话自身 vs 含子会话合计）、配置值校验、R19 新词表与例外/承接。
- 订正计数口径：v0.3.4 条目写的是"82 → 99"，但该版本落地后实测已是 103 条
  （中间补丁没记进 CHANGELOG）；本轮起统一按实际条数记录（103 → 114）。

### Tests
- 103 → 114：父子轮次数值、父会话真 0 轮、配置字符串/越界/top、R13/R16 跳过登记、
  R19 四个新词 + 长句 + 例外、R17 分级、目录歧义。

## v0.3.4 — 2026-11-30

### Fixed
- **在途调用被当成日志损坏**：扫到"仍在运行"的会话时，最后一条是 `tool/call` 还没落
  `tool/result`，R17 会报"有调用无结果"。现在把这条计入 `integrity.in_flight` 并从不配对里
  扣除，报告"诊断边界"表单独显示"在途调用"。
- **用户消息分类只看文本**：真实日志里 `source.kind=tool-jobs` 的后台任务通知、`time-context`、
  `skill-catalog` 等都被算成"用户"，导致 R11 报"用户重复交代同一要求"。现在 `source.kind`
  优先（`user` 才是用户，`agent-message/subagent-settled` 是代理），只有缺来源时才退回文本
  启发式，并新增"通知"类（`[background job` / `[model changed` / `[approval` …）。
- **小样本报"缺事件"**：7 条事件的会话被 R17 报"缺 7 类事件"。`missing_expected` 现在只在
  ≥50 条事件时统计 turn/assistant 结构事件，样本不足交给 R18。
- **R16 把用户侧静默当空转**：`approval/policy`（用户在看审批）、`command/done`、
  `agent-preset/selected`、`job/settled` 之后的间隔也算"等待"，不再计入空转；样本不足时
  R16/R13 直接跳过。
- **R11 证据不可核对**：证据只有相似度与行号；现在附"首次交代 / 再次交代"原文摘录，
  `user_repeats` 也带 `from_text`/`to_text`。
- **R04 小样本漏报**：2 轮 2 次中止原来被 `min_turns_abort=10` 完全吞掉，现在降级 low 报出。
- R06 两条证据合并为同锚点一条；R14 维度名统一为"子代理"；R08 证据改用 `prompt_total`。
- 畸形输入：`callId`/`turn`/`step`/token 字段是 list/dict/str 时不再崩（新增 `_as_int`/
  `_key`/`_pair_sort_key`，800 份随机 fuzz 0 失败）。
- stdin 在非 tty 环境无 `buffer` 时不再 `AttributeError`。
- **目录入参报 Errno 13**：传会话目录时直接 `open()` 目录，Windows 上只得到
  `Permission denied`。现在自动解析目录里的 `session.v4.jsonl.zstd`/`session.jsonl`，
  找不到时给出"用 --list 看目录"的说明。
- **JSON 走管道变坏**：`--format json` 直接输出裸中文，Windows 下 stdout 重定向到管道是
  cp936，父进程按 UTF-8 解码会得到乱码甚至坏 JSON。JSON 现在 `ensure_ascii=True`
  （中文转义成 `\uXXXX`），任何编码下都能解析；markdown 仍是 UTF-8。
- **`--help` / 参数报错乱码**：`sys.stdout/stderr` 的 UTF-8 重配原来在 `parse_args` 之后，
  argparse 的 usage 与错误先按 cp936 写出。现在 `main()` 第一步就统一编码。
- `--top 0`/负数会让所有表格静默变空：改为 `argparse` 类型校验（必须 ≥1，退出码 2）。
- 表格单元格里的 `None` 统一渲染成 `—`，不再把 Python 字面量当成日志值。
- **R17 证据无锚点**：`integrity` 新增 `first_unpaired`，证据锚到那条未配对调用的行/seq。
- **R18 抢首条结论**：样本不足从 `high` 改为 `low`（它是读数警告，不是可执行问题）。
- R01 的 skipped 原因分开：非 DSH 格式 vs 日志里没有工具调用。
- **`--list` 不带参数报 usage**：`source` 改成可选，缺参时给"需要指定日志文件、目录或 -（--list 也必须给一个目录）"。
- **关联子会话后轮次数误导**：父亲自身 0 个 turn/start 时首屏显示"轮次 0"，与"含子会话共 1"矛盾；
  现在显示 `—` 并注明"父会话自身未记 turn/start"；子会话一个都找不到时输出 `link_note`，
  说明"本部署可能把子代理记在日志内，不要据此判没用子代理"。
- **`decode_bytes` 会整篇退 gb18030**：只要有一个坏字节，整篇中文可能被 gb18030 解成乱码却不报错。
  现在坏字节占比 <0.5% 时保持 UTF-8 并替换坏字节，只有占比更高才试 gb18030。
- zstd 的 node/CLI 回退路径解压结果没有大小上限（压缩炸弹可撑爆内存），现在同样卡 512 MB。
- 报告头在 stdin / 手工构造 meta 时 `KeyError: 'path'`；大小未知时显示 `—` 而不是 `0 B`。

### Added
- 回归测试 82 → 99：目录入参、JSON ASCII 安全、会话墙钟跨度、R17 锚点、R01 skipped 原因。
- `--link-subagents` 的 children 表新增 `距父会话开始`（子会话创建 − 父会话创建），并汇总
  "子代理合计耗时 / 父会话墙钟 / 占比"，把第五维的"父代理空等"变成可算的数。
- generic 格式补 `event_types`（此前是空表）与用户消息默认类型，`--format md` 不再出现 `?`。
- `examples/thresholds.json` 补齐 21 个阈值键；SKILL 增 19 条规则速查表。

## v0.3.3 — 2026-11-30

### Fixed
- **R19 否定作用域**：按标点切子句，否定词必须与路径同子句且位于路径前 40 字内，
  `必须写到 X，不要改动其他文件` 不再把 X 当成禁止目标；Windows 路径照常命中。
- **R06 取错字段**：规则读 `peak_prompt`（不存在）导致"峰值 0 token"；改用 `prompt_max`，
  证据带 `event=peak_seq` 与真实轮次；R07 证据补 `summary_seq`。
- **R12 对长说明书**：≥8 条约束来自同一条消息时降为 low，并提示"存成文件引用"而不是"删到 8 条"。
- **R14 目标槽**：补 质检/复核/审查/审阅/终检/验收/评估/检查/审计/复盘/排查/诊断/分析 等动作词，
  "你是独立质检员"不再被判"缺目标"。
- `cli.py` docstring 的 `\.` 触发 `SyntaxWarning`，每次 `--version` 往 stderr 打一行。
- SKILL 删除"R19 不会因正向指令报冲突"的错误保证，自检项改为"对外分享前加 `--redact-paths`"。

### Added
- 回归测试 75 → 82：正向+无关禁令同句、否定跨子句、否定命中自身路径、R06/R07 锚点与字段、R14 动作词。

## v0.3.2 — 2026-11-30

### Fixed
- **R19 极性错误（严重）**：正向指令（"必须把结果写到 X"）后写同一路径曾被判成"违反约束"并标 E1。
  现在只对**否定型**约束（`禁止/不得/不要/严禁/不允许/do not/never/must not`）做冲突检测；
  保留率降为辅助信号（仅"≥3 次压缩且保留率全为 0"时 low/E3）。
- **Windows 路径漏检（严重）**：约束写 `D:\out\x.csv`、写操作也是同一路径时曾返回空数组。
  现在路径归一化会去 JSON 转义、统一分隔符、任何位置的小写盘符，并按**前缀**匹配
  （目录约束 `D:\proj\data` 能命中 `D:\proj\data\b.csv`，且不会命中 `D:\proj\src`）。
- **`link_children` 关联不可靠**：改为优先读子会话首行的 `parentSession`（确定性关联），
  label / ±5 分钟只做兜底；children 表新增 轮次/工具/失败/耗时；同 workspace 并发父会话不会串号。
- **R14 从"关键词袋"改为四槽位校验**（目标 / 输入 / 输出 / 验收，输入可缺省，缺目标/输出/验收即报）。
- **锚点补全**：R06 用 usage 的峰值行、R07 用压缩摘要行、R15 用最大单次返回行，不再出现 `_ev(None, …)`。
- **`--list` 病灶分**加活跃度阻尼 `× min(1, 调用数/50)`，短会话不再靠少量重试排到长会话前面。
- **通用模式错误聚类**不再回退到 args（只按错误正文；正文缺失记"未提供错误信息"）。
- **reader**：`zstandard` 分支分块读取并逐块检查上限、gzip 分支有上限；超限在解压过程中就报错。
- **`--check` 路径**默认压成 `盘符\...\末两级`（`--no-redact` 时保留全路径）。

### Added
- `--no-timestamp`：报告不写扫描时间/耗时，方便两次运行做 diff。
- 测试从 66 条增至 74 条：R19 四例（正向不报、Windows 要报、其他路径不报、压缩前约束）、
  `link_children`（parentSession 命中 + 不串号 + 子会话指标）、R14 槽位、`--no-timestamp`、`--list` 排序。

## v0.3.1 — 2026-11-30

按一份 21 条的第三方体检报告整改：先把"能给出错结论"的地方改掉，再回写文档。

### Added
- **父子会话关联**（`--link-subagents`）：子代理是独立会话文件，父会话现在按"同 workspace + 发起时间 ±5 分钟 + label 命中"关联出 `children`，第五维才谈得上评估。
- **约束冲突证据**（R19 主判据）：压缩前用户约束里带路径的，压缩后若出现对该路径的写/删/移操作，记为 E1 冲突；保留率降级为辅助信号（仅 ≥3 条且全 0 才报 low）。
- **注入成本**：统计系统注入的总字符与"每轮注入"（技能清单、会话上下文等），并用 `injected_per_turn_chars` 判阈值——真正的大头不在这条 `system/message` 上。
- `root_cause` / `impact` 字段：每条 finding 都带根因（含 E1/E2/E3 与 `hypothesis` 标记）和影响，模型不必自己编。
- `min_calls_rate` / `min_turns_abort` / `loop_high` / `spawn_prompt_min_hits` 四个阈值，用来压掉小样本误报。

### Changed
- **R14 重写**：只统计发起型委派（`subagent`/`subagent_fork`/`task`…），按目标/输入/输出/验收等结构词判定；`wait_agent`/`send_message`/`list_agents` 归控制面不再参与。删掉"父会话无子代理记录 = 委派没落地"这条错误判据。
- **R04 收紧**：`turns < 10` 不评，占比不到阈值不报，200 轮里 1 次中止不再报 medium。
- **R12 收紧**：只数真实用户约束，且排除表格行、纯标题、问句、引用块；系统提示词规模改为软信号。
- **R01 小样本降级**：总调用 < 20 时最多 low，并在标题注明样本不足。
- **信号总表读阈值**：`_signals(th)` 全部改用 `--config` 可覆盖的阈值，不再硬编码 60/85/480s。
- `--list` 行名：裸 UUID 的子会话目录截 8 位、`session-` 前缀截 16 位，不再全部同名；病灶分按调用数归一化，长会话不再靠体量挤到前面；超限时明示"只扫描了最近的 N 个"。
- `delegation_calls` 的 args 保留 4000 字符（400 会把结构化提示词截断，导致 R14 误判）。
- 约束抽取排除表格行/标题/问句，并按"句首 + 来源"去重。

### Fixed
- `report()` 幂等：`results_without_call` 改为报告时按字典差集计算，重复调用 report 不再自增。
- 通用模式（非 DSH）错误聚类改用错误正文而不是调用参数。
- `--check` 传目录时给明确提示（"目录请用 --list"），不再抛 `PermissionError`。
- 解压前按 `MAX_INFLATE_BYTES` 拒绝超大压缩包/未压缩文件，避免先把内存撑爆。
- `pyproject.toml` 补 `Homepage` 占位说明与 `py.typed`。
- 锚点补 `seq`：重试、审批、压缩、后台任务、轮次、重复调用、长间隔、只读窗口、约束冲突全部带 `event=<seq>`，行号漂移时以 seq 为准。
- 测试从 63 增至 66 条，覆盖 R14 结构判定、R19 冲突证据、父子关联、约束过滤、阈值影响信号表。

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
