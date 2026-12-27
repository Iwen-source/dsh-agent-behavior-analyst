# dsh-agent-behavior-analyst 风险排查报告

> 排查对象：`dsh-agent-behavior-analyst` 仓库（历史基线 v0.5.1；v0.5.12 完成历史欠账复核收口）
> 排查方式：全量阅读源码 + 文档/打包清单核对 + 针对可疑点写最小复现脚本实测
> 基线：修复前 `python -m unittest discover -s tests` → 173 tests OK（skipped=2）；修复后 182 tests OK（skipped=2）
> 结论：项目整体结构清晰、边界意识强；确认 10 个可复现/可证实的缺陷（R-01~R-10）、3 类设计风险（S-01~S-03）、2 处打包问题（P-01~P-02）与 4 处文档偏差（D-01~D-04）。R-01~R-10、P-01、D-01~D-04 已修复并补回归测试；S-01~S-03 与 P-02 记录为待决策/待验证项。

## 0. 这个项目是做什么的

一个 **AI Agent 会话日志复盘技能/插件**：把 DSH、Claude Code、Codex CLI、WorkBuddy、Antigravity 五端的会话日志解析成统一事件流，跑 R01–R20 规则，输出带 `L<行号> event=<序号>` 锚点的 Markdown 诊断报告和 Prompt/Workflow/配置补丁。核心价值是“结论可回查”，不是通用日志平台。

- 纯 Python 标准库（zstd 可选 `zstandard`），要求 Python ≥ 3.9。
- 三种分发形态：Python 包 + CLI、DSH 插件（`dsh/index.js` 注册技能）、Claude Code / Antigravity 插件清单。
- 安全设计：读取大小上限、符号链接保护、强制脱敏、`--redact-paths`、解压器只从绝对 PATH 查找且排除 CWD。

## 1. 风险清单总表

| 编号 | 严重度 | 类别 | 问题 | 状态 |
| --- | --- | --- | --- | --- |
| R-01 | 高 | 正确性 | R19 用子串匹配路径，`a/b.txt` 会误命中 `a/b.txt.bak` | 已修复，已验证 |
| R-02 | 中高 | 一致性 | 信号总表对小样本失败率直接打 hard，与 R01 的 `min_calls_rate` 降级口径冲突 | 已修复，已验证 |
| R-03 | 中 | 健壮性 | 合法的空 zstd 流被判定为“无法解码 zstd” | 已修复，已验证 |
| R-04 | 中 | 完整性 | `--check` 只把 4 类问题当阻断项，文档承诺的 seq 回退/未配对/坏参数不阻断 | 已修复，已验证 |
| R-05 | 中 | 健壮性 | 后缀为 `.zst` 但内容不是 zstd 时，静默按纯文本分析 | 已修复，已验证 |
| R-06 | 中低 | UX/优先级 | 配置文件里的 `top` 覆盖显式 `--top` | 已修复，已验证 |
| R-07 | 低 | 健壮性 | `event_meta` 把布尔值 `time: true` 当成 1ms | 已修复，已验证 |
| R-08 | 低 | 一致性 | `step/end` 没有时间戳时会把已有 end 清空（当前字段未被读取） | 已修复，已验证 |
| R-09 | 低 | 健壮性 | `collect_files` 排序时 `stat()` 无 OSError 保护，并发删除会让 `--list` 直接退出 1 | 已修复，代码核对 |
| R-10 | 低 | UX | `--format json --check/--list` 静默输出 Markdown | 已修复，已验证 |
| S-01 | 中 | 安全 | 解压器从 PATH 查找，PATH 中靠前的可写目录可被投毒 | 已修复（v0.5.12：受信系统目录白名单 + 拒绝可写目录） |
| S-02 | 中 | 安全 | 512MB 解压结果 + str + StringIO 复制，峰值可达 1.0–1.5GB（实测 6.00x） | 已修复（v0.5.12：流式解码，峰值降至 1.04–1.18x） |
| S-03 | 低 | 安全 | 脱敏是模式匹配，未知格式的密钥仍可能漏出 | 已加固（v0.5.12：扩充模式库 + 截断前脱敏 + `scan()` 默认脱敏；仍声明非数学保证） |
| P-01 | 低 | 打包 | npm `files` 未包含 `plugin.json` 与 `.claude-plugin/` | 已修复，npm pack 已验证 |
| P-02 | 低 | 打包 | Antigravity 的 `plugin.json` 顶层 `skills` 字段与目录发现规范 | 已按官方规范移除非标准顶层 `skills` 字段（v0.5.12）；真机宿主加载待实机验证 |
| D-01 | 低 | 文档 | README 规则表把 R02/R09 的维度写成“漂移” | 已修正 |
| D-02 | 低 | 文档 | Antigravity 的 prompt 口径漏写 `cache_write` | 已修正 |
| D-03 | 低 | 文档 | `--check` 的“六项”与实际阻断项不一致 | 已修正 |
| D-04 | 低 | 文档 | `.zstd` 报告的“大小”是压缩后字节数，未说明 | 已补充 |

## 2. 高/中优先级问题详情

### R-01 R19 路径子串误报（高）

**位置**：`skills/dsh-agent-behavior-analyst/scripts/scanlib/dsh.py:1168`（新增 `_path_hit`）、`:1320-1321`（命中判断）

```python
@staticmethod
def _path_hit(path, target):
    pattern = r"(?<![\w.-])" + re.escape(path)
    if not path.endswith("/"):
        pattern += r"(?![\w.-])"
    return re.search(pattern, target) is not None
```

**复现**（已实测）：约束句 `不要修改 a/b.txt`，压缩后执行 `write`，参数 `{"path": "a/b.txt.bak"}`，结果成功。报告仍产生：

```json
{"constraint": "不要修改 a/b.txt", "tool": "write", "path": "a/b.txt", ...}
```

**影响**：R19 是 E1 级“压缩后违反约束”结论，误报会直接冤枉一次正常写备份文件；同时 `p + "/"` 还会让目录约束 `data/` 命中 `metadata/`（左侧无边界）。反过来，精确命中仍然有效，所以修复只需加路径边界，不需要改触发条件。

**修复（已完成）**：把裸子串匹配换成带左右边界的正则：文件路径要求前后都不是 `[\w.-]`，目录路径要求左侧不是 `[\w.-]`。保留“相对路径可以出现在更长的绝对路径里”的宽松度（如 `/workspace/a/b.txt` 命中 `a/b.txt`），但拒绝 `.bak`、`2`、`metadata/` 这类扩写。回归测试：`RuleTests.test_r19_path_match_requires_a_boundary`。

### R-02 小样本失败率 hard 信号（中高）

**位置**：`skills/dsh-agent-behavior-analyst/scripts/scanlib/dsh.py:1353-1361`

```python
if total and errors / total >= t("error_rate_high", 0.15):
    if total >= t("min_calls_rate", 20):
        add("hard", "工具效率", "失败率偏高", ...)
    else:
        add("soft", "工具效率", "失败率偏高", ..., "（样本 %d < %d，仅软信号）")
```

**复现**（已实测）：只有 2 次工具调用、1 次失败（50%），`report["signals"]` 出现 `("hard", "失败率偏高")`；同一份报告里 R01 因 `total < min_calls_rate(20)` 只给 medium。SKILL.md 明确“样本 <20 只输出缺口”，信号表却先给了 hard。

**影响**：小样本会话被信号总表标成硬结论，使用者可能据此改 Prompt；与 R01 的降级逻辑自相矛盾。

**修复（已完成）**：hard 信号要求 `total >= min_calls_rate`；小样本但失败率过线时给 soft（并在 detail 里注明样本量），与 R01 的 medium 对齐。回归测试：`DshReportTests.test_small_sample_failure_rate_is_a_soft_signal`。

### R-03 空 zstd 流被误判为解码失败（中）

**位置**：`skills/dsh-agent-behavior-analyst/scripts/scanlib/reader.py:215, 241, 275`

```python
return data                  # 成功，允许 b""
...
if out is not None:          # 空 bytes 是合法输出
    return out, name
```

**复现**（已实测，Node 24 `zlib.zstdCompressSync(Buffer.from(""))` 生成合法空帧 `28 b5 2f fd 20 00 01 00 00`）：

```
empty zstd raised ReaderError: 无法解码 zstd。任选其一：...
```

**影响**：合法的空会话/空日志无法被读取，用户会被引导去安装 zstandard，实际是代码把“成功但 0 字节”和“解码失败”混为一谈。

**修复（已完成）**：`_run_decompressor` 成功时返回 `data`（可能是 `b""`），失败/非零退出返回 `None`；`_zstd_via_cli` 与 `decompress_zstd` 用 `is not None` 判断。这样空帧正常产出空文本，真正的解码失败仍回退/报错。回归测试：`ReaderTests.test_empty_zstd_stream_is_not_a_decode_failure`。

### R-04 `--check` 的阻断项与文档不一致（中）

**位置**：`skills/dsh-agent-behavior-analyst/scripts/scanlib/cli.py:230-249`；文档 `skills/dsh-agent-behavior-analyst/SKILL.md:174`、`README.md:80`

修复前代码只把四类当问题：无事件、坏行、缺事件、样本不足。文档承诺六项：坏行、seq 回退、缺事件、call/result 未配对、参数非法、样本判定。

**复现**（已实测）：41 个事件、15 次调用、1 处 seq 回退、样本判定 ok 的日志，`--check` 输出 `seq 回退 | 1`，但结论仍是“无阻断性问题”，退出码 0。

**影响**：把 `--check` 当作“分析前完整性门禁”的用户会漏掉日志损坏；与文档承诺直接冲突。

**修复（已完成）**：把 `seq_breaks`、`calls_without_result`（已排除在途）、`results_without_call`、`duplicate_results`、`bad_arguments` 加入 problems；文档同步改成“无事件、坏行、seq 回退、缺事件、未配对、重复结果、参数非法、样本不足，任何一项都阻断”。退出码语义保持：有问题 → 2。回归测试：`CliTests.test_check_blocks_on_seq_rollback`，并保留 `test_check_clean_file` 的 exit 0。

### R-05 `.zst` 后缀但非 zstd 内容被静默当文本（中）

**位置**：`reader.py:336-341` + `reader.py:264-267`

`read_as_zstd = is_zstd or suffix in (".zst", ".zstd")`；`decompress_zstd` 对非 magic 内容直接 `return raw, "plain"`。

**复现**（已实测）：文件 `bogus.zst` 写入 `not zstd at all\n`，`open_text` 正常返回文本，decoder=`plain/utf-8`，随后被当作普通日志分析。

**影响**：下载中断、错误改名、磁盘损坏的 `.zst` 文件不会报错，只会产出低质量/乱码报告，用户很难意识到输入已坏。

**修复（已完成）**：`open_text` 在后缀声明 zstd 但 magic 不匹配时抛 `ReaderError`，提示“后缀是 .zst 但内容不是 zstd，可能下载不完整”；magic 正确的文件行为不变。回归测试：`ReaderTests.test_zst_suffix_without_magic_is_rejected`。

### R-06 配置 `top` 覆盖显式 `--top`（中低）

**位置**：`cli.py:569`（`--top` 默认 `None`）、`cli.py:623`（`top = args.top if args.top is not None else ...`）

**复现**（已实测）：`--top 9 --config cfg.json`（cfg 里 `{"top": 2}`）→ 报告 `meta.top = 2`。

**影响**：CLI 显式参数被配置文件悄悄压掉，违反“显式 > 配置 > 默认”的直觉；用户以为表格被截断是数据问题。

**修复（已完成）**：`--top` 默认改为 `None`；`top = args.top if args.top is not None else int(config.get("top", 12))`。帮助文案保持“默认 12”。回归测试：`CliTests.test_explicit_top_beats_config`。

### R-07 `event_meta` 接受布尔时间（低）

**位置**：`model.py:77-81`

```python
if isinstance(ts, float):
    ts = int(ts * 1000) if ts < 1e11 else int(ts)
if isinstance(ts, bool) or not isinstance(ts, int):
    ts = None
```

**复现**（已实测）：`event_meta({"type": "x", "time": True})` → `('x', {...}, None, True)`。

**影响**：`True` 是 `int` 的子类，会被当成 1ms 参与 gap/span 计算；虽然正常日志不会这么写，但属于类型漏洞。

**修复（已完成）**：`if isinstance(ts, bool) or not isinstance(ts, int): ts = None`。回归测试：`ModelTests.test_bool_is_not_a_timestamp`。

### R-08 `step/end` 清空时间（低）

**位置**：`dsh.py:589-594`

```python
step["end"] = ts
```

**影响**：`step/end` 缺 `time` 时 `ts=None`，会把之前 `tool/call` 写入的 end 清空。当前 `step["end"]` 没有被 report 读取，属于潜在问题，但修成本极低。

**修复（已完成）**：`if ts is not None: step["end"] = ts`。回归测试：`DshReportTests.test_step_end_without_timestamp_keeps_previous_end`。

### R-09 `collect_files` 的 stat 竞态（低）

**位置**：`cli.py:282-288`

```python
files.sort(key=lambda item: item.stat().st_mtime, reverse=True)
```

**影响**：目录扫描到排序之间文件被删除/改名，`FileNotFoundError` 冒到 `main`，整个 `--list` 退出 1；一个坏文件拖垮整批体检。

**修复（已完成）**：排序键用 `try/except OSError` 返回 `0`，保留其余文件。属于竞态防护，未构造真实删除时序，已做代码核对。

### R-10 `--format json` 与 `--check/--list` 组合（低）

**位置**：`cli.py:550`（`_JSON_MODE`）、`:608`（`parser.error`）

`json_report = args.format == "json" and not (args.list or args.check)`，于是 JSON 请求被静默降级成 Markdown。

**影响**：脚本化调用方拿到 Markdown 会解析失败，且没有任何提示。

**修复（已完成）**：明确报错 `--check/--list 只支持 Markdown 输出`（退出码 2），不再静默降级。回归测试：`CliTests.test_json_check_combination_is_rejected`。

## 3. 安全与性能设计风险

### S-01 解压器 PATH 信任边界

`_decompressor_paths` 只接受绝对 PATH、排除 CWD，已经比“直接 search PATH”安全；但仍会执行 PATH 中靠前的可写目录里的 `node`/`zstd`/`7z`。在多用户机器或 PATH 被污染的环境里，这是本地代码执行面。

**建议**：文档明确“不要在不可信 PATH 下运行”；高安全场景优先 `pip install zstandard`（纯 Python 路径，不执行外部程序）。（注：已于 v0.5.12 修复，详见 §9。）

### S-02 解压内存峰值

`gzip/zstd` 路径把解压结果整体读成 `bytes`（≤512MB），再 `decode` 成 `str`（再一份），再 `StringIO(text)`（第三份）；最坏峰值约 1.0–1.5GB。输入上限能防“无限解压”，但防不住“大文件把内存打满”。

**建议**：已在 README/本报告记录为已知限制；真要修需改成流式解码，属于较大重构，本次不动。512MB 上限对常规会话日志足够。（注：已于 v0.5.12 改为流式解码，详见 §9。）

### S-03 脱敏是模式匹配

`sk-`、JWT、Bearer、AKIA、GitHub/Slack/Google token、PEM、邮箱、手机、内网 IP、用户目录都覆盖了；但自定义密钥格式、无前缀的随机串仍可能漏出。SKILL.md 已要求“对外分享前人工复核”，这个边界是合理的。

## 4. 打包与分发风险

### P-01 npm `files` 缺少插件清单

`package.json` 的 `files` 包含 `dsh/`、`skills/`、`cordis.patch.yml`、README/CHANGELOG/LICENSE，但没有根目录 `plugin.json` 和 `.claude-plugin/`。如果用户从 npm tarball 安装并期望 Claude Code / Antigravity 清单，会缺文件；走 git/npx 安装则不受影响。

**修复**：把 `plugin.json`、`.claude-plugin` 加入 `files`（体积可忽略）。

### P-02 Antigravity `plugin.json` 无 `skills` 字段

Claude Code 清单显式写了 `skills: ["./skills/dsh-agent-behavior-analyst"]`；Antigravity 的 `plugin.json` 只有元数据。是否靠 `skills/` 目录约定自动发现，取决于 Antigravity 宿主实现，当前环境无法验证。

**处理**：标为待验证，不臆测加字段；如果宿主要求显式声明，后续补 `skills` 即可。

### P-03 wheel 只含 CLI

`pyproject.toml` 的 `packages=["scanlib"]`，wheel 不含 `SKILL.md`/references；pip 安装后只有 `dsh-log-scan`。README 已说明“pip 是 CLI 入口，技能目录走 git/npx”，属于有意的分发设计，不是缺陷。

## 5. 文档偏差

| 编号 | 位置 | 现状 | 应改为 |
| --- | --- | --- | --- |
| D-01 | README.md:184,191 | R02 维度“漂移”、R09 维度“漂移” | R02=无效重试，R09=工具效率（已修正） |
| D-02 | references/supported-formats.md:33 | Antigravity `prompt = input_tokens + cache_read_tokens` | 还要加 `cache_write_tokens`（与 adapter 一致） |
| D-03 | SKILL.md:174 / README.md:80 | `--check` 六项都阻断 | 已改为：无事件、坏行、seq 回退、缺事件、call/result 未配对、结果无调用、重复结果、参数非法、样本不足全部阻断，文档同步（已修正） |
| D-04 | README/输出说明 | `.zstd` 报告“大小”未说明口径 | 注明是压缩文件字节数，不是解压后大小 |

## 6. 已排除的“假问题”

以下曾进入怀疑列表，经核对/实测不成立，记录避免后续重复排查：

1. `cli.py:305 retries = report.get("retry_count", 0)`：`dsh.py` 返回 `retry_count`，`generic.py` 也有，不是 bug。
2. `render.py` 的 `hit_pct is None → "None%"`：`dsh.py` 的 `usage_view["hit_pct"]` 恒为数字（无样本时 0.0），不会出现。
3. `cordis.patch.yml` 只写 `id/name`：DSH 的 bundle patch 里 `name` 是模块说明符，经 `package.json exports["."]` 解析到 `dsh/index.js`，patch 有效。
4. `dsh/index.js` 注册的记录不合法：DSH `validateRuntimeSkill` 只要求 kebab-case name、非空 description、合法 invocation，当前记录满足。
5. 无 `type` 的事件会让 `etype.replace` 崩溃：`event_meta` 返回 `str`，只会归入 `event_types[""]`。
6. `--link-subagents` 相对路径必失效：≥2 段的相对路径可以正常解析；裸文件名时没有“兄弟 workspace”可扫，返回空是设计结果。
7. `C:\...\app.asar\dsh` 目录读不到：那是 asar 内部路径，app.asar 是单文件；已改用 Node 解析 asar 验证，不是项目问题。

## 7. 修复结果与验收

| 编号 | 改动 | 回归测试 |
| --- | --- | --- |
| R-01 | `_path_hit` 加左右边界，替换 R19 的裸子串匹配 | `RuleTests.test_r19_path_match_requires_a_boundary` |
| R-02 | 失败率 hard 信号要求 `total >= min_calls_rate`，小样本降为 soft | `DshReportTests.test_small_sample_failure_rate_is_a_soft_signal` |
| R-03 | 空 zstd 输出不再被当成解码失败 | `ReaderTests.test_empty_zstd_stream_is_not_a_decode_failure` |
| R-04 | `--check` 纳入 seq 回退、未配对、结果无调用、重复结果、坏参数 | `CliTests.test_check_blocks_on_seq_rollback`；`test_check_clean_file` 保持 exit 0 |
| R-05 | 后缀 .zst 但 magic 不匹配时抛 `ReaderError` | `ReaderTests.test_zst_suffix_without_magic_is_rejected` |
| R-06 | 显式 `--top` 优先于配置文件 | `CliTests.test_explicit_top_beats_config` |
| R-07 | `event_meta` 拒绝布尔时间戳 | `ModelTests.test_bool_is_not_a_timestamp` |
| R-08 | `step/end` 无时间戳时保留已有 end | `DshReportTests.test_step_end_without_timestamp_keeps_previous_end` |
| R-09 | `collect_files` 排序容忍 `OSError` | 代码核对（竞态无法稳定复现） |
| R-10 | JSON 与 `--check/--list` 组合明确报错 | `CliTests.test_json_check_combination_is_rejected` |
| P-01 | npm `files` 加入 `plugin.json`、`.claude-plugin` | `npm pack --dry-run --json` 已确认两类文件都在 tarball 内 |
| D-01~D-04 | README/SKILL/supported-formats 文案修正 | 文本核对 |

修复前 173 tests OK；修复后 **182 tests OK（skipped=2）**。原有 `test_check_clean_file`、golden fixture 与 `--check` 干净样例均保持通过。

## 8. 验证命令

```powershell
# 全量单测（182 个）
python -m unittest discover -s tests

# 语法编译
python -m compileall -q skills/dsh-agent-behavior-analyst/scripts

# npm 分发包内容（确认 plugin.json / .claude-plugin / skills 都在）
npm pack --dry-run --json

# ruff 未安装时跳过；CI 用 ruff==0.17.6
python -m ruff check .
```

> 说明：本次排查用的 `.audit_tmp/` 临时脚本已删除，不进入仓库。

## 9. v0.5.12 历史欠账收口记录

| 编号 | 收口结论 | 实现与验证摘要 |
| --- | --- | --- |
| **S-01** | 已修复 | 外部解压器（仅在显式 `--allow-external-decompressors` 时启用）改为受信系统目录白名单并拒绝用户可写目录，堵住 `APPDATA\npm`、`Scoop\shims` 及前置可写目录投毒路径。 |
| **S-02** | 已修复 | 改用流式解码与 `TextIOWrapper(BytesIO)`，将 `tracemalloc` 解压内存峰值由实测 **6.00x** 降至 **1.04–1.18x**。 |
| **S-03** | 已加固（声明非保证） | 扩充凭据/PII 模式库（覆盖 18 位身份证、前缀凭据键、Base64 Bearer、`ASIA*`、PGP、`C:/Users/`、`/Users/`、零宽绕过与截断态 PEM），改为截断前脱敏，且 Python API `scan()` 默认开启脱敏；文档明确声明模式匹配非数学意义零泄露保证。 |
| **P-02** | 已修复（待实机验证） | 按 Antigravity 官方目录发现规范移除 `plugin.json` 中非标准顶层 `skills` 字段并同步单测与文档；真机 Antigravity 宿主动态加载仍标注为“待实机验证”。 |
