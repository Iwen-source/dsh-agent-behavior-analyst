# Changelog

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
