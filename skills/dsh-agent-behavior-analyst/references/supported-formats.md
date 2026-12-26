# 五端会话日志格式与字段映射速查

本技能原生支持以下 5 个 AI Agent 客户端的会话日志（自动探测，无需手动传格式参数），并统一复用 R01–R20 规则引擎、token 口径、脱敏与四块报告渲染。

## 1. 各客户端默认日志路径

| 客户端 | 识别标识 (`format`) | 默认日志路径 |
| --- | --- | --- |
| DeepSeek Harness (DSH) | `dsh-v4` | `<DSH 数据目录>/sessions/<workspace 编码>/<sessionId>/session.v4.jsonl.zstd` |
| Claude Code | `claude-code` | `~/.claude/projects/<project 编码>/<sessionId>.jsonl` |
| Codex CLI | `codex` | `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl` |
| WorkBuddy | `workbuddy` | `~/.workbuddy/projects/<project 编码>/<sessionId>.jsonl` |
| Antigravity (AGY) | `antigravity` | `~/.gemini/antigravity/brain/<conversation-id>/.system_generated/logs/transcript.jsonl` |
| 其他框架 / 纯文本 | `generic` | 任意 `.jsonl` / `.json` / `.log` / `.txt` 或 stdin |

## 2. 事件归一化映射（`scripts/scanlib/adapters.py`）

### Claude Code / WorkBuddy (`claude-code` / `workbuddy`)
- **探测特征**：`type` 为 `user` / `assistant` / `summary` / `system` 且带 `sessionId` / `uuid` / `parentUuid` 或 `message.content[]` 中的 `tool_use` / `tool_result`。路径包含 `.workbuddy` 时标为 `workbuddy`。
- **调用配对**：`assistant.message.content[].type == "tool_use"` 的 `id` ↔ `user.message.content[].type == "tool_result"` 的 `tool_use_id`，硬失败取 `is_error`。
- **token 口径**：`prompt = input_tokens + cache_read_input_tokens + cache_creation_input_tokens`，`cache_hit = cache_read / prompt`。
- **压缩事件**：`type == "summary"` 或 `subtype == "compact_boundary"` 映射为 `compaction/start|summary|end`。

### Codex CLI (`codex`)
- **探测特征**：含 `session_meta` 或 `response_item` / `event_msg` / `turn_context`（带 `payload` 对象）。
- **调用配对**：`response_item.payload.type` 为 `function_call` / `custom_tool_call`（`call_id`）↔ `function_call_output` / `custom_tool_call_output`（`call_id`）。硬失败取显式 `is_error` 或结构化 `exit_code != 0`。
- **token 口径**：读取 `event_msg.token_count` 的 `info.last_token_usage`；因 OpenAI 口径中 `input_tokens` 已包含 `cached_input_tokens`，适配器将其拆为 `inputTokens = max(0, input_tokens - cached)` 与 `cacheReadTokens = cached`，保证 `prompt` 不重复累加。
- **轮次与压缩**：`user_message` / `task_started` / `task_complete` / `turn_aborted` / `context_compacted` 分别映射轮次起止、中止原因与压缩。

### Antigravity (`antigravity`)
- **探测特征**：含 `USER_INPUT` / `PLANNER_RESPONSE` / `GENERIC` / `SYSTEM_MESSAGE` 及 `step_index` / `created_at`。
- **调用配对**：`PLANNER_RESPONSE.tool_calls[{name, args}]` 按序与后续 `GENERIC` 步骤配对；硬失败取 `GENERIC.status in (ERROR, FAILED, CANCELLED, ABORTED)`。
- **token 口径**：`input_tokens`（非缓存输入）+ `cache_read_tokens`（缓存读取）+ `cache_write_tokens`（缓存写入）构成 `prompt`，与 DSH v4 口径一致。
- **消息分类**：`USER_INPUT` 归真实用户，`SYSTEM_MESSAGE` 归系统注入。

## 3. 多端技能安装目录（`SKILL.md` 自动定位顺序）

仅自动搜索宿主注入路径与用户固定全局安装根，**绝不从当前工作目录（`./skills/...`、`./.agents/skills/...`）自动回退执行**；如需运行本地仓库开发态副本，请显式设置 `DSH_SKILL_DIR` 环境变量或由用户直接指定绝对路径。

1. `${CLAUDE_SKILL_DIR}`（Claude Code 替换）或 DSH 插件适配层注入的实际目录
2. `${DSH_SKILL_DIR}`（调用方或开发态显式指定的受信任技能目录）
3. `~/.agents/skills/dsh-agent-behavior-analyst`（通用全局）
4. `~/.claude/skills/dsh-agent-behavior-analyst`（Claude Code 全局）
5. `${CODEX_HOME:-~/.codex}/skills/dsh-agent-behavior-analyst`（Codex 全局）
6. `~/.workbuddy/skills/dsh-agent-behavior-analyst`（WorkBuddy 全局）
7. `~/.gemini/config/skills/dsh-agent-behavior-analyst` / `~/.gemini/config/plugins/dsh-agent-behavior-analyst/skills/dsh-agent-behavior-analyst` / `~/.gemini/antigravity/skills/dsh-agent-behavior-analyst`（Antigravity 全局与原生插件）
8. `${DSH_HOME:-~/.dsh}/skills/dsh-agent-behavior-analyst` / `~/.dsh/skills/dsh-agent-behavior-analyst`（DSH 全局）
