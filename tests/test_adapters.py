"""跨客户端日志适配器（Claude Code / WorkBuddy / Codex / Antigravity）与多端清单回归测试。"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = ROOT / "skills" / "dsh-agent-behavior-analyst"
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import scanlib  # noqa: E402
from scanlib import cli  # noqa: E402


def _write_jsonl(path, records):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n", encoding="utf-8")
    return path


class ClaudeCodeAndWorkBuddyAdapterTests(unittest.TestCase):
    def _sample_records(self):
        return [
            {
                "type": "user",
                "sessionId": "claude-sess-01",
                "uuid": "u-1",
                "cwd": "/home/dev/app",
                "version": "2.1.0",
                "timestamp": "2026-12-01T10:00:00.000Z",
                "message": {"role": "user", "content": "修复构建脚本报错，不要修改 data/ 目录"},
            },
            {
                "type": "assistant",
                "sessionId": "claude-sess-01",
                "uuid": "a-1",
                "parentUuid": "u-1",
                "timestamp": "2026-12-01T10:00:02.000Z",
                "message": {
                    "role": "assistant",
                    "model": "claude-sonnet-4-5",
                    "usage": {
                        "input_tokens": 1000,
                        "cache_read_input_tokens": 8000,
                        "cache_creation_input_tokens": 1000,
                        "output_tokens": 300,
                    },
                    "content": [
                        {"type": "tool_use", "id": "tu_1", "name": "Bash", "input": {"command": "pytest"}},
                    ],
                },
            },
            {
                "type": "user",
                "sessionId": "claude-sess-01",
                "uuid": "u-2",
                "parentUuid": "a-1",
                "timestamp": "2026-12-01T10:00:04.000Z",
                "message": {
                    "role": "user",
                    "content": [
                        {"type": "tool_result", "tool_use_id": "tu_1", "is_error": True,
                         "content": "Exit 1: token sk-abcdefghijklmnop leaked"},
                    ],
                },
            },
            {
                "type": "assistant",
                "sessionId": "claude-sess-01",
                "uuid": "a-2",
                "parentUuid": "u-2",
                "timestamp": "2026-12-01T10:00:06.000Z",
                "message": {
                    "role": "assistant",
                    "model": "claude-sonnet-4-5",
                    "usage": {
                        "input_tokens": 1200,
                        "cache_read_input_tokens": 8800,
                        "cache_creation_input_tokens": 0,
                        "output_tokens": 200,
                    },
                    "content": [
                        {"type": "tool_use", "id": "tu_2", "name": "Bash", "input": {"command": "pytest"}},
                    ],
                },
            },
            {
                "type": "user",
                "sessionId": "claude-sess-01",
                "uuid": "u-3",
                "parentUuid": "a-2",
                "timestamp": "2026-12-01T10:00:08.000Z",
                "message": {
                    "role": "user",
                    "content": [
                        {"type": "tool_result", "tool_use_id": "tu_2", "is_error": True, "content": "Exit 1 again"},
                    ],
                },
            },
            {
                "type": "summary",
                "sessionId": "claude-sess-01",
                "timestamp": "2026-12-01T10:00:10.000Z",
                "summary": "简短摘要",
            },
            {
                "type": "assistant",
                "sessionId": "claude-sess-01",
                "uuid": "a-3",
                "parentUuid": "u-3",
                "timestamp": "2026-12-01T10:00:12.000Z",
                "message": {
                    "role": "assistant",
                    "model": "claude-sonnet-4-5",
                    "content": [
                        {"type": "tool_use", "id": "tu_3", "name": "Read", "input": {"file_path": "setup.py"}},
                    ],
                },
            },
            {
                "type": "user",
                "sessionId": "claude-sess-01",
                "uuid": "u-4",
                "parentUuid": "a-3",
                "timestamp": "2026-12-01T10:00:14.000Z",
                "message": {
                    "role": "user",
                    "content": [
                        {"type": "tool_result", "tool_use_id": "tu_3", "is_error": False, "content": "ok"},
                    ],
                },
            },
        ]

    def test_claude_code_native_parsing_rules_and_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(Path(tmp) / "claude-sess-01.jsonl", self._sample_records())
            report, evaluation, _meta = cli.scan(str(path), mask_credentials=True)
            self.assertEqual(report["format"], "claude-code")
            self.assertEqual(report["counts"]["tool_calls"], 3)
            self.assertEqual(report["counts"]["tool_errors"], 2)
            self.assertEqual(report["integrity"]["calls_without_result"], 0)
            self.assertEqual(report["usage"]["prompt_max"], 10000)
            self.assertEqual(report["usage"]["hit_pct"], 84.0)
            self.assertEqual(len(report["compactions"]), 1)
            finding_ids = {f["id"] for f in evaluation["findings"]}
            self.assertIn("R02", finding_ids)
            out_md = Path(tmp) / "report.md"
            self.assertEqual(cli.main([str(path), "--allow-outside-session-roots", "--out", str(out_md)]), 0)
            md = out_md.read_text(encoding="utf-8")
            self.assertNotIn("sk-abcdefghijklmnop", md)
            self.assertIn("claude-code", md)

    def test_workbuddy_detected_by_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(Path(tmp) / ".workbuddy" / "projects" / "demo" / "wb.jsonl", self._sample_records())
            report, _evaluation, _meta = cli.scan(str(path))
            self.assertEqual(report["format"], "workbuddy")
            self.assertEqual(report["counts"]["tool_calls"], 3)
            self.assertEqual(report["counts"]["tool_errors"], 2)


class CodexAdapterTests(unittest.TestCase):
    def test_codex_rollout_parsing_tokens_and_abort(self):
        records = [
            {
                "timestamp": "2026-12-01T11:00:00.000Z",
                "type": "session_meta",
                "payload": {"id": "codex-001", "cwd": "/home/dev/repo", "cli_version": "0.42.0", "originator": "codex"},
            },
            {
                "timestamp": "2026-12-01T11:00:01.000Z",
                "type": "turn_context",
                "payload": {"model": "gpt-5-codex", "model_context_window": 200000},
            },
            {
                "timestamp": "2026-12-01T11:00:02.000Z",
                "type": "event_msg",
                "payload": {"type": "user_message", "message": "运行单元测试并修好失败用例"},
            },
            {
                "timestamp": "2026-12-01T11:00:03.000Z",
                "type": "event_msg",
                "payload": {
                    "type": "token_count",
                    "info": {
                        "model_context_window": 200000,
                        "last_token_usage": {
                            "input_tokens": 50000,
                            "cached_input_tokens": 40000,
                            "output_tokens": 500,
                            "reasoning_output_tokens": 200,
                            "total_tokens": 50700,
                        },
                    },
                },
            },
            {
                "timestamp": "2026-12-01T11:00:04.000Z",
                "type": "response_item",
                "payload": {"type": "function_call", "call_id": "call_1", "name": "shell", "arguments": '{"cmd":"pytest"}'},
            },
            {
                "timestamp": "2026-12-01T11:00:05.000Z",
                "type": "response_item",
                "payload": {"type": "function_call_output", "call_id": "call_1", "output": "Exit code: 1\nFAIL test_a"},
            },
            {
                "timestamp": "2026-12-01T11:00:06.000Z",
                "type": "response_item",
                "payload": {"type": "function_call", "call_id": "call_2", "name": "shell", "arguments": '{"cmd":"pytest"}'},
            },
            {
                "timestamp": "2026-12-01T11:00:07.000Z",
                "type": "response_item",
                "payload": {"type": "function_call_output", "call_id": "call_2", "output": '{"metadata":{"exit_code":1}}'},
            },
            {
                "timestamp": "2026-12-01T11:00:08.000Z",
                "type": "response_item",
                "payload": {"type": "custom_tool_call", "call_id": "call_3", "name": "apply_patch", "input": "*** Patch"},
            },
            {
                "timestamp": "2026-12-01T11:00:09.000Z",
                "type": "response_item",
                "payload": {"type": "custom_tool_call_output", "call_id": "call_3", "output": "Success"},
            },
            {
                "timestamp": "2026-12-01T11:00:10.000Z",
                "type": "event_msg",
                "payload": {"type": "turn_aborted", "reason": "user_cancelled"},
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(Path(tmp) / "rollout-2026-12-01.jsonl", records)
            report, evaluation, _meta = cli.scan(str(path))
            self.assertEqual(report["format"], "codex")
            self.assertEqual(report["counts"]["tool_calls"], 3)
            self.assertEqual(report["counts"]["tool_errors"], 2)
            self.assertEqual(report["integrity"]["calls_without_result"], 0)
            # OpenAI input_tokens (50000) already includes cached_input_tokens (40000) -> prompt must be 50000, not 90000
            self.assertEqual(report["usage"]["prompt_max"], 50000)
            self.assertEqual(report["usage"]["hit_pct"], 80.0)
            self.assertEqual(report["turn_reasons"].get("aborted"), 1)
            self.assertIn("R02", {f["id"] for f in evaluation["findings"]})


class AntigravityAdapterTests(unittest.TestCase):
    def test_antigravity_transcript_parsing_and_dir_resolution(self):
        records = [
            {
                "step_index": 0, "source": "USER", "type": "USER_INPUT", "status": "DONE",
                "created_at": "2026-12-02T05:00:00Z", "content": "请检查并修复日志解析脚本",
            },
            {
                "step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
                "created_at": "2026-12-02T05:00:02Z", "model": "gemini-4-neon-medium",
                "input_tokens": 2000, "cache_read_tokens": 18000, "output_tokens": 400,
                "tool_calls": [
                    {"name": "read_file", "args": {"Path": "/home/dev/a.py"}},
                    {"name": "run_command", "args": {"CommandLine": "pytest"}},
                ],
            },
            {
                "step_index": 2, "source": "MODEL", "type": "GENERIC", "status": "DONE",
                "created_at": "2026-12-02T05:00:03Z", "content": "file content ok",
            },
            {
                "step_index": 3, "source": "MODEL", "type": "GENERIC", "status": "ERROR",
                "created_at": "2026-12-02T05:00:04Z", "content": "Command exited with code 1",
            },
            {
                "step_index": 4, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
                "created_at": "2026-12-02T05:00:06Z", "model": "gemini-4-neon-medium",
                "input_tokens": 1000, "cache_read_tokens": 19000, "output_tokens": 200,
                "tool_calls": [
                    {"name": "run_command", "args": {"CommandLine": "pytest"}},
                ],
            },
            {
                "step_index": 5, "source": "MODEL", "type": "GENERIC", "status": "ERROR",
                "created_at": "2026-12-02T05:00:07Z", "content": "Command exited with code 1",
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            logs_dir = Path(tmp) / "brain" / "conv-12345678" / ".system_generated" / "logs"
            _write_jsonl(logs_dir / "transcript.jsonl", records)
            # Directory auto-resolution must find transcript.jsonl
            report, evaluation, _meta = cli.scan(str(logs_dir))
            self.assertEqual(report["format"], "antigravity")
            self.assertEqual(report["session"]["id"], "conv-12345678")
            self.assertEqual(report["counts"]["tool_calls"], 3)
            self.assertEqual(report["counts"]["tool_errors"], 2)
            self.assertEqual(report["integrity"]["calls_without_result"], 0)
            self.assertEqual(report["usage"]["prompt_max"], 20000)
            self.assertEqual(report["usage"]["hit_pct"], 92.5)
            self.assertIn("R02", {f["id"] for f in evaluation["findings"]})


class MultiClientManifestTests(unittest.TestCase):
    def test_antigravity_and_claude_plugin_manifests_valid_and_synced(self):
        agy = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
        claude = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        mp = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
        self.assertEqual(agy["name"], "dsh-agent-behavior-analyst")
        self.assertEqual(claude["name"], "dsh-agent-behavior-analyst")
        self.assertEqual(agy["version"], scanlib.__version__)
        self.assertEqual(claude["version"], scanlib.__version__)
        self.assertEqual(mp["metadata"]["version"], scanlib.__version__)
        self.assertEqual(mp["plugins"][0]["version"], scanlib.__version__)
        for rel in claude["skills"]:
            self.assertTrue((ROOT / rel / "SKILL.md").is_file())


if __name__ == "__main__":
    unittest.main()
