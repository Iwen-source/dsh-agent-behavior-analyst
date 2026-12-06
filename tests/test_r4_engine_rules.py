"""R4 regression tests for DSH parser and rule engine (D-04, D-09, D-10, D-12)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "skills", "dsh-agent-behavior-analyst", "scripts")
CLI = os.path.join(SCRIPTS_DIR, "dsh_log_scan.py")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from scanlib import cli, dsh, rules

BASE = 1796484000000


def _write_jsonl(tmp_dir, name, events):
    path = Path(tmp_dir) / name
    with open(path, "w", encoding="utf-8") as fh:
        for item in events:
            if isinstance(item, str):
                fh.write(item + "\n")
            else:
                fh.write(json.dumps(item, ensure_ascii=False) + "\n")
    return path


def _run_cli(*args):
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", CLI, *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace", env=env,
    )


class TestD04RedactBeforeTruncate(unittest.TestCase):
    """D-04: redact credentials before any truncation in dsh.py."""

    @staticmethod
    def _pem(repeat):
        return (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            + ("MIIEowIBAAKCAQEA" * repeat)
            + "\n-----END RSA PRIVATE KEY-----"
        )

    def test_long_pem_in_tool_result_and_user_message_redacted_e2e(self):
        pem_2500 = self._pem(160)
        pem_6500 = self._pem(420)
        events = [
            {"type": "session", "version": 4, "id": "d04-e2e", "createdAt": BASE},
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
            {"type": "user/message", "seq": 2, "time": BASE + 1100,
             "data": {"role": "user", "content": pem_6500}},
            {"type": "tool/call", "seq": 3, "time": BASE + 1200,
             "data": {"callId": "c1", "name": "read", "arguments": {"path": "id_rsa"}}},
            {"type": "tool/result", "seq": 4, "time": BASE + 1300,
             "data": {"message": {"toolCallId": "c1", "isError": True,
                                  "content": "Error: bad key " + pem_2500}}},
            {"type": "turn/end", "seq": 5, "time": BASE + 2000,
             "data": {"turn": 1, "reason": {"kind": "completed"}}},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            log = _write_jsonl(tmp, "d04.jsonl", events)
            for fmt in ("md", "json"):
                done = _run_cli(str(log), "--format", fmt)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertNotIn("BEGIN RSA PRIVATE KEY", done.stdout, fmt)
                self.assertNotIn("MIIEowIBAAKCAQEA", done.stdout, fmt)
                self.assertIn("[PRIVATE_KEY]", done.stdout, fmt)

    def test_long_pem_redacted_across_all_dsh_truncation_sites(self):
        pem_300 = self._pem(20)
        pem_4500 = self._pem(290)
        pem_13000 = self._pem(820)
        events = [
            {"type": "session", "version": 4, "id": "d04-sweep", "createdAt": BASE},
            {"type": "turn/start", "seq": 1, "time": BASE + 1000, "data": {"turn": 1}},
            {"type": "tool/call", "seq": 2, "time": BASE + 1100,
             "data": {"callId": "c1", "name": "subagent", "arguments": {"prompt": pem_4500}}},
            {"type": "tool/result", "seq": 3, "time": BASE + 1200,
             "data": {"message": {"toolCallId": "c1", "isError": True, "content": pem_4500}}},
            {"type": "assistant/attempt", "seq": 4, "time": BASE + 1300,
             "data": {"turn": 1, "stream": {"s1": {"type": "finish",
                                                   "reason": {"kind": "error",
                                                              "failure": {"message": pem_300}}}}}},
            {"type": "llm/retry", "seq": 5, "time": BASE + 1400,
             "data": {"turn": 1, "failure": {"code": "ERR", "message": pem_300}}},
            {"type": "approval/asked", "seq": 6, "time": BASE + 1500,
             "data": {"id": "a1", "toolName": "read", "callId": "c1", "reason": pem_300}},
            {"type": "job/settled", "seq": 7, "time": BASE + 1600,
             "data": {"jobId": "j1", "kind": "bg", "label": pem_300, "status": "failed"}},
            {"type": "subagent/descriptor", "seq": 8, "time": BASE + 1700,
             "data": {"mode": "fork", "label": pem_300}},
            {"type": "compaction/summary", "seq": 9, "time": BASE + 1800,
             "data": {"compactionId": "cmp1", "summary": pem_13000}},
            {"type": "turn/end", "seq": 10, "time": BASE + 2000,
             "data": {"turn": 1, "reason": {"kind": "completed"}}},
        ]
        analyser = dsh.DshAnalyser()
        for idx, ev in enumerate(events, 1):
            ev["_line"] = idx
            analyser.feed(ev)
        rep = analyser.report()
        dumped = json.dumps(rep, ensure_ascii=False)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", dumped)
        self.assertNotIn("MIIEowIBAAKCAQEA", dumped)
        self.assertIn("[PRIVATE_KEY]", dumped)
        # Compaction internal summary_text must also be redacted before 12000-char clip
        summary_text = analyser.compactions["cmp1"]["summary_text"]
        self.assertNotIn("BEGIN RSA PRIVATE KEY", summary_text)
        self.assertNotIn("MIIEowIBAAKCAQEA", summary_text)
        self.assertEqual(analyser.compactions["cmp1"]["summary_chars"], len(pem_13000))


if __name__ == "__main__":
    unittest.main()
