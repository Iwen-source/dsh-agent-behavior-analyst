"""v0.5.10: DSH 工具式压缩（compress）必须进入 §8，且与工具表数字自洽。

背景（真实事故）：session-77059be3 有 4 次 compress 调用，摘要正文写在
arguments.content 里；旧版扫描器只把它当普通工具调用，工具表数出 4 次，
§8 却写"（无数据）"——报告自相矛盾。本文件的用例锁死修复。
"""
import json
import os
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "skills", "dsh-agent-behavior-analyst", "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from scanlib import cli, render  # noqa: E402


def _write_session(path, compress_payloads):
    """造一个最小 dsh-v4 会话：1 轮 1 步，含若干 compress 调用。"""
    base = 1796484000000
    events = [
        {"type": "session", "version": 4, "id": "sess-compress", "createdAt": base},
        {"type": "turn/start", "seq": 1, "time": base + 1000, "data": {"turn": 1}},
    ]
    seq = 2
    for text in compress_payloads:
        args = {"content": text} if text is not None else {}
        events.append({
            "type": "tool/call", "seq": seq, "time": base + 1000 * seq,
            "data": {"turn": 1, "step": 1, "callId": "call_%d" % seq,
                     "name": "compress", "arguments": json.dumps(args, ensure_ascii=False)},
        })
        events.append({
            "type": "tool/result", "seq": seq + 1, "time": base + 1000 * seq + 5,
            "data": {"turn": 1, "step": 1,
                     "message": {"role": "tool", "toolCallId": "call_%d" % seq,
                                 "content": [{"type": "text", "text": "ok"}]}},
        })
        seq += 2
    events.append({"type": "turn/end", "seq": seq, "time": base + 1000 * seq,
                   "data": {"turn": 1, "reason": {"type": "completed"}}})
    with open(path, "w", encoding="utf-8") as handle:
        for ev in events:
            handle.write(json.dumps(ev, ensure_ascii=False) + "\n")


def _section8(markdown):
    body = markdown.split("## 8. 压缩与裁剪", 1)[1]
    return body.split("\n## 9.", 1)[0]


class TestV0510Compress(unittest.TestCase):
    def _scan(self, payloads):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "session.jsonl")
            _write_session(path, payloads)
            report, evaluation, meta = cli.scan(path)
            md = render.render_markdown(report, evaluation, meta, no_timestamp=True)
        return report, md

    def test_compress_call_becomes_compaction_row(self):
        """带 content 的 compress 调用必须登记成压缩行，字数取原文长度。"""
        text = "m1–m9 摘要：" + "压缩内容" * 100
        report, md = self._scan([text])
        self.assertEqual(len(report["compactions"]), 1)
        self.assertEqual(report["compactions"][0]["summary_chars"], len(text))
        sec8 = _section8(md)
        self.assertNotIn("（无数据）", sec8)
        self.assertIn(str(len(text)), sec8)

    def test_section8_matches_tool_table(self):
        """§8 登记的压缩行数必须等于工具表 compress 次数（自洽检查）。"""
        texts = ["a" * 120, "b" * 240, "c" * 360]
        report, md = self._scan(texts)
        self.assertEqual(len(report["compactions"]), 3)
        tool_row = [s for s in report["tools_all"] if s["name"] == "compress"][0]
        self.assertEqual(tool_row["calls"], 3)
        self.assertEqual(_section8(md).count("| #t"), 3)

    def test_compress_without_body_is_reported_as_missing_not_absent(self):
        """没有摘要正文时不许写"无数据"，必须说明"压缩发生了、摘要不可见"。"""
        report, md = self._scan([None])
        sec8 = _section8(md)
        self.assertNotIn("（无数据）", sec8)
        self.assertIn("compress", sec8)
        self.assertIn("摘要不可见", sec8)

    def test_other_tools_do_not_create_compaction(self):
        """回归：非 compress 工具不得生成压缩行。"""
        report, _md = self._scan([])
        self.assertEqual(report["compactions"], [])


if __name__ == "__main__":
    unittest.main()
