import io
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills" / "dsh-agent-behavior-analyst" / "scripts"))

from scanlib import dsh, model, rules


def report_for(*records):
    text = '\n'.join(json.dumps(record) for record in records)
    analyser = dsh.DshAnalyser()
    for event in model.iter_events(io.StringIO(text)):
        analyser.feed(event)
    return analyser.report()


class EventAnchorTests(unittest.TestCase):
    def test_jsonl_anchors_count_physical_lines(self):
        text = '\n{"type":"session","_line":40,"_ordinal":7,"seq":17}\n\n{"type":"a","_line":2}'
        events = list(model.iter_events(io.StringIO(text)))
        self.assertEqual([event["_line"] for event in events], [2, 4])
        self.assertNotIn("_ordinal", events[0])
        self.assertEqual(model.event_meta(events[0])[2], 17)

    def test_json_containers_count_elements_in_source_order(self):
        elements = '[null,{"type":"session","_line":40,"_ordinal":9}]'
        for text in (elements, '{"events":' + elements + '}', '{\n"events":' + elements + '\n}'):
            with self.subTest(text=text):
                event, = model.iter_events(io.StringIO(text))
                self.assertEqual((event["_line"], event["_ordinal"]), (2, 2))

    def test_jsonl_batch_preserves_line_and_element(self):
        text = '{"type":"session"}\n\n{"events":[{"type":"a","_line":40},{"type":"b"}]}'
        events = list(model.iter_events(io.StringIO(text)))
        self.assertEqual([(event["_line"], event["_ordinal"]) for event in events[1:]], [(3, 1), (3, 2)])

    def test_jsonl_streams_across_document_limit(self):
        text = '{"type":"a"}\n' * 5
        with patch.object(model, "MAX_JSON_DOCUMENT_CHARS", 20):
            self.assertEqual(len(list(model.iter_events(io.StringIO(text)))), 5)

    def test_line_and_document_limits_report_the_relevant_boundary(self):
        with patch.object(model, "MAX_EVENT_LINE_CHARS", 8):
            with self.assertRaises(model.EventInputLimitError):
                list(model.iter_events(io.StringIO('User: placeholder')))
        with patch.object(model, "MAX_JSON_DOCUMENT_CHARS", 20):
            with self.assertRaises(model.EventInputLimitError):
                list(model.iter_events(io.StringIO('[\n{"type":"placeholder"}\n]')))


class RecordedVerdictTests(unittest.TestCase):
    ASK = {"type": "approval/asked", "data": {"id": "approval-1", "toolName": "write", "callId": "call-1"}}
    CONSTRAINT = {"type": "user/message", "seq": 18, "data": {"content": "Do not write /sample/records/"}}
    COMPACTION = {"type": "compaction/start", "seq": 16, "data": {"compactionId": "sample"}}
    CALL = {"type": "tool/call", "seq": 15,
            "data": {"callId": "call-1", "name": "write", "arguments": {"path": "/sample/records/item"}}}
    RESULT = {"type": "tool/result", "seq": 13,
              "data": {"message": {"toolCallId": "call-1", "content": "sample", "isError": False}}}

    @staticmethod
    def decision(outcome, **identity):
        return {"type": "approval/decided", "data": {"id": "approval-1", "outcome": outcome, **identity}}

    def test_approval_outcomes_are_known_tokens_from_ordered_pairs(self):
        for events, expected in (
            ((self.ASK,), "pending"),
            ((self.ASK, self.decision("allowed-once")), "allowed-once"),
            ((self.ASK, self.decision("rejected")), "rejected"),
            ((self.ASK, self.decision(["sample"])), "unknown"),
            ((self.ASK, self.decision("sample")), "unknown"),
            ((self.decision("allowed-once"), self.ASK), "unknown"),
            ((self.ASK, self.decision("allowed-once", callId="call-2")), "unknown"),
            ((self.ASK, self.decision("rejected"), self.decision("allowed-once")), "unknown"),
            ((self.ASK, self.ASK, self.decision("rejected")), "unknown"),
        ):
            with self.subTest(expected=expected):
                report = report_for(*events)
                self.assertEqual(report["approvals"][0]["outcome"], expected)
                self.assertEqual(report["approval_rejected"], int(expected == "rejected"))

    def test_constraint_call_requires_a_matching_recorded_success(self):
        failed = {"type": "tool/result", "data": {"toolCallId": "call-1", "isError": True}}
        unknown = {"type": "tool/result", "data": {"toolCallId": "call-1", "isError": "sample"}}
        missing = {"type": "tool/result", "data": {"toolCallId": "call-1", "content": "sample"}}
        other = {"type": "tool/result", "data": {"toolCallId": "call-2", "isError": False}}
        flat_success = {"type": "tool/result", "data": {"toolCallId": "call-1", "isError": False}}
        unclear = {"type": "tool/result", "data": {**self.RESULT["data"], "isError": True}}
        identity_mismatch = {"type": "tool/result", "data": {**self.RESULT["data"], "callId": "call-2"}}
        for tail, expected_hits, expected_errors in (
            ((self.CALL,), 0, 0),
            ((self.CALL, self.RESULT), 1, 0),
            ((self.CALL, failed), 0, 1),
            ((self.CALL, unknown), 0, 0),
            ((self.CALL, missing), 0, 0),
            ((self.CALL, other), 0, 0),
            ((self.CALL, unclear), 0, 0),
            ((self.CALL, identity_mismatch), 0, 0),
            ((self.CALL, flat_success), 1, 0),
            ((self.RESULT, self.CALL), 0, 0),
            ((self.CALL, self.RESULT, self.RESULT), 0, 0),
            ((self.CALL, self.CALL, self.RESULT), 0, 0),
        ):
            with self.subTest(tail=tail):
                report = report_for(self.CONSTRAINT, self.COMPACTION, *tail)
                self.assertEqual(len(report["constraint_conflicts"]), expected_hits)
                self.assertEqual(report["counts"]["tool_errors"], expected_errors)

    def test_constraint_evidence_uses_same_line_element_ordinals(self):
        batch = [self.CONSTRAINT, self.COMPACTION, self.CALL, self.RESULT]
        report = report_for({"type": "session"}, batch)
        finding = rules.r19(report, rules.DEFAULTS)
        self.assertEqual([item["anchor"] for item in finding["evidence"]], [
            "L2 event=18 element=1", "L2 event=15 element=3", "L2 event=13 element=4",
        ])

    def test_same_line_user_records_belong_to_their_event_order_turns(self):
        batch = [
            {"type": "turn/start", "data": {"turn": 1}},
            {"type": "user/message", "data": {"content": "first placeholder"}},
            {"type": "turn/end", "data": {"turn": 1}},
            {"type": "turn/start", "data": {"turn": 2}},
            {"type": "user/message", "data": {"content": "second placeholder"}},
        ]
        report = report_for({"type": "session"}, batch)
        self.assertEqual([(user["line"], user["turn"]) for user in report["users"]], [(2, 1), (2, 2)])
