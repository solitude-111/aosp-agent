import asyncio
import json
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from aosp_agent.retrieval import ACTIVE_BUDGET, ExclusionReviewBudgetExceeded
from aosp_agent.sdk_runtime import CodexRuntime, CodexRuntimeError


class FakeHandle:
    id = "turn-1"

    def __init__(self, mode):
        self.mode = mode
        self.interrupted = False

    async def interrupt(self):
        self.interrupted = True

    async def stream(self):
        if self.mode == "timeout":
            await asyncio.sleep(5)
        if self.mode == "missing_completion":
            return
        texts = {
            "completed": '{"verdict":"ready"}',
            "deepseek_nullable": ('{"answer":"ok","optional":null,'
                                  '"nested":{"required":"yes","optional":null}}'),
            "deepseek_simple_nullable": '{"answer":"ok","optional":null}',
            # GLM's observed tail slip: complete body, misordered closers.
            "broken_tail": '{"verdict":"ready"}]}',
            # The real signature from CVE-2025-48533 mb-003 (limitations tail).
            "glm_tail": ('{"status":"AFFECTED","evidence":[],"reasoning":"r",'
                         '"limitations":["...lazy fetching disabled."}]}'),
            # Truncation: string left open — repair must decline.
            "truncated": '{"verdict": "uncl',
            "broken_json": '{"status": "AFFECTED", "evidence": []',
            # A complete JSON object followed by trailing prose (the
            # seven-410ea70/CVE-2025-48533 correction-turn signature:
            # "Extra data: line 1 column 3697").
            "json_plus_trailing": '{"verdict":"ready"} trailing prose the model appended',
            # Two complete JSON documents: the second may be the model's
            # corrected answer, so prefix recovery must decline.
            "two_documents": '{"verdict":"draft"} {"verdict":"ready"}',
            "schema_envelope": (
                '{"type":"object","additionalProperties":false,'
                '"properties":{"verdict":"ready"}}'),
        }
        text = texts.get(self.mode, texts["completed"])
        if self.mode == "deltas":
            for method in ("item/reasoning/textDelta", "item/agentMessage/delta"):
                yield types.SimpleNamespace(method=method, payload={"delta": "incremental text"})
        item = {"type": "agentMessage", "phase": "final_answer", "text": text}
        yield types.SimpleNamespace(method="item/completed", payload={"item": item})
        yield types.SimpleNamespace(method="thread/tokenUsage/updated", payload={"token_usage": {"total": {"total_tokens": 123}}})
        error = {"message": "HTTP 401 Unauthorized"} if self.mode == "failed" else None
        status = "failed" if error else "interrupted" if self.mode == "interrupted" else "completed"
        yield types.SimpleNamespace(method="turn/completed", payload={"turn": {"id": self.id, "status": status, "error": error}})


class FakeThread:
    id = "thread-1"

    def __init__(self, mode):
        self.mode = mode
        self.calls = []
        self.handle = None

    async def turn(self, prompt, **kwargs):
        self.calls.append({"prompt": prompt, **kwargs})
        mode = self.mode
        if mode == "fix_once":
            mode = "broken_json" if len(self.calls) == 1 else "completed"
        elif mode == "trunc_then_ok":
            mode = "truncated" if len(self.calls) == 1 else "completed"
        elif mode == "two_docs_then_ok":
            mode = "two_documents" if len(self.calls) == 1 else "completed"
        self.handle = FakeHandle(mode)
        return self.handle


class FakeCodex:
    def __init__(self, config, mode):
        self.thread = FakeThread(mode)
        self.metadata = {"serverInfo": {"version": "fake"}}
        self.closed = False
        self.starts = []

    async def __aenter__(self):
        return self

    async def thread_start(self, **kwargs):
        self.starts.append(kwargs)
        return self.thread

    async def close(self):
        self.closed = True


class RuntimeTest(unittest.TestCase):
    def run_fake(self, mode, *, schema=None, timeout=1, model=None, model_provider=None,
                 defer_schema_errors=False):
        fake = None

        def factory(config):
            nonlocal fake
            fake = FakeCodex(config, mode)
            return fake

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch("openai_codex.AsyncCodex", factory):
                runtime = CodexRuntime(root / "events.jsonl", turn_timeout=timeout,
                                       model=model,
                                       model_provider=model_provider,
                                       env={"TEST_API_KEY": "example-secret-value"})
                runtime.defer_schema_errors = defer_schema_errors
                try:
                    with runtime:
                        runtime.start(root, "defensive patch review")
                        result = runtime.run("Read evidence, example-secret-value", output_schema=schema)
                        runtime.run("Review", read_only=False)
                except CodexRuntimeError as exc:
                    result = exc
            log = (root / "events.jsonl").read_text()
            self.assertNotIn("example-secret-value", log)
            events = [json.loads(line) for line in log.splitlines()]
            self.assertTrue(fake.closed)
            return result, fake, events

    def test_streamed_turn_and_permissions(self):
        result, fake, events = self.run_fake("completed", schema={"type": "object", "required": ["verdict"], "properties": {"verdict": {"type": "string"}}, "additionalProperties": False})
        self.assertEqual(result["output"], {"verdict": "ready"})
        self.assertEqual(result["usage"]["total"]["total_tokens"], 123)
        # Unspecified model/effort must be omitted so the Codex config
        # (~/.codex/config.toml, e.g. GLM glm-5.3) stays in control.
        self.assertNotIn("model", fake.starts[0])
        self.assertNotIn("model_provider", fake.starts[0])
        self.assertEqual(fake.starts[0]["approval_mode"].value, "deny_all")
        self.assertNotEqual(fake.thread.calls[0]["sandbox"], fake.thread.calls[1]["sandbox"])
        self.assertNotIn("model", fake.thread.calls[0])
        self.assertNotIn("effort", fake.thread.calls[0])
        self.assertTrue(any(event.get("method") == "item/completed" for event in events))

    def test_stream_log_keeps_completed_items_instead_of_text_deltas(self):
        result, _, events = self.run_fake("deltas")
        self.assertEqual(result["final_response"], '{"verdict":"ready"}')
        methods = {event.get("method") for event in events}
        self.assertIn("item/completed", methods)
        self.assertIn("turn/completed", methods)
        self.assertNotIn("item/reasoning/textDelta", methods)
        self.assertNotIn("item/agentMessage/delta", methods)

    def test_explicit_model_and_effort_are_forwarded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch("openai_codex.AsyncCodex", lambda config: FakeCodex(config, "completed")):
                with CodexRuntime(root / "events.jsonl", model="glm-5.3",
                                  model_provider="ZAI", reasoning_effort="high") as runtime:
                    runtime.start(root, "instructions")
                    runtime.run("prompt")
            self.assertEqual(runtime._codex.starts[0]["model"], "glm-5.3")
            self.assertEqual(runtime._codex.starts[0]["model_provider"], "ZAI")
            self.assertEqual(runtime._codex.thread.calls[0]["model"], "glm-5.3")
            self.assertEqual(runtime._codex.thread.calls[0]["effort"], "high")

    def test_deepseek_strict_schema_nullables_are_wire_only(self):
        schema = {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "answer": {"type": "string"},
                "optional": {"type": "string"},
                "nested": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "required": {"type": "string"},
                        "optional": {"type": "string"},
                    },
                    "required": ["required"],
                },
            },
            "required": ["answer", "nested"],
        }
        original = json.loads(json.dumps(schema))
        result, fake, events = self.run_fake(
            "deepseek_nullable", schema=schema, model_provider="deepseek")
        self.assertEqual(result["output"], {"answer": "ok", "nested": {"required": "yes"}})
        self.assertEqual(schema, original)
        wire_schema = fake.thread.calls[0]["output_schema"]
        self.assertEqual(wire_schema["required"], ["answer", "nested", "optional"])
        self.assertEqual(wire_schema["properties"]["nested"]["required"],
                         ["optional", "required"])
        self.assertEqual(wire_schema["properties"]["optional"]["anyOf"][0], {"type": "null"})
        self.assertTrue(any(event.get("event") == "deepseek_schema_compat" for event in events))

    def test_nullable_cleanup_is_not_used_for_other_providers(self):
        schema = {
            "type": "object",
            "additionalProperties": False,
            "properties": {"answer": {"type": "string"}, "optional": {"type": "string"}},
            "required": ["answer"],
        }
        result, fake, _ = self.run_fake("deepseek_nullable", schema=schema)
        self.assertIsInstance(result, CodexRuntimeError)
        self.assertEqual(result.kind, "INVALID_OUTPUT")
        self.assertEqual(fake.thread.calls[0]["output_schema"], schema)

    def test_deepseek_model_slug_alone_enables_schema_compat(self):
        schema = {
            "type": "object",
            "additionalProperties": False,
            "properties": {"answer": {"type": "string"}, "optional": {"type": "string"}},
            "required": ["answer"],
        }
        result, fake, _ = self.run_fake(
            "deepseek_simple_nullable", schema=schema, model="deepseek-flash",
            model_provider=None)
        self.assertEqual(result["output"], {"answer": "ok"})
        self.assertIn("optional", fake.thread.calls[0]["output_schema"]["required"])

    def test_failed_and_interrupted_turns_are_not_success(self):
        for mode, expected in (("failed", "AUTH_REQUIRED"), ("interrupted", "INTERRUPTED"), ("missing_completion", "INCOMPLETE_TURN")):
            with self.subTest(mode=mode):
                result, _, _ = self.run_fake(mode)
                self.assertIsInstance(result, CodexRuntimeError)
                self.assertEqual(result.kind, expected)

    def test_timeout_interrupts_and_closes(self):
        result, fake, events = self.run_fake("timeout", timeout=0.05)
        self.assertEqual(result.kind, "TIMEOUT")
        self.assertTrue(fake.thread.handle.interrupted)
        self.assertTrue(any(event["event"] == "turn_interrupt_requested" for event in events))

    def test_timeout_reports_the_exclusion_stage_when_its_budget_expires(self):
        async def timed_out():
            raise asyncio.TimeoutError

        for remaining, expected, kind in (
                (10, CodexRuntimeError, 'TIMEOUT'),
                (ExclusionReviewBudgetExceeded('review deadline reached'),
                 ExclusionReviewBudgetExceeded, 'EXCLUSION_REVIEW_TIME_EXHAUSTED')):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                runtime = CodexRuntime(Path(directory) / 'events.jsonl')
                runtime._loop = asyncio.new_event_loop()
                budget = Mock()
                budget.remaining.side_effect = [10, remaining]
                token = ACTIVE_BUDGET.set(budget)
                try:
                    with self.assertRaises(expected) as caught:
                        runtime._call(timed_out(), timeout=5)
                    self.assertEqual(caught.exception.kind, kind)
                    self.assertTrue(runtime._closed)
                    events = [json.loads(line) for line in runtime.events_path.read_text().splitlines()]
                    self.assertEqual(next(event['kind'] for event in events if event['event'] == 'runtime_error'), kind)
                finally:
                    ACTIVE_BUDGET.reset(token)
                    runtime.close()

    def test_invalid_structured_output_is_rejected(self):
        result, _, _ = self.run_fake("completed", schema={"type": "object", "required": ["missing"]})
        self.assertEqual(result.kind, "INVALID_OUTPUT")

    def test_parsed_schema_error_is_deferred_without_full_report_retry(self):
        result, fake, events = self.run_fake('completed', defer_schema_errors=True,
            schema={'type': 'object', 'properties': {'verdict': {'type': 'integer'}}})
        self.assertEqual(result.kind, 'INVALID_OUTPUT')
        self.assertEqual(result.details['parsed_output'], {'verdict': 'ready'})
        self.assertEqual(result.details['output_diagnostic']['path'], '/verdict')
        self.assertEqual(result.details['output_diagnostic']['category'], 'REPORT_SCHEMA')
        self.assertEqual(len(fake.thread.calls), 1)
        self.assertNotIn('output_retry', [event['event'] for event in events])

    def test_deferred_schema_mode_keeps_bounded_syntax_retry(self):
        result, fake, _ = self.run_fake('broken_json', defer_schema_errors=True,
                                       schema={'type': 'object'})
        self.assertEqual(result.details['output_diagnostic']['category'], 'JSON_SYNTAX')
        self.assertEqual(len(fake.thread.calls), 2)

    def test_malformed_json_gets_exactly_one_corrective_retry(self):
        # First reply has a JSON syntax slip (unclosed object); the corrective
        # re-ask must repair it without the caller seeing an error.
        result, fake, events = self.run_fake("fix_once", schema={
            "type": "object", "required": ["verdict"],
            "properties": {"verdict": {"type": "string"}}, "additionalProperties": False})
        self.assertEqual(result["output"], {"verdict": "ready"})
        self.assertTrue(result.get("corrected_after"))
        # run_fake performs a second plain run() after the structured one:
        # calls = [structured turn, corrective turn, plain "Review" turn].
        self.assertEqual(len(fake.thread.calls), 3)
        self.assertIn("JSON schema exactly", fake.thread.calls[1]["prompt"])
        self.assertTrue(any(event.get("event") == "output_retry" for event in events))

    def test_persistently_malformed_json_is_still_invalid(self):
        result, _, _ = self.run_fake("broken_json", schema={
            "type": "object", "required": ["verdict"],
            "properties": {"verdict": {"type": "string"}}, "additionalProperties": False})
        self.assertIsInstance(result, CodexRuntimeError)
        self.assertEqual(result.kind, "INVALID_OUTPUT")

    def test_tail_slip_is_repaired_without_model_roundtrip(self):
        # GLM's deterministic '"}]}' tail slip must be fixed in place: no
        # corrective turn, no INVALID_OUTPUT — but the repair is logged.
        # run_fake performs one structured run plus one plain run afterwards,
        # so exactly 2 turns means the structured one needed no corrective ask.
        for mode in ("broken_tail", "glm_tail"):
            with self.subTest(mode=mode):
                result, fake, events = self.run_fake(mode, schema={"type": "object"})
                self.assertNotIsInstance(result, CodexRuntimeError)
                self.assertTrue(result.get("json_repaired"))
                self.assertEqual(len(fake.thread.calls), 2)
                self.assertTrue(any(event.get("event") == "output_json_repaired" for event in events))

    def test_truncated_json_is_never_repaired(self):
        # A truncation (string left open) must be declined: the corrective
        # re-ask handles it instead of silently accepting a broken document.
        # 3 turns = truncated + corrective + the plain trailing run.
        result, fake, events = self.run_fake("trunc_then_ok", schema={"type": "object"})
        self.assertEqual(result["output"], {"verdict": "ready"})
        self.assertNotIn("json_repaired", result)
        self.assertEqual(len(fake.thread.calls), 3)
        self.assertFalse(any(event.get("event") == "output_json_repaired" for event in events))

    def test_schema_envelope_is_unwrapped_without_model_roundtrip(self):
        schema = {
            "type": "object", "required": ["verdict"],
            "properties": {"verdict": {"type": "string"}},
            "additionalProperties": False,
        }
        result, fake, events = self.run_fake("schema_envelope", schema=schema)
        self.assertEqual(result["output"], {"verdict": "ready"})
        self.assertTrue(result.get("schema_envelope_unwrapped"))
        self.assertEqual(len(fake.thread.calls), 2)
        self.assertTrue(any(event.get("event") == "output_schema_envelope_unwrapped" for event in events))

    def test_trailing_content_after_json_is_recovered_in_place(self):
        # seven-410ea70/CVE-2025-48533 lesson: one complete JSON object plus
        # trailing prose must be recovered from the prefix without a
        # corrective roundtrip; the schema validator still gates the value.
        schema = {
            "type": "object", "required": ["verdict"],
            "properties": {"verdict": {"type": "string"}},
            "additionalProperties": False,
        }
        result, fake, events = self.run_fake("json_plus_trailing", schema=schema)
        self.assertEqual(result["output"], {"verdict": "ready"})
        self.assertTrue(result.get("json_prefix_recovered"))
        self.assertEqual(len(fake.thread.calls), 2)
        self.assertTrue(any(event.get("event") == "output_json_prefix_recovered" for event in events))

    def test_second_json_document_blocks_prefix_recovery(self):
        # Two complete JSON documents: the dropped second document may be the
        # model's corrected answer, so recovery must decline and the
        # corrective re-ask resolves it. 3 turns = two documents + corrective
        # + the plain trailing run's arithmetic from the truncation test.
        schema = {
            "type": "object", "required": ["verdict"],
            "properties": {"verdict": {"type": "string"}},
            "additionalProperties": False,
        }
        result, fake, events = self.run_fake("two_docs_then_ok", schema=schema)
        self.assertEqual(result["output"], {"verdict": "ready"})
        self.assertNotIn("json_prefix_recovered", result)
        self.assertEqual(len(fake.thread.calls), 3)
        self.assertFalse(any(event.get("event") == "output_json_prefix_recovered"
                             for event in events))


if __name__ == "__main__":
    unittest.main()
