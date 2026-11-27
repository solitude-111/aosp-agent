import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from aosp_agent.case import Case
from aosp_agent.location_handoff import backend_report_schema
from aosp_agent.prompts import IMPACT_SCHEMA, SYSTEM, backport_prompt, impact_prompt
from aosp_agent.sandbox_scope import ModelScope
from aosp_agent.tool_broker import ToolBroker


class ImpactPromptContractTest(unittest.TestCase):
    case = Case("CVE-2099-12345", "AOSP", "frameworks/base", "a" * 40, "b" * 40, "c" * 40)

    def test_full_report_uses_the_active_envelope_and_standalone_keeps_its_schema(self):
        bare = impact_prompt(self.case)
        self.assertIn(json.dumps(IMPACT_SCHEMA, ensure_ascii=False), bare)
        raw = impact_prompt(self.case, response_schema=IMPACT_SCHEMA)
        self.assertIn("top-level status", raw)
        self.assertNotIn("impact.status", raw)
        wrapped = impact_prompt(self.case, response_schema=backend_report_schema([]))
        self.assertIn("impact.status", wrapped)
        self.assertIn("impact.evidence", wrapped)
        self.assertNotIn("top-level status", wrapped)
        self.assertNotIn(json.dumps(IMPACT_SCHEMA, ensure_ascii=False), wrapped)
        self.assertIn("external_behavior_assumptions must be []", wrapped)

    def test_prompt_tools_match_broker_and_write_scope(self):
        source_instructions = SYSTEM + impact_prompt(self.case) + backport_prompt(self.case)
        self.assertIn("aosp_source", source_instructions)
        for wrapper in ("locate-symbol", "view-code", "hunk-history", "show-commit"):
            self.assertNotIn(wrapper, source_instructions)
        with TemporaryDirectory() as root:
            candidate = str(Path(root).resolve() / "candidate.java")
            reader = ToolBroker(ModelScope((root,)), None)
            writer = ToolBroker(ModelScope((root,), (candidate,)), None)
            self.addCleanup(reader.close)
            self.addCleanup(writer.close)
            self.assertNotIn("aosp_write_file", reader.instructions())
            self.assertIn("read-only", reader.instructions())
            self.assertIn("aosp_write_file", writer.instructions())
            self.assertIn("read-only turn", writer.instructions())
            self.assertIn(candidate, writer.instructions())
