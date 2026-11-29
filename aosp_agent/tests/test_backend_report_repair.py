"""Local report corrections preserve claims and retain immutable-source gates."""
import copy
import json
import unittest

from aosp_agent.assessment_repair import apply_repair, digest, REPAIR_SCHEMA
from aosp_agent.engine import AospBackportAgent, AssessmentError
from aosp_agent.execution_budget import ACTIVE_EXECUTION, ExecutionBudget
from aosp_agent.platform_evidence import definition_present, signature_call_present
from aosp_agent.prompts import IMPACT_SCHEMA
from engine_fixtures import GitFixture, ScriptedRuntime


class ReportRuntime(ScriptedRuntime):
    def __init__(self, outputs):
        super().__init__(outputs[0])
        self.outputs = outputs

    def run(self, prompt, read_only, output_schema=None):
        self.calls.append({'prompt': prompt, 'schema': output_schema})
        response = self.outputs[len(self.calls) - 1]
        return {'status': 'completed', 'final_response': json.dumps(response),
                'output': copy.deepcopy(response)}


class BackendReportRepairTest(unittest.TestCase):
    def test_misplaced_field_moves_without_dropping_claim(self):
        with GitFixture() as fx:
            original = fx.assessment()
            broken = copy.deepcopy(original)
            broken['misplaced_causal_chain'] = broken.pop('causal_chain')
            correction = {'base_sha256': digest(broken), 'replacements': [],
                          'moves': [{'from': '/misplaced_causal_chain', 'path': '/causal_chain'}]}
            self.assertEqual(apply_repair(broken, correction, schema=IMPACT_SCHEMA), original)
            self.assertIn('misplaced_causal_chain', broken)
            runtime = ReportRuntime([broken, correction])
            agent = AospBackportAgent(fx.source_root, fx.run_root, fx.case(), runtime_factory=runtime.factory)
            result = agent.run(impact_only=True, max_attempts=2)
            self.assertEqual(result['status'], 'AFFECTED')
            self.assertEqual(runtime.calls[1]['schema'], REPAIR_SCHEMA)
            self.assertTrue((agent.run_dir / 'impact-repair-2.json').exists())
            self.assertEqual(result['impact_report_rejections'][0]['diagnostic']['category'], 'REPORT_SCHEMA')

    def test_moves_cannot_discard_required_fields_or_overwrite_evidence(self):
        with GitFixture() as fx:
            raw = fx.assessment()
            for source, destination in (('/evidence', '/unused'),
                                        ('/evidence/0', '/causal_chain'),
                                        ('/causal_chain', '/reasoning')):
                correction = {'base_sha256': digest(raw), 'replacements': [],
                              'moves': [{'from': source, 'path': destination}]}
                before = copy.deepcopy(raw)
                with self.assertRaises(AssessmentError):
                    apply_repair(raw, correction, schema=IMPACT_SCHEMA)
                self.assertEqual(raw, before)

    def test_invalid_move_gets_the_remaining_backend_correction(self):
        with GitFixture() as fx:
            seed = fx.assessment()
            seed['misplaced_chain'] = seed.pop('causal_chain')
            correction = {'base_sha256': digest(seed), 'replacements': []}
            invalid = {**correction, 'moves': [{'from': '/evidence/0/missing', 'path': '/causal_chain'}]}
            valid = {**correction, 'moves': [{'from': '/misplaced_chain', 'path': '/causal_chain'}]}
            runtime = ReportRuntime([seed, invalid, valid])
            agent = AospBackportAgent(fx.source_root, fx.run_root, fx.case(), runtime_factory=runtime.factory)
            result = agent.run(impact_only=True, max_attempts=3)
            self.assertEqual(result['status'], 'AFFECTED')
            self.assertEqual(len(runtime.calls), 3)
            self.assertIn('/evidence/0/missing', runtime.calls[2]['prompt'])
            self.assertIn(digest(seed), runtime.calls[2]['prompt'])
            self.assertFalse((agent.run_dir / 'impact-report-2.json').exists())

    def test_local_shape_fix_cannot_pass_fabricated_source(self):
        with GitFixture() as fx:
            raw = fx.assessment()
            raw['evidence'][0]['excerpt'] = 'invented source'
            correction = {'base_sha256': digest(raw), 'replacements': [
                {'path': '/reasoning', 'value_json': json.dumps('Changed wording, same unsupported proof.')} ]}
            runtime = ReportRuntime([raw, correction])
            agent = AospBackportAgent(fx.source_root, fx.run_root, fx.case(), runtime_factory=runtime.factory)
            ledger = ExecutionBudget(fx.root / 'ledger', 'fixture', limits={'report_corrections': 3})
            token = ACTIVE_EXECUTION.set(ledger)
            try:
                with self.assertRaisesRegex(AssessmentError, 'excerpt does not exist'):
                    agent.run(impact_only=True, max_attempts=6)
            finally:
                ACTIVE_EXECUTION.reset(token)
            self.assertEqual(len(runtime.calls), 2)
            saved = json.loads(ledger.path.read_text())
            self.assertEqual(saved['consumed']['report_corrections'], 1)
            self.assertNotIn('candidate_turns', saved['consumed'])

    def test_retiring_a_causal_claim_cannot_keep_an_affected_verdict(self):
        with GitFixture() as fx:
            raw = fx.assessment()
            correction = {'base_sha256': digest(raw), 'replacements': [], 'retire_causal_claim': True}
            with self.assertRaisesRegex(AssessmentError, 'UNKNOWN'):
                apply_repair(raw, correction, schema=IMPACT_SCHEMA)
            correction['replacements'] = [{'path': '/status', 'value_json': '"UNKNOWN"'}]
            with self.assertRaisesRegex(AssessmentError, 'unresolved proof step'):
                apply_repair(raw, correction, schema=IMPACT_SCHEMA)

    def test_single_correction_receives_all_independent_evidence_errors(self):
        with GitFixture() as fx:
            raw = fx.assessment()
            broken = copy.deepcopy(raw)
            broken['evidence'][0]['excerpt'] = 'invented target excerpt'
            broken['evidence'][2]['path'] = 'outside.py'
            broken['causal_chain']['external_behavior_assumptions'] = ['An unseen caller may bypass this check']
            correction = {'base_sha256': digest(broken), 'replacements': [
                {'path': '/evidence/0/excerpt', 'value_json': json.dumps(raw['evidence'][0]['excerpt'])},
                {'path': '/evidence/2/path', 'value_json': json.dumps(raw['evidence'][2]['path'])},
                {'path': '/status', 'value_json': '"UNKNOWN"'},
                {'path': '/proof_steps/0/resolved', 'value_json': 'false'},
                {'path': '/proof_steps/0/resolution', 'value_json': '"The caller has not been verified."'},
            ], 'retire_causal_claim': True}
            runtime = ReportRuntime([broken, correction])
            agent = AospBackportAgent(fx.source_root, fx.run_root, fx.case(), runtime_factory=runtime.factory)
            result = agent.run(impact_only=True, max_attempts=2)
            self.assertEqual(result['impact_decision'], 'unknown')
            rejection, = result['impact_report_rejections']
            paths = [d['path'] for d in rejection['diagnostics']]
            self.assertEqual(paths, ['/evidence/0/excerpt', '/evidence/2/path',
                                     '/causal_chain/external_behavior_assumptions'])
            self.assertTrue(rejection['dependent_proof_deferred'])
            for path in paths:
                self.assertIn(path, runtime.calls[1]['prompt'])
            self.assertIn('relevant direct callers', runtime.calls[1]['prompt'])

    def test_clearing_behavior_without_linked_evidence_is_rejected(self):
        with GitFixture() as fx:
            raw = fx.assessment()
            raw['causal_chain']['external_behavior_assumptions'] = ['An unseen caller may bypass this check']
            repair = {'base_sha256': digest(raw), 'replacements': [
                {'path': '/causal_chain/external_behavior_assumptions', 'value_json': '[]'},
                {'path': '/evidence/0/claim', 'value_json': '"Same source with a new explanation."'},
            ]}
            with self.assertRaisesRegex(AssessmentError, 'new or corrected citation'):
                apply_repair(raw, repair, schema=IMPACT_SCHEMA)

    def test_explicit_constructor_signature_is_not_erased(self):
        source = 'package java.io; class File { File(String p, String c) { use(p,c); } }'
        entry = {'path': 'File.java', 'excerpt': source}
        self.assertTrue(definition_present('java.io.File(String,String)', entry))
        self.assertFalse(definition_present('java.io.File(String,int)', entry))
        self.assertFalse(definition_present('java.io.File(String)', entry))
        caller = {'path': 'Caller.java', 'excerpt':
                  'class Caller { Object make() { return new java.io.File("p", "c"); } }'}
        self.assertTrue(signature_call_present('java.io.File(String,String)', caller))
        self.assertFalse(signature_call_present('java.io.File(String,int)', caller))
        caller['excerpt'] = 'class Caller { Object make(Object a) { return new java.io.File(a,a); } }'
        self.assertFalse(signature_call_present('java.io.File(String,String)', caller))
        caller['excerpt'] = 'class Caller { Object make() { return new other.File("p","c"); } }'
        self.assertFalse(signature_call_present('java.io.File(String,String)', caller))


if __name__ == '__main__':
    unittest.main()
