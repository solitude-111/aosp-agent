"""Production intent, bounded report-only repair and candidate selection."""
import hashlib
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from aosp_agent.discovery import diff_units
from aosp_agent.engine import AospBackportAgent
from aosp_agent.java_regions import JavaSource
from aosp_agent.lifecycle import RecoveryBlocked
from aosp_agent.mapped_coverage import _import_evidence
from aosp_agent.patch_intent import behavior_prompt
from aosp_agent.product_retry import ProductAttempts
from engine_fixtures import GitFixture, ScriptedRuntime, write_counter, FIXED
from test_diff_workflow import diff


class IntentTest(unittest.TestCase):
    def test_preflight_cues_are_bounded_and_deferred_tests_are_excluded(self):
        before = 'class Policy {\n  void apply() {\n    record();\n  }\n}\n'
        after = before.replace('    record();', '    if (ready) return;\n    state = 1;')
        source, = diff_units(diff('Policy.java', before, after))
        other = dict(source, id='test-id', path='Test.java')
        hint = behavior_prompt([source, other], {'test_obligations': {'test-id': {'status': 'UNCOVERED'}}})
        self.assertIn('if (ready)', hint)
        self.assertIn('record();', hint)
        self.assertIn('state = 1', hint)
        self.assertNotIn('test-id', hint)
        self.assertNotIn('HUNK-RESULT', behavior_prompt([source], {}, declarations=False))
        many = behavior_prompt([dict(source, id=str(i)) for i in range(500)], {}, declarations=False)
        self.assertLess(len(many.encode()), 4500)

    def test_imports_use_only_the_same_hunk_and_disjoint_allowed_ranges(self):
        path = 'Policy.java'
        before = ('package demo;\nimport a.A;\nimport a.B;\nimport a.C;\nimport a.D;\n'
                  'import a.E;\nimport a.F;\nclass Policy {}\n')
        after = before.replace('a.B', 'b.B').replace('a.F', 'b.F')
        donor = diff(path, before, after)
        left = dict(unit_id='u', action='edit', status='AFFECTED', path=path, line_start=2, line_end=3)
        right = dict(left, line_start=7, line_end=7)

        def check(regions, candidate=after):
            return _import_evidence(JavaSource(path, before), JavaSource(path, candidate),
                                    diff_units(diff(path, before, candidate)), left, donor, import_regions=regions)[0]

        self.assertTrue(check([right])['exact'])
        self.assertTrue(check([left, right, right])['exact'])
        self.assertIsNone(check([right], after.replace('b.F', 'b.B')))
        self.assertIsNone(check([right], after.replace('b.B', 'a.A')))
        for changed in (dict(unit_id='other'), dict(path='Other.java'), dict(action='read_dependency'),
                        dict(status='UNKNOWN'), dict(line_start=6, line_end=6)):
            self.assertIsNone(check([dict(right, **changed)]))
        self.assertIsNone(check([right, right], after.replace('b.F', 'a.F')))
        self.assertIsNone(check([right], before.replace('a.B', 'b.B').replace('a.D', 'b.F')))

    def test_verified_production_beats_more_test_changes_and_preserves_smaller_ties(self):
        flow = ProductAttempts(['repo'])
        def score(name, accepted, size, gap=None):
            child = SimpleNamespace(mapping_repository='repo', record={
                'patch_file': 'patch', 'patch_replay': 'pass', 'candidate_id': name, 'patch_sha256': name})
            coverage = {'expected': ['p', 't1', 't2'], 'accepted': accepted,
                        'production': {'expected': ['p'], 'accepted': list(set(accepted) & {'p'})},
                        'tests': {'t1': {}, 't2': {}}}
            claims = [{'id': 'p', 'target_evidence': {'donor_obligation_gaps': [
                {'id': 'o1', 'verdict': gap}]}}] if gap else []
            flow.consider(child, {'status': 'FAIL', 'patch_sha256': name, 'changed_lines': size,
                                  'claims': {'coverage': coverage, 'claims': claims}})
        score('confirmed', ['p'], 8)
        score('tests', ['t1', 't2'], 3)
        score('missing', ['p'], 1, 'MISSING')
        score('larger', ['p'], 12)
        self.assertEqual(flow.best['repo'][1][0], 'confirmed')
        score('smaller', ['p'], 5)
        self.assertEqual(flow.best['repo'][1][0], 'smaller')

    def test_exact_same_bytes_restore_selected_report_and_preserve_counterexamples(self):
        flow = ProductAttempts(['repo'])
        sha = hashlib.sha256(b'draft').hexdigest()
        record = dict(patch_file='file', patch_replay='pass', candidate_id='id', patch_sha256=sha)
        child = SimpleNamespace(mapping_repository='repo', record=record, _render_patch=lambda: 'draft',
                                _candidate_evidence=Mock())
        def consider(attempt, accepted, conflict=None):
            record.update(candidate_attempt_id=attempt, hunk_results=accepted)
            flow.consider(child, {'status': 'FAIL', 'patch_sha256': sha, 'semantic_counterexample': conflict,
                                  'claims': {'coverage': {'expected': ['h', 'other'], 'accepted': accepted}}})
        consider('first', ['h'])
        consider('last', [])
        self.assertTrue(flow.select(child))
        self.assertEqual(record['hunk_results'], ['h'])
        self.assertEqual(child._candidate_evidence.call_args.args[1]['selected_from_attempt'], 'first')
        consider('adverse', [], 'confirmed mismatch')
        consider('omitted', ['h'])
        self.assertTrue(flow.select(child))
        self.assertEqual(child._candidate_evidence.call_args.args[1]['semantic_counterexample'], 'confirmed mismatch')

    def test_unreviewed_guard_does_not_shrink_coverage_denominator(self):
        from fractions import Fraction
        from aosp_agent.candidate_delivery import _coverage
        from aosp_agent.patch_intent import behavior_score
        coverage = {'expected': ['p'], 'accepted': ['p'], 'expected_guards': ['g']}
        receipt = {'status': 'FAIL', 'patch_sha256': 's', 'claims': {'coverage': coverage}}
        for review in ({}, {'patch_sha256': 's', 'obligations': [{'id': 'g', 'verdict': 'unresolved'}]},
                       {'patch_sha256': 'other', 'obligations': [{'id': 'g', 'verdict': 'covered'}]}):
            receipt['repair_obligation_review'] = review
            self.assertEqual(behavior_score([receipt])[:3], (Fraction(1, 2), 0, -1))
            self.assertEqual(_coverage([{'coverage': receipt}])[1], Fraction(1, 2))

    def test_correction_is_read_only_bounded_and_bound_to_the_exported_patch(self):
        child = object.__new__(AospBackportAgent)
        child.case = SimpleNamespace(repository='repo')
        child._current_hunks = [{'id': 'f001-h001'}]
        child._sweep_tool_usage = Mock()
        child._render_patch = Mock(return_value='draft')
        child.record = {'patch_replay': 'pass', 'patch_sha256': hashlib.sha256(b'draft').hexdigest()}
        response = 'HUNK-RESULT f001-h001 implemented checked in target'
        runtime = Mock(turn_timeout=900)
        def run(prompt, *, read_only, output_schema):
            self.assertTrue(read_only)
            self.assertEqual(runtime.turn_timeout, 120)
            return {'status': 'completed', 'final_response': response}
        runtime.run.side_effect = run
        fix = child._correct_declarations
        self.assertEqual(fix(runtime, response, 'draft'), response)
        child.record['test_obligations'] = {'test-id': {'status': 'UNCOVERED'}}
        extra = response + '\nHUNK-RESULT test-id implemented deferred'
        self.assertEqual(fix(runtime, extra, 'draft'), extra)
        self.assertEqual(fix(runtime, '', 'stale'), '')
        runtime.run.assert_not_called()
        self.assertEqual(fix(runtime, '', 'draft'), response)
        self.assertEqual(fix(runtime, '', 'draft'), '')
        runtime.run.assert_called_once()
        self.assertEqual(runtime.turn_timeout, 900)
        child.record.pop('declaration_correction')
        runtime.run.side_effect = None
        runtime.run.return_value = {'status': 'completed', 'final_response': extra}
        wrapper = SimpleNamespace(runtime=runtime, run=runtime.run)
        self.assertEqual(fix(wrapper, '', 'draft'), extra)
        child.record.pop('declaration_correction')
        child._render_patch.return_value = 'modified'
        with self.assertRaises(RecoveryBlocked):
            fix(runtime, '', 'draft')

    def test_compiler_repair_marks_lost_evidence_but_keeps_the_build_verdict(self):
        from aosp_agent.candidate_delivery import _checks
        from aosp_agent.delivery import candidate_confidence
        from aosp_agent.patch_intent import check_preserved_behavior

        prior = dict(patch_sha256='old', preserve_hunks=['h'], preserve_obligations=['guard:1'])
        current = dict(status='PASS', patch_sha256='new',
                       claims={'coverage': {'expected': ['h'], 'accepted': ['h']},
                               'claims': [{'id': 'h', 'status': 'implemented'}]},
                       repair_obligation_review={'patch_sha256': 'new',
                           'obligations': [{'id': 'guard:1', 'verdict': 'covered'}]})
        check_preserved_behavior(current, prior)
        self.assertEqual(current['status'], 'PASS')
        current['repair_obligation_review']['patch_sha256'] = 'old'
        check_preserved_behavior(current, prior)
        member = {'row': {'identity': {'repository': 'repo'}, 'patch_sha256': 'new'},
                  'coverage': current, 'replay': {'status': 'pass'},
                  'verification': {'status': 'PASS', 'sufficient_for_validated': True,
                                   'patch_sha256': 'new', 'policy': {'satisfied': True}}}
        checks, _, reason, *_ = _checks([member], {}, False)
        self.assertEqual(checks['build'], 'PASS')
        self.assertEqual(checks['unverified_after_repair'], ['guard:1'])
        confidence = candidate_confidence(checks, selection='primary', reason=reason)
        self.assertEqual(confidence['level'], 'TENTATIVE')
        self.assertIn('guard:1', confidence['summary'])
        current['claims']['claims'][0]['status'] = 'need_not_ported'
        check_preserved_behavior(current, prior)
        self.assertEqual(current['unverified_after_repair'], ['h', 'guard:1'])

    def test_real_flow_repairs_ledger_without_a_second_write(self):
        import test_project_first as projects
        from test_location_handoff import location, impact_reply
        from test_product_retry_flow import QueueRuntime, product_runner, from_case
        with GitFixture() as fx:
            runner, prepared = product_runner(fx, failures=0)
            report = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
            mapping = QueueRuntime([(location(), None)])
            backend = ScriptedRuntime(report, [write_counter(FIXED)], patch_response='report incomplete')
            previous = backend.run
            def revised(prompt, read_only, output_schema=None):
                if read_only and 'Correct the HUNK-RESULT report only' in prompt:
                    return dict(status='completed', turn_id='correction',
                                final_response='HUNK-RESULT f001-h001 implemented target counter update')
                return previous(prompt, read_only, output_schema)
            backend.run = revised
            def factory(**options):
                return mapping if Path(options['events_path']).name == 'sdk-location-handoff.jsonl' else backend
            agent = from_case(fx.case(), fx.source_root, fx.run_root,
                              catalog=projects.ProjectFirstTest().catalog(fx), locate_first=True,
                              repository_keys=['repo'], max_rounds=1, candidate_attempts=6,
                              runtime_factory=factory, build_runner=runner, prepared_case=prepared)
            result = agent.run(verify=True, mechanical=False)
            self.assertEqual(result['status'], 'VALIDATED', result.get('error'))
            self.assertEqual(result['execution_budget']['consumed']['candidate_turns'], 1)
            self.assertEqual(len((fx.root / 'compiled').read_text().splitlines()), 1)
            self.assertEqual(result['candidate_delivery']['confidence']['checks']['coverage'], 'PASS')
