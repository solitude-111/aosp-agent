"""Exercise location-only handoff with actual pinned Git source and replay."""
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from aosp_agent.assessment_repair import digest
from aosp_agent.diff_engine import DiffBackportAgent
from aosp_agent.resume import resume_project
from aosp_agent.runtime_batch import RuntimeBatch
from aosp_agent.sdk_runtime import CodexRuntimeError
from engine_fixtures import BASELINE, FIXED, GitFixture, git, write_counter
from test_diff_workflow import QueueRuntime
import test_project_first as routing_fixtures
from test_runtime_entrypoints import ORIGIN, manifest, row


def location():
    unit = routing_fixtures.ProjectFirstTest().assessment()['units'][0]
    return {'primary_repository': 'repo', 'units': [
        {k: unit[k] for k in ('id', 'targets', 'evidence')} | {'location_notes': 'Pinned counterpart.'}],
        'new_files': [], 'repository_requests': []}


def impact_reply(fx, decision, edits=None):
    return {'impact': fx.assessment(decision), 'edits': edits or [], 'repair_obligations': [],
            'repository_requests': [], 'location_gaps': [], 'new_files': [], 'flag_cleanup_support': []}


def source_gap_reply(fx):
    reply = impact_reply(fx, 'UNKNOWN')
    reply['impact']['proof_steps'][1]['resolved'] = True
    reply['impact']['proof_steps'][2]['resolution'] = 'The pinned return is known, but the caller is unverified.'
    reply['impact_gap'] = {'proof_step_id': 'downstream_harm', 'anchor_evidence_index': 1,
                           'evidence_needed': 'pinned_source',
                           'behavior_to_verify': 'Does the caller use the returned count directly?'}
    return reply


def cite_caller(fx, report, path, line):
    impact = report['impact']
    excerpt = (fx.repo / path).read_text().splitlines()[line - 1]
    impact['evidence'].append({'revision': 'target', 'path': 'repo/' + path,
                               'line_start': line, 'line_end': line, 'excerpt': excerpt,
                               'claim': 'The caller compares the returned count directly.'})
    index = len(impact['evidence'])
    impact['proof_steps'][2]['evidence'].append(index)
    if impact['status'] == 'AFFECTED':
        impact['causal_chain']['target_harm_evidence'].append(index)


def unassociated_reference(fx):
    path = 'verify_contract.py'
    excerpt = (fx.repo / path).read_text().splitlines()[0]
    return {'origin': 'target', 'path': 'repo/' + path, 'line_start': 1, 'line_end': 1,
            'excerpt': excerpt, 'claim': 'An example call outside the mapped locations.'}


def failed_local_coverage(agent):
    region, = agent.mapping_plan.targets('repo', unit_id='f001-h001')
    return {'ok': False, 'missing_declaration': False,
            'coverage': {'missing': [], 'duplicate': [], 'unexpected': []},
            'claims': [{'id': 'f001-h001', 'target_evidence': {'required': True, 'ok': False,
                'regions': [{'mapping': region, 'ok': False, 'error': 'Unproven upper bound.'}]}}],
            'contradictions': ['Unproven upper bound.'], 'feedback': 'Unproven upper bound.'}


class LocationHandoffTest(unittest.TestCase):
    def execute(self, fx, response, *, located=None, extras=(), turns=None, max_rounds=1,
                resume=False, prepared_manifest=False, verify=False, max_attempts=1,
                input_changes=None, agent_options=None):
        if not prepared_manifest:
            manifest(fx)
        data = fx.root / 'input.jsonl'
        data.write_text(json.dumps(row(fx, **(input_changes or {}))) + '\n')
        events, scopes = [], []
        scripted = {
            'sdk-routing-1.jsonl': [(routing_fixtures.ProjectFirstTest().plan(), None)],
            'sdk-location-handoff.jsonl': [(located or location(), None)],
            'sdk-events.jsonl': [(response, None), *extras],
            **(turns or {}),
        }

        class Runtime(QueueRuntime):
            def run(self, prompt, read_only, output_schema):
                events.append({'prompt': prompt, 'read_only': read_only,
                               'defer_schema_errors': getattr(self, 'defer_schema_errors', False)})
                result = super().run(prompt, read_only, output_schema)
                parsed = json.loads(result['final_response'])
                if isinstance(parsed, str):
                    result['final_response'] = parsed
                return result

        def factory(**kwargs):
            name = Path(kwargs['events_path']).name
            scopes.append((name, kwargs['read_scope'].writable))
            if not scripted.get(name):
                self.fail(f'unexpected model turn: {name}')
            runtime = Runtime([])
            runtime.replies = scripted[name]
            return runtime

        agent = RuntimeBatch(data, fx.source_root, fx.run_root, fx.root / 'donors',
                             donor_map={ORIGIN: str(fx.repo)}, runtime_factory=factory,
                             agent_options={'locate_first': True, 'max_rounds': max_rounds,
                                            **(agent_options or {})})
        result = agent.run(max_attempts=max_attempts, verify=verify)['rows'][0]
        if resume:
            self.assertEqual(result['status'], 'INCONCLUSIVE', result)
            result = resume_project(result['execution_record'], runtime_factory=factory)
        self.assertEqual(git(fx.repo, 'status', '--porcelain'), '')
        self.assertEqual((fx.repo / 'counter.py').read_text(), BASELINE)
        return result, events, scopes

    def test_test_obligations_require_pinned_role_and_keep_unknown_tests_uncovered(self):
        from aosp_agent.engine import AospBackportAgent
        from aosp_agent.location_handoff import (BackendEditSelectionError, BackendHandoff,
                                                _partition_location_gaps, _test_location_obligations)

        production, tests, ambiguous = 'f001-h001', 'f002-h001', 'f003-h001'
        units = [{'id': ident, 'new_path': path, 'supported': True} for ident, path in (
            (production, 'Service.java'), (tests, 'tests/ExampleTest.java'),
            (ambiguous, 'tests/DispatchTest.java'))]
        controller = SimpleNamespace(units=units, donor={'status': 'VERIFIED', 'source_commit': 'fix'})
        child = SimpleNamespace(_read_donor_java=lambda rev, path: (
            'class ExampleTest { @org.junit.Test public void scenario() {} }'
            if path.endswith('ExampleTest.java') else 'class DispatchTest { public void forward() {} }'))
        obligations = _test_location_obligations(controller, child, {production}, {production}, {})
        self.assertEqual(set(obligations), {tests})
        self.assertEqual(obligations[tests]['status'], 'UNCOVERED')
        gaps = [tests + ': no grounded test anchor', ambiguous + ': missing implementation']
        self.assertEqual(_partition_location_gaps(controller, gaps, {production}, obligations),
                         ([gaps[1]], [gaps[0]]))
        reviewed = _test_location_obligations(controller, child, {production}, {production},
                                              {tests: {'whole_unit': True}})
        self.assertEqual(reviewed[tests]['status'], 'SKIPPED_NO_COUNTERPART')

        handoff = object.__new__(BackendHandoff)
        handoff.controller = controller
        reason = 'A production anchor does not establish whether an older test exists.'
        for ident in (tests, production):
            with patch('aosp_agent.location_handoff.target_absence_requests',
                       return_value=[{'id': ident, 'whole_unit': True, 'other_read_dependencies': []}]), \
                    patch('aosp_agent.mapped_coverage._review',
                          return_value={ident: {'verdict': 'UNRESOLVED', 'reason': reason}}):
                proposal = [{'unit_id': ident}]
                if ident == tests:
                    self.assertEqual(handoff._review_proposed_absences(
                        child, {}, proposal, {}, {production}, obligations), {})
                    self.assertEqual(obligations[tests]['reason'], reason)
                    self.assertEqual(obligations[tests]['status'], 'UNCOVERED')
                else:
                    with self.assertRaises(BackendEditSelectionError):
                        handoff._review_proposed_absences(child, {}, proposal, {}, {production}, obligations)

        agent = object.__new__(AospBackportAgent)
        agent.record = {'test_obligations': obligations, 'required_affected_units': [production]}
        agent.location_handoff = SimpleNamespace(target_absences={})
        agent.mapping_plan = None
        agent._current_hunks = [{**row, 'path': row['new_path']} for row in units[:2]]
        agent.case = SimpleNamespace(files=['Service.java'])
        agent._donor_targets = lambda path: {path}
        agent._implemented_hunk_evidence = lambda *args: {'required': True, 'ok': True}
        ledger = agent._check_hunk_results(f'HUNK-RESULT {production} implemented updated implementation',
                                          ['Service.java'])
        self.assertTrue(ledger['ok'], ledger['feedback'])
        self.assertEqual(ledger['coverage']['production']['accepted'], [production])
        self.assertEqual(ledger['coverage']['tests'][tests]['status'], 'UNCOVERED')

    def test_mixed_relocation_preserves_only_established_peer_in_the_rechecked_unit(self):
        from aosp_agent.location_handoff import _retain_confirmed_edits

        unit_id = 'f001-h001'
        path = 'repo/Service.java'
        def edit(symbol, line):
            return {'path': path, 'symbol': symbol, 'line_start': line, 'line_end': line, 'action': 'edit'}

        covered, unresolved, substitute = edit('covered', 4), edit('unresolved', 8), edit('olderPath', 12)
        evidence = {'origin': 'target', 'path': path, 'line_start': 4, 'line_end': 4, 'excerpt': 'covered();'}
        prior = {'primary_repository': 'repo', 'repository_requests': [], 'units': [
            {'id': unit_id, 'targets': [covered, unresolved], 'evidence': [evidence]}]}
        raw = {**prior, 'units': [{'id': unit_id, 'targets': [substitute], 'evidence': []}]}
        blocker = {'unit_id': unit_id, 'kind': 'MIXED_UNIT_SCOPE_GAP', 'covered_peer_regions': [covered]}
        controller = SimpleNamespace(location_seed=prior, location_feedback={'coverage_blockers': [blocker]},
                                     backend_impact_seed={'targets': {'repo': 'pin'}},
                                     repos=[SimpleNamespace(key='repo', head='pin')])
        revised, retained = _retain_confirmed_edits(controller, raw)
        self.assertEqual(retained, [unit_id])
        self.assertEqual(revised['units'][0]['targets'], [covered, substitute])
        self.assertEqual(revised['units'][0]['evidence'], [evidence])
        self.assertEqual(raw['units'][0]['targets'], [substitute])

    def test_reuses_only_same_pin_exact_donor_site_windows(self):
        from aosp_agent.location_handoff import _locally_reground_donor_sites

        ident, path = 'f001-h001', 'repo/Service.java'
        original = 'one\ntwo\nthree\nfour\nfive\n'
        target = {'path': path, 'symbol': 'call', 'line_start': 2, 'line_end': 4, 'action': 'edit'}
        peer = {**target, 'symbol': 'peer', 'line_start': 5, 'line_end': 5}
        seed = {'units': [{'id': ident, 'targets': [target, peer], 'evidence': []}]}
        repo = SimpleNamespace(key='repo', head='pin', read=lambda path: original)
        controller = SimpleNamespace(repos=[repo], _owner=lambda _: (repo, 'Service.java'),
            backend_impact_seed={'targets': {'repo': 'pin'}, 'assessment': {'status': 'AFFECTED'}}, record={})
        gap = {'kind': 'PINNED_DONOR_SITE_SCOPE_GAP', 'unit_id': ident, 'path': path, 'symbol': 'call',
               'line_start': 1, 'line_end': 4, 'previous_range': [2, 4], 'excerpt': 'one\ntwo\nthree\nfour'}
        with patch('aosp_agent.location_handoff.ground_locations', side_effect=lambda _, raw: raw) as ground:
            result = _locally_reground_donor_sites(controller, seed, {'coverage_blockers': [gap]})
            self.assertEqual(result['units'][0]['targets'], [{**target, 'line_start': 1}, peer])
            self.assertEqual(seed['units'][0]['targets'], [target, peer])
            self.assertEqual(controller.record['locally_regrounded_units'], [ident])
            self.assertIsNone(_locally_reground_donor_sites(
                controller, seed, {'coverage_blockers': [{**gap, 'excerpt': 'does not match'}]}))
            repo.head = 'different-pin'
            self.assertIsNone(_locally_reground_donor_sites(controller, seed, {'coverage_blockers': [gap]}))
            self.assertEqual(ground.call_count, 1)
            repo.head = 'pin'
            ground.side_effect = subprocess.CalledProcessError(128, ['git', 'cat-file'])
            self.assertIsNone(_locally_reground_donor_sites(controller, seed, {'coverage_blockers': [gap]}))

    def test_four_field_batch_hands_off_and_exports_after_backend_impact(self):
        with GitFixture() as fx:
            response = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
            outcome, calls, scopes = self.execute(fx, response, extras=[
                ('HUNK-RESULT f001-h001 implemented evidence=ordinary Fixed.', write_counter(FIXED))])
            self.assertEqual(outcome['status'], 'PATCH_UNVERIFIED', outcome)
            self.assertEqual(outcome['impact_analysis']['origin'], 'backend')
            self.assertEqual(outcome['impact_decision'], 'AFFECTED')
            self.assertEqual(outcome['patches']['repo']['replay'], 'pass')
            self.assertEqual([call['read_only'] for call in calls], [True, True, True, False])
            self.assertIn('Do not judge affectedness', calls[1]['prompt'])
            self.assertIn(response['impact']['reasoning'], calls[3]['prompt'])
            self.assertFalse(scopes[2][1])
            self.assertEqual([Path(path).name for path in scopes[3][1]], ['counter.py'])
            round_record = json.loads(Path(outcome['final_round_record']).read_text())
            self.assertEqual(round_record['source_search_paths'], {'repo': ['counter.py']})

    def test_mapped_joint_failure_keeps_its_receipt_without_text_backend_retry(self):
        with GitFixture() as fx:
            response = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
            failure = {'status': 'FAIL', 'commands': [
                {'stage': 'android_module_build', 'returncode': 1, 'covers': ['repo']}]}
            with patch('aosp_agent.joint_validation.verify_joint', return_value=failure), \
                    patch('aosp_agent.text_backend.migrate_repository') as retry:
                outcome, _, _ = self.execute(fx, response, verify=True, max_attempts=2, extras=[
                    ('HUNK-RESULT f001-h001 implemented evidence=ordinary Fixed.', write_counter(FIXED))])
            retry.assert_not_called()
            record = json.loads(Path(outcome['final_round_record']).read_text())
            self.assertEqual(record['joint_verification'], failure)
            self.assertEqual(record['status'], 'VALIDATION_FAILED')

    def test_review_citations_alone_do_not_spend_another_candidate_turn(self):
        from aosp_agent.engine import AospBackportAgent
        with GitFixture() as fx:
            response = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
            report = {'ok': False, 'claims': [], 'contradictions': ['Ungrounded citation.'],
                      'coverage': {'missing': [], 'duplicate': [], 'unexpected': []},
                      'missing_declaration': False, 'citation_errors_only': True}
            with patch.object(AospBackportAgent, '_check_hunk_results', return_value=report):
                outcome, calls, _ = self.execute(fx, response, max_attempts=2, extras=[
                    ('HUNK-RESULT f001-h001 implemented evidence=ordinary Fixed.', write_counter(FIXED))])
            self.assertEqual([call['read_only'] for call in calls].count(False), 1)
            self.assertEqual(outcome['completion_blocked_by'], 'COVERAGE_REVIEW_UNRESOLVED')
            self.assertEqual(outcome['patches']['repo']['replay'], 'pass')

    def test_unassociated_reference_is_logged_and_excluded_from_handoff(self):
        with GitFixture() as fx:
            candidate = location()
            extra = unassociated_reference(fx)
            candidate['units'][0]['evidence'].insert(0, extra)
            outcome, calls, _ = self.execute(fx, impact_reply(fx, 'UNKNOWN'), located=candidate)
            self.assertEqual(outcome['location_handoff']['status'], 'READY')
            self.assertEqual(outcome['completion_blocked_by'], 'BACKEND_IMPACT_UNRESOLVED')
            self.assertNotIn(extra['path'], calls[2]['prompt'])
            round_path = Path(outcome['final_round_record'])
            raw = json.loads((round_path.parent / 'location-attempt-1.json').read_text())
            grounded = json.loads((round_path.parent / 'grounded-location.json').read_text())
            record = json.loads(round_path.read_text())
            self.assertEqual(raw, candidate)
            self.assertEqual(grounded['units'][0]['targets'], candidate['units'][0]['targets'])
            self.assertEqual(grounded['units'][0]['evidence'], candidate['units'][0]['evidence'][1:])
            self.assertEqual(record['source_search_paths'], {'repo': ['counter.py']})
            self.assertEqual(record['location_unassociated_evidence'], [{
                'unit_id': 'f001-h001', 'evidence_index': 0, 'reason': 'TARGET_PATH_NOT_MAPPED',
                'path': extra['path'], 'line_start': 1, 'line_end': 1, 'attempt': 1}])

    def test_unassociated_reference_cannot_replace_required_source_evidence(self):
        for missing in (True, False):
            with self.subTest(missing=missing), GitFixture() as fx:
                candidate = location()
                unit = candidate['units'][0]
                unit['evidence'].insert(0, unassociated_reference(fx))
                index = next(i for i, e in enumerate(unit['evidence']) if e['path'] == 'repo/counter.py')
                if missing:
                    unit['evidence'].pop(index)
                else:
                    unit['evidence'][index]['excerpt'] = 'Incorrect pinned source.'
                outcome, calls, _ = self.execute(fx, None, located=candidate)
                self.assertEqual(outcome['completion_blocked_by'], 'LOCATION_UNRESOLVED', outcome)
                self.assertEqual(outcome['impact_analysis']['status'], 'NOT_STARTED')
                self.assertEqual(len(calls), 2)
                record = json.loads(Path(outcome['final_round_record']).read_text())
                expected = ('target mapping lacks an excerpt' if missing
                            else f'/units/0/evidence/{index}')
                self.assertIn(expected, record['location_rejections'][0])

    def test_unknown_impact_with_a_grounded_location_does_not_open_writes(self):
        with GitFixture() as fx:
            outcome, calls, scopes = self.execute(fx, impact_reply(fx, 'UNKNOWN'))
            self.assertEqual(outcome['location_handoff']['status'], 'READY')
            self.assertEqual(outcome['completion_blocked_by'], 'BACKEND_IMPACT_UNRESOLVED')
            self.assertEqual(outcome['impact_decision'], 'UNKNOWN')
            self.assertFalse(outcome['patches'])
            self.assertTrue(all(call['read_only'] for call in calls))
            self.assertTrue(all(not paths for _, paths in scopes))

    def test_location_correction_reuses_unaffected_fields(self):
        with GitFixture() as fx:
            candidate = location()
            candidate['units'][0]['targets'][0]['line_end'] = 100
            repair = {'base_sha256': digest(candidate), 'replacements': [
                {'path': '/units/0/targets/0/line_end', 'value_json': '2'},
            ]}
            outcome, calls, _ = self.execute(fx, impact_reply(fx, 'UNKNOWN'), max_attempts=2, turns={
                'sdk-location-handoff.jsonl': [(candidate, None), (repair, None)],
            })
            self.assertEqual(outcome['location_handoff']['status'], 'READY')
            self.assertIn('Return only base_sha256 and replacements', calls[2]['prompt'])
            record = Path(outcome['final_round_record']).parent
            self.assertEqual(json.loads((record / 'grounded-location.json').read_text()), location())

    def test_initial_location_schema_error_uses_bounded_correction(self):
        valid = location()
        unit = {k: v for k, v in valid['units'][0].items() if k != 'evidence'}
        missing = {**valid, 'units': [unit]}
        extra = {**valid, 'evidence': []}
        replacement = {'path': '/units/0', 'value_json': json.dumps(valid['units'][0])}

        def rejected(report, pointer, constraint):
            def fail(_):
                raise CodexRuntimeError('invalid location report', kind='INVALID_OUTPUT', details={
                    'parsed_output': report, 'output_diagnostic': {
                        'category': 'REPORT_SCHEMA', 'path': pointer, 'constraint': constraint},
                })
            return None, fail

        for variant, turns, expected in (
                ('missing field', [rejected(missing, '/units/0/evidence', 'required'),
                                   ({'base_sha256': digest(missing), 'replacements': [replacement]}, None)], True),
                ('extra root field', [rejected(extra, '/', 'additionalProperties'), (valid, None)], True),
                ('unrepaired field', [rejected(missing, '/units/0/evidence', 'required'),
                                     ({'base_sha256': digest(missing), 'replacements': []}, None)], False)):
            with self.subTest(variant=variant), GitFixture() as fx:
                outcome, calls, _ = self.execute(fx, impact_reply(fx, 'UNKNOWN'), max_attempts=2,
                                               turns={'sdk-location-handoff.jsonl': turns})
                self.assertTrue(all(call['read_only'] for call in calls))
                if expected:
                    self.assertEqual(outcome['location_handoff']['status'], 'READY', outcome)
                else:
                    self.assertEqual(outcome['completion_blocked_by'], 'LOCATION_UNRESOLVED', outcome)
                correction_prompt = ('original schema' if variant == 'extra root field'
                                     else 'Return only base_sha256 and replacements')
                self.assertIn(correction_prompt, calls[2]['prompt'])
                self.assertTrue(all(call['defer_schema_errors'] for call in calls[1:3]))

    def test_unknown_with_grounded_gap_rechecks_before_opening_writes(self):
        with GitFixture() as fx:
            unknown = source_gap_reply(fx)
            affected = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
            cite_caller(fx, affected, 'check_upper.py', 3)
            outcome, calls, scopes = self.execute(fx, unknown, max_rounds=2, extras=[
                (affected, None),
                ('HUNK-RESULT f001-h001 implemented evidence=ordinary Fixed.', write_counter(FIXED)),
            ])
            self.assertEqual(outcome['status'], 'PATCH_UNVERIFIED', outcome)
            self.assertEqual(outcome['impact_decision'], 'AFFECTED')
            self.assertEqual([call['read_only'] for call in calls], [True, True, True, True, False])
            self.assertTrue(all(not writable for _, writable in scopes[:-1]))
            self.assertIn(unknown['impact_gap']['behavior_to_verify'], calls[3]['prompt'])
            self.assertIn(unknown['impact']['evidence'][0]['claim'], calls[3]['prompt'])
            first, last = (json.loads(Path(item['record']).read_text()) for item in outcome['rounds'])
            self.assertEqual(first['replan_required'], 'IMPACT_RECHECK_REQUIRED')
            self.assertEqual(first['impact_decision'], 'UNKNOWN')
            self.assertTrue(last['location_reused'])
            self.assertEqual(last['impact_recheck']['proof_step_id'], 'downstream_harm')
            self.assertNotIn('gap', outcome['impact_analysis'])

    def test_same_gap_without_new_evidence_stops_even_if_the_verdict_changes(self):
        for decision in ('UNKNOWN', 'AFFECTED'):
            with self.subTest(decision=decision), GitFixture() as fx:
                unknown = source_gap_reply(fx)
                repeated = (source_gap_reply(fx) if decision == 'UNKNOWN' else
                            impact_reply(fx, decision, [{'unit_id': 'f001-h001', 'target_indices': [1]}]))
                repeated['impact']['evidence'][0].update(path='repo/counter.py', line_start=2,
                    excerpt=BASELINE.splitlines()[1].strip(), claim='The same return with narrower coordinates.')
                outcome, calls, scopes = self.execute(fx, unknown, max_rounds=3, extras=[(repeated, None)])
                self.assertEqual(outcome['status'], 'INCONCLUSIVE', outcome)
                self.assertEqual(outcome['impact_decision'], 'UNKNOWN')
                self.assertEqual(outcome['completion_blocked_by'], 'BACKEND_IMPACT_UNRESOLVED')
                gap = outcome['impact_analysis']['gap']
                self.assertEqual(gap['status'], 'NO_NEW_EVIDENCE')
                self.assertEqual(gap['proof_step_id'], 'downstream_harm')
                self.assertEqual(gap['behavior_to_verify'], unknown['impact_gap']['behavior_to_verify'])
                self.assertEqual(len(outcome['rounds']), 2)
                self.assertEqual(len(calls), 4)
                self.assertTrue(all(call['read_only'] for call in calls))
                self.assertTrue(all(not writable for _, writable in scopes))
                self.assertFalse(outcome['patches'])
                budget = json.loads(Path(outcome['execution_record']).with_name('execution-budget.json').read_text())
                self.assertEqual(budget['consumed'].get('candidate_turns', 0), 0)

    def test_a_rediscovered_citation_from_an_earlier_round_is_not_new_evidence(self):
        with GitFixture() as fx:
            first = source_gap_reply(fx)
            second = source_gap_reply(fx)
            third = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
            cite_caller(fx, first, 'check_upper.py', 3)
            cite_caller(fx, second, 'verify_contract.py', 4)
            cite_caller(fx, third, 'check_upper.py', 3)
            outcome, calls, _ = self.execute(fx, first, max_rounds=3, extras=[(second, None), (third, None)])
            self.assertEqual(outcome['impact_decision'], 'UNKNOWN', outcome)
            self.assertEqual(outcome['impact_analysis']['gap']['status'], 'NO_NEW_EVIDENCE')
            self.assertIn('repo/check_upper.py', calls[4]['prompt'])
            self.assertIn('repo/verify_contract.py', calls[4]['prompt'])
            self.assertTrue(all(call['read_only'] for call in calls))

    def test_impact_gap_without_source_anchor_or_round_closes(self):
        for reason in ('RUNTIME_EVIDENCE_REQUIRED', 'SOURCE_ANCHOR_UNAVAILABLE', 'NO_REMAINING_ROUND'):
            with self.subTest(reason=reason), GitFixture() as fx:
                response = source_gap_reply(fx)
                if reason == 'RUNTIME_EVIDENCE_REQUIRED':
                    response['impact_gap']['evidence_needed'] = 'runtime'
                    response['impact_gap'].pop('anchor_evidence_index')
                elif reason == 'SOURCE_ANCHOR_UNAVAILABLE':
                    response['impact_gap']['anchor_evidence_index'] = 2
                outcome, calls, _ = self.execute(fx, response, max_rounds=1 if reason == 'NO_REMAINING_ROUND' else 3)
                self.assertEqual(outcome['status'], 'INCONCLUSIVE', outcome)
                self.assertEqual(outcome['impact_decision'], 'UNKNOWN')
                self.assertEqual(outcome['impact_analysis']['gap']['status'], reason)
                self.assertEqual(len(outcome['rounds']), 1)
                self.assertEqual(len(calls), 3)

    def test_ungrounded_evidence_from_impact_recheck_keeps_unknown(self):
        with GitFixture() as fx:
            response = source_gap_reply(fx)
            invalid = source_gap_reply(fx)
            invalid['impact']['evidence'][0]['excerpt'] = 'return a different value'
            outcome, calls, _ = self.execute(fx, response, max_rounds=3, extras=[(invalid, None)])
            self.assertEqual(outcome['status'], 'INCONCLUSIVE', outcome)
            self.assertEqual(outcome['impact_decision'], 'UNKNOWN')
            self.assertEqual(outcome['impact_analysis']['gap']['status'], 'RECHECK_EVIDENCE_REJECTED')
            self.assertEqual(len(outcome['rounds']), 2)
            self.assertTrue(all(call['read_only'] for call in calls))

    def test_partial_locations_can_reach_impact_without_opening_writes(self):
        with GitFixture() as fx:
            candidate = location()
            unit = candidate['units'][0]
            unit['targets'].append({**unit['targets'][0], 'line_end': 100})
            outcome, calls, scopes = self.execute(fx, impact_reply(fx, 'AFFECTED'), located=candidate)
            self.assertEqual(outcome['location_handoff']['scope'], 'READ_ONLY_WITH_GAPS')
            self.assertEqual(outcome['impact_decision'], 'AFFECTED')
            self.assertIn('invalid target mapping range', outcome['migration_scope_error'])
            self.assertTrue(all(call['read_only'] for call in calls))
            self.assertTrue(all(not paths for _, paths in scopes))

    def test_backend_timeout_is_persisted_before_single_source_audit(self):
        for audit_fails in (False, True):
            with self.subTest(audit_fails=audit_fails), GitFixture() as fx:
                audits = []
                original = DiffBackportAgent._audit_peers

                def timeout(_workspace):
                    raise CodexRuntimeError('Operation exceeded 900 seconds', kind='TIMEOUT')

                def audit(controller, key, before):
                    saved = json.loads((controller.run_dir / 'run.json').read_text())
                    self.assertEqual(saved['repository_errors'][key]['kind'], 'MODEL_TIMEOUT')
                    audits.append(key)
                    if audit_fails:
                        raise subprocess.TimeoutExpired(['git', 'status'], 45)
                    return original(controller, key, before)

                with patch.object(DiffBackportAgent, '_audit_peers', audit):
                    outcome, calls, scopes = self.execute(fx, None, turns={
                        'sdk-events.jsonl': [(None, timeout)],
                    }, verify=True)
                self.assertEqual(audits, ['repo'])
                self.assertEqual(outcome['status'], 'BLOCKED' if audit_fails else 'INCONCLUSIVE', outcome)
                self.assertEqual(outcome['completion_blocked_by'],
                                 'SOURCE_AUDIT_UNVERIFIED' if audit_fails else 'MODEL_TIMEOUT')
                self.assertEqual(outcome['repository_errors']['repo']['kind'], 'MODEL_TIMEOUT')
                self.assertEqual(outcome['impact_analysis']['reason'], 'MODEL_TIMEOUT')
                self.assertFalse(outcome.get('patches'))
                self.assertTrue(all(call['read_only'] for call in calls))
                self.assertTrue(all(not paths for _, paths in scopes))
                if audit_fails:
                    error = outcome['source_audit_errors']['repo']
                    self.assertEqual((error['status'], error['type']), ('UNVERIFIED', 'TimeoutExpired'))

    def test_grounded_read_dependency_in_primary_repo_promotes_directly_to_edit(self):
        with GitFixture() as fx:
            candidate = location()
            candidate['units'][0]['targets'][0]['action'] = 'read_dependency'
            response = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
            outcome, calls, scopes = self.execute(fx, response, located=candidate, extras=[
                ('HUNK-RESULT f001-h001 implemented evidence=ordinary Fixed.', write_counter(FIXED))])
            self.assertEqual(outcome['status'], 'PATCH_UNVERIFIED', outcome)
            self.assertEqual(outcome['impact_decision'], 'AFFECTED')
            self.assertEqual([Path(path).name for path in scopes[-1][1]], ['counter.py'])
            round_record = json.loads(Path(outcome['final_round_record']).read_text())
            self.assertEqual(round_record['promoted_read_targets'][0]['path'], 'repo/counter.py')

    def test_backend_exclusion_needs_independent_confirmation(self):
        with GitFixture() as fx:
            review = {'units': [{
                'id': 'f001-h001', 'verdict': 'UNKNOWN', 'security_operation': 'Bound caller count.',
                'representation': 'unknown', 'old_entrypoint_analysis': 'The caller remains unresolved.',
                'old_state_flow_analysis': 'The reviewer could not establish the data flow.',
                'blocking_analysis': 'Protection was not confirmed.',
                'entrypoint_evidence': [], 'state_flow_evidence': [], 'blocking_evidence': [],
                'donor_evidence': [], 'evidence': [], 'unresolved_assumptions': ['Caller coverage'],
            }], 'limitations': []}
            outcome, calls, scopes = self.execute(fx, impact_reply(fx, 'NOT_AFFECTED'), turns={
                'sdk-exclusion-review-1.jsonl': [(review, None)]})
            self.assertEqual(outcome['completion_blocked_by'], 'BACKEND_EXCLUSION_UNRESOLVED', outcome)
            self.assertEqual(outcome['impact_decision'], 'UNKNOWN')
            self.assertTrue(all(call['read_only'] for call in calls))
            self.assertIn(('sdk-exclusion-review-1.jsonl', ()), scopes)

    def test_exclusion_deadline_keeps_the_backend_decision_pending(self):
        from aosp_agent.retrieval import ACTIVE_BUDGET

        def expire_review(root):
            current = json.loads((root / 'run.json').read_text())
            entry, = current['exclusion_reviews']
            self.assertEqual(entry['proposal']['status'], 'PENDING_REVIEW')
            self.assertEqual(current['impact_decision'], 'UNKNOWN')
            review = ACTIVE_BUDGET.get()
            review.started -= review.seconds + 1
            review.remaining()

        with GitFixture() as fx:
            outcome, calls, _ = self.execute(fx, impact_reply(fx, 'NOT_AFFECTED'), turns={
                'sdk-exclusion-review-1.jsonl': [(None, expire_review)]})
            self.assertEqual(outcome['status'], 'INCONCLUSIVE', outcome)
            self.assertEqual(outcome['impact_decision'], 'UNKNOWN', outcome)
            self.assertEqual(outcome['completion_blocked_by'], 'EXCLUSION_REVIEW_TIME_EXHAUSTED')
            result = json.loads(Path(outcome['execution_record']).read_text())
            entry, = result['exclusion_reviews']
            receipt = entry['proposal']
            path = Path(result['final_round_record']).with_name(receipt['file'])
            self.assertEqual(json.loads(path.read_text())['backend_impact']['status'], 'NOT_AFFECTED')
            self.assertEqual(receipt['status'], 'PENDING_REVIEW')
            self.assertEqual(entry['interruption']['kind'], 'EXCLUSION_REVIEW_TIME_EXHAUSTED')
            self.assertTrue(all(call['read_only'] for call in calls))

    def test_exclusion_call_timeout_preserves_the_runtime_blocker_without_impact_recheck(self):
        from aosp_agent.sdk_runtime import CodexRuntimeError

        def timeout(root):
            raise CodexRuntimeError('read-only call timed out', kind='TIMEOUT')

        with GitFixture() as fx:
            outcome, calls, _ = self.execute(fx, impact_reply(fx, 'NOT_AFFECTED'), max_rounds=3, turns={
                'sdk-exclusion-review-1.jsonl': [(None, timeout)]})
            self.assertEqual(outcome['status'], 'INCONCLUSIVE', outcome)
            self.assertEqual(outcome['impact_decision'], 'UNKNOWN')
            self.assertEqual(outcome['completion_blocked_by'], 'EXCLUSION_REVIEW_CALL_TIMEOUT')
            result = json.loads(Path(outcome['execution_record']).read_text())
            self.assertNotIn('impact_challenge', result)
            self.assertNotIn('replan_required', result)
            self.assertEqual(result['impact_analysis']['reason'], 'EXCLUSION_REVIEW_CALL_TIMEOUT')
            self.assertEqual(result['exclusion_reviews'][0]['proposal']['status'], 'PENDING_REVIEW')
            self.assertTrue(all(call['read_only'] for call in calls))

    def test_exclusion_challenge_rechecks_impact_without_repeating_location(self):
        for second_status in ('UNKNOWN', 'NOT_AFFECTED', 'UNKNOWN_WITH_SOURCE_GAP'):
            with self.subTest(second_status=second_status), GitFixture() as fx:
                review = {'units': [{
                    'id': 'f001-h001', 'verdict': 'COUNTERPART_POSSIBLE', 'security_operation': 'Limit a caller count.',
                    'representation': 'equivalent', 'old_entrypoint_analysis': 'The legacy function receives the value.',
                    'old_state_flow_analysis': 'The input reaches the return unchanged.',
                    'blocking_analysis': 'The legacy operation may be equivalent despite the missing helper.',
                    'entrypoint_evidence': [1], 'state_flow_evidence': [1], 'blocking_evidence': [1],
                    'donor_evidence': [], 'evidence': [{
                        'origin': 'target', 'path': 'repo/counter.py', 'line_start': 2, 'line_end': 2,
                        'excerpt': BASELINE.splitlines()[1].strip(), 'claim': 'The target returns its input.',
                    }], 'unresolved_assumptions': ['The caller is still unverified.'],
                }], 'limitations': []}
                has_gap = second_status == 'UNKNOWN_WITH_SOURCE_GAP'
                followups = ([(source_gap_reply(fx), None)] * 2 if has_gap else
                             [(impact_reply(fx, second_status), None)])
                outcome, calls, scopes = self.execute(fx, impact_reply(fx, 'NOT_AFFECTED'),
                    max_rounds=3, extras=followups, turns={
                        'sdk-exclusion-review-1.jsonl': [(review, None)] * 2})
                self.assertEqual(outcome['impact_decision'], 'UNKNOWN', outcome)
                self.assertEqual(outcome['completion_blocked_by'],
                                 'BACKEND_EXCLUSION_CHALLENGED' if second_status == 'NOT_AFFECTED'
                                 else 'BACKEND_IMPACT_UNRESOLVED')
                self.assertEqual(sum(name == 'sdk-location-handoff.jsonl' for name, _ in scopes), 1)
                self.assertEqual(len(outcome['rounds']), 3 if has_gap else 2)
                self.assertEqual(len(calls), 5 if second_status == 'UNKNOWN' else 6)
                self.assertIn('Recheck the disputed', calls[4]['prompt'])
                self.assertIn(review['units'][0]['blocking_analysis'], calls[4]['prompt'])
                self.assertTrue(all(call['read_only'] for call in calls))
                second = json.loads(Path(outcome['rounds'][1]['record']).read_text())
                self.assertTrue(second['location_reused'])
                self.assertEqual(second['impact_recheck']['units'], ['f001-h001'])
                if has_gap:
                    third = json.loads(Path(outcome['final_round_record']).read_text())
                    self.assertTrue(third['location_reused'])
                    self.assertEqual(third['impact_recheck']['proof_step_id'], 'downstream_harm')
                    self.assertEqual(outcome['impact_analysis']['gap']['status'], 'NO_NEW_EVIDENCE')

    def test_scope_replan_reuses_the_backend_impact_at_unchanged_pins(self):
        with GitFixture() as fx:
            incomplete = impact_reply(fx, 'AFFECTED')
            incomplete['location_gaps'] = ['Locate the normalization return statement.']
            resolved = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
            del resolved['impact']
            demoted = location()
            demoted['units'][0]['targets'][0]['action'] = 'read_dependency'
            outcome, calls, scopes = self.execute(fx, incomplete, max_rounds=2, turns={
                'sdk-location-handoff.jsonl': [(location(), None), (demoted, None)],
            }, extras=[(resolved, None),
                       ('HUNK-RESULT f001-h001 implemented evidence=ordinary Fixed.', write_counter(FIXED))])
            self.assertEqual(outcome['status'], 'PATCH_UNVERIFIED', outcome)
            self.assertEqual(outcome['impact_decision'], 'AFFECTED')
            self.assertEqual(len(outcome['rounds']), 2)
            self.assertIn(incomplete['location_gaps'][0], calls[3]['prompt'])
            self.assertIn('Return only the edit scope', calls[4]['prompt'])
            self.assertIn(incomplete['impact']['reasoning'], calls[5]['prompt'])
            self.assertFalse(scopes[4][1])
            round_record = json.loads(Path(outcome['final_round_record']).read_text())
            self.assertEqual(round_record['retained_location_units'], ['f001-h001'])
            record = Path(outcome['final_round_record']).parent / 'repositories/repo/run.json'
            self.assertTrue(json.loads(record.read_text())['backend_impact_reused'])

    def test_migration_retry_reuses_verified_scope_without_another_analysis_turn(self):
        with GitFixture() as fx:
            response = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
            outcome, calls, _ = self.execute(fx, response, max_rounds=2, max_attempts=3, extras=[
                ('No migration ledger was provided.', write_counter(FIXED)),
                ('No migration ledger was provided.', write_counter(FIXED)),
                ('HUNK-RESULT f001-h001 implemented evidence=ordinary Fixed.', write_counter(FIXED)),
            ])
            self.assertEqual(outcome['status'], 'PATCH_UNVERIFIED', outcome.get('repository_errors'))
            self.assertEqual([call['read_only'] for call in calls], [True, True, True, False, False, False])
            self.assertEqual(outcome['execution_budget']['consumed']['candidate_turns'], 3)
            first, second = [json.loads(Path(row['record']).read_text()) for row in outcome['rounds']]
            self.assertEqual(first['status'], 'VALIDATION_FAILED')
            self.assertEqual(first['mapping_plan_sha256'], second['mapping_plan_sha256'])
            self.assertEqual(second['migration_only_restart']['previous_round'], 'r01')
            self.assertTrue(second['location_reused'])
            self.assertEqual(second['patches']['repo']['replay'], 'pass')

    def test_migration_only_restart_runs_its_own_ladder_after_repeated_failures(self):
        from aosp_agent.engine import AospBackportAgent
        from aosp_agent.execution_budget import ACTIVE_EXECUTION
        from engine_fixtures import PARTIAL

        with GitFixture() as fx:
            original_check = AospBackportAgent._check_hunk_results
            streaks_at_restart = {}

            def check(agent, response, files, candidate, **kwargs):
                if (agent.location_handoff.controller.record.get('migration_only_restart')
                        and agent.record['attempt'] == 1):
                    streaks_at_restart.update(ACTIVE_EXECUTION.get().snapshot()['error_streaks'])
                if agent.record['attempt'] <= 2:
                    return failed_local_coverage(agent)
                return original_check(agent, response, files, candidate, **kwargs)

            response = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
            declaration = 'HUNK-RESULT f001-h001 implemented evidence=ordinary Bounded the count.'
            with patch.object(AospBackportAgent, '_check_hunk_results', check):
                outcome, calls, _ = self.execute(fx, response, max_rounds=2, max_attempts=5, extras=[
                    (declaration, write_counter(PARTIAL)),
                    (declaration, write_counter(PARTIAL)),
                    (declaration, write_counter(PARTIAL)),
                    (declaration, write_counter(PARTIAL)),
                    (declaration, write_counter(FIXED)),
                ])
            self.assertEqual(outcome['status'], 'PATCH_UNVERIFIED', outcome.get('repository_errors'))
            self.assertEqual(outcome['execution_budget']['consumed']['candidate_turns'], 5)
            self.assertEqual(sum(not call['read_only'] for call in calls), 5)
            first, second = [json.loads(Path(row['record']).read_text()) for row in outcome['rounds']]
            self.assertEqual(second['migration_only_restart']['previous_round'], 'r01')
            first_child, second_child = [json.loads((Path(row['record']).parent / 'repositories/repo/run.json').read_text())
                                         for row in outcome['rounds']]
            self.assertEqual(first_child['completion_blocked_by'], 'REPEATED_ERROR_NO_PROGRESS')
            # The restart round starts without r01's strikes and reaches the repair strategy.
            self.assertNotIn('migration:repo', streaks_at_restart)
            self.assertEqual([row['strategy'] for row in second_child['attempts']],
                             ['verify_and_complete', 'focused_repair', 'repair'])
            self.assertNotIn('completion_blocked_by', second_child)
            self.assertEqual(second['patches']['repo']['replay'], 'pass')

    def test_out_of_scope_focused_attempt_returns_to_the_saved_candidate(self):
        from aosp_agent.engine import AospBackportAgent
        from engine_fixtures import PARTIAL

        with GitFixture() as fx:
            original_check = AospBackportAgent._check_hunk_results

            def check(agent, response, files, candidate, **kwargs):
                if agent.record['attempt'] == 1:
                    return failed_local_coverage(agent)
                return original_check(agent, response, files, candidate, **kwargs)

            def finish(worktree):
                self.assertEqual((worktree / 'counter.py').read_text(), PARTIAL)
                return write_counter(FIXED)(worktree)

            response = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
            declaration = 'HUNK-RESULT f001-h001 implemented evidence=ordinary Bounded the count.'
            with patch.object(AospBackportAgent, '_check_hunk_results', check):
                outcome, calls, _ = self.execute(fx, response, max_attempts=3, extras=[
                    (declaration, write_counter(PARTIAL)),
                    (declaration, write_counter(FIXED + '# Beyond the selected method.\n')),
                    (declaration, finish),
                ])
            self.assertEqual(outcome['status'], 'PATCH_UNVERIFIED', outcome.get('repository_errors'))
            focused, fallback = (call['prompt'] for call in calls[-2:])
            self.assertTrue(focused.startswith('Repair only these failed regions'))
            self.assertIn('Unproven upper bound.', focused)
            self.assertLess(len(focused), len(fallback))
            self.assertIn('previous candidate was restored', fallback)
            child = json.loads((Path(outcome['final_round_record']).parent / 'repositories/repo/run.json').read_text())
            self.assertEqual(child['attempt_verifications']['2']['blocked_by'], 'FOCUSED_REPAIR_SCOPE')
            self.assertEqual([row['strategy'] for row in child['attempts']],
                             ['verify_and_complete', 'focused_repair', 'repair'])

    def test_focused_retry_with_same_patch_or_no_patch_stops_after_two_failures(self):
        from aosp_agent.engine import AospBackportAgent
        from engine_fixtures import PARTIAL

        for content, focused_outcome in ((PARTIAL, 'UNCHANGED'), (BASELINE, 'EMPTY')):
            with self.subTest(focused_outcome=focused_outcome), GitFixture() as fx:
                response = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
                declaration = 'HUNK-RESULT f001-h001 implemented evidence=ordinary Bounded count.'
                with patch.object(AospBackportAgent, '_check_hunk_results',
                                  lambda agent, *args, **kwargs: failed_local_coverage(agent)):
                    outcome, calls, _ = self.execute(fx, response, max_attempts=3, extras=[
                        (declaration, write_counter(PARTIAL)),
                        (declaration, write_counter(content)),
                    ])
                self.assertEqual(sum(not call['read_only'] for call in calls), 2)
                child = json.loads((Path(outcome['final_round_record']).parent
                                    / 'repositories/repo/run.json').read_text())
                self.assertEqual(child['completion_blocked_by'], 'REPEATED_ERROR_NO_PROGRESS')
                first, second = child['attempts']
                self.assertEqual(second['focused_outcome'], focused_outcome)
                self.assertEqual(first['patch_sha256'], second['patch_sha256'])
                self.assertEqual(child['patch_replay'], 'pass')
                self.assertEqual(Path(child['worktree'], 'counter.py').read_text(), PARTIAL)

    def test_checked_candidate_diagnostic_reaches_planning_and_migration(self):
        with GitFixture() as fx:
            response = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
            impact = response.pop('impact')
            targets = {'repo': fx.target}
            error = 'The existing consumer can run before the guarded state write.'
            seed = {'targets': targets, 'location': location(), 'revalidate': True,
                    'backend_impact': {'assessment': impact, 'targets': targets},
                    'feedback': {'coverage_blockers': [{'unit_id': 'f001-h001', 'error': error}]}}
            outcome, calls, _ = self.execute(fx, response,
                agent_options={'resumed_assessment': seed}, extras=[
                    ('HUNK-RESULT f001-h001 implemented evidence=ordinary Fixed.', write_counter(FIXED))])
            self.assertEqual(outcome['status'], 'PATCH_UNVERIFIED', outcome)
            self.assertEqual([call['read_only'] for call in calls], [True, True, False])
            for call in calls:
                self.assertIn(error, call['prompt'])

    def test_bad_repair_contract_retries_only_plan_with_verified_no_edit_support(self):
        from aosp_agent.location_handoff import BackendHandoff, backend_scope_feedback

        for supported in (False, True):
            with self.subTest(supported=supported), GitFixture() as fx:
                located = location()
                located['units'].append({'id': 'f002-h001', 'targets': [], 'evidence': [],
                                         'location_notes': 'No flag declaration in target.'})
                pins = {'repo': fx.target}
                receipt = {'status': 'READY', 'targets': pins, 'unmapped_units': ['f002-h001']}
                record = {'location_handoff': receipt, 'impact_analysis': {'status': 'CONFIRMED'}}
                controller = SimpleNamespace(record=record, grounded_location=located,
                                             guarded_obligations=[], units=[], _save=lambda: None)
                handoff = object.__new__(BackendHandoff)
                handoff.controller = controller
                handoff.location = located
                handoff.unknown_recheck = None
                handoff.confirm = lambda *args: None
                report = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
                report['repair_obligations'] = [{'id': 'f001-h001'}]
                child = SimpleNamespace(record={})
                flags = {'f002-h001': {'unit_id': 'f002-h001'}} if supported else {}
                with patch('aosp_agent.location_handoff.ground_flag_support', return_value=flags):
                    self.assertFalse(handoff.accept(child, report['impact'], report, impact_only=False))
                    diagnostic = record['migration_scope_diagnostic']
                    self.assertEqual(diagnostic['path'], '/repair_obligations')
                    self.assertEqual(diagnostic['expected_ids'], [])
                    self.assertEqual(diagnostic['submitted_ids'], ['f001-h001'])
                    self.assertEqual(child.record['completion_blocked_by'], 'MIGRATION_SCOPE_UNRESOLVED')
                    retry = backend_scope_feedback(record, located, receipt, pins)
                    if not supported:
                        self.assertEqual(record['replan_required'], 'LOCATION_SCOPE_UNRESOLVED')
                        self.assertIsNone(retry)
                        continue
                    self.assertEqual(record['replan_required'], 'BACKEND_SCOPE_CORRECTION_REQUIRED')
                    self.assertEqual(retry['diagnostic'], diagnostic)
                    self.assertEqual(retry['previous_scope_report']['edits'], report['edits'])
                    self.assertIsNone(backend_scope_feedback(record, located, receipt, {'repo': fx.donor}))
                    report['repair_obligations'] = []
                    self.assertTrue(handoff.accept(child, report['impact'], report, impact_only=False))
                    self.assertEqual(handoff.flag_support, flags)

    def test_read_only_replan_cannot_drop_a_confirmed_fault(self):
        with GitFixture() as fx:
            located = location()
            located['units'][0]['targets'][0]['action'] = 'read_dependency'
            outcome, calls, _ = self.execute(fx, impact_reply(fx, 'AFFECTED'), located=located)
            self.assertEqual(outcome['impact_decision'], 'AFFECTED')
            stopped = json.loads(Path(outcome['final_round_record']).read_text())
            self.assertEqual(stopped['completion_blocked_by'], 'MIGRATION_SCOPE_UNRESOLVED')
            self.assertIn('missing edit locations for confirmed donor fault: f001-h001', stopped['migration_scope_error'])
            self.assertFalse(outcome.get('patches'))
            self.assertTrue(all(call['read_only'] for call in calls))

    def test_selected_read_dependency_reaches_location_replan_with_pinned_coordinates(self):
        with GitFixture() as fx:
            root = manifest(fx)
            peer = fx.source_root / 'peer'
            peer.mkdir()
            git(peer, 'init', '-q')
            (peer / 'helper.py').write_text(BASELINE)
            git(peer, 'add', 'helper.py')
            git(peer, 'commit', '-qm', 'pinned helper')
            peer_pin = git(peer, 'rev-parse', 'HEAD')
            default = root / 'default.xml'
            default.write_text(default.read_text().replace('</manifest>',
                f'<project name="platform/peer" path="peer" revision="{peer_pin}"/></manifest>'))
            git(root, 'add', 'default.xml')
            git(root, 'commit', '-qm', 'add pinned dependency')
            git(root, 'tag', '--force', 'release-target')
            located = location()
            located['units'][0]['targets'][0]['action'] = 'read_dependency'
            peer_target = {**located['units'][0]['targets'][0], 'path': 'peer/helper.py', 'action': 'read_dependency'}
            located['units'][0]['targets'].append(peer_target)
            located['units'][0]['evidence'].append({**located['units'][0]['evidence'][0], 'path': 'peer/helper.py'})
            response = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [2]}])
            outcome, calls, _ = self.execute(fx, response, located=located, prepared_manifest=True, turns={
                'sdk-routing-1.jsonl': [(routing_fixtures.ProjectFirstTest().plan(('repo', 'peer')), None)],
            })
            self.assertEqual(outcome['impact_decision'], 'AFFECTED')
            self.assertFalse(outcome.get('patches'))
            self.assertTrue(all(call['read_only'] for call in calls))
            gap, = outcome['location_gaps']
            self.assertEqual(gap['unit_id'], 'f001-h001')
            self.assertEqual(gap['path'], peer_target['path'])
            self.assertEqual((gap['line_start'], gap['line_end']),
                             (peer_target['line_start'], peer_target['line_end']))

    def test_candidate_cannot_claim_confirmed_fault_needs_no_patch(self):
        with GitFixture() as fx:
            response = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
            outcome, _, _ = self.execute(fx, response, extras=[
                ('HUNK-RESULT f001-h001 need_not_ported evidence=already_present', write_counter(FIXED)),
            ])
            self.assertEqual(outcome['delivery_status'], 'BLOCKED')
            record = Path(outcome['final_round_record']).parent / 'repositories/repo/run.json'
            child = json.loads(record.read_text())
            self.assertEqual(child['status'], 'VALIDATION_FAILED')
            self.assertTrue(any('confirmed donor fault requires a covered target edit' in str(e)
                                for e in child['events']))

    def test_resume_reuses_the_checked_backend_impact_receipt(self):
        with GitFixture() as fx:
            incomplete = impact_reply(fx, 'AFFECTED')
            resolved = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
            del resolved['impact']
            outcome, calls, _ = self.execute(fx, incomplete, resume=True, turns={
                'sdk-location-handoff.jsonl': [(location(), None), (location(), None)],
            }, extras=[(resolved, None),
                       ('HUNK-RESULT f001-h001 implemented evidence=ordinary Fixed.', write_counter(FIXED))])
            self.assertEqual(outcome['status'], 'PATCH_UNVERIFIED', outcome)
            self.assertTrue(outcome['resumed_from'])
            self.assertEqual(len(calls), 6)
            self.assertIn('Return only the edit scope', calls[4]['prompt'])

    def test_open_location_gap_keeps_replayed_draft_without_build_or_delivery(self):
        with GitFixture() as fx:
            response = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
            response['location_gaps'] = ['Find the target registration in the older layout.']
            outcome, calls, _ = self.execute(fx, response, verify=True, extras=[
                ('HUNK-RESULT f001-h001 implemented evidence=ordinary Fixed.', write_counter(FIXED))])
            self.assertEqual(outcome['impact_decision'], 'AFFECTED')
            self.assertEqual(outcome['verification']['repo']['blocked_by'], 'MIGRATION_SCOPE_UNRESOLVED')
            self.assertEqual(outcome['delivery']['status'], 'BLOCKED')
            self.assertEqual(outcome['draft_candidates'][0]['patches']['repo']['replay'], 'pass')
            self.assertIn(response['location_gaps'][0], calls[-1]['prompt'])

    def test_pinned_read_only_dependency_does_not_require_a_worktree(self):
        with GitFixture() as fx:
            root = manifest(fx)
            peer = fx.source_root / 'peer'
            peer.mkdir()
            git(peer, 'init', '-q')
            (peer / 'helper.py').write_text(BASELINE)
            git(peer, 'add', 'helper.py')
            git(peer, 'commit', '-qm', 'pinned helper')
            peer_pin = git(peer, 'rev-parse', 'HEAD')
            default = root / 'default.xml'
            default.write_text(default.read_text().replace('</manifest>',
                f'<project name="platform/peer" path="peer" revision="{peer_pin}"/></manifest>'))
            git(root, 'add', 'default.xml')
            git(root, 'commit', '-qm', 'add pinned dependency')
            git(root, 'tag', '--force', 'release-target')
            candidate = location()
            targets = candidate['units'][0]['targets']
            targets.append({**targets[0], 'path': 'peer/helper.py', 'action': 'read_dependency'})
            evidence = candidate['units'][0]['evidence']
            evidence.append({**evidence[0], 'path': 'peer/helper.py'})
            response = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
            response['impact']['evidence'][0]['path'] = 'peer/helper.py'
            outcome, _, scopes = self.execute(fx, response, located=candidate, prepared_manifest=True, turns={
                'sdk-routing-1.jsonl': [(routing_fixtures.ProjectFirstTest().plan(('repo', 'peer')), None)],
            }, extras=[('HUNK-RESULT f001-h001 implemented evidence=ordinary Fixed.', write_counter(FIXED))])
            self.assertEqual(outcome['status'], 'PATCH_UNVERIFIED', outcome)
            self.assertEqual(git(peer, 'status', '--porcelain'), '')
            round_dir = Path(outcome['final_round_record']).parent
            self.assertFalse((round_dir / 'repositories/peer').exists())
            child = json.loads((round_dir / 'repositories/repo/run.json').read_text())
            self.assertEqual(child['dependency_repositories']['peer']['head'], peer_pin)
            self.assertEqual(child['assessment']['evidence'][0]['path'], 'peer/helper.py')
            self.assertEqual([Path(path).name for path in scopes[-1][1]], ['counter.py'])

    def test_mixed_unit_absence_keeps_the_selected_edit_and_rejects_a_writable_citation(self):
        for index in (1, 2):
            with self.subTest(index=index), GitFixture() as fx:
                candidate = location()
                unit = candidate['units'][0]
                unit['targets'].append({
                    'path': 'repo/verify_contract.py', 'symbol': 'check entry point',
                    'line_start': 1, 'line_end': 1, 'action': 'read_dependency',
                    'relationship': 'dependency', 'reason': 'Pinned reader.',
                })
                unit['evidence'].append(unassociated_reference(fx))
                reader_path = 'repo/check_lower.py'
                reader_lines = (fx.repo / 'check_lower.py').read_text().splitlines()
                unit['targets'].append({
                    'path': reader_path, 'symbol': 'lower bound reader',
                    'line_start': 1, 'line_end': 2, 'action': 'read_dependency',
                    'relationship': 'dependency', 'reason': 'Older receiver implementation.',
                })
                unit['evidence'].append({
                    'origin': 'target', 'path': reader_path, 'line_start': 1, 'line_end': 2,
                    'excerpt': '\n'.join(reader_lines[:2]), 'claim': 'Pinned reader behavior.',
                })
                response = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
                response['target_absences'] = [{'unit_id': 'f001-h001', 'target_indices': [index],
                                               'reason': 'The reader has no separate adjustment.'}]
                review = {'regions': [{'id': 'f001-h001', 'verdict': 'COVERED', 'candidate_lines': [],
                                       'absence_citations': [1, 3], 'reason': 'Keep the producer edit.'}]}
                corrected = {'regions': [{**review['regions'][0], 'absence_citations': [1, 2]}]}
                outcome, calls, _ = self.execute(fx, response, located=candidate, turns={
                    'sdk-mapped-coverage.jsonl': [(review, None), (corrected, None)],
                }, extras=[('HUNK-RESULT f001-h001 implemented evidence=ordinary Fixed.',
                            write_counter(FIXED))])
                round_record = json.loads(Path(outcome['final_round_record']).read_text())
                if index == 1:
                    self.assertEqual(round_record['migration_scope_diagnostic']['path'],
                                     '/target_absences/0/target_indices')
                    self.assertTrue(all(call['read_only'] for call in calls))
                else:
                    receipt, = round_record['target_behavior_absences']
                    self.assertFalse(receipt['whole_unit'])
                    self.assertEqual([item['target_index'] for item in receipt['read_dependencies']], [2, 3])
                    self.assertEqual(receipt['read_dependencies'][1]['revision'], fx.target)
                    self.assertEqual(receipt['read_dependencies'][1]['excerpt'], '\n'.join(reader_lines[:2]))
                    self.assertEqual(receipt['review']['absence_citations'], [1, 2])
                    correction, = [call for call in calls if 'Citation errors:' in call['prompt']]
                    self.assertTrue(correction['read_only'])
                    self.assertIn('"CITATION_INVALID"', correction['prompt'])
                    self.assertIn('"invalid_absence_citations": [3]', correction['prompt'])
                    self.assertIn('"allowed_absence_citations": [1, 2]', correction['prompt'])
                    self.assertEqual(round_record['required_affected_units'], ['f001-h001'])
                    self.assertEqual(outcome['patches']['repo']['replay'], 'pass')

    def test_whole_unit_absence_requires_independent_pinned_review(self):
        for verdict, citations, accepted in (
                ('COVERED', [1], True), ('UNRESOLVED', [], False), ('COVERED', [2], False)):
            with self.subTest(verdict=verdict, citations=citations), GitFixture() as fx:
                git(fx.repo, 'checkout', '--detach', '-q', fx.donor)
                (fx.repo / 'z.py').write_text('def show_total():\n    return 42\n')
                git(fx.repo, 'add', 'z.py')
                git(fx.repo, 'commit', '--amend', '--no-edit', '-q')
                fx.donor = git(fx.repo, 'rev-parse', 'HEAD')
                git(fx.repo, 'checkout', '--detach', '-q', fx.target)
                route = routing_fixtures.ProjectFirstTest().plan()
                route['obligations'].append({'unit_id': 'f002-h001', 'security_operation': 'Print a total.',
                                             'questions': ['Does the target contain that caller?']})
                candidate = location()
                anchor = {
                    'path': 'repo/verify_contract.py', 'symbol': 'validation entry point',
                    'line_start': 1, 'line_end': 5, 'action': 'read_dependency',
                    'relationship': 'dependency', 'reason': 'Existing checks only.',
                }
                candidate['units'].append({'id': 'f002-h001', 'targets': [anchor],
                    'evidence': [{**unassociated_reference(fx), 'line_end': 5,
                                  'excerpt': (fx.repo / 'verify_contract.py').read_text().strip()}],
                    'location_notes': 'Read the target check body.'})
                response = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
                response['target_absences'] = [{'unit_id': 'f002-h001', 'target_indices': [1],
                                               'reason': 'The target check never calls show_total.'}]
                review = {'regions': [{'id': 'f002-h001', 'verdict': verdict, 'candidate_lines': [],
                                       'absence_citations': citations, 'reason': 'Inspect the target check.'}]}
                with patch('aosp_agent.location_handoff.affected_fault_units',
                           return_value={'f001-h001', 'f002-h001'}):
                    review_turns = [(review, None)] * (2 if citations == [2] else 1)
                    outcome, calls, _ = self.execute(fx, response, located=candidate, turns={
                        'sdk-routing-1.jsonl': [(route, None)], 'sdk-mapped-coverage.jsonl': review_turns,
                    }, extras=[('HUNK-RESULT f001-h001 implemented evidence=ordinary Fixed.\n'
                                'HUNK-RESULT f002-h001 need_not_ported evidence=no_target_counterpart '
                                'controller=reviewed_target_absence', write_counter(FIXED))])
                self.assertEqual(outcome['impact_decision'], 'AFFECTED')
                review_turn = next(call for call in calls if 'read_dependencies as absence_citations' in call['prompt'])
                self.assertTrue(review_turn['read_only'])
                self.assertIn(fx.target, review_turn['prompt'])
                self.assertIn('from counter import normalize_count', review_turn['prompt'])
                self.assertEqual(any(not call['read_only'] for call in calls), accepted)
                self.assertEqual(sum('Citation errors:' in call['prompt'] for call in calls),
                                 int(citations == [2]))
                if accepted:
                    self.assertEqual(outcome['patches']['repo']['replay'], 'pass')
                else:
                    self.assertNotIn(outcome['status'], ('PATCH_UNVERIFIED', 'VALIDATED'))

    def test_read_only_donor_context_requires_a_grounded_coverage_disposition(self):
        for grounded in (False, True):
            with self.subTest(grounded=grounded), GitFixture() as fx:
                git(fx.repo, 'checkout', '--detach', '-q', fx.donor)
                (fx.repo / 'z').mkdir()
                (fx.repo / 'z' / 'METADATA').write_text('version: 1\n')
                git(fx.repo, 'add', 'z/METADATA')
                git(fx.repo, 'commit', '--amend', '--no-edit', '-q')
                fx.donor = git(fx.repo, 'rev-parse', 'HEAD')
                git(fx.repo, 'checkout', '--detach', '-q', fx.target)
                route = routing_fixtures.ProjectFirstTest().plan()
                route['obligations'].append({'unit_id': 'f002-h001', 'security_operation': 'Version metadata.',
                                              'questions': ['Does the declaration need to be migrated?']})
                candidate = location()
                candidate['units'].append({'id': 'f002-h001', 'targets': [], 'evidence': [],
                                           'location_notes': 'No target anchor for donor metadata.'})
                response = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
                evidence = 'metadata_only' if grounded else 'no_target_counterpart'
                outcome, calls, _ = self.execute(fx, response, located=candidate, turns={
                    'sdk-routing-1.jsonl': [(route, None)],
                }, extras=[(f'HUNK-RESULT f001-h001 implemented evidence=ordinary Fixed.\n'
                            f'HUNK-RESULT f002-h001 need_not_ported evidence={evidence} Version only.',
                            write_counter(FIXED))])
                self.assertEqual(outcome['impact_decision'], 'AFFECTED')
                self.assertIn('version: 1', calls[2]['prompt'])
                child_path = Path(outcome['final_round_record']).parent / 'repositories/repo/run.json'
                child = json.loads(child_path.read_text())
                skips = {entry['id']: entry.get('reason') for entry in child['mechanical_migration']['hunks']}
                self.assertEqual(skips['f002-h001'], 'read_only_donor_context')
                if grounded:
                    self.assertEqual(outcome['patches']['repo']['replay'], 'pass')
                else:
                    self.assertNotIn(outcome['status'], ('PATCH_UNVERIFIED', 'VALIDATED'))
                    self.assertTrue((child_path.parent / 'candidate-1.patch').is_file())
