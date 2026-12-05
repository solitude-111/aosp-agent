"""Regressions for introducing a conditional effect while preserving normal flow."""
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from aosp_agent.candidate_delivery import select_candidate
from aosp_agent.candidate_store import CandidateStore, agent_identity
from aosp_agent.continuation_proof import coverage_gate
from aosp_agent.execution_budget import ExecutionBudget
from aosp_agent.engine import AospBackportAgent
from aosp_agent.mapping_plan import MappingPlan
from aosp_agent.patches import split_hunks
from test_diff_workflow import QueueRuntime, diff


PATH = 'Handler.java'
BASELINE = """package demo;
import gate.Api;
class Handler {
    void handle() {
        prepare();
        proceed();
    }
}
"""
FIX = BASELINE.replace('        proceed();', """        if (Api.ready()) {
            getWindow().enableFlag(true);
        }
        proceed();""")
DONOR_API = """package gate;
import android.os.Build;
class Api {
    static boolean ready() { return Build.VERSION.SDK_INT >= 31; }
}
"""
TARGET_API = """package other;
import static android.os.Build.VERSION.SDK_INT;
class Version {
    static boolean supported() { return SDK_INT >= 31; }
}
"""


def check(candidate, *, baseline=BASELINE, fix=FIX, reader=None):
    return coverage_gate(diff(PATH, baseline, fix), baseline, candidate,
                         donor_sources=(PATH, baseline, fix),
                         candidate_hunks=[diff(PATH, baseline, candidate)],
                         predicate_reader=reader)


class ConditionalEffectCoverageTest(unittest.TestCase):
    def test_same_instance_null_check_requires_review_and_rejects_changed_predicate(self):
        baseline = BASELINE.replace('class Handler {', 'class Handler extends Root {')
        fixed = FIX.replace('class Handler {', 'class Handler extends Root {').replace(
            'Api.ready()', 'state.window.current != null')
        result = check(fixed, baseline=baseline, fix=fixed)
        proof = result['obligations'][0]['local_proof']
        self.assertEqual(proof['status'], 'REVIEW_REQUIRED')
        self.assertEqual(proof['guard_binding']['binding'], 'same_instance_null_test_shape')
        for condition in ('state.window.other != null', 'state.window.current == null',
                          'state.lookup().current != null'):
            with self.subTest(condition=condition):
                candidate = fixed.replace('state.window.current != null', condition)
                proof = check(candidate, baseline=baseline, fix=fixed)['obligations'][0]['local_proof']
                self.assertEqual(proof['status'], 'GUARD_UNPROVEN')

    def test_bound_effect_requires_independent_review(self):
        result = check(FIX)
        self.assertEqual(result['status'], 'REVIEW_REQUIRED')
        obligation, = result['obligations']
        self.assertEqual(obligation['obligation'], 'conditional_effect')
        proof = obligation['local_proof']
        self.assertEqual(proof['guard_binding']['api'], 'gate.Api.ready')
        self.assertEqual(proof['required_candidate_lines'], [6, 7])
        self.assertIn('proceed();', proof['target_candidate']['excerpt'])
        self.assertFalse(result['runtime_security_proven'])

    def test_rejects_wrong_guard_effect_receiver_and_continuation(self):
        for old, new, expected in (
                ('Api.ready()', 'Api.enabled()', 'GUARD_UNPROVEN'),
                ('getWindow()', 'otherWindow()', 'EFFECT_UNPROVEN'),
                ('Flag(true)', 'Flag(false)', 'EFFECT_UNPROVEN'),
                ('            getWindow().enableFlag(true);\n', '', 'EFFECT_UNPROVEN'),
                ('enableFlag(true);', 'enableFlag(true);\n            return;', 'EFFECT_UNPROVEN'),
                ('        proceed();', '        skip();', 'EFFECT_UNPROVEN'),
                ('import gate.Api;', 'import elsewhere.Api;', 'GUARD_UNPROVEN'),
                ('import gate.Api;', '', 'GUARD_UNPROVEN'),
                ('    void handle() {', '    void handle() {\n        other.Api Api = getApi();',
                 'EFFECT_UNPROVEN')):
            with self.subTest(old=old, new=new):
                result = check(FIX.replace(old, new))
                self.assertEqual(result['status'], 'UNRESOLVED')
                self.assertEqual(result['obligations'][0]['local_proof']['status'], expected)

    def test_guard_must_keep_its_position_when_normal_flow_matches(self):
        moved = FIX.replace('        proceed();\n', '').replace(
            '        if (Api.ready())', '        proceed();\n        if (Api.ready())')
        result = check(moved)
        self.assertEqual(result['status'], 'UNRESOLVED')
        self.assertEqual(result['obligations'][0]['local_proof']['status'], 'EFFECT_UNPROVEN')

    def test_missing_guard_reports_unbound(self):
        candidate = BASELINE.replace('prepare();', 'getWindow().enableFlag(true);')
        result = check(candidate)
        self.assertEqual(result['status'], 'UNRESOLVED')
        self.assertEqual(result['obligations'][0]['local_proof']['status'], 'GUARD_UNBOUND')

    def test_renamed_predicate_requires_equivalent_pinned_implementations(self):
        candidate = FIX.replace('gate.Api', 'other.Version').replace('Api.ready()', 'Version.supported()')

        def reader(target):
            return lambda rev, api: {('donor', 'gate.Api.ready'): ('gate/Api.java', 'donor-pin', DONOR_API),
                ('target', 'other.Version.supported'): ('other/Version.java', 'target-pin', target)}.get((rev, api))

        accepted = check(candidate, reader=reader(TARGET_API))
        self.assertEqual(accepted['status'], 'REVIEW_REQUIRED')
        receipts = accepted['obligations'][0]['local_proof']['guard_binding']['definitions']
        self.assertEqual([receipt['revision'] for receipt in receipts], ['donor-pin', 'target-pin'])
        different = check(candidate, reader=reader(TARGET_API.replace('31', '32')))
        proof = different['obligations'][0]['local_proof']
        self.assertIn('SDK_INT=31', proof['semantic_counterexample'])
        self.assertEqual([row['revision'] for row in proof['definitions']], ['donor-pin', 'target-pin'])
        preview = TARGET_API.replace('return SDK_INT', 'return previewAllowed() || SDK_INT')
        for available in (reader(preview), reader(TARGET_API.replace('31', '32')), None):
            with self.subTest(reader=available):
                result = check(candidate, reader=available)
                self.assertEqual(result['status'], 'UNRESOLVED')
                self.assertEqual(result['obligations'][0]['local_proof']['status'], 'GUARD_UNPROVEN')

    def test_counterexamples_require_a_concrete_or_logical_difference(self):
        candidate = FIX.replace('gate.Api', 'other.Version').replace('Api.ready()', 'Version.supported()')
        build = ('package android.os; class Build { static class VERSION_CODES {'
                 ' static final int UPSIDE_DOWN_CAKE = 34; } }')
        for donor, target, expected in (
                ('Build.VERSION.SDK_INT >= 31', 'SDK_INT > 31', 'SDK_INT=31'),
                ('Build.VERSION.SDK_INT < 31', 'SDK_INT <= 31', 'SDK_INT=31'),
                ('Build.VERSION.SDK_INT >= 31', 'SDK_INT > 30', None),
                ('Build.VERSION.SDK_INT >= 31', 'SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE', 'SDK_INT=31'),
                ('Build.VERSION.SDK_INT >= 31', 'SDK_INT >= CUTOVER', 'SDK_INT=31'),
                ('true', 'false', '固定返回'),
                ('Build.VERSION.SDK_INT >= 31', '!(SDK_INT >= 31)', '互为取反'),
                ('Build.VERSION.SDK_INT >= 31', 'SDK_INT >= Build.VERSION_CODES.UNKNOWN', None),
                ('Build.VERSION.SDK_INT >= 31', 'previewAllowed() || SDK_INT >= 31', None)):
            with self.subTest(donor=donor, target=target):
                donor_source = DONOR_API.replace('Build.VERSION.SDK_INT >= 31', donor)
                target_source = TARGET_API.replace('SDK_INT >= 31', target).replace(
                    'package other;', 'package other; import android.os.Build;').replace(
                    'class Version {', 'class Version { static final int CUTOVER = 32;')
                definitions = {('donor', 'gate.Api.ready'): ('Api.java', 'donor-pin', donor_source),
                               ('target', 'other.Version.supported'): ('Version.java', 'target-pin', target_source),
                               ('target', 'android.os.Build.VERSION_CODES'): ('Build.java', 'sdk-pin', build)}
                result = check(candidate, reader=lambda rev, api: definitions.get((rev, api)))
                proof = result['obligations'][0]['local_proof']
                self.assertEqual(proof['status'], 'GUARD_UNPROVEN')
                if expected:
                    self.assertIn(expected, proof['semantic_counterexample'])
                    if 'VERSION_CODES' in target:
                        self.assertEqual(proof['version_code_definitions'][0]['revision'], 'sdk-pin')
                else:
                    self.assertNotIn('semantic_counterexample', proof)

    def test_counterexample_reaches_archived_candidate_confidence(self):
        candidate = FIX.replace('gate.Api', 'other.Version').replace('Api.ready()', 'Version.supported()')
        patch = diff(PATH, BASELINE, candidate)
        sha = hashlib.sha256(patch.encode()).hexdigest()
        hunk, = split_hunks(diff(PATH, BASELINE, FIX))
        ident = hunk['id']
        region = {'path': 'repo/' + PATH, 'symbol': 'handle', 'line_start': 4, 'line_end': 7,
                  'action': 'edit', 'relationship': 'same_function', 'reason': 'Defines the effect.'}
        unit = {'id': ident, 'status': 'AFFECTED', 'invariant': 'Enable the flag on supported releases.',
                'targets': [region]}
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source_sha = 'a' * 64
            ledger = ExecutionBudget(root, source_sha)
            round_record = root / 'run.json'
            round_record.write_text('{"status":"VALIDATION_FAILED"}')
            (root / PATH).write_text(candidate)
            store = CandidateStore(root / 'candidate-store')
            agent = object.__new__(AospBackportAgent)
            agent.record = {'required_affected_units': [ident], 'patch_sha256': sha}
            agent.case = SimpleNamespace(files=(PATH,), repository='repo', target_commit='pinned',
                source_parent='parent-pin', source_commit='fix-pin', donor_repository=None)
            agent.input_diff = None
            agent._current_hunks = [hunk]
            agent.worktree = agent.run_dir = root
            agent.mapping_repository = 'repo'
            agent.mapping_plan = MappingPlan.create({'units': [unit], 'writable_paths': ['repo/' + PATH]},
                [SimpleNamespace(key='repo', head='pinned')], [hunk], {})
            agent._target_baseline_lines = lambda _: BASELINE.splitlines()
            agent._artifact_baseline_text = lambda _: BASELINE
            agent._conditional_donor_sources = lambda _: (PATH, BASELINE, FIX)
            definitions = {('donor', 'gate.Api.ready'): ('Api.java', 'donor-pin', DONOR_API),
                ('target', 'other.Version.supported'): ('Version.java', 'target-pin',
                    TARGET_API.replace('SDK_INT >= 31', 'SDK_INT > 31'))}
            agent._read_conditional_predicate = lambda _, rev, api: definitions.get((rev, api))
            agent._candidate_store = store
            with ledger.active():
                attempt = store.begin(agent_identity(agent), source_record=round_record)
                row_id = store.observe(attempt, patch)
                agent.record['candidate_id'] = row_id
                scope = agent.mapping_plan.sha256
                store.evidence(row_id, 'export_audit', {'status': 'PASS', 'patch_sha256': sha,
                    'mapping_plan_sha256': scope, 'expected_edit_repositories': ['repo'],
                    'round_record': str(round_record), 'attempt_id': attempt})
                store.finish(attempt, status='VALIDATION_FAILED')
                claims = agent._check_hunk_results(f'HUNK-RESULT {ident} implemented conditional effect',
                                                   [PATH], patch, review_mapped=True)
                self.assertFalse(claims['ok'])
                agent._record_candidate_coverage(claims)
            confidence = select_candidate({'input_patch_sha256': source_sha, 'status': 'INCONCLUSIVE'},
                                          store.root, root)['confidence']
            self.assertEqual(confidence['level'], 'LOW')
            self.assertEqual(confidence['checks']['semantic'], 'NOT_EQUIVALENT')
            self.assertIn('SEMANTIC_NOT_EQUIVALENT', confidence['tags'])
            self.assertIn('SDK_INT=31', confidence['summary'])

    def test_retains_identity_of_newly_created_returned_value(self):
        baseline = BASELINE.replace('void handle()', 'Dialog handle()').replace(
            '        proceed();', '        return builder.create();')
        fixed = baseline.replace('        return builder.create();', """        Dialog result = builder.create();
        if (Api.ready()) {
            result.getWindow().enableFlag(true);
        }
        return result;""")
        same = fixed.replace('result', 'dialog')
        self.assertEqual(check(same, baseline=baseline, fix=fixed)['status'], 'REVIEW_REQUIRED')
        for candidate in (same.replace('dialog.getWindow()', 'other.getWindow()'),
                          same.replace('return dialog;', 'return builder.create();'),
                          same.replace('Dialog dialog = builder.create();', 'Dialog dialog = builder.recreate();')):
            with self.subTest(candidate=candidate):
                self.assertEqual(check(candidate, baseline=baseline, fix=fixed)['status'], 'UNRESOLVED')

    def test_terminal_call_still_requires_a_transfer(self):
        fixed = FIX.replace('getWindow().enableFlag(true);', 'finish();')
        unresolved = check(fixed, fix=fixed)
        self.assertEqual(unresolved['status'], 'UNRESOLVED')
        candidate = fixed.replace('finish();', 'finish();\n            return;')
        terminal = check(candidate, fix=fixed)
        self.assertEqual(terminal['status'], 'COVERED')
        self.assertEqual(terminal['obligations'][0]['local_proof']['status'], 'EXCLUDED')

    def test_mapped_coverage_requires_review_and_changed_line_citations(self):
        hunk, = split_hunks(diff(PATH, BASELINE, FIX))
        identifier = hunk['id']
        unit = {'id': identifier, 'status': 'AFFECTED', 'invariant': 'Enable the flag on supported releases.',
                'targets': [{'path': 'repo/' + PATH, 'symbol': 'handle', 'line_start': 4, 'line_end': 7,
                             'action': 'edit', 'relationship': 'same_function', 'reason': 'Defines the effect.'}]}
        for verdict, lines, accepted in (('COVERED', [6, 7], True), ('COVERED', [6], False),
                                         ('UNRESOLVED', [], False)):
            with self.subTest(verdict=verdict, lines=lines), TemporaryDirectory() as tmp:
                root = Path(tmp)
                after = diff(PATH, BASELINE, FIX)
                (root / PATH).write_text(FIX)
                agent = object.__new__(AospBackportAgent)
                agent.record = {'required_affected_units': [identifier]}
                agent.case = SimpleNamespace(files=(PATH,), source_parent='parent-pin', source_commit='fix-pin')
                agent._current_hunks = [hunk]
                agent.worktree = agent.run_dir = root
                agent.mapping_repository = 'repo'
                agent.mapping_plan = MappingPlan.create({'units': [unit], 'writable_paths': ['repo/' + PATH]},
                    [SimpleNamespace(key='repo', head='pinned')], [hunk], {})
                agent._target_baseline_lines = lambda _: BASELINE.splitlines()
                agent._artifact_baseline_text = lambda _: BASELINE
                agent._conditional_donor_sources = lambda _: (PATH, BASELINE, FIX)
                review = {'regions': [{'id': identifier + ':1', 'verdict': verdict, 'candidate_lines': lines,
                                       'reason': 'Reviewed guard, receiver, argument, order and normal flow.'}]}
                runtime = QueueRuntime([(review, None)] * 2)
                agent.runtime_factory = runtime.factory
                agent.model = agent.model_provider = None
                agent.turn_timeout = 10
                agent.model_scope = lambda **kwargs: None
                agent.audit_diff = lambda: {}
                agent._render_patch = lambda audit: after
                reports = {}
                agent._json = lambda name, value: reports.update({name: value})
                result = agent._check_hunk_results(f'HUNK-RESULT {identifier} implemented conditional effect',
                                                   [PATH], after, review_mapped=True)
                self.assertEqual(result['ok'], accepted, result['feedback'])
                self.assertTrue(runtime.calls[0]['read_only'])
                self.assertIn('conditional_java_effect', runtime.calls[0]['prompt'])
                flow = result['claims'][0]['target_evidence']['regions'][0]['control_flow_obligations']
                self.assertEqual(flow['status'], 'COVERED' if accepted else 'UNRESOLVED')
                report, = [value for name, value in reports.items() if name.startswith('mapped-coverage-')]
                shadow, = report['conditional_effect_shadow']
                self.assertEqual(shadow['review_verdict'], flow['status'])
                self.assertTrue(shadow['structural_match'])
                self.assertIs(shadow['matches_review'], None if lines == [6] else accepted)
