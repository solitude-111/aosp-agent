"""Product feedback integration with a local donor, scripted model and Git transactions."""
import hashlib
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

from aosp_agent.build_environment import validate_build_config
from aosp_agent.mapped_run import from_case
from engine_fixtures import BASELINE, FIXED, GitFixture, ScriptedRuntime, git, write_counter
from test_build_environment import config_for
from test_diff_workflow import QueueRuntime
import test_project_first as projects


def product_runner(fx, failures):
    runner = fx.root / 'fixture-product'
    runner.write_text(f'''#!{sys.executable}
import json, os, sys
from pathlib import Path
sys.path.insert(0, {str(Path(__file__).resolve().parents[2])!r})
from aosp_agent.build_transaction import transaction
root = Path({str(fx.root)!r})
if len(sys.argv) == 1:
    raise SystemExit(transaction(root / 'source', root / 'shared.lock',
        [sys.executable, __file__, '--build-only']))
assert sys.argv[1:] == ['--build-only']
bundle = json.loads(Path(os.environ['AOSP_AGENT_PATCH_BUNDLE']).read_text())
repo, = bundle['repositories']
assert (Path(repo['target_repo']) / 'counter.py').read_bytes() == (Path.cwd() / 'repo/counter.py').read_bytes()
marker = root / 'compiled'
with marker.open('a') as stream:
    revision = (Path(repo['target_repo']) / 'counter.py').read_text().splitlines()[-1]
    print(repo['sha256'], revision, file=stream)
n = len(marker.read_text().splitlines())
if n <= {failures}:
    print(f'repo/counter.py:2:5: error: compile-{{n}}', file=sys.stderr)
    raise SystemExit(1)
''')
    runner.chmod(0o700)
    config = config_for(fx)
    config['runner'] = str(runner)
    prepared = SimpleNamespace(manager=SimpleNamespace(config={'build': validate_build_config(config)}),
        receipt_path=fx.root / 'preparation.json', environment={'source_root': str(fx.source_root),
            'project_pins': {'repo': fx.target}, 'manifest': {'manifest_commit': 'a'*40}})
    prepared.materialize_all = lambda: prepared.environment
    return runner, prepared


class ProductRetryFlowTest(unittest.TestCase):
    def exercise(self, fx, declarations, failures, *, revisions=None, budget=6):
        runner, prepared = product_runner(fx, failures)
        data = projects.ProjectFirstTest()
        mapping = QueueRuntime([(data.assessment(), None)])
        if revisions is None:
            revisions = range(1, len(declarations) + 1)
        edits = [write_counter(BASELINE if i is None else FIXED + f'# revision {i}\n') for i in revisions]
        backend = ScriptedRuntime(fx.assessment(), edits, patch_responses=declarations)

        def factory(**options):
            return mapping if Path(options['events_path']).name == 'sdk-assessment.jsonl' else backend

        agent = from_case(fx.case(), fx.source_root, fx.run_root, catalog=data.catalog(fx),
                          repository_keys=['repo'], runtime_factory=factory, candidate_attempts=budget,
                          build_runner=runner, prepared_case=prepared)
        result = agent.run(verify=True, mechanical=False)
        writes = [turn['prompt'] for turn in backend.calls if not turn['read_only']]
        self.assertEqual(result['execution_budget']['consumed'].get('candidate_turns'), len(writes))
        self.assertEqual(len(result['rounds']), 1)
        self.assertEqual((fx.repo / 'counter.py').read_text(), BASELINE)
        self.assertEqual(git(fx.repo, 'status', '--porcelain'), '')
        if not (fx.root / 'compiled').exists():
            return result, writes, []
        compiled = [line.split()[0] for line in (fx.root / 'compiled').read_text().splitlines()]
        self.assertEqual(len(set(compiled)), len(compiled))
        candidate = (result['diagnostic_candidate'] if result['status'] == 'VALIDATION_FAILED'
                     else result['candidate_delivery'])
        self.assertIn('repo', candidate['patches'],
                      (result['status'], result.get('completion_blocked_by'), result.get('error')))
        delivered = candidate['patches']['repo']
        self.assertEqual(hashlib.sha256(Path(delivered['file']).read_bytes()).hexdigest(), delivered['sha256'])
        return result, writes, compiled

    def test_quality_budget_reserves_sibling_drafts_and_survives_replan(self):
        from aosp_agent.product_retry import ProductAttempts
        from aosp_agent.execution_budget import ExecutionBudget
        with GitFixture() as fx:
            ledger = ExecutionBudget(fx.run_root, 'input', limits={'candidate_turns': 6})
            with ledger.active():
                first = ProductAttempts(['repo', 'peer'])
                self.assertEqual(first.quality_limit('repo', 3), 3)
                for _ in range(3):
                    ledger.admit_model(read_only=False)
                self.assertEqual(first.quality_limit('peer', 3), 1)
                resumed = ProductAttempts(['repo'])
                self.assertEqual(resumed.quality_limit('repo', 3), 1)
                ledger.admit_model(read_only=False)
                self.assertEqual(ProductAttempts(['repo']).quality_limit('repo', 3), 0)
                self.assertEqual(resumed.remaining(), 2)

    def test_small_explicit_budget_keeps_two_repairs(self):
        with GitFixture() as fx:
            result, writes, compiled = self.exercise(fx, ['no declaration'] * 3, 2, budget=3)
            self.assertEqual((len(writes), len(compiled)), (3, 3))
            self.assertIn('compile-1', writes[1])
            self.assertIn('compile-2', writes[2])
            self.assertEqual(result['status'], 'VALIDATED')

    def test_locate_first_compiles_grounded_patch_despite_remaining_question(self):
        from test_location_handoff import location, impact_reply
        with GitFixture() as fx:
            runner, prepared = product_runner(fx, failures=1)
            report = impact_reply(fx, 'AFFECTED', [{'unit_id': 'f001-h001', 'target_indices': [1]}])
            report['location_gaps'] = ['Locate the unconfirmed caller in the older layout.']
            mapping = QueueRuntime([(location(), None)])
            backend = ScriptedRuntime(report, [write_counter(FIXED), write_counter(FIXED + '# revised\\n')])
            def factory(**options):
                return mapping if Path(options['events_path']).name == 'sdk-location-handoff.jsonl' else backend
            agent = from_case(fx.case(), fx.source_root, fx.run_root,
                              catalog=projects.ProjectFirstTest().catalog(fx), locate_first=True,
                              repository_keys=['repo'], max_rounds=1, candidate_attempts=6,
                              runtime_factory=factory, build_runner=runner, prepared_case=prepared)
            result = agent.run(verify=True, mechanical=False)
            self.assertEqual(result['status'], 'VALIDATED', result.get('completion_blocked_by'))
            self.assertEqual(result['candidate_delivery']['confidence']['level'], 'TENTATIVE')
            self.assertEqual(len((fx.root / 'compiled').read_text().splitlines()), 2)
            self.assertEqual((fx.repo / 'counter.py').read_text(), BASELINE)

    def test_null_region_error_reaches_build_on_draft_and_compiler_repair(self):
        from unittest.mock import patch
        from aosp_agent.engine import AospBackportAgent

        review = AospBackportAgent._review_draft

        def reviewed_draft(child, *args, **kwargs):
            claims, receipt = review(child, *args, **kwargs)
            region, = claims['claims'][0]['target_evidence']['regions']
            self.assertTrue(region['ok'])
            # Match the explicit null emitted by the mapped semantic reviewer.
            region['error'] = None
            return claims, receipt

        with GitFixture() as fx, patch.object(AospBackportAgent, '_review_draft', reviewed_draft):
            result, writes, compiled = self.exercise(fx, [None, None], failures=1)
            self.assertEqual((len(writes), len(compiled)), (2, 2))
            self.assertIn('compile-1', writes[1])
            self.assertEqual(result['status'], 'VALIDATED')
            self.assertEqual(result['candidate_delivery']['patches']['repo']['sha256'], compiled[-1])

    def test_quality_then_two_distinct_compiler_errors(self):
        with GitFixture() as fx:
            result, writes, compiled = self.exercise(fx, ['no declaration', None, 'no declaration', None], 2)
            self.assertEqual((len(writes), len(compiled)), (4, 3))
            self.assertEqual((fx.root / 'compiled').read_text().splitlines(),
                             [f'{sha} # revision {i}' for i, sha in enumerate(compiled, 2)])
            self.assertIn('HUNK-RESULT', writes[1])
            self.assertIn('compile-1', writes[2])
            self.assertIn('compile-2', writes[3])
            self.assertEqual(result['status'], 'VALIDATED')
            self.assertEqual(result['candidate_delivery']['patches']['repo']['sha256'], compiled[-1])
            self.assertEqual(result['patches']['repo']['sha256'], compiled[-1])

    def test_quality_limit_still_builds_an_unproven_patch(self):
        with GitFixture() as fx:
            partial = ('HUNK-RESULT f001-h001 implemented ordinary bounds\n'
                       'HUNK-RESULT f001-h002 implemented extraneous declaration')
            result, writes, compiled = self.exercise(fx, [partial] + ['no declaration'] * 3, 0)
            # Only draft 1 covers the real hunk. It should beat all three later drafts.
            self.assertEqual((fx.root / 'compiled').read_text().strip(), f'{compiled[0]} # revision 1')
            self.assertEqual((len(writes), len(compiled)), (4, 1))
            self.assertEqual(result['status'], 'VALIDATED')
            self.assertEqual(result['candidate_delivery']['confidence']['level'], 'TENTATIVE')
            self.assertEqual(result['candidate_delivery']['patches']['repo']['sha256'], compiled[0])

    def test_same_patch_same_problem_stops_quality_retries(self):
        with GitFixture() as fx:
            result, writes, compiled = self.exercise(fx, ['no declaration'] * 2, 0, revisions=[1, 1])
            self.assertEqual((len(writes), len(compiled)), (2, 1))
            self.assertEqual(result['status'], 'VALIDATED')

    def test_empty_final_draft_builds_the_previous_replayable_patch(self):
        for revisions in ([1, 2, 3, None], [1, 2, None, None]):
            with self.subTest(revisions=revisions), GitFixture() as fx:
                result, writes, compiled = self.exercise(fx, ['no declaration'] * 4, 0, revisions=revisions)
                self.assertEqual((len(writes), len(compiled)), (4, 1))
                self.assertEqual(result['status'], 'VALIDATED')
                self.assertEqual(result['candidate_delivery']['patches']['repo']['sha256'], compiled[0])
                self.assertIn('# revision', (fx.root / 'compiled').read_text())

    def test_empty_last_compiler_repair_keeps_prior_failed_candidate(self):
        with GitFixture() as fx:
            result, writes, compiled = self.exercise(fx, ['no declaration'] * 6, 2, revisions=[1, 2, 3, 4, 5, None])
            self.assertEqual((len(writes), len(compiled)), (6, 2))
            self.assertEqual(result['status'], 'VALIDATION_FAILED')
            self.assertEqual(result['result'], 'FAILED')
            self.assertEqual(result['candidate_delivery']['confidence']['level'], 'NONE')
            self.assertEqual(result['candidate_delivery']['patches'], {})
            self.assertIn(result['diagnostic_candidate']['patches']['repo']['sha256'], compiled)

    def test_no_applicable_candidate_does_not_claim_a_build_failure(self):
        with GitFixture() as fx:
            result, _, compiled = self.exercise(fx, [None] * 4, 0, revisions=[None] * 4)
            self.assertEqual(compiled, [])
            self.assertEqual(result['completion_blocked_by'], 'NO_APPLICABLE_CANDIDATE')
            self.assertFalse(result.get('joint_verification', {}).get('commands'))
            self.assertNotEqual(result['build_validation']['status'], 'FAIL')
            self.assertEqual(result['candidate_delivery']['confidence']['level'], 'NONE')

    def test_first_draft_passes_quality_and_uses_all_remaining_repairs(self):
        with GitFixture() as fx:
            result, writes, compiled = self.exercise(fx, [None] * 6, 6, budget=None)
            self.assertEqual((len(writes), len(compiled)), (6, 6))
            self.assertEqual(result['status'], 'VALIDATION_FAILED')
            self.assertEqual(result['result'], 'FAILED')
            self.assertEqual(result['candidate_delivery']['confidence']['level'], 'NONE')
            self.assertEqual(result['candidate_delivery']['patches'], {})
            self.assertIn(result['diagnostic_candidate']['patches']['repo']['sha256'], compiled)
            for index in range(1, len(writes)):
                self.assertIn(f'compile-{index}', writes[index])

    def test_text_compiler_retry_can_build_with_unresolved_quality(self):
        from aosp_agent.project_first import ProjectFirstAgent
        import test_diff_workflow as workflow
        import test_joint_validation as joint

        with GitFixture() as fx:
            runner, prepared = product_runner(fx, failures=1)
            data = projects.ProjectFirstTest()
            coverage = workflow.DiffWorkflowTest().coverage(SimpleNamespace(units=data.assessment()['units']))
            incomplete = {**coverage, 'coverage': []}
            runtime = QueueRuntime([(data.assessment(), None),
                (coverage, lambda cwd: (cwd / 'repo/counter.py').write_text(FIXED)),
                (incomplete, lambda cwd: (cwd / 'repo/counter.py').write_text(FIXED + '# repaired\n')),
                (joint.JointValidationTest().review(), None)])
            agent = ProjectFirstAgent(data.source(), fx.source_root, fx.run_root, catalog=data.catalog(fx),
                repository_keys=['repo'], runtime_factory=runtime.factory, candidate_attempts=6,
                build_runner=runner, prepared_case=prepared)
            result = agent.run(verify=True)
            writes = [call['prompt'] for call in runtime.calls if not call['read_only']]
            self.assertEqual(len(writes), 2)
            self.assertIn('compile-1', writes[1])
            self.assertEqual(len((fx.root / 'compiled').read_text().splitlines()), 2)
            self.assertEqual(result['status'], 'VALIDATED')
            self.assertEqual(result['candidate_delivery']['confidence']['level'], 'TENTATIVE')
            self.assertEqual((fx.repo / 'counter.py').read_text(), BASELINE)
