"""Scoped draft rejection across the real local Git and scripted product paths."""
from pathlib import Path
import unittest
from unittest.mock import patch

from aosp_agent.candidate_store import CandidateStore
from aosp_agent.lifecycle import RecoveryBlocked
from aosp_agent.mapped_run import from_case
from engine_fixtures import BASELINE, FIXED, GitFixture, ScriptedRuntime, git, write_counter
from test_diff_workflow import QueueRuntime
from test_product_retry_flow import product_runner
import test_project_first as projects


# The declaration and implementation share a file. Only the implementation is writable.
BAD = FIXED.replace('normalize_count(value)', 'normalize_count(value=1)')


def scoped_mapping():
    mapping = projects.ProjectFirstTest().assessment()
    unit = mapping['units'][0]
    edit = unit['targets'][0]
    unit['targets'].append({**edit, 'action': 'read_dependency', 'relationship': 'dependency', 'line_end': 1})
    edit.update(relationship='data_or_configuration', line_start=2)
    target = unit['evidence'][0]
    unit['evidence'].append({**target, 'line_end': 1, 'excerpt': BASELINE.splitlines()[0]})
    target.update(line_start=2, excerpt=BASELINE.splitlines()[1])
    mapping['scope_closure'] = projects.closure_for(mapping)
    mapping['proof_groups'] = projects.proof_groups_for(mapping)
    return mapping


class ScopeRepairTest(unittest.TestCase):
    def run_case(self, fx, drafts, failures=0, budget=6, declarations=None, second_mapping=None):
        runner, prepared = product_runner(fx, failures)
        queued = [(scoped_mapping(), None)]
        if second_mapping:
            queued.append((second_mapping, None))
        mapping = QueueRuntime(queued)
        snapshots = []

        def writer(content):
            def write(cwd):
                snapshots.append((cwd / 'counter.py').read_text())
                write_counter(content)(cwd)
            return write

        backend = ScriptedRuntime(fx.assessment(), [writer(draft) for draft in drafts],
                                  patch_responses=declarations)

        def factory(**options):
            if Path(options['events_path']).name == 'sdk-assessment.jsonl':
                return mapping
            return backend

        agent = from_case(fx.case(), fx.source_root, fx.run_root,
            catalog=projects.ProjectFirstTest().catalog(fx), repository_keys=['repo'],
            runtime_factory=factory, candidate_attempts=budget, max_rounds=len(queued),
            build_runner=runner, prepared_case=prepared)
        result = agent.run(verify=True, mechanical=False)
        writes = [turn['prompt'] for turn in backend.calls if not turn['read_only']]
        self.assertEqual((fx.repo / 'counter.py').read_text(), BASELINE)
        self.assertEqual(git(fx.repo, 'status', '--porcelain'), '')
        self.assertEqual(result['execution_budget']['consumed'].get('candidate_turns'), len(writes))
        marker = fx.root / 'compiled'
        compiled = marker.read_text().splitlines() if marker.exists() else []
        return result, writes, snapshots, compiled

    def test_draft_rollback_and_retry_even_if_declarations_missing(self):
        with GitFixture() as fx:
            result, writes, starts, compiled = self.run_case(
                fx, [BAD, FIXED], declarations=['missing declaration', None])
            self.assertEqual(starts, [BASELINE, BASELINE])
            self.assertIn('repo/counter.py', writes[1])
            self.assertIn('"line_start": 1', writes[1])
            self.assertIn('"edit_ranges": [[2, 2]]', writes[1])
            self.assertIn('rolled back', writes[1])
            self.assertEqual(len(compiled), 1)
            self.assertEqual(result['status'], 'VALIDATED')
            self.assertEqual(result['candidate_delivery']['patches']['repo']['sha256'], compiled[0].split()[0])

    def test_compiler_repair_rolls_back_to_the_exact_failed_patch(self):
        with GitFixture() as fx:
            result, writes, starts, compiled = self.run_case(fx,
                [FIXED, BAD, FIXED + '# revision 3\n'], failures=1)
            self.assertEqual(starts, [BASELINE, FIXED, FIXED])
            self.assertIn('compile-1', writes[2])
            self.assertIn('scope_rejection', writes[2])
            self.assertIn('"edit_ranges": [[2, 2]]', writes[2])
            self.assertEqual(len(compiled), 2)
            self.assertEqual(result['status'], 'VALIDATED')
            self.assertTrue(compiled[-1].endswith('# revision 3'))

    def test_rejected_drafts_only_never_build_or_fallback(self):
        with GitFixture() as fx:
            result, writes, starts, compiled = self.run_case(fx, [BAD, BAD], budget=4)
            self.assertEqual(starts, [BASELINE, BASELINE])
            self.assertEqual(compiled, [])
            self.assertEqual(result['completion_blocked_by'], 'SCOPE_REJECTED')
            self.assertEqual(result['candidate_delivery']['patches'], {})
            self.assertEqual(result['coverage_blockers'][0]['line_start'], 1)
            self.assertEqual(result['result'], 'FAILED')
            self.assertIn('repo/counter.py 第 1 行', result['reason'])

    def test_rejected_last_draft_does_not_displace_a_valid_one(self):
        with GitFixture() as fx:
            result, writes, starts, compiled = self.run_case(fx, [FIXED, BAD], budget=4,
                declarations=['no declaration', None])
            self.assertEqual(starts, [BASELINE, FIXED])
            self.assertEqual(len(compiled), 1)
            self.assertEqual(result['status'], 'VALIDATED')
            self.assertEqual(result['candidate_delivery']['patches']['repo']['sha256'], compiled[0].split()[0])

    def test_unverified_rollback_is_still_fatal(self):
        with GitFixture() as fx, patch.object(CandidateStore, '_undo_restore',
                side_effect=RecoveryBlocked('cannot confirm rollback')):
            result, writes, starts, compiled = self.run_case(fx, [BAD])
            self.assertEqual(result['status'], 'BLOCKED')
            self.assertEqual(len(writes), 1)
            self.assertEqual(compiled, [])
            self.assertEqual(result['candidate_delivery']['patches'], {})

    def test_repeated_violation_rechecks_scope_without_granting_an_edit(self):
        with GitFixture() as fx:
            result, writes, starts, compiled = self.run_case(fx, [BAD, BAD, FIXED], second_mapping=scoped_mapping())
            self.assertEqual(len(result['rounds']), 2)
            self.assertEqual(len(writes), 3)
            self.assertEqual(starts, [BASELINE] * 3)
            self.assertEqual(len(compiled), 1)
            self.assertEqual(result['status'], 'VALIDATED')
