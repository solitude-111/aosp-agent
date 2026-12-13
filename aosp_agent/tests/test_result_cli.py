"""Public CLI projections, including the real product patch-selection path."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from aosp_agent.__main__ import _main
from aosp_agent.unattended import _worker
from engine_fixtures import GitFixture
import test_product_retry_flow as product


class ResultCliTest(unittest.TestCase):
    def invoke(self, *args, expected=0):
        out = io.StringIO()
        with patch.object(sys, 'argv', ['agent', *map(str, args)]), contextlib.redirect_stdout(out):
            self.assertEqual(_main(), expected)
        return json.loads(out.getvalue())

    def test_status_resume_and_diff_prefer_the_grade_and_keep_audit_opt_in(self):
        with GitFixture() as fx:
            row, _, builds = product.ProductRetryFlowTest().exercise(fx, ['no declaration'], 0, budget=1)
            path = fx.run_root / fx.case().cve / 'run.json'
            summary = self.invoke('status', '--record', path)
            audit = self.invoke('status', '--record', path, '--details')
            self.assertEqual(audit['effective_status'], 'VALIDATED')
            self.assertEqual(audit['build_validation']['status'], 'PASS')
            with patch('aosp_agent.resume.resume_project', return_value={**row, 'record': str(path)}):
                resumed = self.invoke('resume', '--record', path)
            with patch('aosp_agent.project_first.ProjectFirstAgent') as project:
                project.return_value.run.return_value = row
                project.return_value.run_dir = path.parent
                direct = self.invoke('diff', '--verify', '--patch', fx.root / 'unused.patch',
                                     '--target-root', fx.source_root)
            for result in (summary, resumed, direct):
                self.assertEqual(result['result'], 'TENTATIVE')
                self.assertTrue(result['reason'])
                self.assertEqual(result['patches']['repo']['sha256'], builds[-1])
                self.assertTrue(Path(result['bundle_file']).is_file())
                self.assertEqual(Path(result['record']), path)
                self.assertNotIn('VALIDATED', json.dumps(result))
                self.assertNotIn('candidate_delivery', result)
                self.assertNotIn('build_validation', result)

    def test_validation_failure_does_not_expose_a_diagnostic_patch(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'run.json'
            row = {'status': 'VALIDATION_FAILED', 'execution_path': 'project_first',
                   'run_options': {'verify': True}, 'candidate_delivery': {
                       'patches': {'repo': {'file': 'rejected.patch'}}, 'confidence': {'level': 'LOW'}}}
            path.write_text(json.dumps(row))
            summary = self.invoke('status', '--record', path)
            self.assertEqual(summary['result'], 'FAILED')
            self.assertTrue(summary['reason'])
            self.assertNotIn('rejected.patch', json.dumps(summary))
            self.assertNotIn('LOW', json.dumps(summary))
            self.assertNotIn('patches', summary)

    def test_status_of_batch_child_cannot_bypass_outer_cleanup(self):
        from test_public_result import compiled
        with tempfile.TemporaryDirectory() as root:
            outer = Path(root).resolve() / 'row-0001/run.json'
            child = outer.parent / 'execution/run.json'
            child.parent.mkdir(parents=True)
            inner = dict(compiled(), run_options={'verify': True})
            child.write_text(json.dumps(inner))
            row = dict(inner, line=1, execution_record=str(child))
            for invalid in ({}, dict(row, execution_record='wrong'),
                            dict(row, status='BLOCKED', completion_blocked_by='ISOLATION_RESTORE_UNVERIFIED')):
                outer.write_text(json.dumps(invalid))
                summary = self.invoke('status', '--record', child)
                self.assertEqual(summary['result'], 'FAILED')
                self.assertNotIn('patches', summary)
            outer.write_text(json.dumps(row))
            summary = self.invoke('status', '--record', child)
            self.assertEqual(summary['record'], str(outer))
            self.assertEqual(summary['result'], 'HIGH')
            self.assertEqual(self.invoke('status', '--record', child, '--details')['record'], str(child))

    def test_status_cannot_publish_stale_results_after_output_failure(self):
        from aosp_agent.output_budget import OutputBudgetUnavailable, OutputBudgetExceeded
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'run.json'
            stale = {'status': 'VALIDATED', 'run_options': {'verify': True}, 'result': 'HIGH',
                     'candidate_delivery': {'patches': {'repo': {'file': 'stale.patch'}}}}
            batch = {'status': 'COMPLETED', 'execution': 'serial_project_first',
                     'run_options': {'verify': True}, 'rows': [stale], 'results': [stale]}
            for record, error in ((stale, OutputBudgetExceeded), (batch, OutputBudgetUnavailable)):
                path.write_text(json.dumps(record))
                with patch('aosp_agent.output_budget.require_output_record', side_effect=error('quota')):
                    summary = self.invoke('status', '--record', path)
                self.assertEqual(summary['completion_blocked_by'], error.kind)
                self.assertTrue(summary['reason'])
                self.assertNotIn('HIGH', json.dumps(summary))
                self.assertNotIn('VALIDATED', json.dumps(summary))
                self.assertNotIn('stale.patch', json.dumps(summary))
                if record is batch:
                    self.assertEqual(summary['status'], 'BLOCKED')
                    self.assertEqual(summary['results'], [])
                else:
                    self.assertEqual(summary['result'], 'FAILED')

    def test_batch_resume_status_and_launcher_share_the_same_result_counts(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root).resolve()
            path = folder / 'batch-status.json'
            batch = {'status': 'COMPLETED', 'execution': 'serial_project_first',
                     'run_options': {'verify': True}, 'row_count': 2, 'record': str(path),
                     'rows': [{'line': 1, 'status': 'NOT_AFFECTED', 'impact_decision': 'NOT_AFFECTED'},
                              {'line': 2, 'status': 'INCONCLUSIVE', 'completion_blocked_by': 'BUDGET_EXHAUSTED'}]}
            path.write_text(json.dumps(batch))
            summary = self.invoke('status', '--record', path)
            self.assertEqual([r['result'] for r in summary['results']], ['NOT_NEEDED', 'FAILED'])
            self.assertTrue(all(r['reason'] for r in summary['results']))
            with patch('aosp_agent.runtime_batch.RuntimeBatch') as runner:
                runner.return_value.run_dir = folder
                runner.return_value.run.return_value = batch
                direct = self.invoke('batch', '--verify', '--input', path, '--run-root', folder,
                                     '--target-root', folder, '--donor-root', folder, expected=4)
            request = folder / 'launch-request.json'
            request.write_text(json.dumps({'config': {}, 'config_sha256': 'test',
                                            'resume': str(path), 'parent_namespace': 'test'}))
            out = io.StringIO()
            with patch('aosp_agent.resume.resume_batch', return_value=batch), \
                 patch('aosp_agent.unattended.LinuxOverlays'), patch('aosp_agent.unattended.PreparationManager'), \
                 patch('aosp_agent.unattended.validate_config', return_value={}), \
                 patch('aosp_agent.unattended.config_digest', return_value='test'):
                resumed = self.invoke('resume', '--record', path, expected=4)
                with contextlib.redirect_stdout(out):
                    self.assertEqual(_worker(request), 0)
            for output in (summary, direct, resumed, json.loads(out.getvalue())):
                self.assertEqual(output['results'], summary['results'])
                self.assertEqual(output['result_counts']['FAILED'], 1)
                self.assertEqual(output['result_counts']['NOT_NEEDED'], 1)
                self.assertEqual(output['status'], 'COMPLETED')
                self.assertEqual(output['record'], str(path))
                self.assertNotIn('counts', output)
                self.assertNotIn('confidence_counts', output)
            receipt = json.loads((folder / 'launcher-status.json').read_text())
            self.assertEqual(receipt['result_counts'], summary['result_counts'])
