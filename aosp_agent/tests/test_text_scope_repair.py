"""Text-only migration uses the same rejection and build budget as mapped migration."""
from types import SimpleNamespace
import unittest

from aosp_agent.project_first import ProjectFirstAgent
from engine_fixtures import BASELINE, FIXED, GitFixture
from test_diff_workflow import QueueRuntime
from test_product_retry_flow import product_runner
from test_scope_repair_flow import BAD, scoped_mapping
import test_diff_workflow as workflow
import test_joint_validation as joint
import test_project_first as projects


class TextScopeRepairTest(unittest.TestCase):
    def test_quality_and_compiler_rejections_are_never_submitted(self):
        with GitFixture() as fx:
            runner, prepared = product_runner(fx, failures=1)
            project = projects.ProjectFirstTest()
            mapping = scoped_mapping()
            coverage = workflow.DiffWorkflowTest().coverage(SimpleNamespace(units=mapping['units']))
            incomplete = {**coverage, 'coverage': []}
            snapshots = []

            def edit(text):
                def write(cwd):
                    path = cwd / 'repo/counter.py'
                    snapshots.append(path.read_text())
                    path.write_text(text)
                return write

            runtime = QueueRuntime([(mapping, None),
                (incomplete, edit(BAD)), (coverage, edit(FIXED)),
                (incomplete, edit(BAD)), (coverage, edit(FIXED + '# revised\n')),
                (joint.JointValidationTest().review(), None)])
            agent = ProjectFirstAgent(project.source(), fx.source_root, fx.run_root,
                catalog=project.catalog(fx), repository_keys=['repo'], runtime_factory=runtime.factory,
                candidate_attempts=6, build_runner=runner, prepared_case=prepared)
            result = agent.run(verify=True)
            self.assertEqual(result['status'], 'VALIDATED', result.get('error') or result.get('completion_blocked_by'))
            self.assertEqual(snapshots, [BASELINE, BASELINE, FIXED, FIXED])
            writes = [r['prompt'] for r in runtime.calls if not r['read_only']]
            self.assertIn('edit_ranges', writes[1])
            self.assertIn('scope_rejection', writes[3])
            self.assertEqual(result['execution_budget']['consumed']['candidate_turns'], 4)
            compiled = (fx.root / 'compiled').read_text().splitlines()
            self.assertEqual(len(compiled), 2)
            self.assertEqual(result['candidate_delivery']['patches']['repo']['sha256'], compiled[-1].split()[0])
            self.assertEqual((fx.repo / 'counter.py').read_text(), BASELINE)
