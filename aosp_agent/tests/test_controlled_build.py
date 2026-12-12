"""Prepared baseline/candidate wiring using real local Git transactions, no model."""
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from aosp_agent.build_environment import validate_build_config, canonical_hash, BuildEnvironmentBlocked
from aosp_agent.controlled_build import controlled_build_session
from aosp_agent.joint_validation import verify_joint, finish_joint
from aosp_agent.delivery import update_delivery
from aosp_agent.project_first import ProjectFirstAgent
from engine_fixtures import GitFixture, BASELINE
from test_build_environment import config_for
import test_joint_validation as joint_fixtures


class ControlledBuildTest(unittest.TestCase):
    def controller(self, fx, *, baseline_code=0, candidate_code=0, stderr='', dirty_build=False):
        fixture = joint_fixtures.JointValidationTest()
        runner = fixture.build_runner(fx)
        original = runner.read_text()
        # Both phases run a real process. Only candidate phase applies the
        # bundle through the production transaction/restore implementation.
        source = original.replace("if '--build-only' not in sys.argv:", f"""if '--baseline' in sys.argv:
    assert all((Path({str(fx.source_root)!r}) / key / 'counter.py').read_text() == {BASELINE!r} for key in ('repo', 'repo2'))
    marker.with_name('baseline-invocations').write_text('baseline')
    print('undefined module dependency' if {baseline_code} else 'baseline complete')
    raise SystemExit({baseline_code})
if '--build-only' not in sys.argv:""")
        if dirty_build:
            source += f"\nPath({str(fx.repo / 'unexpected')!r}).touch()\n"
        source += f"\nprint({stderr!r}, file=sys.stderr)\nraise SystemExit({candidate_code})\n"
        runner.write_text(source)
        agent = fixture.controller(fx, runner=runner, prepare=True)
        check = {'stage': 'android_module_build', 'argv': [str(runner), 'module_repo', 'module_repo2'],
                 'covers': ['repo', 'repo2'], 'coverage': 'partial', 'artifacts': []}
        agent.joint_plan['checks'] = [check]
        config = config_for(fx); config['runner'] = str(runner)
        config = validate_build_config(config)
        prepared = SimpleNamespace(manager=SimpleNamespace(config={'build': config}),
            receipt_path=fx.root / 'preparation.json', environment={'source_root': str(fx.source_root),
                'project_pins': {'repo': fx.target, 'repo2': fx.target},
                'manifest': {'manifest_commit': 'a'*40}})
        prepared.materialize_all = lambda: prepared.environment
        agent.prepared_case = prepared
        agent.record.update(status='PATCH_UNVERIFIED', patches={key: {'sha256': child.record['patch_sha256']}
                                                               for key, child in agent.children.items()})
        return agent

    def test_unprepared_bundled_runner_blocks_before_any_build_or_candidate_repair(self):
        with GitFixture() as fx:
            fixture = joint_fixtures.JointValidationTest()
            agent = fixture.controller(fx, runner=Path(__file__).resolve().parents[2] / 'scripts/module-build-r760.sh', prepare=True)
            with patch('aosp_agent.joint_validation.run_check', side_effect=AssertionError('must not execute')):
                result = verify_joint(agent)
            self.assertEqual(result['status'], 'BLOCKED')
            self.assertEqual(result['blocked_by'], 'BUILD_ENVIRONMENT_BLOCKED')
            self.assertTrue(all(child.record['patch_sha256'] for child in agent.children.values()))

    def test_product_build_runs_once_per_candidate_and_preserves_raw_exit(self):
        for rc in (0, 7):
            with self.subTest(rc=rc), GitFixture() as fx:
                agent = self.controller(fx, baseline_code=1, candidate_code=rc)
                for _ in range(2):
                    result = verify_joint(agent)
                    command, = result['commands']
                    self.assertEqual(command['argv'], [agent.prepared_case.manager.config['build']['runner']])
                    self.assertEqual(command['product_build_returncode'], rc)
                    self.assertEqual(command['source_restoration'], 'PASS')
                    self.assertEqual(result['policy']['product_build'], 'FAIL' if rc else 'PASS')
                    self.assertEqual(result['sufficient_for_validated'], rc == 0)
                    self.assertFalse((fx.root / 'baseline-invocations').exists())
                self.assertEqual((fx.root / 'build-invocations').read_text(), '2')
                agent.record.update(candidate_bundle_sha256=result['candidate_bundle_sha256'], joint_verification=result)
                for row in agent.record['patches'].values():
                    row['replay'] = 'pass'
                update_delivery(agent.record)
                self.assertEqual(agent.record['build_validation']['product_build'], 'FAIL' if rc else 'PASS')

    def test_unresolved_guard_is_preserved_and_product_still_runs(self):
        with GitFixture() as fx:
            agent = self.controller(fx)
            child = agent.children['repo']
            child.record['repair_obligation_review'] = {'status': 'UNRESOLVED',
                'patch_sha256': child.record['patch_sha256'], 'coverage_gaps': [{'obligation_id': 'guard:2'}]}
            contract = {'repair_contract': [{'id': 'guard:2'}]}
            with patch.object(type(child.mapping_plan), 'data', return_value=contract):
                result = verify_joint(agent)
            self.assertEqual(result['policy']['product_build'], 'PASS')
            self.assertEqual(child.record['final_verification']['blocked_by'], 'GUARDED_REPAIR_REVIEW')
            self.assertEqual(agent.record['quality_findings']['repo']['patch_sha256'], child.record['patch_sha256'])
            self.assertEqual((fx.root / 'build-invocations').read_text(), '1')

    def test_no_product_exit_is_setup_blocked_and_resource_failure_pauses(self):
        for rc, message, reason in ((117, 'lunch failed', 'BUILD_ENVIRONMENT_BLOCKED'),
                                    (1, 'No space left on device', 'HOST_RESOURCE_BLOCKED')):
            with self.subTest(rc=rc), GitFixture() as fx:
                agent = self.controller(fx, candidate_code=rc, stderr=message)
                with patch('aosp_agent.case.product_runner', return_value=rc == 117):
                    result = verify_joint(agent)
                self.assertEqual(result['status'], 'BLOCKED')
                self.assertEqual(agent.record['completion_blocked_by'], reason)
                self.assertEqual(result['pause_batch'], rc == 1)
                if rc == 117:
                    self.assertNotIn('product_build', result['policy'])
                    self.assertIsNone(result['commands'][0]['product_build_returncode'])

    def test_restore_failure_preserves_successful_compiler_exit(self):
        from aosp_agent.lifecycle import RecoveryBlocked
        with GitFixture() as fx:
            agent = self.controller(fx, dirty_build=True)
            with self.assertRaises(RecoveryBlocked):
                verify_joint(agent)
            receipt = json.loads((agent.run_dir / 'module-build-restore/bundle.json').read_text())
            self.assertEqual(receipt['build_returncode'], 0)
            self.assertEqual(receipt['restore'], 'FAIL')

    def test_outer_summary_keeps_environment_and_dependency_evidence(self):
        agent = ProjectFirstAgent.__new__(ProjectFirstAgent)
        agent.record = {'impact_decision': 'AFFECTED', 'impact_analysis': {'status': 'COMPLETED'},
                        'rounds': [{'record': '/fixture/round.json', 'projects': ['repo']}]}
        agent._save = lambda: update_delivery(agent.record)
        result = {'status': 'PATCH_UNVERIFIED', 'impact_decision': 'AFFECTED',
            'build_environment': {'environment_id': 'e'}, 'runtime_build_discovery': {'coverage': 'partial'},
            'dependency_evidence_revalidation': {'status': 'REQUIRED'},
            'completion_blocked_by': 'BUILD_ENVIRONMENT_BLOCKED', 'pause_batch': False}
        saved = agent._finish(result)
        for key in result:
            self.assertEqual(saved[key], result[key])

    def test_product_build_keeps_requested_vector_with_legacy_mapping(self):
        with GitFixture() as fx:
            agent = self.controller(fx)
            prepared = agent.prepared_case
            pins = prepared.environment['project_pins']
            prepared.manager.config['build']['compatibility_mappings'] = [{
                'id': 'old-profile', 'target_vector_sha256': canonical_hash(pins),
                'validation_pins': {**pins, 'repo2': 'b' * 40}, 'basis': 'historical mapping'}]
            with controlled_build_session(agent) as build:
                self.assertEqual(build.identity['project_pins'], pins)
                self.assertEqual(build.identity['differences'], {})

    def test_physical_view_cannot_skip_full_audit_with_a_saved_overlay_flag(self):
        with GitFixture() as fx:
            agent = self.controller(fx)
            agent.prepared_case.environment['fresh_product_overlay'] = True
            from aosp_agent.build_environment import _source_snapshot
            with patch('aosp_agent.build_environment._source_snapshot', wraps=_source_snapshot) as snapshot:
                self.assertTrue(verify_joint(agent)['sufficient_for_validated'])
            self.assertEqual(snapshot.call_count, 2)

if __name__ == '__main__':
    unittest.main()
