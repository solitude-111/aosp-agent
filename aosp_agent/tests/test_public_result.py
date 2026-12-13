"""Public results use one exact product receipt and the selected patch's quality."""
from copy import deepcopy
import unittest

from aosp_agent.delivery import candidate_confidence, final_result, update_delivery


def compiled(**quality):
    checks = dict(coverage='PASS', semantic='PASS', replay='PASS', post_fix_review='PASS',
                  build='PASS', product_build='PASS')
    checks.update(quality)
    patch = {'sha256': 'exported', 'target': 'head'}
    command = dict(stage='android_module_build', build_scope='default_product', returncode=0,
                   product_build_returncode=0, source_restoration='PASS', build_receipt_verified=True,
                   bundle_sha256='receipt', covers=['repo'])
    joint = dict(status='PASS', candidate_bundle_sha256='exact', bundle_sha256='receipt',
                 commands=[command], sufficient_for_validated=True,
                 policy=dict(satisfied=True, id='default_product_v1', product_build='PASS'))
    return update_delivery(dict(status='VALIDATED', candidate_bundle_sha256='exact',
        patches={'repo': dict(patch, replay='pass')}, joint_verification=joint,
        final_round_record='r02', candidate_delivery={
            'source_round_record': 'r02', 'patches': {'repo': patch}, 'expected_edit_repositories': ['repo'],
            'confidence': candidate_confidence(checks, selection='primary')}))


class PublicResultTest(unittest.TestCase):
    def test_only_quality_evidence_determines_level_after_handoff(self):
        for checks, level, description in (
                ({}, 'HIGH', '关键行为'),
                ({'post_fix_review': 'NEEDS_REVIEW', 'post_fix_risk': 'medium'}, 'MEDIUM', '中等风险'),
                ({'semantic': 'UNPROVEN', 'unproven_required': ['f003-h001']}, 'TENTATIVE', 'f003-h001'),
                ({'unproven_guards': ['f002-h001:guard:2']}, 'TENTATIVE', 'guard:2'),
                ({'semantic': 'NOT_EQUIVALENT'}, 'LOW', '不等价'),
                ({'missing_donor_obligations': 2}, 'LOW', '2 项')):
            with self.subTest(level=level, checks=checks):
                row = compiled(**checks)
                row['compiler_repairs'] = [{'previous': 'failed'}] * 4
                before = deepcopy(row)
                result = final_result(row)
                self.assertEqual(result['result'], level)
                self.assertEqual(row['candidate_delivery']['confidence']['level'], level)
                self.assertIn(description, result['reason'])
                self.assertEqual(row, before)

    def test_stale_bundle_scope_or_unverified_recovery_cannot_get_a_grade(self):
        for change in (
                lambda r: r.update(status='BLOCKED', completion_blocked_by='ISOLATION_RESTORE_UNVERIFIED'),
                lambda r: r.update(source_audit_errors={'repo': 'dirty'}),
                lambda r: r.update(repository_errors={'repo': {'kind': 'BACKGROUND_CLEANUP_FAILED'}}),
                lambda r: r.update(final_round_record='r03'),
                lambda r: r.update(candidate_bundle_sha256='other'),
                lambda r: r.update(delivery_status='BLOCKED'),
                lambda r: r['candidate_delivery']['patches']['repo'].update(sha256='newer'),
                lambda r: r['candidate_delivery'].update(expected_edit_repositories=['repo', 'peer']),
                lambda r: r['patches']['repo'].update(replay='fail'),
                lambda r: r['candidate_delivery']['confidence'].update(selection='fallback'),
                lambda r: r['joint_verification'].update(commands=[]),
                lambda r: r['joint_verification']['commands'][0].update(product_build_returncode=1),
                lambda r: r['joint_verification']['commands'][0].update(bundle_sha256='other'),
                lambda r: r['joint_verification']['commands'][0].update(build_receipt_verified=False),
                lambda r: r['joint_verification']['commands'][0].update(source_restoration='UNVERIFIED')):
            with self.subTest(line=change.__code__.co_firstlineno):
                row = compiled()
                change(row)
                self.assertEqual(final_result(row)['result'], 'FAILED')

    def test_real_build_failure_with_only_diagnostic_candidate_is_failed(self):
        row = compiled()
        row['status'] = 'VALIDATION_FAILED'
        row['diagnostic_candidate'] = row.pop('candidate_delivery')
        joint = row['joint_verification']
        joint.update(status='FAIL', sufficient_for_validated=False)
        joint['policy'].update(satisfied=False, product_build='FAIL')
        joint['commands'][0].update(returncode=1, product_build_returncode=1, build_receipt_verified=False)
        result = final_result(update_delivery(row))
        self.assertEqual(result['result'], 'FAILED')
        self.assertIn('整树编译失败', result['reason'])

    def test_unbuilt_cases_preserve_the_actual_failure_stage(self):
        for status, blocked, text in (
                ('BLOCKED', 'ISOLATION_RESTORE_UNVERIFIED', '恢复'),
                ('BLOCKED', 'BUILD_ENVIRONMENT_BLOCKED', '环境'),
                ('VALIDATION_FAILED', 'SCOPE_REJECTED', '只读'),
                ('MIGRATION_INCOMPLETE', 'NO_APPLICABLE_CANDIDATE', '未送编'),
                ('INCONCLUSIVE', 'BUDGET_EXHAUSTED', '预算')):
            with self.subTest(status=status):
                result = final_result(update_delivery(dict(status=status, completion_blocked_by=blocked)))
                self.assertEqual(result['result'], 'FAILED')
                self.assertIn(text, result['reason'])
                self.assertNotIn('编译失败', result['reason'])

    def test_replanning_does_not_erase_scope_reason(self):
        from aosp_agent.hunk_scope import READ_DEPENDENCY_CHANGE
        row = dict(status='INCONCLUSIVE', completion_blocked_by='REPLANNING_BUDGET_EXHAUSTED',
                   coverage_blockers=[{'error': READ_DEPENDENCY_CHANGE + ' in test.cc'}])
        self.assertIn('只读', final_result(row)['reason'])
        repaired = compiled()
        repaired['coverage_blockers'] = row['coverage_blockers']
        self.assertEqual(final_result(repaired)['result'], 'HIGH')

    def test_not_affected_and_in_flight_do_not_count_as_failures(self):
        for status in ('NOT_AFFECTED', 'ALREADY_FIXED'):
            self.assertEqual(final_result({'status': status})['result'], 'NOT_NEEDED')
        for status in ('PREPARING', 'INVESTIGATING', 'REPLANNING'):
            self.assertEqual(final_result({'status': status})['result'], 'PENDING')
