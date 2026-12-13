import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from aosp_agent.candidate_delivery import _checks, select_candidate
from aosp_agent.candidate_store import CandidateStore
from aosp_agent.delivery import candidate_confidence, candidate_summary, update_delivery
from test_delivery import review


class CandidateDeliveryTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.store = CandidateStore(self.root / 'candidate-store')
        self.pins = {'alpha': 'a' * 40, 'beta': 'b' * 40, 'read': 'c' * 40}
        self.record = {'input_patch_sha256': 'd' * 64, 'status': 'INCONCLUSIVE',
                       'impact_decision': 'AFFECTED', 'delivery_status': 'BLOCKED', 'patches': {},
                       'completion_blocked_by': 'REPLANNING_BUDGET_EXHAUSTED',
                       'pinned_targets': {key: {'head': value} for key, value in self.pins.items()}}

    def archive(self, name, *, key='alpha', scope=('alpha',), number=1, replay=None,
                coverage=None, counterexample=None, conflict=None, error=None, build=None, reason=None,
                audited=True, interrupted=False, evidence_scope=None):
        round_path = self.root / f'r{number:02}' / 'run.json'
        round_path.parent.mkdir(exist_ok=True)
        round_path.write_text(json.dumps({'status': 'VALIDATION_FAILED'}))
        ident = self.store.begin({'source': {'input_sha256': self.record['input_patch_sha256']},
            'repository': key, 'targets': self.pins}, source_record=round_path.parent / 'repositories' / key / 'run.json')
        candidate = self.store.observe(ident, name)
        self.store.finish(ident, status='VALIDATION_FAILED', error={'kind': error} if error else None)
        sha = hashlib.sha256(name.encode()).hexdigest()
        if audited:
            self.store.evidence(candidate, 'export_audit', dict(status='PASS', patch_sha256=sha,
                mapping_plan_sha256=str(number), round_record=str(round_path),
                expected_edit_repositories=list(scope), attempt_id=ident, interrupted=interrupted))
        if replay:
            self.store.evidence(candidate, 'replay', dict(status=replay, patch_sha256=sha,
                                                         target_commit=self.pins[key]))
        if coverage:
            self.store.evidence(candidate, 'coverage', dict(status=coverage, patch_sha256=sha,
                mapping_plan_sha256=str(evidence_scope or number), semantic_counterexample=counterexample,
                coverage_conflict=conflict, reason=reason, claims={'coverage': {'expected': ['h1', 'h2'],
                    'accepted': ['h1'] if coverage == 'FAIL' else ['h1', 'h2']}}))
        verification = dict(status=build, patch_sha256=sha, sufficient_for_validated=build == 'PASS',
                            policy={'satisfied': build == 'PASS'}) if build else {}
        if verification:
            self.store.evidence(candidate, 'verification', verification)
        return candidate, str(round_path), {'sha256': sha, 'replay': replay, 'target': self.pins[key]}, verification

    def select(self):
        return select_candidate(self.record, self.store.root, self.root)

    def test_bound_module_success_is_distinct_from_strict_candidate_coverage(self):
        # Historical module-only receipts remain readable without promoting them.
        policy = {'all_configured_checks_passed': True, 'module_build': 'PASS', 'file_coverage': 'UNTRACED'}
        member = {'row': {'identity': {'repository': 'alpha'}, 'patch_sha256': 'candidate'},
                  'verification': {}, 'coverage': {'status': 'PASS'}, 'replay': {'status': 'pass'}}
        joint = {'status': 'PASS', 'policy': policy, 'candidate_bundle_sha256': 'candidate-bundle'}
        receipt = {'joint_verification': joint, 'candidate_bundle_sha256': 'candidate-bundle'}
        checks, *_ = _checks([member], receipt, False)
        confidence = candidate_confidence(checks, selection='primary')
        self.assertEqual(checks['build'], 'INCOMPLETE')
        self.assertEqual(confidence['level'], 'MEDIUM')
        self.assertIn('BUILD_FILE_COVERAGE_UNTRACED', confidence['tags'])
        self.assertIn('模块编译通过', confidence['summary'])
        checks, *_ = _checks([member], {**receipt, 'candidate_bundle_sha256': 'another'}, False)
        self.assertNotIn('module_build', checks)

    def product_receipt(self, result, *, coverage='FAIL', counterexample=None):
        candidate, path, patch, _ = self.archive('compiled', coverage=coverage,
                                                 replay='pass', counterexample=counterexample)
        bundle = self.store.bundle([candidate], source_record=path)
        passed = result == 'PASS'
        receipt = dict(source_record=path, status='VALIDATED' if passed else 'VALIDATION_FAILED',
                       patches={'alpha': patch}, candidate_bundle_sha256='actual-bundle',
                       joint_verification={'status': result, 'candidate_bundle_sha256': 'actual-bundle',
                           'sufficient_for_validated': passed,
                           'policy': {'id': 'default_product_v1', 'product_build': result, 'satisfied': passed}})
        self.store.bundle_evidence(bundle, receipt)
        return candidate, receipt

    def test_product_success_wins_over_cleaner_uncompiled_primary(self):
        candidate, receipt = self.product_receipt('PASS')
        _, path, patch, _ = self.archive('untested', number=2, replay='pass', coverage='PASS')
        self.record.update(status='PATCH_UNVERIFIED', final_round_record=path, patches={'alpha': patch})
        confidence = self.select()['confidence']
        self.assertEqual(confidence['source_candidate_id'], candidate)
        self.assertEqual(confidence['checks']['product_build'], 'PASS')
        self.assertEqual(confidence['level'], 'TENTATIVE')
        self.assertIn('语义覆盖尚待补证', confidence['summary'])
        self.assertNotIn('BUILD_FAILED', confidence['tags'])
        self.assertEqual(update_delivery(receipt)['status'], 'VALIDATED')

    def test_compiled_counterexample_and_review_warning_do_not_revoke_success(self):
        _, receipt = self.product_receipt('PASS', counterexample='Changed guard.')
        receipt.update(post_fix_review={'status': 'COMPLETED', 'bundle_sha256': 'actual-bundle',
            'patches': {'alpha': receipt['patches']['alpha']['sha256']}, 'repositories': {'alpha': 'COMPLETED'}},
            post_fix_impact={'alpha': review('high')})
        self.assertEqual(update_delivery(receipt)['status'], 'VALIDATED')
        self.assertEqual(receipt['review_status']['status'], 'NEEDS_REVIEW')
        confidence = self.select()['confidence']
        self.assertEqual(confidence['level'], 'LOW')
        self.assertEqual(confidence['checks']['build'], 'PASS')
        self.assertIn('语义不等价', confidence['summary'])

    def test_failed_product_receipt_wins_over_bare_member(self):
        candidate, receipt = self.product_receipt('FAIL', coverage='PASS')
        confidence = self.select()['confidence']
        self.assertEqual(confidence['source_candidate_id'], candidate)
        self.assertEqual(confidence['level'], 'LOW')
        self.assertEqual(confidence['checks']['product_build'], 'FAIL')
        self.assertIn('BUILD_FAILED', confidence['tags'])
        receipt['candidate_bundle_sha256'] = 'different'
        stale = update_delivery(receipt)['build_validation']
        self.assertNotIn('product_build', stale)
        self.assertNotEqual(stale['status'], 'FAIL')

    def test_product_receipt_supersedes_local_quality_checks_for_same_patch(self):
        _, receipt = self.product_receipt('PASS')
        patch = receipt['patches']['alpha']['sha256']
        member = {'row': {'identity': {'repository': 'alpha'}, 'patch_sha256': patch},
                  'verification': {'status': 'FAIL', 'patch_sha256': patch,
                                   'commands': [{'stage': 'source_contract', 'returncode': 1}]},
                  'coverage': {'status': 'PASS'}, 'replay': {'status': 'pass'}}
        checks, *_ = _checks([member], receipt, False)
        self.assertEqual(checks['build'], 'PASS')
        confidence = candidate_confidence(checks, selection='primary')
        self.assertEqual(confidence['level'], 'TENTATIVE')
        self.assertIn('本地校验未通过', confidence['summary'])
        stale, *_ = _checks([member], {**receipt, 'candidate_bundle_sha256': 'different'}, False)
        self.assertNotIn('product_build', stale)
        self.assertNotEqual(stale['build'], 'PASS')

    def test_preflight_and_absent_compiler_exit_are_not_compile_errors(self):
        member = {'row': {'identity': {'repository': 'alpha'}, 'patch_sha256': 'candidate'},
                  'verification': {'status': 'FAIL', 'blocked_by': 'GUARDED_REPAIR_REVIEW', 'commands': []},
                  'coverage': {'status': 'FAIL'}, 'replay': {'status': 'pass'}}
        for failure in ({'blocked_by': 'FINAL_LOCAL_CHECK', 'commands': []},
                        {'policy': {'id': 'default_product_v1'}, 'commands': [{'returncode': 125}]}):
            joint = dict(failure, status='FAIL', candidate_bundle_sha256='exact')
            receipt = {'joint_verification': joint, 'candidate_bundle_sha256': 'exact'}
            checks, *_ = _checks([member], receipt, False)
            self.assertEqual(checks['build'], 'NOT_RUN')
            confidence = candidate_confidence(checks, selection='fallback')
            self.assertNotIn('BUILD_FAILED', confidence['tags'])
            self.assertEqual(confidence['level'], 'TENTATIVE')

    def test_missing_donor_and_missing_proof_are_different(self):
        checks = dict(replay='PASS', coverage='FAIL', semantic='UNPROVEN', build='PASS', post_fix_review='PASS')
        for field, level in (('missing_donor_obligations', 'LOW'), ('unproven_donor_obligations', 'TENTATIVE')):
            confidence = candidate_confidence({**checks, field: 1}, selection='primary')
            self.assertEqual(confidence['level'], level)
            self.assertIn('供体改动', confidence['summary'])

    def test_unresolved_guard_is_not_a_counterexample(self):
        candidate, receipt = self.product_receipt('PASS')
        sha = receipt['patches']['alpha']['sha256']
        guard = dict(status='UNRESOLVED', patch_sha256=sha,
                     obligations=[{'id': 'guard:2', 'verdict': 'missing'}],
                     coverage_gaps=[{'obligation_id': 'guard:2', 'reason': 'Insufficient evidence.'}])
        self.store.evidence(candidate, 'coverage', dict(status='FAIL', patch_sha256=sha,
            mapping_plan_sha256='1', repair_obligation_review=guard))
        confidence = self.select()['confidence']
        self.assertEqual(confidence['level'], 'TENTATIVE')
        self.assertIn('guard:2', confidence['summary'])

    def test_cross_round_fallback_keeps_original_status_and_patch_map(self):
        older, _, _, _ = self.archive('older usable', coverage='FAIL', replay='pass')
        self.archive('last equally incomplete', number=3, coverage='FAIL')
        baseline = json.loads(json.dumps(self.record))
        exported = self.select()
        self.assertEqual(self.record, baseline)
        confidence = exported['confidence']
        self.assertEqual((confidence['level'], confidence['source_candidate_id']), ('TENTATIVE', older))
        self.assertEqual(confidence['selection'], 'fallback')
        self.assertIn('可干净回放', confidence['summary'])
        self.assertNotIn('语义不等价', confidence['summary'])
        self.assertEqual(hashlib.sha256(Path(exported['bundle_file']).read_bytes()).hexdigest(),
                         exported['bundle_sha256'])
        self.assertEqual(Path(exported['patches']['alpha']['file']).read_text(), 'older usable')

    def test_candidate_summary_shortens_diagnostics_at_a_word_boundary(self):
        diagnostic = 'word ' * 42 + 'uninterrupted diagnostic'
        self.archive('candidate with long diagnosis', coverage='FAIL', replay='pass', reason=diagnostic)
        summary = self.select()['confidence']['summary']
        self.assertIn('word...）', summary)
        self.assertNotIn('uninterr', summary)

    def test_scope_bound_receipts_and_interruption(self):
        self.archive('resume bytes', coverage='PASS', evidence_scope=2, interrupted=True)
        confidence = self.select()['confidence']
        self.assertEqual(confidence['level'], 'TENTATIVE')
        self.assertEqual(confidence['checks']['coverage'], 'NOT_RUN')
        self.assertIn('回放未运行', confidence['summary'])
        self.assertIn('INTERRUPTED_FALLBACK', confidence['tags'])

    def test_all_safe_levels_and_primary_selection(self):
        self.assertEqual(self.select()['confidence']['level'], 'NONE')
        one, round_record, patch, verified = self.archive('complete', coverage='PASS', replay='pass', build='PASS')
        self.record.update(status='VALIDATED', patches={'alpha': patch}, verification={'alpha': verified},
                           final_round_record=round_record, candidate_bundle_sha256='exact-bundle',
                           post_fix_review={'status': 'COMPLETED', 'bundle_sha256': 'exact-bundle',
                               'patches': {'alpha': patch['sha256']}, 'repositories': {'alpha': 'COMPLETED'}},
                           post_fix_impact={'alpha': review()})
        exported = self.select()
        confidence = exported['confidence']
        self.assertEqual((confidence['level'], confidence['selection']), ('HIGH', 'primary'))
        self.assertEqual(confidence['source_candidate_id'], one)
        self.record.update(status='INCONCLUSIVE')
        self.archive('medium', number=2, coverage='PASS', replay='pass', build='NOT_CONFIGURED')
        confidence = self.select()['confidence']
        self.assertEqual((confidence['level'], confidence['selection']), ('MEDIUM', 'fallback'))
        self.assertIn('BUILD_UNVERIFIED', confidence['tags'])

    def test_bound_post_fix_review_controls_the_highest_eligible_confidence(self):
        _, round_record, patch, verified = self.archive('ready', coverage='PASS', replay='pass', build='PASS')
        completed = {'status': 'COMPLETED', 'bundle_sha256': 'exact-bundle',
                     'patches': {'alpha': patch['sha256']}, 'repositories': {'alpha': 'COMPLETED'}}
        self.record.update(status='VALIDATED', patches={'alpha': patch}, verification={'alpha': verified},
                           final_round_record=round_record, candidate_bundle_sha256='exact-bundle')
        for receipt, risk, check, level, tag in (
                (completed, 'low', 'PASS', 'HIGH', None),
                (completed, 'medium', 'NEEDS_REVIEW', 'MEDIUM', 'POST_FIX_MEDIUM_RISK'),
                (dict(completed, patches={'alpha': 'old'}), 'medium', 'STALE', 'TENTATIVE', 'POST_FIX_STALE'),
                (completed, 'high', 'NEEDS_REVIEW', 'TENTATIVE', 'POST_FIX_NEEDS_REVIEW'),
                (dict(completed, bundle_sha256='older-bundle'), 'low', 'STALE', 'TENTATIVE', 'POST_FIX_STALE'),
                ({'status': 'NOT_REQUESTED'}, 'low', 'NOT_REQUESTED', 'MEDIUM', 'POST_FIX_UNREVIEWED'),
                ({'status': 'INCOMPLETE'}, 'low', 'INCOMPLETE', 'MEDIUM', 'POST_FIX_UNREVIEWED')):
            with self.subTest(check=check):
                self.record.update(post_fix_review=receipt, post_fix_impact={'alpha': review(risk)})
                confidence = self.select()['confidence']
                self.assertEqual(confidence['checks']['post_fix_review'], check)
                self.assertEqual(confidence['level'], level)
                if tag:
                    self.assertIn(tag, confidence['tags'])
                    self.assertTrue(confidence['advisory_notice'])
                else:
                    self.assertIsNone(confidence['advisory_notice'])
        self.record.update(post_fix_review=completed, post_fix_impact={'alpha': review('medium')},
                           verification={'alpha': {**verified, 'sufficient_for_validated': False}})
        confidence = self.select()['confidence']
        self.assertEqual(confidence['level'], 'TENTATIVE')
        self.assertIn('POST_FIX_MEDIUM_RISK', confidence['tags'])
        self.assertIn('须人工复核', confidence['advisory_notice'])

    def test_explicit_negative_evidence_is_distinct_from_missing_proof(self):
        bad, _, _, _ = self.archive('bad guard', coverage='FAIL', replay='pass',
                                    counterexample='example guard changed outcome')
        confidence = self.select()['confidence']
        self.assertEqual(confidence['level'], 'LOW')
        self.assertIn('SEMANTIC_NOT_EQUIVALENT', confidence['tags'])
        self.assertIn('语义不等价', confidence['summary'])
        self.archive('conflicting integration', number=2, coverage='FAIL', replay='pass',
                     conflict='contradictory pinned file evidence')
        confidence = self.select()['confidence']
        self.assertEqual(confidence['level'], 'LOW')
        self.assertIn('COVERAGE_CONFLICT', confidence['tags'])
        self.assertNotIn('SEMANTIC_NOT_EQUIVALENT', confidence['tags'])
        better, _, _, _ = self.archive('uncertain but no conflict', number=3)
        self.assertEqual(self.select()['confidence']['source_candidate_id'], better)

    def test_replay_and_build_failures_are_low(self):
        self.archive('replay failure', coverage='PASS', replay='fail')
        confidence = self.select()['confidence']
        self.assertEqual(confidence['level'], 'LOW')
        self.assertIn('REPLAY_FAILED', confidence['tags'])
        self.archive('build failure', number=2, coverage='PASS', replay='pass', build='FAIL')
        confidence = self.select()['confidence']
        self.assertEqual(confidence['level'], 'LOW')
        self.assertIn('BUILD_FAILED', confidence['tags'])

    def test_exact_bundle_takes_precedence_over_partial_and_excludes_read_only_pin(self):
        scope = ('alpha', 'beta')
        one, round_record, patch_a, _ = self.archive('alpha bytes', scope=scope, coverage='PASS', replay='pass')
        two, _, patch_b, _ = self.archive('beta bytes', key='beta', scope=scope, coverage='FAIL', replay='pass')
        self.assertTrue(self.select()['confidence']['partial_scope'])
        bundle = self.store.bundle([one, two], source_record=round_record)
        self.store.bundle_evidence(bundle, dict(source_record=round_record, status='VALIDATION_FAILED',
            patches={'alpha': patch_a, 'beta': patch_b}, candidate_bundle_sha256='actual-bundle',
            joint_verification={'status': 'FAIL', 'candidate_bundle_sha256': 'other-bundle'}))
        self.archive('later alpha', scope=scope, number=2, coverage='PASS', replay='pass')
        exported = self.select()
        self.assertEqual(set(exported['patches']), set(scope))
        self.assertEqual(exported['confidence']['source_candidate_id'], bundle)
        self.assertFalse(exported['confidence']['partial_scope'])
        self.assertEqual(exported['confidence']['level'], 'TENTATIVE')
        self.assertEqual(exported['confidence']['checks']['build'], 'NOT_RUN')

    def test_blocked_or_unaudited_artifacts_are_ineligible(self):
        for number, kind in enumerate(('NATIVE_TOOL_BYPASS', 'SOURCE_AUDIT_UNVERIFIED', 'EDIT_SCOPE_CHANGED'), 1):
            self.archive(kind, number=number, coverage='PASS', replay='pass', error=kind)
        self.archive('unverified source', number=4, audited=False)
        self.assertEqual(self.select()['confidence']['level'], 'NONE')
        old, _, _, _ = self.archive('historical safe patch', number=5, replay='pass')
        self.assertEqual(self.select()['confidence']['source_candidate_id'], old)
        self.record['source_audit_errors'] = {'alpha': {'status': 'UNVERIFIED'}}
        self.assertEqual(self.select()['confidence']['level'], 'NONE')

    def test_scope_rejection_stays_with_bytes_and_mapping_across_fallbacks(self):
        ident, _, patch, _ = self.archive('same', replay='pass')
        self.store.evidence(ident, 'scope_rejection', dict(
            status='REJECTED', patch_sha256=patch['sha256'], mapping_plan_sha256='1'))
        self.assertEqual(self.select()['patches'], {})
        # A repeated export audit cannot re-admit these bytes under the same scope.
        self.archive('same', replay='pass')
        self.assertEqual(self.select()['patches'], {})
        self.archive('same', replay='pass', number=2)
        self.assertIn('alpha', self.select()['patches'])

    def test_select_prioritizes_unproved_required_units_and_guards(self):
        member = {'row': {'identity': {'repository': 'alpha'}, 'patch_sha256': 'current'},
                  'coverage': {'status': 'PASS', 'patch_sha256': 'current',
                     'required_affected_units': ['h2', 'h3'],
                     'claims': {'coverage': {'expected': ['h1', 'h2', 'h3'],
                                             'accepted': ['h1', 'h2'], 'expected_guards': ['g1']}},
                     'repair_obligation_review': {'patch_sha256': 'old',
                                                  'obligations': [{'id': 'g1', 'verdict': 'covered'}]}}}
        checks, *_ = _checks([member], {}, False)
        self.assertEqual(checks['unproven_required'], ['h3'])
        self.assertEqual(checks['unproven_guards'], ['g1'])
        self.assertEqual(checks['semantic'], 'UNPROVEN')

    def test_failed_delivery_never_counts_as_a_low_confidence_patch(self):
        from aosp_agent.candidate_delivery import finalize_result
        from aosp_agent.delivery import batch_results, case_result

        self.archive('failed candidate', replay='pass', build='FAIL')
        self.record.update(status='VALIDATION_FAILED', run_options={'verify': True}, line=3)
        selected = self.select()
        self.assertIn('diagnostic-candidate', selected['bundle_file'])
        self.record.update(candidate_delivery=selected)
        finalize_result(self.record)
        self.assertEqual(self.record['result'], 'FAILED')
        self.assertEqual(self.record['diagnostic_candidate']['patches'], selected['patches'])
        self.assertFalse(self.record['candidate_delivery']['patches'])
        self.assertNotIn('patches', case_result(self.record))
        self.assertEqual(batch_results([self.record])['result_counts'], {'FAILED': 1})
        counts = candidate_summary([self.record])
        self.assertEqual(sum(counts['confidence_counts'].values()), 0)
        self.assertEqual(counts['returned_patch_count'], 0)
        self.record.update(status='BLOCKED', completion_blocked_by='ISOLATION_RESTORE_UNVERIFIED')
        finalize_result(self.record)
        self.assertNotIn('diagnostic_candidate', self.record)

    def test_batch_summary_counts_attachments_independently(self):
        self.archive('retained', coverage='FAIL', replay='pass')
        rows = [dict(self.record, candidate_delivery=self.select()), {'status': 'VALIDATED'}, {'status': 'FAILED'}]
        counts = candidate_summary(rows)
        self.assertEqual(counts['confidence_counts'], {'HIGH': 0, 'MEDIUM': 0, 'TENTATIVE': 1,
                                                        'LOW': 0, 'NONE': 2})
        self.assertEqual(counts['strict_passed_count'], 1)
        self.assertEqual(counts['replayable_candidate_count'], 1)
        self.assertEqual(counts['returned_patch_count'], 1)
