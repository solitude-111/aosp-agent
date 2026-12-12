"""Delivery eligibility is separate from build receipts and model review.

This policy summarizes controller-owned evidence; it never executes a check or
turns model prose into proof of runtime security. Missing/stale evidence fails
closed. Model review remains advisory metadata for handoff.
"""
from jsonschema import ValidationError, validate

from .prompts import POST_FIX_SCHEMA


CANDIDATE_STATUSES = ('VALIDATED', 'NEEDS_REVIEW', 'PATCH_UNVERIFIED')


def _verification_status(evidence):
    """An interrupted preflight has no compiler result."""
    policy = evidence.get('policy', {})
    if evidence.get('blocked_by') and not evidence.get('commands'):
        return 'NOT_RUN'
    if policy.get('id') == 'default_product_v1' and policy.get('product_build') not in ('PASS', 'FAIL'):
        return 'NOT_RUN'
    return evidence.get('status', 'NOT_RUN')


def _build(record):
    patches = record.get('patches')
    if patches:
        joint = record.get('joint_verification') or {}
        replay_ok = (all(patch.get('replay') == 'pass' for patch in patches.values())
                     and record.get('patch_replay', 'pass') == 'pass')
        if (len(patches) > 1 or joint.get('sufficient_for_validated') is True
                or joint.get('policy', {}).get('id') == 'default_product_v1'
                or joint.get('status') not in (None, 'NOT_CONFIGURED', 'PASS')):
            evidence = joint
            current = record.get('candidate_bundle_sha256')
            bound = bool(current) and evidence.get('candidate_bundle_sha256') == current
        else:
            key, patch = next(iter(patches.items()))
            evidence = (record.get('verification') or {}).get(key) or {}
            current = patch.get('sha256')
            bound = bool(current) and evidence.get('patch_sha256') == current
            # A single repository's production build can cover its candidate;
            # additional ordinary joint checks must also pass, but cannot erase
            # that build coverage merely because they are not build commands.
            if joint.get('status') == 'PASS':
                bound = (bound and joint.get('policy', {}).get('all_configured_checks_passed') is True
                         and bool(record.get('candidate_bundle_sha256'))
                         and joint.get('candidate_bundle_sha256') == record['candidate_bundle_sha256'])
    else:
        evidence = record.get('final_verification') or {}
        current = record.get('patch_sha256')
        bound = bool(current) and evidence.get('patch_sha256') == current
        replay_ok = record.get('patch_replay') == 'pass'
    verified = _verification_status(evidence)
    sufficient = (bound and replay_ok and verified == 'PASS'
                  and evidence.get('sufficient_for_validated') is True
                  and evidence.get('policy', {}).get('satisfied') is True)
    module_policy = joint.get('policy', {}) if patches else evidence.get('policy', {})
    module_bound = (bool(record.get('candidate_bundle_sha256'))
                    and joint.get('candidate_bundle_sha256') == record['candidate_bundle_sha256']
                    and joint.get('status') == 'PASS') if patches else bound
    module_checks = {}
    if module_bound and module_policy.get('module_build') == 'PASS':
        module_checks = {'module_build': 'PASS', 'file_coverage': module_policy['file_coverage']}
    if bound and evidence.get('policy', {}).get('product_build') in ('PASS', 'FAIL'):
        module_checks['product_build'] = evidence['policy']['product_build']
    return {**module_checks, 'status': ('PASS' if sufficient else 'FAIL' if bound and verified == 'FAIL'
                       else 'NOT_REQUESTED' if verified == 'NOT_REQUESTED' else 'INCOMPLETE'),
            'evidence_status': evidence.get('status', 'NOT_RUN'), 'candidate_bound': bound,
            'replay_ok': replay_ok,
            'scope': 'declared_production_build_and_configured_checks', 'runtime_security_proven': False}


def _review(record):
    review = record.get('post_fix_review') or {}
    result = {'status': 'INCOMPLETE', 'risks': {}, 'runtime_security_proven': False}
    if review.get('status') == 'STALE':
        result['status'] = 'STALE'
        return result
    if review.get('status') != 'COMPLETED':
        result['status'] = 'NOT_REQUESTED' if review.get('status') == 'NOT_REQUESTED' else 'INCOMPLETE'
        return result
    patches = record.get('patches')
    if patches:
        expected = {key: patch.get('sha256') for key, patch in patches.items()}
        bound = (all(expected.values()) and review.get('patches') == expected
                 and bool(record.get('candidate_bundle_sha256'))
                 and review.get('bundle_sha256') == record['candidate_bundle_sha256'])
        outputs = record.get('post_fix_impact') or {}
        complete = (set(outputs) == set(expected) == set(review.get('repositories', {}))
                    and all(v == 'COMPLETED' for v in review['repositories'].values()))
    else:
        current = record.get('patch_sha256')
        bound = bool(current) and review.get('patch_sha256') == current
        outputs = {'patch': record.get('post_fix_impact') or {}}
        complete = True
    if not bound:
        result['status'] = 'STALE'
        return result
    if not complete:
        return result
    try:
        for key, output in outputs.items():
            validate(output, POST_FIX_SCHEMA)
            result['risks'][key] = output['overall_risk']
    except ValidationError:
        return result
    result['status'] = ('PASSED' if result['risks'] and all(v == 'low' for v in result['risks'].values())
                        else 'NEEDS_REVIEW')
    return result


def update_delivery(record):
    """Refresh saved/returned conclusions without discarding build evidence.

    Only completed candidates can become VALIDATED. Failures, recovery barriers,
    incomplete source scope and analysis-only states cannot be promoted by a saved
    review. Repeated calls are safe and re-evaluate changed candidate identities.
    """
    build, review = _build(record), _review(record)
    status = record.get('status')
    reasons = []
    if status in CANDIDATE_STATUSES:
        if build['status'] != 'PASS' or record.get('completion_blocked_by'):
            record['status'] = 'PATCH_UNVERIFIED'
            delivery = 'UNVERIFIED'
            reasons.append(record.get('completion_blocked_by') or 'BUILD_EVIDENCE_INCOMPLETE')
        else:
            record['status'] = 'VALIDATED'
            delivery = 'READY_FOR_HANDOFF'
        if review['status'] != 'PASSED':
            reasons.append('POST_FIX_REVIEW_' + review['status'])
    elif status in ('NOT_AFFECTED', 'ALREADY_FIXED', 'AFFECTED', 'DISCOVERED'):
        delivery = 'NOT_APPLICABLE'
    elif status in ('FAILED', 'BLOCKED', 'CANCELLED', 'INCONCLUSIVE', 'INPUT_UNRESOLVED',
                    'VALIDATION_FAILED', 'MIGRATION_INCOMPLETE'):
        delivery = 'BLOCKED'
        reasons.append(status)
    else:
        delivery = 'PENDING'
    record.update(build_validation=build, review_status=review, delivery_status=delivery,
                  delivery={'policy': 'build_and_review_v1', 'status': delivery, 'reasons': reasons,
                            'scope': 'candidate_handoff_only', 'runtime_security_proven': False})
    return record


CONFIDENCE_LEVELS = ('HIGH', 'MEDIUM', 'TENTATIVE', 'LOW', 'NONE')
CANDIDATE_SUMMARY_FIELDS = ('confidence_counts', 'strict_passed_count',
                            'replayable_candidate_count', 'returned_patch_count')


def candidate_confidence(checks, *, selection, partial_scope=False, candidate_id=None,
                         attempt_id=None, interrupted=False, coverage_conflict=None,
                         semantic_counterexample=None, reason=None):
    """Classify a single immutable candidate using its already-bound receipts."""
    tags = []
    notice = '仅供人工评审或作为修复起点'
    if selection == 'none':
        level = 'NONE'
        summary = f'无可用候选补丁（{reason}）。' if reason else '无可用候选补丁。'
        notice = None
    else:
        replay, coverage, build = (checks[key] for key in ('replay', 'coverage', 'build'))
        review = checks['post_fix_review']
        review_alert = review in ('NEEDS_REVIEW', 'STALE')
        medium_risk = review == 'NEEDS_REVIEW' and checks.get('post_fix_risk') == 'medium'
        review_text = {'NEEDS_REVIEW': '补丁复核提示存在风险', 'STALE': '补丁复核回执已失效',
                       'INCOMPLETE': '补丁复核未完成', 'NOT_REQUESTED': '未运行补丁复核',
                       'PASS': '补丁复核通过'}[review]
        if semantic_counterexample:
            tags.append('SEMANTIC_NOT_EQUIVALENT')
        if replay == 'FAIL':
            tags.append('REPLAY_FAILED')
        if build == 'FAIL':
            tags.append('BUILD_FAILED')
        if coverage_conflict:
            tags.append('COVERAGE_CONFLICT')
        missing_donor = checks.get('missing_donor_obligations')
        if missing_donor:
            tags.append('DONOR_OBLIGATION_MISSING')
        failures = bool(tags)
        if review_alert:
            if medium_risk:
                review_text = '补丁复核发现中等风险'
                tags.append('POST_FIX_MEDIUM_RISK')
            else:
                tags.append('POST_FIX_' + review)
            notice = review_text + '，须人工复核'
        elif review != 'PASS':
            tags.append('POST_FIX_UNREVIEWED')
        local_alert = checks.get('local_quality') == 'FAIL'
        if local_alert:
            tags.append('LOCAL_QUALITY_FAILED')
            review_text += '，本地校验未通过'
        if selection == 'fallback':
            tags.append('FALLBACK_CANDIDATE')
        if interrupted:
            tags.append('INTERRUPTED_FALLBACK')
        if partial_scope:
            tags.append('PARTIAL_SCOPE')
        if build not in ('PASS', 'FAIL'):
            tags.append('BUILD_UNVERIFIED')
        module_only = (build == 'INCOMPLETE' and checks.get('module_build') == 'PASS'
                       and checks.get('file_coverage') in ('PARTIAL', 'UNTRACED'))
        if module_only:
            tags.append('BUILD_FILE_COVERAGE_UNTRACED')
        if replay == 'NOT_RUN':
            tags.append('REPLAY_NOT_RUN')
        if checks['semantic'] in ('UNPROVEN', 'NOT_RUN'):
            tags.append('SEMANTIC_UNPROVEN')

        replay_text = {'PASS': '补丁可干净回放', 'FAIL': '回放失败', 'NOT_RUN': '回放未运行'}[replay]
        build_text = {'PASS': '构建验证通过', 'FAIL': '构建验证失败', 'INCOMPLETE': '构建验证不完整',
                      'NOT_CONFIGURED': '未配置构建验证', 'NOT_RUN': '构建验证未运行'}[build]
        if module_only:
            build_text = '模块编译通过，部分变更源文件尚无编译动作证据'
        scope = '仅返回部分预期编辑仓，' if partial_scope else ''
        if failures:
            level = 'LOW'
            failure = (f'语义不等价（{semantic_counterexample}）' if semantic_counterexample else
                       '候选回放验证失败' if replay == 'FAIL' else
                       '候选构建验证失败' if build == 'FAIL' else
                       f'覆盖证据冲突（{coverage_conflict}）' if coverage_conflict else '')
            if missing_donor:
                failure = (failure + '，' if failure else '') + f'{missing_donor} 项供体改动义务未落实'
            review_note = f'，{review_text}' if review_alert else ''
            summary = f'低置信，{scope}{failure}。{replay_text}，{build_text}{review_note}，仅供人工评审。'
        elif (medium_risk and not local_alert and not partial_scope and replay == coverage == build == checks['semantic'] == 'PASS'):
            level = 'MEDIUM'
            summary = f'中置信，回放、语义覆盖与构建校验通过。{review_text}，须人工复核。'
        elif (not partial_scope and not local_alert and not review_alert and replay == coverage == 'PASS'
              and checks['semantic'] == 'PASS' and (module_only or build in ('PASS', 'NOT_CONFIGURED', 'NOT_RUN'))):
            level = 'HIGH' if build == review == 'PASS' else 'MEDIUM'
            label = '高置信' if level == 'HIGH' else '中置信'
            summary = f'{label}，回放与语义覆盖校验通过，{build_text}，{review_text}。'
            if level == 'HIGH':
                notice = None
        else:
            level = 'TENTATIVE'
            detail = f'（{reason}）' if reason and coverage != 'PASS' else ''
            coverage_text = '语义覆盖校验已通过' if coverage == 'PASS' else '语义覆盖尚待补证'
            summary = f'存疑，{scope}{coverage_text}{detail}。{replay_text}，{build_text}，{review_text}，仅供人工复核。'
        if unproven_donor := checks.get('unproven_donor_obligations'):
            tags.append('DONOR_OBLIGATION_UNPROVEN')
            summary += f'{unproven_donor} 项供体改动义务待补证。'
        if uncovered_tests := checks.get('uncovered_test_obligations'):
            tags.append('TEST_OBLIGATIONS_UNCOVERED')
            summary += f'另有 {uncovered_tests} 项测试义务待补证。'
    return {'level': level, 'tags': tags, 'summary': summary,
            'fallback_used': selection == 'fallback', 'selection': selection,
            'partial_scope': partial_scope, 'source_candidate_id': candidate_id,
            'source_attempt_id': attempt_id, 'checks': checks, 'advisory_notice': notice}


def candidate_summary(rows):
    counts = dict.fromkeys(CONFIDENCE_LEVELS, 0)
    strict = replayable = returned = 0
    for row in rows:
        strict += row.get('status') == 'VALIDATED'
        candidate = row.get('candidate_delivery') or {}
        confidence = candidate.get('confidence') or {}
        counts[confidence.get('level', 'NONE')] += 1
        if candidate.get('patches'):
            returned += 1
            replayable += confidence.get('checks', {}).get('replay') == 'PASS'
    return dict(confidence_counts=counts, strict_passed_count=strict,
                replayable_candidate_count=replayable, returned_patch_count=returned)
