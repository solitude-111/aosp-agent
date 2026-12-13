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


PATCH_GRADES = ('HIGH', 'MEDIUM', 'TENTATIVE', 'LOW')
CONFIDENCE_LEVELS = (*PATCH_GRADES, 'NONE')
CANDIDATE_SUMMARY_FIELDS = ('confidence_counts', 'strict_passed_count',
                            'replayable_candidate_count', 'returned_patch_count')


def _quality_result(checks, tags, partial_scope=False):
    """Grade only repair evidence. A build determines eligibility, never quality."""
    if 'SEMANTIC_NOT_EQUIVALENT' in tags or checks.get('semantic') == 'NOT_EQUIVALENT':
        return 'LOW', '已发现行为不等价的反例，需修正后再采用。'
    if 'COVERAGE_CONFLICT' in tags:
        return 'LOW', '补丁覆盖证据存在明确冲突，需核对修改内容。'
    if missing := checks.get('missing_donor_obligations'):
        return 'LOW', f'确认有 {missing} 项原补丁改动未落实。'
    if partial_scope:
        return 'TENTATIVE', '尚未确认所有目标仓库的修改。'
    for key, label in (('unverified_after_repair', '返修后未再次证实的改动'),
                       ('unproven_required', '尚未证实的必改项'),
                       ('unproven_guards', '尚未证实的条件分支')):
        if pending := checks.get(key):
            return 'TENTATIVE', f'{label}包括 {"、".join(pending[:3])}。'
    if gaps := checks.get('unproven_donor_obligations'):
        return 'TENTATIVE', f'尚不能确认原补丁的 {gaps} 项改动已落实。'
    if checks.get('semantic') != 'PASS' or checks.get('coverage') != 'PASS':
        return 'TENTATIVE', '尚不能确认补丁覆盖了全部关键行为。'
    if checks.get('local_quality') == 'FAIL':
        return 'TENTATIVE', '本地质量检查未通过，需复核相关改动。'
    review = checks.get('post_fix_review')
    if review == 'STALE':
        return 'TENTATIVE', '复核记录与当前补丁不匹配，需重新复核。'
    if review == 'NEEDS_REVIEW':
        if checks.get('post_fix_risk') == 'medium':
            return 'MEDIUM', '关键行为已核实，修复后复核发现中等风险。'
        return 'TENTATIVE', '修复后复核提示仍有风险，需人工确认。'
    if review != 'PASS':
        return 'MEDIUM', '关键行为已核实，修复后复核尚未完成。'
    return 'HIGH', '关键行为已核实，修复后复核未发现明显风险。'


def _exact_product_delivery(record, candidate, build):
    """Correlate the public attachment with the controller's final product receipt."""
    joint = record.get('joint_verification') or {}
    patches = record.get('patches') or {}
    exported = candidate.get('patches') or {}
    confidence = candidate.get('confidence') or {}
    checks = confidence.get('checks') or {}
    if not (record.get('status') == 'VALIDATED' and record.get('delivery_status') == 'READY_FOR_HANDOFF'
            and build['status'] == build.get('product_build') == 'PASS'
            and joint.get('policy', {}).get('id') == 'default_product_v1'
            and confidence.get('selection') == 'primary' and not confidence.get('partial_scope')
            and confidence.get('level') in PATCH_GRADES
            and checks.get('product_build') == checks.get('replay') == checks.get('build') == 'PASS'
            and record.get('final_round_record') and record['final_round_record'] == candidate.get('source_round_record')
            and patches and set(patches) == set(exported) == set(candidate.get('expected_edit_repositories') or [])):
        return False
    if any(not patch.get('sha256') or patch['sha256'] != exported[key].get('sha256')
           or not patch.get('target') or patch['target'] != exported[key].get('target')
           for key, patch in patches.items()):
        return False
    product = next((c for c in joint.get('commands', []) if c.get('stage') == 'android_module_build'
                    and c.get('build_scope') == 'default_product'), {})
    return (product.get('build_receipt_verified') is True and product.get('source_restoration') == 'PASS'
            and type(product.get('product_build_returncode')) is int
            and product['product_build_returncode'] == product.get('returncode') == 0
            and bool(joint.get('bundle_sha256')) and product.get('bundle_sha256') == joint['bundle_sha256']
            and set(patches) <= set(product.get('covers') or []))


def final_result(record):
    """One user-facing outcome per case, after candidate selection and cleanup."""
    from .candidate_delivery import unsafe_for_export
    from .hunk_scope import changes_read_dependency

    status = record.get('status')
    error = record.get('error')
    error = error if isinstance(error, dict) else {}
    blocked = record.get('completion_blocked_by') or error.get('kind')
    unsafe = unsafe_for_export(record) or (record.get('failure_policy') or {}).get('scope') == 'shared'
    if status in ('NOT_AFFECTED', 'ALREADY_FIXED') and not blocked and not unsafe:
        reason = '目标版本不受影响。' if status == 'NOT_AFFECTED' else '目标版本已包含修复。'
        return {'result': 'NOT_NEEDED', 'reason': reason}
    if status not in (*CANDIDATE_STATUSES, 'NOT_AFFECTED', 'ALREADY_FIXED',
                      'VALIDATION_FAILED', 'FAILED', 'MIGRATION_INCOMPLETE',
                      'INCONCLUSIVE', 'BLOCKED', 'INPUT_UNRESOLVED', 'CANCELLED', 'INTERRUPTED'):
        return {'result': 'PENDING', 'reason': '尚无补丁交付结论。'}

    candidate = record.get('candidate_delivery') or {}
    build = _build(record)
    violation = next((item for item in record.get('coverage_blockers') or []
                      if isinstance(item, dict) and changes_read_dependency(item)), None)
    if (blocked in ('ISOLATION_RESTORE_UNVERIFIED', 'SOURCE_AUDIT_UNVERIFIED', 'VERIFIER_CLEANUP_UNVERIFIED')
            or record.get('source_audit_errors')):
        reason = '源码恢复或隔离检查未通过，已停止交付。'
    elif blocked in ('BUILD_ENVIRONMENT_BLOCKED', 'HOST_RESOURCE_BLOCKED', 'BUILD_INTERRUPTED'):
        reason = '编译环境受阻或任务中断，未能完成验证。'
    elif build.get('product_build') == 'FAIL':
        reason = '整树编译失败，未能交付补丁。'
    elif (blocked == 'SCOPE_REJECTED'
          or error.get('message') == 'product patch changed a grounded read-only dependency'
          or (status not in CANDIDATE_STATUSES and violation)):
        location = ''
        if violation and violation.get('path') and violation.get('line_start'):
            start, end = violation['line_start'], violation.get('line_end')
            lines = f'{start}–{end}' if end and end != start else str(start)
            location = f"（{violation['path']} 第 {lines} 行）"
        reason = f'草稿修改了只读范围{location}，未能交付合规补丁。'
    elif blocked in ('NO_APPLICABLE_CANDIDATE', 'NO_PATCH'):
        reason = '未生成可回放的候选补丁，未送编。'
    elif blocked in ('CASE_OUTPUT_BUDGET_EXHAUSTED', 'OUTPUT_BUDGET_EXHAUSTED'):
        reason = '输出空间不足，无法完成交付。'
    elif blocked in ('BUDGET_EXHAUSTED', 'REPLANNING_BUDGET_EXHAUSTED'):
        reason = '案例预算耗尽，未能交付补丁。'
    elif status in ('CANCELLED', 'INTERRUPTED'):
        reason = '任务中止，未完成交付。'
    elif blocked or status == 'BLOCKED' or unsafe:
        reason = '任务被阻断，未能交付补丁。'
    elif _exact_product_delivery(record, candidate, build):
        confidence = candidate['confidence']
        level, reason = _quality_result(confidence['checks'], confidence.get('tags') or [])
        return {'result': level, 'reason': reason}
    elif status in CANDIDATE_STATUSES or status == 'VALIDATION_FAILED':
        reason = '缺少与交付补丁匹配的回放、整树编译或恢复凭证。'
    else:
        reason = '未能生成可交付的补丁。'
    return {'result': 'FAILED', 'reason': reason}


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
        if semantic_counterexample or checks['semantic'] == 'NOT_EQUIVALENT':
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
        quality, _ = _quality_result(checks, tags, partial_scope)
        # Archived diagnostics remain available for earlier, unbuilt and failed
        # drafts. Only a verified product attachment can receive a public grade.
        if failures:
            level = 'LOW'
            failure = (f'语义不等价（{semantic_counterexample}）' if semantic_counterexample else
                       '语义不等价' if checks['semantic'] == 'NOT_EQUIVALENT' else
                       '候选回放验证失败' if replay == 'FAIL' else
                       '候选构建验证失败' if build == 'FAIL' else
                       f'覆盖证据冲突（{coverage_conflict}）' if coverage_conflict else '')
            if missing_donor:
                failure = (failure + '，' if failure else '') + f'{missing_donor} 项供体改动义务未落实'
            review_note = f'，{review_text}' if review_alert else ''
            summary = f'低置信，{scope}{failure}。{replay_text}，{build_text}{review_note}，仅供人工评审。'
        elif medium_risk and quality == 'MEDIUM' and replay == build == 'PASS':
            level = 'MEDIUM'
            summary = f'中置信，回放、语义覆盖与构建校验通过。{review_text}，须人工复核。'
        elif (quality in ('HIGH', 'MEDIUM') and not review_alert and replay == 'PASS'
              and (module_only or build in ('PASS', 'NOT_CONFIGURED', 'NOT_RUN'))):
            level = quality if build == 'PASS' else 'MEDIUM'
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


def results_requested(record):
    """Keep analysis-only runs and historical uncompiled draft exports separate."""
    options = record.get('run_options') or {}
    return (not options.get('inspect_only') and not options.get('impact_only')
            and (options.get('verify') is True or 'result' in record
                 or (record.get('joint_verification') or {}).get('policy', {}).get('id') == 'default_product_v1'))


def case_result(record):
    """Public fields only. A diagnostic draft must never look like a deliverable."""
    outcome = final_result(record)
    if outcome['result'] in PATCH_GRADES:
        candidate = record['candidate_delivery']
        outcome.update({k: candidate[k] for k in ('patches', 'bundle_file') if k in candidate})
    return outcome


def batch_results(rows):
    results = []
    counts = {}
    for row in rows:
        item = {key: row[key] for key in ('line', 'input_task_id', 'record') if key in row}
        item.update(case_result(row))
        results.append(item)
        label = item['result']
        counts[label] = counts.get(label, 0) + 1
    return {'results': results, 'result_counts': counts}


def candidate_summary(rows):
    counts = dict.fromkeys(CONFIDENCE_LEVELS, 0)
    strict = replayable = returned = 0
    for row in rows:
        candidate = row.get('candidate_delivery') or {}
        confidence = candidate.get('confidence') or {}
        if results_requested(row):
            level = final_result(row)['result']
            if level not in PATCH_GRADES:
                continue
            strict += 1
        else:
            strict += row.get('status') == 'VALIDATED'
            level = confidence.get('level', 'NONE')
        counts[level] += 1
        if candidate.get('patches'):
            returned += 1
            replayable += confidence.get('checks', {}).get('replay') == 'PASS'
    return dict(confidence_counts=counts, strict_passed_count=strict,
                replayable_candidate_count=replayable, returned_patch_count=returned)
