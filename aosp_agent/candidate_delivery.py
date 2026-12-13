"""Select a terminal candidate without changing strict delivery state."""
from collections import defaultdict
from fractions import Fraction
import hashlib
import json
from textwrap import shorten
from pathlib import Path

from .candidate_store import CandidateStore, digest
from .delivery import CANDIDATE_STATUSES, candidate_confidence, _build, _review, _verification_status
from .lifecycle import RecoveryBlocked
from .output_budget import write_text
from .patch_intent import behavior_score


UNSAFE = frozenset(('NATIVE_TOOL_BYPASS', 'SOURCE_AUDIT_UNVERIFIED', 'EDIT_SCOPE_CHANGED',
                   'BACKGROUND_CLEANUP_FAILED', 'ISOLATION_RESTORE_UNVERIFIED',
                   'VERIFIER_CLEANUP_UNVERIFIED', 'SOURCE_VIEW_UNVERIFIED',
                   'ACTIVE_SOURCE_LEASE', 'EXECUTION_OR_RECOVERY_BARRIER'))
UNCHECKED = {'replay': 'NOT_RUN', 'coverage': 'NOT_RUN', 'semantic': 'NOT_RUN',
             'build': 'NOT_RUN', 'post_fix_review': 'NOT_REQUESTED'}


def unsafe_for_export(record):
    kinds = (record.get('status'), record.get('kind'), record.get('reason'),
             record.get('completion_blocked_by'), record.get('cancellation_source_guard'))
    return (bool(UNSAFE.intersection(kinds)) or record.get('cancellation_source_guard') == 'UNVERIFIED'
            or bool(record.get('source_audit_errors'))
            or any(unsafe_for_export(child) for child in
                   [record.get('error'), record.get('candidate_preservation'),
                    record.get('failure_policy'), *(record.get('repository_errors') or {}).values()]
                   if isinstance(child, dict)))


def no_candidate(reason=None):
    return {'patches': {}, 'confidence': candidate_confidence(
        dict(UNCHECKED), selection='none', reason=reason)}


def finalize_result(record):
    """Publish only after all outer guards, including the release of the source, have run."""
    from .delivery import PATCH_GRADES, final_result, results_requested
    if not results_requested(record):
        if record.get('candidate_delivery') and unsafe_for_export(record):
            record['candidate_delivery'] = no_candidate(record.get('completion_blocked_by'))
        return record
    outcome = final_result(record)
    record.update(outcome)
    candidate = record.get('candidate_delivery') or {}
    if unsafe_for_export(record):
        record.pop('diagnostic_candidate', None)
        record['candidate_delivery'] = no_candidate(outcome['reason'])
    elif outcome['result'] not in PATCH_GRADES and candidate.get('patches'):
        record['diagnostic_candidate'] = candidate
        record['candidate_delivery'] = no_candidate(outcome['reason'])
    elif outcome['result'] in PATCH_GRADES:
        record.pop('diagnostic_candidate', None)
    return record


def _read_round(path):
    try:
        value = json.loads(path.read_text())
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def _replay(members):
    statuses = [entry.get('replay', {}).get('status') for entry in members]
    if 'fail' in statuses:
        return 'FAIL'
    return 'PASS' if all(s == 'pass' for s in statuses) else 'NOT_RUN'


def _coverage(members):
    receipts = [entry.get('coverage', {}) for entry in members]
    accepted = expected = 0
    reason = conflict = counterexample = None
    unresolved_guard = False
    for receipt, entry in zip(receipts, members):
        claims = receipt.get('claims') or {}
        coverage = claims.get('coverage') or {}
        ids = set(coverage.get('expected', []))
        accepted += len(ids.intersection(coverage.get('accepted', [])))
        expected += len(ids)
        obligation = receipt.get('repair_obligation_review') or {}
        bound = obligation.get('patch_sha256') == receipt.get('patch_sha256')
        rows = (obligation.get('obligations') or []) if bound else []
        if 'expected_guards' in coverage:
            guards = set(coverage['expected_guards'])
            proven = {row.get('id') for row in rows if row.get('verdict') == 'covered'}
            accepted += len(guards & proven)
            expected += len(guards)
            unresolved_guard |= bool(guards - proven)
        else:
            accepted += sum(row.get('verdict') == 'covered' for row in rows)
            expected += len(rows)
        if bound:
            if obligation.get('status') == 'UNRESOLVED':
                unresolved_guard = True
                gap = next(iter(obligation.get('coverage_gaps') or []), {})
                reason = reason or ('守卫行为尚未证实 ' + gap.get('obligation_id', '')).strip()
        reason = reason or next(iter(claims.get('contradictions') or []), None) or receipt.get('reason')
        counterexample = counterexample or receipt.get('semantic_counterexample')
        conflict = conflict or receipt.get('coverage_conflict')
        if entry.get('source_integration', {}).get('status') == 'FAIL':
            conflict = conflict or '新增文件未通过集成检查'
    if counterexample or conflict:
        coverage_status = 'FAIL'
    elif not unresolved_guard and all(r.get('status') == 'PASS' for r in receipts):
        coverage_status = 'PASS'
    elif accepted:
        coverage_status = 'PARTIAL'
    else:
        coverage_status = 'FAIL' if any(r.get('status') == 'FAIL' for r in receipts) else 'NOT_RUN'
    return coverage_status, Fraction(accepted, expected or 1), reason, conflict, counterexample


def _checks(members, receipt, partial):
    replay = _replay(members)
    coverage, fraction, reason, conflict, counterexample = _coverage(members)
    if partial and coverage == 'PASS':
        coverage = 'PARTIAL'
    semantic = ('NOT_EQUIVALENT' if counterexample else 'PASS' if coverage == 'PASS' else
                'NOT_RUN' if coverage == 'NOT_RUN' else 'UNPROVEN')
    verification = []
    for member in members:
        row = member['row']
        exact = (receipt.get('verification') or {}).get(row['identity']['repository'], {})
        verification.append(exact if exact.get('patch_sha256') == row['patch_sha256']
                            else member.get('verification', {}))
    joint = receipt.get('joint_verification') or {}
    bundle_sha = receipt.get('candidate_bundle_sha256')
    bound_joint = bool(bundle_sha) and joint.get('candidate_bundle_sha256') == bundle_sha
    module_policy = joint.get('policy', {}) if bound_joint else {}
    product_result = module_policy.get('product_build')
    if not bound_joint and len(verification) == 1:
        product_result = verification[0].get('policy', {}).get('product_build')
    # Only the exact product bundle owns the compiler result. Earlier local
    # quality findings can still lower confidence through coverage and review.
    joint_product = module_policy.get('id') == 'default_product_v1'
    statuses = [] if joint_product else [_verification_status(v) for v in verification]
    if bound_joint:
        statuses.append(_verification_status(joint))
    if 'FAIL' in statuses:
        build = 'FAIL'
    elif not partial and _build(receipt or ({
            'patch_sha256': members[0]['row']['patch_sha256'], 'patch_replay': replay.lower(),
            'final_verification': verification[0]} if len(members) == 1 else {}))['status'] == 'PASS':
        build = 'PASS'
    else:
        if all(status == 'NOT_CONFIGURED' for status in statuses):
            build = 'NOT_CONFIGURED'
        elif all(status in ('NOT_RUN', 'NOT_REQUESTED', 'NOT_CONFIGURED') for status in statuses):
            build = 'NOT_RUN'
        else:
            build = 'INCOMPLETE'
    review = _review(receipt) if receipt.get('post_fix_review') else {'status': 'NOT_REQUESTED'}
    review_status = 'PASS' if review['status'] == 'PASSED' else review['status']
    checks = dict(replay=replay, coverage=coverage, semantic=semantic, build=build, post_fix_review=review_status)
    if joint_product and any(v.get('status') == 'FAIL' for v in verification):
        checks['local_quality'] = 'FAIL'
    if not partial and product_result in ('PASS', 'FAIL'):
        checks['product_build'] = product_result
    if (joint.get('status') == 'PASS' and module_policy.get('module_build') == 'PASS'
            and module_policy.get('all_configured_checks_passed') is True
            and module_policy.get('file_coverage') in ('PARTIAL', 'UNTRACED', 'COMPLETE')):
        checks.update(module_build='PASS', file_coverage=module_policy['file_coverage'])
    # Lead with unresolved required behavior, not the first incidental ledger error.
    required, guards = set(), set()
    for member in members:
        evidence = member.get('coverage') or {}
        ledger = (evidence.get('claims') or {}).get('coverage') or {}
        required.update(set(evidence.get('required_affected_units', ())) - set(ledger.get('accepted', ())))
        guard_review = evidence.get('repair_obligation_review') or {}
        proven = {r['id'] for r in (guard_review.get('obligations') or ()) if r.get('verdict') == 'covered'
                  and evidence.get('patch_sha256') and guard_review.get('patch_sha256') == evidence['patch_sha256']}
        guards.update(set(ledger.get('expected_guards', ())) - proven)
    if required:
        checks['unproven_required'] = sorted(required)
    if guards:
        checks['unproven_guards'] = sorted(guards)
    if (required or guards) and checks['semantic'] == 'PASS':
        checks.update(coverage='PARTIAL', semantic='UNPROVEN')
    test_gaps = sum(
        row['status'] == 'UNCOVERED'
        for member in members
        for row in (member.get('coverage', {}).get('claims', {}).get('coverage', {}).get('tests') or {}).values()
    )
    if test_gaps:
        checks['uncovered_test_obligations'] = test_gaps
    lost = sorted({ident for member in members
                   for ident in member.get('coverage', {}).get('unverified_after_repair', ())})
    if lost:
        checks['unverified_after_repair'] = lost
        reason = '编译返修后未能再次确认 ' + '、'.join(lost[:4])
    donor_gaps = [gap for member in members for claim in member.get('coverage', {}).get('claims', {}).get('claims', [])
                  if (evidence := claim.get('target_evidence'))
                  for row in (evidence, *evidence.get('regions', []))
                  for gap in row.get('donor_obligation_gaps', [])]
    if donor_gaps:
        checks['missing_donor_obligations'] = sum(gap['verdict'] == 'MISSING' for gap in donor_gaps)
        checks['unproven_donor_obligations'] = sum(gap['verdict'] == 'UNRESOLVED' for gap in donor_gaps)
        if checks['semantic'] == 'PASS':
            checks.update(coverage='PARTIAL', semantic='UNPROVEN')
    if review_status == 'NEEDS_REVIEW' and set(review['risks'].values()) in ({'medium'}, {'low', 'medium'}):
        checks['post_fix_risk'] = 'medium'
    return checks, fraction, reason, conflict, counterexample


def _receipts(store, row):
    evidence = defaultdict(list)
    for ref in row['evidence']:
        try:
            receipt = store.read_receipt(ref)
        except (OSError, ValueError):
            continue
        if receipt.get('patch_sha256') == row['patch_sha256']:
            evidence[ref['kind']].append(receipt)
    return evidence


def _options(store, snapshot, record):
    candidates = snapshot['candidates']
    attempts = defaultdict(list)
    round_records = {}
    for attempt in snapshot['attempts'].values():
        if (attempt['candidate_id'] and attempt['status'] != 'SCOPE_REJECTED'
                and not unsafe_for_export(attempt)):
            attempts[attempt['candidate_id']].append(attempt)
    matching = {}
    for candidate_id, row in candidates.items():
        identity = row['identity']
        if identity['source'] != {'input_sha256': record['input_patch_sha256']}:
            continue
        pins = record.get('pinned_targets') or {}
        if any(key in pins and pins[key]['head'] != pin for key, pin in identity['targets'].items()):
            continue
        evidence = _receipts(store, row)
        entries = []
        for attempt in reversed(attempts[candidate_id]):
            audit = next((audit for audit in reversed(evidence['export_audit'])
                          if audit['attempt_id'] == attempt['id'] and audit['status'] == 'PASS'), None)
            if not audit:
                continue
            round_path = audit['round_record']
            if round_path not in round_records:
                round_records[round_path] = _read_round(Path(round_path))
            round_result = round_records[round_path]
            if not round_result or unsafe_for_export(round_result):
                continue
            scope = audit['mapping_plan_sha256']
            if store.scope_rejected(row, scope):
                continue
            receipts = {kind: next((receipt for receipt in reversed(evidence[kind])
                                    if receipt.get('mapping_plan_sha256') == scope), {})
                        for kind in ('coverage', 'source_integration')}
            for kind in ('replay', 'verification'):
                receipts[kind] = next(iter(reversed(evidence[kind])), {})
            entries.append({'row': row, 'attempt': attempt, 'audit': audit, **receipts})
        if entries:
            matching[candidate_id] = entries

    for entries in matching.values():
        for entry in entries:
            yield entry['audit']['round_record'], {entry['row']['identity']['repository']: entry}, {}
    for bundle in snapshot['bundles'].values():
        members = bundle['members']
        if not all(ident in matching for ident in members.values()):
            continue
        hashes = {key: candidates[ident]['patch_sha256'] for key, ident in members.items()}
        proofs = []
        for ref in bundle.get('evidence', []):
            try:
                proofs.append(store.read_receipt(ref))
            except (OSError, ValueError):
                continue
        for receipt in reversed(proofs or [{'source_record': bundle['source_record']}]):
            if receipt.get('patches') and {key: item.get('sha256')
                    for key, item in receipt['patches'].items()} != hashes:
                continue
            round_record = receipt['source_record']
            vector = {key: next((entry for entry in matching[ident]
                                 if entry['audit']['round_record'] == round_record), None)
                      for key, ident in members.items()}
            if all(vector.values()) and all(
                    receipt.get('mapping_plan_sha256', entry['audit']['mapping_plan_sha256'])
                    == entry['audit']['mapping_plan_sha256'] for entry in vector.values()):
                yield round_record, vector, receipt


def select_candidate(record, store_root, run_dir):
    """Export a ranked archived vector and bound confidence in its own manifest."""
    reason = record.get('completion_blocked_by') or record.get('status')
    if (unsafe_for_export(record) or record.get('run_options', {}).get('inspect_only')
            or record.get('run_options', {}).get('impact_only') or not (Path(store_root) / 'index.json').is_file()):
        return no_candidate(reason)
    store = CandidateStore(store_root)
    primary = {key: item['sha256'] for key, item in (record.get('patches') or {}).items()}
    options = []
    for round_record, vector, receipt in _options(store, store.snapshot(), record):
        entries = list(vector.values())
        audit = entries[0]['audit']
        scope = set(audit['expected_edit_repositories'])
        if not set(vector) <= scope or any(entry['audit']['mapping_plan_sha256'] != audit['mapping_plan_sha256']
                                          for entry in entries):
            continue
        partial = set(vector) != scope
        checks, fraction, detail, conflict, counterexample = _checks(entries, receipt, partial)
        selected = {key: entry['row']['patch_sha256'] for key, entry in vector.items()}
        is_primary = (record['status'] in CANDIDATE_STATUSES and not partial and selected == primary
                      and round_record == record.get('final_round_record'))
        if is_primary:
            # The final record has the exact patch vector, including build
            # and post-fix review fields emitted by the controller.
            checks, fraction, detail, conflict, counterexample = _checks(entries, record, partial)
        latest = max(entries, key=lambda entry: entry['attempt']['sequence'])
        clean = not (counterexample or conflict or checks.get('missing_donor_obligations')
                     or checks['replay'] == 'FAIL' or checks['build'] == 'FAIL')
        replay, covered = checks['replay'] == 'PASS', checks['coverage'] == 'PASS'
        # A bare per-repository archive may duplicate a compiled bundle. Never
        # let an unverified copy hide its actual product result.
        passed = checks.get('product_build') == checks['build'] == 'PASS' and replay
        production, missing, unresolved, size = behavior_score(entry['coverage'] for entry in entries)
        rank = (passed, is_primary, not partial, len(vector), 'product_build' in checks,
                clean, replay and covered, covered, production, missing, unresolved, fraction,
                replay, checks['replay'] != 'FAIL', size, latest['attempt']['sequence'], bool(receipt))
        options.append((rank, vector, latest, round_record, checks, detail, conflict, counterexample))
    for rank, vector, latest, round_record, checks, detail, conflict, counterexample in sorted(
            options, key=lambda option: option[0], reverse=True):
        patches = {}
        try:
            for key, entry in vector.items():
                row = entry['row']
                patch = store.load(row['id'], row['identity'])
                if not patch.strip():
                    raise RecoveryBlocked('empty candidate artifact')
                patches[key] = {'file': str(store.root / row['artifact']), 'sha256': row['patch_sha256'],
                                'target': row['identity']['targets'][key], 'candidate_id': row['id'],
                                'attempt_id': entry['attempt']['id']}
        except (OSError, ValueError, RecoveryBlocked):
            continue
        is_primary, full = rank[1:3]
        candidate_id = latest['row']['id'] if len(patches) == 1 else digest(
            {'members': {key: item['candidate_id'] for key, item in patches.items()},
             'targets': latest['row']['identity']['targets']})
        reason = detail if isinstance(detail, str) else None
        if reason and len(reason) > 220:
            reason = shorten(reason, width=220, placeholder='...')
        confidence = candidate_confidence(checks, selection='primary' if is_primary else 'fallback',
            partial_scope=not full, candidate_id=candidate_id, attempt_id=latest['attempt']['id'],
            interrupted=any(entry['audit'].get('interrupted') for entry in vector.values()),
            reason=reason, coverage_conflict=conflict,
            semantic_counterexample=counterexample)
        bundle = {'patches': patches, 'confidence': confidence, 'source_round_record': round_record,
                  'expected_edit_repositories': latest['audit']['expected_edit_repositories']}
        data = json.dumps(bundle, ensure_ascii=False, sort_keys=True, indent=2) + '\n'
        sha = hashlib.sha256(data.encode()).hexdigest()
        from .delivery import PATCH_GRADES, final_result, results_requested
        directory = 'candidate-delivery'
        if results_requested(record):
            decision = final_result({**record, 'candidate_delivery': bundle})
            if decision['result'] not in PATCH_GRADES:
                directory = 'diagnostic-candidate'
        path = Path(run_dir) / directory / sha / 'patch-bundle.json'
        if not write_text(path, data):
            return no_candidate('候选清单无法保存')
        return {**bundle, 'bundle_file': str(path), 'bundle_sha256': sha}
    return no_candidate(reason)
