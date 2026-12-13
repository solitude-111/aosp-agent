"""Run's existing causal assessment, hunk ledger and verifier behind a mapping plan."""
from contextlib import nullcontext
from pathlib import Path
import re

from .agent_tools import _write_wrappers
from .lifecycle import operation_lease, RecoveryBlocked
from .retrieval import BudgetExceeded, suspend_investigation_budget


class SourceAuditUnverified(RecoveryBlocked):
    kind = 'SOURCE_AUDIT_UNVERIFIED'


def _error_details(exc):
    return {'type': type(exc).__name__,
            'message': re.sub(r'sk-[A-Za-z0-9_-]{16,}', '[REDACTED]', str(exc))}


def _record_backend_error(controller, key, exc, *, handoff):
    error = _error_details(exc)
    timeout = handoff and getattr(exc, 'kind', None) == 'TIMEOUT'
    if isinstance(exc, BudgetExceeded) or timeout:
        reason = 'MODEL_TIMEOUT' if timeout else 'BUDGET_EXHAUSTED'
        controller.record.setdefault('budget_interruption', {
            'stage': controller.record['stage'], 'repository': key,
            'reason': reason if timeout else str(exc)})
        if handoff:
            error['kind'] = reason
            controller.record['completion_blocked_by'] = reason
            if controller.record['impact_analysis']['status'] == 'RUNNING':
                controller.record['impact_analysis'] = {'status': 'INTERRUPTED', 'reason': reason}
    controller.record.setdefault('repository_errors', {})[key] = error
    controller._save()
    return error


def _audit_backend(controller, key, before, *, block=True):
    try:
        controller._audit_peers(key, before)
    except Exception as exc:
        controller.record.setdefault('source_audit_errors', {})[key] = {
            'status': 'UNVERIFIED', **_error_details(exc)}
        controller._save()
        if block:
            raise SourceAuditUnverified('could not confirm source audit for ' + key) from exc
        raise
    controller.record.get('source_audit_errors', {}).pop(key, None)


def configure_child(controller, key, child):
    # Donor identity was checked against the complete input patch before any
    # model call. Keep the original engine's blob grounding and history tools.
    child.input_diff = None
    child.donor_repo = Path(controller.donor['donor_git'])
    child.donor_root = child.donor_repo.parent
    child.commit_message = controller.donor.get('commit_message', '')
    child.runtime_factory = controller.factory
    child.model_provider, child.turn_timeout = controller.provider, controller.timeout
    child.record.update(donor_git=str(child.donor_repo),
                        commit_message=child.commit_message,
                        mapping_plan_sha256=controller.mapping_plan.sha256)
    child._write_record()
    _write_wrappers(child.run_dir, bundle_runtime=False)
    # Audit the immutable plan and other repositories after every backend
    # model turn, not just after the complete per-repository run.
    original_turn = child._turn
    def audited_turn(*args, _original=original_turn, _key=key, **kwargs):
        before = controller._candidate_hashes(except_key=_key)
        child._backend_turn_audit = None
        failure = None
        try:
            return _original(*args, **kwargs)
        except Exception as exc:
            failure = exc
            _record_backend_error(controller, _key, exc, handoff=child.location_handoff is not None)
            raise
        finally:
            try:
                # A model deadline must not prevent the bounded source check.
                with suspend_investigation_budget() if failure else nullcontext():
                    _audit_backend(controller, _key, before, block=False)
            except Exception as exc:
                child._backend_turn_audit = (exc, False)
                raise
            if failure is not None:
                child._backend_turn_audit = (failure, True)
    child._turn = audited_turn


def run_backends(controller, assessment, *, verify, max_attempts, impact_only, mechanical, handoff=None):
    patches, verification, statuses = {}, {}, {}
    for key, child in controller.children.items():
        if handoff:
            if key != handoff.primary:
                continue
            child.location_handoff = handoff
        else:
            if not child.case.files:
                continue
            targets = controller.mapping_plan.targets(key)
            child.selected_hunk_ids = {t['unit_id'] for t in targets
                                       if t['status'] == 'AFFECTED' and t['action'] == 'edit'}
        configure_child(controller, key, child)
        peers = controller._candidate_hashes(except_key=key)
        try:
            result = child.run(verify=verify, max_attempts=max_attempts,
                               mechanical=mechanical, impact_only=impact_only,
                               _source_lease=operation_lease(controller))
        except Exception as exc:
            # Ordinary exhausted backend failures are local to this repository.
            # Unsafe source/plan/workspace mutations still stop the whole task.
            checked = getattr(child, '_backend_turn_audit', None)
            if checked and checked[0] is exc and not checked[1]:
                raise SourceAuditUnverified('could not confirm source audit for ' + key) from exc
            if isinstance(exc, RecoveryBlocked):
                child.record['status'] = 'BLOCKED'
                child._write_record()
                raise
            if checked and checked[0] is exc:
                error = controller.record['repository_errors'][key]
            else:
                error = _record_backend_error(controller, key, exc, handoff=handoff is not None)
                with suspend_investigation_budget():
                    _audit_backend(controller, key, peers)
            statuses[key] = 'INCONCLUSIVE' if error.get('kind') in ('MODEL_TIMEOUT', 'BUDGET_EXHAUSTED') else 'FAILED'
            continue
        controller.record.get('repository_errors', {}).pop(key, None)
        _audit_backend(controller, key, peers)
        statuses[key] = result['status']
        if not handoff and result['status'] in ('NOT_AFFECTED', 'ALREADY_FIXED'):
            # Mapping already established edit obligations. A backend cannot
            # silently replace that conclusion with an unreviewed exclusion.
            controller.record.setdefault('backend_conflicts', {})[key] = {
                'mapping_status': 'AFFECTED', 'backend_status': result['status'],
                'evidence_record': str(child.run_dir / 'run.json')}
            statuses[key] = 'INCONCLUSIVE'
        if result.get('patch_file'):
            patches[key] = {'file': result['patch_file'], 'sha256': result['patch_sha256'],
                            'target': child.case.target_commit, 'replay': result['patch_replay']}
        verification[key] = result.get('final_verification', {'status': 'NOT_RUN'})
        if 'repair_obligation_review' in result:
            controller.record['repair_obligation_review'] = result['repair_obligation_review']
        if result.get('obligation_repairs_exhausted'):
            controller.record['obligation_repairs_exhausted'] = True
        if handoff and result.get('completion_blocked_by'):
            controller.record.setdefault('completion_blocked_by', result['completion_blocked_by'])
        if result.get('completion_blocked_by') == 'SCOPE_REJECTED':
            from .product_retry import propagate_scope_rejection
            propagate_scope_rejection(controller, child)
        if result.get('obligation_remap_required'):
            controller.record['obligation_remap_required'] = True
            blockers = controller.record.setdefault('coverage_blockers', [])
            for row in result['repair_obligation_review']['obligations']:
                for target in row.get('targets_to_reconsider', []):
                    if len(blockers) < 16:
                        blockers.append({**target, 'obligation_id': row['id'], 'error': row['reason'][:500]})
        if verification[key].get('blocked_by') == 'HUNK_LEDGER':
            blockers = controller.record.setdefault('coverage_blockers', [])
            plan_edits = {}
            if controller.mapping_plan is not None:
                for row in controller.mapping_plan.targets(key):
                    if row['action'] == 'edit' and row['status'] == 'AFFECTED':
                        plan_edits.setdefault(row['unit_id'], []).append(row)
            for claim in result.get('hunk_results', []):
                regions = claim.get('target_evidence', {}).get('regions', [])
                unit_edits = plan_edits.get(claim['id'], [])
                for idx, region in enumerate(regions):
                    if region.get('ok'):
                        continue
                    for location in region.get('reconsider_locations', []):
                        if len(blockers) < 16 and location not in blockers:
                            blockers.append(location)
                    mapping = region.get('mapping') or (unit_edits[idx] if idx < len(unit_edits) else None)
                    if mapping and len(blockers) < 16:
                        entry = {'unit_id': claim['id'], 'path': f"{key}/{mapping['path']}",
                                 'line_start': mapping['line_start'], 'line_end': mapping['line_end'],
                                 'symbol': mapping['symbol'],
                                 'error': (region.get('error') or 'unresolved coverage')[:500]}
                        if covered := region.get('covered_peer_symbols'):
                            entry['covered_peer_symbols'] = covered
                            entry['next_scope_step'] = 'Check whether this region needs an edit or pinned proof of absence.'
                        if entry not in blockers:
                            blockers.append(entry)
            for contradiction in result.get('hunk_contradictions', []):
                if len(blockers) >= 16:
                    break
                entry = {'repository': key, 'error': str(contradiction)[:500]}
                if entry not in blockers:
                    blockers.append(entry)
    if handoff and handoff.migration is not None:
        assessment = handoff.migration
    controller.record.update(patches=patches, verification=verification,
                             repository_statuses=statuses, execution_path='mapping_then_run_backend')
    ledger = []
    for unit in assessment['units']:
        expected = {controller._owner(t['path'])[0].key for t in unit['targets']
                    if unit['status'] == 'AFFECTED' and t['action'] == 'edit'}
        checked = {handoff.primary} if handoff else expected
        claims = {key: next((c for c in controller.children[key].record.get('hunk_results', [])
                            if c['id'] == unit['id']), None) for key in checked}
        test_obligation = controller.record.get('test_obligations', {}).get(unit['id'])
        for key in checked:
            child_record = controller.children[key].record
            test_coverage = child_record.get('hunk_coverage', {})
            if test_coverage.get('patch_sha256') == child_record.get('patch_sha256'):
                test_obligation = test_coverage.get('tests', {}).get(unit['id'], test_obligation)
        ledger.append({'id': unit['id'], 'mapping_status': unit['status'],
                       **({'test_obligation': test_obligation} if test_obligation else {}),
                       'expected_repositories': sorted(expected), 'backend_claims': claims,
                       'assessment_evidence': unit['evidence']})
    controller.record['hunk_ledger'] = ledger
    outcomes = set(statuses.values())
    if 'FAILED' in outcomes:
        status = 'FAILED'
    elif 'VALIDATION_FAILED' in outcomes:
        status = 'VALIDATION_FAILED'
    elif ('MIGRATION_INCOMPLETE' in outcomes
          and (handoff or controller.record.get('completion_blocked_by') == 'SCOPE_REJECTED')):
        status = 'MIGRATION_INCOMPLETE'
    elif 'INCONCLUSIVE' in outcomes:
        status = 'INCONCLUSIVE'
    elif impact_only and (not handoff or outcomes == {'AFFECTED'}):
        status = 'AFFECTED' if 'AFFECTED' in outcomes else 'INCONCLUSIVE'
    elif len(statuses) > 1:
        # Per-repository checks do not establish that the combined patch builds.
        # Preserve all independent results until a joint verifier is configured.
        status = 'PATCH_UNVERIFIED'
        controller.record['combined_verification'] = 'NOT_CONFIGURED'
    elif outcomes == {'VALIDATED'}:
        status = 'VALIDATED'
    elif outcomes <= {'NOT_AFFECTED', 'ALREADY_FIXED'}:
        status = 'ALREADY_FIXED' if 'ALREADY_FIXED' in outcomes else 'NOT_AFFECTED'
    else:
        status = 'PATCH_UNVERIFIED'
    controller.record['status'] = status
    if controller.record.get('backend_conflicts'):
        controller.record.update(mapping_impact_decision=assessment['status'], impact_decision='UNKNOWN',
                                 replan_required='BACKEND_MAPPING_CONFLICT')
    for layer in ('source_contract', 'source_extracted_jvm', 'android_module_build', 'android_runtime'):
        values = [v.get('stages', {}).get(layer) for v in verification.values()]
        controller.record[layer] = ('FAIL' if 'FAIL' in values else
            'PASS' if values and all(v == 'PASS' for v in values) else
            'PARTIAL' if 'PASS' in values else 'NOT_CONFIGURED')
    controller.record['patch_replay'] = ('pass' if patches and all(p['replay'] == 'pass' for p in patches.values())
                                         else 'not_run')
    from .diff_engine import _write
    _write(controller.run_dir / 'patch-bundle.json', patches)
    _write(controller.run_dir / 'hunk-ledger.json', ledger)
    from .candidate_store import archive_controller_candidates
    archive_controller_candidates(controller)
    if not impact_only and (not handoff or handoff.migration is not None):
        from .joint_validation import finish_joint
        # Only the product loop can repair with the original donor backend.
        product = verify and getattr(controller, 'product_attempts', None)
        with suspend_investigation_budget() if handoff else nullcontext():
            finish_joint(controller, verify=verify, assessment=assessment if product else None)
    controller._save()
    return controller.record
