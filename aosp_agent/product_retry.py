"""Case-wide product build retries. The execution ledger survives replans."""
from copy import deepcopy
import hashlib

from .candidate_delivery import _coverage
from .candidate_store import for_agent
from .execution_budget import ACTIVE_EXECUTION
from .hunk_scope import READ_DEPENDENCY_CHANGE, change_blocks, changes_read_dependency
from .patches import split_hunks
from .patch_intent import behavior_score
from .lifecycle import RecoveryBlocked


class ProductAttempts:
    def __init__(self, keys):
        self.pending = set(keys)
        self.required = len(keys)
        self.execution = ACTIVE_EXECUTION.get()
        self.limit = self.execution.limits['candidate_turns'] if self.execution else None
        self.used = self.consumed()
        self.best = {}
        self.variants = {}
        self.previous = {}

    def consumed(self):
        if self.execution:
            return self.execution.snapshot()['consumed'].get('candidate_turns', 0)
        return 0

    def quality_limit(self, key, max_attempts):
        if self.limit is None:
            self.limit = max_attempts
        self.pending.discard(key)
        self.used = max(self.used, self.consumed())
        # Reserve one first draft per remaining repository, even if those
        # drafts alone take more than four writes in a large bundle.
        return self.quality_remaining()

    def quality_remaining(self):
        cap = max(1, min(4, self.limit - 2), self.required)
        return max(0, min(self.limit, cap) - self.used - len(self.pending))

    def remaining(self):
        return max(0, self.limit - max(self.used, self.consumed()))

    @staticmethod
    def snapshot(child):
        fields = ('hunk_results', 'hunk_coverage', 'hunk_contradictions',
                  'repair_obligation_review', 'coverage', 'coverage_error', 'preservation_review')
        rec = child.record
        return rec['candidate_id'], rec['patch_sha256'], {k: deepcopy(rec.get(k)) for k in fields}

    def consider(self, child, coverage):
        """Keep only metadata here. The store owns the immutable patch."""
        key = child.mapping_repository
        rec = child.record
        if not rec.get('patch_file') or rec.get('patch_replay') != 'pass':
            return False
        status, fraction, reason, conflict, counterexample = _coverage([{'coverage': coverage}])
        production, missing, unresolved, size = behavior_score([coverage])
        rank = (not (conflict or counterexample), status == 'PASS',
                production, missing, unresolved, fraction, size)
        # Same bytes can have different reports. Never hide a concrete
        # counterexample by dropping declarations in a later attempt.
        variants = self.variants.setdefault(key, {})
        sha = rec['patch_sha256']
        prior = variants.get(sha)
        if (prior is None or (not rank[0] and prior[0][0]) or
                (rank[0] == prior[0][0] and rank > prior[0])):
            variants[sha] = (rank, self.snapshot(child), rec.get('candidate_attempt_id'), deepcopy(coverage))
        self.best[key] = max(variants.values(), key=lambda row: row[0])
        signature = (rec['patch_sha256'], status, fraction, reason)
        repeated = self.previous.get(key) == signature
        self.previous[key] = signature
        return repeated

    def select(self, child, *, lease=None):
        """Only replayed drafts from this mapping and checkout can advance."""
        key = child.mapping_repository
        if key not in self.best:
            return False
        snapshot = self.best[key][1]
        self.restore(child, snapshot, lease=lease)
        source, review = self.best[key][2:]
        current = child.record.get('candidate_attempt_id')
        if source and source != current and review.get('patch_sha256') == snapshot[1]:
            # Selection may reuse identical bytes from a different report.
            # Keep the original receipt immutable and record the chosen evidence.
            child._candidate_evidence('coverage', {**review, 'selected_from_attempt': source,
                                                   'selection_attempt': current})
        return True

    @staticmethod
    def restore(child, snapshot, *, lease=None):
        ident, sha, fields = snapshot
        rec = child.record
        current = child._render_patch()
        if rec.get('patch_sha256') != sha or hashlib.sha256(current.encode()).hexdigest() != sha:
            store = for_agent(child)
            child._finish_candidate_attempt(rec['status'])
            if current:
                store._undo_restore(child, current)
            if not store.restore(child, ident):
                raise RecoveryBlocked('selected product candidate no longer matches the pinned scope')
            child._begin_candidate_attempt('controller_selection')
            child.export_patch('selected', _source_lease=lease)
            if rec['patch_sha256'] != sha:
                raise RecoveryBlocked('selected product candidate changed during replay')
        for name, value in fields.items():
            if value is None:
                rec.pop(name, None)
            else:
                rec[name] = deepcopy(value)
        rec.update(status='PATCH_UNVERIFIED', final_verification={
            'status': 'NOT_RUN', 'patch_sha256': sha, 'commands': []})
        rec['quality_selection'] = {'patch_sha256': sha, 'candidate_id': ident}


def check_scope(claims):
    for claim in claims.get('claims', []):
        for region in (claim.get('target_evidence') or {}).get('regions', []):
            if changes_read_dependency(region):
                raise RecoveryBlocked('product patch changed a grounded read-only dependency')


def _scope_violations(child, patch):
    """Check pinned read-only lines even if the model omitted the hunk declaration."""
    key = child.mapping_repository
    targets = child.mapping_plan.targets(key)
    protected = [t for t in targets if t['action'] == 'read_dependency' and t['path'] in child.case.files]
    if not protected:
        return []
    violations = []
    for hunk in split_hunks(patch):
        path = hunk['path']
        dependencies = [t for t in protected if t['path'] == path]
        if not dependencies:
            continue
        edits = sorted({(t['line_start'], t['line_end']) for t in targets
                        if t['path'] == path and t['action'] == 'edit' and t['status'] == 'AFFECTED'})
        if not hunk['supported']:
            raise RecoveryBlocked('cannot audit read-only dependency in an unsupported patch')
        for first, last, _ in change_blocks(hunk['patch']):
            for dep in dependencies:
                start = max(first, dep['line_start'])
                end = min(last, dep['line_end'])
                # A dependency may be writable under another unit. Exclude only
                # explicitly granted intervals, including in a straddling edit.
                for lo, hi in edits:
                    if lo <= start <= hi:
                        start = hi + 1
                    elif start < lo <= end:
                        end = lo - 1
                        break
                if start > end:
                    continue
                baseline = child._artifact_baseline_text(path)
                if not baseline:
                    raise RecoveryBlocked('read-only dependency has no pinned source evidence')
                end = min(end, start + 7)
                row = {'unit_id': dep['unit_id'], 'path': key + '/' + path, 'symbol': dep['symbol'],
                       'line_start': start, 'line_end': end, 'edit_ranges': edits[:12],
                       'excerpt': '\n'.join(baseline.splitlines()[start - 1:end]),
                       'error': READ_DEPENDENCY_CHANGE + ' outside its edit ranges. Recheck the required scope.'}
                if row not in violations:
                    violations.append(row)
                if len(violations) == 8:
                    return violations
    return violations


def reject_unsafe_scope(child, patch):
    """Reject one isolated draft. Reaching a new write requires a verified rollback."""
    violations = _scope_violations(child, patch)
    if not violations:
        return None
    rec = child.record
    sha = hashlib.sha256(patch.encode()).hexdigest()
    attempt = rec.get('attempt', 0)  # Text-mode resume exports before the first model turn.
    rejection = {'status': 'REJECTED', 'patch_sha256': sha, 'attempt': attempt,
                 'attempt_id': rec['candidate_attempt_id'], 'mapping_plan_sha256': child.mapping_plan.sha256,
                 'violations': violations}
    try:
        child._candidate_evidence('scope_rejection', rejection)
        child._finish_candidate_attempt('SCOPE_REJECTED')
        workspace = child.worktree.resolve()
        if (child.worktree.is_symlink() or workspace.is_relative_to(child.repo.resolve())
                or workspace != child.worktree.absolute() or not child._source_before
                or rec.get('worktree') != str(child.worktree) or not rec.get('candidate_id')
                or rec.get('patch_sha256') != sha or rec.get('patch_replay') != 'pass'
                or child._render_patch() != patch):
            raise RecoveryBlocked('cannot establish isolated draft identity for scope rollback')
        for_agent(child)._undo_restore(child, patch)
    except RecoveryBlocked:
        raise
    except Exception as exc:
        raise RecoveryBlocked('scope rollback could not be verified') from exc
    rejection.update(rollback='PASS', required_action=(
        'The rejected revision was rolled back. Read the current workspace again. '
        'Rebuild the complete draft within the pinned edit_ranges. Keep the listed read-only lines unchanged. '
        'Use the original source line numbers. If impossible, explain why and put REQUIRE_SCOPE_REVIEW '
        'on its own line. This does not authorize changes outside the current plan.'))
    rec.setdefault('scope_rejections', []).append(rejection)
    verification = {'status': 'NOT_RUN', 'blocked_by': 'SCOPE_REJECTED', 'patch_sha256': sha, 'commands': []}
    rec.setdefault('attempt_verifications', {})[str(attempt)] = verification
    rec.update(status='MIGRATION_INCOMPLETE', final_verification=verification, patch_replay='not_run',
               patch_file=None, patch_sha256=None, candidate_id=None)
    for stale in ('patch_replay_evidence', 'patch_application', 'candidate_file_hashes', 'hunk_results',
                  'quality_selection', 'coverage', 'coverage_error',
                  'hunk_coverage', 'hunk_contradictions', 'repair_obligation_review', 'preservation_review'):
        rec.pop(stale, None)
    child._write_record()
    return rejection


def scope_replan_requested(child, response=''):
    """A repeated violation can ask for new grounding, never grant a write."""
    product = child.product_attempts
    rec = child.record
    rejected = rec.get('scope_rejections', [])
    if not rejected or child.mapping_repository in product.best or not product.execution:
        return False
    repeated = len(rejected) >= 2 and rejected[-2]['attempt'] + 1 == rejected[-1]['attempt'] == rec['attempt']
    requested = ('REQUIRE_SCOPE_REVIEW' in response.splitlines()
                 and rec['attempt'] - rejected[-1]['attempt'] <= 1)
    if not (repeated or requested) or product.quality_remaining() < product.required:
        # A fresh mapping has to produce the entire bundle again.
        return False
    budget = product.execution.snapshot()
    if budget['consumed'].get('investigation_rounds', 0) >= budget['limits']['investigation_rounds']:
        return False
    rec.update(status='MIGRATION_INCOMPLETE', completion_blocked_by='SCOPE_REJECTED', scope_remap_requested=True)
    return True


def propagate_scope_rejection(controller, child):
    rec = child.record
    if rec.get('completion_blocked_by') != 'SCOPE_REJECTED':
        return
    controller.record.setdefault('completion_blocked_by', 'SCOPE_REJECTED')
    if rec.get('scope_remap_requested'):
        controller.record['replan_required'] = 'MIGRATION_SCOPE_UNRESOLVED'
    blockers = controller.record.setdefault('coverage_blockers', [])
    for location in rec['scope_rejections'][-1]['violations']:
        if len(blockers) < 16 and location not in blockers:
            blockers.append(location)
