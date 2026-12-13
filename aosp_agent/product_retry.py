"""Case-wide product build retries. The execution ledger survives replans."""
from copy import deepcopy
import hashlib

from .candidate_delivery import _coverage
from .candidate_store import for_agent
from .execution_budget import ACTIVE_EXECUTION
from .hunk_scope import changes_read_dependency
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
