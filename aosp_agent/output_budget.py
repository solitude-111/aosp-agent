"""Persistent aggregate budgets for controller-emitted payloads.

Reservations count cumulative bytes, including replacements and failed writes:
this is deliberately stricter than live file size. Source/candidate checkouts,
external builder files, and restoration receipts have separate ownership.
"""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import stat
import threading
import time
import uuid

from .lifecycle import RecoveryBlocked


DEFAULT_LIMIT = 256 * 1024 * 1024
UNSCOPED_FILE_LIMIT = 32 * 1024 * 1024
STATE = '.output-budget.json'
LOCK = '.output-budget.lock'
METADATA_RESERVE = 8192


class OutputBudgetUnavailable(RecoveryBlocked):
    kind = 'OUTPUT_BUDGET_UNAVAILABLE'


class OutputBudgetExceeded(OutputBudgetUnavailable):
    kind = 'OUTPUT_BUDGET_EXHAUSTED'


class CaseOutputBudgetExceeded(OutputBudgetExceeded):
    kind = 'CASE_OUTPUT_BUDGET_EXHAUSTED'


def _atomic(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


class OutputBudget:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.lock = threading.RLock()

    @contextmanager
    def _locked(self):
        with self.lock:
            fd = None
            try:
                fd = os.open(self.root / LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise OutputBudgetUnavailable('invalid output budget lock')
                deadline = time.monotonic() + 2
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            raise OutputBudgetUnavailable('output budget lock deadline exceeded')
                        time.sleep(.01)
                state_fd = os.open(self.root / STATE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(state_fd, 'rb') as stream:
                    info = os.fstat(stream.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
                        raise OutputBudgetUnavailable('invalid output budget state')
                    value = json.loads(stream.read(4097))
                if not isinstance(value, dict) or value.get('version') != 1:
                    raise OutputBudgetUnavailable('invalid output budget format')
                for key in ('limit', 'normal_limit', 'normal_reserved', 'control_reserved'):
                    if type(value.get(key)) is not int or value[key] < 0:
                        raise OutputBudgetUnavailable('invalid output budget counters')
                if type(value.get('exhausted')) is not bool:
                    raise OutputBudgetUnavailable('invalid output budget status')
                if value.get('parent_root'):
                    parent = Path(value['parent_root'])
                    if parent != parent.resolve() or parent == self.root or not self.root.is_relative_to(parent):
                        raise OutputBudgetUnavailable('invalid parent output budget')
                limit = value['limit']
                if (not 128 * 1024 <= limit <= 1024 ** 4 or
                    value['normal_limit'] != limit - min(4 * 1024 * 1024, limit // 8) - METADATA_RESERVE or
                    value['normal_reserved'] > value['normal_limit'] or
                    value['normal_reserved'] + value['control_reserved'] > limit - METADATA_RESERVE):
                    raise OutputBudgetUnavailable('inconsistent output budget counters')
                yield value
            except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                raise OutputBudgetUnavailable('output budget state or write is unavailable') from exc
            finally:
                if fd is not None:
                    os.close(fd)

    def data(self):
        with self._locked() as value:
            return dict(value, root=str(self.root), scope='cumulative_controller_payload_bytes')

    def check(self):
        with self._locked() as value:
            if value.get('parent_root'):
                OutputBudget(value['parent_root']).check()
            if value['exhausted']:
                error = _exhaustion_type(value)
                raise error('managed output budget exhausted; no new work is permitted')

    def exhausted_owner(self):
        with self._locked() as value:
            if value.get('parent_root'):
                parent = OutputBudget(value['parent_root']).exhausted_owner()
                if parent is not None:
                    return parent
            return self if value['exhausted'] else None

    def _save(self, value):
        # A fixed temporary name is safe under the cross-process lock and
        # prevents abandoned quota metadata from accumulating after crashes.
        data = (json.dumps(value, sort_keys=True) + '\n').encode()
        if len(data) > 4096:
            raise OutputBudgetUnavailable('output budget metadata exceeds its reserved size')
        temporary = self.root / (STATE + '.tmp')
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
        temporary.replace(self.root / STATE)

    def write(self, path, data, *, append=False, control=False, _reserve_only=False):
        path = Path(path)
        resolved_path = path.resolve()
        if path.is_symlink() or not resolved_path.is_relative_to(self.root):
            raise OutputBudgetUnavailable('managed output path escapes its task root')
        with self._locked() as value:
            used = value['normal_reserved'] + value['control_reserved']
            allowed = used + len(data) <= value['limit'] - METADATA_RESERVE
            if not control:
                allowed = allowed and not value['exhausted'] and value['normal_reserved'] + len(data) <= value['normal_limit']
            if not allowed:
                if not value['exhausted']:
                    value.update(exhausted=True, blocked_path=str(resolved_path.relative_to(self.root))[:512])
                    self._save(value)
                if control:
                    return False  # The persistent exhausted state remains authoritative.
                error = _exhaustion_type(value)
                raise error('managed output budget exhausted before writing ' + path.name)
            if value.get('parent_root'):
                admitted = OutputBudget(value['parent_root']).write(path, data, control=control, _reserve_only=True)
                if not admitted:
                    return False
            key = 'control_reserved' if control else 'normal_reserved'
            value[key] += len(data)
            self._save(value)  # Reserve before the file, including interrupted/failed writes.
            if _reserve_only:
                return True
            if append:
                path.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, 'wb') as stream:
                    stream.write(data)
            else:
                _atomic(path, data)
            return True


def find_budget(path):
    # Examine the lexical ancestors first so a symlink cannot escape an
    # already registered root and fall into the unscoped fallback.
    absolute = Path(os.path.abspath(path))
    for parent in (absolute.parent, *absolute.parent.parents):
        if os.path.lexists(parent / STATE):
            return OutputBudget(parent)
    return None


def _exhaustion_type(state):
    return CaseOutputBudgetExceeded if state.get('case_scoped') or state.get('parent_root') else OutputBudgetExceeded


def create_budget(root, limit=DEFAULT_LIMIT, *, independent=False, case_scoped=False, previous=None):
    if type(limit) is not int or not 128 * 1024 <= limit <= 1024 ** 4:
        raise ValueError('max_output_bytes must be between 128 KiB and 1 TiB')
    root = Path(root).resolve()
    inherited = find_budget(root / 'placeholder')
    if inherited is not None:
        inherited.check()
        if not independent or inherited.root == root:
            return inherited
    if any(root.iterdir()):
        raise ValueError('output budget must be initialized in a fresh empty task directory')
    reserve = min(4 * 1024 * 1024, limit // 8)
    value = dict(version=1, limit=limit, normal_limit=limit - reserve - METADATA_RESERVE,
                 normal_reserved=0, control_reserved=0, exhausted=False)
    if inherited is not None:
        value['parent_root'] = str(inherited.root)
    if case_scoped:
        value['case_scoped'] = True
    if previous is not None:
        saved = OutputBudget(previous).data()
        if not saved.get('case_scoped') or saved['limit'] != limit:
            raise OutputBudgetUnavailable('saved row output budget does not match the current policy')
        value.update({key: saved[key] for key in ('normal_reserved', 'control_reserved', 'exhausted')})
    _atomic(root / STATE, (json.dumps(value) + '\n').encode())
    return OutputBudget(root)


def write_bytes(path, data, *, append=False, budget=None):
    path = Path(path)
    budget = budget or find_budget(path)
    if budget is not None:
        return budget.write(path, data, append=append)
    # Standalone diagnostic helpers have a per-file bound, not a task budget.
    current = path.stat().st_size if append and path.exists() else 0
    if current + len(data) > UNSCOPED_FILE_LIMIT:
        raise OutputBudgetExceeded('unscoped output file limit exceeded')
    if append:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
    else:
        _atomic(path, data)
    return True


def write_text(path, text, *, append=False, budget=None):
    return write_bytes(path, text.encode('utf-8'), append=append, budget=budget)


def _blocked_record(value, budget):
    # Delivery stays blocked. The controller's confirmed baseline decision is
    # independent of the later failure to persist migration output.
    reason = _exhaustion_type(budget.data()).kind
    row_exhausted = reason == 'CASE_OUTPUT_BUDGET_EXHAUSTED' and 'line' in value
    essential = dict(status='INCONCLUSIVE' if row_exhausted else 'BLOCKED',
                     impact_decision='UNKNOWN', delivery_status='BLOCKED',
                     completion_blocked_by=reason, record_compacted=True, output_budget=budget.data())
    if 'result' in value and ('run_options' in value or 'candidate_delivery' in value):
        essential.update(result='FAILED', reason='输出空间不足，无法完成交付。')
    if 'verdict' in value:
        essential['verdict'] = 'ERROR'
    if 'stage' in value:
        stage = value['stage']
        essential.update(stage=stage, budget_interruption={'stage': stage, 'reason': reason})
    impact = value.get('impact_analysis')
    if impact:
        if impact['status'] == 'RUNNING':
            impact = {'status': 'INTERRUPTED', 'reason': reason}
        if impact['status'] == 'CONFIRMED':
            essential['impact_decision'] = impact['decision']
        essential['impact_analysis'] = {key: impact[key] for key in ('status', 'decision', 'reason')
                                        if key in impact}
    migration = value.get('migration')
    if migration is None and value.get('stage') == 'MIGRATION':
        migration = {'status': 'RUNNING'}
    if migration is not None:
        if migration['status'] not in ('NOT_STARTED', 'NOT_REQUESTED', 'NOT_REQUIRED'):
            migration = {'status': 'INTERRUPTED', **essential.get('budget_interruption', {'reason': reason})}
        essential['migration'] = migration
    keep = ('line', 'task_id', 'cve', 'execution', 'execution_path', 'input_sha256', 'input_patch_sha256',
            'resume_input_sha256', 'resumed_from', 'resumed_to', 'active_round_record', 'final_round_record',
            'row_count', 'counts', 'remaining_rows', 'source_guard', 'cancellation_source_guard',
            'investigation_budget', 'stage_read_usage')
    keep += ('checkpoint_protocol', 'checkpoint_code_sha256', 'preparation_receipt',
             'preparation_frozen_receipt', 'preparation_frozen_sha256', 'batch_budget_root')
    compact = {**{key: value[key] for key in keep if key in value}, **essential}
    if isinstance(value.get('execution_budget'), dict):
        compact['execution_budget'] = {key: value['execution_budget'][key] for key in
            ('root', 'path', 'lineage_id', 'input_sha256', 'limits', 'consumed') if key in value['execution_budget']}
    if impact:
        compact['impact_analysis'] = impact
    if len(json.dumps(compact, ensure_ascii=False, indent=2).encode()) < 4096:
        return compact
    if impact and impact['status'] == 'CONFIRMED':
        receipt = {**essential, 'impact_analysis': impact}
        if len(json.dumps(receipt, ensure_ascii=False, indent=2).encode()) < 4096:
            return receipt
    return essential


def write_json(path, value, *, control=False):
    budget = find_budget(path)
    exhausted = budget.exhausted_owner() if control and budget is not None else None
    if exhausted is not None:
        compact = _blocked_record(value, exhausted)
        if isinstance(value, dict):
            value.update({k: compact[k] for k in ('status', 'impact_decision', 'delivery_status',
                          'completion_blocked_by', 'record_compacted', 'output_budget', 'impact_analysis',
                          'migration', 'budget_interruption') if k in compact})
            if 'delivery' in value:
                from .delivery import update_delivery
                update_delivery(value)
                if 'result' in compact:
                    from .candidate_delivery import finalize_result
                    finalize_result(value)
            if 'verdict' in compact:
                value['verdict'] = compact['verdict']
        return budget.write(path, (json.dumps(compact, ensure_ascii=False, indent=2) + '\n').encode(), control=True)
    try:
        return write_text(path, json.dumps(value, ensure_ascii=False, indent=2) + '\n', budget=budget)
    except OutputBudgetExceeded:
        if control and budget is not None:
            write_json(path, value, control=True)
        raise


def require_output_record(record_path):
    budget = find_budget(record_path)
    if budget is not None:
        budget.check()
