"""Project-first front end: plan, inspect selected projects, expand, remap.

Each remapping round owns a new immutable plan and fresh candidate worktrees.
Only immutable object reads are shared across rounds; verification results are
never copied between candidate generations.
"""
import hashlib
import json
from pathlib import Path

from .case import validate_relative_path
from .assessment_repair import MAX_REUSABLE_ASSESSMENT_BYTES
from .diff_engine import DiffBackportAgent, _write
from .diff_prompts import STRING, array, obj
from .discovery import diff_units, repository_roots
from .donor import verify_donor, verify_source_sequence
from .git_policy import OFFLINE_GIT_ENV
from .mapping_plan import _shape
from .project_catalog import Project, ProjectCatalog, catalog_at_revision, catalog_from_checkout
from .retrieval import (ACTIVE_BUDGET, ACTIVE_MODEL_BUDGET, BudgetExceeded,
                        InvestigationTimeExceeded, ObjectCache, ReadBudget)
from .lifecycle import run_lease, source_lease, LeaseBusy, RecoveryBlocked
from .execution_budget import DEFAULT_LIMITS, ExecutionBudget, ACTIVE_EXECUTION, MODEL_CONTEXT


PREANALYSIS_SCHEMA = obj({'summary': STRING, 'projects': array(obj({'key': STRING, 'reason': STRING})),
    'obligations': array(obj({'unit_id': STRING, 'security_operation': STRING,
                              'questions': array(STRING)})), 'unresolved_questions': array(STRING)})


class RoutingUnresolved(ValueError):
    pass


def checkout_catalog(root, pinned_heads=None):
    """Current-checkout mode still uses metadata only before admission.

    A named release must use catalog_at_revision instead. In current mode each
    admitted HEAD is pinned once and retained through every remapping round.
    """
    root = Path(root).resolve()
    pins = pinned_heads or {}
    original = catalog_from_checkout(root, pins)
    if original:
        projects = list(original.projects.values())
        provenance = original.provenance
    else:
        roots = repository_roots(root)  # Directory metadata only; no Git commands.
        projects = [Project(p.relative_to(root).as_posix() if p != root else 'repo',
                            p.relative_to(root).as_posix() if p != root else 'repo',
                            pins.get(p.relative_to(root).as_posix() if p != root else 'repo', 'HEAD')) for p in roots]
        provenance = {'scope': 'checkout_directory_metadata', 'target_policy': 'current_heads_pinned_on_admission'}
    if set(pins) - {p.key for p in projects}:
        raise ValueError('required pinned project is absent from target catalogue')
    return ProjectCatalog(root, projects, provenance)


class ModelTurnLimit:
    def __init__(self, factory=None, limit=512, ledger=None):
        self.factory, self.limit, self.used = factory, limit, 0
        self.ledger = ledger
        if ledger is not None:
            self.used = ledger.snapshot()['consumed'].get('model_calls', 0)
        self.exhausted = False

    def claim(self, *, read_only=True):
        if self.used >= self.limit:
            self.exhausted = True
            raise BudgetExceeded('total model turn budget exhausted')
        if self.ledger is not None:
            self.ledger.admit_model(read_only=read_only, **MODEL_CONTEXT.get())
        self.used += 1

    def __call__(self, **options):
        if self.factory is None:
            from .sdk_runtime import CodexRuntime
            factory = CodexRuntime
        else:
            factory = self.factory
        owner = self
        class LimitedRuntime:
            def __enter__(self):
                self.manager = factory(**options)
                self.runtime = self.manager.__enter__()
                return self
            def __exit__(self, *args):
                return self.manager.__exit__(*args)
            def __getattr__(self, key):
                return getattr(self.runtime, key)
            def run(self, *args, **kwargs):
                budget = ACTIVE_BUDGET.get()
                if budget:
                    budget.remaining()
                # The SDK counts actual turns, including JSON correction turns.
                # Runtime doubles/other adapters count one call unless they opt
                # into the same accounting contract.
                if not getattr(self.runtime, 'accounts_model_calls', False):
                    owner.claim(read_only=kwargs.get('read_only', True))
                token = ACTIVE_MODEL_BUDGET.set(owner)
                try:
                    if owner.ledger is not None and not getattr(self.runtime, 'accounts_model_calls', False):
                        with owner.ledger.operation('model', timeout=options.get('turn_timeout', 900), **MODEL_CONTEXT.get()):
                            return self.runtime.run(*args, **kwargs)
                    return self.runtime.run(*args, **kwargs)
                finally:
                    ACTIVE_MODEL_BUDGET.reset(token)
        return LimitedRuntime()


class ProjectFirstAgent:
    def __init__(self, patch, target_root, run_root, *, task_id=None, catalog=None,
                 target_revision=None, pinned_heads=None, repository_keys=None,
                 donor_repo=None, source_commit=None, source_parent=None, source_sequence=None,
                 model=None, mapping_model=None, model_provider=None, turn_timeout=900,
                 runtime_factory=None, validation=None, joint_validation=None, auto_validation=True,
                 build_runner=None, cache_root=None, max_projects=12, max_rounds=3,
                 investigation_seconds=14400, max_git_operations=1_000_000, max_model_turns=512,
                 project_hints=None, read_budget=None, max_output_bytes=256 * 1024 * 1024,
                 resumed_assessment=None, locate_first=False, max_read_bytes=64 * 1024 * 1024 * 1024,
                 case_timeout=14400, candidate_attempts=None, location_attempts=None,
                 impact_attempts=None, report_corrections=128, execution_budget=None,
                 max_stage_extensions=1, extension_seconds=300, prepared_case=None):
        self.patch = patch if isinstance(patch, bytes) else Path(patch).read_bytes()
        self.units = diff_units(self.patch.decode())
        self.target_root = Path(target_root).resolve()
        self.task_id = validate_relative_path(task_id) if task_id else 'patch-' + hashlib.sha256(self.patch).hexdigest()[:16]
        self.run_dir = Path(run_root).resolve() / self.task_id
        if self.run_dir.is_relative_to(self.target_root):
            raise ValueError('run directory must be outside target source root')
        if max_projects < 1 or max_rounds < 1 or max_model_turns < 1:
            raise ValueError('scope and model budgets must be positive')
        self.run_dir.mkdir(parents=True, exist_ok=False)
        from .output_budget import create_budget
        self.output_budget = create_budget(self.run_dir, max_output_bytes)
        self.record = {'task_id': self.task_id, 'status': 'PREPARING', 'impact_decision': 'UNKNOWN',
                       'stage': 'ROUTING', 'impact_analysis': {'status': 'NOT_STARTED'},
                       'execution_path': 'project_first', 'input_patch_sha256': hashlib.sha256(self.patch).hexdigest(),
                       'rounds': [], 'runtime_security_proven': False, 'model_execution': 'not_run'}
        from .checkpoint import checkpoint_metadata
        self.record.update(checkpoint_metadata())
        self.prepared_case = prepared_case
        limits = dict(candidate_turns=candidate_attempts or DEFAULT_LIMITS['candidate_turns'], model_calls=max_model_turns,
            investigation_rounds=max_rounds, tool_operations=max_git_operations,
            io_bytes=max_read_bytes, execution_seconds=case_timeout,
            investigation_seconds=investigation_seconds, report_corrections=report_corrections)
        self.execution = execution_budget or ExecutionBudget(self.run_dir, self.record['input_patch_sha256'], limits=limits)
        self.stage_overrides = dict(candidate_attempts=candidate_attempts, location_attempts=location_attempts,
                                    impact_attempts=impact_attempts)
        self.extension_policy = dict(max_stage_extensions=max_stage_extensions, extension_seconds=extension_seconds)
        self.budget = read_budget or ReadBudget(investigation_seconds, max_git_operations,
                                               output_bytes=max_read_bytes, ledger=self.execution)
        self.preparation_usage = (read_budget.data() if read_budget is not None and execution_budget is None else None)
        self.budget.ledger = self.execution
        prior = self.execution.snapshot()
        self.budget.used = max(self.budget.used, prior['consumed'].get('tool_operations', 0))
        self.budget.paused_seconds -= prior.get('investigation_ms', 0) / 1000
        self.factory = ModelTurnLimit(runtime_factory, max_model_turns, ledger=self.execution)
        from .exclusion_review import ExclusionCorrections
        self.exclusion_corrections = ExclusionCorrections()
        self.model, self.mapping_model, self.provider = model, mapping_model or model, model_provider
        self.timeout, self.max_projects, self.max_rounds = turn_timeout, max_projects, max_rounds
        self.catalog, self.target_revision, self.pinned_heads = catalog, target_revision, pinned_heads
        self.explicit_keys = repository_keys
        self.resumed_assessment = resumed_assessment
        self.project_hints = list(project_hints or [])
        self.donor_options = dict(donor_repo=donor_repo, source_commit=source_commit, source_parent=source_parent)
        self.source_sequence = source_sequence
        self.options = dict(model=model, mapping_model=mapping_model, model_provider=model_provider,
                            turn_timeout=turn_timeout, runtime_factory=self.factory, validation=validation,
                            joint_validation=joint_validation, auto_validation=auto_validation, build_runner=build_runner,
                            locate_first=locate_first)
        cache_path = Path(cache_root).resolve() if cache_root else self.run_dir.parent / '.object-cache'
        if cache_path.is_relative_to(self.target_root) or cache_path.is_relative_to(self.run_dir):
            raise ValueError('shared object cache must be outside source and task workspaces')
        self.cache = ObjectCache(cache_path)
        self.execution.object_cache = self.cache
        from .output_budget import write_bytes
        write_bytes(self.run_dir / 'input.patch', self.patch)
        def serial(value):
            if isinstance(value, Path):
                return str(value)
            if isinstance(value, dict):
                return {k: serial(v) for k, v in value.items()}
            if isinstance(value, (list, tuple)):
                return [serial(v) for v in value]
            return value
        self.resume_spec = serial({'target_root': self.target_root,
            'options': {**{k: v for k, v in self.options.items() if k != 'runtime_factory'},
                **self.donor_options, 'source_sequence': self.source_sequence, 'target_revision': self.target_revision,
                'pinned_heads': self.pinned_heads, 'repository_keys': self.explicit_keys, 'project_hints': self.project_hints,
                'cache_root': self.cache.directory, 'max_projects': max_projects, 'max_rounds': max_rounds,
                'investigation_seconds': investigation_seconds, 'max_git_operations': max_git_operations,
                'max_model_turns': max_model_turns, 'max_output_bytes': max_output_bytes,
                'max_read_bytes': max_read_bytes, 'case_timeout': case_timeout,
                'candidate_attempts': candidate_attempts, 'location_attempts': location_attempts,
                'impact_attempts': impact_attempts, 'report_corrections': report_corrections,
                **self.extension_policy}})
        _write(self.run_dir / 'resume-input.json', self.resume_spec)
        self.record['resume_input_sha256'] = hashlib.sha256((self.run_dir / 'resume-input.json').read_bytes()).hexdigest()
        self._save()

    def _save(self):
        from .delivery import update_delivery
        impact = self.record['impact_analysis']
        if impact['status'] == 'CONFIRMED':
            self.record['impact_decision'] = impact['decision']
        elif impact['status'] == 'CONFLICT':
            self.record['impact_decision'] = 'UNKNOWN'
        update_delivery(self.record)
        self.record['migration'] = self._migration_result()
        self.record['investigation_budget'] = self.budget.data()
        self.record['stage_read_usage'] = self.budget.phase_data()
        self.record['model_turns'] = {'used': self.factory.used, 'limit': self.factory.limit}
        self.record['object_cache'] = self.cache.data()
        self.record['output_budget'] = self.output_budget.data()
        self.record['execution_budget'] = self.execution.snapshot()
        candidate_index = self.execution.root / 'candidate-store/index.json'
        if candidate_index.is_file():
            from .candidate_store import CandidateStore
            store = CandidateStore(candidate_index.parent)
            snapshot = store.snapshot()
            identities = {json.dumps(row['identity'], sort_keys=True): row['identity']
                          for row in snapshot['candidates'].values()}
            self.record['candidate_history'] = {**store.summary(), 'by_identity': [
                {'identity': identity, **store.summary(identity)} for identity in identities.values()]}
        _write(self.run_dir / 'run.json', self.record, control=True)

    def _migration_result(self):
        options = self.record.get('run_options', {})
        decision, status = self.record['impact_decision'], self.record['status']
        if options.get('impact_only') or options.get('inspect_only'):
            return {'status': 'NOT_REQUESTED'}
        if decision in ('NOT_AFFECTED', 'ALREADY_FIXED'):
            return {'status': 'NOT_REQUIRED'}
        if self.record['impact_analysis']['status'] == 'CONFLICT':
            return {'status': 'BLOCKED', 'reason': 'IMPACT_EVIDENCE_CONFLICT'}
        if status in ('VALIDATED', 'NEEDS_REVIEW', 'PATCH_UNVERIFIED'):
            return {'status': status}
        if decision == 'AFFECTED' or self.record['stage'] == 'MIGRATION':
            if self.record.get('budget_interruption'):
                result = {'status': 'INTERRUPTED', **self.record['budget_interruption']}
                if self.record.get('scope_evidence', {}).get('migration_questions'):
                    result['open_questions'] = self.record['scope_evidence']['migration_questions']
                return result
            if status in ('INCONCLUSIVE', 'MIGRATION_INCOMPLETE', 'VALIDATION_FAILED',
                          'FAILED', 'BLOCKED', 'CANCELLED'):
                return {'status': 'BLOCKED', 'reason': self.record.get('completion_blocked_by') or status}
            return {'status': 'RUNNING'}
        return {'status': 'NOT_STARTED'}

    def _merge_round_impact(self, result, round_path):
        self.record['stage'] = result.get('stage', self.record['stage'])
        for key in ('build_environment', 'runtime_build_discovery', 'dependency_evidence_revalidation',
                    'pause_batch'):
            if key in result:
                self.record[key] = result[key]
        for key in ('repository_errors', 'source_audit_errors', 'budget_interruption', 'completion_blocked_by'):
            if key in result:
                self.record[key] = result[key]
            else:
                self.record.pop(key, None)
        if 'frontend_workflow' in result:
            self.record['frontend_workflow'] = result['frontend_workflow']
        if 'location_handoff' in result:
            location = {**result['location_handoff'], 'round_record': str(round_path)}
            self.record['location_handoff'] = location
            if location.get('status') == 'READY' and location.get('scope') != 'READ_ONLY_WITH_GAPS':
                self.record['last_grounded_location'] = location
        if result.get('status') == 'MIGRATION_INCOMPLETE' and result.get('patches') and result.get('migration_scope_error'):
            self.record.setdefault('draft_candidates', []).append({
                'round_record': str(round_path), 'patches': result['patches'],
                'location_gaps': result['migration_scope_error']})
        if result.get('grounded_mapping'):
            self.record['grounded_mapping'] = {**result['grounded_mapping'], 'round_record': str(round_path)}
        previous = self.record['impact_analysis']
        incoming = result.get('impact_analysis')
        if incoming is not None:
            incoming = {**incoming, 'round_record': str(round_path)}
        if result.get('backend_conflicts') or (previous.get('decision') == 'AFFECTED'
                and incoming and incoming.get('decision') in ('NOT_AFFECTED', 'ALREADY_FIXED')):
            confirmation = (previous.get('prior_confirmation') if previous['status'] == 'CONFLICT' else
                            previous if previous.get('decision') == 'AFFECTED' else incoming)
            self.record['impact_analysis'] = {'status': 'CONFLICT',
                'round_record': str(round_path), 'prior_confirmation': confirmation,
                'contrary_evidence': result.get('backend_conflicts') or incoming}
        elif previous['status'] != 'CONFLICT' and incoming and (
                incoming['status'] == 'CONFIRMED' or
                previous['status'] not in ('CONFIRMED', 'EVIDENCE_INSUFFICIENT') or
                previous['status'] == 'EVIDENCE_INSUFFICIENT' and incoming['status'] != 'NOT_STARTED'):
            self.record['impact_analysis'] = incoming

    def _prepare(self):
        from .output_budget import write_bytes
        write_bytes(self.run_dir / 'input.patch', self.patch)
        if self.source_sequence is not None:
            if any(v is not None for v in self.donor_options.values()):
                raise ValueError('use either source sequence or single donor')
            self.units, self.provenance = verify_source_sequence(self.source_sequence, self.patch.decode())
        else:
            self.provenance = verify_donor(self.donor_options['donor_repo'], self.donor_options['source_commit'],
                                           self.donor_options['source_parent'], self.patch.decode())
        if self.catalog is None:
            self.catalog = (catalog_at_revision(self.target_root, self.target_revision) if self.target_revision else
                            checkout_catalog(self.target_root, self.pinned_heads))
        _write(self.run_dir / 'project-catalog.json', self.catalog.data())
        self.record['catalog_sha256'] = hashlib.sha256((self.run_dir / 'project-catalog.json').read_bytes()).hexdigest()
        self.record['catalog_provenance'] = self.catalog.provenance
        self.record['source_provenance'] = self.provenance
        self._save()

    def _plan(self, number, feedback=None, max_attempts=3):
        inventory = [{'key': p.key, 'name': p.name} for p in self.catalog.projects.values()]
        # A catalogue is metadata, not source evidence. The model may inspect
        # the complete saved catalogue; only the first shortlist is inlined.
        hints = list(self.project_hints)
        if self.source_sequence:
            hints.extend(c['origin'] for s in self.source_sequence for c in s.get('source_candidates', []))
        matching = set(self.catalog.candidates(hints))
        units = [{'id': u['id'], 'old_path': u['old_path'], 'new_path': u['new_path'],
                  'header': u.get('header', ''), 'before': u['before'], 'after': u['after']} for u in self.units]
        paths = ' '.join(str(u.get('new_path') or u.get('old_path') or '') for u in self.units)
        ordered = sorted(inventory, key=lambda p: (p['key'] not in matching,
                         not any(part in paths for part in p['key'].split('/') if len(part) > 3), p['key']))
        prompt = ('Analyze the complete repair input BEFORE target source reads. Work READ ONLY. '
                  'Select a small initial project set from the supplied catalogue, identifying the security operation '
                  'and investigation questions for every source unit. Do not decide affectedness. Do not run Git, '
                  'read target source files, scan target directories or start builds in this planning phase. '
                  'Donor project names and paths are hints; old releases may move or split implementations. '
                  'Never select every project merely because an earlier search failed. Missing objects are not absence. '
                  'The later investigator can request additional projects with grounded evidence. '
                  f'At most {self.max_projects} projects may be admitted. Complete metadata is in project-catalog.json.\n'
                  + json.dumps({'catalog_shortlist': ordered[:80], 'catalog_count': len(inventory),
                                'source_units': units, 'source_provenance': self.provenance,
                                'previous_round_feedback': feedback}, ensure_ascii=False))
        self.record['status'] = 'PREANALYZING'; self._save()
        from .sandbox_scope import ModelScope
        with self.factory(events_path=self.run_dir / f'sdk-routing-{number}.jsonl', model=self.mapping_model,
                          model_provider=self.provider, turn_timeout=min(self.timeout, self.budget.remaining()),
                          env=OFFLINE_GIT_ENV, read_scope=ModelScope((str(self.run_dir),))) as runtime:
            runtime.start(self.run_dir, 'Read-only patch preanalysis and project routing. No target source reads yet.')
            correction = ''
            for attempt in range(1, max_attempts + 1):
                result = runtime.run(prompt + correction, read_only=True, output_schema=PREANALYSIS_SCHEMA)
                if result.get('status') != 'completed':
                    raise RuntimeError('routing model did not complete')
                try:
                    plan = result.get('output') or json.loads(result.get('final_response', '{}'))
                    _write(self.run_dir / f'routing-response-{number}-{attempt}.json', plan)
                    _shape(plan, PREANALYSIS_SCHEMA)
                    expected = {u['id'] for u in self.units}
                    if len(plan['obligations']) != len(expected) or {o['unit_id'] for o in plan['obligations']} != expected:
                        raise ValueError('preanalysis must account for every source step and unit')
                    keys = [p['key'] for p in plan['projects']]
                    self._check_keys(keys)
                    if number > 1:
                        self._check_keys(list(dict.fromkeys(self.record.get('selected_projects', []) + keys)))
                except ValueError as exc:
                    self.record.setdefault('routing_rejections', []).append({
                        'round': number, 'attempt': attempt, 'reason': str(exc)})
                    self._save()
                    if attempt == max_attempts:
                        raise RoutingUnresolved('routing correction attempts exhausted') from exc
                    correction = ('\nCorrect the entire plan under the same scope and source obligations. '
                                  'Rejected previous selection: ' + str(exc))
                    continue
                _write(self.run_dir / f'routing-plan-{number}.json', plan)
                return keys, plan

    def _check_keys(self, keys):
        if not keys or len(set(keys)) > self.max_projects or len(set(keys)) != len(keys):
            raise ValueError('empty, duplicate or over-budget project selection')
        if set(keys) - set(self.catalog.projects):
            raise ValueError('selected project is not in the target catalogue')

    def run(self, *, inspect_only=False, max_attempts=None, verify=False, impact_only=False, mechanical=True,
            _source_lease=None):
        if max_attempts is not None and (isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1):
            raise ValueError('max_attempts must be a positive integer')
        with run_lease(self.run_dir):
            for field in ('candidate_delivery', 'diagnostic_candidate', 'result', 'reason'):
                self.record.pop(field, None)
            self.record['run_options'] = dict(inspect_only=inspect_only, max_attempts=max_attempts, verify=verify,
                                               impact_only=impact_only, mechanical=mechanical)
            self._save()
            try:
                with source_lease(self.target_root, _source_lease) as lease:
                    defaults = {'candidate_attempts': self.execution.limits['candidate_turns'],
                                'location_attempts': 3, 'impact_attempts': 3}
                    if verify and self.prepared_case is not None and self.options.get('build_runner'):
                        defaults['candidate_attempts'] = min(6, defaults['candidate_attempts'])
                    stages = {key: value if value is not None else max_attempts if max_attempts is not None
                              else defaults[key]
                              for key, value in self.stage_overrides.items()}
                    stages.update(self.extension_policy)
                    limits = {**self.execution.limits, 'candidate_turns': stages['candidate_attempts']}
                    self.execution.configure(limits, stages)
                    self.execution.note_investigation_workload(
                        len({unit['file_index'] for unit in self.units}), len(self.patch))
                    if self.preparation_usage is not None:
                        self.execution.import_preparation(self.preparation_usage)
                    self.record['effective_stage_limits'] = stages
                    with self.execution.active():
                        result = self._run(inspect_only=inspect_only, max_attempts=max_attempts or 3, verify=verify,
                                         impact_only=impact_only, mechanical=mechanical, _source_lease=lease)
                    self.execution.set_investigation_time(self.budget.data()['elapsed_seconds'])
                    return self._finalize_candidate_delivery(result)
            except LeaseBusy as exc:
                self.record.update(status='BLOCKED', impact_decision='UNKNOWN', completion_blocked_by='ACTIVE_SOURCE_LEASE',
                                   error={'type': type(exc).__name__, 'message': str(exc)})
            except (BudgetExceeded, RecoveryBlocked) as exc:
                exhausted = isinstance(exc, BudgetExceeded)
                default_reason = 'BUDGET_EXHAUSTED' if exhausted else 'EXECUTION_OR_RECOVERY_BARRIER'
                self.record.update(status='INCONCLUSIVE' if exhausted else 'BLOCKED',
                    completion_blocked_by=getattr(exc, 'kind', None) or default_reason,
                    error={'type': type(exc).__name__, 'message': str(exc)})
            return self._finalize_candidate_delivery(self.record)

    def _finalize_candidate_delivery(self, result):
        from .candidate_delivery import finalize_result, no_candidate, select_candidate
        try:
            result['candidate_delivery'] = select_candidate(
                result, self.execution.root / 'candidate-store', self.run_dir)
        except (OSError, ValueError) as exc:
            result['candidate_delivery'] = no_candidate(type(exc).__name__)
        # A batch still has to release its checkout. Only the parent row
        # publishes the final grade after that operation has completed.
        if self.execution.batch_budget is None:
            finalize_result(result)
        self._save()
        return result

    def _run(self, *, inspect_only=False, max_attempts=3, verify=False, impact_only=False, mechanical=True,
             _source_lease=None):
        controller = None
        try:
            with self.budget.active(), self.budget.phase('ROUTING'):
                self._prepare()
                used_rounds = self.execution.snapshot()['consumed'].get('investigation_rounds', 0)
                continuing_round = self.resumed_assessment is not None and used_rounds > 0
                if used_rounds >= self.max_rounds and not continuing_round:
                    raise BudgetExceeded('case investigation round limit exhausted across resumptions')
                feedback, assessment_seed, obligation_remaps = None, None, 0
                location_feedback = location_seed = backend_impact_seed = None
                migration_restart = None
                from .location_handoff import backend_scope_feedback, focused_impact_challenge, location_payload
                revalidate_seed = seed_pending_proof = False
                if self.resumed_assessment is not None and not inspect_only:
                    keys = list(self.resumed_assessment['targets'])
                    self._check_keys(keys)
                    if {key: self.catalog.pin(key)['head'] for key in keys} != self.resumed_assessment['targets']:
                        raise RecoveryBlocked('accepted assessment target pins changed before resumption')
                    plan = {'summary': 'Resume from a checked assessment on the same pinned projects', 'projects': keys}
                    assessment_seed = self.resumed_assessment.get('assessment')
                    feedback = self.resumed_assessment['feedback']
                    location_seed = self.resumed_assessment.get('location')
                    location_feedback = (feedback or None) if location_seed else None
                    backend_impact_seed = self.resumed_assessment.get('backend_impact')
                    if backend_impact_seed and feedback.get('coverage_blockers'):
                        backend_impact_seed = {**backend_impact_seed,
                                               'coverage_feedback': feedback['coverage_blockers']}
                    scope_feedback = (backend_scope_feedback(feedback, location_seed,
                        feedback.get('location_handoff', {}), self.resumed_assessment['targets'])
                        if backend_impact_seed else None)
                    if scope_feedback is not None:
                        location_feedback = None
                        backend_impact_seed = {**backend_impact_seed, 'scope_feedback': scope_feedback}
                    revalidate_seed = self.resumed_assessment['revalidate']
                    seed_pending_proof = self.resumed_assessment.get('pending_proof', False)
                elif self.explicit_keys is not None:
                    keys = list(dict.fromkeys(self.explicit_keys)); self._check_keys(keys)
                    plan = {'summary': 'Explicit user-supplied project scope', 'projects': keys}
                elif inspect_only:
                    hints = list(self.project_hints)
                    if self.source_sequence:
                        hints.extend(c['origin'] for s in self.source_sequence for c in s.get('source_candidates', []))
                    keys = (list(self.catalog.projects) if len(self.catalog.projects) == 1 else
                            list(dict.fromkeys(list(self.pinned_heads or {}) + self.catalog.candidates(hints))))
                    if not keys or len(keys) > self.max_projects:
                        self.record.update(status='INCONCLUSIVE', completion_blocked_by='INSPECTION_REQUIRES_PROJECT_SCOPE',
                            message='No unambiguous metadata scope; supply --repository or enable model routing.')
                        self._save()
                        return self.record
                    self._check_keys(keys)
                    plan = {'summary': 'Metadata-only inspection hints; no model or semantic conclusion', 'projects': keys}
                else:
                    keys, plan = self._plan(1, max_attempts=max_attempts)
                for number in range(used_rounds if continuing_round else used_rounds + 1, self.max_rounds + 1):
                    if not continuing_round or number != used_rounds:
                        self.execution.charge('investigation_rounds', phase='DISCOVERY')
                    else:
                        self.record['continued_investigation_round'] = number
                    self.budget.remaining()
                    if number > 1:
                        self.cache.retry_transient()
                    pins = {k: self.catalog.pin(k)['head'] for k in keys}
                    self.record.update(status='INVESTIGATING', stage='DISCOVERY',
                                       selected_projects=keys, pinned_targets=dict(self.catalog.pins))
                    self._save()
                    context = ('\nProject-first investigation. Do not read unloaded projects directly. '
                               'Request needed projects using repository_requests [{repository, unit_id, reason, evidence}]. '
                               'Each request must cite exact loaded target or supplied patch evidence. '
                               'A failed proof or a mapping correction does not itself justify expanding the project set. '
                               'State the missing cross-project dependency and cite its source before requesting admission. '
                               'No requests means you must provide scope_closure.units covering every unit: '
                               'unit_id, security_operation, entrypoint_and_flow, dependencies_checked (loaded project keys), '
                               'unresolved_questions, evidence, proof_steps. proof_steps must cover entrypoint, state_flow, '
                               'security_condition and dependency exactly once, each with reasoning and 1-based evidence indices. '
                               'Every step needs target evidence inside the mapped region; dependencies_checked must name '
                               'exactly the evidenced mapped projects. For executable entrypoint, state_flow and security_condition '
                               'evidence, each individual target excerpt must fit inside a single function. '
                               'AIDL and abstract declarations are dependency evidence. Map the pinned implementation '
                               'or caller as read_dependency and cite its executable statements for those roles. '
                               'Cite multiple narrow excerpts for a flow spanning functions. '
                               'Cite both available donor diff sides and every mapped '
                               'target region, including read dependencies. Put a question in unresolved_questions only if '
                               'its answer is necessary to determine the pinned target impact. '
                               'Use optional migration_questions for blockers limited to repair placement, build or tests, '
                               'after the baseline vulnerability path and its dependencies have been established. '
                               'Put uncertain reachability, enabling configuration or protection in unresolved_questions. '
                               'Use an empty array when those questions are resolved. Put future design choices, out-of-scope '
                               'behavior, migration notes and unperformed runtime tests in top-level limitations instead. '
                               'For each material gap state which decision depends on it and what specific evidence is missing. '
                               'Do not treat a missing modern interface as an absent older operation. '
                               'Use the saved project catalogue for project names, not arbitrary filesystem scans.\n'
                               + json.dumps({'preanalysis': plan, 'catalog_file': str(self.run_dir / 'project-catalog.json'),
                                             'previous_feedback': feedback}, ensure_ascii=False))
                    with self.budget.phase('DISCOVERY'):
                        controller = DiffBackportAgent(self.patch, self.target_root, self.run_dir / 'rounds',
                            task_id=f'r{number:02}', repository_keys=keys, pinned_heads=pins, lazy_reads=True,
                            object_cache=self.cache, assessment_context=context, require_scope_closure=True,
                            read_denied_roots=[self.target_root / p.key for p in self.catalog.projects.values()
                                               if p.key not in keys and any(p.key.startswith(k + '/') for k in keys)],
                            source_sequence=self.source_sequence, _source_lease=_source_lease,
                            exclusion_corrections=self.exclusion_corrections, assessment_seed=assessment_seed,
                            revalidate_assessment_seed=revalidate_seed, seed_pending_proof=seed_pending_proof,
                            location_feedback=location_feedback, location_seed=location_seed,
                            backend_impact_seed=backend_impact_seed, migration_restart=migration_restart,
                            **self.donor_options, **self.options)
                        controller.prepared_case = self.prepared_case
                        controller.catalog_projects = set(self.catalog.projects)
                        self.record['active_round_record'] = str(controller.run_dir / 'run.json'); self._save()
                        try:
                            result = controller.run(inspect_only=inspect_only, max_attempts=max_attempts, verify=verify,
                                                    impact_only=impact_only, mechanical=mechanical, _source_lease=_source_lease)
                        except (Exception, KeyboardInterrupt):
                            self._merge_round_impact(controller.record, controller.run_dir / 'run.json')
                            raise
                    self._merge_round_impact(result, controller.run_dir / 'run.json')
                    review = result.get('repair_obligation_review', {})
                    if result.get('backend_conflicts') or result.get('impact_decision') in ('NOT_AFFECTED', 'ALREADY_FIXED'):
                        self.record.pop('repair_obligation_review', None)
                        self.record['impact_decision'] = result.get('impact_decision', 'UNKNOWN')
                    elif result.get('impact_decision') == 'AFFECTED' and review.get('status') == 'UNRESOLVED':
                        self.record.update(impact_decision='AFFECTED', repair_obligation_review=review)
                    product = verify and getattr(controller, 'product_attempts', None)
                    # A read-only review may run out of calls after a successful m.
                    if self.factory.exhausted and not (product and result.get('joint_verification')):
                        raise BudgetExceeded('total model turn budget exhausted in a backend')
                    self.record['rounds'].append({'round': number, 'record': str(controller.run_dir / 'run.json'),
                                                  'status': result['status'], 'projects': list(keys),
                                                  'mapping_plan_sha256': result.get('mapping_plan_sha256')})
                    self.record['model_execution'] = result.get('model_execution', 'not_run')
                    if (result.get('completion_blocked_by') == 'SCOPE_REJECTED'
                            and (not result.get('replan_required') or number >= self.max_rounds)):
                        return self._finish(result)
                    if (inspect_only or result.get('obligation_repairs_exhausted')
                            or (product and result.get('joint_verification'))
                            or result.get('completion_blocked_by') == 'NO_APPLICABLE_CANDIDATE'):
                        return self._finish(result)
                    if result.get('obligation_remap_required'):
                        if obligation_remaps:
                            return self._finish(result)
                        obligation_remaps += 1
                    requests = result.get('scope_requests') or []
                    from .location_handoff import migration_restart_seed
                    migration_restart = (migration_restart_seed(controller, result)
                                         if number == 1 and number < self.max_rounds and not impact_only else None)
                    feedback = {k: result[k] for k in ('status', 'replan_required', 'scope_evidence', 'backend_conflicts',
                                'causal_evidence', 'coverage_error', 'coverage_blockers', 'repository_errors',
                                'verification', 'joint_verification', 'migration_scope_error',
                                'migration_scope_diagnostic', 'backend_scope_retry', 'location_gaps') if k in result}
                    location_seed = controller.grounded_location if self.options['locate_first'] else None
                    location_feedback = ({**feedback, 'scope_requests': requests} if location_seed else None)
                    backend_impact_seed = None
                    confirmed = result.get('impact_analysis', {})
                    gap = confirmed.get('gap', {})
                    recheck_gap = (result.get('replan_required') == 'IMPACT_RECHECK_REQUIRED'
                                   and gap.get('status') == 'RECHECK_REQUIRED')
                    if (location_seed and confirmed.get('origin') == 'backend'
                            and (confirmed.get('decision') == 'AFFECTED' or recheck_gap)):
                        path = controller.run_dir / confirmed['assessment_file']
                        data = path.read_bytes()
                        if hashlib.sha256(data).hexdigest() != confirmed['assessment_sha256']:
                            raise RecoveryBlocked('backend impact changed after grounding')
                        backend_impact_seed = {'targets': confirmed['targets']}
                        if recheck_gap:
                            backend_impact_seed['unknown_recheck'] = {'gap': gap, 'assessment': json.loads(data)}
                            backend_impact_seed['location_gaps'] = result.get('location_gaps', [])
                            location_feedback = None
                        else:
                            backend_impact_seed['assessment'] = json.loads(data)
                            if feedback.get('coverage_blockers'):
                                backend_impact_seed['coverage_feedback'] = feedback['coverage_blockers']
                            scope_feedback = backend_scope_feedback(result, location_seed,
                                result.get('location_handoff', {}), pins)
                            if scope_feedback is not None:
                                location_feedback = None
                                backend_impact_seed['scope_feedback'] = scope_feedback
                    if backend_impact_seed is None and not requests:
                        challenge = focused_impact_challenge(result, location_seed, pins)
                        if challenge is not None:
                            location_feedback = None
                            backend_impact_seed = {'targets': pins, 'challenge': challenge}
                    if location_feedback is not None and controller.mapping_plan is not None:
                        # The grounded location can precede promotion of read dependencies.
                        # Replanning revalidates the edit plan against the pinned source.
                        previous_plan = controller.mapping_plan.data()
                        if previous_plan['targets'] == pins:
                            location_seed = location_payload(previous_plan['assessment'])
                    assessment_seed = None
                    revalidate_seed = seed_pending_proof = False
                    if (result.get('completion_blocked_by') != 'SCOPE_REJECTED'
                            and not requests and (result.get('coverage_blockers')
                            or result.get('completion_blocked_by') in
                               ('MIGRATION_SCOPE_UNRESOLVED', 'CAUSAL_EVIDENCE_UNRESOLVED'))
                            and controller.replan_assessment is not None
                            and len(json.dumps(controller.replan_assessment, ensure_ascii=False).encode())
                            <= MAX_REUSABLE_ASSESSMENT_BYTES):
                        assessment_seed = controller.replan_assessment
                        seed_pending_proof = result.get('completion_blocked_by') == 'CAUSAL_EVIDENCE_UNRESOLVED'
                    write_replan = (migration_restart is not None or (
                        (result.get('impact_decision') == 'AFFECTED'
                         or self.record['impact_analysis'].get('decision') == 'AFFECTED')
                        and not result.get('backend_conflicts') and not result.get('impact_challenge')
                        and result.get('replan_required') != 'IMPACT_RECHECK_REQUIRED'
                        and not (result.get('completion_blocked_by') or '').startswith(
                            ('BACKEND_EXCLUSION_', 'EXCLUSION_REVIEW_'))
                        and (result['status'] in ('MIGRATION_INCOMPLETE', 'VALIDATION_FAILED')
                             or result.get('replan_required') in (
                                 'MIGRATION_SCOPE_UNRESOLVED', 'LOCATION_SCOPE_UNRESOLVED',
                                 'BACKEND_SCOPE_CORRECTION_REQUIRED'))))
                    if number < self.max_rounds and not impact_only and not requests and write_replan:
                        budget = self.execution.snapshot()
                        limit = budget['limits']['candidate_turns']
                        used = budget['consumed'].get('candidate_turns', 0)
                        if used >= limit:
                            result = {**result, 'budget_interruption': {
                                'stage': 'REPLANNING', 'reason': 'CANDIDATE_TURNS_EXHAUSTED',
                                'candidate_turns': {'used': used, 'limit': limit, 'remaining': 0}}}
                            if result.get('impact_decision') == 'AFFECTED':
                                self.record['impact_decision'] = 'AFFECTED'
                            return self._finish(result)
                    if migration_restart:
                        location_feedback = None
                        location_seed = migration_restart['location']
                        backend_impact_seed = {'targets': migration_restart['plan']['targets'],
                                               'assessment': migration_restart['impact'],
                                               'coverage_feedback': result.get('coverage_blockers', [])[:8]}
                        plan = {'summary': 'Restart migration on the verified mapping without re-running analysis',
                                'migration_only': True, 'retained_projects': list(keys),
                                'mapping_plan_sha256': migration_restart['mapping_sha256']}
                        _write(self.run_dir / f'routing-plan-{number + 1}.json', plan)
                    elif requests:
                        expanded = list(dict.fromkeys(keys + [r['repository'] for r in requests]))
                        self._check_keys(expanded)
                        if expanded == keys:
                            return self._finish(result, blocked='EXPANSION_MADE_NO_PROGRESS')
                        plan = {'summary': 'Expansion justified by grounded source evidence', 'requests': requests}
                        keys = expanded
                    elif result.get('replan_required') or result['status'] in ('MIGRATION_INCOMPLETE', 'VALIDATION_FAILED'):
                        if number < self.max_rounds:
                            # Proof/mapping corrections retain admitted projects.
                            # Expansion is handled above only after check_scope
                            # has grounded an explicit repository request.
                            plan = {'summary': 'Reassess admitted projects using prior-round feedback',
                                    'retained_projects': list(keys),
                                    'reason': result.get('replan_required') or result['status']}
                            _write(self.run_dir / f'routing-plan-{number + 1}.json', plan)
                    else:
                        return self._finish(result)
                    self.record.update(status='REPLANNING', stage='REPLANNING')
                    self._save()
                if result.get('completion_blocked_by') == 'BACKEND_EXCLUSION_UNRESOLVED':
                    return self._finish(result)
                return self._finish(result, blocked='REPLANNING_BUDGET_EXHAUSTED')
        except RecoveryBlocked as exc:
            self.record.update(status='BLOCKED', impact_decision='UNKNOWN',
                               completion_blocked_by=getattr(exc, 'kind', 'EXECUTION_OR_RECOVERY_BARRIER'),
                               error={'type': type(exc).__name__, 'message': str(exc)})
        except RoutingUnresolved as exc:
            self.record.update(status='INCONCLUSIVE', impact_decision='UNKNOWN', completion_blocked_by='ROUTING_UNRESOLVED',
                               error={'type': type(exc).__name__, 'message': str(exc)})
        except BudgetExceeded as exc:
            reason = getattr(exc, 'kind', None) or str(exc)
            self.record.update(status='INCONCLUSIVE', completion_blocked_by='BUDGET_EXHAUSTED',
                               budget_interruption={'stage': self.record['stage'], 'reason': reason},
                               error={'type': type(exc).__name__, 'message': str(exc)})
            if isinstance(exc, InvestigationTimeExceeded) and controller is not None:
                for key in ('causal_evidence', 'scope_evidence', 'location_gaps', 'coverage_blockers',
                            'migration_scope_error', 'migration_scope_diagnostic', 'repair_obligation_review'):
                    if key in controller.record:
                        self.record[key] = controller.record[key]
        except KeyboardInterrupt as exc:
            self.record.update(status='CANCELLED', impact_decision='UNKNOWN',
                               completion_blocked_by='CANCELLED_BY_USER', error={'type': type(exc).__name__, 'message': str(exc)})
            if self.record['impact_analysis']['status'] == 'RUNNING':
                self.record['impact_analysis'] = {'status': 'INTERRUPTED', 'reason': 'CANCELLED_BY_USER'}
            if controller is not None:
                try:
                    controller._originals_unchanged()
                    self.record['cancellation_source_guard'] = 'PASS'
                except Exception as audit:
                    self.record['cancellation_source_guard'] = 'UNVERIFIED'
                    self.record['cancellation_guard_error'] = str(audit)
                controller.record.update(status='CANCELLED', impact_decision='UNKNOWN', completion_blocked_by='CANCELLED_BY_USER')
                controller._save()
        except Exception as exc:
            kind = getattr(exc, 'kind', None)
            if kind == 'TIMEOUT':
                self.record.update(budget_interruption={'stage': self.record['stage'], 'reason': 'MODEL_TIMEOUT'},
                                   completion_blocked_by='MODEL_TIMEOUT')
            error = {'type': type(exc).__name__, 'message': str(exc)[:2000]}
            if kind is not None:
                error['kind'] = kind
            self.record.update(status='FAILED', error=error)
        self._save()
        return self.record

    def _finish(self, result, blocked=None):
        preserve_impact = (self.record.get('impact_decision') == 'AFFECTED'
                           and self.record.get('repair_obligation_review', {}).get('status') == 'UNRESOLVED'
                           and not result.get('backend_conflicts')
                           and result.get('impact_decision') in (None, 'UNKNOWN', 'AFFECTED'))
        if not blocked and result.get('status') in ('PATCH_UNVERIFIED', 'VALIDATED', 'NOT_AFFECTED', 'ALREADY_FIXED'):
            for stale in ('completion_blocked_by', 'migration_scope_error', 'migration_scope_diagnostic',
                          'backend_scope_retry', 'location_gaps', 'scope_requests', 'coverage_blockers', 'error'):
                self.record.pop(stale, None)
        for key in ('status', 'impact_decision', 'patches', 'verification', 'joint_verification',
                    'compiler_repairs', 'quality_findings', 'compiler_repair_status',
                    'repository_statuses', 'android_module_build', 'patch_replay', 'source_guard', 'error',
                    'analysis_scope', 'inventory_status', 'completion_blocked_by', 'causal_evidence', 'model_read_boundary',
                    'retrieval_summary', 'discovery_status', 'scope_evidence', 'coverage_blockers', 'repair_obligation_review',
                    'budget_interruption', 'exclusion_reviews', 'migration_scope_error', 'migration_scope_diagnostic',
                    'backend_scope_retry', 'location_gaps', 'scope_requests',
                    'post_fix_review', 'post_fix_impact', 'candidate_bundle_sha256', 'test_obligations',
                    'build_environment', 'runtime_build_discovery', 'dependency_evidence_revalidation', 'pause_batch'):
            if key in result:
                self.record[key] = result[key]
        self.record['final_round_record'] = self.record['rounds'][-1]['record']
        self.record['selected_projects'] = self.record['rounds'][-1]['projects']
        if blocked:
            self.record.update(status='INCONCLUSIVE', impact_decision='UNKNOWN', completion_blocked_by=blocked)
            if blocked == 'REPLANNING_BUDGET_EXHAUSTED':
                self.record['budget_interruption'] = {'stage': 'REPLANNING', 'reason': blocked}
        elif self.record.get('budget_interruption') and not self.record.get('completion_blocked_by') and self.record['status'] not in (
                'VALIDATED', 'NEEDS_REVIEW', 'PATCH_UNVERIFIED', 'MIGRATION_INCOMPLETE'):
            self.record.update(status='INCONCLUSIVE', completion_blocked_by='BUDGET_EXHAUSTED')
        if self.record['impact_analysis']['status'] == 'CONFLICT':
            self.record.update(status='INCONCLUSIVE', completion_blocked_by='IMPACT_EVIDENCE_CONFLICT')
        if preserve_impact:
            self.record['impact_decision'] = 'AFFECTED'
        self._save()
        return self.record
