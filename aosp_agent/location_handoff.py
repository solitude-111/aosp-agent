"""Read-only location handoff for the verified-donor backport backend."""
from copy import deepcopy
import json
from pathlib import Path
import re
from subprocess import CalledProcessError

from .case import validate_relative_path
from .diff_prompts import ASSESSMENT_SCHEMA, EVIDENCE, LINE, STRING, TARGET, array, compact_location, enum, obj
from .discovery import RepositoryReadConstraintError
from .engine import AssessmentError
from .location_regions import donor_adds_callable, import_changes, normalize_java_target
from .mapping_plan import MappingEvidenceError, _ground_diff_excerpt, _shape
from .prompts import IMPACT_SCHEMA
from .scope_evidence import check_scope


REQUESTS = ASSESSMENT_SCHEMA['properties']['repository_requests']
LOCATION_SCHEMA = obj({
    'primary_repository': {'type': 'string'},
    'units': array(obj({'id': STRING, 'targets': array(TARGET), 'evidence': array(EVIDENCE),
                        'location_notes': STRING})),
    'new_files': ASSESSMENT_SCHEMA['properties']['new_files'],
    'repository_requests': REQUESTS,
})
EDIT_FIELDS = {
    'edits': array(obj({'unit_id': STRING, 'target_indices': {**array(LINE), 'minItems': 1}})),
    'repair_obligations': ASSESSMENT_SCHEMA['properties']['proof_groups']['items']['properties']['repair_obligations'],
    'repository_requests': REQUESTS,
    'location_gaps': array(STRING),
    'new_files': array(STRING),
    'flag_cleanup_support': array(obj({'unit_id': STRING, 'supports': array(STRING)})),
}
BACKEND_SCHEMA = obj({'impact': IMPACT_SCHEMA, **EDIT_FIELDS})
IMPACT_GAP_SCHEMA = obj({'proof_step_id': STRING, 'behavior_to_verify': STRING,
                         'evidence_needed': enum('pinned_source', 'runtime')})
IMPACT_GAP_SCHEMA['properties']['anchor_evidence_index'] = LINE
BACKEND_SCHEMA['properties']['impact_gap'] = IMPACT_GAP_SCHEMA
EDIT_SCHEMA = obj(EDIT_FIELDS)


def backend_report_schema(guarded_obligations, *, reused_impact=False, validate_selection=True):
    """Bind model-authored obligations to the controller's list for this run."""
    schema = deepcopy(EDIT_SCHEMA if reused_impact else BACKEND_SCHEMA)
    schema['properties']['target_absences'] = {**array(obj({
        'unit_id': STRING, 'target_indices': {**array(LINE), 'minItems': 1, 'maxItems': 8},
        'reason': STRING,
    })), 'maxItems': 8}
    allowed = list(dict.fromkeys(row['id'] for row in guarded_obligations))
    obligations = schema['properties']['repair_obligations']
    obligations['maxItems'] = len(allowed)
    if allowed:
        obligations['items']['properties']['id'] = enum(*allowed)
    if not validate_selection:
        # The grounded selection validator rejects this shape separately, so
        # an invalid edit list can be retried without losing accepted impact.
        schema['properties']['edits']['items']['properties']['target_indices'].pop('minItems')
    return schema


class BackendEditSelectionError(AssessmentError):
    """An invalid selection table does not itself invalidate grounded locations."""
    kind = 'BACKEND_EDIT_SELECTION_INVALID'

    def __init__(self, message, path):
        super().__init__(message)
        self.diagnostic = {'category': self.kind, 'path': path, 'message': message}


class BackendLocationGap(AssessmentError):
    def __init__(self, unit_id, targets):
        super().__init__('backend edit exceeds grounded location scope: ' + unit_id)
        self.gaps = [{'unit_id': unit_id, **{field: target[field] for field in
                     ('path', 'line_start', 'line_end', 'symbol')},
                     'error': 'The edit plan needs a location currently grounded for reading only.'}
                     for target in targets]


def backend_scope_feedback(record, location, handoff, targets):
    """Admit only a selection-only retry bound to the same checked location/pins."""
    from .assessment_repair import digest
    retry = record.get('backend_scope_retry')
    if (not isinstance(retry, dict) or retry.get('kind') != BackendEditSelectionError.kind
            or not location or handoff.get('status') != 'READY'
            or handoff.get('scope') == 'READ_ONLY_WITH_GAPS'
            or set(handoff.get('unmapped_units', [])) - set(retry.get('verified_no_edit_units', []))
            or handoff.get('targets') != targets or retry.get('targets') != targets
            or retry.get('location_digest') != digest(location)
            or record.get('location_gaps') or record.get('scope_requests')
            or record.get('backend_conflicts') or retry.get('report', {}).get('location_gaps')
            or retry.get('report', {}).get('repository_requests')):
        return None
    return {'diagnostic': retry['diagnostic'], 'previous_scope_report': retry['report']}


def affected_fault_units(impact, units):
    """Bind changed donor fault sites in the checked proof to migration coverage."""
    from .impact_proof import CausalityChecks

    evidence = impact['evidence']
    causal = impact.get('causal_chain') or {}
    anchor = [evidence[i - 1] for i in causal.get('donor_fault_evidence', [])]
    required = set()
    for unit in units:
        changed = CausalityChecks._changed_hunk_lines(unit, 'source_parent')
        if any(CausalityChecks._evidence_matches_hunk(entry, unit)
               and any(entry['line_start'] <= line <= entry['line_end'] for line in changed)
               for entry in anchor):
            required.add(unit['id'])
    return required


def focused_impact_challenge(record, location, targets):
    """Reuse a location only when the challenged units still have grounded anchors."""
    challenge = record.get('impact_challenge')
    handoff = record.get('location_handoff', {})
    if (not challenge
            or record.get('completion_blocked_by') not in ('BACKEND_EXCLUSION_CHALLENGED',
                                                           'BACKEND_EXCLUSION_UNRESOLVED')
            or record.get('replan_required') != 'IMPACT_RECHECK_REQUIRED'
            or not location or handoff.get('status') != 'READY'
            or handoff.get('scope') == 'READ_ONLY_WITH_GAPS' or handoff.get('targets') != targets
            or record.get('location_gaps') or record.get('scope_requests')):
        return None
    mapped = {unit['id'] for unit in location['units'] if unit['targets']}
    return challenge if all(item['id'] in mapped for item in challenge) else None


def _compact_impact_challenge(details):
    result = []
    for item in details:
        indices = list(dict.fromkeys(item['blocking_evidence'] + item['state_flow_evidence']))
        citations = [{k: entry[k] for k in ('origin', 'path', 'line_start', 'line_end')}
                     for entry in (item['evidence'][i - 1] for i in indices[:8])]
        result.append({'id': item['id'], 'operation': item['security_operation'][:600],
                       'dispute': item['blocking_analysis'][:1800], 'locations': citations,
                       'unresolved_assumptions': [a[:400] for a in item['unresolved_assumptions'][:6]]})
    return result


def _catalog_request_errors(controller, requests):
    catalog_projects = getattr(controller, 'catalog_projects', None)
    if catalog_projects is None:
        return []
    errors = []
    for index, req in enumerate(requests):
        repo = req['repository']
        if repo not in catalog_projects:
            message = (
                f"requested repository '{repo}' does not exist in the pinned target manifest catalogue; "
                'choose an existing project key from project-catalog.json, or leave repository_requests: [] '
                'and targets: [] when the donor artifact (such as a deleted .aconfig declaration) has no target counterpart'
            )
            errors.append({
                'path': f'/repository_requests/{index}/repository',
                'error': message,
                'diagnostic': {'category': 'SCOPE_REQUEST_INVALID',
                               'path': f'/repository_requests/{index}/repository', 'message': message},
            })
    return errors


def _check_catalog_requests(controller, requests):
    errors = _catalog_request_errors(controller, requests)
    if not errors:
        return
    error = AssessmentError(errors[0]['error'] if len(errors) == 1
                            else '; '.join(entry['error'] for entry in errors))
    error.diagnostic = errors[0]['diagnostic']
    raise error


def _qualify_unique_repo_paths(controller, raw):
    """Deterministically prepend `<repo.key>/` when an unprefixed path exists in one admitted repo."""
    if not isinstance(raw, dict):
        return raw
    repos = tuple(getattr(controller, 'repos', ()) or ())
    if not repos:
        return raw
    prefixes = tuple(repo.key + '/' for repo in repos)

    def qualify(path):
        if not isinstance(path, str) or any(path.startswith(prefix) for prefix in prefixes):
            return path
        try:
            normalized = validate_relative_path(path)
        except ValueError:
            return path
        owners = [repo for repo in repos if normalized in getattr(repo, 'files', ())]
        return f'{owners[0].key}/{normalized}' if len(owners) == 1 else path

    candidate = deepcopy(raw)
    for unit in candidate.get('units', ()):
        if not isinstance(unit, dict):
            continue
        for target in unit.get('targets', ()):
            if isinstance(target, dict) and 'path' in target:
                target['path'] = qualify(target['path'])
        for citation in unit.get('evidence', ()):
            if isinstance(citation, dict) and citation.get('origin') == 'target' and 'path' in citation:
                citation['path'] = qualify(citation['path'])
    for row in candidate.get('new_files', ()):
        if isinstance(row, dict) and 'anchor_path' in row:
            row['anchor_path'] = qualify(row['anchor_path'])
    return candidate


def _donor_path(citation, unit, paths, prefixes):
    """Only remove a target prefix for a unique, verified citation in this donor unit."""
    side = 'old_path' if citation['origin'] == 'patch_before' else 'new_path'
    original = citation['path']
    allowed = paths[unit.get('source_id'), side]
    if original in allowed:
        return
    choices = {original[len(prefix):] for prefix in prefixes
               if original.startswith(prefix) and original[len(prefix):] in allowed}
    if choices != {unit.get(side)}:
        return
    corrected = {**citation, 'path': unit[side]}
    try:
        _ground_diff_excerpt(unit, (), corrected)
    except AssessmentError:
        return
    citation.update(corrected)


def ground_locations(controller, raw, *, unassociated=None):
    raw = _qualify_unique_repo_paths(controller, raw)
    _shape(raw, LOCATION_SCHEMA)
    source = {unit['id']: unit for unit in controller.units}
    if len(raw['units']) != len(source) or {unit['id'] for unit in raw['units']} != set(source):
        raise AssessmentError('location response must account for every donor unit exactly once')
    paths = {}
    prefixes = tuple(repo.key + '/' for repo in getattr(controller, 'repos', ()))
    for donor in source.values():
        for side in ('old_path', 'new_path'):
            paths.setdefault((donor.get('source_id'), side), set()).add(donor.get(side))
    units, excluded, source_corrections = [], set(), []
    for unit_index, unit in enumerate(raw['units']):
        mapped_paths = {target['path'] for target in unit['targets']}
        evidence = []
        for index, citation in enumerate(unit['evidence']):
            if citation['origin'] in ('patch_before', 'patch_after'):
                original = citation['path']
                _donor_path(citation, source[unit['id']], paths, prefixes)
                if citation['path'] != original:
                    source_corrections.append({'unit_id': unit['id'], 'evidence_index': index,
                                               'requested': original, 'grounded': citation['path']})
            if citation['origin'] == 'target' and citation['path'] not in mapped_paths:
                excluded.add((unit_index, index))
                if unassociated is not None:
                    unassociated.append({
                        'unit_id': unit['id'], 'evidence_index': index,
                        'reason': 'TARGET_PATH_NOT_MAPPED',
                        **{key: citation[key] for key in ('path', 'line_start', 'line_end')},
                    })
                continue
            evidence.append(citation)
        units.append({**unit, 'targets': [dict(target) for target in unit['targets']], 'evidence': evidence})
    # Keep citation indices in validation feedback tied to the model response.
    validation = {**raw, 'units': [{**unit, 'evidence': original['evidence']}
                                   for unit, original in zip(units, raw['units'])]}
    import_units, donor_members, donor_sources = {}, {}, {}

    def normalize_target(unit, target, lines, java_sources):
        read_context = target['action'] == 'read_dependency' and target['relationship'] in (
            'dependency', 'test', 'data_or_configuration')
        if target['path'].endswith('.java') and not read_context:
            ident = unit['id']
            if ident not in import_units:
                donor = source[ident]
                import_units[ident] = donor['supported'] and import_changes(donor['patch']) is not None
            def adds_callable():
                if ident not in donor_members:
                    donor_members[ident] = donor_adds_callable(controller, source[ident], donor_sources)
                return donor_members[ident]
            normalize_java_target(unit, target, lines, java_sources, import_units[ident], adds_callable)

    batched_errors = []
    try:
        corrections = controller.mapper._check_all_evidence(
            validation, source, excluded_unit_evidence=excluded,
            normalize_target=normalize_target, correct_nearby='same_target')
    except MappingEvidenceError as exc:
        batched_errors.extend(exc.errors)
    catalog_errors = _catalog_request_errors(controller, raw['repository_requests'])
    batched_errors.extend({'path': entry['path'], 'error': entry['error']} for entry in catalog_errors)
    scope = None
    try:
        scope = check_scope(controller, {'repository_requests': raw['repository_requests']})
    except AssessmentError as exc:
        if not batched_errors:
            raise
        batched_errors.append({'path': '/repository_requests', 'error': str(exc)})
    if batched_errors:
        if len(catalog_errors) == 1 and len(batched_errors) == 1:
            error = AssessmentError(catalog_errors[0]['error'])
            error.diagnostic = catalog_errors[0]['diagnostic']
            raise error
        if len(catalog_errors) == len(batched_errors):
            error = AssessmentError('; '.join(entry['error'] for entry in catalog_errors))
            error.diagnostic = catalog_errors[0]['diagnostic']
            raise error
        raise MappingEvidenceError(batched_errors[:32])
    anchors, writable = set(), set()
    for unit in units:
        for target in unit['targets']:
            repo, _ = controller._owner(target['path'])
            anchors.add(repo.key)
            if target['action'] == 'edit':
                if not source[unit['id']]['supported']:
                    raise AssessmentError('unsupported donor unit cannot propose edits: ' + unit['id'])
                writable.add(target['path'])
    primary = raw['primary_repository']
    if (anchors and primary not in anchors) or (not anchors and primary):
        raise AssessmentError('primary_repository must own a grounded target anchor')
    owners = {controller._owner(path)[0].key for path in writable}
    if len(owners) == 1 and primary not in owners:
        raise AssessmentError('primary_repository must own the candidate edits')
    from .engine import _is_test_or_fixture_path
    additions, kept_new_files = set(), []
    for row in raw['new_files']:
        repo, path = controller._owner(row['path'])
        anchor_repo, _ = controller._owner(row['anchor_path'])
        if (anchor_repo.key != repo.key or row['anchor_path'] not in writable
                or path in repo.files or row['path'] in additions):
            if _is_test_or_fixture_path(path):
                controller.record.setdefault('dropped_unanchored_test_files', []).append(row['path'])
                continue
            raise AssessmentError('new file requires a unique absent path and a grounded edit anchor in the same repository')
        additions.add(row['path'])
        kept_new_files.append(row)
    if (corrections or source_corrections) and hasattr(controller, 'record'):
        controller.record['location_corrections'] = {'target': corrections, 'source': source_corrections}
    return {**raw, 'new_files': kept_new_files,
            'units': [{**unit, 'status': 'LOCATED' if unit['targets'] else 'UNLOCATED'} for unit in units],
            'writable_paths': sorted(writable | additions), 'write_projects': sorted(owners),
            'scope_requests': scope.get('requests', [])}


def _read_only_locations(controller, raw, errors):
    """Recover checked anchors after a local mapping failure, with no edit scope."""
    rejected_targets, rejected_evidence = set(), set()
    for entry in errors:
        parts = entry['path'].split('/')
        if len(parts) != 5 or parts[1] != 'units':
            return None
        unit_index, index = int(parts[2]), int(parts[4])
        if parts[3] == 'targets':
            rejected_targets.add((unit_index, index))
        elif parts[3] == 'evidence':
            rejected_evidence.add((unit_index, index))
        else:
            return None
    units, owners = [], set()
    for i, unit in enumerate(raw['units']):
        evidence = [e for j, e in enumerate(unit['evidence']) if (i, j) not in rejected_evidence]
        targets = [{**t, 'action': 'read_dependency'} for j, t in enumerate(unit['targets'])
                   if (i, j) not in rejected_targets and any(
                       e['origin'] == 'target' and e['path'] == t['path']
                       and t['line_start'] <= e['line_start'] <= e['line_end'] <= t['line_end']
                       for e in evidence)]
        owners.update(controller._owner(t['path'])[0].key for t in targets)
        notes = [e['error'] for e in errors if e['path'].startswith(f'/units/{i}/')]
        units.append({**unit, 'targets': targets, 'evidence': evidence,
                      'location_notes': ' '.join([unit['location_notes'], *notes])})
    if not owners:
        return None
    primary = raw['primary_repository']
    return ground_locations(controller, {**raw, 'units': units, 'new_files': [],
                                         'primary_repository': primary if primary in owners else min(owners)})


def _merge_seeded_units(controller, raw):
    """Fill omitted unchanged donor units from location_seed during gap rechecks."""
    prior = controller.location_seed
    if not prior or not isinstance(raw, dict) or not isinstance(raw.get('units'), list):
        return raw
    expected_ids = [unit['id'] for unit in controller.units]
    expected_set = set(expected_ids)
    submitted = [unit.get('id') for unit in raw['units'] if isinstance(unit, dict)]
    if (len(submitted) != len(raw['units']) or len(set(submitted)) != len(submitted)
            or not set(submitted) < expected_set):
        return raw
    prior_by_id = {unit['id']: deepcopy(unit) for unit in prior.get('units', [])}
    submitted_by_id = {unit['id']: unit for unit in raw['units']}
    if not expected_set <= (submitted_by_id.keys() | prior_by_id.keys()):
        return raw
    merged_units = [submitted_by_id[uid] if uid in submitted_by_id else prior_by_id[uid]
                    for uid in expected_ids]
    primary = raw.get('primary_repository') or prior.get('primary_repository', '')
    return {**raw, 'primary_repository': primary, 'units': merged_units}


def _anchor_key(target):
    return tuple(target[field] for field in ('path', 'line_start', 'line_end', 'symbol'))


def _mixed_scope_peers(blockers):
    peers = {}
    for row in blockers:
        if row.get('kind') == 'MIXED_UNIT_SCOPE_GAP':
            peers.setdefault(row['unit_id'], set()).update(_anchor_key(target)
                                                          for target in row['covered_peer_regions'])
    return peers


def _retain_confirmed_edits(controller, raw):
    """Keep prior grounded candidate edit locations on unchanged pins across replans."""
    seed = controller.backend_impact_seed or {}
    targets = {repo.key: repo.head for repo in controller.repos}
    prior = controller.location_seed
    same_targets = (seed.get('targets') == targets if seed.get('targets') else
                    controller.location_feedback is not None)
    if (not prior or not same_targets
            or raw['repository_requests'] or raw['primary_repository'] != prior['primary_repository']):
        return raw, []
    old_units = {unit['id']: unit for unit in prior['units']}
    peers = _mixed_scope_peers((controller.location_feedback or {}).get('coverage_blockers', []))
    units, retained = [], []
    for unit in raw['units']:
        previous = old_units.get(unit['id'])
        if previous is None:
            units.append(unit)
            continue
        protected = peers.get(unit['id'], set())
        edits = [target for target in previous['targets'] if target['action'] == 'edit']
        if protected:
            edits = [target for target in edits if _anchor_key(target) in protected]
        elif any(target['action'] == 'edit' for target in unit['targets']):
            edits = []
        if not edits:
            units.append(unit)
            continue
        old_keys = {_anchor_key(target) for target in edits}
        evidence = list(unit['evidence'])
        for citation in previous['evidence']:
            if (citation['origin'] == 'target' and citation not in evidence
                    and any(citation['path'] == target['path']
                            and target['line_start'] <= citation['line_start'] <= citation['line_end'] <= target['line_end']
                            for target in edits)):
                evidence.append(citation)
        units.append({**unit, 'evidence': evidence,
                      'targets': edits + [target for target in unit['targets'] if _anchor_key(target) not in old_keys]})
        retained.append(unit['id'])
    return {**raw, 'units': units}, retained


def _locally_reground_donor_sites(controller, seed, feedback):
    """Reuse same-pin same-declaration range corrections with exact citations."""
    impact_seed = controller.backend_impact_seed or {}
    pins = {repo.key: repo.head for repo in controller.repos}
    if (impact_seed.get('targets') != pins or not impact_seed.get('assessment')
            or feedback.get('scope_requests') or feedback.get('location_gaps')):
        return None
    blockers = feedback.get('coverage_blockers', [])
    gaps = [row for row in blockers if row.get('kind') == 'PINNED_DONOR_SITE_SCOPE_GAP']
    if not gaps:
        return None
    unit_ids = {row['unit_id'] for row in gaps}
    if any(row.get('unit_id') not in unit_ids | {None} for row in blockers):
        return None
    raw = deepcopy(seed)
    units = {row['id']: row for row in raw['units']}
    expansions, files = {}, {}
    try:
        for gap in gaps:
            ident, path, symbol = (gap[k] for k in ('unit_id', 'path', 'symbol'))
            low, high = gap['previous_range']
            start, end = gap['line_start'], gap['line_end']
            indices = [i for i, target in enumerate(units[ident]['targets'])
                       if target['action'] == 'edit' and _anchor_key(target) == (path, low, high, symbol)]
            if (len(indices) != 1 or not max(1, low - 5) <= start <= low <= high <= end <= high + 5
                    or end - start >= 120 or (start, end) == (low, high)):
                return None
            if path not in files:
                repo, relative = controller._owner(path)
                files[path] = repo.read(relative).splitlines()
            lines = files[path]
            if end > len(lines) or gap['excerpt'] != '\n'.join(lines[start - 1:end]):
                return None
            slot = ident, indices[0]
            first, last = expansions.get(slot, (low, high))
            expansions[slot] = min(first, start), max(last, end)
            citation = {'origin': 'target', 'path': path, 'line_start': start, 'line_end': end,
                        'excerpt': gap['excerpt'], 'claim': 'Exact pinned source at the bounded donor site.'}
            if citation not in units[ident]['evidence']:
                units[ident]['evidence'].append(citation)
        for (ident, index), (start, end) in expansions.items():
            if end - start >= 120:
                return None
            units[ident]['targets'][index].update(line_start=start, line_end=end)
        grounded = ground_locations(controller, raw)
        actual = {row['id']: row for row in grounded['units']}
        if any(_anchor_key(actual[ident]['targets'][index]) != _anchor_key(units[ident]['targets'][index])
               for ident, index in expansions):
            return None
    except (AssessmentError, RepositoryReadConstraintError, CalledProcessError, KeyError):
        return None
    controller.record['locally_regrounded_units'] = sorted(unit_ids)
    return grounded


def _gap_row(gap, units):
    """Attach a known unit ID without guessing at ambiguous free text."""
    row = gap if isinstance(gap, dict) else {'error': gap}
    if row.get('unit_id'):
        return row
    match = re.match(r'^/units/(\d{1,8})(?:/|$)', str(row.get('path') or ''))
    if match and int(match[1]) < len(units):
        return {**row, 'unit_id': units[int(match[1])]['id']}
    ids = set(re.findall(r'\b(?:s\d+[:-])?f\d+-h\d+\b', str(row.get('error', ''))))
    if len(ids) == 1 and ids <= {u['id'] for u in units}:
        return {**row, 'unit_id': ids.pop()}
    return row


def _citation_hints(controller, raw, errors):
    """Number source spans and proposed target anchors only for the disputed units."""
    sources = {row['id']: row for row in controller.units}
    requested = {row.get('unit_id') for row in errors}
    hints, budget = [], 6000
    for unit in raw['units']:
        ident = unit['id']
        if ident not in requested or ident not in sources:
            continue
        source = sources[ident]
        refs = {}
        for side, field in (('before', 'old_path'), ('after', 'new_path')):
            numbers = source.get(side) or {}
            if numbers:
                refs['patch_' + side] = [source[field], min(numbers), max(numbers)]
        for index, target in enumerate(unit['targets'][:6]):
            refs[f'target/{index}'] = [target[k] for k in ('path', 'line_start', 'line_end', 'symbol')]
        hint = json.dumps({ident: refs}, ensure_ascii=False)
        budget -= len(hint.encode())
        if budget < 0:
            break
        hints.append(hint)
    if not hints:
        return ''
    return ('\nDisputed units only. Reference spans [path, first, last, optional symbol]. '
            'Source spans use diff line numbers. Target indices are zero-based proposals, '
            'not evidence. Verify excerpts in the pinned source and return actual paths.\n'
            + '\n'.join(hints))


def _focus_units(seed, feedback):
    """Foreground disputed units and their immediate shared target anchors only."""
    units = seed['units']
    gaps = [row for key in ('location_gaps', 'coverage_blockers', 'scope_requests')
            for row in feedback.get(key, ())]
    if not gaps and feedback.get('migration_scope_error'):
        gaps = [feedback['migration_scope_error']]
    ids = {_gap_row(gap, units).get('unit_id') for gap in gaps}
    if not ids or not ids <= {unit['id'] for unit in units}:
        return set()
    anchors = {(t['path'], t['symbol']) for unit in units if unit['id'] in ids
               for t in unit['targets']}
    return ids | {u['id'] for u in units if any(
        (t['path'], t['symbol']) in anchors for t in u['targets'])}


def locate(controller, inventory, location, max_attempts):
    from .assessment_repair import REPAIR_SCHEMA, apply_repair, repair_prompt
    from .diff_engine import _write
    from .prompt_context import context_sections
    from .retrieval import ACTIVE_BUDGET
    from .sdk_runtime import CodexRuntimeError

    admitted_repos = sorted(repo.key for repo in getattr(controller, 'repos', ()))
    feedback = controller.location_feedback
    seed = controller.location_seed
    if seed and not feedback:
        grounded = ground_locations(controller, seed)
        impact_seed = controller.backend_impact_seed or {}
        if (impact_seed.get('unknown_recheck') and impact_seed.get('location_gaps')
                and impact_seed['targets'] == {repo.key: repo.head for repo in controller.repos}):
            controller.record['location_gaps'] = impact_seed['location_gaps']
        save_location(controller, grounded)
        controller.record['location_reused'] = True
        return grounded
    if seed and feedback:
        grounded = _locally_reground_donor_sites(controller, seed, feedback)
        if grounded is not None:
            save_location(controller, grounded)
            return grounded
    prompt = ('''Locate target code on the pinned commits. Work read-only.
Return every donor unit ID once unless a focused recheck below allows reusing prior rows.
Map its counterpart, callers and dependencies to exact
repository-prefixed paths and line ranges with short pinned target excerpts inside each range.
Prefix every target and target evidence path with one of the admitted repository keys listed below
(<repository-key>/<relative-path>). For patch_before and patch_after cite the original donor
old_path and new_path respectively, using the unit's diff line numbers without a target prefix.
Put evidence inside units only. For macros, constants, data declarations, generated patch
headers and configuration use relationship=data_or_configuration, not same_function. For a
real callable give its pinned declaration and evidence inside the same mapping.
Use names observed in the target. When the donor API is missing, look for the older operation,
its entrypoint or caller. Do not invent a matching declaration. Mark possible edits as edit
and other evidence as read_dependency. For a needed new helper, quote the boundary between
adjacent members of the actual target class and separately map affected callers. This is a
candidate scope for a later backend, not a required edit. In a hunk with both additions and
checks, map new members separately from existing methods. Give absent-behavior checks a
read_dependency anchor with pinned evidence about the older receiver or caller.
For imports, fields, tests and
configuration map the actual region. Cite target files only when they are mapped in the same
unit. For a required dependency, map its region as read_dependency and cite the pinned lines.
Choose the investigation that matches the donor change. For Binder or AIDL, trace the target
declaration, implementation and callers whose arguments, defaults or identity determine behavior.
For shared state, identify the owning object and follow its updates, the decision that reads it,
and relevant reset or release paths. For flags or configuration, inspect the target consumer and
its default behavior. Map each method separately. Name an existing Java field as ClassName.fieldName.
Report unmapped units with empty targets and a specific
location_notes. Use the write project's key as primary_repository, or a grounded read project
when no edit is known. Leave it empty when no anchor exists. Request a missing project only
with evidence from loaded pinned source or the supplied donor diff. Never guess unverified module,
split, or APEX repository names in repository_requests (especially Android 14+ .aconfig paths or
packages/modules/* projects that did not exist in older target baselines): only request a project
if its exact key exists in the pinned target manifest catalogue; otherwise map targets: [],
leave repository_requests: [], and explain the absence in location_notes. Search bounded paths first.
Do not judge affectedness, prove a vulnerability chain, or edit files.
'''
              + '\nAdmitted repositories: ' + json.dumps(admitted_repos, ensure_ascii=False)
              + '\nInventory: ' + json.dumps(inventory, ensure_ascii=False))
    if feedback:
        prompt += (
            '\nRecheck only these gaps; preserve still-valid locations. '
            'Any target region reported in location_gaps, migration_scope_error, or coverage_blockers '
            'as requiring target code modifications (including callers, dispatchers, headers, hook tables, '
            'or state declarations outside the donor file) MUST be mapped with action: "edit", NOT "read_dependency". '
            'When a mixed-unit blocker asks to check absence, keep the covered regions and map the '
            'disputed behavior as read_dependency only if the pinned source supports that conclusion:\n'
            + json.dumps(feedback, ensure_ascii=False)
        )
    hints = compact_location(location)
    if seed and feedback:
        open_ids = _focus_units(seed, feedback)
        if open_ids:
            sections = [('Location discovery summary', {k: v for k, v in hints.items() if k != 'units'}),
                        ('Previous location metadata', {k: v for k, v in seed.items() if k != 'units'})]
            focus = set()
            for label, rows in (('Donor hunk', controller.units), ('Location hints', hints['units']),
                                ('Previous grounded location', seed['units'])):
                for row in rows:
                    title = label + ' ' + row['id']
                    sections.append((title, row['patch'] if label == 'Donor hunk' else row))
                    if row['id'] in open_ids:
                        focus.add(title)
            if focus:
                controller.record['location_focus_units'] = sorted(open_ids)
                prompt += ('\nRecheck the following units and any necessary direct dependencies: '
                           + json.dumps(sorted(open_ids))
                           + '\nUse the prior locations as anchors. Reuse applicable citations and verify any changed '
                           'repository pins. Return the units that need updating, including any newly identified '
                           'dependencies. The controller carries forward omitted units from the prior location.\n'
                           + context_sections(controller.run_dir, 'location-recheck-context', sections,
                                              focus=focus, prefer_index=True))
                hints = None
    if hints is not None:
        prompt += ('\nLocation hints: ' + json.dumps(hints, ensure_ascii=False)
                   + '\nDonor diff:\n' + controller.diff)
        if seed:
            prompt += '\nPrevious grounded locations to preserve: ' + json.dumps(seed, ensure_ascii=False)
    prompt += controller._donor_tools_context()
    controller.record.update(stage='LOCATION', location_handoff={'status': 'RUNNING'})
    controller._save()
    raw, errors = None, []
    with controller._runtime('location-handoff') as runtime:
        getattr(runtime, "runtime", runtime).defer_schema_errors = True
        runtime.start(controller.run_dir, 'Resolve source locations. Read pinned objects only.')
        from .execution_budget import ACTIVE_EXECUTION
        execution = ACTIVE_EXECUTION.get()
        limit = execution.phase_limit('location_attempts', max_attempts) if execution else min(max_attempts, 2)
        for attempt in range(1, limit + 1):
            unassociated = []
            try:
                if raw is None:
                    raw = _qualify_unique_repo_paths(
                        controller,
                        _merge_seeded_units(controller, controller._turn(runtime, prompt, LOCATION_SCHEMA, read_only=True)),
                    )
                else:
                    if execution is not None:
                        execution.charge('report_corrections', phase='LOCATION')
                    correction = controller._turn(runtime, prompt, REPAIR_SCHEMA, read_only=True)
                    _write(controller.run_dir / f'location-repair-{attempt}.json', correction)
                    repaired = apply_repair(raw, correction, schema=LOCATION_SCHEMA)
                    raw = _qualify_unique_repo_paths(controller, _merge_seeded_units(controller, repaired))
                    _shape(raw, LOCATION_SCHEMA)
                errors = []
                _write(controller.run_dir / f'location-attempt-{attempt}.json', raw)
                grounded = ground_locations(controller, raw, unassociated=unassociated)
                revised, retained = _retain_confirmed_edits(controller, raw)
                if retained:
                    grounded = ground_locations(controller, revised)
                    controller.record['retained_location_units'] = retained
            except AssessmentError as exc:
                grounded = None
                controller.record.setdefault('location_rejections', []).append(str(exc))
                if isinstance(exc, MappingEvidenceError):
                    errors = [_gap_row(row, raw['units']) for row in exc.errors]
                if raw is not None:
                    detail = (errors if isinstance(exc, MappingEvidenceError)
                              else getattr(exc, 'diagnostic', str(exc)))
                    prompt = repair_prompt(raw, detail, schema=LOCATION_SCHEMA)
                    if isinstance(exc, MappingEvidenceError):
                        prompt += _citation_hints(controller, raw, errors)
                if execution is not None and execution.repeated_error('LOCATION', type(exc).__name__,
                        errors or [str(exc)]):
                    controller.record['completion_blocked_by'] = 'REPEATED_ERROR_NO_PROGRESS'
                    controller._save()
                    break
            except CodexRuntimeError as exc:
                diagnostic = exc.details.get('output_diagnostic') or {}
                if exc.kind != 'INVALID_OUTPUT' or (raw is None and diagnostic.get('category') != 'REPORT_SCHEMA'):
                    raise
                controller._audit()
                controller.record.setdefault('location_rejections', []).append(str(exc)[:1000])
                if attempt == limit:
                    break
                if raw is not None:
                    # A malformed correction does not replace the last checked report.
                    prompt = repair_prompt(raw, {'rejection': diagnostic, 'pending': errors}, schema=LOCATION_SCHEMA)
                    continue
                parsed = exc.details.get('parsed_output')
                if isinstance(parsed, dict) and parsed.keys() <= LOCATION_SCHEMA['properties'].keys():
                    raw = parsed
                    prompt = repair_prompt(raw, diagnostic, schema=LOCATION_SCHEMA)
                    prompt += '\nFor a missing nested field, replace its existing parent entry and preserve sibling fields.'
                elif attempt == 1:
                    if execution is not None:
                        execution.charge('report_corrections', phase='LOCATION')
                    prompt += '\nCorrect the previous location report using the original schema: ' + json.dumps(diagnostic)
                else:
                    break
                continue
            if unassociated:
                controller.record.setdefault('location_unassociated_evidence', []).extend(
                    {**entry, 'attempt': attempt} for entry in unassociated)
            if grounded is not None:
                save_location(controller, grounded)
                return grounded
            controller._save()
    if errors:
        try:
            partial = _read_only_locations(controller, raw, errors)
        except AssessmentError:
            partial = None
        if partial is not None:
            controller.record['location_gaps'] = errors
            save_location(controller, partial)
            return partial
    controller.record['location_handoff'] = {'status': 'UNRESOLVED', 'reason': 'LOCATION_EVIDENCE_REJECTED'}
    return None


def location_payload(grounded):
    """Serialize a checked location or edit plan as a reusable location report."""
    raw = {key: grounded[key] for key in LOCATION_SCHEMA['properties']}
    unit_fields = LOCATION_SCHEMA['properties']['units']['items']['properties']
    raw['units'] = [{**{key: unit[key] for key in unit_fields},
                     'targets': [{key: target[key] for key in TARGET['properties']} for target in unit['targets']]}
                    for unit in raw['units']]
    return raw


def save_location(controller, grounded):
    from .diff_engine import _write
    raw = location_payload(grounded)
    path = controller.run_dir / 'grounded-location.json'
    _write(path, raw)
    controller._protect(path)
    controller.record['location_handoff'] = {
        'status': 'READY' if raw['primary_repository'] else 'UNRESOLVED',
        'file': path.name, 'sha256': controller.protected[path],
        **({'scope': 'READ_ONLY_WITH_GAPS'} if controller.record.get('location_gaps') else {}),
        'primary_repository': raw['primary_repository'],
        'targets': {repo.key: repo.head for repo in controller.repos},
        'unmapped_units': [row['id'] for row in raw['units'] if not row['targets']]}
    controller.grounded_location = raw
    from .execution_budget import ACTIVE_EXECUTION
    execution = ACTIVE_EXECUTION.get()
    if execution is not None:
        # These citations have passed _check_all_evidence against fixed blobs;
        # neither model notes nor changed report wording grant extra time.
        execution.record_progress('LOCATION', [
            {'targets': controller.record['location_handoff']['targets'],
             'unit': unit['id'], 'citation': {key: citation[key] for key in
                 ('origin', 'path', 'line_start', 'line_end', 'excerpt') if key in citation}}
            for unit in grounded['units'] for citation in unit['evidence']])


def _coalesce_duplicate_edits(location, response):
    """Merge harmless duplicate unit_id rows or repeated valid indices before select_edits."""
    known = {row['id']: len(row['targets']) for row in location.get('units', [])}
    edits = response.get('edits')
    if not isinstance(edits, list) or not edits:
        return response
    for row in edits:
        ident = row.get('unit_id')
        indices = row.get('target_indices')
        if (ident not in known or not isinstance(indices, list) or not indices
                or any(type(v) is not int or v < 1 or v > known[ident] for v in indices)):
            return response
    merged = {}
    for row in edits:
        bucket = merged.setdefault(row['unit_id'], [])
        for idx in row['target_indices']:
            if idx not in bucket:
                bucket.append(idx)
    if len(merged) == len(edits) and all(len(merged[r['unit_id']]) == len(r['target_indices']) for r in edits):
        return response
    return {**response, 'edits': [{'unit_id': uid, 'target_indices': idxs} for uid, idxs in merged.items()]}


def _promote_selected_reads(controller, location, response, primary):
    """Promote grounded read_dependency targets in the primary repository directly to edit."""
    edits = response.get('edits')
    if not isinstance(edits, list) or not edits:
        return location
    source = {unit['id']: unit for unit in controller.units}
    units_by_id = {row['id']: row for row in location.get('units', [])}
    needs_copy = False
    for row in edits:
        ident, indices = row.get('unit_id'), row.get('target_indices')
        if ident not in units_by_id or not isinstance(indices, list):
            continue
        if not source.get(ident, {}).get('supported', False):
            continue
        targets = units_by_id[ident]['targets']
        for idx in indices:
            if type(idx) is int and 1 <= idx <= len(targets) and targets[idx - 1]['action'] == 'read_dependency':
                needs_copy = True
                break
    if not needs_copy:
        return location
    promoted = deepcopy(location)
    p_units = {row['id']: row for row in promoted['units']}
    java_sources, import_units, donor_members, donor_sources = {}, {}, {}, {}
    existing_owners = {
        controller._owner(t['path'])[0].key
        for u in promoted['units']
        for t in u['targets']
        if t['action'] == 'edit'
    }
    promoted_targets = []
    for row in edits:
        ident, indices = row.get('unit_id'), row.get('target_indices')
        if ident not in p_units or not isinstance(indices, list) or not source.get(ident, {}).get('supported', False):
            continue
        unit = p_units[ident]
        for idx in indices:
            if type(idx) is not int or not 1 <= idx <= len(unit['targets']):
                continue
            target = unit['targets'][idx - 1]
            if target['action'] != 'read_dependency':
                continue
            repo, rel = controller._owner(target['path'])
            if repo.key != primary and primary not in existing_owners:
                continue
            candidate_target = {**target, 'action': 'edit'}
            if candidate_target['path'].endswith('.java'):
                try:
                    lines = repo.read(rel).splitlines()
                    if ident not in import_units:
                        donor = source[ident]
                        import_units[ident] = donor['supported'] and import_changes(donor['patch']) is not None
                    def adds_callable(_id=ident):
                        if _id not in donor_members:
                            donor_members[_id] = donor_adds_callable(controller, source[_id], donor_sources)
                        return donor_members[_id]
                    normalize_java_target(unit, candidate_target, lines, java_sources,
                                          import_units[ident], adds_callable)
                except (AssessmentError, RepositoryReadConstraintError):
                    continue
            unit['targets'][idx - 1] = candidate_target
            existing_owners.add(repo.key)
            promoted_targets.append({'unit_id': ident, 'path': candidate_target['path'],
                                     'line_start': candidate_target['line_start'],
                                     'line_end': candidate_target['line_end']})
    if promoted_targets:
        controller.record.setdefault('promoted_read_targets', []).extend(promoted_targets)
    return promoted


def _test_location_obligations(controller, child, required, edit_ids, absences):
    """Identify independent test obligations from bounded, pinned donor definitions."""
    from .artifact_roles import donor_test_definition
    from .engine import _is_test_or_fixture_path

    donor = getattr(controller, 'donor', {})
    if donor.get('status') != 'VERIFIED' or getattr(controller, 'source_sequence', None):
        return {}
    cache, obligations = {}, {}
    for unit in controller.units:
        ident = unit['id']
        path = unit.get('new_path') or unit.get('old_path') or ''
        if (ident in required or not unit.get('supported') or not path.endswith(('.java', '.kt'))
                or not _is_test_or_fixture_path(path)):
            continue
        revisions = [(donor[side], unit[field]) for side, field in
                     (('source_parent', 'old_path'), ('source_commit', 'new_path')) if unit.get(field)]
        for revision, source_path in revisions:
            key = revision, source_path
            if key not in cache and len(cache) < 12:
                text = child._read_donor_java(revision, source_path)
                cache[key] = text is not None and donor_test_definition(source_path, text)
        if not all(cache.get(key) for key in revisions):
            continue
        revision = revisions[-1][0]
        status = ('EDIT_SELECTED' if ident in edit_ids else
                  'SKIPPED_NO_COUNTERPART' if absences.get(ident, {}).get('whole_unit') else 'UNCOVERED')
        obligations[ident] = {'path': path, 'source_revision': revision, 'status': status,
                              'basis': 'pinned_test_definition'}
    return obligations


def _partition_location_gaps(controller, gaps, required, test_ids=()):
    """Separate test and auxiliary notes without classifying tests from their names."""
    if not gaps:
        return [], []
    units_by_id = {u['id']: u for u in controller.units}
    aux_ids, aux_names, prod_names = set(), set(), set()
    for uid, unit in units_by_id.items():
        donor_path = unit.get('new_path') or unit.get('old_path') or ''
        is_aux = (uid not in required and (
            not unit.get('supported', True)
            or donor_path.endswith('.aconfig')
            or uid in test_ids
        ))
        name = Path(donor_path).name if donor_path else ''
        if is_aux:
            aux_ids.add(uid)
            if name:
                aux_names.add(name)
        elif name:
            prod_names.add(name)
    blocking, auxiliary = [], []
    unit_id_re = re.compile(r'\b(?:s\d+[:-])?f\d{3}-h\d{3}\b')
    for gap in gaps:
        text = gap if isinstance(gap, str) else json.dumps(gap, ensure_ascii=False)
        cited = set(unit_id_re.findall(text))
        if cited:
            if cited <= aux_ids:
                auxiliary.append(gap)
                continue
            blocking.append(gap)
            continue
        if (aux_names and any(name in text for name in aux_names)
                and not any(name in text for name in prod_names)):
            auxiliary.append(gap)
        else:
            blocking.append(gap)
    return blocking, auxiliary


def select_edits(location, response):
    """Restrict the location ceiling to the backend's selected grounded regions."""
    assessment = deepcopy(location)
    units = {row['id']: row for row in assessment['units']}
    selected = {}
    for row_index, row in enumerate(response['edits']):
        ident, indices = row['unit_id'], row['target_indices']
        pointer = f'/edits/{row_index}'
        if ident in selected or ident not in units:
            raise BackendEditSelectionError('edits require unique grounded unit IDs', pointer + '/unit_id')
        if not indices:
            raise BackendEditSelectionError(
                f'edits require nonempty target indices for {ident}; omit the entry if no write is needed',
                pointer + '/target_indices')
        targets = units[ident]['targets']
        for index, value in enumerate(indices):
            if type(value) is not int or value < 1 or value > len(targets):
                raise BackendEditSelectionError('backend edit index is outside grounded targets: ' + ident,
                                                pointer + f'/target_indices/{index}')
        if len(indices) != len(set(indices)):
            raise BackendEditSelectionError('duplicate backend edit index: ' + ident, pointer + '/target_indices')
        read_targets = [targets[i - 1] for i in indices if targets[i - 1]['action'] != 'edit']
        if read_targets:
            raise BackendLocationGap(ident, read_targets)
        selected[ident] = set(indices)
    writable = set()
    for ident, row in units.items():
        edits = selected.get(ident, set())
        for index, target in enumerate(row['targets'], 1):
            if index in edits:
                writable.add(target['path'])
            else:
                target['action'] = 'read_dependency'
        if edits:
            row['status'] = 'AFFECTED'
    allowed_additions = {row['path']: row for row in assessment['new_files'] if row['anchor_path'] in writable}
    additions = response.get('new_files', [])
    if len(additions) != len(set(additions)) or set(additions) - allowed_additions.keys():
        raise AssessmentError('new files exceed grounded scope or lack a selected edit anchor')
    assessment['new_files'] = [allowed_additions[path] for path in additions]
    assessment['writable_paths'] = sorted(writable | {row['path'] for row in assessment['new_files']})
    return assessment, set(selected)


def ground_flag_support(controller, rows, edit_ids):
    from .flag_cleanup import check_flag_cleanup

    units = {unit['id']: unit for unit in controller.units}
    receipts = {}
    for row in rows:
        ident, supports = row['unit_id'], set(dict.fromkeys(row['supports']))
        if (ident in receipts or ident in edit_ids or ident not in units
                or not edit_ids or not supports or not supports <= (set(units) - {ident})):
            raise AssessmentError(f'flag_cleanup_support for {ident}: unit_id must name the deleted flag '
                                  'declaration without a selected edit. supports must name distinct consumer units.')
        linked = [units[key] for key in sorted(supports)]
        # These coordinates come from the verified donor diff, not model text.
        entries = [{'unit_id': unit['id'], 'revision': 'source_parent',
                    'line_start': min(unit['before']), 'line_end': max(unit['before'])}
                   for unit in [units[ident], *linked] if unit['before']]
        receipts[ident] = check_flag_cleanup(controller, units[ident], linked, entries)
    return receipts


def migration_restart_seed(controller, result):
    """Recover only a scope and impact verified by the previous live controller."""
    snapshot = getattr(controller, 'accepted_migration_snapshot', None)
    if (not snapshot or result.get('status') != 'VALIDATION_FAILED'
            or result.get('impact_decision') != 'AFFECTED'
            or result.get('mapping_plan_sha256') != snapshot['mapping_sha256']
            or any(result.get(key) for key in ('scope_requests', 'location_gaps', 'replan_required',
                'backend_scope_retry', 'backend_conflicts', 'obligation_remap_required', 'repository_errors'))):
        return None
    for child in controller.children.values():
        for claim in child.record.get('hunk_results', []):
            if any(r.get('reconsider_locations') for r in claim.get('target_evidence', {}).get('regions', [])):
                return None
    return snapshot


def target_absence_requests(controller, assessment, proposals, *, impact, required):
    """Build a bounded review from selected and supporting pinned read anchors."""
    from .mapped_coverage import MAX_CONTEXT

    units = {row['id']: row for row in assessment['units']}
    source = {unit['id']: unit for unit in controller.units}
    chain = impact.get('causal_chain', {})
    fault_evidence = [impact['evidence'][i - 1] for i in chain.get('target_fault_evidence', [])]
    requests, files = [], {}

    def pinned_excerpt(target):
        workspace_path = target['path']
        if workspace_path not in files:
            repo, path = controller._owner(workspace_path)
            files[workspace_path] = repo.head, repo.read(path).splitlines()
        revision, lines = files[workspace_path]
        start, end = target['line_start'], target['line_end']
        if not 1 <= start <= end <= len(lines):
            raise RepositoryReadConstraintError('invalid pinned source range')
        return {**target, 'revision': revision, 'excerpt': '\n'.join(lines[start - 1:end])}

    for index, proposal in enumerate(proposals):
        ident = proposal['unit_id']
        targets = units.get(ident, {}).get('targets', [])
        selected = [t for t in targets if t['action'] == 'edit']
        indices = proposal['target_indices']
        pointer = f'/target_absences/{index}'
        if (not targets or not proposal['reason'].strip() or len(set(indices)) != len(indices)
                or any(row['id'] == ident for row in requests)
                or any(not 1 <= i <= len(targets) for i in indices)):
            raise BackendEditSelectionError('target absence needs a unique grounded unit and target indices',
                                            pointer)
        read_targets = {i: {**t, 'target_index': i} for i, t in enumerate(targets, 1)
                        if t['action'] == 'read_dependency' and not any(
                            t['path'] == e['path'] and t['line_start'] <= e['line_end']
                            and e['line_start'] <= t['line_end'] for e in selected)}
        if any(i not in read_targets for i in indices):
            raise BackendEditSelectionError('target absence must cite read dependencies outside its selected edits',
                                            pointer + '/target_indices')
        try:
            pinned = [pinned_excerpt(read_targets[i]) for i in indices]
        except RepositoryReadConstraintError as exc:
            raise BackendEditSelectionError('target absence requires a readable pinned source range',
                                            pointer + '/target_indices') from exc
        context = [t for i, t in read_targets.items() if i not in indices]
        requests.append({'id': ident, 'kind': 'target_behavior_absence', 'whole_unit': not selected,
                         'proposal': proposal['reason'], 'donor_patch': source[ident]['patch'],
                         'read_dependencies': pinned, 'other_read_dependencies': context,
                         'selected_edits': selected, 'required_fault_unit': ident in required,
                         'case_target_fault': chain.get('target_fault_state', ''),
                         'target_fault_evidence': fault_evidence})
    # Preserve explicitly chosen excerpts first. Additional grounded ranges can
    # supply the receiver or older implementation that makes an omission valid.
    for request in requests:
        context = request['other_read_dependencies']
        pinned = request['read_dependencies']
        for target in tuple(context):
            try:
                excerpt = pinned_excerpt(target)
            except RepositoryReadConstraintError:
                continue
            pinned.append(excerpt)
            if len(json.dumps(requests, ensure_ascii=False).encode()) <= MAX_CONTEXT:
                context.remove(target)
            else:
                pinned.pop()
    return requests


class BackendHandoff:
    def __init__(self, controller, location):
        from .retrieval import ACTIVE_BUDGET
        self.controller, self.location = controller, location
        self.primary = location['primary_repository']
        self.migration = None
        self.flag_support = {}
        self.target_absences = {}
        self.location_gaps = []
        self.budget = ACTIVE_BUDGET.get()
        seed = controller.backend_impact_seed
        targets = {repo.key: repo.head for repo in controller.repos}
        seed = seed if seed and seed['targets'] == targets else {}
        self.accepted_impact = seed.get('assessment')
        self.impact_challenge = seed.get('challenge')
        self.unknown_recheck = seed.get('unknown_recheck')
        self.scope_feedback = seed.get('scope_feedback') if self.accepted_impact is not None else None
        self.coverage_feedback = (seed.get('coverage_feedback', [])[:8]
                                  if self.accepted_impact is not None else [])
        if self.impact_challenge:
            controller.record['impact_recheck'] = {'units': [item['id'] for item in self.impact_challenge]}
        if self.unknown_recheck:
            controller.record['impact_recheck'] = {'proof_step_id': self.unknown_recheck['gap']['proof_step_id']}

    def _target_owner(self, path):
        # Preserve local paths used by the original backend. Fully qualified
        # dependency evidence resolves to the admitted repository's own pin,
        # without misclassifying internal paths like 'kernel/cred.c' inside repo 'kernel'.
        controller = self.controller
        primary_repo = controller.by_key.get(self.primary)
        other_keys = [key for key in controller.by_key if key != self.primary and path.startswith(key + '/')]
        if other_keys:
            qualified = path
        elif primary_repo is not None and path.startswith(self.primary + '/'):
            stripped = path[len(self.primary) + 1:]
            in_unstripped = path in primary_repo.files
            in_stripped = stripped in primary_repo.files
            qualified = self.primary + '/' + path if (in_unstripped and not in_stripped) else path
        else:
            qualified = self.primary + '/' + path
        return controller._owner(qualified)

    def target_content(self, path):
        repo, relative = self._target_owner(path)
        try:
            return repo.read(relative)
        except RepositoryReadConstraintError as exc:
            raise AssessmentError(f'cannot ground target evidence at its pinned repository: {repo.key}/{relative}') from exc

    def instructions(self, *, reused_impact=False):
        assessment = ('Use the already grounded backend AFFECTED assessment below. Return only the edit '
                      'scope and obligations requested by the schema.\n'
                      + json.dumps(self.accepted_impact, ensure_ascii=False)
                      + '\nUnits containing the checked donor fault must retain a selected edit: '
                      + json.dumps(sorted(affected_fault_units(self.accepted_impact, self.controller.units)))
                      if reused_impact else 'Use your usual impact analysis in the impact field.')
        if self.unknown_recheck:
            assessment = 'Re-evaluate the impact field using the prior grounded proof and the specific missing step.'
        else:
            assessment += '\nCheck all relevant donor changes, including read-only support.'
        scope_feedback = ('\nCorrect the rejected backend plan below within the unchanged grounded locations. '
                          'A read-only unit needs no edits entry. Return the requested scope schema; '
                          'do not invent an edit or change the accepted impact. Preserve edits and '
                          'flag_cleanup_support unless the diagnostic points to those fields. '
                          'When correcting repair_obligations, reuse the grounded locations.\n'
                          + json.dumps(self.scope_feedback, ensure_ascii=False) if self.scope_feedback else '')
        challenge = ('\nAn independent review challenged the previous exclusion. Recheck the disputed '
                     'behavior on the pinned target using the locations below. Trace the specific state write, '
                     'lifetime, consumer and effect in dispute. Do not infer absence from a changed API. '
                     'Use UNKNOWN and name any material premise still unresolved. Report a location gap only '
                     'if a required edit has no grounded location. The review is evidence to investigate, not a verdict.\n'
                     + json.dumps(self.impact_challenge, ensure_ascii=False) if self.impact_challenge else '')
        gap_instructions = '' if reused_impact else '''
For UNKNOWN, omit impact_gap if there is no specific missing behavior to verify.
Otherwise report one impact_gap with an unresolved proof_step_id, a concrete behavior_to_verify,
and evidence_needed set to pinned_source or runtime. For pinned_source, set anchor_evidence_index
to the 1-based index of an existing target excerpt referenced by that proof step. It is the starting
point, not proof of the missing behavior. Use runtime when the question cannot be answered from source.
'''
        if self.unknown_recheck:
            from .assessment_repair import seed_context
            gap_instructions += (
                '\nRecheck only this unresolved proof step. Follow its relevant calls, conditions or state '
                'transitions on the same pinned target. Keep the grounded citations and their indices. '
                'Link any new target evidence to the same proof_step_id before reconsidering the impact. '
                'Keep UNKNOWN if this step lacks new proof, and report any remaining gap. '
                'Do not repeat location discovery. Leave repository_requests empty for this focused recheck.\n'
                + json.dumps(self.unknown_recheck['gap'], ensure_ascii=False)
                + seed_context(self.unknown_recheck['assessment'], self.controller.run_dir / 'impact-recheck-seed.txt',
                               pending_proof=True))
        return ('''
The locations below are pinned candidate anchors, not a verdict. Qualify cross-project target evidence with its
repository key. To read an admitted dependency, use target:<repository-key> and its pinned ref.
Search and symbol lookup without a path use the grounded files in the requested project.
If more evidence is needed, name a specific file or directory in the path argument. A limited
search result or a timed-out read cannot establish absence.
After an AFFECTED decision, select the edits with 1-based target_indices within
each unit. Omit a unit from edits when no write is needed; every listed unit needs at least one index.
Use donor unit IDs in edits; you may select grounded edit or read_dependency locations
in the primary repository when the confirmed fix requires modifying them (treat edits as the
allowed writable ceiling).
Check that the selected regions can change the confirmed fault. For a shared-state
fault, check where the target stores and consumes that state before selecting edits.
Begin each location_gaps entry with the exact donor unit ID, followed by the missing
operation and any pinned path, caller and line coordinates. A negative search only describes
the checked scope. Include the older call path to distinguish absence from a renamed operation.
List location_gaps only when a required production edit has NO grounded location in the unit's
targets at all; do not list absent or unported test/auxiliary units or optional donor-only hooks,
members or types absent in target (omit them from edits so migration can exclude them with aosp_source view
and no_target_counterpart). For a missing project, return repository_requests
with pinned evidence, and keep impact UNKNOWN if that dependency is required for
the causal conclusion. The repair_obligations IDs come only from the Guarded obligations list
below. If that list is empty, return repair_obligations: []. For an AFFECTED edit plan, include
each listed ID exactly once with target indices and disposition edit or already_covered.
Use empty edits and repair_obligations for UNKNOWN, NOT_AFFECTED or ALREADY_FIXED.
Do not edit in this analysis turn.
If needed, select exact new_files already in the proposed scope. For a deleted aconfig
declaration absent from the target, use its donor unit ID as flag_cleanup_support.unit_id.
Put the donor units that consume the flag in flag_cleanup_support.supports. The declaration
unit belongs outside edits, while any required changes to consumers belong in edits.
The controller checks the donor delta and target flag references. Return an empty array
for either field when it does not apply.
Select a member_insertion only if a new target member is required. Its insertion_lines
name the permitted boundary; the wider quoted range is context. For a mixed unit, keep required
member insertions and method edits in edits. Use target_absences for a pinned read dependency
that explains a donor behavior absent from this target. Give the unit ID, the 1-based indices
of the omitted read anchors, and the target behavior that rules out an older equivalent path.
If the whole unit is absent, omit it from edits. If one block is absent, keep the other edits.
The controller independently reviews the cited ranges. A missing name or API does not establish
absence. Keep an edit or report a location gap when the target still needs the protection.
''' + '\n' + assessment + scope_feedback + challenge + gap_instructions + self.coverage_feedback_prompt()
                + '\nGrounded locations: ' + json.dumps(self.location, ensure_ascii=False)
                + '\nUnverified location gaps: ' + json.dumps(self.controller.record.get('location_gaps', []), ensure_ascii=False)
                + '\nGuarded obligations: ' + json.dumps(self.controller.guarded_obligations, ensure_ascii=False))

    def coverage_feedback_prompt(self):
        if not self.coverage_feedback:
            return ''
        return ('\nThe previous candidate did not establish the behaviors below. Recheck the cited '
                'state writes, consumers and ordering using pinned source. Use these diagnostics '
                'to correct the edit plan or report a grounded location gap. For a mixed Java unit, preserve '
                'covered regions and choose edit versus target_absences separately for the unresolved region.\n'
                + json.dumps(self.coverage_feedback, ensure_ascii=False))

    def _ground_impact_gap(self, impact, proposal):
        if not proposal or not proposal['behavior_to_verify'].strip():
            return None
        step = next((step for step in impact['proof_steps'] if step['id'] == proposal['proof_step_id']), None)
        if step is None or step['resolved']:
            return None
        runtime = proposal['evidence_needed'] == 'runtime'
        gap = {'proof_step_id': step['id'], 'behavior_to_verify': proposal['behavior_to_verify'].strip()[:1200],
               'evidence_needed': proposal['evidence_needed']}
        gap.update(status='RUNTIME_EVIDENCE_REQUIRED' if runtime else 'SOURCE_ANCHOR_UNAVAILABLE',
                   proof_question=step['question'][:1200], finding=step['resolution'][:1200])
        index = proposal.get('anchor_evidence_index')
        if index in step['evidence']:
            anchor = impact['evidence'][index - 1]
            if anchor['revision'] == 'target' and anchor['excerpt'].strip():
                repo, path = self._target_owner(anchor['path'])
                gap['anchor'] = {'path': f'{repo.key}/{path}', 'line_start': anchor['line_start'],
                                 'line_end': anchor['line_end']}
                if not runtime:
                    gap['status'] = 'READY'
        return gap

    def _target_lines(self, citations):
        for citation in citations:
            if citation.get('origin') == 'target':
                repo, path = self.controller._owner(citation['path'])
            elif citation.get('revision') == 'target':
                repo, path = self._target_owner(citation['path'])
            else:
                continue
            # Grounding already adjusted the coordinates to the trimmed excerpt.
            lines = citation['excerpt'].strip().splitlines()
            for line, text in enumerate(lines, citation['line_start']):
                if text.strip():
                    yield repo.key, path, line

    def _has_new_gap_evidence(self, impact):
        ident = self.unknown_recheck['gap']['proof_step_id']
        step = next((step for step in impact['proof_steps'] if step['id'] == ident), None)
        if step is None:
            return False
        known = set(self._target_lines(self.unknown_recheck['assessment']['evidence']))
        known.update(self._target_lines(e for unit in self.location['units'] for e in unit['evidence']))
        checked = (impact['evidence'][i - 1] for i in step['evidence'])
        return any(line not in known for line in self._target_lines(checked))

    def _accept_unknown(self, child, gap):
        if self.unknown_recheck:
            previous_gap = self.unknown_recheck['gap']
            if gap is None:
                gap = {**previous_gap, 'status': 'UNRESOLVED_AFTER_RECHECK'}
            elif gap['status'] == 'READY' and gap['proof_step_id'] != previous_gap['proof_step_id']:
                gap['status'] = 'UNRESOLVED_AFTER_RECHECK'
        if gap and gap['status'] == 'READY':
            from .execution_budget import ACTIVE_EXECUTION
            execution = ACTIVE_EXECUTION.get()
            location = self.controller.record.get('location_handoff', {})
            pins = {repo.key: repo.head for repo in self.controller.repos}
            if location.get('status') != 'READY' or location.get('targets') != pins:
                gap['status'] = 'LOCATION_UNAVAILABLE'
            elif (execution is None or execution.snapshot()['consumed'].get('investigation_rounds', 0)
                    >= execution.limits['investigation_rounds']):
                gap['status'] = 'NO_REMAINING_ROUND'
            else:
                if self.unknown_recheck:
                    # Preserve earlier grounded citations without renumbering the new assessment.
                    from .assessment_repair import digest
                    assessment = child.record['assessment']
                    prior = {digest(e): e for e in self.unknown_recheck['assessment']['evidence']}
                    for e in assessment['evidence']:
                        prior.pop(digest(e), None)
                    if prior:
                        assessment['evidence'].extend(prior.values())
                        child._json('impact.json', assessment)
                gap['status'] = 'RECHECK_REQUIRED'
                self.controller.record['replan_required'] = 'IMPACT_RECHECK_REQUIRED'
        return self.unresolved(child, 'BACKEND_IMPACT_UNRESOLVED', gap=gap)

    def _review_proposed_absences(self, child, assessment, proposals, impact, required, tests):
        from .mapped_coverage import _review

        verified = {}
        production, optional = [], []
        for proposal in proposals:
            test = tests.get(proposal['unit_id'])
            (optional if test and test['status'] == 'UNCOVERED' else production).append(proposal)

        for rows, test_only in ((production, False), (optional[:4], True)):
            if not rows:
                continue
            try:
                requests = target_absence_requests(self.controller, assessment, rows,
                                                   impact=impact, required=required)
                reviewed = _review(child, requests, '')
            except (AssessmentError, json.JSONDecodeError) as exc:
                if not test_only:
                    raise
                for row in rows:
                    tests[row['unit_id']]['reason'] = str(exc)[:500]
                continue
            for request in requests:
                ident = request['id']
                review = reviewed[ident]
                if review['verdict'] == 'COVERED':
                    verified[ident] = {**request, 'review': review}
                    if test_only and request['whole_unit']:
                        tests[ident].update(status='SKIPPED_NO_COUNTERPART', reason=review['reason'][:500])
                elif test_only:
                    tests[ident]['reason'] = review['reason'][:500]
                else:
                    missing = [t['target_index'] for t in request['other_read_dependencies']]
                    detail = f' Grounded target_indices without excerpts: {missing}.' if missing else ''
                    index = next(i for i, row in enumerate(proposals) if row['unit_id'] == ident)
                    raise BackendEditSelectionError(
                        f'{ident}: target behavior absence unresolved: {review["reason"]}{detail}',
                        f'/target_absences/{index}')
        return verified

    def accept(self, child, impact, response, *, impact_only):
        from .exclusion_review import (ExclusionCounterpartChallenge, ExclusionReviewCallTimeout,
                                       ExclusionReviewError, ExclusionReviewUnresolved, review_exclusions)
        from .mapped_impact import RepairContractError, ground_repair_contract
        from .retrieval import ExclusionReviewBudgetExceeded

        controller = self.controller
        decision = impact['status']
        gap = self._ground_impact_gap(impact, response.get('impact_gap')) if decision == 'UNKNOWN' else None
        if self.unknown_recheck:
            if gap and gap['status'] == 'RUNTIME_EVIDENCE_REQUIRED':
                return self._accept_unknown(child, gap)
            previous_gap = self.unknown_recheck['gap']
            if response['repository_requests']:
                return self._accept_unknown(child, {**previous_gap, 'status': 'OUTSIDE_PINNED_SCOPE'})
            if not self._has_new_gap_evidence(impact):
                if gap and gap['proof_step_id'] == previous_gap['proof_step_id']:
                    previous_gap = {**previous_gap, 'finding': gap['finding']}
                return self._accept_unknown(child, {**previous_gap, 'status': 'NO_NEW_EVIDENCE'})
        if decision == 'AFFECTED':
            self.confirm(child, decision)
        try:
            _check_catalog_requests(controller, response['repository_requests'])
            requests = check_scope(controller, {'repository_requests': response['repository_requests']}).get('requests', [])
        except (AssessmentError, KeyError) as exc:
            return self.unresolved(child, 'BACKEND_SCOPE_REQUEST_REJECTED', str(exc))
        if requests:
            controller.record.update(scope_requests=requests, replan_required='EXPANSION_REQUIRED')
            return self.unresolved(child, 'EXPANSION_REQUIRED')
        if decision == 'UNKNOWN':
            return self._accept_unknown(child, gap)
        if decision in ('NOT_AFFECTED', 'ALREADY_FIXED'):
            proposals = {**self.location, 'units': [
                {**unit, 'status': decision, 'reasoning': impact['reasoning'],
                 'invariant': impact['scope_contract']['donor_security_invariant']}
                for unit in self.location['units']]}
            try:
                review_exclusions(controller, proposals, controller.record['repositories'], 1, initial_impact=impact)
            except (ExclusionReviewBudgetExceeded, ExclusionReviewCallTimeout) as exc:
                return self.unresolved(child, exc.kind, str(exc))
            except ExclusionReviewUnresolved as exc:
                details = getattr(exc, 'details', None) or []
                if details and len(details) <= 8:
                    controller.record['impact_challenge'] = _compact_impact_challenge(details)
                elif not details:
                    mapped_units = [u['id'] for u in self.location['units'] if u['targets']][:8]
                    if mapped_units:
                        controller.record['impact_challenge'] = [
                            {'id': uid, 'operation': '', 'dispute': str(exc)[:1800],
                             'locations': [], 'unresolved_assumptions': []}
                            for uid in mapped_units]
                if not self.impact_challenge and controller.record.get('impact_challenge'):
                    controller.record['replan_required'] = 'IMPACT_RECHECK_REQUIRED'
                    if focused_impact_challenge(
                            {**controller.record, 'completion_blocked_by': 'BACKEND_EXCLUSION_UNRESOLVED'},
                            self.location, {repo.key: repo.head for repo in controller.repos}) is None:
                        controller.record['replan_required'] = 'LOCATION_SCOPE_UNRESOLVED'
                return self.unresolved(child, 'BACKEND_EXCLUSION_UNRESOLVED', str(exc))
            except ExclusionCounterpartChallenge as exc:
                if len(exc.details) <= 8:
                    controller.record['impact_challenge'] = _compact_impact_challenge(exc.details)
                    if not self.impact_challenge:
                        controller.record['replan_required'] = 'IMPACT_RECHECK_REQUIRED'
                        # A genuine missing anchor still needs location work.
                        if focused_impact_challenge(
                                {**controller.record, 'completion_blocked_by': 'BACKEND_EXCLUSION_CHALLENGED'},
                                self.location, {repo.key: repo.head for repo in controller.repos}) is None:
                            controller.record['replan_required'] = 'LOCATION_SCOPE_UNRESOLVED'
                else:
                    controller.record['replan_required'] = 'LOCATION_SCOPE_UNRESOLVED'
                return self.unresolved(child, 'BACKEND_EXCLUSION_CHALLENGED', str(exc))
            except ExclusionReviewError as exc:
                controller.record['replan_required'] = 'LOCATION_SCOPE_UNRESOLVED'
                return self.unresolved(child, 'BACKEND_EXCLUSION_CHALLENGED', str(exc))
            self.confirm(child, decision)
            child.record['status'] = decision
            return False
        if impact_only:
            child.record['status'] = 'AFFECTED'
            return False
        required = affected_fault_units(impact, controller.units)
        verified_no_edit = {}
        try:
            coalesced = _coalesce_duplicate_edits(self.location, response)
            primary = getattr(self, 'primary', self.location.get('primary_repository', ''))
            effective_location = _promote_selected_reads(controller, self.location, coalesced, primary)
            assessment, ids = select_edits(effective_location, coalesced)
            peers = _mixed_scope_peers(getattr(self, 'coverage_feedback', ()))
            for unit in assessment['units']:
                if peers.get(unit['id'], set()) - {_anchor_key(t) for t in unit['targets'] if t['action'] == 'edit'}:
                    raise BackendEditSelectionError('retain previously covered edit regions for ' + unit['id'],
                                                    '/edits')
            test_obligations = _test_location_obligations(controller, child, required, ids, {})
            proposals = response.get('target_absences', []) if ids else []
            verified_absences = self._review_proposed_absences(child, assessment, proposals, impact,
                                                              required, test_obligations)
            omitted = {ident for ident, receipt in verified_absences.items() if receipt['whole_unit']}
            missing = required - ids - omitted
            if missing:
                with_edit_anchor = {unit['id'] for unit in effective_location['units']
                                    if any(target['action'] == 'edit' for target in unit['targets'])}
                no_edit_anchor = missing - with_edit_anchor
                if no_edit_anchor:
                    gaps = [{'unit_id': unit_id,
                             'error': 'the confirmed donor fault has no writable target location'}
                            for unit_id in sorted(no_edit_anchor)]
                    existing = controller.record.setdefault('location_gaps', [])
                    messages = [entry['error'] for entry in existing]
                    existing.extend(gaps)
                    messages.append('missing edit locations for confirmed donor fault: '
                                    + ', '.join(sorted(no_edit_anchor)))
                    raise AssessmentError(' / '.join(messages))
            if not ids:
                gaps = [entry['error'] for entry in controller.record.get('location_gaps', [])]
                raise AssessmentError(' / '.join(response['location_gaps'] or gaps) or
                                      'confirmed impact requires at least one grounded edit location')
            obligations = {row['id']: row for row in controller.guarded_obligations}
            # A verified no-edit support unit is not a missing target location.
            verified_no_edit = ground_flag_support(controller, response.get('flag_cleanup_support', []), ids)
            if missing:
                raise BackendEditSelectionError('edits must retain every confirmed donor fault unit: '
                                                + ', '.join(sorted(missing)), '/edits')
            repair = ground_repair_contract(controller, {row['id']: row for row in assessment['units']},
                                            obligations, response['repair_obligations'], '/repair_obligations')
        except (BackendEditSelectionError, RepairContractError) as exc:
            from .assessment_repair import digest
            diagnostic = (exc.diagnostic if isinstance(exc, BackendEditSelectionError) else {
                **(getattr(exc, 'diagnostic', None) or {}),
                'category': 'BACKEND_REPAIR_CONTRACT_INVALID', 'path': '/repair_obligations',
                'message': str(exc), 'expected_ids': list(obligations),
                'submitted_ids': [row['id'] for row in response['repair_obligations']],
            })
            controller.record['migration_scope_diagnostic'] = diagnostic
            controller.record['replan_required'] = 'LOCATION_SCOPE_UNRESOLVED'
            location = controller.record.get('location_handoff', {})
            if (location.get('status') == 'READY'
                    and not set(location.get('unmapped_units', [])) - verified_no_edit.keys()
                    and location.get('scope') != 'READ_ONLY_WITH_GAPS'
                    and not controller.record.get('location_gaps') and not response['location_gaps']):
                controller.record['backend_scope_retry'] = {
                    'kind': BackendEditSelectionError.kind, 'diagnostic': diagnostic,
                    'verified_no_edit_units': sorted(verified_no_edit),
                    'targets': location['targets'], 'location_digest': digest(controller.grounded_location),
                    'report': {key: deepcopy(response[key]) for key in (*EDIT_FIELDS, 'target_absences')
                               if key in response}}
                controller.record['replan_required'] = 'BACKEND_SCOPE_CORRECTION_REQUIRED'
            return self.unresolved(child, 'MIGRATION_SCOPE_UNRESOLVED', str(exc))
        except BackendLocationGap as exc:
            controller.record.setdefault('location_gaps', []).extend(exc.gaps)
            controller.record['replan_required'] = 'LOCATION_SCOPE_UNRESOLVED'
            return self.unresolved(child, 'MIGRATION_SCOPE_UNRESOLVED', str(exc))
        except AssessmentError as exc:
            controller.record['replan_required'] = 'LOCATION_SCOPE_UNRESOLVED'
            return self.unresolved(child, 'MIGRATION_SCOPE_UNRESOLVED', str(exc))
        self.flag_support = verified_no_edit
        self.target_absences = verified_absences
        if self.target_absences:
            for record in (controller.record, child.record):
                record['target_behavior_absences'] = list(self.target_absences.values())
        if repair:
            controller.record['causal_evidence'] = {'status': 'BACKEND_CONFIRMED',
                                                    'groups': [{'repair_obligations': repair}]}
        if self.flag_support:
            controller.record['no_target_edit_support'] = list(self.flag_support.values())
            child.record['no_target_edit_support'] = list(self.flag_support.values())
        for unit in assessment['units']:
            unit['invariant'] = impact['scope_contract']['donor_security_invariant']
        if test_obligations:
            for record in (controller.record, child.record):
                record['test_obligations'] = deepcopy(test_obligations)
        blocking_gaps, auxiliary_gaps = _partition_location_gaps(controller, response['location_gaps'],
                                                               required, test_obligations)
        if auxiliary_gaps:
            controller.record['auxiliary_location_notes'] = auxiliary_gaps
            child.record['auxiliary_location_notes'] = auxiliary_gaps
        self.location_gaps = blocking_gaps
        if self.location_gaps:
            controller.record.setdefault('location_gaps', []).extend(
                [_gap_row(gap, self.location['units']) for gap in self.location_gaps]
            )
            controller.record.update(replan_required='LOCATION_SCOPE_UNRESOLVED',
                                     completion_blocked_by='MIGRATION_SCOPE_UNRESOLVED',
                                     migration_scope_error=' / '.join(self.location_gaps))
            child.record['location_gaps'] = self.location_gaps
        controller.record['stage'] = 'MIGRATION'
        child.mechanical_hunk_ids = ids
        child.record['required_affected_units'] = sorted(required)
        controller.record['required_affected_units'] = sorted(required)
        controller._save()
        return assessment

    def restore_migration(self, child):
        """Validate the previous closed scope against the new round's original sources."""
        from .mapping_plan import MappingPlan

        seed = getattr(self.controller, 'migration_restart', None)
        if not seed or self.primary != seed['primary']:
            return None
        controller = self.controller
        previous = seed['plan']
        assessment = previous['assessment']
        expected = MappingPlan.create(assessment, controller.repos, controller.units, controller.donor,
                                      repair_contract=previous.get('repair_contract', []))
        if (expected.data() != previous or expected.sha256 != seed['mapping_sha256']
                or location_payload(self.location) != seed['location']
                or self.location['write_projects'] != [self.primary]
                or assessment['primary_repository'] != self.primary or not expected.files(self.primary)):
            return None
        try:
            impact = child._ground_assessment(deepcopy(seed['impact']))
        except AssessmentError:
            return None
        if impact != seed['impact'] or impact['status'] != 'AFFECTED':
            return None
        controller.record.update(stage='MIGRATION', model_execution='succeeded',
                                 migration_only_restart={'mapping_plan_sha256': expected.sha256,
                                                         'previous_round': seed['previous_round']})
        if seed['causal_evidence']:
            controller.record['causal_evidence'] = deepcopy(seed['causal_evidence'])
        self.flag_support = deepcopy(seed['flag_support'])
        self.target_absences = deepcopy(seed.get('target_absences', {}))
        if self.target_absences:
            for record in (controller.record, child.record):
                record['target_behavior_absences'] = list(self.target_absences.values())
        if self.flag_support:
            controller.record['no_target_edit_support'] = list(self.flag_support.values())
            child.record['no_target_edit_support'] = list(self.flag_support.values())
        child.mechanical_hunk_ids = set(seed['mechanical_hunk_ids'])
        for record in (child.record, controller.record):
            record['required_affected_units'] = list(seed['required_affected_units'])
            if seed.get('test_obligations'):
                record['test_obligations'] = deepcopy(seed['test_obligations'])
        child.record.update(assessment=impact, impact_decision='affected', model_execution='succeeded',
                            backend_impact_reused=True)
        child._json('impact.json', impact)
        self.confirm(child, 'AFFECTED')
        return impact, assessment

    def activate(self, assessment, *, verify):
        from .controlled_build import managed_build
        # At this point the controller has pinned the writable subset. An
        # unanswered location question cannot grant any additional writes.
        requested = verify and (not self.location_gaps or managed_build(self.controller))
        self.controller._activate_location_migration(assessment, self.primary, build_requested=requested)
        self.migration = assessment
        controller = self.controller
        if (self.location_gaps or controller.record.get('location_gaps')
                or getattr(controller, 'migration_restart', None)):
            return
        child = controller.children[self.primary]
        plan = controller.mapping_plan
        controller.accepted_migration_snapshot = {
            'plan': plan.data(), 'mapping_sha256': plan.sha256, 'primary': self.primary,
            'location': deepcopy(controller.grounded_location), 'impact': deepcopy(child.record['assessment']),
            'causal_evidence': deepcopy(controller.record.get('causal_evidence')),
            'flag_support': deepcopy(self.flag_support), 'target_absences': deepcopy(self.target_absences),
            'mechanical_hunk_ids': sorted(child.mechanical_hunk_ids),
            'required_affected_units': list(child.record['required_affected_units']),
            'test_obligations': deepcopy(child.record.get('test_obligations', {})),
            'previous_round': controller.run_dir.name}

    def _impact_receipt(self, child):
        controller = self.controller
        path = child.run_dir / 'impact.json'
        controller._protect(path)
        return {'origin': 'backend',
            'assessment_file': path.relative_to(controller.run_dir).as_posix(),
            'assessment_sha256': controller.protected[path],
            'targets': {repo.key: repo.head for repo in controller.repos}}

    def confirm(self, child, decision):
        controller = self.controller
        controller.record.update(impact_decision=decision, impact_analysis={
            'status': 'CONFIRMED', 'decision': decision, **self._impact_receipt(child)})
        controller._save()
        from .execution_budget import ACTIVE_EXECUTION
        execution = ACTIVE_EXECUTION.get()
        if execution is not None:
            execution.record_progress('IMPACT', [{'verified_decision': decision,
                'targets': controller.record['impact_analysis']['targets']}])

    def unresolved(self, child, reason, detail=None, *, gap=None):
        controller = self.controller
        child.record.update(status='INCONCLUSIVE', completion_blocked_by=reason)
        controller.record['completion_blocked_by'] = reason
        if controller.record['impact_analysis']['status'] != 'CONFIRMED':
            child.record['impact_decision'] = 'unknown'
            controller.record['impact_analysis'] = {'status': 'EVIDENCE_INSUFFICIENT', 'reason': reason}
            if gap:
                child.record['impact_gap'] = gap
                controller.record['impact_analysis']['gap'] = gap
                if gap['status'] == 'RECHECK_REQUIRED':
                    controller.record['impact_analysis'].update(self._impact_receipt(child))
        if detail:
            controller.record['migration_scope_error'] = detail
        controller._save()
        return False


def run_location_handoff(controller, inventory, candidates, *, verify, impact_only, mechanical, max_attempts):
    from contextlib import nullcontext
    from .mapped_backend import run_backends
    from .retrieval import ACTIVE_BUDGET

    budget = ACTIVE_BUDGET.get()
    controller.record['frontend_workflow'] = {'mode': 'location_handoff'}
    with budget.phase('LOCATION') if budget else nullcontext():
        location = locate(controller, inventory, candidates, max_attempts)
    if location and location['scope_requests']:
        controller.record.update(status='INCONCLUSIVE', replan_required='EXPANSION_REQUIRED',
                                 scope_requests=location['scope_requests'])
        controller._save()
        return controller.record
    if not location or not location['primary_repository']:
        controller.record.update(status='INCONCLUSIVE', completion_blocked_by='LOCATION_UNRESOLVED')
        controller._save()
        return controller.record
    if len(location['write_projects']) > 1:
        controller.record['frontend_workflow'] = {'mode': 'legacy', 'reason': 'MULTIPLE_WRITE_PROJECTS'}
        return None
    handoff = BackendHandoff(controller, location)
    search_paths = {repo.key: set() for repo in controller.repos}
    for unit in location['units']:
        for target in unit['targets']:
            repo, relative = controller._owner(target['path'])
            search_paths[repo.key].add(relative)
    controller.record.update(stage='IMPACT_ANALYSIS', impact_analysis={'status': 'RUNNING'},
                             model_execution='succeeded',
                             source_search_paths={key: sorted(paths) for key, paths in search_paths.items()})
    controller._save()
    with budget.phase('IMPACT_ANALYSIS') if budget else nullcontext():
        controller._prepare_children(location, location_only=True)
        result = run_backends(controller, location, verify=verify, impact_only=impact_only,
                              mechanical=mechanical, max_attempts=max_attempts, handoff=handoff)
    if result['impact_analysis']['status'] == 'RUNNING':
        error = result.get('repository_errors', {}).get(handoff.primary, {})
        result['impact_analysis'] = {
            'status': 'EVIDENCE_INSUFFICIENT' if error.get('type') == 'AssessmentError' else 'INTERRUPTED',
            'reason': error.get('kind') or error.get('type') or 'BACKEND_ANALYSIS_INCOMPLETE'}
        controller._save()
    return result
