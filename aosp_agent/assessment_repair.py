"""Small model-authored corrections; the merged assessment is never trusted."""
from copy import deepcopy
import hashlib
import json
import re

from .diff_prompts import ASSESSMENT_RESPONSE_SCHEMA, STRING, array, obj
from .engine import AssessmentError
from .mapping_plan import _shape


MAX_REUSABLE_ASSESSMENT_BYTES = 1024 * 1024
INLINE_ASSESSMENT_BYTES = 128 * 1024


MAX_REPAIR_FIELDS = 256
MAX_REPAIR_BYTES = 256 * 1024
_REPLACEMENTS = {**array(obj({'path': STRING, 'value_json': STRING})), 'maxItems': MAX_REPAIR_FIELDS}
REPAIR_SCHEMA = obj({'base_sha256': STRING, 'replacements': _REPLACEMENTS})
REPAIR_SCHEMA['properties']['unit_repairs'] = {
    **array(obj({'unit_id': STRING, 'changes': {**_REPLACEMENTS, 'minItems': 1}})),
    'maxItems': MAX_REPAIR_FIELDS,
}
# A misplaced extra field can be relocated without deleting its claim. Moves
# are optional for wire/backwards compatibility and never move array entries.
REPAIR_SCHEMA['properties']['moves'] = array(obj({'from': STRING, 'path': STRING}))
REPAIR_SCHEMA['properties']['moves']['maxItems'] = 16
REPAIR_SCHEMA['properties']['retire_causal_claim'] = {'type': 'boolean'}


def digest(raw):
    return hashlib.sha256(json.dumps(raw, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def seed_context(raw, path, *, pending_proof=False):
    """Inline a small checked seed or expose an indexed, read-only copy in this run."""
    label = ('Previous assessment with verified mappings and unresolved causal proof'
             if pending_proof else 'Accepted assessment from the previous round')
    encoded = json.dumps(raw, ensure_ascii=False)
    if len(encoded.encode()) <= INLINE_ASSESSMENT_BYTES:
        return '\n' + label + ':\n' + encoded

    lines, index = [], []

    def append(pointer, row, units=()):
        lines.append(pointer)
        first = len(lines) + 1
        lines.extend(json.dumps(row, ensure_ascii=False, indent=2).split('\n'))
        index.append({'pointer': pointer, 'unit_ids': list(units), 'start': first, 'end': len(lines)})

    for key, value in raw.items():
        if key == 'impact' and isinstance(value, dict):
            for section, content in value.items():
                if section in ('evidence', 'proof_steps') and isinstance(content, list):
                    for i, row in enumerate(content):
                        append(f'/impact/{section}/{i}', row)
                else:
                    append('/impact/' + section, content)
        elif key in ('evidence', 'proof_steps') and isinstance(value, list):
            for i, row in enumerate(value):
                append(f'/{key}/{i}', row)
        elif key in ('units', 'proof_groups'):
            for i, row in enumerate(value):
                append(f'/{key}/{i}', row, [row['id']] if key == 'units' else row['unit_ids'])
        elif key == 'scope_closure':
            for i, row in enumerate(value['units']):
                append(f'/scope_closure/units/{i}', row, [row['unit_id']])
        else:
            append('/' + key, value)
    from .output_budget import write_text
    write_text(path, '\n'.join(lines) + '\n')
    return ('\n' + label + '. Read only sections needed to repair '
            'the reported gaps with aosp_read_file, in small line ranges, from this run file: '
            + str(path) + '\n' + json.dumps(index, ensure_ascii=False))



def _linked_causal_citations(impact, chain):
    evidence = impact.get('evidence')
    if not isinstance(evidence, list):
        return set()
    citations = set()
    for role in ('donor_fault_evidence', 'donor_fix_evidence',
                 'target_fault_evidence', 'target_harm_evidence'):
        indices = chain.get(role)
        if not isinstance(indices, list):
            continue
        for index in indices:
            if type(index) is int and 1 <= index <= len(evidence) and isinstance(evidence[index - 1], dict):
                item = evidence[index - 1]
                citations.add((role, digest({key: item.get(key) for key in
                    ('revision', 'path', 'line_start', 'line_end', 'excerpt')})))
    return citations


def _require_citations_for_cleared_behavior(raw, candidate):
    prior = raw.get('impact', raw)
    impact = candidate.get('impact', candidate)
    if not isinstance(prior, dict) or not isinstance(impact, dict) or impact.get('status') != 'AFFECTED':
        return
    previous_chain = prior.get('causal_chain')
    chain = impact.get('causal_chain')
    if (isinstance(previous_chain, dict) and previous_chain.get('external_behavior_assumptions')
            and isinstance(chain, dict) and not chain.get('external_behavior_assumptions')
            and not _linked_causal_citations(impact, chain) - _linked_causal_citations(prior, previous_chain)):
        error = AssessmentError('clearing behavior assumptions while retaining AFFECTED requires '
                                'a new or corrected citation linked to causal_chain '
                                '(donor_fault_evidence, donor_fix_evidence, target_fault_evidence, or target_harm_evidence), '
                                'or report UNKNOWN')
        error.diagnostic = {'category': 'EVIDENCE_UNGROUNDED', 'path': '/causal_chain', 'message': str(error)}
        raise error


def _changes(raw, repair):
    """Resolve stable unit IDs against the immutable base, then use one pointer validator."""
    groups = repair.get('unit_repairs', [])
    changes = list(repair['replacements'])
    if len(changes) + sum(len(group['changes']) for group in groups) > MAX_REPAIR_FIELDS:
        raise AssessmentError(f'assessment correction exceeds {MAX_REPAIR_FIELDS} total field changes')
    if not groups:
        return changes
    units = raw.get('units')
    if not isinstance(units, list):
        raise AssessmentError('unit_repairs requires a base units array')
    indices = {}
    for i, unit in enumerate(units):
        if isinstance(unit, dict) and isinstance(unit.get('id'), str):
            indices.setdefault(unit['id'], []).append(i)
    seen = set()
    for group in groups:
        ident = group['unit_id']
        if ident in seen or len(indices.get(ident, ())) != 1:
            raise AssessmentError('unit_repairs needs a unique, unrepeated base unit ID: ' + ident)
        seen.add(ident)
        for change in group['changes']:
            path = change['path']
            if not path.startswith('/'):
                raise AssessmentError('unit repair needs a relative JSON pointer starting with /')
            changes.append({**change, 'path': f'/units/{indices[ident][0]}' + path})
    return changes


def _can_clear_gap(candidate):
    impact = candidate.get('impact')
    if not isinstance(impact, dict) or impact.get('status') not in ('AFFECTED', 'NOT_AFFECTED', 'ALREADY_FIXED'):
        return False
    steps = impact.get('proof_steps')
    return (isinstance(steps, list) and bool(steps) and
            all(isinstance(step, dict) and step.get('resolved') is True and step.get('evidence')
                for step in steps))


def apply_repair(raw, repair, *, schema=ASSESSMENT_RESPONSE_SCHEMA):
    """Atomic replacement of existing fields (or optional top-level sections).

    No files, commands or controller-derived fields are addressable. Even a
    structurally valid result must pass the full mapping/scope/causal pipeline.
    """
    if len(json.dumps(repair, ensure_ascii=False, separators=(',', ':')).encode()) > MAX_REPAIR_BYTES:
        raise AssessmentError(f'assessment correction exceeds {MAX_REPAIR_BYTES} bytes')
    _shape(repair, REPAIR_SCHEMA)
    if repair['base_sha256'] != digest(raw):
        raise AssessmentError('assessment correction refers to a stale base_sha256')
    candidate, paths = deepcopy(raw), []
    def pointer(path):
        if not path.startswith('/') or re.search(r'~(?![01])', path):
            raise AssessmentError('invalid assessment correction JSON pointer: ' + path)
        return [p.replace('~1', '/').replace('~0', '~') for p in path[1:].split('/')]

    def register(parts, path):
        if any(parts[:len(old)] == old or old[:len(parts)] == parts for old in paths):
            raise AssessmentError('overlapping assessment corrections: ' + path)
        paths.append(parts)

    for change in _changes(raw, repair):
        path = change['path']
        parts = pointer(path)
        if parts[0] not in schema['properties']:
            raise AssessmentError('correction cannot set controller-derived or unknown fields: ' + path)
        register(parts, path)
        try:
            def invalid_constant(value):
                raise ValueError('non-JSON constant ' + value)
            parent = candidate
            for part in parts[:-1]:
                if isinstance(parent, list):
                    if not re.fullmatch(r'0|[1-9][0-9]*', part):
                        raise ValueError('invalid array index')
                    parent = parent[int(part)]
                else:
                    parent = parent[part]
            key = parts[-1]
            existing_value = None
            if isinstance(parent, list):
                if not re.fullmatch(r'0|[1-9][0-9]*', key):
                    raise ValueError('invalid array index')
                existing_value = parent[int(key)]
            elif isinstance(parent, dict) and (key in parent or len(parts) == 1):
                existing_value = parent.get(key)
            else:
                raise ValueError('replacement path does not exist')
            try:
                value = json.loads(change['value_json'], parse_constant=invalid_constant)
            except json.JSONDecodeError:
                if isinstance(existing_value, str):
                    value = change['value_json']
                else:
                    raise
            if isinstance(parent, list):
                parent[int(key)] = value
            else:
                parent[key] = value
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise AssessmentError(f'invalid assessment correction at {path}: {exc}') from exc
    for move in repair.get('moves', []):
        source, destination = pointer(move['from']), pointer(move['path'])
        register(source, move['from']); register(destination, move['path'])
        try:
            parent, source_schema = candidate, schema
            for part in source[:-1]:
                if not isinstance(parent, dict):
                    raise ValueError('moves cannot remove array entries or renumber evidence')
                parent = parent[part]
                source_schema = source_schema.get('properties', {}).get(part, {})
            if (not isinstance(parent, dict) or source[-1] not in parent
                    or source_schema.get('additionalProperties') is not False
                    or source[-1] in source_schema.get('properties', {})):
                raise ValueError('only schema-rejected extra fields can be moved')
            target, target_schema = candidate, schema
            for part in destination[:-1]:
                target = target[part]
                target_schema = target_schema.get('properties', {}).get(part, {})
            if (not isinstance(target, dict) or destination[-1] in target
                    or destination[-1] not in target_schema.get('properties', {})):
                raise ValueError('move destination must be an absent declared field')
            target[destination[-1]] = parent.pop(source[-1])
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise AssessmentError(
                f'invalid content-preserving field move: {exc}; source {move["from"]}, '
                f'destination {move["path"]}. Use replacements for existing fields within array items.'
            ) from exc
    if repair.get('retire_causal_claim'):
        # This is not a generic delete operation. A failed AFFECTED argument
        # remains in the immutable base; a new UNKNOWN report must explicitly
        # retain a material unresolved premise and pass the full proof checker.
        impact = candidate.get('impact', candidate)
        impact_schema = schema['properties'].get('impact', schema)
        if (not isinstance(impact, dict) or impact.get('status') != 'UNKNOWN'
                or 'causal_chain' not in impact
                or 'causal_chain' not in impact_schema.get('properties', {})
                or 'causal_chain' in impact_schema.get('required', [])
                or not any(step.get('resolved') is False for step in impact.get('proof_steps', [])
                           if isinstance(step, dict))):
            raise AssessmentError('retiring a causal claim requires UNKNOWN with an explicit unresolved proof step')
        del impact['causal_chain']
    # A null replacement is not a generic delete. Retire only an existing
    # optional gap after its report is determinate. The caller still checks
    # every mandatory proof, causal premise and pinned citation.
    if (['impact_gap'] in paths and isinstance(raw.get('impact_gap'), dict)
            and candidate.get('impact_gap') is None and 'impact_gap' not in schema.get('required', [])
            and _can_clear_gap(candidate)):
        del candidate['impact_gap']
    _shape(candidate, schema)
    if repair.get('unit_repairs'):
        before = [u.get('id') if isinstance(u, dict) else None for u in raw['units']]
        if [u['id'] for u in candidate['units']] != before:
            raise AssessmentError('cannot rename or reorder units while applying ID-based corrections')
    _require_citations_for_cleared_behavior(raw, candidate)
    return candidate


def _move_options(raw, schema):
    """Give examples of legal same-name moves in the actual object shape."""
    from jsonschema import Draft202012Validator

    extra, absent = {}, {}

    def visit(value, definition, path):
        if not isinstance(value, dict) or definition.get('type') != 'object':
            return  # The move protocol never traverses arrays.
        fields = definition.get('properties', {})
        for name, field in fields.items():
            pointer = path + '/' + name.replace('~', '~0').replace('/', '~1')
            if name in value:
                visit(value[name], field, pointer)
            else:
                absent.setdefault(name, []).append((pointer, field))
        if definition.get('additionalProperties') is False:
            for name in value.keys() - fields.keys():
                pointer = path + '/' + name.replace('~', '~0').replace('/', '~1')
                extra.setdefault(name, []).append((pointer, value[name]))

    visit(raw, schema, '')
    options = []
    for name in sorted(extra.keys() & absent.keys()):
        for source, value in sorted(extra[name], key=lambda row: row[0]):
            for destination, field in absent[name]:
                if Draft202012Validator(field).is_valid(value):
                    options.append({'from': source, 'path': destination})
                    if len(options) == 8:
                        return options
    return options


def repair_prompt(raw, error, *, schema=ASSESSMENT_RESPONSE_SCHEMA):
    options = json.dumps(_move_options(raw, schema), ensure_ascii=False)
    guidance = ''
    if isinstance(raw.get('units'), list):
        guidance = ('For edits to several fields of one unit, prefer unit_repairs grouped by its stable id. '
                    'Use replacements: [] if all changes are grouped. An example group is '
                    '{"unit_id":"<existing id>","changes":[{"path":"/targets/0/line_end","value_json":"42"}]}. '
                    'Each path is relative to its unit. Never repeat a group or rename units.\n')
    if 'impact_gap' in schema['properties']:
        guidance += ('Only /impact_gap can be retired with value_json "null" after resolving all proof steps '
                     'with evidence and a determinate decision. Keep unresolved material premises UNKNOWN. '
                     'State unperformed optional device checks in limitations.\n')
    return f'''Correct the current read-only assessment using small field replacements.
Current base_sha256: {digest(raw)}
Validation errors: {error}
The base is your last assessment with all successfully applied corrections, not a new investigation.
Keep the whole correction within {MAX_REPAIR_BYTES} UTF-8 bytes and {MAX_REPAIR_FIELDS} field changes total.
{guidance}Return only base_sha256 and replacements for a flat replacement-only repair. Each replacement has a
JSON pointer path (zero-based array
indices, e.g. /units/0/targets/1/line_end) and value_json containing the JSON-encoded new value.
Replace only incorrect fields or entries. Do not re-emit unchanged units, quotations or proof groups.
To add array entries, replace that array with its existing entries and the additions. A pointer to
an index outside the existing array cannot be replaced. Preserve indices referenced by other fields.
Optional top-level sections may be added. Do not overlap replacement paths. If an attempted correction
was rejected structurally or had a stale hash, NONE of that attempt's replacements were applied.
For a schema-rejected extra object field in the wrong place, optional moves may relocate its unchanged
value: {{"from":"/wrong_field","path":"/correct_parent/field"}}. The destination must be an absent
declared field. Moves only traverse object fields and cannot overwrite a field.
Legal same-name move options for this base: {options}. Use replacements for existing fields within array items;
for example, update the group's existing support_links array while preserving unrelated links.
To omit an edit entry with no required write, replace the edits array with the remaining entries.
Only when a material premise really remains unresolved, update status and proof_steps to UNKNOWN;
retire_causal_claim:true may then retire the former AFFECTED-only causal_chain. The original claim
stays in the saved base report. It cannot remove claims while retaining AFFECTED or NOT_AFFECTED.
If you clear a behavior assumption and retain AFFECTED, link a new or corrected citation to the
affected causal role. If the material premise remains unverified, set that proof step unresolved.
Address all reported locations, including duplicate quotations in other sections. Read the pinned source
only where needed. For an absent or invalid path, find the actual pinned path and update all affected
references and their ranges and excerpts. Imports/includes/fields use data_or_configuration.
If an evidence entry is a reference, fix the referenced unit evidence or change the index.
Function ranges must stay within the file. Use the declaration or a narrow Java range entirely
inside the actual named method. Do not widen a mapping merely to silence a validator.
The merged document must still cover every unit and pass ALL original evidence, scope and causal checks.
Unresolved facts must remain UNKNOWN. Do not edit source files or claim successful validation.
'''
