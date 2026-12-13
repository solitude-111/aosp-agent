"""Candidate-side proof for mappings whose donor spelling does not survive."""
from bisect import bisect_right
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

from .activation_flow import branches, compact, literal_truth, ts_key, txt, walk
from .diff_prompts import LINE, STRING, array, enum, obj
from .engine import AssessmentError, _is_test_or_fixture_path
from .git_policy import OFFLINE_GIT_ENV
from .hunk_scope import READ_DEPENDENCY_CHANGE, change_blocks
from .java_regions import CALLABLES, JavaSource, TYPES, TYPE_DECLARATIONS, mapped_name, method_name, owner as _owner
from .location_regions import import_changes, import_key, inside_java_imports, type_path
from .mapping_plan import _excerpt, _shape
from .patches import split_hunks, text_hunks


REVIEW_SCHEMA = obj({'regions': array(obj({
    'id': STRING, 'verdict': enum('COVERED', 'UNRESOLVED'), 'reason': STRING,
    'candidate_lines': array(LINE),
}))})
REVIEW_SCHEMA['properties']['regions']['items']['properties']['state_evidence'] = array(LINE)
REVIEW_SCHEMA['properties']['regions']['items']['properties']['needed_target_citations'] = array(LINE)
REVIEW_SCHEMA['properties']['regions']['items']['properties']['removed_baseline_lines'] = array(LINE)
REVIEW_SCHEMA['properties']['regions']['items']['properties']['absence_citations'] = array(LINE)
REVIEW_SCHEMA['properties']['regions']['items']['properties']['donor_obligations'] = array(obj({
    'id': STRING, 'verdict': enum('COVERED', 'MISSING', 'UNRESOLVED', 'TARGET_ADAPTED', 'OTHER_REGION'), 'reason': STRING,
    'candidate_lines': array(LINE), 'baseline_lines': array(LINE),
}))
MAX_CONTEXT = 64 * 1024
STATEMENTS = {'if_statement', 'return_statement', 'throw_statement',
              'expression_statement', 'local_variable_declaration'}


def _direct_sites(source, method, blocks, region, baseline_bounds=None):
    low, high = baseline_bounds or (region['line_start'], region['line_end'])
    changed = set().union(*(lines for first, last, lines in blocks
                            if low <= first <= last <= high))
    return sorted({source.first(node) for node in walk(method)
                   if node.type in STATEMENTS and source.first(node) in changed
                   and _owner(node, CALLABLES) == method})


def _calls(source, name):
    return [node for node in walk(source.tree.root_node) if node.type == 'method_invocation'
            and txt(node.child_by_field_name('name')) == name]


def _guard(source, node, target, changed):
    statement = node.parent
    block = statement.parent
    caller = _owner(node, {'method_declaration', 'constructor_declaration'})
    if (statement.type != 'expression_statement' or block.type != 'block' or not caller
            or block != caller.child_by_field_name('body') or _owner(node, TYPES) != _owner(target, TYPES)
            or txt(node.child_by_field_name('object')) not in ('', 'this')):
        return None
    siblings = [child for child in block.named_children if not child.type.endswith('_comment')]
    index = siblings.index(statement)
    if not index or siblings[index - 1].type != 'if_statement':
        return None
    guard = check = siblings[index - 1]
    for _ in range(3):
        condition, consequence, alternative = branches(check)
        if (not condition or literal_truth(txt(condition)) is not None or alternative
                or source.first(check) not in changed):
            return None
        step = (next((child for child in consequence.named_children if not child.type.endswith('_comment')), None)
                if consequence and consequence.type == 'block' else consequence)
        if not step or source.first(step) not in changed:
            return None
        if step.type == 'return_statement':
            return {'guard': source.snippet(guard), 'call': source.snippet(node)}
        if step.type != 'if_statement':
            return None
        check = step
    return None


def _guarded_callers(before, after, baseline_method, candidate_method, blocks):
    name = txt(candidate_method.child_by_field_name('name'))
    calls = _calls(after, name)
    changed = set().union(*(lines for _, _, lines in blocks))
    guarded = [_guard(after, node, candidate_method, changed) for node in calls]
    unguarded = [after.first(node) for node, guard in zip(calls, guarded) if guard is None]
    if unguarded:
        return None, 'candidate calls without a newly added preceding exit guard at lines ' + ', '.join(map(str, unguarded[:8]))
    modifiers = next((node for node in candidate_method.named_children if node.type == 'modifiers'), None)
    baseline_modifiers = next((node for node in baseline_method.named_children if node.type == 'modifiers'), None)
    for source, mods in ((before, baseline_modifiers), (after, modifiers)):
        if not mods or not any(node.type == 'private' for node in mods.children):
            return None, 'caller proof requires a private Java method with a closed local set of direct callers'
        declarations = [n for n in walk(source.tree.root_node) if n.type == 'method_declaration'
                        and txt(n.child_by_field_name('name')) == name]
        if len(declarations) != 1 or any(
                n.type == 'method_reference' and re.search(r'\b' + re.escape(name) + r'\b', txt(n))
                for n in walk(source.tree.root_node)):
            return None, 'caller proof cannot resolve overloads or method references'
    old_calls = _calls(before, name)
    if not calls or len(calls) > 6 or len(calls) != len(old_calls):
        return None, 'caller proof requires a small unchanged set of local call edges'

    def owners(nodes):
        return Counter(ts_key(owner) for node in nodes
                       if (owner := _owner(node, {'method_declaration', 'constructor_declaration'})))
    if owners(calls) != owners(old_calls):
        return None, 'candidate changes the set of caller functions'
    old_callers = {ts_key(owner): owner for node in old_calls
                   if (owner := _owner(node, {'method_declaration', 'constructor_declaration'}))}
    for node, edge in zip(calls, guarded):
        caller = _owner(node, {'method_declaration', 'constructor_declaration'})
        edge['caller_baseline'] = before.snippet(old_callers[ts_key(caller)])
        edge['caller_candidate'] = after.snippet(caller)
    return guarded, None


def _parse_path(agent, path, hunks):
    if not path.endswith('.java') or not hunks:
        return None
    baseline = agent._artifact_baseline_text(path)
    candidate = agent.worktree / path
    if (baseline is None or candidate.is_symlink() or not candidate.is_file()
            or candidate.stat().st_size > 4 * 1024 * 1024):
        return None
    before, after = JavaSource(path, baseline), JavaSource(path, candidate.read_text())
    if before.tree.root_node.has_error or after.tree.root_node.has_error:
        return None
    blocks = [(first, last, {row['new_line'] for row in rows if row['marker'] == '+'})
              for unit in hunks for first, last, rows in change_blocks(unit['patch'])]
    return before, after, blocks


def _bound_private_helpers(before, after, method, blocks, peers):
    changed_members = {line for first, last, lines in blocks
                       if any(peer.get('region_kind') == 'member_insertion'
                              and peer['line_start'] <= first <= last <= peer['line_end'] for peer in peers)
                       for line in lines}
    if not changed_members:
        return []
    prior = {ts_key(n) for n in before.methods}
    type_owner = _owner(method, TYPE_DECLARATIONS)
    declarations = [n for n in after.methods if _owner(n, TYPE_DECLARATIONS) == type_owner]
    counts = Counter(map(method_name, declarations))
    edges = []
    for helper in declarations:
        name = method_name(helper)
        modifiers = next((n for n in helper.named_children if n.type == 'modifiers'), None)
        if (after.first(helper) not in changed_members or ts_key(helper) in prior or counts[name] != 1
                or modifiers is None or not any(n.type == 'private' for n in modifiers.children)):
            continue
        calls = _calls(after, name)
        if (len(calls) == 1 and _owner(calls[0], CALLABLES) == method
                and txt(calls[0].child_by_field_name('object')) in ('', 'this')
                and len(calls[0].child_by_field_name('arguments').named_children)
                == len(helper.child_by_field_name('parameters').named_children)
                and not any(n.type == 'method_reference' and re.search(r'\b' + re.escape(name) + r'\b', txt(n))
                            for n in walk(after.tree.root_node))):
            edges.append({'call': after.snippet(calls[0]), 'helper': after.snippet(helper)})
    return edges


def _method_evidence(before, after, blocks, region, *, peers=()):
    start, end = region['line_start'], region['line_end']
    typed = region.get('region_kind') in ('method', 'constructor')
    methods = before.overlapping_callables(start, end) if typed else before.overlapping_methods(start, end)
    named = [m for m in methods if method_name(m) == mapped_name(region['symbol'])]
    baseline_bounds = None
    if len(methods) == 1 and before.first(methods[0]) <= start <= end <= before.last(methods[0]):
        old = before.enclosing_callable(start, end)
        if old is None:
            return None, 'map each Java method separately with its pinned declaration and range'
        # Credit edits anywhere inside this sole mapped method even if the
        # location mapping quoted only a narrower sub-range inside its body.
        baseline_bounds = (before.first(old), before.last(old))
    elif len(named) == 1:
        # Older saved plans can span siblings. Credit only the named
        # declaration's intersection with the pinned mapping.
        old = named[0]
        region = {**region, 'line_start': max(start, before.first(old)),
                  'line_end': min(end, before.last(old))}
    else:
        return None, 'map each Java method separately with its pinned declaration and range'
    identity = ts_key(old)
    matches = [m for m in (after.callables if typed else after.methods) if ts_key(m) == identity]
    if len(matches) != 1:
        return None, 'candidate has no uniquely corresponding Java method'
    new = matches[0]
    detail = {'baseline': before.snippet(old), 'candidate': after.snippet(new),
              'effective_range': [region['line_start'], region['line_end']]}
    direct = _direct_sites(after, new, blocks, region, baseline_bounds=baseline_bounds)
    if direct:
        if helpers := _bound_private_helpers(before, after, new, blocks, peers):
            detail['bound_private_helpers'] = helpers
        return {**detail, 'kind': 'direct_edit', 'added_executable_lines': direct}, None
    if region.get('region_kind') == 'constructor':
        return None, 'constructor coverage requires a changed executable statement in the pinned region'
    calls, error = _guarded_callers(before, after, old, new, blocks)
    return (None, error) if error else ({**detail, 'kind': 'guarded_callers', 'call_edges': calls}, None)


def _import_evidence(before, after, hunks, region, donor_patch, *, peer_regions=(), import_regions=()):
    expected = import_changes(donor_patch)
    changed = {'+': set(), '-': set()}
    implementation = {'+': set(), '-': set()}
    # A single donor edit may have several disjoint import anchors. Count a
    # changed block once and never include the space between those anchors.
    anchors = [region]
    if expected:
        anchors.extend(r for r in import_regions if r.get('action') == 'edit'
                       and r.get('status') == 'AFFECTED' and r.get('path') == region.get('path')
                       and r.get('unit_id') == region.get('unit_id'))
    for hunk in hunks:
        for first, last, rows in change_blocks(hunk['patch']):
            if any(r['line_start'] <= first <= last <= r['line_end'] for r in anchors):
                lines = changed
            elif not expected and any(first <= peer['line_end'] and last >= peer['line_start']
                                      for peer in peer_regions):
                # A contiguous block can include a neighboring comment or
                # caller edit. These lines give context to semantic review.
                lines = implementation
            else:
                continue
            for row in rows:
                marker = row['marker']
                if marker in lines and row['text'].strip():
                    lines[marker].add(row['new_line' if marker == '+' else 'old_line'])
    nodes = {marker: [n for n in source.imports
                       if any(source.first(n) <= line <= source.last(n) for line in changed[marker])]
             for marker, source in (('-', before), ('+', after))}
    actual = {marker: Counter(import_key(node) for node in entries) for marker, entries in nodes.items()}
    neutral = actual['+'] & actual['-']
    for marker in changed:
        actual[marker] -= neutral
        skipped = neutral.copy()
        relevant = []
        for node in nodes[marker]:
            key = import_key(node)
            if skipped[key]:
                skipped[key] -= 1
            else:
                relevant.append(node)
        nodes[marker] = relevant
    if expected:
        after_counts = Counter(import_key(n) for n in after.imports)
        if any(after_counts[key] > 1 for key in actual['+']):
            return None, 'duplicate added import declaration in target file'
        donor_neutral = expected['+'] & expected['-']
        required = {'+': expected['+'] - donor_neutral - Counter(import_key(n) for n in before.imports),
                    '-': expected['-'] - donor_neutral}
        if any(required[m].total() > actual[m].total() for m in changed):
            return None, 'candidate does not supply the required import changes inside the pinned region'
    if not any(actual.values()):
        return None, 'no changed import declaration inside the pinned region'
    detail = {'kind': 'import_edit',
              'exact': bool(expected) and all(not (required[m] - actual[m]) for m in changed),
              'removed_imports': [before.snippet(n) for n in nodes['-']],
              'added_imports': [after.snippet(n) for n in nodes['+']]}
    if not expected:
        uses = []
        for node in nodes['+']:
            name = import_key(node).rstrip(';').rsplit('.', 1)[-1].strip()
            if name == '*':
                continue  # The review checks wildcard imports against the actual APIs used.
            references = sorted({after.first(other) for other in walk(after.tree.root_node)
                                 if other.type in ('identifier', 'type_identifier') and txt(other) == name
                                 and after.first(other) in implementation['+']
                                 and _owner(other, TYPE_DECLARATIONS) is not None})
            if not references:
                return None, f'supporting import {name} lacks a changed reference in mapped code for this file'
            uses.extend({'side': '+', 'name': name, 'line': line} for line in references)
        detail['supporting_import'] = True
        detail['supporting_import_uses'] = uses
        detail['supporting_code_changes'] = {}
        for side, marker, source in (('baseline', '-', before), ('candidate', '+', after)):
            lines = source.text.splitlines()
            detail['supporting_code_changes'][side] = [
                {'line': line, 'excerpt': lines[line - 1]}
                for line in sorted(implementation[marker])[:16]]
    return detail, None


def _type_header_evidence(before, after, blocks, region):
    def declarations(source):
        return [n for n in walk(source.tree.root_node)
                if n.type in TYPE_DECLARATIONS and method_name(n) == region['symbol']]
    old = [n for n in declarations(before)
           if (bounds := before.header_bounds(n)) and bounds[0] <= region['line_start'] <= region['line_end'] <= bounds[1]]
    if len(old) != 1:
        return None, 'type header requires one pinned declaration'
    new = [n for n in declarations(after) if ts_key(n) == ts_key(old[0])]
    if len(new) != 1 or not (header := after.header_bounds(new[0])):
        return None, 'candidate type header is ambiguous or unavailable'
    changed = sorted({line for first, last, lines in blocks
                      if region['line_start'] <= first <= last <= region['line_end']
                      for line in lines if header[0] <= line <= header[1]})
    if not changed:
        return None, 'no changed declaration lines inside the candidate type header'
    lines = after.text.splitlines()
    return {'kind': 'type_header_edit', 'candidate_lines': changed,
            'candidate': {'first_line': header[0], 'last_line': header[1],
                          'excerpt': '\n'.join(lines[header[0] - 1:header[1]])}}, None


def _member_evidence(before, after, blocks, region):
    from .location_regions import type_path
    start, end = region['insertion_lines']
    peers = [n for n in before.callables if type_path(_owner(n, TYPE_DECLARATIONS)) == region['type_path']]
    left = [n for n in peers if before.last(n) == start - 1]
    right = [n for n in peers if before.first(n) == end]
    if len(left) != 1 or len(right) != 1:
        return None, 'baseline member boundary is ambiguous'
    after_left = [n for n in after.callables if ts_key(n) == ts_key(left[0])]
    after_right = [n for n in after.callables if ts_key(n) == ts_key(right[0])]
    if len(after_left) != 1 or len(after_right) != 1:
        return None, 'candidate no longer has the pinned neighboring declarations'
    # Git may group the inserted helper with a preceding caller edit. Bind
    # the new declaration to the AST neighbors instead of the diff offset.
    changed = set().union(*(lines for _, _, lines in blocks))
    old = {ts_key(node) for node in before.callables}
    members = [after.snippet(n) for n in after.callables
               if after.first(n) in changed and ts_key(n) not in old
               and n.parent == after_left[0].parent == after_right[0].parent
               and after.last(after_left[0]) < after.first(n) <= after.last(n) < after.first(after_right[0])]
    if not members:
        return None, 'no new callable declaration at the pinned member boundary'
    return {'kind': 'member_insertion', 'members': members,
            'candidate_lines': [m['first_line'] for m in members]}, None


def _pinned_receiver(agent, targets, source, type_name):
    from .activation_binding import package_name
    imports = [compact(node).removeprefix('import').removesuffix(';') for node in source.imports]
    explicit = [name for name in imports if name.rsplit('.', 1)[-1] == type_name]
    if len(explicit) > 1:
        return None
    namespace = package_name(source.tree)
    qualified = explicit[0] if explicit else '.'.join(filter(None, (namespace, type_name)))
    suffix = '/' + qualified.replace('.', '/') + '.java'
    paths = {row['path'] for row in targets if row['action'] == 'read_dependency' and row['path'].endswith(suffix)}
    if len(paths) != 1:
        return None
    path = paths.pop()
    prefix = agent.mapping_repository + '/'
    if path.startswith(prefix):
        raw = agent._artifact_baseline_text(path[len(prefix):])
    elif agent.location_handoff is not None:
        raw = agent.location_handoff.target_content(path)
    else:
        return None
    if raw is None:
        return None
    pinned = JavaSource(path, raw)
    declarations = [n for n in pinned.tree.root_node.named_children
                    if n.type == 'class_declaration' and method_name(n) == type_name]
    if (pinned.tree.root_node.has_error or len(declarations) != 1
            or '.'.join(filter(None, (package_name(pinned.tree), type_name))) != qualified):
        return None
    declaration = declarations[0]
    if declaration.child_by_field_name('superclass') is not None:
        return None
    body = declaration.child_by_field_name('body')
    names = {method_name(n) for n in body.named_children if n.type == 'method_declaration'}
    return path, names, pinned.text.splitlines()[pinned.first(declaration) - 1:pinned.first(body)]


def _absent_api_block(agent, targets, source, target, block):
    start, end = block['line_start'], block['line_end']
    if not any(t['action'] == 'read_dependency' and t['path'] == target
               and t['line_start'] <= start <= end <= t['line_end'] for t in targets):
        return None
    methods = source.overlapping_methods(start, end)
    if len(methods) != 1 or any(r['marker'] == '-' for h in text_hunks(block['patch']) for r in h['lines']):
        return None
    old = methods[0]
    params = {txt(n.child_by_field_name('name')): txt(n.child_by_field_name('type'))
              for n in old.child_by_field_name('parameters').named_children if n.type == 'formal_parameter'}
    added = '\n'.join(r['text'] for h in text_hunks(block['patch']) for r in h['lines'] if r['marker'] == '+')
    donor = JavaSource('DonorBlock.java', 'class DonorBlock { void check() {\n' + added + '\n} }')
    if donor.tree.root_node.has_error or len(donor.methods) != 1:
        return None
    proof = []
    for stmt in donor.methods[0].child_by_field_name('body').named_children:
        if stmt.type.endswith('_comment'):
            continue
        if stmt.type != 'if_statement':
            return None
        condition, body, other = branches(stmt)
        if other is not None or compact(body) not in ('{returnfalse;}', 'returnfalse;'):
            return None
        calls = [(txt(n.child_by_field_name('object')), txt(n.child_by_field_name('name')), n)
                 for n in walk(condition) if n.type == 'method_invocation']
        receivers = {receiver for receiver, _, _ in calls if receiver}
        if len(receivers) != 1 or not receivers <= params.keys():
            return None
        receiver = next(iter(receivers))
        type_name = params[receiver]
        if not re.fullmatch(r'[A-Za-z_$][\w$]*', type_name):
            return None
        if any(method_name(n) == receiver for n in walk(old.child_by_field_name('body'))
               if n.type in ('variable_declarator', 'formal_parameter', 'catch_formal_parameter')):
            return None
        pinned = _pinned_receiver(agent, targets, source, type_name)
        if pinned is None:
            return None
        path, members, declaration = pinned
        selected = {name for obj, name, _ in calls if obj == receiver}
        if (not selected or selected & members
                or any(n.child_by_field_name('arguments').named_children for obj, _, n in calls if obj == receiver)):
            return None
        proof.append({'path': path, 'declaration': '\n'.join(declaration), 'receiver': receiver,
                      'type': type_name, 'missing_members': sorted(selected), 'source_check': txt(stmt),
                      'target_range': [start, end]})
    return proof or None


def mixed_java_block_evidence(agent, hunk, path, baseline, hunks, edits, outside):
    """Require separate pinned evidence and semantic review for mixed donor blocks."""
    plan = agent.mapping_plan.data()
    unit = next(row for row in plan['assessment']['units'] if row['id'] == hunk['id'])
    target = agent.mapping_repository + '/' + path
    candidate = agent.worktree / path
    if candidate.is_symlink() or not candidate.is_file() or candidate.stat().st_size > 4 * 1024 * 1024:
        return None
    before, after = JavaSource(path, '\n'.join(baseline)), JavaSource(path, candidate.read_text())
    if before.tree.root_node.has_error or after.tree.root_node.has_error:
        return None
    changes = [b for item in hunks for b in change_blocks(item['patch'])]
    if any(any(first <= block['line_end'] and block['line_start'] <= last for first, last, _ in changes)
           for block in outside):
        return None
    skipped = [_absent_api_block(agent, unit['targets'], before, target, block) for block in outside]
    if not all(skipped):
        return None
    members = []
    baseline_keys = {ts_key(n) for n in before.callables}
    for block in edits:
        line = block['line_start']
        donor_lines = [r for h in text_hunks(block['patch']) for r in h['lines']]
        if line != block['line_end'] or any(r['marker'] == '-' for r in donor_lines):
            return None
        containing = [n for n in walk(before.tree.root_node) if n.type in TYPE_DECLARATIONS
                      and before.first(n) < line <= before.last(n)]
        if not containing:
            return None
        owner_path = type_path(containing[-1])
        donor_text = '\n'.join(r['text'] for r in donor_lines if r['marker'] == '+')
        donor = JavaSource('DonorMembers.java', 'class DonorMembers {\n' + donor_text + '\n}')
        if donor.tree.root_node.has_error or not donor.methods:
            return None
        changed = {r['new_line'] for first, last, rows in changes if first == last == line
                   for r in rows if r['marker'] == '+'}
        new_methods = [n for n in after.methods if ts_key(n) not in baseline_keys and after.first(n) in changed
                       and type_path(_owner(n, TYPE_DECLARATIONS)) == owner_path]
        names = Counter(method_name(n) for n in donor.methods)
        if Counter(method_name(n) for n in new_methods) != names:
            return None
        members.extend(after.snippet(n) for n in new_methods)
    return {'members': members, 'absent_source_checks': [entry for group in skipped for entry in group],
            'pin': plan['targets'][agent.mapping_repository],
            'candidate_lines': sorted({m['first_line'] for m in members})}


def _cpp_equivalent_evidence(agent, path, hunks, region):
    """Anchor a C/C++ substitute to semantic changes in one pinned declaration or region."""
    from .activation_binding import declarator_name, parse_source

    baseline = agent._artifact_baseline_text(path)
    candidate = agent.worktree / path
    if (baseline is None or candidate.is_symlink() or not candidate.is_file()
            or candidate.stat().st_size > 4 * 1024 * 1024):
        return None, 'bounded baseline and candidate C++ source is required'
    edited = candidate.read_text()
    _, before = parse_source(path, baseline)
    _, after = parse_source(path, edited)
    start, end = region['line_start'], region['line_end']
    symbol = re.sub(r'\s+', '', region['symbol'].split('(', 1)[0]).removeprefix('::')
    name = symbol.rsplit('::', 1)[-1]
    field_mapping = region.get('relationship') == 'data_or_configuration'
    file_test_scope = _is_test_or_fixture_path(path) and region['symbol'] in (Path(path).name, path)
    test_mapping = region.get('relationship') == 'test' or file_test_scope
    is_header = Path(path).suffix in ('.h', '.hh', '.hpp', '.hxx')

    def matches(declaration):
        declared = declarator_name(declaration, qualified=True).removeprefix('::')
        if declared == symbol or '::' in declared and declared.endswith('::' + symbol):
            return True
        if declared == name and '::' in symbol:
            enclosing = _owner(declaration, {'class_specifier', 'struct_specifier'})
            if enclosing is not None:
                owner_name = compact(enclosing.child_by_field_name('name'))
                if owner_name and symbol.rsplit('::', 2)[-2] == owner_name:
                    return True
        if test_mapping and declared in ('TEST', 'TEST_F', 'TEST_P', 'TYPED_TEST', 'TYPED_TEST_P'):
            parameters = declaration.child_by_field_name('parameters')
            return (parameters is not None and len(parameters.named_children) == 2
                    and (file_test_scope or txt(parameters.named_children[1]) == name))
        return False

    def any_top_level_decl(tree):
        for node in walk(tree.root_node):
            if node.has_error:
                continue
            parent = node.parent
            if parent is None or parent.type not in ('translation_unit', 'declaration_list', 'preproc_ifdef', 'preproc_if'):
                continue
            if node.type in ('function_definition', 'declaration'):
                declaration = node.child_by_field_name('declarator')
                if declaration is not None and declarator_name(declaration, qualified=True):
                    yield node

    def declarations(tree):
        for node in walk(tree.root_node):
            if node.has_error:
                continue
            if field_mapping:
                if node.type == 'type_definition' and txt(node.child_by_field_name('declarator')) == name:
                    node = node.child_by_field_name('type')
                    if node and node.type in ('struct_specifier', 'class_specifier') and node.child_by_field_name('body'):
                        yield node
                elif txt(node.child_by_field_name('name')) == name:
                    if node.type in ('struct_specifier', 'class_specifier') and node.child_by_field_name('body'):
                        yield node
                elif (node.type == 'declaration' and node.parent is not None
                      and node.parent.type in ('translation_unit', 'declaration_list', 'preproc_ifdef', 'preproc_if')
                      and node.child_by_field_name('declarator') is not None
                      and declarator_name(node.child_by_field_name('declarator')) == name):
                    yield node
            elif node.type in ('function_definition', 'declaration'):
                declaration = node.child_by_field_name('declarator')
                if (declaration is not None
                        and (node.type == 'function_definition' or declaration.type == 'function_declarator')
                        and matches(declaration)):
                    yield node

    # Work in UTF-8 byte offsets, as used by Tree-sitter's nodes.
    old_lines = [0, *(match.end() for match in re.finditer(b'\n', baseline.encode()))]
    new_lines = [0, *(match.end() for match in re.finditer(b'\n', edited.encode()))]
    before_declarations = list(declarations(before))
    old = []
    for node in before_declarations:
        first = bisect_right(old_lines, node.start_byte)
        last = bisect_right(old_lines, max(0, node.end_byte - 1))
        is_proto = node.type == 'declaration'
        if first <= start <= end <= last or (is_proto or is_header or test_mapping) and first <= end and start <= last:
            old.append(node)
    if file_test_scope and old:
        edits_in_range = [(first, last) for hunk in hunks for first, last, _ in change_blocks(hunk['patch'])
                          if start <= first <= last <= end]
        old = [node for node in old if edits_in_range and all(
            bisect_right(old_lines, node.start_byte) <= first <= last
            <= bisect_right(old_lines, max(0, node.end_byte - 1)) for first, last in edits_in_range)]
    if len(old) > 1:
        defs_only = [node for node in old if node.type == 'function_definition']
        if len(defs_only) == 1:
            old = defs_only
    region_rows = [row for hunk in hunks for first, last, rows in change_blocks(hunk['patch'])
                   if start - 1 <= first and last <= end + 1 for row in rows]
    if len(old) != 1:
        if len(old) == 0 and region_rows:
            region_added = {row['new_line'] for row in region_rows if row['marker'] == '+' and row.get('new_line') is not None}
            before_top_names = {declarator_name(n.child_by_field_name('declarator'), qualified=True)
                                for n in any_top_level_decl(before)}
            new_top_decls = [
                (n, bisect_right(new_lines, n.start_byte), bisect_right(new_lines, max(0, n.end_byte - 1)))
                for n in any_top_level_decl(after)
                if declarator_name(n.child_by_field_name('declarator'), qualified=True) not in before_top_names
            ]
            matching_new_top = [
                (n, nf, nl) for n, nf, nl in new_top_decls
                if any(nf <= ln <= nl for ln in region_added)
            ]
            non_comment_added = sorted({
                row['new_line'] for row in region_rows
                if row['marker'] == '+' and row.get('new_line') is not None
                and re.sub(r'/\*.*?\*/|//.*', '', row['text']).strip()
            })
            if non_comment_added and (matching_new_top or (is_header and not field_mapping)):
                impact = agent.record['assessment']
                b_lines = baseline.splitlines()
                e_lines = edited.splitlines()
                c_first = max(1, min(non_comment_added) - 2)
                c_last = min(len(e_lines), max(non_comment_added) + 2)
                return {
                    'kind': 'cpp_equivalent_direct_edit',
                    'added_executable_lines': non_comment_added if not field_mapping else [],
                    'changed_field_lines': non_comment_added if field_mapping else [],
                    'changed_signature_lines': [],
                    'removed_baseline_lines': [],
                    'baseline': {'first_line': start, 'excerpt': '\n'.join(b_lines[start - 1:end])},
                    'candidate': {'first_line': c_first, 'excerpt': '\n'.join(e_lines[c_first - 1:c_last])},
                    'target_fault': impact['causal_chain']['target_fault_state'],
                    'target_evidence': [entry for entry in impact['evidence'] if entry['revision'] == 'target'],
                    **({'verification_role': 'test'} if test_mapping else {}),
                }, None
        return None, 'C++ equivalent repair needs a uniquely named declaration enclosing the pinned edit region'
    prototype = not field_mapping and old[0].type == 'declaration'
    signature = compact(old[0].child_by_field_name('declarator'))
    after_declarations = list(declarations(after))
    fixed = [node for node in after_declarations
             if node.type == old[0].type and compact(node.child_by_field_name('declarator')) == signature]
    if not fixed and (not field_mapping or old[0].type == 'declaration') and len(before_declarations) == len(after_declarations) == 1:
        fixed = after_declarations
    if len(fixed) != 1:
        return None, 'C++ candidate does not retain a uniquely matching declaration'
    decl_start = max(start, bisect_right(old_lines, old[0].start_byte))
    decl_end = min(end, bisect_right(old_lines, max(0, old[0].end_byte - 1)))
    changed_rows = [row for hunk in hunks for first, last, rows in change_blocks(hunk['patch'])
                    if decl_start <= first <= last <= decl_end for row in rows]
    added = {row['new_line'] for row in changed_rows if row['marker'] == '+'}
    removed = {row['old_line'] for row in changed_rows if row['marker'] == '-'}
    executable = {'expression_statement', 'return_statement', 'if_statement', 'switch_statement',
                  'for_statement', 'while_statement', 'throw_statement', 'declaration'}

    def relevant(declaration):
        if prototype:
            return []
        body = declaration.child_by_field_name('body')
        if field_mapping:
            if body is not None:
                return [node for node in body.named_children if node.type == 'field_declaration' and not node.has_error]
            return [node for node in walk(declaration) if node.type == 'initializer_pair' or
                    (node.parent is not None and node.parent.type == 'initializer_list' and not node.has_error)]
        return [node for node in walk(body) if node.type in executable and not node.has_error]

    old_nodes, new_nodes = relevant(old[0]), relevant(fixed[0])
    old_counts = Counter(map(compact, old_nodes))
    new_counts = Counter(map(compact, new_nodes))
    added_lines = sorted({line for node in new_nodes if new_counts[compact(node)] > old_counts[compact(node)]
                          for line in (bisect_right(new_lines, node.start_byte),) if line in added})
    if test_mapping:
        added_lines = sorted(added.intersection({line for node in new_nodes
                             if new_counts[compact(node)] > old_counts[compact(node)]
                             for line in range(bisect_right(new_lines, node.start_byte),
                                               bisect_right(new_lines, max(0, node.end_byte - 1)) + 1)}))
    removed_lines = sorted({
        first for node in old_nodes if old_counts[compact(node)] > new_counts[compact(node)]
        for first in (bisect_right(old_lines, node.start_byte),)
        if set(range(first, bisect_right(old_lines, max(0, node.end_byte - 1)) + 1)) <= removed
    })
    signature_lines = []
    if not field_mapping and signature != compact(fixed[0].child_by_field_name('declarator')):
        old_decl = old[0].child_by_field_name('declarator')
        new_decl = fixed[0].child_by_field_name('declarator')
        signature_lines = sorted(added.intersection(range(
            bisect_right(new_lines, new_decl.start_byte), bisect_right(new_lines, max(0, new_decl.end_byte - 1)) + 1)))
        removed_lines = sorted(set(removed_lines) | removed.intersection(range(
            bisect_right(old_lines, old_decl.start_byte), bisect_right(old_lines, max(0, old_decl.end_byte - 1)) + 1)))
    sibling_excerpt = None
    if not added_lines and not removed_lines and not signature_lines and not field_mapping and region_rows:
        region_added = {row['new_line'] for row in region_rows if row['marker'] == '+' and row.get('new_line') is not None}
        before_names = {declarator_name(n.child_by_field_name('declarator'), qualified=True) for n in any_top_level_decl(before)}
        new_siblings = []
        for node in any_top_level_decl(after):
            d_name = declarator_name(node.child_by_field_name('declarator'), qualified=True)
            n_first = bisect_right(new_lines, node.start_byte)
            n_last = bisect_right(new_lines, max(0, node.end_byte - 1))
            if d_name and d_name not in before_names and any(n_first <= ln <= n_last for ln in region_added):
                new_siblings.append((node, n_first, n_last))
        if new_siblings:
            sib_lines = sorted(region_added.intersection({
                ln for _, n_first, n_last in new_siblings for ln in range(n_first, n_last + 1)
            }))
            if all(node.type == 'declaration' for node, _, _ in new_siblings):
                signature_lines = sib_lines
            else:
                added_lines = sib_lines
            e_lines = edited.splitlines()
            s_first = min(bisect_right(new_lines, fixed[0].start_byte), *(nf for _, nf, _ in new_siblings))
            s_last = max(bisect_right(new_lines, max(0, fixed[0].end_byte - 1)), *(nl for _, _, nl in new_siblings))
            sibling_excerpt = {'first_line': s_first, 'excerpt': '\n'.join(e_lines[s_first - 1:s_last])}
    if not added_lines and not removed_lines and not signature_lines:
        return None, 'C++ equivalent repair needs a changed statement or field, or a signature change, in its mapped declaration'
    baseline_excerpt = {'first_line': bisect_right(old_lines, old[0].start_byte), 'excerpt': txt(old[0])}
    candidate_excerpt = sibling_excerpt or {'first_line': bisect_right(new_lines, fixed[0].start_byte), 'excerpt': txt(fixed[0])}
    if (field_mapping or test_mapping) and added_lines:
        # The parser proves the named declaration. Keep the mapped neighborhood
        # and send the complete scoped change hunks alongside it.
        first = max(candidate_excerpt['first_line'], added_lines[0] - 2)
        last = min(bisect_right(new_lines, max(0, fixed[0].end_byte - 1)), added_lines[-1] + 2)
        baseline_excerpt = {'first_line': decl_start, 'excerpt': '\n'.join(baseline.splitlines()[decl_start - 1:decl_end])}
        candidate_excerpt = {'first_line': first, 'excerpt': '\n'.join(edited.splitlines()[first - 1:last])}
    impact = agent.record['assessment']
    return {'kind': 'cpp_equivalent_direct_edit', 'added_executable_lines': added_lines if not field_mapping else [],
            'changed_field_lines': added_lines if field_mapping else [],
            'changed_signature_lines': signature_lines,
            'removed_baseline_lines': removed_lines,
            **({'verification_role': 'test'} if test_mapping else {}),
            'baseline': baseline_excerpt, 'candidate': candidate_excerpt,
            'target_fault': impact['causal_chain']['target_fault_state'],
            'target_evidence': [entry for entry in impact['evidence'] if entry['revision'] == 'target']}, None


def _cpp_read_dependency_changes(agent, unit_id, path, hunks, targets, edits):
    """Find changes in pinned read dependencies outside the current edit ranges."""
    blockers = []
    for hunk in hunks:
        for first, last, _ in change_blocks(hunk['patch']):
            if any(edit['path'] == path and edit['line_start'] <= first <= last <= edit['line_end']
                   for edit in edits):
                continue
            dependency = next((target for target in targets
                               if target['action'] == 'read_dependency' and target['path'] == path
                               and target['line_start'] <= first <= last <= target['line_end']), None)
            if dependency is None:
                continue
            baseline = agent._artifact_baseline_text(path)
            if baseline is None:
                continue
            excerpt_end = min(last, first + 7)
            blockers.append({'unit_id': unit_id, 'path': f'{agent.mapping_repository}/{path}',
                             'symbol': dependency['symbol'], 'line_start': first, 'line_end': excerpt_end,
                             'excerpt': '\n'.join(baseline.splitlines()[first - 1:excerpt_end]),
                             'error': f'{READ_DEPENDENCY_CHANGE} outside its edit ranges. '
                                      'Recheck whether the confirmed repair needs this code to be writable.'})
            if len(blockers) == 4:
                return blockers
    return blockers


INLINE_LANGUAGES = {'.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx', '.java', '.kt', '.rs'}
ROLLOUT = re.compile(r'^if\s*\(\s*IS_FLAG_ENABLED\s*\(\s*([\w:]+)\s*\)\s*\)\s*\{?$')
LEXICAL_MATCHES = ('exact normalized line', 'token evidence', 'novel tokens', 'no novel tokens',
                   'changed target hunk')


def _substantive_lines(patch):
    for first, last, rows in change_blocks(patch):
        meaningful = []
        for row in rows:
            text = re.sub(r'/\*.*?\*/|//.*', '', row['text']).strip()
            if text.strip('{};') and not text.startswith(('*', '/*', '#include', 'import ', 'package ')):
                meaningful.append({**row, 'text': text})
        if meaningful:
            yield first, last, meaningful


def _donor_obligations(patch):
    obligations = []
    for _, _, rows in _substantive_lines(patch):
        added = [row for row in rows if row['marker'] == '+']
        removed = [row['text'] for row in rows if row['marker'] == '-']
        for row in added or rows:
            text = row['text']
            flag = ROLLOUT.fullmatch(text)
            if flag:
                kind = 'rollout_guard'
            elif re.match(r'(?:if|else\s+if|switch|when|while|for)\s*\(', text):
                kind = 'condition'
            elif re.search(r'\b(?:return|throw|break|continue|goto)\b', text):
                kind = 'exit'
            elif re.search(r'(?:[+\-]?=(?!=)|\+\+|--|\{\s*\})', text):
                kind = 'state'
            else:
                kind = 'effect'
            obligations.append({
                'id': f'o{len(obligations) + 1}', 'kind': kind,
                'change': 'added' if added else 'removed',
                'donor_line': row['new_line'] if added else row['old_line'],
                'source': text,
                **({'old_context': removed} if added and removed else {}),
                **({'rollout_flag': flag[1]} if flag else {}),
            })
    return obligations


def _lexically_matched(row):
    return ((row.get('match') or '').startswith(LEXICAL_MATCHES)
            or any(_lexically_matched(site) for site in row.get('site_evidence', [])))


def _require_inline_review(agent, claims, *, excluded_units):
    donors = {hunk['id']: hunk for hunk in agent._current_hunks}
    for claim in claims:
        evidence = claim.get('target_evidence') or {}
        if claim['id'] in excluded_units or claim['id'] not in donors:
            continue
        path = donors[claim['id']].get('path', '')
        if Path(path).suffix not in INLINE_LANGUAGES:
            continue
        obligations = _donor_obligations(donors[claim['id']]['patch'])
        if not obligations:
            continue
        mappings = [target for target in agent.mapping_plan.targets(agent.mapping_repository, unit_id=claim['id'])
                    if target['action'] == 'edit' and target['status'] == 'AFFECTED']
        inline = [row for mapping, row in zip(mappings, evidence.get('regions', []))
                  if row.get('ok') and _lexically_matched(row)
                  and not row.get('control_flow_obligations') and not row.get('untouched_ceiling')
                  and mapping.get('region_kind') not in ('imports', 'type_header', 'member_insertion', 'field')]
        for row in inline:
            row.update(ok=False, inline_donor_obligations=obligations, inline_review_peers=len(inline),
                       error='candidate matches donor text but its substantive obligations require review')
            evidence.update(ok=False, error=row['error'])


def _rollout_absent(agent, flag, pin):
    if not re.fullmatch('[0-9a-f]{40,64}', pin):
        return False
    cache = agent.__dict__.setdefault('_inline_rollout_absence', {})
    key = (pin, flag)
    if key not in cache:
        import subprocess

        from .discovery import read_git
        from .retrieval import DiscoveryDeferred
        try:
            result = read_git(agent.repo, 'grep', '-q', '-F', '-w', '-e', flag.rsplit('::', 1)[-1], pin, '--',
                              stage='identifier_search', check=False, timeout=15)
        except (OSError, subprocess.SubprocessError, DiscoveryDeferred):
            return False
        cache[key] = result.returncode == 1  # A failed or truncated search is not absence.
    return cache[key]


def _inline_review_request(agent, region, hunks, obligations):
    path = region['path']
    baseline = agent._artifact_baseline_text(path)
    candidate = agent.worktree / path
    if (baseline is None or candidate.is_symlink() or not candidate.is_file()
            or candidate.stat().st_size > 4 * 1024 * 1024):
        return None
    low, high = region['line_start'], region['line_end']
    edits = [line for hunk in hunks if hunk['path'] == path
             for first, last, lines in _substantive_lines(hunk['patch'])
             if low <= first <= last <= high for line in lines]
    added = sorted({line['new_line'] for line in edits if line['marker'] == '+'})
    removed = sorted({line['old_line'] for line in edits if line['marker'] == '-'})
    if not (added or removed):
        return None
    baseline_lines = baseline.splitlines()
    candidate_lines = candidate.read_text().splitlines()
    # Diff line numbers are on different sides. Include exact candidate hunk
    # context, including the post-deletion continuation when only code was removed.
    windows = [h for unit in hunks if unit['path'] == path for h in text_hunks(unit['patch'])
               if h['old_start'] <= high and h['old_start'] + h['old_count'] >= low]
    if not windows:
        return None
    first = max(1, min(h['new_start'] for h in windows))
    last = min(len(candidate_lines), max(h['new_start'] + h['new_count'] - 1 for h in windows))
    if high - low > 350 or last - first > 350 or last < first:
        return None
    pin = agent.mapping_plan.data()['targets'][agent.mapping_repository]
    adaptations = [o['id'] for o in obligations if o.get('rollout_flag') and
                   _rollout_absent(agent, o['rollout_flag'], pin)]
    return {'kind': 'inline_donor_obligations', 'pin': pin,
            'baseline': {'first_line': low, 'last_line': high,
                         'excerpt': '\n'.join(baseline_lines[low - 1:high])},
            'candidate': {'first_line': first, 'last_line': last,
                          'excerpt': '\n'.join(candidate_lines[first - 1:last])},
            'candidate_lines': added, 'removed_baseline_lines': removed,
            'donor_obligations': obligations, 'possible_rollout_adaptations': adaptations}


def _inline_obligation_issues(row, request):
    expected = {item['id'] for item in request['donor_obligations']}
    supplied = row.get('donor_obligations') or []
    if len(supplied) != len(expected) or {item['id'] for item in supplied} != expected:
        return [{'id': ident, 'verdict': 'UNRESOLVED', 'reason': 'missing independent obligation verdict'}
                for ident in sorted(expected)]
    gaps = []
    for item in supplied:
        candidate, baseline = set(item['candidate_lines']), set(item['baseline_lines'])
        limits = request['candidate']
        baseline_limits = request['baseline']
        grounded = (all(limits['first_line'] <= n <= limits['last_line'] for n in candidate)
                    and all(baseline_limits['first_line'] <= n <= baseline_limits['last_line'] for n in baseline))
        if item['verdict'] in ('MISSING', 'UNRESOLVED'):
            gaps.append(item)
        elif item['verdict'] == 'OTHER_REGION':
            if request.get('inline_review_peers', 0) < 2 or not item['reason'].strip():
                gaps.append({**item, 'verdict': 'UNRESOLVED', 'reason': 'no other inline region can cover this obligation'})
        elif item['verdict'] == 'TARGET_ADAPTED':
            if (item['id'] not in request['possible_rollout_adaptations'] or not grounded
                    or not baseline or not candidate or not item['reason'].strip()):
                gaps.append({**item, 'verdict': 'UNRESOLVED', 'reason': 'rollout adaptation has no pinned proof'})
        elif not grounded or not (candidate or baseline & set(request['removed_baseline_lines'])) or not item['reason'].strip():
            gaps.append({**item, 'verdict': 'UNRESOLVED', 'reason': 'obligation has no cited source evidence'})
    return gaps


def _queue_review(requests, row, request):
    if len(requests) >= 16 or (
            len(json.dumps(request, ensure_ascii=False).encode()) > MAX_CONTEXT
            and (request['kind'] != 'cpp_equivalent_direct_edit'
                 or len(_review_payload([request]).encode()) > MAX_CONTEXT)):
        row['error'] = 'mapped coverage proof exceeds its bounded source window'
        return
    row.update(coverage_request=request['id'], coverage_kind=request['kind'],
               error='candidate has mapped evidence pending semantic review')
    requests.append(request)


def collect_regions(agent, claims, candidate_patch):
    """Return structurally grounded review inputs and update precise ledger blockers."""
    plan = agent.mapping_plan
    hunks = split_hunks(candidate_patch)
    mapped = plan.data()['assessment']
    units = {unit['id']: unit for unit in mapped['units']}
    donors = {hunk['id']: hunk for hunk in agent._current_hunks}
    cache, requests = {}, []
    edits = [row for row in plan.targets(agent.mapping_repository)
             if row['action'] == 'edit' and row['status'] == 'AFFECTED']
    cpp_candidate_hunks = None
    for claim in claims:
        evidence = claim.get('target_evidence')
        if not evidence or evidence['ok']:
            continue
        targets = plan.targets(agent.mapping_repository, unit_id=claim['id'])
        mappings = [row for row in edits if row['unit_id'] == claim['id']]
        for index, (region, row) in enumerate(zip(mappings, evidence.get('regions', [])), 1):
            row['mapping'] = region
            if obligations := row.get('inline_donor_obligations'):
                detail = _inline_review_request(agent, region, hunks, obligations)
                if detail:
                    _queue_review(requests, row, {'id': f"{claim['id']}:{index}", 'mapping': region,
                        'invariant': units[claim['id']]['invariant'], 'donor_patch': donors[claim['id']]['patch'],
                        'inline_review_peers': row['inline_review_peers'], **detail})
                else:
                    row['error'] = 'donor obligations require bounded pinned source and an exact candidate edit'
                continue
            if row['ok'] or 'site_binding' in row or 'site_evidence' in row:
                continue  # Keep exact donor-site contradictions authoritative.
            if mixed := row.get('mixed_java_blocks'):
                _queue_review(requests, row, {'id': f"{claim['id']}:{index}", 'mapping': region,
                    'kind': 'mixed_java_blocks', 'invariant': units[claim['id']]['invariant'], **mixed})
                continue
            flow = row.get('control_flow_obligations')
            if flow is not None:
                if flow['status'] == 'REVIEW_REQUIRED':
                    proofs = [o['local_proof'] for o in flow['obligations'] if o['status'] == 'REVIEW_REQUIRED']
                    _queue_review(requests, row, {'id': f"{claim['id']}:{index}", 'mapping': region,
                        'kind': 'conditional_java_effect', 'invariant': units[claim['id']]['invariant'],
                        'source_revisions': flow['source_revisions'], 'conditional_effects': proofs})
                continue  # An unresolved structural guard or exit is still a hard blocker.
            path = region['path']
            candidate_hunks = [h for h in hunks if h['path'] == path]
            tracked = getattr(agent, 'record', {})
            cpp_equivalent = (
                Path(path).suffix in ('.c', '.h', '.hh', '.hpp', '.hxx', '.cc', '.cpp', '.cxx')
                and region['relationship'] in ('same_function', 'renamed', 'moved', 'split', 'merged', 'inlined',
                                               'caller', 'dependency', 'data_or_configuration', 'test')
                and bool(tracked.get('assessment', {}).get('causal_chain'))
            )
            if row.get('untouched_ceiling'):
                if cpp_equivalent and candidate_hunks:
                    gaps = _cpp_read_dependency_changes(agent, claim['id'], path, candidate_hunks, targets, edits)
                    if gaps:
                        row.pop('untouched_ceiling', None)
                        row.update(reconsider_locations=gaps, error=gaps[0]['error'])
                continue
            request = {'id': f"{claim['id']}:{index}", 'mapping': region,
                       'invariant': units[claim['id']]['invariant'], 'donor_patch': donors[claim['id']]['patch']}
            if not cpp_equivalent:
                if path not in cache:
                    cache[path] = _parse_path(agent, path, candidate_hunks)
                if cache[path] is None:
                    continue
                before, after, blocks = cache[path]
            if cpp_equivalent:
                gaps = _cpp_read_dependency_changes(agent, claim['id'], path, candidate_hunks, targets, edits)
                if gaps:
                    row.update(reconsider_locations=gaps, error=gaps[0]['error'])
                    continue
                detail, error = _cpp_equivalent_evidence(agent, path, candidate_hunks, region)
                if detail:
                    # Calls, definitions and declarations may belong to different mapped units.
                    if cpp_candidate_hunks is None:
                        cpp_candidate_hunks = [
                            {'path': hunk['path'], 'patch': hunk['patch']} for hunk in hunks
                            if any(edit['path'] == hunk['path']
                                   and edit['line_start'] <= first <= last <= edit['line_end']
                                   for first, last, _ in change_blocks(hunk['patch']) for edit in edits)]
                    detail['related_candidate_hunks'] = cpp_candidate_hunks
            elif region.get('region_kind') == 'imports' or (
                    not region.get('region_kind')
                    and inside_java_imports(before, region['line_start'], region['line_end'])):
                peers = [m for m in edits if m['path'] == path
                         and m.get('region_kind') != 'imports'
                         and not inside_java_imports(before, m['line_start'], m['line_end'])]
                import_regions = [m for m in mappings if m['path'] == path and
                                  (m.get('region_kind') == 'imports' or (not m.get('region_kind') and
                                   inside_java_imports(before, m['line_start'], m['line_end'])))]
                detail, error = _import_evidence(before, after, candidate_hunks, region,
                                                 donors[claim['id']]['patch'], peer_regions=peers,
                                                 import_regions=import_regions)
                if detail and detail.pop('exact'):
                    row.update(ok=True, error=None, match='required import changes in the pinned region')
                    continue
            elif region.get('region_kind') == 'type_header':
                detail, error = _type_header_evidence(before, after, blocks, region)
            elif region.get('region_kind') == 'member_insertion':
                detail, error = _member_evidence(before, after, blocks, region)
            elif region.get('region_kind') == 'field' or (
                    not region.get('region_kind') and region.get('relationship') == 'data_or_configuration'):
                from .java_field_coverage import field_evidence
                for related in {m['path'] for m in mappings}:
                    if related not in cache:
                        cache[related] = _parse_path(agent, related, [h for h in hunks if h['path'] == related])
                detail, error = field_evidence(region, cache[path], {
                    p: cache[p] for p in sorted({m['path'] for m in mappings}) if cache[p] is not None})
            else:
                peers = [m for m in mappings if m['path'] == path and m != region]
                detail, error = _method_evidence(before, after, blocks, region, peers=peers)
            if error:
                row['error'] = error
                continue
            request.update(detail)
            _queue_review(requests, row, request)
    return requests


def _compact_cpp_review(payload):
    """Represent duplicate excerpts through the exact scoped diff."""
    related = payload['related_candidate_hunks']
    for region in payload['regions']:
        if region['kind'] != 'cpp_equivalent_direct_edit':
            continue
        patches = [h['patch'] for i in region['related_hunk_indices']
                   if (h := related[i - 1])['path'] == region['mapping']['path']]
        rows = [row for patch in patches for hunk in text_hunks(patch) for row in hunk['lines']]
        old = {r['old_line']: r['text'] for r in rows if r['marker'] in (' ', '-')}
        new = {r['new_line']: r['text'] for r in rows if r['marker'] in (' ', '+')}

        def visible(excerpt, lines):
            first = excerpt['first_line']
            numbers = range(first, first + len(excerpt['excerpt'].splitlines()))
            return (all(n in lines for n in numbers)
                    and '\n'.join(lines[n] for n in numbers).strip() == excerpt['excerpt'].strip())

        baseline, candidate = region['baseline'], region['candidate']
        if 'excerpt' in candidate:
            candidate_in_diff = visible(candidate, new)
            if not candidate_in_diff and 'excerpt' in baseline and patches:
                restored = baseline['excerpt'].splitlines()
                blocks = sorted((block for patch in patches for block in change_blocks(patch)),
                                key=lambda block: block[0], reverse=True)
                for first, _, changed in blocks:
                    index = first - baseline['first_line']
                    if not 0 <= index < len(restored):
                        continue
                    removed = [row['text'] for row in changed if row['marker'] == '-']
                    previous = restored[index:index + len(removed)]
                    if (previous == removed or index == 0
                            and '\n'.join(previous).strip() == '\n'.join(removed).strip()):
                        restored[index:index + len(removed)] = [row['text'] for row in changed if row['marker'] == '+']
                candidate_in_diff = '\n'.join(restored).strip() == candidate['excerpt'].strip()
            if candidate_in_diff:
                region['candidate'] = {'first_line': candidate['first_line'], 'from_diff': True}
        if 'excerpt' in baseline and visible(baseline, old):
            region['baseline'] = {'first_line': baseline['first_line'], 'from_diff': True}

    for index, hunk in enumerate(related):
        lines = hunk['patch'].splitlines(keepends=True)
        start = next((i for i, line in enumerate(lines) if line.startswith('@@ ')), 0)
        if start and all(line.startswith(('diff --git ', '--- ', '+++ ', 'index ')) for line in lines[:start]):
            related[index] = {**hunk, 'patch': ''.join(lines[start:])}


def _dedupe_repeated_snippets(requests):
    """Reference repeated large baseline/candidate method excerpts by first requesting region id."""
    seen = {}
    compacted = []
    for request in requests:
        entry = dict(request)
        for role in ('baseline', 'candidate'):
            snippet = entry.get(role)
            if (isinstance(snippet, dict) and isinstance(snippet.get('excerpt'), str)
                    and len(snippet['excerpt']) > 512):
                key = (role, request['mapping']['path'], snippet.get('first_line'),
                       snippet.get('last_line'), snippet['excerpt'])
                owner = seen.get(key)
                if owner is not None:
                    entry[role] = {field: snippet[field] for field in ('first_line', 'last_line')
                                   if field in snippet}
                    entry[role]['same_as'] = owner
                else:
                    seen[key] = request['id']
        compacted.append(entry)
    return compacted


def _review_payload(requests):
    """Store shared C++ evidence once without omitting any bounded excerpts."""
    requests = _dedupe_repeated_snippets(requests)
    if not any(r['kind'] == 'cpp_equivalent_direct_edit' for r in requests):
        return json.dumps(requests, ensure_ascii=False)
    shared_context, related_hunks, regions = [], [], []

    def index(entries, value):
        if value not in entries:
            entries.append(value)
        return entries.index(value) + 1

    shared_keys = ('target_fault', 'target_evidence', 'invariant', 'donor_patch')
    for request in requests:
        if request['kind'] != 'cpp_equivalent_direct_edit':
            regions.append(request)
            continue
        region = dict(request)
        context = {key: region.pop(key) for key in shared_keys}
        region['context_index'] = index(shared_context, context)
        region['related_hunk_indices'] = [index(related_hunks, hunk)
                                          for hunk in region.pop('related_candidate_hunks', [])]
        regions.append(region)
    payload = {'regions': regions, 'shared_cpp_context': shared_context, 'related_candidate_hunks': related_hunks}
    encoded = json.dumps(payload, ensure_ascii=False)
    if len(encoded.encode()) > MAX_CONTEXT:
        _compact_cpp_review(payload)
        encoded = json.dumps(payload, ensure_ascii=False, separators=(',', ':'))
    return encoded


def _review_response(result, schema, request_ids, obligation_ids=()):
    if result.get('status') != 'completed':
        raise RuntimeError('mapped coverage review turn did not complete')
    raw = result.get('output') or json.loads(result.get('final_response', '{}'))
    if obligation_ids and not request_ids and isinstance(raw, dict) and raw.get('regions'):
        raise AssessmentError('contract-only review requires regions: []; use obligations for guarded IDs')
    _shape(raw, schema)
    rows = raw['regions']
    if len(rows) != len(request_ids) or {row['id'] for row in rows} != set(request_ids):
        raise AssessmentError('regions must contain each requested region ID exactly once')
    if obligation_ids:
        obligations = raw['obligations']
        if len(obligations) != len(obligation_ids) or {row['id'] for row in obligations} != set(obligation_ids):
            raise AssessmentError('obligations must contain each requested guarded obligation ID exactly once')
    return raw


_REVIEW_BY_KIND = {
    'inline_donor_obligations': """For inline_donor_obligations, return one donor_obligations
entry for every supplied obligation ID. Evaluate each change in the mapped operation, including
its predicate, ordering, actual state/receiver, observable effect and exit paths. Verify behavior
against the pinned old and candidate source. Quoting a changed line or matching donor text is
insufficient. For COVERED cite source lines proving the behavior. Use baseline_lines for a
proven removal. Mark a demonstrably missing change MISSING and uncertain behavior UNRESOLVED.
Only IDs listed in possible_rollout_adaptations may be TARGET_ADAPTED. The flag is absent in the
pinned target project. Cite old and candidate lines showing that the target route implements
the guarding behavior without the rollout switch. All other guard and effect obligations remain
required. If several inline regions are listed for the same hunk, use OTHER_REGION only
when this obligation belongs wholly to a different mapped region, and explain why. The controller
requires at least one evidenced verdict for each ID across the regions. If any obligation is
MISSING or UNRESOLVED the region verdict must be UNRESOLVED.
For an otherwise COVERED region cite at least one listed candidate_line or removed_baseline_line.""",
    'target_behavior_absence': """Verify the omission against the donor change, pinned read dependencies and
the selected edit regions. For a whole unit, determine whether any target behavior still needs the
donor protection. For a required fault unit, reconcile any omission with the grounded case target
fault evidence. For a mixed unit, verify only the behavior tied to the omitted regions, and check
that the remaining edit regions retain the other obligations. A missing symbol, API or an inconclusive
search is insufficient. Explain the older or equivalent execution paths and why they cannot perform
the omitted behavior. Return UNRESOLVED if a selected edit or an unexamined implementation could
still be needed. For COVERED, return candidate_lines: [] and cite the supporting 1-based indices in
read_dependencies as absence_citations. The optional target_index identifies the original
location target, not a citation index. Entries under other_read_dependencies are location hints
without source excerpts. If source is missing, name the receiver or implementation needed and
any original target_index that could ground it.""",
    'conditional_java_effect': """For conditional_java_effect, use the controller's pinned source parent,
fix and predicate binding to establish the required effect. Examine whether the source guard requests denial,
termination, or closing of the protected operation. If preserving the caller's normal flow leaves that
obligation unresolved, return UNRESOLVED. For a conditional state update, verify the same predicate, actual
receiver, argument values, and ordering before unchanged work or a return of the same object. Explain the
guard, effect and continuation in reason. For COVERED, cite exactly the union of required_candidate_lines
for all supplied conditional_effects.""",
    'direct_edit': """For direct_edit, compare the baseline and candidate method. For COVERED, explain how changed
executable code implements this region's part of the invariant. In candidate_lines cite one or more
supporting lines drawn exclusively from this region's added_executable_lines. Inspect any listed
bound_private_helpers when the changed executable code delegates to them. A test-visibility annotation
alone does not establish control or data flow.""",
    'guarded_callers': """For guarded_callers, verify that every listed guard blocks the relevant operation
for the same object and state at the required time, and that ordinary behavior remains possible.
For COVERED, candidate_lines must contain exactly the guard.first_line values from all call_edges.""",
    'field_lifecycle': """For field_lifecycle, trace the same receiver through the state update, guard and
release, including alternate release paths. For COVERED, put only candidate.first_line in candidate_lines.
In state_evidence give the 1-based state_uses indices for set, guard_read and clear on that receiver.
Unproven receiver identity, ordering or release requires UNRESOLVED.""",
    'import_edit': """For import_edit, compare each donor import change with the actual added and removed
declarations. For supporting_import, use supporting_code_changes and supporting_import_uses to verify
that additions, wildcard imports and removals are appropriate for the target code. Other mapped code
regions still require their own coverage. Explain how each change binds the APIs needed by the target
repair, or return UNRESOLVED when this cannot be verified. For COVERED,
candidate_lines must contain exactly the first_line values of all added_imports. Use [] for removal only.""",
    'type_header_edit': """For type_header_edit, explain how the changed type declaration supports the repair.
For COVERED, cite one or more changed declaration lines from this region's candidate_lines.""",
    'member_insertion': """For member_insertion, explain how the new member implements its repair obligation.
Where the effect depends on a caller, verify the caller uses it. For COVERED, cite the supporting
declaration first_line values listed in this region's candidate_lines.""",
    'mixed_java_blocks': """For mixed_java_blocks, verify both the edited members and the source checks
that have no applicable target API. Check the pinned receiver and any inherited or older equivalent
APIs before accepting an omitted check. Verify that the added members implement their part of the
invariant and are used where needed. For COVERED, cite every listed member declaration first line and
explain each omitted check. Return UNRESOLVED if either part remains unproven.""",
    'cpp_equivalent_direct_edit': """For cpp_equivalent_direct_edit, compare the pinned target fault with
the candidate changes. Use context_index (1-based) to find target_evidence, invariant and donor_patch
in shared_cpp_context. The target_evidence describes the pinned baseline. Follow related_hunk_indices
(1-based) into related_candidate_hunks for the exact candidate changes across mapped units, and check
those changes before drawing conclusions from baseline excerpts. A baseline marked from_diff uses the
old side of those hunks. Reconstruct a
candidate marked from_diff from the baseline and those exact changes.
Verify what closes the faulty path, including when a statement is removed or the donor API is absent.
For shared state, check ownership, lifetime, producer and consumer ordering, overlapping calls and
alternate cleanup paths. Verify any changed field is used by the bound producer and consumer. A
shared key that is merely cleared can leave the old behavior reachable. Trace any baseline rejection
for absent or cleared security registration through the candidate, distinguishing a registered zero
mask from missing state. Use UNRESOLVED if the original rejection has no evidenced counterpart.
Trace changed signatures across definitions, declarations, test replacements and callers, including
omitted and default arguments.
For COVERED, give at least one supporting line. Draw candidate_lines only from added_executable_lines,
changed_field_lines or changed_signature_lines. Cite actual removals separately in removed_baseline_lines
using only the listed baseline removals. For UNRESOLVED, provide needed_target_citations only when code
outside the current edit scope must change. Give 1-based target_evidence indices for the required edit
sites and explain why the current scope cannot implement the invariant. A useful read or missing snippet
alone does not justify expanded write scope.""",
}


def _review_instructions(requests):
    common = """Review each supplied region ID exactly once using only the supplied evidence. Explain in
reason how the source addresses that region's obligation. If a material path, implementation, release
condition or ordering is unproven, return UNRESOLVED and identify the missing evidence. For verification_role=test,
verify its setup and assertions. Establish the protection from production changes. candidate_lines
may be empty for UNRESOLVED. Resolve same_as references using the corresponding excerpt and line
numbers at the named region. Explain a shared blocker once and reference that region for other affected
entries. Check one realistic boundary path for a missed effect or an early release. Distinguish a
demonstrably missing behavior from one that cannot be proved in the supplied window. Do not infer
equivalence from copied lines or compilation. Work read-only and report source coverage only."""
    kinds = dict.fromkeys(request['kind'] for request in requests)
    return '\n\n'.join([common, *(_REVIEW_BY_KIND[kind] for kind in kinds)])


def _candidate_citation_policy(request):
    """Return the controller's allowed candidate lines and whether all are required."""
    kind = request['kind']
    if kind == 'target_behavior_absence':
        return set(), True
    if kind == 'cpp_equivalent_direct_edit':
        return set(request['added_executable_lines'] + request['changed_field_lines']
                   + request['changed_signature_lines']), False
    if kind == 'conditional_java_effect':
        return {n for proof in request['conditional_effects']
                for n in proof['required_candidate_lines']}, True
    if kind == 'direct_edit':
        return set(request['added_executable_lines']), False
    if kind == 'inline_donor_obligations':
        return set(request['candidate_lines']), False
    if kind == 'mixed_java_blocks':
        return set(request['candidate_lines']), True
    if kind == 'import_edit':
        return {entry['first_line'] for entry in request['added_imports']}, True
    if kind in ('type_header_edit', 'member_insertion'):
        return set(request['candidate_lines']), False
    if kind == 'field_lifecycle':
        return {request['candidate']['first_line']}, True
    return {edge['guard']['first_line'] for edge in request['call_edges']}, True


def _review_citation_issues(rows, requests):
    issues = {}
    for row in rows:
        if row['verdict'] != 'COVERED':
            continue
        request = requests[row['id']]
        kind = request['kind']
        allowed, exact = _candidate_citation_policy(request)
        cited = set(row['candidate_lines'])
        removed = set(row.get('removed_baseline_lines') or []) if kind in ('cpp_equivalent_direct_edit', 'inline_donor_obligations') else set()
        allowed_removals = set(request.get('removed_baseline_lines', []))
        missing_evidence = kind in ('conditional_java_effect', 'mixed_java_blocks') and (not allowed or not row['reason'].strip())
        valid = not (cited - allowed or removed - allowed_removals)
        if exact:
            valid = valid and cited == allowed
        else:
            valid = valid and bool(cited or removed)
        if kind == 'target_behavior_absence':
            indices = row.get('absence_citations', [])
            allowed_absence = set(range(1, len(request['read_dependencies']) + 1))
            invalid_absence = set(indices) - allowed_absence
            missing_evidence = not (indices and row['reason'].strip() and allowed_absence)
            valid = valid and not invalid_absence
        if kind == 'inline_donor_obligations':
            missing_evidence = bool(_inline_obligation_issues(row, request))
        if kind == 'field_lifecycle':
            from .java_field_coverage import ROLES, receiver_key
            uses = request['state_uses']
            indices = row.get('state_evidence', [])
            valid_indices = all(1 <= i <= len(uses) for i in indices)
            valid = valid and valid_indices
            if valid_indices:
                missing_evidence = ({uses[i - 1]['role'] for i in indices} != ROLES
                                    or len({receiver_key(uses[i - 1]) for i in indices}) != 1)
        if not valid or missing_evidence:
            issue = {'id': row['id'], 'error': 'EVIDENCE_MISSING' if missing_evidence else 'CITATION_INVALID',
                     'allowed_candidate_lines': sorted(allowed), 'invalid_candidate_lines': sorted(cited - allowed),
                     'missing_required_lines': sorted(allowed - cited) if exact else []}
            if kind == 'cpp_equivalent_direct_edit':
                issue.update(allowed_removed_baseline_lines=sorted(allowed_removals),
                             invalid_removed_baseline_lines=sorted(removed - allowed_removals))
            if kind == 'target_behavior_absence':
                issue.update(allowed_absence_citations=sorted(allowed_absence),
                             invalid_absence_citations=sorted(invalid_absence))
            if kind == 'field_lifecycle':
                issue['invalid_state_evidence'] = sorted(i for i in indices if not 1 <= i <= len(uses))
            issues[row['id']] = issue
    return issues


def _repair_review_citations(runtime, rows, requests):
    """Retry only invalid citations on the same candidate, keeping checked rows."""
    issues = _review_citation_issues(rows, requests)
    if not issues:
        return rows
    from .sdk_runtime import CodexRuntimeError, charge_report_correction
    invalid = {ident for ident, issue in issues.items() if issue['error'] == 'CITATION_INVALID'}
    selected = [requests[ident] for ident in sorted(invalid)]
    replacements = {}
    if selected:
        charge_report_correction(phase='MAPPED_COVERAGE')
        try:
            correction = runtime.run(
                'The candidate is unchanged. Return only the requested regions. '
                'Use the controller line lists below. Return UNRESOLVED if the cited lines cannot establish coverage.\n'
                + _review_instructions(selected)
                + '\nCitation errors:\n' + json.dumps([issues[key] for key in sorted(invalid)])
                + '\nController evidence:\n' + _review_payload(selected), read_only=True, output_schema=REVIEW_SCHEMA)
            if correction.get('status') == 'completed':
                revised = _review_response(correction, REVIEW_SCHEMA, invalid)['regions']
                remaining = _review_citation_issues(revised, requests)
                issues.update(remaining)
                replacements = {row['id']: row for row in revised if row['id'] not in remaining}
        except (AssessmentError, json.JSONDecodeError):
            pass
        except CodexRuntimeError as exc:
            if exc.kind != 'INVALID_OUTPUT':
                raise
    for ident, issue in issues.items():
        citation_error = issue['error'] == 'CITATION_INVALID'
        if citation_error and requests[ident]['kind'] == 'target_behavior_absence':
            reason = 'mapped coverage review cites ungrounded pinned read dependencies for '
        else:
            reason = ('mapped coverage review cites ungrounded candidate lines for ' if citation_error else
                      'mapped coverage review lacks required semantic evidence for ')
        replacements.setdefault(ident, {'id': ident, 'verdict': 'UNRESOLVED', 'candidate_lines': [],
            'citation_error': citation_error, 'citation_diagnostic': issue, 'reason': reason + ident,
            **({'donor_obligations': next((row.get('donor_obligations', []) for row in rows
                                            if row['id'] == ident), [])}
               if requests[ident]['kind'] == 'inline_donor_obligations' else {})})
    return [replacements.get(row['id'], row) for row in rows]


def _review(agent, requests, candidate_patch, contract=()):
    payload = _review_payload(requests)
    schema, extra = REVIEW_SCHEMA, ''
    fields = ''
    obligation_ids = [row['id'] for row in contract]
    if contract:
        from .guarded_repair import REVIEW_GUIDANCE, review_source, reviewer_schema
        schema = reviewer_schema(REVIEW_SCHEMA, contract_only=not requests)
        regions = json.dumps([row['id'] for row in requests])
        fields = (f'Return only these IDs in regions: {regions}. '
                  f'Return only these IDs in obligations: {json.dumps(obligation_ids)}. '
                  'Use each ID exactly once in its own field. Keep impact separate.')
        if not requests:
            fields += ' This is a contract-only review; regions must be exactly [].'
        source = review_source(agent, contract, candidate_patch)
        pin = agent.mapping_plan.data()['targets'][agent.mapping_repository]
        extra = (REVIEW_GUIDANCE + f'\nPinned target selector target:{agent.mapping_repository}, ref {pin}.'
                 + '\nGuarded obligations:\n' + json.dumps(contract, ensure_ascii=False)
                 + '\nPinned baseline and candidate evidence:\n'
                 + json.dumps(source, ensure_ascii=False))
    if len((payload + extra).encode()) > (72 * 1024 if contract else MAX_CONTEXT):
        raise AssessmentError('mapped coverage review exceeds its bounded source window')
    key = hashlib.sha256((candidate_patch + '\0' + payload + extra).encode()).hexdigest()
    cache = agent.__dict__.setdefault('_mapped_coverage_reviews', {})
    if key in cache:
        review, receipt = cache[key]
        if receipt:
            agent.record['repair_obligation_review'] = receipt
        return review
    from .sdk_runtime import CodexRuntime, CodexRuntimeError, charge_report_correction
    factory = agent.runtime_factory or CodexRuntime
    scope = agent.model_scope(read_only=True)
    by_id = {request['id']: request for request in requests}
    cpp_regions = sum(r['kind'] == 'cpp_equivalent_direct_edit' for r in requests)
    pinned_review = any(r['kind'] in ('conditional_java_effect', 'target_behavior_absence', 'inline_donor_obligations')
                             for r in requests)
    if (contract or cpp_regions or pinned_review) and scope is not None:
        from dataclasses import replace
        scope = replace(scope, tool_readable=(), tool_context=None, tool_repositories={})
    try:
        with factory(events_path=agent.run_dir / 'sdk-mapped-coverage.jsonl', model=agent.model,
                     model_provider=agent.model_provider, turn_timeout=agent.turn_timeout,
                     env=OFFLINE_GIT_ENV, read_scope=scope) as runtime:
            runtime.start(agent.worktree, 'Independently review candidate coverage. Strictly read only.')
            instructions = (_review_instructions(requests) if requests else
                            'Review the guarded obligations with the supplied pinned evidence. Work read-only.')
            prompt = instructions + '\nController evidence:\n' + payload
            if contract:
                prompt += '\n' + fields + '\n' + extra
            try:
                result = runtime.run(prompt, read_only=True, output_schema=schema)
            except CodexRuntimeError as exc:
                if not contract or exc.kind != 'INVALID_OUTPUT':
                    raise
                raise AssessmentError('guarded review response did not satisfy the requested schema') from exc
            try:
                raw = _review_response(result, schema, by_id, obligation_ids)
            except (AssessmentError, json.JSONDecodeError) as exc:
                if not contract or result.get('corrected_after'):
                    raise
                charge_report_correction(phase='report_format', repository=agent.mapping_repository)
                correction = ('Correct the response fields once. ' + str(exc)[:400] + '\n' + fields
                              + '\nUse the same pinned evidence and return only a JSON object matching this schema:\n'
                              + json.dumps(schema, separators=(',', ':')))
                # This field-level correction is one turn. Validate it here
                # without invoking the SDK's automatic schema re-ask again.
                result = runtime.run(correction, read_only=True, output_schema=None)
                raw = _review_response(result, schema, by_id, obligation_ids)
            rows = _repair_review_citations(runtime, raw['regions'], by_id)
    finally:
        audit = agent.audit_diff()
        if agent._render_patch(audit) != candidate_patch:
            raise RuntimeError('mapped coverage review modified the exported candidate')
    patch_sha = hashlib.sha256(candidate_patch.encode()).hexdigest()
    receipt = None
    if contract:
        from .guarded_repair import ground_review
        obligations = ground_review(agent, raw['obligations'], contract, candidate_patch, source)
        gaps = [{'obligation_id': row['id'], 'path_id': path['id'], 'reason': path['reason']}
                for row in obligations for path in row['paths'] if path['verdict'] in ('unresolved', 'remap')]
        receipt = {'patch_sha256': patch_sha, 'mapping_plan_sha256': agent.mapping_plan.sha256,
                   'status': 'UNRESOLVED' if gaps else 'COVERED',
                   'obligations': obligations, 'coverage_gaps': gaps, 'impact': raw['impact']}
        agent.record['repair_obligation_review'] = receipt
    shadow = []
    for row in rows:
        request = by_id[row['id']]
        if request['kind'] != 'conditional_java_effect':
            continue
        bindings = [proof['guard_binding']['binding'] for proof in request['conditional_effects']]
        structural_match = all(binding in ('same_qualified_predicate', 'equivalent_pinned_return')
                               for binding in bindings)
        comparable = not row.get('citation_error') and not row.get('citation_diagnostic')
        shadow.append({'id': row['id'], 'guard_bindings': bindings,
                       'structural_match': structural_match, 'review_verdict': row['verdict'],
                       'matches_review': structural_match == (row['verdict'] == 'COVERED') if comparable else None})
    agent._json(f'mapped-coverage-{key[:16]}.json', {'patch_sha256': patch_sha, 'requests': requests,
                 'regions': rows, **({'conditional_effect_shadow': shadow} if shadow else {}),
                 **({'repair_obligation_review': receipt} if receipt else {})})
    review = {row['id']: row for row in rows}
    cache[key] = review, receipt
    return review


def _reconsider_locations(agent, unit_id, request, result):
    """Route a cited, grounded read dependency back to the location checker."""
    if request['kind'] != 'cpp_equivalent_direct_edit' or result['verdict'] != 'UNRESOLVED':
        return []
    evidence = request['target_evidence']
    mappings = agent.mapping_plan.targets(agent.mapping_repository, unit_id=unit_id)
    prefix = agent.mapping_repository + '/'
    locations = []
    for index in dict.fromkeys(result.get('needed_target_citations', [])):
        if not 1 <= index <= len(evidence):
            continue
        citation = evidence[index - 1]
        path = citation['path'].removeprefix(prefix)
        start, end = citation['line_start'], citation['line_end']
        if any(m['path'] == path and m['action'] == 'edit'
               and m['line_start'] <= end and start <= m['line_end'] for m in mappings):
            continue
        for m in mappings:
            if (m['action'] == 'read_dependency' and m['path'] == path
                    and m['line_start'] <= end and start <= m['line_end']):
                # The impact excerpt can extend past the read anchor. Verify
                # the whole citation at the pin before returning it to location.
                baseline = agent._artifact_baseline_text(path)
                if baseline is None:
                    break
                try:
                    _excerpt(baseline.splitlines(), citation)
                except AssessmentError:
                    break
                location = {'unit_id': unit_id, 'path': prefix + path, 'symbol': m['symbol'],
                            'line_start': start, 'line_end': end, 'excerpt': citation['excerpt'],
                            'error': 'Recheck required edit scope: ' + result['reason'][:500]}
                if location not in locations:
                    locations.append(location)
                break
        if len(locations) == 4:
            break
    return locations


def review_regions(agent, claims, candidate_patch):
    if not candidate_patch or not agent.mapping_plan:
        return
    contract = agent.mapping_plan.data().get('repair_contract', [])
    _require_inline_review(agent, claims, excluded_units={row['unit_id'] for row in contract})
    pending = [claim for claim in claims if claim.get('target_evidence', {}).get('ok') is False]
    if not pending and not contract:
        return
    requests = collect_regions(agent, pending, candidate_patch) if pending else []
    active_rows = [r for c in pending for r in c['target_evidence'].get('regions', [])
                   if not r['ok'] and not r.get('untouched_ceiling')]
    reviewable_rows = [r for r in active_rows if 'coverage_request' in r]
    has_structural_blocker = any('coverage_request' not in r for r in active_rows)
    effective_contract = contract if not has_structural_blocker else []
    if reviewable_rows or effective_contract:
        try:
            review = _review(agent, requests, candidate_patch, effective_contract)
        except (AssessmentError, json.JSONDecodeError) as exc:
            for row in reviewable_rows:
                row['error'] = str(exc)
            if effective_contract:
                agent.record['repair_obligation_review'] = {'status': 'UNRESOLVED', 'error': str(exc)}
            return
        by_id = {request['id']: request for request in requests}
        for row in reviewable_rows:
            result = review.get(row['coverage_request'])
            if result is None:
                row['error'] = 'mapped coverage review exceeds its bounded source window'
            else:
                request = by_id[row['coverage_request']]
                if request['kind'] == 'inline_donor_obligations':
                    gaps = _inline_obligation_issues(result, request)
                    if gaps:
                        row['donor_obligation_gaps'] = gaps
                        result = {**result, 'verdict': 'UNRESOLVED', 'reason': '; '.join(
                            f"donor obligation {gap['id']} {gap['verdict']}: {gap['reason']}" for gap in gaps)}
                row['review'] = result
                row.update(ok=result['verdict'] == 'COVERED',
                           error=None if result['verdict'] == 'COVERED' else result['reason'])
                if row.get('coverage_kind') == 'conditional_java_effect':
                    flow = row['control_flow_obligations']
                    flow['status'] = result['verdict']
                    for obligation in flow['obligations']:
                        if obligation['status'] == 'REVIEW_REQUIRED':
                            obligation.update(status=result['verdict'], independent_review=result)
                locations = _reconsider_locations(agent, row['coverage_request'].split(':', 1)[0],
                                                   by_id[row['coverage_request']], result)
                if locations:
                    row['reconsider_locations'] = locations
    elif contract and has_structural_blocker:
        agent.record['repair_obligation_review'] = {
            'status': 'UNRESOLVED', 'error': 'structural region blocker prevented guarded repair review'}
    for claim in pending:
        evidence = claim['target_evidence']
        regions = evidence.get('regions') or []
        if not regions:
            continue
        touched = [r for r in regions if not r.get('untouched_ceiling')]
        if touched and all(r['ok'] for r in touched):
            for r in regions:
                if r.get('untouched_ceiling'):
                    r.update(ok=True, error=None, match='untouched candidate ceiling region')
        if all(r['ok'] for r in regions):
            inline = [r for r in regions if r.get('inline_donor_obligations')]
            covered = {obligation['id'] for r in inline for obligation in r['review']['donor_obligations']
                       if obligation['verdict'] in ('COVERED', 'TARGET_ADAPTED')}
            expected = {obligation['id'] for r in inline for obligation in r['inline_donor_obligations']}
            if expected - covered:
                gaps = [{'id': ident, 'verdict': 'UNRESOLVED', 'reason': 'no mapped region established this obligation'}
                        for ident in sorted(expected - covered)]
                evidence.update(donor_obligation_gaps=gaps, error='unproven donor obligations in mapped regions: '
                                + ', '.join(gap['id'] for gap in gaps))
            else:
                evidence.update(ok=True, error=None, match='evidence in every grounded mapping region')
