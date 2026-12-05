"""Ground a conditionally applied Java effect before asking for semantic review."""
import re

from .activation_binding import package_name
from .activation_flow import branches, ts_key, txt, walk
from .hunk_scope import change_blocks
from .java_regions import JavaSource, TYPE_DECLARATIONS, method_name, owner
from .patches import text_hunks


def _statements(node):
    return [child for child in node.named_children if not child.type.endswith('_comment')]


def _expression(node):
    while node is not None and node.type == 'parenthesized_expression' and len(node.named_children) == 1:
        node = node.named_children[0]
    return node


def _tokens(node, receiver=None):
    if node.type.endswith('_comment'):
        return ()
    if node.type in {'string_literal', 'character_literal', 'text_block'} or not node.children:
        if (receiver and node.type == 'identifier' and txt(node) == receiver
                and node.parent.type in ('method_invocation', 'field_access')
                and node == node.parent.child_by_field_name('object')):
            return ('<returned receiver>',)
        return (txt(node),)
    return tuple(token for child in node.children for token in _tokens(child, receiver))


def _flow(method, guard=None):
    statements = _statements(method.child_by_field_name('body'))
    # Preserve the identity of the returned object when inserting the guard
    # between construction and return. Other changes need a separate proof.
    if (guard is not None and len(statements) >= 3 and statements[-2] == guard
            and statements[-3].type == 'local_variable_declaration'
            and statements[-1].type == 'return_statement'):
        declaration = statements[-3]
        declared_type = declaration.child_by_field_name('type')
        variables = [n for n in declaration.named_children if n.type == 'variable_declarator']
        if len(variables) == 1 and declared_type is not None and declared_type.type in {
                'type_identifier', 'scoped_type_identifier', 'generic_type'}:
            var = variables[0]
            name = txt(var.child_by_field_name('name'))
            value = var.child_by_field_name('value')
            if (value is not None and value.type in ('method_invocation', 'object_creation_expression')
                    and _tokens(statements[-1]) == ('return', name, ';')):
                return tuple(_tokens(s) for s in statements[:-3]) + (('return', *_tokens(value), ';'),), name
    return tuple(_tokens(s) for s in statements if s != guard), None


def _effects(block, receiver):
    if block is None or block.type != 'block' or not _statements(block):
        return None
    calls = []
    for statement in _statements(block):
        if statement.type != 'expression_statement' or len(statement.named_children) != 1:
            return None
        call = statement.named_children[0]
        # An explicit receiver and supplied values establish a state-update
        # candidate. A bare lifecycle/denial call still needs the original
        # exclusion proof. A semantic reviewer must verify the API effect.
        if (call.type != 'method_invocation' or call.child_by_field_name('object') is None
                or not call.child_by_field_name('arguments').named_children):
            return None
        calls.append(_tokens(call, receiver))
    return tuple(calls)


def _upstream_guard(effect, before, after, added, removed):
    matches = []
    for current in after.methods:
        body = current.child_by_field_name('body')
        if body is None:
            continue
        for guard in _statements(body):
            if guard.type != 'if_statement' or after.first(guard) not in added:
                continue
            _, block, other = branches(guard)
            if other is not None or txt(block) != effect['branch']:
                continue
            normal, receiver = _flow(current, guard)
            calls = _effects(block, receiver)
            prior = [m for m in before.methods if ts_key(m) == ts_key(current)]
            if (calls and len(prior) == 1 and prior[0].child_by_field_name('body') is not None
                    and all(after.first(current) <= line <= after.last(current) for line in added)
                    and all(before.first(prior[0]) <= line <= before.last(prior[0]) for line in removed)
                    and _flow(prior[0])[0] == normal):
                matches.append((prior[0], current, guard, calls))
    return matches[0] if len(matches) == 1 else None


def _imports(source, *, static=False):
    prefix = r'import\s+static\s+' if static else r'import\s+(?!static\b)'
    return [m[1] for node in source.imports
            if (m := re.fullmatch(prefix + r'([\w.$]+)\s*;', txt(node)))]


def _qualified(source, spelling):
    root, _, tail = spelling.partition('.')
    imported = [name for name in _imports(source) if name.rsplit('.', 1)[-1] == root]
    if len(imported) == 1:
        return '.'.join(filter(None, (imported[0], tail)))
    # A package-qualified Java namespace is distinct from an unbound short name.
    if not imported and tail and root[:1].islower() and any(
            part[:1].isupper() for part in tail.split('.')):
        return spelling
    return None


def _has_local_name(source, name):
    declarations = {'variable_declarator', 'formal_parameter', 'catch_formal_parameter'} | TYPE_DECLARATIONS
    return any(n.type in declarations and method_name(n) == name for n in walk(source.tree.root_node))


def _static_call(source, node):
    if node.type != 'method_invocation' or node.child_by_field_name('arguments').named_children:
        return None
    name = txt(node.child_by_field_name('name'))
    receiver = node.child_by_field_name('object')
    if receiver is None:
        candidates = [imp for imp in _imports(source, static=True) if imp.rsplit('.', 1)[-1] == name]
        if len(candidates) == 1 and not any(method_name(m) == name for m in source.methods):
            return candidates[0]
        return None
    spelling = txt(receiver)
    if not re.fullmatch(r'[\w$]+(?:\.[\w$]+)*', spelling):
        return None
    if _has_local_name(source, spelling.split('.', 1)[0]):
        return None
    qualified = _qualified(source, spelling)
    return f'{qualified}.{name}' if qualified else None


_SCALARS = {'true', 'false', 'decimal_integer_literal', 'hex_integer_literal',
            'string_literal', 'character_literal'}


def _returned_predicate(source, node, constants=()):
    node = _expression(node)
    kind = node.type
    if kind in _SCALARS:
        return kind, txt(node)
    if kind == 'identifier':
        name = txt(node)
        if name in constants:
            return constants[name]
        aliases = [i for i in _imports(source, static=True) if i.rsplit('.', 1)[-1] == name]
        if len(aliases) == 1 and not _has_local_name(source, name):
            return 'field', aliases[0]
    if kind == 'field_access':
        spelling = txt(node)
        if not _has_local_name(source, spelling.split('.', 1)[0]):
            name = _qualified(source, spelling)
            return ('field', name) if name else None
    if kind == 'unary_expression' and node.children[0].type == '!':
        value = _returned_predicate(source, node.named_children[-1], constants)
        return ('!', value) if value is not None else None
    if kind == 'binary_expression' and txt(node.child_by_field_name('operator')) in {
            '==', '!=', '>=', '<=', '>', '<', '||', '&&'}:
        left, right = (_returned_predicate(source, node.child_by_field_name(part), constants)
                       for part in ('left', 'right'))
        if left is not None and right is not None:
            return txt(node.child_by_field_name('operator')), left, right
    return None


def _definition(reader, revision, call):
    """Resolve only a pinned static boolean function with a provable return value."""
    found = reader(revision, call) if reader else None
    if found is None:
        return None
    path, pin, text = found
    if not pin:
        return None
    source = JavaSource(path, text)
    cls, method = call.rsplit('.', 1)
    if source.tree.root_node.has_error:
        return None
    package, class_name = cls.rsplit('.', 1)
    if package_name(source.tree) != package:
        return None
    classes = [n for n in source.tree.root_node.named_children
               if n.type in TYPE_DECLARATIONS and method_name(n) == class_name]
    if len(classes) != 1:
        return None
    members = _statements(classes[0].child_by_field_name('body'))
    methods = [m for m in members if m.type == 'method_declaration' and method_name(m) == method
               and txt(m.child_by_field_name('type')) == 'boolean'
               and not m.child_by_field_name('parameters').named_children
               and any(n.type == 'modifiers' and 'static' in _tokens(n) for n in m.named_children)]
    if len(methods) != 1 or methods[0].child_by_field_name('body') is None:
        return None
    body = _statements(methods[0].child_by_field_name('body'))
    if len(body) != 1 or body[0].type != 'return_statement':
        return None
    constants = {}
    for member in members:
        if member.type != 'field_declaration' or not any(
                n.type == 'modifiers' and {'static', 'final'} <= set(_tokens(n)) for n in member.named_children):
            continue
        for var in member.named_children:
            if var.type != 'variable_declarator' or var.child_by_field_name('value') is None:
                continue
            value = _expression(var.child_by_field_name('value'))
            if value.type in _SCALARS:
                constants[method_name(var)] = (value.type, txt(value))
    expressed = _statements(body[0])
    if len(expressed) != 1:
        return None
    value = _returned_predicate(source, expressed[0], constants)
    receipt = {'path': path, 'revision': pin, 'api': call, 'definition': source.snippet(methods[0])}
    return value, receipt


def _instance_null_test(source, node):
    if (node.type != 'binary_expression' or txt(node.child_by_field_name('operator')) != '!='
            or _expression(node.child_by_field_name('right')).type != 'null_literal'):
        return None
    receiver = _expression(node.child_by_field_name('left'))
    fields = []
    while receiver.type == 'field_access':
        field = receiver.child_by_field_name('field')
        if field is None or field.type != 'identifier':
            return None
        fields.append(txt(field))
        receiver = _expression(receiver.child_by_field_name('object'))
    if not fields or receiver.type not in ('this', 'identifier'):
        return None
    name = txt(receiver)
    if receiver.type == 'identifier' and (not name[:1].islower() or _has_local_name(source, name)
            or any(alias.rsplit('.', 1)[-1] == name for static in (False, True) for alias in _imports(source, static=static))
            or any(re.fullmatch(r'import\s+static\s+[\w.$]+\.\*\s*;', txt(item)) for item in source.imports)):
        return None
    method = owner(node, {'method_declaration'})
    cls = owner(method, TYPE_DECLARATIONS) if method is not None else None
    if cls is None or owner(cls, TYPE_DECLARATIONS) is not None:
        return None
    return (package_name(source.tree), method_name(cls), _tokens(cls.child_by_field_name('superclass'))
            if cls.child_by_field_name('superclass') is not None else (), ts_key(method),
            name, tuple(reversed(fields)))


def _sdk_counterexample(donor, target):
    # Only cite a difference on the same resolved SDK_INT field when a
    # specific integer gives opposite outcomes in the two pinned returns.
    field = ('field', 'android.os.Build.VERSION.SDK_INT')
    if (not donor or not target or len(donor) != 3 or len(target) != 3
            or donor[:2] != ('>=', field) or target[:2] != ('>=', field)):
        return None
    thresholds = [value[2] for value in (donor, target)]
    if not all(len(value) == 2 and value[0] == 'decimal_integer_literal'
               and re.fullmatch(r'[1-9][0-9]{0,8}', value[1]) for value in thresholds):
        return None
    old, new = (int(value) for _, value in thresholds)
    if old == new:
        return None
    sdk = min(old, new)
    source_effect = '执行' if sdk >= old else '跳过'
    target_effect = '执行' if sdk >= new else '跳过'
    return f'SDK_INT={sdk} 时，源守卫{source_effect}该操作，候选守卫{target_effect}该操作'


def _guard_evidence(upstream, source_guard, candidate, candidate_guard, reader):
    old, new = (_expression(branches(guard)[0]) for guard in (source_guard, candidate_guard))
    source_call, target_call = _static_call(upstream, old), _static_call(candidate, new)
    if source_call and source_call == target_call:
        return {'binding': 'same_qualified_predicate', 'api': source_call}
    if source_call and target_call:
        donor = _definition(reader, 'donor', source_call)
        target = _definition(reader, 'target', target_call)
        if donor and target:
            if donor[0] is not None and donor[0] == target[0]:
                return {'binding': 'equivalent_pinned_return', 'definitions': [donor[1], target[1]]}
            counterexample = _sdk_counterexample(donor[0], target[0])
            if counterexample:
                return {'semantic_counterexample': counterexample, 'definitions': [donor[1], target[1]]}
        return None
    instance = _instance_null_test(upstream, old)
    if instance is not None and instance == _instance_null_test(candidate, new):
        return {'binding': 'same_instance_null_test_shape'}
    # Accept identical directly stated predicates for review only if their
    # expressions use no unresolved calls or types. Names alone do not bind calls.
    before, after = (_returned_predicate(src, node) for src, node in ((upstream, old), (candidate, new)))
    if before is not None and before == after:
        return {'binding': 'same_resolved_expression'}
    return None


def source_effect_context(patch, path, parent, fix):
    before, after = JavaSource(path, parent), JavaSource(path, fix)
    if before.tree.root_node.has_error or after.tree.root_node.has_error:
        return None
    rows = [r for h in text_hunks(patch) for r in h['lines'] if r['text'].strip()]
    added = {r['new_line'] for r in rows if r['marker'] == '+'}
    removed = {r['old_line'] for r in rows if r['marker'] == '-'}
    return before, after, added, removed


def conditional_effect_proof(effect, upstream, baseline, candidate, candidate_hunks, start, end, reader):
    """Allow semantic review only after binding a real effect and unchanged flow."""
    if upstream is None or effect['source_excludes_continuation']:
        return None
    parent, fix, donor_added, donor_removed = upstream
    source = _upstream_guard(effect, parent, fix, donor_added, donor_removed)
    if source is None:
        return None
    source_parent, source_fix, source_guard, expected = source
    start, end = start or 1, end or len(baseline.splitlines())
    before, after = JavaSource('Target.java', baseline), JavaSource('Target.java', candidate)
    if before.tree.root_node.has_error or after.tree.root_node.has_error:
        return {'status': 'GUARD_UNBOUND', 'reason': 'target source parsing is incomplete'}
    prior = before.overlapping_methods(start, end)
    current = [m for m in after.methods if len(prior) == 1 and ts_key(m) == ts_key(prior[0])]
    if (len(current) != 1 or current[0].child_by_field_name('body') is None
            or prior[0].child_by_field_name('body') is None):
        return {'status': 'GUARD_UNBOUND', 'reason': 'expected one mapped target method before and after the patch'}
    method = current[0]
    old_flow, _ = _flow(prior[0])
    source_flow, _ = _flow(source_parent)
    source_offset = _statements(source_fix.child_by_field_name('body')).index(source_guard)
    method_statements = _statements(method.child_by_field_name('body'))
    added = {r['new_line'] for patch in candidate_hunks for first, last, rows in change_blocks(patch)
             if start <= first <= last <= end + 1 for r in rows if r['marker'] == '+'}
    guards = [n for n in method_statements
              if n.type == 'if_statement' and after.first(n) in added]
    if not guards:
        return {'status': 'GUARD_UNBOUND', 'reason': 'no changed guard in the selected method'}
    matches = []
    for guard in guards:
        _, block, other = branches(guard)
        normal, receiver = _flow(method, guard)
        if (other is None and _effects(block, receiver) == expected and normal == old_flow
                and (old_flow != source_flow or method_statements.index(guard) == source_offset)
                and all(after.first(statement) in added for statement in _statements(block))):
            matches.append((guard, block))
    if len(matches) != 1:
        return {'status': 'EFFECT_UNPROVEN', 'reason':
                'candidate must bind one guarded effect with the expected receiver, arguments and normal continuation'}
    guard, block = matches[0]
    proof = _guard_evidence(fix, source_guard, after, guard, reader)
    if proof is None or 'binding' not in proof:
        return {**(proof or {}), 'status': 'GUARD_UNPROVEN', 'reason':
                'candidate predicate is not grounded as equivalent; use the same bound predicate or cite pinned implementations',
                'donor_guard': txt(branches(source_guard)[0]),
                'candidate_guard': txt(branches(guard)[0])}
    return {'status': 'REVIEW_REQUIRED', 'guard_binding': proof,
            'source_parent': parent.snippet(source_parent), 'source_fix': fix.snippet(source_fix),
            'source_guard': fix.snippet(source_guard), 'target_baseline': before.snippet(prior[0]),
            'target_candidate': after.snippet(method), 'candidate_guard': after.snippet(guard),
            'required_candidate_lines': sorted({after.first(guard), *(after.first(n) for n in _statements(block))})}
