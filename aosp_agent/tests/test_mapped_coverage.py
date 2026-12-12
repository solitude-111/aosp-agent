"""Focused regressions for mapped candidate coverage before compilation."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from aosp_agent.engine import AospBackportAgent
from aosp_agent.lifecycle import RecoveryBlocked
from aosp_agent.mapping_plan import MappingPlan
from aosp_agent.product_retry import check_scope
from aosp_agent.patches import split_hunks
from test_diff_workflow import QueueRuntime, diff


BASELINE = '''class Counter {
    boolean legacyPolicy;
    void entry() {
        sink();
    }
    private void sink() {
        consume();
    }
    void consume() {}
}
'''
GUARD = '        if (legacyPolicy) { return; }\n'
PATH = 'Counter.java'
DONOR = diff('ModernCounter.java', 'void newer() {\n    consumeNew();\n}\n',
             'void newer() {\n    if (freshPolicy) { return; }\n    consumeNew();\n}\n')


class BoundCoverageRegressionTest(unittest.TestCase):
    def agent(self, root, hunk, before, targets, extra=None):
        agent = object.__new__(AospBackportAgent)
        agent.worktree = root
        agent.mapping_repository = 'repo'
        agent.location_handoff = None
        agent._current_hunks = [hunk]
        agent._target_baseline_lines = lambda _: before.splitlines()
        agent._artifact_baseline_text = lambda path: before if path == hunk['path'] else (extra or {}).get(path)
        unit = {'id': hunk['id'], 'status': 'AFFECTED', 'targets': targets, 'invariant': 'Keep all applicable checks.'}
        agent.mapping_plan = MappingPlan.create({'units': [unit], 'writable_paths': ['repo/' + hunk['path']]},
                                               [SimpleNamespace(key='repo', head='pinned')], [hunk], {})
        return agent

    def test_outside_edit_reports_exact_pinned_relocation_without_approving_candidate(self):
        before = BASELINE
        after = before.replace('    private void sink() {\n        consume();\n    }\n', '')
        patch = diff(PATH, before, after)
        hunk, = split_hunks(patch)
        scope = {'path': 'repo/' + PATH, 'symbol': 'sink', 'line_start': 6, 'line_end': 7, 'action': 'edit'}
        with TemporaryDirectory() as tmp:
            agent = self.agent(Path(tmp), hunk, before, [scope])
            result = agent._implemented_hunk_evidence(hunk, patch)
        self.assertFalse(result['ok'])
        region, = result['regions']
        self.assertEqual(region['site_binding']['status'], 'OUTSIDE_MAPPING')
        gap, = region['reconsider_locations']
        self.assertEqual((gap['line_start'], gap['line_end']), (6, 8))
        self.assertEqual(gap['excerpt'], '\n'.join(before.splitlines()[5:8]))

    def test_adjacent_scope_requires_a_sibling_with_exact_bound_site_evidence(self):
        path = 'settings.py'
        before = 'def settings():\n    prepare()\n    step()\n    before()\n    finish()\n'
        after = before.replace('    before()\n    finish()', '    extra()\n    replacement()')
        hunk, = split_hunks(diff(path, before, after))
        changed = diff(path, before, after)
        unrelated = diff(path, before, before.replace('finish()', 'other()'))
        first = {'path': 'repo/' + path, 'symbol': 'settings', 'line_start': 2,
                 'line_end': 3, 'action': 'edit'}
        sibling = {**first, 'line_start': 4, 'line_end': 5}
        for name, regions, candidate, expected in (
                ('adjacent sibling', [first, sibling], changed, True),
                ('overlapping sibling', [{**first, 'line_end': 4}, sibling], changed, True),
                ('no sibling', [first], changed, False),
                ('sibling evidence missing', [first, sibling], unrelated, False),
                ('bound site separated by a gap', [{**first, 'line_end': 2}, sibling], changed, False)):
            with self.subTest(name=name), TemporaryDirectory() as tmp:
                agent = self.agent(Path(tmp), hunk, before, regions)
                result = agent._implemented_hunk_evidence(hunk, candidate)
                self.assertEqual(result['ok'], expected, result)
                if expected:
                    adjacent, direct = result['regions']
                    self.assertEqual(adjacent['site_binding']['status'], 'BOUND_BY_ADJACENT_REGION')
                    self.assertEqual(direct['site_evidence'][0]['bound_site'], [4, 5])

    def test_adjacent_mapping_cannot_borrow_evidence_from_a_different_unit(self):
        path = 'settings.py'
        before = 'def settings():\n    prepare()\n    step()\n    before()\n    finish()\n'
        after = before.replace('    before()', '    replacement()')
        changed = diff(path, before, after)
        hunk, = split_hunks(changed)
        first = {'path': 'repo/' + path, 'symbol': 'settings', 'line_start': 2,
                 'line_end': 3, 'action': 'edit'}
        sibling = {**first, 'line_start': 4, 'line_end': 5}
        with TemporaryDirectory() as tmp:
            agent = self.agent(Path(tmp), hunk, before, [first])
            data = agent.mapping_plan.data()
            data['assessment']['units'].append({**data['assessment']['units'][0],
                                                'id': 'different-unit', 'targets': [sibling]})
            agent.mapping_plan = MappingPlan(json.dumps(data))
            result = agent._implemented_hunk_evidence(hunk, changed)
            self.assertFalse(result['ok'])
            self.assertEqual(result['regions'][0]['site_binding']['status'], 'OUTSIDE_MAPPING')

    def test_outside_edit_reports_javadoc_wholly_before_the_mapped_method(self):
        before = '''class Policy {
    /**
     * Checks an input.
     * Used by callers.
     */
    boolean allows(String value) {
        return value != null;
    }
}
'''
        after = before.replace('Checks an input.', 'Checks a request.')
        after = after.replace('return value != null;', 'return value != null && !value.isEmpty();')
        patch = diff('Policy.java', before, after)
        hunk, = split_hunks(patch)
        scope = {'path': 'repo/Policy.java', 'symbol': 'allows', 'line_start': 6, 'line_end': 8, 'action': 'edit'}
        with TemporaryDirectory() as tmp:
            agent = self.agent(Path(tmp), hunk, before, [scope])
            result = agent._implemented_hunk_evidence(hunk, patch)
        self.assertFalse(result['ok'])
        region, = result['regions']
        self.assertEqual(region['site_binding']['status'], 'OUTSIDE_MAPPING')
        gap, = region['reconsider_locations']
        self.assertEqual((gap['line_start'], gap['line_end']), (3, 8))

    def test_mixed_read_only_absence_and_inserted_member_require_joint_review(self):
        from aosp_agent.mapped_coverage import collect_regions, _review_citation_issues
        before = """package demo;
class Policy {
    boolean check(Request request) {
        observe();
        return true;
    }

    void observe() {}
}
"""
        helper = '    boolean allow(String value) { return value != null; }\n\n'
        candidate = before.replace('    void observe()', helper + '    void observe()')
        fixed = candidate.replace('        return true;', '''        if (!allow(request.modernValue())) {
            return false;
        }
        return true;''')
        path = 'Policy.java'
        hunk, = split_hunks(diff(path, before, fixed))
        patch = diff(path, before, candidate)
        targets = [
            {'path': 'repo/' + path, 'symbol': 'observe', 'line_start': 8, 'line_end': 8, 'action': 'edit'},
            {'path': 'repo/' + path, 'symbol': 'check', 'line_start': 3, 'line_end': 6, 'action': 'read_dependency'},
            {'path': 'repo/demo/Request.java', 'symbol': 'Request', 'line_start': 2,
             'line_end': 2, 'action': 'read_dependency'},
        ]
        for definition, expected in (('class Request {}', True),
                                     ('class Request { String modernValue() { return null; } }', False)):
            with self.subTest(definition=definition), TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / path).write_text(candidate)
                agent = self.agent(root, hunk, before, targets, {'demo/Request.java': 'package demo;\n' + definition})
                evidence = agent._implemented_hunk_evidence(hunk, patch)
                self.assertFalse(evidence['ok'])
                requests = collect_regions(agent, [{'id': hunk['id'], 'target_evidence': evidence}], patch)
                self.assertEqual(bool(requests), expected)
                if expected:
                    request, = requests
                    self.assertEqual(request['kind'], 'mixed_java_blocks')
                    self.assertEqual(request['absent_source_checks'][0]['missing_members'], ['modernValue'])
                    self.assertEqual(request['candidate_lines'], [8])
                    receipt = {'id': request['id'], 'verdict': 'COVERED', 'candidate_lines': [],
                               'reason': 'No member declaration cited.'}
                    self.assertTrue(_review_citation_issues([receipt], {request['id']: request}))

    def test_cpp_qualified_definition_uses_the_named_owner(self):
        from aosp_agent.mapped_coverage import _cpp_equivalent_evidence
        before = 'int alpha::check() {\n    return 1;\n}\nint beta::check() { return 1; }\n'
        after = before.replace('    return 1;', '    return 2;')
        path = 'port.cpp'
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / path).write_text(after)
            agent = SimpleNamespace(worktree=root, _artifact_baseline_text=lambda _: before,
                record={'assessment': {'evidence': [], 'causal_chain': {'target_fault_state': 'Wrong default.'}}})
            region = {'symbol': 'alpha::check', 'line_start': 1, 'line_end': 3, 'relationship': 'same_function'}
            hunks = split_hunks(diff(path, before, after))
            proof, error = _cpp_equivalent_evidence(agent, path, hunks, region)
            self.assertIsNone(error)
            self.assertEqual(proof['added_executable_lines'], [2])
            proof, error = _cpp_equivalent_evidence(agent, path, hunks, {**region, 'symbol': 'beta::check'})
            self.assertIsNone(proof)
            self.assertIn('declaration', error)


class FocusedRetryTest(unittest.TestCase):
    def test_retry_changes_only_failed_candidate_ranges(self):
        after = BASELINE.replace('        sink();', GUARD + '        sink();').replace(
            '        consume();', '        consumeIfReady();')
        patch = diff(PATH, BASELINE, after)
        donor, = split_hunks(DONOR)
        allowed = {'path': 'repo/' + PATH, 'symbol': 'entry', 'line_start': 3, 'line_end': 5,
                   'action': 'edit', 'relationship': 'same_function', 'reason': 'Mapped caller.'}
        protected = {**allowed, 'symbol': 'sink', 'line_start': 6, 'line_end': 8}
        mapping = MappingPlan.create({'units': [{'id': donor['id'], 'status': 'AFFECTED',
            'targets': [allowed, protected]}], 'writable_paths': ['repo/' + PATH]},
            [SimpleNamespace(key='repo', head='pin')], [donor], {})
        with TemporaryDirectory() as tmp:
            agent = object.__new__(AospBackportAgent)
            agent.worktree = Path(tmp)
            agent.case = SimpleNamespace(files=(PATH,))
            agent.mapping_plan, agent.mapping_repository = mapping, 'repo'
            source = agent.worktree / PATH
            source.write_text(after)
            agent.record = {'patch_replay': 'pass', 'patch_sha256': hashlib.sha256(patch.encode()).hexdigest(),
                            'candidate_id': 'saved'}
            failed, accepted = mapping.targets('repo')
            row = {'ok': False, 'mapping': failed, 'error': 'Unproven control.'}
            claims = {'claims': [{'target_evidence': {'regions': [
                row, {'ok': True, 'mapping': accepted}]}}], 'contradictions': ['Unproven control.']}
            focus = agent._focused_retry(claims, patch)
            self.assertIsNotNone(focus)
            prompt = agent._focused_retry_prompt(focus, 'HUNK-RESULT f001-h001 implemented guard')
            self.assertIn('Unproven control.', prompt)
            self.assertIn('sink();', prompt)
            self.assertNotIn('consumeIfReady();', prompt)
            fixed = after.replace('if (legacyPolicy)', 'if (otherPolicy)')
            source.write_text(fixed)
            self.assertTrue(agent._focused_retry_stays_in_scope(focus, diff(PATH, BASELINE, fixed)))
            out_of_scope = fixed.replace('consumeIfReady();', 'consumeSomethingElse();')
            source.write_text(out_of_scope)
            self.assertFalse(agent._focused_retry_stays_in_scope(focus, diff(PATH, BASELINE, out_of_scope)))
            row['reconsider_locations'] = [protected]
            self.assertIsNone(agent._focused_retry(claims, patch))
            del row['reconsider_locations']
            row['control_flow_obligations'] = {'obligations': [
                {'local_proof': {'status': 'GUARD_UNPROVEN'}}]}
            self.assertIsNone(agent._focused_retry(claims, patch))

class CppEquivalentCoverageTest(unittest.TestCase):
    def test_compact_cpp_review_keeps_excerpts_missing_from_scoped_diff(self):
        from aosp_agent.mapped_coverage import _compact_cpp_review
        before = 'void open() {\n  use_old_mask();\n}\n'
        after = before.replace('use_old_mask', 'use_registered_mask')
        region = {'kind': 'cpp_equivalent_direct_edit', 'mapping': {'path': 'port.cc'},
                  'baseline': {'first_line': 1, 'excerpt': before},
                  'candidate': {'first_line': 1, 'excerpt': after},
                  'related_hunk_indices': [1]}
        alternative = {**region, 'candidate': {'first_line': 1, 'excerpt': after.replace('();', '(other_port);')}}
        payload = {'regions': [region, alternative], 'related_candidate_hunks': [
            {'path': 'port.cc', 'patch': diff('port.cc', before, after)}]}
        _compact_cpp_review(payload)
        self.assertEqual(region['candidate'], {'first_line': 1, 'from_diff': True})
        self.assertEqual(region['baseline'], {'first_line': 1, 'from_diff': True})
        self.assertIn('other_port', alternative['candidate']['excerpt'])
        self.assertTrue(payload['related_candidate_hunks'][0]['patch'].startswith('@@ '))

    def test_cpp_change_in_read_dependency_reports_its_pinned_location(self):
        from aosp_agent.mapped_coverage import _cpp_read_dependency_changes
        path = 'port.cc'
        before = 'void connect() { open(); }\nvoid open() { store(); }\n'
        after = before.replace('store();', 'store_private();')
        agent = SimpleNamespace(mapping_repository='repo', _artifact_baseline_text=lambda _: before)
        edit = {'path': path, 'line_start': 1, 'line_end': 1, 'action': 'edit'}
        dependency = {'path': path, 'line_start': 2, 'line_end': 2, 'symbol': 'open',
                      'action': 'read_dependency'}
        hunks = split_hunks(diff(path, before, after))
        gaps = _cpp_read_dependency_changes(agent, 'f001-h001', path, hunks, [edit, dependency], [edit])
        gap, = gaps
        self.assertEqual((gap['path'], gap['symbol'], gap['line_start']), ('repo/port.cc', 'open', 2))
        self.assertEqual(gap['excerpt'], before.splitlines()[1])
        regions = [{'ok': True, 'error': None}, {'ok': True}, {'ok': False, 'error': 'unresolved coverage'}]
        ledger = {'claims': [{'target_evidence': {'regions': regions}}]}
        check_scope(ledger)
        regions.append({'ok': False, 'error': gap['error'], 'reconsider_locations': gaps})
        with self.assertRaisesRegex(RecoveryBlocked, 'read-only dependency'):
            check_scope(ledger)
        self.assertEqual(_cpp_read_dependency_changes(agent, 'f001-h001', path, hunks,
            [edit, dependency], [edit, {**dependency, 'action': 'edit'}]), [])

    def test_deduplicates_long_excerpts_with_or_without_last_line(self):
        from aosp_agent.mapped_coverage import _dedupe_repeated_snippets

        for snippet in ({'first_line': 5, 'excerpt': '  write_count();\n' * 40},
                        {'first_line': 5, 'last_line': 44, 'excerpt': '  write_count();\n' * 40},
                        {'first_line': 5, 'excerpt': '  write_count();\n'}):
            with self.subTest(fields=tuple(snippet), length=len(snippet['excerpt'])):
                rows = [{'id': ident, 'mapping': {'path': 'counter.cc'}, 'baseline': snippet}
                        for ident in ('first', 'second')]
                first, second = _dedupe_repeated_snippets(rows)
                self.assertEqual(first['baseline'], snippet)
                if len(snippet['excerpt']) > 512:
                    self.assertEqual(second['baseline'], {
                        **{key: value for key, value in snippet.items() if key != 'excerpt'},
                        'same_as': 'first',
                    })
                else:
                    self.assertEqual(second['baseline'], snippet)

    def test_cpp_compaction_keeps_duplicate_excerpt_references(self):
        from unittest.mock import patch
        from aosp_agent.mapped_coverage import _review_payload

        before = 'void count() {\n' + '    total += 1;\n' * 38 + '    display(total);\n}\n'
        after = before.replace('display(total)', 'display(total + 1)')
        shared = {'kind': 'cpp_equivalent_direct_edit', 'target_fault': 'Counter display.',
                  'target_evidence': [], 'invariant': 'Display the desired total.', 'donor_patch': '',
                  'mapping': {'path': 'count.cc'},
                  'baseline': {'first_line': 1, 'excerpt': before},
                  'candidate': {'first_line': 1, 'excerpt': after},
                  'related_candidate_hunks': [{'path': 'count.cc', 'patch': diff('count.cc', before, after)}]}
        with patch('aosp_agent.mapped_coverage.MAX_CONTEXT', 1):
            payload = json.loads(_review_payload([{**shared, 'id': 'one'}, {**shared, 'id': 'two'}]))
        self.assertTrue(payload['regions'][0]['candidate']['from_diff'])
        for role in ('baseline', 'candidate'):
            self.assertEqual(payload['regions'][1][role], {'first_line': 1, 'same_as': 'one'})

    def test_cpp_regions_share_identical_evidence_without_losing_region_references(self):
        from aosp_agent.mapped_coverage import _review_payload
        shared = {'kind': 'cpp_equivalent_direct_edit', 'target_fault': 'Shared state.',
                  'target_evidence': [{'excerpt': 'store()'}], 'invariant': 'Separate owners.',
                  'donor_patch': 'Patch excerpt.'}
        first = {'path': 'read.cc', 'patch': 'Read changed.'}
        second = {'path': 'write.cc', 'patch': 'Write changed.'}
        payload = json.loads(_review_payload([
            {**shared, 'id': 'f001-h001:1', 'related_candidate_hunks': [first, second]},
            {**shared, 'id': 'f001-h001:2', 'related_candidate_hunks': [second]},
        ]))
        self.assertEqual(len(payload['shared_cpp_context']), 1)
        self.assertEqual(payload['shared_cpp_context'][0]['target_evidence'], shared['target_evidence'])
        self.assertEqual(payload['related_candidate_hunks'], [first, second])
        self.assertEqual([r['related_hunk_indices'] for r in payload['regions']], [[1, 2], [2]])

    def test_cpp_review_sees_candidate_caller_definition_and_header_across_units(self):
        from aosp_agent.mapped_coverage import review_regions

        before = {
            'entry.cc': 'void open_port() {\n  store(0);\n}\n',
            'state.cc': 'void store(int mode) {\n  update(mode);\n}\n',
            'state.h': 'void store(int mode);\n',
            'unmapped.cc': 'int debug_mode = 0;\n',
        }
        after = {
            'entry.cc': before['entry.cc'].replace('store(0)', 'store(1, true)'),
            'state.cc': 'void store(int mode, bool fresh) {\n  update(fresh ? mode : 0);\n}\n',
            'state.h': 'void store(int mode, bool fresh);\n',
            'unmapped.cc': 'int debug_mode = 1;\n',
        }
        mapped_paths = ('entry.cc', 'state.cc', 'state.h')
        def file_patch(path):
            return f'diff --git a/{path} b/{path}\n' + diff(path, before[path], after[path])

        donors = split_hunks(''.join(file_patch(path) for path in mapped_paths))
        candidate = ''.join(file_patch(path) for path in before)
        targets = [{'path': 'repo/' + path, 'symbol': symbol, 'line_start': 1,
                    'line_end': len(before[path].splitlines()), 'action': 'edit',
                    'relationship': 'same_function', 'reason': 'Mapped implementation.'}
                   for path, symbol in zip(mapped_paths, ('open_port', 'store', 'store'))]
        units = [{'id': donor['id'], 'status': 'AFFECTED', 'invariant': 'Pass the intended mode.',
                  'targets': [target]} for donor, target in zip(donors, targets)]
        plan = MappingPlan.create({'units': units, 'writable_paths': [t['path'] for t in targets]},
                                  [SimpleNamespace(key='repo', head='pinned')], donors, {})
        request_id = donors[0]['id'] + ':1'
        runtime = QueueRuntime([({'regions': [{'id': request_id, 'verdict': 'COVERED',
            'candidate_lines': [2], 'reason': 'The call, definition and prototype use the same arguments.'}]}, None)])
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path, content in after.items():
                (root / path).write_text(content)
            records = {}
            agent = SimpleNamespace(
                mapping_plan=plan, mapping_repository='repo', _current_hunks=donors,
                _artifact_baseline_text=before.get, worktree=root, run_dir=root,
                runtime_factory=runtime.factory, model=None, model_provider=None, turn_timeout=10,
                model_scope=lambda **_: None, audit_diff=lambda: {}, _render_patch=lambda _: candidate,
                _json=records.__setitem__, record={'assessment': {
                    'causal_chain': {'target_fault_state': 'Wrong mode passed to store.'},
                    'evidence': [{'revision': 'target', 'path': 'repo/state.h',
                                  'excerpt': before['state.h']}],
                }})
            evidence = {'ok': False, 'regions': [{'ok': False}]}
            review_regions(agent, [{'id': donors[0]['id'], 'target_evidence': evidence}], candidate)

        self.assertTrue(evidence['ok'], evidence)
        prompt = runtime.calls[0]['prompt']
        payload = json.loads(prompt.split('\nController evidence:\n', 1)[1])
        region, = payload['regions']
        related = [payload['related_candidate_hunks'][i - 1] for i in region['related_hunk_indices']]
        self.assertEqual([h['path'] for h in related], list(mapped_paths))
        self.assertIn('+void store(int mode, bool fresh);', related[2]['patch'])
        self.assertNotIn('unmapped.cc', prompt)
        receipt, = records.values()
        self.assertEqual(receipt['patch_sha256'], hashlib.sha256(candidate.encode()).hexdigest())

    def test_cpp_substitute_requires_changed_code_and_an_independent_verdict(self):
        before = 'void connect() {\n  attach_shared_state();\n}\n'
        donor = diff('modern.cc', 'void modern() {\n  store_modern_global_mode();\n}\n',
                     'void modern() {\n}\n')
        path = 'old.cc'
        hunk = split_hunks(donor)[0]
        region = {'path': 'repo/' + path, 'symbol': 'connect', 'line_start': 1, 'line_end': 3,
                  'action': 'edit', 'relationship': 'moved', 'reason': 'Old connection path.'}
        dependency = {**region, 'path': 'repo/store.cc', 'symbol': 'attach_shared_state',
                      'line_end': 2, 'action': 'read_dependency', 'relationship': 'dependency'}
        store = 'void attach_shared_state() {\n  write_global_state();\n}\n'
        unit = {'id': hunk['id'], 'status': 'AFFECTED', 'invariant': 'Keep state connection-specific.',
                'targets': [region, dependency]}
        for mode in ('covered', 'unresolved', 'remap', 'bad_scope_citation', 'bad_citation',
                     'comment_only', 'removed', 'bad_removed_line'):
            with self.subTest(mode=mode), TemporaryDirectory() as tmp:
                root = Path(tmp)
                after = before.replace('  attach_shared_state();',
                    '  // no functional change\n  attach_shared_state();' if mode == 'comment_only'
                    else '  attach_private_state();')
                removed = mode in ('removed', 'bad_removed_line')
                if removed:
                    after = before.replace('  attach_shared_state();\n', '')
                (root / path).write_text(after)
                candidate = diff(path, before, after)
                verdict = 'UNRESOLVED' if mode in ('unresolved', 'remap', 'bad_scope_citation') else 'COVERED'
                review = {'regions': [{'id': hunk['id'] + ':1', 'verdict': verdict,
                    'reason': 'State effect must be established from source.',
                    'candidate_lines': [] if removed or verdict == 'UNRESOLVED' else
                                       [1 if mode == 'bad_citation' else 2]}]}
                if removed:
                    review['regions'][0]['removed_baseline_lines'] = [1 if mode == 'bad_removed_line' else 2]
                if mode in ('remap', 'bad_scope_citation'):
                    review['regions'][0]['needed_target_citations'] = [1, 2, 3]
                needs_correction = mode in ('bad_citation', 'bad_removed_line')
                runtime = QueueRuntime([(review, None)] * (2 if needs_correction else 1))
                agent = object.__new__(AospBackportAgent)
                agent.record = {'required_affected_units': [hunk['id']], 'assessment': {
                    'scope_contract': {'representation_change': 'equivalent_representation'},
                    'causal_chain': {'target_fault_state': 'The old connection uses shared state.'},
                    'evidence': [
                        {'revision': 'target', 'path': 'repo/store.cc', 'line_start': 2,
                         'line_end': 3, 'excerpt': '\n'.join(store.splitlines()[1:])
                         if mode != 'bad_scope_citation' else 'incorrect quote'},
                        {'revision': 'target', 'path': path, 'line_start': 2,
                         'line_end': 2, 'excerpt': before.splitlines()[1]},
                    ]}}
                agent.case = SimpleNamespace(files=(path,))
                agent._current_hunks = [hunk]
                agent.worktree = agent.run_dir = root
                agent.mapping_plan = MappingPlan.create({'units': [unit], 'writable_paths': ['repo/' + path]},
                    [SimpleNamespace(key='repo', head='pinned')], [hunk], {})
                agent.mapping_repository = 'repo'
                agent._target_baseline_lines = lambda p: before.splitlines()
                agent._artifact_baseline_text = lambda p: store if p == 'store.cc' else before
                agent.runtime_factory = runtime.factory
                agent.model = agent.model_provider = None
                agent.turn_timeout = 10
                agent.model_scope = lambda **kwargs: None
                agent.audit_diff = lambda: {}
                agent._render_patch = lambda audit: candidate
                agent._json = lambda *args: None
                ledger = agent._check_hunk_results(f'HUNK-RESULT {hunk["id"]} implemented substitute',
                                                   [path], candidate, review_mapped=True)
                self.assertEqual(ledger['ok'], mode in ('covered', 'removed'), ledger['feedback'])
                result = ledger['claims'][0]['target_evidence']['regions'][0]
                hints = result.get('reconsider_locations', [])
                self.assertEqual([h['path'] for h in hints], ['repo/store.cc'] if mode == 'remap' else [])
                self.assertEqual(agent.mapping_plan.files('repo'), (path,))
                self.assertEqual(len(runtime.calls), 0 if mode == 'comment_only' else 1 + needs_correction)
                if runtime.calls:
                    self.assertTrue(runtime.calls[0]['read_only'])
                    self.assertIn('cpp_equivalent_direct_edit', runtime.calls[0]['prompt'])
                    self.assertIn('"related_hunk_indices": [1]', runtime.calls[0]['prompt'])

    def test_cpp_field_evidence_requires_a_real_change_in_the_named_record(self):
        from aosp_agent.mapped_coverage import _cpp_equivalent_evidence
        before = 'typedef struct {\n  int mode;\n} Port;\n'
        region = {'symbol': 'Port', 'line_start': 2, 'line_end': 3,
                  'relationship': 'data_or_configuration'}
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            agent = SimpleNamespace(worktree=root, _artifact_baseline_text=lambda path: before,
                record={'assessment': {'evidence': [], 'causal_chain': {'target_fault_state': 'Shared state.'}}})
            path = 'port.h'
            for change, expected in [('  int mode;\n  int security_mode;', [3]),
                                     ('  int mode;  // comment', [])]:
                after = before.replace('  int mode;', change)
                (root / path).write_text(after)
                detail, error = _cpp_equivalent_evidence(agent, path, split_hunks(diff(path, before, after)), region)
                if expected:
                    self.assertIsNone(error)
                    self.assertEqual(detail['changed_field_lines'], expected)
                else:
                    self.assertIsNone(detail)
                    self.assertIn('changed statement or field', error)

    def test_cpp_signature_evidence_binds_a_unique_definition_or_prototype(self):
        from aosp_agent.mapped_coverage import _cpp_equivalent_evidence
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path, before, after, expected in (
                ('port.h', 'extern int open(int mode);\n\n', 'extern int open(int mode, int mask = 0);\n\n', [1]),
                ('mock.cc', 'int open(int mode) {\n  return mode;\n}\n',
                 'int open(int mode, int mask) {\n  return mode;\n}\n', [1]),
                ('port.cc', 'int open(int mode) { return mode; }\n',
                 'int open(int mode, int mask) { return mode; }\nint open() { return 0; }\n', None),
            ):
                with self.subTest(path=path):
                    (root / path).write_text(after)
                    agent = SimpleNamespace(worktree=root, _artifact_baseline_text=lambda _: before,
                        record={'assessment': {'evidence': [], 'causal_chain': {'target_fault_state': 'Shared state.'}}})
                    region = {'symbol': 'open', 'line_start': 1, 'line_end': len(before.splitlines()),
                              'relationship': 'dependency'}
                    detail, error = _cpp_equivalent_evidence(agent, path, split_hunks(diff(path, before, after)), region)
                    if expected:
                        self.assertIsNone(error)
                        self.assertEqual(detail['changed_signature_lines'], expected)
                    else:
                        self.assertIsNone(detail)
                        self.assertIn('uniquely matching declaration', error)

    def test_cpp_gtest_region_credits_a_changed_argument_in_the_named_case(self):
        from aosp_agent.mapped_coverage import _cpp_equivalent_evidence
        before = 'TEST_F(PortTest, MissingRegistration) {\n  EXPECT_EQ(open(\n      0), denied);\n}\n'
        after = before.replace('      0)', '      missing)')
        region = {'symbol': 'MissingRegistration', 'line_start': 2, 'line_end': 3, 'relationship': 'test'}
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = 'port_test.cc'
            (root / path).write_text(after)
            agent = SimpleNamespace(worktree=root, _artifact_baseline_text=lambda _: before,
                record={'assessment': {'evidence': [], 'causal_chain': {'target_fault_state': 'Missing registration.'}}})
            proof, error = _cpp_equivalent_evidence(agent, path, split_hunks(diff(path, before, after)), region)
            self.assertIsNone(error)
            self.assertEqual(proof['added_executable_lines'], [3])
            self.assertEqual(proof['verification_role'], 'test')


class InlineDonorObligationsTest(unittest.TestCase):
    def test_exact_effect_does_not_hide_a_missing_guard_or_an_unproven_adaptation(self):
        from unittest.mock import patch as mock_patch
        path = 'inline.cc'
        before = 'void update() {\n  keep_normal_flow();\n}\n'
        donor_after = before.replace('  keep_normal_flow();', '  if (IS_FLAG_ENABLED(new_rollout)) {\n'
            '    if (must_skip()) return;\n    update_state();\n  }\n  keep_normal_flow();')
        donor = split_hunks(diff(path, before, donor_after))[0]
        region = {'path': 'repo/' + path, 'symbol': 'update', 'line_start': 1, 'line_end': 3,
                  'action': 'edit', 'relationship': 'same_function', 'reason': 'Pinned operation.'}
        unit = {'id': donor['id'], 'status': 'AFFECTED', 'invariant': 'Update only when permitted.',
                'targets': [region]}
        for guard_present, flag_absent, expected in ((False, True, False), (True, False, False), (True, True, True)):
            with self.subTest(guard_present=guard_present, flag_absent=flag_absent), TemporaryDirectory() as tmp:
                root = Path(tmp)
                candidate_source = before.replace('  keep_normal_flow();',
                    ('  if (must_skip()) return;\n' if guard_present else '') + '  update_state();\n  keep_normal_flow();')
                (root / path).write_text(candidate_source)
                candidate = diff(path, before, candidate_source)
                agent = object.__new__(AospBackportAgent)
                agent.case = SimpleNamespace(files=(path,))
                agent.record = {}
                agent._current_hunks = [donor]
                agent.worktree = agent.run_dir = root
                agent.mapping_plan = MappingPlan.create({'units': [unit], 'writable_paths': ['repo/' + path]},
                    [SimpleNamespace(key='repo', head='a' * 40)], [donor], {})
                agent.mapping_repository = 'repo'
                agent._target_baseline_lines = lambda p: before.splitlines()
                agent._artifact_baseline_text = lambda p: before
                agent.audit_diff = lambda: {}
                agent._render_patch = lambda audit: candidate
                calls = []

                def reviewer(_agent, requests, _candidate, _contract):
                    request, = requests
                    calls.append(request)
                    state_line = candidate_source.splitlines().index('  update_state();') + 1
                    results = []
                    for item in request['donor_obligations']:
                        verdict, lines, baseline = 'COVERED', [state_line], []
                        if item['kind'] == 'rollout_guard':
                            verdict, baseline = 'TARGET_ADAPTED', [2]
                        elif item['kind'] == 'condition':
                            verdict, lines = ('COVERED', [2]) if guard_present else ('MISSING', [])
                        results.append({'id': item['id'], 'verdict': verdict, 'reason': item['source'],
                                        'candidate_lines': lines, 'baseline_lines': baseline})
                    return {request['id']: {'id': request['id'], 'verdict': 'COVERED', 'reason': 'Checked source.',
                                           'candidate_lines': [state_line], 'donor_obligations': results}}

                with mock_patch('aosp_agent.mapped_coverage._review', side_effect=reviewer), mock_patch(
                        'aosp_agent.mapped_coverage._rollout_absent', return_value=flag_absent):
                    ledger = agent._check_hunk_results(f'HUNK-RESULT {donor["id"]} implemented Exact effect',
                                                       [path], candidate, review_mapped=True)
                request, = calls
                self.assertEqual(request['kind'], 'inline_donor_obligations')
                self.assertEqual([row['kind'] for row in request['donor_obligations']],
                                 ['rollout_guard', 'condition', 'effect'])
                self.assertEqual(ledger['ok'], expected, ledger['feedback'])
                if not expected:
                    detail = ledger['claims'][0]['target_evidence']['regions'][0]
                    self.assertEqual(detail['donor_obligation_gaps'][0]['verdict'],
                                     'UNRESOLVED' if guard_present else 'MISSING')

    def test_guarded_contract_cannot_skip_unrelated_inline_obligations(self):
        from unittest.mock import patch as mock_patch

        guarded_path, inline_path = 'Guarded.java', 'inline.cc'
        guarded_before = 'class Guarded {\n  void run() {\n    invoke();\n  }\n}\n'
        guarded_after = guarded_before.replace('    invoke();', '    check();\n    invoke();')
        inline_before = 'void update() {\n  keep_normal_flow();\n}\n'
        inline_after = inline_before.replace('  keep_normal_flow();', '  update_state();\n  keep_normal_flow();')
        inline_donor = inline_after.replace('  update_state();', '  if (must_skip()) return;\n  update_state();')
        guarded_patch = diff(guarded_path, guarded_before, guarded_after)
        donor_hunks = split_hunks(guarded_patch + diff(inline_path, inline_before, inline_donor))
        guarded, inline = donor_hunks
        contract = [{'id': 'guarded-path', 'unit_id': guarded['id']}]
        units = [
            {'id': hunk['id'], 'status': 'AFFECTED', 'invariant': 'Check before updating.',
             'targets': [{'path': 'repo/' + hunk['path'], 'symbol': symbol, 'line_start': first,
                          'line_end': last, 'action': 'edit', 'relationship': 'same_function',
                          'reason': 'Pinned operation.'}]}
            for hunk, symbol, first, last in ((guarded, 'run', 2, 4), (inline, 'update', 1, 3))
        ]
        candidate = guarded_patch + diff(inline_path, inline_before, inline_after)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / guarded_path).write_text(guarded_after)
            (root / inline_path).write_text(inline_after)
            agent = object.__new__(AospBackportAgent)
            agent.case = SimpleNamespace(files=(guarded_path, inline_path))
            agent.record = {}
            agent._current_hunks = donor_hunks
            agent.worktree = agent.run_dir = root
            agent.mapping_repository = 'repo'
            agent.mapping_plan = MappingPlan.create(
                {'units': units, 'writable_paths': ['repo/' + guarded_path, 'repo/' + inline_path]},
                [SimpleNamespace(key='repo', head='a' * 40)], donor_hunks, {}, repair_contract=contract)
            baselines = {guarded_path: guarded_before, inline_path: inline_before}
            agent._artifact_baseline_text = baselines.__getitem__
            agent._target_baseline_lines = lambda path: baselines[path].splitlines()

            def reviewer(review_agent, requests, reviewed_patch, effective_contract):
                self.assertEqual(reviewed_patch, candidate)
                self.assertEqual(effective_contract, contract)
                review_agent.record['repair_obligation_review'] = {'status': 'COVERED'}
                self.assertEqual(len(requests), 1)
                request, = requests
                self.assertEqual(request['id'], inline['id'] + ':1')
                self.assertEqual(request['kind'], 'inline_donor_obligations')
                condition, effect = request['donor_obligations']
                self.assertEqual((condition['kind'], effect['kind']), ('condition', 'effect'))
                return {request['id']: {'id': request['id'], 'verdict': 'UNRESOLVED',
                    'reason': 'The candidate updates without checking the condition.', 'candidate_lines': [2],
                    'donor_obligations': [
                        {'id': condition['id'], 'verdict': 'MISSING', 'reason': 'No guard.',
                         'candidate_lines': [], 'baseline_lines': []},
                        {'id': effect['id'], 'verdict': 'COVERED', 'reason': 'The update is present.',
                         'candidate_lines': [2], 'baseline_lines': []}]}}

            response = '\n'.join(f'HUNK-RESULT {hunk["id"]} implemented Checked edit' for hunk in donor_hunks)
            with mock_patch('aosp_agent.mapped_coverage._review', side_effect=reviewer) as review:
                ledger = agent._check_hunk_results(response, [guarded_path, inline_path], candidate, review_mapped=True)
            review.assert_called_once()
            self.assertFalse(ledger['ok'])
            self.assertEqual(ledger['coverage']['accepted'], [guarded['id']])
            detail = ledger['claims'][1]['target_evidence']['regions'][0]
            self.assertEqual(detail['donor_obligation_gaps'][0]['verdict'], 'MISSING')

    def test_rollout_absence_is_read_from_a_pinned_git_tree(self):
        import subprocess
        from aosp_agent.mapped_coverage import _rollout_absent

        with TemporaryDirectory() as tmp:
            repo = Path(tmp)

            def git(*args):
                return subprocess.run(['git', *args], cwd=repo, check=True,
                                      capture_output=True, text=True).stdout.strip()

            git('init', '-q')
            source = repo / 'state.cc'
            source.write_text('constexpr bool existing_rollout = true;\n')
            git('add', source.name)
            git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test', 'commit', '-qm', 'fixture')
            pin = git('rev-parse', 'HEAD')
            source.write_text('constexpr bool newer_rollout = true;\n')
            agent = SimpleNamespace(repo=repo)
            self.assertFalse(_rollout_absent(agent, 'flags::existing_rollout', pin))
            self.assertTrue(_rollout_absent(agent, 'flags::newer_rollout', pin))
            self.assertFalse(_rollout_absent(agent, 'flags::newer_rollout', 'not-a-pin'))
            self.assertFalse(_rollout_absent(agent, 'flags::newer_rollout', '0' * 40))

    def test_rollout_lookup_propagates_hard_budget_exhaustion(self):
        from unittest.mock import patch as mock_patch
        from aosp_agent.mapped_coverage import _rollout_absent
        from aosp_agent.retrieval import DiscoveryDeferred, InvestigationTimeExceeded

        agent = SimpleNamespace(repo=Path('/fixture/repo'))
        with mock_patch('aosp_agent.discovery.read_git', side_effect=InvestigationTimeExceeded('time limit')):
            with self.assertRaisesRegex(InvestigationTimeExceeded, 'time limit'):
                _rollout_absent(agent, 'flags::newer_rollout', 'a' * 40)
        with mock_patch('aosp_agent.discovery.read_git', side_effect=DiscoveryDeferred('soft read limit')):
            self.assertFalse(_rollout_absent(agent, 'flags::newer_rollout', 'a' * 40))


class MappedCoverageTest(unittest.TestCase):
    def check(self, before, after, review, *, symbol='sink', bounds=None, relationship='same_function'):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / PATH).write_text(after)
            first = before.splitlines().index('    private void sink() {') + 1
            start, end = bounds or (first, first + 2)
            unit = {'id': 'f001-h001', 'status': 'AFFECTED', 'invariant': 'Policy must guard consumption.',
                    'targets': [{'path': 'repo/' + PATH, 'symbol': symbol, 'line_start': start, 'line_end': end,
                                 'action': 'edit', 'relationship': relationship, 'reason': 'Enforce the policy before consumption.'}]}
            hunk = split_hunks(DONOR)[0]
            candidate = diff(PATH, before, after)
            replies = review if isinstance(review, list) else ([] if review is None else [review])
            runtime = QueueRuntime([(reply, None) for reply in replies])
            agent = object.__new__(AospBackportAgent)
            agent.case = SimpleNamespace(files=(PATH,))
            agent._current_hunks = [hunk]
            agent.worktree = agent.run_dir = root
            agent.mapping_plan = MappingPlan.create({'units': [unit], 'writable_paths': ['repo/' + PATH]},
                [SimpleNamespace(key='repo', head='pinned')], [hunk], {})
            agent.mapping_repository = 'repo'
            agent._target_baseline_lines = lambda path: before.splitlines()
            agent._artifact_baseline_text = lambda path: before
            agent.runtime_factory = runtime.factory
            agent.model = agent.model_provider = None
            agent.turn_timeout = 10
            agent.model_scope = lambda **kwargs: None
            agent.audit_diff = lambda: {}
            agent._render_patch = lambda audit: candidate
            agent._json = lambda name, value: None
            ledger = agent._check_hunk_results('HUNK-RESULT f001-h001 implemented mapped protection',
                                               [PATH], candidate, review_mapped=True)
            return ledger, runtime.calls

    def verdict(self, after, *, line=None):
        return {'regions': [{'id': 'f001-h001:1', 'verdict': 'COVERED',
            'reason': 'The target policy returns before consumption.',
            'candidate_lines': [after.splitlines().index(GUARD.rstrip()) + 1 if line is None else line]}]}

    def test_target_specific_direct_edit_is_reviewed(self):
        after = BASELINE.replace('        consume();', GUARD + '        consume();')
        ledger, calls = self.check(BASELINE, after, self.verdict(after))
        self.assertTrue(ledger['ok'], ledger['feedback'])
        self.assertTrue(calls[0]['read_only'])
        self.assertIn('direct_edit', calls[0]['prompt'])

    def test_covered_region_with_null_error_passes_product_scope(self):
        after = BASELINE.replace('        consume();', GUARD + '        consume();')
        ledger, _ = self.check(BASELINE, after, self.verdict(after))
        region, = ledger['claims'][0]['target_evidence']['regions']
        self.assertEqual(region['review']['verdict'], 'COVERED')
        self.assertIsNone(region['error'])
        check_scope(ledger)

    def test_unchanged_private_method_with_closed_guarded_caller(self):
        after = BASELINE.replace('        sink();', GUARD + '        sink();')
        ledger, calls = self.check(BASELINE, after, self.verdict(after))
        self.assertTrue(ledger['ok'], ledger['feedback'])
        self.assertIn('guarded_callers', calls[0]['prompt'])

    def test_nested_exit_guard_can_be_reviewed(self):
        before = BASELINE.replace('    boolean legacyPolicy;', '    boolean legacyPolicy;\n    boolean transition;')
        guard = '        if (legacyPolicy) {\n            if (transition) { return; }\n        }\n'
        after = before.replace('        sink();', guard + '        sink();')
        ledger, _ = self.check(before, after, self.verdict(after, line=after.splitlines().index(guard.splitlines()[0]) + 1))
        self.assertTrue(ledger['ok'], ledger['feedback'])

    def test_unguarded_alternate_call_blocks_without_review(self):
        before = BASELINE.replace('    void consume() {}', '    void alternate() { sink(); }\n    void consume() {}')
        after = before.replace('        sink();', GUARD + '        sink();')
        ledger, calls = self.check(before, after, None)
        self.assertFalse(ledger['ok'])
        self.assertIn('without a newly added preceding exit guard', ledger['feedback'])
        self.assertFalse(calls)

    def test_saved_cross_method_mapping_only_credits_the_named_method(self):
        after = BASELINE.replace('        consume();', GUARD + '        consume();')
        ledger, calls = self.check(BASELINE, after, self.verdict(after), bounds=(3, 7))
        self.assertTrue(ledger['ok'], ledger['feedback'])
        self.assertIn('"effective_range": [6, 7]', calls[0]['prompt'])

    def test_state_field_requires_set_guard_and_clear(self):
        after = (BASELINE.replace('    boolean legacyPolicy;', '    boolean deferred;\n    boolean legacyPolicy;')
                 .replace('        sink();', '        this.deferred = true;\n        sink();')
                 .replace('        consume();', '        if (this.deferred) return;\n        consume();')
                 .replace('    void consume() {}', '    void consume() { this.deferred = false; }'))
        review = {'regions': [{'id': 'f001-h001:1', 'verdict': 'COVERED',
                               'reason': 'The bound state is set, guarded and cleared.',
                               'candidate_lines': [2], 'state_evidence': [1, 2, 3]}]}
        options = {'symbol': 'Counter.deferred', 'bounds': (2, 2), 'relationship': 'data_or_configuration'}
        ledger, calls = self.check(BASELINE, after, review, **options)
        self.assertTrue(ledger['ok'], ledger['feedback'])
        self.assertIn('field_lifecycle', calls[0]['prompt'])
        no_clear = after.replace('    void consume() { this.deferred = false; }', '    void consume() {}')
        ledger, calls = self.check(BASELINE, no_clear, None, **options)
        self.assertFalse(ledger['ok'])
        self.assertIn('missing changed, bound evidence: clear', ledger['feedback'])
        self.assertFalse(calls)
        review['regions'][0]['state_evidence'] = [1, 2]
        ledger, calls = self.check(BASELINE, after, review, **options)
        self.assertFalse(ledger['ok'])
        self.assertFalse(ledger['citation_errors_only'])
        self.assertIn('lacks required semantic evidence', ledger['feedback'])
        self.assertEqual(len(calls), 1)

    def test_review_cannot_cite_unchanged_candidate_line(self):
        after = BASELINE.replace('        consume();', GUARD + '        consume();')
        bad = self.verdict(after, line=1)
        ledger, _ = self.check(BASELINE, after, [bad, bad])
        self.assertFalse(ledger['ok'])
        self.assertTrue(ledger['citation_errors_only'])
        self.assertIn('ungrounded candidate lines', ledger['feedback'])

    def test_invalid_citation_is_corrected_without_a_write_turn(self):
        after = BASELINE.replace('        consume();', GUARD + '        consume();')
        ledger, calls = self.check(BASELINE, after, [self.verdict(after, line=1), self.verdict(after)])
        self.assertTrue(ledger['ok'], ledger['feedback'])
        self.assertEqual([call['read_only'] for call in calls], [True, True])
        self.assertIn('"invalid_candidate_lines": [1]', calls[-1]['prompt'])
        self.assertIn('"allowed_candidate_lines": [7]', calls[-1]['prompt'])

    def test_absence_review_does_not_retry_when_required_evidence_is_missing(self):
        from aosp_agent.mapped_coverage import _repair_review_citations

        request = {'id': 'absence', 'kind': 'target_behavior_absence', 'read_dependencies': [{}]}
        row = {'id': 'absence', 'verdict': 'COVERED', 'candidate_lines': [],
               'reason': 'Reviewed pinned source.', 'absence_citations': [1]}
        for req, reply in ((request, {**row, 'absence_citations': []}),
                           (request, {**row, 'reason': ''}),
                           ({**request, 'read_dependencies': []}, row)):
            with self.subTest(request=req, reply=reply):
                runtime = QueueRuntime([])
                reviewed, = _repair_review_citations(runtime, [reply], {'absence': req})
                self.assertEqual(reviewed['verdict'], 'UNRESOLVED')
                self.assertEqual(reviewed['citation_diagnostic']['error'], 'EVIDENCE_MISSING')
                self.assertFalse(runtime.calls)

    def test_unrepaired_review_row_preserves_a_valid_sibling(self):
        from aosp_agent.mapped_coverage import _repair_review_citations
        requests = {ident: {'id': ident, 'kind': 'direct_edit', 'added_executable_lines': [2]}
                    for ident in ('correct', 'incorrect')}
        rows = [{'id': ident, 'verdict': 'COVERED', 'candidate_lines': [line], 'reason': 'Reviewed.'}
                for ident, line in (('correct', 2), ('incorrect', 1))]
        runtime = QueueRuntime([({'regions': [rows[1]]}, None)])
        reviewed = _repair_review_citations(runtime, rows, requests)
        self.assertEqual(reviewed[0], rows[0])
        self.assertEqual(reviewed[1]['verdict'], 'UNRESOLVED')
        self.assertNotIn('"correct"', runtime.calls[0]['prompt'])
