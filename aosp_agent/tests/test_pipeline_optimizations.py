"""Regressions for pipeline gate relaxations, convergence fixes, and turn-based budgets."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from aosp_agent.activation_binding import package_name, parse_source
from aosp_agent.artifact_roles import classify, donor_test_definition
from aosp_agent.assessment_repair import apply_repair, digest
from aosp_agent.donor import verify_source_sequence
from aosp_agent.engine import AospBackportAgent, AssessmentError
from aosp_agent.execution_budget import DEFAULT_LIMITS
from aosp_agent.impact_proof import AssessmentGroundingError, CausalityChecks
from aosp_agent.java_field_coverage import field_evidence
from aosp_agent.java_regions import JavaSource
from aosp_agent.location_handoff import (
    BackendHandoff,
    LOCATION_SCHEMA,
    _coalesce_duplicate_edits,
    _merge_seeded_units,
    _retain_confirmed_edits,
    ground_flag_support,
    ground_locations,
    select_edits,
)
from aosp_agent.mapped_coverage import _cpp_equivalent_evidence
from aosp_agent.mapping_plan import MappingPlan, MappingPlanner, _excerpt, _ground_diff_excerpt
from aosp_agent.patch_repair import find_most_similar_block, repair_hunk
from aosp_agent.patches import split_hunks
from aosp_agent.platform_evidence import definition_present, signature_call_present
from aosp_agent.sdk_runtime import CodexRuntime, CodexRuntimeError
try:
    from engine_fixtures import GitFixture, git
except ImportError:
    from aosp_agent.tests.engine_fixtures import GitFixture, git


def _unified_diff(path: str, before: str, after: str) -> str:
    import difflib
    lines = list(difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        fromfile='a/' + path,
        tofile='b/' + path,
    ))
    return f'diff --git a/{path} b/{path}\n' + ''.join(lines)


class PipelineOptimizationsTest(unittest.TestCase):
    def test_turn_based_default_limits_remove_arbitrary_volume_cutoffs(self):
        self.assertEqual(DEFAULT_LIMITS['investigation_rounds'], 3)
        self.assertEqual(DEFAULT_LIMITS['candidate_turns'], 8)
        self.assertGreaterEqual(DEFAULT_LIMITS['execution_seconds'], 14400)
        self.assertGreaterEqual(DEFAULT_LIMITS['investigation_seconds'], 14400)
        self.assertGreaterEqual(DEFAULT_LIMITS['tool_operations'], 1_000_000)
        self.assertGreaterEqual(DEFAULT_LIMITS['io_bytes'], 64 * 1024**3)

    def test_excerpt_normalizes_whitespace_and_narrows_unique_subrange(self):
        lines = [
            '\t\tint a = 1;',
            '\t\t\t\tstruct file *f = get_file(p);',
            '\t\treturn 0;',
        ]
        ev_ws = {'path': 'repo/fs/open.c', 'line_start': 1, 'line_end': 3,
                 'excerpt': '  int a = 1;\n    struct file *f = get_file(p);\n  return 0;'}
        _excerpt(lines, ev_ws)
        self.assertEqual((ev_ws['line_start'], ev_ws['line_end']), (1, 3))

        ev_sub = {'path': 'repo/fs/open.c', 'line_start': 1, 'line_end': 3,
                  'excerpt': 'struct file *f = get_file(p);'}
        _excerpt(lines, ev_sub)
        self.assertEqual((ev_sub['line_start'], ev_sub['line_end']), (2, 2))

        with self.assertRaises(AssessmentError):
            _excerpt(lines, {'path': 'repo/fs/open.c', 'line_start': 1, 'line_end': 3,
                             'excerpt': 'nonexistent_call();'})

    def test_nearby_excerpt_rejects_ambiguous_wrong_scope_and_inexact_quotes(self):
        citation = {'path': 'repo/data.txt', 'line_start': 2, 'line_end': 3, 'excerpt': 'alpha\nbeta'}
        source = ['prefix', 'another', 'alpha', 'beta', 'suffix']
        with self.assertRaisesRegex(AssessmentError, 'mismatches exact range'):
            _excerpt(source, dict(citation))
        with self.assertRaisesRegex(AssessmentError, 'outside the correction or mapping bounds'):
            _excerpt(source, dict(citation), nearby_ranges=[(1, 3)])
        with self.assertRaisesRegex(AssessmentError, 'ambiguous'):
            _excerpt(source[:4] + ['alpha', 'beta'], dict(citation), nearby_ranges=[(1, 6)])
        wrong_content = {**citation, 'excerpt': 'alpha\nbetb'}
        with self.assertRaisesRegex(AssessmentError, 'mismatches exact range'):
            _excerpt(source, wrong_content, nearby_ranges=[(1, 5)])

    def test_diff_excerpt_allows_same_commit_sibling_unit_and_blocks_cross_step(self):
        u1 = {'id': 'f001-h001', 'source_id': 's001', 'old_path': 'A.java', 'new_path': 'A.java',
              'before': {10: '  oldCall();'}, 'after': {10: '  newCall();'}}
        u2 = {'id': 'f002-h001', 'source_id': 's001', 'old_path': 'B.java', 'new_path': 'B.java',
              'before': {20: '\thelperOld();', 21: '\treturn;'}, 'after': {20: '\thelperNew();'}}
        u3 = {'id': 'f003-h001', 'source_id': 's002', 'old_path': 'C.java', 'new_path': 'C.java',
              'before': {5: 'otherStep();'}, 'after': {}}
        ev = {'origin': 'patch_before', 'path': 'B.java', 'line_start': 20, 'line_end': 21,
              'excerpt': 'helperOld();'}
        _ground_diff_excerpt(u1, [u1, u2, u3], ev)
        self.assertEqual((ev['line_start'], ev['line_end']), (20, 20))

        with self.assertRaises(AssessmentError):
            _ground_diff_excerpt(u1, [u1, u2, u3], {
                'origin': 'patch_before', 'path': 'C.java', 'line_start': 5, 'line_end': 5,
                'excerpt': 'otherStep();',
            })

    def test_backend_handoff_target_content_resolves_kernel_cred_prefix_collision(self):
        files = {
            'kernel/cred.c': 'const struct cred *override_creds();\n',
            'security/selinux/hooks.c': 'static int selinux_mmap_file();\n',
        }
        primary_repo = SimpleNamespace(key='kernel', head='deadbeef', files=set(files), read=lambda p: files[p])
        controller = SimpleNamespace(
            by_key={'kernel': primary_repo},
            repos=[primary_repo],
            _owner=MappingPlanner([primary_repo], [])._owner,
            backend_impact_seed=None,
            record={},
        )
        handoff = BackendHandoff(controller, {'primary_repository': 'kernel'})
        self.assertIn('override_creds', handoff.target_content('kernel/cred.c'))
        self.assertIn('override_creds', handoff.target_content('kernel/kernel/cred.c'))
        self.assertIn('selinux_mmap_file', handoff.target_content('security/selinux/hooks.c'))
        self.assertIn('selinux_mmap_file', handoff.target_content('kernel/security/selinux/hooks.c'))

    def test_unanchored_test_new_file_is_dropped_while_production_new_file_blocks(self):
        src_files = {'src/Prod.java': 'class Prod {\n  void run() {}\n}\n'}
        repo = SimpleNamespace(key='frameworks/base', files=set(src_files), read=lambda p: src_files[p])
        units = [{'id': 'f001-h001', 'supported': True, 'old_path': 'src/Prod.java', 'new_path': 'src/Prod.java',
                  'before': {2: '  void run() {}'}, 'after': {2: '  void run() {}'}, 'patch': ''}]
        controller = SimpleNamespace(
            units=units,
            repos=[repo],
            mapper=MappingPlanner([repo], units),
            _owner=MappingPlanner([repo], units)._owner,
            record={},
        )
        base_raw = {
            'primary_repository': 'frameworks/base',
            'units': [{
                'id': 'f001-h001',
                'targets': [{'path': 'frameworks/base/src/Prod.java', 'symbol': 'run',
                             'line_start': 2, 'line_end': 2, 'action': 'edit',
                             'relationship': 'same_function', 'reason': 'fix'}],
                'evidence': [{'origin': 'target', 'path': 'frameworks/base/src/Prod.java',
                              'line_start': 2, 'line_end': 2, 'excerpt': 'void run() {}', 'claim': 'entry'}],
                'location_notes': 'ok',
            }],
            'repository_requests': [],
            'new_files': [{
                'path': 'frameworks/base/tests/FooTests.java',
                'anchor_path': 'frameworks/base/tests/ExistingTests.java',
                'reason': 'upstream unit test',
            }],
        }
        grounded = ground_locations(controller, base_raw)
        self.assertEqual(grounded['new_files'], [])
        self.assertEqual(controller.record['dropped_unanchored_test_files'],
                         ['frameworks/base/tests/FooTests.java'])

        bad_prod = {**base_raw, 'new_files': [{
            'path': 'frameworks/base/src/NewHelper.java',
            'anchor_path': 'frameworks/base/tests/ExistingTests.java',
            'reason': 'helper',
        }]}
        with self.assertRaises(AssessmentError):
            ground_locations(controller, bad_prod)

        controller.catalog_projects = {'frameworks/base'}
        bad_req = {**base_raw, 'new_files': [], 'repository_requests': [{
            'repository': 'packages/modules/Bluetooth',
            'unit_id': 'f001-h001',
            'reason': 'non-existent target repo',
            'evidence': base_raw['units'][0]['evidence'],
        }]}
        with self.assertRaisesRegex(AssessmentError, 'does not exist in the pinned target manifest catalogue'):
            ground_locations(controller, bad_req)

    def test_seeded_unit_merge_retain_edits_and_select_edits_dedup(self):
        controller = SimpleNamespace(
            units=[{'id': 'u1'}, {'id': 'u2'}],
            repos=[SimpleNamespace(key='repo', head='abc')],
            backend_impact_seed={'targets': {'repo': 'abc'}},
            location_feedback={'location_gaps': []},
            location_seed={
                'primary_repository': 'repo',
                'units': [
                    {'id': 'u1', 'targets': [{'path': 'repo/A.java', 'line_start': 1, 'line_end': 5,
                                              'symbol': 'f', 'action': 'edit', 'relationship': 'same_function',
                                              'reason': 'r'}],
                     'evidence': [{'origin': 'target', 'path': 'repo/A.java', 'line_start': 2, 'line_end': 2,
                                   'excerpt': 'x();', 'claim': 'c'}], 'location_notes': 'n1'},
                    {'id': 'u2', 'targets': [{'path': 'repo/B.java', 'line_start': 1, 'line_end': 5,
                                              'symbol': 'g', 'action': 'read_dependency', 'relationship': 'caller',
                                              'reason': 'r'}],
                     'evidence': [], 'location_notes': 'n2'},
                ],
            },
        )
        partial = {'primary_repository': 'repo', 'repository_requests': [], 'new_files': [], 'units': [
            {'id': 'u2', 'targets': [{'path': 'repo/B.java', 'line_start': 1, 'line_end': 5,
                                      'symbol': 'g', 'action': 'edit', 'relationship': 'caller', 'reason': 'r'}],
             'evidence': [], 'location_notes': 'updated'},
        ]}
        merged = _merge_seeded_units(controller, partial)
        self.assertEqual([u['id'] for u in merged['units']], ['u1', 'u2'])
        # Simulate u1 downgraded to read_dependency in replan; _retain_confirmed_edits restores u1 edit ceiling.
        downgraded = {**merged, 'units': [
            {**merged['units'][0], 'targets': [{**merged['units'][0]['targets'][0], 'action': 'read_dependency'}]},
            merged['units'][1],
        ]}
        restored, retained = _retain_confirmed_edits(controller, downgraded)
        self.assertEqual(retained, ['u1'])
        self.assertEqual(restored['units'][0]['targets'][0]['action'], 'edit')

        coalesced = _coalesce_duplicate_edits(restored, {
            'edits': [
                {'unit_id': 'u1', 'target_indices': [1, 1]},
                {'unit_id': 'u1', 'target_indices': [1]},
                {'unit_id': 'u2', 'target_indices': [1]},
            ],
            'new_files': [],
        })
        selected_plan, selected_ids = select_edits(restored, coalesced)
        self.assertEqual(selected_ids, {'u1', 'u2'})
        self.assertEqual(selected_plan['writable_paths'], ['repo/A.java', 'repo/B.java'])

    def test_aconfig_flag_support_allows_unedited_consumer_and_auto_exclusion(self):
        with GitFixture() as fx:
            (fx.repo / 'Guard.java').write_text('class Guard {\n  void check() { enforce(); }\n}\n')
            git(fx.repo, 'add', 'Guard.java')
            git(fx.repo, 'commit', '-qm', 'unguarded target baseline')
            target_head = git(fx.repo, 'rev-parse', 'HEAD').strip()

            from aosp_agent.discovery import Repository, diff_units
            donor_diff = (
                _unified_diff(
                    'flags/sec.aconfig',
                    'flag {\n    name: "enforce_guard"\n    namespace: "bluetooth"\n}\n',
                    '',
                )
                + _unified_diff(
                    'Guard.java',
                    'class Guard {\n  void check() {\n    if (Flags.enforceGuard()) {\n      enforce();\n    }\n  }\n}\n',
                    'class Guard {\n  void check() {\n    enforce();\n  }\n}\n',
                )
                + _unified_diff(
                    'Other.java',
                    'class Other { int x = 1; }\n',
                    'class Other { int x = 2; }\n',
                )
            )
            units = diff_units(donor_diff)
            repo = Repository('system/bt', fx.repo, target_head, {'Guard.java': '100644'})
            controller = SimpleNamespace(units=units, repos=[repo], inventory_issues=[])
            # Consumer f002-h001 needs NO target edit; only f003-h001 is in edit_ids!
            receipts = ground_flag_support(
                controller,
                [{'unit_id': 'f001-h001', 'supports': ['f002-h001']}],
                edit_ids={'f003-h001'},
            )
            self.assertIn('f001-h001', receipts)

            # Also verify automatic controller fallback when flag_support was omitted in handoff
            # even if f001-h001 carries a read_dependency context region on Guard.java:
            agent = object.__new__(AospBackportAgent)
            agent.location_handoff = SimpleNamespace(flag_support={}, controller=controller)
            agent.mapping_plan = MappingPlan.create({'units': [
                {'id': u['id'], 'status': 'LOCATED' if u['id'] == 'f001-h001' else 'UNLOCATED',
                 'targets': [{'path': 'system/bt/Guard.java', 'symbol': 'check', 'line_start': 1,
                              'line_end': 3, 'action': 'read_dependency', 'relationship': 'dependency',
                              'reason': 'consumer context'}] if u['id'] == 'f001-h001' else []}
                for u in units
            ], 'writable_paths': []}, [repo], units, {})
            agent.mapping_repository = 'system/bt'
            agent._target_baseline_lines = lambda p: None if p.endswith('.aconfig') else ['line']
            hunk = split_hunks(donor_diff)[0]
            res = agent._exclusion_evidence({'id': 'f001-h001', 'reason': 'evidence=no_target_counterpart'}, hunk)
            self.assertTrue(res['ok'], res)

    def test_c_files_static_inline_headers_sibling_prototypes_and_macro_headers(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            impact = {'evidence': [], 'causal_chain': {'target_fault_state': 'Backing file bypass.'}}
            agent = SimpleNamespace(
                worktree=root,
                record={'assessment': impact},
                _artifact_baseline_text=lambda p: baselines[p],
            )
            baselines = {
                'file.c': 'int ovl_mmap(struct file *file) {\n  return 0;\n}\n',
                'security.h': (
                    'int security_mmap_file(struct file *file);\n'
                    'static inline int security_file_open(struct file *file) {\n'
                    '  return 0;\n'
                    '}\n'
                ),
                'lsm_hook_defs.h': 'LSM_HOOK(int, 0, mmap_file, struct file *file)\n',
            }
            after_c = 'int ovl_mmap(struct file *file) {\n  int rc = check(file);\n  return rc;\n}\n'
            (root / 'file.c').write_text(after_c)
            d_c, err_c = _cpp_equivalent_evidence(
                agent, 'file.c', split_hunks(_unified_diff('file.c', baselines['file.c'], after_c)),
                {'symbol': 'ovl_mmap', 'line_start': 1, 'line_end': 3, 'relationship': 'caller'},
            )
            self.assertIsNone(err_c)
            self.assertEqual(d_c['added_executable_lines'], [2, 3])

            # Static inline modification in .h AND sibling prototype addition in .h:
            after_h = (
                'int security_mmap_file(struct file *file);\n'
                'int security_mmap_backing_file(struct file *file);\n'
                'static inline int security_file_open(struct file *file) {\n'
                '  if (!file) return -1;\n'
                '  return 0;\n'
                '}\n'
            )
            (root / 'security.h').write_text(after_h)
            hunks_h = split_hunks(_unified_diff('security.h', baselines['security.h'], after_h))
            d_proto, err_proto = _cpp_equivalent_evidence(
                agent, 'security.h', hunks_h,
                {'symbol': 'security_mmap_file', 'line_start': 1, 'line_end': 1, 'relationship': 'dependency'},
            )
            self.assertIsNone(err_proto)
            self.assertEqual(d_proto['changed_signature_lines'], [2])

            d_inline, err_inline = _cpp_equivalent_evidence(
                agent, 'security.h', hunks_h,
                {'symbol': 'security_file_open', 'line_start': 2, 'line_end': 4, 'relationship': 'dependency'},
            )
            self.assertIsNone(err_inline)
            self.assertEqual(d_inline['added_executable_lines'], [4])

            # X-macro header table (LSM_HOOK):
            after_macro = (
                'LSM_HOOK(int, 0, mmap_file, struct file *file)\n'
                'LSM_HOOK(int, 0, mmap_backing_file, struct file *file)\n'
            )
            (root / 'lsm_hook_defs.h').write_text(after_macro)
            d_macro, err_macro = _cpp_equivalent_evidence(
                agent, 'lsm_hook_defs.h',
                split_hunks(_unified_diff('lsm_hook_defs.h', baselines['lsm_hook_defs.h'], after_macro)),
                {'symbol': 'mmap_file', 'line_start': 1, 'line_end': 1, 'relationship': 'dependency'},
            )
            self.assertIsNone(err_macro)
            self.assertEqual(d_macro['added_executable_lines'], [2])

            # New top-level helper / global in .cc and top-level struct initializer in .c:
            baselines['port_api.cc'] = 'int RFCOMM_Open() {\n  return 0;\n}\n'
            after_cc = (
                'int RFCOMM_Open() {\n  return 0;\n}\n'
                'void RFCOMM_ClearSecurityRecord() {\n  reset();\n}\n'
            )
            (root / 'port_api.cc').write_text(after_cc)
            d_new_fn, err_new_fn = _cpp_equivalent_evidence(
                agent, 'port_api.cc',
                split_hunks(_unified_diff('port_api.cc', baselines['port_api.cc'], after_cc)),
                {'symbol': 'RFCOMM_ClearSecurityRecord', 'line_start': 1, 'line_end': 3, 'relationship': 'same_function'},
            )
            self.assertIsNone(err_new_fn)
            self.assertEqual(d_new_fn['added_executable_lines'], [4, 5, 6])

            baselines['hooks.c'] = 'struct lsm_blob_sizes selinux_blob_sizes = {\n  .lbs_file = 8,\n};\n'
            after_init = 'struct lsm_blob_sizes selinux_blob_sizes = {\n  .lbs_file = 8,\n  .lbs_backing_file = 8,\n};\n'
            (root / 'hooks.c').write_text(after_init)
            d_init, err_init = _cpp_equivalent_evidence(
                agent, 'hooks.c',
                split_hunks(_unified_diff('hooks.c', baselines['hooks.c'], after_init)),
                {'symbol': 'selinux_blob_sizes', 'line_start': 1, 'line_end': 3, 'relationship': 'data_or_configuration'},
            )
            self.assertIsNone(err_init)
            self.assertEqual(d_init['changed_field_lines'], [3])

    def test_apply_repair_accepts_raw_string_for_existing_string_leaf(self):
        base = {
            'primary_repository': 'repo',
            'units': [{'id': 'u1', 'targets': [], 'location_notes': 'old', 'evidence': [
                {'origin': 'target', 'path': 'repo/A.java', 'line_start': 1, 'line_end': 1,
                 'excerpt': 'old()', 'claim': 'c'}
            ]}],
            'new_files': [],
            'repository_requests': [],
        }
        repaired = apply_repair(base, {
            'base_sha256': digest(base),
            'replacements': [{
                'path': '/units/0/evidence/0/excerpt',
                'value_json': 'if (now - last < GRACE_MS)',
            }],
        }, schema=LOCATION_SCHEMA)
        self.assertEqual(repaired['units'][0]['evidence'][0]['excerpt'], 'if (now - last < GRACE_MS)')

    def test_causality_validator_batches_multiple_errors(self):
        checker = CausalityChecks()
        checker._current_hunks = []
        bad = {
            'status': 'AFFECTED',
            'scope_contract': {
                'vulnerability_pattern': 'generic_data_flow',
                'representation_change': 'no_counterpart',
                'donor_security_invariant': 'inv',
            },
            'root_cause': {'category': 'permission_bypass', 'summary': 's'},
            'proof_steps': [{'id': 'donor_fault', 'resolved': False, 'reasoning': 'r', 'evidence': []}],
            'evidence': [],
            'causal_chain': None,
        }
        with self.assertRaises(AssessmentGroundingError) as ctx:
            checker._validate_impact_causality(bad)
        self.assertGreaterEqual(len(ctx.exception.errors), 3)

    def test_platform_evidence_full_source_and_annotated_package(self):
        full_java = (
            '@ParametersAreNonnullByDefault\n'
            'package java.io;\n'
            'public class File {\n'
            '  private final String path;\n'
            '  public File(String pathname) {\n'
            '    this.path = pathname;\n'
            '  }\n'
            '}\n'
        )
        _, tree = parse_source('File.java', full_java)
        self.assertEqual(package_name(tree), 'java.io')
        method_only = {'path': 'libcore/File.java', 'line_start': 5, 'line_end': 7,
                       'excerpt': '  public File(String pathname) {\n    this.path = pathname;\n  }'}
        self.assertFalse(definition_present('java.io.File(String)', method_only))
        self.assertTrue(definition_present('java.io.File(String)', method_only, full_source=full_java))

        caller_java = (
            'package com.example;\n'
            'import java.io.*;\n'
            'class Caller {\n'
            '  File open() { return new File("a"); }\n'
            '}\n'
        )
        call_entry = {'path': 'Caller.java', 'line_start': 4, 'line_end': 4,
                      'excerpt': '  File open() { return new File("a"); }'}
        self.assertTrue(signature_call_present('java.io.File(String)', call_entry, full_source=caller_java))

    def test_unqualified_java_field_lifecycle_and_anonymous_inner_callable(self):
        before = (
            'package com.android.wm;\n'
            'class Outer {\n'
            '  class Tracker {\n'
            '    void start() { run(); }\n'
            '    void run() {\n'
            '      Runnable r = new Runnable() { public void run() {} };\n'
            '      execute();\n'
            '    }\n'
            '    void stop() {}\n'
            '  }\n'
            '}\n'
        )
        after = (
            'package com.android.wm;\n'
            'class Outer {\n'
            '  class Tracker {\n'
            '    private boolean mActive;\n'
            '    void start() { mActive = true; run(); }\n'
            '    void run() {\n'
            '      if (mActive) execute();\n'
            '    }\n'
            '    void stop() { mActive = false; }\n'
            '  }\n'
            '}\n'
        )
        from aosp_agent.hunk_scope import change_blocks
        patch_text = _unified_diff('Outer.java', before, after)
        blocks = [(first, last, {row['new_line'] for row in rows if row['marker'] == '+'})
                  for first, last, rows in change_blocks(patch_text)]
        parsed = (JavaSource('Outer.java', before), JavaSource('Outer.java', after), blocks)
        detail, err = field_evidence(
            {'path': 'Outer.java', 'symbol': 'Tracker.mActive', 'line_start': 3, 'line_end': 10},
            parsed,
            {'Outer.java': parsed},
        )
        self.assertIsNone(err)
        self.assertEqual({u['role'] for u in detail['state_uses']}, {'set', 'guard_read', 'clear'})

        # Declaration-omitted range inside run() spanning anonymous Runnable must pass MappingPlanner:
        repo = SimpleNamespace(key='repo', files={'Outer.java'}, read=lambda _: before)
        planner = MappingPlanner([repo], [])
        planner._check_target(
            {'evidence': [{'origin': 'target', 'path': 'repo/Outer.java',
                           'line_start': 6, 'line_end': 7, 'excerpt': 'execute();'}]},
            {'path': 'repo/Outer.java', 'symbol': 'run', 'line_start': 6, 'line_end': 7,
             'action': 'edit', 'relationship': 'same_function'},
            lambda _: before.splitlines(),
            {},
        )

    def test_junit_test_with_private_helper_and_patch_repair_clamping(self):
        junit_src = (
            'import org.junit.Test;\n'
            'public class MyTests {\n'
            '  private void assertHelper() {}\n'
            '  String buildFixture() { return "x"; }\n'
            '  @Test public void testCase() { assertHelper(); buildFixture(); }\n'
            '}\n'
        )
        self.assertTrue(donor_test_definition('MyTests.java', junit_src))
        role = classify('services/tests/wmtests/src/MyTests.java', junit_src,
                        baseline_read=lambda _: None, changed_sources={})
        self.assertEqual(role['role'], 'supplementary_test')

        from aosp_agent.activation_flow import tree_activation
        large_java = 'class Large {\n' + ('  void m() { new Object(); }\n' * 6000) + '}\n'
        self.assertIsNone(tree_activation('Large.java', large_java, large_java, set(range(1, 7000)), {'Missing'}))

        start, _ = find_most_similar_block(['short', 'x', 'target_anchor_line'], ['target_anchor_line', 'b', 'c'], 3)
        self.assertGreaterEqual(start, 1)

        repaired_patch, repairs = repair_hunk({
            'kind': 'hunk',
            'patch': '--- a/f.c\n+++ b/f.c\n@@ -1 +1 @@\n-old\n+new\n',
        }, ['old'])
        self.assertEqual([r for r in repairs if r['what'] == 'line_numbers'], [])
        self.assertIn('@@ -1,1 +1,1 @@', repaired_patch)

    def test_donor_sequence_preserves_trailing_blank_context_line(self):
        patch_with_blank_ctx = 'diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1,2 +1,2 @@\n-a\n+b\n\n'
        with self.assertRaisesRegex(ValueError, 'invalid or duplicate'):
            # Reaches step loop rather than failing line 53 blank-line check!
            verify_source_sequence([{'id': 'bad', 'patch': patch_with_blank_ctx}], patch_with_blank_ctx)

    def test_codex_runtime_retries_transient_read_only_timeout_once(self):
        try:
            from test_sdk_runtime import FakeCodex
        except ImportError:
            from aosp_agent.tests.test_sdk_runtime import FakeCodex
        calls = []

        def make_codex(_config):
            mode = 'timeout' if not calls else 'completed'
            calls.append(mode)
            return FakeCodex(None, mode)

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch('openai_codex.AsyncCodex', side_effect=make_codex):
                with CodexRuntime(root / 'events.jsonl', turn_timeout=0.05, timeout_retries=1) as runtime:
                    runtime.start(root, 'Read-only check.')
                    result = runtime.run('Inspect.', read_only=True)
            self.assertEqual(calls, ['timeout', 'completed'])
            self.assertEqual(result['status'], 'completed')
            self.assertGreaterEqual(result['elapsed_seconds'], 0.05)

    def test_multi_region_edit_ceiling_allows_untouched_sibling_and_isolates_claim_reviews(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            before = (
                'class Svc {\n'
                '  private void first() {\n'
                '    consume();\n'
                '  }\n'
                '  private void second() {\n'
                '    helper();\n'
                '  }\n'
                '}\n'
            )
            after = before.replace('    consume();', '    if (!allowed()) return;\n    consume();')
            (root / 'Svc.java').write_text(after)
            donor = _unified_diff(
                'Svc.java',
                'class Donor {\n  void entry() {\n    consume();\n  }\n}\n',
                'class Donor {\n  void entry() {\n    enforcePolicy();\n    consume();\n  }\n}\n',
            )
            hunk = split_hunks(donor)[0]
            unit = {
                'id': 'f001-h001',
                'status': 'AFFECTED',
                'invariant': 'Guard consume() before execution.',
                'targets': [
                    {'path': 'repo/Svc.java', 'symbol': 'first', 'line_start': 2, 'line_end': 4,
                     'action': 'edit', 'relationship': 'same_function', 'reason': 'primary sink'},
                    {'path': 'repo/Svc.java', 'symbol': 'second', 'line_start': 5, 'line_end': 7,
                     'action': 'edit', 'relationship': 'caller', 'reason': 'candidate ceiling region'},
                ],
            }
            cand_patch = _unified_diff('Svc.java', before, after)
            review_calls = []

            class FakeReviewRuntime:
                def __init__(self, reply):
                    self.reply = reply
                def __enter__(self): return self
                def __exit__(self, *a): return False
                def start(self, *a, **kw): pass
                def run(self, prompt, read_only, output_schema):
                    review_calls.append(prompt)
                    return {'status': 'completed', 'final_response': json.dumps(self.reply)}

            agent = object.__new__(AospBackportAgent)
            agent.record = {}
            agent.case = SimpleNamespace(files=('Svc.java',))
            agent._current_hunks = [hunk]
            agent.worktree = agent.run_dir = root
            agent.mapping_plan = MappingPlan.create(
                {'units': [unit], 'writable_paths': ['repo/Svc.java']},
                [SimpleNamespace(key='repo', head='pinned')], [hunk], {},
            )
            agent.mapping_repository = 'repo'
            agent._target_baseline_lines = lambda _p: before.splitlines()
            agent._artifact_baseline_text = lambda _p: before
            agent.runtime_factory = lambda **kw: FakeReviewRuntime({
                'regions': [{'id': 'f001-h001:1', 'verdict': 'COVERED',
                             'reason': 'first() guards consume().', 'candidate_lines': [3]}],
            })
            agent.model = agent.model_provider = None
            agent.turn_timeout = 10
            agent.model_scope = lambda **kw: None
            agent._json = lambda *a: None
            agent._sweep_tool_usage = lambda: None
            agent._event = lambda *a, **kw: None
            agent.audit_diff = lambda **kw: {}
            agent._render_patch = lambda _audit: cand_patch

            ledger = agent._check_hunk_results(
                'HUNK-RESULT f001-h001 implemented Guarded primary sink.',
                ['Svc.java'], cand_patch, review_mapped=True,
            )
            self.assertTrue(ledger['ok'], ledger['feedback'])
            self.assertEqual(len(review_calls), 1)
            # Zero touched regions must still fail!
            agent._render_patch = lambda _audit: ''
            untouched_ledger = agent._check_hunk_results(
                'HUNK-RESULT f001-h001 implemented Nothing edited.',
                ['Svc.java'], '', review_mapped=True,
            )
            self.assertFalse(untouched_ledger['ok'])

    def test_partition_auxiliary_location_gaps_and_unresolved_exclusion_recheck_and_inherit(self):
        from aosp_agent.exclusion_review import ExclusionReviewUnresolved
        from aosp_agent.inherit import extract_hunk_positions
        from aosp_agent.location_handoff import (
            _partition_location_gaps,
            _promote_selected_reads,
            focused_impact_challenge,
        )

        # Pure deletion hunk range in inherit.py:
        del_diff = 'diff --git a/A.java b/A.java\n--- a/A.java\n+++ b/A.java\n@@ -12,3 +12,0 @@\n-x\n-y\n-z\n'
        self.assertEqual(extract_hunk_positions(del_diff), {'A.java': [(12, 12)]})

        # Auxiliary test/aconfig location_gaps vs production location_gaps:
        controller = SimpleNamespace(
            units=[
                {'id': 'f001-h001', 'supported': True, 'old_path': 'services/core/java/Tracker.java',
                 'new_path': 'services/core/java/Tracker.java', 'patch': ''},
                {'id': 'f002-h001', 'supported': True, 'old_path': 'services/tests/wmtests/TrackerTests.java',
                 'new_path': 'services/tests/wmtests/TrackerTests.java', 'patch': ''},
                {'id': 'f003-h001', 'supported': True, 'old_path': 'flags/wm.aconfig',
                 'new_path': 'flags/wm.aconfig', 'patch': ''},
            ],
            repos=[SimpleNamespace(key='frameworks/base', head='abc', files={'services/core/java/Tracker.java'},
                                   read=lambda _p: 'class Tracker {\n  void check() {}\n}\n')],
            _owner=lambda p: (SimpleNamespace(key='frameworks/base', head='abc',
                                              files={'services/core/java/Tracker.java'},
                                              read=lambda _p: 'class Tracker {\n  void check() {}\n}\n'),
                              p.removeprefix('frameworks/base/')),
            record={'repositories': {}, 'location_handoff': {'status': 'READY',
                    'targets': {'frameworks/base': 'abc'}, 'unmapped_units': []}},
        )
        blocking, aux = _partition_location_gaps(
            controller,
            [
                'f002-h001: TrackerTests.java has no target test counterpart',
                'TrackerTests.java test fixture absent in Android 12',
                'f003-h001: wm.aconfig flag file does not exist',
                'f001-h001: missing caller edit site in Tracker.java',
            ],
            required={'f001-h001'}, test_ids={'f002-h001'},
        )
        self.assertEqual(len(aux), 3)
        self.assertEqual(blocking, ['f001-h001: missing caller edit site in Tracker.java'])

        # Direct promotion of grounded read_dependency target in primary repo:
        loc = {
            'primary_repository': 'frameworks/base',
            'units': [{'id': 'f001-h001', 'targets': [{
                'path': 'frameworks/base/services/core/java/Tracker.java',
                'symbol': 'check', 'line_start': 2, 'line_end': 2,
                'action': 'read_dependency', 'relationship': 'same_function', 'reason': 'r',
            }], 'evidence': [{'origin': 'target',
                              'path': 'frameworks/base/services/core/java/Tracker.java',
                              'line_start': 2, 'line_end': 2, 'excerpt': 'void check() {}', 'claim': 'c'}],
                'location_notes': 'n'}],
            'new_files': [], 'repository_requests': [],
        }
        promoted = _promote_selected_reads(
            controller, loc,
            {'edits': [{'unit_id': 'f001-h001', 'target_indices': [1]}]},
            'frameworks/base',
        )
        self.assertEqual(promoted['units'][0]['targets'][0]['action'], 'edit')

        # ExclusionReviewUnresolved triggers IMPACT_RECHECK_REQUIRED + focused_impact_challenge:
        handoff = object.__new__(BackendHandoff)
        handoff.controller = controller
        handoff.location = loc
        handoff.primary = 'frameworks/base'
        handoff.impact_challenge = None
        handoff.unknown_recheck = None
        handoff.unresolved = lambda child, blocked, msg='': (
            controller.record.update(completion_blocked_by=blocked), False)[1]
        detail = {'id': 'f001-h001', 'verdict': 'UNKNOWN', 'security_operation': 'op',
                  'blocking_analysis': 'Target entry still reachable.', 'blocking_evidence': [],
                  'state_flow_evidence': [], 'evidence': [], 'unresolved_assumptions': ['Check caller']}
        with patch('aosp_agent.exclusion_review.review_exclusions',
                   side_effect=ExclusionReviewUnresolved('unresolved', details=[detail])):
            handoff.accept(
                SimpleNamespace(record={}),
                {'status': 'NOT_AFFECTED', 'reasoning': 'r',
                 'scope_contract': {'donor_security_invariant': 'inv' * 10}},
                {'repository_requests': []},
                impact_only=False,
            )
        self.assertEqual(controller.record['replan_required'], 'IMPACT_RECHECK_REQUIRED')
        challenge = focused_impact_challenge(controller.record, loc, {'frameworks/base': 'abc'})
        self.assertIsNotNone(challenge)
        self.assertEqual(challenge[0]['id'], 'f001-h001')

    def test_new_files_coverage_and_absent_hook_exclusion_and_finish_cleanup(self):
        from aosp_agent.project_first import ProjectFirstAgent
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1) new_files unit passes implemented evidence & need_not_ported error does not suppress review_regions:
            before_prod = 'class Prod {\n  void check() {\n    allow();\n  }\n}\n'
            after_prod = 'class Prod {\n  void check() {\n    if (isPinned()) return;\n    allow();\n  }\n}\n'
            after_test = 'public class NewTests {\n  @org.junit.Test public void t() {}\n}\n'
            (root / 'Prod.java').write_text(after_prod)
            (root / 'NewTests.java').write_text(after_test)
            donor_prod = _unified_diff('Prod.java', before_prod, after_prod)
            donor_test = _unified_diff('NewTests.java', '', after_test)
            hunks = split_hunks(donor_prod + donor_test)
            plan = MappingPlan.create(
                {
                    'units': [
                        {'id': hunks[0]['id'], 'status': 'AFFECTED', 'invariant': 'Block pinned.',
                         'targets': [{'path': 'repo/Prod.java', 'symbol': 'check', 'line_start': 2, 'line_end': 4,
                                      'action': 'edit', 'relationship': 'same_function', 'reason': 'guard'}]},
                        {'id': hunks[1]['id'], 'status': 'AFFECTED', 'invariant': 'Add test.',
                         'targets': []},
                    ],
                    'new_files': [{'path': 'repo/NewTests.java', 'anchor_path': 'repo/Prod.java', 'reason': 'test'}],
                    'writable_paths': ['repo/Prod.java', 'repo/NewTests.java'],
                },
                [SimpleNamespace(key='repo', head='pinned')],
                hunks,
                {},
            )
            agent = object.__new__(AospBackportAgent)
            agent.record = {'required_affected_units': [hunks[0]['id']]}
            agent.case = SimpleNamespace(files=('Prod.java', 'NewTests.java'))
            agent._current_hunks = hunks
            agent.worktree = agent.run_dir = root
            agent.mapping_plan = plan
            agent.mapping_repository = 'repo'
            agent._target_baseline_lines = lambda p: before_prod.splitlines() if p == 'Prod.java' else None
            agent._artifact_baseline_text = lambda p: before_prod if p == 'Prod.java' else ''
            agent.location_handoff = SimpleNamespace(flag_support={}, controller=SimpleNamespace(
                by_key={'repo': SimpleNamespace(key='repo', files={'Prod.java'}, read=lambda _p: before_prod)}))
            cand = _unified_diff('Prod.java', before_prod, after_prod) + _unified_diff('NewTests.java', '', after_test)
            ledger = agent._check_hunk_results(
                f'HUNK-RESULT {hunks[0]["id"]} implemented Guarded check.\n'
                f'HUNK-RESULT {hunks[1]["id"]} implemented Created test file.',
                ['Prod.java', 'NewTests.java'], cand, review_mapped=False,
            )
            self.assertTrue(ledger['ok'], ledger['feedback'])

            # 2) Non-required read_dependency hunk adding absent construct in existing file passes no_target_counterpart:
            hooks_c = 'struct lsm_blob_sizes selinux_blob_sizes = {\n  .lbs_file = 8,\n};\n'
            hooks_hunk = split_hunks(_unified_diff(
                'security/selinux/hooks.c',
                hooks_c,
                'struct lsm_blob_sizes selinux_blob_sizes = {\n  .lbs_file = 8,\n  .lbs_backing_file = 8,\n};\n',
            ))[0]
            (root / 'tool-usage.jsonl').write_text(json.dumps({
                'uid': 'abc123def456', 'cmd': 'view-code', 'returncode': 0,
                'args': {'repo': 'target', 'path': 'security/selinux/hooks.c', 'start': '1', 'end': '3'},
            }) + '\n')
            c_repo = SimpleNamespace(key='kernel', files={'security/selinux/hooks.c'}, read=lambda _p: hooks_c)
            c_agent = object.__new__(AospBackportAgent)
            c_agent.run_dir = root
            c_agent.record = {'required_affected_units': ['f001-h099']}
            c_agent.mapping_repository = 'kernel'
            c_agent.mapping_plan = MappingPlan.create(
                {'units': [{'id': hooks_hunk['id'], 'status': 'AFFECTED', 'invariant': 'inv',
                            'targets': [{'path': 'kernel/security/selinux/hooks.c', 'symbol': 'selinux_blob_sizes',
                                         'line_start': 1, 'line_end': 3, 'action': 'read_dependency',
                                         'relationship': 'dependency', 'reason': 'no lbs_backing_file in 5.10'}]}],
                 'writable_paths': []},
                [SimpleNamespace(key='kernel', head='pinned')], [hooks_hunk], {},
            )
            c_agent.location_handoff = SimpleNamespace(
                flag_support={},
                controller=SimpleNamespace(by_key={'kernel': c_repo}, _owner=lambda p: (c_repo, p.removeprefix('kernel/'))),
                target_content=lambda p: hooks_c,
            )
            excl = c_agent._exclusion_evidence(
                {'id': hooks_hunk['id'], 'reason': 'evidence=no_target_counterpart tools=abc123def456'}, hooks_hunk)
            self.assertTrue(excl['ok'], excl)
            c_agent.record = {'required_affected_units': [hooks_hunk['id']]}
            self.assertFalse(c_agent._exclusion_evidence(
                {'id': hooks_hunk['id'], 'reason': 'evidence=no_target_counterpart tools=abc123def456'}, hooks_hunk)['ok'])

            # 3) _finish clears stale failure fields when a later round succeeds:
            pfa = object.__new__(ProjectFirstAgent)
            pfa.record = {
                'status': 'REPLANNING', 'impact_decision': 'AFFECTED',
                'completion_blocked_by': 'MIGRATION_SCOPE_UNRESOLVED',
                'location_gaps': [{'unit_id': 'f002-h001'}],
                'migration_scope_error': 'old error',
                'impact_analysis': {'status': 'CONFIRMED'},
                'rounds': [{'record': str(root / 'r03.json'), 'projects': ['kernel']}],
            }
            pfa._save = lambda: None
            done = pfa._finish({'status': 'PATCH_UNVERIFIED', 'impact_decision': 'AFFECTED'})
            self.assertNotIn('completion_blocked_by', done)
            self.assertNotIn('location_gaps', done)
            self.assertNotIn('migration_scope_error', done)

    def test_stability_fixes_location_batching_java_direct_edit_and_read_dependency_guidance(self):
        from aosp_agent.location_handoff import _qualify_unique_repo_paths, ground_locations, locate
        from aosp_agent.mapped_coverage import _method_evidence, _review_payload, collect_regions
        from aosp_agent.mapping_plan import MappingEvidenceError, MappingPlanner
        from aosp_agent.java_regions import JavaSource
        from aosp_agent.hunk_scope import change_blocks
        from aosp_agent.discovery import Repository, diff_units
        from aosp_agent.prompts import backport_prompt
        from aosp_agent.case import Case
        from engine_fixtures import GitFixture, git

        # 1) Unique unprefixed path auto-qualification + batched evidence & catalog errors in ground_locations:
        with GitFixture() as fx:
            source = 'class Prod {\n  void run() {\n    work();\n  }\n}\n'
            (fx.repo / 'src/Prod.java').parent.mkdir(parents=True, exist_ok=True)
            (fx.repo / 'src/Prod.java').write_text(source)
            git(fx.repo, 'add', 'src/Prod.java')
            git(fx.repo, 'commit', '-qm', 'add Prod.java')
            head = git(fx.repo, 'rev-parse', 'HEAD')
            repo = Repository('frameworks/base', fx.repo, head, {'src/Prod.java': '100644'})
            prod_diff = _unified_diff('src/Prod.java', source, source.replace('work();', 'check();'))
            units = diff_units(prod_diff)
            mapper = MappingPlanner([repo], units)
            from contextlib import nullcontext
            controller = SimpleNamespace(
                repos=[repo], units=units, mapper=mapper, _owner=mapper._owner, donor={},
                catalog_projects={'frameworks/base'}, record={}, run_dir=fx.root,
                diff=prod_diff, backend_impact_seed={},
                location_feedback=None, location_seed=None,
                _donor_tools_context=lambda: '', _save=lambda: None,
                _runtime=lambda *_a: nullcontext(SimpleNamespace(start=lambda *a: None)),
            )
            unprefixed = {
                'primary_repository': 'frameworks/base',
                'units': [{
                    'id': units[0]['id'],
                    'targets': [{'path': 'src/Prod.java', 'symbol': 'run', 'line_start': 2, 'line_end': 4,
                                 'action': 'edit', 'relationship': 'same_function', 'reason': 'ok'}],
                    'evidence': [{'origin': 'target', 'path': 'src/Prod.java', 'line_start': 2, 'line_end': 4,
                                  'excerpt': 'void run() {', 'claim': 'entry'}],
                    'location_notes': 'auto qualify',
                }],
                'new_files': [],
                'repository_requests': [],
            }
            qualified = ground_locations(controller, unprefixed)
            self.assertEqual(qualified['units'][0]['targets'][0]['path'], 'frameworks/base/src/Prod.java')
            # Ambiguous across two repos stays untouched:
            controller_two = SimpleNamespace(repos=[
                repo,
                SimpleNamespace(key='packages/modules/Other', files={'src/Prod.java'}),
            ])
            self.assertEqual(_qualify_unique_repo_paths(controller_two, unprefixed)['units'][0]['targets'][0]['path'],
                             'src/Prod.java')

            # Batched target error + invalid catalog request surface together in one attempt:
            both_bad = {
                **unprefixed,
                'units': [{
                    **unprefixed['units'][0],
                    'evidence': [{'origin': 'target', 'path': 'frameworks/base/src/Prod.java',
                                  'line_start': 2, 'line_end': 4, 'excerpt': 'WRONG EXCERPT', 'claim': 'c'}],
                }],
                'repository_requests': [{
                    'repository': 'packages/modules/Bluetooth',
                    'unit_id': units[0]['id'],
                    'reason': 'guess',
                    'evidence': unprefixed['units'][0]['evidence'],
                }],
            }
            with self.assertRaises(MappingEvidenceError) as raised:
                ground_locations(controller, both_bad)
            paths = {err['path'] for err in raised.exception.errors}
            self.assertTrue(any(p.startswith('/units/0/') for p in paths), paths)
            self.assertIn('/repository_requests/0/repository', paths)

            # locate() prompt embeds admitted repository keys and anti-hallucination warning:
            captured = []
            controller.grounded_location = None
            controller._protect = lambda p: controller.protected.__setitem__(p, 'sha')
            controller.protected = {}
            controller._turn = lambda _rt, p, *_a, **_kw: (captured.append(p), unprefixed)[1]
            controller.execution_budget = None
            with TemporaryDirectory() as tmp:
                controller.run_dir = Path(tmp)
                loc_hints = {'issues': [], 'source_history': {}, 'target_history': [], 'units': []}
                grounded = locate(controller, {'repositories': ['frameworks/base']}, loc_hints, 1)
            self.assertIsNotNone(grounded)
            self.assertIn('Admitted repositories: ["frameworks/base"]', captured[0])
            self.assertIn('.aconfig', captured[0])

        # 2) _read_dependency_absent_construct handles pure additions calling existing helpers + aligns prompt/error:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            hooks_c = (
                'struct file_security_struct *selinux_file(const struct file *file);\n'
                'static int selinux_file_alloc_security(struct file *file) { return 0; }\n'
                'static int selinux_mmap_file(struct file *file, unsigned long prot) {\n  return 0;\n}\n'
            )
            add_absent = _unified_diff(
                'security/selinux/hooks.c',
                hooks_c,
                hooks_c.replace(
                    'static int selinux_file_alloc_security(struct file *file) { return 0; }',
                    'static int selinux_file_alloc_security(struct file *file) { return 0; }\n'
                    'static int selinux_backing_file_alloc(struct file *backing_file, const struct file *user_file) {\n'
                    '  struct backing_file_security_struct *bfsec = selinux_backing_file(backing_file);\n'
                    '  bfsec->uf_sid = selinux_file(user_file)->sid;\n'
                    '  return 0;\n}',
                ),
            )
            mod_existing = _unified_diff(
                'security/selinux/hooks.c',
                hooks_c,
                hooks_c.replace('static int selinux_mmap_file(struct file *file, unsigned long prot)',
                                'static int selinux_mmap_file(struct file *file, unsigned long reqprot)'),
            )
            h_absent = split_hunks(add_absent)[0]
            h_mod = split_hunks(mod_existing)[0]
            (root / 'tool-usage.jsonl').write_text(json.dumps({
                'uid': 'feed1234abcd', 'cmd': 'view-code', 'returncode': 0,
                'args': {'repo': 'target', 'path': 'security/selinux/hooks.c', 'start': '1', 'end': '5'},
            }) + '\n')
            c_repo = SimpleNamespace(key='kernel', files={'security/selinux/hooks.c'}, read=lambda _p: hooks_c)
            c_agent = object.__new__(AospBackportAgent)
            c_agent.run_dir = root
            c_agent.record = {'required_affected_units': []}
            c_agent.mapping_repository = 'kernel'
            c_agent.mapping_plan = MappingPlan.create(
                {'units': [
                    {'id': h_absent['id'], 'status': 'AFFECTED', 'invariant': 'inv1',
                     'targets': [{'path': 'kernel/security/selinux/hooks.c', 'symbol': 'selinux_file_alloc_security',
                                  'line_start': 1, 'line_end': 5, 'action': 'read_dependency',
                                  'relationship': 'dependency', 'reason': 'no backing file hook'}]},
                    {'id': h_mod['id'], 'status': 'AFFECTED', 'invariant': 'inv2',
                     'targets': [{'path': 'kernel/security/selinux/hooks.c', 'symbol': 'selinux_mmap_file',
                                  'line_start': 3, 'line_end': 5, 'action': 'read_dependency',
                                  'relationship': 'same_function', 'reason': 'existing hook'}]},
                ], 'writable_paths': []},
                [SimpleNamespace(key='kernel', head='pinned')], [h_absent, h_mod], {},
            )
            c_agent.location_handoff = SimpleNamespace(
                flag_support={},
                controller=SimpleNamespace(by_key={'kernel': c_repo}, _owner=lambda p: (c_repo, p.removeprefix('kernel/'))),
                target_content=lambda p: hooks_c,
            )
            self.assertTrue(c_agent._exclusion_evidence(
                {'id': h_absent['id'], 'reason': 'evidence=no_target_counterpart tools=feed1234abcd'}, h_absent)['ok'])
            self.assertFalse(c_agent._exclusion_evidence(
                {'id': h_mod['id'], 'reason': 'evidence=no_target_counterpart tools=feed1234abcd'}, h_mod)['ok'])
            impl_err = c_agent._implemented_hunk_evidence(h_absent, 'dummy')['error']
            self.assertIn('no_target_counterpart', impl_err)

            bp = backport_prompt(
                Case(cve='CVE-TEST', project='kernel', repository='kernel',
                     source_commit='c1', source_parent='p1', target_commit='HEAD',
                     files=('security/selinux/hooks.c',)),
                'assessment', add_absent, 'starting', 'message',
            )
            self.assertIn('read_dependency', bp)
            self.assertIn('no_target_counterpart', bp)

        # 3) Narrow Java method sub-range gets direct_edit, adjacent member insertion doesn't trigger false OUTSIDE_MAPPING,
        # and >8 Java regions deduplicate identical large method excerpts via same_as:
        java_before = (
            'class Starter {\n'
            '  void helper() {\n    start();\n  }\n'
            '  int shouldAbort(int uid) {\n'
            '    int a = 1;\n'
            '    int b = 2;\n'
            '    int c = 3;\n'
            '    // ' + ('x' * 700) + '\n'
            '    return callSite(uid);\n'
            '  }\n'
            '  int callSite(int uid) { return uid; }\n'
            '}\n'
        )
        java_after = java_before.replace('    return callSite(uid);', '    if (uid < 0) return 1;\n    return callSite(uid);')
        cand_patch = _unified_diff('Starter.java', java_before, java_after)
        blocks = [(a, b, {row['new_line'] for row in rows if row['marker'] == '+'})
                  for a, b, rows in change_blocks(cand_patch)]
        sub_region = {'path': 'Starter.java', 'symbol': 'shouldAbort', 'line_start': 5, 'line_end': 6,
                      'region_kind': 'method', 'action': 'edit', 'relationship': 'same_function'}
        detail, err = _method_evidence(JavaSource('Starter.java', java_before),
                                       JavaSource('Starter.java', java_after), blocks, sub_region)
        self.assertIsNone(err)
        self.assertEqual(detail['kind'], 'direct_edit')
        self.assertTrue(detail['added_executable_lines'])

        # >8 Java regions in collect_regions + _review_payload deduplication:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'Starter.java').write_text(java_after)
            fake_hunks = []
            plan_units = []
            claims = []
            for idx in range(1, 11):
                uid = f'f001-h{idx:03d}'
                fake_hunks.append({'id': uid, 'path': 'Starter.java',
                                   'old_path': 'Starter.java', 'new_path': 'Starter.java',
                                   'patch': f'@@ -6,1 +6,1 @@\n-    int a = {idx};\n+    int a = {idx + 10};\n'})
                plan_units.append({'id': uid, 'status': 'AFFECTED', 'invariant': 'Guard start.',
                                   'targets': [{'path': 'repo/Starter.java', 'symbol': 'shouldAbort',
                                                'line_start': 5, 'line_end': 6, 'action': 'edit',
                                                'relationship': 'same_function', 'reason': 'r'}]})
                claims.append({'id': uid, 'target_evidence': {
                    'required': True, 'ok': False,
                    'regions': [{'ok': False, 'mapping': plan_units[-1]['targets'][0]}],
                }})
            j_agent = object.__new__(AospBackportAgent)
            j_agent.worktree = root
            j_agent.mapping_repository = 'repo'
            j_agent._current_hunks = fake_hunks
            j_agent._artifact_baseline_text = lambda _p: java_before
            j_agent.mapping_plan = MappingPlan.create(
                {'units': plan_units, 'writable_paths': ['repo/Starter.java']},
                [SimpleNamespace(key='repo', head='pinned')], fake_hunks, {},
            )
            reqs = collect_regions(j_agent, claims, cand_patch)
            self.assertEqual(len(reqs), 10)
            payload = json.loads(_review_payload(reqs))
            self.assertEqual(payload[1]['baseline']['same_as'], 'f001-h001:1')
            self.assertEqual(payload[1]['candidate']['same_as'], 'f001-h001:1')

        # Partial in-scope bind_changes with adjacent pure addition does not block with site_binding OUTSIDE_MAPPING:
        tracker_before = (
            'class Tracker {\n'
            '  boolean hasVisible(int uid) {\n'
            '    return match(uid, null);\n'
            '  }\n'
            '  boolean match(int uid, Object pred) { return false; }\n'
            '}\n'
        )
        tracker_after = tracker_before.replace('    return match(uid, null);', '    return match(uid, wpc -> true);')
        tracker_after = tracker_after.replace('  }\n', '  }\n  boolean hasVisibleNotPinned(int uid) {\n    return match(uid, null);\n  }\n', 1)
        cand_tracker = _unified_diff('Tracker.java', tracker_before, tracker_after)
        dh = split_hunks(cand_tracker)[0]
        with TemporaryDirectory() as tmp:
            t_root = Path(tmp)
            (t_root / 'Tracker.java').write_text(tracker_after)
            t_agent = object.__new__(AospBackportAgent)
            t_agent.worktree = t_agent.run_dir = t_root
            t_agent.record = {}
            t_agent.case = SimpleNamespace(files=('Tracker.java',))
            t_agent._current_hunks = [dh]
            t_agent.mapping_repository = 'repo'
            t_agent._artifact_baseline_text = lambda _p: tracker_before
            t_agent._target_baseline_lines = lambda _p: tracker_before.splitlines()
            t_agent.mapping_plan = MappingPlan.create(
                {'units': [{'id': dh['id'], 'status': 'AFFECTED', 'invariant': 'Keep predicate.',
                            'targets': [{'path': 'repo/Tracker.java', 'symbol': 'hasVisible',
                                         'line_start': 2, 'line_end': 4, 'region_kind': 'method',
                                         'action': 'edit', 'relationship': 'same_function', 'reason': 'r'}]}],
                 'writable_paths': ['repo/Tracker.java']},
                [SimpleNamespace(key='repo', head='pinned')], [dh], {},
            )
            ev = t_agent._implemented_hunk_evidence(dh, cand_tracker)
            self.assertTrue(ev['ok'], ev)
            self.assertNotIn('site_binding', ev['regions'][0])


if __name__ == '__main__':
    unittest.main()
