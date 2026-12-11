import unittest

from aosp_agent.build_discovery import discover_build, glob_matches, parse_modules
from aosp_agent.discovery import diff_units
from aosp_agent.validation_plan import make_plan, normalize_checks
from aosp_agent.verification_evidence import validation_policy
from test_diff_workflow import diff


class Blobs:
    def __init__(self, files):
        self.files = files
        self.head = 'fixed-target-commit'

    def read(self, path):
        return self.files[path]


class ValidationPlanTest(unittest.TestCase):
    def test_product_build_needs_no_module_ownership_or_build_file_reads(self):
        class Unreadable:
            head = 'fixed'
            def read(self, path):
                raise AssertionError(path)
        for paths in (['src/Main.java'], ['tests/AppTest.java'], ['include/guard.h'], ['Android.bp']):
            with self.subTest(paths=paths):
                plan = make_plan(Unreadable(), [], {}, paths, '', build_runner='/trusted/build')
                self.assertEqual(plan['checks'], [
                    {'stage': 'android_module_build', 'argv': ['/trusted/build'], 'artifacts': []}])

    def test_old_product_checks_coalesce_without_module_artifact_requirements(self):
        checks = normalize_checks([
            {'stage': 'android_module_build', 'argv': ['/opt/module-build-r760.sh', name],
             'artifacts': ['out-artifacts/legacy.jar'], 'coverage': 'partial'} for name in ('a', 'b')])
        self.assertEqual(checks, [{'stage': 'android_module_build', 'argv': ['/opt/module-build-r760.sh'],
                                   'artifacts': []}])

    def test_fresh_product_receipt_decides_build_even_with_historical_partial_metadata(self):
        command = {'stage': 'android_module_build', 'build_scope': 'default_product', 'returncode': 0,
                   'product_build_returncode': 0, 'coverage': 'partial', 'build_receipt_verified': True,
                   'covers': ['repo']}
        for changes, accepted in (({}, True), ({'build_receipt_verified': False}, False),
                                  ({'product_build_returncode': 7}, False), ({'returncode': 119}, False)):
            with self.subTest(changes=changes):
                policy = validation_policy([{**command, **changes}], ['repo'], expected_checks=1)
                self.assertEqual(policy['satisfied'], accepted)

    def test_unrelated_opaque_metadata_preserves_known_test_source_roles(self):
        files = {
            'native/Android.bp': 'cc_test {name: "native_test", srcs: ["Test.cpp"]}',
            'java/Android.bp': 'android_robolectric_test {name: "java_test", srcs: ["Test.java"]}',
            'other/Android.bp': 'unrecognized = missing_variable',
            'native/Test.cpp': '',
            'java/Test.java': '',
        }
        repo = Blobs(files)
        changed = ['native/Test.cpp', 'java/Test.java']
        self.assertEqual(discover_build(repo, changed)['test_only_paths'], sorted(changed))
        repo = Blobs({**files, 'Android.bp': 'unrecognized = missing_variable'})
        self.assertEqual(discover_build(repo, changed)['test_only_paths'], [])

    def test_unresolved_possible_consumer_cannot_be_hidden_by_resolved_one(self):
        repo = Blobs({'Android.bp': 'java_library {name: "simple", srcs: ["A.java"]}\n'
                      'java_library {name: "conditional", target: {android: {srcs: ["A.java"]}}}\n'})
        result = discover_build(repo, ['A.java'])
        self.assertEqual(result['production_uncovered'], [])
        self.assertEqual(result['status'], 'UNRESOLVED')
        self.assertEqual(result['unresolved_consumers'][0]['module'], 'conditional')
        repo.files['Android.bp'] = repo.files['Android.bp'].replace('srcs: ["A.java"]}}', 'srcs: ["Unrelated.java"]}}')
        self.assertEqual(discover_build(repo, ['A.java'])['status'], 'RESOLVED')
        repo.files['Android.bp'] += '\ncustom_java_module {name: "custom", srcs: ["A.java"]}'
        self.assertEqual(discover_build(repo, ['A.java'])['status'], 'UNRESOLVED')
        repo.files['Android.bp'] = repo.files['Android.bp'].replace('srcs: ["A.java"]}', 'srcs: shared_sources}')
        self.assertEqual(discover_build(repo, ['A.java'])['status'], 'UNRESOLVED')

    def test_source_only_and_overridden_plans_do_not_read_build_metadata(self):
        class NoBuildReads:
            head = 'pinned'
            @property
            def files(self):
                raise AssertionError('must not enumerate project files')
            def read(self, path):
                raise AssertionError('must not read build metadata')
        for options, reason in (({}, 'NO_BUILD_RUNNER'),
                                ({'build_runner': '/trusted/build', 'build_requested': False}, 'BUILD_NOT_REQUESTED'),
                                ({'build_runner': '/trusted/build', 'explicit': {'android_module_build': [['trusted-build']]}}, 'EXPLICIT_BUILD_OVERRIDE')):
            with self.subTest(options=options):
                plan = make_plan(NoBuildReads(), [], {}, ['A.java'], '', **options)
                self.assertEqual(plan['build']['reason'], reason)
        self.assertEqual(make_plan(NoBuildReads(), [], {}, ['A.java'], '', explicit=[], build_runner='/trusted/build')['checks'], [])

    def test_literal_modules_filegroups_globs_and_exclusions(self):
        repo = Blobs({
            'src/Android.bp': 'filegroup { name: "sources", srcs: ["**/*.java"], exclude_srcs: ["Skip.java"] }',
            'app/Android.bp': 'java_library { name: "client", srcs: [":sources"], min_sdk_version: 29 }',
        })
        result = discover_build(repo, ['src/Good.java', 'src/nested/Other.java'])
        self.assertEqual(result['status'], 'RESOLVED')
        self.assertEqual([m['name'] for m in result['modules']], ['client'])
        self.assertEqual(result['issues'], [])
        self.assertEqual(discover_build(repo, ['src/Skip.java'])['status'], 'UNRESOLVED')
        self.assertFalse(glob_matches('*.java', 'nested/Good.java'))
        with self.assertRaises(ValueError):
            glob_matches('../*.java', '../Good.java')

    def test_dynamic_conditional_defaults_and_ambiguous_modules_stay_unresolved(self):
        inputs = [
            'java_library {name: "client", srcs: shared_sources + ["A.java"]}',
            'java_library {name: "client", srcs: ["A.java"], arch: {arm64: {srcs: ["B.java"]}}}',
            'java_defaults {name: "base", exclude_srcs: ["A.java"]}\njava_library {name: "client", defaults: ["base"], srcs: ["A.java"]}',
            'java_library {name: "client", srcs: ["A.java"]}\njava_library {name: "client", srcs: ["A.java"]}',
            'filegroup {name: "a", srcs: [":b"]}\nfilegroup {name: "b", srcs: [":a"]}\njava_library {name: "client", srcs: [":a"]}',
            'java_library {name: "client", srcs: ["A.java"], exclude_srcs: [":excluded"]}',
        ]
        for content in inputs:
            with self.subTest(content=content):
                result = discover_build(Blobs({'Android.bp': content}), ['A.java'])
                self.assertEqual(result['status'], 'UNRESOLVED')
                self.assertTrue(result['issues'])

    def test_partial_ownership_and_scan_limit_do_not_generate_build(self):
        repo = Blobs({'Android.bp': 'java_library {name: "client", srcs: ["A.java"]}'})
        result = discover_build(repo, ['A.java', 'B.java'])
        self.assertEqual(result['status'], 'UNRESOLVED')
        self.assertEqual(result['uncovered'], ['B.java'])
        self.assertEqual(discover_build(repo, ['A.java'], limit=0)['status'], 'UNRESOLVED')
        plan = make_plan(repo, [], {}, ['A.java', 'B.java'], '', build_runner='/trusted/build')
        self.assertEqual(plan['checks'][0]['argv'], ['/trusted/build'])

    def test_source_contract_uses_only_novel_donor_additions_with_coordinates(self):
        before = 'void accept() {\n  contextToken();\n  oldToken();\n}\n'
        after = before.replace('oldToken();', 'newGuard();')
        patch = diff('donor/New.java', before, after)
        units = diff_units(patch)
        repo = Blobs({'Old.java': before, 'Android.bp': 'java_library {name: "client", srcs: ["Old.java"]}'})
        plan = make_plan(repo, units, {units[0]['id']: ['Old.java']}, ['Old.java'], patch,
                         build_runner='/trusted/build')
        self.assertEqual(plan['checks'][0]['argv'], ['/trusted/build'])
        self.assertEqual(len(plan['checks']), 1)
        self.assertEqual(plan['provenance'][0]['terms'], ['newGuard'])
        self.assertEqual(plan['provenance'][0]['status'], 'ADVISORY')
        self.assertFalse(plan['provenance'][0]['blocks_validation'])
        self.assertFalse(plan['provenance'][0]['provides_validation_credit'])
        self.assertEqual(plan['provenance'][0]['added_lines'], [{'line': 3, 'text': '  newGuard();'}])
        self.assertEqual(plan['target_commit'], repo.head)
        self.assertFalse(plan['runtime_security_proven'])

    def test_baseline_markers_and_missing_runner_cannot_manufacture_checks(self):
        before = 'void accept() { oldToken(); }\n'
        after = 'void accept() { newGuard(); }\n'
        patch = diff('New.java', before, after)
        units = diff_units(patch)
        repo = Blobs({'Old.java': after, 'Android.bp': 'java_library {name: "client", srcs: ["Old.java"]}'})
        plan = make_plan(repo, units, {units[0]['id']: ['Old.java']}, ['Old.java'], patch)
        self.assertEqual(plan['checks'], [])
        self.assertEqual(plan['provenance'][0]['status'], 'NO_NOVEL_MARKER')
        self.assertFalse(plan['build']['runner_configured'])

    def test_explicit_stage_override_empty_disable_and_disabled_auto(self):
        before, after = 'oldToken();\n', 'newGuard();\n'
        patch = diff('Old.java', before, after)
        units = diff_units(patch)
        repo = Blobs({'Old.java': before, 'Android.bp': 'java_library {name: "client", srcs: ["Old.java"]}'})
        args = (repo, units, {units[0]['id']: ['Old.java']}, ['Old.java'], patch)
        manual = {'source_contract': [['trusted-check', 'Old.java']]}
        plan = make_plan(*args, explicit=manual, build_runner='/trusted/build')
        self.assertEqual([c['argv'][0] for c in plan['checks']], ['/trusted/build', 'trusted-check'])
        self.assertEqual(make_plan(*args, explicit=[], build_runner='/trusted/build')['checks'], [])
        self.assertEqual(make_plan(*args, auto=False)['checks'], [])
        self.assertEqual(make_plan(*args, auto=False, explicit=manual)['checks'][0]['argv'][0], 'trusted-check')
        for invalid in ({'checks': 'wrong'}, {'checks': [], 'ignored': []}, {'stage': 'wrong'}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                normalize_checks(invalid)

    def test_malformed_and_commented_build_blocks_do_not_become_modules(self):
        modules, issues = parse_modules('// java_library { name: "fake" }\njava_library { name: "broken", srcs: [', 'Android.bp')
        self.assertEqual(modules, [])
        self.assertTrue(issues)
