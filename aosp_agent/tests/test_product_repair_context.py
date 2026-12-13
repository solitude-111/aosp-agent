"""Fixture builds only: scope, error filtering and failed-variant preservation."""
import json
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from aosp_agent.build_feedback import build_feedback
from aosp_agent.joint_validation import _preserve_behavior, finish_joint


class ProductRepairContextTest(TestCase):
    targets = {
        'a': (('src/A.java', 'Common.h'), {'src/A.java'}),
        'b': (('src/B.java', 'Common.h', 'Unchanged.cc'), {'src/B.java'}),
    }

    @staticmethod
    def failed(output):
        command = dict(stage='android_module_build', build_scope='default_product',
                       bundle_sha256='bundle', source_restoration='PASS',
                       product_build_returncode=1, returncode=1, stdout=output, stderr='')
        return dict(status='FAIL', bundle_sha256='bundle', commands=[command],
                    candidate_bundle_sha256='actual')

    def test_prefer_edited_file_keep_three_unique_errors_in_one_repo(self):
        result = self.failed(
            'other/File.java:1: error: unrelated\n'
            'b/Unchanged.cc:7: error: not edited\n'
            'a/other.java:1: error: not authorized\n'
            '/home/private/build/b/src/B.java:2:3: error: missing /home/private/path\n'
            './b/src/B.java:2:3: error: missing /home/private/path\n'
            'a/src/A.java:3: error: other repo\n'
            'src/B.java:4: error: API_KEY=secret\n'
            'src/B.java:5: error: second\n'
            'B.java:6: error: third\n'
            'b/src/B.java:7: error: fourth\n')
        feedback = build_feedback(result, Path('.'), targets=self.targets)
        self.assertEqual((feedback['repository'], feedback['file'], feedback['line'], feedback['column']),
                         ('b', 'b/src/B.java', 2, 3))
        self.assertEqual([r['line'] for r in feedback['related_diagnostics']], [5, 6])
        for word in ('private', 'secret', 'other', 'unrelated', 'fourth'):
            self.assertNotIn(word, json.dumps(feedback))

    def test_unknown_paths_and_single_repository_fallback(self):
        for path in ('Common.h', '../a/src/A.java', 'out/gen/Unmapped.java'):
            result = self.failed(path + ':3: error: unknown')
            self.assertNotIn('repository', build_feedback(result, Path('.'), targets=self.targets))
        result = self.failed('ld.lld: error: undefined symbol: f')
        self.assertEqual(build_feedback(result, Path('.'), targets={'a': self.targets['a']})['repository'], 'a')
        result = self.failed('src/B.java:3: error: compile\nNo space left on device')
        self.assertIsNone(build_feedback(result, Path('.'), targets=self.targets))

    def test_ambiguous_multi_repository_failure_stops_before_any_write(self):
        result = self.failed('Common.h:3: error: ambiguous')
        keys = list(self.targets)
        record = {'status': 'PATCH_UNVERIFIED', 'patches': {k: {'sha256': k} for k in keys}}
        controller = SimpleNamespace(product_attempts=SimpleNamespace(remaining=lambda: 2),
            record=record, joint_plan={'required_repositories': keys}, run_dir=Path('.'),
            children={k: SimpleNamespace(case=SimpleNamespace(files=paths), record={})
                      for k, (paths, _) in self.targets.items()}, _save=lambda: None)
        with patch('aosp_agent.candidate_store.archive_controller_candidates'), \
                patch('aosp_agent.joint_validation.verify_joint', return_value=result):
            finish_joint(controller, verify=True, assessment={})
        self.assertEqual(record['status'], 'VALIDATION_FAILED')
        self.assertEqual(record['android_module_build'], 'FAIL')
        self.assertIs(record['joint_verification'], result)
        self.assertEqual(record['unassigned_diagnostic']['returncode'], 1)
        self.assertEqual(record['compiler_repair_status'], 'AMBIGUOUS_REPAIR_REPOSITORY')
        self.assertNotIn('compiler_repairs', record)

    def test_preserve_production_edits_and_guards_bound_to_failed_candidate(self):
        record = dict(hunk_coverage={'patch_sha256': 'p', 'production': {'accepted': ['h1', 'h2']}},
                      hunk_results=[{'id': 'h1', 'status': 'implemented'},
                                    {'id': 'h2', 'status': 'need_not_ported'},
                                    {'id': 'test', 'status': 'implemented'}],
                      repair_obligation_review={'patch_sha256': 'p', 'mapping_plan_sha256': 'm',
                          'obligations': [{'id': 'guard:1', 'verdict': 'covered'},
                                          {'id': 'guard:2', 'verdict': 'missing'}]})
        self.assertEqual(_preserve_behavior(record, 'p', 'm'),
                         {'preserve_hunks': ['h1'], 'preserve_obligations': ['guard:1']})
        self.assertEqual(_preserve_behavior(record, 'other', 'm'),
                         {'preserve_hunks': [], 'preserve_obligations': []})
        record['mapping_plan_sha256'] = 'm'
        self.assertEqual(_preserve_behavior(record, 'p', 'new'),
                         {'preserve_hunks': [], 'preserve_obligations': []})

    def test_read_only_tie_break_requires_a_changed_line_in_the_exact_file(self):
        from unittest.mock import MagicMock
        from aosp_agent.joint_validation import _attribute_ambiguous
        from test_diff_workflow import diff
        prior = {'a': 'sha-a', 'b': 'sha-b'}
        controller = MagicMock(record={}, children={
            key: SimpleNamespace(record={}, _render_patch=lambda: diff('src/A.java', 'old();\n', 'newApi();\n'))
            for key in prior})
        controller._candidate_hashes.return_value = prior
        for filename, excerpt, expected in (
                ('a/src/A.java', 'newApi();', 'a'), ('b/src/B.java', 'newApi();', None),
                ('a/Common.h', 'newApi();', None), ('a/src/A.java', 'guess();', None),
                ('UNKNOWN', '', None)):
            controller.record.clear()
            controller._turn.return_value = {'file': filename, 'excerpt': excerpt}
            found = _attribute_ambiguous(controller, {'error': 'newApi()'}, prior, self.targets)
            self.assertEqual(found, expected)
            self.assertTrue(controller._turn.call_args.kwargs['read_only'])
            self.assertIsNone(_attribute_ambiguous(controller, {}, prior, self.targets))
        self.assertEqual(controller._turn.call_count, 5)

    def test_compiler_fix_targets_the_actual_sent_patch(self):
        from engine_fixtures import GitFixture
        from test_product_retry_flow import ProductRetryFlowTest

        with GitFixture() as fixture:
            result, writes, built = ProductRetryFlowTest().exercise(fixture, [None, None], failures=1)
            self.assertEqual(result['status'], 'VALIDATED')
            self.assertEqual(len(built), 2)
            self.assertIn(built[0], writes[1])
            self.assertIn('"changed_files": ["counter.py"]', writes[1])
            self.assertIn('"preserve_hunks": ["f001-h001"]', writes[1])
