"""Cross-case reuse on small Git checkouts with disposable copy layers."""
from contextlib import contextmanager
from copy import deepcopy
import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase, mock

from aosp_agent.controlled_build import controlled_build_session
from aosp_agent.lifecycle import RecoveryBlocked, source_lease
from aosp_agent.preparation import PreparationBlocked, PreparationManager
from engine_fixtures import git
from test_legacy_preparation_delta import prepared_fixture


class CheckoutBaselineTest(TestCase):
    def setUp(self):
        fixture = prepared_fixture(complete=False)
        self.fx, manager, original, self.pins, self.alternate, self.repos = fixture.__enter__()
        self.addCleanup(fixture.__exit__, None, None, None)
        manager.release(original)
        self.config, self.frozen = manager.config, manager.frozen
        self.task, self.mounts = original.task, manager.overlays
        self.row = 0

    @contextmanager
    def new_case(self):
        self.row += 1
        with source_lease(self.fx.source_root):
            manager = PreparationManager(self.config, overlays=self.mounts)
            manager.frozen = deepcopy(self.frozen)
            directory = self.fx.run_root / f'row-{self.row}'
            manifest = manager.frozen[self.task.target_revision]['provenance']
            manifest['ref_advertisements_file'] = str(directory / 'ref.json')
            case = manager.prepare(self.task, directory)
            try:
                yield case
            finally:
                manager.release(case)

    @contextmanager
    def send(self, case, *keys):
        children = {key: SimpleNamespace(case=SimpleNamespace(files=['file'], target_commit=self.pins[key]))
                    for key in keys or ['repo']}
        controller = SimpleNamespace(prepared_case=case, children=children, record={},
                                     run_dir=case.receipt_path.parent, _audit=mock.Mock())
        with controlled_build_session(controller) as build:
            with build.candidate_environment():
                yield build

    def initialize(self):
        with self.new_case() as case:
            with self.send(case):
                self.assertEqual(case.materialized, set(self.pins))
                self.assertFalse(case.inherited)
            self.assertFalse(case.baseline.path.exists())
        self.assertTrue(case.baseline.report['published'])
        self.assertTrue(case.baseline.path.exists())
        return case

    def test_reused_case_builds_two_distinct_candidates_and_restores_each(self):
        from aosp_agent.mapped_run import _from_case
        from engine_fixtures import BASELINE, FIXED, ScriptedRuntime, write_counter
        from test_diff_workflow import QueueRuntime
        from test_product_retry_flow import product_runner
        import test_project_first as projects

        runner, _ = product_runner(self.fx, failures=1)
        self.config['build']['runner'] = str(runner)
        self.initialize()
        with self.new_case() as case:
            mapping = QueueRuntime([(projects.ProjectFirstTest().assessment(), None)])
            backend = ScriptedRuntime(self.fx.assessment(), [write_counter(FIXED + '# first\n'),
                                                            write_counter(FIXED + '# second\n')])

            def runtime(**options):
                return mapping if Path(options['events_path']).name == 'sdk-assessment.jsonl' else backend

            agent = _from_case(self.fx.case(), self.fx.source_root, self.fx.run_root, donor_root=None,
                               exhaustive_discovery=False, lease=case.baseline.lease, catalog=case.catalog,
                               repository_keys=['repo'], runtime_factory=runtime, candidate_attempts=3,
                               build_runner=runner, prepared_case=case)
            result = agent.run(_source_lease=case.baseline.lease, verify=True, mechanical=False)
            self.assertEqual(result['status'], 'VALIDATED', result.get('completion_blocked_by'))
            self.assertTrue(case.baseline.hit)
            self.assertEqual(len({line.split()[0] for line in (self.fx.root / 'compiled').read_text().splitlines()}), 2)
            self.assertEqual((self.fx.repo / 'counter.py').read_text(), BASELINE)
        self.assertEqual(case.record['restoration'], 'PASS')
        self.assertTrue(case.baseline.report['published'])
        self.assertEqual(git(self.fx.repo, 'status', '--porcelain'), '')

    def test_cross_batch_reuse_checks_new_repositories_and_keeps_fresh_layers(self):
        output = Path(self.config['build']['output_root'])
        (output / 'warm').touch()
        first = self.initialize()
        with self.new_case() as case, mock.patch.object(
                case.manager, '_materialize', wraps=case.manager._materialize) as materialize:
            case.catalog.pin('repo')
            with self.send(case):
                self.assertFalse(first.baseline.path.exists())
                self.assertEqual(case.inherited, {'dependency', 'unrelated'})
                self.assertTrue((output / 'warm').exists())
                (output / 'child-only').touch()
                (self.fx.repo / 'child-only').touch()
            with self.send(case, 'repo', 'dependency'):
                self.assertFalse((output / 'child-only').exists())
                self.assertFalse((self.fx.repo / 'child-only').exists())
                self.assertTrue((output / 'warm').exists())
                self.assertEqual(case.inherited, {'unrelated'})
            self.assertEqual([call.args[0].key for call in materialize.call_args_list], ['repo', 'dependency'])
        status = json.loads(case.receipt_path.read_text())
        self.assertEqual(status['materialized'], ['dependency', 'repo'])
        self.assertEqual(status['source_baseline']['mode'], 'reuse')
        self.assertEqual(status['source_baseline']['inherited_projects'], ['unrelated'])
        self.assertTrue(status['source_baseline']['published'])
        self.assertEqual(status['restoration'], 'PASS')

    def test_unrelated_in_place_edit_with_same_mtime_rechecks_and_rejects_dirty_repo(self):
        first = self.initialize()
        path = self.repos['unrelated'] / 'tracked.txt'
        before = path.stat()
        path.write_bytes(b'x' * before.st_size)
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.new_case() as case:
            with self.assertRaisesRegex(ValueError, 'preexisting changes'), self.send(case):
                self.fail('dirty checkout reached the builder')
            self.assertFalse(case.baseline.hit)
        self.assertFalse(first.baseline.path.exists())

    def test_manifest_and_product_changes_and_damaged_receipt_force_full_check(self):
        first = self.initialize()
        first.baseline.path.write_text('not json')
        self.initialize()
        self.config['build']['product'] = 'another_product'
        self.initialize()
        self.frozen[self.task.target_revision]['provenance']['manifest_commit'] = 'c' * 40
        self.initialize()

    def remove_dependency(self):
        # Same manifest, but one checkout exists only in a private layer.
        repo = self.repos['dependency']
        saved = self.fx.root / 'saved-dependency'
        repo.rename(saved)
        manager = PreparationManager(self.config, overlays=self.mounts)
        store = manager._store('https://android.googlesource.com/platform/dependency', role='target')
        git(store, 'fetch', '-q', str(saved), self.pins['dependency'])
        (self.fx.source_root / '.repo/project.list').write_text('repo\nunrelated\n')
        return repo

    def test_projects_absent_on_host_are_recreated_without_rechecking_other_repos(self):
        repo = self.remove_dependency()
        warm = Path(self.config['build']['output_root']) / 'warm'
        warm.touch()
        first = self.initialize()
        self.assertEqual(first.baseline.report['output_basis'], 'same_manifest_additions')
        self.assertFalse(repo.exists())
        with self.new_case() as case:
            with self.send(case):
                self.assertTrue(case.baseline.hit)
                self.assertEqual(case.baseline.report['private_projects'], ['dependency'])
                self.assertEqual(case.baseline.report['output_basis'], 'same_manifest_additions')
                self.assertTrue(warm.exists())
                self.assertEqual(case.inherited, {'unrelated'})
                self.assertEqual(case.materialized, {'repo', 'dependency'})
                self.assertEqual(git(repo, 'rev-parse', 'HEAD'), self.pins['dependency'])
                self.assertFalse(case.environment['matches_checkout_at_entry'])
        self.assertFalse(repo.exists())
        self.assertTrue(first.baseline.path.exists())

    def test_additions_do_not_reuse_output_from_another_manifest_or_inventory(self):
        self.remove_dependency()
        warm = Path(self.config['build']['output_root']) / 'warm'
        warm.touch()
        manifest = self.fx.source_root / '.repo/manifests'
        git(manifest, 'commit', '-q', '--allow-empty', '-m', 'another manifest')
        with self.new_case() as case:
            with self.send(case):
                self.assertEqual(case.baseline.report['output_basis'], 'empty')
                self.assertFalse(warm.exists())
        git(manifest, 'checkout', '-q', '--detach', self.task.target_revision)
        (self.fx.source_root / '.repo/project.list').write_text('repo\n')
        with self.new_case() as case:
            with self.send(case):
                self.assertEqual(case.baseline.report['output_basis'], 'empty')
                self.assertFalse(warm.exists())

    def test_checkout_switch_never_publishes_private_pins(self):
        first = self.initialize()
        git(self.repos['dependency'], 'checkout', '-q', '--detach', self.alternate)
        with self.new_case() as case:
            with self.send(case):
                self.assertFalse(case.environment['matches_checkout_at_entry'])
                self.assertEqual(git(self.repos['dependency'], 'rev-parse', 'HEAD'), self.pins['dependency'])
        self.assertFalse(first.baseline.path.exists())
        self.assertEqual(git(self.repos['dependency'], 'rev-parse', 'HEAD'), self.alternate)

    def test_resume_does_not_trust_materialized_or_inherited_projects(self):
        first = self.initialize()
        with self.new_case() as case:
            with self.send(case):
                self.assertTrue(case.baseline.hit)
        with source_lease(self.fx.source_root), case.manager.activate_receipt(case.receipt_path) as resumed:
            self.assertFalse(resumed.materialized or resumed.inherited)
            with self.send(resumed):
                self.assertEqual(resumed.materialized, set(self.pins))
                self.assertFalse(resumed.baseline.hit)
        self.assertFalse(first.baseline.path.exists())

    def test_missing_restoration_proof_revokes_record_even_after_a_prior_attempt(self):
        first = self.initialize()
        with self.new_case() as case:
            with self.send(case):
                self.assertTrue(case.baseline.hit)
            with self.assertRaises(RecoveryBlocked), self.send(case):
                raise RecoveryBlocked('missing build restoration')
        self.assertFalse(first.baseline.path.exists())
        self.initialize()

    def test_physical_edit_during_candidate_blocks_release_and_reuse(self):
        first = self.initialize()
        with self.assertRaises(PreparationBlocked) as blocked, self.new_case() as case:
            with self.send(case):
                lower = self.mounts.mount_records[str(self.fx.source_root)][0]['saved']
                (lower / 'unrelated/tracked.txt').write_text('external change')
        self.assertEqual(blocked.exception.kind, 'ISOLATION_RESTORE_UNVERIFIED')
        self.assertEqual(case.record['restoration'], 'UNVERIFIED')
        self.assertFalse(first.baseline.path.exists())

    def test_unreadable_metadata_falls_back_to_full_checks(self):
        first = self.initialize()
        with self.new_case() as case, mock.patch('aosp_agent.checkout_baseline.checkout_stamp',
                                                 side_effect=PermissionError):
            with self.send(case):
                self.assertEqual(case.materialized, set(self.pins))
        self.assertFalse(first.baseline.path.exists())

    def test_failed_unmount_revokes_old_record_even_without_sending_a_candidate(self):
        first = self.initialize()
        with self.assertRaises(PreparationBlocked), self.new_case() as case:
            self.mounts.fail_unmount = True
        self.assertFalse(first.baseline.path.exists())
        self.assertEqual(case.record['state'], 'RESTORE_BLOCKED')
        self.mounts.fail_unmount = False
        for root in reversed(case.mounted):
            self.mounts.unmount(root)

    def test_irrelevant_case_does_not_scan_or_consume_the_record(self):
        first = self.initialize()
        with self.new_case() as case, mock.patch('aosp_agent.checkout_baseline.checkout_stamp') as scan:
            case.catalog.pin('repo')
        scan.assert_not_called()
        self.assertIsNone(case.baseline.fd)
        self.assertTrue(first.baseline.path.exists())
