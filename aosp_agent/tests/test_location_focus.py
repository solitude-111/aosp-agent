"""Location recovery on pinned citations and focused read-only corrections."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from aosp_agent.assessment_repair import digest
from aosp_agent.engine import AssessmentError
from aosp_agent.location_handoff import _focus_units, _gap_row, _merge_seeded_units, ground_locations
from aosp_agent.mapping_plan import MappingPlanner
from aosp_agent.prompt_context import context_sections
from aosp_agent.sdk_runtime import CodexRuntimeError
from engine_fixtures import GitFixture
import test_location_handoff as fixtures


class LocationFocusTest(unittest.TestCase):
    def setUp(self):
        self.lines = ['const int first = 1;', 'const int second = 2;', 'int third;', 'int fourth;']
        repository = SimpleNamespace(key='repo', files={'flags.h': '100644'},
                                     read=lambda path: '\n'.join(self.lines))
        self.donor = {'id': 'f001-h001', 'old_path': 'before.h', 'new_path': 'flags.h',
                      'before': {1: 'int before;'}, 'after': {1: 'int after;'}, 'supported': True}
        planner = MappingPlanner([repository], [self.donor])
        self.controller = SimpleNamespace(units=planner.units, mapper=planner, _owner=planner._owner,
                                          repos=[repository], record={})
        self.target = {'path': 'repo/flags.h', 'symbol': 'second', 'line_start': 1, 'line_end': 3,
                       'action': 'edit', 'relationship': 'data_or_configuration', 'reason': 'Data'}
        self.quote = {'origin': 'target', 'path': 'repo/flags.h', 'line_start': 1,
                      'line_end': 1, 'excerpt': self.lines[1], 'claim': 'Target data'}
        self.source = {'origin': 'patch_after', 'path': 'repo/flags.h', 'line_start': 1,
                       'line_end': 1, 'excerpt': 'int after;', 'claim': 'Donor data'}
        self.unit = {'id': self.donor['id'], 'targets': [self.target], 'evidence': [self.quote, self.source],
                     'location_notes': 'Located declaration.'}
        self.payload = {'primary_repository': 'repo', 'units': [self.unit],
                        'new_files': [], 'repository_requests': []}

    def test_target_and_donor_are_normalized_independently_without_changing_base(self):
        base = deepcopy(self.payload)
        result = ground_locations(self.controller, self.payload)
        self.assertEqual(self.payload, base)
        q, s = result['units'][0]['evidence']
        self.assertEqual((q['path'], q['line_start'], q['line_end']), ('repo/flags.h', 2, 2))
        self.assertEqual((s['path'], s['line_start']), ('flags.h', 1))
        self.assertEqual(result['units'][0]['targets'][0], self.target)
        self.assertEqual(len(self.controller.record['location_corrections']['target']), 1)

    def test_correction_hints_keep_both_source_sides_and_the_target_distinct(self):
        from aosp_agent.location_handoff import _citation_hints
        hints = _citation_hints(self.controller, self.payload, [{'unit_id': self.donor['id']}])
        self.assertIn('"patch_before": ["before.h", 1, 1]', hints)
        self.assertIn('"patch_after": ["flags.h", 1, 1]', hints)
        self.assertIn('"target/0": ["repo/flags.h", 1, 3, "second"]', hints)
        self.assertEqual(_citation_hints(self.controller, self.payload, [{'unit_id': 'unknown'}]), '')

    def test_donor_mismatch_unknown_prefix_and_wrong_side_remain_invalid(self):
        for change in ({'excerpt': 'wrong'}, {'origin': 'patch_before'}, {'path': 'unowned/flags.h'}):
            with self.subTest(change=change), self.assertRaises(AssessmentError):
                self.unit['evidence'][1] = {**self.source, **change}
                ground_locations(self.controller, self.payload)

    def test_donor_does_not_steal_a_valid_original_path_from_a_different_hunk(self):
        second = {**self.donor, 'id': 'f002-h001', 'new_path': 'repo/flags.h',
                  'after': {1: 'int different;'}}
        self.controller.units.append(second)
        self.payload['units'].append({**self.unit, 'id': second['id'], 'targets': [], 'evidence': []})
        with self.assertRaises(AssessmentError):
            ground_locations(self.controller, self.payload)

    def test_target_cannot_move_to_another_region_or_choose_an_ambiguous_excerpt(self):
        self.lines[2] = self.lines[1]
        with self.assertRaises(AssessmentError):
            ground_locations(self.controller, self.payload)
        self.lines[2] = 'int other;'
        self.target['line_end'] = 1
        self.unit['targets'].append({**self.target, 'line_start': 2, 'line_end': 3})
        # Both regions would have a valid citation if a loose nearby search moved
        # the faulty line-1 reference to the region starting at line 2.
        self.unit['evidence'].append({**self.quote, 'excerpt': self.lines[0]})
        with self.assertRaises(AssessmentError):
            ground_locations(self.controller, self.payload)

    def test_only_known_ids_and_shared_specific_anchors_get_focused(self):
        peer = {**self.unit, 'id': 'f001-h002', 'targets': [{**self.target, 'action': 'read_dependency'}]}
        other = {**self.unit, 'id': 'f001-h003', 'targets': [{**self.target, 'symbol': 'other'}]}
        units = [self.unit, peer, other]
        seed = {**self.payload, 'units': units}
        gap = _gap_row({'path': '/units/0/evidence/1', 'error': 'bad excerpt'}, units)
        self.assertEqual(gap['unit_id'], self.donor['id'])
        for feedback in ({'location_gaps': [gap]}, {'migration_scope_error': 'f001-h001: check caller'}):
            self.assertEqual(_focus_units(seed, feedback), {'f001-h001', 'f001-h002'})
        for msg in ('check caller', 'f001-h001 or f001-h002', 'f099-h999'):
            self.assertEqual(_focus_units(seed, {'location_gaps': [msg]}), set())
        self.controller.units, self.controller.location_seed = units, seed
        merged = _merge_seeded_units(self.controller, self.payload)
        self.assertEqual(merged['units'], units)
        self.assertIsNot(merged['units'][1], peer)

    def test_focus_can_index_even_a_small_recheck_and_preserve_full_context(self):
        with TemporaryDirectory() as folder:
            sections = [('focus', 'caller'), ('unchanged', 'old row' * 100)]
            prompt = context_sections(folder, 'recheck', sections, focus={'focus'}, prefer_index=True)
            self.assertIn('caller', prompt)
            self.assertNotIn('old row', prompt)
            self.assertIn('old row', next(Path(folder).glob('recheck-*.txt')).read_text())

    def test_malformed_correction_keeps_checked_base_for_one_remaining_attempt(self):
        base = fixtures.location()
        base['units'][0]['targets'][0]['line_end'] = 100
        repair = {'base_sha256': digest(base), 'replacements': [
            {'path': '/units/0/targets/0/line_end', 'value_json': '2'}]}

        def malformed(_):
            raise CodexRuntimeError('invalid correction', kind='INVALID_OUTPUT', details={
                'output_diagnostic': {'category': 'REPORT_SCHEMA', 'path': '/replacements'}})

        with GitFixture() as fx:
            result, calls, _ = fixtures.LocationHandoffTest().execute(
                fx, fixtures.impact_reply(fx, 'UNKNOWN'), max_attempts=3,
                turns={'sdk-location-handoff.jsonl': [(base, None), (None, malformed), (repair, None)]})
            self.assertEqual(result['location_handoff']['status'], 'READY')
            self.assertIn(digest(base), calls[3]['prompt'])
            self.assertIn('/replacements', calls[3]['prompt'])
            self.assertTrue(all(c['read_only'] for c in calls))
