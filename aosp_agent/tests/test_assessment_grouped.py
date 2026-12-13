"""Field-only report corrections cannot grant edit authority or remove unresolved evidence."""
from copy import deepcopy
import json
import unittest

from aosp_agent.assessment_repair import (
    apply_repair, digest, MAX_REPAIR_BYTES, MAX_REPAIR_FIELDS, REPAIR_SCHEMA, repair_prompt,
)
from aosp_agent.engine import AssessmentError
from aosp_agent.impact_proof import assessment_diagnostic
from aosp_agent.location_handoff import LOCATION_SCHEMA, BACKEND_SCHEMA
from aosp_agent.mapping_plan import _shape
from aosp_agent.sdk_runtime import _deepseek_strict_schema, _remove_wire_only_nulls
from engine_fixtures import GitFixture


def change(path, value):
    return {'path': path, 'value_json': json.dumps(value)}


class GroupedRepairTest(unittest.TestCase):
    def setUp(self):
        self.raw = {'primary_repository': 'repo', 'repository_requests': [], 'new_files': [],
                    'units': [{'id': f'u{i}', 'targets': [], 'evidence': [], 'location_notes': 'before'}
                              for i in range(78)]}
        self.flat = [change(f'/units/{i}/location_notes', 'after') for i in range(78)]
        self.groups = [{'unit_id': f'u{i}', 'changes': [change('/location_notes', 'after')]}
                       for i in reversed(range(78))]

    def apply(self, flat, groups):
        return apply_repair(self.raw, {'base_sha256': digest(self.raw), 'replacements': flat,
                                       'unit_repairs': groups}, schema=LOCATION_SCHEMA)

    def test_legacy_and_id_addressed_changes_match_without_order_dependence(self):
        before = deepcopy(self.raw)
        for n in (67, 74, 78):
            with self.subTest(n=n):
                fresh = self.apply(self.flat[:n], [])
                self.assertEqual(self.apply([], self.groups[-n:]), fresh)
                self.assertEqual(sum(row['location_notes'] == 'after' for row in fresh['units']), n)
        self.assertEqual(before, self.raw)
        self.assertIn('unit_repairs', repair_prompt(before, 'err', schema=LOCATION_SCHEMA))

    def test_wire_schema_compatibility(self):
        wire = {'base_sha256': digest(self.raw), 'replacements': [], 'moves': None,
                'unit_repairs': self.groups, 'retire_causal_claim': None}
        _shape(wire, _deepseek_strict_schema(REPAIR_SCHEMA))
        cleaned = _remove_wire_only_nulls(wire, REPAIR_SCHEMA)
        self.assertEqual(apply_repair(self.raw, cleaned, schema=LOCATION_SCHEMA), self.apply(self.flat, []))

    def test_reject_stale_conflicting_and_ambiguous_groups_atomically(self):
        before = deepcopy(self.raw)
        for flat, groups in [
                ([self.flat[-1]], self.groups),
                ([change('/units/77', self.raw['units'][77])], self.groups),
                ([change('/units/77/id', 'other')], self.groups),
                ([change('/units/2', dict(self.raw['units'][2], id='other'))], self.groups[:1]),
                ([], self.groups[:1] * 2),
                ([], [{'unit_id': 'unknown', 'changes': [change('/location_notes', 'bad')]}]),
                ([], [{'unit_id': 'u1', 'changes': [change('bad', 'bad')]}])]:
            with self.assertRaises(AssessmentError):
                self.apply(flat, groups)
        with self.assertRaisesRegex(AssessmentError, 'stale'):
            apply_repair(self.raw, {'base_sha256': 'stale', 'replacements': [],
                                    'unit_repairs': self.groups}, schema=LOCATION_SCHEMA)
        self.assertEqual(before, self.raw)
        self.raw['units'][0]['id'] = 'u77'
        with self.assertRaisesRegex(AssessmentError, 'unique'):
            self.apply([], self.groups[:1])

    def test_combined_field_and_byte_limits(self):
        with self.assertRaisesRegex(AssessmentError, 'total field'):
            self.apply([self.flat[0]] * MAX_REPAIR_FIELDS, self.groups[:1])
        with self.assertRaisesRegex(AssessmentError, 'bytes'):
            self.apply([change('/units/0/location_notes', 'x' * MAX_REPAIR_BYTES)], [])
        with self.assertRaises(AssessmentError) as ctx:
            self.apply([self.flat[0]] * (MAX_REPAIR_FIELDS + 1), [])
        self.assertEqual(ctx.exception.diagnostic['path'], '/replacements')
        self.assertNotIn('location_notes', ctx.exception.diagnostic['message'])

    def test_merged_report_still_has_to_pass_the_schema(self):
        with self.assertRaises(AssessmentError) as ctx:
            self.apply([], [{'unit_id': 'u77', 'changes': [change('/targets', None)]}])
        self.assertEqual(ctx.exception.diagnostic['path'], '/units/77/targets')
        self.assertEqual(self.raw['units'][77]['targets'], [])

    def test_only_resolved_optional_impact_gap_can_be_cleared(self):
        with GitFixture() as fx:
            raw = {k: [] for k in BACKEND_SCHEMA['required']}
            raw.update(impact=fx.assessment(), impact_gap={'proof_step_id': 'unresolved',
                'behavior_to_verify': 'need evidence', 'evidence_needed': 'runtime'})
            raw['impact']['proof_steps'][0]['resolved'] = False

            def correct(*changes):
                return apply_repair(raw, {'base_sha256': digest(raw), 'replacements': list(changes)},
                                    schema=BACKEND_SCHEMA)

            clear = change('/impact_gap', None)
            resolved = change('/impact/proof_steps/0/resolved', True)
            for changes, pointer in [([clear], '/impact_gap'),
                                     ([resolved, clear, change('/impact/status', 'UNKNOWN')], '/impact_gap'),
                                     ([change('/impact/causal_chain', None)], '/impact/causal_chain')]:
                with self.assertRaises(AssessmentError) as ctx:
                    correct(*changes)
                self.assertEqual(assessment_diagnostic(ctx.exception, raw, wrapped=True)['path'], pointer)
            self.assertNotIn('impact_gap', correct(clear, resolved))
            self.assertIn('impact_gap', raw)
