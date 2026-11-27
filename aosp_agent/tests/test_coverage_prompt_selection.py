import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from aosp_agent.mapped_coverage import _review
from test_diff_workflow import QueueRuntime


class CoveragePromptSelectionTest(unittest.TestCase):
    def test_mixed_review_and_citation_retry_select_only_their_own_kinds(self):
        method = {'id': 'method', 'kind': 'direct_edit', 'added_executable_lines': [5]}
        requests = [
            method,
            {**method, 'id': 'second-method'},
            {'id': 'import', 'kind': 'import_edit', 'added_imports': [{'first_line': 2}]},
            {'id': 'native', 'kind': 'cpp_equivalent_direct_edit', 'target_fault': 'Old default.',
             'target_evidence': [], 'invariant': 'Use the configured default.', 'donor_patch': 'change'},
        ]
        rows = [{'id': r['id'], 'verdict': 'COVERED', 'reason': 'Changed the mapped region.',
                 'candidate_lines': [line]} for r, line in zip(requests[:3], [3, 5, 2])]
        rows.append({'id': 'native', 'verdict': 'UNRESOLVED', 'reason': 'Missing the implementation.',
                     'candidate_lines': []})
        corrected = {**rows[0], 'candidate_lines': [5]}
        runtime = QueueRuntime([({'regions': rows}, None), ({'regions': [corrected]}, None)])
        with TemporaryDirectory() as tmp:
            agent = Mock(run_dir=Path(tmp), worktree=Path(tmp), runtime_factory=runtime.factory)
            agent.model_scope.return_value = None
            agent._render_patch.return_value = 'candidate'
            result = _review(agent, requests, 'candidate')

        first, retry = [call['prompt'].split('Controller evidence:\n')[0] for call in runtime.calls]
        self.assertEqual(first.count('For direct_edit,'), 1)
        self.assertIn('For import_edit,', first)
        self.assertIn('For cpp_equivalent_direct_edit,', first)
        self.assertNotIn('For field_lifecycle,', first)
        self.assertIn('added_executable_lines', retry)
        self.assertNotIn('added_imports', retry)
        self.assertNotIn('shared_cpp_context', retry)
        self.assertEqual(result['method'], corrected)
        self.assertEqual(result['native'], rows[-1])
