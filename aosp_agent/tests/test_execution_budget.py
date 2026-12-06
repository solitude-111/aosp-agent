"""Persistent admissions, actual byte settlement and cross-attempt invariants."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from aosp_agent.execution_budget import ExecutionBudget
from aosp_agent.lifecycle import RecoveryBlocked
from aosp_agent.retrieval import (ACTIVE_BUDGET, BudgetExceeded, ReadBudget,
                                  exclusion_review_budget)


class ExecutionBudgetTest(unittest.TestCase):
    def test_reservation_actual_consumption_and_single_settlement(self):
        with tempfile.TemporaryDirectory() as directory:
            budget = ExecutionBudget(directory, 'input', limits={'io_bytes': 20})
            one = budget.reserve_io(12, 'git')
            two = budget.reserve_io(8, 'reply')
            with self.assertRaises(BudgetExceeded):
                budget.reserve_io(1, 'git')
            budget.settle_io(one, 2)
            budget.settle_io(two, 0)
            self.assertEqual(budget.remaining_io(), 18)
            with self.assertRaises(ValueError):
                budget.settle_io(one, 0)
            state = budget.snapshot()
            self.assertEqual((state['io_consumed'], state['io_reserved']), (2, 0))
            self.assertEqual(state['io_by_boundary'], {'git': 2, 'reply': 0})

    def test_six_writes_across_repositories_and_reopened_sessions(self):
        with tempfile.TemporaryDirectory() as directory:
            budget = ExecutionBudget(directory, 'input', limits={'candidate_turns': 6})
            for number in range(6):
                budget = ExecutionBudget(directory, 'input', existing=True)
                budget.admit_model(read_only=False, phase='migration', repository='repo-' + str(number % 2))
            state = budget.snapshot()
            with self.assertRaises(BudgetExceeded):
                budget.admit_model(read_only=False, repository='repo-2')
            self.assertEqual(budget.snapshot()['consumed'], state['consumed'])
            budget.admit_model(read_only=True, phase='review')
            self.assertEqual(budget.snapshot()['consumed'], {'candidate_turns': 6, 'model_calls': 7})
            self.assertEqual(state['by_repository']['repo-0']['candidate_turns'], 3)

    def test_failed_admission_persistence_prevents_model_work(self):
        with tempfile.TemporaryDirectory() as directory:
            budget = ExecutionBudget(directory, 'input')
            with patch('aosp_agent.execution_budget._atomic', side_effect=OSError('disk full')):
                with self.assertRaises(RecoveryBlocked):
                    budget.admit_model(read_only=False)
            self.assertEqual(budget.snapshot()['consumed'], {})

    def test_process_crash_preserves_admission_and_settles_unknown_reservation(self):
        with tempfile.TemporaryDirectory() as directory:
            code = '''
import os,sys
from aosp_agent.execution_budget import ExecutionBudget
b=ExecutionBudget(sys.argv[1], 'input', limits={'io_bytes':100})
with b.active():
 b.admit_model(read_only=False, repository='repo')
 with b.operation('model', timeout=.05):
  b.reserve_io(80,'git')
  os._exit(0)
'''
            subprocess.run([sys.executable, '-c', code, directory], check=True)
            budget = ExecutionBudget(directory, 'input', existing=True)
            with self.assertRaises(RecoveryBlocked):
                with budget.active():
                    self.fail('unsettled case must not run')
            time.sleep(.06)
            budget.recover_stopped()
            state = budget.snapshot()
            self.assertEqual(state['consumed']['candidate_turns'], 1)
            self.assertEqual((state['io_consumed'], state['io_reserved']), (80, 0))
            self.assertEqual(len(state['recovery_settlements']), 1)
            budget.recover_stopped()
            self.assertEqual(budget.snapshot()['io_consumed'], 80)
            with budget.active():
                budget.admit_model(read_only=False)
            self.assertEqual(budget.snapshot()['consumed']['candidate_turns'], 2)

    def test_fresh_process_clock_and_explicit_pause_do_not_reset_consumption(self):
        with tempfile.TemporaryDirectory() as directory:
            budget = ExecutionBudget(directory, 'input')
            with patch('aosp_agent.execution_budget.time.monotonic', return_value=100):
                with budget.active():
                    with patch('aosp_agent.execution_budget.time.monotonic', return_value=105):
                        budget.charge('tool_operations')
            before = budget.snapshot()['execution_ms']
            self.assertGreaterEqual(before, 5000)
            resumed = ExecutionBudget(directory, 'input', existing=True)
            with patch('aosp_agent.execution_budget.time.monotonic', return_value=8):
                with resumed.active():
                    with patch('aosp_agent.execution_budget.time.monotonic', return_value=10):
                        resumed.charge('tool_operations')
            self.assertGreaterEqual(resumed.snapshot()['execution_ms'], before + 2000)

    def test_policy_and_input_identity_cannot_change_on_resume(self):
        with tempfile.TemporaryDirectory() as directory:
            budget = ExecutionBudget(directory, 'input')
            budget.configure(budget.limits, {'location_attempts': 3})
            with self.assertRaises(RecoveryBlocked):
                ExecutionBudget(directory, 'other', existing=True)
            with self.assertRaises(RecoveryBlocked):
                budget.configure({**budget.limits, 'candidate_turns': 60}, {'location_attempts': 3})

    def test_concurrent_reservations_share_one_hard_limit(self):
        from concurrent.futures import ThreadPoolExecutor
        with tempfile.TemporaryDirectory() as directory:
            ExecutionBudget(directory, 'input', limits={'io_bytes': 30})
            def reserve(_):
                instance = ExecutionBudget(directory, 'input', existing=True)
                try:
                    return instance.reserve_io(10, 'file')
                except BudgetExceeded:
                    return None
            with ThreadPoolExecutor(max_workers=6) as pool:
                admitted = list(pool.map(reserve, range(10)))
            budget = ExecutionBudget(directory, 'input', existing=True)
            self.assertEqual(sum(x is not None for x in admitted), 3)
            self.assertEqual(budget.remaining_io(), 0)

    def test_extensions_need_new_grounded_progress_and_survive_resume(self):
        with tempfile.TemporaryDirectory() as directory:
            budget = ExecutionBudget(directory, 'input', limits={'investigation_seconds': 100})
            budget.configure(budget.limits, {'extension_seconds': 20, 'max_stage_extensions': 1})
            self.assertEqual(budget.investigation_allowance(90, 'LOCATION'), 100)
            budget.record_progress('LOCATION', [{'path': 'A.java', 'pin': 'a', 'lines': [2, 3]}])
            self.assertEqual(budget.investigation_allowance(90, 'LOCATION'), 120)
            budget.record_progress('LOCATION', [{'path': 'A.java', 'pin': 'a', 'lines': [2, 3]}])
            resumed = ExecutionBudget(directory, 'input', existing=True)
            self.assertEqual(resumed.investigation_allowance(110, 'IMPACT'), 120)
            resumed.record_progress('IMPACT', [{'verified_decision': 'AFFECTED', 'pin': 'a'}])
            self.assertEqual(resumed.investigation_allowance(110, 'IMPACT'), 140)
            resumed.record_progress('LOCATION', [{'path': 'B.java', 'pin': 'a', 'lines': [2, 3]}])
            self.assertEqual(resumed.investigation_allowance(130, 'LOCATION'), 140)

    def test_large_patch_extra_time_available_for_location_and_survives_resume(self):
        with tempfile.TemporaryDirectory() as directory:
            budget = ExecutionBudget(directory, 'input', limits={'investigation_seconds': 2700})
            budget.note_investigation_workload(1, 50000)
            budget.note_investigation_workload(21, 2000)
            self.assertEqual(budget.investigation_allowance(2700, 'IMPACT_ANALYSIS'), 2700)
            budget.note_investigation_workload(21, 46959)
            self.assertEqual(budget.investigation_allowance(1700, 'IMPACT_ANALYSIS'), 2700)
            self.assertEqual(budget.investigation_allowance(1700, 'LOCATION'), 2700)
            self.assertEqual(budget.investigation_allowance(2418, 'LOCATION'), 3600)
            resumed = ExecutionBudget(directory, 'input', existing=True)
            resumed.note_investigation_workload(21, 46959)
            self.assertEqual(resumed.investigation_allowance(3590, 'IMPACT_ANALYSIS'), 3600)
            self.assertEqual(resumed.snapshot()['investigation_workload']['granted_seconds'], 900)
            self.assertEqual(resumed.snapshot()['investigation_workload']['phase'], 'LOCATION')
            self.assertEqual(resumed.limits['execution_seconds'], 14400)

    def test_large_patch_allowance_granted_before_impact_inherits_short_timeout(self):
        with tempfile.TemporaryDirectory() as directory:
            budget = ExecutionBudget(directory, 'input', limits={'investigation_seconds': 2700})
            budget.note_investigation_workload(21, 46959)
            self.assertEqual(budget.investigation_allowance(1700, 'LOCATION'), 2700)
            self.assertEqual(budget.investigation_allowance(2200, 'IMPACT_ANALYSIS'), 3600)
            self.assertEqual(budget.snapshot()['investigation_workload']['phase'], 'IMPACT_ANALYSIS')
            self.assertEqual(budget.investigation_allowance(3450, 'LOCATION'), 3600)

    def test_read_budget_grants_time_when_a_later_review_call_crosses_threshold(self):
        now = [1000]
        with (tempfile.TemporaryDirectory() as directory,
              patch('aosp_agent.execution_budget.time.monotonic', side_effect=lambda: now[0])):
            ledger = ExecutionBudget(directory, 'input')
            with ReadBudget(2700, ledger=ledger).active(), exclusion_review_budget(900) as review:
                now[0] += 800
                review.exclusion_progress = {'file': 'part.json', 'confirmed_units': ['first']}
                self.assertEqual(review.remaining(), 1000)
                self.assertNotIn('exclusion_review_extension', ledger.snapshot())
                now[0] += 101
                self.assertEqual(review.remaining(), 1199)
                now[0] += 100
                self.assertEqual(review.remaining(), 1099)
            self.assertEqual(ledger.snapshot()['exclusion_review_seconds'], 2100)

    def test_exclusion_extension_requires_a_completed_review_and_is_case_wide(self):
        receipt = {'file': 'review-batch-1.json', 'sha256': 'digest', 'confirmed_units': ['first']}
        with tempfile.TemporaryDirectory() as directory:
            budget = ExecutionBudget(directory, 'input')
            self.assertEqual(budget.exclusion_review_allowance(1800, elapsed=1200, next_call_seconds=900), 1800)
            self.assertEqual(budget.exclusion_review_allowance(1800, elapsed=850, next_call_seconds=900,
                                                               progress=receipt), 1800)
            self.assertEqual(budget.exclusion_review_allowance(1800, elapsed=1200, next_call_seconds=900,
                                                               progress=receipt), 2100)
            resumed = ExecutionBudget(directory, 'input', existing=True)
            self.assertEqual(resumed.exclusion_review_allowance(1800), 2100)
            self.assertEqual(resumed.exclusion_review_allowance(1800, elapsed=2099, next_call_seconds=900,
                                                               progress={**receipt, 'confirmed_units': ['second']}), 2100)
            self.assertEqual(resumed.snapshot()['exclusion_review_extension']['progress'], receipt)

    def test_exclusion_review_inherits_its_own_elapsed_time_and_case_tool_limit(self):
        now = [1000]
        with (tempfile.TemporaryDirectory() as directory,
              patch('aosp_agent.execution_budget.time.monotonic', side_effect=lambda: now[0])):
            budget = ExecutionBudget(directory, 'input', limits={
                'investigation_seconds': 2700, 'tool_operations': 1})
            reads = ReadBudget(2700, ledger=budget)
            now[0] += 2700
            with reads.active():
                with self.assertRaisesRegex(BudgetExceeded, 'investigation'):
                    reads.remaining()
                with exclusion_review_budget(900):
                    review = ACTIVE_BUDGET.get()
                    self.assertEqual(review.command_timeout(900), 900)
                    review.claim_bytes(10, 'tool_request')
                    now[0] += 600
                    self.assertEqual(review.remaining(), 1200)
                data = reads.data()
                self.assertEqual(data['elapsed_seconds'], 2700)
                self.assertEqual(data['model_io_bytes_consumed'], 10)
                self.assertEqual(data['case_io']['io_consumed'], 10)
                self.assertEqual(data['io_by_boundary'], {'tool_request': 10})
            resumed = ExecutionBudget(directory, 'input', existing=True)
            self.assertEqual(resumed.snapshot()['exclusion_review_ms'], 600000)
            with ReadBudget(2700, ledger=resumed).active(), exclusion_review_budget(900):
                review = ACTIVE_BUDGET.get()
                self.assertEqual(review.remaining(), 1200)
                with self.assertRaisesRegex(BudgetExceeded, 'tool_operations'):
                    review.command_timeout(30)

    def test_crash_settles_exclusion_clock_within_original_case_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            budget = ExecutionBudget(directory, 'input')
            with budget._locked() as state:
                state['active_session'] = {'heartbeat_at': 100, 'deadline_at': 120}
                budget._save(state)
            with patch('aosp_agent.execution_budget.time.time', return_value=100):
                budget.set_investigation_time(2700, active=False)
                budget.set_exclusion_review_time(10, 1800, active=True)
            resumed = ExecutionBudget(directory, 'input', existing=True)
            with patch('aosp_agent.execution_budget.time.time', return_value=145):
                resumed.recover_stopped()
            state = resumed.snapshot()
            self.assertEqual((state['investigation_ms'], state['exclusion_review_ms']), (2700000, 30000))
            self.assertFalse(state['exclusion_review_clock']['active'])

    def test_exclusion_review_stops_at_the_case_hard_deadline(self):
        now = [1000]
        with (tempfile.TemporaryDirectory() as directory,
              patch('aosp_agent.execution_budget.time.monotonic', side_effect=lambda: now[0])):
            budget = ExecutionBudget(directory, 'input', limits={'execution_seconds': 10})
            with budget.active(), ReadBudget(2700, ledger=budget).active(), exclusion_review_budget(900):
                review = ACTIVE_BUDGET.get()
                self.assertEqual(review.remaining(), 10)
                now[0] += 11
                with self.assertRaisesRegex(BudgetExceeded, 'execution_seconds'):
                    review.remaining()

    def test_error_signatures_preserve_subject_and_progress_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            budget = ExecutionBudget(directory, 'input')
            self.assertFalse(budget.repeated_error('REVIEW', 'MISSING', ['return']))
            self.assertFalse(budget.repeated_error('REVIEW', 'MISSING', ['cleanup']))
            self.assertTrue(budget.repeated_error('REVIEW', 'MISSING', ['cleanup']))
            budget.record_progress('REVIEW', [{'covered': 'cleanup'}])
            self.assertFalse(budget.repeated_error('REVIEW', 'MISSING', ['cleanup']))

    def test_error_streak_counts_strategies_separately_and_resets_per_round(self):
        with tempfile.TemporaryDirectory() as directory:
            budget = ExecutionBudget(directory, 'input')
            subjects = ['Unproven upper bound.']
            self.assertFalse(budget.repeated_error('migration:repo', 'HUNK_LEDGER', subjects, strategy='verify_and_complete'))
            budget = ExecutionBudget(directory, 'input', existing=True)
            self.assertFalse(budget.repeated_error('migration:repo', 'HUNK_LEDGER', subjects, strategy='repair'))
            self.assertTrue(budget.repeated_error('migration:repo', 'HUNK_LEDGER', subjects, strategy='repair'))
            budget.reset_error_streak('migration:repo')
            self.assertNotIn('migration:repo', json.loads(budget.path.read_text())['error_streaks'])
            self.assertFalse(budget.repeated_error('migration:repo', 'HUNK_LEDGER', subjects, strategy='repair'))
            # Callers without a strategy keep one shared streak.
            budget.reset_error_streak('migration:repo')
            self.assertFalse(budget.repeated_error('migration:repo', 'EMPTY_PATCH', ['A']))
            self.assertTrue(budget.repeated_error('migration:repo', 'EMPTY_PATCH', ['A']))

    def test_batch_model_admission_occurs_after_case_precheck(self):
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as directory:
            budget = ExecutionBudget(directory, 'input', limits={'model_calls': 1})
            shared = Mock()
            shared.remaining_seconds.return_value = 100
            budget.batch_budget = shared
            budget.admit_model()
            shared.admit_model.assert_called_once()
            with self.assertRaises(BudgetExceeded): budget.admit_model()
            shared.admit_model.assert_called_once()

    def test_source_preparation_costs_import_once_and_survive_resume(self):
        with tempfile.TemporaryDirectory() as directory:
            budget = ExecutionBudget(directory, 'input')
            receipt = {'operations_used': 7, 'model_io_bytes_consumed': 19,
                'elapsed_seconds': 2.5, 'io_by_boundary': {'git': 19}}
            budget.import_preparation(receipt)
            resumed = ExecutionBudget(directory, 'input', existing=True)
            resumed.import_preparation(receipt)
            snapshot = resumed.snapshot()
            self.assertEqual(snapshot['consumed']['tool_operations'], 7)
            self.assertEqual(snapshot['io_consumed'], 19)
            self.assertEqual(snapshot['execution_ms'], 2500)
            self.assertEqual(snapshot['investigation_ms'], 2500)


if __name__ == '__main__':
    unittest.main()
