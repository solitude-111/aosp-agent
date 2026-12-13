from __future__ import annotations

import argparse
import json
from pathlib import Path

from .case import load_cases
from .lifecycle import LeaseBusy, RecoveryBlocked


def scope_options(parser, *, exhaustive=True):
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--repository', action='append', dest='repository_keys',
                       help='initial project path relative to target root; repeat for multiple projects')
    if exhaustive:
        group.add_argument('--exhaustive-discovery', action='store_true',
                           help='explicit legacy fallback: inspect every checkout; disables project-first routing')
    parser.add_argument('--cache-root', type=Path)
    parser.add_argument('--max-projects', type=int, default=12)
    parser.add_argument('--max-rounds', type=int, default=3)
    parser.add_argument('--investigation-seconds', type=float, default=14400)
    parser.add_argument('--max-git-operations', type=int, default=1_000_000,
                        help='safety upper bound for Git and SDK tool invocations')
    parser.add_argument('--max-model-turns', type=int, default=512)
    parser.add_argument('--max-read-bytes', type=int, default=64 * 1024 * 1024 * 1024,
                        help='case-wide model tool I/O safety upper bound, separate from log/artifact bytes')
    parser.add_argument('--case-timeout', type=float, default=14400,
                        help='cumulative active execution seconds safety net, including migration and builds')
    parser.add_argument('--candidate-attempts', type=int, default=None,
                        help='case-wide write-model turns; explicit value overrides --max-attempts (default 8)')
    parser.add_argument('--location-attempts', type=int, default=None)
    parser.add_argument('--impact-attempts', type=int, default=None)
    parser.add_argument('--report-corrections', type=int, default=128)
    parser.add_argument('--max-stage-extensions', type=int, default=1)
    parser.add_argument('--extension-seconds', type=float, default=300)
    parser.add_argument('--max-output-bytes', type=int, default=256 * 1024 * 1024,
                        help='cumulative controller output budget shared by all task/batch children')


def routing_options(args):
    return {key: getattr(args, key) for key in ('repository_keys', 'cache_root', 'max_projects', 'max_rounds',
                                               'investigation_seconds', 'max_git_operations', 'max_model_turns', 'max_output_bytes',
                                               'max_read_bytes', 'case_timeout', 'candidate_attempts', 'location_attempts',
                                               'impact_attempts', 'report_corrections',
                                               'max_stage_extensions', 'extension_seconds')}


def exit_status(status):
    return {'DISCOVERED': 0, 'AFFECTED': 0, 'NOT_AFFECTED': 0, 'ALREADY_FIXED': 0, 'VALIDATED': 0,
            'PATCH_UNVERIFIED': 3, 'NEEDS_REVIEW': 7, 'INCONCLUSIVE': 4, 'INPUT_UNRESOLVED': 4, 'BLOCKED': 4,
            'INTERRUPTED': 4, 'VALIDATION_FAILED': 5, 'MIGRATION_INCOMPLETE': 6, 'CANCELLED': 130}.get(status, 2)


def result_summary(record):
    """Report the deliverable outcome, leaving workflow status in the audit files."""
    from .delivery import batch_results, case_result, results_requested
    if not results_requested(record):
        return None
    if record.get('execution') == 'serial_project_first':
        summary = batch_results(record.get('rows', []))
        fields = ('task_id', 'status', 'row_count', 'remaining_rows', 'completion_blocked_by')
    else:
        summary = case_result(record)
        fields = ('cve', 'task_id', 'input_task_id')
    return {**summary, **{key: record[key] for key in (*fields, 'record', 'resumed_from') if key in record}}


def _main() -> int:
    parser = argparse.ArgumentParser(description="Data-driven AOSP CVE impact/backport agent")
    parser.add_argument("--dataset", type=Path, default=Path(__file__).parent / "dataset/cases")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list")
    status = sub.add_parser('status', help='read saved stage plus actual run-lease state')
    status.add_argument('--record', type=Path, required=True)
    status.add_argument('--details', action='store_true', help='show workflow states, budgets and evidence')
    resume = sub.add_parser('resume', help='resume an interrupted project-first task/batch with fresh candidates and original pins')
    resume.add_argument('--record', type=Path, required=True)
    diff = sub.add_parser("diff", help="discover, assess and backport from only a diff and target checkout(s)")
    diff.add_argument("--patch", type=Path, required=True)
    diff.add_argument("--target-root", type=Path, required=True,
                      help="standalone target Git checkout or AOSP root containing Git checkouts; pins each HEAD")
    diff.add_argument("--run-root", type=Path, default=Path("runs/diff-input"))
    scope_options(diff)
    diff.add_argument('--target-revision', help='versioned repo manifest tag/commit; never falls back to checkout HEAD')
    diff.add_argument("--inspect-only", action="store_true")
    diff.add_argument('--locate-first', dest='locate_first', action='store_true', default=None,
                      help='hand off grounded locations to the backend for impact assessment (default when donor is supplied)')
    diff.add_argument('--no-locate-first', dest='locate_first', action='store_false',
                      help='disable location handoff and use single-turn legacy mapping')
    diff.add_argument("--model", default=None,
                      help="model id; default falls back to ~/.codex/config.toml (GLM via ZAI provider)")
    diff.add_argument("--model-provider")
    diff.add_argument("--mapping-model", help="independent read-only mapping session model; defaults to --model")
    diff.add_argument("--turn-timeout", type=float, default=900)
    diff.add_argument("--max-attempts", type=int, default=None,
                      help='legacy stage limit; explicit per-stage options take precedence')
    diff.add_argument("--verify", action="store_true")
    diff.add_argument("--validation", type=Path, help="optional independent checks JSON keyed by discovered repository key")
    diff.add_argument("--joint-validation", type=Path, help="fixed checks for the assembled final candidate workspace")
    diff.add_argument("--no-auto-validation", action="store_true",
                      help="disable donor-derived lexical hints and Android.bp module discovery")
    diff.add_argument("--build-runner", type=Path,
                      help="trusted executable accepting inferred module names and the AOSP_AGENT_* build contract")
    diff.add_argument("--donor-repo", type=Path, help="local donor bare repository or checkout")
    diff.add_argument("--source-commit", help="donor fix object ID (requires donor-repo and source-parent)")
    diff.add_argument("--source-parent", help="direct parent object ID; verified against input patch")
    run = sub.add_parser("run")
    run.add_argument("cve")
    run.add_argument("--dataset", dest="run_dataset", type=Path)
    run.add_argument("--source-root", type=Path, required=True)
    run.add_argument("--run-root", type=Path, required=True)
    scope_options(run)
    run.add_argument("--donor-root", type=Path, help="directory containing <repo-path with slashes replaced by hyphens>.git")
    run.add_argument("--model", default=None,
                     help="model id; default falls back to ~/.codex/config.toml (GLM via ZAI provider)")
    run.add_argument("--model-provider", help="Codex model provider id, or AOSP_AGENT_MODEL_PROVIDER")
    run.add_argument("--mapping-model", help="independent read-only mapping session model; defaults to --model")
    run.add_argument("--build-runner", type=Path)
    run.add_argument("--validation", type=Path, help="explicit staged overrides keyed by discovered repository; dataset validation is ignored")
    run.add_argument("--joint-validation", type=Path, help="fixed checks for the assembled final candidate workspace")
    run.add_argument("--no-auto-validation", action="store_true")
    run.add_argument("--no-codex", "--inspect-only", dest="no_codex", action="store_true",
                     help="discover pinned source candidates without starting a model; reports DISCOVERED")
    run.add_argument('--locate-first', dest='locate_first', action='store_true', default=None,
                     help='use location handoff frontend (default)')
    run.add_argument('--no-locate-first', dest='locate_first', action='store_false',
                     help='disable location handoff frontend')
    run.add_argument("--no-mechanical", action="store_true",
                     help="skip the pre-model mechanical hunk application (debug)")
    run.add_argument("--impact-only", action="store_true",
                     help="stop after the grounded impact decision without migrating a patch")
    run.add_argument("--verify", action="store_true")
    run.add_argument("--max-attempts", type=int, default=None,
                     help="maximum turns per assessment/backport phase, including the initial turn")
    run.add_argument("--turn-timeout", type=float, default=900,
                     help="timeout in seconds for each SDK turn")
    batch = sub.add_parser('batch', help='serial four-field JSONL input with per-row project-first execution')
    batch.add_argument('--input', type=Path, required=True)
    batch.add_argument('--target-root', type=Path, required=True)
    batch.add_argument('--run-root', type=Path, required=True)
    batch.add_argument('--donor-root', type=Path, required=True)
    batch.add_argument('--donor-map', type=Path, help='JSON object mapping donor origins to local Git stores')
    batch.add_argument('--model')
    batch.add_argument('--mapping-model')
    batch.add_argument('--model-provider')
    batch.add_argument('--turn-timeout', type=float, default=900)
    batch.add_argument('--max-attempts', type=int, default=None)
    batch.add_argument('--inspect-only', action='store_true')
    batch.add_argument('--locate-first', dest='locate_first', action='store_true', default=True,
                       help='use location handoff frontend (default)')
    batch.add_argument('--no-locate-first', dest='locate_first', action='store_false',
                       help='disable location handoff frontend')
    batch.add_argument('--impact-only', action='store_true')
    batch.add_argument('--verify', action='store_true')
    batch.add_argument('--no-auto-validation', action='store_true')
    batch.add_argument('--build-runner', type=Path)
    batch.add_argument('--validation', type=Path, help='explicit independent checks keyed by project; not reference answers')
    batch.add_argument('--joint-validation', type=Path)
    scope_options(batch, exhaustive=False)
    inherit = sub.add_parser("inherit", help="cross-tag test inheritance analysis")
    inherit.add_argument("cve")
    inherit.add_argument("--dataset", dest="inherit_dataset", type=Path)
    inherit.add_argument("--source-root", type=Path, required=True)
    inherit.add_argument("--fix-patch", type=Path, required=True,
                         help="path to a validated backport.patch from a previous run")
    inherit.add_argument("--tag1", required=True, help="newer tag (already validated)")
    inherit.add_argument("--tag2", required=True, help="older tag (inheritance target)")
    inherit.add_argument("--model", default=None)
    inherit.add_argument("--model-provider")
    inherit.add_argument("--turn-timeout", type=float, default=900)
    inherit.add_argument('--max-output-bytes', type=int, default=256 * 1024 * 1024)
    inherit.add_argument("--run-root", type=Path, default=Path('runs/inherit'),
                         help="external output root for a unique inheritance analysis record")
    args = parser.parse_args()
    if args.command == 'status':
        from .lifecycle import process_state
        from .output_budget import require_output_record, OutputBudgetExceeded, OutputBudgetUnavailable
        output_error = None
        try:
            require_output_record(args.record)
        except OutputBudgetUnavailable as exc:
            output_error = exc
        try:
            record = json.loads(args.record.read_text())
            if not isinstance(record, dict):
                raise ValueError('status record must be an object')
        except (OSError, ValueError):
            if output_error is None:
                raise
            record = {}
        from .delivery import CANDIDATE_SUMMARY_FIELDS, results_requested, update_delivery
        path = args.record.resolve()
        if (not args.details and results_requested(record) and path.name == 'run.json'
                and path.parent.name == 'execution' and path.parent.parent.name.startswith('row-')
                and path.parent.parent.name[4:].isdigit()):
            # The child finishes before the batch releases its isolated checkout.
            # A stale or unrelated child cannot certify that release.
            owner = path.parent.parent / 'run.json'
            try:
                require_output_record(owner)
                outer = json.loads(owner.read_text())
                if (owner.is_symlink() or not isinstance(outer, dict)
                        or outer.get('execution_record') != str(path)):
                    raise ValueError('unbound execution record')
            except (OSError, ValueError, OutputBudgetUnavailable):
                print(json.dumps({'result': 'FAILED', 'reason': '无法核实外层恢复记录，已停止交付。',
                                  'record': str(owner)}, ensure_ascii=False, indent=2))
                return 0
            args.record = owner
            record = outer
            record.setdefault('run_options', {'verify': True})
        saved_status = record.get('status')
        lease_dir = args.record.parent.parent if 'line' in record else args.record.parent
        live_state = process_state(lease_dir)
        interrupted_states = {'PREPARED', 'PREPARING', 'RUNNING', 'INVESTIGATING', 'REPLANNING'}
        if saved_status in interrupted_states and live_state == 'NO_ACTIVE_LEASE':
            record.update(status='INTERRUPTED', completion_blocked_by='EXECUTION_OWNER_EXITED')
        if record.get('execution') != 'serial_project_first':
            update_delivery(record)
        if output_error is not None:
            record.update(status='BLOCKED', delivery_status='BLOCKED', completion_blocked_by=output_error.kind)
        if not args.details and results_requested(record):
            if output_error is not None:
                # A budget failure may have prevented the last control write. Never
                # re-publish the previous grade or patch list from this stale record.
                summary = ({'status': 'BLOCKED', 'results': [], 'result_counts': {}}
                           if record.get('execution') == 'serial_project_first' else {'result': 'FAILED'})
                summary.update(completion_blocked_by=output_error.kind,
                               reason=('输出空间不足，无法完成交付。' if isinstance(output_error, OutputBudgetExceeded)
                                       else '无法核实输出记录，已停止交付。'))
            else:
                summary = result_summary(record)
            summary['record'] = str(args.record.resolve())
            print(json.dumps(summary, ensure_ascii=False, indent=2))
            return 0
        result_fields = ('impact_decision', 'impact_analysis', 'migration', 'budget_interruption',
                         'candidate_history', 'build_environment', 'runtime_build_discovery',
                         'dependency_evidence_revalidation', 'preparation_receipt', 'batch_budget',
                         'effective_stage_limits', 'candidate_delivery', *CANDIDATE_SUMMARY_FIELDS)
        compacted = isinstance(output_error, OutputBudgetExceeded) and record.get('record_compacted')
        phases = ({key: record[key] for key in result_fields if key in record}
                  if output_error is None or compacted else {})
        if isinstance(record.get('execution_budget'), dict):
            phases['execution_budget'] = {key: record['execution_budget'][key] for key in
                ('path', 'lineage_id', 'limits', 'consumed', 'execution_ms', 'investigation_ms',
                 'io_consumed', 'io_reserved', 'io_limit', 'io_by_boundary', 'by_stage', 'extensions')
                if key in record['execution_budget']}
        print(json.dumps({'record': str(args.record.resolve()), 'saved_status': saved_status,
                          'effective_status': record.get('status'),
                          'delivery_status': record.get('delivery_status'),
                          'completion_blocked_by': record.get('completion_blocked_by'),
                          'build_validation': record.get('build_validation'),
                          'review_status': record.get('review_status'),
                          'process_state': live_state,
                          'active_round_record': record.get('active_round_record'),
                          'counts': record.get('counts'), **phases}, ensure_ascii=False, indent=2))
        return 0
    if args.command == 'resume':
        from .delivery import CANDIDATE_SUMMARY_FIELDS
        from .resume import resume_project, resume_batch
        try:
            old = json.loads(args.record.read_text())
            result = (resume_batch(args.record) if old.get('execution') == 'serial_project_first' else resume_project(args.record))
            print(json.dumps(result_summary(result) or {k: result[k] for k in ('status', 'impact_decision', 'record', 'resumed_from', 'counts', 'delivery_counts',
                'build_validation', 'review_status', 'delivery_status', 'delivery', 'error',
                'impact_analysis', 'migration', 'budget_interruption', 'stage_read_usage',
                'candidate_delivery', *CANDIDATE_SUMMARY_FIELDS) if k in result},
                             ensure_ascii=False, indent=2))
            if result.get('execution') == 'serial_project_first':
                return (exit_status(result['status']) if result['status'] != 'COMPLETED' else
                        max((exit_status(row['status']) for row in result['rows']), default=2))
            return exit_status(result['status'])
        except Exception as exc:
            status = 'BLOCKED' if isinstance(exc, (LeaseBusy, RecoveryBlocked)) else 'FAILED'
            print(json.dumps({'status': status, 'error': {'type': type(exc).__name__, 'message': str(exc)}}, ensure_ascii=False))
            return exit_status(status)
    if args.command == 'batch':
        from .delivery import CANDIDATE_SUMMARY_FIELDS
        from .runtime_batch import RuntimeBatch
        try:
            runner = RuntimeBatch(args.input, args.target_root, args.run_root, args.donor_root,
                donor_map=json.loads(args.donor_map.read_text()) if args.donor_map else None,
                agent_options={**routing_options(args), 'model': args.model, 'mapping_model': args.mapping_model,
                    'locate_first': args.locate_first,
                    'model_provider': args.model_provider, 'turn_timeout': args.turn_timeout,
                    'auto_validation': not args.no_auto_validation, 'build_runner': args.build_runner,
                    'validation': json.loads(args.validation.read_text()) if args.validation else None,
                    'joint_validation': json.loads(args.joint_validation.read_text()) if args.joint_validation else None})
            result = runner.run(inspect_only=args.inspect_only, impact_only=args.impact_only,
                                verify=args.verify, max_attempts=args.max_attempts)
            summary = result_summary(result) or {k: result[k] for k in
                ('task_id', 'status', 'row_count', 'counts', 'delivery_counts', *CANDIDATE_SUMMARY_FIELDS)}
            summary['record'] = str(runner.run_dir / 'batch-status.json')
            print(json.dumps(summary, ensure_ascii=False, indent=2))
            return (exit_status(result['status']) if result['status'] != 'COMPLETED' else
                    max((exit_status(row['status']) for row in result['rows']), default=2))
        except Exception as exc:
            status = 'BLOCKED' if isinstance(exc, (LeaseBusy, RecoveryBlocked)) else 'FAILED'
            print(json.dumps({'status': status, 'error': {'type': type(exc).__name__, 'message': str(exc)}}, ensure_ascii=False))
            return exit_status(status)
    if args.command == "diff":
        from .diff_engine import DiffBackportAgent
        from .project_first import ProjectFirstAgent
        agent = None
        try:
            if args.exhaustive_discovery and (args.target_revision or args.locate_first is True):
                raise ValueError('--target-revision and --locate-first require project-first routing')
            effective_locate_first = (bool(args.donor_repo) if args.locate_first is None else args.locate_first)
            controller = DiffBackportAgent if args.exhaustive_discovery else ProjectFirstAgent
            options = ({'max_output_bytes': args.max_output_bytes} if args.exhaustive_discovery else
                       {**routing_options(args), 'target_revision': args.target_revision,
                        'locate_first': effective_locate_first})
            agent = controller(args.patch, args.target_root, args.run_root, model=args.model,
                model_provider=args.model_provider, turn_timeout=args.turn_timeout,
                validation=json.loads(args.validation.read_text()) if args.validation else None,
                joint_validation=json.loads(args.joint_validation.read_text()) if args.joint_validation else None,
                donor_repo=args.donor_repo, source_commit=args.source_commit,
                source_parent=args.source_parent, auto_validation=not args.no_auto_validation,
                build_runner=args.build_runner, mapping_model=args.mapping_model, **options)
            result = agent.run(inspect_only=args.inspect_only,
                               max_attempts=(args.max_attempts or 3) if args.exhaustive_discovery else args.max_attempts,
                               verify=args.verify)
        except Exception as exc:
            result = {"status": "BLOCKED" if isinstance(exc, (LeaseBusy, RecoveryBlocked)) else "FAILED",
                      "error": {"type": type(exc).__name__, "message": str(exc)}}
            if getattr(exc, 'record_path', None):
                result['record'] = exc.record_path
        summary = result_summary(result) or {k: result[k] for k in ("task_id", "status", "impact_decision", "model", "patches", "error", "record",
                                        "inventory_status", "completion_blocked_by", "execution_path", "selected_projects",
                                        "impact_analysis", "migration", "budget_interruption", "stage_read_usage",
                                        "build_validation", "review_status", "delivery_status", "delivery",
                                        "candidate_delivery") if k in result}
        if agent:
            summary["record"] = str(agent.run_dir / "run.json")
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return exit_status(result['status'])
    cases = load_cases(getattr(args, "run_dataset", None) or getattr(args, 'inherit_dataset', None) or args.dataset)
    if args.command == "list":
        for case in cases.values():
            print(f"{case.cve}\t{case.project}\t{case.repository}")
        return 0
    if args.command == "inherit":
        from .inherit import analyze_inheritance
        case = cases[args.cve]
        try:
            result = analyze_inheritance(
                args.cve, args.fix_patch, args.source_root, case.repository,
                list(case.files), args.tag1, args.tag2,
                model=args.model, model_provider=args.model_provider,
                turn_timeout=args.turn_timeout, run_root=args.run_root, max_output_bytes=args.max_output_bytes)
        except Exception as exc:
            result = {"verdict": "ERROR", "reasoning": str(exc)}
            if getattr(exc, 'inheritance_result_file', None):
                result['result_file'] = exc.inheritance_result_file
        summary = {k: result[k] for k in ("verdict", "confidence", "tag_diff_summary",
                                           "tests_to_rerun", "result_file", "reasoning") if k in result}
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return {"INHERIT": 0, "CONDITIONAL": 1, "RE_TEST": 2}.get(result.get("verdict"), 3)
    case = cases[args.cve]
    try:
        if args.exhaustive_discovery and args.locate_first is True:
            raise ValueError('--locate-first requires project-first routing')
        from .mapped_run import from_case
        agent = from_case(case, args.source_root, args.run_root, donor_root=args.donor_root,
            exhaustive_discovery=args.exhaustive_discovery,
            model=args.model, mapping_model=args.mapping_model, model_provider=args.model_provider,
            turn_timeout=args.turn_timeout, auto_validation=not args.no_auto_validation,
            build_runner=args.build_runner,
            joint_validation=json.loads(args.joint_validation.read_text()) if args.joint_validation else None,
            validation=json.loads(args.validation.read_text()) if args.validation else None,
            **({'max_output_bytes': args.max_output_bytes} if args.exhaustive_discovery else
               {**routing_options(args), 'locate_first': args.locate_first is not False}))
        result = agent.run(inspect_only=args.no_codex, verify=args.verify,
            max_attempts=(args.max_attempts or 6) if args.exhaustive_discovery else args.max_attempts,
            mechanical=not args.no_mechanical, impact_only=args.impact_only)
    except Exception as exc:
        status = 'BLOCKED' if isinstance(exc, (LeaseBusy, RecoveryBlocked)) else 'FAILED'
        print(json.dumps({"status": status, "error": {"type": type(exc).__name__, "message": str(exc)}},
                         ensure_ascii=False, indent=2))
        return exit_status(status)
    summary = result_summary(result) or {key: result[key] for key in ("cve", "status", "backend", "model", "patch_file",
                                          "patch_sha256", "patches", "repository_statuses",
                                          "final_verification", "build_validation", "review_status", "delivery_status", "delivery", "error") if key in result}
    summary["record"] = str(args.run_root.resolve() / case.cve / "run.json")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return exit_status(result['status'])


def main() -> int:
    from .lifecycle import cancellation_signals
    with cancellation_signals():
        try:
            return _main()
        except KeyboardInterrupt:
            print(json.dumps({'status': 'CANCELLED', 'impact_decision': 'UNKNOWN'}))
            return 130


if __name__ == "__main__":
    raise SystemExit(main())
