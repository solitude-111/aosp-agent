"""Strategy-specific guidance and the latest controller findings for a backport turn."""
from __future__ import annotations

import json
from typing import Any

STRATEGIES = ["verify_and_complete", "repair", "history_informed",
              "alternative_approach", "focused_fix", "final_attempt"]


def strategy_prompt(index: int, ctx: dict[str, Any]) -> str | None:
    """Return the strategy block for ladder position ``index`` (0-based).

    Returns None when the strategy is unavailable — currently only
    history_informed without usable donor history (the tools degrade to
    NOT_AVAILABLE, so the ladder skips that level).
    """
    if not 0 <= index < len(STRATEGIES):
        raise IndexError("ladder index out of range")
    strategy = STRATEGIES[index]
    if strategy == "verify_and_complete":
        return _verify_and_complete(ctx)
    if strategy == "history_informed" and not ctx.get("history_available"):
        return None
    guidance = {
        "repair": "Address the specific defect in the controller finding.",
        "history_informed": (
            "When a finding depends on donor history, use aosp_source history for its hunk ID "
            "and show for the relevant revision. Check the corresponding behavior at the target pin."),
        "alternative_approach": (
            "If the finding identifies an implementation defect, consider a different equivalent "
            "implementation for that unresolved behavior using an API present at the target pin."),
        "focused_fix": "Use the smallest correction that resolves the current finding.",
        "final_attempt": (
            "For a hunk eligible for exclusion, declare need_not_ported only with the required "
            "grounded evidence. Report any remaining implementation gap accurately."),
    }
    lines = [f"Strategy T{index + 1} ({strategy}). {guidance[strategy]}"]
    if ctx.get("retry"):
        lines.extend([
            "Continue from the candidate currently in the workspace. The controller reports "
            "the following findings for the preceding attempt.",
            json.dumps(ctx["retry"], ensure_ascii=False),
            "Preserve the behavior of items accepted for that attempt. Correct implementation "
            "findings within the authorized edit scope. For a declaration or evidence error, "
            "check the candidate and correct the report if the existing code already satisfies the requirement.",
            "If a required edit is outside that scope, identify its location and explain the gap in the summary.",
        ])
    lines.append("End with one HUNK-RESULT declaration for every required hunk.")
    return "\n".join(lines)


def ladder_plan(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    """Available ladder levels for this run (T3 skipped when history absent)."""
    plan = []
    for index, strategy in enumerate(STRATEGIES):
        prompt = strategy_prompt(index, ctx)
        if prompt is not None:
            plan.append({"index": index, "strategy": strategy})
    return plan


def _verify_and_complete(ctx: dict[str, Any]) -> str:
    applied = ctx.get("applied_hunk_ids") or []
    failed = ctx.get("failed_hunks") or []
    missing = ctx.get("missing_symbols") or []
    lines = ["Strategy T1 (verify_and_complete). Work from the controller's starting state."]
    if applied:
        lines.append(f"- Hunks already landed in the workspace ({', '.join(applied)}): "
                     "verify their context and semantics, do NOT rewrite or re-apply them "
                     "unless they are wrong.")
    if failed:
        lines.append("- Hunks that failed mechanical application (adapt these, the diagnosis "
                     "for each is in the starting state above): "
                     + ", ".join(h.get("id", "?") for h in failed) + ".")
    if missing:
        lines.append(f"- Donor names absent from the initial search ({', '.join(missing)}): "
                     "check the pinned target's existing APIs and equivalent operations.")
    lines.append("- Add benign focused regression tests in the allowed test paths, then "
                 "finish with the HUNK-RESULT declaration.")
    return "\n".join(lines)
