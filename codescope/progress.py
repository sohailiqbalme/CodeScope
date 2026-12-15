# Combines stage states, tool progress and file counts into the weighted progress snapshot returned
# by server.
"""CodeScope — weighted scan progress (3D backend, 2026-12-02).

Overall progress is a weighted sum over the seven 3D pipeline stages.
The weights are configurable but must sum to 100 (validated); the
defaults are the ones Sohail confirmed:

    Discovery 10%, Lexical 10%, AST 15%, Semantic 20%,
    Security 20%, Quality 15%, Normalization 10%.

Honesty rules (the spec's, enforced here, not in the UI):

- Waiting = 0%, Completed = 100%, Failed = 0% and listed separately
  in ``failed_stages`` — a failed stage never silently counts as done.
- Running = a real percentage ONLY when a real metric exists:
  the security / quality stages measure done-tools / enabled-tools
  (a tool that finished, was cached, was skipped by the scan mode,
  timed out or errored is resolved — it will not run again), and the
  discovery stage measures files discovered / files total when the
  total is known. Every other running stage reports
  ``fraction: null`` and the whole progress reports
  ``indeterminate: true`` — the UI shows an indeterminate indicator,
  never a faked percentage.
- Lexical has no real stage in the pipeline: ``parser.tokenize_python``
  exists but nothing calls it (the profiler records
  ``lexical_analysis`` as ``not_used``). The Lexical station therefore
  mirrors the AST stage's status (with a note saying it is subsumed
  by parsing) and earns its weight when the AST stage completes. That is documented here, not
  hidden behind a fake lexical timer.
- ETA is exposed ONLY when real historical data justifies it: at
  least 5 files completed, with a measured average file duration from
  a completed per-file stage, and files still remaining. Otherwise
  ``eta_seconds`` is null.
"""

from __future__ import annotations

STAGE_ORDER = (
    "discovery",
    "lexical",
    "ast",
    "semantic",
    "security",
    "quality",
    "normalization",
)

STAGE_LABELS = {
    "discovery": "Discovery",
    "lexical": "Lexical",
    "ast": "Syntax & AST",
    "semantic": "Semantic & Symbol Table",
    "security": "Security",
    "quality": "Quality",
    "normalization": "Normalization",
}

DEFAULT_STAGE_WEIGHTS = {
    "discovery": 10,
    "lexical": 10,
    "ast": 15,
    "semantic": 20,
    "security": 20,
    "quality": 15,
    "normalization": 10,
}

# Scanner STAGES (scanner.STAGES) -> the 3D stage they advance.
# "Running external tools" advances no single stage: its progress is
# the per-tool fraction of the security / quality stages (see below).
SCANNER_STAGE_TO_3D = {
    "Fetching project": "discovery",
    "Discovering files": "discovery",
    "Parsing code": "ast",
    "Running own rules": "semantic",
    "Checking dependencies": "security",
    "Running external tools": None,
    "Saving results": "normalization",
    "Done": None,
}

# Which external tools belong to the security / quality stages.
SECURITY_TOOLS = frozenset({"semgrep", "trivy", "gitleaks", "osv"})
QUALITY_TOOLS = frozenset({"ruff", "biome", "lizard", "jscpd"})

# A tool in one of these states will not run again in this scan, so it
# counts as resolved for the stage fraction. A timeout / error still
# resolves the fraction (the scan continues with a warning) but is
# reported in the stage detail as a failed tool — never hidden.
_TOOL_RESOLVED = frozenset(
    {"done", "cached", "skipped", "timeout", "error", "cancelled"}
)
_TOOL_FAILED = frozenset({"timeout", "error"})


# Called by compute_progress. Inputs: weights. Returns dict. Raises ValueError.
def validate_weights(weights: dict | None) -> dict:
    """Return the weights to use (defaults when None), validated.

    Raises ValueError when the keys are not exactly the seven stages
    or the weights do not sum to 100.
    """
    if weights is None:
        return dict(DEFAULT_STAGE_WEIGHTS)
    if set(weights) != set(STAGE_ORDER):
        raise ValueError("stage weights must cover exactly: " + ", ".join(STAGE_ORDER))
    total = sum(weights.values())
    if total != 100:
        raise ValueError(f"stage weights must sum to 100, got {total}")
    return dict(weights)


# Called by _stage_fraction. Inputs: tools, wanted. Returns float | None.
def _tool_fraction(tools: list[dict], wanted: frozenset) -> float | None:
    """Resolved-tools / enabled-tools for one stage, or None.

    None when the stage has no tool rows yet at all (the tools track
    has not started) — there is no real metric yet, so the caller
    reports indeterminate instead of 0.
    """
    rows = [t for t in tools if t.get("tool") in wanted]
    if not rows:
        return None
    resolved = sum(1 for t in rows if t.get("status") in _TOOL_RESOLVED)
    return resolved / len(rows)


def compute_progress(
    stages: list[dict],
    tools: list[dict],
    files_total: int = 0,
    files_completed: int = 0,
    elapsed_seconds: float | None = None,
    weights: dict | None = None,
) -> dict:
    """Weighted progress from stored stage + tool rows.

    ``stages`` / ``tools`` are the dicts ``store.get_stages`` /
    ``store.get_tools`` return (each stage: {stage, status,
    started_at, finished_at, duration_seconds, files_done,
    files_total, detail}). ``files_completed`` is the number of files
    whose per-file stages finished; ``files_total`` the discovered
    total. Returns the snapshot the state endpoint serves (see the
    module docstring for the honesty rules).
    """
    weights = validate_weights(weights)
    by_stage = {s["stage"]: s for s in stages}
    stage_out = []
    overall = 0.0
    indeterminate = False
    failed_stages: list[str] = []
    avg_file_duration: float | None = None

    # Average file duration: measured from the last completed
    # per-file stage that processed files (semantic first, then ast).
    # A stage duration / its file count is a real measurement, not an
    # estimate — but only when files were actually processed.
    for key in ("semantic", "ast"):
        row = by_stage.get(key)
        if (
            row is not None
            and row.get("status") == "completed"
            and (row.get("files_done") or 0) > 0
            and row.get("duration_seconds")
        ):
            avg_file_duration = row["duration_seconds"] / row["files_done"]
            break

    for key in STAGE_ORDER:
        row = by_stage.get(key)
        status = (row or {}).get("status") or "waiting"
        duration = (row or {}).get("duration_seconds")
        files_done = (row or {}).get("files_done") or 0
        stage_files_total = (row or {}).get("files_total") or 0
        detail = dict((row or {}).get("detail") or {})
        if key == "lexical":
            # No lexical stage exists (see the module docstring):
            # merged into parsing; its status and fraction mirror the
            # AST stage, with a note saying so. It is never listed in
            # failed_stages on its own — an AST failure is one
            # failure, not two.
            ast_row = by_stage.get("ast") or {}
            ast_status = ast_row.get("status") or "waiting"
            status = ast_status
            detail["note"] = (
                "Lexical analysis is subsumed by parsing in this"
                " pipeline (tokenize_python exists but is never called"
                " as a separate stage); this station follows the AST"
                " stage."
            )
            fraction = _stage_fraction(
                "ast", ast_row, tools, files_total, files_completed
            )
            if ast_status == "running" and fraction is None:
                indeterminate = True
            # The completed / waiting / failed fraction is set by the
            # shared block below, like every other stage.
        else:
            fraction = _stage_fraction(
                key, row or {}, tools, files_total, files_completed
            )
            if status == "running" and fraction is None:
                indeterminate = True
        if status == "failed":
            # Lexical mirrors AST (see above) — never double-count.
            if key != "lexical":
                failed_stages.append(key)
            fraction = 0.0
        elif status == "completed":
            fraction = 1.0
        elif status == "waiting":
            fraction = 0.0
        if fraction is not None:
            overall += weights[key] * fraction
        if key in ("security", "quality"):
            wanted = SECURITY_TOOLS if key == "security" else QUALITY_TOOLS
            failed_tools = sorted(
                t["tool"]
                for t in tools
                if t.get("tool") in wanted and t.get("status") in _TOOL_FAILED
            )
            if failed_tools:
                detail["failed_tools"] = failed_tools
        stage_out.append(
            {
                "key": key,
                "label": STAGE_LABELS[key],
                "weight": weights[key],
                "status": status,
                "fraction": fraction,
                "duration_seconds": duration,
                "files_done": files_done,
                "files_total": stage_files_total,
                "detail": detail,
            }
        )

    files_remaining = max(0, (files_total or 0) - (files_completed or 0))
    eta = None
    if avg_file_duration is not None and files_completed >= 5 and files_remaining > 0:
        eta = round(avg_file_duration * files_remaining, 1)

    return {
        "overall_percent": round(overall, 1),
        "indeterminate": indeterminate,
        "stages": stage_out,
        "failed_stages": failed_stages,
        "elapsed_seconds": elapsed_seconds,
        "files_completed": files_completed,
        "files_remaining": files_remaining,
        "files_total": files_total,
        "avg_file_duration_seconds": (
            round(avg_file_duration, 3) if avg_file_duration is not None else None
        ),
        "eta_seconds": eta,
        "weights": weights,
    }


# Called by compute_progress. Inputs: key, row, tools, files_total, files_completed. Returns float
# | None.
def _stage_fraction(
    key: str, row: dict, tools: list[dict], files_total: int, files_completed: int
) -> float | None:
    """The real fraction for one stage, or None when unmeasurable."""
    status = row.get("status") or "waiting"
    if status == "completed":
        return 1.0
    if status in ("waiting", "failed"):
        return 0.0
    if key in ("security", "quality"):
        wanted = SECURITY_TOOLS if key == "security" else QUALITY_TOOLS
        return _tool_fraction(tools, wanted)
    if key == "discovery":
        total = row.get("files_total") or files_total or 0
        done = row.get("files_done") or 0
        if total > 0:
            return min(1.0, done / total)
        return None
    # ast / semantic / normalization: no real per-file metric exists
    # mid-stage (files are processed in bulk), so no fraction.
    return None


__all__ = [
    "DEFAULT_STAGE_WEIGHTS",
    "QUALITY_TOOLS",
    "SCANNER_STAGE_TO_3D",
    "SECURITY_TOOLS",
    "STAGE_LABELS",
    "STAGE_ORDER",
    "compute_progress",
    "validate_weights",
]
