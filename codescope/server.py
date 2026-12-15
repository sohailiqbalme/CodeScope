# Exposes scanner, store, fixer and exporter over FastAPI. Accepts jobs and returns JSON, downloads
# and the built frontend.
"""CodeScope — HTTP API server (FastAPI).

Wraps the existing scan engine (``scanner`` / ``store`` / ``fixer``)
for the web frontend. No scan logic lives here: this module
validates input, runs ``scanner.scan`` in a worker thread, tracks
job progress, and shapes the results the frontend needs.

Run it with: ``python -m codescope serve [--port 8000]``
(``http://127.0.0.1:8000`` by default).

State (Phase 13 — persistent jobs):
- Scans are stored in SQLite (``store``) under the server data dir,
  so ``GET /api/scans`` and ``GET .../results`` survive a restart.
- Jobs are persisted in the same SQLite database (``store`` jobs
  table) as well as kept in memory: after a server restart an old
  job id re-attaches to its stored state instead of 404ing, and a
  job that was running when the server died comes back as failed
  with a clear ``server_restarted`` error — never stuck "running"
  forever. Recovery runs once, lazily, on the first request after
  the process starts (so tests can point DATA_DIR at a tmp dir
  before any recovery happens). A refresh never starts a duplicate
  worker: ``GET /api/scans/{job_id}`` returns the existing job,
  live or recovered.
- Apply / re-scan need a live job, so they need a scan started by
  this server process (the working copy lives under the job dir).

Limits, enforced and reported, never silent:
- At most 2 scans run at once (config MAX_CONCURRENT_SCANS); a
  third submit gets 429.
- Each external tool call is bounded by config TOOL_TIMEOUT.
- A whole scan is capped at SCAN_TIMEOUT_SECONDS (20 minutes).
  The cap is enforced TWICE: at every pipeline stage boundary
  (the progress callback raises TimeoutError), and by a watchdog
  timer that fires even in the middle of a long stage — it kills
  the running tool subprocesses through the job's ToolRunHandle,
  so a scan stuck inside one tool call ends instead of waiting
  for that call. The job fails with a ``scan_timeout`` error
  naming the stage it died in.
- ZIP uploads are capped at MAX_ZIP_MB (config, 200 MB).

Cancellation is real: ``POST .../cancel`` kills the running tool
subprocesses at once (process-group SIGTERM through the handle)
and sets the cancel flag, so the scan thread aborts at the next
check — the job goes ``cancelling`` -> ``cancelled`` promptly,
not after the current tool finishes. A finished scan cannot be
cancelled. A tool that times out on its own is reported as a
WARNING on the results ("Semgrep timed out after 5 minutes —
its findings are missing"), not silently missing.

Progress never goes silent: the status carries the pipeline stage
plus a per-tool list (started / running / done / cached / timeout
/ skipped) with elapsed seconds, and the elapsed time of the
current stage. The rescan endpoint runs the blocking re-scan in a
worker thread, so it never blocks the event loop or the health
check while a scan is running.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import sqlite3
import tempfile
import threading
import time
import uuid
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import events as events_mod
from . import fixer, modes, progress as progress_mod, scanner, store
from .config import EXCLUDE_DIRS, MANIFEST_FILES, MAX_ZIP_MB as _CONFIG_MAX_ZIP_MB
from .config import MAX_CONCURRENT_SCANS as _CONFIG_MAX_CONCURRENT_SCANS
from .config import SCAN_TIMEOUT_SECONDS as _CONFIG_SCAN_TIMEOUT_SECONDS
from .config import SOURCE_EXTENSIONS
from .events import EventManager
from .models import Finding
from .tools import ToolRunHandle

logger = logging.getLogger(__name__)

# Optional modules for the 3D deep-inspection endpoints (guarded like
# scanner.py does: a missing module degrades the endpoint to 409,
# never the server).
try:
    from . import parser as parser_mod
    from . import symbol_table as symbol_table_mod
except Exception as exc:  # pragma: no cover - import failure
    logger.warning("semantic/AST modules unavailable: %s", exc)
    parser_mod = None
    symbol_table_mod = None

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = REPO_ROOT / "samples"
FRONTEND_DIST = REPO_ROOT / "frontend" / "dist"

# Server data dir: the SQLite store and one directory per job
# (uploaded/sample ZIP + extracted working copy). Overridable with
# CODESCOPE_DATA_DIR; tests point it at a tmp dir.
DATA_DIR = Path(os.environ.get("CODESCOPE_DATA_DIR") or
                (REPO_ROOT / ".codescope-server"))

# Pipeline stage names, in order (mirrors scanner.STAGES).
STAGES = list(scanner.STAGES)

# At most 2 scans run at once (config, CODESCOPE_MAX_CONCURRENT_SCANS);
# a third submit gets 429.
MAX_CONCURRENT_SCANS = _CONFIG_MAX_CONCURRENT_SCANS
# Whole-scan wall-clock cap (config, CODESCOPE_SCAN_TIMEOUT_SECONDS).
# Enforced at stage boundaries AND by the watchdog timer (see the
# module docstring) — a scan stuck inside one tool call is killed,
# not left "processing" past the cap.
SCAN_TIMEOUT_SECONDS = _CONFIG_SCAN_TIMEOUT_SECONDS
# ZIP size cap for uploads (config value; module-level so tests can
# monkeypatch a tiny limit instead of creating a 200 MB file).
MAX_ZIP_MB = _CONFIG_MAX_ZIP_MB

SAMPLE_NAMES = ("sample-python", "sample-js", "sample-deps")
_GITHUB_URL_RE = re.compile(
    r"^https://github\.com/([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+?)"
    r"(?:\.git)?/?$"
)
_ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
# Extra extensions the own rules look at (input._EXTRA_EXTENSIONS).
_SCANNABLE_SUFFIXES = set(SOURCE_EXTENSIONS) | {".sql", ".json"}

_SEVERITIES = ("Critical", "High", "Medium", "Low")
# tools.run_all on_event events -> the job tool-entry status.
_TOOL_EVENT_STATUS = {
    "started": "running", "finished": "done", "cached": "cached",
    "timeout": "timeout", "skipped": "skipped", "error": "error",
    "cancelled": "cancelled",
}

app = FastAPI(title="CodeScope API")

_EXECUTOR = ThreadPoolExecutor(
    max_workers=MAX_CONCURRENT_SCANS, thread_name_prefix="codescope-scan")
_SCAN_SEMAPHORE = threading.Semaphore(MAX_CONCURRENT_SCANS)
_JOBS_LOCK = threading.Lock()
# job_id (uuid str) -> job dict. See _new_job for the fields.
JOBS: dict[str, dict] = {}
# DATA_DIR the crash recovery below has run for (None = not yet).
# Recovery is lazy + per-directory so a test can point DATA_DIR at
# a tmp dir before the first request.
_RECOVERED_FOR: Path | None = None


# ---------------------------------------------------------------- errors

# Called by _get_job, rescan_job. Inputs: code, detail, what_to_do, status. Returns JSONResponse.
def _err(code: str, detail: str, what_to_do: str,
         status: int = 400) -> JSONResponse:
    """The one error shape every endpoint returns."""
    return JSONResponse(
        status_code=status,
        content={"error": code, "detail": detail, "what_to_do": what_to_do},
    )


# Translate the exception into the API error shape consumed by ErrorPanel.
# Called by FastAPI. Inputs: request, exc. Returns _err result.
@app.exception_handler(RequestValidationError)
async def _validation_error(request: Request, exc: RequestValidationError):
    return _err(
        "invalid_request",
        "The request was not in the expected shape.",
        "Check the fields and try again.",
        400,
    )


# Translate the exception into the API error shape consumed by ErrorPanel.
# Called by FastAPI. Inputs: request, exc. Returns _err result.
@app.exception_handler(StarletteHTTPException)
async def _http_error(request: Request, exc: StarletteHTTPException):
    if exc.status_code == 404:
        return _err(
            "not_found",
            "That page or job does not exist.",
            "Check the address and try again.",
            404,
        )
    return _err(
        "http_error",
        str(exc.detail),
        "Try again. If it keeps happening, restart the server.",
        exc.status_code,
    )


# Translate the exception into the API error shape consumed by ErrorPanel.
# Called by FastAPI. Inputs: request, exc. Returns _err result.
@app.exception_handler(Exception)
async def _unhandled_error(request: Request, exc: Exception):
    logger.exception("unhandled error on %s %s", request.method, request.url.path)
    return _err(
        "internal_error",
        "Something went wrong on the server.",
        "Try again. If it keeps happening, restart the server.",
        500,
    )


# ------------------------------------------------------------ data helpers

# Called by _run_scan, _open_conn. Returns Path.
def db_path() -> Path:
    """SQLite store path for this server process."""
    return DATA_DIR / "codescope.db"


# Stamp records in UTC for comparison across requests and saved reports.
# Called by _new_job, _finish_job. Returns str.
def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# Called by _run_scan. Inputs: seconds. Returns str.
def _timeout_text(seconds: int) -> str:
    """Plain-words duration for a timeout error ("20 minutes" / "45s")."""
    if seconds >= 60 and seconds % 60 == 0:
        minutes = seconds // 60
        return f"{minutes} minute{'s' if minutes != 1 else ''}"
    return f"{seconds}s"


# Open the configured server database with the same migration and concurrency settings as the
# worker.
# Called by _get_job, list_scans. Returns sqlite3.Connection.
def _open_conn() -> sqlite3.Connection:
    return store.init_db(db_path())


# Inputs: scan_id, status. Returns None. Writes sqlite state.
def _mark_scan_status(scan_id: int, status: str) -> None:
    """Best-effort status update for one stored scan row."""
    try:
        conn = _open_conn()
        try:
            conn.execute(
                "UPDATE scans SET status = ?, finished_at = datetime('now')"
                " WHERE id = ?", (status, scan_id),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception as exc:  # the job status already says what happened
        logger.warning("could not mark scan %s as %s: %s", scan_id, status, exc)


# Called by _run_scan. Inputs: source. Returns None. Writes sqlite state.
def _mark_latest_running_scan_failed(source: str) -> None:
    """Best effort: mark the newest still-running scan row failed.

    Used only when scanner.scan raised unexpectedly (cancel and
    timeout are marked by the scanner itself). With at most 2
    concurrent scans of the same source this can, in principle,
    mark the wrong row — it only runs on an unexpected error, and
    the job status is the authoritative record.
    """
    try:
        conn = _open_conn()
        try:
            row = conn.execute(
                "SELECT id FROM scans WHERE status = 'running' AND source = ?"
                " ORDER BY id DESC LIMIT 1", (source,),
            ).fetchone()
            if row is not None:
                conn.execute(
                    "UPDATE scans SET status = 'failed',"
                    " finished_at = datetime('now') WHERE id = ?", (row[0],),
                )
                conn.commit()
        finally:
            conn.close()
    except Exception as exc:
        logger.warning("could not mark running scan failed: %s", exc)


# Called by progress, _run_scan. Inputs: job. Returns None.
def _persist_job(job: dict) -> None:
    """Best-effort: write the job's current state to SQLite.

    Called on creation, every stage change, every tool event,
    cancel and finish — so a refresh or a restart re-attaches to
    the latest state instead of a stale one. A persistence failure
    never breaks the scan itself (the in-memory job is the live
    record; the failure is logged).
    """
    try:
        with _JOBS_LOCK:
            snapshot = dict(job)
        conn = _open_conn()
        try:
            store.save_job(conn, snapshot)
        finally:
            conn.close()
    except Exception as exc:
        logger.warning("could not persist job %s: %s",
                       job.get("job_id"), exc)


# Called by _publish, _run_scan. Inputs: job. Returns EventManager.
def _events_for(job: dict) -> EventManager:
    """The job's EventManager, created lazily (3D backend).

    One manager per job, kept on the job dict (runtime-only, like the
    ToolRunHandle). After a server restart the manager is recreated
    on first use and its sequence continues from the stored MAX(seq),
    so cursors never repeat.
    """
    manager = job.get("events")
    if manager is None:
        manager = EventManager(db_path(), job["job_id"],
                               scan_id=job.get("scan_id"))
        job["events"] = manager
    elif manager.scan_id is None and job.get("scan_id") is not None:
        # Only adopt the job's scan id when the manager has none yet:
        # during a rescan the manager is moved to the new scan id by
        # the rescan's on_scan_id callback while job["scan_id"] still
        # points at the old scan — adopting it here would regress.
        manager.set_scan_id(job["scan_id"])
    return manager


# Called by on_event, _run_scan. Inputs: job, event_type, kwargs. Returns None.
def _publish(job: dict, event_type: str, **kwargs) -> None:
    """Publish one event for a job; never raises (a scan must not fail
    because its event log hiccuped)."""
    try:
        _events_for(job).publish(event_type, **kwargs)
    except Exception as exc:  # noqa: BLE001 - events are best-effort
        logger.warning("could not publish %s for job %s: %s",
                       event_type, job.get("job_id"), exc)


# Called by _transition_3d_stage. Inputs: job_id, stage, files_done, files_total. Returns None.
# Writes sqlite state.
def _update_stage_progress(job_id: str, stage: str, files_done: int,
                           files_total: int) -> None:
    """Best-effort: record a 3D stage's file counts (progress reports
    arrive only at stage boundaries — 8 writes per scan at most)."""
    try:
        conn = _open_conn()
        try:
            store.upsert_stage(conn, job_id, stage, files_done=files_done,
                               files_total=files_total)
            conn.commit()
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001 - progress is best-effort
        logger.warning("could not update stage %s for job %s: %s",
                       stage, job_id, exc)


# Called by _transition_3d_stage. Inputs: job, key, scanner_stage. Returns None.
def _start_3d_stage(job: dict, key: str, scanner_stage: str) -> None:
    """Open one 3D stage (idempotent — a stage already running stays)."""
    running = job.setdefault("_3d_running", {})
    if key in running:
        return
    running[key] = time.monotonic()
    _publish(job, "stage_started", stage=key, status="running",
             metadata={"scanner_stage": scanner_stage})


# Called by _transition_3d_stage, _complete_open_3d_stages. Inputs: job, key, files. Returns None.
def _complete_3d_stage(job: dict, key: str, files: int) -> None:
    """Close one 3D stage with its real duration (no-op if not open)."""
    running = job.get("_3d_running") or {}
    started = running.pop(key, None)
    if started is None:
        return
    now = time.monotonic()
    _publish(job, "stage_completed", stage=key, status="completed",
             metadata={"duration_seconds": round(now - started, 1),
                       "files_done": files,
                       "files_total": job.get("files_total") or 0})


# Called by _transition_3d_stage. Inputs: job, files. Returns None.
def _complete_open_3d_stages(job: dict, files: int) -> None:
    """Close every open 3D stage (the scan finished)."""
    for key in list((job.get("_3d_running") or {}).keys()):
        _complete_3d_stage(job, key, files)


# Called by progress. Inputs: job, scanner_stage, files, findings. Returns None.
def _transition_3d_stage(job: dict, scanner_stage: str, files: int,
                         findings: int) -> None:
    """Map one progress() report to 3D stage transitions (3D backend).

    The scanner reports 8 stages; the 3D view has 7 weighted ones
    (see progress.SCANNER_STAGE_TO_3D). Security and quality run in
    parallel during the tools track, so more than one 3D stage can be
    open at once: "Checking dependencies" opens security, "Running
    external tools" opens quality alongside it, and "Saving results"
    closes both. "Done" closes whatever is still open (it also covers
    a warm-reuse scan, whose later stages complete instantly).
    """
    if scanner_stage == "Done":
        _complete_open_3d_stages(job, files)
        return
    # (stages to open, stages to close) per scanner stage.
    transitions = {
        "Fetching project": (["discovery"], []),
        "Discovering files": (["discovery"], []),
        "Parsing code": (["ast"], ["discovery"]),
        "Running own rules": (["semantic"], ["ast"]),
        "Checking dependencies": (["security"], ["semantic"]),
        "Running external tools": (["quality"], []),
        "Saving results": (["normalization"], ["security", "quality"]),
    }
    start, complete = transitions.get(scanner_stage, ([], []))
    for key in complete:
        _complete_3d_stage(job, key, files)
    for key in start:
        _start_3d_stage(job, key, scanner_stage)
    for key in list((job.get("_3d_running") or {}).keys()):
        _update_stage_progress(job["job_id"], key, files,
                               job.get("files_total") or 0)


# Called by _run_scan. Inputs: job, reason. Returns None.
def _fail_current_3d_stage(job: dict, reason: str) -> None:
    """Mark every open 3D stage failed (cancel / timeout / crash).

    Later stages stay "waiting" — never silently "completed". The
    scan itself is terminal by then, so no new stage starts.
    """
    running = job.get("_3d_running") or {}
    now = time.monotonic()
    for key, started in list(running.items()):
        _publish(job, "stage_failed", stage=key, status="failed",
                 metadata={"duration_seconds": round(now - started, 1),
                           "reason": reason})
    job["_3d_running"] = {}


# Called by _run_scan, rescan_job. Inputs: job_id, scan_id. Returns None. Writes sqlite state.
def _reconcile_file_findings(job_id: str, scan_id: int) -> None:
    """Fill in per-file finding counts from the findings table.

    Finding-detected events increment the counts as findings stream
    in, but a warm-reuse scan emits no finding events (it reuses a
    previous scan's rows wholesale) — so after every finished scan
    the counts are reconciled from the stored rows, following the
    warm-reuse pointer. Also marks every non-failed file completed.
    """
    try:
        conn = _open_conn()
        try:
            summary = store.get_scan_summary(conn, scan_id)
            read_scan_id = (summary.get("reused_from_scan_id") or scan_id
                            if summary is not None else scan_id)
            conn.execute(
                "UPDATE scan_files SET findings_count = ("
                " SELECT COUNT(*) FROM findings"
                " WHERE scan_id = ? AND file = scan_files.file_id)"
                " WHERE job_id = ?",
                (read_scan_id, job_id))
            conn.execute(
                "UPDATE scan_files SET status = 'completed'"
                " WHERE job_id = ? AND status != 'failed'",
                (job_id,))
            conn.commit()
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001 - best-effort
        logger.warning("could not reconcile file findings for job %s: %s",
                       job_id, exc)


# Called by get_job_state, _progress_for_job. Inputs: job. Returns list[dict].
def _synthesized_stages(job: dict) -> list[dict]:
    """Stage rows derived from the job itself (pre-v4 jobs).

    Jobs that ran before the event system have no scan_stages rows;
    their progress is still derivable from the job's scanner stage:
    3D stages behind the current scanner stage are completed, the
    current one is running, later ones are waiting. A done job has
    everything completed.
    """
    if job["status"] == "done":
        return [
            {"stage": key, "status": "completed", "started_at": None,
             "finished_at": job.get("finished_at"),
             "duration_seconds": None, "files_done": 0, "files_total": 0,
             "detail": {}}
            for key in progress_mod.STAGE_ORDER
        ]
    # The 3D stage each scanner stage maps to, in scanner order.
    mapped = []
    for name in STAGES:
        key = progress_mod.SCANNER_STAGE_TO_3D.get(name)
        if key is not None and key not in mapped:
            mapped.append(key)
    current_key = progress_mod.SCANNER_STAGE_TO_3D.get(
        job.get("stage") or "")

    # Called by _synthesized_stages. Inputs: key. Returns str.
    def _status_for(key: str) -> str:
        # Lexical mirrors AST (see progress.py): no lexical stage
        # exists in the pipeline.
        if key == "lexical":
            return _status_for("ast")
        if key not in mapped:
            return "waiting"
        if current_key is None:
            return "waiting"
        if mapped.index(key) < mapped.index(current_key):
            return "completed"
        if key == current_key:
            return "running"
        return "waiting"

    return [
        {
            "stage": key, "status": _status_for(key), "started_at": None,
            "finished_at": None, "duration_seconds": None,
            "files_done": 0, "files_total": 0,
            "detail": ({"note": "Lexical analysis is subsumed by "
                        "parsing; this station follows the AST stage."}
                       if key == "lexical" else {}),
        }
        for key in progress_mod.STAGE_ORDER
    ]


# Called by _job_status. Inputs: job. Returns dict.
def _progress_for_job(job: dict) -> dict:
    """The weighted progress snapshot for a job (3D backend).

    Reads the stored stage/tool/file rows (flushing the manager
    first); falls back to job-derived stages and tool lists for jobs
    with no event rows. Never raises — a progress failure degrades
    to None, never to a failed status poll.
    """
    try:
        manager = job.get("events")
        if manager is not None:
            manager.flush()
        conn = _open_conn()
        try:
            stages = store.get_stages(conn, job["job_id"])
            tools = store.get_tools(conn, job["job_id"])
            files = store.get_files(conn, job["job_id"])
        finally:
            conn.close()
        if not stages:
            stages = _synthesized_stages(job)
        if not tools:
            tools = [dict(t) for t in (job.get("tools") or [])]
        if files:
            files_completed = sum(
                1 for f in files
                if (f.get("stage_status") or {}).get("ast") == "completed"
                and (f.get("stage_status") or {}).get("semantic")
                == "completed")
            files_total = len(files)
        else:
            files_completed = job.get("files_scanned") or 0
            files_total = job.get("files_total") or 0
        if job.get("finished_mono") is not None:
            elapsed = job.get("duration_seconds")
        else:
            elapsed = round(time.monotonic() - job["started_mono"], 1)
        return progress_mod.compute_progress(
            stages, tools, files_total=files_total,
            files_completed=files_completed, elapsed_seconds=elapsed)
    except Exception as exc:  # noqa: BLE001 - progress is best-effort
        logger.warning("could not compute progress for job %s: %s",
                       job.get("job_id"), exc)
        return None


# ------------------------------------------------------- secret redaction

# A secret value must never leave the server in ANY new endpoint, even
# if a finding message somehow contains one (the normalizer already
# strips Gitleaks values at parse time — this is defence in depth).
# Only assignment-shaped values are masked ("api_key=AKIA..." ->
# "api_key=[REDACTED]"); ordinary prose is left untouched.
_SECRET_VALUE_RE = re.compile(
    r"(?i)((?:secret|token|password|passwd|pwd|api[-_ ]?key|"
    r"access[-_ ]?key|private[-_ ]?key|auth[-_ ]?token|bearer)"
    r"\s*[:=]\s*['\"]?)\S+")
_BEARER_RE = re.compile(r"(?i)(bearer\s+)\S+")


# Mask secret-shaped values before returning excerpts to the browser.
# Called by _redact_preview, _redact_finding_dict. Inputs: text. Returns str.
def _redact_text(text: str) -> str:
    if not text:
        return text
    text = _SECRET_VALUE_RE.sub(r"\1[REDACTED]", text)
    return _BEARER_RE.sub(r"\1[REDACTED]", text)


# Called by query_findings, get_file_details. Inputs: d. Returns dict.
def _redact_finding_dict(d: dict) -> dict:
    """A finding dict safe to return: message/fix scrubbed of any
    secret-shaped value. Applied by every NEW findings-returning
    endpoint (the pre-existing endpoints return the already-redacted
    stored messages unchanged)."""
    out = dict(d)
    if out.get("message"):
        out["message"] = _redact_text(str(out["message"]))
    if out.get("fix"):
        out["fix"] = _redact_text(str(out["fix"]))
    return out


# Identify a finding across dashboard reruns without relying on its current row position.
# Called by propose_fix, approve_fix. Inputs: finding. Returns str.
def _finding_key(finding: dict) -> str:
    """The rescan-compare key: file + rule + normalised message.

    Same key as fixer.rescan_compare (line deliberately excluded — a
    fix that shifts lines does not count as resolved unless the
    finding is really gone).
    """
    return "\x1f".join((
        str(finding.get("file") or ""),
        str(finding.get("rule_id") or ""),
        (str(finding.get("message") or "").strip().lower()),
    ))


# Called by get_file_ast, _fallback_file_row. Inputs: work, file_path. Returns Path | None.
def _resolve_work_file(work: Path, file_path: str) -> Path | None:
    """A working-copy path that stays inside the working copy.

    Rejects absolute paths and ".." escapes (a file_path comes from
    the URL, so it is untrusted input). Returns None when invalid.
    """
    if not file_path or file_path.startswith(("/", "\\")):
        return None
    candidate = (work / file_path).resolve()
    try:
        if not candidate.is_relative_to(work.resolve()):
            return None
    except OSError:
        return None
    return candidate


# ------------------------------------------------------- AST + semantic

_AST_MAX_NODES = 5000
_AST_MAX_DEPTH = 200
_SEMANTIC_MAX_NODES = 20000
_SEMANTIC_MAX_EDGES = 50000


# AST literal redaction (T4, 2026-12-02): the AST Explorer serves
# literal values, so a hardcoded secret would leave the server
# verbatim through this endpoint even though findings are redacted
# — the endpoint re-parses the working copy and returns Constants /
# leaf text raw. A string value is masked when it looks like a secret
# by shape (a known secret prefix, or a long mixed token) or when it
# is assigned to a secret-named target (password / token / secret /
# key / ...). Ordinary strings (URLs, short labels, numbers) pass
# through untouched. Residual gap, recorded honestly: a short secret
# inside a dict literal under a secret-named key is only caught when
# its shape matches — the Assign/AnnAssign name rule does not reach
# into dict values.
_SECRET_NAME_RE = re.compile(
    r"(?i)(secret|token|password|passwd|pwd|api[-_]?key|"
    r"access[-_]?key|private[-_]?key|auth|credential|bearer)")
_SECRET_PREFIX_RE = re.compile(
    r"^(AKIA|ASIA|ABIA|ACCA|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|"
    r"sk-|sk-proj-|xox[baprs]-|-----BEGIN )")
_SECRET_TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-+/=]{20,}$")


# Called by _redact_ast_value. Inputs: value. Returns bool.
def _looks_like_secret_value(value: str) -> bool:
    """True when a bare string value looks like a hardcoded secret."""
    if _SECRET_PREFIX_RE.match(value):
        return True
    return (len(value) >= 20
            and _SECRET_TOKEN_RE.match(value) is not None
            and re.search(r"[A-Za-z]", value) is not None
            and re.search(r"[0-9]", value) is not None)


# Called by build. Inputs: value, secret_target. Returns str.
def _redact_ast_value(value: str, secret_target: bool = False) -> str:
    """An AST string literal safe to return: secret-shaped values and
    values assigned to secret-named targets become "[REDACTED]"."""
    if secret_target or _looks_like_secret_value(value):
        return "[REDACTED]"
    return value


# Called by get_file_ast. Inputs: tree, max_nodes, max_depth. Returns dict.
def _ast_python_to_dict(tree, max_nodes: int = _AST_MAX_NODES,
                        max_depth: int = _AST_MAX_DEPTH) -> dict:
    """A Python ast tree as nested dicts (real parse only).

    Returns {node_count, max_depth, truncated, tree}. node_count /
    max_depth are measured over the WHOLE tree; the nested tree is
    capped (truncated=True when nodes were cut) so one huge file
    cannot blow up the response.
    """
    import ast as _ast

    total = sum(1 for _ in _ast.walk(tree))
    max_seen = [0]
    built = [0]
    truncated = [False]

    # Called by _ast_js_to_dict, _build_semantic. Inputs: node, depth, secret_target.
    def build(node, depth: int, secret_target: bool = False):
        max_seen[0] = max(max_seen[0], depth)
        if built[0] >= max_nodes or depth > max_depth:
            truncated[0] = True
            return None
        built[0] += 1
        # A value assigned to a secret-named target (x = PASSWORD /
        # x.password = ...) is secret whatever its shape — the flag
        # rides down to the value subtree.
        if isinstance(node, _ast.Assign):
            targets = node.targets
        elif isinstance(node, _ast.AnnAssign):
            targets = [node.target]
        else:
            targets = []
        for target in targets:
            name = None
            if isinstance(target, _ast.Name):
                name = target.id
            elif isinstance(target, _ast.Attribute):
                name = target.attr
            if name is not None and _SECRET_NAME_RE.search(name):
                secret_target = True
                break
        item: dict = {
            "type": type(node).__name__,
            "line": getattr(node, "lineno", None),
            "col": getattr(node, "col_offset", None),
            "end_line": getattr(node, "end_lineno", None),
        }
        if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef,
                             _ast.ClassDef)):
            item["name"] = node.name
        elif isinstance(node, _ast.Name):
            item["name"] = node.id
        elif isinstance(node, _ast.Attribute):
            item["name"] = node.attr
        elif isinstance(node, _ast.arg):
            item["name"] = node.arg
        elif isinstance(node, _ast.Constant):
            value = node.value
            if isinstance(value, str):
                value = _redact_ast_value(value, secret_target)
                item["value"] = value if len(value) <= 80 \
                    else value[:80] + "…"
            elif isinstance(value, (int, float, bool)) or value is None:
                item["value"] = value
        children = []
        for child in _ast.iter_child_nodes(node):
            built_child = build(child, depth + 1, secret_target)
            if built_child is not None:
                children.append(built_child)
        if children:
            item["children"] = children
        return item

    root = build(tree, 0)
    return {"node_count": total, "max_depth": max_seen[0],
            "truncated": truncated[0] or total > max_nodes,
            "tree": root}


# Called by get_file_ast. Inputs: tree, max_nodes, max_depth. Returns dict.
def _ast_js_to_dict(tree, max_nodes: int = _AST_MAX_NODES,
                    max_depth: int = _AST_MAX_DEPTH) -> dict:
    """A Tree-sitter tree as nested dicts (same shape as Python)."""
    root = tree.root_node
    total = [0]
    stack = [root]
    while stack:
        node = stack.pop()
        total[0] += 1
        stack.extend(node.children)
    max_seen = [0]
    built = [0]
    truncated = [False]

    # Called by _ast_js_to_dict, _build_semantic. Inputs: node, depth, secret_target.
    def build(node, depth: int, secret_target: bool = False):
        max_seen[0] = max(max_seen[0], depth)
        if built[0] >= max_nodes or depth > max_depth:
            truncated[0] = True
            return None
        built[0] += 1
        # As in the Python builder: a value assigned to a
        # secret-named target (const password = ... / x.token = ...)
        # is secret whatever its shape.
        if node.type in ("variable_declarator", "assignment_expression"):
            for child in node.children:
                if child.type == "identifier":
                    try:
                        name = child.text.decode("utf-8",
                                                 errors="replace")
                    except Exception:
                        continue
                    if _SECRET_NAME_RE.search(name):
                        secret_target = True
                        break
        start = node.start_point
        end = node.end_point
        item: dict = {
            "type": node.type,
            "line": start[0] + 1,
            "col": start[1],
            "end_line": end[0] + 1,
            "named": bool(node.is_named),
        }
        if not node.children and node.end_byte - node.start_byte <= 80:
            try:
                text = node.text.decode("utf-8", errors="replace")
            except Exception:
                pass
            else:
                # A leaf carrying a secret value must never leave the
                # server (same rule as Python). Tree-sitter splits
                # "..." into a string node + a string_fragment leaf
                # (string_content in other grammars — no quotes on
                # the leaf), so that case is handled first; other
                # quoted leaves second; comments and remaining leaf
                # text go through the preview scrubber
                # (assignment-shaped / long-token masking).
                if node.type in ("string_content", "string_fragment"):
                    if _redact_ast_value(
                            text, secret_target) == "[REDACTED]":
                        text = "[REDACTED]"
                elif (len(text) >= 2 and text[0] in "\"'`"
                        and text[-1] == text[0]
                        and _redact_ast_value(
                            text[1:-1], secret_target) == "[REDACTED]"):
                    text = text[0] + "[REDACTED]" + text[0]
                else:
                    text = _redact_preview(text)
                item["text"] = text
        children = []
        for child in node.children:
            built_child = build(child, depth + 1, secret_target)
            if built_child is not None:
                children.append(built_child)
        if children:
            item["children"] = children
        return item

    root_dict = build(root, 0)
    return {"node_count": total[0], "max_depth": max_seen[0],
            "truncated": truncated[0] or total[0] > max_nodes,
            "tree": root_dict}


# Called by get_semantic_network. Inputs: work, files, findings. Returns dict.
def _build_semantic(work: Path, files: list[str],
                    findings: list[dict]) -> dict:
    """The semantic network for a working copy (3D backend).

    Nodes (functions / classes / variables / imports / modules) and
    edges (calls / imports / references) from a fresh symbol-table
    build — the same table the rules run on, so the graph can never
    disagree with the findings. Classes come from a light AST pass
    over Python files (the table records class names only as defined
    names, not as class nodes); JS/TS classes surface as functions
    via the Tree-sitter collector. Flags come from the scan's
    findings (R1/B1 undefined, R3/B2 duplicates, R2/B3 wrong arg
    counts, R4 circular imports, R5 unused functions) plus unused
    imports computed directly from the table (an imported name never
    loaded in its file, ignoring re-exports). Nothing here executes
    scanned code — files are only read and parsed.
    """
    from . import scan_context as scan_context_mod

    context = scan_context_mod.build_scan_context(work, files)
    table = symbol_table_mod.build(work, files, all_files=files,
                                   context=context)
    nodes: list[dict] = []
    edges: list[dict] = []

    for rel in files:
        nodes.append({"id": f"module:{rel}", "kind": "module",
                      "name": rel, "file": rel, "line": 0})
    # Classes (Python ASTs from the shared parse context).
    import ast as _ast

    for rel in files:
        tree = context.tree(rel)
        if tree is None or not isinstance(tree, _ast.Module):
            continue
        for node in _ast.walk(tree):
            if isinstance(node, _ast.ClassDef):
                bases = []
                for base in node.bases:
                    if isinstance(base, _ast.Name):
                        bases.append(base.id)
                    elif isinstance(base, _ast.Attribute):
                        bases.append(base.attr)
                nodes.append({
                    "id": f"class:{rel}:{node.lineno}:{node.name}",
                    "kind": "class", "name": node.name, "file": rel,
                    "line": node.lineno, "bases": bases})
    for name, defs in table.functions.items():
        for d in defs:
            nodes.append({
                "id": f"fn:{d.file}:{d.line}:{d.name}",
                "kind": "function", "name": d.name, "file": d.file,
                "line": d.line, "params": list(d.params),
                "min_args": d.min_args, "is_method": d.is_method,
                "calls": list(d.calls)})
    for rel, names in table.variables.items():
        for name in sorted(names):
            nodes.append({"id": f"var:{rel}:{name}", "kind": "variable",
                          "name": name, "file": rel, "line": None})
    for rel, imports in table.imports.items():
        for imp in imports:
            nodes.append({
                "id": f"import:{rel}:{imp.line}:{imp.module}",
                "kind": "import", "name": imp.module or "(relative)",
                "file": rel, "line": imp.line, "module": imp.module,
                "is_local": imp.is_local, "names": list(imp.names),
                "level": imp.level})

    # Derive a stable graph identity for a definition in its source file.
    # Called by _build_semantic. Inputs: name.
    def _def_id(name: str):
        defs = table.functions.get(name) or []
        if not defs:
            return None
        d = defs[0]
        return f"fn:{d.file}:{d.line}:{d.name}"

    # Call edges: function -> function (from each def's recorded calls).
    for name, defs in table.functions.items():
        for d in defs:
            from_id = f"fn:{d.file}:{d.line}:{d.name}"
            for callee in d.calls:
                edges.append({"kind": "calls", "from": from_id,
                              "to": _def_id(callee), "to_name": callee,
                              "file": d.file, "line": d.line})
    # Import edges: module -> module (resolved local target when known).
    for rel, imports in table.imports.items():
        for imp in imports:
            target = None
            try:
                target = symbol_table_mod.resolved_local_target(
                    rel, imp, table)
            except Exception:
                target = None
            edges.append({"kind": "imports",
                          "from": f"module:{rel}",
                          "to": f"module:{target}" if target else None,
                          "module": imp.module, "file": rel,
                          "line": imp.line})
    # Reference edges: a file loads a name defined in another file.
    for rel, used in table.name_uses_by_file.items():
        for name in sorted(used):
            defs = table.functions.get(name) or []
            for d in defs:
                if d.file != rel:
                    edges.append({"kind": "references",
                                  "from": f"module:{rel}",
                                  "to": f"fn:{d.file}:{d.line}:{d.name}",
                                  "to_name": name, "file": rel,
                                  "line": None})
                    break

    # Attach the rule evidence to the matching semantic node.
    # Called by _build_semantic. Inputs: rule_ids. Returns list[dict].
    def _flag(rule_ids: set[str]) -> list[dict]:
        return [
            {"rule_id": f["rule_id"], "file": f["file"],
             "line": f["line"], "message": f["message"]}
            for f in findings if f["rule_id"] in rule_ids
        ]

    unused_imports: list[dict] = []
    for rel, imports in table.imports.items():
        used = set(table.name_uses_by_file.get(rel, set()))
        used |= set(table.exported_by_file.get(rel, set()))
        used |= set(table.dunder_all_by_file.get(rel, set()))
        for imp in imports:
            for binding in imp.names:
                if binding not in used and binding != "*":
                    unused_imports.append({
                        "file": rel, "line": imp.line,
                        "module": imp.module, "name": binding})

    flags = {
        "undefined_symbols": _flag({"R1", "B1"}),
        "duplicates": _flag({"R3", "B2"}),
        "wrong_arg_counts": _flag({"R2", "B3"}),
        "circular_imports": _flag({"R4"}),
        "unused_functions": _flag({"R5"}),
        "unused_imports": unused_imports,
    }
    truncated = (len(nodes) > _SEMANTIC_MAX_NODES
                 or len(edges) > _SEMANTIC_MAX_EDGES)
    return {
        "files": list(files),
        "nodes": nodes[:_SEMANTIC_MAX_NODES],
        "edges": edges[:_SEMANTIC_MAX_EDGES],
        "flags": flags,
        "counts": {
            "nodes": len(nodes), "edges": len(edges),
            "functions": sum(len(v) for v in table.functions.values()),
            "imports": sum(len(v) for v in table.imports.values()),
        },
        "truncated": truncated,
    }


# Called by _get_job, _ensure_recovered. Inputs: row. Returns dict.
def _job_from_persisted(row: dict) -> dict:
    """A stored job row (store.load_job) + the runtime-only fields."""
    job = dict(row)
    job["handle"] = ToolRunHandle()
    job["watchdog"] = None
    job["stage_started_mono"] = time.monotonic()
    job["watchdog_stage"] = None
    job["performance_path"] = None
    job["events"] = None
    job["_3d_running"] = {}
    job["_semantic_cache"] = None
    return job


# Called by _get_job, list_scans. Returns None.
def _ensure_recovered() -> None:
    """Crash recovery, once per DATA_DIR, on the first request.

    Jobs that were queued / running / cancelling when the server
    died are marked failed (``server_restarted``) in the DB and
    loaded into memory, so a refresh after a restart shows the
    failed job instead of a 404 or a job stuck "running" forever.
    """
    global _RECOVERED_FOR
    with _JOBS_LOCK:
        if _RECOVERED_FOR == DATA_DIR:
            return
        target = DATA_DIR
    try:
        conn = _open_conn()
        try:
            store.recover_crashed_jobs(conn)
            for row in store.list_jobs(conn):
                if row["job_id"] not in JOBS:
                    JOBS[row["job_id"]] = _job_from_persisted(row)
        finally:
            conn.close()
    except Exception as exc:
        logger.warning("job recovery failed: %s", exc)
    with _JOBS_LOCK:
        _RECOVERED_FOR = target


# -------------------------------------------------------------- job model

# Create the initial job record before the worker starts sending progress.
# Called by _launch_scan. Inputs: job_id, job_dir, display_source, source_type, source_for_scan,
# mode. Returns dict.
def _new_job(job_id: str, job_dir: Path, display_source: str,
             source_type: str, source_for_scan: str,
             mode: str = "standard") -> dict:
    return {
        "job_id": job_id,
        "source": display_source,
        "source_type": source_type,
        "source_for_scan": source_for_scan,
        "mode": mode,
        # Phase 12: the checks this mode does not run — shown in the
        # UI next to the "not a complete security audit" warning for
        # Quick scans (empty for standard / deep).
        "skipped_checks": modes.skipped_checks(mode),
        "status": "queued",
        "stage": STAGES[0],
        "stage_index": 0,
        "stage_started_mono": time.monotonic(),
        "files_scanned": 0,
        "files_total": 0,
        "findings_so_far": 0,
        "started_mono": time.monotonic(),
        "started_at": _now_iso(),
        "finished_mono": None,
        "finished_at": None,
        "duration_seconds": None,
        "scan_id": None,
        "work_root": str(job_dir),
        "warnings": [],
        "error": None,
        "cancel_requested": False,
        # Per-tool progress (Phase 13): one entry per tool, updated
        # from tools.run_all's on_event callback — {tool, status,
        # elapsed_seconds?, cached_findings?, reason?}. Empty until
        # the tools track starts.
        "tools": [],
        # Runtime-only (never persisted): the handle owns the live
        # tool subprocesses so cancel / the watchdog can kill them;
        # the watchdog is the Timer that fires at the scan cap.
        "handle": ToolRunHandle(),
        "watchdog": None,
        "watchdog_stage": None,
        # 3D backend (runtime-only): the EventManager for this job
        # (created lazily by _events_for) and the 3D stages currently
        # open ({stage key: started_mono} — security and quality run
        # in parallel during the tools track).
        "events": None,
        "_3d_running": {},
        # 3D backend: the semantic graph built for this job's scan
        # ({scan_id, data}); rebuilt when the scan id changes.
        "_semantic_cache": None,
    }


# Finalize status and timing for the job that polling clients are following.
# Called by _run_scan. Inputs: job, status, error. Returns None.
def _finish_job(job: dict, status: str, error: dict | None = None) -> None:
    job["status"] = status
    job["finished_mono"] = time.monotonic()
    job["finished_at"] = _now_iso()
    job["duration_seconds"] = round(
        job["finished_mono"] - job["started_mono"], 1)
    if error is not None:
        job["error"] = error
    watchdog = job.get("watchdog")
    if watchdog is not None:
        watchdog.cancel()
        job["watchdog"] = None
    # 3D backend: flush any buffered events before the job is
    # persisted, so a status poll right after the finish sees them.
    manager = job.get("events")
    if manager is not None:
        try:
            manager.flush()
        except Exception as exc:  # noqa: BLE001 - best-effort
            logger.warning("could not flush events for job %s: %s",
                           job.get("job_id"), exc)
    _persist_job(job)


# Called by cancel_job, get_job_status. Inputs: job. Returns dict.
def _job_status(job: dict) -> dict:
    """The pollable status shape (a copy; never the live dict)."""
    with _JOBS_LOCK:
        snapshot = dict(job)
        tools = [dict(t) for t in (snapshot.get("tools") or [])]
    if snapshot["finished_mono"] is not None:
        elapsed = snapshot["duration_seconds"]
    else:
        elapsed = round(time.monotonic() - snapshot["started_mono"], 1)
    stage_started = snapshot.get("stage_started_mono")
    if stage_started is None:
        stage_elapsed = None
    elif snapshot["finished_mono"] is not None:
        stage_elapsed = round(
            max(0.0, snapshot["finished_mono"] - stage_started), 1)
    else:
        stage_elapsed = round(time.monotonic() - stage_started, 1)
    return {
        "job_id": snapshot["job_id"],
        "source": snapshot["source"],
        "source_type": snapshot["source_type"],
        "mode": snapshot.get("mode") or "standard",
        "skipped_checks": list(snapshot.get("skipped_checks") or []),
        "status": snapshot["status"],
        "stage": snapshot["stage"],
        "stage_index": snapshot["stage_index"],
        "stages": STAGES,
        # 3D backend (additive): the SQLite scan id for this job
        # (None while queued / before the scan starts), so the
        # findings query and event stream can be correlated with
        # the stored scan without a second lookup.
        "scan_id": snapshot.get("scan_id"),
        "files_scanned": snapshot["files_scanned"],
        "files_total": snapshot["files_total"],
        "findings_so_far": snapshot["findings_so_far"],
        "elapsed_seconds": elapsed,
        # Phase 13: how long the current stage has been running
        # (None when unknown), and the per-tool list — the frontend
        # shows "Semgrep running, 45s" instead of a silent spinner.
        "stage_elapsed_seconds": stage_elapsed,
        "tools": tools,
        "performance_path": snapshot.get("performance_path"),
        "warnings": list(snapshot["warnings"]),
        "error": snapshot["error"],
        # Phase 4 cache summary for the finished scan (hit rate,
        # analyzed vs reused counts, warm-reuse flag) — set by
        # _run_scan / rescan_job from the scan result.
        "cache": snapshot.get("cache"),
        # 3D backend (additive): the weighted progress snapshot and
        # the latest event cursor, so the 3D view can poll status +
        # events together. Computed from SQLite; None only when the
        # progress read itself fails.
        "progress": _progress_for_job(snapshot),
        "events_last_id": _events_last_id(snapshot),
    }


# Called by _job_status. Inputs: job. Returns int | None.
def _events_last_id(job: dict) -> int | None:
    """The latest event cursor for a job (None when unreadable)."""
    try:
        manager = job.get("events")
        if manager is not None:
            return manager.last_seq()
        conn = _open_conn()
        try:
            return store.max_event_seq(conn, job["job_id"])
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001 - best-effort
        logger.warning("could not read event cursor for job %s: %s",
                       job.get("job_id"), exc)
        return None


# Resolve a live or persisted job for the requesting API endpoint.
# Called by rescan_job, cancel_job. Inputs: job_id. Returns dict | JSONResponse.
def _get_job(job_id: str) -> dict | JSONResponse:
    _ensure_recovered()
    job = JOBS.get(job_id)
    if job is None:
        # A job row written by this server (or a previous process)
        # but not in memory — e.g. the process restarted after the
        # recovery pass. Re-attach to it instead of 404ing.
        row = None
        try:
            conn = _open_conn()
            try:
                row = store.load_job(conn, job_id)
            finally:
                conn.close()
        except Exception as exc:
            logger.warning("could not load job %s: %s", job_id, exc)
        if row is not None:
            job = _job_from_persisted(row)
            with _JOBS_LOCK:
                JOBS[job_id] = job
    if job is None:
        return _err(
            "job_not_found",
            f"No scan job with id {job_id}.",
            "Start a new scan, or check the job id.",
            404,
        )
    return job


# Called by rescan_job, verify_fix. Inputs: job. Returns Path | None.
def _working_copy(job: dict) -> Path | None:
    """The job's extracted working copy, or None if it is not there."""
    work = Path(job["work_root"]) / "work"
    return work if work.is_dir() else None


# Called by on_tool_event. Inputs: job, tool, event, detail. Returns None.
def _record_tool_event(job: dict, tool: str, event: str,
                       detail: dict) -> None:
    """Fold one tools.run_all on_event callback into job["tools"]."""
    with _JOBS_LOCK:
        tools = job.setdefault("tools", [])
        entry = next((t for t in tools if t.get("tool") == tool), None)
        if entry is None:
            entry = {"tool": tool, "status": "pending"}
            tools.append(entry)
        status = _TOOL_EVENT_STATUS.get(event)
        if status is not None:
            entry["status"] = status
        if event == "started":
            entry["started_at"] = _now_iso()
        if event in ("finished", "timeout"):
            elapsed = detail.get("elapsed")
            if isinstance(elapsed, (int, float)):
                entry["elapsed_seconds"] = round(float(elapsed), 1)
        if event == "cached":
            entry["cached_findings"] = detail.get("findings")
        if event == "skipped":
            entry["reason"] = detail.get("reason")
        if event == "error":
            entry["reason"] = detail.get("error") or detail.get("reason")
    # 3D backend: the same callback publishes a tool event, so the
    # 3D security / quality stations move as tools actually run.
    event_type = events_mod.TOOL_EVENT_TYPES.get(event)
    if event_type is not None:
        metadata = {"tool": tool}
        if isinstance(detail.get("elapsed"), (int, float)):
            metadata["elapsed_seconds"] = round(float(detail["elapsed"]), 1)
        if detail.get("findings") is not None:
            metadata["cached_findings"] = detail.get("findings")
        if detail.get("reason"):
            metadata["reason"] = detail.get("reason")
        if detail.get("error"):
            metadata["reason"] = detail.get("error")
        _publish(job, event_type, stage=None, status=status,
                 metadata=metadata)


def _watchdog_fire(job_id: str) -> None:
    """The scan-cap watchdog: kill the job's running tools, now.

    Fires even in the middle of a long stage — that is the point.
    The handle's cancel kills the tool process groups, so the
    scanner's ToolCancelled path turns this into a scan_timeout
    failure naming the stage recorded here. A job that already
    finished is left alone.
    """
    job = JOBS.get(job_id)
    if job is None or job["status"] not in ("queued", "running",
                                            "cancelling"):
        return
    job["watchdog_stage"] = job["stage"]
    job["handle"].cancel("timeout")
    _persist_job(job)


# ------------------------------------------------------------ scan worker

def _run_scan(job_id: str) -> None:
    """Worker-thread body: run scanner.scan and record the outcome."""
    job = JOBS[job_id]
    job["status"] = "running"
    job["stage_started_mono"] = time.monotonic()
    _persist_job(job)
    started_mono = job["started_mono"]
    handle = job["handle"]

    # The watchdog is the real cap: a Timer that fires at
    # SCAN_TIMEOUT_SECONDS even while the scan sits inside one tool
    # call, and kills the running tool subprocesses. The
    # stage-boundary check in progress() below is the second line
    # of defence (it also covers a scan stuck before the tools, e.g.
    # in source preparation).
    watchdog = threading.Timer(SCAN_TIMEOUT_SECONDS, _watchdog_fire,
                               args=(job_id,))
    watchdog.daemon = True
    job["watchdog"] = watchdog
    watchdog.start()

    # Called by scanner callbacks. Inputs: stage, index, files, findings. Returns None. Raises
    # TimeoutError.
    def progress(stage: str, index: int, files: int, findings: int) -> None:
        # Wall-clock cap, enforced at stage boundaries. The "Done"
        # stage is exempt: a scan that finished within the cap must
        # not fail on its last report.
        if stage != "Done" and (
                time.monotonic() - started_mono > SCAN_TIMEOUT_SECONDS):
            raise TimeoutError(
                f"Scan ran longer than {SCAN_TIMEOUT_SECONDS // 60} minutes"
                " and was stopped.")
        if stage != job["stage"]:
            job["stage_started_mono"] = time.monotonic()
        job["stage"] = stage
        job["stage_index"] = index
        job["files_scanned"] = files
        job["findings_so_far"] = findings
        # 3D backend: map the scanner stage to 3D stage transitions
        # (stage_started / stage_completed with real durations).
        _transition_3d_stage(job, stage, files, findings)
        _persist_job(job)

    # Called by scanner callbacks. Returns bool.
    def should_cancel() -> bool:
        return job["cancel_requested"]

    # Called by scanner callbacks. Inputs: scan_id. Returns None.
    def on_scan_id(scan_id: int) -> None:
        # The scan row exists now, so the partial-findings endpoint
        # can serve findings-so-far while the scan is still running
        # (Phase 12 progressive results) — the scan_id used to be
        # known only after scanner.scan returned.
        job["scan_id"] = scan_id
        _events_for(job).set_scan_id(scan_id)
        # 3D backend: the scan lifecycle starts when its row exists.
        _publish(job, "scan_started", status="running",
                 metadata={"source": job["source_for_scan"],
                           "mode": job.get("mode") or "standard"})
        _persist_job(job)

    # Called by scanner callbacks. Inputs: tool, event, detail. Returns None.
    def on_tool_event(tool: str, event: str, detail: dict) -> None:
        _record_tool_event(job, tool, event, detail)
        _persist_job(job)

    # Called by scanner callbacks. Inputs: event_type, payload. Returns None.
    def on_event(event_type: str, payload: dict) -> None:
        # 3D backend: the scanner's event hook — file discoveries,
        # per-file stage completions and finding detections, published
        # as the work actually happens. A payload may carry
        # auto_flush=False (finding detections, fired inside the
        # FindingWriter's flush transaction): those buffer only and
        # flush with the next safe publish or at scan end.
        _publish(job, event_type, file_id=payload.get("file_id"),
                 file_path=payload.get("file_path"),
                 language=payload.get("language"),
                 stage=payload.get("stage"),
                 status=payload.get("status"),
                 metadata=payload.get("metadata") or {},
                 auto_flush=payload.pop("auto_flush", True))

    try:
        result = scanner.scan(
            job["source_for_scan"], db_path=str(db_path()),
            work_root=Path(job["work_root"]),
            progress_callback=progress, should_cancel=should_cancel,
            on_tool_event=on_tool_event, tool_handle=handle,
            mode=job.get("mode") or "standard", on_scan_id=on_scan_id,
            on_event=on_event,
        )
    except scanner.ScanCancelled:
        # 3D backend: the cancelled scan keeps its event log and its
        # stage/file state (completed work stays visible); the current
        # stage is marked failed-with-reason-cancelled and later
        # stages stay waiting. (Partial *finding rows* are discarded
        # by FindingWriter.discard — pre-existing tested behaviour;
        # the finding_detected events are the preserved record.)
        _fail_current_3d_stage(job, "cancelled")
        _publish(job, "scan_cancelled", status="cancelled",
                 metadata={"reason": "cancelled by the user"})
        _finish_job(job, "cancelled", error={
            "error": "cancelled",
            "detail": "The scan was cancelled.",
            "what_to_do": "Start a new scan if you still want this "
                          "project checked.",
        })
        return
    except TimeoutError as exc:
        # The stage the watchdog recorded (or the current stage for
        # a stage-boundary timeout) — the user sees where it died,
        # not just that it timed out.
        stage = job.get("watchdog_stage") or job["stage"]
        _fail_current_3d_stage(job, "scan_timeout")
        _publish(job, "scan_failed", status="failed",
                 metadata={"error": "scan_timeout", "stage": stage})
        _finish_job(job, "failed", error={
            "error": "scan_timeout",
            "detail": f"Scan ran longer than "
                      f"{_timeout_text(SCAN_TIMEOUT_SECONDS)} and was "
                      f"stopped (stage: {stage}).",
            "what_to_do": "Try a smaller project, or split this project "
                          "into parts and scan them separately.",
        })
        return
    except Exception as exc:  # scanner.scan is not expected to raise
        logger.exception("scan %s failed unexpectedly", job_id)
        _mark_latest_running_scan_failed(job["source_for_scan"])
        _fail_current_3d_stage(job, f"{type(exc).__name__}: {exc}")
        _publish(job, "scan_failed", status="failed",
                 metadata={"error": "scan_failed", "detail": str(exc)})
        _finish_job(job, "failed", error={
            "error": "scan_failed",
            "detail": f"The scan stopped unexpectedly: {exc}",
            "what_to_do": "Try the scan again. If it keeps failing, try "
                          "a smaller project.",
        })
        return
    finally:
        _SCAN_SEMAPHORE.release()

    job["scan_id"] = result.get("scan_id")
    job["performance_path"] = result.get("performance_path")
    job["cache"] = result.get("cache")
    job["files_scanned"] = result.get("files_scanned", 0)
    job["files_total"] = result.get("files_total", 0)
    job["findings_so_far"] = len(result.get("findings") or [])
    warnings = list(result.get("warnings") or [])
    job["warnings"] = warnings
    prep_failed = [w for w in warnings
                   if w.startswith("source preparation failed")]
    if prep_failed:
        # scanner.scan returns (not raises) when the source cannot be
        # prepared — a bad URL, an unreachable repo, a broken ZIP.
        # That is a visible failed job, never a silent empty result.
        detail = prep_failed[0][len("source preparation failed: "):].strip()
        _fail_current_3d_stage(job, "source_failed")
        _publish(job, "scan_failed", status="failed",
                 metadata={"error": "source_failed", "detail": detail})
        _finish_job(job, "failed", error={
            "error": "source_failed",
            "detail": detail or prep_failed[0],
            "what_to_do": "Check the repository URL or ZIP file and try "
                          "again. For a GitHub URL, make sure the "
                          "repository exists and is public.",
        })
        return
    # 3D backend: the scan completed — publish the terminal event and
    # reconcile the per-file finding counts (a warm-reuse scan emits
    # no finding events, so its counts come from the stored rows).
    # Flush the event buffer FIRST: buffered file-stage events would
    # otherwise land after the reconcile and regress file statuses
    # back to "processing".
    _events_for(job).flush()
    _publish(job, "scan_completed", status="completed",
             metadata={"files_scanned": job["files_scanned"],
                       "files_total": job["files_total"],
                       "findings": job["findings_so_far"],
                       "warm_reuse": bool(
                           (job.get("cache") or {}).get("warm_reuse"))})
    if job.get("scan_id") is not None:
        _reconcile_file_findings(job["job_id"], job["scan_id"])
    _finish_job(job, "done")


# Called by create_scan, create_sample_scan. Inputs: display_source, source_type, source_for_scan,
# job_id, job_dir, mode. Returns JSONResponse. Removes staged data.
def _launch_scan(display_source: str, source_type: str,
                 source_for_scan: str, job_id: str,
                 job_dir: Path, mode: str = "standard") -> JSONResponse:
    """Create the job and submit it, or 429 when 2 scans run already.

    The caller has already prepared the source (saved upload / zipped
    sample) under job_dir; on 429 the job dir is removed again.
    """
    _ensure_recovered()
    if not _SCAN_SEMAPHORE.acquire(blocking=False):
        shutil.rmtree(job_dir, ignore_errors=True)
        return _err(
            "scan_busy",
            "Two scans are already running.",
            "Wait for one to finish, then try again.",
            429,
        )
    job = _new_job(job_id, job_dir, display_source, source_type,
                   source_for_scan, mode=mode)
    with _JOBS_LOCK:
        JOBS[job_id] = job
    _persist_job(job)
    _EXECUTOR.submit(_run_scan, job_id)
    return JSONResponse(
        status_code=202,
        content={"job_id": job_id, "status": "queued",
                 "source": display_source, "mode": mode},
    )


# Reserve an isolated workspace before accepting a project upload.
# Called by create_scan, create_sample_scan. Returns tuple[str, Path].
def _new_job_dir() -> tuple[str, Path]:
    job_id = str(uuid.uuid4())
    job_dir = DATA_DIR / "jobs" / job_id
    job_dir.mkdir(parents=True, exist_ok=True)
    return job_id, job_dir


# ------------------------------------------------------------ input checks

# Called by create_scan. Inputs: zip_path. Returns bool.
def _zip_has_scannable_files(zip_path: Path) -> bool:
    """True if the ZIP holds at least one file the rules would look at."""
    try:
        with zipfile.ZipFile(zip_path) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                parts = Path(info.filename).parts
                if any(part in EXCLUDE_DIRS for part in parts):
                    continue
                name = Path(info.filename).name
                if (Path(info.filename).suffix.lower() in _SCANNABLE_SUFFIXES
                        or name in MANIFEST_FILES):
                    return True
    except zipfile.BadZipFile:
        return False
    return False


# Called by create_sample_scan. Inputs: src_dir, zip_path. Returns None.
def _zip_directory(src_dir: Path, zip_path: Path) -> None:
    """Zip a directory (files at the root, no wrapper folder)."""
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(src_dir.rglob("*")):
            if path.is_file():
                zf.write(path, path.relative_to(src_dir).as_posix())


# --------------------------------------------------------------- endpoints

# Validate the sample name and optional mode received from the React sample buttons.
# Fields: sample, mode.
class SampleRequest(BaseModel):
    sample: str
    mode: str = "standard"


# Decode the selected finding index from the browser request body.
# Fields: finding.
class ApplyRequest(BaseModel):
    finding: int


# Called by create_scan, create_sample_scan. Inputs: raw. Returns tuple[str, JSONResponse | None].
def _parse_mode(raw) -> tuple[str, JSONResponse | None]:
    """Validate a requested scan mode (Phase 12).

    Returns (mode, None) on success, or ("standard", error response)
    when the mode is unknown — the scan never starts in that case.
    """
    if raw is None or raw == "":
        return "standard", None
    try:
        return modes.validate_mode(raw), None
    except ValueError as exc:
        return "standard", _err(
            "invalid_mode",
            str(exc),
            "Use one of: " + ", ".join(modes.SCAN_MODES) + ".",
            400,
        )


# Answer the browser readiness probe without launching a scan.
# Called by FastAPI. Returns mapping.
@app.get("/api/health")
async def health():
    return {"status": "ok"}


# Read saved scan summaries for the history endpoint.
# Called by FastAPI. Returns list_scans result.
@app.get("/api/scans")
async def list_scans():
    _ensure_recovered()
    conn = _open_conn()
    try:
        return store.list_scans(conn)
    finally:
        conn.close()


# Called by FastAPI. Inputs: request. Removes staged data.
@app.post("/api/scans", status_code=202)
async def create_scan(request: Request):
    """Start a scan from a GitHub URL (JSON) or a ZIP upload (multipart).

    Unreachable repos are NOT rejected here: the job starts and fails
    visibly via the status endpoint with the clone error as its reason.
    """
    content_type = request.headers.get("content-type", "")
    job_id, job_dir = _new_job_dir()
    try:
        if content_type.startswith(("multipart/form-data",
                                    "application/x-www-form-urlencoded")):
            form = await request.form()
            mode, mode_error = _parse_mode(form.get("mode"))
            if mode_error is not None:
                return mode_error
            if "file" not in form:
                return _err(
                    "missing_file",
                    "No file was uploaded.",
                    "Attach a .zip file of the project in the 'file' field "
                    "and try again.",
                    400,
                )
            upload = form["file"]
            filename = getattr(upload, "filename", "") or ""
            if not filename.lower().endswith(".zip"):
                return _err(
                    "not_a_zip",
                    f"'{filename}' is not a .zip file.",
                    "Upload the project as a .zip file.",
                    400,
                )
            dest = job_dir / "upload.zip"
            size = 0
            cap = MAX_ZIP_MB * 1024 * 1024
            with open(dest, "wb") as out:
                while True:
                    chunk = await upload.read(1024 * 1024)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > cap:
                        out.close()
                        dest.unlink(missing_ok=True)
                        return _err(
                            "zip_too_large",
                            f"The ZIP is larger than the {MAX_ZIP_MB} MB limit.",
                            "Upload a smaller ZIP, or scan the GitHub "
                            "repository instead.",
                            400,
                        )
                    out.write(chunk)
            with open(dest, "rb") as fh:
                if fh.read(4) not in _ZIP_MAGIC:
                    return _err(
                        "not_a_zip",
                        "The uploaded file is not a ZIP file.",
                        "Upload a real .zip file of the project.",
                        400,
                    )
            try:
                with zipfile.ZipFile(dest) as zf:
                    entries = zf.infolist()
            except zipfile.BadZipFile:
                return _err(
                    "not_a_zip",
                    "The uploaded file is not a valid ZIP file.",
                    "Upload a real .zip file of the project.",
                    400,
                )
            if not entries:
                return _err(
                    "empty_zip",
                    "The ZIP file is empty.",
                    "Upload a ZIP that contains the project files.",
                    400,
                )
            if not _zip_has_scannable_files(dest):
                return _err(
                    "no_scannable_files",
                    "The ZIP has no files CodeScope can scan "
                    "(no source files or dependency manifests).",
                    "Upload a ZIP of the project source code, not a "
                    "built artifact or an empty folder.",
                    400,
                )
            return _launch_scan(filename, "zip", str(dest), job_id, job_dir,
                                mode=mode)

        # JSON body (also the fallback when no content type is given).
        try:
            body = await request.json()
        except (json.JSONDecodeError, ValueError):
            return _err(
                "invalid_json",
                "The request body is not valid JSON.",
                "Send {\"source\": \"https://github.com/owner/repo\"} "
                "as JSON, or upload a .zip file.",
                400,
            )
        if not isinstance(body, dict) or "source" not in body:
            return _err(
                "missing_source",
                "No scan source was given.",
                "Send {\"source\": \"https://github.com/owner/repo\"} "
                "as JSON, or upload a .zip file.",
                400,
            )
        mode, mode_error = _parse_mode(body.get("mode"))
        if mode_error is not None:
            return mode_error
        source = body["source"]
        if not isinstance(source, str) or not _GITHUB_URL_RE.match(source.strip()):
            return _err(
                "invalid_url",
                f"'{source}' is not a GitHub repository URL.",
                "Use a URL like https://github.com/owner/repo "
                "(an optional trailing .git or / is fine).",
                400,
            )
        source = source.strip()
        return _launch_scan(source, "github", source, job_id, job_dir,
                            mode=mode)
    finally:
        # A validation failure above returns before the job is launched;
        # drop the job dir again (a launched job owns its dir).
        if job_id not in JOBS:
            shutil.rmtree(job_dir, ignore_errors=True)


# Called by FastAPI. Inputs: payload. Removes staged data.
# FastAPI decodes the JSON object into SampleRequest. The client retains only the job identifier
# and polls independent responses.
@app.post("/api/scans/sample", status_code=202)
async def create_sample_scan(payload: SampleRequest):
    """Start a scan of one bundled sample project."""
    if payload.sample not in SAMPLE_NAMES:
        return _err(
            "invalid_sample",
            f"Unknown sample '{payload.sample}'.",
            "Use one of: " + ", ".join(SAMPLE_NAMES) + ".",
            400,
        )
    mode, mode_error = _parse_mode(payload.mode)
    if mode_error is not None:
        return mode_error
    job_id, job_dir = _new_job_dir()
    try:
        zip_path = job_dir / "sample.zip"
        _zip_directory(SAMPLES_DIR / payload.sample, zip_path)
        # Zip the sample first so an approved fix changes only the disposable working copy.
        return _launch_scan(payload.sample, "sample", str(zip_path),
                            job_id, job_dir, mode=mode)
    finally:
        if job_id not in JOBS:
            shutil.rmtree(job_dir, ignore_errors=True)


# Resolve the job identifier into the progress payload polled by App.
# Called by FastAPI. Inputs: job_id.
@app.get("/api/scans/{job_id}")
async def get_job_status(job_id: str):
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    return _job_status(job)


# Called by FastAPI. Inputs: job_id, limit, offset.
@app.get("/api/scans/{job_id}/findings")
async def get_partial_findings(job_id: str, limit: int = 100,
                               offset: int = 0):
    """Findings so far for a scan — including while it is running.

    Progressive results (Phase 12): the scanner streams findings
    into SQLite in batches during the scan (FindingWriter), so this
    endpoint reads the rows committed so far instead of waiting for
    the scan to finish. ``total_so_far`` and ``by_severity`` grow as
    the scan progresses; ``complete`` is True only once the job is
    done. A warm-reuse scan follows the ``reused_from_scan_id``
    pointer, like the results endpoint. The read is a short indexed
    query on a separate connection (WAL mode), so polling it never
    blocks the scan. ``limit`` is clamped to 1–500 (default 100).
    """
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    scan_id = job.get("scan_id")
    if scan_id is None:
        return _err(
            "job_not_started",
            "This scan has not started yet, so it has no findings.",
            "Wait a moment and ask again.",
            409,
        )
    limit = max(1, min(int(limit), 500))
    offset = max(0, int(offset))
    conn = _open_conn()
    try:
        summary = store.get_scan_summary(conn, scan_id)
        if summary is None:
            return _err(
                "scan_not_found",
                f"Scan {scan_id} is not in the store.",
                "Start a new scan.",
                404,
            )
        read_scan_id = (summary.get("reused_from_scan_id")
                        or scan_id)
        total = store.count_scan_findings(conn, read_scan_id)
        by_severity = store.count_scan_findings_by_severity(
            conn, read_scan_id)
    finally:
        conn.close()
    page = store.load_findings_page(db_path(), read_scan_id, limit, offset)
    complete = job["status"] == "done"
    return {
        "job_id": job_id,
        "scan_id": scan_id,
        "status": job["status"],
        "complete": complete,
        "total_so_far": total,
        "by_severity": by_severity,
        "findings": [
            {"index": offset + i, **f.to_dict()}
            for i, f in enumerate(page)
        ],
        "limit": limit,
        "offset": offset,
    }


# Called by _build_results. Inputs: scan_id. Returns dict | None.
def _load_performance(scan_id: int) -> dict | None:
    """The profiler report for a scan (perf-scan-<id>.json), if it exists.

    Phase 14: the results endpoint carries the per-stage timings,
    cache counts and peak RSS the profiler already recorded, so the
    UI's Performance panel needs no new backend work. A missing
    report (e.g. a scan from before the profiler) is None, not an
    error.
    """
    path = DATA_DIR / f"perf-scan-{scan_id}.json"
    try:
        with open(path, encoding="utf-8") as fh:
            report = json.load(fh)
        return report if isinstance(report, dict) else None
    except (OSError, ValueError):
        return None


# Called by get_job_results, export_job_results. Inputs: job, job_id. Returns dict | JSONResponse.
def _build_results(job: dict, job_id: str) -> dict | JSONResponse:
    """The results dict for a finished job, or a structured error.

    Shared by the results endpoint and the export endpoint, so an
    exported file always agrees with what the Results screen shows.
    """
    scan_id = job["scan_id"]
    conn = _open_conn()
    try:
        record = store.get_scan(conn, scan_id)
    finally:
        conn.close()
    if record is None:
        return _err(
            "scan_not_found",
            f"Scan {scan_id} is not in the store.",
            "Start a new scan.",
            404,
        )
    findings = record["findings"]
    by_severity = {sev: 0 for sev in _SEVERITIES}
    by_category: Counter = Counter()
    by_tool: Counter = Counter()
    by_rule: Counter = Counter()
    for f in findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
        by_category[f["category"]] += 1
        by_tool[f["tool"]] += 1
        by_rule[f["rule_id"]] += 1
    try:
        start = datetime.fromisoformat(record["started_at"])
        end = datetime.fromisoformat(record["finished_at"])
        duration = round((end - start).total_seconds(), 1)
    except (TypeError, ValueError):
        duration = job.get("duration_seconds")
    return {
        "job_id": job_id,
        "scan_id": scan_id,
        "source": job["source"],
        "source_type": job["source_type"],
        # Phase 12: which mode produced these results and what it
        # skipped (the record is authoritative; the job dict agrees).
        "mode": record.get("mode") or job.get("mode") or "standard",
        "skipped_checks": list(
            record.get("skipped_checks") or job.get("skipped_checks") or []),
        "full_audit": (record.get("mode") or job.get("mode")
                       or "standard") != "quick",
        "files_scanned": record["files_scanned"],
        "files_total": record["files_total"],
        "files_with_findings": len({f["file"] for f in findings if f["file"]}),
        "duration_seconds": duration,
        "totals": {"total": len(findings)},
        "by_severity": by_severity,
        "by_category": dict(by_category),
        "by_tool": dict(by_tool),
        "by_rule": dict(by_rule),
        "warnings": list(job["warnings"]),
        # Phase 14: the cache summary (hit rate, analyzed vs reused)
        # and the profiler report (per-stage timings, peak RSS) for
        # the Performance panel. Both are additive fields.
        "cache": job.get("cache"),
        "performance": _load_performance(scan_id),
        "findings": [
            {"index": i, **f} for i, f in enumerate(findings)
        ],
    }


# Return the completed report or a structured response explaining why it is unavailable.
# Called by FastAPI. Inputs: job_id.
@app.get("/api/scans/{job_id}/results")
async def get_job_results(job_id: str):
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    if job["status"] != "done":
        return _err(
            "job_not_finished",
            f"This scan is {job['status']}, so it has no results yet.",
            "Wait until the scan finishes, then ask for the results again.",
            409,
        )
    return _build_results(job, job_id)


# Called by FastAPI. Inputs: job_id, format, severity, tool, rule, search.
@app.get("/api/scans/{job_id}/export")
async def export_job_results(job_id: str, format: str = "pdf",
                             severity: str | None = None,
                             tool: str | None = None,
                             rule: str | None = None,
                             search: str | None = None):
    """Download a finished scan's results as a file.

    ``format`` is json | csv | markdown | pdf (default pdf — the
    printable report). The optional severity/tool/rule/search
    parameters are the Results screen's filters: when any is given,
    the export holds only the matching findings and says so in the
    file (and in the filename for CSV, which has no header section).
    Only finished scans can be exported; anything else gets the same
    structured error the results endpoint returns.
    """
    from . import exporter as exporter_mod

    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    if job["status"] != "done":
        return _err(
            "job_not_finished",
            f"This scan is {job['status']}, so it has no results to "
            "export yet.",
            "Wait until the scan finishes, then export again.",
            409,
        )
    fmt = (format or "").lower()
    if fmt not in exporter_mod.EXPORT_FORMATS:
        return _err(
            "invalid_format",
            f"Unknown export format {format!r}.",
            "Use one of: " + ", ".join(exporter_mod.EXPORT_FORMATS) + ".",
            400,
        )
    try:
        severities = exporter_mod.parse_severity_filter(severity)
    except ValueError as exc:
        return _err("invalid_filter", str(exc),
                    "Use one of: " + ", ".join(_SEVERITIES) + ".", 400)
    results = _build_results(job, job_id)
    if isinstance(results, JSONResponse):
        return results
    try:
        content, media_type, filename = exporter_mod.build_export(
            results, fmt, severities, tool, rule, search)
    except ImportError as exc:
        return _err("export_unavailable", str(exc),
                    "Install the missing library and try again.", 500)
    return Response(
        content=content, media_type=media_type,
        headers={"Content-Disposition":
                 f'attachment; filename="{filename}"'},
    )


# Called by apply_finding, apply_approved_fix. Inputs: job, index. Returns tuple.
def _apply_finding_to_work(job: dict, index: int):
    """Apply one finding's safe fix to the job's working copy.

    Shared by ``POST .../apply`` and the 3D fix workflow (which adds
    approval + verification around the same call). Returns
    ``(applied, reason, preview, error_response)``: ``error_response``
    is a JSONResponse only when the apply cannot even be attempted
    (unknown scan / bad index / no working copy); otherwise
    ``applied`` / ``reason`` describe the attempt and ``preview`` is
    the fix preview (or None).
    """
    conn = _open_conn()
    try:
        record = store.get_scan(conn, job["scan_id"])
    finally:
        conn.close()
    if record is None:
        return False, "", None, _err(
            "scan_not_found",
            f"Scan {job['scan_id']} is not in the store.",
            "Start a new scan.",
            404,
        )
    findings = record["findings"]
    if index < 0 or index >= len(findings):
        return False, "", None, _err(
            "finding_not_found",
            f"Finding {index} is out of range: this scan has "
            f"{len(findings)} findings (0-{len(findings) - 1}).",
            "Pick a finding number from the results list.",
            404,
        )
    work = _working_copy(job)
    if work is None:
        return False, "", None, _err(
            "no_working_copy",
            "The working copy for this scan is not available.",
            "Start a new scan, then apply the fix.",
            409,
        )
    finding = Finding.from_dict(findings[index])
    if not finding.safe_fix:
        return False, (
            "This finding has no safe automatic fix. Follow the "
            "suggestion by hand."), None, None
    preview = fixer.preview_fix(work, finding)
    ok = fixer.apply_safe_fix(work, finding)
    reason = ("Fix applied to the working copy."
              if ok else
              "The safe fix could not be applied automatically. Fix it by "
              "hand following the suggestion.")
    return ok, reason, preview or None, None


# Called by FastAPI. Inputs: job_id, payload.
@app.post("/api/scans/{job_id}/apply")
async def apply_finding(job_id: str, payload: ApplyRequest):
    """Apply one safe fix to the job's working copy."""
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    if job["status"] != "done":
        return _err(
            "job_not_finished",
            f"This scan is {job['status']}, so no fix can be applied yet.",
            "Wait until the scan finishes, then apply the fix.",
            409,
        )
    applied, reason, preview, error_response = _apply_finding_to_work(
        job, payload.finding)
    if error_response is not None:
        return error_response
    response = {"applied": applied, "finding": payload.finding,
                "reason": reason}
    if preview:
        response["preview"] = preview
    return response


# Called by FastAPI. Inputs: job_id.
@app.post("/api/scans/{job_id}/rescan")
async def rescan_job(job_id: str):
    """Re-scan the working copy incrementally and compare with the previous scan.

    The working copy is scanned directly (Phase 11 — no ZIP
    round-trip, so the project identity and cache entries survive),
    changed files are re-analysed, unchanged files reuse their
    cached records, and cross-file rules + tools re-run project-wide.

    The blocking re-scan runs in a worker thread (asyncio.to_thread),
    so this endpoint never blocks the event loop — health checks and
    other jobs stay responsive while a re-scan runs.
    """
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    if job["status"] != "done":
        return _err(
            "job_not_finished",
            f"This scan is {job['status']}, so it cannot be re-scanned yet.",
            "Wait until the scan finishes, then re-scan.",
            409,
        )
    work = _working_copy(job)
    if work is None:
        return _err(
            "no_working_copy",
            "The working copy for this scan is not available.",
            "Start a new scan, then re-scan.",
            409,
        )
    before_scan_id = job["scan_id"]
    # 3D backend: the rescan's events flow to the job's event log
    # (same job, new scan id), so a verification second pass — or a
    # plain re-scan — is visible in the activity feed and the state
    # snapshot rebuilds from it.
    manager = _events_for(job)

    # Associate scan id updates with the new pass so clients can follow the same job.
    # Called by scanner callbacks. Inputs: scan_id. Returns None.
    def _rescan_on_scan_id(scan_id: int) -> None:
        manager.set_scan_id(scan_id)
        _publish(job, "scan_started", status="running",
                 metadata={"rescan": True, "before_scan_id": before_scan_id,
                           "mode": job.get("mode") or "standard"})

    # Associate event updates with the new pass so clients can follow the same job.
    # Called by scanner callbacks. Inputs: event_type, payload. Returns None.
    def _rescan_on_event(event_type: str, payload: dict) -> None:
        _publish(job, event_type, file_id=payload.get("file_id"),
                 file_path=payload.get("file_path"),
                 language=payload.get("language"),
                 stage=payload.get("stage"),
                 status=payload.get("status"),
                 metadata=payload.get("metadata") or {},
                 auto_flush=payload.pop("auto_flush", True))

    try:
        result = await asyncio.to_thread(
            scanner.rescan, str(db_path()), before_scan_id, work,
            mode=job.get("mode") or "standard",
            on_event=_rescan_on_event, on_scan_id=_rescan_on_scan_id)
    except ValueError as exc:
        return _err(
            "rescan_failed",
            f"The re-scan could not start: {exc}",
            "Try the re-scan again.",
            500,
        )
    if any(str(w).startswith("source preparation failed")
           for w in (result.get("warnings") or [])):
        return _err(
            "rescan_failed",
            "The re-scan could not prepare the working copy.",
            "Try the re-scan again.",
            500,
        )
    after_scan_id = result.get("scan_id")
    comparison = result["comparison"]
    # The job now points at the re-scan, so a second apply/rescan
    # still works against the same working copy.
    job["scan_id"] = after_scan_id
    job["files_scanned"] = result.get("files_scanned", 0)
    job["files_total"] = result.get("files_total", 0)
    job["findings_so_far"] = len(result.get("findings") or [])
    job["warnings"] = list(result.get("warnings") or [])
    job["cache"] = result.get("cache")
    job["_semantic_cache"] = None
    _persist_job(job)
    # 3D backend: flush the rescan's events first (see _run_scan —
    # buffered file events would otherwise regress the reconcile),
    # then publish the rescan's completion and reconcile per-file
    # finding counts against the new scan.
    manager.flush()
    _publish(job, "scan_completed", status="completed",
             metadata={"rescan": True, "before_scan_id": before_scan_id,
                       "files_scanned": job["files_scanned"],
                       "findings": job["findings_so_far"]})
    manager.flush()
    _reconcile_file_findings(job["job_id"], after_scan_id)
    return {
        "before_scan_id": before_scan_id,
        "after_scan_id": after_scan_id,
        "mode": result.get("mode") or job.get("mode") or "standard",
        "resolved": comparison["resolved"],
        "remaining": comparison["remaining"],
        "resolved_findings": comparison["resolved_findings"],
        "remaining_findings": comparison["remaining_findings"],
        "cache": result.get("cache"),
    }


# Signal the running job and its child tools to stop, preserving a terminal status for polling.
# Called by FastAPI. Inputs: job_id.
@app.post("/api/scans/{job_id}/cancel")
async def cancel_job(job_id: str):
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    if job["status"] in ("done", "failed", "cancelled"):
        return _err(
            "already_finished",
            f"This scan already {job['status']}.",
            "Start a new scan if you want to check this project again.",
            409,
        )
    if job["status"] == "cancelling":
        return _job_status(job)
    job["cancel_requested"] = True
    job["status"] = "cancelling"
    # Real cancellation: kill the running tool subprocesses at once
    # (process-group SIGTERM through the handle) instead of waiting
    # for the current tool call to finish. The scan thread sees the
    # cancelled handle / the cancel flag and aborts promptly.
    job["handle"].cancel("cancelled")
    _persist_job(job)
    return _job_status(job)


# ------------------------------------------------------- 3D backend (v4)

# Called by FastAPI. Inputs: job_id, after, last_event_id, limit.
@app.get("/api/scans/{job_id}/events")
async def get_job_events(job_id: str, after: int = 0,
                         last_event_id: int | None = None,
                         limit: int = 200):
    """Cursor event stream for a job (3D backend).

    Connection choice: cursor-based polling, not SSE/WebSocket (see
    DESIGN.md — the API is already poll-based, the server runs scans
    in a thread pool with no streaming plumbing, and a cursor replay
    gives refresh recovery for free). Poll with ``after`` (or its
    alias ``last_event_id``) = the ``last_event_id`` of the previous
    response; ``after=0`` replays the whole log. Returns
    ``{job_id, scan_id, status, events, last_event_id, has_more}``.
    Events are the stored rows (see events.EVENT_TYPES); ``seq`` is
    the per-job monotonic cursor and ``last_event_id`` is the newest
    seq. ``limit`` is clamped to 1–500 (default 200).
    """
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    cursor = last_event_id if last_event_id is not None else after
    cursor = max(0, int(cursor))
    limit = max(1, min(int(limit), 500))
    manager = job.get("events")
    if manager is not None:
        events = manager.replay(cursor, limit)
        last_seq = manager.last_seq()
    else:
        conn = _open_conn()
        try:
            events = store.list_events(conn, job_id, cursor, limit)
            last_seq = store.max_event_seq(conn, job_id)
        finally:
            conn.close()
    return {
        "job_id": job_id,
        "scan_id": job.get("scan_id"),
        "status": job["status"],
        "events": events,
        "last_event_id": last_seq,
        "has_more": len(events) == limit,
    }


# Called by get_file_details, _fallback_inventory. Inputs: job, file_id. Returns dict | None.
def _fallback_file_row(job: dict, file_id: str) -> dict | None:
    """A file row built from the working copy (pre-v4 jobs).

    Jobs that ran before the event system have no scan_files rows;
    the file still exists in the working copy, so its details come
    from there plus a findings count from the store. None when the
    file is not in the working copy.
    """
    work = _working_copy(job)
    if work is None:
        return None
    target = _resolve_work_file(work, file_id)
    if target is None or not target.is_file():
        return None
    try:
        size = target.stat().st_size
    except OSError:
        size = None
    language = SOURCE_EXTENSIONS.get(target.suffix.lower())
    count = 0
    scan_id = job.get("scan_id")
    if scan_id is not None:
        try:
            conn = _open_conn()
            try:
                summary = store.get_scan_summary(conn, scan_id)
                read_scan_id = (summary.get("reused_from_scan_id")
                                or scan_id if summary is not None
                                else scan_id)
                row = conn.execute(
                    "SELECT COUNT(*) FROM findings WHERE scan_id = ?"
                    " AND file = ?", (read_scan_id, file_id)).fetchone()
                count = int(row[0]) if row else 0
            finally:
                conn.close()
        except Exception as exc:  # noqa: BLE001 - best-effort
            logger.warning("could not count findings for %s: %s",
                           file_id, exc)
    return {
        "file_id": file_id, "file_path": file_id, "language": language,
        "size": size, "cache_state": None,
        "status": ("completed" if job["status"] == "done"
                   else "processing"),
        "stage_status": {}, "findings_count": count,
        "duration_seconds": None, "error": None,
    }


# Called by get_job_state. Inputs: job. Returns list[dict].
def _fallback_inventory(job: dict) -> list[dict]:
    """The file inventory from the working copy (pre-v4 jobs)."""
    work = _working_copy(job)
    if work is None:
        return []
    try:
        rels = [p.as_posix() for p in scanner._discover_files(work)]
    except Exception as exc:  # noqa: BLE001 - best-effort
        logger.warning("could not discover files for job %s: %s",
                       job.get("job_id"), exc)
        return []
    counts: dict[str, int] = {}
    scan_id = job.get("scan_id")
    if scan_id is not None:
        try:
            conn = _open_conn()
            try:
                summary = store.get_scan_summary(conn, scan_id)
                read_scan_id = (summary.get("reused_from_scan_id")
                                or scan_id if summary is not None
                                else scan_id)
                for file, n in conn.execute(
                        "SELECT file, COUNT(*) FROM findings"
                        " WHERE scan_id = ? GROUP BY file",
                        (read_scan_id,)).fetchall():
                    counts[file] = int(n)
            finally:
                conn.close()
        except Exception as exc:  # noqa: BLE001 - best-effort
            logger.warning("could not count findings for job %s: %s",
                           job.get("job_id"), exc)
    rows = []
    for rel in rels:
        row = _fallback_file_row(job, rel)
        if row is not None:
            row["findings_count"] = counts.get(rel, 0)
            rows.append(row)
    return rows


# Called by FastAPI. Inputs: job_id.
@app.get("/api/scans/{job_id}/state")
async def get_job_state(job_id: str):
    """Full scan state snapshot for refresh recovery (3D backend).

    Everything the 3D view needs to rebuild its scene without
    re-running the scan: the job, the weighted progress, the file
    inventory (per-stage statuses + cache states), tool statuses,
    finding counts and the fix records. All of it is read from
    SQLite, so it survives a browser refresh AND a server restart
    (a restarted job comes back as failed with ``server_restarted``,
    with its state intact). Jobs that ran before the event system
    get a synthesised snapshot (job-derived stages + working-copy
    inventory) instead of an empty one.
    """
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    manager = job.get("events")
    if manager is not None:
        manager.flush()
    conn = _open_conn()
    try:
        stages = store.get_stages(conn, job_id)
        tools = store.get_tools(conn, job_id)
        files = store.get_files(conn, job_id)
        fixes = store.list_fix_records(conn, job_id)
        scan_id = job.get("scan_id")
        summary = (store.get_scan_summary(conn, scan_id)
                   if scan_id is not None else None)
        by_severity: dict = {}
        by_category: dict = {}
        total_findings = 0
        files_with_findings = 0
        if scan_id is not None and summary is not None:
            read_scan_id = (summary.get("reused_from_scan_id") or scan_id)
            total_findings = store.count_scan_findings(conn, read_scan_id)
            by_severity = store.count_scan_findings_by_severity(
                conn, read_scan_id)
            rows = conn.execute(
                "SELECT category, COUNT(*) FROM findings WHERE scan_id = ?"
                " GROUP BY category", (read_scan_id,)).fetchall()
            by_category = {c: int(n) for c, n in rows}
            files_with_findings = conn.execute(
                "SELECT COUNT(DISTINCT file) FROM findings WHERE scan_id = ?",
                (read_scan_id,)).fetchone()[0]
    finally:
        conn.close()
    if not stages:
        stages = _synthesized_stages(job)
    if not tools:
        tools = [dict(t) for t in (job.get("tools") or [])]
    if not files:
        files = _fallback_inventory(job)
    if files:
        files_completed = sum(
            1 for f in files
            if (f.get("stage_status") or {}).get("ast") == "completed"
            and (f.get("stage_status") or {}).get("semantic")
            == "completed")
        files_total = len(files)
    else:
        files_completed = job.get("files_scanned") or 0
        files_total = job.get("files_total") or 0
    if job.get("finished_mono") is not None:
        elapsed = job.get("duration_seconds")
    else:
        elapsed = round(time.monotonic() - job["started_mono"], 1)
    progress = progress_mod.compute_progress(
        stages, tools, files_total=files_total,
        files_completed=files_completed, elapsed_seconds=elapsed)
    return {
        "job_id": job_id,
        "scan_id": job.get("scan_id"),
        "source": job["source"],
        "source_type": job["source_type"],
        "mode": job.get("mode") or "standard",
        "status": job["status"],
        "stage": job["stage"],
        "started_at": job.get("started_at"),
        "finished_at": job.get("finished_at"),
        "duration_seconds": job.get("duration_seconds"),
        "elapsed_seconds": elapsed,
        "progress": progress,
        "files": files,
        "tools": tools,
        "counts": {
            "total_findings": total_findings,
            "by_severity": by_severity,
            "by_category": by_category,
            "files_with_findings": files_with_findings,
            "files_total": files_total,
            "files_completed": files_completed,
        },
        "cache": job.get("cache"),
        "warnings": list(job.get("warnings") or []),
        "error": job.get("error"),
        "fixes": fixes,
    }


# Called by FastAPI. Inputs: job_id, file_path.
@app.get("/api/scans/{job_id}/files/{file_path:path}/ast")
async def get_file_ast(job_id: str, file_path: str):
    """A file's real AST (3D backend — AST Explorer).

    Parses the file from the working copy (Python ``ast`` or
    Tree-sitter for JS/TS) and returns the nested node tree with node
    types, line numbers, depth and node count. Only files with a real
    parse: other suffixes get 409 ``no_ast``; a file with a syntax
    error returns 200 with ``has_error`` + the error and a null tree
    (JS trees with errors are still returned — Tree-sitter recovers).
    The nested tree is capped at 5,000 nodes / depth 200
    (``truncated: true`` when cut); ``node_count`` / ``max_depth``
    always describe the whole tree. Never executes the file.
    """
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    if parser_mod is None:
        return _err(
            "ast_unavailable",
            "The parser module is not available in this server.",
            "Restart the server and try again.",
            409,
        )
    work = _working_copy(job)
    if work is None:
        return _err(
            "no_working_copy",
            "The working copy for this scan is not available.",
            "Start a new scan, then inspect the file.",
            409,
        )
    target = _resolve_work_file(work, file_path)
    if target is None or not target.is_file():
        return _err(
            "file_not_found",
            f"No file '{file_path}' in this scan.",
            "Check the file path, or start a new scan.",
            404,
        )
    try:
        text = target.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return _err(
            "file_unreadable",
            f"Could not read '{file_path}': {exc}.",
            "Check the file and try again.",
            409,
        )
    language = SOURCE_EXTENSIONS.get(target.suffix.lower())
    try:
        tree, error = parser_mod.parse_file(target, text)
    except RecursionError:
        return _err(
            "ast_too_deep",
            f"'{file_path}' nests too deeply to parse safely.",
            "Inspect a smaller file.",
            409,
        )
    if tree is None and error is None:
        return _err(
            "no_ast",
            f"'{file_path}' has no parser (only Python and "
            "JavaScript / TypeScript files have an AST).",
            "Pick a .py, .js, .jsx, .ts or .tsx file.",
            409,
        )
    if tree is None:
        return {
            "job_id": job_id, "file_path": file_path,
            "language": language, "has_error": True, "error": error,
            "node_count": 0, "max_depth": 0, "truncated": False,
            "tree": None,
        }
    if target.suffix.lower() == ".py":
        result = _ast_python_to_dict(tree)
    else:
        result = _ast_js_to_dict(tree)
    return {
        "job_id": job_id, "file_path": file_path, "language": language,
        "has_error": error is not None, "error": error,
        "node_count": result["node_count"],
        "max_depth": result["max_depth"],
        "truncated": result["truncated"], "tree": result["tree"],
    }


# Called by FastAPI. Inputs: job_id, file_path.
@app.get("/api/scans/{job_id}/files/{file_path:path}")
async def get_file_details(job_id: str, file_path: str):
    """One file's details + processing history (3D backend).

    ``{job_id, scan_id, file_id, file_path, name, language, size,
    status, cache_state, stage_status, findings_count,
    duration_seconds, error, history (its events, newest first),
    findings_preview (up to 5 findings for the file, redacted)}``.
    404 when the file is in neither the inventory nor the working
    copy.
    """
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    manager = job.get("events")
    if manager is not None:
        manager.flush()
    conn = _open_conn()
    try:
        row = store.get_file(conn, job_id, file_path)
        history = store.list_file_events(conn, job_id, file_path, 50)
        preview: list[dict] = []
        scan_id = job.get("scan_id")
        if scan_id is not None:
            summary = store.get_scan_summary(conn, scan_id)
            read_scan_id = (summary.get("reused_from_scan_id") or scan_id
                            if summary is not None else scan_id)
            for r in conn.execute(
                    "SELECT tool, rule_id, category, severity, file, line,"
                    " col, message, fix, safe_fix, status FROM findings"
                    " WHERE scan_id = ? AND file = ? ORDER BY id LIMIT 5",
                    (read_scan_id, file_path)).fetchall():
                preview.append(_redact_finding_dict({
                    "tool": r[0], "rule_id": r[1], "category": r[2],
                    "severity": r[3], "file": r[4], "line": r[5],
                    "col": r[6], "message": r[7], "fix": r[8],
                    "safe_fix": bool(r[9]), "status": r[10]}))
    finally:
        conn.close()
    if row is None:
        row = _fallback_file_row(job, file_path)
    if row is None:
        return _err(
            "file_not_found",
            f"No file '{file_path}' in this scan.",
            "Check the file path, or start a new scan.",
            404,
        )
    return {
        "job_id": job_id,
        "scan_id": job.get("scan_id"),
        "file_id": row["file_id"],
        "file_path": row["file_path"],
        "name": Path(row["file_path"]).name,
        "language": row.get("language"),
        "size": row.get("size"),
        "status": row.get("status"),
        "cache_state": row.get("cache_state"),
        "stage_status": row.get("stage_status") or {},
        "findings_count": row.get("findings_count") or 0,
        "duration_seconds": row.get("duration_seconds"),
        "error": row.get("error"),
        "history": history,
        "findings_preview": preview,
    }


# Called by FastAPI. Inputs: job_id, file.
@app.get("/api/scans/{job_id}/semantic")
async def get_semantic_network(job_id: str, file: str | None = None):
    """The semantic network for a scan (3D backend).

    Nodes (modules / functions / classes / variables / imports) and
    edges (calls / imports / references) from a fresh symbol-table
    build over the working copy — the same table the rules run on.
    Flags: undefined symbols (R1/B1), duplicates (R3/B2), wrong arg
    counts (R2/B3), circular imports (R4), unused functions (R5),
    unused imports (computed from the table). ``?file=<rel path>``
    scopes the graph to one file and its neighbours. Nodes are
    capped at 20,000 and edges at 50,000 (``truncated: true`` when
    cut). 409 when there is no working copy.
    """
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    if symbol_table_mod is None:
        return _err(
            "semantic_unavailable",
            "The symbol-table module is not available in this server.",
            "Restart the server and try again.",
            409,
        )
    work = _working_copy(job)
    if work is None:
        return _err(
            "no_working_copy",
            "The working copy for this scan is not available.",
            "Start a new scan, then inspect the semantic graph.",
            409,
        )
    scan_id = job.get("scan_id")
    cached = job.get("_semantic_cache")
    if (cached is not None and cached.get("scan_id") == scan_id
            and cached.get("data") is not None):
        data = cached["data"]
    else:
        try:
            discovery = scanner._discover_project(work)
            rels = [p.as_posix() for p in discovery.files]
        except Exception as exc:
            return _err(
                "semantic_failed",
                f"Could not list the project files: {exc}.",
                "Try again.",
                500,
            )
        findings: list[dict] = []
        if scan_id is not None:
            conn = _open_conn()
            try:
                summary = store.get_scan_summary(conn, scan_id)
                read_scan_id = (summary.get("reused_from_scan_id")
                                or scan_id if summary is not None
                                else scan_id)
                for r in conn.execute(
                        "SELECT tool, rule_id, category, severity, file,"
                        " line, col, message, fix, safe_fix, status"
                        " FROM findings WHERE scan_id = ?",
                        (read_scan_id,)).fetchall():
                    findings.append({
                        "tool": r[0], "rule_id": r[1], "category": r[2],
                        "severity": r[3], "file": r[4], "line": r[5],
                        "col": r[6], "message": r[7], "fix": r[8],
                        "safe_fix": bool(r[9]), "status": r[10]})
            finally:
                conn.close()
        try:
            data = _build_semantic(work, rels, findings)
        except Exception as exc:
            logger.exception("semantic build failed for job %s", job_id)
            return _err(
                "semantic_failed",
                f"Could not build the semantic graph: {exc}.",
                "Try again.",
                500,
            )
        job["_semantic_cache"] = {"scan_id": scan_id, "data": data}
    if file is not None:
        keep_nodes = {n["id"] for n in data["nodes"]
                      if n.get("file") == file}
        edges = [e for e in data["edges"]
                 if e.get("file") == file
                 or e.get("from") in keep_nodes
                 or e.get("to") in keep_nodes]
        for e in edges:
            if e.get("from"):
                keep_nodes.add(e["from"])
            if e.get("to"):
                keep_nodes.add(e["to"])
        nodes = [n for n in data["nodes"] if n["id"] in keep_nodes]
        flags = {
            key: [f for f in value if f.get("file") == file]
            for key, value in data["flags"].items()
        }
        return {
            "job_id": job_id, "scan_id": scan_id, "file": file,
            "nodes": nodes, "edges": edges, "flags": flags,
            "counts": {"nodes": len(nodes), "edges": len(edges)},
            "truncated": data.get("truncated", False),
        }
    return {
        "job_id": job_id, "scan_id": scan_id, "files": data["files"],
        "nodes": data["nodes"], "edges": data["edges"],
        "flags": data["flags"], "counts": data["counts"],
        "truncated": data.get("truncated", False),
    }


# Called by FastAPI. Inputs: job_id, severity, category, tool, language, file, q, limit, offset.
@app.get("/api/scans/{job_id}/findings/query")
async def query_findings(job_id: str, severity: str | None = None,
                         category: str | None = None,
                         tool: str | None = None,
                         language: str | None = None,
                         file: str | None = None,
                         q: str | None = None,
                         limit: int = 100, offset: int = 0):
    """Filtered findings for a scan (3D backend).

    Filters: ``severity`` (Critical/High/Medium/Low), ``category``,
    ``tool``, ``language`` (python/javascript/typescript/java/go/…),
    ``file`` (exact relative path, or a ``dir/`` prefix), ``q``
    (substring over message / rule / file). Every returned finding is
    redacted (any secret-shaped value in message/fix is masked —
    Gitleaks values never reach this endpoint). ``index`` is the
    finding's position in the scan's stored order (the same index
    the results / apply endpoints use). ``limit`` is clamped to
    1–500 (default 100).
    """
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    scan_id = job.get("scan_id")
    if scan_id is None:
        return _err(
            "job_not_started",
            "This scan has not started yet, so it has no findings.",
            "Wait a moment and ask again.",
            409,
        )
    limit = max(1, min(int(limit), 500))
    offset = max(0, int(offset))
    if severity is not None and severity not in _SEVERITIES:
        return _err(
            "invalid_severity",
            f"Unknown severity '{severity}'.",
            "Use one of: " + ", ".join(_SEVERITIES) + ".",
            400,
        )
    suffixes: list[str] | None = None
    if language is not None:
        wanted = language.strip().lower()
        suffixes = [s for s, lang in SOURCE_EXTENSIONS.items()
                    if lang == wanted]
        if not suffixes:
            return _err(
                "invalid_language",
                f"Unknown language '{language}'.",
                "Use one of: "
                + ", ".join(sorted(set(SOURCE_EXTENSIONS.values())))
                + ".",
                400,
            )
    conn = _open_conn()
    try:
        summary = store.get_scan_summary(conn, scan_id)
        if summary is None:
            return _err(
                "scan_not_found",
                f"Scan {scan_id} is not in the store.",
                "Start a new scan.",
                404,
            )
        read_scan_id = summary.get("reused_from_scan_id") or scan_id
        conditions = ["scan_id = ?"]
        params: list = [read_scan_id]
        if severity is not None:
            conditions.append("severity = ?")
            params.append(severity)
        if category is not None:
            conditions.append("category = ?")
            params.append(category)
        if tool is not None:
            conditions.append("tool = ?")
            params.append(tool)
        if file is not None:
            if file.endswith("/"):
                conditions.append("file LIKE ?")
                params.append(file + "%")
            else:
                conditions.append("file = ?")
                params.append(file)
        if suffixes is not None:
            conditions.append(
                "(" + " OR ".join("file LIKE ?" for _ in suffixes) + ")")
            params.extend("%" + s for s in suffixes)
        if q is not None and q != "":
            escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace(
                "_", "\\_")
            like = "%" + escaped + "%"
            conditions.append(
                "(message LIKE ? ESCAPE '\\' OR rule_id LIKE ?"
                " ESCAPE '\\' OR file LIKE ? ESCAPE '\\')")
            params.extend([like, like, like])
        where = " AND ".join(conditions)
        total = conn.execute(
            f"SELECT COUNT(*) FROM findings WHERE {where}",
            params).fetchone()[0]
        # The store-order index of each finding id (the same index
        # the results / apply endpoints use).
        all_ids = [r[0] for r in conn.execute(
            "SELECT id FROM findings WHERE scan_id = ? ORDER BY id",
            (read_scan_id,)).fetchall()]
        index_of = {row_id: i for i, row_id in enumerate(all_ids)}
        rows = conn.execute(
            "SELECT id, tool, rule_id, category, severity, file, line,"
            " col, message, fix, safe_fix, status FROM findings"
            f" WHERE {where} ORDER BY id LIMIT ? OFFSET ?",
            [*params, limit, offset]).fetchall()
    finally:
        conn.close()
    return {
        "job_id": job_id,
        "scan_id": scan_id,
        "total": int(total),
        "limit": limit,
        "offset": offset,
        "findings": [
            _redact_finding_dict({
                "index": index_of.get(r[0], -1),
                "tool": r[1], "rule_id": r[2], "category": r[3],
                "severity": r[4], "file": r[5], "line": r[6],
                "col": r[7], "message": r[8], "fix": r[9],
                "safe_fix": bool(r[10]), "status": r[11]})
            for r in rows
        ],
    }


# ------------------------------------------------------- fix workflow (3D)

_LONG_TOKEN_RE = re.compile(r"([\"'])([A-Za-z0-9/+=]{20,})\1")


# Called by build, apply_approved_fix. Inputs: text. Returns str.
def _redact_preview(text: str) -> str:
    """A fix preview safe to return: secret-shaped values masked, and
    any long bare token (a hardcoded key / password in a diff line)
    masked too. The existing /apply preview is untouched (its
    findings can never be Gitleaks findings — those have no safe fix);
    this applies to the NEW fix-workflow endpoints only."""
    if not text:
        return text
    text = _LONG_TOKEN_RE.sub(r"\1[REDACTED]\1", text)
    return _redact_text(text)


# Called by propose_fix, approve_fix. Inputs: job, index. Returns tuple.
def _load_fix_finding(job: dict, index: int):
    """The finding dict at ``index`` in the job's current scan, plus
    the error response when it cannot be loaded (else None)."""
    conn = _open_conn()
    try:
        record = store.get_scan(conn, job["scan_id"])
    finally:
        conn.close()
    if record is None:
        return None, _err(
            "scan_not_found",
            f"Scan {job['scan_id']} is not in the store.",
            "Start a new scan.",
            404,
        )
    findings = record["findings"]
    if index < 0 or index >= len(findings):
        return None, _err(
            "finding_not_found",
            f"Finding {index} is out of range: this scan has "
            f"{len(findings)} findings (0-{len(findings) - 1}).",
            "Pick a finding number from the results list.",
            404,
        )
    return findings[index], None


# Called by list_fixes, verify_fix. Inputs: record. Returns dict.
def _fix_record_response(record: dict) -> dict:
    """A fix record as the API returns it (preview redacted)."""
    out = dict(record)
    out["preview"] = _redact_preview(record.get("preview") or "")
    return out


# Called by FastAPI. Inputs: job_id.
@app.get("/api/scans/{job_id}/fixes")
async def list_fixes(job_id: str):
    """All fix records for a job, oldest first (3D backend)."""
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    conn = _open_conn()
    try:
        records = store.list_fix_records(conn, job_id)
    finally:
        conn.close()
    return {"job_id": job_id,
            "fixes": [_fix_record_response(r) for r in records]}


# Called by FastAPI. Inputs: job_id, finding_index.
@app.post("/api/scans/{job_id}/fixes/{finding_index}/propose",
          status_code=201)
async def propose_fix(job_id: str, finding_index: int):
    """Propose a fix: creates a fix record in Pending Approval.

    The record carries the before/after preview (redacted). A second
    propose for the same finding returns the existing record instead
    of duplicating it.
    """
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    if job["status"] != "done":
        return _err(
            "job_not_finished",
            f"This scan is {job['status']}, so no fix can be proposed yet.",
            "Wait until the scan finishes, then propose the fix.",
            409,
        )
    finding, error_response = _load_fix_finding(job, finding_index)
    if error_response is not None:
        return error_response
    conn = _open_conn()
    try:
        existing = store.get_fix_for_finding(conn, job_id, finding_index)
        if existing is not None:
            return JSONResponse(
                status_code=200,
                content=_fix_record_response(existing))
        work = _working_copy(job)
        preview = ""
        if work is not None:
            preview = fixer.preview_fix(
                work, Finding.from_dict(finding)) or ""
        record = store.create_fix_record(
            conn, job_id, finding_index, _finding_key(finding),
            preview=preview)
    finally:
        conn.close()
    return _fix_record_response(record)


# Called by FastAPI. Inputs: job_id, finding_index.
@app.post("/api/scans/{job_id}/fixes/{finding_index}/approve")
async def approve_fix(job_id: str, finding_index: int):
    """Approve a proposed fix (Pending Approval -> Approved).

    Only safe fixes can be approved (a finding with no safe automatic
    fix stays manual — the approve is refused with the reason).
    Publishes a ``fix_approved`` event.
    """
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    if job["status"] != "done":
        return _err(
            "job_not_finished",
            f"This scan is {job['status']}, so no fix can be approved yet.",
            "Wait until the scan finishes, then approve the fix.",
            409,
        )
    finding, error_response = _load_fix_finding(job, finding_index)
    if error_response is not None:
        return error_response
    if not finding.get("safe_fix"):
        return _err(
            "no_safe_fix",
            "This finding has no safe automatic fix, so it cannot be "
            "approved for automatic application.",
            "Follow the suggestion by hand.",
            409,
        )
    conn = _open_conn()
    try:
        record = store.get_fix_for_finding(conn, job_id, finding_index)
        if record is None:
            return _err(
                "fix_not_proposed",
                f"Finding {finding_index} has not been proposed yet.",
                "Propose the fix first, then approve it.",
                409,
            )
        if _finding_key(finding) != record["finding_key"]:
            return _err(
                "finding_changed",
                "This finding changed since it was proposed (a re-scan "
                "moved it).",
                "Propose the fix again for the current scan.",
                409,
            )
        if record["status"] == "approved":
            return _fix_record_response(record)
        if record["status"] != "pending_approval":
            return _err(
                "fix_wrong_state",
                f"This fix is {record['status']}, not pending approval.",
                "Propose a new fix for the current scan.",
                409,
            )
        record = store.update_fix_record(
            conn, record["id"], status="approved",
            approved_at=_now_iso())
    finally:
        conn.close()
    _publish(job, "fix_approved", status="approved",
             metadata={"finding_index": finding_index,
                       "finding_key": record["finding_key"],
                       "rule_id": finding.get("rule_id"),
                       "file": finding.get("file"),
                       "line": finding.get("line")})
    return _fix_record_response(record)


# Called by FastAPI. Inputs: job_id, finding_index.
@app.post("/api/scans/{job_id}/fixes/{finding_index}/apply")
async def apply_approved_fix(job_id: str, finding_index: int):
    """Apply an approved fix to the working copy ONLY (3D backend).

    Reuses the same safe-fix path as ``POST .../apply`` (ruff --fix /
    biome --write / patch-minor dep bump; never the original project).
    Approved -> Applied on success (publishes ``fix_applied``),
    Approved -> Failed on failure (publishes ``fix_failed``).
    """
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    if job["status"] != "done":
        return _err(
            "job_not_finished",
            f"This scan is {job['status']}, so no fix can be applied yet.",
            "Wait until the scan finishes, then apply the fix.",
            409,
        )
    finding, error_response = _load_fix_finding(job, finding_index)
    if error_response is not None:
        return error_response
    conn = _open_conn()
    try:
        record = store.get_fix_for_finding(conn, job_id, finding_index)
    finally:
        conn.close()
    if record is None or record["status"] != "approved":
        return _err(
            "fix_not_approved",
            f"Finding {finding_index} has no approved fix to apply.",
            "Propose the fix, approve it, then apply it.",
            409,
        )
    if _finding_key(finding) != record["finding_key"]:
        return _err(
            "finding_changed",
            "This finding changed since it was approved (a re-scan "
            "moved it).",
            "Propose the fix again for the current scan.",
            409,
        )
    applied, reason, preview, error_response = _apply_finding_to_work(
        job, finding_index)
    if error_response is not None:
        return error_response
    conn = _open_conn()
    try:
        if applied:
            record = store.update_fix_record(
                conn, record["id"], status="applied",
                applied_at=_now_iso(), detail={"reason": reason})
        else:
            record = store.update_fix_record(
                conn, record["id"], status="failed",
                detail={"reason": reason})
    finally:
        conn.close()
    _publish(job, "fix_applied" if applied else "fix_failed",
             status="applied" if applied else "failed",
             metadata={"finding_index": finding_index,
                       "finding_key": record["finding_key"],
                       "rule_id": finding.get("rule_id"),
                       "file": finding.get("file"),
                       "line": finding.get("line"),
                       "reason": reason})
    response = {"applied": applied, "finding": finding_index,
                "reason": reason,
                "fix": _fix_record_response(record)}
    if preview:
        response["preview"] = _redact_preview(preview)
    return response


def _run_verification(job_id: str, record_id: int, finding_index: int,
                      finding_key: str, before_scan_id: int,
                      work: Path, mode: str) -> None:
    """Verification-rescan worker thread (3D backend).

    Re-scans the working copy (the second 3D pass, with its own
    events) and resolves the fix record: Resolved when the finding
    key is gone from the after-scan, Unresolved when it is still
    there (kept visible, with the comparison in the record detail),
    Failed when the rescan itself errors. The job's scan id moves to
    the after-scan, like the plain rescan endpoint.
    """
    job = JOBS.get(job_id)
    if job is None:
        return
    manager = _events_for(job)

    # Associate scan id updates with the new pass so clients can follow the same job.
    # Called by scanner callbacks. Inputs: scan_id. Returns None.
    def _v_on_scan_id(scan_id: int) -> None:
        manager.set_scan_id(scan_id)

    # Associate event updates with the new pass so clients can follow the same job.
    # Called by scanner callbacks. Inputs: event_type, payload. Returns None.
    def _v_on_event(event_type: str, payload: dict) -> None:
        _publish(job, event_type, file_id=payload.get("file_id"),
                 file_path=payload.get("file_path"),
                 language=payload.get("language"),
                 stage=payload.get("stage"),
                 status=payload.get("status"),
                 metadata=payload.get("metadata") or {},
                 auto_flush=payload.pop("auto_flush", True))

    try:
        result = scanner.rescan(
            str(db_path()), before_scan_id, work, mode=mode,
            on_event=_v_on_event, on_scan_id=_v_on_scan_id)
    except Exception as exc:
        logger.exception("verification rescan failed for job %s", job_id)
        conn = _open_conn()
        try:
            store.update_fix_record(
                conn, record_id, status="failed",
                verification_status="failed",
                detail={"error": f"{type(exc).__name__}: {exc}"})
        finally:
            conn.close()
        _publish(job, "verification_completed", status="failed",
                 metadata={"finding_index": finding_index,
                           "finding_key": finding_key,
                           "verification_status": "failed",
                           "error": str(exc)})
        return
    after_scan_id = result.get("scan_id")
    comparison = result.get("comparison") or {}
    remaining_keys = {
        _finding_key(f) for f in comparison.get("remaining_findings", [])
    }
    resolved = finding_key not in remaining_keys
    verification_status = "resolved" if resolved else "unresolved"
    job["scan_id"] = after_scan_id
    job["files_scanned"] = result.get("files_scanned", 0)
    job["files_total"] = result.get("files_total", 0)
    job["findings_so_far"] = len(result.get("findings") or [])
    job["warnings"] = list(result.get("warnings") or [])
    job["cache"] = result.get("cache")
    job["_semantic_cache"] = None
    _persist_job(job)
    manager.flush()
    _publish(job, "verification_completed", status=verification_status,
             metadata={"finding_index": finding_index,
                       "finding_key": finding_key,
                       "verification_status": verification_status,
                       "before_scan_id": before_scan_id,
                       "after_scan_id": after_scan_id,
                       "resolved": comparison.get("resolved"),
                       "remaining": comparison.get("remaining")})
    manager.flush()
    _reconcile_file_findings(job["job_id"], after_scan_id)
    conn = _open_conn()
    try:
        store.update_fix_record(
            conn, record_id,
            status=verification_status,
            verification_scan_id=after_scan_id,
            verification_status=verification_status,
            detail={"before_scan_id": before_scan_id,
                    "after_scan_id": after_scan_id,
                    "resolved": comparison.get("resolved"),
                    "remaining": comparison.get("remaining")})
    finally:
        conn.close()


# Called by FastAPI. Inputs: job_id, finding_index.
@app.post("/api/scans/{job_id}/fixes/{finding_index}/verify",
          status_code=202)
async def verify_fix(job_id: str, finding_index: int):
    """Start the verification rescan for an applied fix (3D backend).

    Returns 202 at once — the rescan runs in a worker thread (like
    the plain rescan endpoint) and publishes
    ``verification_started`` / ``verification_completed`` events; the
    fix record moves Applied -> Verification Running -> Resolved /
    Unresolved / Failed. Poll ``GET .../fixes`` or the event stream
    for the outcome.
    """
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    if job["status"] != "done":
        return _err(
            "job_not_finished",
            f"This scan is {job['status']}, so no fix can be verified yet.",
            "Wait until the scan finishes, then verify the fix.",
            409,
        )
    work = _working_copy(job)
    if work is None:
        return _err(
            "no_working_copy",
            "The working copy for this scan is not available.",
            "Start a new scan, then verify the fix.",
            409,
        )
    conn = _open_conn()
    try:
        record = store.get_fix_for_finding(conn, job_id, finding_index)
    finally:
        conn.close()
    if record is None or record["status"] != "applied":
        return _err(
            "fix_not_applied",
            f"Finding {finding_index} has no applied fix to verify.",
            "Approve and apply the fix first, then verify it.",
            409,
        )
    conn = _open_conn()
    try:
        record = store.update_fix_record(
            conn, record["id"], status="verification_running")
    finally:
        conn.close()
    before_scan_id = job["scan_id"]
    _publish(job, "verification_started", status="verification_running",
             metadata={"finding_index": finding_index,
                       "finding_key": record["finding_key"],
                       "before_scan_id": before_scan_id})
    thread = threading.Thread(
        target=_run_verification,
        args=(job_id, record["id"], finding_index,
              record["finding_key"], before_scan_id, work,
              job.get("mode") or "standard"),
        name=f"codescope-verify-{job_id[:8]}", daemon=True)
    thread.start()
    return JSONResponse(
        status_code=202,
        content={"job_id": job_id, "finding": finding_index,
                 "fix": _fix_record_response(record),
                 "verification": "running",
                 "before_scan_id": before_scan_id})


# ------------------------------------------------------- unknown API paths

# Return a structured error for unregistered API paths instead of serving the single-page
# application.
# Called by FastAPI. Inputs: path. Returns _err result.
@app.api_route("/api/{path:path}",
               methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def _unknown_api(path: str):
    return _err(
        "not_found",
        "That API endpoint does not exist.",
        "Check the address and try again.",
        404,
    )


# ------------------------------------------------------------ static frontend

# Called by FastAPI. Returns FileResponse(FRONTEND_DIST / 'index.html').
@app.get("/")
async def root():
    if FRONTEND_DIST.is_dir() and (FRONTEND_DIST / "index.html").is_file():
        return FileResponse(FRONTEND_DIST / "index.html")
    return {
        "status": "frontend_not_built",
        "detail": "The web frontend has not been built yet.",
        "what_to_do": "Build it with: cd frontend && npm install && "
                      "npm run build, then restart the server.",
    }


# Mounted last so it never shadows /api: serves the built SPA
# (index.html, assets) once frontend/dist exists.
if FRONTEND_DIST.is_dir():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIST), html=True),
              name="frontend")


__all__ = ["app", "STAGES", "DATA_DIR"]
