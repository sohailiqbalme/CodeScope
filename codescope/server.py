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
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import fixer, modes, scanner, store
from .config import EXCLUDE_DIRS, MANIFEST_FILES, MAX_ZIP_MB as _CONFIG_MAX_ZIP_MB
from .config import MAX_CONCURRENT_SCANS as _CONFIG_MAX_CONCURRENT_SCANS
from .config import SCAN_TIMEOUT_SECONDS as _CONFIG_SCAN_TIMEOUT_SECONDS
from .config import SOURCE_EXTENSIONS
from .models import Finding
from .tools import ToolRunHandle

logger = logging.getLogger(__name__)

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

def _err(code: str, detail: str, what_to_do: str,
         status: int = 400) -> JSONResponse:
    """The one error shape every endpoint returns."""
    return JSONResponse(
        status_code=status,
        content={"error": code, "detail": detail, "what_to_do": what_to_do},
    )


@app.exception_handler(RequestValidationError)
async def _validation_error(request: Request, exc: RequestValidationError):
    return _err(
        "invalid_request",
        "The request was not in the expected shape.",
        "Check the fields and try again.",
        400,
    )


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

def db_path() -> Path:
    """SQLite store path for this server process."""
    return DATA_DIR / "codescope.db"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _timeout_text(seconds: int) -> str:
    """Plain-words duration for a timeout error ("20 minutes" / "45s")."""
    if seconds >= 60 and seconds % 60 == 0:
        minutes = seconds // 60
        return f"{minutes} minute{'s' if minutes != 1 else ''}"
    return f"{seconds}s"


def _open_conn() -> sqlite3.Connection:
    return store.init_db(db_path())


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


def _job_from_persisted(row: dict) -> dict:
    """A stored job row (store.load_job) + the runtime-only fields."""
    job = dict(row)
    job["handle"] = ToolRunHandle()
    job["watchdog"] = None
    job["stage_started_mono"] = time.monotonic()
    job["watchdog_stage"] = None
    job["performance_path"] = None
    return job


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
    }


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
    _persist_job(job)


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
    }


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


def _working_copy(job: dict) -> Path | None:
    """The job's extracted working copy, or None if it is not there."""
    work = Path(job["work_root"]) / "work"
    return work if work.is_dir() else None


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
        _persist_job(job)

    def should_cancel() -> bool:
        return job["cancel_requested"]

    def on_scan_id(scan_id: int) -> None:
        # The scan row exists now, so the partial-findings endpoint
        # can serve findings-so-far while the scan is still running
        # (Phase 12 progressive results) — the scan_id used to be
        # known only after scanner.scan returned.
        job["scan_id"] = scan_id
        _persist_job(job)

    def on_tool_event(tool: str, event: str, detail: dict) -> None:
        _record_tool_event(job, tool, event, detail)
        _persist_job(job)

    try:
        result = scanner.scan(
            job["source_for_scan"], db_path=str(db_path()),
            work_root=Path(job["work_root"]),
            progress_callback=progress, should_cancel=should_cancel,
            on_tool_event=on_tool_event, tool_handle=handle,
            mode=job.get("mode") or "standard", on_scan_id=on_scan_id,
        )
    except scanner.ScanCancelled:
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
        _finish_job(job, "failed", error={
            "error": "source_failed",
            "detail": detail or prep_failed[0],
            "what_to_do": "Check the repository URL or ZIP file and try "
                          "again. For a GitHub URL, make sure the "
                          "repository exists and is public.",
        })
        return
    _finish_job(job, "done")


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


def _new_job_dir() -> tuple[str, Path]:
    job_id = str(uuid.uuid4())
    job_dir = DATA_DIR / "jobs" / job_id
    job_dir.mkdir(parents=True, exist_ok=True)
    return job_id, job_dir


# ------------------------------------------------------------ input checks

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


def _zip_directory(src_dir: Path, zip_path: Path) -> None:
    """Zip a directory (files at the root, no wrapper folder)."""
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(src_dir.rglob("*")):
            if path.is_file():
                zf.write(path, path.relative_to(src_dir).as_posix())


# --------------------------------------------------------------- endpoints

class SampleRequest(BaseModel):
    sample: str
    mode: str = "standard"


class ApplyRequest(BaseModel):
    finding: int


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


@app.get("/api/health")
async def health():
    return {"status": "ok"}


@app.get("/api/scans")
async def list_scans():
    _ensure_recovered()
    conn = _open_conn()
    try:
        return store.list_scans(conn)
    finally:
        conn.close()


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
        return _launch_scan(payload.sample, "sample", str(zip_path),
                            job_id, job_dir, mode=mode)
    finally:
        if job_id not in JOBS:
            shutil.rmtree(job_dir, ignore_errors=True)


@app.get("/api/scans/{job_id}")
async def get_job_status(job_id: str):
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    return _job_status(job)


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
    conn = _open_conn()
    try:
        record = store.get_scan(conn, job["scan_id"])
    finally:
        conn.close()
    if record is None:
        return _err(
            "scan_not_found",
            f"Scan {job['scan_id']} is not in the store.",
            "Start a new scan.",
            404,
        )
    findings = record["findings"]
    index = payload.finding
    if index < 0 or index >= len(findings):
        return _err(
            "finding_not_found",
            f"Finding {index} is out of range: this scan has "
            f"{len(findings)} findings (0-{len(findings) - 1}).",
            "Pick a finding number from the results list.",
            404,
        )
    work = _working_copy(job)
    if work is None:
        return _err(
            "no_working_copy",
            "The working copy for this scan is not available.",
            "Start a new scan, then apply the fix.",
            409,
        )
    finding = Finding.from_dict(findings[index])
    if not finding.safe_fix:
        return {
            "applied": False,
            "finding": index,
            "reason": "This finding has no safe automatic fix. Follow the "
                      "suggestion by hand.",
        }
    preview = fixer.preview_fix(work, finding)
    ok = fixer.apply_safe_fix(work, finding)
    reason = ("Fix applied to the working copy."
              if ok else
              "The safe fix could not be applied automatically. Fix it by "
              "hand following the suggestion.")
    response = {"applied": ok, "finding": index, "reason": reason}
    if preview:
        response["preview"] = preview
    return response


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
    try:
        result = await asyncio.to_thread(
            scanner.rescan, str(db_path()), before_scan_id, work,
            mode=job.get("mode") or "standard")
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
    _persist_job(job)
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


# ------------------------------------------------------- unknown API paths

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
