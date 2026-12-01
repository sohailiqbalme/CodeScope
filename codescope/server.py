"""CodeScope — HTTP API server (FastAPI).

Wraps the existing scan engine (``scanner`` / ``store`` / ``fixer``)
for the web frontend. No scan logic lives here: this module
validates input, runs ``scanner.scan`` in a worker thread, tracks
job progress in memory, and shapes the results the frontend needs.

Run it with: ``python -m codescope serve [--port 8000]``
(``http://127.0.0.1:8000`` by default).

State:
- Scans are stored in SQLite (``store``) under the server data dir,
  so ``GET /api/scans`` and ``GET .../results`` survive a restart.
- Jobs (progress, cancel flag, working-copy location) live only in
  memory: after a server restart an old job id is unknown (404)
  even though its scan row is still listed under ``GET /api/scans``.
  Apply / re-scan need a live job, so they need a scan started by
  this server process.

Limits, enforced and reported, never silent:
- At most 2 scans run at once; a third submit gets 429.
- Each external tool call is bounded by config TOOL_TIMEOUT.
- A whole scan is capped at SCAN_TIMEOUT_SECONDS (20 minutes),
  checked at every pipeline stage boundary.
- ZIP uploads are capped at MAX_ZIP_MB (config, 200 MB).

Cancellation is honest about its granularity: the scan thread
checks the cancel flag BETWEEN pipeline stages. A cancel requested
while the scan is inside one stage (a ``git clone``, one external
tool call) waits for that call to finish — bounded by its own
timeout — then aborts at the next stage boundary. The job goes
``cancelling`` -> ``cancelled``; a finished scan cannot be cancelled.
"""
from __future__ import annotations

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

from . import fixer, scanner, store
from .config import EXCLUDE_DIRS, MANIFEST_FILES, MAX_ZIP_MB as _CONFIG_MAX_ZIP_MB
from .config import SOURCE_EXTENSIONS
from .models import Finding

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

# At most 2 scans run at once; a third submit gets 429.
MAX_CONCURRENT_SCANS = 2
# Whole-scan wall-clock cap, enforced at stage boundaries (see the
# module docstring: a scan stuck inside one tool call finishes that
# call — bounded by TOOL_TIMEOUT — then aborts).
SCAN_TIMEOUT_SECONDS = 20 * 60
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

app = FastAPI(title="CodeScope API")

_EXECUTOR = ThreadPoolExecutor(
    max_workers=MAX_CONCURRENT_SCANS, thread_name_prefix="codescope-scan")
_SCAN_SEMAPHORE = threading.Semaphore(MAX_CONCURRENT_SCANS)
_JOBS_LOCK = threading.Lock()
# job_id (uuid str) -> job dict. See _new_job for the fields.
JOBS: dict[str, dict] = {}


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


def _open_conn() -> sqlite3.Connection:
    return store.init_db(db_path())


def _mark_scan_status(scan_id: int, status: str) -> None:
    """Best-effort status update for one stored scan row."""
    try:
        conn = sqlite3.connect(str(db_path()))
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
        conn = sqlite3.connect(str(db_path()))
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


# -------------------------------------------------------------- job model

def _new_job(job_id: str, job_dir: Path, display_source: str,
             source_type: str, source_for_scan: str) -> dict:
    return {
        "job_id": job_id,
        "source": display_source,
        "source_type": source_type,
        "source_for_scan": source_for_scan,
        "status": "queued",
        "stage": STAGES[0],
        "stage_index": 0,
        "files_scanned": 0,
        "files_total": 0,
        "findings_so_far": 0,
        "started_mono": time.monotonic(),
        "started_at": _now_iso(),
        "finished_mono": None,
        "duration_seconds": None,
        "scan_id": None,
        "work_root": str(job_dir),
        "warnings": [],
        "error": None,
        "cancel_requested": False,
    }


def _finish_job(job: dict, status: str, error: dict | None = None) -> None:
    job["status"] = status
    job["finished_mono"] = time.monotonic()
    job["duration_seconds"] = round(
        job["finished_mono"] - job["started_mono"], 1)
    if error is not None:
        job["error"] = error


def _job_status(job: dict) -> dict:
    """The pollable status shape (a copy; never the live dict)."""
    with _JOBS_LOCK:
        snapshot = dict(job)
    if snapshot["finished_mono"] is not None:
        elapsed = snapshot["duration_seconds"]
    else:
        elapsed = round(time.monotonic() - snapshot["started_mono"], 1)
    return {
        "job_id": snapshot["job_id"],
        "source": snapshot["source"],
        "source_type": snapshot["source_type"],
        "status": snapshot["status"],
        "stage": snapshot["stage"],
        "stage_index": snapshot["stage_index"],
        "stages": STAGES,
        "files_scanned": snapshot["files_scanned"],
        "files_total": snapshot["files_total"],
        "findings_so_far": snapshot["findings_so_far"],
        "elapsed_seconds": elapsed,
        "performance_path": snapshot.get("performance_path"),
        "warnings": list(snapshot["warnings"]),
        "error": snapshot["error"],
        # Phase 4 cache summary for the finished scan (hit rate,
        # analyzed vs reused counts, warm-reuse flag) — set by
        # _run_scan / rescan_job from the scan result.
        "cache": snapshot.get("cache"),
    }


def _get_job(job_id: str) -> dict | JSONResponse:
    job = JOBS.get(job_id)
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


# ------------------------------------------------------------ scan worker

def _run_scan(job_id: str) -> None:
    """Worker-thread body: run scanner.scan and record the outcome."""
    job = JOBS[job_id]
    job["status"] = "running"
    started_mono = job["started_mono"]

    def progress(stage: str, index: int, files: int, findings: int) -> None:
        # Wall-clock cap, enforced at stage boundaries. The "Done"
        # stage is exempt: a scan that finished within the cap must
        # not fail on its last report.
        if stage != "Done" and (
                time.monotonic() - started_mono > SCAN_TIMEOUT_SECONDS):
            raise TimeoutError(
                f"Scan ran longer than {SCAN_TIMEOUT_SECONDS // 60} minutes"
                " and was stopped.")
        job["stage"] = stage
        job["stage_index"] = index
        job["files_scanned"] = files
        job["findings_so_far"] = findings

    def should_cancel() -> bool:
        return job["cancel_requested"]

    try:
        result = scanner.scan(
            job["source_for_scan"], db_path=str(db_path()),
            work_root=Path(job["work_root"]),
            progress_callback=progress, should_cancel=should_cancel,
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
        _finish_job(job, "failed", error={
            "error": "scan_timeout",
            "detail": str(exc),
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
                 job_dir: Path) -> JSONResponse:
    """Create the job and submit it, or 429 when 2 scans run already.

    The caller has already prepared the source (saved upload / zipped
    sample) under job_dir; on 429 the job dir is removed again.
    """
    if not _SCAN_SEMAPHORE.acquire(blocking=False):
        shutil.rmtree(job_dir, ignore_errors=True)
        return _err(
            "scan_busy",
            "Two scans are already running.",
            "Wait for one to finish, then try again.",
            429,
        )
    job = _new_job(job_id, job_dir, display_source, source_type,
                   source_for_scan)
    with _JOBS_LOCK:
        JOBS[job_id] = job
    _EXECUTOR.submit(_run_scan, job_id)
    return JSONResponse(
        status_code=202,
        content={"job_id": job_id, "status": "queued",
                 "source": display_source},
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


class ApplyRequest(BaseModel):
    finding: int


@app.get("/api/health")
async def health():
    return {"status": "ok"}


@app.get("/api/scans")
async def list_scans():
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
            return _launch_scan(filename, "zip", str(dest), job_id, job_dir)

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
        return _launch_scan(source, "github", source, job_id, job_dir)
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
    job_id, job_dir = _new_job_dir()
    try:
        zip_path = job_dir / "sample.zip"
        _zip_directory(SAMPLES_DIR / payload.sample, zip_path)
        return _launch_scan(payload.sample, "sample", str(zip_path),
                            job_id, job_dir)
    finally:
        if job_id not in JOBS:
            shutil.rmtree(job_dir, ignore_errors=True)


@app.get("/api/scans/{job_id}")
async def get_job_status(job_id: str):
    job = _get_job(job_id)
    if isinstance(job, JSONResponse):
        return job
    return _job_status(job)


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
        # Runs synchronously; a re-scan takes about as long as the
        # original scan (less the cached files' parse time).
        result = scanner.rescan(str(db_path()), before_scan_id, work)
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
    return {
        "before_scan_id": before_scan_id,
        "after_scan_id": after_scan_id,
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
