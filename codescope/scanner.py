# Coordinates project input, cache hits, parsing, symbols, rules, dependencies and tool workers.
# Persists results in store for CLI and API callers.
"""CodeScope — scan orchestrator.

scan(source, db_path, work_root=None) runs the whole pipeline:
  prepare the source (clone/extract or use a local directory) ->
  discover files -> build the symbol table and run the own rules
  (guarded: if symbol_table/rules are not finished yet, they are skipped
  with a warning and the scan continues with the tools only) ->
  dependency (F1) checks -> run the external tools -> normalise ->
  dedup -> save to SQLite -> return the summary dict.

Never executes scanned code. Timeouts come from config.
"""
from __future__ import annotations

import json
import logging
import shutil
import tempfile
import threading
import zipfile
from pathlib import Path

from . import future, modes, normalizer, profiler as profiler_mod, store, tools
from .config import (EXCLUDE_DIRS, MANIFEST_FILES, SCAN_TIMEOUT_SECONDS,
                       SOURCE_EXTENSIONS, TOOL_TIMEOUT)
from .models import Finding

# Cache result states (Phase 4 / Phase 11) — also the states the later
# UI worker shows per file. See codescope/cache.py for the definitions.
FILE_STATE_FRESH = "freshly_analyzed"
FILE_STATE_REUSED = "reused_from_cache"
FILE_STATE_PARTIAL = "partially_revalidated"
FILE_STATE_SKIPPED = "skipped"
FILE_STATE_FAILED = "failed"

logger = logging.getLogger(__name__)

# Pipeline stages reported through progress_callback, in order.
# "Parsing code" is the symbol-table build; "Running own rules" is
# rules.run_all. Both are reported before the rules block runs (see
# scan) so the callback is never invoked inside a per-stage
# ``except Exception`` guard that would swallow a cancellation.
STAGES = (
    "Fetching project",
    "Discovering files",
    "Parsing code",
    "Running own rules",
    "Checking dependencies",
    "Running external tools",
    "Saving results",
    "Done",
)


# Used by scan, _report.
class ScanCancelled(Exception):
    """Raised when a scan is cancelled via ``should_cancel``.

    It propagates out of scan() (never caught by the per-stage
    ``except Exception`` guards — every progress report happens
    outside them) so the caller can mark the job cancelled.
    """


# Called by scan. Inputs: progress_callback, should_cancel, stage, index, files_scanned,
# findings_so_far. Returns None. Raises ScanCancelled.
def _report(progress_callback, should_cancel, stage, index,
            files_scanned, findings_so_far):
    """Report one pipeline stage, then check for cancellation.

    The callback runs first so the caller sees the stage even when
    the scan is about to abort. A TimeoutError raised by the
    callback (the server uses it for the wall-clock cap) propagates
    out of scan() the same way.
    """
    if progress_callback is not None:
        progress_callback(stage, index, files_scanned, findings_so_far)
    if should_cancel is not None and should_cancel():
        raise ScanCancelled("Scan cancelled.")

# Optional modules owned by other waves; guarded imports.
# NOTE (integration fix 2026-12-01): this guard used to catch only
# ImportError and report a bare "module missing", which hid the real
# cause whenever the import failed for another reason — including a
# relative import failing because scanner.py was loaded as a top-level
# script instead of as part of the codescope package. The guard now
# catches any import failure and records the actual exception, so a
# skipped core-rules run is diagnosable instead of a mystery.
# Verified: with the package imported normally (venv or system python)
# rules/symbol_table import fine and run_all produces R1/R2/R5/R6
# findings on the Wave-2-style fixture (see the integration report).
try:
    from . import input as input_mod
except Exception as exc:  # pragma: no cover - other wave not finished yet
    logger.warning("input module unavailable: %s", exc)
    input_mod = None

try:
    from . import rules as rules_mod
    from . import symbol_table as symbol_table_mod
except Exception as exc:  # pragma: no cover - other wave not finished yet
    logger.warning("core rules unavailable: %s: %s", type(exc).__name__, exc)
    rules_mod = None
    symbol_table_mod = None


# Called by scan, _prepare_source. Inputs: source. Returns bool.
def _is_url(source: str) -> bool:
    return source.startswith(("http://", "https://", "git@"))


# Called by _prepare_source. Inputs: zip_path, dest. Returns Path. Raises ValueError.
def _safe_extract_zip(zip_path: Path, dest: Path) -> Path:
    """Extract a ZIP with zip-slip guard, size/file caps (DESIGN.md)."""
    from .config import MAX_FILES, MAX_ZIP_MB

    if zip_path.stat().st_size > MAX_ZIP_MB * 1024 * 1024:
        raise ValueError(f"ZIP larger than {MAX_ZIP_MB} MB")
    work = dest / "work"
    work.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path) as zf:
        members = zf.infolist()
        if len(members) > MAX_FILES:
            raise ValueError(f"ZIP has more than {MAX_FILES} files")
        for member in members:
            target = (work / member.filename).resolve()
            if not target.is_relative_to(work.resolve()):
                raise ValueError(f"unsafe ZIP entry: {member.filename}")
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member) as src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out)
    return work


# Called by scan. Inputs: source, work_root. Returns tuple[Path, str, list[str]]. Raises
# ValueError.
def _prepare_source(source: str, work_root: Path | None) -> tuple[Path, str, list[str]]:
    """Return (working-copy root, source_type, warnings).

    Uses input.prepare_source when that module exists; otherwise falls back
    to a local directory, a safe ZIP extract, or a recorded warning for URLs.
    """
    warnings: list[str] = []
    # A local directory is a valid scan source for tests and local runs;
    # input.prepare_source only accepts GitHub URLs and ZIPs (DESIGN.md),
    # so handle local dirs here instead of delegating them.
    path = Path(source)
    if path.is_dir():
        return path.resolve(), "local", warnings
    if input_mod is not None:
        dest = work_root or Path(tempfile.mkdtemp(prefix="codescope-"))
        root = input_mod.prepare_source(source, dest)
        source_type = "github" if _is_url(source) else "zip" if source.endswith(".zip") else "local"
        return Path(root), source_type, warnings

    path = Path(source)
    if path.is_dir():
        return path.resolve(), "local", warnings
    if path.is_file() and path.suffix.lower() == ".zip":
        dest = work_root or Path(tempfile.mkdtemp(prefix="codescope-"))
        return _safe_extract_zip(path, dest), "zip", warnings
    if _is_url(source):
        warnings.append("core input module missing: cannot clone GitHub URL")
        raise ValueError("cannot clone GitHub URL: input module not available")
    raise ValueError(f"source not found: {source}")


# Called by _discover_project. Inputs: root, include_vendored, profiler. Returns list[Path].
def _discover_files(root: Path, include_vendored: bool = False,
                    profiler=None) -> list[Path]:
    """Relative source + manifest files under root, skipping EXCLUDE_DIRS.

    With *include_vendored* the vendored filter is off: the scanner
    uses that list only as the symbol table's ``all_files`` (module
    existence for B4), never as the rule-run file list.
    """
    if input_mod is not None:
        return [Path(p) for p in input_mod.discover_files(
            root, include_vendored=include_vendored, profiler=profiler)]
    from .vendored import is_vendored

    found: list[Path] = []
    manifest_names = MANIFEST_FILES
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in EXCLUDE_DIRS for part in path.relative_to(root).parts):
            continue
        rel = path.relative_to(root)
        if path.suffix.lower() in SOURCE_EXTENSIONS or rel.name in manifest_names:
            if include_vendored or not is_vendored(root, rel):
                found.append(rel)
    return found


# Called by scan. Inputs: root, profiler.
def _discover_project(root: Path, profiler=None):
    """One single-pass traversal: rule files, all files, total count,
    manifests and skipped-file reasons (see input.discover_project).

    Falls back to the three separate walks when the input module is
    unavailable (same fallback as _discover_files).
    """
    if input_mod is not None and hasattr(input_mod, "discover_project"):
        return input_mod.discover_project(root, profiler=profiler)
    files = _discover_files(root, profiler=profiler)
    all_files = _discover_files(root, include_vendored=True,
                                profiler=profiler)
    from .input import DiscoveryResult

    return DiscoveryResult(
        files=files, all_files=all_files,
        total_files=_count_all_files(root),
        manifests=[p for p in all_files if p.name in MANIFEST_FILES],
    )


# Called by _discover_project. Inputs: root. Returns int.
def _count_all_files(root: Path) -> int:
    """Every file in the working copy except EXCLUDE_DIRS.

    This is the file universe the external tools can report on —
    Semgrep scans workflow YAML, Trivy/OSV scan lockfiles, Gitleaks
    scans everything — so it is the honest denominator next to
    files_scanned (the source files the own rules analysed).
    """
    if input_mod is not None and hasattr(input_mod, "discover_project"):
        return input_mod.discover_project(root).total_files
    count = 0
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in EXCLUDE_DIRS for part in path.relative_to(root).parts):
            continue
        count += 1
    return count


# Called by scan, _on_finding. Inputs: rel. Returns str | None.
def _language_for_cache(rel: str) -> str | None:
    """Language label for a cached file (from its suffix)."""
    return SOURCE_EXTENSIONS.get(Path(rel).suffix.lower())


# Called by scan, _on_finding. Inputs: on_event, event_type, payload, auto_flush. Returns None.
def _emit_event(on_event, event_type: str, payload: dict,
                auto_flush: bool = True) -> None:
    """Call the scan's event hook (3D backend), never fatally.

    ``on_event(event_type, payload)`` — payload keys: file_id,
    file_path, language, stage, status, metadata. A failing hook is
    logged, never allowed to break the scan.

    ``auto_flush=False`` marks the payload (``payload["auto_flush"]
    = False``, popped by the server before publishing) so the event
    is buffered only: the finding hook fires inside the
    FindingWriter's flush transaction, where a database write would
    block on the writer's own lock (see events.EventManager.publish).
    """
    if on_event is None:
        return
    if not auto_flush:
        payload["auto_flush"] = False
    try:
        on_event(event_type, payload)
    except Exception as exc:  # noqa: BLE001 - the scan must not fail here
        logger.warning("on_event %s failed: %s", event_type, exc)


# Called by scan. Inputs: root, files, profiler. Returns dict[str, tuple[str, int] | None].
def _fingerprint_files(root: Path, files, profiler=None) -> dict[str, tuple[str, int] | None]:
    """SHA-256 + size for each file (one read each, 1 MiB chunks).

    Returns ``{rel: (hex, size)}``; an unreadable file maps to None
    (it is treated as changed + failed, never as a cache hit).
    Recorded as the ``fingerprinting`` profiler stage.
    """
    import hashlib
    import time as _time

    t0 = _time.monotonic()
    result: dict[str, tuple[str, int] | None] = {}
    total_bytes = 0
    for rel in files:
        rel_posix = Path(rel).as_posix()
        digest = hashlib.sha256()
        size = 0
        try:
            with open(root / rel_posix, "rb") as fh:
                while True:
                    chunk = fh.read(1024 * 1024)
                    if not chunk:
                        break
                    digest.update(chunk)
                    size += len(chunk)
        except OSError:
            result[rel_posix] = None
            continue
        result[rel_posix] = (digest.hexdigest(), size)
        total_bytes += size
    if profiler is not None:
        profiler.record("fingerprinting", (_time.monotonic() - t0) * 1000.0,
                        files=len(result), n_bytes=total_bytes)
        profiler.fingerprints = {
            rel: entry[0] for rel, entry in result.items()
            if entry is not None
        }
        profiler.fingerprinted_bytes = total_bytes
    return result


# Called by scan. Inputs: project_fingerprints, manifests. Returns str | None.
def _manifest_hash(project_fingerprints: dict[str, str],
                   manifests) -> str | None:
    """One hash for the project's manifest contents (or None)."""
    import hashlib

    if not manifests:
        return None
    digest = hashlib.sha256()
    for rel in sorted(Path(m).as_posix() for m in manifests):
        sha = project_fingerprints.get(rel)
        if sha is not None:
            digest.update(f"{rel}:{sha}\n".encode("utf-8"))
    return digest.hexdigest()


# Called by scan. Inputs: root, rel, db_path. Returns bool.
def _is_scan_artifact(root, rel, db_path) -> bool:
    """True when *rel* (relative to the project root) is the scanner's
    own output, not project content: the scan database itself, or a
    ``perf-scan-*.json`` report. Such files must never enter the
    rule-run lists — a previous scan's perf report sitting in the
    project directory would otherwise be scanned as a source file
    (``.json`` is a discovered extension) and invalidate the cache.
    """
    name = Path(rel).name
    if name.startswith("perf-scan-") and name.endswith(".json"):
        return True
    try:
        return (Path(root) / rel).resolve() == Path(db_path).resolve()
    except OSError:
        return False


_TOOL_DISPLAY_NAMES = {
    "semgrep": "Semgrep", "trivy": "Trivy", "gitleaks": "Gitleaks",
    "ruff": "Ruff", "biome": "Biome", "lizard": "Lizard",
    "jscpd": "jscpd", "osv": "OSV",
}


# Called by _tool_failure. Inputs: seconds. Returns str.
def _timeout_text(seconds: int) -> str:
    """Plain-words duration for a timeout warning ("5 minutes" / "45s")."""
    if seconds >= 60 and seconds % 60 == 0:
        minutes = seconds // 60
        return f"{minutes} minute{'s' if minutes != 1 else ''}"
    return f"{seconds}s"


# Called by _on_tool_done. Inputs: tool, result. Returns tuple[str, dict] | None.
def _tool_failure(tool: str, result: dict) -> tuple[str, dict] | None:
    """(warning, skipped_checks entry) for a failed tool, or None.

    A tool stage that errored, timed out, or was not installed
    must surface in BOTH the scan warnings and skipped_checks —
    never as a silent "done" with zero findings from that tool
    (round 3: Biome OOM-killed at exit 137, scan done,
    skipped_checks=[], no warning). Mode-skipped tools are
    already listed by the mode and are not failures; a user
    cancel is not a failure either. A result with ok=False and
    no skipped_reason (older/other runners) is still a failure:
    the exit code names it.
    """
    if result.get("mode_skipped"):
        return None
    skipped = result.get("skipped_reason") or ""
    if skipped.startswith("cancelled"):
        return None
    if not skipped and result.get("ok", True):
        return None
    display = _TOOL_DISPLAY_NAMES.get(tool, tool)
    if skipped.startswith("timeout"):
        reason = (f"{display} timed out after "
                  f"{_timeout_text(TOOL_TIMEOUT)} — its findings "
                  f"are missing from this scan.")
    elif skipped:
        reason = f"{display} skipped: {skipped}"
        if "missing from this scan" not in reason:
            reason += " — its findings are missing from this scan."
    else:
        reason = (f"{display} failed (exit code "
                  f"{result.get('returncode')}) — its findings "
                  f"are missing from this scan.")
    entry = {"check": tool, "label": display, "reason": reason}
    return reason, entry


# Called by scan. Inputs: conn, scan_id, warnings. Returns None.
def _warn_trivy_uv_lock(conn, scan_id: int, warnings: list[str]) -> None:
    """Warn when Trivy reports nothing on a uv.lock that OSV flags.

    Verified 2026-12-01 (fix round 3): Trivy 0.76.2 with a current
    vulnerability DB parses uv.lock and lists its packages, but
    matches NO vulnerabilities against it — a minimal uv.lock with
    urllib3 2.4.0 gives Trivy 0 while the same pin in
    requirements.txt / Pipfile.lock gives 10 / 8, and OSV-Scanner
    reports 98 on jinja's uv.lock. That is a tool difference, not a
    CodeScope input problem (the file is fed to Trivy as-is), so
    there is no code fix — but a bare "trivy 0" must not read as
    "clean" when OSV found vulnerabilities in the same file.

    Phase 10: reads the stored rows (findings stream to SQLite
    during the scan) instead of an in-memory list.
    """
    osv_uv = conn.execute(
        "SELECT COUNT(*) FROM findings WHERE scan_id = ? AND tool = 'osv'"
        " AND file LIKE '%uv.lock'",
        (scan_id,),
    ).fetchone()[0]
    trivy_uv = conn.execute(
        "SELECT COUNT(*) FROM findings WHERE scan_id = ? AND tool = 'trivy'"
        " AND file LIKE '%uv.lock'",
        (scan_id,),
    ).fetchone()[0]
    if osv_uv and not trivy_uv:
        warnings.append(
            f"Trivy reports no vulnerabilities in uv.lock, but "
            f"OSV-Scanner found {osv_uv} there. Trivy 0.76.2 parses "
            f"uv.lock but matches no vulnerabilities against it "
            f"(verified 2026-12-01, current vulnerability DB) — the "
            f"OSV number is the one to trust for that file."
        )


# Called by CLI and API scan workers. Inputs: source, db_path, work_root, progress_callback,
# should_cancel, profiler, use_cache, project_id, previous_scan_id, on_tool_event, tool_handle,
# mode, on_scan_id, on_event. Returns dict. Writes sqlite state. Raises ScanCancelled,
# TimeoutError.
def scan(source: str, db_path, work_root=None, progress_callback=None,
         should_cancel=None, profiler=None, use_cache=True,
         project_id=None, previous_scan_id=None,
         on_tool_event=None, tool_handle=None,
         mode: str = "standard", on_scan_id=None,
         on_event=None) -> dict:
    """Run a full scan and persist it. Returns the summary dict:

    {scan_id, source, files_scanned, files_total,
     files_with_findings, findings, counts, warnings,
     performance, performance_path, cache, file_states}
    where findings is a lazy DB-backed sequence
    (:class:`codescope.store.StoredFindings` — ``len()``, iteration,
    indexing and slicing read from SQLite in pages; a warm scan of
    synth-huge no longer materialises 1.9 GB of findings) and
    counts is {"severity": {...}, "category": {...}}.

    ``performance`` is the profiler report (see
    :mod:`codescope.profiler`): per-stage duration_ms, file/byte and
    finding counts, peak RSS per stage, cache counts (0 — no cache
    exists yet) and totals. ``performance_path`` is the JSON file the
    report was written to, next to the database:
    ``perf-scan-<scan_id>.json``. ``profiler`` (optional) lets the
    caller supply its own :class:`codescope.profiler.ScanProfiler`;
    otherwise one is created for the scan. The profiler is
    instrumentation only — it never changes the findings.

    ``progress_callback`` (optional) is called at each pipeline
    stage with (stage_name, stage_index, files_scanned,
    findings_so_far); stage names are STAGES, in order. It is also
    how the caller enforces the wall-clock cap: raising
    TimeoutError from the callback aborts the scan. ``should_cancel``
    (optional) is a zero-argument callable checked between stages;
    returning True aborts the scan with ScanCancelled. Both default
    to None, which keeps the CLI behaviour identical.

    Two tracks (Phase 9): after discovery + fingerprinting, the
    external tools run on a worker thread (Track B) while the own
    rules + dependency checks run on the calling thread (Track A),
    so a long Semgrep run no longer waits for parsing and vice
    versa. The linear STAGES list tracks Track A; Track B's live
    progress is the per-tool events delivered to ``on_tool_event``
    (``on_tool_event(tool, event, detail)`` with event in started /
    finished / cached / timeout / skipped / error). Both tracks
    stream findings to SQLite through one shared
    :class:`codescope.store.FindingWriter` (batched, incrementally
    deduped) — findings never accumulate in RAM. ``tool_handle``
    (optional :class:`codescope.tools.ToolRunHandle`) owns the live
    tool subprocesses; the server passes one so cancel / the
    watchdog can kill a running tool instead of waiting for it.

    Caching (Phase 4, Phase 11) — ``use_cache`` (default True):
    files whose content hash matches a cached entry are NOT re-read
    or re-parsed — their symbol record and per-file findings are
    reused; changed files are freshly analysed; cross-file rules
    (R1–R10, B4) and the external tools always re-run on a changed
    project; a byte-identical project reuses a previous scan's
    findings wholesale (no finding rows are copied — the new scan
    points at the old one). ``use_cache=False`` re-analyses every
    file but still refreshes the cache entries, so a full rescan
    leaves the cache warm. ``project_id`` overrides the project
    identity (the rescan path passes the previous scan's identity,
    so a re-scan of the same project hits even when the source was
    a ZIP). ``previous_scan_id`` records which scan this one
    re-verifies (the rescan diff is computed by :func:`rescan`).

    The result's ``cache`` summary is
    {hits, misses, registry_hits, registry_misses, hit_rate,
    analyzed, reused, deleted, affected_files, project_id,
    warm_reuse, warm_reuse_scan_id}, and ``file_states`` maps each
    file to one of freshly_analyzed / reused_from_cache /
    partially_revalidated / skipped / failed (see cache.py).

    Cancellation / timeout limits (Phase 13): the stage-boundary
    checks above still apply, AND a running tool subprocess is
    killed outright — ``tool_handle.cancel()`` (user cancel, or the
    server watchdog when the scan exceeds SCAN_TIMEOUT_SECONDS)
    SIGTERMs the tool's process group, so a scan stuck inside one
    tool call aborts promptly instead of finishing that call first.
    A slow ``git clone`` is still bounded by its own 300 s timeout.

    The three file numbers mean different things, and the output
    must not blur them (fix round 3, 2026-12-01 — the old output
    said just "N files scanned" while tool findings could point at
    files that count never included, e.g. sinatra's workflow YAML
    or turbine's yarn.lock; a scan once reported "done" with 0
    files scanned and 122 findings):
    - files_scanned: source + manifest files the own rules
      analysed (input.discover_files, minus vendored files).
    - files_total: every file in the working copy except caches,
      venvs and .git — the files the external tools can report on.
    - files_with_findings: distinct files with at least one finding.

    Scan modes (Phase 12, see :mod:`codescope.modes`) — ``mode``
    (default ``"standard"``): ``"quick"`` runs the own rules +
    Ruff + Biome only and skips the security / dependency /
    duplication checks (listed in the result's ``skipped_checks``;
    a Quick scan is never a complete security audit);
    ``"standard"`` runs everything and reproduces the pre-mode
    behaviour exactly; ``"deep"`` runs everything with the
    tool-level result caches bypassed. An unknown mode raises
    ValueError. ``on_scan_id`` (optional) is called with the new
    scan id as soon as the scan row exists, so the server can
    expose partial results for the running scan. ``on_event``
    (optional, 3D backend) is called as
    ``on_event(event_type, payload)`` as work actually happens — one
    ``file_discovered`` per file after discovery, per-file
    ``file_stage_completed`` / ``file_stage_failed`` for the lexical /
    AST / semantic stages, and (via the FindingWriter hook)
    ``finding_detected`` / ``duplicate_finding_removed`` as findings
    are stored. Payload keys: file_id, file_path, language, stage,
    status, metadata. A failing hook is logged, never fatal; with
    ``on_event=None`` (the CLI default) the scan behaves exactly as
    before. Stage lifecycle events (stage_started/completed) are NOT
    emitted here — the caller derives them from ``progress_callback``,
    which already reports every stage transition. The result
    carries ``mode``, ``skipped_checks`` ([{check, label, reason}]
    — empty for standard / deep) and ``full_audit`` (False for
    quick) alongside the usual keys.
    """
    # Validate the mode before any work (and before the scan row
    # exists): an unknown mode is a caller error, not a failed scan.
    mode = modes.validate_mode(mode)
    skipped_checks = modes.skipped_checks(mode)
    full_audit = modes.is_full_audit(mode)
    warnings: list[str] = []
    if profiler is None:
        profiler = profiler_mod.ScanProfiler(source=source)
    with profiler.stage("db_init"):
        conn = store.init_db(db_path)
    source_type = "github" if _is_url(source) else \
        "zip" if str(source).endswith(".zip") else "local"
    scan_id = store.create_scan(conn, source, source_type, mode=mode,
                                skipped_checks=skipped_checks)
    profiler.scan_id = scan_id
    if on_scan_id is not None:
        try:
            on_scan_id(scan_id)
        except Exception:
            logger.warning("on_scan_id callback failed for scan %s", scan_id)
    files: list = []
    files_total = 0
    # Cache state (Phase 4 / 11): filled in after discovery; the
    # defaults describe a scan that ran with the cache off.
    cache_obj = None
    resolved_project_id: str | None = None
    project_fps: dict | None = None
    project_fp_hash: str | None = None
    manifest_hash: str | None = None
    file_states: dict[str, str] = {}
    cache_summary: dict = {
        "hits": 0, "misses": 0, "registry_hits": 0, "registry_misses": 0,
        "hit_rate": None, "analyzed": 0, "reused": 0, "deleted": 0,
        "affected_files": [], "project_id": None,
        "warm_reuse": False, "warm_reuse_scan_id": None,
    }
    # Streaming writer (Phase 10) + Track B state (Phase 9): filled
    # in after the warm-reuse check; None until then.
    writer: store.FindingWriter | None = None
    track_b_thread: threading.Thread | None = None
    track_b_error: dict = {}
    tool_results: dict[str, dict] = {}
    tool_warnings: list[str] = []
    # Vulnerability findings from Trivy/OSV are held until both
    # tools have reported, then merged across tools on advisory
    # alias overlap (GHSA<->CVE) before writing — per-tool
    # canonicalisation cannot merge a GHSA-only Trivy record
    # with OSV's CVE report of the same advisory (phase 2b).
    held_vuln_findings: list = []
    _handle = tool_handle if tool_handle is not None \
        else tools.ToolRunHandle()

    # Called by scan. Inputs: total_findings. Returns Path | None. Writes files.
    def _finish_report(total_findings: int | None = None) -> Path | None:
        """Write the profiler report next to the DB; return its path."""
        profiler.set_totals(
            files=len(files),
            n_bytes=profiler.fingerprinted_bytes,
            findings=(writer.stored if writer is not None
                      else (total_findings or 0)))
        try:
            return profiler.write_json(
                Path(db_path).parent / f"perf-scan-{scan_id}.json")
        except OSError as exc:
            logger.warning("could not write performance report: %s", exc)
            return None

    # Called by scan. Inputs: reason. Returns None.
    def _cancel_track_b(reason: str) -> None:
        """Kill the tools track (if running) and wait for it to stop."""
        if track_b_thread is not None and track_b_thread.is_alive():
            _handle.cancel(reason)
            track_b_thread.join(timeout=30)

    def _on_tool_done(tool: str, result: dict) -> None:
        """One tool finished: warn, normalise, stream to the writer.

        Runs on the tools (Track B) thread as each tool completes,
        so a fast tool's findings reach SQLite while Semgrep is
        still running — nothing waits for the slowest tool.
        """
        tool_results[tool] = result
        skipped = result.get("skipped_reason")
        failure = _tool_failure(tool, result)
        if result.get("mode_skipped"):
            # Phase 12: the mode did not run this tool — it is
            # listed in the scan's skipped_checks, not a warning.
            pass
        elif failure is not None:
            # Failed / timed-out / missing tool: warning AND a
            # skipped_checks entry, never silent (round 3).
            warning, entry = failure
            tool_warnings.append(warning)
            if entry not in skipped_checks:
                skipped_checks.append(entry)
        elif "findings" in result:
            # Per-file-cached tool (Semgrep / Lizard / Gitleaks):
            # findings arrive pre-normalised (cached + fresh). The
            # dict -> Finding conversion is this tool's normalise
            # stage, so the profiler keeps a normalize_<tool> stage
            # for every tool, as before.
            with profiler.stage(f"normalize_{tool}") as st:
                converted = [Finding.from_dict(d)
                             for d in result["findings"]]
                st.findings = len(converted)
                writer.add(converted)
        else:
            try:
                with profiler.stage(f"normalize_{tool}") as st:
                    stdout = result.get("stdout") or ""
                    st.n_bytes = len(stdout)
                    tool_findings = normalizer.normalize(
                        tool, stdout, root)
                    st.findings = len(tool_findings)
                    if tool in ("trivy", "osv"):
                        held_vuln_findings.extend(
                            f for f in tool_findings
                            if f.category == "vulnerability")
                        writer.add(
                            f for f in tool_findings
                            if f.category != "vulnerability")
                    else:
                        writer.add(tool_findings)
            except Exception as exc:  # normalizer never raises, belt & braces
                tool_warnings.append(
                    f"normalizer failed for {tool}: {exc}")
        db = result.get("trivy_db")
        if isinstance(db, dict) and db.get("stale"):
            tool_warnings.append(
                "Trivy vulnerability DB is stale (updated "
                f"{db.get('updated_at')}); run `codescope "
                "trivy-db-update` to refresh it.")
        if result.get("osv_offline_fallback"):
            tool_warnings.append(result["osv_offline_fallback"])
        if result.get("trivy_offline_fallback"):
            tool_warnings.append(result["trivy_offline_fallback"])
        if result.get("biome_warning"):
            tool_warnings.append(result["biome_warning"])
        if result.get("ruleset_warning"):
            tool_warnings.append(result["ruleset_warning"])

    def _track_b() -> None:
        """Track B body: external tools on a worker thread."""
        try:
            conn_b = store.init_db(db_path)
            try:
                cache_b = None
                if cache_obj is not None:
                    from . import cache as cache_mod_b

                    cache_b = cache_mod_b.Cache(conn_b)
                tools.run_all(
                    root, timeout=TOOL_TIMEOUT, profiler=profiler,
                    cache=cache_b, project_id=resolved_project_id,
                    project_fps=project_fps, rule_files=files,
                    manifest_fp=tools.osv_manifest_fingerprint(project_fps),
                    on_event=on_tool_event, on_tool_done=_on_tool_done,
                    handle=_handle,
                    enabled_tools=modes.tools_for_mode(mode),
                    bypass_cache=modes.bypasses_caches(mode))
            finally:
                conn_b.close()
        except tools.ToolCancelled as exc:
            track_b_error["exc"] = exc
        except Exception as exc:  # run_all only raises ToolCancelled
            track_b_error["exc"] = exc
            logger.warning("tools track failed: %s", exc)

    # Called by scan. Returns dict. Writes sqlite state. Raises exc.
    def _join_track_b() -> dict:
        """Wait for Track B; re-raise a cancellation, else merge warnings."""
        if track_b_thread is None:
            return {}
        track_b_thread.join()
        # Both advisory tools have reported (or failed/been
        # skipped): merge held vulnerability findings across
        # tools and write them before finalisation.
        if held_vuln_findings and writer is not None:
            writer.add(normalizer.merge_advisory_findings(
                held_vuln_findings))
            held_vuln_findings.clear()
        exc = track_b_error.get("exc")
        if exc is not None:
            if isinstance(exc, tools.ToolCancelled):
                raise exc
            warnings.append(f"tool run failed: {exc}")
        warnings.extend(tool_warnings)
        # Persist any tool-failure skipped_checks entries added
        # while Track B ran (the scan row was created with only
        # the mode's list).
        try:
            conn.execute(
                "UPDATE scans SET skipped_checks_json = ? WHERE id = ?",
                (json.dumps(skipped_checks, separators=(",", ":")),
                 scan_id))
            conn.commit()
        except Exception as exc:
            logger.warning("could not persist skipped_checks: %s", exc)
        return tool_results

    # Called by scan. Returns int.
    def _live_findings() -> int:
        return writer.stored if writer is not None else 0

    # Called by scan. Inputs: rel, findings. Returns str | None.
    def _syntax_error_for(rel: str, findings: list) -> str | None:
        """The raw parse error for *rel* when it has a SYNTAX finding.

        The canonical SYNTAX message (normalizer.syntax_message)
        ends ``" {rel}:{line} — {error}"`` — strip everything up
        to the error so the event carries the real error (with
        its line number) and nothing else. Returns None when the
        file parsed cleanly. Files with no SYNTAX finding are
        unaffected.
        """
        marker = f" {rel}:"
        for f in findings:
            if f.rule_id == "SYNTAX" and marker in f.message:
                tail = f.message.split(marker, 1)[1]
                if " — " in tail:
                    return tail.split(" — ", 1)[1]
                return tail
        return None

    # Called by scan. Inputs: rel_list, cache_state_for, failed_rels, syntax_failed. Returns None.
    def _publish_file_stages(rel_list, cache_state_for,
                             failed_rels=frozenset(),
                             syntax_failed=None):
        """Per-file lexical/AST/semantic completions (3D backend).

        ``cache_state_for`` is a cache state string or a rel -> state
        callable. Files in ``failed_rels`` (unreadable) get a
        file_stage_failed for the AST stage and no later stage events.
        Files in ``syntax_failed`` (rel -> real parse error, i.e. the
        files carrying a SYNTAX finding) get the same treatment: the
        AST stage is failed with the real error and line number, and
        no later stage events — a file that does not parse has no AST
        to run the semantic stage on. The lexical event carries a
        note: there is no separate lexical stage — the work happens
        inside parsing (see progress.py).
        """
        syntax_failed = syntax_failed or {}
        for rel in rel_list:
            lang = _language_for_cache(rel)
            if rel in failed_rels:
                _emit_event(on_event, "file_stage_failed", {
                    "file_id": rel, "file_path": rel, "language": lang,
                    "stage": "ast", "status": "failed",
                    "metadata": {"error": "unreadable file"}})
                continue
            if rel in syntax_failed:
                _emit_event(on_event, "file_stage_failed", {
                    "file_id": rel, "file_path": rel, "language": lang,
                    "stage": "ast", "status": "failed",
                    "metadata": {"error": syntax_failed[rel]}})
                continue
            state = (cache_state_for(rel) if callable(cache_state_for)
                     else cache_state_for)
            _emit_event(on_event, "file_stage_completed", {
                "file_id": rel, "file_path": rel, "language": lang,
                "stage": "lexical", "status": "completed",
                "metadata": {"cache_state": state,
                             "note": "lexical subsumed by parsing"}})
            _emit_event(on_event, "file_stage_completed", {
                "file_id": rel, "file_path": rel, "language": lang,
                "stage": "ast", "status": "completed",
                "metadata": {"cache_state": state}})
            _emit_event(on_event, "file_stage_completed", {
                "file_id": rel, "file_path": rel, "language": lang,
                "stage": "semantic", "status": "completed",
                "metadata": {"cache_state": state}})

    def _on_finding(kind: str, payload, row_id) -> None:
        """FindingWriter hook -> finding events (3D backend).

        Metadata carries tool / rule / severity / category / line /
        finding id only — never the message or fix, so a secret value
        can never leak through an event even if a message contained
        one.

        Buffered only (``auto_flush=False``): this hook fires INSIDE
        the writer's flush transaction, before its commit — a
        database write here would block on the writer's own lock
        and the writer could never commit (a self-deadlock that
        stalled verification rescans). The events flush with the
        next publish from a safe context, or at scan end.
        """
        if kind == "detected":
            f = payload
            _emit_event(on_event, "finding_detected", {
                "file_id": f.file, "file_path": f.file,
                "language": _language_for_cache(f.file),
                "stage": None, "status": "detected",
                "metadata": {"tool": f.tool, "rule_id": f.rule_id,
                             "severity": f.severity,
                             "category": f.category, "line": int(f.line),
                             "finding_id": row_id}}, auto_flush=False)
        elif kind == "duplicate_removed":
            _emit_event(on_event, "duplicate_finding_removed", {
                "file_id": payload["file"], "file_path": payload["file"],
                "language": _language_for_cache(payload["file"]),
                "stage": None, "status": "removed",
                "metadata": {"rule_id": payload["rule_id"],
                             "line": payload["line"],
                             "replaced_tool": payload["replaced_tool"],
                             "winning_tool": payload["winning_tool"],
                             "finding_id": row_id}}, auto_flush=False)

    try:
        _report(progress_callback, should_cancel,
                "Fetching project", 0, 0, 0)
        try:
            with profiler.stage("source_prepare") as st:
                root, source_type, prep_warnings = _prepare_source(
                    source, work_root)
                st.meta["source_type"] = source_type
            warnings.extend(prep_warnings)
        except Exception as exc:
            logger.warning("source preparation failed: %s", exc)
            conn.execute(
                "UPDATE scans SET status = 'failed', finished_at = datetime('now')"
                " WHERE id = ?", (scan_id,),
            )
            conn.commit()
            conn.close()
            perf_path = _finish_report()
            return {
                "scan_id": scan_id, "source": source, "files_scanned": 0,
                "files_total": 0, "files_with_findings": 0,
                "findings": [], "counts": {"severity": {}, "category": {}},
                "warnings": warnings + [f"source preparation failed: {exc}"],
                "performance": profiler.report(),
                "performance_path": str(perf_path) if perf_path else None,
                "cache": cache_summary,
                "file_states": file_states,
                "mode": mode, "skipped_checks": skipped_checks,
                "full_audit": full_audit,
            }

        # Fresh vendored state for this working copy (the detector caches
        # per root; a long-lived process re-scanning the same directory
        # must not reuse another scan's answer).
        from .vendored import clear_cache as _clear_vendored_cache
        _clear_vendored_cache()

        _report(progress_callback, should_cancel,
                "Discovering files", 1, 0, 0)
        # One single-pass traversal (Phase 3): the rule-run list, the
        # vendored-included list, the total file count and the
        # manifest list all come from the same walk — the old code
        # walked the tree three times here.
        with profiler.stage("discovery") as st:
            discovery = _discover_project(root, profiler=profiler)
            files = discovery.files
            all_files = discovery.all_files
            files_total = discovery.total_files
            st.files = len(files)
            st.meta["all_files"] = len(all_files)
            st.meta["total_files"] = files_total
            st.meta["manifests"] = len(discovery.manifests)
            st.meta["skipped"] = dict(discovery.skipped_counts)
        # The scanner's own outputs (perf-scan-*.json reports, the
        # scan database when it lives inside the project) are not
        # project content: drop them from the rule-run lists, or a
        # previous scan's report would be scanned as a source file
        # and invalidate the cache on every re-scan.
        files = [f for f in files
                 if not _is_scan_artifact(root, f, db_path)]
        all_files = [f for f in all_files
                     if not _is_scan_artifact(root, f, db_path)]
        discovery.manifests = [
            m for m in discovery.manifests
            if not _is_scan_artifact(root, m, db_path)]
        # discovery_all_files / count_all_files no longer walk the
        # tree themselves — they are folded into the single pass
        # above (recorded at zero duration, with a note, so the
        # report keeps the same stage names the cache phase reads).
        profiler.record("discovery_all_files", 0.0, files=len(all_files),
                        status="ok",
                        note="folded into the single-pass discovery stage")
        profiler.record("count_all_files", 0.0, files=files_total,
                        status="ok",
                        note="folded into the single-pass discovery stage")
        store.set_files_scanned(conn, scan_id, len(files), files_total)
        # 3D backend: one file_discovered event per file, as the
        # discovery actually happens — the 3D inventory is built from
        # these, not from a post-hoc list.
        for rel_path in files:
            rel_posix = Path(rel_path).as_posix()
            try:
                size = (root / rel_posix).stat().st_size
            except OSError:
                size = None
            _emit_event(on_event, "file_discovered", {
                "file_id": rel_posix, "file_path": rel_posix,
                "language": _language_for_cache(rel_posix),
                "stage": "discovery", "status": "completed",
                "metadata": {"size": size}})

        # ---- Cache: project identity + whole-project fingerprint ----
        # The fingerprint covers EVERY file in the working copy (not
        # just the rule-run list): the external tools read docs,
        # lockfiles and workflow YAML too, so a change to any of them
        # must invalidate the whole-scan reuse. A byte-identical
        # project reuses the previous scan's findings wholesale.
        if use_cache:
            try:
                from . import cache as cache_mod

                resolved_project_id = (
                    project_id
                    or cache_mod.project_id_for_source(source, source_type))
                cache_summary["project_id"] = resolved_project_id
                with profiler.stage("cache_fingerprint") as st:
                    # The DB lives next to the project in tests (and
                    # sometimes in real use); WAL mode leaves
                    # scan.db-wal / scan.db-shm sidecars beside it.
                    # They are scanner artifacts, not project content
                    # — excluding only the DB file itself let a
                    # warm scan see the sidecars as "changed files"
                    # and miss the reuse (2026-12-02).
                    db_resolved = Path(db_path).resolve()
                    project_fps = cache_mod.fingerprint_project(
                        root, exclude_files={
                            db_resolved,
                            Path(str(db_resolved) + "-wal"),
                            Path(str(db_resolved) + "-shm"),
                        })
                    project_fp_hash = cache_mod.project_fingerprint_hash(
                        project_fps)
                    manifest_hash = _manifest_hash(
                        project_fps, discovery.manifests)
                    st.files = len(project_fps)
                cache_obj = cache_mod.Cache(conn)
                # Phase 12: Deep never reuses a whole-scan result —
                # it always validates from scratch. Other modes look
                # up under their own mode (see cache.lookup_project):
                # a Quick row can only satisfy another Quick scan.
                reused_scan_id = None
                if modes.uses_whole_scan_cache(mode):
                    reused_scan_id = cache_obj.lookup_project(
                        resolved_project_id, project_fp_hash, mode=mode)
                if reused_scan_id is not None:
                    reused = store.get_scan_summary(conn, reused_scan_id)
                    if reused is not None and reused.get("status") == "done":
                        total_reused = reused["total_findings"]
                        store.mark_scan_reused(
                            conn, scan_id, reused_scan_id, len(files),
                            files_total, total_reused)
                        file_states = {
                            Path(f).as_posix(): FILE_STATE_REUSED
                            for f in files
                        }
                        # 3D backend: the warm scan reuses everything,
                        # so every file's per-file stages complete as
                        # reused — the events still describe what
                        # happened (a reuse, not a re-analysis).
                        # Except files that carry a SYNTAX finding in
                        # the reused scan: they still do not parse, so
                        # their AST stage reports failed with the real
                        # error, exactly as on a fresh scan.
                        _publish_file_stages(
                            [Path(f).as_posix() for f in files],
                            FILE_STATE_REUSED,
                            syntax_failed={
                                rel: err
                                for rel, msg in conn.execute(
                                    "SELECT file, message FROM findings"
                                    " WHERE scan_id = ? AND rule_id ="
                                    " 'SYNTAX'", (reused_scan_id,)).fetchall()
                                for err in [_syntax_error_for(
                                    rel, [type("F", (), {
                                        "rule_id": "SYNTAX",
                                        "message": msg})()])]
                                if err is not None})
                        cache_summary.update({
                            "hits": len(files), "misses": 0,
                            "hit_rate": 1.0, "analyzed": 0,
                            "reused": len(files), "warm_reuse": True,
                            "warm_reuse_scan_id": reused_scan_id,
                        })
                        profiler.cache_hits = len(files)
                        profiler.cache_misses = 0
                        profiler.cache_note = (
                            "warm scan: project unchanged since scan "
                            f"{reused_scan_id}; all {len(files)} files "
                            "reused from cache, no re-analysis")
                        warnings.append(
                            f"No changes since scan {reused_scan_id} — "
                            "reused cached results.")
                        files_with = conn.execute(
                            "SELECT COUNT(DISTINCT file) FROM findings"
                            " WHERE scan_id = ?", (reused_scan_id,),
                        ).fetchone()[0]
                        # 3D backend: a warm scan reuses everything, so
                        # the later stages complete instantly via the
                        # cache — report them (no cancel check: the
                        # scan is already done) so the caller's stage
                        # machine sees the full sequence and no stage
                        # is left "running" forever.
                        _report(progress_callback, None,
                                "Parsing code", 2, len(files), total_reused)
                        _report(progress_callback, None,
                                "Running own rules", 3, len(files),
                                total_reused)
                        _report(progress_callback, None,
                                "Checking dependencies", 4, len(files),
                                total_reused)
                        _report(progress_callback, None,
                                "Running external tools", 5, len(files),
                                total_reused)
                        _report(progress_callback, None,
                                "Saving results", 6, len(files), total_reused)
                        _report(progress_callback, None,
                                "Done", 7, len(files), total_reused)
                        stored = store.StoredFindings(
                            db_path, scan_id, total=total_reused,
                            reused_from=reused_scan_id)
                        conn.close()
                        perf_path = _finish_report(total_reused)
                        return {
                            "scan_id": scan_id, "source": source,
                            "files_scanned": len(files),
                            "files_total": files_total,
                            "files_with_findings": files_with,
                            "findings": stored,
                            "counts": stored.counts(),
                            "warnings": warnings,
                            "performance": profiler.report(),
                            "performance_path": (
                                str(perf_path) if perf_path else None),
                            "cache": cache_summary,
                            "file_states": file_states,
                            "mode": mode, "skipped_checks": skipped_checks,
                            "full_audit": full_audit,
                        }
            except Exception as exc:  # a cache failure must not kill the scan
                logger.warning("cache unavailable, running uncached: %s", exc)
                warnings.append(f"cache unavailable ({exc}); ran uncached.")
                cache_obj = None
                resolved_project_id = None
                project_fps = None
                project_fp_hash = None

        # The streaming writer (Phase 10): both tracks write through
        # it. It shares the cache's lock when a cache exists, so the
        # tools track's writes and the own-rules track's cache writes
        # serialise on the one shared connection instead of racing it.
        writer = store.FindingWriter(
            conn, scan_id,
            lock=(cache_obj._lock if cache_obj is not None else None),
            on_finding=_on_finding)

        # ---- Track B launch (Phase 9) ----
        # The external tools start NOW, in parallel with Track A
        # (own rules + dependency checks below) — a slow Semgrep no
        # longer waits for parsing, and parsing no longer waits for
        # the tools. Track B gets its own DB connection + Cache
        # instance (WAL mode: concurrent readers/writers are fine).
        track_b_thread = threading.Thread(
            target=_track_b, name="codescope-tools", daemon=True)
        track_b_thread.start()

        # 1. Own rules (R1-R10, B1-B6, SYNTAX) — guarded, other wave's modules.
        # Both stage reports go before the guarded block: the symbol-table
        # build ("Parsing code") is fast, and reporting inside the block
        # would put the callback inside an ``except Exception`` guard.
        _report(progress_callback, should_cancel,
                "Parsing code", 2, len(files), _live_findings())
        _report(progress_callback, should_cancel,
                "Running own rules", 3, len(files), _live_findings())
        if rules_mod is not None and symbol_table_mod is not None:
            try:
                # Incremental own-rules path (Phase 4 / 11): files
                # whose content hash matches a cached entry are NOT
                # re-read or re-parsed — their symbol record and
                # per-file findings are reused. Changed files are
                # parsed once (Phase 5 context, changed files only)
                # and their fresh records stored. Cross-file rules
                # always re-run on the assembled table (never
                # narrowed, never cached).
                from . import scan_context as scan_context_mod

                rel_files = [Path(f).as_posix() for f in files]
                changed: list[str] = list(rel_files)
                reused_entries: dict[str, dict] = {}
                fp_map: dict[str, tuple[str, int] | None] = {}
                if cache_obj is not None and use_cache:
                    with profiler.stage("cache_lookup") as st:
                        fp_map = _fingerprint_files(
                            root, rel_files, profiler=profiler)
                        for rel in rel_files:
                            entry = fp_map.get(rel)
                            if entry is None:
                                continue  # unreadable: changed + failed
                            sha, _size = entry
                            cached = cache_obj.lookup_file(
                                resolved_project_id, rel, sha,
                                commit=False)
                            if cached is not None:
                                reused_entries[rel] = cached
                        changed = [rel for rel in rel_files
                                   if rel not in reused_entries]
                        st.files = len(reused_entries)
                        st.meta["reused"] = len(reused_entries)
                        st.meta["changed"] = len(changed)
                    cache_obj.flush()  # one commit for all LRU touches
                    # Deleted / renamed files drop their cache entries.
                    previously_cached = cache_obj.cached_rels(
                        resolved_project_id)
                    cache_obj.purge_missing(
                        resolved_project_id, set(rel_files))
                    cache_summary["deleted"] = len(
                        previously_cached - set(rel_files))
                elif cache_obj is not None:
                    # Full re-analysis (use_cache=False): fingerprints
                    # come from the parse context below, for storing.
                    pass
                with profiler.stage("parse_context") as st:
                    context = scan_context_mod.build_scan_context(
                        root, changed, profiler=profiler)
                    st.files = len(changed)
                    st.n_bytes = context.total_bytes
                if cache_obj is not None and not use_cache:
                    # Full re-analysis: per-file sizes for the fresh
                    # cache entries (hashes come from the context).
                    fp_map = {}
                    for rel, sha in context.fingerprints.items():
                        try:
                            size = (root / rel).stat().st_size
                        except OSError:
                            size = 0
                        fp_map[rel] = (sha, size)
                with profiler.stage("symbol_table") as st:
                    if changed:
                        table = symbol_table_mod.build(
                            root, changed, all_files=all_files,
                            profiler=profiler, context=context)
                    else:
                        # Nothing changed on disk since the cache was
                        # filled, but the whole-project fingerprint
                        # differed (e.g. a non-rule file changed) —
                        # the table is assembled purely from records.
                        table = symbol_table_mod.build(
                            root, [], all_files=all_files,
                            profiler=profiler, context=context)
                    st.files = len(files)
                    for rel, entry in reused_entries.items():
                        table.load_file_record(
                            entry["symbol_record"], rebuild=False)
                    if reused_entries:
                        table.rebuild_derived()
                # There is no lexical stage in a real scan:
                # parser.tokenize_python exists but nothing in the
                # pipeline calls it (recorded, not timed).
                profiler.record(
                    "lexical_analysis", 0.0, status="not_used",
                    note="tokenize_python exists but the scan pipeline "
                         "never calls it — no lexical stage in a real scan")
                rule_errors: list = []
                # Per-file rules run ONLY on changed files, on the
                # finished whole-project table (B3 needs same-file
                # defs; B1 needs the file's imports — both are in the
                # assembled table). Reused files contribute their
                # cached findings. Both stream to the writer (Phase
                # 10); per_file_by_rel is still built — the cache
                # store below needs each changed file's findings.
                fresh_per_file = rules_mod.run_per_file_rules(
                    root, changed, table, profiler=profiler,
                    context=context, rule_errors=rule_errors)
                per_file_by_rel: dict[str, list[Finding]] = {}
                for f in fresh_per_file:
                    per_file_by_rel.setdefault(f.file, []).append(f)
                for rel, entry in reused_entries.items():
                    per_file_by_rel[rel] = [
                        Finding.from_dict(d) for d in entry["findings"]
                    ]
                for flist in per_file_by_rel.values():
                    writer.add(flist)
                # Cross-file rules ALWAYS re-run project-wide, and
                # stream rule-by-rule through the sink (R3 alone is
                # ~100 MB of messages on synth-huge — holding them
                # all was the peak-RSS problem).
                rules_mod.run_cross_file_rules(
                    table, profiler=profiler, rule_errors=rule_errors,
                    sink=writer.add)
                for stage_name, exc in rule_errors:
                    warnings.append(
                        f"own rule {stage_name} failed "
                        f"({type(exc).__name__}: {exc}); the other rules' "
                        f"findings were kept.")
                # Affected files (Phase 11): importers / callers of
                # anything a changed file defines — the files whose
                # cross-file findings a change could move. Reported,
                # not used to narrow anything (the cross-file rules
                # re-ran project-wide regardless).
                affected: set[str] = set()
                if changed and reused_entries:
                    changed_set = set(changed)
                    for name, defs in table.functions.items():
                        if any(d.file in changed_set for d in defs):
                            affected |= table.name_callers.get(name, set())
                    for rel in changed:
                        affected |= table.reverse_imports.get(rel, set())
                    affected -= changed_set
                    affected &= set(rel_files)
                cache_summary["affected_files"] = sorted(affected)
                # File states + fresh cache entries for changed files.
                any_change = bool(changed)
                for rel in rel_files:
                    if rel in reused_entries:
                        file_states[rel] = (
                            FILE_STATE_PARTIAL if any_change
                            else FILE_STATE_REUSED)
                    elif fp_map.get(rel) is None and cache_obj is not None \
                            and use_cache:
                        file_states[rel] = FILE_STATE_FAILED
                    else:
                        file_states[rel] = FILE_STATE_FRESH
                if cache_obj is not None:
                    with profiler.stage("cache_store") as st:
                        stored = 0
                        for rel in changed:
                            entry = fp_map.get(rel)
                            if entry is None:
                                continue
                            sha, size = entry
                            record = table.file_record(rel)
                            cache_obj.store_file(
                                resolved_project_id, rel, sha, size,
                                _language_for_cache(rel), record,
                                [f.to_dict() for f in
                                 per_file_by_rel.get(rel, [])],
                                commit=False)
                            stored += 1
                        cache_obj.flush()  # one commit + eviction check
                        st.files = stored
                    # The report's fingerprint totals cover every
                    # rule file (not just the freshly parsed ones —
                    # build_scan_context overwrote them with the
                    # changed subset above).
                    if use_cache and fp_map:
                        profiler.fingerprints = {
                            rel: entry[0] for rel, entry in fp_map.items()
                            if entry is not None
                        }
                        profiler.fingerprinted_bytes = sum(
                            entry[1] for entry in fp_map.values()
                            if entry is not None)
                cache_summary["analyzed"] = len(changed)
                cache_summary["reused"] = len(reused_entries)
                # 3D backend: per-file stage completions, with the
                # cache state each file actually had; unreadable files
                # fail the AST stage and get no later stage events.
                # Files carrying a SYNTAX finding fail the AST stage
                # the same way, with the real parse error and line
                # number — a file that does not parse has no AST.
                # (Derived from the findings themselves, so reused
                # files with a cached SYNTAX finding report failed
                # too, and a Tree-sitter tooling gap — which emits no
                # SYNTAX finding — is never marked failed.)
                _publish_file_stages(
                    rel_files, lambda rel: file_states.get(rel),
                    failed_rels={
                        rel for rel in rel_files
                        if file_states.get(rel) == FILE_STATE_FAILED},
                    syntax_failed={
                        rel: err for rel in rel_files
                        for err in [_syntax_error_for(
                            rel, per_file_by_rel.get(rel, []))]
                        if err is not None})
                # The parse trees have served their purpose: drop
                # them now, so the scan does not carry 10k ASTs in
                # memory while the tools finish (the compact symbol
                # table is what survives).
                context.clear()
            except Exception as exc:  # a rule bug must not kill the scan
                warnings.append(f"core rules failed: {exc}")
                logger.warning("core rules failed: %s", exc)
        else:
            warnings.append("core rules skipped: rules/symbol_table modules "
                            "could not be imported (see log for the reason)")
            logger.warning("core rules skipped: symbol_table/rules not available")

        # 2. Future-error dependency checks (F1) — every mode except
        # Quick (Phase 12). Deep re-fetches the registry live: the
        # registry cache is bypassed, so its answers are fresh, not
        # TTL-bounded cached ones (see modes.DEEP_BYPASSED_CACHES).
        _report(progress_callback, should_cancel,
                "Checking dependencies", 4, len(files), _live_findings())
        if not modes.runs_dependency_checks(mode):
            profiler.record(
                "dependency_checks", 0.0, status="skipped",
                note="not run in quick mode — see skipped_checks")
        else:
            try:
                writer.add(future.check_dependencies(
                    root, files, profiler=profiler, warnings=warnings,
                    manifest_paths=[p.as_posix() for p in discovery.manifests],
                    cache=None if modes.bypasses_caches(mode) else cache_obj,
                    project_id=resolved_project_id))
            except Exception as exc:
                warnings.append(f"dependency check failed: {exc}")
                logger.warning("dependency check failed: %s", exc)

        # 3. External tools (Track B) — join here. The tools have
        # been running since discovery; the "Running external tools"
        # stage is reported once they finish, and the per-tool
        # progress in the meantime came through on_tool_event.
        tool_results = _join_track_b()
        _report(progress_callback, should_cancel,
                "Running external tools", 5, len(files), _live_findings())

        # 4. Finalise. Dedup is incremental (FindingWriter) — the
        # stage is recorded, not re-run. The writer flushes, the
        # Trivy/uv warning reads the stored rows, and finish()
        # marks the scan done (the tiered-durability boundary).
        _report(progress_callback, should_cancel,
                "Saving results", 6, len(files), _live_findings())
        with profiler.stage("dedup") as st:
            st.findings = writer.stored
            st.meta["note"] = ("incremental dedup in FindingWriter; "
                               "no whole-list dedup pass")
        writer.flush()
        _warn_trivy_uv_lock(conn, scan_id, warnings)
        with profiler.stage("sqlite_persistence") as st:
            total = writer.finish()
            st.findings = total
            st.meta["note"] = ("findings streamed in batches during the"
                               " scan; this stage is only the final flush")
        # Record this scan as the findings source for its whole-project
        # fingerprint, so a no-change re-scan reuses it (Phase 4).
        # Phase 12: Deep never stores a whole-scan row — it always
        # validates from scratch, so no later scan can reuse a Deep
        # result as if it were a Standard one. Other modes store
        # under their own mode (see cache.store_project).
        if (cache_obj is not None and project_fp_hash is not None
                and modes.uses_whole_scan_cache(mode)):
            cache_obj.store_project(
                resolved_project_id, project_fp_hash, scan_id,
                manifest_hash=manifest_hash, mode=mode)
    except tools.ToolCancelled as exc:
        # Cancel / watchdog kill from Track B: the tool subprocesses
        # are already dead; drop the partial findings and report the
        # terminal state the caller expects.
        if exc.reason == "timeout":
            if writer is not None:
                writer.discard(
                    "failed",
                    f"Scan exceeded the {SCAN_TIMEOUT_SECONDS // 60}-minute"
                    " cap and was stopped.")
            conn.close()
            _finish_report()
            raise TimeoutError(
                f"Scan exceeded the {SCAN_TIMEOUT_SECONDS // 60}-minute cap"
                " and was stopped.")
        if writer is not None:
            writer.discard("cancelled", "Scan cancelled.")
        conn.close()
        _finish_report()
        raise ScanCancelled("Scan cancelled.")
    except ScanCancelled:
        # The scan row was created before the pipeline started; mark it
        # cancelled (not failed — the user asked for this) and re-raise
        # so the caller can mark the job cancelled too.
        _cancel_track_b("cancelled")
        if writer is not None:
            writer.discard("cancelled", "Scan cancelled.")
        else:
            conn.execute(
                "UPDATE scans SET status = 'cancelled',"
                " finished_at = datetime('now') WHERE id = ?", (scan_id,),
            )
            conn.commit()
        conn.close()
        _finish_report()
        raise
    except TimeoutError:
        _cancel_track_b("timeout")
        if writer is not None:
            writer.discard(
                "failed",
                f"Scan exceeded the {SCAN_TIMEOUT_SECONDS // 60}-minute cap"
                " and was stopped.")
        else:
            conn.execute(
                "UPDATE scans SET status = 'failed',"
                " finished_at = datetime('now') WHERE id = ?", (scan_id,),
            )
            conn.commit()
        conn.close()
        _finish_report()
        raise
    except Exception as exc:
        # An unexpected failure must never leave the scan row stuck
        # "running" (the old code left it; the server had to guess).
        _cancel_track_b("cancelled")
        if writer is not None:
            writer.discard("failed", f"{type(exc).__name__}: {exc}")
        else:
            conn.execute(
                "UPDATE scans SET status = 'failed',"
                " finished_at = datetime('now') WHERE id = ?", (scan_id,),
            )
            conn.commit()
        conn.close()
        _finish_report()
        raise
    files_with_findings = conn.execute(
        "SELECT COUNT(DISTINCT file) FROM findings WHERE scan_id = ?",
        (scan_id,),
    ).fetchone()[0]
    conn.close()
    # Findings are saved and the scan row says 'done'; the final report
    # carries no cancel check — a cancel arriving here must not un-do
    # a finished scan.
    _report(progress_callback, None, "Done", 7, len(files), total)
    # Profiler cache counters: real hits / misses (file cache +
    # registry cache), with a note saying what the counts cover.
    if cache_obj is not None:
        cache_summary["hits"] = cache_obj.file_hits
        cache_summary["misses"] = cache_obj.file_misses
        cache_summary["registry_hits"] = cache_obj.registry_hits
        cache_summary["registry_misses"] = cache_obj.registry_misses
        total_cache = cache_obj.file_hits + cache_obj.file_misses
        cache_summary["hit_rate"] = round(
            cache_obj.file_hits / total_cache, 4) if total_cache else None
        cache_summary["tool_cached"] = sum(
            (r.get("cached_findings") or 0) for r in tool_results.values())
        profiler.cache_hits = (
            cache_obj.file_hits + cache_obj.registry_hits)
        profiler.cache_misses = (
            cache_obj.file_misses + cache_obj.registry_misses)
        profiler.cache_note = (
            f"file cache: {cache_obj.file_hits} hits / "
            f"{cache_obj.file_misses} misses; registry cache: "
            f"{cache_obj.registry_hits} hits / "
            f"{cache_obj.registry_misses} misses; "
            f"{cache_summary['reused']} files reused, "
            f"{cache_summary['analyzed']} freshly analyzed; "
            f"{cache_summary['tool_cached']} tool findings reused from cache")
    perf_path = _finish_report()

    stored_findings = store.StoredFindings(db_path, scan_id, total=total)
    return {
        "scan_id": scan_id,
        "source": source,
        "files_scanned": len(files),
        "files_total": files_total,
        "files_with_findings": files_with_findings,
        "findings": stored_findings,
        "counts": stored_findings.counts(),
        "warnings": warnings,
        "performance": profiler.report(),
        "performance_path": str(perf_path) if perf_path else None,
        "cache": cache_summary,
        "file_states": file_states,
        "mode": mode, "skipped_checks": skipped_checks,
        "full_audit": full_audit,
    }




# Inputs: db_path, previous_scan_id, work_dir, use_cache, progress_callback, should_cancel,
# profiler, mode, on_event, on_scan_id. Returns dict. Raises ValueError.
def rescan(db_path, previous_scan_id: int, work_dir,
           use_cache: bool = True, progress_callback=None,
           should_cancel=None, profiler=None,
           mode: str | None = None, on_event=None,
           on_scan_id=None) -> dict:
    """Incrementally re-scan a working copy and diff against a previous scan.

    This is the Phase 11 verification path behind ``codescope rescan``
    (CLI) and ``POST /api/scans/{job_id}/rescan`` (API): the working
    copy is scanned directly (no ZIP round-trip — the old zip step
    changed the project identity on every rescan and hid cache hits),
    with the previous scan's project identity inherited so its cache
    entries apply. Changed files are re-analysed, unchanged files
    reuse their cached records, cross-file rules and external tools
    re-run project-wide, and the result is diffed against the
    previous scan's findings (same key as
    :func:`codescope.fixer.rescan_compare`: file + rule + normalised
    message — a fix that shifts lines does not count as resolved
    unless the finding is really gone).

    ``mode`` (Phase 12) defaults to the previous scan's mode, so a
    re-scan re-checks with the same coverage the first scan had; an
    explicit mode re-scans in that mode instead. ``on_event`` (3D
    backend) is forwarded to :func:`scan`, so a verification rescan
    publishes its own events under the same job. Returns the
    :func:`scan` result dict plus ``comparison``, ``resolved`` and
    ``remaining``. ``use_cache=False`` forces a full re-analysis
    (the fallback when incremental validation is not sound, or when
    the caller asks for it). Raises ValueError when the previous
    scan does not exist.
    """
    from . import cache as cache_mod
    from . import fixer

    work_dir = Path(work_dir)
    if not work_dir.is_dir():
        raise ValueError(f"working copy not found: {work_dir}")
    # The previous scan's project identity: a rescan is the SAME
    # project, so it inherits the identity (and the cache entries)
    # even when the original scan came from a ZIP.
    conn = store.init_db(db_path)
    try:
        previous = store.get_scan(conn, previous_scan_id)
        if previous is None:
            raise ValueError(f"no scan with id {previous_scan_id}")
        if mode is None:
            # Phase 12: a re-scan keeps the previous scan's mode
            # unless the caller names another one.
            mode = previous.get("mode") or "standard"
        mode = modes.validate_mode(mode)
        row = conn.execute(
            "SELECT project_id FROM project_cache WHERE scan_id = ?",
            (previous_scan_id,),
        ).fetchone()
        inherited_project_id = row[0] if row else None
        if inherited_project_id is None:
            # Scans predating the cache have no project_cache row:
            # fall back to the identity of the working-copy path.
            inherited_project_id = cache_mod.project_id_for_source(
                str(work_dir), "local")
    finally:
        conn.close()
    result = scan(str(work_dir), db_path=db_path,
                  progress_callback=progress_callback,
                  should_cancel=should_cancel, profiler=profiler,
                  use_cache=use_cache, project_id=inherited_project_id,
                  previous_scan_id=previous_scan_id, mode=mode,
                  on_event=on_event, on_scan_id=on_scan_id)
    comparison = fixer.rescan_compare(
        db_path, previous_scan_id, result["scan_id"])
    result["comparison"] = comparison
    result["resolved"] = comparison["resolved"]
    result["remaining"] = comparison["remaining"]
    result["before_scan_id"] = previous_scan_id
    result["after_scan_id"] = result["scan_id"]
    return result


__all__ = ["scan", "rescan", "ScanCancelled", "STAGES"]
