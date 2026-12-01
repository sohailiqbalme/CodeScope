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

import logging
import shutil
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

from . import future, normalizer, profiler as profiler_mod, store, tools
from .config import EXCLUDE_DIRS, MANIFEST_FILES, SOURCE_EXTENSIONS, TOOL_TIMEOUT
from .models import Finding, dedup_findings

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


class ScanCancelled(Exception):
    """Raised when a scan is cancelled via ``should_cancel``.

    It propagates out of scan() (never caught by the per-stage
    ``except Exception`` guards — every progress report happens
    outside them) so the caller can mark the job cancelled.
    """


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


def _is_url(source: str) -> bool:
    return source.startswith(("http://", "https://", "git@"))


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
            if not str(target).startswith(str(work.resolve())):
                raise ValueError(f"unsafe ZIP entry: {member.filename}")
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member) as src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out)
    return work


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


def _language_for_cache(rel: str) -> str | None:
    """Language label for a cached file (from its suffix)."""
    return SOURCE_EXTENSIONS.get(Path(rel).suffix.lower())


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


def _warn_trivy_uv_lock(findings: list[Finding], warnings: list[str]) -> None:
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
    """
    osv_uv = sum(
        1 for f in findings
        if f.tool == "osv" and f.file.endswith("uv.lock")
    )
    trivy_uv = sum(
        1 for f in findings
        if f.tool == "trivy" and f.file.endswith("uv.lock")
    )
    if osv_uv and not trivy_uv:
        warnings.append(
            f"Trivy reports no vulnerabilities in uv.lock, but "
            f"OSV-Scanner found {osv_uv} there. Trivy 0.76.2 parses "
            f"uv.lock but matches no vulnerabilities against it "
            f"(verified 2026-12-01, current vulnerability DB) — the "
            f"OSV number is the one to trust for that file."
        )


def scan(source: str, db_path, work_root=None, progress_callback=None,
         should_cancel=None, profiler=None, use_cache=True,
         project_id=None, previous_scan_id=None) -> dict:
    """Run a full scan and persist it. Returns the summary dict:

    {scan_id, source, files_scanned, files_total,
     files_with_findings, findings, counts, warnings,
     performance, performance_path, cache, file_states}
    where findings is a list of Finding objects and counts is
    {"severity": {...}, "category": {...}}.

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

    Cancellation / timeout limits, stated honestly: the checks run
    BETWEEN stages only. A scan stuck inside one stage — a slow
    ``git clone`` (bounded by its own 300 s timeout) or one external
    tool call (bounded by TOOL_TIMEOUT) — finishes that call first,
    then aborts at the next stage boundary.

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
    """
    warnings: list[str] = []
    if profiler is None:
        profiler = profiler_mod.ScanProfiler(source=source)
    with profiler.stage("db_init"):
        conn = store.init_db(db_path)
    source_type = "github" if _is_url(source) else \
        "zip" if str(source).endswith(".zip") else "local"
    scan_id = store.create_scan(conn, source, source_type)
    profiler.scan_id = scan_id
    files: list = []
    findings: list[Finding] = []
    files_total = 0
    # Cache state (Phase 4 / 11): filled in after discovery; the
    # defaults describe a scan that ran with the cache off.
    cache_obj = None
    resolved_project_id: str | None = None
    project_fp_hash: str | None = None
    manifest_hash: str | None = None
    file_states: dict[str, str] = {}
    cache_summary: dict = {
        "hits": 0, "misses": 0, "registry_hits": 0, "registry_misses": 0,
        "hit_rate": None, "analyzed": 0, "reused": 0, "deleted": 0,
        "affected_files": [], "project_id": None,
        "warm_reuse": False, "warm_reuse_scan_id": None,
    }

    def _finish_report() -> Path | None:
        """Write the profiler report next to the DB; return its path."""
        profiler.set_totals(files=len(files),
                            n_bytes=profiler.fingerprinted_bytes,
                            findings=len(findings))
        try:
            return profiler.write_json(
                Path(db_path).parent / f"perf-scan-{scan_id}.json")
        except OSError as exc:
            logger.warning("could not write performance report: %s", exc)
            return None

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
        findings = []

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
                    project_fps = cache_mod.fingerprint_project(
                        root, exclude_files={Path(db_path).resolve()})
                    project_fp_hash = cache_mod.project_fingerprint_hash(
                        project_fps)
                    manifest_hash = _manifest_hash(
                        project_fps, discovery.manifests)
                    st.files = len(project_fps)
                cache_obj = cache_mod.Cache(conn)
                reused_scan_id = cache_obj.lookup_project(
                    resolved_project_id, project_fp_hash)
                if reused_scan_id is not None:
                    reused = store.get_scan(conn, reused_scan_id)
                    if reused is not None and reused.get("status") == "done":
                        findings = [Finding.from_dict(f)
                                    for f in reused["findings"]]
                        store.mark_scan_reused(
                            conn, scan_id, reused_scan_id, len(files),
                            files_total, len(findings))
                        file_states = {
                            Path(f).as_posix(): FILE_STATE_REUSED
                            for f in files
                        }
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
                        conn.close()
                        perf_path = _finish_report()
                        counts = {
                            "severity": dict(Counter(
                                f.severity for f in findings)),
                            "category": dict(Counter(
                                f.category for f in findings)),
                        }
                        return {
                            "scan_id": scan_id, "source": source,
                            "files_scanned": len(files),
                            "files_total": files_total,
                            "files_with_findings": len(
                                {f.file for f in findings if f.file}),
                            "findings": findings, "counts": counts,
                            "warnings": warnings,
                            "performance": profiler.report(),
                            "performance_path": (
                                str(perf_path) if perf_path else None),
                            "cache": cache_summary,
                            "file_states": file_states,
                        }
            except Exception as exc:  # a cache failure must not kill the scan
                logger.warning("cache unavailable, running uncached: %s", exc)
                warnings.append(f"cache unavailable ({exc}); ran uncached.")
                cache_obj = None
                resolved_project_id = None
                project_fp_hash = None

        # 1. Own rules (R1-R10, B1-B6, SYNTAX) — guarded, other wave's modules.
        # Both stage reports go before the guarded block: the symbol-table
        # build ("Parsing code") is fast, and reporting inside the block
        # would put the callback inside an ``except Exception`` guard.
        _report(progress_callback, should_cancel,
                "Parsing code", 2, len(files), 0)
        _report(progress_callback, should_cancel,
                "Running own rules", 3, len(files), 0)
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
                # cached findings.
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
                for rel, flist in per_file_by_rel.items():
                    findings.extend(flist)
                # Cross-file rules ALWAYS re-run project-wide.
                findings.extend(rules_mod.run_cross_file_rules(
                    table, profiler=profiler, rule_errors=rule_errors))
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
                # The parse trees have served their purpose: drop
                # them before the long external-tools stage, so the
                # scan does not carry 10k ASTs in memory (the compact
                # symbol table is what survives).
                context.clear()
            except Exception as exc:  # a rule bug must not kill the scan
                warnings.append(f"core rules failed: {exc}")
                logger.warning("core rules failed: %s", exc)
        else:
            warnings.append("core rules skipped: rules/symbol_table modules "
                            "could not be imported (see log for the reason)")
            logger.warning("core rules skipped: symbol_table/rules not available")

        # 2. Future-error dependency checks (F1).
        _report(progress_callback, should_cancel,
                "Checking dependencies", 4, len(files), len(findings))
        try:
            findings.extend(future.check_dependencies(
                root, files, profiler=profiler, warnings=warnings,
                manifest_paths=[p.as_posix() for p in discovery.manifests],
                cache=cache_obj, project_id=resolved_project_id))
        except Exception as exc:
            warnings.append(f"dependency check failed: {exc}")
            logger.warning("dependency check failed: %s", exc)

        # 3. External tools + normalisation.
        _report(progress_callback, should_cancel,
                "Running external tools", 5, len(files), len(findings))
        try:
            tool_results = tools.run_all(root, timeout=TOOL_TIMEOUT,
                                         profiler=profiler)
        except Exception as exc:
            warnings.append(f"tool run failed: {exc}")
            tool_results = {}
            logger.warning("tool run failed: %s", exc)
        for tool_name, result in tool_results.items():
            if result.get("skipped_reason"):
                warnings.append(f"{tool_name} skipped: {result['skipped_reason']}")
                continue
            try:
                with profiler.stage(f"normalize_{tool_name}") as st:
                    stdout = result.get("stdout") or ""
                    st.n_bytes = len(stdout)
                    tool_findings = normalizer.normalize(
                        tool_name, stdout, root)
                    st.findings = len(tool_findings)
                    findings.extend(tool_findings)
            except Exception as exc:  # normalizer itself never raises, belt & braces
                warnings.append(f"normalizer failed for {tool_name}: {exc}")

        # 4. Dedup, save, summarise.
        _report(progress_callback, should_cancel,
                "Saving results", 6, len(files), len(findings))
        with profiler.stage("dedup") as st:
            findings = dedup_findings(findings)
            st.findings = len(findings)
        _warn_trivy_uv_lock(findings, warnings)
        with profiler.stage("sqlite_persistence") as st:
            store.save_findings(conn, scan_id, findings)
            st.findings = len(findings)
        # Record this scan as the findings source for its whole-project
        # fingerprint, so a no-change re-scan reuses it (Phase 4).
        if cache_obj is not None and project_fp_hash is not None:
            cache_obj.store_project(
                resolved_project_id, project_fp_hash, scan_id,
                manifest_hash=manifest_hash)
    except ScanCancelled:
        # The scan row was created before the pipeline started; mark it
        # cancelled (not failed — the user asked for this) and re-raise
        # so the caller can mark the job cancelled too.
        conn.execute(
            "UPDATE scans SET status = 'cancelled',"
            " finished_at = datetime('now') WHERE id = ?", (scan_id,),
        )
        conn.commit()
        conn.close()
        _finish_report()
        raise
    except TimeoutError:
        conn.execute(
            "UPDATE scans SET status = 'failed',"
            " finished_at = datetime('now') WHERE id = ?", (scan_id,),
        )
        conn.commit()
        conn.close()
        _finish_report()
        raise
    conn.close()
    # Findings are saved and the scan row says 'done'; the final report
    # carries no cancel check — a cancel arriving here must not un-do
    # a finished scan.
    _report(progress_callback, None, "Done", 7, len(files), len(findings))
    # Profiler cache counters: real hits / misses (file cache +
    # registry cache), with a note saying what the counts cover.
    if cache_obj is not None:
        cache_summary["hits"] = cache_obj.file_hits
        cache_summary["misses"] = cache_obj.file_misses
        cache_summary["registry_hits"] = cache_obj.registry_hits
        cache_summary["registry_misses"] = cache_obj.registry_misses
        total = cache_obj.file_hits + cache_obj.file_misses
        cache_summary["hit_rate"] = round(
            cache_obj.file_hits / total, 4) if total else None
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
            f"{cache_summary['analyzed']} freshly analyzed")
    perf_path = _finish_report()

    counts = {
        "severity": dict(Counter(f.severity for f in findings)),
        "category": dict(Counter(f.category for f in findings)),
    }
    return {
        "scan_id": scan_id,
        "source": source,
        "files_scanned": len(files),
        "files_total": files_total,
        "files_with_findings": len({f.file for f in findings if f.file}),
        "findings": findings,
        "counts": counts,
        "warnings": warnings,
        "performance": profiler.report(),
        "performance_path": str(perf_path) if perf_path else None,
        "cache": cache_summary,
        "file_states": file_states,
    }


def rescan(db_path, previous_scan_id: int, work_dir,
           use_cache: bool = True, progress_callback=None,
           should_cancel=None, profiler=None) -> dict:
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

    Returns the :func:`scan` result dict plus ``comparison``,
    ``resolved`` and ``remaining``. ``use_cache=False`` forces a full
    re-analysis (the fallback when incremental validation is not
    sound, or when the caller asks for it). Raises ValueError when
    the previous scan does not exist.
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
                  previous_scan_id=previous_scan_id)
    comparison = fixer.rescan_compare(
        db_path, previous_scan_id, result["scan_id"])
    result["comparison"] = comparison
    result["resolved"] = comparison["resolved"]
    result["remaining"] = comparison["remaining"]
    result["before_scan_id"] = previous_scan_id
    result["after_scan_id"] = result["scan_id"]
    return result


__all__ = ["scan", "rescan", "ScanCancelled", "STAGES"]
