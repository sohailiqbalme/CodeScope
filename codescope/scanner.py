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
         should_cancel=None, profiler=None) -> dict:
    """Run a full scan and persist it. Returns the summary dict:

    {scan_id, source, files_scanned, files_total,
     files_with_findings, findings, counts, warnings,
     performance, performance_path}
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
                # Single-pass parse context (Phase 5): every file is
                # read, fingerprinted and parsed exactly once here;
                # the symbol table and the rules consume the stored
                # trees instead of re-reading and re-parsing. The
                # fingerprinting stage is recorded inside the build
                # (same stage name, same counts as before).
                from . import scan_context as scan_context_mod

                with profiler.stage("parse_context") as st:
                    context = scan_context_mod.build_scan_context(
                        root, files, profiler=profiler)
                    st.files = len(files)
                    st.n_bytes = context.total_bytes
                with profiler.stage("symbol_table") as st:
                    table = symbol_table_mod.build(
                        root, files, all_files=all_files, profiler=profiler,
                        context=context)
                    st.files = len(files)
                # There is no lexical stage in a real scan:
                # parser.tokenize_python exists but nothing in the
                # pipeline calls it (recorded, not timed).
                profiler.record(
                    "lexical_analysis", 0.0, status="not_used",
                    note="tokenize_python exists but the scan pipeline "
                         "never calls it — no lexical stage in a real scan")
                rule_errors: list = []
                findings.extend(rules_mod.run_all(
                    root, files, table, profiler=profiler, context=context,
                    rule_errors=rule_errors))
                for stage_name, exc in rule_errors:
                    warnings.append(
                        f"own rule {stage_name} failed "
                        f"({type(exc).__name__}: {exc}); the other rules' "
                        f"findings were kept.")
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
                manifest_paths=[p.as_posix() for p in discovery.manifests]))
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
    }


__all__ = ["scan", "ScanCancelled", "STAGES"]
