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

from . import future, normalizer, store, tools
from .config import EXCLUDE_DIRS, SOURCE_EXTENSIONS, TOOL_TIMEOUT
from .models import Finding, dedup_findings

logger = logging.getLogger(__name__)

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


def _discover_files(root: Path) -> list[Path]:
    """Relative source + manifest files under root, skipping EXCLUDE_DIRS."""
    if input_mod is not None:
        return [Path(p) for p in input_mod.discover_files(root)]
    found: list[Path] = []
    manifest_names = {"requirements.txt", "package.json", "pom.xml", "go.mod"}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in EXCLUDE_DIRS for part in path.relative_to(root).parts):
            continue
        rel = path.relative_to(root)
        if path.suffix.lower() in SOURCE_EXTENSIONS or rel.name in manifest_names:
            found.append(rel)
    return found


def scan(source: str, db_path, work_root=None) -> dict:
    """Run a full scan and persist it. Returns the summary dict:

    {scan_id, source, files_scanned, findings, counts, warnings}
    where findings is a list of Finding objects and counts is
    {"severity": {...}, "category": {...}}.
    """
    warnings: list[str] = []
    conn = store.init_db(db_path)
    source_type = "github" if _is_url(source) else \
        "zip" if str(source).endswith(".zip") else "local"
    scan_id = store.create_scan(conn, source, source_type)

    try:
        root, source_type, prep_warnings = _prepare_source(source, work_root)
        warnings.extend(prep_warnings)
    except Exception as exc:
        logger.warning("source preparation failed: %s", exc)
        conn.execute(
            "UPDATE scans SET status = 'failed', finished_at = datetime('now')"
            " WHERE id = ?", (scan_id,),
        )
        conn.commit()
        conn.close()
        return {
            "scan_id": scan_id, "source": source, "files_scanned": 0,
            "findings": [], "counts": {"severity": {}, "category": {}},
            "warnings": warnings + [f"source preparation failed: {exc}"],
        }

    files = _discover_files(root)
    store.set_files_scanned(conn, scan_id, len(files))
    findings: list[Finding] = []

    # 1. Own rules (R1-R10, B1-B6, SYNTAX) — guarded, other wave's modules.
    if rules_mod is not None and symbol_table_mod is not None:
        try:
            table = symbol_table_mod.build(root, files)
            findings.extend(rules_mod.run_all(root, files, table))
        except Exception as exc:  # a rule bug must not kill the scan
            warnings.append(f"core rules failed: {exc}")
            logger.warning("core rules failed: %s", exc)
    else:
        warnings.append("core rules skipped: rules/symbol_table modules "
                        "could not be imported (see log for the reason)")
        logger.warning("core rules skipped: symbol_table/rules not available")

    # 2. Future-error dependency checks (F1).
    try:
        findings.extend(future.check_dependencies(root, files))
    except Exception as exc:
        warnings.append(f"dependency check failed: {exc}")
        logger.warning("dependency check failed: %s", exc)

    # 3. External tools + normalisation.
    try:
        tool_results = tools.run_all(root, timeout=TOOL_TIMEOUT)
    except Exception as exc:
        warnings.append(f"tool run failed: {exc}")
        tool_results = {}
        logger.warning("tool run failed: %s", exc)
    for tool_name, result in tool_results.items():
        if result.get("skipped_reason"):
            warnings.append(f"{tool_name} skipped: {result['skipped_reason']}")
            continue
        try:
            findings.extend(
                normalizer.normalize(tool_name, result.get("stdout") or "", root)
            )
        except Exception as exc:  # normalizer itself never raises, belt & braces
            warnings.append(f"normalizer failed for {tool_name}: {exc}")

    # 4. Dedup, save, summarise.
    findings = dedup_findings(findings)
    store.save_findings(conn, scan_id, findings)
    conn.close()

    counts = {
        "severity": dict(Counter(f.severity for f in findings)),
        "category": dict(Counter(f.category for f in findings)),
    }
    return {
        "scan_id": scan_id,
        "source": source,
        "files_scanned": len(files),
        "findings": findings,
        "counts": counts,
        "warnings": warnings,
    }


__all__ = ["scan"]
