"""CodeScope — external tool runners.

Runs each of the 7 free tools ONCE on the whole working copy via subprocess
(no shell=True, no secret values passed through). A missing binary is
reported as skipped, never a crash. A non-zero exit code with usable JSON
on stdout is NOT a failure — most linters exit 1 when they find issues.

Verified commands (SETUP.md Wave 1, re-verified 2026-12-01 in this
integration pass — the research report's flags were wrong):
  semgrep:  semgrep scan --config auto --json --exclude <cache dirs> .
            (--exclude keeps .ruff_cache/.venv/node_modules/.git/
            __pycache__ out of the scan; Semgrep otherwise scans them)
  trivy:    trivy fs --format json --scanners vuln,misconfig,secret,license
            --skip-dirs .ruff_cache,.venv,node_modules,.git,__pycache__ .
  gitleaks: gitleaks dir --redact --report-format json
            --report-path <temp file outside the scanned dir> <dir>
            (--no-git does NOT exist in 8.30.1: unknown flag, exit 126.
             Without --report-path gitleaks prints NO JSON on stdout —
             the findings only exist in the report file — so the runner
             must read the report file back. The report lives in the
             system temp dir, never inside the scanned working copy.)
  ruff:     ruff check --output-format json --no-cache --exclude <cache dirs> .
            (--no-cache: ruff otherwise writes a .ruff_cache/ directory
             into the scanned working copy, which later tools in the
             same scan would then pick up as source.)
  biome:    biome check --reporter=json .
            (--format=json and --formatter=json are BOTH errors in 2.6.9.
             Diagnostics carry location.path (string) and
             location.start.{line,column}; see normalizer._parse_biome.)
  lizard:   lizard --csv .   (no JSON output exists; --csv has NO header row)
  jscpd:    jscpd . --reporters json --min-tokens 20 --output <temp dir>
            (v5 Rust rewrite: default --min-tokens 50 silently skips
             small files — a 6-line duplicated pair scores 0 dups at the
             default and 1 dup at 20. The report lands in
             <output>/jscpd-report.json, NOT .jscpd/ as in the old Node
             version. --output keeps the report out of the working copy.)
  osv:      osv-scanner scan -r . --format json
Binaries: semgrep/ruff/lizard live in the repo venv (.venv/bin), NOT on
the system PATH — _resolve_binary falls back to <repo>/.venv/bin so a
scan works even when the venv is not activated. Trivy, Gitleaks and
OSV-Scanner are in /usr/local/bin; Biome and jscpd in /usr/bin.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from .config import TOOL_TIMEOUT

logger = logging.getLogger(__name__)

TOOL_KEYS = ("semgrep", "trivy", "gitleaks", "ruff", "biome", "lizard", "jscpd", "osv")

# Binary name on PATH for each tool key.
BINARIES = {
    "semgrep": "semgrep",
    "trivy": "trivy",
    "gitleaks": "gitleaks",
    "ruff": "ruff",
    "biome": "biome",
    "lizard": "lizard",
    "jscpd": "jscpd",
    "osv": "osv-scanner",
}

# Directories inside a working copy that must never be scanned as source:
# caches, virtualenvs and vendored trees. Tools that support an exclude
# flag get these passed explicitly (see _commands).
SCAN_EXCLUDES = (".ruff_cache", ".venv", "node_modules", ".git", "__pycache__")


def _resolve_binary(key: str) -> str | None:
    """Find the executable for *key*: system PATH first, then the repo venv.

    Semgrep, Ruff and Lizard are installed into <repo>/.venv/bin (see
    SETUP.md) and are NOT on the system PATH, so a scan run without the
    venv activated used to report them as "not installed" even though
    they were present. Returns the path to run, or None if not found.
    """
    name = BINARIES[key]
    on_path = shutil.which(name)
    if on_path:
        return on_path
    venv_bin = Path(__file__).resolve().parent.parent / ".venv" / "bin" / name
    if venv_bin.is_file():
        if os.access(venv_bin, os.X_OK):
            return str(venv_bin)
    return None


def _looks_like_json(text: str) -> bool:
    try:
        json.loads(text)
        return True
    except (json.JSONDecodeError, ValueError):
        return False


def _run_one(binary: str, args: list[str], root: Path, timeout: int) -> dict:
    """Run one command; return the standard result dict."""
    start = time.monotonic()
    try:
        proc = subprocess.run(
            [binary, *args], cwd=str(root),
            capture_output=True, text=True, timeout=timeout,
        )
        elapsed = time.monotonic() - start
        # Non-zero exit with usable JSON on stdout counts as success:
        # linters/scanners exit 1 when they find issues.
        ok = proc.returncode == 0 or _looks_like_json(proc.stdout)
        return {
            "ok": ok,
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "elapsed": round(elapsed, 2),
            "skipped_reason": None,
        }
    except subprocess.TimeoutExpired as exc:
        elapsed = time.monotonic() - start
        return {
            "ok": False,
            "returncode": None,
            "stdout": exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
            "stderr": f"timed out after {timeout}s",
            "elapsed": round(elapsed, 2),
            "skipped_reason": f"timeout after {timeout}s",
        }
    except OSError as exc:
        return {
            "ok": False,
            "returncode": None,
            "stdout": "",
            "stderr": str(exc),
            "elapsed": round(time.monotonic() - start, 2),
            "skipped_reason": str(exc),
        }


def _run_gitleaks(binary: str, root: Path, timeout: int) -> dict:
    """Gitleaks (8.30.1): plain `gitleaks dir`, findings via --report-path.

    There is no --no-git flag in 8.30.1 (unknown flag, exit 126), so no
    such attempt is made. Gitleaks prints no JSON on stdout — with or
    without leaks — so the JSON report is written to a temp file OUTSIDE
    the scanned directory and read back into the result; a report that
    parses as a JSON list counts as success even though gitleaks exits
    1 when leaks are found.
    """
    fd, report_path = tempfile.mkstemp(prefix="codescope-gitleaks-", suffix=".json")
    os.close(fd)
    try:
        result = _run_one(
            binary,
            ["dir", "--redact", "--report-format", "json",
             "--report-path", report_path, str(root)],
            root, timeout,
        )
        result["command"] = (
            "gitleaks dir --redact --report-format json "
            "--report-path <tmpfile> <dir>"
        )
        try:
            text = Path(report_path).read_text(encoding="utf-8")
        except OSError as exc:
            logger.warning("could not read gitleaks report %s: %s", report_path, exc)
            return result
        if _looks_like_json(text):
            result["stdout"] = text
            result["ok"] = True
        return result
    finally:
        try:
            Path(report_path).unlink(missing_ok=True)
        except OSError:
            pass


def _run_jscpd(binary: str, root: Path, timeout: int) -> dict:
    """jscpd (5.4.3 Rust rewrite): JSON report via --output to a temp dir.

    --min-tokens 20: the default 50 silently skips small files (a
    6-line duplicated pair reports 0 duplicates at 50, 1 at 20), so
    small student projects would otherwise show no duplication at all.
    The v5 report lands in <output>/jscpd-report.json, not in the old
    .jscpd/ directory. --output points at a temp dir outside the
    scanned root so no report directory is left in the working copy.
    """
    out_dir = tempfile.mkdtemp(prefix="codescope-jscpd-")
    try:
        result = _run_one(
            binary,
            [".", "--reporters", "json", "--min-tokens", "20",
             "--output", out_dir],
            root, timeout,
        )
        result["command"] = "jscpd . --reporters json --min-tokens 20 --output <tmpdir>"
        report_path = Path(out_dir) / "jscpd-report.json"
        try:
            if report_path.is_file():
                result["stdout"] = report_path.read_text(encoding="utf-8")
                result["ok"] = True
        except OSError as exc:
            logger.warning("could not read jscpd report %s: %s", report_path, exc)
        return result
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


# Command builders per tool: (binary, argv) with cwd=root, target ".".
def _commands(root: Path) -> dict[str, tuple[str, list[str]]]:
    excludes = [a for d in SCAN_EXCLUDES for a in ("--exclude", d)]
    return {
        "semgrep": ("semgrep", ["scan", "--config", "auto", "--json",
                                *excludes, "."]),
        "trivy": ("trivy", ["fs", "--format", "json",
                            "--scanners", "vuln,misconfig,secret,license",
                            "--skip-dirs", ",".join(SCAN_EXCLUDES), "."]),
        "ruff": ("ruff", ["check", "--output-format", "json", "--no-cache",
                          *excludes, "."]),
        "biome": ("biome", ["check", "--reporter=json", "."]),
        "lizard": ("lizard", ["--csv", "."]),
        "osv": ("osv-scanner", ["scan", "-r", ".", "--format", "json"]),
    }


def _run_tool(key: str, root: Path, timeout: int) -> dict:
    """Run one tool and return its standard result dict.

    Separated out of run_all() so the tools can run in parallel:
    every tool is a subprocess (the GIL is released while waiting),
    each writes its reports to its own temp file/dir outside the
    scanned root, and none writes into the working copy (ruff uses
    --no-cache, jscpd/gitleaks use temp dirs), so concurrent runs
    cannot interfere with each other or change any finding.
    """
    binary = _resolve_binary(key)
    if binary is None:
        return {
            "ok": False, "returncode": None, "stdout": "", "stderr": "",
            "elapsed": 0.0, "skipped_reason": "not installed",
            "command": None,
        }
    if key == "gitleaks":
        return _run_gitleaks(binary, root, timeout)
    if key == "jscpd":
        return _run_jscpd(binary, root, timeout)
    _binary_name, args = _commands(root)[key]
    result = _run_one(binary, args, root, timeout)
    result["command"] = " ".join([BINARIES[key], *args])
    return result


def run_all(root, timeout: int = TOOL_TIMEOUT, profiler=None) -> dict[str, dict]:
    """Run every tool once on the working copy at ``root``.

    Returns {tool: {ok, returncode, stdout, stderr, elapsed,
    skipped_reason}} for semgrep, trivy, gitleaks, ruff, biome, lizard,
    jscpd, osv. Missing binaries give ok=False + skipped_reason
    "not installed". Never raises for a missing/failed tool.

    The tools run IN PARALLEL (one thread each — they are subprocesses,
    so they genuinely overlap) and the results are reassembled in
    TOOL_KEYS order, so callers see exactly the same dict as the old
    sequential run. Measured on click (103 files, this machine):
    26.1s sequential -> ~19.5s parallel; the wall time is then
    Semgrep alone (19.3s), which is the floor unless Semgrep itself
    gets faster — the other seven tools finish inside its run.

    *profiler* (optional :class:`codescope.profiler.ScanProfiler`)
    records a ``tools`` stage (the parallel wall time) plus one
    ``tool_<key>`` stage per tool from the tool's own measured
    elapsed time, with stdout bytes and a status of ``ok``,
    ``skipped`` (not installed) or ``error`` (failed / timed out).
    Per-tool durations overlap in wall time — they sum to more than
    the ``tools`` wall stage, by design. Passing no profiler changes
    nothing about the results.
    """
    root = Path(root)
    results: dict[str, dict] = {}
    wall_started_offset = (
        profiler._offset_ms() if profiler is not None else None)
    if profiler is None:
        with ThreadPoolExecutor(max_workers=len(TOOL_KEYS)) as pool:
            futures = {
                pool.submit(_run_tool, key, root, timeout): key
                for key in TOOL_KEYS
            }
            for future in as_completed(futures):
                results[futures[future]] = future.result()
    else:
        with profiler.stage("tools") as st:
            with ThreadPoolExecutor(max_workers=len(TOOL_KEYS)) as pool:
                futures = {
                    pool.submit(_run_tool, key, root, timeout): key
                    for key in TOOL_KEYS
                }
                for future in as_completed(futures):
                    results[futures[future]] = future.result()
            st.findings = 0
        for key in TOOL_KEYS:
            result = results[key]
            skipped = result.get("skipped_reason")
            status = ("skipped" if skipped
                      else "ok" if result.get("ok") else "error")
            profiler.record(
                f"tool_{key}",
                (result.get("elapsed") or 0.0) * 1000.0,
                n_bytes=len(result.get("stdout") or ""),
                status=status,
                started_offset_ms=wall_started_offset,
                skipped_reason=skipped,
                returncode=result.get("returncode"),
            )
    return {key: results[key] for key in TOOL_KEYS}


__all__ = ["run_all", "TOOL_KEYS"]
