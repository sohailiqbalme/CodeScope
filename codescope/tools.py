"""CodeScope — external tool runners.

Runs each of the 7 free tools ONCE on the whole working copy via subprocess
(no shell=True, no secret values passed through). A missing binary is
reported as skipped, never a crash. A non-zero exit code with usable JSON
on stdout is NOT a failure — most linters exit 1 when they find issues.

Verified commands (research report §10; no SETUP.md existed when this was
written, so the report's flags are used and recorded here):
  semgrep:  semgrep scan --config auto --json .
  trivy:    trivy fs --format json --scanners vuln,misconfig,secret,license .
  gitleaks: gitleaks dir --no-git --redact --report-format json <dir>
            (plain `gitleaks dir` is the fallback if --no-git is rejected;
             which one ran is recorded in the result's "command" field)
  ruff:     ruff check --output-format json .
  biome:    biome check --format=json .   (--format=json per report §10)
  lizard:   lizard --csv .
  jscpd:    jscpd . --reporters json
            (JSON report is written to .jscpd/jscpd-report.json; if stdout
             carries no JSON, that file is read back into the result)
  osv:      osv-scanner scan -r . --format json
"""
from __future__ import annotations

import json
import logging
import shutil
import subprocess
import time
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


def _run_gitleaks(root: Path, timeout: int) -> dict:
    """Gitleaks: try --no-git first (ZIP-upload command), fall back to plain dir."""
    binary = BINARIES["gitleaks"]
    result = _run_one(
        binary,
        ["dir", "--no-git", "--redact", "--report-format", "json", str(root)],
        root, timeout,
    )
    result["command"] = "gitleaks dir --no-git --redact --report-format json <dir>"
    stderr = (result.get("stderr") or "").lower()
    if (not result["ok"] and not _looks_like_json(result.get("stdout") or "")
            and ("--no-git" in stderr or "unknown flag" in stderr
                 or "flag provided but not defined" in stderr)):
        logger.warning("gitleaks --no-git rejected; retrying with plain `gitleaks dir`")
        result = _run_one(
            binary,
            ["dir", "--redact", "--report-format", "json", str(root)],
            root, timeout,
        )
        result["command"] = "gitleaks dir --redact --report-format json <dir>"
    return result


def _run_jscpd(root: Path, timeout: int) -> dict:
    """jscpd writes its JSON report to .jscpd/jscpd-report.json, not stdout."""
    result = _run_one(
        BINARIES["jscpd"], [".", "--reporters", "json"], root, timeout,
    )
    result["command"] = "jscpd . --reporters json"
    if not _looks_like_json(result.get("stdout") or ""):
        report_path = root / ".jscpd" / "jscpd-report.json"
        try:
            if report_path.is_file():
                result["stdout"] = report_path.read_text(encoding="utf-8")
                result["ok"] = True
        except OSError as exc:
            logger.warning("could not read jscpd report %s: %s", report_path, exc)
    return result


# Command builders per tool: (binary, argv) with cwd=root, target ".".
def _commands(root: Path) -> dict[str, tuple[str, list[str]]]:
    return {
        "semgrep": ("semgrep", ["scan", "--config", "auto", "--json", "."]),
        "trivy": ("trivy", ["fs", "--format", "json",
                            "--scanners", "vuln,misconfig,secret,license", "."]),
        "ruff": ("ruff", ["check", "--output-format", "json", "."]),
        "biome": ("biome", ["check", "--format=json", "."]),
        "lizard": ("lizard", ["--csv", "."]),
        "osv": ("osv-scanner", ["scan", "-r", ".", "--format", "json"]),
    }


def run_all(root, timeout: int = TOOL_TIMEOUT) -> dict[str, dict]:
    """Run every tool once on the working copy at ``root``.

    Returns {tool: {ok, returncode, stdout, stderr, elapsed,
    skipped_reason}} for semgrep, trivy, gitleaks, ruff, biome, lizard,
    jscpd, osv. Missing binaries give ok=False + skipped_reason
    "not installed". Never raises for a missing/failed tool.
    """
    root = Path(root)
    results: dict[str, dict] = {}

    for key in TOOL_KEYS:
        binary = BINARIES[key]
        if shutil.which(binary) is None:
            results[key] = {
                "ok": False, "returncode": None, "stdout": "", "stderr": "",
                "elapsed": 0.0, "skipped_reason": "not installed",
                "command": None,
            }
            continue
        if key == "gitleaks":
            results[key] = _run_gitleaks(root, timeout)
        elif key == "jscpd":
            results[key] = _run_jscpd(root, timeout)
        else:
            binary_name, args = _commands(root)[key]
            result = _run_one(binary_name, args, root, timeout)
            result["command"] = " ".join([binary_name, *args])
            results[key] = result

    return results


__all__ = ["run_all", "TOOL_KEYS"]
