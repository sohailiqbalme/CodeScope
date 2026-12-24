# Runs enabled external programs on a working copy. Returns captured reports, elapsed time and skip
# reasons for scanner and normalizer.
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

Speed programme, Phase 7 (2026-12-02) — what changed and why
(measured on synth-big / synth-huge, this VM, 1.5 shared CPUs;
see DESIGN.md "External tool optimisation"):

- Semgrep is the bottleneck (25 s alone on synth-big, 67–98 s when
  run in parallel with the other 7 tools — CPU contention, not
  rules). It is also the only tool whose per-file cost is small
  (~6 ms/file) next to a ~6 s fixed cost (loading the 1,074-rule
  auto ruleset). So Semgrep runs ONCE with all changed files as
  targets and reuses cached per-file findings for unchanged files
  (tool_file_cache) — a 1-file change costs ~6 s instead of ~70 s.
  Semgrep OSS rules are per-file (taint is intra-file); the parity
  bench (12 mutated scenarios x 2 fixtures) plus the
  whole-vs-chunked equivalence test prove the findings are
  identical. NEVER silently reduce rules: the ruleset is the full
  `--config auto` set, snapshotted as JSON (see below).
- The auto ruleset is fetched from semgrep.dev on EVERY run
  (verified: without the proxy the run fails after 98 s of
  retries). The runner keeps a pinned local snapshot
  (~/.cache/codescope/semgrep/auto.json, JSON — a local YAML copy
  of the same ruleset costs 17.9 s to parse vs 2.8 s for JSON) and
  refreshes it when older than SEMGREP_RULESET_MAX_AGE_DAYS (7);
  a failed refresh keeps the old snapshot and warns, and with no
  snapshot at all the scan falls back to `--config auto`. A local
  config prefixes every check_id with the config path (semgrep's
  convert_config_id_to_prefix), so the runner strips exactly that
  prefix — rule_ids stay identical to `--config auto` runs.
- OSV-Scanner is network-bound (44–62 s alone, no caching) and its
  findings depend only on the manifests + the live vulnerability
  DB, so the whole result is cached under the manifest fingerprint
  with a 24 h TTL (tool_result_cache). A manifest-unchanged
  re-scan reuses it in ~0 s. `--offline-vulnerabilities` is
  available via CODESCOPE_OSV_OFFLINE=1 (falls back to online with
  a warning when the local DB is missing).
- Trivy: splitting the scanners is NOT a win (vuln-only 0.2 s +
  misconfig/secret/license 4.8 s > combined 3.0 s), so Trivy still
  runs whole-project with all four scanners. `--skip-db-update`
  is used when a DB exists (the update check is free when fresh
  but downloads when stale); the DB is updated by the separate
  `codescope trivy-db-update` command, and a stale DB is reported
  (age + a warning) instead of silently serving old data.
- Lizard findings are per-file, so Lizard runs once with the
  changed files as targets (10 files: 0.2 s vs 6.9 s whole).
- Gitleaks findings are per-file, but each invocation costs
  ~0.9 s, so per-file runs only pay off for small change sets
  (<= GITLEAKS_PER_FILE_MAX, default 8); above that one
  whole-project run (2–11 s) is cheaper.
- Ruff uses a persistent --cache-dir under ~/.cache/codescope
  (per project) instead of --no-cache; Ruff's own cache is
  content-addressed, and the directory is outside the working
  copy, so later tools never pick it up as source.
- Biome and jscpd still run whole-project every time (0.4 s /
  1.2 s alone — caching them would save nothing measurable;
  jscpd duplication is cross-file, so per-file caching is not
  sound for it).

Cancellation / timeouts (Phase 13): every tool runs under
``subprocess.Popen`` in its own process group, tracked by a
:class:`ToolRunHandle`. ``handle.cancel()`` kills the running
processes (SIGTERM, then SIGKILL) instead of waiting for the
tool to finish — the old ``subprocess.run(timeout=...)`` path
could only abort between tools. A tool that exceeds
``TOOL_TIMEOUT`` is killed the same way and reported as a
timeout warning, never a hang.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import nullcontext
from pathlib import Path

from .config import (
    TRIVY_DB_DIR,
    GITLEAKS_PER_FILE_MAX,
    OSV_CACHE_TTL_SECONDS,
    OSV_OFFLINE,
    SEMGREP_JOBS,
    SEMGREP_MAX_MEMORY_MB,
    SEMGREP_RULESET_MAX_AGE_DAYS,
    TOOL_TIMEOUT,
    TOOL_WORKERS,
    TOOL_VERSIONS,
)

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

# Files whose contents OSV-Scanner reads: manifests + lockfiles. The
# OSV whole-result cache key is the fingerprint of exactly these
# files (a source-code change cannot move an OSV finding).
OSV_INPUT_NAMES = {
    "requirements.txt", "pyproject.toml", "package.json",
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "Gemfile", "Gemfile.lock", "Cargo.toml", "Cargo.lock",
    "go.mod", "pom.xml", "composer.json", "composer.lock",
    "Pipfile", "Pipfile.lock", "poetry.lock", "uv.lock",
}

# Project-level config that changes what a per-file tool reports:
# if one of these files changes, the cached per-file findings for
# that tool are invalid even though the source files did not change.
# Folded into the tool's versions fingerprint (see tool_versions_fp).
TOOL_CONFIG_FILES = {
    "semgrep": {".semgrepignore", ".semgrep.yml", "semgrep.yaml",
                ".semgrep.yaml"},
    "gitleaks": {".gitleaks.toml", ".gitleaksignore"},
    "lizard": set(),
}

# Semgrep auto ruleset: fetched as JSON from semgrep.dev (the client
# sends Accept: application/json; curl gets YAML for the same URL,
# which is why the snapshot must be fetched with requests, not curl).
SEMGREP_RULESET_URL = "https://semgrep.dev/c/auto"


# Used by _run_key.
class ToolCancelled(Exception):
    """Raised when a tool run is cancelled (user cancel / watchdog).

    ``reason`` is "cancelled" or "timeout"; the scanner turns a
    timeout into a TimeoutError naming the stage, and a cancel into
    ScanCancelled.
    """

    # Inputs: reason. Returns None. Updates instance state.
    def __init__(self, reason: str = "cancelled"):
        super().__init__(f"tool run {reason}")
        self.reason = reason


# Used by run_all.
class ToolRunHandle:
    """Live subprocesses of one run_all() call + the cancel signal.

    Created per scan (or per run_all call) and shared by the tools
    thread pool and whoever may cancel the scan (the API cancel
    endpoint, the watchdog timer). :meth:`cancel` sets the event
    and kills every registered process group immediately; the
    running :func:`_run_one` notices the event (or its process
    disappearing) and returns a cancelled result instead of
    waiting for the tool to finish.
    """

    # Returns None. Updates instance state.
    def __init__(self):
        self.cancel_event = threading.Event()
        self.cancel_reason = "cancelled"
        self._procs: set[subprocess.Popen] = set()
        self._lock = threading.Lock()

    # Returns bool.
    @property
    def cancelled(self) -> bool:
        return self.cancel_event.is_set()

    # Make the running process visible to a concurrent cancellation request.
    # Called by _run_one. Inputs: proc. Returns None.
    def register(self, proc: subprocess.Popen) -> None:
        with self._lock:
            self._procs.add(proc)

    # Retire the process handle so a later cancellation cannot target a finished tool.
    # Called by _run_one. Inputs: proc. Returns None.
    def unregister(self, proc: subprocess.Popen) -> None:
        with self._lock:
            self._procs.discard(proc)

    def live_pids(self) -> list[int]:
        """PIDs still running (for the cancel test / diagnostics)."""
        with self._lock:
            return [p.pid for p in self._procs if p.poll() is None]

    # Inputs: reason. Returns None. Updates instance state.
    def cancel(self, reason: str = "cancelled") -> None:
        """Signal cancellation and kill every live tool subprocess."""
        self.cancel_reason = reason
        self.cancel_event.set()
        with self._lock:
            procs = list(self._procs)
        for proc in procs:
            _kill_proc(proc)
        # A process that ignores SIGTERM gets SIGKILL from a daemon
        # thread, so cancel() itself never blocks the caller.
        survivors = [p for p in procs if p.poll() is None]
        if survivors:
            # Escalate cancellation for tools that outlive the grace period.
            # Returns None.
            def _force_kill():
                time.sleep(3)
                for proc in survivors:
                    if proc.poll() is None:
                        _kill_proc(proc, force=True)

            threading.Thread(target=_force_kill, daemon=True).start()


# Called by cancel, _run_one. Inputs: proc, force. Returns None. Starts a process.
def _kill_proc(proc: subprocess.Popen, force: bool = False) -> None:
    """Kill a process group (SIGTERM, or SIGKILL when force=True).

    The child runs in its own session (start_new_session=True), so
    killing the group also kills grandchildren (semgrep-core,
    trivy's helpers) instead of orphaning them.
    """
    if os.name == "nt":
        # Windows has no killpg. Restrict taskkill to this live tool and its children.
        if proc.poll() is None:
            try:
                subprocess.run(["taskkill.exe", "/PID", str(proc.pid), "/T", "/F"],
                               capture_output=True, timeout=3, check=True)
            except (OSError, subprocess.SubprocessError):
                proc.kill()
            proc.wait(timeout=3)
        return
    try:
        sig = signal.SIGKILL if force else signal.SIGTERM
        os.killpg(proc.pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate() if not force else proc.kill()
        except Exception:
            pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        if not force:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                proc.wait(timeout=3)
            except Exception:
                pass


# Called by _run_osv, _run_tool. Inputs: key. Returns str | None.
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
    env = Path(__file__).resolve().parent.parent / ".venv"
    scripts = "Scripts" if os.name == "nt" else "bin"
    if key == "semgrep":
        isolated = shutil.which(name, path=str(env / "semgrep" / scripts))
        if isolated:
            return isolated
    venv_bin = env / scripts / (name + ".exe" if os.name == "nt" else name)
    if venv_bin.is_file():
        if os.access(venv_bin, os.X_OK):
            return str(venv_bin)
    return None


# Distinguish a structured finding report from an ordinary process failure.
# Called by _run_one, _run_osv. Inputs: text. Returns bool.
def _looks_like_json(text: str) -> bool:
    try:
        json.loads(text)
        return True
    except (json.JSONDecodeError, ValueError):
        return False


# ------------------------------------------------------- semgrep ruleset

# Called by semgrep_ruleset_path. Returns Path.
def semgrep_ruleset_dir() -> Path:
    """Directory holding the pinned Semgrep ruleset snapshot."""
    return Path.home() / ".cache" / "codescope" / "semgrep"


# Called by ensure_semgrep_ruleset, semgrep_ruleset_fingerprint. Returns Path.
def semgrep_ruleset_path() -> Path:
    return semgrep_ruleset_dir() / "auto.json"


# Called by _run_semgrep, tool_versions_fp. Returns str.
def semgrep_ruleset_fingerprint() -> str:
    """SHA-256 of the snapshot file, or "auto:live" when absent.

    Part of the Semgrep per-file cache key: a ruleset refresh
    invalidates every cached Semgrep finding.
    """
    path = semgrep_ruleset_path()
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return "auto:live"


# Called by _run_semgrep, update_semgrep_ruleset. Inputs: max_age_days, force. Returns tuple[Path |
# None, str | None]. Writes files. Raises ValueError.
def ensure_semgrep_ruleset(max_age_days: int = SEMGREP_RULESET_MAX_AGE_DAYS,
                           force: bool = False) -> tuple[Path | None, str | None]:
    """Return (snapshot path, warning) for the Semgrep auto ruleset.

    Downloads https://semgrep.dev/c/auto (Accept: application/json
    — the endpoint returns the 1,074-rule auto set as JSON; the same
    URL returns YAML to curl, and a local YAML copy costs 17.9 s to
    parse vs 2.8 s for JSON) when the snapshot is missing or older
    than *max_age_days*. The write is atomic (temp file + rename)
    so a concurrent scan never reads a half-written ruleset. On a
    download failure the old snapshot is kept (with a warning) and
    with no snapshot at all the caller falls back to `--config
    auto` (also with a warning). Never raises.
    """
    path = semgrep_ruleset_path()
    try:
        age_days = (time.time() - path.stat().st_mtime) / 86400.0
    except OSError:
        age_days = None
    if not force and age_days is not None and age_days <= max_age_days:
        return path, None
    try:
        import requests

        resp = requests.Session().get(
            SEMGREP_RULESET_URL,
            headers={"Accept": "application/json"}, timeout=60)
        resp.raise_for_status()
        data = resp.json()
        rules = data.get("rules") if isinstance(data, dict) else None
        if not isinstance(rules, list) or not rules:
            raise ValueError("ruleset download did not contain a rules list")
    except Exception as exc:  # network down, bad response, no requests
        if path.is_file():
            return path, (
                f"Could not refresh the Semgrep ruleset ({exc}); using the"
                f" snapshot from {time.strftime('%Y-%m-%d', time.localtime(path.stat().st_mtime))}."
            )
        return None, (
            f"Could not download the Semgrep ruleset ({exc}); falling back"
            " to `--config auto` (live download on every Semgrep run)."
        )
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_bytes(resp.content)
        os.replace(tmp, path)
    except OSError as exc:
        if path.is_file():
            return path, f"Could not store the Semgrep ruleset ({exc}); using the old snapshot."
        return None, (
            f"Could not store the Semgrep ruleset ({exc}); falling back"
            " to `--config auto`."
        )
    return path, None


def update_semgrep_ruleset() -> dict:
    """Force-refresh the ruleset snapshot (``codescope update-semgrep-rules``)."""
    path, warning = ensure_semgrep_ruleset(force=True)
    if path is None:
        return {"ok": False, "path": None, "rules": 0, "error": warning}
    try:
        rules = len(json.loads(path.read_text(encoding="utf-8")).get("rules") or [])
    except (OSError, ValueError):
        rules = 0
    return {"ok": True, "path": str(path), "rules": rules,
            "sha256": semgrep_ruleset_fingerprint(),
            "warning": warning}


# Called by _run_osv, _run_lizard. Inputs: base_versions_fp, tool, project_fps. Returns str.
def tool_versions_fp(base_versions_fp: str, tool: str,
                     project_fps: dict | None = None) -> str:
    """Cache key fingerprint for one tool: base + tool-specific inputs.

    Semgrep: + the ruleset snapshot hash + the project's Semgrep
    config files (.semgrepignore / semgrep.yaml). Gitleaks: + the
    project's Gitleaks config files. Other tools: the base
    fingerprint (module sources + tool versions + vuln-DB listing).
    """
    digest = hashlib.sha256(base_versions_fp.encode("utf-8"))
    if tool == "semgrep":
        digest.update(semgrep_ruleset_fingerprint().encode("utf-8"))
    if project_fps is not None:
        config_files = TOOL_CONFIG_FILES.get(tool, set())
        if config_files:
            for rel in sorted(project_fps):
                if Path(rel).name in config_files:
                    digest.update(f"{rel}:{project_fps[rel]}\n".encode("utf-8"))
    return digest.hexdigest()


# Called by run_all. Inputs: project_fps. Returns str | None.
def osv_manifest_fingerprint(project_fps: dict | None) -> str | None:
    """One hash for the manifest/lockfile contents OSV-Scanner reads."""
    if not project_fps:
        return None
    digest = hashlib.sha256()
    found = False
    for rel in sorted(project_fps):
        if Path(rel).name in OSV_INPUT_NAMES:
            digest.update(f"{rel}:{project_fps[rel]}\n".encode("utf-8"))
            found = True
    return digest.hexdigest() if found else None


# Called by _run_targets. Inputs: config_path, cwd. Returns str.
def _semgrep_id_prefix(config_path: Path, cwd: Path) -> str:
    """Replicate semgrep's convert_config_id_to_prefix for a local config.

    Semgrep prepends the config file's parent path (relative to the
    scan cwd when inside it, else absolute, dots joined, sanitised)
    to every rule id from a local config file. The runner strips
    exactly this prefix so rule_ids stay identical to `--config
    auto` runs (verified: `tmp.python.lang...` vs
    `python.lang...` for the same rule).
    """
    p = Path(config_path)
    try:
        p = p.resolve().relative_to(Path(cwd).resolve())
    except (ValueError, OSError):
        pass
    prefix = ".".join(p.parts[:-1]).lstrip("./").lstrip(".")
    prefix = re.sub(r"[^a-zA-Z0-9._-]", "", prefix)
    return prefix + "." if prefix else ""


# Called by _run_targets. Inputs: stdout, prefix. Returns str.
def _strip_semgrep_prefix(stdout: str, prefix: str) -> str:
    """Remove the local-config check_id prefix from Semgrep JSON output."""
    if not prefix or not stdout:
        return stdout
    try:
        data = json.loads(stdout)
    except (json.JSONDecodeError, ValueError):
        return stdout
    for item in data.get("results") or []:
        check_id = item.get("check_id") or ""
        if check_id.startswith(prefix):
            item["check_id"] = check_id[len(prefix):]
    return json.dumps(data)


# ------------------------------------------------------------ trivy DB

# Called by _run_trivy, trivy_db_update. Returns dict | None.
def trivy_db_info() -> dict | None:
    """The local Trivy vulnerability DB's age, or None if absent.

    Reads ``TRIVY_DB_DIR/metadata.json`` (``UpdatedAt`` / ``NextUpdate``).
    A missing DB means Trivy must download one (the scan then runs
    WITHOUT --skip-db-update); a stale DB (past NextUpdate) is
    reported, never silently served.
    """
    meta_path = TRIVY_DB_DIR / "metadata.json"
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    from datetime import datetime, timezone as _tz

    # Normalize the database timestamp to UTC for the freshness comparison.
    # Called by trivy_db_info. Inputs: value.
    def _parse(value):
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=_tz.utc)
        except ValueError:
            return None

    updated = _parse(meta.get("UpdatedAt"))
    next_update = _parse(meta.get("NextUpdate"))
    now = datetime.now(_tz.utc)
    return {
        "updated_at": meta.get("UpdatedAt"),
        "next_update": meta.get("NextUpdate"),
        "age_hours": round((now - updated).total_seconds() / 3600, 1)
        if updated else None,
        "stale": bool(next_update and now > next_update),
    }


def trivy_db_update(timeout: int = 600) -> dict:
    """Update the Trivy vulnerability DB (``codescope trivy-db-update``).

    Trivy has no ``db update`` subcommand (verified on 0.76.2: it
    exits FATAL "unknown command"); the supported way to refresh
    the DB without scanning is ``trivy fs --download-db-only``.
    It runs against an empty temp dir, so nothing is scanned.
    """
    binary = _resolve_binary("trivy")
    if binary is None:
        return {"ok": False, "elapsed": 0.0, "error": "trivy not installed"}
    with tempfile.TemporaryDirectory(prefix="codescope-trivy-db-") as tmp:
        result = _run_one(binary, ["fs", "--download-db-only", "."],
                          Path(tmp), timeout)
    return {
        "ok": bool(result.get("ok")),
        "elapsed": result.get("elapsed", 0.0),
        "error": (result.get("stderr", "") or "")[-500:] or None,
        "db": trivy_db_info(),
    }


# ------------------------------------------------------------ run core

# Called by _run, _run_tool. Inputs: binary, args, root, timeout, handle, usable_stdout. Returns
# dict. Starts a process.
def _run_one(binary: str, args: list[str], root: Path, timeout: int,
             handle: ToolRunHandle | None = None,
             usable_stdout: str = "json") -> dict:
    """Run one command; return the standard result dict.

    Popen in its own process group (start_new_session=True) so a
    cancel/timeout kills the whole group (semgrep-core, trivy's
    helpers) instead of orphaning children. The poll loop checks
    the cancel event and the timeout every 0.2 s — a tool that
    ignores SIGTERM is SIGKILLed after a 3 s grace.
    """
    start = time.monotonic()
    if handle is not None and handle.cancelled:
        return {
            "ok": False, "returncode": None, "stdout": "",
            "stderr": "cancelled before start",
            "elapsed": round(time.monotonic() - start, 2),
            "skipped_reason": f"cancelled ({handle.cancel_reason})",
        }
    try:
        # Pass argv and a working directory across the process boundary. The child owns its heap
        # and the parent reads report bytes through pipes.
        proc = subprocess.Popen(
            [binary, *args], cwd=str(root),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace", start_new_session=True,
        )
    except OSError as exc:
        return {
            "ok": False, "returncode": None, "stdout": "",
            "stderr": str(exc),
            "elapsed": round(time.monotonic() - start, 2),
            "skipped_reason": str(exc),
        }
    if handle is not None:
        handle.register(proc)
    timed_out = False
    cancelled = False
    try:
        while True:
            try:
                # Bound each wait so cancellation and deadlines remain observable while the child
                # owns the pipe writers.
                stdout, stderr = proc.communicate(timeout=0.2)
                break
            except subprocess.TimeoutExpired:
                if handle is not None and handle.cancelled:
                    cancelled = True
                    break
                if time.monotonic() - start > timeout:
                    timed_out = True
                    break
                continue
    finally:
        if handle is not None:
            handle.unregister(proc)
    elapsed = time.monotonic() - start
    if cancelled or timed_out:
        _kill_proc(proc)
        try:
            stdout, stderr = proc.communicate(timeout=5)
        except Exception:
            stdout, stderr = "", ""
        reason = (f"cancelled ({handle.cancel_reason})"
                  if cancelled and handle is not None
                  else f"timeout after {timeout}s")
        return {
            "ok": False, "returncode": None,
            "stdout": stdout or "", "stderr": stderr or "",
            "elapsed": round(elapsed, 2), "skipped_reason": reason,
        }
    # Non-zero exit with usable output counts as success:
    # linters/scanners exit 1 when they find issues. Usable means
    # JSON for most tools, non-empty CSV for Lizard, and for the
    # report-file tools (gitleaks/jscpd) an exit code of 0/1 —
    # the caller then confirms the report itself. Anything else
    # is a tool FAILURE and must surface as a skipped reason,
    # never silently as "done with 0 findings" (round 3: Biome
    # OOM-killed at exit 137, scan reported done, no warning,
    # skipped_checks empty).
    if usable_stdout == "text":
        usable = bool((stdout or "").strip())
    elif usable_stdout == "report":
        usable = proc.returncode in (0, 1)
    else:
        usable = _looks_like_json(stdout)
    ok = proc.returncode == 0 or usable
    skipped_reason = None
    if not ok:
        skipped_reason = (
            f"failed (exit code {proc.returncode}) — "
            f"its findings are missing from this scan")
    return {
        "ok": ok,
        "returncode": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "elapsed": round(elapsed, 2),
        "skipped_reason": skipped_reason,
    }


# Called by _one, _run_tool. Inputs: binary, root, timeout, handle, target. Returns dict. Removes
# staged data.
def _run_gitleaks(binary: str, root: Path, timeout: int,
                  handle: ToolRunHandle | None = None,
                  target: Path | None = None) -> dict:
    """Gitleaks (8.30.1): plain `gitleaks dir`, findings via --report-path.

    There is no --no-git flag in 8.30.1 (unknown flag, exit 126), so no
    such attempt is made. Gitleaks prints no JSON on stdout — with or
    without leaks — so the JSON report is written to a temp file OUTSIDE
    the scanned directory and read back into the result; a report that
    parses as a JSON list counts as success even though gitleaks exits
    1 when leaks are found. *target* is one file for the per-file
    path (Phase 7); None means the whole working copy.
    """
    fd, report_path = tempfile.mkstemp(prefix="codescope-gitleaks-", suffix=".json")
    os.close(fd)
    try:
        result = _run_one(
            binary,
            ["dir", "--redact", "--report-format", "json",
             "--report-path", report_path,
             str(target if target is not None else root)],
            root, timeout, handle=handle, usable_stdout="report",
        )
        result["command"] = (
            "gitleaks dir --redact --report-format json "
            "--report-path <tmpfile> <dir>"
        )
        if result.get("skipped_reason"):
            return result
        try:
            text = Path(report_path).read_text(encoding="utf-8")
        except OSError as exc:
            logger.warning("could not read gitleaks report %s: %s", report_path, exc)
            text = ""
        if _looks_like_json(text):
            result["stdout"] = text
            result["ok"] = True
            result["skipped_reason"] = None
        elif result.get("returncode") not in (0, None):
            # No usable report: surface the failure, never a
            # silent clean result.
            result["ok"] = False
            result["skipped_reason"] = (
                f"failed (exit code {result.get('returncode')}, "
                f"no usable report) — its findings are missing "
                f"from this scan")
        return result
    finally:
        try:
            Path(report_path).unlink(missing_ok=True)
        except OSError:
            pass


# Called by _run_tool. Inputs: binary, root, timeout, handle. Returns dict. Removes staged data.
def _run_jscpd(binary: str, root: Path, timeout: int,
               handle: ToolRunHandle | None = None) -> dict:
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
        # Generated/vendored trees are not duplication input
        # (round 3: dist/ bundles embedding their own source,
        # wwwroot/lib copies, minified/bundle variants). The
        # normalizer drops such findings too; keeping them out
        # of the input also bounds the work.
        ignores = ",".join((
            "**/dist/**", "**/build/**", "**/node_modules/**",
            "**/wwwroot/lib/**", "**/vendor/**",
            "**/third_party/**", "**/*.min.js", "**/*.min.css",
            "**/*.bundle.js", "**/*.bundle.css",
        ))
        result = _run_one(
            binary,
            [".", "--reporters", "json", "--min-tokens", "20",
             "--ignore", ignores,
             "--output", out_dir],
            root, timeout, handle=handle, usable_stdout="report",
        )
        result["command"] = ("jscpd . --reporters json --min-tokens 20 "
                             "--ignore <generated/vendored> "
                             "--output <tmpdir>")
        if result.get("skipped_reason"):
            return result
        report_path = Path(out_dir) / "jscpd-report.json"
        try:
            if report_path.is_file():
                result["stdout"] = report_path.read_text(encoding="utf-8")
                result["ok"] = True
                result["skipped_reason"] = None
        except OSError as exc:
            logger.warning("could not read jscpd report %s: %s", report_path, exc)
        if not result.get("stdout") \
                and result.get("returncode") not in (0, None):
            result["ok"] = False
            result["skipped_reason"] = (
                f"failed (exit code {result.get('returncode')}, "
                f"no usable report) — its findings are missing "
                f"from this scan")
        return result
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


_BIOME_EXTENSIONS = frozenset({
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts",
    ".css", ".scss", ".json", ".jsonc", ".vue", ".svelte",
    ".astro", ".graphql", ".gql", ".grit",
})
_BIOME_SKIP_DIRS = frozenset(SCAN_EXCLUDES) | {
    "dist", "build", "vendor", "vendored", "third_party",
    "third-party", "extern", "external", "deps", "_vendor",
    ".tox", "site-packages", "venv",
}


# Called by _run_biome. Inputs: root. Returns list[str].
def _biome_targets(root: Path) -> list[str]:
    """Files Biome should check, generated/vendored input excluded.

    Biome has no ignore-glob CLI flag, and running it on "."
    made it lint vendored wwwroot/lib libraries, dist bundles
    and minified variants (round 3: 587 findings on non-project
    code in one repo, and an OOM kill at exit 137 in another).
    Enumerate the files Biome handles and the normalizer keeps,
    skipping generated/vendored trees and min/bundle files; the
    project's own biome.json still applies to explicit paths.
    Documentation assets (.md/.html/.yaml/.svg) are excluded
    here because the normalizer drops those findings anyway.
    """
    targets: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root)
        parts = [part.lower() for part in rel_dir.parts]
        dirnames[:] = [
            d for d in dirnames
            if d not in _BIOME_SKIP_DIRS
            and not (parts and parts[-1] == "wwwroot"
                     and d.lower() == "lib")
        ]
        for filename in sorted(filenames):
            if Path(filename).suffix.lower() not in _BIOME_EXTENSIONS:
                continue
            if re.search(r"\.(?:min|bundle)\.(?:js|mjs|cjs|css)$",
                         filename, re.IGNORECASE):
                continue
            path = Path(dirpath) / filename
            try:
                if path.stat().st_size > 1024 * 1024:
                    continue  # Biome's own default max file size
            except OSError:
                continue
            targets.append(path.relative_to(root).as_posix())
    return sorted(targets)


# Biome chunk budgets (round 3 phase 2b): pack by BYTES, not
# file count. A count-based chunk put a 546 KB library file and
# an 815 KB test file in one invocation with everything else;
# under parallel load that single chunk exceeded the whole
# 300 s tool timeout and every Biome finding was lost. A chunk
# is at most ~256 KB / 100 files; a larger file runs alone, so
# it can only ever cost its own findings.
_BIOME_CHUNK_BYTES = 256 * 1024
_BIOME_CHUNK_FILES = 100


# Called by _run_biome. Inputs: targets, sizes. Returns list[list[str]].
def _biome_chunks(targets: list[str],
                  sizes: dict[str, int]) -> list[list[str]]:
    """Size-aware Biome chunks (see budget comment above).

    Deterministic: targets keep their sorted order, packed
    greedily; a file larger than the byte budget forms a
    single-file chunk.
    """
    chunks: list[list[str]] = []
    chunk: list[str] = []
    chunk_bytes = 0
    for target in targets:
        size = sizes.get(target, 0)
        if chunk and (chunk_bytes + size > _BIOME_CHUNK_BYTES
                      or len(chunk) >= _BIOME_CHUNK_FILES):
            chunks.append(chunk)
            chunk, chunk_bytes = [], 0
        chunk.append(target)
        chunk_bytes += size
        if size > _BIOME_CHUNK_BYTES:
            chunks.append(chunk)
            chunk, chunk_bytes = [], 0
    if chunk:
        chunks.append(chunk)
    return chunks


# Called by _run_tool. Inputs: binary, root, timeout, handle. Returns dict.
def _run_biome(binary: str, root: Path, timeout: int,
               handle: ToolRunHandle | None = None) -> dict:
    """Biome on explicit targets (see _biome_targets), chunked.

    Diagnostics from every chunk merge into one JSON payload in
    Biome's own shape. Chunking is size-aware (_biome_chunks)
    with a per-chunk timeout budget inside the overall tool
    timeout: a chunk that times out or crashes is split and
    retried file-by-file, and only a file that fails alone is
    skipped — with a warning naming it, never silently — so
    one oversized/slow file cannot take every other file's
    findings with it (phase 2b). If NO chunk succeeds, the
    whole tool fails with a skipped reason as before.
    Cancellation still aborts immediately.
    """
    targets = _biome_targets(root)
    if not targets:
        return {"ok": True, "returncode": 0,
                "stdout": json.dumps({"diagnostics": []}),
                "stderr": "", "elapsed": 0.0,
                "skipped_reason": None,
                "command": "biome check --reporter=json <targets>"}
    sizes = {}
    for target in targets:
        try:
            sizes[target] = (root / target).stat().st_size
        except OSError:
            sizes[target] = 0
    diagnostics: list = []
    skipped_files: list[str] = []
    returncode = 0
    succeeded = 0
    started = time.monotonic()
    deadline = started + timeout
    last_failure: dict | None = None

    # Called by _run_biome. Inputs: chunk. Returns dict | None.
    def run_chunk(chunk: list[str]) -> dict | None:
        """Run one chunk; return a failure result to propagate
        (cancellation), else None. Splits failed multi-file
        chunks; records single-file failures as skipped."""
        nonlocal returncode, succeeded, last_failure
        remaining = deadline - time.monotonic()
        if remaining <= 1:
            skipped_files.extend(chunk)
            return None
        # Per-chunk budget: no chunk may consume the whole tool
        # timeout while other chunks wait.
        cap = max(30, timeout // 3) if len(chunk) > 1 \
            else max(60, timeout // 2)
        result = _run_one(
            binary, ["check", "--reporter=json", *chunk],
            root, max(1, int(min(remaining, cap))), handle=handle)
        if result.get("skipped_reason"):
            if str(result["skipped_reason"]).startswith("cancelled"):
                return result
            last_failure = result
            if len(chunk) > 1 and deadline - time.monotonic() > 5:
                middle = len(chunk) // 2
                return run_chunk(chunk[:middle]) \
                    or run_chunk(chunk[middle:])
            skipped_files.extend(chunk)
            return None
        succeeded += 1
        returncode = result.get("returncode") or returncode
        try:
            payload = json.loads(result.get("stdout") or "{}")
        except ValueError:
            payload = {}
        diagnostics.extend(payload.get("diagnostics") or [])
        return None

    for chunk in _biome_chunks(targets, sizes):
        failure = run_chunk(chunk)
        if failure is not None:
            failure["elapsed"] = round(time.monotonic() - started, 2)
            failure["command"] = "biome check --reporter=json <targets>"
            return failure
    elapsed = round(time.monotonic() - started, 2)
    if succeeded == 0:
        failure = last_failure or {
            "ok": False, "returncode": None, "stdout": "",
            "stderr": "", "skipped_reason": f"timeout after {timeout}s"}
        failure["elapsed"] = elapsed
        failure["command"] = "biome check --reporter=json <targets>"
        return failure
    result = {"ok": True, "returncode": returncode,
              "stdout": json.dumps({"diagnostics": diagnostics}),
              "stderr": "", "elapsed": elapsed,
              "skipped_reason": None,
              "command": "biome check --reporter=json <targets>"}
    if skipped_files:
        named = ", ".join(skipped_files[:5])
        if len(skipped_files) > 5:
            named += f", and {len(skipped_files) - 5} more"
        result["biome_warning"] = (
            f"Biome skipped {len(skipped_files)} file(s) that "
            f"timed out or failed alone ({named}) — findings "
            f"for those files are missing from this scan; all "
            f"other Biome findings are included.")
    return result


# Command builders per tool: (binary, argv) with cwd=root, target ".".
#
# No shipped Biome/Gitleaks/Semgrep config is passed (2026-12-12
# audit decision): --config-path/--config would override the scanned
# project's own biome.json/.gitleaks.toml, and Semgrep's auto ruleset
# cannot be scoped per rule. Honest severity, test/docs context caps,
# sample-value allowlisting and cross-tool dedup therefore live in
# normalizer.py, the single choke point every tool's output passes
# through — see its module docstring and DESIGN.md "External-tool
# severity & context". The tools themselves run unmodified, so
# production-code detection is undiminished.
# Construct argument vectors and exclusions without expanding a shell command.
# Called by _run_tool. Inputs: root. Returns dict[str, tuple[str, list[str]]].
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


# Called by _run_key. Inputs: key, root, timeout, handle. Returns dict.
def _run_tool(key: str, root: Path, timeout: int,
              handle: ToolRunHandle | None = None) -> dict:
    """Run one tool whole-project and return its standard result dict.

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
        return _run_gitleaks(binary, root, timeout, handle=handle)
    if key == "jscpd":
        return _run_jscpd(binary, root, timeout, handle=handle)
    if key == "biome":
        return _run_biome(binary, root, timeout, handle=handle)
    _binary_name, args = _commands(root)[key]
    result = _run_one(binary, args, root, timeout, handle=handle)
    result["command"] = " ".join([BINARIES[key], *args])
    return result


# ------------------------------------------------------- per-file caching

# Called by _run_lizard, _run_semgrep. Inputs: cache, project_id, tool, versions_fp. Returns
# set[tuple[str, str]].
def _cached_file_set(cache, project_id: str, tool: str,
                     versions_fp: str) -> set[tuple[str, str]]:
    """(rel, content_hash) pairs already cached for one tool.

    The read runs under the Cache lock: the tools share one Cache /
    one connection across the pool threads, and a direct
    ``conn.execute`` outside the lock can collide with another
    thread's store/commit on the same connection ("database is
    locked", bench-v4 2026-12-02). A failed read is an empty set —
    the tool simply re-runs those files, it never loses findings.
    """
    try:
        lock = getattr(cache, "_lock", None) or nullcontext()
        with lock:
            rows = cache.conn.execute(
                "SELECT rel, content_hash FROM tool_file_cache"
                " WHERE project_id = ? AND tool = ? AND versions_fp = ?",
                (project_id, tool, versions_fp),
            ).fetchall()
    except Exception:
        return set()
    return {(r[0], r[1]) for r in rows}


# Called by _run_lizard, _run_semgrep. Inputs: cache, project_id, tool, versions_fp. Returns
# dict[tuple[str, str], list].
def _cached_file_payloads(cache, project_id: str, tool: str,
                          versions_fp: str) -> dict[tuple[str, str], list]:
    """{(rel, content_hash): findings} for one tool, in one query.

    Under the Cache lock, like _cached_file_set (same reason: the
    pool threads share one connection). A failed read is {} — the
    tool re-runs those files instead of losing findings.
    """
    try:
        lock = getattr(cache, "_lock", None) or nullcontext()
        with lock:
            rows = cache.conn.execute(
                "SELECT rel, content_hash, payload FROM tool_file_cache"
                " WHERE project_id = ? AND tool = ? AND versions_fp = ?",
                (project_id, tool, versions_fp),
            ).fetchall()
    except Exception:
        return {}
    out: dict[tuple[str, str], list] = {}
    for rel, sha, payload in rows:
        try:
            out[(rel, sha)] = json.loads(payload)
        except (ValueError, TypeError):
            continue
    return out


# Called by _run_key. Inputs: root, timeout, handle, cache, project_id, project_fps, versions_fp.
# Returns dict.
def _run_semgrep(root: Path, timeout: int, handle: ToolRunHandle | None,
                 cache=None, project_id: str | None = None,
                 project_fps: dict | None = None,
                 versions_fp: str | None = None) -> dict:
    """Semgrep with per-file caching + the pinned ruleset snapshot.

    Without a cache this is the old whole-project run (plus the
    snapshot + --jobs 1 + --max-memory when set). With a cache,
    only files whose content hash has no cached entry are passed
    as targets (one invocation for all of them); unchanged files
    contribute their cached findings. The result carries
    ``findings`` (Finding dicts, cached + fresh) and ``cached``
    (True when every finding came from the cache); the scanner
    streams those directly instead of normalising stdout.
    """
    from .normalizer import normalize as _normalize

    binary = _resolve_binary("semgrep")
    if binary is None:
        return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
                "elapsed": 0.0, "skipped_reason": "not installed",
                "command": None}
    # The ruleset snapshot first: its hash is part of the cache key,
    # so a download here must happen before the key is computed.
    ruleset_path, ruleset_warning = ensure_semgrep_ruleset()
    if ruleset_path is not None:
        config_arg = str(ruleset_path)
        ruleset = {"source": "snapshot", "path": str(ruleset_path),
                   "sha256": semgrep_ruleset_fingerprint()}
    else:
        config_arg = "auto"
        ruleset = {"source": "auto"}
    versions = tool_versions_fp(versions_fp or "", "semgrep", project_fps)
    excludes = [a for d in SCAN_EXCLUDES for a in ("--exclude", d)]
    base_args = ["scan", "--config", config_arg, "--json",
                 "--jobs", str(SEMGREP_JOBS)]
    if SEMGREP_MAX_MEMORY_MB:
        base_args += ["--max-memory", str(SEMGREP_MAX_MEMORY_MB)]
    base_args += excludes

    # Limit the Semgrep invocation to targets that need fresh evidence.
    # Called by _run_semgrep. Inputs: targets. Returns dict.
    def _run_targets(targets: list[str]) -> dict:
        result = _run_one(binary, [*base_args, *targets], root, timeout,
                          handle=handle)
        result["command"] = " ".join(
            [BINARIES["semgrep"], *base_args, *targets[:3],
             ("..." if len(targets) > 3 else "")])
        if result.get("skipped_reason"):
            return result
        if ruleset_path is not None:
            prefix = _semgrep_id_prefix(ruleset_path, root)
            result["stdout"] = _strip_semgrep_prefix(
                result.get("stdout") or "", prefix)
        result["ruleset"] = ruleset
        if ruleset_warning:
            result["ruleset_warning"] = ruleset_warning
        return result

    if cache is None or project_id is None or project_fps is None:
        return _run_targets(["."])

    # Per-file path: which files in the working copy lack a cached entry?
    cached = _cached_file_set(cache, project_id, "semgrep", versions)
    payloads = _cached_file_payloads(cache, project_id, "semgrep", versions)
    targets = [rel for rel, sha in sorted(project_fps.items())
               if (rel, sha) not in cached]
    findings: list[dict] = []
    for rel, sha in sorted(project_fps.items()):
        if (rel, sha) in cached:
            findings.extend(payloads.get((rel, sha), []))
    if not targets:
        return {"ok": True, "returncode": 0, "stdout": "", "stderr": "",
                "elapsed": 0.0, "skipped_reason": None,
                "command": "semgrep (all findings from cache)",
                "findings": findings, "cached": True,
                "cached_findings": len(findings), "ruleset": ruleset}
    result = _run_targets(targets)
    if result.get("skipped_reason"):
        # A failed/cancelled run must not serve a partial mix: the
        # caller reports the tool as skipped/timed out, not cached.
        return result
    fresh = _normalize("semgrep", result.get("stdout") or "", root)
    by_rel: dict[str, list[dict]] = {}
    for f in fresh:
        by_rel.setdefault(f.file, []).append(f.to_dict())
    try:
        for rel in targets:
            cache.tool_file_store(project_id, "semgrep", rel,
                                  project_fps[rel], versions,
                                  by_rel.get(rel, []), commit=False)
        cache.flush()
    except Exception as exc:
        # The findings are already computed — a cache-write failure
        # (e.g. "database is locked" under two-track contention,
        # bench-v4 2026-12-02) must not discard them. Warn and
        # continue; the next scan simply re-runs these files.
        logger.warning("semgrep file-cache store failed: %s", exc)
    findings.extend(f.to_dict() for f in fresh)
    result["findings"] = findings
    result["cached"] = False
    result["cached_findings"] = len(findings) - len(fresh)
    result["stdout"] = ""  # findings are carried pre-normalised
    return result


# Called by _run_key. Inputs: root, timeout, handle, cache, project_id, rule_files, project_fps,
# versions_fp. Returns dict.
def _run_lizard(root: Path, timeout: int, handle: ToolRunHandle | None,
                cache=None, project_id: str | None = None,
                rule_files=None, project_fps: dict | None = None,
                versions_fp: str | None = None) -> dict:
    """Lizard with per-file caching (findings are per-file).

    Same shape as :func:`_run_semgrep`: without a cache, the old
    whole-project run; with one, a single invocation on the changed
    files plus cached findings for the rest.
    """
    from .normalizer import normalize as _normalize

    binary = _resolve_binary("lizard")
    if binary is None:
        return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
                "elapsed": 0.0, "skipped_reason": "not installed",
                "command": None}
    versions = tool_versions_fp(versions_fp or "", "lizard", project_fps)
    if cache is None or project_id is None or rule_files is None:
        result = _run_one(binary, ["--csv", "."], root, timeout,
                          handle=handle, usable_stdout="text")
        result["command"] = "lizard --csv ."
        return result
    # The file universe is the rule-run list; fingerprints come from
    # the project map (a rule file missing from it was unreadable —
    # treat it as changed so it is scanned, not silently skipped).
    fps = project_fps or {}
    cached = _cached_file_set(cache, project_id, "lizard", versions)
    payloads = _cached_file_payloads(cache, project_id, "lizard", versions)
    rels = sorted({Path(f).as_posix() for f in rule_files})
    targets = [rel for rel in rels
               if (rel, fps.get(rel, "")) not in cached]
    findings: list[dict] = []
    for rel in rels:
        sha = fps.get(rel)
        if sha is not None and (rel, sha) in cached:
            findings.extend(payloads.get((rel, sha), []))
    if not targets:
        return {"ok": True, "returncode": 0, "stdout": "", "stderr": "",
                "elapsed": 0.0, "skipped_reason": None,
                "command": "lizard (all findings from cache)",
                "findings": findings, "cached": True,
                "cached_findings": len(findings)}
    result = _run_one(binary, ["--csv", *targets], root, timeout,
                      handle=handle, usable_stdout="text")
    result["command"] = "lizard --csv " + " ".join(targets[:3]) + (
        " ..." if len(targets) > 3 else "")
    if result.get("skipped_reason"):
        return result
    fresh = _normalize("lizard", result.get("stdout") or "", root)
    by_rel: dict[str, list[dict]] = {}
    for f in fresh:
        by_rel.setdefault(f.file, []).append(f.to_dict())
    try:
        for rel in targets:
            sha = fps.get(rel)
            if sha is not None:
                cache.tool_file_store(project_id, "lizard", rel, sha, versions,
                                      by_rel.get(rel, []), commit=False)
        cache.flush()
    except Exception as exc:
        # As in _run_semgrep: the findings are already computed, so
        # a cache-write failure must not discard them.
        logger.warning("lizard file-cache store failed: %s", exc)
    findings.extend(f.to_dict() for f in fresh)
    result["findings"] = findings
    result["cached"] = False
    result["cached_findings"] = len(findings) - len(fresh)
    result["stdout"] = ""
    return result


# Called by _run_key. Inputs: root, timeout, handle, cache, project_id, project_fps, versions_fp.
# Returns dict.
def _run_gitleaks_cached(root: Path, timeout: int,
                         handle: ToolRunHandle | None,
                         cache=None, project_id: str | None = None,
                         project_fps: dict | None = None,
                         versions_fp: str | None = None) -> dict:
    """Gitleaks with per-file caching for small change sets.

    Gitleaks findings are per-file (a secret in one file never
    depends on another), but each invocation costs ~0.9 s, so the
    per-file path only runs when at most GITLEAKS_PER_FILE_MAX
    files changed; above that one whole-project run is cheaper.
    The per-file invocations run in a small pool (4 workers).
    """
    from .normalizer import normalize as _normalize

    binary = _resolve_binary("gitleaks")
    if binary is None:
        return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
                "elapsed": 0.0, "skipped_reason": "not installed",
                "command": None}
    versions = tool_versions_fp(versions_fp or "", "gitleaks", project_fps)
    if cache is None or project_id is None or project_fps is None:
        return _run_gitleaks(binary, root, timeout, handle=handle)
    cached = _cached_file_set(cache, project_id, "gitleaks", versions)
    payloads = _cached_file_payloads(cache, project_id, "gitleaks", versions)
    rels = sorted(project_fps)
    changed = [rel for rel in rels
               if (rel, project_fps[rel]) not in cached]
    if len(changed) > GITLEAKS_PER_FILE_MAX:
        return _run_gitleaks(binary, root, timeout, handle=handle)
    findings: list[dict] = []
    for rel in rels:
        sha = project_fps[rel]
        if (rel, sha) in cached:
            findings.extend(payloads.get((rel, sha), []))
    if not changed:
        return {"ok": True, "returncode": 0, "stdout": "", "stderr": "",
                "elapsed": 0.0, "skipped_reason": None,
                "command": "gitleaks (all findings from cache)",
                "findings": findings, "cached": True,
                "cached_findings": len(findings)}
    # One invocation per changed file, in parallel (each ~0.9 s).
    per_file: dict[str, list[dict]] = {}
    errors: list[str] = []
    started = time.monotonic()

    # Inputs: rel. Returns tuple.
    def _one(rel: str):
        res = _run_gitleaks(binary, root, timeout, handle=handle,
                            target=root / rel)
        if res.get("skipped_reason"):
            return rel, None, res["skipped_reason"]
        found = _normalize("gitleaks", res.get("stdout") or "", root)
        return rel, [f.to_dict() for f in found], None

    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = {pool.submit(_one, rel): rel for rel in changed}
        for fut in as_completed(futures):
            rel, found, err = fut.result()
            if err is not None:
                errors.append(f"{rel}: {err}")
                continue
            per_file[rel] = found or []
            findings.extend(found or [])
    if errors:
        # A failed per-file run must not serve a partial mix.
        return {"ok": False, "returncode": None, "stdout": "",
                "stderr": "; ".join(errors),
                "elapsed": round(time.monotonic() - started, 2),
                "skipped_reason": "; ".join(errors),
                "command": "gitleaks (per-file)"}
    try:
        for rel in changed:
            cache.tool_file_store(project_id, "gitleaks", rel,
                                  project_fps[rel], versions,
                                  per_file.get(rel, []), commit=False)
        cache.flush()
    except Exception as exc:
        # As in _run_semgrep: the findings are already computed, so
        # a cache-write failure must not discard them.
        logger.warning("gitleaks file-cache store failed: %s", exc)
    return {"ok": True, "returncode": 0, "stdout": "", "stderr": "",
            "elapsed": round(time.monotonic() - started, 2),
            "skipped_reason": None,
            "command": "gitleaks (per-file, %d changed)" % len(changed),
            "findings": findings, "cached": False,
            "cached_findings": len(findings) - sum(
                len(v) for v in per_file.values())}


# Called by _run_key. Inputs: root, timeout, handle, cache, project_id, manifest_fp, versions_fp.
# Returns dict.
def _run_osv(root: Path, timeout: int, handle: ToolRunHandle | None,
             cache=None, project_id: str | None = None,
             manifest_fp: str | None = None,
             versions_fp: str | None = None) -> dict:
    """OSV-Scanner with whole-result caching (manifest fingerprint + TTL).

    OSV findings depend only on the manifests + the live
    vulnerability DB. A manifest-unchanged re-scan reuses the
    cached stdout (re-normalised by the scanner, so the normalizer
    stays the single parsing path) until the TTL expires. Offline
    mode (CODESCOPE_OSV_OFFLINE=1) passes --offline-vulnerabilities
    and falls back to the online run with a warning when the local
    DB is missing.
    """
    binary = _resolve_binary("osv")
    if binary is None:
        return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
                "elapsed": 0.0, "skipped_reason": "not installed",
                "command": None}
    versions = tool_versions_fp(versions_fp or "", "osv")
    if cache is not None and project_id is not None and manifest_fp:
        try:
            cached_stdout = cache.tool_result_lookup(
                project_id, "osv", manifest_fp, versions, OSV_CACHE_TTL_SECONDS)
        except Exception as exc:
            # A cache failure must not lose the findings: treat it
            # as a miss and run live (bench-v4 lost OSV's 451
            # findings to "database is locked", 2026-12-02).
            logger.warning("osv result-cache lookup failed: %s", exc)
            cached_stdout = None
        if cached_stdout is not None:
            return {"ok": True, "returncode": 0, "stdout": cached_stdout,
                    "stderr": "", "elapsed": 0.0, "skipped_reason": None,
                    "command": "osv-scanner (result from cache)",
                    "cached": True, "cache_ttl_seconds": OSV_CACHE_TTL_SECONDS}

    # Called by _run_osv. Inputs: args. Returns result.
    def _run(args):
        result = _run_one(binary, args, root, timeout, handle=handle)
        result["command"] = " ".join([BINARIES["osv"], *args])
        if result.get("returncode") == 128 and "No package sources" \
                in (result.get("stderr") or ""):
            # No manifests in the project: a clean no-op, not a
            # tool failure (OSV-Scanner exits 128 for it).
            result["ok"] = True
            result["skipped_reason"] = None
            result["stdout"] = '{"results": []}'
        return result

    args = ["scan", "-r", ".", "--format", "json"]
    result = _run([*args, "--offline-vulnerabilities"] if OSV_OFFLINE else args)
    if OSV_OFFLINE and not result.get("ok") and not _looks_like_json(
            result.get("stdout") or ""):
        # No local OSV database (or another offline failure): fall
        # back to the online run instead of losing the findings.
        result = _run(args)
        if result.get("ok") or _looks_like_json(result.get("stdout") or ""):
            result["osv_offline_fallback"] = (
                "OSV offline database unavailable; ran the online scan instead.")
    if (cache is not None and project_id is not None and manifest_fp
            and result.get("ok") and result.get("stdout")):
        try:
            cache.tool_result_store(project_id, "osv", manifest_fp, versions,
                                    result["stdout"], OSV_CACHE_TTL_SECONDS)
        except Exception as exc:
            # As in _run_semgrep: the findings are already computed,
            # so a cache-write failure must not discard them.
            logger.warning("osv result-cache store failed: %s", exc)
    return result


# Remote dependency-resolution failures (phase 2b): Trivy
# resolves some ecosystems (Maven pom.xml without a local ~/.m2
# cache) by fetching from the remote repository during the
# scan; a rate-limit (429) or network failure there aborts the
# WHOLE scan with exit 1 and no JSON — every Trivy finding
# lost, reproducibly, until the remote block clears. The
# honest fallback is one retry with --offline-scan (no API
# requests to identify dependencies): local manifests still
# scan, only remotely-resolved transitive identification is
# skipped, and a warning says so. Other failures (bad config,
# crash) do not retry — they would fail identically offline.
_TRIVY_REMOTE_FAILURE_RE = re.compile(
    r"remote .* repository returned|429 Too Many Requests"
    r"|failed to (?:fetch|download|resolve).*"
    r"(?:repository|registry|maven|pom)"
    r"|dial tcp|connection (?:refused|reset)|i/o timeout"
    r"|no such host|TLS handshake|network is unreachable",
    re.IGNORECASE)


# Called by _run_trivy. Inputs: result. Returns bool.
def _trivy_remote_failure(result: dict) -> bool:
    """True when a failed Trivy run died on remote resolution."""
    if result.get("ok") or _looks_like_json(result.get("stdout") or ""):
        return False
    if str(result.get("skipped_reason") or "").startswith(
            ("cancelled", "timeout")):
        return False
    return bool(_TRIVY_REMOTE_FAILURE_RE.search(
        result.get("stderr") or ""))


# Called by _run_key. Inputs: root, timeout, handle. Returns dict.
def _run_trivy(root: Path, timeout: int, handle: ToolRunHandle | None) -> dict:
    """Trivy whole-project, with --skip-db-update when a DB exists.

    The DB update check is free when the DB is fresh but downloads
    when stale, so scans skip it and the DB is updated by the
    separate `codescope trivy-db-update` command. A stale DB is
    reported in the result (the scanner turns it into a warning)
    instead of silently serving old vulnerability data. Splitting
    the scanners is NOT a win (measured: vuln-only 0.2 s +
    misconfig/secret/license 4.8 s > combined 3.0 s), so all four
    scanners still run together. --skip-version-check keeps the
    scan off the network for update notices; a remote
    dependency-resolution failure retries once offline with a
    warning (see _TRIVY_REMOTE_FAILURE_RE).
    """
    binary = _resolve_binary("trivy")
    if binary is None:
        return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
                "elapsed": 0.0, "skipped_reason": "not installed",
                "command": None}
    db = trivy_db_info()
    args = ["fs", "--format", "json",
            "--scanners", "vuln,misconfig,secret,license",
            "--skip-version-check"]
    if db is not None:
        args.append("--skip-db-update")
    args += ["--skip-dirs", ",".join(SCAN_EXCLUDES), "."]
    result = _run_one(binary, args, root, timeout, handle=handle)
    if _trivy_remote_failure(result):
        offline_args = [*args[:-1], "--offline-scan", "."]
        offline = _run_one(binary, offline_args, root, timeout,
                           handle=handle)
        offline["elapsed"] = round(
            (result.get("elapsed") or 0.0)
            + (offline.get("elapsed") or 0.0), 2)
        if offline.get("ok") or _looks_like_json(
                offline.get("stdout") or ""):
            offline["trivy_offline_fallback"] = (
                "Trivy could not resolve dependencies remotely "
                "(repository rate-limit or network failure); "
                "re-ran with --offline-scan, so remotely-"
                "resolved transitive dependencies may be "
                "missing from its findings.")
            result, args = offline, offline_args
        else:
            # Offline also failed: surface the offline failure
            # (the more local, diagnosable one) with both
            # elapsed times accounted.
            result, args = offline, offline_args
    result["command"] = " ".join([BINARIES["trivy"], *args])
    result["trivy_db"] = db
    return result


# Called by _run_key. Inputs: root, timeout, handle, project_id. Returns dict.
def _run_ruff(root: Path, timeout: int, handle: ToolRunHandle | None,
              project_id: str | None = None) -> dict:
    """Ruff with a persistent per-project --cache-dir (Phase 7).

    Ruff's own cache is content-addressed, so reusing it is sound;
    the directory lives under ~/.cache/codescope (never inside the
    working copy, so later tools never pick it up as source).
    Without a project id (no cache) the old --no-cache run is kept.
    """
    binary = _resolve_binary("ruff")
    if binary is None:
        return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
                "elapsed": 0.0, "skipped_reason": "not installed",
                "command": None}
    excludes = [a for d in SCAN_EXCLUDES for a in ("--exclude", d)]
    if project_id is not None:
        cache_dir = Path.home() / ".cache" / "codescope" / "ruff" / project_id
        args = ["check", "--output-format", "json",
                "--cache-dir", str(cache_dir), *excludes, "."]
    else:
        args = ["check", "--output-format", "json", "--no-cache",
                *excludes, "."]
    result = _run_one(binary, args, root, timeout, handle=handle)
    result["command"] = " ".join([BINARIES["ruff"], *args])
    return result


# Called by scanner.scan. Inputs: root, timeout, profiler, cache, project_id, project_fps,
# rule_files, manifest_fp, on_event, on_tool_done, handle, workers, enabled_tools, bypass_cache.
# Returns dict[str, dict].
def run_all(root, timeout: int = TOOL_TIMEOUT, profiler=None, cache=None,
            project_id: str | None = None, project_fps: dict | None = None,
            rule_files=None, manifest_fp: str | None = None,
            on_event=None, on_tool_done=None, handle: ToolRunHandle | None = None,
            workers: int | None = None,
            enabled_tools: set[str] | frozenset[str] | None = None,
            bypass_cache: bool = False) -> dict[str, dict]:
    """Run every tool once on the working copy at ``root``.

    Returns {tool: {ok, returncode, stdout, stderr, elapsed,
    skipped_reason}} for semgrep, trivy, gitleaks, ruff, biome, lizard,
    jscpd, osv. Missing binaries give ok=False + skipped_reason
    "not installed". Never raises for a missing/failed tool — except
    :class:`ToolCancelled`, which propagates when the run is
    cancelled (the scanner turns it into ScanCancelled / TimeoutError).

    Phase 7 caching (see the module docstring): with *cache* +
    *project_id* + *project_fps* given, Semgrep / Lizard / Gitleaks
    reuse cached per-file findings and OSV reuses its whole result;
    without them every tool runs whole-project as before. Results
    for a per-file-cached tool carry ``findings`` (Finding dicts,
    cached + fresh) and ``cached`` instead of stdout — the scanner
    streams those directly. A cached OSV result carries the raw
    stdout, re-normalised by the scanner.

    *on_event* (optional) is called as ``on_event(tool, event,
    detail)`` with event in started / finished / cached / timeout /
    skipped / error — the server uses it for per-tool progress.
    *on_tool_done* (optional) is called as ``on_tool_done(tool,
    result)`` as soon as one tool finishes, so the scanner can
    normalise + stream that tool's findings immediately instead of
    waiting for the slowest tool. *handle* (optional
    :class:`ToolRunHandle`) owns the live subprocesses; one is
    created when omitted. *workers* caps the parallel pool
    (default ``TOOL_WORKERS`` = 4 — measured: 8-way parallelism
    slows Semgrep from 25 s alone to 67–98 s on 1.5 CPUs).

    *profiler* (optional :class:`codescope.profiler.ScanProfiler`)
    records a ``tools`` stage (the parallel wall time) plus one
    ``tool_<key>`` stage per tool from the tool's own measured
    elapsed time, with stdout bytes and a status of ``ok``,
    ``skipped`` (not installed), ``cached`` or ``error`` (failed /
    timed out). Per-tool durations overlap in wall time — they sum
    to more than the ``tools`` wall stage, by design. Passing no
    profiler changes nothing about the results.

    Scan modes (Phase 12): *enabled_tools* (default: all of
    TOOL_KEYS) selects which tools run at all — a tool outside the
    set is reported as skipped with ``mode_skipped`` True and a
    ``skipped_reason`` of "not run in this scan mode" (the scanner
    lists it in the scan's ``skipped_checks`` instead of warning
    about it). *bypass_cache* (Deep mode) runs every enabled tool
    from scratch: the per-file tool caches, the OSV whole-result
    cache and Ruff's persistent cache-dir are all ignored — the
    runners are called as if no cache existed, so nothing is read
    from or written to the tool caches (see codescope/modes.py for
    the full list of caches Deep bypasses and why).
    """
    root = Path(root)
    if handle is None:
        handle = ToolRunHandle()
    if workers is None:
        workers = TOOL_WORKERS
    if enabled_tools is None:
        enabled_tools = frozenset(TOOL_KEYS)
    else:
        enabled_tools = frozenset(enabled_tools)
    # Deep mode: the tool runners see no cache at all — they run
    # whole-project / live, and store nothing (see the docstring).
    effective_cache = None if bypass_cache else cache
    effective_project_id = None if bypass_cache else project_id
    versions_fp = effective_cache.versions_fp if effective_cache is not None else ""
    manifest_fp = manifest_fp or osv_manifest_fingerprint(project_fps)

    # Forward the event to the registered observer when one is available.
    # Called by _run_key. Inputs: tool, event, detail. Returns None.
    def _emit(tool, event, detail=None):
        if on_event is not None:
            try:
                on_event(tool, event, detail or {})
            except Exception:
                logger.warning("tool event callback failed for %s", tool)

    # Run the selected adapter under the active cache policy and publish its terminal state.
    # Inputs: key. Returns dict. Raises ToolCancelled.
    def _run_key(key: str) -> dict:
        # Phase 12: a tool the scan mode does not run is reported as
        # skipped (never executed) — the scanner lists it in the
        # scan's skipped_checks instead of warning about it.
        if key not in enabled_tools:
            result = {"ok": False, "returncode": None, "stdout": "",
                      "stderr": "", "elapsed": 0.0,
                      "skipped_reason": "not run in this scan mode",
                      "mode_skipped": True, "command": None}
            _emit(key, "skipped",
                  {"reason": "not run in this scan mode"})
            if on_tool_done is not None:
                try:
                    on_tool_done(key, result)
                except Exception:
                    logger.warning("on_tool_done callback failed for %s", key)
            return result
        _emit(key, "started")
        try:
            if key == "semgrep":
                result = _run_semgrep(root, timeout, handle, cache=effective_cache,
                                      project_id=effective_project_id,
                                      project_fps=project_fps,
                                      versions_fp=versions_fp)
            elif key == "trivy":
                result = _run_trivy(root, timeout, handle)
            elif key == "gitleaks":
                result = _run_gitleaks_cached(root, timeout, handle,
                                              cache=effective_cache,
                                              project_id=effective_project_id,
                                              project_fps=project_fps,
                                              versions_fp=versions_fp)
            elif key == "ruff":
                result = _run_ruff(root, timeout, handle,
                                   project_id=effective_project_id)
            elif key == "lizard":
                result = _run_lizard(root, timeout, handle, cache=effective_cache,
                                     project_id=effective_project_id,
                                     rule_files=rule_files,
                                     project_fps=project_fps,
                                     versions_fp=versions_fp)
            elif key == "osv":
                result = _run_osv(root, timeout, handle, cache=effective_cache,
                                  project_id=effective_project_id,
                                  manifest_fp=manifest_fp,
                                  versions_fp=versions_fp)
            else:
                result = _run_tool(key, root, timeout, handle=handle)
        except ToolCancelled:
            # Emit the terminal event before propagating: without it
            # the job's tool list would show this tool as "running"
            # forever on a cancelled / timed-out scan (seen live
            # 2026-12-02 — the job was cancelled but Semgrep stayed
            # "running" in the status). The watchdog's timeout and
            # a user cancel report differently.
            _emit(key, "timeout" if handle.cancel_reason == "timeout"
                  else "cancelled", {})
            raise
        except Exception as exc:  # one tool's crash must not kill the scan
            logger.warning("tool %s failed: %s", key, exc)
            result = {"ok": False, "returncode": None, "stdout": "",
                      "stderr": str(exc), "elapsed": 0.0,
                      "skipped_reason": str(exc), "command": None}
        if handle.cancelled:
            raise ToolCancelled(handle.cancel_reason)
        skipped = result.get("skipped_reason") or ""
        if result.get("cached"):
            _emit(key, "cached", {"findings": result.get("cached_findings", 0)})
        elif skipped.startswith("timeout"):
            _emit(key, "timeout", {"elapsed": result.get("elapsed", 0.0)})
        elif skipped.startswith("cancelled"):
            _emit(key, "cancelled", {})
        elif skipped.startswith("failed"):
            _emit(key, "error", {"reason": skipped,
                                 "elapsed": result.get("elapsed", 0.0)})
        elif skipped:
            _emit(key, "skipped", {"reason": skipped})
        else:
            _emit(key, "finished", {"elapsed": result.get("elapsed", 0.0)})
        if on_tool_done is not None:
            try:
                on_tool_done(key, result)
            except Exception:
                logger.warning("on_tool_done callback failed for %s", key)
        return result

    results: dict[str, dict] = {}
    wall_started_offset = (
        profiler._offset_ms() if profiler is not None else None)
    if profiler is None:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(_run_key, key): key for key in TOOL_KEYS
            }
            for future in as_completed(futures):
                results[futures[future]] = future.result()
    else:
        with profiler.stage("tools") as st:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {
                    pool.submit(_run_key, key): key for key in TOOL_KEYS
                }
                for future in as_completed(futures):
                    results[futures[future]] = future.result()
            st.findings = 0
        for key in TOOL_KEYS:
            result = results[key]
            skipped = result.get("skipped_reason")
            if result.get("cached"):
                status = "cached"
            else:
                status = ("error" if skipped and skipped.startswith(
                              ("failed", "timeout"))
                          else "skipped" if skipped
                          else "ok" if result.get("ok") else "error")
            profiler.record(
                f"tool_{key}",
                (result.get("elapsed") or 0.0) * 1000.0,
                n_bytes=len(result.get("stdout") or ""),
                status=status,
                started_offset_ms=wall_started_offset,
                skipped_reason=skipped,
                returncode=result.get("returncode"),
                cached_findings=result.get("cached_findings", 0),
                ruleset=(result.get("ruleset") or {}).get("source"),
            )
    return {key: results[key] for key in TOOL_KEYS}


__all__ = ["run_all", "TOOL_KEYS", "ToolRunHandle", "ToolCancelled",
           "ensure_semgrep_ruleset", "update_semgrep_ruleset",
           "semgrep_ruleset_fingerprint", "trivy_db_info",
           "trivy_db_update", "osv_manifest_fingerprint",
           "tool_versions_fp"]
