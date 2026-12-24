# Defines file types, limits, tools and rule lists used by input, tools, cache and rules.
# Environment overrides are read at import time.
"""CodeScope shared constants. Setup agent fills TOOL_VERSIONS after install."""
from __future__ import annotations

import os as _os
import sys as _sys
from pathlib import Path as _Path


def default_trivy_cache_dir(
    platform_name: str | None = None,
    os_name: str | None = None,
    env: dict[str, str] | None = None,
    home: _Path | None = None,
) -> _Path:
    """Return Trivy's default cache root for the current OS.

    Priority:
      1. ``TRIVY_CACHE_DIR`` environment override
      2. Windows: ``%LOCALAPPDATA%/trivy``
      3. macOS: ``~/Library/Caches/trivy``
      4. Linux / other POSIX: ``$XDG_CACHE_HOME/trivy`` or ``~/.cache/trivy``
    """
    plat = platform_name if platform_name is not None else _sys.platform
    osn = os_name if os_name is not None else _os.name
    environ = env if env is not None else _os.environ
    user_home = home if home is not None else _Path.home()

    override = environ.get("TRIVY_CACHE_DIR")
    if override:
        return _Path(override)
    if osn == "nt" and environ.get("LOCALAPPDATA"):
        return _Path(environ["LOCALAPPDATA"]) / "trivy"
    if plat == "darwin":
        return user_home / "Library" / "Caches" / "trivy"
    xdg = environ.get("XDG_CACHE_HOME")
    if xdg:
        return _Path(xdg) / "trivy"
    return user_home / ".cache" / "trivy"


# Keep the profiler and cache on the same Trivy DB directory on every OS.
TRIVY_DB_DIR = default_trivy_cache_dir() / "db"

EXCLUDE_DIRS = {
    "node_modules", ".git", "venv", ".venv", "__pycache__", "dist", "build",
    ".idea", ".vscode", ".tox", "site-packages",
}
SOURCE_EXTENSIONS = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".java": "java",
    ".go": "go", ".c": "c", ".cpp": "cpp", ".h": "c", ".cs": "csharp",
    ".rb": "ruby", ".php": "php", ".rs": "rust",
    # Added 2026-12-01 (12-language test): Kotlin was invisible —
    # a Kotlin project scanned 0 files and reported "done". Swift and
    # Scala get the same treatment: jscpd already counts them as code.
    ".kt": "kotlin", ".kts": "kotlin",
    ".swift": "swift", ".scala": "scala",
}
MANIFEST_FILES = {
    "requirements.txt", "pyproject.toml", "package.json", "package-lock.json",
    "pom.xml", "go.mod", "Cargo.toml", "Gemfile",
    # Added 2026-12-01 (12-language test): PHP manifest.
    "composer.json",
}

# Company-banned old functions -> replacement (R6). Configurable per project.
BANNED_FUNCTIONS = {
    "connect_db_v1": "connect_db_v2",
    "login_old": "login_new",
    "old_login": "login_new",
    "get_data_v1": "get_data_v2",
}

# Known dead/deprecated packages -> suggested replacement (R9 / F1).
DEPRECATED_PACKAGES = {
    "moment": "date-fns",
    "request": "node-fetch or axios",
    "node-sass": "sass",
    "nose": "pytest",
    "pycrypto": "pycryptodome",
}

TOOL_TIMEOUT = int(_os.environ.get("CODESCOPE_TOOL_TIMEOUT", "300") or 300)
# Per-tool timeout (seconds): a tool that runs longer than this is
# killed and reported as a warning, never a hang. Env:
# CODESCOPE_TOOL_TIMEOUT. The default (300 s) is unchanged.
# SQLite busy timeout (milliseconds) for every connection: how long
# one connection waits when another holds the write lock. The two
# scan tracks (own rules + external tools) write the same database
# concurrently, and one flush of R3's huge messages can hold the
# lock for seconds on a multi-GB database — the old 5 s was too
# short: bench-v4 lost a whole tool's findings twice to
# "database is locked" (synth-big cold, synth-huge manifest,
# 2026-12-02). 30 s still fails loudly instead of hanging, and the
# scan timeout still bounds the total. Env:
# CODESCOPE_SQLITE_BUSY_TIMEOUT_MS.
SQLITE_BUSY_TIMEOUT_MS = int(
    _os.environ.get("CODESCOPE_SQLITE_BUSY_TIMEOUT_MS", "30000") or 30000)
# Whole-scan wall-clock cap (seconds), enforced by a real watchdog in
# server.py (it kills running tool subprocesses, not just a flag).
# Env: CODESCOPE_SCAN_TIMEOUT_SECONDS. Default 20 minutes.
SCAN_TIMEOUT_SECONDS = int(
    _os.environ.get("CODESCOPE_SCAN_TIMEOUT_SECONDS", str(20 * 60)) or 1200)
# External-tool parallelism: how many tools run at once. The tools
# are subprocesses, so they genuinely overlap — but on a small machine
# (this VM: 1.5 shared CPUs) every extra concurrent CPU-bound tool
# slows the bottleneck (Semgrep: 25 s alone, 67–98 s with 7 others).
# The worker-count benchmark (speed programme Phase 9) sets the
# default from measurement; env: CODESCOPE_TOOL_WORKERS.
TOOL_WORKERS = int(_os.environ.get("CODESCOPE_TOOL_WORKERS", "4") or 4)
# Semgrep: extra workers for the Semgrep engine itself (--jobs).
# Measured on synth-big: jobs 1 == default == 25 s, jobs 4 == 29 s
# (oversubscription on 1.5 CPUs) — so the default is 1, not "all
# cores". Env: CODESCOPE_SEMGREP_JOBS.
SEMGREP_JOBS = int(_os.environ.get("CODESCOPE_SEMGREP_JOBS", "1") or 1)
# Semgrep: memory cap in MB passed as --max-memory (0 = unset, let
# Semgrep decide). Env: CODESCOPE_SEMGREP_MAX_MEMORY_MB.
SEMGREP_MAX_MEMORY_MB = int(
    _os.environ.get("CODESCOPE_SEMGREP_MAX_MEMORY_MB", "0") or 0)
# Semgrep ruleset snapshot: the `--config auto` ruleset (1,074 rules)
# is fetched as JSON from semgrep.dev on EVERY run unless a local
# snapshot exists. The snapshot lives under ~/.cache/codescope and
# is refreshed when older than this many days (a download failure
# keeps the old snapshot and warns; with no snapshot at all the scan
# falls back to `--config auto`). Env:
# CODESCOPE_SEMGREP_RULESET_MAX_AGE_DAYS.
SEMGREP_RULESET_MAX_AGE_DAYS = int(
    _os.environ.get("CODESCOPE_SEMGREP_RULESET_MAX_AGE_DAYS", "7") or 7)
# OSV-Scanner: whole-result cache TTL (seconds) for one manifest
# fingerprint. OSV findings depend only on the manifests + the live
# vulnerability DB, so a manifest-unchanged re-scan reuses the
# result until the TTL expires. Env: CODESCOPE_OSV_CACHE_TTL_SECONDS.
OSV_CACHE_TTL_SECONDS = int(
    _os.environ.get("CODESCOPE_OSV_CACHE_TTL_SECONDS", str(24 * 3600))
    or 86400)
# OSV-Scanner offline mode: when True, pass --offline-vulnerabilities
# (uses the locally downloaded OSV database; if it is missing the
# scan falls back to the online run and warns). Env:
# CODESCOPE_OSV_OFFLINE=1. Default off.
OSV_OFFLINE = _os.environ.get("CODESCOPE_OSV_OFFLINE", "") == "1"
# Gitleaks per-file threshold: when at most this many files changed,
# Gitleaks runs once per changed file with cached results for the
# rest; above it, one whole-project run is cheaper. Measured
# 2026-12-02 on synth-big (3,033 files, under concurrent bench
# load): whole-project 1.6 s; per-file N=1 1.4 s, N=2 1.6 s, N=4
# 1.1 s, N=8 4.9 s, N=16 13.4 s, N=32 29.6 s — the per-invocation
# startup dominates, so the breakeven is ~4, not 32 (the first
# draft's value). Env: CODESCOPE_GITLEAKS_PER_FILE_MAX.
GITLEAKS_PER_FILE_MAX = int(
    _os.environ.get("CODESCOPE_GITLEAKS_PER_FILE_MAX", "4") or 4)
# Server worker concurrency (Phase 13): how many scans run at once.
# Env: CODESCOPE_MAX_CONCURRENT_SCANS. Default 2 (unchanged).
MAX_CONCURRENT_SCANS = int(
    _os.environ.get("CODESCOPE_MAX_CONCURRENT_SCANS", "2") or 2)
NETWORK_TIMEOUT = 10
# Overall wall-clock budget for the parallel registry-lookup stage of
# the dependency checks (future.py): lookups not started by the
# deadline are skipped and reported incomplete, never blocking the
# scan. Per-lookup timeouts (NETWORK_TIMEOUT / npm 15 s) still apply.
REGISTRY_STAGE_BUDGET_SECONDS = 180
# Persistent registry cache (Phase 8): how long a registry answer
# (latest version / deprecation / last release) is trusted before it
# is re-fetched. The cache lives in the scan SQLite DB and survives
# restarts; a manifest change purges entries for dependencies that
# are no longer listed. Security findings are never served from a
# stale cache entry past its TTL.
REGISTRY_CACHE_TTL_SECONDS = 24 * 3600
# Bounded retries for one registry lookup, with exponential backoff
# (delay = REGISTRY_RETRY_BACKOFF_SECONDS * 2**attempt, capped by the
# per-lookup timeout). A lookup that still fails returns None — fail
# open, as before — and the scan degrades gracefully.
REGISTRY_MAX_RETRIES = 3
REGISTRY_RETRY_BACKOFF_SECONDS = 1.0
# Cache size caps (Phase 4): oldest entries are evicted first, so a
# long-lived database cannot grow without bound. A per-file cache
# entry is a compact symbol record + per-file findings (never ASTs,
# never full source, never the bloated cross-file R3 messages).
FILE_CACHE_MAX_ENTRIES = 200000
REGISTRY_CACHE_MAX_ENTRIES = 10000
MAX_ZIP_MB = 200
MAX_FILES = 5000

# Filled in by the setup wave with the actually installed versions.
# None means: not installed on this machine (see README for the reason).
TOOL_VERSIONS: dict[str, str | None] = {
    "semgrep": "1.187.0", "trivy": "0.76.2", "gitleaks": "8.30.1",
    "ruff": "0.17.6", "biome": "2.6.9", "lizard": "1.26.1",
    "jscpd": "5.4.3", "osv-scanner": "2.7.1",
}
