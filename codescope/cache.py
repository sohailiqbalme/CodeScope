# Hashes source, options and tool versions. Supplies scanner and future with reusable SQLite
# records and invalidates stale results.
"""CodeScope — persistent content-hash cache (speed programme, Phase 4).

The cache lives in the existing scan SQLite database (see
:mod:`codescope.store` for the tables — ``cache_meta``,
``file_cache``, ``project_cache`` and ``registry_cache`` — all
created with ``CREATE TABLE IF NOT EXISTS`` so existing scan history
is never dropped). It survives restarts: it is SQLite, not memory.

What is cached, and what is deliberately NOT cached:

- Per file (``file_cache``): the compact per-file symbol record
  (:meth:`codescope.symbol_table.SymbolTable.file_record` — plain
  JSON, no ASTs, no source text) plus that file's own-rule findings
  (SYNTAX + B1/B2/B3/B5/B6 — the rules that depend on one file only).
  Keyed by ``(project_id, rel, content_hash, config_fp,
  versions_fp)``. A file whose bytes are unchanged reuses its record
  without being read or parsed at all.
- Whole scan (``project_cache``): the fingerprint of the whole
  working copy (every non-excluded file's SHA-256) plus the config /
  versions fingerprint, pointing at the completed scan that produced
  those findings. A no-change re-scan reuses that scan's findings
  wholesale (the findings rows are NOT copied — the new scan row
  points at the old scan via ``scans.reused_from_scan_id``, so a
  warm scan adds no duplicate finding rows; see ``store.get_scan``).
- Registry answers (``registry_cache``): one entry per
  ``(ecosystem, package, version)`` with a fetched-at timestamp and
  a TTL (``REGISTRY_CACHE_TTL_SECONDS``). See Phase 8 in
  :mod:`codescope.future`.

What is NEVER served from cache:

- Cross-file rules (R1–R10, B4) always re-run on the assembled
  symbol table — they are cheap after the Phase 3 fixes and their
  inputs change whenever any file changes.
- External tools always re-run on a changed project — a tool finding
  for one file can depend on another file (jscpd duplication,
  Semgrep taint), so per-file tool caching is not sound. Only a
  byte-identical whole project reuses tool findings, via the
  whole-scan entry above.
- Security / dependency findings are never served past their
  invalidation: any content change, path change, parser / analyzer /
  rule / config change, dependency-manifest change, tool-version
  change or vulnerability-DB change invalidates the affected
  entries (see :func:`compute_config_fingerprint` and
  :func:`compute_versions_fingerprint`).

Project identity: ``project_id`` is a stable hash of the project
source — the source kind plus a stable source key (a GitHub URL as
written; a local directory's resolved absolute path; a ZIP's
content hash from its entries' CRC32s, so re-zipping the same
content keeps the identity) — so two different projects never share
entries, while a re-scan of the same project (same URL / ZIP /
directory) hits. Per-file entries are additionally keyed by content
hash, so a file that moves between projects with identical bytes
still reuses only its own per-file result, which is a pure function
of (content, config, versions).

Result states (also returned in the scan result, for the UI):
``freshly_analyzed`` / ``reused_from_cache`` /
``partially_revalidated`` (a file whose record was reused but whose
cross-file findings were recomputed — i.e. every reused file on a
changed project) / ``skipped`` (vendored / excluded — never cached)
``failed`` (unreadable / unparseable input recorded as such).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
import zipfile
from pathlib import Path

from .config import (
    TRIVY_DB_DIR,
    BANNED_FUNCTIONS,
    DEPRECATED_PACKAGES,
    FILE_CACHE_MAX_ENTRIES,
    REGISTRY_CACHE_MAX_ENTRIES,
    REGISTRY_CACHE_TTL_SECONDS,
    TOOL_VERSIONS,
)

__all__ = [
    "CACHE_VERSION",
    "Cache",
    "compute_config_fingerprint",
    "compute_versions_fingerprint",
    "fingerprint_project",
    "project_id_for_source",
    "zip_content_hash",
]

# Bump whenever the cache record shape or the invalidation rules
# change: old entries are then ignored (never trusted under new
# rules) and replaced as scans run. Part of versions_fp.
CACHE_VERSION = "cache-v2"  # Embedded DDL and revised diagnostic normalization.


# Hash the encoded text to make an order-independent fingerprint possible for canonical inputs.
# Called by _vuln_db_fingerprint, project_id_for_source. Inputs: text. Returns str.
def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# Called by __init__. Returns str.
def compute_config_fingerprint() -> str:
    """Hash of everything that changes what the own rules report.

    Banned-function list, deprecated-package list, tool versions and
    the cache version. A config change invalidates every per-file
    entry (the key includes this fingerprint, so old entries simply
    stop matching — they are evicted by cleanup, not trusted).
    """
    payload = {
        "banned": BANNED_FUNCTIONS,
        "deprecated": DEPRECATED_PACKAGES,
        "tool_versions": TOOL_VERSIONS,
        "cache_version": CACHE_VERSION,
    }
    return _sha256_text(json.dumps(payload, sort_keys=True, default=str))


# Called by compute_versions_fingerprint. Returns str.
def _vuln_db_fingerprint() -> str:
    """Best-effort fingerprint of the local vulnerability databases.

    Trivy / OSV keep a downloaded vulnerability DB under the user's
    cache directory; a DB update must invalidate cached dependency
    findings. The DB has no cheap version query, so the fingerprint
    is the (path, size, mtime) listing of the known DB directories —
    any update changes a file's size or mtime. Missing directories
    fingerprint as "absent" (no DB yet: nothing cached against it).
    """
    from pathlib import Path as _P

    candidates = [
        TRIVY_DB_DIR,
        _P.home() / ".cache" / "osv-scanner",
    ]
    parts: list[str] = []
    for directory in candidates:
        if not directory.is_dir():
            parts.append(f"{directory}:absent")
            continue
        for path in sorted(directory.rglob("*")):
            if path.is_file():
                try:
                    stat = path.stat()
                except OSError:
                    continue
                parts.append(
                    f"{path.relative_to(directory)}:{stat.st_size}:{stat.st_mtime_ns}")
    return _sha256_text("\n".join(parts))


# Called by __init__. Returns str.
def compute_versions_fingerprint() -> str:
    """Hash of everything that changes how files are parsed / analysed.

    The source of the parser / analyzer / rule / normalizer / tool
    modules (so ANY code change invalidates the cache — no stale
    findings from an old rule implementation), the tool versions,
    the vulnerability-DB fingerprint and the cache version.
    """
    here = Path(__file__).parent
    module_names = (
        "parser.py", "symbol_table.py", "rules.py", "future.py",
        "normalizer.py", "tools.py", "scan_context.py", "input.py",
        "vendored.py", "config.py",
    )
    digest = hashlib.sha256()
    for name in module_names:
        try:
            digest.update((here / name).read_bytes())
        except OSError:
            digest.update(f"{name}:missing".encode("utf-8"))
    digest.update(_sha256_text(json.dumps(
        TOOL_VERSIONS, sort_keys=True, default=str)).encode("utf-8"))
    digest.update(_vuln_db_fingerprint().encode("utf-8"))
    digest.update(CACHE_VERSION.encode("utf-8"))
    return digest.hexdigest()


# Called by project_id_for_source. Inputs: zip_path. Returns str.
def zip_content_hash(zip_path) -> str:
    """Content hash of a ZIP: names + CRC32s + sizes of its entries.

    Timestamps and entry order are ignored, so re-zipping the same
    content (e.g. the CLI rescan's temp ZIP) keeps the same hash,
    while any content change changes it.
    """
    digest = hashlib.sha256()
    try:
        with zipfile.ZipFile(zip_path) as zf:
            for info in sorted(zf.infolist(), key=lambda i: i.filename):
                digest.update(
                    f"{info.filename}:{info.CRC}:{info.file_size}\n".encode("utf-8"))
    except (OSError, zipfile.BadZipFile):
        # Unreadable ZIP: fall back to the file's own bytes hash.
        try:
            digest.update(Path(zip_path).read_bytes())
        except OSError:
            digest.update(str(zip_path).encode("utf-8"))
    return digest.hexdigest()


def project_id_for_source(source: str, source_type: str) -> str:
    """Stable project identity for a scan source.

    - GitHub URL: the URL as written.
    - Local directory: the resolved absolute path.
    - ZIP: the ZIP's content hash (see :func:`zip_content_hash`).
    - Anything else: the source string as written.
    """
    if source_type == "github":
        key = f"github:{source}"
    elif source_type == "zip":
        key = f"zip:{zip_content_hash(source)}"
    elif source_type == "local":
        key = f"local:{Path(source).resolve()}"
    else:
        key = f"{source_type}:{source}"
    return _sha256_text(f"{CACHE_VERSION}|{key}")


def fingerprint_project(root, exclude_dirs=None,
                        exclude_files=None) -> dict[str, str]:
    """SHA-256 of every file in the working copy (except excluded dirs).

    Returns ``{rel_posix: hex}``. This is the whole-project
    fingerprint the warm-scan check uses: it covers files the own
    rules never read (a README, a workflow YAML, a lockfile) because
    the external tools DO read them — a change to any of them must
    invalidate the whole-scan reuse. Reads are 1 MiB chunks; an
    unreadable file is recorded as ``None``-valued (absent from the
    map) so it cannot silently match a readable one.

    The scanner's own outputs are never project content: the scan
    database file (``exclude_files``) and ``perf-scan-*.json``
    reports are skipped, so a re-scan is not invalidated by the
    previous scan's own artifacts.
    """
    from .config import EXCLUDE_DIRS

    root = Path(root)
    exclude = set(exclude_dirs) if exclude_dirs is not None else EXCLUDE_DIRS
    excluded = {Path(p).resolve() for p in (exclude_files or ())}
    result: dict[str, str] = {}
    stack: list[Path] = [root]
    while stack:
        directory = stack.pop()
        try:
            entries = list(directory.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.name in exclude and entry.is_dir():
                continue
            try:
                if entry.is_dir() and not entry.is_symlink():
                    stack.append(entry)
                elif entry.is_file():
                    if entry.name.startswith("perf-scan-") \
                            and entry.name.endswith(".json"):
                        continue
                    try:
                        if entry.resolve() in excluded:
                            continue
                    except OSError:
                        pass
                    rel = entry.relative_to(root).as_posix()
                    digest = hashlib.sha256()
                    try:
                        with open(entry, "rb") as fh:
                            while True:
                                chunk = fh.read(1024 * 1024)
                                if not chunk:
                                    break
                                digest.update(chunk)
                    except OSError:
                        continue
                    result[rel] = digest.hexdigest()
            except OSError:
                continue
    return result


def project_fingerprint_hash(file_hashes: dict[str, str]) -> str:
    """One hash for a whole-project fingerprint map."""
    digest = hashlib.sha256()
    for rel in sorted(file_hashes):
        digest.update(f"{rel}:{file_hashes[rel]}\n".encode("utf-8"))
    return digest.hexdigest()


def _locked(method):
    """Serialise one Cache object's DB access on its lock (Phase 9).

    One scan shares a single connection between the two tracks (the
    own-rules track and the tools track both write through it — the
    tools track via FindingWriter, which takes the same lock), so
    every method that touches the connection must hold the lock.
    It is an RLock: methods calling each other (flush -> evict) do
    not deadlock, and the registry methods' own `with self._lock`
    blocks nest harmlessly.
    """
    import functools

    # Inputs: args, kwargs. Returns method result.
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


class Cache:
    """The persistent cache, backed by one SQLite connection.

    All methods take the connection's lock implicitly (callers use
    one connection per scan, as ``store`` does). Writes commit at
    once — a crash mid-scan never leaves a half-written entry
    visible, and a later scan can reuse what committed.
    """

    # Inputs: conn. Returns None. Updates instance state.
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        from . import store as _store

        _store.ensure_cache_tables(conn)
        self.config_fp = compute_config_fingerprint()
        self.versions_fp = compute_versions_fingerprint()
        # Registry lookups run in a thread pool (future.py), so the
        # registry-cache methods below are called from worker threads
        # on this one connection: every DB access through them holds
        # this lock (SQLite itself is serialised, and the connection
        # was opened with check_same_thread=False — see store.init_db).
        self._lock = threading.RLock()
        # Bulk-write batching: a commit per file (fsync each) cost
        # 178 s for 3,033 files on synth-big — the cache_store stage
        # was slower than the scan it was speeding up. Bulk callers
        # (scanner) pass commit=False per file and call flush() once
        # at the end; single callers keep the default commit=True.
        # _dirty_projects tracks which projects need an eviction
        # check at flush time (the check itself is O(table), so it
        # must never run per insert).
        self._dirty_projects: set[str] = set()
        # Per-scan counters (also surfaced on the profiler).
        self.file_hits = 0
        self.file_misses = 0
        self.registry_hits = 0
        self.registry_misses = 0

    # Returns None. Writes sqlite state.
    @_locked
    def flush(self) -> None:
        """Commit pending bulk writes and run the eviction check."""
        self.conn.commit()
        for project_id in list(self._dirty_projects):
            self._evict_file_cache(project_id)
        self._dirty_projects.clear()

    # ------------------------------------------------------------ file cache
    # Inputs: project_id, rel, content_hash, commit. Returns dict | None. Writes sqlite state and
    # updates instance state.
    @_locked
    def lookup_file(self, project_id: str, rel: str,
                    content_hash: str, commit: bool = True) -> dict | None:
        """A cached per-file entry, or None.

        The entry is ``{"symbol_record": dict, "findings": [dict]}``
        (Finding dicts, JSON round-tripped). A hit requires the
        content hash AND the current config / versions fingerprints
        to match — any rule, parser, config or tool change is a miss.
        Bulk callers pass ``commit=False`` and call :meth:`flush`
        once at the end (a commit per hit is the same fsync trap as
        the per-file store — see :meth:`store_file`).
        """
        row = self.conn.execute(
            "SELECT payload FROM file_cache WHERE project_id = ?"
            " AND rel = ? AND content_hash = ? AND config_fp = ?"
            " AND versions_fp = ?",
            (project_id, rel, content_hash, self.config_fp,
             self.versions_fp),
        ).fetchone()
        if row is None:
            self.file_misses += 1
            return None
        self.file_hits += 1
        try:
            entry = json.loads(row[0])
        except (ValueError, TypeError):
            self.file_misses += 1
            return None
        # Touch for LRU eviction (one write per hit — committed by
        # the caller: immediately when commit=True, or in bulk by
        # flush() when a scan is looking up thousands of files).
        self.conn.execute(
            "UPDATE file_cache SET last_used = ? WHERE project_id = ?"
            " AND rel = ? AND content_hash = ?",
            (time.time(), project_id, rel, content_hash),
        )
        if commit:
            self.conn.commit()
        else:
            self._dirty_projects.add(project_id)
        return entry

    # Inputs: project_id, rel, content_hash, size, language, symbol_record, findings, commit.
    # Returns None. Writes sqlite state.
    @_locked
    def store_file(self, project_id: str, rel: str, content_hash: str,
                   size: int, language: str | None,
                   symbol_record: dict, findings: list[dict],
                   commit: bool = True) -> None:
        """Persist one file's symbol record + per-file findings.

        Only compact data is stored: the symbol record (no ASTs, no
        source) and the file's own-rule findings. Cross-file findings
        (R1–R10, B4 — including the long R3 messages) are NEVER
        stored here; they are recomputed on every scan from the
        assembled table. Bulk callers pass ``commit=False`` per file
        and call :meth:`flush` once at the end: a commit per file
        cost 178 s for 3,033 files on synth-big (measured), and the
        eviction count check is O(table), so it runs at flush time,
        not per insert.
        """
        payload = json.dumps(
            {"symbol_record": symbol_record, "findings": findings},
            separators=(",", ":"),
        )
        now = time.time()
        self.conn.execute(
            "INSERT OR REPLACE INTO file_cache"
            " (project_id, rel, content_hash, size, language, config_fp,"
            "  versions_fp, payload, created_at, last_used)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (project_id, rel, content_hash, size, language,
             self.config_fp, self.versions_fp, payload, now, now),
        )
        if commit:
            self.conn.commit()
            self._evict_file_cache(project_id)
        else:
            self._dirty_projects.add(project_id)

    # Called by purge_missing. Inputs: project_id, rel. Returns None. Writes sqlite state.
    @_locked
    def purge_file(self, project_id: str, rel: str) -> None:
        """Drop every cached entry for *rel* (deleted / renamed file)."""
        self.conn.execute(
            "DELETE FROM file_cache WHERE project_id = ? AND rel = ?",
            (project_id, rel),
        )
        self.conn.commit()

    @_locked
    def cached_rels(self, project_id: str) -> set[str]:
        """Relative paths with at least one cached entry for the project."""
        rows = self.conn.execute(
            "SELECT DISTINCT rel FROM file_cache WHERE project_id = ?",
            (project_id,),
        ).fetchall()
        return {row[0] for row in rows}

    @_locked
    def purge_missing(self, project_id: str, present: set[str]) -> None:
        """Drop cached entries for files no longer in the project."""
        rows = self.conn.execute(
            "SELECT DISTINCT rel FROM file_cache WHERE project_id = ?",
            (project_id,),
        ).fetchall()
        for (rel,) in rows:
            if rel not in present:
                self.purge_file(project_id, rel)

    # Called by flush, store_file. Inputs: project_id. Returns None. Writes sqlite state.
    @_locked
    def _evict_file_cache(self, project_id: str) -> None:
        """Keep the per-project file cache under its cap (LRU)."""
        count = self.conn.execute(
            "SELECT COUNT(*) FROM file_cache WHERE project_id = ?",
            (project_id,),
        ).fetchone()[0]
        excess = count - FILE_CACHE_MAX_ENTRIES
        if excess <= 0:
            return
        self.conn.execute(
            "DELETE FROM file_cache WHERE rowid IN"
            " (SELECT rowid FROM file_cache WHERE project_id = ?"
            "  ORDER BY last_used ASC LIMIT ?)",
            (project_id, excess),
        )
        self.conn.commit()

    # ---------------------------------------------------------- project cache
    @_locked
    def lookup_project(self, project_id: str, fp_hash: str,
                       mode: str = "standard") -> int | None:
        """Scan id whose findings a byte-identical project may reuse.

        The fingerprint covers every file in the working copy plus
        the config / versions fingerprints, so a hit means the whole
        project — sources, manifests, lockfiles, docs the tools read
        — is unchanged. ``mode`` (Phase 12) is part of the key: a
        Quick scan's findings must never satisfy a Standard scan
        (they lack Semgrep, Trivy, ...), so a hit requires the same
        mode as well. Returns None on any difference.
        """
        row = self.conn.execute(
            "SELECT scan_id FROM project_cache WHERE project_id = ?"
            " AND fp_hash = ? AND config_fp = ? AND versions_fp = ?"
            " AND mode = ?",
            (project_id, fp_hash, self.config_fp, self.versions_fp, mode),
        ).fetchone()
        return int(row[0]) if row else None

    # Inputs: project_id, fp_hash, scan_id, manifest_hash, mode. Returns None. Writes sqlite state.
    @_locked
    def store_project(self, project_id: str, fp_hash: str, scan_id: int,
                      manifest_hash: str | None = None,
                      mode: str = "standard") -> None:
        """Record that *scan_id* is the findings source for this fingerprint.

        Stored under ``mode`` (Phase 12): one warm-reuse row per
        mode, so a Quick scan never overwrites the Standard row (the
        PRIMARY KEY includes mode — see store._ensure_project_cache_mode).
        """
        self.conn.execute(
            "INSERT OR REPLACE INTO project_cache"
            " (project_id, fp_hash, config_fp, versions_fp, scan_id,"
            "  manifest_hash, created_at, mode) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (project_id, fp_hash, self.config_fp, self.versions_fp,
             scan_id, manifest_hash, time.time(), mode),
        )
        self.conn.commit()

    @_locked
    def manifest_hash(self, project_id: str) -> str | None:
        """The manifest hash stored for this project's latest scan."""
        row = self.conn.execute(
            "SELECT manifest_hash FROM project_cache WHERE project_id = ?"
            " ORDER BY created_at DESC LIMIT 1",
            (project_id,),
        ).fetchone()
        return row[0] if row and row[0] else None

    @_locked
    def manifest_deps(self, project_id: str) -> set[tuple[str, str]] | None:
        """The (ecosystem, package) set of the project's last scan.

        None when the project has never been scanned with a cache.
        Stored in ``cache_meta`` (small JSON blob, not a table).
        """
        row = self.conn.execute(
            "SELECT value FROM cache_meta WHERE key = ?",
            (f"manifest_deps:{project_id}",),
        ).fetchone()
        if row is None:
            return None
        try:
            return {tuple(item) for item in json.loads(row[0])}
        except (ValueError, TypeError):
            return None

    # Inputs: project_id, deps. Returns None. Writes sqlite state.
    @_locked
    def store_manifest_deps(self, project_id: str,
                            deps: set[tuple[str, str]]) -> None:
        """Record the project's current (ecosystem, package) set."""
        self.conn.execute(
            "INSERT OR REPLACE INTO cache_meta (key, value) VALUES (?, ?)",
            (f"manifest_deps:{project_id}",
             json.dumps(sorted(deps), separators=(",", ":"))),
        )
        self.conn.commit()

    # --------------------------------------------------------- registry cache
    @_locked
    def registry_lookup(self, ecosystem: str, package: str,
                        version: str | None) -> dict | None:
        """A fresh registry entry, or None (miss / expired / corrupt).

        Expired entries are deleted on read, so a later lookup
        re-fetches instead of serving stale security data. Called
        from registry worker threads: serialised on ``self._lock``.
        """
        with self._lock:
            return self._registry_lookup_locked(ecosystem, package, version)

    # Treat an age equal to the TTL as expired, even when a zero-TTL write and read share one clock
    # tick.
    # Called by registry_lookup. Inputs: ecosystem, package, version. Returns dict | None. Writes
    # sqlite state and updates instance state.
    def _registry_lookup_locked(self, ecosystem: str, package: str,
                                version: str | None) -> dict | None:
        row = self.conn.execute(
            "SELECT payload, fetched_at, ttl_seconds FROM registry_cache"
            " WHERE ecosystem = ? AND package = ? AND version = ?",
            (ecosystem, package, version or ""),
        ).fetchone()
        if row is None:
            self.registry_misses += 1
            return None
        payload, fetched_at, ttl = row
        if time.time() - float(fetched_at) >= float(ttl):
            self.conn.execute(
                "DELETE FROM registry_cache WHERE ecosystem = ?"
                " AND package = ? AND version = ?",
                (ecosystem, package, version or ""),
            )
            self.conn.commit()
            self.registry_misses += 1
            return None
        self.registry_hits += 1
        try:
            return json.loads(payload)
        except (ValueError, TypeError):
            self.registry_misses += 1
            return None

    @_locked
    def registry_store(self, ecosystem: str, package: str,
                       version: str | None, payload: dict,
                       ttl_seconds: int = REGISTRY_CACHE_TTL_SECONDS) -> None:
        """Persist one registry answer with its fetch time + TTL.

        Called from registry worker threads: serialised on ``self._lock``.
        """
        with self._lock:
            self._registry_store_locked(
                ecosystem, package, version, payload, ttl_seconds)

    # Keep the registry store inside the cache lock to serialize concurrent scans.
    # Called by registry_store. Inputs: ecosystem, package, version, payload, ttl_seconds. Returns
    # None. Writes sqlite state.
    def _registry_store_locked(self, ecosystem: str, package: str,
                               version: str | None, payload: dict,
                               ttl_seconds: int = REGISTRY_CACHE_TTL_SECONDS) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO registry_cache"
            " (ecosystem, package, version, payload, fetched_at,"
            "  ttl_seconds) VALUES (?, ?, ?, ?, ?, ?)",
            (ecosystem, package, version or "",
             json.dumps(payload, separators=(",", ":")),
             time.time(), ttl_seconds),
        )
        self.conn.commit()
        count = self.conn.execute(
            "SELECT COUNT(*) FROM registry_cache").fetchone()[0]
        if count > REGISTRY_CACHE_MAX_ENTRIES:
            self.conn.execute(
                "DELETE FROM registry_cache WHERE rowid IN"
                " (SELECT rowid FROM registry_cache"
                "  ORDER BY fetched_at ASC LIMIT ?)",
                (count - REGISTRY_CACHE_MAX_ENTRIES,),
            )
            self.conn.commit()

    @_locked
    def registry_purge_packages(self, ecosystem: str,
                                packages: set[str]) -> int:
        """Drop registry entries for packages no longer listed.

        Called when a manifest change removes dependencies: their
        cached registry answers must not survive the manifest edit.
        Returns the number of rows removed.
        """
        with self._lock:
            return self._registry_purge_locked(ecosystem, packages)

    # Keep the registry purge inside the cache lock to serialize concurrent scans.
    # Called by registry_purge_packages. Inputs: ecosystem, packages. Returns int. Writes sqlite
    # state.
    def _registry_purge_locked(self, ecosystem: str,
                               packages: set[str]) -> int:
        if not packages:
            return 0
        removed = 0
        for package in packages:
            cur = self.conn.execute(
                "DELETE FROM registry_cache WHERE ecosystem = ?"
                " AND package = ?",
                (ecosystem, package),
            )
            removed += cur.rowcount
        self.conn.commit()
        return removed

    # ------------------------------------------------------ tool file cache
    @_locked
    def tool_file_lookup(self, project_id: str, tool: str, rel: str,
                         content_hash: str, versions_fp: str) -> list | None:
        """Cached per-file findings for one tool, or None.

        Phase 7: Semgrep / Lizard / Gitleaks findings are a pure
        function of one file's content (+ tool/ruleset version), so
        an unchanged file's tool findings are reused without
        re-running the tool. The key is (project, tool, rel, hash,
        versions_fp) — a tool, rule or ruleset change is a miss.
        The payload is a JSON list of Finding dicts.
        """
        row = self.conn.execute(
            "SELECT payload FROM tool_file_cache WHERE project_id = ?"
            " AND tool = ? AND rel = ? AND content_hash = ?"
            " AND versions_fp = ?",
            (project_id, tool, rel, content_hash, versions_fp),
        ).fetchone()
        if row is None:
            return None
        try:
            return json.loads(row[0])
        except (ValueError, TypeError):
            return None

    # Inputs: project_id, tool, rel, content_hash, versions_fp, findings, commit. Returns None.
    # Writes sqlite state.
    @_locked
    def tool_file_store(self, project_id: str, tool: str, rel: str,
                        content_hash: str, versions_fp: str,
                        findings: list, commit: bool = True) -> None:
        """Persist one file's findings for one tool (bulk-aware)."""
        self.conn.execute(
            "INSERT OR REPLACE INTO tool_file_cache"
            " (project_id, tool, rel, content_hash, versions_fp, payload,"
            "  updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (project_id, tool, rel, content_hash, versions_fp,
             json.dumps(findings, separators=(",", ":")),
             time.time()),
        )
        if commit:
            self.conn.commit()
        else:
            self._dirty_projects.add(project_id)

    # Inputs: project_id, tool, present. Returns None. Writes sqlite state.
    @_locked
    def tool_file_purge_missing(self, project_id: str, tool: str,
                                present: set[str]) -> None:
        """Drop a tool's cached entries for files no longer present."""
        rows = self.conn.execute(
            "SELECT DISTINCT rel FROM tool_file_cache"
            " WHERE project_id = ? AND tool = ?",
            (project_id, tool),
        ).fetchall()
        for (rel,) in rows:
            if rel not in present:
                self.conn.execute(
                    "DELETE FROM tool_file_cache WHERE project_id = ?"
                    " AND tool = ? AND rel = ?",
                    (project_id, tool, rel),
                )
        self.conn.commit()

    # ---------------------------------------------------- tool result cache
    # Inputs: project_id, tool, input_fp, versions_fp, ttl_seconds. Returns str | None. Writes
    # sqlite state.
    @_locked
    def tool_result_lookup(self, project_id: str, tool: str,
                           input_fp: str, versions_fp: str,
                           ttl_seconds: int) -> str | None:
        """A fresh whole-tool cached result (raw stdout), or None.

        Phase 7: OSV-Scanner findings depend only on the manifests
        (+ the live vulnerability DB), so a manifest-unchanged
        re-scan reuses the whole result until the TTL expires.
        Expired entries are deleted on read, like the registry
        cache — a stale security answer is never served past its
        TTL. The payload is the tool's raw JSON stdout, so the
        normalizer stays the single parsing path on load.
        """
        row = self.conn.execute(
            "SELECT payload, fetched_at, ttl_seconds FROM tool_result_cache"
            " WHERE project_id = ? AND tool = ? AND input_fp = ?"
            " AND versions_fp = ?",
            (project_id, tool, input_fp, versions_fp),
        ).fetchone()
        if row is None:
            return None
        payload, fetched_at, ttl = row
        if time.time() - float(fetched_at) > float(ttl or ttl_seconds):
            self.conn.execute(
                "DELETE FROM tool_result_cache WHERE project_id = ?"
                " AND tool = ? AND input_fp = ? AND versions_fp = ?",
                (project_id, tool, input_fp, versions_fp),
            )
            self.conn.commit()
            return None
        return payload

    # Inputs: project_id, tool, input_fp, versions_fp, payload, ttl_seconds. Returns None. Writes
    # sqlite state.
    @_locked
    def tool_result_store(self, project_id: str, tool: str,
                          input_fp: str, versions_fp: str, payload: str,
                          ttl_seconds: int) -> None:
        """Persist one whole-tool result with its fetch time + TTL."""
        self.conn.execute(
            "INSERT OR REPLACE INTO tool_result_cache"
            " (project_id, tool, input_fp, versions_fp, payload,"
            "  fetched_at, ttl_seconds) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (project_id, tool, input_fp, versions_fp, payload,
             time.time(), ttl_seconds),
        )
        self.conn.commit()

    # -------------------------------------------------------------- statistics
    @_locked
    def stats(self, project_id: str | None = None) -> dict:
        """Cache statistics: entry counts + this scan's hit rates."""
        if project_id is not None:
            files = self.conn.execute(
                "SELECT COUNT(*) FROM file_cache WHERE project_id = ?",
                (project_id,),
            ).fetchone()[0]
            projects = self.conn.execute(
                "SELECT COUNT(*) FROM project_cache WHERE project_id = ?",
                (project_id,),
            ).fetchone()[0]
        else:
            files = self.conn.execute(
                "SELECT COUNT(*) FROM file_cache").fetchone()[0]
            projects = self.conn.execute(
                "SELECT COUNT(*) FROM project_cache").fetchone()[0]
        registry = self.conn.execute(
            "SELECT COUNT(*) FROM registry_cache").fetchone()[0]
        file_total = self.file_hits + self.file_misses
        reg_total = self.registry_hits + self.registry_misses
        return {
            "file_entries": files,
            "project_entries": projects,
            "registry_entries": registry,
            "file_hits": self.file_hits,
            "file_misses": self.file_misses,
            "file_hit_rate": round(self.file_hits / file_total, 4)
            if file_total else None,
            "registry_hits": self.registry_hits,
            "registry_misses": self.registry_misses,
            "registry_hit_rate": round(self.registry_hits / reg_total, 4)
            if reg_total else None,
        }

    # Inputs: project_id. Returns None. Writes sqlite state.
    @_locked
    def clear_project(self, project_id: str) -> None:
        """Drop every cached entry for one project (explicit invalidation)."""
        self.conn.execute(
            "DELETE FROM file_cache WHERE project_id = ?", (project_id,))
        self.conn.execute(
            "DELETE FROM project_cache WHERE project_id = ?", (project_id,))
        self.conn.commit()
