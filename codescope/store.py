# Persists jobs, results, caches, events and fix records in SQLite. Scanner and server use these
# rows for streaming and restart recovery.
"""CodeScope — SQLite scan store (stdlib sqlite3 only).

Tables (DESIGN.md):
  scans(id, source, source_type, started_at, finished_at, status,
        files_scanned, files_total, total_findings)
  findings(id, scan_id, tool, rule_id, category, severity, file, line,
           col, message, fix, safe_fix, status)

``files_scanned`` is the number of source + manifest files the own
rules analysed; ``files_total`` is every file in the working copy
(except caches/venvs/.git) — the files the external tools can report
on. The two numbers differ by design (see scanner.scan): a scan
must not imply a file was checked when it was not.

All queries are parameterised. Timestamps are ISO-8601 UTC.
"""
from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from .config import SQLITE_BUSY_TIMEOUT_MS
from .models import Finding, tool_priority

logger = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    source_type TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL DEFAULT 'running',
    files_scanned INTEGER NOT NULL DEFAULT 0,
    files_total INTEGER NOT NULL DEFAULT 0,
    total_findings INTEGER NOT NULL DEFAULT 0,
    mode TEXT NOT NULL DEFAULT 'standard',
    skipped_checks_json TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER NOT NULL,
    tool TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    file TEXT NOT NULL,
    line INTEGER NOT NULL DEFAULT 0,
    col INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL,
    fix TEXT NOT NULL DEFAULT '',
    safe_fix INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'open',
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);
CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
-- Phase 10: the lookups the API and the rescan path actually run.
CREATE INDEX IF NOT EXISTS idx_findings_scan_tool
    ON findings(scan_id, tool);
CREATE INDEX IF NOT EXISTS idx_findings_scan_file
    ON findings(scan_id, file);
-- Phase 10 fix (2026-12-02): StoredFindings.counts() groups by
-- severity and category. Without a covering index both GROUP BYs
-- fetch every row (including the multi-KB R3 messages) and sort in
-- a temp B-tree — ~9 s each on the synth-huge DB, ~18 s of every
-- scan's wall time for a two-dict answer. This index answers both
-- counts from the index alone.
CREATE INDEX IF NOT EXISTS idx_findings_scan_counts
    ON findings(scan_id, severity, category);
-- Phase 4 cache tables (see codescope/cache.py). Created with
-- CREATE TABLE IF NOT EXISTS so existing scan history is never
-- dropped; never store ASTs, source text, or cross-file finding
-- messages here — only compact per-file records and registry answers.
CREATE TABLE IF NOT EXISTS cache_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS file_cache (
    project_id TEXT NOT NULL,
    rel TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    size INTEGER NOT NULL DEFAULT 0,
    language TEXT,
    config_fp TEXT NOT NULL,
    versions_fp TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at REAL NOT NULL,
    last_used REAL NOT NULL,
    PRIMARY KEY (project_id, rel, content_hash, config_fp, versions_fp)
);
CREATE INDEX IF NOT EXISTS idx_file_cache_project ON file_cache(project_id);
CREATE TABLE IF NOT EXISTS project_cache (
    project_id TEXT NOT NULL,
    fp_hash TEXT NOT NULL,
    config_fp TEXT NOT NULL,
    versions_fp TEXT NOT NULL,
    scan_id INTEGER NOT NULL,
    manifest_hash TEXT,
    created_at REAL NOT NULL,
    mode TEXT NOT NULL DEFAULT 'standard',
    PRIMARY KEY (project_id, fp_hash, config_fp, versions_fp, mode)
);
CREATE TABLE IF NOT EXISTS registry_cache (
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    payload TEXT NOT NULL,
    fetched_at REAL NOT NULL,
    ttl_seconds INTEGER NOT NULL,
    PRIMARY KEY (ecosystem, package, version)
);
-- Phase 7 tool-result caches (see codescope/tools.py). Per-file
-- tool findings (Semgrep / Lizard / Gitleaks — findings that are a
-- pure function of one file's content + the tool/ruleset version)
-- and whole-tool results (OSV-Scanner — findings that depend only
-- on the manifests + the live vulnerability DB, TTL-bounded).
-- Payloads are JSON lists of Finding dicts (per-file) or the tool's
-- raw JSON stdout (whole-result, re-normalised on load so the
-- normalizer stays the single parsing path).
CREATE TABLE IF NOT EXISTS tool_file_cache (
    project_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    rel TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    versions_fp TEXT NOT NULL,
    payload TEXT NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (project_id, tool, rel, content_hash, versions_fp)
);
CREATE INDEX IF NOT EXISTS idx_tool_file_cache_project
    ON tool_file_cache(project_id, tool);
CREATE TABLE IF NOT EXISTS tool_result_cache (
    project_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    input_fp TEXT NOT NULL,
    versions_fp TEXT NOT NULL,
    payload TEXT NOT NULL,
    fetched_at REAL NOT NULL,
    ttl_seconds INTEGER NOT NULL,
    PRIMARY KEY (project_id, tool, input_fp, versions_fp)
);
-- Phase 13 persistent jobs (see codescope/server.py). One row per
-- API scan job, keyed by the public job_id (uuid). The in-memory
-- JOBS dict is only a cache over this table: a server restart
-- recovers every job from here, and a frontend refresh re-attaches
-- to the same row. warnings_json / error_json are JSON-encoded.
CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_for_scan TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    stage TEXT NOT NULL DEFAULT '',
    stage_index INTEGER NOT NULL DEFAULT 0,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    files_total INTEGER NOT NULL DEFAULT 0,
    findings_so_far INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    duration_seconds REAL,
    scan_id INTEGER,
    work_root TEXT NOT NULL DEFAULT '',
    warnings_json TEXT NOT NULL DEFAULT '[]',
    error_json TEXT,
    tools_json TEXT NOT NULL DEFAULT '[]',
    cache_json TEXT,
    mode TEXT NOT NULL DEFAULT 'standard',
    skipped_checks_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
-- Schema v4 (3D backend, 2026-12-02): the event log + derived
-- per-scan state the 3D view rebuilds from after a browser refresh.
-- Events are the source of truth; scan_stages / scan_files /
-- scan_tools are materialised views over them (upserted as events
-- arrive) so the snapshot endpoint is a plain SQLite read. No AST
-- blobs and no source text are stored here — ASTs are re-parsed on
-- demand from the working copy, symbols come from the file cache /
-- a fresh symbol-table build.
CREATE TABLE IF NOT EXISTS scan_events (
    event_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    scan_id INTEGER,
    seq INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    file_id TEXT,
    file_path TEXT,
    language TEXT,
    stage TEXT,
    status TEXT,
    timestamp TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_scan_events_job_seq
    ON scan_events(job_id, seq);
CREATE INDEX IF NOT EXISTS idx_scan_events_scan
    ON scan_events(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_events_file
    ON scan_events(job_id, file_id);
CREATE INDEX IF NOT EXISTS idx_scan_events_time
    ON scan_events(timestamp);
CREATE TABLE IF NOT EXISTS scan_stages (
    job_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'waiting',
    started_at TEXT,
    finished_at TEXT,
    duration_seconds REAL,
    files_done INTEGER NOT NULL DEFAULT 0,
    files_total INTEGER NOT NULL DEFAULT 0,
    detail_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (job_id, stage)
);
CREATE TABLE IF NOT EXISTS scan_files (
    job_id TEXT NOT NULL,
    file_id TEXT NOT NULL,
    language TEXT,
    size INTEGER,
    cache_state TEXT,
    status TEXT NOT NULL DEFAULT 'queued',
    stage_status_json TEXT NOT NULL DEFAULT '{}',
    findings_count INTEGER NOT NULL DEFAULT 0,
    duration_seconds REAL,
    error TEXT,
    PRIMARY KEY (job_id, file_id)
);
CREATE INDEX IF NOT EXISTS idx_scan_files_job ON scan_files(job_id);
CREATE TABLE IF NOT EXISTS scan_tools (
    job_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    elapsed_seconds REAL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (job_id, tool)
);
-- Fix workflow state (3D backend): one row per approved/applied fix
-- attempt, keyed by the finding's store-order index in its scan.
-- Statuses: pending_approval / approved / applied /
-- verification_running / resolved / unresolved / failed.
CREATE TABLE IF NOT EXISTS fix_records (
    id INTEGER PRIMARY KEY,
    job_id TEXT NOT NULL,
    finding_index INTEGER NOT NULL,
    finding_key TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending_approval',
    preview TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    approved_at TEXT,
    applied_at TEXT,
    verification_scan_id INTEGER,
    verification_status TEXT,
    detail_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_fix_records_job ON fix_records(job_id);
"""

# Store schema version (Phase 10): 2 = jobs table + tool caches +
# scans.error + findings indexes. Recorded in cache_meta; the
# migration functions below check the actual columns/tables, so an
# old database upgrades in place without losing scan history.
# 4 (3D backend, 2026-12-02): scan_events / scan_stages / scan_files /
# scan_tools / fix_records tables (see SCHEMA above).
STORE_SCHEMA_VERSION = "4"


# Called by counts, init_db. Inputs: conn. Returns None.
def apply_pragmas(conn: sqlite3.Connection) -> None:
    """Per-connection SQLite pragmas (Phase 10).

    Measured on the synth-huge cold scan (see DESIGN.md): WAL +
    synchronous=NORMAL + busy_timeout lets two scan tracks (own
    rules + external tools) write concurrently without "database is
    locked", and temp_store=MEMORY keeps big sorts off the small
    /tmp. These are connection settings, not schema — every
    connection (scan worker, server endpoints, CLI) must apply
    them; :func:`init_db` does, and any code opening the database
    with plain ``sqlite3.connect`` should call this too.
    """
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    conn.execute(f"PRAGMA busy_timeout = {int(SQLITE_BUSY_TIMEOUT_MS)}")
    conn.execute("PRAGMA temp_store = MEMORY")
    # 64 MiB page cache: the findings tables are large on huge
    # projects; a bigger cache avoids re-reading b-tree pages while
    # the writer inserts 130k rows. Negative = KiB.
    conn.execute("PRAGMA cache_size = -65536")
    conn.execute("PRAGMA foreign_keys = ON")


# Called by init_db, ensure_jobs_table. Inputs: conn. Returns bool.
def _schema_current(conn: sqlite3.Connection) -> bool:
    """True when this database is already at the current schema.

    init_db / ensure_* run on EVERY database open (each server
    request, each event flush, each cache creation), and the full
    SCHEMA script + column migrations take a write lock every
    time — under polling load that starves the scan writer and
    makes scans crawl. When the version record says the current
    version and the v4 tables exist, the schema is complete and
    the script can be skipped: a cheap indexed read replaces
    dozens of DDL statements. A crash mid-migration leaves the
    version at the old value, so the fast path never claims a
    half-migrated database is done (the version upsert is last).
    """
    try:
        row = conn.execute(
            "SELECT value FROM cache_meta"
            " WHERE key = 'store_schema_version'"
        ).fetchone()
        if row is None or row[0] != STORE_SCHEMA_VERSION:
            return False
        row = conn.execute(
            "SELECT COUNT(*) FROM sqlite_master"
            " WHERE type = 'table' AND name IN"
            " ('scan_events', 'scan_stages', 'scan_files',"
            "  'scan_tools', 'fix_records', 'jobs')"
        ).fetchone()
        return row is not None and row[0] == 6
    except sqlite3.Error:
        return False


# Called by finish, init_db. Inputs: conn. Returns None. Writes sqlite state.
def _ensure_scans_error(conn: sqlite3.Connection) -> None:
    """Add the scans.error column (Phase 13: why a scan failed).

    A crash/timeout/cancel reason belongs on the scan row so the
    history shows it, not only on the (newer) jobs table.
    """
    cols = [r[1] for r in conn.execute("PRAGMA table_info(scans)")]
    if "error" not in cols:
        conn.execute("ALTER TABLE scans ADD COLUMN error TEXT")
        conn.commit()


# Called by init_db, get_scan. Inputs: conn. Returns None. Writes sqlite state.
def _ensure_scans_mode(conn: sqlite3.Connection) -> None:
    """Add the scans.mode / scans.skipped_checks_json columns (Phase 12).

    The mode is stored per scan so the history (and a re-scan) knows
    which mode produced these findings; the skipped-checks list is
    the exact set of checks that mode did not run.
    """
    cols = [r[1] for r in conn.execute("PRAGMA table_info(scans)")]
    if "mode" not in cols:
        conn.execute(
            "ALTER TABLE scans ADD COLUMN mode TEXT NOT NULL DEFAULT 'standard'"
        )
        conn.commit()
    if "skipped_checks_json" not in cols:
        conn.execute(
            "ALTER TABLE scans ADD COLUMN skipped_checks_json TEXT"
            " NOT NULL DEFAULT '[]'"
        )
        conn.commit()


# Called by init_db, ensure_jobs_table. Inputs: conn. Returns None. Writes sqlite state.
def _ensure_project_cache_mode(conn: sqlite3.Connection) -> None:
    """Add mode to the project_cache key (Phase 12).

    A whole-scan warm-reuse row must only satisfy a scan in the
    same mode: a Quick scan's findings (no Semgrep, no Trivy, ...)
    reused by a Standard scan would silently drop findings. The
    PRIMARY KEY gains ``mode``, so one project keeps one warm-reuse
    row per mode. Existing rows are 'standard' (the only mode that
    existed before). The table is rebuilt once — project_cache is
    small (one row per project fingerprint), so this is cheap — and
    the function is a no-op once the column exists.
    """
    cols = [r[1] for r in conn.execute("PRAGMA table_info(project_cache)")]
    if not cols or "mode" in cols:
        return
    conn.execute(
        "ALTER TABLE project_cache ADD COLUMN mode TEXT NOT NULL"
        " DEFAULT 'standard'"
    )
    conn.execute(
        "CREATE TABLE project_cache_new ("
        " project_id TEXT NOT NULL,"
        " fp_hash TEXT NOT NULL,"
        " config_fp TEXT NOT NULL,"
        " versions_fp TEXT NOT NULL,"
        " scan_id INTEGER NOT NULL,"
        " manifest_hash TEXT,"
        " created_at REAL NOT NULL,"
        " mode TEXT NOT NULL DEFAULT 'standard',"
        " PRIMARY KEY (project_id, fp_hash, config_fp, versions_fp, mode))"
    )
    conn.execute(
        "INSERT OR IGNORE INTO project_cache_new"
        " (project_id, fp_hash, config_fp, versions_fp, scan_id,"
        "  manifest_hash, created_at, mode)"
        " SELECT project_id, fp_hash, config_fp, versions_fp, scan_id,"
        " manifest_hash, created_at, mode FROM project_cache"
    )
    conn.execute("DROP TABLE project_cache")
    conn.execute("ALTER TABLE project_cache_new RENAME TO project_cache")
    conn.commit()


# Called by init_db, ensure_jobs_table. Inputs: conn. Returns None. Writes sqlite state.
def _ensure_jobs_mode(conn: sqlite3.Connection) -> None:
    """Add the jobs.mode / jobs.skipped_checks_json columns (Phase 12)."""
    cols = [r[1] for r in conn.execute("PRAGMA table_info(jobs)")]
    if "mode" not in cols:
        conn.execute(
            "ALTER TABLE jobs ADD COLUMN mode TEXT NOT NULL DEFAULT 'standard'"
        )
        conn.commit()
    if "skipped_checks_json" not in cols:
        conn.execute(
            "ALTER TABLE jobs ADD COLUMN skipped_checks_json TEXT"
            " NOT NULL DEFAULT '[]'"
        )
        conn.commit()


# Called by recover_crashed_jobs. Inputs: conn. Returns None. Writes sqlite state.
def ensure_jobs_table(conn: sqlite3.Connection) -> None:
    """Create the Phase 13 jobs table (+ the scans.error column).

    Safe on any database (CREATE TABLE IF NOT EXISTS / guarded
    ALTER); never drops data. Fast path: a database already at
    the current schema returns after one indexed read (see
    :func:`_schema_current`).
    """
    if _schema_current(conn):
        return
    conn.executescript(SCHEMA)
    _ensure_files_total(conn)
    _ensure_reused_from(conn)
    _ensure_scans_error(conn)
    _ensure_scans_mode(conn)
    _ensure_project_cache_mode(conn)
    _ensure_jobs_mode(conn)
    # Upsert (not INSERT OR IGNORE): an old database records '3'
    # and must move to the current version when it migrates to v4.
    conn.execute(
        "INSERT INTO cache_meta (key, value)"
        " VALUES ('store_schema_version', ?)"
        " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (STORE_SCHEMA_VERSION,),
    )
    conn.commit()


# Give persisted records a common timestamp representation.
# Called by finish, discard. Returns str.
def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# Called by init_db, get_scan. Inputs: conn. Returns None. Writes sqlite state.
def _ensure_files_total(conn: sqlite3.Connection) -> None:
    """Add the files_total column if this database predates it.

    Some callers open a database with plain sqlite3.connect (no
    init_db), so the migration cannot live in init_db alone.
    """
    cols = [r[1] for r in conn.execute("PRAGMA table_info(scans)")]
    if "files_total" not in cols:
        conn.execute(
            "ALTER TABLE scans ADD COLUMN files_total INTEGER NOT NULL DEFAULT 0"
        )
        conn.commit()


# Called by init_db, get_scan. Inputs: conn. Returns None. Writes sqlite state.
def _ensure_reused_from(conn: sqlite3.Connection) -> None:
    """Add the scans.reused_from_scan_id column (Phase 4 warm scans).

    A warm scan (byte-identical project, same config / versions)
    reuses a previous scan's findings WITHOUT copying the finding
    rows: the new scan row points at the old scan, and ``get_scan``
    follows the pointer. Copying would duplicate the findings —
    on synth-huge the R3 messages alone total 1.74 GB per scan.
    """
    cols = [r[1] for r in conn.execute("PRAGMA table_info(scans)")]
    if "reused_from_scan_id" not in cols:
        conn.execute(
            "ALTER TABLE scans ADD COLUMN reused_from_scan_id INTEGER"
        )
        conn.commit()


# Called by ensure_cache_tables. Inputs: conn. Returns bool.
def _cache_schema_current(conn: sqlite3.Connection) -> bool:
    """True when the cache tables are already at the current schema.

    Same idea as :func:`_schema_current`, for cache.db files (which
    carry ``cache_schema_version``, not ``store_schema_version``):
    ``Cache`` is constructed on every scan and tool run, and the
    full SCHEMA script on each open takes a write lock that starves
    the tool file-cache stores ("database is locked").
    """
    try:
        row = conn.execute(
            "SELECT value FROM cache_meta"
            " WHERE key = 'cache_schema_version'"
        ).fetchone()
        if row is None or row[0] != "1":
            return False
        row = conn.execute(
            "SELECT COUNT(*) FROM sqlite_master"
            " WHERE type = 'table' AND name IN"
            " ('file_cache', 'project_cache', 'registry_cache',"
            "  'tool_file_cache', 'tool_result_cache')"
        ).fetchone()
        if row is None or row[0] != 5:
            return False
        # The slow path also migrates the scans table; an old
        # cache.db can record version '1' yet predate those columns.
        cols = {r[1] for r in conn.execute("PRAGMA table_info(scans)")}
        return {"files_total", "reused_from", "error", "mode"} <= cols
    except sqlite3.Error:
        return False


# Inputs: conn. Returns None. Writes sqlite state.
def ensure_cache_tables(conn: sqlite3.Connection) -> None:
    """Create the Phase 4 cache tables + schema-version record.

    Safe to call on any database (CREATE TABLE IF NOT EXISTS); also
    runs the scans-table migrations so a cache opened on an old
    database still works. ``cache_meta`` records the schema version
    (``cache_schema_version`` = 1) so a future phase can migrate.
    Fast path: a database already at the current schema returns
    after one indexed read (see :func:`_schema_current`).
    """
    if _cache_schema_current(conn):
        return
    conn.executescript(SCHEMA)
    _ensure_files_total(conn)
    _ensure_reused_from(conn)
    _ensure_scans_mode(conn)
    _ensure_project_cache_mode(conn)
    conn.execute(
        "INSERT OR IGNORE INTO cache_meta (key, value)"
        " VALUES ('cache_schema_version', '1')"
    )
    conn.commit()


# Inputs: conn, scan_id, reused_from_scan_id, files_scanned, files_total, total_findings. Returns
# None. Writes sqlite state.
def mark_scan_reused(conn: sqlite3.Connection, scan_id: int,
                     reused_from_scan_id: int, files_scanned: int,
                     files_total: int, total_findings: int) -> None:
    """Mark a scan done as a warm reuse of an earlier scan's findings.

    No finding rows are copied; ``get_scan`` / ``_load_scan_findings``
    resolve the pointer to the source scan's rows.
    """
    _ensure_reused_from(conn)
    conn.execute(
        "UPDATE scans SET finished_at = ?, status = 'done',"
        " files_scanned = ?, files_total = ?, total_findings = ?,"
        " reused_from_scan_id = ? WHERE id = ?",
        (_now(), files_scanned, files_total, total_findings,
         reused_from_scan_id, scan_id),
    )
    conn.commit()


# Inputs: path. Returns sqlite3.Connection. Writes sqlite state.
def init_db(path) -> sqlite3.Connection:
    """Create the database (and tables) if missing; return the connection."""
    path = Path(path)
    if path.parent and str(path.parent) not in ("", "."):
        path.parent.mkdir(parents=True, exist_ok=True)
    # check_same_thread=False: the registry-cache methods (Cache) are
    # called from future.py's lookup thread pool on this connection;
    # they serialise on Cache._lock, and SQLite itself is serialised.
    # Phase 9/10: the two scan tracks share one connection the same
    # way — all writes go through FindingWriter's lock, and WAL +
    # busy_timeout (see apply_pragmas) keeps concurrent readers and
    # the second track's connection from hitting "database is locked".
    conn = sqlite3.connect(str(path), check_same_thread=False)
    apply_pragmas(conn)
    if _schema_current(conn):
        # Already migrated: nothing to do (see _schema_current).
        return conn
    conn.executescript(SCHEMA)
    # Migration for databases created before files_total existed
    # (fix round 3, 2026-12-01): add the column if it is missing.
    _ensure_files_total(conn)
    # Phase 4: warm-scan reuse pointer + cache tables + version record.
    _ensure_reused_from(conn)
    # Phase 13: scan failure reason + persistent jobs table.
    _ensure_scans_error(conn)
    # Phase 12: scan mode + skipped checks + per-mode project cache.
    _ensure_scans_mode(conn)
    _ensure_project_cache_mode(conn)
    _ensure_jobs_mode(conn)
    conn.execute(
        "INSERT OR IGNORE INTO cache_meta (key, value)"
        " VALUES ('cache_schema_version', '1')"
    )
    # Upsert (not INSERT OR IGNORE): an old database records '3'
    # and must move to the current version when it migrates to v4.
    conn.execute(
        "INSERT INTO cache_meta (key, value)"
        " VALUES ('store_schema_version', ?)"
        " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (STORE_SCHEMA_VERSION,),
    )
    conn.commit()
    return conn


# Inputs: conn, source, source_type, mode, skipped_checks. Returns int. Writes sqlite state.
def create_scan(conn: sqlite3.Connection, source: str, source_type: str,
                mode: str = "standard",
                skipped_checks: list | None = None) -> int:
    """Insert a scan row (status 'running') and return its id.

    ``mode`` / ``skipped_checks`` (Phase 12) record which scan mode
    produced this scan and exactly which checks it did not run.
    Callers may pass a raw connection to an old database (see
    test_store_migrates_old_database): the mode columns are added
    here first, like files_total in :func:`set_files_scanned`.
    """
    _ensure_scans_mode(conn)
    cur = conn.execute(
        "INSERT INTO scans (source, source_type, started_at, status,"
        " mode, skipped_checks_json)"
        " VALUES (?, ?, ?, 'running', ?, ?)",
        (source, source_type, _now(), mode,
         json.dumps(list(skipped_checks or []), separators=(",", ":"))),
    )
    conn.commit()
    return int(cur.lastrowid)


# Inputs: conn, scan_id, findings. Returns None. Writes sqlite state.
def save_findings(conn: sqlite3.Connection, scan_id: int,
                  findings: list[Finding]) -> None:
    """Insert findings for a scan and mark the scan finished."""
    conn.executemany(
        "INSERT INTO findings (scan_id, tool, rule_id, category, severity,"
        " file, line, col, message, fix, safe_fix, status)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [(
            scan_id, f.tool, f.rule_id, f.category, f.severity, f.file,
            int(f.line), int(f.col), f.message, f.fix,
            1 if f.safe_fix else 0, f.status,
        ) for f in findings],
    )
    conn.execute(
        "UPDATE scans SET finished_at = ?, status = 'done',"
        " total_findings = ? WHERE id = ?",
        (_now(), len(findings), scan_id),
    )
    conn.commit()


# ------------------------------------------------------- streaming writer

class FindingWriter:
    """Batched, thread-safe, incrementally deduped findings writer.

    Phase 10: findings flow to SQLite in batches DURING the scan
    instead of accumulating in one giant list. ``add`` accepts any
    iterable of Findings (one rule's output, one tool's normalised
    output); rows are inserted with ``executemany`` in a single
    transaction when the batch reaches ``batch_size`` (default 500)
    or ``flush_interval_s`` (default 0.25 s) has passed since the
    last flush — never a commit per finding (that cost 178 s for
    3,033 files in the Phase 4 cache) and never one giant commit at
    the end (a crash would lose the whole scan).

    Dedup is incremental and identical to
    :func:`codescope.models.dedup_findings`: the key is
    ``Finding.dedup_key`` (file, line, rule, first 120 chars of the
    normalised message — the key is SMALL even though the R3
    messages are kilobytes, so the seen-set stays tens of MB while
    the messages themselves stream through). When a finding arrives
    for a key already stored, the higher-priority tool wins
    (``models.TOOL_PRIORITY``: codescope first, then the external
    tools in TOOL_KEYS order) — same preference as the old
    whole-list dedup, in any arrival order (the two-track scan may
    write a tool finding before the own rules run, and tools finish
    in varying order). The losing row is replaced (deleted +
    re-inserted) whether it is still pending or already flushed.

    Thread safety: one writer is shared by both scan tracks (own
    rules on the main thread, tools on the worker thread); every
    mutation holds ``self._lock`` and the connection was opened
    with ``check_same_thread=False``. A crash between flushes loses
    at most one unflushed batch of non-critical findings; the scan
    row itself is only marked done by :meth:`finish`, which is the
    tiered-durability boundary (see DESIGN.md).
    """

    # Inputs: conn, scan_id, batch_size, flush_interval_s, lock, on_finding. Returns None. Updates
    # instance state.
    def __init__(self, conn: sqlite3.Connection, scan_id: int,
                 batch_size: int = 500, flush_interval_s: float = 0.25,
                 lock: threading.RLock | None = None,
                 on_finding=None):
        self.conn = conn
        self.scan_id = scan_id
        self.batch_size = batch_size
        self.flush_interval_s = flush_interval_s
        # *lock* (Phase 9): the scan shares one connection between
        # the two tracks, so the writer must serialise on the same
        # lock the Cache object uses — the scanner passes
        # cache_obj._lock when a cache exists. Without one the
        # writer owns a private lock.
        self.lock = lock if lock is not None else threading.RLock()
        self._lock = self.lock
        self._pending: list[Finding] = []
        self._pending_deletes: list[int] = []
        # dedup_key -> (rowid or None, tool, pending index or None)
        self._seen: dict = {}
        self._stored = 0
        self._last_flush = time.monotonic()
        # *on_finding* (3D backend): optional callback
        # ``on_finding(kind, payload, row_id)`` fired on flush for
        # every newly stored finding (kind ``"detected"``, payload
        # the Finding, row_id its findings-table id) and for every
        # flushed row a higher-priority duplicate replaces (kind
        # ``"duplicate_removed"``, payload a small dict with the
        # dedup key + both tools, row_id the deleted row). The
        # scanner passes the event publisher here, so findings are
        # published as they are actually stored — never synthesised
        # at the end. A failing callback is logged, never fatal.
        self.on_finding = on_finding
        self._pending_dup_events: list[dict] = []

    @property
    def stored(self) -> int:
        """Findings stored so far (after dedup)."""
        with self._lock:
            return self._stored + len(self._pending) - len(
                self._pending_deletes)

    # Inputs: findings. Returns int. Updates instance state.
    def add(self, findings) -> int:
        """Stream findings in; returns how many were kept (post-dedup)."""
        kept = 0
        with self._lock:
            for f in findings:
                key = f.dedup_key()
                entry = self._seen.get(key)
                if entry is None:
                    self._pending.append(f)
                    self._seen[key] = (None, f.tool, len(self._pending) - 1)
                    kept += 1
                else:
                    rowid, tool, _idx = entry
                    if tool_priority(f.tool) < tool_priority(tool):
                        # Higher-priority tool for the same issue:
                        # replace the stored row (in place while it
                        # is still pending, delete + re-insert once
                        # flushed). A lower-priority duplicate — or
                        # an equal-priority one, first-arrived wins —
                        # is dropped, as in dedup_findings.
                        if rowid is None:
                            # Still pending: replace in place.
                            self._pending[_idx] = f
                            self._seen[key] = (None, f.tool, _idx)
                        else:
                            self._pending_deletes.append(rowid)
                            self._pending.append(f)
                            self._seen[key] = (
                                None, f.tool, len(self._pending) - 1)
                            # A flushed row is being replaced: record
                            # the removal for the event callback (the
                            # old finding object is not retained — the
                            # dedup key + both tools identify it).
                            self._pending_dup_events.append({
                                "file": f.file, "line": int(f.line),
                                "rule_id": f.rule_id,
                                "replaced_tool": tool,
                                "winning_tool": f.tool,
                                "row_id": rowid,
                            })
                        kept += 1
            self._maybe_flush_locked()
        return kept

    # Called by add. Returns None.
    def _maybe_flush_locked(self) -> None:
        if not self._pending and not self._pending_deletes:
            return
        now = time.monotonic()
        if (len(self._pending) >= self.batch_size
                or now - self._last_flush >= self.flush_interval_s):
            self._flush_locked()

    def flush(self) -> None:
        """Write every pending row now (one transaction)."""
        with self._lock:
            self._flush_locked()

    # Drain pending writes while the caller holds the lock, preserving publication order.
    # Called by flush, finish. Returns None. Writes sqlite state and updates instance state.
    def _flush_locked(self) -> None:
        if self._pending_deletes:
            self.conn.executemany(
                "DELETE FROM findings WHERE id = ?",
                [(rowid,) for rowid in self._pending_deletes],
            )
            self._stored -= len(self._pending_deletes)
            self._pending_deletes = []
        if self._pending:
            self.conn.executemany(
                "INSERT INTO findings (scan_id, tool, rule_id, category,"
                " severity, file, line, col, message, fix, safe_fix, status)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(
                    self.scan_id, f.tool, f.rule_id, f.category, f.severity,
                    f.file, int(f.line), int(f.col), f.message, f.fix,
                    1 if f.safe_fix else 0, f.status,
                ) for f in self._pending],
            )
            # Rowids from one executemany on an INTEGER PRIMARY KEY
            # are consecutive; last_insert_rowid() is the last one
            # inserted on this connection (executemany itself leaves
            # cursor.lastrowid as None).
            last_id = self.conn.execute(
                "SELECT last_insert_rowid()").fetchone()[0]
            first_id = last_id - len(self._pending) + 1
            for offset, f in enumerate(self._pending):
                self._seen[f.dedup_key()] = (
                    first_id + offset, f.tool, None)
            self._stored += len(self._pending)
            # 3D backend: publish the newly stored findings (and any
            # duplicate removals) now that their row ids exist.
            # The callback runs after the rows are in (but the
            # commit below is what makes them visible); a failing
            # callback must never break the scan.
            if self.on_finding is not None:
                inserted = list(self._pending)
                for offset, f in enumerate(inserted):
                    try:
                        self.on_finding("detected", f, first_id + offset)
                    except Exception as exc:  # noqa: BLE001 - never fatal
                        logger.warning("on_finding callback failed: %s", exc)
            # Duplicate-removal events are consumed on every flush
            # whether or not a callback is set, so the list cannot
            # grow without bound on a scan with no listener.
            dup_events = list(self._pending_dup_events)
            self._pending_dup_events = []
            if self.on_finding is not None:
                for info in dup_events:
                    try:
                        self.on_finding("duplicate_removed", info,
                                        info["row_id"])
                    except Exception as exc:  # noqa: BLE001 - never fatal
                        logger.warning("on_finding callback failed: %s", exc)
            self._pending = []
        self.conn.commit()
        self._last_flush = time.monotonic()

    # Inputs: status, error. Returns None. Writes sqlite state and updates instance state.
    def discard(self, status: str, error: str | None = None) -> None:
        """Drop a cancelled/failed scan's partial findings (Phase 13).

        A scan that did not finish leaves no finding rows behind
        (the old whole-list path never saved them either, so a
        cancelled scan is not a usable baseline for a rescan
        comparison). Marks the scan row with the terminal status.
        """
        with self._lock:
            self._pending = []
            self._pending_deletes = []
            self._pending_dup_events = []
            self.conn.execute(
                "DELETE FROM findings WHERE scan_id = ?", (self.scan_id,))
            if error is not None:
                _ensure_scans_error(self.conn)
                self.conn.execute(
                    "UPDATE scans SET finished_at = ?, status = ?,"
                    " total_findings = 0, error = ? WHERE id = ?",
                    (_now(), status, error, self.scan_id),
                )
            else:
                self.conn.execute(
                    "UPDATE scans SET finished_at = ?, status = ?,"
                    " total_findings = 0 WHERE id = ?",
                    (_now(), status, self.scan_id),
                )
            self.conn.commit()
            self._stored = 0

    # Inputs: status, error. Returns int. Writes sqlite state.
    def finish(self, status: str = "done", error: str | None = None) -> int:
        """Flush and mark the scan row finished. Returns the total."""
        with self._lock:
            self._flush_locked()
            total = self._stored
            if error is not None:
                _ensure_scans_error(self.conn)
                self.conn.execute(
                    "UPDATE scans SET finished_at = ?, status = ?,"
                    " total_findings = ?, error = ? WHERE id = ?",
                    (_now(), status, total, error, self.scan_id),
                )
            else:
                self.conn.execute(
                    "UPDATE scans SET finished_at = ?, status = ?,"
                    " total_findings = ? WHERE id = ?",
                    (_now(), status, total, self.scan_id),
                )
            self.conn.commit()
            return total


# ------------------------------------------------------- lazy findings view

# Called by __len__. Inputs: conn, scan_id, reused_from. Returns int.
def count_scan_findings(conn: sqlite3.Connection, scan_id: int,
                        reused_from: int | None = None) -> int:
    """Row count for one scan (following the warm-reuse pointer)."""
    row = conn.execute(
        "SELECT COUNT(*) FROM findings WHERE scan_id = ?",
        (reused_from if reused_from is not None else scan_id,),
    ).fetchone()
    return int(row[0]) if row else 0


def count_scan_findings_by_severity(conn: sqlite3.Connection,
                                    scan_id: int,
                                    reused_from: int | None = None) -> dict:
    """Severity counts for one scan (following the warm-reuse pointer).

    Answered from the covering index (scan_id, severity, category)
    alone — no finding messages are read, so it is cheap enough to
    poll while a scan is still running (Phase 12 progressive
    results).
    """
    rows = conn.execute(
        "SELECT severity, COUNT(*) FROM findings WHERE scan_id = ?"
        " GROUP BY severity",
        (reused_from if reused_from is not None else scan_id,),
    ).fetchall()
    return {severity: int(n) for severity, n in rows}


# Called by __iter__, __getitem__. Inputs: db_path, scan_id, limit, offset. Returns list[Finding].
def load_findings_page(db_path, scan_id: int, limit: int,
                       offset: int) -> list[Finding]:
    """One page of a scan's findings, in stored order."""
    conn = sqlite3.connect(str(db_path))
    try:
        apply_pragmas(conn)
        rows = conn.execute(
            "SELECT tool, rule_id, category, severity, file, line, col,"
            " message, fix, safe_fix, status FROM findings"
            " WHERE scan_id = ? ORDER BY id LIMIT ? OFFSET ?",
            (scan_id, limit, offset),
        ).fetchall()
    finally:
        conn.close()
    return [
        Finding(tool=r[0], rule_id=r[1], category=r[2], severity=r[3],
                file=r[4], line=r[5], col=r[6], message=r[7], fix=r[8],
                safe_fix=bool(r[9]), status=r[10])
        for r in rows
    ]


class StoredFindings(Sequence):
    """A scan's findings as a lazy, DB-backed sequence.

    Phase 10: ``scanner.scan`` returns this instead of a list of
    130k Finding objects. ``len()``, iteration, indexing and
    slicing all read from SQLite in pages (500 rows) — a warm scan
    of synth-huge no longer materialises 1.9 GB of findings to
    report "no changes". It behaves like a read-only list for the
    callers that need one (``len()``, ``for f in ...``, ``[0]``,
    ``sorted(...)``); callers that need a real list use
    :meth:`to_list`. The scan row's ``total_findings`` is the
    length; a warm-reuse scan follows ``reused_from_scan_id``.
    """

    PAGE = 500

    # Inputs: db_path, scan_id, total, reused_from. Returns None. Updates instance state.
    def __init__(self, db_path, scan_id: int, total: int | None = None,
                 reused_from: int | None = None):
        self.db_path = str(db_path)
        self.scan_id = int(reused_from if reused_from is not None
                           else scan_id)
        self._total = total

    # Expose the result count through Python’s sequence protocol.
    # Called by Python protocol. Returns int. Updates instance state.
    def __len__(self) -> int:
        if self._total is None:
            conn = sqlite3.connect(self.db_path)
            try:
                apply_pragmas(conn)
                self._total = count_scan_findings(conn, self.scan_id)
            finally:
                conn.close()
        return self._total

    # Resolve the requested index or slice using the stored finding order.
    # Called by Python protocol. Inputs: index. Raises IndexError.
    def __getitem__(self, index):
        if isinstance(index, slice):
            start, stop, step = index.indices(len(self))
            if step != 1:
                return [self[i] for i in range(start, stop, step)]
            if stop <= start:
                return []
            return load_findings_page(
                self.db_path, self.scan_id, stop - start, start)
        n = len(self)
        if index < 0:
            index += n
        if index < 0 or index >= n:
            raise IndexError("StoredFindings index out of range")
        return load_findings_page(
            self.db_path, self.scan_id, 1, index)[0]

    # Provide sequential access to stored findings without requiring a second full result list.
    # Called by Python protocol. Yields records or a context handle.
    def __iter__(self):
        offset = 0
        while True:
            page = load_findings_page(
                self.db_path, self.scan_id, self.PAGE, offset)
            if not page:
                return
            yield from page
            offset += len(page)

    def to_list(self) -> list[Finding]:
        """Materialise all findings (only when the caller really needs a list)."""
        return list(self)

    def counts(self) -> dict:
        """Severity/category counts from SQL (no materialisation).

        One GROUP BY over the covering index
        (scan_id, severity, category) — both dicts come from the
        index alone, without touching the finding messages. The
        two-query version full-scanned the findings table twice
        (~9 s each on synth-huge, 2026-12-02).
        """
        conn = sqlite3.connect(self.db_path)
        try:
            apply_pragmas(conn)
            rows = conn.execute(
                "SELECT severity, category, COUNT(*) FROM findings"
                " WHERE scan_id = ? GROUP BY severity, category",
                (self.scan_id,)).fetchall()
        finally:
            conn.close()
        sev: dict[str, int] = {}
        cat: dict[str, int] = {}
        for severity, category, n in rows:
            sev[severity] = sev.get(severity, 0) + n
            cat[category] = cat.get(category, 0) + n
        return {"severity": sev, "category": cat}


# ------------------------------------------------------- persistent jobs

# Inputs: conn, job. Returns None. Writes sqlite state.
def save_job(conn: sqlite3.Connection, job: dict) -> None:
    """Insert or replace one job row from a server job dict."""
    import json as _json

    conn.execute(
        "INSERT OR REPLACE INTO jobs"
        " (job_id, source, source_type, source_for_scan, status, stage,"
        "  stage_index, files_scanned, files_total, findings_so_far,"
        "  started_at, finished_at, duration_seconds, scan_id, work_root,"
        "  warnings_json, error_json, tools_json, cache_json, mode,"
        "  skipped_checks_json)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            job["job_id"], job["source"], job["source_type"],
            job["source_for_scan"], job["status"], job.get("stage") or "",
            job.get("stage_index") or 0, job.get("files_scanned") or 0,
            job.get("files_total") or 0, job.get("findings_so_far") or 0,
            job.get("started_at") or _now(), job.get("finished_at"),
            job.get("duration_seconds"), job.get("scan_id"),
            job.get("work_root") or "",
            _json.dumps(list(job.get("warnings") or [])),
            _json.dumps(job["error"]) if job.get("error") is not None
            else None,
            _json.dumps(list(job.get("tools") or [])),
            _json.dumps(job["cache"]) if job.get("cache") is not None
            else None,
            job.get("mode") or "standard",
            _json.dumps(list(job.get("skipped_checks") or [])),
        ),
    )
    conn.commit()


# Called by list_jobs. Inputs: conn, job_id. Returns dict | None.
def load_job(conn: sqlite3.Connection, job_id: str) -> dict | None:
    """One job row as a server job dict (or None)."""
    import json as _json

    row = conn.execute(
        "SELECT job_id, source, source_type, source_for_scan, status,"
        " stage, stage_index, files_scanned, files_total, findings_so_far,"
        " started_at, finished_at, duration_seconds, scan_id, work_root,"
        " warnings_json, error_json, tools_json, cache_json, mode,"
        " skipped_checks_json"
        " FROM jobs WHERE job_id = ?",
        (job_id,),
    ).fetchone()
    if row is None:
        return None
    (jid, source, source_type, source_for_scan, status, stage,
     stage_index, files_scanned, files_total, findings_so_far,
     started_at, finished_at, duration_seconds, scan_id, work_root,
     warnings_json, error_json, tools_json, cache_json, mode,
     skipped_checks_json) = row
    # Rebuild the monotonic clock fields from the stored wall times:
    # elapsed = now - started_at (a re-attached job shows the time
    # since it started, including across a server restart).
    try:
        started_dt = datetime.fromisoformat(started_at)
        if started_dt.tzinfo is None:
            started_dt = started_dt.replace(tzinfo=timezone.utc)
        elapsed = max(
            0.0, (datetime.now(timezone.utc) - started_dt).total_seconds())
    except (TypeError, ValueError):
        elapsed = 0.0
    now_mono = time.monotonic()
    return {
        "job_id": jid,
        "source": source,
        "source_type": source_type,
        "source_for_scan": source_for_scan,
        "status": status,
        "stage": stage or None,
        "stage_index": stage_index,
        "files_scanned": files_scanned,
        "files_total": files_total,
        "findings_so_far": findings_so_far,
        "started_mono": now_mono - elapsed,
        "started_at": started_at,
        "finished_mono": (now_mono - elapsed + duration_seconds
                          if finished_at is not None
                          and duration_seconds is not None else None),
        "finished_at": finished_at,
        "duration_seconds": duration_seconds,
        "scan_id": scan_id,
        "work_root": work_root,
        "warnings": _json.loads(warnings_json or "[]"),
        "error": _json.loads(error_json) if error_json else None,
        "cancel_requested": False,
        "tools": _json.loads(tools_json or "[]"),
        "cache": _json.loads(cache_json) if cache_json else None,
        "mode": mode or "standard",
        "skipped_checks": _json.loads(skipped_checks_json or "[]"),
    }


def list_jobs(conn: sqlite3.Connection) -> list[dict]:
    """All jobs, newest first (summaries, no findings)."""
    rows = conn.execute(
        "SELECT job_id FROM jobs ORDER BY started_at DESC").fetchall()
    return [load_job(conn, r[0]) for r in rows]


# Inputs: conn. Returns list[str]. Writes sqlite state.
def recover_crashed_jobs(conn: sqlite3.Connection) -> list[str]:
    """Mark jobs that were running when the server died as failed.

    Called once at server startup (Phase 13): a job in queued /
    running / cancelling can never finish after a restart, so it
    comes back as ``failed`` with a clear ``server_restarted``
    error instead of stuck "running" forever. The scan row (if
    any) is marked failed the same way. Returns the recovered job
    ids. A job that was already terminal (done / failed /
    cancelled) is untouched.
    """
    ensure_jobs_table(conn)
    rows = conn.execute(
        "SELECT job_id, scan_id FROM jobs WHERE status IN"
        " ('queued', 'running', 'cancelling')").fetchall()
    recovered = []
    for job_id, scan_id in rows:
        error = {
            "error": "server_restarted",
            "detail": "The server restarted while this scan was running,"
                      " so the scan did not finish.",
            "what_to_do": "Start a new scan if you still want this"
                          " project checked.",
        }
        import json as _json

        conn.execute(
            "UPDATE jobs SET status = 'failed',"
            " finished_at = ?, error_json = ? WHERE job_id = ?",
            (_now(), _json.dumps(error), job_id),
        )
        if scan_id is not None:
            _ensure_scans_error(conn)
            conn.execute(
                "UPDATE scans SET status = 'failed',"
                " finished_at = ?, error = ? WHERE id = ? AND status = 'running'",
                (_now(), "server restarted while the scan was running",
                 scan_id),
            )
        # 3D backend (v4): any 3D stage left "running" by the crash
        # is marked failed — a recovered job must never show a stage
        # as running forever. (No-op on databases without the v4
        # tables; the table is created by ensure_jobs_table above.)
        # Best-effort: a failure here must not block crash recovery.
        try:
            conn.execute(
                "UPDATE scan_stages SET status = 'failed',"
                " finished_at = ? WHERE job_id = ? AND status = 'running'",
                (_now(), job_id),
            )
        except Exception as exc:  # noqa: BLE001 - best-effort recovery
            logger.debug("could not fail open 3D stages for %s: %s",
                         job_id, exc)
        recovered.append(job_id)
    if recovered:
        conn.commit()
    return recovered


# Inputs: conn, scan_id, count, files_total. Returns None. Writes sqlite state.
def set_files_scanned(conn: sqlite3.Connection, scan_id: int, count: int,
                      files_total: int | None = None) -> None:
    """Record how many files a scan covered.

    ``count`` is the source files the own rules analysed;
    ``files_total`` (when given) is every file in the working copy
    — the files the external tools can report on.
    """
    _ensure_files_total(conn)
    if files_total is None:
        conn.execute(
            "UPDATE scans SET files_scanned = ? WHERE id = ?", (count, scan_id)
        )
    else:
        conn.execute(
            "UPDATE scans SET files_scanned = ?, files_total = ?"
            " WHERE id = ?", (count, files_total, scan_id)
        )
    conn.commit()


def get_scan_summary(conn: sqlite3.Connection, scan_id: int) -> dict | None:
    """One scan's metadata without its findings (no materialisation)."""
    _ensure_files_total(conn)
    _ensure_reused_from(conn)
    _ensure_scans_mode(conn)
    row = conn.execute(
        "SELECT id, source, source_type, started_at, finished_at, status,"
        " files_scanned, files_total, total_findings, reused_from_scan_id,"
        " mode, skipped_checks_json"
        " FROM scans WHERE id = ?",
        (scan_id,),
    ).fetchone()
    if row is None:
        return None
    try:
        skipped_checks = json.loads(row[11] or "[]")
    except (ValueError, TypeError):
        skipped_checks = []
    return {
        "id": row[0], "source": row[1], "source_type": row[2],
        "started_at": row[3], "finished_at": row[4], "status": row[5],
        "files_scanned": row[6], "files_total": row[7],
        "total_findings": row[8], "reused_from_scan_id": row[9],
        "mode": row[10] or "standard", "skipped_checks": skipped_checks,
    }


def get_scan(conn: sqlite3.Connection, scan_id: int) -> dict | None:
    """Return one scan as a dict, with its findings list (dicts).

    A warm-reuse scan (``reused_from_scan_id`` set) returns the
    source scan's findings — the rows were never copied, so the
    pointer is followed here. ``reused_from_scan_id`` is included
    in the returned dict (None for a normal scan), as are ``mode``
    and ``skipped_checks`` (Phase 12).
    """
    _ensure_files_total(conn)
    _ensure_reused_from(conn)
    _ensure_scans_mode(conn)
    row = conn.execute(
        "SELECT id, source, source_type, started_at, finished_at, status,"
        " files_scanned, files_total, total_findings, reused_from_scan_id,"
        " mode, skipped_checks_json"
        " FROM scans WHERE id = ?",
        (scan_id,),
    ).fetchone()
    if row is None:
        return None
    try:
        skipped_checks = json.loads(row[11] or "[]")
    except (ValueError, TypeError):
        skipped_checks = []
    scan = {
        "id": row[0], "source": row[1], "source_type": row[2],
        "started_at": row[3], "finished_at": row[4], "status": row[5],
        "files_scanned": row[6], "files_total": row[7],
        "total_findings": row[8],
        "reused_from_scan_id": row[9],
        "mode": row[10] or "standard",
        "skipped_checks": skipped_checks,
    }
    finding_rows = conn.execute(
        "SELECT tool, rule_id, category, severity, file, line, col,"
        " message, fix, safe_fix, status FROM findings"
        " WHERE scan_id = ? ORDER BY id",
        (row[9] if row[9] is not None else scan_id,),
    ).fetchall()
    scan["findings"] = [
        Finding(
            tool=r[0], rule_id=r[1], category=r[2], severity=r[3], file=r[4],
            line=r[5], col=r[6], message=r[7], fix=r[8],
            safe_fix=bool(r[9]), status=r[10],
        ).to_dict()
        for r in finding_rows
    ]
    return scan


# Read saved scan summaries for the history endpoint.
def list_scans(conn: sqlite3.Connection) -> list[dict]:
    """Return scan summaries (no findings), newest first."""
    _ensure_files_total(conn)
    _ensure_scans_mode(conn)
    rows = conn.execute(
        "SELECT id, source, source_type, started_at, finished_at, status,"
        " files_scanned, files_total, total_findings, mode FROM scans"
        " ORDER BY id DESC"
    ).fetchall()
    return [
        {
            "id": r[0], "source": r[1], "source_type": r[2],
            "started_at": r[3], "finished_at": r[4], "status": r[5],
            "files_scanned": r[6], "files_total": r[7],
            "total_findings": r[8], "mode": r[9] or "standard",
        }
        for r in rows
    ]


# ------------------------------------------------------- 3D backend (v4)

# Restore structured SQLite fields while tolerating missing or malformed legacy values.
# Called by get_files, get_tools. Inputs: raw, default.
def _decode_json(raw, default):
    try:
        value = json.loads(raw or "")
    except (ValueError, TypeError):
        return default
    return value if value is not None else default


# Convert the SQLite event row and its JSON payload into the replay representation.
# Called by list_events, list_file_events. Inputs: row. Returns dict.
def _event_to_dict(row) -> dict:
    (event_id, job_id, scan_id, seq, event_type, file_id, file_path,
     language, stage, status, timestamp, metadata_json) = row
    return {
        "event_id": event_id, "job_id": job_id, "scan_id": scan_id,
        "seq": seq, "event_type": event_type, "file_id": file_id,
        "file_path": file_path, "language": language, "stage": stage,
        "status": status, "timestamp": timestamp,
        "metadata": _decode_json(metadata_json, {}),
    }


def insert_event(conn: sqlite3.Connection, event: dict) -> bool:
    """Insert one event; False when the event_id already exists.

    Idempotency is the PRIMARY KEY on event_id + INSERT OR IGNORE:
    re-publishing the same event (a retry, a replayed callback) never
    duplicates it. The caller owns the transaction/commit.
    """
    cur = conn.execute(
        "INSERT OR IGNORE INTO scan_events"
        " (event_id, job_id, scan_id, seq, event_type, file_id,"
        "  file_path, language, stage, status, timestamp, metadata_json)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            event["event_id"], event["job_id"], event.get("scan_id"),
            event["seq"], event["event_type"], event.get("file_id"),
            event.get("file_path"), event.get("language"),
            event.get("stage"), event.get("status"),
            event["timestamp"],
            json.dumps(event.get("metadata") or {}, separators=(",", ":")),
        ),
    )
    return cur.rowcount == 1


def max_event_seq(conn: sqlite3.Connection, job_id: str) -> int:
    """The highest seq stored for a job (0 when it has no events)."""
    row = conn.execute(
        "SELECT MAX(seq) FROM scan_events WHERE job_id = ?",
        (job_id,)).fetchone()
    return int(row[0] or 0)


def list_events(conn: sqlite3.Connection, job_id: str, after_seq: int = 0,
                limit: int = 200) -> list[dict]:
    """Events for a job after a cursor seq, in seq order (replay)."""
    rows = conn.execute(
        "SELECT event_id, job_id, scan_id, seq, event_type, file_id,"
        " file_path, language, stage, status, timestamp, metadata_json"
        " FROM scan_events WHERE job_id = ? AND seq > ?"
        " ORDER BY seq LIMIT ?",
        (job_id, after_seq, limit),
    ).fetchall()
    return [_event_to_dict(r) for r in rows]


def list_file_events(conn: sqlite3.Connection, job_id: str, file_id: str,
                     limit: int = 50) -> list[dict]:
    """A file's events, newest first (its processing history)."""
    rows = conn.execute(
        "SELECT event_id, job_id, scan_id, seq, event_type, file_id,"
        " file_path, language, stage, status, timestamp, metadata_json"
        " FROM scan_events WHERE job_id = ? AND file_id = ?"
        " ORDER BY seq DESC LIMIT ?",
        (job_id, file_id, limit),
    ).fetchall()
    return [_event_to_dict(r) for r in rows]


def upsert_stage(conn: sqlite3.Connection, job_id: str, stage: str,
                 status: str | None = None, started_at: str | None = None,
                 finished_at: str | None = None,
                 duration_seconds: float | None = None,
                 files_done: int | None = None,
                 files_total: int | None = None,
                 detail: dict | None = None) -> None:
    """Insert or update one (job, stage) row; only given fields change."""
    row = conn.execute(
        "SELECT status, started_at, finished_at, duration_seconds,"
        " files_done, files_total, detail_json FROM scan_stages"
        " WHERE job_id = ? AND stage = ?",
        (job_id, stage)).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO scan_stages (job_id, stage, status, started_at,"
            " finished_at, duration_seconds, files_done, files_total,"
            " detail_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (job_id, stage, status or "waiting", started_at, finished_at,
             duration_seconds, files_done or 0, files_total or 0,
             json.dumps(detail or {}, separators=(",", ":"))),
        )
        return
    cur_status, cur_started, cur_finished, cur_dur, cur_done, cur_total, \
        cur_detail = row
    merged = _decode_json(cur_detail, {})
    merged.update(detail or {})
    conn.execute(
        "UPDATE scan_stages SET status = ?, started_at = ?,"
        " finished_at = ?, duration_seconds = ?, files_done = ?,"
        " files_total = ?, detail_json = ? WHERE job_id = ? AND stage = ?",
        (
            status if status is not None else cur_status,
            started_at if started_at is not None else cur_started,
            finished_at if finished_at is not None else cur_finished,
            duration_seconds if duration_seconds is not None else cur_dur,
            files_done if files_done is not None else cur_done,
            files_total if files_total is not None else cur_total,
            json.dumps(merged, separators=(",", ":")),
            job_id, stage,
        ),
    )


def get_stages(conn: sqlite3.Connection, job_id: str) -> list[dict]:
    """All stored stage rows for a job, in insertion order."""
    rows = conn.execute(
        "SELECT stage, status, started_at, finished_at,"
        " duration_seconds, files_done, files_total, detail_json"
        " FROM scan_stages WHERE job_id = ? ORDER BY rowid",
        (job_id,)).fetchall()
    return [
        {
            "stage": r[0], "status": r[1], "started_at": r[2],
            "finished_at": r[3], "duration_seconds": r[4],
            "files_done": r[5], "files_total": r[6],
            "detail": _decode_json(r[7], {}),
        }
        for r in rows
    ]


def upsert_file(conn: sqlite3.Connection, job_id: str, file_id: str,
                language: str | None = None, size: int | None = None,
                cache_state: str | None = None, status: str | None = None,
                stage_status: dict | None = None,
                findings_count: int | None = None,
                duration_seconds: float | None = None,
                error: str | None = None) -> None:
    """Insert or update one (job, file) inventory row."""
    row = conn.execute(
        "SELECT language, size, cache_state, status, stage_status_json,"
        " findings_count, duration_seconds, error FROM scan_files"
        " WHERE job_id = ? AND file_id = ?",
        (job_id, file_id)).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO scan_files (job_id, file_id, language, size,"
            " cache_state, status, stage_status_json, findings_count,"
            " duration_seconds, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (job_id, file_id, language, size, cache_state,
             status or "queued",
             json.dumps(stage_status or {}, separators=(",", ":")),
             findings_count or 0, duration_seconds, error),
        )
        return
    cur_lang, cur_size, cur_cache, cur_status, cur_stages, cur_count, \
        cur_dur, cur_err = row
    merged = _decode_json(cur_stages, {})
    merged.update(stage_status or {})
    conn.execute(
        "UPDATE scan_files SET language = ?, size = ?, cache_state = ?,"
        " status = ?, stage_status_json = ?, findings_count = ?,"
        " duration_seconds = ?, error = ? WHERE job_id = ? AND file_id = ?",
        (
            language if language is not None else cur_lang,
            size if size is not None else cur_size,
            cache_state if cache_state is not None else cur_cache,
            status if status is not None else cur_status,
            json.dumps(merged, separators=(",", ":")),
            findings_count if findings_count is not None else cur_count,
            duration_seconds if duration_seconds is not None else cur_dur,
            error if error is not None else cur_err,
            job_id, file_id,
        ),
    )


# Called by get_file. Inputs: conn, job_id. Returns list[dict].
def get_files(conn: sqlite3.Connection, job_id: str) -> list[dict]:
    """The file inventory for a job, in discovery order."""
    rows = conn.execute(
        "SELECT file_id, language, size, cache_state, status,"
        " stage_status_json, findings_count, duration_seconds, error"
        " FROM scan_files WHERE job_id = ? ORDER BY rowid",
        (job_id,)).fetchall()
    return [
        {
            "file_id": r[0], "file_path": r[0], "language": r[1],
            "size": r[2], "cache_state": r[3], "status": r[4],
            "stage_status": _decode_json(r[5], {}),
            "findings_count": r[6], "duration_seconds": r[7],
            "error": r[8],
        }
        for r in rows
    ]


def get_file(conn: sqlite3.Connection, job_id: str,
             file_id: str) -> dict | None:
    """One file inventory row, or None."""
    rows = get_files(conn, job_id)
    for row in rows:
        if row["file_id"] == file_id:
            return row
    return None


def upsert_tool(conn: sqlite3.Connection, job_id: str, tool: str,
                status: str | None = None,
                elapsed_seconds: float | None = None,
                detail: dict | None = None) -> None:
    """Insert or update one (job, tool) status row."""
    row = conn.execute(
        "SELECT status, elapsed_seconds, detail_json FROM scan_tools"
        " WHERE job_id = ? AND tool = ?",
        (job_id, tool)).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO scan_tools (job_id, tool, status,"
            " elapsed_seconds, detail_json) VALUES (?, ?, ?, ?, ?)",
            (job_id, tool, status or "pending", elapsed_seconds,
             json.dumps(detail or {}, separators=(",", ":"))),
        )
        return
    cur_status, cur_elapsed, cur_detail = row
    merged = _decode_json(cur_detail, {})
    merged.update(detail or {})
    conn.execute(
        "UPDATE scan_tools SET status = ?, elapsed_seconds = ?,"
        " detail_json = ? WHERE job_id = ? AND tool = ?",
        (
            status if status is not None else cur_status,
            elapsed_seconds if elapsed_seconds is not None else cur_elapsed,
            json.dumps(merged, separators=(",", ":")),
            job_id, tool,
        ),
    )


def get_tools(conn: sqlite3.Connection, job_id: str) -> list[dict]:
    """All stored tool rows for a job."""
    rows = conn.execute(
        "SELECT tool, status, elapsed_seconds, detail_json"
        " FROM scan_tools WHERE job_id = ? ORDER BY rowid",
        (job_id,)).fetchall()
    return [
        {
            "tool": r[0], "status": r[1], "elapsed_seconds": r[2],
            "detail": _decode_json(r[3], {}),
        }
        for r in rows
    ]


# Inputs: conn, job_id, finding_index, finding_key, preview. Returns dict. Writes sqlite state.
def create_fix_record(conn: sqlite3.Connection, job_id: str,
                      finding_index: int, finding_key: str,
                      preview: str = "") -> dict:
    """Insert a fix record in pending_approval; return it as a dict."""
    cur = conn.execute(
        "INSERT INTO fix_records (job_id, finding_index, finding_key,"
        " status, preview, created_at) VALUES (?, ?, ?,"
        " 'pending_approval', ?, ?)",
        (job_id, finding_index, finding_key, preview, _now()),
    )
    conn.commit()
    return get_fix_record(conn, int(cur.lastrowid))


# Called by create_fix_record, update_fix_record. Inputs: conn, record_id. Returns dict | None.
def get_fix_record(conn: sqlite3.Connection, record_id: int) -> dict | None:
    """One fix record by id, or None."""
    row = conn.execute(
        "SELECT id, job_id, finding_index, finding_key, status, preview,"
        " created_at, approved_at, applied_at, verification_scan_id,"
        " verification_status, detail_json FROM fix_records WHERE id = ?",
        (record_id,)).fetchone()
    return _fix_to_dict(row) if row is not None else None


def get_fix_for_finding(conn: sqlite3.Connection, job_id: str,
                        finding_index: int) -> dict | None:
    """The newest fix record for one (job, finding), or None."""
    row = conn.execute(
        "SELECT id, job_id, finding_index, finding_key, status, preview,"
        " created_at, approved_at, applied_at, verification_scan_id,"
        " verification_status, detail_json FROM fix_records"
        " WHERE job_id = ? AND finding_index = ?"
        " ORDER BY id DESC LIMIT 1",
        (job_id, finding_index)).fetchone()
    return _fix_to_dict(row) if row is not None else None


def list_fix_records(conn: sqlite3.Connection, job_id: str) -> list[dict]:
    """All fix records for a job, oldest first."""
    rows = conn.execute(
        "SELECT id, job_id, finding_index, finding_key, status, preview,"
        " created_at, approved_at, applied_at, verification_scan_id,"
        " verification_status, detail_json FROM fix_records"
        " WHERE job_id = ? ORDER BY id",
        (job_id,)).fetchall()
    return [_fix_to_dict(r) for r in rows]


# Decode the persisted review record for the fix workflow.
# Called by get_fix_record, list_fix_records. Inputs: row. Returns dict.
def _fix_to_dict(row) -> dict:
    (rid, job_id, finding_index, finding_key, status, preview,
     created_at, approved_at, applied_at, verification_scan_id,
     verification_status, detail_json) = row
    return {
        "id": rid, "job_id": job_id, "finding_index": finding_index,
        "finding_key": finding_key, "status": status, "preview": preview,
        "created_at": created_at, "approved_at": approved_at,
        "applied_at": applied_at,
        "verification_scan_id": verification_scan_id,
        "verification_status": verification_status,
        "detail": _decode_json(detail_json, {}),
    }


# Inputs: conn, record_id, status, approved_at, applied_at, verification_scan_id,
# verification_status, detail. Returns dict | None. Writes sqlite state.
def update_fix_record(conn: sqlite3.Connection, record_id: int,
                      status: str | None = None,
                      approved_at: str | None = None,
                      applied_at: str | None = None,
                      verification_scan_id: int | None = None,
                      verification_status: str | None = None,
                      detail: dict | None = None) -> dict | None:
    """Update a fix record's status/timestamps; return the new dict."""
    record = get_fix_record(conn, record_id)
    if record is None:
        return None
    merged = dict(record["detail"] or {})
    merged.update(detail or {})
    conn.execute(
        "UPDATE fix_records SET status = ?, approved_at = ?,"
        " applied_at = ?, verification_scan_id = ?,"
        " verification_status = ?, detail_json = ? WHERE id = ?",
        (
            status if status is not None else record["status"],
            approved_at if approved_at is not None else record["approved_at"],
            applied_at if applied_at is not None else record["applied_at"],
            (verification_scan_id if verification_scan_id is not None
             else record["verification_scan_id"]),
            (verification_status if verification_status is not None
             else record["verification_status"]),
            json.dumps(merged, separators=(",", ":")),
            record_id,
        ),
    )
    conn.commit()
    return get_fix_record(conn, record_id)


__all__ = ["init_db", "apply_pragmas", "create_scan", "save_findings",
           "set_files_scanned", "get_scan", "get_scan_summary",
           "list_scans", "ensure_cache_tables", "mark_scan_reused",
           "FindingWriter", "StoredFindings", "count_scan_findings",
           "count_scan_findings_by_severity", "load_findings_page",
           "save_job", "load_job", "list_jobs",
           "recover_crashed_jobs", "ensure_jobs_table",
           "STORE_SCHEMA_VERSION",
           "insert_event", "max_event_seq", "list_events",
           "list_file_events", "upsert_stage", "get_stages",
           "upsert_file", "get_files", "get_file", "upsert_tool",
           "get_tools", "create_fix_record", "get_fix_record",
           "get_fix_for_finding", "list_fix_records",
           "update_fix_record"]
