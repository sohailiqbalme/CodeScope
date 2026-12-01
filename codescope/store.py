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

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .models import Finding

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
    total_findings INTEGER NOT NULL DEFAULT 0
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
    PRIMARY KEY (project_id, fp_hash, config_fp, versions_fp)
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
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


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


def ensure_cache_tables(conn: sqlite3.Connection) -> None:
    """Create the Phase 4 cache tables + schema-version record.

    Safe to call on any database (CREATE TABLE IF NOT EXISTS); also
    runs the scans-table migrations so a cache opened on an old
    database still works. ``cache_meta`` records the schema version
    (``cache_schema_version`` = 1) so a future phase can migrate.
    """
    conn.executescript(SCHEMA)
    _ensure_files_total(conn)
    _ensure_reused_from(conn)
    conn.execute(
        "INSERT OR IGNORE INTO cache_meta (key, value)"
        " VALUES ('cache_schema_version', '1')"
    )
    conn.commit()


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


def init_db(path) -> sqlite3.Connection:
    """Create the database (and tables) if missing; return the connection."""
    path = Path(path)
    if path.parent and str(path.parent) not in ("", "."):
        path.parent.mkdir(parents=True, exist_ok=True)
    # check_same_thread=False: the registry-cache methods (Cache) are
    # called from future.py's lookup thread pool on this connection;
    # they serialise on Cache._lock, and SQLite itself is serialised.
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    # Migration for databases created before files_total existed
    # (fix round 3, 2026-12-01): add the column if it is missing.
    _ensure_files_total(conn)
    # Phase 4: warm-scan reuse pointer + cache tables + version record.
    _ensure_reused_from(conn)
    conn.execute(
        "INSERT OR IGNORE INTO cache_meta (key, value)"
        " VALUES ('cache_schema_version', '1')"
    )
    conn.commit()
    return conn


def create_scan(conn: sqlite3.Connection, source: str, source_type: str) -> int:
    """Insert a scan row (status 'running') and return its id."""
    cur = conn.execute(
        "INSERT INTO scans (source, source_type, started_at, status)"
        " VALUES (?, ?, ?, 'running')",
        (source, source_type, _now()),
    )
    conn.commit()
    return int(cur.lastrowid)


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


def get_scan(conn: sqlite3.Connection, scan_id: int) -> dict | None:
    """Return one scan as a dict, with its findings list (dicts).

    A warm-reuse scan (``reused_from_scan_id`` set) returns the
    source scan's findings — the rows were never copied, so the
    pointer is followed here. ``reused_from_scan_id`` is included
    in the returned dict (None for a normal scan).
    """
    _ensure_files_total(conn)
    _ensure_reused_from(conn)
    row = conn.execute(
        "SELECT id, source, source_type, started_at, finished_at, status,"
        " files_scanned, files_total, total_findings, reused_from_scan_id"
        " FROM scans WHERE id = ?",
        (scan_id,),
    ).fetchone()
    if row is None:
        return None
    scan = {
        "id": row[0], "source": row[1], "source_type": row[2],
        "started_at": row[3], "finished_at": row[4], "status": row[5],
        "files_scanned": row[6], "files_total": row[7],
        "total_findings": row[8],
        "reused_from_scan_id": row[9],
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


def list_scans(conn: sqlite3.Connection) -> list[dict]:
    """Return scan summaries (no findings), newest first."""
    _ensure_files_total(conn)
    rows = conn.execute(
        "SELECT id, source, source_type, started_at, finished_at, status,"
        " files_scanned, files_total, total_findings FROM scans ORDER BY id DESC"
    ).fetchall()
    return [
        {
            "id": r[0], "source": r[1], "source_type": r[2],
            "started_at": r[3], "finished_at": r[4], "status": r[5],
            "files_scanned": r[6], "files_total": r[7],
            "total_findings": r[8],
        }
        for r in rows
    ]


__all__ = ["init_db", "create_scan", "save_findings", "set_files_scanned",
           "get_scan", "list_scans", "ensure_cache_tables",
           "mark_scan_reused"]
