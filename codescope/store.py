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


def init_db(path) -> sqlite3.Connection:
    """Create the database (and tables) if missing; return the connection."""
    path = Path(path)
    if path.parent and str(path.parent) not in ("", "."):
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    # Migration for databases created before files_total existed
    # (fix round 3, 2026-12-01): add the column if it is missing.
    _ensure_files_total(conn)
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
    """Return one scan as a dict, with its findings list (dicts)."""
    _ensure_files_total(conn)
    row = conn.execute(
        "SELECT id, source, source_type, started_at, finished_at, status,"
        " files_scanned, files_total, total_findings FROM scans WHERE id = ?",
        (scan_id,),
    ).fetchone()
    if row is None:
        return None
    scan = {
        "id": row[0], "source": row[1], "source_type": row[2],
        "started_at": row[3], "finished_at": row[4], "status": row[5],
        "files_scanned": row[6], "files_total": row[7],
        "total_findings": row[8],
    }
    finding_rows = conn.execute(
        "SELECT tool, rule_id, category, severity, file, line, col,"
        " message, fix, safe_fix, status FROM findings"
        " WHERE scan_id = ? ORDER BY id",
        (scan_id,),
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
           "get_scan", "list_scans"]
