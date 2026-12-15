# Pytest regression coverage for models, scanner, store. Fixtures supply the inputs. Tests return
# no value and report mismatches through assertions.
"""Scanner counts and the Trivy/uv.lock warning (fix round 3, 2026-12-01).

"Files scanned" used to count only the own-rules file list while the
external tools reported on the whole working copy, so a scan could
report findings in files it never counted. The scan now reports three
honest numbers (see scanner.scan), and a Trivy 0 on a uv.lock that
OSV flags gets a warning instead of reading as "clean".
"""
import sqlite3
from pathlib import Path

from codescope import scanner, store
from codescope.models import Finding


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by test_count_all_files_excludes_caches. Inputs: root, name. Returns None. Writes files.
def _write(root: Path, name: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x\n", encoding="utf-8")


# Run the case in a disposable directory to isolate filesystem state.
def test_count_all_files_excludes_caches(tmp_path):
    """_count_all_files counts every file in the working copy except
    EXCLUDE_DIRS (caches, venvs, .git) — the file universe the
    external tools can report on."""
    _write(tmp_path, "app.py")
    _write(tmp_path, "uv.lock")
    _write(tmp_path, ".github/workflows/ci.yml")
    _write(tmp_path, "docs/guide.md")
    _write(tmp_path, ".venv/lib/code.py")
    _write(tmp_path, "node_modules/pkg/index.js")
    _write(tmp_path, ".git/config")
    assert scanner._count_all_files(tmp_path) == 4


# Called by test_trivy_uv_lock_warning_fires, test_trivy_uv_lock_warning_silent_when_agreeing.
# Inputs: tool, file. Returns Finding.
def _finding(tool: str, file: str) -> Finding:
    return Finding(tool=tool, rule_id="X", category="vulnerability",
                   severity="High", file=file, line=0, col=0, message="m")


# Called by test_trivy_uv_lock_warning_fires, test_trivy_uv_lock_warning_silent_when_agreeing.
# Inputs: tmp_path, findings. Returns tuple.
def _warn_db(tmp_path, findings: list[Finding]):
    """A scan DB holding *findings*, for the warning helper (Phase 10:
    it reads stored rows, not an in-memory list)."""
    db_path = tmp_path / "warn.db"
    conn = store.init_db(db_path)
    scan_id = store.create_scan(conn, "x", "local")
    store.save_findings(conn, scan_id, findings)
    return conn, scan_id


# Run the case in a disposable directory to isolate filesystem state.
def test_trivy_uv_lock_warning_fires(tmp_path):
    """OSV flags a uv.lock and Trivy reports nothing on it: warn,
    and name the OSV count — a bare 'trivy 0' must not read as clean."""
    conn, scan_id = _warn_db(
        tmp_path, [_finding("osv", "uv.lock"), _finding("osv", "uv.lock")])
    warnings: list[str] = []
    scanner._warn_trivy_uv_lock(conn, scan_id, warnings)
    assert len(warnings) == 1
    assert "2" in warnings[0]
    assert "OSV" in warnings[0] and "Trivy" in warnings[0]


# Run the case in a disposable directory to isolate filesystem state.
def test_trivy_uv_lock_warning_silent_when_agreeing(tmp_path):
    """No warning when Trivy also reports on the uv.lock, or when
    OSV finds nothing there either (both tools agree)."""
    conn, scan_id = _warn_db(
        tmp_path, [_finding("osv", "uv.lock"), _finding("trivy", "uv.lock")])
    warnings: list[str] = []
    scanner._warn_trivy_uv_lock(conn, scan_id, warnings)
    assert warnings == []
    conn2, scan_id2 = _warn_db(
        tmp_path, [_finding("osv", "requirements.txt")])
    scanner._warn_trivy_uv_lock(conn2, scan_id2, warnings)
    assert warnings == []


# Run the case in a disposable directory to isolate filesystem state.
def test_store_migrates_old_database(tmp_path):
    """A database created before files_total existed gains the
    column on open, and get_scan returns it (old scans read 0)."""
    db_path = tmp_path / "old.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "CREATE TABLE scans (id INTEGER PRIMARY KEY, source TEXT NOT NULL,"
        " source_type TEXT NOT NULL, started_at TEXT NOT NULL,"
        " finished_at TEXT, status TEXT NOT NULL DEFAULT 'running',"
        " files_scanned INTEGER NOT NULL DEFAULT 0,"
        " total_findings INTEGER NOT NULL DEFAULT 0)")
    conn.execute(
        "CREATE TABLE findings (id INTEGER PRIMARY KEY, scan_id INTEGER"
        " NOT NULL, tool TEXT NOT NULL, rule_id TEXT NOT NULL,"
        " category TEXT NOT NULL, severity TEXT NOT NULL, file TEXT NOT NULL,"
        " line INTEGER NOT NULL DEFAULT 0, col INTEGER NOT NULL DEFAULT 0,"
        " message TEXT NOT NULL, fix TEXT NOT NULL DEFAULT '',"
        " safe_fix INTEGER NOT NULL DEFAULT 0,"
        " status TEXT NOT NULL DEFAULT 'open')")
    scan_id = store.create_scan(conn, "x", "local")
    conn.close()

    conn = store.init_db(db_path)
    cols = [r[1] for r in conn.execute("PRAGMA table_info(scans)")]
    assert "files_total" in cols
    store.set_files_scanned(conn, scan_id, 5, files_total=42)
    record = store.get_scan(conn, scan_id)
    assert record["files_scanned"] == 5
    assert record["files_total"] == 42
    conn.close()
