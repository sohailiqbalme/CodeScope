# Pytest regression coverage for models, scanner, store. Fixtures supply the inputs. Tests return
# no value and report mismatches through assertions.
"""Phase 10 streaming / SQLite tests (2026-12-02).

Findings stream to SQLite in batches during the scan instead of
accumulating in RAM: the writer dedups incrementally (same key and
same tool-priority rule as the old whole-list dedup), the
results are a lazy DB-backed sequence, and concurrent readers and
writers do not corrupt the database under WAL.
"""
import threading
from pathlib import Path

import pytest

from codescope import scanner, store
from codescope.models import Finding


# Called by write, test_stored_findings_sequence. Inputs: tool, rule, file, line, message,
# severity, category. Returns Finding.
def _finding(tool="ruff", rule="F401", file="a.py", line=1,
             message="msg", severity="Low", category="warning") -> Finding:
    return Finding(tool=tool, rule_id=rule, category=category,
                   severity=severity, file=file, line=line, col=0,
                   message=message)


# Called by test_stored_findings_sequence, test_counts_uses_covering_index. Inputs: tmp_path, name.
# Returns tuple.
def _db(tmp_path: Path, name="s.db"):
    db = tmp_path / name
    conn = store.init_db(db)
    return db, conn


# Select stable identity fields for comparisons independent of result order.
# Called by test_warm_scan_returns_lazy_findings. Inputs: findings. Returns set.
def _keys(findings) -> set:
    return {(f.file, f.rule_id, f.line, f.message) for f in findings}


# ------------------------------------------------------------ the writer

# Run the case in a disposable directory to isolate filesystem state.
def test_writer_dedups_and_prefers_codescope(tmp_path):
    """Exact duplicates collapse to one row; a codescope finding for
    a key a tool already stored replaces it — in either arrival
    order (the two-track scan may write the tool finding first)."""
    db, conn = _db(tmp_path)
    scan_id = store.create_scan(conn, "x", "local")

    writer = store.FindingWriter(conn, scan_id, batch_size=10)
    # Tool finding first, then the codescope one for the same key
    # (same file/line/rule/message — the key dedup_findings uses).
    writer.add([_finding("ruff", rule="R1", message="unused import os")])
    writer.add([_finding("ruff", rule="R1", message="unused import os")])
    writer.add([_finding("codescope", rule="R1",
                         message="unused import os")])
    # And the reverse order for a second key.
    writer.add([_finding("codescope", rule="R2", line=2,
                         message="second")])
    writer.add([_finding("ruff", rule="R2", line=2, message="second")])
    total = writer.finish()
    assert total == 2, total
    assert writer.stored == 2

    rows = conn.execute(
        "SELECT tool, rule_id, line FROM findings WHERE scan_id = ?"
        " ORDER BY line", (scan_id,)).fetchall()
    assert rows == [("codescope", "R1", 1), ("codescope", "R2", 2)], rows
    status = conn.execute(
        "SELECT status, total_findings FROM scans WHERE id = ?",
        (scan_id,)).fetchone()
    assert status == ("done", 2)


# Run the case in a disposable directory to isolate filesystem state.
def test_writer_dedups_by_tool_priority(tmp_path):
    """When two tools report the same issue, the winner is the
    fixed tool priority (codescope, then TOOL_KEYS order) — in
    EITHER arrival order. Bench-v4 (2026-12-02) caught the old
    first-arrived rule flipping the same GHSA between osv and
    trivy across runs (deleted scenario, both fixtures)."""
    from codescope.models import dedup_findings

    db, conn = _db(tmp_path)
    scan_id = store.create_scan(conn, "x", "local")
    writer = store.FindingWriter(conn, scan_id, batch_size=10)
    # osv first, then trivy for the same key: trivy must win.
    writer.add([_finding("osv", rule="GHSA-1", file="requirements.txt",
                         line=0, message="vuln six")])
    writer.add([_finding("trivy", rule="GHSA-1", file="requirements.txt",
                         line=0, message="vuln six")])
    # And the reverse order for a second key: trivy must still win.
    writer.add([_finding("trivy", rule="GHSA-2", file="requirements.txt",
                         line=0, message="vuln seven")])
    writer.add([_finding("osv", rule="GHSA-2", file="requirements.txt",
                         line=0, message="vuln seven")])
    assert writer.finish() == 2
    rows = conn.execute(
        "SELECT tool, rule_id FROM findings WHERE scan_id = ?"
        " ORDER BY rule_id", (scan_id,)).fetchall()
    assert rows == [("trivy", "GHSA-1"), ("trivy", "GHSA-2")], rows
    # The whole-list dedup agrees, in both orders.
    a = _finding("osv", rule="GHSA-1", file="requirements.txt", line=0,
                 message="vuln six")
    b = _finding("trivy", rule="GHSA-1", file="requirements.txt", line=0,
                 message="vuln six")
    assert dedup_findings([a, b])[0].tool == "trivy"
    assert dedup_findings([b, a])[0].tool == "trivy"


# Run the case in a disposable directory to isolate filesystem state.
def test_writer_discard_deletes_partial_findings(tmp_path):
    """A cancelled / failed scan leaves no partial findings behind
    and its scan row says so."""
    db, conn = _db(tmp_path)
    scan_id = store.create_scan(conn, "x", "local")
    writer = store.FindingWriter(conn, scan_id, batch_size=10)
    writer.add([_finding(line=i, message=f"m{i}") for i in range(5)])
    writer.flush()
    assert writer.stored == 5
    writer.discard("cancelled", "Scan cancelled.")
    rows = conn.execute(
        "SELECT COUNT(*) FROM findings WHERE scan_id = ?",
        (scan_id,)).fetchone()[0]
    assert rows == 0
    status, error = conn.execute(
        "SELECT status, error FROM scans WHERE id = ?",
        (scan_id,)).fetchone()
    assert status == "cancelled"
    assert error == "Scan cancelled."


# Run the case in a disposable directory to isolate filesystem state.
def test_writer_flushes_by_batch_size(tmp_path):
    """Rows reach SQLite in batches (batch_size), not one commit per
    finding and not one giant commit at the end."""
    db, conn = _db(tmp_path)
    scan_id = store.create_scan(conn, "x", "local")
    writer = store.FindingWriter(conn, scan_id, batch_size=50,
                                 flush_interval_s=3600)
    writer.add([_finding(line=i, message=f"m{i}") for i in range(49)])
    in_db = conn.execute(
        "SELECT COUNT(*) FROM findings WHERE scan_id = ?",
        (scan_id,)).fetchone()[0]
    assert in_db == 0, "flushed before the batch was full"
    writer.add([_finding(line=49, message="m49")])
    in_db = conn.execute(
        "SELECT COUNT(*) FROM findings WHERE scan_id = ?",
        (scan_id,)).fetchone()[0]
    assert in_db == 50, "batch did not flush at batch_size"
    assert writer.finish() == 50


# --------------------------------------------------------- lazy findings

# Run the case in a disposable directory to isolate filesystem state.
def test_stored_findings_sequence(tmp_path):
    """len / indexing / slicing / iteration / counts all read from
    SQLite in pages — no materialisation."""
    db, conn = _db(tmp_path)
    scan_id = store.create_scan(conn, "x", "local")
    store.save_findings(conn, scan_id,
                        [_finding(line=i, message=f"m{i}")
                         for i in range(1200)])
    stored = store.StoredFindings(db, scan_id)
    assert len(stored) == 1200
    assert stored[0].line == 0
    assert stored[-1].line == 1199
    assert stored[1199].line == 1199
    page = stored[500:505]
    assert [f.line for f in page] == [500, 501, 502, 503, 504]
    assert sum(1 for _ in stored) == 1200
    assert stored.counts() == {
        "severity": {"Low": 1200}, "category": {"warning": 1200}}
    with pytest.raises(IndexError):
        stored[1200]


# Run the case in a disposable directory to isolate filesystem state.
def test_counts_uses_covering_index(tmp_path):
    """counts() answers severity + category from the covering index
    (scan_id, severity, category) — one GROUP BY, no full table
    scan. The two-query version fetched every row (including the
    multi-KB R3 messages) twice: ~18 s on synth-huge, 2026-12-02."""
    db, conn = _db(tmp_path)
    scan_id = store.create_scan(conn, "x", "local")
    store.save_findings(conn, scan_id, [
        _finding(line=1, message="a", severity="Critical",
                 category="error"),
        _finding(line=2, message="b", severity="Critical",
                 category="warning"),
        _finding(line=3, message="c", severity="High",
                 category="warning"),
        _finding(line=4, message="d", severity="Low",
                 category="warning"),
    ])
    stored = store.StoredFindings(db, scan_id)
    assert stored.counts() == {
        "severity": {"Critical": 2, "High": 1, "Low": 1},
        "category": {"error": 1, "warning": 3},
    }
    plan = conn.execute(
        "EXPLAIN QUERY PLAN SELECT severity, category, COUNT(*)"
        " FROM findings WHERE scan_id = ? GROUP BY severity, category",
        (scan_id,)).fetchall()
    plan_text = " ".join(str(row) for row in plan)
    assert "idx_findings_scan_counts" in plan_text, plan_text
    assert "TEMP B-TREE" not in plan_text, plan_text


# Run the case in a disposable directory to isolate filesystem state.
def test_warm_scan_returns_lazy_findings(tmp_path, monkeypatch):
    """A warm scan returns a StoredFindings (not a 1.9 GB list):
    len + iteration work and the keys match the cold scan."""
    monkeypatch.setattr(scanner.tools, "run_all", lambda *a, **k: {})
    root = tmp_path / "proj"
    root.mkdir()
    (root / "a.py").write_text("import os\nx = 1\n", encoding="utf-8")
    (root / "b.py").write_text("def f():\n    return 1 / 0\n",
                               encoding="utf-8")
    db = tmp_path / "scan.db"
    cold = scanner.scan(str(root), db_path=db)
    cold_keys = _keys(cold["findings"])
    assert cold["cache"]["warm_reuse"] is False
    warm = scanner.scan(str(root), db_path=db)
    assert warm["cache"]["warm_reuse"] is True
    assert isinstance(warm["findings"], store.StoredFindings)
    assert len(warm["findings"]) == len(cold_keys)
    assert _keys(warm["findings"]) == cold_keys
    assert _keys(warm["findings"].to_list()) == cold_keys


# ------------------------------------------------------- concurrency (WAL)

# Run the case in a disposable directory to isolate filesystem state.
def test_concurrent_reads_and_writes_do_not_corrupt(tmp_path):
    """A writer thread streaming findings while reader threads
    iterate + count and a third thread writes jobs: no
    'database is locked', no lost rows."""
    db, conn = _db(tmp_path)
    scan_id = store.create_scan(conn, "x", "local")
    writer = store.FindingWriter(conn, scan_id, batch_size=100,
                                 flush_interval_s=0.05)
    errors: list[Exception] = []
    stop = threading.Event()

    # Stage isolated input for this regression case so the bundled project stays unchanged.
    # Called by local test harness. Returns None.
    def write():
        try:
            for batch in range(20):
                writer.add([_finding(line=batch * 100 + i,
                                     message=f"b{batch}-{i}")
                            for i in range(100)])
        except Exception as exc:  # noqa: BLE001 — collected, asserted
            errors.append(exc)
        finally:
            stop.set()

    # Called by local test harness. Returns None.
    def read():
        try:
            while not stop.is_set():
                stored = store.StoredFindings(db, scan_id)
                len(stored)
                stored.counts()
                for _ in stored:
                    break
        except Exception as exc:  # noqa: BLE001 — collected, asserted
            errors.append(exc)

    # Called by local test harness. Returns None.
    def jobs():
        try:
            for i in range(20):
                c2 = store.init_db(db)
                try:
                    store.save_job(c2, {
                        "job_id": f"job-{i}", "source": "x",
                        "source_type": "local", "source_for_scan": "x",
                        "status": "running", "stage": "", "stage_index": 0,
                        "files_scanned": 0, "files_total": 0,
                        "findings_so_far": 0, "started_at": "2026-01-01",
                        "finished_at": None, "duration_seconds": None,
                        "scan_id": None, "work_root": "", "warnings": [],
                        "error": None, "tools": [], "cache": None,
                    })
                finally:
                    c2.close()
        except Exception as exc:  # noqa: BLE001 — collected, asserted
            errors.append(exc)

    threads = [threading.Thread(target=write),
               threading.Thread(target=read),
               threading.Thread(target=read),
               threading.Thread(target=jobs)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert not errors, errors
    assert writer.finish() == 2000
    rows = conn.execute(
        "SELECT COUNT(*) FROM findings WHERE scan_id = ?",
        (scan_id,)).fetchone()[0]
    assert rows == 2000
    assert len(store.list_jobs(conn)) == 20


# ------------------------------------------------------------- migration

# Run the case in a disposable directory to isolate filesystem state.
def test_shared_cache_survives_concurrent_tool_access(tmp_path):
    """Four pool threads sharing one tool Cache (lookups + stores,
    like Track B) while the main thread streams big-message
    findings through the writer: no 'database is locked' escapes
    — the cache reads run under the Cache lock (bench-v4, 2026-12-02,
    lost a tool's findings to exactly this contention twice)."""
    from codescope import cache as cache_mod
    from codescope import tools

    db, conn = _db(tmp_path)
    scan_id = store.create_scan(conn, "x", "local")
    conn_b = store.init_db(db)
    cache_b = cache_mod.Cache(conn_b)
    writer = store.FindingWriter(conn, scan_id, batch_size=100,
                                 flush_interval_s=0.05)
    errors: list[Exception] = []
    stop = threading.Event()

    # Called by local test harness. Inputs: n. Returns None.
    def tool_thread(n: int):
        try:
            for i in range(30):
                tools._cached_file_set(cache_b, "p", "semgrep", "v")
                tools._cached_file_payloads(cache_b, "p", "semgrep", "v")
                cache_b.tool_file_store("p", "semgrep", f"f{n}-{i}.py",
                                        "sha", "v", [], commit=False)
                cache_b.tool_result_lookup("p", "osv", "fp", "v", 86400)
                cache_b.tool_result_store("p", "osv", "fp", "v", "{}",
                                          86400)
            cache_b.flush()
        except Exception as exc:  # noqa: BLE001 — collected, asserted
            errors.append(exc)

    # Stage isolated input for this regression case so the bundled project stays unchanged.
    # Called by local test harness. Returns None.
    def write():
        try:
            for batch in range(10):
                writer.add([_finding(line=batch * 100 + i,
                                     message="x" * 20000)
                            for i in range(100)])
        except Exception as exc:  # noqa: BLE001 — collected, asserted
            errors.append(exc)
        finally:
            stop.set()

    threads = [threading.Thread(target=tool_thread, args=(n,))
               for n in range(4)]
    threads.append(threading.Thread(target=write))
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)
    assert not errors, errors
    assert writer.finish() == 1000
    assert len(cache_b.tool_file_lookup(
        "p", "semgrep", "f0-0.py", "sha", "v") or []) == 0
    assert cache_b.tool_result_lookup("p", "osv", "fp", "v", 86400) == "{}"


# ------------------------------------------------------------- migration

# Run the case in a disposable directory to isolate filesystem state.
def test_store_schema_v3_migrates_without_losing_history(tmp_path):
    """A v1-style DB (no jobs / error columns, old cache tables)
    gains the Phase 10 schema on open and keeps its scans."""
    db = tmp_path / "old.db"
    conn = store.init_db(db)
    old_id = store.create_scan(conn, "x", "local")
    store.save_findings(conn, old_id, [_finding()])
    conn.close()
    # Simulate v1: drop the Phase 10 additions.
    conn = store.init_db(db)
    conn.execute("DROP TABLE IF EXISTS jobs")
    conn.execute("ALTER TABLE scans DROP COLUMN error")
    conn.commit()
    conn.close()
    conn = store.init_db(db)
    record = store.get_scan(conn, old_id)
    assert record is not None and len(record["findings"]) == 1
    new_id = store.create_scan(conn, "y", "local")
    assert new_id != old_id
    old_row = [s for s in store.list_scans(conn) if s["id"] == old_id]
    assert len(old_row) == 1 and old_row[0]["total_findings"] == 1
    indexes = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'index'")}
    assert "idx_findings_scan_counts" in indexes
