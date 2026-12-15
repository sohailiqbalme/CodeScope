# Pytest regression coverage for models, store. Fixtures supply the inputs. Tests return no value
# and report mismatches through assertions.
"""Store round-trip: a scan + findings survive SQLite and come back equal."""
from codescope import store
from codescope.models import Finding


# Called by test_list_scans, test_store_round_trip. Inputs: over. Returns Finding result.
def _finding(**over):
    base = dict(
        tool="codescope", rule_id="R1", category="error", severity="High",
        file="main.py", line=10, col=0,
        message="Function 'x' is called but not defined.",
        fix="Define 'x'.", safe_fix=False, status="open",
    )
    base.update(over)
    return Finding(**base)


# Check that store round trip.
def test_store_round_trip(tmp_path):
    db = tmp_path / "test.db"
    conn = store.init_db(db)
    scan_id = store.create_scan(conn, "sample.zip", "zip")
    store.set_files_scanned(conn, scan_id, 5)
    store.save_findings(conn, scan_id, [_finding(), _finding(rule_id="R2", line=20)])
    record = store.get_scan(conn, scan_id)
    assert record is not None
    assert record["source"] == "sample.zip"
    assert record["files_scanned"] == 5
    assert record["total_findings"] == 2
    assert len(record["findings"]) == 2
    first = record["findings"][0]
    assert first["rule_id"] == "R1"
    assert first["file"] == "main.py"
    assert first["line"] == 10
    assert first["message"].startswith("Function 'x'")
    conn.close()


# Check that list scans.
def test_list_scans(tmp_path):
    db = tmp_path / "test.db"
    conn = store.init_db(db)
    a = store.create_scan(conn, "one.zip", "zip")
    b = store.create_scan(conn, "two.zip", "zip")
    store.save_findings(conn, a, [_finding()])
    store.save_findings(conn, b, [])
    scans = store.list_scans(conn)
    # list_scans returns newest first (store.py: ORDER BY id DESC).
    assert [s["id"] for s in scans] == [b, a]
    assert scans[1]["total_findings"] == 1
    assert scans[0]["total_findings"] == 0
    conn.close()


# Check that get missing scan returns none.
def test_get_missing_scan_returns_none(tmp_path):
    conn = store.init_db(tmp_path / "test.db")
    assert store.get_scan(conn, 9999) is None
    conn.close()
