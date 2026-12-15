# Pytest regression coverage for events, models, progress, scanner, server, store, tools. Fixtures
# supply the inputs. Tests return no value and report mismatches through assertions.
"""3D backend tests (2026-12-02): event system, weighted progress,
SQLite v4 migration, refresh-recovery snapshot, cancel, Gitleaks
redaction, AST / semantic endpoints, and the fix workflow.

API tests reuse the TestClient pattern from test_server_phase13 (a
fresh CODESCOPE_DATA_DIR per test, real sample scans).
"""

import time
import zipfile

import pytest
from fastapi.testclient import TestClient

from codescope import progress as progress_mod
from codescope import scanner, server, store, tools
from codescope.events import EventManager
from codescope.models import Finding


# Called by pytest fixture injection. Inputs: tmp_path, monkeypatch. Returns TestClient result.
# Changes test state.
@pytest.fixture()
def client(tmp_path, monkeypatch):
    """A TestClient whose server data dir is a fresh tmp dir."""
    monkeypatch.setattr(server, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(server, "_RECOVERED_FOR", None)
    server.JOBS.clear()
    return TestClient(server.app)


# Called by _done_job, test_events_arrive_during_scan_and_replay. Inputs: client, sample. Returns
# resp.json()['job_id'].
def _start_sample_scan(client, sample="sample-python"):
    resp = client.post("/api/scans/sample", json={"sample": sample})
    assert resp.status_code == 202, resp.text
    return resp.json()["job_id"]


# Called by _done_job, test_syntax_error_file_fails_ast_stage. Inputs: client, job_id, timeout.
# Returns body. Raises AssertionError.
def _wait_terminal(client, job_id, timeout=120):
    deadline = time.monotonic() + timeout
    body = None
    while time.monotonic() < deadline:
        resp = client.get(f"/api/scans/{job_id}")
        assert resp.status_code == 200, resp.text
        body = resp.json()
        if body["status"] in ("done", "failed", "cancelled"):
            return body
        time.sleep(0.25)
    raise AssertionError(f"job {job_id} not terminal in {timeout}s: {body}")


# Called by test_semantic_js_sample, test_state_snapshot_after_scan. Inputs: client, sample.
# Returns job_id.
def _done_job(client, sample="sample-python"):
    job_id = _start_sample_scan(client, sample)
    body = _wait_terminal(client, job_id)
    assert body["status"] == "done", body
    return job_id


# ------------------------------------------------------- event manager unit


# Run the case in a disposable directory to isolate filesystem state.
def test_event_publish_persist_replay_idempotent(tmp_path):
    """Publish -> persist -> replay in order; re-publish is a no-op."""
    db = tmp_path / "events.db"
    manager = EventManager(db, "job-1", scan_id=7)
    manager.publish("scan_started", status="running", metadata={})
    manager.publish(
        "file_discovered",
        file_id="a.py",
        file_path="a.py",
        language="python",
        stage="discovery",
        status="completed",
        metadata={"size": 10},
    )
    manager.publish(
        "finding_detected",
        file_id="a.py",
        file_path="a.py",
        language="python",
        status="detected",
        metadata={
            "tool": "ruff",
            "rule_id": "F401",
            "severity": "Medium",
            "category": "warning",
            "line": 3,
            "finding_id": 1,
        },
    )
    assert manager.flush() == 3
    events = manager.replay(0)
    assert [e["seq"] for e in events] == [1, 2, 3]
    assert [e["event_type"] for e in events] == [
        "scan_started",
        "file_discovered",
        "finding_detected",
    ]
    assert events[0]["scan_id"] == 7
    assert events[1]["file_path"] == "a.py"
    # Re-publishing the identical file_discovered event (same type /
    # file / stage / status / metadata) derives the same event_id,
    # so the store still holds 3 events.
    manager.publish(
        "file_discovered",
        file_id="a.py",
        file_path="a.py",
        language="python",
        stage="discovery",
        status="completed",
        metadata={"size": 10},
    )
    assert manager.flush() == 0
    assert len(manager.replay(0)) == 3
    # Cursor replay: after=1 returns only the later events.
    assert [e["seq"] for e in manager.replay(1)] == [2, 3]
    # The same event_id published explicitly is also a no-op.
    first_id = events[0]["event_id"]
    manager.publish("scan_started", status="running", metadata={}, event_id=first_id)
    assert manager.flush() == 0
    assert len(manager.replay(0)) == 3


# Run the case in a disposable directory to isolate filesystem state.
def test_event_flush_failure_requeues_for_retry(tmp_path, monkeypatch):
    """A flush that fails (e.g. "database is locked") re-queues its
    batch instead of dropping the events; the next flush persists
    them, each exactly once."""
    import sqlite3

    from codescope import store

    db = tmp_path / "e.db"
    manager = EventManager(db, "job-1", scan_id=1)
    manager.publish("scan_started", status="running", metadata={})
    manager.publish("stage_started", stage="discovery", status="running")
    real_insert = store.insert_event
    calls = {"n": 0}

    # Called by local test harness. Inputs: conn, event. Returns real_insert result. Raises
    # OperationalError.
    def flaky_insert(conn, event):
        calls["n"] += 1
        if calls["n"] == 1:
            raise sqlite3.OperationalError("database is locked")
        return real_insert(conn, event)

    monkeypatch.setattr(store, "insert_event", flaky_insert)
    assert manager.flush() == 0  # failed: nothing persisted
    # (Read the table directly: replay() would flush first and
    # retry the batch, which is exactly what the next line checks.)
    conn = sqlite3.connect(db)
    try:
        assert conn.execute("SELECT COUNT(*) FROM scan_events").fetchone()[0] == 0
    finally:
        conn.close()
    assert manager.flush() == 2  # retry: both persist
    assert [e["seq"] for e in manager.replay(0)] == [1, 2]


# Check that event unknown type raises.
def test_event_unknown_type_raises(tmp_path):
    manager = EventManager(tmp_path / "e.db", "job-x")
    with pytest.raises(ValueError):
        manager.publish("not_a_real_event")


# Run the case in a disposable directory to isolate filesystem state.
def test_event_side_effects_materialise_state(tmp_path):
    """Flushing events upserts the stage/file/tool rows the snapshot reads."""
    db = tmp_path / "e.db"
    manager = EventManager(db, "job-1", scan_id=1)
    manager.publish("stage_started", stage="discovery", status="running")
    manager.publish(
        "file_discovered",
        file_id="a.py",
        file_path="a.py",
        language="python",
        stage="discovery",
        status="completed",
        metadata={"size": 5},
    )
    manager.publish("tool_started", status="running", metadata={"tool": "semgrep"})
    manager.flush()
    conn = store.init_db(db)
    try:
        stages = store.get_stages(conn, "job-1")
        files = store.get_files(conn, "job-1")
        tools = store.get_tools(conn, "job-1")
    finally:
        conn.close()
    assert [s["stage"] for s in stages] == ["discovery"]
    assert stages[0]["status"] == "running"
    assert [f["file_id"] for f in files] == ["a.py"]
    assert files[0]["stage_status"] == {"discovery": "completed"}
    assert [t["tool"] for t in tools] == ["semgrep"]
    assert tools[0]["status"] == "running"


# ------------------------------------------------------- weighted progress


# Called by test_weighted_progress_math, test_weighted_progress_failed_stage_and_eta. Inputs: key,
# status, duration, files_done, files_total. Returns mapping.
def _stage(key, status, duration=None, files_done=0, files_total=0):
    return {
        "stage": key,
        "status": status,
        "started_at": None,
        "finished_at": None,
        "duration_seconds": duration,
        "files_done": files_done,
        "files_total": files_total,
        "detail": {},
    }


def test_weighted_progress_math():
    """Discovery + AST done, security half the tools done, rest waiting.

    Overall = 10 (discovery) + 10 (lexical mirrors AST) + 15 (AST)
    + 20 * 2/4 (security) = 45. Lexical earns its weight with AST.
    """
    stages = [
        _stage("discovery", "completed", duration=1.0),
        _stage("ast", "completed", duration=2.0, files_done=10),
        _stage("security", "running"),
    ]
    tools = [
        {"tool": "semgrep", "status": "done"},
        {"tool": "trivy", "status": "done"},
        {"tool": "gitleaks", "status": "running"},
        {"tool": "osv", "status": "running"},
        {"tool": "ruff", "status": "pending"},
    ]
    out = progress_mod.compute_progress(
        stages, tools, files_total=10, files_completed=10, elapsed_seconds=3.0
    )
    assert out["overall_percent"] == 45.0
    assert out["indeterminate"] is False
    assert out["failed_stages"] == []
    by_key = {s["key"]: s for s in out["stages"]}
    assert by_key["lexical"]["status"] == "completed"
    assert by_key["lexical"]["fraction"] == 1.0
    assert by_key["security"]["fraction"] == 0.5
    # ETA: avg file duration 2.0s / 10 files = 0.2s; 0 files remain.
    assert out["avg_file_duration_seconds"] == 0.2
    assert out["eta_seconds"] is None  # nothing remaining


def test_weighted_progress_failed_stage_and_eta():
    """A failed stage contributes 0 and is listed; ETA needs real data."""
    stages = [
        _stage("discovery", "completed", duration=1.0),
        _stage("ast", "completed", duration=2.0, files_done=10),
        _stage("semantic", "failed", duration=1.0),
        _stage("security", "running"),
    ]
    out = progress_mod.compute_progress(
        stages, [], files_total=20, files_completed=10, elapsed_seconds=4.0
    )
    # 10 + 10 (lexical) + 15 + 0 (semantic failed) = 35.
    assert out["overall_percent"] == 35.0
    assert out["failed_stages"] == ["semantic"]
    # Security is running with no tool rows yet: no real metric.
    assert out["indeterminate"] is True
    # ETA: 0.2s/file * 10 remaining = 2.0s.
    assert out["eta_seconds"] == 2.0
    # Fewer than 5 files completed: no ETA, never faked.
    out2 = progress_mod.compute_progress(
        [_stage("ast", "completed", duration=2.0, files_done=3)],
        [],
        files_total=20,
        files_completed=3,
        elapsed_seconds=2.0,
    )
    assert out2["eta_seconds"] is None


# Check that weighted progress rejects bad weights.
def test_weighted_progress_rejects_bad_weights():
    with pytest.raises(ValueError):
        progress_mod.validate_weights({"discovery": 100})
    with pytest.raises(ValueError):
        progress_mod.validate_weights(
            {k: 10 for k in progress_mod.STAGE_ORDER} | {"ast": 50}
        )


# ------------------------------------------------------- store v4 migration


# Run the case in a disposable directory to isolate filesystem state.
def test_migration_v3_to_v4_preserves_history(tmp_path):
    """A v3 database (no v4 tables, version '3') upgrades in place:
    scan + finding + job history intact, version '4', v4 tables exist."""
    db = tmp_path / "old.db"
    conn = store.init_db(db)
    scan_id = store.create_scan(conn, "sample-python", "sample")
    store.save_findings(
        conn,
        scan_id,
        [
            Finding(
                tool="ruff",
                rule_id="F401",
                category="warning",
                severity="Medium",
                file="main.py",
                line=1,
                message="unused import os",
            )
        ],
    )
    store.save_job(
        conn,
        {
            "job_id": "job-old",
            "source": "sample-python",
            "source_type": "sample",
            "source_for_scan": "sample-python",
            "status": "done",
            "stage": "Done",
            "stage_index": 7,
            "files_scanned": 7,
            "files_total": 8,
            "findings_so_far": 1,
            "started_at": "2026-12-01T00:00:00+00:00",
            "finished_at": "2026-12-01T00:00:10+00:00",
            "duration_seconds": 10.0,
            "scan_id": scan_id,
            "work_root": "",
            "warnings": [],
            "error": None,
            "tools": [],
            "cache": None,
            "mode": "standard",
            "skipped_checks": [],
        },
    )
    conn.commit()
    # Roll the database back to v3: drop the v4 tables, version '3'.
    for table in (
        "scan_events",
        "scan_stages",
        "scan_files",
        "scan_tools",
        "fix_records",
    ):
        conn.execute(f"DROP TABLE IF EXISTS {table}")
    conn.execute("UPDATE cache_meta SET value = '3' WHERE key = 'store_schema_version'")
    conn.commit()
    conn.close()
    # Re-open with the new code: migration runs, history survives.
    conn = store.init_db(db)
    try:
        version = conn.execute(
            "SELECT value FROM cache_meta WHERE key = 'store_schema_version'"
        ).fetchone()[0]
        assert version == "4"
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        assert {
            "scan_events",
            "scan_stages",
            "scan_files",
            "scan_tools",
            "fix_records",
        } <= tables
        summary = store.get_scan_summary(conn, scan_id)
        assert summary is not None and summary["status"] == "done"
        assert summary["total_findings"] == 1
        assert store.load_job(conn, "job-old")["status"] == "done"
    finally:
        conn.close()


# ------------------------------------------------------- finding writer hook


# Run the case in a disposable directory to isolate filesystem state.
def test_finding_writer_on_finding_hook(tmp_path):
    """Detected findings (with row ids) and duplicate removals fire."""
    db = tmp_path / "w.db"
    conn = store.init_db(db)
    scan_id = store.create_scan(conn, "x", "local")
    seen: list = []
    writer = store.FindingWriter(
        conn,
        scan_id,
        on_finding=lambda kind, payload, row_id: seen.append((kind, payload, row_id)),
    )
    writer.add(
        [
            Finding(
                tool="ruff",
                rule_id="F401",
                category="warning",
                severity="Medium",
                file="a.py",
                line=1,
                message="unused import os",
            )
        ]
    )
    writer.flush()
    assert len(seen) == 1
    assert seen[0][0] == "detected"
    assert seen[0][1].rule_id == "F401"
    assert isinstance(seen[0][2], int) and seen[0][2] >= 1
    # A higher-priority duplicate for the same issue replaces the
    # flushed row: one duplicate_removed + one detected.
    seen.clear()
    writer.add(
        [
            Finding(
                tool="codescope",
                rule_id="F401",
                category="warning",
                severity="Medium",
                file="a.py",
                line=1,
                message="unused import os",
            )
        ]
    )
    writer.flush()
    kinds = [s[0] for s in seen]
    assert kinds == ["detected", "duplicate_removed"]
    dup = next(s for s in seen if s[0] == "duplicate_removed")
    assert dup[1]["replaced_tool"] == "ruff"
    assert dup[1]["winning_tool"] == "codescope"
    conn.close()


# ------------------------------------------------------- scanner event hook


# Run the case in a disposable directory to isolate filesystem state.
def test_scanner_on_event_hook(tmp_path):
    """scan() with on_event emits discoveries + per-file stage events."""
    root = tmp_path / "proj"
    root.mkdir()
    (root / "a.py").write_text("import os\n\n\ndef f():\n    return 1\n")
    (root / "b.py").write_text("x = 1\n")
    db = tmp_path / "scan.db"
    events: list = []

    # Called by slow. Inputs: event_type, payload. Returns None.
    def on_event(event_type, payload):
        events.append((event_type, payload))

    result = scanner.scan(str(root), db_path=str(db), on_event=on_event)
    assert result["files_scanned"] == 2
    types = [e[0] for e in events]
    assert types.count("file_discovered") == 2
    assert "file_stage_completed" in types
    ast_events = [
        p for t, p in events if t == "file_stage_completed" and p.get("stage") == "ast"
    ]
    assert {p["file_id"] for p in ast_events} == {"a.py", "b.py"}
    semantic = [
        p
        for t, p in events
        if t == "file_stage_completed" and p.get("stage") == "semantic"
    ]
    assert len(semantic) == 2
    # The hook never changes the result.
    assert result["files_total"] == 2


# ------------------------------------------------------- API: events + state


# Called by test_events_arrive_during_scan_and_replay, test_cancel_persists_cancelled_and_events.
# Inputs: real_run_all, seconds. Returns slow.
def _slow_run_all(real_run_all, seconds=4):
    """Wrap the real run_all with a sleep so mid-scan polling can run."""

    # Called by local test harness. Inputs: root, timeout, profiler, cache, project_id,
    # project_fps, rule_files, manifest_fp, on_event, on_tool_done, handle, workers, enabled_tools,
    # bypass_cache. Returns real_run_all result. Raises ToolCancelled.
    def slow(
        root,
        timeout=300,
        profiler=None,
        cache=None,
        project_id=None,
        project_fps=None,
        rule_files=None,
        manifest_fp=None,
        on_event=None,
        on_tool_done=None,
        handle=None,
        workers=None,
        enabled_tools=None,
        bypass_cache=False,
    ):
        if on_event is not None:
            on_event("semgrep", "started", {})
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if handle is not None and handle.cancelled:
                raise tools.ToolCancelled(handle.cancel_reason)
            time.sleep(0.1)
        return real_run_all(
            root,
            timeout=timeout,
            profiler=profiler,
            cache=cache,
            project_id=project_id,
            project_fps=project_fps,
            rule_files=rule_files,
            manifest_fp=manifest_fp,
            on_event=on_event,
            on_tool_done=on_tool_done,
            handle=handle,
            workers=workers,
            enabled_tools=enabled_tools,
            bypass_cache=bypass_cache,
        )

    return slow


# Limit the replacement dependencies to this case.
def test_events_arrive_during_scan_and_replay(client, monkeypatch):
    """Events arrive DURING the scan (not only at the end) and replay."""
    real = tools.run_all
    monkeypatch.setattr(tools, "run_all", _slow_run_all(real, seconds=4))
    job_id = _start_sample_scan(client)
    saw_mid_scan_events = False
    # 180s, like the other scan waits: a first scan on a cold box
    # (Trivy DB check, cold tool caches) can take well over a
    # minute, and the point here is mid-scan events, not speed.
    deadline = time.monotonic() + 180
    terminal = None
    while time.monotonic() < deadline:
        status = client.get(f"/api/scans/{job_id}").json()
        events = client.get(f"/api/scans/{job_id}/events?after=0").json()
        if status["status"] == "running" and events["events"]:
            saw_mid_scan_events = True
        if status["status"] in ("done", "failed", "cancelled"):
            terminal = status
            break
        time.sleep(0.15)
    assert terminal is not None and terminal["status"] == "done", terminal
    assert saw_mid_scan_events, "no events were visible mid-scan"
    body = client.get(f"/api/scans/{job_id}/events?after=0").json()
    types = [e["event_type"] for e in body["events"]]
    assert "scan_started" in types
    assert "scan_completed" in types
    assert "file_discovered" in types
    assert "finding_detected" in types
    assert "stage_started" in types and "stage_completed" in types
    seqs = [e["seq"] for e in body["events"]]
    assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs)
    assert body["last_event_id"] == seqs[-1]
    # Cursor replay from the middle returns only later events.
    mid = seqs[len(seqs) // 2]
    later = client.get(f"/api/scans/{job_id}/events?after={mid}").json()
    assert all(e["seq"] > mid for e in later["events"])
    assert later["events"][0]["seq"] == mid + 1
    # Unknown job: 404, same shape as the other endpoints.
    assert client.get("/api/scans/nope/events").status_code == 404


# Exercise the route through the in-process API client.
def test_state_snapshot_after_scan(client):
    """The refresh-recovery snapshot: progress 100, inventory, counts."""
    job_id = _done_job(client)
    state = client.get(f"/api/scans/{job_id}/state")
    assert state.status_code == 200, state.text
    body = state.json()
    assert body["status"] == "done"
    assert body["progress"]["overall_percent"] == 100.0
    assert body["progress"]["failed_stages"] == []
    assert body["counts"]["total_findings"] == 13
    assert body["counts"]["files_total"] == 7
    paths = {f["file_id"] for f in body["files"]}
    assert "main.py" in paths
    main = next(f for f in body["files"] if f["file_id"] == "main.py")
    assert main["cache_state"] == "freshly_analyzed"
    assert main["stage_status"]["ast"] == "completed"
    assert main["stage_status"]["semantic"] == "completed"
    assert main["status"] == "completed"
    assert main["findings_count"] >= 1
    assert body["progress"]["stages"][0]["key"] == "discovery"
    # The status endpoint carries the same progress additively, and
    # the pre-existing fields are untouched.
    status = client.get(f"/api/scans/{job_id}").json()
    assert status["files_scanned"] == 7
    assert status["progress"]["overall_percent"] == 100.0
    assert status["events_last_id"] > 0


# Called by test_syntax_error_file_fails_ast_stage,
# test_syntax_error_file_still_fails_on_warm_rescan. Inputs: tmp_path. Returns zip_path. Writes
# files.
def _t3_zip(tmp_path):
    """Two Python files: one healthy, one with a real syntax error."""
    zip_path = tmp_path / "t3.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("good.py", 'def greet(name):\n    return f"hello {name}"\n')
        zf.writestr(
            "bad.py",
            'def greet(name):\n    return f"hello {name}"\n\n\ndef broken(:\n    pass\n',
        )
    return zip_path


# Called by test_syntax_error_file_fails_ast_stage, test_ast_endpoint_redacts_secret_values.
# Inputs: client, zip_path. Returns resp.json()['job_id'].
def _start_zip_scan(client, zip_path):
    with open(zip_path, "rb") as fh:
        resp = client.post(
            "/api/scans",
            files={"file": ("t3.zip", fh.read(), "application/zip")},
        )
    assert resp.status_code == 202, resp.text
    return resp.json()["job_id"]


# Called by test_syntax_error_file_fails_ast_stage,
# test_syntax_error_file_still_fails_on_warm_rescan. Inputs: client, job_id. Returns None.
def _assert_t3_state(client, job_id):
    """The T3 contract: bad file's AST stage failed with the real
    error, healthy files completed, SYNTAX finding present."""
    state = client.get(f"/api/scans/{job_id}/state")
    assert state.status_code == 200, state.text
    body = state.json()
    assert body["status"] == "done"
    files = {f["file_id"]: f for f in body["files"]}
    bad = files["bad.py"]
    assert bad["status"] == "failed", bad
    assert bad["stage_status"].get("ast") == "failed", bad
    assert "SyntaxError at line" in (bad["error"] or ""), bad
    assert "semantic" not in bad["stage_status"], bad
    good = files["good.py"]
    assert good["status"] == "completed", good
    assert good["stage_status"]["ast"] == "completed", good
    findings = client.get(f"/api/scans/{job_id}/findings").json()["findings"]
    syntax = [f for f in findings
              if f["rule_id"] == "SYNTAX" and f["file"] == "bad.py"]
    assert len(syntax) == 1, findings
    assert syntax[0]["severity"] == "Critical"
    assert "SyntaxError at line" in syntax[0]["message"]


# Run the case in a disposable directory to isolate filesystem state.
def test_syntax_error_file_fails_ast_stage(client, tmp_path):
    """T3: a syntax-error file's AST stage is failed, not completed.

    The bad file keeps its Critical SYNTAX finding with the real
    error and line, the healthy file completes, and the scan
    completes — the failed stage is not overwritten to completed
    at scan end.
    """
    job_id = _start_zip_scan(client, _t3_zip(tmp_path))
    body = _wait_terminal(client, job_id)
    assert body["status"] == "done", body
    _assert_t3_state(client, job_id)


# Run the case in a disposable directory to isolate filesystem state.
def test_syntax_error_file_still_fails_on_warm_rescan(client, tmp_path):
    """T3 on the warm path: re-scanning the unchanged project reuses
    the cached results, and the bad file's AST stage still reports
    failed with the real error instead of completed-as-reused."""
    zip_path = _t3_zip(tmp_path)
    job_id = _start_zip_scan(client, zip_path)
    body = _wait_terminal(client, job_id)
    assert body["status"] == "done", body
    job_id2 = _start_zip_scan(client, zip_path)
    body2 = _wait_terminal(client, job_id2)
    assert body2["status"] == "done", body2
    _assert_t3_state(client, job_id2)


# Fake example values, only so the redaction test has something to
# redact — the AWS key is AWS's own documented example key, the
# token is a made-up ghp_ string, the passwords are invented.
_FAKE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
_FAKE_GH_TOKEN = "ghp_a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6"
_FAKE_PASSWORD = "SuperSecret123!"
_FAKE_SHORT_PASSWORD = "ShortPass99"


# Called by test_ast_endpoint_redacts_secret_values. Inputs: tree. Returns out.
def _ast_values(tree):
    """Every Constant value (Python) / leaf text (JS) in a tree."""
    out = []
    stack = [tree]
    while stack:
        node = stack.pop()
        if not isinstance(node, dict):
            continue
        if "value" in node:
            out.append(node["value"])
        if "text" in node:
            out.append(node["text"])
        stack.extend(node.get("children") or [])
    return out


# Run the case in a disposable directory to isolate filesystem state.
def test_ast_endpoint_redacts_secret_values(client, tmp_path):
    """T4: the AST endpoint never serves a hardcoded secret value.

    A token-shaped key, a GitHub PAT and a short password under a
    secret-named variable all come back "[REDACTED]" (Python and
    JS); ordinary strings are untouched.
    """
    zip_path = tmp_path / "t4.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "secrets.py",
            f'AWS_KEY = "{_FAKE_AWS_KEY}"\n'
            f'GITHUB_TOKEN = "{_FAKE_GH_TOKEN}"\n'
            f'DB_PASSWORD = "{_FAKE_PASSWORD}"\n'
            'GREETING = "hello world"\n'
            'URL = "https://example.com"\n'
            "COUNT = 42\n",
        )
        zf.writestr(
            "secrets.js",
            f'const apiKey = "{_FAKE_GH_TOKEN}";\n'
            f'const password = "{_FAKE_SHORT_PASSWORD}";\n'
            'const greeting = "hello world";\n',
        )
    job_id = _start_zip_scan(client, zip_path)
    body = _wait_terminal(client, job_id)
    assert body["status"] == "done", body
    for rel in ("secrets.py", "secrets.js"):
        resp = client.get(f"/api/scans/{job_id}/files/{rel}/ast")
        assert resp.status_code == 200, resp.text
        raw = resp.text
        for secret in (_FAKE_AWS_KEY, _FAKE_GH_TOKEN, _FAKE_PASSWORD,
                       _FAKE_SHORT_PASSWORD):
            assert secret not in raw, rel
        values = _ast_values(resp.json()["tree"])
        assert "[REDACTED]" in values, (rel, values)
        assert "hello world" in values, (rel, values)
    py_values = _ast_values(
        client.get(f"/api/scans/{job_id}/files/secrets.py/ast")
        .json()["tree"])
    assert "https://example.com" in py_values
    assert 42 in py_values


# Limit the replacement dependencies to this case.
def test_state_snapshot_survives_restart(client, monkeypatch):
    """A fresh process (empty in-memory JOBS) re-attaches to the state."""
    job_id = _done_job(client)
    server.JOBS.clear()
    monkeypatch.setattr(server, "_RECOVERED_FOR", None)
    state = client.get(f"/api/scans/{job_id}/state")
    assert state.status_code == 200, state.text
    assert state.json()["status"] == "done"
    assert state.json()["counts"]["total_findings"] == 13
    events = client.get(f"/api/scans/{job_id}/events?after=0").json()
    assert any(e["event_type"] == "scan_completed" for e in events["events"])


# ------------------------------------------------------- cancel


# Limit the replacement dependencies to this case.
def test_cancel_persists_cancelled_and_events(client, monkeypatch):
    """Cancel mid-scan: cancelled status, scan_cancelled event, the
    current stage marked failed, completed events preserved."""
    real = tools.run_all
    monkeypatch.setattr(tools, "run_all", _slow_run_all(real, seconds=30))
    job_id = _start_sample_scan(client)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        body = client.get(f"/api/scans/{job_id}").json()
        if body["status"] == "running":
            break
        time.sleep(0.2)
    assert body["status"] == "running", body
    resp = client.post(f"/api/scans/{job_id}/cancel")
    assert resp.status_code == 200, resp.text
    body = _wait_terminal(client, job_id, timeout=30)
    assert body["status"] == "cancelled", body
    events = client.get(f"/api/scans/{job_id}/events?after=0").json()["events"]
    types = [e["event_type"] for e in events]
    assert "scan_started" in types
    assert "scan_cancelled" in types
    assert "scan_completed" not in types
    state = client.get(f"/api/scans/{job_id}/state").json()
    assert state["status"] == "cancelled"
    failed = [s for s in state["progress"]["stages"] if s["status"] == "failed"]
    assert failed, "no stage was marked failed on cancel"
    assert state["progress"]["failed_stages"], state["progress"]


# ------------------------------------------------------- findings query


# Exercise the route through the in-process API client.
def test_findings_query_filters_and_redaction(client):
    """Filters work; a planted secret value never leaves the server."""
    job_id = _done_job(client)
    scan_id = client.get(f"/api/scans/{job_id}").json()["scan_id"]
    # Plant a fake Gitleaks finding whose message contains a secret.
    conn = store.init_db(server.db_path())
    try:
        conn.execute(
            "INSERT INTO findings (scan_id, tool, rule_id, category,"
            " severity, file, line, col, message, fix, safe_fix, status)"
            " VALUES (?, 'gitleaks', 'generic-api-key', 'secret',"
            " 'High', 'main.py', 1, 0,"
            " 'Possible secret (generic-api-key): api_key="
            "AKIAIOSFODNN7EXAMPLE', 'Remove the secret.', 0, 'open')",
            (scan_id,),
        )
        conn.commit()
    finally:
        conn.close()
    body = client.get(f"/api/scans/{job_id}/findings/query?tool=gitleaks").json()
    assert body["total"] == 1, body
    raw = client.get(f"/api/scans/{job_id}/findings/query?tool=gitleaks").text
    assert "AKIAIOSFODNN7EXAMPLE" not in raw
    assert "[REDACTED]" in body["findings"][0]["message"]
    assert body["findings"][0]["index"] >= 0
    # The planted finding is High severity on main.py (a .py file),
    # so the counts below include it: 7 real High + 1 planted.
    high = client.get(f"/api/scans/{job_id}/findings/query?severity=High").json()
    assert high["total"] == 8
    assert all(f["severity"] == "High" for f in high["findings"])
    by_file = client.get(f"/api/scans/{job_id}/findings/query?file=main.py").json()
    assert by_file["total"] >= 1
    assert all(f["file"] == "main.py" for f in by_file["findings"])
    by_q = client.get(f"/api/scans/{job_id}/findings/query?q=F401").json()
    assert by_q["total"] == 1
    assert by_q["findings"][0]["rule_id"] == "F401"
    py = client.get(f"/api/scans/{job_id}/findings/query?language=python").json()
    assert py["total"] == 14  # 13 real + 1 planted, all on .py files
    bad = client.get(f"/api/scans/{job_id}/findings/query?severity=Nope")
    assert bad.status_code == 400


# ------------------------------------------------------- file / AST / semantic


# Check that file details AST semantic.
def test_file_details_ast_semantic(client):
    job_id = _done_job(client)
    details = client.get(f"/api/scans/{job_id}/files/main.py")
    assert details.status_code == 200, details.text
    body = details.json()
    assert body["language"] == "python"
    assert body["cache_state"] == "freshly_analyzed"
    assert body["stage_status"]["ast"] == "completed"
    assert body["history"], "no processing history for main.py"
    assert any(e["event_type"] == "file_discovered" for e in body["history"])
    assert body["findings_count"] >= 1
    assert client.get("/api/scans/nope/files/main.py").status_code == 404
    assert client.get(f"/api/scans/{job_id}/files/nope.py").status_code == 404

    ast_body = client.get(f"/api/scans/{job_id}/files/main.py/ast")
    assert ast_body.status_code == 200, ast_body.text
    ast_json = ast_body.json()
    assert ast_json["has_error"] is False
    assert ast_json["node_count"] > 0
    assert ast_json["tree"]["type"] == "Module"
    assert ast_json["max_depth"] >= 1
    assert client.get(f"/api/scans/{job_id}/files/README.md/ast").status_code == 409
    assert client.get(f"/api/scans/{job_id}/files/nope.py/ast").status_code == 404

    sem = client.get(f"/api/scans/{job_id}/semantic")
    assert sem.status_code == 200, sem.text
    sem_json = sem.json()
    fn_nodes = [n for n in sem_json["nodes"] if n["kind"] == "function"]
    assert fn_nodes, "no function nodes"
    assert any(n["kind"] == "module" for n in sem_json["nodes"])
    assert sem_json["edges"], "no edges"
    assert set(sem_json["flags"]) == {
        "undefined_symbols",
        "duplicates",
        "wrong_arg_counts",
        "circular_imports",
        "unused_functions",
        "unused_imports",
    }
    scoped = client.get(f"/api/scans/{job_id}/semantic?file=main.py").json()
    # Scoped to one file + its neighbours: main.py nodes are in,
    # and every other node touches a main.py node by an edge.
    assert scoped["nodes"], "scoped graph is empty"
    assert any(n["file"] == "main.py" for n in scoped["nodes"])
    scoped_ids = {n["id"] for n in scoped["nodes"]}
    main_ids = {n["id"] for n in scoped["nodes"] if n["file"] == "main.py"}
    neighbours = {
        e["to"] for e in scoped["edges"] if e["from"] in main_ids
    } | {e["from"] for e in scoped["edges"] if e["to"] in main_ids}
    assert scoped_ids <= main_ids | neighbours
    assert len(scoped["nodes"]) <= len(sem_json["nodes"])


# Exercise the route through the in-process API client.
def test_semantic_js_sample(client):
    """The JS sample builds a semantic graph too (Tree-sitter)."""
    job_id = _done_job(client, sample="sample-js")
    sem = client.get(f"/api/scans/{job_id}/semantic")
    assert sem.status_code == 200, sem.text
    assert sem.json()["nodes"], "no nodes for sample-js"
    ast_body = client.get(f"/api/scans/{job_id}/files/app.js/ast")
    assert ast_body.status_code == 200, ast_body.text
    assert ast_body.json()["node_count"] > 0


# ------------------------------------------------------- fix workflow


# Exercise the route through the in-process API client.
def test_fix_workflow_approve_apply_verify(client):
    """Propose -> approve -> apply -> verification rescan -> Resolved,
    with a fix_approved / fix_applied / verification event sequence."""
    job_id = _done_job(client)
    results = client.get(f"/api/scans/{job_id}/results").json()
    f401 = [f for f in results["findings"] if f["rule_id"] == "F401"]
    assert len(f401) == 1
    index = f401[0]["index"]

    # A non-safe finding cannot be approved.
    other = next(f for f in results["findings"] if not f["safe_fix"])
    resp = client.post(f"/api/scans/{job_id}/fixes/{other['index']}/approve")
    assert resp.status_code == 409, resp.text

    proposed = client.post(f"/api/scans/{job_id}/fixes/{index}/propose")
    assert proposed.status_code == 201, proposed.text
    assert proposed.json()["status"] == "pending_approval"
    assert proposed.json()["preview"], "no preview on the proposal"

    approved = client.post(f"/api/scans/{job_id}/fixes/{index}/approve")
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"

    applied = client.post(f"/api/scans/{job_id}/fixes/{index}/apply")
    assert applied.status_code == 200, applied.text
    assert applied.json()["applied"] is True, applied.json()
    assert applied.json()["fix"]["status"] == "applied"

    verify = client.post(f"/api/scans/{job_id}/fixes/{index}/verify")
    assert verify.status_code == 202, verify.text
    assert verify.json()["verification"] == "running"

    # 180s: the verification pass is a second full scan, and on a
    # cold box (Trivy DB check, cold tool caches) it can take over
    # two minutes.
    deadline = time.monotonic() + 180
    final = None
    while time.monotonic() < deadline:
        fixes = client.get(f"/api/scans/{job_id}/fixes").json()["fixes"]
        final = next(f for f in fixes if f["finding_index"] == index)
        if final["status"] in ("resolved", "unresolved", "failed"):
            break
        time.sleep(1.0)
    assert final is not None and final["status"] == "resolved", final
    assert final["verification_scan_id"] is not None

    events = client.get(f"/api/scans/{job_id}/events?after=0").json()["events"]
    types = [e["event_type"] for e in events]
    assert "fix_approved" in types
    assert "fix_applied" in types
    assert "verification_started" in types
    assert "verification_completed" in types
    # The job now points at the verification scan: 12 findings left.
    again = client.get(f"/api/scans/{job_id}/results").json()
    assert again["totals"]["total"] == 12
