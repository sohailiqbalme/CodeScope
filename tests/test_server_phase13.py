# Pytest regression coverage for scanner, server, store, tools. Fixtures supply the inputs. Tests
# return no value and report mismatches through assertions.
"""Phase 13 server-reliability tests (2026-12-02).

The original complaint: a GitHub scan ran >20 minutes and still
showed "processing" — the 20-minute cap was only checked between
stages, jobs lived only in memory, and cancel could not kill a
running tool. These tests prove the cap now kills, cancel now
kills, and a restart now recovers — with a fake slow tool so the
timings are deterministic instead of waiting on real Semgrep.
"""
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from codescope import scanner, server, store, tools


# Called by pytest fixture injection. Inputs: tmp_path, monkeypatch. Returns TestClient result.
# Changes test state.
@pytest.fixture()
def client(tmp_path, monkeypatch):
    """A TestClient whose server data dir is a fresh tmp dir."""
    monkeypatch.setattr(server, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(server, "_RECOVERED_FOR", None)
    server.JOBS.clear()
    return TestClient(server.app)


# Called by test_live_scan_recovery_after_kill, test_watchdog_kills_stuck_scan_at_cap. Inputs:
# client. Returns resp.json()['job_id'].
def _start_sample_scan(client):
    resp = client.post("/api/scans/sample", json={"sample": "sample-python"})
    assert resp.status_code == 202, resp.text
    return resp.json()["job_id"]


# Called by test_watchdog_kills_stuck_scan_at_cap, test_done_job_reattaches_after_restart. Inputs:
# client, job_id, timeout. Returns body. Raises AssertionError.
def _wait_terminal(client, job_id, timeout=60):
    """Poll until the job is terminal; return the status body."""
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


# Called by test_live_scan_recovery_after_kill. Inputs: client, job_id, timeout, wanted. Returns
# body. Raises AssertionError.
def _wait_status(client, job_id, *wanted, timeout=30):
    """Poll until the job status is one of *wanted*."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        body = client.get(f"/api/scans/{job_id}").json()
        if body["status"] in wanted:
            return body
        time.sleep(0.25)
    raise AssertionError(
        f"job {job_id} never reached {wanted}: {body}")


# Called by sleepy_run_all, canned_run_all. Inputs: reason. Returns mapping.
def _skipped_result(reason):
    return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
            "elapsed": 0.0, "skipped_reason": reason, "command": None}


# ------------------------------------------------------- watchdog + cancel

# Limit the replacement dependencies to this case.
def test_watchdog_kills_stuck_scan_at_cap(client, monkeypatch):
    """A scan stuck inside a tool call ends at the cap (tiny cap in
    the test): the watchdog kills the tool, the job fails with
    scan_timeout, and the error names the stage it died in."""
    monkeypatch.setattr(server, "SCAN_TIMEOUT_SECONDS", 2)

    # Called by local test harness. Inputs: root, timeout, profiler, cache, project_id,
    # project_fps, rule_files, manifest_fp, on_event, on_tool_done, handle, workers, enabled_tools,
    # bypass_cache. Returns None. Raises ToolCancelled.
    def slow_run_all(root, timeout=300, profiler=None, cache=None,
                     project_id=None, project_fps=None, rule_files=None,
                     manifest_fp=None, on_event=None, on_tool_done=None,
                     handle=None, workers=None,
                     enabled_tools=None, bypass_cache=False):
        if on_event is not None:
            on_event("semgrep", "started", {})
        # A tool that never finishes on its own — like the original
        # complaint's >20-minute scan. It must notice the cancel.
        while handle is None or not handle.cancelled:
            time.sleep(0.1)
        raise tools.ToolCancelled(handle.cancel_reason)

    monkeypatch.setattr(tools, "run_all", slow_run_all)
    job_id = _start_sample_scan(client)
    started = time.monotonic()
    body = _wait_terminal(client, job_id, timeout=30)
    elapsed = time.monotonic() - started
    assert body["status"] == "failed", body
    assert body["error"]["error"] == "scan_timeout", body["error"]
    assert "stage:" in body["error"]["detail"], body["error"]
    assert elapsed < 20, f"watchdog did not bite: {elapsed:.1f}s"
    # The failure is persisted, not just in memory.
    conn = store.init_db(server.db_path())
    try:
        row = store.load_job(conn, job_id)
    finally:
        conn.close()
    assert row is not None and row["status"] == "failed"
    assert row["error"]["error"] == "scan_timeout"


# Limit the replacement dependencies to this case.
def test_cancel_during_tool_kills_subprocess(client, monkeypatch):
    """Cancel mid-tool-call: the running subprocess dies at once,
    the job shows cancelled promptly, and the scan row agrees."""
    children: list[subprocess.Popen] = []
    started_event = threading.Event()

    # Called by local test harness. Inputs: root, timeout, profiler, cache, project_id,
    # project_fps, rule_files, manifest_fp, on_event, on_tool_done, handle, workers, enabled_tools,
    # bypass_cache. Returns mapping. Starts a process. Raises ToolCancelled.
    def sleepy_run_all(root, timeout=300, profiler=None, cache=None,
                       project_id=None, project_fps=None, rule_files=None,
                       manifest_fp=None, on_event=None, on_tool_done=None,
                       handle=None, workers=None,
                     enabled_tools=None, bypass_cache=False):
        # A real subprocess, registered on the handle exactly like
        # _run_one does — cancel() must kill this process group.
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
        if handle is not None:
            handle.register(proc)
        children.append(proc)
        if on_event is not None:
            on_event("semgrep", "started", {})
        started_event.set()
        try:
            while handle is None or not handle.cancelled:
                if proc.poll() is not None:
                    break
                time.sleep(0.1)
            if handle is not None and handle.cancelled:
                # The real _run_key emits the terminal event before
                # propagating the cancellation (tools.py).
                if on_event is not None:
                    on_event("semgrep", "cancelled", {})
                raise tools.ToolCancelled(handle.cancel_reason)
            return {"semgrep": _skipped_result("not installed")}
        finally:
            if handle is not None:
                handle.unregister(proc)

    monkeypatch.setattr(tools, "run_all", sleepy_run_all)
    job_id = _start_sample_scan(client)
    assert started_event.wait(timeout=30), "tool never started"
    # Health stays responsive while the scan runs.
    assert client.get("/api/health").json() == {"status": "ok"}
    body = client.get(f"/api/scans/{job_id}").json()
    assert body["status"] == "running", body
    assert any(t["tool"] == "semgrep" and t["status"] == "running"
               for t in body["tools"]), body["tools"]
    assert children[0].poll() is None

    started = time.monotonic()
    resp = client.post(f"/api/scans/{job_id}/cancel")
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "cancelling", resp.json()
    body = _wait_terminal(client, job_id, timeout=30)
    elapsed = time.monotonic() - started
    assert body["status"] == "cancelled", body
    # Prompt means seconds, not the minutes the old stage-boundary
    # cancel needed; the bound is generous because a loaded
    # machine (benchmarks running alongside) can starve the
    # polling thread — the kill itself is immediate.
    assert elapsed < 20, f"cancel took {elapsed:.1f}s"
    # The killed tool's entry says cancelled, not "running" forever.
    semgrep = next(t for t in body["tools"] if t["tool"] == "semgrep")
    assert semgrep["status"] == "cancelled", semgrep
    assert children[0].poll() is not None
    # The scan row itself is marked cancelled (the job dict never
    # learns the scan id on a cancel — the scanner raises instead
    # of returning — so read the scans table directly).
    conn = store.init_db(server.db_path())
    try:
        row = conn.execute(
            "SELECT id, status FROM scans ORDER BY id DESC LIMIT 1"
        ).fetchone()
    finally:
        conn.close()
    assert row is not None and row[1] == "cancelled", row


# ------------------------------------------------------------ restart

# Exercise the route through the in-process API client.
def test_restart_recovery_marks_running_job_failed(client):
    """A job row left 'running' when the server died comes back as
    failed with server_restarted on the next request — never stuck
    'running' forever, and re-attaching starts no duplicate worker."""
    conn = store.init_db(server.db_path())
    try:
        store.save_job(conn, {
            "job_id": "crashed-job", "source": "sample-python",
            "source_type": "sample",
            "source_for_scan": "/tmp/does-not-exist.zip",
            "status": "running", "stage": "Running external tools",
            "stage_index": 5, "files_scanned": 7, "files_total": 9,
            "findings_so_far": 3, "started_at": "2026-12-02T00:00:00",
            "finished_at": None, "duration_seconds": None, "scan_id": None,
            "work_root": "", "warnings": [], "error": None, "tools": [],
            "cache": None,
        })
    finally:
        conn.close()
    # Simulate a fresh process: empty memory, recovery not run yet.
    server.JOBS.clear()
    server._RECOVERED_FOR = None

    body = client.get("/api/scans/crashed-job")
    assert body.status_code == 200, body.text
    status = body.json()
    assert status["status"] == "failed", status
    assert status["error"]["error"] == "server_restarted", status["error"]
    assert status["stage"] == "Running external tools"
    # A second look returns the same recovered job (no new worker).
    again = client.get("/api/scans/crashed-job").json()
    assert again["status"] == "failed"
    assert again["job_id"] == "crashed-job"
    # And the scan list agrees (the recovery persisted the failure).
    assert client.get("/api/scans").json() == []  # no scan rows here
    conn = store.init_db(server.db_path())
    try:
        row = store.load_job(conn, "crashed-job")
    finally:
        conn.close()
    assert row["status"] == "failed"


# Limit the replacement dependencies to this case.
def test_live_scan_recovery_after_kill(client, monkeypatch):
    """End to end: a real running job, the worker 'dies' (its fake
    tool never returns), the next request recovers it as failed."""
    kill_switch = threading.Event()

    # Called by local test harness. Inputs: root, timeout, profiler, cache, project_id,
    # project_fps, rule_files, manifest_fp, on_event, on_tool_done, handle, workers, enabled_tools,
    # bypass_cache. Returns mapping.
    def stuck_run_all(root, timeout=300, profiler=None, cache=None,
                      project_id=None, project_fps=None, rule_files=None,
                      manifest_fp=None, on_event=None, on_tool_done=None,
                      handle=None, workers=None,
                     enabled_tools=None, bypass_cache=False):
        if on_event is not None:
            on_event("semgrep", "started", {})
        # Block until the test ends the "process" — the worker never
        # finishes this job, exactly like a server killed mid-scan.
        kill_switch.wait(timeout=120)
        return {}

    monkeypatch.setattr(tools, "run_all", stuck_run_all)
    job_id = _start_sample_scan(client)
    _wait_status(client, job_id, "running", timeout=30)
    # The "crash": forget every in-memory job, as a new process would.
    server.JOBS.clear()
    server._RECOVERED_FOR = None
    try:
        body = client.get(f"/api/scans/{job_id}")
        assert body.status_code == 200, body.text
        status = body.json()
        assert status["status"] == "failed", status
        assert status["error"]["error"] == "server_restarted", status
    finally:
        # Let the orphaned worker thread finish so it cannot write
        # back over the recovered state after the assertions.
        kill_switch.set()


# Exercise the route through the in-process API client.
def test_done_job_reattaches_after_restart(client):
    """A finished job survives a restart in the DB: same job id,
    same scan id, still done — and no duplicate worker starts."""
    job_id = _start_sample_scan(client)
    done = _wait_terminal(client, job_id, timeout=120)
    assert done["status"] == "done", done
    # The status body carries no scan id (by design); the results do.
    scan_id = client.get(f"/api/scans/{job_id}/results").json()["scan_id"]
    server.JOBS.clear()
    server._RECOVERED_FOR = None
    body = client.get(f"/api/scans/{job_id}")
    assert body.status_code == 200, body.text
    status = body.json()
    assert status["status"] == "done"
    results = client.get(f"/api/scans/{job_id}/results")
    assert results.status_code == 200, results.text
    assert results.json()["scan_id"] == scan_id
    assert results.json()["totals"]["total"] == 13


# ------------------------------------------------- per-tool progress/timeout

# Limit the replacement dependencies to this case.
def test_per_tool_timeout_is_a_warning_not_a_hang(client, monkeypatch):
    """A tool timing out is reported as a warning on the results
    ('Semgrep timed out after 5 minutes — its findings are
    missing'), the scan still finishes, and the tools list shows
    the timeout."""
    # Called by local test harness. Inputs: root, timeout, profiler, cache, project_id,
    # project_fps, rule_files, manifest_fp, on_event, on_tool_done, handle, workers, enabled_tools,
    # bypass_cache. Returns results.
    def canned_run_all(root, timeout=300, profiler=None, cache=None,
                       project_id=None, project_fps=None, rule_files=None,
                       manifest_fp=None, on_event=None, on_tool_done=None,
                       handle=None, workers=None,
                     enabled_tools=None, bypass_cache=False):
        results = {}
        for key in tools.TOOL_KEYS:
            if key == "semgrep":
                result = _skipped_result("timeout after 300s")
                result["elapsed"] = 300.0
            else:
                result = _skipped_result("not installed")
            results[key] = result
            if on_event is not None:
                event = ("timeout" if key == "semgrep" else "skipped")
                detail = ({"elapsed": 300.0} if key == "semgrep"
                          else {"reason": "not installed"})
                on_event(key, event, detail)
            if on_tool_done is not None:
                on_tool_done(key, result)
        return results

    monkeypatch.setattr(tools, "run_all", canned_run_all)
    job_id = _start_sample_scan(client)
    body = _wait_terminal(client, job_id, timeout=60)
    assert body["status"] == "done", body
    assert any("Semgrep timed out after 5 minutes" in w
               and "findings are missing" in w
               for w in body["warnings"]), body["warnings"]
    semgrep = next(t for t in body["tools"] if t["tool"] == "semgrep")
    assert semgrep["status"] == "timeout", semgrep
    assert semgrep.get("elapsed_seconds") == 300.0, semgrep


# Limit the replacement dependencies to this case.
def test_two_track_overlap_tools_start_before_rules_finish(client,
                                                           monkeypatch):
    """Track B starts before Track A finishes: the tools run begins
    before the 'Checking dependencies' stage is reported. Track A
    is slowed by 1 s in the rules stage so the overlap is
    observable even on a tiny project (on sample-python the real
    Track A finishes in milliseconds — thread-start latency alone
    could hide the ordering)."""
    events: list[tuple[str, float]] = []

    # Called by local test harness. Inputs: root, timeout, profiler, cache, project_id,
    # project_fps, rule_files, manifest_fp, on_event, on_tool_done, handle, workers, enabled_tools,
    # bypass_cache. Returns mapping.
    def slow_tools(root, timeout=300, profiler=None, cache=None,
                   project_id=None, project_fps=None, rule_files=None,
                   manifest_fp=None, on_event=None, on_tool_done=None,
                   handle=None, workers=None,
                     enabled_tools=None, bypass_cache=False):
        events.append(("tools_start", time.monotonic()))
        time.sleep(2)
        return {}

    monkeypatch.setattr(tools, "run_all", slow_tools)
    from codescope import rules as rules_mod
    orig_per_file = rules_mod.run_per_file_rules

    # Called by local test harness. Inputs: args, kwargs. Returns orig_per_file result.
    def slow_per_file(*args, **kwargs):
        time.sleep(1.0)
        return orig_per_file(*args, **kwargs)

    monkeypatch.setattr(rules_mod, "run_per_file_rules", slow_per_file)
    stages: list[tuple[str, float]] = []

    # Called by local test harness. Inputs: stage, index, files, findings. Returns None.
    def progress(stage, index, files, findings):
        stages.append((stage, time.monotonic()))

    result = scanner.scan(
        str(Path(__file__).resolve().parent.parent / "samples"
            / "sample-python"),
        db_path=str(server.DATA_DIR / "overlap.db"),
        progress_callback=progress)
    assert result["scan_id"]
    tools_start = next(t for name, t in events if name == "tools_start")
    deps_at = next(t for name, t in stages
                   if name == "Checking dependencies")
    assert tools_start < deps_at, (
        "tools started after Track A finished — no overlap")
