# Pytest regression coverage for cli, future, modes, scanner, server, store, tools. Fixtures supply
# the inputs. Tests return no value and report mismatches through assertions.
"""Scan modes (Phase 12) + progressive results + performance panel.

Phase 12 — Quick / Standard / Deep:
- mode selection on CLI + API (quick/standard/deep, invalid rejected);
- Quick lists exactly the checks it skips and never claims a full audit;
- Standard reproduces current findings exactly;
- Deep bypasses the tool-level caches it claims to bypass;
- Quick-then-Standard cache isolation (a Quick scan never poisons
  a Standard scan);
- mode persisted per scan and shown in the API data.

Progressive results — GET /api/scans/{id}/findings returns
findings-so-far + counts while the job is running, without blocking
the scan.
"""
import json
import sqlite3
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from codescope import cli, future, modes, scanner, server, store, tools

SAMPLES = Path(__file__).resolve().parent.parent / "samples"

# The checks Quick skips, by check id (modes.QUICK_SKIPPED_CHECKS).
QUICK_SKIPPED_IDS = {
    "semgrep", "trivy", "gitleaks", "osv", "lizard", "jscpd",
    "dependencies",
}


# Called by pytest fixture injection. Inputs: tmp_path, monkeypatch. Returns TestClient result.
# Changes test state.
@pytest.fixture()
def client(tmp_path, monkeypatch):
    """A TestClient whose server data dir is a fresh tmp dir."""
    monkeypatch.setattr(server, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(server, "_RECOVERED_FOR", None)
    server.JOBS.clear()
    return TestClient(server.app)


# Called by test_mode_persisted_and_shown_in_api. Inputs: client, job_id, timeout. Returns body.
# Raises AssertionError.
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


# Called by test_deep_bypasses_caches, test_rescan_inherits_previous_mode. Inputs: tmp_path.
# Returns Path. Writes files.
def _tiny_fixture(tmp_path: Path) -> Path:
    """One small Python file (own rules run; tools have little to do)."""
    root = tmp_path / "proj"
    root.mkdir()
    (root / "main.py").write_text(
        "import os\n\n\ndef greet(name):\n    return 'hi ' + name\n\n\n"
        "print(greet('x'))\n",
        encoding="utf-8",
    )
    return root


# Called by test_deep_bypasses_caches, test_rescan_inherits_previous_mode. Inputs: record. Returns
# fake.
def _fake_run_all(record):
    """A run_all fake that records its mode arguments and returns nothing."""
    # Called by local test harness. Inputs: root, timeout, profiler, cache, project_id,
    # project_fps, rule_files, manifest_fp, on_event, on_tool_done, handle, workers, enabled_tools,
    # bypass_cache. Returns mapping.
    def fake(root, timeout=300, profiler=None, cache=None,
             project_id=None, project_fps=None, rule_files=None,
             manifest_fp=None, on_event=None, on_tool_done=None,
             handle=None, workers=None,
             enabled_tools=None, bypass_cache=False):
        record["enabled_tools"] = (
            None if enabled_tools is None else set(enabled_tools))
        record["bypass_cache"] = bypass_cache
        return {}
    return fake


# ------------------------------------------------------------ mode basics

def test_mode_definitions():
    """The three modes, their tools, and Quick's exact skipped list."""
    assert modes.SCAN_MODES == ("quick", "standard", "deep")
    assert modes.DEFAULT_MODE == "standard"
    assert modes.tools_for_mode("quick") == {"ruff", "biome"}
    assert modes.tools_for_mode("standard") == set(tools.TOOL_KEYS)
    assert modes.tools_for_mode("deep") == set(tools.TOOL_KEYS)
    assert {s["check"] for s in modes.skipped_checks("quick")} == QUICK_SKIPPED_IDS
    assert modes.skipped_checks("standard") == []
    assert modes.skipped_checks("deep") == []
    assert modes.is_full_audit("standard") is True
    assert modes.is_full_audit("deep") is True
    assert modes.is_full_audit("quick") is False
    assert modes.runs_dependency_checks("quick") is False
    assert modes.runs_dependency_checks("standard") is True
    assert modes.bypasses_caches("deep") is True
    assert modes.bypasses_caches("standard") is False
    assert modes.bypasses_caches("quick") is False
    assert modes.uses_whole_scan_cache("deep") is False
    assert modes.uses_whole_scan_cache("standard") is True
    # Quick is never presented as a complete security audit.
    assert "not a complete security audit" in modes.coverage_note("quick")
    assert "not a complete security audit" not in modes.coverage_note("standard")


# Run the case in a disposable directory to isolate filesystem state.
def test_invalid_mode_rejected_by_scanner(tmp_path):
    """An unknown mode is a caller error (ValueError), not a failed scan."""
    with pytest.raises(ValueError, match="unknown scan mode"):
        scanner.scan(str(_tiny_fixture(tmp_path)),
                     db_path=str(tmp_path / "x.db"), mode="bogus")
    with pytest.raises(ValueError, match="unknown scan mode"):
        modes.validate_mode("turbo")
    assert modes.validate_mode(" Quick ") == "quick"


def test_cli_rejects_invalid_mode():
    """argparse choices reject an unknown --mode with exit code 2."""
    parser = cli.build_parser()
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(["scan", "x", "--mode", "bogus"])
    assert exc.value.code == 2
    args = parser.parse_args(["scan", "x", "--mode", "deep"])
    assert args.mode == "deep"
    args = parser.parse_args(["scan", "x"])
    assert args.mode == "standard"


# Exercise the route through the in-process API client.
def test_api_rejects_invalid_mode(client):
    """An unknown mode gets a 400 with a clear error, no job started."""
    resp = client.post("/api/scans/sample",
                       json={"sample": "sample-python", "mode": "bogus"})
    assert resp.status_code == 400, resp.text
    body = resp.json()
    assert body["error"] == "invalid_mode"
    assert "quick" in body["detail"] and "standard" in body["detail"]
    resp = client.post("/api/scans",
                       json={"source": "https://github.com/o/r",
                             "mode": "turbo"})
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"] == "invalid_mode"


# ------------------------------------------- mode wiring (fast, faked tools)

# Run the case in a disposable directory to isolate filesystem state.
def test_quick_runs_only_ruff_biome_and_skips_dependencies(tmp_path,
                                                           monkeypatch):
    """Quick: only Ruff + Biome run, dependency checks are skipped, and
    the result lists exactly the skipped checks (never a full audit)."""
    record: dict = {}
    monkeypatch.setattr(tools, "run_all", _fake_run_all(record))
    dep_calls: list = []
    orig_deps = future.check_dependencies

    # Called by local test harness. Inputs: args, kwargs. Returns orig_deps result.
    def spy_deps(*args, **kwargs):
        dep_calls.append(True)
        return orig_deps(*args, **kwargs)

    monkeypatch.setattr(future, "check_dependencies", spy_deps)
    result = scanner.scan(str(_tiny_fixture(tmp_path)),
                          db_path=str(tmp_path / "q.db"), mode="quick")
    assert record["enabled_tools"] == {"ruff", "biome"}
    assert record["bypass_cache"] is False
    assert dep_calls == []
    assert result["mode"] == "quick"
    assert result["full_audit"] is False
    assert {s["check"] for s in result["skipped_checks"]} == QUICK_SKIPPED_IDS
    assert not any(f.tool in
                   {"semgrep", "trivy", "gitleaks", "osv", "lizard", "jscpd"}
                   for f in result["findings"])
    assert not any(f.rule_id.startswith("F1") for f in result["findings"])
    assert result["cache"]["warm_reuse"] is False


# Run the case in a disposable directory to isolate filesystem state.
def test_standard_runs_everything_and_dependencies(tmp_path, monkeypatch):
    """Standard: all eight tools run, dependency checks run, nothing skipped."""
    record: dict = {}
    monkeypatch.setattr(tools, "run_all", _fake_run_all(record))
    dep_calls: list = []
    orig_deps = future.check_dependencies

    # Called by local test harness. Inputs: args, kwargs. Returns orig_deps result.
    def spy_deps(*args, **kwargs):
        dep_calls.append(True)
        return orig_deps(*args, **kwargs)

    monkeypatch.setattr(future, "check_dependencies", spy_deps)
    result = scanner.scan(str(_tiny_fixture(tmp_path)),
                          db_path=str(tmp_path / "s.db"), mode="standard")
    assert record["enabled_tools"] == set(tools.TOOL_KEYS)
    assert record["bypass_cache"] is False
    assert len(dep_calls) == 1
    assert result["mode"] == "standard"
    assert result["full_audit"] is True
    assert result["skipped_checks"] == []


# Run the case in a disposable directory to isolate filesystem state.
def test_deep_bypasses_caches(tmp_path, monkeypatch):
    """Deep: run_all is called with bypass_cache=True, and the
    dependency checks get no registry cache (fresh live lookups)."""
    record: dict = {}
    monkeypatch.setattr(tools, "run_all", _fake_run_all(record))
    dep_kwargs: list = []
    orig_deps = future.check_dependencies

    # Called by local test harness. Inputs: args, kwargs. Returns orig_deps result.
    def spy_deps(*args, **kwargs):
        dep_kwargs.append(kwargs)
        return orig_deps(*args, **kwargs)

    monkeypatch.setattr(future, "check_dependencies", spy_deps)
    result = scanner.scan(str(_tiny_fixture(tmp_path)),
                          db_path=str(tmp_path / "d.db"), mode="deep")
    assert record["enabled_tools"] == set(tools.TOOL_KEYS)
    assert record["bypass_cache"] is True
    assert len(dep_kwargs) == 1
    assert dep_kwargs[0].get("cache") is None
    assert result["mode"] == "deep"
    assert result["full_audit"] is True
    assert result["skipped_checks"] == []
    assert result["cache"]["warm_reuse"] is False


# Run the case in a disposable directory to isolate filesystem state.
def test_rescan_inherits_previous_mode(tmp_path, monkeypatch):
    """A re-scan keeps the previous scan's mode unless one is named."""
    record: dict = {}
    monkeypatch.setattr(tools, "run_all", _fake_run_all(record))
    proj = _tiny_fixture(tmp_path)
    db = str(tmp_path / "r.db")
    first = scanner.scan(str(proj), db_path=db, mode="quick")
    assert first["mode"] == "quick"
    second = scanner.rescan(db, first["scan_id"], proj)
    assert second["mode"] == "quick"
    assert {s["check"] for s in second["skipped_checks"]} == QUICK_SKIPPED_IDS
    third = scanner.rescan(db, first["scan_id"], proj, mode="standard")
    assert third["mode"] == "standard"
    assert third["skipped_checks"] == []


# Run the case in a disposable directory to isolate filesystem state.
def test_project_cache_keyed_by_mode(tmp_path):
    """The whole-scan cache keeps one row per mode: a Quick row can
    only satisfy another Quick scan, and an old (pre-mode) row still
    reads as standard."""
    db = tmp_path / "m.db"
    conn = sqlite3.connect(str(db))
    conn.execute(
        "CREATE TABLE project_cache (project_id TEXT NOT NULL,"
        " fp_hash TEXT NOT NULL, config_fp TEXT NOT NULL,"
        " versions_fp TEXT NOT NULL, scan_id INTEGER NOT NULL,"
        " manifest_hash TEXT, created_at REAL NOT NULL,"
        " PRIMARY KEY (project_id, fp_hash, config_fp, versions_fp))")
    conn.commit()
    conn.close()
    # Opening through the store migrates the table (mode column +
    # mode in the primary key) without losing the old row.
    conn = store.init_db(db)
    from codescope import cache as cache_mod
    cache = cache_mod.Cache(conn)
    # The old row, as a pre-mode scan would have stored it (same
    # config / versions fingerprints this Cache computes).
    conn.execute(
        "INSERT INTO project_cache VALUES ('p', 'fp', ?, ?, 7, NULL, 0.0,"
        " 'standard')",
        (cache.config_fp, cache.versions_fp),
    )
    conn.commit()
    assert cache.lookup_project("p", "fp", mode="standard") == 7
    assert cache.lookup_project("p", "fp", mode="quick") is None
    cache.store_project("p", "fp", 8, mode="quick")
    assert cache.lookup_project("p", "fp", mode="quick") == 8
    assert cache.lookup_project("p", "fp", mode="standard") == 7
    conn.close()


# --------------------------------------- real scans: isolation + deep (slow)

# Run the case in a disposable directory to isolate filesystem state. Counts require all eight
# external programs.
def test_quick_then_standard_cache_isolation(tmp_path, require_all_tools):
    """A Quick scan followed by a Standard scan yields the FULL
    Standard finding set — the Quick scan's missing tool findings
    never read as 'no findings', and its warm-reuse row never
    satisfies a Standard scan. sample-deps is the sharp case:
    Standard is 15, Quick is 3 (2026-12-12 false-positive audit:
    dependency findings 49 -> 7 — OSV's 42 were 21 advisories x 2
    alias ids, 12 of them phantom scanner-resolved versions pinned
    nowhere in the sample, and the 7 real pinned advisories are
    reported by both OSV and Trivy and now dedup to one each;
    own rules 10 -> 8 from the own-rule false-positive fixes)."""
    db = str(tmp_path / "iso.db")
    sample = str(SAMPLES / "sample-deps")
    quick = scanner.scan(sample, db_path=db, mode="quick")
    assert quick["mode"] == "quick"
    assert len(quick["findings"]) == 3, len(quick["findings"])
    assert {s["check"] for s in quick["skipped_checks"]} == QUICK_SKIPPED_IDS
    standard = scanner.scan(sample, db_path=db, mode="standard")
    assert standard["mode"] == "standard"
    assert standard["cache"]["warm_reuse"] is False
    assert len(standard["findings"]) == 15, len(standard["findings"])
    # Control: a Standard scan on a fresh database gives the same set.
    control_db = str(tmp_path / "control.db")
    control = scanner.scan(sample, db_path=control_db, mode="standard")
    assert len(control["findings"]) == 15
    key = lambda f: (f.tool, f.rule_id, f.file, f.line, f.message)
    assert {key(f) for f in standard["findings"]} == \
        {key(f) for f in control["findings"]}
    # The scan rows record their modes.
    conn = store.init_db(db)
    try:
        assert store.get_scan_summary(conn, quick["scan_id"])["mode"] == "quick"
        assert store.get_scan_summary(conn, standard["scan_id"])["mode"] == "standard"
    finally:
        conn.close()


# Run the case in a disposable directory to isolate filesystem state.
def test_deep_never_reuses_and_matches_standard(tmp_path):
    """Deep never warm-reuses (twice in a row) and finds the same set
    as Standard; no tool stage is served from cache. sample-python
    has no manifests, so there is no live-registry drift to blur the
    comparison."""
    db = str(tmp_path / "deep.db")
    sample = str(SAMPLES / "sample-python")
    standard = scanner.scan(sample, db_path=db, mode="standard")
    assert len(standard["findings"]) == 13
    deep = scanner.scan(sample, db_path=db, mode="deep")
    assert deep["cache"]["warm_reuse"] is False
    assert len(deep["findings"]) == 13
    deep2 = scanner.scan(sample, db_path=db, mode="deep")
    assert deep2["cache"]["warm_reuse"] is False
    assert len(deep2["findings"]) == 13
    key = lambda f: (f.tool, f.rule_id, f.file, f.line, f.message)
    assert {key(f) for f in deep["findings"]} == \
        {key(f) for f in standard["findings"]}
    stages = {s["name"]: s for s in deep["performance"]["stages"]}
    for tool in ("semgrep", "lizard", "gitleaks", "osv"):
        assert stages[f"tool_{tool}"]["status"] != "cached", tool


# ------------------------------------------------------------- API: mode

# Exercise the route through the in-process API client. Counts require all eight external programs.
def test_mode_persisted_and_shown_in_api(client, require_all_tools):
    """A Quick sample scan: the job status and the results both show
    the mode + the skipped checks, and the results carry the cache
    summary and the profiler report for the Performance panel."""
    resp = client.post("/api/scans/sample",
                       json={"sample": "sample-python", "mode": "quick"})
    assert resp.status_code == 202, resp.text
    job_id = resp.json()["job_id"]
    assert resp.json()["mode"] == "quick"
    body = _wait_terminal(client, job_id)
    assert body["status"] == "done", body
    assert body["mode"] == "quick"
    assert {s["check"] for s in body["skipped_checks"]} == QUICK_SKIPPED_IDS
    res = client.get(f"/api/scans/{job_id}/results")
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["mode"] == "quick"
    assert data["full_audit"] is False
    assert {s["check"] for s in data["skipped_checks"]} == QUICK_SKIPPED_IDS
    assert len(data["findings"]) == 12  # own rules 9 + Ruff 3 (no Lizard)
    assert data["cache"] is not None
    assert data["cache"]["analyzed"] == 7
    perf = data["performance"]
    assert perf is not None
    assert perf["scan_id"] == data["scan_id"]
    assert perf["total_duration_ms"] > 0
    assert isinstance(perf["stages"], list) and perf["stages"]
    assert perf["peak_rss_kib"] > 0
    # The default is standard: no mode given means the full check.
    resp = client.post("/api/scans/sample", json={"sample": "sample-js"})
    assert resp.status_code == 202, resp.text
    job_id = resp.json()["job_id"]
    assert resp.json()["mode"] == "standard"
    body = _wait_terminal(client, job_id)
    assert body["status"] == "done", body
    assert body["mode"] == "standard"
    assert body["skipped_checks"] == []
    res = client.get(f"/api/scans/{job_id}/results")
    assert res.json()["mode"] == "standard"
    assert res.json()["full_audit"] is True
    # sample-js standard total is 8: own rules R1/R3/R9/R10 (4) +
    # Biome noUnusedImports/noUnusedVariables/organizeImports (3)
    # + jscpd duplication (1). R3 is planted as a shared importer
    # (dates.js imports formatDate from both app.js and utils.js),
    # the actual collision shape after round 3.
    assert len(res.json()["findings"]) == 8


# ------------------------------------------------- progressive results API

# Run the case in a disposable directory to isolate filesystem state.
def test_partial_findings_endpoint_on_seeded_running_job(client, tmp_path):
    """The endpoint's logic, deterministically: a job still running
    with findings already streamed returns them + growing counts,
    paginated, with complete=False; once done it reports complete."""
    job_id = "00000000-0000-0000-0000-000000000001"
    data_dir = server.DATA_DIR
    data_dir.mkdir(parents=True, exist_ok=True)
    conn = store.init_db(data_dir / "codescope.db")
    try:
        scan_id = store.create_scan(conn, "sample-python", "sample")
        rows = [
            ("ruff", "F401", "warning", "Medium", "a.py", 1, 0, "unused", "", 0),
            ("codescope", "R1", "error", "High", "a.py", 2, 0, "undefined", "", 0),
            ("ruff", "F821", "warning", "High", "b.py", 3, 0, "undefined", "", 0),
        ]
        conn.executemany(
            "INSERT INTO findings (scan_id, tool, rule_id, category,"
            " severity, file, line, col, message, fix, safe_fix)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [(scan_id, *r) for r in rows],
        )
        conn.commit()
        job = server._new_job(job_id, tmp_path / "job", "sample-python",
                              "sample", "sample-python")
        job["status"] = "running"
        job["scan_id"] = scan_id
        store.save_job(conn, job)
    finally:
        conn.close()
    server.JOBS[job_id] = server._job_from_persisted(
        store.load_job(store.init_db(data_dir / "codescope.db"), job_id))
    resp = client.get(f"/api/scans/{job_id}/findings")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["complete"] is False
    assert body["total_so_far"] == 3
    assert body["by_severity"] == {"Medium": 1, "High": 2}
    assert [f["file"] for f in body["findings"]] == ["a.py", "a.py", "b.py"]
    # Pagination: limit + offset page through the same rows.
    page = client.get(f"/api/scans/{job_id}/findings?limit=2&offset=1").json()
    assert page["total_so_far"] == 3
    assert [f["index"] for f in page["findings"]] == [1, 2]
    assert page["findings"][0]["rule_id"] == "R1"
    # limit is clamped; a finished job reports complete=True.
    assert client.get(f"/api/scans/{job_id}/findings?limit=999").json()["limit"] == 500
    server.JOBS[job_id]["status"] = "done"
    done = client.get(f"/api/scans/{job_id}/findings").json()
    assert done["complete"] is True
    assert done["total_so_far"] == 3


# Exercise the route through the in-process API client.
def test_partial_findings_endpoint_unknown_job_and_not_started(client):
    """404 for an unknown job; 409 while the scan row does not exist yet."""
    assert client.get("/api/scans/nope/findings").status_code == 404
    job_id = "00000000-0000-0000-0000-000000000002"
    server.JOBS[job_id] = server._new_job(
        job_id, Path("/tmp"), "x", "sample", "x")
    assert client.get(f"/api/scans/{job_id}/findings").status_code == 409


# Exercise the route through the in-process API client. Counts require all eight external programs.
def test_partial_findings_grow_during_real_scan(client, require_all_tools):
    """End to end: polling the partial endpoint during a real
    sample-python scan sees findings appear before the job is done
    (own-rules findings stream while the tools are still running),
    and the final total matches the results endpoint."""
    resp = client.post("/api/scans/sample", json={"sample": "sample-python"})
    assert resp.status_code == 202, resp.text
    job_id = resp.json()["job_id"]
    seen_running: list[int] = []
    final_total = None
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        status = client.get(f"/api/scans/{job_id}").json()
        part = client.get(f"/api/scans/{job_id}/findings?limit=5")
        if part.status_code == 409:
            # The job is queued but the worker has not created the
            # scan row yet — nothing to read, not a failure.
            assert part.json()["error"] == "job_not_started"
            time.sleep(0.25)
            continue
        assert part.status_code == 200, part.text
        body = part.json()
        if status["status"] in ("running", "queued"):
            seen_running.append(body["total_so_far"])
            assert body["complete"] is False
        elif status["status"] == "done":
            assert body["complete"] is True
            final_total = body["total_so_far"]
            break
        else:
            raise AssertionError(f"job failed: {status}")
        time.sleep(0.25)
    assert final_total == 13, final_total
    # Findings were visible while the scan was still running.
    assert any(n > 0 for n in seen_running), seen_running
    assert max(seen_running) <= final_total
    res = client.get(f"/api/scans/{job_id}/results").json()
    assert res["totals"]["total"] == 13
    assert res["performance"] is not None
    assert res["cache"] is not None
