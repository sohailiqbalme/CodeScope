# Pytest regression coverage for server. Fixtures supply the inputs. Tests return no value and
# report mismatches through assertions.
"""API tests for codescope.server (FastAPI + TestClient).

The DB and the per-job work dirs live under a tmp dir (server.DATA_DIR
is pointed at it), never the repo's codescope.db. Only one full scan
runs here (sample-python, ~10 s); the error-case tests use the job it
produces, and the end-to-end test does the apply + re-scan last.
"""
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from codescope import server

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


# Called by test_oversized_zip, test_zip_no_scannable_files. Inputs: tmp_path, files. Returns Path.
# Writes files.
def _make_zip(tmp_path: Path, files: dict[str, str]) -> Path:
    """A small ZIP with the given {name: text} entries."""
    zip_path = tmp_path / "upload.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return zip_path


# Called by pytest fixture injection. Inputs: tmp_path, monkeypatch. Returns TestClient result.
# Changes test state.
@pytest.fixture()
def client(tmp_path, monkeypatch):
    """A TestClient whose server data dir is a fresh tmp dir."""
    monkeypatch.setattr(server, "DATA_DIR", tmp_path / "data")
    return TestClient(server.app)


# Translate the exception into the API error shape consumed by ErrorPanel.
# Called by test_bad_url, test_empty_zip. Inputs: resp, status. Returns body.
def _assert_structured_error(resp, status):
    assert resp.status_code == status, resp.text
    body = resp.json()
    assert set(body) == {"error", "detail", "what_to_do"}, body
    assert body["error"] and body["detail"] and body["what_to_do"]
    return body


# ------------------------------------------------------------ cheap checks

# Check that health.
def test_health(client):
    assert client.get("/api/health").json() == {"status": "ok"}


# Check that root frontend not built.
def test_root_frontend_not_built(client, tmp_path, monkeypatch):
    monkeypatch.setattr(server, "FRONTEND_DIST", tmp_path / "no-dist")
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "frontend_not_built"
    assert "npm run build" in body["what_to_do"]


# Check that list scans empty.
def test_list_scans_empty(client):
    assert client.get("/api/scans").json() == []


# Check that bad url.
def test_bad_url(client):
    for bad in ("https://example.com/owner/repo",
                "https://github.com/owner",
                "https://github.com/owner/repo/issues",
                "github.com/owner/repo",
                "",
                42):
        body = _assert_structured_error(
            client.post("/api/scans", json={"source": bad}), 400)
        assert body["error"] in ("invalid_url", "missing_source"), body


# Check that missing source.
def test_missing_source(client):
    body = _assert_structured_error(client.post("/api/scans", json={}), 400)
    assert body["error"] == "missing_source"


# Check that invalid JSON.
def test_invalid_json(client):
    body = _assert_structured_error(
        client.post("/api/scans", content="{not json",
                    headers={"Content-Type": "application/json"}), 400)
    assert body["error"] == "invalid_json"


# Check that non ZIP upload.
def test_non_zip_upload(client):
    body = _assert_structured_error(
        client.post("/api/scans",
                    files={"file": ("hello.txt", b"not a zip",
                                    "text/plain")}),
        400)
    assert body["error"] == "not_a_zip"


# Check that fake ZIP upload.
def test_fake_zip_upload(client):
    # Right extension, wrong magic bytes.
    body = _assert_structured_error(
        client.post("/api/scans",
                    files={"file": ("fake.zip", b"PK--nope" + b"x" * 100,
                                    "application/zip")}),
        400)
    assert body["error"] == "not_a_zip"


# Check that missing file field.
def test_missing_file_field(client):
    body = _assert_structured_error(
        client.post("/api/scans", data={"other": "field"}), 400)
    assert body["error"] == "missing_file"


# Check that empty ZIP.
def test_empty_zip(client, tmp_path):
    zip_path = tmp_path / "empty.zip"
    with zipfile.ZipFile(zip_path, "w"):
        pass
    with open(zip_path, "rb") as fh:
        body = _assert_structured_error(
            client.post("/api/scans",
                        files={"file": ("empty.zip", fh.read(),
                                        "application/zip")}),
            400)
    assert body["error"] == "empty_zip"


# Check that ZIP no scannable files.
def test_zip_no_scannable_files(client, tmp_path):
    zip_path = _make_zip(tmp_path, {"notes.txt": "hello\n"})
    with open(zip_path, "rb") as fh:
        body = _assert_structured_error(
            client.post("/api/scans",
                        files={"file": ("notes.zip", fh.read(),
                                        "application/zip")}),
            400)
    assert body["error"] == "no_scannable_files"


# Check that oversized ZIP.
def test_oversized_zip(client, tmp_path, monkeypatch):
    # A tiny limit via monkeypatch — no 200 MB file is created.
    monkeypatch.setattr(server, "MAX_ZIP_MB", 0)
    zip_path = _make_zip(tmp_path, {"main.py": "x = 1\n"})
    with open(zip_path, "rb") as fh:
        body = _assert_structured_error(
            client.post("/api/scans",
                        files={"file": ("tiny.zip", fh.read(),
                                        "application/zip")}),
            400)
    assert body["error"] == "zip_too_large"


# Check that unknown sample.
def test_unknown_sample(client):
    body = _assert_structured_error(
        client.post("/api/scans/sample", json={"sample": "sample-rust"}), 400)
    assert body["error"] == "invalid_sample"


# Check that unknown job 404.
def test_unknown_job_404(client):
    body = _assert_structured_error(
        client.get("/api/scans/does-not-exist"), 404)
    assert body["error"] == "job_not_found"
    _assert_structured_error(
        client.get("/api/scans/does-not-exist/results"), 404)
    _assert_structured_error(
        client.post("/api/scans/does-not-exist/cancel"), 404)
    _assert_structured_error(
        client.post("/api/scans/does-not-exist/apply",
                    json={"finding": 0}), 404)
    _assert_structured_error(
        client.post("/api/scans/does-not-exist/rescan"), 404)


# Check that unknown API path.
def test_unknown_api_path(client):
    body = _assert_structured_error(client.get("/api/nope"), 404)
    assert body["error"] == "not_found"


# ------------------------------------------------------- one real scan job

# Called by pytest fixture injection. Inputs: tmp_path_factory. Yields records or a context handle.
@pytest.fixture(scope="module")
def done_job(tmp_path_factory):
    """One finished sample-python scan, shared by the job tests.

    Sets server.DATA_DIR directly (module scope cannot use the
    function-scoped monkeypatch fixture) and restores it after.
    """
    data_dir = tmp_path_factory.mktemp("server-data")
    old = server.DATA_DIR
    server.DATA_DIR = data_dir
    client = TestClient(server.app)
    try:
        resp = client.post("/api/scans/sample",
                           json={"sample": "sample-python"})
        assert resp.status_code == 202, resp.text
        job_id = resp.json()["job_id"]
        assert resp.json()["status"] == "queued"
        assert resp.json()["source"] == "sample-python"
        deadline = time.time() + 180
        while True:
            status = client.get(f"/api/scans/{job_id}")
            assert status.status_code == 200, status.text
            body = status.json()
            assert set(body) == {
                "job_id", "source", "source_type", "status", "stage",
                "stages", "stage_index", "files_scanned", "files_total",
                "findings_so_far", "elapsed_seconds",
                "stage_elapsed_seconds", "tools", "performance_path",
                "warnings", "error", "cache",
                # Phase 12: the scan mode + the checks it skips.
                "mode", "skipped_checks",
                # 3D backend (additive): the weighted progress, the
                # latest event cursor, and the SQLite scan id.
                "progress", "events_last_id", "scan_id",
            }, body
            # Phase 4: the job status carries the cache summary (hit
            # rate, analyzed vs reused) — None until the scan finishes.
            assert body["stages"] == [
                "Fetching project", "Discovering files", "Parsing code",
                "Running own rules", "Checking dependencies",
                "Running external tools", "Saving results", "Done",
            ]
            if body["status"] in ("done", "failed", "cancelled"):
                break
            assert time.time() < deadline, f"scan did not finish: {body}"
            time.sleep(0.5)
        assert body["status"] == "done", body
        yield client, job_id
    finally:
        server.DATA_DIR = old


# Check that sample scan listed.
def test_sample_scan_listed(done_job):
    client, job_id = done_job
    scans = client.get("/api/scans").json()
    assert len(scans) >= 1
    assert scans[0]["status"] == "done"
    assert scans[0]["total_findings"] == 13


# Check that apply out of range 404.
def test_apply_out_of_range_404(done_job):
    client, job_id = done_job
    body = _assert_structured_error(
        client.post(f"/api/scans/{job_id}/apply", json={"finding": 999}),
        404)
    assert body["error"] == "finding_not_found"


# Check that apply non safe fix.
def test_apply_non_safe_fix(done_job):
    client, job_id = done_job
    # Workers publish in completion order. Select R8 by identity so a fast
    # Ruff result cannot consume the next test's F401 fix on this shared job.
    results = client.get(f"/api/scans/{job_id}/results")
    assert results.status_code == 200, results.text
    target = next(f for f in results.json()["findings"] if f["rule_id"] == "R8")
    assert target["safe_fix"] is False
    resp = client.post(f"/api/scans/{job_id}/apply", json={"finding": target["index"]})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["applied"] is False
    assert body["finding"] == target["index"]
    assert "no safe automatic fix" in body["reason"]


# Check that cancel finished job 409.
def test_cancel_finished_job_409(done_job):
    client, job_id = done_job
    body = _assert_structured_error(
        client.post(f"/api/scans/{job_id}/cancel"), 409)
    assert body["error"] == "already_finished"


def test_full_sample_python_end_to_end(done_job):
    """Scan -> results -> apply F401 -> rescan resolves exactly 1.

    Runs last: apply + rescan mutate the job's working copy and
    move its scan_id to the re-scan.
    """
    client, job_id = done_job
    results = client.get(f"/api/scans/{job_id}/results")
    assert results.status_code == 200, results.text
    body = results.json()
    # True numbers, verified against the CLI first (13 findings,
    # 7 source files scanned).
    assert body["totals"]["total"] == 13, body["totals"]
    assert body["files_scanned"] == 7, body
    assert len(body["findings"]) == 13
    assert [f["index"] for f in body["findings"]] == list(range(13))
    # Round 4: Ruff style families (F401 unused import, SIM115)
    # are Low, so the split is Medium 2 / Low 4 (was 4/2); the
    # total is unchanged at 13.
    assert body["by_severity"] == {
        "Critical": 0, "High": 7, "Medium": 2, "Low": 4}, body["by_severity"]
    assert body["files_with_findings"] == 4
    f401 = [f for f in body["findings"] if f["rule_id"] == "F401"]
    assert len(f401) == 1
    assert f401[0]["safe_fix"] is True
    assert f401[0]["file"] == "main.py"

    applied = client.post(f"/api/scans/{job_id}/apply",
                          json={"finding": f401[0]["index"]})
    assert applied.status_code == 200, applied.text
    assert applied.json()["applied"] is True, applied.json()
    assert applied.json()["finding"] == f401[0]["index"]
    assert applied.json()["reason"]

    rescanned = client.post(f"/api/scans/{job_id}/rescan")
    assert rescanned.status_code == 200, rescanned.text
    comparison = rescanned.json()
    assert comparison["resolved"] == 1, comparison
    assert comparison["remaining"] == 12, comparison
    assert comparison["before_scan_id"] != comparison["after_scan_id"]
    assert len(comparison["resolved_findings"]) == 1
    assert comparison["resolved_findings"][0]["rule_id"] == "F401"

    # The job now points at the re-scan, so its results agree.
    again = client.get(f"/api/scans/{job_id}/results").json()
    assert again["scan_id"] == comparison["after_scan_id"]
    assert again["totals"]["total"] == 12
