# Pytest regression coverage for exporter, server. Fixtures supply the inputs. Tests return no
# value and report mismatches through assertions.
"""Export tests: GET /api/scans/{job_id}/export (JSON / CSV / Markdown / PDF).

The API tests run one real sample-python scan (~10 s) and check every
format against the results endpoint for the same job, so the export
can never silently disagree with what the Results screen shows. The
unit tests at the bottom build exports from a fabricated results dict
and need no scan (and no external tools).
"""

import csv
import io
import json
import re
import time
import zlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from codescope import exporter, server

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


# Translate the exception into the API error shape consumed by ErrorPanel.
# Called by test_export_unknown_job, test_export_unknown_format. Inputs: resp, status. Returns
# body.
def _assert_structured_error(resp, status):
    assert resp.status_code == status, resp.text
    body = resp.json()
    assert set(body) == {"error", "detail", "what_to_do"}, body
    assert body["error"] and body["detail"] and body["what_to_do"]
    return body


# ------------------------------------------------------- one real scan job

# Called by pytest fixture injection. Inputs: tmp_path, monkeypatch. Returns TestClient result.
# Changes test state.
@pytest.fixture()
def client(tmp_path, monkeypatch):
    """A TestClient whose server data dir is a fresh tmp dir."""
    monkeypatch.setattr(server, "DATA_DIR", tmp_path / "data")
    return TestClient(server.app)


# Called by pytest fixture injection. Inputs: tmp_path_factory, require_all_tools. Yields records
# or a context handle.
@pytest.fixture(scope="module")
def done_job(tmp_path_factory, require_all_tools):
    """One finished sample-python scan (Standard, 13 findings)."""
    data_dir = tmp_path_factory.mktemp("server-data")
    old = server.DATA_DIR
    server.DATA_DIR = data_dir
    client = TestClient(server.app)
    try:
        resp = client.post("/api/scans/sample",
                           json={"sample": "sample-python"})
        assert resp.status_code == 202, resp.text
        job_id = resp.json()["job_id"]
        deadline = time.time() + 180
        while True:
            body = client.get(f"/api/scans/{job_id}").json()
            if body["status"] in ("done", "failed", "cancelled"):
                break
            assert time.time() < deadline, f"scan did not finish: {body}"
            time.sleep(0.5)
        assert body["status"] == "done", body
        yield client, job_id
    finally:
        server.DATA_DIR = old


# Called by test_export_json_matches_results, test_export_filtered_set_matches_results. Inputs:
# done_job. Returns json result.
def _results(done_job):
    client, job_id = done_job
    resp = client.get(f"/api/scans/{job_id}/results")
    assert resp.status_code == 200, resp.text
    return resp.json()


# ---------------------------------------------------------------- formats

# Check that export JSON matches results.
def test_export_json_matches_results(done_job):
    client, job_id = done_job
    results = _results(done_job)
    resp = client.get(f"/api/scans/{job_id}/export",
                      params={"format": "json"})
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"].startswith("application/json")
    assert "attachment" in resp.headers["content-disposition"]
    assert resp.headers["content-disposition"].endswith('.json"')
    doc = json.loads(resp.text)
    assert doc["scan_id"] == results["scan_id"]
    assert doc["source"] == results["source"]
    assert doc["mode"] == results["mode"]
    assert doc["summary"]["total"] == results["totals"]["total"] == 13
    assert doc["summary"]["by_severity"] == results["by_severity"]
    assert doc["summary"]["by_tool"] == results["by_tool"]
    assert len(doc["findings"]) == len(results["findings"]) == 13
    assert [f["index"] for f in doc["findings"]] == \
        [f["index"] for f in results["findings"]]
    assert doc["filters_applied"] is None


# Check that export CSV parses and matches.
def test_export_csv_parses_and_matches(done_job):
    client, job_id = done_job
    resp = client.get(f"/api/scans/{job_id}/export",
                      params={"format": "csv"})
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"].startswith("text/csv")
    rows = list(csv.reader(io.StringIO(
        resp.content.decode("utf-8-sig"), newline="")))
    assert rows[0] == ["index", "file", "line", "severity", "category",
                       "tool", "rule_id", "message", "fix"]
    assert len(rows) == 14  # header + 13 findings
    assert all(len(r) == 9 for r in rows)
    severities = {r[3] for r in rows[1:]}
    assert severities <= {"Critical", "High", "Medium", "Low"}
    assert sum(1 for r in rows[1:] if r[3] == "High") == 7
    assert any(r[1] == "main.py" and r[2] == "25" for r in rows[1:])


# Check that export markdown has all sections.
def test_export_markdown_has_all_sections(done_job):
    client, job_id = done_job
    resp = client.get(f"/api/scans/{job_id}/export",
                      params={"format": "markdown"})
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"].startswith("text/markdown")
    text = resp.text
    assert text.startswith("# CodeScope scan report")
    for section in ("## Summary", "## By severity", "## By category",
                    "## By tool", "## By rule", "## Findings"):
        assert section in text, section
    assert "Total findings: **13**" in text
    assert "main.py" in text
    assert "Possible division by zero" in text


# Called by test_exporter_pdf_is_valid, test_export_pdf_renders_with_real_numbers. Inputs: content.
# Returns str.
def _pdf_text(content: bytes) -> str:
    """Text of a ReportLab PDF: decode each content stream and join.

    ReportLab writes page streams as ASCII85 + Flate, so each stream
    is a85-decoded first and then zlib-inflated. A stream that decodes
    neither way is skipped, not fatal — the test only needs the text
    that is actually there.
    """
    import base64

    out = []
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", content,
                             re.S):
        raw = match.group(1).rstrip(b"\r\n")
        data = None
        for candidate in (raw,):
            try:
                data = zlib.decompress(candidate)
                break
            except zlib.error:
                pass
        if data is None:
            try:
                data = zlib.decompress(
                    base64.a85decode(raw, adobe=True))
            except Exception:
                continue
        out.append(data.decode("latin-1", errors="ignore"))
    return "\n".join(out)


# Check that export pdf renders with real numbers.
def test_export_pdf_renders_with_real_numbers(done_job):
    client, job_id = done_job
    resp = client.get(f"/api/scans/{job_id}/export",
                      params={"format": "pdf"})
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"] == "application/pdf"
    assert resp.content.startswith(b"%PDF-")
    assert resp.headers["content-disposition"].endswith('.pdf"')
    # At least 2 pages: summary + the findings table.
    assert len(re.findall(rb"/Type\s*/Page[^s]", resp.content)) >= 2
    text = _pdf_text(resp.content)
    assert "CodeScope scan report" in text
    assert "sample-python" in text
    assert "Possible division by zero" in text
    assert "main.py" in text


# Check that export default format is pdf.
def test_export_default_format_is_pdf(done_job):
    client, job_id = done_job
    resp = client.get(f"/api/scans/{job_id}/export")
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"] == "application/pdf"


# Check that export filtered set matches results.
def test_export_filtered_set_matches_results(done_job):
    client, job_id = done_job
    results = _results(done_job)
    resp = client.get(f"/api/scans/{job_id}/export",
                      params={"format": "json", "severity": "High",
                              "tool": "codescope"})
    assert resp.status_code == 200, resp.text
    doc = json.loads(resp.text)
    expected = [f for f in results["findings"]
                if f["severity"] == "High" and f["tool"] == "codescope"]
    assert len(doc["findings"]) == len(expected)
    assert doc["summary"]["total"] == len(expected)
    assert doc["filters_applied"] is not None
    assert "High" in doc["filters_applied"]
    assert "codescope" in doc["filters_applied"]
    assert resp.headers["content-disposition"].endswith(
        '-filtered.json"')
    # The CSV of the same filter carries the note in its filename.
    csv_resp = client.get(f"/api/scans/{job_id}/export",
                          params={"format": "csv", "severity": "High"})
    assert csv_resp.headers["content-disposition"].endswith(
        '-filtered.csv"')
    rows = list(csv.reader(io.StringIO(
        csv_resp.content.decode("utf-8-sig"), newline="")))
    assert len(rows) == 1 + results["by_severity"]["High"]


# ------------------------------------------------------------------ errors

# Check that export unknown format.
def test_export_unknown_format(done_job):
    client, job_id = done_job
    body = _assert_structured_error(
        client.get(f"/api/scans/{job_id}/export",
                   params={"format": "docx"}), 400)
    assert body["error"] == "invalid_format"


# Check that export bad severity filter.
def test_export_bad_severity_filter(done_job):
    client, job_id = done_job
    body = _assert_structured_error(
        client.get(f"/api/scans/{job_id}/export",
                   params={"format": "json", "severity": "Banana"}), 400)
    assert body["error"] == "invalid_filter"


# Check that export unknown job.
def test_export_unknown_job(client):
    body = _assert_structured_error(
        client.get("/api/scans/does-not-exist/export",
                   params={"format": "json"}), 404)
    assert body["error"] == "job_not_found"


# Exercise the route through the in-process API client.
def test_export_unfinished_job(client):
    """A scan that has only just been queued has no results to export."""
    resp = client.post("/api/scans/sample",
                       json={"sample": "sample-python"})
    assert resp.status_code == 202, resp.text
    job_id = resp.json()["job_id"]
    body = _assert_structured_error(
        client.get(f"/api/scans/{job_id}/export",
                   params={"format": "json"}), 409)
    assert body["error"] == "job_not_finished"


# ------------------------------------------------------- exporter, no scan

_FAKE_RESULTS = {
    "job_id": "job-1", "scan_id": 7, "source": "https://github.com/o/r",
    "source_type": "github", "mode": "quick", "full_audit": False,
    "skipped_checks": [{"check": "semgrep"}],
    "files_scanned": 2, "files_total": 3, "duration_seconds": 4.2,
    "warnings": [],
    "findings": [
        {"index": 0, "tool": "ruff", "rule_id": "F401",
         "category": "warning", "severity": "Medium", "file": "a.py",
         "line": 3, "col": 0, "message": "Unused import | os",
         "fix": "Remove it.", "safe_fix": True, "status": "open"},
        {"index": 1, "tool": "codescope", "rule_id": "R1",
         "category": "error", "severity": "Critical", "file": "b.py",
         "line": 9, "col": 0, "message": "Undefined function 'go'",
         "fix": "", "safe_fix": False, "status": "open"},
    ],
}


# Check that exporter filename is safe and meaningful.
def test_exporter_filename_is_safe_and_meaningful():
    name = exporter.export_filename(_FAKE_RESULTS, "pdf")
    assert name == "codescope-r-7.pdf"
    assert exporter.export_filename(_FAKE_RESULTS, "json",
                                    filtered=True).endswith(
        "-filtered.json")


# Check that exporter unknown format raises.
def test_exporter_unknown_format_raises():
    with pytest.raises(ValueError, match="Unknown export format"):
        exporter.build_export(_FAKE_RESULTS, "docx")


# Check that exporter CSV quoting and bom.
def test_exporter_csv_quoting_and_bom():
    content, media, _ = exporter.build_export(_FAKE_RESULTS, "csv")
    assert media.startswith("text/csv")
    assert content.startswith(b"\xef\xbb\xbf")  # UTF-8 BOM for Excel
    rows = list(csv.reader(io.StringIO(
        content.decode("utf-8-sig"), newline="")))
    assert rows[0][0] == "index"
    assert rows[1][7] == "Unused import | os"  # pipe survives CSV
    assert len(rows) == 3


# Check that exporter markdown escapes pipes.
def test_exporter_markdown_escapes_pipes():
    content, _, _ = exporter.build_export(_FAKE_RESULTS, "markdown")
    text = content.decode("utf-8")
    assert "Unused import \\| os" in text
    assert "This was a Quick scan, not a complete audit." in text


# Check that exporter pdf is valid.
def test_exporter_pdf_is_valid():
    content, media, _ = exporter.build_export(_FAKE_RESULTS, "pdf")
    assert media == "application/pdf"
    assert content.startswith(b"%PDF-")
    assert len(re.findall(rb"/Type\s*/Page[^s]", content)) >= 1
    assert "CodeScope scan report" in _pdf_text(content)


# Check that exporter filters mirror the results screen.
def test_exporter_filters_mirror_the_results_screen():
    # Severity parsing is case-insensitive; apply_filters takes the
    # canonical names it returns, exactly like the endpoint does.
    kept = exporter.apply_filters(
        _FAKE_RESULTS["findings"],
        severity=exporter.parse_severity_filter("medium"))
    assert [f["rule_id"] for f in kept] == ["F401"]
    # Search matches file + message, case-insensitively.
    kept = exporter.apply_filters(_FAKE_RESULTS["findings"],
                                  search="undefined FUNCTION")
    assert [f["rule_id"] for f in kept] == ["R1"]
    kept = exporter.apply_filters(_FAKE_RESULTS["findings"],
                                  tool="ruff", rule="F401")
    assert len(kept) == 1
    with pytest.raises(ValueError, match="Unknown severity"):
        exporter.parse_severity_filter("banana")
