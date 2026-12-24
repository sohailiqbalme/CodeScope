# Contract tests for the machine-readable CLI subcommands used by the VS Code extension and CI.
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest


def _run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "codescope", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=str(cwd) if cwd else None,
        timeout=120,
    )


def test_doctor_contract_json():
    proc = _run_cli("doctor", "--format", "json")
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(proc.stdout)
    assert doc["contract_version"] == "1.0"
    assert "python" in doc and isinstance(doc["python"]["ok"], bool)
    assert "engine" in doc and doc["engine"]["ok"] is True
    assert "tools" in doc and len(doc["tools"]) == 8
    keys = {t["key"] for t in doc["tools"]}
    assert {"semgrep", "trivy", "gitleaks", "ruff", "biome", "lizard", "jscpd", "osv"} == keys
    for tool in doc["tools"]:
        assert {"present", "runnable", "version", "install", "required_for_quick"} <= set(tool)
        assert {"windows", "macos", "linux"} <= set(tool["install"])
    assert "summary" in doc and isinstance(doc["summary"]["quick_ready"], bool)


def test_scan_path_quick_contract_and_progress(tmp_path: Path):
    ws = tmp_path / "proj"
    ws.mkdir()
    (ws / "app.py").write_text(
        "import os\n\ndef greet(name):\n    return f'hi {name}'\n\ngreet('a')\n",
        encoding="utf-8",
    )
    (ws / "ignored_dir").mkdir()
    (ws / "ignored_dir" / "skip.py").write_text("import sys\n", encoding="utf-8")
    db = tmp_path / "scan.db"

    proc = _run_cli(
        "scan-path", str(ws),
        "--format", "json",
        "--mode", "quick",
        "--progress", "jsonl",
        "--db", str(db),
        "--exclude", "ignored_dir",
    )
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(proc.stdout)
    assert doc["contract_version"] == "1.0"
    assert doc["mode"] == "quick"
    assert doc["full_audit"] is False
    assert doc["skipped_checks"], "Quick mode must report skipped checks"
    assert doc["files_scanned"] >= 1
    assert "summary" in doc and "by_severity" in doc["summary"]
    assert all(s in doc["summary"]["by_severity"] for s in ("Critical", "High", "Medium", "Low"))
    assert all("ignored_dir" not in f["file"] for f in doc["findings"])
    for f in doc["findings"]:
        assert "\\" not in f["file"]
        assert {"index", "tool", "rule_id", "category", "severity", "file", "line", "col", "message", "fix", "safe_fix", "status"} <= set(f)

    # Progress events streamed to stderr as valid JSONL.
    events = [json.loads(line) for line in proc.stderr.splitlines() if line.strip().startswith("{")]
    assert any(e.get("type") == "codescope_progress" and e.get("event") == "stage" for e in events)


def test_scan_path_missing_directory_returns_structured_error(tmp_path: Path):
    missing = tmp_path / "does-not-exist"
    proc = _run_cli("scan-path", str(missing), "--format", "json")
    assert proc.returncode == 2
    err = json.loads(proc.stdout)
    assert err["error"] == "path_not_found"
    assert "detail" in err and "what_to_do" in err


def test_fix_propose_apply_verify_safe_and_refuse_unsafe(tmp_path: Path):
    ws = tmp_path / "fixproj"
    ws.mkdir()
    target = ws / "mod.py"
    target.write_text("import os\n\ndef add(a, b):\n    return a + b\n\nadd(1, 2)\n", encoding="utf-8")
    db = tmp_path / "fix.db"

    scan_proc = _run_cli("scan-path", str(ws), "--format", "json", "--mode", "quick", "--db", str(db))
    assert scan_proc.returncode == 0, scan_proc.stderr
    scan_doc = json.loads(scan_proc.stdout)
    scan_id = scan_doc["scan_id"]

    ruff_safe = [
        f for f in scan_doc["findings"]
        if f["tool"] == "ruff" and f["rule_id"] == "F401" and f["safe_fix"] is True
    ]
    if not ruff_safe:
        pytest.skip("ruff not available or did not report safe_fix F401")
    idx = ruff_safe[0]["index"]

    # Propose MUST NOT modify the workspace file.
    before = target.read_text(encoding="utf-8")
    prop = _run_cli("fix", "propose", "--scan", str(scan_id), "--finding", str(idx),
                    "--db", str(db), "--work-dir", str(ws), "--format", "json")
    assert prop.returncode == 0, prop.stderr
    prop_doc = json.loads(prop.stdout)
    assert prop_doc["safe_fix"] is True
    assert "import os" in prop_doc["diff"]
    assert target.read_text(encoding="utf-8") == before

    # Apply modifies the file.
    app = _run_cli("fix", "apply", "--scan", str(scan_id), "--finding", str(idx),
                   "--db", str(db), "--work-dir", str(ws), "--format", "json")
    assert app.returncode == 0, app.stderr
    app_doc = json.loads(app.stdout)
    assert app_doc["applied"] is True
    assert "import os" not in target.read_text(encoding="utf-8")

    # Verify confirms resolved.
    ver = _run_cli("fix", "verify", "--scan", str(scan_id), "--finding", str(idx),
                   "--db", str(db), "--work-dir", str(ws), "--mode", "quick", "--format", "json")
    assert ver.returncode == 0, ver.stderr
    ver_doc = json.loads(ver.stdout)
    assert ver_doc["verdict"] == "resolved"

    # Unsafe finding MUST be refused on apply.
    unsafe = [f for f in scan_doc["findings"] if not f["safe_fix"]]
    if unsafe:
        u_idx = unsafe[0]["index"]
        u_app = _run_cli("fix", "apply", "--scan", str(scan_id), "--finding", str(u_idx),
                         "--db", str(db), "--work-dir", str(ws), "--format", "json")
        assert u_app.returncode == 1
        u_doc = json.loads(u_app.stdout)
        assert u_doc["applied"] is False
        assert u_doc["error"] == "unsafe_fix"


def test_ast_contract_redacts_secrets_and_reports_syntax_error(tmp_path: Path):
    ws = tmp_path / "astproj"
    ws.mkdir()
    secret = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
    (ws / "cfg.py").write_text(
        f'password = "my-secret-pw"\ntoken = "{secret}"\nlabel = "hello"\n',
        encoding="utf-8",
    )
    proc = _run_cli("ast", str(ws), "cfg.py", "--format", "json")
    assert proc.returncode == 0, proc.stderr
    assert "my-secret-pw" not in proc.stdout
    assert secret not in proc.stdout
    doc = json.loads(proc.stdout)
    assert doc["has_error"] is False
    assert doc["language"] == "python"
    assert doc["max_depth"] > 0
    assert doc["tree"]["type"] == "Module"
    assert "[REDACTED]" in proc.stdout

    # JS AST with syntax error / normal parse
    (ws / "bad.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
    bproc = _run_cli("ast", str(ws), "bad.py", "--format", "json")
    assert bproc.returncode == 0, bproc.stderr
    bdoc = json.loads(bproc.stdout)
    assert bdoc["has_error"] is True
    assert "SyntaxError" in bdoc["error"]

    # Path traversal refused
    tproc = _run_cli("ast", str(ws), "../secret.py", "--format", "json")
    assert tproc.returncode == 2
    assert json.loads(tproc.stdout)["error"] == "file_not_found"


def test_semantic_and_export_contracts(tmp_path: Path):
    ws = tmp_path / "semproj"
    ws.mkdir()
    (ws / "helper.py").write_text("def helper():\n    return 42\n", encoding="utf-8")
    (ws / "main.py").write_text("from helper import helper\n\ndef run():\n    return helper()\n\nrun()\n", encoding="utf-8")
    db = tmp_path / "sem.db"

    scan_proc = _run_cli("scan-path", str(ws), "--format", "json", "--mode", "quick", "--db", str(db))
    assert scan_proc.returncode == 0, scan_proc.stderr
    scan_id = json.loads(scan_proc.stdout)["scan_id"]

    sem_proc = _run_cli("semantic", str(ws), "--db", str(db), "--scan", str(scan_id), "--format", "json")
    assert sem_proc.returncode == 0, sem_proc.stderr
    sem_doc = json.loads(sem_proc.stdout)
    assert sem_doc["counts"]["modules"] == 2
    assert sem_doc["counts"]["functions"] >= 2
    assert any(e["kind"] == "imports" for e in sem_doc["edges"])

    # Propose also checks JSON/CSV/Markdown/PDF export contract
    for fmt in ("json", "csv", "markdown", "pdf"):
        out = tmp_path / f"report.{fmt if fmt != 'markdown' else 'md'}"
        exp = _run_cli("export", "--scan", str(scan_id), "--db", str(db),
                       "--format", fmt, "--output", str(out))
        if fmt == "pdf" and exp.returncode == 1 and "reportlab" in exp.stdout.lower():
            continue
        assert exp.returncode == 0, exp.stderr + exp.stdout
        edoc = json.loads(exp.stdout)
        assert edoc["ok"] is True
        assert out.is_file() and out.stat().st_size > 0
