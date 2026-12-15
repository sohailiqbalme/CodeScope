# Pytest regression coverage for cache, normalizer, store, tools. Fixtures supply the inputs. Tests
# return no value and report mismatches through assertions.
"""Phase 7 tool-optimisation tests (2026-12-02).

Each test proves the optimisation keeps the findings: the cached /
per-file path returns the same finding keys as the whole-project run
it replaces. A faster run that silently drops rules would pass a
timing test and fail these.
"""
import sys
import time
from pathlib import Path

import pytest

from codescope import cache as cache_mod
from codescope import store, tools
from codescope.normalizer import normalize as _normalize

BAD_PY = (
    "import subprocess, os\n"
    "password = \"hunter2-secret\"\n"
    "eval(\"1+1\")\n"
    "subprocess.call(\"ls \" + os.environ.get(\"X\", \"\"), shell=True)\n"
    "import pickle\n"
    "pickle.loads(b\"x\")\n"
)

PRIVATE_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA7Vv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Q\n"
    "v8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8Qv8\n"
    "-----END RSA PRIVATE KEY-----\n"
)


# Called by test_osv_result_cached_on_second_run, test_lizard_cached_matches_whole_run. Inputs:
# findings. Returns set.
def _keys(findings) -> set:
    """Finding identity: file + rule + line + message (dicts or objects)."""
    out = set()
    for f in findings:
        if isinstance(f, dict):
            out.add((f["file"], f["rule_id"], f["line"], f["message"]))
        else:
            out.add((f.file, f.rule_id, f.line, f.message))
    return out


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by test_ruff_uses_persistent_cache_dir, test_osv_result_cached_on_second_run. Inputs:
# tmp_path, files. Returns Path. Writes files.
def _project(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "proj"
    root.mkdir()
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


# Called by test_osv_result_cached_on_second_run, test_lizard_cached_matches_whole_run. Inputs:
# tmp_path, root. Returns tuple.
def _cache_and_fps(tmp_path: Path, root: Path):
    """A Cache on a tmp DB + the project's fingerprint map."""
    db = tmp_path / "cache.db"
    conn = store.init_db(db)
    cache = cache_mod.Cache(conn)
    fps = cache_mod.fingerprint_project(root)
    return cache, fps


# Called by test_trivy_db_update_command, test_ruff_uses_persistent_cache_dir. Inputs: binary.
# Returns None.
def _need(binary: str) -> None:
    if tools._resolve_binary(binary) is None:
        pytest.skip(f"{binary} not installed")


# ---------------------------------------------------------------- semgrep

# Run the case in a disposable directory to isolate filesystem state.
def test_semgrep_cached_matches_whole_run(tmp_path):
    """Per-file cached Semgrep == whole-project Semgrep on a project
    with real findings (subprocess shell, eval, pickle, password)."""
    _need("semgrep")
    root = _project(tmp_path, {"bad.py": BAD_PY})
    cache, fps = _cache_and_fps(tmp_path, root)
    handle = tools.ToolRunHandle()

    whole = tools._run_semgrep(root, 300, handle)
    assert not whole.get("skipped_reason"), whole
    whole_keys = _keys(_normalize("semgrep", whole["stdout"], root))
    assert whole_keys, "fixture produced no semgrep findings"
    # The local snapshot must not leak its path into check ids.
    assert not any(k[1].startswith("tmp.") for k in whole_keys), whole_keys

    # Fresh per-file run (nothing cached yet) + fully cached run.
    fresh = tools._run_semgrep(root, 300, handle, cache=cache,
                               project_id="sg-test",
                               project_fps=fps,
                               versions_fp=cache.versions_fp)
    assert not fresh.get("skipped_reason"), fresh
    assert fresh.get("cached") is False
    assert _keys(fresh["findings"]) == whole_keys

    cached = tools._run_semgrep(root, 300, handle, cache=cache,
                                project_id="sg-test",
                                project_fps=fps,
                                versions_fp=cache.versions_fp)
    assert cached.get("cached") is True
    assert cached.get("cached_findings") == len(whole_keys)
    assert _keys(cached["findings"]) == whole_keys


# Run the case in a disposable directory to isolate filesystem state.
def test_semgrep_ruleset_snapshot_is_pinned_json(tmp_path):
    """The snapshot is a local JSON file with real rules, reused
    across runs (no per-scan download from semgrep.dev)."""
    _need("semgrep")
    path, warning = tools.ensure_semgrep_ruleset()
    assert warning is None, warning
    assert path is not None and Path(path).is_file()
    import json

    data = json.loads(Path(path).read_text(encoding="utf-8"))
    assert data.get("rules"), "snapshot has no rules"
    fingerprint = tools.semgrep_ruleset_fingerprint()
    assert fingerprint and len(fingerprint) == 64
    # Second call reuses the file (no re-download).
    path2, _ = tools.ensure_semgrep_ruleset()
    assert path2 == path


# ------------------------------------------------------------------ trivy

# Run the case in a disposable directory to isolate filesystem state.
def test_trivy_skips_db_update_when_db_exists(tmp_path):
    """With a vulnerability DB present, the scan does NOT update it
    (that is the separate `trivy-db-update` command's job) — the
    command line carries --skip-db-update and the DB age is reported."""
    _need("trivy")
    root = _project(tmp_path, {"app.py": "x = 1\n"})
    result = tools._run_trivy(root, 300, tools.ToolRunHandle())
    assert not result.get("skipped_reason"), result
    assert "--skip-db-update" in (result.get("command") or ""), result
    db = result.get("trivy_db")
    assert isinstance(db, dict) and db.get("updated_at"), result


# Run the case in a disposable directory to isolate filesystem state.
def test_trivy_db_update_command(tmp_path):
    """`codescope trivy-db-update` refreshes the DB (or reports the
    failure plainly instead of failing silently). The update must
    actually succeed with Trivy installed — the old `trivy db
    update` invocation does not exist in 0.76.2 and failed."""
    _need("trivy")
    result = tools.trivy_db_update()
    assert isinstance(result, dict) and "ok" in result
    assert result["ok"] is True, result
    info = tools.trivy_db_info()
    assert info is not None and info.get("updated_at")


# -------------------------------------------------------------------- osv

# Run the case in a disposable directory to isolate filesystem state.
def test_osv_result_cached_on_second_run(tmp_path):
    """A second OSV run on unchanged manifests reuses the first
    run's result (TTL cache) instead of hitting the network again:
    same findings, an order of magnitude faster."""
    _need("osv")
    root = _project(tmp_path, {
        "requirements.txt": "urllib3==2.4.0\n",
        "app.py": "import urllib3\n",
    })
    cache, fps = _cache_and_fps(tmp_path, root)
    manifest_fp = tools.osv_manifest_fingerprint(fps)
    assert manifest_fp, "manifest fingerprint is empty"
    handle = tools.ToolRunHandle()

    started = time.monotonic()
    first = tools._run_osv(root, 300, handle, cache=cache,
                           project_id="osv-test", manifest_fp=manifest_fp,
                           versions_fp=cache.versions_fp)
    first_elapsed = time.monotonic() - started
    assert not first.get("skipped_reason"), first
    assert first.get("cached") is not True

    started = time.monotonic()
    second = tools._run_osv(root, 300, handle, cache=cache,
                            project_id="osv-test", manifest_fp=manifest_fp,
                            versions_fp=cache.versions_fp)
    second_elapsed = time.monotonic() - started
    assert second.get("cached") is True, second
    assert _keys(_normalize("osv", second["stdout"], root)) == \
        _keys(_normalize("osv", first["stdout"], root))
    assert second_elapsed < max(5.0, first_elapsed / 4), (
        f"cached OSV run took {second_elapsed:.1f}s"
        f" vs live {first_elapsed:.1f}s — not a cache hit")


# ------------------------------------------------------------------- ruff

# Run the case in a disposable directory to isolate filesystem state.
def test_ruff_uses_persistent_cache_dir(tmp_path):
    """Ruff runs with a persistent per-project --cache-dir (not
    --no-cache), so its own content-addressed cache survives."""
    _need("ruff")
    root = _project(tmp_path, {"main.py": "import os\nx = 1\n"})
    result = tools._run_ruff(root, 300, tools.ToolRunHandle(),
                            project_id="ruff-test")
    assert not result.get("skipped_reason"), result
    assert "--cache-dir" in (result.get("command") or ""), result
    cache_dir = Path.home() / ".cache" / "codescope" / "ruff" / "ruff-test"
    assert cache_dir.is_dir(), "ruff cache dir was not created"
    assert _normalize("ruff", result["stdout"], root), \
        "expected an F401 finding from ruff"


# ----------------------------------------------------------------- lizard

# Run the case in a disposable directory to isolate filesystem state.
def test_lizard_cached_matches_whole_run(tmp_path):
    """Per-file cached Lizard == whole-project Lizard."""
    _need("lizard")
    # 20 branches: CCN 21, above Lizard's reporting threshold.
    lines = ["def f(a):"]
    for i in range(20):
        lines.append(f"    if a == {i}:")
        lines.append(f"        return {i}")
    lines.append("    return -1")
    complex_fn = "\n".join(lines) + "\n"
    root = _project(tmp_path, {"complex.py": complex_fn})
    cache, fps = _cache_and_fps(tmp_path, root)
    handle = tools.ToolRunHandle()
    # rule_files are relative to the project root, as the scanner
    # passes them (absolute paths would miss the fingerprint map
    # and never store cache entries).
    rule_files = [Path("complex.py")]

    whole = tools._run_lizard(root, 300, handle, rule_files=rule_files)
    assert not whole.get("skipped_reason"), whole
    whole_keys = _keys(_normalize("lizard", whole["stdout"], root))
    assert whole_keys, "fixture produced no lizard findings"

    cached = tools._run_lizard(root, 300, handle, cache=cache,
                               project_id="lizard-test",
                               rule_files=rule_files, project_fps=fps,
                               versions_fp=cache.versions_fp)
    assert not cached.get("skipped_reason"), cached
    assert _keys(cached["findings"]) == whole_keys

    again = tools._run_lizard(root, 300, handle, cache=cache,
                              project_id="lizard-test",
                              rule_files=rule_files, project_fps=fps,
                              versions_fp=cache.versions_fp)
    assert again.get("cached") is True
    assert _keys(again["findings"]) == whole_keys


# --------------------------------------------------------------- gitleaks

# Run the case in a disposable directory to isolate filesystem state.
def test_gitleaks_cached_matches_whole_run(tmp_path):
    """Per-file cached Gitleaks == whole-project Gitleaks on a file
    with a fake private key (a real finding, not a 0 == 0 check)."""
    _need("gitleaks")
    root = _project(tmp_path, {"key.pem": PRIVATE_KEY,
                               "app.py": "x = 1\n"})
    cache, fps = _cache_and_fps(tmp_path, root)
    handle = tools.ToolRunHandle()

    whole = tools._run_gitleaks_cached(root, 300, handle)
    assert not whole.get("skipped_reason"), whole
    whole_keys = _keys(_normalize("gitleaks", whole["stdout"], root))
    assert whole_keys, "fixture produced no gitleaks findings"

    cached = tools._run_gitleaks_cached(
        root, 300, handle, cache=cache, project_id="gitleaks-test",
        project_fps=fps, versions_fp=cache.versions_fp)
    assert not cached.get("skipped_reason"), cached
    assert _keys(cached["findings"]) == whole_keys

    again = tools._run_gitleaks_cached(
        root, 300, handle, cache=cache, project_id="gitleaks-test",
        project_fps=fps, versions_fp=cache.versions_fp)
    assert again.get("cached") is True
    assert _keys(again["findings"]) == whole_keys


# ------------------------------------------------------------ tool timeout

# Run the case in a disposable directory to isolate filesystem state.
def test_tool_timeout_returns_instead_of_hanging(tmp_path):
    """A tool that runs past its timeout returns a skipped result
    naming the timeout (the scanner turns it into a warning) —
    it never hangs the scan."""
    started = time.monotonic()
    result = tools._run_one(sys.executable, ["-c", "import time; time.sleep(30)"], tmp_path, timeout=1,
                            handle=tools.ToolRunHandle())
    elapsed = time.monotonic() - started
    assert elapsed < 10, f"timeout did not bite: {elapsed:.1f}s"
    assert (result.get("skipped_reason") or "").startswith("timeout"), result


# ------------------------------------------------- cache failures must not
# drop findings (bench-v4, 2026-12-02: "database is locked" under
# two-track contention lost a whole tool's findings twice)

# Translate the exception into the API error shape consumed by ErrorPanel.
# Called by local test harness. Inputs: args, kwargs. Returns None. Raises OperationalError.
def _locked_db_error(*args, **kwargs):
    import sqlite3
    raise sqlite3.OperationalError("database is locked")


# Run the case in a disposable directory to isolate filesystem state.
def test_osv_lookup_failure_falls_back_to_live_run(tmp_path, monkeypatch):
    """An OSV result-cache lookup that raises (locked DB) is a miss,
    not a lost scan: the live run still happens, and a failing
    store does not discard its output."""
    _need("osv")
    root = _project(tmp_path, {"requirements.txt": "urllib3==2.4.0\n"})
    cache, fps = _cache_and_fps(tmp_path, root)
    monkeypatch.setattr(cache, "tool_result_lookup", _locked_db_error)
    monkeypatch.setattr(cache, "tool_result_store", _locked_db_error)
    canned = ('{"results": [{"packages": [{"package": {"name": '
              '"urllib3", "version": "2.4.0", "ecosystem": "PyPI"}, '
              '"vulnerabilities": [{"id": "GHSA-1", "summary": "x"}]}]}]}')

    # Called by local test harness. Inputs: binary, args, cwd, timeout, handle. Returns mapping.
    def _fake_run_one(binary, args, cwd, timeout, handle=None):
        return {"ok": True, "returncode": 0, "stdout": canned,
                "stderr": "", "elapsed": 1.0, "skipped_reason": None,
                "command": None}

    monkeypatch.setattr(tools, "_run_one", _fake_run_one)
    result = tools._run_osv(root, 300, tools.ToolRunHandle(), cache=cache,
                            project_id="osv-test", manifest_fp="fp",
                            versions_fp=cache.versions_fp)
    assert result.get("ok") is True, result
    assert result.get("stdout") == canned, result
    assert not result.get("skipped_reason"), result


# Run the case in a disposable directory to isolate filesystem state.
def test_semgrep_store_failure_keeps_findings(tmp_path, monkeypatch):
    """A Semgrep run whose file-cache store raises (locked DB) still
    returns its findings: the cache is an optimisation, and losing
    computed findings to a cache write is never acceptable."""
    _need("semgrep")
    root = _project(tmp_path, {"bad.py": BAD_PY})
    cache, fps = _cache_and_fps(tmp_path, root)
    monkeypatch.setattr(cache, "tool_file_store", _locked_db_error)
    monkeypatch.setattr(cache, "flush", _locked_db_error)
    result = tools._run_semgrep(root, 300, tools.ToolRunHandle(),
                                cache=cache, project_id="sg-test",
                                project_fps=fps,
                                versions_fp=cache.versions_fp)
    assert result.get("ok") is True, result
    assert not result.get("skipped_reason"), result
    keys = _keys(result.get("findings") or [])
    assert any("subprocess" in k[1] for k in keys), keys
