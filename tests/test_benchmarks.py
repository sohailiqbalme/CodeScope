# Pytest regression coverage for cache, config, future, rules, scanner, tools. Fixtures supply the
# inputs. Tests return no value and report mismatches through assertions.
"""Phase 16 benchmarks + accuracy regression tests (2026-12-02).

These pin the ground-truth invariant the benchmark programme measures:
an incremental scan must return exactly the findings a clean full scan
of the same (mutated) project returns, under identical config, tool
versions, rulesets and registry data. The live benchmarks in
``~/workspace/repro/bench-v6.py`` can only show this modulo live-registry
drift (a PyPI/npm lookup that times out in one run and succeeds in the
next changes the F1 findings); these tests remove the drift by mocking
the registry lookups, so any mismatch here is a real cache bug.

Also pinned: a tool-version change and a ruleset change both invalidate
the per-file cache (full re-analysis, zero reuse); an offline registry
degrades gracefully (scan completes, incomplete checks warned, own-rule
findings intact); a no-change rescan reuses everything.
"""
import hashlib
import json
from pathlib import Path

import pytest

from codescope import cache as cache_mod
from codescope import config as config_mod
from codescope import future, rules as rules_mod
from codescope import scanner, tools as tools_mod

FIXTURE = {
    "main.py": (
        "from helper import greet\n"
        "from unused import something\n\n\n"
        "def run():\n"
        "    return greet('world')\n"
    ),
    "helper.py": (
        "def greet(name):\n"
        "    return 'hi ' + name\n"
        "\n\n"
        "def orphan_fn():\n"
        "    return 'never called or imported anywhere'\n"
    ),
    "unused.py": (
        "def something():\n"
        "    return 42\n"
    ),
    "requirements.txt": "requests==2.31.0\n",
}


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by test_ruleset_change_invalidates_cache, test_no_change_rescan_reuses_everything. Inputs:
# tmp_path. Returns Path. Writes files.
def _fixture(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    root.mkdir()
    for name, text in FIXTURE.items():
        (root / name).write_text(text, encoding="utf-8")
    return root


# Called by pytest fixture injection. Inputs: monkeypatch. Returns None. Changes test state.
@pytest.fixture()
def _mock_registry(monkeypatch):
    """Deterministic registry answers: no live network, no drift."""
    monkeypatch.setattr(
        future, "pypi_info",
        lambda name: {"latest": "2.32.0", "yanked": False,
                      "last_release": "2024-01-01T00:00:00Z"})
    monkeypatch.setattr(
        future, "npm_info",
        lambda name: {"latest": "1.0.0", "deprecated": None,
                      "version": "1.0.0", "time": {}})


# Select stable identity fields for comparisons independent of result order.
# Called by test_no_change_rescan_reuses_everything,
# test_incremental_matches_full_scan_after_rename. Inputs: result. Returns set.
def _keys(result) -> set:
    return {
        (f.tool, f.rule_id, f.file, int(f.line),
         hashlib.sha256(f.message.encode("utf-8")).hexdigest())
        for f in result["findings"]
    }


# Collect analysis results for the fixture so assertions can compare locations and rule decisions.
# Called by test_ruleset_change_invalidates_cache, test_no_change_rescan_reuses_everything. Inputs:
# root, db, kwargs. Returns scan result.
def _scan(root: Path, db: Path, **kwargs):
    return scanner.scan(str(root), db_path=str(db), **kwargs)


# Run the case in a disposable directory to isolate filesystem state.
def test_incremental_matches_full_scan_after_one_file_change(
        tmp_path, _mock_registry):
    """1-file change: incremental findings == clean full scan, exactly."""
    root = _fixture(tmp_path)
    db = tmp_path / "scan.db"
    truth_db = tmp_path / "truth.db"
    _scan(root, db)
    (root / "helper.py").write_text(
        (root / "helper.py").read_text(encoding="utf-8")
        + "# touched\n", encoding="utf-8")
    incr = _scan(root, db)
    assert incr["cache"]["analyzed"] == 1
    assert incr["cache"]["reused"] == 3
    truth = _scan(root, truth_db, use_cache=False)
    assert _keys(incr) == _keys(truth), (
        f"incremental {len(_keys(incr))} vs truth {len(_keys(truth))}")


# Run the case in a disposable directory to isolate filesystem state.
def test_incremental_matches_full_scan_after_rename(
        tmp_path, _mock_registry):
    """Renamed file (same content): findings identical to a full scan."""
    root = _fixture(tmp_path)
    db = tmp_path / "scan.db"
    truth_db = tmp_path / "truth.db"
    _scan(root, db)
    (root / "unused.py").rename(root / "unused_renamed.py")
    incr = _scan(root, db)
    truth = _scan(root, truth_db, use_cache=False)
    assert _keys(incr) == _keys(truth)


# Run the case in a disposable directory to isolate filesystem state.
def test_incremental_matches_full_scan_after_delete(
        tmp_path, _mock_registry):
    """Deleted file: findings identical to a full scan."""
    root = _fixture(tmp_path)
    db = tmp_path / "scan.db"
    truth_db = tmp_path / "truth.db"
    _scan(root, db)
    (root / "unused.py").unlink()
    incr = _scan(root, db)
    truth = _scan(root, truth_db, use_cache=False)
    assert _keys(incr) == _keys(truth)


# Run the case in a disposable directory to isolate filesystem state.
def test_no_change_rescan_reuses_everything(tmp_path, _mock_registry):
    """No changes: warm scan reuses all files and all findings."""
    root = _fixture(tmp_path)
    db = tmp_path / "scan.db"
    first = _scan(root, db)
    second = _scan(root, db)
    assert second["cache"]["analyzed"] == 0
    assert second["cache"]["reused"] == 4
    assert _keys(first) == _keys(second)


# Run the case in a disposable directory to isolate filesystem state.
def test_tool_version_change_invalidates_cache(tmp_path, _mock_registry,
                                              monkeypatch):
    """A tool-version bump (simulated) forces full re-analysis."""
    root = _fixture(tmp_path)
    db = tmp_path / "scan.db"
    _scan(root, db)
    patched = dict(config_mod.TOOL_VERSIONS)
    patched["semgrep"] = "9.9.9-simulated"
    monkeypatch.setattr(config_mod, "TOOL_VERSIONS", patched)
    monkeypatch.setattr(cache_mod, "TOOL_VERSIONS", patched)
    monkeypatch.setattr(tools_mod, "TOOL_VERSIONS", patched)
    rescan = _scan(root, db)
    assert rescan["cache"]["analyzed"] == 4
    assert rescan["cache"]["reused"] == 0


# Run the case in a disposable directory to isolate filesystem state.
def test_ruleset_change_invalidates_cache(tmp_path, _mock_registry,
                                         monkeypatch):
    """A banned-function addition (simulated ruleset edit) forces
    full re-analysis — and the new rule fires where it applies."""
    root = _fixture(tmp_path)
    db = tmp_path / "scan.db"
    _scan(root, db)
    (root / "main.py").write_text(
        (root / "main.py").read_text(encoding="utf-8")
        + "\n\ndef legacy():\n    return __bench_fake_banned_fn__()\n",
        encoding="utf-8")
    banned = dict(config_mod.BANNED_FUNCTIONS)
    banned["__bench_fake_banned_fn__"] = "__bench_fake_banned_fn_v2__"
    monkeypatch.setattr(config_mod, "BANNED_FUNCTIONS", banned)
    monkeypatch.setattr(cache_mod, "BANNED_FUNCTIONS", banned)
    monkeypatch.setattr(rules_mod, "BANNED_FUNCTIONS", banned)
    rescan = _scan(root, db)
    assert rescan["cache"]["analyzed"] == 4
    assert rescan["cache"]["reused"] == 0
    # The new banned function is called in main.py: R6 must fire.
    assert [f for f in rescan["findings"]
            if f.rule_id == "R6" and f.file == "main.py"], (
        "new ruleset entry did not fire")


# Run the case in a disposable directory to isolate filesystem state.
def test_offline_registry_degrades_gracefully(tmp_path, monkeypatch):
    """No registry answers at all: the scan still completes, warns
    that the checks are incomplete, and keeps its own-rule findings."""
    root = _fixture(tmp_path)
    db = tmp_path / "scan.db"
    monkeypatch.setattr(future, "pypi_info", lambda name: None)
    monkeypatch.setattr(future, "npm_info", lambda name: None)
    result = _scan(root, db)
    assert result["findings"], "offline scan lost all findings"
    assert any("incomplete" in (w or "").lower()
               for w in result.get("warnings") or []), (
        f"no incomplete-checks warning: {result.get('warnings')}")
    # Own rules still fire offline (R5: orphan_fn() never called).
    assert [f for f in result["findings"] if f.rule_id == "R5"], (
        "own-rule findings lost when offline")
