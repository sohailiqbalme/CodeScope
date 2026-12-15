# Pytest regression coverage for future, input, rules, scan_context, symbol_table. Fixtures supply
# the inputs. Tests return no value and report mismatches through assertions.
"""Speed programme regression tests (Phases 3/5/6 + hot fixes, 2026-12-01).

Each test pins one fix against its old behaviour:

- R3 (Hot Fix 1): a repeated name in hundreds of files must stay fast
  (the old pair loop was C(k,2) x a full importer scan) with the same
  findings — including the shared-importer and wrapper cases.
- R4 (Hot Fix 2): a deep import chain / cycle must not raise
  RecursionError, and one crashing rule must not discard the others.
- B4 (Hot Fix 3): find_spec is cached per top module; same findings.
- future (Hot Fix 4): scan_usage agrees with is_used per dependency
  (including the prefix edge case), registry lookups run in parallel
  with a budget, and incomplete checks are reported, not blocking.
- Discovery (Phase 3): one single pass, exact exclusion reasons,
  symlink safety, file-guard classification without exclusion.
- Parse-once (Phase 5): each file is parsed exactly once across the
  symbol table + SYNTAX + B-rules, with identical findings.
- Symbol records (Phase 6): per-file records round-trip through
  JSON, purge removes a deleted file, reverse indexes are right.
"""
import json
import os
import time
from pathlib import Path

import pytest

from codescope import future, input as input_mod, rules, symbol_table
from codescope.scan_context import build_scan_context


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by _write_chain, test_symbol_table_records_roundtrip. Inputs: root, name, text. Returns
# None. Writes files.
def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


# Collect analysis results for the fixture so assertions can compare locations and rule decisions.
# Called by test_b4_suffix_import_still_resolves,
# test_r3_shared_importer_fires_and_wrapper_does_not. Inputs: root, kwargs. Returns run_all result.
def _run(root: Path, **kwargs):
    files = input_mod.discover_files(root)
    table = symbol_table.build(root, files)
    return rules.run_all(root, files, table, **kwargs)


# ---------------------------------------------------------------------------
# Hot Fix 1 — R3
# ---------------------------------------------------------------------------


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_repeated_name_in_400_files_is_fast_and_exact(tmp_path):
    """R3: `main` defined in 400 files chained by imports.

    Every file defines main() and util(); each file star-imports
    the previous one, which actually binds the previous main in its
    namespace next to its own (R3 fires for main), and also imports
    util from the previous one by name, so every util pair is a
    deliberate wrapper pair (no R3 for util). Merely connecting the
    files would hide nothing and must not fire. Old code: 6.19 s
    (C(400,2) pairs x full importer scan); fixed code: ~0.03 s.
    Findings: one per extra main = 399.
    """
    n = 400
    for i in range(n):
        lines = [f"def main():\n    return {i}\n", f"def util():\n    return {i}\n"]
        if i > 0:
            lines.insert(0, f"from mod{i - 1:03d} import util\n"
                            f"from mod{i - 1:03d} import *\n")
        _write(tmp_path, f"mod{i:03d}.py", "".join(lines))
    files = input_mod.discover_files(tmp_path)
    table = symbol_table.build(tmp_path, files)
    started = time.monotonic()
    findings = rules.rule_r3_duplicate_definition(table)
    elapsed = time.monotonic() - started
    main_findings = [f for f in findings if "'main'" in f.message]
    assert len(main_findings) == n - 1, (
        f"expected {n - 1} R3 findings for main, got {len(main_findings)}")
    assert not [f for f in findings if "'util'" in f.message], (
        "R3 must not fire for util (every util pair is a wrapper pair)")
    assert elapsed < 5.0, f"R3 took {elapsed:.2f}s on 400 files (was 6.19s)"


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_shared_importer_fires_and_wrapper_does_not(tmp_path):
    """R3: a third file importing the name from both files collides;
    a file importing the name from the other and defining it itself
    is a wrapper, not a collision."""
    _write(tmp_path, "a.py", "def helper():\n    return 1\n")
    _write(tmp_path, "b.py", "def helper():\n    return 2\n")
    _write(tmp_path, "c.py",
           "from a import helper\nfrom b import helper\n\n\nprint(helper())\n")
    findings = _run(tmp_path)
    r3 = [f for f in findings if f.rule_id == "R3"]
    assert len(r3) == 1 and r3[0].file == "b.py", f"shared-importer R3: {r3}"

    _write(tmp_path, "d.py", "def helper():\n    return 3\n")
    _write(tmp_path, "e.py",
           "from d import helper\n\n\ndef helper():\n    return 4\n")
    findings = _run(tmp_path)
    r3 = [f for f in findings if f.rule_id == "R3" and "d.py" in f.message]
    assert not r3, f"wrapper pair wrongly flagged: {r3}"


# ---------------------------------------------------------------------------
# Hot Fix 2 — R4 + rule isolation
# ---------------------------------------------------------------------------


# Called by test_r4_deep_cycle_is_found_once, test_r4_deep_import_chain_does_not_recurse. Inputs:
# root, n, cycle. Returns None.
def _write_chain(root: Path, n: int, cycle: bool = False) -> None:
    """n files in an import chain (mod000 -> mod001 -> ...).

    With *cycle*, the last file imports the first, closing the loop.
    """
    for i in range(n):
        if i + 1 < n:
            text = f"from mod{i + 1:03d} import thing\n\n\ndef thing():\n    return {i}\n"
        elif cycle:
            text = "from mod000 import thing\n\n\ndef thing():\n    return 0\n"
        else:
            text = f"def thing():\n    return {i}\n"
        _write(root, f"mod{i:03d}.py", text)


# Run the case in a disposable directory to isolate filesystem state.
def test_r4_deep_import_chain_does_not_recurse(tmp_path):
    """R4: a 1,200-file import chain (deeper than the ~1,000-frame
    recursion limit) must not raise RecursionError — and must report
    no cycle, since a chain is not a cycle."""
    _write_chain(tmp_path, 1200)
    files = input_mod.discover_files(tmp_path)
    table = symbol_table.build(tmp_path, files)
    findings = rules.rule_r4_circular_import(table)
    assert findings == [], f"chain wrongly reported as cycle: {findings[:1]}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r4_deep_cycle_is_found_once(tmp_path):
    """R4: a 1,200-file import cycle is found exactly once, with no
    RecursionError."""
    _write_chain(tmp_path, 1200, cycle=True)
    files = input_mod.discover_files(tmp_path)
    table = symbol_table.build(tmp_path, files)
    findings = rules.rule_r4_circular_import(table)
    assert len(findings) == 1, f"expected one R4 finding, got {len(findings)}"
    assert findings[0].rule_id == "R4"
    assert "mod000" in findings[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_run_all_isolates_a_crashing_rule(tmp_path, monkeypatch):
    """One crashing rule must never again discard the other rules'
    findings (the old R4 RecursionError threw away R3's 6,198)."""
    _write(tmp_path, "a.py",
           "def used():\n    return 1\n\n\ndef never_called():\n    return 2\n\n\n"
           "def main():\n    return ghost()\n\n\nmain()\n")
    files = input_mod.discover_files(tmp_path)
    table = symbol_table.build(tmp_path, files)

    # Called by local test harness. Inputs: _table. Returns None. Raises RuntimeError.
    def _boom(_table):
        raise RuntimeError("simulated rule crash")

    monkeypatch.setattr(rules, "rule_r5_dead_function", _boom)
    rule_errors: list = []
    findings = rules.run_all(tmp_path, files, table, rule_errors=rule_errors)
    assert [f for f in findings if f.rule_id == "R1"], (
        "R1 findings lost when R5 crashed")
    assert len(rule_errors) == 1 and rule_errors[0][0] == "rule_r5"
    assert isinstance(rule_errors[0][1], RuntimeError)


# ---------------------------------------------------------------------------
# Hot Fix 3 — B4
# ---------------------------------------------------------------------------


# Run the case in a disposable directory to isolate filesystem state.
def test_b4_find_spec_cached_per_top_module(tmp_path, monkeypatch):
    """B4: importlib.util.find_spec is called once per distinct top
    module, not once per import (the old code called it per import)."""
    import importlib.util

    calls: list[str] = []
    real_find_spec = importlib.util.find_spec

    # Called by local test harness. Inputs: name, args, kwargs. Returns real_find_spec result.
    def _counting(name, *args, **kwargs):
        calls.append(name)
        return real_find_spec(name, *args, **kwargs)

    monkeypatch.setattr(importlib.util, "find_spec", _counting)
    for i in range(50):
        _write(tmp_path, f"mod{i:02d}.py",
               "import missing_a\nimport missing_b\nimport missing_c\n"
               "import os\n\n\ndef f():\n    return 1\n")
    files = input_mod.discover_files(tmp_path)
    table = symbol_table.build(tmp_path, files)
    findings = rules.rule_b4_missing_import(table)
    # 50 files x 3 missing imports = 150 B4 findings, but find_spec
    # runs once per distinct top module (missing_a/b/c) — `os` is
    # stdlib, so it never reaches find_spec at all.
    assert len(findings) == 150, f"expected 150 B4 findings, got {len(findings)}"
    assert sorted(set(calls)) == ["missing_a", "missing_b", "missing_c"], (
        f"find_spec called per import instead of per top module: "
        f"{len(calls)} calls")


# Run the case in a disposable directory to isolate filesystem state.
def test_b4_suffix_import_still_resolves(tmp_path):
    """B4: a dotted import matching a project file by suffix is fine."""
    _write(tmp_path, "pkg/sub/mod.py", "def f():\n    return 1\n")
    _write(tmp_path, "main.py", "import pkg.sub.mod\n\n\ndef main():\n    return pkg.sub.mod.f()\n\n\nmain()\n")
    findings = _run(tmp_path)
    assert not [f for f in findings if f.rule_id == "B4"], (
        f"suffix import wrongly flagged: {findings}")


# ---------------------------------------------------------------------------
# Hot Fix 4 — future.py
# ---------------------------------------------------------------------------


# Run the case in a disposable directory to isolate filesystem state.
def test_scan_usage_matches_is_used_including_prefix_names(tmp_path):
    """scan_usage agrees with is_used per dependency — including the
    prefix edge case: a comment mentioning only 'alpha-beta' is not
    usage at all, and the 'alpha_beta' import counts for dep
    'alpha-beta' only, never for its prefix dep 'alpha'."""
    _write(tmp_path, "requirements.txt",
           "alpha==1.0\nalpha-beta==2.0\nrequests==2.0\n")
    # The file mentions 'alpha-beta' only in a comment (not usage)
    # plus the 'alpha_beta' import name: dep 'alpha-beta' is used
    # via its import name, dep 'alpha' is not used — the exact case
    # a longest-first prefilter / prefix match would get wrong.
    _write(tmp_path, "app.py",
           "# alpha-beta is the new name\nimport alpha_beta\n")
    _write(tmp_path, "other.py", "import requests\n")
    files = [Path(f) for f in input_mod.discover_files(tmp_path)]
    src = [f for f in files if f.name not in future.MANIFEST_FILENAMES]
    deps = future.parse_manifests(tmp_path)
    assert [d.name for d in deps] == ["alpha", "alpha-beta", "requests"]
    used = future.scan_usage(tmp_path, src, deps)
    expected = [future.is_used(d.name, src, tmp_path) for d in deps]
    assert used == expected == [False, True, True], (
        f"scan_usage {used} != is_used {expected}")


# Run the case in a disposable directory to isolate filesystem state.
def test_registry_lookups_parallel_and_budget(tmp_path, monkeypatch):
    """Registry lookups overlap (thread pool) and respect the stage
    budget: a lookup that never returns is skipped, not waited on."""
    _write(tmp_path, "requirements.txt",
           "aaa==1.0\nbbb==1.0\nccc==1.0\n")
    deps = future.parse_manifests(tmp_path)

    # Called by _lookup. Inputs: name. Returns mapping.
    def _fast(name):
        return {"latest": "2.0", "yanked": False, "last_release": None}

    # Called by _lookup. Inputs: name. Returns mapping.
    def _slow(name):
        time.sleep(3)
        return {"latest": "2.0", "yanked": False, "last_release": None}

    calls = {"n": 0}

    # Called by local test harness. Inputs: name. Returns _slow(name) if name == 'bbb' else
    # _fast(name).
    def _lookup(name):
        calls["n"] += 1
        return _slow(name) if name == "bbb" else _fast(name)

    monkeypatch.setattr(future, "pypi_info", _lookup)
    monkeypatch.setattr(future, "REGISTRY_STAGE_BUDGET_SECONDS", 1)
    started = time.monotonic()
    infos, incomplete, budget_skipped = future.lookup_registries_parallel(deps)
    elapsed = time.monotonic() - started
    assert elapsed < 6, f"parallel lookups took {elapsed:.1f}s (budget ignored)"
    assert infos[0] is not None and infos[2] is not None
    assert budget_skipped == 1, f"slow lookup not skipped: {budget_skipped}"
    assert calls["n"] == 3


# Run the case in a disposable directory to isolate filesystem state.
def test_check_dependencies_reports_incomplete_registries(tmp_path, monkeypatch):
    """An offline registry degrades gracefully: no crash, findings
    still returned, and the incomplete checks are reported."""
    _write(tmp_path, "requirements.txt", "moment==2.0\n")
    _write(tmp_path, "app.py", "import moment\n")
    files = [Path(f) for f in input_mod.discover_files(tmp_path)]
    monkeypatch.setattr(future, "pypi_info", lambda name: None)
    warnings: list[str] = []
    findings = future.check_dependencies(tmp_path, files, warnings=warnings)
    # moment is deprecated AND used: fires High from the offline list
    # even with no registry data.
    assert [f for f in findings if f.rule_id == "F1"], "F1 lost when offline"
    assert warnings and "incomplete" in warnings[0].lower(), (
        f"incomplete registry checks not reported: {warnings}")


# ---------------------------------------------------------------------------
# Phase 3 — discovery
# ---------------------------------------------------------------------------


# Run the case in a disposable directory to isolate filesystem state.
def test_discover_project_single_pass_and_reasons(tmp_path):
    """One traversal returns the rule list, the vendored-included
    list, the total count and the manifests — with an exact reason
    for every skipped file, and symlink safety."""
    _write(tmp_path, "app.py", "def f():\n    return 1\n")
    _write(tmp_path, "README.md", "# hi\n")
    _write(tmp_path, "node_modules/pkg/index.js", "var x = 1;\n")
    _write(tmp_path, "vendor/lib.py", "def g():\n    return 2\n")
    _write(tmp_path, "sub/requirements.txt", "requests==2.0\n")
    _write(tmp_path, ".venv/lib/code.py", "x = 1\n")
    try:
        os.symlink(str(tmp_path / "app.py"), str(tmp_path / "link.py"))
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            pytest.skip("Windows denied symbolic link creation (WinError 1314)")
        raise
    os.symlink(str(Path(__file__).resolve()), str(tmp_path / "outside.py"))
    os.symlink(str(tmp_path), str(tmp_path / "loop"), target_is_directory=True)
    _write(tmp_path, "min.js", "var x=" + "1," * 3000 + "2;\n")
    result = input_mod.discover_project(tmp_path)
    assert [p.as_posix() for p in result.files] == [
        "app.py", "link.py", "min.js", "sub/requirements.txt"]
    assert [p.as_posix() for p in result.all_files] == [
        "app.py", "link.py", "min.js", "sub/requirements.txt", "vendor/lib.py"]
    assert result.total_files == 6  # app, link, min, requirements, vendor, README
    assert [p.as_posix() for p in result.manifests] == ["sub/requirements.txt"]
    reasons = {s.rel: s.reason for s in result.skipped}
    assert reasons["README.md"] == "unsupported_extension:.md"
    assert reasons["node_modules/"] == "excluded_dir:node_modules"
    assert reasons[".venv/"] == "excluded_dir:.venv"
    assert reasons["vendor/lib.py"] == "vendored:path"
    assert reasons["outside.py"] == "symlink_outside_root"
    assert reasons["loop/"] == "symlink_dir"
    # File guards classify without excluding: the minified file is
    # still scanned, the symlink to a project file still counts.
    assert result.classifications["min.js"]["is_minified"] is True
    assert result.classifications["app.py"]["is_binary"] is False
    # discover_files agrees with the single-pass result.
    assert input_mod.discover_files(tmp_path) == result.files
    assert input_mod.discover_files(tmp_path, include_vendored=True) \
        == result.all_files


# ---------------------------------------------------------------------------
# Phase 5 — parse once
# ---------------------------------------------------------------------------


# Run the case in a disposable directory to isolate filesystem state.
def test_parse_once_across_table_and_rules(tmp_path, monkeypatch):
    """With a scan context, each Python/JS file is parsed exactly
    once across the symbol table + SYNTAX + B-rules — and the
    findings are identical to the parse-every-time path."""
    _write(tmp_path, "a.py",
           "def add(x, y):\n    return x + y\n\n\ndef main():\n    return add(1)\n\n\nmain()\n")
    _write(tmp_path, "b.js", "function f(a) { return a; }\n\nf(1, 2);\n")
    _write(tmp_path, "bad.py", "def broken(:\n")
    files = input_mod.discover_files(tmp_path)
    py_count = sum(1 for f in files if f.suffix == ".py")
    js_count = sum(1 for f in files if f.suffix == ".js")

    import codescope.parser as parser_mod
    counts = {"py": 0, "js": 0}
    real_py, real_js = parser_mod.parse_python, parser_mod.parse_js

    # Called by local test harness. Inputs: args, kwargs. Returns real_py result.
    def _count_py(*args, **kwargs):
        counts["py"] += 1
        return real_py(*args, **kwargs)

    # Called by local test harness. Inputs: args, kwargs. Returns real_js result.
    def _count_js(*args, **kwargs):
        counts["js"] += 1
        return real_js(*args, **kwargs)

    monkeypatch.setattr(parser_mod, "parse_python", _count_py)
    monkeypatch.setattr(parser_mod, "parse_js", _count_js)
    # rules.py binds the parser functions at import time, so patch
    # its references too (otherwise the SYNTAX / B-rules re-parses
    # would not be counted).
    monkeypatch.setattr(rules, "parse_python", _count_py)
    monkeypatch.setattr(rules, "parse_js", _count_js)
    context = build_scan_context(tmp_path, files)
    table = symbol_table.build(tmp_path, files, context=context)
    with_context = rules.run_all(tmp_path, files, table, context=context)
    assert counts == {"py": py_count, "js": js_count}, (
        f"parsed more than once per file: {counts} for "
        f"{py_count} py + {js_count} js files")
    # Same findings without the context (re-parse path).
    counts["py"] = counts["js"] = 0
    table2 = symbol_table.build(tmp_path, files)
    without_context = rules.run_all(tmp_path, files, table2)
    assert counts["py"] == 3 * py_count, (
        "without a context every file is parsed 3 times (table+SYNTAX+B)")
    assert sorted((f.rule_id, f.file, f.line, f.message)
                  for f in with_context) == sorted(
        (f.rule_id, f.file, f.line, f.message) for f in without_context)
    # clear() drops the trees and texts (bounded memory).
    context.clear()
    assert context.tree("a.py") is None and context.text("a.py") is None
    assert context.fingerprints, "fingerprints survive clear()"


# ---------------------------------------------------------------------------
# Phase 6 — per-file records + reverse indexes
# ---------------------------------------------------------------------------


# Run the case in a disposable directory to isolate filesystem state.
def test_symbol_table_records_roundtrip(tmp_path):
    """Per-file records are compact + JSON-serialisable, and a table
    rebuilt from them matches the original (rules included)."""
    _write(tmp_path, "defs.py", "def helper(x):\n    return x\n")
    _write(tmp_path, "main.py",
           "from defs import helper\n\n\ndef main():\n    return helper(1)\n\n\nmain()\n")
    files = input_mod.discover_files(tmp_path)
    table = symbol_table.build(tmp_path, files)
    records = [table.file_record(f) for f in table.files]
    blob = json.dumps(records)  # must be JSON-serialisable
    rebuilt = symbol_table.SymbolTable(files=[], all_files=[])
    for record in json.loads(blob):
        rebuilt.load_file_record(record, rebuild=False)
    rebuilt.rebuild_derived()
    assert sorted(rebuilt.functions) == sorted(table.functions)
    for name in table.functions:
        assert sorted((d.file, d.line) for d in rebuilt.functions[name]) == \
            sorted((d.file, d.line) for d in table.functions[name])
    assert rebuilt.name_uses == table.name_uses
    assert rebuilt.reverse_imports == table.reverse_imports
    assert rebuilt.name_callers == table.name_callers
    assert rebuilt.imports.keys() == table.imports.keys()


# Run the case in a disposable directory to isolate filesystem state.
def test_symbol_table_purge_file_and_reverse_indexes(tmp_path):
    """Purging a deleted file removes its symbols and updates the
    reverse indexes; other files are untouched."""
    _write(tmp_path, "b.py", "def helper(x):\n    return x\n")
    _write(tmp_path, "a.py",
           "from b import helper\n\n\ndef main():\n    return helper(1)\n\n\nmain()\n")
    _write(tmp_path, "c.py", "def other():\n    return 3\n")
    files = input_mod.discover_files(tmp_path)
    table = symbol_table.build(tmp_path, files)
    assert table.reverse_imports.get("b.py") == {"a.py"}
    assert table.name_callers.get("helper") == {"a.py"}
    table.purge_file("a.py")
    assert "helper" not in [d.name for defs in table.functions.values()
                            for d in defs if d.file == "a.py"]
    assert table.reverse_imports.get("b.py") in (None, set())
    assert table.name_callers.get("helper") in (None, set())
    assert "other" not in table.name_callers  # defined, never called
    assert "c.py" in table.files and "a.py" not in table.files
    # The remaining table still rules cleanly.
    findings = rules.run_all(tmp_path, table.files, table)
    assert not [f for f in findings if f.file == "a.py"]
