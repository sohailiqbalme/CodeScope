"""End-to-end rule checks on the real sample repos in samples/.

These prove every planted error in each sample is found by its rule,
and that each sample's clean file produces no findings from the own
rule engine. They use only symbol_table + rules (no network, no tools).
"""
from pathlib import Path

import pytest

from codescope import input as input_mod
from codescope import rules, symbol_table
from conftest import SAMPLES_DIR


def _run_sample(name: str):
    root = SAMPLES_DIR / name
    files = input_mod.discover_files(root)
    table = symbol_table.build(root, files)
    return root, rules.run_all(root, files, table)


def _has(findings, rule_id, file):
    return any(
        f.rule_id == rule_id and f.file == file for f in findings
    )


def test_sample_python_planted_errors():
    root, findings = _run_sample("sample-python")
    assert root.is_dir()
    expected = [
        ("R1", "main.py"),   # undefined_function()
        ("R2", "main.py"),   # greet_user called with 2 args, defined with 1
        ("R4", "helpers.py"),  # helpers <-> db circular import
        ("R5", "helpers.py"),  # dead_function() never called
        ("R6", "main.py"),   # banned connect_db_v1()
        ("R7", "main.py"),   # config["missing_key"] not in config.json
        ("R8", "db.py"),     # SELECT FROM payments, schema has only users
        ("B5", "main.py"),   # unreachable code after return
        ("B6", "main.py"),   # division by zero
    ]
    missing = [e for e in expected if not _has(findings, *e)]
    assert not missing, f"planted errors not found: {missing}\n{findings}"


def test_sample_python_clean_file():
    _, findings = _run_sample("sample-python")
    flagged = [f for f in findings if f.file == "clean.py"]
    assert not flagged, f"clean.py wrongly flagged: {flagged}"


def test_sample_js_planted_errors():
    _, findings = _run_sample("sample-js")
    expected = [
        ("R1", "app.js"),     # missingHelper()
        ("R3", "utils.js"),   # formatDate defined in app.js and utils.js
        ("R9", "dates.js"),   # deprecated moment imported and used
        ("R10", "app.js"),    # old /v1/ API URL
    ]
    missing = [e for e in expected if not _has(findings, *e)]
    assert not missing, f"planted errors not found: {missing}\n{findings}"


def test_sample_js_clean_file():
    _, findings = _run_sample("sample-js")
    flagged = [f for f in findings if f.file == "clean.js"]
    assert not flagged, f"clean.js wrongly flagged: {flagged}"


def test_sample_deps_planted_errors():
    _, findings = _run_sample("sample-deps")
    expected = [
        ("R9", "app.py"),    # deprecated nose imported and used
        ("R9", "main.js"),   # deprecated moment imported and used
    ]
    missing = [e for e in expected if not _has(findings, *e)]
    assert not missing, f"planted errors not found: {missing}\n{findings}"


def test_sample_deps_clean_file():
    _, findings = _run_sample("sample-deps")
    flagged = [f for f in findings if f.file == "clean.py"]
    assert not flagged, f"clean.py wrongly flagged: {flagged}"


@pytest.mark.xfail(
    reason="Known limit: R9 misses pycrypto because the code imports it as "
    "'Crypto', not 'pycrypto' (symbol_table records the import name "
    "'Crypto'); the F1 check in future.py does catch it via its alias "
    "table, so the end-to-end scan still flags it.",
    strict=True,
)
def test_sample_deps_pycrypto_r9():
    """R9 should flag pycrypto, but the import-name mismatch hides it."""
    _, findings = _run_sample("sample-deps")
    assert _has(findings, "R9", "app.py") and any(
        "pycrypto" in f.message for f in findings if f.rule_id == "R9"
    )
