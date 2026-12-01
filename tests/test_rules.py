"""Unit tests for the own rule engine (R1, R2, R5, R6 + clean-file check).

Each test builds a tiny throwaway project in tmp_path, runs
symbol_table.build + rules.run_all on it, and checks the exact rule ids.
"""
from pathlib import Path

from codescope import input as input_mod
from codescope import rules, symbol_table


def _run(root: Path):
    files = input_mod.discover_files(root)
    table = symbol_table.build(root, files)
    return rules.run_all(root, files, table)


def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _rule_ids(findings, rule_id, file=None):
    return [
        f for f in findings
        if f.rule_id == rule_id and (file is None or f.file == file)
    ]


def test_r1_undefined_function_fires(tmp_path):
    """R1: a call to a function defined in no file is flagged."""
    _write(tmp_path, "a.py", "def main():\n    return ghost_function()\n\n\nmain()\n")
    findings = _run(tmp_path)
    assert _rule_ids(findings, "R1", "a.py"), "R1 did not fire on ghost_function()"
    assert any("ghost_function" in f.message for f in _rule_ids(findings, "R1"))


def test_r2_wrong_arg_count_cross_file_fires(tmp_path):
    """R2: cross-file call with the wrong number of arguments is flagged."""
    _write(tmp_path, "defs.py", "def greet(name):\n    return name\n")
    _write(
        tmp_path, "main.py",
        "from defs import greet\n\n\ndef main():\n    return greet('a', 'b')\n\n\nmain()\n",
    )
    findings = _run(tmp_path)
    r2 = _rule_ids(findings, "R2", "main.py")
    assert r2, "R2 did not fire on the 2-argument call to 1-argument greet()"
    assert "greet" in r2[0].message


def test_r2_correct_arg_count_does_not_fire(tmp_path):
    """R2: a cross-file call with the right argument count is clean."""
    _write(tmp_path, "defs.py", "def greet(name):\n    return name\n")
    _write(
        tmp_path, "main.py",
        "from defs import greet\n\n\ndef main():\n    return greet('a')\n\n\nmain()\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R2"), "R2 fired on a correct call"


def test_r5_dead_function_fires(tmp_path):
    """R5: a function never called anywhere in the project is flagged."""
    _write(
        tmp_path, "a.py",
        "def used():\n    return 1\n\n\ndef never_called():\n    return 2\n\n\nprint(used())\n",
    )
    findings = _run(tmp_path)
    r5 = _rule_ids(findings, "R5", "a.py")
    assert len(r5) == 1, f"expected exactly one R5, got {r5}"
    assert "never_called" in r5[0].message
    assert not any("used" in f.message for f in r5)


def test_r6_banned_function_fires(tmp_path):
    """R6: a call to a banned old function names its replacement."""
    _write(
        tmp_path, "a.py",
        "def connect_db_v1():\n    return 1\n\n\ndef main():\n    return connect_db_v1()\n\n\nmain()\n",
    )
    findings = _run(tmp_path)
    r6 = _rule_ids(findings, "R6", "a.py")
    assert r6, "R6 did not fire on connect_db_v1()"
    assert "connect_db_v2" in r6[0].message, "R6 must name the replacement"


def test_clean_file_has_no_findings(tmp_path):
    """A clean file produces no findings from the own rule engine."""
    _write(
        tmp_path, "clean.py",
        "def add(a, b):\n    return a + b\n\n\ndef main():\n    return add(1, 2)\n\n\nmain()\n",
    )
    findings = _run(tmp_path)
    assert not [f for f in findings if f.file == "clean.py"], (
        f"clean file wrongly flagged: {findings}"
    )


def test_r1_defined_function_does_not_fire(tmp_path):
    """R1: calling a function defined in another file is clean."""
    _write(tmp_path, "defs.py", "def helper():\n    return 1\n")
    _write(
        tmp_path, "main.py",
        "from defs import helper\n\n\ndef main():\n    return helper()\n\n\nmain()\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R1"), "R1 fired on a defined function"
