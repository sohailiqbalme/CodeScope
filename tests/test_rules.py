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


# --- Regression tests for the 2026-12-01 over-flagging fixes ---


def test_r3_unconnected_duplicate_does_not_fire(tmp_path):
    """R3: the same top-level name in two files that never import each
    other (two standalone scripts) is normal, not a collision."""
    _write(tmp_path, "a.py", "def cli():\n    return 1\n\n\ncli()\n")
    _write(tmp_path, "b.py", "def cli():\n    return 2\n\n\ncli()\n")
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R3"), "R3 fired on unconnected duplicates"


def test_r3_connected_duplicate_fires(tmp_path):
    """R3: the same top-level name in two files where one imports the
    other IS a collision (one definition hides the other)."""
    _write(
        tmp_path, "utils.py",
        "def format_date(d):\n    return str(d)\n\n\ndef double(x):\n    return x * 2\n",
    )
    _write(
        tmp_path, "app.py",
        "from utils import double\n\n\ndef format_date(d):\n    return str(d)\n\n\nprint(double(2))\nprint(format_date(1))\n",
    )
    findings = _run(tmp_path)
    # The finding lands on the later definition in (file, line) order —
    # utils.py, since app.py sorts first; the message names both files.
    r3 = _rule_ids(findings, "R3")
    assert r3, "R3 did not fire on connected duplicates"
    assert "app.py" in r3[0].message and "utils.py" in r3[0].message


def test_r3_methods_with_same_name_do_not_fire(tmp_path):
    """R3: __init__/close defined as methods in different classes are
    different functions, not duplicates."""
    _write(
        tmp_path, "a.py",
        "class A:\n    def __init__(self):\n        pass\n\n    def close(self):\n        pass\n",
    )
    _write(
        tmp_path, "b.py",
        "class B:\n    def __init__(self):\n        pass\n\n    def close(self):\n        pass\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R3"), "R3 fired on methods with the same name"


def test_r5_decorated_function_does_not_fire(tmp_path):
    """R5: a decorated function (framework/CLI entry point) is not dead."""
    _write(
        tmp_path, "a.py",
        "def command():\n    def wrap(f):\n        return f\n    return wrap\n\n\n@command()\ndef push():\n    return 1\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R5", "a.py"), "R5 fired on a decorated function"


def test_r5_imported_function_does_not_fire(tmp_path):
    """R5: a function imported by name from another file is public API,
    even if nothing in the project calls it."""
    _write(tmp_path, "api.py", "def options():\n    return 1\n")
    _write(tmp_path, "main.py", "from api import options\n")
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R5", "api.py"), "R5 fired on a public API function"


def test_r5_all_listed_function_does_not_fire(tmp_path):
    """R5: a function listed in a module-level __all__ is public API."""
    _write(
        tmp_path, "a.py",
        "__all__ = [\"public\"]\n\n\ndef public():\n    return 1\n\n\ndef hidden():\n    return 2\n",
    )
    findings = _run(tmp_path)
    r5 = _rule_ids(findings, "R5", "a.py")
    assert not any("public" in f.message for f in r5), "R5 fired on an __all__ function"
    assert any("hidden" in f.message for f in r5), "R5 did not fire on the hidden function"


def test_r5_method_does_not_fire(tmp_path):
    """R5: methods belong to their class; only top-level functions are checked."""
    _write(
        tmp_path, "a.py",
        "class A:\n    def get_config(self):\n        return {}\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R5", "a.py"), "R5 fired on a method"


def test_r1_js_imported_name_does_not_fire(tmp_path):
    """R1 (JS): a name imported from a package is defined, not undefined."""
    _write(
        tmp_path, "test.ts",
        "import { expectTypeOf } from 'expect-type';\n\nexpectTypeOf(1).toEqualTypeOf<number>();\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R1"), "R1 fired on an imported JS name"


def test_r1_js_parameter_call_does_not_fire(tmp_path):
    """R1 (JS): calling a function parameter is not an undefined function."""
    _write(
        tmp_path, "a.js",
        "function run(predicate) {\n  return predicate(1);\n}\n\nrun(x => x > 0);\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R1"), "R1 fired on a parameter call"


def test_r1_js_callback_parameter_does_not_fire(tmp_path):
    """R1 (JS): calling a bare arrow-function callback's parameter
    (arr.every(x => x(v))) is not an undefined function — the old
    walk only collected parameters of named functions."""
    _write(
        tmp_path, "a.js",
        "const items = [1, 2];\nitems.every(singlePredicate => singlePredicate(1));\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R1"), f"R1 fired on a callback parameter: {findings}"


def test_r1_js_structured_clone_is_a_known_global(tmp_path):
    """R1 (JS): structuredClone is a standard JS global, not undefined."""
    _write(tmp_path, "a.js", "const copy = structuredClone({a: 1});\n")
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R1"), "R1 fired on the structuredClone global"
    """R1 (JS): a non-ASCII character (emoji) before a call must not
    shift the extracted names — the old byte-offset bug turned
    document.createElement into garbage and flagged it as undefined."""
    _write(
        tmp_path, "a.js",
        "const emoji = '🦄';\n\ndocument.createElement('div');\nconsole.log('hi');\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R1"), f"R1 fired with garbage names: {findings}"


def test_b4_guarded_import_does_not_fire(tmp_path):
    """B4: an import inside try/except, if, or a function body is
    optional/lazy, not a missing module."""
    _write(
        tmp_path, "a.py",
        "try:\n    from ujson import dumps\nexcept ImportError:\n    from json import dumps\n\n\ndef load_server(name):\n    if name == 'gevent':\n        import gevent.monkey\n    return name\n\n\nif True:\n    import eventlet\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B4"), f"B4 fired on guarded imports: {findings}"


def test_b4_missing_top_level_import_still_fires(tmp_path):
    """B4: an unconditional top-level import of a module that exists
    nowhere is still flagged."""
    _write(tmp_path, "a.py", "import definitely_not_a_real_module_xyz\n")
    findings = _run(tmp_path)
    assert _rule_ids(findings, "B4", "a.py"), "B4 did not fire on a missing import"


def test_b4_suffix_package_import_does_not_fire(tmp_path):
    """B4: a dotted import matching a project file by suffix
    (complex.cli -> .../complex/cli.py) resolves in the project."""
    _write(tmp_path, "complex/cli.py", "def run():\n    return 1\n")
    _write(tmp_path, "complex/__init__.py", "")
    _write(tmp_path, "main.py", "from complex.cli import run\n\n\nrun()\n")
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B4", "main.py"), "B4 fired on a suffix-resolvable import"


def test_b4_suffix_import_under_another_folder_does_not_fire(tmp_path):
    """B4: suffix resolution also works when the package lives under
    another folder (examples/complex/complex/cli.py,
    tests/testserver/server.py)."""
    _write(tmp_path, "examples/complex/complex/cli.py", "def run():\n    return 1\n")
    _write(tmp_path, "examples/complex/complex/__init__.py", "")
    _write(
        tmp_path, "examples/complex/complex/commands/cmd_init.py",
        "from complex.cli import run\n\n\nrun()\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B4"), f"B4 fired on a nested suffix import: {findings}"
