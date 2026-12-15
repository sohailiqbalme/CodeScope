# Pytest regression coverage for input, rules, symbol_table. Fixtures supply the inputs. Tests
# return no value and report mismatches through assertions.
"""Unit tests for the own rule engine (R1, R2, R5, R6 + clean-file check).

Each test builds a tiny throwaway project in tmp_path, runs
symbol_table.build + rules.run_all on it, and checks the exact rule ids.
"""
from pathlib import Path

from codescope import input as input_mod
from codescope import rules, symbol_table


# Collect analysis results for the fixture so assertions can compare locations and rule decisions.
# Called by test_r5_dead_function_fires, test_r5_method_does_not_fire. Inputs: root. Returns
# run_all result.
def _run(root: Path):
    files = input_mod.discover_files(root)
    table = symbol_table.build(root, files)
    return rules.run_all(root, files, table)


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by test_r5_dead_function_fires, test_r5_method_does_not_fire. Inputs: root, name, text.
# Returns None. Writes files.
def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


# Select findings by rule and optional location so unrelated diagnostics cannot satisfy the
# assertion.
# Called by test_r5_dead_function_fires, test_r5_method_does_not_fire. Inputs: findings, rule_id,
# file. Returns list.
def _rule_ids(findings, rule_id, file=None):
    return [
        f for f in findings
        if f.rule_id == rule_id and (file is None or f.file == file)
    ]


# Run the case in a disposable directory to isolate filesystem state.
def test_r1_undefined_function_fires(tmp_path):
    """R1: a call to a function defined in no file is flagged."""
    _write(tmp_path, "a.py", "def main():\n    return ghost_function()\n\n\nmain()\n")
    findings = _run(tmp_path)
    assert _rule_ids(findings, "R1", "a.py"), "R1 did not fire on ghost_function()"
    assert any("ghost_function" in f.message for f in _rule_ids(findings, "R1"))


# Run the case in a disposable directory to isolate filesystem state.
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


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_correct_arg_count_does_not_fire(tmp_path):
    """R2: a cross-file call with the right argument count is clean."""
    _write(tmp_path, "defs.py", "def greet(name):\n    return name\n")
    _write(
        tmp_path, "main.py",
        "from defs import greet\n\n\ndef main():\n    return greet('a')\n\n\nmain()\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R2"), "R2 fired on a correct call"


# Run the case in a disposable directory to isolate filesystem state.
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


# Run the case in a disposable directory to isolate filesystem state.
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


# Run the case in a disposable directory to isolate filesystem state.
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


# Run the case in a disposable directory to isolate filesystem state.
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


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_unconnected_duplicate_does_not_fire(tmp_path):
    """R3: the same top-level name in two files that never import each
    other (two standalone scripts) is normal, not a collision."""
    _write(tmp_path, "a.py", "def cli():\n    return 1\n\n\ncli()\n")
    _write(tmp_path, "b.py", "def cli():\n    return 2\n\n\ncli()\n")
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R3"), "R3 fired on unconnected duplicates"


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_connected_duplicate_fires(tmp_path):
    """R3: the same top-level name in two files IS a collision when
    an import actually binds that name in the importer's namespace
    (here a star import brings utils.format_date in next to the
    local definition, so one hides the other). Merely importing a
    different name from utils would hide nothing."""
    _write(
        tmp_path, "utils.py",
        "def format_date(d):\n    return str(d)\n\n\ndef double(x):\n    return x * 2\n",
    )
    _write(
        tmp_path, "app.py",
        "from utils import *\n\n\ndef format_date(d):\n    return str(d)\n\n\nprint(double(2))\nprint(format_date(1))\n",
    )
    findings = _run(tmp_path)
    # The finding lands on the later definition in (file, line) order —
    # utils.py, since app.py sorts first; the message names both files.
    r3 = _rule_ids(findings, "R3")
    assert len(r3) == 1, "R3 did not fire exactly once on the star-import collision"
    assert r3[0].severity == "Medium"
    assert "app.py" in r3[0].message and "utils.py" in r3[0].message


# Run the case in a disposable directory to isolate filesystem state.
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


# Run the case in a disposable directory to isolate filesystem state.
def test_r5_decorated_function_does_not_fire(tmp_path):
    """R5: a decorated function (framework/CLI entry point) is not dead."""
    _write(
        tmp_path, "a.py",
        "def command():\n    def wrap(f):\n        return f\n    return wrap\n\n\n@command()\ndef push():\n    return 1\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R5", "a.py"), "R5 fired on a decorated function"


# Run the case in a disposable directory to isolate filesystem state.
def test_r5_imported_function_does_not_fire(tmp_path):
    """R5: a function imported by name from another file is public API,
    even if nothing in the project calls it."""
    _write(tmp_path, "api.py", "def options():\n    return 1\n")
    _write(tmp_path, "main.py", "from api import options\n")
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R5", "api.py"), "R5 fired on a public API function"


# Run the case in a disposable directory to isolate filesystem state.
def test_r5_all_listed_function_does_not_fire(tmp_path):
    """R5: a function listed in a module-level __all__ is public API."""
    _write(
        tmp_path, "a.py",
        "__all__ = [\"public\"]\n\n\ndef public():\n    return 1\n\n\ndef hidden():\n    return 2\n",
    )
    findings = _run(tmp_path)
    r5 = _rule_ids(findings, "R5", "a.py")
    assert not any("Function 'public'" in f.message for f in r5), \
        "R5 fired on an __all__ function"
    assert any("hidden" in f.message for f in r5), "R5 did not fire on the hidden function"


# Run the case in a disposable directory to isolate filesystem state.
def test_r5_method_does_not_fire(tmp_path):
    """R5: methods belong to their class; only top-level functions are checked."""
    _write(
        tmp_path, "a.py",
        "class A:\n    def get_config(self):\n        return {}\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R5", "a.py"), "R5 fired on a method"


# Run the case in a disposable directory to isolate filesystem state.
def test_r1_js_imported_name_does_not_fire(tmp_path):
    """R1 (JS): a name imported from a package is defined, not undefined."""
    _write(
        tmp_path, "test.ts",
        "import { expectTypeOf } from 'expect-type';\n\nexpectTypeOf(1).toEqualTypeOf<number>();\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R1"), "R1 fired on an imported JS name"


# Run the case in a disposable directory to isolate filesystem state.
def test_r1_js_parameter_call_does_not_fire(tmp_path):
    """R1 (JS): calling a function parameter is not an undefined function."""
    _write(
        tmp_path, "a.js",
        "function run(predicate) {\n  return predicate(1);\n}\n\nrun(x => x > 0);\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R1"), "R1 fired on a parameter call"


# Run the case in a disposable directory to isolate filesystem state.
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


# Run the case in a disposable directory to isolate filesystem state.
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


# Run the case in a disposable directory to isolate filesystem state.
def test_b4_guarded_import_does_not_fire(tmp_path):
    """B4: an import inside try/except, if, or a function body is
    optional/lazy, not a missing module."""
    _write(
        tmp_path, "a.py",
        "try:\n    from ujson import dumps\nexcept ImportError:\n    from json import dumps\n\n\ndef load_server(name):\n    if name == 'gevent':\n        import gevent.monkey\n    return name\n\n\nif True:\n    import eventlet\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B4"), f"B4 fired on guarded imports: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_b4_missing_top_level_import_still_fires(tmp_path):
    """B4: an unconditional top-level import of a module that exists
    nowhere is still flagged."""
    _write(tmp_path, "a.py", "import definitely_not_a_real_module_xyz\n")
    findings = _run(tmp_path)
    assert _rule_ids(findings, "B4", "a.py"), "B4 did not fire on a missing import"


# Run the case in a disposable directory to isolate filesystem state.
def test_b4_suffix_package_import_does_not_fire(tmp_path):
    """B4: a dotted import matching a project file by suffix
    (complex.cli -> .../complex/cli.py) resolves in the project."""
    _write(tmp_path, "complex/cli.py", "def run():\n    return 1\n")
    _write(tmp_path, "complex/__init__.py", "")
    _write(tmp_path, "main.py", "from complex.cli import run\n\n\nrun()\n")
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B4", "main.py"), "B4 fired on a suffix-resolvable import"


# Run the case in a disposable directory to isolate filesystem state.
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


# --- Regression tests for the 2026-12-01 round-2 noise fixes ---


# Run the case in a disposable directory to isolate filesystem state.
def test_b1_runtime_dunder_names_do_not_fire(tmp_path):
    """B1: module dunders set by the import system (__file__, __name__,
    __package__, __loader__, __spec__, __cached__, __builtins__) are
    defined everywhere — bottle's test files use __file__ throughout."""
    _write(
        tmp_path, "a.py",
        "import os\n\n\ndef here():\n"
        "    return os.path.join(os.path.dirname(__file__), 'x')\n\n\n"
        "print(__name__)\nprint(__package__)\nprint(__loader__)\n"
        "print(__spec__)\nprint(__cached__)\nprint(__builtins__)\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B1"), f"B1 fired on a runtime dunder: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_b1_lambda_varargs_kwargs_are_defined(tmp_path):
    """B1: a lambda's *args/**kwargs parameters are defined names —
    the old checker only defined plain lambda parameters."""
    _write(
        tmp_path, "a.py",
        "f = lambda *args: args\n\ng = lambda **kwargs: kwargs\n\n"
        "print(f(1))\nprint(g(x=1))\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B1"), f"B1 fired on lambda varargs: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_b1_type_checking_import_in_annotation(tmp_path):
    """B1: a name imported inside `if TYPE_CHECKING:` at module level
    (TypeIs in requests' _types.py) counts as defined, even when the
    annotation using it is written above the import."""
    _write(
        tmp_path, "a.py",
        "from typing import TYPE_CHECKING\n\n\n"
        "def has_read(obj) -> TypeIs[int]:\n    return True\n\n\n"
        "if TYPE_CHECKING:\n    from typing import TypeIs\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B1"), f"B1 fired on a TYPE_CHECKING import: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_b1_name_defined_later_in_enclosing_function(tmp_path):
    """B1: a closure may use a name that its enclosing function binds
    later (host/port bound by a `with` after the nested handler is
    defined, other_cmd defined after the nested cli that invokes it)
    — the closure only runs after the binding has happened."""
    _write(
        tmp_path, "a.py",
        "def test_something():\n"
        "    def handler():\n"
        "        return host, port\n\n"
        "    def caller():\n"
        "        return other_cmd()\n\n"
        "    with open('x') as (host, port):\n"
        "        pass\n\n"
        "    def other_cmd():\n"
        "        return 1\n\n"
        "    return handler, caller\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B1"), f"B1 fired on a later-bound closure name: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_b2_overload_definitions_do_not_fire(tmp_path):
    """B2: @typing.overload variants of one name (plus the real
    implementation) are intentional repeats, not duplicates."""
    _write(
        tmp_path, "a.py",
        "import typing as t\n\n\nclass A:\n"
        "    @t.overload\n"
        "    def edit(self, text: bytes) -> bytes: ...\n\n"
        "    @t.overload\n"
        "    def edit(self, text: str) -> str: ...\n\n"
        "    def edit(self, text):\n"
        "        return text\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B2"), f"B2 fired on overloads: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_b2_conditional_branch_definitions_do_not_fire(tmp_path):
    """B2: the same name defined in different branches of an if/elif
    (bottle's two `getargs` under `if filters:` / `elif`, click's
    platform `raw_terminal`/`getchar` under `if win32:` / `else:`)
    are alternatives, not duplicates."""
    _write(
        tmp_path, "a.py",
        "import sys\n\n\ndef make():\n"
        "    if True:\n"
        "        def getargs(path):\n"
        "            return path\n"
        "    elif False:\n"
        "        def getargs(path):\n"
        "            return path + '2'\n"
        "    return getargs\n\n\n"
        "if sys.platform == 'win32':\n"
        "    def raw_terminal():\n"
        "        return 1\n"
        "else:\n"
        "    def raw_terminal():\n"
        "        return 2\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B2"), f"B2 fired on branch definitions: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_b2_genuine_duplicate_still_fires(tmp_path):
    """B2: two definitions of one name in the same branch of the same
    scope are still flagged — the branch/overload fixes must not
    hide a real duplicate."""
    _write(
        tmp_path, "a.py",
        "def helper():\n    return 1\n\n\ndef helper():\n    return 2\n",
    )
    findings = _run(tmp_path)
    assert _rule_ids(findings, "B2", "a.py"), "B2 did not fire on a genuine duplicate"


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_builtin_open_not_checked_against_project_def(tmp_path):
    """R2: a call to the builtin open() is never checked against a
    project function of the same name (click's example `open(url)`
    command vs every builtin open() call in the project)."""
    _write(tmp_path, "examples/open_cmd.py", "def open(url):\n    return url\n")
    _write(
        tmp_path, "main.py",
        "def main():\n    f = open('data.txt')\n    return f.read()\n\n\nmain()\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R2"), f"R2 fired on builtin open(): {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_method_definition_not_used(tmp_path):
    """R2: a method definition (bottle's ResourceManager.open, the
    `tell` methods in requests' tests) is not a top-level definition
    a bare call elsewhere can resolve to."""
    _write(
        tmp_path, "a.py",
        "class Manager:\n    def open(self, name, mode='r'):\n        return name\n",
    )
    _write(
        tmp_path, "b.py",
        "def main():\n    return open('x')\n\n\nmain()\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R2"), f"R2 fired on a method definition: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_fixture_parameter_call_not_flagged(tmp_path):
    """R2: calling a pytest fixture parameter (requests' `httpbin`:
    the fixture is defined with 1 argument in conftest.py, test
    functions receive it as a parameter and call it with 0-6
    arguments) is a call to the injected local, not to the fixture
    definition."""
    _write(
        tmp_path, "conftest.py",
        "import pytest\n\n\n@pytest.fixture\ndef httpbin(httpbin):\n    return httpbin\n",
    )
    _write(
        tmp_path, "test_requests.py",
        "class TestSomething:\n"
        "    def test_get(self, httpbin):\n"
        "        return httpbin('get')\n\n"
        "    def test_redirect(self, httpbin):\n"
        "        return httpbin('redirect', '1')\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R2"), f"R2 fired on a fixture parameter: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_walrus_local_call_not_flagged(tmp_path):
    """R2: a call to a name bound by a walrus assignment in the same
    function (requests' `tell := getattr(r.body, "tell", None)` then
    `tell()`) is a call to that local, not to a `def tell(self)`
    method in a test file."""
    _write(
        tmp_path, "tests/test_x.py",
        "class Fake:\n    def tell(self):\n        return 0\n",
    )
    _write(
        tmp_path, "auth.py",
        "def handle(body):\n"
        "    if (tell := getattr(body, 'tell', None)) is not None:\n"
        "        return tell()\n"
        "    return None\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R2"), f"R2 fired on a walrus-bound call: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_unreachable_definition_not_flagged(tmp_path):
    """R2: a call is not checked against a same-named definition in
    a file nothing imports (an examples program's helper vs a call
    in src/): the call cannot resolve to that definition."""
    _write(tmp_path, "examples/helper.py", "def greet(name):\n    return name\n")
    _write(
        tmp_path, "main.py",
        "def main():\n    return greet('a', 'b')\n\n\nmain()\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R2"), f"R2 fired on an unreachable definition: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_js_optional_parameter_not_required(tmp_path):
    """R2 (JS/TS): an optional parameter (`message?: string`) is not
    required — `assertPropertyKey(value)` against
    `(value, message?)` is a correct call."""
    _write(
        tmp_path, "index.ts",
        "export function assertPropertyKey(value: unknown, message?: string): void {\n"
        "    if (typeof value !== 'string') {\n"
        "        throw new Error(message ?? 'bad key');\n"
        "    }\n"
        "}\n",
    )
    _write(
        tmp_path, "test.ts",
        "import { assertPropertyKey } from './index.js';\n\n"
        "assertPropertyKey('x');\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R2"), f"R2 fired on an optional parameter: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_js_rest_parameter_takes_any_count(tmp_path):
    """R2 (JS): a rest parameter (`...strings`) takes any number of
    arguments — chalk's `(...strings) =>` factory called with 0, 1
    or 2 arguments is correct, and the nested factory itself is not
    a top-level definition to check against."""
    _write(
        tmp_path, "index.js",
        "export const join = (...parts) => parts.join(' ');\n",
    )
    _write(
        tmp_path, "test.js",
        "import { join } from './index.js';\n\n"
        "join();\njoin('a');\njoin('a', 'b', 'c');\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R2"), f"R2 fired on a rest parameter: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_js_destructured_parameter_max_is_one(tmp_path):
    """R2 (JS): `function f({a, b})` binds two names but takes ONE
    positional argument — a two-argument call is wrong, even though
    the old code counted the two bound names as the maximum and let
    it through (false negative)."""
    _write(
        tmp_path, "defs.js",
        "export function show({title, body}) {\n"
        "    return title;\n"
        "}\n",
    )
    _write(
        tmp_path, "main.js",
        "import { show } from './defs.js';\n\n"
        "show('a', 'b');\n",
    )
    findings = _run(tmp_path)
    r2 = _rule_ids(findings, "R2", "main.js")
    assert r2, "R2 did not fire on the 2-argument call to 1-positional show()"
    assert "show" in r2[0].message
    assert "1 argument" in r2[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_js_destructured_parameter_correct_call_clean(tmp_path):
    """R2 (JS): the matching one-argument call to a destructured
    parameter — passing the object itself — is correct."""
    _write(
        tmp_path, "defs.js",
        "export function show({title, body}) {\n"
        "    return title;\n"
        "}\n",
    )
    _write(
        tmp_path, "main.js",
        "import { show } from './defs.js';\n\n"
        "show({title: 'x', body: 'y'});\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R2"), f"R2 fired on a correct call: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_python_kwonly_call_is_clean(tmp_path):
    """R2 (Python): a keyword-only parameter is passable as a
    keyword — `f(1, b=2)` against `def f(a, *, b)` is correct, even
    though only one positional slot exists."""
    _write(tmp_path, "defs.py", "def f(a, *, b):\n    return b\n")
    _write(
        tmp_path, "main.py",
        "from defs import f\n\n\ndef main():\n    return f(1, b=2)\n\n\nmain()\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R2"), f"R2 fired on a kwonly call: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_python_kwonly_too_many_args_fires(tmp_path):
    """R2 (Python): three arguments against `def f(a, *, b)` (two
    passable in total) is still wrong."""
    _write(tmp_path, "defs.py", "def f(a, *, b):\n    return b\n")
    _write(
        tmp_path, "main.py",
        "from defs import f\n\n\ndef main():\n    return f(1, 2, 3)\n\n\nmain()\n",
    )
    findings = _run(tmp_path)
    assert _rule_ids(findings, "R2", "main.py"), "R2 did not fire on f(1, 2, 3)"


# Run the case in a disposable directory to isolate filesystem state.
def test_b3_python_kwonly_call_is_clean(tmp_path):
    """B3 (same file): `f(1, b=2)` against `def f(a, *, b)` in the
    same file is correct."""
    _write(
        tmp_path, "a.py",
        "def f(a, *, b):\n    return b\n\n\ndef main():\n    return f(1, b=2)\n\n\nmain()\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B3"), f"B3 fired on a kwonly call: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_b3_python_kwonly_too_many_args_fires(tmp_path):
    """B3 (same file): `f(1, 2, 3)` against `def f(a, *, b)` is
    wrong (two passable in total)."""
    _write(
        tmp_path, "a.py",
        "def f(a, *, b):\n    return b\n\n\ndef main():\n    return f(1, 2, 3)\n\n\nmain()\n",
    )
    findings = _run(tmp_path)
    assert _rule_ids(findings, "B3", "a.py"), "B3 did not fire on f(1, 2, 3)"


# Run the case in a disposable directory to isolate filesystem state.
def test_js_regex_fallback_positional_counts(tmp_path):
    """Symbol table (regex fallback, no Tree-sitter): destructured
    and arrow parameters get the right positional count — the old
    fallback split `f({a, b}, c)` into three parameters and read
    an arrow's BODY as its parameters."""
    from codescope.symbol_table import SymbolTable, _collect_js_regex

    table = SymbolTable()
    text = (
        "export const join = (...parts) => parts.join(' ');\n"
        "function show({title, body}) { return title; }\n"
        "const f = (a, b) => a + b;\n"
        "const g = x => x * 2;\n"
        "const h = ({a, b}, c) => a;\n"
    )
    _collect_js_regex(table, "test.js", text)
    got = {name: defs[0] for name, defs in table.functions.items()}
    assert got["show"].params == ["title", "body"]
    assert got["show"].positional_count == 1
    assert got["join"].params == ["parts"]
    assert got["join"].has_varargs is True
    assert got["f"].params == ["a", "b"]
    assert got["f"].positional_count == 2
    assert got["g"].params == ["x"]
    assert got["g"].positional_count == 1
    assert got["h"].params == ["a", "b", "c"]
    assert got["h"].positional_count == 2


# Run the case in a disposable directory to isolate filesystem state.
def test_r5_callback_reference_is_not_dead(tmp_path):
    """R5: a function passed as a callback, stored in a dict, or read
    as module.func is USED, even though it is never called directly
    (click's validate_count/get_binary_stderr/_echo_aborted)."""
    _write(
        tmp_path, "a.py",
        "def validate_count(n):\n    return n\n\n\n"
        "def get_binary_stderr():\n    return None\n\n\n"
        "def hidden_prompt_func():\n    return None\n\n\n"
        "OPTIONS = {'callback': validate_count, 'stderr': get_binary_stderr}\n\n\n"
        "def use(mod):\n    return mod.hidden_prompt_func\n\n\n"
        "ref_use = use\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R5", "a.py"), f"R5 fired on referenced functions: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r5_aliased_import_is_not_dead(tmp_path):
    """R5: a function imported under an alias (`from ._types import
    is_prepared as _is_prepared`) is used by the importing file,
    even though the original name never appears there."""
    _write(tmp_path, "types.py", "def is_prepared(x):\n    return True\n")
    _write(tmp_path, "main.py", "from types import is_prepared as _is_prepared\n\n\nprint(_is_prepared(1))\n")
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R5", "types.py"), "R5 fired on an aliased import"


# Run the case in a disposable directory to isolate filesystem state.
def test_r5_vendor_and_js_test_files_skipped(tmp_path):
    """R5: vendored third-party code and JS test files are not the
    project's own dead code (chalk's vendor/ansi-styles helper,
    `is`' test helper)."""
    _write(tmp_path, "vendor/util.js", "const wrap = code => code;\n")
    _write(tmp_path, "test/util.test.js", "function helper() {\n  return 1;\n}\n")
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R5"), f"R5 fired on vendor/test code: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r5_is_low_with_public_api_warning(tmp_path):
    """R5: what is left after the public-API checks is downgraded to
    Low, and the message says honestly that it may be public API
    for downstream users rather than dead code."""
    _write(
        tmp_path, "a.py",
        "def never_called():\n    return 2\n",
    )
    findings = _run(tmp_path)
    r5 = _rule_ids(findings, "R5", "a.py")
    assert r5, "R5 did not fire on a genuinely uncalled function"
    assert r5[0].severity == "Low", f"R5 severity is {r5[0].severity}, expected Low"
    assert "public API" in r5[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_b4_setup_py_setuptools_not_flagged(tmp_path):
    """B4: setup.py runs with setuptools by definition — the build
    backend provides it, so it is never a missing module."""
    _write(tmp_path, "setup.py", "from setuptools import setup\n\n\nsetup()\n")
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B4"), f"B4 fired on setuptools in setup.py: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_b4_docs_conf_py_theme_not_flagged(tmp_path):
    """B4: a Sphinx docs config (docs/conf.py) imports its theme
    package, an optional docs-only dependency, not project code."""
    _write(
        tmp_path, "docs/conf.py",
        "import pallets_sphinx_themes\n\n"
        "from pallets_sphinx_themes import get_version\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B4"), f"B4 fired on a docs theme import: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_b4_import_of_vendored_module_not_flagged(tmp_path):
    """B4: excluding a vendored file from the rule run must not make
    an import of it read as missing. fmt's release.py imports its
    vendored support/docopt.py; after the vendored exclusion the
    re-scan reported B4 'Module docopt ... does not exist' — the
    file exists on disk, so B4 must resolve against every file in
    the working copy (all_files), not just the files rules run on.
    A genuinely missing import in the same project still fires."""
    _write(tmp_path, "support/docopt.py",
           "# Copyright (c) 2013 Vladimir Keleshev\n"
           "# This file is a copy of the docopt library.\n"
           "def docopt(doc):\n    return {}\n")
    _write(tmp_path, "release.py",
           "import docopt\nimport definitely_not_a_real_module_xyz\n\n\nprint(docopt.docopt('usage'))\n")
    files = input_mod.discover_files(tmp_path)
    assert [p.as_posix() for p in files] == ["release.py"], \
        f"vendored file in rule run: {files}"
    all_files = input_mod.discover_files(tmp_path, include_vendored=True)
    table = symbol_table.build(tmp_path, files, all_files=all_files)
    findings = rules.run_all(tmp_path, files, table)
    b4 = _rule_ids(findings, "B4", "release.py")
    assert all("definitely_not_a_real_module_xyz" in f.message for f in b4), \
        f"B4 fired on the vendored docopt import: {findings}"
    assert b4, "B4 did not fire on the genuinely missing import"


# Run the case in a disposable directory to isolate filesystem state.
def test_b1_js_dirname_is_a_known_global(tmp_path):
    """R1 (JS): __dirname/__filename in CommonJS are provided by the
    runtime, like Python's __file__ — not undefined names."""
    _write(
        tmp_path, "a.js",
        "const path = require('path');\n"
        "const here = path.join(__dirname, 'x');\n"
        "const file = __filename;\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R1"), f"R1 fired on __dirname/__filename: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_b2_redefine_after_use_does_not_fire(tmp_path):
    """B2: redefining a throwaway helper AFTER using it (test code
    defining `def test(): ...` then assertRaises(..., test) then
    redefining it) loses nothing — only a repeat that shadows an
    UNUSED definition is flagged."""
    _write(
        tmp_path, "a.py",
        "def run():\n"
        "    def test():\n"
        "        raise ValueError('one')\n"
        "    check(test)\n\n"
        "    def test():\n"
        "        raise ValueError('two')\n"
        "    check(test)\n\n\n"
        "def check(f):\n"
        "    return f\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B2"), f"B2 fired on redefine-after-use: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_b2_decorated_first_definition_does_not_fire(tmp_path):
    """B2: when the first definition is decorated (a route/command
    handler registered by its decorator at definition time),
    rebinding the name afterwards loses nothing — each definition
    already took effect."""
    _write(
        tmp_path, "a.py",
        "def route(path):\n"
        "    def wrap(f):\n"
        "        return f\n"
        "    return wrap\n\n\n"
        "@route('/one')\n"
        "def handler():\n"
        "    return 1\n\n\n"
        "@route('/two')\n"
        "def handler():\n"
        "    return 2\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B2"), f"B2 fired on decorated redefinition: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_b2_underscore_redefinition_does_not_fire(tmp_path):
    """B2: `_` is the conventional throwaway name; redefining it is
    never a duplicate."""
    _write(
        tmp_path, "a.py",
        "def _():\n    return 1\n\n\ndef _():\n    return 2\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B2"), f"B2 fired on `_` redefinition: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_b3_builtin_set_not_checked_against_method(tmp_path):
    """B3: a call to the builtin set() is never checked against a
    method of the same name in the file (requests' cookies.py:
    `set(kwargs)` vs the RequestCookieJar.set method)."""
    _write(
        tmp_path, "a.py",
        "class Jar:\n    def set(self, name, value, domain):\n        return name\n\n\n"
        "def keys(kwargs):\n    return set(kwargs)\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B3"), f"B3 fired on builtin set(): {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_b3_imported_name_not_checked(tmp_path):
    """B3: a name imported into the file (click's shell_complete,
    imported from .shell_completion) resolves to the import, not to
    same-file methods of that name."""
    _write(tmp_path, "impl.py", "def shell_complete(a, b, c, d, e):\n    return a\n")
    _write(
        tmp_path, "a.py",
        "from impl import shell_complete\n\n\n"
        "class C:\n    def shell_complete(self, ctx, incomplete):\n        return []\n\n\n"
        "def main():\n    return shell_complete(1, 2, 3, 4, 5)\n\n\nmain()\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B3"), f"B3 fired on an imported name: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_b3_parameter_call_not_checked(tmp_path):
    """B3: calling a parameter of the enclosing function (click's
    `callback(ctx)` where callback is a parameter of
    custom_version_option) is not a call to a nested definition of
    the same name elsewhere in the file."""
    _write(
        tmp_path, "a.py",
        "def other(callback):\n    return callback(1)\n\n\n"
        "def make():\n"
        "    def callback(ctx, param, value):\n"
        "        return ctx\n"
        "    return callback\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B3"), f"B3 fired on a parameter call: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_b3_genuine_same_file_mismatch_still_fires(tmp_path):
    """B3: a top-level function in the same file called with the wrong
    number of arguments is still flagged — the builtin/import/
    parameter fixes must not hide a real mismatch."""
    _write(
        tmp_path, "a.py",
        "def greet(name):\n    return name\n\n\ndef main():\n    return greet('a', 'b')\n\n\nmain()\n",
    )
    findings = _run(tmp_path)
    assert _rule_ids(findings, "B3", "a.py"), "B3 did not fire on a genuine mismatch"


# Run the case in a disposable directory to isolate filesystem state.
def test_b6_deliberate_zero_in_test_file_skipped(tmp_path):
    """B6: a literal division by zero in a test file is deliberate —
    tests divide by zero on purpose to trigger the error path
    (bottle's `lambda: 1/0` expecting a 500). The same code in a
    real file is still flagged."""
    _write(tmp_path, "test_x.py", "def test_zero():\n    return 1 / 0\n")
    _write(tmp_path, "real.py", "def compute():\n    return 1 / 0\n")
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B6", "test_x.py"), "B6 fired in a test file"
    assert _rule_ids(findings, "B6", "real.py"), "B6 did not fire in a real file"


# Run the case in a disposable directory to isolate filesystem state.
def test_b5_yield_after_raise_not_flagged(tmp_path):
    """B5: a bare `yield` after a raise never runs, but its presence
    is what makes the function a generator — the standard idiom,
    not unreachable dead code."""
    _write(
        tmp_path, "a.py",
        "def gen():\n    raise RuntimeError('fails')\n    yield\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "B5"), f"B5 fired on a generator-marking yield: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_and_r4_work_under_a_wrapper_directory(tmp_path):
    """R2/R4: a project extracted from a ZIP lives under a wrapper
    folder (files are 'proj/main.py', imports say 'helpers') — local
    imports must still resolve by suffix, or the import graph sees
    every file as unconnected and R2 (wrong args) and R4 (circular
    import) silently stop firing in exactly the zipped-sample scans
    the README documents."""
    _write(tmp_path, "proj/helpers.py", "from db import connect\n\n\ndef greet(name):\n    return name\n")
    _write(tmp_path, "proj/db.py", "from helpers import greet\n\n\ndef connect():\n    return greet('x')\n")
    _write(
        tmp_path, "proj/main.py",
        "from helpers import greet\n\n\ndef main():\n    return greet('a', 'b')\n\n\nmain()\n",
    )
    findings = _run(tmp_path)
    assert _rule_ids(findings, "R2", "proj/main.py"), \
        f"R2 did not fire under a wrapper directory: {findings}"
    assert _rule_ids(findings, "R4", "proj/helpers.py") or _rule_ids(findings, "R4"), \
        f"R4 did not fire under a wrapper directory: {findings}"


# --- Regression tests for the 2026-12-01 round-2 R3/R4 fixes ---


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_overload_definitions_do_not_fire(tmp_path):
    """R3: @overload signatures are one function, not duplicates — only
    the implementations can collide. Two overloads + one implementation
    in lib.py against one definition in app.py, brought into one
    namespace by a star import, is one collision, not three."""
    _write(
        tmp_path, "lib.py",
        "from typing import overload\n\n\n"
        "@overload\ndef edit(path: str) -> str: ...\n\n\n"
        "@overload\ndef edit(path: str, mode: str) -> str: ...\n\n\n"
        "def edit(path, mode=None):\n    return path\n\n\n"
        "def helper():\n    return 1\n",
    )
    _write(
        tmp_path, "app.py",
        "from lib import *\n\n\n"
        "def edit(path):\n    return path\n\n\n"
        "print(helper())\nprint(edit('x'))\n",
    )
    findings = _run(tmp_path)
    r3 = _rule_ids(findings, "R3")
    assert len(r3) == 1, f"expected exactly one R3 (the implementations), got {r3}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_ts_overload_signatures_do_not_fire(tmp_path):
    """R3: TypeScript overload signatures (no body) are one function,
    not duplicates — same rule as Python @overload, via the Tree-sitter
    tree (a signature has no statement_block). The import binds edit
    itself next to the local definition (a duplicate declaration), so
    the implementations really collide: exactly one finding."""
    _write(
        tmp_path, "a.ts",
        "export function edit(path: string): string;\n"
        "export function edit(path: string, mode: string): string;\n"
        "export function edit(path: string, mode?: string): string {\n"
        "  return path;\n}\n\n"
        "export function helper(): number {\n  return 1;\n}\n",
    )
    _write(
        tmp_path, "b.ts",
        "import { edit, helper } from './a';\n\n"
        "export function edit(path: string): string {\n"
        "  return path;\n}\n\n"
        "console.log(helper());\nconsole.log(edit('x'));\n",
    )
    findings = _run(tmp_path)
    r3 = _rule_ids(findings, "R3")
    assert len(r3) == 1, f"expected exactly one R3 (the implementations), got {r3}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_test_files_do_not_fire(tmp_path):
    """R3: same-named test functions in different test files never hide
    each other — pytest collects them per file (click's
    test_deprecated_* in test_options.py vs test_arguments.py)."""
    _write(
        tmp_path, "tests/test_options.py",
        "ENV = True\n\n\ndef test_deprecated():\n    assert ENV\n",
    )
    _write(
        tmp_path, "tests/test_arguments.py",
        "from test_options import ENV\n\n\n"
        "def test_deprecated():\n    assert ENV\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R3"), "R3 fired on test functions"


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_transitive_only_connection_does_not_fire(tmp_path):
    """R3: a standalone script that imports a package and defines the
    same name as a module inside it is not a collision — the script
    never imports that module directly (click's example commands vs
    the library functions they demonstrate)."""
    _write(tmp_path, "pkg/__init__.py", "from .lib import helper\n")
    _write(
        tmp_path, "pkg/lib.py",
        "def edit(path):\n    return path\n\n\ndef helper():\n    return 1\n",
    )
    _write(
        tmp_path, "demo.py",
        "import pkg\n\n\ndef edit(path):\n    return path\n\n\n"
        "print(pkg.helper())\nprint(edit('x'))\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R3"), (
        "R3 fired on a transitive-only connection"
    )


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_wrapper_definition_does_not_fire(tmp_path):
    """R3: a file that defines a name AND imports it from another file
    is a deliberate wrapper, not a duplicate — click's termui.getchar
    lazily imports _termui_impl.getchar (here aliased as ``f``)."""
    _write(
        tmp_path, "impl.py",
        "def getchar():\n    return 'x'\n\n\ndef helper():\n    return 1\n",
    )
    _write(
        tmp_path, "api.py",
        "from impl import helper\n\n\n"
        "def getchar():\n"
        "    from impl import getchar as f\n"
        "    return f()\n\n\n"
        "print(helper())\nprint(getchar())\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R3"), "R3 fired on a wrapper definition"


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_shared_importer_fires(tmp_path):
    """R3: a file that imports the same name from two files gets one
    definition and silently loses the other — a real collision even
    though the two defining files never import each other."""
    _write(tmp_path, "a.py", "def name():\n    return 'a'\n")
    _write(tmp_path, "b.py", "def name():\n    return 'b'\n")
    _write(
        tmp_path, "c.py",
        "from a import name as name_a\nfrom b import name\n\n\n"
        "print(name_a())\nprint(name())\n",
    )
    findings = _run(tmp_path)
    r3 = _rule_ids(findings, "R3")
    assert len(r3) == 1, f"expected one R3 on the shared importer, got {r3}"
    assert "a.py" in r3[0].message and "b.py" in r3[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_star_import_shared_importer_fires(tmp_path):
    """R3: ``from x import *`` from two files that both define a name
    hides one of them in the importing file."""
    _write(tmp_path, "a.py", "def name():\n    return 'a'\n")
    _write(tmp_path, "b.py", "def name():\n    return 'b'\n")
    _write(
        tmp_path, "c.py",
        "from a import *\nfrom b import *\n\n\nprint(name())\n",
    )
    findings = _run(tmp_path)
    r3 = _rule_ids(findings, "R3")
    assert len(r3) == 1, f"expected one R3 on the star importer, got {r3}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r4_type_checking_cycle_does_not_fire(tmp_path):
    """R4: a cycle that runs through ``if TYPE_CHECKING:`` imports is
    not a runtime cycle — those imports are erased before the code
    runs (requests' _types/auth/models cycles)."""
    _write(
        tmp_path, "a.py",
        "from typing import TYPE_CHECKING\n\n\n"
        "if TYPE_CHECKING:\n    from b import Helper\n\n\n"
        "def make():\n    return 1\n",
    )
    _write(
        tmp_path, "b.py",
        "from a import make\n\n\nclass Helper:\n    pass\n\n\nprint(make())\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R4"), "R4 fired on a TYPE_CHECKING cycle"


# Run the case in a disposable directory to isolate filesystem state.
def test_r4_lazy_cycle_does_not_fire(tmp_path):
    """R4: a cycle through a function-level (deferred) import is not a
    runtime import cycle."""
    _write(
        tmp_path, "a.py",
        "def load():\n    from b import Helper\n    return Helper()\n\n\n"
        "def make():\n    return 1\n",
    )
    _write(
        tmp_path, "b.py",
        "from a import make\n\n\nclass Helper:\n    pass\n\n\nprint(make())\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R4"), "R4 fired on a lazy-import cycle"


# Run the case in a disposable directory to isolate filesystem state.
def test_r4_real_cycle_still_fires(tmp_path):
    """R4: a genuine top-level import cycle still fires."""
    _write(tmp_path, "a.py", "from b import Helper\n\n\ndef make():\n    return 1\n")
    _write(
        tmp_path, "b.py",
        "from a import make\n\n\nclass Helper:\n    pass\n\n\nprint(make())\n",
    )
    findings = _run(tmp_path)
    r4 = _rule_ids(findings, "R4")
    assert len(r4) == 1, f"expected one R4 on a real cycle, got {r4}"
    assert "Circular import" in r4[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_resolve_stdlib_import_not_local(tmp_path):
    """The resolver must not map an absolute stdlib import to a
    project file of the same name: ``from types import X`` inside a
    package is stdlib, not src/click/types.py."""
    from codescope.rules import _resolve_local_import
    from codescope.symbol_table import Import

    files = ["src/click/_compat.py", "src/click/types.py"]
    stdlib = Import(
        module="types", file="src/click/_compat.py", line=10,
        is_local=True, names=["TracebackType"],
        source_names=["TracebackType"],
    )
    assert _resolve_local_import(
        "src/click/_compat.py", stdlib, None, files) is None
    local = Import(
        module="click.types", file="src/click/_compat.py", line=10,
        is_local=True, names=["X"], source_names=["X"],
    )
    assert _resolve_local_import(
        "src/click/_compat.py", local, None, files) == "src/click/types.py"


# Run the case in a disposable directory to isolate filesystem state.
def test_resolve_dot_import_submodule(tmp_path):
    """``from . import submodule`` resolves to the submodule file, not
    the package __init__ (requests' ``from . import _types``)."""
    from codescope.rules import _resolve_local_import
    from codescope.symbol_table import Import

    files = ["pkg/__init__.py", "pkg/_types.py", "pkg/models.py"]
    imp = Import(
        module="", file="pkg/models.py", line=38, is_local=True,
        names=["_t"], source_names=["_types"], level=1,
    )
    assert _resolve_local_import(
        "pkg/models.py", imp, None, files) == "pkg/_types.py"


# --- Regression tests: JS destructuring (2026-12-01, 12-language test) ---


# Run the case in a disposable directory to isolate filesystem state.
def test_r1_js_object_destructuring_does_not_fire(tmp_path):
    """R1 (JS): names bound by object destructuring (`const {a, b} = x`)
    are defined. The old walk only handled a plain-identifier
    declarator, so meow's `isRequired` — bound at `const {choices,
    isRequired} = flagValue` and used two lines later — read as
    undefined (false R1)."""
    _write(
        tmp_path, "validate.js",
        "const flagValue = {choices: [], isRequired: true};\n"
        "const {choices, isRequired} = flagValue;\n"
        "if (isRequired) {\n  console.log(choices.length);\n}\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R1"), f"R1 fired on destructured names: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r1_js_destructuring_rename_default_rest(tmp_path):
    """R1 (JS): `{a: b, c = 1, ...rest}` binds `b`, `c` and `rest`."""
    _write(
        tmp_path, "a.js",
        "const obj = {a: 1, c: 2};\n"
        "const {a: b, c = 1, ...rest} = obj;\n"
        "console.log(b, c, rest);\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R1"), f"R1 fired on renamed/default/rest bindings: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r1_js_destructuring_key_is_not_a_binding(tmp_path):
    """`const {a: b} = x` binds `b`, NOT the key `a` — calling `a`
    afterwards is still undefined and must fire R1."""
    _write(tmp_path, "a.js", "const obj = {a: 1};\nconst {a: b} = obj;\na(1);\n")
    findings = _run(tmp_path)
    assert _rule_ids(findings, "R1", "a.js"), "R1 did not fire on a destructuring key called as a function"


# Run the case in a disposable directory to isolate filesystem state.
def test_r1_js_array_and_nested_destructuring(tmp_path):
    """R1 (JS): array patterns (`const [x, , y] = arr`) and nested
    object patterns (`const {n: {m}} = deep`) bind their names."""
    _write(
        tmp_path, "a.js",
        "const arr = [1, 2];\nconst [x, , y] = arr;\n"
        "const deep = {n: {m: 3}};\nconst {n: {m}} = deep;\nconsole.log(x, y, m);\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R1"), f"R1 fired on array/nested destructuring: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r1_js_destructured_parameter_does_not_fire(tmp_path):
    """R1/R2 (JS): a destructured parameter (`function f({a, b})`)
    binds `a` and `b`, and a one-argument call to it is the right
    arity — the old code recorded no parameters at all, so the call
    looked wrong-counted and the names looked undefined."""
    _write(
        tmp_path, "a.js",
        "function show({name, age}) {\n  console.log(name, age);\n}\nshow({name: 'x', age: 1});\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R1"), f"R1 fired on a destructured parameter: {findings}"
    assert not _rule_ids(findings, "R2"), f"R2 fired on a one-argument destructured call: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r1_js_regex_fallback_destructuring(tmp_path):
    """The regex fallback (files Tree-sitter cannot parse) binds
    destructured names too — same cases as the Tree-sitter path."""
    from codescope.symbol_table import SymbolTable, _collect_js_regex

    table = SymbolTable()
    _collect_js_regex(
        table, "a.js",
        "const {a, b: c, d = 1, ...e} = obj;\n"
        "const [x, , y] = arr;\nconsole.log(a, c, d, e, x, y);\n",
    )
    assert {"a", "c", "d", "e", "x", "y"} <= table.variables["a.js"]
    assert "b" not in table.variables["a.js"], "a destructuring key was bound as a name"


# Run the case in a disposable directory to isolate filesystem state.
def test_r1_js_for_of_destructuring_does_not_fire(tmp_path):
    """R1 (JS): `for (const [a, b] of xs)` and `for (const {a} of xs)`
    bind their names — the pattern is a direct child of the for-in
    statement (no variable_declarator wraps it), so the declarator
    fix never saw it. Ky's `guard`, `send`, `build`, `compress`,
    `formatDate`, `takeBody` and `makeHookResult` all read as
    undefined before this fix."""
    _write(
        tmp_path, "a.js",
        "const cases = [[1, x => x], [2, y => y]];\n"
        "for (const [label, build] of cases) {\n  build(label);\n}\n"
        "const objs = [{send: s => s}];\n"
        "for (const {send} of objs) {\n  send(1);\n}\n"
        "for (const item of [1, 2]) {\n  console.log(item);\n}\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R1"), f"R1 fired on for-of bindings: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r1_js_method_parameter_does_not_fire(tmp_path):
    """R1 (JS): a class/object method's parameters are defined — the
    walk had no method_definition branch at all, so ky's
    `createBodyPromise` and `operation` (method parameters) read as
    undefined."""
    _write(
        tmp_path, "a.js",
        "class Ky {\n"
        "  async race(createBodyPromise) {\n"
        "    return createBodyPromise();\n"
        "  }\n"
        "}\n"
        "const handlers = {\n"
        "  async send(transport) {\n"
        "    return transport;\n"
        "  },\n"
        "};\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R1"), f"R1 fired on a method parameter: {findings}"


# Run the case in a disposable directory to isolate filesystem state.
def test_r1_js_catch_destructuring_does_not_fire(tmp_path):
    """R1 (JS): `catch ({message})` binds `message`."""
    _write(
        tmp_path, "a.js",
        "try {\n  throw new Error('x');\n} catch ({message}) {\n  console.log(message);\n}\n",
    )
    findings = _run(tmp_path)
    assert not _rule_ids(findings, "R1"), f"R1 fired on a catch binding: {findings}"
