# Pytest regression coverage for input, parser, rules, symbol_table. Fixtures supply the inputs.
# Tests return no value and report mismatches through assertions.
"""Regression tests for the round-3 audit, stream A (own rules).

Round 3 verified findings on 10 fresh repos (starlette, attrs, koa,
lodash, got, rack among them). The own-rule root causes, each pinned
here in BOTH directions (the false shape must not fire; the true
shape must still fire at the same severity):

- SYNTAX Critical on intentional placeholder fixtures under test/
  (rack) and on valid TS ``export type * from`` (got).
- Python scope model (attrs): match capture bindings, the implicit
  ``__class__`` cell, the ``reveal_type`` type-checker builtin, and
  hypothesis ``@composite`` injected first parameters (B1/R1/B3/R2).
- R3 fired on hypothetical shadowing with no import of the name
  (starlette benchmarks, attrs sibling public APIs).
- R10 fired on example.com / testserver URLs and test-fixture
  version strings (got, starlette).
- R2 JS (koa): a trailing parameter used only conditionally is
  optional; a call to a local parameter shadowing a same-named
  function resolves to the parameter.
- R1 JS host globals (lodash): Web Worker ``importScripts`` and
  PhantomJS ``callPhantom``.
"""
from pathlib import Path

from codescope import input as input_mod
from codescope import rules, symbol_table
from codescope.parser import parse_js


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by test_undefined_call_still_fires_r1, test_r3_shared_importer_still_fires. Inputs: root,
# name, text. Returns None. Writes files.
def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


# Collect analysis results for the fixture so assertions can compare locations and rule decisions.
# Called by test_undefined_call_still_fires_r1, test_r3_shared_importer_still_fires. Inputs: root.
# Returns run_all result.
def _run(root: Path):
    files = input_mod.discover_files(root)
    table = symbol_table.build(root, files)
    return rules.run_all(root, files, table)


# Called by test_undefined_call_still_fires_r1, test_r3_shared_importer_still_fires. Inputs:
# findings, rule_id, file. Returns list.
def _ids(findings, rule_id, file=None):
    return [
        f for f in findings
        if f.rule_id == rule_id and (file is None or f.file == file)
    ]


# ---------------------------------------------------------------------------
# 1a. SYNTAX: context cap like every own rule; production stays Critical.
# ---------------------------------------------------------------------------


# Run the case in a disposable directory to isolate filesystem state.
def test_syntax_placeholder_fixture_capped_low(tmp_path):
    """Superseded phase 2b: an intentional static-file placeholder
    under test assets is fixture DATA, not a defect at any
    severity — it drops. Actual test SOURCE that does not parse
    stays Low and labelled (both directions)."""
    _write(tmp_path, "test/cgi/assets/folder/test.js", "### TestFile ###\n")
    _write(tmp_path, "test/cgi/assets/javascripts/app.js",
           "### TestFile ###\n")
    _write(tmp_path, "test/test_broken.py", "def broken(:\n")
    syntax = _ids(_run(tmp_path), "SYNTAX")
    assert len(syntax) == 1, syntax
    assert syntax[0].file == "test/test_broken.py"
    assert syntax[0].severity == "Low", syntax
    assert "[test-context: severity capped at Low]" in syntax[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_syntax_production_stays_critical(tmp_path):
    """The same unparseable content in production code is Critical,
    with no context label."""
    _write(tmp_path, "src/app.js", "### TestFile ###\n")
    _write(tmp_path, "src/broken.py", "def broken(:\n")
    syntax = _ids(_run(tmp_path), "SYNTAX")
    assert len(syntax) == 2, syntax
    assert all(f.severity == "Critical" for f in syntax), syntax
    assert all("context: severity capped" not in f.message
               for f in syntax), syntax


# Run the case in a disposable directory to isolate filesystem state.
def test_syntax_fixture_and_example_contexts_capped(tmp_path):
    """Superseded phase 2b: a broken file under fixtures/ is
    fixture data and drops; example code and a test-source file
    inside fixtures/ stay Low (both directions)."""
    _write(tmp_path, "fixtures/broken.py", "def broken(:\n")
    _write(tmp_path, "fixtures/test_helper.py", "def broken(:\n")
    _write(tmp_path, "examples/demo.js", "const = ;\n")
    syntax = _ids(_run(tmp_path), "SYNTAX")
    assert {f.file for f in syntax} == {
        "fixtures/test_helper.py", "examples/demo.js"}, syntax
    assert all(f.severity == "Low" for f in syntax), syntax


# ---------------------------------------------------------------------------
# 1b. export type * / export type {X} / export * as ns re-exports.
# ---------------------------------------------------------------------------


# Check that export type star parses.
def test_export_type_star_parses():
    for src in (
        "export type * from './types.js';\n",
        "export type * as ns from './types.js';\n",
        "export type {Thing} from './types.js';\n",
        "export * as ns from './types.js';\n",
        "export * from './types.js';\n",
        "export {type Thing, make} from './types.js';\n",
    ):
        _tree, error = parse_js("index.ts", src)
        assert error is None, (src, error)


# Run the case in a disposable directory to isolate filesystem state.
def test_export_type_star_no_syntax_and_reexport_resolves(tmp_path):
    """A barrel file of re-exports: no SYNTAX, and every source
    module is recorded as a dependency so the import graph sees it."""
    _write(tmp_path, "src/types.ts",
           "export interface Thing { id: number }\n"
           "export function makeThing(): Thing { return { id: 1 }; }\n")
    _write(tmp_path, "src/index.ts",
           "export type * from './types.js';\n"
           "export type {Thing} from './types.js';\n"
           "export * as typesNs from './types.js';\n"
           "export {makeThing} from './types.js';\n")
    files = input_mod.discover_files(tmp_path)
    table = symbol_table.build(tmp_path, files)
    findings = rules.run_all(tmp_path, files, table)
    assert not _ids(findings, "SYNTAX"), findings
    reexports = [imp for imp in table.imports.get("src/index.ts", [])
                 if imp.is_reexport]
    assert len(reexports) == 4, table.imports
    assert all(imp.module == "./types.js" for imp in reexports)
    # The re-exported definition counts as used (not dead, R5) and
    # the barrel is a reverse-importer of the source module.
    assert not _ids(findings, "R5", "src/types.ts"), findings
    assert "src/index.ts" in table.reverse_imports.get(
        "src/types.ts", set())


# Check that real TS syntax error still fires.
def test_real_ts_syntax_error_still_fires(tmp_path):
    _write(tmp_path, "src/index.ts",
           "export type * from './types.js';\nconst broken = ;\n")
    syntax = _ids(_run(tmp_path), "SYNTAX")
    assert len(syntax) == 1 and syntax[0].severity == "Critical", syntax


# ---------------------------------------------------------------------------
# 2. Python scope model: match captures, __class__, reveal_type, composite.
# ---------------------------------------------------------------------------


# Run the case in a disposable directory to isolate filesystem state.
def test_match_capture_bindings_are_defined(tmp_path):
    """case C(a): / case C(a=a, b=b): bind a and b (positional,
    keyword, star and mapping-rest captures alike)."""
    _write(tmp_path, "app.py",
           "class C:\n"
           "    __match_args__ = ('a', 'b')\n"
           "    def __init__(self, a=0, b=0):\n"
           "        self.a = a\n"
           "        self.b = b\n"
           "\n"
           "\n"
           "def check(value):\n"
           "    match value:\n"
           "        case C(a):\n"
           "            return a\n"
           "        case C(a=x, b=y):\n"
           "            return x + y\n"
           "        case [first, *rest]:\n"
           "            return first, rest\n"
           "        case {'k': item, **extra}:\n"
           "            return item, extra\n"
           "        case _:\n"
           "            return None\n"
           "\n"
           "\n"
           "print(check(C(1, 2)))\n")
    assert not _ids(_run(tmp_path), "B1"), _run(tmp_path)


# Run the case in a disposable directory to isolate filesystem state.
def test_match_unbound_name_still_fires_b1(tmp_path):
    """A name no capture pattern binds is still undefined, in the
    case body and in the guard."""
    _write(tmp_path, "app.py",
           "def check(value):\n"
           "    match value:\n"
           "        case [first] if missing_guard:\n"
           "            return first + missing_name\n"
           "        case _:\n"
           "            return None\n"
           "\n"
           "\n"
           "print(check([1]))\n")
    b1 = _ids(_run(tmp_path), "B1")
    names = {f.message.split("'")[1] for f in b1}
    assert names == {"missing_guard", "missing_name"}, b1
    assert all(f.severity == "High" for f in b1), b1


# Check that dunder class cell in method is defined.
def test_dunder_class_cell_in_method_is_defined(tmp_path):
    _write(tmp_path, "app.py",
           "class Base:\n"
           "    pass\n"
           "\n"
           "\n"
           "class Child(Base):\n"
           "    def who(self):\n"
           "        return __class__\n"
           "\n"
           "    def via_closure(self):\n"
           "        def inner():\n"
           "            return __class__\n"
           "        return inner()\n"
           "\n"
           "\n"
           "print(Child().who())\n")
    assert not _ids(_run(tmp_path), "B1"), _run(tmp_path)


# Run the case in a disposable directory to isolate filesystem state.
def test_dunder_class_outside_method_still_fires_b1(tmp_path):
    """__class__ at module level / in a plain function is a real
    NameError and stays B1 High."""
    _write(tmp_path, "app.py",
           "def plain():\n"
           "    return __class__\n"
           "\n"
           "\n"
           "print(plain())\n")
    b1 = _ids(_run(tmp_path), "B1")
    assert len(b1) == 1 and b1[0].severity == "High", b1


# Check that reveal type is type checker builtin.
def test_reveal_type_is_type_checker_builtin(tmp_path):
    _write(tmp_path, "example.py",
           "class Define:\n"
           "    def __init__(self, a):\n"
           "        self.a = a\n"
           "\n"
           "\n"
           "d = Define(1)\n"
           "reveal_type(Define.__init__)\n"
           "reveal_type(d.a)\n")
    findings = _run(tmp_path)
    assert not _ids(findings, "R1"), findings
    assert not _ids(findings, "B1"), findings


# Check that undefined call still fires R1.
def test_undefined_call_still_fires_r1(tmp_path):
    _write(tmp_path, "app.py", "print(ghost_function(1))\n")
    r1 = _ids(_run(tmp_path), "R1")
    assert len(r1) == 1 and r1[0].severity == "High", r1


# Run the case in a disposable directory to isolate filesystem state.
def test_composite_injected_draw_not_required(tmp_path):
    """@st.composite: draw is injected, so 0-argument calls (same
    file B3 and cross-file R2) are correct."""
    _write(tmp_path, "strategies.py",
           "import hypothesis.strategies as st\n"
           "\n"
           "\n"
           "@st.composite\n"
           "def simple_classes(draw, slots=None):\n"
           "    return draw(st.integers()), slots\n"
           "\n"
           "\n"
           "@st.composite\n"
           "def simple_attrs(draw):\n"
           "    return draw(simple_classes())\n"
           "\n"
           "\n"
           "combined = simple_attrs() | simple_classes(slots=True)\n"
           "print(combined)\n")
    _write(tmp_path, "test_make.py",
           "from strategies import simple_classes\n"
           "\n"
           "\n"
           "def test_it():\n"
           "    return simple_classes()\n")
    findings = _run(tmp_path)
    assert not _ids(findings, "B3"), findings
    assert not _ids(findings, "R2"), findings


# Run the case in a disposable directory to isolate filesystem state.
def test_composite_wrong_arg_count_still_fires(tmp_path):
    """Too many arguments to a composite function still fire, and a
    plain function's required parameter is still required."""
    _write(tmp_path, "strategies.py",
           "import hypothesis.strategies as st\n"
           "\n"
           "\n"
           "@st.composite\n"
           "def simple_classes(draw, slots=None):\n"
           "    return draw(st.integers()), slots\n"
           "\n"
           "\n"
           "def plain(needed):\n"
           "    return needed\n"
           "\n"
           "\n"
           "print(simple_classes(1, 2, 3), plain())\n")
    b3 = _ids(_run(tmp_path), "B3")
    assert len(b3) == 2, b3
    assert all(f.severity == "Medium" for f in b3), b3


# ---------------------------------------------------------------------------
# 3. R3: an actual import collision is required.
# ---------------------------------------------------------------------------


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_sibling_public_apis_no_shadowing_import(tmp_path):
    """Two intentional same-name public APIs in sibling modules;
    one imports a DIFFERENT name from the other. Nothing is hidden."""
    _write(tmp_path, "converters.py",
           "def default_if_none(value):\n"
           "    return value\n"
           "\n"
           "\n"
           "def optional(converter):\n"
           "    return converter\n")
    _write(tmp_path, "validators.py",
           "from converters import default_if_none\n"
           "\n"
           "\n"
           "def optional(validator):\n"
           "    return default_if_none(validator)\n"
           "\n"
           "\n"
           "print(optional(1))\n")
    assert not _ids(_run(tmp_path), "R3"), _run(tmp_path)


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_connected_but_name_never_imported(tmp_path):
    """Connected files, same helper name, but the import binds other
    names only — the hypothetical shadowing must not fire (JS too)."""
    _write(tmp_path, "utils.js",
           "export function double(n) {\n  return n * 2;\n}\n"
           "export function formatDate(d) {\n  return String(d);\n}\n")
    _write(tmp_path, "app.js",
           "import { double } from './utils.js';\n"
           "function formatDate(d) {\n  return String(d);\n}\n"
           "console.log(double(2), formatDate(1));\n")
    assert not _ids(_run(tmp_path), "R3"), _run(tmp_path)


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_star_import_collision_still_fires(tmp_path):
    """from x import * binds every public name of x, including the
    one also defined locally: one definition really hides the other."""
    _write(tmp_path, "utils.py",
           "def double(x):\n"
           "    return x * 2\n"
           "\n"
           "\n"
           "def format_date(d):\n"
           "    return str(d)\n")
    _write(tmp_path, "app.py",
           "from utils import *\n"
           "\n"
           "\n"
           "def format_date(d):\n"
           "    return str(d)\n"
           "\n"
           "\n"
           "print(double(2), format_date(1))\n")
    r3 = _ids(_run(tmp_path), "R3")
    assert len(r3) == 1 and r3[0].severity == "Medium", r3


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_js_import_binding_collision_still_fires(tmp_path):
    """import {formatDate} next to a local function formatDate is a
    duplicate declaration — a real collision."""
    _write(tmp_path, "utils.js",
           "export function formatDate(d) {\n  return String(d);\n}\n")
    _write(tmp_path, "app.js",
           "import { formatDate } from './utils.js';\n"
           "function formatDate(d) {\n  return String(d);\n}\n"
           "console.log(formatDate(1));\n")
    r3 = _ids(_run(tmp_path), "R3")
    assert len(r3) == 1 and r3[0].severity == "Medium", r3


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_shared_importer_still_fires(tmp_path):
    """Importing the same name from both defining files hides one."""
    _write(tmp_path, "a.py", "def name():\n    return 'a'\n")
    _write(tmp_path, "b.py", "def name():\n    return 'b'\n")
    _write(tmp_path, "c.py",
           "from a import name\nfrom b import name\n"
           "print(name())\n")
    r3 = _ids(_run(tmp_path), "R3")
    assert len(r3) == 1 and r3[0].severity == "Medium", r3


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_python_named_import_wrapper_still_excused(tmp_path):
    """The deliberate Python wrapper shape stays excused."""
    _write(tmp_path, "impl.py",
           "def getchar():\n    return 'x'\n")
    _write(tmp_path, "termui.py",
           "from impl import getchar\n"
           "\n"
           "\n"
           "def getchar():\n"
           "    return 'y'\n"
           "\n"
           "\n"
           "print(getchar())\n")
    assert not _ids(_run(tmp_path), "R3"), _run(tmp_path)


# ---------------------------------------------------------------------------
# 4. R10: real absolute non-example URLs in production only.
# ---------------------------------------------------------------------------


# Check that R10 example and testserver hosts do not fire.
def test_r10_example_and_testserver_hosts_do_not_fire(tmp_path):
    _write(tmp_path, "client.js",
           "const a = 'https://example.com/api/v1/?page=2';\n"
           "const b = 'https://api.example.com/v1/users';\n"
           "const c = 'http://testserver/api/v1/';\n"
           "const d = 'http://localhost:8000/v1/users';\n"
           "console.log(a, b, c, d);\n")
    assert not _ids(_run(tmp_path), "R10"), _run(tmp_path)


# Run the case in a disposable directory to isolate filesystem state.
def test_r10_test_fixture_version_string_does_not_fire(tmp_path):
    """A reproduced third-party payload in a test fixture is not
    this code calling a v1 API, even on a real host."""
    _write(tmp_path, "tests/test_requests.py",
           "def test_cookie():\n"
           "    cookie = (\n"
           "        '\"authorizeUrl\":\"https://subdomain.okta.com"
           "/oauth2/authServer/v1/authorize\"'\n"
           "    )\n"
           "    assert 'v1' in cookie\n")
    assert not _ids(_run(tmp_path), "R10"), _run(tmp_path)


# Check that R10 production old API url still fires.
def test_r10_production_old_api_url_still_fires(tmp_path):
    _write(tmp_path, "client.js",
           "const data = fetch('https://api.acme.com/v1/users');\n"
           "console.log(data);\n")
    r10 = _ids(_run(tmp_path), "R10")
    assert len(r10) == 1 and r10[0].severity == "Medium", r10


# ---------------------------------------------------------------------------
# 5. R2 JS: guarded trailing parameter; parameter shadowing.
# ---------------------------------------------------------------------------


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_guarded_trailing_param_is_optional(tmp_path):
    """artifact is only used conditionally (directly, and passed
    through to a helper that guards it): omitting it is correct."""
    _write(tmp_path, "bench.js",
           "function reportHeader(run, completed, artifact) {\n"
           "  return [\n"
           "    run.commit ? run.commit : undefined,\n"
           "    artifact ? artifact.id : undefined\n"
           "  ];\n"
           "}\n"
           "function render(run, report, artifact) {\n"
           "  const header = reportHeader(run, report.length, artifact);\n"
           "  return header.concat(report);\n"
           "}\n"
           "module.exports = { render };\n")
    _write(tmp_path, "main.js",
           "const { render } = require('./bench.js');\n"
           "console.log(render({}, []));\n"
           "console.log(render({}, [], { id: 1 }));\n")
    assert not _ids(_run(tmp_path), "R2"), _run(tmp_path)


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_unguarded_trailing_param_still_required(tmp_path):
    """A trailing parameter dereferenced unguarded stays required:
    omitting it still fires R2 High."""
    _write(tmp_path, "bench.js",
           "function render(run, report, artifact) {\n"
           "  return artifact.id + report.length;\n"
           "}\n"
           "module.exports = { render };\n")
    _write(tmp_path, "main.js",
           "const { render } = require('./bench.js');\n"
           "console.log(render({}, []));\n")
    r2 = _ids(_run(tmp_path), "R2")
    assert len(r2) == 1 and r2[0].severity == "High", r2


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_param_shadowing_same_named_function(tmp_path):
    """run(directory) where run is a parameter resolves to the
    parameter, not to the run() defined in another file."""
    _write(tmp_path, "bench.js",
           "function run(command, options) {\n"
           "  return command + options;\n"
           "}\n"
           "module.exports = { run };\n")
    _write(tmp_path, "main.js",
           "const { run: benchRun } = require('./bench.js');\n"
           "function temporaryDirectory(run) {\n"
           "  return run('/tmp/x');\n"
           "}\n"
           "console.log(temporaryDirectory(benchRun));\n")
    assert not _ids(_run(tmp_path), "R2"), _run(tmp_path)


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_imported_function_wrong_args_still_fires(tmp_path):
    """A call to the imported function itself (not shadowed) with
    the wrong argument count still fires."""
    _write(tmp_path, "bench.js",
           "function run(command, options) {\n"
           "  return command + options;\n"
           "}\n"
           "module.exports = { run };\n")
    _write(tmp_path, "main.js",
           "const { run } = require('./bench.js');\n"
           "console.log(run('/tmp/x'));\n")
    r2 = _ids(_run(tmp_path), "R2")
    assert len(r2) == 1 and r2[0].severity == "High", r2


# ---------------------------------------------------------------------------
# 6. R1 JS host globals.
# ---------------------------------------------------------------------------


# Check that R1 worker and phantom host globals.
def test_r1_worker_and_phantom_host_globals(tmp_path):
    _write(tmp_path, "worker.js",
           "addEventListener('message', function (e) {\n"
           "  importScripts('../' + e.data);\n"
           "  postMessage('done');\n"
           "});\n")
    _write(tmp_path, "harness.js",
           "function report(details) {\n"
           "  callPhantom(details);\n"
           "}\n"
           "report({});\n")
    assert not _ids(_run(tmp_path), "R1"), _run(tmp_path)


# Check that R1 undefined JS call still fires.
def test_r1_undefined_js_call_still_fires(tmp_path):
    _write(tmp_path, "app.js", "ghostFunction(1);\n")
    r1 = _ids(_run(tmp_path), "R1")
    assert len(r1) == 1 and r1[0].severity == "High", r1
