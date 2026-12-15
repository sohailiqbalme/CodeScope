# Pytest regression coverage for input, rules, symbol_table. Fixtures supply the inputs. Tests
# return no value and report mismatches through assertions.
"""Regression tests for the 2026-12-12 medium/low audit (own rules).

Round 2 verified every Medium/Low finding on 6 repos. The own-rule
root causes, each pinned here in BOTH directions (the false shape
must not fire; the true shape must still fire):

- R3 ignored module namespaces (flask 4, axios 1 FALSE): decorated
  route/task definitions reached qualified, an underscore-private
  helper nobody imports, and a non-exported JS helper were all
  reported as hiding a same-named definition in a connected file.
- R10 invented an API sunset (express 3, axios 1 FALSE): the
  project's own '/api/v1' route and a '/v1' test-data string were
  reported as old-API usage, uncapped in example/test context.
- R5 missed default-parameter use (axios 1 FALSE): a function used
  as a default parameter value was reported dead; the same
  binding-vs-value confusion hid variable-value and export uses.
- B5 had no test-fixture context (flask 1 WRONG-SEVERITY), and own
  rules in general had none of the test/fixture/example/docs
  severity caps external tools got in round 1.
"""
from pathlib import Path

from codescope import input as input_mod
from codescope import rules, symbol_table


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by test_b5_test_fixture_capped_low, test_r10_v10_and_template_literal. Inputs: root, name,
# text. Returns None. Writes files.
def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


# Collect analysis results for the fixture so assertions can compare locations and rule decisions.
# Called by test_b5_test_fixture_capped_low, test_r10_v10_and_template_literal. Inputs: root.
# Returns run_all result.
def _run(root: Path):
    files = input_mod.discover_files(root)
    table = symbol_table.build(root, files)
    return rules.run_all(root, files, table)


# Called by test_b5_test_fixture_capped_low, test_r10_v10_and_template_literal. Inputs: findings,
# rule_id, file. Returns list.
def _ids(findings, rule_id, file=None):
    return [
        f for f in findings
        if f.rule_id == rule_id and (file is None or f.file == file)
    ]


# ---------------------------------------------------------------------------
# R3: module namespaces — only a definition that can actually enter
# the other file's namespace can collide with the one defined there.
# ---------------------------------------------------------------------------


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_decorated_route_and_task_do_not_fire(tmp_path):
    """A decorated view and a decorated task with the same name,
    reached qualified (tasks.add), hide nothing."""
    _write(tmp_path, "tasks.py",
           "def shared_task(fn):\n    return fn\n\n\n"
           "@shared_task\ndef add(a, b):\n    return a + b\n")
    _write(tmp_path, "views.py",
           "from tasks import shared_task\n"
           "import tasks\n\n\n"
           "@shared_task\ndef add():\n    return tasks.add(1, 2)\n\n\n"
           "print(add())\n")
    assert not _ids(_run(tmp_path), "R3")


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_undecorated_connected_duplicate_still_fires(tmp_path):
    """The same shape without decorators is a real duplicate when
    the import actually binds the duplicated name: the star import
    brings utils.format_date into app's namespace, where the local
    definition hides it. (Importing only double would hide
    nothing — that hypothetical no longer fires.)"""
    _write(tmp_path, "utils.py",
           "def double(x):\n    return x * 2\n\n\n"
           "def format_date(d):\n    return str(d)\n")
    _write(tmp_path, "app.py",
           "from utils import *\n\n\n"
           "def format_date(d):\n    return str(d)\n\n\n"
           "print(double(2), format_date(1))\n")
    r3 = _ids(_run(tmp_path), "R3")
    assert len(r3) == 1 and r3[0].severity == "Medium", r3


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_private_python_helper_does_not_fire(tmp_path):
    """An underscore-private helper that nobody imports by name is
    module-private; a same-named private helper in a connected
    module hides nothing."""
    _write(tmp_path, "base.py",
           "class App:\n    pass\n\n\n"
           "def _make_delta(value):\n    return value\n")
    _write(tmp_path, "app.py",
           "from base import App\n\n\n"
           "def _make_delta(value):\n    return value\n\n\n"
           "print(App, _make_delta(1))\n")
    assert not _ids(_run(tmp_path), "R3")


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_private_helper_in_dunder_all_still_fires(tmp_path):
    """A private name listed in __all__ is public API by declaration:
    a star import really binds it in the importer's namespace, so
    the local definition of the same name is a real collision.
    (Without the __all__ entry the star import would not bind the
    private name at all.)"""
    _write(tmp_path, "base.py",
           "__all__ = ['App', '_make_delta']\n\n\n"
           "class App:\n    pass\n\n\n"
           "def _make_delta(value):\n    return value\n")
    _write(tmp_path, "app.py",
           "from base import *\n\n\n"
           "def _make_delta(value):\n    return value\n\n\n"
           "print(App, _make_delta(1))\n")
    r3 = _ids(_run(tmp_path), "R3")
    assert len(r3) == 1 and r3[0].severity == "Medium", r3


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_non_exported_js_helper_does_not_fire(tmp_path):
    """A non-exported JS function can never be imported, so it can
    never enter the importing file's namespace."""
    _write(tmp_path, "params.js",
           "function encode(str) {\n  return str;\n}\n\n"
           "export default function Params() {\n"
           "  return encode('x');\n}\n")
    _write(tmp_path, "build.js",
           "import Params from './params.js';\n\n"
           "export function encode(val) {\n  return val;\n}\n\n"
           "console.log(Params, encode('y'));\n")
    assert not _ids(_run(tmp_path), "R3")


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_exported_js_duplicate_still_fires(tmp_path):
    """The exported version of the same shape, with the import
    actually binding the duplicated name: import {formatDate}
    next to a local function formatDate is a duplicate
    declaration — a real collision. (Importing only double would
    hide nothing.)"""
    _write(tmp_path, "utils.js",
           "export function double(n) {\n  return n * 2;\n}\n\n"
           "export function formatDate(d) {\n  return String(d);\n}\n")
    _write(tmp_path, "app.js",
           "import { double, formatDate } from './utils.js';\n\n"
           "function formatDate(d) {\n  return String(d);\n}\n\n"
           "console.log(double(2), formatDate(1));\n")
    r3 = _ids(_run(tmp_path), "R3")
    assert len(r3) == 1 and r3[0].severity == "Medium", r3


# Run the case in a disposable directory to isolate filesystem state.
def test_r3_shared_importer_still_fires(tmp_path):
    """Importing the same name from two files really does hide one
    definition in the importer, decorated or not."""
    _write(tmp_path, "a.py", "def name():\n    return 'a'\n")
    _write(tmp_path, "b.py", "def name():\n    return 'b'\n")
    _write(tmp_path, "c.py",
           "from a import name as name_a\nfrom b import name\n\n\n"
           "print(name_a(), name())\n")
    assert len(_ids(_run(tmp_path), "R3")) == 1


# ---------------------------------------------------------------------------
# R10: only consuming an external versioned API counts — an absolute
# URL with a /v1/ segment. Own routes and test data do not.
# ---------------------------------------------------------------------------


# Run the case in a disposable directory to isolate filesystem state.
def test_r10_own_route_definition_does_not_fire(tmp_path):
    """app.use('/api/v1', ...) defines the project's own route;
    there is no external v1 API and no invented sunset."""
    _write(tmp_path, "server.js",
           "const app = { use: (path, handler) => handler };\n"
           "app.use('/api/v1', () => {});\n"
           "app.use('/v1/users', () => {});\n")
    assert not _ids(_run(tmp_path), "R10")


# Run the case in a disposable directory to isolate filesystem state.
def test_r10_test_data_string_does_not_fire(tmp_path):
    """'/v1' as test data is not an API call."""
    _write(tmp_path, "tests/paths.test.js",
           "for (const kept of ['api.example.com', '/v1', 'id']) {\n"
           "  console.log(kept);\n}\n")
    assert not _ids(_run(tmp_path), "R10")


# Run the case in a disposable directory to isolate filesystem state.
def test_r10_absolute_v1_url_still_fires_medium(tmp_path):
    """Fetching an absolute /v1/ URL on a real host in production
    is the true shape: Medium, no context label. (A reserved
    example host is documentation, not a consumed API, and never
    fires.)"""
    _write(tmp_path, "app.js",
           "const data = fetch('https://api.acme-corp.com/v1/users');\n"
           "console.log(data);\n")
    r10 = _ids(_run(tmp_path), "R10")
    assert len(r10) == 1, r10
    assert r10[0].severity == "Medium"
    assert "context: severity capped" not in r10[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_r10_absolute_v1_url_in_test_dropped_production_fires(tmp_path):
    """The same absolute URL on a real host in a test file is
    dropped entirely by design — a reproduced payload or fixture
    URL is not this code consuming a v1 API — while the identical
    production call still fires Medium, unlabelled."""
    _write(tmp_path, "tests/client.test.js",
           "const data = fetch('https://api.acme-corp.com/v1/users');\n"
           "console.log(data);\n")
    _write(tmp_path, "app.js",
           "const data = fetch('https://api.acme-corp.com/v1/users');\n"
           "console.log(data);\n")
    r10 = _ids(_run(tmp_path), "R10")
    assert len(r10) == 1, r10
    assert r10[0].file == "app.js", r10
    assert r10[0].severity == "Medium"
    assert "context: severity capped" not in r10[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_r10_v10_and_template_literal(tmp_path):
    """/v10/ is not /v1/; a template-literal absolute /v1/ URL is."""
    _write(tmp_path, "app.js",
           "const a = fetch('https://api.acme-corp.com/v10/users');\n"
           "const id = 1;\n"
           "const b = fetch(`https://api.acme-corp.com/v1/users/${id}`);\n"
           "console.log(a, b);\n")
    r10 = _ids(_run(tmp_path), "R10")
    assert len(r10) == 1 and "/v1/" in r10[0].message, r10


# ---------------------------------------------------------------------------
# R5: a reference is a use — default parameter values, variable
# values, object/array elements, exports, JSX.
# ---------------------------------------------------------------------------


# Run the case in a disposable directory to isolate filesystem state.
def test_r5_default_parameter_value_is_a_use(tmp_path):
    """function f(cb = helper): helper is used, not dead. A truly
    uncalled function in the same file still fires."""
    _write(tmp_path, "app.js",
           "function readCookie(name) {\n  return name;\n}\n\n"
           "function resolveConfig(config, read = readCookie) {\n"
           "  return read(config);\n}\n\n"
           "function genuinelyDead() {\n  return 1;\n}\n\n"
           "console.log(resolveConfig('x'));\n")
    r5 = _ids(_run(tmp_path), "R5")
    assert [f for f in r5 if "readCookie" in f.message] == [], r5
    assert [f for f in r5 if "genuinelyDead" in f.message], r5


# Run the case in a disposable directory to isolate filesystem state.
def test_r5_variable_object_array_and_export_uses(tmp_path):
    """const alias = helper, {cb: helper}, [helper] and
    export {helper} are all uses."""
    _write(tmp_path, "app.js",
           "function viaAlias() { return 1; }\n"
           "function viaObject() { return 2; }\n"
           "function viaArray() { return 3; }\n"
           "function viaExport() { return 4; }\n"
           "const alias = viaAlias;\n"
           "const obj = { cb: viaObject };\n"
           "const arr = [viaArray];\n"
           "console.log(alias, obj, arr);\n"
           "export { viaExport };\n")
    assert not _ids(_run(tmp_path), "R5")


# Run the case in a disposable directory to isolate filesystem state.
def test_r5_exported_const_arrow_is_not_dead(tmp_path):
    """export const helper = () => ... is public surface even when
    nothing inside the project calls it."""
    _write(tmp_path, "lib.js",
           "export const helper = () => 1;\n"
           "const deadLocal = () => 2;\n")
    r5 = _ids(_run(tmp_path), "R5")
    assert [f for f in r5 if "helper" in f.message] == [], r5
    assert [f for f in r5 if "deadLocal" in f.message], r5


# Run the case in a disposable directory to isolate filesystem state.
def test_r5_python_default_parameter_value_is_a_use(tmp_path):
    """The Python form of the same shape (already worked; pinned)."""
    _write(tmp_path, "app.py",
           "def helper():\n    return 1\n\n\n"
           "def run(callback=helper):\n    return callback()\n\n\n"
           "print(run())\n")
    assert not _ids(_run(tmp_path), "R5")


# ---------------------------------------------------------------------------
# Context caps: every own rule above Low caps at Low (labelled) in
# test / fixture / example / docs context; production keeps full
# severity; already-Low findings are not labelled as capped.
# SYNTAX caps the same way (intentional placeholder fixtures are
# not Critical production breakage); production SYNTAX stays
# Critical.
# ---------------------------------------------------------------------------


# Run the case in a disposable directory to isolate filesystem state.
def test_b5_test_fixture_capped_low(tmp_path):
    """Unreachable code in a deliberate test fixture: Low, labelled.
    The same shape in production stays Medium, unlabelled."""
    _write(tmp_path, "tests/test_apps/importerrorapp.py",
           "raise ImportError('deliberate fixture')\n"
           "value = 1\n")
    _write(tmp_path, "app.py",
           "def run():\n    return 1\n    value = 2\n\n\nprint(run())\n")
    b5 = _ids(_run(tmp_path), "B5")
    fixture = [f for f in b5 if f.file.startswith("tests/")]
    production = [f for f in b5 if f.file == "app.py"]
    assert fixture and fixture[0].severity == "Low", b5
    assert "[test-context: severity capped at Low]" in fixture[0].message
    assert production and production[0].severity == "Medium", b5
    assert "context: severity capped" not in production[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_r1_high_capped_in_tests_full_in_production(tmp_path):
    """A High own-rule finding caps the same way (R1 here)."""
    _write(tmp_path, "tests/test_client.py",
           "def test_it():\n    return ghost_function()\n")
    _write(tmp_path, "client.py",
           "def run():\n    return ghost_function()\n\n\nprint(run())\n")
    r1 = _ids(_run(tmp_path), "R1")
    test_r1 = [f for f in r1 if f.file.startswith("tests/")]
    prod_r1 = [f for f in r1 if f.file == "client.py"]
    assert test_r1 and test_r1[0].severity == "Low", r1
    assert "[test-context: severity capped at Low]" in test_r1[0].message
    assert prod_r1 and prod_r1[0].severity == "High", r1
    assert "context: severity capped" not in prod_r1[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_example_and_docs_contexts_cap(tmp_path):
    """Example and docs contexts cap with their own labels."""
    _write(tmp_path, "examples/demo.py",
           "def run():\n    return ghost_function()\n\n\nprint(run())\n")
    _write(tmp_path, "docs/guide.py",
           "def run():\n    return ghost_function()\n\n\nprint(run())\n")
    r1 = _ids(_run(tmp_path), "R1")
    by_file = {f.file: f for f in r1}
    assert by_file["examples/demo.py"].severity == "Low"
    assert "[example-context: severity capped at Low]" \
        in by_file["examples/demo.py"].message
    assert by_file["docs/guide.py"].severity == "Low"
    assert "[docs-context: severity capped at Low]" \
        in by_file["docs/guide.py"].message


# Run the case in a disposable directory to isolate filesystem state.
def test_r5_already_low_not_labelled_as_capped(tmp_path):
    """R5 is Low by design; in example context it must not claim to
    have been capped (that label would be false information)."""
    _write(tmp_path, "examples/demo.py",
           "def unused_helper():\n    return 1\n")
    r5 = _ids(_run(tmp_path), "R5")
    assert r5 and r5[0].severity == "Low", r5
    assert "context: severity capped" not in r5[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_syntax_capped_low_in_test_critical_in_production(tmp_path):
    """An unparseable file in test context caps at Low, labelled
    (intentional placeholder fixtures); the identical breakage in
    production stays Critical, unlabelled."""
    _write(tmp_path, "tests/test_broken.py", "def broken(:\n")
    _write(tmp_path, "src/broken.py", "def broken(:\n")
    syntax = _ids(_run(tmp_path), "SYNTAX")
    assert len(syntax) == 2, syntax
    by_file = {f.file: f for f in syntax}
    assert by_file["tests/test_broken.py"].severity == "Low", syntax
    assert "[test-context: severity capped at Low]" \
        in by_file["tests/test_broken.py"].message
    assert by_file["src/broken.py"].severity == "Critical", syntax
    assert "context: severity capped" \
        not in by_file["src/broken.py"].message
