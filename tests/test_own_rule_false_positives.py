# Pytest regression coverage for input, rules, symbol_table. Fixtures supply the inputs. Tests
# return no value and report mismatches through assertions.
"""Regression tests for the 2026-12-12 false-positive audit (own rules).

694 Critical/High findings across 6 fresh repos were verified
line-by-line; none was true at its stated severity. This file pins
the four own-rule root causes, in BOTH directions: the false case
must not fire, and a genuinely broken case must still fire.

- B4 was manifest-blind: declared packages looked like missing
  modules (81 false).
- R8 parsed English docstrings as SQL (5 false).
- R1 did not model JS globals / ambient declarations / generators
  and treated the ``await`` keyword as a callee (99 false).
- R2 resolved a call to a same-named function in another file
  instead of the local definition, and counted JSDoc-optional
  parameters as required (6 false).
"""
from pathlib import Path

from codescope import input as input_mod
from codescope import rules, symbol_table


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by test_r1_await_keyword_is_not_a_callee, test_b4_lockfile_resolved_set_declares. Inputs:
# root, name, text. Returns None. Writes files.
def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


# Collect analysis results for the fixture so assertions can compare locations and rule decisions.
# Called by test_r1_await_keyword_is_not_a_callee, test_b4_lockfile_resolved_set_declares. Inputs:
# root. Returns run_all result.
def _run(root: Path):
    files = input_mod.discover_files(root)
    table = symbol_table.build(root, files)
    return rules.run_all(root, files, table)


# Called by test_r1_await_keyword_is_not_a_callee, test_b4_lockfile_resolved_set_declares. Inputs:
# findings, rule_id. Returns list.
def _ids(findings, rule_id):
    return [f for f in findings if f.rule_id == rule_id]


# ---------------------------------------------------------------------------
# B4: declared dependencies are not missing modules
# ---------------------------------------------------------------------------


# Run the case in a disposable directory to isolate filesystem state.
def test_b4_pyproject_declared_imports_do_not_fire(tmp_path):
    """Direct, optional-dependency and dependency-group declarations
    in pyproject.toml all satisfy an import; an undeclared import
    in the same file still fires."""
    _write(tmp_path, "pyproject.toml",
           '[project]\nname = "demo"\n'
           'dependencies = ["werkzeug>=3.1", "anyio"]\n'
           '[project.optional-dependencies]\n'
           'zstd = ["zstandard>=0.18"]\n'
           '[dependency-groups]\n'
           'dev = ["pytest"]\n')
    _write(tmp_path, "a.py",
           "import werkzeug\n"
           "import zstandard\n"
           "import pytest\n"
           "import totally_missing_pkg_xyz\n")
    b4 = _ids(_run(tmp_path), "B4")
    assert len(b4) == 1, f"expected only the undeclared import: {b4}"
    assert "totally_missing_pkg_xyz" in b4[0].message


# Run the case in a disposable directory to isolate filesystem state.
def test_b4_nested_example_manifest_declares(tmp_path):
    """A nested manifest (examples/*/pyproject.toml) declares for
    the code beside it."""
    _write(tmp_path, "examples/worker/pyproject.toml",
           '[project]\nname = "worker"\n'
           'dependencies = ["celery[redis]"]\n')
    _write(tmp_path, "examples/worker/app.py",
           "from celery import Celery\nimport missing_pkg_xyz\n")
    b4 = _ids(_run(tmp_path), "B4")
    assert len(b4) == 1 and "missing_pkg_xyz" in b4[0].message, b4


# Run the case in a disposable directory to isolate filesystem state.
def test_b4_requirements_variants_and_includes(tmp_path):
    """requirements-dev.txt (not just requirements.txt) counts, and
    its -r include is followed."""
    _write(tmp_path, "requirements-dev.txt",
           "chardet==5.2.0\n-r base-requirements.txt\n")
    _write(tmp_path, "base-requirements.txt", "trustme==1.2.1\n")
    _write(tmp_path, "requirements/base.txt", "trio==0.31.0\n")
    _write(tmp_path, "a.py",
           "import chardet\nimport trustme\nimport trio\n"
           "import missing_pkg_xyz\n")
    b4 = _ids(_run(tmp_path), "B4")
    assert len(b4) == 1 and "missing_pkg_xyz" in b4[0].message, b4


# Run the case in a disposable directory to isolate filesystem state.
def test_b4_import_name_alias_and_transitive(tmp_path):
    """Import name != package name (sklearn <- scikit-learn) and a
    known transitive dep (sniffio via anyio) are satisfied."""
    _write(tmp_path, "pyproject.toml",
           '[project]\nname = "demo"\n'
           'dependencies = ["scikit-learn", "anyio", "pyyaml"]\n')
    _write(tmp_path, "a.py",
           "import sklearn\nimport sniffio\nimport yaml\n"
           "import missing_pkg_xyz\n")
    b4 = _ids(_run(tmp_path), "B4")
    assert len(b4) == 1 and "missing_pkg_xyz" in b4[0].message, b4


# Run the case in a disposable directory to isolate filesystem state.
def test_b4_lockfile_resolved_set_declares(tmp_path):
    """A lockfile's resolved package list (transitive deps
    included) satisfies imports."""
    _write(tmp_path, "uv.lock",
           '[[package]]\nname = "anyio"\nversion = "4.0"\n'
           '[[package]]\nname = "sniffio"\nversion = "1.3"\n')
    _write(tmp_path, "a.py", "import sniffio\nimport missing_pkg_xyz\n")
    b4 = _ids(_run(tmp_path), "B4")
    assert len(b4) == 1 and "missing_pkg_xyz" in b4[0].message, b4


# Check that B4 undeclared import still fires without manifest.
def test_b4_undeclared_import_still_fires_without_manifest(tmp_path):
    _write(tmp_path, "a.py", "import missing_pkg_xyz\n")
    b4 = _ids(_run(tmp_path), "B4")
    assert len(b4) == 1 and "missing_pkg_xyz" in b4[0].message, b4


# Run the case in a disposable directory to isolate filesystem state.
def test_b4_vendored_manifest_does_not_declare(tmp_path):
    """A vendored package's manifest does not declare anything for
    this project."""
    _write(tmp_path, "vendor/other/pyproject.toml",
           '[project]\nname = "other"\n'
           'dependencies = ["missing-pkg-xyz"]\n')
    _write(tmp_path, "a.py", "import missing_pkg_xyz\n")
    b4 = _ids(_run(tmp_path), "B4")
    assert len(b4) == 1, b4


# Run the case in a disposable directory to isolate filesystem state.
def test_declared_dependencies_survive_record_roundtrip(tmp_path):
    """The per-file record of a manifest carries its declarations,
    so a table rebuilt from cache records keeps them."""
    _write(tmp_path, "pyproject.toml",
           '[project]\nname = "demo"\ndependencies = ["werkzeug"]\n')
    _write(tmp_path, "a.py", "import werkzeug\n")
    files = input_mod.discover_files(tmp_path)
    table = symbol_table.build(tmp_path, files)
    assert "werkzeug" in table.declared_dependencies
    record = table.file_record("pyproject.toml")
    rebuilt = symbol_table.SymbolTable()
    rebuilt.load_file_record(record)
    assert "werkzeug" in rebuilt.declared_dependencies


# ---------------------------------------------------------------------------
# R8: English prose is not SQL; real queries against missing tables fire
# ---------------------------------------------------------------------------


# Check that R8 docstring english does not fire.
def test_r8_docstring_english_does_not_fire(tmp_path):
    _write(tmp_path, "schema.sql",
           "CREATE TABLE users (id INTEGER);\n"
           "CREATE TABLE posts (id INTEGER);\n")
    _write(tmp_path, "a.py",
           '"""Update a post if the current user is the author."""\n\n'
           "def edit():\n"
           '    """Delete a post from the list.\n\n'
           "    Select a user from the dropdown, then update the\n"
           '    record and insert into a new row if needed.\n'
           '    """\n'
           '    note = "Update a post if you can"\n'
           '    other = "Delete from the list when done"\n'
           "    return note, other\n\n\nedit()\n")
    assert not _ids(_run(tmp_path), "R8")


# Check that R8 real queries against missing tables still fire.
def test_r8_real_queries_against_missing_tables_still_fire(tmp_path):
    _write(tmp_path, "schema.sql", "CREATE TABLE users (id INTEGER);\n")
    _write(tmp_path, "a.py",
           "def run(execute):\n"
           '    execute("SELECT * FROM users")\n'
           '    execute("SELECT * FROM payments WHERE id = 1")\n'
           '    execute("UPDATE ghosts SET x = 1 WHERE id = 2")\n'
           '    execute("INSERT INTO phantoms (a) VALUES (1)")\n'
           '    execute("DELETE FROM specters WHERE id = 1")\n'
           '    execute("UPDATE users SET name = ? WHERE id = ?")\n'
           "\n\nrun(print)\n")
    r8 = _ids(_run(tmp_path), "R8")
    tables = {f.message.split("'")[1] for f in r8}
    assert tables == {"payments", "ghosts", "phantoms", "specters"}, r8


# ---------------------------------------------------------------------------
# R1: JS globals, ambient declarations, generators, keywords
# ---------------------------------------------------------------------------


# Check that R1 mocha and platform globals do not fire.
def test_r1_mocha_and_platform_globals_do_not_fire(tmp_path):
    _write(tmp_path, "test.js",
           "describe('suite', () => {\n"
           "  before(() => {});\n"
           "  after(() => {});\n"
           "  beforeEach(() => {});\n"
           "  afterEach(() => {});\n"
           "  context('inner', () => {\n"
           "    it('works', () => {\n"
           "      setImmediate(() => {});\n"
           "      queueMicrotask(() => {});\n"
           "      const s = btoa(encodeURI('x'));\n"
           "      const t = atob(decodeURIComponent(s));\n"
           "      const u = new URL('https://example.com');\n"
           "      const e = new TextEncoder();\n"
           "      console.log(t, u, e, Buffer, process, __dirname);\n"
           "    });\n"
           "    specify('also works', () => {});\n"
           "  });\n"
           "});\n")
    assert not _ids(_run(tmp_path), "R1")


# Check that R1 await keyword is not a callee.
def test_r1_await_keyword_is_not_a_callee(tmp_path):
    _write(tmp_path, "a.js",
           "async function load(url) {\n"
           "  const res = await (await fetch(url)).text();\n"
           "  return res;\n"
           "}\nload('x');\n")
    assert not _ids(_run(tmp_path), "R1")


# Run the case in a disposable directory to isolate filesystem state.
def test_r1_declare_function_and_generator_resolve(tmp_path):
    """TS ambient declarations and (async) generator declarations
    define their name, including for calls before the definition
    (hoisting / same-scope resolution)."""
    _write(tmp_path, "a.ts",
           "declare function expectType<T>(value: T): void;\n"
           "expectType(1);\n"
           "gen();\n"
           "async function* gen() { yield 1; }\n"
           "class Widget {}\n"
           "const w = new Widget();\n"
           "console.log(w);\n")
    assert not _ids(_run(tmp_path), "R1")


# Check that R1 truly undefined JS name still fires.
def test_r1_truly_undefined_js_name_still_fires(tmp_path):
    _write(tmp_path, "a.js",
           "describe('s', () => { it('t', () => { missingFn(); }); });\n")
    r1 = _ids(_run(tmp_path), "R1")
    assert len(r1) == 1 and "missingFn" in r1[0].message, r1


# Run the case in a disposable directory to isolate filesystem state.
def test_r1_regex_fallback_globals_and_generator(tmp_path, monkeypatch):
    """The regex fallback (no Tree-sitter) resolves the same names."""
    monkeypatch.setattr(
        symbol_table.parser_mod, "tree_sitter_available", lambda: False)
    _write(tmp_path, "a.js",
           "describe('s', () => { before(() => {}); "
           "it('t', () => { setImmediate(() => {}); }); });\n"
           "async function* gen() { yield 1; }\n"
           "gen();\n"
           "missingFn();\n")
    r1 = _ids(_run(tmp_path), "R1")
    assert len(r1) == 1 and "missingFn" in r1[0].message, r1


# ---------------------------------------------------------------------------
# R2: local definition preference and JSDoc optionality
# ---------------------------------------------------------------------------


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_local_nested_definition_shadows_other_file(tmp_path):
    """A call resolves to the same-file (nested) definition, not to
    a same-named function in another file."""
    _write(tmp_path, "a.js",
           "import { x } from './b.js';\n"
           "function outer() {\n"
           "  const done = (value, isRejected) => value;\n"
           "  done(1);\n"
           "  done(1, true);\n"
           "}\nouter();\nconsole.log(x);\n")
    _write(tmp_path, "b.js",
           "export const x = 1;\nfunction done() {}\ndone();\n")
    assert not _ids(_run(tmp_path), "R2")


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_imported_definition_is_the_one_checked(tmp_path):
    """With same-named definitions in two files, the imported one
    decides: a call correct for it does not fire, a call wrong for
    it does — even when the other definition would say the
    opposite."""
    _write(tmp_path, "one.js",
           "export function helper(a) { return a; }\n")
    _write(tmp_path, "two.js",
           "export function helper(a, b) { return a + b; }\n")
    _write(tmp_path, "main.js",
           "import { helper } from './one.js';\n"
           "helper(1);\n")
    assert not _ids(_run(tmp_path), "R2")

    _write(tmp_path, "main.js",
           "import { helper } from './one.js';\n"
           "helper(1, 2);\n")
    r2 = _ids(_run(tmp_path), "R2")
    assert len(r2) == 1 and "one.js" in r2[0].message, r2


# Run the case in a disposable directory to isolate filesystem state.
def test_r2_jsdoc_optional_param_is_not_required(tmp_path):
    """@param {string} [fieldName] makes the parameter optional:
    omitting it is correct, omitting a required one or passing too
    many still fires."""
    _write(tmp_path, "lib.js",
           "/**\n"
           " * @param {string} text\n"
           " * @param {string} [fieldName]\n"
           " */\n"
           "export function tokenize(text, fieldName) { return text; }\n")
    _write(tmp_path, "main.js",
           "import { tokenize } from './lib.js';\n"
           "tokenize('a');\n"
           "tokenize('a', 'b');\n")
    assert not _ids(_run(tmp_path), "R2")

    _write(tmp_path, "main.js",
           "import { tokenize } from './lib.js';\n"
           "tokenize();\n"
           "tokenize('a', 'b', 'c');\n")
    r2 = _ids(_run(tmp_path), "R2")
    assert len(r2) == 2, r2


# Check that R2 genuinely wrong cross file count still fires.
def test_r2_genuinely_wrong_cross_file_count_still_fires(tmp_path):
    _write(tmp_path, "lib.js",
           "export function greet(name) { return name; }\n")
    _write(tmp_path, "main.js",
           "import { greet } from './lib.js';\n"
           "greet('a', 'b');\n")
    r2 = _ids(_run(tmp_path), "R2")
    assert len(r2) == 1 and "greet" in r2[0].message, r2
