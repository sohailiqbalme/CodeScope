# Pytest regression coverage for input, parser, rules, symbol_table. Fixtures supply the inputs.
# Tests return no value and report mismatches through assertions.
"""Regression tests for audit round 4 (own rules / parser).

Both directions for every fix: the false shape must stop
firing, the true shape must still fire. Fixtures are synthetic
and generic.
"""
from codescope import input as input_mod
from codescope import parser, rules, symbol_table


# Stage isolated input for this regression case so the bundled project stays unchanged.
# Called by test_b4_undeclared_import_still_fires, test_syntax_typeof_import_generic_call_parses.
# Inputs: root, rel, text. Returns path. Writes files.
def _write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


# Called by test_b4_undeclared_import_still_fires,
# test_b4_argon2_cffi_distribution_satisfies_argon2_import. Inputs: root. Returns list.
def _b4(root):
    files = input_mod.discover_files(root)
    table = symbol_table.build(root, files)
    return [f for f in rules.run_all(root, files, table)
            if f.rule_id == "B4"]


# ------------------------------------------------------------- B4 alias

# Run the case in a disposable directory to isolate filesystem state.
def test_b4_argon2_cffi_distribution_satisfies_argon2_import(tmp_path):
    """argon2-cffi provides the ``argon2`` top-level package,
    including submodules: declaring it must satisfy both
    ``from argon2 import ...`` and ``import argon2.exceptions``
    (round 4: two false Highs)."""
    _write(tmp_path, "pyproject.toml",
           '[project]\nname = "demo"\nversion = "0.1.0"\n'
           'dependencies = ["argon2-cffi>=23"]\n')
    _write(tmp_path, "hasher.py",
           "from argon2 import PasswordHasher\n"
           "import argon2.exceptions\n\n"
           "hasher = PasswordHasher()\n"
           "error = argon2.exceptions.VerificationError\n")
    assert _b4(tmp_path) == []
    # The mapping mechanism itself, both directions.
    assert "argon2" in symbol_table.declared_import_names(
        {"argon2-cffi"})
    assert "argon2" not in symbol_table.declared_import_names(
        {"some-other-package"})


# Check that B4 undeclared import still fires.
def test_b4_undeclared_import_still_fires(tmp_path):
    _write(tmp_path, "pyproject.toml",
           '[project]\nname = "demo"\nversion = "0.1.0"\n'
           'dependencies = ["argon2-cffi>=23"]\n')
    _write(tmp_path, "app.py",
           "import totally_missing_pkg_xyz\n\n"
           "value = totally_missing_pkg_xyz.thing\n")
    findings = _b4(tmp_path)
    assert len(findings) == 1
    assert findings[0].severity == "High"
    assert "totally_missing_pkg_xyz" in findings[0].message


# ------------------------------------------------------------- SYNTAX TS

# Run the case in a disposable directory to isolate filesystem state.
def test_syntax_typeof_import_generic_call_parses(tmp_path):
    """The Vitest generic-call pattern is valid TS/TSX and must
    not produce SYNTAX (round 4: 4 false Low in test files)."""
    for rel, text in (
        ("screen.test.tsx",
         "export async function load(importOriginal) {\n"
         "  const actual = await importOriginal<"
         "typeof import(\"./client\")>();\n"
         "  return actual;\n"
         "}\n"),
        ("types.ts",
         "declare function pick<T>(): T;\n"
         "const chosen = pick<import(\"./client\").Client>();\n"
         "export { chosen };\n"),
        ("dynamic.ts",
         "export async function load() {\n"
         "  return import(\"./client\");\n"
         "}\n"),
    ):
        _write(tmp_path, rel, text)
        _tree, error = parser.parse_js(rel, text)
        assert error is None, (rel, error)
    files = input_mod.discover_files(tmp_path)
    table = symbol_table.build(tmp_path, files)
    syntax = [f for f in rules.run_all(tmp_path, files, table)
              if f.rule_id == "SYNTAX"]
    assert syntax == []


# Check that syntax genuinely broken TS still fires.
def test_syntax_genuinely_broken_ts_still_fires():
    _tree, error = parser.parse_js(
        "broken.test.tsx", "const value = ;\nfunction broken( {\n")
    assert error is not None
    assert "SyntaxError" in error
