# Pytest regression coverage for parser, rules, scan_context, symbol_table, tools. Fixtures supply
# the inputs. Tests return no value and report mismatches through assertions.
"""Exercise CodeScope's parser and process boundaries with temporary source text.

Pytest supplies isolated directories. The cases inspect trees and findings from
parser, scan_context, symbol_table, rules and tools without importing a fixture.
"""
import ast
import sys

import pytest

from codescope import parser, rules, scan_context, symbol_table, tools


# Called by test_no_execution, test_rule_boundaries. Inputs: tmp_path, source. Returns set. Writes
# files.
def _find(tmp_path, source):
    """Build the same context and symbol index as a scan and return rule IDs."""
    (tmp_path / "case.py").write_text(source, encoding="utf-8")
    files = ["case.py"]
    ctx = scan_context.build_scan_context(tmp_path, files)
    table = symbol_table.build(tmp_path, files, context=ctx)
    return {f.rule_id for f in rules.run_all(tmp_path, files, table, context=ctx)}


def test_precedence_and_comments():
    """The helper discards trivia while CPython groups multiplication first."""
    source = "x = 2 + 3 * 4  # example\n"
    assert parser.tokenize_python(source) == "x = 2 + 3 * 4".split()
    tree, error = parser.parse_file("case.py", source)
    assert error is None
    expr = tree.body[0].value
    assert isinstance(expr.op, ast.Add) and isinstance(expr.right.op, ast.Mult)


@pytest.mark.parametrize("suffix,source", [
    ("js", "const label = 'café';"),
    ("jsx", "const label = <p>é</p>;"),
    ("ts", "const label: string = 'café';"),
    ("tsx", "const label: JSX.Element = <p>é</p>;"),
])
def test_native_byte_ranges(suffix, source):
    """Native grammar nodes must retain UTF-8 byte ranges after parse returns."""
    tree, error = parser.parse_file(f"example.{suffix}", source)
    assert error is None and tree.root_node.type == "program"
    assert tree.root_node.end_byte == len(source.encode("utf-8"))
    assert tree.root_node.text.decode("utf-8") == source


def test_partial_js_tree_and_error():
    """Preserve a partial tree for the explorer when JS recovery succeeds."""
    tree, error = parser.parse_js("bad.js", "let ok = 1;\nconst = ;")
    assert tree.root_node.has_error and "line 2" in error


# Run the case in a disposable directory to isolate filesystem state.
@pytest.mark.parametrize("source,expected", [
    ("", set()),
    ("# only comments\n", set()),
    ("x = 2\nprint(x)\n", set()),
    ("def bad(:\n", {"SYNTAX"}),
    ("print(missing_name)\n", {"B1"}),
    ("def f(a):\n    return a\nf(1, 2)\n", {"B3"}),
    ("x: int = 'wrong'\n", set()),
])
def test_rule_boundaries(tmp_path, source, expected):
    """Record the annotation mismatch as an observed gap in type checking."""
    found = _find(tmp_path, source)
    if expected:
        assert expected <= found
    else:
        assert not found


# Run the case in a disposable directory to isolate filesystem state.
def test_no_execution(tmp_path):
    """A parsed write call must leave the marker absent even with valid syntax."""
    marker = tmp_path / "ran.txt"
    _find(tmp_path, f"open({str(marker)!r}, 'w').close()\n")
    assert not marker.exists()


# Run the case in a disposable directory to isolate filesystem state.
def test_process_json(tmp_path):
    """Verify subprocess UTF-8 decoding and the finding-bearing exit code."""
    program = "import sys; sys.stdout.buffer.write('[\"café\"]'.encode()); sys.exit(1)"
    result = tools._run_one(sys.executable, ["-c", program], tmp_path, 10)
    assert result["ok"] and result["returncode"] == 1
    assert result["stdout"] == '["café"]'


def test_unsupported_extension():
    """Text files can support semantic rules without having a language parser."""
    assert parser.parse_file("schema.sql", "CREATE TABLE t (k INT);") == (None, None)
