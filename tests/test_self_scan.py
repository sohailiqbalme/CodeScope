"""Regression tests for schema discovery and evidence-based report normalization."""

from pathlib import Path

import pytest

from codescope import future, normalizer, rules, store, symbol_table


def test_real_schema_matches_sqlite(tmp_path):
    """Compare the static table index to SQLite's own initialized catalog."""
    root = Path(__file__).resolve().parents[1]
    table = symbol_table.build(root, ["codescope/store.py"])
    conn = store.init_db(tmp_path / "catalog.db")
    try:
        actual = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_schema WHERE type='table'")}
    finally:
        conn.close()
    assert "findings" in actual
    assert actual <= table.db_tables
    assert not rules.rule_r8_missing_db_table(table)


@pytest.mark.parametrize("suffix", ["py", "js", "ts"])
def test_literal_schema_round_trip(tmp_path, suffix):
    """Rebuilding records must retain declarations and purge obsolete ones."""
    ddl = "schema." + suffix
    prefix = "" if suffix == "py" else "const "
    (tmp_path / ddl).write_text(
        prefix + "ddl = 'CREATE TEMP TABLE IF NOT EXISTS main.[items] (n INT); "
        "CREATE TABLE orders (n INT);'", encoding="utf8")
    (tmp_path / "use.py").write_text(
        'a = "SELECT * FROM items"\nb = "SELECT * FROM orders"\n'
        'c = "SELECT * FROM sqlite_master"\n', encoding="utf8")
    files = [ddl, "use.py"]
    table = symbol_table.build(tmp_path, files)
    assert table.has_schema and table.db_tables == {"items", "orders"}
    restored = symbol_table.SymbolTable()
    for name in files:
        restored.load_file_record(table.file_record(name))
    assert not rules.rule_r8_missing_db_table(restored)
    (tmp_path / ddl).write_text(prefix + "ddl = 'CREATE TABLE orders (n INT)'")
    restored.load_file_record(symbol_table.build(tmp_path, [ddl]).file_record(ddl))
    missing = rules.rule_r8_missing_db_table(restored)
    assert len(missing) == 1 and "'items'" in missing[0].message


def test_prose_and_comments_are_not_schema(tmp_path):
    """An example in prose should not switch on missing-table diagnostics."""
    (tmp_path / "note.py").write_text(
        '"""CREATE TABLE demo (n INT)"""\na = "Use CREATE TABLE demo (n INT)"\n'
        'b = "-- CREATE TABLE demo (n INT)"\n', encoding="utf8")
    assert not symbol_table.build(tmp_path, ["note.py"]).has_schema


def test_sql_review_requires_static_fragments():
    """Keep the original severity for unresolved columns or predicate sources."""
    review = normalizer._sql_interpolation_cap
    query = 'db.execute(f"SELECT {cols} FROM t WHERE k = ?", args)'
    assert review(["cols = input()", query], 2) == (False, None, "")
    where = 'db.execute(f"SELECT count(*) FROM t WHERE {filters}", args)'
    statements = ['parts = ["k = ?"]', 'filters = " AND ".join(parts)', where]
    assert review(statements, 3)[1] == "Medium"
    statements.insert(1, "parts.append(unknown)")
    assert review(statements, 4) == (False, None, "")
    assert review(['db.execute(f"PRAGMA busy_timeout = {int(timeout)}")'], 1)[0]
    assert not review(['db.execute(f"PRAGMA busy_timeout = {timeout}")'], 1)[0]


def test_compatibility_is_advisory(tmp_path):
    """A version portability message should not be a critical security claim."""
    rule = "python.lang.compatibility.python36.python36-compatibility-Popen1"
    item = {"check_id": rule, "path": "app.py", "start": {"line": 1},
            "extra": {"severity": "ERROR", "message": "Requires Python 3.6"}}
    result = normalizer._parse_semgrep({"results": [item]}, tmp_path)
    assert len(result) == 1 and result[0].severity == "Low"


def test_documentation_example_is_exact():
    """Only the documented sample should match, including adjacent literals."""
    example = "sk_" + "test_" + "4eC39HqLyj" + "WDarjtT1zdp7dc"
    assert normalizer._is_known_sample(example)
    assert normalizer._is_known_sample(f'"{example[:18]}" "{example[18:]}"')
    assert not normalizer._is_known_sample(example + "x")
    assert not normalizer._is_known_sample(example + " " + example + "x")


def test_pom_rejects_entities(tmp_path):
    """The dependency reader must reject XML entities without expanding them."""
    pom = tmp_path / "pom.xml"
    pom.write_text('<!DOCTYPE project [<!ENTITY name "example">]><project>'
                   '<dependencies><dependency><groupId>org</groupId>'
                   '<artifactId>&name;</artifactId></dependency></dependencies></project>')
    assert future.parse_pom(pom) == []
