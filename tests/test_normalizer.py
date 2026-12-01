"""Normalizer: bad JSON never raises and returns []; valid input parses."""
import json

from codescope import normalizer


def test_bad_json_returns_empty(tmp_path):
    """Malformed JSON returns [] for every JSON-based tool, never raises."""
    for tool in ("ruff", "semgrep", "biome", "gitleaks", "trivy", "osv-scanner"):
        assert normalizer.normalize(tool, "this is not json {", tmp_path) == []
        assert normalizer.normalize(tool, "", tmp_path) == []
        assert normalizer.normalize(tool, None, tmp_path) == []


def test_unknown_tool_returns_empty(tmp_path):
    """An unknown tool name returns [] instead of raising."""
    assert normalizer.normalize("nosuchtool", "{}", tmp_path) == []


def test_ruff_json_parses(tmp_path):
    """A real Ruff JSON shape becomes one Finding with the right fields."""
    raw = json.dumps([{
        "code": "F401",
        "message": "`os` imported but unused",
        "filename": str(tmp_path / "main.py"),
        "location": {"row": 3, "column": 8},
        "fix": {"applicability": "safe", "edits": [], "message": "Remove unused import"},
    }])
    findings = normalizer.normalize("ruff", raw, tmp_path)
    assert len(findings) == 1
    f = findings[0]
    assert f.tool == "ruff"
    assert f.rule_id == "F401"
    assert f.file == "main.py"
    assert f.line == 3
    assert f.safe_fix is True


def test_lizard_bad_input_returns_empty(tmp_path):
    """Lizard's CSV parser returns [] on garbage instead of raising."""
    assert normalizer.normalize("lizard", "not,a,valid,row\n", tmp_path) == []


# --- Regression tests for the 2026-12-01 over-flagging fixes ---


def _biome_raw(path: str, category: str, severity: str, line: int) -> str:
    """One Biome diagnostic in the real 2.6.9 --reporter=json shape."""
    return json.dumps({"diagnostics": [{
        "severity": severity,
        "message": f"{category} finding",
        "category": category,
        "location": {
            "path": path,
            "start": {"line": line, "column": 1},
            "end": {"line": line, "column": 2},
        },
    }]})


def test_biome_format_on_docs_dropped(tmp_path):
    """Biome: a formatting finding on README/docs/svg/yaml is noise —
    it is dropped, not reported."""
    for doc in ("README.md", "docs/guide.md", "logo.svg", "config.yml", "page.html"):
        findings = normalizer.normalize(
            "biome", _biome_raw(str(tmp_path / doc), "format", "error", 1), tmp_path)
        assert findings == [], f"Biome format on {doc} was not dropped"


def test_biome_format_on_js_dropped(tmp_path):
    """Biome: a pure formatting finding on a real code file is dropped
    entirely (2026-12-01 round 2) — it carries no line number and no
    code-quality signal, and formatting is fixed mechanically by
    `biome check --write`. Real lint is still kept (next test)."""
    findings = normalizer.normalize(
        "biome", _biome_raw(str(tmp_path / "app.js"), "format", "error", 5), tmp_path)
    assert findings == [], "Biome format on a code file was not dropped"


def test_biome_real_lint_on_js_kept(tmp_path):
    """Biome: a real lint finding on a code file is kept as reported —
    the docs/format filter must not hide real lint."""
    findings = normalizer.normalize(
        "biome",
        _biome_raw(str(tmp_path / "app.ts"), "lint/suspicious/noExplicitAny", "warning", 9),
        tmp_path,
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "lint/suspicious/noExplicitAny"
    assert findings[0].severity == "Medium"
    assert findings[0].file == "app.ts"


def _jscpd_raw(first: str, second: str, lines: int = 10) -> str:
    """One jscpd duplicate in the real JSON shape."""
    return json.dumps({"duplicates": [{
        "firstFile": {"name": first, "start": 1},
        "secondFile": {"name": second, "start": 5},
        "lines": lines,
        "tokens": 50,
    }]})


def test_jscpd_test_file_duplicate_dropped(tmp_path):
    """jscpd: duplication between test files is normal setup code —
    it is dropped."""
    findings = normalizer.normalize(
        "jscpd",
        _jscpd_raw(str(tmp_path / "tests/test_a.py"), str(tmp_path / "tests/test_b.py")),
        tmp_path,
    )
    assert findings == []


def test_jscpd_docs_duplicate_dropped(tmp_path):
    """jscpd: duplication in .po translation files and docs is not a
    code problem — it is dropped."""
    findings = normalizer.normalize(
        "jscpd",
        _jscpd_raw(str(tmp_path / "docs/a.po"), str(tmp_path / "docs/b.po")),
        tmp_path,
    )
    assert findings == []
    findings = normalizer.normalize(
        "jscpd",
        _jscpd_raw(str(tmp_path / "docs/a.md"), str(tmp_path / "docs/b.md")),
        tmp_path,
    )
    assert findings == []


def test_jscpd_same_file_duplicate_dropped(tmp_path):
    """jscpd: duplication inside ONE file (repeated wrappers, platform
    branches) is not a cross-file problem — it is dropped."""
    findings = normalizer.normalize(
        "jscpd",
        _jscpd_raw(str(tmp_path / "src/a.py"), str(tmp_path / "src/a.py")),
        tmp_path,
    )
    assert findings == []


def test_jscpd_src_duplicate_kept(tmp_path):
    """jscpd: duplication between two real source files is still
    reported — the filter must not hide real duplication."""
    findings = normalizer.normalize(
        "jscpd",
        _jscpd_raw(str(tmp_path / "src/a.py"), str(tmp_path / "src/b.py"), lines=12),
        tmp_path,
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "jscpd-duplicate"
    assert findings[0].file == "src/a.py"
    assert "src/b.py" in findings[0].message
