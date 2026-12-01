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
