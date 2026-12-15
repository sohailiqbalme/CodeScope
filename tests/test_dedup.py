# Pytest regression coverage for models. Fixtures supply the inputs. Tests return no value and
# report mismatches through assertions.
"""Dedup: the same finding reported by two tools merges into one."""
from codescope.models import Finding, dedup_findings


# Called by test_codescope_finding_wins_tie, test_different_lines_do_not_merge. Inputs: tool, over.
# Returns Finding result.
def _finding(tool, **over):
    base = dict(
        tool=tool, rule_id="F401", category="error", severity="Medium",
        file="main.py", line=3, col=0, message="`os` imported but unused",
    )
    base.update(over)
    return Finding(**base)


def test_same_finding_two_tools_merges_to_one():
    """Identical (file, line, rule_id) from ruff and semgrep -> 1 finding."""
    merged = dedup_findings([_finding("ruff"), _finding("semgrep")])
    assert len(merged) == 1


def test_codescope_finding_wins_tie():
    """On a tie the codescope finding is kept over a tool finding."""
    merged = dedup_findings([
        _finding("ruff", rule_id="R1"),
        _finding("codescope", rule_id="R1"),
    ])
    assert len(merged) == 1
    assert merged[0].tool == "codescope"


def test_different_lines_do_not_merge():
    """Findings on different lines stay separate."""
    merged = dedup_findings([_finding("ruff", line=3), _finding("ruff", line=9)])
    assert len(merged) == 2


def test_different_rules_do_not_merge():
    """Findings with different rule ids on the same line stay separate."""
    merged = dedup_findings([_finding("ruff", rule_id="F401"), _finding("ruff", rule_id="F841")])
    assert len(merged) == 2
