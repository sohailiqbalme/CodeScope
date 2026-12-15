# Defines the Finding record shared by rules, normalizer, store and exporter. Resolves repeated
# reports by key and tool priority.
"""CodeScope — whole-project code analyzer (Compiler Construction CS 411).

Shared data model. See DESIGN.md — do not change the Finding fields.
"""
from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ("Critical", "High", "Medium", "Low")
CATEGORIES = (
    "error", "warning", "future-error", "security", "quality",
    "complexity", "duplication", "secret", "vulnerability", "dependency",
)


# Uniform finding exchanged by rules, normalizer, persistence and the UI. The location and rule
# identify the evidence.
@dataclass
class Finding:
    tool: str
    rule_id: str
    category: str
    severity: str
    file: str
    line: int
    col: int = 0
    message: str = ""
    fix: str = ""
    safe_fix: bool = False
    status: str = "open"

    # Copy the finding fields into a JSON-compatible mapping for storage and API consumers.
    # Returns dict.
    def to_dict(self) -> dict:
        return {
            "tool": self.tool, "rule_id": self.rule_id, "category": self.category,
            "severity": self.severity, "file": self.file, "line": self.line,
            "col": self.col, "message": self.message, "fix": self.fix,
            "safe_fix": self.safe_fix, "status": self.status,
        }

    # Rebuild a finding from a saved row, supplying defaults for older records.
    # Inputs: d. Returns 'Finding'.
    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        return cls(
            tool=d.get("tool", ""), rule_id=d.get("rule_id", ""),
            category=d.get("category", "warning"),
            severity=d.get("severity", "Medium"),
            file=d.get("file", ""), line=int(d.get("line", 0) or 0),
            col=int(d.get("col", 0) or 0), message=d.get("message", ""),
            fix=d.get("fix", ""), safe_fix=bool(d.get("safe_fix", False)),
            status=d.get("status", "open"),
        )

    # Called by dedup_findings. Returns tuple.
    def dedup_key(self) -> tuple:
        """Key for merging the same issue reported by several tools.

        The normalised message is part of the key so two *different*
        findings on the same file/line/rule (e.g. two F1 findings on
        package.json:0, one per package) stay separate, while true
        duplicates (same file, line, rule and message) still merge.
        """
        normalised = self.message.strip().lower()[:120]
        return (self.file, self.line, self.rule_id, normalised)


# Tool priority for dedup: when several tools report the same issue
# (same file, line, rule, normalised message), the winner is the
# earliest tool in this order — own rules first, then the external
# tools in TOOL_KEYS order (see tools.TOOL_KEYS; keep the two in
# sync). This is the old whole-list dedup order made explicit: the
# scanner used to append findings in this order and keep the first,
# so the winner was deterministic. The streaming writer (Phase 10)
# sees tools in completion order, which varies run to run — without
# a fixed priority the same vulnerability flips between e.g. trivy
# and osv (seen live 2026-12-02, bench-v4 deleted scenario, both
# fixtures). Unknown tools sort last and keep first-arrived.
TOOL_PRIORITY = (
    "codescope", "semgrep", "trivy", "gitleaks", "ruff", "biome",
    "lizard", "jscpd", "osv",
)
_TOOL_PRIORITY_INDEX = {t: i for i, t in enumerate(TOOL_PRIORITY)}


# Called by dedup_findings. Inputs: tool. Returns int.
def tool_priority(tool: str) -> int:
    """Dedup rank of a tool: lower wins; unknown tools sort last."""
    return _TOOL_PRIORITY_INDEX.get(tool, len(TOOL_PRIORITY))


def dedup_findings(findings: list[Finding]) -> list[Finding]:
    """Merge duplicates on (file, line, rule_id, normalised message).

    The winner is the highest-priority tool (see TOOL_PRIORITY),
    regardless of arrival order — the old code kept the first in
    list order, which was this same order, so results are identical
    for lists built the old way and deterministic for any order.
    """
    best: dict[tuple, Finding] = {}
    for f in findings:
        key = f.dedup_key()
        if key not in best or tool_priority(f.tool) < tool_priority(best[key].tool):
            best[key] = f
    return list(best.values())


__all__ = ["Finding", "SEVERITIES", "CATEGORIES", "dedup_findings",
           "TOOL_PRIORITY", "tool_priority"]
