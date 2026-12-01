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

    def to_dict(self) -> dict:
        return {
            "tool": self.tool, "rule_id": self.rule_id, "category": self.category,
            "severity": self.severity, "file": self.file, "line": self.line,
            "col": self.col, "message": self.message, "fix": self.fix,
            "safe_fix": self.safe_fix, "status": self.status,
        }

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

    def dedup_key(self) -> tuple:
        """Key for merging the same issue reported by several tools.

        The normalised message is part of the key so two *different*
        findings on the same file/line/rule (e.g. two F1 findings on
        package.json:0, one per package) stay separate, while true
        duplicates (same file, line, rule and message) still merge.
        """
        normalised = self.message.strip().lower()[:120]
        return (self.file, self.line, self.rule_id, normalised)


def dedup_findings(findings: list[Finding]) -> list[Finding]:
    """Merge duplicates on (file, line, rule_id, normalised message). Prefer codescope findings."""
    best: dict[tuple, Finding] = {}
    for f in findings:
        key = f.dedup_key()
        if key not in best:
            best[key] = f
        elif best[key].tool != "codescope" and f.tool == "codescope":
            best[key] = f
    return list(best.values())


__all__ = ["Finding", "SEVERITIES", "CATEGORIES", "dedup_findings"]
