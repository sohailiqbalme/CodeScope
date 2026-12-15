# Translates Quick, Standard or Deep into enabled tools, dependency checks and cache policy for
# scanner, server and cli.
"""CodeScope — scan modes (speed programme, Phase 12).

A scan runs in one of three modes:

- ``quick`` — the fast check: discovery, fingerprinting, cached
  parsing, the own (compiler / semantic) rules, Ruff and Biome.
  It skips the slow security / dependency / duplication checks
  (see :data:`QUICK_SKIPPED_CHECKS`). A Quick scan is NEVER a
  complete security audit — the result and the UI say so plainly.
- ``standard`` — the default: everything Quick runs, plus
  Semgrep, Gitleaks, Trivy, OSV, Lizard, jscpd and the dependency
  checks, reusing valid cached results where safe and fresh.
  Standard reproduces the pre-mode behaviour exactly.
- ``deep`` — the full validation: everything Standard runs, but
  with the tool-level result caches bypassed so every configured
  tool re-validates from scratch (see :func:`bypassed_caches`).

Cache correctness across modes (the critical rule): a Quick scan
must never poison Standard / Deep results or vice versa. The
guarantees, by cache:

- Per-file own-rule cache (``file_cache``): shared across modes,
  and sound — the own rules run in every mode, and the entries are
  keyed by (project, file, content hash, config, versions), so a
  reused entry is the same finding set any mode would compute.
- Whole-scan cache (``project_cache``): keyed by mode as well as
  the project fingerprint (see :func:`cache_key_mode`) — a Quick
  scan's warm-reuse row can only satisfy another Quick scan.
- Per-file tool cache (``tool_file_cache``) and whole-result tool
  cache (``tool_result_cache``): keyed per tool, and a mode only
  runs (and therefore only reads / writes) the tools it is allowed
  to use — a Quick scan never touches a Semgrep entry, so its
  missing Semgrep findings can never read as "no findings".
- Registry cache: Quick never runs the dependency checks, so it
  never reads or writes it. Deep bypasses it (fresh lookups).
- Deep never reads the whole-scan cache and never stores a
  whole-scan row: a Deep scan always validates from scratch, so
  no later scan can reuse a Deep result as if it were a Standard
  one.
"""
from __future__ import annotations

from .tools import TOOL_KEYS

SCAN_MODES = ("quick", "standard", "deep")
DEFAULT_MODE = "standard"

# Tools each mode runs (subset of tools.TOOL_KEYS).
MODE_TOOLS: dict[str, frozenset[str]] = {
    "quick": frozenset({"ruff", "biome"}),
    "standard": frozenset(TOOL_KEYS),
    "deep": frozenset(TOOL_KEYS),
}

# What Quick does NOT check: (check id, plain-words label, reason).
# Shown in the scan result ("skipped_checks") and in the UI next to
# the "not a complete security audit" warning. The list is exact:
# every check Quick skips, and nothing it runs.
QUICK_SKIPPED_CHECKS: tuple[dict[str, str], ...] = (
    {
        "check": "semgrep",
        "label": "Semgrep (security rules)",
        "reason": "Quick mode skips the security-rules scan.",
    },
    {
        "check": "trivy",
        "label": "Trivy (vulnerabilities, misconfigurations, secrets, licences)",
        "reason": "Quick mode skips the vulnerability scan.",
    },
    {
        "check": "gitleaks",
        "label": "Gitleaks (leaked secrets)",
        "reason": "Quick mode skips the leaked-secrets scan.",
    },
    {
        "check": "osv",
        "label": "OSV-Scanner (known vulnerabilities in dependencies)",
        "reason": "Quick mode skips the dependency-vulnerability scan.",
    },
    {
        "check": "lizard",
        "label": "Lizard (complexity)",
        "reason": "Quick mode skips the complexity check.",
    },
    {
        "check": "jscpd",
        "label": "jscpd (duplicated code)",
        "reason": "Quick mode skips the duplication check.",
    },
    {
        "check": "dependencies",
        "label": "Dependency checks (outdated / deprecated / vulnerable packages)",
        "reason": "Quick mode skips the dependency checks.",
    },
)

# Plain-words description of each mode for the UI selector and docs.
MODE_DESCRIPTIONS: dict[str, dict[str, str]] = {
    "quick": {
        "label": "Quick",
        "summary": "Fast check — own rules, Ruff and Biome only.",
        "detail": "Runs the own rules, Ruff and Biome. Skips Semgrep, "
                  "Gitleaks, Trivy, OSV, Lizard, jscpd and the dependency "
                  "checks. Not a complete security audit.",
    },
    "standard": {
        "label": "Standard",
        "summary": "The full check — all rules and all tools.",
        "detail": "Runs every check: the own rules, all eight external "
                  "tools and the dependency checks, reusing valid cached "
                  "results where safe and fresh. This is the default.",
    },
    "deep": {
        "label": "Deep",
        "summary": "Full check with every tool re-validated from scratch.",
        "detail": "Runs every check like Standard, but bypasses the "
                  "tool-level result caches, so every configured tool "
                  "re-validates from scratch. Slower; use it when you "
                  "need a fresh, uncached answer.",
    },
}

# Caches Deep bypasses, and why (see the module docstring). The
# per-file own-rule cache (file_cache) is NOT bypassed: its entries
# are a pure function of (content, config, versions), so re-parsing
# would produce identical findings — bypassing it would only cost
# time, not change the answer.
DEEP_BYPASSED_CACHES: tuple[dict[str, str], ...] = (
    {
        "cache": "project_cache",
        "reason": "A Deep scan always validates from scratch, so it "
                  "never reuses a whole-scan result and never stores "
                  "one a later scan could reuse as if it were Standard.",
    },
    {
        "cache": "tool_file_cache (semgrep, lizard, gitleaks)",
        "reason": "Per-file tool findings are re-computed by running "
                  "the tool, instead of reusing stored per-file results.",
    },
    {
        "cache": "tool_result_cache (osv)",
        "reason": "The OSV whole-result cache (manifest fingerprint + "
                  "24 h TTL) is ignored; OSV-Scanner runs live.",
    },
    {
        "cache": "registry_cache",
        "reason": "Dependency registry answers are re-fetched live "
                  "instead of reusing TTL-bounded cached answers.",
    },
    {
        "cache": "ruff persistent cache-dir",
        "reason": "Ruff runs with --no-cache instead of its "
                  "per-project persistent cache directory.",
    },
)


# Called by is_full_audit, coverage_note. Inputs: mode. Returns str. Raises ValueError.
def validate_mode(mode) -> str:
    """Normalise a mode string, or raise ValueError with a clear message."""
    if isinstance(mode, str) and mode.strip().lower() in SCAN_MODES:
        return mode.strip().lower()
    raise ValueError(
        f"unknown scan mode {mode!r}: use one of "
        + ", ".join(SCAN_MODES) + "."
    )


def tools_for_mode(mode: str) -> frozenset[str]:
    """The external tools a mode runs."""
    return MODE_TOOLS[validate_mode(mode)]


def skipped_checks(mode: str) -> list[dict[str, str]]:
    """The checks a mode skips (empty for standard / deep).

    Returns a fresh list of dicts ({check, label, reason}) so
    callers can serialise it straight into a scan result.
    """
    if validate_mode(mode) == "quick":
        return [dict(entry) for entry in QUICK_SKIPPED_CHECKS]
    return []


def runs_dependency_checks(mode: str) -> bool:
    """True unless the mode is quick."""
    return validate_mode(mode) != "quick"


def bypasses_caches(mode: str) -> bool:
    """True only for deep: the tool-level caches are bypassed."""
    return validate_mode(mode) == "deep"


def uses_whole_scan_cache(mode: str) -> bool:
    """True unless the mode is deep (Deep never reuses / stores one)."""
    return validate_mode(mode) != "deep"


def is_full_audit(mode: str) -> bool:
    """True for standard / deep; False for quick.

    Only a full-audit mode may be presented as a complete check —
    the UI must never label a Quick scan as a complete security
    audit.
    """
    return validate_mode(mode) != "quick"


def coverage_note(mode: str) -> str:
    """One plain-words sentence about what this mode did / did not do."""
    mode = validate_mode(mode)
    if mode == "quick":
        skipped = ", ".join(
            entry["label"] for entry in QUICK_SKIPPED_CHECKS)
        return (
            "Quick scan — not a complete security audit. It did not check: "
            f"{skipped}. Run a Standard scan for the full check."
        )
    if mode == "deep":
        return (
            "Deep scan — the full check, with every tool re-validated "
            "from scratch (no cached tool results were reused)."
        )
    return "Standard scan — the full check (all rules and all tools)."


__all__ = [
    "SCAN_MODES", "DEFAULT_MODE", "MODE_TOOLS", "QUICK_SKIPPED_CHECKS",
    "MODE_DESCRIPTIONS", "DEEP_BYPASSED_CACHES", "validate_mode",
    "tools_for_mode", "skipped_checks", "runs_dependency_checks",
    "bypasses_caches", "uses_whole_scan_cache", "is_full_audit",
    "coverage_note",
]
