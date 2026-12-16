"""Shared requirements-file scope inference for F1 and advisory normalization."""

import re


_SECTION_KEYWORDS = (
    ("test", ("test", "testing")),
    ("docs", ("doc", "documentation")),
    ("dev", ("dev", "development", "lint", "typing", "ci", "build",
             "pre-commit", "precommit")),
    ("runtime", ("runtime", "production", "main", "core", "dependencies",
                 "requirements")),
)


# Called by _section_scope. Inputs: comment. Returns bool.
def _is_section_header(comment: str) -> bool:
    """True for a short title-like comment ("# Packaging",
    "# Release tools:"), as opposed to an explanatory sentence.
    A header is at most four words with no sentence punctuation;
    a colon inside the text ("# Note: pinned for now") or a URL
    makes it a note, not a header."""
    text = comment.strip().strip("#-=* ").rstrip(":").strip()
    if not text or ":" in text or "/" in text:
        return False
    if any(mark in text for mark in ".,;()[]"):
        return False
    return 1 <= len(re.findall(r"[A-Za-z0-9]+", text)) <= 4


# Called by future.parse_requirements and normalizer._parse_manifest_for_index. Inputs: comment, current, default. Returns str.
def _section_scope(comment: str, current: str,
                   default: str = "runtime") -> str:
    """Scope after a requirements comment line.

    A recognised keyword sets that scope (in a header or in an
    explanatory comment — "# Used in our test cases"). An
    UNRECOGNISED section header ("# Packaging" after
    "# Documentation") resets to the file's default scope instead
    of inheriting the previous section: inheriting labelled a
    packaging tool docs-only (round-2 re-verification). A longer
    explanatory comment with no keyword changes nothing, so a
    note under a header does not lose the section's scope.
    """
    lowered = comment.lower()
    for scope, keywords in _SECTION_KEYWORDS:
        if any(re.search(rf"\b{re.escape(word)}s?\b", lowered)
               for word in keywords):
            return scope
    if _is_section_header(comment):
        return default
    return current


# Called by future.parse_requirements and normalizer._parse_manifest_for_index. Inputs: filename. Returns str.
def _filename_scope(filename: str) -> str:
    lowered = filename.lower()
    if "test" in lowered:
        return "test"
    if "doc" in lowered:
        return "docs"
    if "dev" in lowered:
        return "dev"
    return "runtime"
