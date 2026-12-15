# Matches manifest dependencies with source usage and registry metadata. Produces F1 findings and
# coverage warnings for scanner.
"""CodeScope — future-error dependency checks (F1).

Parses dependency manifests, checks each pinned dependency against its
registry and endoflife.date, and reports deprecated / yanked / EOL /
outdated packages as F1 findings.

Rules (DESIGN.md): a deprecated package is a future-error only when it is
actually used in the scanned code. Network calls fail OPEN: any network
error means no finding for that dependency, just a logged warning.
Never installs anything from the scanned project.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shlex
import shutil
import subprocess
import threading
import time
import tomllib
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import date, datetime, timedelta
from pathlib import Path

from .config import (
    DEPRECATED_PACKAGES,
    NETWORK_TIMEOUT,
    REGISTRY_CACHE_TTL_SECONDS,
    REGISTRY_MAX_RETRIES,
    REGISTRY_RETRY_BACKOFF_SECONDS,
    REGISTRY_STAGE_BUDGET_SECONDS,
)
from .models import Finding

logger = logging.getLogger(__name__)

# In-code fallback for well-known dead packages, so the check still works
# fully offline. Values are the suggested replacement.
DEAD_PACKAGES = {
    "moment": "date-fns",
    "request": "node-fetch or axios",
    "node-sass": "sass",
    "nose": "pytest",
    "pycrypto": "pycryptodome",
    "gulp-util": "gulp's built-in utilities (vinyl, fancy-log)",
    "flask-script": "Flask's built-in CLI (flask command)",
    "mock": "unittest.mock (Python standard library)",
    "futures": "concurrent.futures (Python standard library)",
    "enum34": "enum (Python standard library)",
}

# Curated deprecated list from config wins; the offline fallback fills gaps.
KNOWN_DEPRECATED = {**DEAD_PACKAGES, **DEPRECATED_PACKAGES}

# Import-name overrides: the name used in code differs from the package name.
IMPORT_ALIASES = {
    "pycrypto": ["Crypto"],
    "pillow": ["PIL"],
    "pyyaml": ["yaml"],
    "beautifulsoup4": ["bs4"],
    "python-dateutil": ["dateutil"],
    "scikit-learn": ["sklearn"],
    "opencv-python": ["cv2"],
    "argon2-cffi": ["argon2"],
}

STALE_YEARS = 2  # no release in >2 years counts as stale (Low signal)


# Called by add, pypi_info. Inputs: name. Returns str.
def _norm(name: str) -> str:
    """Normalise a package name for comparison (PEP 503 style)."""
    return re.sub(r"[-_.]+", "-", name).lower()


# ---------------------------------------------------------------------------
# Version-spec semantics (2026-12-12 Medium/Low audit, stream B)
# ---------------------------------------------------------------------------
# A declared constraint is NOT a pin. ``jinja2>=3.1.2`` does not pin
# 3.1.2 (and the first digit in the string is the "2" in the package
# name), ``debug: ^4.4.0`` does not pin 4.4.0, and ``httpcore==1.*``
# is satisfied by 1.0.9. F1 therefore keeps the raw declared spec on
# every Dependency and answers three questions about it per ecosystem
# (PEP 440 for Python, semver ranges for npm, and the equivalent
# caret/tilde/pessimistic rules for Cargo/RubyGems/Composer, interval
# notation for Maven, exact module versions for Go):
#
#   * is it an exact pin (==X.Y.Z, a bare full version where the
#     ecosystem means exact, or a lockfile-resolved version)?
#   * does the declared range already allow the latest release?
#     (then there is nothing to upgrade in the manifest — no finding)
#   * what is its floor version? (for messages/cache keys only —
#     never reported as "pinned at")
#
# Unknown shapes (dist-tags, branch names, unparseable specs) answer
# None ("cannot tell") and produce no outdated claim; non-registry
# specs (file:/git+/workspace:/npm: aliases, direct URLs, path deps)
# are not the registry package at all and produce no F1 finding.


# Called by __init__, _registry_lookup_for. Inputs: manifest. Returns str | None.
def _ecosystem_for_manifest(manifest: str) -> str | None:
    name = (manifest or "").lower()
    if name == "package.json":
        return "npm"
    if name == "pyproject.toml" or (
            name.startswith("requirements") and name.endswith(".txt")) or \
            name.endswith("-requirements.txt"):
        return "python"
    if name == "cargo.toml":
        return "cargo"
    if name == "gemfile":
        return "ruby"
    if name == "composer.json":
        return "composer"
    if name == "pom.xml":
        return "maven"
    if name == "go.mod":
        return "go"
    return None


_NON_REGISTRY_PREFIXES = (
    "file:", "link:", "workspace:", "portal:", "git+", "git:", "github:",
    "gitlab:", "bitbucket:", "http://", "https://", "npm:", "catalog:",
    "jsr:", "path:", "url:", "ssh:", "hg+", "svn+", "bzr+",
)


# Called by __init__, _spec_allows. Inputs: spec. Returns bool.
def _is_non_registry_spec(spec: str | None) -> bool:
    if not spec:
        return False
    lowered = spec.strip().lower()
    return lowered.startswith(_NON_REGISTRY_PREFIXES) or "://" in lowered


# Called by _major_of, _spec_allows. Inputs: version. Returns tuple[int, ...].
def _version_parts(version: str | None) -> tuple[int, ...]:
    """Numeric release components of a version ("v1.2.3-rc1" -> (1,2,3))."""
    if not version:
        return ()
    text = str(version).strip().lower().lstrip("v")
    text = text.split("+", 1)[0]
    if "!" in text:  # PEP 440 epoch: 1!2.0 -> release is 2.0
        text = text.split("!", 1)[1]
    m = re.match(r"(\d+(?:\.\d+)*)", text)
    if not m:
        return ()
    return tuple(int(p) for p in m.group(1).split("."))


# Called by _cmp_versions. Inputs: version. Returns tuple[int, int].
def _version_stage(version: str | None) -> tuple[int, int]:
    """(stage_rank, stage_number): dev < alpha < beta < rc < final < post."""
    if not version:
        return (4, 0)
    text = str(version).strip().lower().split("+", 1)[0]
    text = re.sub(r"^v?\d+(?:\.\d+)*", "", text)
    text = text.strip(".-_ ")
    if not text:
        return (4, 0)
    number_match = re.search(r"(\d+)", text)
    number = int(number_match.group(1)) if number_match else 0
    # Earliest stage wins for combined suffixes (1.0a1.dev1 < 1.0a1).
    ranks = []
    if "dev" in text:
        ranks.append(0)
    if re.search(r"(?<![a-z])a(?:lpha)?(?![a-z])|alpha", text):
        ranks.append(1)
    if re.search(r"(?<![a-z])b(?:eta)?(?![a-z])|beta", text):
        ranks.append(2)
    if re.search(r"rc|pre(?:view)?|(?<![a-z])c(?![a-z])", text):
        ranks.append(3)
    if ranks:
        return (min(ranks), number)
    if re.search(r"post|rev|(?<![a-z])r(?![a-z])", text):
        return (5, number)
    return (4, 0)


# Normalize time values for consistent age comparisons.
# Called by _cmp_versions. Inputs: version. Returns int.
def _epoch(version: str | None) -> int:
    if version and "!" in str(version):
        head = str(version).split("!", 1)[0].strip()
        if head.isdigit():
            return int(head)
    return 0


# Called by _spec_allows, _versions_equal. Inputs: a, b. Returns int.
def _cmp_versions(a: str | None, b: str | None) -> int:
    """-1/0/1 version comparison with zero-padding (1.0 == 1.0.0)."""
    if _epoch(a) != _epoch(b):
        return -1 if _epoch(a) < _epoch(b) else 1
    pa, pb = _version_parts(a), _version_parts(b)
    width = max(len(pa), len(pb))
    pa += (0,) * (width - len(pa))
    pb += (0,) * (width - len(pb))
    if pa != pb:
        return -1 if pa < pb else 1
    sa, sb = _version_stage(a), _version_stage(b)
    if sa != sb:
        return -1 if sa < sb else 1
    return 0


# Called by _findings_for_dep, _maven_range_allows. Inputs: a, b. Returns bool.
def _versions_equal(a: str | None, b: str | None) -> bool:
    return bool(a and b) and _cmp_versions(a, b) == 0


# Called by _major_behind. Inputs: version. Returns int | None.
def _major_of(version: str | None) -> int | None:
    parts = _version_parts(version)
    return parts[0] if parts else None


# One comparator token: operator + version (wildcards allowed).
_COMPARATOR_RE = re.compile(
    r"^\s*(===|==|!=|>=|<=|~=|~>|>|<|=|\^|~)?\s*"
    r"(v?\d[0-9A-Za-z.\-+!]*?(?:\.\*)?|\*|x|X)\s*$")


# Called by _spec_allows, _spec_is_exact. Inputs: spec, ecosystem. Returns list[str].
def _split_comparators(spec: str, ecosystem: str | None) -> list[str]:
    """Comparator tokens of one AND-set (no ``||`` alternatives)."""
    text = spec.strip().strip("()")
    if ecosystem == "python":
        return [t.strip() for t in text.split(",") if t.strip()]
    if ecosystem == "ruby":
        return [t.strip() for t in text.split(",") if t.strip()]
    # npm/composer/cargo: comma and/or whitespace separated. Keep
    # ">= 1.2" together by removing space after an operator first.
    text = re.sub(r"(>=|<=|>|<|=|\^|~)\s+", r"\1", text)
    return [t for t in re.split(r"[\s,]+", text) if t]


# Called by _comparator_allows. Inputs: parts, precision. Returns tuple[int, ...].
def _caret_upper(parts: tuple[int, ...], precision: int) -> tuple[int, ...]:
    """Exclusive upper bound of a caret range (^1.2.3 -> 2.0.0,
    ^0.2.3 -> 0.3.0, ^0.0.3 -> 0.0.4, ^0.0 -> 0.1.0, ^0 -> 1.0.0)."""
    padded = list(parts) + [0] * (3 - len(parts))
    for i in range(min(precision, 3)):
        if padded[i] != 0:
            padded[i] += 1
            return tuple(padded[:i + 1] + [0] * (2 - i))
    # All-zero within the written precision: bump the last written part.
    idx = max(0, min(precision, 3) - 1)
    padded[idx] += 1
    return tuple(padded[:idx + 1] + [0] * (2 - idx))


# Called by _comparator_allows. Inputs: parts, precision, ecosystem. Returns tuple[int, ...].
def _tilde_upper(parts: tuple[int, ...], precision: int,
                 ecosystem: str | None) -> tuple[int, ...]:
    """Exclusive upper bound of a tilde/pessimistic/compatible range.

    npm/cargo ``~1.2.3``/``~1.2`` -> <1.3.0, ``~1`` -> <2.0.0.
    Composer ``~1.2`` -> <2.0.0 but ``~1.2.3`` -> <1.3.0.
    Ruby ``~>2.0`` -> <3.0.0, ``~>2.0.0`` -> <2.1.0.
    Python ``~=1.4`` -> <2.0, ``~=1.4.5`` -> <1.5 (drop last part,
    bump the new last part — same rule as Ruby).
    """
    padded = list(parts) + [0] * (3 - len(parts))
    if ecosystem in ("ruby", "python"):
        idx = max(0, precision - 2)
    elif ecosystem == "composer":
        idx = 0 if precision <= 2 else 1
    else:  # npm / cargo
        idx = 0 if precision <= 1 else 1
    padded[idx] += 1
    return tuple(padded[:idx + 1] + [0] * (2 - idx))


# Called by _spec_allows, _comparator_allows. Inputs: prefix, version. Returns bool.
def _prefix_matches(prefix: tuple[int, ...], version: str) -> bool:
    parts = _version_parts(version)
    padded = parts + (0,) * (len(prefix) - len(parts))
    return padded[:len(prefix)] == prefix


# Called by _spec_allows. Inputs: token, ecosystem, version. Returns bool | None.
def _comparator_allows(token: str, ecosystem: str | None,
                       version: str) -> bool | None:
    """True/False if one comparator allows *version*, None if unknown."""
    m = _COMPARATOR_RE.match(token)
    if not m:
        return None
    operator, raw = m.groups()
    if raw in ("*", "x", "X"):
        return True
    wildcard = raw.endswith(".*") or bool(re.search(r"(?:^|\.)[xX*]$", raw))
    base = re.sub(r"(?:\.(?:\*|[xX]))+$", "", raw).lstrip("v")
    if base in ("", "*"):
        return True
    parts = _version_parts(base)
    if not parts:
        return None
    precision = len(parts)
    cmp_base = _cmp_versions(version, base)

    if wildcard:
        matched = _prefix_matches(parts, version)
        if operator in (None, "=", "=="):
            return matched
        if operator == "!=":
            return not matched
        return None

    if operator == "^":
        upper = ".".join(str(p) for p in _caret_upper(parts, precision))
        return cmp_base >= 0 and _cmp_versions(version, upper) < 0
    if operator in ("~", "~>", "~="):
        upper = ".".join(
            str(p) for p in _tilde_upper(parts, precision, ecosystem))
        return cmp_base >= 0 and _cmp_versions(version, upper) < 0
    if operator in ("==", "==="):
        return cmp_base == 0
    if operator == "!=":
        return cmp_base != 0
    if operator == "=":
        # Partial equality is a prefix range in npm/cargo/composer
        # (=1.2 allows 1.2.9); a full version is exact everywhere.
        if ecosystem in ("npm", "cargo", "composer") and precision < 3:
            return _prefix_matches(parts, version)
        return cmp_base == 0
    if operator in (">=", ">", "<=", "<"):
        if ecosystem == "npm" and precision < 3:
            # npm partial comparators: >1.2 means >=1.3.0 and
            # <=1.2 means <1.3.0 (the partial version is a range).
            bumped = list(parts)
            bumped[-1] += 1
            bumped_text = ".".join(str(p) for p in bumped)
            if operator == ">":
                return _cmp_versions(version, bumped_text) >= 0
            if operator == "<=":
                return _cmp_versions(version, bumped_text) < 0
        return {">=": cmp_base >= 0, ">": cmp_base > 0,
                "<=": cmp_base <= 0, "<": cmp_base < 0}[operator]
    # Bare version: meaning depends on the ecosystem.
    if ecosystem == "cargo":
        # Cargo's default is a caret requirement, even written in full.
        upper = ".".join(str(p) for p in _caret_upper(parts, precision))
        return cmp_base >= 0 and _cmp_versions(version, upper) < 0
    if ecosystem in ("npm", "composer") and precision < 3:
        return _prefix_matches(parts, version)
    # Ruby / Maven / Go / full npm+composer: exact.
    return cmp_base == 0


# Called by _spec_allows. Inputs: spec, version. Returns bool | None.
def _maven_range_allows(spec: str, version: str) -> bool | None:
    """Maven interval notation: [1.0,2.0), (,1.0], [1.2], ..."""
    m = re.fullmatch(r"\s*([\[\(])\s*([^,\]\)]*)\s*"
                     r"(?:,\s*([^,\]\)]*)\s*)?([\]\)])\s*", spec)
    if not m:
        return None
    open_bracket, low, high, close_bracket = m.groups()
    if high is None:  # [1.2] is an exact version
        return _versions_equal(version, low) if low else None
    if low:
        c = _cmp_versions(version, low)
        if c < 0 or (c == 0 and open_bracket == "("):
            return False
    if high:
        c = _cmp_versions(version, high)
        if c > 0 or (c == 0 and close_bracket == ")"):
            return False
    return True


# Called by _apply_lockfile, parse_manifests. Inputs: spec, ecosystem, version. Returns bool |
# None.
def _spec_allows(spec: str | None, ecosystem: str | None,
                 version: str | None) -> bool | None:
    """Does the declared spec allow *version*? None = cannot tell.

    An empty/unpinned spec allows anything. A dist-tag, branch name
    or other unparseable spec returns None — F1 makes no outdated
    claim it cannot verify from the manifest text.
    """
    if not version:
        return None
    if spec is None or not str(spec).strip() or str(spec).strip() in (
            "*", "x", "X", "latest"):
        # "latest" as an npm dist-tag resolves to the latest release
        # by definition; an unpinned dependency likewise can resolve
        # to it. Neither is behind.
        return True
    text = str(spec).strip()
    if _is_non_registry_spec(text):
        return None
    if ecosystem == "maven" and text[:1] in "[(":
        return _maven_range_allows(text, version)
    if ecosystem in ("npm", "composer"):
        # Hyphen range: "1.2.3 - 2.3.4" (partial upper = prefix range).
        hyphen = re.fullmatch(
            r"(v?\d[0-9A-Za-z.\-+]*)\s+-\s+(v?\d[0-9A-Za-z.\-+]*)", text)
        if hyphen:
            low, high = hyphen.groups()
            if _cmp_versions(version, low.lstrip("v")) < 0:
                return False
            high_parts = _version_parts(high)
            if len(high_parts) < 3:
                return _prefix_matches(high_parts, version) or \
                    _cmp_versions(version, high.lstrip("v")) < 0
            return _cmp_versions(version, high.lstrip("v")) <= 0
    alternatives = text.split("||") if ecosystem in ("npm", "composer") \
        else [text]
    results: list[bool | None] = []
    for alternative in alternatives:
        tokens = _split_comparators(alternative, ecosystem)
        if not tokens:
            results.append(None)
            continue
        token_results = [_comparator_allows(t, ecosystem, version)
                         for t in tokens]
        if any(r is False for r in token_results):
            results.append(False)
        elif any(r is None for r in token_results):
            results.append(None)
        else:
            results.append(True)
    if any(r is True for r in results):
        return True
    if any(r is None for r in results):
        return None
    return False


# Called by __init__. Inputs: spec, ecosystem. Returns bool.
def _spec_is_exact(spec: str | None, ecosystem: str | None) -> bool:
    """True only when the spec names one exact version.

    ``==1.2.3`` / ``=1.2.3`` / a bare full version in npm, Composer,
    Ruby, Maven or Go. Ranges, wildcards, partial versions, caret
    (Cargo's bare default included) and unpinned specs are not pins.
    """
    if not spec or not str(spec).strip():
        return False
    text = str(spec).strip()
    if ecosystem == "maven" and text[:1] in "[(":
        m = re.fullmatch(r"\[\s*([^,\]\)]+)\s*\]", text)
        return bool(m and _version_parts(m.group(1)))
    tokens = _split_comparators(text.split("||")[0], ecosystem)
    if len(tokens) != 1 or "||" in text:
        return False
    m = _COMPARATOR_RE.match(tokens[0])
    if not m:
        return False
    operator, raw = m.groups()
    if raw in ("*", "x", "X") or "*" in raw or re.search(r"(?:^|\.)[xX]$", raw):
        return False
    parts = _version_parts(raw)
    if not parts:
        return False
    if operator in ("==", "==="):
        return True
    if operator == "=":
        return ecosystem not in ("npm", "cargo", "composer") \
            or len(parts) >= 3
    if operator is None:
        if ecosystem == "cargo":
            return False  # bare Cargo version = caret range
        if ecosystem in ("npm", "composer"):
            return len(parts) >= 3
        return True  # ruby / maven / go bare version is exact
    return False


# Called by add, parse_pom. Inputs: spec. Returns str | None.
def _spec_floor_version(spec) -> str | None:
    """Floor/base version named by a spec, or None.

    The first lower-bound/exact/caret/tilde version in the spec —
    never a digit from the package name (callers pass the spec part
    only) and never an upper bound (``<2`` has no floor). Used as
    ``Dependency.version`` for cache keys and messages; it is not a
    pin claim.
    """
    if isinstance(spec, dict):
        return _spec_floor_version(spec.get("version"))
    if not isinstance(spec, str) or not spec.strip():
        return None
    text = spec.strip()
    if _is_non_registry_spec(text):
        return None
    # Defensive: a full PEP 508 string ("h2>=3,<5") must not yield
    # the digit inside the package name.
    named = re.match(r"^[A-Za-z0-9_.\-]+(?:\[[^\]]*\])?\s*(?=[<>=!~^])", text)
    if named:
        text = text[named.end():]
    if text[:1] in "[(":  # Maven interval: floor is the low bound
        m = re.match(r"[\[\(]\s*(v?\d[0-9A-Za-z.\-+]*)", text)
        return m.group(1).lstrip("v") if m else None
    hyphen = re.match(r"(v?\d[0-9A-Za-z.\-+]*)\s+-\s+", text)
    if hyphen:
        return hyphen.group(1).lstrip("v")
    for token in _split_comparators(text.split("||")[0], None):
        m = _COMPARATOR_RE.match(token)
        if not m:
            continue
        operator, raw = m.groups()
        if operator in ("<", "<=", "!="):
            continue
        base = re.sub(r"(?:\.(?:\*|[xX]))+$", "", raw).lstrip("v")
        if _version_parts(base):
            return base
    return None


def _version_from_spec(spec) -> str | None:
    """Floor version of a spec string/table (see _spec_floor_version)."""
    return _spec_floor_version(spec)


# Scope keywords for requirements.txt section comments and
# dependency-group names. Duplicated from normalizer.py on purpose:
# F1 must read manifest structure the same way the Trivy/OSV scope
# logic does (same pin, same cap, same label), but that logic is
# private to normalizer.py and stream A owns that file in this fix
# round — importing its privates would couple the two streams.
# Keep the keyword sets in sync with normalizer._SECTION_KEYWORDS /
# _filename_scope / _group_scope.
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
    makes it a note, not a header. Keep in sync with
    normalizer._is_section_header."""
    text = comment.strip().strip("#-=* ").rstrip(":").strip()
    if not text or ":" in text or "/" in text:
        return False
    if any(mark in text for mark in ".,;()[]"):
        return False
    return 1 <= len(re.findall(r"[A-Za-z0-9]+", text)) <= 4


# Called by parse_requirements. Inputs: comment, current, default. Returns str.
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
    Keep in sync with normalizer._section_scope."""
    lowered = comment.lower()
    for scope, keywords in _SECTION_KEYWORDS:
        if any(re.search(rf"\b{re.escape(word)}s?\b", lowered)
               for word in keywords):
            return scope
    if _is_section_header(comment):
        return default
    return current


# Called by parse_requirements. Inputs: filename. Returns str.
def _filename_scope(filename: str) -> str:
    lowered = filename.lower()
    if "test" in lowered:
        return "test"
    if "doc" in lowered:
        return "docs"
    if "dev" in lowered:
        return "dev"
    return "runtime"


# Called by parse_pyproject. Inputs: group. Returns str.
def _group_scope(group: str) -> str:
    """Scope of a dependency-group / extra name (docs/tests/dev/...)."""
    lowered = (group or "").lower()
    if "doc" in lowered:
        return "docs"
    if "test" in lowered:
        return "test"
    return "dev"


# Used by add, parse_pom.
class Dependency:
    """One dependency declared in a manifest file.

    ``version`` is the floor/base version named by the declared spec
    (kept for cache keys and back-compat); ``spec`` is the raw
    declared constraint (``">=3.1.2"``, ``"^4.4.0"``, ``"==1.*"``)
    and ``exact`` says whether that spec is a true exact pin. Only
    an exact pin — or ``resolved_version`` from a sibling lockfile —
    may be reported as "pinned/locked at X"; a range is reported by
    its constraint text, and only when it actually excludes the
    latest release.
    """

    # Inputs: name, version, manifest, line, rel, scope, spec, exact, resolved_version,
    # non_registry, scope_label. Returns None. Updates instance state.
    def __init__(self, name: str, version: str | None, manifest: str,
                 line: int = 0, rel: str | None = None,
                 scope: str = "runtime", spec: str | None = None,
                 exact: bool | None = None,
                 resolved_version: str | None = None,
                 non_registry: bool = False,
                 scope_label: str | None = None):
        self.name = name
        self.version = version
        # Bare manifest filename ("requirements.txt"): the ecosystem
        # discriminator keys off this.
        self.manifest = manifest
        self.line = line
        # Path of the manifest relative to the project root
        # ("requirements.txt", or "sample-deps/requirements.txt" when
        # the project lives under a wrapper directory): the file a
        # finding points at. Defaults to the bare filename.
        self.rel = rel or manifest
        # Dependency scope: "runtime" (shipped), "dev" (devDependencies /
        # require-dev / dev-dependencies tables / dev sections), or
        # "test"/"docs"/"example"/"fixture" (manifest section, group,
        # filename, or the manifest's own path context — set in
        # parse_manifests). F1 severity is capped by scope — a
        # deprecated dev-only package is not a High future-error for
        # the product, and outdatedness in any non-runtime scope is
        # Low (2026-12-12 audits; same scope model as the normalizer).
        self.scope = scope
        # Human label for the scope cap ("test-only dependency",
        # "example manifest"); derived from scope when not given.
        self.scope_label = scope_label
        self.ecosystem = _ecosystem_for_manifest(manifest)
        if spec is None and version:
            # Callers that only know a version (go.mod, pom.xml, older
            # direct construction) declare that version itself.
            spec = version
        self.spec = spec.strip() if isinstance(spec, str) and spec.strip() \
            else None
        self.non_registry = non_registry or _is_non_registry_spec(self.spec)
        self.exact = _spec_is_exact(self.spec, self.ecosystem) \
            if exact is None else exact
        # Version a sibling lockfile resolves this declaration to.
        self.resolved_version = resolved_version

    @property
    def effective_version(self) -> str | None:
        """The one version actually in use, if it is known exactly:
        the lockfile-resolved version, else an exact pin's version.
        A range has no effective version from the manifest alone."""
        if self.resolved_version:
            return self.resolved_version
        if self.exact:
            return self.version
        return None

    @property
    def declared_text(self) -> str:
        """Honest wording for how the dependency is declared."""
        if self.resolved_version:
            return f"locked at {self.resolved_version}"
        if self.exact and self.version:
            return f"pinned at {self.version}"
        if self.spec:
            return f"declared as '{self.spec}'"
        return "declared without a version constraint"

    # Provide a diagnostic representation without changing the analysis state.
    # Called by Python protocol. Returns str.
    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Dependency({self.name!r}, {self.version!r}, {self.manifest!r})"


# ---------------------------------------------------------------------------
# Manifest parsing
# ---------------------------------------------------------------------------
# Every parser records the raw declared spec (never just its first
# number) and the dependency's scope (manifest section / group /
# filename), so _findings_for_dep can tell an exact pin from a range
# and cap severity by scope. Line numbers are located in the file
# text where the format allows it (JSON/TOML parsers lose them).

_REQ_RE = re.compile(
    r"^\s*([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*(.*)$"
)


# Called by parse_pom, parse_cargo. Inputs: path. Returns list[str].
def _read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        logger.warning("cannot read %s: %s", path, exc)
        return []


# Called by _load_json_manifest. Inputs: text. Returns tuple. Raises ValueError.
def _parse_json_with_key_lines(text: str):
    """Parse JSON, also returning ``{key_path: line}`` for every
    object key (1-based line of the key itself).

    A dependency's line must be its declaration inside the
    dependencies section — the first textual occurrence of the
    package name is just as often a ``keywords`` entry, a script
    value, or the project's own ``"name"`` (2026-12-12 ten-repo
    audit: koa/lodash/got F1 findings pointed at all three).
    Substring search cannot tell those apart; the JSON structure
    can. Raises ValueError on invalid JSON.
    """
    decoder = json.JSONDecoder()
    key_lines: dict[tuple, int] = {}
    pos = 0
    line = 1
    end = len(text)

    # Called by skip_ws, parse_value. Inputs: to. Returns None.
    def advance(to: int) -> None:
        nonlocal pos, line
        line += text.count("\n", pos, to)
        pos = to

    # Called by parse_value, _parse_json_with_key_lines. Returns None.
    def skip_ws() -> None:
        p = pos
        while p < end and text[p] in " \t\r\n":
            p += 1
        advance(p)

    # Called by _parse_json_with_key_lines. Inputs: path. Returns obj. Raises ValueError.
    def parse_value(path: tuple):
        skip_ws()
        if pos >= end:
            raise ValueError("unexpected end of JSON")
        char = text[pos]
        if char == "{":
            advance(pos + 1)
            obj: dict = {}
            skip_ws()
            if pos < end and text[pos] == "}":
                advance(pos + 1)
                return obj
            while True:
                skip_ws()
                if pos >= end or text[pos] != '"':
                    raise ValueError("expected object key")
                key_line = line
                key, nxt = decoder.raw_decode(text, pos)
                advance(nxt)
                key_lines[path + (key,)] = key_line
                skip_ws()
                if pos >= end or text[pos] != ":":
                    raise ValueError("expected ':' after object key")
                advance(pos + 1)
                obj[key] = parse_value(path + (key,))
                skip_ws()
                if pos < end and text[pos] == ",":
                    advance(pos + 1)
                    continue
                if pos < end and text[pos] == "}":
                    advance(pos + 1)
                    return obj
                raise ValueError("expected ',' or '}' in object")
        if char == "[":
            advance(pos + 1)
            arr: list = []
            skip_ws()
            if pos < end and text[pos] == "]":
                advance(pos + 1)
                return arr
            while True:
                arr.append(parse_value(path + (len(arr),)))
                skip_ws()
                if pos < end and text[pos] == ",":
                    advance(pos + 1)
                    continue
                if pos < end and text[pos] == "]":
                    advance(pos + 1)
                    return arr
                raise ValueError("expected ',' or ']' in array")
        value, nxt = decoder.raw_decode(text, pos)
        advance(nxt)
        return value

    data = parse_value(())
    skip_ws()
    if pos != end:
        raise ValueError("trailing data after JSON value")
    return data, key_lines


# Called by parse_composer, parse_package_json. Inputs: path. Returns tuple.
def _load_json_manifest(path: Path):
    """``(data, key_lines)`` for a JSON manifest, or ``(None, {})``
    when it cannot be parsed (warning logged, as before)."""
    text = "\n".join(_read_lines(path))
    try:
        data, key_lines = _parse_json_with_key_lines(text)
    except (ValueError, RecursionError) as exc:
        # Fall back to the stdlib parser: if it succeeds the data is
        # still usable (lines unknown, reported as 0 — never a
        # guessed first-occurrence line); if it also fails, the
        # manifest is genuinely unparseable.
        try:
            return json.loads(text), {}
        except json.JSONDecodeError:
            logger.warning("cannot parse %s: %s", path, exc)
            return None, {}
    if not isinstance(data, dict):
        return {}, key_lines
    return data, key_lines


# Called by flush. Inputs: text. Returns tuple[str, ...].
def _toml_split_key(text: str) -> tuple[str, ...]:
    """Dotted TOML key/header path -> segments, honouring quoted
    segments (``target.'cfg(unix)'.dependencies``)."""
    segments: list[str] = []
    current = ""
    quote: str | None = None
    i = 0
    while i < len(text):
        char = text[i]
        if quote:
            if char == quote and not (quote == '"' and i > 0
                                      and text[i - 1] == "\\"):
                quote = None
            else:
                current += char
        elif char in "\"'":
            quote = char
        elif char == ".":
            segments.append(current.strip())
            current = ""
        else:
            current += char
        i += 1
    if current.strip() or segments:
        segments.append(current.strip())
    return tuple(s for s in segments if s != "")


# Called by flush, _toml_positions. Inputs: line. Returns str.
def _toml_code_part(line: str) -> str:
    """A TOML line with any ``#`` comment outside strings removed."""
    quote: str | None = None
    i = 0
    while i < len(line):
        char = line[i]
        if quote:
            if char == quote and not (quote == '"' and i > 0
                                      and line[i - 1] == "\\"):
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "#":
            return line[:i]
        i += 1
    return line


# Called by _toml_positions. Inputs: code. Returns int.
def _toml_bracket_delta(code: str) -> int:
    """Net ``[``/``{`` minus ``]``/``}`` outside strings."""
    delta = 0
    quote: str | None = None
    i = 0
    while i < len(code):
        char = code[i]
        if quote:
            if char == quote and not (quote == '"' and i > 0
                                      and code[i - 1] == "\\"):
                quote = None
        elif char in "\"'":
            quote = char
        elif char in "[{":
            delta += 1
        elif char in "]}":
            delta -= 1
        i += 1
    return delta


# Called by parse_cargo, parse_pyproject. Inputs: lines. Returns dict.
def _toml_positions(lines: list[str]) -> dict:
    """Structural positions in a TOML document.

    Returns ``{"headers": [(path, line)], "assignments":
    [(path, line, statement_text)]}`` where *path* is the full
    dotted path (current table + key) and *line* is where the
    header/assignment starts. Multi-line arrays and inline tables
    are one logical statement. This is what lets a dependency's
    line be its declaration inside its own table, instead of the
    first line that merely mentions the name (a ``[package] name``,
    a comment, a feature list, another table's entry).
    """
    headers: list[tuple[tuple, int]] = []
    assignments: list[tuple[tuple, int, str]] = []
    table: tuple = ()
    pending: list[str] = []
    pending_line = 0
    depth = 0
    triple: str | None = None

    # Called by _toml_positions. Returns None.
    def flush() -> None:
        nonlocal table
        if not pending:
            return
        statement = "\n".join(pending)
        code = "\n".join(_toml_code_part(part) for part in pending)
        stripped = code.strip()
        header = re.match(r"\[\[?\s*(.+?)\s*\]\]?\s*$", stripped,
                          re.DOTALL)
        if header and "=" not in stripped.split("]", 1)[0]:
            table = _toml_split_key(header.group(1))
            headers.append((table, pending_line))
            return
        # Assignment: first '=' outside strings separates key/value.
        quote: str | None = None
        for i, char in enumerate(code):
            if quote:
                if char == quote and not (quote == '"' and i > 0
                                          and code[i - 1] == "\\"):
                    quote = None
            elif char in "\"'":
                quote = char
            elif char == "=":
                key = _toml_split_key(code[:i].strip())
                if key:
                    assignments.append(
                        (table + key, pending_line, statement))
                return

    for lineno, raw in enumerate(lines, start=1):
        if not pending:
            if not _toml_code_part(raw).strip():
                continue
            pending_line = lineno
        pending.append(raw)
        if triple:
            if triple in raw:
                triple = None
            else:
                continue
        else:
            for marker in ('"""', "'''"):
                if raw.count(marker) % 2 == 1:
                    triple = marker
                    break
            if triple:
                continue
            depth += _toml_bracket_delta(_toml_code_part(raw))
        if depth <= 0 and triple is None:
            flush()
            pending = []
            depth = 0
    if pending:
        flush()
    return {"headers": headers, "assignments": assignments}


# Called by parse_pyproject. Inputs: statement, start_line. Returns tokens.
def _toml_string_tokens(statement: str, start_line: int):
    """``[(value, line)]`` for every string literal in a TOML
    statement, in document order (array elements keep their own
    line inside a multi-line array)."""
    tokens: list[tuple[str, int]] = []
    i = 0
    while i < len(statement):
        char = statement[i]
        if char == "#":
            newline = statement.find("\n", i)
            i = len(statement) if newline < 0 else newline + 1
            continue
        if char not in "\"'":
            i += 1
            continue
        line = start_line + statement.count("\n", 0, i)
        if statement.startswith(char * 3, i):
            close = statement.find(char * 3, i + 3)
            if close < 0:
                break
            raw = statement[i + 3:close]
            i = close + 3
        else:
            j = i + 1
            while j < len(statement):
                if statement[j] == char and not (
                        char == '"' and statement[j - 1] == "\\"):
                    break
                if statement[j] == "\n":
                    break
                j += 1
            raw = statement[i + 1:j]
            i = j + 1
        if char == '"':
            try:
                raw = json.loads(f'"{raw}"')
            except json.JSONDecodeError:
                pass
        tokens.append((raw, line))
    return tokens


# Called by parse_cargo. Inputs: positions, table_path, name. Returns int.
def _toml_declaration_line(positions: dict, table_path: tuple,
                           name: str) -> int:
    """Line where *name* is declared in the table at *table_path*:
    its assignment there, a dotted sub-assignment
    (``name.version = ...``), or a ``[table.name]`` header.
    0 when the structure cannot be located — never a mention
    elsewhere in the file."""
    wanted = table_path + (name,)
    best = 0
    for path, line in positions["headers"]:
        if path[:len(wanted)] == wanted and (not best or line < best):
            best = line
    for path, line, statement in positions["assignments"]:
        if path[:len(wanted)] == wanted and (not best or line < best):
            best = line
        elif path == table_path:
            # Inline-table form: dependencies = {name = "1.0", ...}
            # — the key inside this assignment's own statement,
            # nowhere else in the file.
            m = re.search(
                rf"(?:^|[{{,]\s*)[\"']?{re.escape(name)}[\"']?\s*=",
                statement)
            if m:
                inline_line = line + statement.count(
                    "\n", 0, m.start())
                if not best or inline_line < best:
                    best = inline_line
    return best


# Called by parse_pom. Inputs: lines. Returns list[tuple[str, int]].
def _pom_dependency_lines(lines: list[str]) -> list[tuple[str, int]]:
    """``[(artifactId, line)]`` for every ``<dependency>`` block in
    document order, the line of its own ``<artifactId>`` tag.

    The first textual occurrence of an artifact name is often a
    property, a plugin, or the project's own artifactId — the
    declaration is the one inside the dependency block (an
    ``<exclusion>``'s artifactId inside the block is not it).
    """
    text = "\n".join(lines)
    # Blank out comments, preserving line breaks.
    text = re.sub(r"<!--.*?-->",
                  lambda m: re.sub(r"[^\n]", " ", m.group(0)),
                  text, flags=re.DOTALL)
    tag_re = re.compile(
        r"<(/?)(?:[A-Za-z_][\w.\-]*:)?"
        r"(dependency|exclusion|artifactId)\b[^>]*?(/?)>"
        r"(?:([^<]*)</(?:[A-Za-z_][\w.\-]*:)?artifactId\s*>)?")
    found: list[tuple[str, int]] = []
    in_dependency = 0
    in_exclusion = 0
    recorded = True
    for m in tag_re.finditer(text):
        closing, tag, self_closing, body = m.groups()
        if tag == "dependency":
            if closing:
                in_dependency = max(0, in_dependency - 1)
            elif not self_closing:
                in_dependency += 1
                recorded = False
        elif tag == "exclusion":
            if closing:
                in_exclusion = max(0, in_exclusion - 1)
            elif not self_closing:
                in_exclusion += 1
        elif tag == "artifactId" and not closing and in_dependency \
                and not in_exclusion and not recorded:
            artifact = (body or "").strip()
            if artifact:
                found.append(
                    (artifact, text.count("\n", 0, m.start()) + 1))
                recorded = True
    return found


def parse_requirements(path: Path) -> list[Dependency]:
    """Parse a requirements.txt, keeping each declared spec and the
    scope of the section it sits under.

    Section comments (``# Documentation``, ``# Tests & Linting``)
    and the filename (``requirements-dev.txt``) set scope exactly
    as the normalizer's Trivy/OSV scope logic reads them, so the
    same pin gets the same cap and label from every tool.
    """
    deps: list[Dependency] = []
    default_scope = _filename_scope(path.name)
    scope = default_scope
    pending: str | None = None
    pending_lineno = 0
    for lineno, raw in enumerate(_read_lines(path), start=1):
        line = raw.strip()
        if pending is not None:
            line = pending + line
            lineno = pending_lineno
            pending = None
        if line.endswith("\\"):
            pending = line[:-1].strip() + " "
            pending_lineno = lineno
            continue
        if not line:
            continue
        if line.startswith("#"):
            scope = _section_scope(line.lstrip("#"), scope,
                                   default_scope)
            continue
        if line.startswith(("-", "git+", "http://", "https://")):
            continue  # options (-r/-e/--hash), VCS/URL installs
        # Inline comment and environment marker are not part of the spec.
        line = line.split(" #", 1)[0].split(";", 1)[0].strip()
        m = _REQ_RE.match(line)
        if not m:
            continue
        name, _extras, rest = m.groups()
        rest = rest.strip()
        non_registry = False
        if rest.startswith("@"):
            # Direct reference (name @ https://...): not a registry pin.
            spec = rest[1:].strip() or None
            non_registry = True
        else:
            spec = rest.strip("()").strip() or None
        deps.append(Dependency(
            name, _spec_floor_version(spec), path.name, lineno,
            scope=scope, spec=spec, non_registry=non_registry,
            scope_label=f"{scope}-only dependency" if scope != "runtime"
            else None))
    return deps


def parse_package_json(path: Path) -> list[Dependency]:
    """Parse package.json dependencies + devDependencies, keeping
    the declared semver range (``^4.4.0`` is not a pin)."""
    deps: list[Dependency] = []
    data, key_lines = _load_json_manifest(path)
    if data is None:
        return deps
    for section in ("dependencies", "devDependencies"):
        scope = "dev" if section == "devDependencies" else "runtime"
        section_data = data.get(section)
        if not isinstance(section_data, dict):
            continue
        for name, spec in section_data.items():
            spec_text = spec if isinstance(spec, str) else None
            deps.append(Dependency(
                name, _spec_floor_version(spec_text), path.name,
                key_lines.get((section, name), 0),
                scope=scope, spec=spec_text,
                scope_label="dev-only dependency" if scope == "dev"
                else None))
    return deps


def parse_pom(path: Path) -> list[Dependency]:
    """Parse pom.xml dependencies (artifactId/version/scope)."""
    deps: list[Dependency] = []
    lines = _read_lines(path)
    try:
        tree = ET.parse(path)
    except (OSError, ET.ParseError) as exc:
        logger.warning("cannot parse %s: %s", path, exc)
        return deps
    root = tree.getroot()
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}")[0] + "}"
    properties_el = root.find(f"{ns}properties")
    properties = {
        (child.tag[len(ns):] if child.tag.startswith(ns) else child.tag): (
            child.text or ""
        )
        for child in (properties_el if properties_el is not None
                      else [])
    }

    # Called by parse_pom. Inputs: value. Returns str | None.
    def _resolve(value: str | None) -> str | None:
        if not value:
            return None
        m = re.fullmatch(r"\$\{([^}]+)\}", value.strip())
        if m:
            return properties.get(m.group(1), value)
        return value.strip()

    # Declaration lines from the <dependency> blocks themselves,
    # consumed in document order (the same order root.iter yields).
    block_lines = _pom_dependency_lines(lines)
    block_pos = 0

    # Called by add, parse_pom. Inputs: artifact. Returns int.
    def declaration_line(artifact: str) -> int:
        nonlocal block_pos
        for i in range(block_pos, len(block_lines)):
            if block_lines[i][0] == artifact:
                block_pos = i + 1
                return block_lines[i][1]
        return 0

    for dep in root.iter(f"{ns}dependency"):
        artifact = dep.find(f"{ns}artifactId")
        version_el = dep.find(f"{ns}version")
        if artifact is None or not artifact.text:
            continue
        group = dep.find(f"{ns}groupId")
        name = artifact.text.strip()
        if group is not None and group.text:
            name = f"{group.text.strip()}:{name}"
        spec = _resolve(version_el.text if version_el is not None else None)
        if spec and "${" in spec:
            spec = None  # unresolved property: version unknown
        scope_el = dep.find(f"{ns}scope")
        scope_text = (scope_el.text or "").strip() \
            if scope_el is not None else ""
        scope = "test" if scope_text == "test" else \
            "dev" if scope_text in ("provided", "system") else "runtime"
        deps.append(Dependency(
            name, _spec_floor_version(spec), path.name,
            declaration_line(artifact.text.strip()),
            scope=scope, spec=spec,
            scope_label=f"{scope}-only dependency" if scope != "runtime"
            else None))
    return deps


_GO_REQUIRE_RE = re.compile(r"^\s*([^\s]+)\s+(v[^\s]+)")


def parse_go_mod(path: Path) -> list[Dependency]:
    """Parse go.mod require lines (single-line and block form).
    A go.mod version is the module version MVS selected: exact."""
    deps: list[Dependency] = []
    in_block = False
    for lineno, raw in enumerate(_read_lines(path), start=1):
        line = raw.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require ") or in_block:
            body = line[len("require "):] if line.startswith("require ") else line
            m = _GO_REQUIRE_RE.match(body)
            if m:
                deps.append(Dependency(
                    m.group(1), m.group(2).lstrip("v"), path.name, lineno,
                    spec=m.group(2)))
    return deps


# Called by parse_cargo, parse_pyproject. Inputs: path. Returns dict.
def _load_toml(path: Path) -> dict:
    """Parse a TOML file, returning {} (with a warning) on failure."""
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, tomllib.TOMLDecodeError) as exc:
        logger.warning("cannot parse %s: %s", path, exc)
        return {}


# Called by add. Inputs: req. Returns tuple[str, str | None, bool].
def _pep508_parts(req: str) -> tuple[str, str | None, bool]:
    """(name, spec, non_registry) from a PEP 508 requirement string.

    The spec is what follows the name/extras — digits inside the
    package name (``h2>=3``) are never part of it. Environment
    markers (``; python_version < "3.9"``) are stripped first so a
    marker version is never read as the declared constraint.
    """
    req = req.split(";", 1)[0].strip()
    m = re.match(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*(.*)$", req)
    if not m:
        return "", None, False
    name, _extras, rest = m.groups()
    rest = rest.strip()
    if rest.startswith("@"):
        return name, rest[1:].strip() or None, True
    return name, rest.strip("()").strip() or None, False


def parse_pyproject(path: Path) -> list[Dependency]:
    """Parse pyproject.toml ``[project] dependencies`` (runtime) and
    ``[project.optional-dependencies]`` (an extra named docs/test is
    docs/test scope, any other extra is an optional runtime extra).

    Modern Python projects declare dependencies ONLY here — there
    is no requirements.txt — so without this parser F1 saw no
    dependencies at all for them. The full PEP 508 spec is kept:
    ``jinja2>=3.1.2`` is a minimum bound, not a pin at 3.1.2 (still
    less at the "2" in the name).
    """
    deps: list[Dependency] = []
    data = _load_toml(path)
    project = data.get("project") or {}
    if not isinstance(project, dict):
        return deps
    # Declaration lines from the TOML structure: the string element
    # inside the [project] dependencies array (or the named
    # optional-dependencies group array) — not a comment, the
    # project description, or another group declaring the same
    # requirement earlier in the file. Tokens are consumed in
    # document order, so a requirement declared twice points at
    # both declarations.
    positions = _toml_positions(_read_lines(path))
    token_queues: dict[tuple, list[tuple[str, int]]] = {}
    assignment_lines: dict[tuple, int] = {}
    for assign_path, line, statement in positions["assignments"]:
        if assign_path[:1] != ("project",):
            continue
        assignment_lines.setdefault(assign_path, line)
        token_queues.setdefault(assign_path, []).extend(
            _toml_string_tokens(statement, line))

    # Called by add, parse_pom. Inputs: req, assign_path. Returns int.
    def declaration_line(req: str, assign_path: tuple) -> int:
        # Exact array assignment first, then a parent assignment
        # (inline-table form: optional-dependencies = {docs = [...]}).
        for candidate in (assign_path, assign_path[:-1]):
            queue = token_queues.get(candidate) or []
            for i, (value, line) in enumerate(queue):
                if value == req:
                    del queue[i]
                    return line
        return assignment_lines.get(assign_path, 0)

    # Called by record, walk_deps. Inputs: req, scope, assign_path. Returns None.
    def add(req, scope, assign_path):
        if not isinstance(req, str):
            return
        name, spec, non_registry = _pep508_parts(req)
        if name:
            deps.append(Dependency(
                name, _spec_floor_version(spec), path.name,
                declaration_line(req, assign_path), scope=scope,
                spec=spec, non_registry=non_registry,
                scope_label=f"{scope}-only dependency"
                if scope != "runtime" else None))

    for req in project.get("dependencies") or []:
        add(req, "runtime", ("project", "dependencies"))
    optional = project.get("optional-dependencies") or {}
    if isinstance(optional, dict):
        for group, reqs in optional.items():
            scope = _group_scope(group)
            if scope == "dev":
                scope = "runtime"  # a named extra ships with the product
            for req in reqs or []:
                add(req, scope,
                    ("project", "optional-dependencies", group))
    return deps


# Called by parse_cargo. Inputs: data. Returns list[tuple[dict, str, tuple]].
def _toml_dependency_tables(data: dict) -> list[tuple[dict, str, tuple]]:
    """Every ``dependencies`` / ``dev-dependencies`` /
    ``build-dependencies`` table in a TOML document, at any depth
    (covers ``[target.'cfg(...)'.dependencies]`` in Cargo.toml),
    each with its scope (dev/build tables are "dev", the rest
    "runtime") and its dotted path, so declaration lines can be
    located inside that exact table."""
    tables: list[tuple[dict, str, tuple]] = []
    wanted = {"dependencies", "dev-dependencies", "build-dependencies"}

    # Traverse child records within the enclosing collector, preserving its scope and accumulated
    # evidence.
    # Called by _toml_uses_package, _extra_usage_files. Inputs: node, path. Returns None.
    def walk(node, path: tuple):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in wanted and isinstance(value, dict):
                    scope = "runtime" if key == "dependencies" else "dev"
                    tables.append((value, scope, path + (key,)))
                else:
                    walk(value, path + (key,))

    walk(data, ())
    return tables


def parse_cargo(path: Path) -> list[Dependency]:
    """Parse Cargo.toml dependency tables (``name = "1.2"`` or
    ``name = { version = "1.2", ... }``). A bare Cargo version is
    a caret range, not a pin; git/path dependencies are not
    registry packages and are marked non-registry.

    Outdated/stale checks use the crates.io registry client
    (``crates_info``); a listed deprecated crate that is used still
    fires High via the deprecated-list check.
    """
    deps: list[Dependency] = []
    data = _load_toml(path)
    positions = _toml_positions(_read_lines(path))
    for table, scope, table_path in _toml_dependency_tables(data):
        for name, spec in table.items():
            non_registry = isinstance(spec, dict) and any(
                key in spec for key in ("git", "path", "registry"))
            spec_text = spec.get("version") if isinstance(spec, dict) \
                else spec
            if not isinstance(spec_text, str):
                spec_text = None
            deps.append(Dependency(
                name, _spec_floor_version(spec_text), path.name,
                _toml_declaration_line(positions, table_path, name),
                scope=scope, spec=spec_text,
                non_registry=non_registry,
                scope_label="dev-only dependency" if scope == "dev"
                else None))
    return deps


_GEM_RE = re.compile(
    r"""^\s*gem\s+['"]([^'"]+)['"]((?:\s*,\s*['"][^'"]+['"])*)""")
_GEM_GROUP_RE = re.compile(r"^\s*group\s+(.+?)\s+do\b")


# Called by parse_gemfile. Inputs: text. Returns str.
def _gem_group_scope(text: str) -> str:
    lowered = text.lower()
    if "test" in lowered:
        return "test"
    if "doc" in lowered:
        return "docs"
    if "development" in lowered or "dev" in lowered:
        return "dev"
    return "runtime"


def parse_gemfile(path: Path) -> list[Dependency]:
    """Parse a Gemfile (``gem 'name', '~> 1.2'`` lines, including
    multiple constraints and ``group :development, :test`` blocks).

    Outdated/stale checks use the RubyGems registry client
    (``rubygems_info``).
    """
    deps: list[Dependency] = []
    block_scopes: list[str | None] = []
    for lineno, raw in enumerate(_read_lines(path), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        group_match = _GEM_GROUP_RE.match(line)
        if group_match:
            block_scopes.append(_gem_group_scope(group_match.group(1)))
            continue
        if re.search(r"\bdo\b\s*(\|[^|]*\|)?\s*$", line):
            block_scopes.append(None)  # source/platform block: keep scope
            continue
        if line == "end":
            if block_scopes:
                block_scopes.pop()
            continue
        m = _GEM_RE.match(line)
        if not m:
            continue
        constraints = re.findall(r"""['"]([^'"]+)['"]""", m.group(2))
        spec = ", ".join(constraints) or None
        scope = next((s for s in reversed(block_scopes) if s), "runtime")
        inline_group = re.search(r"group:\s*\[?([^\],]+)", line)
        if inline_group:
            scope = _gem_group_scope(inline_group.group(1))
        non_registry = bool(re.search(
            r"\b(git|github|path|source):", line))
        deps.append(Dependency(
            m.group(1), _spec_floor_version(spec), path.name, lineno,
            scope=scope, spec=spec, non_registry=non_registry,
            scope_label=f"{scope}-only dependency" if scope != "runtime"
            else None))
    return deps


def parse_composer(path: Path) -> list[Dependency]:
    """Parse composer.json ``require`` + ``require-dev`` (same shape
    as package.json). Outdated/stale checks use the Packagist
    registry client (``packagist_info``); an abandoned package fires
    the deprecated check.
    """
    deps: list[Dependency] = []
    data, key_lines = _load_json_manifest(path)
    if data is None:
        return deps
    for section in ("require", "require-dev"):
        scope = "dev" if section == "require-dev" else "runtime"
        section_data = data.get(section)
        if not isinstance(section_data, dict):
            continue
        for name, spec in section_data.items():
            # Platform packages, not real dependencies.
            if name in ("php", "hhvm") or name.startswith(("ext-", "lib-")):
                continue
            spec_text = spec if isinstance(spec, str) else None
            deps.append(Dependency(
                name, _spec_floor_version(spec_text), path.name,
                key_lines.get((section, name), 0),
                scope=scope, spec=spec_text,
                scope_label="dev-only dependency" if scope == "dev"
                else None))
    return deps


_MANIFEST_PARSERS = {
    "requirements.txt": parse_requirements,
    "pyproject.toml": parse_pyproject,
    "package.json": parse_package_json,
    "pom.xml": parse_pom,
    "go.mod": parse_go_mod,
    "Cargo.toml": parse_cargo,
    "Gemfile": parse_gemfile,
    "composer.json": parse_composer,
}


# Called by parse_manifests. Inputs: name.
def _parser_for_manifest(name: str):
    """Manifest parser for a filename, incl. requirements variants
    (``requirements-dev.txt``, ``test-requirements.txt``)."""
    if name in _MANIFEST_PARSERS:
        return _MANIFEST_PARSERS[name]
    lowered = name.lower()
    if (lowered.startswith("requirements") and lowered.endswith(".txt")) \
            or lowered.endswith("-requirements.txt"):
        return parse_requirements
    return None


# Called by parse_manifests, detect_runtime_versions. Inputs: root, name. Returns list[Path].
def _find_manifests(root: Path, name: str) -> list[Path]:
    """Paths of files called *name* anywhere under *root*.

    Manifests are usually at the project root, but a ZIP scan extracts
    to <work>/<project>/, so they sit one folder down — the old
    root-only lookup silently found no dependencies at all in a zipped
    project and F1 reported nothing. Excluded directories (caches,
    venvs, node_modules) are never searched.
    """
    from .config import EXCLUDE_DIRS

    found: list[Path] = []
    for path in sorted(root.rglob(name)):
        if not path.is_file():
            continue
        if any(part in EXCLUDE_DIRS for part in path.relative_to(root).parts):
            continue
        found.append(path)
    return found


# Sibling lockfile per manifest: a range declaration resolved by a
# lockfile IS an exact version in use ("locked at X"), so outdated
# checks may use it. requirements.txt has no lockfile of its own —
# a sibling uv.lock governs pyproject.toml, not a tooling pin file.
_LOCKFILES = {
    "package.json": "package-lock.json",
    "pyproject.toml": None,  # uv.lock or poetry.lock, tried in order
    "Cargo.toml": "Cargo.lock",
    "Gemfile": "Gemfile.lock",
    "composer.json": "composer.lock",
}


# Called by _apply_lockfile. Inputs: lock_path. Returns dict[str, set[str]].
def _lockfile_versions(lock_path: Path) -> dict[str, set[str]]:
    """{normalised package name: {resolved versions}} from a lockfile."""
    versions: dict[str, set[str]] = {}

    # Called by record, walk_deps. Inputs: name, version. Returns None.
    def add(name, version):
        if name and version:
            versions.setdefault(_norm(str(name)), set()).add(
                str(version).lstrip("v"))

    name = lock_path.name.lower()
    try:
        if name == "package-lock.json":
            data = json.loads(lock_path.read_text(
                encoding="utf-8", errors="replace"))
            for key, entry in (data.get("packages") or {}).items():
                if not key or not isinstance(entry, dict):
                    continue
                # "node_modules/@scope/pkg" / nested node_modules paths.
                pkg = key.rsplit("node_modules/", 1)[-1]
                add(pkg, entry.get("version"))
            # Called by _lockfile_versions. Inputs: deps. Returns None.
            def walk_deps(deps):
                for pkg, entry in (deps or {}).items():
                    if isinstance(entry, dict):
                        add(pkg, entry.get("version"))
                        walk_deps(entry.get("dependencies"))
            walk_deps(data.get("dependencies"))
        elif name in ("uv.lock", "poetry.lock", "cargo.lock"):
            data = _load_toml(lock_path)
            for package in data.get("package") or []:
                if isinstance(package, dict):
                    add(package.get("name"), package.get("version"))
        elif name == "composer.lock":
            data = json.loads(lock_path.read_text(
                encoding="utf-8", errors="replace"))
            for section in ("packages", "packages-dev"):
                for entry in data.get(section) or []:
                    if isinstance(entry, dict):
                        add(entry.get("name"), entry.get("version"))
        elif name == "gemfile.lock":
            for line in _read_lines(lock_path):
                m = re.match(r"^ {4}([A-Za-z0-9_.\-]+) \(([^)]+)\)", line)
                if m:
                    add(m.group(1), m.group(2).split("-", 1)[0])
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("cannot parse lockfile %s: %s", lock_path, exc)
    return versions


# Called by parse_manifests. Inputs: deps, manifest_path, cache. Returns None.
def _apply_lockfile(deps: list[Dependency], manifest_path: Path,
                    cache: dict) -> None:
    """Set ``resolved_version`` on range deps a sibling lockfile pins.

    Ambiguous resolutions (several locked versions of one package,
    none uniquely satisfying the declared spec) are left unresolved
    rather than guessed.
    """
    if manifest_path.name not in _LOCKFILES:
        return
    candidates = ["uv.lock", "poetry.lock"] \
        if manifest_path.name == "pyproject.toml" \
        else [_LOCKFILES[manifest_path.name]]
    locked: dict[str, set[str]] = {}
    for lock_name in candidates:
        lock_path = manifest_path.parent / lock_name
        if lock_path.is_file():
            if lock_path not in cache:
                cache[lock_path] = _lockfile_versions(lock_path)
            locked = cache[lock_path]
            if locked:
                break
    if not locked:
        return
    for dep in deps:
        if dep.exact or dep.non_registry:
            continue
        options = locked.get(_norm(dep.name)) or set()
        if len(options) == 1:
            dep.resolved_version = next(iter(options))
        elif len(options) > 1:
            satisfying = [v for v in options
                          if _spec_allows(dep.spec, dep.ecosystem, v)]
            if len(satisfying) == 1:
                dep.resolved_version = satisfying[0]


_SCOPE_RANK = {"runtime": 4, "dev": 3, "test": 2, "docs": 2,
               "example": 1, "fixture": 1}


# Called by parse_manifests. Inputs: root. Returns dict[str, set[str]].
def _workspace_package_versions(root: Path) -> dict[str, set[str]]:
    """{package name: {local versions}} for workspace-internal
    npm packages.

    A monorepo's own packages (``@scope/api-types`` in
    ``packages/api-types/package.json``) are not on the npm
    registry — they 404 by design, and warning "registry
    checks incomplete (offline or timed out)" for them is
    false (round 4). Recognised generally, in order: the
    ``workspaces`` field of any package.json (list form or
    ``{"packages": [...]}``), ``pnpm-workspace.yaml`` package
    patterns, and the conventional ``packages/*/package.json``
    layout. Only names actually declared by a local
    package.json count — an external dependency that merely
    shares a scope is still registry-checked.
    """
    from .config import EXCLUDE_DIRS

    versions: dict[str, set[str]] = {}

    # Called by resolve_patterns, _workspace_package_versions. Inputs: package_json. Returns None.
    def record(package_json: Path) -> None:
        try:
            data = json.loads(package_json.read_text(
                encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            return
        if isinstance(data, dict) and data.get("name"):
            versions.setdefault(str(data["name"]), set()).add(
                str(data.get("version") or ""))

    # Called by _workspace_package_versions. Inputs: base, patterns. Returns None.
    def resolve_patterns(base: Path, patterns) -> None:
        for pattern in patterns or []:
            if not isinstance(pattern, str) or not pattern.strip():
                continue
            pattern = pattern.strip().rstrip("/")
            if pattern.startswith("!"):
                continue  # exclusion pattern
            try:
                matches = sorted(base.glob(pattern)) \
                    if any(ch in pattern for ch in "*?[") \
                    else [base / pattern]
            except (OSError, ValueError):
                continue
            for match in matches:
                if match.is_dir():
                    record(match / "package.json")
                elif match.name == "package.json":
                    record(match)

    package_jsons = _find_manifests(root, "package.json")
    for package_json in package_jsons:
        try:
            data = json.loads(package_json.read_text(
                encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        workspaces = data.get("workspaces")
        if isinstance(workspaces, dict):
            workspaces = workspaces.get("packages")
        resolve_patterns(package_json.parent, workspaces)
    for workspace_yaml in _find_manifests(root, "pnpm-workspace.yaml"):
        patterns = []
        in_packages = False
        for line in _read_lines(workspace_yaml):
            if re.match(r"^packages\s*:", line):
                in_packages = True
                continue
            if in_packages:
                item = re.match(r"^\s*-\s*['\"]?([^'\"]+?)['\"]?\s*$",
                                line)
                if item:
                    patterns.append(item.group(1))
                elif line.strip() and not line.startswith((" ", "\t")):
                    in_packages = False
        resolve_patterns(workspace_yaml.parent, patterns)
    # Conventional layout even without a workspaces declaration.
    for package_json in package_jsons:
        parts = package_json.relative_to(root).parts
        if len(parts) >= 3 and parts[-3] == "packages" \
                and not any(part in EXCLUDE_DIRS for part in parts):
            record(package_json)
    return versions


# Called by check_dependencies. Inputs: root, manifest_paths. Returns list[Dependency].
def parse_manifests(root: Path, manifest_paths=None) -> list[Dependency]:
    """Parse every recognised manifest under root (any depth).

    A manifest inside a vendored tree (e.g. ``vendor/foo/Cargo.toml``)
    belongs to the vendored library, not to this project, so it is
    skipped — its dependencies are not this project's F1 findings.

    With *manifest_paths* given (the single-pass discovery result —
    relative paths), those are used instead of re-walking the tree
    once per manifest name. (Discovery lists exact manifest names,
    so requirements variants only arrive here when a caller passes
    them or no path list is given.)

    A dependency declared twice in one manifest with the same spec
    (runtime + dev section, runtime + docs extra) is one dependency
    at its most severe scope — the runtime declaration wins, as in
    the normalizer's scope model — not two findings.
    """
    from .vendored import is_vendored

    root = Path(root)
    if manifest_paths is None:
        paths: list[Path] = []
        seen_paths: set[Path] = set()
        patterns = list(_MANIFEST_PARSERS) + [
            "requirements*.txt", "*-requirements.txt"]
        for pattern in patterns:
            for path in _find_manifests(root, pattern):
                if path not in seen_paths:
                    seen_paths.add(path)
                    paths.append(path)
    else:
        paths = [root / Path(rel) for rel in manifest_paths
                 if _parser_for_manifest(Path(rel).name) is not None]
    deps: list[Dependency] = []
    lock_cache: dict = {}
    for path in paths:
        parser = _parser_for_manifest(path.name)
        if parser is None or not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if is_vendored(root, rel):
            continue
        new_deps = parser(path)
        _apply_lockfile(new_deps, path, lock_cache)
        # A manifest inside tests/docs/examples declares
        # non-production dependencies whatever section they are in.
        from .normalizer import path_context

        context = path_context(rel)
        for dep in new_deps:
            dep.rel = rel
            if context is not None:
                dep.scope = context
                dep.scope_label = f"{context} manifest"
        # Same declaration twice in one manifest: keep the most
        # severe scope (runtime wins over dev/test/docs).
        by_key: dict[tuple, Dependency] = {}
        ordered: list[Dependency] = []
        for dep in new_deps:
            key = (_norm(dep.name), dep.spec, dep.resolved_version)
            existing = by_key.get(key)
            if existing is None:
                by_key[key] = dep
                ordered.append(dep)
            elif _SCOPE_RANK.get(dep.scope, 0) > \
                    _SCOPE_RANK.get(existing.scope, 0):
                ordered[ordered.index(existing)] = dep
                by_key[key] = dep
        deps.extend(ordered)
    # Workspace-internal packages are not registry packages:
    # no registry lookup, no F1 finding, and no misleading
    # "registry offline" warning for a name that 404s by
    # design (round 4). A spec that excludes every local
    # version is not satisfied by the workspace copy, so that
    # declaration stays registry-checked.
    workspace_versions = _workspace_package_versions(root) \
        if any(dep.manifest == "package.json" for dep in deps) \
        else {}
    if workspace_versions:
        for dep in deps:
            if dep.manifest != "package.json":
                continue
            local = workspace_versions.get(dep.name)
            if not local:
                continue
            if any(not version
                   or _spec_allows(dep.spec, "npm", version)
                   is not False
                   for version in local):
                dep.non_registry = True
    return deps


# ---------------------------------------------------------------------------
# Usage detection — is the package actually imported/required in the code?
# ---------------------------------------------------------------------------

# Manifest files are never source code: a package name appearing in
# its own declaration must not count as the package being "used".
# They are not skipped wholesale, though — a manifest also carries
# real usage evidence outside the declaration sections (npm/composer
# ``scripts`` invoking the package's CLI, tool-config sections
# referencing it), and that evidence is read section-aware below.
# Declaration-only manifests (requirements.txt, pom.xml, go.mod,
# Gemfile) and lockfiles carry no such evidence and are skipped.
MANIFEST_FILENAMES = {
    "requirements.txt", "package.json", "package-lock.json", "pom.xml",
    "go.mod", "Cargo.toml", "pyproject.toml", "Gemfile", "composer.json",
}

_LOCKFILE_FILENAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock",
    "Cargo.lock", "Gemfile.lock", "uv.lock", "poetry.lock", "go.sum",
}

_DECLARATION_ONLY_MANIFESTS = {
    "requirements.txt", "pom.xml", "go.mod", "Gemfile",
}


# Called by _import_names, _compile_usage_patterns. Inputs: pkg. Returns set[str].
def _package_reference_names(pkg: str) -> set[str]:
    """Every name a package may legitimately be referenced by:
    the full name, the unscoped / last-segment form
    (``@scope/pkg`` -> ``pkg``, ``vendor/pkg`` -> ``pkg``,
    Maven ``group:artifact`` -> ``artifact``), separator variants
    (``alpha-beta`` -> ``alpha_beta`` / ``alphabeta``), and known
    import aliases (``pycrypto`` -> ``Crypto``)."""
    base = pkg.split(":")[-1]
    seeds = {pkg, base, base.rsplit("/", 1)[-1]}
    names: set[str] = set()
    for seed in seeds:
        if not seed:
            continue
        names.add(seed)
        names.add(seed.replace("-", "_"))
        names.add(seed.replace("-", ""))
        names.add(seed.replace("_", "-"))
    names.update(IMPORT_ALIASES.get(_norm(pkg), []))
    return {n for n in names if n}


# Called by scan_usage. Inputs: pkg. Returns list[str].
def _import_names(pkg: str) -> list[str]:
    """Code-side names a package may be imported under."""
    return sorted(_package_reference_names(pkg))


# Called by is_used, scan_usage. Inputs: pkg. Returns mapping.
def _compile_usage_patterns(pkg: str):
    """Compiled usage evidence for one package.

    Usage means structured evidence, never a bare mention: a
    comment or a string containing the word (the lodash audit:
    ``istanbul`` / ``request`` mentioned but never used, reported
    Medium as "actually used") is not usage, and neither is the
    package's own manifest declaration or a ``keywords`` entry.
    Evidence that counts, by file kind (see :func:`_usage_matches`):

    * source: an import/require/use statement naming the package
      (including subpath imports and known import aliases);
    * manifest scripts / shell / Makefile / CI ``run:``: the
      package (or its unscoped bin name) invoked in command
      position, or a ``node_modules/<pkg>/...`` path;
    * HTML: a ``<script src>`` / stylesheet ``<link href>``
      pointing at the package's files;
    * config files: the package named as a config value/key
      (``extends``, ``presets``, ``plugins``, ``INSTALLED_APPS``,
      Cargo ``features``, ...), outside declaration sections.
    """
    names = _package_reference_names(pkg)
    base = pkg.split(":")[-1]
    quoted = {pkg, base, base.rsplit("/", 1)[-1]}
    quoted.update(IMPORT_ALIASES.get(_norm(pkg), []))
    unquoted = set()
    for seed in quoted:
        unquoted.add(seed.rsplit("/", 1)[-1])
        unquoted.add(seed.rsplit("/", 1)[-1].replace("-", "_"))
        unquoted.add(seed.rsplit("/", 1)[-1].replace("-", ""))
    unquoted.update(IMPORT_ALIASES.get(_norm(pkg), []))

    patterns: list[re.Pattern] = []
    for name in sorted(quoted):
        esc = re.escape(name)
        patterns.append(re.compile(
            # require('name') / import('name/sub') / mock('name')
            rf"\b(?:require|import|jest\.mock|vi\.mock)\s*\(\s*"
            rf"['\"]{esc}(?:/[^'\"]*)?['\"]"
            # import x from 'name' / export ... from 'name',
            # side-effect import 'name', multi-line clause } from
            rf"|\b(?:import|export)\b[^\n;]*\bfrom\s+"
            rf"['\"]{esc}(?:/[^'\"]*)?['\"]"
            rf"|^\s*(?:\}}\s*)?from\s+['\"]{esc}(?:/[^'\"]*)?['\"]"
            rf"|\bimport\s+['\"]{esc}(?:/[^'\"]*)?['\"]"
            # Ruby/PHP require 'name'
            rf"|\brequire\s+['\"]{esc}(?:/[^'\"]*)?['\"]"
            # Python dynamic import
            rf"|\b(?:import_module|__import__)\s*\(\s*"
            rf"['\"]{esc}(?:\.[^'\"]*)?['\"]"
            # Ruby gem activation outside the Gemfile
            rf"|\bgem\s+['\"]{esc}['\"]"
            # TS triple-slash types reference
            rf"|<reference\s+types\s*=\s*['\"]{esc}['\"]",
            re.MULTILINE))
    for name in sorted(unquoted):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            continue
        esc = re.escape(name)
        patterns.append(re.compile(
            # Python/Java/Kotlin/Scala/Swift import, Python from-import
            rf"(?:^|[;{{}}]\s*)(?:import\s+(?:static\s+)?{esc}\b"
            rf"|from\s+{esc}\b"
            # Rust use / extern crate
            rf"|use\s+{esc}(?:::|;|\s+as\b)"
            rf"|extern\s+crate\s+{esc}\b"
            # C# using
            rf"|using\s+(?:static\s+)?{esc}(?:\.|;|\s*=))",
            re.MULTILINE))
        patterns.append(re.compile(
            rf"#include\s*[<\"]{esc}(?:[/.][^>\"]*)?[>\"]"))
    # PHP namespace use: vendor/pkg -> use Vendor\Pkg\...;
    # (slim/slim collapses to use Slim\...; a top-level namespace
    # equal to the vendor or package segment is the same evidence).
    segments = [s for s in re.split(r"[/\-_]", base) if s]
    collapsed: list[str] = []
    for segment in segments:
        if not collapsed or collapsed[-1].lower() != segment.lower():
            collapsed.append(segment)
    if collapsed:
        namespace = r"\\".join(re.escape(s) for s in collapsed)
        patterns.append(re.compile(
            rf"(?:^|[;{{}}]\s*)use\s+{namespace}(?:\\|;|\s+as\b)",
            re.MULTILINE | re.IGNORECASE))
    if "/" in base and segments:
        for segment in {segments[0], segments[-1]}:
            patterns.append(re.compile(
                rf"(?:^|[;{{}}]\s*)use\s+{re.escape(segment)}"
                rf"(?:\\|;|\s+as\b)",
                re.MULTILINE | re.IGNORECASE))
    # Go import path (applied only to .go files: a bare quoted
    # string elsewhere is a mention, not an import).
    go_patterns = [
        re.compile(rf"^\s*(?:[A-Za-z_][\w.]*\s+)?"
                   rf"\"{re.escape(name)}(?:/[^\"]*)?\"",
                   re.MULTILINE)
        for name in sorted(quoted)
    ]
    return {"pkg": pkg, "names": names, "patterns": patterns,
            "go_patterns": go_patterns}


# Called by _usage_matches, _html_uses_package. Inputs: text. Returns str.
def _strip_comment_lines(text: str) -> str:
    """Drop lines that are wholly comments (``#``, ``//``, ``*``,
    ``/*``, ``--``, ``<!--``), so a commented-out import or a
    comment mentioning the package is not usage evidence."""
    kept = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("#", "//", "/*", "*", "--", "<!--")):
            continue
        kept.append(line)
    return "\n".join(kept)


# Called by walk, _walk_config. Inputs: value, names. Returns bool.
def _reference_value_matches(value: str, names: set[str]) -> bool:
    """True if a config string value references the package: the
    value is the package name (or a known variant), a module /
    entry-point / path / versioned reference to it
    (``name/sub``, ``name.module``, ``name:main``, ``name@1.0``,
    ``dep:name``), or a path containing it as a segment
    (``vendor/name/...``, ``../node_modules/name/...``).
    A sentence merely containing the word does not match."""
    text = value.strip().strip("'\"")
    if not text or " " in text:
        return False
    lowered = {n.lower() for n in names}
    if text.lower() in lowered:
        return True
    for name in names:
        if re.match(rf"{re.escape(name)}(?:[/.:@<>=!~\[]|$)", text,
                    re.IGNORECASE):
            return True
        if re.match(rf"dep:{re.escape(name)}(?:/|$)", text,
                    re.IGNORECASE):
            return True
    for segment in text.split("/"):
        segment = segment.split("@", 1)[0]
        if segment.lower() in lowered:
            return True
    return False


_RUNNERS_WITH_SUBCOMMAND = {
    "yarn": {"dlx"},
    "pnpm": {"dlx"},
    "npm": {"exec", "x"},
    "bun": {"x"},
    "bundle": {"exec"},
    "composer": {"exec"},
    "uv": {"run", "tool"},
    "poetry": {"run"},
    "pipx": {"run"},
}


# Called by walk, _walk_config. Inputs: command, names. Returns bool.
def _command_uses_package(command, names: set[str]) -> bool:
    """True if a shell command string invokes the package: its
    name (or unscoped bin name) in command position — directly,
    after env assignments / ``cross-env`` / ``npx``-style runners,
    as ``python -m <module>`` — or a ``node_modules/<pkg>/...`` /
    ``vendor/bin/<pkg>`` / ``.bin/<pkg>`` path anywhere.
    The package as a mere argument (``echo request``) or as an
    ``npm run <script>`` name is not an invocation."""
    if not isinstance(command, str) or not command.strip():
        return False
    lowered = {n.lower() for n in names}
    for name in names:
        if re.search(
                rf"(?:node_modules|vendor/bin|\.bin)/"
                rf"{re.escape(name)}(?:/|\s|$|['\"])",
                command, re.IGNORECASE):
            return True
    # Subshells / command substitution start a new command position.
    flattened = re.sub(r"\$\(|`", ";", command).replace(")", ";")
    for segment in re.split(r"&&|\|\||[;|\n]", flattened):
        segment = segment.strip().lstrip("({")
        if not segment:
            continue
        try:
            tokens = shlex.split(segment)
        except ValueError:
            tokens = segment.split()
        tokens = [t.strip("'\"") for t in tokens if t.strip("'\"")]
        while tokens:
            head = tokens[0].rsplit("/", 1)[-1].lower()
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tokens[0]):
                tokens = tokens[1:]  # env assignment prefix
                continue
            if head in ("sudo", "env", "cross-env", "command", "exec",
                        "time", "nice"):
                if head == "command" and len(tokens) > 2 \
                        and tokens[1] == "-v":
                    return tokens[2].rsplit("/", 1)[-1].lower() \
                        in lowered
                tokens = tokens[1:]
                while tokens and tokens[0].startswith("-"):
                    tokens = tokens[1:]
                continue
            if head in ("npx", "bunx"):
                tokens = tokens[1:]
                while tokens and tokens[0].startswith("-"):
                    # npx -p <pkg> <cmd>: the -p value is usage too.
                    if tokens[0] in ("-p", "--package") \
                            and len(tokens) > 1 \
                            and tokens[1].lower() in lowered:
                        return True
                    tokens = tokens[2:] if tokens[0] in (
                        "-p", "--package") else tokens[1:]
                continue
            if head in _RUNNERS_WITH_SUBCOMMAND:
                if len(tokens) > 1 and tokens[1].lower() in \
                        _RUNNERS_WITH_SUBCOMMAND[head]:
                    tokens = tokens[2:]
                    while tokens and tokens[0].startswith("-"):
                        tokens = tokens[1:]
                    continue
                if head in ("yarn", "pnpm", "bun") and len(tokens) > 1 \
                        and tokens[1].lower() != "run":
                    # yarn <bin> / pnpm <bin> runs the package bin
                    # (npm run <script> and yarn run <script> are
                    # script names, not package invocations).
                    tokens = tokens[1:]
                    continue
                break
            if head in ("python", "python3") or \
                    re.fullmatch(r"python\d+(\.\d+)?", head):
                if len(tokens) > 2 and tokens[1] == "-m":
                    module = tokens[2].split(".", 1)[0]
                    return module.lower() in lowered
                break
            if head == "ruby" and len(tokens) > 2 and tokens[1] == "-S":
                return tokens[2].rsplit("/", 1)[-1].lower() in lowered
            break
        # A package named as a loader/plugin flag argument is
        # loaded by that command: mocha --require pkg, node -r
        # pkg, pytest -p pkg, eslint --plugin pkg.
        head_name = tokens[0].rsplit("/", 1)[-1].lower() if tokens \
            else ""
        for i, token in enumerate(tokens):
            flag, _, inline_value = token.partition("=")
            # Short flags are command-specific (-r/-p mean other
            # things to rm/mkdir); long loader flags are not.
            if flag in ("--require", "--plugin", "--presets",
                        "--preset", "--extends", "--import",
                        "--loader") or (
                    flag == "-r" and head_name in (
                        "node", "mocha", "jest", "vitest", "ava",
                        "tap")) or (
                    flag == "-p" and head_name in (
                        "pytest", "py.test")):
                value = inline_value or (
                    tokens[i + 1] if i + 1 < len(tokens) else "")
                if value and _reference_value_matches(value, names):
                    return True
        if not tokens:
            continue
        candidate = tokens[0].rsplit("/", 1)[-1]
        candidate = re.sub(r"\.(?:js|mjs|cjs|cmd|exe|sh|py|rb|bat)$",
                           "", candidate, flags=re.IGNORECASE)
        if candidate.lower() in lowered:
            return True
    return False


# Called by _usage_matches, _manifest_json_uses_package. Inputs: node, names, excluded_keys,
# key_is_reference. Returns bool.
def _walk_config(node, names: set[str], excluded_keys: set[str],
                 key_is_reference: bool = True) -> bool:
    """True if any string value (or key, where keys name tools /
    plugins) in a parsed config structure references the package
    or invokes it as a command. Declaration sections are excluded
    by the caller via *excluded_keys* at the level they occur."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in excluded_keys:
                continue
            if key_is_reference and isinstance(key, str) \
                    and _reference_value_matches(key, names):
                return True
            if _walk_config(value, names, excluded_keys,
                            key_is_reference):
                return True
        return False
    if isinstance(node, (list, tuple)):
        return any(_walk_config(item, names, excluded_keys,
                                key_is_reference) for item in node)
    if isinstance(node, str):
        return _reference_value_matches(node, names) \
            or _command_uses_package(node, names)
    return False


# Top-level manifest fields that describe the project or declare
# dependencies: a package name there (the project's own name, a
# keyword, the declaration itself) is never usage evidence.
_PACKAGE_JSON_NON_USAGE_KEYS = {
    "name", "version", "description", "keywords", "dependencies",
    "devDependencies", "peerDependencies", "optionalDependencies",
    "bundledDependencies", "bundleDependencies", "repository",
    "author", "contributors", "license", "homepage", "bugs",
    "funding", "engines", "os", "cpu", "libc", "files", "main",
    "module", "types", "typings", "exports", "bin", "man",
    "directories", "workspaces", "publishConfig", "sideEffects",
    "private", "packageManager",
}
_COMPOSER_NON_USAGE_KEYS = {
    "name", "description", "keywords", "require", "require-dev",
    "authors", "license", "homepage", "support", "funding",
    "autoload", "autoload-dev", "repositories", "config",
    "minimum-stability", "prefer-stable",
}


# Called by _usage_matches. Inputs: text, filename, names. Returns bool.
def _manifest_json_uses_package(text: str, filename: str,
                                names: set[str]) -> bool:
    """Usage evidence in package.json / composer.json outside the
    declaration sections: ``scripts`` invoking the CLI, and
    tool-config sections (eslintConfig, babel, jest, lint-staged,
    extra, ...) referencing the package."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return False
    if not isinstance(data, dict):
        return False
    excluded = _PACKAGE_JSON_NON_USAGE_KEYS \
        if filename == "package.json" else _COMPOSER_NON_USAGE_KEYS
    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for value in scripts.values():
            values = value if isinstance(value, list) else [value]
            if any(_command_uses_package(v, names) for v in values):
                return True
    rest = {k: v for k, v in data.items()
            if k not in excluded and k != "scripts"}
    return _walk_config(rest, names, excluded_keys=set())


# Called by _usage_matches. Inputs: text, filename, names. Returns bool.
def _toml_uses_package(text: str, filename: str,
                       names: set[str]) -> bool:
    """Usage evidence in a TOML manifest/config outside dependency
    declarations: pyproject tool config / entry points / build
    requirements, Cargo ``features`` enabling the dependency,
    generic config values. The ``[package]``/``[project]`` name,
    description and keywords, and every dependency table, are
    declarations or description — never usage."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return False
    if not isinstance(data, dict):
        return False

    # Traverse child records within the enclosing collector, preserving its scope and accumulated
    # evidence.
    # Called by _toml_uses_package, _extra_usage_files. Inputs: node, path. Returns bool.
    def walk(node, path: tuple) -> bool:
        if isinstance(node, dict):
            for key, value in node.items():
                child = path + (key,)
                if key in ("dependencies", "dev-dependencies",
                           "build-dependencies",
                           "optional-dependencies") \
                        and filename in ("Cargo.toml", "pyproject.toml"):
                    continue
                if child in (("project", "dependencies"),
                             ("package", "name"),
                             ("project", "name"),
                             ("package", "description"),
                             ("project", "description"),
                             ("package", "keywords"),
                             ("project", "keywords"),
                             ("workspace", "members"),
                             ("patch",), ("replace",)):
                    continue
                if key in ("name", "description", "keywords") \
                        and path[:1] in (("package",), ("project",),
                                         ("bin",), ("lib",)):
                    continue
                # A key naming the package in config (a tool /
                # plugin section), not a declaration: declaration
                # tables were excluded above, and
                # [project]/[package] keys are the project's own
                # metadata (its script names included) — except an
                # entry-point group named for the package
                # ("nose.plugins"), which registers into it.
                if _reference_value_matches(key, names) and (
                        child[:1] not in (("package",), ("project",))
                        or (len(child) > 2 and child[1:2]
                            == ("entry-points",))):
                    return True
                if walk(value, child):
                    return True
            return False
        if isinstance(node, list):
            return any(walk(item, path) for item in node)
        if isinstance(node, str):
            return _reference_value_matches(node, names) \
                or _command_uses_package(node, names)
        return False

    return walk(data, ())


# Called by _usage_matches. Inputs: text, compiled. Returns bool.
def _html_uses_package(text: str, compiled) -> bool:
    """Usage evidence in HTML/templates: a ``<script src>`` or
    stylesheet ``<link href>`` pointing at the package's files
    (``node_modules/qunitjs/...``, a CDN ``qunitjs@2/...`` path),
    or an inline import. A mention in text, or an ``<a>`` link,
    is not usage."""
    names = compiled["names"]
    cleaned = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)
    for tag in re.finditer(
            r"<(script|link)\b[^>]*>", cleaned, re.IGNORECASE):
        attrs = tag.group(0)
        ref = re.search(r"\b(?:src|href)\s*=\s*['\"]([^'\"]+)['\"]",
                        attrs, re.IGNORECASE)
        if not ref:
            continue
        url = ref.group(1)
        if tag.group(1).lower() == "link":
            rel = re.search(r"\brel\s*=\s*['\"]([^'\"]+)['\"]",
                            attrs, re.IGNORECASE)
            rel_value = rel.group(1).lower() if rel else ""
            if not any(kind in rel_value for kind in
                       ("stylesheet", "preload", "modulepreload",
                        "import")) \
                    and not re.search(r"\.(?:css|js|mjs)(?:[?#]|$)",
                                      url, re.IGNORECASE):
                continue
        if _reference_value_matches(url, names) \
                or any(segment.split("@", 1)[0].lower()
                       in {n.lower() for n in names}
                       for segment in url.split("/")):
            return True
    # An import map naming the package is a reference to it.
    for body in re.findall(
            r"<script\b[^>]*type\s*=\s*['\"]importmap['\"][^>]*>"
            r"(.*?)</script>", cleaned, re.IGNORECASE | re.DOTALL):
        if any(_reference_value_matches(value, names)
               for value in re.findall(r"['\"]([^'\"]+)['\"]", body)):
            return True
    return any(p.search(_strip_comment_lines(cleaned))
               for p in compiled["patterns"])


# Called by _usage_matches. Inputs: text, names. Returns bool.
def _yaml_uses_package(text: str, names: set[str]) -> bool:
    """Usage evidence in YAML: a ``run:``/``script:``/``entry:``/
    ``commands:`` command invoking the package, or an
    ``id:``/``uses:`` reference naming it. Other values (step
    names, descriptions, fixture data) are mentions, not usage."""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = re.match(
            r"-?\s*(run|script|entry|commands?|id|uses)\s*:\s*(.+)$",
            stripped)
        if not m:
            continue
        key, value = m.groups()
        value = value.strip().strip("'\"")
        if key in ("id", "uses"):
            if _reference_value_matches(value, names):
                return True
        elif _command_uses_package(value, names):
            return True
    return False


# Called by _usage_matches. Inputs: text, names. Returns bool.
def _ini_uses_package(text: str, names: set[str]) -> bool:
    """Usage evidence in INI/CFG config: a value token referencing
    the package or a ``commands`` invocation. Declaration keys
    (``install_requires`` and friends) are not usage."""
    declaration_keys = {"install_requires", "requires", "dependencies",
                        "setup_requires", "tests_require"}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";", "[")):
            continue
        if "=" in stripped:
            key, value = stripped.split("=", 1)
            if key.strip().lower() in declaration_keys:
                continue
        else:
            value = stripped
        if _command_uses_package(value, names):
            return True
        for token in re.split(r"[\s,]+", value):
            if token and _reference_value_matches(
                    token.strip("'\""), names):
                return True
    return False


# Called by _usage_matches. Inputs: text, names. Returns bool.
def _xml_uses_package(text: str, names: set[str]) -> bool:
    """Usage evidence in XML config: an attribute value or element
    text referencing the package (``bootstrap="vendor/pkg/..."``).
    Comments are stripped first."""
    cleaned = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)
    for value in re.findall(r"=\s*['\"]([^'\"]+)['\"]", cleaned):
        if _reference_value_matches(value, names):
            return True
    for value in re.findall(r">([^<]+)<", cleaned):
        if _reference_value_matches(value.strip(), names):
            return True
    return False


# Called by _usage_matches. Inputs: text, names. Returns bool.
def _shell_uses_package(text: str, names: set[str]) -> bool:
    """Usage evidence in shell scripts / Makefiles / Dockerfiles:
    the package invoked in command position on a recipe / RUN /
    script line, or assigned as a command variable."""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        stripped = re.sub(r"^(?:RUN|CMD|ENTRYPOINT)\s+", "",
                          stripped, flags=re.IGNORECASE)
        stripped = stripped.lstrip("@-+")
        if _command_uses_package(stripped, names):
            return True
        # Makefile variable: LINT = standard --flag
        assign = re.match(r"[A-Za-z_][A-Za-z0-9_]*\s*[:?+]?=\s*(.+)$",
                          stripped)
        if assign and _command_uses_package(assign.group(1), names):
            return True
        # Makefile recipe after a target: target: ; standard
        if ";" in stripped and _command_uses_package(
                stripped.split(";", 1)[1], names):
            return True
    return False


_CONFIG_JSON_NAMES = {
    "tsconfig.json", "jsconfig.json", "angular.json", "nx.json",
    "turbo.json", "deno.json", "deno.jsonc", ".eslintrc.json",
    ".babelrc.json", ".prettierrc.json", ".stylelintrc.json",
    "babel.config.json", "jest.config.json",
}
_SOURCE_SUFFIXES = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java",
    ".go", ".c", ".cpp", ".cc", ".h", ".hpp", ".cs", ".rb", ".php",
    ".rs", ".kt", ".kts", ".swift", ".scala",
}
_HTML_SUFFIXES = {
    ".html", ".htm", ".ejs", ".hbs", ".vue", ".svelte", ".astro",
    ".erb",
}


# Called by _usage_file_kind. Inputs: rel. Returns bool.
def _is_configish(rel: Path) -> bool:
    """True for files whose string values are configuration
    references (tool config, settings, plugin registries) rather
    than ordinary code/data: ``*.config.*``, ``.*rc*``,
    ``settings*.py``, ``conftest.py``, anything under a
    ``config/`` directory, and the well-known config JSON names."""
    name = rel.name.lower()
    parts = {p.lower() for p in rel.parts[:-1]}
    if parts & {"config", "configs", "conf"}:
        return True
    if name in _CONFIG_JSON_NAMES or ".config." in name \
            or name.startswith("config.") or "rc" in name.split("."):
        return True
    if name.startswith(".") and ("rc" in name or name.endswith("rc")):
        return True
    return name in ("conftest.py", "settings.py", "config.py",
                    "conf.py") or name.startswith("settings")


# Called by is_used, scan_usage. Inputs: rel. Returns str.
def _usage_file_kind(rel: Path) -> str:
    """How one file may evidence package usage (see
    :func:`_compile_usage_patterns`). ``"skip"`` files — lockfiles,
    declaration-only manifests, docs, data files — never evidence
    usage, however often they mention the name."""
    name = rel.name
    lowered = name.lower()
    suffix = rel.suffix.lower()
    if name in _LOCKFILE_FILENAMES or lowered.endswith(".lock"):
        return "skip"
    if name in ("package.json", "composer.json"):
        return "manifest-json"
    if name in ("pyproject.toml", "Cargo.toml"):
        return "manifest-toml"
    if name in _DECLARATION_ONLY_MANIFESTS \
            or (lowered.startswith("requirements")
                and lowered.endswith(".txt")) \
            or lowered.endswith("-requirements.txt"):
        return "skip"
    if suffix in _HTML_SUFFIXES:
        return "html"
    if suffix in (".yml", ".yaml"):
        return "yaml"
    if suffix == ".toml":
        return "toml"
    if suffix in (".ini", ".cfg", ".conf", ".properties"):
        return "ini"
    if suffix == ".xml":
        return "xml"
    if suffix in (".sh", ".bash", ".zsh", ".mk") \
            or lowered in ("makefile", "gnumakefile", "dockerfile") \
            or lowered.startswith("dockerfile."):
        return "shell"
    if suffix in (".json", ".json5", ".jsonc") \
            or (name.startswith(".") and "rc" in lowered):
        return "config-json" if _is_configish(rel) else "skip"
    if suffix in _SOURCE_SUFFIXES:
        return "config-source" if _is_configish(rel) else "source"
    return "skip"


# Called by is_used, scan_usage. Inputs: text, compiled, rel. Returns bool.
def _usage_matches(text: str, compiled, rel=None) -> bool:
    """True if *text* (from file *rel*) evidences use of the
    package *compiled* was built for. With no *rel*, the text is
    treated as source code."""
    rel = Path(rel) if rel is not None else Path("source.py")
    kind = _usage_file_kind(rel)
    names = compiled["names"]
    if kind == "skip":
        return False
    if kind == "manifest-json":
        return _manifest_json_uses_package(text, rel.name, names)
    if kind in ("manifest-toml", "toml"):
        return _toml_uses_package(text, rel.name, names)
    if kind == "html":
        return _html_uses_package(text, compiled)
    if kind == "yaml":
        return _yaml_uses_package(text, names)
    if kind == "ini":
        return _ini_uses_package(text, names)
    if kind == "xml":
        return _xml_uses_package(text, names)
    if kind == "shell":
        return _shell_uses_package(text, names)
    if kind == "config-json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            # JSONC / rc files with comments or trailing commas:
            # fall back to exact quoted references outside
            # comment lines.
            cleaned = _strip_comment_lines(text)
            return any(
                _reference_value_matches(value, names)
                for value in re.findall(r"['\"]([^'\"]+)['\"]", cleaned))
        return _walk_config(
            data, names,
            excluded_keys={"name", "description", "keywords",
                           "title"})
    # source / config-source
    cleaned = _strip_comment_lines(text)
    patterns = compiled["patterns"]
    if rel.suffix.lower() == ".go":
        patterns = patterns + compiled["go_patterns"]
    if any(p.search(cleaned) for p in patterns):
        return True
    if kind == "config-source":
        # A config/settings file naming the package as a string
        # value (extends / presets / plugins / INSTALLED_APPS)
        # is a reference, not a mention. setup.py is excluded:
        # its exact strings are usually install_requires
        # declarations, which are not usage.
        if rel.name.lower() == "setup.py":
            return False
        return any(
            _reference_value_matches(value, names)
            for value in re.findall(r"['\"]([^'\"]+)['\"]", cleaned))
    return False


# Files discovery does not list as source (HTML, CI YAML, shell,
# config) can still evidence usage, so check_dependencies augments
# the scanned file list with them. Bounded: excluded directories
# and vendored trees are never walked, and a config/HTML file
# larger than this is data, not configuration.
_USAGE_EXTRA_SUFFIXES = _HTML_SUFFIXES | {
    ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf",
    ".properties", ".sh", ".bash", ".zsh", ".mk", ".json5",
}
_USAGE_EXTRA_NAMES = {"makefile", "gnumakefile", "dockerfile"}
_USAGE_EXTRA_MAX_BYTES = 1_000_000


# Called by check_dependencies. Inputs: root, known. Returns list[Path].
def _extra_usage_files(root: Path, known: set[Path]) -> list[Path]:
    """HTML / config / script files under *root* not already in
    *known*, as relative Paths (see _USAGE_EXTRA_SUFFIXES)."""
    from .config import EXCLUDE_DIRS
    from .vendored import is_vendored

    extra: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS]
        for filename in filenames:
            lowered = filename.lower()
            suffix = Path(filename).suffix.lower()
            is_xml_config = suffix == ".xml" and filename != "pom.xml" \
                and any(marker in lowered for marker in
                        ("config", "phpunit", "checkstyle", "pmd",
                         "spotbugs"))
            if suffix not in _USAGE_EXTRA_SUFFIXES \
                    and lowered not in _USAGE_EXTRA_NAMES \
                    and not lowered.startswith("dockerfile.") \
                    and not (filename.startswith(".")
                             and "rc" in lowered) \
                    and not is_xml_config:
                continue
            path = Path(dirpath) / filename
            try:
                rel = path.relative_to(root)
            except ValueError:
                continue
            if rel in known:
                continue
            try:
                if path.stat().st_size > _USAGE_EXTRA_MAX_BYTES:
                    continue
            except OSError:
                continue
            if is_vendored(root, rel.as_posix()):
                continue
            extra.append(rel)
    return sorted(extra)



# Called by check_dependencies. Inputs: root, files, deps, profiler. Returns list[bool].
def scan_usage(root, files, deps, profiler=None) -> list[bool]:
    """Single-pass usage scan: read each source file ONCE, test ALL deps.

    The old :func:`is_used` re-read every source file once per
    dependency (105 deps x 3,031 files = 318k file reads on
    synth-big). This reads each file once and matches every
    dependency against that one text: a combined alternation over
    all import names prefilters each file (any exact match contains
    one of the names as a substring, so the prefilter can never
    miss), and only the candidate dependencies for that file get
    the full pattern check. Same results as calling :func:`is_used`
    per dependency — verified by the parity check on the samples
    and the synth fixtures.

    *files* are the scanned files (relative Paths; manifests and
    config/HTML files are read section-aware by
    :func:`_usage_matches`, declaration-only files never count).
    Returns a ``used`` flag per
    dependency, aligned with *deps*. *profiler* records one
    ``dependency_usage_scan`` bucket (files = distinct files read,
    ``candidate_checks`` = exact (dep, file) checks actually run —
    the old bucket's ``files`` count was file *touches*).
    """
    import time as _time

    root = Path(root)
    t0 = _time.monotonic()
    compiled = []
    # Prefilter names are lower-cased and matched case-insensitively:
    # usage evidence may capitalise the name (a PHP namespace
    # ``use Slim\\App`` for slim/slim, a PascalCase module), and any
    # structured match contains one of the reference names as a
    # substring, so the prefilter can never miss a candidate.
    name_to_deps: dict[str, list[int]] = {}
    all_names: set[str] = set()
    for i, dep in enumerate(deps):
        compiled.append(_compile_usage_patterns(dep.name))
        for name in _import_names(dep.name):
            lowered = name.lower()
            if i not in name_to_deps.setdefault(lowered, []):
                name_to_deps[lowered].append(i)
            all_names.add(lowered)
    prefilter = None
    prefix_of: dict[str, list[str]] = {}
    if all_names:
        prefilter = re.compile(
            "|".join(re.escape(n) for n in
                     sorted(all_names, key=len, reverse=True)),
            re.IGNORECASE)
        # Prefix expansion: at one text position the alternation
        # reports only the longest matching name, but a shorter name
        # that is a prefix of it — followed by a separator — can
        # still be the referenced package there (text "foo-bar"
        # evidencing dep "foo" via a script/config reference, or
        # "foo/bar" evidencing "foo"). Expand each match to those
        # prefix names, so no candidate is ever missed; the exact
        # check then decides (a mere mention still does not count).
        for longer in all_names:
            for shorter in all_names:
                if shorter != longer and longer.startswith(shorter) \
                        and longer[len(shorter)] in "-._/\\:":
                    prefix_of.setdefault(longer, []).append(shorter)
    used = [False] * len(deps)
    remaining = len(deps)
    candidate_checks = 0
    for rel in files:
        if remaining == 0:
            break  # every dependency already found used
        if _usage_file_kind(Path(rel)) == "skip":
            continue
        try:
            text = (root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if prefilter is None:
            continue
        matched = {m.group(0).lower()
                   for m in prefilter.finditer(text)}
        if not matched:
            continue
        candidates: set[int] = set()
        for name in matched:
            candidates.update(name_to_deps.get(name, ()))
            for extra in prefix_of.get(name, ()):
                candidates.update(name_to_deps.get(extra, ()))
        for i in candidates:
            if used[i]:
                continue
            candidate_checks += 1
            if _usage_matches(text, compiled[i], rel):
                used[i] = True
                remaining -= 1
    if profiler is not None:
        profiler.add("dependency_usage_scan",
                     (_time.monotonic() - t0) * 1000.0,
                     files=len(files), candidate_checks=candidate_checks)
    return used


# Called by _check_one. Inputs: pkg, files, root. Returns bool.
def is_used(pkg: str, files: list[Path], root: Path) -> bool:
    """True if any file evidences use of the package: an import in
    source, a script/CLI invocation, an HTML script/link
    reference, or a config reference (see
    :func:`_compile_usage_patterns`). A bare mention — a comment,
    a string, a keyword, the manifest declaration itself — is
    not usage."""
    compiled = _compile_usage_patterns(pkg)
    for rel in files:
        if _usage_file_kind(Path(rel)) == "skip":
            continue
        try:
            text = (root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if _usage_matches(text, compiled, rel):
            return True
    return False


# ---------------------------------------------------------------------------
# Registry / EOL lookups — all fail OPEN (return None, log a warning)
# ---------------------------------------------------------------------------

# Called by _http_get_json. Returns tuple[str, int, str | None] | None.
def _proxy_config() -> tuple[str, int, str | None] | None:
    """Egress-proxy config from the environment, or None.

    This VM reaches the internet only through an egress proxy
    (``https_proxy`` / ``http_proxy``, with credentials in the URL).
    :func:`urllib.request.urlopen` honours those variables; a raw
    ``http.client`` connection does NOT — connecting directly fails
    with an SSL error and every registry lookup silently fails open.
    Returns ``(proxy_host, proxy_port, proxy_authorization_header)``.
    """
    import base64
    import os
    import urllib.parse

    raw = (os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
           or os.environ.get("http_proxy") or os.environ.get("HTTP_PROXY"))
    if not raw:
        return None
    parsed = urllib.parse.urlparse(raw)
    if not parsed.hostname:
        return None
    auth = None
    if parsed.username:
        import urllib.parse as _up

        user = _up.unquote(parsed.username)
        password = _up.unquote(parsed.password or "")
        auth = "Basic " + base64.b64encode(
            f"{user}:{password}".encode("utf-8")).decode("ascii")
    return (parsed.hostname, parsed.port or 3128, auth)


# Called by eol_info, pypi_info. Inputs: url, timeout. Returns dict | list | None. Raises
# HTTPError.
def _http_get_json(url: str, timeout: int = NETWORK_TIMEOUT) -> dict | list | None:
    """GET JSON with connection reuse + bounded exponential-backoff retries.

    Connections are pooled per worker thread and host (``threading.local``:
    each pool thread keeps its own ``HTTPSConnection`` per host, so
    parallel lookups to the same registry genuinely overlap while a
    connection is still reused across that thread's lookups instead
    of a fresh TLS handshake per package). A dropped connection is
    discarded and the request retried on a fresh one. Retries are
    bounded (``REGISTRY_MAX_RETRIES``, backoff
    ``REGISTRY_RETRY_BACKOFF_SECONDS * 2**attempt``); a 404 returns
    None at once (the package does not exist — retrying cannot help),
    and a lookup that still fails returns None — fail open, as
    before. Never raises for a registry problem.
    """
    import http.client
    import urllib.parse

    parsed = urllib.parse.urlparse(url)
    host = parsed.netloc
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    tls = _THREAD_LOCAL
    conns = getattr(tls, "conns", None)
    if conns is None:
        conns = tls.conns = {}
    proxy = _proxy_config()
    attempts = REGISTRY_MAX_RETRIES + 1
    last_exc: Exception | None = None
    for attempt in range(attempts):
        conn = conns.get(host)
        if conn is None:
            if proxy is not None:
                # The constructor host is the PROXY; set_tunnel names
                # the destination (http.client docs: "the host passed
                # to the constructor is used as a proxy server that
                # relays all communication to the endpoint passed to
                # set_tunnel"). Reversing them connects straight to
                # the registry, which this sandbox blocks.
                conn = http.client.HTTPSConnection(
                    proxy[0], proxy[1], timeout=timeout)
                headers = {}
                if proxy[2]:
                    headers["Proxy-Authorization"] = proxy[2]
                conn.set_tunnel(host, 443,
                                headers=headers or None)
            else:
                conn = http.client.HTTPSConnection(host, timeout=timeout)
            conns[host] = conn
        try:
            conn.request("GET", path,
                         headers={"User-Agent": "CodeScope/0.1"})
            resp = conn.getresponse()
            body = resp.read()
            if resp.status == 404:
                return None
            if resp.status in (429, 500, 502, 503, 504):
                raise urllib.error.HTTPError(
                    url, resp.status, resp.reason, None, None)
            if resp.status != 200:
                return None
            return json.loads(body.decode("utf-8", errors="replace"))
        except (urllib.error.HTTPError, http.client.HTTPException,
                TimeoutError, OSError,
                json.JSONDecodeError) as exc:
            last_exc = exc
            # A failed connection is unusable — drop it so the retry
            # (if any) opens a fresh one.
            try:
                conn.close()
            except OSError:
                pass
            conns.pop(host, None)
            if attempt + 1 >= attempts:
                break
            # 404s return above; everything else is worth one more try.
            if isinstance(exc, json.JSONDecodeError):
                break
            delay = min(REGISTRY_RETRY_BACKOFF_SECONDS * (2 ** attempt), 10.0)
            time.sleep(delay)
    logger.warning("registry lookup failed for %s: %s", url, last_exc)
    return None


# Thread-local pooled HTTPS connections (see _http_get_json).
_THREAD_LOCAL = threading.local()


def pypi_info(pkg: str) -> dict | None:
    """PyPI JSON: latest version, yanked flag, last release date."""
    data = _http_get_json(f"https://pypi.org/pypi/{_norm(pkg)}/json")
    if not data:
        return None
    info = data.get("info") or {}
    releases = data.get("releases") or {}
    latest = info.get("version")
    last_date = None
    yanked = False
    if latest and releases.get(latest):
        for entry in releases[latest]:
            if entry.get("yanked"):
                yanked = True
            if entry.get("upload_time_iso_8601"):
                last_date = entry["upload_time_iso_8601"]
    if last_date is None:
        # Fall back to the newest upload time across all releases.
        dates = [
            e.get("upload_time_iso_8601")
            for rel in releases.values() for e in rel
            if e.get("upload_time_iso_8601")
        ]
        last_date = max(dates) if dates else None
    return {"latest": latest, "yanked": yanked, "last_release": last_date}


# Inputs: pkg. Returns dict | None. Starts a process.
def npm_info(pkg: str) -> dict | None:
    """npm registry fields via `npm view` (only if npm exists)."""
    npm = shutil.which("npm")
    if not npm:
        logger.warning("npm not found; skipping npm lookup for %s", pkg)
        return None
    try:
        # The registry client runs separately. A timeout must remain distinguishable from an
        # affirmative package result.
        proc = subprocess.run(
            [npm, "view", pkg, "deprecated", "version", "time", "--json"],
            capture_output=True, text=True, timeout=15,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        logger.warning("npm view failed for %s: %s", pkg, exc)
        return None
    if proc.returncode != 0:
        logger.warning("npm view failed for %s: %s", pkg, proc.stderr.strip())
        return None
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        logger.warning("npm view returned unparseable JSON for %s", pkg)
        return None
    deprecated = data.get("deprecated")
    if isinstance(deprecated, str) and not deprecated.strip():
        deprecated = None
    times = data.get("time") or {}
    last_date = None
    if isinstance(times, dict):
        dates = [v for k, v in times.items() if k not in ("created", "modified")]
        last_date = max(dates) if dates else None
    return {
        "latest": data.get("version"),
        "deprecated": deprecated,
        "last_release": last_date,
    }


def crates_info(pkg: str) -> dict | None:
    """crates.io: latest stable version + last release date.

    Free public API, no auth (``GET /api/v1/crates/{name}``). One
    call per crate; ``max_stable_version`` skips prereleases.
    Yanked status needs a second per-version call, so it is not
    checked here — the outdated/stale checks below are the ones
    that fire for Cargo dependencies.
    """
    data = _http_get_json(f"https://crates.io/api/v1/crates/{_norm(pkg)}")
    if not isinstance(data, dict):
        return None
    crate = data.get("crate") or {}
    latest = crate.get("max_stable_version") or crate.get("max_version")
    return {
        "latest": latest,
        "yanked": False,
        "last_release": crate.get("updated_at"),
    }


def rubygems_info(pkg: str) -> dict | None:
    """RubyGems versions API: newest non-prerelease version + date.

    Free public API, no auth (``GET /api/v1/versions/{gem}.json``).
    The list comes newest-first; prereleases are skipped. Gem names
    keep their underscores (``_norm`` would mangle them into dashes),
    so the name is used as written, lowercased only.
    """
    data = _http_get_json(
        f"https://rubygems.org/api/v1/versions/{pkg.lower()}.json")
    if not isinstance(data, list):
        return None
    for entry in data:
        if not isinstance(entry, dict) or entry.get("prerelease"):
            continue
        number = entry.get("number")
        if number:
            return {
                "latest": str(number),
                "yanked": False,
                "last_release": entry.get("created_at"),
            }
    return None


def packagist_info(pkg: str) -> dict | None:
    """Packagist p2 API: newest stable version + date; abandoned flag.

    Free public API, no auth (``GET /p2/{vendor}/{package}.json``).
    The versions list comes newest-first; ``dev-*`` and other
    non-numeric versions are skipped, and ``version_normalized``
    (``4.16.0.0``) is used when present. An ``abandoned`` value
    (a replacement package name, or true) is reported as
    ``deprecated`` so the deprecated check below can fire on it.
    """
    data = _http_get_json(f"https://repo.packagist.org/p2/{pkg.lower()}.json")
    if not isinstance(data, dict):
        return None
    versions = (data.get("packages") or {}).get(pkg.lower()) or []
    for entry in versions:
        if not isinstance(entry, dict):
            continue
        # Prefer the plain version ("4.16.0") over the normalised one
        # ("4.16.0.0") for the message; either works for comparison.
        version = entry.get("version") or entry.get("version_normalized")
        if not version:
            continue
        version = str(version)
        if version.startswith("dev-"):
            continue
        if not re.match(r"^v?\d+(\.\d+)*$", version):
            version = entry.get("version_normalized") or ""
            version = str(version)
            if not re.match(r"^v?\d+(\.\d+)*$", version):
                continue
        info: dict = {
            "latest": version.lstrip("v"),
            "yanked": False,
            "last_release": entry.get("time"),
        }
        abandoned = entry.get("abandoned")
        if abandoned:
            if isinstance(abandoned, str):
                info["deprecated"] = (
                    f"Package abandoned; use {abandoned} instead.")
            else:
                info["deprecated"] = "Package abandoned."
        return info
    return None


# Interpret date for the enclosing analysis pass.
# Called by _is_stale. Inputs: value. Returns date | None.
def _parse_date(value: str | None) -> date | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).date()
    except ValueError:
        try:
            return datetime.strptime(value[:10], "%Y-%m-%d").date()
        except ValueError:
            return None


# Called by _findings_for_dep. Inputs: last_release. Returns bool.
def _is_stale(last_release: str | None) -> bool:
    d = _parse_date(last_release)
    return bool(d and (date.today() - d) > timedelta(days=365 * STALE_YEARS))


# Inputs: version. Returns tuple[int, ...].
def _version_tuple(version: str | None) -> tuple[int, ...]:
    if not version:
        return ()
    # Packagist (and some crates) tag versions with a leading "v"
    # ("v4.16.0"); the "v" is not part of the number.
    version = str(version).lstrip("vV")
    parts = []
    for piece in re.split(r"[.\-+_]", version):
        m = re.match(r"(\d+)", piece)
        parts.append(int(m.group(1)) if m else 0)
    return tuple(parts)


# Called by _findings_for_dep. Inputs: pinned, latest. Returns bool.
def _major_behind(pinned: str | None, latest: str | None) -> bool:
    p, latest_v = _major_of(pinned), _major_of(latest)
    return bool(p is not None and latest_v is not None and latest_v > p)


# Called by _eol_info_cached. Inputs: product, release. Returns dict | None.
def eol_info(product: str, release: str) -> dict | None:
    """endoflife.date API for one runtime release (e.g. python 3.9)."""
    data = _http_get_json(
        f"https://endoflife.date/api/v1/products/{product}/{release}"
    )
    if not data:
        return None
    return {
        "is_eol": bool(data.get("isEol")),
        "eol_from": data.get("eolFrom"),
        "latest": data.get("latest"),
    }


# Called by check_dependencies. Inputs: root, manifest_paths. Returns list[tuple[str, str, str]].
def detect_runtime_versions(root: Path, manifest_paths=None) -> list[tuple[str, str, str]]:
    """Detect runtime versions from well-known files (best effort).

    Returns [(product, release, manifest_rel_path)] e.g.
    [("python", "3.9", ".python-version")]. The path is relative to
    the project root, so it stays correct when the project lives
    under a wrapper directory. With *manifest_paths* given (the
    single-pass discovery result), those are searched instead of
    re-walking the tree.
    """
    found: list[tuple[str, str, str]] = []
    if manifest_paths is None:
        py_versions = _find_manifests(root, ".python-version")
        pkg_jsons = _find_manifests(root, "package.json")
    else:
        py_versions = [root / Path(p) for p in manifest_paths
                       if Path(p).name == ".python-version"]
        pkg_jsons = [root / Path(p) for p in manifest_paths
                     if Path(p).name == "package.json"]
    if py_versions:
        text = py_versions[0].read_text(encoding="utf-8", errors="replace").strip()
        m = re.match(r"(\d+\.\d+)", text)
        if m:
            found.append(("python", m.group(1),
                          py_versions[0].relative_to(root).as_posix()))
    pkg_jsons = _find_manifests(root, "package.json")
    if pkg_jsons:
        try:
            data = json.loads(pkg_jsons[0].read_text(encoding="utf-8", errors="replace"))
            engines = data.get("engines") or {}
            node = engines.get("node")
            if isinstance(node, str):
                m = re.search(r"(\d+)", node)
                if m:
                    found.append(("nodejs", m.group(1),
                                  pkg_jsons[0].relative_to(root).as_posix()))
        except (OSError, json.JSONDecodeError):
            pass
    return found


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

# Per-registry concurrency caps for the parallel lookup stage: the
# registries are independent services, so lookups overlap, but each
# registry gets at most this many in flight at once (PyPI/npm are
# the ones with rate limits worth respecting).
_REGISTRY_CONCURRENCY = {
    "pypi": 4, "npm": 4, "crates": 4, "rubygems": 4, "packagist": 4,
}
# Threads in the lookup pool (lookups are network / subprocess bound,
# so they overlap; the caps above bind each registry separately).
_REGISTRY_MAX_WORKERS = 8


# Called by _run, _check_one. Inputs: dep. Returns tuple.
def _registry_lookup_for(dep: Dependency):
    """(lookup_fn, ecosystem) for a dependency's manifest, or (None, None).

    pom.xml / go.mod have no registry client yet, so outdated/stale
    checks for Java/Go dependencies fail open — only the
    deprecated-list check can fire for them. Non-registry specs
    (file:/git+/workspace:/npm: alias, direct URL, path dep) are not
    the registry package at all: no lookup, no F1 finding.
    """
    if getattr(dep, "non_registry", False):
        return None, None
    if dep.manifest == "package.json":
        return npm_info, "npm"
    if _ecosystem_for_manifest(dep.manifest) == "python":
        return pypi_info, "pypi"
    if dep.manifest == "Cargo.toml":
        return crates_info, "crates"
    if dep.manifest == "Gemfile":
        return rubygems_info, "rubygems"
    if dep.manifest == "composer.json":
        return packagist_info, "packagist"
    return None, None


# Called by check_dependencies. Inputs: deps, profiler, cache, incomplete_names. Returns tuple.
def lookup_registries_parallel(deps, profiler=None, cache=None,
                               incomplete_names=None):
    """Look up every dependency's registry info in parallel.

    Returns ``(infos, incomplete, budget_skipped)`` where ``infos``
    is a per-dep dict-or-None aligned with *deps* (None = no client
    for that ecosystem, or the lookup failed — fail open, as before),
    ``incomplete`` counts lookups that were attempted but returned
    nothing (registry offline / timed out), and ``budget_skipped``
    counts lookups not started before the overall stage budget
    (``REGISTRY_STAGE_BUDGET_SECONDS``) ran out. Lookups run in a
    thread pool (network / subprocess bound, so they genuinely
    overlap) with a per-registry concurrency cap. *profiler*
    records one ``dependency_registry_<ecosystem>`` bucket per
    ecosystem, with a ``lookups`` count and an ``incomplete`` count
    (recorded from the main thread — the profiler's buckets are not
    thread-safe to update from workers).

    Deduplication (Phase 8): the same package listed in several
    manifests (or twice in one) is looked up ONCE per stage — the
    result is shared across every dependency row for it. With
    *cache* (a :class:`codescope.cache.Cache`) a lookup first
    consults the persistent TTL cache keyed by
    ``(ecosystem, package, version)``; a fresh entry means no
    network call at all, and a successful fresh lookup is stored
    (failures are never cached — an offline registry must not poison
    later scans). A registry that is offline degrades gracefully:
    its lookups return None and are reported incomplete, never
    blocking the scan. *incomplete_names*, when a list is passed,
    receives the name of every dependency whose lookup failed or
    was budget-skipped, so the caller's warning can name them
    (an unnamed "1 of 17" is not actionable — ten-repo audit).
    """
    import time as _time
    from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED

    semaphores = {
        eco: threading.Semaphore(cap)
        for eco, cap in _REGISTRY_CONCURRENCY.items()
    }
    infos: list[dict | None] = [None] * len(deps)
    incomplete = 0
    budget_skipped = 0
    timings: dict[str, list] = {}
    # (ecosystem, package) -> [dep indices sharing this lookup].
    # The version is part of the cache key, not of the lookup: the
    # registry answer (latest version, deprecation, last release)
    # does not depend on the pinned version, so rows pinning
    # different versions of the same package share one lookup, while
    # the persistent cache still keys each stored answer by the
    # (ecosystem, package, version) triple the spec requires.
    groups: dict[tuple[str, str], list[int]] = {}
    group_order: list[tuple[str, str]] = []
    for i, dep in enumerate(deps):
        lookup, eco = _registry_lookup_for(dep)
        if lookup is None:
            continue
        key = (eco, dep.name)
        if key not in groups:
            groups[key] = []
            group_order.append(key)
        groups[key].append(i)

    # Inputs: key. Returns tuple.
    def _run(key: tuple[str, str]):
        eco, name = key
        indices = groups[key]
        # Persistent TTL cache first (one representative version —
        # the first row's pin — for the lookup; every row's own
        # version is still the key its answer is stored under).
        if cache is not None:
            cached = cache.registry_lookup(eco, name, deps[indices[0]].version)
            if cached is not None:
                return key, cached, eco, 0.0, True
        lookup, _eco = _registry_lookup_for(deps[indices[0]])
        t0 = _time.monotonic()
        with semaphores[eco]:
            result = lookup(name)
        elapsed = (_time.monotonic() - t0) * 1000.0
        if cache is not None and result is not None:
            for i in indices:
                cache.registry_store(eco, name, deps[i].version, result)
        return key, result, eco, elapsed, False

    deadline = _time.monotonic() + REGISTRY_STAGE_BUDGET_SECONDS
    with ThreadPoolExecutor(max_workers=_REGISTRY_MAX_WORKERS) as pool:
        futures = {
            pool.submit(_run, key): key for key in group_order
        }
        pending = set(futures)
        while pending:
            remaining = deadline - _time.monotonic()
            if remaining <= 0:
                break
            done, pending = wait(pending, timeout=remaining,
                                 return_when=FIRST_COMPLETED)
            for fut in done:
                try:
                    key, result, eco, elapsed, _from_cache = fut.result()
                except Exception as exc:  # lookup raised: fail open
                    logger.warning("registry lookup failed: %s", exc)
                    key = futures[fut]
                    result, eco, elapsed = None, key[0], 0.0
                for i in groups[key]:
                    infos[i] = result
                if result is None and incomplete_names is not None:
                    incomplete_names.append(key[1])
                timings.setdefault(eco, []).append(
                    (elapsed, result is None, len(groups[key])))
        for fut in pending:
            fut.cancel()
            budget_skipped += len(groups[futures[fut]])
            if incomplete_names is not None:
                incomplete_names.append(futures[fut][1])
    for eco, entries in timings.items():
        # ``incomplete`` counts dependencies (not groups): the warning
        # reports "incomplete for X of N dependencies".
        incomplete += sum(n for _e, failed, n in entries if failed)
        if profiler is not None:
            profiler.add(f"dependency_registry_{eco}",
                         sum(e for e, _f, _n in entries),
                         lookups=len(entries),
                         incomplete=sum(n for _e, f, n in entries if f))
    return infos, incomplete, budget_skipped


def check_dependencies(root, files, profiler=None, warnings=None,
                       manifest_paths=None, cache=None, project_id=None) -> list[Finding]:
    """Check every manifest dependency; return F1 findings.

    ``root`` is the working-copy root (Path or str); ``files`` is the list of
    scanned source files (relative Paths, as returned by input.discover_files).
    *profiler* (optional :class:`codescope.profiler.ScanProfiler`)
    records ``dependency_manifest_parsing`` (one stage),
    ``dependency_usage_scan`` (one single-pass scan — see
    :func:`scan_usage`),
    ``dependency_registry_<ecosystem>`` (accumulated lookup time per
    ecosystem, with a ``lookups`` count and an ``incomplete`` count) and
    ``dependency_runtime_eol`` (one stage). Passing no profiler
    changes nothing about the findings.
    *warnings* (optional list) receives one entry when registry
    lookups were incomplete (registry offline / timed out / stage
    budget reached): the outdated / stale checks could not run for
    those dependencies, and the scan degrades gracefully instead of
    blocking. Passing no list changes nothing about the findings.
    *cache* (optional :class:`codescope.cache.Cache`, Phase 8) is the
    persistent TTL registry cache: fresh entries are reused without
    a network call, successful lookups are stored. With *project_id*
    given, a manifest change also purges the cached registry answers
    of dependencies that are no longer listed, and the current
    dependency set is recorded for the next scan.
    """
    root = Path(root)
    findings: list[Finding] = []
    if profiler is None:
        deps = parse_manifests(root, manifest_paths=manifest_paths)
    else:
        with profiler.stage("dependency_manifest_parsing") as st:
            deps = parse_manifests(root, manifest_paths=manifest_paths)
            st.findings = len(deps)
            st.meta["dependencies"] = len(deps)
    if not deps:
        return findings

    # Manifest-change invalidation (Phase 8): dependencies removed
    # from every manifest since the last scan of this project lose
    # their cached registry answers — a removed package's stale
    # "latest version" must not survive its removal.
    if cache is not None and project_id is not None:
        current = {
            (_registry_lookup_for(dep)[1] or "unknown", dep.name)
            for dep in deps
        }
        previous = cache.manifest_deps(project_id)
        if previous is not None:
            removed = previous - current
            if removed:
                by_eco: dict[str, set[str]] = {}
                for eco, name in removed:
                    by_eco.setdefault(eco, set()).add(name)
                for eco, names in by_eco.items():
                    cache.registry_purge_packages(eco, names)
        cache.store_manifest_deps(project_id, current)

    # Usage evidence is read section-aware (see _usage_matches):
    # a manifest declaration, keyword, or bare mention never
    # counts, but manifest scripts, HTML script/link references,
    # and config references do. Discovery lists source + manifests
    # + JSON; HTML/CI-YAML/shell/config files are augmented here
    # so a CLI-only or HTML-only package is not claimed unused.
    usage_files = [Path(f) for f in files]
    usage_files.extend(
        _extra_usage_files(root, set(usage_files)))
    # One pass over the files for ALL dependencies (was one
    # re-read of every file per dependency).
    used = scan_usage(root, usage_files, deps, profiler=profiler)
    # Registry lookups in parallel, with per-registry caps and an
    # overall stage budget (was one blocking lookup per dependency,
    # in turn).
    incomplete_names: list[str] = []
    infos, incomplete, budget_skipped = lookup_registries_parallel(
        deps, profiler=profiler, cache=cache,
        incomplete_names=incomplete_names)
    if (incomplete or budget_skipped) and warnings is not None:
        # Name the affected dependencies: "incomplete for 1 of 17"
        # without the name is not actionable (ten-repo audit).
        # De-duplicated in declaration order; a long offline list
        # is truncated with its remainder counted, never dropped
        # silently.
        declaration_order = {dep.name: i for i, dep in enumerate(deps)}
        named = sorted(dict.fromkeys(incomplete_names),
                       key=lambda n: declaration_order.get(n, len(deps)))
        shown = named[:20]
        name_text = ", ".join(shown)
        if len(named) > len(shown):
            name_text += f", and {len(named) - len(shown)} more"
        warnings.append(
            f"Dependency registry checks incomplete for "
            f"{incomplete + budget_skipped} of {len(deps)} dependencies"
            + (f": {name_text}" if name_text else "")
            + (f" ({budget_skipped} skipped: registry stage budget of "
               f"{REGISTRY_STAGE_BUDGET_SECONDS}s reached)"
               if budget_skipped else " (registry offline or timed out)")
            + "; outdated / stale checks were skipped for those."
        )
    for dep, is_used_flag, info in zip(deps, used, infos):
        findings.extend(_findings_for_dep(dep, is_used_flag, info))

    # Runtime EOL (Python / Node) when a version is detectable.
    if profiler is None:
        runtime = detect_runtime_versions(root, manifest_paths=manifest_paths)
    else:
        with profiler.stage("dependency_runtime_eol") as st:
            runtime = detect_runtime_versions(root, manifest_paths=manifest_paths)
            st.meta["runtimes"] = len(runtime)
    for product, release, manifest_rel in runtime:
        info = _eol_info_cached(product, release, cache=cache)
        if info and info["is_eol"]:
            findings.append(Finding(
                tool="codescope", rule_id="F1", category="future-error",
                severity="High",
                file=manifest_rel,
                line=1, col=0,
                message=f"{product} {release} reached end of life "
                        f"({info['eol_from']}); it no longer receives security fixes.",
                fix=f"Upgrade to {product} {info['latest'] or 'a supported release'}.",
                safe_fix=False,
            ))
    return findings


# Called by check_dependencies. Inputs: product, release, cache. Returns dict | None.
def _eol_info_cached(product: str, release: str, cache=None) -> dict | None:
    """endoflife.date lookup, via the TTL registry cache when given.

    Cached under ecosystem ``"eol"`` (same TTL as the registries);
    failures are never cached.
    """
    if cache is not None:
        cached = cache.registry_lookup("eol", product, release)
        if cached is not None:
            return cached
    info = eol_info(product, release)
    if cache is not None and info is not None:
        cache.registry_store("eol", product, release, info)
    return info


def _check_one(root: Path, dep: Dependency, files: list[Path],
               profiler=None) -> list[Finding]:
    """Check one dependency (sequential path, kept for compatibility).

    New code uses :func:`scan_usage` + :func:`lookup_registries_parallel`
    + :func:`_findings_for_dep` instead; this wrapper preserves the old
    per-dependency behaviour (including its profiler buckets) for
    direct callers.
    """
    import time as _time

    name = dep.name
    if profiler is None:
        used = is_used(name, files, root)
    else:
        _t0 = _time.monotonic()
        used = is_used(name, files, root)
        profiler.add("dependency_usage_scan",
                     (_time.monotonic() - _t0) * 1000.0,
                     files=len(files), lookups=1)
    lookup, ecosystem = _registry_lookup_for(dep)
    info: dict | None = None
    if lookup is not None:
        if profiler is None:
            info = lookup(name)
        else:
            _t0 = _time.monotonic()
            info = lookup(name)
            profiler.add(f"dependency_registry_{ecosystem}",
                         (_time.monotonic() - _t0) * 1000.0, lookups=1,
                         incomplete=1 if info is None else 0)
    return _findings_for_dep(dep, used, info)


# Called by _check_one, check_dependencies. Inputs: dep, used, info. Returns list[Finding].
def _findings_for_dep(dep: Dependency, used: bool,
                      info: dict | None) -> list[Finding]:
    """F1 findings for one dependency, given its usage flag and registry info.

    ``info`` is None when the ecosystem has no registry client
    (pom.xml / go.mod) or the lookup failed — both fail open, as
    before: only the deprecated-list check can fire without registry
    data. ``used`` is False only when no usage evidence exists —
    no import, no script/CLI invocation, no HTML script/link
    reference, no config reference (see
    :func:`_compile_usage_patterns`); a bare mention is not
    evidence. Deprecated AND actually used is what fires High.

    Severity design (2026-12-12 Medium/Low audit, stream B — the
    verifiers judged outdatedness weaker than vulnerability, so F1
    caps one step below the round-1 advisory scope model):

    * deprecated/yanked and used: High runtime, Medium dev,
      Low test/docs/example/fixture (round-1 caps, now labelled);
    * deprecated and unused: Low in every scope (a listed but
      unused package is dead weight, not a future error in
      running code — ten-repo audit: unused deprecated devDeps
      reported Medium via mention-only "usage");
    * exact/locked pin a major version behind: Medium runtime,
      Low in every non-runtime scope (dev included), labelled;
    * exact/locked pin behind within its major: Low;
    * a range that excludes the latest release: Low, worded as a
      constraint exclusion — never "pinned at" the range floor;
    * a range that already allows the latest release: no outdated
      finding at all (the resolver can already pick it);
    * no release in over 2 years: Low on its own, including when
      the dependency is already at the latest release (stable or
      unmaintained — there is no upgrade to make, and the wording
      says so). Staleness never raises an outdated finding above
      what the version gap itself earns.
    """
    if getattr(dep, "non_registry", False):
        # file:/git+/workspace:/npm: alias/direct-URL/path dependency:
        # the registry package of this name is not what is installed.
        return []
    name = dep.name
    key = _norm(name)
    scope = getattr(dep, "scope", "runtime") or "runtime"
    _rank = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}

    # Called by _findings_for_dep. Inputs: severity, cap. Returns tuple[str, str].
    def capped(severity: str, cap: str | None) -> tuple[str, str]:
        """(severity, label suffix) after applying a scope cap.

        Truthful label (same rule as the normalizer): "severity
        capped at X" only when the cap actually lowered the base
        severity; a finding already at/below the cap says
        "severity ceiling X" instead of claiming a cap that never
        applied (round-2 re-verification: dev findings whose base
        severity was already Low labelled "capped at Low").
        """
        if scope == "runtime" or cap is None:
            return severity, ""
        label = getattr(dep, "scope_label", None) \
            or f"{scope}-only dependency"
        if _rank[severity] <= _rank[cap]:
            return severity, f" [{label}: severity ceiling {cap}]"
        return cap, f" [{label}: severity capped at {cap}]"

    # Deprecated/yanked caps (round-1 advisory model); outdated /
    # stale / range-exclusion caps (one step lower: maintenance
    # information, not a defect in shipped code).
    hard_cap = {"dev": "Medium", "test": "Low", "docs": "Low",
                "example": "Low", "fixture": "Low"}.get(scope)
    soft_cap = "Low" if scope != "runtime" else None

    replacement = KNOWN_DEPRECATED.get(key) or KNOWN_DEPRECATED.get(name)
    findings: list[Finding] = []
    deprecated_msg: str | None = None
    if info and info.get("deprecated"):
        deprecated_msg = str(info["deprecated"])

    latest = info.get("latest") if info else None
    yanked = bool(info.get("yanked")) if info else False
    last_release = info.get("last_release") if info else None
    stale = _is_stale(last_release)
    effective = dep.effective_version

    if replacement or deprecated_msg:
        if used:
            severity, label = capped("High", hard_cap)
            findings.append(Finding(
                tool="codescope", rule_id="F1", category="future-error",
                severity=severity, file=dep.rel, line=dep.line, col=0,
                message=f"Deprecated package '{name}' "
                        f"({dep.declared_text}) "
                        f"is actually used in this project."
                        + (f" Registry note: {deprecated_msg}"
                           if deprecated_msg else "")
                        + label,
                fix=f"Replace '{name}' with "
                    f"{replacement or 'a maintained alternative'}.",
                safe_fix=False,
            ))
        else:
            # Listed but unused (no import/script/HTML/config
            # evidence): Low in every scope, dev included. The
            # registry note still belongs in the message — it is the
            # reason the package is deprecated (e.g. abandoned on
            # Packagist), not just a name on a list.
            severity, label = capped("Low", hard_cap)
            findings.append(Finding(
                tool="codescope", rule_id="F1", category="future-error",
                severity=severity, file=dep.rel, line=dep.line, col=0,
                message=f"Deprecated package '{name}' is listed but never "
                        f"imported or otherwise used in the scanned "
                        f"project (no import, script, HTML, or config "
                        f"reference found)."
                        + (f" Registry note: {deprecated_msg}"
                           if deprecated_msg else "")
                        + label,
                fix=f"Remove '{name}' from {dep.rel}, or replace it with "
                    f"{replacement or 'a maintained alternative'} if it is used.",
                safe_fix=False,
            ))
        return findings

    # Yanked: the registry flag describes the LATEST release's files,
    # so it only condemns a dependency pinned/locked to exactly that
    # version — a range resolves past a yanked release on its own.
    if yanked and used and effective and latest \
            and _versions_equal(effective, latest):
        severity, label = capped("High", hard_cap)
        findings.append(Finding(
            tool="codescope", rule_id="F1", category="future-error",
            severity=severity, file=dep.rel, line=dep.line, col=0,
            message=f"Version {effective} of '{name}' was yanked from the "
                    f"registry and is used in this project." + label,
            fix=f"Upgrade '{name}' to a non-yanked version.",
            safe_fix=True,
        ))
        return findings

    if not latest:
        return findings

    if effective:
        # Exact pin or lockfile-resolved version: a real version in
        # use, so "pinned/locked at X but Y is available" is true.
        if _cmp_versions(latest, effective) > 0:
            major_behind = _major_behind(effective, latest)
            base = "Medium" if major_behind else "Low"
            severity, label = capped(base, soft_cap)
            findings.append(Finding(
                tool="codescope", rule_id="F1", category="dependency",
                severity=severity, file=dep.rel, line=dep.line, col=0,
                message=f"'{name}' is {dep.declared_text} but {latest} "
                        f"is available"
                        + (" (a major version behind)" if major_behind else "")
                        + (" (no release in over 2 years)" if stale else "")
                        + "." + label,
                fix=f"Upgrade '{name}' to {latest}.",
                safe_fix=True,
            ))
        elif stale and _versions_equal(effective, latest):
            # At the latest release, but that release is old: a mild
            # maintenance signal, not an upgrade that does not exist.
            severity, label = capped("Low", soft_cap)
            findings.append(Finding(
                tool="codescope", rule_id="F1", category="dependency",
                severity=severity, file=dep.rel, line=dep.line, col=0,
                message=f"'{name}' is {dep.declared_text}, its latest "
                        f"release, but there has been no release in over "
                        f"2 years; it may be stable or unmaintained, and "
                        f"no newer version is available to upgrade to."
                        + label,
                fix=f"Check whether '{name}' is still maintained; "
                    f"consider a maintained fork or replacement.",
                safe_fix=False,
            ))
        return findings

    # Range (or unpinned) declaration with no lockfile resolution:
    # the manifest alone does not say which version is in use.
    allows_latest = _spec_allows(dep.spec, dep.ecosystem, latest)
    if allows_latest is None:
        return findings  # dist-tag / branch / unparseable: cannot tell
    if allows_latest:
        if stale:
            severity, label = capped("Low", soft_cap)
            if dep.spec:
                message = (
                    f"'{name}' is {dep.declared_text}, which already "
                    f"allows its latest release {latest}, but there has "
                    f"been no release in over 2 years; it may be stable "
                    f"or unmaintained, and no newer version is available "
                    f"to upgrade to.")
            else:
                message = (
                    f"'{name}' latest release {latest} has had no "
                    f"release in over 2 years; it may be stable or "
                    f"unmaintained, and no newer version is available "
                    f"to upgrade to.")
            findings.append(Finding(
                tool="codescope", rule_id="F1", category="dependency",
                severity=severity, file=dep.rel, line=dep.line, col=0,
                message=message + label,
                fix=f"Check whether '{name}' is still maintained; "
                    f"consider a maintained fork or replacement.",
                safe_fix=False,
            ))
        return findings

    # The range excludes the latest release. That is only an
    # outdated signal when the latest is above the constraint — a
    # floor above the latest (declared >=99, latest 2) is ahead of
    # the registry, not behind it.
    floor = dep.version
    if floor and _cmp_versions(latest, floor) <= 0:
        return findings
    major_beyond = _major_behind(floor, latest) if floor else False
    severity, label = capped("Low", soft_cap)
    findings.append(Finding(
        tool="codescope", rule_id="F1", category="dependency",
        severity=severity, file=dep.rel, line=dep.line, col=0,
        message=f"'{name}' is {dep.declared_text}, which excludes the "
                f"latest release {latest}"
                + (" (a major version beyond the declared constraint)"
                   if major_beyond else "")
                + (" (no release in over 2 years)" if stale else "")
                + "." + label,
        fix=f"Widen the declared constraint for '{name}' to allow "
            f"{latest}, after checking compatibility.",
        safe_fix=False,
    ))
    return findings
