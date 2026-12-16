# Maps each external report to Finding records. Uses source context to select locations, relevance
# and severity before storage.
"""CodeScope — normalise each external tool's output into Finding objects.

One parser per tool. Every parser is wrapped in try/except and returns []
on bad JSON — normalisation never raises. Severity follows the DESIGN.md
mapping: "error"/"critical" -> Critical, "warning" -> Medium,
"high" -> High, "low" -> Low, "info"/"note" -> Low. Unknown/missing fields
default sensibly (line 0, severity Medium).

Context-aware severity (2026-12-12 false-positive audit: 694 Critical/High
findings on 6 real repos, ZERO true at stated severity — see DESIGN.md
"External-tool severity & context"). The normalizer is the single choke
point every external tool passes through, so honest severity lives here,
not in per-tool config files (a shipped Biome/Gitleaks config would
override the scanned project's own config, and Semgrep's auto ruleset
cannot be scoped per rule). The rules, all universal (no repo/file/
identifier special cases):

- Biome severity comes from the rule CATEGORY, not Biome's "error"
  level: assist/* -> Low, lint/a11y -> Low, lint/correctness /
  suspicious / complexity / performance / nursery -> Medium at most,
  lint/security -> High at most. A short table caps named rules whose
  honest severity is below their category cap. Parse errors stay
  Critical. Proven-false idioms are dropped (a locally bound
  ``after`` is not a Mocha hook; assigning to CommonJS ``exports``
  is not a global leak).
- Findings in test / fixture / example / docs context (path-based,
  see :func:`path_context`) are capped at Low and labelled, for
  Semgrep, secret scanners, Biome and Trivy misconfigurations.
  Production code keeps full severity.
- Semgrep language-scoped rules only fire on that language's files
  (a JavaScript rule matching a ``ws://`` string in JSON test data
  or a Go test is a misapplication, dropped). Insecure-transport
  findings whose only targets are example/loopback hosts cap at Low.
- Published sample secret values (RFC 6455 nonce, AWS/Stripe docs
  examples) are dropped; placeholder-looking values cap at Low.
  The same secret reported by several tools is canonicalised
  (rule id, message, header line) so the existing dedup merges it.
- Dependency vulnerabilities (OSV/Trivy) are severity-capped by
  dependency SCOPE read from the repo's own manifests: runtime pins
  keep full severity; dev-only -> Medium; test/docs/example
  manifests or sections -> Low; Go indirect/test-only -> Medium.
  OSV findings whose claimed package version is pinned in NO
  manifest/lockfile in the repo (scanner-resolved unpinned deps)
  are dropped. OSV advisory groups (PYSEC+GHSA aliases of one CVE)
  collapse to one finding, canonicalised so OSV and Trivy reports
  of the same package+advisory dedup to one.

Medium/Low round 2 (same 6 repos, every Medium/Low verified):
flat Medium was the root cause — jscpd clones of any size, Lizard
CCN 16 and CCN 53, Biome style rules via category flattening,
Semgrep audit/hardening rules. Fixes: jscpd severity by
substantive (executable) lines with clone-class clustering and
comment/import-only clones dropped; Lizard CCN scale (16-19 Low,
>=20 Medium) + context cap; named Biome style rules capped Low
and proven-false idioms dropped (CommonJS 'use strict', safe
Object.prototype.<m>.call form, chained module.exports export,
destructured Object.prototype members, var-redeclaration scope
bug); Semgrep same-mechanism dedup (insecure-HTTP rules),
sandbox/benchmark context, cooldown/hardening rules Low, and
mechanism checks for cookie flags set via config / request
cookies / library defaults, escaped response writes, guarded or
literal path joins, assertion-only TLS bypass, #nosec
suppression. Reported paths keep leading-dot segments
(.github/..., .npmrc) and cap labels state the ceiling actually
applied. Production true findings keep full severity throughout.

Gitleaks: only the REDACTED values are ever used — the secret itself is
never included in a Finding (the runner always passes --redact). The
flagged source LINE is read only to recognise published sample /
placeholder values; its contents never enter a Finding.

Round 3 (10 fresh repos): underscore-prefixed context dirs
(_examples/_testdata) and perf/ cap like example context;
vendored/generated assets (wwwroot/lib, *.min/*bundle, dist
bundles, bundler banners — codescope.vendored) drop; Biome parse
errors report once per file (Low in test/fixture context,
Critical in production) and proven custom-element selectors
drop; jscpd severity/drop scale by IDENTICAL substantive lines
(docstring/signature/banner scaffold and low-identical-ratio
shape clones drop, contained fragments dedup, build-script
boilerplate caps Low); Lizard whole-file IIFE wrappers cap Low;
Semgrep mechanism checks extended (non-ActiveRecord
attr_accessible, test/GET-only CSRF, static template source,
path.Clean without a file sink, guarded/same-origin redirect,
static/numeric/nil response writes + write/printf dedup,
http.request client, location.href navigation, escaped RegExp,
build-CLI argv paths, non-string format first argument, Jinja2
autoescape, own-generated eval, whitelist-guarded import, uv
exclude-newer already set, validated CreateSpan count, fixed-
suffix reflection, test Path.Combine, docs localhost sample
secrets); Trivy dev/test Dockerfile caps (no CMD/ENTRYPOINT),
nested/cross-tool Kubernetes dedup, and GHSA/CVE advisory alias
canonicalisation. Production shapes keep full severity
throughout; every mechanism is pinned both directions in
tests/test_round3_tools.py.

Round 3 phase 2b (residual re-verification): jscpd regions use
each side's real end line (not the claimed span on both sides),
header/Javadoc/interface-scaffold clones with no duplicated
substantive code drop consistently, low-identical shape clones
drop by identical-code + token-similarity, renamed-variable
mirrored logic keeps via identifier-normalised identical lines,
contained fragments dedup at cluster level, and Medium needs
more identical code; parse/syntax errors in test-fixture DATA
(fixtures/testdata/test resources/static test assets) drop,
while production syntax stays Critical and test-source syntax
stays Low, and Biome/Ruff/own SYNTAX reports of one unparseable
file canonicalise to one finding; OSV/Trivy advisory reports
merge across tools on alias overlap (GHSA<->CVE) without
merging distinct advisories for one package.

Round 3 phase 2c (targeted residuals): Biome deliberate-idiom
rules cap at Low per rule (real-bug correctness rules and
security keep severity; var-hoisting use-before-declaration
Low, let/const TDZ Medium; undefined ${placeholder} templates
drop, defined-variable template-curly kept); jscpd clusters
re-anchor from a scaffold region (<=2 identical substantive
lines) to the substantive counterpart pair, enum/DTO
boilerplate (fields, constructor assignments, one-line
accessors) no longer counts as substantive logic, scaffold
clones with zero identical substantive lines drop, and
contained-cluster dedup measures actual occupied spans, not
a sprawling cluster's min-to-max envelope.

Round 3 phase 2d (final residuals): non-literal RegExp drops
only when the pattern is escaped first, recompiled solely
from an existing RegExp's .source, or a fixed internal
string (raw external strings keep Medium); jscpd tiling
fragments of one file pair merge over symmetric
signature-sized gaps, clusters tiling one duplicated region
across parallel files merge, and a clone contained on both
sides in a larger cluster's actual spans dedups — actual
spans only, so a genuine clone in a chained cluster's gap
stays.
"""
from __future__ import annotations

import ast
import csv
import hashlib
import io
import json
import logging
import os
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

from .manifest_scope import _filename_scope, _section_scope
from .models import Finding
from .vendored import is_vendored

logger = logging.getLogger(__name__)

SEVERITY_MAP = {
    "critical": "Critical",
    "error": "Critical",
    "high": "High",
    "warning": "Medium",
    "medium": "Medium",
    "moderate": "Medium",
    "low": "Low",
    "info": "Low",
    "information": "Low",
    "note": "Low",
    "unknown": "Medium",
}


# Called by _parse_osv, _parse_trivy. Inputs: value. Returns str.
def map_severity(value) -> str:
    """Map a tool's severity string to a Finding severity."""
    if value is None:
        return "Medium"
    if isinstance(value, (int, float)):
        return "Critical" if value >= 9 else "High" if value >= 7 else \
            "Medium" if value >= 4 else "Low"
    return SEVERITY_MAP.get(str(value).strip().lower(), "Medium")


# Called by _parse_osv, _parse_ruff. Inputs: path, root. Returns str.
def _rel(path: str | None, root: Path) -> str:
    """Make a tool-reported path relative to root, POSIX style."""
    if not path:
        return ""
    p = Path(str(path))
    try:
        return p.relative_to(root).as_posix()
    except ValueError:
        pass
    # Strip a leading "./" and any absolute prefix that ends at root's name.
    # Leading-dot segments are REAL path segments (.github/workflows,
    # .npmrc): an earlier lstrip("./") ate them, reporting paths that
    # do not exist ("github/...", "npmrc" — round-2 audit). Only the
    # exact "./" prefix and leading slashes of an absolute path go.
    text = str(path).replace("\\", "/")
    root_name = root.name
    if f"/{root_name}/" in text:
        return text.split(f"/{root_name}/", 1)[1]
    while text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")


# Called by normalize. Inputs: raw_stdout.
def _load_json(raw_stdout: str):
    """Parse stdout as JSON; tolerate leading non-JSON lines."""
    text = (raw_stdout or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    # Some tools print a log line before the JSON payload.
    start = text.find("{")
    bracket = text.find("[")
    if bracket != -1 and (start == -1 or bracket < start):
        start = bracket
    if start > 0:
        try:
            return json.loads(text[start:])
        except json.JSONDecodeError:
            return None
    return None


# ---------------------------------------------------------------------------
# Severity caps + path context (2026-12-12 audit; see module docstring)
# ---------------------------------------------------------------------------

_SEVERITY_RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}


# Called by _parse_trivy, _parse_biome. Inputs: severity, cap. Returns str.
def _cap_severity(severity: str, cap: str | None) -> str:
    """*severity*, lowered to *cap* when it exceeds it (never raised)."""
    if cap is None:
        return severity
    return severity if _SEVERITY_RANK.get(severity, 1) <= _SEVERITY_RANK[cap] else cap


# Called by _biome_severity. Inputs: a, b. Returns str.
def _min_severity(a: str, b: str) -> str:
    return a if _SEVERITY_RANK.get(a, 1) <= _SEVERITY_RANK.get(b, 1) else b


# Directory names that mark non-production context. Anchored whole-part
# matches only: "contest" / "latest" / "documentation-x" do not match.
_CONTEXT_DIRS = {
    "fixture": re.compile(r"^_?fixtures?$|^__fixtures__$|^testdata$|^test-data$|^test_data$"),
    "test": re.compile(
        r"^tests?$|^__tests__$|^testing$|^specs?$|^e2e$"
        r"|^test[-_].+|.+[-_]tests?$"),
    # sandbox/playground are dev-only demo servers (round 2: a dev
    # sandbox page reported at production Medium while examples/
    # equivalents capped Low); benchmarks are measurement code, not
    # shipped logic. Both count as example context downstream
    # (dependency scope maps in future.py know "example").
    "example": re.compile(
        r"^examples?$|^samples?$|^demos?$|^sandbox$|^playground$"
        r"|^benchmarks?$|^perf$"),
    "docs": re.compile(r"^docs?$|^documentation$"),
}
# Priority when several contexts match (tests/fixtures -> fixture).
_CONTEXT_ORDER = ("fixture", "test", "example", "docs")
_DOC_SUFFIXES = {".md", ".rst", ".adoc"}


# Called by scope, _parse_ruff. Inputs: rel_path. Returns str | None.
def path_context(rel_path: str) -> str | None:
    """Non-production context of a repo-relative path, or None.

    Returns "fixture" / "test" / "example" / "docs" when the path
    sits in such a directory, or the filename itself is a test file
    (``test_*.py``, ``*_test.go``, ``*.test.js``, ``FooTest.java``,
    ``conftest.py`` — see _is_test_file) or a documentation file
    (.md/.rst/.adoc). Production paths return None and keep full
    severity everywhere this is used.
    """
    if not rel_path:
        return None
    parts = [p.lower() for p in Path(rel_path).parts]
    if not parts:
        return None
    # Underscore-prefixed segment names are the same context with
    # the Go/tooling convention on top (_examples/, _testdata/,
    # _fixtures/, _docs/ — round 3: 26 Medium findings in _examples
    # kept production severity). Strip leading underscores from
    # directory segments before matching; the anchored patterns
    # still keep _contest / _latest from matching.
    dirs = [part.lstrip("_") for part in parts[:-1]]
    name = parts[-1]
    for context in _CONTEXT_ORDER:
        pattern = _CONTEXT_DIRS[context]
        if any(pattern.match(part) for part in dirs):
            return context
    if "fixture" in name:
        return "fixture"
    if name == "conftest.py" or _is_test_file(rel_path) \
            or (len(parts) == 1 and Path(name).stem in ("test", "spec")):
        # A bare test.rb / spec.py at the repo root is a standalone
        # test script (round 3: missing-CSRF Critical on one); a
        # src/test.py module is not capped by its name alone.
        return "test"
    # Benchmark entry points by filename (FooBenchmark.java,
    # foo_benchmark.go, benchmark_foo.py) wherever they live — a
    # metrics/ module of benchmarks is measurement code (round 2),
    # while a plain metrics/ production module is not capped.
    stem = Path(name).stem.lower()
    if stem.endswith("benchmark") or stem.startswith("benchmark_") \
            or stem.endswith("_benchmark"):
        return "example"
    if Path(name).suffix in _DOC_SUFFIXES:
        return "docs"
    return None


# Called by _parse_trivy, _parse_biome. Inputs: context, cap, severity. Returns str.
def _context_label(context: str, cap: str = "Low",
                   severity: str | None = None) -> str:
    """Truthful cap label: "capped at" only when the cap actually
    lowered the severity; a finding already at/below the ceiling
    says so instead of claiming a cap that never applied (round 2:
    Low OSV findings labelled "severity capped at Medium")."""
    if severity is not None and _SEVERITY_RANK.get(severity, 1) \
            <= _SEVERITY_RANK[cap]:
        return f" [{context}-context: severity ceiling {cap}]"
    return f" [{context}-context: severity capped at {cap}]"


# Called by _parse_jscpd, _parse_semgrep. Inputs: reason, cap, severity. Returns str.
def _cap_label(reason: str, cap: str, severity: str) -> str:
    """Same truthfulness rule for non-context caps."""
    if _SEVERITY_RANK.get(severity, 1) <= _SEVERITY_RANK[cap]:
        return f" [{reason}: severity ceiling {cap}]"
    return f" [{reason}: severity capped at {cap}]"


# ---------------------------------------------------------------------------
# Fixture DATA vs test SOURCE (round 3 phase 2b)
# ---------------------------------------------------------------------------
# A parse error in a file that is test DATA — an intentionally
# invalid fuzz/NBSP resource, a placeholder static asset served
# only to assert response headers — is not a project defect: the
# invalid content IS the fixture. A parse error in actual test
# SOURCE (a test file that cannot run) stays a Low finding, and
# production syntax stays Critical. The distinction is by path
# shape, never by repo or filename list:
#   * a fixtures/testdata/test-data directory segment, or
#   * a resources/data segment inside test context
#     (src/test/resources/...; src/main/resources is production
#     config and is NOT fixture data), or
#   * an assets/static/cgi segment inside test context
#     (test/cgi/assets/... placeholder files), or
#   * a data/asset file type (.json/.css/.html/.xml/.txt/...)
#     inside test/fixture context — data the tests read, not
#     code they execute.
# A file whose NAME marks it as test source (test_*.py,
# *_test.go, *.test.js, FooTest.java, *_spec.rb, ...) is test
# source wherever it lives and is never fixture data.
_FIXTURE_DATA_DIRS = {
    "fixture", "fixtures", "__fixtures__", "testdata", "test-data",
    "test_data",
}
_FIXTURE_ASSET_DIRS = {"assets", "asset", "static", "cgi"}
_FIXTURE_DATA_SUFFIXES = {
    ".json", ".json5", ".css", ".scss", ".html", ".htm", ".xml",
    ".txt", ".csv", ".tsv", ".yaml", ".yml", ".md", ".rst",
    ".properties", ".bin", ".dat",
}
_TEST_SOURCE_NAME_RE = re.compile(
    r"^(?:test_.+|.+_test|.+_spec|spec_.+|.+\.test|.+\.spec"
    r"|.+Test|.+Tests|.+Spec)\.[^.]+$"
    r"|^conftest\.py$")


# Called by is_fixture_data_path. Inputs: rel_path. Returns bool.
def is_test_source_name(rel_path: str) -> bool:
    """True when the FILENAME marks test source (not test data).

    Only for code file types: a ``test_*.json`` resource is test
    data with a test-flavoured name, not executable test source.
    """
    if Path(rel_path).suffix.lower() in _FIXTURE_DATA_SUFFIXES:
        return False
    return bool(_TEST_SOURCE_NAME_RE.match(Path(rel_path).name))


# Called by _parse_ruff, _parse_biome. Inputs: rel_path. Returns bool.
def is_fixture_data_path(rel_path: str) -> bool:
    """True for test-fixture DATA files (see block comment above)."""
    if not rel_path or is_test_source_name(rel_path):
        return False
    parts = [p.lower().lstrip("_") for p in Path(rel_path).parts]
    dirs = parts[:-1]
    if any(part in _FIXTURE_DATA_DIRS for part in dirs):
        return True
    context = path_context(rel_path)
    if context in ("test", "fixture"):
        if any(part in ("resources", "resource", "data")
               for part in dirs):
            return True
        if any(part in _FIXTURE_ASSET_DIRS for part in dirs):
            return True
        if Path(rel_path).suffix.lower() in _FIXTURE_DATA_SUFFIXES:
            return True
    return False


# One canonical identity for "this file does not parse", shared
# by the own SYNTAX rule, Biome parse and Ruff E999 so the
# existing dedup (file, line, rule, message head) merges the
# same unparseable file reported by several tools into ONE
# finding (round 3 phase 2b: placeholder fixtures double-
# reported as SYNTAX + biome parse at the same file:line). The
# head is tool-independent and at least 120 chars — the dedup
# key's message window — so tool-specific detail after it can
# never split the identity; file/line are already in the key.
_SYNTAX_HEAD = (
    "Syntax error: the file does not parse. Fix the syntax error "
    "so the file parses; this is reported once per unparseable "
    "file.")


# Called by _parse_ruff, _parse_biome. Inputs: rel_path, line, detail. Returns str.
def syntax_message(rel_path: str, line: int, detail: str) -> str:
    """Canonical SYNTAX message (see _SYNTAX_HEAD)."""
    detail = (detail or "").strip()
    suffix = f" {rel_path}:{line}"
    if detail:
        suffix += f" — {detail}"
    return _SYNTAX_HEAD + suffix


# Published sample values that are not credentials for anything: the
# RFC 6455 section 1.3 sample Sec-WebSocket-Key nonce, the AWS
# documentation example key pair, and Stripe's documentation test key.
# A flagged line containing one of these is a false positive by
# construction. Store the Stripe example by digest so scanners do not
# mistake the allowlist itself for a credential.
_KNOWN_SAMPLE_VALUES = (
    "dGhlIHNhbXBsZSBub25jZQ==",  # RFC 6455 sample nonce
    "AKIAIOSFODNN7EXAMPLE",  # AWS docs example access key id
    "wJalrXUtnFEMI/K7MDENG/" "bPxRfiCYEXAMPLEKEY",  # AWS docs example secret
)
# Placeholder markers: a "secret" whose own line says it is a
# placeholder is capped at Low (still reported — a placeholder that
# reaches production config is worth a Low), never High.
_PLACEHOLDER_MARKERS = (
    "changeme", "change-me", "change_me", "your-secret", "your_secret",
    "your-api-key", "your_api_key", "example-secret", "sample-secret",
    "dummy-secret", "fake-secret", "placeholder", "not-a-real",
    "dev-secret", "test-secret", "insert-your", "replace-with",
)

_FILE_LINES_CACHE: dict[tuple[str, str, float, int], list[str]] = {}


# Called by _parse_trivy, _parse_jscpd. Inputs: root, rel_path. Returns list[str].
def _file_lines(root: Path, rel_path: str) -> list[str]:
    """Lines of root/rel_path (bounded, cached), [] when unreadable.

    Used only to recognise sample/placeholder values, a private-key
    header line, and locally bound names. Fail-open: an unreadable
    file means no drop and no cap from line content.
    """
    if not rel_path:
        return []
    path = root / rel_path
    try:
        stat = path.stat()
    except OSError:
        return []
    if stat.st_size > 2_000_000:
        return []
    key = (str(root), rel_path, stat.st_mtime, stat.st_size)
    cached = _FILE_LINES_CACHE.get(key)
    if cached is not None:
        return cached
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    if len(_FILE_LINES_CACHE) > 64:
        _FILE_LINES_CACHE.clear()
    _FILE_LINES_CACHE[key] = lines
    return lines


# Called by _parse_semgrep, _secret_finding. Inputs: root, rel_path, line. Returns str.
def _flagged_line(root: Path, rel_path: str, line: int) -> str:
    lines = _file_lines(root, rel_path)
    if 1 <= line <= len(lines):
        return lines[line - 1]
    return ""


# Called by _parse_jscpd, _parse_semgrep. Inputs: root, rel_path. Returns str | None.
def _file_context(root: Path, rel_path: str) -> str | None:
    """path_context plus content-proven test-helper context.

    A Go file that imports the standard "testing" package is test
    code even when it is not named *_test.go (test-helper packages
    like echotest/ — round 2: CCN 22 there at production Medium).
    Production Go code cannot import "testing" and ship, so this
    cannot cap real production findings.
    """
    context = path_context(rel_path)
    if context is not None:
        return context
    if rel_path.lower().endswith(".go"):
        for text in _file_lines(root, rel_path)[:60]:
            if re.match(r'\s*(?:\w+\s+)?"testing"\s*$', text) \
                    or re.match(r'\s*import\s+(?:\w+\s+)?"testing"\s*$',
                                text):
                return "test"
    return None


# Called by _secret_finding. Inputs: line_text. Returns bool.
def _is_known_sample(line_text: str) -> bool:
    if any(value in line_text for value in _KNOWN_SAMPLE_VALUES):
        return True
    # Recognize only the published example, including its former spelling
    # as two adjacent Python literals. A second token must still be reviewed.
    joined = re.sub(r"""(?<=\w)(["'])[ \t]+\1(?=\w)""", "", line_text)
    tokens = re.findall(r"\bsk_(?:test|live)_[A-Za-z0-9_]+\b", joined)
    return len(tokens) == 1 and hashlib.sha256(tokens[0].encode()).hexdigest() == (
        "2cafc0970149a84f3b9e62eaf169f36f59907a3b3e31f7b82e68c69cd27f7326"
    )


# Called by _secret_finding. Inputs: line_text. Returns bool.
def _is_placeholder(line_text: str) -> bool:
    lowered = line_text.lower()
    return any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


# ---------------------------------------------------------------------------
# Secret canonicalisation (same secret, several tools -> one finding)
# ---------------------------------------------------------------------------
# Dedup (models.Finding.dedup_key) merges on (file, line, rule_id,
# message). Semgrep/Gitleaks/Trivy name the same private key three
# ways at lines 1/1/2, so it survived as three findings. Canonical
# rule id + message + header line make the existing dedup merge it;
# no dedup code changes needed.

_SECRET_FIX = ("Remove the secret from the code and rotate it; "
               "use environment variables or a secret manager.")


# Called by _parse_semgrep, _secret_finding. Inputs: rule_id. Returns str | None.
def _secret_kind(rule_id: str) -> str | None:
    """Canonical secret kind for cross-tool dedup, or None."""
    lowered = (rule_id or "").lower()
    if "private-key" in lowered or "private_key" in lowered:
        return "private-key"
    if "aws-access-key" in lowered or "aws-access-token" in lowered:
        return "aws-access-key"
    return None


# Called by _secret_finding. Inputs: root, rel_path, reported. Returns int.
def _private_key_header_line(root: Path, rel_path: str, reported: int) -> int:
    """Line of the BEGIN ... PRIVATE KEY header (tools disagree by a
    line: Trivy reports the match end, others the header)."""
    for index, text in enumerate(_file_lines(root, rel_path), start=1):
        if "PRIVATE KEY-----" in text and "BEGIN" in text:
            return index
    return reported


# Called by _parse_trivy, _parse_semgrep. Inputs: tool, rule_id, severity, rel_path, line, message,
# root. Returns Finding | None.
def _secret_finding(tool: str, rule_id: str, severity: str, rel_path: str,
                    line: int, message: str, root: Path) -> Finding | None:
    """Build a secret Finding with context/sample/placeholder handling.

    Returns None for a published sample value. Canonical kinds get a
    canonical rule id/message/line so multi-tool reports dedup.
    """
    line_text = _flagged_line(root, rel_path, line)
    if line_text and _is_known_sample(line_text):
        return None  # published sample value, not a credential
    context = path_context(rel_path)
    if context in ("docs", "example") and "generic" in rule_id.lower():
        # A generic-api-key hit inside a sample config block that
        # points at localhost is documentation of how to configure
        # the client, not a leaked credential (round 3: README
        # sample config for a local log server). A docs secret
        # with no sample/localhost framing stays, capped Low.
        lines = _file_lines(root, rel_path)
        near = "\n".join(lines[max(0, line - 6):line + 5]).lower()
        if ("localhost" in near or "127.0.0.1" in near) and any(
                word in near for word in
                ("sample", "example", "localhost", "127.0.0.1")):
            return None
    cap = "Low" if context else None
    label = _context_label(context, "Low", severity) if context else ""
    if line_text and _is_placeholder(line_text):
        cap = "Low"
        if not label:
            label = _cap_label("placeholder value", "Low", severity)
    kind = _secret_kind(rule_id)
    if kind is not None:
        if kind == "private-key":
            line = _private_key_header_line(root, rel_path, line)
        return Finding(
            tool=tool, rule_id=kind, category="secret",
            severity=_cap_severity(severity, cap),
            file=rel_path, line=line, col=0,
            message=f"Possible secret ({kind}) detected.{label}",
            fix=_SECRET_FIX, safe_fix=False,
        )
    return Finding(
        tool=tool, rule_id=rule_id, category="secret",
        severity=_cap_severity(severity, cap),
        file=rel_path, line=line, col=0,
        message=message + label, fix=_SECRET_FIX, safe_fix=False,
    )


# ---------------------------------------------------------------------------
# Per-tool parsers
# ---------------------------------------------------------------------------

# Semgrep rule ids are language-scoped ("javascript.lang.security.…",
# "python.django.…"). A language rule matching a string literal in
# another language's file (WHATWG JSON test vectors, a Go test's
# Origin table) is a misapplication: the pattern matched text, not
# code in that language. Such findings are dropped. "generic" rules
# (secrets) and unknown prefixes apply anywhere (fail open), as do
# extensionless files. Embedded JS in HTML/Vue/Svelte counts as JS,
# and so do server-side templates that embed the language (EJS /
# Handlebars / Pug / Nunjucks embed JS expressions — Semgrep's own
# javascript.*.ejs.* rules target .ejs files by design, so scoping
# them out silently dropped real findings instead of capping them;
# likewise Jinja for Python, JSP for Java, Razor for C#, PHTML for
# PHP). Template findings still get the context cap below.
_JS_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts",
            ".html", ".htm", ".vue", ".svelte", ".astro",
            ".ejs", ".hbs", ".handlebars", ".pug", ".jade",
            ".njk", ".nunjucks"}
_SEMGREP_LANG_EXTS = {
    "javascript": _JS_EXTS,
    "typescript": _JS_EXTS,
    "python": {".py", ".pyi", ".ipynb", ".j2", ".jinja", ".jinja2"},
    "go": {".go"},
    "java": {".java", ".jsp"},
    "kotlin": {".kt", ".kts"},
    "ruby": {".rb", ".rake", ".gemspec", ".erb"},
    "php": {".php", ".phtml"},
    "c": {".c", ".h"},
    "cpp": {".cpp", ".cc", ".cxx", ".hpp", ".hh", ".h"},
    "csharp": {".cs", ".cshtml", ".razor"},
    "rust": {".rs"},
    "swift": {".swift"},
    "scala": {".scala", ".sc"},
    "html": {".html", ".htm"},
    "yaml": {".yaml", ".yml"},
    "json": {".json"},
    "terraform": {".tf", ".tfvars"},
    "bash": {".sh", ".bash"},
    "dockerfile": set(),  # matched by filename below
}


# Called by _parse_semgrep. Inputs: check_id, rel_path. Returns bool.
def _semgrep_language_applies(check_id: str, rel_path: str) -> bool:
    prefix = (check_id or "").split(".", 1)[0].lower()
    exts = _SEMGREP_LANG_EXTS.get(prefix)
    if exts is None:
        return True  # generic / unknown prefix: fail open
    name = Path(rel_path).name.lower()
    if prefix == "dockerfile":
        return name.startswith(("dockerfile", "containerfile"))
    suffix = Path(rel_path).suffix.lower()
    if not suffix:
        return True  # extensionless script: cannot tell, fail open
    return suffix in exts


_URL_HOST_RE = re.compile(r"(?:https?|wss?)://([^\s/'\"\\<>)\]]+)")
_EXAMPLE_HOSTS = {"example.com", "example.org", "example.net",
                  "localhost", "127.0.0.1", "::1"}


# Called by _parse_semgrep. Inputs: line_text. Returns bool.
def _only_example_or_loopback_targets(line_text: str) -> bool:
    """True when every URL on the line points at an example/loopback
    host — an insecure-transport finding there exposes nothing.
    A line with any real host (or no URL) returns False."""
    hosts = []
    for raw in _URL_HOST_RE.findall(line_text or ""):
        host = raw.rsplit("@", 1)[-1].split(":")[0].strip("[]").lower()
        hosts.append(host)
    if not hosts:
        return False
    return all(
        host in _EXAMPLE_HOSTS
        or host.endswith((".example.com", ".example.org", ".example.net",
                          ".localhost", ".test", ".invalid"))
        for host in hosts
    )


# ---------------------------------------------------------------------------
# Semgrep mechanism checks (round 2)
# ---------------------------------------------------------------------------
# Pattern rules fire on shapes, not mechanisms: cookie flags set from
# config two lines later, a request cookie flagged for missing
# response attributes, an escaped payload flagged as XSS, a guarded
# path join flagged as traversal, a TLS bypass that exists only
# inside an assertion object. Each check below recognises the
# proven-safe shape generally (no repo/file/identifier names) and
# drops or caps ONLY that shape; the unsafe shape keeps full
# severity. Unreadable file -> no drop (fail open).

# Same mechanism, several rule ids: cleartext-HTTP client requests.
# Canonicalised (rule id + message) so dedup merges them, like
# secrets; the original message survives in the fix text.
_INSECURE_HTTP_RULE_TAILS = {
    "react-insecure-request", "rest-http-client-support",
    "insecure-http-request", "insecure-request",
}
_BIDI_CHARS = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"

# --- Non-literal RegExp mechanism (phase 2d) -------------------------------
# detect-non-literal-regexp fires on any RegExp(...) whose pattern
# is not a literal, including patterns that cannot carry attacker
# metacharacters: (a) escaped first (replace(specialChars, '\\$&'),
# escapeRegExp(...), RegExp.escape(...)), (b) recompiled solely
# from the .source of an existing RegExp (adding a flag, joining
# developer delimiter regexps), (c) a fixed internal string
# (literal concatenation, or an identifier defined from a literal
# in the same file). A raw external string anywhere in the pattern
# expression keeps full severity. The pattern argument is parsed
# as a small JS expression subset; anything unrecognised is unsafe
# (fail open).

_REGEXP_ESCAPE_FUNCS = {"escapeRegExp", "escapeRegex", "escape"}


# Called by _ident_safe, parse_primary. Inputs: text. Returns list[tuple[str, object]].
def _js_tokens(text: str) -> list[tuple[str, object]]:
    """Tokenise a JS expression fragment: (kind, value) with kind
    str/tpl/regex/ident/num/punct. Template values are the list of
    ${...} interpolation source strings."""
    tokens: list[tuple[str, object]] = []
    i, n = 0, len(text)
    regex_keywords = {"return", "typeof", "case", "in", "of", "new",
                      "delete", "void", "instanceof", "yield", "await"}
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end + 1
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        if ch in "'\"":
            j = i + 1
            while j < n and text[j] != ch:
                j += 2 if text[j] == "\\" else 1
            tokens.append(("str", text[i + 1:j]))
            i = j + 1
            continue
        if ch == "`":
            j, interpolations = i + 1, []
            while j < n and text[j] != "`":
                if text[j] == "\\":
                    j += 2
                elif text.startswith("${", j):
                    depth, k = 1, j + 2
                    while k < n and depth:
                        if text[k] == "{":
                            depth += 1
                        elif text[k] == "}":
                            depth -= 1
                        k += 1
                    interpolations.append(text[j + 2:k - 1])
                    j = k
                else:
                    j += 1
            tokens.append(("tpl", interpolations))
            i = j + 1
            continue
        if ch == "/" and not (
                tokens and (tokens[-1][0] in ("str", "tpl", "regex",
                                              "num")
                            or tokens[-1] in (("punct", ")"),
                                              ("punct", "]"),
                                              ("punct", "}"))
                            or (tokens[-1][0] == "ident"
                                and tokens[-1][1]
                                not in regex_keywords))):
            j, in_class = i + 1, False
            while j < n and text[j] != "\n":
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == "[":
                    in_class = True
                elif text[j] == "]":
                    in_class = False
                elif text[j] == "/" and not in_class:
                    break
                j += 1
            j += 1
            while j < n and text[j].isalpha():
                j += 1
            tokens.append(("regex", text[i:j]))
            i = j
            continue
        if ch.isalpha() or ch in "_$":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_$"):
                j += 1
            tokens.append(("ident", text[i:j]))
            i = j
            continue
        if ch.isdigit():
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "._"):
                j += 1
            tokens.append(("num", text[i:j]))
            i = j
            continue
        multi = next((op for op in ("...", "===", "!==", "?.", "||",
                                     "&&", "??", "=>", "==", "!=",
                                     "<=", ">=", "+=", "-=")
                      if text.startswith(op, i)), None)
        tokens.append(("punct", multi or ch))
        i += len(multi or ch)
    return tokens


# Used by _ident_safe, parse_primary.
class _RegExpArgParser:
    """Safety of a RegExp pattern expression: True only when every
    part is a fixed string, an escaped value, or .source of an
    existing RegExp. Nodes are dicts: safe/kind/name/receiver/args."""

    # Inputs: tokens, lines, line, depth, seen. Returns None. Updates instance state.
    def __init__(self, tokens, lines, line, depth=0, seen=frozenset()):
        self.tokens, self.pos = tokens, 0
        self.lines, self.line = lines, line
        self.depth, self.seen = depth, seen

    # Look ahead without consuming a token so the enclosing production can choose its branch.
    # Called by next, parse_unary.
    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) \
            else (None, None)

    # Consume one token after a production has selected it, leaving the cursor at the next
    # candidate.
    # Called by scope, _js_tokens. Returns token. Updates instance state.
    def next(self):
        token = self.peek()
        self.pos += 1
        return token

    # Called by parse_primary, _python_string_lines. Returns dict.
    def parse(self) -> dict:
        # Recursive descent starts at the lowest precedence. Reject unconsumed syntax instead of
        # trusting a parsed prefix.
        node = self.parse_ternary()
        if self.pos < len(self.tokens):
            node = {"safe": False, "kind": "trailing"}
        return node

    # Parse both conditional arms recursively. Only two safe possible results justify a safe
    # classification.
    # Called by parse, _parse_args. Returns dict.
    def parse_ternary(self) -> dict:
        node = self.parse_concat()
        while self.peek() in (("punct", "==="), ("punct", "!=="),
                              ("punct", "=="), ("punct", "!="),
                              ("punct", "<"), ("punct", ">"),
                              ("punct", "<="), ("punct", ">="),
                              ("ident", "in"), ("ident", "instanceof")):
            self.next()
            self.parse_concat()
            node = {"safe": False, "kind": "comparison"}
        if self.peek() == ("punct", "?"):
            self.next()
            when_true = self.parse_ternary()
            if self.peek() == ("punct", ":"):
                self.next()
            when_false = self.parse_ternary()
            node = {"safe": bool(when_true["safe"]
                                 and when_false["safe"]),
                    "kind": "ternary"}
        return node

    # Fold concatenation and logical alternatives conservatively because either operand can
    # contribute text.
    # Called by parse_ternary. Returns dict.
    def parse_concat(self) -> dict:
        node = self.parse_unary()
        while self.peek() in (("punct", "+"), ("punct", "||"),
                              ("punct", "&&"), ("punct", "??")):
            self.next()
            right = self.parse_unary()
            node = {"safe": bool(node["safe"] and right["safe"]),
                    "kind": "concat"}
        return node

    # Bind prefix operators before combining operands and classify unsupported transformations
    # conservatively.
    # Called by parse_concat. Returns dict.
    def parse_unary(self) -> dict:
        if self.peek() in (("punct", "!"), ("punct", "~"),
                           ("punct", "-"), ("punct", "+")) \
                or self.peek() in (("ident", "typeof"),
                                   ("ident", "void"),
                                   ("ident", "delete")):
            self.next()
            self.parse_unary()
            return {"safe": False, "kind": "unary"}
        if self.peek() == ("ident", "new"):
            self.next()
            node = self.parse_postfix()
            # new RegExp(safePattern) recompiles a safe pattern.
            if node.get("callee") == "RegExp" and node.get("args"):
                return {"safe": node["args"][0]["safe"],
                        "kind": "call", "callee": "RegExp",
                        "args": node["args"]}
            return {"safe": False, "kind": "new"}
        return self.parse_postfix()

    # Attach member access and calls to a primary before considering lower-precedence combinations.
    # Called by parse_unary, _regexp_pattern_safe. Returns dict.
    def parse_postfix(self) -> dict:
        node = self.parse_primary()
        while True:
            if self.peek() in (("punct", "."), ("punct", "?.")):
                self.next()
                _kind, member = self.next()
                if member == "source" and self._source_evidence(node):
                    node = {"safe": True, "kind": "source",
                            "receiver": node}
                else:
                    node = {"safe": False, "kind": "member",
                            "name": member, "receiver": node}
            elif self.peek() == ("punct", "("):
                args = self._parse_args()
                node = self._call_node(node, args)
            elif self.peek() == ("punct", "["):
                self._skip_balanced("[", "]")
                node = {"safe": False, "kind": "index",
                        "receiver": node}
            elif self.peek()[0] == "tpl":
                self.next()  # tagged template: unrecognised
                node = {"safe": False, "kind": "tagged"}
            else:
                return node

    # Collect argument nodes until the matching delimiter so nested calls keep their own argument
    # lists.
    # Called by parse_postfix. Returns list[dict]. Updates instance state.
    def _parse_args(self) -> list[dict]:
        self.next()  # (
        args = []
        while self.peek() not in (("punct", ")"), (None, None)):
            if self.peek() == ("punct", "..."):
                self.next()
            start = self.pos
            try:
                args.append(self.parse_ternary())
            except (IndexError, RecursionError):
                self.pos = start
                args.append({"safe": False, "kind": "arg"})
            if self.peek() == ("punct", ","):
                self.next()
            elif self.peek() != ("punct", ")"):
                # Unrecognised argument shape (arrow function,
                # ternary, ...): skip to the next top-level
                # comma / closing paren, mark unsafe.
                args[-1] = {"safe": False, "kind": "arg"}
                depth = 0
                while self.peek() != (None, None):
                    token = self.peek()
                    if depth == 0 and token in (("punct", ","),
                                                ("punct", ")")):
                        break
                    if token in (("punct", "("), ("punct", "["),
                                 ("punct", "{")):
                        depth += 1
                    elif token in (("punct", ")"), ("punct", "]"),
                                   ("punct", "}")):
                        depth -= 1
                    self.next()
                if self.peek() == ("punct", ","):
                    self.next()
        if self.peek() == ("punct", ")"):
            self.next()
        return args

    # Called by parse_postfix. Inputs: callee, args. Returns dict.
    def _call_node(self, callee: dict, args: list[dict]) -> dict:
        safe = False
        name = callee.get("name") if callee["kind"] == "member" \
            else callee.get("name") if callee["kind"] == "ident" \
            else None
        receiver = callee.get("receiver") or {}
        if name in _REGEXP_ESCAPE_FUNCS and (
                callee["kind"] == "ident"
                or receiver.get("name") in ("RegExp", "_")
                or name != "escape"):
            safe = True  # escapeRegExp(x) / RegExp.escape(x)
        elif name == "replace" and callee["kind"] == "member":
            # Escaping replace: metacharacters neutralised by
            # prefixing each match with a backslash ('\\$&' in
            # source), pattern a regex literal or a named
            # special-char pattern. Or a replace on an already
            # safe base with fixed arguments only.
            escaping = len(args) >= 2 \
                and args[1]["kind"] == "str" \
                and args[1].get("value") == "\\\\$&" \
                and args[0]["kind"] in ("regex", "ident", "paren")
            safe = bool(escaping or (receiver.get("safe")
                                     and all(a["safe"] for a in args)))
        elif name in ("join", "concat") and callee["kind"] == "member":
            safe = bool(receiver.get("safe")
                        and all(a["safe"] for a in args))
        elif name == "toString" and callee["kind"] == "member":
            safe = bool(receiver.get("safe") and not args)
        elif name in ("String", "RegExp") \
                and callee["kind"] == "ident":
            safe = bool(args and args[0]["safe"])
        return {"safe": safe, "kind": "call", "callee": name,
                "receiver": receiver, "args": args}

    # Classify literals, names and grouped expressions at the leaves of this restricted expression
    # grammar.
    # Called by parse_postfix. Returns dict. Updates instance state.
    def parse_primary(self) -> dict:
        kind, value = self.next()
        if kind == "str":
            return {"safe": True, "kind": "str", "value": value}
        if kind == "regex":
            return {"safe": True, "kind": "regex", "value": value}
        if kind == "num":
            return {"safe": True, "kind": "num"}
        if kind == "tpl":
            safe = all(
                _RegExpArgParser(_js_tokens(part), self.lines,
                                 self.line, self.depth,
                                 self.seen).parse()["safe"]
                for part in value)
            return {"safe": safe, "kind": "tpl"}
        if kind == "ident":
            if value in ("true", "false", "null", "undefined"):
                return {"safe": True, "kind": "literal"}
            node = {"safe": False, "kind": "ident", "name": value}
            if self.peek() != ("punct", "(") \
                    and self.peek() not in (("punct", "."),
                                            ("punct", "?.")):
                node["safe"] = self._ident_safe(value)
            return node
        if (kind, value) == ("punct", "("):
            start = self.pos
            # Recursive descent starts at the lowest precedence. Reject unconsumed syntax instead
            # of trusting a parsed prefix.
            node = self.parse_ternary()
            inner = self.tokens[start:self.pos]
            if self.peek() == ("punct", ")"):
                self.next()
            return {"safe": node["safe"], "kind": "paren",
                    "inner": inner, "inner_node": node}
        if (kind, value) == ("punct", "["):
            elements = []
            while self.peek() not in (("punct", "]"), (None, None)):
                elements.append(self.parse_ternary())
                if self.peek() == ("punct", ","):
                    self.next()
                else:
                    break
            if self.peek() == ("punct", "]"):
                self.next()
            return {"safe": all(e["safe"] for e in elements),
                    "kind": "array"}
        if (kind, value) == ("punct", "{"):
            self.pos -= 1
            self._skip_balanced("{", "}")
            return {"safe": False, "kind": "object"}
        return {"safe": False, "kind": "other"}

    # Advance over nested delimiters without mistaking an inner closing token for the outer one.
    # Called by parse_postfix, parse_primary. Inputs: opening, closing. Returns None.
    def _skip_balanced(self, opening: str, closing: str) -> None:
        depth = 0
        while self.peek() != (None, None):
            token = self.next()
            if token == ("punct", opening):
                depth += 1
            elif token == ("punct", closing):
                depth -= 1
                if depth == 0:
                    return

    # Called by _ident_safe, _source_evidence. Inputs: name. Returns str | None.
    def _assignment_rhs(self, name: str) -> str | None:
        """RHS of the last plain assignment/declaration of *name*
        at or before the flagged line, or None."""
        text = "\n".join(self.lines[:self.line])
        rhs = None
        for match in re.finditer(
                rf"(?<![\w$.]){re.escape(name)}"
                rf"(?:\s*:[^=;\n]+)?\s*=(?![=>])\s*([^;\n]+)", text):
            prefix = text[text.rfind("\n", 0, match.start()) + 1:
                          match.start()].strip()
            if prefix in ("", "var", "let", "const") \
                    or prefix.endswith((";", "{", "}")) \
                    or re.search(r"\b(?:var|let|const)$", prefix):
                rhs = match.group(1)
        return rhs

    # Called by parse_primary. Inputs: name. Returns bool.
    def _ident_safe(self, name: str) -> bool:
        """Identifier defined in-file from a fixed / escaped /
        .source expression (last assignment wins)."""
        if self.depth >= 3 or name in self.seen:
            return False
        rhs = self._assignment_rhs(name)
        if rhs is None:
            return False
        parser = _RegExpArgParser(_js_tokens(rhs), self.lines,
                                  self.line, self.depth + 1,
                                  self.seen | {name})
        node = parser.parse_ternary()
        # A var-list RHS may trail into the next declaration
        # after a comma; the pattern part is what was parsed.
        return bool(node["safe"] and parser.peek()
                    in ((None, None), ("punct", ",")))

    # Called by parse_postfix. Inputs: node. Returns bool.
    def _source_evidence(self, node: dict) -> bool:
        """Receiver of .source is an existing RegExp: a regex
        literal, a RegExp(...) call, a parenthesised fallback to
        a named regexp, or an identifier guarded by an
        isRegExp/instanceof check or assigned from a regexp."""
        if node["kind"] == "regex":
            return True
        if node["kind"] == "call" and node.get("callee") == "RegExp":
            return True
        if node["kind"] == "paren":
            return any(
                kind == "regex"
                or (kind == "ident"
                    and (re.match(r"re[A-Z]", str(value))
                         or "RegExp" in str(value)))
                for kind, value in node.get("inner") or [])
        if node["kind"] == "ident":
            name = node["name"]
            if re.match(r"re[A-Z]", name) or "RegExp" in name:
                return True
            before = "\n".join(
                self.lines[max(0, self.line - 21):self.line])
            if re.search(rf"\b\w*[Rr]eg[Ee]xp\w*\s*\(\s*"
                         rf"{re.escape(name)}\s*\)", before) \
                    or re.search(rf"\b{re.escape(name)}\s+"
                                 rf"instanceof\s+RegExp\b", before):
                return True
            rhs = self._assignment_rhs(name)
            return bool(rhs and (
                "RegExp(" in rhs or ".source" in rhs
                or re.search(r"\|\|\s*re[A-Z]", rhs)
                or re.search(r"(?<![\w$])/(?:\\.|[^/\\\n])+/",
                             rhs)))
        return False


# Called by _semgrep_mechanism. Inputs: lines, line. Returns bool.
def _regexp_pattern_safe(lines: list[str], line: int) -> bool:
    """True when every RegExp(...) call on the flagged line (or
    started just above it, same statement) has a proven-safe
    pattern argument (see _RegExpArgParser)."""
    if not (1 <= line <= len(lines)):
        return False
    start = max(0, line - 3)
    text = "\n".join(lines[start:line + 15])
    flagged_offset = sum(len(text_line) + 1
                         for text_line in lines[start:line - 1])
    calls = [m for m in re.finditer(r"(?<![\w$.])RegExp\s*\(", text)
             if flagged_offset <= m.start()
             < flagged_offset + len(lines[line - 1]) + 1]
    if not calls:
        # Call started above the flagged line: same statement
        # only (no ';' between the call and the flagged line).
        above = [m for m in
                 re.finditer(r"(?<![\w$.])RegExp\s*\(", text)
                 if m.start() < flagged_offset
                 and ";" not in text[m.end():flagged_offset]]
        calls = above[-1:]
    if not calls:
        return False
    for match in calls:
        parser = _RegExpArgParser(_js_tokens(text[match.start():]),
                                  lines, line)
        node = parser.parse_postfix()
        args = node.get("args") or []
        if not args or not args[0]["safe"]:
            return False
    return True



# Called by _semgrep_mechanism. Inputs: lines, start_line, open_col. Returns str | None.
def _parenthesised_expr(lines: list[str], start_line: int,
                        open_col: int) -> str | None:
    """Text of the parenthesised expression whose ``(`` sits at
    (start_line, open_col), by paren balance across lines.

    String/comment contents are blanked first so a paren inside
    a literal cannot unbalance the scan. Returns None when the
    expression never closes within a generous bound — the
    caller then keeps the finding (unprovable, never dropped).
    """
    depth = 0
    parts: list[str] = []
    for index in range(start_line - 1,
                       min(len(lines), start_line + 200)):
        text = lines[index]
        if index == start_line - 1:
            text = text[open_col:]
        text = re.sub(
            r"\"\"\"(?:.|\n)*?\"\"\"|'''(?:.|\n)*?'''"
            r"|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'"
            r"|#[^\n]*",
            '""', text)
        for pos, char in enumerate(text):
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    parts.append(text[:pos + 1])
                    return "\n".join(parts)
        parts.append(text)
    return None


def _static_sql_parts(node, scope, before, seen=frozenset()):
    """Recognize literal SQL fragments and narrow list-building idioms.

    Follow a single local assignment. Reject unknown writes, aliases, and
    arbitrary calls on lists, even when the final execute also binds values.
    """
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(_static_sql_parts(v, scope, before, seen) for v in node.elts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return all(_static_sql_parts(v, scope, before, seen)
                   for v in (node.left, node.right))
    if isinstance(node, (ast.ListComp, ast.GeneratorExp)):
        if len(node.generators) != 1:
            return False
        gen = node.generators[0]
        if isinstance(node.elt, ast.Constant):
            return isinstance(node.elt.value, str)
        return (isinstance(node.elt, ast.Name) and isinstance(gen.target, ast.Name)
                and node.elt.id == gen.target.id
                and _static_sql_parts(gen.iter, scope, before, seen))
    if isinstance(node, ast.Call):
        return (isinstance(node.func, ast.Attribute) and node.func.attr == "join"
                and isinstance(node.func.value, ast.Constant)
                and node.func.value.value in (",", ", ", " AND ", " OR ")
                and len(node.args) == 1 and not node.keywords
                and _static_sql_parts(node.args[0], scope, before, seen))
    if not isinstance(node, ast.Name) or node.id in seen or len(seen) >= 6:
        return False
    seen = seen | {node.id}
    # Consider only this binding's history before it is consumed.
    parents = {child: parent for parent in ast.walk(scope)
               for child in ast.iter_child_nodes(parent)}
    sources = []
    for ref, parent in parents.items():
        if not isinstance(ref, ast.Name) or ref.id != node.id or ref.lineno >= before:
            continue
        if isinstance(parent, ast.Assign) and parent.targets == [ref]:
            sources.append(parent.value)
        elif isinstance(parent, ast.Attribute) and parent.attr == "append":
            call = parents.get(parent)
            if not (isinstance(call, ast.Call) and len(call.args) == 1
                    and _static_sql_parts(call.args[0], scope, call.lineno, seen)):
                return False
        elif not (isinstance(parent, ast.Call) and isinstance(parent.func, ast.Name)
                  and parent.func.id == "set" and parent.args == [ref]):
            return False
    return len(sources) == 1 and _static_sql_parts(sources[0], scope, sources[0].lineno, seen)


def _sql_interpolation_cap(lines: list[str], line: int) -> tuple[bool, str | None, str]:
    """Review a flagged execute call without trusting unrelated placeholders.

    Only a numeric busy timeout is dismissed. Parameterized SELECTs with
    a computed projection or predicate still warrant manual inspection.
    """
    keep = (False, None, "")
    try:
        tree = ast.parse("\n".join(lines))
    except (SyntaxError, ValueError, RecursionError):
        return keep
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Attribute) and node.func.attr == "execute"
             and node.args and node.lineno <= line <= node.args[0].end_lineno]
    if len(calls) != 1 or not isinstance(calls[0].args[0], ast.JoinedStr):
        return keep
    query, *params = calls[0].args
    fields = [v for v in query.values if isinstance(v, ast.FormattedValue)]
    if len(fields) != 1 or fields[0].format_spec or fields[0].conversion != -1:
        return keep
    expr = fields[0].value
    shape = "".join(v.value if isinstance(v, ast.Constant) else "{}"
                    for v in query.values)
    shape = " ".join(shape.upper().split())
    if (shape == "PRAGMA BUSY_TIMEOUT = {}" and isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name) and expr.func.id == "int"
            and len(expr.args) == 1 and not expr.keywords):
        return True, None, ""
    if not params:
        return keep
    structural = ((shape.startswith("SELECT {} FROM ") and "?" in shape)
                  or (shape.startswith("SELECT ") and shape.endswith(" WHERE {}")))
    if structural:
        scopes = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                  and n.lineno <= line <= n.end_lineno]
        scope = max(scopes, key=lambda n: n.lineno, default=tree)
        if _static_sql_parts(expr, scope, calls[0].lineno):
            return False, "Medium", "static SQL fragments with bound parameters"
    return keep


# Called by _parse_semgrep. Inputs: check_id, rel_path, line, root. Returns tuple[bool, str | None,
# str].
def _semgrep_mechanism(check_id: str, rel_path: str, line: int,
                       root: Path) -> tuple[bool, str | None, str]:
    """(drop, cap, cap_reason) for one Semgrep finding."""
    cid = (check_id or "").lower()
    tail = cid.rsplit(".", 1)[-1]
    lines = _file_lines(root, rel_path)
    flagged = lines[line - 1] if 1 <= line <= len(lines) else ""
    near = "\n".join(lines[max(0, line - 6):line + 15])
    wide = "\n".join(lines[max(0, line - 21):line + 20])

    # Developer suppression on the flagged line is honoured
    # (gosec #nosec, semgrep nosemgrep, ruff/flake8 noqa).
    if re.search(r"#\s*(nosec|nosemgrep|noqa)\b|semgrep:\s*ignore",
                 flagged):
        return True, None, ""
    # Interpreter compatibility is a portability advisory. The scanner's own
    # interpreter version does not tell us which versions the target supports.
    if re.search(r"(?:^|\.)python\.lang\.compatibility\.python\d+\.", cid):
        return False, "Low", "Python version compatibility"
    if tail in {"sqlalchemy-execute-raw-query", "formatted-sql-query"}:
        return _sql_interpolation_cap(lines, line)
    # math/rand import finding whose use sites carry #nosec: the
    # developer already audited the randomness as non-security.
    if "math" in cid and "random" in cid:
        if any("#nosec" in text for text in lines):
            return True, None, ""
        return False, None, ""  # use-context unknowable: keep, document

    # Dependency-cooldown / minimum-release-age: supply-chain
    # hardening suggestion, not a defect in the code (round 2:
    # dependabot x4, uv x1, npm x1 at Medium). When the cooldown
    # is already configured in the same file (uv exclude-newer,
    # dependabot cooldown:) the mechanism is absent: drop
    # (round 3: exclude-newer = "7 days" sat three lines below
    # the flagged [tool.uv] header and the rule missed it).
    if "cooldown" in cid or "minimum-release-age" in cid \
            or "min-release-age" in cid:
        text = "\n".join(lines)
        if re.search(r"(?m)^\s*exclude[-_]newer\s*=", text) \
                or re.search(r"(?m)^\s*cooldown\s*:", text) \
                or re.search(r"minimum[-_]release[-_]age\s*[:=]", text):
            return True, None, ""
        return False, "Low", "hardening suggestion"

    # --- missing SRI integrity: external resources only -------------
    if "missing-integrity" in cid:
        # Subresource Integrity applies to externally hosted
        # <script src>/<link href> only. An inline <script> (no
        # src) or a same-origin relative resource has nothing to
        # pin a hash against — flagging it is false (round-2
        # re-verification: inline script after a local
        # <script src="/app.min.js">). The tag may span lines, so
        # read through its closing ">". Unreadable/untagged line:
        # fail open and keep the finding.
        if re.search(r"<\s*(?:script|link)\b", flagged, re.IGNORECASE):
            tag_zone = "\n".join(lines[line - 1:line + 4])
            tag = re.search(r"<\s*(?:script|link)\b[^>]*>", tag_zone,
                            re.IGNORECASE)
            if tag:
                attr = re.search(
                    r"\b(?:src|href)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'"
                    r"|([^\s>]+))", tag.group(0), re.IGNORECASE)
                url = next((g for g in attr.groups() if g), "") \
                    if attr else ""
                if not re.match(r"(?:https?:)?//", url.strip(),
                                re.IGNORECASE):
                    return True, None, ""  # inline or same-origin
        return False, None, ""

    # --- cookies ---------------------------------------------------
    if "cookie" in cid:
        # No Domain = host-only cookie; no Expires/Max-Age =
        # browser-session cookie. Both absences are the safer
        # default in every framework, not a weakness.
        if tail.endswith(("no-domain", "no-expires")):
            return True, None, ""
        # express-session / cookie-session set httpOnly:true and
        # path:'/' by default; absence from the config object is
        # not absence in effect. An explicit unsafe override in
        # the config keeps the finding.
        if "express-cookie" in cid and tail.endswith("no-httponly"):
            if not re.search(r"httpOnly\s*:\s*false", near):
                return True, None, ""
        if "express-cookie" in cid and tail.endswith("no-path"):
            if not re.search(r"path\s*:\s*(['\"])\1", near):
                return True, None, ""
        # cookie-session sets Secure automatically on HTTPS;
        # express-session does not, so only the former drops.
        if tail.endswith("no-secure") and re.search(
                r"\bcookieSession\s*\(", flagged):
            return True, None, ""
        # Request cookie (AddCookie): Secure/HttpOnly are
        # Set-Cookie response attributes, meaningless here.
        following = "\n".join(lines[line - 1:line + 2]) if line else ""
        if "AddCookie" in following:
            return True, None, ""
        # Flags assigned after construction (from config or
        # literally) within the same function body region.
        body = "\n".join(lines[line - 1:line + 40]) if line else ""
        flag = None
        if "httponly" in cid:
            flag = "HttpOnly"
        elif "secure" in cid:
            flag = "Secure"
        if flag and (
                re.search(rf"\.{flag}\s*=\s*(?!false\b|0\b)\S", body)
                or re.search(rf"\b{flag}\s*:\s*true\b", body)
                or re.search(rf"\b{flag.lower()}\s*:\s*(?!false\b)"
                             rf"[\w.]+\s*[,}}]", body)):
            return True, None, ""
        return False, None, ""

    # --- direct response write (XSS audit) -------------------------
    if "direct-response-write" in cid:
        if re.search(r"\b(escapeHtml|escapeHTML|escape_html|"
                     r"sanitizeHtml|sanitize_html)\s*\(", flagged) \
                or "DOMPurify.sanitize" in flagged:
            return True, None, ""  # payload already escaped
        if re.search(r"\.json\s*\(", flagged) \
                or re.search(r"\.(send|write|end)\s*\(\s*\{", flagged):
            return True, None, ""  # JSON/object payload, not HTML
        return False, None, ""

    # --- path traversal ---------------------------------------------
    if "traversal" in cid:
        # Developer-run build script (build-*.js and friends):
        # the output path comes from process.argv — the developer
        # naming where their own build writes is not an attacker
        # boundary (round 3: 6 Medium on build CLI scripts). A
        # request-derived path in the same shape still fires.
        basename = Path(rel_path).name.lower()
        if re.match(r"build[-_.]", basename) \
                and "process.argv" in "\n".join(lines) \
                and not re.search(r"\b(?:req|request)\s*\.\s*"
                                  r"(?:query|params|body|headers)\b",
                                  near):
            return True, None, ""
        window = "\n".join(lines[max(0, line - 3):line + 2])
        if not re.search(r"\bpath\s*\.\s*(join|resolve)\s*\("
                         r"|\b(join|resolve)\s*\(", window):
            # Rule claims a path join/resolve; the flagged code
            # calls neither (e.g. a developer-configured socket
            # path through a project helper).
            return True, None, ""
        # Literal filename joined onto a base: nothing to traverse.
        join_args = re.search(
            r"\b(?:path\s*\.\s*)?(?:join|resolve)\s*\(([^()]*)\)",
            flagged)
        if join_args:
            args = [a.strip() for a in join_args.group(1).split(",")]
            if len(args) >= 2 and all(
                    re.fullmatch(r"(['\"`]).*\1", a) for a in args[1:]):
                return True, None, ""
        # Name taken from a directory listing: entries of readdir
        # cannot contain a path separator.
        text = "\n".join(lines)
        join_vars = [a.strip() for a in join_args.group(1).split(",")
                     if re.fullmatch(r"[A-Za-z_$][\w$]*", a.strip())] \
            if join_args else []
        for var in join_vars:
            if re.search(rf"\bfor\s*\(\s*(?:const|let|var)\s+{var}\s+of\s+"
                         rf"[^)]*readdir", text) \
                    or re.search(rf"readdir\w*\s*\([^)]*\)\s*"
                                 rf"\.(?:forEach|map|filter)\s*\(\s*"
                                 rf"(?:async\s*)?\(?\s*{var}\b", text):
                return True, None, ""
            # Indexed out of a readdir result:
            # const files = fs.readdirSync(root); const file = files[i];
            indexed = re.search(
                rf"\b(?:const|let|var)\s+{var}\s*=\s*"
                rf"([A-Za-z_$][\w$]*)\s*\[", text)
            if indexed and re.search(
                    rf"\b(?:const|let|var)\s+{indexed.group(1)}\s*=\s*"
                    rf"[^;]*readdir", text):
                return True, None, ""
        # Guarded resolution: the variable this join/resolve is
        # assigned to is checked with startsWith against the
        # allowed root shortly after (the guard must name THIS
        # result, not merely exist somewhere in the file).
        assigned = re.search(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=", flagged)
        if assigned:
            guard_zone = "\n".join(lines[line:line + 15])
            if re.search(rf"\b{assigned.group(1)}\.startsWith\s*\(",
                         guard_zone):
                return True, None, ""
        return False, None, ""

    # --- TLS bypass only inside an assertion ------------------------
    if "bypass-tls" in cid or "rejectUnauthorized" in flagged \
            or "InsecureSkipVerify" in flagged:
        # Assertion-only: the flagged construct IS the assertion
        # (expect/assert on the flagged line, token inside its
        # expected object), or the token line directly under an
        # assertion start. A real agent/client construction with
        # an assertion later in the test is NOT assertion-only.
        assertion = re.compile(
            r"\b(expect|assert|should)\b[^\n]*"
            r"(\.to\.|\.deep\.|equal)", re.IGNORECASE)
        zone = "\n".join(lines[line - 1:line + 10]) if line else ""
        if assertion.search(flagged) and re.search(
                r"rejectUnauthorized|InsecureSkipVerify", zone):
            return True, None, ""
        previous = lines[line - 2] if line >= 2 else ""
        if re.search(r"rejectUnauthorized|InsecureSkipVerify",
                     flagged) and assertion.search(previous):
            return True, None, ""
        return False, None, ""

    # --- http.Agent is a client agent, not a server ------------------
    if "using-http-server" in cid:
        if re.search(r"\bAgent\s*\(", flagged) \
                and "createServer" not in flagged:
            return True, None, ""
        # http.request / http.get are CLIENT calls, not a server
        # (round 3: test client requests to an ephemeral localhost
        # server flagged as insecure server transport).
        if re.search(r"\bhttps?\s*\.\s*(?:request|get)\s*\(", flagged) \
                and "createServer" not in flagged:
            return True, None, ""
        return False, None, ""

    # --- format string ----------------------------------------------
    if "formatstring" in cid or "format-string" in cid:
        call = re.search(r"\bconsole\.\w+\s*\(\s*(['\"`])", flagged)
        if call and "${" not in flagged:
            literal = flagged[call.end():]
            if not re.search(r"%[sdifjoO%]", literal):
                # First argument is a literal with no format
                # specifiers; user data rides as separate args.
                return True, None, ""
        # First argument is an object/member/array, not a format
        # string: console.log(headers, body) has no format-
        # specifier mechanism (round 3). A bare identifier that
        # could hold a user format string still fires.
        first_arg = re.search(
            r"\bconsole\.\w+\s*\(\s*(?:[A-Za-z_$][\w$]*"
            r"(?:\s*\.\s*[A-Za-z_$][\w$]*)+|\{[^}]*\}|\[[^\]]*\])\s*,",
            flagged)
        if first_arg:
            return True, None, ""
        named = re.search(
            r"\bconsole\.\w+\s*\(\s*(headers|body|data|obj|object"
            r"|result|response|req|res|error|err)\s*,", flagged)
        if named:
            return True, None, ""
        return False, None, ""

    # --- prototype pollution: read-only traversal --------------------
    if "prototype-pollution" in cid:
        zone = "\n".join(lines[line - 1:line + 5]) if line else ""
        if not re.search(r"\]\s*=[^=]|Object\.assign\s*\(", zone):
            return True, None, ""  # reads only; nothing is polluted
        return False, None, ""

    # --- dangerous globals -------------------------------------------
    if "dangerous-globals" in cid:
        if re.search(r"\bsetattr\s*\([^,]+,\s*(['\"])[^'\"]*\1\s*,"
                     r"\s*(['\"])[^'\"]*\2\s*\)", flagged):
            return True, None, ""  # known attribute, known value
        if "globals(" not in flagged:
            return False, "Low", "audit pattern, no globals() call"
        return False, None, ""

    # --- weak hash in a non-security role ----------------------------
    if "insecure-hash" in cid or "sha1" in cid or "md5" in cid:
        if re.search(r"\b(hmac|nonce|cnonce|checksum|etag|"
                     r"fingerprint)\b", wide, re.IGNORECASE):
            # HMAC digest method / Digest-auth nonce / checksum:
            # collision resistance is not the property in use.
            return False, "Low", "non-security hash role"
        return False, None, ""

    # --- eval/exec of a developer-named file --------------------------
    if "eval-detected" in cid or "exec-detected" in cid:
        if ".read()" in flagged or "open(" in flagged \
                or re.search(r"PYTHONSTARTUP|startup", near,
                             re.IGNORECASE):
            return False, "Low", "developer-named file execution"
        # Evaluating the project's own generated code: the eval
        # argument was compiled from a generated script just
        # above (compile(...) assignment), not external input
        # (round 3: generated __init__ bytecode at Medium).
        named = re.search(r"\b(?:eval|exec)\s*\(\s*([A-Za-z_]\w*)",
                          flagged)
        if named:
            before = "\n".join(lines[max(0, line - 11):line - 1])
            if re.search(rf"\b{named.group(1)}\s*=\s*compile\s*\(",
                         before) \
                    or re.search(r"\bcompile\s*\(", before) \
                    and re.search(r"(?i)bytecode|generated|script",
                                  named.group(1)):
                return False, "Low", "own generated code execution"
        return False, None, ""

    # --- explicit unescape in deserialisation -------------------------
    if "unescape" in cid or "markup" in cid:
        if re.search(r"to_python|from_json|deserialize|loads\s*\(",
                     near):
            return False, "Low", "deserialisation of own markup"
        return False, None, ""

    # --- bidi characters: escaped form in data ------------------------
    if "bidirectional" in cid or "bidi" in cid:
        if flagged and not any(ch in flagged for ch in _BIDI_CHARS) \
                and re.search(r"\\u202[0-9a-fA-F]|\\u206[6-9]",
                              flagged):
            return True, None, ""  # visible escape, not a raw char
        if Path(rel_path).suffix.lower() in (".json", ".csv", ".tsv",
                                              ".txt"):
            # Bidi characters as DATA values (test vectors) are
            # not trojan-source comment deception.
            return True, None, ""
        return False, None, ""

    # --- round 3 mechanism checks ----------------------------------
    # Same discipline as above: drop only the proven-safe shape,
    # cap where the mechanism is plausible but overstated, keep
    # full severity for the true production shape.

    # Rails mass-assignment: attr_accessible applies to
    # ActiveRecord models only. A Struct / BodyProxy / Response /
    # Request subclass has no mass assignment to protect
    # (round 3: 6 Critical/Low on non-model classes).
    if "attr-accessible" in cid:
        text = "\n".join(lines)
        if not re.search(
                r"class\s+\w+\s*<\s*(?:ActiveRecord::Base"
                r"|ApplicationRecord)\b", text):
            return True, None, ""
        return False, None, ""

    # Missing CSRF protection in a test/example app, or where
    # every route in the file is a safe method (GET/HEAD): there
    # is no state-changing action to protect (round 3: standalone
    # integration-test script at Critical).
    if "csrf" in cid:
        if _file_context(root, rel_path) is not None:
            return True, None, ""
        text = "\n".join(lines)
        if re.search(r"\b(?:get|head)\s+['\"]", text) and not re.search(
                r"\b(?:post|put|patch|delete)\s+['\"]", text):
            return False, "Low", "only safe-method routes in file"
        return False, None, ""

    # Manual template creation from a static source: a literal,
    # a heredoc constant, or a CONSTANT defined from one in the
    # same file. User data interpolated INTO the template at
    # render time is normal templating (escaped by the engine);
    # SSTI needs user data as the template SOURCE.
    if "manual-template-creation" in cid:
        call = re.search(r"\bERB\.new\(\s*([^)]*)\)", flagged)
        if call:
            arg = call.group(1).strip()
            if arg.startswith(("<<", "'", '"')) and "#{" not in arg:
                return True, None, ""
            if re.fullmatch(r"[A-Z][A-Z0-9_]*", arg):
                text = "\n".join(lines)
                if re.search(rf"(?m)^\s*{arg}\s*=\s*"
                             rf"(?:ERB\.new\(\s*)?(?:<<|['\"])",
                             text):
                    return True, None, ""
                return False, "Low", "template constant, source unseen"
        return False, None, ""

    # filepath.Clean misuse needs a file sink: path.Clean (URL
    # routing normalisation) is not filepath cleaning, and a
    # cleaned path that is never opened/read cannot traverse
    # (round 3: Critical on routing-path Clean).
    if "filepath-clean" in cid or "clean-misuse" in cid:
        if re.search(r"\bpath\.Clean\s*\(", flagged) \
                and "filepath.Clean" not in flagged:
            return True, None, ""
        text = "\n".join(lines)
        if not re.search(
                r"\b(?:os\.(?:Open|Create|ReadFile|Stat|OpenFile)"
                r"|ioutil\.ReadFile|http\.ServeFile|os\.ReadFile)\s*\(",
                text):
            return True, None, ""  # no file sink in the file
        return False, None, ""

    # Open redirect: the target is the request's own path plus a
    # fixed suffix, a static literal, or a variable explicitly
    # normalised to a single leading slash (backslashes folded,
    # extra slashes trimmed) before the redirect.
    if "open-redirect" in cid:
        if re.search(r"\.(?:RequestURI|URL\.Path)\b", flagged) \
                or re.search(r"Redirect\w*\([^,]+,\s*[^,]+,\s*['\"]/",
                             flagged):
            return True, None, ""
        target = re.search(r"Redirect\w*\(([^)]*)\)", flagged)
        if target:
            args = [a.strip() for a in target.group(1).split(",")]
            var = args[2] if len(args) >= 3 else ""
            if re.fullmatch(r"[A-Za-z_]\w*", var or ""):
                before = "\n".join(lines[max(0, line - 16):line - 1])
                normalised = (
                    re.search(rf"Trim(?:Left)?\(\s*{var}\s*,\s*\"/\"\)",
                              before)
                    or re.search(rf"\"/\"\s*\+\s*strings\.Trim"
                                 rf"(?:Left)?\(\s*{var}\b", before)
                    or (re.search(rf"ReplaceAll\(\s*{var}\s*,",
                                  before)
                        and re.search(rf"HasPrefix\(\s*{var}\s*,\s*\"//\"\)"
                                      rf"|TrimPrefix\(\s*{var}\s*,"
                                      rf"|Trim(?:Left)?\(\s*{var}\b",
                                      before)))
                if normalised:
                    return True, None, ""
        return False, None, ""

    # Direct response write (Go XSS audit pair): a nil, static,
    # or purely numeric payload reflects no user data. A payload
    # identifier defined from a static literal in the same file
    # is the same shape (the documented static-identifier class,
    # shrunk). Reflected request data keeps full severity.
    if "no-direct-write" in cid or "no-printf-in-responsewriter" in cid:
        if re.search(r"\.Write\(\s*nil\s*\)", flagged):
            return True, None, ""
        printf = re.search(
            r"Sprintf\(\s*\"((?:[^\"\\]|\\.)*)\"\s*(,|\))", flagged)
        if printf:
            fmt, sep = printf.group(1), printf.group(2)
            if sep == ")":
                return True, None, ""  # static format, no arguments
            verbs = re.findall(r"%[#0\- +]*\d*(?:\.\d+)?([a-zA-Z%])", fmt)
            if verbs and all(v in "dfgxeEob t%".replace(" ", "")
                             for v in verbs):
                return True, None, ""  # numeric/bool verbs only
            if verbs and all(v == "v" for v in verbs):
                args_text = flagged[printf.end():]
                names = re.findall(r"[A-Za-z_]\w*", args_text)
                if names and all(re.search(
                        r"(?i)time|duration|count|counter|len|size|num",
                        name) for name in names):
                    return True, None, ""  # numeric %v payload
        static_write = re.search(
            r"\.Write\(\s*(?:\[\]byte\(\s*)?\"(?:[^\"\\]|\\.)*\"\s*\)?\s*\)",
            flagged)
        if static_write:
            return True, None, ""
        ident = re.search(
            r"\.Write\(\s*(?:\[\]byte\(\s*)?([A-Za-z_]\w*)\s*\)?\s*\)",
            flagged)
        if ident:
            text = "\n".join(lines)
            if re.search(rf"\b(?:const|var)\s+{ident.group(1)}\b"
                         rf"[^=\n]*=\s*(?:\[\]byte\(\s*)?\"", text):
                return True, None, ""  # static-literal payload
        return False, None, ""

    # Raw HTML concatenation needs an HTML sink: assigning to
    # location.href / location.assign is navigation, not HTML
    # insertion (round 3: perf/test UI navigation at Medium).
    if "raw-html-concat" in cid:
        # The assignment may sit on the line above a multi-line
        # concatenation; look at a tight window around the flag.
        window = "\n".join(lines[max(0, line - 4):line])
        if re.search(r"\blocation\s*(?:\.\s*href\s*=|\.\s*assign\s*\("
                     r"|\.\s*replace\s*\()", window) \
                and not re.search(
                    r"innerHTML|outerHTML|document\.write"
                    r"|insertAdjacentHTML", window):
            return True, None, ""
        return False, None, ""

    # Non-literal RegExp whose pattern cannot carry attacker
    # metacharacters (phase 2d, _regexp_pattern_safe): escaped
    # first (replace(specialChars, '\\$&'), escapeRegExp(...),
    # RegExp.escape(...)), recompiled solely from an existing
    # RegExp's .source, or a fixed internal string. A raw
    # external string in the pattern keeps full severity.
    if "non-literal-regexp" in cid or "detect-non-literal-regexp" in cid:
        if _regexp_pattern_safe(lines, line):
            return True, None, ""
        return False, None, ""

    # Direct Jinja2 use with autoescaping on is the library
    # wrapper doing its job; audit note only. autoescape=False
    # or absent keeps full severity.
    if "direct-use-of-jinja2" in cid:
        # The flagged Environment(...) call itself (it may wrap
        # over the next few lines), not another call nearby.
        call_zone = "\n".join(lines[line - 1:line + 3]) if line else ""
        if re.search(r"autoescape\s*=\s*(?!False\b)\S", call_zone):
            return False, "Low", "jinja2 with autoescape enabled"
        return False, None, ""

    # Non-literal import guarded by a whitelist membership test
    # on the same variable immediately before the import.
    if "non-literal-import" in cid:
        var = None
        named = re.search(r"\{\s*([A-Za-z_]\w*)\s*\}", flagged) \
            or re.search(r"import_module\(\s*([A-Za-z_]\w*)\s*[,)]",
                         flagged)
        if named:
            var = named.group(1)
        if var:
            before = "\n".join(lines[max(0, line - 16):line - 1])
            if re.search(rf"\bif\s+{var}\s+(?:not\s+)?in\s+\S", before):
                return True, None, ""
        return False, None, ""

    # MemoryMarshal.CreateSpan with the count bounds-checked
    # immediately above (throw/return on out-of-range).
    if "memory-marshal-create-span" in cid or "create-span" in cid:
        named = re.search(r"CreateSpan\(\s*ref\s+[^,]+,\s*"
                          r"([A-Za-z_]\w*)", flagged)
        if named:
            var = named.group(1)
            # Validation in the SAME method: walk up to the
            # method signature / closing brace, no further — a
            # check in a neighbouring method proves nothing here.
            before_lines = []
            for text in reversed(lines[max(0, line - 21):line - 1]):
                if re.match(r"\s*(?:public|private|protected|internal)"
                            r"\b[^;]*\([^)]*\)\s*\{?\s*$", text) \
                        or re.match(r"\}\s*$", text):
                    break
                before_lines.append(text)
            before = "\n".join(before_lines)
            if re.search(rf"\b{var}\b\s*(?:<|>|<=|>=|is\b)", before) \
                    and re.search(r"(?i)\bthrow\b|\bthrow\w*\s*\("
                                  r"|\breturn\b|ArgumentOutOfRange",
                                  before):
                return True, None, ""
        return False, None, ""

    # Unsafe reflection where the class name is a fixed suffix
    # appended to an already-loaded class's package/name: no
    # attacker-chosen class can be named.
    if "unsafe-reflection" in cid:
        if re.search(r"\+\s*\"\.[\w.]+\"", flagged) \
                or re.search(r"getPackage\w*\(\)[^)]*\+\s*\"", flagged):
            return True, None, ""
        named = re.search(r"Class\.forName\(\s*([A-Za-z_]\w*)", flagged)
        if named:
            before = "\n".join(lines[max(0, line - 21):line - 1])
            if re.search(rf"\b{named.group(1)}\s*=[^;\n]*"
                         rf"(?:getPackage|getName|packageName)"
                         rf"[^;\n]*\+\s*\"\.[\w.]+\"", before):
                return True, None, ""
        return False, None, ""

    # Unsafe Path.Combine in test/fixture/example code: test
    # helpers combine a cases directory with literal fixture
    # names; there is no attacker boundary. Production keeps
    # full severity.
    if "unsafe-path-combine" in cid:
        if _file_context(root, rel_path) is not None:
            return True, None, ""
        return False, None, ""

    # --- round 4 mechanism checks ----------------------------------
    # Logger credential disclosure matched the WORD token, not a
    # logged secret (round 4): a log line saying the token is
    # redacted (with ``del token`` just above), and an LLM
    # token COUNT formatted ``tokens=%d``. Drop only when the
    # mechanism is proven absent: redaction/deletion wording or
    # a numeric count format, AND no credential-named value is
    # actually passed to the logger (bare/attribute argument or
    # f-string interpolation). Logging the credential itself
    # keeps full severity however the message is worded.
    if "credential" in cid and (
            "logger" in cid or "logging" in cid
            or "disclosure" in cid or "leak" in cid):
        zone = "\n".join(lines[line - 1:line + 7]) if line else ""
        before = "\n".join(lines[max(0, line - 4):line - 1])
        credential = (r"(?:access_token|refresh_token|auth_token"
                      r"|api_key|apikey|private_key|password"
                      r"|passwd|secret|credentials?|token)")
        interpolated = any(
            re.search(rf"\b{credential}\b", expr)
            for expr in re.findall(r"\{([^{}]*)\}", zone))
        code_only = re.sub(
            r"\"\"\"(?:.|\n)*?\"\"\"|'''(?:.|\n)*?'''"
            r"|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'",
            '""', zone)
        passed = re.search(rf"\b{credential}\b", code_only)
        redacted = re.search(
            r"(?i)\bredact(?:ed|ion|s)?\b|\bmasked\b"
            r"|\bnot logged\b|\bnever log\b", zone + "\n" + before)
        deleted = re.search(rf"(?m)^\s*del\s+{credential}\b", before)
        numeric_count = re.search(
            r"\btokens?\s*[:=]\s*%[-+0-9.]*[dif]\b", zone) or (
            re.search(r"\btokens?\b", zone)
            and re.search(r"\btokens?_(?:used|count|total)\b",
                          code_only))
        if (redacted or deleted or numeric_count) \
                and not passed and not interpolated:
            return True, None, ""
        return False, None, ""

    # len(QUERY.all()) -> QUERY.count() advice does not apply to
    # INSERT/UPDATE/DELETE ... RETURNING: there is no query
    # object to count with, and the returned ids are the point
    # (round 4: counting rows actually inserted). A plain
    # SELECT .all() keeps the finding. Round 4b: scan the FULL
    # parenthesised len(...) expression by paren balance, not a
    # fixed line window — a multi-line
    # len(db.execute(insert(...).on_conflict_do_nothing()
    # .returning(id)).scalars().all()) spans more lines than
    # any fixed window, and a .returning( in a NEIGHBOURING
    # statement must not silence a plain len(query.all()).
    if "len-all-count" in cid or (
            "len" in cid and "count" in cid
            and "sqlalchemy" in cid):
        if line and lines:
            # Candidate len( on the flagged line or just above
            # it (the flag may sit inside the expression).
            for start_line in range(max(1, line - 2), line + 1):
                text = lines[start_line - 1]
                for match in re.finditer(r"\blen\s*\(", text):
                    expr = _parenthesised_expr(
                        lines, start_line, match.end() - 1)
                    if expr is not None \
                            and ".returning(" in expr:
                        return True, None, ""
        return False, None, ""

    return False, None, ""


# Translate semgrep report fields into project-relative findings for the common review queue.
# Inputs: data, root. Returns list[Finding].
def _parse_semgrep(data: dict, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for item in data.get("results") or []:
        extra = item.get("extra") or {}
        severity = map_severity(extra.get("severity"))
        check_id = item.get("check_id") or "semgrep"
        rel_path = _rel(item.get("path"), root)
        line = int((item.get("start") or {}).get("line") or 0)
        if not _semgrep_language_applies(check_id, rel_path):
            continue  # language rule on another language's file/data
        message = extra.get("message") or check_id
        # Secret rules go through the shared secret handling
        # (sample values, context cap, cross-tool canonicalisation).
        if _secret_kind(check_id) is not None or "secrets" in check_id.lower():
            finding = _secret_finding(
                "semgrep", check_id, severity, rel_path, line,
                f"Possible secret ({check_id}): {message}", root)
            if finding is not None:
                findings.append(finding)
            continue
        drop, mech_cap, mech_reason = _semgrep_mechanism(
            check_id, rel_path, line, root)
        if drop:
            continue  # proven-safe shape (see _semgrep_mechanism)
        context = _file_context(root, rel_path)
        cap = "Low" if context else None
        label = _context_label(context, "Low", severity) if context else ""
        if mech_cap is not None and (cap is None or _SEVERITY_RANK[mech_cap]
                                     < _SEVERITY_RANK[cap]):
            cap = mech_cap
            if not label:
                label = _cap_label(mech_reason, mech_cap, severity)
        if cap is None and ("insecure" in check_id.lower()
                            or check_id.rsplit(".", 1)[-1].lower()
                            in _INSECURE_HTTP_RULE_TAILS):
            line_text = _flagged_line(root, rel_path, line)
            if _only_example_or_loopback_targets(line_text):
                cap = "Low"
                label = _cap_label("example/loopback target", "Low",
                                   severity)
        severity = _cap_severity(severity, cap)
        category = "security" if ("security" in check_id.lower()
                                  or "audit" in check_id.lower()) \
            else ("error" if severity in ("Critical", "High") else "warning")
        rule_id, fix = check_id, ""
        if check_id.rsplit(".", 1)[-1].lower() in _INSECURE_HTTP_RULE_TAILS:
            # One cleartext-HTTP request, several rule ids: report
            # once (round 2: 42 duplicates in one repo).
            rule_id = "insecure-http-request"
            fix = message
            message = "Insecure HTTP request (cleartext http:// URL)."
        # Same mechanism, several rule ids/tools (round 3): the Go
        # direct-write/printf pair is one unescaped write; the
        # Kubernetes run-as-non-root / allow-privilege-escalation
        # checks are also reported by Trivy (KSV-0012 / KSV-0001),
        # canonicalised to the same rule/message/line 0 there so
        # cross-tool dedup merges them. The context label uses the
        # fixed "ceiling" wording so it cannot differ by tool.
        lowered = check_id.lower()
        canonical = None
        if "no-direct-write-to-responsewriter" in lowered \
                or "no-printf-in-responsewriter" in lowered:
            canonical = ("unescaped-response-write",
                         "Unescaped data written directly to the "
                         "HTTP response.", False)
        elif "run-as-non-root" in lowered:
            canonical = ("k8s-run-as-non-root",
                         "Kubernetes workload does not set "
                         "runAsNonRoot.", True)
        elif "allow-privilege-escalation" in lowered:
            canonical = ("k8s-allow-privilege-escalation",
                         "Kubernetes workload does not set "
                         "allowPrivilegeEscalation: false.", True)
        if canonical is not None:
            rule_id, message, whole_file = canonical
            fix = check_id
            if whole_file:
                line = 0
                if context is not None:
                    label = (f" [{context}-context: severity "
                             f"ceiling Low]")
        findings.append(Finding(
            tool="semgrep", rule_id=rule_id, category=category,
            severity=severity,
            file=rel_path,
            line=line,
            col=int((item.get("start") or {}).get("col") or 0),
            message=message + label,
            fix=fix,
            safe_fix=False,
        ))
    # Collapse canonicalised same-location duplicates, keeping the
    # highest severity report of the one mechanism.
    deduped: list[Finding] = []
    canonical_at: dict[tuple, int] = {}
    for finding in findings:
        if finding.rule_id not in ("insecure-http-request",
                                   "unescaped-response-write",
                                   "k8s-run-as-non-root",
                                   "k8s-allow-privilege-escalation"):
            deduped.append(finding)
            continue
        key = (finding.file, finding.line, finding.rule_id)
        if key not in canonical_at:
            canonical_at[key] = len(deduped)
            deduped.append(finding)
        elif _SEVERITY_RANK[finding.severity] > _SEVERITY_RANK[
                deduped[canonical_at[key]].severity]:
            deduped[canonical_at[key]] = finding
    return deduped


# ---------------------------------------------------------------------------
# Dependency scope + phantom versions (OSV / Trivy)
# ---------------------------------------------------------------------------
# A vulnerability advisory's severity describes the package, not this
# repo's exposure: a Critical CVE in a docs-only lockfile pin is not a
# Critical finding for the product. Scope is read from the repo's own
# manifests (never guessed from the package name):
#
#   runtime pin            -> full advisory severity
#   dev-only               -> capped at Medium (CI/dev machines still
#                             execute it, so not Low)
#   test/docs/example      -> capped at Low (manifest or section)
#   Go indirect/test-only  -> capped at Medium
#   unknown scope          -> full severity (fail open)
#
# Phantom versions: OSV-Scanner resolves unpinned/transitive deps to
# some version and reports advisories for it even when that version
# appears in no manifest/lockfile in the repo (httpx: certifi
# "2026.7.22" for an unpinned declaration). The repo does not pin
# that version and the declared range equally allows a fixed one, so
# the finding is dropped. Only exact pins count as "appears in the
# repo"; a range's base version does not. The check applies only
# when the repo has a parseable manifest of the same ecosystem.

_MANIFEST_ECOSYSTEM = {
    "requirements.txt": "python", "pyproject.toml": "python",
    "uv.lock": "python", "poetry.lock": "python",
    "pipfile": "python", "pipfile.lock": "python",
    "package.json": "npm", "package-lock.json": "npm",
    "yarn.lock": "npm", "pnpm-lock.yaml": "npm",
    "go.mod": "go",
    "cargo.toml": "rust", "cargo.lock": "rust",
    "gemfile": "ruby", "gemfile.lock": "ruby",
    "composer.json": "php", "composer.lock": "php",
    "pom.xml": "java",
}
_MANIFEST_PRUNE_DIRS = {".git", "node_modules", ".venv", "__pycache__",
                        ".ruff_cache", ".tox", ".mypy_cache"}
_SCOPE_CAPS = {"dev": "Medium", "test": "Low", "docs": "Low",
               "example": "Low", "fixture": "Low"}


# Called by _build, _dep_index. Inputs: filename. Returns str | None.
def _manifest_ecosystem(filename: str) -> str | None:
    name = filename.lower()
    if name in _MANIFEST_ECOSYSTEM:
        return _MANIFEST_ECOSYSTEM[name]
    if name.startswith("requirements") and name.endswith(".txt"):
        return "python"
    if name.endswith("-requirements.txt"):
        return "python"
    return None


# Called by add, scope. Inputs: name. Returns str.
def _norm_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", (name or "").strip().lower())


# Called by scope, _build. Inputs: version. Returns str.
def _norm_version(version: str) -> str:
    text = (version or "").strip().lower().lstrip("v")
    text = text.split("+", 1)[0].replace("-", ".")
    parts = text.split(".")
    while len(parts) > 1 and parts[-1] == "0":
        parts.pop()
    return ".".join(parts)


# Called by _uv_scope, _parse_manifest_for_index. Inputs: group. Returns str.
def _group_scope(group: str) -> str:
    """Scope of a dependency-group name (docs/tests/dev/typing/...)."""
    lowered = (group or "").lower()
    if any(word in lowered for word in ("doc",)):
        return "docs"
    if any(word in lowered for word in ("test",)):
        return "test"
    return "dev"


# Used by _dep_index.
class _DepIndex:
    """Pins + scope data from every manifest/lockfile under root."""

    # Inputs: root. Returns None. Updates instance state.
    def __init__(self, root: Path):
        self.root = root
        self.pins: dict[str, set[tuple[str, str]]] = {}
        self.ecosystems: set[str] = set()
        # rel manifest path -> parsed scope structure (shape per type)
        self.manifests: dict[str, dict] = {}
        self.parse_failed: set[str] = set()
        self._go_imports: dict[str, set[str]] | None = None
        self._build()

    # -- construction -------------------------------------------------
    # Called by __init__. Returns None. Updates instance state.
    def _build(self) -> None:
        found: list[tuple[str, Path, str]] = []
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames
                           if d not in _MANIFEST_PRUNE_DIRS]
            for filename in filenames:
                ecosystem = _manifest_ecosystem(filename)
                if ecosystem is None:
                    continue
                path = Path(dirpath) / filename
                try:
                    if path.stat().st_size > 20_000_000:
                        continue
                except OSError:
                    continue
                rel = path.relative_to(self.root).as_posix()
                found.append((rel, path, ecosystem))
        for rel, path, ecosystem in sorted(found):
            self.ecosystems.add(ecosystem)
            try:
                parsed = _parse_manifest_for_index(path, ecosystem)
            except Exception as exc:  # one bad manifest never breaks scope
                logger.warning("dep-index parse failed for %s: %s", rel, exc)
                self.parse_failed.add(ecosystem)
                parsed = {}
            self.manifests[rel] = parsed
            for name, version in parsed.get("pins") or []:
                self.pins.setdefault(ecosystem, set()).add(
                    (_norm_pkg(name), _norm_version(version)))

    # Called by _parse_osv. Inputs: manifest_rel, pkg, version. Returns bool.
    def is_phantom(self, manifest_rel: str, pkg: str, version: str) -> bool:
        """True when pkg@version is pinned in no manifest of its
        ecosystem anywhere in the repo (scanner-resolved version)."""
        ecosystem = _manifest_ecosystem(Path(manifest_rel).name)
        if ecosystem is None or ecosystem not in self.ecosystems \
                or ecosystem in self.parse_failed:
            return False  # cannot tell: fail open, keep the finding
        if not pkg or not version:
            return False
        return (_norm_pkg(pkg), _norm_version(version)) not in \
            self.pins.get(ecosystem, set())

    # -- scope ---------------------------------------------------------
    # Called by _vuln_finding. Inputs: manifest_rel, pkg, version. Returns tuple[str | None, str |
    # None].
    def scope(self, manifest_rel: str, pkg: str,
              version: str) -> tuple[str | None, str | None]:
        """(cap, label) for a dependency finding; (None, None) = runtime."""
        context = path_context(manifest_rel)
        if context is not None:
            return "Low", f"{context} manifest"
        parsed = self.manifests.get(manifest_rel) or {}
        kind = parsed.get("kind")
        name = _norm_pkg(pkg)
        entries = parsed.get("entries") or []
        if kind == "go.mod":
            return self._go_scope(parsed, pkg)
        if kind == "uv.lock":
            return self._uv_scope(parsed, name)
        # Generic entry list: (norm_name, version|None, scope).
        matching = [scope for entry_name, entry_version, scope in entries
                    if entry_name == name
                    and (not version or not entry_version
                         or _norm_version(entry_version)
                         == _norm_version(version))]
        if not matching:
            # Package not named in this manifest (transitive pin in a
            # lockfile): scope is the lockfile's own — runtime unless
            # the lockfile structure says otherwise (handled above
            # for uv.lock; package-lock entries carry dev flags and
            # are in `entries`, so a miss there is unknown -> full).
            return None, None
        if "runtime" in matching:
            return None, None
        # Most severe non-runtime scope wins the cap.
        cap = min((_SCOPE_CAPS.get(scope, "Medium") for scope in matching),
                  key=lambda c: -_SEVERITY_RANK[c])
        label_scope = next(scope for scope in matching
                           if _SCOPE_CAPS.get(scope, "Medium") == cap)
        return cap, f"{label_scope}-only dependency"

    # Called by scope. Inputs: parsed, name. Returns tuple[str | None, str | None].
    def _uv_scope(self, parsed: dict, name: str) -> tuple[str | None, str | None]:
        if not parsed.get("has_root"):
            return None, None  # no root package: cannot tell, fail open
        if name in parsed.get("runtime_reachable", set()):
            return None, None
        groups = [group for group, reachable
                  in (parsed.get("group_reachable") or {}).items()
                  if name in reachable]
        if not groups:
            # In the lock but reachable from no declared group (stale
            # lock entry): not shipped, not executed -> Low.
            return "Low", "unreachable lockfile entry"
        scopes = {_group_scope(group) for group in groups}
        if scopes <= {"docs", "test"}:
            return "Low", f"{'/'.join(sorted(groups))}-only dependency"
        return "Medium", f"{'/'.join(sorted(groups))}-only dependency"

    # Called by scope. Inputs: parsed, module. Returns tuple[str | None, str | None].
    def _go_scope(self, parsed: dict, module: str) -> tuple[str | None, str | None]:
        imports = self._go_import_contexts(module)
        if "prod" in imports:
            return None, None
        indirect = (parsed.get("indirect") or {}).get(module, False)
        if "test" in imports:
            return "Medium", "test-only import"
        if indirect:
            return "Medium", "indirect dependency"
        return "Medium", "unused direct dependency"

    # Called by _go_scope. Inputs: module. Returns set[str]. Updates instance state.
    def _go_import_contexts(self, module: str) -> set[str]:
        """{"prod"} / {"test"} / both / neither: where module is imported."""
        if self._go_imports is None:
            self._go_imports = {}
            count = 0
            for dirpath, dirnames, filenames in os.walk(self.root):
                dirnames[:] = [d for d in dirnames
                               if d not in _MANIFEST_PRUNE_DIRS]
                for filename in filenames:
                    if not filename.endswith(".go"):
                        continue
                    count += 1
                    if count > 20000:
                        break
                    path = Path(dirpath) / filename
                    try:
                        if path.stat().st_size > 2_000_000:
                            continue
                        text = path.read_text(encoding="utf-8",
                                              errors="replace")
                    except OSError:
                        continue
                    context = "test" if filename.endswith("_test.go") else "prod"
                    for imported in re.findall(r'"([A-Za-z0-9_./~-]+)"', text):
                        self._go_imports.setdefault(imported, set()).add(context)
        contexts: set[str] = set()
        for imported, found in self._go_imports.items():
            if imported == module or imported.startswith(module + "/"):
                contexts |= found
        return contexts


_DEP_INDEX_CACHE: dict[tuple[str, tuple], _DepIndex] = {}


# Called by _parse_osv, _parse_trivy. Inputs: root. Returns _DepIndex.
def _dep_index(root: Path) -> _DepIndex:
    """Cached _DepIndex keyed by manifest paths+mtimes+sizes, so a
    changed manifest rebuilds and an unchanged repo reuses."""
    stamps = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _MANIFEST_PRUNE_DIRS]
        for filename in filenames:
            # Manifests define pins/scope; .go files define Go import
            # context. Both must invalidate the cached index.
            if _manifest_ecosystem(filename) is None \
                    and not filename.endswith(".go"):
                continue
            path = Path(dirpath) / filename
            try:
                stat = path.stat()
            except OSError:
                continue
            stamps.append((path.relative_to(root).as_posix(),
                           stat.st_mtime, stat.st_size))
    key = (str(root), tuple(sorted(stamps)))
    index = _DEP_INDEX_CACHE.get(key)
    if index is None:
        if len(_DEP_INDEX_CACHE) > 8:
            _DEP_INDEX_CACHE.clear()
        index = _DepIndex(root)
        _DEP_INDEX_CACHE[key] = index
    return index


_REQ_PIN_RE = re.compile(
    r"^\s*([A-Za-z0-9_.@/-]+)(\[[^\]]*\])?\s*(==|~=|>=|<=|>|<|!=)?\s*"
    r"([0-9][A-Za-z0-9_.+\-*!]*)?")


# Called by _parse_manifest_for_index. Inputs: spec. Returns tuple[str, str | None].
def _pep508_name_version(spec: str) -> tuple[str, str | None]:
    """(name, exact version or None) from a PEP 508 requirement string."""
    spec = spec.split(";", 1)[0].strip()
    match = _REQ_PIN_RE.match(spec)
    if not match:
        return "", None
    name, _extras, operator, version = match.groups()
    exact = version if operator == "==" and version and "*" not in version \
        else None
    return name, exact


# Called by _build. Inputs: path, ecosystem. Returns dict.
def _parse_manifest_for_index(path: Path, ecosystem: str) -> dict:
    """Parse one manifest into {kind, pins, entries, ...} for _DepIndex.

    entries: [(norm_name, version|None, scope)] — scope is "runtime",
    "dev", "test" or "docs". pins: [(name, exact_version)].
    Best-effort per format; unknown shapes return empty (fail open).
    """
    name = path.name.lower()
    text = path.read_text(encoding="utf-8", errors="replace")
    pins: list[tuple[str, str]] = []
    entries: list[tuple[str, str | None, str]] = []

    # Called by _build, reachable. Inputs: pkg, version, scope, exact. Returns None.
    def add(pkg: str, version: str | None, scope: str, exact: bool = False):
        if not pkg:
            return
        entries.append((_norm_pkg(pkg), version, scope))
        if exact and version:
            pins.append((pkg, version))

    if ecosystem == "python" and name.endswith(".txt"):
        default_scope = _filename_scope(name)
        scope = default_scope
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("#"):
                scope = _section_scope(line.lstrip("#"), scope,
                                       default_scope)
                continue
            if not line or line.startswith(("-", "git+", "http")):
                continue
            pkg, exact = _pep508_name_version(line.split("#", 1)[0])
            version = exact or (_REQ_PIN_RE.match(line).group(4)
                                if _REQ_PIN_RE.match(line) else None)
            add(pkg, version, scope, exact=exact is not None)
        return {"kind": "requirements", "pins": pins, "entries": entries}

    if name == "pyproject.toml":
        data = tomllib.loads(text)
        project = data.get("project") or {}
        for spec in project.get("dependencies") or []:
            if isinstance(spec, str):
                pkg, exact = _pep508_name_version(spec)
                add(pkg, exact, "runtime", exact=exact is not None)
        for group, specs in (project.get("optional-dependencies")
                             or {}).items():
            # An extra named docs/test is not a runtime extra.
            scope = _group_scope(group)
            if scope == "dev":
                scope = "runtime"
            for spec in specs or []:
                if isinstance(spec, str):
                    pkg, exact = _pep508_name_version(spec)
                    add(pkg, exact, scope, exact=exact is not None)
        for group, specs in (data.get("dependency-groups") or {}).items():
            for spec in specs or []:
                if isinstance(spec, str):
                    pkg, exact = _pep508_name_version(spec)
                    add(pkg, exact, _group_scope(group),
                        exact=exact is not None)
        tool = data.get("tool") or {}
        poetry = tool.get("poetry") or {}
        for pkg, spec in (poetry.get("dependencies") or {}).items():
            if pkg.lower() != "python":
                add(pkg, None, "runtime")
        for group, table in (poetry.get("group") or {}).items():
            for pkg in ((table or {}).get("dependencies") or {}):
                add(pkg, None, _group_scope(group))
        for spec in (tool.get("uv") or {}).get("dev-dependencies") or []:
            if isinstance(spec, str):
                pkg, exact = _pep508_name_version(spec)
                add(pkg, exact, "dev", exact=exact is not None)
        return {"kind": "pyproject", "pins": pins, "entries": entries}

    if name in ("uv.lock", "poetry.lock"):
        data = tomllib.loads(text)
        packages = data.get("package") or []
        by_name: dict[str, list[dict]] = {}
        for package in packages:
            if isinstance(package, dict) and package.get("name"):
                by_name.setdefault(_norm_pkg(package["name"]), []).append(package)
                if package.get("version"):
                    pins.append((package["name"], str(package["version"])))
        if name == "poetry.lock":
            for package in packages:
                if not isinstance(package, dict) or not package.get("name"):
                    continue
                groups = package.get("groups") or []
                category = package.get("category")
                if category == "dev" or (groups and "main" not in groups
                                         and "default" not in groups):
                    scope = "dev"
                else:
                    scope = "runtime"
                add(package["name"], str(package.get("version") or ""),
                    scope, exact=False)
            return {"kind": "poetry.lock", "pins": pins, "entries": entries}
        # uv.lock: reachability from the root (editable/virtual) package.
        # Called by reachable, _parse_manifest_for_index. Inputs: specs. Returns list[str].
        def dep_names(specs) -> list[str]:
            return [_norm_pkg(spec["name"]) for spec in specs or []
                    if isinstance(spec, dict) and spec.get("name")]

        # Called by _parse_manifest_for_index. Inputs: seeds. Returns set[str].
        def reachable(seeds: list[str]) -> set[str]:
            seen: set[str] = set()
            stack = list(seeds)
            while stack:
                current = stack.pop()
                if current in seen:
                    continue
                seen.add(current)
                for package in by_name.get(current, []):
                    stack.extend(dep_names(package.get("dependencies")))
                    for specs in (package.get("optional-dependencies")
                                  or {}).values():
                        stack.extend(dep_names(specs))
            return seen

        runtime_reachable: set[str] = set()
        group_reachable: dict[str, set[str]] = {}
        for package in packages:
            if not isinstance(package, dict):
                continue
            source = package.get("source") or {}
            if not (isinstance(source, dict)
                    and ("editable" in source or "virtual" in source)):
                continue
            seeds = dep_names(package.get("dependencies"))
            for specs in (package.get("optional-dependencies") or {}).values():
                seeds.extend(dep_names(specs))
            runtime_reachable |= reachable(seeds)
            for group, specs in (package.get("dev-dependencies")
                                 or {}).items():
                group_reachable[group] = reachable(dep_names(specs))
        return {"kind": "uv.lock", "pins": pins, "entries": entries,
                "has_root": bool(runtime_reachable or group_reachable),
                "runtime_reachable": runtime_reachable,
                "group_reachable": group_reachable}

    if name == "pipfile.lock":
        data = json.loads(text)
        for section, scope in (("default", "runtime"), ("develop", "dev")):
            for pkg, spec in (data.get(section) or {}).items():
                version = (spec or {}).get("version", "").lstrip("=")
                add(pkg, version or None, scope, exact=bool(version))
        return {"kind": "pipfile.lock", "pins": pins, "entries": entries}

    if name == "pipfile":
        data = tomllib.loads(text)
        for section, scope in (("packages", "runtime"),
                               ("dev-packages", "dev")):
            for pkg in data.get(section) or {}:
                add(pkg, None, scope)
        return {"kind": "pipfile", "pins": pins, "entries": entries}

    if name == "package.json":
        data = json.loads(text)
        for section, scope in (("dependencies", "runtime"),
                               ("optionalDependencies", "runtime"),
                               ("peerDependencies", "runtime"),
                               ("devDependencies", "dev")):
            for pkg, spec in (data.get(section) or {}).items():
                exact = spec.strip().lstrip("=") if isinstance(spec, str) \
                    and re.fullmatch(r"=?\d+\.\d+\.\d+[-+0-9A-Za-z.]*",
                                     spec.strip()) else None
                add(pkg, exact, scope, exact=exact is not None)
        return {"kind": "package.json", "pins": pins, "entries": entries}

    if name == "package-lock.json":
        data = json.loads(text)
        for key, entry in (data.get("packages") or {}).items():
            if not isinstance(entry, dict) or not entry.get("version"):
                continue
            pkg = entry.get("name") or key.rsplit("node_modules/", 1)[-1]
            if not pkg or key == "":
                continue
            scope = "dev" if entry.get("dev") or entry.get("devOptional") \
                else "runtime"
            add(pkg, str(entry["version"]), scope, exact=True)

        # Called by _parse_manifest_for_index. Inputs: deps. Returns None.
        def walk_deps(deps: dict):
            for pkg, entry in (deps or {}).items():
                if not isinstance(entry, dict):
                    continue
                if entry.get("version"):
                    scope = "dev" if entry.get("dev") else "runtime"
                    add(pkg, str(entry["version"]), scope, exact=True)
                walk_deps(entry.get("dependencies") or {})

        walk_deps(data.get("dependencies") or {})
        return {"kind": "package-lock", "pins": pins, "entries": entries}

    if name == "yarn.lock":
        current: list[str] = []
        for raw in text.splitlines():
            if raw and not raw[0].isspace() and raw.rstrip().endswith(":"):
                current = []
                for part in raw.rstrip()[:-1].split(","):
                    spec = part.strip().strip('"')
                    # v1: name@range / @scope/name@range;
                    # berry: name@npm:range / @scope/name@npm:range.
                    spec = re.split(r"@(?:npm|workspace|patch|portal|link):",
                                    spec)[0]
                    if spec.startswith("@"):
                        pkg = "@" + spec[1:].split("@", 1)[0] \
                            if "@" in spec[1:] else spec
                    else:
                        pkg = spec.split("@", 1)[0]
                    if pkg:
                        current.append(pkg)
            version_match = re.match(r'\s+version:?\s+"?([^"\s]+)"?', raw)
            if version_match and current:
                for pkg in current:
                    add(pkg, version_match.group(1), "runtime", exact=True)
        return {"kind": "yarn.lock", "pins": pins, "entries": entries}

    if name == "pnpm-lock.yaml":
        for match in re.finditer(
                r"(?m)^\s{2}'?/?(@?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)"
                r"@(\d+\.\d+\.\d+[^:\s(']*):", text):
            add(match.group(1), match.group(2), "runtime", exact=True)
        return {"kind": "pnpm-lock", "pins": pins, "entries": entries}

    if name == "go.mod":
        indirect: dict[str, bool] = {}
        in_block = False
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("require ("):
                in_block = True
                continue
            if in_block and line == ")":
                in_block = False
                continue
            body = None
            if line.startswith("require "):
                body = line[len("require "):]
            elif in_block:
                body = line
            if body:
                match = re.match(r"(\S+)\s+(v[0-9]\S*)", body)
                if match:
                    module, version = match.groups()
                    indirect[module] = "// indirect" in body
                    pins.append((module, version))
                    entries.append((_norm_pkg(module), version, "runtime"))
        return {"kind": "go.mod", "pins": pins, "entries": entries,
                "indirect": indirect}

    if name == "cargo.lock":
        data = tomllib.loads(text)
        for package in data.get("package") or []:
            if isinstance(package, dict) and package.get("name") \
                    and package.get("version"):
                add(package["name"], str(package["version"]), "runtime",
                    exact=True)
        return {"kind": "cargo.lock", "pins": pins, "entries": entries}

    if name == "cargo.toml":
        data = tomllib.loads(text)

        # Called by _parse_manifest_for_index. Inputs: node, scope_hint. Returns None.
        def walk_tables(node, scope_hint: str):
            if isinstance(node, dict):
                for key, value in node.items():
                    if key == "dependencies" and isinstance(value, dict):
                        for pkg in value:
                            add(pkg, None, "runtime")
                    elif key in ("dev-dependencies", "build-dependencies") \
                            and isinstance(value, dict):
                        for pkg in value:
                            add(pkg, None, "dev")
                    else:
                        walk_tables(value, scope_hint)

        walk_tables(data, "runtime")
        return {"kind": "cargo.toml", "pins": pins, "entries": entries}

    if name == "gemfile.lock":
        in_specs = False
        for raw in text.splitlines():
            if raw.strip() == "specs:":
                in_specs = True
                continue
            if in_specs:
                match = re.match(r"^    ([A-Za-z0-9_.-]+) \(([^)]+)\)", raw)
                if match:
                    add(match.group(1), match.group(2), "runtime",
                        exact=True)
                elif raw and not raw[0].isspace():
                    in_specs = False
        return {"kind": "gemfile.lock", "pins": pins, "entries": entries}

    if name == "gemfile":
        for match in re.finditer(r"(?m)^\s*gem\s+['\"]([^'\"]+)['\"]", text):
            add(match.group(1), None, "runtime")
        return {"kind": "gemfile", "pins": pins, "entries": entries}

    if name == "composer.lock":
        data = json.loads(text)
        for section, scope in (("packages", "runtime"),
                               ("packages-dev", "dev")):
            for entry in data.get(section) or []:
                if isinstance(entry, dict) and entry.get("name"):
                    add(entry["name"],
                        str(entry.get("version") or "").lstrip("v"),
                        scope, exact=bool(entry.get("version")))
        return {"kind": "composer.lock", "pins": pins, "entries": entries}

    if name == "composer.json":
        data = json.loads(text)
        for section, scope in (("require", "runtime"),
                               ("require-dev", "dev")):
            for pkg in data.get(section) or {}:
                if pkg.lower() not in ("php", "hhvm") \
                        and not pkg.startswith(("ext-", "lib-")):
                    add(pkg, None, scope)
        return {"kind": "composer.json", "pins": pins, "entries": entries}

    if name == "pom.xml":
        xml_root = ET.fromstring(text)
        ns = ""
        if xml_root.tag.startswith("{"):
            ns = xml_root.tag.split("}")[0] + "}"
        properties = {}
        props_el = xml_root.find(f"{ns}properties")
        if props_el is not None:
            for child in props_el:
                properties[child.tag[len(ns):]] = (child.text or "").strip()
        for dep in xml_root.iter(f"{ns}dependency"):
            artifact = dep.find(f"{ns}artifactId")
            if artifact is None or not artifact.text:
                continue
            group = dep.find(f"{ns}groupId")
            pkg = artifact.text.strip()
            if group is not None and group.text:
                pkg = f"{group.text.strip()}:{pkg}"
            version_el = dep.find(f"{ns}version")
            version = (version_el.text or "").strip() if version_el is not None \
                else ""
            prop = re.fullmatch(r"\$\{([^}]+)\}", version)
            if prop:
                version = properties.get(prop.group(1), "")
            scope_el = dep.find(f"{ns}scope")
            scope_text = (scope_el.text or "").strip() \
                if scope_el is not None else ""
            scope = "test" if scope_text == "test" else \
                "dev" if scope_text == "provided" else "runtime"
            add(pkg, version or None, scope, exact=bool(version))
        return {"kind": "pom.xml", "pins": pins, "entries": entries}

    return {"kind": name, "pins": pins, "entries": entries}


# Called by _parse_osv, _parse_trivy. Inputs: ids. Returns str.
def _canonical_advisory(ids: list[str]) -> str:
    """One advisory id for dedup: CVE preferred (Trivy's usual id,
    present in OSV aliases), else the first id."""
    for candidate in ids:
        if candidate and candidate.upper().startswith("CVE-"):
            return candidate.upper()
    if ids and ids[0] and ids[0].upper().startswith("GHSA-"):
        return ids[0].upper()
    return ids[0] if ids else "unknown"


# Called by _parse_osv, _parse_trivy. Inputs: tool, advisory, pkg, version, severity, manifest_rel,
# summary, fixed, root, index, aliases. Returns Finding.
def _vuln_finding(tool: str, advisory: str, pkg: str, version: str,
                  severity: str, manifest_rel: str, summary: str,
                  fixed: str | None, root: Path,
                  index: _DepIndex,
                  aliases: list[str] | None = None) -> Finding:
    """Canonical dependency-vulnerability Finding.

    Identical (file, line 0, rule_id, message) for OSV and Trivy
    reports of the same package+advisory in the same manifest, so
    the existing dedup merges them. The tool-specific summary moves
    to the fix text (not part of the dedup key) so no information
    is lost. Every alias id the tool knows (CVE/GHSA/GO-/PYSEC)
    is preserved in the fix text: one tool may name the advisory
    by GHSA with no CVE anywhere in its record while the other
    names the CVE and lists the GHSA as an alias — the alias
    overlap is what merge_advisory_findings merges on (phase 2b).
    """
    cap, label = index.scope(manifest_rel, pkg, version)
    display_version = (version or "").lstrip("v")
    message = (f"Vulnerable dependency {pkg.lower()} {display_version} "
               f"({advisory}).")
    if cap is not None:
        # The label wording must NOT depend on this tool's native
        # severity: OSV rated one advisory above the scope cap
        # ("severity capped at Low") while Trivy rated the same
        # advisory Low ("severity ceiling Low"), and the differing
        # messages broke dedup identity (advisory + package +
        # version + manifest) — the same advisory reported twice
        # (round-2 re-verification). "Severity ceiling" is truthful
        # whether or not the cap actually lowered this tool's
        # rating, and identical for every tool.
        message += f" [{label}: severity ceiling {cap}]"
    fix = (f"Upgrade {pkg} to {fixed}." if fixed
           else f"Upgrade {pkg} to a fixed version.")
    if summary and summary != advisory:
        fix += f" Advisory: {summary}"
    alias_ids = sorted({a.upper() for a in (aliases or [])
                        if a and a.upper() != advisory.upper()})
    if alias_ids:
        fix += f" Aliases: {', '.join(alias_ids)}."
    return Finding(
        tool=tool, rule_id=advisory, category="vulnerability",
        severity=_cap_severity(severity, cap),
        file=manifest_rel, line=0, col=0, message=message,
        fix=fix, safe_fix=bool(fixed),
    )


# Translate trivy report fields into project-relative findings for the common review queue.
# Inputs: data, root. Returns list[Finding].
def _parse_trivy(data: dict, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    index = None  # built lazily, only when a vulnerability needs scope
    for result in data.get("Results") or []:
        target = _rel(result.get("Target"), root)
        for vuln in result.get("Vulnerabilities") or []:
            if index is None:
                index = _dep_index(root)
            pkg = vuln.get("PkgName") or ""
            # Alias canonicalisation (round 3): Trivy may name an
            # advisory by its GHSA id while OSV names the CVE alias
            # of the same advisory/package/manifest, and the two
            # reports survived dedup as duplicates. Collect alias
            # ids from every field Trivy carries them in (Aliases,
            # reference URLs, title/description) and canonicalise
            # to the CVE, exactly as the OSV side does.
            alias_ids = [vuln.get("VulnerabilityID") or "CVE-unknown"]
            alias_ids += [a for a in (vuln.get("Aliases") or []) if a]
            alias_text = " ".join(
                str(vuln.get(field) or "")
                for field in ("PrimaryURL", "Title", "Description"))
            alias_text += " " + " ".join(
                str(ref) for ref in (vuln.get("References") or []))
            alias_ids += re.findall(
                r"CVE-\d{4}-\d{4,}|GHSA-[\w]{4}-[\w]{4}-[\w]{4}",
                alias_text, re.IGNORECASE)
            advisory = _canonical_advisory(alias_ids)
            findings.append(_vuln_finding(
                "trivy", advisory, pkg,
                vuln.get("InstalledVersion") or "",
                map_severity(vuln.get("Severity")), target,
                vuln.get("Title") or advisory,
                vuln.get("FixedVersion"), root, index,
                aliases=alias_ids))
        misconfigs = result.get("Misconfigurations") or []
        mis_ids = {(mis.get("ID") or "") for mis in misconfigs}
        for mis in misconfigs:
            rule_id = mis.get("ID") or "misconfig"
            # Nested Kubernetes checks (round 3): KSV-0004 (drop
            # NET_RAW) is contained in KSV-0003 (drop ALL), and
            # KSV-0104 (default seccomp) in KSV-0030 (seccomp
            # profile set) — one absent field, reported twice.
            # Keep the containing check only.
            if rule_id == "KSV-0004" and "KSV-0003" in mis_ids:
                continue
            if rule_id == "KSV-0104" and "KSV-0030" in mis_ids:
                continue
            context = path_context(target)
            raw_severity = map_severity(mis.get("Severity"))
            severity = _cap_severity(
                raw_severity, "Low" if context else None)
            message = mis.get("Title") or mis.get("Description") \
                or "Misconfiguration"
            # DS-0002 (image runs as root) is container
            # hardening, not an exploitable defect on its own:
            # High overstates it (round 4: three real root
            # Dockerfiles, honest Medium). Capped at Medium
            # universally — still reported, and the dev-image /
            # context Low caps below still apply on top.
            if rule_id == "DS-0002" \
                    and _SEVERITY_RANK[severity] \
                    > _SEVERITY_RANK["Medium"]:
                severity = "Medium"
                message += (" [container-hardening: severity "
                            "capped at Medium]")
            if context:
                message += _context_label(context, "Low", raw_severity)
            fix = mis.get("Resolution") or ""
            # Cross-tool canonicalisation with Semgrep's Kubernetes
            # rules (see _parse_semgrep): same rule/message/line.
            canonical_k8s = {
                "KSV-0012": ("k8s-run-as-non-root",
                             "Kubernetes workload does not set "
                             "runAsNonRoot."),
                "KSV-0001": ("k8s-allow-privilege-escalation",
                             "Kubernetes workload does not set "
                             "allowPrivilegeEscalation: false."),
            }.get(rule_id)
            if canonical_k8s is not None:
                fix = (fix + f" ({rule_id})").strip()
                rule_id, message = canonical_k8s
                if context is not None:
                    message += (f" [{context}-context: severity "
                                f"ceiling Low]")
            # Dockerfile with no CMD/ENTRYPOINT is a dev/test or
            # base image, not a published service (round 3):
            # latest-tag (DS-0001) and root-user (DS-0002) cap at
            # Low, and a healthcheck (DS-0026) for a process that
            # never runs is meaningless: drop. A Dockerfile that
            # does define its command keeps full severity.
            if rule_id in ("DS-0001", "DS-0002", "DS-0026") \
                    and Path(target).name.lower().startswith(
                        ("dockerfile", "containerfile")):
                docker_text = "\n".join(_file_lines(root, target))
                if docker_text and not re.search(
                        r"(?mi)^\s*(?:CMD|ENTRYPOINT)\b", docker_text):
                    if rule_id == "DS-0026":
                        continue
                    if _SEVERITY_RANK[severity] > _SEVERITY_RANK["Low"]:
                        message += (" [dev/test image with no "
                                    "CMD/ENTRYPOINT: severity "
                                    "capped at Low]")
                    severity = _cap_severity(severity, "Low")
            findings.append(Finding(
                tool="trivy", rule_id=rule_id,
                category="security", severity=severity,
                file=target, line=0, col=0,
                message=message,
                fix=fix,
                safe_fix=False,
            ))
        for secret in result.get("Secrets") or []:
            rule = secret.get("RuleID") or "secret"
            finding = _secret_finding(
                "trivy", rule, "High", target,
                int(secret.get("StartLine") or 0),
                f"Possible secret: {secret.get('Title') or rule}", root)
            if finding is not None:
                findings.append(finding)
    return findings


# Translate gitleaks report fields into project-relative findings for the common review queue.
# Inputs: data, root. Returns list[Finding].
def _parse_gitleaks(data, root: Path) -> list[Finding]:
    # Gitleaks emits a JSON list. Only RuleID/File/StartLine/Description
    # are used — never the (redacted) secret value itself.
    findings: list[Finding] = []
    items = data if isinstance(data, list) else (data.get("findings") or [])
    for item in items:
        rule = item.get("RuleID") or "gitleaks"
        finding = _secret_finding(
            "gitleaks", rule, "High",
            _rel(item.get("File"), root),
            int(item.get("StartLine") or 0),
            f"Possible secret ({rule}): "
            f"{item.get('Description') or 'secret detected'}", root)
        if finding is not None:
            findings.append(finding)
    return findings


# Ruff severity by rule-code family (round 4: I001 import-sort
# and E501 line-length reported Medium, the same flat-mapping
# failure Biome's category caps fixed). Style/format families
# are Low: pycodestyle E/W (except E9 runtime/syntax), isort I,
# pydocstyle D, naming N, pyupgrade UP, comprehension C4,
# simplify SIM, and the other convention families below, plus
# pylint convention/refactor (PLC/PLR/PLW) and pyflakes-style
# unused import/variable/placeholder (F401/F841/F541).
# Correctness and security families keep Medium or above:
# pyflakes F (undefined names F82x/F63x High, as before),
# bugbear B, bandit S, pylint error PLE, E9, and every family
# not listed as style — an unknown code is never assumed style.
_RUFF_STYLE_FAMILIES = frozenset({
    "E", "W", "I", "D", "N", "UP", "C4", "SIM", "COM", "Q",
    "ISC", "ICN", "PIE", "RET", "TD", "FIX", "ERA", "ARG",
    "PERF", "EM", "PLC", "PLR", "PLW", "A", "TID", "TCH",
    "PTH", "DTZ", "FA", "FLY", "FURB", "INT", "LOG", "G",
    "INP", "SLOT",
})
_RUFF_STYLE_CODES = frozenset({"F401", "F841", "F541"})


# Called by _parse_ruff. Inputs: code. Returns tuple[str, str].
def _ruff_severity(code: str) -> tuple[str, str]:
    """(severity, category) for one Ruff rule code."""
    if code == "E999":
        return "Critical", "error"
    if code.startswith(("F82", "F63")):
        return "High", "error"  # undefined name / assertion tuple
    if code in _RUFF_STYLE_CODES:
        return "Low", "warning"
    # Family = leading letters (C4, flake8-comprehensions, is
    # the one family whose name carries its digit).
    family = "C4" if (code or "").startswith("C4") else (
        re.match(r"[A-Z]+", code or "").group(0)
        if re.match(r"[A-Z]+", code or "") else "")
    # E9xx is pycodestyle's runtime/syntax band, not style.
    if family in _RUFF_STYLE_FAMILIES and not code.startswith("E9"):
        return "Low", "warning"
    if code.startswith(("F", "E9")):
        return "Medium", "error"
    return "Medium", "warning"


# Translate ruff report fields into project-relative findings for the common review queue.
# Inputs: data, root. Returns list[Finding].
def _parse_ruff(data, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    items = data if isinstance(data, list) else []
    for item in items:
        code = item.get("code") or "ruff"
        loc = item.get("location") or {}
        fix = item.get("fix") or {}
        rel_path = _rel(item.get("filename"), root)
        if code == "E999" and is_fixture_data_path(rel_path):
            continue  # intentionally-invalid fixture data, not a defect
        severity, category = _ruff_severity(code)
        line = int(loc.get("row") or 0)
        message = item.get("message") or code
        if code == "E999":
            # Canonical SYNTAX identity: dedups with the own
            # SYNTAX rule's report of the same file:line, and
            # caps like it in test-source context (production
            # stays Critical).
            context = path_context(rel_path)
            if context is not None:
                severity = "Low"
                message += f" [{context}-context: severity capped at Low]"
            findings.append(Finding(
                tool="ruff", rule_id="SYNTAX", category=category,
                severity=severity, file=rel_path, line=line,
                col=int(loc.get("column") or 0),
                message=syntax_message(rel_path, line, message),
                fix="Fix the syntax error so the file parses.",
                safe_fix=False,
            ))
            continue
        findings.append(Finding(
            tool="ruff", rule_id=code, category=category, severity=severity,
            file=rel_path,
            line=line, col=int(loc.get("column") or 0),
            message=message,
            fix="Run `ruff check --fix` to apply the safe fix."
                if fix else "",
            safe_fix=bool(fix) and (fix.get("applicability") == "safe"),
        ))
    return findings


# Directories whose contents are documentation, not project source
# (see _parse_biome): Biome findings on files under one of these
# directories are dropped.
_BIOME_DOC_DIRS = frozenset({"doc", "docs", "site"})

# Biome severity by rule category (2026-12-12 audit: Biome's "error"
# level mapped to Critical, so import-sorting and var-placement lint
# reported as Critical on express/axios — 324 findings, none a bug
# at that severity). The category cap is a ceiling; Biome's own
# lower assessment (warning/information) is kept via _min_severity.
# lint/security is the one category above Medium: rules like
# noDangerouslySetInnerHtml / noGlobalEval describe real injection
# sinks, so High (never Critical — a lint hit is a pattern, not a
# proven exploit). Parse errors are not lint: they stay Critical.
_BIOME_CATEGORY_CAPS = {
    "assist": "Low",            # organizeImports etc: mechanical
    "lint/style": "Low",        # (dropped earlier; cap kept for clarity)
    "lint/a11y": "Low",         # accessibility, not a runtime bug
    # Complexity rules are simplification/style suggestions
    # (noImportantStyles, noForEach, useless-*): round 4 found
    # noImportantStyles at Medium while every sibling complexity
    # rule was individually capped Low — the category cap is
    # Low, so no complexity rule escapes it again.
    "lint/complexity": "Low",
    "lint/performance": "Medium",
    "lint/suspicious": "Medium",
    "lint/correctness": "Medium",
    "lint/nursery": "Medium",
    "lint/security": "High",
}
# Named rules whose honest severity is below their category cap:
# each is a style/idiom observation in the audited code, not a bug.
_BIOME_RULE_CAPS = {
    # var is function-scoped/hoisted; inner declaration is placement style.
    "noInnerDeclarations": "Low",
    # Chained/parenthesised assignment is a deliberate idiom
    # (module.exports = app = …); biome flags the shape, not a typo.
    "noAssignInExpressions": "Low",
    # Shadowing a restricted name (local `escape`) is naming, not a bug.
    "noShadowRestrictedNames": "Low",
    # Early-exit `return` inside forEach is the standard idiom.
    "useIterableCallbackReturn": "Low",
    # var redeclaration is legal JS; let/const redeclaration is a
    # syntax error reported separately.
    "noRedeclare": "Low",
    # const in a switch case used only there is readability.
    "noSwitchDeclarations": "Low",
    # A duplicated test hook is a test-quality issue, never Critical.
    "noDuplicateTestHooks": "Low",
    # --- round 2: style/idiom rules flattened to Medium by category.
    # Each is a rewrite suggestion or deliberate API shape, not a
    # bug; correctness rules not listed keep Medium.
    # Optional-chain rewrite of a correct && guard.
    "useOptionalChain": "Low",
    # Function expression vs arrow function.
    "useArrowFunction": "Low",
    # arguments forwarding (apply(this, arguments)) is the idiom.
    "noArguments": "Low",
    # Subclass-aware static idiom (instanceof this / new this).
    "noThisInStatic": "Low",
    # Global isFinite/isNaN vs Number.*: coercion style.
    "noGlobalIsFinite": "Low",
    "noGlobalIsNan": "Low",
    # new RegExp(literal) vs /literal/: style.
    "useRegexLiterals": "Low",
    # Writing document.cookie is the cookie feature itself.
    "noDocumentCookie": "Low",
    # Redundant only in ESM (CommonJS case dropped as false);
    # a harmless directive is style.
    "noRedundantUseStrict": "Low",
    # Unused positional parameters document callback/stream arity.
    "noUnusedFunctionParameters": "Low",
    # Defining `then` is how a thenable is built; accidental
    # thenables are an API-shape risk, not a proven bug.
    "noThenProperty": "Low",
    # "Useless X" complexity rules: mechanical simplification.
    "noUselessEscapeInRegex": "Low",
    "noUselessEscapeInString": "Low",
    "noUselessThisAlias": "Low",
    "noUselessUndefinedInitialization": "Low",
    "noUselessConstructor": "Low",
    "noUselessSwitchCase": "Low",
    "useLiteralKeys": "Low",
    "useMathMinMax": "Low",
    # --- round 3: style/idiom rules flattened to Medium.
    # A getter returning undefined on some paths is the optional-
    # value idiom; missing explicit return is consistency style.
    "useGetterReturn": "Low",
    # async without await / await in a loop: shape suggestions.
    "useAwait": "Low",
    "noAwaitInLoop": "Low",
    # React key choice and exhaustive-deps are framework style.
    "noArrayIndexKey": "Low",
    "useExhaustiveDependencies": "Low",
    # Rewrite suggestions (complexity/suspicious categories).
    "useForOf": "Low",
    "useIncludes": "Low",
    "useIndexOf": "Low",
    "useFlatMap": "Low",
    "useWhile": "Low",
    "useSingleVarDeclarator": "Low",
    "useSimplifiedLogicExpression": "Low",
    "noUselessFragments": "Low",
    "noUselessLabel": "Low",
    "noUselessRename": "Low",
    "noConfusingLabels": "Low",
    "noConfusingVoidType": "Low",
    # An unknown type selector is usually a typo'd element or a
    # framework/custom element (proven-custom dropped below);
    # either way it is not a Medium defect.
    "noUnknownTypeSelector": "Low",
    # --- round 3 phase 2c: deliberate-idiom rules flattened to
    # Medium by category (lodash newly visible: 217 of 219
    # Medium biome findings were these, pattern true at the
    # line, no hazard shown). Each flags a shape that is a
    # deliberate idiom in established code; the honest severity
    # is Low. Correctness/suspicious rules that indicate a real
    # bug are NOT capped and stay Medium: noUnusedVariables
    # (non-catch), noUndeclaredVariables, noConstantCondition,
    # noUnreachableCode, noDuplicateCase, noDuplicateObjectKeys,
    # noSelfAssign, noTemplateCurlyInString with a defined
    # variable (undefined-placeholder form dropped below), and
    # noInvalidUseBeforeDeclaration in its let/const/class TDZ
    # form (var/function hoisting form capped in
    # _biome_severity). lint/security stays High.
    # == with intended coercion / same-type operands (ES5
    # codebases use it deliberately throughout).
    "noDoubleEquals": "Low",
    # x !== x / x == x is the NaN test idiom.
    "noSelfCompare": "Low",
    # Comma operator in for-headers/returns is readability.
    "noCommaOperator": "Low",
    # Deliberate switch fallthrough (grouped cases) is the
    # common shape; the pattern alone shows no missing break.
    "noFallthroughSwitchClause": "Low",
    # Control characters in a regex are deliberate ASCII-range
    # matching.
    "noControlCharactersInRegex": "Low",
    # Sparse array literal is a deliberate hole/probe shape.
    "noSparseArray": "Low",
}

_HOOK_NAMES = ("before", "after", "beforeEach", "afterEach",
               "beforeAll", "afterAll")

# Object.prototype members are not globals: binding one locally
# (destructured or as a parameter) shadows nothing.
_PROTOTYPE_MEMBERS = {
    "hasOwnProperty", "isPrototypeOf", "propertyIsEnumerable",
    "toString", "toLocaleString", "valueOf", "constructor",
}


# Called by _biome_false_idiom. Inputs: rel_path, root. Returns bool.
def _is_es_module(rel_path: str, root: Path) -> bool:
    """True when a JS/TS file is an ES module (strict by default).

    Extension first (.mjs/.mts ESM, .cjs/.cts CommonJS), then
    top-level import/export syntax, then the nearest package.json
    "type". Default .js with none of those is CommonJS under Node
    semantics — where 'use strict' is what enables strict mode.
    """
    suffix = Path(rel_path).suffix.lower()
    if suffix in (".mjs", ".mts"):
        return True
    if suffix in (".cjs", ".cts"):
        return False
    text = "\n".join(_file_lines(root, rel_path))
    if re.search(r"(?m)^\s*(?:import\s+[^('\" ]|import\s*['\"]"
                 r"|export\s+(?:default|const|let|var|function|class|\{))",
                 text):
        return True
    directory = Path(rel_path).parent
    while True:
        package = root / directory / "package.json"
        try:
            data = json.loads(package.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = None
        if isinstance(data, dict):
            return data.get("type") == "module"
        if str(directory) in (".", ""):
            return False
        directory = directory.parent


# Called by _biome_severity. Inputs: rel_path. Returns bool.
def _is_declaration_file(rel_path: str) -> bool:
    return bool(re.search(r"\.d\.(ts|mts|cts)$", rel_path.lower()))


# Called by _parse_biome. Inputs: rule_id, tool_severity, rel_path, line, root. Returns str.
def _biome_severity(rule_id: str, tool_severity, rel_path: str = "",
                    line: int = 0, root: Path | None = None) -> str:
    if rule_id.startswith("parse"):
        return "Critical"  # syntax error: the file does not parse
    cap = None
    for prefix, category_cap in _BIOME_CATEGORY_CAPS.items():
        if rule_id == prefix or rule_id.startswith(prefix + "/"):
            cap = category_cap
            break
    if cap is None:
        cap = "Medium"  # unknown lint category: never Critical/High
    rule_name = rule_id.rsplit("/", 1)[-1]
    if rule_name in _BIOME_RULE_CAPS:
        cap = _min_severity(cap, _BIOME_RULE_CAPS[rule_name])
    # Type-precision rules in a public .d.ts are deliberate API
    # typing (any / {} defaults in published signatures), honestly
    # Low; the same rule in implementation .ts keeps Medium —
    # there `any` defeats the project's own type checking.
    if rule_name in ("noExplicitAny", "noBannedTypes") \
            and _is_declaration_file(rel_path):
        cap = _min_severity(cap, "Low")
    # An unused catch binding is idiomatic (catch (e) { fallback });
    # an unused declared variable can hide a real mistake and
    # keeps Medium.
    if rule_name == "noUnusedVariables" and root is not None:
        flagged = _flagged_line(root, rel_path, line)
        if re.search(r"\bcatch\s*\(\s*[A-Za-z_$][\w$]*\s*\)", flagged):
            cap = _min_severity(cap, "Low")
    # Use-before-declaration (phase 2c): a var/function binding
    # is hoisted, so use above its declaration line is legal
    # (value undefined until assignment — the deliberate
    # hoisting idiom, honestly Low). A let/const/class binding
    # in its temporal dead zone throws ReferenceError: a real
    # bug, Medium kept. Decide by how the flagged line's names
    # are declared in the file; unprovable stays Medium.
    if rule_name == "noInvalidUseBeforeDeclaration" \
            and root is not None:
        lines = _file_lines(root, rel_path)
        if lines:
            text = "\n".join(lines)
            flagged = _flagged_line(root, rel_path, line)
            names = set(re.findall(r"[A-Za-z_$][\w$]*", flagged))
            hoisted = tdz = False
            for name in names:
                if re.search(rf"\b(?:var|function)\s+{name}\b", text):
                    hoisted = True
                if re.search(rf"\b(?:let|const|class)\s+{name}\b",
                             text):
                    tdz = True
            if hoisted and not tdz:
                cap = _min_severity(cap, "Low")
    return _min_severity(map_severity(tool_severity), cap)


# Round 3 phase 2e: a plain string handed to a template
# compiler (_.template, Handlebars.compile, a bare template() /
# compile() / renderTemplate() import, ...) carries ${...}
# placeholders ON PURPOSE for that compiler to fill; it is not a
# forgotten JS template literal, even when the placeholder name
# is also a defined variable. Only the string literal that is
# the call's first argument counts: a placeholder string in a
# neighbouring statement on the same line stays reported.
_TEMPLATE_COMPILE_CALLEE = (
    r"(?<![\w$])(?:[A-Za-z_$][\w$]*\s*\.\s*)?"
    r"(?:template|compile|precompile|[\w$]*Template|[\w$]*Compile)")
_TEMPLATE_COMPILE_CALL = re.compile(
    _TEMPLATE_COMPILE_CALLEE + r"\s*\(\s*(['\"])")


# Called by _biome_false_idiom. Inputs: flagged, lines, line. Returns bool.
def _is_template_compile_arg(flagged: str, lines: list[str],
                             line: int) -> bool:
    match = _TEMPLATE_COMPILE_CALL.search(flagged)
    if match:
        quote, start = match.group(1), match.end()
        index = start
        while index < len(flagged):
            if flagged[index] == "\\":
                index += 2
                continue
            if flagged[index] == quote:
                return "${" in flagged[start:index]
            index += 1
        return "${" in flagged[start:]
    # Call opened on the previous line, template string first on
    # the flagged line: _.template(\n  'hi ${value}')
    stripped = flagged.lstrip()
    if stripped[:1] in ("'", '"') and "${" in stripped:
        for previous in reversed(lines[max(0, line - 4):line - 1]):
            if not previous.strip():
                continue
            return bool(re.search(
                _TEMPLATE_COMPILE_CALLEE + r"\s*\(\s*$",
                previous.rstrip()))
    return False


# Called by _biome_false_idiom. Inputs: message, flagged. Returns str | None.
def _flagged_unused_name(message: str, flagged: str) -> str | None:
    named = re.search(
        r"\bvariable\s+([A-Za-z_$][\w$]*)\s+is unused", message or "")
    if named:
        return named.group(1)
    named = re.search(r"`([A-Za-z_$][\w$]*)`", message or "")
    if named:
        return named.group(1)
    for pattern in (
            r"^\s*(?:var|let|const)\s+([A-Za-z_$][\w$]*)",
            r"\bcatch\s*\(\s*([A-Za-z_$][\w$]*)",
            r"^\s*function\s+([A-Za-z_$][\w$]*)",
            # Continuation declarator of a multi-var statement
            # (the lodash shape): the var keyword sits on an
            # earlier line, this line is just `name = value,`.
            r"^\s*([A-Za-z_$][\w$]*)\s*=(?![=>])"):
        declared = re.search(pattern, flagged)
        if declared:
            return declared.group(1)
    return None


# Called by _unused_read_before_reassign. Inputs: tokens, index. Returns bool.
def _is_param_shadow(tokens, index: int) -> bool:
    """True when tokens[index] sits in a parameter list.

    The enclosing (...) group must close into ``=>`` or a body
    ``{`` opened by a function/method name; a condition group
    (if/for/while/...) or a call argument group is a read.
    """
    depth, open_index = 0, None
    for pos in range(index - 1, -1, -1):
        if tokens[pos] == ("punct", ")"):
            depth += 1
        elif tokens[pos] == ("punct", "("):
            if depth == 0:
                open_index = pos
                break
            depth -= 1
        elif tokens[pos] == ("punct", ";") and depth == 0:
            break
    if open_index is None:
        return False
    depth, close_index = 0, None
    for pos in range(open_index, len(tokens)):
        if tokens[pos] == ("punct", "("):
            depth += 1
        elif tokens[pos] == ("punct", ")"):
            depth -= 1
            if depth == 0:
                close_index = pos
                break
    if close_index is None or close_index + 1 >= len(tokens):
        return False
    after = tokens[close_index + 1]
    if after == ("punct", "=>"):
        return True  # (..., name, ...) => ... : parameter list
    if after != ("punct", "{"):
        return False
    before = tokens[open_index - 1] if open_index else (None, None)
    # function name(...) { / method(...) { declare parameters;
    # if/for/while/switch/with (...) { read the name.
    return before[0] == "ident" and before[1] not in (
        "if", "for", "while", "switch", "with", "catch")


# Called by _biome_false_idiom. Inputs: lines, line, name. Returns bool.
def _unused_read_before_reassign(lines: list[str], line: int,
                                 name: str) -> bool:
    """True when `name` is genuinely read after its declaration,
    before any plain reassignment/redeclaration, inside the
    block that contains the declaration (round 3 phase 2e).

    Biome misses this when the var is later redeclared in the
    same function: it attributes the read to the second
    declaration and calls the first unused, although the first
    value is read before the second assignment overwrites it.
    Conservative in the other direction: a read only after a
    plain ``name = ...`` reassignment, a read in a sibling
    block/function, a same-name parameter shadowing it, or a
    mere string/property/object-key mention does NOT count, so
    a truly unused variable stays reported.
    """
    if not 1 <= line <= len(lines):
        return False
    depth = 0  # brace depth relative to the declaration line
    # A catch binding lives only inside its catch block, which
    # opens on the declaration line: depth returning to zero
    # ends its scope, unlike a var whose block is the enclosing
    # one (closed by depth going negative).
    catch_scope = bool(re.search(
        rf"\bcatch\s*\([^)]*\b{re.escape(name)}\b", lines[line - 1]))
    in_comment = in_template = False
    for offset, text in enumerate(lines[line - 1:]):
        if in_comment:
            end = text.find("*/")
            if end < 0:
                continue
            text, in_comment = text[end + 2:], False
        if in_template:
            end = text.find("`")
            segment = text if end < 0 else text[:end]
            # Only ${...} interpolations read variables; the
            # template text itself is string content.
            for interp in re.findall(r"\$\{([^}]*)\}", segment):
                if any(kind == "ident" and value == name
                       for kind, value in _js_tokens(interp)):
                    return True
            if end < 0:
                continue
            text, in_template = text[end + 1:], False
        if name not in text and "{" not in text and "}" not in text:
            continue
        tokens = _js_tokens(text)
        start = 0
        if offset == 0:
            # Skip the declaration itself; reads in the rest of
            # the declaration statement still count.
            declared = [pos for pos, (kind, value) in enumerate(tokens)
                        if kind == "ident" and value == name]
            if not declared:
                return False
            start = declared[0] + 1
        for pos in range(start, len(tokens)):
            kind, value = tokens[pos]
            if kind == "punct" and value in ("{", "}"):
                depth += 1 if value == "{" else -1
                if depth < 0 or (catch_scope and depth == 0):
                    return False  # declaration block has closed
                continue
            if kind == "tpl":
                for interp in value:
                    inner = _js_tokens(interp)
                    if any(k == "ident" and v == name and
                           (not i or inner[i - 1] != ("punct", "."))
                           for i, (k, v) in enumerate(inner)):
                        return True
                continue
            if kind != "ident" or value != name:
                continue
            prev = tokens[pos - 1] if pos else (None, None)
            nxt = tokens[pos + 1] if pos + 1 < len(tokens) \
                else (None, None)
            if prev in (("punct", "."), ("punct", "?.")):
                continue  # property name, not the variable
            if prev[0] == "ident" and prev[1] in (
                    "var", "let", "const", "function", "class",
                    "catch"):
                return False  # redeclaration / shadow binding
            if prev == ("punct", "(") and pos >= 2 \
                    and tokens[pos - 2] == ("ident", "catch"):
                return False  # a later catch (name) binding
            if nxt == ("punct", "=>"):
                return False  # arrow parameter shadows it
            if nxt == ("punct", "="):
                # Plain reassignment (or a default/destructuring
                # binding): later reads use the new value, so
                # they cannot prove this declaration was used.
                # Compound assignment (name += ...) is a read
                # and falls through.
                return False
            if nxt == ("punct", ":") and prev in (
                    ("punct", "{"), ("punct", ","), ("punct", ";"),
                    (None, None)):
                continue  # object key or label, not a read
            if prev == ("punct", "{") and pos >= 2 \
                    and tokens[pos - 2][0] == "ident" \
                    and tokens[pos - 2][1] in ("var", "let", "const"):
                return False  # destructuring declaration
            if nxt == ("punct", "(") and prev in (
                    ("punct", "{"), ("punct", ","), ("punct", ";"),
                    ("punct", "}"), (None, None)):
                # Method definition name(...) { ... }, not a call.
                close_depth, close = 0, None
                for scan in range(pos + 1, len(tokens)):
                    if tokens[scan] == ("punct", "("):
                        close_depth += 1
                    elif tokens[scan] == ("punct", ")"):
                        close_depth -= 1
                        if close_depth == 0:
                            close = scan
                            break
                if close is not None and close + 1 < len(tokens) \
                        and tokens[close + 1] == ("punct", "{"):
                    continue
            if _is_param_shadow(tokens, pos):
                return False  # parameter of a nested function
            return True
        # Unterminated block comment / template literal carries
        # into the next line (approximate: a /* or backtick
        # inside a plain string can only make this keep a
        # finding, never drop a true one).
        if text.rfind("/*") > text.rfind("*/"):
            in_comment = True
        if len(re.findall(r"(?<!\\)`", text)) % 2:
            in_template = True
    return False


# Globals a component-local function may reference without
# capturing reactive state.
_JS_GLOBALS = {
    "console", "window", "document", "navigator", "location",
    "localStorage", "sessionStorage", "fetch", "setTimeout",
    "setInterval", "clearTimeout", "clearInterval", "Promise",
    "Math", "JSON", "Date", "Number", "String", "Boolean",
    "Array", "Object", "Map", "Set", "WeakMap", "WeakSet",
    "Error", "TypeError", "RangeError", "RegExp", "Symbol",
    "parseInt", "parseFloat", "isNaN", "isFinite",
    "encodeURIComponent", "decodeURIComponent", "undefined",
    "NaN", "Infinity", "globalThis", "process", "require",
    "module", "exports", "Buffer", "URL", "URLSearchParams",
    "FormData", "Blob", "File", "AbortController",
    "requestAnimationFrame", "cancelAnimationFrame",
    "queueMicrotask", "structuredClone", "crypto", "Intl",
    "TextEncoder", "TextDecoder", "Event", "CustomEvent",
}

_JS_KEYWORDS = {
    "if", "else", "for", "while", "do", "switch", "case",
    "break", "continue", "return", "throw", "try", "catch",
    "finally", "new", "typeof", "instanceof", "in", "of",
    "void", "delete", "yield", "await", "async", "function",
    "class", "extends", "super", "this", "true", "false",
    "null", "const", "let", "var", "import", "export",
    "from", "default", "as", "get", "set", "static",
}


# Called by _hook_deps_text, _missing_dep_stable_local_function. Inputs: text. Returns str.
def _js_strip_strings(text: str) -> str:
    """Blank string/comment contents, keeping template ${...}
    interpolations (they read variables)."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    text = re.sub(r"'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"",
                  '""', text)
    # Template literal: keep only the interpolations.
    # Inputs: match. Returns str.
    def _template(match: re.Match) -> str:
        inner = match.group(0)[1:-1]
        return " " + " ".join(
            re.findall(r"\$\{([^}]*)\}", inner)) + " "
    return re.sub(r"`(?:\\.|[^`\\])*`", _template, text)


# Called by _hook_deps_text, _dynamic_role_supports. Inputs: text, open_pos, opener, closer.
# Returns int | None.
def _balanced_span(text: str, open_pos: int,
                   opener: str, closer: str) -> int | None:
    """Index just past the closer matching text[open_pos]."""
    depth = 0
    for pos in range(open_pos, len(text)):
        if text[pos] == opener:
            depth += 1
        elif text[pos] == closer:
            depth -= 1
            if depth == 0:
                return pos + 1
    return None


# Called by _biome_false_idiom. Inputs: lines, line. Returns str | None.
def _hook_deps_text(lines: list[str], line: int) -> str | None:
    """Dependency-array contents of the hook call at *line*.

    Paren balance bounds the hook call; the deps array is its
    last top-level [...] argument. None when no array is found
    (no deps argument at all, or unprovable).
    """
    text = _js_strip_strings("\n".join(lines[line - 1:line + 200]))
    open_pos = text.find("(")
    if open_pos < 0:
        return None
    end = _balanced_span(text, open_pos, "(", ")")
    if end is None:
        return None
    call = text[open_pos:end]
    # Last [...] group at paren depth 1 (direct hook argument).
    deps = None
    depth = 0
    pos = 0
    stripped = call
    while pos < len(stripped):
        char = stripped[pos]
        if char in "({":
            depth += 1
        elif char in ")}":
            depth -= 1
        elif char == "[" and depth == 1:
            close = _balanced_span(stripped, pos, "[", "]")
            if close is None:
                return None
            deps = call[pos + 1:close - 1]
            pos = close
            continue
        pos += 1
    return deps


# Called by _biome_false_idiom. Inputs: lines, name. Returns bool.
def _missing_dep_stable_local_function(lines: list[str],
                                       name: str) -> bool:
    """True when *name* is an unmemoized function declared in
    this file whose body captures only stable bindings:
    imports, module-scope declarations, useState setters /
    useReducer dispatch (stable by React contract), useRef
    objects, and globals (round 4b).

    Such a function has a new identity every render, so adding
    it to the dependency array would re-run the effect every
    render — Biome's missing-dependency advice is wrong for
    it; the honest fix is useCallback, and with only stable
    captures the effect cannot go stale. A function capturing
    a state value, a prop, or a derived component-scope value
    CAN go stale: not proven, keeps firing. A useCallback/
    useMemo-wrapped function likewise keeps firing (its
    identity is meaningful). Unprovable shapes keep firing.
    """
    text = "\n".join(lines)
    stripped = _js_strip_strings(text)
    decl = re.search(
        rf"(?m)^[ \t]*(?:export\s+)?(?:const|let|var)\s+{name}\s*"
        rf"(?::[^=]+)?=\s*(async\s+)?"
        rf"(?:\(([^()]*)\)|([A-Za-z_$][\w$]*))\s*=>\s*",
        stripped) or re.search(
        rf"(?m)^[ \t]*(?:export\s+)?(?:async\s+)?function\s+"
        rf"{name}\s*\(([^()]*)\)\s*(?::[^{{]+)?",
        stripped)
    if decl is None:
        return False  # prop / import / param: identity matters
    if "=>" in decl.group(0):
        # Arrow form: (async, parenthesised params, bare param).
        params_text = decl.group(2) or decl.group(3) or ""
    else:
        params_text = decl.group(1) or ""
    params = set(re.findall(r"[A-Za-z_$][\w$]*", params_text))
    rest = stripped[decl.end():]
    if rest.lstrip().startswith("{"):
        body_start = decl.end() + (len(rest) - len(rest.lstrip()))
        body_end = _balanced_span(stripped, body_start, "{", "}")
        if body_end is None:
            return False
        body = stripped[body_start:body_end]
    else:
        # Expression body: to the terminating semicolon/newline
        # at bracket depth zero.
        depth = 0
        body = rest
        for pos, char in enumerate(rest):
            if char in "([{":
                depth += 1
            elif char in ")]}":
                if depth == 0:
                    body = rest[:pos]
                    break
                depth -= 1
            elif char == ";" and depth == 0:
                body = rest[:pos]
                break
    # Names declared inside the body are locals, not captures.
    locals_ = set(params)
    for pattern in (
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)",
            r"\bfunction\s+([A-Za-z_$][\w$]*)",
            r"\bcatch\s*\(\s*([A-Za-z_$][\w$]*)",
            r"\bclass\s+([A-Za-z_$][\w$]*)"):
        locals_.update(re.findall(pattern, body))
    for destructure in re.findall(
            r"\b(?:const|let|var)\s*[\[{]([^\]}]*)[\]}]\s*=",
            body):
        locals_.update(re.findall(r"[A-Za-z_$][\w$]*", destructure))
    for arrow_params in re.findall(r"\(([^()]*)\)\s*=>", body):
        locals_.update(re.findall(r"[A-Za-z_$][\w$]*",
                                  arrow_params))
    locals_.update(re.findall(
        r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=>", body))
    # Stable bindings available in the file.
    stable = set(_JS_GLOBALS) | {name}
    # Import bindings, including multi-line named imports
    # (round 4c: the single-line pattern missed every name in
    # an ``import {\n  a,\n  b,\n} from ...`` block, so a
    # function capturing only those imports plus setters was
    # misread as capturing reactive state). The clause cannot
    # cross a semicolon, so it cannot swallow a later
    # statement's ``from``.
    for import_stmt in re.findall(
            r"(?m)^[ \t]*import\s+(?:type\s+)?([^;]*?)\s+from\s",
            stripped, flags=re.S):
        stable.update(re.findall(r"[A-Za-z_$][\w$]*", import_stmt))
    stable.discard("type")
    stable.discard("as")
    # Module-scope declarations (column 0) are not reactive.
    for module_decl in re.finditer(
            r"(?m)^(?:export\s+)?(?:default\s+)?"
            r"(?:const|let|var|function|class|interface|type|"
            r"enum|abstract\s+class)\s+([A-Za-z_$][\w$]*)",
            stripped):
        stable.add(module_decl.group(1))
    # useState setters / useReducer dispatch / useRef objects
    # are stable by React contract.
    for setter in re.finditer(
            r"\[\s*[A-Za-z_$][\w$]*\s*,\s*([A-Za-z_$][\w$]*)\s*\]"
            r"\s*=\s*use(?:State|Reducer)\b", stripped):
        stable.add(setter.group(1))
    for ref in re.finditer(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*"
            r"(?::[^=]+)?=\s*useRef\b", stripped):
        stable.add(ref.group(1))
    # Every free identifier in the body must be stable/local.
    for match in re.finditer(r"[A-Za-z_$][\w$]*", body):
        ident = match.group(0)
        if ident in _JS_KEYWORDS or ident in locals_ \
                or ident in stable:
            continue
        before = body[:match.start()].rstrip()
        after = body[match.end():].lstrip()
        if before.endswith((".", "?.")):
            continue  # property name
        if after.startswith(":") and before.endswith(
                ("{", ",", ";", "(", "?")):
            continue  # object key / label / type annotation
        return False  # captures reactive state/prop/derived
    return True


# Roles that support each aria prop Biome commonly flags.
# Only used to judge whether a dynamic role expression
# evidences a supporting role; an unlisted prop accepts any
# literal role in the expression.
_ARIA_ROLE_SUPPORT = {
    "aria-selected": {"tab", "option", "row", "gridcell",
                      "treeitem", "columnheader", "rowheader"},
    "aria-checked": {"checkbox", "radio", "switch", "option",
                     "treeitem", "menuitemcheckbox",
                     "menuitemradio"},
    "aria-pressed": {"button"},
    "aria-expanded": {"button", "link", "menuitem", "tab",
                      "treeitem", "row", "application",
                      "columnheader", "rowheader"},
    "aria-current": {"link", "button", "tab", "menuitem",
                     "option", "treeitem", "row", "gridcell"},
    "aria-label": {
        "region", "heading", "button", "link", "img",
        "navigation", "main", "complementary", "banner",
        "contentinfo", "form", "search", "dialog",
        "alertdialog", "tab", "menuitem", "option", "switch",
        "checkbox", "radio", "slider", "textbox", "combobox",
        "listbox", "tree", "grid", "table", "article",
        "figure", "group", "toolbar", "menu", "menubar",
        "tablist", "progressbar", "status", "alert", "log",
        "marquee", "timer", "separator", "scrollbar",
        "spinbutton", "treeitem", "row", "gridcell", "cell",
        "columnheader", "rowheader", "list", "listitem",
        "application", "document", "feed", "math", "note",
        "term", "definition", "directory", "presentation",
        "none", "generic"},
}
_ARIA_ROLE_SUPPORT["aria-labelledby"] = \
    _ARIA_ROLE_SUPPORT["aria-label"]
_ARIA_ROLE_SUPPORT["aria-describedby"] = \
    _ARIA_ROLE_SUPPORT["aria-label"]


# Called by _biome_false_idiom. Inputs: tag, lines, message. Returns bool.
def _dynamic_role_supports(tag: str, lines: list[str],
                           message: str) -> bool:
    """True when a dynamic ``role={...}`` expression evidences
    a role supporting the flagged aria prop (round 4b).

    Round 4 dropped every dynamic role, which also silenced a
    bare prop passthrough (``role={accessibilityRole}`` on a
    <button> carrying aria-selected, where a caller passes
    "button" — a real unsupported-aria bug). Suppress only
    when the expression itself names a supporting role: a
    fallback/mapping literal (``?? "region"``, header→heading
    ternary), a destructured default, or a const assignment.
    A bare identifier with no evidenced default keeps firing.
    """
    role = re.search(r"\brole\s*=\s*\{", tag)
    if not role:
        return False
    expr_start = role.end() - 1
    expr_end = _balanced_span(tag, expr_start, "{", "}")
    if expr_end is None:
        return False
    expr = tag[expr_start + 1:expr_end - 1]
    aria = re.search(r"(aria-[\w-]+)", message or "")
    support = _ARIA_ROLE_SUPPORT.get(aria.group(1)) if aria \
        else None

    # Called by _dynamic_role_supports. Inputs: literal. Returns bool.
    def supports(literal: str) -> bool:
        return support is None or literal in support

    literals = re.findall(r"""["']([a-z]+)["']""", expr)
    if any(supports(literal) for literal in literals):
        # A mapping/fallback naming a supporting role: the
        # rendered role is not statically the implicit one
        # Biome judged. (A bare passthrough branch alongside
        # it is the caller's contract, as in round 4.)
        return True
    bare = re.fullmatch(r"\s*([A-Za-z_$][\w$]*)\s*", expr)
    if bare:
        text = "\n".join(lines)
        name = bare.group(1)
        # Destructured/parameter default or const assignment
        # naming a supporting role.
        for default in re.finditer(
                rf"\b{name}\s*(?::[^=,}}]+)?=\s*[\"']([a-z]+)[\"']",
                text):
            if supports(default.group(1)):
                return True
    return False


# Called by _parse_biome. Inputs: rule_id, message, rel_path, line, root. Returns bool.
def _biome_false_idiom(rule_id: str, message: str, rel_path: str,
                       line: int, root: Path) -> bool:
    """True for proven-false Biome hits on JS idioms Biome misreads.

    - noGlobalAssign on CommonJS ``exports``/``module``: those are
      wrapper parameters in .js/.cjs files, not globals.
    - noDuplicateTestHooks where the hook name is locally bound
      (``var after = require('after')``): the calls are to the local
      function, not a test-framework hook. A real duplicate hook
      (name not bound anywhere in the file) is kept.
    - Round 2: 'use strict' in CommonJS (it enables strict mode),
      the safe Object.prototype.<m>.call form, destructured
      Object.prototype members (not globals), the chained
      module.exports export idiom, documented enum aliases, and
      Biome's var-redeclaration scope bug (unused / used-before-
      declaration on a redeclared, actually-used var).
    """
    rule_name = rule_id.rsplit("/", 1)[-1]
    if rule_name == "noTemplateCurlyInString":
        # A ${name} placeholder inside a plain string whose name
        # is defined nowhere in the file is a deliberate
        # template for a later substitution pass (doc
        # generators emit '${entryHref}' for the renderer to
        # fill), not a forgotten backtick. When any placeholder
        # root IS defined in the file (variable, parameter,
        # import), the string was meant to interpolate it: a
        # real bug, kept at Medium. Unprovable (no placeholder
        # on the flagged line, unreadable file) is kept.
        flagged = _flagged_line(root, rel_path, line)
        lines = _file_lines(root, rel_path)
        # Phase 2e: the string is the template source handed to
        # a template compiler (_.template('1${value}3')), so the
        # placeholder is deliberate even when its name is a
        # defined variable. Checked first because the second
        # lodash shape ('${"{" + value + "\\}"}') has no plain
        # placeholder root for the defined-name test below.
        if lines and _is_template_compile_arg(flagged, lines, line):
            return True
        roots = re.findall(
            r"\$\{\s*([A-Za-z_$][\w$]*)", flagged)
        if not roots or not lines:
            return False
        text = "\n".join(lines)
        for name in roots:
            defined = re.search(
                rf"\b(?:var|let|const|function|class)\s+{name}\b"
                rf"|\bimport\b[^;]*\b{name}\b"
                rf"|\bcatch\s*\(\s*{name}\b"
                rf"|\bfunction\s*\w*\s*\([^)]*\b{name}\b"
                rf"|\([^)]*\b{name}\b[^)]*\)\s*=>"
                rf"|(?:^|[(,=]\s*){name}\s*=>"
                rf"|\{{[^}}]*\b{name}\b[^}}]*\}}\s*=",
                text)
            if defined:
                return False
        return True
    if rule_name == "noGlobalAssign":
        if Path(rel_path).suffix.lower() not in (".js", ".cjs"):
            return False
        named = re.search(r"`([A-Za-z_$][\w$]*)`", message or "")
        if named:
            return named.group(1) in ("exports", "module")
        line_text = _flagged_line(root, rel_path, line)
        return bool(re.search(r"\b(exports|module\.exports)\s*=", line_text))
    if rule_name == "noDuplicateTestHooks":
        named = re.search(r"`([A-Za-z_$][\w$]*)`", message or "")
        hook = named.group(1) if named and named.group(1) in _HOOK_NAMES \
            else None
        if hook is None:
            line_text = _flagged_line(root, rel_path, line)
            call = re.search(r"\b(" + "|".join(_HOOK_NAMES) + r")\s*\(",
                             line_text)
            hook = call.group(1) if call else None
        if hook is None:
            return False
        text = "\n".join(_file_lines(root, rel_path))
        if not text:
            return False  # cannot prove it false: keep
        bound = re.search(
            rf"\b(?:var|let|const|function)\s+{hook}\b"
            rf"|\b{hook}\s*=\s*require\s*\("
            rf"|\bimport\b[^;]*\b{hook}\b"
            rf"|\{{[^}}]*\b{hook}\b[^}}]*\}}\s*=\s*require\s*\(",
            text)
        return bound is not None
    if rule_name == "noUnknownTypeSelector":
        # Custom elements are valid type selectors: a hyphenated
        # element name is a custom element by definition, and a
        # single-word selector that appears as a tag in the
        # project's own HTML is a framework root element (round
        # 3: Blazor <app> in wwwroot/index.html). A selector that
        # matches no tag anywhere stays (capped Low above).
        flagged_line = _flagged_line(root, rel_path, line)
        selector = re.match(r"\s*([A-Za-z][\w-]*)", flagged_line)
        if not selector:
            named = re.search(r"`([A-Za-z][\w-]*)`", message or "")
            selector = named
        if not selector:
            return False
        element = selector.group(1).lower()
        if "-" in element:
            return True  # custom element name
        tag_re = re.compile(rf"<{re.escape(element)}[\s>/]",
                            re.IGNORECASE)
        checked = 0
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames
                           if d not in _MANIFEST_PRUNE_DIRS
                           and d not in ("dist", "build")]
            for filename in filenames:
                if not filename.lower().endswith(
                        (".html", ".htm", ".cshtml", ".razor",
                         ".vue", ".svelte")):
                    continue
                checked += 1
                if checked > 500:
                    return False
                try:
                    text = (Path(dirpath) / filename).read_text(
                        encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if tag_re.search(text):
                    return True  # framework root element in use
        return False
    # --- round 4 proven-false idioms -------------------------------
    if rule_name == "useExhaustiveDependencies":
        # Extra trigger dependencies are a legitimate idiom: a
        # dep listed precisely so the effect re-runs when it
        # changes (attempt / reloadNonce / view counters) is not
        # a bug, however unnecessary Biome finds it (round 4:
        # 17/17 false). The missing-dependency variant is the
        # real bug class and keeps firing — unless the developer
        # already suppressed it with the standard ESLint comment
        # (12 intentional omissions carried
        # ``eslint-disable react-hooks/exhaustive-deps`` plus an
        # explanation; CodeScope must honour in-code suppressions
        # for the corresponding rule, next-line, same-line,
        # inside-the-hook, and file-level forms).
        if "more dependencies than necessary" in (message or ""):
            return True
        lines = _file_lines(root, rel_path)
        if not lines or line < 1:
            return False
        # Round 4b missing-dependency mechanisms (both proven
        # from the code, never assumed):
        missing = re.search(
            r"dependency on `?([A-Za-z_$][\w$]*)`?",
            message or "")
        if missing:
            dep_name = missing.group(1)
            # (b) i18n `t` while `i18n.language` is already a
            # dependency: the effect re-runs exactly when the
            # language (and therefore t's output) changes.
            if dep_name == "t":
                deps = _hook_deps_text(lines, line)
                text = "\n".join(lines)
                translation = re.search(
                    r"\{([^}]*)\}\s*=\s*useTranslation\s*\(",
                    text)
                if deps is not None \
                        and re.search(r"\bi18n\.language\b", deps) \
                        and translation \
                        and re.search(r"\bt\b", translation.group(1)) \
                        and re.search(r"\bi18n\b",
                                      translation.group(1)):
                    return True
            # (a) Unmemoized local function capturing only
            # stable bindings: adding it would re-run the
            # effect every render and it cannot go stale.
            if _missing_dep_stable_local_function(lines, dep_name):
                return True
        suppression = re.compile(
            r"eslint-disable(?:-next-line|-line)?\b[^*\n]*"
            r"react-hooks/exhaustive-deps")
        # File-level disable above the hook, not re-enabled.
        above = lines[:line - 1]
        disabled_at = [i for i, text in enumerate(above)
                       if suppression.search(text)
                       and "eslint-disable-next-line" not in text
                       and "eslint-disable-line" not in text]
        if disabled_at and not any(
                "eslint-enable" in text
                and "react-hooks/exhaustive-deps" in text
                for text in above[disabled_at[-1]:]):
            return True
        # Same line, the line above (disable-next-line), and
        # anywhere inside the hook up to its dependency array
        # closing — bounded by the next hook call so a later
        # hook's suppression cannot silence this one.
        if line >= 2 and suppression.search(lines[line - 2]):
            return True  # eslint-disable-next-line above the hook
        # Scan the hook call itself: parenthesis balance from
        # the flagged line bounds it, so a neighbouring hook's
        # suppression (or its disable-next-line comment) cannot
        # silence this one.
        depth = 0
        seen_open = False
        for index in range(line - 1, min(len(lines), line + 200)):
            text = lines[index]
            if suppression.search(text):
                return True
            depth += text.count("(") - text.count(")")
            seen_open = seen_open or "(" in text
            if seen_open and depth <= 0:
                break  # hook call closed
        return False
    if rule_name in ("useValidAnchor", "noNoninteractiveTabindex",
                     "useAriaPropsSupportedByRole",
                     "noReactNativeRawText"):
        lines = _file_lines(root, rel_path)
        if not lines or line < 1:
            return False
        # The flagged element's opening tag, which may span
        # lines: from the flagged line through its closing ">".
        tag_lines = []
        for text in lines[line - 1:line + 8]:
            tag_lines.append(text)
            if ">" in text:
                break
        tag = "\n".join(tag_lines)
        if rule_name == "useValidAnchor":
            # A skip link href="#main-content" whose target id
            # exists in the same file is canonical anchor use,
            # not a button substitute (round 4). An anchor with
            # no href, a bare "#", or a missing target keeps
            # firing.
            href = re.search(
                r"""href\s*=\s*(?:\{\s*)?["']#([\w-]+)["']""", tag)
            if href:
                target = re.escape(href.group(1))
                text = "\n".join(lines)
                return bool(re.search(
                    rf"""id\s*=\s*(?:\{{\s*)?["']{target}["']""",
                    text))
            return False
        if rule_name == "noNoninteractiveTabindex":
            # tabIndex={0} + role="region" + an accessible name
            # is the keyboard-focusable scroll-region pattern —
            # correct a11y, not a tab-stop on a static element
            # (round 4). Without the region role or the name it
            # keeps firing.
            return bool(
                re.search(r"tabIndex\s*=\s*(?:\{\s*0\s*\}|[\"']0[\"'])",
                          tag)
                and re.search(
                    r"""role\s*=\s*(?:\{\s*)?["']region["']""", tag)
                and re.search(r"aria-(?:label|labelledby)\s*=", tag))
        if rule_name == "useAriaPropsSupportedByRole":
            # Biome judged the aria prop against the element's
            # IMPLICIT role, but a dynamic role={...} naming a
            # supporting role (a prop defaulting to "region", a
            # header->heading mapping) means the rendered role
            # is not statically the one Biome assumed (round
            # 4). Round 4b: a BARE passthrough
            # (role={accessibilityRole} on a <button> with
            # aria-selected, caller passing "button") evidences
            # no supporting role and keeps firing, as do a
            # static role and no role at all.
            return _dynamic_role_supports(tag, lines, message)
        # noReactNativeRawText: text inside a custom wrapper
        # component whose name ends in Text (ThemedText renders
        # RN Text) is not raw text outside a Text tag — Biome
        # only recognises the literal <Text> (round 4). Text in
        # a View/other component keeps firing.
        wrapper = re.compile(r"<([A-Z][A-Za-z0-9]*Text)\b")
        flagged_text = lines[line - 1] if line <= len(lines) else ""
        named = wrapper.search(flagged_text)
        if named and named.group(1) != "Text":
            return True
        for text in reversed(lines[max(0, line - 5):line - 1]):
            named = wrapper.search(text)
            if named and named.group(1) != "Text" \
                    and f"</{named.group(1)}>" not in text:
                return True
            if re.search(r"</[A-Z][A-Za-z0-9]*>", text):
                break
        return False
    # --- round 2 proven-false idioms -------------------------------
    flagged = _flagged_line(root, rel_path, line)
    if rule_name == "noRedundantUseStrict":
        # In CommonJS the directive ENABLES strict mode; only in
        # ESM (strict by default) is it redundant (kept, Low).
        return not _is_es_module(rel_path, root)
    if rule_name == "noPrototypeBuiltins":
        # Object.prototype.<m>.call(obj, ...) is the safe form the
        # rule itself recommends; direct obj.<m> stays reported.
        return bool(re.search(
            r"Object\.prototype\.\w+\.(?:call|apply|bind)\s*\(",
            flagged))
    if rule_name == "noShadowRestrictedNames":
        if "Object.prototype" in flagged:
            return True  # destructured/aliased prototype member
        named = re.search(r"`([A-Za-z_$][\w$]*)`", message or "")
        if named:
            return named.group(1) in _PROTOTYPE_MEMBERS
        declared = re.search(
            r"\b(?:const|let|var|function)\s+([A-Za-z_$][\w$]*)"
            r"|\{\s*([A-Za-z_$][\w$]*)"
            r"|\(\s*([A-Za-z_$][\w$]*)\s*[,)]", flagged)
        if declared:
            name = next(g for g in declared.groups() if g)
            if name in _PROTOTYPE_MEMBERS:
                return True
        # A prototype member bound as a parameter later in the
        # parameter list: (value, constructor, props) => ...
        params = re.search(r"\(([^()]*)\)\s*=>|function\s*\w*\s*"
                           r"\(([^()]*)\)", flagged)
        if params:
            names = re.findall(r"[A-Za-z_$][\w$]*",
                               params.group(1) or params.group(2) or "")
            return any(name in _PROTOTYPE_MEMBERS for name in names)
        return False
    if rule_name == "noAssignInExpressions":
        # Canonical CommonJS chained export:
        # var app = module.exports = express();
        return bool(re.search(
            r"\b(?:var|let|const)\s+[\w$]+\s*="
            r"(?:\s*(?:module\.exports|exports(?:\.[\w$]+)?)\s*=)+"
            r"|^\s*(?:module\.exports|exports\.[\w$]+)\s*=\s*"
            r"[\w$]+\s*=[^=]", flagged))
    if rule_name == "noDuplicateEnumValues":
        # Documented alias (deprecated/renamed value kept for
        # compatibility) is deliberate API, not a copy-paste bug.
        lines = _file_lines(root, rel_path)
        above = "\n".join(lines[max(0, line - 5):line - 1])
        return bool(re.search(
            r"//|/\*|\*", above) and re.search(
                r"\b(alias|deprecated|renamed|formerly|compat)",
                above, re.IGNORECASE))
    if rule_name in ("noUnusedVariables",
                     "noInvalidUseBeforeDeclaration"):
        # Biome scope bug around var redeclaration (round 2):
        # `var x = ...; use(x); ... var x = ...` reported x unused
        # and used-before-declaration. Proven false when the name
        # is var-redeclared (or parameter + var) AND actually used.
        lines = _file_lines(root, rel_path)
        if not lines:
            return False
        if rule_name == "noUnusedVariables":
            # Phase 2e: read-before-reassign. The flagged
            # declaration (often a continuation declarator with
            # no var keyword on its own line) is read in the
            # same block before a later redeclaration overwrites
            # it; Biome attributes that read to the second
            # declaration. A genuine read proves it used.
            name = _flagged_unused_name(message, flagged)
            if name and _unused_read_before_reassign(
                    lines, line, name):
                return True
        text = "\n".join(lines)
        if rule_name == "noUnusedVariables":
            declared = re.search(r"\bvar\s+([A-Za-z_$][\w$]*)", flagged)
            if not declared:
                return False
            name = declared.group(1)
            declarations = len(re.findall(rf"\bvar\s+{name}\b", text))
            uses = len(re.findall(rf"\b{name}\b", text)) - declarations
            return declarations >= 2 and uses >= 1
        for name in set(re.findall(r"[A-Za-z_$][\w$]*", flagged)):
            decl_lines = [i for i, text_line in enumerate(lines, 1)
                          if re.search(rf"\bvar\s+{name}\b", text_line)]
            if not decl_lines:
                continue
            param_lines = [i for i, text_line in enumerate(lines, 1)
                           if re.search(
                               rf"function\s*\w*\s*\([^)]*\b{name}\b"
                               rf"|\([^)]*\b{name}\b[^)]*\)\s*=>",
                               text_line)]
            # Parameter + var of the same name is ONE binding,
            # bound from function entry: uses before the var
            # statement are not use-before-declaration.
            if any(p < line and any(p <= d <= p + 40
                                    for d in decl_lines)
                   for p in param_lines):
                return True
            if min(decl_lines) < line and len(decl_lines) >= 2:
                return True
        return False
    return False


# Translate biome report fields into project-relative findings for the common review queue.
def _parse_biome(data: dict, root: Path) -> list[Finding]:
    """Parse Biome 2.6.9 `--reporter=json` output (verified 2026-12-01).

    Real shape (one JSON object, ``diagnostics`` list): each diagnostic
    has ``severity`` ("error" / "warning" / "information"), ``message``
    (the human-readable text), ``category`` (the full rule path, e.g.
    "lint/correctness/noUnusedVariables" — that IS the rule id), and
    ``location`` with ``path`` as a plain string and
    ``start``/``end`` as {"line": ..., "column": ...}. There is NO
    "description" field and NO location.line/column or span/sourceCode
    fields — the old parser read those, so every Biome finding came
    out with line 0 and the rule id as its message. The span fallback
    is kept only for older/other shapes.

    Noise control (measured on 5 real projects, 2026-12-01): Biome
    also lints documentation, so its findings on .md/.svg/.yaml/.yml/
    .html files are dropped. Pure formatting findings ("format") are
    dropped entirely: they carry no line number (line 0), one per
    file, with only the generic message "Formatter would have
    printed the following content" — no code-quality signal, and
    formatting is fixed mechanically by `biome check --write`.
    Real lint findings on code files are kept, at category-capped
    severity (see _BIOME_CATEGORY_CAPS; 2026-12-12 audit).

    Style rules dropped too (measured on 12 real projects,
    2026-12-01): every ``lint/style/*`` diagnostic is a style
    preference, not a defect — ``noNonNullAssertion`` alone fired
    172 times on ky, a codebase that uses ``!`` deliberately
    throughout, drowning its real findings. ``lint/correctness``,
    ``lint/suspicious``, ``lint/security``, ``lint/complexity`` and
    ``assist/*`` findings are kept at Low (mechanical, not defects).

    Documentation assets dropped too (measured on the same 12
    projects, fix round 3): Biome also lints the JavaScript/CSS
    that ships as documentation — commons-cli's 32 remaining
    findings were all in ``src/site/resources/images/svg/`` (the
    Maven-site diagram scripts), fmt's last one in ``doc/fmt.js``,
    requests' two in ``docs/_static/custom.css``. A file under a
    ``doc`` / ``docs`` / ``site`` directory is documentation, not
    the project's source, so its lint is dropped. Real source and
    test files (ky's ``source/`` and ``test/``, meow's, chalk's,
    ``is``'s) sit in no such directory and are unaffected.
    """
    findings: list[Finding] = []
    parse_seen: dict[str, int] = {}
    parse_counts: dict[str, int] = {}
    for diag in data.get("diagnostics") or []:
        category_field = diag.get("category") or ""
        code = diag.get("code") or ""
        rule_id = f"{category_field}/{code}" if code else (category_field or "biome")
        if rule_id == "format":
            continue  # pure formatting: no signal, dropped (see docstring)
        if rule_id.startswith("lint/style/"):
            continue  # style preference, not a defect (see docstring)
        loc = diag.get("location") or {}
        path = ""
        line, col = 0, 0
        if isinstance(loc.get("path"), dict):
            path = loc["path"].get("file") or ""
        elif isinstance(loc.get("path"), str):
            path = loc["path"]
        rel_path = _rel(path, root)
        if Path(rel_path).suffix.lower() in {".md", ".svg", ".yaml", ".yml", ".html"}:
            continue  # documentation / assets, not code
        if set(Path(rel_path).parts) & _BIOME_DOC_DIRS:
            continue  # documentation asset, not project source (see docstring)
        start = loc.get("start") or {}
        if isinstance(start, dict):
            try:
                line = int(start.get("line") or 0)
                col = int(start.get("column") or 0)
            except (TypeError, ValueError):
                line, col = 0, 0
        if line == 0:
            # Older/alternate shape: flat line/column on the location.
            try:
                line = int(loc.get("line") or 0)
                col = int(loc.get("column") or 0)
            except (TypeError, ValueError):
                line, col = 0, 0
        if line == 0 and loc.get("span") and loc.get("sourceCode"):
            # Biome spans are byte offsets into the file's source text.
            span = loc["span"]
            try:
                line = loc["sourceCode"][: int(span[0])].count("\n") + 1
            except (TypeError, ValueError, IndexError):
                line = 0
        message = diag.get("message") or diag.get("description") or rule_id
        if _biome_false_idiom(rule_id, message, rel_path, line, root):
            continue  # proven-false idiom (see _biome_false_idiom)
        # Parse/IO errors in test-fixture DATA drop (phase 2b):
        # intentionally invalid fuzz/NBSP resources and
        # placeholder static assets are the fixture, not a
        # defect. Test SOURCE that does not parse stays Low
        # below; production stays Critical.
        if rule_id.startswith(("parse", "fs/")) \
                and is_fixture_data_path(rel_path):
            continue
        severity = _biome_severity(rule_id, diag.get("severity"),
                                   rel_path, line, root)
        context = path_context(rel_path)
        if context is not None:
            message += _context_label(context, "Low", severity)
            severity = _cap_severity(severity, "Low")
        # Parse / IO errors: at most ONE finding per file (round
        # 3: thousands of per-character parse errors on one
        # unparseable file). A production file that does not
        # parse stays Critical — once.
        if rule_id.startswith(("parse", "fs/")):
            if rel_path in parse_seen:
                parse_counts[rel_path] += 1
                continue
            parse_seen[rel_path] = len(findings)
            parse_counts[rel_path] = 0
        if rule_id.startswith("parse"):
            # Canonical SYNTAX identity (phase 2b): dedups with
            # the own SYNTAX rule at the same file:line instead
            # of double-reporting one unparseable file.
            findings.append(Finding(
                tool="biome", rule_id="SYNTAX", category="error",
                severity=severity, file=rel_path, line=line, col=col,
                message=syntax_message(rel_path, line, message),
                fix="Fix the syntax error so the file parses.",
                safe_fix=False,
            ))
            continue
        findings.append(Finding(
            tool="biome", rule_id=rule_id,
            category="security" if rule_id.startswith("lint/security/")
            else ("error" if severity in ("Critical", "High") else "warning"),
            severity=severity, file=rel_path, line=line, col=col,
            message=message,
            fix="Run `biome check --write` to apply safe fixes.",
            safe_fix=False,
        ))
    for rel_path, suppressed in parse_counts.items():
        if suppressed:
            finding = findings[parse_seen[rel_path]]
            finding.message += (
                f" ({suppressed} further parse error"
                f"{'s' if suppressed != 1 else ''} in this file "
                f"suppressed.)")
    return findings


_LIZARD_LOC_RE = re.compile(r"^(.*)@(\d+)-(\d+)@(.+)$")


# Called by _parse_lizard_csv, _parse_lizard_xml. Inputs: func_name, ccn, rel_path, line, root.
# Returns Finding.
def _lizard_finding(func_name: str, ccn: float, rel_path: str,
                    line: int, root: Path) -> Finding:
    """Complexity finding with an honest severity scale (round 2).

    Flat Medium made CCN 16 (a test closure) equal to CCN 53
    (production parser): CCN 16-19 is Low (marginally over the
    threshold — switch/character-class dispatch inflates it),
    CCN >= 20 stays Medium, and test/example/docs context caps
    at Low with a label like every other tool.
    """
    severity = "Medium" if ccn >= 20 else "Low"
    context = _file_context(root, rel_path)
    label = ""
    if context is not None:
        label = _context_label(context, "Low", severity)
        severity = _cap_severity(severity, "Low")
    # Whole-file IIFE wrapper (round 3): Lizard reports the
    # file-scope immediately-invoked function as one function
    # with the whole file's CCN. It is not a splittable function
    # — the complexity belongs to the named functions inside,
    # which Lizard reports separately — so cap at Low. A named
    # complex function keeps Medium.
    flagged = _flagged_line(root, rel_path, line).strip()
    if re.match(r";?\s*\(?\s*(?:async\s+)?function\s*\(", flagged) \
            or re.match(r";?\s*\(\s*(?:async\s*)?\([^)]*\)\s*=>",
                        flagged) \
            or re.match(r"!\s*function\s*\(", flagged):
        if not label:
            label = _cap_label("file-scope IIFE wrapper", "Low",
                               severity)
        severity = _cap_severity(severity, "Low")
    return Finding(
        tool="lizard", rule_id="CCN", category="complexity",
        severity=severity, file=rel_path, line=line, col=0,
        message=f"Function '{func_name}' has cyclomatic complexity "
                f"{int(ccn)} (threshold 15).{label}",
        fix=f"Split '{func_name}' into smaller functions.",
        safe_fix=False,
    )


# Translate lizard csv report fields into project-relative findings for the common review queue.
# Called by _parse_lizard. Inputs: text, root. Returns list[Finding].
def _parse_lizard_csv(text: str, root: Path) -> list[Finding]:
    """Parse `lizard --csv` output (verified 2026-12-01).

    Lizard's CSV has NO header row — the first row is data — so
    csv.DictReader silently ate the first function and found no
    "ccn"/"location" columns at all (0 findings). Columns are
    positional: NLOC, CCN, tokens, params, length, location
    ("func@start-end@file"), file, function, long name, start line,
    end line. A header row is skipped if one is ever present.
    """
    findings: list[Finding] = []
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 6:
            continue
        if row[1].strip().lower() == "ccn" or row[0].strip().lower() == "nloc":
            continue  # header row, if present
        try:
            ccn = float(row[1])
        except ValueError:
            continue
        if ccn <= 15:
            continue
        loc = row[5] or ""
        m = _LIZARD_LOC_RE.match(loc)
        if m:
            func_name, start, _end, file_path = m.groups()
        else:
            func_name, start, file_path = row[7] if len(row) > 7 else loc, \
                row[9] if len(row) > 9 else 0, row[6] if len(row) > 6 else loc
        findings.append(_lizard_finding(
            func_name, ccn, _rel(file_path, root),
            int(start) if str(start).isdigit() else 0, root))
    return findings


# Translate lizard xml report fields into project-relative findings for the common review queue.
# Called by _parse_lizard. Inputs: text, root. Returns list[Finding].
def _parse_lizard_xml(text: str, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        xml_root = ET.fromstring(text)
    except ET.ParseError:
        return findings
    for measure in xml_root.iter("measure"):
        if measure.get("type") != "CyclomaticComplexity":
            continue
        for item in measure.iter("item"):
            try:
                ccn = float(item.get("value") or 0)
            except ValueError:
                continue
            if ccn <= 15:
                continue
            name = item.get("name") or ""
            # XML item names look like "func(...) at file.py:12".
            m = re.search(r"at\s+(.+):(\d+)\s*$", name)
            file_path, line = (m.group(1), int(m.group(2))) if m else ("", 0)
            func_name = name.split("(")[0].strip()
            findings.append(_lizard_finding(
                func_name, ccn, _rel(file_path, root), line, root))
    return findings


# Translate lizard report fields into project-relative findings for the common review queue.
# Called by normalize. Inputs: raw_stdout, root. Returns list[Finding].
def _parse_lizard(raw_stdout: str, root: Path) -> list[Finding]:
    text = (raw_stdout or "").strip()
    if not text:
        return []
    if text.startswith("<"):
        return _parse_lizard_xml(text, root)
    return _parse_lizard_csv(text, root)


# Duplication is only meaningful between code files. jscpd scans
# everything — translation files (.po), docs (.md/.rst) and test files
# produced 927 of bottle's 1,676 findings, drowning the real errors.
_CODE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".c", ".h",
    ".cpp", ".cc", ".cs", ".rb", ".php", ".swift", ".kt", ".kts", ".scala", ".rs",
}


# Called by path_context, _parse_jscpd. Inputs: rel_path. Returns bool.
def _is_test_file(rel_path: str) -> bool:
    """True for test files.

    Conventions across languages, not just Python/JS: Go test files
    end in ``_test.go`` (cobra's 189 jscpd findings were all in
    ``*_test.go`` files at the repo root, which the old rule missed),
    Java/PHP/C# tests end in ``Test``/``Tests`` (``FooTest.java``,
    ``FooTest.php``, ``FooTests.cs``), Kotlin/Gradle test sources
    live in ``*Test`` directories (``commonTest``, ``jvmTest``).
    """
    parts = Path(rel_path).parts
    if any(part in {"test", "tests", "spec", "__tests__"} for part in parts):
        return True
    if any(part.endswith(("Test", "Tests")) for part in parts):
        return True
    name = Path(rel_path).name
    stem = Path(rel_path).stem
    return (
        name.startswith("test_")
        or name.endswith("_test.py")
        or ".test." in name
        or ".spec." in name
        or stem.endswith(("_test", "Test", "Tests"))
    )


# Leading lines that are file-opening boilerplate, not code: the
# `<?php` tag, `declare(strict_types=1)`, a `namespace`/`package`
# declaration, and `use`/`using`/`import` lines (including the bare
# quoted paths inside a Go `import (...)` block).
_BOILERPLATE_PREFIXES = (
    "<?php", "<?", "declare(", "namespace ", "namespace;",
    "package ", "import ", "from ", "use ", "using ", "#include",
)
# A line that is only a comment marker or a comment: `#`, `//`,
# `/*`, `*` (continuation lines of a block comment), `-->`, and
# Python docstring quotes. Plain-text continuation lines inside a
# `/* ... */` header (Apache-style) carry no marker at all — they
# are caught by the block-comment tracking in
# _leading_boilerplate_lines, not by this prefix list.
_COMMENT_PREFIXES = (
    "#", "//", "/*", "*", "*/", "<!--", "-->", '"""', "'''",
)
# One quoted import path, optionally with an alias: `"bytes"`,
# `pflag "github.com/spf13/pflag"`.
_IMPORT_PATH_RE = re.compile(r'^[A-Za-z_.$]*\s*"[^"]*"\s*,?\s*$')
# Block-comment openers whose continuation lines have no marker:
# `/* ... */` (C/Java/Go/JS/PHP/CSS) and Python `"""`/`'''`.
_BLOCK_OPENERS = ("/*", '"""', "'''")
_BLOCK_CLOSERS = {"/*": "*/", '"""': '"""', "'''": "'''"}


# Called by _clone_line_kinds, _leading_boilerplate_lines. Inputs: stripped. Returns bool.
def _is_boilerplate_line(stripped: str) -> bool:
    """True if one leading line is blank, a comment, or a file-opening
    statement (see _BOILERPLATE_PREFIXES)."""
    if not stripped:
        return True
    s = stripped.lstrip("\ufeff")  # a UTF-8 BOM before `// Copyright`
    return (
        s.startswith(_COMMENT_PREFIXES)
        or s.startswith(_BOILERPLATE_PREFIXES)
        or bool(_IMPORT_PATH_RE.match(s))
    )


# Called by _is_header_duplicate. Inputs: path. Returns int.
def _leading_boilerplate_lines(path: Path) -> int:
    """How many leading lines of *path* are all file-opening boilerplate.

    Counts from line 1 while every line is blank, a comment, or a
    file-opening statement, tracking multi-line block comments whose
    continuation lines carry no comment marker (the Apache license
    header in every Java/Go/C# file). Stops at the first real code
    line. Returns 0 when the file cannot be read, so a duplicate
    there is kept, never silently dropped.
    """
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 0
    count = 0
    in_block: str | None = None
    for line in lines:
        stripped = line.strip()
        if in_block is not None:
            count += 1
            if _BLOCK_CLOSERS[in_block] in stripped:
                in_block = None
            continue
        if not _is_boilerplate_line(stripped):
            break
        count += 1
        s = stripped.lstrip("\ufeff")
        # Only an opener at the START of the line opens a block: a
        # `/*` mentioned inside a `#` comment must not swallow the
        # lines below it into the header region.
        for opener in _BLOCK_OPENERS:
            if s.startswith(opener):
                rest = s[len(opener):]
                if _BLOCK_CLOSERS[opener] not in rest:
                    in_block = opener
                break
    return count


# Called by _parse_jscpd. Inputs: first_rel, first_start, first_end, second_rel, second_start,
# second_end, root. Returns bool.
def _is_header_duplicate(first_rel: str, first_start: int,
                         first_end: int, second_rel: str,
                         second_start: int, second_end: int,
                         root: Path) -> bool:
    """True when the duplicated block lies entirely inside the leading
    boilerplate region (license header + imports) of BOTH files.

    Every file in a project carries the same license header, so
    jscpd reports it as "duplicated code" once per file pair — 230
    of Slim's 342 findings, 75 of commons-cli's 156, 48 of zlib's
    179. That is not duplication worth reporting: no logic is shared
    and nothing can drift apart. A block that reaches any real code
    line in either file is kept. Each side uses its OWN end line
    from the jscpd report (phase 2b): the claimed ``lines`` is
    one side's span, and applying it to both sides inflated
    shifted-window clones into spans neither side occupies.
    """
    if first_start < 1 or second_start < 1:
        return False
    return (
        first_end <= _leading_boilerplate_lines(root / first_rel)
        and second_end <= _leading_boilerplate_lines(root / second_rel)
    )


# Clone severity scale (round 2): Medium only for substantial
# duplication — at least 8 SUBSTANTIVE (executable) lines, or a
# >=10-line clone with at least 5 substantive lines (comment- or
# signature-heavy logic clones). Calibration from the verified
# repos: 6-7 line clones and 8-10 line middleware skeletons
# (<=5 substantive) were honestly Low; >=10 line logic clones and
# a 42-line copied method honestly Medium; docstring/signature
# parity clones of any length Low (few substantive lines).
_JSCPD_MEDIUM_SUBSTANTIVE = 8
_JSCPD_MEDIUM_LINES = 10
_JSCPD_MEDIUM_LINES_SUBSTANTIVE = 5

_DECLARATION_RE = re.compile(
    r"^(?:async\s+def|def|class|func|function|interface|enum|struct|"
    r"trait|impl|type\s+\w+\s*=|"
    r"(?:public|private|protected|internal|static|final|abstract|"
    r"override|virtual|sealed|readonly|async|export|declare|"
    r"pub(?:\([^)]*\))?)\b[^=;]*[({;:]?\s*$|"
    r"export\s+(?:default\s+)?(?:class|function|const|let|var|"
    r"interface|enum|type|abstract)\b)")
# Signature parameters (with defaults), call kwargs and object
# properties: API-shape lines, not executable logic.
_SIGNATURE_PARAM_RE = re.compile(
    r"^[A-Za-z_][\w]*\s*(?::\s*.+|=[^=].*)?,\s*$"
    r"|^[A-Za-z_][\w]*\s*=\s*[\w.]*"
    r"(?:TypeVar|NewType|TypeAliasType)\s*\(")
# Typed parameter lines (C#/Java/PHP/C++ signatures split over
# lines): "object sender,", "IReadOnlyCollection<LogEvent>? events,",
# "Exception? exception);" — a type, a name, and a comma or the
# closing paren, with no operator or assignment. These are
# declaration, not logic (phase 2b: an interface method's
# parameter list counted as 4 identical code lines and reported
# as duplicated logic vs its mandated implementation). A call
# argument line is a bare name/expression, not Type + name.
_TYPED_PARAM_RE = re.compile(
    r"^(?:final\s+|readonly\s+|ref\s+|out\s+|in\s+|params\s+)?"
    r"(?:[A-Z][\w]*(?:[.<>\[\]?][\w.<>\[\]?, ]*)?"
    r"|object|string|int|long|short|byte|char|bool|boolean|float"
    r"|double|decimal|void|var|uint|ulong|ushort|sbyte|dynamic)"
    r"\s+\$?[A-Za-z_]\w*\s*(?:=[^=;()\[\]]*)?[,)]\s*;?$")
# Bare method-signature line with no modifier: "void OnFailed(",
# "String render(String name," — return type + name + paren, no
# assignment, no statement terminator inside. A call line is
# name(...) or receiver.name(...), never Type + name + (...).
_BARE_SIGNATURE_RE = re.compile(
    r"^(?:[A-Z][\w.<>\[\]?]*"
    r"|void|int|long|bool|boolean|string|object|double|float|char"
    r"|byte|short|var|dynamic|async)"
    r"\s+[A-Za-z_]\w*\s*\([^;=]*\)?\s*(?:\{|throws\s+[\w., ]+)?$")
_BRACE_ONLY_RE = re.compile(r"^[\{\}\(\)\[\];,]+$")
# Field/property declaration with an initializer: modifiers, a
# type, a name, then `= ...;` with no paren before the `=`
# (a paren would make it a method signature with a default
# parameter). `private static final long serialVersionUID = 1L;`
# and `public static final int DEFAULT_MAX_DEPTH = 500;` are
# declaration scaffold, not duplicated logic (phase 2c: the
# serialVersionUID line was the one "identical code line"
# keeping a class-header scaffold clone alive). A plain
# assignment has no modifier+type prefix and stays code.
_FIELD_DECLARATION_RE = re.compile(
    r"^(?:public|private|protected|internal|static|final|"
    r"readonly|const|volatile|transient|sealed|override|"
    r"virtual|abstract)(?:\s+(?:public|private|"
    r"protected|internal|static|final|readonly|const|"
    r"volatile|transient|sealed|override|virtual|abstract))*"
    r"\s+[\w<>\[\]?., ]+?\s+\$?[A-Za-z_]\w*\s*=[^=].*;$")

# Round 4 scaffold lines. Declaration/config/signature/JSX-frame
# lines are not substantive logic however identical they are:
# counting them as code kept 32 false clones alive (type and
# dataclass/pydantic fields, ORM columns, Alembic headers,
# router response dicts, signature-only wrappers, JSX closing
# tags, import-block continuations). Each pattern below is a
# line whose shape alone proves it carries no executable logic;
# a line that computes, calls, or branches stays code.
#
# Annotated field declaration: ``name: Type`` / ``name?: Type;``
# (TS interface/type fields, dataclass/pydantic fields), with an
# optional declaration-shaped default (None/literal/empty
# collection/Field()/mapped_column()/Column()/field()/constant).
# An annotated assignment computing a value (``x: int = f()``)
# is logic and does not match.
_ANNOTATED_FIELD_RE = re.compile(
    r"^(?:readonly\s+|public\s+|private\s+|protected\s+)?"
    r"[A-Za-z_]\w*\??\s*:\s*"
    r"(?:[A-Za-z_][\w.\[\], |<>()?'\"-]*?)"
    r"(?:\s*=\s*(?:None|True|False|null|undefined|-?\d[\d_.]*"
    r"|\"[^\"]*\"|'[^']*'|\[\]|\{\}|set\(\)|list\(\)|dict\(\)"
    r"|[A-Z][A-Z0-9_]*"
    r"|(?:Field|mapped_column|Column|relationship|field"
    r"|dataclasses\.field|ConfigDict)\s*\(.*))?\s*;?\s*$")
# Continuation of a field-declaration call split over lines:
# ``DateTime(timezone=True), nullable=False)``.
_FIELD_CONTINUATION_RE = re.compile(
    r"^(?:[A-Za-z_]\w*(?:\([^)]*\))?,\s*)+"
    r"(?:[A-Za-z_]\w*=[^,()]+,?\s*)?\)\s*$")
# ORM / model column declaration without annotation.
_ORM_COLUMN_RE = re.compile(
    r"^[A-Za-z_]\w*\s*=\s*(?:mapped_column|Column|relationship"
    r"|ForeignKey)\s*\(.*\)\s*,?\s*$")
# model_config / *_config declaration assignment.
_CONFIG_ASSIGN_RE = re.compile(
    r"^[A-Za-z_]\w*_config\s*=\s*(?:[A-Z][A-Z0-9_]*"
    r"|ConfigDict\s*\(.*\)|\{.*\})\s*$")
# Signature continuation/closing lines: ``*,``, ``/,``, ``)``,
# ``) -> Type:``, ``): ReturnType {``, a function-typed
# parameter, a kwargs/config opener (``responses={``).
_SIGNATURE_LINE_RE = re.compile(
    r"^(?:\*|/)\s*,?\s*$"
    r"|^\)\s*(?:->\s*[^:{]+)?\s*[:{]?\s*$"
    r"|^\)\s*:\s*[\w<>\[\]| ]+\s*\{\s*$"
    r"|^[A-Za-z_]\w*\??\s*:\s*\(.*\)\s*=>\s*[\w<>\[\]]+\s*[,;]?\s*$"
    r"|^[A-Za-z_]\w*\s*=\s*[\[{(]\s*$")
# Config/dict entry: quoted or numeric key, or one identifier
# property with a literal/identifier/member value. A one-line
# object literal carrying several data properties is duplicated
# DATA (a nav/config table) and stays code; a call or operator
# value is logic and stays code.
_CONFIG_ENTRY_RE = re.compile(
    r"^(?:\"[^\"]*\"|'[^']*'|\d+)\s*:\s*[^,]+,\s*$"
    r"|^[A-Za-z_]\w*\s*:\s*(?:\"[^\"]*\"|'[^']*'|-?\d[\d_.]*"
    r"|true|false|null|undefined|None|True|False"
    r"|[A-Za-z_][\w]*(?:\.[A-Za-z_]\w*)*)\s*,\s*$")
# JSX closing-frame lines: closing tag alone, fragment close,
# conditional-render closing. Pure frame, like a brace.
_JSX_CLOSING_RE = re.compile(
    r"^</[A-Za-z][\w.]*\s*>$"
    r"|^/>$|^>$|^</>$"
    r"|^\)\s*:\s*null\}\s*;?$")
# JSX opening/attribute lines: an opening tag whose attributes
# are all literal/expression props with no children on the
# line, a lone opening-tag start, a fragment open, and a lone
# attribute line inside a tag. Declaration-shaped (a duplicated
# form field is a real unit, but its props are not logic).
_JSX_OPENING_RE = re.compile(
    r"^<>$"
    r"|^<[A-Za-z][\w.]*$"
    r"|^<[A-Za-z][\w.]*"
    r"(?:\s+[\w-]+(?:\s*=\s*(?:\"[^\"]*\"|'[^']*'|\{[^{}]*\}))?)*"
    r"\s*/?>$"
    # Lone attribute line: JSX attributes carry no spaces
    # around ``=``; a spaced assignment is code, not a prop.
    r"|^[A-Za-z_][\w-]*=(?:\"[^\"]*\"|'[^']*'"
    r"|\{[^{}]*\})\s*$")

# Round 4b scaffold lines. A hook/framework binding declaration
# (useState/useRef/useTranslation/useTheme/.../makeStyles/
# StyleSheet.create) binds names to framework state; it is the
# screen scaffold every component carries, not duplicated
# logic. A dunder config assignment (__tablename__,
# __table_args__, __all__) and a listener registration
# (event.listen(...)) are declaration/config likewise. The
# bodies these frame (effects, handlers, renders) stay code.
_HOOK_BINDING_RE = re.compile(
    r"^(?:const|let|var)\s+"
    r"(?:\[[^\]]*\]|\{[^}]*\}|[A-Za-z_$][\w$]*)"
    r"\s*(?::[^=]+)?=\s*"
    r"(?:useState|useReducer|useRef|useTranslation|useTheme"
    r"|useContext|useNavigate|useParams|useLocation|useRouter"
    r"|useSearchParams|usePathname|makeStyles"
    r"|StyleSheet\.create)\s*(?:<[^>]*>)?\s*\(")
_DUNDER_CONFIG_RE = re.compile(r"^__[A-Za-z_]\w*__\s*=")
_LISTENER_REGISTRATION_RE = re.compile(
    r"^(?:event\.listen|[\w.]+\.addEventListener)\s*\(.*\)\s*;?$")
# A lone lowercase word line inside a JSX tag is a boolean
# attribute (``required``, ``disabled``); keywords that can
# stand alone as statements are excluded.
_BARE_WORD_RE = re.compile(r"^[a-z][\w-]*$")
_BARE_WORD_KEYWORDS = {
    "pass", "return", "break", "continue", "else", "try",
    "finally", "except", "with", "lambda", "global",
    "nonlocal", "assert", "del", "raise", "from", "import",
    "class", "def", "yield", "await", "async", "if", "elif",
    "while", "for", "in", "is", "not", "and", "or", "case",
    "default", "do", "switch", "goto", "fallthrough",
    "defer", "go", "select", "public", "private",
    "protected", "static", "final", "abstract", "override",
    "virtual", "sealed", "internal", "open", "data",
    "object", "companion", "init", "constructor", "where",
    "when", "out", "ref", "params", "readonly", "unsafe",
    "fixed", "lock", "checked", "unchecked", "partial",
    "event", "operator", "explicit", "implicit", "extern",
    "void", "new", "typeof", "instanceof", "delete",
    "extends", "implements", "throws", "synchronized",
    "volatile", "transient", "native", "namespace",
    "using", "package", "type", "var", "let", "const",
    "function", "func", "interface", "enum", "struct",
    "trait", "impl", "export", "get", "set",
}
# Round 4c declaration openers. A config/data object opener
# (``button: {``, ``const lightPalette: ThemePalette = {``)
# and a config-factory return (``return StyleSheet.create({``)
# carry no logic; counting them as code made a verbatim
# style/token surface look like copied logic in one place and
# hid its declaration-surface size in another. An arrow
# handler opener (``const handleRetry = () => {``) is a
# signature line; a one-line arrow body stays code.
_CONFIG_OPENER_RE = re.compile(
    r"^(?:export\s+)?(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*"
    r"(?::[^=]+)?=\s*[\[{]\s*$"
    r"|^[A-Za-z_$][\w$]*\s*:\s*[\[{]\s*$"
    r"|^return\s+[\w.]+\.create\s*\(\s*\{\s*$")
_ARROW_OPENER_RE = re.compile(
    r"^(?:export\s+)?(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*"
    r"(?::[^=]+)?=\s*(?:async\s+)?"
    r"(?:\([^)]*\)|[A-Za-z_$][\w$]*)"
    r"\s*(?::[^=]+)?=>\s*\{\s*$")


# Called by _clone_line_kinds, _is_signature_line. Inputs: text. Returns bool.
def _is_bare_signature_line(text: str) -> bool:
    """A bare ``Type name(...)`` signature line, not a call.

    Round 4d: the bare-signature pattern also matched call
    chains and call openers whose first word is a type name
    (``void fetchHistory().then(``, ``void askQuestion(id,
    {``); classifying those as declaration started a
    declaration continuation that swallowed the whole
    handler body as declaration, understating a copied
    submit handler and an in-flight-cache function. A real
    signature has no ``).`` call chain, and a signature
    opening a body closes its parameter list before ``{``.
    """
    if not _BARE_SIGNATURE_RE.match(text):
        return False
    if re.search(r"\)\s*(?:\.|\?\.)", text):
        return False
    if re.search(r",\s*\{\s*$", text):
        return False
    if text.rstrip().endswith("{") and ")" not in text:
        return False
    return True


_PYTHON_STRING_LINES_CACHE: dict[tuple, frozenset] = {}


# Called by _clone_line_kinds. Inputs: root, rel_path. Returns frozenset.
def _python_string_lines(root: Path, rel_path: str) -> frozenset:
    """Line numbers inside multiline string literals in a .py file.

    Docstring text is documentation, not code (round 3: a shared
    docstring changelog block classified as 8 identical code
    lines and reported Medium). Naive triple-quote tracking from
    the top of the file desynchronises on strings containing
    quote sequences, so use the AST: every multiline string
    constant's interior lines. Cached per file version; a parse
    failure returns empty and the naive tracking below applies.
    """
    lines = _file_lines(root, rel_path)
    if not lines:
        return frozenset()
    path = root / rel_path
    try:
        stat = path.stat()
        key = (str(root), rel_path, stat.st_mtime, stat.st_size)
    except OSError:
        return frozenset()
    cached = _PYTHON_STRING_LINES_CACHE.get(key)
    if cached is not None:
        return cached
    inside: set[int] = set()
    try:
        tree = ast.parse("\n".join(lines))
    except (SyntaxError, ValueError):
        tree = None
    if tree is not None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) \
                    and isinstance(node.value, (str, bytes)) \
                    and node.end_lineno and node.lineno \
                    and node.end_lineno > node.lineno:
                inside.update(range(node.lineno + 1, node.end_lineno))
                # A docstring opener line (only quotes/text) is
                # documentation too; an assignment line opening a
                # string keeps its code classification.
                opener = lines[node.lineno - 1].strip()
                if opener.startswith(('"""', "'''", 'r"""', "r'''")):
                    inside.add(node.lineno)
                closer = lines[node.end_lineno - 1].strip()
                if closer in ('"""', "'''"):
                    inside.add(node.end_lineno)
    result = frozenset(inside)
    if len(_PYTHON_STRING_LINES_CACHE) > 64:
        _PYTHON_STRING_LINES_CACHE.clear()
    _PYTHON_STRING_LINES_CACHE[key] = result
    return result


# Called by _clone_line_kinds. Inputs: text. Returns int.
def _paren_delta(text: str) -> int:
    """Net open-paren delta of one line, strings blanked."""
    blanked = re.sub(
        r"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'"
        r"|`(?:\\.|[^`\\])*`",
        '""', text)
    return blanked.count("(") - blanked.count(")")


# Called by _parse_jscpd, _clone_line_counts. Inputs: root, rel_path, start, end. Returns
# list[tuple[str, str]] | None.
def _clone_line_kinds(root: Path, rel_path: str,
                      start: int, end: int) -> list[tuple[str, str]] | None:
    """[(kind, normalised text)] for lines start..end, or None when
    the file is unreadable.

    Kinds: "code" (substantive executable logic), "declaration"
    (annotation/decorator, signature/field declaration, signature
    parameter), "comment" (comment/docstring), "import"
    (import/package/file-opening boilerplate), "blank", "brace".
    Blank, comment/docstring, import/package, brace-only,
    annotation/decorator and signature/field-declaration lines are
    not substantive: duplicated Javadoc or parallel API signatures
    cannot drift apart the way duplicated logic can. Block
    comments and Python docstrings are tracked from the top of
    the file so a clone starting inside one is classified
    correctly.
    """
    lines = _file_lines(root, rel_path)
    if not lines or start < 1:
        return None
    is_python = rel_path.lower().endswith((".py", ".pyi"))
    string_lines = _python_string_lines(root, rel_path) \
        if is_python else frozenset()
    kinds: list[tuple[str, str]] = []
    in_block = False       # /* ... */
    in_docstring = None    # python triple-quote delimiter
    in_import = False      # multi-line import block continuation
    decl_depth = 0         # open parens of a declaration call
    leading = True         # still in the file-opening boilerplate
    for index, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        kind = "code"
        if in_block:
            # Block-comment interior first (round 4c): a
            # /** ... */ comment inside a declaration
            # continuation (a props type) used to desync --
            # the declaration branch consumed the closing
            # */ line without clearing in_block, so the rest
            # of the file classified as comment and real
            # clones in it vanished.
            kind = "comment"
            if "*/" in stripped:
                in_block = False
        elif decl_depth > 0 and stripped \
                and not stripped.startswith(("//", "#", "/*")):
            # Continuation of a declaration call split over
            # lines (round 4b): the arguments of a
            # mapped_column(/Column(/Field(/__table_args__ = (
            # /StyleSheet.create({ declaration are declaration
            # scaffold, however code-shaped a fragment line
            # (``String(36),``, ``ForeignKey(...),``) looks
            # alone. Tracked by paren balance from the
            # declaration line, like import continuations.
            kind = "declaration"
            decl_depth += _paren_delta(stripped)
            if decl_depth <= 0:
                decl_depth = 0
        elif in_import and stripped:
            # Continuation of a ``from x import (`` / ``import {``
            # block: imported names are import scaffold, not
            # logic (round 4: an imports-only clone reported as
            # duplicated code). Tracked from the top of the file
            # like block comments, so a clone starting inside the
            # block is classified correctly.
            kind = "import"
            if stripped.startswith((")", "}")) \
                    or stripped.endswith((")", "}", ");", "};")):
                in_import = False
        elif index in string_lines:
            kind = "comment"  # docstring / multiline string text
        elif in_docstring:
            kind = "comment"
            if in_docstring in stripped:
                in_docstring = None
        elif not stripped:
            kind = "blank"
        elif is_python and stripped.startswith(('"""', "'''")):
            kind = "comment"
            delim = stripped[:3]
            if stripped.count(delim) < 2:
                in_docstring = delim
        elif stripped.startswith("/*"):
            kind = "comment"
            if "*/" not in stripped[2:]:
                in_block = True
        elif stripped.startswith(("//", "#", "<!--")) \
                or stripped == "*" or stripped.startswith("* "):
            kind = "comment"
        elif (_is_boilerplate_line(stripped)
                # Round 4d: a bare quoted line is an import
                # path only in the leading boilerplate (or an
                # import block, handled above). The same shape
                # inside a data list (``"treasury_2y",`` in a
                # known-ids set) is duplicated data, and
                # reading it as import ate a mirrored
                # constants+effect unit's substance.
                and (leading
                     or not _IMPORT_PATH_RE.match(stripped))) \
                or stripped in ("'use strict';", '"use strict";',
                                "'use strict'", '"use strict"'):
            kind = "import"
            if re.match(r"(?:from\s+[\w.]+\s+import|import|export)"
                        r"\b.*[({]\s*$", stripped) \
                    or (stripped.startswith(("import ", "from "))
                        and stripped.count("(")
                        > stripped.count(")")) \
                    or (stripped.startswith("import ")
                        and "{" in stripped and "}" not in stripped):
                in_import = True
        elif _BRACE_ONLY_RE.match(stripped) \
                or _JSX_CLOSING_RE.match(stripped):
            kind = "brace"  # brace / JSX closing frame: no logic
        elif re.match(r"^@[\w.]+(\(.*\))?$", stripped) \
                or re.match(r"^@[\w.]+\(\s*$", stripped):
            kind = "declaration"  # annotation / decorator
        elif _DECLARATION_RE.match(stripped) \
                or _FIELD_DECLARATION_RE.match(stripped) \
                or _SIGNATURE_PARAM_RE.match(stripped) \
                or _TYPED_PARAM_RE.match(stripped) \
                or _is_bare_signature_line(stripped) \
                or _ANNOTATED_FIELD_RE.match(stripped) \
                or _FIELD_CONTINUATION_RE.match(stripped) \
                or _ORM_COLUMN_RE.match(stripped) \
                or _CONFIG_ASSIGN_RE.match(stripped) \
                or _SIGNATURE_LINE_RE.match(stripped) \
                or _CONFIG_ENTRY_RE.match(stripped) \
                or _JSX_OPENING_RE.match(stripped) \
                or _HOOK_BINDING_RE.match(stripped) \
                or _DUNDER_CONFIG_RE.match(stripped) \
                or _LISTENER_REGISTRATION_RE.match(stripped) \
                or _CONFIG_OPENER_RE.match(stripped) \
                or _ARROW_OPENER_RE.match(stripped) \
                or (_BARE_WORD_RE.match(stripped)
                    and stripped not in _BARE_WORD_KEYWORDS):
            kind = "declaration"
        if kind not in ("import", "comment", "blank"):
            leading = False
        # An arrow opener's body is code, not a declaration
        # continuation: ``const promise = (async (): Promise<X>
        # => {`` has a net open paren from the IIFE wrapper,
        # and tracking it swallowed the whole body as
        # declaration (round 4d).
        if kind == "declaration" and decl_depth == 0 \
                and not _ARROW_OPENER_RE.match(stripped):
            delta = _paren_delta(stripped)
            if delta > 0:
                decl_depth = delta
        if start <= index <= end:
            kinds.append((kind, re.sub(r"\s+", " ", stripped)))
        if index >= end and not in_block and not in_docstring:
            break
    return kinds


# Guard/delegation idiom lines: a null check, a bare/null return,
# a null-sink call, or a call forwarded to a delegate. Every
# adapter/wrapper in a codebase carries the same few, so a span
# made of them is boilerplate however long clustering stretches
# it — they do not count toward clone severity (stream E: a
# clustered null-guard/delegation idiom reached Medium on span
# alone while its substantive content was the idiom itself).
_IDIOM_LINE_RE = re.compile(
    r"^(?:return\s*(?:null|nil|None|undefined)?\s*;?$"
    r"|(?:if|else\s+if|while)\s*\(.*(?:==|!=|===|!==|\bis\b|\bis\s+not\b)"
    r"\s*(?:null|nil|None|undefined)\b.*\)\s*\{?$"
    r"|(?:return\s+)?(?:this\.|self\.)?delegate\w*(?:\(\))?\.\w+\(.*\)\s*;?$"
    r"|[\w.]+\.\w*[Nn]ull\w*\([^)]*\)\s*;?$"
    # One-line accessor / delegating method (phase 2c): a
    # signature whose whole body is one return, or a C#
    # expression-bodied member. Parallel enum/DTO classes
    # carry the same fields, constructor assignments and
    # one-line accessors by construction; counting them as
    # substantive logic made enum boilerplate parity Medium.
    # A multi-statement body, or a one-liner that computes
    # and assigns, is not matched and stays substantive.
    r"|[\w<>\[\]?., ]*?\b\w+\s*\([^)]*\)\s*"
    r"\{\s*return\b[^;{}]*;\s*\}$"
    r"|(?:public|private|protected|internal|static|override|"
    r"virtual|final|abstract|async|sealed)"
    r"(?:\s+(?:public|private|protected|internal|static|"
    r"override|virtual|final|abstract|async|sealed))*"
    r"\s+[\w<>\[\]?]+\s+\w+\s*\([^)]*\)\s*=>[^;]+;$"
    # Round 4 generic-fragment idiom: the React effect
    # active/mounted flag and its cleanup, an empty-collection
    # initialisation, and a ternary continuation line. Every
    # screen/rule carries the same few; a span made of them is
    # scaffold, not a copied logic unit. The bodies they frame
    # (fetches, checks, handlers) stay substantive.
    r"|(?:let|var|const)\s+(?:active|mounted|cancelled|canceled"
    r"|isMounted|isActive)\s*=\s*(?:true|false)\s*;?$"
    r"|(?:active|mounted|cancelled|canceled|isMounted|isActive)"
    r"\s*=\s*(?:true|false)\s*;?$"
    r"|return\s*\(\s*\)\s*=>\s*\{\s*$"
    r"|use(?:Effect|LayoutEffect|Memo|Callback)\s*\(\s*"
    r"\(\s*\)\s*=>\s*\{\s*$"
    r"|\}\s*,\s*\[[^\]]*\]\s*\)\s*;?$"
    r"|[A-Za-z_]\w*\s*=\s*(?:\[\]|\{\}|set\(\)|list\(\)"
    r"|dict\(\))\s*;?$"
    r"|[?:]\s+[^;,]+[,;]?$"
    # Round 4b idiom: a super-constructor call (error-class /
    # subclass boilerplate), a lone i18n t("...") JSX line,
    # and the effect active/mounted guard line. Each is the
    # frame every copy carries; the values/handlers around
    # them stay substantive.
    r"|super(?:\(\))?\s*(?:\.\w+)?\s*\(.*\)\s*;?$"
    r"|\{?\s*t\(\s*[\"'`]"
    r"|if\s*\(\s*(?:active|mounted|cancelled|canceled"
    r"|isMounted|isActive)\s*\)\s*\{?$"
    # Round 4c frame idiom: the fetch-effect frame every
    # screen carries -- async IIFE opener, try/catch/finally
    # frame lines, the single-statement active guard, a lone
    # call opener whose arguments follow, and a bare member
    # return (accessor/wrapper tail). Counting these as
    # logic made a frame-only cluster across screens and a
    # pair of simple API wrappers read as Medium; the bodies
    # they frame (fetch, checks, handlers) stay substantive.
    r"|(?:void\s+)?\(\s*async\s*\(\s*\)\s*=>\s*\{\s*$"
    r"|try\s*\{\s*$"
    r"|\}\s*(?:catch\s*(?:\([^)]*\))?|finally)\s*\{\s*$"
    r"|catch\s*(?:\([^)]*\))?\s*\{\s*$"
    r"|if\s*\(\s*(?:active|mounted|cancelled|canceled"
    r"|isMounted|isActive)\s*\)\s+[^;{]+;\s*$"
    r"|[A-Za-z_$][\w$.]*\(\s*$"
    r"|return\s+[A-Za-z_$][\w$]*(?:\?\.|\.)[A-Za-z_$][\w$]*"
    r"\s*;?$"
    # Retry/reset frame: a state reset to a literal, the
    # attempt-counter increment, and the generic
    # instanceof-or-construct error line. The handler bodies
    # around them (what is fetched, how results are used)
    # stay substantive.
    r"|set[A-Z][\w$]*\(\s*(?:true|false|null)\s*\)\s*;?$"
    r"|set[A-Z][\w$]*\(\(\s*(?P<counter>[A-Za-z_$][\w$]*)"
    r"\s*\)\s*=>\s*(?P=counter)\s*\+\s*1\s*\)\s*;?$"
    r"|\w+\s+instanceof\s+[\w.]+\s*\?\s*\w+\s*:"
    r"\s*new\s+[\w.]+\(.*\)\s*,?$)")

# Constructor field assignment from the same-named parameter:
# `this.mask = mask;`, `_defaultState = defaultState;`,
# `self.name = name`. Boilerplate parity, like the accessors
# above; an assignment computing a different value stays code.
_CTOR_ASSIGN_RE = re.compile(
    r"^(?:this\.|self\.)?(_?\w+)\s*=\s*(?:this\.|self\.)?(\w+)\s*;$")


# Called by identical, _clone_line_counts. Inputs: text. Returns bool.
def _is_idiom_line(text: str) -> bool:
    if _IDIOM_LINE_RE.match(text):
        return True
    assign = _CTOR_ASSIGN_RE.match(text)
    return bool(assign
                and assign.group(1).lstrip("_") == assign.group(2))


# Called by measure, _parse_jscpd. Inputs: root, rel_path, start, end. Returns tuple[int, int,
# bool, int, int, int].
def _clone_line_counts(root: Path, rel_path: str,
                       start: int, end: int) \
        -> tuple[int, int, bool, int, int, int]:
    """(substantive, declaration, readable, comment, scaffold,
    effective) for start..end. Scaffold = comment + import
    lines: the non-code frame a clone can be made of. Effective
    = substantive lines that are not guard/delegation idiom
    (_IDIOM_LINE_RE); severity scales by effective, not by raw
    span. Unreadable file returns readable=False and the caller
    falls back to raw size.
    """
    kinds = _clone_line_kinds(root, rel_path, start, end)
    if kinds is None:
        return 0, 0, False, 0, 0, 0
    substantive = sum(1 for kind, _ in kinds if kind == "code")
    effective = sum(1 for kind, text in kinds
                    if kind == "code" and not _is_idiom_line(text))
    declaration = sum(1 for kind, _ in kinds if kind == "declaration")
    comment = sum(1 for kind, _ in kinds if kind == "comment")
    scaffold = comment + sum(1 for kind, _ in kinds if kind == "import")
    return substantive, declaration, True, comment, scaffold, effective


# Called by _parse_jscpd. Inputs: root, regions. Returns int.
def _identical_substantive_lines(root: Path, regions) -> int:
    """How many substantive lines are actually duplicated between
    the two clone regions (normalised-text multiset intersection).

    A token clone can reach one line into the following
    declaration/body without that line being duplicated at all
    (import block + class line, Javadoc tail + mandated signature
    whose bodies differ); counting substantive lines merely
    PRESENT in the span let that one line rescue a
    comment/import-only clone (round-2 re-verification).
    """
    return _identical_clone_lines(root, regions)[0]


# Called by _parse_jscpd, docstring_fragment. Inputs: root, regions. Returns tuple[int, int, int,
# int] | None.
def _identical_clone_lines(root: Path, regions) \
        -> tuple[int, int, int, int] | None:
    """(identical code, identical declaration, identical comment,
    aligned identical non-blank) between the two clone regions,
    or None when a side is unreadable.

    Identical counts are normalised-text multiset intersections
    per line kind; aligned counts lines that are textually equal
    at the same offset in both regions. A trivial token clone —
    token-shape coincidence between unrelated code — has no
    identical logic line, at most one identical declaration/
    comment line (a shared type-alias line at a shifted offset),
    and no aligned identical line at all, while every real
    small clone keeps identical lines in alignment or several
    identical lines shifted by an inserted blank (stream E
    calibration across the verified repos).
    """
    sides = []
    for rel, start, end in regions:
        kinds = _clone_line_kinds(root, rel, start, end)
        if kinds is None:
            return None
        sides.append(kinds)
    counts = []
    for kind_wanted in ("code", "declaration", "comment"):
        remaining = [text for kind, text in sides[1]
                     if kind == kind_wanted and text]
        identical = 0
        for kind, text in sides[0]:
            if kind == kind_wanted and text and text in remaining:
                remaining.remove(text)
                identical += 1
        counts.append(identical)
    aligned = sum(1 for (_ka, ta), (_kb, tb) in zip(*sides)
                  if ta and ta == tb)
    return counts[0], counts[1], counts[2], aligned


# Tokeniser for clone similarity: string literals stay whole
# (a shared long message string is distinctive duplicated
# content), identifiers/numbers/operators are single tokens.
_CLONE_TOKEN_RE = re.compile(
    r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''
    r"|\$?[A-Za-z_][\w]*|\d+(?:\.\d+)?"
    r"|===|!==|==|!=|>=|<=|&&|\|\||->|=>|::|\+\+|--|\+=|-=|\*=|/="
    r"|[^\s\w]")
_CLONE_KEYWORDS = {
    "if", "else", "for", "foreach", "while", "return", "throw",
    "new", "var", "let", "const", "function", "public", "private",
    "protected", "internal", "static", "void", "int", "string",
    "bool", "boolean", "class", "interface", "namespace", "using",
    "import", "from", "def", "try", "catch", "finally", "switch",
    "case", "break", "continue", "in", "of", "is", "as", "null",
    "nil", "None", "true", "false", "this", "self", "super",
    "extends", "implements", "override", "virtual", "abstract",
    "final", "async", "await", "yield", "typeof", "sizeof",
    "nameof", "do", "delete", "instanceof",
}


# Called by form, _identical_clone_stats. Inputs: text, normalize. Returns list[str].
def _clone_tokens(text: str, normalize: bool = False) -> list[str]:
    """Tokens of one line; optionally identifier-normalised.

    Normalisation replaces bare identifiers (local variables,
    parameters, callees) with a placeholder while keeping
    keywords, member names (after ./->/::), type/member
    vocabulary and literals: mirrored logic with renamed
    variables then compares identical, while generic shape
    clones — whose member names and literals differ — do not.
    """
    tokens = _CLONE_TOKEN_RE.findall(text)
    if not normalize:
        return tokens
    normalised = []
    for index, token in enumerate(tokens):
        if re.fullmatch(r"\$?[A-Za-z_][\w]*", token) \
                and token.lstrip("$") not in _CLONE_KEYWORDS:
            previous = tokens[index - 1] if index else ""
            if previous not in (".", "->", "::"):
                token = "ID"
        normalised.append(token)
    return normalised


def _is_signature_line(text: str) -> bool:
    """A declaration line that is part of a callable/class
    signature (annotation, def/function/class opener, typed
    parameter, signature closing) -- as opposed to a kwargs/
    config tail line (``source=source,``), which is call
    scaffold, not a mirrored API surface (round 4c: the
    mirrored-API exemption counted kwargs lines as
    declaration and rescued a build_finding call tail)."""
    if re.match(r"^@[\w.]+(\(.*\))?$", text) \
            or re.match(r"^@[\w.]+\(\s*$", text):
        return True
    if _DECLARATION_RE.match(text) \
            or _is_bare_signature_line(text) \
            or _TYPED_PARAM_RE.match(text) \
            or _SIGNATURE_LINE_RE.match(text) \
            or _ARROW_OPENER_RE.match(text):
        return True
    # Typed parameter continuation: ``name: Type,`` where the
    # type is capitalised/primitive/container-shaped. A config
    # entry (``alignItems: "center",``) has a literal/member
    # value and does not match.
    return bool(re.match(
        r"^[A-Za-z_]\w*\??\s*:\s*"
        r"(?:[A-Z][\w.\[\], |<>()?]*"
        r"|string|number|boolean|int|float|bool|str|object"
        r"|void|unknown|any)(?:\s*=\s*[^,]+)?,\s*$", text))


def _is_arg_line(text: str) -> bool:
    """A call-argument / JSX-prop line carrying a real value.

    Round 4d: a small clone made of identical argument lines
    (``name=clean_name,``, ``code="ORPHAN_LINK",``,
    ``requestId={error.requestId !== "-" ? ...}``) is a real
    duplicated call/prop unit at Low, however
    declaration-shaped its lines are. A same-name passthrough
    (``source=source,``) is call scaffold and does not count,
    and neither does a colon config entry (style/type
    surface, counted elsewhere).
    """
    jsx_prop = re.match(
        r"^([A-Za-z_][\w-]*)=(?:\"[^\"]*\"|'[^']*'"
        r"|\{[^{}]+\})\s*$", text)
    if jsx_prop:
        return True
    kwarg = re.match(r"^([A-Za-z_]\w*)\s*=\s*(.+),\s*$", text)
    if not kwarg:
        return False
    name, value = kwarg.group(1), kwarg.group(2).strip()
    return value != name and not value.startswith("=")


def _is_config_decl_line(text: str) -> bool:
    """A declaration line carrying config/data surface: a
    config entry, a config object opener, or a one-line
    config object (``buttonText: { color: ..., },``). A
    duplicated style/config block is a real surface that
    drifts, unlike ORM/type field scaffold (round 4c)."""
    return bool(_CONFIG_ENTRY_RE.match(text)
                or _CONFIG_OPENER_RE.match(text)
                or re.match(
                    r"^[A-Za-z_$][\w$]*\s*:\s*\{[^}]*\},?\s*$",
                    text))


# Called by _parse_jscpd. Inputs: root, regions. Returns dict | None.
def _identical_clone_stats(root: Path, regions) -> dict | None:
    """Identical-line statistics between two clone regions.

    Round 3: severity and the shape-similarity drop scale by
    lines that are actually IDENTICAL between the sides, not by
    substantive lines merely present in the claimed span (a
    24-line claimed clone sharing 7 boilerplate lines, a 34-line
    cluster sharing 3, docstring/Javadoc/banner spans sharing
    no code at all). ``code`` excludes guard/delegation idiom
    lines; ``total`` counts identical non-blank lines of every
    kind; ``nonblank`` is the larger side's non-blank count, the
    denominator of the identical ratio.

    Phase 2b adds: ``norm_code`` — identical code lines after
    identifier normalisation (renamed-variable mirrored logic);
    ``ratio`` — token-sequence similarity of the code +
    declaration lines, unnormalised (generic shape clones score
    low because their member names/literals differ, real
    mirrored logic scores high); ``toks_min`` — the smaller
    side's code+declaration token count; ``code_present`` —
    substantive lines present on the fuller side.
    """
    sides = []
    for rel, start, end in regions:
        kinds = _clone_line_kinds(root, rel, start, end)
        if kinds is None:
            return None
        sides.append(kinds)

    # Called by _identical_clone_stats. Inputs: kind_wanted, exclude_idiom, normalize. Returns
    # count.
    def identical(kind_wanted, exclude_idiom=False, normalize=False):
        # Called by identical. Inputs: text.
        def form(text):
            return " ".join(_clone_tokens(text, normalize)) \
                if normalize else text
        remaining = [form(text) for kind, text in sides[1]
                     if kind == kind_wanted and text
                     and not (exclude_idiom
                              and _is_idiom_line(text))]
        count = 0
        for kind, text in sides[0]:
            if kind == kind_wanted and text \
                    and form(text) in remaining \
                    and not (exclude_idiom
                             and _is_idiom_line(text)):
                remaining.remove(form(text))
                count += 1
        return count

    # Called by _identical_clone_stats. Inputs: kinds_wanted, predicate. Returns count.
    def identical_matching(kinds_wanted, predicate):
        remaining = [text for kind, text in sides[1]
                     if kind in kinds_wanted and text
                     and predicate(text)]
        count = 0
        for kind, text in sides[0]:
            if kind in kinds_wanted and text \
                    and predicate(text) and text in remaining:
                remaining.remove(text)
                count += 1
        return count

    stats = {
        "code": identical("code", exclude_idiom=True),
        "code_all": identical("code"),
        "norm_code": identical("code", exclude_idiom=True,
                               normalize=True),
        "declaration": identical("declaration"),
        "comment": identical("comment"),
        "import": identical("import"),
        "brace": identical("brace"),
        # Round 4b subcounts. ``jsx``: identical JSX element/
        # attribute/closing lines — a duplicated form field or
        # button is a real UI unit however declaration-shaped
        # its lines are, unlike type/ORM/signature scaffold.
        # ``field_decl``: identical annotated-field / ORM-column
        # declaration lines — a declaration-dominated span of
        # these is model/type scaffold, while config-entry
        # data (dict mapping, theme tokens) is a duplicated
        # surface and does not count here.
        "jsx": identical_matching(
            ("declaration", "brace"),
            lambda text: bool(_JSX_OPENING_RE.match(text)
                              or _JSX_CLOSING_RE.match(text)
                              or (_BARE_WORD_RE.match(text)
                                  and text
                                  not in _BARE_WORD_KEYWORDS))),
        "field_decl": identical_matching(
            ("declaration",),
            lambda text: bool(_ANNOTATED_FIELD_RE.match(text)
                              or _ORM_COLUMN_RE.match(text))),
        # Round 4c subcounts. ``jsx_open``: JSX opening/
        # attribute lines only -- a closing-tags-only fragment
        # is frame, not a UI unit. ``config_decl``: config/
        # style data-surface lines. ``signature``: callable/
        # class signature lines (mirrored-API evidence).
        "jsx_open": identical_matching(
            ("declaration",),
            lambda text: bool(_JSX_OPENING_RE.match(text)
                              or (_BARE_WORD_RE.match(text)
                                  and text
                                  not in _BARE_WORD_KEYWORDS))),
        "config_decl": identical_matching(
            ("declaration",), _is_config_decl_line),
        "signature": identical_matching(
            ("declaration",), _is_signature_line),
        # Round 4d subcount. ``arg_lines``: identical
        # call-argument / JSX-prop lines with a real value
        # (see _is_arg_line).
        "arg_lines": identical_matching(
            ("declaration", "code"), _is_arg_line),
        "nonblank": max(
            sum(1 for _kind, text in side if text) for side in sides),
        "code_present": max(
            sum(1 for kind, _text in side if kind == "code")
            for side in sides),
    }
    stats["total"] = sum(stats[k] for k in
                         ("code_all", "declaration", "comment",
                          "import", "brace"))
    sequences = [
        [token for kind, text in side
         if kind in ("code", "declaration")
         for token in _clone_tokens(text)]
        for side in sides]
    stats["toks_min"] = min(len(seq) for seq in sequences)
    if sequences[0] and sequences[1]:
        from difflib import SequenceMatcher
        matcher = SequenceMatcher(None, sequences[0], sequences[1],
                                  autojunk=False)
        # quick_ratio is an upper bound: below every keep
        # threshold it already decides the drop, and the full
        # ratio on very large clones is the expensive path.
        stats["ratio"] = matcher.quick_ratio() \
            if matcher.quick_ratio() < 0.8 else matcher.ratio()
    else:
        stats["ratio"] = 0.0
    return stats


# Called by _parse_jscpd. Inputs: root, regions. Returns set[str].
def _identical_line_texts(root: Path, regions) -> set[str]:
    """Normalised texts identical between the two clone
    regions (brace/blank frame excluded).

    Round 4d containment check: a clone whose regions lie
    inside a larger cluster's spans is the same duplication
    only when its duplicated TEXT is part of that cluster's
    duplicated text. Span containment alone pruned a copied
    submit handler that sat inside the merged span of a
    style-scaffold cluster chained through the same files.
    """
    sides = []
    for rel, start, end in regions:
        kinds = _clone_line_kinds(root, rel, start, end)
        if kinds is None:
            return set()
        sides.append([text for kind, text in kinds
                      if text and kind not in ("blank", "brace")])
    remaining = list(sides[1])
    texts = set()
    for text in sides[0]:
        if text in remaining:
            remaining.remove(text)
            texts.add(text)
    return texts


# Translate jscpd report fields into project-relative findings for the common review queue.
def _parse_jscpd(data: dict, root: Path) -> list[Finding]:
    """Parse jscpd duplicates, keeping only code-to-code duplication.

    A duplicate is kept only when BOTH files are code files, neither
    is a test file, and the two files are DIFFERENT files: duplicated
    test setup and duplicated documentation are normal, duplicated
    translation strings (.po files) are not a code problem at all,
    and duplication inside ONE file (repeated API wrappers, platform
    if/else branches, repeated example blocks) is visible to its
    author in one screen and is usually intentional — the
    whole-project signal is the same code in two places that can
    drift apart. The runner keeps --min-tokens 20 (the default 50
    hides small-project duplication entirely); the normalizer filter
    is what stops the flood. Duplicates that lie entirely inside the
    leading license/import header of both files are also dropped
    (_is_header_duplicate): every file carries the same header.

    Round 2 (flat Medium + pairwise explosion were the root cause:
    one boilerplate block reported 18 times, Javadoc-only clones at
    Medium): clones whose duplicated lines are only comments /
    imports / blanks / braces are dropped; severity scales by
    substantive lines (_JSCPD_MEDIUM_SUBSTANTIVE); overlapping
    fragments and pairwise reports of one clone class cluster into
    ONE finding listing the other locations; example/benchmark/
    sandbox/docs context caps at Low with a label.
    """
    clones = _clone_candidates(data, root)
    clusters, absorbed = _group_clones(clones, root)
    clusters = _prune_clone_groups(clones, clusters, root)
    findings = []
    for members in clusters.values():
        finding = _describe_clone_group(root, clones, members, absorbed)
        if finding is not None:
            findings.append(finding)
    return sorted(findings, key=lambda f: (f.file, f.line))


def _clone_candidates(data: dict, root: Path) -> list:
    """Filter raw jscpd pairs and discard smaller contained copies."""
    # region = (file, start, end); clone = (region, region, lines)
    clones: list[tuple[tuple, tuple, int]] = []
    for dup in data.get("duplicates") or []:
        first = dup.get("firstFile") or {}
        second = dup.get("secondFile") or {}
        first_rel = _rel(first.get("name"), root)
        second_rel = _rel(second.get("name"), root)
        if first_rel == second_rel:
            continue  # same-file repetition, not cross-file duplication
        if (
            Path(first_rel).suffix.lower() not in _CODE_EXTENSIONS
            or Path(second_rel).suffix.lower() not in _CODE_EXTENSIONS
            or _is_test_file(first_rel)
            or _is_test_file(second_rel)
        ):
            continue
        # A clone touching vendored/generated code (dist bundle,
        # wwwroot/lib copy, minified variant) is duplication by
        # construction, whichever side would anchor the finding.
        if is_vendored(root, first_rel) or is_vendored(root, second_rel):
            continue
        lines = int(dup.get("lines") or 0)
        first_start = int(first.get("start") or 0)
        second_start = int(second.get("start") or 0)
        # Each side's real end line (phase 2b): jscpd's claimed
        # ``lines`` is the shorter side's span; formatting
        # differences make the other side longer or shorter, and
        # measuring both sides at the claimed span both hid real
        # identical lines (a throw split over 3 lines on one
        # side) and invented span neither side occupies.
        # Called by _clone_candidates. Inputs: side, start. Returns int.
        def _end(side: dict, start: int) -> int:
            end = int(side.get("end") or 0)
            return end if end >= start >= 1 \
                else start + max(lines, 1) - 1
        regions = (
            (first_rel, first_start, _end(first, first_start)),
            (second_rel, second_start, _end(second, second_start)),
        )
        span = max(end - start + 1 for _rel, start, end in regions)
        if _is_header_duplicate(first_rel, regions[0][1], regions[0][2],
                                second_rel, regions[1][1],
                                regions[1][2], root):
            continue
        counts = [_clone_line_counts(root, rel, start, end)
                  for rel, start, end in regions]
        if all(c[2] for c in counts):
            sub = max(c[0] for c in counts)
            decl = max(c[1] for c in counts)
            comment = max(c[3] for c in counts)
            scaffold = max(c[4] for c in counts)
            # Comment-dominated clones (shared Javadoc, author
            # tags) with no logic, or a trivial token clone with
            # at most one substantive line and no declaration:
            # not duplicated code. Signature/docstring parity
            # (declarations, no logic) is kept at Low instead —
            # a full signature with parameters is many declaration
            # lines, well above the decl<=3 bar below.
            #
            # Scaffold clones (re-verification): an import block /
            # import tail / Javadoc tail + mandated signature that
            # reaches one line into the following declaration or
            # body. At most one substantive line is even present,
            # NONE of it is actually duplicated between the sides,
            # and the rest is comment/import frame plus at most a
            # mandated signature (annotations + one line): no
            # logic is duplicated, so no finding. Real small
            # idiom clones keep at least one identical substantive
            # line (delegation, null guard, catch-wrap) and stay.
            if (sub == 0 and decl <= 3 and comment >= 3
                    and span < 10) \
                    or (sub <= 1 and decl == 0 and span < 10) \
                    or (sub <= 1 and decl <= 3 and scaffold >= 2
                        and span < 10
                        and _identical_substantive_lines(root, regions)
                        == 0):
                continue
            # Trivial token clone (stream E): no identical logic
            # line, at most one identical declaration/comment
            # line, and no aligned identical line — token-shape
            # coincidence between unrelated code, not duplicated
            # code. Real small clones keep an identical logic
            # line, several identical declaration/comment lines
            # (signature/docstring parity), or aligned identical
            # lines (mirrored API), and stay.
            identical = _identical_clone_lines(root, regions)
            if identical is not None and identical[0] == 0 \
                    and identical[1] + identical[2] <= 1 \
                    and identical[3] == 0:
                continue
            # Identical-line substance (round 3, tightened phase
            # 2b against the residual re-verification): what is
            # actually duplicated between the sides decides, not
            # the claimed span. Calibration on the verified
            # clones: header/Javadoc/interface scaffold shares
            # ZERO identical code lines (the old ratio gate kept
            # it precisely because a license header is almost
            # entirely identical); banner/signature fragments
            # share at most one trivial code line at low token
            # similarity; generic shape clones share <=2
            # boilerplate lines. Real clones — including
            # renamed-variable mirrored logic (identifier-
            # normalised identical lines, high token similarity
            # because member names/literals match) and any clone
            # with >=8 identical substantive lines — are never
            # dropped by these bars.
            stats = _identical_clone_stats(root, regions)
            if stats is not None:
                renamed_logic = stats["norm_code"] >= 8 \
                    and stats["ratio"] >= 0.8
                # Round 4b JSX unit: a duplicated form field /
                # button (>=4 identical JSX element/attribute
                # lines inside >=6 identical lines) is a real
                # UI unit. Its lines are declaration-shaped and
                # its token ratio is dragged down by the props
                # that differ (handlers, ids), so the generic-
                # shape bars below silently ate verified-true
                # JSX clones; exempt it from those bars (the
                # inflated-span bar still applies).
                # Round 4c: at least two opening/attribute
                # lines -- a closing-tags-only fragment is
                # frame, not a unit. A duplicated config/style
                # surface (>=6 identical config lines inside
                # >=8 identical lines at ratio >=0.7, not
                # field-declaration scaffold) is likewise a
                # real unit the generic bars ate.
                jsx_unit = stats["jsx"] >= 4 \
                    and stats["jsx_open"] >= 2 \
                    and stats["total"] >= 6
                config_unit = stats["config_decl"] >= 6 \
                    and stats["total"] >= 8 \
                    and stats["ratio"] >= 0.7 \
                    and stats["field_decl"] <= 2
                unit = jsx_unit or config_unit
                # Scaffold-only pairs (no identical code: header,
                # Javadoc, interface/signature parity) are NOT
                # dropped here: a signature fragment may tile
                # with a body fragment into one real clone. The
                # cluster-level scaffold drop below removes
                # clusters that are scaffold all the way through.
                if not renamed_logic and (
                        # At most one identical effective code
                        # line and a signature, bodies unlike:
                        # clustered fragments, not a copied block.
                        # High token similarity (delegate/write
                        # method parity) stays Low.
                        (not unit and stats["code"] <= 1
                            and stats["declaration"] <= 1
                            and stats["ratio"] < 0.90)
                        # Generic shape: <=2 identical boilerplate
                        # lines, token similarity low.
                        or (not unit and stats["code"] <= 2
                            and stats["ratio"] < 0.85)
                        # Tiny token coincidence: one identical
                        # line in a handful of tokens (a shared
                        # property declaration in a docblock).
                        or (not unit and stats["code_all"] <= 1
                            and stats["declaration"] == 0
                            and stats["toks_min"] <= 12)
                        # Most of the span is not identical and
                        # only a few code lines match, at low
                        # token similarity.
                        or (not unit and stats["nonblank"] >= 6
                            and stats["code_all"] <= 4
                            and stats["total"] * 2 < stats["nonblank"]
                            and stats["ratio"] < 0.85)
                        # Round 4 imports+config scaffold: an
                        # entrypoint/init block (imports plus a
                        # config object, <=2 logic lines) is
                        # per-app setup, not duplicated logic.
                        or (not unit and stats["code"] <= 2
                            and stats["import"] >= 2
                            and stats["declaration"] <= 6
                            and span <= 14)
                        # Round 4 inflated token-shape match: a
                        # long claimed span whose exact common
                        # substance is a few generic lines at
                        # low similarity is not a copied block
                        # (claimed 58 lines, exact ratio 0.23).
                        # A long span with substantial exact
                        # overlap stays, at honest severity.
                        or (span >= 20
                            and stats["ratio"] < 0.35
                            and stats["code"] <= 6
                            and stats["total"] <= 16)):
                    continue
        clones.append((regions[0], regions[1], span))

    # Contained fragments (round 3): a clone whose BOTH regions
    # lie inside the corresponding regions of a larger clone of
    # the same file pair is the same duplication reported again
    # at a smaller scale — drop it outright, whichever side
    # jscpd listed first. The larger clone carries the finding.
    # Called by _clone_candidates. Inputs: inner, outer. Returns bool.
    def _contained(inner, outer) -> bool:
        return inner[0] == outer[0] and outer[1] <= inner[1] \
            and inner[2] <= outer[2]

    clones = [
        clone for index, clone in enumerate(clones)
        if not any(
            other_index != index and other[2] > clone[2]
            and ((_contained(clone[0], other[0])
                  and _contained(clone[1], other[1]))
                 or (_contained(clone[0], other[1])
                     and _contained(clone[1], other[0])))
            for other_index, other in enumerate(clones))
    ]
    return clones


def _group_clones(clones: list, root: Path) -> tuple[dict, set]:
    """Group overlapping pairs by union-find and track absorbed fragments."""

    # Cluster: fragment splits of one block pair (same file pair,
    # regions overlap by at least half the smaller) and pairwise
    # reports of one clone class (near-identical anchor region,
    # >=80% overlap, against different counterparts). The stricter
    # cross-pair bar stops transitive chains merging distinct
    # neighbouring blocks into one finding.
    #
    # Re-verification: one copied method can also arrive as a
    # chain of fragments that barely overlap — type-adapted lines
    # break the token match, leaving gaps between fragments
    # (same file pair, same order). Those tile one copy and
    # merge when near-contiguous (gap <= 8) on at least one side
    # and within 32 lines on the other (stream E widened the old
    # both-sides <=8 window: one copy carrying extra docstring
    # lines between fragments diverged further on that side).
    # A smaller fragment that overlaps a larger clone of the same
    # pair on ONE side only (straddling its edge, counterpart
    # elsewhere) is absorbed into it: it is reported as part of
    # the larger finding, not as its own, and does not extend
    # the measured span (its other side is different code, so
    # union-measuring it would inflate severity).
    parent = list(range(len(clones)))

    # Called by _load_json, _js_tokens. Inputs: i. Returns int.
    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    # Called by _group_clones, overlap_ratio. Inputs: a, b. Returns int.
    def overlap_lines(a: tuple, b: tuple) -> int:
        if a[0] != b[0]:
            return 0
        return max(0, min(a[2], b[2]) - max(a[1], b[1]) + 1)

    # Called by _group_clones. Inputs: a, b. Returns float.
    def overlap_ratio(a: tuple, b: tuple) -> float:
        smaller = min(a[2] - a[1], b[2] - b[1]) + 1
        shared = overlap_lines(a, b)
        return shared / smaller if shared > 0 else 0.0

    # Called by _group_clones. Inputs: a, b. Returns int.
    def gap_lines(a: tuple, b: tuple) -> int:
        """Lines between two regions of one file (negative when
        they overlap)."""
        if a[1] <= b[1]:
            return b[1] - a[2] - 1
        return a[1] - b[2] - 1

    _docstring_fragment_cache: dict[int, bool] = {}

    # Called by _group_clones. Inputs: index. Returns bool.
    def docstring_fragment(index: int) -> bool:
        """True when clone *index* is a comment-dominated
        fragment (>=4 identical comment lines, <=1 identical
        logic line): the docstring part of a method pair."""
        if index not in _docstring_fragment_cache:
            identical = _identical_clone_lines(
                root, clones[index][:2])
            _docstring_fragment_cache[index] = bool(
                identical and identical[2] >= 4
                and identical[0] <= 1)
        return _docstring_fragment_cache[index]

    absorbed: set[int] = set()
    for i in range(len(clones)):
        for j in range(i + 1, len(clones)):
            pair_i = tuple(sorted((clones[i][0][0], clones[i][1][0])))
            pair_j = tuple(sorted((clones[j][0][0], clones[j][1][0])))
            same_pair = pair_i == pair_j
            ratio = max(overlap_ratio(a, b) for a in clones[i][:2]
                        for b in clones[j][:2])
            if ratio >= 0.8 or (same_pair and ratio >= 0.5):
                parent[find(i)] = find(j)
                continue
            if not same_pair:
                # Boilerplate-shape duplicate (round 4): a small
                # clone whose region overlaps half of itself with
                # a region of another clone in a shared file, and
                # whose overlapping text is the same boilerplate
                # (>=3 identical lines — an error-class __init__,
                # an ApiError shape, an email input already
                # clustered with a third copy), joins that cluster
                # instead of pairwise re-reporting it. Distinct
                # neighbouring clones overlap without sharing the
                # identical text and stay separate; a large clone
                # is never absorbed this way.
                smaller = i if clones[i][2] <= clones[j][2] else j
                if ratio >= 0.5 and clones[smaller][2] <= 16:
                    shared_identical = 0
                    for a in clones[i][:2]:
                        for b in clones[j][:2]:
                            if a[0] != b[0] \
                                    or overlap_lines(a, b) == 0:
                                continue
                            kinds_a = _clone_line_kinds(
                                root, a[0], a[1], a[2]) or []
                            kinds_b = _clone_line_kinds(
                                root, b[0], b[1], b[2]) or []
                            remaining = [text for _k, text in kinds_b
                                         if text]
                            for _k, text in kinds_a:
                                if text and text in remaining:
                                    remaining.remove(text)
                                    shared_identical += 1
                    if shared_identical >= 3:
                        parent[find(i)] = find(j)
                        absorbed.add(smaller)
                continue
            # Align regions by file: (region in pair[0], pair[1]).
            aligned = []
            for clone in (clones[i], clones[j]):
                by_file = {region[0]: region for region in clone[:2]}
                aligned.append((by_file[pair_i[0]], by_file[pair_i[1]]))
            (a1, b1), (a2, b2) = aligned
            same_order = (a1[1] - a2[1]) * (b1[1] - b2[1]) >= 0
            gaps = sorted((gap_lines(a1, a2), gap_lines(b1, b2)))
            # Fragments tiling one copy: near-contiguous on both
            # sides, or — stream E — near-contiguous on one side
            # with the other side diverged by extra docstring
            # lines in one copy (signature fragment + docstring-
            # parameter fragment of one method pair, gap 22 on
            # one side and 1 on the other, escaped the old
            # both-sides <=8 window and double-reported). The
            # docstring widened path requires a comment-dominated
            # fragment (the docstring part: >=4 identical comment
            # lines, <=1 identical logic line) and small
            # fragments: distinct neighbouring copied methods are
            # code-heavy on both fragments and stay separate
            # however close they sit on ONE side, as does a large
            # docstring clone next to a signature clone.
            #
            # Phase 2d: parallel implementations tile a larger
            # duplicated region with a signature/Javadoc-sized
            # gap on BOTH sides (adapted declarations break the
            # token match between fragments). Symmetric gaps up
            # to 16 whose sizes differ by at most 8 (the copies
            # diverge only by their adapted lines) are one
            # tiling region, not separate findings; a strongly
            # asymmetric gap (1 vs 14) is two distinct
            # neighbouring clones and stays separate above.
            if same_order and (
                    (gaps[1] <= 16 and gaps[1] - gaps[0] <= 8)
                    or (gaps[0] <= 8 and (gaps[1] <= 8
                        or (gaps[1] <= 32
                            and clones[i][2] <= 25
                            and clones[j][2] <= 25
                            and (docstring_fragment(i)
                                 or docstring_fragment(j)))))):
                parent[find(i)] = find(j)  # fragments tiling one copy
                continue
            # One-side absorption: the smaller clone overlaps the
            # larger on one side by at least a third of itself.
            smaller, larger = (i, j) if clones[i][2] < clones[j][2] \
                else (j, i) if clones[j][2] < clones[i][2] else (None, None)
            if smaller is not None:
                shared = max(overlap_lines(a, b)
                             for a in clones[smaller][:2]
                             for b in clones[larger][:2])
                if shared >= 2 and shared * 3 >= clones[smaller][2]:
                    parent[find(i)] = find(j)
                    absorbed.add(smaller)
    clusters: dict[int, list[int]] = {}
    for i in range(len(clones)):
        clusters.setdefault(find(i), []).append(i)
    return clusters, absorbed


def _prune_clone_groups(clones: list, clusters: dict, root: Path) -> dict:
    """Merge tiled spans and keep clusters with independent source evidence."""

    # Contained clusters (phase 2b): the pairwise contained
    # check above only sees single raw clones, but a parent
    # duplication is usually a CLUSTER of tiling fragments with
    # diverged gaps between them — a fragment cluster whose
    # every region lies inside the parent cluster's per-file
    # envelope (both sides, same files) is the same copied
    # region reported again and drops. A cluster with any
    # region outside the parent envelope, or in a file the
    # parent does not touch, is its own duplication.
    # Called by _prune_clone_groups. Inputs: members. Returns dict[str, list[list[int]]].
    def _cluster_spans(members: list[int]) -> dict[str, list[list[int]]]:
        # All members, absorbed included: absorbed fragments are
        # part of the parent duplication's envelope even though
        # they do not contribute locations to its finding.
        by_file: dict[str, list[tuple[int, int]]] = {}
        for i in members:
            # Implied span: a fragment whose counterpart region
            # is far longer (the parent clone's other side
            # tiles a whole method) implies the anchor side
            # spans the same length from its start. Without
            # this the parent envelope in the anchor file is
            # only the first fragment and contained fragments
            # further down the method survive as duplicates.
            longest = max(end - start + 1
                          for _rel, start, end in clones[i][:2])
            for rel, start, end in clones[i][:2]:
                by_file.setdefault(rel, []).append(
                    (start, max(end, start + longest - 1)))
        # Merged ACTUAL spans, not a min-to-max envelope
        # (phase 2c): transitive clustering can chain distant
        # blocks of the same files into one cluster, and its
        # envelope then spans thousands of lines that were
        # never copied — a genuine 50-line clone sitting in
        # the gap between two chained blocks was dropped as
        # "contained" in that envelope. Containment must be
        # inside a span the parent actually occupies: member
        # regions merged over the tiling gap (<=9, as in the
        # union measurement below), disjoint blocks staying
        # disjoint.
        merged_by_file: dict[str, list[list[int]]] = {}
        for rel, spans in by_file.items():
            merged: list[list[int]] = []
            for start, end in sorted(spans):
                if merged and start <= merged[-1][1] + 9:
                    merged[-1][1] = max(merged[-1][1], end)
                else:
                    merged.append([start, end])
            merged_by_file[rel] = merged
        return merged_by_file

    cluster_spans = {key: _cluster_spans(members)
                     for key, members in clusters.items()}

    # Cluster-level tiling (phase 2d): the raw-clone tiling
    # above only joins fragments of the SAME file pair, but a
    # duplicated region across three or more parallel files
    # arrives as clusters whose pairs differ (A-B fragments,
    # then a B-C / A-C continuation fragment). Two clusters
    # whose actual spans are near-contiguous (gap <= 16, the
    # tiling window above) in at least two common files, in a
    # consistent direction, with at least two gap sizes within
    # 8 of each other (parallel divergence only), tile one
    # larger duplicated region and merge into one finding.
    # A genuine clone in the gap between distant chained
    # blocks is near in at most one file or at inconsistent
    # gaps/directions, and stays its own finding; containment
    # below likewise measures actual spans only, never the
    # min-to-max envelope. Round 4d: tiling is
    # near-contiguous, not overlapping -- a cluster whose
    # spans lie deep inside another cluster's merged spans
    # (gap << 0 in the common files) is containment, decided
    # textually below, not a tiling continuation. Merging it
    # here absorbed a copied submit handler into a
    # style-scaffold cluster chained through the same files.
    cluster_parent = {key: key for key in clusters}

    # Called by _prune_clone_groups. Inputs: key. Returns key.
    def cluster_find(key):
        while cluster_parent[key] != key:
            cluster_parent[key] = cluster_parent[cluster_parent[key]]
            key = cluster_parent[key]
        return key

    cluster_keys = list(clusters)
    for x in range(len(cluster_keys)):
        for y in range(x + 1, len(cluster_keys)):
            key_a, key_b = cluster_keys[x], cluster_keys[y]
            common = set(cluster_spans[key_a]) \
                & set(cluster_spans[key_b])
            if len(common) < 2:
                continue
            near: list[tuple[int, int]] = []
            for rel in common:
                best = None
                for span_a in cluster_spans[key_a][rel]:
                    for span_b in cluster_spans[key_b][rel]:
                        gap = max(span_a[0], span_b[0]) \
                            - min(span_a[1], span_b[1]) - 1
                        direction = 0 if gap < 0 else (
                            1 if span_b[0] > span_a[1] else -1)
                        if best is None or gap < best[0]:
                            best = (gap, direction)
                if best is not None and -2 <= best[0] <= 16:
                    near.append(best)
            if len(near) < 2:
                continue
            if len({direction for _gap, direction in near
                    if direction}) > 1:
                continue  # inconsistent order: distinct clones
            near_gaps = sorted(gap for gap, _direction in near)
            if not any(near_gaps[t + 1] - near_gaps[t] <= 8
                       for t in range(len(near_gaps) - 1)):
                continue  # asymmetric divergence: distinct clones
            cluster_parent[cluster_find(key_a)] = cluster_find(key_b)
    merged_clusters: dict[int, list[int]] = {}
    for key, members in clusters.items():
        merged_clusters.setdefault(cluster_find(key),
                                   []).extend(members)
    if len(merged_clusters) != len(clusters):
        clusters = merged_clusters
        cluster_spans = {key: _cluster_spans(members)
                         for key, members in clusters.items()}
    cluster_size = {
        key: sum(end - start + 1
                 for spans in by_file.values()
                 for start, end in spans)
        for key, by_file in cluster_spans.items()}
    # Duplicated text per clone/cluster, for the textual
    # containment check below (round 4d).
    clone_texts = [_identical_line_texts(root, clone[:2])
                   for clone in clones]
    cluster_texts = {
        key: set().union(*(clone_texts[i] for i in members))
        if members else set()
        for key, members in clusters.items()}

    # Called by _prune_clone_groups, _cluster_contained. Inputs: own, other. Returns bool.
    def _text_contained(own: set, other: set) -> bool:
        return not own or len(own & other) * 2 >= len(own)

    # Called by _prune_clone_groups. Inputs: key. Returns bool.
    def _cluster_contained(key) -> bool:
        own = cluster_spans[key]
        for other_key, other in cluster_spans.items():
            if other_key == key \
                    or cluster_size[other_key] <= cluster_size[key]:
                continue
            # Slack of a few lines: a fragment at the parent
            # envelope's edge (counterpart a few lines past the
            # parent's last fragment) is still the same copied
            # region; a neighbouring distinct clone extends
            # well past the envelope and stays.
            if _text_contained(cluster_texts[key],
                               cluster_texts[other_key]) and all(
                    rel in other and any(
                        max(0, o_start - start)
                        + max(0, end - o_end) <= 8
                        and start <= o_end + 8
                        and end >= o_start - 8
                        for o_start, o_end in other[rel])
                    for rel, spans in own.items()
                    for start, end in spans):
                return True
        return False

    # Contained clones (phase 2d): a single clone whose BOTH
    # regions (anchor + counterpart) lie inside a larger
    # cluster's actual spans is the same duplication reported
    # again, even when its cluster also carries a third-file
    # location outside the parent — remove that clone; the
    # cluster drops only when no clone remains, so a distinct
    # third copy still reports. Actual spans only: a clone in
    # the unoccupied gap of a sprawling chained cluster is
    # inside no span and stays.
    # Called by _prune_clone_groups. Inputs: region, spans_by_file. Returns bool.
    def _region_inside(region, spans_by_file) -> bool:
        rel, start, end = region
        return rel in spans_by_file and any(
            max(0, o_start - start) + max(0, end - o_end) <= 8
            and start <= o_end + 8 and end >= o_start - 8
            for o_start, o_end in spans_by_file[rel])

    pruned_clusters: dict[int, list[int]] = {}
    for key, members in clusters.items():
        kept_members = [
            i for i in members
            if not any(
                other_key != key
                and cluster_size[other_key] > cluster_size[key]
                and _text_contained(clone_texts[i],
                                    cluster_texts[other_key])
                and all(_region_inside(region, other_spans)
                        for region in clones[i][:2])
                for other_key, other_spans in cluster_spans.items())]
        if kept_members:
            pruned_clusters[key] = kept_members
    clusters = {key: members
                for key, members in pruned_clusters.items()
                if not _cluster_contained(key)}
    return clusters


def _describe_clone_group(root: Path, clones: list, members: list,
                          absorbed: set) -> Finding | None:
    """Measure one group and return its report unless it is only scaffolding."""
    # Absorbed fragments do not contribute regions, locations
    # or measured size — unless every member was absorbed
    # (a cycle), in which case keep them all.
    kept = [i for i in members if i not in absorbed] or members
    regions = sorted({region for i in kept
                      for region in clones[i][:2]})
    # Substantive size: the largest single clone, or the
    # largest per-file-pair union (merged fragments of one
    # block pair). A whole-class union would inflate pairwise
    # skeleton reports by summing distinct blocks in one file.
    # Measured in EFFECTIVE lines (guard/delegation idiom
    # excluded, _IDIOM_LINE_RE): severity reflects the
    # substantive logic duplicated, not the span clustering
    # stretched it over (stream E).
    substantive = 0
    readable_any = False
    union_lines = 0

    # Called by _describe_clone_group. Inputs: spans_by_file. Returns None.
    def measure(spans_by_file: dict) -> None:
        nonlocal substantive, readable_any, union_lines
        for rel, spans in spans_by_file.items():
            merged: list[list[int]] = []
            for start, end in sorted(spans):
                # Fragments tiling one copy sit a few lines
                # apart (type-adapted lines break the match);
                # measure them as the one block they are.
                if merged and start <= merged[-1][1] + 9:
                    merged[-1][1] = max(merged[-1][1], end)
                else:
                    merged.append([start, end])
            for start, end in merged:
                union_lines = max(union_lines, end - start + 1)
                _sub, _decl, readable, _comment, _scaffold, \
                    effective = _clone_line_counts(
                        root, rel, start, end)
                readable_any = readable_any or readable
                substantive = max(substantive, effective)

    pairs: dict[tuple, dict] = {}
    for i in kept:
        first, second, _lines = clones[i]
        pair = tuple(sorted((first[0], second[0])))
        by_file = pairs.setdefault(pair, {})
        for rel, start, end in (first, second):
            by_file.setdefault(rel, []).append((start, end))
    for by_file in pairs.values():
        measure(by_file)
    max_lines = max(clones[i][2] for i in kept)
    # Identical-line substance (round 3): the best identical
    # statistics over the kept clones and over each file
    # pair's merged union spans (tiling fragments of one copy
    # measure as the one block). Medium needs at least 8
    # identical effective code lines — counting identifier-
    # normalised lines for renamed-variable mirrored logic
    # at high token similarity — or a logic-dominated long
    # clone (>=5 identical code lines inside >=9 identical
    # lines, code dominating declaration + comment by 3+;
    # phase 2b: an enum constructor + one-line accessors
    # sharing 5 code lines against 3 declaration lines is
    # honestly Low, while 5 logic lines against a signature
    # is Medium). Interface/
    # signature parity (declaration/comment dominated) never
    # reaches Medium on span alone.
    best_stats = None
    stat_regions = [clones[i][:2] for i in kept]
    for by_file in pairs.values():
        merged_by_file = {}
        for rel, spans in by_file.items():
            merged_spans: list[list[int]] = []
            for start, end in sorted(spans):
                if merged_spans and start <= merged_spans[-1][1] + 9:
                    merged_spans[-1][1] = max(
                        merged_spans[-1][1], end)
                else:
                    merged_spans.append([start, end])
            merged_by_file[rel] = merged_spans
        files = sorted(merged_by_file)
        if len(files) == 2:
            for span_a, span_b in zip(merged_by_file[files[0]],
                                      merged_by_file[files[1]]):
                stat_regions.append((
                    (files[0], span_a[0], span_a[1]),
                    (files[1], span_b[0], span_b[1])))
    # Called by _describe_clone_group. Inputs: stats. Returns tuple.
    def _stats_rank(stats: dict) -> tuple:
        renamed = stats["norm_code"] \
            if stats["ratio"] >= 0.8 else 0
        return (max(stats["code"], renamed),
                stats["code"], stats["total"])

    # Per-region identical-substance score (phase 2c): the
    # best identical effective code count of any clone or
    # union pair the region participates in. The anchor
    # must be a location where substantive lines are
    # actually duplicated; an abstract-API/Javadoc region
    # that tiled into the cluster sharing one identical
    # line must not anchor a Medium finding whose real
    # duplication is between implementations.
    region_score: dict[tuple, int] = {}
    region_total: dict[tuple, int] = {}
    all_stats: list[dict] = []
    for regions_pair in stat_regions:
        stats = _identical_clone_stats(root, regions_pair)
        if stats is None:
            continue
        all_stats.append(stats)
        score = _stats_rank(stats)[0]
        for rel, start, _end in regions_pair:
            key = (rel, start)
            if score > region_score.get(key, 0):
                region_score[key] = score
            if stats["total"] > region_total.get(key, 0):
                region_total[key] = stats["total"]
        if best_stats is None \
                or _stats_rank(stats) > _stats_rank(best_stats):
            best_stats = stats
    result = _score_clone_group(regions, all_stats, best_stats, readable_any,
                                union_lines, max_lines, substantive)
    if result is None:
        return None
    severity, display_lines = result
    return _locate_clone_group(root, regions, region_score, region_total,
                               severity, display_lines)


def _score_clone_group(regions, all_stats, best_stats, readable_any,
                       union_lines, max_lines, substantive) -> tuple[str, int] | None:
    """Return severity and defensible line count, or omit a scaffold-only group."""
    # Cluster-level scaffold drop (phase 2b): a cluster that
    # is scaffold all the way through — no substantive code
    # on either side (header/Javadoc/interface parity), or
    # no identical code and at most a mandated signature
    # line (banner/Javadoc tail) — is not duplicated logic,
    # however identical the scaffold is. A signature
    # fragment that tiled with a body fragment has identical
    # code in its union stats and stays; a fuller mirrored
    # declaration block (identical declaration >= 2) with a
    # near-identical body stays Low.
    #
    # Round 4: declaration lines no longer count as code, so
    # this drop now also removes type/dataclass/ORM/router
    # declaration scaffold and signature-only clusters. The
    # one exception is a LARGE identical declaration/config
    # surface (>=16 identical declaration lines inside >=20
    # identical lines at high similarity — a duplicated
    # theme-token/payload type file): that is a real
    # duplicated surface that drifts, kept at Medium below.
    #
    # Round 4b residuals: near-identical scaffold escaped
    # the round-4 bars precisely because it was identical
    # (ratio gate), and small idiom fragments (effect
    # cleanup tail, docstring+empty-init, kwargs tail,
    # signature+docstring, single t() call, generic error
    # ternary, import+_utc_now) survived as pair-only Low
    # findings. The drop is now by substance, not ratio:
    #   - no identical logic line at all (and not a JSX
    #     unit, and not a large declaration surface);
    #   - field-declaration-dominated (ORM/type fields
    #     with at most 2 stray identical code lines);
    #   - small idiom fragment: <=1 identical effective
    #     code line inside <=6 identical lines, reported
    #     for one pair only. The same fragment in >=4
    #     regions is a repeated boilerplate unit (the
    #     error-class __init__ cluster) and reports once
    #     at Low; a JSX unit or mirrored-API method
    #     likewise stays. A small clone with >=2 identical
    #     logic lines is a real clone and stays.
    # A signature fragment that tiled with a body fragment
    # has identical code in its union stats and stays.
    # Called by _medium, _score_clone_group. Inputs: stats. Returns bool.
    def _large_declaration(stats: dict) -> bool:
        # Round 4c: a large identical declaration/config
        # surface stays Medium even with a few code-shaped
        # lines (a ~96-line token surface with two palette
        # openers was pushed Low by the zero-code
        # narrowing). Code must stay a small fraction of
        # the surface; a logic-bearing span earns Medium
        # by the code paths below instead.
        return (stats["declaration"] >= 16
                and stats["total"] >= 20
                and stats["ratio"] >= 0.75
                and stats["code_all"]
                <= max(2, stats["declaration"] // 8))

    # A JSX/config unit exempts the cluster only when the
    # unit itself is dense and near-identical (round 4c:
    # the code_present==0 clause had no JSX exemption and
    # ate a pure-JSX token field / button; an unqualified
    # exemption would resurrect scaffold clusters that
    # merely contain a JSX fragment).
    jsx_unit_cluster = any(
        (s["jsx"] >= 4 and s["jsx_open"] >= 2
         and s["total"] >= 6 and s["ratio"] >= 0.7
         and s["total"] * 2 >= s["nonblank"])
        # Round 4d: a button unit whose one side carries
        # extra style-function lines is not half-identical
        # by span, but >=6 identical JSX lines with >=3
        # opening/attribute lines is still a real UI unit;
        # a closing-tags-only fragment has jsx_open == 0
        # and still drops.
        or (s["jsx"] >= 6 and s["jsx_open"] >= 3
            and s["total"] >= 8 and s["ratio"] >= 0.6)
        for s in all_stats)
    config_unit_cluster = any(
        s["config_decl"] >= 6 and s["total"] >= 8
        and s["ratio"] >= 0.7 and s["field_decl"] <= 2
        and s["total"] * 2 >= s["nonblank"]
        for s in all_stats)
    # Round 4d small argument/prop unit: >=2 identical
    # argument lines carrying real values inside a small
    # near-identical clone is honest Low duplication
    # (a create_user call, a QualityFlag construction, an
    # ErrorState prop block). The mirrored-API signature
    # requirement in round 4c ate these because kwargs
    # are not signature lines; a same-name passthrough
    # tail carries no arg lines and still drops.
    arg_unit_cluster = any(
        s["arg_lines"] >= 2 and 4 <= s["total"] <= 8
        and s["ratio"] >= 0.85 and s["field_decl"] <= 2
        for s in all_stats)
    unit_cluster = jsx_unit_cluster or config_unit_cluster \
        or arg_unit_cluster
    # Mirrored-API unit: a near-identical signature +
    # delegate/near-identical body (2-4 declaration lines,
    # ratio >=0.9) is a real mirrored method, kept Low —
    # unlike a signature fragment whose bodies differ or
    # a field-declaration surface.
    # Round 4c: at least two of the declaration lines
    # must actually be signature lines -- a kwargs/config
    # call tail (``source=source,``) is declaration-shaped
    # but is not a mirrored API surface.
    mirrored_api = any(
        s["ratio"] >= 0.9 and 2 <= s["declaration"] <= 4
        and s["signature"] >= 2
        and s["field_decl"] == 0 and 4 <= s["total"] <= 6
        for s in all_stats)
    if readable_any and best_stats is not None and (
            (not unit_cluster
                and best_stats["code_present"] == 0)
            or (not unit_cluster and not mirrored_api
                and best_stats["code_all"] == 0
                and best_stats["norm_code"] == 0)
            or (not jsx_unit_cluster
                and best_stats["code"] <= 2
                and best_stats["field_decl"] >= 8
                and best_stats["field_decl"] * 5
                >= best_stats["declaration"] * 3)
            # Small fragment: pair-only form, or -- round
            # 4c -- at most one identical executable line
            # in any number of regions (import + signature
            # + one trivial return repeated across model
            # files is scaffold, however often it repeats;
            # a boilerplate unit with >=2 identical
            # executable lines, the error-class __init__,
            # still reports once at Low).
            or (not unit_cluster and not mirrored_api
                and best_stats["code"] <= 1
                and max(s["total"] for s in all_stats) <= 6
                and (len(regions) < 4
                     or best_stats["code_all"] <= 1))) \
            and not any(_large_declaration(s) for s in all_stats):
        return None
    if readable_any and best_stats is not None:
        display_lines = max(union_lines, max_lines)
        # Exact-common display (round 4): the claimed span
        # of a token-shape match can be several times the
        # lines actually identical (claimed 124, exact 35);
        # never claim more duplicated lines than the exact
        # common substance (identifier-normalised lines
        # count for renamed-variable mirrored logic).
        exact_lines = max(
            (s["total"] + (s["norm_code"] - s["code"]
                           if s["ratio"] >= 0.8 else 0)
             for s in all_stats), default=0)
        if exact_lines >= 3:
            display_lines = min(display_lines, exact_lines)
        # Severity scale (round 4b recalibration; DESIGN.md
        # "jscpd severity scale"). Medium is earned by
        # exact-common substance AND density together — a
        # long scaffold-heavy span sharing generic frame
        # lines is Low however long jscpd claims it is,
        # while a dense duplicated unit is Medium even
        # when many of its lines are declaration/JSX
        # frame. Any stat region (single clone or tiling
        # union) may earn Medium; the inflated union alone
        # cannot. Paths:
        #   A substantive: >=8 identical effective code
        #     lines (identifier-normalised counts at high
        #     similarity), token ratio >=0.4, and at least
        #     half the fuller side actually identical.
        #   A' absolute: >=15 identical effective code
        #     lines at ratio >=0.35 — that much copied
        #     logic is Medium even inside a longer span.
        #   B unit: >=15 identical lines forming one dense
        #     unit (ratio >=0.7, at least half identical,
        #     >=4 code lines or a JSX unit, not field-declaration
        #     scaffold unless it is a JSX unit) — a copied
        #     error class / pill-row whose frame lines are
        #     declaration-shaped.
        #   C small logic: >=5 code lines dominating a
        #     >=9-line identical span at ratio >=0.75.
        #   Large declaration surface (above).
        # Everything else is Low: in particular exact
        # clones of <=10 lines with <5 dominating code
        # lines, and scaffold spans whose identical lines
        # are a minority of the span.
        # Called by _score_clone_group. Inputs: stats. Returns bool.
        def _medium(stats: dict) -> bool:
            if _large_declaration(stats):
                return True
            code = stats["code"]
            norm = stats["norm_code"] \
                if stats["ratio"] >= 0.8 else 0
            substantive = max(code, norm)
            # Identical comment/import lines are frame,
            # not unit substance: a shared docstring must
            # not inflate a small logic clone to Medium.
            unit_total = stats["total"] - stats["comment"] \
                - stats["import"]
            dense = unit_total * 2 >= stats["nonblank"]
            if substantive >= 15 and stats["ratio"] >= 0.35:
                return True
            if substantive >= _JSCPD_MEDIUM_SUBSTANTIVE \
                    and stats["ratio"] >= 0.4 and dense:
                return True
            # Round 4c: >=4 effective code lines (or a
            # JSX unit) -- a fetch-effect frame / simple
            # API wrappers carry at most 3 once frame
            # idiom is excluded, while a copied error
            # class carries 4 and a pill-row is JSX.
            # Round 4d: the unit path does not earn Medium
            # for a cluster spread over many regions --
            # the same frame/JSX boilerplate in seven or
            # more places is the screen scaffold every
            # copy carries, reported once at Low (like
            # the error-class cluster). Substantive logic
            # (paths A/A') and a large declaration
            # surface still earn Medium however many
            # copies there are; a dense unit in a few
            # places (pill-row, error class) stays Medium.
            if unit_total >= 15 and len(regions) < 7 \
                    and (code >= 4 or stats["jsx"] >= 8) \
                    and stats["ratio"] >= 0.7 and dense \
                    and (stats["jsx"] >= 8
                         or stats["declaration"] <= code * 3):
                return True
            return (
                code >= _JSCPD_MEDIUM_LINES_SUBSTANTIVE
                and stats["total"]
                >= _JSCPD_MEDIUM_LINES - 1
                and stats["ratio"] >= 0.75
                # Code density: a small helper loop
                # padded with braces (5 code lines in a
                # 14-line span) is Low; 5 logic lines in
                # a 9-line span is Medium. Brace lines
                # must not inflate total. Round 4d: the
                # density counts identical executable
                # lines (code_all) -- a verbatim small
                # unit's frame lines (call openers, a
                # bare return) are part of the copied
                # unit, and excluding them understated a
                # dense unavailable-branch / error-handler
                # clone to Low. The >=5 effective-code
                # bar still keeps simple wrappers and
                # request helpers (<=4) Low.
                and stats["code_all"] * 2 >= stats["nonblank"]
                and code >= stats["declaration"]
                + stats["comment"] + 2)

        severity = "Medium" if any(
            _medium(s) for s in all_stats) else "Low"
    elif readable_any:
        display_lines = max(union_lines, max_lines)
        severity = "Medium" if (
            substantive >= _JSCPD_MEDIUM_SUBSTANTIVE
            or (display_lines >= _JSCPD_MEDIUM_LINES
                and substantive >= _JSCPD_MEDIUM_LINES_SUBSTANTIVE)
        ) else "Low"
    else:
        # Files unreadable: fall back to raw clone size.
        severity = "Medium" if max_lines >= 10 else "Low"
        display_lines = max_lines
    return severity, display_lines


def _locate_clone_group(root, regions, region_score, region_total,
                        severity, display_lines) -> Finding:
    """Anchor the finding in production code and consolidate overlapping copies."""
    # Anchor on a production region when the class has one;
    # cap only when the anchor (or every region) is non-prod.
    contexts = {region: _file_context(root, region[0])
                for region in regions}
    anchor = next((r for r in regions if contexts[r] is None),
                  regions[0])
    # Re-anchor a mis-anchored cluster (phase 2c): the
    # alphabetical-first region shares at most 2 identical
    # substantive lines with any counterpart while another
    # region pair shares many (>=5) — the finding belongs
    # at the substantive pair, not at the abstract
    # declaration/Javadoc region that merely tiled in.
    # The scaffold region also leaves the location list:
    # it is not another copy of the duplicated logic.
    reanchored = False
    unit_best_total = 0
    if region_score.get((anchor[0], anchor[1]), 0) <= 2:
        substantive_regions = [
            r for r in regions
            if region_score.get((r[0], r[1]), 0)
            >= _JSCPD_MEDIUM_LINES_SUBSTANTIVE]
        if substantive_regions:
            production = [r for r in substantive_regions
                          if contexts[r] is None]
            pool = production or substantive_regions
            best_score = max(
                region_score[(r[0], r[1])] for r in pool)
            anchor = next(
                r for r in pool
                if region_score[(r[0], r[1])] == best_score)
            reanchored = True
    if not reanchored:
        # Round 4d unit re-anchor: the alphabetical-first
        # region is only a small fragment of the cluster
        # (a style-entry fragment, an effect-cleanup tail)
        # while another pair carries at least twice the
        # identical lines and a real unit (>=15). The
        # finding belongs at that pair, with its honest
        # line count; fragment locations sharing less
        # than half the unit leave the location list
        # below instead of claiming the full unit.
        anchor_total = region_total.get(
            (anchor[0], anchor[1]), 0)
        best_total = max(region_total.values(), default=0)
        if best_total >= 15 and anchor_total * 2 < best_total:
            unit_regions = [
                r for r in regions
                if region_total.get((r[0], r[1]), 0)
                == best_total]
            production = [r for r in unit_regions
                          if contexts[r] is None]
            pool = production or unit_regions
            if pool:
                anchor = pool[0]
                reanchored = True
                unit_best_total = best_total
    context = contexts[anchor]
    if context is None and all(contexts[r] is not None
                               for r in regions):
        context = contexts[regions[0]]
    label = ""
    if context is not None:
        label = _context_label(context, "Low", severity)
        severity = _cap_severity(severity, "Low")
    # Build-script boilerplate (require/header blocks shared
    # by build-*.js entry points) caps at Low like example
    # context; a production clone of the same code does not.
    if context is None and all(
            re.match(r"build[-_.]",
                     Path(region[0]).name.lower())
            for region in regions):
        label = _cap_label("build-script context", "Low", severity)
        severity = _cap_severity(severity, "Low")
    # The claimed clone size can exceed the file itself
    # (generated-bundle reports); never claim more lines
    # than the anchor file has.
    anchor_lines = _file_lines(root, anchor[0])
    if anchor_lines:
        display_lines = min(display_lines, len(anchor_lines))
    # Location list cosmetics (re-verification): dedupe by
    # (file, start) — the same location arrived with several
    # fragment lengths — and remove the finding's own
    # location, including offset fragments of the anchor block
    # in the anchor file ("also appears in" itself a few
    # lines later). A non-overlapping second location in the
    # anchor file is a real other location and stays.
    deduped_regions: dict[tuple, tuple] = {}
    for region in regions:
        key = (region[0], region[1])
        if key not in deduped_regions \
                or region[2] > deduped_regions[key][2]:
            deduped_regions[key] = region
    # The anchor block may be a chain of tiling fragments;
    # fragment locations inside that merged span in the
    # anchor file are the finding itself, not other
    # locations. The span grows over the fragment gaps
    # clustering merges (<=32 for a docstring fragment), so
    # a merged second fragment in the anchor file is not
    # listed as another copy of itself; a genuinely separate
    # copy in the anchor file sits further away and stays.
    anchor_span = [anchor[1], anchor[2]]
    changed = True
    while changed:
        changed = False
        for region in deduped_regions.values():
            if region[0] != anchor[0]:
                continue
            if region[1] <= anchor_span[1] + 32 \
                    and region[2] >= anchor_span[0] - 32:
                if region[1] < anchor_span[0] \
                        or region[2] > anchor_span[1]:
                    anchor_span[0] = min(anchor_span[0], region[1])
                    anchor_span[1] = max(anchor_span[1], region[2])
                    changed = True
    others = [r for r in sorted(deduped_regions.values())
              if not (r[0] == anchor[0]
                      and r[1] <= anchor_span[1]
                      and r[2] >= anchor_span[0])]
    if not others:
        others = [r for r in sorted(deduped_regions.values())
                  if r != anchor]
    # Sub-fragment starts inside the same copy are one
    # location, not several (stream E): collapse same-file
    # regions that overlap or tile within the fragment gap
    # into the earliest start. Genuinely separate copies in
    # one file (further apart) each stay listed.
    collapsed: list[list] = []
    for region in others:
        if collapsed and collapsed[-1][0] == region[0] \
                and region[1] <= collapsed[-1][2] + 9:
            collapsed[-1][2] = max(collapsed[-1][2], region[2])
        else:
            collapsed.append([region[0], region[1], region[2]])
    others = [tuple(region) for region in collapsed]
    if reanchored:
        if unit_best_total:
            kept_others = [
                r for r in others
                if region_total.get((r[0], r[1]), 0) * 2
                >= unit_best_total]
        else:
            kept_others = [
                r for r in others
                if region_score.get((r[0], r[1]), 0) > 2]
        if kept_others:
            others = kept_others
    locations = ", ".join(
        f"{rel} (line {start})" for rel, start, _end in others[:5])
    if len(others) > 5:
        locations += f", and {len(others) - 5} more locations"
    return Finding(
        tool="jscpd", rule_id="jscpd-duplicate",
        category="duplication", severity=severity,
        file=anchor[0], line=anchor[1], col=0,
        message=f"Duplicated code ({display_lines} lines) also "
                f"appears in {locations}.{label}",
        fix="Extract the duplicated block into a shared function.",
        safe_fix=False,
    )


# Called by _parse_osv. Inputs: vulns. Returns str | None.
def _osv_fixed_version(vulns: list[dict]) -> str | None:
    """First fixed version in the advisories' affected ranges."""
    for vuln in vulns:
        for affected in vuln.get("affected") or []:
            for range_ in affected.get("ranges") or []:
                if range_.get("type") not in ("ECOSYSTEM", "SEMVER", None):
                    continue  # GIT ranges "fix" at a commit hash
                for event in range_.get("events") or []:
                    if isinstance(event, dict) and event.get("fixed"):
                        fixed = str(event["fixed"])
                        if fixed[:1].isdigit():
                            return fixed
    return None


# Translate osv report fields into project-relative findings for the common review queue.
def _parse_osv(data: dict, root: Path) -> list[Finding]:
    """Parse OSV-Scanner output: one finding per advisory GROUP.

    OSV lists the same advisory under several ids (PYSEC + GHSA,
    aliases naming the CVE) — the old per-vulnerability parse
    reported each id as its own finding, doubling counts, and the
    PYSEC copy (no database_specific severity) understated severity
    as Medium. The scanner's own ``groups`` say which ids are one
    advisory; severity is the group's max_severity (CVSS) when
    present. Phantom versions (pinned nowhere in the repo) drop;
    scope caps and canonical form come from _vuln_finding, shared
    with Trivy so the same package+advisory dedups across tools.
    """
    findings: list[Finding] = []
    index = None
    for result in data.get("results") or []:
        source = result.get("source") or {}
        source_path = _rel(source.get("path"), root)
        for pkg in result.get("packages") or []:
            package = pkg.get("package") or {}
            pkg_name = package.get("name") or ""
            pkg_version = package.get("version") or ""
            if index is None:
                index = _dep_index(root)
            if index.is_phantom(source_path, pkg_name, pkg_version):
                continue  # scanner-resolved version, pinned nowhere
            vulns = pkg.get("vulnerabilities") or []
            by_id = {v.get("id"): v for v in vulns if v.get("id")}
            groups = pkg.get("groups") or []
            grouped_ids: set[str] = set()
            advisories: list[tuple[list[str], list[dict], object]] = []
            for group in groups:
                ids = [i for i in (group.get("ids") or []) if i]
                aliases = [a for a in (group.get("aliases") or []) if a]
                members = [by_id[i] for i in ids if i in by_id]
                grouped_ids.update(ids)
                advisories.append((ids + aliases, members,
                                   group.get("max_severity")))
            for vuln in vulns:
                if vuln.get("id") in grouped_ids:
                    continue
                ids = [vuln.get("id") or "OSV-unknown"] + \
                    [a for a in (vuln.get("aliases") or []) if a]
                advisories.append((ids, [vuln], None))
            for ids, members, max_severity in advisories:
                advisory = _canonical_advisory(ids)
                rated = None
                if max_severity is not None:
                    try:
                        if float(max_severity) > 0:
                            rated = map_severity(float(max_severity))
                    except (TypeError, ValueError):
                        rated = map_severity(max_severity)
                if rated is not None:
                    severity = rated
                else:
                    severity = "Medium"
                    for member in members:
                        db_severity = (member.get("database_specific")
                                       or {}).get("severity")
                        if db_severity:
                            candidate = map_severity(db_severity)
                            if _SEVERITY_RANK[candidate] > \
                                    _SEVERITY_RANK[severity]:
                                severity = candidate
                summary = next((m.get("summary") for m in members
                                if m.get("summary")), advisory)
                finding = _vuln_finding(
                    "osv", advisory, pkg_name, pkg_version, severity,
                    source_path, summary, _osv_fixed_version(members),
                    root, index, aliases=ids)
                # A known fixed version is a safe mechanical bump;
                # without one the old behaviour (safe_fix when the
                # package is named) is kept.
                finding.safe_fix = bool(pkg_name)
                findings.append(finding)
    return findings


_VULN_MESSAGE_RE = re.compile(
    r"^Vulnerable dependency (\S+) (\S*) \(([^)]+)\)\.")
_VULN_FIXED_RE = re.compile(r"^Upgrade \S+ to ([^ .]+)\.")
_VULN_ALIASES_RE = re.compile(r"Aliases: ([^.]+)\.")
_VULN_SUMMARY_RE = re.compile(r"Advisory: (.+?)(?: Aliases:|$)")
_ADVISORY_ID_RE = re.compile(
    r"CVE-\d{4}-\d{4,}|GHSA-[\w]{4}-[\w]{4}-[\w]{4}"
    r"|GO-\d{4}-\d+|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d+",
    re.IGNORECASE)
_SUMMARY_STOPWORDS = {
    "the", "a", "an", "in", "of", "to", "for", "and", "or",
    "has", "have", "is", "are", "via", "with", "on", "by",
}


# Called by merge_advisory_findings. Inputs: finding. Returns dict | None.
def _advisory_identity(finding: Finding) -> dict | None:
    """Parsed identity of a canonical vulnerability finding."""
    match = _VULN_MESSAGE_RE.match(finding.message or "")
    if not match:
        return None
    ids = {finding.rule_id.upper()}
    alias_match = _VULN_ALIASES_RE.search(finding.fix or "")
    if alias_match:
        ids.update(i.upper() for i in
                   _ADVISORY_ID_RE.findall(alias_match.group(1)))
    fixed_match = _VULN_FIXED_RE.match(finding.fix or "")
    summary_match = _VULN_SUMMARY_RE.search(finding.fix or "")
    summary = summary_match.group(1) if summary_match else ""
    return {
        "file": finding.file,
        "pkg": match.group(1).lower(),
        "version": match.group(2).lstrip("v"),
        "ids": ids,
        "fixed": (fixed_match.group(1).lstrip("v")
                  if fixed_match else None),
        "summary_tokens": {
            token for token in re.findall(r"[a-z0-9]+", summary.lower())
            if token not in _SUMMARY_STOPWORDS and len(token) > 2},
    }


# Called by merge_advisory_findings. Inputs: a, b. Returns bool.
def _same_advisory(a: dict, b: dict) -> bool:
    """True when two vuln identities are one advisory.

    Same manifest + package + installed version is necessary but
    NOT sufficient — distinct advisories for one package must
    never merge. Sufficiency is alias overlap (one tool's GHSA
    is the other's listed alias of its CVE), or — when neither
    record carries the other's id — a GHSA/CVE pair with the
    same fixed version and substantially the same advisory
    title. Same package+version+fixed with different titles
    stays two findings.
    """
    if (a["file"], a["pkg"], a["version"]) != \
            (b["file"], b["pkg"], b["version"]):
        return False
    if a["ids"] & b["ids"]:
        return True
    kinds = {next((i.split("-")[0] for i in ids
                   if i.startswith(("CVE-", "GHSA-"))), "")
             for ids in (a["ids"], b["ids"])}
    if kinds != {"CVE", "GHSA"}:
        return False
    if not a["fixed"] or a["fixed"] != b["fixed"]:
        return False
    tokens_a, tokens_b = a["summary_tokens"], b["summary_tokens"]
    if not tokens_a or not tokens_b:
        return False
    overlap = len(tokens_a & tokens_b) / len(tokens_a | tokens_b)
    return overlap >= 0.5


def merge_advisory_findings(findings: list[Finding]) -> list[Finding]:
    """Merge cross-tool reports of one advisory (phase 2b).

    Trivy may name an advisory by GHSA with no CVE anywhere in
    its record while OSV names the CVE and lists the GHSA as an
    alias (verified on real output); per-tool canonicalisation
    cannot merge those, so the scanner buffers vulnerability
    findings from both tools and merges here. The CVE-named
    report wins as the display identity, severity is the max,
    and alias ids from both sides are preserved. Non-vuln
    findings pass through untouched; distinct advisories for
    the same package stay separate (_same_advisory).
    """
    merged: list[Finding] = []
    identities: list[dict | None] = []
    for finding in findings:
        identity = (_advisory_identity(finding)
                    if finding.category == "vulnerability" else None)
        if identity is None:
            merged.append(finding)
            identities.append(None)
            continue
        target = next(
            (i for i, other in enumerate(identities)
             if other is not None and _same_advisory(other, identity)),
            None)
        if target is None:
            merged.append(finding)
            identities.append(identity)
            continue
        kept = merged[target]
        kept_identity = identities[target]
        # CVE-named report is the display identity; the other
        # side's ids join its alias list, severity is the max.
        if (not kept.rule_id.upper().startswith("CVE-")
                and finding.rule_id.upper().startswith("CVE-")) or (
                kept.tool == "trivy" and finding.tool == "osv"
                and finding.rule_id.upper().startswith("CVE-")):
            # Deterministic display identity (OSV CVE report wins)
            # regardless of tool completion / cache order, so an
            # incremental scan and a clean full scan agree exactly.
            finding.severity = max(
                (finding.severity, kept.severity),
                key=lambda s: _SEVERITY_RANK.get(s, 1))
            merged[target] = finding
            kept = finding
        else:
            kept.severity = max(
                (kept.severity, finding.severity),
                key=lambda s: _SEVERITY_RANK.get(s, 1))
        all_ids = kept_identity["ids"] | identity["ids"]
        aliases = sorted(i for i in all_ids
                         if i != kept.rule_id.upper())
        kept.fix = _VULN_ALIASES_RE.sub("", kept.fix or "").rstrip()
        if aliases:
            kept.fix += f" Aliases: {', '.join(aliases)}."
        kept_identity["ids"] = all_ids
    return merged


_PARSERS = {
    "semgrep": lambda d, r: _parse_semgrep(d, r),
    "trivy": lambda d, r: _parse_trivy(d, r),
    "gitleaks": lambda d, r: _parse_gitleaks(d, r),
    "ruff": lambda d, r: _parse_ruff(d, r),
    "biome": lambda d, r: _parse_biome(d, r),
    "jscpd": lambda d, r: _parse_jscpd(d, r),
    "osv": lambda d, r: _parse_osv(d, r),
}


# Called by scanner and tool adapters. Inputs: tool_name, raw_stdout, root. Returns list[Finding].
def normalize(tool_name: str, raw_stdout, root) -> list[Finding]:
    """Parse one tool's raw stdout into a list of Findings.

    Never raises: bad JSON or an unknown tool returns [] (and logs).
    Lizard is the exception — its output is CSV/XML, parsed directly.

    Findings on vendored / generated third-party files are dropped
    here (see codescope.vendored): the external tools have no
    uniform per-file exclude flag, so the normalizer is the single
    choke point — a Ruff finding on fmt's vendored ``support/docopt.py``
    or a Lizard finding on its vendored ``test/gtest/`` files never
    reaches the report, whichever tool produced it. The own-rules
    scan excludes the same files earlier, in input.discover_files.
    """
    root = Path(root)
    tool = (tool_name or "").lower().replace("-", "_")
    if tool == "osv_scanner":
        tool = "osv"
    try:
        if tool == "lizard":
            findings = _parse_lizard(raw_stdout or "", root)
        else:
            data = _load_json(raw_stdout or "")
            if data is None:
                return []
            parser = _PARSERS.get(tool)
            if parser is None:
                logger.warning("no normalizer for tool %r", tool_name)
                return []
            findings = parser(data, root)
    except Exception as exc:  # never let a parser crash the scan
        logger.warning("normalizer failed for %s: %s", tool_name, exc)
        return []
    return [f for f in findings if not _is_vendored_finding(f, root)]


# Called by normalize. Inputs: finding, root. Returns bool.
def _is_vendored_finding(finding: Finding, root: Path) -> bool:
    """True if a finding points at a vendored / generated file."""
    if not finding.file:
        return False
    try:
        return is_vendored(root, finding.file)
    except Exception as exc:  # a detector failure must not drop findings
        logger.warning("vendored check failed for %s: %s", finding.file, exc)
        return False


__all__ = ["map_severity", "normalize", "path_context",
           "is_fixture_data_path", "merge_advisory_findings",
           "syntax_message"]
