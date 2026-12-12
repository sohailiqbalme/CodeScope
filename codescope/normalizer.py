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
"""
from __future__ import annotations

import csv
import io
import json
import logging
import os
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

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


def map_severity(value) -> str:
    """Map a tool's severity string to a Finding severity."""
    if value is None:
        return "Medium"
    if isinstance(value, (int, float)):
        return "Critical" if value >= 9 else "High" if value >= 7 else \
            "Medium" if value >= 4 else "Low"
    return SEVERITY_MAP.get(str(value).strip().lower(), "Medium")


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


def _cap_severity(severity: str, cap: str | None) -> str:
    """*severity*, lowered to *cap* when it exceeds it (never raised)."""
    if cap is None:
        return severity
    return severity if _SEVERITY_RANK.get(severity, 1) <= _SEVERITY_RANK[cap] else cap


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
        r"|^benchmarks?$"),
    "docs": re.compile(r"^docs?$|^documentation$"),
}
# Priority when several contexts match (tests/fixtures -> fixture).
_CONTEXT_ORDER = ("fixture", "test", "example", "docs")
_DOC_SUFFIXES = {".md", ".rst", ".adoc"}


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
    dirs, name = parts[:-1], parts[-1]
    for context in _CONTEXT_ORDER:
        pattern = _CONTEXT_DIRS[context]
        if any(pattern.match(part) for part in dirs):
            return context
    if "fixture" in name:
        return "fixture"
    if name == "conftest.py" or _is_test_file(rel_path):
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


def _cap_label(reason: str, cap: str, severity: str) -> str:
    """Same truthfulness rule for non-context caps."""
    if _SEVERITY_RANK.get(severity, 1) <= _SEVERITY_RANK[cap]:
        return f" [{reason}: severity ceiling {cap}]"
    return f" [{reason}: severity capped at {cap}]"


# Published sample values that are not credentials for anything: the
# RFC 6455 section 1.3 sample Sec-WebSocket-Key nonce, the AWS
# documentation example key pair, and Stripe's documentation test key.
# A flagged line containing one of these is a false positive by
# construction, in any context, and the finding is dropped. Two
# values are written as concatenated halves so no secret-shaped
# literal sits in this source (GitHub push protection).
_KNOWN_SAMPLE_VALUES = (
    "dGhlIHNhbXBsZSBub25jZQ==",  # RFC 6455 sample nonce
    "AKIAIOSFODNN7EXAMPLE",  # AWS docs example access key id
    "wJalrXUtnFEMI/K7MDENG/" "bPxRfiCYEXAMPLEKEY",  # AWS docs example secret
    "sk_test_4eC39HqLyj" "WDarjtT1zdp7dc",  # Stripe docs example test key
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


def _flagged_line(root: Path, rel_path: str, line: int) -> str:
    lines = _file_lines(root, rel_path)
    if 1 <= line <= len(lines):
        return lines[line - 1]
    return ""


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


def _is_known_sample(line_text: str) -> bool:
    return any(value in line_text for value in _KNOWN_SAMPLE_VALUES)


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


def _secret_kind(rule_id: str) -> str | None:
    """Canonical secret kind for cross-tool dedup, or None."""
    lowered = (rule_id or "").lower()
    if "private-key" in lowered or "private_key" in lowered:
        return "private-key"
    if "aws-access-key" in lowered or "aws-access-token" in lowered:
        return "aws-access-key"
    return None


def _private_key_header_line(root: Path, rel_path: str, reported: int) -> int:
    """Line of the BEGIN ... PRIVATE KEY header (tools disagree by a
    line: Trivy reports the match end, others the header)."""
    for index, text in enumerate(_file_lines(root, rel_path), start=1):
        if "PRIVATE KEY-----" in text and "BEGIN" in text:
            return index
    return reported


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
    # math/rand import finding whose use sites carry #nosec: the
    # developer already audited the randomness as non-security.
    if "math" in cid and "random" in cid:
        if any("#nosec" in text for text in lines):
            return True, None, ""
        return False, None, ""  # use-context unknowable: keep, document

    # Dependency-cooldown / minimum-release-age: supply-chain
    # hardening suggestion, not a defect in the code (round 2:
    # dependabot x4, uv x1, npm x1 at Medium).
    if "cooldown" in cid or "minimum-release-age" in cid \
            or "min-release-age" in cid:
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

    return False, None, ""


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
        if finding.rule_id != "insecure-http-request":
            deduped.append(finding)
            continue
        key = (finding.file, finding.line)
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


def _manifest_ecosystem(filename: str) -> str | None:
    name = filename.lower()
    if name in _MANIFEST_ECOSYSTEM:
        return _MANIFEST_ECOSYSTEM[name]
    if name.startswith("requirements") and name.endswith(".txt"):
        return "python"
    if name.endswith("-requirements.txt"):
        return "python"
    return None


def _norm_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", (name or "").strip().lower())


def _norm_version(version: str) -> str:
    text = (version or "").strip().lower().lstrip("v")
    text = text.split("+", 1)[0].replace("-", ".")
    parts = text.split(".")
    while len(parts) > 1 and parts[-1] == "0":
        parts.pop()
    return ".".join(parts)


def _group_scope(group: str) -> str:
    """Scope of a dependency-group name (docs/tests/dev/typing/...)."""
    lowered = (group or "").lower()
    if any(word in lowered for word in ("doc",)):
        return "docs"
    if any(word in lowered for word in ("test",)):
        return "test"
    return "dev"


class _DepIndex:
    """Pins + scope data from every manifest/lockfile under root."""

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
_SECTION_KEYWORDS = (
    ("test", ("test", "testing")),
    ("docs", ("doc", "documentation")),
    ("dev", ("dev", "development", "lint", "typing", "ci", "build",
             "pre-commit", "precommit")),
    ("runtime", ("runtime", "production", "main", "core", "dependencies",
                 "requirements")),
)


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


def _filename_scope(filename: str) -> str:
    lowered = filename.lower()
    if "test" in lowered:
        return "test"
    if "doc" in lowered:
        return "docs"
    if "dev" in lowered:
        return "dev"
    return "runtime"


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
        def dep_names(specs) -> list[str]:
            return [_norm_pkg(spec["name"]) for spec in specs or []
                    if isinstance(spec, dict) and spec.get("name")]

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


def _canonical_advisory(ids: list[str]) -> str:
    """One advisory id for dedup: CVE preferred (Trivy's usual id,
    present in OSV aliases), else the first id."""
    for candidate in ids:
        if candidate and candidate.upper().startswith("CVE-"):
            return candidate.upper()
    return ids[0] if ids else "unknown"


def _vuln_finding(tool: str, advisory: str, pkg: str, version: str,
                  severity: str, manifest_rel: str, summary: str,
                  fixed: str | None, root: Path,
                  index: _DepIndex) -> Finding:
    """Canonical dependency-vulnerability Finding.

    Identical (file, line 0, rule_id, message) for OSV and Trivy
    reports of the same package+advisory in the same manifest, so
    the existing dedup merges them. The tool-specific summary moves
    to the fix text (not part of the dedup key) so no information
    is lost.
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
    return Finding(
        tool=tool, rule_id=advisory, category="vulnerability",
        severity=_cap_severity(severity, cap),
        file=manifest_rel, line=0, col=0, message=message,
        fix=fix, safe_fix=bool(fixed),
    )


def _parse_trivy(data: dict, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    index = None  # built lazily, only when a vulnerability needs scope
    for result in data.get("Results") or []:
        target = _rel(result.get("Target"), root)
        for vuln in result.get("Vulnerabilities") or []:
            if index is None:
                index = _dep_index(root)
            pkg = vuln.get("PkgName") or ""
            advisory = _canonical_advisory(
                [vuln.get("VulnerabilityID") or "CVE-unknown"])
            findings.append(_vuln_finding(
                "trivy", advisory, pkg,
                vuln.get("InstalledVersion") or "",
                map_severity(vuln.get("Severity")), target,
                vuln.get("Title") or advisory,
                vuln.get("FixedVersion"), root, index))
        for mis in result.get("Misconfigurations") or []:
            context = path_context(target)
            raw_severity = map_severity(mis.get("Severity"))
            severity = _cap_severity(
                raw_severity, "Low" if context else None)
            message = mis.get("Title") or mis.get("Description") \
                or "Misconfiguration"
            if context:
                message += _context_label(context, "Low", raw_severity)
            findings.append(Finding(
                tool="trivy", rule_id=mis.get("ID") or "misconfig",
                category="security", severity=severity,
                file=target, line=0, col=0,
                message=message,
                fix=mis.get("Resolution") or "",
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


def _parse_ruff(data, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    items = data if isinstance(data, list) else []
    for item in items:
        code = item.get("code") or "ruff"
        loc = item.get("location") or {}
        fix = item.get("fix") or {}
        if code == "E999":
            severity, category = "Critical", "error"
        elif code.startswith("F82") or code.startswith("F63"):
            severity, category = "High", "error"
        elif code.startswith(("F", "E9")):
            severity, category = "Medium", "error"
        else:
            severity, category = "Medium", "warning"
        findings.append(Finding(
            tool="ruff", rule_id=code, category=category, severity=severity,
            file=_rel(item.get("filename"), root),
            line=int(loc.get("row") or 0), col=int(loc.get("column") or 0),
            message=item.get("message") or code,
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
    "lint/complexity": "Medium",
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
}

_HOOK_NAMES = ("before", "after", "beforeEach", "afterEach",
               "beforeAll", "afterAll")

# Object.prototype members are not globals: binding one locally
# (destructured or as a parameter) shadows nothing.
_PROTOTYPE_MEMBERS = {
    "hasOwnProperty", "isPrototypeOf", "propertyIsEnumerable",
    "toString", "toLocaleString", "valueOf", "constructor",
}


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


def _is_declaration_file(rel_path: str) -> bool:
    return bool(re.search(r"\.d\.(ts|mts|cts)$", rel_path.lower()))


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
    return _min_severity(map_severity(tool_severity), cap)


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
        severity = _biome_severity(rule_id, diag.get("severity"),
                                   rel_path, line, root)
        context = path_context(rel_path)
        if context is not None:
            message += _context_label(context, "Low", severity)
            severity = _cap_severity(severity, "Low")
        findings.append(Finding(
            tool="biome", rule_id=rule_id,
            category="security" if rule_id.startswith("lint/security/")
            else ("error" if severity in ("Critical", "High") else "warning"),
            severity=severity, file=rel_path, line=line, col=col,
            message=message,
            fix="Run `biome check --write` to apply safe fixes.",
            safe_fix=False,
        ))
    return findings


_LIZARD_LOC_RE = re.compile(r"^(.*)@(\d+)-(\d+)@(.+)$")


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
    return Finding(
        tool="lizard", rule_id="CCN", category="complexity",
        severity=severity, file=rel_path, line=line, col=0,
        message=f"Function '{func_name}' has cyclomatic complexity "
                f"{int(ccn)} (threshold 15).{label}",
        fix=f"Split '{func_name}' into smaller functions.",
        safe_fix=False,
    )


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


def _is_header_duplicate(first_rel: str, first_start: int, lines: int,
                         second_rel: str, second_start: int,
                         root: Path) -> bool:
    """True when the duplicated block lies entirely inside the leading
    boilerplate region (license header + imports) of BOTH files.

    Every file in a project carries the same license header, so
    jscpd reports it as "duplicated code" once per file pair — 230
    of Slim's 342 findings, 75 of commons-cli's 156, 48 of zlib's
    179. That is not duplication worth reporting: no logic is shared
    and nothing can drift apart. A block that reaches any real code
    line in either file is kept.
    """
    if first_start < 1 or second_start < 1 or lines < 1:
        return False
    first_end = first_start + lines - 1
    second_end = second_start + lines - 1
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
    r"^[A-Za-z_][\w]*\s*(?::\s*[^()]+|=[^=].*)?,\s*$"
    r"|^[A-Za-z_][\w]*\s*=\s*[\w.]*"
    r"(?:TypeVar|NewType|TypeAliasType)\s*\(")
_BRACE_ONLY_RE = re.compile(r"^[\{\}\(\)\[\];,]+$")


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
    kinds: list[tuple[str, str]] = []
    in_block = False       # /* ... */
    in_docstring = None    # python triple-quote delimiter
    for index, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        kind = "code"
        if in_docstring:
            kind = "comment"
            if in_docstring in stripped:
                in_docstring = None
        elif in_block:
            kind = "comment"
            if "*/" in stripped:
                in_block = False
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
        elif _is_boilerplate_line(stripped) \
                or stripped in ("'use strict';", '"use strict";',
                                "'use strict'", '"use strict"'):
            kind = "import"
        elif _BRACE_ONLY_RE.match(stripped):
            kind = "brace"
        elif re.match(r"^@[\w.]+(\(.*\))?$", stripped):
            kind = "declaration"  # annotation / decorator
        elif _DECLARATION_RE.match(stripped) \
                or _SIGNATURE_PARAM_RE.match(stripped):
            kind = "declaration"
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
    r"|[\w.]+\.\w*[Nn]ull\w*\([^)]*\)\s*;?$)")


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
                    if kind == "code" and not _IDIOM_LINE_RE.match(text))
    declaration = sum(1 for kind, _ in kinds if kind == "declaration")
    comment = sum(1 for kind, _ in kinds if kind == "comment")
    scaffold = comment + sum(1 for kind, _ in kinds if kind == "import")
    return substantive, declaration, True, comment, scaffold, effective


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
        lines = int(dup.get("lines") or 0)
        first_start = int(first.get("start") or 0)
        second_start = int(second.get("start") or 0)
        if _is_header_duplicate(first_rel, first_start, lines,
                                second_rel, second_start, root):
            continue
        regions = (
            (first_rel, first_start, first_start + max(lines, 1) - 1),
            (second_rel, second_start, second_start + max(lines, 1) - 1),
        )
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
                    and lines < 10) \
                    or (sub <= 1 and decl == 0 and lines < 10) \
                    or (sub <= 1 and decl <= 3 and scaffold >= 2
                        and lines < 10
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
        clones.append((regions[0], regions[1], lines))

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

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def overlap_lines(a: tuple, b: tuple) -> int:
        if a[0] != b[0]:
            return 0
        return max(0, min(a[2], b[2]) - max(a[1], b[1]) + 1)

    def overlap_ratio(a: tuple, b: tuple) -> float:
        smaller = min(a[2] - a[1], b[2] - b[1]) + 1
        shared = overlap_lines(a, b)
        return shared / smaller if shared > 0 else 0.0

    def gap_lines(a: tuple, b: tuple) -> int:
        """Lines between two regions of one file (negative when
        they overlap)."""
        if a[1] <= b[1]:
            return b[1] - a[2] - 1
        return a[1] - b[2] - 1

    _docstring_fragment_cache: dict[int, bool] = {}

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
            # widened path requires a comment-dominated fragment
            # (the docstring part: >=4 identical comment lines,
            # <=1 identical logic line) and small fragments:
            # distinct neighbouring copied methods are code-
            # heavy on both fragments and stay separate however
            # close they sit, as does a large docstring clone
            # next to a signature clone.
            if same_order and gaps[0] <= 8 and (
                    gaps[1] <= 8 or (gaps[1] <= 32
                                     and clones[i][2] <= 25
                                     and clones[j][2] <= 25
                                     and (docstring_fragment(i)
                                          or docstring_fragment(j)))):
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

    findings: list[Finding] = []
    for members in clusters.values():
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
        if readable_any:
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
        # Anchor on a production region when the class has one;
        # cap only when the anchor (or every region) is non-prod.
        contexts = {region: _file_context(root, region[0])
                    for region in regions}
        anchor = next((r for r in regions if contexts[r] is None),
                      regions[0])
        context = contexts[anchor]
        if context is None and all(contexts[r] is not None
                                   for r in regions):
            context = contexts[regions[0]]
        label = ""
        if context is not None:
            label = _context_label(context, "Low", severity)
            severity = _cap_severity(severity, "Low")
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
        locations = ", ".join(
            f"{rel} (line {start})" for rel, start, _end in others[:5])
        if len(others) > 5:
            locations += f", and {len(others) - 5} more locations"
        findings.append(Finding(
            tool="jscpd", rule_id="jscpd-duplicate",
            category="duplication", severity=severity,
            file=anchor[0], line=anchor[1], col=0,
            message=f"Duplicated code ({display_lines} lines) also "
                    f"appears in {locations}.{label}",
            fix="Extract the duplicated block into a shared function.",
            safe_fix=False,
        ))
    findings.sort(key=lambda f: (f.file, f.line))
    return findings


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
                    root, index)
                # A known fixed version is a safe mechanical bump;
                # without one the old behaviour (safe_fix when the
                # package is named) is kept.
                finding.safe_fix = bool(pkg_name)
                findings.append(finding)
    return findings


_PARSERS = {
    "semgrep": lambda d, r: _parse_semgrep(d, r),
    "trivy": lambda d, r: _parse_trivy(d, r),
    "gitleaks": lambda d, r: _parse_gitleaks(d, r),
    "ruff": lambda d, r: _parse_ruff(d, r),
    "biome": lambda d, r: _parse_biome(d, r),
    "jscpd": lambda d, r: _parse_jscpd(d, r),
    "osv": lambda d, r: _parse_osv(d, r),
}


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


def _is_vendored_finding(finding: Finding, root: Path) -> bool:
    """True if a finding points at a vendored / generated file."""
    if not finding.file:
        return False
    try:
        return is_vendored(root, finding.file)
    except Exception as exc:  # a detector failure must not drop findings
        logger.warning("vendored check failed for %s: %s", finding.file, exc)
        return False


__all__ = ["map_severity", "normalize", "path_context"]
