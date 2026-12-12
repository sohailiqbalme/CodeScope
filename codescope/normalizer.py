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
    text = str(path).replace("\\", "/")
    root_name = root.name
    if f"/{root_name}/" in text:
        return text.split(f"/{root_name}/", 1)[1]
    return text.lstrip("./")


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
    "example": re.compile(r"^examples?$|^samples?$|^demos?$"),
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
    if Path(name).suffix in _DOC_SUFFIXES:
        return "docs"
    return None


def _context_label(context: str, cap: str = "Low") -> str:
    return f" [{context}-context: severity capped at {cap}]"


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
    label = _context_label(context) if context else ""
    if line_text and _is_placeholder(line_text):
        cap = "Low"
        if not label:
            label = " [placeholder value: severity capped at Low]"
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
        context = path_context(rel_path)
        cap = "Low" if context else None
        label = _context_label(context) if context else ""
        if cap is None and "insecure" in check_id.lower():
            line_text = _flagged_line(root, rel_path, line)
            if _only_example_or_loopback_targets(line_text):
                cap = "Low"
                label = " [example/loopback target: severity capped at Low]"
        severity = _cap_severity(severity, cap)
        category = "security" if ("security" in check_id.lower()
                                  or "audit" in check_id.lower()) \
            else ("error" if severity in ("Critical", "High") else "warning")
        findings.append(Finding(
            tool="semgrep", rule_id=check_id, category=category,
            severity=severity,
            file=rel_path,
            line=line,
            col=int((item.get("start") or {}).get("col") or 0),
            message=message + label,
            fix="",
            safe_fix=False,
        ))
    return findings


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


def _section_scope(comment: str, current: str) -> str:
    lowered = comment.lower()
    for scope, keywords in _SECTION_KEYWORDS:
        if any(re.search(rf"\b{re.escape(word)}s?\b", lowered)
               for word in keywords):
            return scope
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
        scope = _filename_scope(name)
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("#"):
                scope = _section_scope(line.lstrip("#"), scope)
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
        message += f" [{label}: severity capped at {cap}]"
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
            severity = _cap_severity(
                map_severity(mis.get("Severity")),
                "Low" if context else None)
            message = mis.get("Title") or mis.get("Description") \
                or "Misconfiguration"
            if context:
                message += _context_label(context)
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
}

_HOOK_NAMES = ("before", "after", "beforeEach", "afterEach",
               "beforeAll", "afterAll")


def _biome_severity(rule_id: str, tool_severity) -> str:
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
        severity = _biome_severity(rule_id, diag.get("severity"))
        context = path_context(rel_path)
        if context is not None:
            severity = _cap_severity(severity, "Low")
            message += _context_label(context)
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
        findings.append(Finding(
            tool="lizard", rule_id="CCN", category="complexity",
            severity="Medium", file=_rel(file_path, root),
            line=int(start) if str(start).isdigit() else 0, col=0,
            message=f"Function '{func_name}' has cyclomatic complexity "
                    f"{int(ccn)} (threshold 15).",
            fix=f"Split '{func_name}' into smaller functions.",
            safe_fix=False,
        ))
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
            findings.append(Finding(
                tool="lizard", rule_id="CCN", category="complexity",
                severity="Medium", file=_rel(file_path, root), line=line, col=0,
                message=f"Function '{func_name}' has cyclomatic complexity "
                        f"{int(ccn)} (threshold 15).",
                fix=f"Split '{func_name}' into smaller functions.",
                safe_fix=False,
            ))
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
    """
    findings: list[Finding] = []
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
        lines = dup.get("lines")
        if _is_header_duplicate(
            first_rel, int(first.get("start") or 0), int(lines or 0),
            second_rel, int(second.get("start") or 0), root,
        ):
            continue
        findings.append(Finding(
            tool="jscpd", rule_id="jscpd-duplicate", category="duplication",
            severity="Medium",
            file=first_rel,
            line=int(first.get("start") or 0), col=0,
            message=f"Duplicated code ({lines} lines) also appears in "
                    f"{second_rel}"
                    + (f" (line {second.get('start')})" if second.get("start") else "")
                    + ".",
            fix="Extract the duplicated block into a shared function.",
            safe_fix=False,
        ))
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
