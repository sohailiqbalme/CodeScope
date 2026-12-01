"""CodeScope — normalise each external tool's output into Finding objects.

One parser per tool. Every parser is wrapped in try/except and returns []
on bad JSON — normalisation never raises. Severity follows the DESIGN.md
mapping: "error"/"critical" -> Critical, "warning" -> Medium,
"high" -> High, "low" -> Low, "info"/"note" -> Low. Unknown/missing fields
default sensibly (line 0, severity Medium).

Gitleaks: only the REDACTED values are ever used — the secret itself is
never included in a Finding (the runner always passes --redact).
"""
from __future__ import annotations

import csv
import io
import json
import logging
import re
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
# Per-tool parsers
# ---------------------------------------------------------------------------

def _parse_semgrep(data: dict, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for item in data.get("results") or []:
        extra = item.get("extra") or {}
        severity = map_severity(extra.get("severity"))
        check_id = item.get("check_id") or "semgrep"
        category = "security" if ("security" in check_id.lower()
                                  or "audit" in check_id.lower()) \
            else ("error" if severity in ("Critical", "High") else "warning")
        findings.append(Finding(
            tool="semgrep", rule_id=check_id, category=category,
            severity=severity,
            file=_rel(item.get("path"), root),
            line=int((item.get("start") or {}).get("line") or 0),
            col=int((item.get("start") or {}).get("col") or 0),
            message=extra.get("message") or check_id,
            fix="",
            safe_fix=False,
        ))
    return findings


def _parse_trivy(data: dict, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for result in data.get("Results") or []:
        target = _rel(result.get("Target"), root)
        for vuln in result.get("Vulnerabilities") or []:
            severity = map_severity(vuln.get("Severity"))
            pkg = vuln.get("PkgName") or ""
            fixed = vuln.get("FixedVersion")
            findings.append(Finding(
                tool="trivy",
                rule_id=vuln.get("VulnerabilityID") or "CVE-unknown",
                category="vulnerability", severity=severity,
                file=target,
                line=0, col=0,
                message=f"{vuln.get('Title') or vuln.get('VulnerabilityID')}"
                        + (f" in package {pkg}" if pkg else ""),
                fix=(f"Upgrade {pkg} to {fixed}." if pkg and fixed else ""),
                safe_fix=bool(pkg and fixed),
            ))
        for mis in result.get("Misconfigurations") or []:
            findings.append(Finding(
                tool="trivy", rule_id=mis.get("ID") or "misconfig",
                category="security", severity=map_severity(mis.get("Severity")),
                file=target, line=0, col=0,
                message=mis.get("Title") or mis.get("Description") or "Misconfiguration",
                fix=mis.get("Resolution") or "",
                safe_fix=False,
            ))
        for secret in result.get("Secrets") or []:
            findings.append(Finding(
                tool="trivy", rule_id=secret.get("RuleID") or "secret",
                category="secret", severity="High",
                file=target, line=int(secret.get("StartLine") or 0), col=0,
                message=f"Possible secret: {secret.get('Title') or secret.get('RuleID')}",
                fix="Remove the secret and rotate it.",
                safe_fix=False,
            ))
    return findings


def _parse_gitleaks(data, root: Path) -> list[Finding]:
    # Gitleaks emits a JSON list. Only RuleID/File/StartLine/Description
    # are used — never the (redacted) secret value itself.
    findings: list[Finding] = []
    items = data if isinstance(data, list) else (data.get("findings") or [])
    for item in items:
        rule = item.get("RuleID") or "gitleaks"
        findings.append(Finding(
            tool="gitleaks", rule_id=rule, category="secret",
            severity="High",
            file=_rel(item.get("File"), root),
            line=int(item.get("StartLine") or 0), col=0,
            message=f"Possible secret ({rule}): "
                    f"{item.get('Description') or 'secret detected'}",
            fix="Remove the secret from the code and rotate it; "
                "use environment variables or a secret manager.",
            safe_fix=False,
        ))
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
    Real lint findings on code files are kept as reported.

    Style rules dropped too (measured on 12 real projects,
    2026-12-01): every ``lint/style/*`` diagnostic is a style
    preference, not a defect — ``noNonNullAssertion`` alone fired
    172 times on ky, a codebase that uses ``!`` deliberately
    throughout, drowning its real findings. ``lint/correctness``,
    ``lint/suspicious``, ``lint/security``, ``lint/complexity`` and
    ``assist/*`` findings are kept as reported.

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
        severity = map_severity(diag.get("severity"))
        findings.append(Finding(
            tool="biome", rule_id=rule_id,
            category="error" if severity in ("Critical", "High") else "warning",
            severity=severity, file=rel_path, line=line, col=col,
            message=diag.get("message") or diag.get("description") or rule_id,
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


def _parse_osv(data: dict, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for result in data.get("results") or []:
        source = result.get("source") or {}
        source_path = _rel(source.get("path"), root)
        for pkg in result.get("packages") or []:
            package = pkg.get("package") or {}
            pkg_name = package.get("name") or ""
            pkg_version = package.get("version") or ""
            for vuln in pkg.get("vulnerabilities") or []:
                db_specific = vuln.get("database_specific") or {}
                severity = map_severity(db_specific.get("severity"))
                findings.append(Finding(
                    tool="osv", rule_id=vuln.get("id") or "OSV-unknown",
                    category="vulnerability", severity=severity,
                    file=source_path, line=0, col=0,
                    message=f"{vuln.get('summary') or vuln.get('id')}"
                            + (f" in {pkg_name} {pkg_version}"
                               if pkg_name else ""),
                    fix=f"Upgrade {pkg_name} to a fixed version."
                        if pkg_name else "",
                    safe_fix=bool(pkg_name),
                ))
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


__all__ = ["normalize", "map_severity"]
