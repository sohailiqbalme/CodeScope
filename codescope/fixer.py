# Uses a selected finding and working directory to preview or apply a mechanical edit. The CLI and
# server initiate these changes.
"""CodeScope safe fixer (Wave 4).

Mode B from proposal Sections F-G: approved automated fixes only, applied
to the working copy (never the original project), then verified by re-scan.

Safe fixes only:
  * Ruff findings with safe_fix True  -> ``ruff check --fix <file>``
    (or ``ruff format <file>`` for formatting findings).
  * Biome findings with safe_fix True -> ``biome check --write <file>``.
  * Dependency version bump           -> edit only the version string of
    that one package in requirements.txt / package.json, patch or minor
    only, never a major bump.

Everything else is refused: apply_safe_fix() prints "manual fix only"
and returns False. No fix ever executes scanned code. All subprocess
calls use a timeout and never use shell=True.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

try:
    from .models import Finding
except ImportError:  # pragma: no cover - direct script use
    Finding = None  # type: ignore

FIX_TIMEOUT = 60

_VERSION_RE = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?$")
# "pkg 1.2.3 -> 1.2.4", "bump pkg from 1.2.3 to 1.2.4", "upgrade pkg to 1.2.4"
_BUMP_RE = re.compile(
    r"(?P<pkg>[A-Za-z0-9_.\-]+)\s+"
    r"(?:from\s+(?P<old>[0-9][0-9A-Za-z.+\-]*)"
    r"\s+(?:to|->)\s+|->\s+|to\s+)"
    r"(?P<new>[0-9][0-9A-Za-z.+\-]*)"
)


# Called by preview_fix, apply_safe_fix. Inputs: root, finding. Returns Path.
def _finding_file(root: Path, finding) -> Path:
    """Resolve a finding's relative file path inside the working copy."""
    rel = getattr(finding, "file", "") or ""
    path = Path(rel)
    if path.is_absolute():
        return path
    return root / path


# Called by preview_fix, _apply_dep_bump. Inputs: text.
def _parse_version(text: str):
    """Parse '1.2.3' (or '1.2') into a (major, minor, patch) tuple, or None."""
    m = _VERSION_RE.match(text.strip().lstrip("^~>=< "))
    if not m:
        return None
    major = int(m.group(1))
    minor = int(m.group(2)) if m.group(2) is not None else 0
    patch = int(m.group(3)) if m.group(3) is not None else 0
    return (major, minor, patch)


# Called by preview_fix, apply_safe_fix. Inputs: finding.
def _parse_bump(finding):
    """Extract (package, old_version, new_version) from a finding, or None.

    Looks in the fix suggestion first, then in the message.
    """
    for text in (getattr(finding, "fix", "") or "",
                 getattr(finding, "message", "") or ""):
        m = _BUMP_RE.search(text)
        if m:
            return m.group("pkg"), m.group("old") or "", m.group("new")
    return None


# Called by _run. Inputs: name. Returns str | None.
def _resolve_tool(name: str) -> str | None:
    """Find the executable for *name*: system PATH first, then the repo venv.

    Same fallback as tools._resolve_binary: Ruff (and friends) live in
    <repo>/.venv/bin and are NOT on the system PATH, so running
    ``python -m codescope apply`` with .venv/bin/python but without
    activating the venv used to fail with "tool not found". The repo
    root is resolved relative to this module file.
    """
    on_path = shutil.which(name)
    if on_path:
        return on_path
    directory = Path(__file__).resolve().parent.parent / ".venv"
    venv_bin = directory / ("Scripts" if os.name == "nt" else "bin") / (
        name + ".exe" if os.name == "nt" else name)
    if venv_bin.is_file() and os.access(venv_bin, os.X_OK):
        return str(venv_bin)
    return None


# Called by preview_fix, _apply_ruff. Inputs: cmd, timeout. Returns tuple. Starts a process.
def _run(cmd: list[str], timeout: int = FIX_TIMEOUT):
    """Run a fixer command without a shell. Returns (returncode, stdout, stderr)."""
    resolved = _resolve_tool(cmd[0])
    if resolved is None:
        return None, "", f"tool not found: {cmd[0]}"
    cmd = [resolved, *cmd[1:]]
    try:
        # Pass a list of arguments. Capture tool output for the preview without interpreting
        # filenames as shell syntax.
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return None, "", f"tool not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return None, "", f"timed out after {timeout}s: {' '.join(cmd)}"


def preview_fix(root, finding) -> str:
    """Return a diff or plain description of the exact change, or "".

    Returns "" when no mechanical fix exists for this finding.
    """
    root = Path(root)
    tool = (getattr(finding, "tool", "") or "").lower()
    safe = bool(getattr(finding, "safe_fix", False))
    if not safe:
        return ""

    if tool == "ruff":
        target = _finding_file(root, finding)
        rule_id = getattr(finding, "rule_id", "") or ""
        if rule_id.upper() == "FORMAT" or "format" in (getattr(finding, "message", "") or "").lower():
            rc, out, err = _run(["ruff", "format", "--diff", str(target)])
            if rc is None:
                return ("Ruff format: run `ruff format %s` to reformat this file. (%s)"
                        % (target.name, err.strip()))
            return out.strip() or "Ruff format: no formatting change for this file."
        rc, out, err = _run(["ruff", "check", "--diff", str(target)])
        if rc is None:
            return ("Ruff fix: run `ruff check --fix %s` to apply the safe fix "
                    "for %s. (%s)" % (target.name, rule_id, err.strip()))
        if out.strip():
            return out.strip()
        return ("Ruff fix for %s on %s (line %s): run `ruff check --fix` on "
                "this file; no diff was produced, so the fix may already be "
                "applied or Ruff cannot fix this instance automatically."
                % (rule_id, target.name, getattr(finding, "line", 0)))

    if tool == "biome":
        target = _finding_file(root, finding)
        return ("Biome fix: run `biome check --write %s` to apply the safe "
                "fix for %s (line %s)."
                % (target.name, getattr(finding, "rule_id", ""),
                   getattr(finding, "line", 0)))

    bump = _parse_bump(finding)
    category = (getattr(finding, "category", "") or "").lower()
    if bump or category == "dependency":
        if bump:
            pkg, old, new = bump
            old_v, new_v = _parse_version(old), _parse_version(new)
            if old_v and new_v and old_v[0] == new_v[0]:
                return ("Dependency bump: change %s from %s to %s in "
                        "requirements.txt / package.json (patch/minor only)."
                        % (pkg, old, new))
            if old_v and new_v:
                return ("Dependency bump refused in preview: %s -> %s is a "
                        "major version bump for %s; manual fix only."
                        % (old, new, pkg))
            return ("Dependency bump: change %s to version %s in "
                    "requirements.txt / package.json." % (pkg, new))
        return (getattr(finding, "fix", "") or
                "Dependency bump: update the version of this package in "
                "requirements.txt / package.json (patch/minor only).")

    return getattr(finding, "fix", "") or ""


# Called by apply_safe_fix. Inputs: target, finding. Returns bool. Prints output.
def _apply_ruff(target: Path, finding) -> bool:
    """Apply a Ruff safe fix to one file. True if the file changed or is clean."""
    before = target.read_bytes() if target.exists() else b""
    rule_id = (getattr(finding, "rule_id", "") or "").upper()
    message = (getattr(finding, "message", "") or "").lower()
    if rule_id == "FORMAT" or "format" in message:
        rc, out, err = _run(["ruff", "format", str(target)])
        if rc is None:
            print(f"manual fix only: ruff is not installed ({err.strip()})")
            return False
    else:
        rc, out, err = _run(["ruff", "check", "--fix", str(target)])
        if rc is None:
            print(f"manual fix only: ruff is not installed ({err.strip()})")
            return False
        # ruff exits 1 when unfixed violations remain; the fix may still
        # have been applied, so fall through to the changed-file check.
    after = target.read_bytes() if target.exists() else b""
    if after != before:
        return True
    if rc == 0:
        return True
    print("manual fix only: ruff could not fix this finding automatically "
          f"(ruff exit code {rc})")
    return False


# Called by apply_safe_fix. Inputs: target, finding. Returns bool. Prints output.
def _apply_biome(target: Path, finding) -> bool:
    """Apply a Biome safe fix to one file."""
    before = target.read_bytes() if target.exists() else b""
    rc, out, err = _run(["biome", "check", "--write", str(target)])
    if rc is None:
        print(f"manual fix only: biome is not installed ({err.strip()})")
        return False
    after = target.read_bytes() if target.exists() else b""
    if after != before:
        return True
    if rc == 0:
        return True
    print("manual fix only: biome could not fix this finding automatically "
          f"(biome exit code {rc})")
    return False


# Called by _apply_dep_bump. Inputs: root, pkg, old, new. Returns bool. Writes files.
def _bump_requirements(root: Path, pkg: str, old: str, new: str) -> bool:
    """Edit only pkg's version string in requirements.txt. True if changed."""
    req = root / "requirements.txt"
    if not req.exists():
        return False
    lines = req.read_text(encoding="utf-8").splitlines(keepends=True)
    changed = False
    pattern = re.compile(
        r"^(\s*" + re.escape(pkg) + r"\s*(?:==|~=|>=|<=|>|<)?\s*)"
        r"[0-9][0-9A-Za-z.+\-]*(.*)$")
    for i, line in enumerate(lines):
        if line.strip().startswith("#") or not line.strip():
            continue
        m = pattern.match(line.rstrip("\n"))
        if m:
            lines[i] = f"{m.group(1)}{new}{m.group(2)}\n"
            changed = True
            break
    if changed:
        req.write_text("".join(lines), encoding="utf-8")
    return changed


# Called by _apply_dep_bump. Inputs: root, pkg, new. Returns bool. Writes files.
def _bump_package_json(root: Path, pkg: str, new: str) -> bool:
    """Edit only pkg's version string in package.json. True if changed."""
    manifest = root / "package.json"
    if not manifest.exists():
        return False
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return False
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        deps = data.get(section)
        if isinstance(deps, dict) and pkg in deps:
            deps[pkg] = new
            manifest.write_text(json.dumps(data, indent=2) + "\n",
                                encoding="utf-8")
            return True
    return False


# Called by apply_safe_fix. Inputs: root, finding. Returns bool. Prints output.
def _apply_dep_bump(root: Path, finding) -> bool:
    """Apply a patch/minor dependency version bump. Never a major bump."""
    bump = _parse_bump(finding)
    if not bump:
        print("manual fix only: no parseable version bump in this finding "
              "(package and new version are needed)")
        return False
    pkg, old, new = bump
    old_v, new_v = _parse_version(old), _parse_version(new)
    if old_v is None or new_v is None:
        print(f"manual fix only: cannot parse versions for {pkg} "
              f"({old!r} -> {new!r})")
        return False
    if new_v[0] != old_v[0]:
        print(f"manual fix only: {old} -> {new} is a major version bump "
              f"for {pkg}; major bumps are never applied automatically")
        return False
    if new_v <= old_v:
        print(f"manual fix only: {new} is not newer than {old} for {pkg}")
        return False
    if _bump_requirements(root, pkg, old, new):
        return True
    if _bump_package_json(root, pkg, new):
        return True
    print(f"manual fix only: {pkg} was not found in requirements.txt or "
          "package.json in the working copy")
    return False


# Inputs: root, finding. Returns bool. Prints output.
def apply_safe_fix(root, finding) -> bool:
    """Apply a safe fix to the working copy. True only if a fix was applied.

    Refuses everything that is not a safe fix (returns False and prints
    "manual fix only" with the reason). Never touches the original project:
    ``root`` must be the working copy.
    """
    root = Path(root)
    if not bool(getattr(finding, "safe_fix", False)):
        print("manual fix only: no mechanical fix exists for this finding "
              f"({getattr(finding, 'rule_id', '')} in "
              f"{getattr(finding, 'file', '')}); follow the suggestion "
              "by hand")
        return False

    tool = (getattr(finding, "tool", "") or "").lower()
    if tool == "ruff":
        target = _finding_file(root, finding)
        if not target.exists():
            print(f"manual fix only: file not found in working copy: {target}")
            return False
        return _apply_ruff(target, finding)
    if tool == "biome":
        target = _finding_file(root, finding)
        if not target.exists():
            print(f"manual fix only: file not found in working copy: {target}")
            return False
        return _apply_biome(target, finding)

    category = (getattr(finding, "category", "") or "").lower()
    if category == "dependency" or _parse_bump(finding):
        return _apply_dep_bump(root, finding)

    print("manual fix only: only ruff --fix, biome --write and patch/minor "
          f"dependency bumps are safe fixes (got tool={tool!r})")
    return False


# Called by rescan_compare. Inputs: db_path, scan_id. Returns list. Raises FileNotFoundError,
# ValueError.
def _load_scan_findings(db_path, scan_id):
    """Load a scan's findings from SQLite, without depending on store.py.

    Returns a list of dicts with at least file, line, rule_id (plus
    message/severity/category when the table has them). Raises
    FileNotFoundError / ValueError with a plain message on problems.
    """
    import sqlite3

    db = Path(db_path)
    if not db.exists():
        raise FileNotFoundError(f"database not found: {db}")
    conn = sqlite3.connect(str(db))
    try:
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "findings" not in tables:
            raise ValueError(f"database {db} has no 'findings' table "
                             "(no scans stored yet)")
        cols = {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
        wanted = ["file", "line", "col", "rule_id", "message", "fix",
                  "severity", "category", "tool", "safe_fix", "status"]
        selected = [c for c in wanted if c in cols]
        if "scan_id" not in cols:
            raise ValueError("findings table has no scan_id column")
        if not {"file", "line", "rule_id"} <= set(selected):
            raise ValueError("findings table is missing file/line/rule_id "
                             "columns")
        # A warm-reuse scan (Phase 4) stores no finding rows of its
        # own — its scan row points at the scan whose findings it
        # reused. Follow the pointer so comparisons and fix-applying
        # see the real findings.
        scan_cols = {r[1] for r in conn.execute("PRAGMA table_info(scans)")}
        effective_scan_id = scan_id
        if "reused_from_scan_id" in scan_cols:
            row = conn.execute(
                "SELECT reused_from_scan_id FROM scans WHERE id = ?",
                (scan_id,)).fetchone()
            if row and row[0] is not None:
                effective_scan_id = row[0]
        rows = conn.execute(
            f"SELECT {', '.join(selected)} FROM findings WHERE scan_id = ?",
            (effective_scan_id,)).fetchall()
        return [dict(zip(selected, row)) for row in rows]
    finally:
        conn.close()


def rescan_compare(db_path, scan_id_before, scan_id_after) -> dict:
    """Compare two scans by (file, rule_id, normalised message).

    A finding is resolved if it was in the before-scan and is absent in
    the after-scan; remaining findings are those present in both scans.
    The line number is deliberately NOT part of the key: a fix that
    adds or removes a line shifts every later finding in that file,
    and a shifted-but-still-present finding is not resolved.
    Returns {resolved, remaining, resolved_findings, remaining_findings}
    where the finding lists are dicts from the before-scan.
    """
    before = _load_scan_findings(db_path, scan_id_before)
    after = _load_scan_findings(db_path, scan_id_after)

    # Select stable identity fields for comparisons independent of result order.
    # Called by rescan_compare. Inputs: f. Returns tuple.
    def key(f):
        return (f.get("file", ""), f.get("rule_id", ""),
                (f.get("message") or "").strip().lower())

    after_keys = {key(f) for f in after}
    resolved_findings = [f for f in before if key(f) not in after_keys]
    remaining_findings = [f for f in before if key(f) in after_keys]
    return {
        "resolved": len(resolved_findings),
        "remaining": len(remaining_findings),
        "resolved_findings": resolved_findings,
        "remaining_findings": remaining_findings,
    }


__all__ = ["preview_fix", "apply_safe_fix", "rescan_compare"]
