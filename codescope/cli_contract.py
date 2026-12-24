# Provides machine-readable JSON CLI contracts for editor integrations and headless CI.
# Reuses scanner, fixer, exporter, parser, symbol_table and tools without importing FastAPI.
"""CodeScope — machine-readable CLI contract for IDE extensions and CI.

Subcommands wired into ``codescope/cli.py``:
  * ``scan-path <folder> --format json [--mode quick|standard|deep] [--progress jsonl]``
  * ``doctor --format json``
  * ``fix propose|apply|verify --scan ID --finding N --db PATH --work-dir PATH --format json``
  * ``ast <workspace> <relative-file> --format json``
  * ``semantic <workspace> [--db PATH --scan ID] --format json``
  * ``export --scan ID --db PATH --format json|csv|markdown|pdf --output PATH``

Design guarantees:
  * stdout carries EXACTLY ONE valid JSON document for every ``--format json`` command
    (progress events from ``--progress jsonl`` stream to stderr so stdout stays parseable).
  * Exit codes: 0 = completed (findings may exist), 1 = operation/scan failed,
    2 = invalid input / usage / refused path.
  * Errors always follow ``{"error": ..., "detail": ..., "what_to_do": ...}``.
  * Secrets are redacted in finding messages, fix previews/diffs, and AST string literals.
  * Never executes scanned code; never auto-applies fixes; never mutates workspace on propose.
"""
from __future__ import annotations

import ast as _ast
import difflib
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from . import __version__ as ENGINE_VERSION
from . import config, exporter, fixer, modes, parser as parser_mod, progress as progress_mod
from . import scanner, store, symbol_table as symbol_table_mod, tools
from .models import Finding

CONTRACT_VERSION = "1.0"

_AST_MAX_NODES = 5000
_AST_MAX_DEPTH = 200
_SEMANTIC_MAX_NODES = 20000
_SEMANTIC_MAX_EDGES = 50000

# Secret redaction patterns (aligned with codescope/server.py so CLI and API match).
_SECRET_VALUE_RE = re.compile(
    r"(?i)((?:secret|token|password|passwd|pwd|api[-_]?key|access[-_]?key|"
    r"private[-_]?key|authorization)\s*[:=]\s*['\"]?)"
    r"([^\s'\",;]{6,})"
)
_BEARER_RE = re.compile(r"(?i)(bearer\s+)([A-Za-z0-9\-._~+/]+=*)")
_SECRET_NAME_RE = re.compile(
    r"(?i)(secret|token|password|passwd|pwd|api[-_]?key|"
    r"access[-_]?key|private[-_]?key|auth|credential|bearer)"
)
_SECRET_PREFIX_RE = re.compile(
    r"^(AKIA|ASIA|ABIA|ACCA|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|"
    r"sk-|sk-proj-|xox[baprs]-|-----BEGIN )"
)
_SECRET_TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-+/=]{20,}$")

_VERSION_ARGS: dict[str, list[str]] = {
    "semgrep": ["--version"],
    "trivy": ["--version"],
    "gitleaks": ["version"],
    "ruff": ["--version"],
    "biome": ["--version"],
    "lizard": ["--version"],
    "jscpd": ["--version"],
    "osv": ["--version"],
}

_TOOL_META: dict[str, dict] = {
    "semgrep": {
        "name": "Semgrep CE",
        "required_for_quick": False,
        "required_for_standard": True,
        "install": {
            "windows": "pip install semgrep (in a separate venv; note Semgrep has limited native Windows support — WSL2 recommended)",
            "macos": "brew install semgrep  # Apple Silicon: pip install semgrep; Intel macOS (x86_64): pip install semgrep==1.182.0 (last Intel-compatible wheel)",
            "linux": "pip install semgrep  # recommended in isolated venv: .venv/semgrep",
        },
    },
    "trivy": {
        "name": "Trivy",
        "required_for_quick": False,
        "required_for_standard": True,
        "install": {
            "windows": "winget install AquaSecurity.Trivy  # or choco install trivy",
            "macos": "brew install trivy",
            "linux": "curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin",
        },
    },
    "gitleaks": {
        "name": "Gitleaks",
        "required_for_quick": False,
        "required_for_standard": True,
        "install": {
            "windows": "winget install Gitleaks.Gitleaks  # or choco install gitleaks",
            "macos": "brew install gitleaks",
            "linux": "Download binary from https://github.com/gitleaks/gitleaks/releases and place in /usr/local/bin/gitleaks",
        },
    },
    "ruff": {
        "name": "Ruff",
        "required_for_quick": True,
        "required_for_standard": True,
        "install": {
            "windows": "pip install ruff  # or winget install astral-sh.ruff",
            "macos": "pip install ruff  # or brew install ruff",
            "linux": "pip install ruff",
        },
    },
    "biome": {
        "name": "Biome",
        "required_for_quick": True,
        "required_for_standard": True,
        "install": {
            "windows": "npm install -g @biomejs/biome",
            "macos": "npm install -g @biomejs/biome",
            "linux": "npm install -g @biomejs/biome",
        },
    },
    "lizard": {
        "name": "Lizard",
        "required_for_quick": False,
        "required_for_standard": True,
        "install": {
            "windows": "pip install lizard",
            "macos": "pip install lizard",
            "linux": "pip install lizard",
        },
    },
    "jscpd": {
        "name": "jscpd",
        "required_for_quick": False,
        "required_for_standard": True,
        "install": {
            "windows": "npm install -g jscpd",
            "macos": "npm install -g jscpd",
            "linux": "npm install -g jscpd",
        },
    },
    "osv": {
        "name": "OSV-Scanner",
        "required_for_quick": False,
        "required_for_standard": True,
        "install": {
            "windows": "winget install Google.OSVScanner  # or download from GitHub releases",
            "macos": "brew install osv-scanner",
            "linux": "Download binary from https://github.com/google/osv-scanner/releases and place in /usr/local/bin/osv-scanner",
        },
    },
}


# ------------------------------------------------------------------ stdio/json helpers

def _ensure_utf8_stdio() -> None:
    """Reconfigure stdout/stderr to UTF-8 where supported (Windows safety)."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _emit_json(payload: dict) -> None:
    """Write exactly one UTF-8 JSON document to stdout."""
    _ensure_utf8_stdio()
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _emit_progress(event: dict, lock: threading.Lock | None = None) -> None:
    """Write one JSONL progress event to stderr."""
    line = json.dumps({"type": "codescope_progress", **event}, ensure_ascii=False) + "\n"
    if lock is not None:
        with lock:
            sys.stderr.write(line)
            sys.stderr.flush()
    else:
        sys.stderr.write(line)
        sys.stderr.flush()


def _error_payload(error: str, detail: str, what_to_do: str) -> dict:
    return {"error": error, "detail": detail, "what_to_do": what_to_do}


def _normalize_rel_path(path: str) -> str:
    posix = str(path or "").replace("\\", "/")
    while posix.startswith("./"):
        posix = posix[2:]
    return posix


# ------------------------------------------------------------------ redaction helpers

def redact_text(text: str) -> str:
    if not text:
        return text
    text = _SECRET_VALUE_RE.sub(r"\1[REDACTED]", text)
    return _BEARER_RE.sub(r"\1[REDACTED]", text)


def _redact_finding_dict(d: dict) -> dict:
    out = dict(d)
    out["file"] = _normalize_rel_path(str(out.get("file") or ""))
    if out.get("message"):
        out["message"] = redact_text(str(out["message"]))
    if out.get("fix"):
        out["fix"] = redact_text(str(out["fix"]))
    return out


def _looks_like_secret_value(value: str) -> bool:
    if _SECRET_PREFIX_RE.match(value):
        return True
    return (
        len(value) >= 20
        and _SECRET_TOKEN_RE.match(value) is not None
        and re.search(r"[A-Za-z]", value) is not None
        and re.search(r"[0-9]", value) is not None
    )


def _redact_ast_value(value: str, secret_target: bool = False) -> str:
    if secret_target or _looks_like_secret_value(value):
        return "[REDACTED]"
    return value


def _redact_diff(diff: str) -> str:
    if not diff:
        return diff
    lines = []
    for line in diff.splitlines():
        if line.startswith(("+++", "---", "@@")):
            lines.append(line)
        else:
            lines.append(redact_text(line))
    return "\n".join(lines)


def _resolve_work_file(work: Path, rel_path: str) -> Path | None:
    """Resolve *rel_path* inside *work*, rejecting traversal/absolute escapes."""
    if not rel_path or rel_path.startswith(("/", "\\")):
        return None
    norm = rel_path.replace("\\", "/")
    if norm.startswith("/") or ".." in Path(norm).parts:
        return None
    root_resolved = work.resolve()
    candidate = (root_resolved / norm).resolve()
    try:
        if not candidate.is_relative_to(root_resolved):
            return None
    except (OSError, ValueError):
        return None
    return candidate


# ------------------------------------------------------------------ scan-path

def _parse_excludes(raw: str | list[str] | None) -> list[str]:
    if not raw:
        return []
    items = raw if isinstance(raw, list) else [raw]
    out: list[str] = []
    for item in items:
        for part in str(item).split(","):
            name = part.strip().strip("/\\")
            if name and name not in out:
                out.append(name)
    return out


def _is_excluded_rel(rel: str, extra_excludes: set[str]) -> bool:
    if not extra_excludes:
        return False
    parts = Path(_normalize_rel_path(rel)).parts
    return any(p in extra_excludes for p in parts)


def _default_db_for_workspace(workspace: Path) -> Path:
    import hashlib
    key = hashlib.sha256(str(workspace.resolve()).encode("utf-8")).hexdigest()[:16]
    base = Path.home() / ".cache" / "codescope" / "vscode"
    base.mkdir(parents=True, exist_ok=True)
    return base / f"{key}.db"


def _tool_stage_key(tool: str) -> str:
    if tool in progress_mod.SECURITY_TOOLS:
        return "security"
    if tool in progress_mod.QUALITY_TOOLS:
        return "quality"
    return "security"


def cmd_scan_path(args) -> int:
    """Scan a local workspace folder and print one JSON document on stdout."""
    _ensure_utf8_stdio()
    ws = Path(args.path)
    if not ws.exists():
        _emit_json(_error_payload(
            "path_not_found",
            f"Folder does not exist: {ws}",
            "Open a valid workspace folder in VS Code and try scanning again.",
        ))
        return 2
    if not ws.is_dir():
        _emit_json(_error_payload(
            "not_a_directory",
            f"Expected a folder path, got: {ws}",
            "Use 'CodeScope: Scan Current File's Folder' or pass a directory path.",
        ))
        return 2
    try:
        mode = modes.validate_mode(args.mode)
    except ValueError as exc:
        _emit_json(_error_payload(
            "invalid_mode",
            str(exc),
            "Use one of: quick, standard, deep.",
        ))
        return 2

    db_path = Path(args.db) if getattr(args, "db", None) else _default_db_for_workspace(ws)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    use_cache = not bool(getattr(args, "no_cache", False))
    stream_progress = (getattr(args, "progress", None) or "").lower() == "jsonl"
    extra_excludes = _parse_excludes(getattr(args, "exclude", None))
    extra_exclude_set = set(extra_excludes)

    handle = tools.ToolRunHandle()
    progress_lock = threading.Lock()
    start_mono = time.monotonic()
    tool_statuses: dict[str, str] = {}
    enabled_tools = modes.tools_for_mode(mode)
    files_total_seen = [0]
    current_stage = ["discovery"]

    def _on_signal(signum, _frame):
        handle.cancel(f"signal_{signum}")

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM) if hasattr(signal, "SIGTERM") else None
    try:
        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGINT, _on_signal)
            if prev_sigterm is not None:
                signal.signal(signal.SIGTERM, _on_signal)
    except Exception:
        pass

    def _progress_cb(stage_name, stage_index, files_scanned, findings_so_far):
        if handle.cancelled:
            raise scanner.ScanCancelled(handle.cancel_reason or "cancelled")
        mapped = progress_mod.SCANNER_STAGE_TO_3D.get(stage_name)
        if mapped:
            current_stage[0] = mapped
        if files_scanned and files_scanned > files_total_seen[0]:
            files_total_seen[0] = files_scanned
        if not stream_progress:
            return
        elapsed = round(time.monotonic() - start_mono, 3)
        status = "completed" if stage_name == "Done" else "running"
        _emit_progress({
            "event": "stage",
            "stage": mapped or ("done" if stage_name == "Done" else current_stage[0]),
            "scanner_stage": stage_name,
            "stage_index": stage_index,
            "status": status,
            "files_done": int(files_scanned or 0),
            "files_total": int(files_total_seen[0] or 0) or None,
            "findings_so_far": int(findings_so_far or 0),
            "fraction": 1.0 if stage_name == "Done" else None,
            "elapsed_seconds": elapsed,
        }, progress_lock)

    _resolved_tool_states = {
        "done", "finished", "cached", "skipped", "timeout", "error", "cancelled",
    }

    def _on_tool_event(tool: str, status: str, info: dict | None = None):
        tool_statuses[tool] = status
        if not stream_progress:
            return
        info = info or {}
        sec_total = len([t for t in enabled_tools if t in progress_mod.SECURITY_TOOLS])
        qual_total = len([t for t in enabled_tools if t in progress_mod.QUALITY_TOOLS])
        sec_done = len([
            t for t, s in tool_statuses.items()
            if t in progress_mod.SECURITY_TOOLS and s in _resolved_tool_states
        ])
        qual_done = len([
            t for t, s in tool_statuses.items()
            if t in progress_mod.QUALITY_TOOLS and s in _resolved_tool_states
        ])
        stage = _tool_stage_key(tool)
        stage_total = sec_total if stage == "security" else qual_total
        stage_done = sec_done if stage == "security" else qual_done
        _emit_progress({
            "event": "tool",
            "tool": tool,
            "stage": stage,
            "status": status,
            "stage_done": stage_done,
            "stage_total": stage_total,
            "fraction": round(stage_done / stage_total, 4) if stage_total else None,
            "elapsed": info.get("elapsed"),
            "findings": info.get("findings"),
            "elapsed_seconds": round(time.monotonic() - start_mono, 3),
        }, progress_lock)

    def _on_event(event_type: str, payload: dict):
        if not stream_progress:
            return
        if event_type in {"file_discovered", "file_stage"}:
            ft = (payload.get("metadata") or {}).get("files_total")
            if isinstance(ft, int) and ft > files_total_seen[0]:
                files_total_seen[0] = ft
            _emit_progress({
                "event": event_type,
                "stage": payload.get("stage") or current_stage[0],
                "file": payload.get("file_path"),
                "status": payload.get("status"),
                "elapsed_seconds": round(time.monotonic() - start_mono, 3),
            }, progress_lock)

    added_excludes = [d for d in extra_excludes if d not in config.EXCLUDE_DIRS]
    for d in added_excludes:
        config.EXCLUDE_DIRS.add(d)
    try:
        result = scanner.scan(
            str(ws.resolve()),
            db_path=str(db_path),
            progress_callback=_progress_cb,
            should_cancel=lambda: handle.cancelled,
            use_cache=use_cache,
            on_tool_event=_on_tool_event,
            tool_handle=handle,
            mode=mode,
            on_event=_on_event if stream_progress else None,
        )
    except scanner.ScanCancelled:
        _emit_json(_error_payload(
            "scan_cancelled",
            f"Scan cancelled during stage: {current_stage[0]}.",
            "Re-run the scan whenever you are ready.",
        ))
        return 130
    except Exception as exc:
        _emit_json(_error_payload(
            "scan_failed",
            f"Scan failed during stage '{current_stage[0]}': {exc}",
            "Run 'CodeScope: Check Prerequisites (Doctor)' to verify Python and tools, then retry.",
        ))
        return 1
    finally:
        for d in added_excludes:
            config.EXCLUDE_DIRS.discard(d)
        try:
            if threading.current_thread() is threading.main_thread():
                signal.signal(signal.SIGINT, prev_sigint)
                if prev_sigterm is not None:
                    signal.signal(signal.SIGTERM, prev_sigterm)
        except Exception:
            pass

    raw_findings = list(result.get("findings") or [])
    findings_out: list[dict] = []
    for idx, f in enumerate(raw_findings):
        d = f.to_dict() if hasattr(f, "to_dict") else dict(f)
        if _is_excluded_rel(d.get("file", ""), extra_exclude_set):
            continue
        redacted = _redact_finding_dict(d)
        redacted["index"] = idx
        findings_out.append(redacted)

    summary = exporter.summarize(findings_out)
    elapsed_total = round(time.monotonic() - start_mono, 3)
    perf = result.get("performance") or {}
    doc = {
        "contract_version": CONTRACT_VERSION,
        "engine_version": ENGINE_VERSION,
        "scan_id": result.get("scan_id"),
        "workspace": str(ws.resolve()),
        "db_path": str(db_path.resolve()),
        "mode": result.get("mode", mode),
        "full_audit": bool(result.get("full_audit", mode != "quick")),
        "duration_seconds": round(
            (perf.get("total_duration_ms") or elapsed_total * 1000) / 1000, 3
        ),
        "files_scanned": int(result.get("files_scanned") or 0),
        "files_total": int(result.get("files_total") or 0),
        "files_with_findings": summary["files_with_findings"],
        "warnings": [redact_text(str(w)) for w in (result.get("warnings") or [])],
        "skipped_checks": list(result.get("skipped_checks") or []),
        "cache": result.get("cache") or {},
        "performance": {
            "total_duration_ms": perf.get("total_duration_ms"),
            "peak_rss_kib": perf.get("peak_rss_kib"),
            "stages": perf.get("stages") or [],
        },
        "summary": {
            "total": summary["total"],
            "by_severity": summary["by_severity"],
            "by_category": summary["by_category"],
            "by_tool": summary["by_tool"],
            "by_rule": summary["by_rule"],
        },
        "findings": findings_out,
    }
    _emit_json(doc)
    return 0


# ------------------------------------------------------------------ doctor

def _probe_tool(key: str) -> dict:
    meta = _TOOL_META[key]
    binary = tools._resolve_binary(key)
    expected = config.TOOL_VERSIONS.get(tools.BINARIES[key])
    entry: dict = {
        "key": key,
        "name": meta["name"],
        "binary": tools.BINARIES[key],
        "required_for_quick": meta["required_for_quick"],
        "required_for_standard": meta["required_for_standard"],
        "present": binary is not None,
        "runnable": False,
        "version": None,
        "expected_version": expected,
        "path": binary,
        "error": None,
        "install": meta["install"],
    }
    if binary is None:
        return entry
    cmd = [binary, *_VERSION_ARGS.get(key, ["--version"])]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=8,
        )
        combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        first_line = next((ln.strip() for ln in combined.splitlines() if ln.strip()), "")
        if proc.returncode == 0:
            entry["runnable"] = True
            entry["version"] = first_line[:120] if first_line else "installed"
        else:
            entry["error"] = (first_line or f"exited with code {proc.returncode}")[:300]
    except subprocess.TimeoutExpired:
        entry["error"] = "version check timed out after 8s"
    except OSError as exc:
        entry["error"] = str(exc)[:300]
    return entry


def cmd_doctor(args) -> int:
    """Report Python, engine, Tree-sitter, ReportLab, and external tool readiness."""
    _ensure_utf8_stdio()
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    py_ok = sys.version_info >= (3, 12)
    try:
        import reportlab  # noqa: F401
        pdf_ok = True
    except ImportError:
        pdf_ok = False

    tool_reports = [_probe_tool(key) for key in tools.TOOL_KEYS]
    missing = [t["key"] for t in tool_reports if not t["present"]]
    broken = [t["key"] for t in tool_reports if t["present"] and not t["runnable"]]
    quick_missing = [
        t["key"] for t in tool_reports
        if t["required_for_quick"] and not t["runnable"]
    ]
    standard_ready = not missing and not broken
    doc = {
        "contract_version": CONTRACT_VERSION,
        "platform": {
            "system": platform.system().lower(),
            "release": platform.release(),
            "machine": platform.machine(),
        },
        "python": {
            "version": py_ver,
            "executable": sys.executable,
            "minimum": "3.12",
            "ok": py_ok,
        },
        "engine": {
            "version": ENGINE_VERSION,
            "root": str(Path(__file__).resolve().parent.parent),
            "tree_sitter_available": parser_mod.tree_sitter_available(),
            "tree_sitter_status": parser_mod.tree_sitter_status(),
            "pdf_export_available": pdf_ok,
            "ok": True,
        },
        "tools": tool_reports,
        "summary": {
            "quick_ready": py_ok,
            "quick_missing_optional_tools": quick_missing,
            "standard_ready": py_ok and standard_ready,
            "missing_tools": missing,
            "broken_tools": broken,
        },
    }
    _emit_json(doc)
    return 0


# ------------------------------------------------------------------ fix propose/apply/verify

def _unified_diff(rel_path: str, before: str, after: str) -> str:
    return "".join(difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        fromfile=f"a/{rel_path}",
        tofile=f"b/{rel_path}",
    ))


def _load_target_finding(db_path: str, scan_id: int, finding_idx: int) -> Finding:
    rows = fixer._load_scan_findings(db_path, scan_id)
    if not rows:
        raise ValueError(f"scan {scan_id} has no stored findings.")
    if finding_idx < 0 or finding_idx >= len(rows):
        raise ValueError(
            f"finding {finding_idx} is out of range: scan {scan_id} has "
            f"{len(rows)} findings (0-{len(rows) - 1})."
        )
    return Finding.from_dict(rows[finding_idx])


def _compute_fix_diff(work_dir: Path, finding: Finding) -> tuple[str, str]:
    """Return (preview_text, unified_diff) WITHOUT modifying *work_dir*."""
    if not finding.safe_fix:
        return "", ""
    rel = _normalize_rel_path(finding.file)
    target = _resolve_work_file(work_dir, rel)
    if target is None or not target.is_file():
        return fixer.preview_fix(work_dir, finding), ""
    tool = (finding.tool or "").lower()
    if tool == "ruff":
        preview = fixer.preview_fix(work_dir, finding)
        is_fmt = (finding.rule_id or "").upper() == "FORMAT" or "format" in (finding.message or "").lower()
        cmd = ["ruff", "format", "--diff", str(target)] if is_fmt else ["ruff", "check", "--diff", str(target)]
        rc, out, _ = fixer._run(cmd)
        diff = out if (rc is not None and out.strip()) else ""
        return preview, _redact_diff(diff)
    if tool == "biome":
        preview = fixer.preview_fix(work_dir, finding)
        before = target.read_text(encoding="utf-8", errors="replace")
        with tempfile.TemporaryDirectory(prefix="codescope-biome-preview-") as td:
            copy_path = Path(td) / target.name
            shutil.copy2(target, copy_path)
            rc, _, _ = fixer._run(["biome", "check", "--write", str(copy_path)])
            if rc is not None and copy_path.exists():
                after = copy_path.read_text(encoding="utf-8", errors="replace")
                if after != before:
                    return preview, _redact_diff(_unified_diff(rel, before, after))
        return preview, ""
    bump = fixer._parse_bump(finding)
    if bump:
        pkg, old, new = bump
        old_v, new_v = fixer._parse_version(old), fixer._parse_version(new)
        preview = fixer.preview_fix(work_dir, finding)
        if old_v and new_v and old_v[0] == new_v[0] and new_v > old_v:
            with tempfile.TemporaryDirectory(prefix="codescope-dep-preview-") as td:
                tmp_root = Path(td)
                for name in ("requirements.txt", "package.json"):
                    src = work_dir / name
                    if src.is_file():
                        shutil.copy2(src, tmp_root / name)
                        before = src.read_text(encoding="utf-8", errors="replace")
                        if name == "requirements.txt":
                            changed = fixer._bump_requirements(tmp_root, pkg, old, new)
                        else:
                            changed = fixer._bump_package_json(tmp_root, pkg, new)
                        if changed:
                            after = (tmp_root / name).read_text(encoding="utf-8", errors="replace")
                            return preview, _redact_diff(_unified_diff(name, before, after))
        return preview, ""
    return fixer.preview_fix(work_dir, finding), ""


def cmd_fix(args) -> int:
    """Machine-readable propose / apply / verify contract for safe fixes."""
    _ensure_utf8_stdio()
    action = args.action
    db_path = str(args.db)
    work_dir = Path(args.work_dir)
    if not work_dir.is_dir():
        _emit_json(_error_payload(
            "work_dir_not_found",
            f"Working directory not found: {work_dir}",
            "Re-scan the workspace so CodeScope has a valid working directory.",
        ))
        return 2
    try:
        finding = _load_target_finding(db_path, args.scan, args.finding)
    except (FileNotFoundError, ValueError) as exc:
        _emit_json(_error_payload(
            "finding_not_found",
            str(exc),
            "Re-scan the workspace to refresh finding indices.",
        ))
        return 2

    rel = _normalize_rel_path(finding.file)
    target = _resolve_work_file(work_dir, rel)
    if target is None:
        _emit_json(_error_payload(
            "invalid_path",
            f"Finding path escapes the workspace: {finding.file}",
            "Refuse fixes outside the active workspace folder.",
        ))
        return 2

    fdict = _redact_finding_dict(finding.to_dict())
    fdict["index"] = args.finding

    if action == "propose":
        if not finding.safe_fix:
            _emit_json({
                "contract_version": CONTRACT_VERSION,
                "action": "propose",
                "safe_fix": False,
                "finding": fdict,
                "preview": "",
                "diff": "",
                "refused_reason": "This finding has no safe mechanical fix. Follow the suggested manual fix instead.",
            })
            return 0
        preview, diff = _compute_fix_diff(work_dir, finding)
        _emit_json({
            "contract_version": CONTRACT_VERSION,
            "action": "propose",
            "safe_fix": True,
            "finding": fdict,
            "preview": redact_text(preview),
            "diff": diff,
            "refused_reason": None,
        })
        return 0

    if action == "apply":
        if not finding.safe_fix:
            _emit_json({
                "applied": False,
                **_error_payload(
                    "unsafe_fix",
                    "Refused: this finding has no safe mechanical fix.",
                    fdict.get("fix") or "Apply the suggested fix manually in the editor.",
                ),
            })
            return 1
        before = target.read_text(encoding="utf-8", errors="replace") if target.is_file() else ""
        # Capture fixer stdout messages to stderr so stdout remains strict JSON.
        old_stdout = sys.stdout
        sys.stdout = sys.stderr
        try:
            ok = fixer.apply_safe_fix(work_dir, finding)
        finally:
            sys.stdout = old_stdout
        if not ok:
            _emit_json({
                "applied": False,
                **_error_payload(
                    "fix_not_applied",
                    f"CodeScope could not apply a safe fix for {finding.rule_id} in {rel}.",
                    fdict.get("fix") or "Check tool availability with Doctor or apply the change manually.",
                ),
            })
            return 1
        after = target.read_text(encoding="utf-8", errors="replace") if target.is_file() else ""
        _emit_json({
            "contract_version": CONTRACT_VERSION,
            "action": "apply",
            "applied": True,
            "finding": fdict,
            "file": rel,
            "diff": _redact_diff(_unified_diff(rel, before, after)),
        })
        return 0

    if action == "verify":
        try:
            res = scanner.rescan(
                db_path, args.scan, work_dir,
                use_cache=True, mode=getattr(args, "mode", None),
            )
        except Exception as exc:
            _emit_json(_error_payload(
                "verify_failed",
                str(exc),
                "Run a full workspace scan to check the current state.",
            ))
            return 1
        comparison = res["comparison"]

        def _fkey(d: dict) -> tuple:
            return (
                _normalize_rel_path(str(d.get("file") or "")),
                str(d.get("rule_id") or ""),
                (str(d.get("message") or "")).strip().lower(),
            )

        target_key = _fkey(finding.to_dict())
        resolved_keys = {_fkey(x) for x in comparison.get("resolved_findings") or []}
        verdict = "resolved" if target_key in resolved_keys else "still_present"
        after_findings = [
            {**_redact_finding_dict(f.to_dict() if hasattr(f, "to_dict") else dict(f)), "index": i}
            for i, f in enumerate(res.get("findings") or [])
        ]
        summary = exporter.summarize(after_findings)
        _emit_json({
            "contract_version": CONTRACT_VERSION,
            "action": "verify",
            "verdict": verdict,
            "before_scan_id": args.scan,
            "after_scan_id": res.get("after_scan_id"),
            "resolved_count": comparison.get("resolved", 0),
            "remaining_count": comparison.get("remaining", 0),
            "finding": fdict,
            "warnings": [redact_text(str(w)) for w in (res.get("warnings") or [])],
            "summary": summary,
            "findings": after_findings,
        })
        return 0

    _emit_json(_error_payload(
        "invalid_action",
        f"Unknown fix action: {action}",
        "Use one of: propose, apply, verify.",
    ))
    return 2


# ------------------------------------------------------------------ ast

def _ast_python_to_dict(tree, max_nodes: int = _AST_MAX_NODES,
                        max_depth: int = _AST_MAX_DEPTH) -> dict:
    total = sum(1 for _ in _ast.walk(tree))
    max_seen = [0]
    built = [0]
    truncated = [False]

    def build(node, depth: int, secret_target: bool = False):
        max_seen[0] = max(max_seen[0], depth)
        if built[0] >= max_nodes or depth > max_depth:
            truncated[0] = True
            return None
        built[0] += 1
        targets = node.targets if isinstance(node, _ast.Assign) else (
            [node.target] if isinstance(node, _ast.AnnAssign) else []
        )
        for target in targets:
            name = target.id if isinstance(target, _ast.Name) else (
                target.attr if isinstance(target, _ast.Attribute) else None
            )
            if name is not None and _SECRET_NAME_RE.search(name):
                secret_target = True
                break
        item: dict = {
            "type": type(node).__name__,
            "line": getattr(node, "lineno", None),
            "col": getattr(node, "col_offset", None),
            "end_line": getattr(node, "end_lineno", None),
            "end_col": getattr(node, "end_col_offset", None),
        }
        if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef, _ast.ClassDef)):
            item["name"] = node.name
        elif isinstance(node, _ast.Name):
            item["name"] = node.id
        elif isinstance(node, _ast.Attribute):
            item["name"] = node.attr
        elif isinstance(node, _ast.arg):
            item["name"] = node.arg
        elif isinstance(node, _ast.Constant):
            val = node.value
            if isinstance(val, str):
                val = _redact_ast_value(val, secret_target)
                item["value"] = val if len(val) <= 80 else val[:80] + "…"
            elif isinstance(val, (int, float, bool)) or val is None:
                item["value"] = val
        children = []
        for child in _ast.iter_child_nodes(node):
            bc = build(child, depth + 1, secret_target)
            if bc is not None:
                children.append(bc)
        if children:
            item["children"] = children
        return item

    root_node = build(tree, 0)
    return {
        "node_count": total,
        "max_depth": max_seen[0],
        "truncated": truncated[0] or total > max_nodes,
        "tree": root_node,
    }


def _ast_js_to_dict(tree, max_nodes: int = _AST_MAX_NODES,
                    max_depth: int = _AST_MAX_DEPTH) -> dict:
    root = tree.root_node
    total = 0
    stack = [root]
    while stack:
        node = stack.pop()
        total += 1
        stack.extend(node.children)
    max_seen = [0]
    built = [0]
    truncated = [False]

    def build(node, depth: int, secret_target: bool = False):
        max_seen[0] = max(max_seen[0], depth)
        if built[0] >= max_nodes or depth > max_depth:
            truncated[0] = True
            return None
        built[0] += 1
        if node.type in ("variable_declarator", "assignment_expression"):
            for child in node.children:
                if child.type == "identifier":
                    try:
                        name = child.text.decode("utf-8", errors="replace")
                    except Exception:
                        continue
                    if _SECRET_NAME_RE.search(name):
                        secret_target = True
                        break
        start = node.start_point
        end = node.end_point
        item: dict = {
            "type": node.type,
            "line": start[0] + 1,
            "col": start[1],
            "end_line": end[0] + 1,
            "end_col": end[1],
            "named": bool(node.is_named),
        }
        if not node.children and node.end_byte - node.start_byte <= 80:
            try:
                text = node.text.decode("utf-8", errors="replace")
            except Exception:
                pass
            else:
                if node.type in ("string_content", "string_fragment"):
                    if _redact_ast_value(text, secret_target) == "[REDACTED]":
                        text = "[REDACTED]"
                elif (len(text) >= 2 and text[0] in "\"'`" and text[-1] == text[0]
                      and _redact_ast_value(text[1:-1], secret_target) == "[REDACTED]"):
                    text = text[0] + "[REDACTED]" + text[0]
                else:
                    text = redact_text(text)
                item["text"] = text
        children = []
        for child in node.children:
            bc = build(child, depth + 1, secret_target)
            if bc is not None:
                children.append(bc)
        if children:
            item["children"] = children
        return item

    root_dict = build(root, 0)
    return {
        "node_count": total,
        "max_depth": max_seen[0],
        "truncated": truncated[0] or total > max_nodes,
        "tree": root_dict,
    }


def cmd_ast(args) -> int:
    """Return the parsed AST (Python ast or Tree-sitter JS/TS) as JSON."""
    _ensure_utf8_stdio()
    ws = Path(args.workspace)
    rel = _normalize_rel_path(args.file)
    target = _resolve_work_file(ws, rel)
    if target is None or not target.is_file():
        _emit_json(_error_payload(
            "file_not_found",
            f"File not found inside workspace: {args.file}",
            "Open a Python, JavaScript, or TypeScript file inside the workspace.",
        ))
        return 2
    suffix = target.suffix.lower()
    lang = config.SOURCE_EXTENSIONS.get(suffix)
    if lang not in ("python", "javascript", "typescript"):
        _emit_json(_error_payload(
            "unsupported_language",
            f"AST view supports Python, JavaScript, and TypeScript (got {suffix or 'no extension'}).",
            "Open a .py, .js, .jsx, .ts, or .tsx file.",
        ))
        return 2
    text = target.read_text(encoding="utf-8", errors="replace")
    if lang == "python":
        tree, error = parser_mod.parse_python(target, text)
        if tree is None:
            _emit_json({
                "contract_version": CONTRACT_VERSION,
                "file": rel,
                "language": lang,
                "has_error": True,
                "error": error,
                "node_count": 0,
                "max_depth": 0,
                "truncated": False,
                "tree": None,
            })
            return 0
        payload = _ast_python_to_dict(tree)
        _emit_json({
            "contract_version": CONTRACT_VERSION,
            "file": rel,
            "language": lang,
            "has_error": False,
            "error": None,
            **payload,
        })
        return 0
    tree, error = parser_mod.parse_js(target, text)
    if tree is None:
        _emit_json({
            "contract_version": CONTRACT_VERSION,
            "file": rel,
            "language": lang,
            "has_error": True,
            "error": error,
            "node_count": 0,
            "max_depth": 0,
            "truncated": False,
            "tree": None,
        })
        return 0
    payload = _ast_js_to_dict(tree)
    _emit_json({
        "contract_version": CONTRACT_VERSION,
        "file": rel,
        "language": lang,
        "has_error": error is not None,
        "error": error,
        **payload,
    })
    return 0


# ------------------------------------------------------------------ semantic

def cmd_semantic(args) -> int:
    """Return the workspace semantic/symbol graph as JSON."""
    _ensure_utf8_stdio()
    ws = Path(args.workspace)
    if not ws.is_dir():
        _emit_json(_error_payload(
            "path_not_found",
            f"Workspace folder does not exist: {ws}",
            "Open a valid workspace folder and retry.",
        ))
        return 2
    from . import input as input_mod
    from . import scan_context as scan_context_mod

    ws_resolved = ws.resolve()
    discovery = input_mod.discover_project(ws_resolved)
    files = [_normalize_rel_path(str(p)) for p in discovery.files]
    findings: list[dict] = []
    if getattr(args, "db", None) and getattr(args, "scan", None) is not None:
        try:
            findings = fixer._load_scan_findings(args.db, args.scan)
        except Exception:
            findings = []

    context = scan_context_mod.build_scan_context(ws_resolved, files)
    table = symbol_table_mod.build(ws_resolved, files, all_files=files, context=context)

    nodes: list[dict] = []
    edges: list[dict] = []

    for rel in files:
        nodes.append({"id": f"module:{rel}", "kind": "module", "name": rel, "file": rel, "line": 0})
    for rel in files:
        tree = context.tree(rel)
        if tree is None or not isinstance(tree, _ast.Module):
            continue
        for node in _ast.walk(tree):
            if isinstance(node, _ast.ClassDef):
                bases = [
                    b.id if isinstance(b, _ast.Name) else b.attr
                    for b in node.bases if isinstance(b, (_ast.Name, _ast.Attribute))
                ]
                nodes.append({
                    "id": f"class:{rel}:{node.lineno}:{node.name}",
                    "kind": "class", "name": node.name, "file": rel,
                    "line": node.lineno, "bases": bases,
                })
    for defs in table.functions.values():
        for d in defs:
            nodes.append({
                "id": f"fn:{d.file}:{d.line}:{d.name}",
                "kind": "function", "name": d.name, "file": _normalize_rel_path(d.file),
                "line": d.line, "params": list(d.params),
                "min_args": d.min_args, "is_method": d.is_method,
                "calls": list(d.calls),
            })
    for rel, names in table.variables.items():
        for name in sorted(names):
            nodes.append({
                "id": f"var:{rel}:{name}", "kind": "variable",
                "name": name, "file": _normalize_rel_path(rel), "line": None,
            })
    for rel, imports in table.imports.items():
        for imp in imports:
            nodes.append({
                "id": f"import:{rel}:{imp.line}:{imp.module}",
                "kind": "import", "name": imp.module or "(relative)",
                "file": _normalize_rel_path(rel), "line": imp.line,
                "module": imp.module, "is_local": imp.is_local,
                "names": list(imp.names), "level": imp.level,
            })

    def _def_id(name: str):
        defs = table.functions.get(name) or []
        if not defs:
            return None
        d = defs[0]
        return f"fn:{_normalize_rel_path(d.file)}:{d.line}:{d.name}"

    for defs in table.functions.values():
        for d in defs:
            from_id = f"fn:{_normalize_rel_path(d.file)}:{d.line}:{d.name}"
            for callee in d.calls:
                edges.append({
                    "kind": "calls", "from": from_id, "to": _def_id(callee),
                    "to_name": callee, "file": _normalize_rel_path(d.file), "line": d.line,
                })
    for rel, imports in table.imports.items():
        for imp in imports:
            target = None
            try:
                target = symbol_table_mod.resolved_local_target(rel, imp, table)
            except Exception:
                target = None
            edges.append({
                "kind": "imports",
                "from": f"module:{_normalize_rel_path(rel)}",
                "to": f"module:{_normalize_rel_path(target)}" if target else None,
                "module": imp.module, "file": _normalize_rel_path(rel), "line": imp.line,
            })
    for rel, used in table.name_uses_by_file.items():
        for name in sorted(used):
            for d in table.functions.get(name) or []:
                if _normalize_rel_path(d.file) != _normalize_rel_path(rel):
                    edges.append({
                        "kind": "references",
                        "from": f"module:{_normalize_rel_path(rel)}",
                        "to": f"fn:{_normalize_rel_path(d.file)}:{d.line}:{d.name}",
                        "to_name": name, "file": _normalize_rel_path(rel), "line": None,
                    })
                    break

    def _flag(rule_ids: set[str]) -> list[dict]:
        return [
            {
                "rule_id": f.get("rule_id"),
                "file": _normalize_rel_path(str(f.get("file") or "")),
                "line": f.get("line", 0),
                "message": redact_text(str(f.get("message") or "")),
            }
            for f in findings if f.get("rule_id") in rule_ids
        ]

    unused_imports: list[dict] = []
    for rel, imports in table.imports.items():
        used = set(table.name_uses_by_file.get(rel, set()))
        used |= set(table.exported_by_file.get(rel, set()))
        used |= set(table.dunder_all_by_file.get(rel, set()))
        for imp in imports:
            for binding in imp.names:
                if binding not in used and binding != "*":
                    unused_imports.append({
                        "file": _normalize_rel_path(rel),
                        "line": imp.line,
                        "module": imp.module,
                        "name": binding,
                    })

    flags = {
        "undefined_symbols": _flag({"R1", "B1"}),
        "duplicates": _flag({"R3", "B2"}),
        "wrong_arg_counts": _flag({"R2", "B3"}),
        "circular_imports": _flag({"R4"}),
        "unused_functions": _flag({"R5"}),
        "unused_imports": unused_imports,
    }
    truncated = len(nodes) > _SEMANTIC_MAX_NODES or len(edges) > _SEMANTIC_MAX_EDGES
    _emit_json({
        "contract_version": CONTRACT_VERSION,
        "files": files,
        "nodes": nodes[:_SEMANTIC_MAX_NODES],
        "edges": edges[:_SEMANTIC_MAX_EDGES],
        "flags": flags,
        "counts": {
            "nodes": len(nodes),
            "edges": len(edges),
            "functions": sum(len(v) for v in table.functions.values()),
            "imports": sum(len(v) for v in table.imports.values()),
            "modules": len(files),
        },
        "truncated": truncated,
        "limits": {"max_nodes": _SEMANTIC_MAX_NODES, "max_edges": _SEMANTIC_MAX_EDGES},
    })
    return 0


# ------------------------------------------------------------------ export

def cmd_export(args) -> int:
    """Export a stored scan to JSON, CSV, Markdown, or PDF using codescope.exporter."""
    _ensure_utf8_stdio()
    db_path = str(args.db)
    fmt = (args.format or "").lower()
    if fmt not in exporter.EXPORT_FORMATS:
        _emit_json(_error_payload(
            "invalid_format",
            f"Unknown export format: {args.format!r}.",
            f"Use one of: {', '.join(exporter.EXPORT_FORMATS)}.",
        ))
        return 2
    try:
        conn = store.init_db(db_path)
        try:
            scan_row = store.get_scan(conn, args.scan)
        finally:
            conn.close()
        if scan_row is None:
            _emit_json(_error_payload(
                "scan_not_found",
                f"No scan with ID {args.scan} in {db_path}.",
                "Run a workspace scan first and try exporting again.",
            ))
            return 2
        rows = fixer._load_scan_findings(db_path, args.scan)
        findings = [
            {**_redact_finding_dict(r), "index": i}
            for i, r in enumerate(rows)
        ]
        skipped_raw = scan_row.get("skipped_checks")
        if isinstance(skipped_raw, list):
            skipped_checks = skipped_raw
        else:
            try:
                skipped_checks = json.loads(scan_row.get("skipped_checks_json") or "[]")
            except (ValueError, TypeError):
                skipped_checks = []
        results = {
            "scan_id": args.scan,
            "source": scan_row.get("source") or "workspace",
            "source_type": scan_row.get("source_type") or "local",
            "mode": scan_row.get("mode") or "standard",
            "full_audit": (scan_row.get("mode") or "standard") != "quick",
            "skipped_checks": skipped_checks,
            "files_scanned": scan_row.get("files_scanned"),
            "files_total": scan_row.get("files_total"),
            "duration_seconds": scan_row.get("duration_seconds"),
            "warnings": [],
            "findings": findings,
        }
        severity = exporter.parse_severity_filter(getattr(args, "severity", None))
        content, media_type, suggested_name = exporter.build_export(
            results, fmt,
            severity=severity,
            tool=getattr(args, "tool", None),
            rule=getattr(args, "rule", None),
            search=getattr(args, "search", None),
        )
        out_path = Path(args.output) if getattr(args, "output", None) else Path(suggested_name)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(content)
        filtered = exporter.apply_filters(
            findings, severity, getattr(args, "tool", None),
            getattr(args, "rule", None), getattr(args, "search", None),
        )
        _emit_json({
            "contract_version": CONTRACT_VERSION,
            "ok": True,
            "path": str(out_path.resolve()),
            "format": fmt,
            "media_type": media_type,
            "findings_count": len(filtered),
            "bytes": len(content),
        })
        return 0
    except (ValueError, ImportError, OSError) as exc:
        _emit_json(_error_payload(
            "export_failed",
            str(exc),
            "Check that reportlab is installed (for PDF) and the output path is writable.",
        ))
        return 1
