# Turns command-line options into scanner, fixer, server and maintenance calls. Prints summaries
# and returns a process status.
"""CodeScope command-line interface (Wave 4).

Usage:
    python -m codescope scan <github-url-or-zip> [--db PATH] [--work-dir PATH]
    python -m codescope serve [--port 8000]
    python -m codescope apply --scan ID --finding N [--db PATH] [--work-dir PATH]
    python -m codescope rescan --scan ID [--db PATH] [--work-dir PATH]
    python -m codescope trivy-db-update
    python -m codescope update-semgrep-rules
    python -m codescope --help

Scanning never executes the scanned code; fixes are applied only to the
working copy, never to the original project (proposal Sections F-G).
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

DEFAULT_DB = "codescope.db"
DEFAULT_PORT = 8000


# Load the scanner lazily so even an incomplete installation can display CLI help.
# Called by cmd_scan, cmd_rescan.
def _import_scanner():
    try:
        from . import scanner
        return scanner
    except ImportError as exc:  # scanner.py belongs to another wave
        return None, exc


# Keep persistence import failures available for a CLI diagnostic.
# Called by _resolve_work_dir.
def _import_store():
    try:
        from . import store
        return store
    except ImportError as exc:
        return None, exc


# Called by cmd_apply. Inputs: db_path, scan_id. Returns list.
def _load_findings_from_db(db_path, scan_id):
    """Load one scan's findings as Finding objects, via store or raw SQLite."""
    from .fixer import _load_scan_findings
    from .models import Finding
    rows = _load_scan_findings(db_path, scan_id)
    return [Finding.from_dict(r) for r in rows]


# Group findings by severity and category and count affected paths only once.
# Called by cmd_scan. Inputs: findings. Returns tuple.
def _scan_summary(findings):
    sev = Counter(f.severity for f in findings)
    cat = Counter(f.category for f in findings)
    files = len({f.file for f in findings})
    return sev, cat, files


# Called by CLI dispatch. Inputs: args. Returns int. Prints output.
def cmd_scan(args) -> int:
    """Run a scan and print a short summary plus the top 10 findings."""
    scanner = _import_scanner()
    if isinstance(scanner, tuple):
        _, exc = scanner
        print(f"scanner module not ready: {exc}", file=sys.stderr)
        print("The scanner wave has not finished scanner.py yet; "
              "run `python -m codescope scan` again once it exists.",
              file=sys.stderr)
        return 2
    try:
        result = scanner.scan(args.source, db_path=args.db,
                              work_root=args.work_dir, mode=args.mode)
    except Exception as exc:  # scanner failures must not traceback the CLI
        print(f"scan failed: {exc}", file=sys.stderr)
        return 1
    findings = result.get("findings", [])
    warnings = result.get("warnings", []) or []
    for w in warnings:
        print(f"warning: {w}")
    if any("source preparation failed" in w for w in warnings):
        print(f"Scan {result.get('scan_id')} failed: could not prepare the "
              "source. Give a GitHub URL or a .zip file.", file=sys.stderr)
        return 1
    sev, cat, files = _scan_summary(findings)
    mode = result.get("mode", "standard")
    print(f"Scan {result.get('scan_id')} complete ({mode} mode): "
          f"{result.get('files_scanned', files)} source files scanned "
          f"(of {result.get('files_total', '?')} files in project), "
          f"findings in {result.get('files_with_findings', files)} files, "
          f"{len(findings)} findings")
    skipped = result.get("skipped_checks") or []
    if skipped:
        # A Quick scan is never a complete security audit: say
        # plainly what was NOT checked.
        print("Quick scan — not a complete security audit. Not checked: "
              + ", ".join(s.get("label", s.get("check", "?"))
                          for s in skipped) + ".")
        print("Run a Standard scan for the full check.")
    print("By severity: " + ", ".join(
        f"{s}: {sev.get(s, 0)}"
        for s in ("Critical", "High", "Medium", "Low")))
    if result.get("performance_path"):
        total_ms = (result.get("performance") or {}).get(
            "total_duration_ms")
        print(f"Performance report: {result['performance_path']}"
              + (f" ({total_ms / 1000:.1f}s total)" if total_ms else ""))
    cache = result.get("cache") or {}
    if cache.get("warm_reuse"):
        print(f"Cache: no changes since scan {cache['warm_reuse_scan_id']} "
              "— cached results reused.")
    elif cache:
        print(f"Cache: {cache.get('reused', 0)} files reused, "
              f"{cache.get('analyzed', 0)} freshly analyzed "
              f"(hit rate {cache.get('hit_rate')})")
    if cat:
        print("By category: " + ", ".join(f"{c}: {n}" for c, n in sorted(cat.items())))
    print("Top 10 findings:")
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    top = sorted(findings, key=lambda f: (order.get(f.severity, 9), f.file, f.line))[:10]
    if not top:
        print("  (none)")
    for f in top:
        print(f"  {f.file}:{f.line} {f.rule_id} [{f.severity}] {f.message}")
    if args.work_dir:
        # ZIP/GitHub sources extract to <work-dir>/work, but a local
        # directory source IS the working copy (scanner._prepare_source
        # returns the directory itself), so the hint must use it.
        work_copy = (Path(args.source).resolve()
                     if Path(args.source).is_dir()
                     else Path(args.work_dir) / "work")
        print(f"Working copy: {work_copy}")
        print("Apply a safe fix with:")
        print(f"  python -m codescope apply --scan {result.get('scan_id')} "
              f"--finding N --db {args.db} --work-dir {work_copy}")
    return 0


# Called by CLI dispatch. Inputs: args. Returns int. Prints output.
def cmd_serve(args) -> int:
    """Start the CodeScope API server (FastAPI + uvicorn).

    Serves the REST API under /api and, when the frontend has been
    built (frontend/dist), the web app at /. The old Streamlit
    dashboard (app.py) is untouched but no longer the default.
    """
    try:
        import uvicorn
    except ImportError:
        print("uvicorn is not installed. Install it with: "
              "pip install uvicorn", file=sys.stderr)
        return 2
    from .server import app

    print(f"Starting CodeScope API at http://127.0.0.1:{args.port}")
    print("Press Ctrl+C to stop.")
    uvicorn.run(app, host="127.0.0.1", port=args.port)
    return 0


# Called by cmd_apply, cmd_rescan. Inputs: args, scan_id.
def _resolve_work_dir(args, scan_id):
    """Work out the working-copy root for a stored scan."""
    if getattr(args, "work_dir", None):
        return Path(args.work_dir)
    # Best effort: a scan record may carry its working directory.
    store = _import_store()
    if not isinstance(store, tuple):
        try:
            import sqlite3
            conn = sqlite3.connect(str(args.db))
            try:
                record = store.get_scan(conn, scan_id)
            finally:
                conn.close()
            if isinstance(record, dict):
                for key in ("work_dir", "work_root", "working_copy", "root"):
                    if record.get(key):
                        return Path(record[key])
                if record.get("source") and Path(record["source"]).is_dir():
                    return Path(record["source"])
        except Exception:
            pass
    return None


# Called by CLI dispatch. Inputs: args. Returns int. Prints output.
def cmd_apply(args) -> int:
    """Apply the safe fix for one finding from a stored scan."""
    from . import fixer

    try:
        findings = _load_findings_from_db(args.db, args.scan)
    except (FileNotFoundError, ValueError) as exc:
        print(f"cannot apply fix: {exc}", file=sys.stderr)
        return 2
    if not findings:
        print(f"scan {args.scan} has no findings stored.", file=sys.stderr)
        return 2
    if args.finding < 0 or args.finding >= len(findings):
        print(f"finding {args.finding} is out of range: scan {args.scan} "
              f"has {len(findings)} findings (0-{len(findings) - 1}).",
              file=sys.stderr)
        return 2
    finding = findings[args.finding]
    print(f"Finding {args.finding}: {finding.file}:{finding.line} "
          f"{finding.rule_id} [{finding.severity}] {finding.message}")
    if not finding.safe_fix:
        print("Refused: this finding has no safe mechanical fix.")
        print("Manual fix only — suggestion: "
              + (finding.fix or "see the finding message."))
        return 1
    preview = fixer.preview_fix(args.work_dir or ".", finding)
    if preview:
        print("Proposed change:")
        print(preview)
    work_dir = _resolve_work_dir(args, args.scan)
    if work_dir is None:
        print("Cannot apply: the working-copy directory is unknown. "
              "Pass --work-dir PATH pointing at the scanned working copy.",
              file=sys.stderr)
        return 2
    ok = fixer.apply_safe_fix(work_dir, finding)
    if not ok:
        print("Fix was not applied (see the reason above).")
        return 1
    print("Fix applied to the working copy.")
    print("Verify it with a re-scan:")
    print(f"  python -m codescope rescan --scan {args.scan} --db {args.db} "
          f"--work-dir {work_dir}")
    return 0


# Called by CLI dispatch. Inputs: args. Returns int. Prints output.
def cmd_rescan(args) -> int:
    """Re-scan the working copy incrementally and compare with a previous scan.

    Changed files are re-analysed, unchanged files reuse their cached
    records, and cross-file rules + external tools re-run project-wide
    (see scanner.rescan). A full re-analysis is available with --full.
    The working copy is scanned directly — no ZIP round-trip.
    """
    scanner = _import_scanner()
    if isinstance(scanner, tuple):
        _, exc = scanner
        print(f"scanner module not ready: {exc}", file=sys.stderr)
        return 2
    work_dir = _resolve_work_dir(args, args.scan)
    if work_dir is None and getattr(args, "work_dir", None):
        work_dir = Path(args.work_dir)
    if work_dir is None:
        print("Cannot re-scan: the working-copy directory is unknown. "
              "Pass --work-dir PATH.", file=sys.stderr)
        return 2
    if not work_dir.is_dir():
        print(f"Cannot re-scan: working copy not found: {work_dir}",
              file=sys.stderr)
        return 2
    try:
        result = scanner.rescan(args.db, args.scan, work_dir,
                                use_cache=not args.full, mode=args.mode)
    except ValueError as exc:
        print(f"cannot re-scan: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"re-scan failed: {exc}", file=sys.stderr)
        return 1
    comparison = result["comparison"]
    cache = result.get("cache") or {}
    print(f"Re-scan {result['after_scan_id']} complete "
          f"({result.get('mode', 'standard')} mode): "
          f"{comparison['resolved']} resolved, "
          f"{comparison['remaining']} remaining "
          f"(of {comparison['resolved'] + comparison['remaining']} "
          f"findings in scan {args.scan}).")
    if cache.get("warm_reuse"):
        print(f"  (no changes since scan {cache['warm_reuse_scan_id']} — "
              "cached results reused)")
    else:
        print(f"  cache: {cache.get('reused', 0)} files reused, "
              f"{cache.get('analyzed', 0)} freshly analyzed, "
              f"{cache.get('deleted', 0)} deleted, "
              f"{len(cache.get('affected_files') or [])} affected files")
    for f in comparison["resolved_findings"]:
        print(f"  resolved: {f.get('file')}:{f.get('line')} {f.get('rule_id')}")
    for f in comparison["remaining_findings"]:
        print(f"  remaining: {f.get('file')}:{f.get('line')} {f.get('rule_id')}")
    return 0


# Called by CLI dispatch. Inputs: args. Returns int. Prints output.
def cmd_trivy_db_update(args) -> int:
    """Update the Trivy vulnerability DB (Phase 7).

    Scans skip the DB update (they pass --skip-db-update when a DB
    exists) so scan time never includes a download; run this
    command to refresh the DB instead. Prints the DB age afterwards.
    """
    from . import tools

    result = tools.trivy_db_update()
    if result["ok"]:
        print(f"Trivy DB updated in {result['elapsed']:.1f}s.")
    else:
        print(f"Trivy DB update failed: {result['error'] or 'unknown error'}")
        return 1
    info = tools.trivy_db_info()
    if info is not None:
        print(f"DB updated at {info.get('updated_at')}; "
              f"next update {info.get('next_update')}.")
    return 0


# Called by CLI dispatch. Inputs: args. Returns int. Prints output.
def cmd_update_semgrep_rules(args) -> int:
    """Refresh the pinned Semgrep ruleset snapshot (Phase 7).

    Downloads https://semgrep.dev/c/auto once and stores it under
    ~/.cache/codescope/semgrep/auto.json; scans reuse the snapshot
    until it is older than SEMGREP_RULESET_MAX_AGE_DAYS (default 7).
    """
    from . import tools

    result = tools.update_semgrep_ruleset()
    if not result["ok"]:
        print(f"Semgrep ruleset refresh failed: "
              f"{result['error'] or 'unknown error'}")
        return 1
    if result.get("warning"):
        print(f"Warning: {result['warning']}")
    print(f"Semgrep ruleset refreshed: {result['path']} "
          f"({result['rules']} rules)")
    print(f"SHA-256: {result['sha256']}")
    return 0


# Called by main. Returns argparse.ArgumentParser.
def build_parser() -> argparse.ArgumentParser:
    """Build the CodeScope argument parser."""
    parser = argparse.ArgumentParser(
        prog="codescope",
        description="CodeScope — whole-project code analyzer "
                    "(static analysis only, never executes scanned code).")
    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="Scan a GitHub URL or ZIP file.")
    p_scan.add_argument("source", help="GitHub repository URL or path to a .zip file")
    p_scan.add_argument("--db", default=DEFAULT_DB,
                        help=f"SQLite database path (default: {DEFAULT_DB})")
    p_scan.add_argument("--work-dir", default=None,
                        help="Directory for the working copy")
    p_scan.add_argument(
        "--mode", default="standard", choices=("quick", "standard", "deep"),
        help="Scan mode: quick (own rules + Ruff + Biome only — not a "
             "complete security audit), standard (the full check, default), "
             "deep (full check with every tool re-validated from scratch).")
    p_scan.set_defaults(func=cmd_scan)

    p_serve = sub.add_parser("serve", help="Start the API server + web app.")
    p_serve.add_argument("--port", type=int, default=DEFAULT_PORT,
                         help=f"Port to serve on (default: {DEFAULT_PORT})")
    p_serve.set_defaults(func=cmd_serve)

    p_apply = sub.add_parser("apply", help="Apply one safe fix from a stored scan.")
    p_apply.add_argument("--scan", type=int, required=True,
                         help="Scan ID the finding belongs to")
    p_apply.add_argument("--finding", type=int, required=True,
                         help="Index of the finding in that scan (0-based)")
    p_apply.add_argument("--db", default=DEFAULT_DB,
                         help=f"SQLite database path (default: {DEFAULT_DB})")
    p_apply.add_argument("--work-dir", default=None,
                         help="Working-copy directory the fix applies to")
    p_apply.set_defaults(func=cmd_apply)

    p_rescan = sub.add_parser("rescan", help="Re-scan a working copy and compare with a previous scan.")
    p_rescan.add_argument("--scan", type=int, required=True,
                          help="Earlier scan ID to compare against")
    p_rescan.add_argument("--db", default=DEFAULT_DB,
                          help=f"SQLite database path (default: {DEFAULT_DB})")
    p_rescan.add_argument("--work-dir", default=None,
                          help="Working-copy directory to re-scan")
    p_rescan.add_argument("--full", action="store_true",
                          help="Force a full re-analysis (ignore the cache)")
    p_rescan.add_argument(
        "--mode", default=None, choices=("quick", "standard", "deep"),
        help="Scan mode for the re-scan (default: the previous scan's mode).")
    p_rescan.set_defaults(func=cmd_rescan)

    p_trivy = sub.add_parser(
        "trivy-db-update",
        help="Update the Trivy vulnerability DB (scans skip the update).")
    p_trivy.set_defaults(func=cmd_trivy_db_update)

    p_rules = sub.add_parser(
        "update-semgrep-rules",
        help="Refresh the pinned Semgrep ruleset snapshot.")
    p_rules.set_defaults(func=cmd_update_semgrep_rules)

    # Machine-readable contracts for IDE extensions and headless CI (cli_contract.py).
    from . import cli_contract

    p_scan_path = sub.add_parser(
        "scan-path",
        help="Scan a local folder and emit a single JSON document.")
    p_scan_path.add_argument("path", help="Local workspace folder to scan")
    p_scan_path.add_argument("--format", default="json", choices=("json",),
                             help="Output format (default: json)")
    p_scan_path.add_argument("--mode", default="standard",
                             choices=("quick", "standard", "deep"),
                             help="Scan mode (default: standard)")
    p_scan_path.add_argument("--progress", default=None, choices=("jsonl",),
                             help="Stream JSONL progress events to stderr")
    p_scan_path.add_argument("--db", default=None,
                             help="SQLite database path (default: cache dir per workspace)")
    p_scan_path.add_argument("--exclude", action="append", default=None,
                             help="Extra folder name(s) to exclude (comma-separated or repeatable)")
    p_scan_path.add_argument("--no-cache", action="store_true",
                             help="Disable cache reuse for this scan")
    p_scan_path.set_defaults(func=cli_contract.cmd_scan_path)

    p_doctor = sub.add_parser(
        "doctor",
        help="Report Python, engine, and external tool readiness as JSON.")
    p_doctor.add_argument("--format", default="json", choices=("json",),
                          help="Output format (default: json)")
    p_doctor.set_defaults(func=cli_contract.cmd_doctor)

    p_fix = sub.add_parser(
        "fix",
        help="Machine-readable propose / apply / verify workflow for safe fixes.")
    p_fix.add_argument("action", choices=("propose", "apply", "verify"),
                       help="Fix action to perform")
    p_fix.add_argument("--scan", type=int, required=True, help="Scan ID")
    p_fix.add_argument("--finding", type=int, required=True,
                       help="0-based finding index")
    p_fix.add_argument("--db", required=True, help="SQLite database path")
    p_fix.add_argument("--work-dir", required=True, help="Workspace folder path")
    p_fix.add_argument("--mode", default=None, choices=("quick", "standard", "deep"),
                       help="Scan mode for verify (default: previous scan mode)")
    p_fix.add_argument("--format", default="json", choices=("json",),
                       help="Output format (default: json)")
    p_fix.set_defaults(func=cli_contract.cmd_fix)

    p_ast = sub.add_parser(
        "ast",
        help="Return parsed AST (Python ast or Tree-sitter JS/TS) as JSON.")
    p_ast.add_argument("workspace", help="Workspace folder path")
    p_ast.add_argument("file", help="Workspace-relative source file path")
    p_ast.add_argument("--format", default="json", choices=("json",),
                       help="Output format (default: json)")
    p_ast.set_defaults(func=cli_contract.cmd_ast)

    p_sem = sub.add_parser(
        "semantic",
        help="Return semantic/symbol graph for a workspace as JSON.")
    p_sem.add_argument("workspace", help="Workspace folder path")
    p_sem.add_argument("--db", default=None, help="Optional SQLite DB for finding flags")
    p_sem.add_argument("--scan", type=int, default=None, help="Optional scan ID for flags")
    p_sem.add_argument("--format", default="json", choices=("json",),
                       help="Output format (default: json)")
    p_sem.set_defaults(func=cli_contract.cmd_semantic)

    p_export = sub.add_parser(
        "export",
        help="Export a stored scan as JSON, CSV, Markdown, or PDF.")
    p_export.add_argument("--scan", type=int, required=True, help="Scan ID")
    p_export.add_argument("--db", required=True, help="SQLite database path")
    p_export.add_argument("--format", default="json",
                          choices=("json", "csv", "markdown", "pdf"),
                          help="Export format")
    p_export.add_argument("--output", required=True, help="Output file path")
    p_export.add_argument("--severity", default=None, help="Comma-separated severity filter")
    p_export.add_argument("--tool", default=None, help="Tool filter")
    p_export.add_argument("--rule", default=None, help="Rule filter")
    p_export.add_argument("--search", default=None, help="Search filter")
    p_export.set_defaults(func=cli_contract.cmd_export)

    return parser


def main(argv=None) -> int:
    """CLI entry point (called from __main__.py)."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
