# CodeScope — Shared Design (LOCKED, read before writing any code)

Project: IIUI Compiler Construction CS 411, CodeScope — Intelligent Multi-Language
Software Project Analyzer and Improvement Utility. Group: Farhan Abid (5032),
Sohail Iqbal (5039), M Adeel Tariq (5041). Supervisor: Sir Umar Aftab.
Authoritative spec: final proposal docx in
~/workspace/goals/compiler-construction-software-project-analyzer/files/cc-project-proposal-analyzer/cc-project-proposal-analyzer.docx
(Sections 1-4, CodeScope title, 10 cross-file rules, 4 novelty points, future-error
rule: deprecated AND actually used in code) and research report
~/workspace/research_notes/free-code-analyzer-utilities-20261121-1641/report.md
(7-tool free stack). DO NOT push to GitHub. Local git only, no remote.
NEVER execute uploaded/scanned code. NEVER touch ~/workspace/sbt-system/.

## Rule numbering — RESOLVED DISCREPANCY, use the TASK numbering in code
The proposal table and the build task number the 10 cross-file rules differently.
Code uses the TASK numbering below. README must carry a mapping table to the
proposal numbering (proposal R1=wrong-args, R2=undefined, R3=dead, R4=banned,
R5=config, R6=db-table, R7=deprecated-used, R8=old-API, R9=circular, R10=duplicate).
- R1 cross-file undefined function/variable (proposal R2)
- R2 cross-file wrong argument count (proposal R1)
- R3 duplicate definition across files (proposal R10) — NARROWED
  2026-12-01: only top-level (not method, not dunder, not nested)
  definitions in files that can actually collide, i.e. files in the
  same connected component of the local-import graph. The same name
  in two standalone scripts or test files is normal, not an error.
- R4 circular import (proposal R9)
- R5 dead function never called in whole project (proposal R3) —
  NARROWED 2026-12-01: top-level only (not methods, not nested
  functions); skipped when decorated (framework/CLI entry point),
  imported by name from another file (public API), or listed in a
  module-level `__all__`. A library's public API that is never called
  inside the project itself still reads as dead — see README.
- R6 company-banned old function, configurable list e.g. connect_db_v1, login_old (proposal R4)
- R7 missing config key, config.json vs code (proposal R5)
- R8 missing DB table, schema/migrations vs SQL strings in code (proposal R6)
- R9 deprecated package actually used in code, e.g. moment, nose (proposal R7)
- R10 old API version v1 in code (proposal R8)
Basic rules (prefix B): B1 undefined variable (single file), B2 duplicate definition
(same scope), B3 wrong argument count (same file), B4 missing import/module —
NARROWED 2026-12-01: guarded imports (inside try/except ImportError, an `if`,
or a function/method body — optional/lazy imports) are not flagged, and
dotted imports resolve by suffix (`complex.cli` →
`examples/complex/complex/cli.py`),
B5 unreachable code after return, B6 possible division by zero.
Plus: syntax errors SYNTAX (file, line, message), and future-error rules F1
(deprecated/outdated/EOL dependency, see future.py).

## Tool-output noise rules (2026-12-01)
- Biome: findings on documentation/asset files (.md, .svg, .yaml,
  .yml, .html) are dropped; pure `format` findings on code files are
  downgraded to Low. Real lint findings are kept as reported.
- jscpd: duplication is only reported between two real code files,
  neither of them a test file. Duplicated test setup, docs and
  translation files (.po) are not code problems.
- JS/TS collection (symbol_table.py): Tree-sitter offsets are BYTE
  offsets into UTF-8 — slice the UTF-8 bytes and decode, never slice
  the Python str. Function parameters (including bare callback
  parameters, `x => x(v)`) and imported binding names count as
  defined names. Known globals include `structuredClone`.

## Finding — THE one common format (all tools + own rules produce this)
```python
@dataclass
class Finding:
    tool: str        # "codescope" for own rules, else tool name e.g. "ruff"
    rule_id: str     # "R1", "B1", "F1", or tool rule id e.g. "F401", "python.lang.security.audit..."
    category: str    # "error" | "warning" | "future-error" | "security" | "quality" | "complexity" | "duplication" | "secret" | "vulnerability" | "dependency"
    severity: str    # "Critical" | "High" | "Medium" | "Low"
    file: str        # path RELATIVE to the scanned working copy, POSIX, e.g. "main.py"
    line: int        # 1-based, 0 if unknown
    col: int         # 0 if unknown
    message: str
    fix: str = ""    # suggested fix, plain words
    safe_fix: bool = False  # True only if a mechanical fix exists (ruff --fix, biome --write, dep bump)
    status: str = "open"    # "open" | "applied" | "cancelled" | "resolved" | "remaining"
```
This dataclass lives in `codescope/models.py` (already created by coordinator).
Every normaliser/parser MUST return `list[Finding]`. Dedup key:
`(file, line, rule_id or normalised message lowercased)` — keep the first
finding, prefer the "codescope" one on ties, record other tools in message if needed.
Severity mapping: tool "error"/"critical"->Critical, "warning"->Medium,
"high"->High, "low"->Low, "info"/"note"->Low. Own rules: R1,R2,R4,R7,R8 = High
(R2 High, R1 High); R3,R10 = Medium; R5 = Medium; R6 = High; R9,R10 = future-error
category, severity High (R9) / Medium (R10); B1,B4 = High; B2,B3,B5 = Medium;
B6 = Medium; SYNTAX = Critical; F1 future-error = High if deprecated+EOL/used,
Medium if outdated only.

## Project layout (do NOT restructure)
```
~/workspace/codescope/
  README.md  requirements.txt  .gitignore  DESIGN.md (this file)
  codescope/
    __init__.py  __main__.py  cli.py        # CLI entry: scan / serve / apply / rescan
    config.py    # EXCLUDE_DIRS, BANNED_FUNCTIONS, DEPRECATED_PACKAGES, timeouts, versions
    models.py    # Finding dataclass + to_dict/from_dict (LOCKED, do not change fields)
    input.py     # GitHub clone (git clone, no API) / ZIP safe extract / file discovery
    parser.py    # Python ast+tokenize, Tree-sitter JS/TS (graceful fallback if tree-sitter missing)
    symbol_table.py  # whole-project symbol table
    rules.py     # own rule engine R1-R10 + B1-B6 + SYNTAX
    future.py    # dependency parsing + registry/EOL/outdated checks
    tools.py     # subprocess runners for the 7 tools, timeouts, --version checks
    normalizer.py# each tool JSON -> list[Finding]
    store.py     # SQLite: scans + findings tables, scan history
    scanner.py   # orchestrate everything, returns scan_id + findings
    fixer.py     # diff preview, safe apply (ruff --fix, biome --write, dep bump), rescan compare
    app.py       # Streamlit dashboard
  tests/  samples/sample-python/  samples/sample-js/  samples/sample-deps/
```
## Module contracts (function names others depend on — keep these exact)
- `input.prepare_source(source, dest_dir) -> Path` — source is a GitHub URL or
  a .zip path; clones/extracts SAFELY (zip-slip guard, no symlinks, size cap
  200 MB / 5000 files) into dest_dir/work; returns working-copy Path.
  `input.discover_files(root) -> list[Path]` — relative paths, skips EXCLUDE_DIRS.
- `parser.parse_python(path, text) -> ast.Module | None` + syntax error info;
  `parser.parse_js(path, text) -> tree | None` (Tree-sitter, None + recorded
  error if unavailable/unparseable — never crash the scan).
- `symbol_table.build(root, files) -> SymbolTable` with
  `.functions: dict[name, list[FunctionDef]]` (name, file, line, params, calls),
  `.variables`, `.imports: dict[file, list[Import]]`,
  `.config_keys: set`, `.db_tables: set`, `.package_imports: dict[pkg, list[(file,line)]]`.
  `FunctionDef` = dataclass(name, file, line, params:list[str], calls:list[str]).
- `rules.run_all(root, files, table) -> list[Finding]` — runs R1-R10 + B1-B6 + SYNTAX.
- `future.check_dependencies(root, files) -> list[Finding]` — F1 findings only;
  network calls must have 10s timeout and fail OPEN (no finding, log warning).
- `tools.run_all(root, timeout=300) -> dict[str, dict]` — keys semgrep/trivy/
  gitleaks/ruff/biome/lizard/jscpd/osv; each value {ok, returncode, stdout,
  stderr, elapsed, skipped_reason}. Tool missing => ok False, skipped_reason set.
- `normalizer.normalize(tool_name, raw_stdout, root) -> list[Finding]` — one
  function per tool internally, never raises on bad JSON (return [] + log).
- `store.init_db(path)`, `store.create_scan(conn, source, source_type) -> int`,
  `store.save_findings(conn, scan_id, findings)`, `store.get_scan(conn, scan_id)`,
  `store.list_scans(conn)`.
- `scanner.scan(source, db_path, work_root=None) -> dict` with keys
  {scan_id, source, files_scanned, findings: list[Finding], counts by severity/category}.
- `fixer.preview_fix(root, finding) -> str` (diff or description, "" if none),
  `fixer.apply_safe_fix(root, finding) -> bool`,
  `fixer.rescan_compare(db, scan_id_before, scan_id_after) -> dict`
  {resolved: int, remaining: int, resolved_findings, remaining_findings}.
- CLI: `python -m codescope scan <github-url-or-zip> [--db PATH] [--work-dir PATH]`,
  `python -m codescope serve` (Streamlit), `python -m codescope apply --scan ID --finding N`
  (safe fixes only; refuse unsafe with a message).

## Constants (config.py)
EXCLUDE_DIRS = {"node_modules", ".git", "venv", ".venv", "__pycache__", "dist", "build", ".idea", ".vscode"}
BANNED_FUNCTIONS = {"connect_db_v1": "connect_db_v2", "login_old": "login_new",
  "old_login": "login_new", "get_data_v1": "get_data_v2"}
DEPRECATED_PACKAGES = {"moment": "date-fns", "request": "node-fetch / axios",
  "node-sass": "sass", "nose": "pytest", "pycrypto": "pycryptodome",
  "collections.Mapping": "collections.abc.Mapping"}
TOOL_TIMEOUT = 300, NETWORK_TIMEOUT = 10, MAX_ZIP_MB = 200, MAX_FILES = 5000.
Pinned tool versions (setup agent records actual installed versions in README):
semgrep, ruff, biome, lizard, jscpd, osv-scanner, trivy, gitleaks — record in
`codescope/config.py` TOOL_VERSIONS after install; if a tool cannot install,
leave its entry as None and record the reason in README (never fake it).

## Rules of work for every worker
- Python 3.12, stdlib + pinned deps only; add any new dep to requirements.txt.
- NEVER execute scanned/uploaded code (no import of target code, no eval/exec).
- Every public function has a docstring; every rule is one small function.
- Verify by running: a rule is done only when a sample triggers it AND a clean
  sample does not. A tool is integrated only when its JSON parses into Findings.
- Do not edit another worker's files. Do not touch proposal/speaking-notes,
  sbt-system, FYP, LedgerPro. Do not push to GitHub. Commit locally with
  `git -C ~/workspace/codescope commit` at the end of your wave (small, clear messages).
- Report back to the coordinator: files created/changed, exact commands you ran
  and their real output (versions, counts), what works, what is partial/failed.
