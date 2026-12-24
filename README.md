# CodeScope — Intelligent Multi-Language Software Project Analyzer

CodeScope scans a whole deployed software project and reports the problems
that single-file linters miss: undefined functions, wrong argument counts
across files, dead code, banned old functions, missing config keys, missing
database tables, deprecated packages that are actually used, old API
versions, and circular imports.

It combines its own compiler-style analysis (lexer, parser, symbol table,
semantic rules) with eight free external tools, normalises everything into
one finding format, and offers safe automatic fixes that the developer
reviews one by one — Apply or Cancel — with a re-scan to prove the fix.

**Static analysis only — CodeScope never executes the code it scans.**

Group: Farhan Abid (5032), Sohail Iqbal (5039), M Adeel Tariq (5041).
Course: Compiler Construction (CS 411), IIUI. Supervisor: Sir Umar Aftab.

## What it finds

| ID | Check |
|---|---|
| R1 | Function or variable used but never defined anywhere in the project |
| R2 | Function called with the wrong number of arguments (across files) |
| R3 | Same function defined twice where the definitions can hide each other |
| R4 | Circular import between project files |
| R5 | Function never called anywhere in the project |
| R6 | Banned old function still used (configurable list, e.g. `connect_db_v1`) |
| R7 | Config key used in code but missing from `config.json` |
| R8 | Database table used in SQL but missing from the schema |
| R9 | Deprecated package that is actually used in code (e.g. `moment`, `nose`) |
| R10 | Old API version still used in code (e.g. `/v1/` instead of `/v2/`) |
| B1–B6 | Single-file checks: undefined variable, duplicate definition in one scope, wrong argument count in one file, missing import, unreachable code after `return`, possible division by zero |
| SYNTAX | File fails to parse |
| F1 | Dependency that is deprecated, outdated, or past end-of-life — a warning that becomes a future error (only when the package is actually used in code) |

Every finding carries a severity (Critical / High / Medium / Low), the file
and line, a plain-words explanation, and a suggested fix.

## Input

A whole project, as a **GitHub URL or a ZIP file** — deployed source code
only. A built artifact (`dist/`, minified bundles, `.exe`) cannot be
analyzed; scan the source project. A ZIP with one top-level folder
(GitHub's "Download ZIP" layout) is handled the same as a clone.

## Language coverage

| Language | Own rules (R1–R10, B1–B6) | External tools |
|---|---|---|
| Python | Yes | Ruff, Semgrep, Lizard, jscpd, Trivy, OSV-Scanner, Gitleaks |
| JavaScript / TypeScript | Yes | Biome, Semgrep, Lizard, jscpd, Trivy, OSV-Scanner, Gitleaks |
| Java, Go, C, C++, C#, Ruby, PHP, Rust, Kotlin | Not yet | Semgrep, Lizard, jscpd, Trivy, OSV-Scanner, Gitleaks (Ruff is Python-only, Biome is JS/TS-only) |

Dependency checks (F1) cover Python (`requirements.txt`, `pyproject.toml`),
JavaScript/TypeScript (`package.json`), Rust (`Cargo.toml` via crates.io),
Ruby (`Gemfile` via RubyGems) and PHP (`composer.json` via Packagist) —
outdated, deprecated and end-of-life checks against the public registries.
Java (`pom.xml`) and Go (`go.mod`) manifests are parsed and checked against
the deprecated list; their outdated checks have no registry client yet.

## External tools

All free, all run locally, no paid account needed.

| Tool | Version | What it adds |
|---|---|---|
| Semgrep CE | 1.187.0 | Security and correctness patterns, many languages |
| Trivy | 0.76.2 | Known vulnerabilities in dependencies |
| Gitleaks | 8.30.1 | Secrets leaked in code |
| Ruff | 0.17.6 | Python linting and safe auto-fixes |
| Biome | 2.6.9 | JavaScript/TypeScript linting and safe auto-fixes |
| Lizard | 1.26.1 | Complexity (cyclomatic complexity per function) |
| jscpd | 5.4.3 | Duplicated code across files |
| OSV-Scanner | 2.7.1 | Known vulnerabilities in dependencies |

Also in the environment: FastAPI 0.165.0 + uvicorn 0.55.0 (API server),
Tree-sitter 0.27.0 (JavaScript/TypeScript/Python grammars), pytest 9.2.0.
Streamlit 1.67.0 is still installed, but its dashboard (`codescope/app.py`)
is no longer the default. See `SETUP.md` for the install command for
each tool.

## Setup

Requirements: Python 3.12, Node.js 24, npm 10. No Docker needed.

```bash
git clone https://github.com/sohailiqbalme/CodeScope.git
cd CodeScope
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
source .venv/bin/activate
```

## Usage

All commands run from the repo root with the venv activated.

```bash
# Scan a project (GitHub URL or .zip file)
python -m codescope scan <github-url-or-zip> [--db PATH] [--work-dir PATH] \
    [--mode quick|standard|deep]

# Open the web app (API server + built frontend)
python -m codescope serve            # http://127.0.0.1:8000

# Apply one safe fix from a stored scan (finding numbers are 0-based;
# list them from the scan output or the dashboard)
python -m codescope apply --scan 1 --finding 9 --db /tmp/demo.db \
    --work-dir /tmp/demo-work/work

# Re-scan the working copy and compare with the earlier scan
# (incremental: only changed files are re-analysed; --full forces
# a complete re-analysis; --mode overrides the previous scan's mode)
python -m codescope rescan --scan 1 --db /tmp/demo.db \
    --work-dir /tmp/demo-work/work [--full] [--mode quick|standard|deep]

# Refresh the Trivy vulnerability DB (scans skip the update so scan
# time never includes a download) and the pinned Semgrep ruleset
python -m codescope trivy-db-update
python -m codescope update-semgrep-rules
```

A scan prints the file count, total findings, a breakdown by severity and
category, and the top 10 findings. Findings are stored in SQLite
(default `codescope.db`). Fixes are applied only to the working copy,
never to the original project — and only mechanical, safe fixes are
offered (Ruff `--fix`, Biome `--write`, patch/minor dependency bumps).
Everything else comes with a manual-fix suggestion.

Scans are cached in the same SQLite database: a file whose content
has not changed is not re-read or re-parsed — its symbol record and
per-file findings are reused — and a project with no changes at all
reuses the previous scan's findings wholesale. Cross-file rules and
the external tools always re-run on a changed project, so a re-scan
finds exactly what a fresh full scan would find. Any change to the
code, the configuration, the tool versions or the vulnerability
database invalidates the affected cache entries. The scan output
reports how many files were reused vs freshly analyzed, and the
performance report (`perf-scan-<id>.json`, next to the database)
carries the cache hit rate.

## Scan modes

Every scan runs in one of three modes (`--mode` on the CLI, a `mode`
field on the API, a selector on the web app's input screen). Standard
is the default.

| Mode | What it checks | What it skips |
|---|---|---|
| **Quick** | Own rules, Ruff, Biome | Semgrep, Gitleaks, Trivy, OSV, Lizard, jscpd, dependency checks |
| **Standard** | Everything: own rules, all eight tools, dependency checks | Nothing |
| **Deep** | Everything Standard checks | Nothing — but every tool re-validates from scratch, ignoring the cached tool results |

A Quick scan is fast, but it is **not a complete security audit** —
the scan output, the job status and the results screen all say so
plainly and list exactly what was not checked. Use Standard for the
full check. Use Deep when you need a fresh, uncached answer (for
example after updating the Trivy database or the Semgrep ruleset):
Deep bypasses the whole-scan cache, the per-file tool caches, the
OSV whole-result cache, the registry cache, and Ruff's persistent
cache directory. A Quick scan can never poison a Standard or Deep
result: the whole-scan cache is keyed by mode as well as by project
fingerprint, and a mode only reads the tool caches of the tools it
runs — verified by test (Quick-then-Standard on sample-deps yields
the full Standard set of 15 findings). A re-scan keeps the previous
scan's mode unless another one is named.

While a scan runs, its findings appear **as they arrive**: the web
app shows live counts by severity and the first findings so far on
the progress screen, and the API exposes them at
`GET /api/scans/{job_id}/findings` (see below). When the scan
finishes, the full results take over. The results screen also has a
**Performance** panel showing the scan mode and coverage, cache
stats (hit rate, files reused vs analyzed), peak memory, and the
longest pipeline stages.

## Web app and API

`python -m codescope serve` starts the API server (FastAPI + uvicorn)
on `http://127.0.0.1:8000` and serves the built web app there. If the
frontend has not been built yet, the front page says so instead:

```bash
cd frontend && npm install && npm run build
```

In the web app you pick a scan mode, then start a scan from a GitHub URL, a `.zip` upload, or
one of the bundled samples; watch its progress live (fetching, parsing,
own rules, dependencies, external tools) with findings appearing as
they arrive; read the findings with their severity, file, line and suggested fix; apply safe fixes one by one to
the working copy; and re-scan to prove a fix worked. A scan can be
cancelled while it runs — cancel stops it right away (any running
tool is killed, not left to finish) — and a scan that runs past the
20-minute cap is stopped by a watchdog that names the stage it died
in. A refresh re-attaches to the running scan instead of losing it.
At most two scans run at once. The results screen has a Performance
panel (mode and coverage, cache stats, peak memory, longest stages).
Its **Export** button downloads the result in one of four formats —
**PDF report** (printable, to hand in), **JSON** (the complete
machine-readable result), **CSV** (one row per finding, opens in
Excel), or **Markdown** (readable report for documents). When filters
are set on the results screen, the export holds only the findings
shown and says so in the file.

### 3D Live Analysis view

While a scan runs, the **Live 3D** tab shows the scan as a 3D scene
(Three.js): six stations — Project Discovery, Lexical Analysis,
Syntax & AST, Semantic & Symbol Table, Security & Code Quality, and
Results Normalization — with live status and file counters, and one
glowing particle per source file moving through the stations as its
stages complete. Particle colours: queued blue, discovered cyan,
processing yellow, completed green, failed red, finding-bearing
purple, **reused from cache teal** (a file the cache already knew),
partially revalidated amber. Past 400 files the particles cluster
by folder (click a cluster to list its files). Click a station or a
particle for its real details; orbit, zoom and pan with the mouse, or
use the camera presets (Full, Discovery, Compiler, Semantic,
Security, Results). An activity feed beside the scene shows the real
backend events as they arrive (filterable by Discovery, Compiler,
Security, Quality, Findings, Errors). A refresh mid-scan rebuilds
the whole scene from the saved events — no scan is ever started twice.

The other tabs are deep-inspection views over the same scan:
**Findings** (searchable/filterable, with the fix workflow:
Propose → Approve → Apply → Verify, each step needing a click, and a
verification rescan shown as a second pass in the Live 3D view),
**AST Explorer** (the real parsed tree for a Python or JS/TS file —
node types, line numbers, search; files that fail to parse show the
real syntax error and line), **Semantic Network** (the real symbol
graph — modules, functions, classes, variables, imports — with
undefined symbols, duplicates, wrong argument counts, circular
imports and unused code highlighted), and **Performance** (per-stage
timings, cache hit rate, mode coverage from the recorded scan).

The same API the web app uses is open under `/api`:

| Endpoint | What it does |
|---|---|
| `GET /api/health` | `{"status": "ok"}` |
| `GET /api/scans` | Past scans, newest first |
| `POST /api/scans` | Start a scan: JSON `{"source": "https://github.com/owner/repo"}` or a `.zip` upload in the `file` field; `POST /api/scans/sample` scans a bundled sample |
| `GET /api/scans/{job_id}` | Live status and progress of one scan (includes `mode` and `skipped_checks`) |
| `GET /api/scans/{job_id}/findings?limit=&offset=` | Findings so far — also while the scan is still running (`total_so_far`, `by_severity`, `complete`) |
| `GET /api/scans/{job_id}/results` | Full findings once the scan is done (includes `mode`, `skipped_checks`, `cache`, `performance`) |
| `GET /api/scans/{job_id}/export?format=json\|csv\|markdown\|pdf` | Download the finished scan's results as a file (`codescope-<project>-<scan-id>.<ext>`); the Results screen's filters can be passed as `severity`, `tool`, `rule`, `search` to export only the findings shown |
| `POST /api/scans/{job_id}/apply` | Apply one safe fix (`{"finding": N}`) |
| `POST /api/scans/{job_id}/rescan` | Re-scan the working copy and compare |
| `POST /api/scans/{job_id}/cancel` | Cancel a running scan |
| `GET /api/scans/{job_id}/events?after=&limit=` | 3D event stream (cursor polling by `last_event_id`; replay with `after=0`) |
| `GET /api/scans/{job_id}/state` | 3D refresh-recovery snapshot: weighted progress, file inventory, tools, counts |
| `GET /api/scans/{job_id}/files/{path}` | One file's details + processing history |
| `GET /api/scans/{job_id}/files/{path}/ast` | The file's real AST (Python `ast` / Tree-sitter) |
| `GET /api/scans/{job_id}/semantic[?file=]` | Semantic network: nodes, edges, flags (undefined / duplicates / wrong arg counts / circular imports / unused) |
| `GET /api/scans/{job_id}/findings/query?...` | Filtered findings (`severity`, `category`, `tool`, `language`, `file`, `q`); secret values redacted |
| `GET /api/scans/{job_id}/fixes` | Fix records for a job |
| `POST /api/scans/{job_id}/fixes/{i}/propose` | Propose a fix (Pending Approval + preview) |
| `POST /api/scans/{job_id}/fixes/{i}/approve` | Approve a proposed safe fix |
| `POST /api/scans/{job_id}/fixes/{i}/apply` | Apply an approved fix to the working copy only |
| `POST /api/scans/{job_id}/fixes/{i}/verify` | Verification rescan as a second pass (202; Resolved / Unresolved / Failed) |

Every error answers `{"error", "detail", "what_to_do"}` in plain words.
Scans and scan jobs are stored in SQLite under `.codescope-server/`
(separate from the CLI's `codescope.db`); after a server restart an
old job id still answers — a job that was running when the server
died comes back as failed with a clear `server_restarted` error
instead of stuck "running" forever.

## Sample projects

Three small projects with planted errors are bundled under `samples/`,
for trying CodeScope without any real project:

- `samples/sample-python/` — 9 planted rule errors (R1, R2, R4, R5, R6,
  R7, R8, B5, B6), a complex function, and a Ruff-fixable unused import.
  `clean.py` is clean.
- `samples/sample-js/` — planted R1, R3, R9 (`moment`), R10 (`/v1/`),
  a duplicated code block, and Biome-fixable unused variable/import.
  `clean.js` is clean.
- `samples/sample-deps/` — bad dependencies (`nose`, `pycrypto`,
  `requests` 2.18.0, `moment`, `lodash` 3.10.0), all imported and used
  in the code. `clean.py` is clean.

Measured results on the samples (real CLI runs, zipped first, Standard
mode — the default; Quick gives fewer findings, e.g. sample-python 12
and sample-deps 3, because it skips the security and dependency checks):

| Sample | Files | Findings | Critical | High | Medium | Low |
|---|---:|---:|---:|---:|---:|---:|
| sample-python | 7 | 13 | 0 | 7 | 4 | 2 |
| sample-js | 4 | 8 | 0 | 2 | 5 | 1 |
| sample-deps | 5 | 15 | 1 | 8 | 5 | 1 |

Every planted error is found; every `clean` file is clean. Applying the
Ruff fix for the unused import in sample-python and re-scanning reports
**1 resolved / 12 remaining**, as expected.

CodeScope has also been run on 17 real open-source projects (5 Python/JS
projects, then 12 projects in 12 languages) to check it against real
code. See `CHANGELOG.md` for the measured results.

## Adding a custom rule

Own rules live in `codescope/rules.py`. Each rule is one small function
returning `list[Finding]`, registered with one line in `run_all()`. Add a
test in `tests/test_rules.py` the same way the existing rules are tested:
build a tiny project in `tmp_path`, assert the finding fires on the bad
file, and assert the clean file has none.

## Benchmarks (speed programme, Phase 16)

Every headline number is measured, not estimated, on this VM
(1.5 shared CPUs, 6 GB RAM; cold scans are network-bound — see below).
Full method, fixtures and per-scenario JSONs:
`~/workspace/repro/BENCH-INDEX.md`; the plain-words report is
`codescope-speed-optimisation-report-2026-12-02.md` in the goal files.

| Dataset | Run | Wall | Peak RSS | Findings |
|---|---|---|---|---:|
| 1,013 files | cold Standard | 156.7 s | 338 MiB | 16,404 |
| 1,013 files | warm Standard | 1.3 s | 29 MiB | 16,404 |
| 5,053 files | cold Standard | 173.3 s | 1,225 MiB | 68,152 |
| 5,053 files | 1-file change | 38.5 s | 847 MiB | 68,152 |
| 10,101 files | cold Standard | 286.7 s | 2,861 MiB | 129,542 |
| 10,101 files | warm Standard | 21.2 s | 45 MiB | 129,542 |
| 10,101 files | 1-file change | 140.3 s | 2,499 MiB | 129,542 |

The ground-truth rule: an incremental scan must return exactly the
findings a clean full scan of the same project returns (same finding
keys, SHA-256 compared). It holds exactly whenever the two scans see
the same registry data — proved back-to-back with 0 differing findings.
Two runs minutes apart can differ by 2–3 findings because a PyPI/npm
lookup times out in one and succeeds in the other; the scan warns
about it ("registry checks incomplete for N of 105 dependencies").
A tool-version change or a ruleset edit forces full re-analysis
(zero cache reuse). An offline scan of a fresh project is bounded by
the 180 s registry budget and ends with the incomplete-checks warning;
a repeat scan of an unchanged project reuses the cached results in
under a second. One caution from the benchmark work: run the scanner
with the venv activated. Rule B4 (missing import) resolves imports
against the scanner's own environment, so running with the system
python — which has no third-party packages — flags every import of a
venv-only package as missing (+2,117 findings on 10,101 files in one
run; all other tools and rules were identical). A cold scan takes ~115–175 s at every size up to
5,000 files because ~100–160 s of it is waiting on the 105 live PyPI/npm
lookups — cold numbers only compare on the same machine and network.

## Tests

```bash
.venv/bin/python -m pytest tests/ -q
# 789 passed, 0 failed (16 of them are the export tests)
```

## Limits

- **Static analysis only.** CodeScope reads code; it never runs it, so it
  cannot catch runtime-only bugs.
- **Deployed source only, not minified builds.** Minified/bundled output
  (e.g. `dist/`) is excluded.
- **Safe fixes only.** Only mechanical fixes are applied; everything else
  is a suggestion for the developer to decide.
- **Dead code vs public API.** A function that is part of a library's
  public surface but never called inside the project itself still reads
  as dead code (R5, Low severity) — the finding text says to check
  before removing it.
- **Own rules cover Python and JavaScript/TypeScript only.** Other
  languages get the external tools until their adapters are built.
- **Network needed for registry, end-of-life, and vulnerability
  lookups.** If the network fails, those checks fail open (no finding,
  warning logged). Semgrep needs internet on its first run to fetch its
  ruleset; it is cached after that.
- **"Files scanned" is three numbers.** A scan reports the source files
  scanned (the files the own rules analysed, vendored files excluded),
  the files in the project (everything except caches, venvs and `.git` —
  the files the external tools can report on), and the files with
  findings. External tools scan the whole working copy, so their
  findings can point at files outside the source count (workflow files,
  lockfiles).
- **Vendored files are excluded.** Third-party code bundled in the
  project (a `vendor/` tree, a copied library, a generated file) is not
  scanned as the project's own code. Dependency manifests and lockfiles
  are always checked — their vulnerability findings are the project's
  own.

## License

CodeScope is open source under the [MIT License](LICENSE). The external
tools it runs are separate programs under their own licenses; see
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). Public repository:
https://github.com/sohailiqbalme/CodeScope

## History

Past changes, measured test results, and fixes are recorded in
[`CHANGELOG.md`](CHANGELOG.md).
