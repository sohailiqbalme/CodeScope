# CodeScope — Setup (Wave 1)

Verified on this Linux VM on 2026-12-01. Python 3.12.3, Node v24.22.1,
npm 10.9.4. **No Docker on this machine** (`docker: command not found`) and
**no Go toolchain** (`go: command not found`) — both confirmed by running the
commands, not assumed. All 8 core tools are installed and verified working.

**Tools vanish on VM replacement.** Trivy, Gitleaks, OSV-Scanner live in
`/usr/local/bin/`, Biome and jscpd are npm globals, and Semgrep/Ruff/Lizard
live in the repo venv — the system ones disappear when the VM is replaced
(it happened 2026-12-02 during the Phase 16 benchmarks: a huge cold scan
suddenly reported 5 tools "not installed" and 17,000 fewer findings).
Reinstall with the pinned script (it verifies every version at the end):

```bash
~/workspace/repro/install-tools.sh
# expected: trivy 0.76.2, gitleaks 8.30.1, biome 2.6.9, jscpd 5.4.3,
# osv-scanner 2.7.1 (plus semgrep 1.187.0 / ruff 0.17.6 / lizard 1.26.1
# from the venv — check with .venv/bin/ruff --version)
```

A scan that reports a tool "not installed" in its warnings is not a
complete scan — fix the install before trusting its totals.

## Activate the venv

```bash
source ~/workspace/codescope/.venv/bin/activate
# or use the venv binaries directly, e.g.:
~/workspace/codescope/.venv/bin/ruff --version
```

Re-create from scratch: `python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt`
(92 pinned packages, see `requirements.txt` — full `pip freeze` output).

## Tool table — every tool verified on a real sample

Sample dir used: `/tmp/codescope-setup-check/` — `sample.py` (10 lines, unused
imports `os`/`sys`, unused variable), `sample.js` (10 lines, unused `fs` /
`unused`), `requirements.txt` (`requests==2.31.0`), a fake private key
(`secret3.pem`), and a duplicated 44-line file pair (`dup/big1.py`,
`dup/big2.py`).

| Tool | Version | Install method | Verified command (run from the sample dir) | One-line real output |
|---|---|---|---|---|
| Semgrep CE | 1.187.0 | pip into venv (`pip install semgrep`) | `.venv/bin/semgrep scan --config auto --json .` | `Ran 445 rules on 25 files: 1 finding` — private key in `secret3.pem:1` (`generic.secrets.security.detected-private-key`) |
| Trivy | 0.76.2 | official install script (`curl …/trivy/main/contrib/install.sh \| sh -s -- -b /usr/local/bin v0.76.2`) | `trivy fs --format json -o trivy.json --scanners vuln,misconfig,secret,license .` | `requirements.txt: 3 vulns` (requests 2.31.0); secrets found in `secret2.py` and `secret3.pem` |
| Gitleaks | 8.30.1 | direct binary download from GitHub releases (`gitleaks_8.30.1_linux_x64.tar.gz` → `/usr/local/bin/gitleaks`) | `gitleaks dir --redact --report-format json --report-path gitleaks.json .` | `leaks found: 1` — rule `private-key`, `secret3.pem:1`; clean dir writes `[]` |
| Ruff | 0.17.6 | pip into venv (`pip install ruff`) | `.venv/bin/ruff check --output-format json sample.py` | 4 findings: `F401` ×2 (unused `os`, `sys`), `F841` (unused `unused_var`), `I001` (unsorted imports) |
| Biome | 2.6.9 | npm global (`npm install -g @biomejs/biome`) | `biome check --reporter=json sample.js` | JSON with 5 diagnostics: 2× `noUnusedVariables` (warning), `useNodejsImportProtocol` + `useTemplate` (info), 1 format error |
| Lizard | 1.26.1 | pip into venv (`pip install lizard`) | `.venv/bin/lizard sample.py --csv` | `4,1,16,1,4,"greet@4-7@sample.py",...` — function `greet`, CCN 1, NLOC 4 |
| jscpd | 5.4.3 | npm global (`npm install -g jscpd`) | `jscpd dup --reporters json --output jscpd-out` | `lines: 44 sources: 2 dups: 1 pct: 50.0` on the duplicated file pair |
| OSV-Scanner | 2.7.1 | direct binary download (`osv-scanner_linux_amd64` → `/usr/local/bin/osv-scanner`) | `osv-scanner scan -r . --format json --output-file osv.json` | Found `requests 2.31.0` (PyPI) with `PYSEC-2026-1872` / `GHSA-9hjg-9r4m-mvj7` (CVE-2024-47081) |

Python deps in the venv (from `pip freeze`): streamlit 1.67.0,
tree-sitter 0.27.0, tree-sitter-javascript 0.25.0, tree-sitter-typescript
0.23.2, tree-sitter-python 0.25.0, requests 2.34.2, pytest 9.2.0.
Tree-sitter verified: parsing `def f(x): return x + 1` returns a `module`
root with 1 named child.

## RESOLVED — correct JSON flags (tools-integration worker: use these)

### Biome — `--format=json` and `--formatter=json` are BOTH WRONG
- `biome check --format=json sample.js` → `Error: --format is not expected in this context`
- `biome check --formatter=json sample.js` → `Error: --formatter is not expected in this context`
- **Correct (Biome 2.6.9): `biome check --reporter=json <dir>`**
  (also `--reporter=json-pretty`). Verified: emits one JSON object with
  `summary` + `diagnostics[]` on stdout; exit code 1 when findings exist
  (normal — findings, not a crash). Note: stderr warns the `json` /
  `json-pretty` reporters are experimental in 2.6.9.
  Diagnostics carry `severity`, `message`, `category` (e.g.
  `lint/correctness/noUnusedVariables`), `location.path`,
  `location.start.{line,column}`. Apply command stays
  `biome check --write <file>`.

### Gitleaks — `--no-git` does NOT exist in v8.30.1
- `gitleaks dir --no-git …` → `Error: unknown flag: --no-git` (exit 126)
- **Correct (Gitleaks 8.30.1): `gitleaks dir --redact --report-format json --report-path out.json <dir>`**
  — plain `gitleaks dir` already scans a directory as plain files, no git
  needed, so no `--no-git` flag is required. The `--no-git` flag from the
  research report was from an older version and is gone.
  For a GitHub URL use `gitleaks git <url> --redact …` (not tested here).
  Always pass `--redact`. Clean scan writes `[]` to the report file and
  prints `no leaks found`, exit 0. With leaks, exit code is 1 by default
  (`--exit-code` can change it).

## Notes / gotchas for the tools + normalizer workers

- **Semgrep `--config auto`** needs internet on first run (downloads the
  registry ruleset); after that it is cached. It also scanned the
  `.ruff_cache/` dir in the sample folder — run scans in a clean work dir
  or exclude caches (`node_modules`, `.git`, `venv`, `__pycache__`,
  `.ruff_cache`).
- **Trivy first run** downloads its vulnerability DB (~tens of MB, took
  ~30 s here). It found the fake `ghp_…` token in `secret2.py` as a secret.
- **Gitleaks did NOT flag** the docs-example AWS key
  (`wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`) — that string is allowlisted
  as a known example. It also did not flag the random-looking fake
  `ghp_…` token, but did flag the `-----BEGIN RSA PRIVATE KEY-----` block.
  Real secrets are still the test to use, never these fakes.
- **jscpd 5.4.3 is the Rust v5 rewrite** (not the old Node version).
  Files below the default `--min-tokens 50` are silently skipped — my
  10-line samples produced `Warning: jscpd analyzed no files` with an
  empty report. With a 44-line duplicated pair it worked (1 duplicate,
  50%). If small files must be counted, pass a lower `--min-tokens`.
  It also accepts `-f python` but that alone does not fix the threshold.
- **Lizard has NO JSON output.** Use `--csv` (verified above) or `--xml`
  / `-o out.xml`. The normalizer must parse CSV or XML.
- **OSV-Scanner:** `--output` is deprecated in 2.7.1 — use
  `--output-file` instead (both still work; `--output` prints a warning).
  It prints `Starting filesystem walk for root: /` when scanning `.` —
  cosmetic only. Needs internet (OSV.dev) per scan unless `--offline`
  with a downloaded DB.
- **Ruff exit code is 1 when findings exist** (normal). Ruff `--fix`
  offers safe fixes (`F401`, `I001`); `F841` is marked `unsafe`.
- **Semgrep / Ruff / Lizard live in the venv** (`.venv/bin/`), NOT on the
  system PATH — `which semgrep` returns nothing outside the venv.
  Trivy, Gitleaks, OSV-Scanner are in `/usr/local/bin/`; Biome and jscpd
  are in `/usr/bin/` (npm global).
- **Nothing failed.** No tool needed a substitute. No Docker, no Go
  needed — all installs were pip / npm / direct binary.
- Cppcheck template flag (from the research report) was NOT checked:
  Cppcheck is a language adapter, not part of the 7-tool core stack.

## Integration fixes — verified 2026-12-01 (tools / normalizer / scanner)

The Wave 1 table above was already right for Biome and Gitleaks; the
Wave 3 code did not follow it, and three more real shapes were wrong.
All of these were re-verified by running the tools on real fixtures:

- **Biome:** the verified command `biome check --reporter=json` was
  already recorded above and is unchanged. What was wrong was the
  *parser*: real diagnostics carry `message` (not `description`),
  `category` as the full rule path, `location.path` as a plain string
  and `location.start.{line,column}` — the old parser read
  `location.line` / `span`, so every Biome finding came out line 0
  with the rule id as its message. Fixed in `normalizer.py`.
- **Gitleaks:** `--no-git` is gone (exit 126) — removed outright, no
  fallback attempt. And Gitleaks prints **no JSON on stdout** with or
  without leaks, so the runner must pass `--report-path` to a temp
  file outside the scanned dir and read it back.
- **jscpd 5.4.3:** the JSON report lands in `<output>/jscpd-report.json`,
  not `.jscpd/`; the runner now passes `--output` to a temp dir and
  `--min-tokens 20` (default 50 silently skips small files: a 6-line
  duplicated pair scores 0 dups at 50, 1 dup at 20).
- **Lizard:** `--csv` has **no header row** — the old `DictReader`
  parser returned 0 findings. The parser now reads columns
  positionally (NLOC, CCN, …, location `func@start-end@file`).
- **Tool discovery:** semgrep/ruff/lizard live in `.venv/bin`, not on
  the system PATH, so scans run without the venv activated reported
  them "not installed". The runner now falls back to `<repo>/.venv/bin`.
- **Ruff** runs with `--no-cache` so it does not write a `.ruff_cache/`
  directory into the scanned working copy mid-scan.
- **Semgrep/Ruff/Trivy** exclude `.ruff_cache`, `.venv`,
  `node_modules`, `.git`, `__pycache__` (verified: an identical fake
  key in `.ruff_cache/` is not reported, the top-level copy is).
- **Tree-sitter JS:** `tree_sitter_javascript` 0.25.0 exposes
  `language()`, not `language_javascript()` — every JS file was
  silently falling back to the regex scan, which also misread
  `console.log(...)` as a bare `log(...)` call (false R1). Both fixed.

## Versions recorded in code

`codescope/config.py` `TOOL_VERSIONS` filled with the exact strings above.

## Startup, tests, configuration (speed programme)

Exact commands, from the repo root:

```bash
# Full test suite (263 tests + 7 Phase 16 regression tests = 270)
.venv/bin/python -m pytest tests/ -q

# Web app (API + built frontend) on http://127.0.0.1:8000
python -m codescope serve
# Build the frontend first if it has never been built:
cd frontend && npm install && npm run build

# Scan from the CLI (Standard mode is the default)
python -m codescope scan <github-url-or-zip> [--db PATH] [--work-dir PATH] \
    [--mode quick|standard|deep]
python -m codescope rescan --scan 1 --db /tmp/demo.db --work-dir /tmp/demo-work/work
```

Configuration is environment variables (all optional, all with defaults):

| Variable | Default | What it does |
|---|---|---|
| `CODESCOPE_OSV_OFFLINE` | off (`0`) | `1` passes `--offline-vulnerabilities` to OSV-Scanner (falls back to online with a warning when no local OSV DB exists) |
| `CODESCOPE_TOOL_TIMEOUT` | `300` s | Per-tool timeout: a tool running longer is killed and reported as a warning, never a hang |
| `CODESCOPE_SQLITE_BUSY_TIMEOUT_MS` | `30000` | How long a connection waits on a locked SQLite DB (two scan tracks write concurrently) |
| `CODESCOPE_DATA_DIR` | `.codescope-server/` | Where the API server keeps scan jobs (separate from the CLI's `codescope.db`) |

Database schema: the scan SQLite DB migrates itself in place
(`codescope/store.py`, `STORE_SCHEMA_VERSION = "3"`, `cache_schema_version = "1"`).
v1: scans + findings tables. v2 (Phase 10): jobs table, tool caches,
`scans.error`, findings indexes, WAL + `synchronous=NORMAL` pragmas.
v3 (Phase 12): `scans.mode` / `scans.skipped_checks_json`,
`project_cache` keyed by mode, `jobs.mode`. Old databases upgrade
without losing scan history; the migration functions check actual
columns/tables, so they are safe to run on any database.

## Benchmark methodology (Phase 16)

Fixtures are generated, never copied code: `~/workspace/repro/gen_synth.py`
(Python, seed 42) and `gen_multilang.py` (Python + JS + TS + Go).
Driver: `~/workspace/repro/bench-v6.py` — one scan per fresh worker
subprocess (true peak RSS), Standard mode unless noted; ground truth is
a clean full scan (`use_cache=False`, fresh DB) of the same mutated
copy; parity is the SHA-256 of the sorted finding-key list
`[tool, rule_id, file, line, sha256(message)]`. Results live under
`~/workspace/repro/perf/v6/<fixture>/results.json`; the evidence index
is `~/workspace/repro/BENCH-INDEX.md`.

Two things every benchmark reader must know:

- **Cold scans are network-bound.** On this VM a cold scan takes
  ~100–120 s at every size from 113 to 5,053 files because ~100 s of
  it is waiting on the 105 live PyPI/npm lookups (CPU time 3–9 s).
  Compare cold numbers only on the same machine and network.
- **Live-registry drift moves the totals by a few findings.** A PyPI/npm
  lookup that times out in one run and succeeds in the next changes the
  F1 findings, so two full scans of the same project can differ by 2–3
  findings. The scan says so in its warnings ("registry checks
  incomplete for N of 105 dependencies"). The ground-truth invariant
  holds exactly whenever the two scans see the same registry data
  (proved by `~/workspace/repro/parity-probe.py`: 0 differing findings
  back-to-back). Never compare totals across days without noting the
  registry state.

## Troubleshooting

- **"More than 20 minutes and nothing" (the original complaint).**
  Fixed in the speed programme: the R3 quadratic rule and the R4
  recursion are gone, the scan streams findings as they arrive
  (`GET /api/scans/{job_id}/findings`), a 20-minute watchdog stops a
  stuck scan and names the stage, and cancel kills running tools.
  If a scan still looks stuck, check the job status — it shows the
  current stage — and the `perf-scan-<id>.json` next to the database
  for per-stage timings.
- **A scan reports a tool "not installed".** See the VM-replacement
  note at the top: run `~/workspace/repro/install-tools.sh`.
- **Warm scan is slow / cache never hits.** The cache key includes the
  content hash plus config and tool-version fingerprints: any code,
  config, tool or vulnerability-DB change is a miss by design. Check
  the scan output's "files reused / freshly analyzed" line.
- **"database is locked".** Two scan tracks write the same DB; the
  busy timeout is 30 s. If it still fails, no other process should
  hold the DB open (a stale server, a second scan on the same DB).
- **Registry warnings ("incomplete for N of 105").** The network or
  the registry was slow; the scan completed without those checks
  instead of failing. Re-run later for the full dependency verdict.
- **Offline scan of a fresh project takes ~3.5 minutes.** The failing
  registry lookups are bounded by the 180 s stage budget, then the
  scan finishes with the incomplete-checks warning. A repeat scan of
  an unchanged project reuses the cached results in under a second.
