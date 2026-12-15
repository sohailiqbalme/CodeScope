# CodeScope | Local audit and test evidence

Source revision 0b83af526805467c7b555c062ce2cd26f027bc54 · Windows x64 · 15 December 2026

Verified backup of the full checkout, including Git metadata. It contains 146 files and 34 directories. All 117 tracked files match the original Git revision.

## 1 · Project inventory

CodeScope is a static project analyzer. It borrows the front end of a compiler to explain defects across files. The final products are findings, a symbol graph, timing data and reports. Input programs stay unexecuted.

Python implements orchestration, analysis and tests. TypeScript and TSX implement the web client. JavaScript appears in sample projects and the production bundle. SQL appears in SQLite statements and a sample schema. HTML, CSS and SVG/XML describe the interface. JSON and JSON with comments configure tools and fixtures. Markdown documents the project. The new Windows launcher uses batch. Shell snippets are examples. Native C runs inside installed parser wheels. Languages supported only through scanners or manifest readers are distinct from implementation languages.

The original checkout contained 117 tracked files. The local tree has 124 project files after additions and one generated bundle replacement. Git metadata, downloaded environments, dependency caches and runtime databases are outside this source inventory. frontend/dist/assets/index-CpLfgIWj.js was the original Vite bundle. It is preserved in the backup and superseded by index-BWSfgJrn.js.

| Directory | Role |
| --- | --- |
| . | Project documentation, environment pins and local launchers. |
| codescope | Python package for analysis, diagnostics, persistence, both dashboards and CLI entry points. |
| frontend | npm scripts, TypeScript projects and Vite entry. |
| frontend/dist | Production output served by FastAPI. |
| frontend/dist/assets | Content-addressed JavaScript and CSS bundles. |
| frontend/public | Static icon copied into the production build. |
| frontend/src | Typed API client, React entry, state and CSS. |
| frontend/src/components | Input, progress, inspection, results and review screens. |
| frontend/src/components/three | Three.js scene and interaction code. |
| samples | Three source fixtures with intentional problems and clean controls. |
| samples/sample-js | JS multi-file rules, Biome and duplicate-code fixture. |
| samples/sample-python | Python semantic rules, SQL, configuration and Ruff fixture. |
| samples/sample-deps | Manifest usage, deprecation and advisory fixture. |
| tests | pytest fixtures, regression suites, process integration and API checks. |

| Project file | Purpose and connections |
| --- | --- |
| `.gitignore` | Keeps local environments, scan databases, working copies and caches out of version control. |
| `CHANGELOG.md` | Records earlier implementation decisions and measurements. Historical datasets are not bundled with this checkout. |
| `DESIGN.md` | Specifies rule numbers, module contracts, event flow, persistence, caching and the API used by the web client. |
| `README.md` | Describes the product, rule catalog, setup, examples, API and historical measurements. Compare the claims with the results below. |
| `SETUP.md` | Records the original Linux toolchain, flags, troubleshooting and benchmark procedure. Use the Windows setup in this guide here. |
| `audit_results.md` | Records the tested setup, command output, feature verdicts, failures and the independent comments-only comparison. |
| `codescope/__init__.py` | Marks the Python package so the CLI, API and tests can import the same analysis modules. |
| `codescope/__main__.py` | Passes python -m codescope arguments to cli.main and returns its process exit status. |
| `codescope/app.py` | Legacy Streamlit dashboard. Project input and review actions call scanner, store and fixer to display scan history and comparisons. |
| `codescope/cache.py` | Hashes source, options and tool versions. Supplies scanner and future with reusable SQLite records and invalidates stale results. |
| `codescope/cli.py` | Turns command-line options into scanner, fixer, server and maintenance calls. Prints summaries and returns a process status. |
| `codescope/config.py` | Defines file types, limits, tools and rule lists used by input, tools, cache and rules. Environment overrides are read at import time. |
| `codescope/events.py` | Converts worker notifications into ordered events and per-file state in store. Server clients can replay them by sequence number. |
| `codescope/exporter.py` | Converts server result dictionaries and selected findings to downloadable JSON, CSV, Markdown or PDF bytes. |
| `codescope/fixer.py` | Uses a selected finding and working directory to preview or apply a mechanical edit. The CLI and server initiate these changes. |
| `codescope/future.py` | Matches manifest dependencies with source usage and registry metadata. Produces F1 findings and coverage warnings for scanner. |
| `codescope/input.py` | Prepares Git or ZIP input and classifies project paths. Scanner consumes the inventory after exclusions and vendored-file checks. |
| `codescope/models.py` | Defines the Finding record shared by rules, normalizer, store and exporter. Resolves repeated reports by key and tool priority. |
| `codescope/modes.py` | Translates Quick, Standard or Deep into enabled tools, dependency checks and cache policy for scanner, server and cli. |
| `codescope/normalizer.py` | Maps each external report to Finding records. Uses source context to select locations, relevance and severity before storage. |
| `codescope/parser.py` | Turns Python source into tokens or an AST and JS/TS source into native Tree-sitter trees. Scan context and the explorer consume trees and diagnostics. |
| `codescope/profiler.py` | Converts stage durations, bytes, counters and process memory into the performance report returned and saved by scanner. |
| `codescope/progress.py` | Combines stage states, tool progress and file counts into the weighted progress snapshot returned by server. |
| `codescope/rules.py` | Checks syntax trees and project symbols for local B rules and cross-file R rules. Sends Finding records to scanner. |
| `codescope/scan_context.py` | Reads, hashes and parses each requested file once. Shares text, trees and errors with symbol_table and rules until clear releases them. |
| `codescope/scanner.py` | Coordinates project input, cache hits, parsing, symbols, rules, dependencies and tool workers. Persists results in store for CLI and API callers. |
| `codescope/server.py` | Exposes scanner, store, fixer and exporter over FastAPI. Accepts jobs and returns JSON, downloads and the built frontend. |
| `codescope/store.py` | Persists jobs, results, caches, events and fix records in SQLite. Scanner and server use these rows for streaming and restart recovery. |
| `codescope/symbol_table.py` | Visits Python ASTs and JS/TS trees to index bindings, calls, imports and data references. Rules and the semantic view consume the index. |
| `codescope/tools.py` | Runs enabled external programs on a working copy. Returns captured reports, elapsed time and skip reasons for scanner and normalizer. |
| `codescope/vendored.py` | Classifies paths and file headers for input discovery so generated and third-party sources stay out of project-owned rules. |
| `demo.bat` | Runs the local demo with the project interpreter and tool paths, returning its exit status to Windows. |
| `demo.md` | Gives the presentation sequence, expected output, two slide outlines and viva answers. |
| `demo.py` | Demonstrates parsing, rule checks, ZIP scans, fix verification and exports on disposable copies of the bundled samples. |
| `frontend/.gitignore` | Excludes development dependencies and logs while keeping the production dist output tracked. |
| `frontend/.oxlintrc.json` | Sets lint rules for the frontend npm lint script. |
| `frontend/FRONTEND.md` | Explains browser development, builds and the older screen layout. LiveScanScreen now handles progress. |
| `frontend/dist/assets/index-BWSfgJrn.js` | Vite production bundle of the TypeScript and React source, including the Three.js scene. Loaded by dist/index.html. |
| `frontend/dist/assets/index-CWo0_ySX.css` | Production stylesheet built from src/index.css and referenced by dist/index.html. |
| `frontend/dist/favicon.svg` | Generated icon copied from public/favicon.svg. |
| `frontend/dist/index.html` | Production entry served by server.py. Loads the hashed JS and CSS assets. |
| `frontend/index.html` | Provides the browser document and React mount point for src/main.tsx. Vite rewrites its entry reference at build time. |
| `frontend/package-lock.json` | Locks npm dependency versions and integrity hashes for repeatable frontend builds. |
| `frontend/package.json` | Defines React, Three.js, TypeScript, Vite and the build, development, preview and lint scripts. |
| `frontend/public/favicon.svg` | Provides the browser tab icon copied into dist by Vite. |
| `frontend/src/App.tsx` | Connects the scan form to api.ts, remembers the active job and switches the React view as status and user choices change. |
| `frontend/src/api.ts` | Maps browser requests, ZIP uploads and server JSON to typed job, finding and error objects used by App and the inspection views. |
| `frontend/src/components/AstExplorer.tsx` | Requests a selected file tree from api.ts. Shows matching nodes, source lines and parse errors for the current scan. |
| `frontend/src/components/ErrorPanel.tsx` | Renders an actionable error and optional retry or reset callbacks supplied by App and the result views. |
| `frontend/src/components/FindingsView.tsx` | Queries filtered rows through api.ts and turns explicit review actions into proposal, approval, apply and verification requests. |
| `frontend/src/components/InputScreen.tsx` | Validates repository URLs and ZIP selections. Sends the chosen source, sample and mode back to App through callbacks. |
| `frontend/src/components/LiveScanScreen.tsx` | Maps live.ts state to the Three.js scene, stage details, file history and filterable event feed. Reports navigation choices to App. |
| `frontend/src/components/PerformanceDashboard.tsx` | Renders mode coverage, timing, cache and memory data from the selected scan for App and ResultsScreen. |
| `frontend/src/components/ResultsScreen.tsx` | Turns completed scan data into counts, filters and downloads. Calls api.ts for working-copy fixes and rescans. |
| `frontend/src/components/SemanticNetwork.tsx` | Requests symbol nodes and edges from the API and projects selected graph relationships and flags into the inspection view. |
| `frontend/src/components/three/LiveScene.tsx` | Maps file states and station progress from LiveScanScreen to Three.js objects. Selection callbacks return file or station keys. |
| `frontend/src/index.css` | Styles App and the scan, review and inspection views. Theme variables control contrast and responsive rules adapt the layout. |
| `frontend/src/live.ts` | Combines server snapshots and cursor-based event pages into the file and stage state consumed by LiveScanScreen. |
| `frontend/src/main.tsx` | Mounts App into the root element in index.html and loads the shared stylesheet. |
| `frontend/tsconfig.app.json` | Sets type checking and JSX compilation options for src. |
| `frontend/tsconfig.json` | Links the app and Node TypeScript projects for the composite build. |
| `frontend/tsconfig.node.json` | Type-checks vite.config.ts and its Node environment. |
| `frontend/vite.config.ts` | Builds React sources into dist for server.py and proxies development API traffic to the local FastAPI process. |
| `project_explained.html` | Contains this offline guide, the pipeline, evidence, limits and searchable file index. |
| `requirements-semgrep.txt` | Pins the external Semgrep CLI separately. tools.py can resolve it in the nested environment. |
| `requirements.txt` | Installs backend, test and dashboard dependencies. Semgrep uses its own environment to avoid an OpenTelemetry version conflict. |
| `samples/sample-deps/README.md` | Documents planted findings and clean control files in sample-deps for test_samples.py and demonstrations. |
| `samples/sample-deps/app.py` | Uses nose and Crypto from requirements.txt to exercise usage-aware deprecation checks. Analyze this fixture as text only. |
| `samples/sample-deps/clean.py` | Provides format_greeting to app.py as a clean control for dependency scans. |
| `samples/sample-deps/main.js` | Uses moment and lodash from package.json so dependency checks see real call sites. |
| `samples/sample-deps/package.json` | Declares the old JavaScript dependencies used by main.js. Scan the manifest without installing it. |
| `samples/sample-deps/requirements.txt` | Supplies intentionally old Python versions for the dependency fixture. Do not install these packages. |
| `samples/sample-js/README.md` | Documents planted findings and clean control files in sample-js for test_samples.py and demonstrations. |
| `samples/sample-js/app.js` | Calls helpers from the JS fixture and includes deliberate R1 and R10 cases. Its totalA block mirrors utils.js for jscpd. |
| `samples/sample-js/clean.js` | Provides add and greet as a clean control called from app.js. |
| `samples/sample-js/dates.js` | Uses moment and imports both formatDate definitions. Connects the R3 and R9 cases. |
| `samples/sample-js/utils.js` | Provides double, totalB and a second formatDate definition for duplication and name-collision checks. |
| `samples/sample-python/README.md` | Documents planted findings and clean control files in sample-python for test_samples.py and demonstrations. |
| `samples/sample-python/clean.py` | Defines add and shout for main.py. A clean control for symbol resolution. |
| `samples/sample-python/config.json` | Supplies the real configuration keys checked against main.py by R7. |
| `samples/sample-python/db.py` | Models data access for main.py. Its SQL strings reference users and payments so R8 can compare them with schema.sql. |
| `samples/sample-python/helpers.py` | Defines greet_user, use_db and an unused helper. Its db import closes a cycle tested by R4. |
| `samples/sample-python/main.py` | Supplies deliberate call, config and control-flow errors for rules, plus an unused import for the Ruff fix demonstration. |
| `samples/sample-python/schema.sql` | Declares users for the R8 schema comparison with db.py. The missing payments table is intentional. |
| `samples/sample-python/utils.py` | Maps scores to grades through many branches. Lizard measures the decision count of classify_score. |
| `tests/conftest.py` | Pytest config for CodeScope Wave 5 tests. |
| `tests/test_3d_backend.py` | 3D backend tests (2026-12-02): event system, weighted progress, SQLite v4 migration, refresh-recovery snapshot, cancel, Gitleaks redaction, AST / semantic endpoints, and the fix workflow. |
| `tests/test_benchmarks.py` | Phase 16 benchmarks + accuracy regression tests (2026-12-02). |
| `tests/test_cache.py` | Cache + incremental rescan tests (speed programme, Phases 4/11/8, 2026-12-02). |
| `tests/test_compiler_boundaries.py` | Tests Python precedence, JS/TS native byte offsets, error recovery, rule limits, non-execution and subprocess output. |
| `tests/test_dedup.py` | Dedup: the same finding reported by two tools merges into one. |
| `tests/test_export.py` | Export tests: GET /api/scans/{job_id}/export (JSON / CSV / Markdown / PDF). |
| `tests/test_future.py` | Future-error: a deprecated package is flagged High only when used. |
| `tests/test_input_safety.py` | Input safety: zip-slip is rejected, excluded dirs are skipped. |
| `tests/test_medium_low_future.py` | F1 regression tests: Medium/Low audit round 2, stream B. |
| `tests/test_medium_low_own_rules.py` | Regression tests for the 2026-12-12 medium/low audit (own rules). |
| `tests/test_medium_low_tools.py` | Regression tests for the Medium/Low audit round 2, stream A (external tools: jscpd, Lizard, Biome, Semgrep, dedup, path/label truthfulness). |
| `tests/test_normalizer.py` | Normalizer: bad JSON never raises and returns []; valid input parses. |
| `tests/test_own_rule_false_positives.py` | Regression tests for the 2026-12-12 false-positive audit (own rules). |
| `tests/test_profiler.py` | Profiler tests (speed programme, Phase 2). |
| `tests/test_round3_future.py` | F1 regression tests: audit round 3, phase 2, stream C. |
| `tests/test_round3_own_rules.py` | Regression tests for the round-3 audit, stream A (own rules). |
| `tests/test_round3_tools.py` | Regression tests for audit round 3, phase 2 stream B (external tools / normalizer). |
| `tests/test_round4_future.py` | Regression tests for audit round 4 (F1 workspace packages). |
| `tests/test_round4_jscpd.py` | Regression tests for audit round 4 (jscpd scaffold/severity). |
| `tests/test_round4_own_rules.py` | Regression tests for audit round 4 (own rules / parser). |
| `tests/test_round4_tools.py` | Regression tests for audit round 4 (external tools / normalizer). |
| `tests/test_round4b_jscpd.py` | Regression tests for audit round 4b jscpd residuals. |
| `tests/test_round4b_tools.py` | Regression tests for audit round 4b residuals (tools). |
| `tests/test_round4c_residuals.py` | Regression tests for audit round 4c final residuals. |
| `tests/test_round4d_jscpd.py` | Regression tests for audit round 4d jscpd churn. |
| `tests/test_rules.py` | Unit tests for the own rule engine (R1, R2, R5, R6 + clean-file check). |
| `tests/test_samples.py` | End-to-end rule checks on the real sample repos in samples/. |
| `tests/test_scan_modes.py` | Scan modes (Phase 12) + progressive results + performance panel. |
| `tests/test_scanner.py` | Scanner counts and the Trivy/uv.lock warning (fix round 3, 2026-12-01). |
| `tests/test_server.py` | API tests for codescope.server (FastAPI + TestClient). |
| `tests/test_server_phase13.py` | Phase 13 server-reliability tests (2026-12-02). |
| `tests/test_speed.py` | Speed programme regression tests (Phases 3/5/6 + hot fixes, 2026-12-01). |
| `tests/test_store.py` | Store round-trip: a scan + findings survive SQLite and come back equal. |
| `tests/test_streaming.py` | Phase 10 streaming / SQLite tests (2026-12-02). |
| `tests/test_tool_false_positives.py` | Regression tests for the 2026-12-12 external-tool false-positive audit. |
| `tests/test_tools.py` | Tool runner: parallel execution returns the same dict as sequential. |
| `tests/test_tools_phase7.py` | Phase 7 tool-optimisation tests (2026-12-02). |
| `tests/test_vendored.py` | Vendored / generated-file detection (fix round 3, 2026-12-01). |

## 2 · Cross-language collaboration — YES

### Native grammar • Python to C

`codescope/parser.py:25, 98–132, 245–257`

The installed Tree-sitter and JS/TS wheels contain compiled .pyd extensions. Python imports the binding and wraps a grammar PyCapsule in Language. The language cache holds wrappers. Parser.parse receives UTF-8 bytes and returns a Tree. The grammar pointer belongs to the extension. Python keeps wrapper references and the binding releases native resources when their owners are collected. Application code never calls free.

### Locations and semantics • C to Python

`codescope/scan_context.py:105,186–196 · codescope/symbol_table.py:2144,2955`

The context retains text and trees for the current analysis. Visitors index declarations and calls. Native spans measure bytes, so slicing encoded source before decoding preserves café. Clearing the context drops its references. Python files use ast.parse. The normal pipeline delegates lexing to the parsers.

### Tool workers • processes

`codescope/scanner.py:717 · codescope/tools.py:314,587–630 · codescope/normalizer.py:6881`

Python resolves each executable, supplies argument strings and a working directory and captures UTF-8 text or report files. The child owns its memory. Return codes, JSON and Lizard CSV cross the process boundary. The normalizer maps those fields into Python Finding records. Report-bearing exit code 1 is tested. Scanner deduplicates and persists the records.

### Browser • TypeScript to Python

`frontend/src/api.ts:544,563,592–604,775 · codescope/server.py:1654,1788,1815,1977,1993,2273,2408,2509`

Vite builds React and TypeScript into JavaScript. FastAPI serves dist and receives form uploads or JSON. The browser keeps the job ID, polls state and events by cursor and requests a file tree or filtered results. Python dictionaries and lists become JSON objects and arrays. Types are checked at build time. Browser and server own separate copies. Downloads carry bytes.

### Storage and build

`codescope/store.py · frontend/package.json · frontend/vite.config.ts · requirements.txt · requirements-semgrep.txt`

Python sqlite3 binds values to SQLite statements. Transactions store scan rows, findings and events. pip installs the native ABI-compatible wheels and npm builds the browser assets. There is no project-owned .h, link target, ctypes, cffi, pybind11, JNI, SWIG, Lex/Yacc, Makefile or CMake bridge. A new shared library would duplicate an existing form of integration.

~~~powershell
$env:PATH="$PWD\.venv\Scripts;$PWD\.venv\semgrep\Scripts;$env:PATH"
$env:PYTHONUTF8='1'
$env:SEMGREP_SEND_METRICS='off'
$env:TRIVY_SKIP_CHECK_UPDATE='true'
python -c "import tree_sitter_javascript as j; from codescope.parser import parse_js; s='const x = '+chr(39)+'café'+chr(39)+';'; t,e=parse_js('demo.js',s); print(type(j.language()).__name__, t.root_node.type,t.root_node.end_byte,len(s.encode()),e)"
~~~


~~~text
PyCapsule program 18 18 None
~~~


## 3 · Build, repairs and test evidence

Windows 11 x64, build 26300. This run used Git, uv, CPython 3.12.13, Node 24.14 and npm 11.9.0. Git, uv and Node were present. The missing Python runtime, package environments and eight analysis tools are now available locally. The README targets a different shell and npm 10.

Use these commands only in a fresh copy of the corrected project, from its root. Git, uv and Node 24 must already be on PATH. Allow network access and several GB of free space for the tool databases and packages. Never install samples/sample-deps/requirements.txt. Those versions are deliberately obsolete.

~~~powershell
uv python install 3.12 --no-bin
uv venv .venv --python 3.12 --seed
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install pytest-xdist
.\.venv\Scripts\python.exe -m venv .venv\semgrep
.\.venv\semgrep\Scripts\python.exe -m pip install -r requirements-semgrep.txt
npm.cmd install --prefix .venv @biomejs/biome@2.6.9 @biomejs/cli-win32-x64@2.6.9 jscpd@5.4.3
Copy-Item .venv\node_modules\@biomejs\cli-win32-x64\biome.exe .venv\Scripts
Copy-Item .venv\node_modules\jscpd-windows-x64-msvc\bin\jscpd.exe .venv\Scripts
$env:PATH="$PWD\.venv\Scripts;$PWD\.venv\semgrep\Scripts;$env:PATH"
$env:PYTHONUTF8='1'
$env:SEMGREP_SEND_METRICS='off'
$env:TRIVY_SKIP_CHECK_UPDATE='true'
# Verify each Windows release before copying the executable.
$stage = New-Item -Type Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
$releases = @(
 'google/osv-scanner 2.7.1 osv-scanner_windows_amd64.exe 7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800',
 'gitleaks/gitleaks 8.30.1 gitleaks_8.30.1_windows_x64.zip d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e',
 'aquasecurity/trivy 0.76.2 trivy_0.76.2_windows-64bit.zip 691f737a7e5566a673c3a74dab9160552ec32101e953b659e5c77443d16dddb6'
)
foreach ($release in $releases) {
  $repo,$ver,$name,$sha = $release.Split(' ')
  $meta = Invoke-RestMethod "https://api.github.com/repos/$repo/releases/tags/v$ver"
  $url = ($meta.assets | Where-Object name -eq $name).browser_download_url
  $path = Join-Path $stage.FullName $name
  Invoke-WebRequest $url -OutFile $path -UseBasicParsing
  if ((Get-FileHash $path -Algorithm SHA256).Hash -ne $sha) { throw "Checksum failed for $name" }
  $exe = ($repo.Split('/')[1]) + '.exe'
  if ($name.EndsWith('.zip')) {
    $unpack = Join-Path $stage.FullName $exe.Replace('.exe','')
    Expand-Archive $path $unpack
    $path = (Get-ChildItem $unpack -Filter $exe -Recurse -File).FullName
  }
  Copy-Item $path (Join-Path '.venv\Scripts' $exe)
}
python -m pip check
python -m codescope update-semgrep-rules
python -m codescope trivy-db-update
Push-Location frontend
npm.cmd install
npm.cmd run build
Pop-Location
~~~


- Separated Semgrep 1.187.0 from FastAPI to resolve incompatible OpenTelemetry requirements. Added Windows-only psutil for peak working set, converted to KiB. Unix keeps resource.
- Resolved local Windows executable paths, decoded tool output as UTF-8 and added child-tree termination on Windows. Unified the Trivy database directory across config, tools and cache. Expire a cache entry at its TTL boundary.
- Replaced path string prefixes with resolved path containment checks during ZIP and scan handling. This fixes valid Windows paths and rejects paths outside the destination.
- Restored the authoritative live snapshot after replay in frontend/src/live.ts. Refresh had doubled the displayed count from 12 to 24. The production build now shows 12 on both screens.
- Made process tests portable with the current interpreter and process handles. Measured actual file sizes on CRLF systems. Only the symlink creation test skips on Windows privilege error 1314. Added 16 parser, rule and process cases.

~~~powershell
$env:PATH="$PWD\.venv\Scripts;$PWD\.venv\semgrep\Scripts;$env:PATH"
$env:PYTHONUTF8='1'
$env:SEMGREP_SEND_METRICS='off'
$env:TRIVY_SKIP_CHECK_UPDATE='true'
python -m pytest tests/test_compiler_boundaries.py -q
python -m pytest -n 2 --dist worksteal tests -q -rsf --tb=short
python -m pytest tests -q -rsf --tb=short
~~~


The first full run during repairs returned 799 passed, 5 failed and 1 skipped. After corrections and focused reruns the pre-comment set reached 804 passed and 1 skipped. The post-comment parallel run returned 802 passed, 2 failed and 1 skipped. Cache isolation passed on retry. Cancellation returned cancelled instead of cancelling in three of three probes on the saved pre-comment tree and one of three additional probes on the commented tree. The subsequent serial run returned 801 passed, 3 failed and 1 skipped. A test assumed the first streamed finding was R8. In this run it applied F401 and the next test tried to apply F401 again. The third failure was the cancellation race. Two follow-up fixes are separate from the comment-only comparison. The test now selects R8 by rule ID and verifies its safety flag. The cancellation endpoint snapshots its response before signalling the worker. Three consecutive cancellation probes and both shared-copy tests passed after repair. The final complete run used two workers and took 310.59 seconds with four deprecation warnings.

Final suite after the follow-up repairs — 804 passed, 1 skipped.

The table groups README, setup, design and source claims by observable behavior. WORKS means the stated case passed. PARTIAL marks coverage limits, intermittent checks or unverified claims. BROKEN marks a contradicted claim or original build failure. NOT IMPLEMENTED records an absent capability. Evidence is abbreviated. Selectors reproduce relevant groups from the complete suite. Counts for selectors use matching case IDs in the latest full report. File and line references identify code inspection. Sample CLI commands reproduce the ZIP harness on the same fixture contents without applying changes.

| Feature | Status | Command or reference | Observed evidence |
| --- | --- | --- | --- |
| Original Linux environment pins on Windows | BROKEN | `python -m pip install -r requirements.txt` | Original checkout only. ResolutionImpossible · Semgrep needs OpenTelemetry 1.37.x and FastAPI needs ≥1.44. The original profiler also raised ModuleNotFoundError for resource. |
| Corrected Python environments | WORKS | `python -m pip check; uv pip check --python .\.venv\semgrep\Scripts\python.exe` | No broken requirements found. FastAPI and the external Semgrep CLI have separate environments. Semgrep environment checked separately with uv. All 68 packages are compatible. |
| React production build | WORKS | `Push-Location frontend; npm.cmd run build; Pop-Location` | 30 modules transformed · JS 927.47 kB and CSS 30.04 kB. Vite warns about a chunk over 500 kB. |
| Production lint hygiene | PARTIAL | `Push-Location frontend; npm.cmd run lint; Pop-Location` | 11 warnings in src, including React refs and hook dependencies. The lint command also scans the generated bundle. |
| Public repository intake | WORKS | `python -c "from codescope.input import prepare_source; from tempfile import TemporaryDirectory; d=TemporaryDirectory(); print((prepare_source('https://github.com/sohailiqbalme/codescope',d.name)/'README.md').exists())"` | True · shallow clone at 0b83af5. Tested intake only, with no push. |
| ZIP extraction, traversal and wrapper directory | WORKS | `python -m pytest tests/ -q -k test_input_safety` | 8 passed |
| Vendored and generated files | WORKS | `python -m pytest tests/ -q -k test_vendored` | 13 passed · Manifest and lockfile exceptions tested. A minified-looking file can be classified without automatic exclusion. |
| Blanket exclusion of minified input | PARTIAL | `tests/test_speed.py:334` | The discovery fixture expects min.js in the inventory. Directory exclusions and content classification are different checks. |
| Symlink discovery | PARTIAL | `python -m pytest tests/ -q -k test_discover_project_single_pass_and_reasons` | 1 skipped · Windows denied link creation with WinError 1314. ZIP symlink rejection is tested separately. |
| Standalone lexer | WORKS | `python -c "from codescope.parser import tokenize_python; print(tokenize_python('a = 1+2*3'))"` | ['a', '=', '1', '+', '2', '*', '3'] |
| Lexical station in a normal scan | PARTIAL | `python -m codescope scan samples/sample-python --mode quick --db .venv/proof-python-quick.db` | Profiler stage lexical_analysis has status not_used. Parsing performs its own tokenization. |
| Python parsing and operator precedence | WORKS | `python -m pytest tests/ -q -k test_precedence_and_comments` | 1 passed · Add has a Mult right operand. |
| Native JS, JSX, TS and TSX grammars | WORKS | `python -m pytest tests/ -q -k test_native_byte_ranges` | 4 passed · Each returned a program node with the correct UTF-8 end offset. |
| JS recovery and location mapping | WORKS | `python -m pytest tests/ -q -k test_partial_js_tree_and_error` | 1 passed · A partial tree and an error on line 2. |
| Valid, empty, comment-only and invalid Python | WORKS | `python -m pytest tests/ -q -k test_rule_boundaries` | 7 passed · B1, B3 and SYNTAX occur only in the intended cases. The annotation case documents a gap. |
| Static input stays unexecuted | WORKS | `python -m pytest tests/ -q -k test_no_execution` | 1 passed · The marker file was never created. |
| SYNTAX diagnostics | WORKS | `python -c "from pathlib import Path; from tempfile import TemporaryDirectory; from codescope import rules,symbol_table; d=TemporaryDirectory(); p=Path(d.name); f=['x.py']; (p/f[0]).write_text('def bad(:\n'); print([x.rule_id for x in rules.run_all(p,f,symbol_table.build(p,f))])"` | ['SYNTAX'] · checked JS recovery separately. |
| R1 · Unresolved function call | WORKS | `python -m codescope scan samples/sample-python --mode standard --db .venv/proof-python-standard.db` | main.py:15 · Function 'undefined_function' is called here but is not defined in any file of the project. |
| R2 · Cross-file argument count | WORKS | `python -m codescope scan samples/sample-python --mode standard --db .venv/proof-python-standard.db` | main.py:14 · Function 'greet_user' is defined in helpers.py with 1 argument(s) but is called here with 2. |
| R3 · Colliding definitions | WORKS | `python -m codescope scan samples/sample-js --mode standard --db .venv/proof-js-standard.db` | utils.js:1 · Function 'formatDate' is defined in more than one file and an import brings the definitions into one namespace under the same name: app.js, utils.js. One definition shadows the other at import time. |
| R4 · Circular imports in Python | WORKS | `python -m codescope scan samples/sample-python --mode standard --db .venv/proof-python-standard.db` | helpers.py:2 · Circular import: db.py -> helpers.py -> db.py. |
| R5 · Unused function | WORKS | `python -m codescope scan samples/sample-python --mode standard --db .venv/proof-python-standard.db` | helpers.py:9 · Function 'dead_function' is never called anywhere in the project (dead code — or public API for downstream users; check before removing). |
| R6 · Banned API | WORKS | `python -m codescope scan samples/sample-python --mode standard --db .venv/proof-python-standard.db` | main.py:16 · Old function 'connect_db_v1' is banned; use 'connect_db_v2' instead. |
| R7 · Missing configuration key | WORKS | `python -m codescope scan samples/sample-python --mode standard --db .venv/proof-python-standard.db` | main.py:21 · Config key 'missing_key' is used here but is not defined in config.json. |
| R8 · Missing SQL table | WORKS | `python -m codescope scan samples/sample-python --mode standard --db .venv/proof-python-standard.db` | db.py:23 · SQL SELECT uses table 'payments', which is not created by any schema or migration file. |
| R9 · Deprecated dependency in use | WORKS | `python -m codescope scan samples/sample-js --mode standard --db .venv/proof-js-standard.db` | dates.js:1 · Deprecated package 'moment' is imported and used here (1 import(s) in the project); replace it with date-fns. |
| R10 · Old API path | WORKS | `python -m codescope scan samples/sample-js --mode standard --db .venv/proof-js-standard.db` | app.js:33 · Old API version in URL: 'https://api.acme-corp.com/v1/users'. This calls the v1 API; check for a v2 replacement before v1 is retired. |
| B1 · Undefined variable | WORKS | `python -c "from pathlib import Path; from tempfile import TemporaryDirectory; from codescope import rules,symbol_table; d=TemporaryDirectory(); p=Path(d.name); f=['x.py']; (p/f[0]).write_text('print(missing_name)\n'); print([x.rule_id for x in rules.run_all(p,f,symbol_table.build(p,f))])"` | ['B1'] on the isolated Python case. |
| B2 · Duplicate in one scope | WORKS | `python -c "from pathlib import Path; from tempfile import TemporaryDirectory; from codescope import rules,symbol_table; d=TemporaryDirectory(); p=Path(d.name); f=['x.py']; (p/f[0]).write_text('def f():\n    return 1\ndef f():\n    return 2\nf()\n'); print([x.rule_id for x in rules.run_all(p,f,symbol_table.build(p,f))])"` | ['B2'] on the isolated Python case. |
| B3 · Same-file argument count | WORKS | `python -c "from pathlib import Path; from tempfile import TemporaryDirectory; from codescope import rules,symbol_table; d=TemporaryDirectory(); p=Path(d.name); f=['x.py']; (p/f[0]).write_text('def f(a):\n    return a\nf(1,2)\n'); print([x.rule_id for x in rules.run_all(p,f,symbol_table.build(p,f))])"` | ['B3'] on the isolated Python case. |
| B4 · Missing import | WORKS | `python -c "from pathlib import Path; from tempfile import TemporaryDirectory; from codescope import rules,symbol_table; d=TemporaryDirectory(); p=Path(d.name); f=['x.py']; (p/f[0]).write_text('import codescope_missing_demo_library_001\nprint(codescope_missing_demo_library_001)\n'); print([x.rule_id for x in rules.run_all(p,f,symbol_table.build(p,f))])"` | ['B4'] on the isolated Python case. |
| B5 · Unreachable code | WORKS | `python -m codescope scan samples/sample-python --mode standard --db .venv/proof-python-standard.db` | main.py:32 · unreachable print after return. |
| B6 · Zero divisor | WORKS | `python -m codescope scan samples/sample-python --mode standard --db .venv/proof-python-standard.db` | main.py:25 · literal zero in the divisor. |
| Same built-in rules across languages | PARTIAL | `python -c "from pathlib import Path; from tempfile import TemporaryDirectory; from codescope import rules,symbol_table; d=TemporaryDirectory(); p=Path(d.name); f=['x.js']; (p/f[0]).write_text('console.log(missing_name);'); print([x.rule_id for x in rules.run_all(p,f,symbol_table.build(p,f))])"` | [] · Python reports B1. JS division by zero also yielded no built-in B6. R4 and most B checks are Python-specific. |
| Type compatibility | NOT IMPLEMENTED | `python -c "from pathlib import Path; from tempfile import TemporaryDirectory; from codescope import rules,symbol_table; d=TemporaryDirectory(); p=Path(d.name); f=['x.py']; (p/f[0]).write_text(\x22value: int = 'wrong'\x22); print([x.rule_id for x in rules.run_all(p,f,symbol_table.build(p,f))])"` | [] · TypeScript const count: number = 'wrong' also passes syntax and built-in rules. |
| Intermediate representation for code generation | NOT IMPLEMENTED | `python -m codescope scan samples/sample-python --mode quick --db .venv/proof-python-quick.db` | No such stage in the recorded pipeline. The last stages normalize findings and write SQLite rows. |
| Program optimization | NOT IMPLEMENTED | `python -m codescope scan samples/sample-python --mode quick --db .venv/proof-python-quick.db` | No such stage in the recorded pipeline. The last stages normalize findings and write SQLite rows. |
| Target code generation and register allocation | NOT IMPLEMENTED | `python -m codescope scan samples/sample-python --mode quick --db .venv/proof-python-quick.db` | No such stage in the recorded pipeline. The last stages normalize findings and write SQLite rows. |
| Execution of submitted programs | NOT IMPLEMENTED | `python -m codescope scan samples/sample-python --mode quick --db .venv/proof-python-quick.db` | No such stage in the recorded pipeline. The last stages normalize findings and write SQLite rows. |
| Dependency use, versions and deprecations | WORKS | `python -m codescope scan samples/sample-deps --mode standard --db .venv/proof-deps-standard.db` | Five F1 records in Standard. Three R9 records in Quick. Unused deprecated packages can still produce a Low notice. |
| Manifest and registry adapters | WORKS | `python -m pytest tests/ -q -k test_future` | 17 passed · Python, npm, Cargo, Gemfile and Composer paths include mocked registry cases. Live checks can time out. |
| Java and Go dependency coverage | PARTIAL | `codescope/future.py:1179 · codescope/future.py:1253` | Parsed demo:lib 1.2.3 and example.com/lib 1.2.3. Neither ecosystem has a live outdated-version client. |
| Additional languages | PARTIAL | `codescope/config.py:18` | A Java class yielded no internal tree. Other recognized languages rely on external tool coverage. Historical real-repository measurements were not repeated. |
| semgrep · pattern checks | WORKS | `python -m pytest tests/ -q -k test_semgrep_cached_matches_whole_run` | 1 passed · Sample profiler reported tool_semgrep and normalize_semgrep as ok. |
| trivy · database metadata and scans | WORKS | `python -m pytest tests/ -q -k test_trivy_skips_db_update_when_db_exists` | 1 passed · Sample profiler reported tool_trivy and normalize_trivy as ok. |
| gitleaks · redacted reports | WORKS | `python -m pytest tests/ -q -k test_gitleaks_cached_matches_whole_run` | 1 passed · Sample profiler reported tool_gitleaks and normalize_gitleaks as ok. |
| ruff · Python linting and cache | WORKS | `python -m pytest tests/ -q -k test_ruff_uses_persistent_cache_dir` | 1 passed · Sample profiler reported tool_ruff and normalize_ruff as ok. |
| lizard · complexity | WORKS | `python -m pytest tests/ -q -k test_lizard_cached_matches_whole_run` | 1 passed · Sample profiler reported tool_lizard and normalize_lizard as ok. |
| osv · advisory result cache | WORKS | `python -m pytest tests/ -q -k test_osv_result_cached_on_second_run` | 1 passed · Sample profiler reported tool_osv and normalize_osv as ok. |
| Biome · JS diagnostics | WORKS | `python -m codescope scan samples/sample-js --mode quick --db .venv/proof-js-quick.db` | Unused import on app.js:1 and unused variable on line 6, plus organizeImports. |
| jscpd · duplicate code | WORKS | `python -m codescope scan samples/sample-js --mode standard --db .venv/proof-js-standard.db` | jscpd-duplicate at line 12 in the cart example. |
| Text and exit status from child processes | WORKS | `python -m pytest tests/ -q -k test_process_json` | 1 passed · Decoded café and retained structured stdout from exit code 1. |
| Normalize invalid and valid reports | WORKS | `python -m pytest tests/ -q -k test_normalizer` | 20 passed |
| Deduplication and priority | WORKS | `python -m pytest tests/ -q -k test_writer_dedups` | 2 passed |
| sample-python · quick | WORKS | `python -m codescope scan samples/sample-python --mode quick --db .venv/proof-python-quick.db` | 7 source files · 12 findings · 0 / 7 / 2 / 3 in Critical / High / Medium / Low order. No warnings. |
| sample-python · standard | WORKS | `python -m codescope scan samples/sample-python --mode standard --db .venv/proof-python-standard.db` | 7 source files · 13 findings · 0 / 7 / 2 / 4 in Critical / High / Medium / Low order. No warnings. |
| sample-python · deep | WORKS | `python -m codescope scan samples/sample-python --mode deep --db .venv/proof-python-deep.db` | 7 source files · 13 findings · 0 / 7 / 2 / 4 in Critical / High / Medium / Low order. No warnings. |
| sample-js · quick | WORKS | `python -m codescope scan samples/sample-js --mode quick --db .venv/proof-js-quick.db` | 4 source files · 7 findings · 0 / 2 / 4 / 1 in Critical / High / Medium / Low order. No warnings. |
| sample-js · standard | WORKS | `python -m codescope scan samples/sample-js --mode standard --db .venv/proof-js-standard.db` | 4 source files · 8 findings · 0 / 2 / 5 / 1 in Critical / High / Medium / Low order. No warnings. |
| sample-deps · quick | WORKS | `python -m codescope scan samples/sample-deps --mode quick --db .venv/proof-deps-quick.db` | 5 source files · 3 findings · 0 / 3 / 0 / 0 in Critical / High / Medium / Low order. No warnings. |
| sample-deps · standard | WORKS | `python -m codescope scan samples/sample-deps --mode standard --db .venv/proof-deps-standard.db` | 5 source files · 15 findings · 1 / 8 / 5 / 1 in Critical / High / Medium / Low order. No warnings. |
| Historical severity table | PARTIAL | `python -m codescope scan samples/sample-python --mode standard --db .venv/proof-python-standard.db` | 13 total matches. The current distribution is 0 / 7 / 2 / 4. README records 0 / 7 / 4 / 2. |
| Clean sample controls and planted errors | WORKS | `python -m pytest tests/ -q -k test_samples` | 7 passed |
| Quick coverage and skipped checks | WORKS | `python -m pytest tests/ -q -k test_quick_runs_only` | 1 passed |
| Mode isolation | PARTIAL | `python -m pytest tests/ -q -k test_quick_then_standard` | Different F1 usage messages for moment during the parallel run. Passed both the isolated retry and final suite. Treat the earlier discrepancy as intermittent. |
| Deep cache bypass | WORKS | `python -m pytest tests/ -q -k test_deep_bypasses` | 1 passed |
| Incremental versus full parity | WORKS | `python -m pytest tests/ -q -k test_incremental` | 6 passed |
| Warm result reuse | WORKS | `python -m pytest tests/ -q -k test_warm_scan` | 2 passed |
| Tool and ruleset invalidation | WORKS | `python -m pytest tests/ -q -k invalidates_cache` | 2 passed |
| Offline registry degradation | WORKS | `python -m pytest tests/ -q -k test_offline_registry` | 2 passed |
| Cache TTL and eviction | WORKS | `python -m pytest tests/ -q -k test_registry_cache_ttl` | 1 passed |
| SQLite round trip | WORKS | `python -m pytest tests/ -q -k test_store` | 6 passed |
| Streaming, contention and migrations | WORKS | `python -m pytest tests/ -q -k test_streaming` | 10 passed |
| Stage timing and memory | WORKS | `python -m pytest tests/ -q -k test_profiler` | 5 passed |
| API validation and job lifecycle | WORKS | `python -m pytest tests/ -q -k test_server` | 27 passed in the latest full suite. The shared working copy is exercised by the fix and rescan tests. |
| Partial results as jobs run | WORKS | `python -m pytest tests/ -q -k test_partial_findings` | 3 passed |
| Watchdog with shortened test deadline | WORKS | `python -m pytest tests/ -q -k test_watchdog` | 1 passed |
| Cancel a running child process | WORKS | `python -m pytest tests/ -q -k test_cancel_during_tool` | 1 passed after snapshotting the cancellation acknowledgement before signalling the worker. |
| Restart recovery | WORKS | `python -m pytest tests/ -q -k test_restart_recovery` | 1 passed |
| Replay and event order | WORKS | `python -m pytest tests/ -q -k test_event_publish` | 1 passed |
| Weighted stage progress | WORKS | `python -m pytest tests/ -q -k test_weighted_progress` | 3 passed |
| File details, AST and graph | WORKS | `python -m pytest tests/ -q -k test_file_details_ast_semantic` | 1 passed |
| Search, filters and redaction | WORKS | `python -m pytest tests/ -q -k test_findings_query` | 1 passed |
| Explicit fix review and verification | WORKS | `python -m pytest tests/ -q -k test_fix_workflow_approve_apply_verify` | 1 passed |
| Refuse unsafe fixes | WORKS | `python -m pytest tests/ -q -k test_apply_non_safe_fix` | 1 passed |
| JSON, CSV, Markdown, PDF and filters | WORKS | `python -m pytest tests/ -q -k test_export` | 18 passed |
| Browser navigation, reload and search | WORKS | `.\demo.bat serve` | Headless Chrome · Quick Python sample completed, one canvas, Live 3D 12 = results 12 after refresh. F401 showed one of one. AST, semantic and performance panels opened. Launcher smoke test returned {"status":"ok"} and served the current JS bundle on port 8000. |
| Filtered browser downloads | WORKS | `GET /api/scans/{job_id}/export?format=pdf&rule=F401` | HTTP 200 for all four formats. The filtered PDF response was 3,851 bytes in the verification session. |
| Interactive 3D controls and clustering | PARTIAL | `frontend/src/components/three/LiveScene.tsx:107` | The scene rendered and events replayed. The 400-file threshold, individual camera gestures and every particle color were not exercised. |
| Legacy Streamlit dashboard | PARTIAL | `python -m streamlit run codescope/app.py` | Local agent API returned ready with title visible and no exception. Only startup was exercised. |
| Fix coverage | PARTIAL | `python -m pytest tests/test_3d_backend.py -q -k fix_workflow` | Ruff F401 verified on an isolated copy. Biome writes and dependency bumps were not exhaustively verified. Results also has a direct apply route. |
| Originals protected during fixes | PARTIAL | `codescope/scanner.py:154` | ZIPs and clones use a separate copy. Direct directory scans use the supplied directory itself. Only apply changes to disposable copies. |
| Network isolation claim | BROKEN | `codescope/future.py:2937` | The UI says nothing is sent anywhere else. Standard scans can contact registries, advisory services and ruleset servers. The tool does not provide an offline guarantee. |
| Historical benchmarks and exact totals | PARTIAL | `python -m pytest tests/ -q -k test_benchmarks` | Local regression fixtures were exercised. The VM, external benchmark scripts and original repository datasets are absent. Their timings are historical. |
| Installed native library boundary | WORKS | `python -c "import tree_sitter_javascript as j; from codescope.parser import parse_js; s='const x = '+chr(39)+'café'+chr(39)+';'; t,e=parse_js('demo.js',s); print(type(j.language()).__name__, t.root_node.type,t.root_node.end_byte,len(s.encode()),e)"` | PyCapsule program 18 18 None. Windows loaded _binding.cp312-win_amd64.pyd and the two grammar _binding.pyd files. |
| Project-owned header or shared-library target | NOT IMPLEMENTED | `git ls-files "*.h" "*.hpp" "*.dll" "*.so" "*.a" "*.pyd" "Makefile" "CMakeLists.txt" "*.l" "*.y"` | No matches. No project-owned ABI to compile or link. Installed Tree-sitter extensions are the native boundary. |
| Finding schema and locations | PARTIAL | `python -m codescope scan samples/sample-deps --mode standard --db .venv/proof-deps-standard.db` | Finding carries tool, rule ID, category, severity, file, line, column, message, fix, safety and status. Some OSV records have line 0 when no exact source line is available. |
| CLI fix and incremental comparison | WORKS | `.\demo.bat` | F401 removed from an extracted copy. 1 resolved, 11 remaining, 6 files reused. The separate CLI scan, apply and rescan produced the same totals. |
| Static analysis of invalid bytes | WORKS | `python -m pytest tests/ -q -k test_compiler_boundaries  # see also codescope/scan_context.py:180` | Additional manual fixture with a malformed byte inside a Python comment gave a Module and zero built-in findings. Intake decodes with replacement. |
| Windows launcher and complete walkthrough | WORKS | `.\demo.bat --full` | Quick 12 / 7 / 3. Standard 13 / 8 / 15. Deep Python 13. All disposable copies removed. |
| Pinned rules and advisory data | WORKS | `python -m codescope update-semgrep-rules; python -m codescope trivy-db-update` | 1,074 Semgrep rules at setup. Trivy database installed. Both tools completed in the sample profiles. |
| Presentation and offline reference | WORKS | `Start-Process .\project_explained.html` | Embedded diagram, search, verdict filters, local theme switch and expandable file cards. No CDN or application server required. |
| Job admission limit | PARTIAL | `python -c "from codescope.config import MAX_CONCURRENT_SCANS; print(MAX_CONCURRENT_SCANS)"` | 2 by default. server.py:153–154,1538 uses a worker bound and a nonblocking semaphore. A live third submission under full load was not tested. |
| 20-minute scan cap and tool deadline | WORKS | `python -c "from codescope.config import SCAN_TIMEOUT_SECONDS, TOOL_TIMEOUT; print(SCAN_TIMEOUT_SECONDS, TOOL_TIMEOUT)"` | 1200 300 seconds. The watchdog and per-tool timeout tests exercise shorter deadlines. |
| Health endpoint | WORKS | `python -m pytest tests/ -q -k test_health` | 1 passed · GET /api/health returned {"status":"ok"} on the running server. |
| Missing frontend fallback | WORKS | `python -m pytest tests/ -q -k test_root_frontend_not_built` | 1 passed |
| Saved scan history | WORKS | `python -m pytest tests/ -q -k test_sample_scan_listed` | 1 passed |
| Reject unsupported upload types | WORKS | `python -m pytest tests/ -q -k test_non_zip_upload` | 1 passed |
| Report and apply use matching finding indices | WORKS | `python -m pytest tests/ -q -k test_full_sample_python_end_to_end` | 1 passed |
| Tool analysis overlaps built-in rules | WORKS | `python -m pytest tests/ -q -k test_two_track_overlap` | 1 passed |
| Safe-fix approval endpoints | WORKS | `codescope/server.py:2977,3020,3091,3260` | Proposal, approval, application and verification have separate routes. The verified test case uses F401. The direct /apply route at line 2107 checks safe_fix without a separate approval request. |
| Finding stream and state recovery | WORKS | `codescope/server.py:1824,2273,2408` | Job findings, event pages and a state snapshot are distinct responses. The tested browser refresh restored 12 findings and one canvas. |
| Input encodings and scope edges | WORKS | `python -m pytest tests/test_compiler_boundaries.py -q` | 16 passed. Additional isolated probes produced no false positives on a nested closure, an empty file, a comment-only file and a malformed byte in a comment. |

## 4 · Isolated documentation diff

Compared with the frozen, corrected pre-comment tree, 94 authored files changed by +2,789 / −36 lines. The 36 replacements include fixture comments kept on existing lines to preserve diagnostic positions. All 71 Python files retained equal ASTs and executable tokens across 1,759 definitions. All 19 JS, TS and TSX files retained identical ordered Tree-sitter leaf tokens excluding comments. The two markup files and two CSS/SQL files matched after stripping comments and boundary whitespace. The rebuilt JS and CSS assets matched byte for byte. Built markup differed only in comments or blank space.

All fields of the 71 findings across seven sample runs matched after sorting. The dependency comparison used the same advisory data on both sides. This checks observed behavior, with no claim that timings, tracebacks or line-number metadata are invariant. Documentation used static analysis and templates alongside tailored explanations. Existing Python docstrings were retained to preserve runtime metadata. All 1,759 Python declarations had an existing docstring or an adjacent or inline comment, including the three fixture definitions with inline notes. Some helper and inline callback comments are brief. Exhaustive manual review of each meaningful line is incomplete.

### Separate follow-up changes after the comment snapshot

The serial run identified two race conditions. The following is the complete additional source diff relative to the annotated snapshot. Both changes are excluded from the comment counts and hashes.

~~~diff
--- commented/codescope/server.py
+++ final/codescope/server.py
@@ -2257,15 +2257,14 @@
         )
     if job["status"] == "cancelling":
         return _job_status(job)
+    # Capture the acknowledgement before signalling the worker. Terminating
+    # a process tree can take longer than the transition to the terminal state.
+    job["status"] = "cancelling"
+    acknowledgement = _job_status(job)
     job["cancel_requested"] = True
-    job["status"] = "cancelling"
-    # Real cancellation: kill the running tool subprocesses at once
-    # (process-group SIGTERM through the handle) instead of waiting
-    # for the current tool call to finish. The scan thread sees the
-    # cancelled handle / the cancel flag and aborts promptly.
     job["handle"].cancel("cancelled")
     _persist_job(job)
-    return _job_status(job)
+    return acknowledgement


 # ------------------------------------------------------- 3D backend (v4)
--- commented/tests/test_server.py
+++ final/tests/test_server.py
@@ -271,12 +271,17 @@
 # Check that apply non safe fix.
 def test_apply_non_safe_fix(done_job):
     client, job_id = done_job
-    # Finding 0 is the R8 database-table finding: no safe fix.
-    resp = client.post(f"/api/scans/{job_id}/apply", json={"finding": 0})
+    # Workers publish in completion order. Select R8 by identity so a fast
+    # Ruff result cannot consume the next test's F401 fix on this shared job.
+    results = client.get(f"/api/scans/{job_id}/results")
+    assert results.status_code == 200, results.text
+    target = next(f for f in results.json()["findings"] if f["rule_id"] == "R8")
+    assert target["safe_fix"] is False
+    resp = client.post(f"/api/scans/{job_id}/apply", json={"finding": target["index"]})
     assert resp.status_code == 200, resp.text
     body = resp.json()
     assert body["applied"] is False
-    assert body["finding"] == 0
+    assert body["finding"] == target["index"]
     assert "no safe automatic fix" in body["reason"]
~~~


The whole Git diff includes earlier executable fixes and later deliverables. The table below isolates only the comment pass. Hashes are the first 12 hexadecimal digits of SHA-256 for each saved file.

| Path | Comparison | Added | Removed | Before | After |
| --- | --- | --- | --- | --- | --- |
| `codescope/__init__.py` | Python AST + tokens | 1 | 0 | 358812d8f84d | b1f40796f794 |
| `codescope/__main__.py` | Python AST + tokens | 1 | 0 | 01ae4a5918d9 | ca4efdd5c588 |
| `codescope/app.py` | Python AST + tokens | 9 | 0 | 389f7518fe5b | dbc94f00cbe8 |
| `codescope/cache.py` | Python AST + tokens | 37 | 0 | dd67500d9f90 | 51a340101cf0 |
| `codescope/cli.py` | Python AST + tokens | 17 | 0 | 2b27f0e1cd50 | ae6cf0385444 |
| `codescope/config.py` | Python AST + tokens | 2 | 0 | c99c76f42e64 | 3ddfd8368f63 |
| `codescope/events.py` | Python AST + tokens | 21 | 0 | 7e1929135741 | ff09d6fd7354 |
| `codescope/exporter.py` | Python AST + tokens | 23 | 0 | b35363eaef79 | f8db8ff1ca53 |
| `codescope/fixer.py` | Python AST + tokens | 19 | 0 | e1ef8de71925 | 9d06e7d7e4b7 |
| `codescope/future.py` | Python AST + tokens | 109 | 0 | 0e713693ed7e | 1093e25dadc2 |
| `codescope/input.py` | Python AST + tokens | 22 | 0 | 7b95d3a45b06 | 3a846a0e4b23 |
| `codescope/models.py` | Python AST + tokens | 10 | 0 | e82e7cad7852 | c673bb739624 |
| `codescope/modes.py` | Python AST + tokens | 3 | 0 | 5a85c48101b6 | 0e94f6dfe20e |
| `codescope/normalizer.py` | Python AST + tokens | 171 | 0 | af7b9cba8826 | 35576013e142 |
| `codescope/parser.py` | Python AST + tokens | 27 | 0 | 19ac4c17bee8 | 1467e2a60e4d |
| `codescope/profiler.py` | Python AST + tokens | 20 | 0 | 5fc162ff216f | 9b683fb2cc49 |
| `codescope/progress.py` | Python AST + tokens | 6 | 0 | 1fe5ad0b1a5d | cef75a429f66 |
| `codescope/rules.py` | Python AST + tokens | 122 | 0 | 62ca6f578aaf | 4d9f4318159c |
| `codescope/scan_context.py` | Python AST + tokens | 15 | 0 | 187ddaa5ff2e | 1e082c9e8370 |
| `codescope/scanner.py` | Python AST + tokens | 32 | 0 | 8eb559908a1d | 14e5f4ffaecf |
| `codescope/server.py` | Python AST + tokens | 129 | 0 | 9818c7d06e52 | 75d394df4cc2 |
| `codescope/store.py` | Python AST + tokens | 53 | 0 | 445a596e2931 | 21693feda399 |
| `codescope/symbol_table.py` | Python AST + tokens | 173 | 0 | 8d8ea3619aba | c0d75f964c68 |
| `codescope/tools.py` | Python AST + tokens | 72 | 0 | d86d48d8505b | 2f82db4d88b8 |
| `codescope/vendored.py` | Python AST + tokens | 10 | 0 | 2c2215b8e7b2 | 5e9768b9872a |
| `frontend/index.html` | Markup comments | 1 | 0 | 1c5024255567 | 1cd06c3f6cf2 |
| `frontend/public/favicon.svg` | Markup comments | 1 | 0 | 61bc9a161de5 | 6d79e59ee8bd |
| `frontend/src/api.ts` | Tree-sitter tokens | 136 | 0 | 3bec7847918d | e81e59d16350 |
| `frontend/src/App.tsx` | Tree-sitter tokens | 46 | 0 | abfa9f6f4885 | 47ae4df9d98b |
| `frontend/src/components/AstExplorer.tsx` | Tree-sitter tokens | 24 | 0 | 22bf9f76a0de | 396a2795b911 |
| `frontend/src/components/ErrorPanel.tsx` | Tree-sitter tokens | 5 | 0 | fd6ea92ecca8 | fa000b15b388 |
| `frontend/src/components/FindingsView.tsx` | Tree-sitter tokens | 27 | 0 | 5de852fc53f6 | a430fca07e5a |
| `frontend/src/components/InputScreen.tsx` | Tree-sitter tokens | 11 | 0 | cd89e55037fb | 5d9df7f971b2 |
| `frontend/src/components/LiveScanScreen.tsx` | Tree-sitter tokens | 59 | 0 | 1a7b6cc67a79 | bbe2d10f78e9 |
| `frontend/src/components/PerformanceDashboard.tsx` | Tree-sitter tokens | 14 | 0 | bc7d1c9d3b51 | 4a13411d49d6 |
| `frontend/src/components/ResultsScreen.tsx` | Tree-sitter tokens | 35 | 0 | 65a10a0d400e | 103dc53ad8bb |
| `frontend/src/components/SemanticNetwork.tsx` | Tree-sitter tokens | 24 | 0 | 368d7da4605f | 02bf4aa7c6f1 |
| `frontend/src/components/three/LiveScene.tsx` | Tree-sitter tokens | 76 | 0 | 2549cb3bb074 | 475b351c2b15 |
| `frontend/src/index.css` | Block comments | 1 | 0 | db93c421b50f | c3e336bdacf3 |
| `frontend/src/live.ts` | Tree-sitter tokens | 21 | 0 | 3772467666c0 | 9edaed929f7e |
| `frontend/src/main.tsx` | Tree-sitter tokens | 1 | 0 | 484f93f30485 | 055382b516f5 |
| `frontend/vite.config.ts` | Tree-sitter tokens | 1 | 0 | 55207195d1d9 | f7249e7a1b16 |
| `samples/sample-deps/app.py` | Python AST + tokens | 3 | 3 | cf2f77c13d96 | 9b2c65da2e79 |
| `samples/sample-deps/clean.py` | Python AST + tokens | 2 | 2 | f6a68d87f124 | 64c28c4d6ba5 |
| `samples/sample-deps/main.js` | Tree-sitter tokens | 1 | 1 | 12ba2e1fbea2 | 14de1d779fcb |
| `samples/sample-js/app.js` | Tree-sitter tokens | 3 | 3 | 5493a4b94e00 | abedab7a3f30 |
| `samples/sample-js/clean.js` | Tree-sitter tokens | 3 | 3 | 8d433e9ec91a | 99ab87b8b22c |
| `samples/sample-js/dates.js` | Tree-sitter tokens | 2 | 2 | 0532a08da20f | c364ce0a3ff9 |
| `samples/sample-js/utils.js` | Tree-sitter tokens | 3 | 3 | 769a23c60c8b | 6369ba023eee |
| `samples/sample-python/clean.py` | Python AST + tokens | 3 | 3 | 54a26995714a | c8e4540de52a |
| `samples/sample-python/db.py` | Python AST + tokens | 6 | 6 | 7527207e336f | b753a18719e3 |
| `samples/sample-python/helpers.py` | Python AST + tokens | 4 | 4 | 383ad8d405b6 | 1106c6f9bfe3 |
| `samples/sample-python/main.py` | Python AST + tokens | 3 | 3 | 26c103d7f970 | ff0feb44448a |
| `samples/sample-python/schema.sql` | Block comments | 1 | 1 | d4355e8af47e | 4c94d278f17b |
| `samples/sample-python/utils.py` | Python AST + tokens | 2 | 2 | 69192f42048e | ae5434ea4be2 |
| `tests/conftest.py` | Python AST + tokens | 3 | 0 | 2be7b057333b | 9af7dabebf48 |
| `tests/test_3d_backend.py` | Python AST + tokens | 47 | 0 | dff1dacf9f25 | fb15ccd6934c |
| `tests/test_benchmarks.py` | Python AST + tokens | 19 | 0 | 6bdc87117224 | 16dffde6a6db |
| `tests/test_cache.py` | Python AST + tokens | 47 | 0 | d7055d283ad8 | 85e066ce7550 |
| `tests/test_compiler_boundaries.py` | Python AST + tokens | 7 | 0 | 5df515d85e2d | 8dad76fb3851 |
| `tests/test_dedup.py` | Python AST + tokens | 4 | 0 | bf0d76de2c71 | 10710ac9c503 |
| `tests/test_export.py` | Python AST + tokens | 29 | 0 | db44c28dbb88 | b636f305f4dd |
| `tests/test_future.py` | Python AST + tokens | 25 | 0 | 1ee4c08a4e1c | 6b6670eefe30 |
| `tests/test_input_safety.py` | Python AST + tokens | 10 | 0 | 9f5c3f01c474 | a38cc9bf7c24 |
| `tests/test_medium_low_future.py` | Python AST + tokens | 38 | 0 | c249f4a71e1d | 33a0e1ec37e9 |
| `tests/test_medium_low_own_rules.py` | Python AST + tokens | 31 | 0 | 97cdb6181ac3 | 62c4cabebcee |
| `tests/test_medium_low_tools.py` | Python AST + tokens | 79 | 0 | 876422a06547 | 15af4eb01a75 |
| `tests/test_normalizer.py` | Python AST + tokens | 27 | 0 | 7c767c3b5733 | 5cdfbcf5cc0f |
| `tests/test_own_rule_false_positives.py` | Python AST + tokens | 29 | 0 | 1cea52ba40d7 | d9b55090e791 |
| `tests/test_profiler.py` | Python AST + tokens | 9 | 0 | 4c1546cd082f | 0459830ae020 |
| `tests/test_round3_future.py` | Python AST + tokens | 39 | 0 | 40d1ff13cf2b | 17d36a425711 |
| `tests/test_round3_own_rules.py` | Python AST + tokens | 39 | 0 | 3e813e02eeda | 6f0496861d09 |
| `tests/test_round3_tools.py` | Python AST + tokens | 93 | 0 | adca884e93a5 | e0cb8d9bd4fa |
| `tests/test_round4_future.py` | Python AST + tokens | 11 | 0 | 72d0be4a1480 | e790eb906853 |
| `tests/test_round4_jscpd.py` | Python AST + tokens | 20 | 0 | b42d0f78b8f6 | 9496445e6039 |
| `tests/test_round4_own_rules.py` | Python AST + tokens | 11 | 0 | 638926e8f08f | 8505867c5ac3 |
| `tests/test_round4_tools.py` | Python AST + tokens | 28 | 0 | d3231c917ec5 | bf858960db20 |
| `tests/test_round4b_jscpd.py` | Python AST + tokens | 30 | 0 | df030d75f358 | c4d7cdaa25ec |
| `tests/test_round4b_tools.py` | Python AST + tokens | 25 | 0 | 630b781a888d | d67c2a6f4822 |
| `tests/test_round4c_residuals.py` | Python AST + tokens | 37 | 0 | a91b0639892d | bc2c6b2f6f38 |
| `tests/test_round4d_jscpd.py` | Python AST + tokens | 57 | 0 | ce0948f7cd92 | 1e7ca6dc1522 |
| `tests/test_rules.py` | Python AST + tokens | 94 | 0 | f9e4c72c6992 | 46bfb8ce001a |
| `tests/test_samples.py` | Python AST + tokens | 13 | 0 | d23cd6da77a7 | 3f56cd928253 |
| `tests/test_scan_modes.py` | Python AST + tokens | 30 | 0 | 964eb060cbb8 | 5cf2554e0bf4 |
| `tests/test_scanner.py` | Python AST + tokens | 12 | 0 | db374a0ea85b | c42a7d6b987a |
| `tests/test_server.py` | Python AST + tokens | 28 | 0 | 1586dd9b2bb7 | 12e4f344af9c |
| `tests/test_server_phase13.py` | Python AST + tokens | 35 | 0 | 1297f9e730c3 | e90099f9d52d |
| `tests/test_speed.py` | Python AST + tokens | 32 | 0 | 3be8e423f91e | e674bb85fbd6 |
| `tests/test_store.py` | Python AST + tokens | 6 | 0 | 6778a30166ec | 0a2a1514d42c |
| `tests/test_streaming.py` | Python AST + tokens | 25 | 0 | 1866c7873c18 | d6d3ce46d9ff |
| `tests/test_tool_false_positives.py` | Python AST + tokens | 51 | 0 | aa4b279abe2c | d15a38d386e7 |
| `tests/test_tools.py` | Python AST + tokens | 3 | 0 | 6a7e5e0b849d | e271c34fa03f |
| `tests/test_tools_phase7.py` | Python AST + tokens | 25 | 0 | be2c74e20eb4 | 17d2db7aeaf6 |
| `tests/test_vendored.py` | Python AST + tokens | 18 | 0 | 394d7e1d4872 | 9fe628b78e9c |

Rebuilt artifact digests

~~~text
b288da54c8888e1d3039634536fa5e26691f34295624b147ced3c92c3c904ab3  index-BWSfgJrn.js
2eeef0a42b0a5ebbbac2cb2d48e80be1990f4ce9489b7114d1437e3178bfcfb8  index-CWo0_ySX.css
~~~


## 5 · Known limitations

- Type compatibility, target IR, optimization of submitted code, register allocation, target emission and execution are absent. The lexical helper is a separate demonstration.
- Language coverage varies. Python reports B1 on an undefined variable. The tested JS reference and zero divisor produced no equivalent built-in diagnosis. Java and Go lack live outdated-version clients.
- The Quick-to-Standard comparison intermittently disagreed about moment usage under parallel load. The isolated retry and final complete run passed. The original cancellation and finding-order races are documented under test history.
- Treat local directories as live sources. The CLI uses the original directory directly. Use a ZIP or disposable copy for edits. Dependency and advisory queries can contact external services.
- Windows denied creation of a test symlink. Historical VM benchmarks, every 3D interaction, every fix type and the full legacy dashboard workflow were not reproduced. Current advisories and severity distributions can drift.
- Vite reports a large JavaScript chunk. Lint findings and FastAPI/Starlette deprecation warnings remain. The HTML guide is offline. Full scans may need network access.

[Demo script and viva](demo.md) · [Offline guide](project_explained.html)
