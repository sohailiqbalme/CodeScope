# CodeScope — Changelog

History of the build, the test rounds, and the fixes. The README describes
the project as it is now; this file records how it got there.

## 2026-12-24 — MIT open-source license

CodeScope is now released under the MIT License (`LICENSE`, copyright
2026 Farhan Abid, Sohail Iqbal, and M. Adeel Tariq), as instructed for
submission with the utility's public hyperlink
(https://github.com/sohailiqbalme/CodeScope). Added
`THIRD_PARTY_NOTICES.md` crediting the eight external tools CodeScope
runs as separate local programs, with their versions and licenses
(including the Semgrep rules note: registry rules are not bundled,
they download to the user's machine). README gained a short License
section. Verified on the merged self-scan-accuracy head (`58b182d`)
before licensing: full suite **814 passed**, samples Standard
**13/8/15** unchanged. Docs-only change; no code behaviour changed.

## 2026-12-12 — Audit round 4d: siftly jscpd churn fixed

Re-scan after round 4c (same tree): 281 → 278 findings,
Critical 0, High 0, Medium 59, Low 219, no warnings; the
named 4c residuals resolved, but 4c side effects needed one
narrow pass, each change pinned both directions in
`tests/test_round4d_jscpd.py` (26 new tests) against the
target shape and the shapes resolved in rounds 4/4b/4c.
Classifier desyncs were the root of the understated
Mediums: bare quoted string-list entries read as import
paths (mirrored known-ids data ate the constants+effect
unit), call chains/openers read as bare signatures and an
arrow-IIFE opener started a declaration continuation over
its body (in-flight-cache and submit-handler bodies read
as declaration). Small argument/prop units (≥2 identical
argument lines carrying real values in a 4–8-line clone at
ratio ≥0.85) restore at Low — a create_user call, a
QualityFlag construction, an ErrorState prop block — while
the same-name passthrough kwargs tail and import+`_utc_now`
still drop; a JSX button unit with an asymmetric style
prop restores at Low, closing-tags-only still drops.
Severity: the dense-unit path no longer earns Medium
spread over ≥7 regions (the resurfaced effect-cleanup
frame cluster is Low once; pill-row pair stays Medium),
and small-logic density counts identical executable lines
(dense unavailable-branch/error-handler clones Medium;
simple wrappers and the request helper stay Low).
Clustering: tiling is near-contiguous only and containment
is textual, so a distinct-text submit handler inside a
style cluster's spans survives while same-text fragments
dedup; a cluster anchored on a small fragment re-anchors
to its substantive unit pair (verbatim StyleSheet Medium
at its own pair, fragment locations pruned). Full suite
**789 passed** (was 763); samples Standard **13/8/15**
unchanged. Local commits only — not pushed; re-scan of the
audited repo is Sohail's call after the report.

## 2026-12-12 — Audit round 4c: final siftly residuals fixed

Final re-scan after round 4b (same tree): 292 → 281 findings,
Critical 0, High 0, Medium 63, Low 218, no warnings. The
remaining residuals fixed by universal mechanism, each pinned
both directions in `tests/test_round4c_residuals.py` (19 new
tests), no check deleted: Biome missing-dependency now parses
multi-line named imports, so a local function capturing only
imports + useState setters drops (capturing state/prop still
fires); jscpd classifier no longer desyncs on a block comment
inside a declaration continuation (the rest of the file read
as comment), config/data and arrow-handler openers are
declaration, and fetch-effect frame / retry-reset / generic
error-construction / bare member-return lines are idiom.
Stats gain jsx_open/config_decl/signature subcounts: a JSX
unit needs opening/attribute lines (closing-tags-only
fragments drop) and exempts the no-code-present cluster
clause when dense/near-identical, restoring pure-JSX token
field/button and retry-button clones at Low; a config/style
surface unit restores at Low; mirrored-API requires signature
lines, so a kwargs call tail drops; a small fragment with at
most one identical executable line drops in any number of
regions (import + `_utc_now`), while the error-class unit
with ≥2 keeps once at Low. Severity: a large identical
declaration/config surface stays Medium with a few code-shaped
lines (code ≤ max(2, declaration/8) — theme tokens and a
verbatim ~46-line StyleSheet block Medium, single-button
style and small type/ORM surfaces Low/dropped), and the
dense-unit path requires ≥4 code lines or a JSX unit, so
fetch-effect frame clusters and simple API wrappers are Low
while error class, pill-row, mirrored constants+effect and
submit logic stay Medium. Full suite **763 passed** (was
744); samples Standard **13/8/15** unchanged. Local commits
only — not pushed; re-scan of the audited repo is Sohail's
call after the report.

## 2026-12-12 — Audit round 4b: siftly re-scan residuals fixed

Re-scan after round 4 (same tree): 360 → 292 findings,
Critical 0, High 0, Medium 61, Low 231. Residual
false/wrong-severity findings fixed by universal mechanism,
each pinned both directions in `tests/test_round4b_*.py`
(32 new tests), no check deleted: Semgrep len-all-count now
scans the full parenthesised `len(...)` expression by paren
balance (multi-line INSERT…RETURNING counting drops; plain
`len(query.all())` and a neighbouring `.returning(` still
fire); Biome missing-dependency drops only when proven —
unmemoized local function capturing only stable bindings
(imports/module scope/setters/refs; capturing state/prop/
derived or useCallback still fires) and i18n `t` with
`i18n.language` already in deps (prop `t` still fires);
dynamic `role={...}` suppresses an aria finding only when
the expression evidences a supporting role, so a bare
passthrough with aria-selected fires again. jscpd:
declaration-call continuations (mapped_column/Column/
__table_args__/StyleSheet.create arguments), hook/framework
bindings, dunder config, listener registration and bare JSX
attributes classify as declaration, super()/t()/active-guard
as idiom; cluster drops by substance not ratio (no identical
logic, field-declaration-dominated ORM/type surface, small
idiom fragment) with exemptions keeping JSX form-field/
button units, mirrored-API methods, error-class boilerplate
clusters (once at Low), large declaration and config/data
surfaces; severity recalibrated to exact-common substance +
density (substantive ≥8 code at ratio ≥0.4 and ≥half
identical, absolute ≥15 code, dense ≥15-line unit at ratio
≥0.7, small-logic and large-declaration paths — full scale
in DESIGN.md), so scaffold-heavy spans are Low and dense
copied units Medium. Full suite **744 passed** (was 712);
samples Standard **13/8/15** unchanged. Local commits only —
not pushed; re-scan of the audited repo is Sohail's call
after the report.

## 2026-12-12 — Audit round 4: own-project (siftly) false positives fixed

Same method on Sohail's own FYP repo (read-only; 360 findings
verified line by line: 264 true, 76 false, 16 wrong-severity,
4 duplicate; all 5 High false or overstated). Universal
root-cause fixes only, each pinned both directions in
`tests/test_round4_*.py` (35 new tests): B4 distribution→import
alias gap (argon2-cffi provides `argon2`, submodules included);
valid TS `importOriginal<typeof import(...)>()` generic calls
no longer false SYNTAX (bundled grammar limitation, blanked
length-preservingly like `export type *`); Semgrep mechanism
checks (redacted/deleted credential and numeric token-count
logs are not disclosure — logging the credential itself still
fires; INSERT…RETURNING row counting is not `len(QUERY.all())`);
Ruff severity by rule-code family (style/format families Low,
correctness/security keep Medium/High); Trivy DS-0002 root-user
capped Medium (container hardening, still reported; DS-0026
unchanged Low); Biome `useExhaustiveDependencies` extra-trigger
deps dropped and `eslint-disable react-hooks/exhaustive-deps`
suppressions honoured (missing deps still fire), a11y context
mechanisms (skip link with in-file target, labelled
`role="region"` scroll region, dynamic `role={...}`, raw text
inside a `*Text` wrapper), and the complexity category capped
Low so `noImportantStyles` cannot escape its siblings; jscpd
substantive-line classifier now excludes declaration/config/
signature/JSX-frame/import lines (large identical
declaration/config surfaces still report at Medium), severity
scales by exact-common lines with a minimum exact-overlap
ratio for Medium and honest exact line counts, and
boilerplate-shape duplicates cluster instead of pairwise
re-reporting; F1 recognises workspace-internal packages
(workspaces field, pnpm-workspace, `packages/*/package.json`)
and skips registry checks for them without the misleading
offline warning (external deps still checked; a spec excluding
the local version stays registry-checked). Untouched as
verified true: Biome organizeImports Low, Lizard, F1 findings.
Full suite **712 passed** (was 677); samples Standard
**13/8/15** unchanged (sample-python severity split Medium
4/Low 2 → 2/4 from the Ruff style-family Low mapping: F401,
SIM115). Local commits only — not pushed; re-scan of the
audited repo is Sohail's call after the report.

## 2026-12-12 — 10-repo audit round 3: fresh repos, false Criticals fixed

Same method on 10 never-tuned repos (starlette, attrs, koa, lodash,
got, chi, rack, guzzle, serilog, jackson-core): every finding at
every severity verified at its real file:line. Before: 5,984
findings including **8 false Criticals and 1 wrong-severity High**
(rack fixture SYNTAX + Rails rules on non-models, got
`export type *` parser rejection, chi `path.Clean` routing,
guzzle dev Dockerfile), plus false Medium/Low from vendored/
fixture linting, jscpd docstring clones, `_examples/` context,
own-rule scope gaps, F1 location/usage errors — and a silent
Biome OOM on lodash reported as a clean scan. After universal
root-cause fixes and re-verification: **zero false findings on
all 10 repos except 11 documented-class Low test writes on chi**;
Biome now completes on lodash; tool failures surface as warnings
+ skipped checks, never silent; Trivy offline fallback on
registry 429. Original 6 audit repos re-scanned with no
regression (Critical/High 0 false, documented leftovers
unchanged). Full suite **677 passed** (was 534); samples 13/8/15.
Full audit: `codescope-10-repo-audit-2026-12-12.md` in the goal
files; raw evidence under `~/workspace/audit-2026-12-12/ten-repo*/`.

## 2026-12-12 — Medium/Low audit round 2: 6,115 findings verified, flat Medium fixed

Same 6 repos, same method as the Critical/High round, applied to
Medium + Low: every one of the **6,115 Medium/Low findings**
(788 Medium, 5,327 Low) was verified at its real file:line.
Only **5,177 were true at the stated severity — 291 false, 525
real-but-overstated, 122 duplicate**; just 130 of 788 Mediums
were honestly Medium. Critical/High stayed **0** on all six
throughout. Full audit:
`codescope-medium-low-audit-2026-12-12.md` in the goal files;
raw evidence under `~/workspace/audit-2026-12-12/medium-low*/`.

Root causes: Biome style/idiom rules at Medium plus proven-false
idioms ('use strict' in CommonJS, safe
`Object.prototype.hasOwnProperty.call`, CJS export assignment);
jscpd flat Medium with pairwise/fragment re-reporting and
comment-only clones; Lizard flat Medium for any CCN > 15 with
no test-context cap; F1 reading version ranges as exact pins
("jinja2 pinned at 2" for `>=3.1.2`), ignoring dev/test/docs
scope, and stale-at-latest Mediums; Semgrep cookie/response-
write/path-traversal mechanism false positives and duplicate
insecure-HTTP rules; own rules R3 (module namespaces), R10
(own /api/v1 routes), R5 (default-parameter use), B5 (no
context cap); leading-dot paths mangled (`.github` → `github`)
and untruthful cap labels.

Fixes (universal rules only; severity now scales with
substance — jscpd substantive/identical lines + clustering,
Lizard CCN 16–19 Low / ≥20 Medium, Biome named style rules
Low, F1 spec/scope/stale honesty, own-rule context caps;
design in DESIGN.md, both-direction regression tests in
`tests/test_medium_low_*.py`).

After (final re-scan + re-verification): flask 190 all TRUE,
httpx 55 all TRUE, gson 68 all TRUE, echo 65 all TRUE, express
3,832 with 3 documented Low leftovers, axios 1,466 with 3 false
(all documented; final confirmation scan run 2026-12-12 on
Sohail's go-ahead after a system check had blocked it twice —
diff vs first after-scan is exactly the two later fixes).
Medium counts: flask 90→39, httpx 41→5, express 137→1, axios
338→13, gson 120→18, echo 62→26. Full suite **534 passed**
(was 361). Samples unchanged 13/8/15 (sample-python split
Medium 5/Low 1 → 4/2 under the Lizard scale).

## 2026-12-12 — False-positive audit: 694 Critical/High on 6 fresh repos, 0 true

Six fresh, well-known open-source repos were scanned in Standard mode
and every Critical/High finding was verified line by line at its
file:line: Flask (Python), httpx (Python), Express (JavaScript),
axios (JavaScript/TypeScript), Gson (Java) and Echo (Go). Before the
fixes they reported **694 Critical/High findings** (451 Critical,
243 High); verification found **0 true at the stated severity, 351
false, and 343 real observations at the wrong severity**. Gson was
already clean (0 Critical/High). Full audit trail, per-repo tables
and root-cause examples:
`codescope-false-positive-audit-2026-12-12.md` in the goal files;
raw evidence (summary/verdicts JSON, scan DBs, logs) under
`~/workspace/audit-2026-12-12/<repo>/` and `<repo>-after/`.

Root causes, by count: Biome severity flattening (328 — Biome
"error" mapped to Critical, so import sorting and style lints were
Critical); own rule R1 not knowing JS built-in globals (99 false);
own rule B4 ignoring declared dependencies in manifests (81 false);
Semgrep security rules firing on test/example data and on other
languages' files (119 false); dependency advisories ignoring
dependency scope, duplicating across OSV/Trivy and within OSV
(alias ids), and reporting scanner-resolved versions pinned nowhere
in the repo (46); secret scanners flagging test fixtures and docs
examples (10); own rules R2/R8 (11 false — JSDoc-optional parameters,
English docstrings parsed as SQL).

Fixes (universal rules only, nothing hard-coded to the audited
repos; production-code detection undiminished, pinned by
both-direction regression tests):

- `1ee6871` own rules: manifest-aware B4 (pyproject/requirements/
  lockfiles incl. nested examples, aliases, transitive deps),
  SQL-shape R8 (skips docstrings), complete JS globals for R1,
  local/JSDoc-aware R2. `tests/test_own_rule_false_positives.py`.
- `2e0c826` external tools, all in the normalizer choke point (tools
  run unmodified, no shipped tool configs): Biome severity by rule
  category (assist Low, lint Medium at most, security High at most,
  parse Critical) plus proven-false idiom drops; test/fixture/
  example/docs path context caps Semgrep/secret/Biome/Trivy
  findings at Low with a label; Semgrep language-scoped rules only
  on that language's files; published sample secrets dropped,
  placeholders capped, same secret canonicalised across tools for
  dedup; dependency scope read from the repo's own manifests
  (runtime full, dev Medium, test/docs/example Low, Go
  indirect/test-only Medium, unknown fail-open full); phantom OSV
  versions (exact-pinned in no manifest) dropped; OSV advisory
  groups collapsed and OSV/Trivy canonicalised to dedup; F1 capped
  by dependency scope. `tests/test_tool_false_positives.py`.
- `8279ae2` design documented in `DESIGN.md` ("External-tool
  severity & context"); sample-deps expectation updated (below).
- Follow-up found in final verification: the Semgrep language scope
  silently dropped `javascript.*` rules on JS template files
  (`.ejs` — Express `examples/auth/views/login.ejs:5`, a real
  explicit-unescape finding, vanished at every severity instead of
  being capped). Template extensions that embed the language
  (EJS/Handlebars/Pug/Nunjucks for JS, Jinja, JSP, Razor, PHTML)
  now count as that language; the finding returns capped at Low in
  example context and at full severity in production views.
  Regression test in `tests/test_tool_false_positives.py`.

After state: all six repos re-scanned at the same HEAD as before —
**Critical 0 / High 0 on every repo** (Flask 354 → 214 findings,
httpx 133 → 69, Express 4,136 → 4,050, axios 1,619 → 1,568, Gson
124 → 124, Echo 102 → 89; the Express total predates the EJS fix
above, which adds back exactly that one Low finding — verified by a
targeted Semgrep + normalizer run on the real file, not a full
re-scan). Full test suite: **361 passed, 0 failed, 0 skipped**
(`.venv/bin/python -m pytest tests/ -q`, tools verified present:
trivy 0.76.2, gitleaks 8.30.1, biome 2.6.9, jscpd 5.4.3,
osv-scanner 2.7.1, semgrep 1.187.0, ruff 0.17.6, lizard 1.26.1).

Sample counts (real Standard-mode runs): sample-python **13**
(0 Critical / 7 High / 5 Medium / 1 Low, unchanged), sample-js
**8** (0/2/5/1 — organizeImports Critical → Low), sample-deps
**59 → 15** (1/8/5/1; Quick 5 → 3). Why sample-deps dropped:
dependency findings 49 → 7 (OSV's 42 were 21 advisories × 2 alias
ids; 12 phantom scanner-resolved-version groups dropped; the 7 real
pinned advisories reported by both OSV and Trivy now dedup to one
each) and own rules 10 → 8 (two B4s were declared packages —
`nose`/`pycrypto` in requirements.txt — still flagged R9
deprecated). Every planted error is still found.

Honest limitations are recorded in the audit file: Medium/Low
findings were not re-verified line by line; the context cap is a
severity cap by path, not a proof a test/example finding is
harmless; transitive-dependency scope is exact only where the
lockfile carries it (uv.lock reachability, package-lock dev flags)
and fails open to full severity elsewhere; dropping phantom
versions also drops a transitive version forced by a pinned
parent's metadata when no repo manifest pins it (committing a
lockfile makes it reportable again).

## 2026-12-02 — Result export: PDF / JSON / CSV / Markdown

Sohail: "no option to export result in proper format". There was none —
no export anywhere in the backend or the frontend. Now the Results
screen has an **Export** button with all four formats, backed by
`GET /api/scans/{job_id}/export?format=...` (`codescope/exporter.py`,
new; `codescope/server.py` — the results builder was factored out of
the results endpoint so export and screen can never disagree).

- **PDF** (ReportLab, pure Python — `reportlab==5.1.3` added to
  requirements.txt): printable landscape-A4 report — title, project,
  scan ID, date, mode, files, summary, breakdowns by severity /
  category / tool / rule, then the full findings table with wrapped
  text and repeating headers, so long tables paginate instead of
  clipping. Severity words are coloured.
- **JSON**: complete machine-readable result (metadata, summary,
  breakdowns, every finding with all fields).
- **CSV**: one row per finding, UTF-8 BOM so Excel opens it with the
  right encoding.
- **Markdown**: same sections as the PDF, readable on GitHub or pasted
  into a document.
- The export respects the Results screen's filters (`severity`, `tool`,
  `rule`, `search` parameters): a filtered export holds only the
  findings shown and says so in the file (and in the filename for CSV,
  which has no header section). Filenames are
  `codescope-<project>-<scan-id>[-filtered].<ext>`. Only finished
  scans export; unknown jobs (404), unfinished/failed jobs (409) and
  unknown formats (400) get the structured `{error, detail,
  what_to_do}` error. The 3D view and legacy Streamlit app are
  untouched — the 3D completion screen links to the Results screen,
  where the button lives.
- Verification (all by running): every format downloaded through the
  real API for sample-python (13 findings — JSON/CSV/Markdown/PDF all
  match the results endpoint) and for a real GitHub project
  (sindresorhus/is, 72 findings — same match); the PDF was opened and
  its text checked (title, a real finding message, 3 pages for the
  sample, 6 for the GitHub project). The Export button was driven in
  a live browser (Playwright): menu lists all four formats, PDF and
  JSON actually download with the right filenames, zero console/page
  errors. Two things the browser check caught: the app stays on Live
  3D after a scan (results need the "View results" click — the check
  script, not the app, was wrong) and the first server died mid-scan
  because another agent had started its own server on the same port —
  the re-run used port 8124. New tests: `tests/test_export.py` (16
  tests — one per format, filtered export, the three error cases,
  plus exporter unit tests).

## 2026-12-02 — T3 gap closed (syntax-error file's AST stage) + AST secret redaction (T4)

Two gaps from the 3D integration test matrix, both verified end-to-end
through the live API before and after.

**T3 — a syntax-error file's AST stage now reports failed.** A file
with a syntax error already got its Critical SYNTAX finding with the
real error and line, but its per-file stage status stayed
"completed" for every stage — the 3D view could not show it failed.
Root cause: `scanner._publish_file_stages` only failed the AST stage
for unreadable files; syntax-error files were not in that set. Fix
(`codescope/scanner.py`): the stage publisher takes the files
carrying a SYNTAX finding and fails their AST stage with the real
parse error and line number, no later stage events — derived from
the findings themselves, so reused files with a cached SYNTAX
finding report failed too, a Tree-sitter tooling gap (which emits no
SYNTAX finding) is never marked failed, and the warm whole-scan
reuse path reads the reused scan's SYNTAX findings for the same
result. Finding counts, severities and the SYNTAX finding itself are
untouched (T3 project still 6 findings, 1 SYNTAX). New tests:
`test_syntax_error_file_fails_ast_stage` and
`test_syntax_error_file_still_fails_on_warm_rescan`.

**T4 — the AST endpoint leaked raw secret values; now redacted.**
Re-running T4 with the tools reinstalled (Gitleaks fires the
GitHub PAT, Trivy 5 CVEs on requests 2.19.1, Semgrep eval +
shell=True, F1 outdated — 10 findings) showed the security station
working, but the AST Explorer endpoint served every string constant
verbatim: the AWS key, the GitHub PAT and a short hardcoded password
all came back in the AST JSON. The findings were redacted; the AST
was not — `_ast_python_to_dict` returned Constant values raw and
`_ast_js_to_dict` returned leaf text raw. Fix
(`codescope/server.py`): string literals are masked to "[REDACTED]"
when the value looks like a secret by shape (known secret prefix
such as AKIA/ghp_/sk-, or a long mixed token) or is assigned to a
secret-named target (password / token / secret / key / ...), in both
the Python and JS builders (Tree-sitter splits "..." into a
`string_fragment` leaf — that was a real miss found by the first
failing test run). Ordinary strings (URLs, labels, numbers) pass
through untouched. Verified live: the three planted secrets are
absent from the AST JSON and from every other API output (findings,
state, events, file details, semantic, findings/query); the AST
serves "[REDACTED]" x3 plus the ordinary strings. Residual gap,
recorded honestly: a short secret inside a dict literal under a
secret-named key is only caught when its shape matches — the
name rule covers Assign/AnnAssign, not dict values. New test:
`test_ast_endpoint_redacts_secret_values` (Python + JS).

## 2026-12-02 — Fixed the 4 failing backend tests (environment, not code)

The full suite showed 4 failures (`test_scan_emits_performance_report`,
`test_quick_then_standard_cache_isolation`,
`test_mode_persisted_and_shown_in_api`,
`test_partial_findings_grow_during_real_scan`). Diagnosis, one test at a
time: all 4 were the same root cause — the 5 system-level tools (Trivy,
Gitleaks, Biome, jscpd, OSV-Scanner) had been wiped from this VM by a VM
replacement, so scans ran with those tools skipped and tests asserting
absolute finding counts failed (e.g. sample-js Standard expected 8, got
4 with Biome missing; sample-deps Standard expected 59 with OSV 42 +
Trivy 7, and the profiler test missed its `normalize_trivy` stage).
No code bug, no stale test: the expectations were right and the
environment was broken. Fix: reinstalled the pinned versions with
`~/workspace/repro/install-tools.sh` (Trivy 0.76.2, Gitleaks 8.30.1,
Biome 2.6.9, jscpd 5.4.3, OSV-Scanner 2.7.1 — all version-verified
after install). The venv tools (Semgrep, Ruff, Lizard) had survived.
Prevention: new `require_all_tools` fixture in `tests/conftest.py`,
applied to exactly those 4 tests — it checks the scanner's own binary
resolution and fails fast naming the missing tools + the reinstall
script, so the next VM wipe is a one-line diagnosis instead of a
confusing count mismatch. The 4 tests pass together and each passes
standalone. Sample counts unchanged (Standard 13/8/59,
Quick 12/7/5); apply + rescan on sample-python still resolves 1
finding (13 → 12). Full suite after the fix: 288 passed, 0 failed,
1 warning in 609 s (was 279 passed / 4 failed / 5 skipped).

## 2026-12-02 — 3D frontend: React + Three.js live view (Worker B)

React half of the 3D Live Analysis view, built on the Worker A backend
(commit `c61af66`). Local work only, no push. `app.py` untouched. New
dependency: `three` 0.187.0. Commits: `0a6275a` (API client +
`useLiveScan` hook) and `ecf1a58` (scene + deep views + navigation).

- **Live 3D scan view** (`frontend/src/components/three/LiveScene.tsx`,
  `frontend/src/components/LiveScanScreen.tsx`): six stations with live
  status/counters, one InstancedMesh particle per file (queued blue,
  discovered cyan, processing yellow, completed green, failed red,
  finding-bearing purple, **cached teal**, partially-revalidated
  amber), clustering past 400 files, orbit camera + six presets,
  toggles, full-screen and low-power modes, station/file/cluster
  detail panels, activity feed (latest 20 events, 7 filters),
  weighted progress bar with a visible percent, verification
  second-pass banner. Connection is cursor polling via
  `frontend/src/live.ts` (`useLiveScan`: 750 ms events,
  5 s state reconcile, refresh recovery from the persisted log).
- **Deep views in the existing nav** (Scan | Live 3D | Findings | AST
  Explorer | Semantic Network | Performance): AST Explorer (real
  trees only), Semantic Network (real symbol graph + flags),
  Findings view with Propose → Approve → Apply → Verify, Performance
  Dashboard from the recorded profiler data. The old
  `ProgressScreen.tsx` is deleted; the live 3D screen is the progress
  screen now.
- **Two bugs found by the live-browser verification and fixed**:
  (1) the approve endpoint returns the fix record bare, not wrapped
  in `{fix: ...}` — the UI stored `undefined` and every workflow
  button stayed disabled after Approve (`api.approveFix` now
  normalises both shapes); (2) a verification rescan's finding
  events added to the first pass's totals (header briefly read 24
  findings for a 12-finding scan) — the event reducer now resets
  only the finding-derived counters at a scan boundary. Both
  re-verified end-to-end in a real browser.
- **Visual fixes from the screenshots**: station labels overlapped at
  the Full view (sprites wider than the station spacing) — now
  staggered at two heights and narrower; the overall percent is now
  shown as text next to the bar; the Findings table file column no
  longer wraps short names across lines.
- **Live-browser verification (headed Chrome under Xvfb — headless
  Chrome cannot screenshot a WebGL canvas)**: input, mid-scan 3D
  (pallets/click, 103 files), refresh mid-scan (same job id, scene
  recovered, no duplicate worker), cancel (API status `cancelled`),
  sample-js full scan + results/Findings/AST/Semantic/Performance
  views, 502-file ZIP (T9), syntax-error file + fake-secret file
  (T3/T4: fake key/secret never appear in the UI), full fix workflow
  (T8: Propose → Approve → Apply → Verify → `resolved`). Zero
  console errors, zero page errors, zero failed requests across all
  runs.
- **Test suite**: 279 passed, 4 failed, 5 skipped (two runs, same 4).
  The 4 failures are pre-existing backend tests, present before this
  track and untouched by it (frontend-only changes):
  `test_profiler.py::test_scan_emits_performance_report` and
  `test_scan_modes.py::test_quick_then_standard_cache_isolation`,
  `test_mode_persisted_and_shown_in_api`,
  `test_partial_findings_grow_during_real_scan`. (Worker A's entry
  below claims the suite was green — it was not on this machine; the
  same 4 fail on a clean checkout of `c61af66`.)
- **Known limitations / open items**: (a) a file with a syntax error
  is reported by the backend as a Critical SYNTAX finding + AST
  `has_error`, but its file stage stays "completed" — the UI shows
  the finding and error text instead of a failed stage (backend gap,
  Worker A); (b) on this VM, gitleaks/trivy/biome/jscpd/osv are not
  installed, so those tools report "skipped" and secret scanning
  could not be exercised end-to-end (T4 partial — no secret value
  was exposed anywhere); (c) the built JS bundle is ~924 KB and Vite
  warns about the chunk size (code-splitting the 3D view is open);
  (d) `npx tsc --noEmit` is a no-op here — the real typecheck is
  `tsc --noEmit -p tsconfig.app.json`.

## 2026-12-02 — 3D backend: events + lifecycle + weighted progress + API (Worker A)

Backend half of the 3D Live Analysis view (Worker B builds the
React/Three.js frontend on top of this API). Local work only, no push.
Full suite green (270 existing + 18 new in `tests/test_3d_backend.py`).
`app.py` untouched, no frontend changes, no new dependencies, profiler
JSON schema untouched, all existing endpoint shapes unchanged (the status
endpoint gains two additive fields: `progress`, `events_last_id`).

- **Event system** (`codescope/events.py`, new): `EventManager` — thread-safe,
  buffered, persistent event log in SQLite (`scan_events`, keyed by
  `job_id` + `scan_id`, cursor `seq`). Schema
  `{scan_id, event_id, event_type, file_id, file_path, language, stage,
  status, timestamp, metadata}`; deterministic `event_id` + `INSERT OR
  IGNORE` = idempotent re-publish. Events are published as work actually
  happens: scan lifecycle + stage transitions from the server's progress
  callback, tool events from `on_tool_event`, per-file discoveries and
  lexical/AST/semantic completions from a new optional
  `scanner.scan(..., on_event=None)` hook, and `finding_detected` /
  `duplicate_finding_removed` from a new optional `FindingWriter(...,
  on_finding=None)` hook fired on flush with real row ids. Finding-event
  metadata never carries message/fix. Flushing an event also upserts the
  materialised `scan_stages` / `scan_files` / `scan_tools` rows.
- **Connection choice: cursor-based polling, not SSE/WebSocket** — the API
  was already poll-based, the server has no streaming plumbing, and a
  cursor replay (`GET .../events?after=0`) gives refresh recovery for
  free. Documented in DESIGN.md.
- **Schema fast path** (`codescope/store.py`): `init_db` /
  `ensure_jobs_table` / `ensure_cache_tables` used to run the full
  SCHEMA script + migrations on *every* database open — every server
  request, every event flush — taking a write lock each time and
  starving the scan writer under polling load. They now check
  `_schema_current` / `_cache_schema_current` first (version record +
  tables present) and return after cheap reads; the full script runs
  only on a fresh or pre-v4 database. A v3 database still migrates
  to v4 with all history preserved (covered by the migration test).
- **Self-deadlock fix in the finding hook** (found by the
  fix-workflow test, diagnosed with a faulthandler thread dump):
  the `FindingWriter.on_finding` hook fires *inside* the writer's
  flush transaction, before its commit — and the hook published a
  finding event whose flush needed the same database's write lock,
  so each finding blocked up to the 30 s busy timeout and the
  writer could never commit; verification rescans stalled forever
  (`verification_running` past 180 s). Finding events now publish
  buffered-only (`auto_flush=False`, carried through the scanner
  hook payload) and flush with the next publish from a safe context
  or at scan end; event connections also use a short 5 s busy
  timeout so a flush fails fast and retries instead of stalling.
  The fix-workflow test went from failing at 180 s+ to passing in
  ~20 s.
- **Event flush retries instead of dropping** (`codescope/events.py`):
  a flush that fails (e.g. transient "database is locked") re-queues
  its batch for the next flush (capped at 5,000 buffered events) —
  the rollback undoes the whole batch, so nothing is double-written
  and the refresh-recovery log gets no holes. Covered by a unit test
  that fails the first insert and checks both events land on retry.
- **Status endpoint gains `scan_id`** (additive, `None` while
  queued): the findings query and event stream correlate with the
  stored scan without a second lookup. The `test_server.py` module
  fixture's exact-shape assertion now includes the three additive
  3D keys (`progress`, `events_last_id`, `scan_id`).
- **Weighted progress** (`codescope/progress.py`, new): Discovery 10,
  Lexical 10, AST 15, Semantic 20, Security 20, Quality 15,
  Normalization 10 (configurable, must sum to 100). Security and quality
  run in parallel during the tools track (the server tracks a set of open
  stages). Lexical has no real stage in the pipeline — it mirrors the AST
  stage with a note. Running = a real fraction only when a real metric
  exists, else `indeterminate: true`; failed stages contribute 0 and are
  listed; ETA only with ≥5 completed files and a measured average file
  duration, else null. Two bugs found by the tests and fixed in this
  round: no scanner stage ever opened the quality stage (progress stuck
  at 85% on a finished scan), and warm-reuse scans never reported their
  later stages (the scanner now reports the reused stages through the
  progress callback).
- **SQLite schema v3 → v4** (`codescope/store.py`): new tables
  `scan_events`, `scan_stages`, `scan_files`, `scan_tools`,
  `fix_records` (+ indexes on scan_id, event_id/file_id, timestamp,
  finding/job lookups); migration preserves ALL history (version record
  is now an UPSERT, so a v3 database moves to '4' in place); crash
  recovery marks open stages failed with `server_restarted`.
- **New API** (all additive): `GET .../events` (cursor stream),
  `GET .../state` (refresh-recovery snapshot: job + weighted progress +
  file inventory with per-stage statuses and cache states + tool
  statuses + counts + fixes; synthesised for pre-v4 jobs),
  `GET .../files/{path}` (details + processing history),
  `GET .../files/{path}/ast` (real Python `ast` / Tree-sitter, capped
  5,000 nodes / depth 200), `GET .../semantic[?file=]` (nodes/edges/flags
  from a fresh symbol-table build; classes from a light AST pass),
  `GET .../findings/query` (severity/category/tool/language/file/q
  filters, redacted), and the fix workflow `GET .../fixes`,
  `POST .../fixes/{i}/propose|approve|apply|verify` (Pending Approval →
  Approved → Applied → Verification Running → Resolved/Unresolved/Failed,
  reusing `fixer` + `scanner.rescan` on the working copy only).
- **Secrets**: Gitleaks values are already stripped by the normalizer;
  the new endpoints additionally scrub secret-shaped values from
  message/fix and mask long bare tokens in fix previews. A test plants a
  fake secret in a finding row and proves it never leaves the server.
- **Known limits (honest)**: cancel still discards partial *finding rows*
  by pre-existing tested design (`FindingWriter.discard`) — the event log
  (incl. `finding_detected` summaries) and stage/file state are what is
  preserved. Warm-reuse scans emit no finding events (counts are
  reconciled from the store). The AST endpoint re-parses on demand; the
  semantic graph rebuilds the table per job (cached in memory only).
  Worker B still needs: the React/Three.js scene, navigation, activity
  feed, AST Explorer / Semantic Network / findings views, and the
  fix-and-verify UI on top of these endpoints.

## 2026-12-02 — Speed programme Phases 16 + 17 (benchmarks, accuracy, final report)

The last performance worker: repeatable multi-size fixtures, a
12-scenario benchmark matrix, the ground-truth invariant proved (and
its one real-world exception named), an accuracy matrix, and the final
report. Full suite green (270 tests: 263 existing + 7 new in
`tests/test_benchmarks.py`). No production code changed in this phase
— only tests, docs, and the benchmark drivers in `~/workspace/repro/`.

- **Fixtures** (`~/workspace/repro/`): `gen_synth.py` (seed 42) at 113 /
  513 / 1,013 / 5,053 files; `gen_multilang.py` (Python + JS + TS + Go,
  143 files, with requirements.txt, package.json, go.mod);
  `accuracy-spot/` (one crafted case per finding type) and `edge-cases/`
  (invalid syntax, binary files, vendored path + header, UTF-8, missing
  dependency).
- **12 scenarios** (`bench-v6.py`, Standard unless noted): cold, warm
  (= no-change incremental), 1-file, 1%, 10%, deleted, renamed,
  manifest, tool-version (simulated fingerprint bump), ruleset
  (simulated banned-function addition), offline (dead proxy +
  `CODESCOPE_OSV_OFFLINE=1`), Quick cold. Ground truth is a clean full
  scan of the same mutated copy; parity is the SHA-256 of the sorted
  finding-key list. Full matrix on 113/513/1,013/143 files; core on
  5,053; full matrix on 10,101 (the driver ran the whole matrix there
  despite `--scenarios core` — the flag was computed but never used to
  gate the list; fixed the same day).
- **Measured "after" numbers (venv python — see the interpreter note
  below):** 1,013-file cold 156.7 s / 338 MiB / 16,404 findings, warm
  1.3 s; 5,053-file cold 173.3 s / 1,225 MiB / 68,152, 1-file change
  38.5 s; 10,101-file cold 286.7 s / 2,861 MiB / 129,542 findings
  (identical finding-key SHA to Worker 5), warm 21.2 s, 1-file 140.3 s.
  Cold times vary run to run (114–157 s at 1,013 files) because the
  live PyPI/npm lookups dominate — CPU time is 3–9 s on a cold scan.
- **Ground-truth invariant: holds, with one named exception.** On the
  105-dependency fixtures several bench parity checks came back FALSE
  by 2–3 findings — that is live-registry drift (a lookup timing out
  in one run and succeeding in the next changes the F1 findings; the
  scan warns about it), not a cache bug: back-to-back forensics
  (`parity-probe.py`) matched exactly, 0 differing findings, on both
  the multi-language fixture and the 113-file fixture. The one
  systematic FALSE is offline-by-design (a cached online result vs a
  fresh offline scan loses exactly the 524 registry-dependent
  findings). A tool-version bump and a ruleset edit both force full
  re-analysis (analyzed = all, reused = 0) on every fixture.
- **The interpreter matters (found and fixed this phase).** The first
  matrix was launched with the system `python3`, so B4 (missing
  import) flagged every import of a venv-only package as missing:
  +2,117 findings on 10,101 files (B4 18,136 vs 16,019; every other
  tool/rule identical). The venv re-run reproduces Worker 5 exactly.
  The bench driver now forces the venv python for workers, and the
  finding is recorded as a limitation (B4 resolves imports against
  the scanner's own environment).
- **Accuracy matrix: 19/19 checks pass** (`accuracy-check.py`):
  R1/R2/R3/R4/R6/R9/F1, OSV/Trivy vulns, Gitleaks secret firing with
  the secret value never appearing in any finding message; edge cases
  (SYNTAX, binary, vendored path + header, UTF-8, missing import/dep)
  all behave. Two fixture bugs were caught and fixed along the way
  (R3 needs a shared importer; R9 needs the package actually imported;
  Gitleaks allowlists the AWS docs-example key).
- **Samples re-verified end-to-end** (CLI + API, scan → apply →
  rescan): Standard 13 / 8 / 59, Quick 12 / 7 / 5; CLI apply of the
  Ruff unused-import fix in sample-python → 1 resolved / 12 remaining.
- **Environment fights:** the VM was replaced twice during this phase,
  wiping the system tools both times (a huge cold run reported 5 tools
  "not installed" and 17,000 fewer findings — caught by the warnings,
  tools reinstalled at the pinned versions, run discarded and
  re-done); a service restart killed the benchmark chain mid-run.
  The reinstall note is now in `SETUP.md`.
- **Docs:** README gains a Benchmarks section (measured table + the
  drift and interpreter warnings); SETUP.md gains startup/test
  commands, configuration, the schema v1 → v3 migrations, benchmark
  methodology and troubleshooting; DESIGN.md gains the Phase 16
  section; the final report is
  `codescope-speed-optimisation-report-2026-12-02.md` in the goal
  files; the evidence index is `~/workspace/repro/BENCH-INDEX.md`.

## 2026-12-02 — Speed programme Phases 12 + 14 + progressive results (scan modes, performance panel, findings as they arrive)

Three scan modes (Quick / Standard / Deep), a Performance panel on the
results screen, and findings that appear while the scan is still running.
Full suite green (263 tests: 248 existing + 15 new in
`tests/test_scan_modes.py`). Samples re-verified end-to-end, CLI and API,
scan → apply → rescan: Standard 13 / 8 / 59 (sample-python / sample-js /
sample-deps, identical to the ground truth); Quick 12 / 7 / 5 — python
loses 1 Lizard complexity finding, js loses 1 jscpd duplicate, deps loses
54 (8 F1 dependency findings + Trivy + OSV findings; only the 5 own-rule
R9/B4 findings remain).

- **Phase 12 — scan modes** (`codescope/modes.py`, `scanner.py`,
  `tools.py`, `store.py`, `cache.py`, `server.py`, `cli.py`,
  `frontend/src/`). Quick runs own rules + Ruff + Biome only and lists
  exactly what it skipped (Semgrep, Trivy, Gitleaks, OSV, Lizard, jscpd,
  dependency checks); the UI says plainly it is not a complete security
  audit. Standard is the default and reproduces current behaviour
  exactly. Deep runs everything with fresh validation: it bypasses the
  whole-scan project cache, the per-tool result caches (Semgrep, Lizard,
  Gitleaks), the OSV whole-result cache, the registry cache (fresh live
  lookups), and Ruff's persistent cache-dir; the per-file own-rule cache
  is NOT bypassed — its entries are a pure function of (content,
  config, versions), so re-parsing would give identical findings.
  Cache correctness across modes: the whole-scan cache key now
  includes the mode, and a Quick scan can never poison Standard/Deep
  results — proven by a test (Quick then Standard yields the full
  Standard finding set). Mode is a CLI flag (`--mode`, invalid mode
  rejected), an API field (`POST /api/scans` + sample, unknown mode →
  400 `invalid_mode`), and a selector on the scan input screen; it is
  persisted per scan (scans + jobs tables) and shown in job status,
  results, and the rescan (which inherits the previous scan's mode
  unless one is named).
- **Progressive results** (`GET /api/scans/{job_id}/findings?limit=&offset=`).
  The FindingWriter already streams findings into SQLite, so the new
  endpoint reads findings-so-far + severity counts from a separate
  connection (WAL) without blocking the scan; the frontend polls it
  every second during a run and shows live counts plus the first
  findings, then transitions to the full results view. Time-to-first-
  results on synth-big (Standard, via the API): first finding visible
  at **10.2 s** (237 findings in the first flush; 21,268 by 10.8 s),
  scan done at 139.1 s with 42,761 findings — 3 fewer than the CLI cold
  run's 42,764, all three F1 dependency findings, because the live
  PyPI lookups were incomplete for 4 of 105 dependencies in that run
  (the job carries the "registry checks incomplete" warning; this is
  the known live-registry drift, not a code difference).
- **Phase 14 — Performance panel** (results screen, existing design
  system, no new pages). Per scan: mode + duration + peak memory,
  cache stats (hit rate, files reused / analyzed, tool findings
  reused, warm reuse), mode coverage (what ran / what was skipped;
  Deep noted as re-validated from scratch), and the 12 longest
  profiler stages with a total. The data comes from the profiler JSON
  and the cache summary already carried on the scan result — the
  profiler schema is unchanged, and the API only ADDS fields
  (`mode`, `skipped_checks`, `full_audit`, `cache`, `performance`).

Benchmarks v5 (fresh JSONs under `~/workspace/repro/perf/synth-big-v5/`
and `synth-huge-v5/`; finding keys are exact SHA-256 sets, Standard and
Deep reproduce the v4 ground truth exactly on both datasets):

| Dataset | Run | Wall | Peak RSS | Findings |
|---|---|---|---|---|
| big (3,033 files) | cold Standard | 127.3 s | 717 MiB | 42,764 |
| big | cold Quick | 16.4 s | 514 MiB | 34,446 |
| big | cold Deep | 122.0 s | 682 MiB | 42,764 |
| big | warm Standard | 3.7 s | 33 MiB | 42,764 |
| big | 1-file Standard | 20.7 s | 483 MiB | 42,764 |
| huge (10,103 files) | cold Standard | 195.8 s | 2,893 MiB | 129,542 |
| huge | cold Quick | 77.1 s | 2,741 MiB | 110,218 |
| huge | cold Deep | 172.7 s | 2,905 MiB | 129,542 |
| huge | warm Standard | 5.7 s | 45 MiB | 129,542 |
| huge | 1-file Standard | 81.0 s | 2,501 MiB | 129,542 |

Why the counts differ: Quick is short by 8,318 on big (jscpd 7,556 +
OSV 451 + Trivy 237 + F1 74) and 19,324 on huge (jscpd 18,562 + OSV
451 + Trivy 237 + F1 74) — exactly the checks Quick skips; Quick-only
findings: 0 on both. Deep == Standard exactly on both datasets (same
finding-key sets). Deep is slightly faster than Standard on cold runs
because cold caches are empty anyway and Deep skips cache-store work;
its cost would show on warm projects where Standard reuses. Quick on
huge is still slow (77.1 s, 2,741 MiB) — Ruff normalisation dominates
and the parse context still holds every AST + text (known limit,
unchanged). Quick is 7.8× faster than Standard on big, 2.5× on huge.

Still slow / unfinished, honestly: cold huge RSS 2,893 MiB; 1-file huge
81.0 s (tool-bound, Semgrep ~20 s even for one file); Quick on huge
77.1 s; live-browser painting of the new panels was NOT checked (no
browser tool in this environment — `npm run build` passes and the new
strings are present in the built output); the dependency-bump safe
fixes in sample-deps are refused by the fixer ("no parseable version
bump") — a pre-existing fixer limitation, not touched here; the
`perf-scan-1.json` file in a v5 bench dir is overwritten by the last
writer (cold Deep) because scan DBs share one directory — a
pre-existing naming collision, the bench summary JSONs are the
authoritative records.

## 2026-12-02 — Speed programme Phases 7, 9, 10, 13 (tool optimisation, two-track parallelism, SQLite streaming, persistent jobs + watchdog + real cancel)

The original complaint is closed: a scan can no longer run past the
20-minute cap while showing "processing", cancel now kills the
running tools, and a restart recovers jobs instead of losing them.
Full suite green (243 tests, 220 + 23 new in
`tests/test_tools_phase7.py`, `tests/test_streaming.py`,
`tests/test_server_phase13.py`). Sample counts still 13 / 8 / 59
(sample-deps 59 re-verified; see the OSV flakiness note below).

- **Phase 7 — external tool optimisation** (`codescope/tools.py`,
  `codescope/config.py`). Semgrep: pinned local ruleset snapshot
  (`~/.cache/codescope/semgrep/auto.json`, 1,074 rules, refreshed
  past 7 days, `--config auto` fallback + warning), `--jobs 1`,
  per-file caching (one invocation for all changed files, cached
  findings for the rest, check-id prefix stripped for parity).
  Trivy: `--skip-db-update` when a DB exists; the DB is refreshed
  by the new `codescope trivy-db-update` (runs `trivy fs
  --download-db-only` — Trivy 0.76.2 has NO `db update`
  subcommand; the first draft used it and failed FATAL, fixed
  2026-12-02). OSV: whole-result cache by manifest fingerprint +
  24 h TTL, offline mode with online fallback. Gitleaks: per-file
  only when at most 4 files changed (measured breakeven: whole
  1.6 s; per-file N=1 1.4 s, N=4 1.1 s, N=8 4.9 s, N=32 29.6 s),
  else whole-project. Ruff: persistent per-project `--cache-dir`.
  Lizard per-file cached; jscpd whole-project only (duplication is
  cross-file). New CLI: `codescope trivy-db-update`,
  `codescope update-semgrep-rules`. Tool timeouts bite
  (`ToolRunHandle`: process-group kill, `ToolCancelled`).
- **Phase 9 — two-track parallelism** (`codescope/scanner.py`).
  After discovery + fingerprinting, Track B (external tools, own
  DB connection + Cache) runs on a worker thread while Track A
  (own rules + dependency checks) runs on the calling thread; the
  linear STAGES list tracks Track A, per-tool events carry Track
  B's progress. Worker counts measured on cold synth-big (this
  VM, 1.5 shared CPUs): 2 → 154.7 s, 4 → 137.1 s, 6 → 135.5 s,
  8 → 119.4 s (default stays 4). ProcessPoolExecutor verdict:
  NO-GO on this VM (per-file AST parsing with compact records,
  never shuttling ASTs — process start + IPC cost more than the
  parse saves).
- **Phase 10 — SQLite performance + streaming**
  (`codescope/store.py`, schema v2; `codescope/scanner.py`).
  Pragmas (WAL, synchronous=NORMAL, busy_timeout, temp_store=
  MEMORY); new tables `tool_file_cache`, `tool_result_cache`,
  `jobs`; indexes on findings + caches. Findings stream to
  SQLite in batches via `FindingWriter` (flush every 500 rows or
  0.25 s, incremental dedup identical to `dedup_findings`,
  codescope-preferred replacement in either arrival order);
  `scanner.scan` returns lazy `StoredFindings` (DB-backed
  sequence — a warm huge scan no longer materialises ~1.9 GB).
  Migrations preserve all scan history. One trap fixed: WAL
  sidecars (`scan.db-wal`/`-shm`) polluted the project
  fingerprint when the DB lives inside the project and broke warm
  reuse — they are now excluded from the fingerprint.
- **Phase 13 — non-blocking API + worker reliability**
  (`codescope/server.py`). Jobs persist in SQLite
  (`save_job`/`load_job`/`recover_crashed_jobs`); refresh
  re-attaches, never a duplicate worker. Crash recovery marks
  running jobs failed with `server_restarted`. A real watchdog
  timer at the scan cap kills running tool subprocesses
  mid-stage; the job fails with `scan_timeout` naming the stage.
  Cancel kills the running tools at once (verified live:
  mid-Semgrep cancel → cancelled in ~3 s, process gone). Job
  status adds `tools` (per-tool list) and
  `stage_elapsed_seconds`. A tool timeout is a warning
  ("Semgrep timed out after 5 minutes — its findings are
  missing"). Rescan runs via `asyncio.to_thread` (never blocks
  the event loop; health answered in 0.13 s during a scan).
  Frontend (minimal): job id in localStorage + re-attach on
  mount, per-tool list, cancel note now says the scan stops
  right away; `frontend/dist/` rebuilt.
- **Measured (bench-v4 fix re-run, `~/workspace/repro/perf/
  synth-*-v4-fix/`, fixed code — the first v4 run's numbers are
  superseded where the lock bug corrupted them; ground truth big
  42,764 / huge 129,542)**:
  | Scenario | Big (3,033 files) | Huge (10,101 files) |
  |---|---|---|
  | Cold full scan | 128.0 s, 716 MiB, 42,764 | 198.4 s, 2,891 MiB, 129,542 |
  | Warm (no change) | 1.7 s, 96 MiB, 42,764 | 5.3 s, 224 MiB, 129,542 |
  | 1-file change | 20.9 s, 466 MiB | 81.6 s, 2,500 MiB |
  | 1% changed | 19.5 s, 499 MiB | 83.8 s, 2,519 MiB |
  | 10% changed | 22.9 s, 480 MiB, 42,790 | 101.1 s, 2,539 MiB, 129,620 |
  | Deleted (1%) | 16.9 s, 476 MiB, parity TRUE | 80.7 s, 2,367 MiB, parity TRUE |
  | Renamed (1%) | — (TRUE in first run) | 80.6 s, 2,488 MiB |
  | Manifest change | — (TRUE in first run) | 89.6 s, 2,483 MiB, parity TRUE |
  Per-tool cold (fix re-run): big — Semgrep 42.1 s, OSV 43.7 s,
  Lizard 8.5 s, Trivy 8.0 s, Gitleaks 3.6 s, Ruff 3.7 s, jscpd
  2.1 s, Biome 0.8 s; huge — Semgrep 154.7 s, OSV 71.4 s,
  Lizard 28.3 s, Ruff 11.6 s, Trivy 10.6 s, jscpd 7.2 s,
  Gitleaks 6.2 s, Biome 1.5 s. 1-file per-tool: big — Semgrep
  13.2 s, OSV 0.0 s (cached), Trivy 6.6 s; huge — Semgrep
  19.8 s, OSV 0.0 s (cached), Trivy 12.2 s, Ruff 10.6 s.
  Versus v3: cold big 127.2 s → 128.0 s (same), cold huge
  242.9 s → 198.4 s (faster, but tool times move ±20 s run to
  run on shared CPUs — do not read this as a fix win); warm
  big 2.2 s → 1.7 s, warm huge 11.1 s → 5.3 s; 1-file big
  81.1 s → 20.9 s, 1-file huge 164.8 s → 81.6 s (the 1-file
  win is the tool caching working: Semgrep per-file + OSV
  result cache). Warm huge RSS 1,873 MiB → 224 MiB (lazy
  StoredFindings); cold huge RSS 2,623 MiB → 2,891 MiB
  (slightly worse — two tracks hold more at once; the parse
  context still holds every AST + text, streaming only moved
  the findings). Parity: TRUE on every re-run scenario
  (deleted both fixtures, manifest huge) and on the first
  run's 1-file / 1pct (both), 10pct huge, renamed big,
  manifest big. The only FALSEs left are live-registry drift
  (big 10pct: 3 F1 findings; huge renamed: 1 F1 finding —
  the truth scan's fresh PyPI lookups returned different
  data than the scenario's 24 h registry cache; the findings
  themselves match the unchanged manifest).
- **Fixes found by bench-v4 (2026-12-02, after the first v4
  run — re-run in `synth-*-v4-fix/`)**: (1) "database is locked"
  lost a whole tool's findings twice (big cold: Semgrep / Lizard
  / OSV at 0.0 s; huge manifest: OSV's 451 findings gone, scan
  still "done"). Cause: the two per-file-cache readers hit the
  shared Track B connection outside the Cache lock while the main
  track flushed R3's huge messages. Fixed in three layers: the
  readers run under the Cache lock, `busy_timeout` 5000 → 30000 ms
  (`SQLITE_BUSY_TIMEOUT_MS`), and a cache failure can never drop
  computed findings (OSV lookup failure = miss, run live; failed
  store = warning, findings kept). (2) Dedup was first-arrived:
  the same GHSA flipped between osv and trivy across runs
  (deleted scenario, both fixtures). Fixed: a fixed tool priority
  (codescope, then TOOL_KEYS order) in `models.dedup_findings`
  and `FindingWriter`, so the winner is deterministic. (3)
  `StoredFindings.counts()` full-scanned the findings table
  twice (~18 s on huge): fixed with a covering
  (scan_id, severity, category) index + one GROUP BY; schema
  version 2 → 3.
- **Honest notes.** OSV-Scanner itself is flaky: on sample-deps
  it intermittently returns 14 vulns instead of 42 (one of two
  result blocks missing); reproduced with both the old and new
  invocations, 5 rounds alternating — the 59 count is
  non-deterministic upstream, and CodeScope faithfully reports
  whatever OSV returns. The 1-file-change case is still
  tool-bound (Semgrep's fixed ~6 s + per-file runs); the v4
  numbers say plainly how far it fell. D32 is still not passed
  on any run (unchanged from v3). The rescan endpoint has no
  cancel/timeout wiring of its own (it awaits the re-scan).

## 2026-12-02 — Speed programme Phases 4, 11, 8 (persistent cache, incremental rescan, dependency caching)

The scan database now holds a persistent content-hash cache
(`codescope/cache.py`, new), the own-rules run incrementally on it,
and the dependency checks reuse registry answers from a TTL cache.
Sample counts are still 13 / 8 / 59 and the full suite is green
(217 tests, 196 + 21 new in `tests/test_cache.py`).

- **Phase 4 — persistent cache** (`codescope/cache.py`, new;
  `codescope/store.py`; `codescope/scanner.py`). New tables
  `cache_meta` / `file_cache` / `project_cache` / `registry_cache`
  (`CREATE TABLE IF NOT EXISTS` + `cache_schema_version` = 1; old
  databases migrate in `init_db` without losing scan history).
  Per-file entries key `(project_id, rel, content_hash, config_fp,
  versions_fp)` hold the compact symbol record + that file's SYNTAX
  / B-rule findings (never ASTs, never source, never the cross-file
  R3 messages). Project identity: GitHub URL as written, local dir
  resolved path, ZIP content hash (names + CRC32s + sizes). A
  byte-identical project reuses a previous scan's findings wholesale
  via `scans.reused_from_scan_id` — finding rows are never copied.
  Invalidation is by key: any content / path / parser / analyzer /
  rule / config / tool-version / vulnerability-DB change is a miss
  (the versions fingerprint hashes the analyzer sources and the
  Trivy/OSV DB directories). The profiler's `cache` counters are
  wired to real hits/misses (same report schema). Scan results
  carry `cache` (hits, misses, hit rate, analyzed, reused, deleted,
  affected files, warm reuse) and `file_states`
  (freshly_analyzed / reused_from_cache / partially_revalidated /
  skipped / failed); the API job status carries the `cache`
  summary. The scanner's own outputs (`perf-scan-*.json`, the scan
  DB) are excluded from the project fingerprint and the rule lists.
- **Phase 11 — incremental rescan** (`codescope/scanner.py`,
  `codescope/cli.py`, `codescope/server.py`). New
  `scanner.rescan(db, previous_scan_id, work_dir, use_cache=True)`:
  the working copy is scanned directly (the old ZIP round-trip is
  gone — it changed the project identity on every rescan), changed
  files are re-analysed, unchanged files load cached records,
  deleted/renamed files are purged, cross-file rules (R1–R10, B4)
  and the external tools always re-run project-wide, and the result
  is diffed with `fixer.rescan_compare` (Resolved vs Unresolved).
  The affected set (importers via `reverse_imports`, callers via
  `name_callers`) is reported, never used to narrow anything.
  `codescope rescan` gains `--full` (full re-analysis, cache still
  refreshed). Two accuracy bugs found by the parity tests and fixed
  here: (1) the Phase 6 per-file records were lossy — a table
  rebuilt from them lost R9's `package_imports` and R7/R8's
  `config_keys` / `db_tables` / `has_config` / `has_schema`
  (`symbol_table.py` now records them per file and
  `rebuild_derived` unions them); (2) Python `is_local` was computed
  from the partial file list in an incremental build, so an import
  of an unchanged file read as non-local and broke R3's wrapper
  check — `rebuild_derived` now recomputes it from the finished
  file list. `rules.py` splits into `run_per_file_rules` (SYNTAX +
  B1–B6, cacheable) and `run_cross_file_rules` (R1–R10 + B4, always
  re-run); `run_all` is the same two halves in sequence.
- **Phase 8 — dependency & network caching** (`codescope/future.py`,
  `codescope/config.py`). Registry lookups dedupe identical
  `(ecosystem, package)` pairs within a stage; the persistent TTL
  cache (`registry_cache`, key `(ecosystem, package, version)`,
  24 h TTL, failures never cached, expired entries deleted on
  read) is consulted first; a manifest change purges the cached
  answers of removed dependencies; endoflife.date uses the same
  TTL cache. HTTP uses a per-thread pooled `HTTPSConnection` with
  bounded retries (3, exponential backoff from 1 s) and honours the
  egress proxy (connection opens TO the proxy, `set_tunnel` names
  the registry — the first pooled version had this backwards and
  every lookup failed; caught live and covered by a test). Caps
  (8 workers, 4 per registry) and the 180 s stage budget are
  unchanged; an offline registry still degrades gracefully.
- **Environment note.** The five system tools (trivy, gitleaks,
  biome, jscpd, osv-scanner) had been wiped from `/usr/local/bin`
  by a VM replacement since the Phase 3/5/6 verification; they were
  reinstalled from `repro/install-tools.sh` at the pinned versions
  (trivy 0.76.2, gitleaks 8.30.1, biome 2.6.9, jscpd 5.4.3,
  osv-scanner 2.7.1) before the benchmarks.
- **Benchmarks** (`repro/bench-v3.py`, `repro/bench-run.py`;
  results in `repro/perf/bench-v3/`, per-scan perf JSONs also under
  `repro/perf/synth-big-v3/` and `repro/perf/synth-huge-v3/`): cold
  / warm / 1-file / 1% / 10% / deleted / renamed / manifest-change
  on synth-big (3,033 files) and synth-huge (10,101 files), each
  mutated scenario checked for exact finding parity against a clean
  full scan (`--no-cache`, fresh DB). ALL 12 mutated scenarios
  parity TRUE (finding-key sets identical, counts in brackets).
  Worker-2 cold baselines: big 127.2 s, huge 242.9 s.
  synth-big (42,764 findings): cold 170.0 s, warm 2.2 s (3,033
  reused), 1-file 81.1 s (3,032 reused / 1 analyzed), 1% 79.9 s
  (3,003 / 30), 10% 88.8 s (2,730 / 303, 42,790 findings),
  deleted 97.8 s (3,003 / 0, 42,370), renamed 92.0 s (2,973 / 30,
  42,355), manifest 85.8 s (3,002 / 1, 42,355). synth-huge
  (129,542 findings): cold 234.7 s, warm 11.1 s (10,103 reused),
  1-file 164.8 s (10,102 / 1), 1% 149.1 s (10,002 / 101), 10%
  182.2 s (9,093 / 1,010, 129,620), deleted 175.5 s (10,002 / 0,
  128,412), renamed 177.8 s (9,902 / 100, 128,509), manifest
  178.7 s (10,001 / 1, 128,509). Peak RSS: big 441–560 MiB, huge
  2,303–2,623 MiB. Notes: (a) cold scans are NOT faster than a
  full scan — they do strictly more work (cache writes cost 0.66 s
  on big cold; the big-cold 170 s vs the same-day clean full scans'
  107–118 s is tool/registry run-to-run variance: Semgrep 98 s vs
  74 s baseline, registry thread-time 3× the later scans'); the win
  is warm (58× big, 22× huge) and partials. (b) Partial scans are
  tool-bound: any changed project re-runs all external tools
  (Semgrep ~70–112 s), so a 1-file change still costs 81 s / 165 s.
  (c) The first benchmark run was discarded: a commit-per-file bug
  (178 s cache_store) and an O(n²) `file_record` (143.6 s) were
  found and fixed mid-run, and a VM replacement killed the clean
  re-run mid-way — it was resumed from the intact state
  (`repro/resume-huge-v3.py`). (d) A mid-run code edit proved the
  versions fingerprint works: it invalidated the whole cache on
  the next scan (parity still exact).
- **Still slow / unfinished.** The external tools are the floor for
  any changed project (Semgrep ~74 s big / ~141 s huge); partial
  scans save the parse + own-rules time only. Peak RSS is unchanged
  (560 MiB big, 2,610 MiB huge) — the parse context still holds
  every AST + text until the rules finish and the R3 messages still
  total 1.74 GB on huge; the streaming / SQLite-findings fix belongs
  to the later phases. `scan_usage` still re-reads every source file
  on every scan.

## 2026-12-01 — Speed programme Phases 3, 5, 6 (in-scan) + hot fixes R3/R4/B4/F1

Single-pass discovery, parse-once with a shared scan context, the
symbol table built from that context with reverse indexes, and the
four hot fixes. No scan behaviour changed except the one accuracy
bug this phase fixed (see below): sample counts are still 13 / 8 /
59 and the full suite is green (196 tests, 182 + 14 new in
`tests/test_speed.py`).

- **Phase 3 — discovery** (`codescope/input.py`).
  `discover_project` replaces the old three-walk discovery with one
  iterative `os.scandir` traversal: excluded directories are pruned
  before descending, relative paths are built as strings, symlinks
  are resolved never followed blindly (directory links never
  descended into, outside links skipped, inside file links treated
  as the file). It returns the rule-run list, the vendored-included
  list, the total file count, the manifests, the skipped files with
  their exact exclusion reason, and per-file guard classifications
  (binary / generated / minified / UTF-8, from an 8 KiB head read).
  Guards classify only — nothing is excluded by size or by being
  vendored/generated/minified, and the ZIP `MAX_FILES=5000` cap is
  unchanged. `discover_files` keeps its signature and delegates.
- **Phase 5 — parse once** (`codescope/scan_context.py`, new).
  `build_scan_context` reads, fingerprints (SHA-256) and parses
  every file exactly once (Python `ast` / Tree-sitter JS-TS) and the
  scanner passes the context to the symbol table and the rules
  (SYNTAX and the B-rules read the stored trees), then drops the
  trees and texts after the rules — fingerprints survive for the
  cache phase. Python files were parsed 3 times before. Full ASTs
  are never serialised into SQLite and never retained past the
  rules. (A measurement bug in the first run recorded the whole
  context build as the `fingerprinting` stage, 3.30 s on big; fixed
  to hash-only time, 0.01 s — see DESIGN.md.)
- **Phase 6 (in-scan parts)** (`codescope/symbol_table.py`).
  The table builds from the shared context (no re-read / re-parse)
  and carries the reverse indexes the cache phase needs:
  `reverse_imports` (target file -> importer files) and
  `name_callers` (function name -> files calling it), plus the
  per-file maps the global sets are unions of. `file_record(rel)`
  is the compact JSON-serialisable per-file record (functions /
  imports / calls / variables / name uses / exports / `__all__` /
  config / SQL / API uses — shape documented in DESIGN.md);
  `load_file_record` merges one back, `purge_file` drops a deleted
  / renamed file, `rebuild_derived` rebuilds every derived set and
  index. Import resolution moved here from rules.py
  (`ImportResolver`: one exact + suffix index per file list,
  O(1) lookups, same semantics).
- **Hot fix 1 — R3** (`codescope/rules.py`). The quadratic pair
  loop is a union-find over direct-import pairs + shared-importer
  groups, from an inverted importer index. Same findings, seconds
  not hours: big 1,451.0 s -> 0.91 s (6,198 findings, identical);
  huge projected 51,436 s (14.3 h) -> measured 11.00 s (20,898
  findings).
- **Hot fix 2 — R4 + rule isolation.** R4 is an iterative DFS
  (explicit stack) with the same cycle normalisation and one
  finding per distinct cycle. And each rule now runs in its own
  guard in `run_all`: a raising rule is recorded in `rule_errors`,
  its stage marked `error`, and the scan continues — the audit's
  accuracy bug is fixed. Before this phase R4's `RecursionError`
  discarded EVERY own-rule finding on big, so the 29,349 baseline
  findings are F1 + tools only. After the fix the own-rule findings
  survive: big gains 13,415 (R3 6,198 + R4 130 + R5 2,300 + B4
  4,787); huge gains 21,098 (R3 20,898 + R4 200 — R5 3,000 and B4
  16,019 were already in the huge per-stage baseline). Totals rise
  on purpose: big 29,349 -> 42,764; huge 108,444 -> 129,542.
- **Hot fix 3 — B4.** Precomputed module-stem suffix sets and a
  `find_spec` cached per top module. Same finding set: big 9.1 s
  -> 0.08 s (4,787 findings); huge 97.72 s -> 0.34 s (16,019
  findings).
- **Hot fix 4 — dependency checks** (`codescope/future.py`).
  `scan_usage` reads each file once and matches ALL dependencies
  in that pass (was one re-read per dependency): big 13.79 s ->
  0.87 s (3,031 distinct files, was 318,255 touches); huge
  43.61 s -> 4.70 s (10,101 distinct files, was 1,060,605
  touches). Registry lookups run in parallel (8 workers,
  per-ecosystem caps of 4, overall stage budget 180 s); a registry
  being offline never blocks a scan — incomplete checks are
  reported as a warning (seen live: `celery-beat` 404s on PyPI, 1
  of 105 deps reported incomplete, scan completes). F1 counts
  unchanged: 74 on big and huge. Note: per-lookup latency was
  worse on the day of measurement (PyPI accumulated 129–190 s vs
  51 s sequential baseline) — network-bound, not code; the parallel
  wall time still beats the old sequential total (dependencies
  ~95 s -> ~40 s wall on big, 121.6 s -> ~43 s on huge).
- **Measured results (this VM).** synth-big (3,033 files):
  **1,626.3 s -> 127.2 s** (first run 112.5 s; the spread is
  registry network variance, findings identical), 29,349 ->
  42,764 findings, peak RSS 335 -> 560 MiB. synth-huge (10,101
  files): **389.7 s excluding R3 (51,436 s projected with it) ->
  242.9 s including R3**, 108,444 -> 129,542 findings, peak RSS
  460 -> 2,610 MiB. Perf reports:
  `~/workspace/repro/perf/synth-big-v2/perf-scan-1.json` and
  `~/workspace/repro/perf/synth-huge-v2/perf-scan-1.json`.
  The tools stage is unchanged and is now the floor (Semgrep
  ~68 s big / ~141 s huge wall).
- **Still slow / unfinished, honestly.** Peak RSS rose sharply
  (560 MiB big, 2,610 MiB huge) for two reasons: the parse context
  holds every AST + text until after the rules (~600 MiB at 10k
  files), and R3's finding messages total 1.74 GB on huge — each
  R3 finding lists every file involved in that name (longest single
  message 170 KB). That message format is the old logic, unchanged
  by this phase; trimming it is the next scaling limit, not this
  phase's job. The registry stage is network-bound (see above).
  No persistent cache yet — that is the next worker's phase 4.
- **Tests.** 14 new in `tests/test_speed.py`: R3 repeated-name
  (400 files, 399 findings, 0.03 s vs 6.19 s old) + shared-importer
  / wrapper cases; R4 deep chain (1,200 files, no RecursionError)
  + deep cycle (exactly 1 finding) + rule-isolation (a crashing
  rule keeps the other rules' findings); B4 `find_spec` cached per
  top module + suffix imports; future single-pass usage incl. the
  prefix-name case + parallel lookups with budget + incomplete
  registry warnings; discovery single-pass with exact skip reasons;
  parse-once counts across table + rules; symbol-record JSON
  round-trip + purge with reverse-index updates.
- Design: DESIGN.md "Single-pass discovery", "Single-pass parsing
  and the shared scan context", "Symbol table — one pass, reverse
  indexes, compact records".

## 2026-12-01 — Speed programme Phase 1+2: audit + profiler (no behaviour change)

Audit (`~/workspace/repro/AUDIT.md`) and a real-time profiler
(`codescope/profiler.py`) integrated into the scan orchestrator.
No scan behaviour changed: sample counts are still 13 / 8 / 59 and
the full suite is green (182 tests, 177 + 5 new profiler tests).

- **Profiler.** `ScanProfiler` records per-stage `duration_ms`,
  file/byte and finding counts and peak RSS: source preparation,
  discovery, filtering, fingerprinting (new cheap SHA-256 step,
  0.11 s on 3,033 files, kept for the later cache phase), file
  reading, Python / Tree-sitter parsing, AST processing, symbol
  table, one stage per rule (SYNTAX, R1–R10, B1–B6, B4),
  dependency checks split by manifest parsing / usage scan /
  registry per ecosystem / runtime EOL, one stage per external
  tool plus the parallel wall time, normalisation per tool, dedup,
  SQLite persistence. The report is written next to the scan
  database as `perf-scan-<scan_id>.json`, returned in the scan
  result as `performance` / `performance_path`, printed by the CLI
  and carried on the API job status. `lexical_analysis` is recorded
  as `not_used` — `parser.tokenize_python` exists but nothing in
  the pipeline calls it. Design: DESIGN.md "Profiler".
- **Measured baseline (this VM, all 8 tools installed).**
  synth-big (3,033 files): full scan **1,626 s (27.1 min)**,
  peak RSS 335 MiB. synth-huge (10,101 files): **389.7 s
  excluding R3**, peak RSS 460 MiB.
- **Top 3 bottlenecks, measured.** (1) **R3 duplicate-definition:
  1,451 s on synth-big (89% of the scan)**, ~14.3 h projected on
  synth-huge (51,484,500 pairs × 1.00 ms/call, sampled on that
  fixture — not executed). cProfile proves the split:
  `_shared_name_importer` is 98.4% of R3; import resolution is
  under 1% (0.3–0.4 s — the earlier "quadratic resolution" reading
  was wrong). (2) **Dependency checks: 94.6 s big / 121.6 s huge**
  — usage scan re-reads every file per dep (318k / 1.06M file
  touches) plus sequential registry lookups. (3) **External tools:
  71.6 s / 127.6 s wall, floored by Semgrep** (OSV second at
  ~44–46 s). Next: B4, 97.7 s on huge (10.7× from big).
- **Two honest findings from the run.** R3 produced 6,198 findings
  on synth-big and then R4 raised RecursionError 0.17 s later —
  with no per-rule isolation, that discarded *every* own-rule
  finding, so the 29,349 findings in the report are F1 + tools
  only. And normalisation is cheap (3.0 s big / 10.2 s huge) even
  on 15.9 MB / 53.2 MB of Ruff output.

## 2026-12-01 — Backend API (FastAPI + uvicorn)

`python -m codescope serve` now starts the API server (FastAPI +
uvicorn, default port 8000, `http://127.0.0.1:8000`) instead of the
Streamlit dashboard; `app.py` is untouched but no longer the default.
New `codescope/server.py` wraps the existing scan engine: `GET
/api/health`, `GET /api/scans`, `POST /api/scans` (GitHub URL as JSON
or `.zip` upload), `POST /api/scans/sample`, `GET
/api/scans/{job_id}` (pollable progress), `GET
/api/scans/{job_id}/results`, `POST .../apply`, `POST .../rescan`,
`POST .../cancel`. The built frontend (`frontend/dist`) is served at
`/` when it exists. Every error answers `{"error", "detail",
"what_to_do"}` in plain words. Scans run in worker threads (max 2
concurrent, third submit gets 429); `scanner.scan` gains optional
`progress_callback` / `should_cancel` parameters reporting 8 stages,
plus a 20-minute wall-clock cap checked between stages (a cancel
inside one stage waits for that call, bounded by TOOL_TIMEOUT).
Verified live: a real GitHub clone scan, a cancel going
cancelling -> cancelled, and an unreachable repo failing visibly with
the clone error. Sample-python through the API: 13 findings, 7 files
scanned (matches the CLI); apply the F401 finding and re-scan
resolves exactly 1. 20 new tests in `tests/test_server.py`; full
suite 177 passing. FastAPI 0.165.0 pinned in requirements.txt; the
venv keeps opentelemetry-api==1.37.0 (semgrep needs it, FastAPI does
not use it at runtime) — see DESIGN.md for the one `pip check`
conflict this leaves.

## 2026-12-01 — Fix round 3 (the 6 remaining multi-language issues)

Sohail: "Fix all issues first then we think about adapters." All 6
items from the multi-language round are fixed (no language adapters
built). 157 tests pass (126 + 31 net new regression tests, at least
one per fix). Re-scans of all 12 projects + the 5 original projects
+ the 3 samples into `/tmp/cs-lang-fix3/` (the `/tmp` evidence DBs
from the earlier rounds were lost in a VM wipe, so the "before"
numbers below are the ones recorded in the multi-language report).
Total findings across the 12 projects: 1,283 → 1,230.

- **Registry clients for crates.io / RubyGems / Packagist** — `future.py`
  gains `crates_info`, `rubygems_info` and `packagist_info` (same
  pattern as the PyPI/npm clients, free public APIs, no auth, fail
  open on network failure; Packagist's abandoned flag reports as
  deprecated). F1 findings: ripgrep 0 → 56 (52 Cargo deps, e.g.
  anyhow 1.0.75 → 1.0.105), sinatra 0 → 12 (35 gems), slim 0 → 22
  (25 composer deps). Project totals: ripgrep 171 → 227,
  sinatra 25 → 37, slim 118 → 140.
- **Trivy vs OSV on `uv.lock`** — investigated, not a CodeScope bug.
  Trivy 0.76.2 parses a `uv.lock` (target listed, packages parsed)
  but matches no vulnerabilities in it: a minimal `uv.lock` with
  only urllib3 2.4.0 gives Trivy no Results at all, the same pin in
  `requirements.txt` gives 10; OSV reports 98 on jinja's `uv.lock`
  and Trivy 0. No input fix (fabricating a `requirements.txt`
  would be wrong). The scan now warns when OSV finds ≥1
  vulnerability in a `uv.lock` and Trivy finds 0 there, naming the
  OSV count as the number to trust — the warning fired for jinja
  (98) and click (78). Both numbers are still reported as-is.
- **Vendored files still linted** — new `codescope/vendored.py`:
  a file is vendored when any signal fires — a path component in
  {vendor, vendored, third_party, third-party, thirdparty, extern,
  external, deps, _vendor}; a strict header marker in the first 30
  comment lines; or a foreign copyright (holder nobody in the
  project knows, first 100 lines). Vendored files are excluded
  from the own-rules scan AND their findings are dropped in the
  normalizer. Validated on all 17 projects, zero false positives
  on own code. fmt 125 → 90 (−25 Ruff in docopt.py, −9 Lizard in
  docopt.py + gmock, −1 Biome in doc/fmt.js); zlib 230 → 202
  (−28 in contrib/minizip); sinatra 150 → 148 files scanned
  (spec_helper.rb ×2); chalk 21 → 17 (−4 in source/vendor).
- **"Files scanned" vs tools-scan-everything** — the scan now
  reports three honest numbers: source files scanned (own rules,
  vendored excluded), files in the project (everything except
  caches/venvs/.git), files with findings. The CLI and dashboard
  print all three (e.g. turbine: 18 source files of 43 in the
  project, findings in 3 files, 10 findings). `store.py` gains a
  `files_total` column with a migration for old databases.
- **R2 over-permissive max for destructured params** — `FunctionDef`
  gains `positional_count` (a destructured parameter counts as one
  positional) and `kwonly_count`; R2/B3 use the positional count +
  keyword-only count as the maximum. Also fixed while testing: the
  JS regex fallback read an arrow function's BODY as its
  parameters. A call that must now fire fires; a correct call does
  not. No project total changed on its own (false negative only).
- **Lizard Kotlin + Biome stray assets** — Lizard 1.26.1 DOES ship
  a Kotlin reader: turbine's 0 Lizard findings are a true negative
  (200 Kotlin functions analysed live, max CCN 10 < 15), not
  missing support — no code fix. Biome findings under `doc/` /
  `docs` / `site` directories are now dropped: commons-cli
  118 → 86 (−32 in src/site diagram scripts), fmt 125 → 90
  (includes −1 in doc/fmt.js), requests 47 → 45 (−2 in
  docs/_static/custom.css).

Two more things the re-scan sweep caught, fixed in the same round:
- A lockfile's "This file is generated by ..." header matched the
  vendored detector, so a `yarn.lock` would have had its Trivy/OSV
  findings silently dropped. Manifests/lockfiles are now exempt
  from the header/copyright signals (the path signal still
  applies). No re-scan number was affected — turbine's `yarn.lock`
  is gone upstream and no other project's lockfile matched — but
  the rule is guarded by regression tests.
- Excluding vendored files made fmt's `release.py` report B4
  "Module 'docopt' ... does not exist" (docopt.py is vendored, so
  it left the file list). B4 now resolves against every file in
  the working copy (`SymbolTable.all_files`); no rule runs on a
  vendored file. fmt codescope 3 → 2, total 91 → 90.

Not fixed: registry clients for `pom.xml` / `go.mod` (no free
public lookup wired yet — outdated checks still fail open there);
Trivy on `uv.lock` is a Trivy limitation, documented above, not
fixable in CodeScope. Turbine 58 → 10 is upstream movement, not a
fix: its `yarn.lock` no longer exists in a fresh clone, so the 48
Trivy/OSV findings on it are gone with the file (Semgrep 10
remain). No other project total moved except as listed above
(jinja/meow/ky/cobra/serilog-console/bottle/click/`is` identical).
Regression checks: bottle 350 → 350, requests 47 → 45, click
117 → 117, chalk 21 → 17, `is` 75 → 75; samples unchanged
(13 / 8 / 59) and Apply → re-scan still reports 1 resolved /
12 remaining. Note: the VM wipe also removed the five system tools
(Trivy, Gitleaks, Biome, jscpd, OSV-Scanner live outside the
workspace in /usr/local/bin and the npm global dir); they were
reinstalled at the same pinned versions before the re-scans, and
the first (tool-less) scan attempt was discarded.

## 2026-12-01 — Multi-language test (12 projects, 12 languages)

Scanned by GitHub link: jinja (Python), meow (JavaScript), ky
(TypeScript), commons-cli (Java), cobra (Go), zlib (C), fmt (C++),
serilog-sinks-console (C#), sinatra (Ruby), Slim (PHP), ripgrep
(Rust), turbine (Kotlin). Full per-project table, per-language
coverage verdicts and the issues found are in
`codescope-10-15-languages-test-2026-12-01.md` (goal files).
Total findings fell from 2,141 to 1,283 (−40%). 126 tests pass
(102 + 24 new regression tests, one per fix):

- **Kotlin was invisible** — `.kt` was not a source extension, so
  a Kotlin project scanned 0 files and reported "done". `.kt`,
  `.kts`, `.swift`, `.scala` are now source extensions; turbine
  now scans 18 files (was 0). Own rules still cover Python/JS/TS
  only — other languages are covered by the external tools.
- **jscpd flagged license headers as duplication** — the identical
  header at the top of every file (Apache/MIT/Slim) was reported
  once per file pair: 230 of Slim's 342, 75 of commons-cli's 156,
  48 of zlib's 179. Duplicates lying entirely inside the leading
  license/import header of both files are now dropped; a duplicate
  that reaches real code is kept.
- **jscpd test files** — Go `*_test.go`, `*Test.java`/`*Test.php`/
  `*Tests.cs` and `*Test` directories (`commonTest`, `jvmTest`)
  are now recognised as test files (cobra: 189 of its 230 jscpd
  findings were in `*_test.go`).
- **Biome style** — `lint/style/*` findings are style preferences,
  not defects, and are now dropped like `format` was: ky's
  `noNonNullAssertion` alone fired 172 times on a codebase that
  uses `!` deliberately. Correctness/suspicious/security/
  complexity findings are kept.
- **R1 on JS/TS destructuring** — `const {a, b} = x`, `const [x] =
  y`, `for (const [a, b] of xs)`, method parameters and `catch
  ({message})` did not bind their names, so every use read as
  undefined: meow's `isRequired`, and ky's R1 24 → 0 (all 24 were
  false positives of this family).
- **Manifest parsers** — `pyproject.toml`, `Cargo.toml`, `Gemfile`
  and `composer.json` are now parsed (jinja declared its deps only
  in `pyproject.toml`, so F1 saw none of them; requests gained 5
  real F1 findings, click 10). Rust/Ruby/PHP deps get the
  deprecated-list check only — no crates.io/RubyGems/Packagist
  registry client exists yet, so outdated checks fail open there.
- **ZIP input** — a ZIP with one top-level folder (GitHub's
  "Download ZIP" layout) now has that folder stripped on
  extraction, so a ZIP scan behaves exactly like a clone: the same
  project previously got different finding paths
  (`sample-deps/app.py` vs `app.py`) and different Ruff isort
  results (I001 fired or not depending on whether `clean.py`
  counted as first-party). A wrapped and a flat ZIP of
  sample-deps now give identical findings.

The 5 original projects were re-scanned with the final code as a
regression check: bottle 350 → 350 (identical), requests 42 → 47
(+5 real F1 from pyproject.toml), click 108 → 117 (+10 real F1
from example pyproject.tomls, −1 jscpd header), chalk 34 → 21
(−13 Biome style), `is` 79 → 75 (−4 Biome style). No planted
error was lost in the samples.

Not fixed in this round (in priority order): language adapters
(PMD/Java, golangci-lint/Go, Cppcheck/C++, C# etc.) — 7 of 12
projects get 0 own-rule findings; registry clients for
crates.io/RubyGems/Packagist; Trivy vs OSV disagreement on
`uv.lock`; vendored files still linted; "files scanned" counts
only the own-rules file list; R2 over-permissive max for
destructured JS parameters; Lizard has no Kotlin support, Biome
lints stray asset files in Java/C++ repos.

## 2026-12-01 — Over-flagging fixes, round 2

The round-1 fixes left 982 findings; re-scanning the same 5 projects
with the round-2 rules gives **613 (−38% this round, −85% from the
original 4,113)**. All changes are universal rule changes — no
project, file, or name was hard-coded. 102 tests pass (55 original +
47 regression tests, one per fix):

- **B1 undefined variable** — module dunder names set by the import
  system (`__file__`, `__name__`, `__package__`, `__loader__`,
  `__spec__`, `__cached__`, `__builtins__`, `__path__`) count as
  defined everywhere (JS: `__dirname`, `__filename` are known
  globals); lambda `*args`/`**kwargs` count as defined; names bound
  anywhere in a block (including `if TYPE_CHECKING:` imports and
  closure forward references) count as defined. 71 → 0.
- **R2 wrong argument count** — only top-level non-method
  non-nested definitions; Python builtins / JS globals are never
  checked against project definitions; a call whose callee is bound
  in the enclosing function (parameter, walrus/assignment target,
  local variable — pytest fixtures, callbacks, `tell`) resolves to
  that local binding; only fires when the defining and calling files
  are in the same connected component of the local-import graph. JS:
  optional (`?`), default-valued and rest (`...`) parameters are not
  required. 71 → 0.
- **R5 dead function** — also skipped when the function is loaded
  anywhere without being called (passed as a callback, stored in a
  dict, assigned to a variable, read as `module.func`), when it is
  imported under an alias, when it lives in vendored code (a
  `vendor/` directory), or when it is defined in a JS/TS test file.
  Severity is Low, not Medium: after those checks, what is left is
  mostly a library's public API, and the rule cannot tell "public
  API for downstream users" from "dead code" — the finding text says
  so. 25 → 7.
- **B4 missing import** — `setuptools` in a file named `setup.py`
  is not flagged (setup.py runs with setuptools by definition), and
  no import in a Sphinx docs config (`conf.py` under a `docs`/`doc`/
  `documentation` directory) is flagged. 3 → 0.
- **Biome format** — pure `format` findings are now dropped
  entirely, not downgraded: formatting adds no code-quality signal.
  Real lint findings are kept. Format findings 29 → 0 (Biome total
  121 → 92).
- **jscpd** — same-file duplicates are now dropped: repeated API
  wrappers and platform `if`/`else` branches inside one file are
  not duplication worth reporting. 106 → 19, all cross-file.
- **B2 duplicate definition** — `@overload` definitions are
  skipped; definitions in different `if`/`elif`/`else` or
  `try`/`except` branches are alternatives, not duplicates; a
  same-branch repeat only fires when the earlier definition was
  never loaded between the two and was not decorated; `_` is exempt.
  81 → 0. **B3** uses the same treatment as R2 (top-level only,
  builtins/imported/locally-bound calls skipped). 6 → 2 — the 2
  remaining are genuine: bottle's `depr()` called with 3 arguments
  where 4–5 are required, in two unmaintained server adapters.
  **B5**: a bare `yield` after a terminator is exempt (it marks a
  generator). 1 → 0. **B6**: skipped in test files. 5 → 0.
- **R3 duplicate definition (redesigned)** — the round-1 "same
  connected component" rule was too loose inside a package
  (everything connects through `__init__.py`): fixing the import
  resolver surfaced 18 R3 findings in click, all false positives
  (example commands vs library functions, lazy-import wrappers,
  platform fallbacks, same-named tests). R3 now fires only when two
  top-level, non-`@overload`, non-test definitions can actually hide
  each other at import time: a direct top-level (unguarded) local
  import runs between the two files, or some third file imports the
  name from both. A file that imports the name from the other file
  and defines it itself is a deliberate wrapper, not a duplicate.
  18 → 0; the sample-js `formatDate` case still fires.
- **R4 circular import (redesigned)** — only top-level, unguarded
  imports form the graph: a cycle through `if TYPE_CHECKING:`
  imports (erased at runtime), a function body, or an `if`/`try`
  cannot deadlock the import. The resolver is also stdlib-aware: an
  absolute import of a stdlib module (`from types import
  TracebackType`) is stdlib, never a project file of the same name
  (click's `types.py ↔ _compat.py` "cycle" was this bug). 21 → 0;
  the sample-python helpers/db cycle still fires.
- **Optimisation** — the 8 external tools now run in parallel
  (ThreadPoolExecutor, 8 workers) instead of one after another.
  Measured on click (biggest project, same machine): tools stage
  26.1s → 15.4s / 16.3s on two runs (−39%); wall time is now
  Semgrep alone. Own rules take ~1.0s and the future check ~0.0s,
  so no further optimisation was attempted there. Full GitHub
  re-scans with the final code: bottle 33s, requests 37s, click
  26s, chalk 26s, `is` 34s.

## 2026-12-01 — Over-flagging fixes, round 1

Measured on 5 real projects (bottle, requests, click, chalk, `is`) —
see `codescope-5-projects-test-2026-12-01.md` in the goal files for the
full before/after table. Total findings fell from 4,113 to 982 (−76%),
with no planted error lost in the samples (55 tests pass):

- **R3 duplicate definition** now only fires for top-level (not
  method, not dunder, not nested) definitions in files that can
  actually collide: files in the same connected component of the
  local-import graph (one imports the other, or both are imported by
  the same file). The same name in two standalone scripts or two
  test files is normal, not an error. 1,062 → 0 on the 5 projects.
- **R5 dead function** now only fires for top-level functions that
  are not decorated (framework/CLI entry points), not imported by
  name from another file (public API), not listed in `__all__`, not
  nested inside another function, and not methods. 290 → 25.
- **R1 on JS/TS** was mostly a byte-offset bug: Tree-sitter offsets
  are byte offsets into UTF-8, but the collector sliced the Python
  string by them, so every name after a non-ASCII character (an emoji
  in a test file) came out as garbage. Now fixed, plus function
  parameters (including bare callback parameters, `x => x(v)`) and
  imported binding names count as defined, and `structuredClone` is
  a known global. 326 → 1 (the one remaining finding is a real
  Python-2 `unichr` leftover in a bottle test file).
- **B4 missing import** no longer flags guarded imports (inside
  `try`/`except ImportError`, an `if`, or a function/method body —
  optional or lazy imports), and dotted imports resolve by suffix
  (`complex.cli` → `examples/complex/complex/cli.py`). 52 → 3.
- **Biome**: findings on documentation and asset files
  (`.md`, `.svg`, `.yaml`, `.yml`, `.html`) are dropped, and pure
  `format` findings on code files are downgraded to Low. Real lint
  findings are kept as reported. Format findings 88 → 29.
- **jscpd**: duplication is only reported between two real code
  files, neither of them a test file — duplicated test setup, docs
  and translation files (`.po`) are not code problems. 1,468 → 106.

## 2026-12-01 — Real-project test (5 projects)

5 GitHub projects tested by GitHub link AND ZIP — bottle 1,676 vs
1,669, requests 420 vs 424, click 1,457 vs 1,457, chalk 81 vs 81,
is 479 vs 480 (totals 4,113 vs 4,111; differences explainable:
executable bits preserved by clone but lost in ZIP, Gitleaks
skipping git-ignored files in a checkout but scanning everything
in an extracted folder). Trivy found 0 vulnerabilities in all 5
(verified by hand — a real zero). Future-error findings were 0 in
all 5 (no deprecated-and-used package in maintained projects; the
rule is proved on the sample repos). Honest problems found on real
repos: R3/R5/R1 over-flag badly (click R3 702, `is` R1 316), B4
flags optional imports (bottle `gevent`/`eventlet`/`ujson`), jscpd
floods the totals, Biome format findings on README/docs are
Critical-severity noise. Full report:
`codescope-5-projects-test-2026-12-01.md` (goal files).

## 2026-12-01 — Build

Built locally from the final proposal (CodeScope, IIUI CS 411):
own lexer/parser/AST (Python `ast` + Tree-sitter JS/TS), whole-project
symbol table, rule engine R1–R10 + B1–B6 + SYNTAX + F1, 7 external
tools (Semgrep CE, Trivy, Gitleaks, Ruff, Biome, Lizard + jscpd,
OSV-Scanner) normalised into one finding format, SQLite store,
Streamlit dashboard, CLI (`scan` / `serve` / `apply` / `rescan`),
safe-fix applier with re-scan proof. 34 tests passed at build;
sample-python scan 7 files / 15 findings; Apply of the Ruff F401
unused-import fix + re-scan proved 1 resolved / 14 remaining.
Pushed to GitHub `sohailiqbalme/CodeScope` the same day (branch
`main`, head `96ac01d` at the time).

Bugs fixed during the build: Biome JSON flag is `--reporter=json`
(not `--format=json`); Gitleaks 8.30.1 has no `--no-git` flag
(plain `gitleaks dir`); Tree-sitter JS used the wrong API name so
JS silently fell back to regex; dedup merged distinct F1 findings
(now keyed on file + line + rule + normalised message); `is_used()`
counted the manifest itself (manifest files now excluded from the
usage search); rescan comparison miscounted after line shifts (now
matches on file + rule + normalised message, ignoring lines); the
fixer needed the venv on `PATH` (now falls back to `.venv/bin`);
R9 missed `pycrypto` (import-alias map: `pycrypto` → `Crypto`,
`pillow` → `PIL`, `pyyaml` → `yaml`, `beautifulsoup4` → `bs4`).
