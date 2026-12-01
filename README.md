# CodeScope — Intelligent Multi-Language Software Project Analyzer

CodeScope (IIUI Compiler Construction, CS 411) scans a whole software
project and reports cross-file problems that single-file linters
miss: undefined functions, wrong argument counts across files, dead
code, banned old functions, missing config keys, missing database
tables, deprecated packages that are actually used, old API versions,
and circular imports. Its own rules (R1–R10, B1–B6) cover Python and
JavaScript/TypeScript; other languages (Java, Go, C, C++, C#, Ruby,
PHP, Rust, Kotlin) are covered by the external tools only — see the
multi-language section below for exactly what each language gets. It also runs
seven free external tools (Semgrep, Trivy, Gitleaks, Ruff, Biome,
Lizard, jscpd, OSV-Scanner), normalises everything into one finding
format, and offers safe automatic fixes with a re-scan to verify them.

Group: Farhan Abid (5032), Sohail Iqbal (5039), M Adeel Tariq (5041).
Supervisor: Sir Umar Aftab.

**Static analysis only — CodeScope never executes the code it scans.**

## Setup

Requirements: Python 3.12, Node.js 24, npm 10. No Docker or Go needed.

```bash
git clone <repo-url>          # local use only; do not push without approval
cd codescope
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Activate the venv for every run (several tools live inside it). The
scan runner and the fixer both fall back to `.venv/bin` when the venv
is not activated, so a scan or apply also works with plain system
Python — but activating is still the recommended way.

```bash
source .venv/bin/activate
```

### External tools (already installed and verified on this machine)

| Tool | Version | Install method |
|---|---|---|
| Semgrep CE | 1.187.0 | `pip install semgrep` (into the venv) |
| Trivy | 0.76.2 | official install script to `/usr/local/bin` |
| Gitleaks | 8.30.1 | binary download to `/usr/local/bin` |
| Ruff | 0.17.6 | `pip install ruff` (into the venv) |
| Biome | 2.6.9 | `npm install -g @biomejs/biome` |
| Lizard | 1.26.1 | `pip install lizard` (into the venv) |
| jscpd | 5.4.3 | `npm install -g jscpd` |
| OSV-Scanner | 2.7.1 | binary download to `/usr/local/bin` |

Also in the venv: Streamlit 1.67.0, Tree-sitter 0.27.0 (+ JavaScript /
TypeScript / Python grammars), pytest 9.2.0. See `SETUP.md` for the
verified command for each tool and its real sample output.

## How to run

All commands run from the repo root with the venv activated.

```bash
# Scan a project (GitHub URL or .zip file)
python -m codescope scan <github-url-or-zip> [--db PATH] [--work-dir PATH]

# Scan one of the bundled samples (zip it first — the CLI takes a URL or a zip)
python -m codescope scan /tmp/sample-python.zip --db /tmp/demo.db --work-dir /tmp/demo-work

# Open the dashboard
python -m codescope serve            # http://localhost:8501

# Apply one safe fix from a stored scan (finding numbers are 0-based;
# list them from the scan output / dashboard)
python -m codescope apply --scan 1 --finding 9 --db /tmp/demo.db \
    --work-dir /tmp/demo-work/work

# Re-scan the working copy and compare with the earlier scan
python -m codescope rescan --scan 1 --db /tmp/demo.db \
    --work-dir /tmp/demo-work/work
```

A scan prints the file count, total findings, breakdowns by severity
and category, and the top 10 findings. Findings are stored in SQLite
(default `codescope.db`). Fixes are applied only to the working copy,
never to the original project.

Run the tests:

```bash
.venv/bin/python -m pytest tests/ -v
# 2026-12-01: 126 passed, 0 failed (34 original + 92 added in the
# fix rounds and the 12-language test).
```

## How to add a custom rule (example: R11)

Own rules live in `codescope/rules.py`. Every rule is one small
function returning `list[Finding]`, then one line in `run_all()`.
Example — R11 flags `eval()` / `exec()` calls:

```python
def rule_r11_eval_exec(table) -> list[Finding]:
    """R11: eval()/exec() runs a string as code; avoid it."""
    findings: list[Finding] = []
    for file, sites in table.calls.items():
        for site in sites:
            if site.name in ("eval", "exec"):
                findings.append(_finding(
                    "R11", "security", "High", file, site.line,
                    f"'{site.name}()' runs a string as code.",
                    fix=f"Replace '{site.name}()' with a safe alternative.",
                    col=site.col,
                ))
    return findings
```

Then register it in `run_all()` next to the other rules:

```python
findings.extend(rule_r11_eval_exec(table))
```

And add a test in `tests/test_rules.py` following the existing ones:
build a tiny project in `tmp_path` with an `eval()` call, assert an
R11 finding fires, and assert a clean file (no `eval`) has none.

## Rule numbering — TASK numbering vs proposal numbering

The code uses the TASK numbering. The proposal's table numbers the same
10 cross-file rules differently; the mapping is:

| TASK (code) | Proposal | Rule |
|---|---|---|
| R1 | R2 | Cross-file undefined function/variable |
| R2 | R1 | Cross-file wrong argument count |
| R3 | R10 | Duplicate definition across files |
| R4 | R9 | Circular import |
| R5 | R3 | Dead function never called in the whole project |
| R6 | R4 | Company-banned old function (e.g. `connect_db_v1`) |
| R7 | R5 | Missing config key (`config.json` vs code) |
| R8 | R6 | Missing DB table (schema/migrations vs SQL in code) |
| R9 | R7 | Deprecated package actually used in code |
| R10 | R8 | Old API version (`/v1/`) in code |

Basic single-file rules: B1 undefined variable, B2 duplicate definition
(same scope), B3 wrong argument count (same file), B4 missing
import/module, B5 unreachable code after `return`, B6 possible division
by zero. Plus `SYNTAX` (file fails to parse) and `F1` (deprecated /
outdated / EOL dependency).

## Over-flagging fixes (2026-12-01)

Measured on 5 real projects (bottle, requests, click, chalk, `is`) —
see `codescope-5-projects-test-2026-12-01.md` in the goal files for the
full before/after table. Total findings fell from 4,113 to 982 (−76%)
in round 1 and to 613 in round 2 (see below), with no planted error
lost in the samples (102 tests pass):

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
  (`complex.cli` → `examples/complex/complex/cli.py`). 52 → 3 (the
  three remaining are `setuptools` in requests' `setup.py` — an
  environment artifact, setuptools is not installed in the scan
  venv — and `pallets_sphinx_themes` twice in click's `docs/conf.py`,
  a docs-theme package that genuinely is not in the project).
- **Biome**: findings on documentation and asset files
  (`.md`, `.svg`, `.yaml`, `.yml`, `.html`) are dropped, and pure
  `format` findings on code files are downgraded to Low. Real lint
  findings are kept as reported. Format findings 88 → 29.
- **jscpd**: duplication is only reported between two real code
  files, neither of them a test file — duplicated test setup, docs
  and translation files (`.po`) are not code problems. 1,468 → 106.

## Over-flagging fixes, round 2 (2026-12-01)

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

## Multi-language test (2026-12-01, 12 projects, 12 languages)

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

## Sample projects

- `samples/sample-python/` — small Python project, 9 planted rule
  errors (R1, R2, R4, R5, R6, R7, R8, B5, B6), a complex function
  (CCN 19), and a Ruff-fixable unused import. `clean.py` is clean.
- `samples/sample-js/` — small JS project, planted R1, R3, R9
  (`moment`), R10 (`/v1/` URL), a duplicated code block (jscpd), and
  Biome-fixable unused variable/import. `clean.js` is clean.
- `samples/sample-deps/` — bad dependencies: `nose==1.3.7`,
  `pycrypto==2.6.1`, `requests==2.18.0`, `moment`, `lodash 3.10.0`,
  all imported/used in the code. `clean.py` is clean.

## End-to-end results (measured 2026-12-01, real CLI runs)

Method: each sample zipped, then scanned with
`python -m codescope scan <sample>.zip --db <sample>.db --work-dir <sample>-work`
(venv activated). Counts below are from the stored scan rows.

| Sample | Files | Total findings | Critical | High | Medium | Low |
|---|---:|---:|---:|---:|---:|---:|
| sample-python | 7 | 13 | 0 | 7 | 5 | 1 |
| sample-js | 4 | 8 | 1 | 2 | 5 | 0 |
| sample-deps | 5 | 59 | 4 | 16 | 38 | 1 |

Findings by tool:

| Sample | codescope (own rules + F1) | ruff | biome | lizard | jscpd | trivy | osv | semgrep | gitleaks |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| sample-python | 9 | 3 | 0 | 1 | 0 | 0 | 0 | 0 | 0 |
| sample-js | 4 | 0 | 3 | 0 | 1 | 0 | 0 | 0 | 0 |
| sample-deps | 10 | 0 | 0 | 0 | 0 | 7 | 42 | 0 | 0 |

Sample counts changed in the 2026-12-01 multi-language round:
sample-js 10 → 8 (the 2 dropped Biome `lint/style/*` findings,
`useNodejsImportProtocol` + `useTemplate`); sample-deps 60 → 59
(the 1 Ruff I001 is gone because a ZIP is now stripped of its
single top-level folder before scanning, so Ruff's isort sees
`clean.py` as first-party and the import block as correctly sorted
— see "ZIP input" under Honest limits). No planted error was lost.

A zero for a tool means it ran and found nothing in that sample, not
that it was skipped (no tool warnings appeared in any scan log).

Planted-error checklist (found = yes means the rule fired in the scan):

sample-python — R1 ✓, R2 ✓, R4 ✓, R5 ✓, R6 ✓, R7 ✓, R8 ✓, B5 ✓,
B6 ✓, complex function (Lizard CCN 19 > 15) ✓, Ruff F401 unused
`import os` ✓. `clean.py`: no findings.

sample-js — R1 ✓, R3 ✓, R9 (`moment`) ✓, R10 (`/v1/`) ✓, jscpd
duplicate block ✓, Biome unused variable ✓ and unused import ✓.
`clean.js`: no own-rule findings (one Biome lint finding,
`useTemplate`, Low).

sample-deps — nose F1 High ✓ and R9 ✓; pycrypto F1 High ✓ and R9 ✓
(R9 now catches it through the import-alias map); requests F1 Low
(outdated only) ✓; lodash F1 Medium ✓ and moment F1 High ✓ — both
survive dedup now even though they share package.json:0.
`clean.py`: no findings.

### Apply + rescan (sample-python)

Applied the Ruff F401 fix (finding 9, `import os` in `main.py`) with
plain system Python and no venv activated — the fixer now falls back
to `.venv/bin` — then re-scanned:

- The fix worked: `import os` is gone from the working copy and scan 2
  has 12 findings (was 13) — F401 is the only finding that disappeared.
- The CLI's rescan comparison now reports **1 resolved / 12
  remaining**, which is correct. Before the 2026-12-01 fix it reported
  **9 resolved / 6 remaining**: it keyed on exact (file, line,
  rule_id), so removing one import line shifted every later finding in
  `main.py` up by one line and 8 still-present findings were counted as
  resolved. It now matches on (file, rule_id, normalised message) and
  ignores line shifts.

### Dashboard smoke test (2026-12-01)

```
source .venv/bin/activate
python -m streamlit run codescope/app.py --server.headless true --server.port 8502
curl -s -o /dev/null -w "HTTP %{http_code}\n" http://localhost:8502/
# HTTP 200, 7863 bytes, no traceback in the server log; process stopped afterwards.
```

## Honest limits

- **Static analysis only.** CodeScope reads code; it never executes
  uploaded/scanned code, so it cannot catch runtime-only bugs.
- **Deployed source only, not minified builds.** Minified/bundled
  output (e.g. `dist/`) is excluded; scan the source project.
- **Safe fixes only.** Only mechanical fixes are applied (Ruff
  `--fix`, Biome `--write`, patch/minor dependency bumps). Everything
  else is refused with a manual-fix suggestion.
- **B4 can still over-flag uninstalled third-party imports.** An
  imported package that is not installed in this environment is
  reported as a missing module (e.g. `nose`, `Crypto` in
  sample-deps), even when it is a real package the project just
  hasn't installed here. Guarded (try/except, `if`, lazy) imports
  and dotted imports that match a project file by suffix are no
  longer flagged (fixed 2026-12-01).
- **JS argument-count needs Tree-sitter.** Cross-file wrong-argument
  checks (R2) are reliable for Python; JS arg counts are best-effort.
- **Network needed for registry / EOL / vulnerability lookups.**
  F1 outdated checks query PyPI/npm, EOL checks query endoflife.date,
  and Trivy/OSV need their vulnerability databases. If the network
  fails, those checks fail open (no finding, warning logged).
  Semgrep `--config auto` needs internet on its first run (ruleset is
  cached after that).
- **Biome format findings are style, not bugs.** Pure `format`
  findings are dropped entirely (formatting adds no code-quality
  signal), and Biome findings on documentation/asset files
  (`.md`, `.svg`, `.yaml`, `.yml`, `.html`) are dropped too. Real
  lint findings are kept as reported. Since the 2026-12-01
  multi-language round, all `lint/style/*` findings are dropped
  for the same reason (ky's `noNonNullAssertion` fired 172 times
  on deliberate `!` uses).
- **R2 is over-permissive for destructured JS parameters.**
  `function f({a, b})` binds two names but takes one positional
  argument; R2 counts the bound names, so a two-argument call to
  it slips through. R1 is exact (the names are defined); only the
  too-many-arguments check is loose for this shape.
- **Own rules cover Python/JS/TS only.** Java, Go, C, C++, C#,
  Ruby, PHP, Rust and Kotlin get no R1–R10/B1–B6 findings — they
  are covered only by the external tools (Semgrep, Lizard, jscpd,
  Trivy, OSV, Gitleaks; Ruff is Python-only, Biome is JS/TS-only).
  No PMD / golangci-lint / Cppcheck / Bandit adapter exists yet.
  F1 covers Python (requirements.txt, pyproject.toml), JS/TS
  (package.json), Java (pom.xml) and Go (go.mod) fully; Rust
  (Cargo.toml), Ruby (Gemfile) and PHP (composer.json) manifests
  are parsed but have no registry client, so only the
  deprecated-list check can fire for them.
- **"Files scanned" counts only the own-rules file list.**
  External tools scan the whole working copy, so their findings
  can point at files the scan never counted (Semgrep's 9 YAML
  findings on sinatra's workflows, Trivy/OSV on turbine's
  `yarn.lock`). A scan can even report findings with 0 files
  scanned when no source extension matches — fixed for Kotlin by
  adding `.kt`, but the count itself still excludes non-source
  files the tools see.
- **Trivy and OSV disagree on `uv.lock`.** On jinja, OSV reports
  98 vulnerabilities in `uv.lock` (dev dependencies) while Trivy,
  with a current database, reports 0 on the same file. Both tools
  ran correctly; they weigh lockfile dev dependencies differently.
  CodeScope reports both numbers as-is.
- **ZIP input.** A ZIP with one top-level folder is stripped to
  that folder's contents on extraction (fixed 2026-12-01), so a
  ZIP scan now behaves exactly like a GitHub clone. Before the
  fix the same project got different finding paths and different
  Ruff isort results depending on the zip layout.
- **R5 cannot see a library's public API.** A function that is part
  of a library's public surface but never called inside the project
  itself (e.g. `requests.utils` helpers, `bottle.cookie_encode`)
  still reads as dead code — the rule can only see calls inside the
  project. The remaining 7 R5 findings on the 5 real projects are
  all this case (now Low severity); the finding text says "never
  called anywhere in the project (dead code — or public API for
  downstream users; check before removing)".
- **R3 reports zero on the 5 real projects.** That is the honest
  result of the narrowed rule (top-level + import-connected only),
  not a disabled rule: the sample-js `formatDate` case still fires
  (regression-tested), and these five mature projects simply have
  no two top-level definitions that can hide each other at import
  time. R4 is also zero: every cycle in these projects runs through
  a guarded import (mostly `if TYPE_CHECKING:`) or a stdlib import
  misread as local.
- **jscpd still reports real duplication.** The remaining 19
  jscpd findings on the 5 projects are all cross-file (e.g. 13 in
  click's `src/`); the 1 chalk survivor is vendor-vs-vendor code.
- **Dedup used to merge distinct findings (fixed 2026-12-01).**
  `Finding.dedup_key()` in `codescope/models.py` used to key on
  (file, line, rule_id), so two different F1 findings on the same
  file and line collapsed into one: in sample-deps the moment F1 High
  was dropped and only the lodash F1 Medium survived. The key now
  also includes the normalised message (first 120 chars, lowercased,
  stripped), so distinct findings stay separate while true duplicates
  (same file, line, rule and message) still merge.
- **`is_used()` used to count the manifest itself (fixed 2026-12-01).**
  `future.py` used to search every discovered file, including
  `requirements.txt` / `package.json`, so a deprecated package that
  is listed but never imported still counted as "actually used" and
  was reported High instead of Low. Manifest files
  (`requirements.txt`, `package.json`, `package-lock.json`, `pom.xml`,
  `go.mod`, `Cargo.toml`, `pyproject.toml`) are now excluded from the
  usage search, in `is_used()` and at the `check_dependencies` call
  site; the Low "listed but never imported" branch is reachable.
- **Rescan comparison used to miscount after line shifts (fixed
  2026-12-01).** `fixer.rescan_compare()` (`codescope/fixer.py`)
  used to key on exact (file, line, rule_id), so any fix that adds or
  removes a line made all later findings in that file look
  "resolved". It now matches on (file, rule_id, normalised message)
  and ignores line numbers.
- **The fixer used to need the venv on `PATH` (fixed 2026-12-01).**
  `fixer.py` used to run bare `ruff` / `biome`, while the tool runner
  falls back to `.venv/bin`. It now has the same fallback (PATH
  first, then `<repo>/.venv/bin/<tool>`, resolved relative to the
  fixer module file), so `python -m codescope apply` works with plain
  system Python and no venv activated.
- **R9 used to miss `pycrypto` (fixed 2026-12-01).** The code imports
  it as `Crypto`, so the symbol table records the import name
  `Crypto`, which does not match the package name `pycrypto`. R9 now
  uses a small alias map in `codescope/rules.py` (`pycrypto` →
  `Crypto`, `moment` → `moment`, `nose` → `nose`, `pillow` → `PIL`,
  `pyyaml` → `yaml`, `beautifulsoup4` → `bs4`). The symbol table
  itself is unchanged — it still records the name as imported.
