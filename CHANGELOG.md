# CodeScope — Changelog

History of the build, the test rounds, and the fixes. The README describes
the project as it is now; this file records how it got there.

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
