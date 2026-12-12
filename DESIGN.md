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
- R2 cross-file wrong argument count (proposal R1) — NARROWED
  2026-12-01 (round 2): only top-level non-method non-nested
  definitions; Python builtins / JS globals are never checked
  against project definitions; a call whose callee name is bound in
  the enclosing function (parameter, walrus/assignment target, local
  variable — e.g. a pytest fixture) resolves to that local binding,
  not to a top-level definition; only fires when the defining file
  and the calling file are in the same connected component of the
  local-import graph. JS: optional (`?`), default-valued and rest
  (`...`) parameters are not required. Fix round 3: the maximum is
  the POSITIONAL count (`FunctionDef.positional_count` — a
  destructured parameter `function f({a, b})` binds two names but
  takes one positional argument), plus Python keyword-only
  parameters (`kwonly_count`), which are passable as keywords;
  when no positional count was recorded the max falls back to
  len(params). The old max (len(params)) let a two-argument call
  to a destructured parameter slip through (false negative only).
- R3 duplicate definition across files (proposal R10) — NARROWED
  2026-12-01 (round 2): only top-level (not method, not nested,
  not dunder, not `@overload` / TS overload signatures, not in test
  files or `conftest.py`) definitions that can actually hide each
  other at import time: either a direct top-level (unguarded) local
  import runs between the two defining files in either direction, or
  some third file imports the name from both files. NOT a collision
  when one file imports the name from the other and defines it
  itself — a deliberate wrapper / re-export (click's `termui.getchar`
  lazily imports `_termui_impl.getchar`; `_compat` imports
  `_get_windows_console_stream` on Windows and defines a fallback
  elsewhere). The same name in two standalone scripts, example
  programs, or test files is normal, not an error.
- R4 circular import (proposal R9) — NARROWED 2026-12-01 (round 2):
  only top-level, unguarded imports form the graph. A guarded import
  (inside `if TYPE_CHECKING:` — erased at runtime — inside a
  function, or inside `if`/`try`) cannot deadlock the import, so a
  cycle that exists only through guarded imports is not reported.
  The resolver is stdlib-aware: an absolute import of a stdlib
  module (`from types import TracebackType`) is stdlib, never a
  project file of the same name (only a top-level module of that name
  at the project root would shadow stdlib). `from . import submodule`
  resolves to the submodule file.
- R5 dead function never called in whole project (proposal R3) —
  NARROWED 2026-12-01: top-level only (not methods, not nested
  functions); skipped when decorated (framework/CLI entry point),
  imported by name from another file (public API), or listed in a
  module-level `__all__`. Round 2: also skipped when the function is
  loaded anywhere without being called (passed as a callback, stored
  in a dict, assigned to a variable, read as `module.func`), when it
  is imported under an alias, when it lives in vendored code (a
  `vendor/` directory), or when it is defined in a JS/TS test file.
  Severity is Low, not Medium: after those checks, what is left is
  mostly a library's public API that no code inside the project
  itself happens to call, and the rule cannot tell "public API for
  downstream users" from "dead code" — the finding says so.
- R6 company-banned old function, configurable list e.g. connect_db_v1, login_old (proposal R4)
- R7 missing config key, config.json vs code (proposal R5)
- R8 missing DB table, schema/migrations vs SQL strings in code (proposal R6)
- R9 deprecated package actually used in code, e.g. moment, nose (proposal R7)
- R10 old API version v1 in code (proposal R8)
Basic rules (prefix B): B1 undefined variable (single file),
B2 duplicate definition (same scope), B3 wrong argument count
(same file), B4 missing import/module, B5 unreachable code after
return, B6 possible division by zero.
- B1 — NARROWED 2026-12-01 (round 2): module dunder names set by
  the import system (`__file__`, `__name__`, `__package__`,
  `__loader__`, `__spec__`, `__cached__`, `__builtins__`,
  `__path__`) count as defined everywhere (JS: `__dirname`,
  `__filename` are known globals); lambda `*args`/`**kwargs` count
  as defined; names bound anywhere in a block (including
  `if TYPE_CHECKING:` imports and closure forward references) count
  as defined in that block.
- B2 — NARROWED 2026-12-01 (round 2): `@overload` definitions are
  skipped; definitions in different `if`/`elif`/`else` or
  `try`/`except` branches are alternatives, not duplicates; a
  same-branch repeat only fires when the earlier definition was
  never loaded between the two and was not decorated; the name `_`
  is exempt.
- B3 — NARROWED 2026-12-01 (round 2): same treatment as R2 — only
  top-level non-method non-nested same-file definitions, builtins
  skipped, names imported into the file skipped, locally-bound
  calls skipped. Fix round 3: same positional-count maximum as R2
  (`_max_args`: positional count + keyword-only count).
- B4 — NARROWED 2026-12-01: guarded imports (inside try/except
  ImportError, an `if`, or a function/method body — optional/lazy
  imports) are not flagged, and dotted imports resolve by suffix
  (`complex.cli` → `examples/complex/complex/cli.py`). Round 2:
  `setuptools` in a file named `setup.py` is not flagged, and no
  import in a Sphinx docs config (`conf.py` under a `docs`/`doc`/
  `documentation` directory) is flagged. Fix round 3: existence
  is judged against EVERY file in the working copy
  (`SymbolTable.all_files`, vendored included) — a module that
  exists on disk is not missing just because no rule runs on it
  (fmt's vendored `support/docopt.py`, imported by `release.py`).
- B5 — NARROWED 2026-12-01 (round 2): a bare `yield` / `yield from`
  expression statement after a terminator is exempt — it is the
  idiom that marks a function as a generator, not dead code.
- B6 — NARROWED 2026-12-01 (round 2): skipped in test files
  (deliberate `1/0` to trigger an error path is a test, not a bug).
Plus: syntax errors SYNTAX (file, line, message), and future-error rules F1
(deprecated/outdated/EOL dependency, see future.py).

## Tool-output noise rules (2026-12-01, round 2)
- Biome: findings on documentation/asset files (.md, .svg, .yaml,
  .yml, .html) are dropped; pure `format` findings are dropped
  entirely — formatting adds no code-quality signal, and real lint
  findings are kept as reported.
- jscpd: duplication is only reported between two real code files,
  neither of them a test file, and never within the same file
  (repeated API wrappers and platform `if`/`else` branches inside
  one file are not duplication worth reporting).

## Tool-output noise rules (2026-12-01, fix round 3)
- Vendored files (`codescope/vendored.py`, `is_vendored`) are
  excluded from the own-rules scan AND their findings are dropped
  in the normalizer (the single choke point for all tools) — a
  vendored file must produce zero findings from any source. A
  file is vendored when ANY signal fires: (1) a path component in
  {vendor, vendored, third_party, third-party, thirdparty, extern,
  external, deps, _vendor}; (2) a strict header marker in the
  first 30 comment lines (`vendored`, `this file is a copy of`,
  `do not edit/modify`, `auto-generated file`, `generated by`
  + script/tool/codegen/generator); (3) a foreign copyright — the
  leading `Copyright` line names a holder nobody in the project
  knows (project holders = holders in >=20% of copyrighted files,
  or >=3 files across >=2 top-level directories, plus root
  LICENSE/COPYING/NOTICE holders; disabled entirely when no
  holder qualifies — fail open). Deliberately NOT signals: bare
  `generated by`, bare `third-party`, `copied from`, bare
  `auto-generated` (all produced false positives on real code).
  Header/copyright are read from comment lines only, markers in
  the first 30 lines, copyright in the first 100. Validated on
  all 17 real projects: chalk 6, fmt 4, jinja 1, sinatra 2,
  zlib 5, all others 0, zero false positives on own code.
- Biome: findings on files under a `doc` / `docs` / `site`
  directory are dropped (Maven-site diagram scripts,
  documentation stylesheets — not code the project owns).
- Lizard DOES support Kotlin (a `KotlinReader` ships in 1.26.1);
  a Kotlin project with 0 Lizard findings is a true negative
  (turbine: 200 functions, max CCN 10 < 15), not missing support.
- Trivy vs OSV on `uv.lock`: verified 2026-12-01 — Trivy 0.76.2
  parses a `uv.lock` (target listed, packages parsed) but matches
  no vulnerabilities in it, while OSV reports them (jinja: OSV
  98, Trivy 0; a minimal `uv.lock` with only urllib3 2.4.0 gives
  Trivy no Results at all, the same pin in `requirements.txt`
  gives 10). This is a Trivy limitation, not a CodeScope bug, so
  CodeScope does not re-feed the file — it reports both numbers
  and adds a scan warning when OSV finds >=1 vulnerability in a
  `uv.lock` and Trivy finds 0 there, naming the OSV count as the
  number to trust.
- Biome: `lint/style/*` findings are dropped too — style
  preferences, not defects (ky's `noNonNullAssertion` fired 172
  times on deliberate `!` uses). Correctness / suspicious /
  security / complexity / assist findings are kept.
- jscpd: test files are recognised across languages — Go
  `*_test.go`, `*Test.java` / `*Test.php` / `*Tests.cs`, stems
  ending `_test` / `Test` / `Tests`, and `*Test` directories
  (`commonTest`, `jvmTest`). Duplicates lying entirely inside the
  leading license/import header of BOTH files (license header,
  `<?php`, `declare(`, `namespace`/`package`, `use`/`using`/
  `import` lines, Go import-block paths, tracked multi-line
  `/* ... */` and `"""` blocks) are dropped — every file carries
  the same header. A duplicate reaching any real code line in
  either file is kept. Files that cannot be read fail OPEN (kept).
- JS/TS collection (symbol_table.py): destructuring binds names —
  `const {a, b: c} = x` binds `a` and `c` (not the key `b`),
  `const [x, , y] = arr` binds `x` and `y`, nested patterns
  recurse; the same bindings apply to `for (const [a, b] of xs)` /
  `for (const {a} of xs)` (the pattern is a direct child of the
  for-in statement, no declarator wraps it), to method parameters
  (`method_definition` branch — the walk had none), and to
  `catch ({message})`. Destructured function parameters count as
  one required positional in R2's min_args and one positional in
  `FunctionDef.positional_count`; all bound names go into `params`.
  Fix round 3: the regex fallback (no Tree-sitter) now splits
  parameter lists brace/bracket-aware (`f({a, b}, c)` is two
  parameters, not three) and parses an arrow's captured parameter
  list instead of re-scanning from past `=>` (the old code read
  the arrow BODY as its parameters).
- `future.parse_manifests` now also parses `pyproject.toml`
  (PEP 508, markers stripped before version extraction),
  `Cargo.toml` (any `dependencies` / `dev-dependencies` /
  `build-dependencies` table, incl. target-specific), `Gemfile`
  (`gem 'name', '~> 1.2'`) and `composer.json` (`require` +
  `require-dev`, platform packages skipped). Fix round 3: registry
  clients exist for every manifest except pom.xml / go.mod —
  PyPI, npm, crates.io (`crates_info`), RubyGems
  (`rubygems_info`) and Packagist (`packagist_info`, incl. the
  abandoned-package flag as `deprecated`) — all free public APIs,
  no auth, all failing open on network failure. Only pom.xml /
  go.mod deps still get the deprecated-list check only.
- `input._extract_zip` strips a single top-level directory, so a
  ZIP scan behaves exactly like a GitHub clone (same finding
  paths, same Ruff isort first-party detection). Flat ZIPs and
  multi-top-level ZIPs are untouched.

## External-tool severity & context (2026-12-12 false-positive audit)
Six fresh repos scanned, 694 Critical/High findings verified
line-by-line, ZERO true at stated severity. Root causes were all
severity/context mapping in the normalizer, not the tools: Biome
"error" mapped to Critical (import sorting = Critical), Semgrep
security rules firing on test data and other languages' files,
secret scanners flagging test fixtures/docs examples/RFC sample
values, and dependency advisories ignoring dependency scope,
duplicating across OSV/Trivy (and within OSV: PYSEC+GHSA alias
ids), and reporting scanner-resolved versions pinned nowhere.
Fixes live in `normalizer.py` (the single choke point), NOT in
shipped tool configs — a `--config-path` Biome/Gitleaks config
would override the scanned project's own config, and Semgrep's
auto ruleset cannot be scoped per rule. Tools run unmodified;
production-code detection is undiminished. Universal rules only:
- Biome severity by rule category: assist/a11y → Low,
  correctness/suspicious/complexity/performance/nursery → Medium
  at most, security → High at most, parse errors Critical; named
  idiom rules (noInnerDeclarations, noAssignInExpressions, …)
  capped Low with reasons in code. Proven-false idioms dropped:
  noDuplicateTestHooks when the hook name is locally bound
  (`var after = require('after')`), noGlobalAssign on CommonJS
  `exports`/`module` in .js/.cjs. `lint/style/*` and `format`
  remain dropped (2026-12-01 rounds).
- Path context (`normalizer.path_context`): test / fixture /
  example / docs directories and test/doc filenames. Semgrep,
  secret, Biome and Trivy-misconfig findings there cap at Low
  and are labelled `[test-context: severity capped at Low]`
  (etc.). Production paths keep full severity.
- Semgrep language-scoped rules only fire on that language's
  files (JS rule on JSON test vectors or a Go test = dropped);
  generic/unknown prefixes fail open. Insecure-transport
  findings whose only URL targets are example/loopback hosts
  cap at Low.
- Secrets: published sample values (RFC 6455 nonce, AWS/Stripe
  docs examples) dropped; placeholder-marked values cap Low;
  private-key/AWS-key findings canonicalised (rule id, message,
  header line) across Semgrep/Gitleaks/Trivy so dedup merges
  the same secret reported by several tools into one.
- Dependencies (OSV/Trivy, and F1 in future.py): scope read from
  the repo's own manifests — runtime pins full severity,
  dev-only → Medium, test/docs/example manifest or section →
  Low, Go indirect/test-only-import → Medium, unknown → full
  (fail open). Manifest formats understood: requirements*.txt
  (section headers + filename scope), pyproject.toml (deps /
  optional extras / dependency-groups / Poetry / uv dev-deps),
  uv.lock (reachability from the root package through runtime
  vs dev groups), poetry.lock, Pipfile(.lock), package.json,
  package-lock.json (`dev:true`), yarn.lock, pnpm-lock.yaml,
  go.mod (`// indirect` + import scan), Cargo.toml/.lock,
  Gemfile(.lock), composer.json/.lock, pom.xml (`<scope>`).
  Yarn/pnpm/Gemfile scope is path-context only (no dev flag in
  those lockfiles) — documented limitation.
- Phantom versions: an OSV finding whose claimed package
  version is exact-pinned in NO manifest/lockfile of that
  ecosystem in the repo is dropped (scanner-resolved unpinned/
  transitive version; the declared range allows a fixed one).
  Trade-off, stated plainly: a transitive version forced by a
  pinned parent's metadata but absent from every repo manifest
  also drops — without a lockfile the repo does not pin it, and
  committing a lockfile makes it reportable again. Parse
  failures fail open (finding kept).
- OSV advisory groups collapse to one finding (CVE id
  preferred, group max_severity); OSV and Trivy reports of the
  same package+advisory in the same manifest are canonicalised
  identically so dedup merges them. Sample-deps Standard:
  59 → 15 (dependency findings 49 → 7: 42 OSV = 21 advisories
  × 2 alias ids, 12 phantom groups dropped, 7 real pinned
  advisories deduped with Trivy's 7; own rules 10 → 8 from the
  own-rule fixes). sample-python 13 and sample-js 8 unchanged
  in count (organizeImports Critical → Low).
- Regression tests: `tests/test_tool_false_positives.py`,
  synthetic, both directions for every fix (false/test-context
  must not fire Critical/High; true/production MUST still fire).

Medium/Low round 2 (same 6 repos, every Medium/Low verified;
root cause was flat Medium): severity now scales with substance
in the normalizer, still universal rules only.
- jscpd: Medium only for substantial duplication (≥8 substantive
  executable lines, or ≥10 lines with ≥5 substantive; blank/
  comment/docstring/import/brace/annotation/signature-param/
  kwarg lines are not substantive). Comment-dominated clones
  with no logic (shared Javadoc) and trivial token clones drop;
  signature/docstring parity stays Low. Overlapping fragments
  (same file pair) and pairwise reports of one clone class
  (near-identical anchor) cluster into ONE finding listing the
  other locations. Example/benchmark/sandbox/docs context caps
  Low labelled; test files still drop entirely.
- Lizard: CCN 16–19 Low, ≥20 Medium (CCN 16 no longer equals
  CCN 53); test/example/docs context caps Low labelled, incl.
  Go test-helper packages (import "testing", not *_test.go).
  `sandbox/`/`playground/`/`benchmarks/` dirs and
  `*Benchmark.*` files count as example context everywhere.
- Biome: named style/idiom rules cap Low regardless of category
  (useOptionalChain, useArrowFunction, noArguments,
  noThisInStatic, noGlobalIsFinite/IsNan, useRegexLiterals,
  noDocumentCookie, noRedundantUseStrict, unused parameters,
  noThenProperty, noUseless* simplifications — full list with
  reasons in `_BIOME_RULE_CAPS`); noExplicitAny/noBannedTypes
  Low only in `.d.ts` declaration files (Medium in
  implementation TS); unused catch bindings Low (unused
  variables stay Medium). Proven-false idioms drop: 'use
  strict' in CommonJS (module type from extension, ESM syntax,
  nearest package.json "type"; ESM keeps it Low), safe
  `Object.prototype.<m>.call(...)` form, destructured/parameter
  Object.prototype members (not globals), chained
  `var x = module.exports = …` export, documented enum aliases,
  and the var-redeclaration scope bug (unused / used-before-
  declaration on a redeclared or parameter+var binding that is
  actually used). Intentional thenables cannot be distinguished
  from accidental ones generally: kept at Low.
- Semgrep: same-mechanism insecure-HTTP rules canonicalise to
  one `insecure-http-request` finding per location; cooldown /
  minimum-release-age hardening rules cap Low; mechanism checks
  drop proven-safe shapes — cookie flags assigned from config,
  request cookies (AddCookie), express-session/cookie-session
  safe defaults (no-domain/no-expires/no-httponly/no-path;
  no-secure still fires for express-session), escaped or
  JSON/object response writes, readdir-name / literal-filename /
  startsWith-guarded path joins, assertion-only TLS bypass,
  http.Agent (not a server), literal-first-arg console format
  strings, read-only prototype-pollution traversals, bidi
  characters as data/escaped form, and developer `#nosec`
  suppression (incl. math/rand use sites). Weak-hash (HMAC/
  nonce/checksum role), eval/exec of a developer-named file,
  and deserialisation unescape cap Low; the unsafe shapes keep
  full severity. Known limitations, stated plainly: wildcard
  postMessage to self (token polyfill) and static-identifier
  response writes cannot be proven safe generally and stay
  reported; math/rand without suppression stays Medium.
- Truthfulness: reported paths keep leading-dot segments
  (`.github/workflows/…`, `.npmrc` — `_rel` stripped them), and
  cap labels say "severity capped at X" only when the cap
  actually lowered the severity, else "severity ceiling X".
- Regression tests: `tests/test_medium_low_tools.py`, synthetic,
  both directions (false/shape case drops or caps; true
  production case MUST still fire at full severity).
- F1 future-error (future.py): a declared version spec is parsed
  as what it is — exact pin, range, or non-registry — per
  ecosystem (PEP 440, npm semver, Cargo caret-default, Ruby ~>,
  Composer ^/~, Maven intervals, Go exact). Only exact pins say
  "pinned at"; a range that already allows the latest release
  produces NO finding (nothing to upgrade), a range excluding
  latest is Low worded with the constraint; sibling lockfiles
  resolve ranges to "locked at X" (ambiguous multi-version
  resolutions are left unresolved, never guessed). Outdatedness
  is weaker than vulnerability, so F1 caps one step below the
  advisory model: deprecated/yanked+used High runtime / Medium
  dev / Low test-docs-example; exact pin a major behind Medium
  runtime, Low in every non-runtime scope; within-major Low;
  stale (>2y, no release) Low on its own, and stale-at-latest
  wording says no newer version exists. Scope is read from the
  manifests themselves (requirements.txt section comments and
  filename, pyproject extras, package.json/composer/Cargo dev
  sections, Gemfile groups, pom scope, path context) and capped
  findings carry truthful labels. Regression tests:
  `tests/test_medium_low_future.py`.
- Own rules (rules.py): the same path-context cap now applies
  at the single `_finding` choke point — R1–R10 + B1–B6 in
  test/fixture/example/docs paths cap Low with the round-1
  label, sharing `normalizer.path_context` so the definitions
  cannot drift; label only when severity is actually lowered;
  SYNTAX exempt (Critical anywhere). R3 only fires when a
  definition can actually enter a common namespace (JS/TS:
  exported from its module; Python: not underscore-private
  outside `__all__`/imports; decorated registry entries reached
  qualified do not collide; shared-importer/star shapes still
  fire). R10 requires an absolute URL (scheme+host or //host)
  with a /v1/ segment — own relative routes and test strings
  never fire — and no longer asserts a shutdown date. R5
  reference tracking is field-aware in the JS Tree-sitter walk
  (default-parameter values, assignment values, destructuring
  defaults are uses; `export {x}`/export const/class recorded
  as exported). Regression tests:
  `tests/test_medium_low_own_rules.py`.
- Re-verification fixes (stream D, same round): OSV/Trivy dedup
  identity is advisory+package+version+manifest — the scope
  label in a vulnerability message is always "severity ceiling
  X" (truthful whether or not the cap bound that tool's native
  rating), never severity-dependent wording that breaks dedup.
  An unrecognised requirements section header ("# Packaging"
  after "# Documentation") resets scope to the file default
  instead of inheriting the previous section (both the
  normalizer and F1 read sections identically; a long
  explanatory note under a header keeps its scope). F1 labels
  say "severity ceiling X" when the base severity was already
  at/below the cap, "capped at X" only when actually lowered.
  jscpd scaffold clones drop: at most one substantive line
  present, none of it actually identical between the sides,
  the rest comment/import frame plus at most a mandated
  signature (import block/tail and Javadoc+signature clones
  that reach into the following declaration); real idiom
  clones keep an identical logic line and stay Low. Fragment
  chains tiling one copy (same file pair, same order, gaps
  ≤8 lines on both sides) cluster into one finding measured
  on the merged span; a smaller fragment overlapping a larger
  same-pair clone on one side only is absorbed without
  extending the measured span. Clustered location lists are
  deduped by (file, start) and never list the anchor block
  itself. Semgrep missing-integrity drops inline `<script>`
  and same-origin relative resources (SRI applies only to
  external script/link URLs, which still fire).
- Final re-verification fixes (stream E, same round): jscpd
  trivial token clones drop — no identical logic line, at most
  one identical declaration/comment line, and no aligned
  identical line is token-shape coincidence, not duplication
  (real small clones keep an identical logic line, several
  identical declaration/comment lines, or aligned identical
  lines). Fragment tiling also merges a signature fragment
  with its docstring-parameter fragment when one copy's extra
  docstring lines push the gap past 8 on one side (near-
  contiguous on the other, gap ≤32, comment-dominated small
  fragment); code-heavy neighbouring copied methods stay
  separate. Clone severity measures effective substantive
  lines: guard/delegation idiom lines (null check, bare/null
  return, null-sink call, delegate-forwarded call) do not
  count, so a clustered idiom span is Low however long
  clustering stretches it, while logic clones keep Medium.
  Clustered location lists collapse sub-fragment starts
  inside the same copy to the earliest start; separate copies
  in one file stay listed.
- Round 4b residuals (siftly re-scan: 360 → 292, Critical 0,
  High 0; residual false/wrong-severity fixed universally,
  no check deleted): Semgrep len-all-count scans the full
  parenthesised `len(...)` expression by paren balance (a
  multi-line INSERT…RETURNING count is not `len(QUERY.all())`;
  a neighbouring `.returning(` does not silence a plain
  count). Biome missing-dependency drops only when proven:
  the dep is an unmemoized local function capturing only
  stable bindings (imports, module scope, useState setters,
  refs — adding it would re-run the effect every render;
  capturing state/prop/derived or useCallback still fires),
  or i18n `t` with `i18n.language` already in deps (prop `t`
  still fires). Dynamic `role={...}` suppresses an aria
  finding only when the expression evidences a supporting
  role (fallback/mapping literal, default); a bare
  passthrough keeps firing. jscpd classifier: declaration-call
  continuations by paren balance (mapped_column/Column/
  __table_args__/StyleSheet.create arguments), hook/framework
  binding lines, dunder config, listener registration, bare
  JSX boolean attributes are declaration; super()/t()/
  active-guard lines are idiom. Round 4c: multi-line named
  imports parse for the stable-capture proof; a block
  comment inside a declaration continuation no longer
  desyncs the classifier; config/data and arrow-handler
  openers are declaration; fetch-effect frame, retry/reset,
  generic error-construction and bare member-return lines
  are idiom. Round 4d classifier desyncs fixed: a bare
  quoted line is an import path only in the leading
  boilerplate/import block (string-list entries are
  duplicated data); call chains/openers (`void foo().then(`,
  `void foo(id, {`) are not bare signatures; an arrow-IIFE
  opener does not start a declaration continuation over its
  body. Cluster tiling is near-contiguous only (deep span
  overlap is containment, decided by duplicated text, so a
  distinct-text clone inside a larger cluster's spans
  survives), and a cluster anchored on a small fragment
  re-anchors to its substantive unit pair. Cluster drops are by
  substance, not ratio: no identical logic line,
  field-declaration-dominated ORM/type surface, or a small
  idiom fragment (≤1 effective code line in ≤6 identical
  lines, one pair, or ≤1 identical executable line in any
  number of regions) — with exemptions that keep real
  units: JSX form-field/button clones (≥4 identical JSX
  lines incl. ≥2 opening/attribute lines in ≥6, dense and
  near-identical at cluster level, or ≥6 JSX lines incl. ≥3
  opening/attribute lines in ≥8 at ratio ≥0.6 when one side
  carries extra style lines; closing-tags-only fragments
  drop), config/style surface units (≥6 identical config
  lines in ≥8 at ratio ≥0.7), small argument/prop units
  (≥2 identical argument lines carrying real values in a
  4–8-line clone at ratio ≥0.85, Low; a same-name
  passthrough kwargs tail carries none and drops),
  mirrored-API methods
  (≥2 signature lines — a kwargs call tail is not one),
  error-class boilerplate clusters (≥4 regions with ≥2
  identical executable lines, once at Low), and large
  declaration surfaces (below).
- **jscpd severity scale (rounds 4b–4d, pinned at the
  boundaries in `tests/test_round4b_jscpd.py`,
  `tests/test_round4c_residuals.py` and
  `tests/test_round4d_jscpd.py`)**: Medium is earned by
  exact-common substance AND density together, by any one
  path — (A) substantive: ≥8 identical effective code lines
  (identifier-normalised counts at token ratio ≥0.8), ratio
  ≥0.4, and at least half the fuller side actually identical
  (comment/import lines excluded from the identical count);
  (A') absolute: ≥15 identical effective code lines at ratio
  ≥0.35, Medium even inside a longer span; (B) dense unit:
  ≥15 identical non-comment lines forming one unit at ratio
  ≥0.7, ≥half identical, ≥4 code lines or a JSX unit (a
  fetch-effect frame / simple API wrappers carry ≤3 once
  frame idiom is excluded and are Low), not field-declaration
  scaffold unless a JSX unit (a copied error class or
  pill-row is Medium although its frame lines are
  declaration-shaped), and not spread over ≥7 regions (the
  same frame/JSX boilerplate in many places reports once at
  Low; paths A/A' and large declaration surfaces are exempt
  from that cap); (C) small logic: ≥5 effective code lines
  dominating a ≥9-line identical span at ratio ≥0.75, with
  density counted in identical executable lines (a verbatim
  small unit's frame lines are part of the copy; ≤4-code
  wrappers/request helpers stay Low); or a
  large declaration surface (≥16 identical declaration lines
  in ≥20 identical lines at ratio ≥0.75, identical code at
  most max(2, declaration/8) — a ~96-line token/style
  surface is Medium even with a few code-shaped lines,
  while a single-button style or small type/ORM surface
  stays Low/dropped). Everything else is Low — in particular scaffold-heavy
  spans whose identical lines are a minority of the span
  (screen scaffold is Low however long the claimed span), and
  exact clones of ≤10 lines with fewer than 5 dominating code
  lines. Accepted residual: a single static JSX i18n fragment
  shaped like a small JSX unit cannot be separated from a
  true small JSX clone by line shape alone; the fragment bar
  above drops the pair-only form, and anything larger that
  survives reports at Low.

## Language coverage (measured 2026-12-01, 12 real projects)
- Own rules (R1–R10, B1–B6, F1-deprecated-list) cover Python and
  JS/TS only. Every other language is covered by the external
  tools alone: Semgrep (all 12 — incl. Ruby rules and GitHub
  Actions YAML), Lizard (complexity, incl. C/C++/Go/Rust),
  jscpd (duplication, all code extensions), Trivy + OSV
  (vulnerabilities in lockfiles/manifests), Gitleaks (secrets).
  Ruff is Python-only, Biome is JS/TS-only (it also lints stray
  `.js`/`.css` files in other-language repos, e.g. a Maven site
  diagram script).
- Source extensions (config.SOURCE_EXTENSIONS): .py .js .jsx .ts
  .tsx .java .go .c .cpp .h .cs .rb .php .rs .kt .kts .swift .scala.
  Kotlin (.kt/.kts) was missing until this round — a Kotlin
  project scanned 0 files and reported "done".
- No PMD (Java), golangci-lint (Go), Cppcheck (C/C++) or Bandit
  (Python security) adapter exists; those are follow-ups, not
  built in this round. No Go/Java/Ruby/PHP/Rust/Kotlin toolchain
  is installed on this VM — the external tools above are the only
  coverage those languages get here.
- Scan counts are three honest numbers (fix round 3): `files_scanned`
  = source + manifest files the own rules analysed (vendored files
  excluded); `files_total` = every file in the working copy except
  EXCLUDE_DIRS (the file universe the external tools can report
  on); `files_with_findings` = distinct files with >=1 finding.
  The old single "files scanned" count implied files were checked
  when they were not (workflow YAML, lockfiles) — the CLI and the
  dashboard now print all three.
- Trivy and OSV disagree on `uv.lock` (jinja: OSV 98, Trivy 0,
  same file, current DBs) — verified a Trivy 0.76.2 limitation
  (it parses the lockfile but matches no vulnerabilities in it),
  not a CodeScope bug; both numbers are reported as-is and a scan
  warning is added when OSV finds >=1 vulnerability in a `uv.lock`
  and Trivy finds 0 there (see the fix-round-3 noise rules).
- JS/TS collection (symbol_table.py): Tree-sitter offsets are BYTE
  offsets into UTF-8 — slice the UTF-8 bytes and decode, never slice
  the Python str. Function parameters (including bare callback
  parameters, `x => x(v)`) and imported binding names count as
  defined names. Known globals include `structuredClone`.
  Round 2: `FunctionDef.is_overload` (Python `@overload`, TS
  overload signatures with no body); `Import.source_names`
  (pre-`as` names) and `Import.level` (relative-import level);
  `SymbolTable.name_uses` (bare + attribute loads — a reference is a
  use, not just a call) and `SymbolTable.imported_original_names`;
  `CallSite.locally_bound` (callee bound in the enclosing function).
- Import resolution (rules.py `_resolve_local_import`): suffix
  matching resolves imports under a wrapper directory (a ZIP scan
  extracts to `<work>/<project>/`); absolute imports of stdlib
  module names never resolve to a same-named project file;
  `from . import submodule` resolves to the submodule.
- `future.parse_manifests` searches recursively (not just the
  project root), so a `docs/requirements.txt` is found too.
- `tools.run_all` runs the 8 tools in parallel (ThreadPoolExecutor,
  max 8 workers) and reassembles results in TOOL_KEYS order; each
  tool uses its own temp file/dir, so runs cannot interfere.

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
(R2 High, R1 High); R3,R10 = Medium; R5 = Low; R6 = High; R9,R10 = future-error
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
    scan_context.py # single-pass parse context (Phase 5): read once, parse once, reuse
    symbol_table.py  # whole-project symbol table
    rules.py     # own rule engine R1-R10 + B1-B6 + SYNTAX
    future.py    # dependency parsing + registry/EOL/outdated checks
    tools.py     # subprocess runners for the 7 tools, timeouts, --version checks
    normalizer.py# each tool JSON -> list[Finding]
    store.py     # SQLite: scans + findings tables, scan history
    scanner.py   # orchestrate everything, returns scan_id + findings
    server.py    # FastAPI app: /api/* endpoints, job model, static frontend
    vendored.py  # vendored-file detector (path/header/copyright signals)
    fixer.py     # diff preview, safe apply (ruff --fix, biome --write, dep bump), rescan compare
    app.py       # Streamlit dashboard
  tests/  samples/sample-python/  samples/sample-js/  samples/sample-deps/
```
## Module contracts (function names others depend on — keep these exact)
- `input.prepare_source(source, dest_dir) -> Path` — source is a GitHub URL or
  a .zip path; clones/extracts SAFELY (zip-slip guard, no symlinks, size cap
  200 MB / 5000 files) into dest_dir/work; returns working-copy Path.
  `input.discover_files(root) -> list[Path]` — relative paths, skips EXCLUDE_DIRS.
  `input.discover_project(root, profiler=None) -> DiscoveryResult` (Phase 3) —
  ONE scandir traversal returning the rule-run list, the vendored-included
  list, the total file count, the manifest list, the skipped files with
  their exact exclusion reason, and the per-file guard classifications.
- `scan_context.build_scan_context(root, files, profiler=None) -> ScanContext`
  (Phase 5) — reads, fingerprints (SHA-256) and parses every file exactly
  once; `ScanContext.tree(rel)` / `.text(rel)` / `.error(rel)` serve the
  stored parse. `context.clear()` drops trees + texts after the rules
  (fingerprints survive). Nothing from the context is ever serialised.
- `parser.parse_python(path, text) -> ast.Module | None` + syntax error info;
  `parser.parse_js(path, text) -> tree | None` (Tree-sitter, None + recorded
  error if unavailable/unparseable — never crash the scan).
- `symbol_table.build(root, files) -> SymbolTable` with
  `.functions: dict[name, list[FunctionDef]]` (name, file, line, params, calls),
  `.variables`, `.imports: dict[file, list[Import]]`,
  `.config_keys: set`, `.db_tables: set`, `.package_imports: dict[pkg, list[(file,line)]]`.
  `FunctionDef` = dataclass(name, file, line, params:list[str], calls:list[str]).
  Fix round 3: also `positional_count: int | None` (one per
  parameter position — a destructured parameter counts once) and
  `kwonly_count: int`; `SymbolTable.all_files` lists every
  source/manifest file in the working copy, vendored included,
  for B4's existence check only.
  Phase 6: `symbol_table.build(..., context=None)` consumes the shared
  parse context (no re-read / re-parse); the table carries the
  reverse indexes `reverse_imports` (target file -> importer files)
  and `name_callers` (function name -> files calling it), plus the
  per-file maps `name_uses_by_file` / `exported_by_file` /
  `dunder_all_by_file` (the global sets are their unions — see
  `rebuild_derived`). `table.file_record(rel) -> dict` is the compact
  JSON-serialisable per-file record (see "Per-file symbol records"
  below); `table.load_file_record(record, rebuild=True)` merges one
  back; `table.purge_file(rel, rebuild=True)` drops a deleted /
  renamed file; `table.rebuild_derived()` rebuilds every derived set
  and index from the per-file data (bulk loaders: rebuild=False per
  record, then one rebuild_derived at the end).
  Import resolution lives in symbol_table now: `ImportResolver(files)`
  (one exact + suffix index per file list) and `resolve_local_import`
  / `js_local_target` / `resolved_local_target` (moved from rules.py,
  same semantics, O(1) lookups instead of a scan per import).
- `rules.run_all(root, files, table, profiler=None, context=None,
  rule_errors=None) -> list[Finding]` — runs R1-R10 + B1-B6 + SYNTAX.
  With a scan context, SYNTAX and the B-rules use its stored trees.
  Rule isolation: each rule runs in its own guard; a raising rule
  appends `(stage_name, exception)` to `rule_errors` and the scan
  continues with the other rules' findings. R3 is a union-find over
  direct-import pairs + shared-importer groups (inverted importer
  index), R4 is an iterative DFS, B4 uses precomputed module-stem
  suffix sets + a cached `find_spec` per top module — same findings,
  no quadratic pair loop.
- `future.check_dependencies(root, files, profiler=None, warnings=None,
  manifest_paths=None) -> list[Finding]` — F1 findings only;
  network calls must have 10s timeout and fail OPEN (no finding, log warning).
  `future.scan_usage(root, files, deps, profiler=None) -> list[bool]` —
  one pass over the source files for ALL dependencies (was one
  re-read per dependency); `future.lookup_registries_parallel(deps,
  profiler=None)` — thread pool (8 workers, per-registry caps of 4)
  with the overall stage budget `REGISTRY_STAGE_BUDGET_SECONDS`
  (180 s); returns `(infos, incomplete, budget_skipped)`, and
  incomplete checks are reported in `warnings`, never blocking.
- `tools.run_all(root, timeout=300, profiler=None) -> dict[str, dict]` — keys semgrep/trivy/
  gitleaks/ruff/biome/lizard/jscpd/osv; each value {ok, returncode, stdout,
  stderr, elapsed, skipped_reason}. Tool missing => ok False, skipped_reason set.
- `normalizer.normalize(tool_name, raw_stdout, root) -> list[Finding]` — one
  function per tool internally, never raises on bad JSON (return [] + log).
- `store.init_db(path)`, `store.create_scan(conn, source, source_type) -> int`,
  `store.save_findings(conn, scan_id, findings)`, `store.get_scan(conn, scan_id)`,
  `store.list_scans(conn)`.
- `symbol_table.build(root, files, all_files=None, profiler=None, context=None) -> SymbolTable`
- `input.discover_files(root, include_vendored=False, profiler=None) -> list[Path]`
- `scanner.scan(source, db_path, work_root=None, progress_callback=None,
  should_cancel=None, profiler=None) -> dict` with keys
  {scan_id, source, files_scanned, files_total, files_with_findings,
  findings: list[Finding], counts by severity/category,
  performance: dict, performance_path: str | None}.
  The scan builds a shared parse context in a `parse_context` stage
  (see Phase 5) and passes it to the symbol table and the rules; a
  rule that raises becomes a warning and the other rules' findings
  survive (see Rule isolation). `warnings` on the result includes
  one entry per failed rule and one for incomplete dependency
  registry checks.
  progress_callback(stage_name, stage_index, files_scanned,
  findings_so_far) is called at each STAGES entry in order; raising
  TimeoutError from it aborts the scan. should_cancel() returning
  True aborts it with ScanCancelled. Both default to None (the CLI
  passes neither). Cancel/timeout are checked BETWEEN stages only:
  a scan inside one stage finishes that call first (git clone is
  bounded by its own 300 s timeout, one tool call by TOOL_TIMEOUT),
  then aborts at the next boundary; the scan row is marked
  'cancelled' / 'failed' by the scanner itself.
- `vendored.is_vendored(root, path) -> bool` — any of the path /
  header / foreign-copyright signals; `vendored.clear_cache()` —
  call after each scan so a long-lived process never reuses stale
  project holders.
- `fixer.preview_fix(root, finding) -> str` (diff or description, "" if none),
  `fixer.apply_safe_fix(root, finding) -> bool`,
  `fixer.rescan_compare(db, scan_id_before, scan_id_after) -> dict`
  {resolved: int, remaining: int, resolved_findings, remaining_findings}.
- CLI: `python -m codescope scan <github-url-or-zip> [--db PATH] [--work-dir PATH]`,
  `python -m codescope serve [--port 8000]` (FastAPI API + built frontend,
  NOT Streamlit — app.py is kept but is no longer the default),
  `python -m codescope apply --scan ID --finding N`
  (safe fixes only; refuse unsafe with a message).

## Profiler (speed programme, Phase 2, 2026-12-01)

`codescope/profiler.py` — `ScanProfiler`. Instrumentation only: it
never changes what a scan finds (verified: sample counts 13 / 8 / 59
unchanged with the profiler on, full suite green).

**What is measured.** One timed stage per pipeline step, each with
`duration_ms`, `files`, `bytes`, `findings`, `status`
(`ok` / `skipped` / `error` / `not_used`) and `peak_rss_kib`
(process high-water mark at the end of the stage, from
`resource.getrusage` — read it as "peak memory so far", not the
stage's own allocation). Stages: `db_init`, `source_prepare`
(clone or ZIP extraction), `discovery` (the single-pass
traversal — rule files, vendored-included list, total count and
manifests are all collected in it), `discovery_all_files` and
`count_all_files` (0.0-duration records noting they are folded into
`discovery`; the stage names are kept for the cache worker),
`filtering` (accumulated vendored-check time + `excluded` count),
`fingerprinting` (SHA-256 of every file — see below), `file_reading`,
`lexical_analysis` (recorded with duration 0 and status `not_used`:
`parser.tokenize_python` exists but nothing in the scan pipeline
calls it — there is no lexical stage in a real scan), `python_parsing`
(`ast.parse` only), `tree_sitter_parsing`, `ast_processing` (the
collector walks over the finished trees), `config_tables`,
`symbol_table` (the whole `build()` call), one `rule_*` stage per
rule (`rule_syntax`, `rule_r1` … `rule_r10`,
`rule_b1_b2_b3_b5_b6`, `rule_b4`, plus `rules_dedup_sort`),
`dependency_manifest_parsing`, `dependency_usage_scan` (accumulated single-pass usage-scan time;
its `files` count is the DISTINCT files read — the old per-dependency
`is_used` loop's `files` was file *touches* — deps × files — the new
value is the honest count of files read once), one
`dependency_registry_<ecosystem>` bucket per ecosystem (`pypi`,
`npm`, `crates`, `rubygems`, `packagist`, with a `lookups` count),
`dependency_runtime_eol`, `tools` (parallel wall time), one
`tool_<key>` stage per tool (from the tool's own measured elapsed
time, with stdout bytes and `skipped_reason` when skipped — per-tool
durations overlap in wall time, so they sum to more than the `tools`
wall stage, by design), one `normalize_<tool>` stage per tool,
`dedup`, `sqlite_persistence`.

**Fingerprinting.** The scanner SHA-256s every discovered file once
(`ScanProfiler.fingerprint`, 1 MiB chunk reads) and keeps the
`{rel_path: hex}` map in memory on the profiler for the later cache
phase. The report records only the file count and total bytes, not
the map itself. Cost on synth-big (3,033 files, 3.5 MB) is well
under a second — it is a disk-read stage, not a compute stage.

**Where the report lives.** `scanner.scan` writes it next to the
scan database as `perf-scan-<scan_id>.json` (same directory as the
DB file) and returns it in the scan result under `"performance"`
(with the path under `"performance_path"`). The CLI prints the path
and total seconds; the API job status carries `"performance_path"`
(`GET /api/scans/{job_id}`). The report shape:
`{scan_id, source, started_at, finished_at, total_duration_ms,
peak_rss_kib, totals: {files, bytes, findings}, cache: {hits,
misses, note}, fingerprints: {files, bytes}, stages: [...]}`.
`cache` is wired to the real counters since Phase 4 (2026-12-02):
a cold scan reports genuine misses (one per file), a warm scan
reports hits — the same ``{hits, misses, note}`` keys, the note now
says what the counts cover (file cache + registry cache + reused /
freshly analyzed counts). A failed or cancelled scan
still writes a partial report (stages completed so far). Passing
your own profiler to `scan()` (or to `run_all` / `build` /
`check_dependencies` / `run_all` / `discover_files` individually)
is optional; every one of those functions behaves identically
without it.

**Overhead.** Two `time.monotonic()` calls per timed span plus one
`getrusage` per stage — negligible next to the work being timed
(verified: identical finding counts with the profiler on and off).

**How to read it.** Sort stages by `duration_ms` for the bottleneck
ranking, but keep the parallel tools stages separate from the serial
ones: the `tools` wall time is the only tools number that adds to
the end-to-end total. `peak_rss_kib` is a high-water mark — compare
the *last* stage's value for the scan's peak, and the per-stage
values for where the peak was reached.

## Single-pass discovery (speed programme, Phase 3, 2026-12-01)

`input.discover_project(root, profiler=None) -> DiscoveryResult`
replaces the old three-walk discovery (one `os.walk` for the rule
files, one for the vendored-included list, one for the total count).
One iterative `os.scandir` stack — no recursion limit, no repeated
path resolution: relative paths are built as strings, `DirEntry`
answers the type questions, and excluded directories are pruned
BEFORE descending. The result:

- `files` — the rule-run list (source + manifest files, vendored
  excluded), `all_files` — the same list with vendored files added
  back (B4 resolves imports against this list),
  `total_files` — every file in the working copy except the excluded
  directories, `manifests` — the manifest files (`MANIFEST_FILES`
  names at any depth, plus `.python-version`), each as a relative
  path string.
- `skipped` — the skipped files with the EXACT exclusion reason
  (`excluded_dir:<name>`, `unsupported_extension:<suffix|none>`,
  `vendored:path` / `vendored:header-or-copyright`,
  `symlink_dir`, `symlink_outside_root`, `symlink_broken`,
  `unreadable`), capped at 10,000 stored records — `skipped_counts`
  always has the complete counts.
- `classifications` — per-file guard results, from an 8 KiB head
  read only: `is_binary` (NUL byte), `is_generated` (marker in the
  first 2 KiB), `is_minified` (longest line > 2000 chars and under
  5 lines), `utf8_ok`. Guards CLASSIFY, they never exclude: no size
  limits, no vendored/generated/minified exclusion from the
  security and dependency scanners — speed is the fix, not limits
  (Sohail's ruling). The ZIP `MAX_FILES=5000` cap is unchanged.
- Symlinks are resolved, never followed blindly: a link to a
  directory is never descended into, a link outside the working
  copy is skipped, a link to a file inside the copy is treated as
  that file. `discover_files` keeps its old signature and delegates
  to `discover_project`.

## Single-pass parsing and the shared scan context (Phase 5, 2026-12-01)

`codescope/scan_context.py` — `build_scan_context(root, files,
profiler=None) -> ScanContext`. One pass per file: read the bytes
once, SHA-256 them (the fingerprint), decode once, parse once
(Python `ast` / Tree-sitter JS-TS). The scanner builds the context
in its own `parse_context` stage, passes it to the symbol table and
to the rules (SYNTAX and the B-rules read the stored trees / syntax
errors), then calls `context.clear()` after the rules — the trees
and texts are dropped before the tools stage, the fingerprints
survive for the cache phase. Before this, Python files were parsed
3 times (symbol table, SYNTAX, B-rules) and re-read once per
dependency by `is_used`.

- `ParsedFile` — `(rel, language, text, tree, error, sha256)`; `tree`
  is the `ast.Module` for Python or the Tree-sitter tree for JS/TS,
  `error` is `parser.py`'s syntax-error info (or `None`).
- `ScanContext` — `files` (sorted relative paths), `parsed` (rel ->
  ParsedFile), `fingerprints` (rel -> hex), `total_bytes`;
  `get(rel)` / `tree(rel)` / `text(rel)` / `error(rel)`;
  `clear()` drops trees + texts, keeps fingerprints.
- Bounded memory: the context lives only for the active scan and
  only until the rules finish; full ASTs are never serialised into
  SQLite and never retained past the scan. The scanner records a
  `fingerprinting` stage from the context build (file count + total
  bytes; see the Profiler section for the stage list).

## Symbol table — one pass, reverse indexes, compact records (Phase 6 in-scan, 2026-12-01)

`symbol_table.build(..., context=None)` builds the table from the
shared parse context — no re-read, no re-parse. The table now
carries the reverse indexes the incremental cache phase needs: a
changed definition revalidates its callers across files through
`reverse_imports` (resolved target file -> importer files) and
`name_callers` (function name -> files with a call site), plus the
per-file maps `name_uses_by_file`, `exported_by_file` and
`dunder_all_by_file` (the global sets are their unions, rebuilt by
`rebuild_derived()`). Import resolution lives here now, not in
rules.py: `ImportResolver(files)` holds one exact + suffix index per
file list, and `resolve_local_import` / `js_local_target` /
`resolved_local_target` are O(1) lookups with the same semantics as
the old per-import scans (relative imports exact only, stdlib tops
exact only, other absolute imports exact-or-suffix).

**Per-file symbol records (the shape the cache worker will
persist).** `SymbolTable.file_record(rel) -> dict` — compact,
JSON-serialisable, no ASTs:

```
{ rel, functions: [{name, file, line, params, positional_count,
                    kwonly_count, calls}],
  imports: [{module, file, line, is_local, guarded, names,
             source_names, level}],
  calls: [names called in this file],
  variables: [names assigned],
  name_uses: [names used], exported: [names exported],
  dunder_all: [names in __all__],
  config_uses: [config keys used], sql_uses: [tables used],
  api_uses: [package imports used] }
```

`load_file_record(record, rebuild=True)` merges one record back
(pass `rebuild=False` while loading many, then one
`rebuild_derived()` at the end); `purge_file(rel, rebuild=True)`
drops a deleted / renamed file and its derived index entries —
in-memory handling only, the persistent handling comes with the
cache phase (see "Persistent cache + incremental rescan").
`rebuild_derived()` recomputes every derived set and
index from the per-file data (including `imported_original_names`,
derived from the import records, plus — Phase 4 — the config keys,
DB tables and package imports from their per-file maps, and Python
`is_local` from the finished file list). The record shape gained
lossless extras in Phase 4 (``package_imports``, ``config_keys``,
``db_tables``, ``js_fallback``) — see the cache section; records
written before that load fine (missing keys read as empty).

**Rule isolation (the accuracy bug this phase fixed).** Before this
phase the rules ran in one unguarded block in `scanner.scan`, so
R4's `RecursionError` on an import chain deeper than ~1,000 files
discarded EVERY own-rule finding — the baseline synth-big report
(29,349 findings) is F1 + tools only, R3's 6,198 findings thrown
away. Now `rules.run_all` runs each rule in its own guard: a
raising rule appends `(stage_name, exception)` to `rule_errors`,
its profiler stage is marked `error`, the scan continues, and the
scanner turns each error into a warning ("own rule {stage} failed
(...); the other rules' findings were kept"). R4 itself is an
iterative DFS (explicit stack) with the same cycle normalisation
(rotate to the smallest file) and one finding per distinct cycle.
R3 is a union-find over direct-import pairs + shared-importer
groups (inverted importer index — no pair loop, same findings:
6,198 on synth-big). B4 uses precomputed module-stem suffix sets
and a `find_spec` cached per top module (same finding set).

**Dependency checks (Hot Fix 4).** `future.scan_usage` reads each
source file once and matches ALL dependencies in that pass (the
old `is_used` re-read every file once per dependency). Registry
lookups run in parallel (`lookup_registries_parallel`: 8 workers,
per-ecosystem caps of 4, overall stage budget
`REGISTRY_STAGE_BUDGET_SECONDS` = 180 s); the result is
`(infos, incomplete, budget_skipped)`, and the scanner reports
incomplete checks as a warning — a registry being offline never
blocks a scan. Behaviour is unchanged: a Future Error fires only
when a package is deprecated AND actually used.

## Persistent cache + incremental rescan (speed programme, Phases 4/11/8, 2026-12-02)

`codescope/cache.py` — the cache lives in the existing scan SQLite
DB (``store.py``: ``cache_meta``, ``file_cache``, ``project_cache``,
``registry_cache``, all ``CREATE TABLE IF NOT EXISTS`` + a
``cache_schema_version`` = 1 record; old databases are migrated by
``init_db`` / ``ensure_cache_tables`` without losing scan history).
It survives restarts: SQLite, not memory.

**Project identity.** ``project_id_for_source``: GitHub URL as
written; local directory = resolved absolute path; ZIP = content
hash of its entries (names + CRC32s + sizes — timestamps ignored,
so re-zipping the same content keeps the identity). Two different
projects never share entries; a re-scan of the same project hits.
``rescan`` inherits the previous scan's project identity from
``project_cache``, so a re-scan hits even when the original scan
came from a ZIP.

**Per-file cache (``file_cache``).** Key
``(project_id, rel, content_hash, config_fp, versions_fp)``; value
is the compact per-file symbol record (``SymbolTable.file_record``)
plus that file's own-rule findings (SYNTAX + B1–B6). A hit means the
file is NOT re-read or re-parsed. ``config_fp`` hashes the banned /
deprecated lists, tool versions and cache version;
``versions_fp`` hashes the parser / analyzer / rule / normalizer /
tool module sources, tool versions, the vulnerability-DB fingerprint
(``~/.cache/trivy/db`` + ``~/.cache/osv-scanner`` listing) and the
cache version — ANY code, config, tool or DB change is a miss, never
a stale hit. Cap ``FILE_CACHE_MAX_ENTRIES`` = 200,000 per project,
LRU eviction (``last_used``).

**What is NEVER cached.** Cross-file rules (R1–R10, B4) always
re-run project-wide (cheap after Phase 3, and their inputs change
whenever any file changes). External tools always re-run on a changed
project — a tool finding for one file can depend on another file
(jscpd duplication, Semgrep taint), so per-file tool caching is not
sound. The long R3 finding messages are never stored in the
per-file cache (they are cross-file findings; on synth-huge they
total 1.74 GB). Only a byte-identical whole project reuses tool
findings, via the whole-scan entry below.

**Whole-scan reuse (``project_cache``).** The fingerprint covers
EVERY non-excluded file in the working copy (``fingerprint_project``)
— not just the rule-run list, because the tools read docs, lockfiles
and workflow YAML too — plus config / versions, so a hit means the
whole project is unchanged. (Phase 12: the mode is part of the key
as well — the PRIMARY KEY is (project_id, fp_hash, config_fp,
versions_fp, mode), so a Quick scan's findings can only satisfy
another Quick scan. Deep never reads or writes this table.) On a hit
the new scan row points at the old scan via
``scans.reused_from_scan_id`` and ``store.get_scan`` /
``fixer._load_scan_findings`` follow the pointer: finding rows are
NEVER copied (a copy would duplicate the 1.74 GB of R3 messages per
warm scan on synth-huge). The scanner's own outputs
(``perf-scan-*.json``, the scan DB itself when it lives inside the
project) are excluded from the fingerprint and from the rule-run
lists, or a previous scan's own report would invalidate every
re-scan.

**Result states.** Every scan result carries ``cache`` (hits,
misses, registry hits/misses, hit rate, analyzed, reused, deleted,
affected_files, project_id, warm_reuse, warm_reuse_scan_id) and
``file_states`` mapping each file to ``freshly_analyzed`` /
``reused_from_cache`` / ``partially_revalidated`` (record reused,
cross-file findings recomputed — every reused file on a changed
project) / ``skipped`` / ``failed``. The profiler's ``cache``
counters are wired to the same numbers (same report schema — the
``cache: {hits, misses, note}`` keys are unchanged; the note now
says what the counts cover). The API job status carries the
``cache`` summary (null until the scan finishes).

**Incremental rescan (Phase 11).** ``scanner.rescan(db_path,
previous_scan_id, work_dir, use_cache=True)`` — the CLI
(``codescope rescan [--full]``) and ``POST
/api/scans/{job_id}/rescan`` both use it; the working copy is
scanned directly (the old ZIP round-trip changed the project
identity on every rescan and is gone). Changed/new files are
re-analysed; unchanged files load their cached records
(``load_file_record`` + one ``rebuild_derived``); deleted/renamed
files are purged from the table and the cache; the affected set
(importers via ``reverse_imports`` + callers via ``name_callers``
of anything a changed file defines) is reported, never used to
narrow anything — the cross-file rules and the tools re-run
project-wide regardless. The result is diffed against the previous
scan with ``fixer.rescan_compare`` (Resolved vs Unresolved).
``--full`` / ``use_cache=False`` forces a full re-analysis (still
refreshing the cache) — the fallback when incremental validation is
not sound. Ground-truth invariant: incremental findings must match
a clean full scan under identical config / tool versions / rulesets
/ vuln-DB snapshots (proven by the parity tests in
``tests/test_cache.py`` and the synth benchmarks, not asserted).

**Lossless records (Phase 4 fix in ``symbol_table.py``).** The
Phase 6 records were lossy: a table rebuilt from them lost R9's
``package_imports`` and R7/R8's ``config_keys`` / ``db_tables`` /
``has_config`` / ``has_schema``. ``file_record`` now also carries
``package_imports`` (this file's lines per package),
``config_keys``, ``db_tables`` and ``js_fallback``; the table keeps
the per-file maps (``config_keys_by_file``, ``db_tables_by_file``,
``package_imports_by_file``) and ``rebuild_derived`` unions them.
``rebuild_derived`` also recomputes Python ``is_local`` from the
FINISHED file list: a partial build sees only changed files, so an
import of an unchanged file wrongly read as non-local (which broke
R3's wrapper check on the incremental path — found by the parity
tests). JS ``is_local`` is path-based and untouched.

**Cache write performance (two traps found by benchmarking).**
(1) ``Cache.store_file`` / ``lookup_file`` committed after EVERY
file: one fsync per file cost 178 s for 3,033 files on synth-big —
the cache_store stage was slower than the scan it sped up. Bulk
callers now pass ``commit=False`` and call ``flush()`` once at the
end (one commit + one eviction check); single callers keep the
default per-call commit. (2) ``file_record`` scanned the whole
table once per file (every function's defs, every config / SQL /
API use, every package) — O(n²), 143.6 s of the huge cold scan's
cache_store stage — and ``purge_file`` did the same per loaded
record, which made a huge 1-file rescan (211.6 s) slower than a
clean full scan (173.3 s). The table now keeps per-file indexes
(``functions_by_file``, ``config_uses_by_file``,
``sql_uses_by_file``, ``api_uses_by_file``), rebuilt by
``rebuild_derived`` from the flat lists (the flats stay canonical;
the indexes are derived), so ``file_record`` and ``purge_file``
are O(file). ``tests/test_cache.py::test_file_record_matches_brute_force``
pins the indexed record byte-identical to a brute-force
recomputation. A code change mid-benchmark proved the versions
fingerprint works: editing ``symbol_table.py`` between two huge
scans invalidated the whole cache on the next scan (parity still
exact, just slower) — that is the intended behaviour, not a bug.

**Dependency & network caching (Phase 8, ``future.py``).**
``lookup_registries_parallel`` dedupes identical
``(ecosystem, package)`` lookups within a stage (same package in
several manifests is fetched once); the persistent TTL cache
(``registry_cache``, key ``(ecosystem, package, version)``,
``REGISTRY_CACHE_TTL_SECONDS`` = 24 h, cap 10,000 entries) is
consulted first and stores successful lookups only (a failed lookup
is never cached — an offline registry must not poison later scans);
expired entries are deleted on read. A manifest change purges the
cached registry answers of dependencies no longer listed
(``check_dependencies`` compares the project's dependency set with
the stored one). The endoflife.date lookup goes through the same
TTL cache (ecosystem ``"eol"``). HTTP uses a per-thread pooled
``HTTPSConnection`` per host with bounded retries (``REGISTRY_MAX_RETRIES``
= 3, exponential backoff ``REGISTRY_RETRY_BACKOFF_SECONDS`` = 1.0)
and honours the egress proxy: the connection opens TO the proxy and
``set_tunnel`` names the registry host (reversing them connects
straight to the registry, which this sandbox blocks — caught live,
see the proxy test in ``tests/test_cache.py``). Per-registry caps (4)
and the 8-worker pool and the 180 s stage budget are unchanged; an
offline registry still degrades gracefully (incomplete checks
reported as a warning, never blocking).

**Still slow / not done (honest).** The external tools are the
floor for any changed project: a 1-file change costs 20.9 s
(big) / 81.6 s (huge) even with per-file tool caching — Semgrep
alone is 42–98 s on synth-big and 111–158 s on synth-huge cold
(and ~13–20 s even for one changed file: ruleset load + one
invocation), OSV is 44–71 s cold when its result cache misses,
Trivy/Ruff/Lizard add 6–28 s. Partial scans save the parse +
own-rules time only. Peak RSS on a cold scan is WORSE than v3
(716 MiB big, 2,891 MiB huge vs 560 / 2,623 MiB): two tracks
hold more at once, and the parse context still holds every AST
+ text until the rules finish — streaming moved the FINDINGS
out of RAM, not the parse. The warm huge RSS is the real win
there (1,873 MiB → 224 MiB: lazy `StoredFindings`). The R3
messages still total ~1.74 GB on huge. `scan_usage` still
re-reads every source file on every scan (4.7 s on huge). The
registry stage's first cold lookup is still network-bound
(subsequent scans hit the TTL cache). A tool that fails under
two-track contention is now retried / non-fatal (see the lock
fix in Phase 10), but a silently incomplete tool result is
still only visible in the scan warnings + the tool's skipped
status — there is no scan-level "a tool produced zero
findings, is that plausible?" check.

## External tool optimisation (speed programme, Phase 7, 2026-12-02)

The partial-scan cost was tool-bound: a 1-file change still cost
81 s (big) / 165 s (huge) because every tool re-ran whole-project.
Each tool now caches soundly or reports why it cannot
(``codescope/tools.py``; per-tool before/after in
``~/workspace/repro/perf/bench-v4/``). NEVER silently reduce rules:
a tool that cannot be made faster without losing coverage keeps
its whole-project run and says so with the measured number.

- **Semgrep (the bottleneck, ~70–112 s wall).** `--config auto`
  fetches `https://semgrep.dev/c/auto` on EVERY run; the runner now
  keeps a pinned local snapshot (`~/.cache/codescope/semgrep/
  auto.json`, refreshed when older than
  `SEMGREP_RULESET_MAX_AGE_DAYS` = 7, `codescope
  update-semgrep-rules` forces a refresh; a failed refresh keeps
  the old snapshot + a warning, and with no snapshot at all it
  falls back to `--config auto` + a warning). The snapshot is
  fetched as JSON (2,286,541 bytes, 1,074 rules — curl gets YAML
  for the same URL, so the snapshot must be fetched with
  `requests`, not curl). A local config prefixes every check_id
  with the config path (semgrep's `convert_config_id_to_prefix`),
  so the runner strips exactly that prefix
  (`_semgrep_id_prefix` / `_strip_semgrep_prefix`) — verified:
  `tmp.python.lang.security...` becomes
  `python.lang.security...`, identical to auto. `--jobs 1`
  (default; `--jobs 4` was SLOWER on 1.5 CPUs, 29.2 s vs 24.9 s
  alone) and `--max-memory` when `SEMGREP_MAX_MEMORY_MB` is set.
  Per-file caching: only files with no cached entry are passed as
  targets (one invocation for all of them); the cache key is
  (project, file, content hash, versions incl. the ruleset hash).
  Findings arrive pre-normalised; 0 Semgrep findings on
  synth-big/huge, so equivalence is proven on a fixture WITH real
  findings (`tests/test_tools_phase7.py`, `/tmp/sg-fix` shape:
  whole run == fresh per-file run == fully cached run).
- **Trivy.** Scans pass `--skip-db-update` when a DB exists (the
  DB-update time is separate from scan time); the DB is refreshed
  by `codescope trivy-db-update`, which runs `trivy fs
  --download-db-only` on an empty temp dir — Trivy 0.76.2 has NO
  `db update` subcommand (the first draft used it and failed
  FATAL; fixed 2026-12-02). A stale DB is reported in the result
  (the scanner turns it into a warning), never served silently.
  Splitting the scanners is NOT a win (measured: vuln-only 0.2 s +
  misconfig/secret/license 4.8 s > combined 3.0 s), so all four
  scanners still run together.
- **OSV-Scanner.** Whole-result cache keyed by the manifest
  fingerprint + TTL (`OSV_CACHE_TTL_SECONDS` = 86400); a
  manifest-unchanged re-scan reuses the cached stdout
  (re-normalised, so the normalizer stays the single parsing
  path). Offline mode (`CODESCOPE_OSV_OFFLINE=1`) passes
  `--offline-vulnerabilities` and falls back to the online run
  with a warning when the local DB is missing. NOTE — OSV itself
  is flaky: on sample-deps it intermittently returns 14 vulns
  instead of 42 (one of the two result blocks for
  requirements.txt goes missing); reproduced with BOTH the old
  (`osv-scanner --format json .`) and new (`osv-scanner scan -r .
  --format json`) invocations, 5 rounds alternating — the count
  is non-deterministic upstream, and CodeScope faithfully reports
  whatever OSV returns (the normalizer returns all 42 when the
  stdout has 42). A re-run giving 59 after a 30 is the same
  flakiness, not a fix.
- **Gitleaks.** Findings are per-file, so the per-file path runs
  one invocation per changed file (4-worker pool) with cached
  results for the rest — but ONLY when at most
  `GITLEAKS_PER_FILE_MAX` = 4 files changed (measured 2026-12-02
  on synth-big: whole-project 1.6 s; per-file N=1 1.4 s, N=2
  1.6 s, N=4 1.1 s, N=8 4.9 s, N=16 13.4 s, N=32 29.6 s — the
  per-invocation startup dominates, so the breakeven is ~4).
  Above that, one whole-project run. Output is redacted; raw
  secrets are never stored.
- **Ruff.** One project-level JSON invocation with a persistent
  per-project `--cache-dir` (`~/.cache/codescope/ruff/
  <project_id>`; Ruff's own cache is content-addressed, so reusing
  it is sound); `--no-cache` only when no project id is given.
  Skipped only when there are zero Python files.
- **Biome.** Same shape for JS/TS; **Lizard** per-file cached
  (findings are per-file); **jscpd** whole-project only —
  duplication is cross-file, so per-file caching is not sound.
  `tests/test_tools_phase7.py` proves whole == cached for
  Semgrep, Lizard and Gitleaks on fixtures with real findings,
  OSV cache reuse (second run cached + faster), Trivy
  `--skip-db-update`, Ruff `--cache-dir`, and that a tool timeout
  returns a `timeout ...` skipped result instead of hanging.
- **Tool timeouts that bite** (`codescope/tools.py`,
  `ToolRunHandle`): every tool runs via `Popen(start_new_session=
  True)` with a 0.2 s poll loop checking the cancel event and the
  timeout; cancel kills the process GROUP (SIGTERM, SIGKILL after
  a 3 s grace via a daemon thread). `ToolCancelled(reason)` —
  `cancelled` / `timeout` — propagates; a timed-out tool becomes a
  skipped result naming the timeout, which the scanner turns into
  a warning ("Semgrep timed out after 5 minutes — its findings
  are missing"), never a silent gap.

## Two-track parallelism (speed programme, Phase 9, 2026-12-02)

After discovery + fingerprinting, the scan splits
(`codescope/scanner.py`): Track A (calling thread — own rules,
dependency checks) and Track B (worker thread — external tools,
its own DB connection + Cache instance). The tools start
immediately; a slow Semgrep no longer waits for parsing and vice
versa. The linear STAGES list tracks Track A; Track B's live
progress is the per-tool events (`on_tool_event`: started /
finished / cached / timeout / skipped / error). Both tracks
stream findings through one shared `FindingWriter` (see Phase 10)
under the cache's lock. The scanner joins Track B where the old
tools section was and reports the "Running external tools" stage
at the join. `tests/test_server_phase13.py::test_two_track_overlap`
pins the overlap (tools start before "Checking dependencies").

Worker counts (measured 2026-12-02, cold synth-big, this VM's
1.5 shared CPUs — `~/workspace/repro/perf/bench-v4/workers.json`):
TOOL_WORKERS 2 → 154.7 s, 4 → 137.1 s, 6 → 135.5 s, 8 → 119.4 s
(peak RSS 693–751 MiB; findings 42,764 except the workers=2 run's
42,761 — the OSV flake above, not a code difference). The default
stays 4 (`CODESCOPE_TOOL_WORKERS`): 8 is fastest here but
oversubscribes a small machine, and Semgrep alone is slower at
higher job counts. **ProcessPoolExecutor: GO on the
micro-benchmark, NO-GO for adoption** (measured
`~/workspace/repro/perf/exp/exp_pool.py` — per-file AST parsing
to compact records, never shuttling ASTs; numbers in
`~/workspace/repro/perf/bench-v4/pool.json`): sequential vs pool
— big 2.6 s vs 1.6 s (2 workers, 1.57×) / 1.3 s (4 workers,
2.05×), huge 5.5 s vs 4.0 s (1.40×) / 4.3 s (1.30×), identical
results. The pool genuinely speeds up the isolated parse. It is
still not adopted: the real parse stage is only ~22 s of a 263 s
huge cold scan (tools dominate — Semgrep 158 s, OSV 59 s, plus
~117 s accumulated jscpd normalisation), so even a perfect 2×
on parsing saves ~4% end-to-end, while adding four worker
processes, IPC, and a new failure mode. The pipeline stays
single-process with threads for subprocess / network
orchestration; revisit only if parsing ever becomes the
bottleneck.

## SQLite performance + streaming (speed programme, Phase 10, 2026-12-02)

`codescope/store.py`, schema version 4 (`STORE_SCHEMA_VERSION =
"4"` since the 3D backend, 2026-12-02; migrations preserve ALL scan
history — old databases gain the new tables/columns/indexes in
`init_db`, never a drop; the Phase 4 cache tables keep working).
Version 3 added the `tool_file_cache`, `tool_result_cache`, `jobs`
tables and the findings indexes; version 4 adds the 3D event/state
tables (see "3D backend" below). The version record in `cache_meta`
is an UPSERT, not INSERT OR IGNORE — an old database recording '3'
must move to '4' when it migrates.
`busy_timeout=30000` (`SQLITE_BUSY_TIMEOUT_MS`, config — raised
from 5000 on 2026-12-02, see the lock fix below),
`temp_store=MEMORY`, `cache_size=-65536`, `foreign_keys=ON`.

The memory fix: findings stream to SQLite in batches DURING the
scan (`FindingWriter` — `executemany`, flush every 500 rows or
0.25 s, never a commit per finding and never one giant commit at
the end) instead of accumulating in RAM. Dedup is incremental and
identical to `models.dedup_findings` (key: file/line/rule/first
120 chars of the normalised message — the key is SMALL even
though the R3 messages are kilobytes); when a finding arrives for
a key already stored, the higher-priority tool wins
(`models.TOOL_PRIORITY`: codescope first, then the external tools
in TOOL_KEYS order — the old whole-list order made explicit, so
the winner no longer depends on arrival order) and the losing row
is replaced (in place when still pending, DELETE + re-insert when
flushed). The R3 message FORMAT is unchanged; only the holding
strategy changed. `scanner.scan` returns a lazy `StoredFindings`
(DB-backed `Sequence`: `len` / iteration / indexing / slicing
read in 500-row pages; `counts()` is ONE SQL GROUP BY over the
covering (scan, severity, category) index — the two-query version
full-scanned the findings table twice, ~18 s on synth-huge,
fixed 2026-12-02) — a warm scan of synth-huge no longer
materialises ~1.9 GB of findings. `store.get_scan_summary` is the
light metadata lookup the warm path uses instead of materialising
the scan. Tiered durability: stage transitions / findings flush
in batches (a crash loses at most one unflushed batch of
non-critical findings); the scan row is only marked done by
`FindingWriter.finish()`; a cancelled / failed scan's partial
findings are deleted by `FindingWriter.discard()` (a cancelled
scan is never a usable baseline). Concurrent readers/writers are
verified under WAL (`tests/test_streaming.py` — writer + readers
+ job writes, no "database is locked", no lost rows). One WAL
trap, found by the tests: WAL leaves `scan.db-wal` / `scan.db-shm`
sidecars next to the DB, and when the DB lives inside the scanned
project those sidecars polluted the whole-project fingerprint and
broke warm reuse — the fingerprint now excludes them explicitly
(`scanner.py`, 2026-12-02).

**"Database is locked" fix (2026-12-02, after bench-v4).**
Bench-v4 lost a whole tool's findings twice to
`sqlite3.OperationalError: database is locked` (synth-big cold:
Semgrep/Lizard/OSV at 0.0 s; synth-huge manifest: OSV's 451
findings gone, scan still "done"). The tools share one Cache /
one connection across the ThreadPoolExecutor threads, and the
two per-file-cache readers (`_cached_file_set`,
`_cached_file_payloads`) hit the connection directly, outside
the Cache lock the other methods use — while the main track
flushes R3's huge messages on its own connection. Three layers
now: (1) the two readers run under the Cache lock, so the shared
connection is never used concurrently; (2) `busy_timeout` 5000 →
30000 ms — one R3 flush can hold the write lock for seconds on a
multi-GB database; (3) a cache failure can never drop computed
findings: an OSV lookup failure is a miss (run live), and a
failed per-file/result store is a warning — the findings are
returned anyway and the next scan simply re-runs those files.
`tests/test_tools_phase7.py` pins (2) and (3) with a stub cache
that raises on lookup/store; `tests/test_streaming.py` pins (1)
with four threads hammering the shared Cache while the writer
flushes 20 KB messages. A lost tool still cannot hide: the scan
would report the tool as skipped with the reason, and the
dedup-priority fix below keeps the finding itself identical
across runs.

## Non-blocking API + worker reliability (speed programme, Phase 13, 2026-12-02)

This closes the original complaint (a GitHub scan ran >20 minutes
and still showed "processing"). `codescope/server.py`:

- **Persistent jobs.** Jobs live in the `jobs` table
  (`store.save_job` / `load_job` / `list_jobs`) as well as in
  memory, persisted on creation, every stage change, every tool
  event, cancel and finish (best-effort — a persistence failure
  is logged, never breaks the scan). `_get_job` falls back to the
  DB, so a refresh re-attaches to the existing job instead of
  404ing, and never starts a duplicate worker. The status shape
  keeps every existing field and ADDS `tools` (per-tool list:
  tool, status, elapsed seconds, cached findings, reason) and
  `stage_elapsed_seconds`. `_finish_job` also sets `finished_at`
  (needed by `save_job`).
- **Crash recovery.** `_ensure_recovered` runs once per DATA_DIR
  on the first request (lazy, so tests can point DATA_DIR at a
  tmp dir first): `store.recover_crashed_jobs` marks jobs that
  were queued / running / cancelling as failed with a clear
  `server_restarted` error (and their scan rows failed the same
  way) — never stuck "running" forever. Verified live: kill -9
  the server mid-scan, restart, GET the job → failed /
  `server_restarted`; a previously cancelled job stays cancelled.
- **Real watchdog.** Every scan gets a `threading.Timer` at
  `SCAN_TIMEOUT_SECONDS` (config, default 20 min) that fires even
  in the middle of a long stage: it records the current stage and
  calls `handle.cancel("timeout")`, killing the running tool
  subprocesses. The stage-boundary check in the progress callback
  is the second line of defence. The job fails with
  `scan_timeout` naming the stage it died in. A slow `git clone`
  is still bounded by its own 300 s timeout (not a tool
  subprocess — the stage check catches it after).
- **Real cancel.** `POST .../cancel` sets the flag AND calls
  `handle.cancel("cancelled")` at once — the running tool
  subprocesses die immediately instead of finishing their call.
  The job goes cancelling → cancelled promptly (verified live:
  cancel mid-Semgrep → cancelled in ~3 s, Semgrep process gone,
  scan row cancelled). A cancelled tool emits its terminal event
  before propagating (`tools._run_key`), so the tools list says
  "cancelled" instead of showing the tool "running" forever.
- **Health stays responsive** (scans run on worker threads; the
  rescan endpoint runs via `asyncio.to_thread`, so it never
  blocks the event loop). Verified live: health answered in
  0.13 s during a running scan.
- **Per-tool timeouts are warnings**, not silent gaps (see Phase
  7). `MAX_CONCURRENT_SCANS` and `SCAN_TIMEOUT_SECONDS` now come
  from `config.py` (env-overridable) instead of module constants.
  `_mark_scan_status` uses `store.init_db` (pragmas) instead of a
  raw `sqlite3.connect`.
- **Frontend (minimal, Phase 13 only).** `Job` gains optional
  `tools` / `stage_elapsed_seconds`; `App.tsx` persists the job
  id in localStorage on submit and re-attaches on mount (running
  → progress + polling; done → results; failed → error panel
  once; cancelled → progress screen with "Start a new scan");
  `ProgressScreen.tsx` renders the per-tool list and the cancel
  note now says the scan stops right away (running tools are
  killed). `frontend/dist/` is rebuilt (tsc + vite clean).

## Scan modes (speed programme, Phase 12, 2026-12-02)

`codescope/modes.py` is the one place that defines the modes;
scanner / tools / server / CLI all read it, so a mode's meaning
cannot drift between layers.

- **Quick** — discovery, fingerprinting, cached parsing, the own
  (compiler / semantic) rules, Ruff and Biome. It skips Semgrep,
  Gitleaks, Trivy, OSV, Lizard, jscpd and the dependency checks.
  The skipped set is exact (`modes.QUICK_SKIPPED_CHECKS`:
  {check, label, reason} per check) and is carried on the scan
  result (`skipped_checks`), the job status, and the results
  payload — and shown in the UI next to the words "Quick scan —
  not a complete security audit". A Quick scan is NEVER labelled
  a complete security audit, anywhere (result field
  `full_audit: false`, CLI prints the "not checked" list).
- **Standard** — the default: everything Quick runs, plus all
  eight tools and the dependency checks, reusing valid cached
  results where safe and fresh. Standard reproduces the pre-mode
  behaviour exactly (same findings on the samples and fixtures;
  verified: sample-deps 59, sample-python 13, sample-js 8).
- **Deep** — everything Standard runs, with the tool-level result
  caches bypassed so every configured tool re-validates from
  scratch. Exactly which caches Deep bypasses, and why (see
  `modes.DEEP_BYPASSED_CACHES`):
  - `project_cache` (whole-scan reuse): Deep never reads it and
    never stores a row — a Deep scan always validates from
    scratch, so no later scan can reuse a Deep result as if it
    were a Standard one.
  - `tool_file_cache` (Semgrep / Lizard / Gitleaks per-file
    findings): the tools re-run and store nothing.
  - `tool_result_cache` (OSV whole result): ignored; OSV runs live.
  - `registry_cache`: dependency registry answers are re-fetched
    live instead of reusing TTL-bounded cached answers.
  - Ruff's persistent per-project `--cache-dir`: Ruff runs with
    `--no-cache`.
  - NOT bypassed: the per-file own-rule cache (`file_cache`). Its
    entries are a pure function of (content, config, versions),
    so re-parsing would produce identical findings — bypassing
    it would only cost time, not change the answer.

  Mode is a scan parameter everywhere: CLI `--mode
  quick|standard|deep` (argparse choices — an unknown mode is
  rejected with exit code 2), API `POST /api/scans` accepts
  `mode` in the JSON body or as a multipart form field (unknown
  mode → 400 `invalid_mode`), `POST /api/scans/sample` accepts
  `mode` in its JSON body, and the frontend input screen has a
  mode selector. It is persisted per scan: `scans.mode` +
  `scans.skipped_checks_json`, `jobs.mode` +
  `jobs.skipped_checks_json` (both migrated in place), the scan
  result dict, the job status, and the results payload.

- **Cache correctness across modes (the critical rule).** A Quick
  scan must never poison Standard / Deep results or vice versa.
  The per-file own-rule cache is shared across modes and sound
  (the own rules run in every mode; the key is content +
  config + versions). The whole-scan cache is keyed by mode as
  well as the project fingerprint: `project_cache`'s PRIMARY KEY
  is now (project_id, fp_hash, config_fp, versions_fp, mode)
  (`store._ensure_project_cache_mode` migrates old tables in
  place — old rows read as `standard` — and `cache.lookup_project`
  / `store_project` take a `mode` argument), so one project keeps
  one warm-reuse row per mode and a Quick row can only satisfy
  another Quick scan. The tool caches are keyed per tool and a
  mode only runs — and therefore only reads / writes — the tools
  it is allowed to use (`tools.run_all` takes `enabled_tools`;
  a tool outside the set is reported as skipped with
  `mode_skipped: True` and no warning — the scanner lists it in
  `skipped_checks` instead). Quick never runs the dependency
  checks, so it never reads or writes the registry cache.
  Verified by test: Quick-then-Standard on sample-deps yields
  the full Standard set (59), identical to a Standard-only
  control run on a fresh database (Quick alone is 5).
- **Re-scan keeps its mode.** `scanner.rescan(..., mode=None)`
  inherits the previous scan's mode (read from the scan row);
  an explicit mode re-scans in that mode. The API rescan
  endpoint passes the job's mode; the CLI `--mode` overrides it.

## Progressive results (speed programme, Phase 12, 2026-12-02)

Findings are visible AS THEY ARRIVE instead of only when the scan
finishes. The backend work was already done in Phase 10 (the
FindingWriter streams findings into SQLite in batches during the
scan; StoredFindings is DB-backed) — this phase only exposes it:

- `GET /api/scans/{job_id}/findings?limit=&offset=` returns
  `{job_id, scan_id, status, complete, total_so_far, by_severity,
  findings: [{index, ...}], limit, offset}`. `complete` is True
  only once the job is done; before that `total_so_far` and
  `by_severity` grow as the scan progresses. A warm-reuse scan
  follows the `reused_from_scan_id` pointer, like the results
  endpoint. `limit` is clamped to 1–500 (default 100). 404 for an
  unknown job; 409 while the scan row does not exist yet
  (`job_not_started`). The read is a short indexed query on a
  separate connection (WAL mode) — `store.count_scan_findings`
  plus the new `store.count_scan_findings_by_severity` (answered
  from the covering (scan_id, severity, category) index alone,
  no finding messages read) — so polling it never blocks the
  scan.
- The scan id is known as soon as the scan row exists:
  `scanner.scan` takes an optional `on_scan_id` callback, and
  the server's `_run_scan` uses it to set `job["scan_id"]` (and
  persist) at scan start instead of only after `scanner.scan`
  returns.
- Frontend: `App.tsx` polls `getPartialFindings(job_id, 10, 0)`
  in the same 1 s tick as the job status (a 409 just means the
  scan has not started yet — ignored, retried next tick) and
  `ProgressScreen.tsx` shows live counts by severity plus the
  first findings so far; on completion it clears the partial
  state and the full results view takes over. Measured
  time-to-first-results on synth-big (Standard): see the v5 bench
  notes in the changelog (the first finding is visible once the
  own rules' first batch flushes — the tools track is still
  running).

## Performance dashboard visibility (speed programme, Phase 14, 2026-12-02)

Only what Phases 1–13 already require — no new navigation pages,
no 3D view (that track is separate and queued). The data already
existed; this phase surfaces it:

- The results endpoint (`GET /api/scans/{job_id}/results`) ADDS
  `cache` (the Phase 4 summary: hit rate, analyzed vs reused,
  tool findings reused, warm reuse) and `performance` (the
  profiler report as written to `perf-scan-<scan_id>.json`: per-
  stage timings, file/byte/finding counts, peak RSS, cache
  counts). The profiler JSON schema is UNCHANGED — the report is
  loaded from disk (`server._load_performance`) and attached, not
  reshaped. A missing report is `null`, not an error.
- The job status ADDS `mode` and `skipped_checks` (Phase 12).
- Frontend `ResultsScreen.tsx` gains a "Performance" panel
  (existing card styles): mode + duration + peak memory, cache
  stats (hit rate, files reused / analyzed, tool findings
  reused, warm reuse), mode coverage (what ran / what was
  skipped — the Quick warning again, or the Deep "re-validated
  from scratch" note), and the 12 longest stages (name, time,
  files, findings, status) with the total. `ProgressScreen.tsx`
  shows the mode and, for Quick, the skipped-checks warning
  while the scan runs. `frontend/dist/` is rebuilt (tsc + vite
  clean); live-browser painting was NOT checked (no browser tool
  in this environment) — the build passes and the new panels are
  present in the built output.

## Benchmarks, accuracy & regression testing (speed programme, Phase 16, 2026-12-02)

The final performance worker: repeatable fixtures, a 12-scenario
matrix, and the ground-truth invariant stated as a test, not a hope.

**Fixtures** (`~/workspace/repro/`, persistent — `/tmp` is wiped):
`gen_synth.py` (seed 42) makes the Python fixtures — `synth-100`
(113 files), `synth-500` (513), `synth-1000` (1,013), `synth-5000`
(5,053); `synth-big` (3,033) and `synth-huge` (10,101) pre-date this
phase. `gen_multilang.py` makes `synth-multi` (143 files: 50 Python +
40 JS + 30 TS + 20 Go, with requirements.txt, package.json, go.mod).
`accuracy-spot/` holds one crafted case per finding type (R1, R2, R3,
R4, R6, R9, F1, OSV/Trivy vulns, a Gitleaks secret); `edge-cases/`
holds invalid syntax, binary files, vendored files (path + header
signal), UTF-8, and a missing dependency.

**Driver** (`~/workspace/repro/bench-v6.py`): one scan per fresh worker
subprocess (true peak RSS per run), Standard mode unless noted. The 12
scenarios: cold, warm (= no-change incremental), 1-file, 1%, 10%,
deleted, renamed, manifest change, tool-version change, ruleset
change, offline, Quick cold. Ground truth for every mutated scenario
is a clean full scan (`use_cache=False`, fresh DB) of the same mutated
copy; parity is the SHA-256 of the sorted finding-key list
`[tool, rule_id, file, line, sha256(message)]`. Finding keys are
hashed, not persisted (v4/v5 persisted the full lists). Full matrix on
100/500/1,000/multi; core scenarios (cold/warm/1-file/1%/10%) on
5,000/10,101. Results: `~/workspace/repro/perf/v6/<fixture>/results.json`;
evidence index: `~/workspace/repro/BENCH-INDEX.md`.

**Simulations, recorded honestly:** tool-version change monkeypatches
`TOOL_VERSIONS` (semgrep 1.187.0 → 9.9.9-simulated) in the worker
before scanning — the same fingerprint inputs a real upgrade changes;
ruleset change adds a fake banned function to `BANNED_FUNCTIONS`
(config + cache + rules namespaces); offline runs the worker with a
dead HTTP(S) proxy (127.0.0.1:9) plus `CODESCOPE_OSV_OFFLINE=1`.
Each simulation's truth runs under the same simulation.

**Ground-truth invariant — what the numbers actually showed.** On the
105-dependency fixtures, several bench parity checks came back FALSE
by 2–3 findings (incremental higher than truth). That is NOT a cache
bug: the cold scan's warning says it ("registry checks incomplete for
4 of 105 dependencies"), the incremental scans say it ("incomplete
for 1 of 105"), and the truth scans miss a different set each time —
a PyPI/npm lookup that times out in one run and succeeds in the next
changes the F1 findings. Proved by forensics
(`~/workspace/repro/parity-probe.py`): on synth-multi, incremental ==
truth exactly (0 differing findings); on synth-100, a back-to-back
incremental vs truth pair also matched exactly (0 differing, both
4,135 findings) even though the earlier bench pair differed by 3.
The invariant holds whenever the two scans see the same registry
data; it cannot hold across two runs that see different live-registry
answers, and the scan says so in its warnings. The one systematic
parity FALSE is offline-by-design: an offline incremental scan hits
the whole-scan cache and returns the previous (online) findings,
while a fresh offline full scan loses exactly the registry-dependent
findings (524 on the 105-dep fixtures: F1 + OSV + Trivy dependency
findings; 18 on the 9-dep multi fixture). A fresh offline scan is
bounded, not hung: it takes ~210 s on 105 deps because the registry
stage budget (180 s) is what stops the failing lookups, and it ends
with the "registry checks incomplete" warning.

**Cache invalidation, measured:** a simulated tool-version bump and a
simulated ruleset edit both force full re-analysis (analyzed = all
files, reused = 0) on every fixture — the fingerprint inputs
(`config_fp`, `versions_fp`) do their job. A manifest change
re-analyses 1 file and re-runs the dependency checks (33–47 s on the
1,000-file fixture, registry-bound).

**Cold scans are network-bound, not CPU-bound.** On this VM the cold
scan wall time is ~100–120 s at every size from 113 to 5,053 files
because ~100 s of it is waiting on the 105 live PyPI/npm lookups
(CPU time 3–9 s); only above ~5,000 files does local work start to
show. Warm scans are 0.2–2.9 s. The remaining cost centre is peak
memory on the biggest cold scans (parse context holds every AST +
text): 1,196 MiB at 5,053 files, 2,893 MiB at 10,101 (v5).

**Regression tests** (`tests/test_benchmarks.py`, 7 tests): the
invariant pinned hermetically — registry mocked, so any mismatch is
a real bug: 1-file / rename / delete incremental == full scan,
no-change rescan reuses everything, tool-version and ruleset changes
invalidate the cache (and the new rule fires), offline degrades
gracefully with the incomplete-checks warning and intact own-rule
findings.

## HTTP API (codescope/server.py, `python -m codescope serve`)

Base: `http://127.0.0.1:8000`. Every error, every endpoint, has the
shape `{"error": "<code>", "detail": "<plain words>",
"what_to_do": "<plain-words next step>"}` — never a bare traceback.
- `GET /api/health` -> `{"status": "ok"}`.
- `GET /api/scans` — past scans from the SQLite store, newest first
  (store.list_scans).
- `POST /api/scans` — start a scan. JSON
  `{"source": "https://github.com/<owner>/<repo>"}` (optional trailing
  `.git` or `/`) or multipart form with a `file` field (a `.zip`).
  Both accept an optional `mode` (`quick` | `standard` | `deep`,
  default `standard`; unknown mode → 400 `invalid_mode`).
  Returns 202 `{"job_id", "status": "queued", "source", "mode"}`. Validation
  failures are 400: bad/missing URL, non-ZIP upload (extension AND
  zip magic bytes), ZIP over MAX_ZIP_MB (200), empty ZIP, ZIP with no
  scannable files. An unreachable repo is NOT a 400: the job starts
  and fails visibly via the status endpoint with the clone error.
- `POST /api/scans/sample` — JSON `{"sample": "sample-python" |
  "sample-js" | "sample-deps"}` (optional `mode` as above); the matching `samples/` directory is
  zipped on the fly and scanned. Same 202 shape.
- `GET /api/scans/{job_id}` — pollable status: `{job_id, source,
  source_type, mode (Phase 12), skipped_checks (Phase 12: the
  checks this mode does not run — empty for standard / deep),
  status (queued|running|done|failed|cancelled|
  cancelling), stage, stages (all 8 names, in order), stage_index,
  files_scanned, files_total, findings_so_far, elapsed_seconds,
  stage_elapsed_seconds (Phase 13: how long the current stage has
  been running), tools (Phase 13: per-tool list — tool, status
  [pending|running|done|cached|timeout|skipped|error|cancelled],
  elapsed_seconds, cached_findings, reason), warnings[], error
  (null or {error, detail, what_to_do}), cache (null until the scan
  finishes, then the Phase 4 cache summary: hits, misses, hit rate,
  analyzed, reused, warm_reuse)}`.
- `GET /api/scans/{job_id}/findings?limit=&offset=` (Phase 12) —
  findings so far, including while the scan is running: `{job_id,
  scan_id, status, complete, total_so_far, by_severity, findings:
  [{index, ...}], limit, offset}`. `complete` is True only once
  the job is done. 404 for an unknown job; 409 while the scan row
  does not exist yet. `limit` is clamped to 1–500 (default 100).
- `GET /api/scans/{job_id}/results` — only when done (else 409).
  Full results loaded from the SQLite store (store.get_scan), so they
  survive a server restart: `{job_id, scan_id, source, source_type,
  mode (Phase 12), skipped_checks (Phase 12), full_audit (Phase 12:
  false for quick), files_scanned, files_total, files_with_findings,
  duration_seconds, totals: {total}, by_severity {Critical, High,
  Medium, Low}, by_category {}, by_tool {}, by_rule {}, warnings[],
  cache (Phase 14: the cache summary), performance (Phase 14: the
  profiler report, or null), findings:
  [{index (0-based, store order), tool, rule_id, category, severity,
  file, line, col, message, fix, safe_fix, status}]}`.
- `POST /api/scans/{job_id}/apply` — JSON `{"finding": N}`. Applies
  one safe fix to the job's working copy (fixer.preview_fix +
  fixer.apply_safe_fix). Returns `{applied, finding, reason,
  preview?}`; refusals are explicit, never a silent no-op: finding
  out of range -> 404, no safe fix -> `{applied: false, reason:
  "This finding has no safe automatic fix..."}`, no working copy
  -> 409.
- `POST /api/scans/{job_id}/rescan` — scans the working copy
  directly with the incremental path (Phase 11:
  ``scanner.rescan`` — changed files re-analysed, unchanged files
  reused from cache, cross-file rules + tools re-run project-wide;
  no ZIP round-trip) in the job's mode (Phase 12) and compares
  with fixer.rescan_compare.
  Returns `{before_scan_id, after_scan_id, mode, resolved, remaining,
  resolved_findings, remaining_findings, cache}` and the job's
  scan_id moves to the re-scan, so a second apply/rescan still
  works. No working copy -> 409. Runs in a worker thread
  (`asyncio.to_thread`, Phase 13), so it never blocks the event
  loop or the health check.
- `POST /api/scans/{job_id}/cancel` — sets the cancel flag AND
  kills the running tool subprocesses at once (Phase 13: the
  job's `ToolRunHandle`); status becomes "cancelling", then
  "cancelled" promptly (verified live: ~3 s mid-Semgrep, the
  Semgrep process gone). Done/failed/cancelled jobs -> 409.
- `GET /` — the built frontend (`frontend/dist/index.html`) when it
  exists, else JSON saying the frontend is not built and how to
  build it. Static files are mounted last, after all `/api` routes.

Job model: each scan runs in a worker thread (ThreadPoolExecutor,
max 2 concurrent by default — config `MAX_CONCURRENT_SCANS`; a
third submit gets 429). The server keeps a jobs dict (job_id uuid
-> status, stage, counts, started_at, scan_id, work_root,
warnings, error, cancel_requested, per-tool list, the live
`ToolRunHandle`, the watchdog timer) with a dedicated work root
per job under the server data dir (`.codescope-server/` in the
repo root, or `CODESCOPE_DATA_DIR`; the SQLite store is
`.codescope-server/codescope.db`, separate from the CLI's
`codescope.db`). Jobs are PERSISTED in the `jobs` table as well as
kept in memory (Phase 13): after a restart an old job id
re-attaches to its stored state (running jobs come back failed
with `server_restarted`, never stuck "running"); apply / re-scan
need a live job. The scan thread checks the cancel flag and the
20-minute wall-clock cap between stages (see scanner.scan), and a
watchdog timer fires at the cap even mid-stage, killing the
running tool subprocesses through the handle. Each external tool
call is bounded by TOOL_TIMEOUT. A failure anywhere (clone fails,
a tool crashes, a timeout) surfaces as a visible failed job with
error + what_to_do, never a silent empty result. A tool that times
out is a warning on the results, not a silent gap (Phase 7/13).
- FastAPI 0.165.0 is pinned in requirements.txt. Note: it declares
  opentelemetry-api>=1.44.0 while semgrep needs ~=1.37.0; the venv
  keeps opentelemetry-api==1.37.0 (semgrep works, FastAPI imports
  fine — it does not use opentelemetry at runtime), so `pip check`
  reports that one metadata conflict. Do not "fix" it by upgrading:
  that would break semgrep.

## 3D backend — events, weighted progress, deep-inspection API (2026-12-02)

The backend half of the 3D Live Analysis view. The frontend (Worker B)
is NOT part of this section — no frontend code changed here. `app.py`
(Streamlit) is untouched. No new dependencies.

### Connection: cursor-based polling, not SSE/WebSocket
`GET /api/scans/{job_id}/events?after=<seq>` (alias param
`last_event_id`). The API was already poll-based, the server runs scans
in a `ThreadPoolExecutor` with no streaming plumbing, and a cursor
replay gives refresh recovery for free (replay from `after=0`).
`sse-starlette` is already in requirements.txt but is not used.

### Event system (`codescope/events.py`)
`EventManager(db_path, job_id)` — thread-safe, buffered (flush at
≥100 events / 1 s / explicit `flush()`; read paths flush first).
Event schema: `{scan_id, event_id, event_type, file_id, file_path,
language, stage, status, timestamp (ISO-8601 UTC), metadata}` plus
`seq` (per-job monotonic cursor) and `job_id`. Types: `scan_started /
completed / failed / cancelled`; `stage_started / completed / failed`;
`file_discovered / queued / file_stage_started / file_stage_completed /
file_stage_failed`; `tool_started / completed / failed / cached /
skipped / timeout`; `finding_detected / finding_normalized /
duplicate_finding_removed`; `fix_approved / fix_applied / fix_failed /
verification_started / verification_completed`.
Idempotency: deterministic `event_id`
(`{job_id}:{scan_id}:{type}:{sha16(type/file/stage/status/metadata)}`)
+ `INSERT OR IGNORE` on the `event_id` PRIMARY KEY. Finding-event
metadata carries tool/rule/severity/category/line/finding-id only —
never message/fix, so a secret can never leak through an event.
Publishing points (as work happens, never synthesised at the end):
server `_run_scan` (lifecycle + stage transitions from the existing
progress callback + tool events from the existing `on_tool_event`);
`scanner.scan(..., on_event=None)` — `file_discovered` per file after
discovery, per-file lexical/AST/semantic completions (failed AST for
unreadable files), and `finding_detected` / `duplicate_finding_removed`
via a new optional `FindingWriter(..., on_finding=None)` hook fired on
flush with real row ids. The hook fires INSIDE the writer's flush
transaction (before its commit), so finding events publish buffered
only (`auto_flush=False`, carried in the hook payload): a finding
event that flushed there would block on the writer's own database
lock and the writer could never commit — a self-deadlock that stalled
verification rescans indefinitely until it was fixed. The buffered
events flush with the next publish from a safe context or at scan end.
A warm-reuse scan emits per-file stage completions as reused and
reports its later stages through the progress callback (they complete
instantly via cache); it emits NO finding events (the findings are a
previous scan's rows) — per-file finding counts are reconciled from
the store after every finished scan.
Flushing an event also upserts the materialised state it describes
(`scan_stages` / `scan_files` / `scan_tools`), so the snapshot is a
plain SQLite read. A file is only "completed" when the whole scan
finishes (tools run project-wide after the per-file stages).

### Weighted progress (`codescope/progress.py`)
Seven 3D stages, weights summing to 100 (validated, `ValueError`
otherwise): Discovery 10, Lexical 10, AST 15, Semantic 20, Security 20,
Quality 15, Normalization 10. Scanner-stage mapping: Fetching /
Discovering → Discovery; Parsing → AST; Own rules → Semantic; Dependency
checks → Security; external tools → Security (semgrep/trivy/gitleaks/osv)
+ Quality (ruff/biome/lizard/jscpd) in parallel; Saving results →
Normalization; Done → all complete. Security and quality are open at
the same time during the tools track (the server tracks a set of open
stages, not one current stage). Lexical has NO real stage (the profiler
records `lexical_analysis` as `not_used` — `tokenize_python` is never
called); the Lexical station mirrors the AST stage's status (with a note)
and earns its weight with AST. Waiting = 0%, Completed = 100%, Failed =
0% and listed in `failed_stages`. Running = a real fraction only when a
real metric exists (tool stages: resolved-tools / enabled-tools;
discovery: files done / total); otherwise `fraction: null` and
`indeterminate: true`. ETA only when ≥5 files completed with a measured
average file duration from a completed per-file stage and files remain;
otherwise `eta_seconds` is null — never faked.

### Worker lifecycle
Phase 13 unchanged, plus: the EventManager lives on the job dict
(runtime-only); `_finish_job` flushes events; cancel/timeout/failure
publish the terminal scan event and mark every OPEN 3D stage failed
(later stages stay "waiting"); crash recovery marks open stages failed
with `server_restarted` (best effort, via the existing recovery path).
Cancel keeps the event log + stage/file state; partial *finding rows*
are still discarded by `FindingWriter.discard` (pre-existing, pinned by
`test_writer_discard_deletes_partial_findings`) — the
`finding_detected` events are the preserved record of completed work.

### SQLite schema v4 (additive; see store.py SCHEMA)
`scan_events(event_id PK, job_id, scan_id, seq, event_type, file_id,
file_path, language, stage, status, timestamp, metadata_json)` +
indexes on (job_id, seq), scan_id, file_id, timestamp;
`scan_stages(job_id, stage, status, started_at, finished_at,
duration_seconds, files_done, files_total, detail_json)` PK (job_id,
stage); `scan_files(job_id, file_id, language, size, cache_state,
status, stage_status_json, findings_count, duration_seconds, error)`
PK (job_id, file_id); `scan_tools(job_id, tool, status,
elapsed_seconds, detail_json)` PK (job_id, tool);
`fix_records(id PK, job_id, finding_index, finding_key, status,
preview, created_at, approved_at, applied_at, verification_scan_id,
verification_status, detail_json)` + index on job_id. Fix statuses:
pending_approval / approved / applied / verification_running / resolved
/ unresolved / failed. No AST blobs, no source text in any v4 table.
Schema-open fast path: `init_db` / `ensure_jobs_table` /
`ensure_cache_tables` run the full SCHEMA script only on a fresh or
pre-v4 database; on a current database `_schema_current` (version
record + v4 tables present) returns after one indexed read, so every
server request and event flush no longer takes a write lock for DDL.
The version upsert is last, so a crash mid-migration leaves the old
version and the full script runs again — never a half-migrated fast
path. `ensure_cache_tables` has the same treatment for cache.db
(`_cache_schema_current`: cache version '1' + the five cache tables
+ the migrated scans columns), since `Cache` is constructed on
every scan and tool run. A failed event flush re-queues its batch
for the next flush (capped at 5,000 buffered events) instead of
dropping it — the transaction rolls back as a whole, so the retry
never double-writes (and `INSERT OR IGNORE` on `event_id` dedups
any re-publish).

### New API (all additive; existing shapes untouched)
- `GET /api/scans/{job_id}/events?after=&limit=` — cursor stream
  `{job_id, scan_id, status, events, last_event_id, has_more}`.
- `GET /api/scans/{job_id}/state` — refresh-recovery snapshot: job,
  weighted `progress`, file inventory (per-stage statuses + cache
  states), tool statuses, counts, fixes. Pre-v4 jobs get synthesised
  stages (from the job's scanner stage) + a working-copy inventory.
- `GET /api/scans/{job_id}/files/{file_path}` — file details +
  processing history (its events) + up to 5 findings (redacted).
- `GET /api/scans/{job_id}/files/{file_path}/ast` — real AST only
  (Python `ast` / Tree-sitter); `{node_count, max_depth, truncated,
  has_error, error, tree}`; capped 5,000 nodes / depth 200; 409
  `no_ast` for files with no parser, 200 + `has_error` for syntax
  errors (JS trees with errors are still returned). String literals
  that look like secrets are masked to "[REDACTED]" (known secret
  prefix, long mixed token, or assignment to a secret-named target);
  ordinary strings pass through.
- `GET /api/scans/{job_id}/semantic[?file=]` — nodes (module /
  function / class / variable / import) + edges (calls / imports /
  references) from a fresh symbol-table build (cached per job,
  invalidated on rescan); classes from a light AST pass over Python
  files (the table records class names only as defined names); flags:
  undefined (R1/B1), duplicates (R3/B2), wrong arg counts (R2/B3),
  circular imports (R4), unused functions (R5), unused imports
  (computed from the table). Capped 20,000 nodes / 50,000 edges.
- `GET /api/scans/{job_id}/findings/query?severity=&category=&tool=&
  language=&file=&q=&limit=&offset=` — filtered findings with stable
  store-order `index`; every message/fix is redaction-scrubbed.
- Fix workflow (reuses `fixer` + `scanner.rescan`; working copy ONLY):
  `GET .../fixes`; `POST .../fixes/{i}/propose` (201, Pending Approval
  + redacted preview); `POST .../fixes/{i}/approve` (safe_fix only,
  else 409); `POST .../fixes/{i}/apply` (Approved -> Applied/Failed);
  `POST .../fixes/{i}/verify` (202, rescan in a worker thread,
  Applied -> Verification Running -> Resolved/Unresolved/Failed).
- `GET /api/scans/{job_id}` gains additive fields only: `progress`
  (weighted snapshot) and `events_last_id`.
- Secrets: the normalizer already strips Gitleaks values at parse
  time; the new findings-returning endpoints additionally scrub
  secret-shaped values (`key=value` patterns, `Bearer ...`) from
  message/fix, and fix previews additionally mask long bare tokens
  (a hardcoded key in a ruff diff line). Verified by a test that
  plants a fake secret in a finding row and asserts it never leaves
  the server. The pre-existing `/apply` preview is unchanged (its
  findings can never be Gitleaks findings — those have no safe fix).
- Per-file stage status: a file that fails to parse (SYNTAX finding)
  reports its AST stage as `failed` with the real parse error and
  line number, and no semantic stage — on fresh scans, incremental
  re-scans (cached SYNTAX finding) and warm whole-scan reuse alike.
  Unreadable files behave the same way (error "unreadable file").
  Healthy files are unaffected. The failed status is never
  overwritten to `completed` at scan end.

## 3D frontend — React + Three.js live view (2026-12-02)

The React half of the 3D Live Analysis view, built on the backend
above. `app.py` (Streamlit) is untouched. New dependency: `three`
0.187.0 (plain Three.js + OrbitControls from `three/addons`; no
second framework). The built bundle is ~924 KB JS (three.js is most
of it) — Vite warns about the chunk size; code-splitting the 3D view
is open work, not done.

### Connection: `frontend/src/live.ts` (`useLiveScan`)

Cursor polling, not SSE/WebSocket: events every 750 ms
(`GET .../events?after=<last_event_id>`, `EVENTS_POLL_MS`), full
state every 5 s as reconciler (`STATE_POLL_MS`). On mount the
snapshot loads first, then the event log replays from `after=0`
(catch-up loop while `has_more`) — that is the refresh recovery.
On terminal status both loops stop after one final state fetch.
When the server cannot be reached `connected` goes false and the
last known state keeps showing with a "connection lost" note — never
a frozen scene. The reducer applies events incrementally (file stage
statuses, tool statuses, stage fractions, finding counts, fix /
verification transitions); the snapshot is the truth it reconciles
against.

Two fixes the live-browser verification caught (both in `live.ts` /
`api.ts`, both verified by re-running the flow in a real browser):
- **Approve shape**: `POST .../fixes/{i}/approve` returns the fix
  record directly, while apply/verify wrap it in `{fix: ...}`. The
  frontend assumed the wrapped shape, so `setFix(res.fix)` stored
  `undefined` and every workflow button stayed disabled after
  Approve. `api.approveFix` now normalises both shapes.
- **Second-pass double count**: a verification rescan is a second
  `scan_id` on the same job, and its `finding_detected` events added
  to the first pass's totals (the header briefly read 24 findings
  for a 12-finding scan). The reducer now resets only the
  finding-derived counters at a scan boundary (project-level counts
  are preserved) and recomputes `files_with_findings` from the
  files' own counters after each batch.

### Files

- `frontend/src/api.ts` — types + methods for events, state, AST,
  file details, semantic, findings query, fixes (severities
  normalised at this boundary, as before).
- `frontend/src/live.ts` — `useLiveScan(jobId)` (above) + `LiveState`.
- `frontend/src/components/three/LiveScene.tsx` — plain Three.js
  scene: six stations in an arc (portal ring, tunnel arches, AST
  tree, semantic node network, two tool blocks, hub rings), one
  `InstancedMesh` (octahedron) particle per file, canvas-sprite
  labels (staggered heights so neighbours never overlap), glowing
  connecting tube, ground grid + starfield, dark navy `#07090d`.
  Particles lerp toward targets (position = furthest completed
  per-file stage; finding-bearing files drift toward the hub while
  running; completed files sit at the hub) with a gentle bob (off in
  low-power). Past 400 files, one sphere per top-level folder with a
  count sprite. Raycast clicks select stations / files / clusters;
  drag vs click distinguished by movement threshold. OrbitControls
  with damping; six camera presets lerp camera + target (a user
  grab cancels the move). RAF pauses when the tab is hidden; full
  dispose on unmount. Particle colours: queued `#3b82f6`,
  discovered `#22d3ee`, processing `#eab308`, completed `#22c55e`,
  failed `#ef4444`, finding-bearing `#a855f7`, cached `#2dd4bf`,
  partially revalidated `#f59e0b`.
- `frontend/src/components/LiveScanScreen.tsx` — calls `useLiveScan`
  itself: header (source, scan ID, status, start, elapsed, weighted
  progress bar + visible percent, ETA only when the backend gives
  one, Cancel while running, View results when done), stat cards,
  camera preset chips + toggles (particles / paths / labels /
  completed / failed / low-power / full-screen), station + file +
  folder-cluster detail panels, activity feed (latest 20 events,
  7 filters). No token counts anywhere (the backend does not
  compute them); per-tool files-scanned is omitted (the backend
  does not report it); the lexical station shows its
  subsumed-by-parsing note.
- `frontend/src/components/AstExplorer.tsx` — lazy AST per file,
  expand/collapse, search by node type, line/col numbers, node path
  on select. No source-text view (no such endpoint) — line number
  + node path only. `has_error` shows the real error; 409 `no_ast`
  says plainly the file type has no parser.
- `frontend/src/components/SemanticNetwork.tsx` — deterministic
  grid-by-file 2D SVG graph from `/semantic` (module square,
  function circle, class diamond, variable dot, import triangle;
  calls solid, imports dashed, references dotted); flags highlighted
  (undefined red ring, duplicate orange ring, wrong arg counts,
  unused muted, circular imports red edge); click a node for
  definition file+line, references, related findings. Renders at
  most 500 nodes with a plain note when truncated.
- `frontend/src/components/FindingsView.tsx` — `findings/query`
  with severity/category/tool/language/file/search filters +
  pagination; detail panel + Propose → Approve → Apply → Verify
  (each step an explicit click; fixes apply to the working copy
  only); verification status from the fix record, resolved /
  unresolved from the rescan comparison.
- `frontend/src/components/PerformanceDashboard.tsx` — renders
  only what the recorded scan carries (per-stage timings, cache
  hit rate, mode coverage); "not recorded" for anything missing.
- `frontend/src/App.tsx` — tabs Scan | Live 3D | Findings | AST
  Explorer | Semantic Network | Performance. The old
  `ProgressScreen.tsx` is deleted (the live 3D screen is the
  progress screen now). Submit / re-attach go to Live 3D; a
  finished job re-attaches to Results; on done the view stays
  where it is (Live 3D shows "View results"). The 1 s job poll is
  keyed on the job, not the screen.

### Honesty rules (frontend)

- A metric is shown only when the backend reports it (see the
  omissions above); a running stage with no real fraction shows
  the indeterminate spinner, never a faked percent.
- All findings come from the redacted query endpoint; the fix
  preview is the server-redacted text.
- A file with a syntax error is NOT marked failed by the frontend:
  the backend reports the error as a Critical SYNTAX finding (with
  file/line) and the AST endpoint as `has_error`, but keeps the
  file's stage status "completed" — the UI shows the finding and
  the error text instead of inventing a failed stage. (Backend gap,
  recorded for Worker A: a syntax-error file's AST stage never
  reads "failed".)

### Verification notes

- Headless Chrome cannot screenshot a WebGL canvas (the screenshot
  call hangs even via CDP); the live paint checks were done with
  headed Chrome under Xvfb (`xvfb-run -a node verify.mjs`).
- `npx tsc --noEmit` from `frontend/` is a no-op (solution-style
  tsconfig) — the real check is `tsc --noEmit -p tsconfig.app.json`.

## Constants (config.py)
EXCLUDE_DIRS = {"node_modules", ".git", "venv", ".venv", "__pycache__", "dist", "build", ".idea", ".vscode"}
BANNED_FUNCTIONS = {"connect_db_v1": "connect_db_v2", "login_old": "login_new",
  "old_login": "login_new", "get_data_v1": "get_data_v2"}
DEPRECATED_PACKAGES = {"moment": "date-fns", "request": "node-fetch / axios",
  "node-sass": "sass", "nose": "pytest", "pycrypto": "pycryptodome",
  "collections.Mapping": "collections.abc.Mapping"}
TOOL_TIMEOUT = 300, NETWORK_TIMEOUT = 10, MAX_ZIP_MB = 200, MAX_FILES = 5000.
REGISTRY_STAGE_BUDGET_SECONDS = 180 (overall registry stage budget),
REGISTRY_CACHE_TTL_SECONDS = 86400 (24 h), REGISTRY_MAX_RETRIES = 3,
REGISTRY_RETRY_BACKOFF_SECONDS = 1.0, FILE_CACHE_MAX_ENTRIES = 200000,
REGISTRY_CACHE_MAX_ENTRIES = 10000.
Speed programme Phase 7/9/10/13 (config.py, all env-overridable):
TOOL_WORKERS = 4 (CODESCOPE_TOOL_WORKERS), SEMGREP_JOBS = 1,
SEMGREP_MAX_MEMORY_MB = 0 (unset), SEMGREP_RULESET_MAX_AGE_DAYS = 7,
OSV_CACHE_TTL_SECONDS = 86400, OSV_OFFLINE = off
(CODESCOPE_OSV_OFFLINE=1), GITLEAKS_PER_FILE_MAX = 4 (measured
breakeven, see Phase 7 above), SCAN_TIMEOUT_SECONDS = 1200
(CODESCOPE_SCAN_TIMEOUT_SECONDS), MAX_CONCURRENT_SCANS = 2
(CODESCOPE_MAX_CONCURRENT_SCANS), SQLITE_BUSY_TIMEOUT_MS = 30000
(CODESCOPE_SQLITE_BUSY_TIMEOUT_MS; raised from 5000 after the
bench-v4 "database is locked" losses, see Phase 10).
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
