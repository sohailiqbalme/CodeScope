# CodeScope | Classroom demonstration

CodeScope is a static project analyzer. It borrows the front end of a compiler to explain defects across files. The final products are findings, a symbol graph, timing data and reports. Input programs stay unexecuted.

## 1. Run the short demonstration

~~~powershell
# Run from the repository root after completing setup.
.\demo.bat
~~~


The launcher uses the installed local tools. It writes only to temporary project copies. The following transcript was captured on this PC.

~~~text
Tokens | x = 2 + 3 * 4
Python | Add with right child Mult
js | program 18 UTF-8 bytes
ts | program 18 UTF-8 bytes
tsx | program 18 UTF-8 bytes
valid | no built-in finding
syntax | SYNTAX
undefined | B1
duplicate | B2
arity | B3
import | B4
annotation gap | no built-in finding
quick sample-python | 12 findings | B5 B6 F401 F821 R1 R2 R4 R5 R6 R7 R8 SIM115
F401 | filtered JSON, CSV, Markdown and PDF generated in memory
Verify | 1 resolved, 11 remaining, 6 files reused
quick sample-js | 7 findings | R1 R10 R3 R9 assist/source/organizeImports lint/correctness/noUnusedImports lint/correctness/noUnusedVariables
quick sample-deps | 3 findings | R9
Finished | disposable copies removed
~~~


## 2. Explain the front end

Point out that multiplication is the right child of addition. The three native grammars produce program nodes spanning 18 bytes. The valid case stays clean. A malformed definition reports SYNTAX, an undefined name reports B1 and the type mismatch passes without a diagnostic.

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


## 3. Follow a defect across files

In samples/sample-python/main.py:14, compare the call with helpers.py. R2 reports an argument-count mismatch. Follow R4 through helpers.py and db.py. Compare the payments query in db.py:23 with schema.sql for R8. The JS sample adds duplicate definitions, deprecated moment usage and an old API path.

## 4. Verify a fix

The script exports only F401 to four in-memory formats, removes an unused import from the extracted Python copy and compares the rescan with the stored scan. Six unchanged files are reused. All temporary files are cleaned up automatically.

## 5. Compare coverage

Standard adds Lizard complexity for Python, jscpd duplication for JavaScript and F1 plus OSV advisories for the dependency project. Deep bypasses result reuse for Python. Registry availability, advisory data and scanner versions can change the totals. A Quick scan omits security and dependency tools.

~~~powershell
.\demo.bat --full
~~~


The Quick transcript repeats, followed by these lines.

~~~text
standard sample-python | 13 findings | B5 B6 CCN F401 F821 R1 R2 R4 R5 R6 R7 R8 SIM115
standard sample-js | 8 findings | R1 R10 R3 R9 assist/source/organizeImports jscpd-duplicate lint/correctness/noUnusedImports lint/correctness/noUnusedVariables
standard sample-deps | 15 findings | CVE-2013-7459 CVE-2018-18074 CVE-2018-6594 CVE-2023-32681 CVE-2024-35195 CVE-2024-47081 CVE-2026-25645 F1 R9
deep sample-python | 13 findings | B5 B6 CCN F401 F821 R1 R2 R4 R5 R6 R7 R8 SIM115
Finished | disposable copies removed
~~~


## 6. Show the browser

Start the local server, open http://127.0.0.1:8000 and choose sample-python in Quick mode. Open Live 3D and refresh. Both the live count and results should read 12. Under Findings, search F401. Expect one row for main.py:3. Export JSON, CSV, Markdown or PDF. The four requests returned HTTP 200 here.

~~~powershell
.\demo.bat serve
# Open http://127.0.0.1:8000 in the browser.
~~~


## 7. Explain evidence and control

Open AST Explorer and choose main.py. The tree shows nodes and line positions. Switch to Semantic Network for calls and imports, then Performance for time, bytes and cache behavior. For a working-copy fix, review F401, approve, apply and verify. Use only a bundled sample or ZIP. Stop the server with Ctrl+C.

## Optional CLI exercise on a fresh ZIP

Run from the repository root in PowerShell. This creates a unique temporary directory to keep the SQLite records and extracted sample available for inspection. Each new database starts with scan 1. Resolve F401 by rule and file because the order of findings can vary. Only the extracted copy is edited.

~~~powershell
$env:PATH="$PWD\.venv\Scripts;$PWD\.venv\semgrep\Scripts;$env:PATH"
$env:PYTHONUTF8='1'
$env:SEMGREP_SEND_METRICS='off'
$env:TRIVY_SKIP_CHECK_UPDATE='true'
$runDir = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $runDir | Out-Null
$db = Join-Path $runDir 'demo.db'
python -m zipfile -c "$runDir\python.zip" samples/sample-python
python -m codescope scan "$runDir\python.zip" --mode quick --db $db --work-dir "$runDir\scan"
$index = python -c "from codescope import store; import sys; db=store.init_db(sys.argv[1]); rows=store.get_scan(db,1)['findings']; print(next(i for i,f in enumerate(rows) if f['rule_id']=='F401' and f['file']=='main.py')); db.close()" $db
if ($LASTEXITCODE -ne 0) { throw 'Expected F401 finding missing' }
python -m codescope apply --scan 1 --finding $index --db $db --work-dir "$runDir\scan\work"
python -m codescope rescan --scan 1 --db $db --work-dir "$runDir\scan\work"
~~~


~~~text
Scan 1 complete (quick mode): 7 source files scanned (of 8 files in project), findings in 3 files, 12 findings
Finding 9: main.py:3 F401 [Low] `os` imported but unused
Fix applied to the working copy.
Re-scan 2 complete (quick mode): 1 resolved, 11 remaining (of 12 findings in scan 1).
  cache: 6 files reused, 1 freshly analyzed, 0 deleted, 0 affected files
  resolved: main.py:3 F401
~~~


## Reproduce the tests

~~~powershell
$env:PATH="$PWD\.venv\Scripts;$PWD\.venv\semgrep\Scripts;$env:PATH"
$env:PYTHONUTF8='1'
$env:SEMGREP_SEND_METRICS='off'
$env:TRIVY_SKIP_CHECK_UPDATE='true'
python -m pytest tests/test_compiler_boundaries.py -q
python -m pytest tests -q -rsf
~~~


The boundary suite passed all 16 cases. The final full run passed 804 tests with one Windows symlink privilege skip and four deprecation warnings. See [audit_results.md](audit_results.md) for full run counts, intermittent failures and the file-level diff.

## Two slide outlines

### Slide 1 · Where compiler construction fits

- Goal — explain errors a single-file linter can miss, such as a call disagreeing with a definition in another file.
- Pipeline — Git or ZIP → discovery → tokens and parse trees → scoped symbols → semantic rules → deduplicated findings in SQLite.
- Evidence — main.py:14 triggers R2. A reviewed F401 fix resolves one finding and reuses six files. No target program is generated.

### Slide 2 · How the languages collaborate

- Python orchestrates CPython AST and C Tree-sitter grammars. The binding passes UTF-8 bytes and returns native-backed trees.
- Eight child programs exchange reports through process pipes or files. The React client sends HTTP requests to FastAPI and renders progress in Three.js.
- Live proof — show the 18-byte café example, then switch from the tree to the symbol graph. Mention the type-checking gap and the scope of Quick mode.

## Viva questions

**1. Is this a complete compiler?**

It implements front-end analysis. It produces diagnostics and reports. There is no lowering to target IR, target optimization, register allocation, code generation or execution.

**2. Where is the cross-language library?**

The .pyd files inside the installed tree_sitter, tree_sitter_javascript and tree_sitter_typescript packages. The Python imports and grammar-loading calls are in parser.py:25 and 98–132.

**3. What would a shared header normally provide?**

C declarations, parameter types and calling conventions for a compiled interface. CodeScope consumes that interface through prebuilt Python extensions and ships no C header.

**4. What is a PyCapsule?**

An opaque Python object that carries a native pointer. Language wraps the grammar returned by the extension. Python code does not dereference it.

**5. Which part links the C code?**

The wheel producer builds the extension. pip selects a compatible wheel and CPython loads the .pyd at import time. Vite independently bundles the UI.

**6. Who owns the memory?**

The extension supplies the grammar. Python wrappers retain parser and tree resources. Consumers keep the tree alive while using nodes, then release references. Subprocesses have independent address spaces.

**7. Why measure bytes?**

Tree-sitter indexes UTF-8 bytes. In the demo é takes two bytes. Treating a byte offset as a character index can pick the wrong text.

**8. How is a subprocess different from a binding?**

The binding runs in the Python process. A child tool receives arguments and files, then returns a status and serialized report through a pipe or file.

**9. What exactly crosses HTTP?**

A ZIP in FormData or JSON describing the source and mode. The client receives a job ID, event pages, state and results. Export endpoints return document bytes.

**10. Where does lexical analysis happen?**

tokenize_python exposes Python token strings for study. Normal scanning calls the parsers directly. The separate lexical profiler station is marked not_used.

**11. Who implements precedence?**

The language grammar. CPython parses 2 + 3 * 4 as Add with Mult on its right. There is no hand-written precedence table here.

**12. How are parse errors handled?**

A Python syntax error gives a diagnostic without an AST. Tree-sitter can preserve a partial tree and error location. Other files remain analyzable.

**13. How do scopes work?**

Visitors record parameters, definitions, references and imports with scope information. Local bindings can shadow outer names. Cross-file checks then consult the project index.

**14. How do B3 and R2 differ?**

Both check arity. B3 can resolve a definition locally. R2 checks a call against a definition in a different project file.

**15. How is a circular import detected?**

Treat files as vertices and imports as directed edges. An iterative depth-first search finds an edge back to an active path and normalizes the cycle by rotation. The sample uses helpers.py and db.py.

**16. Does a valid AST imply type safety?**

No. Assigning a string to an int annotation parses successfully and the built-in rules return no finding.

**17. How do you add a rule?**

Collect any required facts in symbol_table.py, implement a rule in rules.py, register its execution in the appropriate pass and test both a trigger and a clean control.

**18. Why normalize reports?**

Tools disagree about locations, severities and report shapes. A Finding provides a common record for deduplication, filtering, fixes and exports.

**19. Is reuse a compiler optimization?**

Reuse avoids repeated analysis. It does not rewrite the input program for speed. A changed file, tool, ruleset or mode can invalidate a cached result.

**20. Why does Quick report fewer findings?**

It runs built-in analysis and applicable Ruff or Biome checks. Standard enables the wider tool set. Deep also avoids result caches.

**21. How can you prove a fix worked?**

Compare the selected finding before and after rescanning the same working copy. In the demo F401 disappears, eleven earlier findings remain.

**22. What can leave the machine?**

Live dependency checks can query registries and advisory services. Repository fetches, rules and database updates also need network access. The guide itself works offline.

**23. How would you defend the test results?**

Show the recorded failures as well as the passes. The initial cancellation race prompted a separate response snapshot fix. A symlink test requires Windows privileges. Compare all seven sample reports and the comment-only token checks.

## Rebuild on Windows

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
