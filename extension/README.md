# CodeScope Project Analyzer

Whole-project static analysis inside VS Code — catching cross-file bugs, unused code, circular imports, banned legacy APIs, missing config keys, missing database tables, deprecated/vulnerable dependencies, leaked secrets, complexity hotspots, and duplicated code.

**Static analysis only — CodeScope never executes the code it scans.**

Built by the CodeScope team (Compiler Construction CS 411, IIUI: Farhan Abid, Sohail Iqbal, M Adeel Tariq).

## Screenshots

Rendered from the extension's actual webview output using real `samples/sample-python` engine results (Default Dark Modern theme):

### Results Dashboard
![CodeScope Results Dashboard](https://github.com/sohailiqbalme/CodeScope/raw/main/extension/media/screenshots/dashboard.png)

### Prerequisite Check (Doctor)
![CodeScope Prerequisites Doctor Panel](https://github.com/sohailiqbalme/CodeScope/raw/main/extension/media/screenshots/doctor.png)

### Semantic Network & Symbol Map
![CodeScope Semantic Network](https://github.com/sohailiqbalme/CodeScope/raw/main/extension/media/screenshots/semantic-network.png)

### AST Explorer
![CodeScope AST Explorer](https://github.com/sohailiqbalme/CodeScope/raw/main/extension/media/screenshots/ast-explorer.png)

### Live Scan Progress
![CodeScope Live Scan Progress](https://github.com/sohailiqbalme/CodeScope/raw/main/extension/media/screenshots/live-progress.png)

> Native VS Code desktop chrome screenshots (Problems panel diagnostics & Quick Fix lightbulb diff preview) are pending capture inside an interactive desktop VS Code session.

## What It Does

- Runs the existing **CodeScope Python engine** directly on your workspace folder (never rewrites or replaces it).
- Combines CodeScope's own compiler-style rules (**R1–R10**, **B1–B6**, **SYNTAX**, **F1** future-error dependency checks) with 8 free local tools: **Semgrep CE**, **Trivy**, **Gitleaks**, **Ruff**, **Biome**, **Lizard**, **jscpd**, and **OSV-Scanner**.
- Shows findings in the **Problems** panel, a dedicated **Activity Bar tree view** (grouped by severity → file → finding), and a theme-aware **Results Dashboard**.
- Offers **Quick Fix** actions **only for safe, mechanical fixes** (diff preview → explicit click to apply → automatic re-scan with `RESOLVED` / `STILL PRESENT` verdict).
- Includes a **Live Scan Progress** view (real engine stages, no fabricated percentages), **Semantic Network** symbol graph, **AST Explorer** (click node → highlight range), **Baseline suppression** (`.codescope/baseline.json` with reasons), and **PDF/JSON/CSV/Markdown** report exports.

## Requirements (v1: require-and-guide)

1. **VS Code** `1.85.0` or newer.
2. **Python 3.12+** with the **CodeScope engine** installed (`pip install -r requirements.txt`).
3. **External tools** (optional for Quick mode; required for full Standard/Deep audits). Run **CodeScope: Check Prerequisites (Doctor)** inside VS Code to see exact install commands for your OS with copy buttons.

### Setup Per OS

#### macOS / Linux

```bash
git clone https://github.com/sohailiqbalme/CodeScope.git
cd CodeScope
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
# Optional tools (see Doctor panel inside VS Code for all 8):
pip install ruff lizard
npm install -g @biomejs/biome jscpd
# macOS Homebrew examples:
brew install trivy gitleaks osv-scanner semgrep
```

> **Intel macOS (`x86_64`) note:** Semgrep ≥ `1.183` does not ship `semgrep-core` binaries for Intel macOS. CodeScope's Doctor detects this explicitly and scans warn by name that Semgrep findings are missing. Pinning `pip install semgrep==1.182.0` (verified on Intel macOS) installs the last Intel-compatible wheel.

#### Windows

```powershell
git clone https://github.com/sohailiqbalme/CodeScope.git
cd CodeScope
py -3.12 -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\pip install ruff lizard
npm install -g @biomejs/biome jscpd
winget install AquaSecurity.Trivy Gitleaks.Gitleaks Google.OSVScanner
```

Point `codescope.enginePath` to the cloned repository folder (and optionally `codescope.pythonPath` to `.venv/bin/python` or `.venv\Scripts\python.exe`).

## Scan Modes

| Mode | What Runs | Notes |
|---|---|---|
| **Quick** | Own compiler rules, Ruff, Biome | Fast check — **not a complete security audit**. Skipped checks are listed explicitly. |
| **Standard** (default) | Own rules, all 8 external tools, dependency checks | Uses safe content-hash caching. |
| **Deep** | Everything in Standard | Bypasses tool-level caches to re-validate from scratch. |

## Severity Mapping (Problems Panel)

| CodeScope Severity | VS Code Diagnostic |
|---|---|
| `Critical` / `High` | Error |
| `Medium` | Warning |
| `Low` | Information |

## Commands

- **CodeScope: Scan Workspace**
- **CodeScope: Scan Current File's Folder**
- **CodeScope: Re-scan (Incremental)**
- **CodeScope: Clear Findings**
- **CodeScope: Check Prerequisites (Doctor)**
- **CodeScope: Open Results Dashboard**
- **CodeScope: Export Report** (PDF / JSON / CSV / Markdown)
- **CodeScope: Cancel Active Scan**
- **CodeScope: Open Live Scan Progress**
- **CodeScope: Open Semantic Network**
- **CodeScope: Open AST Explorer (Current File)**
- **CodeScope: Filter Findings View**
- **CodeScope: Accept / Suppress Finding (Baseline)**
- **CodeScope: Preview & Apply Safe Fix**

## Settings

| Setting | Default | Description |
|---|---|---|
| `codescope.mode` | `"standard"` | Default scan mode (`quick`, `standard`, `deep`). |
| `codescope.pythonPath` | `""` | Path to Python 3.12+ interpreter (empty = auto-detect `.venv` then PATH). |
| `codescope.enginePath` | `""` | Path to CodeScope repo if not installed in site-packages. |
| `codescope.runOnSave` | `false` | Automatically run incremental re-scan on save. |
| `codescope.excludedFolders` | `[]` | Extra folder names to exclude from scans. |
| `codescope.severityThreshold` | `"Low"` | Minimum severity shown in the Problems panel. |
| `codescope.showContextCapped` | `true` | Show findings whose severity was capped due to test/example/docs context. |
| `codescope.scanTimeoutSeconds` | `1200` | Wall-clock timeout per scan (seconds). |

## Privacy & Network Disclosure

- **Telemetry:** None. This extension sends zero telemetry or analytics.
- **No external network calls by the extension itself.** Webviews enforce strict CSP (`default-src 'none'`) and load zero remote assets.
- **Engine runtime downloads (Standard/Deep modes):** The Python engine may contact **PyPI, npm, crates.io, RubyGems, Packagist** (dependency freshness checks), **OSV.dev** (OSV-Scanner vulnerability lookups), **Trivy DB** (when updated), and **semgrep.dev** (Semgrep rules download to your machine at runtime — never bundled in this extension).
- **Secrets:** Secret-shaped values in findings, diffs, and AST literals are redacted (`[REDACTED]`).

## CI / Headless Usage

The exact same JSON contract used by this extension works headless in CI (exit `0` on completed scan, non-zero with structured JSON error on failure). Example GitHub Actions snippet (copy manually — never auto-installed):

```yaml
name: CodeScope Static Analysis
on: [push, pull_request]
jobs:
  analyze:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install -r /path/to/CodeScope/requirements.txt
      - run: python -m codescope scan-path . --format json --mode quick > codescope-report.json
      - uses: actions/upload-artifact@v4
        with:
          name: codescope-report
          path: codescope-report.json
```

## Honest Limitations

- **Own compiler rules (R1–R10, B1–B6)** currently cover **Python and JavaScript/TypeScript**. Other languages (Java, Go, C, C++, C#, Ruby, PHP, Rust, Kotlin, Swift, Scala) are checked via external tools and dependency analyzers.
- **Static analysis only:** Flags potential runtime defects without executing scanned code; false positives/negatives are possible.
- **Safe fixes only:** Only mechanical fixes (Ruff, Biome, patch/minor dependency bumps) offer apply actions; everything else is suggestion-only.
- **Large workspaces:** Semantic graph rendering caps at 120 modules visually (engine caps at 20,000 nodes / 50,000 edges); AST view caps at 5,000 nodes / depth 200.

## License & Support

- **License:** [MIT](https://github.com/sohailiqbalme/CodeScope/blob/main/LICENSE) (`Copyright (c) 2026 Farhan Abid, Sohail Iqbal, and M. Adeel Tariq`). Third-party tools retain their own licenses — see [THIRD_PARTY_NOTICES.md](https://github.com/sohailiqbalme/CodeScope/blob/main/THIRD_PARTY_NOTICES.md).
- **Issues / Support:** https://github.com/sohailiqbalme/CodeScope/issues
