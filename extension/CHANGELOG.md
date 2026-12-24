# Changelog

All notable changes to the **CodeScope Project Analyzer** VS Code extension are documented here.

## 0.1.0 — 2026-12-24

Initial Marketplace-ready release (pre-publish):

- Engine JSON CLI contract (`scan-path`, `doctor`, `fix propose|apply|verify`, `ast`, `semantic`, `export`) with strict single-document JSON stdout, JSONL progress events on stderr, structured errors, and secret redaction.
- Cross-platform Trivy vulnerability DB cache resolution (`TRIVY_CACHE_DIR` → Windows `%LOCALAPPDATA%` → macOS `~/Library/Caches/trivy` → Linux `$XDG_CACHE_HOME`/`~/.cache/trivy`).
- Core commands, Problems panel diagnostics with plain-language rule names and severity mapping, Activity Bar findings tree view, status bar summary, and `codescope.*` settings.
- First-run Prerequisite Doctor panel with OS-specific install commands (including verified `semgrep==1.182.0` hint for Intel macOS), copy buttons, re-check action, and Quick mode fallback.
- Safe Quick Fix flow: diff preview → explicit apply confirmation → automatic incremental re-scan with `RESOLVED` / `STILL PRESENT` verdict.
- Results Dashboard webview (summary cards, category/tool/rule breakdowns, search/filter, click-to-jump, baseline suppression/restore, PDF/JSON/CSV/Markdown exports).
- Live Scan Progress view (real engine stages and counts), Semantic Network symbol graph webview, AST Explorer webview (with fixed `max_depth` reporting and click-to-highlight range), multi-root workspace support, stale-file watcher, and `.codescope/baseline.json` suppression workflow.
- Cross-platform process-tree cancellation, Windows/POSIX path & venv handling, zero telemetry, strict webview CSP, MIT `LICENSE` bundled.
