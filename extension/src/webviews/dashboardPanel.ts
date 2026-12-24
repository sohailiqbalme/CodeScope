import * as vscode from "vscode";
import { findBaselineEntry } from "../baseline";
import { formatRuleLabel } from "../rulesInfo";
import { BaselineFile, Finding, ScanResult } from "../types";
import { escapeHtml, makeNonce, wrapHtml } from "./htmlUtil";

export interface DashboardActions {
  onJump(finding: Finding): void;
  onApplyFix(finding: Finding): void;
  onSuppress(finding: Finding): void;
  onRestoreBaseline(key: string): void;
  onExport(format: "pdf" | "json" | "csv" | "markdown"): void;
  onRescan(): void;
  onOpenSemantic(): void;
  onOpenAst(): void;
}

export class DashboardPanel {
  private static current: DashboardPanel | undefined;
  private readonly panel: vscode.WebviewPanel;
  private result: ScanResult | null;
  private baseline: BaselineFile;
  private isStale: boolean;

  private constructor(
    panel: vscode.WebviewPanel,
    result: ScanResult | null,
    baseline: BaselineFile,
    isStale: boolean,
    private readonly actions: DashboardActions
  ) {
    this.panel = panel;
    this.result = result;
    this.baseline = baseline;
    this.isStale = isStale;
    this.render();
    this.panel.webview.onDidReceiveMessage((msg) => {
      if (msg.type === "jump" && msg.finding) {
        this.actions.onJump(msg.finding as Finding);
      } else if (msg.type === "fix" && msg.finding) {
        this.actions.onApplyFix(msg.finding as Finding);
      } else if (msg.type === "suppress" && msg.finding) {
        this.actions.onSuppress(msg.finding as Finding);
      } else if (msg.type === "restore" && typeof msg.key === "string") {
        this.actions.onRestoreBaseline(msg.key);
      } else if (msg.type === "export" && msg.format) {
        this.actions.onExport(msg.format);
      } else if (msg.type === "rescan") {
        this.actions.onRescan();
      } else if (msg.type === "semantic") {
        this.actions.onOpenSemantic();
      } else if (msg.type === "ast") {
        this.actions.onOpenAst();
      }
    });
    this.panel.onDidDispose(() => {
      DashboardPanel.current = undefined;
    });
  }

  static show(
    result: ScanResult | null,
    baseline: BaselineFile,
    isStale: boolean,
    actions: DashboardActions
  ): DashboardPanel {
    if (DashboardPanel.current) {
      DashboardPanel.current.result = result;
      DashboardPanel.current.baseline = baseline;
      DashboardPanel.current.isStale = isStale;
      DashboardPanel.current.render();
      DashboardPanel.current.panel.reveal(vscode.ViewColumn.One);
      return DashboardPanel.current;
    }
    const panel = vscode.window.createWebviewPanel(
      "codescopeDashboard",
      "CodeScope: Results Dashboard",
      vscode.ViewColumn.One,
      { enableScripts: true, retainContextWhenHidden: true }
    );
    DashboardPanel.current = new DashboardPanel(panel, result, baseline, isStale, actions);
    return DashboardPanel.current;
  }

  static updateIfOpen(result: ScanResult | null, baseline: BaselineFile, isStale: boolean): void {
    if (DashboardPanel.current) {
      DashboardPanel.current.result = result;
      DashboardPanel.current.baseline = baseline;
      DashboardPanel.current.isStale = isStale;
      DashboardPanel.current.render();
    }
  }

  private render(): void {
    const nonce = makeNonce();
    if (!this.result) {
      const body = `
        <h1>CodeScope Results Dashboard</h1>
        <div class="card">
          <p>No scan results yet. Run <strong>CodeScope: Scan Workspace</strong> to analyze your project.</p>
          <button id="rescanBtn">Scan Workspace</button>
        </div>
      `;
      const script = `const vscode = acquireVsCodeApi(); document.getElementById('rescanBtn')?.addEventListener('click', () => vscode.postMessage({ type: 'rescan' }));`;
      this.panel.webview.html = wrapHtml("CodeScope Results", nonce, body, script);
      return;
    }

    const r = this.result;
    const sev = r.summary.by_severity;
    const enriched = r.findings.map((f, i) => ({
      ...f,
      _idx: i,
      _label: formatRuleLabel(f.rule_id, f.tool),
      _suppressedReason: findBaselineEntry(this.baseline, f)?.reason ?? null,
    }));

    const dataJson = JSON.stringify({
      findings: enriched,
      baseline: this.baseline.entries,
      byCategory: r.summary.by_category,
      byTool: r.summary.by_tool,
      byRule: r.summary.by_rule,
    }).replace(/</g, "\\u003c");

    const warningsHtml = r.warnings.length
      ? `<div class="banner" role="alert"><strong>Warnings:</strong><ul>${r.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("")}</ul></div>`
      : "";
    const skippedHtml = r.skipped_checks.length
      ? `<div class="banner" role="status"><strong>${r.mode === "quick" ? "Quick mode — not a complete security audit." : "Incomplete scan — some checks were skipped."}</strong> Skipped: ${escapeHtml(r.skipped_checks.map((s) => s.label).join(", "))}.</div>`
      : "";
    const staleHtml = this.isStale
      ? `<div class="banner" role="status"><strong>Files changed since this scan.</strong> Results may be outdated. <button class="secondary" id="staleRescan">Re-scan</button></div>`
      : "";

    const body = `
      <div class="row" style="justify-content:space-between;align-items:flex-start;">
        <div>
          <h1>CodeScope Results Dashboard</h1>
          <p class="muted">${escapeHtml(r.workspace)} · Mode: <strong>${escapeHtml(r.mode)}</strong> · ${r.files_scanned} source files scanned (${r.files_total} total) · ${r.duration_seconds.toFixed(2)}s · Scan #${r.scan_id}</p>
        </div>
        <div class="row">
          <button id="rescanBtn">Re-scan</button>
          <button class="secondary" id="semBtn">Semantic Graph</button>
          <button class="secondary" id="astBtn">AST Explorer</button>
        </div>
      </div>
      ${staleHtml}
      ${skippedHtml}
      ${warningsHtml}
      <div class="row" style="margin:12px 0;" role="region" aria-label="Severity summary">
        <div class="card" style="flex:1;min-width:110px;"><div class="muted">Critical</div><div style="font-size:1.6em;font-weight:700;color:#f87171;">${sev.Critical ?? 0}</div></div>
        <div class="card" style="flex:1;min-width:110px;"><div class="muted">High</div><div style="font-size:1.6em;font-weight:700;color:#fb7185;">${sev.High ?? 0}</div></div>
        <div class="card" style="flex:1;min-width:110px;"><div class="muted">Medium</div><div style="font-size:1.6em;font-weight:700;color:#fbbf24;">${sev.Medium ?? 0}</div></div>
        <div class="card" style="flex:1;min-width:110px;"><div class="muted">Low</div><div style="font-size:1.6em;font-weight:700;color:#60a5fa;">${sev.Low ?? 0}</div></div>
        <div class="card" style="flex:1;min-width:110px;"><div class="muted">Total</div><div style="font-size:1.6em;font-weight:700;">${r.summary.total}</div></div>
      </div>

      <div class="row" style="justify-content:space-between;margin:8px 0;">
        <div class="row">
          <input id="searchBox" type="search" style="min-width:220px;" placeholder="Search file, rule, message…" aria-label="Search findings" />
          <select id="sevFilter" aria-label="Filter by severity">
            <option value="">All severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>
          <select id="toolFilter" aria-label="Filter by tool"><option value="">All tools</option></select>
          <label class="row" style="gap:4px;"><input type="checkbox" id="showAccepted" /> Show accepted (${this.baseline.entries.length})</label>
        </div>
        <div class="row">
          <button class="secondary" data-export="pdf">Export PDF</button>
          <button class="secondary" data-export="json">Export JSON</button>
          <button class="secondary" data-export="csv">Export CSV</button>
          <button class="secondary" data-export="markdown">Export MD</button>
        </div>
      </div>

      <div id="breakdowns" class="row" style="align-items:stretch;margin-bottom:12px;"></div>
      <div id="findingsList" role="region" aria-label="Findings grouped by file"></div>
      <div id="baselineSection"></div>
    `;

    const script = `
      const vscode = acquireVsCodeApi();
      const DATA = ${dataJson};
      const esc = (s) => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');

      document.getElementById('rescanBtn')?.addEventListener('click', () => vscode.postMessage({ type: 'rescan' }));
      document.getElementById('staleRescan')?.addEventListener('click', () => vscode.postMessage({ type: 'rescan' }));
      document.getElementById('semBtn')?.addEventListener('click', () => vscode.postMessage({ type: 'semantic' }));
      document.getElementById('astBtn')?.addEventListener('click', () => vscode.postMessage({ type: 'ast' }));
      document.querySelectorAll('[data-export]').forEach(b => b.addEventListener('click', () => vscode.postMessage({ type: 'export', format: b.dataset.export })));

      const toolFilter = document.getElementById('toolFilter');
      Object.keys(DATA.byTool).sort().forEach(t => {
        const opt = document.createElement('option');
        opt.value = t; opt.textContent = t + ' (' + DATA.byTool[t] + ')';
        toolFilter.appendChild(opt);
      });

      function renderBreakdown(title, obj) {
        const rows = Object.entries(obj).sort((a,b) => b[1]-a[1]).slice(0, 8)
          .map(([k,v]) => '<div class="row" style="justify-content:space-between;"><span>' + esc(k || 'other') + '</span><strong>' + v + '</strong></div>').join('');
        return '<div class="card" style="flex:1;min-width:180px;"><strong>' + esc(title) + '</strong><div style="margin-top:6px;">' + (rows || '<span class="muted">None</span>') + '</div></div>';
      }
      document.getElementById('breakdowns').innerHTML =
        renderBreakdown('By Category', DATA.byCategory) +
        renderBreakdown('By Tool', DATA.byTool) +
        renderBreakdown('Top Rules', DATA.byRule);

      function renderFindings() {
        const q = document.getElementById('searchBox').value.trim().toLowerCase();
        const sev = document.getElementById('sevFilter').value;
        const tool = document.getElementById('toolFilter').value;
        const showAcc = document.getElementById('showAccepted').checked;

        const filtered = DATA.findings.filter(f => {
          if (f._suppressedReason && !showAcc) return false;
          if (sev && f.severity !== sev) return false;
          if (tool && f.tool !== tool) return false;
          if (q && !(f.file + ' ' + f.rule_id + ' ' + f._label + ' ' + f.message + ' ' + f.tool).toLowerCase().includes(q)) return false;
          return true;
        });

        const grouped = new Map();
        filtered.forEach(f => {
          if (!grouped.has(f.file)) grouped.set(f.file, []);
          grouped.get(f.file).push(f);
        });

        const container = document.getElementById('findingsList');
        if (filtered.length === 0) {
          container.innerHTML = '<div class="card muted">No findings match the current filter.</div>';
          return;
        }
        container.innerHTML = [...grouped.entries()].sort((a,b) => a[0].localeCompare(b[0])).map(([file, items]) => {
          const rows = items.map(f => {
            const fixBtn = f.safe_fix
              ? '<button class="secondary" data-fix="' + f._idx + '">Preview Safe Fix</button>'
              : '';
            const supBtn = f._suppressedReason
              ? '<span class="badge">Accepted: ' + esc(f._suppressedReason) + '</span>'
              : '<button class="secondary" data-suppress="' + f._idx + '">Accept…</button>';
            return '<tr>' +
              '<td><span class="badge sev-' + esc(f.severity) + '">' + esc(f.severity) + '</span></td>' +
              '<td><button class="secondary" data-jump="' + f._idx + '">L' + (f.line || 1) + '</button></td>' +
              '<td><strong>' + esc(f._label) + '</strong><br/><span class="muted">' + esc(f.tool) + ' · ' + esc(f.category) + '</span></td>' +
              '<td>' + esc(f.message) + (f.fix ? '<br/><span class="muted">Fix: ' + esc(f.fix) + '</span>' : '') + '</td>' +
              '<td><div class="row">' + fixBtn + supBtn + '</div></td>' +
            '</tr>';
          }).join('');
          return '<div class="card" style="margin-bottom:10px;"><strong>' + esc(file) + '</strong> <span class="muted">(' + items.length + ')</span><table><tbody>' + rows + '</tbody></table></div>';
        }).join('');

        container.querySelectorAll('[data-jump]').forEach(b => b.addEventListener('click', () => {
          vscode.postMessage({ type: 'jump', finding: DATA.findings[Number(b.dataset.jump)] });
        }));
        container.querySelectorAll('[data-fix]').forEach(b => b.addEventListener('click', () => {
          vscode.postMessage({ type: 'fix', finding: DATA.findings[Number(b.dataset.fix)] });
        }));
        container.querySelectorAll('[data-suppress]').forEach(b => b.addEventListener('click', () => {
          vscode.postMessage({ type: 'suppress', finding: DATA.findings[Number(b.dataset.suppress)] });
        }));
      }

      const bSec = document.getElementById('baselineSection');
      if (DATA.baseline.length > 0) {
        bSec.innerHTML = '<h2>Accepted / Suppressed Baseline (.codescope/baseline.json)</h2><div class="card"><table><thead><tr><th>File</th><th>Rule</th><th>Reason</th><th>Action</th></tr></thead><tbody>' +
          DATA.baseline.map(e => '<tr><td>' + esc(e.file) + '</td><td>' + esc(e.rule_id) + '</td><td>' + esc(e.reason) + '</td><td><button class="secondary" data-restore="' + esc(e.key) + '">Restore</button></td></tr>').join('') +
          '</tbody></table></div>';
        bSec.querySelectorAll('[data-restore]').forEach(b => b.addEventListener('click', () => {
          vscode.postMessage({ type: 'restore', key: b.dataset.restore });
        }));
      }

      ['searchBox','sevFilter','toolFilter','showAccepted'].forEach(id => {
        document.getElementById(id).addEventListener('input', renderFindings);
        document.getElementById(id).addEventListener('change', renderFindings);
      });
      renderFindings();
    `;
    this.panel.webview.html = wrapHtml("CodeScope Results Dashboard", nonce, body, script);
  }
}
