import * as vscode from "vscode";
import { platformInstallKey } from "../paths";
import { DoctorReport } from "../types";
import { escapeHtml, makeNonce, wrapHtml } from "./htmlUtil";

export interface DoctorPanelActions {
  onRecheck(): void;
  onRunQuickScan(): void;
}

export class DoctorPanel {
  private static current: DoctorPanel | undefined;
  private readonly panel: vscode.WebviewPanel;
  private report: DoctorReport | null;
  private missingEngineMessage: string | null;

  private constructor(
    panel: vscode.WebviewPanel,
    report: DoctorReport | null,
    missingEngineMessage: string | null,
    private readonly actions: DoctorPanelActions
  ) {
    this.panel = panel;
    this.report = report;
    this.missingEngineMessage = missingEngineMessage;
    this.render();
    this.panel.webview.onDidReceiveMessage(async (msg) => {
      if (msg.type === "copy" && typeof msg.text === "string") {
        await vscode.env.clipboard.writeText(msg.text);
        vscode.window.showInformationMessage("Copied install command to clipboard.");
      } else if (msg.type === "recheck") {
        this.actions.onRecheck();
      } else if (msg.type === "quickScan") {
        this.actions.onRunQuickScan();
      }
    });
    this.panel.onDidDispose(() => {
      DoctorPanel.current = undefined;
    });
  }

  static show(
    report: DoctorReport | null,
    missingEngineMessage: string | null,
    actions: DoctorPanelActions
  ): DoctorPanel {
    if (DoctorPanel.current) {
      DoctorPanel.current.report = report;
      DoctorPanel.current.missingEngineMessage = missingEngineMessage;
      DoctorPanel.current.render();
      DoctorPanel.current.panel.reveal(vscode.ViewColumn.One);
      return DoctorPanel.current;
    }
    const panel = vscode.window.createWebviewPanel(
      "codescopeDoctor",
      "CodeScope: Prerequisites",
      vscode.ViewColumn.One,
      { enableScripts: true, retainContextWhenHidden: true }
    );
    DoctorPanel.current = new DoctorPanel(panel, report, missingEngineMessage, actions);
    return DoctorPanel.current;
  }

  private render(): void {
    const nonce = makeNonce();
    const osKey = platformInstallKey();
    if (!this.report) {
      const setupCmd =
        osKey === "windows"
          ? "python -m venv .venv && .venv\\Scripts\\pip install -r requirements.txt"
          : "python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt";
      const body = `
        <h1>CodeScope Prerequisites</h1>
        <div class="banner error" role="alert">
          <strong>Python 3.12+ or CodeScope engine not found.</strong><br/>
          ${escapeHtml(this.missingEngineMessage || "Configure codescope.pythonPath and codescope.enginePath in Settings.")}
        </div>
        <div class="card">
          <h2>Setup (${escapeHtml(osKey)})</h2>
          <pre>${escapeHtml(setupCmd)}</pre>
          <div class="row">
            <button data-copy="${escapeHtml(setupCmd)}">Copy command</button>
            <button class="secondary" id="recheck">Re-check prerequisites</button>
          </div>
        </div>
      `;
      const script = `
        const vscode = acquireVsCodeApi();
        document.querySelectorAll('[data-copy]').forEach(b => b.addEventListener('click', () => vscode.postMessage({ type: 'copy', text: b.dataset.copy })));
        document.getElementById('recheck')?.addEventListener('click', () => vscode.postMessage({ type: 'recheck' }));
      `;
      this.panel.webview.html = wrapHtml("CodeScope Prerequisites", nonce, body, script);
      return;
    }

    const r = this.report;
    const summaryBanner = r.summary.standard_ready
      ? `<div class="banner ok">All prerequisites ready for Quick, Standard, and Deep scans.</div>`
      : `<div class="banner" role="status">
           <strong>Standard/Deep mode is missing or cannot run:</strong>
           ${escapeHtml([...r.summary.missing_tools, ...r.summary.broken_tools].join(", ") || "Python check failed")}.
           ${r.summary.quick_ready ? "You can still run a <strong>Quick scan</strong> (own rules + available Ruff/Biome)." : ""}
         </div>`;

    const toolRows = r.tools
      .map((t) => {
        const statusBadge = t.runnable
          ? `<span class="badge sev-ok">Ready</span>`
          : t.present
            ? `<span class="badge sev-High">Broken</span>`
            : `<span class="badge sev-Medium">Missing</span>`;
        const cmd = t.install[osKey];
        return `<tr>
          <td><strong>${escapeHtml(t.name)}</strong><br/><span class="muted">${t.required_for_quick ? "Quick + Standard" : "Standard / Deep"}</span></td>
          <td>${statusBadge}</td>
          <td>${escapeHtml(t.version || t.error || "Not installed")}</td>
          <td>
            <code data-cmd-os="${escapeHtml(osKey)}">${escapeHtml(cmd)}</code><br/>
            <button class="secondary" style="margin-top:4px" data-copy="${escapeHtml(cmd)}">Copy (${escapeHtml(osKey)})</button>
          </td>
        </tr>`;
      })
      .join("");

    const body = `
      <div class="row" style="justify-content: space-between;">
        <div>
          <h1>CodeScope Prerequisites (Doctor)</h1>
          <p class="muted">Platform: ${escapeHtml(r.platform.system)} ${escapeHtml(r.platform.machine)} · Engine v${escapeHtml(r.engine.version)} · Tree-sitter: ${r.engine.tree_sitter_available ? "ready" : "missing"} · PDF export: ${r.engine.pdf_export_available ? "ready" : "missing"}</p>
        </div>
        <div class="row">
          <button id="recheck">Re-check</button>
          ${!r.summary.standard_ready && r.summary.quick_ready ? `<button class="secondary" id="quickScan">Run Quick Scan Instead</button>` : ""}
        </div>
      </div>
      ${summaryBanner}
      <div class="card" style="margin-bottom:12px;">
        <strong>Python:</strong> ${escapeHtml(r.python.version)}
        ${r.python.ok ? `<span class="badge sev-ok">OK (≥ ${escapeHtml(r.python.minimum)})</span>` : `<span class="badge sev-Critical">Requires ≥ ${escapeHtml(r.python.minimum)}</span>`}
        <br/><span class="muted">${escapeHtml(r.python.executable)}</span>
      </div>
      <div class="card">
        <h2>External Analysis Tools</h2>
        <p class="muted">Semgrep rules download to your machine at runtime — they are never bundled in the extension.</p>
        <table aria-label="External analysis tools">
          <thead><tr><th>Tool</th><th>Status</th><th>Version / Error</th><th>Install Command (${escapeHtml(osKey)})</th></tr></thead>
          <tbody>${toolRows}</tbody>
        </table>
      </div>
    `;
    const script = `
      const vscode = acquireVsCodeApi();
      document.querySelectorAll('[data-copy]').forEach(btn => {
        btn.addEventListener('click', () => vscode.postMessage({ type: 'copy', text: btn.dataset.copy }));
      });
      document.getElementById('recheck')?.addEventListener('click', () => vscode.postMessage({ type: 'recheck' }));
      document.getElementById('quickScan')?.addEventListener('click', () => vscode.postMessage({ type: 'quickScan' }));
    `;
    this.panel.webview.html = wrapHtml("CodeScope Prerequisites", nonce, body, script);
  }
}
