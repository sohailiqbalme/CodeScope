import * as vscode from "vscode";
import { ProgressEvent, ScanMode } from "../types";
import { escapeHtml, makeNonce, wrapHtml } from "./htmlUtil";

const PIPELINE_STAGES: Array<{ key: string; label: string }> = [
  { key: "discovery", label: "Discovery" },
  { key: "ast", label: "Parsing / AST" },
  { key: "semantic", label: "Symbol Table & Own Rules" },
  { key: "security", label: "Security & Dependency Tools" },
  { key: "quality", label: "Quality Tools" },
  { key: "normalization", label: "Normalising & Saving" },
];

interface StageState {
  status: "waiting" | "running" | "completed" | "failed";
  detail: string;
  fraction: number | null;
}

export class ProgressPanel {
  private static current: ProgressPanel | undefined;
  private readonly panel: vscode.WebviewPanel;
  private readonly stages = new Map<string, StageState>();
  private readonly tools = new Map<string, string>();
  private elapsedSeconds = 0;
  private findingsSoFar = 0;
  private filesDone = 0;
  private filesTotal: number | null = null;
  private finishedMessage: string | null = null;

  private constructor(
    panel: vscode.WebviewPanel,
    private mode: ScanMode,
    private workspaceLabel: string,
    private readonly onCancel: () => void
  ) {
    this.panel = panel;
    this.reset(mode, workspaceLabel);
    this.panel.webview.onDidReceiveMessage((msg) => {
      if (msg.type === "cancel") {
        this.onCancel();
      }
    });
    this.panel.onDidDispose(() => {
      ProgressPanel.current = undefined;
    });
  }

  static show(mode: ScanMode, workspaceLabel: string, onCancel: () => void): ProgressPanel {
    if (ProgressPanel.current) {
      ProgressPanel.current.reset(mode, workspaceLabel);
      ProgressPanel.current.panel.reveal(vscode.ViewColumn.Two, true);
      return ProgressPanel.current;
    }
    const panel = vscode.window.createWebviewPanel(
      "codescopeProgress",
      "CodeScope: Scan Progress",
      vscode.ViewColumn.Two,
      { enableScripts: true, retainContextWhenHidden: true }
    );
    ProgressPanel.current = new ProgressPanel(panel, mode, workspaceLabel, onCancel);
    return ProgressPanel.current;
  }

  static getCurrent(): ProgressPanel | undefined {
    return ProgressPanel.current;
  }

  reveal(): void {
    this.panel.reveal(vscode.ViewColumn.Two, true);
  }

  reset(mode: ScanMode, workspaceLabel: string): void {
    this.mode = mode;
    this.workspaceLabel = workspaceLabel;
    this.elapsedSeconds = 0;
    this.findingsSoFar = 0;
    this.filesDone = 0;
    this.filesTotal = null;
    this.finishedMessage = null;
    this.tools.clear();
    for (const s of PIPELINE_STAGES) {
      this.stages.set(s.key, { status: "waiting", detail: "", fraction: null });
    }
    this.render();
  }

  applyEvent(ev: ProgressEvent): void {
    this.elapsedSeconds = ev.elapsed_seconds ?? this.elapsedSeconds;
    if (typeof ev.findings_so_far === "number") {
      this.findingsSoFar = ev.findings_so_far;
    }
    if (typeof ev.files_done === "number" && ev.files_done > this.filesDone) {
      this.filesDone = ev.files_done;
    }
    if (typeof ev.files_total === "number" && ev.files_total > 0) {
      this.filesTotal = ev.files_total;
    }
    if (ev.event === "stage") {
      const idx = PIPELINE_STAGES.findIndex((s) => s.key === ev.stage);
      if (idx >= 0) {
        for (let i = 0; i < idx; i++) {
          const prev = this.stages.get(PIPELINE_STAGES[i].key);
          if (prev && prev.status === "waiting") {
            prev.status = "completed";
          }
        }
        const cur = this.stages.get(ev.stage)!;
        cur.status = ev.status === "completed" ? "completed" : "running";
        cur.detail = ev.scanner_stage || "";
        cur.fraction = typeof ev.fraction === "number" ? ev.fraction : null;
      }
      if (ev.stage === "done") {
        for (const s of this.stages.values()) {
          s.status = "completed";
          s.fraction = 1;
        }
      }
    } else if (ev.event === "tool" && ev.tool) {
      this.tools.set(ev.tool, ev.status || "running");
      const st = this.stages.get(ev.stage);
      if (st) {
        st.status = ev.fraction === 1 ? "completed" : "running";
        st.fraction = typeof ev.fraction === "number" ? ev.fraction : null;
        if (typeof ev.stage_done === "number" && typeof ev.stage_total === "number") {
          st.detail = `${ev.stage_done}/${ev.stage_total} tools resolved`;
        }
      }
    }
    this.render();
  }

  finish(message: string, failed = false): void {
    this.finishedMessage = message;
    if (!failed) {
      for (const s of this.stages.values()) {
        if (s.status !== "waiting") {
          s.status = "completed";
          s.fraction = 1;
        }
      }
    }
    this.render();
  }

  private render(): void {
    const nonce = makeNonce();
    const stageHtml = PIPELINE_STAGES.map((s) => {
      const st = this.stages.get(s.key)!;
      const badgeCls =
        st.status === "completed"
          ? "sev-ok"
          : st.status === "running"
            ? "sev-Low"
            : st.status === "failed"
              ? "sev-Critical"
              : "";
      const pctText =
        st.fraction !== null
          ? `${Math.round(st.fraction * 100)}%`
          : st.status === "running"
            ? "in progress"
            : "";
      const bar =
        st.fraction !== null
          ? `<div style="height:6px;background:var(--cs-border);border-radius:3px;margin-top:4px;"><div style="height:6px;width:${Math.round(st.fraction * 100)}%;background:var(--cs-accent);border-radius:3px;"></div></div>`
          : "";
      return `<div class="card" style="margin-bottom:8px;">
        <div class="row" style="justify-content:space-between;">
          <strong>${escapeHtml(s.label)}</strong>
          <span><span class="badge ${badgeCls}">${escapeHtml(st.status)}</span> ${escapeHtml(pctText)}</span>
        </div>
        ${st.detail ? `<div class="muted" style="margin-top:2px;">${escapeHtml(st.detail)}</div>` : ""}
        ${bar}
      </div>`;
    }).join("");

    const toolChips = [...this.tools.entries()]
      .map(
        ([name, status]) =>
          `<span class="badge ${status === "done" || status === "finished" || status === "cached" ? "sev-ok" : status === "error" || status === "timeout" ? "sev-High" : "sev-Low"}">${escapeHtml(name)}: ${escapeHtml(status)}</span>`
      )
      .join(" ");

    const body = `
      <div class="row" style="justify-content:space-between;margin-bottom:10px;">
        <div>
          <h1>Live Scan Progress</h1>
          <p class="muted">${escapeHtml(this.workspaceLabel)} · ${escapeHtml(this.mode)} mode · Elapsed: ${this.elapsedSeconds.toFixed(1)}s · Files: ${this.filesDone}${this.filesTotal ? `/${this.filesTotal}` : ""} · Findings so far: ${this.findingsSoFar}</p>
        </div>
        ${this.finishedMessage ? "" : `<button class="secondary" id="cancelBtn">Cancel Scan</button>`}
      </div>
      ${this.finishedMessage ? `<div class="banner ok" role="status">${escapeHtml(this.finishedMessage)}</div>` : `<p class="muted">Real engine events only — percentages appear only when the engine reports exact counts.</p>`}
      ${stageHtml}
      ${toolChips ? `<h2>External Tools</h2><div class="row">${toolChips}</div>` : ""}
    `;
    const script = `
      const vscode = acquireVsCodeApi();
      document.getElementById('cancelBtn')?.addEventListener('click', () => vscode.postMessage({ type: 'cancel' }));
    `;
    this.panel.webview.html = wrapHtml("CodeScope Scan Progress", nonce, body, script);
  }
}
