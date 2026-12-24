import * as vscode from "vscode";
import { AstResult } from "../types";
import { escapeHtml, makeNonce, wrapHtml } from "./htmlUtil";

export class AstPanel {
  private static current: AstPanel | undefined;
  private readonly panel: vscode.WebviewPanel;

  private constructor(
    panel: vscode.WebviewPanel,
    private data: AstResult,
    private readonly onHighlight: (
      relFile: string,
      line: number,
      col: number,
      endLine: number,
      endCol: number
    ) => void
  ) {
    this.panel = panel;
    this.render();
    this.panel.webview.onDidReceiveMessage((msg) => {
      if (msg.type === "highlight") {
        this.onHighlight(
          this.data.file,
          Number(msg.line || 1),
          Number(msg.col || 0),
          Number(msg.endLine || msg.line || 1),
          Number(msg.endCol || 0)
        );
      }
    });
    this.panel.onDidDispose(() => {
      AstPanel.current = undefined;
    });
  }

  static show(
    data: AstResult,
    onHighlight: (
      relFile: string,
      line: number,
      col: number,
      endLine: number,
      endCol: number
    ) => void
  ): AstPanel {
    if (AstPanel.current) {
      AstPanel.current.data = data;
      AstPanel.current.render();
      AstPanel.current.panel.reveal(vscode.ViewColumn.Two, true);
      return AstPanel.current;
    }
    const panel = vscode.window.createWebviewPanel(
      "codescopeAst",
      "CodeScope: AST Explorer",
      vscode.ViewColumn.Two,
      { enableScripts: true, retainContextWhenHidden: true }
    );
    AstPanel.current = new AstPanel(panel, data, onHighlight);
    return AstPanel.current;
  }

  private render(): void {
    const nonce = makeNonce();
    const d = this.data;
    const payload = JSON.stringify(d.tree).replace(/</g, "\\u003c");
    const errBanner = d.has_error
      ? `<div class="banner error" role="alert"><strong>Syntax Error:</strong> ${escapeHtml(d.error || "Failed to parse")}</div>`
      : "";
    const truncBanner = d.truncated
      ? `<div class="banner">Large syntax tree truncated for performance (total nodes: ${d.node_count}).</div>`
      : "";

    const body = `
      <h1>AST Explorer</h1>
      <p class="muted">${escapeHtml(d.file)} · ${escapeHtml(d.language)} · ${d.node_count} nodes · max depth ${d.max_depth}. Click any node to highlight its source range. Secret-shaped literals are redacted.</p>
      ${errBanner}
      ${truncBanner}
      <div class="row" style="margin-bottom:8px;">
        <input id="search" type="search" style="min-width:220px;" placeholder="Search node type or name…" aria-label="Search AST nodes" />
      </div>
      <div class="card" id="treeRoot" role="tree" aria-label="Abstract Syntax Tree"></div>
    `;
    const script = `
      const vscode = acquireVsCodeApi();
      const TREE = ${payload};
      const esc = (s) => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');

      function matches(node, q) {
        if (!q) return true;
        const label = ((node.type || '') + ' ' + (node.name || '') + ' ' + (node.value ?? '') + ' ' + (node.text ?? '')).toLowerCase();
        if (label.includes(q)) return true;
        return (node.children || []).some(c => matches(c, q));
      }

      function renderNode(node, depth, q) {
        if (!node || !matches(node, q)) return '';
        const extra = node.name ? ' <code>' + esc(node.name) + '</code>' : (node.value !== undefined ? ' <code>' + esc(JSON.stringify(node.value)) + '</code>' : (node.text ? ' <code>' + esc(node.text) + '</code>' : ''));
        const loc = node.line ? 'L' + node.line + (node.col !== null && node.col !== undefined ? ':' + node.col : '') : '';
        const attrs = 'data-line="' + (node.line || 1) + '" data-col="' + (node.col || 0) + '" data-end-line="' + (node.end_line || node.line || 1) + '" data-end-col="' + (node.end_col || 0) + '"';
        const header = '<span class="ast-node" ' + attrs + ' style="cursor:pointer;"><strong>' + esc(node.type) + '</strong>' + extra + ' <span class="muted">' + loc + '</span></span>';
        if (!node.children || !node.children.length) {
          return '<div role="treeitem" style="margin-left:' + (depth > 0 ? 14 : 0) + 'px;padding:1px 0;">' + header + '</div>';
        }
        const open = depth < 2 || q.length > 0 ? ' open' : '';
        return '<details' + open + ' style="margin-left:' + (depth > 0 ? 14 : 0) + 'px;"><summary role="treeitem">' + header + '</summary>' +
          node.children.map(c => renderNode(c, depth + 1, q)).join('') + '</details>';
      }

      function draw() {
        const q = document.getElementById('search').value.trim().toLowerCase();
        const root = document.getElementById('treeRoot');
        if (!TREE) {
          root.innerHTML = '<span class="muted">No syntax tree available for this file.</span>';
          return;
        }
        root.innerHTML = renderNode(TREE, 0, q) || '<span class="muted">No matching nodes.</span>';
        root.querySelectorAll('.ast-node').forEach(el => {
          el.addEventListener('click', (e) => {
            e.stopPropagation();
            vscode.postMessage({
              type: 'highlight',
              line: Number(el.dataset.line),
              col: Number(el.dataset.col),
              endLine: Number(el.dataset.endLine),
              endCol: Number(el.dataset.endCol),
            });
          });
        });
      }
      document.getElementById('search').addEventListener('input', draw);
      draw();
    `;
    this.panel.webview.html = wrapHtml("CodeScope AST Explorer", nonce, body, script);
  }
}
