import * as vscode from "vscode";
import { SemanticResult } from "../types";
import { makeNonce, wrapHtml } from "./htmlUtil";

const MAX_RENDER_NODES = 120;

export class SemanticPanel {
  private static current: SemanticPanel | undefined;
  private readonly panel: vscode.WebviewPanel;

  private constructor(
    panel: vscode.WebviewPanel,
    private data: SemanticResult,
    private readonly onOpenFile: (relFile: string, line: number) => void
  ) {
    this.panel = panel;
    this.render();
    this.panel.webview.onDidReceiveMessage((msg) => {
      if (msg.type === "openFile" && typeof msg.file === "string") {
        this.onOpenFile(msg.file, Number(msg.line || 1));
      }
    });
    this.panel.onDidDispose(() => {
      SemanticPanel.current = undefined;
    });
  }

  static show(
    data: SemanticResult,
    onOpenFile: (relFile: string, line: number) => void
  ): SemanticPanel {
    if (SemanticPanel.current) {
      SemanticPanel.current.data = data;
      SemanticPanel.current.render();
      SemanticPanel.current.panel.reveal(vscode.ViewColumn.One);
      return SemanticPanel.current;
    }
    const panel = vscode.window.createWebviewPanel(
      "codescopeSemantic",
      "CodeScope: Semantic Network",
      vscode.ViewColumn.One,
      { enableScripts: true, retainContextWhenHidden: true }
    );
    SemanticPanel.current = new SemanticPanel(panel, data, onOpenFile);
    return SemanticPanel.current;
  }

  private render(): void {
    const nonce = makeNonce();
    const d = this.data;
    const moduleNodes = d.nodes.filter((n) => n.kind === "module");
    const displayLimit = Math.min(moduleNodes.length, MAX_RENDER_NODES);
    const displayedIds = new Set(moduleNodes.slice(0, displayLimit).map((n) => n.id));
    const displayModules = moduleNodes.slice(0, displayLimit);
    const modEdges = d.edges.filter(
      (e) => e.kind === "imports" && e.to && displayedIds.has(e.from) && displayedIds.has(e.to)
    );

    const payload = JSON.stringify({
      modules: displayModules,
      edges: modEdges,
      nodes: d.nodes.filter((n) => n.kind === "function" || n.kind === "class").slice(0, 300),
      flags: d.flags,
    }).replace(/</g, "\\u003c");

    const truncNotice =
      d.truncated || moduleNodes.length > MAX_RENDER_NODES
        ? `<div class="banner">Large workspace: showing ${displayLimit} of ${moduleNodes.length} modules in the graph (engine limits: ${d.limits.max_nodes} nodes / ${d.limits.max_edges} edges). Use search below to inspect files.</div>`
        : "";

    const body = `
      <h1>Semantic Network & Symbol Map</h1>
      <p class="muted">${d.counts.modules} modules · ${d.counts.functions} functions · ${d.counts.imports} imports · ${d.counts.edges} edges. Click any node to open the file.</p>
      ${truncNotice}
      <div class="row" style="margin-bottom:10px;">
        <input id="filter" type="search" placeholder="Filter modules/symbols…" aria-label="Filter symbols" />
        <span class="badge sev-High">Undefined: ${(d.flags.undefined_symbols || []).length}</span>
        <span class="badge sev-High">Circular imports: ${(d.flags.circular_imports || []).length}</span>
        <span class="badge sev-Medium">Wrong args: ${(d.flags.wrong_arg_counts || []).length}</span>
        <span class="badge sev-Medium">Duplicates: ${(d.flags.duplicates || []).length}</span>
        <span class="badge sev-Low">Unused fns: ${(d.flags.unused_functions || []).length}</span>
      </div>
      <div class="card" style="overflow:auto;">
        <svg id="graph" width="900" height="440" style="display:block;margin:0 auto;max-width:100%;" role="img" aria-label="Module dependency graph"></svg>
      </div>
      <h2>Functions & Classes</h2>
      <div class="card" id="symbolList"></div>
    `;

    const script = `
      const vscode = acquireVsCodeApi();
      const DATA = ${payload};
      const esc = (s) => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');

      const svg = document.getElementById('graph');
      const W = 900, H = 440, cx = W / 2, cy = H / 2, r = Math.min(W, H) * 0.36;
      const pos = new Map();
      const mods = DATA.modules;
      mods.forEach((m, i) => {
        const ang = (2 * Math.PI * i) / Math.max(1, mods.length) - Math.PI / 2;
        pos.set(m.id, { x: cx + r * Math.cos(ang), y: cy + r * Math.sin(ang), m });
      });

      const ns = 'http://www.w3.org/2000/svg';
      const el = (tag, attrs) => {
        const e = document.createElementNS(ns, tag);
        Object.entries(attrs).forEach(([k,v]) => e.setAttribute(k, String(v)));
        return e;
      };

      DATA.edges.forEach(edge => {
        const a = pos.get(edge.from), b = pos.get(edge.to);
        if (!a || !b) return;
        svg.appendChild(el('line', {
          x1: a.x, y1: a.y, x2: b.x, y2: b.y,
          stroke: 'var(--cs-accent)', 'stroke-opacity': '0.55', 'stroke-width': '1.6'
        }));
      });

      pos.forEach(({ x, y, m }) => {
        const g = el('g', { style: 'cursor:pointer' });
        g.appendChild(el('circle', { cx: x, cy: y, r: 9, fill: 'var(--cs-accent)' }));
        const label = m.name.split('/').pop() || m.name;
        const t = el('text', {
          x: x, y: y - 13, 'text-anchor': 'middle',
          fill: 'var(--cs-fg)', 'font-size': '11'
        });
        t.textContent = label.length > 22 ? label.slice(0, 20) + '…' : label;
        g.appendChild(t);
        const title = el('title', {});
        title.textContent = m.file;
        g.appendChild(title);
        g.addEventListener('click', () => vscode.postMessage({ type: 'openFile', file: m.file, line: 1 }));
        svg.appendChild(g);
      });

      function renderSymbols() {
        const q = document.getElementById('filter').value.trim().toLowerCase();
        const list = DATA.nodes.filter(n => !q || (n.name + ' ' + n.file + ' ' + n.kind).toLowerCase().includes(q));
        const c = document.getElementById('symbolList');
        if (!list.length) {
          c.innerHTML = '<span class="muted">No matching symbols.</span>';
          return;
        }
        c.innerHTML = '<table><thead><tr><th>Kind</th><th>Name</th><th>File</th><th>Line</th></tr></thead><tbody>' +
          list.slice(0, 150).map(n => '<tr><td><span class="badge sev-Low">' + esc(n.kind) + '</span></td><td><strong>' + esc(n.name) + '</strong></td><td><button class="secondary" data-file="' + esc(n.file) + '" data-line="' + (n.line || 1) + '">' + esc(n.file) + '</button></td><td>' + (n.line || '-') + '</td></tr>').join('') +
          '</tbody></table>';
        c.querySelectorAll('[data-file]').forEach(b => b.addEventListener('click', () => {
          vscode.postMessage({ type: 'openFile', file: b.dataset.file, line: Number(b.dataset.line || 1) });
        }));
      }
      document.getElementById('filter').addEventListener('input', renderSymbols);
      renderSymbols();
    `;
    this.panel.webview.html = wrapHtml("CodeScope Semantic Network", nonce, body, script);
  }
}
