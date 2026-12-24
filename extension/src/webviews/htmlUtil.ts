import * as crypto from "crypto";

export function makeNonce(): string {
  return crypto.randomBytes(16).toString("base64");
}

export function escapeHtml(raw: string): string {
  return String(raw ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Shared CSP + theme-aware CSS variables (works in light, dark, and high-contrast). */
export const SHARED_STYLES = `
  :root {
    --cs-bg: var(--vscode-editor-background);
    --cs-fg: var(--vscode-editor-foreground);
    --cs-muted: var(--vscode-descriptionForeground);
    --cs-border: var(--vscode-panel-border, var(--vscode-widget-border, rgba(127,127,127,0.3)));
    --cs-card: var(--vscode-editorWidget-background, rgba(127,127,127,0.08));
    --cs-accent: var(--vscode-textLink-foreground, #38bdf8);
    --cs-btn-bg: var(--vscode-button-background);
    --cs-btn-fg: var(--vscode-button-foreground);
    --cs-btn-sec-bg: var(--vscode-button-secondaryBackground);
    --cs-btn-sec-fg: var(--vscode-button-secondaryForeground);
    --cs-crit: #b91c1c;
    --cs-high: #dc2626;
    --cs-med: #d97706;
    --cs-low: #2563eb;
    --cs-ok: #059669;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 16px 20px;
    background: var(--cs-bg);
    color: var(--cs-fg);
    font-family: var(--vscode-font-family, -apple-system, BlinkMacSystemFont, sans-serif);
    font-size: var(--vscode-font-size, 13px);
    line-height: 1.45;
  }
  h1 { font-size: 1.35em; margin: 0 0 6px; }
  h2 { font-size: 1.05em; margin: 16px 0 8px; }
  p.muted, .muted { color: var(--cs-muted); }
  button {
    background: var(--cs-btn-bg);
    color: var(--cs-btn-fg);
    border: 1px solid transparent;
    border-radius: 4px;
    padding: 5px 10px;
    cursor: pointer;
    font: inherit;
  }
  button.secondary {
    background: var(--cs-btn-sec-bg);
    color: var(--cs-btn-sec-fg);
    border-color: var(--cs-border);
  }
  button:focus-visible, input:focus-visible, select:focus-visible, summary:focus-visible {
    outline: 2px solid var(--vscode-focusBorder, var(--cs-accent));
    outline-offset: 2px;
  }
  input, select {
    background: var(--vscode-input-background);
    color: var(--vscode-input-foreground);
    border: 1px solid var(--vscode-input-border, var(--cs-border));
    border-radius: 4px;
    padding: 4px 8px;
    font: inherit;
  }
  .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  .card {
    background: var(--cs-card);
    border: 1px solid var(--cs-border);
    border-radius: 6px;
    padding: 10px 12px;
  }
  .badge {
    display: inline-block;
    border-radius: 10px;
    padding: 1px 7px;
    font-size: 0.82em;
    font-weight: 600;
    border: 1px solid transparent;
  }
  .sev-Critical { background: rgba(185,28,28,0.18); color: #f87171; border-color: rgba(185,28,28,0.5); }
  .sev-High { background: rgba(220,38,38,0.15); color: #fb7185; border-color: rgba(220,38,38,0.45); }
  .sev-Medium { background: rgba(217,119,6,0.16); color: #fbbf24; border-color: rgba(217,119,6,0.45); }
  .sev-Low { background: rgba(37,99,235,0.16); color: #60a5fa; border-color: rgba(37,99,235,0.45); }
  .sev-ok { background: rgba(5,150,105,0.16); color: #34d399; border-color: rgba(5,150,105,0.45); }
  .banner {
    border: 1px solid var(--cs-border);
    border-left: 4px solid var(--cs-med);
    background: var(--cs-card);
    padding: 8px 12px;
    border-radius: 4px;
    margin: 10px 0;
  }
  .banner.error { border-left-color: var(--cs-high); }
  .banner.ok { border-left-color: var(--cs-ok); }
  table { width: 100%; border-collapse: collapse; margin-top: 6px; }
  th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--cs-border); vertical-align: top; }
  code, pre {
    font-family: var(--vscode-editor-font-family, ui-monospace, SFMono-Regular, Menlo, monospace);
    font-size: 0.92em;
  }
  pre {
    background: var(--cs-card);
    border: 1px solid var(--cs-border);
    border-radius: 4px;
    padding: 8px;
    overflow-x: auto;
    white-space: pre-wrap;
  }
`;

export function wrapHtml(title: string, nonce: string, body: string, script: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';" />
<title>${escapeHtml(title)}</title>
<style>${SHARED_STYLES}</style>
</head>
<body>
${body}
<script nonce="${nonce}">${script}</script>
</body>
</html>`;
}
