import * as path from "path";
import * as vscode from "vscode";
import {
  addBaselineEntry,
  findBaselineEntry,
  loadBaseline,
  removeBaselineEntry,
  saveBaseline,
} from "./baseline";
import { CodeScopeCodeActionProvider, makeDiagKey } from "./codeActions";
import { normalizeSettings } from "./config";
import { filterFindingsForProblems, findingToPlainDiagnostic } from "./diagnostics";
import {
  detectEngineInvocation,
  EngineError,
  EngineInvocation,
  runAst,
  runDoctor,
  runExport,
  runFixApply,
  runFixPropose,
  runFixVerify,
  runScanPath,
  runSemantic,
  RunningProcessHandle,
} from "./engine";
import { FindingNode, FindingsTreeProvider } from "./findingsTree";
import { resolveWorkspaceFile, toPosixRelPath } from "./paths";
import { describeRule } from "./rulesInfo";
import { BaselineFile, CodeScopeSettings, Finding, ScanMode, ScanResult } from "./types";
import { AstPanel } from "./webviews/astPanel";
import { DashboardPanel } from "./webviews/dashboardPanel";
import { DoctorPanel } from "./webviews/doctorPanel";
import { ProgressPanel } from "./webviews/progressPanel";
import { SemanticPanel } from "./webviews/semanticPanel";

interface WorkspaceState {
  root: string;
  lastResult: ScanResult | null;
  baseline: BaselineFile;
  stale: boolean;
  lastInvocation: EngineInvocation | null;
}

const SEVERITY_MAP: Record<0 | 1 | 2 | 3, vscode.DiagnosticSeverity> = {
  0: vscode.DiagnosticSeverity.Error,
  1: vscode.DiagnosticSeverity.Warning,
  2: vscode.DiagnosticSeverity.Information,
  3: vscode.DiagnosticSeverity.Hint,
};

let outputChannel: vscode.OutputChannel;
let diagnostics: vscode.DiagnosticCollection;
let statusBar: vscode.StatusBarItem;
let treeProvider: FindingsTreeProvider;

const states = new Map<string, WorkspaceState>();
const diagFindingMap = new Map<string, Finding>();
let activeWorkspaceRoot = "";
let activeHandle: RunningProcessHandle | null = null;
let saveDebounce: NodeJS.Timeout | null = null;

function readSettings(): CodeScopeSettings {
  const cfg = vscode.workspace.getConfiguration("codescope");
  return normalizeSettings({
    mode: cfg.get<ScanMode>("mode"),
    pythonPath: cfg.get<string>("pythonPath"),
    enginePath: cfg.get<string>("enginePath"),
    runOnSave: cfg.get<boolean>("runOnSave"),
    excludedFolders: cfg.get<string[]>("excludedFolders"),
    severityThreshold: cfg.get<"Critical" | "High" | "Medium" | "Low">("severityThreshold"),
    showContextCapped: cfg.get<boolean>("showContextCapped"),
    scanTimeoutSeconds: cfg.get<number>("scanTimeoutSeconds"),
  });
}

function getState(root: string): WorkspaceState {
  const key = path.resolve(root);
  let st = states.get(key);
  if (!st) {
    st = {
      root: key,
      lastResult: null,
      baseline: loadBaseline(key),
      stale: false,
      lastInvocation: null,
    };
    states.set(key, st);
  }
  return st;
}

async function pickWorkspaceFolder(preferredUri?: vscode.Uri): Promise<string | undefined> {
  if (preferredUri) {
    const owned = vscode.workspace.getWorkspaceFolder(preferredUri);
    if (owned) {
      return owned.uri.fsPath;
    }
  }
  const folders = vscode.workspace.workspaceFolders;
  if (!folders || folders.length === 0) {
    vscode.window.showErrorMessage("CodeScope: Open a workspace folder first.");
    return undefined;
  }
  if (folders.length === 1) {
    return folders[0].uri.fsPath;
  }
  const activeDoc = vscode.window.activeTextEditor?.document.uri;
  if (activeDoc && !preferredUri) {
    const owned = vscode.workspace.getWorkspaceFolder(activeDoc);
    if (owned) {
      const choice = await vscode.window.showQuickPick(
        folders.map((f) => ({
          label: f.name,
          description: f.uri.fsPath,
          folder: f,
        })),
        { placeHolder: "Select workspace folder to analyze" }
      );
      return choice?.folder.uri.fsPath;
    }
  }
  const choice = await vscode.window.showQuickPick(
    folders.map((f) => ({
      label: f.name,
      description: f.uri.fsPath,
      folder: f,
    })),
    { placeHolder: "Select workspace folder to analyze" }
  );
  return choice?.folder.uri.fsPath;
}

function updateStatusBar(text?: string, tooltip?: string): void {
  if (text) {
    statusBar.text = text;
    statusBar.tooltip = tooltip || text;
    statusBar.show();
    return;
  }
  const st = activeWorkspaceRoot ? states.get(path.resolve(activeWorkspaceRoot)) : undefined;
  if (!st || !st.lastResult) {
    statusBar.text = "$(search) CodeScope";
    statusBar.tooltip = "CodeScope: Click to open Results Dashboard";
    statusBar.show();
    return;
  }
  const s = st.lastResult.summary.by_severity;
  const staleTag = st.stale ? " $(warning) stale" : "";
  statusBar.text = `$(shield) CodeScope: C:${s.Critical ?? 0} H:${s.High ?? 0} M:${s.Medium ?? 0} L:${s.Low ?? 0}${staleTag}`;
  statusBar.tooltip = `Last scan (${st.lastResult.mode}): ${st.lastResult.summary.total} findings. Click to open dashboard.`;
  statusBar.show();
}

function refreshViewsForState(st: WorkspaceState): void {
  const settings = readSettings();
  const byUri = new Map<string, vscode.Diagnostic[]>();
  diagnostics.clear();
  diagFindingMap.clear();

  if (st.lastResult) {
    const visible = filterFindingsForProblems(
      st.lastResult.findings,
      settings.severityThreshold,
      settings.showContextCapped,
      (f) => Boolean(findBaselineEntry(st.baseline, f))
    );
    const scanBase = st.lastResult.workspace || st.root;
    for (const f of visible) {
      const abs = resolveWorkspaceFile(scanBase, f.file);
      if (!abs) {
        continue;
      }
      const pd = findingToPlainDiagnostic(f);
      const range = new vscode.Range(pd.line, pd.col, pd.endLine, pd.endCol);
      const diag = new vscode.Diagnostic(range, pd.message, SEVERITY_MAP[pd.severityCode]);
      diag.source = "CodeScope";
      const meta = describeRule(f.rule_id, f.tool);
      diag.code = {
        value: pd.code,
        target: vscode.Uri.parse("https://github.com/sohailiqbalme/CodeScope#what-it-finds"),
      };
      if (meta.proposalRef) {
        diag.tags = [];
      }
      diagFindingMap.set(makeDiagKey(f.file, pd.line, pd.code), f);
      const list = byUri.get(abs) ?? [];
      list.push(diag);
      byUri.set(abs, list);
    }
    for (const [abs, list] of byUri.entries()) {
      diagnostics.set(vscode.Uri.file(abs), list);
    }
    treeProvider.update(
      st.lastResult.workspace || st.root,
      st.lastResult.findings,
      st.baseline,
      st.stale
    );
    DashboardPanel.updateIfOpen(st.lastResult, st.baseline, st.stale);
  } else {
    treeProvider.clear();
    DashboardPanel.updateIfOpen(null, st.baseline, false);
  }
  updateStatusBar();
}

function showEngineError(err: unknown, context: string): void {
  if (err instanceof EngineError) {
    outputChannel.appendLine(`[${context}] ${err.structured.error}: ${err.structured.detail}`);
    outputChannel.appendLine(`  What to do: ${err.structured.what_to_do}`);
    if (err.structured.error === "scan_cancelled") {
      vscode.window.showInformationMessage(err.structured.detail);
      return;
    }
    vscode.window
      .showErrorMessage(
        `CodeScope ${context}: ${err.structured.detail} — ${err.structured.what_to_do}`,
        "Open Prerequisites"
      )
      .then((choice) => {
        if (choice === "Open Prerequisites") {
          void cmdDoctor();
        }
      });
    return;
  }
  const msg = String(err);
  outputChannel.appendLine(`[${context}] ${msg}`);
  vscode.window.showErrorMessage(`CodeScope ${context} failed: ${msg}`);
}

async function ensureInvocation(root: string): Promise<EngineInvocation> {
  const settings = readSettings();
  const inv = await detectEngineInvocation(settings, root);
  getState(root).lastInvocation = inv;
  return inv;
}

async function runScan(
  targetPath: string,
  rootForState: string,
  modeOverride?: ScanMode,
  noCache = false
): Promise<void> {
  if (activeHandle) {
    const choice = await vscode.window.showWarningMessage(
      "A CodeScope scan is already running.",
      "Cancel Active Scan",
      "View Progress"
    );
    if (choice === "Cancel Active Scan") {
      activeHandle.cancel();
    } else if (choice === "View Progress") {
      ProgressPanel.getCurrent()?.reveal();
    }
    return;
  }
  const settings = readSettings();
  const mode = modeOverride ?? settings.mode;
  const st = getState(rootForState);
  activeWorkspaceRoot = st.root;

  let inv: EngineInvocation;
  try {
    inv = await ensureInvocation(st.root);
  } catch (err) {
    DoctorPanel.show(null, err instanceof EngineError ? err.structured.detail : String(err), {
      onRecheck: () => void cmdDoctor(),
      onRunQuickScan: () => void runScan(targetPath, rootForState, "quick"),
    });
    return;
  }

  outputChannel.appendLine(`Starting ${mode} scan on ${targetPath}...`);
  ProgressPanel.show(mode, path.basename(targetPath), () => {
    activeHandle?.cancel();
  });
  updateStatusBar(`$(sync~spin) CodeScope: starting (${mode})…`, `Scanning ${targetPath}`);

  try {
    const result = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: `CodeScope (${mode}): Scanning ${path.basename(targetPath)}`,
        cancellable: true,
      },
      async (progress, token) => {
        token.onCancellationRequested(() => activeHandle?.cancel());
        return runScanPath(inv, targetPath, {
          mode,
          excludedFolders: settings.excludedFolders,
          noCache,
          timeoutSeconds: settings.scanTimeoutSeconds,
          onHandle: (h) => {
            activeHandle = h;
          },
          onProgress: (ev) => {
            ProgressPanel.getCurrent()?.applyEvent(ev);
            if (ev.event === "stage") {
              const label = ev.scanner_stage || ev.stage;
              updateStatusBar(
                `$(sync~spin) CodeScope: ${label}`,
                `Scanning ${targetPath} (${ev.elapsed_seconds.toFixed(1)}s)`
              );
              progress.report({ message: `${label} (${ev.elapsed_seconds.toFixed(1)}s)` });
            }
          },
        });
      }
    );
    activeHandle = null;
    st.lastResult = result;
    st.baseline = loadBaseline(st.root);
    st.stale = false;
    refreshViewsForState(st);
    ProgressPanel.getCurrent()?.finish(
      `Scan complete in ${result.duration_seconds.toFixed(2)}s: ${result.summary.total} findings.`
    );
    outputChannel.appendLine(
      `Scan #${result.scan_id} complete (${result.mode}): ${result.summary.total} findings in ${result.duration_seconds.toFixed(2)}s.`
    );
    if (result.warnings.length > 0) {
      outputChannel.appendLine(`Warnings: ${result.warnings.join(" | ")}`);
      vscode.window.showWarningMessage(
        `CodeScope scan finished with ${result.warnings.length} warning(s). Check the dashboard or output channel.`
      );
    }
    if (result.skipped_checks.length > 0) {
      if (result.mode === "quick") {
        vscode.window.showInformationMessage(
          `CodeScope Quick scan finished (${result.summary.total} findings). Note: not a complete security audit.`
        );
      } else {
        vscode.window.showWarningMessage(
          `CodeScope ${result.mode} scan skipped: ${result.skipped_checks.map((s) => s.label).join(", ")}.`
        );
      }
    }
  } catch (err) {
    activeHandle = null;
    ProgressPanel.getCurrent()?.finish(
      err instanceof EngineError ? err.structured.detail : String(err),
      true
    );
    updateStatusBar();
    showEngineError(err, "scan");
  }
}

async function cmdDoctor(): Promise<void> {
  const root = activeWorkspaceRoot || vscode.workspace.workspaceFolders?.[0]?.uri.fsPath || "";
  try {
    const inv = await ensureInvocation(root);
    const report = await runDoctor(inv);
    outputChannel.appendLine(
      `Doctor: Python ${report.python.version}, quick_ready=${report.summary.quick_ready}, standard_ready=${report.summary.standard_ready}`
    );
    DoctorPanel.show(report, null, {
      onRecheck: () => void cmdDoctor(),
      onRunQuickScan: () => {
        if (root) {
          void runScan(root, root, "quick");
        }
      },
    });
  } catch (err) {
    DoctorPanel.show(null, err instanceof EngineError ? err.structured.detail : String(err), {
      onRecheck: () => void cmdDoctor(),
      onRunQuickScan: () => {
        if (root) {
          void runScan(root, root, "quick");
        }
      },
    });
  }
}

async function jumpToFinding(f: Finding): Promise<void> {
  const st = activeWorkspaceRoot ? states.get(path.resolve(activeWorkspaceRoot)) : undefined;
  const root =
    st?.lastResult?.workspace ||
    activeWorkspaceRoot ||
    vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
  if (!root) {
    return;
  }
  const abs = resolveWorkspaceFile(root, f.file);
  if (!abs) {
    vscode.window.showErrorMessage(`Cannot open path outside workspace: ${f.file}`);
    return;
  }
  const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(abs));
  const editor = await vscode.window.showTextDocument(doc);
  const line = Math.max(0, (f.line || 1) - 1);
  const col = Math.max(0, f.col || 0);
  const pos = new vscode.Position(line, col);
  editor.selection = new vscode.Selection(pos, pos);
  editor.revealRange(new vscode.Range(pos, pos), vscode.TextEditorRevealType.InCenter);
}

async function cmdApplySafeFix(target?: Finding | FindingNode): Promise<void> {
  const finding = target instanceof FindingNode ? target.finding : target;
  if (!finding) {
    vscode.window.showInformationMessage("Select a finding with a safe fix first.");
    return;
  }
  const st = activeWorkspaceRoot ? states.get(path.resolve(activeWorkspaceRoot)) : undefined;
  if (!st || !st.lastResult) {
    vscode.window.showErrorMessage("Run a scan before applying fixes.");
    return;
  }
  if (!finding.safe_fix) {
    vscode.window.showInformationMessage(
      `Manual fix only for ${finding.rule_id}: ${finding.fix || finding.message}`
    );
    return;
  }
  const idx = finding.index ?? st.lastResult.findings.indexOf(finding);
  if (idx < 0) {
    vscode.window.showErrorMessage("Could not locate finding index in the latest scan.");
    return;
  }

  try {
    const inv = st.lastInvocation ?? (await ensureInvocation(st.root));
    const propose = await runFixPropose(
      inv,
      st.lastResult.db_path,
      st.lastResult.scan_id,
      idx,
      st.lastResult.workspace
    );
    if (!propose.safe_fix) {
      vscode.window.showInformationMessage(propose.refused_reason || "No safe fix available.");
      return;
    }

    // Show diff preview in an untitled editor before asking user to apply.
    if (propose.diff) {
      const diffDoc = await vscode.workspace.openTextDocument({
        language: "diff",
        content: propose.diff,
      });
      await vscode.window.showTextDocument(diffDoc, {
        preview: true,
        viewColumn: vscode.ViewColumn.Beside,
      });
    }

    const choice = await vscode.window.showInformationMessage(
      `Apply safe fix for ${finding.rule_id} in ${finding.file}?${propose.diff ? "" : ` (${propose.preview})`}`,
      { modal: true },
      "Apply Safe Fix"
    );
    if (choice !== "Apply Safe Fix") {
      return;
    }

    const applied = await runFixApply(
      inv,
      st.lastResult.db_path,
      st.lastResult.scan_id,
      idx,
      st.lastResult.workspace
    );
    if (!applied.applied) {
      vscode.window.showErrorMessage(
        `Safe fix was not applied: ${applied.detail || applied.error || "unknown error"}`
      );
      return;
    }

    updateStatusBar("$(sync~spin) CodeScope: verifying fix…");
    const verify = await runFixVerify(
      inv,
      st.lastResult.db_path,
      st.lastResult.scan_id,
      idx,
      st.lastResult.workspace,
      st.lastResult.mode
    );
    st.lastResult = {
      ...st.lastResult,
      scan_id: verify.after_scan_id,
      summary: verify.summary,
      findings: verify.findings,
      warnings: verify.warnings,
    };
    st.stale = false;
    refreshViewsForState(st);

    if (verify.verdict === "resolved") {
      vscode.window.showInformationMessage(
        `CodeScope verified: ${finding.rule_id} in ${finding.file} is RESOLVED.`
      );
    } else {
      vscode.window.showWarningMessage(
        `CodeScope re-scan: ${finding.rule_id} in ${finding.file} is STILL PRESENT.`
      );
    }
  } catch (err) {
    updateStatusBar();
    showEngineError(err, "safe fix");
  }
}

async function cmdSuppressFinding(target?: Finding | FindingNode): Promise<void> {
  const finding = target instanceof FindingNode ? target.finding : target;
  if (!finding) {
    return;
  }
  const st = activeWorkspaceRoot ? states.get(path.resolve(activeWorkspaceRoot)) : undefined;
  if (!st) {
    return;
  }
  const reason = await vscode.window.showInputBox({
    prompt: `Reason for accepting ${finding.rule_id} in ${finding.file}`,
    placeHolder: "e.g., Public API symbol used by external callers",
    validateInput: (val) => (val.trim().length === 0 ? "Please enter a short reason." : undefined),
  });
  if (!reason) {
    return;
  }
  st.baseline = addBaselineEntry(st.baseline, finding, reason);
  saveBaseline(st.root, st.baseline);
  refreshViewsForState(st);
  vscode.window.showInformationMessage(
    `Accepted ${finding.rule_id} in ${finding.file} (saved to .codescope/baseline.json).`
  );
}

async function cmdExport(formatOverride?: "pdf" | "json" | "csv" | "markdown"): Promise<void> {
  const st = activeWorkspaceRoot ? states.get(path.resolve(activeWorkspaceRoot)) : undefined;
  if (!st || !st.lastResult) {
    vscode.window.showInformationMessage("Run a scan before exporting a report.");
    return;
  }
  let fmt = formatOverride;
  if (!fmt) {
    const picked = await vscode.window.showQuickPick(
      [
        { label: "PDF", description: "Printable report", value: "pdf" as const },
        { label: "JSON", description: "Machine-readable complete result", value: "json" as const },
        { label: "CSV", description: "Spreadsheet rows (UTF-8 BOM)", value: "csv" as const },
        {
          label: "Markdown",
          description: "Readable report for docs/PRs",
          value: "markdown" as const,
        },
      ],
      { placeHolder: "Select export format" }
    );
    if (!picked) {
      return;
    }
    fmt = picked.value;
  }
  const ext = fmt === "markdown" ? "md" : fmt;
  const saveUri = await vscode.window.showSaveDialog({
    defaultUri: vscode.Uri.file(
      path.join(st.root, `codescope-report-${st.lastResult.scan_id}.${ext}`)
    ),
    filters: { [fmt.toUpperCase()]: [ext] },
  });
  if (!saveUri) {
    return;
  }
  try {
    const inv = st.lastInvocation ?? (await ensureInvocation(st.root));
    const res = await runExport(
      inv,
      st.lastResult.db_path,
      st.lastResult.scan_id,
      fmt,
      saveUri.fsPath
    );
    vscode.window.showInformationMessage(
      `Exported ${res.findings_count} findings to ${res.path} (${res.bytes} bytes).`
    );
  } catch (err) {
    showEngineError(err, "export");
  }
}

function openDashboard(): void {
  const st = activeWorkspaceRoot ? states.get(path.resolve(activeWorkspaceRoot)) : undefined;
  DashboardPanel.show(
    st?.lastResult ?? null,
    st?.baseline ?? { version: 1, entries: [] },
    st?.stale ?? false,
    {
      onJump: (f) => void jumpToFinding(f),
      onApplyFix: (f) => void cmdApplySafeFix(f),
      onSuppress: (f) => void cmdSuppressFinding(f),
      onRestoreBaseline: (key) => {
        if (!st) {
          return;
        }
        st.baseline = removeBaselineEntry(st.baseline, key);
        saveBaseline(st.root, st.baseline);
        refreshViewsForState(st);
      },
      onExport: (fmt) => void cmdExport(fmt),
      onRescan: () => {
        void (async () => {
          const root = st?.root || (await pickWorkspaceFolder());
          if (root) {
            void runScan(root, root);
          }
        })();
      },
      onOpenSemantic: () => void cmdOpenSemantic(),
      onOpenAst: () => void cmdOpenAst(),
    }
  );
}

async function cmdOpenSemantic(): Promise<void> {
  const root = activeWorkspaceRoot || (await pickWorkspaceFolder());
  if (!root) {
    return;
  }
  const st = getState(root);
  try {
    const inv = st.lastInvocation ?? (await ensureInvocation(root));
    const data = await runSemantic(inv, root, st.lastResult?.db_path, st.lastResult?.scan_id);
    SemanticPanel.show(data, (relFile, line) => {
      const abs = resolveWorkspaceFile(root, relFile);
      if (!abs) {
        return;
      }
      void vscode.workspace.openTextDocument(vscode.Uri.file(abs)).then((doc) =>
        vscode.window.showTextDocument(doc).then((editor) => {
          const pos = new vscode.Position(Math.max(0, line - 1), 0);
          editor.selection = new vscode.Selection(pos, pos);
          editor.revealRange(new vscode.Range(pos, pos), vscode.TextEditorRevealType.InCenter);
        })
      );
    });
  } catch (err) {
    showEngineError(err, "semantic graph");
  }
}

async function cmdOpenAst(): Promise<void> {
  const editor = vscode.window.activeTextEditor;
  if (!editor) {
    vscode.window.showInformationMessage("Open a Python, JavaScript, or TypeScript file first.");
    return;
  }
  const folder = vscode.workspace.getWorkspaceFolder(editor.document.uri);
  if (!folder) {
    vscode.window.showInformationMessage("Open a file inside a workspace folder to view its AST.");
    return;
  }
  const root = folder.uri.fsPath;
  const rel = toPosixRelPath(path.relative(root, editor.document.uri.fsPath));
  try {
    const inv = getState(root).lastInvocation ?? (await ensureInvocation(root));
    const astData = await runAst(inv, root, rel);
    AstPanel.show(astData, (file, line, col, endLine, endCol) => {
      const abs = resolveWorkspaceFile(root, file);
      if (!abs) {
        return;
      }
      void vscode.workspace.openTextDocument(vscode.Uri.file(abs)).then((doc) =>
        vscode.window.showTextDocument(doc, vscode.ViewColumn.One).then((ed) => {
          const start = new vscode.Position(Math.max(0, line - 1), Math.max(0, col));
          const end = new vscode.Position(Math.max(0, endLine - 1), Math.max(0, endCol));
          ed.selection = new vscode.Selection(start, end);
          ed.revealRange(new vscode.Range(start, end), vscode.TextEditorRevealType.InCenter);
        })
      );
    });
  } catch (err) {
    showEngineError(err, "AST explorer");
  }
}

export function activate(context: vscode.ExtensionContext): void {
  outputChannel = vscode.window.createOutputChannel("CodeScope");
  diagnostics = vscode.languages.createDiagnosticCollection("codescope");
  treeProvider = new FindingsTreeProvider();

  statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusBar.command = "codescope.openDashboard";
  updateStatusBar();

  const treeView = vscode.window.createTreeView("codescopeFindings", {
    treeDataProvider: treeProvider,
    showCollapseAll: true,
  });

  const codeActionProvider = vscode.languages.registerCodeActionsProvider(
    { scheme: "file" },
    new CodeScopeCodeActionProvider({
      getFindingForDiagnostic(uri, diag) {
        if (!activeWorkspaceRoot) {
          return undefined;
        }
        const st = states.get(path.resolve(activeWorkspaceRoot));
        const base = st?.lastResult?.workspace || activeWorkspaceRoot;
        const rel = toPosixRelPath(path.relative(base, uri.fsPath));
        const codeVal =
          typeof diag.code === "object" && diag.code !== null
            ? String(diag.code.value)
            : String(diag.code || "");
        return diagFindingMap.get(makeDiagKey(rel, diag.range.start.line, codeVal));
      },
      hasActiveScanContext() {
        const st = activeWorkspaceRoot ? states.get(path.resolve(activeWorkspaceRoot)) : undefined;
        return Boolean(st?.lastResult);
      },
    }),
    { providedCodeActionKinds: CodeScopeCodeActionProvider.providedCodeActionKinds }
  );

  // Mark results stale when workspace files change (and optionally run incremental scan on save).
  const watcher = vscode.workspace.createFileSystemWatcher(
    "**/*.{py,js,jsx,ts,tsx,java,go,c,cpp,h,cs,rb,php,rs,kt,kts,swift,scala,json,toml,txt,yml,yaml}"
  );
  const markStale = (uri: vscode.Uri) => {
    const folder = vscode.workspace.getWorkspaceFolder(uri);
    if (!folder) {
      return;
    }
    const rel = toPosixRelPath(path.relative(folder.uri.fsPath, uri.fsPath));
    if (rel.startsWith(".codescope/") || rel.startsWith(".git/") || rel.includes("node_modules/")) {
      return;
    }
    const st = states.get(path.resolve(folder.uri.fsPath));
    if (st && st.lastResult && !st.stale) {
      st.stale = true;
      refreshViewsForState(st);
    }
  };
  watcher.onDidChange(markStale);
  watcher.onDidCreate(markStale);
  watcher.onDidDelete(markStale);

  const onSave = vscode.workspace.onDidSaveTextDocument((doc) => {
    if (!readSettings().runOnSave || doc.uri.scheme !== "file") {
      return;
    }
    const folder = vscode.workspace.getWorkspaceFolder(doc.uri);
    if (!folder) {
      return;
    }
    if (saveDebounce) {
      clearTimeout(saveDebounce);
    }
    saveDebounce = setTimeout(() => {
      void runScan(folder.uri.fsPath, folder.uri.fsPath);
    }, 1500);
  });

  const onCfg = vscode.workspace.onDidChangeConfiguration((e) => {
    if (e.affectsConfiguration("codescope") && activeWorkspaceRoot) {
      const st = states.get(path.resolve(activeWorkspaceRoot));
      if (st) {
        refreshViewsForState(st);
      }
    }
  });

  context.subscriptions.push(
    outputChannel,
    diagnostics,
    statusBar,
    treeView,
    codeActionProvider,
    watcher,
    onSave,
    onCfg,
    vscode.commands.registerCommand("codescope.scanWorkspace", async (uri?: vscode.Uri) => {
      const root = await pickWorkspaceFolder(uri);
      if (root) {
        await runScan(root, root);
      }
    }),
    vscode.commands.registerCommand("codescope.scanCurrentFolder", async (uri?: vscode.Uri) => {
      const targetUri = uri ?? vscode.window.activeTextEditor?.document.uri;
      if (!targetUri) {
        vscode.window.showInformationMessage("Open or select a file first.");
        return;
      }
      const root = (await pickWorkspaceFolder(targetUri)) ?? path.dirname(targetUri.fsPath);
      const stat = await vscode.workspace.fs.stat(targetUri);
      const folderPath =
        stat.type === vscode.FileType.Directory ? targetUri.fsPath : path.dirname(targetUri.fsPath);
      await runScan(folderPath, root);
    }),
    vscode.commands.registerCommand("codescope.rescan", async () => {
      const root = activeWorkspaceRoot || (await pickWorkspaceFolder());
      if (root) {
        await runScan(root, root);
      }
    }),
    vscode.commands.registerCommand("codescope.clearFindings", () => {
      diagnostics.clear();
      diagFindingMap.clear();
      if (activeWorkspaceRoot) {
        const st = states.get(path.resolve(activeWorkspaceRoot));
        if (st) {
          st.lastResult = null;
          st.stale = false;
        }
      }
      treeProvider.clear();
      DashboardPanel.updateIfOpen(null, { version: 1, entries: [] }, false);
      updateStatusBar();
    }),
    vscode.commands.registerCommand("codescope.doctor", () => void cmdDoctor()),
    vscode.commands.registerCommand("codescope.openDashboard", () => openDashboard()),
    vscode.commands.registerCommand("codescope.exportReport", () => void cmdExport()),
    vscode.commands.registerCommand("codescope.cancelScan", () => activeHandle?.cancel()),
    vscode.commands.registerCommand("codescope.openProgress", () => {
      ProgressPanel.show(
        readSettings().mode,
        path.basename(activeWorkspaceRoot || "workspace"),
        () => activeHandle?.cancel()
      );
    }),
    vscode.commands.registerCommand("codescope.openSemanticView", () => void cmdOpenSemantic()),
    vscode.commands.registerCommand("codescope.openAstView", () => void cmdOpenAst()),
    vscode.commands.registerCommand("codescope.filterFindings", async () => {
      const value = await vscode.window.showInputBox({
        prompt: "Filter CodeScope Findings (file, rule, tool, or message). Leave blank to clear.",
        value: treeProvider.getFilter(),
      });
      if (value !== undefined) {
        treeProvider.setFilter(value);
      }
    }),
    vscode.commands.registerCommand(
      "codescope.suppressFinding",
      (item?: Finding | FindingNode) => void cmdSuppressFinding(item)
    ),
    vscode.commands.registerCommand(
      "codescope.applySafeFix",
      (item?: Finding | FindingNode) => void cmdApplySafeFix(item)
    )
  );
}

export function deactivate(): void {
  activeHandle?.cancel();
  if (saveDebounce) {
    clearTimeout(saveDebounce);
  }
}
