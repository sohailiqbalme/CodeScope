import * as vscode from "vscode";
import { findBaselineEntry } from "./baseline";
import { resolveWorkspaceFile } from "./paths";
import { formatRuleLabel } from "./rulesInfo";
import { BaselineFile, Finding, Severity } from "./types";

const SEVERITY_ORDER: Severity[] = ["Critical", "High", "Medium", "Low"];

type TreeNode = SeverityNode | FileNode | FindingNode | StatusNode;

class StatusNode extends vscode.TreeItem {
  constructor(label: string, description?: string, icon?: string) {
    super(label, vscode.TreeItemCollapsibleState.None);
    this.description = description;
    if (icon) {
      this.iconPath = new vscode.ThemeIcon(icon);
    }
    this.contextValue = "status";
  }
}

class SeverityNode extends vscode.TreeItem {
  constructor(
    public readonly severity: Severity,
    public readonly findings: Finding[]
  ) {
    super(`${severity} (${findings.length})`, vscode.TreeItemCollapsibleState.Expanded);
    this.iconPath = severityIcon(severity);
    this.contextValue = "severityGroup";
  }
}

class FileNode extends vscode.TreeItem {
  constructor(
    public readonly severity: Severity,
    public readonly file: string,
    public readonly findings: Finding[]
  ) {
    super(file, vscode.TreeItemCollapsibleState.Collapsed);
    this.description = `${findings.length}`;
    this.iconPath = vscode.ThemeIcon.File;
    this.resourceUri = vscode.Uri.file(file);
    this.contextValue = "fileGroup";
  }
}

export class FindingNode extends vscode.TreeItem {
  constructor(
    public readonly finding: Finding,
    workspaceRoot: string,
    suppressedReason?: string
  ) {
    const label = `${formatRuleLabel(finding.rule_id, finding.tool)} — L${finding.line || 1}`;
    super(label, vscode.TreeItemCollapsibleState.None);
    this.description = suppressedReason ? `[Accepted] ${finding.message}` : finding.message;
    this.tooltip = new vscode.MarkdownString(
      `**${label}** (${finding.severity} · ${finding.tool})\n\n${finding.message}` +
        (finding.fix ? `\n\n**Fix:** ${finding.fix}` : "") +
        (suppressedReason ? `\n\n**Accepted reason:** ${suppressedReason}` : "")
    );
    this.iconPath = suppressedReason
      ? new vscode.ThemeIcon("eye-closed")
      : finding.safe_fix
        ? new vscode.ThemeIcon("wrench")
        : severityIcon(finding.severity);
    this.contextValue = suppressedReason
      ? "findingSuppressed"
      : finding.safe_fix
        ? "findingSafeFix"
        : "finding";

    const abs = resolveWorkspaceFile(workspaceRoot, finding.file);
    if (abs) {
      const line = Math.max(0, (finding.line || 1) - 1);
      const col = Math.max(0, finding.col || 0);
      this.command = {
        command: "vscode.open",
        title: "Reveal Finding",
        arguments: [vscode.Uri.file(abs), { selection: new vscode.Range(line, col, line, col) }],
      };
    }
  }
}

function severityIcon(sev: Severity): vscode.ThemeIcon {
  switch (sev) {
    case "Critical":
    case "High":
      return new vscode.ThemeIcon("error", new vscode.ThemeColor("errorForeground"));
    case "Medium":
      return new vscode.ThemeIcon("warning", new vscode.ThemeColor("editorWarning.foreground"));
    default:
      return new vscode.ThemeIcon("info", new vscode.ThemeColor("editorInfo.foreground"));
  }
}

export class FindingsTreeProvider implements vscode.TreeDataProvider<TreeNode> {
  private readonly _onDidChangeTreeData = new vscode.EventEmitter<TreeNode | undefined | void>();
  public readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  private findings: Finding[] = [];
  private workspaceRoot = "";
  private baseline: BaselineFile = { version: 1, entries: [] };
  private filterText = "";
  private showSuppressed = false;
  private isStale = false;

  update(
    workspaceRoot: string,
    findings: Finding[],
    baseline: BaselineFile,
    isStale: boolean
  ): void {
    this.workspaceRoot = workspaceRoot;
    this.findings = findings;
    this.baseline = baseline;
    this.isStale = isStale;
    this._onDidChangeTreeData.fire();
  }

  clear(): void {
    this.findings = [];
    this.isStale = false;
    this._onDidChangeTreeData.fire();
  }

  setFilter(text: string): void {
    this.filterText = text.trim().toLowerCase();
    this._onDidChangeTreeData.fire();
  }

  getFilter(): string {
    return this.filterText;
  }

  toggleSuppressed(): boolean {
    this.showSuppressed = !this.showSuppressed;
    this._onDidChangeTreeData.fire();
    return this.showSuppressed;
  }

  getTreeItem(element: TreeNode): vscode.TreeItem {
    return element;
  }

  getChildren(element?: TreeNode): TreeNode[] {
    if (!this.workspaceRoot || this.findings.length === 0) {
      return [
        new StatusNode(
          "No findings loaded",
          "Click the search icon to scan the workspace",
          "search"
        ),
      ];
    }

    if (!element) {
      const nodes: TreeNode[] = [];
      if (this.isStale) {
        nodes.push(
          new StatusNode(
            "Results may be stale",
            "Files changed since last scan — click refresh to re-scan",
            "warning"
          )
        );
      }
      if (this.filterText) {
        nodes.push(
          new StatusNode(`Filter: "${this.filterText}"`, "Clear filter to see all", "filter")
        );
      }
      const visible = this.visibleFindings();
      for (const sev of SEVERITY_ORDER) {
        const list = visible.filter((f) => f.severity === sev);
        if (list.length > 0) {
          nodes.push(new SeverityNode(sev, list));
        }
      }
      if (nodes.length === (this.isStale ? 1 : 0) + (this.filterText ? 1 : 0)) {
        nodes.push(new StatusNode("No matching findings", undefined, "check"));
      }
      return nodes;
    }

    if (element instanceof SeverityNode) {
      const byFile = new Map<string, Finding[]>();
      for (const f of element.findings) {
        const list = byFile.get(f.file) ?? [];
        list.push(f);
        byFile.set(f.file, list);
      }
      return [...byFile.entries()]
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([file, list]) => new FileNode(element.severity, file, list));
    }

    if (element instanceof FileNode) {
      return element.findings
        .slice()
        .sort((a, b) => (a.line || 0) - (b.line || 0))
        .map((f) => {
          const entry = findBaselineEntry(this.baseline, f);
          return new FindingNode(f, this.workspaceRoot, entry?.reason);
        });
    }

    return [];
  }

  private visibleFindings(): Finding[] {
    return this.findings.filter((f) => {
      const suppressed = Boolean(findBaselineEntry(this.baseline, f));
      if (suppressed && !this.showSuppressed) {
        return false;
      }
      if (!this.filterText) {
        return true;
      }
      const haystack = `${f.file} ${f.rule_id} ${f.tool} ${f.category} ${f.message}`.toLowerCase();
      return haystack.includes(this.filterText);
    });
  }
}
