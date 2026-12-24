import * as vscode from "vscode";
import { toPosixRelPath } from "./paths";
import { Finding } from "./types";

export interface DiagnosticLookup {
  getFindingForDiagnostic(uri: vscode.Uri, diag: vscode.Diagnostic): Finding | undefined;
  hasActiveScanContext(): boolean;
}

/**
 * Provides Quick Fix actions ONLY for findings marked `safe_fix: true`.
 * Unsafe findings never receive an apply action — only an informational note.
 */
export class CodeScopeCodeActionProvider implements vscode.CodeActionProvider {
  public static readonly providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];

  constructor(private readonly lookup: DiagnosticLookup) {}

  provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range,
    context: vscode.CodeActionContext
  ): vscode.CodeAction[] {
    const actions: vscode.CodeAction[] = [];
    for (const diag of context.diagnostics) {
      if (diag.source !== "CodeScope") {
        continue;
      }
      const finding = this.lookup.getFindingForDiagnostic(document.uri, diag);
      if (!finding) {
        continue;
      }
      if (finding.safe_fix && this.lookup.hasActiveScanContext()) {
        const apply = new vscode.CodeAction(
          `CodeScope: Preview & Apply Safe Fix (${finding.rule_id})`,
          vscode.CodeActionKind.QuickFix
        );
        apply.diagnostics = [diag];
        apply.isPreferred = true;
        apply.command = {
          command: "codescope.applySafeFix",
          title: "Preview & Apply Safe Fix",
          arguments: [finding],
        };
        actions.push(apply);
      } else if (finding.fix) {
        const info = new vscode.CodeAction(
          `CodeScope: Manual fix suggestion (cannot auto-apply ${finding.rule_id})`,
          vscode.CodeActionKind.QuickFix
        );
        info.diagnostics = [diag];
        info.command = {
          command: "codescope.openDashboard",
          title: "Open Results Dashboard",
        };
        actions.push(info);
      }

      const suppress = new vscode.CodeAction(
        `CodeScope: Accept / Suppress (${finding.rule_id}) with reason`,
        vscode.CodeActionKind.QuickFix
      );
      suppress.diagnostics = [diag];
      suppress.command = {
        command: "codescope.suppressFinding",
        title: "Accept / Suppress Finding",
        arguments: [finding],
      };
      actions.push(suppress);
    }
    return actions;
  }
}

export function makeDiagKey(fileRel: string, lineZero: number, code: string): string {
  return `${toPosixRelPath(fileRel)}:${lineZero}:${code}`;
}
