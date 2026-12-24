import { describeRule, formatRuleLabel } from "./rulesInfo";
import { isContextCappedMessage, meetsSeverityThreshold } from "./config";
import { Finding, Severity } from "./types";

/**
 * Pure diagnostic severity mapping (documented in README):
 *   Critical -> Error (0)
 *   High     -> Error (0)
 *   Medium   -> Warning (1)
 *   Low      -> Information (2)  (Hint/3 reserved for suppressed/informational)
 */
export const DIAGNOSTIC_SEVERITY_CODE: Record<Severity, 0 | 1 | 2 | 3> = {
  Critical: 0,
  High: 0,
  Medium: 1,
  Low: 2,
};

export interface PlainDiagnostic {
  file: string;
  line: number; // 0-based
  col: number; // 0-based
  endLine: number;
  endCol: number;
  severityCode: 0 | 1 | 2 | 3;
  source: string;
  code: string;
  message: string;
  finding: Finding;
}

export function findingToPlainDiagnostic(finding: Finding): PlainDiagnostic {
  const zeroLine = Math.max(0, (finding.line || 1) - 1);
  const zeroCol = Math.max(0, finding.col || 0);
  const ruleMeta = describeRule(finding.rule_id, finding.tool);
  const ruleLabel = formatRuleLabel(finding.rule_id, finding.tool);
  const sevCode = DIAGNOSTIC_SEVERITY_CODE[finding.severity] ?? 2;
  const parts = [`[${finding.severity}] ${ruleLabel}: ${finding.message}`];
  if (finding.safe_fix) {
    parts.push("Safe Quick Fix available.");
  } else if (finding.fix) {
    parts.push(`Suggestion: ${finding.fix}`);
  }
  return {
    file: finding.file,
    line: zeroLine,
    col: zeroCol,
    endLine: zeroLine,
    endCol: zeroCol + 1,
    severityCode: sevCode,
    source: "CodeScope",
    code: ruleMeta.code,
    message: parts.join(" "),
    finding,
  };
}

export function filterFindingsForProblems(
  findings: Finding[],
  threshold: Severity,
  showContextCapped: boolean,
  isSuppressed: (f: Finding) => boolean
): Finding[] {
  return findings.filter((f) => {
    if (isSuppressed(f)) {
      return false;
    }
    if (!meetsSeverityThreshold(f.severity, threshold)) {
      return false;
    }
    if (!showContextCapped && isContextCappedMessage(f.message)) {
      return false;
    }
    return true;
  });
}
