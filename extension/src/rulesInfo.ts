export interface RuleMetadata {
  code: string;
  title: string;
  summary: string;
  proposalRef?: string;
}

/**
 * Plain-language descriptions for CodeScope's own rules.
 * Mapping matches DESIGN.md ("Rule numbering — RESOLVED DISCREPANCY").
 */
const RULE_CATALOG: Record<string, RuleMetadata> = {
  R1: {
    code: "R1",
    title: "Undefined function or variable (cross-file)",
    summary:
      "A function or variable is used or called, but no definition exists anywhere in the project.",
    proposalRef: "Proposal R2",
  },
  R2: {
    code: "R2",
    title: "Wrong argument count (cross-file)",
    summary:
      "A function defined in another file is called with more or fewer arguments than its signature allows.",
    proposalRef: "Proposal R1",
  },
  R3: {
    code: "R3",
    title: "Duplicate definition across files",
    summary:
      "Two top-level definitions share the same name in a way that can shadow or collide at import time.",
    proposalRef: "Proposal R10",
  },
  R4: {
    code: "R4",
    title: "Circular import",
    summary: "Two or more project files import each other at module top level in a cycle.",
    proposalRef: "Proposal R9",
  },
  R5: {
    code: "R5",
    title: "Unused function (potential dead code)",
    summary:
      "A top-level function is never called inside the project. Verify it is not part of a public API before removing.",
    proposalRef: "Proposal R3",
  },
  R6: {
    code: "R6",
    title: "Banned legacy function",
    summary:
      "Code calls a deprecated/banned internal function that should be replaced with its successor.",
    proposalRef: "Proposal R4",
  },
  R7: {
    code: "R7",
    title: "Missing config key",
    summary: "A configuration key referenced in source code is absent from config.json.",
    proposalRef: "Proposal R5",
  },
  R8: {
    code: "R8",
    title: "Missing database table",
    summary: "A table referenced in SQL code is missing from the project's schema or migrations.",
    proposalRef: "Proposal R6",
  },
  R9: {
    code: "R9",
    title: "Deprecated package in use",
    summary:
      "A known deprecated package is both declared and actually imported/used in source code.",
    proposalRef: "Proposal R7",
  },
  R10: {
    code: "R10",
    title: "Old API version (/v1/)",
    summary:
      "An absolute URL targets a legacy API version (/v1/) that may be superseded or deprecated.",
    proposalRef: "Proposal R8",
  },
  B1: {
    code: "B1",
    title: "Undefined variable (single file)",
    summary: "A variable or name is referenced before it is defined in the current file.",
  },
  B2: {
    code: "B2",
    title: "Duplicate definition (same scope)",
    summary:
      "The same symbol is defined twice in the same scope without being used between definitions.",
  },
  B3: {
    code: "B3",
    title: "Wrong argument count (same file)",
    summary: "A function in the same file is called with the wrong number of arguments.",
  },
  B4: {
    code: "B4",
    title: "Missing import or module",
    summary:
      "An imported module could not be resolved in the project, stdlib, manifests, or Python environment.",
  },
  B5: {
    code: "B5",
    title: "Unreachable code after terminator",
    summary: "Code appears after a return/raise/break/continue statement and can never execute.",
  },
  B6: {
    code: "B6",
    title: "Possible division by zero",
    summary: "A literal zero denominator was detected in a division or modulo expression.",
  },
  SYNTAX: {
    code: "SYNTAX",
    title: "Syntax error",
    summary: "The file failed to parse into a valid syntax tree.",
  },
  F1: {
    code: "F1",
    title: "Outdated, deprecated, or EOL dependency",
    summary:
      "A dependency actually used in code is outdated, deprecated, or past end-of-life and poses a future-error risk.",
  },
};

export function describeRule(ruleId: string, tool?: string): RuleMetadata {
  const key = (ruleId || "").toUpperCase();
  const known = RULE_CATALOG[key];
  if (known) {
    return known;
  }
  const sourceLabel = tool ? tool : "External analyzer";
  return {
    code: ruleId || "UNKNOWN",
    title: `${sourceLabel}: ${ruleId || "rule"}`,
    summary: `Reported by ${sourceLabel}. Hover the diagnostic or open the Results Dashboard for full details and suggested fix.`,
  };
}

export function formatRuleLabel(ruleId: string, tool?: string): string {
  const meta = describeRule(ruleId, tool);
  if (RULE_CATALOG[(ruleId || "").toUpperCase()]) {
    return `${meta.title} (${meta.code})`;
  }
  return meta.code;
}
