import { CodeScopeSettings, ScanMode, Severity } from "./types";

const SEVERITY_RANK: Record<Severity, number> = {
  Critical: 3,
  High: 2,
  Medium: 1,
  Low: 0,
};

export function severityRank(severity: string): number {
  if (severity in SEVERITY_RANK) {
    return SEVERITY_RANK[severity as Severity];
  }
  return 0;
}

export function meetsSeverityThreshold(severity: string, threshold: Severity): boolean {
  return severityRank(severity) >= severityRank(threshold);
}

export function isContextCappedMessage(message: string): boolean {
  const lower = (message || "").toLowerCase();
  return (
    lower.includes("severity capped at") ||
    lower.includes("severity ceiling") ||
    lower.includes("-context:")
  );
}

export function validateScanMode(raw: unknown): ScanMode {
  if (raw === "quick" || raw === "standard" || raw === "deep") {
    return raw;
  }
  return "standard";
}

export function validateSeverity(raw: unknown): Severity {
  if (raw === "Critical" || raw === "High" || raw === "Medium" || raw === "Low") {
    return raw;
  }
  return "Low";
}

export function defaultSettings(): CodeScopeSettings {
  return {
    mode: "standard",
    pythonPath: "",
    enginePath: "",
    runOnSave: false,
    excludedFolders: [],
    severityThreshold: "Low",
    showContextCapped: true,
    scanTimeoutSeconds: 1200,
  };
}

export function normalizeSettings(input: Partial<CodeScopeSettings>): CodeScopeSettings {
  const base = defaultSettings();
  const excluded = Array.isArray(input.excludedFolders)
    ? input.excludedFolders.map((s) => String(s).trim()).filter(Boolean)
    : [];
  const timeout =
    typeof input.scanTimeoutSeconds === "number" &&
    Number.isFinite(input.scanTimeoutSeconds) &&
    input.scanTimeoutSeconds >= 30
      ? Math.min(3600, Math.round(input.scanTimeoutSeconds))
      : base.scanTimeoutSeconds;
  return {
    mode: validateScanMode(input.mode),
    pythonPath: typeof input.pythonPath === "string" ? input.pythonPath.trim() : "",
    enginePath: typeof input.enginePath === "string" ? input.enginePath.trim() : "",
    runOnSave: Boolean(input.runOnSave),
    excludedFolders: excluded,
    severityThreshold: validateSeverity(input.severityThreshold),
    showContextCapped: input.showContextCapped !== false,
    scanTimeoutSeconds: timeout,
  };
}
