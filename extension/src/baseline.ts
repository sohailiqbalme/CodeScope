import * as fs from "fs";
import * as path from "path";
import { toPosixRelPath } from "./paths";
import { BaselineEntry, BaselineFile, Finding } from "./types";

export const BASELINE_REL_PATH = path.join(".codescope", "baseline.json");

/**
 * Stable finding key (line-independent so minor edits do not silently lose suppressions).
 * Matches the engine's fixer.rescan_compare identity model.
 */
export function findingBaselineKey(finding: Pick<Finding, "file" | "rule_id" | "message">): string {
  const file = toPosixRelPath(finding.file || "");
  const rule = (finding.rule_id || "").trim();
  const msg = (finding.message || "").trim().toLowerCase().slice(0, 200);
  return `${file}\u001f${rule}\u001f${msg}`;
}

export function emptyBaseline(): BaselineFile {
  return { version: 1, entries: [] };
}

export function loadBaseline(workspaceRoot: string): BaselineFile {
  const filePath = path.join(workspaceRoot, BASELINE_REL_PATH);
  if (!fs.existsSync(filePath)) {
    return emptyBaseline();
  }
  try {
    const raw = JSON.parse(fs.readFileSync(filePath, "utf-8")) as Partial<BaselineFile>;
    const entries = Array.isArray(raw.entries)
      ? raw.entries.filter((e): e is BaselineEntry =>
          Boolean(e && typeof e.key === "string" && typeof e.reason === "string")
        )
      : [];
    return { version: 1, entries };
  } catch {
    return emptyBaseline();
  }
}

export function saveBaseline(workspaceRoot: string, baseline: BaselineFile): string {
  const filePath = path.join(workspaceRoot, BASELINE_REL_PATH);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(baseline, null, 2) + "\n", "utf-8");
  return filePath;
}

export function findBaselineEntry(
  baseline: BaselineFile,
  finding: Finding
): BaselineEntry | undefined {
  const key = findingBaselineKey(finding);
  return baseline.entries.find((e) => e.key === key);
}

export function addBaselineEntry(
  baseline: BaselineFile,
  finding: Finding,
  reason: string
): BaselineFile {
  const key = findingBaselineKey(finding);
  const filtered = baseline.entries.filter((e) => e.key !== key);
  const entry: BaselineEntry = {
    key,
    file: toPosixRelPath(finding.file),
    rule_id: finding.rule_id,
    tool: finding.tool,
    message_snippet: (finding.message || "").slice(0, 140),
    reason: reason.trim() || "Accepted by developer",
    accepted_at: new Date().toISOString(),
  };
  return { version: 1, entries: [...filtered, entry] };
}

export function removeBaselineEntry(baseline: BaselineFile, key: string): BaselineFile {
  return {
    version: 1,
    entries: baseline.entries.filter((e) => e.key !== key),
  };
}
