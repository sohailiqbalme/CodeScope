import * as fs from "fs";
import * as path from "path";

export type PlatformKind = "win32" | "darwin" | "linux";

/** Normalize any filesystem path to POSIX forward slashes without leading "./". */
export function toPosixRelPath(raw: string): string {
  let out = (raw || "").replace(/\\/g, "/");
  while (out.startsWith("./")) {
    out = out.slice(2);
  }
  return out;
}

/** Resolve a workspace-relative POSIX path to a native OS absolute path safely. */
export function resolveWorkspaceFile(workspaceRoot: string, relPath: string): string | null {
  if (!relPath || relPath.startsWith("/") || relPath.startsWith("\\")) {
    return null;
  }
  const norm = toPosixRelPath(relPath);
  const parts = norm.split("/");
  if (parts.some((p) => p === "..")) {
    return null;
  }
  const rootResolved = path.resolve(workspaceRoot);
  const full = path.resolve(rootResolved, ...parts);
  const rootWithSep = rootResolved.endsWith(path.sep) ? rootResolved : rootResolved + path.sep;
  if (full !== rootResolved && !full.startsWith(rootWithSep)) {
    return null;
  }
  return full;
}

/** Return the virtualenv Python executable path inside *baseDir* for the given platform. */
export function venvPythonCandidate(
  baseDir: string,
  platform: NodeJS.Platform = process.platform
): string {
  if (platform === "win32") {
    return path.join(baseDir, ".venv", "Scripts", "python.exe");
  }
  return path.join(baseDir, ".venv", "bin", "python");
}

/** Detect whether *dir* looks like a valid CodeScope engine repository root. */
export function isEngineRoot(dir: string): boolean {
  if (!dir) {
    return false;
  }
  try {
    return (
      fs.statSync(path.join(dir, "codescope", "__main__.py")).isFile() &&
      fs.statSync(path.join(dir, "codescope", "cli_contract.py")).isFile()
    );
  } catch {
    return false;
  }
}

/**
 * Resolve the Python executable and optional PYTHONPATH engine root.
 * Search order:
 *   1. User-configured `codescope.pythonPath`
 *   2. `.venv` inside `enginePath` or workspace root (or parent of workspace)
 *   3. `python3` / `python` on PATH
 */
export function resolvePythonCandidates(
  configuredPython: string,
  configuredEngine: string,
  workspaceRoot?: string,
  platform: NodeJS.Platform = process.platform
): string[] {
  const candidates: string[] = [];
  if (configuredPython.trim()) {
    candidates.push(configuredPython.trim());
  }
  const bases = [configuredEngine, workspaceRoot, workspaceRoot ? path.dirname(workspaceRoot) : ""];
  for (const base of bases) {
    if (!base) {
      continue;
    }
    const venvPy = venvPythonCandidate(base, platform);
    if (!candidates.includes(venvPy) && fs.existsSync(venvPy)) {
      candidates.push(venvPy);
    }
  }
  if (platform === "win32") {
    candidates.push("py", "python", "python3");
  } else {
    candidates.push("python3", "python");
  }
  return candidates;
}

/** Map NodeJS.Platform to doctor's install key. */
export function platformInstallKey(
  platform: NodeJS.Platform = process.platform
): "windows" | "macos" | "linux" {
  if (platform === "win32") {
    return "windows";
  }
  if (platform === "darwin") {
    return "macos";
  }
  return "linux";
}
