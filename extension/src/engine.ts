import { spawn, ChildProcess } from "child_process";
import * as fs from "fs";
import * as path from "path";
import { isEngineRoot, resolvePythonCandidates } from "./paths";
import {
  AstResult,
  CodeScopeSettings,
  DoctorReport,
  FixApplyResult,
  FixProposeResult,
  FixVerifyResult,
  ProgressEvent,
  ScanMode,
  ScanResult,
  SemanticResult,
  StructuredError,
} from "./types";

export class EngineError extends Error {
  public readonly structured: StructuredError;
  public readonly exitCode: number | null;

  constructor(structured: StructuredError, exitCode: number | null = null) {
    super(`${structured.error}: ${structured.detail}`);
    this.name = "EngineError";
    this.structured = structured;
    this.exitCode = exitCode;
  }
}

export interface RunningProcessHandle {
  cancel(): void;
  readonly cancelled: boolean;
}

/** Kill a child process and its entire descendant tree cross-platform. */
export function killProcessTree(proc: ChildProcess): void {
  if (!proc.pid || proc.exitCode !== null || proc.killed) {
    return;
  }
  try {
    if (process.platform === "win32") {
      spawn("taskkill", ["/PID", String(proc.pid), "/T", "/F"], {
        stdio: "ignore",
        windowsHide: true,
      });
    } else {
      // Spawned with detached: true so -pid kills the entire process group.
      process.kill(-proc.pid, "SIGTERM");
      setTimeout(() => {
        try {
          if (proc.pid && proc.exitCode === null) {
            process.kill(-proc.pid, "SIGKILL");
          }
        } catch {
          // Process already exited.
        }
      }, 2500);
    }
  } catch {
    try {
      proc.kill("SIGKILL");
    } catch {
      // Ignore already-exited errors.
    }
  }
}

/** Parse one JSON document from engine stdout, throwing EngineError on malformed output. */
export function parseJsonOutput<T>(rawStdout: string, stderr: string, exitCode: number | null): T {
  const trimmed = (rawStdout || "").trim();
  if (!trimmed) {
    throw new EngineError(
      {
        error: "empty_engine_output",
        detail:
          stderr.trim() ||
          `CodeScope exited with code ${exitCode ?? "unknown"} and produced no output.`,
        what_to_do:
          "Run 'CodeScope: Check Prerequisites (Doctor)' to verify Python and the CodeScope package.",
      },
      exitCode
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new EngineError(
      {
        error: "invalid_engine_json",
        detail: `Expected JSON from CodeScope, got: ${trimmed.slice(0, 300)}`,
        what_to_do: "Check your Python interpreter and CodeScope engine version in Doctor.",
      },
      exitCode
    );
  }
  if (
    parsed &&
    typeof parsed === "object" &&
    "error" in parsed &&
    "detail" in parsed &&
    "what_to_do" in parsed &&
    exitCode !== 0
  ) {
    throw new EngineError(parsed as StructuredError, exitCode);
  }
  if (exitCode !== 0) {
    throw new EngineError(
      {
        error: "engine_nonzero_exit",
        detail: stderr.trim() || `CodeScope exited with code ${exitCode}.`,
        what_to_do:
          "Run 'CodeScope: Check Prerequisites (Doctor)' and inspect the CodeScope output channel.",
      },
      exitCode
    );
  }
  return parsed as T;
}

export function resolveEngineRoot(
  settings: CodeScopeSettings,
  workspaceRoot?: string
): string | undefined {
  const candidates = [
    settings.enginePath,
    workspaceRoot || "",
    workspaceRoot ? path.dirname(workspaceRoot) : "",
  ];
  for (const c of candidates) {
    if (c && isEngineRoot(c)) {
      return path.resolve(c);
    }
  }
  return undefined;
}

export interface EngineInvocation {
  python: string;
  env: NodeJS.ProcessEnv;
  engineRoot?: string;
}

export function buildEngineEnv(engineRoot?: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PYTHONUTF8: "1",
    PYTHONIOENCODING: "utf-8",
  };
  if (engineRoot) {
    const existing = env.PYTHONPATH || "";
    env.PYTHONPATH = existing ? `${engineRoot}${path.delimiter}${existing}` : engineRoot;
  }
  return env;
}

/** Verify which Python candidate can actually import `codescope.cli_contract`. */
export async function detectEngineInvocation(
  settings: CodeScopeSettings,
  workspaceRoot?: string
): Promise<EngineInvocation> {
  const engineRoot = resolveEngineRoot(settings, workspaceRoot);
  const env = buildEngineEnv(engineRoot);
  const candidates = resolvePythonCandidates(
    settings.pythonPath,
    engineRoot || settings.enginePath,
    workspaceRoot
  );

  for (const python of candidates) {
    // If candidate is an absolute path that doesn't exist, skip quickly.
    if (path.isAbsolute(python) && !fs.existsSync(python)) {
      continue;
    }
    const ok = await probePythonForCodeScope(python, env);
    if (ok) {
      return { python, env, engineRoot };
    }
  }

  throw new EngineError({
    error: "python_or_engine_missing",
    detail:
      "Could not find Python 3.12+ with the CodeScope engine installed. " +
      `Tried: ${candidates.join(", ")}.`,
    what_to_do:
      "Install Python 3.12+ and CodeScope (pip install -r requirements.txt), " +
      "or set 'codescope.pythonPath' and 'codescope.enginePath' in VS Code Settings.",
  });
}

function probePythonForCodeScope(python: string, env: NodeJS.ProcessEnv): Promise<boolean> {
  return new Promise((resolve) => {
    const args =
      python === "py"
        ? ["-3.12", "-c", "import codescope.cli_contract"]
        : ["-c", "import codescope.cli_contract"];
    let done = false;
    const finish = (val: boolean) => {
      if (!done) {
        done = true;
        resolve(val);
      }
    };
    let proc: ChildProcess;
    try {
      proc = spawn(python, args, { env, windowsHide: true, stdio: "ignore" });
    } catch {
      finish(false);
      return;
    }
    const timer = setTimeout(() => {
      killProcessTree(proc);
      finish(false);
    }, 5000);
    proc.on("error", () => {
      clearTimeout(timer);
      finish(false);
    });
    proc.on("close", (code) => {
      clearTimeout(timer);
      finish(code === 0);
    });
  });
}

function runEngineCommand<T>(
  inv: EngineInvocation,
  subArgs: string[],
  options: {
    timeoutSeconds?: number;
    onProgress?: (ev: ProgressEvent) => void;
    onHandle?: (handle: RunningProcessHandle) => void;
    currentStageRef?: () => string;
  } = {}
): Promise<T> {
  const baseArgs = inv.python === "py" ? ["-3.12", "-m", "codescope"] : ["-m", "codescope"];
  const args = [...baseArgs, ...subArgs];
  const timeoutMs = (options.timeoutSeconds ?? 1200) * 1000;

  return new Promise<T>((resolve, reject) => {
    let stdout = "";
    let stderr = "";
    let stderrBuf = "";
    let cancelled = false;
    let timedOut = false;

    let proc: ChildProcess;
    try {
      proc = spawn(inv.python, args, {
        env: inv.env,
        cwd: inv.engineRoot || undefined,
        detached: process.platform !== "win32",
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (err) {
      reject(
        new EngineError({
          error: "spawn_failed",
          detail: `Failed to launch Python engine (${inv.python}): ${String(err)}`,
          what_to_do: "Verify 'codescope.pythonPath' points to a valid Python 3.12+ executable.",
        })
      );
      return;
    }

    const handle: RunningProcessHandle = {
      cancel() {
        if (!cancelled) {
          cancelled = true;
          killProcessTree(proc);
        }
      },
      get cancelled() {
        return cancelled;
      },
    };
    options.onHandle?.(handle);

    const timer = setTimeout(() => {
      timedOut = true;
      killProcessTree(proc);
    }, timeoutMs);

    proc.stdout?.setEncoding("utf-8");
    proc.stderr?.setEncoding("utf-8");
    proc.stdout?.on("data", (chunk: string) => {
      stdout += chunk;
    });
    proc.stderr?.on("data", (chunk: string) => {
      stderrBuf += chunk;
      const lines = stderrBuf.split(/\r?\n/);
      stderrBuf = lines.pop() ?? "";
      for (const line of lines) {
        const t = line.trim();
        if (!t) {
          continue;
        }
        if (options.onProgress && t.startsWith("{")) {
          try {
            const ev = JSON.parse(t) as ProgressEvent;
            if (ev && ev.type === "codescope_progress") {
              options.onProgress(ev);
              continue;
            }
          } catch {
            // Fall through to raw stderr capture.
          }
        }
        stderr += line + "\n";
      }
    });

    proc.on("error", (err) => {
      clearTimeout(timer);
      reject(
        new EngineError({
          error: "engine_process_error",
          detail: String(err),
          what_to_do: "Run 'CodeScope: Check Prerequisites (Doctor)' to check your Python setup.",
        })
      );
    });

    proc.on("close", (code) => {
      clearTimeout(timer);
      if (stderrBuf.trim()) {
        stderr += stderrBuf;
      }
      if (cancelled) {
        reject(
          new EngineError(
            {
              error: "scan_cancelled",
              detail: `Scan was cancelled during stage '${options.currentStageRef?.() || "running"}'.`,
              what_to_do: "Run 'CodeScope: Scan Workspace' whenever you are ready.",
            },
            code
          )
        );
        return;
      }
      if (timedOut) {
        reject(
          new EngineError(
            {
              error: "scan_timeout",
              detail: `Scan exceeded the ${Math.round(timeoutMs / 1000)}s limit during stage '${options.currentStageRef?.() || "running"}'.`,
              what_to_do:
                "Try Quick mode, exclude large generated folders, or increase 'codescope.scanTimeoutSeconds'.",
            },
            code
          )
        );
        return;
      }
      try {
        resolve(parseJsonOutput<T>(stdout, stderr, code));
      } catch (err) {
        reject(err);
      }
    });
  });
}

export async function runDoctor(inv: EngineInvocation): Promise<DoctorReport> {
  return runEngineCommand<DoctorReport>(inv, ["doctor", "--format", "json"], {
    timeoutSeconds: 60,
  });
}

export async function runScanPath(
  inv: EngineInvocation,
  targetPath: string,
  options: {
    mode: ScanMode;
    excludedFolders?: string[];
    noCache?: boolean;
    timeoutSeconds?: number;
    onProgress?: (ev: ProgressEvent) => void;
    onHandle?: (handle: RunningProcessHandle) => void;
  }
): Promise<ScanResult> {
  const args = [
    "scan-path",
    targetPath,
    "--format",
    "json",
    "--mode",
    options.mode,
    "--progress",
    "jsonl",
  ];
  if (options.noCache) {
    args.push("--no-cache");
  }
  if (options.excludedFolders && options.excludedFolders.length > 0) {
    args.push("--exclude", options.excludedFolders.join(","));
  }
  let stage = "discovery";
  return runEngineCommand<ScanResult>(inv, args, {
    timeoutSeconds: options.timeoutSeconds ?? 1200,
    onHandle: options.onHandle,
    currentStageRef: () => stage,
    onProgress: (ev) => {
      if (ev.stage) {
        stage = ev.stage;
      }
      options.onProgress?.(ev);
    },
  });
}

export async function runFixPropose(
  inv: EngineInvocation,
  dbPath: string,
  scanId: number,
  findingIndex: number,
  workDir: string
): Promise<FixProposeResult> {
  return runEngineCommand<FixProposeResult>(
    inv,
    [
      "fix",
      "propose",
      "--scan",
      String(scanId),
      "--finding",
      String(findingIndex),
      "--db",
      dbPath,
      "--work-dir",
      workDir,
      "--format",
      "json",
    ],
    { timeoutSeconds: 60 }
  );
}

export async function runFixApply(
  inv: EngineInvocation,
  dbPath: string,
  scanId: number,
  findingIndex: number,
  workDir: string
): Promise<FixApplyResult> {
  return runEngineCommand<FixApplyResult>(
    inv,
    [
      "fix",
      "apply",
      "--scan",
      String(scanId),
      "--finding",
      String(findingIndex),
      "--db",
      dbPath,
      "--work-dir",
      workDir,
      "--format",
      "json",
    ],
    { timeoutSeconds: 60 }
  );
}

export async function runFixVerify(
  inv: EngineInvocation,
  dbPath: string,
  scanId: number,
  findingIndex: number,
  workDir: string,
  mode?: ScanMode
): Promise<FixVerifyResult> {
  const args = [
    "fix",
    "verify",
    "--scan",
    String(scanId),
    "--finding",
    String(findingIndex),
    "--db",
    dbPath,
    "--work-dir",
    workDir,
    "--format",
    "json",
  ];
  if (mode) {
    args.push("--mode", mode);
  }
  return runEngineCommand<FixVerifyResult>(inv, args, { timeoutSeconds: 300 });
}

export async function runAst(
  inv: EngineInvocation,
  workspaceRoot: string,
  relFile: string
): Promise<AstResult> {
  return runEngineCommand<AstResult>(inv, ["ast", workspaceRoot, relFile, "--format", "json"], {
    timeoutSeconds: 60,
  });
}

export async function runSemantic(
  inv: EngineInvocation,
  workspaceRoot: string,
  dbPath?: string,
  scanId?: number
): Promise<SemanticResult> {
  const args = ["semantic", workspaceRoot, "--format", "json"];
  if (dbPath && scanId !== undefined) {
    args.push("--db", dbPath, "--scan", String(scanId));
  }
  return runEngineCommand<SemanticResult>(inv, args, { timeoutSeconds: 120 });
}

export async function runExport(
  inv: EngineInvocation,
  dbPath: string,
  scanId: number,
  format: "json" | "csv" | "markdown" | "pdf",
  outputPath: string,
  filters?: { severity?: string; tool?: string; rule?: string; search?: string }
): Promise<{ ok: boolean; path: string; format: string; findings_count: number; bytes: number }> {
  const args = [
    "export",
    "--scan",
    String(scanId),
    "--db",
    dbPath,
    "--format",
    format,
    "--output",
    outputPath,
  ];
  if (filters?.severity) {
    args.push("--severity", filters.severity);
  }
  if (filters?.tool) {
    args.push("--tool", filters.tool);
  }
  if (filters?.rule) {
    args.push("--rule", filters.rule);
  }
  if (filters?.search) {
    args.push("--search", filters.search);
  }
  return runEngineCommand(inv, args, { timeoutSeconds: 60 });
}
