import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import {
  addBaselineEntry,
  emptyBaseline,
  findBaselineEntry,
  loadBaseline,
  removeBaselineEntry,
  saveBaseline,
} from "../../baseline";
import { isContextCappedMessage, meetsSeverityThreshold, normalizeSettings } from "../../config";
import { filterFindingsForProblems, findingToPlainDiagnostic } from "../../diagnostics";
import { EngineError, parseJsonOutput } from "../../engine";
import {
  platformInstallKey,
  resolveWorkspaceFile,
  toPosixRelPath,
  venvPythonCandidate,
} from "../../paths";
import { describeRule, formatRuleLabel } from "../../rulesInfo";
import { Finding } from "../../types";

const sampleFinding: Finding = {
  index: 0,
  tool: "codescope",
  rule_id: "R1",
  category: "error",
  severity: "High",
  file: "src/app.py",
  line: 12,
  col: 4,
  message: "Undefined function 'missing_fn'.",
  fix: "Define missing_fn or import it.",
  safe_fix: false,
  status: "open",
};

describe("paths (cross-platform)", () => {
  it("normalizes Windows backslashes and leading ./", () => {
    assert.equal(toPosixRelPath(".\\src\\utils\\helper.py"), "src/utils/helper.py");
    assert.equal(toPosixRelPath("./a/b.ts"), "a/b.ts");
  });

  it("blocks path traversal escapes", () => {
    const root = path.join(os.tmpdir(), "cs-ws");
    assert.equal(resolveWorkspaceFile(root, "../outside.py"), null);
    assert.equal(resolveWorkspaceFile(root, "/etc/passwd"), null);
    assert.ok(resolveWorkspaceFile(root, "src/ok.py")?.endsWith(path.join("src", "ok.py")));
  });

  it("builds platform-correct venv Python paths", () => {
    assert.ok(
      venvPythonCandidate("/repo", "win32").endsWith(path.join(".venv", "Scripts", "python.exe"))
    );
    assert.ok(venvPythonCandidate("/repo", "linux").endsWith(path.join(".venv", "bin", "python")));
    assert.equal(platformInstallKey("win32"), "windows");
    assert.equal(platformInstallKey("darwin"), "macos");
    assert.equal(platformInstallKey("linux"), "linux");
  });
});

describe("config & severity threshold", () => {
  it("normalizes settings safely", () => {
    const s = normalizeSettings({
      mode: "invalid" as never,
      severityThreshold: "bad" as never,
      scanTimeoutSeconds: 5,
      excludedFolders: [" generated ", ""],
    });
    assert.equal(s.mode, "standard");
    assert.equal(s.severityThreshold, "Low");
    assert.equal(s.scanTimeoutSeconds, 1200);
    assert.deepEqual(s.excludedFolders, ["generated"]);
  });

  it("evaluates severity thresholds correctly", () => {
    assert.equal(meetsSeverityThreshold("Critical", "High"), true);
    assert.equal(meetsSeverityThreshold("Medium", "High"), false);
    assert.equal(meetsSeverityThreshold("Low", "Low"), true);
  });

  it("detects context-capped messages truthfully", () => {
    assert.equal(isContextCappedMessage("Issue [test-context: severity capped at Low]"), true);
    assert.equal(isContextCappedMessage("Issue [dev dependency: severity ceiling Medium]"), true);
    assert.equal(isContextCappedMessage("Undefined function foo"), false);
  });
});

describe("diagnostics mapping & rule labels", () => {
  it("maps Critical/High->Error, Medium->Warning, Low->Info", () => {
    assert.equal(
      findingToPlainDiagnostic({ ...sampleFinding, severity: "Critical" }).severityCode,
      0
    );
    assert.equal(findingToPlainDiagnostic({ ...sampleFinding, severity: "High" }).severityCode, 0);
    assert.equal(
      findingToPlainDiagnostic({ ...sampleFinding, severity: "Medium" }).severityCode,
      1
    );
    assert.equal(findingToPlainDiagnostic({ ...sampleFinding, severity: "Low" }).severityCode, 2);
  });

  it("uses clear rule names and 0-based line numbers", () => {
    const d = findingToPlainDiagnostic(sampleFinding);
    assert.equal(d.source, "CodeScope");
    assert.equal(d.line, 11);
    assert.equal(d.col, 4);
    assert.ok(d.message.includes("Undefined function or variable (cross-file) (R1)"));
    assert.equal(describeRule("R1").proposalRef, "Proposal R2");
    assert.equal(formatRuleLabel("F401", "ruff"), "F401");
  });

  it("filters Problems panel by threshold, context cap, and baseline", () => {
    const capped: Finding = {
      ...sampleFinding,
      severity: "Low",
      message: "Secret in test [test-context: severity capped at Low]",
    };
    const out = filterFindingsForProblems([sampleFinding, capped], "Low", false, () => false);
    assert.equal(out.length, 1);
    assert.equal(out[0].rule_id, "R1");
  });
});

describe("JSON contract parser", () => {
  it("parses valid stdout JSON", () => {
    const doc = parseJsonOutput<{ ok: boolean }>('{"ok":true}\n', "", 0);
    assert.equal(doc.ok, true);
  });

  it("throws EngineError on structured non-zero error", () => {
    assert.throws(
      () =>
        parseJsonOutput(
          JSON.stringify({ error: "path_not_found", detail: "Missing", what_to_do: "Fix path" }),
          "",
          2
        ),
      (err: unknown) =>
        err instanceof EngineError &&
        err.structured.error === "path_not_found" &&
        err.exitCode === 2
    );
  });

  it("throws EngineError on empty or malformed output", () => {
    assert.throws(() => parseJsonOutput("", "boom", 1), EngineError);
    assert.throws(() => parseJsonOutput("not-json", "", 0), EngineError);
  });
});

describe("baseline suppression store", () => {
  it("persists accepted findings with reasons and restores them", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "codescope-bl-"));
    try {
      let bl = emptyBaseline();
      bl = addBaselineEntry(bl, sampleFinding, "External API callback");
      saveBaseline(tmp, bl);
      const reloaded = loadBaseline(tmp);
      assert.equal(reloaded.entries.length, 1);
      const found = findBaselineEntry(reloaded, sampleFinding);
      assert.ok(found);
      assert.equal(found.reason, "External API callback");
      const restored = removeBaselineEntry(reloaded, found.key);
      assert.equal(restored.entries.length, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
