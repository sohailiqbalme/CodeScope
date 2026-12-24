import * as assert from "assert";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as vscode from "vscode";
import { defaultSettings } from "../../config";
import { detectEngineInvocation, runDoctor, runScanPath } from "../../engine";

suite("CodeScope Extension Integration", () => {
  test("extension activates and registers commands", async () => {
    const ext = vscode.extensions.getExtension("PUBLISHER_ID_TODO.codescope-project-analyzer");
    assert.ok(ext, "Extension should be installed in test host");
    await ext.activate();
    const commands = await vscode.commands.getCommands(true);
    for (const cmd of [
      "codescope.scanWorkspace",
      "codescope.rescan",
      "codescope.doctor",
      "codescope.openDashboard",
      "codescope.exportReport",
      "codescope.openAstView",
      "codescope.openSemanticView",
    ]) {
      assert.ok(commands.includes(cmd), `Missing command: ${cmd}`);
    }
  });

  test("runs real Python engine on fixture workspace and produces findings", async () => {
    const engineRoot = path.resolve(__dirname, "../../../..");
    const settings = { ...defaultSettings(), enginePath: engineRoot, mode: "quick" as const };
    const inv = await detectEngineInvocation(settings, engineRoot);
    const doctor = await runDoctor(inv);
    assert.equal(doctor.engine.ok, true);

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "codescope-int-"));
    try {
      fs.writeFileSync(
        path.join(tmp, "sample.py"),
        "import os\n\ndef hello():\n    return unknown_symbol()\n",
        "utf-8"
      );
      const res = await runScanPath(inv, tmp, { mode: "quick" });
      assert.ok(res.summary.total >= 1, "Expected at least one finding in fixture workspace");
      assert.ok(res.findings.some((f) => f.file === "sample.py"));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
