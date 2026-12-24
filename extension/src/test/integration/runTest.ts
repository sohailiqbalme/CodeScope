import * as fs from "fs";
import * as path from "path";
import { downloadAndUnzipVSCode, runTests } from "@vscode/test-electron";

async function main(): Promise<void> {
  const extensionDevelopmentPath = path.resolve(__dirname, "../../..");
  const extensionTestsPath = path.resolve(__dirname, "./index");
  const fixtureWorkspace = path.resolve(extensionDevelopmentPath, "..", "samples", "sample-python");

  let vscodeExecutablePath = await downloadAndUnzipVSCode("stable");
  // VS Code >= 1.15x on macOS renamed the bundle binary from Electron to Code.
  if (process.platform === "darwin" && !fs.existsSync(vscodeExecutablePath)) {
    const codeBin = vscodeExecutablePath.replace(/\/Electron$/, "/Code");
    if (fs.existsSync(codeBin)) {
      vscodeExecutablePath = codeBin;
    }
  }

  await runTests({
    vscodeExecutablePath,
    extensionDevelopmentPath,
    extensionTestsPath,
    launchArgs: [fixtureWorkspace, "--disable-gpu"],
  });
}

main().catch((err) => {
  console.error("Integration tests failed:", err);
  process.exit(1);
});
