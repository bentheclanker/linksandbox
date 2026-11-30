import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

export const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export async function runAutomation(steps, { width = 1440, height = 900, extraArgs = [] } = {}) {
  const userData = fs.mkdtempSync(path.join(os.tmpdir(), "linksandbox-auto-"));
  const autoFile = path.join(userData, "automation.json");
  fs.writeFileSync(autoFile, JSON.stringify(steps));
  const electron = path.join(root, "node_modules", ".bin", "electron");
  const args = [
    "-a", "-s", `-screen 0 ${width}x${height}x24`, electron, root,
    `--user-data=${userData}`, `--automation=${autoFile}`, `--width=${width}`, `--height=${height}`,
    "--no-sandbox", "--disable-gpu-sandbox",
    ...extraArgs,
  ];
  const r = await new Promise((resolve) => {
    const p = spawn("xvfb-run", args, { cwd: root });
    let stdout = "", stderr = "";
    p.stdout.on("data", (d) => (stdout += d));
    p.stderr.on("data", (d) => (stderr += d));
    const t = setTimeout(() => p.kill("SIGKILL"), 180000);
    p.on("close", (status) => {
      clearTimeout(t);
      resolve({ status, stdout, stderr });
    });
  });
  fs.rmSync(userData, { recursive: true, force: true });
  const lines = (r.stdout || "").split("\n").filter((l) => l.startsWith("[linksandbox]"));
  const errors = lines.filter((l) => /automation failed|renderer error/.test(l));
  return { status: r.status, lines, errors, stderr: r.stderr || "", stdout: r.stdout || "" };
}
