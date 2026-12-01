import * as fs from "node:fs";
import * as path from "node:path";
import { root, runAutomation } from "./automation-lib.mjs";

const outDir = path.join(root, "screenshots");
fs.mkdirSync(outDir, { recursive: true });
const shot = (n) => path.join(outDir, n);

function check(label, result) {
  if (result.status !== 0 || result.errors.length) {
    console.error(label, result.status, result.errors, result.stderr.slice(-2000));
    throw new Error(`${label} failed`);
  }
  console.log(label, "ok", result.lines.join(" | "));
}

const openJs = (url) => `(async () => {
  await window.__ls.open(${JSON.stringify(url)});
  await new Promise((r) => setTimeout(r, 500));
})()`;

check("01 enable virt", await runAutomation(
  [{ wait: 800, shot: shot("01-enable-virtualisation.png") }],
  { extraArgs: ["--demo", "--demo-scenario=slow"] },
));

check("02 ready", await runAutomation(
  [{ wait: 800, shot: shot("02-ready-to-open.png") }],
  { extraArgs: ["--demo", "--demo-scenario=ready"] },
));

check("03 caution session", await runAutomation(
  [
    { wait: 500 },
    { js: openJs("https://en.wikipedia.org/wiki/Special:UserLogin") },
    { wait: 1100, shot: shot("03-sandbox-session.png") },
  ],
  { extraArgs: ["--demo"] },
));

check("04 dangerous download", await runAutomation(
  [
    { wait: 500 },
    { js: openJs("https://paypa1-secure-account.xyz/invoice") },
    { wait: 1000 },
    { js: `(async () => { window.__ls.showExport("dl1"); await new Promise((r) => setTimeout(r, 400)); })()` },
    { wait: 400, shot: shot("04-dangerous-download.png") },
  ],
  { extraArgs: ["--demo"] },
));

check("05 two tabs", await runAutomation(
  [
    { wait: 400 },
    { js: openJs("https://example.com/") },
    { wait: 600 },
    { js: openJs("https://en.wikipedia.org/wiki/Special:UserLogin") },
    { wait: 800, shot: shot("05-tabs.png") },
  ],
  { extraArgs: ["--demo"] },
));

for (const f of ["01-enable-virtualisation.png", "02-ready-to-open.png", "03-sandbox-session.png", "04-dangerous-download.png", "05-tabs.png"]) {
  const p = path.join(outDir, f);
  const st = fs.statSync(p);
  if (st.size < 8000) throw new Error(`${f} looks too small (${st.size} bytes)`);
  console.log(f, st.size, "bytes");
}
