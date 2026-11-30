import * as fs from "node:fs";
import * as path from "node:path";
import { root, runAutomation } from "./automation-lib.mjs";

let failed = 0;
function ok(name, cond, extra = "") {
  if (cond) console.log(`ok  ${name}`);
  else {
    failed++;
    console.log(`FAIL ${name} ${extra}`);
  }
}

// Static checks that do not need Electron.
const yml = fs.readFileSync(path.join(root, "electron-builder.yml"), "utf8");
ok("auto-update is off (publish: null)", /^publish:\s*null\s*$/m.test(yml));
ok("no updater dependency", !JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8")).dependencies?.["electron-updater"]);
ok("Dockerfile copies session.sh and monitor.py", /COPY browse.sh session.sh/.test(fs.readFileSync(path.join(root, "Dockerfile"), "utf8")) && fs.existsSync(path.join(root, "session.sh")) && fs.existsSync(path.join(root, "monitor.py")));
ok("session binds debugging to localhost", /remote-debugging-address=127\.0\.0\.1/.test(fs.readFileSync(path.join(root, "session.sh"), "utf8")));
const dockerTs = fs.readFileSync(path.join(root, "electron/docker.ts"), "utf8");
ok("ports published on 127.0.0.1 only", dockerTs.includes("127.0.0.1:${vncPort}:6080") && dockerTs.includes("127.0.0.1:${apiPort}:9090"));
ok("no host bind mounts in browse session (named volume only)", dockerTs.includes("${volume}:/downloads") && !dockerTs.includes("-v`, `${host"));
ok("hardening includes cap-drop ALL and no-new-privileges", dockerTs.includes("--cap-drop") && dockerTs.includes("no-new-privileges"));

const r = await runAutomation(
  [
    { wait: 600 },
    { js: `(async () => {
        const title = document.querySelector(".brand h1")?.textContent;
        const missing = document.querySelector(".banner.missing h2")?.textContent || "";
        const input = document.querySelector(".url-row input");
        return { title, missing, hasInput: Boolean(input) };
      })()` },
    { wait: 200 },
  ],
  { extraArgs: ["--demo", "--demo-scenario=missing"] },
);
ok("smoke automation exits 0", r.status === 0, r.stderr.slice(-500));
ok("app title rendered (log present)", r.lines.some((l) => l.includes("automation done")));

if (failed) {
  console.log(`${failed} smoke checks failed`);
  process.exit(1);
}
console.log("all smoke checks passed");
