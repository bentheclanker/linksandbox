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

const yml = fs.readFileSync(path.join(root, "electron-builder.yml"), "utf8");
ok("auto-update is off (publish: null)", /^publish:\s*null\s*$/m.test(yml));
ok("no updater dependency", !JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8")).dependencies?.["electron-updater"]);
ok("linux targets include AppImage and deb", /AppImage/.test(yml) && /\bdeb\b/.test(yml));
ok("guest is bundled from vendor/guest", /from: vendor\/guest/.test(yml));
ok("Windows QEMU is bundled", /vendor\/qemu-win/.test(yml));
ok("Linux QEMU is bundled", /vendor\/qemu-linux/.test(yml));
ok("NSIS is one-click", /oneClick:\s*true/.test(yml));
ok("version is 0.3.0", JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8")).version === "0.3.0");
const qemuTs = fs.readFileSync(path.join(root, "electron/qemu.ts"), "utf8");
ok("hostfwd binds 127.0.0.1 only", qemuTs.includes("hostfwd=tcp:127.0.0.1:${opts.vncPort}-:6080"));
ok("assertIsolated rejects non-localhost forwards", qemuTs.includes("Host forward must bind 127.0.0.1"));
ok("no virtfs in launch args builder", /virtfs/.test(qemuTs) && qemuTs.includes('args.includes("-virtfs")'));
ok("firewall blocks the QEMU host gateway", fs.readFileSync(path.join(root, "guest/firewall.sh"), "utf8").includes("10.0.2.2"));
ok("guest has no host share instructions", !fs.readFileSync(path.join(root, "guest/guest-boot.py"), "utf8").includes("virtfs"));

const r = await runAutomation(
  [
    { wait: 700 },
    { js: `(async () => {
        const title = document.querySelector(".brand-mini")?.textContent || "";
        const banner = document.querySelector(".banner h2")?.textContent || "";
        const omnibox = document.querySelector(".omnibox input");
        return { title, banner, hasOmnibox: Boolean(omnibox) };
      })()` },
    { wait: 200 },
  ],
  { extraArgs: ["--demo", "--demo-scenario=missing"] },
);
ok("smoke automation exits 0", r.status === 0, r.stderr.slice(-500));
ok("app automation finished", r.lines.some((l) => l.includes("automation done")));

if (failed) {
  console.log(`${failed} smoke checks failed`);
  process.exit(1);
}
console.log("all smoke checks passed");
