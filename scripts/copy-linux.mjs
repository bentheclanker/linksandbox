import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const rel = path.join(root, "release");
if (fs.existsSync(path.join(rel, "latest.yml")) || fs.existsSync(path.join(rel, "latest-linux.yml"))) {
  throw new Error("latest.yml was generated, but auto-update must stay off while the repo is private.");
}
const out = path.join(root, "dist-linux");
fs.mkdirSync(out, { recursive: true });
const wanted = fs.readdirSync(rel).filter((f) => /^LinkSandbox-.*-x64\.(AppImage|deb)$/.test(f));
if (!wanted.length) throw new Error("No Linux packages in release/");
for (const f of wanted) {
  fs.copyFileSync(path.join(rel, f), path.join(out, f));
  console.log(`dist-linux/${f}  ${(fs.statSync(path.join(out, f)).size / 1048576).toFixed(1)} MB`);
}
