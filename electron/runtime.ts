import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import * as https from "node:https";
import * as http from "node:http";
import { createHash } from "node:crypto";
import type { AccelKind, EngineKind, EngineState } from "../shared/types";
import {
  createCommandRunner,
  detectAccel,
  virtHint,
  type RunFn,
} from "./qemu";
import { dockerStatus, createRunner as createDockerRunner } from "./docker";
import { detectWindowsVirt } from "./virt";

export const GUEST_VERSION = "0.3.0";
export const GUEST_SHA256 = "2ea8500d42c896bb1df588454bce82349ace2f4d01d29ba86ee8f30c79ecddd3";
export const GUEST_TARBALL = `linksandbox-guest-${GUEST_VERSION}.tar.zst`;
export const GUEST_RELEASE_URL =
  `https://github.com/bentheclanker/linksandbox/releases/download/v${GUEST_VERSION}/${GUEST_TARBALL}`;

export interface GuestPaths {
  dir: string;
  image: string;
  kernel: string;
  initrd: string;
  manifest: string;
}

export interface RuntimeReady {
  status: "ready";
  message: string;
  engine: EngineKind;
  accel?: AccelKind;
  slow?: boolean;
  warning?: string;
  qemuPath?: string;
  guest?: GuestPaths;
}

const run = createCommandRunner();

export function bundledResourceDir(appPath: string, isPackaged: boolean, resourcesPath?: string): string {
  if (isPackaged && resourcesPath) return path.join(resourcesPath, "guest");
  return path.join(appPath, "vendor", "guest");
}

export function findQemuBinary(bundledDir?: string): string | null {
  const names = process.platform === "win32" ? ["qemu-system-x86_64.exe"] : ["qemu-system-x86_64"];
  const candidates: string[] = [];
  if (bundledDir) for (const n of names) candidates.push(path.join(bundledDir, n));
  if (process.platform === "win32") {
    const pf = process.env["ProgramFiles"] || "C:\\Program Files";
    const pf86 = process.env["ProgramFiles(x86)"] || "C:\\Program Files (x86)";
    candidates.push(path.join(pf, "qemu", "qemu-system-x86_64.exe"));
    candidates.push(path.join(pf86, "qemu", "qemu-system-x86_64.exe"));
  } else {
    candidates.push("/usr/bin/qemu-system-x86_64", "/usr/local/bin/qemu-system-x86_64");
  }
  for (const c of candidates) {
    if (c && fs.existsSync(c)) return c;
  }
  // PATH lookup is left to later spawn; record a bare name if `command -v` isn't trivial on Windows.
  return null;
}

export async function resolveQemuPath(bundledDir?: string, runner: RunFn = run): Promise<string | null> {
  const found = findQemuBinary(bundledDir);
  if (found) return found;
  if (process.platform !== "win32") {
    const r = await runner("sh", ["-c", "command -v qemu-system-x86_64"], { timeoutMs: 3000 });
    const p = r.stdout.trim();
    if (r.code === 0 && p) return p;
  }
  return null;
}

export function guestPaths(dir: string): GuestPaths {
  return {
    dir,
    image: path.join(dir, `linksandbox-guest-${GUEST_VERSION}.qcow2`),
    kernel: path.join(dir, "vmlinuz"),
    initrd: path.join(dir, "initramfs"),
    manifest: path.join(dir, "manifest.json"),
  };
}

export function imageIsPresent(p: GuestPaths): boolean {
  return fs.existsSync(p.image) && fs.existsSync(p.kernel) && fs.existsSync(p.initrd);
}

export function locateGuest(searchDirs: string[]): GuestPaths | null {
  for (const dir of searchDirs) {
    if (!dir) continue;
    const p = guestPaths(dir);
    if (imageIsPresent(p)) return p;
    const tar = path.join(dir, GUEST_TARBALL);
    const tarXz = path.join(dir, `linksandbox-guest-${GUEST_VERSION}.tar.xz`);
    if (fs.existsSync(tar) || fs.existsSync(tarXz)) {
      // Not extracted yet, but found.
      return { ...p, dir };
    }
  }
  return null;
}

export function findTarball(searchDirs: string[]): string | null {
  for (const dir of searchDirs) {
    if (!dir || !fs.existsSync(dir)) continue;
    for (const name of [GUEST_TARBALL, `linksandbox-guest-${GUEST_VERSION}.tar.xz`, `linksandbox-guest-${GUEST_VERSION}.tar.gz`]) {
      const p = path.join(dir, name);
      if (fs.existsSync(p)) return p;
    }
  }
  return null;
}

export async function extractGuestTarball(tarball: string, dest: string, runner: RunFn = run): Promise<GuestPaths> {
  if (path.basename(tarball) === GUEST_TARBALL) {
    const got = await sha256File(tarball);
    if (got.toLowerCase() !== GUEST_SHA256) {
      throw new Error(`Guest archive SHA-256 mismatch (got ${got}, expected ${GUEST_SHA256}). Re-download linksandbox-guest-${GUEST_VERSION}.tar.zst from the v${GUEST_VERSION} release.`);
    }
  }
  fs.mkdirSync(dest, { recursive: true });
  const lower = tarball.toLowerCase();
  let r: { code: number; stdout: string; stderr: string };
  if (lower.endsWith(".tar.zst") || lower.endsWith(".tzst")) {
    r = await runner("tar", ["-I", "zstd", "-xf", tarball, "-C", dest], { timeoutMs: 300000 });
    if (r.code !== 0) {
      // Windows may use a bundled zstd or tar without -I
      r = await runner("tar", ["--use-compress-program=zstd", "-xf", tarball, "-C", dest], { timeoutMs: 300000 });
    }
  } else if (lower.endsWith(".tar.xz")) {
    r = await runner("tar", ["-xJf", tarball, "-C", dest], { timeoutMs: 300000 });
  } else {
    r = await runner("tar", ["-xzf", tarball, "-C", dest], { timeoutMs: 300000 });
  }
  if (r.code !== 0) throw new Error(r.stderr || r.stdout || "Could not extract the guest image.");
  const p = guestPaths(dest);
  if (!imageIsPresent(p)) throw new Error("The guest archive did not contain vmlinuz, initramfs and the qcow2 disk.");
  return p;
}

export function qemuMissingHint(): { message: string; hint: string } {
  if (process.platform === "win32") {
    return {
      message: "QEMU is not installed yet.",
      hint: "QEMU should have been included in the installer. Reinstall Link Sandbox from the v0.3.0 release. If you unpacked a portable copy, keep the qemu folder next to the app. Click Enable if Windows Hypervisor Platform is off, then restart.",
    };
  }
  return {
    message: "QEMU is not installed yet.",
    hint: "QEMU should have been bundled with this app. If it failed to start, install a system emulator (`sudo apt install qemu-system-x86`) as a fallback and click Check again.",
  };
}

export async function probeEngine(opts: {
  appPath: string;
  isPackaged: boolean;
  resourcesPath: string;
  userData: string;
  extraSearch?: string[];
}): Promise<EngineState & { qemuPath?: string; guest?: GuestPaths }> {
  const qemuBundled = opts.isPackaged
    ? path.join(opts.resourcesPath, "qemu")
    : path.join(opts.appPath, "vendor", process.platform === "win32" ? "qemu-win" : "qemu-linux");
  const qemuPath = await resolveQemuPath(qemuBundled);
  const search = [
    bundledResourceDir(opts.appPath, opts.isPackaged, opts.resourcesPath),
    path.join(opts.appPath, "vendor", "guest"),
    path.join(opts.appPath, "guest-dist"),
    path.join(opts.userData, "guest"),
    path.dirname(opts.appPath),
    opts.appPath,
    ...(opts.extraSearch || []),
  ];
  const tarball = findTarball(search);
  let guest = locateGuest(search);
  if (guest && !imageIsPresent(guest) && tarball) {
    guest = null; // needs extract
  }

  if (!qemuPath) {
    // Docker fallback is cheap if the daemon is already running.
    const docker = await dockerStatus(createDockerRunner());
    if (docker.status === "ready") {
      return { status: "ready", message: "Docker is running (fallback).", engine: "docker", version: docker.version };
    }
    const q = qemuMissingHint();
    return { status: "missing", message: q.message, hint: q.hint };
  }

  if (!guest || !imageIsPresent(guest)) {
    if (tarball) {
      return {
        status: "missing",
        message: "The sandbox guest image is present but not unpacked yet.",
        hint: `Found ${path.basename(tarball)}. Link Sandbox will extract it into your app data folder on first use.`,
        qemuPath,
      };
    }
    return {
      status: "missing",
      message: "The sandbox guest image is not installed yet.",
      hint:
        "The sandbox guest image should have been included in the app. If it is missing, reinstall Link Sandbox from the v0.3.0 release, or choose a linksandbox-guest-0.3.0 image with Open guest image….",
      qemuPath,
    };
  }

  const accel = await detectAccel(qemuPath, run);
  const slow = accel.accel === "tcg";
  const bundled = Boolean(guest && imageIsPresent(guest));
  let warning = accel.warning;
  let canEnableVirt = false;
  let needsRestart = false;
  if (process.platform === "win32" && slow) {
    const virt = await detectWindowsVirt();
    canEnableVirt = virt.canEnable;
    needsRestart = virt.needsRestart;
    warning = virt.needsRestart || virt.canEnable ? virt.hint : (virt.hint || warning);
  }
  return {
    status: "ready",
    message: slow ? "Sandbox ready (slow software virtualisation)." : `Sandbox ready (${accel.accel}).`,
    engine: "qemu",
    accel: accel.accel,
    slow,
    warning,
    bundled,
    canEnableVirt,
    needsRestart,
    qemuPath,
    guest,
  };
}

export async function downloadFile(url: string, dest: string, onProgress?: (pct: number, msg: string) => void): Promise<void> {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  const tmp = dest + ".part";
  await new Promise<void>((resolve, reject) => {
    const follow = (u: string, hops = 0) => {
      if (hops > 8) return reject(new Error("Too many redirects"));
      const mod = u.startsWith("https:") ? https : http;
      const req = mod.get(u, { headers: { "User-Agent": "LinkSandbox/0.2" } }, (res) => {
        if (res.statusCode && res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          res.resume();
          return follow(res.headers.location, hops + 1);
        }
        if (res.statusCode !== 200) {
          res.resume();
          return reject(new Error(`Download failed (${res.statusCode}). If the repository is private, download the guest archive from the release page and choose it in the app.`));
        }
        const total = Number(res.headers["content-length"] || 0);
        let got = 0;
        const out = fs.createWriteStream(tmp);
        res.on("data", (c: Buffer) => {
          got += c.length;
          if (total) onProgress?.(got / total, `Downloading guest image… ${Math.round((got / total) * 100)}%`);
        });
        res.pipe(out);
        out.on("finish", () => resolve());
        out.on("error", reject);
      });
      req.on("error", reject);
    };
    follow(url);
  });
  fs.renameSync(tmp, dest);
}

export function sha256File(file: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const h = createHash("sha256");
    const s = fs.createReadStream(file);
    s.on("data", (c) => h.update(c));
    s.on("error", reject);
    s.on("end", () => resolve(h.digest("hex")));
  });
}

export { virtHint, dockerStatus };
void spawn;
