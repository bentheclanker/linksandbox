import { spawn, type ChildProcess } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { randomBytes } from "node:crypto";
import type { AccelKind } from "../shared/types";

export const GUEST_APPEND = "root=/dev/vda rootfstype=ext4 rw console=ttyS0 quiet modules=ext4 net.ifnames=0";
export const DEFAULT_MEMORY_MB = 1536;
export const DEFAULT_CPUS = 2;

export type RunResult = { code: number; stdout: string; stderr: string };
export type RunFn = (cmd: string, args: string[], opts?: { timeoutMs?: number; env?: NodeJS.ProcessEnv }) => Promise<RunResult>;

export function createCommandRunner(): RunFn {
  return (cmd, args, opts = {}) =>
    new Promise((resolve) => {
      const p = spawn(cmd, args, { env: { ...process.env, ...opts.env }, windowsHide: true });
      let stdout = "";
      let stderr = "";
      p.stdout?.on("data", (d) => (stdout += d.toString()));
      p.stderr?.on("data", (d) => (stderr += d.toString()));
      const t = opts.timeoutMs ? setTimeout(() => p.kill("SIGKILL"), opts.timeoutMs) : null;
      p.on("error", (err) => {
        if (t) clearTimeout(t);
        resolve({ code: 127, stdout, stderr: stderr || err.message });
      });
      p.on("close", (code) => {
        if (t) clearTimeout(t);
        resolve({ code: code ?? 1, stdout, stderr });
      });
    });
}

export function randomToken(bytes = 16): string {
  return randomBytes(bytes).toString("hex");
}

export async function pickFreePort(): Promise<number> {
  const net = await import("node:net");
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const addr = s.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      s.close((err) => (err ? reject(err) : resolve(port)));
    });
    s.on("error", reject);
  });
}

export interface QemuLaunchOpts {
  qemuPath: string;
  kernelPath: string;
  initrdPath: string;
  overlayPath: string;
  cdpPort: number;
  apiPort: number;
  vncPort: number;
  configIso: string;
  configJson?: string;
  accel: AccelKind;
  memoryMb?: number;
  cpus?: number;
  serialLog?: string;
  dataDir?: string;
}

/** Build an isolated QEMU command line. Host forwards are 127.0.0.1 only; no virtfs/fsdev. */
export function buildQemuArgs(opts: QemuLaunchOpts): string[] {
  const accel =
    opts.accel === "kvm"
      ? ["-accel", "kvm"]
      : opts.accel === "whpx"
        ? ["-accel", "whpx,kernel-irqchip=off"]
        : ["-accel", "tcg,thread=multi"];
  const cpu = opts.accel === "tcg" ? "max" : opts.accel === "whpx" ? "max" : "host";
  const netdev =
    `user,id=net0,hostfwd=tcp:127.0.0.1:${opts.vncPort}-:6080,` +
    `hostfwd=tcp:127.0.0.1:${opts.apiPort}-:9090,` +
    `hostfwd=tcp:127.0.0.1:${opts.cdpPort}-:9222`;
  const args = [
    "-machine", "q35",
    ...(opts.dataDir ? ["-L", opts.dataDir] : []),
    ...accel,
    "-cpu", cpu,
    "-m", String(opts.memoryMb ?? DEFAULT_MEMORY_MB),
    "-smp", String(opts.cpus ?? DEFAULT_CPUS),
    "-kernel", opts.kernelPath,
    "-initrd", opts.initrdPath,
    "-append", GUEST_APPEND,
    "-drive", `file=${opts.overlayPath},if=virtio,format=qcow2,discard=unmap,cache=writeback`,
    "-cdrom", opts.configIso,
    ...(opts.configJson ? ["-fw_cfg", `name=opt/org.linksandbox/config,file=${opts.configJson}`] : []),
    "-netdev", netdev,
    "-device", "virtio-net-pci,netdev=net0",
    "-device", "virtio-rng-pci",
    "-display", "none",
    "-monitor", "none",
    "-serial", opts.serialLog ? `file:${opts.serialLog}` : "null",
    "-no-reboot",
  ];
  assertIsolated(args);
  return args;
}

export function assertIsolated(args: string[]): void {
  const netIdx = args.indexOf("-netdev");
  if (netIdx < 0) throw new Error("QEMU command is missing networking");
  const netdev = args[netIdx + 1] || "";
  if (!netdev.startsWith("user,")) throw new Error("QEMU must use user-mode networking");
  const fwds = [...netdev.matchAll(/hostfwd=tcp:([^:]+):(\d+)-:(\d+)/g)];
  if (!fwds.length) throw new Error("QEMU command is missing hostfwd ports");
  for (const m of fwds) {
    if (m[1] !== "127.0.0.1") throw new Error(`Host forward must bind 127.0.0.1, not ${m[1]}`);
  }
  if (args.includes("-virtfs") || args.some((a) => a.includes("fsdev") || a.includes("9p"))) {
    throw new Error("Host filesystem shares are not allowed");
  }
  if (args.some((a) => /smb=|path=/.test(a) && !a.includes("file="))) {
    // allow file= for the disk and cdrom only; catch smbd shares
    if (args.some((a) => a.includes("smb="))) throw new Error("SMB host shares are not allowed");
  }
}

export function qemuImgPath(qemuSystemPath: string): string {
  const dir = path.dirname(qemuSystemPath);
  const name = process.platform === "win32" ? "qemu-img.exe" : "qemu-img";
  const sibling = path.join(dir, name);
  if (fs.existsSync(sibling)) return sibling;
  return name === "qemu-img.exe" ? "qemu-img.exe" : "qemu-img";
}

export async function createOverlay(qemuImg: string, baseImage: string, overlayPath: string, run: RunFn): Promise<void> {
  fs.mkdirSync(path.dirname(overlayPath), { recursive: true });
  if (fs.existsSync(overlayPath)) fs.unlinkSync(overlayPath);
  const r = await run(qemuImg, ["create", "-f", "qcow2", "-F", "qcow2", "-b", baseImage, overlayPath], { timeoutMs: 20000 });
  if (r.code !== 0) throw new Error(r.stderr || r.stdout || "Could not create a disposable disk overlay.");
}

export function writeConfigJson(dir: string, config: object): string {
  fs.mkdirSync(dir, { recursive: true });
  const json = path.join(dir, "config.json");
  fs.writeFileSync(json, JSON.stringify(config));
  return json;
}

export async function makeConfigIso(dir: string, config: object, run: RunFn): Promise<string> {
  const src = path.join(dir, "iso-src");
  fs.mkdirSync(src, { recursive: true });
  fs.writeFileSync(path.join(src, "config.json"), JSON.stringify(config, null, 2));
  // Also write a plain file the guest can dd if the CD driver is missing? still use iso.
  const iso = path.join(dir, "config.iso");
  if (process.platform === "win32") {
    writeMinimalIso(iso, "config.json", fs.readFileSync(path.join(src, "config.json")));
    return iso;
  }
  const tools: Array<[string, string[]]> = [
    ["genisoimage", ["-o", iso, "-J", "-R", "-V", "LINKSANDBOX", src]],
    ["mkisofs", ["-o", iso, "-J", "-R", "-V", "LINKSANDBOX", src]],
    ["xorriso", ["-as", "mkisofs", "-o", iso, "-J", "-R", "-V", "LINKSANDBOX", src]],
  ];
  for (const [cmd, args] of tools) {
    const r = await run(cmd, args, { timeoutMs: 15000 });
    if (r.code === 0 && fs.existsSync(iso)) return iso;
  }
  writeMinimalIso(iso, "config.json", fs.readFileSync(path.join(src, "config.json")));
  return iso;
}

/** Minimal ISO 9660 with one file in the root. Enough for the guest to mount -t iso9660. */
export function writeMinimalIso(isoPath: string, fileName: string, data: Buffer): void {
  // Use a well-known tiny structure: 16 sectors of 2048 zeros (system area) +
  // PVD + supplementary + terminator + a directory + file data.
  // To stay honest and robust, we embed a very small hand-rolled ISO.
  const sector = 2048;
  const name = fileName.toUpperCase();
  if (name !== "CONFIG.JSON" && fileName !== "config.json") {
    // still accept any name; ISO 9660 file id
  }
  const ident = isoIdent(fileName);
  const volSizeGuess = 32 + Math.ceil((data.length + sector) / sector) + 8;
  const buf = Buffer.alloc(volSizeGuess * sector, 0);
  // Primary Volume Descriptor at sector 16
  const pvd = 16 * sector;
  buf[pvd] = 1;
  buf.write("CD001", pvd + 1, "ascii");
  buf[pvd + 6] = 1;
  buf.write("LINUX", pvd + 8, "ascii");
  buf.write("LINKSANDBOX", pvd + 40, "ascii");
  writeBoth32(buf, pvd + 80, volSizeGuess);
  buf[pvd + 120] = 1; // vol set size
  buf[pvd + 124] = 1;
  buf[pvd + 128] = 1; // logical block size 2048? both-endian 16 at 128
  writeBoth16(buf, pvd + 128, 2048);
  // Root directory record at PVD+156
  const rootSector = 20;
  const dirSector = 20;
  const fileSector = 22;
  writeDirRecord(buf, pvd + 156, 34, 1, dirSector, sector, new Date(), 2, "\x00");
  // Path table size / location — put dummy path table at 18/19
  writeBoth32(buf, pvd + 132, 10);
  write32le(buf, pvd + 140, 18);
  write32be(buf, pvd + 148, 19);
  // Volume descriptor terminator at 17
  const tvd = 17 * sector;
  buf[tvd] = 255;
  buf.write("CD001", tvd + 1, "ascii");
  buf[tvd + 6] = 1;
  // Path table (LE) sector 18
  // dir id 1, parent 1
  const pt = 18 * sector;
  buf[pt] = 1;
  buf[pt + 2] = dirSector & 0xff;
  buf[pt + 3] = (dirSector >> 8) & 0xff;
  buf[pt + 4] = (dirSector >> 16) & 0xff;
  buf[pt + 5] = (dirSector >> 24) & 0xff;
  buf[pt + 6] = 1;
  buf[pt + 7] = 0;
  buf[pt + 8] = 0; // name \x00
  // Root dir contents at sector 20: ., .., CONFIG.JSON
  let off = dirSector * sector;
  off += writeDirRecord(buf, off, 0, 1, dirSector, sector, new Date(), 2, "\x00");
  off += writeDirRecord(buf, off, 0, 1, dirSector, sector, new Date(), 2, "\x01");
  const fileSize = data.length;
  writeDirRecord(buf, off, 0, 1, fileSector, fileSize, new Date(), 0, ident);
  data.copy(buf, fileSector * sector);
  fs.writeFileSync(isoPath, buf.subarray(0, (fileSector + Math.ceil(fileSize / sector) + 2) * sector));
}

function isoIdent(name: string): string {
  const n = name.toUpperCase().replace(/[^A-Z0-9.]/g, "_");
  // CONFIG.JSON;1
  return n.includes(".") ? `${n};1` : `${n}.;1`;
}

function write32le(buf: Buffer, off: number, n: number) {
  buf.writeUInt32LE(n >>> 0, off);
}
function write32be(buf: Buffer, off: number, n: number) {
  buf.writeUInt32BE(n >>> 0, off);
}
function writeBoth16(buf: Buffer, off: number, n: number) {
  buf.writeUInt16LE(n, off);
  buf.writeUInt16BE(n, off + 2);
}
function writeBoth32(buf: Buffer, off: number, n: number) {
  buf.writeUInt32LE(n >>> 0, off);
  buf.writeUInt32BE(n >>> 0, off + 4);
}
function writeDirRecord(buf: Buffer, off: number, recLen: number, xa: number, extent: number, dataLen: number, date: Date, flags: number, name: string): number {
  const nameBytes = Buffer.from(name, "ascii");
  const len = recLen || 33 + nameBytes.length + ((nameBytes.length % 2 === 0) ? 1 : 0);
  buf[off] = len;
  writeBoth32(buf, off + 2, extent);
  writeBoth32(buf, off + 10, dataLen);
  buf[off + 18] = date.getUTCFullYear() - 1900;
  buf[off + 19] = date.getUTCMonth() + 1;
  buf[off + 20] = date.getUTCDate();
  buf[off + 21] = date.getUTCHours();
  buf[off + 22] = date.getUTCMinutes();
  buf[off + 23] = date.getUTCSeconds();
  buf[off + 25] = flags;
  buf[off + 28] = 1;
  buf[off + 32] = nameBytes.length;
  nameBytes.copy(buf, off + 33);
  return len;
}

export interface RunningVm {
  id: string;
  proc: ChildProcess;
  overlayPath: string;
  workDir: string;
  cdpPort: number;
  apiPort: number;
  vncPort: number;
  token: string;
  password: string;
  accel: AccelKind;
}

export function qemuFirmwareDir(qemuPath: string): string | undefined {
  const dir = path.dirname(qemuPath);
  for (const c of [path.join(dir, "share"), dir]) {
    if (fs.existsSync(path.join(c, "bios-256k.bin")) || fs.existsSync(path.join(c, "bios.bin"))) return c;
  }
  return undefined;
}

export function spawnQemu(opts: QemuLaunchOpts): ChildProcess {
  const args = buildQemuArgs({ ...opts, dataDir: opts.dataDir ?? qemuFirmwareDir(opts.qemuPath) });
  const proc = spawn(opts.qemuPath, args, {
    windowsHide: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
  return proc;
}

export async function detectAccel(qemuPath: string, run: RunFn): Promise<{ accel: AccelKind; warning?: string }> {
  if (process.platform === "linux") {
    try {
      fs.accessSync("/dev/kvm", fs.constants.R_OK | fs.constants.W_OK);
      const probe = await run(qemuPath, ["-accel", "kvm", "-machine", "none", "-nographic", "-display", "none"], { timeoutMs: 4000 });
      // qemu -machine none usually exits or errors; treat "KVM not available" as fail.
      const text = `${probe.stdout}\n${probe.stderr}`.toLowerCase();
      if (!/kvm not available|permission denied|no such file|could not create kvm/.test(text)) {
        // If the binary at least accepted -accel kvm without an accel error, use it.
        if (!/error:\s*invalid accelerator kvm|unknown accelerator/.test(text)) {
          return { accel: "kvm" };
        }
      }
    } catch {
      /* fall through */
    }
    return {
      accel: "tcg",
      warning: "Hardware virtualisation (KVM) is not available. The sandbox will run in slow TCG mode. On Linux, add your user to the kvm group (`sudo usermod -aG kvm $USER`), log out and back in, and make sure /dev/kvm exists.",
    };
  }
  if (process.platform === "win32") {
    const probe = await run(qemuPath, ["-accel", "whpx,kernel-irqchip=off", "-machine", "none", "-nographic", "-display", "none"], { timeoutMs: 6000 });
    const text = `${probe.stdout}\n${probe.stderr}`.toLowerCase();
    if (!/whpx not available|failed to get (whpx|extended)|no support|error:.*whpx|unknown accelerator/.test(text)) {
      if (!/failed to initialize whpx|whpx is not available/.test(text)) {
        return { accel: "whpx" };
      }
    }
    return {
      accel: "tcg",
      warning: "Windows Hypervisor Platform is not available. The sandbox will run in slow TCG mode. Click Enable to turn it on (a Windows administrator prompt will appear), then restart. Also turn on virtualisation in the BIOS if needed.",
    };
  }
  return { accel: "tcg", warning: "No hardware accelerator is configured; using TCG (slow)." };
}

export function virtHint(platform = process.platform): { message: string; hint: string } {
  if (platform === "win32") {
    return {
      message: "Windows virtualisation is not set up yet.",
      hint: "Click Enable in Link Sandbox to turn on Windows Hypervisor Platform (Windows will ask for administrator permission), then restart. You can also enable it under Turn Windows features on or off. Make sure virtualisation is enabled in the BIOS. Until then the sandbox still starts in slow software mode.",
    };
  }
  return {
    message: "KVM is not available on this Linux account.",
    hint: "Install QEMU (`sudo apt install qemu-system-x86` or the equivalent) and add your user to the kvm group: `sudo usermod -aG kvm $USER`. Then log out and back in. Link Sandbox can still start in slow software mode (TCG).",
  };
}

export function sessionWorkDir(userData: string, id: string): string {
  return path.join(userData, "sessions", id);
}

export function newSessionId(): string {
  return randomToken(6);
}

