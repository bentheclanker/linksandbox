import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { randomBytes } from "node:crypto";
import type { DockerState, SessionReport } from "../shared/types";

export const IMAGE = "link-sandbox";
export const HARDENING = [
  "--init",
  "--read-only",
  "--tmpfs", "/work:rw,noexec,nosuid,nodev,size=600m,uid=10001",
  "--shm-size", "256m",
  "--cap-drop", "ALL",
  "--security-opt", "no-new-privileges",
  "--user", "10001:10001",
  "--pids-limit", "512",
  "--memory", "1700m",
  "--memory-swap", "1700m",
  "--cpus", "2",
] as const;

export type RunResult = { code: number; stdout: string; stderr: string };
export type RunFn = (args: string[], opts?: { timeoutMs?: number; env?: NodeJS.ProcessEnv }) => Promise<RunResult>;

export function createRunner(dockerBin = "docker"): RunFn {
  return (args, opts = {}) =>
    new Promise((resolve) => {
      const p = spawn(dockerBin, args, {
        env: { ...process.env, ...opts.env },
        windowsHide: true,
      });
      let stdout = "";
      let stderr = "";
      p.stdout?.on("data", (d) => (stdout += d.toString()));
      p.stderr?.on("data", (d) => (stderr += d.toString()));
      const t = opts.timeoutMs
        ? setTimeout(() => {
            p.kill("SIGKILL");
          }, opts.timeoutMs)
        : null;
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

export function missingHint(): string {
  if (process.platform === "win32") {
    return "Start Docker Desktop and wait until it says it is running, then click Check again. Link Sandbox needs Docker so the site opens in a throwaway container, not in Windows.";
  }
  return "Install and start Docker, then click Check again. The sandboxed browser runs inside a container, not on this machine's main desktop.";
}

export async function dockerStatus(run: RunFn): Promise<DockerState> {
  const r = await run(["info", "-f", "{{.ServerVersion}}"], { timeoutMs: 8000 });
  if (r.code === 0 && r.stdout.trim()) {
    return { status: "ready", message: "Docker is running", version: r.stdout.trim() };
  }
  const combined = `${r.stdout}\n${r.stderr}`.toLowerCase();
  const notFound = r.code === 127 || /not found|is not recognized|enoent/.test(combined);
  if (notFound) {
    return {
      status: "missing",
      message: "Docker is not installed, or it is not on your PATH.",
      hint: missingHint(),
    };
  }
  return {
    status: "missing",
    message: "Docker Desktop is not running.",
    hint: missingHint(),
  };
}

export async function imageExists(run: RunFn, image = IMAGE): Promise<boolean> {
  const r = await run(["image", "inspect", image], { timeoutMs: 8000 });
  return r.code === 0;
}

export function sandboxDir(appPath: string, isPackaged: boolean): string {
  if (isPackaged) return path.join(process.resourcesPath, "sandbox");
  return appPath;
}

export async function buildImage(
  run: RunFn,
  contextDir: string,
  onLog?: (chunk: string) => void,
  image = IMAGE,
): Promise<RunResult> {
  // Stream by spawning directly so the UI can show progress.
  return new Promise((resolve) => {
    const p = spawn("docker", ["build", "-t", image, contextDir], { windowsHide: true });
    let stdout = "";
    let stderr = "";
    const take = (d: Buffer, which: "stdout" | "stderr") => {
      const s = d.toString();
      if (which === "stdout") stdout += s;
      else stderr += s;
      onLog?.(s);
    };
    p.stdout?.on("data", (d) => take(d, "stdout"));
    p.stderr?.on("data", (d) => take(d, "stderr"));
    p.on("error", (err) => resolve({ code: 127, stdout, stderr: err.message }));
    p.on("close", (code) => resolve({ code: code ?? 1, stdout, stderr }));
  });
}

export function randomToken(bytes = 16): string {
  return randomBytes(bytes).toString("hex");
}

export function viewerUrl(port: number, password: string): string {
  return `http://127.0.0.1:${port}/vnc.html?autoconnect=1&resize=scale&reconnect=1&password=${encodeURIComponent(password)}`;
}

export function apiUrl(port: number): string {
  return `http://127.0.0.1:${port}`;
}

export interface StartedSession {
  id: string;
  name: string;
  volume: string;
  vncPort: number;
  apiPort: number;
  password: string;
  token: string;
  viewerUrl: string;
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

export async function startBrowseSession(
  run: RunFn,
  url: string,
  opts?: { vncPort?: number; apiPort?: number },
): Promise<StartedSession> {
  const id = randomToken(6);
  const name = `link-sandbox-session-${id}`;
  const volume = `link-sandbox-dl-${id}`;
  const password = randomToken(8);
  const token = randomToken(16);
  const vncPort = opts?.vncPort ?? (await pickFreePort());
  const apiPort = opts?.apiPort ?? (await pickFreePort());

  await run(["rm", "-f", name], { timeoutMs: 15000 });
  await run(["volume", "rm", "-f", volume], { timeoutMs: 15000 });
  const vol = await run(["volume", "create", volume], { timeoutMs: 15000 });
  if (vol.code !== 0) throw new Error(vol.stderr || "Could not create a Docker volume for downloads.");

  const args = [
    "run", "-d", "--name", name,
    ...HARDENING,
    "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=512m,uid=10001",
    "-v", `${volume}:/downloads`,
    "-p", `127.0.0.1:${vncPort}:6080`,
    "-p", `127.0.0.1:${apiPort}:9090`,
    "-e", "VNC_PASSWORD",
    "-e", "SESSION_TOKEN",
    "--entrypoint", "/opt/sandbox/session.sh",
    IMAGE,
    url,
  ];
  const r = await run(args, {
    timeoutMs: 30000,
    env: { ...process.env, VNC_PASSWORD: password, SESSION_TOKEN: token },
  });
  if (r.code !== 0) {
    await run(["volume", "rm", "-f", volume], { timeoutMs: 15000 });
    throw new Error(r.stderr || r.stdout || "Docker failed to start the sandbox browser.");
  }
  return { id, name, volume, vncPort, apiPort, password, token, viewerUrl: viewerUrl(vncPort, password) };
}

export async function stopSession(run: RunFn, name: string, volume?: string): Promise<void> {
  await run(["rm", "-f", name], { timeoutMs: 20000 });
  if (volume) await run(["volume", "rm", "-f", volume], { timeoutMs: 20000 });
}

export async function waitForHttp(url: string, timeoutMs = 20000): Promise<boolean> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(2000) });
      if (res.ok || res.status === 401) return true;
    } catch {
      /* still starting */
    }
    await new Promise((r) => setTimeout(r, 400));
  }
  return false;
}

export async function fetchReport(apiPort: number, token: string): Promise<SessionReport | null> {
  try {
    const res = await fetch(`${apiUrl(apiPort)}/report`, {
      headers: { "X-Session-Token": token },
      signal: AbortSignal.timeout(4000),
    });
    if (!res.ok) return null;
    return (await res.json()) as SessionReport;
  } catch {
    return null;
  }
}

export async function exportDownload(
  run: RunFn,
  volume: string,
  containerPath: string,
  destPath: string,
): Promise<void> {
  // Copy via a throwaway helper container that only mounts the download volume, not the host.
  // docker cp is used so the destination is chosen explicitly by the user after a warning.
  const helper = `link-sandbox-export-${randomToken(4)}`;
  const create = await run(
    ["create", "--name", helper, "-v", `${volume}:/downloads:ro`, "--entrypoint", "true", IMAGE],
    { timeoutMs: 20000 },
  );
  if (create.code !== 0) throw new Error(create.stderr || "Could not prepare the export container.");
  try {
    const src = containerPath.startsWith("/") ? `${helper}:${containerPath}` : `${helper}:/downloads/${containerPath}`;
    const cp = await run(["cp", src, destPath], { timeoutMs: 60000 });
    if (cp.code !== 0) throw new Error(cp.stderr || "Copy out of the sandbox failed.");
  } finally {
    await run(["rm", "-f", helper], { timeoutMs: 15000 });
  }
}

export async function quickScan(
  run: RunFn,
  url: string,
): Promise<SessionReport> {
  const name = `link-sandbox-scan-${randomToken(6)}`;
  const args = [
    "run", "-d", "--name", name,
    ...HARDENING,
    "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=300m,uid=10001",
    "--tmpfs", "/out:rw,nosuid,nodev,size=100m,uid=10001",
    IMAGE,
    url,
    "--max-mb", "100",
  ];
  const start = await run(args, { timeoutMs: 20000 });
  if (start.code !== 0) throw new Error(start.stderr || "Could not start the scan container.");
  try {
    const wait = await run(["wait", name], { timeoutMs: 180000 });
    if (wait.code !== 0) throw new Error(wait.stderr || "Scan container did not finish.");
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "linksandbox-"));
    try {
      const cp = await run(["cp", `${name}:/out/.`, tmp], { timeoutMs: 30000 });
      if (cp.code !== 0) throw new Error(cp.stderr || "Could not read the scan report.");
      const reportFile = findReport(tmp);
      if (!reportFile) throw new Error("The scan finished but no report.json was produced.");
      return JSON.parse(fs.readFileSync(reportFile, "utf8")) as SessionReport;
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  } finally {
    await run(["rm", "-f", name], { timeoutMs: 20000 });
  }
}

export function findReport(dir: string): string | null {
  const stack = [dir];
  while (stack.length) {
    const cur = stack.pop()!;
    for (const ent of fs.readdirSync(cur, { withFileTypes: true })) {
      const p = path.join(cur, ent.name);
      if (ent.isDirectory()) stack.push(p);
      else if (ent.name === "report.json") return p;
    }
  }
  return null;
}
