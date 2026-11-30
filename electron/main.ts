import { app, BrowserWindow, dialog, ipcMain, Menu, shell } from "electron";
import * as fs from "node:fs";
import * as path from "node:path";
import { checkUrl } from "../shared/signals";
import { refang, isHttpUrl } from "../shared/refang";
import { scoreFindings, toLevel } from "../shared/verdict";
import type { DockerState, SessionReport, SessionState, DownloadInfo } from "../shared/types";
import {
  buildImage,
  createRunner,
  dockerStatus,
  exportDownload,
  fetchReport,
  imageExists,
  quickScan,
  sandboxDir,
  startBrowseSession,
  stopSession,
  waitForHttp,
  type StartedSession,
  type RunFn,
} from "./docker";
import { demoDockerReady, demoDockerMissing, demoReports, demoViewerHtml } from "./demo";

const argv = process.argv;
const argVal = (name: string) => argv.find((a) => a.startsWith(`--${name}=`))?.split("=").slice(1).join("=");
const userDataOverride = argVal("user-data");
if (userDataOverride) app.setPath("userData", userDataOverride);

const DEMO = argv.includes("--demo") || process.env.LINKSANDBOX_DEMO === "1" || Boolean(argVal("demo-scenario"));
const AUTO = argVal("automation");

let win: BrowserWindow | null = null;
const log = (m: string) => console.log(`[linksandbox] ${m}`);

const run: RunFn = createRunner();
let current: (StartedSession & { timer?: NodeJS.Timeout }) | null = null;
let docker: DockerState = { status: "checking", message: "Checking Docker…" };

function rootDir(): string {
  return app.isPackaged ? path.dirname(app.getPath("exe")) : path.resolve(__dirname, "..");
}

function sendState(state: SessionState) {
  win?.webContents.send("session:state", state);
}

function sendDocker(state: DockerState) {
  docker = state;
  win?.webContents.send("docker:status", state);
}

async function refreshDocker(): Promise<DockerState> {
  if (DEMO) {
    const scenario = argVal("demo-scenario") || "ready";
    docker = scenario === "missing" ? demoDockerMissing() : demoDockerReady();
    return docker;
  }
  docker = await dockerStatus(run);
  return docker;
}

async function ensureImage(): Promise<void> {
  if (DEMO) return;
  if (await imageExists(run)) return;
  sendDocker({ status: "building", message: "Building the sandbox image (first run takes a few minutes)…", log: "" });
  let collected = "";
  const result = await buildImage(run, sandboxDir(rootDir(), app.isPackaged), (chunk) => {
    collected += chunk;
    win?.webContents.send("docker:log", chunk);
    sendDocker({
      status: "building",
      message: "Building the sandbox image (first run takes a few minutes)…",
      log: collected.slice(-4000),
    });
  });
  if (result.code !== 0) {
    throw new Error(result.stderr || result.stdout || "Docker image build failed.");
  }
  sendDocker({ status: "ready", message: "Docker is running" });
}

async function openBrowse(url: string): Promise<SessionState> {
  const clean = refang(url);
  if (!isHttpUrl(clean)) throw new Error("Paste a web link starting with http:// or https:// (defanged links like hxxps://evil[.]com are fine).");
  if (DEMO) {
    const key = /paypal|invoice|eicar|exe|paypa1/i.test(clean) ? "dangerous" : /wiki|login|password/i.test(clean) ? "caution" : "safe";
    const report = demoReports[key](clean);
    const viewer = `data:text/html;charset=utf-8,${encodeURIComponent(demoViewerHtml(clean, key))}`;
    sendState({ status: "running", id: "demo", viewerUrl: viewer, report, mode: "browse" });
    return { status: "running", id: "demo", viewerUrl: viewer, report, mode: "browse" };
  }
  const st = await refreshDocker();
  if (st.status !== "ready") throw new Error(st.message);
  sendState({ status: "starting", message: "Starting the isolated browser…" });
  await ensureImage();
  const session = await startBrowseSession(run, clean);
  current = session;
  const ready = await waitForHttp(`http://127.0.0.1:${session.vncPort}/vnc.html`, 25000);
  if (!ready) {
    await stopSession(run, session.name, session.volume);
    current = null;
    throw new Error("The sandbox browser started but the viewer did not come up in time. Check Docker Desktop and try again.");
  }
  await waitForHttp(`http://127.0.0.1:${session.apiPort}/health`, 15000);
  const initialFindings = checkUrl(clean);
  const scored = scoreFindings(initialFindings);
  let report: SessionReport = {
    input_url: clean,
    current_url: clean,
    scanned_at: new Date().toISOString(),
    redirects: [],
    findings: initialFindings,
    score: scored.score,
    verdict: scored.verdict,
    level: scored.level,
    requests: [],
    downloads: [],
    popups: [],
  };
  const live = await fetchReport(session.apiPort, session.token);
  if (live) report = { ...report, ...live, level: live.level || toLevel(live.verdict || scored.verdict) };
  const tick = async () => {
    if (!current || current.id !== session.id) return;
    const next = await fetchReport(session.apiPort, session.token);
    if (next) {
      win?.webContents.send("session:report", next);
    }
  };
  current.timer = setInterval(tick, 1000);
  const state: SessionState = { status: "running", id: session.id, viewerUrl: session.viewerUrl, report, mode: "browse" };
  sendState(state);
  return state;
}

async function runQuickScan(url: string): Promise<SessionState> {
  const clean = refang(url);
  if (!isHttpUrl(clean)) throw new Error("Paste a web link starting with http:// or https://.");
  if (DEMO) {
    const key = /paypal|invoice|eicar|exe/i.test(clean) ? "dangerous" : /wiki|login|password/i.test(clean) ? "caution" : "safe";
    const report = demoReports[key](clean);
    sendState({ status: "ended", id: "demo-scan", report, mode: "scan" });
    return { status: "ended", id: "demo-scan", report, mode: "scan" };
  }
  const st = await refreshDocker();
  if (st.status !== "ready") throw new Error(st.message);
  sendState({ status: "starting", message: "Scanning the link inside a disposable container…" });
  await ensureImage();
  const report = await quickScan(run, clean);
  report.level = report.level || toLevel(report.verdict || "NO THREATS FOUND");
  const state: SessionState = { status: "ended", id: "scan", report, mode: "scan" };
  sendState(state);
  return state;
}

async function endSession(): Promise<SessionState> {
  if (DEMO) {
    sendState({ status: "idle" });
    return { status: "idle" };
  }
  if (!current) return { status: "idle" };
  const { name, volume, timer } = current;
  if (timer) clearInterval(timer);
  current = null;
  sendState({ status: "starting", message: "Destroying the sandbox session…" });
  await stopSession(run, name, volume);
  sendState({ status: "idle" });
  return { status: "idle" };
}

async function doExport(download: DownloadInfo): Promise<string | null> {
  if (!current && !DEMO) throw new Error("There is no active sandbox session.");
  const res = await dialog.showSaveDialog(win!, {
    title: "Export sandboxed download to this PC",
    defaultPath: download.name,
    buttonLabel: "Export anyway",
  });
  if (res.canceled || !res.filePath) return null;
  if (DEMO) {
    fs.writeFileSync(res.filePath, `Link Sandbox demo export of ${download.name}\nSHA-256: ${download.sha256 || "n/a"}\n`);
    return res.filePath;
  }
  await exportDownload(run, current!.volume, download.path || download.name, res.filePath);
  return res.filePath;
}

function createWindow() {
  const width = Number(argVal("width") || 1440);
  const height = Number(argVal("height") || 900);
  win = new BrowserWindow({
    width,
    height,
    minWidth: 1100,
    minHeight: 700,
    title: "Link Sandbox",
    backgroundColor: "#0e141b",
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, "preload.cjs"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webviewTag: true,
    },
  });
  Menu.setApplicationMenu(null);
  const page = app.isPackaged
    ? path.join(__dirname, "..", "dist", "index.html")
    : path.join(__dirname, "..", "dist", "index.html");
  win.loadFile(page);
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith("http")) shell.openExternal(url);
    return { action: "deny" };
  });
  win.on("closed", () => {
    win = null;
  });
}

app.whenReady().then(async () => {
  ipcMain.handle("app:info", () => ({ version: app.getVersion(), demo: DEMO }));
  ipcMain.handle("docker:status", async () => docker);
  ipcMain.handle("docker:check", async () => refreshDocker());
  ipcMain.handle("session:open", async (_e, url: string) => {
    try {
      return await openBrowse(url);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const state: SessionState = { status: "error", message };
      sendState(state);
      return state;
    }
  });
  ipcMain.handle("session:scan", async (_e, url: string) => {
    try {
      return await runQuickScan(url);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const state: SessionState = { status: "error", message };
      sendState(state);
      return state;
    }
  });
  ipcMain.handle("session:end", () => endSession());
  ipcMain.handle("session:export", async (_e, id: string) => {
    // The renderer sends the download record id; we look it up from the last report if needed.
    // For the warning, the renderer already showed a modal. This is the actual copy.
    const dummy: DownloadInfo = { id, name: id, size: 0, state: "scanned" };
    try {
      // Renderer passes the full record as JSON in id when it includes a tab.
      const rec = id.startsWith("{") ? (JSON.parse(id) as DownloadInfo) : dummy;
      return { ok: true, path: await doExport(rec) };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  });

  createWindow();
  await refreshDocker();
  win?.webContents.on("did-finish-load", () => {
    win?.webContents.send("docker:status", docker);
  });

  if (AUTO) {
    try {
      await runAutomation(AUTO);
    } catch (err) {
      log(`automation failed: ${err instanceof Error ? err.message : err}`);
      app.exit(1);
      return;
    }
  }
});

app.on("window-all-closed", async () => {
  if (current) {
    try {
      await stopSession(run, current.name, current.volume);
    } catch {
      /* ignore */
    }
  }
  app.quit();
});

async function runAutomation(file: string) {
  const steps = JSON.parse(fs.readFileSync(file, "utf8")) as Array<Record<string, unknown>>;
  await new Promise<void>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("window load timeout")), 30000);
    win?.webContents.once("did-finish-load", () => {
      clearTimeout(t);
      resolve();
    });
  });
  for (const step of steps) {
    if (step.wait) await new Promise((r) => setTimeout(r, Number(step.wait)));
    if (typeof step.js === "string") {
      const r = await win!.webContents.executeJavaScript(step.js, true);
      if (r && typeof r === "object" && "error" in (r as object)) throw new Error(String((r as { error: unknown }).error));
    }
    if (typeof step.shot === "string") {
      const img = await win!.webContents.capturePage();
      fs.writeFileSync(String(step.shot), img.toPNG());
      log(`shot ${step.shot}`);
    }
  }
  log("automation done");
  app.exit(0);
}
