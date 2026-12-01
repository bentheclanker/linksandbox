import { app, BrowserWindow, dialog, ipcMain, Menu, shell } from "electron";
import { enableWindowsVirt, requestWindowsRestart } from "./virt";
import * as fs from "node:fs";
import * as path from "node:path";
import { checkUrl } from "../shared/signals";
import { refang, isHttpUrl } from "../shared/refang";
import { scoreFindings, toLevel } from "../shared/verdict";
import type {
  CdpInputEvent,
  DownloadInfo,
  EngineState,
  SessionReport,
  TabInfo,
} from "../shared/types";
import {
  createOverlay,
  createCommandRunner,
  makeConfigIso,
  newSessionId,
  pickFreePort,
  qemuImgPath,
  sessionWorkDir,
  spawnQemu,
  type RunningVm,
} from "./qemu";
import {
  extractGuestTarball,
  findTarball,
  GUEST_RELEASE_URL,
  GUEST_TARBALL,
  probeEngine,
  downloadFile,
  guestPaths,
  imageIsPresent,
  type GuestPaths,
} from "./runtime";
import { BookmarkStore } from "./bookmarks";
import { CdpSession } from "./cdp";
import { demoEngineMissing, demoEngineReady, demoEngineSlow, demoReports, demoViewerHtml } from "./demo";
import {
  createRunner as createDockerRunner,
  startBrowseSession,
  stopSession as stopDockerSession,
  fetchReport as fetchDockerReport,
  waitForHttp,
  exportDownload as dockerExport,
  quickScan as dockerQuickScan,
  imageExists,
  buildImage,
  sandboxDir,
  type StartedSession,
} from "./docker";

const argv = process.argv;
const argVal = (name: string) => argv.find((a) => a.startsWith(`--${name}=`))?.split("=").slice(1).join("=");
const userDataOverride = argVal("user-data");
if (userDataOverride) app.setPath("userData", userDataOverride);

const DEMO = argv.includes("--demo") || process.env.LINKSANDBOX_DEMO === "1" || Boolean(argVal("demo-scenario"));
const AUTO = argVal("automation");

let win: BrowserWindow | null = null;
const log = (m: string) => console.log(`[linksandbox] ${m}`);
const cmdRun = createCommandRunner();
const dockerRun = createDockerRunner();

let engine: EngineState = { status: "checking", message: "Checking the sandbox…" };
let qemuPath: string | undefined;
let guest: GuestPaths | undefined;
let engineKind: "qemu" | "docker" | undefined;
let accel: "kvm" | "whpx" | "tcg" | undefined;

type LiveTab = {
  info: TabInfo;
  vm?: RunningVm;
  docker?: StartedSession & { timer?: NodeJS.Timeout };
  cdp?: CdpSession;
  timer?: NodeJS.Timeout;
};
const tabs = new Map<string, LiveTab>();
let activeTabId: string | null = null;
let bookmarks: BookmarkStore;

function rootDir(): string {
  return app.isPackaged ? path.dirname(app.getPath("exe")) : path.resolve(__dirname, "..");
}

function sendEngine(state: EngineState) {
  engine = state;
  win?.webContents.send("engine:status", state);
  win?.webContents.send("docker:status", state); // compat with older listeners
}

function sendTabs() {
  const list = [...tabs.values()].map((t) => t.info);
  win?.webContents.send("tabs:update", { tabs: list, activeId: activeTabId });
}

async function refreshEngine(): Promise<EngineState> {
  if (DEMO) {
    const scenario = argVal("demo-scenario") || "ready";
    if (scenario === "missing") engine = demoEngineMissing();
    else if (scenario === "slow" || scenario === "tcg") engine = demoEngineSlow();
    else engine = demoEngineReady();
    engineKind = engine.status === "ready" ? ((engine as { engine?: "qemu" }).engine || "qemu") : undefined;
    return engine;
  }
  const probed = await probeEngine({
    appPath: rootDir(),
    isPackaged: app.isPackaged,
    resourcesPath: process.resourcesPath,
    userData: app.getPath("userData"),
  });
  qemuPath = probed.qemuPath;
  guest = probed.guest && imageIsPresent(probed.guest) ? probed.guest : probed.guest;
  engineKind = probed.status === "ready" ? probed.engine : undefined;
  accel = probed.status === "ready" ? probed.accel : undefined;
  engine = probed;
  return engine;
}

async function unpackIfNeeded(): Promise<void> {
  if (DEMO || (guest && imageIsPresent(guest))) return;
  const search = [path.join(app.getPath("userData"), "guest"), rootDir(), path.join(rootDir(), "guest-dist"), app.isPackaged ? path.join(process.resourcesPath, "guest") : ""];
  const tar = findTarball(search.filter(Boolean));
  if (!tar) return;
  sendEngine({ status: "downloading", message: "Unpacking the sandbox guest image…", log: path.basename(tar) });
  const dest = path.join(app.getPath("userData"), "guest");
  guest = await extractGuestTarball(tar, dest, cmdRun);
  await refreshEngine();
  sendEngine(engine);
}

async function openTab(url: string, mode: "browse" | "scan" = "browse"): Promise<TabInfo> {
  const clean = refang(url);
  if (!isHttpUrl(clean)) throw new Error("Paste a web link starting with http:// or https:// (defanged links like hxxps://evil[.]com are fine).");
  const id = DEMO ? `demo-${newSessionId()}` : newSessionId();
  const info: TabInfo = {
    id,
    title: mode === "scan" ? "Scan" : "New tab",
    url: clean,
    status: "starting",
    mode,
    canGoBack: false,
    canGoForward: false,
    report: seedReport(clean),
  };
  const live: LiveTab = { info };
  tabs.set(id, live);
  activeTabId = id;
  sendTabs();

  if (DEMO) {
    const key = /paypal|invoice|eicar|exe|paypa1/i.test(clean) ? "dangerous" : /wiki|login|password/i.test(clean) ? "caution" : "safe";
    const report = demoReports[key](clean);
    const viewer = `data:text/html;charset=utf-8,${encodeURIComponent(demoViewerHtml(clean, key))}`;
    live.info = {
      ...info,
      status: mode === "scan" ? "running" : "running",
      title: titleFrom(report, clean),
      report,
      viewerUrl: mode === "browse" ? viewer : undefined,
      viewerKind: mode === "browse" ? "demo" : undefined,
      canGoBack: Boolean(report.redirects?.length),
      canGoForward: false,
    };
    sendTabs();
    return live.info;
  }

  await unpackIfNeeded();
  const st = await refreshEngine();
  if (st.status !== "ready") throw new Error(st.message);
  sendEngine(st);

  if (engineKind === "docker") {
    await startDockerTab(live, clean, mode);
    return live.info;
  }
  await startQemuTab(live, clean, mode);
  return live.info;
}

function seedReport(url: string): SessionReport {
  const findings = checkUrl(url);
  const scored = scoreFindings(findings);
  return {
    input_url: url,
    current_url: url,
    scanned_at: new Date().toISOString(),
    redirects: [],
    findings,
    score: scored.score,
    verdict: scored.verdict,
    level: scored.level,
    requests: [],
    downloads: [],
    popups: [],
  };
}

function titleFrom(report: SessionReport | undefined, url: string): string {
  try {
    return report?.domain_info?.domain || new URL(report?.current_url || url).hostname || url;
  } catch {
    return url;
  }
}

async function startQemuTab(live: LiveTab, url: string, mode: "browse" | "scan") {
  if (!qemuPath || !guest || !imageIsPresent(guest)) throw new Error("The sandbox guest image is not ready.");
  const id = live.info.id;
  const work = sessionWorkDir(app.getPath("userData"), id);
  fs.mkdirSync(work, { recursive: true });
  const overlay = path.join(work, "overlay.qcow2");
  const qimg = qemuImgPath(qemuPath);
  await createOverlay(qimg, guest.image, overlay, cmdRun);
  const token = [...Array(16)].map(() => Math.floor(Math.random() * 16).toString(16)).join("");
  const password = [...Array(10)].map(() => Math.floor(Math.random() * 16).toString(16)).join("");
  const [cdpPort, apiPort, vncPort] = await Promise.all([pickFreePort(), pickFreePort(), pickFreePort()]);
  const iso = await makeConfigIso(work, { url, token, mode, password }, cmdRun);
  const proc = spawnQemu({
    qemuPath,
    kernelPath: guest.kernel,
    initrdPath: guest.initrd,
    overlayPath: overlay,
    cdpPort,
    apiPort,
    vncPort,
    configIso: iso,
    configJson: iso.replace(/config\.iso$/, "iso-src/config.json"),
    accel: accel || "tcg",
    serialLog: path.join(work, "serial.log"),
  });
  let stderr = "";
  proc.stderr?.on("data", (d) => {
    stderr += d.toString();
    if (stderr.length > 8000) stderr = stderr.slice(-4000);
  });
  proc.on("exit", (code) => {
    const t = tabs.get(id);
    if (t && t.info.status === "starting") {
      t.info.status = "error";
      t.info.error = `The sandbox VM exited early (${code}). ${stderr.slice(-400) || "See first-run notes for KVM / Hyper-V."}`;
      sendTabs();
    }
  });
  live.vm = { id, proc, overlayPath: overlay, workDir: work, cdpPort, apiPort, vncPort, token, password, accel: accel || "tcg" };

  const apiOk = await waitForHttp(`http://127.0.0.1:${apiPort}/health`, 90000);
  if (!apiOk) {
    proc.kill("SIGKILL");
    throw new Error("The sandbox VM started but the session agent did not come up in time. If this is the first boot, wait and try again. TCG (software) mode can take a minute.");
  }
  const report = (await fetchApiReport(apiPort, token)) || live.info.report;
  live.info.report = report ? { ...live.info.report, ...report, level: report.level || toLevel(report.verdict || "NO THREATS FOUND") } : live.info.report;
  live.info.title = titleFrom(live.info.report, url);
  live.info.status = "running";
  live.info.viewerKind = mode === "browse" ? "cdp" : undefined;
  live.info.viewerUrl = mode === "browse" ? `http://127.0.0.1:${vncPort}/vnc.html?autoconnect=1&resize=scale&password=${encodeURIComponent(password)}` : undefined;
  sendTabs();

  if (mode === "browse") {
    try {
      const ws = await CdpSession.discover(cdpPort, 20000);
      const cdp = new CdpSession();
      await cdp.connect(ws);
      await cdp.startScreencast((frame) => {
        win?.webContents.send("tab:frame", { tabId: id, ...frame });
      });
      live.cdp = cdp;
      live.info.viewerKind = "cdp";
      sendTabs();
    } catch (err) {
      log(`CDP screencast unavailable, falling back to noVNC: ${err instanceof Error ? err.message : err}`);
      live.info.viewerKind = "novnc";
      sendTabs();
    }
  }
  live.timer = setInterval(async () => {
    const next = await fetchApiReport(apiPort, token);
    if (!next) return;
    const t = tabs.get(id);
    if (!t) return;
    t.info.report = { ...t.info.report, ...next, level: next.level || toLevel(next.verdict || "NO THREATS FOUND") };
    t.info.url = next.current_url || t.info.url;
    t.info.title = titleFrom(t.info.report, t.info.url);
    t.info.canGoBack = Boolean(next.canGoBack);
    t.info.canGoForward = Boolean(next.canGoForward);
    // Merge history flags from /history
    try {
      const hist = await fetch(`http://127.0.0.1:${apiPort}/history`, { headers: { "X-Session-Token": token }, signal: AbortSignal.timeout(2000) });
      if (hist.ok) {
        const h = (await hist.json()) as { canGoBack?: boolean; canGoForward?: boolean; current_url?: string };
        t.info.canGoBack = Boolean(h.canGoBack);
        t.info.canGoForward = Boolean(h.canGoForward);
        if (h.current_url) t.info.url = h.current_url;
      }
    } catch {
      /* ignore */
    }
    sendTabs();
  }, 1000);
}

async function startDockerTab(live: LiveTab, url: string, mode: "browse" | "scan") {
  if (!(await imageExists(dockerRun))) {
    sendEngine({ status: "building", message: "Building the Docker sandbox image (fallback)…", log: "" });
    const result = await buildImage(dockerRun, sandboxDir(rootDir(), app.isPackaged), (chunk) => {
      win?.webContents.send("docker:log", chunk);
    });
    if (result.code !== 0) throw new Error(result.stderr || "Docker image build failed.");
  }
  if (mode === "scan") {
    const report = await dockerQuickScan(dockerRun, url);
    report.level = report.level || toLevel(report.verdict || "NO THREATS FOUND");
    live.info.report = report;
    live.info.status = "running";
    live.info.title = titleFrom(report, url);
    sendTabs();
    return;
  }
  const session = await startBrowseSession(dockerRun, url);
  live.docker = session;
  const ready = await waitForHttp(`http://127.0.0.1:${session.vncPort}/vnc.html`, 25000);
  if (!ready) {
    await stopDockerSession(dockerRun, session.name, session.volume);
    throw new Error("The Docker sandbox started but the viewer did not come up.");
  }
  await waitForHttp(`http://127.0.0.1:${session.apiPort}/health`, 15000);
  const report = (await fetchDockerReport(session.apiPort, session.token)) || live.info.report;
  live.info.report = report ? { ...live.info.report, ...report } : live.info.report;
  live.info.status = "running";
  live.info.viewerKind = "novnc";
  live.info.viewerUrl = session.viewerUrl;
  live.info.title = titleFrom(live.info.report, url);
  sendTabs();
  live.timer = setInterval(async () => {
    const next = await fetchDockerReport(session.apiPort, session.token);
    if (!next) return;
    live.info.report = { ...live.info.report, ...next };
    live.info.url = next.current_url || live.info.url;
    sendTabs();
  }, 1000);
}

async function fetchApiReport(port: number, token: string): Promise<SessionReport | null> {
  try {
    const res = await fetch(`http://127.0.0.1:${port}/report`, {
      headers: { "X-Session-Token": token },
      signal: AbortSignal.timeout(4000),
    });
    if (!res.ok) return null;
    return (await res.json()) as SessionReport;
  } catch {
    return null;
  }
}

async function apiPost(tab: LiveTab, pathName: string, body?: unknown) {
  const port = tab.vm?.apiPort || tab.docker?.apiPort;
  const token = tab.vm?.token || tab.docker?.token;
  if (!port || !token) throw new Error("This tab has no running sandbox.");
  const res = await fetch(`http://127.0.0.1:${port}${pathName}`, {
    method: "POST",
    headers: { "X-Session-Token": token, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : "{}",
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) throw new Error(await res.text());
}

async function closeTab(id: string) {
  const live = tabs.get(id);
  if (!live) return;
  if (live.timer) clearInterval(live.timer);
  live.cdp?.close();
  if (live.vm) {
    try {
      live.vm.proc.kill("SIGTERM");
      setTimeout(() => {
        try {
          live.vm?.proc.kill("SIGKILL");
        } catch {
          /* ignore */
        }
      }, 2000);
    } catch {
      /* ignore */
    }
    try {
      fs.rmSync(live.vm.workDir, { recursive: true, force: true });
    } catch {
      /* ignore */
    }
  }
  if (live.docker) {
    try {
      await stopDockerSession(dockerRun, live.docker.name, live.docker.volume);
    } catch {
      /* ignore */
    }
  }
  tabs.delete(id);
  if (activeTabId === id) activeTabId = [...tabs.keys()].at(-1) || null;
  sendTabs();
}

async function doExport(tab: LiveTab | undefined, download: DownloadInfo): Promise<string | null> {
  const res = await dialog.showSaveDialog(win!, {
    title: "Export sandboxed download to this computer",
    defaultPath: download.name,
    buttonLabel: "Export anyway",
  });
  if (res.canceled || !res.filePath) return null;
  if (DEMO || !tab) {
    fs.writeFileSync(res.filePath, `Link Sandbox demo export of ${download.name}\nSHA-256: ${download.sha256 || "n/a"}\n`);
    return res.filePath;
  }
  if (tab.docker) {
    await dockerExport(dockerRun, tab.docker.volume, download.path || download.name, res.filePath);
    return res.filePath;
  }
  if (tab.vm) {
    const url = `http://127.0.0.1:${tab.vm.apiPort}/file?id=${encodeURIComponent(download.id || download.name)}`;
    const r = await fetch(url, { headers: { "X-Session-Token": tab.vm.token }, signal: AbortSignal.timeout(120000) });
    if (!r.ok) throw new Error("Could not read the file out of the sandbox.");
    const buf = Buffer.from(await r.arrayBuffer());
    fs.writeFileSync(res.filePath, buf);
    return res.filePath;
  }
  throw new Error("There is no active sandbox session for this tab.");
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
  win.loadFile(path.join(__dirname, "..", "dist", "index.html"));
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith("http")) shell.openExternal(url);
    return { action: "deny" };
  });
  win.on("closed", () => {
    win = null;
  });
}

app.whenReady().then(async () => {
  bookmarks = new BookmarkStore(path.join(app.getPath("userData"), "bookmarks.json"));
  ipcMain.handle("app:info", () => ({ version: app.getVersion(), demo: DEMO, engine: engineKind, accel }));
  ipcMain.handle("engine:status", async () => engine);
  ipcMain.handle("engine:check", async () => {
    const s = await refreshEngine();
    sendEngine(s);
    return s;
  });
  ipcMain.handle("engine:enableVirt", async () => {
    sendEngine({ status: "building", message: "Enabling Windows Hypervisor Platform…", engine: "qemu" });
    const result = await enableWindowsVirt(app.getPath("temp"));
    const s = await refreshEngine();
    if (result.ok) {
      const next = { ...s, needsRestart: true, warning: result.message, canEnableVirt: false };
      engine = next;
      sendEngine(next);
      return { ok: true, state: next };
    }
    sendEngine({ ...s, warning: result.message });
    return { ok: false, error: result.message, state: s };
  });
  ipcMain.handle("engine:restartHost", async () => {
    const result = await requestWindowsRestart();
    if (!result.ok) {
      sendEngine({ ...engine, warning: result.message });
    }
    return result;
  });
  ipcMain.handle("engine:importImage", async () => {
    const r = await dialog.showOpenDialog(win!, {
      title: "Choose the Link Sandbox guest archive",
      filters: [{ name: "Guest image", extensions: ["zst", "xz", "gz", "tar"] }],
      properties: ["openFile"],
    });
    if (r.canceled || !r.filePaths[0]) return { ok: false };
    const dest = path.join(app.getPath("userData"), "guest");
    sendEngine({ status: "downloading", message: "Unpacking the sandbox guest image…", log: r.filePaths[0] });
    try {
      guest = await extractGuestTarball(r.filePaths[0], dest, cmdRun);
      const s = await refreshEngine();
      sendEngine(s);
      return { ok: true };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      sendEngine({ status: "error", message, hint: "Pick a Link Sandbox guest image (vmlinuz, initramfs and the qcow2, or a .tar.zst). The v0.3.0 installer already includes one." });
      return { ok: false, error: message };
    }
  });
  ipcMain.handle("engine:downloadImage", async () => {
    const destDir = path.join(app.getPath("userData"), "guest");
    const tar = path.join(destDir, GUEST_TARBALL);
    sendEngine({ status: "downloading", message: "Downloading the sandbox guest image…", progress: 0 });
    try {
      await downloadFile(GUEST_RELEASE_URL, tar, (pct, msg) => sendEngine({ status: "downloading", message: msg, progress: pct }));
      guest = await extractGuestTarball(tar, destDir, cmdRun);
      const s = await refreshEngine();
      sendEngine(s);
      return { ok: true };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      sendEngine({
        status: "error",
        message,
        hint: "If the repository is private, download the guest archive from the release page (same place as the installer) and choose it with “Open guest image…”.",
      });
      return { ok: false, error: message };
    }
  });
  // Compat with v0.1 renderer names
  ipcMain.handle("docker:status", async () => engine);
  ipcMain.handle("docker:check", async () => {
    const s = await refreshEngine();
    sendEngine(s);
    return s;
  });

  ipcMain.handle("tab:open", async (_e, url: string, mode?: "browse" | "scan") => {
    try {
      return await openTab(url, mode || "browse");
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const id = newSessionId();
      const info: TabInfo = { id, title: "Error", url, status: "error", mode: mode || "browse", canGoBack: false, canGoForward: false, error: message };
      tabs.set(id, { info });
      activeTabId = id;
      sendTabs();
      return info;
    }
  });
  ipcMain.handle("tab:close", (_e, id: string) => closeTab(id));
  ipcMain.handle("tab:focus", (_e, id: string) => {
    if (tabs.has(id)) activeTabId = id;
    sendTabs();
  });
  ipcMain.handle("tab:navigate", async (_e, id: string, url: string) => {
    const t = tabs.get(id);
    if (!t) return;
    const clean = refang(url);
    t.info.url = clean;
    if (DEMO) {
      const opened = await openTab(clean, t.info.mode);
      await closeTab(id);
      activeTabId = opened.id;
      sendTabs();
      return;
    }
    await apiPost(t, "/navigate", { url: clean });
    sendTabs();
  });
  ipcMain.handle("tab:back", async (_e, id: string) => {
    const t = tabs.get(id);
    if (t && !DEMO) await apiPost(t, "/back");
  });
  ipcMain.handle("tab:forward", async (_e, id: string) => {
    const t = tabs.get(id);
    if (t && !DEMO) await apiPost(t, "/forward");
  });
  ipcMain.handle("tab:reload", async (_e, id: string) => {
    const t = tabs.get(id);
    if (t && !DEMO) await apiPost(t, "/reload");
  });
  ipcMain.handle("tab:input", async (_e, ev: CdpInputEvent) => {
    const t = tabs.get(ev.tabId);
    if (t?.cdp) await t.cdp.input(ev, { width: 1280, height: 800 });
  });
  ipcMain.handle("tab:export", async (_e, payload: string) => {
    try {
      const rec = JSON.parse(payload) as DownloadInfo & { tabId?: string };
      const tab = rec.tabId ? tabs.get(rec.tabId) : (activeTabId ? tabs.get(activeTabId) : undefined);
      return { ok: true, path: await doExport(tab, rec) };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  });
  ipcMain.handle("bookmarks:list", () => bookmarks.list());
  ipcMain.handle("bookmarks:add", (_e, url: string, title: string) => bookmarks.add(url, title));
  ipcMain.handle("bookmarks:remove", (_e, id: string) => bookmarks.remove(id));

  // v0.1 compat used by older smoke scripts / demo helpers
  ipcMain.handle("session:open", (_e, url: string) => openTab(url, "browse"));
  ipcMain.handle("session:scan", (_e, url: string) => openTab(url, "scan"));
  ipcMain.handle("session:end", async () => {
    if (activeTabId) await closeTab(activeTabId);
  });
  ipcMain.handle("session:export", (_e, payload: string) => {
    const id = payload.startsWith("{") ? payload : JSON.stringify({ id: payload, name: payload, size: 0, state: "scanned" });
    return (async () => {
      try {
        const rec = JSON.parse(id) as DownloadInfo;
        const tab = activeTabId ? tabs.get(activeTabId) : undefined;
        return { ok: true, path: await doExport(tab, rec) };
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : String(err) };
      }
    })();
  });

  createWindow();
  await refreshEngine();
  if (!DEMO) {
    try {
      await unpackIfNeeded();
    } catch (err) {
      log(`unpack: ${err instanceof Error ? err.message : err}`);
    }
  }
  win?.webContents.on("did-finish-load", () => {
    sendEngine(engine);
    sendTabs();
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
  for (const id of [...tabs.keys()]) {
    try {
      await closeTab(id);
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
