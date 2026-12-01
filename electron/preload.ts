import { contextBridge, ipcRenderer } from "electron";

contextBridge.exposeInMainWorld("ls", {
  info: () => ipcRenderer.invoke("app:info"),
  engineStatus: () => ipcRenderer.invoke("engine:status"),
  engineCheck: () => ipcRenderer.invoke("engine:check"),
  importImage: () => ipcRenderer.invoke("engine:importImage"),
  downloadImage: () => ipcRenderer.invoke("engine:downloadImage"),
  enableVirt: () => ipcRenderer.invoke("engine:enableVirt"),
  restartHost: () => ipcRenderer.invoke("engine:restartHost"),
  openTab: (url: string, mode?: "browse" | "scan") => ipcRenderer.invoke("tab:open", url, mode),
  closeTab: (id: string) => ipcRenderer.invoke("tab:close", id),
  focusTab: (id: string) => ipcRenderer.invoke("tab:focus", id),
  navigate: (id: string, url: string) => ipcRenderer.invoke("tab:navigate", id, url),
  back: (id: string) => ipcRenderer.invoke("tab:back", id),
  forward: (id: string) => ipcRenderer.invoke("tab:forward", id),
  reload: (id: string) => ipcRenderer.invoke("tab:reload", id),
  input: (ev: unknown) => ipcRenderer.invoke("tab:input", ev),
  exportDownload: (payload: string) => ipcRenderer.invoke("tab:export", payload),
  bookmarks: () => ipcRenderer.invoke("bookmarks:list"),
  addBookmark: (url: string, title: string) => ipcRenderer.invoke("bookmarks:add", url, title),
  removeBookmark: (id: string) => ipcRenderer.invoke("bookmarks:remove", id),
  // v0.1 names kept for demo helpers / older tests
  dockerStatus: () => ipcRenderer.invoke("engine:status"),
  dockerCheck: () => ipcRenderer.invoke("engine:check"),
  openSession: (url: string) => ipcRenderer.invoke("tab:open", url, "browse"),
  quickScan: (url: string) => ipcRenderer.invoke("tab:open", url, "scan"),
  endSession: () => ipcRenderer.invoke("session:end"),
  onEngineStatus: (cb: (state: unknown) => void) => {
    const fn = (_e: unknown, state: unknown) => cb(state);
    ipcRenderer.on("engine:status", fn);
    return () => ipcRenderer.removeListener("engine:status", fn);
  },
  onDockerStatus: (cb: (state: unknown) => void) => {
    const fn = (_e: unknown, state: unknown) => cb(state);
    ipcRenderer.on("engine:status", fn);
    ipcRenderer.on("docker:status", fn);
    return () => {
      ipcRenderer.removeListener("engine:status", fn);
      ipcRenderer.removeListener("docker:status", fn);
    };
  },
  onDockerLog: (cb: (chunk: string) => void) => {
    const fn = (_e: unknown, chunk: string) => cb(chunk);
    ipcRenderer.on("docker:log", fn);
    return () => ipcRenderer.removeListener("docker:log", fn);
  },
  onTabs: (cb: (state: unknown) => void) => {
    const fn = (_e: unknown, state: unknown) => cb(state);
    ipcRenderer.on("tabs:update", fn);
    return () => ipcRenderer.removeListener("tabs:update", fn);
  },
  onFrame: (cb: (frame: unknown) => void) => {
    const fn = (_e: unknown, frame: unknown) => cb(frame);
    ipcRenderer.on("tab:frame", fn);
    return () => ipcRenderer.removeListener("tab:frame", fn);
  },
  onReport: (cb: (report: unknown) => void) => {
    const fn = (_e: unknown, report: unknown) => cb(report);
    ipcRenderer.on("session:report", fn);
    return () => ipcRenderer.removeListener("session:report", fn);
  },
  onState: (cb: (state: unknown) => void) => {
    const fn = (_e: unknown, state: unknown) => cb(state);
    ipcRenderer.on("session:state", fn);
    return () => ipcRenderer.removeListener("session:state", fn);
  },
});
