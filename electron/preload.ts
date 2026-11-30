import { contextBridge, ipcRenderer } from "electron";

contextBridge.exposeInMainWorld("ls", {
  info: () => ipcRenderer.invoke("app:info"),
  dockerStatus: () => ipcRenderer.invoke("docker:status"),
  dockerCheck: () => ipcRenderer.invoke("docker:check"),
  openSession: (url: string) => ipcRenderer.invoke("session:open", url),
  quickScan: (url: string) => ipcRenderer.invoke("session:scan", url),
  endSession: () => ipcRenderer.invoke("session:end"),
  exportDownload: (id: string) => ipcRenderer.invoke("session:export", id),
  onDockerStatus: (cb: (state: unknown) => void) => {
    const fn = (_e: unknown, state: unknown) => cb(state);
    ipcRenderer.on("docker:status", fn);
    return () => ipcRenderer.removeListener("docker:status", fn);
  },
  onDockerLog: (cb: (chunk: string) => void) => {
    const fn = (_e: unknown, chunk: string) => cb(chunk);
    ipcRenderer.on("docker:log", fn);
    return () => ipcRenderer.removeListener("docker:log", fn);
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

export type LinkSandboxApi = typeof window extends { ls: infer T } ? T : never;
