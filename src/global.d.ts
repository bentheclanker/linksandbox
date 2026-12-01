import type { AppInfo, Bookmark, CdpFrame, DownloadInfo, EngineState, TabInfo } from "../shared/types";

export interface LinkSandboxBridge {
  info: () => Promise<AppInfo>;
  engineStatus: () => Promise<EngineState>;
  engineCheck: () => Promise<EngineState>;
  importImage: () => Promise<{ ok: boolean; error?: string }>;
  downloadImage: () => Promise<{ ok: boolean; error?: string }>;
  enableVirt: () => Promise<{ ok: boolean; error?: string }>;
  restartHost: () => Promise<{ ok: boolean; message?: string }>;
  openTab: (url: string, mode?: "browse" | "scan") => Promise<TabInfo>;
  closeTab: (id: string) => Promise<void>;
  focusTab: (id: string) => Promise<void>;
  navigate: (id: string, url: string) => Promise<void>;
  back: (id: string) => Promise<void>;
  forward: (id: string) => Promise<void>;
  reload: (id: string) => Promise<void>;
  input: (ev: unknown) => Promise<void>;
  exportDownload: (payload: string) => Promise<{ ok: boolean; path?: string | null; error?: string }>;
  bookmarks: () => Promise<Bookmark[]>;
  addBookmark: (url: string, title: string) => Promise<Bookmark[]>;
  removeBookmark: (id: string) => Promise<Bookmark[]>;
  dockerStatus: () => Promise<EngineState>;
  dockerCheck: () => Promise<EngineState>;
  openSession: (url: string) => Promise<TabInfo>;
  quickScan: (url: string) => Promise<TabInfo>;
  endSession: () => Promise<void>;
  onEngineStatus: (cb: (state: unknown) => void) => () => void;
  onDockerStatus: (cb: (state: unknown) => void) => () => void;
  onDockerLog: (cb: (chunk: string) => void) => () => void;
  onTabs: (cb: (state: unknown) => void) => () => void;
  onFrame: (cb: (frame: unknown) => void) => () => void;
  onReport: (cb: (report: unknown) => void) => () => void;
  onState: (cb: (state: unknown) => void) => () => void;
}

declare global {
  interface Window {
    ls: LinkSandboxBridge;
    __ls?: {
      setUrl: (url: string) => void;
      setDocker?: (s: unknown) => void;
      setEngine?: (s: unknown) => void;
      showExport?: (id: string) => void;
      open?: (url?: string) => Promise<void>;
      scan?: (url?: string) => Promise<void>;
      newTab?: () => void;
    };
  }
}

export {};
