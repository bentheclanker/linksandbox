import type { AppInfo, DockerState, SessionState, DownloadInfo } from "../shared/types";

export interface LinkSandboxBridge {
  info: () => Promise<AppInfo>;
  dockerStatus: () => Promise<DockerState>;
  dockerCheck: () => Promise<DockerState>;
  openSession: (url: string) => Promise<SessionState>;
  quickScan: (url: string) => Promise<SessionState>;
  endSession: () => Promise<SessionState>;
  exportDownload: (payload: string) => Promise<{ ok: boolean; path?: string | null; error?: string }>;
  onDockerStatus: (cb: (state: unknown) => void) => () => void;
  onDockerLog: (cb: (chunk: string) => void) => () => void;
  onReport: (cb: (report: unknown) => void) => () => void;
  onState: (cb: (state: unknown) => void) => () => void;
}

declare global {
  interface Window {
    ls: LinkSandboxBridge;
    __ls?: {
      setUrl: (url: string) => void;
      setDocker?: (s: unknown) => void;
      showExport?: (id: string) => void;
      open?: (url?: string) => Promise<void>;
    };
  }
}

export {};
