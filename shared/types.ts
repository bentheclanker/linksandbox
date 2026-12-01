export type Severity = "malicious" | "high" | "medium" | "low" | "info";
export type InternalVerdict = "NO THREATS FOUND" | "CAUTION" | "SUSPICIOUS" | "MALICIOUS";
export type VerdictLevel = "safe" | "caution" | "dangerous";
export type AccelKind = "kvm" | "whpx" | "tcg";
export type EngineKind = "qemu" | "docker";

export interface Finding {
  severity: Severity;
  check: string;
  detail: string;
}

export interface RedirectHop {
  from: string;
  to: string;
  status?: number;
}

export interface TlsInfo {
  host: string;
  issuer?: string;
  issued?: string;
  cert_age_days?: number;
  note?: string;
  valid?: boolean;
}

export interface DomainInfo {
  domain: string;
  registered?: string;
  registrar?: string;
  age_days?: number;
  note?: string;
}

export interface NetworkRequest {
  id: string;
  method: string;
  url: string;
  status?: number;
  mime?: string;
  type?: string;
  size?: number;
  failed?: string;
  timestamp: number;
}

export interface DownloadInfo {
  id: string;
  name: string;
  path?: string;
  url?: string;
  size: number;
  sha256?: string;
  mime?: string;
  description?: string;
  kind?: string;
  extension?: string;
  realType?: string;
  typeMismatch?: boolean;
  executable?: boolean;
  macro?: boolean;
  auto?: boolean;
  entropy?: number;
  findings?: Finding[];
  error?: string;
  state: "in-progress" | "completed" | "cancelled" | "scanned";
  tabId?: string;
}

export interface SessionReport {
  input_url: string;
  current_url?: string;
  final_url?: string;
  scanned_at: string;
  redirects: RedirectHop[];
  findings: Finding[];
  domain_info?: DomainInfo;
  tls?: TlsInfo;
  requests?: NetworkRequest[];
  popups?: { url: string; timestamp: number }[];
  autoDownloads?: number;
  downloads?: DownloadInfo[];
  file?: Record<string, unknown>;
  score?: number;
  verdict?: InternalVerdict;
  level?: VerdictLevel;
  canGoBack?: boolean;
  canGoForward?: boolean;
}

/** @deprecated Use EngineState. Kept so older tests and Docker fallback still typecheck. */
export type DockerState =
  | { status: "checking"; message: string }
  | { status: "missing"; message: string; hint: string }
  | { status: "ready"; message: string; version?: string; engine?: EngineKind; accel?: AccelKind; slow?: boolean; warning?: string }
  | { status: "building"; message: string; log?: string }
  | { status: "downloading"; message: string; progress?: number; log?: string }
  | { status: "error"; message: string; hint?: string };

export type EngineState = DockerState & {
  engine?: EngineKind;
  accel?: AccelKind;
  slow?: boolean;
  warning?: string;
  bundled?: boolean;
  canEnableVirt?: boolean;
  needsRestart?: boolean;
};

export type SessionState =
  | { status: "idle" }
  | { status: "starting"; message: string }
  | {
      status: "running" | "scanning" | "ended";
      id: string;
      viewerUrl?: string;
      report: SessionReport;
      mode: "browse" | "scan";
    }
  | { status: "error"; message: string };

export interface TabInfo {
  id: string;
  title: string;
  url: string;
  status: "idle" | "starting" | "running" | "error";
  mode: "browse" | "scan";
  report?: SessionReport;
  viewerUrl?: string;
  viewerKind?: "cdp" | "novnc" | "demo";
  canGoBack: boolean;
  canGoForward: boolean;
  error?: string;
}

export interface Bookmark {
  id: string;
  title: string;
  url: string;
}

export interface AppInfo {
  version: string;
  demo: boolean;
  engine?: EngineKind;
  accel?: AccelKind;
}

export interface CdpFrame {
  tabId: string;
  data: string; // base64 jpeg
  width: number;
  height: number;
  sessionId?: string;
}

export interface CdpInputEvent {
  tabId: string;
  kind: "mousePressed" | "mouseReleased" | "mouseMoved" | "mouseWheel" | "keyDown" | "keyUp" | "char";
  x?: number;
  y?: number;
  button?: "left" | "right" | "middle";
  clickCount?: number;
  deltaX?: number;
  deltaY?: number;
  key?: string;
  code?: string;
  text?: string;
  modifiers?: number;
}
