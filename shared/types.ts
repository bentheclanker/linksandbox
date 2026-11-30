export type Severity = "malicious" | "high" | "medium" | "low" | "info";
export type InternalVerdict = "NO THREATS FOUND" | "CAUTION" | "SUSPICIOUS" | "MALICIOUS";
export type VerdictLevel = "safe" | "caution" | "dangerous";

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
}

export type DockerState =
  | { status: "checking"; message: string }
  | { status: "missing"; message: string; hint: string }
  | { status: "ready"; message: string; version?: string }
  | { status: "building"; message: string; log?: string }
  | { status: "error"; message: string };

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

export interface AppInfo {
  version: string;
  demo: boolean;
}
