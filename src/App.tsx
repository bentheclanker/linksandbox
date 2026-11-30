import { useEffect, useState } from "react";
import type { DockerState, DownloadInfo, SessionReport, SessionState, VerdictLevel } from "../shared/types";
import { levelLabel } from "../shared/verdict";

const idleDocker: DockerState = { status: "checking", message: "Checking Docker…" };

export function App() {
  const [url, setUrl] = useState("");
  const [docker, setDocker] = useState<DockerState>(idleDocker);
  const [session, setSession] = useState<SessionState>({ status: "idle" });
  const [buildLog, setBuildLog] = useState("");
  const [exporting, setExporting] = useState<DownloadInfo | null>(null);
  const [busy, setBusy] = useState(false);
  const [version, setVersion] = useState("");
  const [demo, setDemo] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const report: SessionReport | null = session.status === "running" || session.status === "scanning" || session.status === "ended" ? session.report : null;
  const viewerUrl = session.status === "running" ? session.viewerUrl : undefined;
  const running = session.status === "running" || session.status === "starting";

  useEffect(() => {
    const api = window.ls;
    if (!api) return;
    api.info().then((i) => {
      setVersion(i.version);
      setDemo(i.demo);
    });
    api.dockerCheck().then(setDocker);
    const offDocker = api.onDockerStatus((s) => setDocker(s as DockerState));
    const offState = api.onState((s) => setSession(s as SessionState));
    const offReport = api.onReport((r) => {
      setSession((prev) => {
        if (prev.status === "running" || prev.status === "ended" || prev.status === "scanning") {
          return { ...prev, report: r as SessionReport };
        }
        return prev;
      });
    });
    const offLog = api.onDockerLog((chunk) => setBuildLog((s) => (s + chunk).slice(-8000)));
    return () => {
      offDocker();
      offState();
      offReport();
      offLog();
    };
  }, []);

  useEffect(() => {
    window.__ls = {
      setUrl,
      setDocker: (s) => setDocker(s as DockerState),
      showExport: (id) => {
        const dl = report?.downloads?.find((d) => d.id === id || d.name === id);
        if (dl) setExporting(dl);
      },
      open: async (next?: string) => {
        const value = (next ?? url).trim();
        if (next) setUrl(next);
        if (!window.ls || !value) return;
        setBusy(true);
        setNotice(null);
        try {
          setSession(await window.ls.openSession(value));
        } finally {
          setBusy(false);
        }
      },
    };
  }, [report, url]);

  async function openSandbox() {
    if (!window.ls || !url.trim()) return;
    setBusy(true);
    setNotice(null);
    try {
      const next = await window.ls.openSession(url.trim());
      setSession(next);
    } finally {
      setBusy(false);
    }
  }

  async function scanOnly() {
    if (!window.ls || !url.trim()) return;
    setBusy(true);
    setNotice(null);
    try {
      const next = await window.ls.quickScan(url.trim());
      setSession(next);
    } finally {
      setBusy(false);
    }
  }

  async function end() {
    if (!window.ls) return;
    setBusy(true);
    try {
      setSession(await window.ls.endSession());
    } finally {
      setBusy(false);
    }
  }

  async function confirmExport() {
    if (!exporting || !window.ls) return;
    const rec = exporting;
    setExporting(null);
    const res = await window.ls.exportDownload(JSON.stringify(rec));
    if (res.ok && res.path) setNotice(`Exported to ${res.path}. Treat this file as untrusted.`);
    else if (!res.ok) setNotice(res.error || "Export failed.");
  }

  const dockerOk = docker.status === "ready";

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <div className="logo" aria-hidden>🛡</div>
          <div>
            <h1>Link Sandbox</h1>
            <p>Isolated browser{demo ? " · demo" : version ? ` · v${version}` : ""}</p>
          </div>
        </div>
        <form
          className="url-row"
          onSubmit={(e) => {
            e.preventDefault();
            openSandbox();
          }}
        >
          <input
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="Paste a suspicious link (hxxps:// and evil[.]com are fine)"
            spellCheck={false}
            autoFocus
          />
          <button className="btn btn-primary" type="submit" disabled={busy || !url.trim() || (!dockerOk && !demo)}>
            Open in sandbox
          </button>
          <button className="btn" type="button" onClick={scanOnly} disabled={busy || !url.trim() || (!dockerOk && !demo)}>
            Quick scan
          </button>
          <button className="btn btn-danger" type="button" onClick={end} disabled={busy || !running}>
            End session
          </button>
        </form>
        <div className={`docker-pill ${docker.status}`} title={docker.status === "missing" || docker.status === "error" ? docker.message : ""}>
          <span className="dot" />
          {docker.status === "ready" ? "Docker running" : docker.status === "building" ? "Building image" : docker.status === "checking" ? "Checking Docker" : "Docker not running"}
        </div>
      </header>

      {(docker.status === "missing" || docker.status === "error") && (
        <div className={`banner ${docker.status}`} role="alert">
          <h2>{docker.message}</h2>
          <p>{"hint" in docker ? docker.hint : "Start Docker Desktop, then try again."}</p>
          <p style={{ marginTop: 10 }}>
            <button className="btn" type="button" onClick={() => window.ls?.dockerCheck().then(setDocker)}>
              Check again
            </button>
          </p>
        </div>
      )}
      {docker.status === "building" && (
        <div className="banner building">
          <h2>{docker.message}</h2>
          <p>The first build installs Chromium and ClamAV inside the image. Later sessions reuse it.</p>
          <pre>{docker.log || buildLog || "Working…"}</pre>
        </div>
      )}
      {session.status === "error" && (
        <div className="banner error" role="alert">
          <h2>Could not start the sandbox</h2>
          <p>{session.message}</p>
        </div>
      )}
      {session.status === "starting" && (
        <div className="banner building">
          <h2>{session.message}</h2>
        </div>
      )}
      {notice && (
        <div className="banner">
          <p>{notice}</p>
        </div>
      )}

      <div className="body">
        <div className="viewer">
          {viewerUrl ? (
            <iframe className="viewer-frame" title="Sandboxed browser" src={viewerUrl} sandbox="allow-scripts allow-same-origin allow-forms" />
          ) : report && session.status === "ended" && session.mode === "scan" ? (
            <div className="viewer-empty">
              <div>
                <h2>Quick scan finished</h2>
                <p>The link was fetched inside a disposable container. Nothing was opened on Windows. The safety report is on the right.</p>
              </div>
            </div>
          ) : (
            <div className="viewer-empty">
              <div>
                <h2>Nothing leaves the container unless you export it</h2>
                <p>Paste a link and open it in a throwaway Chromium. You can click around, and any download stays in Docker until you choose to export it.</p>
                <p>Need Docker Desktop running first. Defanged links such as <kbd>hxxps://evil[.]com</kbd> work too.</p>
              </div>
            </div>
          )}
        </div>
        <aside className="panel">
          <ReportPanel report={report} onExport={setExporting} />
        </aside>
      </div>

      {exporting && (
        <div className="modal-back" role="dialog" aria-labelledby="export-title">
          <div className="modal">
            <h2 id="export-title">Export this file to Windows?</h2>
            <p>
              <strong>{exporting.name}</strong> is still inside the sandbox. Copying it to this PC means Windows Defender and
              anything else on your machine can see it — and if you open it, it can run.
            </p>
            {exporting.executable && <p>This looks like a program or script. Do not open it unless you completely trust it.</p>}
            {exporting.macro && <p>This looks like a macro-enabled Office file.</p>}
            {exporting.sha256 && <p className="sha">SHA-256 {exporting.sha256}</p>}
            <div className="actions">
              <button className="btn" type="button" onClick={() => setExporting(null)}>
                Keep it in the sandbox
              </button>
              <button className="btn btn-danger" type="button" onClick={confirmExport}>
                Export anyway
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function ReportPanel({ report, onExport }: { report: SessionReport | null; onExport: (d: DownloadInfo) => void }) {
  if (!report) {
    return (
      <>
        <div className="verdict">
          <div className="kicker">Verdict</div>
          <h2>Waiting</h2>
          <p>Open a link in the sandbox to see the redirect chain, TLS, domain age, network requests and any downloads.</p>
        </div>
        <p className="footer-note">
          A “Safe” verdict is not a guarantee. New malware and pages that only attack certain visitors can still get through.
        </p>
      </>
    );
  }
  const level: VerdictLevel = report.level || "caution";
  const reasons = (report.findings || []).filter((f) => f.severity !== "info");
  const finalHost = hostOf(report.final_url || report.current_url || report.input_url);
  return (
    <>
      <div className={`verdict ${level}`}>
        <div className="kicker">Verdict · {report.verdict || levelLabel(level)}</div>
        <h2>{levelLabel(level)}</h2>
        <p>
          {reasons[0]?.detail ||
            (level === "safe" ? "No warning signs from the checks that ran." : "See the reasons below.")}
        </p>
      </div>

      <section>
        <h3>Link</h3>
        <dl className="kv">
          <dt>Pasted</dt>
          <dd>{report.input_url}</dd>
          <dt>Final URL</dt>
          <dd>{report.final_url || report.current_url || "—"}</dd>
          <dt>Domain</dt>
          <dd>{report.domain_info?.domain || finalHost || "—"}</dd>
        </dl>
      </section>

      {!!report.redirects?.length && (
        <section>
          <h3>Redirect chain</h3>
          <ol className="chain">
            {report.redirects.map((h, i) => (
              <li key={i}>
                {h.status ? <span className="status">{h.status}</span> : null}
                {h.to || h.from}
              </li>
            ))}
          </ol>
        </section>
      )}

      <section>
        <h3>TLS</h3>
        {report.tls ? (
          <dl className="kv">
            <dt>Host</dt>
            <dd>{report.tls.host}</dd>
            <dt>Issuer</dt>
            <dd>{report.tls.issuer || "—"}</dd>
            <dt>Issued</dt>
            <dd>
              {report.tls.issued || "—"}
              {typeof report.tls.cert_age_days === "number" ? ` (${report.tls.cert_age_days} days ago)` : ""}
            </dd>
            {report.tls.note ? (
              <>
                <dt>Note</dt>
                <dd>{report.tls.note}</dd>
              </>
            ) : null}
          </dl>
        ) : (
          <p className="footer-note">No certificate details yet.</p>
        )}
      </section>

      <section>
        <h3>Domain age</h3>
        {report.domain_info ? (
          <dl className="kv">
            <dt>Registered</dt>
            <dd>{report.domain_info.registered || report.domain_info.note || "Unknown"}</dd>
            <dt>Age</dt>
            <dd>{typeof report.domain_info.age_days === "number" ? `${report.domain_info.age_days} days` : "—"}</dd>
            <dt>Registrar</dt>
            <dd>{report.domain_info.registrar || "—"}</dd>
          </dl>
        ) : (
          <p className="footer-note">Domain age is looked up with RDAP (no API key). It may be unavailable for some TLDs.</p>
        )}
      </section>

      {!!reasons.length && (
        <section>
          <h3>Why this verdict</h3>
          <ul className="findings">
            {reasons.map((f, i) => (
              <li key={i} className={f.severity}>
                <div className="sev">{f.severity}</div>
                <div>
                  <span className="check">{f.check}</span>
                  {f.detail}
                </div>
              </li>
            ))}
          </ul>
        </section>
      )}

      {!!report.downloads?.length && (
        <section>
          <h3>Downloads (kept in the container)</h3>
          {report.downloads.map((d) => (
            <div className="dl" key={d.id}>
              <h4>{d.name}</h4>
              <div className="flags">
                {d.auto ? <span className="tag bad">Auto-download</span> : null}
                {d.executable ? <span className="tag bad">Executable</span> : null}
                {d.macro ? <span className="tag bad">Macros</span> : null}
                {d.typeMismatch ? <span className="tag bad">Type mismatch</span> : null}
                <span className="tag">{formatSize(d.size)}</span>
                {d.realType ? <span className="tag">{d.realType}</span> : null}
              </div>
              {d.sha256 ? <div className="sha">SHA-256 {d.sha256}</div> : null}
              {d.extension || d.mime ? (
                <p className="footer-note">
                  Extension {d.extension ? `.${d.extension}` : "(none)"}
                  {d.mime ? ` · reported type ${d.mime}` : ""}
                </p>
              ) : null}
              <p style={{ margin: "8px 0 0" }}>
                <button className="btn" type="button" onClick={() => onExport(d)}>
                  Export to host…
                </button>
              </p>
            </div>
          ))}
        </section>
      )}

      {!!report.requests?.length && (
        <section>
          <h3>Network requests ({report.requests.length})</h3>
          <div className="reqs">
            <table>
              <thead>
                <tr>
                  <th>Status</th>
                  <th>URL</th>
                </tr>
              </thead>
              <tbody>
                {report.requests.slice(-80).map((r) => (
                  <tr key={r.id}>
                    <td>{r.failed ? "fail" : r.status ?? ""}</td>
                    <td className="url">
                      {r.method} {r.url}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
      <p className="footer-note">
        The sandbox protects this PC, not your accounts. Do not type real passwords into a site you are testing. A clean
        verdict is not a guarantee.
      </p>
    </>
  );
}

function hostOf(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}

function formatSize(n?: number): string {
  if (!n && n !== 0) return "size unknown";
  if (n < 1024) return `${n} bytes`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

