import { useEffect, useRef, useState } from "react";
import type { Bookmark, CdpFrame, DownloadInfo, EngineState, SessionReport, TabInfo, VerdictLevel } from "../shared/types";
import { levelLabel } from "../shared/verdict";

const idleEngine: EngineState = { status: "checking", message: "Checking the sandbox…" };

export function App() {
  const [engine, setEngine] = useState<EngineState>(idleEngine);
  const [tabs, setTabs] = useState<TabInfo[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [url, setUrl] = useState("");
  const [editingUrl, setEditingUrl] = useState(false);
  const [bookmarks, setBookmarks] = useState<Bookmark[]>([]);
  const [exporting, setExporting] = useState<DownloadInfo | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [version, setVersion] = useState("");
  const [demo, setDemo] = useState(false);
  const [busy, setBusy] = useState(false);
  const [showReport, setShowReport] = useState(true);
  const [frames, setFrames] = useState<Record<string, string>>({});
  const urlRef = useRef(url);
  urlRef.current = url;

  const active = tabs.find((t) => t.id === activeId) || null;
  const report = active?.report || null;
  const downloads = report?.downloads || [];

  useEffect(() => {
    const api = window.ls;
    if (!api) return;
    api.info().then((i) => {
      setVersion(i.version);
      setDemo(i.demo);
    });
    api.engineCheck().then(setEngine);
    api.bookmarks().then(setBookmarks).catch(() => undefined);
    const offE = api.onEngineStatus((s) => setEngine(s as EngineState));
    const offD = api.onDockerStatus((s) => setEngine(s as EngineState));
    const offT = api.onTabs((s) => {
      const st = s as { tabs: TabInfo[]; activeId: string | null };
      setTabs(st.tabs);
      setActiveId(st.activeId);
      const cur = st.tabs.find((t) => t.id === st.activeId);
      if (cur && !editingUrl) setUrl(cur.url);
    });
    const offF = api.onFrame((f) => {
      const frame = f as CdpFrame;
      setFrames((prev) => ({ ...prev, [frame.tabId]: `data:image/jpeg;base64,${frame.data}` }));
    });
    return () => {
      offE();
      offD();
      offT();
      offF();
    };
  }, [editingUrl]);

  useEffect(() => {
    window.__ls = {
      setUrl,
      setDocker: (s) => setEngine(s as EngineState),
      setEngine: (s) => setEngine(s as EngineState),
      showExport: (id) => {
        const dl = (active?.report?.downloads || []).find((d) => d.id === id || d.name === id);
        if (dl) setExporting({ ...dl, tabId: active?.id } as DownloadInfo & { tabId?: string });
      },
      open: async (next?: string) => {
        const value = (next ?? urlRef.current).trim();
        if (next) setUrl(next);
        if (!window.ls || !value) return;
        setBusy(true);
        try {
          await window.ls.openTab(value, "browse");
        } finally {
          setBusy(false);
        }
      },
      scan: async (next?: string) => {
        const value = (next ?? urlRef.current).trim();
        if (!window.ls || !value) return;
        setBusy(true);
        try {
          await window.ls.openTab(value, "scan");
        } finally {
          setBusy(false);
        }
      },
      newTab: () => {
        setActiveId(null);
        setUrl("");
      },
    };
  }, [active]);

  const engineOk = engine.status === "ready";

  async function go(mode: "browse" | "scan" = "browse") {
    if (!window.ls || !url.trim()) return;
    setBusy(true);
    setNotice(null);
    try {
      await window.ls.openTab(url.trim(), mode);
    } finally {
      setBusy(false);
    }
  }

  async function confirmExport() {
    if (!exporting || !window.ls) return;
    const rec = { ...exporting, tabId: active?.id };
    setExporting(null);
    const res = await window.ls.exportDownload(JSON.stringify(rec));
    if (res.ok && res.path) setNotice(`Exported to ${res.path}. Treat this file as untrusted.`);
    else if (!res.ok) setNotice(res.error || "Export failed.");
  }

  return (
    <div className="app chrome">
      <div className="tabstrip">
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            className={`tab ${t.id === activeId ? "active" : ""} ${t.report?.level || ""}`}
            onClick={() => window.ls?.focusTab(t.id)}
          >
            <span className={`tab-dot ${t.report?.level || t.status}`} />
            <span className="tab-title">{t.title || "New tab"}</span>
            <span
              className="tab-x"
              onClick={(e) => {
                e.stopPropagation();
                window.ls?.closeTab(t.id);
              }}
            >
              ×
            </span>
          </button>
        ))}
        <button type="button" className="tab new" title="New tab" onClick={() => { setActiveId(null); setUrl(""); }}>
          +
        </button>
        <div className="tabstrip-end">
          <span className="brand-mini">Link Sandbox{demo ? " · demo" : version ? ` · v${version}` : ""}</span>
        </div>
      </div>

      <div className="toolbar">
        <button className="nav" type="button" disabled={!active?.canGoBack} onClick={() => active && window.ls?.back(active.id)} title="Back">←</button>
        <button className="nav" type="button" disabled={!active?.canGoForward} onClick={() => active && window.ls?.forward(active.id)} title="Forward">→</button>
        <button className="nav" type="button" disabled={!active || active.status !== "running"} onClick={() => active && window.ls?.reload(active.id)} title="Refresh">↻</button>
        <form
          className="omnibox"
          onSubmit={(e) => {
            e.preventDefault();
            if (active && engineOk) window.ls?.navigate(active.id, url);
            else go("browse");
          }}
        >
          <VerdictBadge level={active?.report?.level} status={active?.status} />
          <input
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            onFocus={() => setEditingUrl(true)}
            onBlur={() => setEditingUrl(false)}
            placeholder="Search or paste a suspicious link (hxxps:// and evil[.]com are fine)"
            spellCheck={false}
            autoFocus
          />
        </form>
        <button className="btn" type="button" disabled={busy || !url.trim() || (!engineOk && !demo)} onClick={() => go("browse")}>
          Open
        </button>
        <button className="btn" type="button" disabled={busy || !url.trim() || (!engineOk && !demo)} onClick={() => go("scan")}>
          Quick scan
        </button>
        <button className="btn" type="button" title="Bookmark this page" disabled={!active} onClick={async () => {
          if (!active || !window.ls) return;
          setBookmarks(await window.ls.addBookmark(active.url, active.title));
        }}>★</button>
        <button className={`btn ${showReport ? "on" : ""}`} type="button" onClick={() => setShowReport((v) => !v)}>
          Report
        </button>
        <div className={`engine-pill ${engine.status} ${"slow" in engine && engine.slow ? "slow" : ""}`} title={"warning" in engine ? engine.warning : engine.message}>
          <span className="dot" />
          {engine.status === "ready" ? (("slow" in engine && engine.slow) ? "Slow (TCG)" : ("engine" in engine && engine.engine === "docker") ? "Docker fallback" : "Sandbox ready") : engine.status === "checking" ? "Checking" : engine.status === "downloading" || engine.status === "building" ? "Setting up" : "Needs setup"}
        </div>
      </div>

      {bookmarks.length > 0 && (
        <div className="bookmarks">
          {bookmarks.map((b) => (
            <button key={b.id} type="button" className="bm" onClick={() => { setUrl(b.url); window.ls?.openTab(b.url, "browse"); }} onContextMenu={(e) => { e.preventDefault(); window.ls?.removeBookmark(b.id).then(setBookmarks); }}>
              {b.title}
            </button>
          ))}
        </div>
      )}

      {(engine.status === "missing" || engine.status === "error") && (
        <div className={`banner ${engine.status}`} role="alert">
          <h2>{engine.message}</h2>
          <p>{"hint" in engine ? engine.hint : ""}</p>
          <p className="banner-actions">
            {"canEnableVirt" in engine && engine.canEnableVirt ? (
              <button className="btn btn-primary" type="button" onClick={() => window.ls?.enableVirt().then(() => window.ls?.engineCheck().then(setEngine))}>Enable Windows Hypervisor Platform</button>
            ) : null}
            <button className="btn" type="button" onClick={() => window.ls?.engineCheck().then(setEngine)}>Check again</button>
          </p>
        </div>
      )}
      {engine.status === "ready" && "warning" in engine && engine.warning && (
        <div className="banner building" role="status">
          <p>{engine.warning}</p>
          <p className="banner-actions">
            {"canEnableVirt" in engine && engine.canEnableVirt ? (
              <button className="btn btn-primary" type="button" onClick={async () => {
                const r = await window.ls?.enableVirt();
                const s = await window.ls?.engineCheck();
                if (s) setEngine(s);
                if (r && "error" in r && r.error && !r.ok) setNotice(r.error);
              }}>Enable Windows Hypervisor Platform</button>
            ) : null}
            {"needsRestart" in engine && engine.needsRestart ? (
              <button className="btn btn-primary" type="button" onClick={() => window.ls?.restartHost()}>Restart now</button>
            ) : null}
          </p>
        </div>
      )}
      {(engine.status === "downloading" || engine.status === "building") && (
        <div className="banner building">
          <h2>{engine.message}</h2>
          {"progress" in engine && typeof engine.progress === "number" ? <p>{Math.round(engine.progress * 100)}%</p> : null}
        </div>
      )}
      {notice && (
        <div className="banner"><p>{notice}</p></div>
      )}

      <div className={`body ${showReport ? "with-report" : "full"}`}>
        <div className="viewer">
          {active?.status === "starting" ? (
            <div className="viewer-empty">
              <h2>Starting a disposable sandbox…</h2>
              <p>Each tab boots its own Linux microVM from a throwaway disk overlay. The first boot can take a little while, especially in slow software mode.</p>
            </div>
          ) : active?.status === "error" ? (
            <div className="viewer-empty">
              <h2>This tab could not start</h2>
              <p>{active.error}</p>
            </div>
          ) : active?.viewerKind === "cdp" && frames[active.id] ? (
            <img
              className="viewer-frame"
              alt="Sandboxed page"
              src={frames[active.id]}
              onMouseDown={(e) => sendPointer(active.id, "mousePressed", e)}
              onMouseUp={(e) => sendPointer(active.id, "mouseReleased", e)}
              onMouseMove={(e) => sendPointer(active.id, "mouseMoved", e)}
              draggable={false}
            />
          ) : active?.viewerUrl ? (
            <iframe className="viewer-frame" title="Sandboxed browser" src={active.viewerUrl} sandbox="allow-scripts allow-same-origin allow-forms" />
          ) : (
            <div className="viewer-empty">
              <h2>A throwaway browser, not your computer</h2>
              <p>Paste a link and open it in a disposable Linux microVM. Tabs are isolated from each other and from Windows or Linux. Downloads stay inside until you export them.</p>
            </div>
          )}
        </div>
        {showReport && (
          <aside className="panel">
            <ReportPanel report={report} onExport={(d) => setExporting({ ...d, tabId: active?.id } as DownloadInfo)} />
          </aside>
        )}
      </div>

      {downloads.length > 0 && (
        <div className="dlbar">
          {downloads.map((d) => (
            <div className="dlchip" key={d.id}>
              <span className="name">{d.name}</span>
              <span className="meta">{formatSize(d.size)}{d.executable ? " · executable" : ""}{d.macro ? " · macros" : ""}</span>
              <button type="button" className="btn" onClick={() => setExporting({ ...d, tabId: active?.id } as DownloadInfo)}>Export…</button>
            </div>
          ))}
        </div>
      )}

      {exporting && (
        <div className="modal-back" role="dialog" aria-labelledby="export-title">
          <div className="modal">
            <h2 id="export-title">Export this file out of the sandbox?</h2>
            <p>
              <strong>{exporting.name}</strong> is still inside the disposable VM. Copying it to this computer means your antivirus and anything else on the machine can see it — and if you open it, it can run.
            </p>
            {exporting.executable && <p>This looks like a program or script. Do not open it unless you completely trust it.</p>}
            {exporting.macro && <p>This looks like a macro-enabled Office file.</p>}
            {exporting.sha256 && <p className="sha">SHA-256 {exporting.sha256}</p>}
            <div className="actions">
              <button className="btn" type="button" onClick={() => setExporting(null)}>Keep it in the sandbox</button>
              <button className="btn btn-danger" type="button" onClick={confirmExport}>Export anyway</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function sendPointer(tabId: string, kind: "mousePressed" | "mouseReleased" | "mouseMoved", e: React.MouseEvent<HTMLImageElement>) {
  const rect = e.currentTarget.getBoundingClientRect();
  const x = ((e.clientX - rect.left) / rect.width) * (e.currentTarget.naturalWidth || 1280);
  const y = ((e.clientY - rect.top) / rect.height) * (e.currentTarget.naturalHeight || 800);
  void window.ls?.input({
    tabId,
    kind,
    x,
    y,
    button: e.button === 2 ? "right" : e.button === 1 ? "middle" : "left",
    clickCount: e.detail || 1,
  });
}

function VerdictBadge({ level, status }: { level?: VerdictLevel; status?: string }) {
  if (status === "starting") return <span className="vbadge starting">…</span>;
  if (!level) return <span className="vbadge idle">○</span>;
  return <span className={`vbadge ${level}`}>{level === "dangerous" ? "Dangerous" : level === "caution" ? "Caution" : "Safe"}</span>;
}

function ReportPanel({ report, onExport }: { report: SessionReport | null; onExport: (d: DownloadInfo) => void }) {
  if (!report) {
    return (
      <>
        <div className="verdict">
          <div className="kicker">Verdict</div>
          <h2>Waiting</h2>
          <p>Open a link in a sandbox tab to see the redirect chain, TLS, domain age, network requests and any downloads.</p>
        </div>
        <p className="footer-note">A “Safe” verdict is not a guarantee.</p>
      </>
    );
  }
  const level: VerdictLevel = report.level || "caution";
  const reasons = (report.findings || []).filter((f) => f.severity !== "info");
  return (
    <>
      <div className={`verdict ${level}`}>
        <div className="kicker">Verdict · {report.verdict || levelLabel(level)}</div>
        <h2>{levelLabel(level)}</h2>
        <p>{reasons[0]?.detail || (level === "safe" ? "No warning signs from the checks that ran." : "See the reasons below.")}</p>
      </div>
      <section>
        <h3>Link</h3>
        <dl className="kv">
          <dt>Pasted</dt><dd>{report.input_url}</dd>
          <dt>Final URL</dt><dd>{report.final_url || report.current_url || "—"}</dd>
          <dt>Domain</dt><dd>{report.domain_info?.domain || hostOf(report.final_url || report.current_url || "") || "—"}</dd>
        </dl>
      </section>
      {!!report.redirects?.length && (
        <section>
          <h3>Redirect chain</h3>
          <ol className="chain">
            {report.redirects.map((h, i) => (
              <li key={i}>{h.status ? <span className="status">{h.status}</span> : null}{h.to || h.from}</li>
            ))}
          </ol>
        </section>
      )}
      <section>
        <h3>TLS</h3>
        {report.tls ? (
          <dl className="kv">
            <dt>Host</dt><dd>{report.tls.host}</dd>
            <dt>Issuer</dt><dd>{report.tls.issuer || "—"}</dd>
            <dt>Issued</dt><dd>{report.tls.issued || "—"}{typeof report.tls.cert_age_days === "number" ? ` (${report.tls.cert_age_days} days ago)` : ""}</dd>
          </dl>
        ) : <p className="footer-note">No certificate details yet.</p>}
      </section>
      <section>
        <h3>Domain age</h3>
        {report.domain_info ? (
          <dl className="kv">
            <dt>Registered</dt><dd>{report.domain_info.registered || report.domain_info.note || "Unknown"}</dd>
            <dt>Age</dt><dd>{typeof report.domain_info.age_days === "number" ? `${report.domain_info.age_days} days` : "—"}</dd>
            <dt>Registrar</dt><dd>{report.domain_info.registrar || "—"}</dd>
          </dl>
        ) : <p className="footer-note">Domain age is looked up with RDAP (no API key).</p>}
      </section>
      {!!reasons.length && (
        <section>
          <h3>Why this verdict</h3>
          <ul className="findings">
            {reasons.map((f, i) => (
              <li key={i} className={f.severity}>
                <div className="sev">{f.severity}</div>
                <div><span className="check">{f.check}</span>{f.detail}</div>
              </li>
            ))}
          </ul>
        </section>
      )}
      {!!report.downloads?.length && (
        <section>
          <h3>Downloads (kept in the sandbox)</h3>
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
              <p><button className="btn" type="button" onClick={() => onExport(d)}>Export to host…</button></p>
            </div>
          ))}
        </section>
      )}
      {!!report.requests?.length && (
        <section>
          <h3>Network requests ({report.requests.length})</h3>
          <div className="reqs">
            <table>
              <thead><tr><th>Status</th><th>URL</th></tr></thead>
              <tbody>
                {report.requests.slice(-80).map((r) => (
                  <tr key={r.id}><td>{r.failed ? "fail" : r.status ?? ""}</td><td className="url">{r.method} {r.url}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
      <p className="footer-note">The sandbox protects this computer, not your accounts. Do not type real passwords into a site you are testing.</p>
    </>
  );
}

function hostOf(url: string): string {
  try { return new URL(url).hostname; } catch { return ""; }
}
function formatSize(n?: number): string {
  if (!n && n !== 0) return "size unknown";
  if (n < 1024) return `${n} bytes`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
