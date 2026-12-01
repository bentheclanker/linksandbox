import type { DockerState, EngineState, SessionReport, VerdictLevel } from "../shared/types";
import { scoreFindings, toLevel } from "../shared/verdict";

export function demoEngineReady(): EngineState {
  return { status: "ready", message: "Sandbox ready (kvm).", engine: "qemu", accel: "kvm" };
}

export function demoEngineSlow(): EngineState {
  return {
    status: "ready",
    message: "Sandbox ready (slow software virtualisation).",
    engine: "qemu",
    accel: "tcg",
    slow: true,
    warning: "Hardware virtualisation is not available. The sandbox will run in slow TCG mode.",
  };
}

export function demoEngineMissing(): EngineState {
  return {
    status: "missing",
    message: "The sandbox guest image is not installed yet.",
    hint: "Download linksandbox-guest-0.2.0.tar.zst from the v0.2.0 release (the same place as the installer), put it next to the app or choose it in the file picker, then click Check again. On Linux install QEMU (`sudo apt install qemu-system-x86`) and add your user to the kvm group (`sudo usermod -aG kvm $USER`), then log out and back in. On Windows enable Windows Hypervisor Platform (and Virtual Machine Platform) in Windows Features, turn on virtualisation in the BIOS if needed, and reboot.",
  };
}

export function demoDockerReady(): DockerState {
  return demoEngineReady();
}

export function demoDockerMissing(): DockerState {
  return demoEngineMissing();
}

function base(url: string, extras: Partial<SessionReport>): SessionReport {
  const findings = extras.findings || [];
  const scored = scoreFindings(findings);
  const verdict = extras.verdict ?? scored.verdict;
  const level: VerdictLevel = extras.level ?? (extras.verdict ? toLevel(extras.verdict) : scored.level);
  return {
    input_url: url,
    current_url: extras.current_url || extras.final_url || url,
    final_url: extras.final_url || url,
    scanned_at: extras.scanned_at || "2026-11-30T16:20:00+00:00",
    redirects: extras.redirects || [],
    findings,
    domain_info: extras.domain_info,
    tls: extras.tls,
    requests: extras.requests || [],
    popups: extras.popups || [],
    autoDownloads: extras.autoDownloads || 0,
    downloads: extras.downloads || [],
    file: extras.file,
    score: extras.score ?? scored.score,
    verdict,
    level,
  };
}

export const demoReports = {
  safe: (url: string): SessionReport =>
    base(url, {
      final_url: "https://example.com/",
      current_url: "https://example.com/",
      findings: [],
      verdict: "NO THREATS FOUND",
      level: "safe",
      score: 0,
      domain_info: { domain: "example.com", registered: "1995-08-14T04:00:00Z", registrar: "RESERVED-Internet Assigned Numbers Authority", age_days: 11430 },
      tls: { host: "example.com", issuer: "DigiCert Inc", issued: "2026-01-15", cert_age_days: 319, valid: true },
      requests: [
        { id: "1", method: "GET", url: "https://example.com/", status: 200, mime: "text/html", type: "Document", size: 528, timestamp: 1 },
      ],
    }),
  caution: (url: string): SessionReport =>
    base(url, {
      final_url: "https://auth.wikimedia.org/enwiki/wiki/Special:UserLogin",
      current_url: "https://auth.wikimedia.org/enwiki/wiki/Special:UserLogin",
      findings: [
        { severity: "medium", check: "Web page", detail: "Page asks for a password" },
      ],
      verdict: "CAUTION",
      level: "caution",
      score: 2,
      redirects: [
        { from: url, to: "https://auth.wikimedia.org/metawiki/wiki/Special:CentralAutoLogin/checkLoggedIn", status: 302 },
        { from: "https://auth.wikimedia.org/metawiki/wiki/Special:CentralAutoLogin/checkLoggedIn", to: "https://en.wikipedia.org/w/index.php?title=Special:UserLogin", status: 302 },
        { from: "https://en.wikipedia.org/w/index.php?title=Special:UserLogin", to: "https://auth.wikimedia.org/enwiki/wiki/Special:UserLogin", status: 302 },
      ],
      domain_info: { domain: "wikimedia.org", registered: "2003-03-16T08:22:47.767Z", registrar: "MarkMonitor Inc.", age_days: 8627 },
      tls: { host: "auth.wikimedia.org", issuer: "Let's Encrypt", issued: "2026-10-04", cert_age_days: 57, valid: true },
      requests: [
        { id: "1", method: "GET", url: "https://en.wikipedia.org/w/index.php?title=Special:UserLogin", status: 302, type: "Document", size: 0, timestamp: 1 },
        { id: "2", method: "GET", url: "https://auth.wikimedia.org/enwiki/wiki/Special:UserLogin", status: 200, mime: "text/html", type: "Document", size: 40076, timestamp: 2 },
        { id: "3", method: "GET", url: "https://en.wikipedia.org/w/load.php?lang=en&modules=startup&only=scripts", status: 200, mime: "text/javascript", type: "Script", size: 11204, timestamp: 3 },
      ],
    }),
  dangerous: (url: string): SessionReport =>
    base(url, {
      final_url: "https://paypa1-secure-account.xyz/invoice",
      current_url: "https://paypa1-secure-account.xyz/invoice",
      findings: [
        { severity: "high", check: "URL", detail: "Domain 'paypa1-secure-account.xyz' looks like paypal — possible lookalike" },
        { severity: "low", check: "URL", detail: "Top-level domain .xyz is heavily used for abuse" },
        { severity: "high", check: "Domain age", detail: "paypa1-secure-account.xyz was registered only 4 days ago" },
        { severity: "medium", check: "Pop-ups", detail: "Page opened a new window: https://paypa1-secure-account.xyz/update" },
        { severity: "medium", check: "Downloads", detail: "The page started a download on its own: invoice.pdf.exe" },
        { severity: "high", check: "File name", detail: "Double extension 'invoice.pdf.exe' - pretends to be .pdf but is .exe" },
        { severity: "medium", check: "File type", detail: ".exe files can run code on your computer when opened" },
        { severity: "malicious", check: "ClamAV", detail: "Detected as Eicar-Signature" },
      ],
      verdict: "MALICIOUS",
      level: "dangerous",
      redirects: [
        { from: url, to: "https://bit.ly/pay-secure", status: 301 },
        { from: "https://bit.ly/pay-secure", to: "https://paypa1-secure-account.xyz/invoice", status: 302 },
      ],
      domain_info: { domain: "paypa1-secure-account.xyz", registered: "2026-11-26T09:00:00Z", registrar: "Namecheap", age_days: 4 },
      tls: { host: "paypa1-secure-account.xyz", issuer: "Let's Encrypt", issued: "2026-11-26", cert_age_days: 4, valid: true },
      autoDownloads: 1,
      popups: [{ url: "https://paypa1-secure-account.xyz/update", timestamp: 1 }],
      requests: [
        { id: "1", method: "GET", url: "https://paypa1-secure-account.xyz/invoice", status: 200, mime: "text/html", type: "Document", size: 8192, timestamp: 1 },
        { id: "2", method: "GET", url: "https://paypa1-secure-account.xyz/invoice.pdf.exe", status: 200, mime: "application/octet-stream", type: "Other", size: 70, timestamp: 2 },
      ],
      downloads: [
        {
          id: "dl1",
          name: "invoice.pdf.exe",
          path: "/downloads/invoice.pdf.exe",
          size: 70,
          sha256: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
          mime: "application/x-dosexec",
          description: "Windows executable (PE / MZ)",
          kind: "pe",
          extension: "exe",
          realType: "Windows executable (PE / MZ)",
          typeMismatch: true,
          executable: true,
          macro: false,
          auto: true,
          state: "scanned",
          findings: [
            { severity: "high", check: "File name", detail: "Double extension 'invoice.pdf.exe' - pretends to be .pdf but is .exe" },
            { severity: "malicious", check: "ClamAV", detail: "Detected as Eicar-Signature" },
          ],
        },
      ],
    }),
};

export function demoViewerHtml(url: string, kind: "safe" | "caution" | "dangerous"): string {
  if (kind === "dangerous") {
    return `<!doctype html><html><head><meta charset="utf-8"><style>
      body{margin:0;font-family:Segoe UI,system-ui,sans-serif;background:#f4f6fb;color:#111}
      .bar{display:flex;align-items:center;gap:8px;background:#dfe3ea;padding:8px 12px;border-bottom:1px solid #c5cad3;font-size:13px}
      .lock{color:#b42318;font-weight:700}
      .omni{flex:1;background:#fff;border:1px solid #c5cad3;border-radius:16px;padding:6px 14px;color:#444}
      .page{max-width:520px;margin:48px auto;background:#fff;border:1px solid #e3e6ee;border-radius:8px;padding:32px;box-shadow:0 8px 24px #0001}
      .logo{color:#003087;font:700 32px/1 Georgia,serif;letter-spacing:-0.5px}
      .logo span{color:#009cde}
      h1{font-size:20px;margin:16px 0 8px}
      p{color:#444;line-height:1.5}
      label{display:block;margin:12px 0 4px;font-size:13px}
      input{width:100%;box-sizing:border-box;padding:10px;border:1px solid #ccc;border-radius:4px}
      button{margin-top:16px;background:#003087;color:#fff;border:0;padding:10px 18px;border-radius:4px;font-weight:600;width:100%}
      .warn{margin-top:16px;background:#fff6d6;border:1px solid #efc14a;padding:8px 10px;font-size:12px}
    </style></head><body>
      <div class="bar"><span class="lock">Not secure</span><div class="omni">${escapeHtml(url)}</div></div>
      <div class="page">
        <div class="logo">Pay<span>Pal</span></div>
        <h1>Confirm your invoice</h1>
        <p>We couldn't verify your last payment. Download the attached invoice and sign in to keep your account open.</p>
        <label>Email</label><input value="user@example.com">
        <label>Password</label><input type="password" value="********">
        <button>Download invoice.pdf.exe</button>
        <div class="warn">This is a sandboxed preview. The file stayed inside Docker and was not saved to Windows.</div>
      </div>
    </body></html>`;
  }
  if (kind === "caution") {
    return `<!doctype html><html><head><meta charset="utf-8"><style>
      body{margin:0;font-family:sans-serif;background:#f8f9fa;color:#202122}
      .bar{display:flex;gap:8px;background:#fff;border-bottom:1px solid #a2a9b1;padding:8px 12px;font-size:13px;align-items:center}
      .omni{flex:1;background:#f8f9fa;border:1px solid #a2a9b1;border-radius:2px;padding:6px 10px}
      .page{max-width:500px;margin:40px auto;background:#fff;border:1px solid #a2a9b1;padding:24px}
      h1{font-family:Georgia,serif;border-bottom:3px solid #eaecf0;padding-bottom:8px}
      label{display:block;margin:12px 0 4px}
      input{width:100%;box-sizing:border-box;padding:8px}
      button{margin-top:16px;background:#36c;color:#fff;border:0;padding:8px 16px}
    </style></head><body>
      <div class="bar"><span>🔒</span><div class="omni">https://auth.wikimedia.org/enwiki/wiki/Special:UserLogin</div></div>
      <div class="page">
        <h1>Log in — Wikipedia</h1>
        <p>This is a sandboxed view of a real login page. Type nothing you care about; the sandbox protects your PC, not your accounts.</p>
        <label>Username</label><input>
        <label>Password</label><input type="password">
        <button>Log in</button>
      </div>
    </body></html>`;
  }
  return `<!doctype html><html><head><meta charset="utf-8"><style>
    body{margin:0;font-family:system-ui,sans-serif;background:#fff;color:#111}
    .bar{display:flex;gap:8px;background:#eee;padding:8px 12px;border-bottom:1px solid #ccc;align-items:center;font-size:13px}
    .omni{flex:1;background:#fff;border:1px solid #ccc;border-radius:16px;padding:6px 12px}
    main{padding:64px;max-width:720px}
    h1{font-weight:500}
  </style></head><body>
    <div class="bar"><span>🔒</span><div class="omni">https://example.com/</div></div>
    <main><h1>Example Domain</h1><p>This domain is for use in illustrative examples in documents. You may use this domain in literature without prior coordination or asking for permission.</p></main>
  </body></html>`;
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));
}
