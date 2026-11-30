# Link Sandbox

A Windows desktop app that opens a suspicious link in a disposable Chromium, inside a locked-down Docker container, and tells you whether the page and any downloads look dangerous.

This release builds on the existing Link Sandbox CLI (Docker + Python scanner, Browse.bat / Scan link.bat). The original command-line tools still work. The new app embeds the sandboxed browser and the safety report in one window.

**v0.1.0 is for private testing.** The GitHub repository is private, the installer is unsigned, and auto-update is off.

## What you need

- Windows 10 or 11 (x64)
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) running before you open a link

The first session builds a local image (`link-sandbox`) with Chromium, noVNC and ClamAV. That takes a few minutes. Later sessions reuse it.

## Install

Download `LinkSandbox-Setup-0.1.0-x64.exe` from the private v0.1.0 release (sign in as the repo owner). Windows will warn that the installer is unsigned — that is expected for this test build.

## Use the app

1. Start Docker Desktop and wait until it is running.
2. Open Link Sandbox.
3. Paste a link. Defanged links such as `hxxps://evil[.]com` work.
4. Choose **Open in sandbox** to click around in an isolated browser, or **Quick scan** to fetch and analyse the link without an interactive session.

The sandboxed Chromium is streamed into the app (noVNC). It is not your normal browser:

- The container is created for that session and destroyed when you click **End session** or quit.
- It runs as a non-root user, with all Linux capabilities dropped, `no-new-privileges`, a read-only filesystem, `noexec` scratch space, and memory / CPU / process limits.
- Nothing from the container is bind-mounted onto your Windows drive. Downloads live in a Docker volume and are deleted with the session.
- Only `127.0.0.1` can reach the viewer and the report API. The viewer uses a one-time password.

If Docker Desktop is not running, the app says so clearly and will not start a session.

### Safety report

The right-hand panel shows a **Safe**, **Caution** or **Dangerous** verdict, with reasons, including:

- Redirect chain, final URL and domain
- TLS certificate issuer and age
- Domain age via RDAP (no API key)
- Suspicious signals: lookalike / punycode domains, raw IP hosts, `@` tricks, brand names on the wrong domain, risky TLDs, shorteners, long redirect chains, pop-ups, auto-downloads
- Network requests made in the sandbox
- Each download: name, size, SHA-256, real file type from magic bytes vs the extension, executable and macro flags, and ClamAV results

### Exporting a download

Downloads stay in the container. **Export to host…** is an explicit step and always shows a warning first. After that the file is copied to a path you choose. Do not open it unless you trust it.

### Verdicts

The scanner still uses the original four labels internally (`NO THREATS FOUND`, `CAUTION`, `SUSPICIOUS`, `MALICIOUS`). The app maps them to three:

| App | Scanner |
|---|---|
| Safe | NO THREATS FOUND |
| Caution | CAUTION |
| Dangerous | SUSPICIOUS or MALICIOUS |

**Safe is not a guarantee.** New malware, pages that only attack certain visitors, and password-protected archives can get through. If a link is unexpected, treat it as unsafe anyway.

The sandbox protects your PC, not your accounts. Do not type real passwords into a site you are testing.

## Command-line tools (unchanged)

From PowerShell in this folder, with Docker Desktop running:

```powershell
.\scan.ps1 "https://some-link-you-were-sent.com/invoice.zip"
.\scan.ps1 -Browse "https://suspicious-site.com"
```

Or double-click `Browse.bat` / `Scan link.bat`. See the original notes in `original/README.md`. Optional VirusTotal lookups still use `$env:VT_API_KEY` (the file itself is never uploaded).

`scan.ps1 -Update` rebuilds the image with fresh ClamAV signatures. Do this weekly if you use the scanner often.

## Develop

```bash
npm install
npm test          # unit tests (TypeScript + original scanner URL checks)
npm run build
npm run screenshots
npm run smoke
npm run dist:win  # NSIS installer via electron-builder (unsigned, no auto-update)
```

`npm run dev` launches the packaged renderer with Electron. `--demo` runs the UI with fixture data when Docker is not available.

## Limits (honest)

- Not tested on a real Windows machine in this v0.1.0 drop, and not tested against a live phishing site from this build environment.
- The box used to package the installer does not run Docker, so the live container path (noVNC streaming, CDP monitoring, ClamAV inside the image) is covered by unit tests and mocks, not a live end-to-end run here.
- Chromium inside the container starts with `--no-sandbox` because the hardened container blocks user namespaces. The container is the sandbox.
- The container has normal internet access, including your home network, because it has to fetch the link. The site sees a visit from your IP.
- The installer is unsigned. SmartScreen will warn.
- Auto-update is intentionally disabled while the repo is private.

## Licence

UNLICENSED. Private test project.
