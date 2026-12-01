# Link Sandbox

A desktop app that opens a suspicious link in a disposable Chromium, inside a locked-down Linux microVM, and tells you whether the page and any downloads look dangerous.

**v0.2.0** runs the same sandbox on Windows and Linux. It boots a small Alpine Linux guest in QEMU (hardware acceleration via WHPX on Windows or KVM on Linux, or TCG if neither is available). There is no WSL and Docker Desktop is not required. Docker remains only as a fallback if a Docker engine is already running and the QEMU guest is not set up yet.

**This release is for private testing.** The GitHub repository is private, the installers are unsigned, and auto-update is off (`publish: null`, no `latest.yml`).

## What you need

### Both operating systems

- The app installer **and** the guest archive `linksandbox-guest-0.2.0.tar.zst` from the same private v0.2.0 release (the guest is ~576 MiB and is not baked into the installer).
- QEMU (`qemu-system-x86_64` / `qemu-img`).
- `zstd` (or 7-Zip on Windows) to unpack the guest archive if the app cannot unpack it itself.

Because the repository is private, an in-app download of the guest will often fail with 404 unless you are signed in. Download both files from the release page in the browser, then either:

- put `linksandbox-guest-0.2.0.tar.zst` next to the installed app, or in the app data `guest` folder, or
- use **Open guest image…** in the app and pick the archive.

SHA-256 of `linksandbox-guest-0.2.0.tar.zst`:

```
2ea8500d42c896bb1df588454bce82349ace2f4d01d29ba86ee8f30c79ecddd3
```

### Windows (first run)

1. Install `LinkSandbox-Setup-0.2.0-x64.exe` from the private release. Windows SmartScreen will warn that the installer is unsigned — that is expected for this test build.
2. Enable virtualisation in the firmware/BIOS or UEFI (Intel VT-x or AMD-V).
3. Turn on **Windows Hypervisor Platform** and **Virtual Machine Platform**:
   - *Settings → System → Optional features → More Windows features*, or
   - in an elevated PowerShell:
     ```powershell
     Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform, VirtualMachinePlatform
     ```
   Reboot after this.
4. Install QEMU for Windows from the official packages at [qemu.weilnetz.de](https://qemu.weilnetz.de/), so `qemu-system-x86_64.exe` is on the PATH or under `C:\Program Files\qemu\`.
5. Download `linksandbox-guest-0.2.0.tar.zst` from the same release. Place it next to the app or choose it in the file picker. The app extracts it into `%APPDATA%\Link Sandbox\guest`. If extract fails, unpack it with 7-Zip so that folder contains `vmlinuz`, `initramfs`, and `linksandbox-guest-0.2.0.qcow2`.
6. Open Link Sandbox. If WHPX is not available it will still start in **slow software mode (TCG)** and tell you so.

### Linux (first run)

1. Install the AppImage (`chmod +x LinkSandbox-0.2.0-x64.AppImage`) or the `.deb`.
2. Install QEMU and the tools used to unpack the guest (Debian/Ubuntu):
   ```bash
   sudo apt install qemu-system-x86 zstd
   ```
   On Fedora: `sudo dnf install qemu-system-x86 zstd`.
3. Add your user to the `kvm` group, then log out and back in (or reboot):
   ```bash
   sudo usermod -aG kvm $USER
   ```
   Confirm with `ls -l /dev/kvm` and `groups`. You need read/write access to `/dev/kvm` for full speed.
4. Download `linksandbox-guest-0.2.0.tar.zst` from the same release, put it next to the AppImage/app, or choose it in the file picker. The app extracts it into your user data `guest` folder.
5. Open Link Sandbox. If KVM is not available it will still start in **slow software mode (TCG)** and tell you so.

## Isolation

Each tab starts its own disposable microVM:

- QEMU user-mode networking only. Host forwards bind `127.0.0.1` (noVNC 6080, report API 9090, Chrome DevTools 9222).
- No host filesystem shares (no virtfs, 9p, or SMB). Session config is passed as a CD-ROM ISO and a fw_cfg blob.
- A disposable qcow2 overlay (backing file, not written back to the base image) per tab/session.
- The guest firewall allows the internet so the link under test can load, but rejects **new** connections to the QEMU host gateway (`10.0.2.2`). Replies to the host-forwarded localhost ports are allowed.
- Chromium runs as a non-root user (`scanner`, uid 10001).
- Downloads stay inside the guest until you explicitly **Export to host…**, which always shows a warning first.

## Use the app

1. Finish the first-run steps for your OS and confirm the status line says the sandbox is ready (or warns about slow TCG mode).
2. Paste a link. Defanged links such as `hxxps://evil[.]com` work.
3. **Open** starts an isolated Chromium you can click around in (CDP screencast when possible, noVNC as fallback). **Quick scan** fetches and analyses the link without an interactive session.
4. Each tab is its own sandbox. The address bar shows a verdict badge once the scanner has a result.
5. End a tab or quit the app and that VM (and its overlay) is discarded.

### Safety report

The report drawer shows a **Safe**, **Caution** or **Dangerous** verdict, with reasons, including:

- Redirect chain, final URL and domain
- TLS certificate issuer and age
- Domain age via RDAP (no API key)
- Suspicious signals: lookalike / punycode domains, raw IP hosts, `@` tricks, brand names on the wrong domain, risky TLDs, shorteners, long redirect chains, pop-ups, auto-downloads
- Network requests made in the sandbox
- Each download: name, size, SHA-256, real file type from magic bytes vs the extension, executable and macro flags, and ClamAV results when the guest has signatures

### Exporting a download

Downloads stay in the guest. **Export to host…** is an explicit step and always shows a warning first. After that the file is fetched from the guest API to a path you choose. Do not open it unless you trust it.

### Verdicts

The scanner still uses the original four labels internally (`NO THREATS FOUND`, `CAUTION`, `SUSPICIOUS`, `MALICIOUS`). The app maps them to three:

| App | Scanner |
|---|---|
| Safe | NO THREATS FOUND |
| Caution | CAUTION |
| Dangerous | SUSPICIOUS or MALICIOUS |

**Safe is not a guarantee.** New malware, pages that only attack certain visitors, and password-protected archives can get through. If a link is unexpected, treat it as unsafe anyway.

The sandbox protects your PC, not your accounts. Do not type real passwords into a site you are testing.

## Docker fallback

If QEMU or the guest image is missing but a Docker engine is already running, v0.2.0 can still use the v0.1 Docker session path. That is a fallback, not the default, and it is not required for a normal install.

The original CLI tools in `original/` (Browse.bat / Scan link.bat / scan.ps1) still work against Docker if you use them separately.

## Develop

```bash
npm install
npm test
npm run screenshots
npm run dist:linux    # AppImage + .deb → dist-linux/
npm run dist:win      # NSIS installer → dist-win/ (needs Wine on a Linux builder)
```

The guest disk is built with `scripts/build-guest-image.sh` (needs root or passwordless sudo, Alpine packages, qemu-img, zstd, genisoimage). Artifacts land in `guest-dist/` and are not committed.

## Limits of this test build

- The Windows installer is unsigned. SmartScreen will complain.
- Auto-update is deliberately off while the repository is private.
- WHPX on a real Windows machine was not exercised in this development environment (a Linux box with KVM). The KVM path and the TCG fallback were tested here; please treat the first Windows run as a test.
- One microVM per tab uses a noticeable amount of RAM (default 1536 MiB). TCG is much slower than KVM/WHPX — use hardware virtualisation when you can.
- In-app download of the guest archive from GitHub will fail if you are not authenticated to the private repo. Use the release page and the file picker.
