# Link Sandbox

A desktop app that opens a suspicious link in a disposable Chromium, inside a locked-down Linux microVM, and tells you whether the page and any downloads look dangerous.

**v0.3.0** is a one-click install on Windows and Linux. The installer already contains:

- a trimmed official QEMU (Windows: QEMU 11.1.0 from [qemu.weilnetz.de](https://qemu.weilnetz.de/); Linux: the QEMU + firmware shipped in the AppImage / .deb)
- the Alpine Linux guest (kernel, initramfs, and disposable-overlay disk)

You do not need to install QEMU yourself, download a guest archive, or pick any extra files. Docker Desktop and WSL are not required. Auto-update is off (`publish: null`, no `latest.yml`). The installers are unsigned. The GitHub repository is private.

## First run (Windows)

1. Install `LinkSandbox-Setup-0.3.0-x64.exe` from the private v0.3.0 release (one-click NSIS). Windows SmartScreen will warn that the installer is unsigned — that is expected for this test build.
2. Open **Link Sandbox**. You can paste a link immediately. The sandbox is ready.
3. If you see a warning that the sandbox is running in **slow software mode (TCG)** and an **Enable Windows Hypervisor Platform** button:
   - Click **Enable**. Windows will show a User Account Control prompt. Approve it.
   - Click **Restart now** (or restart later from the Start menu). After the reboot, Link Sandbox will use WHPX for full speed.
4. If Enable is not offered but the app is still in slow mode, turn on virtualisation in the BIOS/UEFI (Intel VT-x or AMD-V) and restart.

The Enable button runs `Enable-WindowsOptionalFeature` for `HypervisorPlatform` and `VirtualMachinePlatform` (with `-NoRestart`) in an elevated PowerShell. Until you restart, the app keeps working in TCG.

## First run (Linux)

1. Download `LinkSandbox-0.3.0-x64.AppImage`, mark it executable (`chmod +x`), and run it; or install the `.deb`.
2. Open **Link Sandbox**. QEMU and the guest image are already inside the app, so you can paste a link immediately.
3. For full speed, add your user to the `kvm` group, then log out and back in:
   ```bash
   sudo usermod -aG kvm $USER
   ```
   Confirm with `ls -l /dev/kvm` that your account can read and write the device. If KVM is not available, the app still starts in slow software mode (TCG) and says so.

A system QEMU (`sudo apt install qemu-system-x86`) is only a fallback if the bundled emulator cannot start.

## Isolation

Each tab starts its own disposable microVM:

- QEMU user-mode networking only. Host forwards bind `127.0.0.1` (noVNC 6080, report API 9090, Chrome DevTools 9222).
- No host filesystem shares (no virtfs, 9p, or SMB). Session config is passed as a CD-ROM ISO and a fw_cfg blob.
- A disposable qcow2 overlay (backing file, not written back to the base image) per tab/session.
- The guest firewall allows the internet so the link under test can load, but rejects **new** connections to the QEMU host gateway (`10.0.2.2`). Replies to the host-forwarded localhost ports are allowed.
- Chromium runs as a non-root user (`scanner`, uid 10001).
- Downloads stay inside the guest until you explicitly **Export to host…**, which always shows a warning first.

## Use the app

Paste a link (defanged links such as `hxxps://evil[.]com` work). **Open** starts an isolated Chromium; **Quick scan** analyses the link without an interactive session. Each tab is its own sandbox. The address bar shows a verdict badge once the scanner has a result.

The report maps the scanner’s labels to **Safe** (NO THREATS FOUND), **Caution** (CAUTION), or **Dangerous** (SUSPICIOUS or MALICIOUS). **Safe is not a guarantee.** The sandbox protects your PC, not your accounts — do not type real passwords into a site you are testing.

## Third-party software

The Windows package includes a trimmed QEMU 11.1.0 from the official installer at qemu.weilnetz.de (GPL-2.0 / LGPL). License files (`COPYING`, `COPYING.LIB`, `README.rst`, `NOTICE.txt`) sit in the app’s `resources/qemu` folder. Source and the full installer are at [qemu.weilnetz.de](https://qemu.weilnetz.de/) and [qemu.org](https://www.qemu.org/). The Linux package includes a bundled `qemu-system-x86_64` and x86 firmware; see `resources/qemu/NOTICE.txt` and `copyright`.

## Develop

```bash
npm install
npm test
scripts/bundle-runtime.sh   # downloads official Windows QEMU (SHA-512 verified), slims it, copies Linux QEMU + guest
npm run screenshots
npm run dist:linux          # AppImage + .deb → dist-linux/
npm run dist:win            # NSIS installer → dist-win/ (needs Wine on a Linux builder)
```

The guest disk is built with `scripts/build-guest-image.sh`. Large artifacts (`vendor/`, `guest-dist/`, the Weilnetz installer in `vendor-src/`) are not committed.

## Limits of this test build

- The installers are unsigned. SmartScreen will complain.
- Auto-update is deliberately off while the repository is private.
- WHPX on a real Windows machine was not exercised in this development environment (a Linux box). The bundled Windows `qemu-system-x86_64.exe --version` was checked under Wine, and the Linux KVM / TCG paths were tested here.
- One microVM per tab uses a noticeable amount of RAM (default 1536 MiB). TCG is much slower than KVM/WHPX.
- Enabling the Windows hypervisor features requires an administrator UAC prompt and a reboot; that cannot be skipped.
- The Linux AppImage’s bundled QEMU is built against the builder’s glibc. Very old distributions may need a system QEMU as a fallback.
