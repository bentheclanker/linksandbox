# Link Sandbox

Checks a suspicious link without opening it on your PC. A locked-down Docker
container downloads it, scans it, and writes a report. **Nothing downloaded is
ever run.** The file is only read as bytes.

## Use

Double-click **`Browse.bat`** to open the sandboxed browser, or **`Scan link.bat`**
to check one link. Don't start the image from Docker Desktop's Run button: that
skips the port, password and security settings, so it just prints a reminder
and exits.

From PowerShell:

```powershell
.\scan.ps1 "https://some-link-you-were-sent.com/invoice.zip"
```

The first run builds the image, which takes a few minutes. Each scan prints a
verdict and saves `reports\<time>_<site>\`:

- `report.md`: readable summary
- `report.json`: everything that was found
- `screenshot.png`: what the page looks like (web pages only)
- `sample.zip`: the downloaded file, only with `-Keep`. The zip password is
  `infected`, the standard convention, so Windows Defender doesn't delete it.

| Option | What it does |
|---|---|
| `-Keep` | Save the download as a password-protected zip |
| `-NoScreenshot` | Don't render the page in a browser |
| `-MaxMB 100` | Download size limit |
| `-Update` | Rebuild with the latest ClamAV signatures (do this weekly) |
| `-Build` | Rebuild the image after editing `scanner.py` |

Defanged links work too, for example `hxxps://evil[.]com`.

## Browse a site yourself

```powershell
.\scan.ps1 -Browse                              # opens on DuckDuckGo
.\scan.ps1 -Browse "https://suspicious-site.com"
```

This opens a full Chromium in a new tab of your normal browser, at
`http://127.0.0.1:6080`. Chromium actually runs inside the container, so you
can search, click around and fill in forms without the site touching Windows.

- **Only this PC can reach it.** The page uses a one-time password, which the
  tab that opens already contains.
- **Downloads stay inside Docker.** They are never written to your Windows
  drive.
- **To finish,** close the Chromium window inside the tab or press Ctrl+C in
  PowerShell. Downloads are then scanned and reported in `reports\`, and the
  whole browser (history, cookies, files) is deleted.
- **The browser forgets everything between sessions.** The search engine is
  DuckDuckGo, the password manager and autofill are off, and Google Safe
  Browsing is on.

Don't type your real passwords into a site you're testing. The sandbox protects
your PC, not your accounts.

**Verdicts** (also the exit code):

- `MALICIOUS` (3): an antivirus or VirusTotal match
- `SUSPICIOUS` (2): strong warning signs
- `CAUTION` (1): minor warning signs
- `NO THREATS FOUND` (0)

## What it checks

- **The link**: raw IP addresses, look-alike/punycode domains, brand names in
  the wrong domain (`paypal.com.account-check.xyz`), shorteners, abused TLDs,
  `@` tricks, and every redirect.
- **The site**: domain age via RDAP (brand-new domains are the biggest
  phishing tell) and the TLS certificate.
- **The file**: ClamAV, real file type vs. its name (`invoice.pdf.exe`), and
  more depending on what it is:
  - Programs: signature, packing, malware-style APIs
  - Office files: macros, auto-run macros, remote-template injection
  - PDFs: auto-running JavaScript, launch actions
  - Archives: contents, passwords, hidden executables
  - Shortcuts and scripts: PowerShell download cradles
- **Web pages**: password forms that post to another site, brand names on the
  wrong domain, HTML smuggling, obfuscated JavaScript, and "fake CAPTCHA, paste
  this into Run" (ClickFix) scams.
- **VirusTotal (optional)**: set `$env:VT_API_KEY` (a free key works) to look
  up the URL and file hash. The file itself is never uploaded.

## How it's contained

The container runs:

- as a non-root user
- with all Linux capabilities dropped and `no-new-privileges`
- with a read-only filesystem
- with scratch space mounted `noexec`, so downloaded files can't be executed
- with memory, CPU and process limits
- deleted after every scan (`--rm`)

Its only access to your PC is the `reports\` folder.

## Limits

- **"No threats found" is not a guarantee.** New malware, pages that only
  attack certain visitors (some serve clean content to scanners or non-Windows
  machines), and password-protected archives can get through. If it's
  unexpected, treat it as unsafe anyway.
- **The screenshot runs the page's JavaScript.** Headless Chromium has its own
  sandbox off (`--no-sandbox`) and relies on the container instead. A browser
  exploit would land inside the container, not on Windows. Use `-NoScreenshot`
  for links you think may be targeted attacks.
- **The container has normal internet access**, including your home network,
  because it has to fetch the link.
- **The site sees a visit from your IP address.** On phishing links this can
  confirm that someone clicked. Use a VPN if that matters.
