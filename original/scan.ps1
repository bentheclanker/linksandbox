<#
.SYNOPSIS
  Download a suspicious link inside a locked-down Docker container and check it,
  or browse it interactively in a throwaway browser.

.EXAMPLE
  .\scan.ps1 "https://example.com/invoice.zip"
  .\scan.ps1 "hxxps://evil[.]com/login" -Keep
  .\scan.ps1 -Browse
  .\scan.ps1 -Browse "https://suspicious-site.com"
  .\scan.ps1 -Update
#>
param(
    [Parameter(Position = 0)][string]$Url,
    [switch]$Browse,        # open an interactive sandboxed browser instead of scanning
    [switch]$Keep,          # also save the download as reports\...\sample.zip (password: infected)
    [switch]$NoScreenshot,  # don't render web pages in headless Chromium
    [int]$MaxMB = 100,
    [int]$Port = 6080,      # local port for -Browse
    [switch]$NoOpen,        # -Browse: print the viewer address instead of opening it
    [switch]$Build,         # rebuild the image
    [switch]$Update         # rebuild with fresh ClamAV signatures
)

# Not 'Stop': Windows PowerShell turns redirected docker stderr into terminating errors.
$ErrorActionPreference = 'Continue'
$Image = 'link-sandbox'
$Root = $PSScriptRoot
$Reports = Join-Path $Root 'reports'

docker image inspect $Image *> $null
$haveImage = $?
if ($Update) {
    docker build --build-arg "CLAMAV_REFRESH=$(Get-Date -Format yyyyMMddHHmm)" -t $Image $Root
    if (-not $?) { exit 1 }
} elseif ($Build -or -not $haveImage) {
    docker build -t $Image $Root
    if (-not $?) { exit 1 }
}
if (-not $Url -and -not $Browse) {
    if (-not ($Build -or $Update)) { Write-Host 'Usage: .\scan.ps1 "<url>" [-Keep] [-NoScreenshot] [-MaxMB 100]   or   .\scan.ps1 -Browse ["<url>"]' }
    exit 0
}

New-Item -ItemType Directory -Force $Reports | Out-Null

# Hardening: no Linux capabilities, no privilege escalation, read-only root
# filesystem, non-root user, scratch space that can't hold executables, and
# limits on memory/CPU/processes.
$hardening = @(
    '--init',
    '--read-only',
    '--tmpfs', '/work:rw,noexec,nosuid,nodev,size=600m,uid=10001',
    '--shm-size', '256m',
    '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges',
    '--user', '10001:10001',
    '--pids-limit', '512',
    '--memory', '1700m', '--memory-swap', '1700m',
    '--cpus', '2'
)
# Pass the VirusTotal key through by name so it never appears on the command line.
if ($env:VT_API_KEY) { $hardening += @('-e', 'VT_API_KEY') }

function Invoke-Scan([string[]]$extraDocker, [string[]]$scanArgs) {
    $a = @('run', '--rm') + $hardening + @('--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=300m,uid=10001',
                                          '-v', "${Reports}:/out") + $extraDocker + @($Image) + $scanArgs
    docker @a | Out-Host
    return $LASTEXITCODE
}

if (-not $Browse) {
    $scanArgs = @($Url, '--max-mb', $MaxMB)
    if ($Keep) { $scanArgs += '--keep' }
    if ($NoScreenshot) { $scanArgs += '--no-screenshot' }
    $code = Invoke-Scan @() $scanArgs
    $latest = Get-ChildItem $Reports -Directory | Sort-Object Name -Descending | Select-Object -First 1
    if ($latest) { Write-Host "`nReport: $($latest.FullName)" }
    exit $code
}

# ---- Interactive browser ---------------------------------------------------
# Chromium runs inside the container on a virtual screen; you see and drive it
# through noVNC in your normal browser. Only 127.0.0.1 can reach it, and it
# needs a one-time password. Downloads land in a Docker volume (never on your
# Windows drive) and are scanned when the session ends, then deleted.
$name = 'link-sandbox-browser'
$volume = 'link-sandbox-downloads'
docker rm -f $name *> $null
docker volume rm $volume *> $null
docker volume create $volume | Out-Null

$password = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 16 | ForEach-Object { [char]$_ })
$env:VNC_PASSWORD = $password
$a = @('run', '-d', '--name', $name) + $hardening + @(
    '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=512m,uid=10001',
    '-v', "${volume}:/downloads",
    '-p', "127.0.0.1:${Port}:6080",
    '-e', 'VNC_PASSWORD',
    '--entrypoint', '/opt/sandbox/browse.sh',
    $Image)
if ($Url) { $a += $Url }
docker @a | Out-Null
$started = $?
Remove-Item Env:VNC_PASSWORD
if (-not $started) { docker volume rm $volume *> $null; exit 1 }

try {
    $viewer = "http://127.0.0.1:${Port}/vnc.html?autoconnect=1&resize=scale&reconnect=1&password=$password"
    for ($i = 0; $i -lt 40; $i++) {
        try { Invoke-WebRequest "http://127.0.0.1:${Port}/vnc.html" -UseBasicParsing -TimeoutSec 2 | Out-Null; break }
        catch { Start-Sleep -Milliseconds 500 }
    }
    if ($NoOpen) { Write-Host "Viewer: $viewer" } else { Start-Process $viewer }
    Write-Host 'Sandboxed browser is open in a new tab.'
    Write-Host 'Close the Chromium window inside it, or press Ctrl+C here, to finish.'
    Write-Host 'Anything you download is scanned when you finish.'
    docker wait $name | Out-Null
}
finally {
    docker rm -f $name *> $null
    $files = docker run --rm -v "${volume}:/in:ro" --entrypoint find $Image /in -maxdepth 1 -type f ! -name '*.crdownload' -printf '%f\n'
    $files = @($files | Where-Object { $_ })
    if ($files.Count) {
        Write-Host "`nScanning $($files.Count) download(s)..."
        foreach ($f in $files) {
            Invoke-Scan @('-v', "${volume}:/in:ro") @('--file', "/in/$f") | Out-Null
            Write-Host ''
        }
        Write-Host "Reports: $Reports"
    } else {
        Write-Host 'No downloads to scan.'
    }
    docker volume rm $volume *> $null
    Write-Host 'Browser session destroyed.'
}
