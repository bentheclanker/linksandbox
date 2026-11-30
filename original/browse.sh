#!/bin/bash
# Interactive browser for the link sandbox: Chromium on a virtual screen,
# shown to the host through noVNC (websockify on port 6080).
# Downloads go to /downloads, which scan.ps1 scans after the session.
set -u
START_URL="${1:-https://duckduckgo.com}"
export DISPLAY=:99

Xvfb :99 -screen 0 1600x900x24 -nolisten tcp >/tmp/xvfb.log 2>&1 &
for _ in $(seq 100); do [ -e /tmp/.X11-unix/X99 ] && break; sleep 0.1; done

x11vnc -storepasswd "$VNC_PASSWORD" /tmp/vncpass >/dev/null 2>&1
unset VNC_PASSWORD
x11vnc -display :99 -rfbauth /tmp/vncpass -localhost -rfbport 5900 \
    -forever -shared -noxdamage -quiet >/tmp/x11vnc.log 2>&1 &
websockify --web /usr/share/novnc 6080 localhost:5900 >/tmp/websockify.log 2>&1 &

# --no-sandbox: Chromium's own sandbox needs user namespaces, which the
# hardened container blocks; the container is the sandbox instead.
# --test-type hides the "unsupported flag" warning bar that causes.
exec chromium --no-sandbox --test-type --disable-dev-shm-usage \
    --no-first-run --no-default-browser-check --user-data-dir=/tmp/chrome \
    --window-position=0,0 --window-size=1600,900 --start-maximized \
    "$START_URL" >/tmp/chromium.log 2>&1
