#!/bin/bash
# Desktop-app session: Chromium on a virtual screen (noVNC on 6080) plus a
# localhost control API (9090) that streams the live safety report.
# Downloads stay in /downloads (a Docker volume, never a host bind mount).
set -u
START_URL="${1:-${START_URL:-https://duckduckgo.com}}"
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
# Remote debugging is bound on all guest interfaces so QEMU hostfwd from
# 127.0.0.1 on the host can reach it. It is not published on the LAN.
chromium --no-sandbox --test-type --disable-dev-shm-usage \
    --no-first-run --no-default-browser-check --user-data-dir=/tmp/chrome \
    --remote-debugging-address=0.0.0.0 --remote-debugging-port=9222 \
    --window-position=0,0 --window-size=1600,900 --start-maximized \
    "about:blank" >/tmp/chromium.log 2>&1 &
CHROME_PID=$!

for _ in $(seq 50); do
    if python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9222/json/version', timeout=1)" 2>/dev/null; then
        break
    fi
    sleep 0.2
done

python /opt/sandbox/monitor.py \
    --cdp 9222 \
    --api 9090 \
    --token "${SESSION_TOKEN:-}" \
    --url "$START_URL" \
    --downloads /downloads \
    >/tmp/monitor.log 2>&1 &
MONITOR_PID=$!

# If Chromium exits, stop the monitor so the container can finish.
wait "$CHROME_PID"
kill "$MONITOR_PID" 2>/dev/null || true
wait "$MONITOR_PID" 2>/dev/null || true
