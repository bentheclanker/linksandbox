#!/bin/sh
# Runs at boot inside the microVM. Starts one disposable sandbox session
# for this VM (the host uses a qcow2 overlay / -snapshot per tab).
set -eu
export HOME=/tmp
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
mkdir -p /var/log /tmp /downloads
exec /usr/bin/python3 /opt/sandbox/guest-boot.py
