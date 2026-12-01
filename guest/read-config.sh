#!/bin/sh
# Load the session config the host passed as a CD-ROM (no host filesystem share).
set -eu
DEST="${1:-/tmp/linksandbox-config.json}"
mkdir -p /mnt/lsconfig

# isofs is a module on linux-virt and may not be loaded when this service starts.
modprobe sr_mod 2>/dev/null || true
modprobe isofs 2>/dev/null || true
modprobe qemu_fw_cfg 2>/dev/null || true

# Give udev a moment to create /dev/sr0 on a just-booted q35 machine.
i=0
while [ "$i" -lt 20 ]; do
    [ -b /dev/sr0 ] || [ -b /dev/cdrom ] && break
    i=$((i + 1))
    sleep 0.2
done

for dev in /dev/sr0 /dev/vdb /dev/vdc /dev/cdrom; do
    if [ -b "$dev" ]; then
        if mount -o ro -t iso9660 "$dev" /mnt/lsconfig 2>/dev/null || mount -o ro "$dev" /mnt/lsconfig 2>/dev/null; then
            if [ -f /mnt/lsconfig/config.json ]; then
                cp /mnt/lsconfig/config.json "$DEST"
                umount /mnt/lsconfig || true
                chmod 644 "$DEST"
                exit 0
            fi
            umount /mnt/lsconfig || true
        fi
    fi
done

# Fallback: qemu fw_cfg sysfs (also used by the host launcher)
CFG=/sys/firmware/qemu_fw_cfg/by_name/opt/org.linksandbox/config/raw
if [ -r "$CFG" ]; then
    cat "$CFG" > "$DEST"
    chmod 644 "$DEST"
    exit 0
fi
echo "no session config found" >&2
exit 1
