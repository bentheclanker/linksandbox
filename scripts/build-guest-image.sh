#!/bin/bash
# Build the Link Sandbox Alpine microVM image (kernel + initramfs + qcow2).
# Must run as root (loop mounts). Output: guest-dist/
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ALPINE_VER="${ALPINE_VER:-3.22.8}"
ALPINE_REL="${ALPINE_REL:-v3.22}"
WORKDIR="${WORKDIR:-$ROOT/guest-build}"
OUT="${OUT:-$ROOT/guest-dist}"
IMAGE_SIZE="${IMAGE_SIZE:-5G}"
MIRROR="${MIRROR:-https://dl-cdn.alpinelinux.org/alpine}"
TARBALL="alpine-minirootfs-${ALPINE_VER}-x86_64.tar.gz"

mkdir -p "$WORKDIR" "$OUT"
cd "$WORKDIR"

echo "==> downloading Alpine $ALPINE_VER minirootfs"
if [ ! -f "$TARBALL" ]; then
    curl -fL --retry 3 -o "$TARBALL" "$MIRROR/${ALPINE_REL}/releases/x86_64/$TARBALL"
fi

RAW="$WORKDIR/rootfs.raw"
MNT="$WORKDIR/mnt"
rm -f "$RAW"
rm -rf "$MNT"
mkdir -p "$MNT"
echo "==> creating $IMAGE_SIZE sparse ext4"
truncate -s "$IMAGE_SIZE" "$RAW"
mkfs.ext4 -F -L linksandbox -E lazy_itable_init=1,lazy_journal_init=1 "$RAW"
mount -o loop "$RAW" "$MNT"
cleanup() {
    set +e
    umount "$MNT/proc" "$MNT/sys" "$MNT/dev/pts" "$MNT/dev" 2>/dev/null
    umount "$MNT" 2>/dev/null
}
trap cleanup EXIT

echo "==> extracting rootfs"
tar -xzf "$TARBALL" -C "$MNT"

echo "==> preparing chroot"
cp /etc/resolv.conf "$MNT/etc/resolv.conf"
cat > "$MNT/etc/apk/repositories" << REPOS
$MIRROR/${ALPINE_REL}/main
$MIRROR/${ALPINE_REL}/community
REPOS
mount -t proc proc "$MNT/proc"
mount -t sysfs sys "$MNT/sys"
mount --bind /dev "$MNT/dev"
mkdir -p "$MNT/dev/pts"
mount -t devpts devpts "$MNT/dev/pts" || true

echo "==> installing packages (this takes a few minutes)"
chroot "$MNT" /bin/sh -c '
set -e
apk update
apk add --no-cache \
    alpine-base openrc openrc-init busybox-openrc \
    linux-virt \
    linux-firmware-none \
    e2fsprogs eudev \
    iproute2 iptables \
    chrony \
    chromium \
    xvfb x11vnc novnc \
    python3 py3-pip py3-requests py3-wheel \
    libmagic file \
    font-liberation font-noto font-noto-cjk font-noto-emoji \
    mesa-dri-gallium mesa-egl mesa-gl \
    ttf-dejavu \
    ca-certificates \
    7zip \
    sudo \
    haveged \
    util-linux
# websockify may be a separate package
apk add --no-cache websockify || pip3 install --break-system-packages websockify || true
apk add --no-cache clamav clamav-libunrar || apk add --no-cache clamav || echo "clamav optional, skipped"
update-ca-certificates
'

echo "==> python scanner deps"
# Install into the image. python-magic needs libmagic (file).
chroot "$MNT" /bin/sh -c '
set -e
pip3 install --break-system-packages --no-cache-dir \
    requests==2.32.3 python-magic==0.4.27 oletools==0.60.2 \
    pefile==2024.8.26 tldextract==5.1.3 websocket-client==1.8.0
'

echo "==> users, fstab, services"
chroot "$MNT" /bin/sh -c '
set -e
# uid 10001: non-root browser user
addgroup -g 10001 scanner 2>/dev/null || true
adduser -D -H -u 10001 -G scanner -s /sbin/nologin scanner
mkdir -p /downloads /opt/sandbox /out /var/log
chown 10001:10001 /downloads /out
chmod 755 /opt/sandbox

# OpenRC sysinit
rc-update add devfs sysinit || true
rc-update add dmesg sysinit || true
rc-update add udev sysinit || true
rc-update add udev-trigger sysinit || true
rc-update add udev-settle sysinit || true
rc-update add hwdrivers sysinit || true
rc-update add networking default
rc-update add haveged default || true
rc-update add cronie default 2>/dev/null || true
rc-update add linksandbox default || true
# cgroups if available
rc-update add cgroups sysinit || true
rc-update add hostname default || true
rc-update add sysctl default || true
rc-update add syslog default || true
# getty on serial for debug (not required)
ln -sf /etc/init.d/agetty /etc/init.d/agetty.ttyS0 2>/dev/null || true
rc-update add agetty.ttyS0 default 2>/dev/null || true
'

# fstab, hostname, inittab bits
cat > "$MNT/etc/fstab" << FSTAB
/dev/vda / ext4 rw,noatime,discard 0 1
proc /proc proc nosuid,nodev,noexec 0 0
sysfs /sys sysfs nosuid,nodev,noexec 0 0
devpts /dev/pts devpts gid=5,mode=620 0 0
tmpfs /tmp tmpfs nosuid,nodev,noexec,size=512M 0 0
tmpfs /run tmpfs nosuid,nodev,noexec,size=64M 0 0
FSTAB
echo "linksandbox" > "$MNT/etc/hostname"
cat > "$MNT/etc/hosts" << HOSTS
127.0.0.1 localhost linksandbox
::1 localhost
HOSTS
cp "$ROOT/guest/interfaces" "$MNT/etc/network/interfaces"

# OpenRC inittab: use openrc as init (already default with openrc-init)
# Ensure /sbin/init exists
chroot "$MNT" /bin/sh -c 'ls -l /sbin/init /bin/init 2>/dev/null; which openrc-init || true'

# Copy sandbox software (strip CR)
mkdir -p "$MNT/opt/sandbox"
cp "$ROOT/scanner.py" "$ROOT/monitor.py" "$ROOT/session.sh" "$ROOT/browse.sh" \
   "$ROOT/chromium-policy.json" "$ROOT/requirements.txt" \
   "$ROOT/guest/firewall.sh" "$ROOT/guest/read-config.sh" \
   "$ROOT/guest/guest-boot.sh" "$ROOT/guest/guest-boot.py" \
   "$ROOT/guest/scan-server.py" \
   "$MNT/opt/sandbox/"
# session.sh lives at /opt/sandbox/session.sh; guest-boot execs it
sed -i 's/\r$//' "$MNT/opt/sandbox/"*.sh "$MNT/opt/sandbox/"*.py || true
chmod 755 "$MNT/opt/sandbox/"*.sh "$MNT/opt/sandbox/"*.py
mkdir -p "$MNT/etc/chromium/policies/managed"
cp "$ROOT/chromium-policy.json" "$MNT/etc/chromium/policies/managed/sandbox.json"

cp "$ROOT/guest/linksandbox.initd" "$MNT/etc/init.d/linksandbox"
sed -i 's/\r$//' "$MNT/etc/init.d/linksandbox"
chmod 755 "$MNT/etc/init.d/linksandbox"
chroot "$MNT" rc-update add linksandbox default

# sysctl: don't leak
cat > "$MNT/etc/sysctl.d/linksandbox.conf" << SYSCTL
net.ipv4.ip_forward = 0
kernel.dmesg_restrict = 1
SYSCTL

# Kernel cmdline helper and issue
echo "Link Sandbox microVM. This machine has no host filesystem share." > "$MNT/etc/issue"

# Make sure root password is locked (console only if someone attaches serial)
chroot "$MNT" /bin/sh -c 'passwd -l root || true'

echo "==> extracting kernel + initramfs"
# linux-virt typically installs to /boot/vmlinuz-virt and /boot/initramfs-virt
ls -la "$MNT/boot"
cp -a "$MNT/boot"/vmlinuz* "$OUT/"
cp -a "$MNT/boot"/initramfs* "$OUT/"
# Normalize names
K=$(ls "$OUT"/vmlinuz-virt "$OUT"/vmlinuz 2>/dev/null | head -1 || ls "$OUT"/vmlinuz* | head -1)
I=$(ls "$OUT"/initramfs-virt "$OUT"/initramfs* 2>/dev/null | head -1)
cp "$K" "$OUT/vmlinuz"
cp "$I" "$OUT/initramfs"

echo "==> unmounting and converting to compressed qcow2"
trap - EXIT
umount "$MNT/proc" "$MNT/sys" "$MNT/dev/pts" "$MNT/dev" 2>/dev/null || true
sync
umount "$MNT"
# fsck
e2fsck -pf "$RAW" || true
# Shrink a bit? skip; qcow2 compression handles empty space
QCOW="$OUT/linksandbox-guest-0.2.0.qcow2"
rm -f "$QCOW"
qemu-img convert -f raw -O qcow2 -c -o compression_type=zlib "$RAW" "$QCOW"
qemu-img info "$QCOW"

echo "==> packing tarball"
# Include a manifest
cat > "$OUT/manifest.json" << MAN
{
  "version": "0.2.0",
  "alpine": "$ALPINE_VER",
  "kernel": "vmlinuz",
  "initrd": "initramfs",
  "disk": "linksandbox-guest-0.2.0.qcow2",
  "append": "root=/dev/vda rootfstype=ext4 rw console=ttyS0 quiet modules=ext4"
}
MAN
TAR="$OUT/linksandbox-guest-0.2.0.tar.zst"
rm -f "$TAR"
# zstd may be present; otherwise xz
if command -v zstd >/dev/null; then
    tar -C "$OUT" -cf - vmlinuz initramfs linksandbox-guest-0.2.0.qcow2 manifest.json | zstd -T0 -19 -o "$TAR"
else
    TAR="$OUT/linksandbox-guest-0.2.0.tar.xz"
    tar -C "$OUT" -cJf "$TAR" vmlinuz initramfs linksandbox-guest-0.2.0.qcow2 manifest.json
fi
sha256sum "$TAR" "$QCOW" "$OUT/vmlinuz" "$OUT/initramfs" | tee "$OUT/SHA256SUMS"
ls -lh "$OUT"
echo "DONE $TAR"
