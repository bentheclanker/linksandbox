#!/bin/sh
# Assemble bundled QEMU + guest image for the v0.3 one-click packages.
# Windows QEMU comes from the official qemu.weilnetz.de installer (GPL-2.0).
# Linux QEMU is copied from the build host and is optional if that fails.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/vendor-src"
WIN_FULL="${QEMU_WIN_FULL:-/tmp/qemu-win-full}"
OUT_WIN="$ROOT/vendor/qemu-win"
OUT_LINUX="$ROOT/vendor/qemu-linux"
OUT_GUEST="$ROOT/vendor/guest"

QEMU_WIN_VER="11.1.0"
QEMU_WIN_SETUP="qemu-w64-setup-20260811.exe"
QEMU_WIN_URL="https://qemu.weilnetz.de/w64/2026/$QEMU_WIN_SETUP"
QEMU_WIN_SHA512="5bcf9eed634e8575a37b74f445af41a2fe4106da512d0c30c368301d4c105037fdfab40a5287367a28a957624cddebbc8c07e16c88ab6634f554cdf3d16bf543"

WIN_SYSTEM_DLLS='^(ADVAPI32|KERNEL32|USER32|GDI32|SHELL32|ole32|OLEAUT32|COMDLG32|COMCTL32|WINMM|WS2_32|WS2_32|WSOCK32|SETUPAPI|IMM32|OLEACC|CRYPT32|NCRYPT|BCRYPT|SECUR32|NETAPI32|IPHLPAPI|DNSAPI|USERENV|VERSION|WINTRUST|SHLWAPI|msvcrt|ntdll|dwmapi|uxtheme|d2d1|dwrite|dxgi|d3d11|d3d12|d3d9|opengl32|glu32|gdiplus|COMBASE|RPCRT4|MSIMG32|WINHTTP|WININET|bcryptprimitives|api-ms-win-.*|ext-ms-win-.*|kernelbase|cfgmgr32|powrprof|profapi|WINSTA|WTSAPI32)\.dll$'

mkdir -p "$SRC"

fetch_win_installer() {
    if [ -f "$SRC/$QEMU_WIN_SETUP" ]; then
        got="$(sha512sum "$SRC/$QEMU_WIN_SETUP" | awk '{print $1}')"
        if [ "$got" = "$QEMU_WIN_SHA512" ]; then
            echo "Using cached $QEMU_WIN_SETUP"
            return 0
        fi
        echo "Cached installer hash mismatch; re-downloading"
    fi
    echo "Downloading official Windows QEMU $QEMU_WIN_VER from qemu.weilnetz.de…"
    curl -fL --retry 3 -o "$SRC/$QEMU_WIN_SETUP.part" "$QEMU_WIN_URL"
    mv "$SRC/$QEMU_WIN_SETUP.part" "$SRC/$QEMU_WIN_SETUP"
    got="$(sha512sum "$SRC/$QEMU_WIN_SETUP" | awk '{print $1}')"
    if [ "$got" != "$QEMU_WIN_SHA512" ]; then
        echo "SHA-512 mismatch for $QEMU_WIN_SETUP" >&2
        echo "expected $QEMU_WIN_SHA512" >&2
        echo "got      $got" >&2
        exit 1
    fi
}

extract_win() {
    if [ -x "$WIN_FULL/qemu-system-x86_64.exe" ] || [ -f "$WIN_FULL/qemu-system-x86_64.exe" ]; then
        echo "Reusing extracted installer at $WIN_FULL"
        return 0
    fi
    mkdir -p "$WIN_FULL"
    echo "Extracting $QEMU_WIN_SETUP with 7z…"
    7z x -y -o"$WIN_FULL" "$SRC/$QEMU_WIN_SETUP" >/dev/null
}

pe_imports() {
    # Print imported DLL basenames (lowercase) of a PE file.
    objdump -p "$1" 2>/dev/null | awk 'BEGIN{IGNORECASE=1} /DLL Name:/{print tolower($3)}'
}

copy_pe_deps() {
    root="$1"
    dest="$2"
    shift 2
    # BFS of PE imports, skipping Windows system DLLs.
    queue=""
    for f in "$@"; do
        queue="$queue $f"
    done
    seen=" "
    while [ -n "$queue" ]; do
        set -- $queue
        cur="$1"
        shift || true
        queue="$*"
        base="$(basename "$cur")"
        case "$seen" in
            *" $base "*) continue ;;
        esac
        seen="$seen$base "
        if [ ! -f "$dest/$base" ]; then
            cp -a "$cur" "$dest/$base"
        fi
        for dll in $(pe_imports "$cur"); do
            [ -n "$dll" ] || continue
            if echo "$dll" | grep -Ei "$WIN_SYSTEM_DLLS" >/dev/null; then
                continue
            fi
            # The official installer uses mixed-case DLL names; Linux filesystems are case-sensitive.
            found=""
            if [ -f "$root/$dll" ]; then
                found="$root/$dll"
            else
                found="$(find "$root" -maxdepth 1 -iname "$dll" -print -quit 2>/dev/null || true)"
            fi
            if [ -n "$found" ]; then
                queue="$queue $found"
            fi
        done
    done
}

bundle_win() {
    echo "Building slim Windows QEMU tree…"
    rm -rf "$OUT_WIN"
    mkdir -p "$OUT_WIN/share"
    copy_pe_deps "$WIN_FULL" "$OUT_WIN" \
        "$WIN_FULL/qemu-system-x86_64.exe" \
        "$WIN_FULL/qemu-img.exe"

    # Firmware needed for q35 + -kernel + virtio / user-net. Skip other-arch EDK2 (hundreds of MiB).
    for f in \
        bios.bin bios-256k.bin bios-microvm.bin kvmvapic.bin \
        linuxboot.bin linuxboot_dma.bin multiboot.bin multiboot_dma.bin pvh.bin \
        vgabios.bin vgabios-stdvga.bin vgabios-virtio.bin vgabios-bochs-display.bin \
        vgabios-ramfb.bin vgabios-cirrus.bin vgabios-qxl.bin vgabios-vmware.bin vgabios-ati.bin \
        efi-virtio.rom efi-e1000.rom efi-e1000e.rom \
        pxe-virtio.rom pxe-e1000.rom pxe-e1000e.rom \
        qboot.rom \
        edk2-x86_64-code.fd edk2-i386-code.fd edk2-i386-vars.fd \
        edk2-licenses.txt
    do
        if [ -f "$WIN_FULL/share/$f" ]; then
            cp -a "$WIN_FULL/share/$f" "$OUT_WIN/share/$f"
        fi
    done
    if [ -d "$WIN_FULL/share/firmware" ]; then
        mkdir -p "$OUT_WIN/share/firmware"
        for f in 50-edk2-i386-secure.json 50-edk2-x86_64-secure.json 60-edk2-i386.json 60-edk2-x86_64.json; do
            [ -f "$WIN_FULL/share/firmware/$f" ] && cp -a "$WIN_FULL/share/firmware/$f" "$OUT_WIN/share/firmware/$f"
        done
    fi

    # GPL / LGPL notices that ship with the official installer.
    for f in COPYING COPYING.LIB README.rst VERSION; do
        [ -f "$WIN_FULL/$f" ] && cp -a "$WIN_FULL/$f" "$OUT_WIN/$f"
    done
    cat > "$OUT_WIN/NOTICE.txt" << EOF
This folder is a trimmed copy of QEMU for Windows $QEMU_WIN_VER, from the
official installer:

  $QEMU_WIN_URL

SHA-512 of the installer:

  $QEMU_WIN_SHA512

QEMU is free software under the GNU General Public License version 2
(see COPYING) and some parts under LGPL (see COPYING.LIB). Source code
and the full installer are available at https://qemu.weilnetz.de/ and
https://www.qemu.org/. Only the x86_64 system emulator, qemu-img, their
dependent DLLs, x86 firmware, and the upstream license files are included
here so Link Sandbox can run without a separate QEMU install.
EOF
    echo "Windows QEMU bundle: $(du -sh "$OUT_WIN" | awk '{print $1}')"
}

bundle_linux() {
    echo "Building Linux QEMU tree from the host packages…"
    rm -rf "$OUT_LINUX"
    mkdir -p "$OUT_LINUX/lib" "$OUT_LINUX/share"
    QEMU_BIN="$(command -v qemu-system-x86_64 || true)"
    IMG_BIN="$(command -v qemu-img || true)"
    if [ -z "$QEMU_BIN" ] || [ -z "$IMG_BIN" ]; then
        echo "WARNING: qemu-system-x86_64 / qemu-img not on PATH; Linux package will need a system QEMU." >&2
        return 0
    fi
    cp -a "$QEMU_BIN" "$OUT_LINUX/qemu-system-x86_64.bin"
    cp -a "$IMG_BIN" "$OUT_LINUX/qemu-img.bin"

    # Copy shared libraries (except the glibc loader and libc itself).
    copy_so_deps() {
        bin="$1"
        ldd "$bin" | awk '
            /not found/ { next }
            /ld-linux/ { next }
            /linux-vdso/ { next }
            $3 ~ /^\// { print $3 }
            $1 ~ /^\// && $1 ~ /ld-linux/ { next }
        ' | while read -r so; do
            base="$(basename "$so")"
            case "$base" in
                libc.so.*|libm.so.*|libpthread.so.*|libdl.so.*|librt.so.*|libresolv.so.*|ld-linux*.so.*)
                    continue
                    ;;
            esac
            if [ ! -e "$OUT_LINUX/lib/$base" ]; then
                cp -a "$so" "$OUT_LINUX/lib/$base"
            fi
        done
    }
    copy_so_deps "$QEMU_BIN"
    copy_so_deps "$IMG_BIN"

    # Firmware from Debian's split paths, flattened into share/ so `qemu -L share` works.
    for dir in /usr/share/qemu /usr/share/seabios /usr/lib/ipxe/qemu; do
        [ -d "$dir" ] || continue
        for f in \
            bios.bin bios-256k.bin bios-microvm.bin kvmvapic.bin \
            linuxboot.bin linuxboot_dma.bin multiboot.bin multiboot_dma.bin pvh.bin \
            vgabios.bin vgabios-stdvga.bin vgabios-virtio.bin vgabios-bochs-display.bin \
            vgabios-ramfb.bin vgabios-cirrus.bin vgabios-qxl.bin vgabios-vmware.bin vgabios-ati.bin \
            efi-virtio.rom efi-e1000.rom efi-e1000e.rom efi-vmxnet3.rom \
            pxe-virtio.rom pxe-e1000.rom pxe-e1000e.rom pxe-vmxnet3.rom \
            qboot.rom
        do
            if [ -f "$dir/$f" ] && [ ! -e "$OUT_LINUX/share/$f" ]; then
                cp -a "$dir/$f" "$OUT_LINUX/share/$f"
            fi
        done
    done

    cat > "$OUT_LINUX/qemu-system-x86_64" << 'EOF'
#!/bin/sh
ROOT="$(CDPATH= cd -- "$(dirname "$0")" && pwd)"
export LD_LIBRARY_PATH="$ROOT/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
# Prefer the bundled firmware directory; the app also passes -L.
exec "$ROOT/qemu-system-x86_64.bin" -L "$ROOT/share" "$@"
EOF
    cat > "$OUT_LINUX/qemu-img" << 'EOF'
#!/bin/sh
ROOT="$(CDPATH= cd -- "$(dirname "$0")" && pwd)"
export LD_LIBRARY_PATH="$ROOT/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
exec "$ROOT/qemu-img.bin" "$@"
EOF
    chmod +x "$OUT_LINUX/qemu-system-x86_64" "$OUT_LINUX/qemu-img" \
        "$OUT_LINUX/qemu-system-x86_64.bin" "$OUT_LINUX/qemu-img.bin"

    # License from the Debian package if present.
    if [ -f /usr/share/doc/qemu-system-x86/copyright ]; then
        cp -a /usr/share/doc/qemu-system-x86/copyright "$OUT_LINUX/copyright"
    fi
    ver="$("$QEMU_BIN" --version 2>/dev/null | head -1 || echo qemu)"
    cat > "$OUT_LINUX/NOTICE.txt" << EOF
This folder is a bundled copy of $ver and qemu-img from the machine that
built Link Sandbox, plus the x86 firmware from qemu / seabios / ipxe.

QEMU is free software under the GNU General Public License version 2.
See copyright (Debian packaging) and https://www.qemu.org/ for source.
Link Sandbox sets LD_LIBRARY_PATH and qemu -L so these files can run from
an AppImage without a system QEMU install. A system qemu-system-x86_64 is
still used as a fallback if this bundle cannot start.
EOF
    echo "Linux QEMU bundle: $(du -sh "$OUT_LINUX" | awk '{print $1}')"
}

bundle_guest() {
    echo "Staging the bundled guest image…"
    rm -rf "$OUT_GUEST"
    mkdir -p "$OUT_GUEST"
    GD="$ROOT/guest-dist"
    if [ ! -f "$GD/vmlinuz" ] || [ ! -f "$GD/initramfs" ]; then
        echo "guest-dist is missing vmlinuz/initramfs" >&2
        exit 1
    fi
    # Prefer a 0.3.0-named disk; fall back to the 0.2.0 image (same contents).
    if [ -f "$GD/linksandbox-guest-0.3.0.qcow2" ]; then
        disk="$GD/linksandbox-guest-0.3.0.qcow2"
    elif [ -f "$GD/linksandbox-guest-0.2.0.qcow2" ]; then
        disk="$GD/linksandbox-guest-0.2.0.qcow2"
    else
        echo "No guest qcow2 in guest-dist" >&2
        exit 1
    fi
    cp -a "$GD/vmlinuz" "$OUT_GUEST/vmlinuz"
    cp -a "$GD/initramfs" "$OUT_GUEST/initramfs"
    cp -a "$disk" "$OUT_GUEST/linksandbox-guest-0.3.0.qcow2"
    python3 - << PY
import json
from pathlib import Path
p = Path("$OUT_GUEST/manifest.json")
d = {
  "version": "0.3.0",
  "alpine": "3.22.8",
  "kernel": "vmlinuz",
  "initrd": "initramfs",
  "disk": "linksandbox-guest-0.3.0.qcow2",
  "append": "root=/dev/vda rootfstype=ext4 rw console=ttyS0 quiet modules=ext4 net.ifnames=0",
}
src = Path("$GD/manifest.json")
if src.exists():
    old = json.loads(src.read_text())
    for k in ("alpine", "append"):
        if old.get(k):
            d[k] = old[k]
p.write_text(json.dumps(d, indent=2) + "\n")
PY
    echo "Guest bundle: $(du -sh "$OUT_GUEST" | awk '{print $1}')"
}

fetch_win_installer
extract_win
bundle_win
bundle_linux
bundle_guest
echo "bundle-runtime done"
