import { describe, expect, it } from "vitest";
import { assertIsolated, buildQemuArgs, GUEST_APPEND, virtHint, writeMinimalIso } from "../electron/qemu";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

const base = {
  qemuPath: "qemu-system-x86_64",
  kernelPath: "/guest/vmlinuz",
  initrdPath: "/guest/initramfs",
  overlayPath: "/tmp/overlay.qcow2",
  cdpPort: 14022,
  apiPort: 14090,
  vncPort: 14080,
  configIso: "/tmp/config.iso",
  accel: "kvm" as const,
};

describe("QEMU isolation", () => {
  it("forwards control ports only on 127.0.0.1 and uses user-mode networking", () => {
    const args = buildQemuArgs(base);
    const netdev = args[args.indexOf("-netdev") + 1]!;
    expect(netdev.startsWith("user,")).toBe(true);
    expect(netdev).toContain("hostfwd=tcp:127.0.0.1:14080-:6080");
    expect(netdev).toContain("hostfwd=tcp:127.0.0.1:14090-:9090");
    expect(netdev).toContain("hostfwd=tcp:127.0.0.1:14022-:9222");
    expect(netdev).not.toMatch(/hostfwd=tcp:0\.0\.0\.0/);
    expect(args).not.toContain("-virtfs");
    expect(args.some((a) => a.includes("fsdev") || a.includes("9p") || a.includes("smb="))).toBe(false);
    expect(() => assertIsolated(args)).not.toThrow();
  });

  it("rejects a command that binds hostfwd on all interfaces", () => {
    expect(() =>
      assertIsolated(["-netdev", "user,id=net0,hostfwd=tcp:0.0.0.0:6080-:6080"]),
    ).toThrow(/127\.0\.0\.1/);
  });

  it("rejects virtfs shares", () => {
    expect(() => assertIsolated(["-netdev", "user,id=net0,hostfwd=tcp:127.0.0.1:1-:1", "-virtfs", "local,path=/tmp,mount_tag=s"])).toThrow(/filesystem/);
  });

  it("selects kvm, whpx or tcg accelerators", () => {
    expect(buildQemuArgs({ ...base, accel: "kvm" })).toContain("kvm");
    expect(buildQemuArgs({ ...base, accel: "whpx" }).some((a) => String(a).includes("whpx"))).toBe(true);
    expect(buildQemuArgs({ ...base, accel: "tcg" }).some((a) => String(a).includes("tcg"))).toBe(true);
  });

  it("points QEMU at a bundled firmware directory with -L", () => {
    const args = buildQemuArgs({ ...base, dataDir: "/app/resources/qemu/share" });
    expect(args[args.indexOf("-L") + 1]).toBe("/app/resources/qemu/share");
    expect(() => assertIsolated(args)).not.toThrow();
  });

  it("boots the guest kernel directly and mentions the overlay disk", () => {
    const args = buildQemuArgs(base);
    expect(args[args.indexOf("-kernel") + 1]).toBe("/guest/vmlinuz");
    expect(args[args.indexOf("-append") + 1]).toBe(GUEST_APPEND);
    expect(args.some((a) => a.includes("/tmp/overlay.qcow2") && a.includes("if=virtio"))).toBe(true);
  });

  it("explains first-run virt setup on Windows and Linux", () => {
    expect(virtHint("win32").hint).toMatch(/Windows Hypervisor Platform/);
    expect(virtHint("linux").hint).toMatch(/usermod -aG kvm/);
    expect(virtHint("linux").hint).toMatch(/qemu-system-x86/);
  });

  it("writes a mountable ISO with config.json", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ls-iso-"));
    const iso = path.join(dir, "c.iso");
    writeMinimalIso(iso, "config.json", Buffer.from('{"url":"https://example.com"}'));
    expect(fs.statSync(iso).size).toBeGreaterThan(2048 * 16);
    const buf = fs.readFileSync(iso);
    expect(buf.subarray(16 * 2048 + 1, 16 * 2048 + 6).toString("ascii")).toBe("CD001");
    expect(buf.includes(Buffer.from("CONFIG.JSON")) || buf.includes(Buffer.from("config.json"))).toBe(true);
    fs.rmSync(dir, { recursive: true, force: true });
  });
});
