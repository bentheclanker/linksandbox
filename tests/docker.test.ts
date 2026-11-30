import { describe, expect, it } from "vitest";
import { dockerStatus, HARDENING, missingHint, viewerUrl, type RunFn, type RunResult } from "../electron/docker";

function stub(table: Record<string, RunResult>): RunFn {
  return async (args) => {
    const key = args.join(" ");
    for (const [k, v] of Object.entries(table)) {
      if (key.startsWith(k) || key.includes(k)) return v;
    }
    return { code: 1, stdout: "", stderr: `unexpected: ${key}` };
  };
}

describe("docker status", () => {
  it("reports ready when docker info succeeds", async () => {
    const s = await dockerStatus(stub({ "info -f": { code: 0, stdout: "28.3.2\n", stderr: "" } }));
    expect(s).toEqual({ status: "ready", message: "Docker is running", version: "28.3.2" });
  });

  it("explains when Docker Desktop is not running", async () => {
    const s = await dockerStatus(stub({ "info -f": { code: 1, stdout: "", stderr: "The docker daemon is not running" } }));
    expect(s.status).toBe("missing");
    if (s.status === "missing") {
      expect(s.message).toMatch(/not running/i);
      expect(s.hint).toContain("Docker");
    }
  });

  it("explains when the docker binary is missing", async () => {
    const s = await dockerStatus(stub({ "info -f": { code: 127, stdout: "", stderr: "docker: not found" } }));
    expect(s.status).toBe("missing");
    if (s.status === "missing") expect(s.message).toMatch(/not installed/i);
  });
});

describe("hardening and viewer URL", () => {
  it("drops all capabilities, runs as non-root, and uses a read-only rootfs", () => {
    expect(HARDENING).toContain("--cap-drop");
    expect(HARDENING).toContain("ALL");
    expect(HARDENING).toContain("--read-only");
    expect(HARDENING).toContain("10001:10001");
    expect(HARDENING).toContain("no-new-privileges");
    expect(HARDENING.some((x) => x.includes("noexec"))).toBe(true);
  });

  it("builds a localhost noVNC URL with the one-time password", () => {
    expect(viewerUrl(6080, "s3cret")).toBe(
      "http://127.0.0.1:6080/vnc.html?autoconnect=1&resize=scale&reconnect=1&password=s3cret",
    );
  });

  it("mentions Docker Desktop in the Windows hint", () => {
    expect(missingHint()).toMatch(/Docker/);
  });
});
