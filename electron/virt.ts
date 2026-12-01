/**
 * Detect and (with the user's UAC consent) enable Windows Hypervisor Platform.
 * Linux KVM group membership still needs a logout and is not one-click.
 */
import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

export const VIRT_FEATURES = ["HypervisorPlatform", "VirtualMachinePlatform"] as const;

export type VirtFeatureState = "enabled" | "disabled" | "pending-enable" | "pending-disable" | "unknown";

export interface WindowsVirtStatus {
  platformEnabled: boolean | null;
  canEnable: boolean;
  needsRestart: boolean;
  states: Record<string, VirtFeatureState>;
  hint: string;
}

export function parseFeatureState(raw: string): VirtFeatureState {
  const t = raw.trim().toLowerCase();
  if (t === "enabled") return "enabled";
  if (t === "disabled") return "disabled";
  if (t === "enablepending" || t === "enable pending") return "pending-enable";
  if (t === "disablepending" || t === "disable pending") return "pending-disable";
  return "unknown";
}

export function summarizeVirtStates(states: Record<string, VirtFeatureState>): Omit<WindowsVirtStatus, "hint" | "states"> {
  const values = Object.values(states);
  const needsRestart = values.some((s) => s === "pending-enable" || s === "pending-disable");
  const platformEnabled = values.length ? values.every((s) => s === "enabled" || s === "pending-enable") : null;
  const canEnable = values.some((s) => s === "disabled") && !needsRestart;
  return { platformEnabled, canEnable, needsRestart };
}

/** PowerShell that prints FeatureName=State lines for the two features we care about. */
export function detectVirtScript(): string {
  return VIRT_FEATURES.map(
    (f) => `try { $s = (Get-WindowsOptionalFeature -Online -FeatureName ${f}).State; Write-Output "${f}=$s" } catch { Write-Output "${f}=unknown" }`,
  ).join("\n");
}

/** PowerShell run *elevated* (after UAC) to turn the features on without an immediate reboot. */
export function enableVirtScript(): string {
  return [
    "$ErrorActionPreference = 'Stop'",
    ...VIRT_FEATURES.map(
      (f) => `Enable-WindowsOptionalFeature -Online -FeatureName ${f} -All -NoRestart | Out-Null`,
    ),
    "Write-Output 'OK'",
  ].join("\n");
}

export function parseDetectOutput(stdout: string): Record<string, VirtFeatureState> {
  const states: Record<string, VirtFeatureState> = {};
  for (const line of stdout.split(/\r?\n/)) {
    const m = line.trim().match(/^(HypervisorPlatform|VirtualMachinePlatform)=(.*)$/i);
    if (m) states[m[1]] = parseFeatureState(m[2] || "");
  }
  return states;
}

export function virtStatusFromOutput(stdout: string): WindowsVirtStatus {
  const states = parseDetectOutput(stdout);
  const sum = summarizeVirtStates(states);
  let hint: string;
  if (sum.needsRestart) {
    hint = "Windows Hypervisor Platform will be available after you restart Windows. Click Restart now, or restart later from the Start menu.";
  } else if (sum.canEnable) {
    hint = "Click Enable to turn on Windows Hypervisor Platform (and Virtual Machine Platform). Windows will ask for administrator permission, then you will need to restart. Until then the sandbox can still run in slower software mode.";
  } else if (sum.platformEnabled) {
    hint = "Windows Hypervisor Platform is on. If the sandbox still uses slow mode, turn on virtualisation in the BIOS/UEFI and restart.";
  } else {
    hint = "Could not read the Windows Hypervisor Platform feature state. You can enable it under Turn Windows features on or off, then restart.";
  }
  return { ...sum, states, hint };
}

function runPowershell(script: string, timeoutMs: number): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const p = spawn("powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], {
      windowsHide: true,
    });
    let stdout = "";
    let stderr = "";
    p.stdout?.on("data", (d) => (stdout += d.toString()));
    p.stderr?.on("data", (d) => (stderr += d.toString()));
    const t = setTimeout(() => p.kill("SIGKILL"), timeoutMs);
    p.on("error", (err) => {
      clearTimeout(t);
      resolve({ code: 127, stdout, stderr: stderr || err.message });
    });
    p.on("close", (code) => {
      clearTimeout(t);
      resolve({ code: code ?? 1, stdout, stderr });
    });
  });
}

export async function detectWindowsVirt(): Promise<WindowsVirtStatus> {
  if (process.platform !== "win32") {
    return {
      platformEnabled: null,
      canEnable: false,
      needsRestart: false,
      states: {},
      hint: "Hardware virtualisation on Linux uses KVM. Add your user to the kvm group (`sudo usermod -aG kvm $USER`) and log out, or continue in slow software mode.",
    };
  }
  const r = await runPowershell(detectVirtScript(), 20000);
  if (r.code !== 0 && !r.stdout.includes("HypervisorPlatform=")) {
    return virtStatusFromOutput("");
  }
  return virtStatusFromOutput(r.stdout);
}

/**
 * Launch an elevated PowerShell (UAC prompt) that enables the hypervisor features.
 * Returns after the elevated process exits, or rejects if the user cancelled UAC.
 */
export async function enableWindowsVirt(tempDir = os.tmpdir()): Promise<{ ok: boolean; message: string }> {
  if (process.platform !== "win32") {
    return { ok: false, message: "This button is only available on Windows." };
  }
  const scriptPath = path.join(tempDir, "linksandbox-enable-whpx.ps1");
  fs.writeFileSync(scriptPath, enableVirtScript(), "utf8");
  // -Wait so we know whether the elevated command finished. The inner script uses -NoRestart.
  const launcher = `Start-Process -FilePath powershell.exe -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','${scriptPath.replace(/'/g, "''")}'`;
  const r = await runPowershell(launcher, 180000);
  if (r.code !== 0) {
    return {
      ok: false,
      message: r.code === 1223 || /canceled|cancelled|canceled by the user|The operation was canceled/i.test(r.stderr + r.stdout)
        ? "The administrator prompt was cancelled. The sandbox can still run in slow software mode."
        : (r.stderr || r.stdout || "Could not enable Windows Hypervisor Platform.").slice(0, 400),
    };
  }
  return {
    ok: true,
    message: "Windows Hypervisor Platform is being enabled. Restart Windows to use it. Until then the sandbox can keep running in slow software mode.",
  };
}

/** Ask Windows to reboot, again via a UAC prompt. */
export async function requestWindowsRestart(): Promise<{ ok: boolean; message: string }> {
  if (process.platform !== "win32") {
    return { ok: false, message: "Restart from the system menu after adding your account to the kvm group." };
  }
  const launcher = "Start-Process -FilePath shutdown.exe -Verb RunAs -ArgumentList '/r','/t','0','/d','p:4:2','/c','Link Sandbox: restart to enable Windows Hypervisor Platform.'";
  const r = await runPowershell(launcher, 60000);
  if (r.code !== 0) {
    return { ok: false, message: "Could not start a restart. Use the Start menu to restart Windows when you are ready." };
  }
  return { ok: true, message: "Windows is restarting…" };
}
