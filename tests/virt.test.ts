import { describe, expect, it } from "vitest";
import {
  detectVirtScript,
  enableVirtScript,
  parseDetectOutput,
  parseFeatureState,
  summarizeVirtStates,
  virtStatusFromOutput,
} from "../electron/virt";

describe("Windows Hypervisor Platform helpers", () => {
  it("parses DISM / optional-feature states", () => {
    expect(parseFeatureState("Enabled")).toBe("enabled");
    expect(parseFeatureState("Disabled")).toBe("disabled");
    expect(parseFeatureState("EnablePending")).toBe("pending-enable");
  });

  it("parses FeatureName=State lines and offers Enable only when a feature is disabled", () => {
    const out = "HypervisorPlatform=Disabled\nVirtualMachinePlatform=Disabled\n";
    const st = virtStatusFromOutput(out);
    expect(st.canEnable).toBe(true);
    expect(st.needsRestart).toBe(false);
    expect(st.platformEnabled).toBe(false);
    expect(st.hint).toMatch(/Click Enable/);
  });

  it("asks for a restart when enable is pending", () => {
    const st = virtStatusFromOutput("HypervisorPlatform=EnablePending\nVirtualMachinePlatform=Enabled\n");
    expect(st.canEnable).toBe(false);
    expect(st.needsRestart).toBe(true);
    expect(st.hint).toMatch(/Restart/);
  });

  it("does not offer Enable when both features are already on", () => {
    const st = virtStatusFromOutput("HypervisorPlatform=Enabled\nVirtualMachinePlatform=Enabled\n");
    expect(st.canEnable).toBe(false);
    expect(st.platformEnabled).toBe(true);
  });

  it("builds detection and enable scripts for the two official feature names", () => {
    expect(detectVirtScript()).toMatch(/HypervisorPlatform/);
    expect(detectVirtScript()).toMatch(/VirtualMachinePlatform/);
    expect(enableVirtScript()).toMatch(/Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform/);
    expect(enableVirtScript()).toMatch(/-NoRestart/);
    expect(parseDetectOutput("HypervisorPlatform=Enabled")).toEqual({ HypervisorPlatform: "enabled" });
    expect(summarizeVirtStates({ HypervisorPlatform: "disabled" }).canEnable).toBe(true);
  });
});
