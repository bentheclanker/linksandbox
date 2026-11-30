import { describe, expect, it } from "vitest";
import { scoreFindings, toLevel } from "../shared/verdict";
import type { Finding } from "../shared/types";

const f = (severity: Finding["severity"], detail = "x"): Finding => ({ severity, check: "t", detail });

describe("verdict scoring", () => {
  it("matches scanner.py thresholds and maps to three UI labels", () => {
    expect(scoreFindings([]).verdict).toBe("NO THREATS FOUND");
    expect(scoreFindings([]).level).toBe("safe");
    expect(scoreFindings([f("low")]).verdict).toBe("NO THREATS FOUND"); // score 1
    expect(scoreFindings([f("medium")]).verdict).toBe("CAUTION"); // score 2
    expect(scoreFindings([f("medium")]).level).toBe("caution");
    expect(scoreFindings([f("high")]).verdict).toBe("SUSPICIOUS");
    expect(scoreFindings([f("high")]).level).toBe("dangerous");
    expect(scoreFindings([f("medium"), f("medium"), f("low")]).verdict).toBe("SUSPICIOUS"); // score 5
    expect(scoreFindings([f("malicious")]).verdict).toBe("MALICIOUS");
    expect(scoreFindings([f("malicious")]).level).toBe("dangerous");
  });

  it("maps internal labels", () => {
    expect(toLevel("NO THREATS FOUND")).toBe("safe");
    expect(toLevel("CAUTION")).toBe("caution");
    expect(toLevel("SUSPICIOUS")).toBe("dangerous");
    expect(toLevel("MALICIOUS")).toBe("dangerous");
  });
});
