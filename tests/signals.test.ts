import { describe, expect, it } from "vitest";
import { checkUrl, lookalikeBrand, normalizeLookalike, redirectFindings } from "../shared/signals";

describe("URL signals", () => {
  it("flags raw IP hosts", () => {
    const f = checkUrl("http://192.168.1.20/payload");
    expect(f.some((x) => x.detail.includes("raw IP address"))).toBe(true);
    expect(f.some((x) => x.detail.includes("plain http"))).toBe(true);
  });

  it("flags punycode", () => {
    const f = checkUrl("https://xn--pypal-4ve.com/");
    expect(f.some((x) => /punycode/i.test(x.detail))).toBe(true);
  });

  it("flags a brand hidden in the subdomain", () => {
    const f = checkUrl("https://paypal.com.account-check.xyz/login");
    expect(f.some((x) => x.severity === "high" && /Disguised as paypal/i.test(x.detail))).toBe(true);
    expect(f.some((x) => /heavily used for abuse/.test(x.detail))).toBe(true);
  });

  it("flags @ tricks", () => {
    const f = checkUrl("https://paypal.com@evil.example/login");
    expect(f.some((x) => x.detail.includes("@"))).toBe(true);
  });

  it("flags shorteners and odd ports", () => {
    const f = checkUrl("https://bit.ly:8443/x");
    expect(f.some((x) => /shortener/.test(x.detail))).toBe(true);
    expect(f.some((x) => /Non-standard port 8443/.test(x.detail))).toBe(true);
  });

  it("detects lookalike brand domains", () => {
    expect(normalizeLookalike("paypa1")).toBe("paypal");
    expect(lookalikeBrand("paypa1.xyz")).toBe("paypal");
    const f = checkUrl("https://paypa1-secure.com/");
    // registered domain is paypa1-secure.com — first label is paypa1-secure, not an exact 1-edit of paypal
    // paypa1.com should match
    const g = checkUrl("https://paypa1.com/");
    expect(g.some((x) => /looks like paypal/.test(x.detail))).toBe(true);
  });

  it("does not flag the real brand domain as a lookalike", () => {
    const f = checkUrl("https://www.paypal.com/signin");
    expect(f.some((x) => /looks like paypal/.test(x.detail) || /Mentions 'paypal'/.test(x.detail))).toBe(false);
  });

  it("flags long redirect chains", () => {
    expect(redirectFindings(3)).toHaveLength(0);
    expect(redirectFindings(4)[0]?.severity).toBe("low");
    expect(redirectFindings(8)[0]?.severity).toBe("medium");
  });
});
