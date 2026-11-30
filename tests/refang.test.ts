import { describe, expect, it } from "vitest";
import { isHttpUrl, refang } from "../shared/refang";

describe("refang", () => {
  it("restores hxxps and bracketed dots", () => {
    expect(refang("hxxps://evil[.]com/login")).toBe("https://evil.com/login");
    expect(refang("hxxp://bad(.)example[:]/x")).toBe("http://bad.example:/x");
  });
  it("strips wrappers and adds a scheme", () => {
    expect(refang(" <example.com> ")).toBe("http://example.com");
    expect(refang('"https://ok.test"')).toBe("https://ok.test");
  });
  it("rejects non-http schemes for the address bar", () => {
    expect(isHttpUrl("file:///etc/passwd")).toBe(false);
    expect(isHttpUrl("javascript:alert(1)")).toBe(false);
    expect(isHttpUrl("hxxps://example.com")).toBe(true);
  });
});
