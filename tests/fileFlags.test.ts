import { describe, expect, it } from "vitest";
import { fileFlags, kindFromMagic } from "../shared/fileFlags";

const mz = new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]);
const pdf = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37]);
const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const zip = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]);
const elf = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]);

describe("magic bytes", () => {
  it("recognises PE, PDF, PNG, ZIP and ELF", () => {
    expect(kindFromMagic(mz).kind).toBe("pe");
    expect(kindFromMagic(pdf).kind).toBe("pdf");
    expect(kindFromMagic(png).kind).toBe("png");
    expect(kindFromMagic(zip).kind).toBe("zip");
    expect(kindFromMagic(elf).kind).toBe("elf");
  });
});

describe("file flags", () => {
  it("flags a double extension executable that pretends to be a PDF", () => {
    const r = fileFlags("invoice.pdf.exe", mz);
    expect(r.executable).toBe(true);
    expect(r.findings.some((f) => /Double extension/.test(f.detail))).toBe(true);
    expect(r.findings.some((f) => /\.exe files can run code/.test(f.detail))).toBe(true);
  });

  it("flags a document name whose bytes are actually an executable", () => {
    const r = fileFlags("statement.pdf", mz);
    expect(r.typeMismatch).toBe(true);
    expect(r.findings.some((f) => /Named \.pdf but the content is actually/.test(f.detail))).toBe(true);
  });

  it("flags macro-enabled Office extensions", () => {
    const r = fileFlags("report.xlsm", zip);
    expect(r.macro).toBe(true);
    expect(r.findings.some((f) => /macro-enabled/.test(f.detail))).toBe(true);
  });

  it("flags a right-to-left override in the name", () => {
    const r = fileFlags(`invoice\u202epdf.exe`, pdf);
    expect(r.findings.some((f) => /right-to-left override/.test(f.detail))).toBe(true);
  });

  it("treats a normal PNG as safe-looking", () => {
    const r = fileFlags("photo.png", png);
    expect(r.executable).toBe(false);
    expect(r.macro).toBe(false);
    expect(r.typeMismatch).toBe(false);
    expect(r.findings).toHaveLength(0);
  });
});
