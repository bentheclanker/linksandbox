import type { Finding } from "./types";

export const EXECUTABLE_EXT = new Set([
  "exe", "scr", "com", "pif", "cpl", "msi", "msix", "appx", "dll", "sys", "bat", "cmd",
  "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "jar", "reg",
  "iso", "img", "vhd", "vhdx", "one", "chm", "application", "gadget", "msc", "xll",
  "sh", "elf", "apk", "dmg", "pkg", "app",
]);

export const MACRO_EXT = new Set(["docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "sldm"]);

export const DOC_EXT = new Set([
  "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv",
  "jpg", "jpeg", "png", "gif", "bmp", "webp", "mp3", "mp4", "wav", "avi", "mov",
]);

export type MagicKind = "pe" | "elf" | "pdf" | "zip" | "office" | "png" | "jpeg" | "gif" | "lnk" | "html" | "script" | "other";

/** Identify a file from its first bytes, not from the name. */
export function kindFromMagic(bytes: Uint8Array): { kind: MagicKind; description: string } {
  if (bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) return { kind: "pe", description: "Windows executable (PE / MZ)" };
  if (bytes.length >= 4 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) {
    return { kind: "elf", description: "Linux executable (ELF)" };
  }
  if (bytes.length >= 5 && bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) {
    return { kind: "pdf", description: "PDF document" };
  }
  if (bytes.length >= 8 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
    return { kind: "png", description: "PNG image" };
  }
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return { kind: "jpeg", description: "JPEG image" };
  }
  if (bytes.length >= 6 && bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x38) {
    return { kind: "gif", description: "GIF image" };
  }
  if (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && (bytes[2] === 0x03 || bytes[2] === 0x05 || bytes[2] === 0x07) && (bytes[3] === 0x04 || bytes[3] === 0x06 || bytes[3] === 0x08)) {
    // ZIP: Office Open XML also starts this way; sniff [Content_Types].xml later if needed.
    const ascii = new TextDecoder("latin1").decode(bytes.slice(0, Math.min(bytes.length, 256)));
    if (ascii.includes("word/") || ascii.includes("xl/") || ascii.includes("ppt/") || ascii.includes("[Content_Types].xml")) {
      return { kind: "office", description: "Office document (Open XML / ZIP)" };
    }
    return { kind: "zip", description: "ZIP archive" };
  }
  if (bytes.length >= 8 && bytes[0] === 0xd0 && bytes[1] === 0xcf && bytes[2] === 0x11 && bytes[3] === 0xe0) {
    return { kind: "office", description: "Office document (OLE / Compound File)" };
  }
  if (bytes.length >= 8 && bytes[4] === 0x4c && bytes[5] === 0x00 && bytes[6] === 0x00 && bytes[7] === 0x00) {
    return { kind: "lnk", description: "Windows shortcut (LNK)" };
  }
  const head = new TextDecoder("utf-8", { fatal: false }).decode(bytes.slice(0, 256)).trimStart().toLowerCase();
  if (head.startsWith("<!doctype html") || head.startsWith("<html") || head.startsWith("<svg")) {
    return { kind: "html", description: "HTML document" };
  }
  return { kind: "other", description: "Unknown or generic data" };
}

export function fileFlags(name: string, bytes: Uint8Array): {
  extension: string;
  magic: ReturnType<typeof kindFromMagic>;
  typeMismatch: boolean;
  executable: boolean;
  macro: boolean;
  findings: Finding[];
} {
  const findings: Finding[] = [];
  const parts = name.toLowerCase().split(".");
  const ext = parts.length > 1 ? parts[parts.length - 1]! : "";
  const magic = kindFromMagic(bytes);

  if (parts.length >= 3 && DOC_EXT.has(parts[parts.length - 2]!) && EXECUTABLE_EXT.has(ext)) {
    findings.push({
      severity: "high",
      check: "File name",
      detail: `Double extension '${name}' - pretends to be .${parts[parts.length - 2]} but is .${ext}`,
    });
  }
  if (EXECUTABLE_EXT.has(ext)) {
    findings.push({
      severity: "medium",
      check: "File type",
      detail: `.${ext} files can run code on your computer when opened`,
    });
  }
  if (MACRO_EXT.has(ext)) {
    findings.push({
      severity: "medium",
      check: "File type",
      detail: `.${ext} is a macro-enabled Office format`,
    });
  }
  const dangerousKind = magic.kind === "pe" || magic.kind === "elf" || magic.kind === "lnk" || magic.kind === "script";
  if (DOC_EXT.has(ext) && dangerousKind) {
    findings.push({
      severity: "high",
      check: "File type",
      detail: `Named .${ext} but the content is actually: ${magic.description}`,
    });
  }
  if (name.includes("\u202e")) {
    findings.push({
      severity: "high",
      check: "File name",
      detail: "Contains a right-to-left override character to disguise the real extension",
    });
  }
  return {
    extension: ext,
    magic,
    typeMismatch: findings.some((f) => f.detail.includes("but the content is actually")),
    executable: dangerousKind || EXECUTABLE_EXT.has(ext),
    macro: magic.kind === "office" || MACRO_EXT.has(ext),
    findings,
  };
}

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
