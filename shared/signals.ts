import type { Finding } from "./types";
import { isIpHost, splitHost } from "./domain";

export const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
  "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "t.ly", "s.id", "lnkd.in", "qrco.de",
]);

export const RISKY_TLDS = new Set([
  "zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga", "work",
  "rest", "fit", "loan", "kim", "men", "quest", "cam", "sbs", "cfd", "icu", "support",
]);

export const BRANDS = [
  "microsoft", "office365", "outlook", "onedrive", "sharepoint", "paypal", "apple",
  "icloud", "google", "gmail", "amazon", "netflix", "facebook", "instagram", "whatsapp",
  "dhl", "fedex", "ups", "royalmail", "hmrc", "docusign", "dropbox", "adobe", "coinbase",
  "binance", "metamask", "steam", "discord", "linkedin", "barclays", "hsbc", "lloyds",
  "natwest", "santander", "chase", "wellsfargo",
] as const;

/** Common phishing substitutions used to imitate a brand. */
const HOMOGLYPH: Record<string, string> = {
  "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
  "@": "a", "$": "s", "!": "i",
};

export function normalizeLookalike(s: string): string {
  return [...s.toLowerCase()].map((c) => HOMOGLYPH[c] ?? c).join("");
}

export function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  const m = a.length;
  const n = b.length;
  if (!m) return n;
  if (!n) return m;
  const dp = new Array<number>(n + 1);
  for (let j = 0; j <= n; j++) dp[j] = j;
  for (let i = 1; i <= m; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const tmp = dp[j];
      dp[j] = a[i - 1] === b[j - 1] ? prev : 1 + Math.min(prev, dp[j], dp[j - 1]);
      prev = tmp;
    }
  }
  return dp[n];
}

export function lookalikeBrand(registered: string): string | null {
  const label = registered.split(".")[0] ?? registered;
  const norm = normalizeLookalike(label);
  for (const brand of BRANDS) {
    if (label === brand) return null;
    if (norm === brand) return brand;
    if (brand.length >= 5 && levenshtein(norm, brand) === 1) return brand;
  }
  return null;
}

export function checkUrl(url: string, label = "URL"): Finding[] {
  const findings: Finding[] = [];
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    findings.push({ severity: "high", check: label, detail: "The link could not be parsed as a URL" });
    return findings;
  }
  const host = (parsed.hostname || "").toLowerCase();
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    findings.push({ severity: "high", check: label, detail: `Unusual scheme '${parsed.protocol.replace(":", "")}'` });
  }
  if (parsed.protocol === "http:") {
    findings.push({ severity: "low", check: label, detail: `Not encrypted (plain http): ${host}` });
  }
  if (parsed.username || url.split("://")[1]?.includes("@")) {
    findings.push({
      severity: "high",
      check: label,
      detail: "URL contains '@' - the part before it is ignored and is often used to fake a domain",
    });
  }
  if (isIpHost(host)) {
    findings.push({ severity: "medium", check: label, detail: `Host is a raw IP address (${host}) instead of a domain` });
  }
  if (host.includes("xn--")) {
    findings.push({
      severity: "medium",
      check: label,
      detail: `Internationalised (punycode) domain ${host} - can imitate another brand's letters`,
    });
  }
  const port = parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80;
  if (port && port !== 80 && port !== 443) {
    findings.push({ severity: "low", check: label, detail: `Non-standard port ${port}` });
  }
  if (SHORTENERS.has(host)) {
    findings.push({ severity: "low", check: label, detail: `Link shortener (${host}) hides the real destination` });
  }
  const { registered, subdomain, suffix } = splitHost(host);
  const tld = suffix.split(".").pop() || "";
  if (RISKY_TLDS.has(tld)) {
    findings.push({ severity: "low", check: label, detail: `Top-level domain .${suffix} is heavily used for abuse` });
  }
  if (subdomain.split(".").filter(Boolean).length >= 4) {
    findings.push({ severity: "low", check: label, detail: `Unusually deep subdomain: ${host}` });
  }
  const tokens = `${subdomain}.${registered.split(".")[0]}`.toLowerCase().split(/[.\-_]/).filter(Boolean);
  for (const brand of BRANDS) {
    const regLabel = registered.split(".")[0] ?? "";
    if (regLabel === brand) continue;
    if (new RegExp(`(^|\\.)${brand}\\.(com|co|net|org|gov)(\\.|$)`).test(subdomain)) {
      findings.push({
        severity: "high",
        check: label,
        detail: `Disguised as ${brand}'s site, but the real domain is ${registered}`,
      });
      break;
    }
    if (tokens.some((t) => t === brand || (brand.length >= 5 && t.includes(brand)))) {
      findings.push({
        severity: "medium",
        check: label,
        detail: `Mentions '${brand}' but the real domain is ${registered}`,
      });
      break;
    }
  }
  const like = lookalikeBrand(registered);
  if (like) {
    findings.push({
      severity: "high",
      check: label,
      detail: `Domain '${registered}' looks like ${like} — possible lookalike`,
    });
  }
  return findings;
}

export function redirectFindings(hops: number): Finding[] {
  const findings: Finding[] = [];
  if (hops >= 8) findings.push({ severity: "medium", check: "Redirects", detail: `Long redirect chain (${hops} hops)` });
  else if (hops >= 4) findings.push({ severity: "low", check: "Redirects", detail: "This link bounced through 4 or more addresses" });
  return findings;
}
