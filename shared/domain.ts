/** Multi-part public suffixes we care about. Good enough without a key or a full PSL download. */
const MULTI = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
  "com.au", "net.au", "org.au", "co.nz", "co.za",
  "co.jp", "ne.jp", "or.jp", "co.kr", "com.br", "com.mx",
  "co.in", "com.tr", "com.tw", "co.id", "github.io", "azurewebsites.net",
]);

export function isIpHost(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, "");
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(h)) {
    return h.split(".").every((p) => {
      const n = Number(p);
      return n >= 0 && n <= 255;
    });
  }
  return h.includes(":"); // IPv6
}

export function registeredDomain(host: string): string {
  const h = host.toLowerCase().replace(/\.$/, "");
  if (isIpHost(h)) return h;
  const parts = h.split(".").filter(Boolean);
  if (parts.length <= 1) return h;
  for (let i = Math.min(3, parts.length - 1); i >= 2; i--) {
    const suffix = parts.slice(-i).join(".");
    if (MULTI.has(suffix)) return parts.slice(-(i + 1)).join(".");
  }
  return parts.slice(-2).join(".");
}

export function splitHost(host: string): { host: string; registered: string; subdomain: string; suffix: string } {
  const h = host.toLowerCase().replace(/\.$/, "");
  const registered = registeredDomain(h);
  const subdomain = h === registered || h.endsWith("." + registered) ? h.slice(0, Math.max(0, h.length - registered.length - 1)) : "";
  const suffix = isIpHost(h) ? "" : registered.split(".").slice(1).join(".");
  return { host: h, registered, subdomain, suffix };
}
