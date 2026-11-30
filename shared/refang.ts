/** Accept defanged links such as hxxps://evil[.]com (same rules as scanner.py). */
export function refang(url: string): string {
  let u = url.trim().replace(/^[<"']+|[>"']+$/g, "");
  u = u.replace(/^hxxp/i, "http");
  u = u.replaceAll("[.]", ".").replaceAll("(.)", ".").replaceAll("[:]", ":").replaceAll("[://]", "://");
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(u)) u = "http://" + u;
  return u;
}

export function isHttpUrl(url: string): boolean {
  try {
    const u = new URL(refang(url));
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}
