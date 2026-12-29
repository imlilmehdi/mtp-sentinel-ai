export interface UrlCheck { ok: boolean; url?: URL; reason?: string; }

export function isPrivateIp(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (h === "::1" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")) return true;
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true; // link-local incl. cloud metadata 169.254.169.254
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  return false;
}

export function validateTargetUrl(input: string): UrlCheck {
  let url: URL;
  try { url = new URL(input.trim()); } catch { return { ok: false, reason: "URL نامعتبر است." }; }
  if (url.protocol !== "https:" && url.protocol !== "http:") return { ok: false, reason: "فقط http/https مجاز است." };
  if (url.username || url.password) return { ok: false, reason: "URL دارای اعتبارنامه مجاز نیست." };
  if (isPrivateIp(url.hostname)) return { ok: false, reason: "آدرس خصوصی/داخلی مسدود است (SSRF protection)." };
  if (!url.hostname.includes(".")) return { ok: false, reason: "دامنه معتبر نیست." };
  return { ok: true, url };
}
