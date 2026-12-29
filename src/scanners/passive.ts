import { isPrivateIp, validateTargetUrl } from "../security/ssrf.ts";

/**
 * Deep passive scanner that runs entirely inside the Worker (free tier):
 * no payloads, no brute force, no content exfiltration. Every outbound
 * request — target, redirect hops, DoH, crt.sh, well-known files and the
 * bounded exposed-path list — goes through the SSRF guard, a per-request
 * timeout and an overall deadline, and response bodies are read with a
 * hard byte cap (exposed paths: status/headers only, body never read).
 *
 * Worst-case subrequests: DNS 7 (+2 parent fallbacks) + redirect chain 6
 * + crt.sh 1 + CORS preflight 1 + robots/sitemap/security.txt 4
 * + exposed paths 14 ≈ 35, under the Workers free subrequest limit.
 */

export interface Finding { title: string; severity: "info" | "low" | "medium" | "high"; evidence: string; remediation: string; cwe?: string; }

export interface DnsRecord { type: string; name: string; ttl?: number; data: string; }
export interface DnsInfo {
  /** Domain the mail/NS/CAA records were queried on (www. stripped). */
  domain: string;
  a: string[]; aaaa: string[]; cname: string[];
  mx: Array<{ priority: number; host: string }>;
  txt: string[]; spf: string | null; spfCount: number;
  dmarc: string | null; dmarcPolicy: string | null;
  caa: string[]; ns: string[];
  dnssec: boolean | null;
  errors: string[];
}
export interface TlsInfo {
  source: "crt.sh";
  issuer?: string; commonName?: string;
  notBefore?: string; notAfter?: string;
  daysRemaining?: number; expired?: boolean; sanCount?: number;
  error?: string;
}
export interface RedirectHop { url: string; status: number; location?: string; }
export interface CookieInfo {
  name: string; secure: boolean; httpOnly: boolean;
  sameSite?: string; path?: string; domain?: string;
  expires?: string; maxAge?: number; partitioned: boolean;
}
export interface CorsInfo {
  preflightStatus: number | null;
  allowOrigin?: string; allowCredentials: boolean;
  allowMethods?: string; allowHeaders?: string; vary?: string;
  reflectsOrigin: boolean; wildcard: boolean;
  error?: string;
}
export interface WellKnownInfo {
  robots: { present: boolean; status: number | null; disallowCount: number; sitemapUrls: string[] };
  sitemap: { present: boolean; status: number | null; urlCount: number };
  securityTxt: { present: boolean; status: number | null; contact?: string; expires?: string; expired?: boolean };
}
export interface ExposedPathResult {
  path: string; status: number | null; contentType?: string;
  exposed: boolean;
  assessment: "exposed" | "present" | "protected" | "redirect" | "not-found" | "possible-fallback" | "error";
  error?: string;
}
export interface TechVersion { name: string; version?: string; source: string; }

export interface ScanResult {
  target: string; status: number; https: boolean;
  technologies: string[]; findings: Finding[]; note: string;
  // Deep-scan extensions (always populated by passiveScan; optional so
  // existing producers/consumers of ScanResult stay compatible).
  finalUrl?: string;
  redirectChain?: RedirectHop[];
  /** Response headers of the final hop, Set-Cookie values removed. */
  headers?: Record<string, string>;
  cookies?: CookieInfo[];
  cors?: CorsInfo;
  dns?: DnsInfo | null;
  tls?: TlsInfo | null;
  wellKnown?: WellKnownInfo;
  exposedPaths?: ExposedPathResult[];
  mixedContent?: string[];
  techVersions?: TechVersion[];
  durationMs?: number;
  checks?: { requests: number; errors: string[] };
}

export interface PassiveScanOptions {
  /** Per-request timeout (default 5000ms). */
  timeoutMs?: number;
  /** crt.sh is often slow; its own timeout (default 8000ms). */
  crtShTimeoutMs?: number;
  /** Overall scan deadline (default 30000ms). */
  overallTimeoutMs?: number;
  maxRedirects?: number;
  includeDns?: boolean;
  includeTls?: boolean;
  includeExposedPaths?: boolean;
  /** Override the exposed-path list (same-origin absolute paths only, max 20). */
  exposedPaths?: string[];
  now?: Date;
}

const UA = "Mozilla/5.0 (compatible; MTP-Sentinel-AI/1.0; passive-check)";
const CORS_PROBE_ORIGIN = "https://mtp-sentinel-cors-check.example";
const MAX_REQUESTS = 45;

export const EXPOSED_PATHS: Array<{ path: string; severity: Finding["severity"]; label: string; expectHtml?: boolean }> = [
  { path: "/.env", severity: "high", label: "فایل .env" },
  { path: "/.git/HEAD", severity: "high", label: "مخزن .git" },
  { path: "/.aws/credentials", severity: "high", label: "اعتبارنامه AWS" },
  { path: "/backup.zip", severity: "high", label: "بکاپ backup.zip" },
  { path: "/backup.sql", severity: "high", label: "دامپ دیتابیس backup.sql" },
  { path: "/wp-config.php.bak", severity: "high", label: "بکاپ wp-config" },
  { path: "/actuator/env", severity: "high", label: "Spring Actuator env" },
  { path: "/phpinfo.php", severity: "medium", label: "phpinfo" },
  { path: "/server-status", severity: "medium", label: "Apache server-status" },
  { path: "/.svn/entries", severity: "medium", label: "مخزن .svn" },
  { path: "/.DS_Store", severity: "low", label: ".DS_Store" },
  { path: "/wp-login.php", severity: "info", label: "ورود وردپرس", expectHtml: true },
  { path: "/wp-admin/", severity: "info", label: "پنل وردپرس", expectHtml: true },
  { path: "/admin/", severity: "info", label: "پنل admin", expectHtml: true },
];

// ---------------------------------------------------------------- helpers

interface Ctx { fetchFn: typeof fetch; deadline: number; timeoutMs: number; requests: number; errors: string[]; }

/** SSRF-guarded, timed, counted fetch. Redirects are never auto-followed. */
async function guardedFetch(ctx: Ctx, url: string, init: RequestInit = {}, timeoutMs?: number): Promise<Response> {
  const check = validateTargetUrl(url);
  if (!check.ok || !check.url) throw new Error(check.reason || `URL مسدود شد: ${url}`);
  if (ctx.requests >= MAX_REQUESTS) throw new Error("سقف درخواست‌های اسکن پر شد.");
  const budget = ctx.deadline - Date.now();
  const limit = Math.min(timeoutMs ?? ctx.timeoutMs, budget);
  if (limit <= 0) throw new Error("مهلت کلی اسکن تمام شد.");
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), limit);
  ctx.requests++;
  try {
    return await ctx.fetchFn(check.url.toString(), {
      ...init, redirect: "manual", signal: ctrl.signal,
      headers: { "user-agent": UA, ...(init.headers as Record<string, string> | undefined) },
    });
  } catch (e) {
    if (ctrl.signal.aborted) throw new Error(`timeout بعد از ${limit}ms: ${check.url.hostname}${check.url.pathname}`);
    throw e;
  } finally { clearTimeout(timer); }
}

async function cancelBody(res: Response): Promise<void> {
  try { await res.body?.cancel(); } catch { /* already consumed/closed */ }
}

/** Read at most `cap` bytes of a body as text; the rest is cancelled. */
async function readBounded(res: Response, cap: number): Promise<string> {
  if (!res.body) return (await res.text()).slice(0, cap);
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) { chunks.push(value); total += value.byteLength; }
      if (total >= cap) { try { await reader.cancel(); } catch { /* noop */ } break; }
    }
  } catch { /* truncated body is still usable */ }
  const buf = new Uint8Array(Math.min(total, cap));
  let off = 0;
  for (const c of chunks) { const part = c.subarray(0, buf.byteLength - off); buf.set(part, off); off += part.byteLength; if (off >= buf.byteLength) break; }
  return new TextDecoder("utf-8", { fatal: false }).decode(buf);
}

async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) { const i = next++; out[i] = await fn(items[i]); }
  }));
  return out;
}

function headersOf(res: Response): { record: Record<string, string>; setCookies: string[] } {
  const record: Record<string, string> = {};
  res.headers.forEach((v, k) => { record[k.toLowerCase()] = v; });
  const getter = (res.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie;
  const setCookies = getter ? getter.call(res.headers) : (record["set-cookie"] ? [record["set-cookie"]] : []);
  delete record["set-cookie"]; // cookie values never leave the scanner
  return { record, setCookies };
}

const lowerKeys = (headers: Record<string, string>): Record<string, string> => {
  const h: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) h[k.toLowerCase()] = v;
  return h;
};
const isIpLiteral = (host: string): boolean => /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":");
const errMsg = (e: unknown): string => (e instanceof Error ? e.message : String(e)).slice(0, 200);

// ---------------------------------------------------------------- headers & cookies

const HEADER_CHECKS: Array<[string, string, Finding["severity"], string, string]> = [
  ["strict-transport-security", "HSTS وجود ندارد", "medium", "CWE-319", "Strict-Transport-Security: max-age=31536000; includeSubDomains"],
  ["content-security-policy", "CSP وجود ندارد", "medium", "CWE-693", "Content-Security-Policy متناسب با منابع سایت تعریف شود."],
  ["x-content-type-options", "X-Content-Type-Options وجود ندارد", "low", "CWE-693", "X-Content-Type-Options: nosniff"],
  ["x-frame-options", "محافظت Clickjacking (X-Frame-Options/frame-ancestors) دیده نشد", "low", "CWE-1021", "X-Frame-Options: DENY یا CSP frame-ancestors"],
  ["referrer-policy", "Referrer-Policy وجود ندارد", "info", "CWE-200", "Referrer-Policy: strict-origin-when-cross-origin"],
  ["permissions-policy", "Permissions-Policy وجود ندارد", "info", "CWE-693", "Permissions-Policy برای دوربین/میکروفون/موقعیت محدود شود."],
];

/** Parse Set-Cookie values into flags only — values are discarded. */
export function parseCookies(setCookies: string[]): CookieInfo[] {
  const cookies: CookieInfo[] = [];
  for (const raw of setCookies) {
    // Split a combined header on commas that start a new name=value pair
    // (the comma inside Expires=Wed, 21 Oct ... has no '=' before ';').
    for (const part of raw.split(/,(?=\s*[^;,=]+?=)/)) {
      const segments = part.split(";").map((s) => s.trim()).filter(Boolean);
      if (!segments.length) continue;
      const eq = segments[0].indexOf("=");
      const name = (eq === -1 ? segments[0] : segments[0].slice(0, eq)).trim();
      if (!name) continue;
      const attrs = new Map<string, string>();
      for (const seg of segments.slice(1)) {
        const i = seg.indexOf("=");
        attrs.set((i === -1 ? seg : seg.slice(0, i)).trim().toLowerCase(), i === -1 ? "" : seg.slice(i + 1).trim());
      }
      const maxAge = attrs.has("max-age") ? Number(attrs.get("max-age")) : undefined;
      cookies.push({
        name: name.slice(0, 100),
        secure: attrs.has("secure"), httpOnly: attrs.has("httponly"),
        sameSite: attrs.get("samesite") || undefined,
        path: attrs.get("path") || undefined,
        domain: attrs.get("domain") || undefined,
        expires: attrs.get("expires") || undefined,
        maxAge: Number.isFinite(maxAge) ? maxAge : undefined,
        partitioned: attrs.has("partitioned"),
      });
    }
  }
  return cookies.slice(0, 50);
}

export function analyzeCookies(cookies: CookieInfo[], https = true): Finding[] {
  const findings: Finding[] = [];
  const sessionLike = /sess|auth|token|jwt|sid|login|remember/i;
  for (const c of cookies) {
    const sensitive = sessionLike.test(c.name);
    if (!c.httpOnly) findings.push({ title: "کوکی بدون HttpOnly", severity: sensitive ? "medium" : "low", cwe: "CWE-1004", evidence: `کوکی ${c.name} بدون HttpOnly است.`, remediation: "HttpOnly; Secure; SameSite=Lax" });
    if (https && !c.secure) findings.push({ title: "کوکی بدون Secure", severity: sensitive ? "medium" : "low", cwe: "CWE-614", evidence: `کوکی ${c.name} بدون Secure است.`, remediation: "Secure flag اضافه شود." });
    if (!c.sameSite && sensitive) findings.push({ title: "کوکی حساس بدون SameSite", severity: "low", cwe: "CWE-352", evidence: `کوکی ${c.name} SameSite ندارد.`, remediation: "SameSite=Lax یا Strict تنظیم شود." });
    if (/^none$/i.test(c.sameSite || "") && !c.secure) findings.push({ title: "SameSite=None بدون Secure", severity: "medium", cwe: "CWE-614", evidence: `کوکی ${c.name}: SameSite=None ولی Secure نیست (مرورگر ردش می‌کند).`, remediation: "همراه SameSite=None حتماً Secure بگذارید." });
    if (c.name.startsWith("__Host-") && (!c.secure || c.path !== "/" || c.domain)) findings.push({ title: "نقض قوانین __Host- کوکی", severity: "medium", cwe: "CWE-565", evidence: `کوکی ${c.name} باید Secure و Path=/ و بدون Domain باشد.`, remediation: "Secure; Path=/ و حذف Domain" });
    if (c.name.startsWith("__Secure-") && !c.secure) findings.push({ title: "نقض قوانین __Secure- کوکی", severity: "medium", cwe: "CWE-565", evidence: `کوکی ${c.name} بدون Secure است.`, remediation: "Secure flag اضافه شود." });
    if (c.maxAge !== undefined && c.maxAge > 400 * 24 * 3600) findings.push({ title: "عمر بسیار طولانی کوکی", severity: "info", cwe: "CWE-613", evidence: `کوکی ${c.name} Max-Age بیش از ۴۰۰ روز دارد.`, remediation: "عمر کوکی را به حد نیاز محدود کنید." });
  }
  return findings;
}

export function analyzeHeaders(
  headers: Record<string, string>,
  opts: { https?: boolean; setCookies?: string[] } = {},
): Finding[] {
  const h = lowerKeys(headers);
  const findings: Finding[] = [];
  for (const [name, title, severity, cwe, remediation] of HEADER_CHECKS) {
    if (name === "x-frame-options" && (h["content-security-policy"] || "").includes("frame-ancestors")) continue;
    if (name === "strict-transport-security" && opts.https === false) continue; // HSTS is ignored over http
    if (!h[name]) findings.push({ title, severity, cwe, evidence: `Header ${name} در پاسخ نیست.`, remediation });
  }
  const hsts = h["strict-transport-security"];
  if (hsts) {
    const maxAge = Number(/max-age\s*=\s*(\d+)/i.exec(hsts)?.[1] ?? NaN);
    if (!Number.isFinite(maxAge) || maxAge < 31536000) findings.push({ title: "HSTS max-age کوتاه است", severity: "low", cwe: "CWE-319", evidence: `Strict-Transport-Security: ${hsts.slice(0, 120)}`, remediation: "max-age حداقل 31536000 باشد." });
    else if (!/includesubdomains/i.test(hsts)) findings.push({ title: "HSTS بدون includeSubDomains", severity: "info", cwe: "CWE-319", evidence: `Strict-Transport-Security: ${hsts.slice(0, 120)}`, remediation: "includeSubDomains اضافه شود (اگر همه زیردامنه‌ها HTTPS هستند)." });
  }
  const csp = h["content-security-policy"];
  if (csp) {
    if (/'unsafe-inline'/i.test(csp)) findings.push({ title: "CSP دارای unsafe-inline", severity: "low", cwe: "CWE-693", evidence: "Content-Security-Policy شامل 'unsafe-inline' است.", remediation: "به‌جای unsafe-inline از nonce/hash استفاده شود." });
    if (/'unsafe-eval'/i.test(csp)) findings.push({ title: "CSP دارای unsafe-eval", severity: "low", cwe: "CWE-693", evidence: "Content-Security-Policy شامل 'unsafe-eval' است.", remediation: "unsafe-eval حذف شود." });
    if (/(?:^|;)\s*(?:default-src|script-src)\s+[^;]*\*(?:\s|;|$)/i.test(csp)) findings.push({ title: "CSP با منبع wildcard", severity: "medium", cwe: "CWE-693", evidence: "default-src/script-src در CSP مقدار * دارد.", remediation: "منابع مجاز را دقیق و محدود تعریف کنید." });
  }
  if (h["x-content-type-options"] && !/nosniff/i.test(h["x-content-type-options"])) findings.push({ title: "X-Content-Type-Options نامعتبر", severity: "low", cwe: "CWE-693", evidence: `X-Content-Type-Options: ${h["x-content-type-options"]}`, remediation: "X-Content-Type-Options: nosniff" });
  if (/unsafe-url/i.test(h["referrer-policy"] || "")) findings.push({ title: "Referrer-Policy ناامن (unsafe-url)", severity: "low", cwe: "CWE-200", evidence: "Referrer-Policy: unsafe-url", remediation: "strict-origin-when-cross-origin" });
  if (!h["cross-origin-opener-policy"]) findings.push({ title: "Cross-Origin-Opener-Policy وجود ندارد", severity: "info", cwe: "CWE-693", evidence: "Header cross-origin-opener-policy در پاسخ نیست.", remediation: "Cross-Origin-Opener-Policy: same-origin" });
  if (h["server"]) findings.push({ title: "افشای Server header", severity: /\d+\.\d+/.test(h["server"]) ? "low" : "info", cwe: "CWE-200", evidence: `Server: ${h["server"].slice(0, 120)}`, remediation: "نسخه/نام سرور را حذف یا عمومی کنید." });
  if (h["x-powered-by"]) findings.push({ title: "افشای X-Powered-By", severity: "low", cwe: "CWE-200", evidence: `X-Powered-By: ${h["x-powered-by"].slice(0, 120)}`, remediation: "این هدر را حذف کنید." });
  if (h["x-aspnet-version"] || h["x-aspnetmvc-version"]) findings.push({ title: "افشای نسخه ASP.NET", severity: "low", cwe: "CWE-200", evidence: `X-AspNet-Version: ${h["x-aspnet-version"] || h["x-aspnetmvc-version"]}`, remediation: "هدرهای نسخه ASP.NET حذف شوند." });

  const setCookies = opts.setCookies ?? (h["set-cookie"] ? [h["set-cookie"]] : []);
  findings.push(...analyzeCookies(parseCookies(setCookies), opts.https !== false));
  return findings;
}

// ---------------------------------------------------------------- tech fingerprint

export function detectTechVersions(headers: Record<string, string>, html: string): TechVersion[] {
  const h = lowerKeys(headers);
  const found = new Map<string, TechVersion>();
  const add = (name: string, source: string, version?: string) => {
    const prev = found.get(name);
    if (!prev || (!prev.version && version)) found.set(name, { name, version, source });
  };
  const from = (value: string, patterns: Array<[RegExp, string]>, source: string) => {
    for (const [re, name] of patterns) { const m = re.exec(value); if (m) add(name, source, m[1] || undefined); }
  };
  from(h["server"] || "", [
    [/nginx\/([\d.]+)/i, "Nginx"], [/^nginx/i, "Nginx"],
    [/apache\/([\d.]+)/i, "Apache"], [/^apache/i, "Apache"],
    [/microsoft-iis\/([\d.]+)/i, "Microsoft IIS"], [/openresty\/([\d.]+)/i, "OpenResty"],
    [/litespeed/i, "LiteSpeed"], [/caddy/i, "Caddy"], [/cloudflare/i, "Cloudflare"],
    [/tomcat\/([\d.]+)/i, "Apache Tomcat"], [/jetty\/([\d.]+)/i, "Jetty"],
    [/gunicorn\/([\d.]+)/i, "Gunicorn"], [/uvicorn/i, "Uvicorn"], [/kestrel/i, "Kestrel"],
  ], "Server header");
  from(h["x-powered-by"] || "", [
    [/php\/([\d.]+)/i, "PHP"], [/asp\.net/i, "ASP.NET"], [/express/i, "Express"], [/next\.js/i, "Next.js"],
  ], "X-Powered-By header");
  if (h["x-aspnet-version"]) add("ASP.NET", "X-AspNet-Version header", h["x-aspnet-version"]);
  if (h["cf-ray"]) add("Cloudflare", "CF-Ray header");
  if (h["x-vercel-id"]) add("Vercel", "X-Vercel-Id header");
  if (h["x-netlify"] || h["x-nf-request-id"]) add("Netlify", "Netlify header");
  if (h["x-amz-cf-id"]) add("Amazon CloudFront", "X-Amz-Cf-Id header");
  if (h["x-shopify-stage"] || h["x-shopid"]) add("Shopify", "Shopify header");
  if (/laravel_session/i.test(h["set-cookie"] || "")) add("Laravel", "cookie");
  const generator = /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i.exec(html)?.[1]
    || /<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']/i.exec(html)?.[1] || "";
  from(generator, [
    [/wordpress\s*([\d.]+)?/i, "WordPress"], [/drupal\s*([\d.]+)?/i, "Drupal"],
    [/joomla!?\s*([\d.]+)?/i, "Joomla"], [/hugo\s*([\d.]+)?/i, "Hugo"], [/ghost\s*([\d.]+)?/i, "Ghost"],
  ], "generator meta");
  if (/wp-content|wordpress/i.test(html)) add("WordPress", "html");
  if (/\/sites\/default\/files/i.test(html)) add("Drupal", "html");
  if (/__next|next\.js/i.test(html)) add("Next.js", "html");
  if (/__nuxt|nuxt/i.test(html)) add("Nuxt", "html");
  if (/data-reactroot|react(?:\.production|\.development)?(?:\.min)?\.js|react@([\d.]+)/i.test(html)) {
    add("React", "html", /react@([\d.]+)/i.exec(html)?.[1]);
  }
  if (/vue(?:\.runtime)?(?:\.global)?(?:\.min)?\.js|vue@([\d.]+)/i.test(html)) add("Vue", "html", /vue@([\d.]+)/i.exec(html)?.[1]);
  const ng = /ng-version=["']([\d.]+)["']/i.exec(html);
  if (ng) add("Angular", "html", ng[1]);
  const jq = /jquery[-@]([\d.]+)(?:\.min)?\.js/i.exec(html);
  if (jq) add("jQuery", "script src", jq[1]);
  const bs = /bootstrap[-@]([\d.]+)/i.exec(html);
  if (bs) add("Bootstrap", "html", bs[1]);
  if (/laravel/i.test(html)) add("Laravel", "html");
  return [...found.values()].slice(0, 30);
}

export function detectTech(headers: Record<string, string>, html: string): string[] {
  return detectTechVersions(headers, html).map((t) => (t.version ? `${t.name}/${t.version}` : t.name));
}

// ---------------------------------------------------------------- mixed content

export function findMixedContent(html: string): Array<{ tag: string; url: string }> {
  const out: Array<{ tag: string; url: string }> = [];
  const seen = new Set<string>();
  const re = /<(script|iframe|form|link|img|audio|video|source|embed|object)\b[^>]*?\b(?:src|href|action|data)\s*=\s*["'](http:\/\/[^"'\s]+)["']/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) && out.length < 20) {
    const url = m[2].slice(0, 300);
    if (!seen.has(url)) { seen.add(url); out.push({ tag: m[1].toLowerCase(), url }); }
  }
  return out;
}

// ---------------------------------------------------------------- DNS over HTTPS

const DNS_TYPE_NUM: Record<string, number> = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };

async function dohQuery(ctx: Ctx, name: string, type: string): Promise<{ records: DnsRecord[]; dnssec: boolean | null }> {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`;
  const res = await guardedFetch(ctx, url, { headers: { accept: "application/dns-json" } });
  const text = await readBounded(res, 65_536);
  if (!res.ok) throw new Error(`DoH ${type} ${name}: HTTP ${res.status}`);
  const json = JSON.parse(text) as { AD?: boolean; Answer?: Array<{ name: string; type: number; TTL?: number; data: string }> };
  const wanted = new Set([DNS_TYPE_NUM[type], DNS_TYPE_NUM.CNAME]);
  const records = (json.Answer || [])
    .filter((a) => wanted.has(a.type))
    .slice(0, 30)
    .map((a) => ({
      type: a.type === DNS_TYPE_NUM.CNAME && type !== "CNAME" ? "CNAME" : type,
      name: a.name.replace(/\.$/, ""), ttl: a.TTL,
      data: String(a.data).replace(/"\s+"/g, "").replace(/^"|"$/g, "").slice(0, 512),
    }));
  return { records, dnssec: typeof json.AD === "boolean" ? json.AD : null };
}

async function fetchDns(ctx: Ctx, hostname: string): Promise<DnsInfo> {
  const domain = hostname.replace(/^www\./i, "");
  const errors: string[] = [];
  const ask = async (name: string, type: string) => {
    try { return await dohQuery(ctx, name, type); }
    catch (e) { errors.push(`${type} ${name}: ${errMsg(e)}`); return { records: [] as DnsRecord[], dnssec: null }; }
  };
  const [a, aaaa, mx, txt, ns, caa, dmarc] = await Promise.all([
    ask(hostname, "A"), ask(hostname, "AAAA"), ask(domain, "MX"), ask(domain, "TXT"),
    ask(domain, "NS"), ask(domain, "CAA"), ask(`_dmarc.${domain}`, "TXT"),
  ]);
  const data = (r: { records: DnsRecord[] }, type: string) => r.records.filter((x) => x.type === type).map((x) => x.data);
  let dmarcTxt = data(dmarc, "TXT").find((t) => /^v=DMARC1/i.test(t)) || null;
  let caaData = data(caa, "CAA");
  // DMARC/CAA are inherited from the parent domain; one bounded fallback.
  const parent = domain.split(".").slice(1).join(".");
  if ((!dmarcTxt || !caaData.length) && parent.includes(".")) {
    const [d2, c2] = await Promise.all([
      dmarcTxt ? Promise.resolve(null) : ask(`_dmarc.${parent}`, "TXT"),
      caaData.length ? Promise.resolve(null) : ask(parent, "CAA"),
    ]);
    if (d2) dmarcTxt = data(d2, "TXT").find((t) => /^v=DMARC1/i.test(t)) || null;
    if (c2) caaData = data(c2, "CAA");
  }
  const txtData = data(txt, "TXT");
  const spfRecords = txtData.filter((t) => /^v=spf1(\s|$)/i.test(t));
  return {
    domain,
    a: data(a, "A"), aaaa: data(aaaa, "AAAA"),
    cname: [...data(a, "CNAME"), ...data(aaaa, "CNAME")].map((c) => c.replace(/\.$/, "")),
    mx: data(mx, "MX").map((d) => {
      const m = /^(\d+)\s+(\S+)$/.exec(d.trim());
      return m ? { priority: Number(m[1]), host: m[2].replace(/\.$/, "") } : { priority: 0, host: d.replace(/\.$/, "") };
    }),
    txt: txtData, spf: spfRecords[0] || null, spfCount: spfRecords.length,
    dmarc: dmarcTxt, dmarcPolicy: /(?:^|;)\s*p\s*=\s*(\w+)/i.exec(dmarcTxt || "")?.[1]?.toLowerCase() || null,
    caa: caaData, ns: data(ns, "NS").map((n) => n.replace(/\.$/, "")),
    dnssec: a.dnssec, errors,
  };
}

export function analyzeDns(dns: DnsInfo): Finding[] {
  const findings: Finding[] = [];
  const hasMail = dns.mx.length > 0;
  if (!dns.spf) {
    findings.push({ title: "رکورد SPF وجود ندارد", severity: hasMail ? "medium" : "low", cwe: "CWE-290", evidence: `برای ${dns.domain} رکورد v=spf1 پیدا نشد${hasMail ? " ولی MX دارد" : ""}.`, remediation: "رکورد TXT با v=spf1 ... -all منتشر شود (حتی بدون ایمیل: v=spf1 -all)." });
  } else {
    if (dns.spfCount > 1) findings.push({ title: "چند رکورد SPF هم‌زمان", severity: "medium", cwe: "CWE-290", evidence: `${dns.spfCount} رکورد v=spf1 برای ${dns.domain} هست؛ نتیجه permerror است.`, remediation: "SPFها در یک رکورد ادغام شوند." });
    if (/(^|\s)\+all(\s|$)/.test(dns.spf)) findings.push({ title: "SPF با +all (اجازه به همه)", severity: "high", cwe: "CWE-290", evidence: dns.spf.slice(0, 200), remediation: "+all به -all تغییر کند." });
    else if (/(^|\s)\?all(\s|$)/.test(dns.spf)) findings.push({ title: "SPF با ?all (خنثی)", severity: "low", cwe: "CWE-290", evidence: dns.spf.slice(0, 200), remediation: "?all به ~all یا -all تغییر کند." });
    const lookups = (dns.spf.match(/(^|\s)(include:|a[:\s]|mx[:\s]|ptr|exists:|redirect=)/g) || []).length;
    if (lookups > 10) findings.push({ title: "SPF بیش از ۱۰ lookup دارد", severity: "medium", cwe: "CWE-290", evidence: `حدود ${lookups} مکانیزم نیازمند lookup در SPF هست؛ سقف RFC برابر ۱۰ است.`, remediation: "مکانیزم‌های SPF کم/ادغام شوند." });
  }
  if (!dns.dmarc) {
    findings.push({ title: "رکورد DMARC وجود ندارد", severity: hasMail ? "medium" : "low", cwe: "CWE-290", evidence: `برای _dmarc.${dns.domain} رکورد v=DMARC1 پیدا نشد.`, remediation: "v=DMARC1; p=quarantine یا reject منتشر شود." });
  } else if (dns.dmarcPolicy === "none") {
    findings.push({ title: "DMARC فقط در حالت مانیتورینگ (p=none)", severity: "low", cwe: "CWE-290", evidence: dns.dmarc.slice(0, 200), remediation: "بعد از بررسی گزارش‌ها p=quarantine/reject شود." });
  }
  if (!dns.caa.length) findings.push({ title: "رکورد CAA وجود ندارد", severity: "info", cwe: "CWE-295", evidence: `برای ${dns.domain} رکورد CAA پیدا نشد؛ هر CA می‌تواند گواهی صادر کند.`, remediation: "رکورد CAA با issue محدود به CA مورد استفاده منتشر شود." });
  if (dns.ns.length === 1) findings.push({ title: "فقط یک NS برای دامنه", severity: "low", cwe: "CWE-693", evidence: `NS: ${dns.ns[0]}`, remediation: "حداقل دو نیم‌سرور مستقل تنظیم شود." });
  return findings;
}

// ---------------------------------------------------------------- TLS via crt.sh (CT logs)

async function fetchTls(ctx: Ctx, hostname: string, now: Date, timeoutMs: number): Promise<TlsInfo> {
  try {
    const url = `https://crt.sh/?q=${encodeURIComponent(hostname)}&output=json&exclude=expired`;
    const res = await guardedFetch(ctx, url, { headers: { accept: "application/json" } }, timeoutMs);
    const text = await readBounded(res, 262_144);
    if (!res.ok) return { source: "crt.sh", error: `crt.sh HTTP ${res.status}` };
    const entries = JSON.parse(text) as Array<{ issuer_name?: string; common_name?: string; name_value?: string; not_before?: string; not_after?: string }>;
    if (!Array.isArray(entries)) return { source: "crt.sh", error: "پاسخ crt.sh قابل خواندن نبود." };
    const covers = (nameValue: string) => nameValue.split("\n").some((n) => {
      const name = n.trim().toLowerCase();
      return name === hostname || (name.startsWith("*.") && hostname.endsWith(name.slice(1)) && hostname.split(".").length === name.split(".").length);
    });
    const matching = entries.filter((e) => e.not_after && covers(e.name_value || e.common_name || ""));
    if (!matching.length) return { source: "crt.sh", error: "گواهی فعالی برای این هاست در CT logs پیدا نشد." };
    const latest = matching.sort((x, y) => Date.parse(y.not_after!) - Date.parse(x.not_after!))[0];
    const daysRemaining = Math.floor((Date.parse(latest.not_after!) - now.getTime()) / 86_400_000);
    return {
      source: "crt.sh",
      issuer: latest.issuer_name?.slice(0, 200), commonName: latest.common_name,
      notBefore: latest.not_before, notAfter: latest.not_after,
      daysRemaining, expired: daysRemaining < 0,
      sanCount: (latest.name_value || "").split("\n").filter(Boolean).length,
    };
  } catch (e) {
    return { source: "crt.sh", error: errMsg(e) };
  }
}

function analyzeTls(tls: TlsInfo): Finding[] {
  if (tls.error || tls.daysRemaining === undefined) return [];
  const evidence = `آخرین گواهی ثبت‌شده در CT (crt.sh) تا ${tls.notAfter} معتبر است (${tls.daysRemaining} روز مانده)؛ صادرکننده: ${tls.issuer || "نامشخص"}. این تاریخ از لاگ CT است، نه handshake زنده.`;
  if (tls.expired) return [{ title: "گواهی TLS منقضی شده است", severity: "high", cwe: "CWE-295", evidence, remediation: "گواهی فوراً تمدید شود." }];
  if (tls.daysRemaining <= 14) return [{ title: "گواهی TLS به‌زودی منقضی می‌شود", severity: "medium", cwe: "CWE-295", evidence, remediation: "تمدید گواهی و خودکارسازی آن (ACME) بررسی شود." }];
  if (tls.daysRemaining <= 30) return [{ title: "گواهی TLS کمتر از ۳۰ روز اعتبار دارد", severity: "low", cwe: "CWE-295", evidence, remediation: "تمدید خودکار گواهی بررسی شود." }];
  return [];
}

// ---------------------------------------------------------------- CORS

async function checkCors(ctx: Ctx, finalUrl: string, mainHeaders: Record<string, string>): Promise<CorsInfo> {
  const fromHeaders = (h: Record<string, string>, status: number | null): CorsInfo => ({
    preflightStatus: status,
    allowOrigin: h["access-control-allow-origin"],
    allowCredentials: /^true$/i.test(h["access-control-allow-credentials"] || ""),
    allowMethods: h["access-control-allow-methods"],
    allowHeaders: h["access-control-allow-headers"],
    vary: h["vary"],
    reflectsOrigin: h["access-control-allow-origin"] === CORS_PROBE_ORIGIN,
    wildcard: h["access-control-allow-origin"] === "*",
  });
  try {
    const res = await guardedFetch(ctx, finalUrl, {
      method: "OPTIONS",
      headers: { origin: CORS_PROBE_ORIGIN, "access-control-request-method": "GET", "access-control-request-headers": "x-mtp-sentinel-check" },
    });
    const { record } = headersOf(res);
    await cancelBody(res);
    const cors = fromHeaders(record, res.status);
    if (!cors.allowOrigin && mainHeaders["access-control-allow-origin"]) {
      return { ...fromHeaders(mainHeaders, res.status), preflightStatus: res.status };
    }
    return cors;
  } catch (e) {
    return { ...fromHeaders(mainHeaders, null), error: errMsg(e) };
  }
}

export function analyzeCors(cors: CorsInfo): Finding[] {
  const findings: Finding[] = [];
  if (cors.reflectsOrigin && cors.allowCredentials) {
    findings.push({ title: "CORS: بازتاب Origin دلخواه همراه با credentials", severity: "high", cwe: "CWE-942", evidence: `Preflight برای Origin آزمایشی، Access-Control-Allow-Origin همان Origin و Allow-Credentials: true برگرداند.`, remediation: "فقط Originهای مجاز و مشخص را با credentials اجازه دهید." });
  } else if (cors.reflectsOrigin) {
    findings.push({ title: "CORS: بازتاب Origin دلخواه", severity: "medium", cwe: "CWE-942", evidence: "Preflight هر Originای را در Access-Control-Allow-Origin بازتاب می‌دهد.", remediation: "لیست سفید Origin تعریف شود." });
  } else if (cors.wildcard && cors.allowCredentials) {
    findings.push({ title: "CORS: wildcard همراه با credentials", severity: "medium", cwe: "CWE-942", evidence: "Access-Control-Allow-Origin: * همراه Allow-Credentials: true است (مرورگر رد می‌کند، ولی پیکربندی غلط است).", remediation: "Origin مشخص به‌جای * استفاده شود." });
  } else if (cors.wildcard) {
    findings.push({ title: "CORS: Access-Control-Allow-Origin برابر *", severity: "info", cwe: "CWE-942", evidence: "هر سایتی می‌تواند پاسخ را بخواند؛ برای API عمومی ممکن است عمدی باشد.", remediation: "اگر داده حساس است، Originها محدود شوند." });
  }
  if (cors.reflectsOrigin && !/origin/i.test(cors.vary || "")) {
    findings.push({ title: "CORS بدون Vary: Origin", severity: "low", cwe: "CWE-942", evidence: "پاسخ CORS وابسته به Origin است ولی Vary: Origin ندارد؛ کش ممکن است پاسخ را قاطی کند.", remediation: "Vary: Origin اضافه شود." });
  }
  return findings;
}

// ---------------------------------------------------------------- well-known files

/** GET with up to 2 SSRF-guarded redirect hops; returns final status + bounded text. */
async function fetchTextFollowing(ctx: Ctx, url: string, cap: number): Promise<{ status: number; text: string; contentType: string }> {
  let current = url;
  for (let hop = 0; hop <= 2; hop++) {
    const res = await guardedFetch(ctx, current);
    const location = res.headers.get("location");
    if ([301, 302, 303, 307, 308].includes(res.status) && location && hop < 2) {
      await cancelBody(res);
      const next = new URL(location, current);
      const check = validateTargetUrl(next.toString());
      if (!check.ok || !check.url) throw new Error(check.reason || "ریدایرکت مسدود شد.");
      current = check.url.toString();
      continue;
    }
    return { status: res.status, text: await readBounded(res, cap), contentType: res.headers.get("content-type") || "" };
  }
  throw new Error("ریدایرکت زیاد");
}

async function checkWellKnown(ctx: Ctx, origin: string, now: Date): Promise<{ info: WellKnownInfo; findings: Finding[] }> {
  const findings: Finding[] = [];
  const safe = async (url: string, cap: number) => {
    try { return await fetchTextFollowing(ctx, url, cap); }
    catch (e) { ctx.errors.push(`${url}: ${errMsg(e)}`); return null; }
  };
  const [robotsRes, sitemapRes, securityRes] = await Promise.all([
    safe(`${origin}/robots.txt`, 65_536),
    safe(`${origin}/sitemap.xml`, 131_072),
    safe(`${origin}/.well-known/security.txt`, 16_384),
  ]);
  let security = securityRes;
  const looksLikeSecurityTxt = (r: typeof securityRes) => !!r && r.status === 200 && /^contact\s*:/im.test(r.text);
  if (!looksLikeSecurityTxt(security)) {
    const fallback = await safe(`${origin}/security.txt`, 16_384);
    if (looksLikeSecurityTxt(fallback)) security = fallback;
  }

  const robotsText = robotsRes?.status === 200 && !/text\/html/i.test(robotsRes.contentType) ? robotsRes.text : "";
  const robotsPresent = /^\s*(user-agent|disallow|allow|sitemap|crawl-delay)\s*:/im.test(robotsText);
  const sitemapText = sitemapRes?.status === 200 ? sitemapRes.text : "";
  const sitemapPresent = /<(urlset|sitemapindex)[\s>]/i.test(sitemapText);

  const secText = looksLikeSecurityTxt(security) ? security!.text : "";
  const contact = /^contact\s*:\s*(\S+)/im.exec(secText)?.[1]?.slice(0, 200);
  const expires = /^expires\s*:\s*(\S+)/im.exec(secText)?.[1];
  const expired = expires ? Date.parse(expires) < now.getTime() : undefined;

  if (!secText) {
    findings.push({ title: "security.txt وجود ندارد", severity: "info", cwe: "CWE-200", evidence: "/.well-known/security.txt پیدا نشد.", remediation: "فایل security.txt با Contact و Expires منتشر شود تا گزارش آسیب‌پذیری مسیر مشخص داشته باشد." });
  } else {
    if (expired) findings.push({ title: "security.txt منقضی شده است", severity: "low", cwe: "CWE-200", evidence: `Expires: ${expires}`, remediation: "تاریخ Expires و اطلاعات تماس به‌روز شود." });
    if (!expires) findings.push({ title: "security.txt بدون Expires", severity: "info", cwe: "CWE-200", evidence: "فیلد Expires در security.txt نیست.", remediation: "Expires طبق RFC 9116 اضافه شود." });
  }

  return {
    findings,
    info: {
      robots: {
        present: robotsPresent, status: robotsRes?.status ?? null,
        disallowCount: robotsPresent ? (robotsText.match(/^\s*disallow\s*:/gim) || []).length : 0,
        sitemapUrls: robotsPresent ? [...robotsText.matchAll(/^\s*sitemap\s*:\s*(\S+)/gim)].map((m) => m[1].slice(0, 300)).slice(0, 5) : [],
      },
      sitemap: {
        present: sitemapPresent, status: sitemapRes?.status ?? null,
        urlCount: sitemapPresent ? Math.min((sitemapText.match(/<loc>/gi) || []).length, 50_000) : 0,
      },
      securityTxt: { present: !!secText, status: security?.status ?? null, contact, expires, expired },
    },
  };
}

// ---------------------------------------------------------------- exposed paths (status only)

async function checkExposedPaths(
  ctx: Ctx, origin: string, override?: string[],
): Promise<{ results: ExposedPathResult[]; findings: Finding[] }> {
  const specs = override
    ? override.slice(0, 20).map((path) => ({ path, severity: "medium" as Finding["severity"], label: path, expectHtml: false }))
    : EXPOSED_PATHS;
  const findings: Finding[] = [];
  const fallbackPaths: string[] = [];

  const results = await mapLimit(specs, 4, async (spec): Promise<ExposedPathResult> => {
    let url: string;
    try {
      const u = new URL(spec.path, origin);
      if (u.origin !== origin) throw new Error("مسیر خارج از دامنه هدف است.");
      url = u.toString();
    } catch (e) { return { path: spec.path, status: null, exposed: false, assessment: "error", error: errMsg(e) }; }
    try {
      let res = await guardedFetch(ctx, url, { method: "HEAD" });
      if (res.status === 405 || res.status === 501) { // HEAD unsupported: GET, body cancelled unread
        await cancelBody(res);
        res = await guardedFetch(ctx, url, { method: "GET" });
      }
      const status = res.status;
      const contentType = res.headers.get("content-type") || undefined;
      await cancelBody(res); // status/headers only — content is never read
      if (status >= 200 && status < 300) {
        if (!spec.expectHtml && /text\/html/i.test(contentType || "")) {
          // SPA/custom-404 fallback returns the HTML shell for everything.
          fallbackPaths.push(spec.path);
          return { path: spec.path, status, contentType, exposed: false, assessment: "possible-fallback" };
        }
        return { path: spec.path, status, contentType, exposed: true, assessment: spec.expectHtml ? "present" : "exposed" };
      }
      if (status === 401 || status === 403) return { path: spec.path, status, contentType, exposed: false, assessment: "protected" };
      if ([301, 302, 303, 307, 308].includes(status)) return { path: spec.path, status, contentType, exposed: false, assessment: "redirect" };
      return { path: spec.path, status, contentType, exposed: false, assessment: "not-found" };
    } catch (e) {
      return { path: spec.path, status: null, exposed: false, assessment: "error", error: errMsg(e) };
    }
  });

  for (const [i, r] of results.entries()) {
    if (!r.exposed) continue;
    const spec = specs[i];
    findings.push({
      title: spec.expectHtml ? `${spec.label} به‌صورت عمومی در دسترس است` : `مسیر حساس در دسترس است: ${spec.path}`,
      severity: spec.severity, cwe: spec.expectHtml ? "CWE-200" : "CWE-538",
      evidence: `${spec.path} پاسخ ${r.status} داد${r.contentType ? ` (${r.contentType})` : ""}. محتوای آن خوانده نشد؛ فقط وضعیت بررسی شد.`,
      remediation: spec.expectHtml
        ? "ورود پنل با MFA و محدودیت نرخ/ IP محافظت شود."
        : "این فایل/مسیر از وب حذف یا دسترسی به آن مسدود شود و اگر رازی در آن بوده، رازها بچرخند.",
    });
  }
  if (fallbackPaths.length) {
    findings.push({ title: "پاسخ HTML برای مسیرهای حساس (احتمال SPA fallback)", severity: "info", cwe: "CWE-200", evidence: `مسیرهای ${fallbackPaths.join(", ")} پاسخ 200 با text/html دادند؛ احتمالاً fallback اپلیکیشن است نه افشای فایل، ولی دستی بررسی شود.`, remediation: "برای مسیرهای حساس پاسخ 404 واقعی برگردانده شود." });
  }
  return { results, findings };
}

// ---------------------------------------------------------------- main scan

const SEVERITY_RANK: Record<Finding["severity"], number> = { high: 0, medium: 1, low: 2, info: 3 };

/**
 * Deep passive scan: DNS (DoH), redirect chain, headers/cookies, CORS
 * preflight, crt.sh certificate expiry, robots/sitemap/security.txt,
 * bounded exposed-path status checks, mixed content, tech versions.
 * Still passive: no payloads and no reading of sensitive file contents.
 */
export async function passiveScan(input: string, fetchFn: typeof fetch = (...args: Parameters<typeof fetch>) => fetch(...args), options: PassiveScanOptions = {}): Promise<ScanResult> {
  const started = Date.now();
  const now = options.now ?? new Date();
  const check = validateTargetUrl(input);
  if (!check.ok || !check.url) throw new Error(check.reason || "URL نامعتبر");
  const target = check.url;
  const ctx: Ctx = {
    fetchFn, requests: 0, errors: [],
    timeoutMs: options.timeoutMs ?? 3_000,
    deadline: started + (options.overallTimeoutMs ?? 18_000),
  };
  const findings: Finding[] = [];
  const hostname = target.hostname.toLowerCase();

  // 1) DNS first: a public name resolving to a private address is a
  //    DNS-rebinding/SSRF signal — refuse before touching the target.
  let dns: DnsInfo | null = null;
  if (options.includeDns !== false && !isIpLiteral(hostname)) {
    dns = await fetchDns(ctx, hostname);
    const resolved = [...dns.a, ...dns.aaaa];
    const privateHit = resolved.find((ip) => isPrivateIp(ip.replace(/^::ffff:/i, "")));
    if (privateHit) throw new Error(`دامنه ${hostname} به آدرس خصوصی ${privateHit} resolve می‌شود؛ اسکن متوقف شد (SSRF protection).`);
    findings.push(...analyzeDns(dns));
    ctx.errors.push(...dns.errors.map((e) => `DNS ${e}`));
  }

  // 2) Redirect chain, manually, validating every hop.
  const maxRedirects = Math.min(options.maxRedirects ?? 5, 10);
  const chain: RedirectHop[] = [];
  const visited = new Set<string>([target.toString()]);
  let current = target;
  let finalRes: Response | null = null;
  let mainError: string | null = null;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    let res: Response;
    try {
      res = await guardedFetch(ctx, current.toString(), { headers: { accept: "text/html,*/*" } }, 5_000);
    } catch (e1) {
      try { res = await guardedFetch(ctx, current.toString(), { headers: { accept: "text/html,*/*" } }, 4_000); }
      catch (e2) { mainError = errMsg(e2); ctx.errors.push(`main fetch: ${mainError}`); break; }
    }
    const location = res.headers.get("location");
    if (![301, 302, 303, 307, 308].includes(res.status) || !location) {
      chain.push({ url: current.toString(), status: res.status });
      finalRes = res;
      break;
    }
    let next: URL | null = null;
    try { next = new URL(location, current); } catch { /* invalid Location */ }
    chain.push({ url: current.toString(), status: res.status, location: next?.toString() ?? location.slice(0, 300) });
    await cancelBody(res);
    if (!next) { findings.push({ title: "هدر Location نامعتبر در ریدایرکت", severity: "low", cwe: "CWE-601", evidence: `${current} → ${location.slice(0, 200)}`, remediation: "Location معتبر و مطلق برگردانده شود." }); break; }
    const nextCheck = validateTargetUrl(next.toString());
    if (!nextCheck.ok || !nextCheck.url) {
      findings.push({ title: "ریدایرکت به آدرس مسدود/داخلی", severity: "high", cwe: "CWE-918", evidence: `${current} به ${next} ریدایرکت می‌کند که SSRF guard آن را مسدود کرد و دنبال نشد.`, remediation: "ریدایرکت به آدرس‌های داخلی حذف شود." });
      break;
    }
    if (visited.has(nextCheck.url.toString())) {
      findings.push({ title: "حلقه ریدایرکت", severity: "medium", cwe: "CWE-601", evidence: `زنجیره ریدایرکت به ${nextCheck.url} برمی‌گردد.`, remediation: "قوانین ریدایرکت اصلاح شوند." });
      break;
    }
    if (hop === maxRedirects) {
      findings.push({ title: "زنجیره ریدایرکت بیش از حد طولانی", severity: "low", cwe: "CWE-601", evidence: `بیش از ${maxRedirects} ریدایرکت پشت سر هم دیده شد.`, remediation: "ریدایرکت‌ها به حداکثر یک یا دو hop کاهش یابند." });
      break;
    }
    visited.add(nextCheck.url.toString());
    current = nextCheck.url;
  }
  if (mainError && !finalRes) findings.push({ title: "سایت از داخل Worker در دسترس نبود (گزارش جزئی)", severity: "info", cwe: "CWE-400", evidence: `دو تلاش برای دریافت صفحه اصلی ناموفق بود: ${mainError}. ممکن است CDN/WAF (مثل ArvanCloud) درخواست Worker را محدود کند؛ DNS/TLS و بقیه چک‌های مستقل در همین گزارش آمده‌اند.`, remediation: "اگر سایت برای کاربران باز است، در پنل CDN اجازه دسترسی Worker/خارج را بررسی کنید و دوباره اسکن بگیرید." });
  const finalUrl = current.toString();
  const https = current.protocol === "https:";
  const status = finalRes?.status ?? chain[chain.length - 1]?.status ?? 0;
  if (target.protocol === "http:" && https) findings.push({ title: "ارتقا از HTTP به HTTPS با ریدایرکت", severity: "info", cwe: "CWE-319", evidence: `${target} به ${finalUrl} ریدایرکت می‌شود.`, remediation: "همراه HSTS، این رفتار درست است؛ نگهش دارید." });
  if (!https) findings.push({ title: "سایت روی HTTP است (بدون TLS)", severity: "medium", cwe: "CWE-319", evidence: `پاسخ نهایی از ${finalUrl} روی HTTP آمد.`, remediation: "HTTPS با گواهی معتبر فعال و HTTP به آن ریدایرکت شود." });
  for (let i = 1; i < chain.length; i++) {
    if (chain[i - 1].url.startsWith("https:") && chain[i].url.startsWith("http:")) {
      findings.push({ title: "تنزل HTTPS به HTTP در زنجیره ریدایرکت", severity: "medium", cwe: "CWE-319", evidence: `${chain[i - 1].url} → ${chain[i].url}`, remediation: "همه hopها روی HTTPS بمانند." });
    }
  }
  if (chain.length > 3) findings.push({ title: "زنجیره ریدایرکت طولانی", severity: "info", cwe: "CWE-601", evidence: `${chain.length} hop تا پاسخ نهایی طی شد.`, remediation: "ریدایرکت‌ها کوتاه شوند." });

  const { record: headers, setCookies } = finalRes ? headersOf(finalRes) : { record: {}, setCookies: [] as string[] };
  const html = finalRes ? await readBounded(finalRes, 200_000) : "";
  const cookies = parseCookies(setCookies);
  findings.push(...analyzeHeaders({ ...headers, ...(setCookies.length ? { "set-cookie": setCookies[0] } : {}) }, { https, setCookies }));

  // 3) Independent checks in parallel (each internally bounded/guarded).
  const origin = current.origin;
  const [tls, cors, wellKnown, exposed] = await Promise.all([
    options.includeTls !== false && !isIpLiteral(hostname)
      ? fetchTls(ctx, hostname, now, options.crtShTimeoutMs ?? 3_500)
      : Promise.resolve(null),
    mainError ? Promise.resolve({ preflightStatus: null, allowCredentials: false, reflectsOrigin: false, wildcard: false, error: "main unreachable" } as CorsInfo) : checkCors(ctx, finalUrl, headers),
    mainError ? Promise.resolve({ info: { robots: { present: false, status: null, disallowCount: 0, sitemapUrls: [] }, sitemap: { present: false, status: null, urlCount: 0 }, securityTxt: { present: false, status: null } } as WellKnownInfo, findings: [] as Finding[] }) : checkWellKnown(ctx, origin, now),
    !mainError && options.includeExposedPaths !== false
      ? checkExposedPaths(ctx, origin, options.exposedPaths)
      : Promise.resolve({ results: [] as ExposedPathResult[], findings: [] as Finding[] }),
  ]);
  if (tls) { findings.push(...analyzeTls(tls)); if (tls.error) ctx.errors.push(`TLS/crt.sh: ${tls.error}`); }
  if (cors.error) ctx.errors.push(`CORS: ${cors.error}`);
  findings.push(...analyzeCors(cors), ...wellKnown.findings, ...exposed.findings);

  // 4) Page-level checks.
  const mixed = https ? findMixedContent(html) : [];
  const activeMixed = mixed.filter((m) => ["script", "iframe", "form", "link", "object", "embed"].includes(m.tag));
  if (activeMixed.length) findings.push({ title: "Mixed content فعال روی صفحه HTTPS", severity: "medium", cwe: "CWE-319", evidence: activeMixed.map((m) => `<${m.tag}> ${m.url}`).join(" | ").slice(0, 500), remediation: "همه منابع فعال با https بارگذاری شوند." });
  const passiveMixed = mixed.filter((m) => !activeMixed.includes(m));
  if (passiveMixed.length) findings.push({ title: "Mixed content روی صفحه HTTPS", severity: "low", cwe: "CWE-319", evidence: passiveMixed.map((m) => `<${m.tag}> ${m.url}`).join(" | ").slice(0, 500), remediation: "منابع http به https منتقل شوند." });

  const techVersions = detectTechVersions({ ...headers, ...(setCookies.length ? { "set-cookie": setCookies.join("; ") } : {}) }, html);
  const jquery = techVersions.find((t) => t.name === "jQuery" && t.version);
  if (jquery?.version) {
    const [maj, min] = jquery.version.split(".").map(Number);
    if (maj < 3 || (maj === 3 && min < 5)) findings.push({ title: "نسخه قدیمی jQuery", severity: "low", cwe: "CWE-1104", evidence: `jQuery ${jquery.version} استفاده شده؛ نسخه‌های قبل از 3.5.0 آسیب‌پذیری XSS شناخته‌شده دارند.`, remediation: "jQuery به آخرین نسخه 3.x به‌روز شود." });
  }

  const deduped = [...new Map(findings.map((f) => [`${f.title}|${f.evidence}`, f])).values()]
    .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);

  return {
    target: target.toString(), status, https,
    technologies: techVersions.map((t) => (t.version ? `${t.name}/${t.version}` : t.name)),
    findings: deduped,
    note: `اسکن پسیو عمیق داخل Worker با ${ctx.requests} درخواست محدود: DNS از Cloudflare DoH، انقضای گواهی از crt.sh (لاگ CT، نه handshake زنده)، CORS preflight، robots/sitemap/security.txt و بررسی وضعیت ${exposed.results.length} مسیر حساس (فقط status، محتوای هیچ فایل حساسی خوانده نشد). تست فعال نیازمند runner ایزوله و تأیید محدوده است.`,
    finalUrl, redirectChain: chain, headers, cookies, cors,
    dns, tls, wellKnown: wellKnown.info, exposedPaths: exposed.results,
    mixedContent: mixed.map((m) => m.url), techVersions,
    durationMs: Date.now() - started,
    checks: { requests: ctx.requests, errors: ctx.errors.slice(0, 20) },
  };
}
