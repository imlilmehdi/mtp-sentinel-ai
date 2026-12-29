import { test } from "node:test";
import assert from "node:assert/strict";
import {
  analyzeCors, analyzeDns, analyzeHeaders, detectTechVersions, findMixedContent,
  parseCookies, passiveScan, type DnsInfo,
} from "../src/scanners/passive.ts";

interface Call { url: string; method: string; headers: Record<string, string> }
type Handler = (url: URL, init: RequestInit) => Response | Promise<Response>;

function mockFetch(handler: Handler): { fetchFn: typeof fetch; calls: Call[] } {
  const calls: Call[] = [];
  const fetchFn = (async (input: string | URL | Request, init: RequestInit = {}) => {
    const url = new URL(String(input));
    calls.push({ url: url.toString(), method: init.method || "GET", headers: (init.headers || {}) as Record<string, string> });
    return handler(url, init);
  }) as typeof fetch;
  return { fetchFn, calls };
}

const doh = (answers: Array<[number, string]>) => new Response(JSON.stringify({
  Status: 0, AD: true,
  Answer: answers.map(([type, data]) => ({ name: "example.com.", type, TTL: 300, data })),
}), { status: 200, headers: { "content-type": "application/dns-json" } });

function richSite(url: URL, init: RequestInit): Response {
  if (url.hostname === "cloudflare-dns.com") {
    const name = url.searchParams.get("name") || "";
    const type = url.searchParams.get("type");
    if (name.startsWith("_dmarc.")) return doh([[16, '"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"']]);
    switch (type) {
      case "A": return doh([[1, "93.184.216.34"]]);
      case "AAAA": return doh([[28, "2606:2800:21f:cb07:6820:80da:af6b:8b2c"]]);
      case "MX": return doh([[15, "10 mail.example.com."]]);
      case "TXT": return doh([[16, '"v=spf1 include:_spf.example.com -all"'], [16, '"google-site-verification=abc"']]);
      case "NS": return doh([[2, "ns1.example.com."], [2, "ns2.example.com."]]);
      case "CAA": return doh([[257, '0 issue "letsencrypt.org"']]);
      default: return doh([]);
    }
  }
  if (url.hostname === "crt.sh") {
    return new Response(JSON.stringify([{
      issuer_name: "C=US, O=Let's Encrypt, CN=R3", common_name: "example.com",
      name_value: "example.com\nwww.example.com",
      not_before: "2026-10-10T00:00:00", not_after: "2027-01-08T00:00:00",
    }]), { status: 200, headers: { "content-type": "application/json" } });
  }
  if (init.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: {
      "access-control-allow-origin": "https://mtp-sentinel-cors-check.example",
      "access-control-allow-credentials": "true",
      "access-control-allow-methods": "GET",
    } });
  }
  switch (url.pathname) {
    case "/":
      if (url.protocol === "http:") return new Response(null, { status: 301, headers: { location: "https://example.com/" } });
      return new Response(
        `<html><head><meta name="generator" content="WordPress 6.4.2">` +
        `<script src="http://cdn.example.com/app.js"></script>` +
        `<script src="/js/jquery-3.4.1.min.js"></script>` +
        `<img src="http://img.example.com/x.png"></head><body>wp-content</body></html>`,
        { status: 200, headers: new Headers([
          ["content-type", "text/html"], ["server", "nginx/1.25.3"],
          ["set-cookie", "sessionid=SECRETVALUE; Path=/"],
          ["set-cookie", "__Host-good=abc; Path=/; Secure; HttpOnly; SameSite=Lax"],
        ]) });
    case "/robots.txt":
      return new Response("User-agent: *\nDisallow: /admin\nSitemap: https://example.com/sitemap.xml\n",
        { status: 200, headers: { "content-type": "text/plain" } });
    case "/sitemap.xml":
      return new Response(`<urlset><url><loc>https://example.com/</loc></url><url><loc>https://example.com/a</loc></url></urlset>`,
        { status: 200, headers: { "content-type": "application/xml" } });
    case "/.well-known/security.txt":
      return new Response("Contact: mailto:security@example.com\nExpires: 2027-12-31T00:00:00Z\n",
        { status: 200, headers: { "content-type": "text/plain" } });
    case "/.env":
      return new Response("DB_PASSWORD=supersecret", { status: 200, headers: { "content-type": "text/plain" } });
    case "/backup.zip": // SPA fallback: HTML shell for everything
      return new Response("<html>app</html>", { status: 200, headers: { "content-type": "text/html" } });
    case "/wp-login.php":
      return new Response("<html>login</html>", { status: 200, headers: { "content-type": "text/html" } });
    case "/admin/":
      return new Response(null, { status: 302, headers: { location: "/login" } });
    default:
      return new Response("not found", { status: 404, headers: { "content-type": "text/plain" } });
  }
}

test("deep passive scan: dns/tls/cors/well-known/exposed/cookies/mixed/tech", async () => {
  const { fetchFn, calls } = mockFetch(richSite);
  const scan = await passiveScan("http://example.com/", fetchFn, { now: new Date("2026-12-29T00:00:00Z") });

  assert.equal(scan.status, 200);
  assert.equal(scan.https, true);
  assert.equal(scan.finalUrl, "https://example.com/");
  assert.deepEqual(scan.redirectChain?.map((h) => h.status), [301, 200]);

  // DNS via DoH
  assert.deepEqual(scan.dns?.a, ["93.184.216.34"]);
  assert.equal(scan.dns?.mx[0].host, "mail.example.com");
  assert.match(scan.dns?.spf || "", /-all/);
  assert.equal(scan.dns?.dmarcPolicy, "reject");
  assert.equal(scan.dns?.caa.length, 1);
  assert.equal(scan.dns?.ns.length, 2);
  assert.ok(!scan.findings.some((f) => f.title.includes("SPF") || f.title.includes("DMARC")));

  // TLS expiry from crt.sh: 10 days left => medium
  assert.equal(scan.tls?.daysRemaining, 10);
  assert.ok(scan.findings.some((f) => f.title.includes("به‌زودی منقضی") && f.severity === "medium"));

  // CORS reflection + credentials => high, missing Vary => low
  assert.equal(scan.cors?.reflectsOrigin, true);
  assert.ok(scan.findings.some((f) => f.title.includes("CORS") && f.severity === "high"));
  assert.ok(scan.findings.some((f) => f.title.includes("Vary")));

  // Well-known files
  assert.equal(scan.wellKnown?.robots.present, true);
  assert.equal(scan.wellKnown?.robots.disallowCount, 1);
  assert.equal(scan.wellKnown?.sitemap.urlCount, 2);
  assert.equal(scan.wellKnown?.securityTxt.contact, "mailto:security@example.com");
  assert.equal(scan.wellKnown?.securityTxt.expired, false);

  // Exposed paths: .env exposed (high) but content never read/reported;
  // backup.zip HTML fallback is not counted as exposed; admin redirect is protected-ish.
  const env = scan.exposedPaths?.find((p) => p.path === "/.env");
  assert.deepEqual([env?.status, env?.exposed, env?.assessment], [200, true, "exposed"]);
  assert.ok(scan.findings.some((f) => f.title.includes("/.env") && f.severity === "high"));
  const zip = scan.exposedPaths?.find((p) => p.path === "/backup.zip");
  assert.deepEqual([zip?.exposed, zip?.assessment], [false, "possible-fallback"]);
  assert.equal(scan.exposedPaths?.find((p) => p.path === "/admin/")?.assessment, "redirect");
  assert.equal(scan.exposedPaths?.find((p) => p.path === "/wp-login.php")?.assessment, "present");
  assert.ok(calls.filter((c) => c.url.includes("/.env")).every((c) => c.method === "HEAD"));
  const serialized = JSON.stringify(scan);
  assert.ok(!serialized.includes("supersecret") && !serialized.includes("SECRETVALUE"));

  // Cookies: all flags parsed, values dropped
  assert.equal(scan.cookies?.length, 2);
  const session = scan.cookies?.find((c) => c.name === "sessionid");
  assert.deepEqual([session?.secure, session?.httpOnly, session?.sameSite], [false, false, undefined]);
  assert.ok(scan.findings.some((f) => f.title.includes("HttpOnly") && f.severity === "medium"));
  assert.ok(scan.findings.some((f) => f.title.includes("SameSite")));

  // Mixed content + tech versions
  assert.ok(scan.mixedContent?.includes("http://cdn.example.com/app.js"));
  assert.ok(scan.findings.some((f) => f.title.includes("Mixed content فعال")));
  for (const tech of ["Nginx/1.25.3", "WordPress/6.4.2", "jQuery/3.4.1"]) assert.ok(scan.technologies.includes(tech), tech);
  assert.ok(scan.findings.some((f) => f.title.includes("jQuery")));

  // Bounded + every request went to an expected public host
  assert.ok((scan.checks?.requests || 99) <= 40, `requests=${scan.checks?.requests}`);
  assert.ok(calls.every((c) => ["example.com", "cloudflare-dns.com", "crt.sh"].includes(new URL(c.url).hostname)));
  // Findings sorted by severity
  assert.equal(scan.findings[0].severity, "high");
});

test("SSRF: DNS resolving to private IP aborts before touching target", async () => {
  const { fetchFn, calls } = mockFetch((url) => {
    if (url.hostname === "cloudflare-dns.com") {
      return url.searchParams.get("type") === "A" ? doh([[1, "127.0.0.1"]]) : doh([]);
    }
    return new Response("should never be fetched");
  });
  await assert.rejects(() => passiveScan("https://evil.example.com/", fetchFn), /SSRF/);
  assert.ok(calls.every((c) => new URL(c.url).hostname === "cloudflare-dns.com"));
});

test("SSRF: redirect to metadata IP is blocked and reported, never fetched", async () => {
  const { fetchFn, calls } = mockFetch((url) => {
    if (url.hostname === "cloudflare-dns.com") return doh(url.searchParams.get("type") === "A" ? [[1, "93.184.216.34"]] : []);
    if (url.hostname === "crt.sh") return new Response("[]", { status: 200 });
    if (url.pathname === "/") return new Response(null, { status: 302, headers: { location: "http://169.254.169.254/latest/meta-data" } });
    return new Response("nope", { status: 404 });
  });
  const scan = await passiveScan("https://example.com/", fetchFn);
  assert.equal(scan.status, 302);
  assert.ok(scan.findings.some((f) => f.title.includes("ریدایرکت به آدرس مسدود") && f.severity === "high"));
  assert.ok(!calls.some((c) => c.url.includes("169.254")));
  await assert.rejects(() => passiveScan("http://10.0.0.5/", fetchFn));
});

test("degradation: crt.sh timeout + DoH failure do not fail the scan", async () => {
  const { fetchFn } = mockFetch((url, init) => {
    if (url.hostname === "cloudflare-dns.com") return new Response("boom", { status: 500 });
    if (url.hostname === "crt.sh") {
      return new Promise<Response>((_resolve, reject) => {
        init.signal?.addEventListener("abort", () => reject(new Error("aborted")));
      });
    }
    return new Response("<html>ok</html>", { status: 200, headers: { "content-type": "text/html" } });
  });
  const scan = await passiveScan("https://example.com/", fetchFn, { crtShTimeoutMs: 20, timeoutMs: 1000 });
  assert.equal(scan.status, 200);
  assert.match(scan.tls?.error || "", /timeout/);
  assert.ok((scan.dns?.errors.length || 0) > 0);
  assert.ok(scan.checks?.errors.some((e) => e.includes("crt.sh")));
});

test("exposed path HEAD 405 falls back to GET without reading body", async () => {
  const { fetchFn, calls } = mockFetch((url, init) => {
    if (url.hostname === "cloudflare-dns.com") return doh(url.searchParams.get("type") === "A" ? [[1, "93.184.216.34"]] : []);
    if (url.hostname === "crt.sh") return new Response("[]", { status: 200 });
    if (url.pathname === "/.env") {
      return init.method === "HEAD"
        ? new Response(null, { status: 405 })
        : new Response("TOKEN=leakme", { status: 200, headers: { "content-type": "text/plain" } });
    }
    return new Response("<html>ok</html>", { status: 200, headers: { "content-type": "text/html" } });
  });
  const scan = await passiveScan("https://example.com/", fetchFn);
  assert.equal(scan.exposedPaths?.find((p) => p.path === "/.env")?.exposed, true);
  assert.ok(!JSON.stringify(scan).includes("leakme"));
  assert.deepEqual(calls.filter((c) => c.url.endsWith("/.env")).map((c) => c.method), ["HEAD", "GET"]);
});

test("units: headers/cookies/cors/dns/mixed/tech analysis", () => {
  const headerFindings = analyzeHeaders({
    "content-security-policy": "default-src *; script-src 'unsafe-inline' 'unsafe-eval'",
    "strict-transport-security": "max-age=1000",
    "referrer-policy": "unsafe-url",
  });
  for (const t of ["unsafe-inline", "unsafe-eval", "wildcard", "max-age کوتاه", "unsafe-url"]) {
    assert.ok(headerFindings.some((f) => f.title.includes(t)), t);
  }
  const cookies = parseCookies(["a=1; SameSite=None; Path=/, b=2; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; HttpOnly"]);
  assert.deepEqual(cookies.map((c) => c.name), ["a", "b"]);
  assert.equal(cookies[1].expires, "Wed, 21 Oct 2026 07:28:00 GMT");
  assert.ok(analyzeHeaders({}, { setCookies: ["x=1; SameSite=None"] }).some((f) => f.title.includes("SameSite=None")));
  assert.ok(analyzeHeaders({}, { setCookies: ["__Host-s=1; Domain=example.com"] }).some((f) => f.title.includes("__Host-")));

  assert.ok(analyzeCors({ preflightStatus: 204, allowOrigin: "*", allowCredentials: true, reflectsOrigin: false, wildcard: true })
    .some((f) => f.title.includes("wildcard")));

  const dns: DnsInfo = {
    domain: "example.com", a: ["93.184.216.34"], aaaa: [], cname: [],
    mx: [{ priority: 10, host: "mail.example.com" }], txt: ["v=spf1 +all"],
    spf: "v=spf1 +all", spfCount: 1, dmarc: "v=DMARC1; p=none", dmarcPolicy: "none",
    caa: [], ns: ["ns1.example.com"], dnssec: false, errors: [],
  };
  const dnsFindings = analyzeDns(dns);
  assert.ok(dnsFindings.some((f) => f.title.includes("+all") && f.severity === "high"));
  assert.ok(dnsFindings.some((f) => f.title.includes("p=none")));
  assert.ok(dnsFindings.some((f) => f.title.includes("CAA")));
  assert.ok(dnsFindings.some((f) => f.title.includes("فقط یک NS")));

  assert.deepEqual(findMixedContent(`<a href="http://x.example/">a</a><script src='http://cdn.example/a.js'></script>`),
    [{ tag: "script", url: "http://cdn.example/a.js" }]);
  const tech = detectTechVersions(
    { server: "Apache/2.4.58", "x-powered-by": "PHP/8.2.1", "x-vercel-id": "iad1::x" },
    `<div ng-version="17.1.0"></div><script src="https://cdn.example/bootstrap@5.3.2/dist/js/bootstrap.min.js"></script>`);
  for (const [name, version] of [["Apache", "2.4.58"], ["PHP", "8.2.1"], ["Angular", "17.1.0"], ["Bootstrap", "5.3.2"]] as const) {
    assert.equal(tech.find((t) => t.name === name)?.version, version, name);
  }
  assert.ok(tech.some((t) => t.name === "Vercel"));
});
