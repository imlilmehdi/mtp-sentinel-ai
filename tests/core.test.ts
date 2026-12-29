import { test } from "node:test";
import assert from "node:assert/strict";
import { validateTargetUrl, isPrivateIp } from "../src/security/ssrf.ts";
import { isAuthorized, verifyWebhookSecret } from "../src/security/auth.ts";
import { classifyIntent, buildPlan } from "../src/ai/orchestrator.ts";
import { parseCommand, welcomeText, helpText } from "../src/telegram/commands.ts";
import { classifyFile } from "../src/telegram/files.ts";
import { canTransition, progressBar } from "../src/jobs.ts";
import { analyzeHeaders, detectTech, passiveScan } from "../src/scanners/passive.ts";
import { scanReportMarkdown } from "../src/reports/report.ts";
import { selectProvider } from "../src/ai/providers.ts";

test("SSRF blocks private/metadata/localhost", () => {
  for (const u of ["http://127.0.0.1/", "http://169.254.169.254/latest", "http://localhost:8080/", "http://192.168.1.1/", "file:///etc/passwd", "https://user:pass@example.com/"]) {
    assert.equal(validateTargetUrl(u).ok, false, u);
  }
  assert.equal(validateTargetUrl("https://example.com/").ok, true);
  assert.equal(isPrivateIp("10.0.0.5"), true);
});
test("auth allowlist + webhook secret fail closed", () => {
  assert.equal(isAuthorized(123, "123,456"), true);
  assert.equal(isAuthorized(999, "123"), false);
  assert.equal(isAuthorized(123, undefined), false);
  assert.equal(verifyWebhookSecret("abc", "abc"), true);
  assert.equal(verifyWebhookSecret("abd", "abc"), false);
  assert.equal(verifyWebhookSecret(null, undefined), false);
});
test("orchestrator routing fa/en + confirmation for active scan", () => {
  assert.equal(classifyIntent("این سایت رو اسکن کن"), "web-security");
  assert.equal(classifyIntent("تحلیل APK"), "mobile");
  assert.equal(classifyIntent("میکروتیک و فایروال"), "network");
  assert.equal(buildPlan("اسکن سایت").needsConfirmation, true);
});
test("commands + files + jobs", () => {
  assert.deepEqual(parseCommand("/scan https://example.com"), { command: "scan", args: "https://example.com" });
  assert.equal(parseCommand("سلام"), null);
  assert.match(welcomeText(), /Mehdi Torkaman Pari/);
  assert.match(helpText(), /MTP مخفف Mehdi Torkaman Pari/);
  assert.equal(classifyFile("app.apk"), "apk");
  assert.equal(classifyFile("proj.zip"), "archive");
  assert.equal(canTransition("PENDING", "VALIDATING"), true);
  assert.equal(canTransition("COMPLETED", "RUNNING"), false);
  assert.match(progressBar(60), /60%/);
});
test("passive scanner headers/tech/report with fake fetch", async () => {
  const findings = analyzeHeaders({ server: "nginx/1.25", "set-cookie": "sid=1" });
  assert.ok(findings.some((f) => f.title.includes("HSTS")));
  assert.ok(findings.some((f) => f.title.includes("HttpOnly")));
  assert.deepEqual(detectTech({ server: "nginx", "cf-ray": "x" }, "wp-content"), ["Nginx", "Cloudflare", "WordPress"]);
  const fake = async () => new Response("<html>react</html>", { status: 200, headers: { server: "nginx" } });
  const scan = await passiveScan("https://example.com/", fake as typeof fetch);
  assert.equal(scan.status, 200);
  assert.match(scanReportMarkdown(scan, "MTP-1"), /MTP SENTINEL AI/);
  await assert.rejects(() => passiveScan("http://127.0.0.1/", fake as typeof fetch));
});
test("provider selection honest when unconfigured", () => {
  assert.equal(selectProvider({}), null);
  assert.equal(selectProvider({ AI: { run: async () => ({ response: "ok" }) } })?.name, "cloudflare-workers-ai");
});

import { parseZipEntries, analyzeApk, analyzeArchiveOrCode, reportText } from "../src/telegram/analyze.ts";
function storedZip(files: Array<[string, string]>): Uint8Array {
  const enc = new TextEncoder(); const chunks: number[] = []; const central: number[] = [];
  const u16 = (n: number) => [n & 255, (n >> 8) & 255];
  const u32 = (n: number) => [n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >> 24) & 255];
  for (const [name, content] of files) {
    const nb = enc.encode(name), cb = enc.encode(content), off = chunks.length;
    chunks.push(...u32(0x04034b50), ...u16(20), ...u16(0), ...u16(0), ...u16(0), ...u16(0), ...u32(0), ...u32(cb.length), ...u32(cb.length), ...u16(nb.length), ...u16(0), ...nb, ...cb);
    central.push(...u32(0x02014b50), ...u16(20), ...u16(20), ...u16(0), ...u16(0), ...u16(0), ...u16(0), ...u32(0), ...u32(cb.length), ...u32(cb.length), ...u16(nb.length), ...u16(0), ...u16(0), ...u16(0), ...u16(0), ...u32(0), ...u32(off), ...nb);
  }
  const cdOff = chunks.length;
  chunks.push(...central, ...u32(0x06054b50), ...u16(0), ...u16(0), ...u16(files.length), ...u16(files.length), ...u32(central.length), ...u32(cdOff), ...u16(0));
  return new Uint8Array(chunks);
}
test("chat-centric: zip + apk auto analysis", async () => {
  const zip = storedZip([["src/app.js", "const api_key = 'supersecret123'; eval(x)"], [".env", "TOKEN=abc"]]);
  assert.equal(parseZipEntries(zip).length, 2);
  const r = reportText(await analyzeArchiveOrCode(zip, "proj.zip"));
  assert.match(r, /\.env/); assert.match(r, /eval/);
  const manifest = "com.example.app android.permission.CAMERA android.permission.INTERNET";
  const apk = storedZip([["AndroidManifest.xml", manifest], ["classes.dex", "https://api.example.com/v1"], ["META-INF/CERT.RSA", "x"]]);
  const a = reportText(await analyzeApk(apk, "app.apk"));
  assert.match(a, /CAMERA/); assert.match(a, /api\.example\.com/); assert.match(a, /مجوزهای حساس/);
});
