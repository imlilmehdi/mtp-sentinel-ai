#!/usr/bin/env node
// Fixed Playwright screenshot helper. Invoked ONLY by the runner with validated
// argv: <url> <outputPng> <width> <height> <fullPage 0|1> <waitMs>.
// Re-validates defensively; blocks subresource requests to local/private hosts
// (hostname-string level; DNS-rebinding backstop is the egress firewall).
import { chromium } from "playwright";

const [urlRaw, output, widthRaw, heightRaw, fullPageRaw, waitRaw] = process.argv.slice(2);
const url = new URL(urlRaw);
if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error("only http/https");
const width = Math.min(1920, Math.max(320, Number(widthRaw) || 1280));
const height = Math.min(1920, Math.max(320, Number(heightRaw) || 800));
const waitMs = Math.min(10000, Math.max(0, Number(waitRaw) || 0));

function looksPrivate(hostname) {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".lan")) return true;
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\./);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  if (h === "::1" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")) return true;
  return false;
}
if (looksPrivate(url.hostname)) throw new Error("private host blocked");

const browser = await chromium.launch({
  headless: true,
  // --no-sandbox: the container drops all capabilities + no-new-privileges,
  // which breaks Chromium's user-namespace sandbox. The container itself is
  // the sandbox boundary here; see README trade-offs.
  args: ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
});
try {
  const page = await browser.newPage({ viewport: { width, height } });
  page.setDefaultTimeout(30000);
  await page.route("**/*", (route) => {
    try {
      const u = new URL(route.request().url());
      if ((u.protocol !== "http:" && u.protocol !== "https:") || looksPrivate(u.hostname)) {
        return route.abort();
      }
    } catch {
      return route.abort();
    }
    return route.continue();
  });
  await page.goto(url.toString(), { waitUntil: "domcontentloaded", timeout: 30000 });
  if (waitMs) await page.waitForTimeout(waitMs);
  await page.screenshot({ path: output, fullPage: fullPageRaw === "1", type: "png" });
  console.log(JSON.stringify({ ok: true, finalUrl: page.url() }));
} finally {
  await browser.close();
}
