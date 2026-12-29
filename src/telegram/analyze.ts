// Chat-centric file analysis inside the Worker: ZIP/APK listing, APK
// manifest/DEX string analysis, static checks on text/code entries, and
// dependency-manifest parsing with a free OSV.dev vulnerability lookup.
// No code is executed; untrusted content is data, never instructions.
// Everything is bounded (entries, strings, scanned bytes, deps, findings)
// and secret VALUES are never put in findings — only type + count.

export interface ZipEntry {
  name: string; method: number; compressedSize: number; size: number;
  localOffset: number; externalAttrs: number;
}

export interface AnalyzeOptions {
  /** Injectable for tests; defaults to global fetch. */
  fetchFn?: typeof fetch;
  /** Set false to skip the OSV.dev lookup (offline mode). Default true. */
  osv?: boolean;
  /** Per-request OSV timeout in ms (clamped 10..10000). Default 4000. */
  osvTimeoutMs?: number;
}

const MAX_ENTRIES = 10_000;
const MAX_FINDINGS = 40;
const MAX_STRINGS_PER_FILE = 20_000;
const MAX_DEX_SCANNED = 4;
const MAX_CODE_FILES = 60;
const MAX_CODE_BYTES = 8_000_000;
const MAX_MANIFESTS = 5;
const MAX_DEPS_QUERIED = 60;
const MAX_OSV_DETAILS = 6;

export function parseZipEntries(buf: Uint8Array): ZipEntry[] {
  if (buf.length < 22) throw new Error("فایل ZIP/APK معتبر نیست (خیلی کوچک)");
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  // Find End Of Central Directory (scan last 64KB for signature 0x06054b50).
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (view.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("فایل ZIP/APK معتبر نیست (EOCD پیدا نشد)");
  const count = Math.min(view.getUint16(eocd + 10, true), MAX_ENTRIES);
  let off = view.getUint32(eocd + 16, true);
  const entries: ZipEntry[] = [];
  const dec = new TextDecoder();
  for (let n = 0; n < count && off + 46 <= buf.length; n++) {
    if (view.getUint32(off, true) !== 0x02014b50) break;
    const method = view.getUint16(off + 10, true);
    const compressedSize = view.getUint32(off + 20, true);
    const size = view.getUint32(off + 24, true);
    const nameLen = view.getUint16(off + 28, true);
    const extraLen = view.getUint16(off + 30, true);
    const commentLen = view.getUint16(off + 32, true);
    const externalAttrs = view.getUint32(off + 38, true);
    const localOffset = view.getUint32(off + 42, true);
    const name = dec.decode(buf.subarray(off + 46, off + 46 + nameLen)).slice(0, 512);
    entries.push({ name, method, compressedSize, size, localOffset, externalAttrs });
    off += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

async function inflateRaw(data: Uint8Array, maxBytes: number): Promise<Uint8Array | null> {
  // Stream with a hard output cap: a lying size header (zip bomb) cannot
  // expand past maxBytes in memory.
  const stream = new DecompressionStream("deflate-raw");
  const reader = new Blob([data as BlobPart]).stream().pipeThrough(stream).getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) { await reader.cancel().catch(() => {}); return null; }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) { out.set(c, at); at += c.length; }
  return out;
}

export async function readEntry(buf: Uint8Array, e: ZipEntry, maxBytes = 2_000_000): Promise<Uint8Array | null> {
  if (e.size > maxBytes) return null;
  const off = e.localOffset;
  if (off < 0 || off + 30 > buf.length) return null;
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  if (view.getUint32(off, true) !== 0x04034b50) return null;
  const nameLen = view.getUint16(off + 26, true);
  const extraLen = view.getUint16(off + 28, true);
  const start = off + 30 + nameLen + extraLen;
  if (start > buf.length) return null;
  const comp = buf.subarray(start, Math.min(buf.length, start + e.compressedSize));
  try {
    if (e.method === 0) return comp.slice(0, maxBytes);
    if (e.method === 8) return await inflateRaw(comp, maxBytes);
  } catch { return null; }
  return null;
}

/** Extract printable ASCII + UTF-16LE strings (binary AndroidManifest uses UTF-16). Bounded. */
export function extractStrings(buf: Uint8Array, minLen = 4, maxStrings = MAX_STRINGS_PER_FILE): string[] {
  const out = new Set<string>();
  let cur = "";
  const flush = () => {
    if (cur.length >= minLen && out.size < maxStrings) out.add(cur.slice(0, 512));
    cur = "";
  };
  for (const b of buf) {
    if (out.size >= maxStrings) break;
    if (b >= 32 && b < 127) { cur += String.fromCharCode(b); if (cur.length >= 1024) flush(); }
    else flush();
  }
  flush();
  cur = "";
  for (let i = 0; i + 1 < buf.length; i += 2) {
    if (out.size >= maxStrings) break;
    const b = buf[i];
    if (buf[i + 1] === 0 && b >= 32 && b < 127) { cur += String.fromCharCode(b); if (cur.length >= 1024) flush(); }
    else flush();
  }
  flush();
  return [...out];
}

// ------------------------------------------------------------- secret scan
// Patterns only ever yield a label + count; the matched value is discarded.
const SECRET_PATTERNS: Array<[RegExp, string]> = [
  [/AKIA[0-9A-Z]{16}/, "کلید دسترسی AWS"],
  [/AIza[0-9A-Za-z_-]{35}/, "کلید API گوگل"],
  [/ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}/, "توکن GitHub"],
  [/xox[baprs]-[A-Za-z0-9-]{10,}/, "توکن Slack"],
  [/sk_(?:live|test)_[A-Za-z0-9]{16,}/, "کلید Stripe"],
  [/-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/, "کلید خصوصی PEM"],
  [/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}/, "JWT هاردکدشده"],
  [/(?:api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd)\s*[:=]\s*["']?[A-Za-z0-9._~+/-]{12,}/i, "راز به‌صورت key=value"],
  [/https?:\/\/[^\s"'/:@]+:[^\s"'/@]+@/, "رمز داخل URL (basic auth)"],
  [/[?&](?:api[_-]?key|access_token|token|secret)=[A-Za-z0-9._-]{8,}/i, "توکن در query آدرس"],
];

export function scanStringsForSecrets(strings: Iterable<string>): Array<{ label: string; count: number }> {
  const counts = new Map<string, number>();
  let seen = 0;
  for (const s of strings) {
    if (++seen > 60_000) break;
    for (const [re, label] of SECRET_PATTERNS) {
      if (re.test(s)) counts.set(label, (counts.get(label) || 0) + 1);
    }
  }
  return [...counts.entries()].map(([label, count]) => ({ label, count }));
}

// --------------------------------------------------------------- trackers
const TRACKER_SIGNATURES: Array<[string, string[]]> = [
  ["Firebase/Crashlytics", ["com.google.firebase", "crashlytics"]],
  ["Google AdMob/Ads", ["com.google.android.gms.ads", "admob", "googleads.g.doubleclick"]],
  ["Facebook SDK", ["com.facebook.", "graph.facebook.com"]],
  ["AppsFlyer", ["com.appsflyer"]],
  ["Adjust", ["com.adjust.sdk"]],
  ["Amplitude", ["com.amplitude"]],
  ["Mixpanel", ["com.mixpanel"]],
  ["Segment", ["com.segment.analytics"]],
  ["Sentry", ["io.sentry", "sentry.io"]],
  ["OneSignal", ["com.onesignal"]],
  ["AppLovin", ["com.applovin"]],
  ["Unity Ads", ["com.unity3d.ads", "unityads"]],
  ["ironSource", ["com.ironsource"]],
  ["Vungle/Liftoff", ["com.vungle"]],
  ["InMobi", ["com.inmobi"]],
  ["Chartboost", ["com.chartboost"]],
  ["Flurry", ["com.flurry"]],
  ["Braze", ["com.braze", "com.appboy"]],
  ["CleverTap", ["com.clevertap"]],
  ["MoEngage", ["com.moengage"]],
  ["Huawei HMS", ["com.huawei.hms"]],
  ["Yandex Metrica", ["com.yandex.metrica", "appmetrica"]],
  ["Matomo", ["org.matomo"]],
  ["Bugsnag", ["com.bugsnag"]],
  ["Datadog", ["com.datadog"]],
  ["New Relic", ["com.newrelic"]],
  ["Intercom", ["io.intercom"]],
  ["Pushwoosh", ["com.pushwoosh"]],
];

/** Signature presence in strings/entry names; not proof the SDK is active. */
export function detectTrackers(strings: Iterable<string>): string[] {
  // DEX type descriptors use slashes (Lcom/google/firebase/...); normalize.
  const hay = [...strings].join("\n").toLowerCase().replace(/\//g, ".").slice(0, 3_000_000);
  return TRACKER_SIGNATURES
    .filter(([, sigs]) => sigs.some((s) => hay.includes(s)))
    .map(([name]) => name);
}

function sanitizeUrl(u: string): string {
  // Drop userinfo, query and fragment (may carry tokens); redact long
  // opaque path segments (reset/verify tokens).
  try {
    const url = new URL(u);
    const path = url.pathname.split("/").map((seg) =>
      /^[A-Za-z0-9_-]{25,}$/.test(seg) ? "[redacted]" : seg).join("/");
    return `${url.protocol}//${url.host}${path}`.slice(0, 120);
  } catch {
    return u.split(/[?#]/)[0].replace(/\/\/[^/@]+@/, "//").slice(0, 120);
  }
}

const DANGEROUS_PERMS = ["SEND_SMS", "READ_SMS", "RECEIVE_SMS", "RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION", "READ_CONTACTS", "READ_CALL_LOG", "INSTALL_PACKAGES", "REQUEST_INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE", "QUERY_ALL_PACKAGES", "MANAGE_EXTERNAL_STORAGE"];

export interface FileReport { title: string; lines: string[]; findings: string[]; }

function finishFindings(findings: string[]): string[] {
  return [...new Set(findings)].slice(0, MAX_FINDINGS);
}

// --------------------------------------------------------------------- APK
export async function analyzeApk(buf: Uint8Array, name: string, _opts: AnalyzeOptions = {}): Promise<FileReport> {
  const entries = parseZipEntries(buf);
  const lines: string[] = [`📱 تحلیل APK: ${name}`, `فایل‌های داخل APK: ${entries.length}`];
  const findings: string[] = [];
  const dex = entries.filter((e) => /^classes\d*\.dex$/.test(e.name));
  const native = entries.filter((e) => e.name.startsWith("lib/") && e.name.endsWith(".so"));
  const certs = entries.filter((e) => /^META-INF\/.*\.(RSA|DSA|EC|SF)$/i.test(e.name));
  lines.push(`DEX: ${dex.length} (${dex.map((d) => `${d.name} ${(d.size / 1024).toFixed(0)}KB`).join("، ") || "ندارد"})`);
  const abis = [...new Set(native.map((e) => e.name.split("/")[1]).filter(Boolean))];
  lines.push(`کتابخانه native: ${native.length}${abis.length ? ` (${abis.join("، ")})` : ""} | امضای META-INF: ${certs.length ? certs.map((c) => c.name).join("، ") : "دیده نشد"}`);
  if (!dex.length) findings.push("⚠️ هیچ classes.dex پیدا نشد؛ APK ناقص یا غیرمعمول است.");
  if (!certs.length) findings.push("⚠️ امضای v1 (META-INF) دیده نشد؛ ممکن است فقط v2/v3 باشد یا امضا نداشته باشد.");

  // Framework hints from entry names (presence only).
  const entryNames = entries.map((e) => e.name);
  const frameworks: string[] = [];
  if (entryNames.some((n) => n.includes("libflutter.so"))) frameworks.push("Flutter");
  if (entryNames.some((n) => /libreactnative|index\.android\.bundle/.test(n))) frameworks.push("React Native");
  if (entryNames.some((n) => n.includes("libhermes"))) frameworks.push("Hermes");
  if (entryNames.some((n) => /libunity\.so|libil2cpp\.so/.test(n))) frameworks.push("Unity");
  if (entryNames.some((n) => n.startsWith("assets/www/") || n.includes("cordova"))) frameworks.push("Cordova/WebView");
  if (entryNames.some((n) => n.includes("libmonodroid"))) frameworks.push("Xamarin/.NET");
  if (frameworks.length) lines.push(`فریم‌ورک احتمالی: ${frameworks.join("، ")}`);
  if (entries.some((e) => /(^|\/)google-services\.json$/.test(e.name)))
    findings.push("ℹ️ google-services.json داخل APK است؛ کلیدهای Firebase را با محدودیت دامنه/پکیج محافظت کن.");
  if (entries.some((e) => /\.(keystore|jks|p12|pfx)$/i.test(e.name)))
    findings.push("🔴 فایل keystore/گواهی خصوصی داخل APK است.");
  if (entries.some((e) => /(^|\/)\.env$/.test(e.name)))
    findings.push("🔴 فایل .env داخل APK است؛ رازها را منتشر نکن.");

  // ---- manifest: text XML gives exact values; binary AXML gives hints.
  const manifest = entries.find((e) => e.name === "AndroidManifest.xml");
  let permissions: string[] = [];
  let manifestStrings: string[] = [];
  if (manifest) {
    const data = await readEntry(buf, manifest, 5_000_000);
    if (data) {
      manifestStrings = extractStrings(data);
      const text = new TextDecoder().decode(data.subarray(0, 1_000_000));
      const isTextXml = /<(manifest|application|activity)\b/.test(text);
      const permSource = isTextXml ? text : manifestStrings.join("\n");
      permissions = [...new Set([...permSource.matchAll(/android\.permission\.([A-Z_]+)/g)].map((m) => m[1]))];
      if (isTextXml) analyzeTextManifest(text, lines, findings);
      else analyzeBinaryManifestStrings(manifestStrings, lines, findings);
    }
  } else findings.push("⚠️ AndroidManifest.xml پیدا نشد.");
  lines.push(`مجوزها (${permissions.length}): ${permissions.join("، ") || "استخراج نشد"}`);
  const dangerous = permissions.filter((p) => DANGEROUS_PERMS.includes(p));
  if (dangerous.length) findings.push(`🔴 مجوزهای حساس: ${dangerous.join("، ")} — با کارکرد اپ تطبیق بده.`);

  // ---- strings from DEX + resources + a few bounded asset/config files.
  const allStrings: string[] = [...manifestStrings, ...entryNames];
  let dexScanned = 0, dexSkippedBig = 0;
  for (const d of dex.slice(0, MAX_DEX_SCANNED)) {
    const data = await readEntry(buf, d, 8_000_000);
    if (!data) { dexSkippedBig++; continue; }
    dexScanned++;
    allStrings.push(...extractStrings(data, 6));
    // Short constants (MD5, DES, exec…) fall under the string min-length;
    // look for them as delimited tokens in the raw bytes instead. In DEX
    // they sit between a length prefix and a NUL, so delimiters hold.
    const latin1 = new TextDecoder("iso-8859-1").decode(data);
    for (const token of ["MD5", "SHA1", "SHA-1", "DES", "DESede", "RC4", "ECB", "exec"]) {
      if (new RegExp(`(?<![A-Za-z0-9])${token}(?![A-Za-z0-9])`).test(latin1)) allStrings.push(token);
    }
    if (allStrings.length > 80_000) break;
  }
  const arsc = entries.find((e) => e.name === "resources.arsc");
  if (arsc) {
    const data = await readEntry(buf, arsc, 5_000_000);
    if (data) allStrings.push(...extractStrings(data, 8, 10_000));
  }
  const assetFiles = entries.filter((e) =>
    /^(assets\/.*\.(json|xml|txt|properties)|res\/xml\/.*\.xml)$/i.test(e.name) && e.size <= 300_000).slice(0, 10);
  for (const e of assetFiles) {
    const data = await readEntry(buf, e, 300_000);
    if (data) allStrings.push(...extractStrings(data, 6, 5_000));
  }
  lines.push(`DEX اسکن‌شده از روی رشته‌ها: ${dexScanned}${dexSkippedBig ? ` (${dexSkippedBig} فایل بزرگ‌تر از سقف رد شد)` : ""}`);

  // URLs / endpoints (sanitized: no userinfo/query/fragment/token segments).
  const urls = new Set<string>();
  let httpUrls = 0;
  const NAMESPACE_HOSTS = new Set(["schemas.android.com", "www.w3.org", "schemas.microsoft.com", "purl.org"]);
  for (const s of allStrings) {
    const m = s.match(/https?:\/\/[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}[^\s"'<>]*/g);
    if (!m) continue;
    for (const u of m) {
      const clean = sanitizeUrl(u);
      let host = "";
      try { host = new URL(clean).hostname; } catch { /* keep */ }
      if (NAMESPACE_HOSTS.has(host) || host === "localhost" || host === "127.0.0.1") continue;
      if (clean.startsWith("http://")) httpUrls++;
      urls.add(clean);
    }
    if (urls.size > 30) break;
  }
  if (urls.size) lines.push(`🌐 آدرس‌های داخل کد (${urls.size}، بدون query/توکن):\n${[...urls].slice(0, 15).join("\n")}`);
  if (httpUrls) findings.push(`🟡 ${httpUrls} آدرس HTTP ناامن داخل کد هست؛ cleartext و MITM را بررسی کن.`);

  // Hardcoded secrets in DEX/resource strings — type + count only.
  for (const { label, count } of scanStringsForSecrets(allStrings)) {
    findings.push(`🔴 راز هاردکدشده احتمالی در رشته‌های APK: ${label} (${count} مورد؛ مقدار نمایش داده نشد)`);
  }

  const trackers = detectTrackers(allStrings);
  if (trackers.length) {
    lines.push(`🕵️ SDK ردیاب/تبلیغات/آنالیتیکس (امضای رشته‌ای): ${trackers.join("، ")}`);
    findings.push(`ℹ️ ${trackers.length} SDK ردیابی/تبلیغات با امضای رشته‌ای دیده شد؛ فعال‌بودن و رضایت کاربر را بررسی کن.`);
  }

  analyzeDexSignals(allStrings, lines, findings);

  lines.push("ℹ️ تحلیل استاتیک داخل Worker است؛ اجرای اپ و JADX نیازمند runner ایزوله است.");
  return { title: "APK", lines, findings: finishFindings(findings) };
}

function attrValue(tag: string, attr: string): string | null {
  const m = tag.match(new RegExp(`(?:android:)?${attr}\\s*=\\s*"([^"]*)"`));
  return m ? m[1] : null;
}

function analyzeTextManifest(text: string, lines: string[], findings: string[]): void {
  const pkg = text.match(/<manifest\b[^>]*\bpackage\s*=\s*"([^"]+)"/)?.[1];
  if (pkg) lines.push(`پکیج: ${pkg.slice(0, 120)}`);
  const appTag = text.match(/<application\b[^>]*>/)?.[0] || "";
  const flag = (attr: string, label: string, severity: string) => {
    const v = attrValue(appTag, attr);
    if (v === "true") findings.push(`${severity} ${label}=true در مانیفست است.`);
    else if (v === "false") lines.push(`${label}=false`);
    return v;
  };
  flag("debuggable", "debuggable", "🔴");
  flag("allowBackup", "allowBackup", "🟠");
  flag("usesCleartextTraffic", "usesCleartextTraffic", "🟠");
  flag("testOnly", "testOnly", "🟠");
  if (attrValue(appTag, "networkSecurityConfig")) lines.push("networkSecurityConfig تنظیم شده است.");

  const exported: string[] = [];
  const implicit: string[] = [];
  const compRe = /<(activity|activity-alias|service|receiver|provider)\b[^>]*>/g;
  let m: RegExpExecArray | null;
  let components = 0;
  while ((m = compRe.exec(text)) !== null && components < 500) {
    components++;
    const tag = m[0];
    const compName = (attrValue(tag, "name") || "?").slice(0, 120);
    const exp = attrValue(tag, "exported");
    if (exp === "true") exported.push(`${m[1]}:${compName}`);
    else if (exp === null && !tag.endsWith("/>")) {
      // Intent-filter without explicit exported: implicitly exported pre-Android 12.
      const rest = text.slice(m.index, m.index + 3000);
      const close = rest.indexOf(`</${m[1]}>`);
      if (rest.slice(0, close < 0 ? 3000 : close).includes("<intent-filter"))
        implicit.push(`${m[1]}:${compName}`);
    }
  }
  lines.push(`کامپوننت‌ها: ${components} | exported صریح: ${exported.length}`);
  if (exported.length)
    findings.push(`🟠 کامپوننت exported: ${exported.slice(0, 10).join("، ")}${exported.length > 10 ? ` و ${exported.length - 10} مورد دیگر` : ""} — ورودی‌هایشان را validate کن.`);
  if (implicit.length)
    findings.push(`🟡 کامپوننت دارای intent-filter بدون exported صریح (در اندروید قدیمی ضمنی exported است): ${implicit.slice(0, 10).join("، ")}`);
  if (/android\.intent\.category\.BROWSABLE/.test(text))
    findings.push("🟡 دیپ‌لینک BROWSABLE در مانیفست هست؛ پارامترهای لینک ورودی را validate کن.");
}

function analyzeBinaryManifestStrings(strings: string[], lines: string[], findings: string[]): void {
  // Binary AXML: attribute NAMES are in the string pool, boolean VALUES are
  // typed and not recoverable from strings — report hints, never fake values.
  const set = new Set(strings);
  const pkg = strings.find((s) => /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/.test(s) && !s.startsWith("android."));
  if (pkg) lines.push(`پکیج احتمالی: ${pkg}`);
  const hint = (attr: string, fa: string) => {
    if (set.has(attr))
      findings.push(`🟡 ویژگی ${attr} در مانیفست هست (${fa})؛ مقدار بولی از AXML باینری خوانده نمی‌شود — در runner/JADX تأیید کن.`);
  };
  hint("debuggable", "اگر true باشد در نسخه انتشار خطرناک است");
  hint("usesCleartextTraffic", "اگر true باشد ترافیک HTTP ناامن مجاز است");
  hint("allowBackup", "اگر true باشد بکاپ adb از داده اپ ممکن است");
  if (!set.has("allowBackup"))
    findings.push("🟡 allowBackup در مانیفست دیده نشد؛ پیش‌فرض اندروید برای بکاپ true است مگر صریحاً false شود.");
  if (set.has("networkSecurityConfig")) lines.push("networkSecurityConfig در مانیفست هست.");
  if (set.has("testOnly")) findings.push("🟡 ویژگی testOnly در مانیفست هست؛ مقدارش را تأیید کن.");

  const componentKinds = ["activity", "activity-alias", "service", "receiver", "provider"]
    .filter((k) => set.has(k));
  if (componentKinds.length) lines.push(`انواع کامپوننت در مانیفست: ${componentKinds.join("، ")}`);
  if (set.has("exported")) {
    const candidates = strings
      .filter((s) => /^([a-z][a-z0-9_]*\.)+([A-Z][A-Za-z0-9_]*)$/.test(s) && !s.startsWith("android."))
      .slice(0, 10);
    findings.push(`🟡 ویژگی exported در مانیفست هست؛ کامپوننت‌های exported احتمالی (نامزدها از رشته‌ها، قطعی نیست): ${candidates.join("، ") || "نام کلاس استخراج نشد"}`);
  }
  if (set.has("android.intent.category.BROWSABLE") || set.has("android.intent.action.VIEW"))
    findings.push("🟡 نشانه دیپ‌لینک (VIEW/BROWSABLE) در مانیفست هست؛ پارامترهای لینک ورودی را validate کن.");
}

function analyzeDexSignals(strings: string[], lines: string[], findings: string[]): void {
  const set = new Set(strings);
  const hay = strings.join("\n").replace(/\//g, ".").slice(0, 3_000_000);

  // Weak crypto: algorithm constants are exact strings in DEX.
  const weakHash = ["MD5", "SHA1", "SHA-1"].filter((a) => set.has(a));
  if (weakHash.length) findings.push(`🟡 هش ضعیف در رشته‌های DEX: ${weakHash.join("، ")} — اگر برای امنیت/امضاست جایگزین کن (برای checksum شاید بی‌خطر باشد).`);
  const weakCipher = ["DES", "DESede", "RC4", "ARC4"].filter((a) => set.has(a));
  if (weakCipher.length) findings.push(`🟠 رمزنگاری ضعیف در رشته‌های DEX: ${weakCipher.join("، ")}`);
  if (/\.ECB\.|AES\.ECB|DES\.ECB/.test(hay) || set.has("ECB"))
    findings.push("🟠 حالت ECB در رشته‌های DEX دیده شد؛ الگوی داده را لو می‌دهد — GCM/CBC با IV تصادفی بهتر است.");
  if (hay.includes("java.util.Random") && !hay.includes("SecureRandom"))
    findings.push("🟡 java.util.Random دیده شد و SecureRandom نه؛ برای توکن/کلید از SecureRandom استفاده کن.");
  if (/X509TrustManager|checkServerTrusted|ALLOW_ALL_HOSTNAME_VERIFIER|HostnameVerifier|setHostnameVerifier/.test(hay))
    findings.push("🟠 بررسی گواهی TLS سفارشی (TrustManager/HostnameVerifier) در کد هست؛ bypass احتمالی اعتبارسنجی گواهی را دستی بررسی کن.");

  // WebView / JavaScript bridge.
  const webview = hay.includes("android.webkit.WebView") || set.has("WebView");
  if (set.has("addJavascriptInterface"))
    findings.push("🟠 پل WebView با addJavascriptInterface هست؛ اگر صفحه ریموت لود شود، JS می‌تواند متدهای نیتیو را صدا بزند.");
  if (set.has("setJavaScriptEnabled"))
    findings.push(`🟡 JavaScript در WebView فعال می‌شود (setJavaScriptEnabled)${set.has("loadUrl") ? " و loadUrl هم هست" : ""}؛ مبدأ URLها را محدود کن.`);
  const fileAccess = ["setAllowFileAccess", "setAllowFileAccessFromFileURLs", "setAllowUniversalAccessFromFileURLs"]
    .filter((s) => set.has(s));
  if (fileAccess.length)
    findings.push(`🟠 دسترسی فایل در WebView: ${fileAccess.join("، ")} — خطر خواندن فایل محلی از صفحه وب.`);
  if (webview && !set.has("setJavaScriptEnabled") && !set.has("addJavascriptInterface"))
    lines.push("WebView در کد هست؛ نشانه فعال‌سازی JavaScript در رشته‌ها دیده نشد.");

  if (/DexClassLoader|InMemoryDexClassLoader|PathClassLoader/.test(hay))
    findings.push("🟡 بارگذاری پویای کد (DexClassLoader) در کد هست؛ مبدأ و امضای کد لودشده را بررسی کن.");
  if ((hay.includes("java.lang.Runtime") && set.has("exec")) || hay.includes("ProcessBuilder"))
    findings.push("🟡 اجرای دستور سیستمی احتمالی (Runtime.exec/ProcessBuilder) در کد هست.");
}

// ------------------------------------------------------- dependency parsing
export interface Dependency { name: string; version: string; ecosystem: string; manifest: string; }
export interface ManifestParse { deps: Dependency[]; skipped: number; unpinned: number; error?: boolean; }

const MANIFEST_BASENAMES = new Set(["package.json", "requirements.txt", "composer.json", "go.mod"]);
export function isManifestName(name: string): boolean {
  return MANIFEST_BASENAMES.has((name.split("/").pop() || "").toLowerCase());
}

function cleanVersion(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  let v = raw.trim();
  if (!v || v === "*" || v === "latest" || /^(file:|link:|workspace:|portal:|git\+|https?:|github:)/i.test(v)) return null;
  v = v.split("||")[0].trim().replace(/^[\^~>=<\s]+/, "").replace(/^v(?=\d)/, "");
  const m = v.match(/^(\d+(?:\.\d+){0,3}(?:[-+][0-9A-Za-z.-]+)?)/);
  return m ? m[1] : null;
}

export function parseManifestDeps(fileName: string, text: string): ManifestParse | null {
  const base = (fileName.split("/").pop() || "").toLowerCase();
  if (!MANIFEST_BASENAMES.has(base)) return null;
  const out: ManifestParse = { deps: [], skipped: 0, unpinned: 0 };
  const push = (name: string, version: string | null, ecosystem: string) => {
    if (!version) { out.unpinned++; return; }
    if (out.deps.length < 200) out.deps.push({ name, version, ecosystem, manifest: fileName });
    else out.skipped++;
  };
  try {
    if (base === "package.json" || base === "composer.json") {
      const json = JSON.parse(text) as Record<string, unknown>;
      const sections = base === "package.json"
        ? ["dependencies", "devDependencies", "optionalDependencies"]
        : ["require", "require-dev"];
      const ecosystem = base === "package.json" ? "npm" : "Packagist";
      for (const section of sections) {
        const obj = json[section];
        if (!obj || typeof obj !== "object") continue;
        for (const [name, raw] of Object.entries(obj as Record<string, unknown>)) {
          if (base === "composer.json" && !name.includes("/")) { out.skipped++; continue; } // php, ext-*, lib-*
          if (base === "package.json" && !/^(@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i.test(name)) { out.skipped++; continue; }
          if (typeof raw === "string" && /^dev-/.test(raw.trim())) { out.unpinned++; continue; }
          push(name.slice(0, 214), cleanVersion(raw), ecosystem);
        }
      }
    } else if (base === "requirements.txt") {
      for (const rawLine of text.split("\n").slice(0, 1000)) {
        const line = rawLine.replace(/\s+#.*$/, "").trim();
        if (!line || line.startsWith("#")) continue;
        if (line.startsWith("-")) { out.skipped++; continue; } // -r/-e/--index-url: not followed
        const m = line.match(/^([A-Za-z0-9_.-]+)(\[[^\]]*\])?\s*(===|==|~=|>=|<=|>|<|!=)?\s*([^;\s,]+)?/);
        if (!m) { out.skipped++; continue; }
        const name = m[1].toLowerCase().replace(/[-_.]+/g, "-");
        // Only pinned/compatible versions are queried; a bare lower bound
        // would produce misleading OSV results.
        if ((m[3] === "==" || m[3] === "===" || m[3] === "~=") && m[4]) push(name, cleanVersion(m[4]), "PyPI");
        else out.unpinned++;
      }
    } else if (base === "go.mod") {
      const replaced = new Set<string>();
      let inRequire = false, inReplace = false;
      const lines = text.split("\n").slice(0, 2000);
      for (const raw of lines) { // first pass: replaced modules are not queried as-is
        const line = raw.replace(/\/\/.*$/, "").trim();
        if (/^replace\s*\($/.test(line)) { inReplace = true; continue; }
        if (inReplace && line === ")") { inReplace = false; continue; }
        const rm = line.match(/^(?:replace\s+)?(\S+)(?:\s+v\S+)?\s*=>/);
        if (rm && (inReplace || line.startsWith("replace"))) replaced.add(rm[1]);
      }
      for (const raw of lines) {
        const line = raw.replace(/\/\/.*$/, "").trim();
        if (/^require\s*\($/.test(line)) { inRequire = true; continue; }
        if (inRequire && line === ")") { inRequire = false; continue; }
        const m = inRequire
          ? line.match(/^(\S+)\s+(v\S+)$/)
          : line.match(/^require\s+(\S+)\s+(v\S+)$/);
        if (!m) continue;
        if (replaced.has(m[1])) { out.skipped++; continue; }
        push(m[1].slice(0, 214), cleanVersion(m[2]), "Go");
      }
    }
  } catch {
    return { deps: [], skipped: 0, unpinned: 0, error: true };
  }
  return out;
}

// ---------------------------------------------------------------- OSV.dev
async function fetchWithTimeout(
  fetchFn: typeof fetch, url: string, init: RequestInit, timeoutMs: number,
): Promise<Response> {
  const ctrl = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => { ctrl.abort(); reject(new Error("osv-timeout")); }, timeoutMs);
  });
  try {
    return await Promise.race([fetchFn(url, { ...init, signal: ctrl.signal }), timeout]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export interface OsvResult {
  status: "ok" | "offline" | "disabled" | "none";
  lines: string[]; findings: string[]; queried: number; vulnerable: number;
}

function cleanDisplay(s: unknown, max = 80): string {
  return String(s ?? "").replace(/[\u0000-\u001f\u0060]/g, " ").trim().slice(0, max);
}

/**
 * Free OSV.dev batch lookup. Only package name + version + ecosystem leave
 * the Worker — never file contents. Any failure degrades to an honest
 * "not checked" line instead of a false "safe".
 */
export async function queryOsv(deps: Dependency[], opts: AnalyzeOptions = {}): Promise<OsvResult> {
  const unique = [...new Map(deps.map((d) => [`${d.ecosystem}:${d.name}@${d.version}`, d])).values()];
  if (!unique.length) return { status: "none", lines: [], findings: [], queried: 0, vulnerable: 0 };
  if (opts.osv === false)
    return { status: "disabled", lines: [`ℹ️ بررسی OSV غیرفعال است؛ ${unique.length} وابستگی فقط پارس شد.`], findings: [], queried: 0, vulnerable: 0 };

  const fetchFn = opts.fetchFn || ((...args: Parameters<typeof fetch>) => fetch(...args));
  const timeoutMs = Math.min(10_000, Math.max(10, opts.osvTimeoutMs ?? 4000));
  const queried = unique.slice(0, MAX_DEPS_QUERIED);
  const lines: string[] = [];
  if (unique.length > queried.length)
    lines.push(`ℹ️ از ${unique.length} وابستگی، ${queried.length} تای اول برای OSV چک شد (سقف).`);

  let results: Array<{ vulns?: Array<{ id?: string }> }>;
  try {
    const res = await fetchWithTimeout(fetchFn, "https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        queries: queried.map((d) => ({ package: { name: d.name, ecosystem: d.ecosystem }, version: d.version })),
      }),
    }, timeoutMs);
    if (!res.ok) throw new Error(`osv-${res.status}`);
    const data = JSON.parse((await res.text()).slice(0, 1_000_000)) as { results?: unknown };
    if (!Array.isArray(data.results)) throw new Error("osv-shape");
    results = data.results as typeof results;
  } catch {
    return {
      status: "offline",
      lines: [...lines, `⚠️ بررسی آسیب‌پذیری وابستگی‌ها با OSV.dev انجام نشد (آفلاین/خطا/تایم‌اوت)؛ ${unique.length} وابستگی پارس شد ولی نتیجه نامشخص است.`],
      findings: ["🟡 وابستگی‌ها با OSV چک نشدند (آفلاین/خطا)؛ سالم‌بودنشان تأیید نشده است."],
      queried: 0, vulnerable: 0,
    };
  }

  const vulnIdsByDep = queried.map((_, i) =>
    (results[i]?.vulns || []).map((v) => v?.id).filter((id): id is string =>
      typeof id === "string" && /^[A-Za-z0-9._-]{3,80}$/.test(id)));
  const vulnerableDeps = queried.filter((_, i) => vulnIdsByDep[i].length > 0);

  // Bounded detail fetch for summary/severity of the first few vulns.
  const detailIds = [...new Set(vulnIdsByDep.flat())].slice(0, MAX_OSV_DETAILS);
  const details = new Map<string, string>();
  await Promise.all(detailIds.map(async (id) => {
    try {
      const res = await fetchWithTimeout(fetchFn, `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`,
        { method: "GET" }, timeoutMs);
      if (!res.ok) return;
      const v = JSON.parse((await res.text()).slice(0, 500_000)) as {
        summary?: string; database_specific?: { severity?: string };
        severity?: Array<{ type?: string; score?: string }>;
      };
      const sev = cleanDisplay(v.database_specific?.severity, 20) ||
        cleanDisplay(v.severity?.[0]?.score, 30);
      const summary = cleanDisplay(v.summary, 160);
      if (summary || sev) details.set(id, `${summary}${sev ? ` [${sev}]` : ""}`.trim());
    } catch { /* ID alone is still reported */ }
  }));

  const findings: string[] = [];
  queried.forEach((d, i) => {
    const ids = vulnIdsByDep[i];
    if (!ids.length || findings.length >= 20) return;
    const detail = details.get(ids[0]);
    findings.push(
      `🔴 وابستگی آسیب‌پذیر: ${cleanDisplay(d.name, 100)}@${cleanDisplay(d.version, 40)} (${d.ecosystem}) — ` +
      `${ids.length} مورد شناخته‌شده: ${ids.slice(0, 3).join("، ")}${ids.length > 3 ? "…" : ""}` +
      `${detail ? ` — ${detail}` : ""}`);
  });
  lines.push(
    `📦 OSV.dev: ${queried.length} وابستگی چک شد، ${vulnerableDeps.length} وابستگی آسیب‌پذیری شناخته‌شده دارد ` +
    `(فقط نام/نسخه ارسال شد؛ نسخه مانیفست ممکن است با نسخه نصب‌شده فرق داشته باشد).`);
  if (!vulnerableDeps.length)
    lines.push("✅ در OSV برای نسخه‌های چک‌شده آسیب‌پذیری شناخته‌شده‌ای پیدا نشد (تضمین امنیت نیست).");
  return { status: "ok", lines, findings, queried: queried.length, vulnerable: vulnerableDeps.length };
}

async function dependencyReport(
  manifests: Array<{ name: string; text: string }>, opts: AnalyzeOptions,
): Promise<{ lines: string[]; findings: string[] }> {
  const lines: string[] = [];
  const findings: string[] = [];
  const deps: Dependency[] = [];
  let skipped = 0, unpinned = 0;
  for (const mf of manifests.slice(0, MAX_MANIFESTS)) {
    const parsed = parseManifestDeps(mf.name, mf.text);
    if (!parsed) continue;
    if (parsed.error) { findings.push(`🟡 مانیفست ${mf.name} پارس نشد (JSON/قالب نامعتبر).`); continue; }
    deps.push(...parsed.deps);
    skipped += parsed.skipped;
    unpinned += parsed.unpinned;
    lines.push(`مانیفست ${mf.name}: ${parsed.deps.length} وابستگی با نسخه قابل‌چک`);
  }
  if (unpinned) lines.push(`ℹ️ ${unpinned} وابستگی نسخه دقیق/قابل‌چک نداشت و با OSV چک نشد.`);
  if (skipped) lines.push(`ℹ️ ${skipped} مورد مانیفست رد شد (php/ext، فایل محلی، replace، include و…)`);
  const osv = await queryOsv(deps, opts);
  lines.push(...osv.lines);
  findings.push(...osv.findings);
  return { lines, findings };
}

// ------------------------------------------------------------- ZIP / code
const CODE_CHECKS: Array<[RegExp, string]> = [
  ...SECRET_PATTERNS.map(([re, label]): [RegExp, string] =>
    [re, `🔴 راز هاردکدشده احتمالی: ${label} (مقدار نمایش داده نشد)`]),
  [/(?:api[_-]?key|secret|password|passwd|token)\s*[:=]\s*["'][^"']{8,}["']/i, "🔴 راز/پسورد هاردکدشده احتمالی (مقدار نمایش داده نشد)"],
  [/\beval\s*\(|new Function\s*\(/, "🟠 eval / new Function (اجرای کد پویا)"],
  [/child_process|execSync|spawnSync|os\.system|subprocess\.(?:call|Popen)[^\n]{0,80}shell\s*=\s*True|shell_exec|passthru\s*\(|Runtime\.getRuntime\(\)\.exec/, "🟠 اجرای دستور سیستمی"],
  [/\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]{0,160}(?:\+|\$\{|%s|\.format\()/i, "🟠 کوئری SQL با چسباندن رشته (خطر SQLi)"],
  [/innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML/, "🟡 خروجی HTML بدون sanitize (خطر XSS)"],
  [/md5\s*\(|sha1\s*\(|createHash\(["'](?:md5|sha1)["']\)|hashlib\.(?:md5|sha1)\s*\(/i, "🟡 هش ضعیف MD5/SHA1"],
  [/createCipheriv\s*\(\s*["'](?:des|rc4|aes-\d+-ecb)|Cipher\.getInstance\s*\(\s*["'][^"']*ECB|DESKeySpec/i, "🟠 رمزنگاری ضعیف (DES/RC4/ECB)"],
  [/http:\/\/(?!localhost|127\.0\.0\.1|schemas\.|www\.w3\.org)/, "🟡 آدرس HTTP ناامن"],
  // Deserialization of untrusted data.
  [/\b(?:pickle\.loads?|marshal\.loads?|dill\.loads?|shelve\.open|unserialize\s*\(|ObjectInputStream|readObject\s*\(|BinaryFormatter|Marshal\.load|node-serialize|enableDefaultTyping|activateDefaultTyping|XMLDecoder)\b|yaml\.load\s*\((?![^)\n]{0,80}SafeLoader)|TypeNameHandling\s*[:=]\s*["']?(?:All|Auto)/,
    "🟠 deserialization ناامن احتمالی (pickle/yaml.load/unserialize و…)"],
  // Path traversal: filesystem access fed by request/user input.
  [/(?:readFile|readFileSync|createReadStream|sendFile|send_file|FileInputStream|Files\.readAllBytes|open|include|require)\s*\([^\n;]{0,140}(?:req\.|request\.|params|query|body|input\(|\$_GET|\$_POST|\$_REQUEST|user_?input)|path\.(?:join|resolve)\s*\([^\n;]{0,140}(?:req\.|request\.|params|query|body)/i,
    "🟠 دسترسی فایل با ورودی کاربر (خطر path traversal)"],
  [/\.extractall\s*\(|extractAll\s*\(/, "🟡 استخراج آرشیو بدون بررسی مسیر (خطر Zip Slip)"],
  // SSRF: outbound request to a user-controlled URL.
  [/(?:fetch|axios(?:\.(?:get|post|put|request))?|requests\.(?:get|post|put|request)|urllib\.request\.urlopen|urlopen|https?\.get|curl_exec|file_get_contents)\s*\([^\n;]{0,160}(?:req\.|request\.|params|query|body|input\(|\$_GET|\$_POST|user_?url|target_?url)/i,
    "🟠 درخواست خروجی با URL ورودی کاربر (خطر SSRF)"],
  // JWT misuse.
  [/jwt\.decode\s*\(|verify_signature["']?\s*[:=]\s*False|algorithms?\s*[:=]\s*\[?\s*["']none["']|["']alg["']\s*:\s*["']none["']/i,
    "🟠 JWT بدون verify یا alg=none احتمالی"],
  // CORS wildcard (+ credentials combo is worse).
  [/credentials\s*:\s*true[^\n]{0,100}origin\s*:\s*["']\*["']|origin\s*:\s*["']\*["'][^\n]{0,100}credentials\s*:\s*true/i,
    "🔴 CORS با origin=* و credentials همزمان"],
  [/Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*|origin\s*:\s*["']\*["']|allow_origins\s*=\s*\[\s*["']\*["']|allowedOrigins\s*\(?\s*["']\*["']|@CrossOrigin\([^\n)]{0,80}["']\*["']|\bcors\(\s*\)|\bCORS\(\s*app\s*\)/,
    "🟡 CORS باز (*) احتمالی"],
  // Debug left on.
  [/\bDEBUG\s*[:=]\s*(?:True|true|1)\b|debug["']?\s*:\s*true\b|app\.debug\s*=\s*True|FLASK_DEBUG\s*[:=]\s*["']?1|APP_DEBUG\s*=\s*true|setDebug\s*\(\s*true/,
    "🟠 حالت debug فعال (DEBUG=true)"],
  // TLS verification disabled.
  [/verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*["']?0/i,
    "🟠 غیرفعال‌کردن بررسی گواهی TLS"],
  // XXE-prone XML parsing.
  [/DocumentBuilderFactory|XMLReaderFactory|simplexml_load|resolve_entities\s*=\s*True|libxml_disable_entity_loader\s*\(\s*false/i,
    "🟡 پارس XML بدون سخت‌سازی احتمالی (خطر XXE)"],
  [/TODO|FIXME|XXX/, "ℹ️ TODO/FIXME باقی‌مانده"],
];
const TEXT_EXT = /\.(py|js|ts|tsx|jsx|php|java|kt|go|rs|c|cpp|cs|rb|json|ya?ml|toml|ini|conf|cfg|properties|xml|gradle|mod|env|txt|md|sh|sql|html)$/i;
const VENDORED = /(^|\/)(node_modules|vendor|\.venv|venv|__pycache__|\.git)\//;

function isTextEntry(name: string): boolean {
  const base = (name.split("/").pop() || "").toLowerCase();
  return TEXT_EXT.test(name) || base === ".env" || base === "dockerfile" || base === "requirements.txt";
}

export async function analyzeArchiveOrCode(
  buf: Uint8Array, name: string, opts: AnalyzeOptions = {},
): Promise<FileReport> {
  const isZip = buf.length > 4 && buf[0] === 0x50 && buf[1] === 0x4b;
  const findings: string[] = [];
  if (!isZip) {
    const text = new TextDecoder().decode(buf.subarray(0, 500_000));
    const lines = [`📄 تحلیل فایل: ${name}`, `خطوط: ${text.split("\n").length}`];
    if (/(^|\/)\.env$/.test(name)) findings.push("🔴 فایل .env است؛ رازها را منتشر نکن (مقدارها نمایش داده نشد).");
    for (const [re, label] of CODE_CHECKS) if (re.test(text)) findings.push(label);
    if (isManifestName(name)) {
      const dep = await dependencyReport([{ name, text }], opts);
      lines.push(...dep.lines);
      findings.push(...dep.findings);
    }
    if (!findings.length) findings.push("✅ در بررسی استاتیک سریع مورد مشکوکی دیده نشد.");
    return { title: "code", lines, findings: finishFindings(findings) };
  }

  const entries = parseZipEntries(buf).filter((e) => !e.name.endsWith("/"));
  const lines = [`📦 تحلیل آرشیو: ${name}`, `فایل‌ها: ${entries.length}`];
  const exts = new Map<string, number>();
  for (const e of entries) { const ext = (e.name.split(".").pop() || "").toLowerCase(); exts.set(ext, (exts.get(ext) || 0) + 1); }
  lines.push(`انواع: ${[...exts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10).map(([k, v]) => `${k}:${v}`).join("، ")}`);
  lines.push(`ساختار:\n${entries.slice(0, 25).map((e) => `• ${e.name}`).join("\n")}${entries.length > 25 ? `\n… و ${entries.length - 25} فایل دیگر` : ""}`);
  const totalSize = entries.reduce((a, e) => a + e.size, 0);
  const totalCompressed = entries.reduce((a, e) => a + e.compressedSize, 0);
  lines.push(`حجم بازشده: ${(totalSize / 1024).toFixed(0)}KB`);
  if (totalSize > 20_000_000 && totalCompressed > 0 && totalSize / totalCompressed > 50)
    findings.push("🟡 نسبت فشرده‌سازی خیلی بالا؛ احتمال zip bomb — قبل از استخراج سقف حجم بگذار.");

  // Structural / archive-level findings.
  const traversal = entries.filter((e) =>
    e.name.startsWith("/") || /^[a-zA-Z]:[\\/]/.test(e.name) || e.name.split("/").includes(".."));
  if (traversal.length)
    findings.push(`🔴 مسیر خطرناک داخل آرشیو (Zip Slip): ${traversal.slice(0, 3).map((e) => e.name).join("، ")}${traversal.length > 3 ? ` و ${traversal.length - 3} مورد دیگر` : ""}`);
  const symlinks = entries.filter((e) => ((e.externalAttrs >>> 16) & 0o170000) === 0o120000);
  if (symlinks.length) findings.push(`🟠 ${symlinks.length} لینک سمبولیک داخل آرشیو است؛ هنگام استخراج مقصدشان را بررسی کن.`);
  const dupNames = entries.length - new Set(entries.map((e) => e.name)).size;
  if (dupNames) lines.push(`ℹ️ ${dupNames} نام فایل تکراری داخل آرشیو هست.`);
  if (entries.some((e) => /(^|\/)\.env$/.test(e.name))) findings.push("🔴 فایل .env داخل آرشیو است؛ رازها را منتشر نکن.");
  if (entries.some((e) => /(^|\/)(id_rsa|id_ed25519)$/i.test(e.name) || /\.(pem|key|keystore|jks|p12|pfx)$/i.test(e.name)))
    findings.push("🔴 کلید خصوصی/keystore احتمالی داخل آرشیو است.");
  if (entries.some((e) => /(^|\/)(\.aws\/credentials|credentials\.json|service[-_]?account[^/]*\.json|\.npmrc|\.pypirc)$/i.test(e.name)))
    findings.push("🟠 فایل credential احتمالی داخل آرشیو است (مقدارها نمایش داده نشد).");
  if (entries.some((e) => /(^|\/)\.git\//.test(e.name)))
    findings.push("🟠 پوشه .git داخل آرشیو است؛ تاریخچه و رازهای قدیمی ممکن است لو برود.");
  const executables = entries.filter((e) => /\.(exe|dll|so|dylib|bat|ps1)$/i.test(e.name));
  if (executables.length) lines.push(`فایل اجرایی/باینری: ${executables.length}`);
  const lockfiles = entries.map((e) => e.name.split("/").pop() || "")
    .filter((b) => /^(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|composer\.lock|go\.sum|Pipfile\.lock)$/.test(b));
  if (lockfiles.length)
    lines.push(`لاک‌فایل: ${[...new Set(lockfiles)].join("، ")} (نسخه دقیق نصب‌شده آنجاست؛ OSV با نسخه مانیفست چک شد)`);
  const vendored = entries.filter((e) => VENDORED.test(e.name)).length;
  if (vendored) lines.push(`ℹ️ ${vendored} فایل vendored (node_modules/vendor/.git و…) از اسکن کد کنار گذاشته شد.`);

  // Code scan: manifests first so the cap cannot starve dependency parsing.
  const scanOrder = [...entries].sort((a, b) =>
    Number(isManifestName(b.name)) - Number(isManifestName(a.name)));
  const byLabel = new Map<string, { files: string[]; count: number }>();
  const manifests: Array<{ name: string; text: string }> = [];
  let scanned = 0, scannedBytes = 0;
  for (const e of scanOrder) {
    if (VENDORED.test(e.name) || !isTextEntry(e.name)) continue;
    const isManifest = isManifestName(e.name) && manifests.length < MAX_MANIFESTS;
    if (!isManifest && (scanned >= MAX_CODE_FILES || scannedBytes >= MAX_CODE_BYTES)) continue;
    if (e.size > 500_000) continue;
    const data = await readEntry(buf, e, 500_000);
    if (!data) continue;
    const text = new TextDecoder().decode(data);
    if (isManifest) manifests.push({ name: e.name, text });
    if (scanned < MAX_CODE_FILES && e.size <= 300_000) {
      scanned++;
      scannedBytes += data.length;
      for (const [re, label] of CODE_CHECKS) {
        if (!re.test(text)) continue;
        const rec = byLabel.get(label) || { files: [], count: 0 };
        rec.count++;
        if (rec.files.length < 3) rec.files.push(e.name);
        byLabel.set(label, rec);
      }
    }
  }
  for (const [label, rec] of byLabel)
    findings.push(`${label} — ${rec.files.join("، ")}${rec.count > rec.files.length ? ` و ${rec.count - rec.files.length} فایل دیگر` : ""}`);
  lines.push(`فایل متنی اسکن‌شده: ${scanned}`);

  if (manifests.length) {
    const dep = await dependencyReport(manifests, opts);
    lines.push(...dep.lines);
    findings.push(...dep.findings);
  }

  if (!findings.length) findings.push("✅ در بررسی استاتیک سریع مورد مشکوکی دیده نشد.");
  lines.push("ℹ️ کد اجرا نشد؛ تست و بیلد نیازمند runner ایزوله است.");
  return { title: "archive", lines, findings: finishFindings(findings) };
}

export function reportText(r: FileReport): string {
  return [...r.lines, "", "یافته‌ها:", ...r.findings.map((f) => `• ${f}`)].join("\n");
}
