import { test } from "node:test";
import assert from "node:assert/strict";
import {
  analyzeApk, analyzeArchiveOrCode, reportText, extractStrings, readEntry,
  parseManifestDeps, queryOsv, detectTrackers, scanStringsForSecrets,
} from "../src/telegram/analyze.ts";

// Stored (uncompressed) ZIP builder; extAttrs lets us forge symlink entries.
function storedZip(files: Array<[string, string] | [string, string, number]>): Uint8Array {
  const enc = new TextEncoder(); const chunks: number[] = []; const central: number[] = [];
  const u16 = (n: number) => [n & 255, (n >> 8) & 255];
  const u32 = (n: number) => [n & 255, (n >> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];
  for (const [name, content, extAttrs = 0] of files) {
    const nb = enc.encode(name), cb = enc.encode(content), off = chunks.length;
    chunks.push(...u32(0x04034b50), ...u16(20), ...u16(0), ...u16(0), ...u16(0), ...u16(0), ...u32(0), ...u32(cb.length), ...u32(cb.length), ...u16(nb.length), ...u16(0), ...nb, ...cb);
    central.push(...u32(0x02014b50), ...u16(20), ...u16(20), ...u16(0), ...u16(0), ...u16(0), ...u16(0), ...u32(0), ...u32(cb.length), ...u32(cb.length), ...u16(nb.length), ...u16(0), ...u16(0), ...u16(0), ...u16(0), ...u32(extAttrs), ...u32(off), ...nb);
  }
  const cdOff = chunks.length;
  chunks.push(...central, ...u32(0x06054b50), ...u16(0), ...u16(0), ...u16(files.length), ...u16(files.length), ...u32(central.length), ...u32(cdOff), ...u16(0));
  return new Uint8Array(chunks);
}

const FAKE_AWS = "AKIA" + "IOSFODNN7EXAMPLE"; // AWS docs example key shape
const FAKE_GOOGLE = "AIza" + "SyA-1234567890abcdefghijklmnopqrstu"; // 35 chars after prefix
const FAKE_TOKEN = "tok_live_9f8e7d6c5b4a3210fedcba";

test("apk: text manifest exported/debug/cleartext/backup + dex secrets/trackers/crypto/webview, values redacted", async () => {
  const manifest = `<?xml version="1.0"?>
<manifest package="com.example.app">
  <uses-permission android:name="android.permission.CAMERA"/>
  <application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter><action android:name="android.intent.action.MAIN"/>
      <category android:name="android.intent.category.BROWSABLE"/></intent-filter>
    </activity>
    <service android:name=".SyncService" android:exported="true"/>
    <receiver android:name=".BootReceiver"><intent-filter><action android:name="android.intent.action.BOOT_COMPLETED"/></intent-filter></receiver>
    <provider android:name=".DataProvider" android:exported="false"/>
  </application>
</manifest>`;
  const dex = [
    "Lcom/google/firebase/analytics/FirebaseAnalytics;", "Lcom/appsflyer/AppsFlyerLib;",
    "setJavaScriptEnabled", "addJavascriptInterface", "setAllowUniversalAccessFromFileURLs", "loadUrl",
    "AES/ECB/PKCS5Padding", "MD5", "DES", "X509TrustManager", "checkServerTrusted",
    FAKE_AWS, FAKE_GOOGLE, `https://api.example.com/v1?api_key=${FAKE_TOKEN}`,
    "http://insecure.example.com/data", "DexClassLoader",
  ].join("\x00");
  const apk = storedZip([
    ["AndroidManifest.xml", manifest], ["classes.dex", dex],
    ["META-INF/CERT.RSA", "x"], ["lib/arm64-v8a/libflutter.so", "x"],
    ["assets/google-services.json", "{}"],
  ]);
  const r = reportText(await analyzeApk(apk, "app.apk"));
  assert.match(r, /پکیج: com\.example\.app/);
  assert.match(r, /debuggable=true/);
  assert.match(r, /allowBackup=true/);
  assert.match(r, /usesCleartextTraffic=true/);
  assert.match(r, /کامپوننت exported: activity:\.MainActivity، service:\.SyncService/);
  assert.match(r, /intent-filter بدون exported صریح.*BootReceiver/);
  assert.match(r, /BROWSABLE/);
  assert.match(r, /مجوزهای حساس: CAMERA/);
  assert.match(r, /Flutter/);
  assert.match(r, /Firebase\/Crashlytics/);
  assert.match(r, /AppsFlyer/);
  assert.match(r, /کلید دسترسی AWS \(1 مورد؛ مقدار نمایش داده نشد\)/);
  assert.match(r, /کلید API گوگل/);
  assert.match(r, /توکن در query آدرس/);
  assert.match(r, /ECB/);
  assert.match(r, /هش ضعیف.*MD5/);
  assert.match(r, /رمزنگاری ضعیف.*DES/);
  assert.match(r, /TrustManager\/HostnameVerifier/);
  assert.match(r, /addJavascriptInterface/);
  assert.match(r, /setJavaScriptEnabled/);
  assert.match(r, /setAllowUniversalAccessFromFileURLs/);
  assert.match(r, /HTTP ناامن/);
  assert.match(r, /DexClassLoader/);
  // No secret values, no token-bearing query strings anywhere in the report.
  assert.ok(!r.includes(FAKE_AWS), "aws key leaked");
  assert.ok(!r.includes(FAKE_GOOGLE), "google key leaked");
  assert.ok(!r.includes(FAKE_TOKEN), "url token leaked");
  assert.ok(!r.includes("api_key="), "query string leaked");
});

test("apk: binary-manifest strings give hints, not invented boolean values", async () => {
  const manifest = [
    "com.example.app", "android.permission.INTERNET", "activity", "service", "exported",
    "debuggable", "usesCleartextTraffic", "com.example.app.MainActivity",
    "android.intent.category.BROWSABLE",
  ].join("\x00");
  const apk = storedZip([["AndroidManifest.xml", manifest], ["classes.dex", "hello world strings"], ["META-INF/CERT.RSA", "x"]]);
  const r = reportText(await analyzeApk(apk, "app.apk"));
  assert.match(r, /ویژگی debuggable در مانیفست هست/);
  assert.match(r, /ویژگی usesCleartextTraffic در مانیفست هست/);
  assert.match(r, /allowBackup در مانیفست دیده نشد/);
  assert.match(r, /exported.*نامزدها.*com\.example\.app\.MainActivity/);
  assert.ok(!r.includes("debuggable=true"), "must not invent AXML boolean value");
});

test("helpers: trackers via slash descriptors, secrets label+count only, bounded strings, corrupt entry", async () => {
  assert.deepEqual(detectTrackers(["Lio/sentry/android/core/SentryAndroid;", "Lcom/mixpanel/android/MixpanelAPI;"]).sort(),
    ["Mixpanel", "Sentry"]);
  const secrets = scanStringsForSecrets([FAKE_AWS, FAKE_AWS, "nothing here"]);
  assert.deepEqual(secrets, [{ label: "کلید دسترسی AWS", count: 2 }]);
  const many = new TextEncoder().encode(Array.from({ length: 5000 }, (_, i) => `str${i}`).join("\x00"));
  assert.ok(extractStrings(many, 4, 100).length <= 100);
  const buf = storedZip([["a.txt", "hello"]]);
  assert.equal(await readEntry(buf, { name: "x", method: 0, compressedSize: 1, size: 1, localOffset: 99999, externalAttrs: 0 }), null);
});

test("zip/code: deserialization, traversal, SSRF, JWT, CORS, debug, TLS, zip-slip, symlink, .git", async () => {
  const zip = storedZip([
    ["app.py", "import pickle, yaml\npickle.loads(data)\nyaml.load(text)\nDEBUG = True\nrequests.get(url, verify=False)\njwt.decode(t, options={'verify_signature': False})"],
    ["server.js", "app.use(cors({origin: '*', credentials: true}));\nfetch(req.query.url);\nfs.readFile(req.params.name);\nconst x = jwt.decode(token);"],
    ["web.php", "<?php unserialize($_POST['d']); header('Access-Control-Allow-Origin: *');"],
    ["../evil.sh", "echo pwned"],
    [".git/config", "[core]"],
    ["link", "/etc/passwd", (0o120777 << 16) >>> 0],
    ["node_modules/evil/index.js", "eval(x)"],
  ]);
  const r = reportText(await analyzeArchiveOrCode(zip, "proj.zip", { osv: false }));
  assert.match(r, /deserialization ناامن/);
  assert.match(r, /path traversal/);
  assert.match(r, /SSRF/);
  assert.match(r, /JWT بدون verify/);
  assert.match(r, /CORS با origin=\* و credentials/);
  assert.match(r, /CORS باز/);
  assert.match(r, /debug فعال/);
  assert.match(r, /بررسی گواهی TLS/);
  assert.match(r, /Zip Slip.*\.\.\/evil\.sh/);
  assert.match(r, /لینک سمبولیک/);
  assert.match(r, /\.git داخل آرشیو/);
  assert.match(r, /vendored/);
  assert.ok(!r.includes("eval / new Function"), "vendored code must not be scanned");
});

test("zip/code: clean code does not trip the new checks", async () => {
  const zip = storedZip([
    ["app.js", "const r = await fetch('https://api.example.com/v1');\nconst p = jwt.verify(token, key, {algorithms: ['RS256']});\napp.use(cors({origin: 'https://example.com'}));"],
    ["app.py", "DEBUG = False\ndata = yaml.safe_load(text)\nrequests.get('https://example.com', verify=True)"],
  ]);
  const r = reportText(await analyzeArchiveOrCode(zip, "clean.zip", { osv: false }));
  assert.match(r, /مورد مشکوکی دیده نشد/);
});

test("manifest parsers: package.json / requirements.txt / composer.json / go.mod", () => {
  const npm = parseManifestDeps("package.json", JSON.stringify({
    dependencies: { express: "^4.18.2", "@scope/pkg": "~1.2.3", local: "file:../x", any: "*" },
    devDependencies: { typescript: "5.4.0" },
  }))!;
  assert.deepEqual(npm.deps.map((d) => `${d.name}@${d.version}:${d.ecosystem}`),
    ["express@4.18.2:npm", "@scope/pkg@1.2.3:npm", "typescript@5.4.0:npm"]);
  assert.equal(npm.unpinned, 2);

  const py = parseManifestDeps("requirements.txt",
    "# comment\ndjango==4.2.1\nrequests[security]>=2.31\nflask~=3.0.2\n-r other.txt\nuvicorn\n")!;
  assert.deepEqual(py.deps.map((d) => `${d.name}@${d.version}:${d.ecosystem}`),
    ["django@4.2.1:PyPI", "flask@3.0.2:PyPI"]);
  assert.equal(py.unpinned, 2); // >= range + bare name are not queried
  assert.equal(py.skipped, 1);

  const php = parseManifestDeps("composer.json", JSON.stringify({
    require: { php: "^8.1", "ext-json": "*", "laravel/framework": "^10.0", "vendor/dev": "dev-main" },
  }))!;
  assert.deepEqual(php.deps.map((d) => `${d.name}@${d.version}:${d.ecosystem}`),
    ["laravel/framework@10.0:Packagist"]);
  assert.equal(php.skipped, 2);
  assert.equal(php.unpinned, 1);

  const go = parseManifestDeps("go.mod",
    "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/pkg/errors v0.9.1\n\tgolang.org/x/net v0.17.0 // indirect\n)\nrequire github.com/single/dep v1.0.0\nreplace golang.org/x/net => ./local\n")!;
  assert.deepEqual(go.deps.map((d) => `${d.name}@${d.version}:${d.ecosystem}`),
    ["github.com/pkg/errors@0.9.1:Go", "github.com/single/dep@1.0.0:Go"]);
  assert.equal(go.skipped, 1); // replaced module not queried as-is

  assert.equal(parseManifestDeps("package.json", "{not json")!.error, true);
  assert.equal(parseManifestDeps("random.txt", "x"), null);
});

function fakeOsvFetch(calls: Array<{ url: string; body?: string }>) {
  return async (url: string, init?: { body?: string }) => {
    calls.push({ url: String(url), body: init?.body });
    if (String(url).endsWith("/v1/querybatch")) {
      const queries = JSON.parse(init!.body!).queries as Array<{ package: { name: string } }>;
      return Response.json({
        results: queries.map((q) => q.package.name === "express"
          ? { vulns: [{ id: "GHSA-xxxx-yyyy-zzzz" }] } : {}),
      });
    }
    return Response.json({ summary: "Prototype pollution in express", database_specific: { severity: "HIGH" } });
  };
}

test("osv: batch lookup sends only name/version/ecosystem, reports id+summary+severity", async () => {
  const calls: Array<{ url: string; body?: string }> = [];
  const zip = storedZip([
    ["package.json", JSON.stringify({ dependencies: { express: "^4.18.2", lodash: "4.17.21" } })],
    ["src/index.js", `const k = "${FAKE_AWS}";`],
  ]);
  const r = reportText(await analyzeArchiveOrCode(zip, "proj.zip",
    { fetchFn: fakeOsvFetch(calls) as never }));
  assert.match(r, /وابستگی آسیب‌پذیر: express@4\.18\.2 \(npm\) — 1 مورد شناخته‌شده: GHSA-xxxx-yyyy-zzzz/);
  assert.match(r, /Prototype pollution in express \[HIGH\]/);
  assert.match(r, /OSV\.dev: 2 وابستگی چک شد، 1 وابستگی/);
  assert.equal(calls.filter((c) => c.url.endsWith("/v1/querybatch")).length, 1);
  const sent = JSON.parse(calls[0].body!);
  assert.deepEqual(sent.queries[0], { package: { name: "express", ecosystem: "npm" }, version: "4.18.2" });
  assert.ok(!JSON.stringify(calls).includes(FAKE_AWS), "file contents must never be sent to OSV");
  assert.ok(!r.includes(FAKE_AWS), "secret value leaked into report");
});

test("osv: offline + timeout fall back honestly; disabled never calls fetch; single manifest file", async () => {
  const deps = [{ name: "express", version: "4.18.2", ecosystem: "npm", manifest: "package.json" }];
  const offline = await queryOsv(deps, { fetchFn: (async () => { throw new TypeError("fetch failed"); }) as never });
  assert.equal(offline.status, "offline");
  assert.match(offline.lines.join("\n"), /انجام نشد \(آفلاین/);
  assert.match(offline.findings.join("\n"), /تأیید نشده/);

  const hanging = await queryOsv(deps, {
    fetchFn: (() => new Promise(() => {})) as never, osvTimeoutMs: 30,
  });
  assert.equal(hanging.status, "offline");

  let called = false;
  const disabled = await queryOsv(deps, {
    osv: false, fetchFn: (async () => { called = true; return Response.json({}); }) as never,
  });
  assert.equal(disabled.status, "disabled");
  assert.equal(called, false);

  const calls: Array<{ url: string; body?: string }> = [];
  const single = reportText(await analyzeArchiveOrCode(
    new TextEncoder().encode("django==4.2.1\nrequests>=2.31\n"), "requirements.txt",
    { fetchFn: fakeOsvFetch(calls) as never }));
  assert.match(single, /مانیفست requirements\.txt: 1 وابستگی/);
  assert.match(single, /1 وابستگی نسخه دقیق\/قابل‌چک نداشت/);
  assert.match(single, /OSV\.dev: 1 وابستگی چک شد، 0 وابستگی/);
});

test("zip: deflated entries inflate; lying size header cannot expand past cap", async () => {
  const { deflateRawSync } = await import("node:zlib");
  const { parseZipEntries } = await import("../src/telegram/analyze.ts");
  const enc = new TextEncoder();
  const u16 = (n: number) => [n & 255, (n >> 8) & 255];
  const u32 = (n: number) => [n & 255, (n >> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];
  const build = (name: string, content: string, declaredSize: number) => {
    const nb = enc.encode(name), comp = deflateRawSync(enc.encode(content));
    const local = [...u32(0x04034b50), ...u16(20), ...u16(0), ...u16(8), ...u16(0), ...u16(0), ...u32(0),
      ...u32(comp.length), ...u32(declaredSize), ...u16(nb.length), ...u16(0), ...nb, ...comp];
    const central = [...u32(0x02014b50), ...u16(20), ...u16(20), ...u16(0), ...u16(8), ...u16(0), ...u16(0), ...u32(0),
      ...u32(comp.length), ...u32(declaredSize), ...u16(nb.length), ...u16(0), ...u16(0), ...u16(0), ...u16(0),
      ...u32(0), ...u32(0), ...nb];
    return new Uint8Array([...local, ...central, ...u32(0x06054b50), ...u16(0), ...u16(0), ...u16(1), ...u16(1),
      ...u32(central.length), ...u32(local.length), ...u16(0)]);
  };
  const code = "eval(x); // " + "a".repeat(500);
  const okZip = build("app.js", code, code.length);
  const r = reportText(await analyzeArchiveOrCode(okZip, "deflated.zip", { osv: false }));
  assert.match(r, /eval \/ new Function/);

  const bomb = build("big.txt", "A".repeat(200_000), 10); // header lies about size
  const [entry] = parseZipEntries(bomb);
  assert.equal(await readEntry(bomb, entry, 1000), null);
});

test("osv: query count is capped", async () => {
  const deps = Array.from({ length: 80 }, (_, i) =>
    ({ name: `pkg-${i}`, version: "1.0.0", ecosystem: "npm", manifest: "package.json" }));
  let sentCount = 0;
  const res = await queryOsv(deps, {
    fetchFn: (async (_url: string, init?: { body?: string }) => {
      sentCount = JSON.parse(init!.body!).queries.length;
      return Response.json({ results: Array.from({ length: sentCount }, () => ({})) });
    }) as never,
  });
  assert.equal(sentCount, 60);
  assert.equal(res.queried, 60);
  assert.match(res.lines.join("\n"), /60 تای اول/);
});
