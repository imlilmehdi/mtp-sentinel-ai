// Unit/integration tests with a MOCK executor (no real scanners, no network).
// A few python/node tests use the real executor locally.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { createApp, timingSafeSecretEqual } from "../src/app.js";
import { isPrivateOrReservedIp, validatePorts, validateRelativePath } from "../src/validate.js";
import { buildCommand } from "../src/tools.js";

const SECRET = "test-secret-that-is-at-least-32-chars-long!!";
const b64 = (s) => Buffer.from(s).toString("base64");

// Fake DNS: example.com is public, evil.example.com rebinds to RFC1918.
const resolver = async (host) => {
  if (host === "evil.example.com") return ["10.0.0.5"];
  if (host === "mixed.example.com") return ["93.184.216.34", "192.168.1.1"];
  return ["93.184.216.34"];
};

async function startApp(t, opts = {}) {
  const workspaceRoot = await fs.mkdtemp(path.join(os.tmpdir(), "runner-test-"));
  const calls = [];
  const auditRecords = [];
  const exec = opts.exec ?? (async (cmd, args, execOpts) => {
    calls.push({ cmd, args, opts: execOpts });
    if (opts.onExec) await opts.onExec(cmd, args, execOpts);
    return { exitCode: 0, signal: null, stdout: "mock-output", stderr: "", truncated: false, timedOut: false, durationMs: 5, spawnError: false };
  });
  const server = createApp({
    secret: SECRET, exec, resolver, workspaceRoot,
    audit: (r) => auditRecords.push(r),
    ...opts.app,
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    server.close();
    await fs.rm(workspaceRoot, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const run = async (body, headers = {}) => {
    const res = await fetch(`${base}/run`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${SECRET}`, ...headers },
      body: typeof body === "string" ? body : JSON.stringify(body),
    });
    return { status: res.status, json: await res.json().catch(() => ({})) };
  };
  return { base, run, calls, auditRecords, workspaceRoot };
}

// ---------- validate.js units ----------

test("isPrivateOrReservedIp covers v4, v6, mapped, metadata, CGNAT", () => {
  for (const ip of ["10.0.0.1", "172.16.0.1", "172.31.255.1", "192.168.0.1", "127.0.0.1",
    "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "192.0.2.1", "198.18.0.1",
    "::1", "::", "fe80::1", "fd00::1", "fc00::1", "ff02::1", "2001:db8::1",
    "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a9fe:a9fe", "not-an-ip"]) {
    assert.equal(isPrivateOrReservedIp(ip), true, ip);
  }
  for (const ip of ["93.184.216.34", "8.8.8.8", "172.32.0.1", "2606:2800:220:1:248:1893:25c8:1946"]) {
    assert.equal(isPrivateOrReservedIp(ip), false, ip);
  }
});

test("validatePorts and validateRelativePath", () => {
  assert.equal(validatePorts(undefined), "80,443");
  assert.equal(validatePorts([22, 80]), "22,80");
  assert.equal(validatePorts("8000-8010,443"), "8000-8010,443");
  assert.throws(() => validatePorts("0"), /out of range/);
  assert.throws(() => validatePorts("1-200"), /too many/);
  assert.throws(() => validatePorts("80;rm -rf /"), /invalid port/);
  assert.equal(validateRelativePath("src/main.py"), "src/main.py");
  assert.throws(() => validateRelativePath("../etc/passwd"), /traversal/);
  assert.throws(() => validateRelativePath("/etc/passwd"), /absolute/);
  assert.throws(() => validateRelativePath("a\\b"), /invalid/);
});

test("timingSafeSecretEqual", () => {
  assert.equal(timingSafeSecretEqual(SECRET, SECRET), true);
  assert.equal(timingSafeSecretEqual("wrong", SECRET), false);
  assert.equal(timingSafeSecretEqual(SECRET, ""), false);
  assert.equal(timingSafeSecretEqual(undefined, SECRET), false);
});

test("buildCommand never passes client flags through (nuclei/nmap)", () => {
  const nmap = buildCommand("nmap", { profile: "service" },
    { workspace: "/tmp/ws", timeoutSec: 60, normalized: { host: "example.com", ports: "80" } });
  assert.ok(!nmap.args.some((a) => a.includes("--script")));
  assert.equal(nmap.args.at(-1), "example.com");
  assert.throws(() => buildCommand("nuclei", { template: "../../etc" },
    { workspace: "/tmp/ws", timeoutSec: 60, normalized: { url: "https://example.com/" } }), /template/);
  assert.throws(() => buildCommand("sh", {}, { workspace: "/tmp/ws", timeoutSec: 1 }), /unknown tool/);
});

// ---------- API: auth / health / tools ----------

test("health is public-minimal, tools requires auth", async (t) => {
  const { base } = await startApp(t);
  const health = await fetch(`${base}/health`);
  assert.equal(health.status, 200);
  assert.deepEqual(await health.json(), { ok: true, service: "mtp-runner" });

  assert.equal((await fetch(`${base}/tools`)).status, 401);
  assert.equal((await fetch(`${base}/tools`, { headers: { authorization: "Bearer wrong" } })).status, 401);
  const ok = await fetch(`${base}/tools`, { headers: { authorization: `Bearer ${SECRET}` } });
  assert.equal(ok.status, 200);
  const names = (await ok.json()).tools.map((x) => x.name);
  assert.deepEqual(names.sort(), ["apktool", "jadx", "nikto", "nmap", "node", "nuclei",
    "playwright-screenshot", "python", "semgrep", "trivy"]);
});

test("missing secret fails closed with 503", async (t) => {
  const server = createApp({ secret: "", audit: () => {} });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => server.close());
  const res = await fetch(`http://127.0.0.1:${server.address().port}/tools`,
    { headers: { authorization: "Bearer anything" } });
  assert.equal(res.status, 503);
});

// ---------- API: allowlist enforcement ----------

test("unknown tool, arbitrary shell and extra fields are rejected", async (t) => {
  const { run, calls } = await startApp(t);
  assert.equal((await run({ tool: "sh", code: "id" })).status, 400);
  assert.equal((await run({ tool: "bash", args: ["-c", "id"] })).status, 400);
  assert.equal((await run({ tool: "nmap", target: "example.com", args: ["--script=vuln"] })).status, 400);
  assert.equal((await run({ tool: "python", code: "print(1)", env: { X: "y" } })).status, 400);
  assert.equal(calls.length, 0);
});

test("nmap: fixed flags, single public host only", async (t) => {
  const { run, calls } = await startApp(t);
  const ok = await run({ tool: "nmap", target: "example.com", ports: "80,443" });
  assert.equal(ok.status, 200);
  assert.equal(calls[0].cmd, "nmap");
  assert.deepEqual(calls[0].args.slice(0, 3), ["-sT", "-Pn", "--open"]);
  assert.equal(calls[0].args.at(-1), "example.com");

  assert.equal((await run({ tool: "nmap", target: "10.0.0.1" })).status, 400);
  assert.equal((await run({ tool: "nmap", target: "example.com/24" })).status, 400);
  assert.equal((await run({ tool: "nmap", target: "evil.example.com" })).status, 400); // DNS -> private
  assert.equal((await run({ tool: "nmap", target: "localhost" })).status, 400);
  assert.equal((await run({ tool: "nmap", target: "example.com", ports: "1-1000" })).status, 400);
  assert.equal((await run({ tool: "nmap", target: "example.com", profile: "aggressive" })).status, 400);
});

test("url tools: SSRF, credentials, scheme and DNS-rebinding blocked", async (t) => {
  const { run } = await startApp(t);
  for (const url of ["http://127.0.0.1/admin", "http://169.254.169.254/latest/meta-data/",
    "https://user:pass@example.com/", "file:///etc/passwd", "gopher://example.com/",
    "https://evil.example.com/", "https://mixed.example.com/", "https://localhost/"]) {
    assert.equal((await run({ tool: "nikto", url })).status, 400, url);
  }
  assert.equal((await run({ tool: "nikto", url: "https://example.com/", tuning: "1;id" })).status, 400);
  const ok = await run({ tool: "nikto", url: "https://example.com/", tuning: "123" });
  assert.equal(ok.status, 200);
});

test("nuclei: allowlisted templates, rate limit, no interactsh/redirects", async (t) => {
  const { run, calls } = await startApp(t);
  assert.equal((await run({ tool: "nuclei", url: "https://example.com/", template: "/etc/passwd" })).status, 400);
  assert.equal((await run({ tool: "nuclei", url: "https://example.com/", severity: "critical,unknown" })).status, 400);
  const ok = await run({ tool: "nuclei", url: "https://example.com/", template: "exposures" });
  assert.equal(ok.status, 200);
  const args = calls.at(-1).args;
  assert.ok(args.includes("http/exposures/"));
  assert.ok(args.includes("-no-interactsh") && args.includes("-disable-redirects"));
  assert.equal(args[args.indexOf("-rate-limit") + 1], "20");
});

test("semgrep/trivy: files required, traversal rejected, workspace cleaned up", async (t) => {
  let seenWorkspace;
  let fileExistedDuringRun = false;
  const { run } = await startApp(t, {
    onExec: async (cmd, args, opts) => {
      seenWorkspace = opts.cwd;
      fileExistedDuringRun = await fs.stat(path.join(opts.cwd, "src/app.py")).then(() => true, () => false);
      assert.ok(args.includes(opts.cwd), "tool receives the job workspace");
      assert.equal(opts.env.RUNNER_AUTH_SECRET, undefined, "secret must not leak to child env");
    },
  });
  assert.equal((await run({ tool: "semgrep" })).status, 400);
  assert.equal((await run({ tool: "trivy", files: [{ path: "../evil", contentBase64: b64("x") }] })).status, 400);
  assert.equal((await run({ tool: "semgrep", config: "p/evil", files: [{ path: "a.py", contentBase64: b64("x") }] })).status, 400);

  const ok = await run({ tool: "semgrep", files: [{ path: "src/app.py", contentBase64: b64("print(1)") }] });
  assert.equal(ok.status, 200);
  assert.equal(fileExistedDuringRun, true);
  await assert.rejects(fs.stat(seenWorkspace), /ENOENT/, "workspace must be deleted after the job");
});

test("jadx/apktool: exactly one apk, listing artifact returned", async (t) => {
  const { run, calls } = await startApp(t, {
    onExec: async (cmd, args) => {
      const outDir = cmd === "jadx" ? args[args.indexOf("-d") + 1] : args[args.indexOf("-o") + 1];
      await fs.mkdir(path.join(outDir, "sources"), { recursive: true });
      await fs.writeFile(path.join(outDir, "sources/Main.java"), "class Main {}");
    },
  });
  assert.equal((await run({ tool: "jadx", files: [{ path: "a.zip", contentBase64: b64("x") }] })).status, 400);
  const ok = await run({ tool: "jadx", files: [{ path: "app.apk", contentBase64: b64("PK-fake") }] });
  assert.equal(ok.status, 200);
  assert.deepEqual(ok.json.artifact.files, ["sources/Main.java"]);
  assert.equal(calls.at(-1).cmd, "jadx");

  const ok2 = await run({ tool: "apktool", noSrc: true, files: [{ path: "app.apk", contentBase64: b64("PK") }] });
  assert.equal(ok2.status, 200);
  assert.ok(calls.at(-1).args.includes("--no-src"));
});

test("playwright-screenshot: fixed script argv + PNG artifact", async (t) => {
  const { run, calls } = await startApp(t, {
    onExec: async (cmd, args) => { await fs.writeFile(args[2], Buffer.from([0x89, 0x50, 0x4e, 0x47])); },
  });
  assert.equal((await run({ tool: "playwright-screenshot", url: "https://example.com/", width: 99999 })).status, 400);
  const ok = await run({ tool: "playwright-screenshot", url: "https://example.com/", width: 800, height: 600 });
  assert.equal(ok.status, 200);
  assert.equal(ok.json.artifact.contentType, "image/png");
  assert.equal(Buffer.from(ok.json.artifact.contentBase64, "base64")[1], 0x50);
  assert.ok(calls.at(-1).args[0].endsWith("screenshot.mjs"));
});

test("timeoutSec bounds, busy limit, body limits, bad JSON/content-type", async (t) => {
  const { run, base } = await startApp(t, { app: { maxBodyBytes: 2048 } });
  assert.equal((await run({ tool: "python", code: "print(1)", timeoutSec: 99999 })).status, 400);
  assert.equal((await run({ tool: "python", code: "print(1)", timeoutSec: 0 })).status, 400);
  assert.equal((await run("{not json")).status, 400);
  assert.equal((await run({ tool: "python", code: "x".repeat(5000) })).status, 413);
  const wrongCt = await fetch(`${base}/run`, {
    method: "POST", headers: { "content-type": "text/plain", authorization: `Bearer ${SECRET}` }, body: "{}",
  });
  assert.equal(wrongCt.status, 415);
});

test("concurrency cap returns 429 instead of queueing unboundedly", async (t) => {
  let release;
  const gate = new Promise((r) => { release = r; });
  const { run } = await startApp(t, {
    app: { maxConcurrent: 1 },
    exec: async () => {
      await gate;
      return { exitCode: 0, signal: null, stdout: "", stderr: "", truncated: false, timedOut: false, durationMs: 1, spawnError: false };
    },
  });
  const first = run({ tool: "python", code: "print(1)" });
  await new Promise((r) => setTimeout(r, 50));
  assert.equal((await run({ tool: "python", code: "print(2)" })).status, 429);
  release();
  assert.equal((await first).status, 200);
});

test("audit log records job without secret, code or URL query", async (t) => {
  const { run, auditRecords } = await startApp(t);
  await run({ tool: "nikto", url: "https://example.com/path?token=supersecretvalue" });
  await run({ tool: "python", code: "print('my-private-code')" });
  const blob = JSON.stringify(auditRecords);
  assert.ok(!blob.includes(SECRET));
  assert.ok(!blob.includes("supersecretvalue"));
  assert.ok(!blob.includes("my-private-code"));
  assert.ok(auditRecords.some((r) => r.event === "job" && r.tool === "nikto" && r.target === "example.com"));
});

// ---------- real executor (python/node present locally) ----------

test("real python execution: output, env scrub, timeout, output cap", async (t) => {
  const { createApp: mk } = await import("../src/app.js");
  const { runProcess } = await import("../src/executor.js");
  const workspaceRoot = await fs.mkdtemp(path.join(os.tmpdir(), "runner-real-"));
  const server = mk({
    secret: SECRET, exec: runProcess, resolver, workspaceRoot,
    audit: () => {}, maxOutputBytes: 1024,
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(async () => { server.close(); await fs.rm(workspaceRoot, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${server.address().port}`;
  const run = async (body) => {
    const res = await fetch(`${base}/run`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${SECRET}` },
      body: JSON.stringify(body),
    });
    return { status: res.status, json: await res.json() };
  };

  const hello = await run({ tool: "python", code: "import os; print('hello'); print(os.environ.get('RUNNER_AUTH_SECRET'))" });
  assert.equal(hello.json.exitCode, 0);
  assert.match(hello.json.stdout, /hello\nNone/);

  const nodeRun = await run({ tool: "node", code: "console.log('node-ok')" });
  assert.match(nodeRun.json.stdout, /node-ok/);

  const capped = await run({ tool: "python", code: "print('A' * 100000)" });
  assert.equal(capped.json.truncated, true);
  assert.ok(capped.json.stdout.length <= 1024);

  const slow = await run({ tool: "python", code: "import time; time.sleep(10)", timeoutSec: 1 });
  assert.equal(slow.json.status, "timeout");
});
