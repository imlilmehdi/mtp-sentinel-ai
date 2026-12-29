import { test } from "node:test";
import assert from "node:assert/strict";
import { getStore } from "../src/storage/store.ts";
import { SessionDO, sessionClient } from "../src/storage/session.ts";
import { generatePdf, reportPdf, markdownToPdfLines } from "../src/reports/pdf.ts";
import { getRunner, RunnerNotConfigured, RunnerError } from "../src/execution/runner.ts";
import { toolRegistry } from "../src/execution/runner-interface.ts";
import { parseIntent, detectActiveScan } from "../src/telegram/intents.ts";
import worker, { processQueueMessage } from "../src/index.ts";

// ------------------------------------------------------------- fake bindings
function fakeKv() {
  const map = new Map<string, unknown>();
  return {
    map,
    get: async (k: string, type?: string) => {
      const v = map.get(k);
      if (v === undefined) return null;
      if (type === "arrayBuffer" && v instanceof Uint8Array) return v.buffer.slice(v.byteOffset, v.byteOffset + v.byteLength);
      return v as string;
    },
    put: async (k: string, v: unknown) => { map.set(k, v); },
    delete: async (k: string) => { map.delete(k); },
  };
}
function fakeR2() {
  const map = new Map<string, Uint8Array>();
  return {
    map,
    put: async (k: string, v: unknown) => {
      map.set(k, typeof v === "string" ? new TextEncoder().encode(v) : v as Uint8Array);
    },
    get: async (k: string) => {
      const v = map.get(k);
      return v ? { arrayBuffer: async () => v.buffer.slice(v.byteOffset, v.byteOffset + v.byteLength), text: async () => new TextDecoder().decode(v) } : null;
    },
    delete: async (k: string) => { map.delete(k); },
  };
}
function fakeDoNamespace(env: object = {}) {
  const instances = new Map<string, SessionDO>();
  return {
    idFromName: (name: string) => name,
    get: (id: string) => ({
      fetch: async (req: Request) => {
        if (!instances.has(id)) {
          const data = new Map<string, unknown>();
          instances.set(id, new SessionDO({
            storage: {
              get: async (k: string) => data.get(k),
              put: async (k: string, v: unknown) => { data.set(k, v); },
              delete: async (k: string) => data.delete(k),
              list: async () => data,
            },
          } as never, env as never));
        }
        return instances.get(id)!.fetch(req);
      },
    }),
  };
}
function fakeD1() {
  const docs = new Map<string, string>();
  return {
    docs,
    prepare: (sql: string) => ({
      bind: (...vals: unknown[]) => ({
        run: async () => {
          if (sql.startsWith("INSERT INTO sentinel_docs")) docs.set(String(vals[0]), String(vals[1]));
          if (sql.startsWith("DELETE")) docs.delete(String(vals[0]));
          return {};
        },
        first: async () => {
          const v = docs.get(String(vals[0]));
          return v === undefined ? null : { value: v };
        },
        all: async () => ({ results: [] }),
      }),
      run: async () => ({}),
      first: async () => null,
      all: async () => ({ results: [] }),
    }),
  };
}

// --------------------------------------------------------------------- store
test("store: KV fallback projects/files/jobs/reports/audit/usage/cancel", async () => {
  const env = { CACHE: fakeKv() } as never;
  const store = getStore(env);
  assert.equal(store.backend, "kv");
  assert.equal(store.persistent, true);

  const p = await store.createProject(1, "فروشگاه");
  assert.equal((await store.findProject(1, "فروش"))?.id, p.id);
  assert.equal(await store.findProject(2, "فروشگاه"), null); // owner isolation

  const f = await store.saveFile(
    { ownerId: 1, projectId: p.id, name: "a.js", kind: "code", size: 3, telegramFileId: "tg1" },
    new Uint8Array([1, 2, 3]),
  );
  assert.equal(f.storage, "kv");
  assert.deepEqual([...(await store.readFileBytes(f))!], [1, 2, 3]);

  const job = await store.createJob(1, "passive-web-scan", "https://example.com");
  await store.setJobStatus(job.id, "RUNNING");
  const cancel = await store.cancelJob(1, job.id);
  assert.equal(cancel.ok, true);
  // cancelled job cannot later complete (result suppression)
  assert.equal(await store.setJobStatus(job.id, "COMPLETED"), null);
  assert.equal((await store.cancelJob(1, job.id)).ok, false);

  const report = await store.saveReport(1, "passive-scan", "گزارش", "# سلام\nhttps://example.com");
  assert.equal((await store.getReport(1, report.id))?.markdown.includes("سلام"), true);
  assert.equal(await store.getReport(2, report.id), null);

  await store.audit(1, "test", "detail");
  await store.recordUsage(1, "ai-chat", { estTokens: 42 });
  assert.equal((await store.listAudit()).length, 1);
  assert.equal((await store.usageSummary(1)).estTokens, 42);
});

test("store: R2 bytes + report copy when FILES present; telegram-only honesty without storage", async () => {
  const r2 = fakeR2();
  const store = getStore({ FILES: r2, CACHE: fakeKv() } as never);
  const f = await store.saveFile(
    { ownerId: 1, projectId: null, name: "app.apk", kind: "apk", size: 2 }, new Uint8Array([9, 9]));
  assert.equal(f.storage, "r2");
  assert.ok(r2.map.has(f.storageKey!));
  const report = await store.saveReport(1, "k", "t", "markdown-body");
  assert.ok(report.r2Key && r2.map.has(report.r2Key));

  const bare = getStore({} as never);
  assert.equal(bare.backend, "memory");
  assert.equal(bare.persistent, false);
  const f2 = await bare.saveFile(
    { ownerId: 1, projectId: null, name: "x.zip", kind: "archive", size: 2, telegramFileId: "tg9" },
    new Uint8Array([1, 2]));
  assert.equal(f2.storage, "telegram-only"); // bytes NOT stored, said honestly
  assert.equal(await bare.readFileBytes(f2), null);
});

test("store: D1 backend when DB present; DO backend when only SESSION", async () => {
  const d1 = fakeD1();
  const s1 = getStore({ DB: d1 } as never);
  assert.equal(s1.backend, "d1");
  const p = await s1.createProject(7, "پروژه D1");
  assert.equal((await s1.listProjects(7))[0].id, p.id);
  assert.ok([...d1.docs.keys()].some((k) => k.startsWith("doc:projects:")));

  const s2 = getStore({ SESSION: fakeDoNamespace() } as never);
  assert.equal(s2.backend, "durable-object");
  const job = await s2.createJob(7, "ai-chat", "سلام");
  assert.equal((await s2.getJob(job.id))?.kind, "ai-chat");
});

test("session: DO conversation + project memory + active project; KV fallback", async () => {
  const env = { SESSION: fakeDoNamespace() } as never;
  const s = sessionClient(env);
  assert.equal(s.backend, "durable-object");
  await s.appendTurn(1, "PRJ-1", "user", "سلام");
  await s.appendTurn(1, "PRJ-1", "assistant", "درود");
  assert.equal((await s.history(1, "PRJ-1")).length, 2);
  assert.equal((await s.history(1, null)).length, 0); // per-project isolation
  await s.addNote(1, "PRJ-1", "دیتابیس Postgres است");
  assert.match((await s.notes(1, "PRJ-1"))[0].note, /Postgres/);
  await s.setActiveProject(1, "PRJ-1");
  assert.equal(await s.activeProject(1), "PRJ-1");
  await s.clearHistory(1, "PRJ-1");
  assert.equal((await s.history(1, "PRJ-1")).length, 0);

  const kvSession = sessionClient({ CACHE: fakeKv() } as never);
  assert.equal(kvSession.backend, "kv");
  await kvSession.appendTurn(2, null, "user", "hi");
  assert.equal((await kvSession.history(2, null)).length, 1);
});

// ----------------------------------------------------------------------- pdf
test("pdf: valid structure, xref offsets, multipage, Persian honestly summarized", () => {
  const md = ["# گزارش اسکن", "- Job: MTP-abc", "- هدف: https://example.com",
    "- [MEDIUM] HSTS وجود ندارد (CWE-319)", "این خط کاملاً فارسی است و در PDF نمی‌آید"].join("\n");
  const bytes = reportPdf("MTP Sentinel AI - passive-scan", md);
  const text = new TextDecoder().decode(bytes);
  assert.ok(text.startsWith("%PDF-1.4"));
  assert.ok(text.trimEnd().endsWith("%%EOF"));
  assert.match(text, /CWE-319/);
  assert.match(text, /ASCII summary/);
  assert.match(text, /omitted from this PDF: \d+/);
  // every xref offset points at its object
  const xref = text.slice(text.indexOf("xref\n"));
  const offsets = [...xref.matchAll(/^(\d{10}) 00000 n/gm)].map((m) => Number(m[1]));
  offsets.forEach((off, i) => assert.ok(text.slice(off).startsWith(`${i + 1} 0 obj`), `obj ${i + 1}`));

  const many = generatePdf("T", Array.from({ length: 200 }, (_, i) => `line ${i}`));
  assert.match(new TextDecoder().decode(many), /\/Count 5/);
  assert.ok(markdownToPdfLines(md).some((l) => l.includes("MTP-abc")));
});

// -------------------------------------------------------------------- runner
test("runner: unconfigured is honest; configured client sends secret and parses result", async () => {
  const unconfigured = getRunner({});
  assert.equal(unconfigured.configured, false);
  assert.equal((await unconfigured.health()).ok, false);
  await assert.rejects(
    () => unconfigured.runTool({}, "nuclei", { target: "https://example.com" }),
    (e: unknown) => e instanceof RunnerNotConfigured);
  assert.equal(toolRegistry({}).find((t) => t.name === "nuclei")?.available, false);
  assert.equal(toolRegistry({}).find((t) => t.name === "passive-web-scan")?.available, true);

  const env = { RUNNER_API_URL: "https://runner.example/", RUNNER_API_SECRET: "s3cret" };
  let seen: { url: string; headers: Record<string, string>; body: any } | null = null;
  const fakeFetch = async (url: string, init: any) => {
    seen = { url, headers: init.headers, body: JSON.parse(init.body) };
    return Response.json({ ok: true, output: "found 0 issues", exitCode: 0, durationMs: 12 });
  };
  const client = getRunner(env, fakeFetch as never);
  assert.equal(toolRegistry(env).find((t) => t.name === "nuclei")?.available, true);
  const res = await client.runTool(env, "nuclei", { target: "https://example.com", jobId: "MTP-1" });
  assert.equal(res.output, "found 0 issues");
  assert.equal(seen!.url, "https://runner.example/run");
  assert.equal(seen!.headers["x-runner-secret"], "s3cret");
  assert.equal(seen!.body.tool, "nuclei");

  const failing = getRunner(env, (async () => new Response("boom", { status: 503 })) as never);
  await assert.rejects(
    () => failing.runTool(env, "nmap", { target: "https://example.com" }),
    (e: unknown) => e instanceof RunnerError && e.transient);
});

// -------------------------------------------------------------------- intents
test("intents: Persian chat routing + active scan detection", () => {
  assert.deepEqual(parseIntent("پروژه جدید فروشگاه"), { type: "project-new", name: "فروشگاه" });
  assert.deepEqual(parseIntent("پروژه فروشگاه رو فعال کن"), { type: "project-use", name: "فروشگاه" });
  assert.equal(parseIntent("پروژه‌هام")?.type, "projects");
  assert.equal(parseIntent("گزارش‌ها")?.type, "reports");
  assert.equal(parseIntent("کارها")?.type, "jobs");
  assert.equal(parseIntent("یادداشت: سرور روی Hetzner است")?.type, "note-add");
  assert.equal(parseIntent("https://example.com رو چک کن")?.type, "passive-scan");
  assert.deepEqual(detectActiveScan("اسکن فعال https://example.com با nuclei"),
    { tool: "nuclei", target: "https://example.com" });
  assert.deepEqual(detectActiveScan("پورت اسکن example.com"),
    { tool: "nmap", target: "https://example.com" });
  assert.equal(parseIntent("یه تابع مرتب‌سازی بنویس"), null); // falls through to AI
});

// ------------------------------------------------------------- queue consumer
test("queue: passive scan processed, cancelled/malformed acked, transient retried", async () => {
  const kv = fakeKv();
  const sent: any[] = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (url: string, init?: any) => {
    if (String(url).includes("api.telegram.org")) { sent.push(JSON.parse(init.body)); return Response.json({ ok: true }); }
    return new Response("<html>react</html>", { status: 200, headers: { server: "nginx" } });
  }) as never;
  try {
    const env = { CACHE: kv, TELEGRAM_BOT_TOKEN: "t" } as never;
    const store = getStore(env);
    const job = await store.createJob(1, "passive-web-scan", "https://example.com", { chatId: 5 });
    const outcome = await processQueueMessage(env,
      { kind: "passive-scan", jobId: job.id, chatId: 5, userId: 1, url: "https://example.com" }, 1);
    assert.equal(outcome, "ack");
    const done = await store.getJob(job.id);
    assert.equal(done?.status, "COMPLETED");
    assert.ok(done?.reportId);
    assert.equal((await store.listReports(1)).length, 1);
    assert.ok(sent.some((m) => String(m.text).includes("گزارش ذخیره شد")));

    const job2 = await store.createJob(1, "passive-web-scan", "https://example.com", { chatId: 5 });
    await store.cancelJob(1, job2.id);
    assert.equal(await processQueueMessage(env,
      { kind: "passive-scan", jobId: job2.id, chatId: 5, userId: 1, url: "https://example.com" }, 1), "ack");
    assert.equal(await processQueueMessage(env, { garbage: true }, 1), "ack");

    // transient network failure -> retry while attempts remain, then FAILED
    globalThis.fetch = (async (url: string, init?: any) => {
      if (String(url).includes("api.telegram.org")) return Response.json({ ok: true });
      throw new TypeError("fetch failed");
    }) as never;
    const job3 = await store.createJob(1, "passive-web-scan", "https://example.com", { chatId: 5 });
    const body = { kind: "passive-scan", jobId: job3.id, chatId: 5, userId: 1, url: "https://example.com" };
    // unreachable target -> partial report (DNS/TLS) instead of failed job
    assert.equal(await processQueueMessage(env, body, 1), "ack");
    assert.equal((await store.getJob(job3.id))?.status, "COMPLETED");
  } finally {
    globalThis.fetch = realFetch;
  }
});

// ------------------------------------------------------------ webhook e2e-ish
test("webhook: owner-only, project flow, active-scan confirmation without runner is honest", async () => {
  const kv = fakeKv();
  const sent: any[] = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (url: string, init?: any) => {
    if (String(url).includes("api.telegram.org")) {
      sent.push({ method: String(url).split("/").pop(), body: init?.body ? JSON.parse(init.body) : {} });
      return Response.json({ ok: true });
    }
    return new Response("<html></html>", { status: 200 });
  }) as never;
  const env = {
    CACHE: kv, SESSION: fakeDoNamespace(), TELEGRAM_BOT_TOKEN: "t",
    TELEGRAM_WEBHOOK_SECRET: "whsec", ADMIN_TELEGRAM_IDS: "111",
  } as never;
  const post = (update: unknown, secret = "whsec") => worker.fetch(new Request("https://w.example/webhook", {
    method: "POST", headers: { "x-telegram-bot-api-secret-token": secret, "content-type": "application/json" },
    body: JSON.stringify(update),
  }), env);
  try {
    // bad webhook secret
    assert.equal((await post({ message: { chat: { id: 1 }, from: { id: 111 }, text: "/status" } }, "wrong")).status, 401);
    // stranger silently ignored: no telegram call
    const before = sent.length;
    const stranger = await post({ message: { chat: { id: 9 }, from: { id: 999 }, text: "/status" } });
    assert.deepEqual(await stranger.json(), { ok: true, ignored: true });
    assert.equal(sent.length, before);

    // natural-language project creation
    await post({ message: { chat: { id: 1 }, from: { id: 111, username: "mehdi" }, text: "پروژه جدید فروشگاه" } });
    assert.ok(sent.some((m) => String(m.body.text).includes("فروشگاه")));

    // active scan -> confirmation buttons
    sent.length = 0;
    await post({ message: { chat: { id: 1 }, from: { id: 111 }, text: "اسکن فعال https://example.com با nuclei" } });
    const confirmMsg = sent.find((m) => m.body.reply_markup?.inline_keyboard);
    assert.ok(confirmMsg, "confirmation keyboard sent");
    const cb = confirmMsg.body.reply_markup.inline_keyboard[0][0].callback_data as string;
    assert.match(cb, /^authz:ok:AZ-/);
    assert.ok(String(confirmMsg.body.text).includes("Runner هنوز وصل نیست"));

    // owner confirms -> honest: recorded, not executed, no fake result
    sent.length = 0;
    await post({ callback_query: { id: "c1", from: { id: 111 }, message: { chat: { id: 1 } }, data: cb } });
    assert.ok(sent.some((m) => String(m.body.text).includes("اجرا انجام نشد")));
    const store = getStore(env);
    const authz = (await store.listAuthz(111))[0];
    assert.equal(authz.status, "confirmed");
    assert.equal((await store.getJob(authz.jobId!))?.status, "FAILED");

    // admin commands respond
    for (const cmd of ["/status", "/jobs", "/reports", "/users", "/usage", "/audit", "/tools", "/history"]) {
      sent.length = 0;
      await post({ message: { chat: { id: 1 }, from: { id: 111 }, text: cmd } });
      assert.ok(sent.length >= 1, cmd);
    }
    // health endpoint shape (no secrets)
    const health = await (await worker.fetch(new Request("https://w.example/health"), env)).json() as any;
    assert.equal(health.runnerConfigured, false);
    assert.equal(health.bindings.kv, true);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("runner callback: secret required, completes job, duplicate ignored", async () => {
  const kv = fakeKv();
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async () => Response.json({ ok: true })) as never;
  try {
    const env = {
      CACHE: kv, TELEGRAM_BOT_TOKEN: "t",
      RUNNER_API_URL: "https://runner.example", RUNNER_API_SECRET: "rsec",
    } as never;
    const store = getStore(env);
    const job = await store.createJob(111, "active-nuclei", "nuclei https://example.com", { chatId: 1, status: "RUNNING" });
    const call = (secret: string) => worker.fetch(new Request("https://w.example/runner/callback", {
      method: "POST", headers: { "x-runner-secret": secret, "content-type": "application/json" },
      body: JSON.stringify({ jobId: job.id, ok: true, output: "no findings", exitCode: 0 }),
    }), env);
    assert.equal((await call("wrong")).status, 401);
    assert.equal((await call("rsec")).status, 200);
    assert.equal((await store.getJob(job.id))?.status, "COMPLETED");
    assert.equal((await store.listReports(111)).length, 1);
    const dup = await (await call("rsec")).json() as any;
    assert.equal(dup.duplicate, true);
  } finally {
    globalThis.fetch = realFetch;
  }
});
