import type { Env } from "./config/env.ts";
import { runnerConfigured, runnerSecret } from "./config/env.ts";
import { isAuthorized, parseAdminIds, verifyWebhookSecret } from "./security/auth.ts";
import { validateTargetUrl } from "./security/ssrf.ts";
import { buildPlan, SPECIALISTS } from "./ai/orchestrator.ts";
import { selectProvider } from "./ai/providers.ts";
import {
  parseCommand, welcomeText, helpText, mainMenuKeyboard, confirmKeyboard, reportKeyboard, jobKeyboard,
} from "./telegram/commands.ts";
import { parseIntent, type Intent } from "./telegram/intents.ts";
import { classifyFile, fileKindFa, MAX_UPLOAD_BYTES } from "./telegram/files.ts";
import { analyzeApk, analyzeArchiveOrCode, reportText } from "./telegram/analyze.ts";
import { passiveScan } from "./scanners/passive.ts";
import {
  scanReportMarkdown, fileReportMarkdown, runnerReportMarkdown,
} from "./reports/report.ts";
import { reportPdf } from "./reports/pdf.ts";
import { simpleScanReport, simpleFileReport, wantsTechnical, wantsSimple, TECHNICAL_MARKER } from "./reports/simple.ts";
import { getStore, type Job, type Report, type Store } from "./storage/store.ts";
import { sessionClient, type SessionClient } from "./storage/session.ts";
import { findTool, toolRegistry } from "./execution/runner-interface.ts";
import { getRunner, RunnerError, RunnerNotConfigured } from "./execution/runner.ts";
import { isTerminal, jobStateFa, progressBar } from "./jobs.ts";
import { solveCtf, isCtf } from "./ctf.ts";
import { dailyChallenge, selfSolveText, lessonFor } from "./ctf-daily.ts";
import { teachLesson, wantsTeaching } from "./teach.ts";
import { collectUpdates, digestText, criticalAlertText } from "./security-updates.ts";
import { quotaCheck, quotaRecord, quotaText } from "./quota.ts";
import { addLearning, skillsText, benchmarkText, trainingText } from "./learning.ts";
import { signJobToken } from "./security/job-token.ts";
import { dispatchCodeAnalysis, dispatchApkAnalysis, githubRepo } from "./github.ts";

export { SessionDO } from "./storage/session.ts";

// ---------------------------------------------------------------- telegram
async function tg(env: Env, method: string, body: unknown): Promise<any> {
  if (!env.TELEGRAM_BOT_TOKEN) return null;
  try {
    const res = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/${method}`, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
    });
    return await res.json().catch(() => null);
  } catch { return null; }
}

async function send(env: Env, chatId: number, text: string, extra: object = {}): Promise<number | null> {
  const chunks: string[] = [];
  let rest = text;
  while (rest.length > 4000) {
    let cut = rest.lastIndexOf("\n", 4000);
    if (cut < 1000) cut = 4000;
    chunks.push(rest.slice(0, cut));
    rest = rest.slice(cut).trimStart();
  }
  chunks.push(rest);
  let firstId: number | null = null;
  for (let i = 0; i < chunks.length; i++) {
    const r = await tg(env, "sendMessage", { chat_id: chatId, text: chunks[i], disable_web_page_preview: true, ...(i === 0 ? extra : {}) });
    if (i === 0) firstId = r?.result?.message_id ?? null;
  }
  // Eval log in background: never blocks the reply Mehdi is waiting for.
  void env.CACHE?.put(`eval:${Date.now()}:${Math.random().toString(36).slice(2, 8)}`, text, { expirationTtl: 86400 }).catch(() => undefined);
  return firstId;
}

/** Instant ack Mehdi sees in <1s; final answer edits this same message. */
async function ack(ctx: Ctx, text: string): Promise<number | null> {
  void tg(ctx.env, "sendChatAction", { chat_id: ctx.chatId, action: "typing" });
  return send(ctx.env, ctx.chatId, text);
}
async function editOrSend(ctx: Ctx, ackId: number | null, text: string, extra: object = {}): Promise<void> {
  if (ackId && text.length <= 4000) {
    const r = await tg(ctx.env, "editMessageText", { chat_id: ctx.chatId, message_id: ackId, text, disable_web_page_preview: true, ...extra });
    if (r?.ok) return;
  }
  await reply(ctx, text, extra);
}

async function sendDocument(
  env: Env, chatId: number, filename: string, bytes: Uint8Array, caption: string, mime = "application/octet-stream",
): Promise<void> {
  if (!env.TELEGRAM_BOT_TOKEN) return;
  const form = new FormData();
  form.append("chat_id", String(chatId));
  form.append("caption", caption.slice(0, 1024));
  form.append("document", new Blob([bytes as BlobPart], { type: mime }), filename);
  await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendDocument`, {
    method: "POST", body: form,
  }).catch(() => undefined);
}

interface Ctx {
  env: Env; store: Store; session: SessionClient;
  chatId: number; userId: number; origin: string;
  waitUntil?: (p: Promise<unknown>) => void;
}
const background = (ctx: Ctx, p: Promise<unknown>) => { if (ctx.waitUntil) ctx.waitUntil(p.catch(() => undefined)); else void p.catch(() => undefined); };
const reply = async (ctx: Ctx, text: string, extra: object = {}): Promise<void> => { await send(ctx.env, ctx.chatId, text, extra); };

/** User-facing errors stay Persian and never leak raw provider messages or links. */
function friendlyError(e: unknown): string {
  const raw = e instanceof Error ? e.message : String(e);
  if (/deprecated|model/i.test(raw)) return "مدل هوش مصنوعی موقتاً در دسترس نبود؛ دوباره تلاش کن.";
  if (/illegal invocation|incorrect `this`|fetch|network|timeout/i.test(raw)) return "اتصال داخلی موقتاً قطع شد؛ دوباره تلاش کن.";
  if (/HTTP \d+/i.test(raw)) return "سرویس مقصد پاسخ مناسبی نداد؛ کمی بعد دوباره تلاش کن.";
  return "یک خطای داخلی رخ داد؛ دوباره تلاش کن.";
}

async function activeProjectId(ctx: Ctx): Promise<string | null> {
  const id = await ctx.session.activeProject(ctx.userId).catch(() => null);
  if (!id) return null;
  const p = await ctx.store.get("projects", id) as { ownerId: number } | null;
  return p && p.ownerId === ctx.userId ? id : null;
}

// ------------------------------------------------------------------ status
async function statusText(ctx: Ctx): Promise<string> {
  const { env, store } = ctx;
  const yn = (b: unknown) => (b ? "✅ متصل" : "❌ نیست");
  const runner = getRunner(env);
  const health = runner.configured ? await runner.health() : null;
  const [projects, jobs, reports] = await Promise.all([
    store.count("projects"), store.count("jobs"), store.count("reports"),
  ]);
  return [
    "[ MTP SENTINEL AI ] وضعیت سیستم",
    `🤖 مدل AI: ${selectProvider(env)?.name || "❌ پیکربندی نشده"}`,
    `🗄 ذخیره‌سازی: ${store.backend}${store.persistent ? "" : " (⚠️ فقط حافظه موقت — با ری‌استارت پاک می‌شود)"}`,
    `D1: ${yn(env.DB)} | R2: ${yn(env.FILES)} | KV: ${yn(env.CACHE)}`,
    `Queue: ${yn(env.JOBS)} | Durable Object: ${yn(env.SESSION)} (حافظه چت: ${ctx.session.backend})`,
    "🆓 حالت رایگان: بدون Paid/R2/VPS — اسکن عمیق پسیو (DNS/TLS/CORS/robots/مسیرهای افشاشده)، تحلیل عمیق APK/ZIP/کد و چک آسیب‌پذیری وابستگی‌ها با OSV داخل Worker",
    runner.configured
      ? `🛠 Runner: پیکربندی شده — ${health?.ok ? "✅" : "⚠️"} ${health?.detail}`
      : "🛠 Runner سنگین (Nmap/JADX): ⏸ آماده ولی خاموش — روی Free اجرا نمی‌شود؛ اسکن فعال انجام نمی‌شود و نتیجه‌ای ساخته نمی‌شود",
    `📊 پروژه‌ها: ${projects} | کارها: ${jobs} | گزارش‌ها: ${reports}`,
    "🔐 دسترسی: فقط مالک (allowlist عددی)",
  ].join("\n");
}

async function toolsText(ctx: Ctx): Promise<string> {
  const lines = ["🛠 ابزارها:"];
  for (const t of toolRegistry(ctx.env)) {
    lines.push(`${t.available ? "✅" : "⛔"} ${t.name} — ${t.description}${t.needsApproval ? " (نیازمند تأیید محدوده)" : ""}${t.available ? "" : " — runner نیست"}`);
  }
  if (!runnerConfigured(ctx.env)) {
    lines.push("", "Runner ایزوله هنوز وصل نیست؛ ابزارهای ⛔ اجرا نمی‌شوند و نتیجه‌ای ساخته نمی‌شود.",
      "برای فعال‌سازی: RUNNER_API_URL و RUNNER_API_SECRET را به‌عنوان secret تنظیم کن.");
  }
  return lines.join("\n");
}

// ------------------------------------------------------------------- lists
async function projectsText(ctx: Ctx): Promise<string> {
  const projects = await ctx.store.listProjects(ctx.userId);
  const active = await activeProjectId(ctx);
  if (!projects.length) return "هنوز پروژه‌ای نداری. بگو «پروژه جدید اسمش» تا بسازم.";
  const lines = ["🗂 پروژه‌ها:"];
  for (const p of projects) {
    const files = await ctx.store.listFiles(ctx.userId, p.id);
    lines.push(`${p.id === active ? "⭐" : "•"} ${p.name} (${p.id}) — ${files.length} فایل`);
  }
  lines.push("", "فعال‌کردن: «پروژه <اسم> رو فعال کن» یا /project use <id>");
  return lines.join("\n");
}

async function filesText(ctx: Ctx): Promise<string> {
  const projectId = await activeProjectId(ctx);
  const files = await ctx.store.listFiles(ctx.userId, projectId ?? undefined);
  if (!files.length) return projectId ? "این پروژه هنوز فایلی ندارد؛ فایل بفرست تا وصلش کنم." : "هنوز فایلی ذخیره نشده؛ APK/ZIP/کد بفرست.";
  const lines = [`📁 فایل‌ها${projectId ? " (پروژه فعال)" : ""}:`];
  for (const f of files.slice(0, 30)) {
    const kb = Math.max(1, Math.round(f.size / 1024));
    const where = { r2: "R2", kv: "KV", "telegram-only": "فقط file_id تلگرام", none: "ذخیره نشده" }[f.storage];
    lines.push(`• ${f.name} (${f.id}) — ${kb}KB — ${where}`);
  }
  lines.push("", "دریافت: /file <id> | حذف: /file delete <id>");
  return lines.join("\n");
}

function jobLine(j: Job): string {
  return `• ${j.id} [${j.kind}] ${jobStateFa(j.status)} ${progressBar(j.progress)}\n  ${j.input.slice(0, 90)}`;
}
async function jobsText(ctx: Ctx, limit = 15): Promise<string> {
  const jobs = await ctx.store.listJobs(ctx.userId, limit);
  if (!jobs.length) return "هنوز کاری ثبت نشده.";
  return ["⚙️ کارهای اخیر:", ...jobs.map(jobLine), "", "جزئیات: /job <id> | لغو: /cancel <id>"].join("\n");
}

async function reportsText(ctx: Ctx): Promise<string> {
  const reports = await ctx.store.listReports(ctx.userId, 20);
  if (!reports.length) return "هنوز گزارشی ساخته نشده؛ لینک سایت یا فایل بفرست تا گزارش بسازم.";
  return [
    "📄 گزارش‌ها:",
    ...reports.map((r) => `• ${r.id} [${r.kind}] ${r.title.slice(0, 70)}\n  ${r.createdAt.slice(0, 16).replace("T", " ")}${r.r2Key ? " — نسخه R2 هم هست" : ""}`),
    "", "دریافت: /report <id> (Markdown) یا /report <id> pdf",
  ].join("\n");
}

async function historyText(ctx: Ctx): Promise<string> {
  const projectId = await activeProjectId(ctx);
  const [jobs, turns] = await Promise.all([
    ctx.store.listJobs(ctx.userId, 10),
    ctx.session.history(ctx.userId, projectId),
  ]);
  const lines = ["🕘 تاریخچه:"];
  if (jobs.length) lines.push("", "کارها:", ...jobs.map(jobLine));
  if (turns.length) {
    lines.push("", "آخرین گفتگو:");
    for (const t of turns.slice(-6)) lines.push(`${t.role === "user" ? "👤" : "🛡"} ${t.content.slice(0, 120)}`);
  }
  if (!jobs.length && !turns.length) lines.push("هنوز تاریخچه‌ای نیست.");
  return lines.join("\n");
}

// -------------------------------------------------------------------- jobs
interface QueueBody {
  kind: "passive-scan" | "ai-chat" | "runner-tool";
  jobId: string; chatId: number; userId: number;
  url?: string; text?: string; projectId?: string | null;
  tool?: string; target?: string; authzId?: string; callbackUrl?: string;
}

function isTransient(e: unknown): boolean {
  if (e instanceof RunnerError) return e.transient;
  if (e instanceof RunnerNotConfigured) return false;
  return e instanceof TypeError; // fetch network failure
}

/** Enqueue when a Queue binding exists; otherwise run inline (and say which happened). */
async function dispatch(ctx: Ctx, body: QueueBody): Promise<"queued" | "inline"> {
  if (ctx.env.JOBS) {
    try {
      await ctx.store.setJobStatus(body.jobId, "QUEUED");
      await ctx.env.JOBS.send(body);
      return "queued";
    } catch { /* fall through to inline */ }
  }
  await processQueueMessage(ctx.env, body, 99, ctx.origin);
  return "inline";
}

async function executePassiveScan(ctx: Ctx, body: QueueBody): Promise<void> {
  const { store } = ctx;
  await store.setJobStatus(body.jobId, "RUNNING");
  const scan = await passiveScan(body.url || "");
  const markdown = scanReportMarkdown(scan, body.jobId);
  const report = await store.saveReport(ctx.userId, "passive-scan", `اسکن پسیو ${scan.target}`, markdown,
    { jobId: body.jobId, projectId: body.projectId ?? null });
  const done = await store.setJobStatus(body.jobId, "COMPLETED", { result: markdown, reportId: report.id });
  await store.audit(ctx.userId, "passive-scan", scan.target);
  await store.recordUsage(ctx.userId, "passive-scan", { detail: scan.target });
  if (!done) return; // cancelled mid-run: suppress result
  await reply(ctx, simpleScanReport(scan));
  await reply(ctx, `📄 گزارش ذخیره شد: ${report.id}`, { reply_markup: reportKeyboard(report.id) });
}

/** Fast core: no job/store writes on the critical path. */
async function answerAiChat(ctx: Ctx, text: string, projectId: string | null): Promise<{ answer: string; module: string }> {
  const { env, store, session } = ctx;
  const plan = buildPlan(text);
  if (isCtf(text)) {
    const hits = solveCtf(text);
    if (hits.length) return { module: "ctf", answer: "🏁 چالش تمرینی CTF حل شد:\n" + hits.map(h=>`• روش: ${h.method}\n  نتیجه: ${h.flag}`).join("\n") };
  }
  const provider = selectProvider(env);
  if (!provider) throw new Error("مدل AI پیکربندی نشده است.");
  const [history, notes] = await Promise.all([
    session.history(ctx.userId, projectId).catch(() => []),
    projectId ? session.notes(ctx.userId, projectId).catch(() => []) : Promise.resolve([]),
  ]);
  let projectCtx = "";
  if (projectId) {
    const proj = await store.get("projects", projectId) as { name: string } | null;
    projectCtx = `\nپروژه فعال: ${proj?.name || projectId}.`;
    if (notes.length) projectCtx += ` یادداشت‌ها: ${notes.slice(-5).map((n) => n.note).join("؛ ")}`;
  }
  const system =
    `${SPECIALISTS[plan.module].prompt} فارسی خیلی ساده و خودمونی جواب بده، مثل رفیق مهندس مهدی؛ کلمه قلمبه‌سلمبه نزن، اصطلاح فنی رو همون‌جا ساده کن. مشکل رو بگو کجاست، چه خطری داره، چطور درستش کنه. ` +
    `دستیار سازنده‌ای: ساخت نرم‌افزار/اپ/سایت رو قدم‌به‌قدم با کد آماده کمک کن، ناز نکن، اطلاعات کم بود با فرض معقول ادامه بده. چیزی رو خودت نمی‌تونی اجرا کنی صادقانه بگو و راه جایگزین بده. ` +
    `فقط حمله به بقیه بدون اجازه، دزدی و بدافزار علیه بقیه رو رد کن؛ سیستم خودش، آزمایشگاه و CTF تمرینی رو کامل کمک کن و فلگ رو صریح بگو.` +
    (runnerConfigured(env) ? "" : " Runner سنگین وصل نیست.") + projectCtx;
  const wantsCode = /کد|برنامه|بساز|نرم‌افزار|اپ |سایت بساز|اسکریپت|code|script/i.test(text);
  const answer = await provider.complete([
    { role: "system", content: system },
    ...history.slice(-6).map((t) => ({ role: t.role, content: t.content.slice(0, 500) })),
    { role: "user", content: text },
  ], { maxTokens: wantsCode || text.length > 300 ? 1024 : 512 });
  return { answer, module: plan.module };
}

function aiBookkeeping(ctx: Ctx, text: string, answer: string, module: string, projectId: string | null): void {
  background(ctx, (async () => {
    const job = await ctx.store.createJob(ctx.userId, module, text, { chatId: ctx.chatId, projectId, status: "COMPLETED" });
    void job;
    await Promise.all([
      ctx.session.appendTurn(ctx.userId, projectId, "user", text),
      ctx.session.appendTurn(ctx.userId, projectId, "assistant", answer),
      ctx.store.recordUsage(ctx.userId, "ai-chat", { estTokens: Math.round((text.length + answer.length) / 4), detail: module }),
    ]);
  })());
}

async function executeAiChat(ctx: Ctx, body: QueueBody): Promise<void> {
  const { answer, module } = await answerAiChat(ctx, body.text || "", body.projectId ?? null);
  const done = await ctx.store.setJobStatus(body.jobId, "COMPLETED", { result: answer });
  aiBookkeeping(ctx, body.text || "", answer, module, body.projectId ?? null);
  if (done) await reply(ctx, `🛡 ${answer}`);
}

async function executeRunnerTool(ctx: Ctx, body: QueueBody): Promise<void> {
  const { env, store } = ctx;
  const tool = body.tool || "";
  const target = body.target || "";
  await store.setJobStatus(body.jobId, "RUNNING");
  const secret = runnerSecret(env);
  const jobToken = secret ? await signJobToken(secret, body.jobId).catch(() => undefined) : undefined;
  const result = await getRunner(env).runTool(env, tool, {
    target, input: target, jobId: body.jobId, callbackUrl: body.callbackUrl, jobToken,
  });
  if (result.accepted) {
    await reply(ctx, `🛠 runner کار ${tool} روی ${target} را پذیرفت (Job: ${body.jobId})؛ نتیجه با callback می‌آید.`);
    return;
  }
  const markdown = runnerReportMarkdown(tool, target, body.jobId,
    result.output || result.error || "", { exitCode: result.exitCode, durationMs: result.durationMs });
  const report = await store.saveReport(ctx.userId, `runner-${tool}`, `${tool} روی ${target}`, markdown,
    { jobId: body.jobId, projectId: body.projectId ?? null });
  const done = await store.setJobStatus(body.jobId, result.ok ? "COMPLETED" : "FAILED",
    { result: markdown, reportId: report.id, error: result.ok ? undefined : (result.error || "runner ناموفق بود") });
  if (body.authzId) await store.updateAuthz(body.authzId, { status: result.ok ? "executed" : "failed" });
  await store.audit(ctx.userId, "runner-tool", `${tool} ${target} ok=${result.ok}`);
  await store.recordUsage(ctx.userId, "runner-tool", { detail: `${tool} ${target}` });
  if (!done) return;
  await reply(ctx, markdown.slice(0, 3500));
  await reply(ctx, `📄 گزارش ذخیره شد: ${report.id}`, { reply_markup: reportKeyboard(report.id) });
}

/**
 * Queue consumer core. Returns "retry" only for transient failures with
 * attempts left; everything else is acked after recording the outcome.
 */
export async function processQueueMessage(
  env: Env, rawBody: unknown, attempts = 1, origin = "",
): Promise<"ack" | "retry"> {
  const body = rawBody as QueueBody & { kind?: string };
  if ((body as { kind?: string }).kind === "passive-web-scan") body.kind = "passive-scan"; // legacy
  if (!body.jobId || !body.chatId || !body.userId) return "ack"; // malformed: drop, don't loop
  const store = getStore(env);
  const job = await store.getJob(body.jobId);
  if (!job) return "ack";
  if (job.status === "CANCELLED") return "ack";
  if (isTerminal(job.status)) return "ack";
  const ctx: Ctx = { env, store, session: sessionClient(env), chatId: body.chatId, userId: body.userId, origin };
  try {
    if (body.kind === "passive-scan") await executePassiveScan(ctx, body);
    else if (body.kind === "ai-chat") await executeAiChat(ctx, body);
    else if (body.kind === "runner-tool") await executeRunnerTool(ctx, body);
    else {
      await store.setJobStatus(body.jobId, "FAILED", { error: `نوع کار ناشناخته: ${body.kind}` });
    }
    return "ack";
  } catch (e) {
    if (isTransient(e) && attempts < 3) {
      await store.setJobStatus(body.jobId, "QUEUED", { error: `تلاش ${attempts} ناموفق: ${friendlyError(e)}` });
      return "retry";
    }
    const message = friendlyError(e);
    await store.setJobStatus(body.jobId, "FAILED", { error: message + " | raw: " + (e instanceof Error ? e.message : String(e)).slice(0,300) });
    if (body.authzId) await store.updateAuthz(body.authzId, { status: "failed" });
    await reply(ctx, `❌ کار ${body.jobId} انجام نشد: ${message}`);
    return "ack";
  }
}

// ------------------------------------------------------- scan authorization
async function requestActiveScan(ctx: Ctx, tool: string, target: string, scope?: string): Promise<void> {
  const check = validateTargetUrl(target);
  if (!check.ok || !check.url) {
    return reply(ctx, `هدف اسکن فعال رد شد: ${check.reason} (حتی با تأیید تو، آدرس داخلی/متادیتا اسکن نمی‌شود)`);
  }
  const projectId = await activeProjectId(ctx);
  const job = await ctx.store.createJob(ctx.userId, `active-${tool}`, `${tool} ${check.url}`,
    { chatId: ctx.chatId, projectId, status: "WAITING_FOR_APPROVAL" });
  const authz = await ctx.store.createAuthz(ctx.userId, ctx.chatId, tool, check.url.toString(),
    scope || `فقط ${check.url.hostname} با ابزار ${tool}`);
  await ctx.store.updateAuthz(authz.id, { jobId: job.id });
  await ctx.store.audit(ctx.userId, "authz-request", `${tool} ${check.url}`);
  const runnerNote = runnerConfigured(ctx.env)
    ? "Runner وصل است؛ بعد از تأیید، کار در صف اجرا می‌شود."
    : "⚠️ Runner هنوز وصل نیست؛ حتی بعد از تأیید، اجرا انجام نمی‌شود تا RUNNER_API_URL/RUNNER_API_SECRET تنظیم شود. مجوزت ثبت می‌شود ولی نتیجه‌ای ساخته نمی‌شود.";
  await reply(ctx, [
    "⚠️ درخواست اسکن فعال — نیازمند تأیید محدوده",
    `ابزار: ${tool}`,
    `هدف: ${check.url}`,
    `محدوده: ${authz.scope}`,
    `Job: ${job.id} | مجوز: ${authz.id} (۳۰ دقیقه اعتبار)`,
    runnerNote,
    "با تأیید، مسئولیت داشتن مجوز روی این هدف با توست.",
  ].join("\n"), { reply_markup: confirmKeyboard(authz.id) });
}

async function decideAuthz(ctx: Ctx, authzId: string, approved: boolean): Promise<void> {
  const authz = await ctx.store.getAuthz(authzId);
  if (!authz || authz.ownerId !== ctx.userId) return reply(ctx, "این درخواست مجوز پیدا نشد.");
  if (authz.status === "expired") {
    if (authz.jobId) await ctx.store.setJobStatus(authz.jobId, "FAILED", { error: "مجوز منقضی شد" });
    return reply(ctx, "⏰ این مجوز منقضی شده؛ دوباره درخواست بده.");
  }
  if (authz.status !== "pending") return reply(ctx, `این مجوز قبلاً تعیین تکلیف شده (${authz.status}).`);
  if (!approved) {
    await ctx.store.updateAuthz(authzId, { status: "rejected", decidedAt: new Date().toISOString() });
    if (authz.jobId) await ctx.store.setJobStatus(authz.jobId, "CANCELLED");
    await ctx.store.audit(ctx.userId, "authz-rejected", `${authz.tool} ${authz.target}`);
    return reply(ctx, "🚫 اسکن فعال لغو شد؛ هیچ تستی انجام نشد.");
  }
  await ctx.store.updateAuthz(authzId, { status: "confirmed", decidedAt: new Date().toISOString() });
  await ctx.store.audit(ctx.userId, "authz-confirmed", `${authz.tool} ${authz.target} scope=${authz.scope}`);
  if (!runnerConfigured(ctx.env)) {
    if (authz.jobId) {
      await ctx.store.setJobStatus(authz.jobId, "FAILED",
        { error: "مجوز تأیید شد ولی runner پیکربندی نشده است؛ اجرا انجام نشد." });
    }
    return reply(ctx, [
      "✅ محدوده تأیید و ثبت شد، اما اجرا انجام نشد:",
      "Runner ایزوله پیکربندی نشده است (RUNNER_API_URL/RUNNER_API_SECRET نیست).",
      "به‌محض وصل‌شدن runner، دوباره درخواست بده تا با همین روند اجرا شود. نتیجه‌ای ساخته نشد.",
    ].join("\n"));
  }
  const jobId = authz.jobId || (await ctx.store.createJob(ctx.userId, `active-${authz.tool}`,
    `${authz.tool} ${authz.target}`, { chatId: ctx.chatId })).id;
  await reply(ctx, `✅ تأیید شد؛ ${authz.tool} روی ${authz.target} در صف اجرا رفت (Job: ${jobId}).`);
  await dispatch(ctx, {
    kind: "runner-tool", jobId, chatId: ctx.chatId, userId: ctx.userId,
    tool: authz.tool, target: authz.target, authzId: authz.id,
    callbackUrl: ctx.origin ? `${ctx.origin}/runner/callback` : undefined,
  });
}

// ------------------------------------------------------------------ reports
async function sendReport(ctx: Ctx, report: Report, format: "md" | "pdf"): Promise<void> {
  await ctx.store.audit(ctx.userId, "report-download", `${report.id} ${format}`);
  if (format === "pdf") {
    const bytes = reportPdf(`MTP Sentinel AI - ${report.kind} - ${report.id}`, report.markdown);
    await sendDocument(ctx.env, ctx.chatId, `${report.id}.pdf`, bytes,
      `🧾 ${report.title}\nPDF خلاصه ASCII است (فونت/شکل‌دهی فارسی داخل Worker نیست)؛ متن کامل فارسی در Markdown است.`,
      "application/pdf");
  } else {
    await sendDocument(ctx.env, ctx.chatId, `${report.id}.md`,
      new TextEncoder().encode(report.markdown), `📄 ${report.title}`, "text/markdown");
  }
}

// ----------------------------------------------------------------- commands
async function handleCommand(ctx: Ctx, command: string, args: string): Promise<void> {
  const { store } = ctx;
  const argParts = args.split(/\s+/).filter(Boolean);
  switch (command) {
    case "start":
      return reply(ctx, welcomeText(), { reply_markup: mainMenuKeyboard() });
    case "help":
      return reply(ctx, helpText(), { reply_markup: mainMenuKeyboard() });
    case "status":
      return reply(ctx, await statusText(ctx));
    case "tools":
      return reply(ctx, await toolsText(ctx));
    case "projects":
      return reply(ctx, await projectsText(ctx));
    case "project": {
      const [sub, ...rest] = argParts;
      const name = rest.join(" ");
      if (sub === "new" && name) {
        const p = await store.createProject(ctx.userId, name);
        await ctx.session.setActiveProject(ctx.userId, p.id);
        await store.audit(ctx.userId, "project-create", p.name);
        return reply(ctx, `🗂 پروژه «${p.name}» ساخته و فعال شد (${p.id}). فایل بفرستی به همین پروژه وصل می‌شود.`);
      }
      if (sub === "use" && name) {
        const p = await store.findProject(ctx.userId, name);
        if (!p) return reply(ctx, `پروژه‌ای با «${name}» پیدا نشد. /projects`);
        await ctx.session.setActiveProject(ctx.userId, p.id);
        return reply(ctx, `⭐ پروژه فعال: ${p.name} (${p.id})`);
      }
      if (sub === "none" || sub === "off") {
        await ctx.session.setActiveProject(ctx.userId, null);
        return reply(ctx, "پروژه فعال برداشته شد؛ حالا در فضای عمومی هستی.");
      }
      if (sub === "delete" && name) {
        const p = await store.findProject(ctx.userId, name);
        if (!p) return reply(ctx, `پروژه‌ای با «${name}» پیدا نشد.`);
        await store.deleteProject(ctx.userId, p.id);
        if ((await activeProjectId(ctx)) === p.id) await ctx.session.setActiveProject(ctx.userId, null);
        await store.audit(ctx.userId, "project-delete", p.name);
        return reply(ctx, `🗑 پروژه «${p.name}» و فایل‌های ذخیره‌شده‌اش حذف شد.`);
      }
      if (sub === "show") {
        const p = name ? await store.findProject(ctx.userId, name)
          : await store.get("projects", (await activeProjectId(ctx)) || "") as never;
        if (!p) return reply(ctx, "پروژه فعال نداری. /projects");
        const proj = p as unknown as { id: string; name: string; createdAt: string };
        const files = await store.listFiles(ctx.userId, proj.id);
        const notes = await ctx.session.notes(ctx.userId, proj.id);
        return reply(ctx, [
          `🗂 ${proj.name} (${proj.id})`, `ساخته‌شده: ${proj.createdAt.slice(0, 10)}`,
          `فایل‌ها (${files.length}): ${files.map((f) => f.name).join(", ") || "ندارد"}`,
          `یادداشت‌ها: ${notes.length}`,
        ].join("\n"));
      }
      return reply(ctx, "استفاده: /project new <اسم> | use <اسم|id> | show | delete <اسم|id> | none");
    }
    case "files":
      return reply(ctx, await filesText(ctx));
    case "file": {
      if (argParts[0] === "delete" && argParts[1]) {
        const ok = await store.deleteFile(ctx.userId, argParts[1]);
        await store.audit(ctx.userId, "file-delete", argParts[1]);
        return reply(ctx, ok ? "🗑 فایل حذف شد." : "فایلی با این آی‌دی پیدا نشد.");
      }
      const file = argParts[0] ? await store.getFile(ctx.userId, argParts[0]) : null;
      if (!file) return reply(ctx, "استفاده: /file <id> — لیست: /files");
      const bytes = await store.readFileBytes(file);
      if (bytes) return sendDocument(ctx.env, ctx.chatId, file.name, bytes, `📁 ${file.name} (از ${file.storage})`);
      if (file.telegramFileId) {
        return tg(ctx.env, "sendDocument", { chat_id: ctx.chatId, document: file.telegramFileId, caption: `📁 ${file.name} (از file_id تلگرام)` });
      }
      return reply(ctx, "بایت‌های این فایل ذخیره نشده‌اند (R2/KV نبود) و file_id هم ندارد؛ نمی‌توانم برگردانمش.");
    }
    case "jobs":
      return reply(ctx, await jobsText(ctx, Math.min(30, Number(argParts[0]) || 15)));
    case "job": {
      const job = argParts[0] ? await store.getJob(argParts[0]) : null;
      if (!job || job.ownerId !== ctx.userId) return reply(ctx, "کاری با این آی‌دی پیدا نشد. /jobs");
      return reply(ctx, [
        jobLine(job),
        `شروع: ${job.createdAt.slice(0, 16).replace("T", " ")} | به‌روزرسانی: ${job.updatedAt.slice(0, 16).replace("T", " ")}`,
        ...(job.error ? [`خطا: ${job.error}`] : []),
        ...(job.reportId ? [`گزارش: ${job.reportId} — /report ${job.reportId}`] : []),
        ...(job.result ? ["", job.result.slice(0, 2500)] : []),
      ].join("\n"), { reply_markup: jobKeyboard(job.id, !isTerminal(job.status)) });
    }
    case "clearqueue": {
      const n = await store.clearQueue(ctx.userId);
      await store.audit(ctx.userId, "clear-queue", `${n} jobs`);
      return reply(ctx, n ? `🧹 صف خالی شد مهدی؛ ${n} کار در انتظار/اجرا لغو شد. دیگه چیزی خودکار اجرا نمی‌شه.` : "🧹 صف از قبل خالی بود مهدی؛ کاری در انتظار نیست.");
    }
    case "cancel": {
      if (!argParts[0]) return reply(ctx, "استفاده: /cancel <job-id>");
      const res = await store.cancelJob(ctx.userId, argParts[0]);
      await store.audit(ctx.userId, "job-cancel", argParts[0]);
      return reply(ctx, res.ok
        ? `🚫 کار ${argParts[0]} لغو شد. اگر در حال اجرا بوده، نتیجه‌اش ارسال نمی‌شود.`
        : `لغو نشد: ${res.reason}`);
    }
    case "reports":
      return reply(ctx, await reportsText(ctx));
    case "report": {
      if (!argParts[0]) return reply(ctx, await reportsText(ctx));
      const report = await store.getReport(ctx.userId, argParts[0]);
      if (!report) return reply(ctx, "گزارشی با این آی‌دی پیدا نشد. /reports");
      return sendReport(ctx, report, argParts[1]?.toLowerCase() === "pdf" ? "pdf" : "md");
    }
    case "history":
      return reply(ctx, await historyText(ctx));
    case "clear": {
      await ctx.session.clearHistory(ctx.userId, await activeProjectId(ctx));
      return reply(ctx, "🧹 حافظه گفتگوی این پروژه پاک شد (یادداشت‌ها و گزارش‌ها سر جایشان‌اند).");
    }
    case "note": {
      if (!args) return reply(ctx, "استفاده: /note <متن یادداشت>");
      await ctx.session.addNote(ctx.userId, await activeProjectId(ctx), args);
      return reply(ctx, "📌 یادداشت توی حافظه پروژه ذخیره شد.");
    }
    case "notes": {
      const notes = await ctx.session.notes(ctx.userId, await activeProjectId(ctx));
      return reply(ctx, notes.length
        ? ["📌 یادداشت‌های پروژه:", ...notes.map((n) => `• ${n.note}`)].join("\n")
        : "یادداشتی نیست. «یادداشت: …» بفرست.");
    }
    case "scan": case "analyze": {
      if (!argParts[0]) return reply(ctx, "فقط لینک سایت رو بفرست، خودم اسکن پسیو می‌کنم.");
      return startPassiveScan(ctx, argParts[0]);
    }
    case "authorize": {
      const target = argParts.find((a) => /^https?:\/\//.test(a)) || argParts[0];
      if (!target) return reply(ctx, "استفاده: /authorize <url> [nuclei|nmap] [محدوده…]");
      const tool = argParts.includes("nmap") ? "nmap" : "nuclei";
      const scope = argParts.filter((a) => a !== target && a !== tool).join(" ") || undefined;
      return requestActiveScan(ctx, tool, target, scope);
    }
    case "authorizations": case "authz": {
      const list = await store.listAuthz(ctx.userId);
      if (!list.length) return reply(ctx, "مجوز اسکن فعالی ثبت نشده.");
      return reply(ctx, ["🔐 مجوزهای اسکن فعال:",
        ...list.map((a) => `• ${a.id} [${a.tool}] ${a.target} — ${a.status} (تا ${a.expiresAt.slice(0, 16).replace("T", " ")})`),
      ].join("\n"));
    }
    case "tool": {
      const [toolName, ...rest] = argParts;
      if (!toolName) return reply(ctx, await toolsText(ctx));
      const tool = findTool(ctx.env, toolName);
      if (!tool) return reply(ctx, `ابزار «${toolName}» را نمی‌شناسم.\n\n${await toolsText(ctx)}`);
      const target = rest.join(" ");
      if (tool.name === "passive-web-scan") {
        if (!target) return reply(ctx, "لینک سایت را بده.");
        return startPassiveScan(ctx, target.split(/\s+/)[0]);
      }
      if (!target) return reply(ctx, `هدف/ورودی ${tool.name} را بده: /tool ${tool.name} <target>`);
      if (tool.needsApproval) return requestActiveScan(ctx, tool.name, target);
      if (!tool.available) {
        return reply(ctx, tool.environment === "github-actions"
          ? `⛔ ${tool.name} اجرا نشد: این ابزار توی GitHub Actions اجرا می‌شه و هنوز ریپو/توکن گیت‌هاب وصل نیست. Workflow آماده‌ست؛ نتیجه‌ای ساخته نمی‌شود.`
          : `⛔ ${tool.name} اجرا نشد: runner پیکربندی نشده است (RUNNER_API_URL/RUNNER_API_SECRET نیست). نتیجه‌ای ساخته نمی‌شود.`);
      }
      const job = await store.createJob(ctx.userId, `runner-${tool.name}`, `${tool.name} ${target}`,
        { chatId: ctx.chatId, projectId: await activeProjectId(ctx) });
      await store.audit(ctx.userId, "tool-run", `${tool.name} ${target}`);
      const how = await dispatch(ctx, {
        kind: "runner-tool", jobId: job.id, chatId: ctx.chatId, userId: ctx.userId,
        tool: tool.name, target, callbackUrl: ctx.origin ? `${ctx.origin}/runner/callback` : undefined,
      });
      if (how === "queued") await reply(ctx, `🛠 ${tool.name} در صف اجرا رفت (Job: ${job.id}).`);
      return;
    }
    // ---- admin (owner-only already enforced globally) ----
    case "users": {
      const users = await store.list("users", 50) as unknown as Array<{ telegramId: number; username?: string; lastSeen: string }>;
      const admins = [...parseAdminIds(ctx.env.ADMIN_TELEGRAM_IDS)];
      return reply(ctx, [
        "👥 کاربرها (فقط مالک اجازه دارد؛ بقیه بی‌صدا نادیده گرفته می‌شوند):",
        `allowlist: ${admins.join(", ") || "تنظیم نشده ⚠️"}`,
        ...users.map((u) => `• ${u.telegramId}${u.username ? ` @${u.username}` : ""} — آخرین فعالیت ${u.lastSeen.slice(0, 16).replace("T", " ")}`),
      ].join("\n"));
    }
    case "usage": {
      const s = await store.usageSummary(ctx.userId);
      const lines = [`📈 مصرف ثبت‌شده: ${s.total} رویداد`];
      for (const [kind, n] of Object.entries(s.byKind)) lines.push(`• ${kind}: ${n}`);
      lines.push(`توکن AI (تخمینی، از روی طول متن): ~${s.estTokens}`);
      lines.push("عدد دقیق مصرف Cloudflare/مدل در داشبورد خود سرویس است؛ این شمارش داخلی ربات است.");
      return reply(ctx, lines.join("\n"));
    }
    case "audit": {
      const rows = await store.listAudit(Math.min(40, Number(argParts[0]) || 20));
      if (!rows.length) return reply(ctx, "لاگ حسابرسی خالی است.");
      return reply(ctx, ["🧾 لاگ حسابرسی:",
        ...rows.map((a) => `• ${a.at.slice(0, 16).replace("T", " ")} [${a.action}] ${a.detail.slice(0, 100)}`),
      ].join("\n"));
    }
    case "code": {
      if (/deep|عمیق|github|گیت/.test(args)) {
        const r = await dispatchCodeAnalysis(ctx.env);
        return reply(ctx, r.ok ? `💻 تحلیل عمیق کد توی GitHub Actions شروع شد مهدی 🛡️\nریپو: ${r.repo} (خصوصی)\nنتیجه: ${r.url}` : `⛔ تحلیل عمیق شروع نشد: سکرت GITHUB_TOKEN روی Worker نیست. ریپو وصله (${r.repo})؛ توکن رو توی داشبورد کلادفلر به‌صورت Secret با اسم GITHUB_TOKEN بذار.`);
      }
      return reply(ctx, "💻 تحلیل کد: فایل ZIP یا کد رو همینجا آپلود کن، خودم تحلیلش می‌کنم. برای تحلیل عمیق Semgrep/Trivy/Gitleaks روی ریپوی خصوصی گیت‌هاب بگو: /code deep");
    }
    case "apk": {
      const runId = (args.match(/\d{5,}/) || [])[0];
      if (runId) {
        const r = await dispatchApkAnalysis(ctx.env, runId);
        return reply(ctx, r.ok ? `📱 تحلیل عمیق APK (JADX/APKTool) توی GitHub Actions شروع شد 🛡️\nنتیجه: ${r.url}` : `⛔ شروع نشد: سکرت GITHUB_TOKEN روی Worker نیست یا ورودی کامل نیست. ریپو: ${r.repo}`);
      }
      return reply(ctx, "📱 تحلیل APK: فایل APK رو آپلود کن، خودم چک می‌کنم. تحلیل عمیق JADX/APKTool توی GitHub Actions روی ریپوی خصوصی وصله و با شناسه اجرای حاوی فایل APK اجرا می‌شه: /apk <run_id>");
    }
    case "ctf":
      return reply(ctx, await selfSolveDaily(ctx.env));
    case "training":
      return reply(ctx, args ? teachLesson(args) : trainingText());
    case "skills":
      return reply(ctx, await skillsText(ctx.env));
    case "benchmark":
      return reply(ctx, await benchmarkText(ctx.env));
    case "quota": case "cost":
      return reply(ctx, await quotaText(ctx.env));
    default:
      if (!args) return reply(ctx, helpText(), { reply_markup: mainMenuKeyboard() });
      return handleAiChat(ctx, args);
  }
}

const BLOCKED_TEST_HOSTS = new Set(["example.com","example.org","example.net","test.com","localhost"]);
async function startPassiveScan(ctx: Ctx, url: string): Promise<void> {
  const check = validateTargetUrl(url);
  if (check.ok && check.url && BLOCKED_TEST_HOSTS.has(check.url.hostname.toLowerCase()))
    return reply(ctx, "⛔ اسکن سایت‌های تستی مثل example.com برای همیشه بسته شد مهدی؛ دیگه خودکار یا دستی اسکن نمی‌شن و توکنی نمی‌سوزونن. لینک سایت واقعی خودت رو بده.");
  if (!check.ok) return reply(ctx, `اسکن انجام نشد: ${check.reason}`);
  const q = await quotaCheck(ctx.env, "passive-scan");
  if (!q.ok) return reply(ctx, `🆓 سقف رایگان اسکن امروز پر شده (${q.used}/${q.cap})؛ فردا دوباره. منبع پولی فعال نمی‌کنم.`);
  await quotaRecord(ctx.env, "passive-scan");
  const cacheKey = `scancache:${url}`;
  const [ackId, cached] = await Promise.all([
    ack(ctx, `🛡 گرفتم مهدی، دارم ${url} رو چک می‌کنم…`),
    ctx.env.CACHE?.get(cacheKey).catch(() => null) ?? Promise.resolve(null),
  ]);
  if (cached) return editOrSend(ctx, ackId, `${cached}\n\n⚡ (از حافظه ۱۰ دقیقه اخیر؛ برای اسکن تازه بگو «دوباره اسکن کن ${url}»)`);
  const inflightKey = `scaninflight:${url}`;
  if (await ctx.env.CACHE?.get(inflightKey).catch(() => null)) return editOrSend(ctx, ackId, "⏳ همین اسکن الان در حال اجراست مهدی؛ تکراری نمی‌فرستم، نتیجه‌اش میاد.");
  await ctx.env.CACHE?.put(inflightKey, "1", { expirationTtl: 120 }).catch(() => undefined);
  try {
    const projectId = await activeProjectId(ctx);
    const scan = await passiveScan(url);
    const simple = simpleScanReport(scan);
    await editOrSend(ctx, ackId, simple);
    background(ctx, (async () => {
      const job = await ctx.store.createJob(ctx.userId, "passive-web-scan", url, { chatId: ctx.chatId, projectId, status: "COMPLETED" });
      const markdown = scanReportMarkdown(scan, job.id);
      const report = await ctx.store.saveReport(ctx.userId, "passive-scan", `اسکن پسیو ${scan.target}`, markdown, { jobId: job.id, projectId });
      await ctx.env.CACHE?.put(cacheKey, simple, { expirationTtl: 600 }).catch(() => undefined);
      await reply(ctx, `📄 گزارش ذخیره شد: ${report.id}`, { reply_markup: reportKeyboard(report.id) });
    })());
  } catch (e) {
    await editOrSend(ctx, ackId, `❌ اسکن انجام نشد: ${friendlyError(e)}`);
  } finally {
    await ctx.env.CACHE?.delete?.(`scaninflight:${url}`).catch(() => undefined);
  }
}

async function handleAiChat(ctx: Ctx, text: string): Promise<void> {
  if (!selectProvider(ctx.env)) return reply(ctx, "مدل AI هنوز پیکربندی نشده است (Workers AI روی اکانت دوم، یا AI_API_KEY/AI_BASE_URL/AI_MODEL). Muse API عمومی برای این ربات فرض نشده؛ تحلیل‌های قطعی بدون مدل هم کار می‌کنن.");
  const q = await quotaCheck(ctx.env, "ai-chat");
  if (!q.ok) return reply(ctx, `🆓 سقف رایگان چت امروز پر شده (${q.used}/${q.cap})؛ اسکن و تحلیل فایل هنوز کار می‌کنه.`);
  await quotaRecord(ctx.env, "ai-chat");
  const [ackId, projectId] = await Promise.all([ack(ctx, "🛡 گرفتم مهدی، دارم فکر می‌کنم…"), activeProjectId(ctx)]);
  try {
    const { answer, module } = await answerAiChat(ctx, text, projectId);
    await editOrSend(ctx, ackId, `🛡 ${answer}`);
    aiBookkeeping(ctx, text, answer, module, projectId);
  } catch (e) {
    await editOrSend(ctx, ackId, `❌ ${friendlyError(e)}`);
  }
}

async function handleIntent(ctx: Ctx, intent: Intent): Promise<void> {
  switch (intent.type) {
    case "status": return reply(ctx, await statusText(ctx));
    case "projects": return reply(ctx, await projectsText(ctx));
    case "files": return reply(ctx, await filesText(ctx));
    case "jobs": return reply(ctx, await jobsText(ctx));
    case "reports": return reply(ctx, await reportsText(ctx));
    case "history": return reply(ctx, await historyText(ctx));
    case "tools": return reply(ctx, await toolsText(ctx));
    case "notes": return handleCommand(ctx, "notes", "");
    case "note-add": return handleCommand(ctx, "note", intent.note);
    case "cancel": return handleCommand(ctx, "cancel", intent.jobId);
    case "project-new": return handleCommand(ctx, "project", `new ${intent.name}`);
    case "project-use": return handleCommand(ctx, "project", `use ${intent.name}`);
    case "active-scan": return requestActiveScan(ctx, intent.tool, intent.target);
    case "passive-scan": return startPassiveScan(ctx, intent.url);
  }
}

async function sendSecurityDigest(env: Env, chatId: number): Promise<void> {
  const { items, sourcesOk } = await collectUpdates();
  const seenRaw = await env.CACHE?.get("secupd:seen").catch(() => null);
  const seen = new Set<string>(seenRaw ? JSON.parse(seenRaw as string) : []);
  const fresh = items.filter((v) => !seen.has(v.id));
  const alert = criticalAlertText(fresh);
  if (alert) await send(env, chatId, alert);
  await send(env, chatId, digestText(items, sourcesOk, new Set(fresh.map((v) => v.id))));
  const merged = [...new Set([...seen, ...items.map((v) => v.id)])].slice(-500);
  await env.CACHE?.put("secupd:seen", JSON.stringify(merged)).catch(() => undefined);
  await env.CACHE?.put("secupd:last", new Date().toISOString()).catch(() => undefined);
}


async function selfSolveDaily(env: Env): Promise<string> {
  const c = dailyChallenge();
  const hits = solveCtf(c.body);
  const solved = hits.some(h => h.flag === c.flag);
  const method = hits.find(h => h.flag === c.flag)?.method || c.hint;
  const lastDate = await env.CACHE?.get("ctf:self:last").catch(() => null);
  const already = lastDate === c.date;
  let score = Number(await env.CACHE?.get("ctf:self:score").catch(() => 0)) || 0;
  if (!already) {
    if (solved) score += 10;
    await env.CACHE?.put("ctf:self:score", String(score)).catch(() => undefined);
    await env.CACHE?.put("ctf:self:last", c.date).catch(() => undefined);
    const log = `${c.date} ${c.category} ${solved ? "✅ +10" : "❌ 0"} (جمع ${score}) — درس: ${lessonFor(c)}`;
    const old = await env.CACHE?.get("ctf:self:log").catch(() => null);
    await env.CACHE?.put("ctf:self:log", [log, ...(old ? [old as string] : [])].join("\n").slice(0, 3000)).catch(() => undefined);
    await addLearning(env, { challengeId: `daily-${c.date}`, category: c.category,
      hypothesis: c.hint, toolsUsed: ["ctf-solver"], output: method, verified: solved,
      solution: solved ? c.flag : undefined, lesson: lessonFor(c),
      confidence: solved ? 0.95 : 0.4, benchmark: solved ? "+10" : "0" }).catch(() => undefined);
  }
  return selfSolveText(c, solved, method, score, already);
}

async function handleText(ctx: Ctx, text: string): Promise<void> {
  if (wantsTeaching(text)) return reply(ctx, teachLesson(text));
  if (/اخبار امنیت|آپدیت امنیتی|آسیب‌پذیری جدید|آسیب پذیری جدید|security (news|update)|^\/security/.test(text)) {
    await reply(ctx, "🛡 دارم تازه‌ترین آسیب‌پذیری‌ها رو از منابع عمومی چک می‌کنم…");
    return sendSecurityDigest(ctx.env, ctx.chatId);
  }
  if (wantsTechnical(text) || wantsSimple(text)) {
    const reports = await ctx.store.listReports(ctx.userId, 1);
    if (!reports.length) return reply(ctx, "هنوز گزارشی ندارم مهدی؛ لینک سایت یا فایل بفرست تا چک کنم.");
    const full = await ctx.store.getReport(ctx.userId, reports[0].id);
    const md = full?.markdown || "";
    if (wantsTechnical(text)) {
      const idx = md.indexOf(TECHNICAL_MARKER);
      return reply(ctx, idx >= 0 ? md.slice(idx + TECHNICAL_MARKER.length) : md);
    }
    const idx = md.indexOf(TECHNICAL_MARKER);
    return reply(ctx, idx >= 0 ? md.slice(0, idx) : md);
  }
  if (/تمرین امروز|تمرین ctf|چالش امروز/i.test(text)) {
    return reply(ctx, await selfSolveDaily(ctx.env));
  }
  if (/نمره تمرین|امتیاز ctf/i.test(text)) {
    const score = Number(await ctx.env.CACHE?.get("ctf:self:score").catch(() => 0)) || 0;
    const log = await ctx.env.CACHE?.get("ctf:self:log").catch(() => null);
    return reply(ctx, `🏆 نمره تمرین‌های خودم: ${score}\n${log || "هنوز تمرینی ثبت نشده؛ بگو «تمرین امروز» تا خودم حلش کنم."}`);
  }
  if (/MTP\{[^}]+\}/.test(text)) {
    return reply(ctx, "لازم نیست تو حلش کنی مهدی 😄 تمرین روزانه رو خودم حل می‌کنم و نتیجه و درسش رو بهت می‌گم. بگو «تمرین امروز».");
  }
  if (/صف رو خالی کن|صف را خالی کن|خالی کردن صف|clear\s*queue/i.test(text)) return handleCommand(ctx, "clearqueue", "");
  const cmd = parseCommand(text);
  if (cmd) return handleCommand(ctx, cmd.command, cmd.args);
  const intent = parseIntent(text);
  if (intent) return handleIntent(ctx, intent);
  return handleAiChat(ctx, text);
}

// ---------------------------------------------------------------- documents
interface TgDocument { file_id: string; file_name?: string; file_size?: number; }
async function handleDocument(ctx: Ctx, doc: TgDocument, caption?: string): Promise<void> {
  const { env, store } = ctx;
  const kind = classifyFile(doc.file_name || "");
  if ((doc.file_size || 0) > MAX_UPLOAD_BYTES) {
    return reply(ctx, "فایل از سقف ۲۰ مگابایت Bot API بزرگ‌تر است؛ دانلودش نمی‌توانم بکنم.");
  }
  const projectId = await activeProjectId(ctx);
  await reply(ctx, `🛡 فایل «${doc.file_name}» (${fileKindFa(kind)}) رسید؛ دارم خودم تحلیلش می‌کنم…`);
  const job = await store.createJob(ctx.userId, `file-${kind}`, doc.file_name || kind,
    { chatId: ctx.chatId, projectId });
  try {
    await store.setJobStatus(job.id, "RUNNING");
    const metaRes = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/getFile?file_id=${encodeURIComponent(doc.file_id)}`);
    const meta = (await metaRes.json()) as { result?: { file_path?: string } };
    if (!meta.result?.file_path) throw new Error("getFile ناموفق بود");
    const fileRes = await fetch(`https://api.telegram.org/file/bot${env.TELEGRAM_BOT_TOKEN}/${meta.result.file_path}`);
    if (!fileRes.ok) throw new Error(`دانلود فایل HTTP ${fileRes.status}`);
    const buf = new Uint8Array(await fileRes.arrayBuffer());
    const report = kind === "apk"
      ? await analyzeApk(buf, doc.file_name || "app.apk")
      : await analyzeArchiveOrCode(buf, doc.file_name || "file");
    const saved = await store.saveFile({
      ownerId: ctx.userId, projectId, name: doc.file_name || "file", kind,
      size: buf.length, telegramFileId: doc.file_id,
    }, buf);
    const markdown = fileReportMarkdown(report, saved.name, job.id);
    const savedReport = await store.saveReport(ctx.userId, `file-${kind}`,
      `تحلیل ${saved.name}`, markdown, { jobId: job.id, projectId });
    await store.setJobStatus(job.id, "COMPLETED", { result: markdown, reportId: savedReport.id });
    await store.audit(ctx.userId, "file-analysis", saved.name);
    await store.recordUsage(ctx.userId, "file-analysis", { detail: saved.name });
    const where = {
      r2: "بایت‌ها در R2 ذخیره شد", kv: "بایت‌ها در KV ذخیره شد",
      "telegram-only": "⚠️ R2/KV برای بایت‌ها نبود؛ فقط file_id تلگرام نگه داشته شد",
      none: "⚠️ بایت‌ها ذخیره نشد",
    }[saved.storage];
    await reply(ctx, `${simpleFileReport(report, saved.name)}\n\n📁 فایل ثبت شد: ${saved.id}${projectId ? " (پروژه فعال)" : ""} — ${where}.`);
    await reply(ctx, `📄 گزارش ذخیره شد: ${savedReport.id}`, { reply_markup: reportKeyboard(savedReport.id) });
    if (caption) await handleText(ctx, `${caption}\n\n[گزارش تحلیل فایل]\n${reportText(report).slice(0, 2000)}`);
  } catch (e) {
    await store.setJobStatus(job.id, "FAILED", { error: friendlyError(e) });
    await reply(ctx, `تحلیل فایل انجام نشد: ${friendlyError(e)}`);
  }
}

// ---------------------------------------------------------------- callbacks
async function handleCallback(ctx: Ctx, data: string): Promise<void> {
  const [head, action, id] = data.split(":");
  if (head === "menu") {
    if (action === "status") return reply(ctx, await statusText(ctx));
    if (action === "projects") return reply(ctx, await projectsText(ctx));
    if (action === "reports") return reply(ctx, await reportsText(ctx));
    if (action === "jobs") return reply(ctx, await jobsText(ctx));
    if (action === "clearqueue") return handleCommand(ctx, "clearqueue", "");
    return reply(ctx, helpText(), { reply_markup: mainMenuKeyboard() });
  }
  if (head === "authz" && id) return decideAuthz(ctx, id, action === "ok");
  if (head === "rep" && id) {
    const report = await ctx.store.getReport(ctx.userId, id);
    if (!report) return reply(ctx, "این گزارش پیدا نشد.");
    return sendReport(ctx, report, action === "pdf" ? "pdf" : "md");
  }
  if (head === "job" && action === "cancel" && id) return handleCommand(ctx, "cancel", id);
  if (head === "proj" && action === "use" && id) return handleCommand(ctx, "project", `use ${id}`);
  return reply(ctx, helpText(), { reply_markup: mainMenuKeyboard() });
}

// ------------------------------------------------------------------- worker
interface TgUpdate {
  message?: {
    chat: { id: number }; from?: { id: number; username?: string }; text?: string;
    document?: TgDocument; caption?: string;
  };
  callback_query?: { id: string; from: { id: number; username?: string }; message?: { chat: { id: number } }; data?: string };
}

export default {
  async fetch(req: Request, env: Env, execCtx?: { waitUntil(p: Promise<unknown>): void }): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname === "/health") {
      const store = getStore(env);
      return Response.json({
        ok: true, service: "mtp-sentinel-ai",
        bindings: {
          d1: Boolean(env.DB), r2: Boolean(env.FILES), kv: Boolean(env.CACHE),
          queue: Boolean(env.JOBS), durableObject: Boolean(env.SESSION), ai: Boolean(env.AI),
        },
        storeBackend: store.backend, runnerConfigured: runnerConfigured(env),
      });
    }
    if (url.pathname === "/runner/callback" && req.method === "POST") {
      const secret = runnerSecret(env);
      if (!secret || !verifyWebhookSecret(req.headers.get("x-runner-secret"), secret)) {
        return new Response("unauthorized", { status: 401 });
      }
      const body = (await req.json().catch(() => null)) as
        { jobId?: string; ok?: boolean; output?: string; error?: string; exitCode?: number; durationMs?: number } | null;
      if (!body?.jobId) return new Response("bad request", { status: 400 });
      const store = getStore(env);
      const job = await store.getJob(body.jobId);
      if (!job) return Response.json({ ok: false, error: "job not found" }, { status: 404 });
      if (isTerminal(job.status)) return Response.json({ ok: true, duplicate: true });
      const tool = job.kind.replace(/^runner-|^active-/, "");
      const markdown = runnerReportMarkdown(tool, job.input, job.id,
        body.output || body.error || "", { exitCode: body.exitCode, durationMs: body.durationMs });
      const report = await store.saveReport(job.ownerId, `runner-${tool}`, `${tool} (callback)`, markdown,
        { jobId: job.id, projectId: job.projectId });
      await store.setJobStatus(job.id, body.ok === false ? "FAILED" : "COMPLETED",
        { result: markdown, reportId: report.id, error: body.ok === false ? body.error : undefined });
      await store.audit(job.ownerId, "runner-callback", `${job.id} ok=${body.ok !== false}`);
      if (job.chatId) {
        const ctx: Ctx = { env, store, session: sessionClient(env), chatId: job.chatId, userId: job.ownerId, origin: url.origin };
        await reply(ctx, markdown.slice(0, 3500));
        await reply(ctx, `📄 گزارش ذخیره شد: ${report.id}`, { reply_markup: reportKeyboard(report.id) });
      }
      return Response.json({ ok: true });
    }
    if (url.pathname !== "/webhook" || req.method !== "POST") return new Response("not found", { status: 404 });
    if (!verifyWebhookSecret(req.headers.get("x-telegram-bot-api-secret-token"), env.TELEGRAM_WEBHOOK_SECRET)) {
      return new Response("unauthorized", { status: 401 });
    }
    const update = (await req.json().catch(() => null)) as TgUpdate | null;
    if (!update) return new Response("bad request", { status: 400 });
    const fromId = update.message?.from?.id ?? update.callback_query?.from?.id;
    // Owner-only: strangers are silently ignored, no reply, no state written.
    if (!isAuthorized(fromId, env.ADMIN_TELEGRAM_IDS)) return Response.json({ ok: true, ignored: true });
    const chatId = update.message?.chat.id ?? update.callback_query?.message?.chat.id;
    if (!chatId || !fromId) return Response.json({ ok: true });

    const store = getStore(env);
    const username = update.message?.from?.username ?? update.callback_query?.from?.username;
    const ctx: Ctx = { env, store, session: sessionClient(env), chatId, userId: fromId, origin: url.origin,
      waitUntil: execCtx ? (p) => execCtx.waitUntil(p) : undefined };
    background(ctx, store.ensureUser(fromId, username));
    // Return to Telegram instantly; work continues in waitUntil so Telegram
    // never times out/retries and Mehdi sees the ack right away.
    const work = (async () => {
      try {
        if (update.callback_query) {
          await tg(env, "answerCallbackQuery", { callback_query_id: update.callback_query.id });
          await handleCallback(ctx, update.callback_query.data || "");
        } else if (update.message?.document) {
          await handleDocument(ctx, update.message.document, update.message.caption);
        } else if (update.message?.text) {
          await handleText(ctx, update.message.text);
        }
      } catch (e) { await reply(ctx, `❌ ${friendlyError(e)}`).catch(() => undefined); }
    })();
    if (execCtx) { execCtx.waitUntil(work); return Response.json({ ok: true }); }
    await work;
    return Response.json({ ok: true });
  },

  // Daily 09:00 Tehran (05:30 UTC): simple security digest + critical alert.
  async scheduled(_event: unknown, env: Env): Promise<void> {
    const owner = [...parseAdminIds(env.ADMIN_TELEGRAM_IDS)][0];
    if (!owner) return;
    await sendSecurityDigest(env, owner);
    await send(env, owner, await selfSolveDaily(env));
  },

  async queue(
    batch: { messages: Array<{ body: unknown; attempts?: number; ack(): void; retry(): void }> },
    env: Env,
  ): Promise<void> {
    for (const msg of batch.messages) {
      const outcome = await processQueueMessage(env, msg.body, msg.attempts ?? 1);
      if (outcome === "retry") msg.retry();
      else msg.ack();
    }
  },
};
