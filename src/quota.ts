import type { Env } from "./config/env.ts";
/** Zero-cost quota guard: conservative daily caps, never paid activation. */
export const FREE_LIMITS = {
  workerRequestsPerDay: 100000, aiNeuronsPerDay: 10000, kvReadsPerDay: 100000,
  kvWritesPerDay: 1000, queueOpsPerDay: 10000, d1RowsReadPerDay: 5000000,
  d1RowsWrittenPerDay: 100000, r2StorageGb: 10, githubActionsMinutesPrivatePerMonth: 2000,
} as const;
export const DAILY_CAPS = { "ai-chat": 200, "passive-scan": 50, "file-analysis": 50, "runner-tool": 20, "github-actions": 20 } as const;
export type QuotaKind = keyof typeof DAILY_CAPS;
const day = () => new Date().toISOString().slice(0, 10);
export async function quotaCheck(env: Env, kind: QuotaKind): Promise<{ ok: boolean; used: number; cap: number }> {
  const cap = DAILY_CAPS[kind];
  const used = Number(await env.CACHE?.get(`quota:${day()}:${kind}`).catch(() => 0)) || 0;
  return { ok: used < cap, used, cap };
}
export async function quotaRecord(env: Env, kind: QuotaKind): Promise<void> {
  const key = `quota:${day()}:${kind}`;
  const used = Number(await env.CACHE?.get(key).catch(() => 0)) || 0;
  await env.CACHE?.put(key, String(used + 1), { expirationTtl: 172800 }).catch(() => undefined);
}
export async function quotaText(env: Env): Promise<string> {
  const lines = ["🆓 مصرف و سقف رایگان امروز (محافظ داخلی، هیچ منبع پولی خودکار فعال نمی‌شود):"];
  for (const kind of Object.keys(DAILY_CAPS) as QuotaKind[]) {
    const q = await quotaCheck(env, kind);
    lines.push(`• ${kind}: ${q.used}/${q.cap}`);
  }
  lines.push(
    `سقف‌های رایگان Cloudflare: Worker ${FREE_LIMITS.workerRequestsPerDay.toLocaleString()}/روز، Workers AI ${FREE_LIMITS.aiNeuronsPerDay.toLocaleString()} نورون/روز، KV نوشتن ${FREE_LIMITS.kvWritesPerDay}/روز`,
    `GitHub Actions خصوصی: ${FREE_LIMITS.githubActionsMinutesPrivatePerMonth} دقیقه/ماه (عمومی رایگان‌تر است، ولی کد خصوصی را عمومی نمی‌کنیم)`,
    "عدد دقیق هر سرویس در داشبورد خودش است؛ این شمارش داخلی ربات برای جلوگیری از سوختن سقف رایگان است.",
  );
  return lines.join("\n");
}
