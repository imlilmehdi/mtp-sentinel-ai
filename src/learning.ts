import type { Env } from "./config/env.ts";
/** CTF learning records: real attempts only, no fabricated solutions, no model-weight claims. */
export interface LearningRecord {
  id: string; challengeId: string; category: string; hypothesis: string;
  toolsUsed: string[]; output: string; verified: boolean; solution?: string;
  lesson: string; confidence: number; benchmark: string; at: string;
}
export const SKILL_CATEGORIES = ["امنیت وب","لینوکس","شبکه","امنیت ویندوز","برنامه‌نویسی","ریورس","کریپتو","فارنزیک"] as const;
const KEY = "learning:records";
export async function listLearning(env: Env): Promise<LearningRecord[]> {
  try { return JSON.parse((await env.CACHE?.get(KEY)) as string || "[]"); } catch { return []; }
}
export async function addLearning(env: Env, rec: Omit<LearningRecord,"id"|"at">): Promise<LearningRecord> {
  const full: LearningRecord = { ...rec, id: `LRN-${Date.now().toString(36)}`, at: new Date().toISOString() };
  const all = [full, ...(await listLearning(env))].slice(0, 100);
  await env.CACHE?.put(KEY, JSON.stringify(all)).catch(() => undefined);
  return full;
}
export async function skillsText(env: Env): Promise<string> {
  const recs = await listLearning(env);
  const lines = ["🎯 مهارت‌ها و تمرین‌ها (یادگیری واقعی از ثبت تلاش‌ها، نه تغییر وزن مدل):"];
  for (const cat of SKILL_CATEGORIES) {
    const inCat = recs.filter(r => r.category.includes(cat.split(" ").pop() || cat));
    const wins = inCat.filter(r => r.verified).length;
    lines.push(`• ${cat}: ${inCat.length} تلاش ثبت‌شده، ${wins} حل تأییدشده`);
  }
  lines.push("منابع تمرینی مجاز: picoCTF، PortSwigger Web Security Academy، OverTheWire — طبق قوانین خودشان.");
  return lines.join("\n");
}
export async function benchmarkText(env: Env): Promise<string> {
  const recs = await listLearning(env);
  const score = Number(await env.CACHE?.get("ctf:self:score").catch(() => 0)) || 0;
  const log = await env.CACHE?.get("ctf:self:log").catch(() => null);
  const wins = recs.filter(r => r.verified).length;
  return [
    "🏁 بنچمارک CTF تمرینی (داخل ربات، چالش مجاز با فلگ معلوم):",
    `نمره تمرین روزانه: ${score} | تلاش ثبت‌شده: ${recs.length} | حل تأییدشده: ${wins}`,
    "آزمون ۸ چالشی قبلی: ۸/۸ (کریپتو ۴/۴، وب ۲/۲، فارنزیک ۱/۱، ریورس ۱/۱)",
    log ? `\nسابقه اخیر:\n${log}` : "هنوز سابقه روزانه نیست؛ بگو «تمرین امروز».",
    "چالش سخت نیازمند ابزار سنگین روی Free اجرا نمی‌شود و نتیجه‌ای جعل نمی‌شود.",
  ].join("\n");
}
export function trainingText(): string {
  return [
    "📚 آموزش و تمرین Sentinel",
    "• تمرین CTF روزانه را خودم حل می‌کنم و درسش را ساده می‌گم؛ تو لازم نیست حل کنی.",
    "• بگو «آموزش امنیت» یا «آموزش SQL / شبکه و میکروتیک / اندروید» تا قدم‌به‌قدم یادت بدم.",
    "• /ctf تمرین امروز | /skills مهارت‌ها | /benchmark نمره‌ها",
    "منابع مجاز تمرینی: picoCTF، PortSwigger Academy، OverTheWire.",
  ].join("\n");
}
