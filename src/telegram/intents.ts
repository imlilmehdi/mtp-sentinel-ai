/**
 * Chat-centric natural-language routing (Persian first).
 * Pure parsing only — execution lives in src/index.ts.
 */

export type Intent =
  | { type: "status" }
  | { type: "projects" }
  | { type: "project-new"; name: string }
  | { type: "project-use"; name: string }
  | { type: "files" }
  | { type: "jobs" }
  | { type: "reports" }
  | { type: "history" }
  | { type: "tools" }
  | { type: "notes" }
  | { type: "note-add"; note: string }
  | { type: "cancel"; jobId: string }
  | { type: "active-scan"; tool: string; target: string }
  | { type: "passive-scan"; url: string };

const URL_RE = /https?:\/\/[^\s<>"'،؛]+/;
const HOST_RE = /\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?::\d+)?(?:\/[^\s]*)?/;
const ACTIVE_RE = /(اسکن\s*فعال|پنتست|pentest|nuclei|nmap|پورت\s*اسکن|port\s*scan|اکسپلویت|exploit|تست\s*نفوذ)/i;

export function extractUrl(text: string): string | null {
  const m = text.match(URL_RE);
  return m ? m[0].replace(/[).,،؛]+$/, "") : null;
}

/** Detect an active-scan request (needs scope confirmation + runner). */
export function detectActiveScan(text: string): { tool: string; target: string } | null {
  if (!ACTIVE_RE.test(text)) return null;
  const url = extractUrl(text);
  const host = url || (text.match(HOST_RE) || [])[0];
  if (!host) return null;
  const tool = /(nmap|پورت|port)/i.test(text) ? "nmap" : "nuclei";
  return { tool, target: url || `https://${host}` };
}

export function parseIntent(raw: string): Intent | null {
  const text = raw.trim();
  const active = detectActiveScan(text);
  if (active) return { type: "active-scan", ...active };

  let m: RegExpMatchArray | null;
  if ((m = text.match(/^(?:پروژه\s*(?:جدید|بساز|ایجاد کن)|یه?\s*پروژه\s*(?:جدید\s*)?(?:بساز|ایجاد کن))\s*[:：]?\s*(.+)$/))) {
    return { type: "project-new", name: m[1].trim() };
  }
  if ((m = text.match(/^پروژه\s+(.+?)\s+(?:رو\s+)?(?:فعال کن|انتخاب کن|باز کن)$/))) {
    return { type: "project-use", name: m[1].trim() };
  }
  if ((m = text.match(/^(?:برو\s+(?:تو|به)\s+پروژه|پروژه)\s+(.+)$/)) && !/ها|جدید/.test(text)) {
    return { type: "project-use", name: m[1].trim() };
  }
  if (/^(پروژه‌ها|پروژه هام|پروژه‌هام|لیست پروژه|پروژه ها)$/.test(text)) return { type: "projects" };
  if (/^(فایل‌ها|فایل هام|فایل‌هام|لیست فایل|فایل ها)$/.test(text)) return { type: "files" };
  if (/^(کارها|جاب‌ها|جاب ها|لیست کار|وضعیت کارها|کارهای من)$/.test(text)) return { type: "jobs" };
  if (/^(گزارش‌ها|گزارش ها|لیست گزارش|گزارش‌هام)$/.test(text)) return { type: "reports" };
  if (/^(تاریخچه|هیستوری|history)$/i.test(text)) return { type: "history" };
  if (/^(ابزارها|ابزار ها|رانر|runner|tools)$/i.test(text)) return { type: "tools" };
  if (/^(وضعیت|وضعیت سیستم|استاتوس|status)$/i.test(text)) return { type: "status" };
  if (/^(یادداشت‌ها|یادداشت ها|notes)$/i.test(text)) return { type: "notes" };
  if ((m = text.match(/^یادداشت\s*[:：]\s*(.+)$/s))) return { type: "note-add", note: m[1].trim() };
  if ((m = text.match(/^(?:لغو|cancel)\s+(\S+)$/i))) return { type: "cancel", jobId: m[1] };

  const url = extractUrl(text);
  if (url) return { type: "passive-scan", url };
  return null;
}
