// Daily security digest: public sources only (CISA KEV = actively exploited,
// GitHub Security Advisories, Android bulletin page). Simple Persian output:
// where the problem is, what danger it creates, how to fix it.
// POCs are summarized for defense/lab study only — no exploit code is fetched
// or reproduced, and nothing here helps spyware or bypassing other people's
// devices/accounts.

export interface VulnItem {
  id: string; // CVE id
  title: string;
  product: string;
  date: string; // ISO date added/published
  danger: string; // simple Persian
  fix: string; // simple Persian
  critical: boolean;
  android: boolean;
  source: string;
  url: string;
}

const UA = { "user-agent": "MTP-Sentinel-AI/1.0 (personal security digest)" };

async function fetchJson(url: string, timeoutMs = 12000): Promise<unknown | null> {
  try {
    const res = await fetch(url, { headers: UA, signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) return null;
    return await res.json();
  } catch { return null; }
}

function dangerFa(text: string): string {
  const t = text.toLowerCase();
  if (/remote code|code execution|arbitrary code/.test(t)) return "مهاجم از راه دور می‌تواند روی دستگاه/سرور دستور اجرا کند.";
  if (/privilege escalation|escalation of privilege/.test(t)) return "مهاجم می‌تواند دسترسی معمولی را به دسترسی مدیر تبدیل کند.";
  if (/authentication bypass|bypass.*auth/.test(t)) return "مهاجم بدون رمز عبور وارد می‌شود.";
  if (/information disclosure|data leak|exposure/.test(t)) return "اطلاعات خصوصی لو می‌رود.";
  if (/denial of service|dos/.test(t)) return "سرویس از کار می‌افتد.";
  if (/sql injection/.test(t)) return "مهاجم از دیتابیس اطلاعات می‌کشد.";
  if (/cross-site scripting|xss/.test(t)) return "کد مخرب در مرورگر کاربر اجرا می‌شود.";
  return "مهاجم از این سوراخ سوءاستفاده می‌کند؛ همین حالا در دنیای واقعی دارد استفاده می‌شود.";
}

/** CISA Known Exploited Vulnerabilities: flaws attackers are using right now. */
export async function fetchKev(days = 14): Promise<VulnItem[]> {
  const data = await fetchJson("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json") as
    { vulnerabilities?: Array<Record<string, string>> } | null;
  if (!data?.vulnerabilities) return [];
  const cutoff = Date.now() - days * 86400_000;
  return data.vulnerabilities
    .filter((v) => Date.parse(v.dateAdded || "") >= cutoff)
    .sort((a, b) => Date.parse(b.dateAdded) - Date.parse(a.dateAdded))
    .slice(0, 30)
    .map((v) => ({
      id: v.cveID,
      title: v.vulnerabilityName || v.cveID,
      product: `${v.vendorProject || ""} ${v.product || ""}`.trim(),
      date: v.dateAdded,
      danger: dangerFa(`${v.vulnerabilityName} ${v.shortDescription || ""}`),
      fix: "به آخرین نسخه به‌روز کن؛ اگر آپدیت نیست، موقتاً از اینترنت جداش کن.",
      critical: (v.knownRansomwareCampaignUse || "").toLowerCase() === "known",
      android: /android|google.*pixel|samsung/i.test(`${v.vendorProject} ${v.product}`),
      source: "CISA KEV (در حال سوءاستفاده واقعی)",
      url: `https://nvd.nist.gov/vuln/detail/${v.cveID}`,
    }));
}

/** GitHub Security Advisories (public, no key): recent high/critical. */
export async function fetchGithubAdvisories(): Promise<VulnItem[]> {
  const data = await fetchJson("https://api.github.com/advisories?per_page=30&sort=published&direction=desc") as
    Array<Record<string, unknown>> | null;
  if (!Array.isArray(data)) return [];
  const cutoff = Date.now() - 7 * 86400_000;
  return data
    .filter((a) => Date.parse(String(a.published_at || "")) >= cutoff)
    .filter((a) => ["critical", "high"].includes(String(a.severity || "").toLowerCase()))
    .slice(0, 15)
    .map((a) => {
      const cve = String(a.cve_id || a.ghsa_id || "");
      const pkgs = Array.isArray(a.vulnerabilities)
        ? (a.vulnerabilities as Array<Record<string, unknown>>).map((v) =>
            String((v.package as Record<string, unknown>)?.name || "")).filter(Boolean).join("، ")
        : "";
      return {
        id: cve,
        title: String(a.summary || cve).slice(0, 140),
        product: pkgs || "کتابخانه نرم‌افزاری",
        date: String(a.published_at || "").slice(0, 10),
        danger: dangerFa(String(a.summary || "")),
        fix: "وابستگی‌ها را به نسخه امن به‌روز کن (npm/pip update) و دوباره تست بگیر.",
        critical: String(a.severity).toLowerCase() === "critical",
        android: /android/i.test(`${a.summary} ${pkgs}`),
        source: "GitHub Advisories",
        url: String(a.html_url || `https://nvd.nist.gov/vuln/detail/${cve}`),
      };
    })
    .filter((v) => v.id);
}

/** Android monthly bulletin: pull CVE ids + severity words from the public page. */
export async function fetchAndroidBulletin(): Promise<VulnItem[]> {
  try {
    const now = new Date();
    let ym = "";
    let res: Response | null = null;
    for (let back = 0; back < 3; back++) {
      const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - back, 1));
      ym = `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}-01`;
      res = await fetch(`https://source.android.com/docs/security/bulletin/${ym}`,
        { headers: UA, signal: AbortSignal.timeout(12000) }).catch(() => null);
      if (res?.ok) break;
    }
    if (!res?.ok) return [];
    const html = await res.text();
    const ids = [...new Set(html.match(/CVE-\d{4}-\d{4,7}/g) || [])].slice(0, 12);
    const criticalCount = (html.match(/Critical/gi) || []).length;
    return ids.map((id, i) => ({
      id,
      title: `آسیب‌پذیری اندروید بولتن ${ym.slice(0, 7)}`,
      product: "Android",
      date: ym,
      danger: i === 0 && criticalCount
        ? "بعضی از این‌ها بحرانی‌اند؛ گوشی آپدیت‌نشده در خطر هک از راه دور است."
        : "گوشی‌ای که آپدیت امنیتی ماه را نگرفته، این سوراخ را دارد.",
      fix: "تنظیمات گوشی ← به‌روزرسانی سیستم و آپدیت امنیتی را نصب کن.",
      critical: i === 0 && criticalCount > 0,
      android: true,
      source: "Android Security Bulletin",
      url: `https://source.android.com/docs/security/bulletin/${ym}`,
    }));
  } catch { return []; }
}

export async function collectUpdates(): Promise<{ items: VulnItem[]; sourcesOk: string[] }> {
  const [kev, gh, android] = await Promise.all([fetchKev(), fetchGithubAdvisories(), fetchAndroidBulletin()]);
  const sourcesOk: string[] = [];
  if (kev.length) sourcesOk.push("CISA");
  if (gh.length) sourcesOk.push("GitHub");
  if (android.length) sourcesOk.push("Android");
  const seen = new Set<string>();
  const items = [...kev, ...android, ...gh].filter((v) => {
    if (seen.has(v.id)) return false;
    seen.add(v.id);
    return true;
  });
  // Critical + Android first, then newest.
  items.sort((a, b) =>
    Number(b.critical) - Number(a.critical) ||
    Number(b.android) - Number(a.android) ||
    Date.parse(b.date) - Date.parse(a.date));
  return { items, sourcesOk };
}

export function digestText(items: VulnItem[], sourcesOk: string[], freshIds?: Set<string>): string {
  const today = new Date().toLocaleDateString("fa-IR", { timeZone: "Asia/Tehran" });
  if (!items.length) {
    return `🛡 آپدیت امنیتی روزانه (${today})\nامروز چیز مهم تازه‌ای از منابع عمومی پیدا نشد. خیالت راحت، فردا دوباره چک می‌کنم.`;
  }
  const top = items.slice(0, 6);
  const lines = [
    `🛡 آپدیت امنیتی روزانه (${today})`,
    `از منابع عمومی چک کردم: ${sourcesOk.join("، ") || "—"}. مهم‌ترین‌ها این‌هاست:`,
    "",
  ];
  top.forEach((v, i) => {
    const fresh = freshIds?.has(v.id) ? " 🆕" : "";
    lines.push(
      `${i + 1}) ${v.critical ? "🚨 بحرانی" : "⚠️ مهم"}${fresh} — ${v.product}`,
      `📍 مشکل کجاست: ${v.title} (${v.id})`,
      `⚠️ چه خطری دارد: ${v.danger}`,
      `🔧 چطور درستش کن: ${v.fix}`,
      `🔗 ${v.url}`,
      "",
    );
  });
  const androidItems = items.filter((v) => v.android);
  if (androidItems.length) {
    lines.push(`📱 اندروید: ${androidItems.length} مورد مربوط به گوشی هست؛ آپدیت امنیتی گوشی‌ت رو همین امروز چک کن.`, "");
  }
  lines.push(
    "📚 مطالعه POC: برای هر مورد، لینک بالا توضیح رسمی و راه دفاع را دارد. اگر خواستی، بگو «POC فلان CVE رو ساده توضیح بده» تا منطق حمله و دفاعش را برای آزمایشگاه خودت باز کنم؛ کد حمله به بقیه نمی‌سازم.",
    "هر وقت خواستی تازه‌ترین‌ها را ببینی بگو: «اخبار امنیت»",
  );
  return lines.join("\n");
}

export function criticalAlertText(items: VulnItem[]): string | null {
  const crit = items.filter((v) => v.critical);
  if (!crit.length) return null;
  const lines = ["🚨 هشدار فوری امنیتی مهدی!", "این‌ها همین حالا در دنیای واقعی دارند سوءاستفاده می‌شوند:", ""];
  for (const v of crit.slice(0, 4)) {
    lines.push(`• ${v.product} (${v.id})`, `⚠️ ${v.danger}`, `🔧 ${v.fix}`, `🔗 ${v.url}`, "");
  }
  return lines.join("\n").trim();
}
