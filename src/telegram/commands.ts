export const COMMANDS: Array<[string, string]> = [
  ["start", "شروع"], ["help", "راهنما"], ["status", "وضعیت سیستم"],
  ["projects", "پروژه‌ها"], ["project", "مدیریت پروژه"], ["files", "فایل‌ها"],
  ["jobs", "کارها"], ["job", "جزئیات کار"], ["cancel", "لغو کار"],
  ["reports", "گزارش‌ها"], ["report", "دریافت گزارش"], ["history", "تاریخچه"],
  ["tools", "ابزارها و runner"], ["tool", "اجرای ابزار runner"],
  ["authorize", "مجوز اسکن فعال"], ["authorizations", "مجوزهای اسکن"],
  ["users", "کاربرها (ادمین)"], ["usage", "مصرف (ادمین)"], ["audit", "لاگ حسابرسی (ادمین)"],
  ["scan", "اسکن پسیو سایت"], ["code", "تحلیل کد"], ["apk", "تحلیل APK"],
  ["ctf", "تمرین CTF"], ["training", "آموزش"], ["skills", "مهارت‌ها"], ["benchmark", "نمره‌ها"], ["quota", "سقف رایگان"], ["note", "یادداشت پروژه"], ["notes", "یادداشت‌ها"], ["clear", "پاک‌کردن حافظه چت"],
];

export function parseCommand(text: string): { command: string; args: string } | null {
  const m = text.trim().match(/^\/([a-z_]+)(?:@\w+)?\s*([\s\S]*)$/i);
  if (!m) return null;
  return { command: m[1].toLowerCase(), args: (m[2] || "").trim() };
}

export function welcomeText(): string {
  return [
    "🛡️ سلام مهدی، به MTP Sentinel AI خوش آمدی.",
    "",
    "MTP از حروف اول نام توست: Mehdi Torkaman Pari.",
    "من دستیار خصوصی خودتم برای ساختن نرم‌افزار و امن‌کردن سایت و سیستمت؛ همه‌چیز رو ساده و خودمونی می‌گم، بدون کلمات قلمبه‌سلمبه.",
    "",
    "کافی است بنویسی چه کاری می‌خواهی:",
    "• لینک سایت بفرست تا بررسی امنیتی انجام دهم.",
    "• APK، فایل ZIP یا کد آپلود کن تا تحلیلش کنم.",
    "• بگو «می‌خوام فلان نرم‌افزار رو بسازم» تا همه مراحل و کدش رو قدم‌به‌قدم بدم.",
    "• گزارش‌ها ساده‌ان: مشکل کجاست، چه خطری داره، چطور درستش کنی. جزئیات فنی رو فقط وقتی می‌فرستم که بگی «جزئیات فنی».",
    "",
    "برای مشاهده راهنمای کامل: /help",
  ].join("\n");
}

export function helpText(): string {
  return [
    "🛡️ راهنمای MTP Sentinel AI",
    "MTP مخفف Mehdi Torkaman Pari است؛ این دستیار خصوصی و چت‌محور فقط برای مهدی کار می‌کند.",
    "",
    "فقط بنویس چه کاری می‌خواهی، مثلاً:",
    "• «این سایت رو چک کن https://site-to.ir» — لینک بده تا اسکن پسیو انجام دهم.",
    "• فایل APK / ZIP / کد بفرست — تحلیلش می‌کنم و به پروژه فعال وصلش می‌کنم.",
    "• «پروژه جدید فروشگاه» / «پروژه‌هام» / «پروژه فروشگاه رو فعال کن»",
    "• «گزارش‌ها» / «کارها» / «تاریخچه» / «ابزارها»",
    "• «یادداشت: دیتابیس روی Postgres هست» — در حافظه پروژه می‌ماند.",
    "• «اسکن فعال https://site-to.ir با nuclei» — ابتدا تأیید محدوده می‌گیرم، سپس runner را به‌کار می‌گیرم.",
    "• «می‌خوام یه نرم‌افزار بسازم» — همه مراحل و کدش رو قدم‌به‌قدم می‌دم، ناز نمی‌کنم 😄",
    "• «آموزش امنیت» — هر موضوعی رو ساده و قدم‌به‌قدم یادت می‌دم.",
    "• تمرین CTF روزانه رو خودم حل می‌کنم و نتیجه و درسش رو می‌گم؛ تو لازم نیست حل کنی.",
    "• «جزئیات فنی» — گزارش کامل فنی آخرین چک رو می‌فرستم؛ پیش‌فرض همه‌چیز ساده‌ست.",
    "",
    "دستورهای اصلی: /scan /code /apk /report /ctf /training /skills /benchmark /projects",
    "وضعیت و مدیریت: /status /files /jobs /history /tools /quota",
    "مدیریت: /users /usage /audit /cancel <job-id>",
  ].join("\n");
}

export function mainMenuKeyboard(): unknown {
  return {
    inline_keyboard: [
      [{ text: "📊 وضعیت", callback_data: "menu:status" }, { text: "🗂 پروژه‌ها", callback_data: "menu:projects" }],
      [{ text: "📄 گزارش‌ها", callback_data: "menu:reports" }, { text: "⚙️ کارها", callback_data: "menu:jobs" }],
      [{ text: "🧹 صف رو خالی کن", callback_data: "menu:clearqueue" }],
    ],
  };
}

export function confirmKeyboard(authzId: string): unknown {
  return {
    inline_keyboard: [[
      { text: "✅ تأیید محدوده و اجرا", callback_data: `authz:ok:${authzId}` },
      { text: "❌ لغو", callback_data: `authz:no:${authzId}` },
    ]],
  };
}

export function reportKeyboard(reportId: string): unknown {
  return {
    inline_keyboard: [[
      { text: "📄 Markdown", callback_data: `rep:md:${reportId}` },
      { text: "🧾 PDF", callback_data: `rep:pdf:${reportId}` },
    ]],
  };
}

export function jobKeyboard(jobId: string, cancellable: boolean): unknown {
  return cancellable
    ? { inline_keyboard: [[{ text: "🚫 لغو این کار", callback_data: `job:cancel:${jobId}` }]] }
    : { inline_keyboard: [] };
}
