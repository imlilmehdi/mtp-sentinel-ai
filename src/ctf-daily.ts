// Daily CTF practice: locally generated, deterministic, zero AI tokens.
export interface DailyChallenge { date: string; category: string; title: string; body: string; hint: string; flag: string; }
const b64 = (s: string) => btoa(s);
const hex = (s: string) => [...s].map(c => c.charCodeAt(0).toString(16).padStart(2, "0")).join("");
const rot13 = (s: string) => s.replace(/[a-z]/gi, c => { const b = c <= "Z" ? 65 : 97; return String.fromCharCode((c.charCodeAt(0) - b + 13) % 26 + b); });
const WORDS = ["shadow","falcon","cipher","sentinel","midnight","packet","kernel","vault","phoenix","radar","orbit","tunnel","mirror","harbor","quantum","vector","beacon","cipher2","onyx","zephyr"];
function seedNum(date: string): number { let h = 2166136261; for (const c of date) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619); } return Math.abs(h); }
export function dailyChallenge(date = new Date().toISOString().slice(0, 10)): DailyChallenge {
  const n = seedNum(date);
  const w = WORDS[n % WORDS.length], w2 = WORDS[(n >> 3) % WORDS.length];
  const flag = `MTP{${w}_${w2}_${n % 997}}`;
  const cat = n % 5;
  if (cat === 0) return { date, category: "وب (Web Pentest)", title: "ورود ادمین", flag,
    body: `یه صفحه لاگین تمرینی داریم. کوئریش اینه:\nSELECT * FROM users WHERE name='$user' AND pass='$pass'\nفلگ داخل حساب ادمینه و این متن رمز شده‌ست: ${b64(flag)}\n۱) بگو با چه ورودی‌ای لاگین رو دور می‌زنی؟ ۲) فلگ رو رمزگشایی کن و بفرست.`,
    hint: "به کوتیشن و OR فکر کن؛ متن رمز Base64 ـه." };
  if (cat === 1) return { date, category: "کریپتو", title: "پیام دو لایه", flag,
    body: `این پیام دو بار رمز شده: ${b64(hex(flag))}\nفلگ رو دربیار و بفرست.`, hint: "اول Base64، بعد Hex." };
  if (cat === 2) return { date, category: "فارنزیک", title: "رشته‌های فایل", flag,
    body: `از یه فایل مشکوک این رشته‌ها دراومده:\n....ELF....lib.so....${rot13(flag)}..../bin/sh....\nفلگ رو پیدا کن و بفرست.`, hint: "ROT13 ـه؛ هر حرف ۱۳ تا جلو رفته." };
  if (cat === 3) return { date, category: "ریورس", title: "چک پسورد", flag,
    body: `برنامه پسورد رو با XOR کلید 0x2A چک می‌کنه. بایت‌های ذخیره‌شده (hex):\n${[...flag].map(c => (c.charCodeAt(0) ^ 0x2a).toString(16).padStart(2, "0")).join("")}\nفلگ رو دربیار و بفرست.`, hint: "هر بایت رو دوباره با 0x2A XOR کن." };
  return { date, category: "شبکه", title: "پکت گمشده", flag,
    body: `توی ترافیک شبکه این payload دیده شده (hex):\n${hex(flag)}\nفلگ رو دربیار و بفرست.`, hint: "Hex رو به متن برگردون." };
}
export function challengeText(c: DailyChallenge, score: number): string {
  return `🏁 تمرین CTF امروز (${c.date}) — ${c.category}: ${c.title}\n\n${c.body}\n\n💡 راهنمایی: ${c.hint}\nفلگ رو همینجا بفرست تا نمره‌ت ثبت بشه. نمره تا امروز: ${score} 🏆`;
}

const LESSONS: Record<string, string> = {
  "وب (Web Pentest)": "ورودی کاربر نباید مستقیم دستور دیتابیس بشه؛ روش امن آماده (prepared statement) جلوی دور زدن لاگین رو می‌گیره.",
  "کریپتو": "Base64 و Hex رمز واقعی نیستن، فقط شکل متن رو عوض می‌کنن؛ اطلاعات حساس رو هیچ‌وقت این‌طوری قایم نکن.",
  "فارنزیک": "رشته‌های داخل فایل خیلی چیزها رو لو می‌دن؛ قبل از انتشار فایل، متن‌های حساس داخلش رو چک کن.",
  "ریورس": "چک‌کردن پسورد داخل خود برنامه با کلید ثابت ضعیفه؛ امنیت واقعی باید سمت سرور باشه.",
  "شبکه": "ترافیک رمزنشده مثل نامه بازه؛ هرکی وسط راه باشه می‌تونه بخونتش، پس HTTPS لازمه.",
};
export function lessonFor(c: DailyChallenge): string { return LESSONS[c.category] || "هر ورودی رو اول بررسی کن، بعد اعتماد کن."; }
export function selfSolveText(c: DailyChallenge, solved: boolean, method: string, totalScore: number, already: boolean): string {
  return [
    `🛡️ تمرین امروز رو خودم حل کردم مهدی، تو لازم نیست حلش کنی.`,
    ``,
    `🏁 ${c.category}: ${c.title} (${c.date})`,
    solved ? `✅ فلگ رو پیدا کردم: ${c.flag}` : `❌ امروز فلگ رو پیدا نکردم؛ ثبتش کردم تا قوی‌تر بشم.`,
    `🔧 روشم: ${method}`,
    `📚 درسی که یاد گرفتم: ${lessonFor(c)}`,
    ``,
    `🏆 نمره تمرین‌های خودم تا امروز: ${totalScore}${already ? " (امروز قبلاً ثبت شده بود، دوباره نمره نگرفتم)" : ""}`,
    `هر وقت خواستی بگو «آموزش امنیت» تا همین‌ها رو ساده یادت بدم.`,
  ].join("\n");
}
