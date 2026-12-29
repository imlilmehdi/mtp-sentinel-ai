# MTP Sentinel AI

دستیار شخصی مهندسی نرم‌افزار و امنیت سایبری مهدی، روی Cloudflare Workers + ربات تلگرام.
مصرفش از ایجنت میویی جداست: اکانت دوم کلادفلر، ربات جدا، Workers AI جدا.
**فقط مالک** (allowlist عددی `ADMIN_TELEGRAM_IDS`)؛ بقیه بی‌صدا نادیده گرفته می‌شوند.
چت‌محور و فارسی: زبان طبیعی + دستورها + دکمه تأیید فقط جایی که لازم است.

## قابلیت‌ها
- ✅ اسکن پسیو واقعی سایت (هدر/کوکی/تکنولوژی، محافظ SSRF) با لینک یا `/scan`؛ از صف (Queue) اجرا می‌شود اگر بایندینگ باشد، وگرنه inline.
- ✅ تحلیل استاتیک APK/ZIP/کد داخل Worker؛ هیچ کدی اجرا نمی‌شود و مقدار رازها هرگز در گزارش نمی‌آید (فقط نوع و تعداد). APK: مجوزها، کامپوننت exported و دیپ‌لینک، debuggable/allowBackup/usesCleartextTraffic (در AXML باینری به‌صورت hint، نه مقدار ساختگی)، SDK ردیاب/تبلیغات، راز هاردکد در رشته‌های DEX، رمزنگاری ضعیف، WebView/JS bridge و URLهای پاک‌سازی‌شده. ZIP/کد: deserialization، path traversal/Zip Slip، SSRF، JWT، CORS ‏`*`، debug فعال، TLS بدون بررسی و…؛ مانیفست‌های `package.json`/`requirements.txt`/`composer.json`/`go.mod` پارس و با API رایگان OSV.dev چک می‌شوند (فقط نام/نسخه ارسال می‌شود، تایم‌اوت و fallback آفلاین صادقانه دارد).
- ✅ مدیریت پروژه و فایل: «پروژه جدید X»، «پروژه X رو فعال کن»، `/projects`، `/files`، `/file <id>`، حذف پروژه/فایل. فایل آپلودی به پروژه فعال وصل می‌شود.
- ✅ ذخیره‌سازی با fallback صادقانه: **D1 → KV → Durable Object → حافظه موقت** (وضعیت در `/status`). بایت فایل: **R2** اگر باشد، وگرنه KV (تا ۸MB)، وگرنه فقط `file_id` تلگرام و ربات صریح می‌گوید.
- ✅ حافظه مکالمه و پروژه در **SessionDO** (تاریخچه جدا برای هر پروژه، یادداشت با «یادداشت: …»)؛ fallback KV.
- ✅ صف کار (Queue consumer): اسکن پسیو، چت AI و ابزار runner؛ retry فقط برای خطای گذرا (شبکه/runner 5xx) تا ۳ تلاش، کار لغوشده/خراب ack می‌شود.
- ✅ گزارش‌ها: Markdown فارسی کامل + **PDF** ساخته‌شده داخل Worker (دکمه زیر هر گزارش، `/reports`، `/report <id> [pdf]`). محدودیت صادقانه: فونت/شکل‌دهی فارسی داخل Worker نیست، پس PDF خلاصه ASCII است (آی‌دی، هدف، CWE، شدت) و متن کامل فارسی در Markdown است.
- ✅ دستورهای ادمین: `/status`، `/jobs`، `/job <id>`، `/cancel <id>`، `/users`، `/usage` (توکن تخمینی و برچسب‌خورده)، `/audit`، `/history`، `/tools`.
- ✅ کلاینت runner ایزوله (`RUNNER_API_URL` + `RUNNER_API_SECRET`): رجیستری ابزار با وضعیت واقعی، `GET /health`، `POST /run` با secret، پاسخ ۲۰۲ + callback به `POST /runner/callback` (با `x-runner-secret`). اگر runner تنظیم نشده باشد ابزارها ⛔ هستند و **هیچ نتیجه‌ای ساخته نمی‌شود**.
- ✅ جریان مجوز اسکن فعال: «اسکن فعال https://… با nuclei» یا `/authorize` → ثبت محدوده + دکمه‌های ✅/❌ (اعتبار ۳۰ دقیقه) → بعد از تأیید، اگر runner نباشد صریح می‌گوید اجرا نشد؛ اگر باشد در صف اجرا می‌شود. هدف داخلی/متادیتا حتی با تأیید هم رد می‌شود.

## قرارداد runner
```
GET  {RUNNER_API_URL}/health   -> { ok: true, tools?: string[] }
POST {RUNNER_API_URL}/run      headers: authorization: Bearer <secret>, x-runner-secret: <secret>
                               body: { tool, target, input, jobId, timeoutSec, callbackUrl }
                               -> { ok, output, error?, exitCode?, durationMs? }  یا  202 + callback
POST {worker}/runner/callback  header: x-runner-secret: <secret>
                               body: { jobId, ok, output, error?, exitCode?, durationMs? }
```

## تست و باندل
```bash
npm test        # node --test، بدون وابستگی خارجی — ۱۷ تست
npm run bundle  # esbuild -> dist/index.js
```

## استقرار (هماهنگ‌کننده انجام می‌دهد)
1. سکرت‌ها: `TELEGRAM_BOT_TOKEN`، `TELEGRAM_WEBHOOK_SECRET`، `ADMIN_TELEGRAM_IDS` و در صورت وجود runner: `RUNNER_API_URL` + `RUNNER_API_SECRET`.
2. مایگریشن‌ها: `wrangler d1 migrations apply mtp-sentinel --remote` (جدول `sentinel_docs` را خود Worker هم به‌صورت lazy می‌سازد، پس بدون مایگریشن هم کار می‌کند).
3. `wrangler deploy` و `setWebhook` با `secret_token`.

## پیش‌نیازهای گمشده (صادقانه)
- Runner ایزوله واقعی (Cloudflare Containers/Sandbox یا سرویس جدا) هنوز وصل نیست؛ تا وقتی `RUNNER_API_URL/RUNNER_API_SECRET` تنظیم نشود، اسکن فعال و اجرای کد/APK انجام نمی‌شود.
- اگر D1/R2 در اکانت دوم ساخته نشده باشند، Worker با KV/DO کار می‌کند و `/status` دقیقاً می‌گوید چه چیزی وصل نیست.
- جزئیات گواهی TLS از داخل Worker خوانده نمی‌شود؛ اسکن فعلی پسیو است.
- PDF فارسی کامل نیازمند فونت فارسی تعبیه‌شده و شکل‌دهی متن است که داخل Worker نداریم؛ PDF فعلی خلاصه ASCII است.

## معماری رایگان (Zero-Cost)
- دستورها: `/scan /code /apk /report /ctf /training /skills /benchmark /projects /quota`
- محافظ سقف رایگان (`src/quota.ts`): سقف روزانه داخلی چت/اسکن/فایل؛ هیچ منبع پولی خودکار فعال نمی‌شود.
- رجیستری ابزار با محیط اجرا: Worker (واقعی) / GitHub Actions (Workflow آماده، نیازمند ریپو) / Runner ایزوله (خاموش روی Free).
- یادگیری CTF با رکورد واقعی: فرضیه، ابزار، خروجی، حل تأییدشده، درس، اطمینان (`src/learning.ts`).
- Muse API عمومی برای ربات فرض نشده؛ مدل فعلی Workers AI اکانت دوم است و تحلیل قطعی بدون مدل کار می‌کند.
- D1: توکن فعلی مجوز D1 ندارد (خطای 10000) — در داشبورد به توکن Account→D1→Edit اضافه شود.
- R2: روی اکانت فعال نیست (خطای 10042) — فعال‌سازی از داشبورد لازم است و ممکن است کارت بخواهد؛ فعلاً KV/DO.
- جزئیات: `docs/ZERO_COST.md`، `docs/SECURITY.md`، `docs/DEPLOYMENT.md` و `.github/workflows/`.
