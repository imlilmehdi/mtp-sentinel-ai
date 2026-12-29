# استقرار (DEPLOYMENT)

راهنمای استقرار MTP Sentinel AI روی Cloudflare Workers (اکانت دوم، جدا از میویی) +
ربات تلگرام جدا + GitHub Actions برای تحلیل استاتیک. همه‌چیز روی سهمیهٔ رایگان طراحی
شده؛ محدودیت‌ها و هشدارهای هزینه در `ZERO_COST.md` و قانون‌های امنیتی در `SECURITY.md`
است. این سند راهنماست؛ هیچ مرحله‌ای از طرف تو اجرا نشده و مقدار هیچ سکرتی اینجا نیست.

## پیش‌نیازها

- اکانت دوم Cloudflare (پلن Free؛ پلن Paid را فعال نکن مگر آگاهانه) و `wrangler`
  لاگین‌شده روی همان اکانت — قبل از هر دستوری مطمئن شو روی اکانت درست هستی.
- ربات تلگرام جدا (توکن از BotFather) و آی‌دی عددی تلگرام مالک.
- Node.js برای تست/باندل محلی (`package.json`: ‏`npm test`، `npm run typecheck`،
  `npm run bundle`).
- ریپوی گیت‌هاب **خصوصی** (پایین‌تر) و سقف خرج حساب روی ۰ دلار.

## ۱) منابع Cloudflare

در `wrangler.jsonc` این بایندینگ‌ها تعریف شده‌اند: Workers AI (`AI`)، ‏D1 (`DB`،
دیتابیس `mtp-sentinel`)، ‏R2 (`FILES`، باکت `mtp-sentinel-files`)، ‏KV (`CACHE`)،
Queue (`JOBS`، صف `mtp-sentinel-jobs`) و Durable Object (`SESSION`).

1. منابعی را که هنوز ساخته نشده‌اند در اکانت دوم بساز (D1، ‏R2، ‏KV، ‏Queue).
   توجه: فعال‌سازی R2 ممکن است روش پرداخت بخواهد و مازادش صورت‌حساب می‌شود،
   مسدود نمی‌شود (`ZERO_COST.md`).
2. مقدار `REPLACE_ME_D1_ID` در `wrangler.jsonc` را با آی‌دی واقعی D1 عوض کن و آی‌دی
   KV را با namespace واقعی اکانت دوم تطبیق بده. آی‌دی منابع سکرت نیست، ولی توکن‌ها هستند.
3. اگر منبعی ساخته نشود، Worker با fallback کار می‌کند (D1 → KV → DO → حافظه؛ بایت
   فایل R2 → KV تا ۸MB → فقط `file_id` تلگرام) و `/status` صادقانه می‌گوید چه چیزی
   وصل نیست. fallback به معنی «همه‌چیز وصل است» نیست.

## ۲) سکرت‌ها

فقط با `wrangler secret put <NAME>` (مقدار را تعاملی وارد کن؛ در دستور/تاریخچهٔ
shell/فایل/گیت نیاور):

- `TELEGRAM_BOT_TOKEN` — توکن ربات جدا
- `TELEGRAM_WEBHOOK_SECRET` — رشتهٔ تصادفی بلند برای `secret_token` وب‌هوک
- `ADMIN_TELEGRAM_IDS` — allowlist عددی مالک
- اختیاری، فقط با runner واقعی: `RUNNER_API_URL` و `RUNNER_API_SECRET`
  (بدون این‌ها ابزارهای runner ⛔ هستند و نتیجه‌ای ساخته نمی‌شود)

## ۳) مایگریشن، تست، دیپلوی

```bash
npm test
npm run typecheck
npm run bundle
wrangler d1 migrations apply mtp-sentinel --remote   # اگر D1 ساخته شده
wrangler deploy
```

جدول `sentinel_docs` را خود Worker هم به‌صورت lazy می‌سازد، پس بدون مایگریشن هم
کار می‌کند؛ ولی مایگریشن صریح تمیزتر است. بعد از دیپلوی، webhook را با همان
`TELEGRAM_WEBHOOK_SECRET` به‌عنوان `secret_token` ست کن (از مسیر امن خودت؛ توکن ربات
را در URL/لاگ/اسکرین‌شات منتشر نکن) و در ربات `/status` را بزن تا وضعیت واقعی
بایندینگ‌ها را ببینی. تست خاموشی/سقف‌ها را هم در عمل چک کن؛ «دیپلوی شد» یعنی
«درخواست قبول شد»، نه «همهٔ مسیرها سالم‌اند».

بازگردانی (rollback): از تاریخچهٔ دیپلوی‌های Worker در داشبورد/wrangler به نسخهٔ
قبلی برگرد؛ سکرت‌ها و دادهٔ D1/KV/R2 با rollback کد عوض نمی‌شوند. اگر سکرتی لو رفته
بود، rollback کافی نیست: rotate کن (`SECURITY.md`).

## ۴) ریپوی گیت‌هاب و Actions

1. **قبل از اولین push**: `.deploy-secrets.json` و هر فایل سکرت دیگر را به
   `.gitignore` اضافه کن و `git status` را خط‌به‌خط چک کن (`SECURITY.md`).
2. ریپو را **خصوصی** بساز. عمومی‌کردن برای «دقیقهٔ نامحدود Actions» ممنوع است؛
   روی خصوصی با GitHub Free حدود ۲٬۰۰۰ دقیقهٔ لینوکس در ماه و ۵۰۰ MB فضای آرتیفکت
   داری که بین ریپوهای خصوصی حسابت مشترک است (`ZERO_COST.md`).
3. بعد از push، از تب Actions یک اجرای دستی `code-analysis` بگیر و آرتیفکت گزارش را
   دانلود و بررسی کن. این workflow روی push به `main`/`master` هم اجرا می‌شود
   (تغییر فقط‌مستندات اجرایش نمی‌کند) و هیچ سکرتی لازم ندارد.
4. مصرف دقیقه/فضا را در Billing حساب زیر نظر بگیر و سقف خرج را ۰ نگه دار.

## ۵) تحلیل APK در Actions (placeholder ورودی)

`apk-analysis.yml` آماده است ولی **ورودی‌اش placeholder است**: `workflow_dispatch`
روی گیت‌هاب آپلود فایل ندارد، پس APK باید از قبل به‌صورت آرتیفکتِ یک اجرای قبلی همین
ریپو وجود داشته باشد و تو `source_run_id` + `artifact_name` را بدهی. تولید آن آرتیفکت
(آپلودر مورداعتماد، مثلاً runner ایزوله یا workflow آیندهٔ فقط‌مالک) هنوز پیاده نشده؛
تا آن روز این مسیر end-to-end نیست و نباید وانمود شود که هست. ورودی URL و APK
کامیت‌شده عمداً پشتیبانی نمی‌شوند (دلیل در `SECURITY.md`).

وقتی آرتیفکت ورودی وجود داشت:

- دستی: Actions → ‏`apk-analysis` → ‏Run workflow → واردکردن `source_run_id`
  (و در صورت نیاز `artifact_name` و `include_decompiled`).
- یا با `gh workflow run apk-analysis.yml -f source_run_id=<RUN_ID>`.
- یا `repository_dispatch` با `event_type: apk-analysis` و
  `client_payload` شامل `source_run_id`/`artifact_name`/`include_decompiled` —
  فقط با توکن fine-grained محدود به همین ریپو و انقضای کوتاه، و فقط اگر واقعاً
  لازم است.

خروجی پیش‌فرض آرتیفکت گزارش (خلاصه، مانیفست، لاگ‌ها، SHA-256) با نگهداری ۷روزه است؛
خروجی کامل دیکامپایل فقط با `include_decompiled=true` و نگهداری ۳روزه می‌آید. بعد از
دانلود، آرتیفکت‌ها را پاک کن تا فضای ۵۰۰ MB آزاد شود. تحلیل کاملاً استاتیک است:
APK اجرا/نصب نمی‌شود و هیچ هدف شبکه‌ای اسکن نمی‌شود.

## ۶) Runner ایزوله (اختیاری، جدا)

`runner/` سرویس اجرای ابزارهای مجاز روی ماشین خودت است (Docker). تا وقتی
`RUNNER_API_URL`/`RUNNER_API_SECRET` تنظیم نشده، اسکن فعال و اجرای عمیق انجام
نمی‌شود و ربات همین را صریح می‌گوید. اگر runner روی VPS برود هزینه‌اش دیگر صفر
نیست. قرارداد API و جزئیاتش در `README.md` و `runner/README.md` است؛ سکرت runner
باید بلند، تصادفی و جدا از بقیهٔ سکرت‌ها باشد و سرویس نباید بدون احراز هویت روی
اینترنت باز باشد.
