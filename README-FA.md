# WandTech Monitor

سیستم مانیتورینگ ترکیبی، سبک و مقاوم در برابر اختلال برای پایش ۲۴ ساعته **وب‌سایت‌های وردپرسی (روی هاست اشتراکی یا VPS)** و **سرورهای لینوکس Ubuntu/Debian** همراه با بازیابی خودکار ایمن سرویس‌ها، محافظت در برابر Crash-Loop، Dead-man's Switch و ارسال هشدار از طریق **تلگرام** و **پیامک خدماتی (ملی‌پیامک)**.

---

## ویژگی‌های کلیدی (v1.2.0)

- **دو حالت استقرار:**
  - **حالت هاست اشتراکی (Worker Only):** بدون نیاز به VPS و دسترسی SSH؛ تنها با استقرار `worker.js` روی کلودفلر، یک یا چند سایت را هم‌زمان پایش کنید.
  - **حالت ترکیبی (Hybrid VPS + Edge):** پایش خارجی هم‌زمان از کلودفلر + پایش داخلی سرور با `systemd timer` و عبور امن اعلان‌های سرور ایران از فیلترینگ.
- **معماری Zero-Secret روی VPS:** توکن ربات تلگرام و اطلاعات پنل پیامک روی سرور لینوکس ذخیره نمی‌شوند. ارتباط سرور با Worker تنها از طریق هدر `X-WandTech-Secret` انجام می‌شود.
- **تشخیص خطای بحرانی وردپرس (حتی در وضعیت HTTP 200):**
  - پشتیبانی از `LC_ALL=C.UTF-8` برای تطبیق دقیق عبارات فارسی و انگلیسی خطاهای وردپرس با محدودیت Stream (حداکثر `32KB`).
  - پشتیبانی از MU-Plugin اختصاصی ضدکش (`wandtech-health.php`) بدون وابستگی به `wp-login.php`.
  - اسکن افزایشی لاگ خطا با Cooldown و سانسور خودکار ایمیل‌ها و کوئری‌های SQL (جلوگیری از نشت PII).
- **پایداری و ایمنی در سطح Production:**
  - **Debounce و تأیید تحویل:** ارسال هشدار پس از شکست متوالی (`FAIL_THRESHOLD`) و ثبت تغییر وضعیت در KV فقط پس از تأیید تلگرام یا ملی‌پیامک (`RetStatus === 1`).
  - **محافظت در برابر Crash-Loop و Alert Storm:** توقف ری‌استارت خودکار پس از ۳ بار شکست متوالی در ۱۵ دقیقه، تست `nginx -t`، گارد دیسک `<98%` برای دیتابیس، و جلوگیری از ارسال هشدارهای تکراری سایت‌ها هنگام مرگ سرویس پایه.
  - **Dead-man's Switch چندسروری:** پشتیبانی از پایش حیات چندین VPS به‌طور هم‌زمان با یک کلید KV.
  - **پایش دقیق منابع:** دیسک و Inode، رویداد `OOM-Killer` کرنل، هم‌زمان‌سازی CPU با `top` (حذف اسپایک‌های ۱ ثانیه‌ای ابتدای اجرا)، تجمیع پروسس‌های هم‌نام، بررسی گواهی SSL مستقیم از Origin، و `REPORT_TZ` بدون تغییر ساعت کل سرور.

---

## بخش اول: راه‌اندازی لایه کلودفلر (الزامی برای هاست اشتراکی و VPS)

### ۱. ساخت فضای ذخیره‌سازی KV و Worker
1. در پنل **Cloudflare** از منوی سمت چپ به **Storage & databases > Workers KV** بروید و یک Namespace با نام `WANDTECH_STATE` بسازید.
2. به بخش **Compute (Workers) > Workers & Pages** بروید، یک Worker جدید بسازید، کد `worker.js` را قرار داده و **Deploy** کنید.
3. در تب **Settings > Bindings** یک **KV Namespace** با نام متغیر دقیق **`STATE_KV`** به `WANDTECH_STATE` متصل کنید.
4. در تب **Settings > Domains & Routes** یک **Custom Domain** از دامنه خودتان (مثلاً `monitor.yourdomain.com`) متصل کنید تا درخواست‌های سرور ایران درگیر فیلترینگ `*.workers.dev` نشوند.

### ۲. تولید کلیدهای امنیتی
```bash
openssl rand -hex 24   # برای PROXY_SECRET
openssl rand -hex 16   # برای wandtech_health (اختیاری در صورت استفاده از MU-Plugin)
openssl rand -hex 24   # برای PROBE_SECRET (اختیاری برای عبور امن از WAF)
```

### ۳. تنظیم متغیرهای محیطی (Variables and Secrets)
| نام متغیر | الزامی | توضیح |
| --- | --- | --- |
| `TARGETS` | بله | آرایه JSON سایت‌ها (تنها مرجع تعریف سایت — حتی برای یک سایت) |
| `PROXY_SECRET` | بله | کلید احراز هویت ارتباط VPS و داشبورد `/` |
| `TG_BOT_TOKEN` | بله | توکن ربات از `@BotFather` (**بدون** پیشوند `bot`) |
| `TG_CHAT_ID` | بله | آیدی عددی چت، گروه یا کانال (`-100...` برای کانال، همراه با دسترسی Admin) |
| `PROBE_SECRET` | خیر | کلید هدر `X-WandTech-Probe` برای سایت‌هایی که `"useProbeSecret": true` دارند |
| `REQUEST_TIMEOUT_MS` | خیر | تایم‌اوت کل درخواست + خواندن بدنه به میلی‌ثانیه (پیش‌فرض: `10000`) |
| `FAIL_THRESHOLD` | خیر | تعداد شکست متوالی قبل از اعلام قطعی (پیش‌فرض: `2`) |
| `HEARTBEAT_TIMEOUT_MIN` | خیر | دقیقه بی‌خبری از سرور قبل از هشدار Dead-man's Switch (پیش‌فرض: `45`) |
| `MP_USERNAME`, `MP_PASSWORD`, `MP_BODY_ID`, `ADMIN_MOBILE` | خیر | مشخصات وب‌سرویس خدماتی ملی‌پیامک (پترن دارای `{0}` و `{1}` بدون لینک؛ محدودیت IP غیرفعال باشد) |

**نمونه مقدار `TARGETS`:**
```json
[
  {
    "name": "MainSite",
    "url": "https://example.com/?wandtech_health=YOUR_HEALTH_KEY",
    "expect": "wandtech_ok",
    "useProbeSecret": true
  },
  {
    "name": "Shop",
    "url": "https://shop.example.com/wp-json/"
  }
]
```
- **`MainSite` (روش پیشنهادی با MU-Plugin):** مناسب سایت‌هایی که `wp-login.php` را مخفی/محدود کرده‌اند یا کش صفحه دارند. پارامتر `"expect": "wandtech_ok"` تأیید می‌کند پاسخ دقیقاً از اندپوینت سلامت آمده است و `"useProbeSecret": true` هدر `X-WandTech-Probe` را فقط به این دامنه می‌فرستد تا کلید به سایت‌های دیگر نشت نکند.
- **`Shop` (روش ساده بدون MU-Plugin):** بررسی استاندارد HTTP (`200..399`) و متن خطای بحرانی وردپرس روی `/wp-json/` بدون نیاز به فایل روی هاست.

### ۴. فعال‌سازی Cron Trigger
در تب **Settings > Triggers > Cron Triggers** مقدار `*/3 * * * *` را اضافه کنید.

---

## بخش دوم: اندپوینت اختصاصی سلامت وردپرس (MU-Plugin)

فایل `wp-content/mu-plugins/wandtech-health.php` را روی سایت خود بسازید:
```php
<?php
/**
 * Plugin Name: WandTech Monitor Health Endpoint
 * Description: Uncached health probe verifying WordPress core and DB connectivity.
 */
if (!defined('ABSPATH')) {
    exit;
}

add_action('init', function () {
    $secret = 'YOUR_HEALTH_KEY';

    if (!isset($_GET['wandtech_health']) || !is_string($_GET['wandtech_health'])) {
        return;
    }

    $provided = wp_unslash($_GET['wandtech_health']);
    if (!hash_equals($secret, $provided)) {
        return;
    }

    if (!headers_sent()) {
        header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
        header('Pragma: no-cache');
        header('X-Accel-Expires: 0');
        header('Content-Type: application/json; charset=utf-8');
    }

    global $wpdb;
    $db_ok = ($wpdb && $wpdb->get_var('SELECT 1') === '1');

    if ($db_ok) {
        http_response_code(200);
        echo wp_json_encode(['status' => 'wandtech_ok', 'db' => 'up']);
    } else {
        http_response_code(500);
        echo wp_json_encode(['status' => 'error', 'db' => 'down']);
    }
    exit;
}, 1);
```

---

## بخش سوم: نصب روی سرور لینوکس (فقط کاربران VPS)

> ⚠️ **هشدار امنیتی:** همیشه از تگ نسخه مشخص استفاده کرده و قبل از اجرا کد را بررسی کنید.

```bash
VERSION="v1.2.0"
sudo curl -fsSL "https://raw.githubusercontent.com/HamxaBoustani/WandTech-Monitor/${VERSION}/wandtech-monitor.sh" -o /usr/local/bin/wandtech-monitor.sh
sudo curl -fsSL "https://raw.githubusercontent.com/HamxaBoustani/WandTech-Monitor/${VERSION}/wandtech-monitor.env.example" -o /etc/wandtech-monitor.env
sudo curl -fsSL "https://raw.githubusercontent.com/HamxaBoustani/WandTech-Monitor/${VERSION}/systemd/wandtech-monitor.service" -o /etc/systemd/system/wandtech-monitor.service
sudo curl -fsSL "https://raw.githubusercontent.com/HamxaBoustani/WandTech-Monitor/${VERSION}/systemd/wandtech-monitor.timer" -o /etc/systemd/system/wandtech-monitor.timer

sudo less /usr/local/bin/wandtech-monitor.sh
sudo chown root:root /usr/local/bin/wandtech-monitor.sh /etc/wandtech-monitor.env
sudo chmod 700 /usr/local/bin/wandtech-monitor.sh
sudo chmod 600 /etc/wandtech-monitor.env

sudo nano /etc/wandtech-monitor.env
sudo systemctl daemon-reload
sudo systemctl enable --now wandtech-monitor.timer
```
> **نکته درباره `NoNewPrivileges=yes` و `PrivateTmp=yes`:** این تنظیمات امنیت سرویس را افزایش می‌دهند و برای دستورات استاندارد (`systemctl restart` به عنوان `root`) کاملاً بدون مشکل کار می‌کنند؛ اما اگر در `MANAGED_SERVICES` اسکریپت سفارشی با `sudo` یا دسترسی به `/tmp` مشترک سیستم تعریف کنید، با خطا مواجه می‌شود.
> **نکته درباره `LOCAL_ORIGIN_IP`:** اگر تمام سایت‌های `SITE_*` روی همین سرور هستند و Nginx روی `127.0.0.1:443` گوش می‌دهد، با ست کردن `LOCAL_ORIGIN_IP=127.0.0.1` هم تست HTTP و هم تست گواهی SSL مستقیم از سرور مبدأ (بدون چرخش از کلودفلر) انجام می‌شود.

---

## تنظیمات امن و اصولی WAF (بدون ایجاد حفره دور زدن فایروال)

- **هرگز** بر اساس نام پارامتر (`uri.query contains "wandtech_health="`) یا `User-Agent` رول Skip در WAF نسازید؛ هر دو به‌سادگی جعل می‌شوند.
- **روش صحیح در Cloudflare WAF:** یک Custom Rule با شرط هدر مخفی بسازید:
  `http.request.headers["x-wandtech-probe"][0] eq "YOUR_PROBE_SECRET" and http.request.uri.path eq "/"`
  *(یا در صورت استفاده نکردن از هدر، شرط را حتماً روی مقدار **کامل** کلید + مسیر `/` بگذارید: `http.request.uri.path eq "/" and http.request.uri.query contains "wandtech_health=YOUR_FULL_HEALTH_KEY"`).*

---

## تست، عیب‌یابی و تغییرات نسخه (Changelog)

```bash
# ۱. تست ارسال تلگرام/پیامک از Worker
curl -i -sS -X POST -H "Content-Type: application/json" -H "X-WandTech-Secret: YOUR_PROXY_SECRET" \
  "https://monitor.yourdomain.com/notify" -d '{"text":"<b>Test</b>","sms":"MainSite;تست"}'

# ۲. مشاهده وضعیت سایت‌ها و Heartbeat در KV (بدون هدر باید 403 بدهد)
curl -sS -H "X-WandTech-Secret: YOUR_PROXY_SECRET" "https://monitor.yourdomain.com/"

# ۳. تست دستی روی VPS و مشاهده لاگ
sudo bash -n /usr/local/bin/wandtech-monitor.sh
sudo systemctl start wandtech-monitor.service
sudo journalctl -u wandtech-monitor.service -n 30 --no-pager
sudo journalctl -t wandtech-monitor -n 20 --no-pager
```

### تغییرات `v1.2.0`
- **تغییر ناسازگار (Breaking):** حذف Fallback تک‌سایته (`SITE_URL`/`SITE_NAME`)؛ استفاده انحصاری از `TARGETS` (در Worker) و `SITE_1, SITE_2...` (در VPS).
- ایمن‌سازی WAF با هدر `X-WandTech-Probe` اختصاصی به ازای هر سایت.
- افزودن `TimeoutStartSec=120`، `timeout` برای `openssl`/`journalctl`، محافظ `end_epoch > 0` برای SSL، سقف ری‌استارت Crash-loop، `LC_ALL=C.UTF-8`، `REPORT_TZ` و Heartbeat چندسروری.