# WandTech Monitor

A lightweight, censorship-resilient hybrid monitoring solution for 24/7 uptime and health tracking of **WordPress websites (Shared Hosting or VPS)** and **Ubuntu/Debian Linux servers**, featuring crash-loop safe self-healing, a multi-server Dead-man's Switch, and instant alerts via **Telegram** and **Melipayamak Service SMS**.

---

## Key Features (v1.2.0)

- **Two Deployment Modes:**
  - **Shared Hosting Mode (Worker Only):** No VPS or SSH access required. Deploy `worker.js` on Cloudflare to monitor one or multiple sites concurrently.
  - **Hybrid Mode (VPS + Cloudflare Edge):** Combines external edge probing with internal `systemd timer` monitoring while routing VPS alerts reliably past regional network restrictions.
- **Zero-Secret VPS Architecture:** Telegram Bot tokens and SMS panel credentials are never stored on the Linux server. The VPS authenticates to the Worker's `/notify` and `/heartbeat` endpoints solely via `X-WandTech-Secret`.
- **WordPress Critical Error Detection (Even on HTTP 200):**
  - Uses `LC_ALL=C.UTF-8` for accurate multi-byte UTF-8 Persian/English regex matching and safe `32KB` bounded body streaming.
  - Includes an uncached MU-Plugin health endpoint (`wandtech-health.php`) that checks WordPress core and database connectivity without relying on `wp-login.php`.
  - Incrementally scans error logs with cooldowns and automatic email/SQL query redaction to prevent PII leakage.
- **Production Reliability & Safety Guards:**
  - **Debouncing & Delivery Verification:** Alerts fire after consecutive failures (`FAIL_THRESHOLD`), and KV states commit only after Telegram or Melipayamak (`RetStatus === 1`) confirms delivery.
  - **Crash-Loop & Alert-Storm Protection:** Caps auto-restarts (max 3 per 15m), validates `nginx -t`, skips DB restarts if disk/inodes >= 98%, and suppresses redundant per-site DOWN alerts when a core service has already failed.
  - **Multi-Server Dead-man's Switch:** Tracks independent heartbeats per server inside Worker KV.
  - **Deep Linux Telemetry:** Disk blocks + inodes, kernel `OOM-Killer`, synchronized CPU/`top` sampling (filtering 1s startup spikes) with process aggregation, origin-capable SSL expiry checks, and `REPORT_TZ` support without mutating the OS timezone.

---

## Part 1: Cloudflare Edge Setup (Shared Hosting & VPS)

### 1. Create KV Namespace & Deploy Worker
1. In the **Cloudflare Dashboard**, navigate to **Storage & databases > Workers KV** and create a namespace named `WANDTECH_STATE`.
2. Go to **Compute (Workers) > Workers & Pages**, create a Worker, deploy `worker.js`, and under **Settings > Bindings** bind a **KV Namespace** named **`STATE_KV`** to `WANDTECH_STATE`.
3. Under **Settings > Domains & Routes**, attach a **Custom Domain** (e.g., `monitor.yourdomain.com`) to avoid regional throttling/blocking of `*.workers.dev`.

### 2. Generate Secrets
```bash
openssl rand -hex 24   # For PROXY_SECRET
openssl rand -hex 16   # For wandtech_health (optional MU-Plugin)
openssl rand -hex 24   # For PROBE_SECRET (optional WAF bypass header)
```

### 3. Environment Variables & Secrets
| Variable Name | Required | Description |
| --- | --- | --- |
| `TARGETS` | Yes | JSON array of monitored sites (Single Source of Truth, even for 1 site) |
| `PROXY_SECRET` | Yes | Shared secret authenticating `/notify`, `/heartbeat`, and `GET /` |
| `TG_BOT_TOKEN` | Yes | Bot token from `@BotFather` (**without** the `bot` prefix) |
| `TG_CHAT_ID` | Yes | Numeric chat, group, or channel ID (`-100...` with Admin rights for channels) |
| `PROBE_SECRET` | No | Secret sent as `X-WandTech-Probe` header when a target sets `"useProbeSecret": true` |
| `REQUEST_TIMEOUT_MS` | No | Total timeout (headers + body stream) in ms (default: `10000`) |
| `FAIL_THRESHOLD` | No | Consecutive failures before DOWN alert (default: `2`) |
| `HEARTBEAT_TIMEOUT_MIN` | No | Minutes without VPS heartbeat before Dead-man's Switch fires (default: `45`) |
| `MP_USERNAME`, `MP_PASSWORD`, `MP_BODY_ID`, `ADMIN_MOBILE` | No | Melipayamak credentials (2-var pattern `{0}` `{1}`, no URLs, disable IP restrictions) |

**Example `TARGETS` JSON:**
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
- **`MainSite` (MU-Plugin Endpoint):** Ideal when `wp-login.php` is hidden/blocked or page caching is active. `"expect": "wandtech_ok"` verifies the response came from the health endpoint, and `"useProbeSecret": true` sends `X-WandTech-Probe` solely to this target without leaking secrets to third-party URLs.
- **`Shop` (Zero-File Check):** Probes `/wp-json/` directly using HTTP status (`200..399`) and built-in WordPress fatal error regexes.

### 4. Cron Trigger
Under **Settings > Triggers > Cron Triggers**, add `*/3 * * * *` (every 3 minutes).

---

## Part 2: Dedicated WordPress Health Endpoint (MU-Plugin)

Create `wp-content/mu-plugins/wandtech-health.php`:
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

## Part 3: Linux VPS Setup (VPS Users Only)

> ⚠️ **Security Warning:** Always pin downloads to a specific release tag and review scripts before running as `root`.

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
> **Note on `NoNewPrivileges=yes` & `PrivateTmp=yes`:** Safe for standard root `systemctl` restarts, but incompatible if you add custom `MANAGED_SERVICES` commands requiring `sudo` or shared `/tmp` access.
> **Note on `LOCAL_ORIGIN_IP`:** Set `LOCAL_ORIGIN_IP=127.0.0.1` only if all `SITE_*` domains are hosted on this VPS and Nginx listens on `127.0.0.1:443`; this checks origin HTTP and SSL certificates directly without hairpinning through Cloudflare.

---

## Secure WAF Allowlisting (Preventing Bypass)

- **Never** skip WAF rules based solely on parameter name (`uri.query contains "wandtech_health="`) or `User-Agent`, as attackers can trivially spoof both on any URL.
- **Recommended Cloudflare WAF Rule:** Match the secret header AND exact path:
  `http.request.headers["x-wandtech-probe"][0] eq "YOUR_PROBE_SECRET" and http.request.uri.path eq "/"`
  *(Alternatively, match the **full** health key and path: `http.request.uri.path eq "/" and http.request.uri.query contains "wandtech_health=YOUR_FULL_HEALTH_KEY"`).*

---

## Verification, Troubleshooting & Changelog

```bash
# 1. Test Worker /notify
curl -i -sS -X POST -H "Content-Type: application/json" -H "X-WandTech-Secret: YOUR_PROXY_SECRET" \
  "https://monitor.yourdomain.com/notify" -d '{"text":"<b>Test</b>","sms":"MainSite;Test"}'

# 2. Check KV states & heartbeats (without header must return 403)
curl -sS -H "X-WandTech-Secret: YOUR_PROXY_SECRET" "https://monitor.yourdomain.com/"

# 3. Manual VPS run & journald logs
sudo bash -n /usr/local/bin/wandtech-monitor.sh
sudo systemctl start wandtech-monitor.service
sudo journalctl -u wandtech-monitor.service -n 30 --no-pager
sudo journalctl -t wandtech-monitor -n 20 --no-pager
```

### Changelog (`v1.2.0`)
- **Breaking:** Removed single-site fallback (`SITE_URL`/`SITE_NAME`); standardized strictly on `TARGETS` and `SITE_1, SITE_2...`.
- Hardened WAF bypass guidance using per-target `X-WandTech-Probe` secret header.
- Added `TimeoutStartSec=120`, `timeout` wrappers for `openssl`/`journalctl`, `end_epoch > 0` SSL guard, crash-loop restart caps, `LC_ALL=C.UTF-8`, `REPORT_TZ`, and multi-server heartbeats.