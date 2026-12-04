/**
 * WandTech Monitor - Cloudflare Edge Worker (v1.2.0 Production)
 * Features:
 *  - Concurrent multi-site HTTP & WordPress Critical Error probing (32KB bounded stream)
 *  - Full-lifecycle AbortController timeout (covers both headers and body streaming)
 *  - Per-target optional X-WandTech-Probe secret header (prevents WAF bypass & third-party leakage)
 *  - Per-site debounce & delivery-verified KV state persistence
 *  - Multi-server Dead-man's Switch (/heartbeat map) & /notify relay
 *  - Detailed Telegram & Melipayamak (RetStatus === 1) error diagnostics
 *  - Timing-safe authentication via SHA-256 + timingSafeEqual
 *
 * @license MIT
 */

const MONITOR_VERSION = '1.2.0';
const KV_SITES_KEY = 'wandtech:sites_v3';
const KV_HEARTBEATS_KEY = 'wandtech:heartbeats_v3';

const STATE_UP = 'UP';
const STATE_DOWN = 'DOWN';
const MAX_BODY_BYTES = 32768;

// Official WordPress EN & fa_IR critical/fatal error patterns
const WP_FATAL_REGEX = /There has been a critical error on this website|خطای مهمی? در (این )?وب|Error establishing a database connection|خطا در برقراری ارتباط با پایگاه داده|Fatal error:|Parse error:/i;

export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil(
      Promise.all([
        runSiteHealthChecks(env),
        checkDeadManSwitches(env),
      ])
    );
  },

  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const providedSecret = request.headers.get('X-WandTech-Secret') || '';

    if (!(await verifySecret(providedSecret, env.PROXY_SECRET))) {
      return jsonResponse({ error: 'Forbidden' }, 403);
    }

    // 1. Authenticated Notification Relay (/notify) for VPS agent
    if (request.method === 'POST' && url.pathname === '/notify') {
      let payload;
      try {
        payload = await request.json();
      } catch {
        return jsonResponse({ error: 'Invalid JSON body' }, 400);
      }

      if (!payload || typeof payload.text !== 'string' || !payload.text.trim()) {
        return jsonResponse({ error: 'Missing text field' }, 400);
      }

      const tgRes = await sendTelegram(env, payload.text);
      let smsRes = null;

      if (typeof payload.sms === 'string' && payload.sms.trim()) {
        // Send SMS unless smsOnFail=true and Telegram already succeeded
        if (!payload.smsOnFail || !tgRes.ok) {
          smsRes = await sendSms(env, payload.sms);
        }
      }

      const delivered = tgRes.ok || (smsRes !== null && smsRes.ok);
      return jsonResponse(
        {
          ok: delivered,
          telegram: tgRes.ok,
          telegramError: tgRes.error,
          sms: smsRes ? smsRes.ok : null,
          smsError: smsRes ? smsRes.error : null,
        },
        delivered ? 200 : 502
      );
    }

    // 2. Authenticated Multi-Server Dead-man's Switch Heartbeat (/heartbeat)
    if (request.method === 'POST' && url.pathname === '/heartbeat') {
      if (!env.STATE_KV) {
        return jsonResponse({ error: 'STATE_KV not bound' }, 500);
      }

      let payload = {};
      try {
        payload = await request.json();
      } catch {
        // Optional body
      }

      const serverName = (typeof payload.server === 'string' && payload.server.trim())
        ? payload.server.trim()
        : 'VPS';

      const hbRes = await readKvJson(env.STATE_KV, KV_HEARTBEATS_KEY);
      if (!hbRes.ok) {
        return jsonResponse({ error: 'KV read failed' }, 500);
      }

      const heartbeats = hbRes.data || {};
      const prev = heartbeats[serverName];

      // Notify recovery if this specific server had previously triggered a Dead-man's alert
      if (prev && prev.alerted === true) {
        const msg = [
          `✅ <b>[WandTech Monitor] ارتباط مانیتورینگ سرور برقرار شد</b>`,
          `🖥 <b>سرور:</b> ${escapeHtml(serverName)}`,
          `🕒 <b>زمان (UTC):</b> ${new Date().toISOString()}`,
        ].join('\n');
        await sendTelegram(env, msg);
      }

      heartbeats[serverName] = {
        lastSeen: Date.now(),
        alerted: false,
      };

      await env.STATE_KV.put(KV_HEARTBEATS_KEY, JSON.stringify(heartbeats));
      return jsonResponse({ ok: true, server: serverName }, 200);
    }

    // 3. Authenticated Status Dashboard (GET /)
    if (request.method === 'GET' && url.pathname === '/') {
      const { targets, error: targetsError } = parseTargets(env);
      const kvRes = await readKvJson(env.STATE_KV, KV_SITES_KEY);
      const states = kvRes.ok && kvRes.data ? kvRes.data : {};
      const hbRes = await readKvJson(env.STATE_KV, KV_HEARTBEATS_KEY);

      return jsonResponse(
        {
          service: 'WandTech Monitor',
          version: MONITOR_VERSION,
          kvHealthy: kvRes.ok,
          targetsError,
          sites: targets.map((t) => ({
            name: t.name,
            status: states[t.name]?.status || 'UNKNOWN',
            fails: states[t.name]?.fails || 0,
          })),
          heartbeats: hbRes.ok ? (hbRes.data || {}) : null,
          timestamp: new Date().toISOString(),
        },
        200
      );
    }

    return jsonResponse({ error: 'Not Found' }, 404);
  },
};

// ------------------------------------------------------------------------------
// EXTERNAL SITE HEALTH CHECKS (CONCURRENT + DEBOUNCED)
// ------------------------------------------------------------------------------

async function runSiteHealthChecks(env) {
  if (!env.STATE_KV) {
    console.error('CRITICAL: STATE_KV binding is missing!');
    return;
  }

  const { targets, error } = parseTargets(env);
  if (error) {
    console.error(error);
  }
  if (targets.length === 0) return;

  const kvResult = await readKvJson(env.STATE_KV, KV_SITES_KEY);
  if (!kvResult.ok) {
    console.error('KV read failed; skipping cycle to preserve state integrity.');
    return;
  }

  const states = kvResult.data || {};
  const timeoutMs = Number(env.REQUEST_TIMEOUT_MS) || 10000;
  const failThreshold = Math.max(1, Number(env.FAIL_THRESHOLD) || 2);
  let stateDirty = false;

  const probeSettled = await Promise.allSettled(
    targets.map(async (target) => {
      let probeUrl;
      try {
        probeUrl = new URL(target.url);
      } catch {
        return { target, invalidUrl: true };
      }

      const displayUrl = `${probeUrl.origin}${probeUrl.pathname}`;
      probeUrl.searchParams.set('_wt_ping', Date.now().toString());

      // Send X-WandTech-Probe ONLY when explicitly configured for the target (never leak to 3rd parties)
      const targetProbeSecret = typeof target.probeSecret === 'string' && target.probeSecret
        ? target.probeSecret
        : (target.useProbeSecret === true && env.PROBE_SECRET ? env.PROBE_SECRET.trim() : '');

      const result = await probeEndpoint(probeUrl.toString(), timeoutMs, target.expect, targetProbeSecret);
      return { target, displayUrl, result };
    })
  );

  for (const settled of probeSettled) {
    if (settled.status !== 'fulfilled') continue;
    const item = settled.value;
    if (item.invalidUrl) {
      console.error(`Invalid target URL configured for "${item.target.name}"`);
      continue;
    }

    const { target, displayUrl, result } = item;
    const entry = states[target.name] || { status: STATE_UP, fails: 0 };

    if (!result.ok) {
      entry.fails = (entry.fails || 0) + 1;

      if (entry.status === STATE_UP && entry.fails >= failThreshold) {
        const tgMessage = [
          `🚨 <b>[WandTech Monitor] هشدار قطعی / خطای بحرانی</b>`,
          `🏷 <b>سایت:</b> ${escapeHtml(target.name)}`,
          `🌐 <b>آدرس:</b> ${escapeHtml(displayUrl)}`,
          `❌ <b>علت:</b> ${escapeHtml(result.reason)}`,
          `🔁 <b>تکرار خطا:</b> ${entry.fails} بار متوالی`,
          `🕒 <b>زمان (UTC):</b> ${new Date().toISOString()}`,
        ].join('\n');

        const smsSafeName = sanitizeSmsArg(target.name);
        const smsSafeReason = sanitizeSmsArg(result.shortReason);
        const alerted = await dispatchBoth(env, tgMessage, `${smsSafeName};قطع شد (${smsSafeReason})`);

        // Commit DOWN only after confirmed delivery
        if (alerted) {
          entry.status = STATE_DOWN;
          states[target.name] = entry;
          stateDirty = true;
        }
      } else if (entry.status === STATE_UP) {
        states[target.name] = entry;
        stateDirty = true;
      }
    } else {
      if (entry.status === STATE_DOWN) {
        const tgMessage = [
          `✅ <b>[WandTech Monitor] سرویس مجدداً در دسترس قرار گرفت</b>`,
          `🏷 <b>سایت:</b> ${escapeHtml(target.name)}`,
          `🌐 <b>آدرس:</b> ${escapeHtml(displayUrl)}`,
          `🟢 <b>وضعیت:</b> HTTP ${result.status}`,
          `🕒 <b>زمان (UTC):</b> ${new Date().toISOString()}`,
        ].join('\n');

        const smsSafeName = sanitizeSmsArg(target.name);
        const alerted = await dispatchBoth(env, tgMessage, `${smsSafeName};متصل شد`);

        if (alerted) {
          entry.status = STATE_UP;
          entry.fails = 0;
          states[target.name] = entry;
          stateDirty = true;
        }
      } else if (entry.fails > 0) {
        entry.fails = 0;
        states[target.name] = entry;
        stateDirty = true;
      }
    }
  }

  if (stateDirty) {
    await env.STATE_KV.put(KV_SITES_KEY, JSON.stringify(states));
  }
}

async function probeEndpoint(url, timeoutMs, expectedMarker, probeSecret) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  const headers = {
    'User-Agent': `WandTech-Monitor/${MONITOR_VERSION}`,
    'Cache-Control': 'no-cache, no-store, must-revalidate',
  };
  if (probeSecret) {
    headers['X-WandTech-Probe'] = probeSecret;
  }

  try {
    const response = await fetch(url, {
      method: 'GET',
      signal: controller.signal,
      redirect: 'follow',
      headers,
    });

    // Keep AbortController active throughout body streaming to prevent stalled-body hangs
    const bodySnippet = await readLimitedBody(response, MAX_BODY_BYTES);

    if (WP_FATAL_REGEX.test(bodySnippet)) {
      return {
        ok: false,
        status: response.status,
        reason: `خطای بحرانی وردپرس یا دیتابیس (HTTP ${response.status})`,
        shortReason: 'خطای بحرانی وردپرس',
      };
    }

    if (expectedMarker && !bodySnippet.includes(expectedMarker)) {
      return {
        ok: false,
        status: response.status,
        reason: `عبارت سلامت مورد انتظار یافت نشد (HTTP ${response.status})`,
        shortReason: 'پاسخ نامعتبر',
      };
    }

    if (response.status >= 200 && response.status < 400) {
      return { ok: true, status: response.status };
    }

    return {
      ok: false,
      status: response.status,
      reason: `خطای HTTP ${response.status}`,
      shortReason: `HTTP ${response.status}`,
    };
  } catch (error) {
    const isTimeout = error.name === 'AbortError';
    return {
      ok: false,
      reason: isTimeout ? `تایم‌اوت سرور (بیش از ${timeoutMs / 1000} ثانیه)` : 'عدم پاسخگویی سرور',
      shortReason: isTimeout ? 'تایم‌اوت' : 'عدم دسترسی',
    };
  } finally {
    clearTimeout(timeoutId);
  }
}

async function readLimitedBody(response, maxBytes) {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: false });
  let received = 0;
  let output = '';

  try {
    while (received < maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      const remaining = maxBytes - received;
      const chunk = value.byteLength > remaining ? value.subarray(0, remaining) : value;
      output += decoder.decode(chunk, { stream: true });
      received += chunk.byteLength;
      if (received >= maxBytes) {
        await reader.cancel();
        break;
      }
    }
    output += decoder.decode();
  } catch {
    // Ignore stream cancellation error
  }
  return output;
}

// ------------------------------------------------------------------------------
// MULTI-SERVER DEAD-MAN'S SWITCH (HEARTBEAT WATCHDOG)
// ------------------------------------------------------------------------------

async function checkDeadManSwitches(env) {
  if (!env.STATE_KV) return;
  const hbRes = await readKvJson(env.STATE_KV, KV_HEARTBEATS_KEY);
  if (!hbRes.ok || !hbRes.data) return;

  const heartbeats = hbRes.data;
  const timeoutMs = (Number(env.HEARTBEAT_TIMEOUT_MIN) || 45) * 60 * 1000;
  let dirty = false;

  for (const [serverName, hb] of Object.entries(heartbeats)) {
    if (!hb || !hb.lastSeen) continue;
    const elapsed = Date.now() - hb.lastSeen;

    if (elapsed > timeoutMs && hb.alerted !== true) {
      const minsAgo = Math.round(elapsed / 60000);
      const msg = [
        `⚠️ <b>[WandTech Monitor] هشدار توقف مانیتورینگ سرور (Dead-man's Switch)</b>`,
        `🖥 <b>سرور:</b> ${escapeHtml(serverName)}`,
        `⏱ <b>آخرین گزارش حیات:</b> ${minsAgo} دقیقه پیش`,
        `❓ <b>علت احتمالی:</b> خاموش شدن سرور، قطع کامل اینترنت دیتاسنتر یا توقف سرویس systemd.`,
      ].join('\n');

      const alerted = await dispatchBoth(env, msg, `${sanitizeSmsArg(serverName)};توقف سرور یا مانیتورینگ`);
      if (alerted) {
        hb.alerted = true;
        heartbeats[serverName] = hb;
        dirty = true;
      }
    }
  }

  if (dirty) {
    await env.STATE_KV.put(KV_HEARTBEATS_KEY, JSON.stringify(heartbeats));
  }
}

// ------------------------------------------------------------------------------
// ALERT DISPATCHERS & UTILITIES
// ------------------------------------------------------------------------------

async function dispatchBoth(env, tgHtml, smsText) {
  const [tgRes, smsRes] = await Promise.all([
    sendTelegram(env, tgHtml),
    sendSms(env, smsText),
  ]);
  return tgRes.ok || smsRes.ok;
}

async function sendTelegram(env, htmlMessage) {
  const token = env.TG_BOT_TOKEN ? env.TG_BOT_TOKEN.trim() : '';
  const chatId = env.TG_CHAT_ID ? env.TG_CHAT_ID.trim() : '';

  if (!token || !chatId) {
    return { ok: false, error: 'Missing TG_BOT_TOKEN or TG_CHAT_ID in Worker variables' };
  }

  try {
    const res = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: chatId,
        text: htmlMessage,
        parse_mode: 'HTML',
        disable_web_page_preview: true,
      }),
    });

    const rawText = await res.text();
    let data = null;
    try {
      data = JSON.parse(rawText);
    } catch {
      // Non-JSON response
    }

    if (!res.ok || !data?.ok) {
      const errMsg = `HTTP ${res.status}: ${data?.description || rawText.slice(0, 200)}`;
      console.error('Telegram API error:', errMsg);
      return { ok: false, error: errMsg };
    }
    return { ok: true, error: null };
  } catch (err) {
    console.error('Telegram fetch failed:', err.message);
    return { ok: false, error: err.message };
  }
}

async function sendSms(env, patternArgs) {
  const username = env.MP_USERNAME ? env.MP_USERNAME.trim() : '';
  const password = env.MP_PASSWORD ? env.MP_PASSWORD.trim() : '';
  const bodyId = env.MP_BODY_ID ? env.MP_BODY_ID.trim() : '';
  const mobile = env.ADMIN_MOBILE ? env.ADMIN_MOBILE.trim() : '';

  if (!username || !password || !bodyId || !mobile) {
    return { ok: false, error: 'Missing Melipayamak credentials in Worker variables' };
  }

  const smsPayload = new URLSearchParams({
    username,
    password,
    text: patternArgs,
    to: mobile,
    bodyId,
  });

  try {
    const res = await fetch('https://rest.payamak-panel.com/api/SendSMS/BaseServiceNumber', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: smsPayload.toString(),
    });

    const rawText = await res.text();
    let data = null;
    try {
      data = JSON.parse(rawText);
    } catch {
      // Non-JSON response
    }

    if (!res.ok || Number(data?.RetStatus) !== 1) {
      const errMsg = `HTTP ${res.status}: ${data ? JSON.stringify(data) : rawText.slice(0, 200)}`;
      console.error('Melipayamak API error:', errMsg);
      return { ok: false, error: errMsg };
    }
    return { ok: true, error: null };
  } catch (err) {
    console.error('Melipayamak fetch failed:', err.message);
    return { ok: false, error: err.message };
  }
}

function parseTargets(env) {
  if (!env.TARGETS) {
    return { targets: [], error: 'TARGETS variable is not configured.' };
  }
  try {
    const parsed = JSON.parse(env.TARGETS);
    if (!Array.isArray(parsed)) {
      return { targets: [], error: 'TARGETS must be a valid JSON array.' };
    }
    const valid = parsed.filter(
      (item) => item && typeof item.name === 'string' && typeof item.url === 'string'
    );
    if (valid.length === 0) {
      return { targets: [], error: 'TARGETS array contains no valid {name, url} objects.' };
    }
    return { targets: valid, error: null };
  } catch (err) {
    return { targets: [], error: `Invalid TARGETS JSON: ${err.message}` };
  }
}

async function readKvJson(kv, key) {
  if (!kv) return { ok: false, data: null };
  try {
    const raw = await kv.get(key);
    return { ok: true, data: raw ? JSON.parse(raw) : null };
  } catch (err) {
    console.error(`KV read error (${key}):`, err.message);
    return { ok: false, data: null };
  }
}

async function verifySecret(provided, expected) {
  if (!provided || !expected) return false;
  const encoder = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest('SHA-256', encoder.encode(provided)),
    crypto.subtle.digest('SHA-256', encoder.encode(expected)),
  ]);
  return crypto.subtle.timingSafeEqual(new Uint8Array(hashA), new Uint8Array(hashB));
}

function sanitizeSmsArg(str) {
  return String(str).replace(/;/g, ' - ').trim();
}

function escapeHtml(str) {
  return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
}