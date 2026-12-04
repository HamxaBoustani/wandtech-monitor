#!/usr/bin/env bash
# ==============================================================================
# Project:      WandTech Monitor (v1.2.0 Production)
# File:         wandtech-monitor.sh
# Description:  Multi-site Ubuntu/Debian & WordPress health, crash-loop safe
#               self-healing, and resource monitor with systemd EnvironmentFile
#               compatibility, REPORT_TZ support, C.UTF-8 regex safety, synced
#               CPU/top sampling, aggregated processes, OOM/Inode/SSL checks,
#               and zero local bot/SMS secrets.
# License:      MIT
# ==============================================================================

set -u
# C.UTF-8 preserves POSIX numeric formatting (.) while supporting UTF-8 char regex/slicing
export LC_ALL=C.UTF-8

MONITOR_VERSION="1.2.0"
ENV_FILE="/etc/wandtech-monitor.env"
STATE_DIR="/var/lib/wandtech-monitor"
LOCK_FILE="/run/wandtech-monitor.lock"

BODY_TMP=""
CURL_CFG_TMP=""
cleanup_tmp() {
    rm -f "${BODY_TMP:-}" "${CURL_CFG_TMP:-}"
}
trap cleanup_tmp EXIT

# Safe, non-executing .env loader (used only if run manually outside systemd EnvironmentFile=)
load_env_safely() {
    local file="$1"
    [[ ! -f "$file" ]] && { logger -t wandtech-monitor "ERROR: Missing $file"; exit 1; }

    local owner perm
    owner=$(stat -c '%u' "$file" 2>/dev/null)
    perm=$(stat -c '%a' "$file" 2>/dev/null)
    if [[ "$owner" != "0" ]] || [[ "$perm" != "600" && "$perm" != "400" ]]; then
        logger -t wandtech-monitor "SECURITY ERROR: $file must be owned by root (0) with mode 600/400 (got uid=$owner mode=$perm)"
        exit 1
    fi

    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line#"${line%%[![:space:]]*}"}"
        [[ -z "$line" || "$line" == \#* ]] && continue
        if [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
            local key="${BASH_REMATCH[1]}"
            local val="${BASH_REMATCH[2]}"
            # Strip matching surrounding single or double quotes literally (no expansion)
            if [[ "$val" =~ ^\"(.*)\"$ ]]; then
                val="${BASH_REMATCH[1]}"
            elif [[ "$val" =~ ^\'(.*)\'$ ]]; then
                val="${BASH_REMATCH[1]}"
            fi
            export "$key=$val"
        fi
    done < "$file"
}

if [[ -z "${CF_WORKER_URL:-}" ]]; then
    load_env_safely "$ENV_FILE"
fi

# Prevent overlapping executions even if invoked manually
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
    exit 0
fi

mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR"

SERVER_LABEL="${SERVER_LABEL:-$(hostname)}"
CURRENT_EPOCH=$(date +%s)

# Use REPORT_TZ for display & daily schedule without altering global system timezone
if [[ -n "${REPORT_TZ:-}" ]]; then
    CURRENT_TIME=$(TZ="$REPORT_TZ" date +"%Y-%m-%d %H:%M:%S %Z")
    CURRENT_HM=$(TZ="$REPORT_TZ" date +"%H:%M")
    CURRENT_DATE=$(TZ="$REPORT_TZ" date +"%Y-%m-%d")
else
    CURRENT_TIME=$(date +"%Y-%m-%d %H:%M:%S %Z")
    CURRENT_HM=$(date +"%H:%M")
    CURRENT_DATE=$(date +"%Y-%m-%d")
fi

FAIL_THRESHOLD="${FAIL_THRESHOLD:-2}"
RESOURCE_FAIL_THRESHOLD="${RESOURCE_FAIL_THRESHOLD:-2}"
HTTP_TIMEOUT="${HTTP_TIMEOUT:-10}"
CPU_THRESHOLD="${CPU_THRESHOLD:-85}"
RAM_THRESHOLD="${RAM_THRESHOLD:-85}"
DISK_THRESHOLD="${DISK_THRESHOLD:-85}"
LOG_COOLDOWN_SEC="${LOG_COOLDOWN_SEC:-300}"
HEARTBEAT_INTERVAL_SEC="${HEARTBEAT_INTERVAL_SEC:-900}"
SSL_WARN_DAYS="${SSL_WARN_DAYS:-14}"
MAX_RESTARTS_COUNT="${MAX_RESTARTS_COUNT:-3}"
MAX_RESTARTS_WINDOW="${MAX_RESTARTS_WINDOW:-900}"

# Collect SITE_1, SITE_2, ... (Single Source of Truth, systemd EnvironmentFile compatible)
SITES=()
while IFS= read -r var_name; do
    [[ -n "${!var_name:-}" ]] && SITES+=("${!var_name}")
done < <(compgen -v SITE_ | grep -E '^SITE_[0-9]+$' | sort -V)

# ------------------------------------------------------------------------------
# HELPER FUNCTIONS
# ------------------------------------------------------------------------------

log_msg() {
    logger -t wandtech-monitor "$1"
}

escape_html() {
    sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g' <<< "$1"
}

sanitize_sms() {
    tr ';' '-' <<< "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
}

json_escape() {
    local s="$1"
    s=$(tr -d '\000-\010\013\014\016-\037' <<< "$s")
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\r'/\\r}"
    s="${s//$'\t'/\\t}"
    printf '"%s"' "$s"
}

# Sends notification via Worker /notify (secret never appears in /proc/PID/cmdline)
# Returns 0 only if Worker confirmed delivery (HTTP 200)
send_notify() {
    local text="$1"
    local sms_arg="${2:-}"
    local sms_on_fail="${3:-false}"

    if [[ -z "${CF_WORKER_URL:-}" || -z "${CF_PROXY_SECRET:-}" ]]; then
        log_msg "WARN: CF_WORKER_URL or CF_PROXY_SECRET not configured"
        return 1
    fi

    local payload
    if [[ -n "$sms_arg" ]]; then
        payload=$(printf '{"text":%s,"sms":%s,"smsOnFail":%s}' \
            "$(json_escape "$text")" "$(json_escape "$sms_arg")" "$sms_on_fail")
    else
        payload=$(printf '{"text":%s}' "$(json_escape "$text")")
    fi

    local resp_code
    resp_code=$(printf '%s' "$payload" | curl -s -S -o /dev/null -w "%{http_code}" --max-time 15 \
        -H "Content-Type: application/json" \
        -K <(printf 'url = "%s/notify"\nheader = "X-WandTech-Secret: %s"\n' "${CF_WORKER_URL%/}" "${CF_PROXY_SECRET}") \
        --data-binary @- 2>/dev/null) || true
    [[ "$resp_code" =~ ^[0-9]{3}$ ]] || resp_code="000"

    if [[ "$resp_code" == "200" ]]; then
        return 0
    fi

    log_msg "Worker /notify failed with HTTP $resp_code"
    return 1
}

get_system_metrics() {
    UPTIME_STR=$(uptime -p 2>/dev/null) || UPTIME_STR="N/A"
    UPTIME_STR="${UPTIME_STR#up }"
    LOAD_AVG=$(awk '{print $1", "$2", "$3}' /proc/loadavg)

    # Initial 2-sample CPU utilization (idle includes idle+iowait; iowait tracked separately)
    read -r _ u1 n1 s1 i1 w1 q1 sq1 st1 _ < /proc/stat
    sleep 2
    read -r _ u2 n2 s2 i2 w2 q2 sq2 st2 _ < /proc/stat

    local idle1=$((i1 + w1))
    local idle2=$((i2 + w2))
    local active1=$((u1 + n1 + s1 + q1 + sq1 + st1))
    local active2=$((u2 + n2 + s2 + q2 + sq2 + st2))
    local total_diff=$(( (active2 + idle2) - (active1 + idle1) ))
    local active_diff=$(( active2 - active1 ))
    local iowait_diff=$(( w2 - w1 ))

    if (( total_diff > 0 )); then
        CPU_USAGE=$(( active_diff * 100 / total_diff ))
        IOWAIT_USAGE=$(( iowait_diff * 100 / total_diff ))
    else
        CPU_USAGE=0
        IOWAIT_USAGE=0
    fi

    # RAM via MemAvailable
    local mem_total_kb mem_avail_kb mem_used_kb
    mem_total_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
    mem_avail_kb=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
    mem_used_kb=$((mem_total_kb - mem_avail_kb))
    RAM_PERCENT=$((mem_used_kb * 100 / mem_total_kb))
    MEM_USAGE="${RAM_PERCENT}% ($((mem_used_kb / 1024))/$((mem_total_kb / 1024)) MB)"

    # Disk blocks & Inodes on root partition
    DISK_PERCENT=$(df -P / | awk 'NR==2 {gsub(/%/,"",$5); print $5}')
    DISK_INFO=$(df -h / | awk 'NR==2 {printf "%s/%s (%s)", $3, $2, $5}')
    INODE_PERCENT=$(df -iP / | awk 'NR==2 {gsub(/%/,"",$5); print $5}')
    [[ "$INODE_PERCENT" =~ ^[0-9]+$ ]] || INODE_PERCENT=0
}

# ------------------------------------------------------------------------------
# 1. SYSTEMD SERVICES CHECK & CRASH-LOOP SAFE SELF-HEALING
# ------------------------------------------------------------------------------
get_system_metrics

MANAGED_LIST=()
if [[ -n "${MANAGED_SERVICES:-}" ]]; then
    read -r -a MANAGED_LIST <<< "$MANAGED_SERVICES"
else
    # Safe discovery using --plain + is-enabled (ignores disabled/masked units)
    while IFS= read -r unit; do
        [[ -z "$unit" ]] && continue
        if systemctl is-enabled --quiet "$unit" 2>/dev/null; then
            MANAGED_LIST+=("$unit")
        fi
    done < <(systemctl list-units --plain --no-legend --all --type=service \
        'nginx.service' 'php*-fpm.service' 'mariadb.service' 'mysql.service' 2>/dev/null | awk '{print $1}')
fi

HEALED_SERVICES=()
FAILED_SERVICES=()

if (( ${#MANAGED_LIST[@]} > 0 )); then
    for svc in "${MANAGED_LIST[@]}"; do
        [[ -z "$svc" ]] && continue
        svc_id=$(echo -n "$svc" | md5sum | awk '{print $1}')
        svc_state_file="${STATE_DIR}/svc_${svc_id}.state"
        svc_restarts_file="${STATE_DIR}/svc_${svc_id}.restarts"
        prev_svc_state=$(cat "$svc_state_file" 2>/dev/null || echo "OK")

        # Prune restart timestamps older than MAX_RESTARTS_WINDOW
        cutoff=$((CURRENT_EPOCH - MAX_RESTARTS_WINDOW))
        recent_restarts=()
        if [[ -f "$svc_restarts_file" ]]; then
            while IFS= read -r ts; do
                [[ "$ts" =~ ^[0-9]+$ ]] && (( ts >= cutoff )) && recent_restarts+=("$ts")
            done < "$svc_restarts_file"
        fi

        if ! systemctl is-active --quiet "$svc"; then
            allow_restart=true
            skip_reason=""

            # Crash-loop cap: stop auto-restarting if restarted >= MAX_RESTARTS_COUNT times within window
            if (( ${#recent_restarts[@]} >= MAX_RESTARTS_COUNT )); then
                allow_restart=false
                skip_reason="حلقه کرش (${#recent_restarts[@]} بار توقف در $((MAX_RESTARTS_WINDOW / 60)) دقیقه)"
            elif [[ "$svc" == "nginx.service" || "$svc" == "nginx" ]]; then
                if ! nginx -t &>/dev/null; then
                    allow_restart=false
                    skip_reason="خطای سینتکس کانفیگ nginx -t"
                fi
            elif [[ "$svc" == "mariadb.service" || "$svc" == "mysql.service" || "$svc" == "mariadb" || "$svc" == "mysql" ]]; then
                if (( DISK_PERCENT >= 98 || INODE_PERCENT >= 98 )); then
                    allow_restart=false
                    skip_reason="دیسک پر است (جلوگیری از خرابی دیتابیس)"
                fi
            fi

            if [[ "$allow_restart" == true ]]; then
                recent_restarts+=("$CURRENT_EPOCH")
                printf '%s\n' "${recent_restarts[@]}" > "$svc_restarts_file"
                systemctl reset-failed "$svc" 2>/dev/null || true
                systemctl restart "$svc" 2>/dev/null || true
                sleep 2
            fi

            if systemctl is-active --quiet "$svc"; then
                HEALED_SERVICES+=("${svc} (${#recent_restarts[@]}/${MAX_RESTARTS_COUNT})")
                if [[ "$prev_svc_state" == "DOWN" ]]; then
                    if send_notify "✅ <b>[WandTech Monitor] سرویس بازیابی شد ($(escape_html "$SERVER_LABEL"))</b>
⚙️ سرویس: <code>$(escape_html "$svc")</code>"; then
                        echo "OK" > "$svc_state_file"
                    fi
                fi
            else
                FAILED_SERVICES+=("$svc")
                if [[ "$prev_svc_state" == "OK" ]]; then
                    if send_notify "🚨 <b>[WandTech Monitor] توقف غیرقابل بازیابی سرویس ($(escape_html "$SERVER_LABEL"))</b>
⚙️ <b>سرویس:</b> <code>$(escape_html "$svc")</code>
❌ <b>توضیح:</b> ${skip_reason:-ری‌استارت خودکار ناموفق بود}" "$(sanitize_sms "$SERVER_LABEL");توقف سرویس ${svc}"; then
                        echo "DOWN" > "$svc_state_file"
                    fi
                fi
            fi
        else
            # Keep pruned restart history tidy; clear completely when stable
            if (( ${#recent_restarts[@]} > 0 )); then
                printf '%s\n' "${recent_restarts[@]}" > "$svc_restarts_file"
            else
                rm -f "$svc_restarts_file"
            fi

            if [[ "$prev_svc_state" == "DOWN" ]]; then
                if send_notify "✅ <b>[WandTech Monitor] سرویس مجدداً فعال شد ($(escape_html "$SERVER_LABEL"))</b>
⚙️ سرویس: <code>$(escape_html "$svc")</code>"; then
                    echo "OK" > "$svc_state_file"
                fi
            fi
        fi
    done
fi

if (( ${#HEALED_SERVICES[@]} > 0 )); then
    send_notify "⚠️ <b>[WandTech Monitor] بازیابی خودکار سرویس ($(escape_html "$SERVER_LABEL"))</b>
⚙️ سرویس‌های متوقف‌شده ری‌استارت شدند: <code>$(escape_html "${HEALED_SERVICES[*]}")</code>
🕒 زمان: <code>${CURRENT_TIME}</code>" || true
fi

# ------------------------------------------------------------------------------
# 2. MULTI-SITE HTTP & WORDPRESS CRITICAL ERROR PROBE (WITH DEBOUNCE)
# ------------------------------------------------------------------------------
declare -A SCANNED_LOGS
SITE_SUMMARIES=()
ALL_SITES_HEALTHY=true

scan_fatal_logs() {
    local log_file="$1"
    local context_label="$2"
    [[ -z "$log_file" || ! -f "$log_file" ]] && return 0
    [[ -n "${SCANNED_LOGS[$log_file]:-}" ]] && return 0
    SCANNED_LOGS["$log_file"]=1

    local state_key offset_file cooldown_file curr_size prev_size
    state_key=$(echo -n "$log_file" | md5sum | awk '{print $1}')
    offset_file="${STATE_DIR}/offset_${state_key}"
    cooldown_file="${STATE_DIR}/cooldown_${state_key}"

    curr_size=$(stat -c%s "$log_file" 2>/dev/null || echo 0)

    # First run: baseline current file size without blasting historical logs
    if [[ ! -f "$offset_file" ]]; then
        echo "$curr_size" > "$offset_file"
        return 0
    fi

    prev_size=$(cat "$offset_file" 2>/dev/null || echo "$curr_size")
    (( curr_size < prev_size )) && prev_size=0

    if (( curr_size > prev_size )); then
        local last_alert=0
        [[ -f "$cooldown_file" ]] && last_alert=$(cat "$cooldown_file" 2>/dev/null || echo 0)

        if (( CURRENT_EPOCH - last_alert >= LOG_COOLDOWN_SEC )); then
            # Match PHP/WordPress fatals; redact emails and SQL queries to prevent PII leakage
            local new_fatals
            new_fatals=$(tail -c +"$((prev_size + 1))" "$log_file" \
                | grep -iE "PHP Fatal error|PHP Parse error|Allowed memory size|Uncaught Error|WordPress database error" \
                | tail -n 3 \
                | sed -E 's/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/[EMAIL]/g; s/WordPress database error.*for query.*/WordPress database error (query redacted for security)/g')

            if [[ -n "$new_fatals" ]]; then
                local safe_log
                safe_log=$(escape_html "${new_fatals:0:1000}")
                if send_notify "🐞 <b>[WandTech Monitor] خطای Fatal در لاگ ($(escape_html "$context_label"))</b>
📄 <b>فایل:</b> <code>$(escape_html "$log_file")</code>
<pre>${safe_log}</pre>"; then
                    echo "$CURRENT_EPOCH" > "$cooldown_file"
                fi
            fi
        fi
    fi
    echo "$curr_size" > "$offset_file"
}

if (( ${#SITES[@]} > 0 )); then
    for entry in "${SITES[@]}"; do
        [[ -z "$entry" ]] && continue
        IFS='|' read -r s_name s_url s_log s_expect <<< "$entry"
        [[ -z "$s_name" || -z "$s_url" ]] && continue

        if [[ "$s_url" == *"?"* ]]; then
            probe_url="${s_url}&_wt=${CURRENT_EPOCH}"
        else
            probe_url="${s_url}?_wt=${CURRENT_EPOCH}"
        fi

        BODY_TMP=$(mktemp)
        CURL_CFG_TMP=$(mktemp)
        chmod 600 "$CURL_CFG_TMP"
        {
            printf 'url = "%s"\n' "$probe_url"
            printf 'user-agent = "WandTech-Monitor/%s"\n' "$MONITOR_VERSION"
            if [[ -n "${CF_PROBE_SECRET:-}" ]]; then
                printf 'header = "X-WandTech-Probe: %s"\n' "$CF_PROBE_SECRET"
            fi
            # Optional direct origin resolution (bypasses Cloudflare hairpinning when probing local Nginx)
            if [[ -n "${LOCAL_ORIGIN_IP:-}" ]] && [[ "$s_url" =~ ^https?://([^/:]+) ]]; then
                _local_host="${BASH_REMATCH[1]}"
                printf 'resolve = "%s:443:%s"\n' "$_local_host" "$LOCAL_ORIGIN_IP"
                printf 'resolve = "%s:80:%s"\n' "$_local_host" "$LOCAL_ORIGIN_IP"
            fi
        } > "$CURL_CFG_TMP"

        http_code=$(curl -s -o "$BODY_TMP" -w "%{http_code}" --max-time "$HTTP_TIMEOUT" \
            -L --max-redirs 3 -K "$CURL_CFG_TMP" 2>/dev/null) || true
        rm -f "$CURL_CFG_TMP"
        CURL_CFG_TMP=""
        [[ "$http_code" =~ ^[0-9]{3}$ ]] || http_code="000"

        wp_critical=false
        fail_reason=""

        if grep -qiE "There has been a critical error on this website|خطای مهمی? در (این )?وب|Error establishing a database connection|خطا در برقراری ارتباط با پایگاه داده|Fatal error:|Parse error:" "$BODY_TMP"; then
            wp_critical=true
            fail_reason="خطای بحرانی وردپرس/دیتابیس"
        elif [[ -n "${s_expect:-}" ]] && ! grep -qF "$s_expect" "$BODY_TMP"; then
            wp_critical=true
            fail_reason="عدم وجود عبارت سلامت مورد انتظار"
        fi
        rm -f "$BODY_TMP"
        BODY_TMP=""

        site_id=$(echo -n "${s_name}_${s_url}" | md5sum | awk '{print $1}')
        site_state_file="${STATE_DIR}/site_${site_id}.state"
        site_fails_file="${STATE_DIR}/site_${site_id}.fails"

        prev_site_state=$(cat "$site_state_file" 2>/dev/null || echo "OK")
        fails_count=$(cat "$site_fails_file" 2>/dev/null || echo 0)

        site_healthy=true
        if (( ${#FAILED_SERVICES[@]} > 0 )) || [[ "$http_code" -lt 200 || "$http_code" -ge 400 || "$wp_critical" == true ]]; then
            site_healthy=false
            ALL_SITES_HEALTHY=false
            [[ -z "$fail_reason" ]] && fail_reason="HTTP ${http_code}"
        fi

        clean_display_url="${s_url%%\?*}"

        # Suppress redundant per-site DOWN alerts if a core service is already reported down
        if (( ${#FAILED_SERVICES[@]} == 0 )); then
            if [[ "$site_healthy" == false ]]; then
                fails_count=$((fails_count + 1))
                echo "$fails_count" > "$site_fails_file"

                if [[ "$prev_site_state" == "OK" && "$fails_count" -ge "$FAIL_THRESHOLD" ]]; then
                    if send_notify "🚨 <b>[WandTech Monitor] هشدار اختلال داخلی</b>
🏷 <b>سایت:</b> $(escape_html "$s_name") ($(escape_html "$SERVER_LABEL"))
🌐 <b>آدرس:</b> $(escape_html "$clean_display_url")
❌ <b>علت:</b> <code>$(escape_html "$fail_reason")</code> (تکرار: ${fails_count})
📡 <b>کد HTTP:</b> <code>${http_code}</code>
🔥 <b>CPU:</b> <code>${CPU_USAGE}%</code> | 🧠 <b>RAM:</b> <code>${MEM_USAGE}</code> | 💾 <b>Disk:</b> <code>${DISK_INFO}</code>" \
                        "$(sanitize_sms "$s_name");اختلال داخلی (${http_code})" "true"; then
                        echo "DOWN" > "$site_state_file"
                    fi
                fi
            else
                echo "0" > "$site_fails_file"
                if [[ "$prev_site_state" == "DOWN" ]]; then
                    if send_notify "✅ <b>[WandTech Monitor] سایت مجدداً عادی شد</b>
🏷 <b>سایت:</b> $(escape_html "$s_name") ($(escape_html "$SERVER_LABEL"))
🌐 <b>آدرس:</b> $(escape_html "$clean_display_url")
📡 <b>کد HTTP:</b> <code>${http_code}</code>
⏱ <b>آپتایم:</b> $(escape_html "$UPTIME_STR")"; then
                        echo "OK" > "$site_state_file"
                    fi
                fi
            fi
        fi

        if [[ "$site_healthy" == true ]]; then
            SITE_SUMMARIES+=("• $(escape_html "$s_name"): <code>HTTP ${http_code}</code> ✅")
        else
            SITE_SUMMARIES+=("• $(escape_html "$s_name"): <code>HTTP ${http_code}</code> ❌")
        fi

        [[ -n "${s_log:-}" ]] && scan_fatal_logs "$s_log" "$s_name"
    done
fi

[[ -n "${PHP_ERROR_LOG:-}" ]] && scan_fatal_logs "$PHP_ERROR_LOG" "$SERVER_LABEL"
[[ -n "${NGINX_ERROR_LOG:-}" ]] && scan_fatal_logs "$NGINX_ERROR_LOG" "$SERVER_LABEL"

# ------------------------------------------------------------------------------
# 3. OOM-KILLER KERNEL DETECTION (VIA JOURNALCTL CURSOR + TIMEOUT)
# ------------------------------------------------------------------------------
OOM_CURSOR="${STATE_DIR}/oom.cursor"
if [[ ! -f "$OOM_CURSOR" ]]; then
    timeout 10 journalctl -k --cursor-file="$OOM_CURSOR" -n 0 >/dev/null 2>&1 || true
else
    oom_events=$(timeout 10 journalctl -k --cursor-file="$OOM_CURSOR" --no-pager -q 2>/dev/null \
        | grep -iE "Out of memory: Killed process|oom-kill" | tail -n 3 || true)
    if [[ -n "$oom_events" ]]; then
        send_notify "💀 <b>[WandTech Monitor] رویداد OOM-Killer در کرنل ($(escape_html "$SERVER_LABEL"))</b>
⚠️ یک پروسس به دلیل کمبود شدید حافظه توسط کرنل کشته شد:
<pre>$(escape_html "${oom_events:0:800}")</pre>" "$(sanitize_sms "$SERVER_LABEL");کمبود حافظه OOM" || true
    fi
fi

# ------------------------------------------------------------------------------
# 4. SYSTEM RESOURCE MONITORS (SYNCED CPU/TOP, AGGREGATED PROCS, DEBOUNCE)
# ------------------------------------------------------------------------------
check_resource_with_debounce() {
    local key="$1" current_val="$2" threshold="$3" recover_margin="$4" alert_msg="$5" recover_msg="$6"
    local state_file="${STATE_DIR}/${key}.state"
    local fails_file="${STATE_DIR}/${key}.fails"
    local prev_state fails_count

    prev_state=$(cat "$state_file" 2>/dev/null || echo "OK")
    fails_count=$(cat "$fails_file" 2>/dev/null || echo 0)

    if (( current_val >= threshold )); then
        fails_count=$((fails_count + 1))
        echo "$fails_count" > "$fails_file"
        if [[ "$prev_state" == "OK" && "$fails_count" -ge "$RESOURCE_FAIL_THRESHOLD" ]]; then
            if send_notify "$alert_msg"; then
                echo "HIGH" > "$state_file"
            fi
        fi
    else
        echo "0" > "$fails_file"
        if (( current_val < threshold - recover_margin )) && [[ "$prev_state" == "HIGH" ]]; then
            if send_notify "$recover_msg"; then
                echo "OK" > "$state_file"
            fi
        fi
    fi
}

# Re-sample CPU synchronously around `top` when threshold is crossed.
# Note: Intentionally discards transient 1-second startup spikes if load already dropped.
TOP_CPU_PROCS=""
if (( CPU_USAGE >= CPU_THRESHOLD )); then
    read -r _ _u1 _n1 _s1 _i1 _w1 _q1 _sq1 _st1 _ < /proc/stat
    TOP_CPU_PROCS=$(HOME=/nonexistent top -b -n 2 -d 1 -o %CPU 2>/dev/null \
        | awk '/^ *PID /{p++; next} p==2 && $1~/^[0-9]+$/ && $12 != "top" {sum[$12]+=$9; cnt[$12]++} END {for (c in sum) if (sum[c] >= 0.5) printf "%s\t%.1f\t%d\n", c, sum[c], cnt[c]}' \
        | sort -t$'\t' -k2 -rn | head -n 4 \
        | awk -F'\t' '{if ($3>1) printf "• %s (x%d): %s%%\n", $1, $3, $2; else printf "• %s: %s%%\n", $1, $2}' || true)
    read -r _ _u2 _n2 _s2 _i2 _w2 _q2 _sq2 _st2 _ < /proc/stat

    _t_diff=$(( ((_u2+_n2+_s2+_q2+_sq2+_st2) + (_i2+_w2)) - ((_u1+_n1+_s1+_q1+_sq1+_st1) + (_i1+_w1)) ))
    if (( _t_diff > 0 )); then
        CPU_USAGE=$(( ((_u2+_n2+_s2+_q2+_sq2+_st2) - (_u1+_n1+_s1+_q1+_sq1+_st1)) * 100 / _t_diff ))
        IOWAIT_USAGE=$(( (_w2 - _w1) * 100 / _t_diff ))
    fi
    TOP_CPU_PROCS=$(escape_html "${TOP_CPU_PROCS:-N/A}")
fi

check_resource_with_debounce "cpu" "$CPU_USAGE" "$CPU_THRESHOLD" 10 \
    "🔥 <b>[WandTech Monitor] مصرف شدید CPU ($(escape_html "$SERVER_LABEL"))</b>
📊 <b>مصرف:</b> <code>${CPU_USAGE}%</code> (IOWait: <code>${IOWAIT_USAGE}%</code> | حد: ${CPU_THRESHOLD}%)
📈 <b>لود:</b> <code>${LOAD_AVG}</code>
⚙️ <b>پروسس‌های لحظه‌ای:</b>
${TOP_CPU_PROCS}" \
    "🟢 <b>[WandTech Monitor] مصرف CPU عادی شد ($(escape_html "$SERVER_LABEL")):</b> <code>${CPU_USAGE}%</code>"

TOP_RAM_PROCS=""
if (( RAM_PERCENT >= RAM_THRESHOLD )); then
    TOP_RAM_PROCS=$(ps -eo comm,%mem --no-headers \
        | awk '{pct=$NF; $NF=""; sub(/[[:space:]]+$/, ""); sum[$0]+=pct; cnt[$0]++} END {for (p in sum) if (sum[p] >= 0.1) printf "%s\t%.1f\t%d\n", p, sum[p], cnt[p]}' \
        | sort -t$'\t' -k2 -rn | head -n 5 \
        | awk -F'\t' '{if ($3>1) printf "• %s (x%d): %s%%\n", $1, $3, $2; else printf "• %s: %s%%\n", $1, $2}' || true)
    TOP_RAM_PROCS=$(escape_html "${TOP_RAM_PROCS:-N/A}")
fi

check_resource_with_debounce "ram" "$RAM_PERCENT" "$RAM_THRESHOLD" 10 \
    "🧠 <b>[WandTech Monitor] مصرف شدید RAM ($(escape_html "$SERVER_LABEL"))</b>
📊 <b>مصرف:</b> <code>${MEM_USAGE}</code> (حد: ${RAM_THRESHOLD}%)
⚙️ <b>پروسس‌ها:</b>
${TOP_RAM_PROCS}" \
    "🟢 <b>[WandTech Monitor] مصرف RAM عادی شد ($(escape_html "$SERVER_LABEL")):</b> <code>${MEM_USAGE}</code>"

DISK_MAX=$(( DISK_PERCENT > INODE_PERCENT ? DISK_PERCENT : INODE_PERCENT ))
check_resource_with_debounce "disk" "$DISK_MAX" "$DISK_THRESHOLD" 5 \
    "💾 <b>[WandTech Monitor] هشدار فضای دیسک / Inode ($(escape_html "$SERVER_LABEL"))</b>
📊 <b>فضا:</b> <code>${DISK_INFO}</code> | <b>Inodes:</b> <code>${INODE_PERCENT}%</code> (حد: ${DISK_THRESHOLD}%)" \
    "🟢 <b>[WandTech Monitor] فضای دیسک عادی شد ($(escape_html "$SERVER_LABEL")):</b> <code>${DISK_INFO}</code> (Inodes: ${INODE_PERCENT}%)"

# ------------------------------------------------------------------------------
# 5. THROTTLED HEARTBEAT (DEAD-MAN'S SWITCH - EVERY 15 MIN)
# ------------------------------------------------------------------------------
HB_STATE_FILE="${STATE_DIR}/last_heartbeat"
last_hb=$(cat "$HB_STATE_FILE" 2>/dev/null || echo 0)
if [[ -n "${CF_WORKER_URL:-}" && -n "${CF_PROXY_SECRET:-}" ]] && (( CURRENT_EPOCH - last_hb >= HEARTBEAT_INTERVAL_SEC )); then
    hb_payload=$(printf '{"server":%s}' "$(json_escape "$SERVER_LABEL")")
    hb_code=$(printf '%s' "$hb_payload" | curl -s -o /dev/null -w "%{http_code}" --max-time 10 \
        -H "Content-Type: application/json" \
        -K <(printf 'url = "%s/heartbeat"\nheader = "X-WandTech-Secret: %s"\n' "${CF_WORKER_URL%/}" "${CF_PROXY_SECRET}") \
        --data-binary @- 2>/dev/null) || true
    [[ "$hb_code" == "200" ]] && echo "$CURRENT_EPOCH" > "$HB_STATE_FILE"
fi

# ------------------------------------------------------------------------------
# 6. DAILY HEALTH REPORT & ORIGIN-SAFE SSL EXPIRY CHECK (ONCE PER DAY)
# ------------------------------------------------------------------------------
DAILY_STATE_FILE="${STATE_DIR}/last_daily_report"
last_daily=$(cat "$DAILY_STATE_FILE" 2>/dev/null || echo "")

_tgt_hm="${DAILY_REPORT_TIME:-09:00}"
_cur_mins=$(( 10#${CURRENT_HM%:*} * 60 + 10#${CURRENT_HM#*:} ))
_tgt_mins=$(( 10#${_tgt_hm%:*} * 60 + 10#${_tgt_hm#*:} ))

if (( _cur_mins >= _tgt_mins )) && [[ "$last_daily" != "$CURRENT_DATE" ]]; then
    SSL_WARNINGS=()
    SSL_CONNECT_IP="${SSL_ORIGIN_IP:-${LOCAL_ORIGIN_IP:-}}"
    if (( ${#SITES[@]} > 0 )); then
        declare -A CHECKED_HOSTS
        for entry in "${SITES[@]}"; do
            IFS='|' read -r _ s_url _ _ <<< "$entry"
            if [[ "$s_url" =~ ^https://([^/:]+) ]]; then
                host="${BASH_REMATCH[1]}"
                [[ -n "${CHECKED_HOSTS[$host]:-}" ]] && continue
                CHECKED_HOSTS["$host"]=1

                ssl_target="${SSL_CONNECT_IP:-$host}"
                end_date=$(echo | timeout 10 openssl s_client -servername "$host" -connect "${ssl_target}:443" 2>/dev/null \
                    | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2 || true)
                if [[ -n "$end_date" ]]; then
                    end_epoch=$(date -d "$end_date" +%s 2>/dev/null || echo 0)
                    if [[ "$end_epoch" =~ ^[0-9]+$ ]] && (( end_epoch > 0 )); then
                        days_left=$(( (end_epoch - CURRENT_EPOCH) / 86400 ))
                        if (( days_left <= SSL_WARN_DAYS )); then
                            SSL_WARNINGS+=("⚠️ گواهی SSL دامنه <code>$(escape_html "$host")</code> تا <b>${days_left} روز</b> دیگر منقضی می‌شود!")
                        fi
                    fi
                fi
            fi
        done
    fi

    if (( ${#SITE_SUMMARIES[@]} > 0 )); then
        SITES_TEXT=$(printf '%s\n' "${SITE_SUMMARIES[@]}")
    else
        SITES_TEXT="• سایتی در تنظیمات سرور تعریف نشده است"
    fi

    SSL_TEXT=""
    if (( ${#SSL_WARNINGS[@]} > 0 )); then
        SSL_TEXT=$'\n\n'$(printf '%s\n' "${SSL_WARNINGS[@]}")
    fi

    HEALTH_ICON="✅"
    if [[ "$ALL_SITES_HEALTHY" == false ]] || (( ${#FAILED_SERVICES[@]} > 0 )); then
        HEALTH_ICON="⚠️"
    fi

    if send_notify "📊 <b>[WandTech Monitor] گزارش روزانه سرور (${HEALTH_ICON} $(escape_html "$SERVER_LABEL"))</b>
⏱ <b>آپتایم:</b> $(escape_html "$UPTIME_STR")
🔥 <b>CPU:</b> <code>${CPU_USAGE}%</code> (IOWait: ${IOWAIT_USAGE}% | لود: ${LOAD_AVG})
🧠 <b>RAM:</b> <code>${MEM_USAGE}</code>
💾 <b>Disk:</b> <code>${DISK_INFO}</code> | <b>Inodes:</b> <code>${INODE_PERCENT}%</code>

🌐 <b>وضعیت سایت‌ها:</b>
${SITES_TEXT}${SSL_TEXT}"; then
        echo "$CURRENT_DATE" > "$DAILY_STATE_FILE"
    fi
fi