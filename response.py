"""
Autonomous Response Engine (response.py)
Reacts based on risk level:
- Low: log only
- Medium: raise dashboard alert and log
- High: terminate suspicious non-critical process, attempt firewall IP block,
        and lock offending user session.
"""

from collections import deque
from datetime import datetime
import json
import os
import platform
import subprocess
import threading
import time
import urllib.request
import psutil

from auth import lock_user, log_event, unlock_all_users

# System-critical processes that must NEVER be terminated
PROTECTED_NAMES = {
    "kernel_task", "launchd", "windowserver", "loginwindow",
    "systemd", "init", "kthreadd", "dbus-daemon",
    "system", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "svchost.exe", "winlogon.exe",
}

actions_taken = deque(maxlen=30)
blocked_ips = set()
last_response_time = {}


def _block_ip_firewall(ip):
    """Try OS firewall block; if lacking admin rights or unsupported, simulate safely."""
    if ip in ("127.0.0.1", "::1"):
        return f"Skipped localhost block ({ip})"

    system = platform.system()
    try:
        if system == "Windows":
            cmd = ["netsh", "advfirewall", "firewall", "add", "rule",
                   f"name=CyberShield_Block_{ip}", "dir=out", "action=block", f"remoteip={ip}"]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
            if res.returncode == 0:
                blocked_ips.add(ip)
                return f"Blocked IP {ip} via netsh"
        elif system == "Linux":
            res = subprocess.run(["iptables", "-A", "OUTPUT", "-d", ip, "-j", "DROP"],
                                 capture_output=True, text=True, timeout=3)
            if res.returncode == 0:
                blocked_ips.add(ip)
                return f"Blocked IP {ip} via iptables"
    except Exception:
        pass

    blocked_ips.add(ip)
    return f"IP {ip} block simulated - needs admin"


def _safe_terminate(proc_info):
    """Terminate a suspicious process unless it is protected or our own app."""
    pid = proc_info["pid"]
    name = proc_info["name"]
    if pid <= 10 or pid in (os.getpid(), os.getppid()) or name.lower() in PROTECTED_NAMES:
        return f"Protected process skipped: {name} (PID {pid})"
    try:
        psutil.Process(pid).terminate()
        return f"Terminated {name} (PID {pid})"
    except psutil.NoSuchProcess:
        return f"Process {name} (PID {pid}) already exited"
    except Exception as exc:
        return f"Could not terminate {name} (PID {pid}): {exc}"


def _send_push_alert(score, reason_text, action_summary):
    """
    Send an asynchronous push notification on High risk if configured:
    - CYBERSHIELD_WEBHOOK_URL (Discord / Slack / custom JSON webhook)
    - TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID (Telegram Bot API)
    """
    webhook_url = os.environ.get("CYBERSHIELD_WEBHOOK_URL", "").strip()
    tg_token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    tg_chat = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if not webhook_url and not (tg_token and tg_chat):
        return

    message = (
        f"[AI CyberShield] HIGH RISK ALERT (Score {score}/100)\n"
        f"Reason: {reason_text}\n"
        f"Action: {action_summary}"
    )

    def worker():
        if webhook_url:
            try:
                payload = json.dumps({"content": message, "text": message}).encode()
                req = urllib.request.Request(
                    webhook_url,
                    data=payload,
                    headers={"Content-Type": "application/json", "User-Agent": "AICyberShield/1.0"},
                    method="POST",
                )
                urllib.request.urlopen(req, timeout=4).close()
            except Exception:
                pass

        if tg_token and tg_chat:
            try:
                tg_url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
                payload = json.dumps({"chat_id": tg_chat, "text": message}).encode()
                req = urllib.request.Request(
                    tg_url,
                    data=payload,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                urllib.request.urlopen(req, timeout=4).close()
            except Exception:
                pass

    if os.environ.get("VERCEL"):
        worker()
    else:
        threading.Thread(target=worker, daemon=True).start()


def handle_response(risk_result, detection, snapshot):
    """Execute autonomous response and log events to SQLite."""
    score = risk_result["score"]
    level = risk_result["level"]
    reasons = risk_result["reasons"]
    if not reasons:
        return

    reason_text = "; ".join(reasons)
    now = time.time()
    # Cooldown of 8s per level/reason key to avoid flooding SQLite every 2s
    cooldown_key = f"{level}:{reason_text[:60]}"
    if now - last_response_time.get(cooldown_key, 0) < 8:
        return
    last_response_time[cooldown_key] = now

    ts = datetime.now().strftime("%H:%M:%S")

    if level == "Low":
        log_event("anomaly", "system", score, level, reason_text, "Logged only")
        return

    if level == "Medium":
        log_event("alert", "system", score, level, reason_text, "Alert raised")
        return

    # High risk: autonomous defense actions
    taken = []
    for p in detection["suspect_procs"]:
        taken.append(_safe_terminate(p))

    for ip in detection["suspect_ips"]:
        taken.append(_block_ip_firewall(ip))

    if snapshot["failed_logins"] >= 3:
        lock_user("test_user")
        taken.append("Locked offending session (test_user)")

    if not taken:
        taken.append("High-risk alert raised (no unsafe target to kill)")

    action_summary = " | ".join(taken)
    actions_taken.appendleft({"time": ts, "action": action_summary, "score": score})
    log_event("auto_response", "autonomous", score, level, reason_text, action_summary)
    _send_push_alert(score, reason_text, action_summary)


def manual_unlock(admin_user):
    """Undo locks/blocks and log the manual admin override."""
    unlock_all_users()
    count_ips = len(blocked_ips)
    blocked_ips.clear()
    msg = f"Admin '{admin_user}' unlocked accounts and cleared {count_ips} blocked IP(s)"
    actions_taken.appendleft({"time": datetime.now().strftime("%H:%M:%S"), "action": msg, "score": 0})
    log_event("admin_unlock", admin_user, 0, "Low", "Manual admin unlock", msg)
    return msg
