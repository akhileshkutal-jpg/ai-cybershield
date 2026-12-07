"""
AI CyberShield - Backend Server & Behavioral Threat Intelligence Engine
Collects live system telemetry via psutil every 2 seconds, learns a rolling
baseline, flags statistical anomalies (z-score > 3) and suspicious network
activity, computes per-process and device Zero-Trust scores, and serves a
mobile-friendly web dashboard.
"""

from collections import deque
from datetime import datetime
import math
import os
import socket
import threading
import time

from flask import Flask, Response, jsonify, send_from_directory
import psutil

app = Flask(__name__)

# Configuration constants
SAMPLE_INTERVAL = 2          # Seconds between live telemetry scans
BASELINE_WINDOW = 60         # Number of samples (~2 minutes) in rolling baseline
MIN_BASELINE_SAMPLES = 10    # Minimum samples needed before z-score alerting
Z_THRESHOLD = 3.0            # Standard deviations above mean to trigger alert
ALERT_COOLDOWN = 30          # Seconds before repeating the same alert type
PORT = int(os.environ.get("PORT", 5050))

# Standard network ports considered normal for outbound connections
COMMON_PORTS = {
    20, 21, 22, 25, 53, 67, 68, 80, 123, 143, 443, 465, 587,
    993, 995, 3000, 3306, 5000, 5050, 5432, 6379, 8000, 8080, 8443,
}

# System-critical processes that must never be terminated
PROTECTED_NAMES = {
    "kernel_task", "launchd", "windowserver", "loginwindow",
    "systemd", "init", "kthreadd", "dbus-daemon",
    "system", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "svchost.exe", "winlogon.exe",
}

# Trusted executable path prefixes across macOS, Linux, and Windows
TRUSTED_PATHS = (
    "/system/", "/usr/", "/bin/", "/sbin/", "/applications/", "/library/",
    "c:\\windows\\", "c:\\program files",
)

# Thread-safe shared state
state_lock = threading.Lock()
collector_initialized = False
last_sample_time = 0.0
prev_net = None
prev_time = None
cpu_cores = psutil.cpu_count() or 1
alerts = deque(maxlen=50)          # Stores last 50 alerts, newest first
alert_cooldowns = {}               # Tracks last timestamp per alert key

# Rolling baseline queues (last ~60 samples for each key metric)
baselines = {
    "cpu": deque(maxlen=BASELINE_WINDOW),
    "ram": deque(maxlen=BASELINE_WINDOW),
    "net": deque(maxlen=BASELINE_WINDOW),
    "connections": deque(maxlen=BASELINE_WINDOW),
}

# Known PIDs seen at startup so newly spawned processes can be detected
known_pids = set()

latest_stats = {
    "timestamp": "--:--:--",
    "cpu": 0.0,
    "ram": 0.0,
    "disk": 0.0,
    "net_up": 0.0,
    "net_down": 0.0,
    "net_total": 0.0,
    "battery": None,
    "connections": 0,
    "trust_score": 100,
    "status": "Secure",
    "baseline_samples": 0,
    "processes": [],
}


def get_local_ip():
    """Find this device's LAN IP address so phones on the same Wi-Fi can connect."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Does not send packets; asks the OS which interface routes outbound traffic.
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def add_alert(alert_key, severity, reason):
    """Record a threat alert (newest first) with a cooldown to avoid spam."""
    now = time.time()
    if now - alert_cooldowns.get(alert_key, 0) < ALERT_COOLDOWN:
        return
    alert_cooldowns[alert_key] = now
    alerts.appendleft({
        "time": datetime.now().strftime("%H:%M:%S"),
        "severity": severity,
        "reason": reason,
    })


def compute_zscore(samples, current_value, min_std):
    """
    Calculate how many standard deviations `current_value` is above the
    rolling baseline mean:
        z = (current_value - mean) / std
    `min_std` prevents normal tiny fluctuations (e.g., RAM moving 0.1%) from
    producing huge z-scores when the baseline is nearly flat.
    """
    if len(samples) < MIN_BASELINE_SAMPLES:
        return 0.0, current_value, False

    mean = sum(samples) / len(samples)
    variance = sum((x - mean) ** 2 for x in samples) / len(samples)
    std = max(math.sqrt(variance), min_std)
    z = (current_value - mean) / std
    return z, mean, True


def z_to_severity(z):
    """Map z-score magnitude to Low / Medium / High severity."""
    if z >= 5.0:
        return "High"
    if z >= 4.0:
        return "Medium"
    return "Low"


def calculate_process_trust(cpu_pct, conn_count, exe_path, is_new):
    """
    Zero-Trust process scoring (0 to 100):
    Every process starts at 100 and loses trust points for risky behavior:
      - High CPU usage (>50%: -30, >20%: -15)
      - Many network connections (>10: -25, >5: -10)
      - Unknown or non-standard executable path (-15)
      - Newly observed process since monitoring began (-15)
    Any score below 40 is classified as 'Untrusted'.
    """
    score = 100

    if cpu_pct > 50:
        score -= 30
    elif cpu_pct > 20:
        score -= 15

    if conn_count > 10:
        score -= 25
    elif conn_count > 5:
        score -= 10

    lower_path = (exe_path or "").lower()
    if not lower_path or not lower_path.startswith(TRUSTED_PATHS):
        score -= 15

    if is_new:
        score -= 15

    score = max(0, min(100, score))
    if score < 40:
        label = "Untrusted"
    elif score < 70:
        label = "Review"
    else:
        label = "Trusted"
    return score, label


def calculate_device_trust(processes, active_alerts):
    """
    Compute overall Device Trust Score (0-100) from untrusted processes and
    recent behavioral alerts (looking at the newest 10 alerts).
    """
    score = 100

    for proc in processes:
        if proc["trust_score"] < 40:
            score -= 18
        elif proc["trust_score"] < 70:
            score -= 4

    for alert in list(active_alerts)[:10]:
        if alert["severity"] == "High":
            score -= 15
        elif alert["severity"] == "Medium":
            score -= 8
        else:
            score -= 4

    score = max(0, min(100, score))
    if score >= 75:
        status = "Secure"
    elif score >= 45:
        status = "Warning"
    else:
        status = "Threat"
    return score, status


def init_collector():
    """Prime psutil CPU counters, network baseline, and initial known PIDs."""
    global collector_initialized, prev_net, prev_time
    if collector_initialized:
        return
    try:
        psutil.cpu_percent(interval=0.1)
        for proc in psutil.process_iter(["pid"]):
            known_pids.add(proc.info["pid"])
            try:
                proc.cpu_percent(interval=None)
            except Exception:
                pass
    except Exception:
        pass
    try:
        prev_net = psutil.net_io_counters()
    except Exception:
        prev_net = None
    prev_time = time.time()
    collector_initialized = True


def collect_sample():
    """Collect one live telemetry snapshot and run behavioral + Zero-Trust checks."""
    global prev_net, prev_time, last_sample_time

    if not collector_initialized:
        init_collector()

    now = time.time()
    elapsed = max(now - prev_time, 0.1)

    # 1. Collect core device telemetry (guarded for restricted cloud containers)
    try:
        cpu_pct = round(psutil.cpu_percent(interval=None), 1)
    except Exception:
        cpu_pct = 0.0

    try:
        ram_pct = round(psutil.virtual_memory().percent, 1)
    except Exception:
        ram_pct = 0.0

    try:
        disk_pct = round(psutil.disk_usage("/").percent, 1)
    except Exception:
        disk_pct = 0.0

    net_up = 0.0
    net_down = 0.0
    try:
        curr_net = psutil.net_io_counters()
        if curr_net is not None and prev_net is not None:
            net_up = max(0.0, round((curr_net.bytes_sent - prev_net.bytes_sent) / elapsed / 1024, 1))
            net_down = max(0.0, round((curr_net.bytes_recv - prev_net.bytes_recv) / elapsed / 1024, 1))
        prev_net = curr_net
    except Exception:
        pass
    net_total = round(net_up + net_down, 1)
    prev_time = now

    battery = None
    try:
        batt_info = psutil.sensors_battery()
        if batt_info is not None:
            battery = {
                "percent": round(batt_info.percent),
                "plugged": bool(batt_info.power_plugged),
            }
    except Exception:
        battery = None

    # 2. Gather per-process metrics and network connections
    # Use psutil.net_connections when permitted; fall back to per-process
    # queries on systems (such as macOS or containers) where global inspection is restricted.
    total_connections = 0
    global_conns_ok = False
    proc_conn_map = {}

    try:
        all_conns = psutil.net_connections(kind="inet")
        total_connections = len(all_conns)
        global_conns_ok = True
        for conn in all_conns:
            if conn.pid:
                proc_conn_map.setdefault(conn.pid, []).append(conn)
    except Exception:
        global_conns_ok = False

    processes_list = []
    uncommon_port_hits = []
    new_high_conn_procs = []

    try:
        proc_iter = psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent", "exe"])
    except Exception:
        proc_iter = []

    for proc in proc_iter:
        try:
            info = proc.info
            pid = info["pid"]
            name = info["name"] or f"pid-{pid}"
            raw_cpu = info["cpu_percent"] or 0.0
            # Normalize multi-core CPU % so 100% equals full machine capacity
            proc_cpu = round(min(100.0, raw_cpu / cpu_cores), 1)
            proc_ram = round(info["memory_percent"] or 0.0, 1)
            exe_path = info["exe"] or ""
            is_new = pid not in known_pids

            if global_conns_ok:
                p_conns = proc_conn_map.get(pid, [])
            else:
                try:
                    p_conns = proc.net_connections(kind="inet")
                    total_connections += len(p_conns)
                except Exception:
                    p_conns = []

            conn_count = len(p_conns)

            # Inspect active external connections for uncommon remote ports (ignore localhost IPC)
            for conn in p_conns:
                if conn.raddr and conn.status == "ESTABLISHED":
                    rip = conn.raddr.ip
                    rport = conn.raddr.port
                    if rip not in ("127.0.0.1", "::1") and rport not in COMMON_PORTS:
                        uncommon_port_hits.append((pid, name, rport, rip))

            if is_new and conn_count >= 5:
                new_high_conn_procs.append((pid, name, conn_count))

            trust_score, trust_label = calculate_process_trust(
                proc_cpu, conn_count, exe_path, is_new
            )

            processes_list.append({
                "pid": pid,
                "name": name,
                "cpu": proc_cpu,
                "ram": proc_ram,
                "connections": conn_count,
                "path": exe_path if exe_path else "Unavailable",
                "trust_score": trust_score,
                "trust_label": trust_label,
                "is_new": is_new,
            })
        except Exception:
            continue

    # Sort by CPU descending and keep top 10
    processes_list.sort(key=lambda p: (p["cpu"], p["connections"]), reverse=True)
    top_processes = processes_list[:10]

    # 3. Run behavioral anomaly detection against rolling baselines
    with state_lock:
        metric_checks = [
            ("cpu", cpu_pct, 3.0, "CPU usage", "%"),
            ("ram", ram_pct, 2.0, "RAM usage", "%"),
            ("net", net_total, 20.0, "Network traffic", " KB/s"),
            ("connections", total_connections, 3.0, "Active connections", ""),
        ]

        for key, value, min_std, label, unit in metric_checks:
            z, mean, ready = compute_zscore(baselines[key], value, min_std)
            if ready and z > Z_THRESHOLD:
                add_alert(
                    f"z_{key}",
                    z_to_severity(z),
                    f"{label} {value}{unit} is far above normal (avg {round(mean, 1)}{unit}, z={round(z, 1)})",
                )
            # Append after checking so a sudden spike is compared to prior baseline
            baselines[key].append(value)

        for pid, name, count in new_high_conn_procs:
            add_alert(
                f"new_conn_{pid}",
                "High",
                f"New process {name} (PID {pid}) opened {count} network connections",
            )

        for pid, name, rport, rip in uncommon_port_hits[:5]:
            add_alert(
                f"port_{pid}_{rport}",
                "Medium",
                f"Process {name} (PID {pid}) connected to uncommon port {rport} ({rip})",
            )

        device_trust, device_status = calculate_device_trust(top_processes, alerts)

        latest_stats.update({
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "cpu": cpu_pct,
            "ram": ram_pct,
            "disk": disk_pct,
            "net_up": net_up,
            "net_down": net_down,
            "net_total": net_total,
            "battery": battery,
            "connections": total_connections,
            "trust_score": device_trust,
            "status": device_status,
            "baseline_samples": len(baselines["cpu"]),
            "processes": top_processes,
        })
        last_sample_time = time.time()


def collect_telemetry_loop():
    """Background loop that samples live metrics every 2s when running locally."""
    init_collector()
    while True:
        time.sleep(SAMPLE_INTERVAL)
        collect_sample()


@app.route("/")
def index():
    """Serve the single-file dashboard."""
    return send_from_directory(os.path.dirname(os.path.abspath(__file__)), "index.html")


@app.route("/manifest.json")
def manifest():
    """Serve a minimal PWA web app manifest without needing an extra file."""
    data = (
        '{"name":"AI CyberShield",'
        '"short_name":"CyberShield",'
        '"start_url":"/",'
        '"display":"standalone",'
        '"background_color":"#f5f6f8",'
        '"theme_color":"#1e3a5f"}'
    )
    return Response(data, mimetype="application/manifest+json")


@app.route("/api/stats")
def api_stats():
    """Return latest live device metrics, trust score, and top 10 processes."""
    # On serverless hosts (e.g. Vercel) there is no persistent background loop,
    # so sample on demand if data is older than 1.5s.
    if time.time() - last_sample_time >= 1.5:
        collect_sample()
    with state_lock:
        return jsonify(latest_stats)


@app.route("/api/alerts")
def api_alerts():
    """Return up to the last 50 behavioral threat alerts, newest first."""
    with state_lock:
        return jsonify(list(alerts))


@app.route("/api/terminate/<int:pid>", methods=["POST"])
def api_terminate(pid):
    """Safely terminate a non-critical process by PID."""
    if pid <= 10 or pid in (os.getpid(), os.getppid()):
        return jsonify({"ok": False, "error": "Cannot terminate system or CyberShield process."}), 403

    try:
        proc = psutil.Process(pid)
        name = proc.name()
        if name.lower() in PROTECTED_NAMES:
            return jsonify({"ok": False, "error": f"Cannot terminate system-critical process: {name}"}), 403

        proc.terminate()
        with state_lock:
            add_alert(f"term_{pid}", "Low", f"User terminated process {name} (PID {pid})")
        return jsonify({"ok": True, "message": f"Terminated {name} (PID {pid})."})
    except psutil.NoSuchProcess:
        return jsonify({"ok": False, "error": f"Process {pid} no longer exists."}), 404
    except psutil.AccessDenied:
        return jsonify({"ok": False, "error": f"Permission denied terminating PID {pid}."}), 403


if __name__ == "__main__":
    collector = threading.Thread(target=collect_telemetry_loop, daemon=True)
    collector.start()

    local_ip = get_local_ip()
    print("\nAI CyberShield is running:")
    print(f"  Local:   http://127.0.0.1:{PORT}")
    print(f"  Network: http://{local_ip}:{PORT}  (open this on your phone)\n")

    app.run(host="0.0.0.0", port=PORT, debug=False, use_reloader=False)
